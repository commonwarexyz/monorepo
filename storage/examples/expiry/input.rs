//! Read the statedump trace.bin format used by Commonware's trace_replay.
//! Expand field writes into whole account records outside the validator.

use bytes::Bytes;
use commonware_cryptography::{Hasher as _, Keccak256, Sha256, sha256::Digest};
use commonware_storage::qmdb::current::ordered::expiry::{Action, Transaction};
use std::{
    collections::HashMap,
    io::{self, BufRead, ErrorKind, Read},
};

fn take<const N: usize>(reader: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub struct Trace<R> {
    reader: R,
    accounts: HashMap<Digest, [u8; 72]>,
    next: Option<(u64, u32)>,
    block: u64,
}

impl<R: BufRead> Trace<R> {
    pub fn new(reader: R) -> io::Result<Self> {
        let mut trace = Self {
            reader,
            accounts: HashMap::new(),
            next: None,
            block: 0,
        };
        trace.next = trace.header()?;
        trace.block = trace.next.ok_or(ErrorKind::UnexpectedEof)?.0;
        Ok(trace)
    }

    fn header(&mut self) -> io::Result<Option<(u64, u32)>> {
        if self.reader.fill_buf()?.is_empty() {
            return Ok(None);
        }
        let block = u64::from_le_bytes(take(&mut self.reader)?);
        let _tx = u32::from_le_bytes(take(&mut self.reader)?);
        let count = u32::from_le_bytes(take(&mut self.reader)?);
        if block < self.block || block == u64::MAX {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(Some((block, count)))
    }

    fn action(&mut self) -> io::Result<Action> {
        let [tag] = take(&mut self.reader)?;
        let address = take::<20>(&mut self.reader)?;
        let account = Sha256::hash(&[&address]);
        match tag {
            1 | 2 => {
                let slot = take::<32>(&mut self.reader)?;
                let key = Sha256::hash(&[&address, &slot]);
                if tag == 1 {
                    return Ok(Action::Read(key));
                }
                let value = take::<32>(&mut self.reader)?;
                Ok(if value == [0; 32] {
                    Action::Delete(key)
                } else {
                    Action::Put(key, Bytes::copy_from_slice(&value))
                })
            }
            3 => Ok(Action::Read(account)),
            4..=6 => {
                let record = self.accounts.entry(account).or_insert_with(|| {
                    let mut value = [0; 72];
                    value[40..].copy_from_slice(Keccak256::hash(&[&[]]).as_ref());
                    value
                });
                let field = match tag {
                    4 => &mut record[8..40],
                    5 => &mut record[..8],
                    _ => &mut record[40..],
                };
                self.reader.read_exact(field)?;
                Ok(Action::Put(account, Bytes::copy_from_slice(record)))
            }
            _ => Err(ErrorKind::InvalidData.into()),
        }
    }

    pub fn block(&mut self) -> io::Result<Option<Vec<Transaction>>> {
        if self.next.is_none() {
            return Ok(None);
        }
        let mut txs = Vec::new();
        while let Some((block, n)) = self.next {
            if block != self.block {
                break;
            }
            let mut tx = Transaction::default();
            for _ in 0..n {
                tx.actions.push(self.action()?);
            }
            txs.push(tx);
            self.next = self.header()?;
        }
        self.block += 1;
        Ok(Some(txs))
    }
}
