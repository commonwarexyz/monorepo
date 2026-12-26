//! Merkle commitments to canonical codewords.

use crate::{Error, Plan};
use bytes::{Buf as _, BufMut, Bytes};
use commonware_codec::{FixedSize, util::max_items_size};
use commonware_coding::{Config, Scheme};
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use commonware_storage::bmt::{self, Builder};
use commonware_utils::{MAX_ALLOCATION_BYTES, Widen};
use core::{fmt, marker::PhantomData};

mod shard;
mod stripes;
pub use shard::{CheckedShard, Shard};

/// Reed-Solomon coding over GF(2^16) with Merkle hash `H`.
///
/// ```text
/// length || payload || zero padding
///                 |
///          k originals  --->  m recoveries
///                 |                |
///                 +------ hash ----+
///                          |
///                      Merkle root
/// ```
///
/// The length is a big-endian u32. Every shard has the smallest whole-symbol
/// width that fits the prefixed payload across the originals. Participants agree
/// on the counts and hash. The total must fit in a u16 and the counts must
/// satisfy [Plan::supports].
///
/// Bound the configuration and payload length before use. Encoding and
/// decoding hold a full codeword in memory. Encoding also retains the proof levels.
pub struct ReedSolomon<H>(PhantomData<H>);

impl<H> Clone for ReedSolomon<H> {
    fn clone(&self) -> Self {
        Self(PhantomData)
    }
}

impl<H> fmt::Debug for ReedSolomon<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReedSolomon")
    }
}

fn counts(config: &Config) -> Result<(usize, usize), Error> {
    let k = config.minimum_shards.widen();
    let m = config.extra_shards.widen();
    if k + m > usize::from(u16::MAX) || !Plan::supports(k, m) {
        return Err(Error::UnsupportedShardCount {
            originals: k,
            recoveries: m,
        });
    }
    Ok((k, m))
}

/// Round the prefixed payload up to a whole number of two-byte symbols per original.
const fn width(len: usize, k: usize) -> usize {
    let symbols = len.saturating_add(u32::SIZE).div_ceil(k * 2);
    symbols.saturating_mul(2)
}

/// Both lengths must fit their wire prefixes and the codeword must fit the allocation limit.
fn checked_width(len: usize, k: usize, m: usize) -> Result<usize, Error> {
    let width = width(len, k);
    if len > Widen::widen(u32::MAX)
        || width > Widen::widen(u32::MAX)
        || width > MAX_ALLOCATION_BYTES / (k + m)
    {
        return Err(Error::InvalidDataLength(len));
    }
    Ok(width)
}

fn read_original(input: &mut impl bytes::Buf, width: usize) -> Bytes {
    let mut shard = Vec::with_capacity(width);
    shard.put(input.take(width));
    shard.resize(width, 0);
    Bytes::from(shard)
}

/// Validate the canonical width and all padding, including padding that spans
/// several shards when the payload is shorter than the original count.
fn extract(originals: &[&[u8]]) -> Result<Vec<u8>, Error> {
    // Read the prefix across shard boundaries and check the implied width before allocating.
    let shard_len = originals[0].len();
    let mut prefix = [0; u32::SIZE];
    let mut bytes = originals.iter().copied().flatten();
    for byte in &mut prefix {
        *byte = *bytes.next().ok_or(Error::Inconsistent)?;
    }
    let len = Widen::widen(u32::from_be_bytes(prefix));
    if width(len, originals.len()) != shard_len {
        return Err(Error::Inconsistent);
    }

    // Copy only the live payload. Every byte after it must be zero, even in later shards.
    let mut data = Vec::with_capacity(len);
    let mut skip = u32::SIZE;
    for &shard in originals {
        let start = skip.min(shard_len);
        skip -= start;
        let end = start + (len - data.len()).min(shard_len - start);
        data.extend_from_slice(&shard[start..end]);
        if shard[end..].iter().any(|&b| b != 0) {
            return Err(Error::Inconsistent);
        }
    }
    Ok(data)
}

impl<H: Hasher> Scheme for ReedSolomon<H> {
    type Commitment = H::Digest;
    type Shard = Shard<H::Digest>;
    type CheckedShard = CheckedShard<H>;
    type Error = Error;

    fn supports(config: &Config) -> bool {
        counts(config).is_ok()
    }

    /// Bounds the serialized shard, including its index and longest possible proof.
    ///
    /// # Panics
    ///
    /// Panics if the configuration or payload length cannot be encoded.
    fn max_shard_size(config: &Config, data: usize) -> usize {
        // Use the same count and allocation limits as the encoder.
        let (k, m) = counts(config).expect("shard counts must be supported");
        let width = checked_width(data, k, m).expect("codeword must fit size limits");

        // The leftmost leaf has a sibling at every level, even in an incomplete tree.
        let siblings = Widen::widen((k + m).next_power_of_two().trailing_zeros());
        max_items_size(width, u8::SIZE)
            + u16::SIZE
            + bmt::Proof::<H::Digest>::max_encode_size(siblings)
    }

    fn encode(
        config: &Config,
        data: impl bytes::Buf,
        strategy: &impl Strategy,
    ) -> Result<(Self::Commitment, Vec<Self::Shard>), Error> {
        // Bound the codeword size before consuming the input or narrowing its length.
        let (k, m) = counts(config)?;
        let width = checked_width(data.remaining(), k, m)?;
        let plan = Plan::encode(k, m)?;

        // Assemble leading shards until the remaining input is contiguous.
        // The length prefix is the first segment.
        let prefix = (data.remaining() as u32).to_be_bytes();
        let mut input = prefix.as_slice().chain(data);
        let mut shards = Vec::with_capacity(k + m);
        let mut rest = input.chunk();
        while rest.len() < input.remaining() {
            shards.push(read_original(&mut input, width));
            rest = input.chunk();
        }

        // Borrow whole shards directly from the input. Padding can span
        // more than one shard, so assemble the entire suffix.
        //
        // ```text
        // inputs    [ head | borrowed middle | tail ]
        // workers          [ copies          | parity ]
        // wire      [ head | copies          | tail | parity ]
        // ```
        let middle = rest.chunks_exact(width);
        let start = shards.len();
        let end = start + middle.len();
        let mut tail = middle.remainder();
        for _ in end..k {
            shards.push(read_original(&mut tail, width));
        }

        // Each worker copies its part of the borrowed originals while
        // generating parity. Every returned shard owns its allocation.
        let originals: Vec<_> = shards[..start]
            .iter()
            .map(Bytes::as_ref)
            .chain(middle)
            .chain(shards[start..].iter().map(Bytes::as_ref))
            .collect();
        let outputs = stripes::apply(&plan, &originals, &originals[start..end], strategy)?;
        let mut generated = outputs.into_iter().map(Bytes::from);
        shards.splice(start..start, generated.by_ref().take(end - start));
        shards.extend(generated);

        // Bind positions by building the tree in wire order.
        let mut builder = Builder::<H>::new(k + m);
        for digest in H::hash_many(&shards, strategy) {
            builder.add(&digest);
        }
        let tree = builder.build();

        // Attach each proof to the shard at the corresponding leaf index.
        let mut output = Vec::with_capacity(k + m);
        for (i, data) in shards.into_iter().enumerate() {
            output.push(Shard {
                data,
                index: i as u16,
                proof: tree.proof(i as u32).map_err(|_| Error::InvalidProof)?,
            });
        }
        Ok((tree.root(), output))
    }

    fn check(
        config: &Config,
        root: &H::Digest,
        index: u16,
        shard: &Self::Shard,
        strategy: &impl Strategy,
    ) -> Result<Self::CheckedShard, Error> {
        // Reject invalid metadata before hashing the payload.
        counts(config)?;
        shard.validate(config, index)?;
        let digest = H::hash_across(&[&shard.data], strategy);
        shard
            .proof
            .verify_element_inclusion::<H>(u32::from(index), &digest, root)
            .map_err(|_| Error::InvalidProof)?;
        Ok(shard.checked::<H>(config, root, digest))
    }

    fn check_many(
        config: &Config,
        root: &H::Digest,
        shards: &[(u16, &Self::Shard)],
        strategy: &impl Strategy,
    ) -> Vec<Result<Self::CheckedShard, Error>> {
        // A malformed entry must not change its neighbors' results.
        let width = shards.first().map_or(0, |(_, shard)| shard.data.len());
        if counts(config).is_err()
            || shards.iter().any(|&(index, shard)| {
                shard.data.len() != width || shard.validate(config, index).is_err()
            })
        {
            return strategy.map_collect_vec(shards, |&(i, shard)| {
                Self::check(config, root, i, shard, strategy)
            });
        }

        // Hash equal-width shards in batches, keeping digests in request order.
        let payloads: Vec<_> = shards.iter().map(|(_, shard)| &shard.data).collect();
        let digests = H::hash_many(&payloads, strategy);
        let proofs: Vec<_> = shards
            .iter()
            .enumerate()
            .map(|(i, &(index, shard))| (u32::from(index), &digests[i], &shard.proof))
            .collect();
        let checks = bmt::Proof::verify_many::<H>(&proofs, root, strategy);

        // Cache only the payloads whose own proofs passed.
        checks
            .into_iter()
            .enumerate()
            .map(|(i, result)| {
                result.map_err(|_| Error::InvalidProof)?;
                Ok(shards[i].1.checked::<H>(config, root, digests[i]))
            })
            .collect()
    }

    fn decode<'a>(
        config: &Config,
        root: &H::Digest,
        shards: impl Iterator<Item = &'a Self::CheckedShard>,
        strategy: &impl Strategy,
    ) -> Result<Vec<u8>, Error> {
        // Index by wire position so the choice of inputs is independent of arrival order.
        let (k, m) = counts(config)?;
        let mut supplied = vec![None; k + m];
        let mut width = None;

        // Validate every checked shard, including surplus inputs, before slicing it.
        for shard in shards {
            if shard.root != *root || shard.config != *config {
                return Err(Error::CommitmentMismatch);
            }
            let len = shard.data.len();
            if len > MAX_ALLOCATION_BYTES / (k + m) || *width.get_or_insert(len) != len {
                return Err(Error::Inconsistent);
            }
            let index = usize::from(shard.index);
            if supplied[index].replace(shard).is_some() {
                return Err(Error::DuplicateIndex(index));
            }
        }

        // Keep the first k shards in wire order. Rebuild surplus positions so a valid
        // inclusion proof cannot hide parity inconsistent with the chosen inputs.
        let mut inputs = Vec::with_capacity(k);
        for slot in &mut supplied {
            if inputs.len() == k {
                *slot = None;
            } else if let Some(shard) = slot {
                inputs.push(shard.data.as_ref());
            }
        }
        if inputs.len() != k {
            return Err(Error::InputCount(k));
        }

        // Encoding needs no index list. For recovery, stream the retained
        // positions into the plan in the same wire order as the input bytes.
        let plan = if supplied[..k].iter().all(Option::is_some) {
            Plan::encode(k, m)?
        } else {
            let indices = supplied
                .iter()
                .flatten()
                .map(|shard| usize::from(shard.index));
            Plan::decode(k, m, indices)?
        };
        let rebuilt = stripes::apply(&plan, &inputs, &[], strategy)?;

        // Missing originals precede missing parity in the plan's output.
        let mut missing = rebuilt.iter();
        let mut originals = inputs;
        originals.clear();
        for slot in &supplied[..k] {
            originals.push(slot.map_or_else(
                || {
                    missing
                        .next()
                        .expect("plan must restore every missing original")
                        .as_slice()
                },
                |shard| shard.data.as_ref(),
            ));
        }

        // Payload extraction and hashing can run independently on the rebuilt shards.
        let (digests, data) =
            strategy.join(|| H::hash_many(&rebuilt, strategy), || extract(&originals));

        // Merge digests in wire order and verify the full codeword before releasing the payload.
        let mut recovered = digests.into_iter();
        let mut builder = Builder::<H>::new(k + m);
        for slot in supplied {
            let digest = slot.map_or_else(
                || recovered.next().expect("each shard must have a digest"),
                |shard| shard.digest,
            );
            builder.add(&digest);
        }
        if builder.build_root() != *root {
            return Err(Error::Inconsistent);
        }
        data
    }
}

#[cfg(test)]
mod tests;
