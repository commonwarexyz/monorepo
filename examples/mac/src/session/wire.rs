//! Canonical wire messages exchanged over authenticated user-to-validator sessions.

use crate::{
    tag::TagKey,
    types::{AccountState, Submission},
};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, MaxEncodeSize, RangeCfg, Read, ReadExt as _, Write,
};
use commonware_consensus::types::{Epoch, View};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use zeroize::Zeroizing;

/// User-to-validator session request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Requests the validator's MAC key for the authenticated user in `epoch`.
    Online {
        /// Key epoch to come online for.
        epoch: Epoch,
    },
    /// Submits a transaction and its per-validator MAC tags to this proposer.
    Submit(Submission),
    /// Queries the applied [`AccountState`] (balance, base nonce, and nonce bitmap) of the
    /// session's authenticated account.
    Account,
    /// Subscribes this session to pushed consensus view updates starting with the current view.
    Views,
}

impl Request {
    /// Upper bound on the encoded size of a request for `participants` validators and
    /// `tag_bits`-bit tags.
    pub fn max_encode_size(participants: usize, tag_bits: u32) -> usize {
        u8::SIZE + Submission::max_encode_size(participants, tag_bits).max(Epoch::MAX_ENCODE_SIZE)
    }
}

impl Write for Request {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Online { epoch } => {
                0u8.write(buf);
                epoch.write(buf);
            }
            Self::Submit(submission) => {
                1u8.write(buf);
                submission.write(buf);
            }
            Self::Account => {
                2u8.write(buf);
            }
            Self::Views => {
                3u8.write(buf);
            }
        }
    }
}

impl EncodeSize for Request {
    fn encode_size(&self) -> usize {
        u8::SIZE
            + match self {
                Self::Online { epoch } => epoch.encode_size(),
                Self::Submit(submission) => submission.encode_size(),
                Self::Account | Self::Views => 0,
            }
    }
}

impl Read for Request {
    /// `(participants, tag_bits)`: bounds submitted tags to at most `participants` entries of
    /// `tag_bits` bits so fewer-than-`participants` submissions decode into
    /// [`Rejection::BadTagCount`] while oversized tag vectors are rejected on decode.
    type Cfg = (usize, u32);

    fn read_cfg(buf: &mut impl Buf, &(participants, tag_bits): &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => Ok(Self::Online {
                epoch: Epoch::read(buf)?,
            }),
            1 => Ok(Self::Submit(Submission::read_cfg(
                buf,
                &(RangeCfg::from(..=participants), tag_bits),
            )?)),
            2 => Ok(Self::Account),
            3 => Ok(Self::Views),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

/// Reason a validator rejected a [`Request::Submit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rejection {
    /// Transaction sender does not match the session's authenticated account.
    AccountMismatch,
    /// Authenticator tag count or bit length does not match committee configuration.
    BadTagCount,
    /// Transaction epoch is outside the validator's open window `[floor, T + 1]`.
    EpochNotOpen,
    /// The validator's own MAC tag did not verify.
    BadOwnTag,
    /// The validator's submission pool is full (per-account or global cap).
    PoolFull,
}

impl Write for Rejection {
    fn write(&self, buf: &mut impl BufMut) {
        let tag: u8 = match self {
            Self::AccountMismatch => 0,
            Self::BadTagCount => 1,
            Self::EpochNotOpen => 2,
            Self::BadOwnTag => 3,
            Self::PoolFull => 4,
        };
        tag.write(buf);
    }
}

impl FixedSize for Rejection {
    const SIZE: usize = u8::SIZE;
}

impl Read for Rejection {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => Ok(Self::AccountMismatch),
            1 => Ok(Self::BadTagCount),
            2 => Ok(Self::EpochNotOpen),
            3 => Ok(Self::BadOwnTag),
            4 => Ok(Self::PoolFull),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

/// Validator-to-user session response or asynchronous notice.
#[derive(Clone, Debug)]
pub enum Response {
    /// Reports the validator's current tip epoch (sent on connect and on every tip change).
    Epoch {
        /// Current tip epoch.
        current: Epoch,
    },
    /// Delivers the user's derived MAC key for `epoch`.
    Online {
        /// Epoch the key is scoped to.
        epoch: Epoch,
        /// Derived 32-byte MAC key.
        key: TagKey,
    },
    /// Reports that `epoch` is outside the validator's open window `[floor, T + 1]`
    /// (or that the validator is shutting down during `Online` or `Submit`).
    Unavailable {
        /// Requested epoch.
        epoch: Epoch,
    },
    /// Replies to [`Request::Submit`] with admission result.
    Submitted {
        /// Digest of the submitted transaction.
        digest: Sha256Digest,
        /// `Ok(())` when admitted to the pool, or the rejection reason.
        result: Result<(), Rejection>,
    },
    /// Replies to [`Request::Account`] with the session account's applied state, or `None`
    /// until the validator's account database is open.
    Account(Option<AccountState>),
    /// Pushes the validator's latest observed consensus view to a subscribed session.
    View {
        /// Latest observed consensus view.
        view: View,
    },
}

impl MaxEncodeSize for Response {
    const MAX_ENCODE_SIZE: usize = u8::SIZE + Epoch::MAX_ENCODE_SIZE + 32;
}

impl Write for Response {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Epoch { current } => {
                0u8.write(buf);
                current.write(buf);
            }
            Self::Online { epoch, key } => {
                1u8.write(buf);
                epoch.write(buf);
                key.as_bytes().write(buf);
            }
            Self::Unavailable { epoch } => {
                2u8.write(buf);
                epoch.write(buf);
            }
            Self::Submitted { digest, result } => {
                3u8.write(buf);
                digest.write(buf);
                match result {
                    Ok(()) => 0u8.write(buf),
                    Err(rejection) => {
                        1u8.write(buf);
                        rejection.write(buf);
                    }
                }
            }
            Self::Account(state) => {
                4u8.write(buf);
                state.write(buf);
            }
            Self::View { view } => {
                5u8.write(buf);
                view.write(buf);
            }
        }
    }
}

impl EncodeSize for Response {
    fn encode_size(&self) -> usize {
        u8::SIZE
            + match self {
                Self::Epoch { current } => current.encode_size(),
                Self::Online { epoch, .. } => epoch.encode_size() + 32,
                Self::Unavailable { epoch } => epoch.encode_size(),
                Self::Submitted { digest, result } => {
                    digest.encode_size()
                        + u8::SIZE
                        + match result {
                            Ok(()) => 0,
                            Err(rejection) => rejection.encode_size(),
                        }
                }
                Self::Account(state) => state.encode_size(),
                Self::View { view } => view.encode_size(),
            }
    }
}

impl Read for Response {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        match u8::read(buf)? {
            0 => Ok(Self::Epoch {
                current: Epoch::read(buf)?,
            }),
            1 => {
                let epoch = Epoch::read(buf)?;
                let raw = Zeroizing::new(<[u8; 32]>::read(buf)?);
                Ok(Self::Online {
                    epoch,
                    key: TagKey::new(*raw),
                })
            }
            2 => Ok(Self::Unavailable {
                epoch: Epoch::read(buf)?,
            }),
            3 => {
                let digest = Sha256Digest::read(buf)?;
                let result = match u8::read(buf)? {
                    0 => Ok(()),
                    1 => Err(Rejection::read(buf)?),
                    tag => return Err(Error::InvalidEnum(tag)),
                };
                Ok(Self::Submitted { digest, result })
            }
            4 => Ok(Self::Account(Option::<AccountState>::read(buf)?)),
            5 => Ok(Self::View {
                view: View::read(buf)?,
            }),
            tag => Err(Error::InvalidEnum(tag)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tag::{Binding, Tags},
        types::{Account, Transaction},
    };
    use commonware_codec::{Copying, Decode, DecodeExt as _, Encode};
    use commonware_utils::Participant;

    fn sample_submission(count: usize, tag_bits: u32) -> Submission {
        let mut tags = Tags::new(tag_bits);
        for i in 0..count {
            let tag = TagKey::new([i as u8; 32]).tag(
                Binding::None,
                Epoch::new(2),
                Participant::new(0),
                &Sha256Digest::from([i as u8; 32]),
                tag_bits,
            );
            tags.push(&tag);
        }
        Submission {
            transaction: Transaction {
                account: Account::from_bytes([1u8; 32]),
                epoch: Epoch::new(2),
                nonce: 42,
                to: Account::from_bytes([2u8; 32]),
                amount: 100,
            },
            tags,
        }
    }

    #[test]
    fn request_codec_bounds_truncation_and_trailing() {
        let cfg = (6usize, 64u32);
        let max_size = Request::max_encode_size(cfg.0, cfg.1);

        let req = Request::Online {
            epoch: Epoch::new(u64::MAX),
        };
        let enc = req.encode();
        assert_eq!(enc.len(), req.encode_size());
        assert!(enc.len() <= max_size);
        assert_eq!(Request::decode_cfg(enc.clone(), &cfg).unwrap(), req);
        assert!(Request::decode_cfg(Copying(&enc[..enc.len() - 1]), &cfg).is_err());
        let mut trailing = enc.to_vec();
        trailing.push(0);
        assert!(Request::decode_cfg(Copying(&trailing), &cfg).is_err());
        let acct_req = Request::Account;
        let acct_enc = acct_req.encode();
        assert_eq!(acct_enc.len(), acct_req.encode_size());
        assert!(acct_enc.len() <= max_size);
        assert_eq!(Request::decode_cfg(acct_enc, &cfg).unwrap(), acct_req);
        assert!(Request::decode_cfg(Copying(&[2u8, 0u8]), &cfg).is_err());
        let views_req = Request::Views;
        let views_enc = views_req.encode();
        assert_eq!(views_enc.len(), views_req.encode_size());
        assert!(views_enc.len() <= max_size);
        assert_eq!(Request::decode_cfg(views_enc, &cfg).unwrap(), views_req);
        assert!(Request::decode_cfg(Copying(&[3u8, 0u8]), &cfg).is_err());
        assert!(Request::decode_cfg(Copying(&[4u8]), &cfg).is_err());

        // Submit with exact count and fewer tags (for BadTagCount) decode cleanly.
        for count in [0usize, 5, 6] {
            let req = Request::Submit(sample_submission(count, cfg.1));
            let enc = req.encode();
            assert_eq!(enc.len(), req.encode_size());
            assert!(enc.len() <= max_size);
            let dec = Request::decode_cfg(enc.clone(), &cfg).unwrap();
            assert_eq!(dec, req);
            assert_eq!(dec.encode(), enc);
            assert!(Request::decode_cfg(Copying(&enc[..enc.len() - 1]), &cfg).is_err());
        }

        // More than participants tags is rejected on decode.
        let over = Request::Submit(sample_submission(7, cfg.1));
        assert!(Request::decode_cfg(over.encode(), &cfg).is_err());
        assert!(
            Request::decode_cfg(Request::Submit(sample_submission(0, 64)).encode(), &(6, 0))
                .is_err()
        );
    }

    #[test]
    fn response_and_rejection_codec_bounds_and_redacted_debug() {
        let key = TagKey::new([0xab; 32]);
        let online = Response::Online {
            epoch: Epoch::new(u64::MAX),
            key,
        };
        assert!(!format!("{online:?}").contains("171"));
        assert!(format!("{online:?}").contains("redacted"));

        let variants: Vec<(u8, Response)> = vec![
            (
                0,
                Response::Epoch {
                    current: Epoch::new(u64::MAX),
                },
            ),
            (1, online),
            (
                2,
                Response::Unavailable {
                    epoch: Epoch::new(7),
                },
            ),
            (
                3,
                Response::Submitted {
                    digest: Sha256Digest::from([3u8; 32]),
                    result: Ok(()),
                },
            ),
            (
                3,
                Response::Submitted {
                    digest: Sha256Digest::from([4u8; 32]),
                    result: Err(Rejection::AccountMismatch),
                },
            ),
            (
                3,
                Response::Submitted {
                    digest: Sha256Digest::from([4u8; 32]),
                    result: Err(Rejection::BadTagCount),
                },
            ),
            (
                3,
                Response::Submitted {
                    digest: Sha256Digest::from([4u8; 32]),
                    result: Err(Rejection::EpochNotOpen),
                },
            ),
            (
                3,
                Response::Submitted {
                    digest: Sha256Digest::from([4u8; 32]),
                    result: Err(Rejection::BadOwnTag),
                },
            ),
            (
                3,
                Response::Submitted {
                    digest: Sha256Digest::from([4u8; 32]),
                    result: Err(Rejection::PoolFull),
                },
            ),
            (4, Response::Account(None)),
            (
                4,
                Response::Account(Some(AccountState {
                    balance: 123_456,
                    nonce: u64::MAX,
                    bitmap: 0x0102_0304_0506_0708,
                })),
            ),
            (
                5,
                Response::View {
                    view: View::new(u64::MAX),
                },
            ),
        ];

        for (expected_tag, resp) in variants {
            let enc = resp.encode();
            assert_eq!(enc[0], expected_tag);
            assert_eq!(enc.len(), resp.encode_size());
            assert!(enc.len() <= Response::MAX_ENCODE_SIZE);
            let dec = Response::decode(enc.clone()).unwrap();
            assert_eq!(dec.encode(), enc);
            assert!(Response::decode(Copying(&enc[..enc.len() - 1])).is_err());
            let mut trailing = enc.to_vec();
            trailing.push(0);
            assert!(Response::decode(Copying(&trailing)).is_err());
        }

        assert!(matches!(
            Rejection::decode(Copying(&[5u8])),
            Err(Error::InvalidEnum(5))
        ));
        assert!(matches!(
            Response::decode(Copying(&[6u8])),
            Err(Error::InvalidEnum(6))
        ));
        assert!(matches!(
            Response::decode(Copying(&[6u8, 0u8])),
            Err(Error::InvalidEnum(6))
        ));
        let mut bad_sub = vec![3u8];
        bad_sub.extend_from_slice(&[0u8; 32]);
        bad_sub.push(2u8);
        assert!(Response::decode(Copying(&bad_sub)).is_err());
    }
}
