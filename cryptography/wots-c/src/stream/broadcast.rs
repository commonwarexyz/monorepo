use crate::{
    ChainSigner, ChainVerifier, ChainedSignature, Error as WotsError, Label, PublicKey, SEED_LEN,
    Variant, WotsCBlake3W256,
};
use commonware_codec::{Copying, DecodeExt as _, FixedSize, Write as _};
use commonware_runtime::{BufMut, IoBuf, IoBufMut};
use thiserror::Error;
use zeroize::Zeroizing;

/// Errors returned by [`BroadcastSender`] or [`BroadcastReceiver`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BroadcastError {
    /// The underlying 64-bit WOTS+C chain counter has been exhausted.
    #[error("WOTS+C chain counter exhausted")]
    CounterExhausted,
    /// Received buffer is shorter than a chained WOTS+C signature.
    #[error("truncated broadcast frame")]
    Truncated,
    /// WOTS+C signature verification failed for the expected key and counter.
    #[error("broadcast authentication failed")]
    InvalidSignature,
}

impl From<WotsError> for BroadcastError {
    fn from(value: WotsError) -> Self {
        match value {
            WotsError::CounterExhausted => Self::CounterExhausted,
        }
    }
}

/// Zero-copy 1-to-many WOTS+C broadcast sender.
///
/// Because WOTS+C authentication uses no per-peer shared secret, a single signed frame can be
/// produced once as an [`IoBuf`] and cloned zero-copy to an arbitrary number of peers.
///
/// Each chain must use a fresh secret `(seed, label)` pair that is never reused across
/// processes or restarts: signing two different frames at the same counter reveals WOTS+C
/// chain nodes and enables forgery. Callers must distribute the initial anchor
/// `(label, counter, public_key)` over an authenticated channel and deliver frames in gap-free
/// order to receivers.
pub struct BroadcastSender<V: Variant = WotsCBlake3W256> {
    namespace: Vec<u8>,
    chain: ChainSigner<V>,
}

impl<V: Variant> BroadcastSender<V> {
    /// Creates a new broadcast chain at counter `0` with `K_0` and `K_1` precomputed.
    ///
    /// `seed` must be fresh cryptographic randomness unique to this chain instance (never
    /// reused after a crash or restart).
    pub fn new(namespace: &[u8], seed: [u8; SEED_LEN], label: Label) -> Self {
        let seed = Zeroizing::new(seed);
        Self {
            namespace: namespace.to_vec(),
            chain: ChainSigner::new(*seed, label),
        }
    }

    /// Returns the current public key `K_c`.
    ///
    /// Distribute `(label, public_key)` to [`BroadcastReceiver::new`] at counter `0`, or
    /// `(label, counter, public_key)` to [`BroadcastReceiver::from_counter`] for mid-chain
    /// onboarding.
    pub fn public_key(&self) -> PublicKey<V> {
        self.chain.public_key()
    }

    /// Returns the randomizer label bound to this broadcast chain.
    pub const fn label(&self) -> Label {
        self.chain.label()
    }

    /// Returns the next counter that will be signed.
    pub const fn counter(&self) -> u64 {
        self.chain.counter()
    }

    /// Signs `payload` once and returns a shared [`IoBuf`] containing
    /// `ChainedSignature<V> || payload`, ready for zero-copy fan-out via `IoBuf::clone()`.
    pub fn sign(&mut self, payload: &[u8]) -> Result<IoBuf, BroadcastError> {
        let sig = self.chain.sign(&self.namespace, payload)?;
        let mut buf = IoBufMut::with_capacity(ChainedSignature::<V>::SIZE + payload.len());
        sig.write(&mut buf);
        buf.put_slice(payload);
        Ok(buf.freeze())
    }
}

/// Receiver for a [`BroadcastSender`] chain.
///
/// Authenticates frames strictly in counter order from its anchored `(label, counter, key)`.
/// Dropped or reordered frames fail with [`BroadcastError::InvalidSignature`] until the missing
/// counter arrives or the receiver re-anchors via [`Self::from_counter`] from an authenticated
/// checkpoint.
#[derive(Clone, Debug)]
pub struct BroadcastReceiver<V: Variant = WotsCBlake3W256> {
    namespace: Vec<u8>,
    verifier: ChainVerifier<V>,
}

impl<V: Variant> BroadcastReceiver<V> {
    /// Creates a receiver anchored at the sender's `(label, initial_pk)` at counter `0`.
    pub fn new(namespace: &[u8], label: Label, initial_pk: PublicKey<V>) -> Self {
        Self::from_counter(namespace, label, 0, initial_pk)
    }

    /// Creates a receiver anchored at the sender's `(label, counter, expected_pk)` for mid-chain
    /// onboarding.
    pub fn from_counter(
        namespace: &[u8],
        label: Label,
        counter: u64,
        expected_pk: PublicKey<V>,
    ) -> Self {
        Self {
            namespace: namespace.to_vec(),
            verifier: ChainVerifier::from_counter(label, counter, expected_pk),
        }
    }

    /// Returns the next expected counter.
    pub const fn counter(&self) -> u64 {
        self.verifier.counter()
    }

    /// Authenticates `frame` (`ChainedSignature<V> || payload`), advancing the chain state only
    /// on success and returning the authenticated payload slice as a zero-copy [`IoBuf`].
    pub fn open(&mut self, frame: IoBuf) -> Result<IoBuf, BroadcastError> {
        let sig_len = ChainedSignature::<V>::SIZE;
        if frame.len() < sig_len {
            return Err(BroadcastError::Truncated);
        }
        let sig = ChainedSignature::<V>::decode(Copying(&frame.as_ref()[..sig_len]))
            .map_err(|_| BroadcastError::Truncated)?;
        let payload = &frame.as_ref()[sig_len..];
        if !self.verifier.verify(&self.namespace, payload, &sig) {
            return Err(BroadcastError::InvalidSignature);
        }
        Ok(frame.slice(sig_len..))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{WotsCBlake3W16, WotsCSha256W16};

    #[test]
    fn zero_copy_fanout_to_many_receivers() {
        let seed = [0x44u8; SEED_LEN];
        let label = [0x55u8; 16];
        let ns = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_BROADCAST_TEST";

        let mut sender: BroadcastSender = BroadcastSender::new(ns, seed, label);
        let anchor = sender.public_key();
        let mut receivers: Vec<BroadcastReceiver> = (0..16)
            .map(|_| BroadcastReceiver::new(ns, label, anchor.clone()))
            .collect();

        for i in 0..5u64 {
            let payload = format!("block-payload-{i}").into_bytes();
            let frame = sender.sign(&payload).unwrap();
            for rx in &mut receivers {
                let opened = rx.open(frame.clone()).unwrap();
                assert_eq!(opened.as_ref(), payload.as_slice());
                assert_eq!(rx.counter(), i + 1);
            }
        }

        // Tampered payload fails and does not advance receiver state.
        let frame = sender.sign(b"authentic").unwrap();
        let mut bad = frame.as_ref().to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(
            receivers[0].open(IoBuf::from(bad)),
            Err(BroadcastError::InvalidSignature)
        );
        assert_eq!(receivers[0].counter(), 5);

        // Authentic frame still verifies at counter 5.
        let opened = receivers[0].open(frame).unwrap();
        assert_eq!(opened.as_ref(), b"authentic");
    }

    #[test]
    fn supports_other_variants() {
        let mut s1 = BroadcastSender::<WotsCBlake3W16>::new(b"ns", [1; 32], [2; 16]);
        let mut r1 = BroadcastReceiver::<WotsCBlake3W16>::new(b"ns", [2; 16], s1.public_key());
        let f1 = s1.sign(b"w16").unwrap();
        assert_eq!(r1.open(f1).unwrap().as_ref(), b"w16");

        let mut s2 = BroadcastSender::<WotsCSha256W16>::new(b"ns", [3; 32], [4; 16]);
        let mut r2 = BroadcastReceiver::<WotsCSha256W16>::new(b"ns", [4; 16], s2.public_key());
        let f2 = s2.sign(b"sha256").unwrap();
        assert_eq!(r2.open(f2).unwrap().as_ref(), b"sha256");
    }

    #[test]
    fn late_joining_receiver_onboards_from_current_counter() {
        let ns = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_BROADCAST_LATE";
        let mut sender = BroadcastSender::<WotsCBlake3W16>::new(ns, [0x77; SEED_LEN], [0x88; 16]);

        let early_frame = sender.sign(b"before-join-0").unwrap();
        let _ = sender.sign(b"before-join-1").unwrap();
        assert_eq!(sender.counter(), 2);

        let mut late = BroadcastReceiver::<WotsCBlake3W16>::from_counter(
            ns,
            sender.label(),
            sender.counter(),
            sender.public_key(),
        );
        assert_eq!(late.counter(), 2);

        // Earlier frames cannot verify against the later counter and key.
        assert_eq!(
            late.open(early_frame),
            Err(BroadcastError::InvalidSignature)
        );
        assert_eq!(late.counter(), 2);

        let f2 = sender.sign(b"after-join-2").unwrap();
        let f3 = sender.sign(b"after-join-3").unwrap();
        assert_eq!(late.open(f2).unwrap().as_ref(), b"after-join-2");
        assert_eq!(late.open(f3).unwrap().as_ref(), b"after-join-3");
        assert_eq!(late.counter(), 4);
    }
}
