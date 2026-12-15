#![no_main]

//! Runs one key exchange of one parameter set on the public API of
//! `commonware-cryptography-ml-kem`, on aws-lc (the variants at the crate root) and on the
//! implementation of the crate (the variants in `native`), and checks that:
//! - from the same seeds both derive the same encapsulation key, ciphertext and shared secret,
//!   and decapsulation recovers that secret;
//! - a changed ciphertext is rejected implicitly: both give `SHAKE256(z || c)` (FIPS 203,
//!   `ML-KEM.Decaps_internal`), computed here from the key generation seed, and it is not the
//!   secret of the unchanged ciphertext;
//! - an encapsulation key with one coefficient set to a drawn value is rejected exactly when
//!   the value is not below the modulus (the modulus check of FIPS 203), and both agree on an
//!   accepted one.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Copying, DecodeExt as _};
use commonware_cryptography::Secret;
use commonware_cryptography_ml_kem::{
    Ciphertext, EncapsulationKey, MlKem512, MlKem768, MlKem1024, Variant, native,
};
use commonware_utils::{Entropy, FuzzRng};
use libfuzzer_sys::fuzz_target;
use rand_core::Rng as _;
use sha3::{
    Shake256,
    digest::{ExtendableOutput as _, Update as _, XofReader as _},
};

/// The modulus `q` of FIPS 203.
const Q: u16 = 3329;

/// Each encoded coefficient takes 12 bits, so it holds values up to this bound.
const COEFFICIENT_BOUND: u16 = 1 << 12;

/// Bytes of `rho` at the end of an encapsulation key, after the coefficients.
const RHO_LEN: usize = 32;

/// Length of the key generation seed `d || z`, and of the bytes that `FuzzRng` draws it from.
const KEY_SEED_LEN: usize = 64;

/// Bytes of `d` before `z` in the key generation seed.
const D_LEN: usize = 32;
const ENCAPSULATION_SEED_LEN: usize = 32;

const SHARED_SECRET_LEN: usize = 32;

#[derive(Clone, Copy, Debug)]
enum ParameterSet {
    MlKem512,
    MlKem768,
    MlKem1024,
}

/// Flips at least one bit of the byte at `index` (modulo the length).
#[derive(Arbitrary, Clone, Copy, Debug)]
struct Flip {
    index: u16,
    mask: u8,
}

impl Flip {
    fn apply(&self, bytes: &mut [u8]) {
        let at = usize::from(self.index) % bytes.len();
        bytes[at] ^= self.mask.max(1);
    }
}

#[derive(Debug)]
struct FuzzInput {
    parameter_set: ParameterSet,
    ciphertext_flip: Flip,
    /// Index of the changed coefficient of the encapsulation key, modulo their number.
    coefficient: u16,
    /// The changed coefficient is `(q + value) mod 2^12`, so the zero draw is the first value
    /// the modulus check rejects.
    value: u16,
    key_seed: [u8; KEY_SEED_LEN],
    encapsulation_seed: [u8; ENCAPSULATION_SEED_LEN],
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let parameter_set = match u.int_in_range(0..=2u8)? {
            0 => ParameterSet::MlKem512,
            1 => ParameterSet::MlKem768,
            _ => ParameterSet::MlKem1024,
        };
        // The seeds come from the rest of the input, after the small fields, so that short
        // inputs vary both.
        let ciphertext_flip = u.arbitrary()?;
        let coefficient = u.arbitrary()?;
        let value = u.int_in_range(0..=COEFFICIENT_BOUND - 1)?;
        let mut rng = FuzzRng::from(Entropy::arbitrary(u)?);
        let mut key_seed = [0u8; KEY_SEED_LEN];
        rng.fill_bytes(&mut key_seed);
        let mut encapsulation_seed = [0u8; ENCAPSULATION_SEED_LEN];
        rng.fill_bytes(&mut encapsulation_seed);
        Ok(Self {
            parameter_set,
            ciphertext_flip,
            coefficient,
            value,
            key_seed,
            encapsulation_seed,
        })
    }
}

fn expose(secret: Secret<[u8; SHARED_SECRET_LEN]>) -> [u8; SHARED_SECRET_LEN] {
    secret.expose(|secret| *secret)
}

/// The secret of FIPS 203 implicit rejection, `J(z || c)` = SHAKE256 of `z` and the
/// ciphertext `c`, where `z` is the end of the key generation seed that `rng` draws.
fn rejection_secret(mut rng: FuzzRng, ciphertext: &[u8]) -> [u8; SHARED_SECRET_LEN] {
    let mut seed = [0u8; KEY_SEED_LEN];
    rng.fill_bytes(&mut seed);
    let mut shake = Shake256::default();
    shake.update(&seed[D_LEN..]);
    shake.update(ciphertext);
    let mut secret = [0u8; SHARED_SECRET_LEN];
    shake.finalize_xof().read(&mut secret);
    secret
}

/// Sets coefficient `index` (modulo the number of coefficients) of the encoded encapsulation
/// key `ek` to `value`, and returns the index it set.
fn set_coefficient(ek: &mut [u8], index: u16, value: u16) -> usize {
    let coefficients = (ek.len() - RHO_LEN) * 8 / 12;
    let index = usize::from(index) % coefficients;
    // Two coefficients `a` and `b` take three bytes: `a` in the first byte and the low half of
    // the second, `b` in the high half of the second byte and the third.
    let at = index / 2 * 3;
    let [low, high] = value.to_le_bytes();
    if index.is_multiple_of(2) {
        ek[at] = low;
        ek[at + 1] = (ek[at + 1] & 0xf0) | high;
    } else {
        ek[at + 1] = (ek[at + 1] & 0x0f) | (low << 4);
        ek[at + 2] = (value >> 4) as u8;
    }
    index
}

/// Checks the variant `A` of aws-lc against the variant `N` of the implementation of the crate,
/// both of one parameter set.
fn check<A: Variant, N: Variant>(input: &FuzzInput) {
    let key_rng = || FuzzRng::new(input.key_seed.to_vec());
    let encapsulation_rng = || FuzzRng::new(input.encapsulation_seed.to_vec());

    let (dk_a, ek_a) = A::generate(key_rng());
    let (dk_n, ek_n) = N::generate(key_rng());
    assert_eq!(
        ek_a.as_ref(),
        ek_n.as_ref(),
        "backends derive different encapsulation keys from one seed"
    );

    let (ct_a, secret_a) =
        A::encapsulate(encapsulation_rng(), &ek_a).expect("aws-lc rejects its own key");
    let (ct_n, secret_n) =
        N::encapsulate(encapsulation_rng(), &ek_n).expect("native rejects its own key");
    let secret = expose(secret_a);
    assert_eq!(
        ct_a.as_ref(),
        ct_n.as_ref(),
        "backends encapsulate to different ciphertexts from one seed"
    );
    assert_eq!(
        secret,
        expose(secret_n),
        "backends encapsulate different secrets from one seed"
    );
    assert_eq!(A::decapsulate(dk_a, &ct_a).map(expose), Some(secret));
    assert_eq!(N::decapsulate(dk_n, &ct_n).map(expose), Some(secret));

    // A decapsulation key decapsulates one ciphertext, so the changed ciphertext needs the
    // keys again. Generation from the same seed must give the same key pair: the same
    // encapsulation key, and a decapsulation key that recovers the honest secret.
    let regenerate = || {
        let (dk_a, again_a) = A::generate(key_rng());
        let (dk_n, again_n) = N::generate(key_rng());
        assert_eq!(
            again_a.as_ref(),
            ek_a.as_ref(),
            "aws-lc key generation is not deterministic"
        );
        assert_eq!(
            again_n.as_ref(),
            ek_n.as_ref(),
            "native key generation is not deterministic"
        );
        (dk_a, dk_n)
    };
    let (dk_a, dk_n) = regenerate();
    assert_eq!(A::decapsulate(dk_a, &ct_a).map(expose), Some(secret));
    assert_eq!(N::decapsulate(dk_n, &ct_n).map(expose), Some(secret));
    let mut changed = ct_a.as_ref().to_vec();
    input.ciphertext_flip.apply(&mut changed);
    let (dk_a, dk_n) = regenerate();
    let ct_a = Ciphertext::<A>::decode(Copying(&changed)).expect("a ciphertext of its size");
    let ct_n = Ciphertext::<N>::decode(Copying(&changed)).expect("a ciphertext of its size");
    let rejected = rejection_secret(key_rng(), &changed);
    assert_eq!(
        A::decapsulate(dk_a, &ct_a).map(expose),
        Some(rejected),
        "aws-lc does not reject a changed ciphertext with J(z || c)"
    );
    assert_eq!(
        N::decapsulate(dk_n, &ct_n).map(expose),
        Some(rejected),
        "native does not reject a changed ciphertext with J(z || c)"
    );
    assert_ne!(
        rejected, secret,
        "a changed ciphertext decapsulates to the secret of the unchanged one"
    );

    let mut ek = ek_a.as_ref().to_vec();
    let value = (Q + input.value) % COEFFICIENT_BOUND;
    let index = set_coefficient(&mut ek, input.coefficient, value);
    let ek_a = EncapsulationKey::<A>::decode(Copying(&ek)).expect("a key of its size");
    let ek_n = EncapsulationKey::<N>::decode(Copying(&ek)).expect("a key of its size");
    let accepted_a = A::encapsulate(encapsulation_rng(), &ek_a);
    let accepted_n = N::encapsulate(encapsulation_rng(), &ek_n);
    let canonical = value < Q;
    assert_eq!(
        accepted_a.is_some(),
        canonical,
        "aws-lc modulus check of coefficient {index} = {value}"
    );
    assert_eq!(
        accepted_n.is_some(),
        canonical,
        "native modulus check of coefficient {index} = {value}"
    );
    if let (Some((ct_a, secret_a)), Some((ct_n, secret_n))) = (accepted_a, accepted_n) {
        assert_eq!(ct_a.as_ref(), ct_n.as_ref());
        assert_eq!(expose(secret_a), expose(secret_n));
    }
}

fn fuzz(input: FuzzInput) {
    match input.parameter_set {
        ParameterSet::MlKem512 => check::<MlKem512, native::MlKem512>(&input),
        ParameterSet::MlKem768 => check::<MlKem768, native::MlKem768>(&input),
        ParameterSet::MlKem1024 => check::<MlKem1024, native::MlKem1024>(&input),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
