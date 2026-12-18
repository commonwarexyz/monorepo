use commonware_allocator::mimalloc;
use commonware_bench::Inputs;
use commonware_cryptography::Signer as _;
use commonware_cryptography_slh_dsa::{
    PrivateKey, PublicKey, Signature, Variant,
    distributed::{self, Assignment, Header},
};
use commonware_math::algebra::Random as _;
use commonware_utils::TestRng;
use criterion::criterion_main;

mod split;
mod verify;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_SLH_DSA_DISTRIBUTED_BENCH";

/// Committees `(n, t)` with `t = n - 2f` for `n = 5f + 1` and `n = 3f + 1`.
fn committees() -> &'static [(usize, usize)] {
    match Inputs::current() {
        Inputs::Smoke => &[(16, 10)],
        Inputs::Standard | Inputs::Full => &[(256, 154), (256, 86)],
    }
}

/// Whether to measure a variant. Smoke runs build only one.
fn enabled(variant: &str) -> bool {
    Inputs::current() != Inputs::Smoke || variant == "sha2_128f"
}

/// One key and signatures on distinct 32-byte messages. Verification time depends on the
/// message through the WOTS+ digits, so each benchmark iterates over all signatures.
struct Fixture<V: Variant> {
    public_key: PublicKey<V>,
    messages: Vec<[u8; 32]>,
    signatures: Vec<Signature<V>>,
}

impl<V: Variant> Fixture<V> {
    fn new() -> Self {
        let count = match Inputs::current() {
            Inputs::Smoke => 1,
            Inputs::Standard => 8,
            Inputs::Full => 32,
        };
        let signer = PrivateKey::<V>::random(TestRng::new(0));
        let messages: Vec<[u8; 32]> = (0..count as u8).map(|i| [i; 32]).collect();
        let signatures = messages.iter().map(|m| signer.sign(NAMESPACE, m)).collect();
        Self {
            public_key: signer.public_key(),
            messages,
            signatures,
        }
    }

    const fn len(&self) -> usize {
        self.signatures.len()
    }

    /// Splits every signature under `assignment`.
    fn split(&self, assignment: &Assignment<V>) -> Vec<(Header<V>, Vec<Vec<u8>>)> {
        self.messages
            .iter()
            .zip(&self.signatures)
            .map(|(m, s)| {
                distributed::split(&self.public_key, NAMESPACE, m, s, assignment).unwrap()
            })
            .collect()
    }

    /// Verifier `i` checks its component of every split signature.
    fn verify(
        &self,
        assignment: &Assignment<V>,
        splits: &[(Header<V>, Vec<Vec<u8>>)],
        i: usize,
    ) -> bool {
        self.messages
            .iter()
            .zip(splits)
            .all(|(m, (header, components))| {
                distributed::verify(
                    &self.public_key,
                    NAMESPACE,
                    m,
                    assignment,
                    i,
                    header,
                    &components[i],
                )
            })
    }
}

/// Calls `$f::<V>(name, c)` for every SLH-DSA variant.
macro_rules! for_each_variant {
    ($f:ident, $c:expr) => {{
        use commonware_cryptography_slh_dsa::*;
        $f::<SlhDsaSha2_128s>("sha2_128s", $c);
        $f::<SlhDsaSha2_128f>("sha2_128f", $c);
        $f::<SlhDsaSha2_192s>("sha2_192s", $c);
        $f::<SlhDsaSha2_192f>("sha2_192f", $c);
        $f::<SlhDsaSha2_256s>("sha2_256s", $c);
        $f::<SlhDsaSha2_256f>("sha2_256f", $c);
        $f::<SlhDsaShake128s>("shake_128s", $c);
        $f::<SlhDsaShake128f>("shake_128f", $c);
        $f::<SlhDsaShake192s>("shake_192s", $c);
        $f::<SlhDsaShake192f>("shake_192f", $c);
        $f::<SlhDsaShake256s>("shake_256s", $c);
        $f::<SlhDsaShake256f>("shake_256f", $c);
        $f::<SlhDsaBlake3_128s>("blake3_128s", $c);
        $f::<SlhDsaBlake3_128f>("blake3_128f", $c);
        $f::<SlhDsaBlake3_192s>("blake3_192s", $c);
        $f::<SlhDsaBlake3_192f>("blake3_192f", $c);
        $f::<SlhDsaBlake3_256s>("blake3_256s", $c);
        $f::<SlhDsaBlake3_256f>("blake3_256f", $c);
    }};
}
pub(crate) use for_each_variant;

criterion_main!(verify::benches, split::benches);
