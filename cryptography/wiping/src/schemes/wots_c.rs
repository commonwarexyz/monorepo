//! Cases for WOTS+C.

use super::support::{MESSAGE, NAMESPACE, Operation, seed};
use crate::{
    cases::Case,
    owners::{Cases, drops, moves},
    scan::{Public, Secret, UNTOUCHED, here, mark, read},
};
use bytes::Bytes;
use commonware_cryptography::{
    Signer as _,
    certificate::{StatefulSigner as _, Subject},
    ed25519, sha256,
};
use commonware_cryptography_wots_c::{
    self as wots_c, ChainSigner, PreparedKey, TreeLayout, WotsC,
    consensus::{EpochConfig, EpochRoots, EpochTree, SlotSigner},
};
use commonware_parallel::{Rayon, Sequential, mocks::Explorer, rayon::ThreadPoolBuilder};
use commonware_utils::{N3f1, NZUsize, ordered::BiMap};
use std::sync::{Arc, mpsc};
use zeroize::Zeroizing;

const LABEL: wots_c::Label = [3; 16];

fn prepared<V: wots_c::Variant>(secret: &Secret) -> PreparedKey<V> {
    PreparedKey::generate(seed(secret), LABEL, 0)
}

fn chain<V: wots_c::Variant>(secret: &Secret) -> ChainSigner<V> {
    ChainSigner::new(seed(secret), LABEL)
}

/// Returns whether a refill derives two keys at once, which needs 16 chains of 16-byte nodes.
const fn paired<V: wots_c::Variant>() -> bool {
    V::N == 16 && V::L == 16
}

/// Returns the first `count` public keys.
fn public_keys<V: wots_c::Variant>(secret: &Secret, count: u64) -> Vec<Vec<u8>> {
    let key = |slot| PreparedKey::<V>::public_key_only(seed(secret), LABEL, slot).to_vec();
    (0..count).map(key).collect()
}

/// Returns the public keys that exist after the first refill of a chain.
fn refilled_keys<V: wots_c::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    public_keys::<V>(secret, if paired::<V>() { 4 } else { 3 })
}

/// Returns the first public key and a signature by it.
fn signature<V: wots_c::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let mut public = public_keys::<V>(secret, 1);
    public.push(prepared::<V>(secret).sign(NAMESPACE, MESSAGE).to_vec());
    public
}

/// Returns the first two public keys, the first chained signature and the digest that it covers.
fn chained_signature<V: wots_c::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let mut public = public_keys::<V>(secret, 2);
    let next = PreparedKey::<V>::public_key_only(seed(secret), LABEL, 1);
    public.push(wots_c::fuzz::bare::chained_digest(&next, NAMESPACE, MESSAGE).to_vec());
    let chained = chain::<V>(secret).sign(NAMESPACE, MESSAGE).unwrap();
    public.push(chained.to_vec());
    public
}

/// Adds the keys of the refill that follows the first chained signature.
fn refilled_signature<V: wots_c::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let mut public = chained_signature::<V>(secret);
    public.extend(refilled_keys::<V>(secret));
    public
}

/// Returns the public keys that exist by the second chained signature, that signature and the
/// digest that it covers.
fn second_chained_signature<V: wots_c::Variant>(secret: &Secret) -> Vec<Vec<u8>> {
    let mut public = refilled_keys::<V>(secret);
    let next = PreparedKey::<V>::public_key_only(seed(secret), LABEL, 2);
    public.push(wots_c::fuzz::bare::chained_digest(&next, NAMESPACE, MESSAGE).to_vec());
    let mut signer = signed_once::<V>(secret);
    public.push(signer.sign(NAMESPACE, MESSAGE).unwrap().to_vec());
    public
}

/// Returns a signer that made one signature and has not derived the next key.
fn deferred_once<V: wots_c::Variant>(secret: &Secret) -> ChainSigner<V> {
    let mut signer = chain(secret);
    signer.sign_deferred(NAMESPACE, MESSAGE).unwrap();
    signer
}

fn signed_once<V: wots_c::Variant>(secret: &Secret) -> ChainSigner<V> {
    let mut signer = chain(secret);
    signer.sign(NAMESPACE, MESSAGE).unwrap();
    signer
}

/// Returns the calls that derive keys.
fn keys<V: wots_c::Variant>(subject: &'static str) -> Vec<Case> {
    use wots_c::fuzz::bare::{self, consensus};

    let [derive, _] = bare::stacks::<V>();
    let first = Public::new(|secret| public_keys::<V>(secret, 1));
    let tree = Public::new(tree_nodes::<V, Epoch>);
    vec![
        Operation {
            call: "generate",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| PreparedKey::<V>::generate(seed, LABEL, 0),
            bare: |seed| bare::generate::<V>(seed, LABEL, 0),
            public: first.clone(),
        }
        .case(subject),
        Operation {
            call: "public_key_only",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| PreparedKey::<V>::public_key_only(seed, LABEL, 0),
            bare: |seed| bare::public_key_only::<V>(seed, LABEL, 0),
            public: first,
        }
        .case(subject),
        Operation {
            call: "chain new",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| ChainSigner::<V>::new(seed, LABEL),
            bare: |seed| bare::chain::<V>(seed, LABEL),
            public: Public::new(|secret| public_keys::<V>(secret, 2)),
        }
        .case(subject),
        Operation {
            call: "epoch build",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| drop(EpochTree::<V, Epoch>::build(seed, LABEL)),
            bare: |seed| consensus::build_prefix::<V, Epoch>(seed, LABEL, 2),
            public: tree.clone(),
        }
        .case(subject),
        Operation {
            call: "epoch build_prefix",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| {
                drop(EpochTree::<V, Epoch>::build_prefix(
                    seed,
                    LABEL,
                    2,
                    &Sequential,
                ));
            },
            bare: |seed| consensus::build_prefix::<V, Epoch>(seed, LABEL, 2),
            public: tree.clone(),
        }
        .case(subject),
        Operation {
            call: "epoch from_roots",
            scrub: ("DERIVE", derive),
            setup: |secret| {
                (
                    Zeroizing::new(*seed(secret)),
                    Some(tree_of::<V, Epoch>(secret).roots()),
                )
            },
            scrubbed: |(seed, roots)| {
                assert!(EpochTree::from_roots(seed, roots.take().unwrap()).is_some());
            },
            bare: |(seed, _)| consensus::from_roots::<V, Epoch>(seed, LABEL),
            public: tree.clone(),
        }
        .case(subject),
        Operation {
            call: "epoch prepare_next_subtree",
            scrub: ("DERIVE", derive),
            setup: registered::<V>,
            scrubbed: |scheme| assert_eq!(scheme.prepare_next_subtree(2), 2),
            bare: |scheme| assert_eq!(consensus::prepare_next_subtree(&scheme.generic, 2), 2),
            public: tree,
        }
        .case(subject),
    ]
}

/// Returns the calls that sign, and the one that needs a signature first.
fn signing<V: wots_c::Variant>(subject: &'static str) -> Vec<Case> {
    use wots_c::fuzz::bare::{self, consensus};

    let [derive, sign] = bare::stacks::<V>();
    let signature = Public::new(signature::<V>);
    let mut cases = vec![
        Operation {
            call: "sign",
            scrub: ("SIGN", sign),
            setup: |secret| Some(prepared::<V>(secret)),
            scrubbed: |key| key.take().unwrap().sign(NAMESPACE, MESSAGE),
            bare: |key| bare::sign(key.take().unwrap(), NAMESPACE, MESSAGE),
            public: signature.clone(),
        }
        .case(subject),
        Operation {
            call: "sign_stateless",
            scrub: ("DERIVE", derive),
            setup: |secret| Zeroizing::new(*seed(secret)),
            scrubbed: |seed| PreparedKey::<V>::sign_stateless(seed, LABEL, 0, NAMESPACE, MESSAGE),
            bare: |seed| bare::sign_stateless::<V>(seed, LABEL, 0, NAMESPACE, MESSAGE),
            public: signature,
        }
        .case(subject),
        Operation {
            call: "chain prepare_next",
            scrub: ("DERIVE", derive),
            setup: deferred_once::<V>,
            scrubbed: ChainSigner::prepare_next,
            bare: bare::prepare_next,
            public: Public::new(refilled_keys::<V>),
        }
        .case(subject),
        Operation {
            call: "chain sign_deferred",
            scrub: ("SIGN", sign),
            setup: chain::<V>,
            scrubbed: |signer| signer.sign_deferred(NAMESPACE, MESSAGE),
            bare: |signer| Ok(bare::sign_deferred(signer, NAMESPACE, MESSAGE)),
            public: Public::new(chained_signature::<V>),
        }
        .case(subject),
        // The signer has no next key, so this refills under one scrub and signs under another.
        Operation {
            call: "chain sign_deferred, no key left",
            scrub: ("SIGN", sign),
            setup: deferred_once::<V>,
            scrubbed: |signer| signer.sign_deferred(NAMESPACE, MESSAGE),
            bare: |signer| {
                bare::prepare_next(signer);
                Ok(bare::sign_deferred(signer, NAMESPACE, MESSAGE))
            },
            public: Public::new(second_chained_signature::<V>),
        }
        .case_after(subject, ("DERIVE", derive)),
        // The signer has one more key, so this also derives the next ones.
        Operation {
            call: "chain sign",
            scrub: ("DERIVE", derive),
            setup: chain::<V>,
            scrubbed: |signer| signer.sign(NAMESPACE, MESSAGE),
            bare: |signer| Ok(bare::sign_record(signer, NAMESPACE, MESSAGE)),
            public: Public::new(refilled_signature::<V>),
        }
        .case(subject),
        // The last slot belongs to the subtree that the signer has not built yet.
        Operation {
            call: "epoch sign, given slot",
            scrub: ("DERIVE", derive),
            setup: assigned::<V>,
            scrubbed: |signer| signer.sign(3, Vote),
            bare: |signer| consensus::sign(signer, 3, Vote),
            public: Public::new(|secret| {
                let mut public = tree_nodes::<V, Epoch>(secret);
                let vote = assigned::<V>(secret).sign(3, Vote).unwrap();
                public.push(vote.signature.to_vec());
                public
            }),
        }
        .case(subject),
        Operation {
            call: "epoch sign, next slot",
            scrub: ("DERIVE", derive),
            setup: registered::<V>,
            scrubbed: |scheme| {
                let attestation = scheme.sign_after::<sha256::Digest>(Vote, 0);
                attestation.map(|attestation| attestation.signature.get().unwrap().clone())
            },
            bare: |scheme| consensus::sign_next(&scheme.generic, Vote),
            public: Public::new(|secret| {
                let mut public = tree_nodes::<V, Epoch>(secret);
                let vote = assigned::<V>(secret).sign(0, Vote).unwrap();
                public.push(vote.signature.to_vec());
                public
            }),
        }
        .case(subject),
    ];

    // The refill of the first signature left one of its two keys, so the second derives nothing.
    if paired::<V>() {
        cases.push(
            Operation {
                call: "chain sign, key left",
                scrub: ("SIGN", sign),
                setup: signed_once::<V>,
                scrubbed: |signer| signer.sign(NAMESPACE, MESSAGE),
                bare: |signer| Ok(bare::sign_deferred(signer, NAMESPACE, MESSAGE)),
                public: Public::new(second_chained_signature::<V>),
            }
            .case(subject),
        );
    }
    cases
}

/// Two subtrees of two keys, so that public keys and roots are the only nodes.
type Epoch = TreeLayout<2, 1>;

type Identity = ed25519::PublicKey;
type Assigned<V> = SlotSigner<Identity, V, Epoch, Vec<u8>>;

#[derive(Clone, Copy, Debug)]
pub struct Vote;

impl Subject for Vote {
    type Namespace = Vec<u8>;

    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        derived
    }

    fn message(&self) -> Bytes {
        Bytes::from_static(MESSAGE)
    }
}

wots_c::impl_certificate_wots_c!(Vote, Vec<u8>, N3f1);

fn tree_of<V: wots_c::Variant, E: EpochConfig>(secret: &Secret) -> EpochTree<V, E> {
    EpochTree::build(seed(secret), LABEL)
}

/// Returns the leaves and the roots of a tree whose subtrees have two leaves.
fn tree_nodes<V: wots_c::Variant, E: EpochConfig>(secret: &Secret) -> Vec<Vec<u8>> {
    let mut public = public_keys::<V>(secret, 4);
    let roots = tree_of::<V, E>(secret).roots();
    public.extend(roots.roots().iter().map(|root| root.to_vec()));
    public
}

fn participants<V: wots_c::Variant>(
    tree: &EpochTree<V, Epoch>,
) -> BiMap<Identity, EpochRoots<V, Epoch>> {
    let identity = ed25519::PrivateKey::from_seed(0).public_key();
    BiMap::try_from([(identity, tree.roots())]).unwrap()
}

fn assigned<V: wots_c::Variant>(secret: &Secret) -> Assigned<V> {
    let tree = tree_of(secret);
    SlotSigner::new(NAMESPACE, &participants(&tree), tree).unwrap()
}

fn registered<V: wots_c::Variant>(secret: &Secret) -> Scheme<Identity, V, Epoch> {
    let tree = tree_of(secret);
    Scheme::signer(NAMESPACE, participants(&tree), tree).unwrap()
}

/// Adds the cases that move and drop every type that holds a secret.
fn owner<V: wots_c::Variant>(cases: &mut Cases, subject: &'static str) {
    /// Adds the cases of the type that `make` returns.
    fn add<T: 'static>(
        cases: &mut Cases,
        name: String,
        make: fn(&Secret) -> T,
        public: Arc<Public>,
    ) {
        let moved = moves(name.clone(), move |secret| {
            let secret = Box::new(Zeroizing::new(*secret));
            move || make(&secret)
        });
        cases.moves.push(moved.with_public(&public));
        cases.drops.push(drops(name, make).with_public(&public));
    }

    let tree = Public::new(tree_nodes::<V, Epoch>);
    add(
        cases,
        format!("{subject} PreparedKey"),
        prepared::<V>,
        Public::new(|secret| public_keys::<V>(secret, 1)),
    );
    // The signature leaves used tables behind and, with 16 chains, one more key.
    add(
        cases,
        format!("{subject} ChainSigner"),
        signed_once::<V>,
        Public::new(refilled_signature::<V>),
    );
    add(
        cases,
        format!("{subject} EpochTree"),
        tree_of::<V, Epoch>,
        tree.clone(),
    );
    add(
        cases,
        format!("{subject} SlotSigner"),
        assigned::<V>,
        tree.clone(),
    );
    add(cases, format!("{subject} Generic"), registered::<V>, tree);
}

/// Returns the cases that move and drop the keys of WOTS+C.
pub fn owners() -> Cases {
    let mut cases = Cases::default();
    owner::<WotsC<wots_c::Blake3, wots_c::W16>>(&mut cases, "wots-c Blake3 W16");
    owner::<WotsC<wots_c::Sha256, wots_c::W16>>(&mut cases, "wots-c Sha256 W16");
    owner::<WotsC<wots_c::Sha3, wots_c::W16>>(&mut cases, "wots-c Sha3 W16");
    owner::<WotsC<wots_c::Blake3, wots_c::W256>>(&mut cases, "wots-c Blake3 W256");
    cases
}

/// Builds a tree and returns the stack of the other thread.
type Spreading = Box<dyn Fn(&Secret) -> Vec<u8>>;

/// What a tree leaves on the stack of another thread that builds its subtrees.
pub struct Spread {
    pub name: String,
    pub build: Spreading,
    pub public: Arc<Public>,
}

/// Returns trees that build every subtree after the first on the worker of a pool.
///
/// The pool has one worker, so a subtree uses the same part of the stack in every run. A later
/// subtree can clear what an earlier one left, so each subtree is the last one of some tree:
///
/// ```text
///     active roots   on the caller   on the worker, in order
///     2              0               1
///     3              0               1 2
///     4              0               1 2 3
/// ```
pub fn workers() -> Vec<Spread> {
    /// Stack of the worker that a scan reads, which covers the pool and a key derivation.
    const WINDOW: usize = 128 << 10;

    type Tree<V> = EpochTree<V, TreeLayout<4, 1>>;
    type Build<V> = fn(&[u8; 32], &Explorer) -> Tree<V>;

    fn run<V: wots_c::Variant>(secret: &Secret, build: Build<V>) -> Vec<u8> {
        // The worker marks its stack before it takes a job.
        let (started, top) = mpsc::channel();
        let pool = ThreadPoolBuilder::new(NZUsize!(1))
            .stack_size(4 << 20)
            .start_handler(move |_| {
                mark();
                started.send(here()).unwrap();
            })
            .build()
            .unwrap();

        // The explorer sends every subtree to the pool, which an adaptive strategy may not.
        let strategy = Rayon::with_pool(Arc::new(pool)).with_parallelism(NZUsize!(4));
        drop(build(seed(secret), &Explorer::parallel(&strategy)));

        // The worker outlives the scan, and its idle frames lie above those of a derivation.
        let left = read(top.recv().unwrap() - WINDOW, WINDOW).unwrap();
        let [derive, _] = wots_c::fuzz::bare::stacks::<V>();
        let deepest = left.iter().position(|&byte| byte != UNTOUCHED).unwrap();
        assert!(deepest > 0, "a subtree reaches the end of the window");
        assert!(
            WINDOW - deepest > derive.size(),
            "no subtree cleared its stack on the worker"
        );
        left
    }

    fn spread<V: wots_c::Variant>(subject: &'static str) -> [Spread; 4] {
        let public = Public::new(|secret| {
            let mut public = public_keys::<V>(secret, 8);
            let roots = tree_of::<V, TreeLayout<4, 1>>(secret).roots();
            public.extend(roots.roots().iter().map(|root| root.to_vec()));
            public
        });
        let builds: [(_, Build<V>); 4] = [
            ("all roots", |seed, on| {
                Tree::build_parallel(seed, LABEL, on)
            }),
            ("2 roots", |seed, on| Tree::build_prefix(seed, LABEL, 2, on)),
            ("3 roots", |seed, on| Tree::build_prefix(seed, LABEL, 3, on)),
            ("4 roots", |seed, on| Tree::build_prefix(seed, LABEL, 4, on)),
        ];
        builds.map(|(roots, build)| Spread {
            name: format!("{subject}, {roots}"),
            build: Box::new(move |secret| run(secret, build)),
            public: public.clone(),
        })
    }

    [
        spread::<WotsC<wots_c::Blake3, wots_c::W16>>("blake3 W16"),
        spread::<WotsC<wots_c::Sha256, wots_c::W16>>("sha256 W16"),
        spread::<WotsC<wots_c::Sha3, wots_c::W16>>("sha3 W16"),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Adds the cases that each function returns for a hash family and a profile.
macro_rules! variants {
    ($($family:ident $profile:ident: $($cases:ident)*;)*) => {{
        let mut cases = Vec::new();
        $($(
            cases.extend($cases::<WotsC<wots_c::$family, wots_c::$profile>>(
                concat!("wots-c ", stringify!($family), " ", stringify!($profile)),
            ));
        )*)*
        cases
    }};
}

/// Returns the calls of the profile with the shortest chains and, for the fastest hash family, of
/// one with long chains.
pub fn cases() -> Vec<Case> {
    variants!(
        Blake3 W16: keys signing;
        Sha256 W16: keys signing;
        Sha3 W16: keys signing;
        Blake3 W256: keys signing;
    )
}

/// Returns the key derivations of the other hash families for long chains. Each family sizes its
/// own scrubs, so each needs them on every processor.
pub fn long_chains() -> Vec<Case> {
    variants!(
        Sha256 W256: keys;
        Sha3 W256: keys;
    )
}

/// Returns the calls that [cases] and [long_chains] do not cover.
///
/// They are slow under emulation. Signing with the profiles from `W512` on searches for a salt
/// for up to 40 ms. The family changes only the hash there, so only the fastest one signs.
pub fn profiles() -> Vec<Case> {
    variants!(
        Sha256 W256: signing;
        Sha3 W256: signing;
        Blake3 W256Balanced: keys signing;
        Sha256 W256Balanced: keys signing;
        Sha3 W256Balanced: keys signing;
        Blake3 W256_192: keys signing;
        Sha256 W256_192: keys signing;
        Sha3 W256_192: keys signing;
        Blake3 W256_256: keys signing;
        Sha256 W256_256: keys signing;
        Sha3 W256_256: keys signing;
        Blake3 W512: keys signing;
        Sha256 W512: keys;
        Sha3 W512: keys;
        Blake3 W1024: keys signing;
        Sha256 W1024: keys;
        Sha3 W1024: keys;
        Blake3 W2048: keys signing;
        Sha256 W2048: keys;
        Sha3 W2048: keys;
    )
}
