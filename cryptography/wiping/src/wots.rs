//! Checks one-time keys, chains and epoch trees of WOTS+C. The cases in `src/handshake.rs` cover a
//! connection that signs its records with a chain.
//!
//! The working values of an operation live on the stack, where these cases do not see them. The
//! unit tests of the crate check those. Every case builds its trees on its own thread.

use crate::{
    handshake::{clear_stack, dependent, on_clear_stack, relocate},
    residue::{Residue, SECRETS, Seed},
};
use bytes::Bytes;
use commonware_codec::Encode;
use commonware_cryptography::{Signer as _, certificate::Subject, ed25519};
use commonware_cryptography_wots_c::{
    ChainSigner, ChainedSignature, PreparedKey, Signature, TreeLayout, Variant, WotsCBlake3_256,
    WotsCBlake3W16, WotsCBlake3W256, WotsCSha3_256, WotsCSha3W16, WotsCSha3W256, WotsCSha256_256,
    WotsCSha256W16, WotsCSha256W256,
    consensus::{EpochRoots, EpochTree, Generic, SlotSigner, VoteSignature},
};
use commonware_parallel::Sequential;
use commonware_utils::{NZUsize, ordered::Map};
use rand_core::Rng as _;
use std::{any::type_name, fmt::Debug, hint::black_box};
use zeroize::Zeroizing;

const NAMESPACE: &[u8] = b"wiping";
const MESSAGE: &[u8] = b"message";
const LABEL: [u8; 16] = [7; 16];

/// Draws the seed of a signer.
fn secret(mut seed: Seed) -> Zeroizing<[u8; 32]> {
    let mut secret = Zeroizing::new([0; 32]);
    seed.fill_bytes(&mut *secret);
    secret
}

/// Returns the freed blocks that hold part of a seed.
///
/// A signer without a prepared key has a part that nothing wrote. A move takes along what the stack
/// held there, so a case runs on a stack without the generator of the seed.
fn found<T>(
    case: impl Debug,
    public: impl Fn(&[u8; 32]) -> Vec<Vec<u8>>,
    run: impl Fn(&[u8; 32]) -> T + Sync,
) -> Vec<Residue> {
    dependent(
        case,
        |seed| public(&secret(seed)),
        |seed| {
            let seed = secret(seed);
            on_clear_stack(|| drop(black_box(relocate(run(&seed)))));
        },
    )
}

/// Fails if a case leaves part of a seed in a freed block.
fn check<V: Variant, T>(
    public: impl Fn(&[u8; 32]) -> Vec<Vec<u8>>,
    run: impl Fn(&[u8; 32]) -> T + Sync,
) {
    let case = type_name::<V>();
    assert_eq!(found(case, public, run), [], "{case}");
}

/// Returns encodings.
fn encoded<'a, T: Encode + 'a>(values: impl IntoIterator<Item = &'a T>) -> Vec<Vec<u8>> {
    let values = values.into_iter();
    values.map(|value| value.encode().to_vec()).collect()
}

/// Returns the public keys at the first positions.
fn public_keys<V: Variant, const COUNT: u64>(seed: &[u8; 32]) -> Vec<Vec<u8>> {
    (0..COUNT)
        .flat_map(|counter| encoded(&[PreparedKey::<V>::public_key_only(seed, LABEL, counter)]))
        .collect()
}

/// Signs with a key that has its table and with one that has none.
fn signatures<V: Variant>(seed: &[u8; 32]) -> [Signature<V>; 2] {
    let key = relocate(PreparedKey::<V>::generate(seed, LABEL, 0));
    [
        key.sign(NAMESPACE, MESSAGE),
        PreparedKey::<V>::sign_stateless(seed, LABEL, 1, NAMESPACE, MESSAGE),
    ]
}

/// Checks a key that signs nothing, one that signs, and what needs no table.
fn key<V: Variant>() {
    check::<V, _>(public_keys::<V, 1>, |seed| {
        PreparedKey::<V>::generate(seed, LABEL, 0)
    });
    check::<V, _>(
        |seed| [public_keys::<V, 1>(seed), encoded(&signatures::<V>(seed))].concat(),
        |seed| {
            let public_key = PreparedKey::<V>::public_key_only(seed, LABEL, 0);
            (public_key, signatures::<V>(seed))
        },
    );
}

#[test]
fn one_time_keys() {
    key::<WotsCBlake3W16>();
    key::<WotsCBlake3W256>();
    key::<WotsCBlake3_256>();
    key::<WotsCSha256W16>();
    key::<WotsCSha256W256>();
    key::<WotsCSha256_256>();
    key::<WotsCSha3W16>();
    key::<WotsCSha3W256>();
    key::<WotsCSha3_256>();
}

/// Signs six messages. The next key is prepared by the signature that needs it, by a call of its
/// own, or by the signature before.
fn signed<V: Variant>(seed: &[u8; 32]) -> (ChainSigner<V>, Vec<ChainedSignature<V>>) {
    let mut signer = relocate(ChainSigner::<V>::new(*seed, LABEL));
    let mut signatures = Vec::with_capacity(6);
    for _ in 0..3 {
        signatures.push(signer.sign_deferred(NAMESPACE, MESSAGE).unwrap());
    }
    signer.prepare_next();
    let mut signer = relocate(signer);
    let parts = [MESSAGE; 2];
    signatures.push(signer.sign_deferred_parts(NAMESPACE, &parts).unwrap());
    for _ in 0..2 {
        signatures.push(signer.sign(NAMESPACE, MESSAGE).unwrap());
    }
    (signer, signatures)
}

/// Checks a chain that signs nothing and one that signs several messages. Both hold public keys
/// that only later signatures carry.
fn chain<V: Variant>() {
    check::<V, _>(public_keys::<V, 2>, |seed| {
        ChainSigner::<V>::new(*seed, LABEL)
    });
    check::<V, _>(
        |seed| [public_keys::<V, 9>(seed), encoded(&signed::<V>(seed).1)].concat(),
        signed::<V>,
    );
}

#[test]
fn chains() {
    chain::<WotsCBlake3W16>();
    chain::<WotsCBlake3W256>();
    chain::<WotsCBlake3_256>();
    chain::<WotsCSha256W16>();
    chain::<WotsCSha256W256>();
    chain::<WotsCSha3W16>();
    chain::<WotsCSha3W256>();
}

/// Four subtrees with four keys each.
type Layout = TreeLayout<4, 2>;

/// A vote for a slot.
#[derive(Clone, Debug)]
struct Vote(u32);

impl Subject for Vote {
    type Namespace = Vec<u8>;

    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        derived
    }

    fn message(&self) -> Bytes {
        Bytes::copy_from_slice(&self.0.to_be_bytes())
    }
}

type Tree<V> = EpochTree<V, Layout>;
type Committee<V> = Map<ed25519::PublicKey, Option<EpochRoots<V, Layout>>>;
type Member<V> = SlotSigner<ed25519::PublicKey, V, Layout, Vec<u8>>;

/// Returns a committee with one member, which has the tree of a seed.
fn committee<V: Variant>(seed: &[u8; 32]) -> Committee<V> {
    let identity = ed25519::PrivateKey::from_seed(0).public_key();
    Map::try_from([(identity, Some(Tree::build(*seed, LABEL).roots()))]).unwrap()
}

/// Signs in some slots of a tree.
fn votes<V: Variant>(
    seed: &[u8; 32],
    committee: &Committee<V>,
    slots: impl IntoIterator<Item = u32>,
) -> (Member<V>, Vec<VoteSignature<V, Layout>>) {
    let tree = relocate(Tree::build(*seed, LABEL));
    let mut signer = Member::new(NAMESPACE, committee, tree).unwrap();
    let mut votes = Vec::with_capacity(Layout::SLOTS);
    for slot in slots {
        votes.push(signer.sign(slot, Vote(slot)).unwrap());
    }
    (signer, votes)
}

/// Returns the public keys and the nodes of a tree, which the votes of a whole epoch show.
fn nodes<V: Variant>(seed: &[u8; 32]) -> Vec<Vec<u8>> {
    let committee = committee::<V>(seed);
    let (_, votes) = votes(seed, &committee, 0..Layout::SLOTS as u32);
    let mut public = public_keys::<V, { Layout::SLOTS as u64 }>(seed);
    public.extend(encoded(&[Tree::<V>::build(*seed, LABEL).roots()]));
    public.extend(votes.iter().flat_map(|vote| encoded(&vote.path)));
    public
}

/// Slots of three subtrees. The third vote goes back to the first subtree, and the last subtree has
/// no vote.
const VOTES: [u32; 5] = [0, 4, 1, 5, 9];

/// Checks trees that sign nothing and one that signs in several subtrees.
fn tree<V: Variant>() {
    check::<V, _>(nodes::<V>, |seed| Tree::<V>::build(*seed, LABEL));
    check::<V, _>(nodes::<V>, |seed| {
        Tree::<V>::build_prefix(*seed, LABEL, NZUsize!(2), &Sequential)
    });
    check::<V, _>(nodes::<V>, |seed| {
        let roots = Tree::<V>::build(*seed, LABEL).roots();
        EpochTree::from_roots(*seed, roots).unwrap()
    });

    // The roots belong to another seed.
    check::<V, _>(nodes::<V>, |seed| {
        let roots = Tree::<V>::build([0; 32], LABEL).roots();
        assert!(EpochTree::from_roots(*seed, roots).is_none());
    });

    // The table that finds a member twice has random contents, so it is built before the runs. The
    // place of a committee in this list depends on the seed, and so does its address.
    let committees: Vec<_> = (0..SECRETS as u64)
        .map(|index| {
            let seed = secret(Seed::new(index));
            let committee = committee::<V>(&seed);
            (seed, committee)
        })
        .collect();
    let committee = |seed: &[u8; 32]| {
        let mut committees = committees.iter();
        let (_, committee) = committees.find(|(other, _)| **other == *seed).unwrap();
        let committee = committee.clone();
        clear_stack();
        committee
    };

    // The signer prepares a part of the next subtree and does not use it.
    check::<V, _>(nodes::<V>, |seed| {
        let tree = relocate(Tree::build(*seed, LABEL));
        let signer = Generic::<_, _, _, Vec<u8>>::signer(NAMESPACE, committee(seed), tree).unwrap();
        assert_eq!(signer.prepare_next_subtree(3), 3);
        signer
    });

    let votes = |seed: &[u8; 32]| votes(seed, &committee(seed), VOTES);
    check::<V, _>(
        |seed| [nodes::<V>(seed), encoded(&votes(seed).1)].concat(),
        votes,
    );
}

#[test]
fn trees() {
    tree::<WotsCBlake3W16>();
    tree::<WotsCBlake3_256>();
    tree::<WotsCSha256W16>();
    tree::<WotsCSha3W16>();
}

/// The public nodes of a tree must not excuse the nodes of a chain.
#[test]
fn check_of_a_tree_finds_chain_nodes() {
    type V = WotsCBlake3W16;
    let found = found("nodes of a chain", nodes::<V>, |seed| {
        drop(black_box(Box::new(signatures::<V>(seed)[1].clone())));
    });
    let [Residue { size: 528, bytes }] = found[..] else {
        panic!("{found:?}");
    };
    // The salt ends with a counter of four bytes. Most are zero.
    assert!(bytes >= 524);
}
