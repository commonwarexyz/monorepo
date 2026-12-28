//! The laws about hashing across a strategy. Every function here returns `true` on every input;
//! Lean proves it for each function of this module, and fails if one is missing. Each law takes
//! one input of [`inputs`], which holds everything it quantifies over.
//!
//! The laws run the backend `Reference`. That a shipping backend agrees with it follows from the
//! laws about `commonware-cryptography-blake3`, but no theorem joins the two. A message has one part:
//! `Input::seek` and `Input::subtree`, which walk several, are not proved.

#[path = "laws/inputs.rs"]
pub(crate) mod inputs;

use super::{
    alloc::vec::Vec,
    environment::{
        backend::{Cuts, Reference},
        harness::{hash_whole, same, same_digests},
        model,
    },
};
use crate::blake3::{hash_across, hash_many};

/// **Splitting one message does not change its digest.** (Safety and liveness.) `hash_across` of
/// `input.message`, with a strategy that splits its chunks at `input.cuts`, returns BLAKE3's
/// digest of the message. The cuts are any numbers: [`Cuts`](super::environment::backend::Cuts)
/// says which batches they make, and every split into consecutive batches is made by some. A batch
/// can start and end anywhere in the tree, so it hashes several subtrees, whose values must be
/// joined in order, the short last chunk included. The digests of two machines with different
/// numbers of cores agree only if this holds. The extraction hashes a message of one part.
/// Link to production: calls `<Sequential as Strategy>::map_collect_vec`, `blake3::hash_across`.
/// Depends 82% on lawful code (statement 1%, assumptions 35%, plumbing 46%) of 478 lines.
pub(crate) fn hash_across_is_blake3(input: &inputs::HashAcrossIsBlake3) -> bool {
    let strategy = Cuts(input.cuts.clone());
    let digest = hash_across::<Reference>(&[&input.message], &strategy);
    same(&digest, &model::hash(&input.message))
}

/// **Splitting a batch of messages does not change their digests.** (Safety and liveness.)
/// `hash_many` of `input.messages`, with a strategy that splits their units at `input.cuts`,
/// returns BLAKE3's digest of each message, in order. The cuts are any numbers, as in
/// `hash_across_is_blake3`. A batch can hold the end of one message, whole messages, empty ones
/// among them, and the start of another, or lie inside a single message; a message can span many
/// batches. An empty message at a cut that two batches or none take, or a fragment joined to the
/// wrong tree, gives a wrong digest only for some lengths and some numbers of workers.
/// Link to production: calls `<Sequential as Strategy>::map_collect_vec`, `blake3::hash_many`.
/// Depends 69% on lawful code (statement 1%, assumptions 28%, plumbing 40%) of 605 lines.
pub(crate) fn hash_many_is_blake3(input: &inputs::HashManyIsBlake3) -> bool {
    let strategy = Cuts(input.cuts.clone());
    let digests = hash_many::<Reference, Vec<u8>>(&input.messages, hash_whole, &strategy);
    same_digests(&digests, &input.messages)
}
