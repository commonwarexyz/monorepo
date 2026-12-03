# Single-element Merkle proof verification, proved in Lean

Production verifies every range of a Merkle structure (MMR or MMB), a single element included,
with [`storage/src/merkle/proof/range.rs`](../../storage/src/merkle/proof/range.rs), and
multi-proofs with [`storage/src/merkle/proof/multi.rs`](../../storage/src/merkle/proof/multi.rs).
The claims about single-element verification are stated over `root_digest` in
[`storage/src/merkle/proof/element.rs`](../../storage/src/merkle/proof/element.rs), which takes
the proof's layout from the geometry, rebuilds the peak that holds the element
(`reconstruct`), bags the peak list as `Hasher::root_with_folded_peaks` does (`fold_peaks`) and
commits the leaf count and inactive peaks (`commit`). The claim `single_range` ties it to
production: `range_root` accepts a one-element proof only with the root `root_digest` gives
over `Ranged`, whose layout is `range.rs`'s `single_layout`.

Everything added to verify it lives in one module at the top of the Merkle component,
[`storage/src/merkle/spec.rs`](../../storage/src/merkle/spec.rs), compiled only with the
`fuzzing` feature:

- `spec.rs`: the Rust an auditor reads (below), with the claims in
  [`spec/claims.rs`](../../storage/src/merkle/spec/claims.rs).
- [`spec/extract.rs`](../../storage/src/merkle/spec/extract.rs): the searches that find the
  collisions the claims report. They need no review: a claim returns `true` only if
  `is_collision` accepts what they find.
- [`spec/fuzz.rs`](../../storage/src/merkle/spec/fuzz.rs): `check_element_claims`, the glue
  that runs the claims on production's structures for the fuzzer. It is not extracted.

This crate compiles both files unchanged through `#[path]`,
Lean proves that each claim returns `true`, and the fuzz target `proofs_malleability` runs
the claims on production's MMR and MMB.

## What an auditor reads

Only Rust:

- [`storage/src/merkle/proof/element.rs`](../../storage/src/merkle/proof/element.rs): the code
  under proof.
- [`storage/src/merkle/spec.rs`](../../storage/src/merkle/spec.rs): the honest structure, what a
  collision is, and in [`spec/claims.rs`](../../storage/src/merkle/spec/claims.rs) the claims.
  - `subtree` and `siblings`: the honest peak digest and the honest opening, by the same
    geometry as production. `peak_digest` runs production's `reconstruct` on one peak.
  - `Collision` and `is_collision`: two different inputs that one of `leaf_digest`,
    `node_digest`, `fold` or `commit` maps to the same digest.
  - `completeness`: for a structure whose leaf at location `i` holds `elements[i]`, every peak
    of `2^height` leaves (height < 64) among them at any position and start location, and every
    leaf of that peak, the honest opening is accepted by `peak_digest` and yields the honest
    peak digest.
  - `binding`: two openings of different elements at the same location of a peak, both chosen
    by the adversary, that `peak_digest` accepts with the same digest yield a hash collision,
    which `extract` finds and `is_collision` checks. The peak's position, height and start are
    trusted.
  - `root_binding`: two single-element proofs of different elements at the same location that
    production's `root_digest` accepts with the same root yield a hash collision, which
    `extract_root` finds: in the commitment to the leaf count, in the folding of the peaks, or
    in the opened peak. Both proofs are the adversary's, including the leaf count and the
    inactive peaks each claims, so the claim holds whatever size the verifier is told: nothing
    about the structure is trusted. It excludes proofs with `usize::MAX` digests, which cannot
    exist in memory.
  - `in_range`: a proof that `root_digest` accepts is for a location below the leaf count it
    claims. `root_digest` checks this itself, so it holds for every geometry.
  - `size_binding`: two proofs at the same location, of any elements, that `root_digest`
    accepts with the same root but that claim different leaf counts or inactive peaks yield a
    collision of `commit`. The root commits to the size.
  - `range_binding`: two range proofs whose ranges both hold a location, that give different
    elements there and that production's `range_root` accepts with the same root, yield a hash
    collision, which `extract_range` finds. Both proofs are the adversary's, including their
    ranges, leaf counts and inactive peaks. `range_root` runs
    [`range.rs`](../../storage/src/merkle/proof/range.rs), the reconstruction production's
    `verify_range_inclusion` uses, so this binds every location that a range or
    single-element proof opens.
  - `single_range`: a range proof of one element that production's `range_root` accepts gives
    the same root under `root_digest` over `Ranged`, the nodes whose layout is production's
    `single_layout`. Every claim above about `root_digest` holds for every `Nodes`, `Ranged`
    included, so it holds for single-element verification as production runs it.
  - `multi_binding`: two multi-proofs that both select a location, that give different
    elements there and that production's `multi_root` accepts with the same root, yield a hash
    collision, which `extract_multi` finds. Both proofs are the adversary's, including their
    selected locations, digest positions, leaf counts and inactive peaks. `multi_root` runs
    [`multi.rs`](../../storage/src/merkle/proof/multi.rs), the reconstruction production's
    `verify_multi_inclusion` uses.
What is proved follows from one rule: **every function of `spec::claims` returns `true` on
every input, for every implementation of its traits whose functions return.** The traits are
`Nodes`, whose geometry (`children`, `layout`, `backward`) and hash (`leaf_digest`,
`node_digest`, `fold`, `commit`) must return, and `AsRef<[u8]>` on digests. Nothing else is
assumed: the claims compare digests by their bytes (`same`), so not even that `==` is equality,
and a collision is two different inputs whose digests have the same bytes. In particular the
hash is not assumed collision resistant. The claims hold for every geometry and every digest
type, so for every Merkle family.

[`lean/CommonwareMerkle.lean`](lean/CommonwareMerkle.lean) applies that rule with one command,
`#check_claims commonware_verification_merkle.spec.claims`. It fails unless every definition
Aeneas extracts from `spec::claims` has a theorem stating exactly the rule for it (`claim%`),
proved with only `propext`, `Classical.choice` and `Quot.sound`. A function added to the module
without a proof therefore fails the build. The command lives in
[`lean/CommonwareMerkle/Check.lean`](lean/CommonwareMerkle/Check.lean), about 60 lines of
code that know nothing about Merkle structures; it is part of the trusted base and can serve other
components. The rest of the Lean is checked proof and needs no review.

The trusted base is Charon, Aeneas and its Lean library (the translation of Rust and its
standard library), `Check.lean`,
[`lean/CommonwareMerkle/Prelude.lean`](lean/CommonwareMerkle/Prelude.lean), which names the
library's result monad as the pinned Aeneas build expects (a few lines), and Lean.

## The encoding of keyless operations

Production writes every keyless operation through
[`storage/src/qmdb/operation/frame.rs`](../../storage/src/qmdb/operation/frame.rs): the tag, then
the parts, each written by its own codec (`Part`) to a `Sink`. The tags of all five operation kinds
are defined there. [`storage/src/qmdb/spec.rs`](../../storage/src/qmdb/spec.rs) renders an
operation from the encodings of its parts through the same functions, and
[`spec/claims.rs`](../../storage/src/qmdb/spec/claims.rs) states:

- `tags_differ`: the five tags differ, so the first byte names the kind of operation.
- `variable_injective`: two different keyless operations have different variable encodings,
  unless the metadata of two commits are encodings of which one is a proper prefix of the other.
  Nothing is assumed about the codecs of values and floors: such a pair shows that the value codec
  is not prefix-free, as a failed binding claim shows a hash collision.
- `fixed_injective`: two different keyless operations whose values and floors have the fixed
  sizes have different fixed encodings.

The claims exclude parts longer than `usize::MAX / 4` bytes, which cannot exist in memory.
`check_keyless_encoding` and `check_keyless_fixed_encoding` run the claims in the fuzz target
`qmdb_keyless_operations`, and check that production's `encode` writes the bytes the spec
renders.

## What a proof of a keyless operation binds

A keyless database's root is the Merkle root over its encoded operations, hashed as
`qmdb::hasher` does, and a single-operation `verify` runs `element.rs`. The claims combine root
binding with the injectivity of the encoding:

- `value_binding`: two keyless operations at the same location whose proofs `root_digest`
  accepts with the same root are the same operation. So if a proof verifies `Append(v)` at a
  location under a root, the operation there is `Append(v)`. Both proofs are the adversary's,
  including the sizes they claim.
- `commit_binding`: two proofs that each show a commit as the last operation (at one less than
  the leaf count the proof claims), accepted with the same root, carry the same metadata and
  floor, even if they claim different sizes. `extract_commit` finds the collision in the root's
  commitment to the size for proofs at different locations.

Otherwise the proofs give a hash collision, or the metadata of two commits show that the value
codec is not prefix-free. `check_keyless_proof` runs both claims in `qmdb_keyless_operations`, on
single-operation proofs from the database and an operation that differs from the proved one.

## How the Rust ties to production

- `FamilyNodes` in `proof.rs` gives `element.rs` its geometry and hash: the family's
  `children`, the layout of the proof's digests from `Blueprint`, and the hasher's
  `leaf_digest`, `node_digest`, `fold` and `root_with_folded_peaks` (for `commit`, with one
  folded peak). It is outside the proof, which needs only that its functions return.
- `check_element_claims` (below) checks, besides the claims, that `root_digest` returns exactly
  what the general range reconstruction returns, result or error, for the honest and the
  adversarial proof.

## Fuzzing

With the `fuzzing` feature, `commonware_storage::merkle::spec::check_element_claims` takes the leaves of
an MMR or MMB, the honest proof of a location and an adversarial proof of another element there.
It finds the peak that holds the location with `Family::peaks`, runs `completeness` and
`binding` on it and `root_binding` on the two proofs, and compares the single-element path with the range reconstruction for both proofs. The fuzz target
`proofs_malleability` calls it for every leaf of every structure it builds, every bagging and
inactive-peak count it supports, and the original and each byte-mutated proof. With SHA-256, a
`false` from a claim would exhibit a SHA-256 collision; a `false` from the comparison would be a
divergence between the proved path and the rest of the verifier. The peak lookup is not proved;
the claims hold for every peak, so a wrong lookup can only make the check weaker.

## Not covered

- The geometry: that `Blueprint` lays out a family's proof and its peaks correctly. Binding does
  not depend on it; it only needs the layout to be a function of the leaf count, the inactive
  peaks and the location. The fuzzer's comparison with the range reconstruction covers it.
- The honest root: there is no completeness claim at the root level. The fuzzer compares
  `root_digest` with the range reconstruction, which the storage tests compare with the root.
- `Hasher`'s byte encodings. A collision `extract_root` reports is a collision of
  `leaf_digest`, `node_digest`, `fold` or `commit`; with the standard encodings, which prefix
  positions and commit the leaf count, each is a collision of the underlying hash.
- Range and multi-element proofs, and single-element verification that collects nodes.

## Running

The pins are the same as `lean-example`: Charon `nightly-2026.10.31` and Aeneas `build-2b9e3ea`
(`lean/extract.sh` reads them from `CHARON` and `AENEAS`, by default from the tool cache that
`cargo hax tools install` fills; hax itself is not used), Rust `nightly-2026-09-17` for Charon,
and Lean `v4.36.0-rc2` with the Aeneas library at `8f4466db`.

```sh
verification/merkle/check.sh   # fuzzing of the claims, reproducible extraction, Lean proofs
```

The fuzz targets run in the background while the extraction and the Lean build run. For a quick
loop on the proofs, `FAST=1 verification/merkle/check.sh CommonwareMerkle.Claims` skips the fuzz
targets and builds only the named Lean targets. Run the full script before each commit.

`lean/extract.sh` regenerates `lean/CommonwareMerkle/Gen` after a change to `element.rs` or
`spec.rs`; commit the result.
