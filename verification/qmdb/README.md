# QMDB floor walk and index chains, proved in Lean

Production advances a batch's inactivity floor with `Walk` in
[`storage/src/qmdb/floor/walk.rs`](../../storage/src/qmdb/floor/walk.rs): `any`'s batches and
`store` construct it, reach each active update, decide it and exhaust the window. This crate proves,
in Lean, that the floor it reaches never passes an active update the walk did not decide. It follows
[`verification/merkle`](../merkle/README.md): the claim is a Rust function that returns `true`,
Aeneas extracts it, and Lean proves it returns `true` on every input.

## What an auditor reads

Only Rust:

- [`floor/walk.rs`](../../storage/src/qmdb/floor/walk.rs): the code under proof, moved out of
  `floor.rs` unchanged in behaviour so it has no dependencies. It works on `u64` locations; the
  callers convert to and from `Location`.
- [`floor/spec.rs`](../../storage/src/qmdb/floor/spec.rs): `drive`, which runs the walk as `any`'s
  batch loop does over the ascending active locations, stopping where the policy stops, and the
  claim in [`spec/claims.rs`](../../storage/src/qmdb/floor/spec/claims.rs).

**`floor_walk`:** when `floor <= tip` and `active` ascends strictly within `floor..tip`, the walk
does not overflow or underflow, and the floor it reaches lies in `floor..=tip` and at or below every
active update it did not decide. The walk rewrites each decided update at the tip or deletes its key,
so no active update lies below the new floor: the floor invariant that replay from the floor,
pruning and sync rely on.

[`lean/CommonwareQmdb.lean`](lean/CommonwareQmdb.lean) runs `#check_claims`, the generic command of
`verification/merkle` (a Lake path dependency), which fails unless every extracted function of
`spec::claims` has a theorem stating exactly that, using only `propext`, `Classical.choice` and
`Quot.sound`. The rest of the Lean is checked proof. The trusted base is that of
`verification/merkle`.

## The chain of a translated key

The index keys QMDB's snapshot on lossy translated keys, so different keys can share one chain of
locations: the inline value in the map and the overflow values. Production walks it with `Cursor` and
`Values` in [`index/chain.rs`](../../storage/src/index/chain.rs), moved out of `index/storage.rs`
behind the traits `IndexEntry`, `OverflowMap` and `Tally` so that it has no dependencies; the hash
and tree maps and the metrics implement them in `storage.rs`. [`index/spec.rs`](../../storage/src/index/spec.rs)
runs the cursor and iterator on one chain held by model maps, with a location's key given by
`keys[location]`, and [`spec/claims.rs`](../../storage/src/index/spec/claims.rs) states:

- **`chain_visits`:** the cursor visits every value once, inline value first, then overflow values
  newest first, and writes the inline value back; `Values` yields the same values.
- **`translated_get`:** whatever keys collide in the chain, `get` returns the first location whose key
  matches: no colliding location is skipped.
- **`held_after`:** updating a key to the location of its new update leaves a chain in which `get`
  finds the key at that location.

`get` and `update` in `spec.rs` restate production's loops in `any::Db::get_with_loc` and
`index_build::update_at_cursor`, reading a location's key from `keys` instead of the log, which those
async functions read. The claims exclude chains too long to exist in memory.

Two adjustments work around the tools: Aeneas's model of `Vec::insert` rejects inserting at the end,
which Rust allows, so `insert_at` pushes there; and `lean/CommonwareQmdb/Gen/FunsExternal.lean` is
handwritten, defining `Vec::remove` and `Vec::pop`, which the Aeneas library does not model. That
file is trusted, like the library's models.

## Not covered


- `drive` restates the async loop in `any::batch` (and `store::Db::walk`) that drives the walk; that
  loop is not extracted. The fuzz targets `qmdb_any_unordered_operations` and
  `qmdb_any_ordered_operations` check every commit's floor and the walk's decisions against
  `storage/fuzz/src/floor.rs`; breaking `Walk::decide` makes them fail.
- That `active` really is the set of active updates (the activity bitmap and index), and replay from
  the floor itself.
- The hash and tree maps behind `OverflowMap` and `IndexEntry` (`storage.rs`, `unordered.rs`,
  `ordered.rs`), the map lookup of a translated key, and the async reads of each location's key.
- That the snapshot holds one location per active key, which `held_after` assumes through its keys.
- Unit tests in `floor.rs` and `index/spec.rs` run the claims on every small input.

## Running

Pins as `verification/merkle`.

```sh
verification/qmdb/check.sh   # fuzzing, reproducible extraction, Lean proofs
```

`lean/extract.sh` regenerates `lean/CommonwareQmdb/Gen` after a change to `walk.rs` or `spec.rs`;
commit the result.
