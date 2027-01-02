# Storage interface laws

These six executable laws check production on concrete inputs. The
[creation proof](../../../../lawful/metadata/README.md) covers the fresh-store law
under the PR storage model. The other five laws are open.
The numbers refer to the original review of [PR 6129](https://github.com/commonwarexyz/monorepo/pull/6129).
The Rust predicates cover examples of its interface guarantees.

| Law | What the caller observes |
| --- | --- |
| 1. `buffer_spec` | A slice retains its bytes across list growth, coalescing and dropping the source. |
| 2. `open_script_healthy` | A recovered blob accepts a script of last-page calls with the expected bytes, offsets and sync state. |
| 10. [`metadata_created`](../../metadata/lawful/laws.rs) | A fresh store has no keys and the supplied key is absent. |
| 11. `metadata_spec_full` | Edits agree with a map, barriers succeed and a synced reopen returns the map. |
| 12. `paged_spec` | Snapshots preserve a prefix across append. Replay, range and tail reads agree after sealing. |
| 13. `journal_live` | Commit and sync preserve size and pruning boundary for a fresh single-blob journal. |

Read [the laws](laws.rs), [their inputs](laws/inputs.rs) and [the setup and comparisons](laws/terms.rs).
Each storage law starts a fresh deterministic runtime. No run injects a crash or a storage failure.
The paged script stops before a call outside the last-page domain. The snapshot uses less than one
4096-byte page. The journal stops before the 512th u64 item.

Run the examples with `just test -p commonware-storage --features fuzzing --lib metadata::lawful interfaces::lawful`.
The `storage_lawful` fuzz target calls the same functions through [the dispatcher](fuzz.rs).

## Extraction boundary

Run `cargo lawful extract -p commonware-storage --part interfaces`. The part is
`CommonwareStorageInterfaces`. The generated `Funs.lean` contains five predicates,
including the expected events. [The harness](environment/harness.rs) runs the async calls
and returns observations in order, or `None` on failure. The laws compare these with the
expected events. For example, the Metadata law uses a sorted list to predict the previous
value and entries after each edit, then checks the entries observed after reopening.

Charon cannot translate the async bodies. The four harness entry points are opaque in
`FunsExternal.lean`, as are the runtime buffer operations used by `buffer_spec`. Extraction
therefore leaves obligations about the results of those calls. A proof that assumes the
expected trace at this boundary would assume the property under test.

The [storage model proofs](../../../../lawful/metadata/README.md) establish selected
[postconditions](../../metadata/lawful/laws/terms.rs) using the PR's operations.
The five scripts still require a correspondence between their complete native
traces and the modeled runs.
