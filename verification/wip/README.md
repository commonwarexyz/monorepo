# Work in progress

Each file under `patches/` is a change that is not in this branch's last commit. None of them is
part of the build. `../NEXT.md` says where each fits in the open work.

A READY patch passed its own check on the tree the row names: extract, `mutants.py --check`,
`reports.sh`, a full `lake build` with 0 sorry, `check.sh`, and the extractor tests when it
touches the extractor. No patch here ran the differential cases or the mutation stage. A WIP
patch did not pass that check: the row says what did run. Before applying a list, run
`git apply --check` on each patch in order.

"The follow-up" is this branch's second commit. "The first 13" means the first commit plus the
first 13 of the follow-up's 26 changes, the tree some rehearsals were made on; "the first 24" likewise.

## On this branch's Rust (2d102d652)

| Patch | What it is | State | Applies on | Next step |
|---|---|---|---|---|
| `spec82-1.patch` | Fixed journal, item 9 phase a: in every world `Checkpoint::open` passes through, each crash state stays in scope or is a stopped reset of a bad copy, pinned at the crash world (`checkpoint_open_keepsS`, `checkpoint_open_keepsS_pin` in a new `Proofs/JournalRealOpenKeeps.lean`) | READY: mutants check 294/0, reports, full build 1720 jobs 0 sorry, `check.sh`, on an earlier tree with the journal open pin | the follow-up (checked with `git apply`) | Land. Then phase a at its Ok world (NEXT.md, Fixed journal) |
| `spec82-2.patch` | The journal's scope admitted an empty storage with a pruning boundary at blob 1, where `Journal::init` returns a journal of no item. Fixed: no blob only when the oldest blob is blob 0 | READY: as above | the follow-up, `spec82-1` (checked) | Land |
| `drops35-1.patch` | Metadata: `Inner::wait_for_pending`, `Metadata::wait_for_sync`, `Inner::destroy`, `Metadata::destroy` run the drops of a panic. Internal lemmas restated, no interface statement changed. Rust-judged test `rdx_uw_wait` (9 drop logs equal) | READY on the first 13 plus the two earlier unwind changes: extract (3 generated definitions change), mutants check 300/0, reports, full build 1718 jobs 0 sorry, `check.sh`, extractor tests 1096 pass | the follow-up (checked with `git apply`) | Land with the next; the mutation stage, since generated code changes |
| `drops35-2-wip.patch` | The counterexample: the old law "the wait ignores what its caller lends it" is false at the generated wait (`wait_for_pending_lent_seen`) | WIP: the file checks alone with no open goal; reports, full build, `check.sh` not run | the follow-up, `drops35-1` | Run them (about 1 h of machine time), land with `drops35-1` |
| `gen31-1.patch` | Extractor: a call whose result keeps a `&mut` borrow only behind shared references hands the place back at the call. Refused when the referent can change behind the reference or carries a `&mut` in a field. Standalone `Peekable` model | WIP: extract, mutants check 300/0, each new test row, drop logs 19/19, on the first 24; reports, full build, `check.sh`, extractor tests not run | the follow-up (dry run clean) | The full check (about 2.5 h), then land |
| `gen31-2-wip.patch` | Toward a generated `Journal::read`: a cells key for `RefCell`, a standalone `Vec::resize` model with its unwind path (Rust-judged test `rdx_resize`) | WIP: tested on the first 24 with `gen31-1`; the module itself was not built in the tree | the follow-up, `gen31-1` | The full check (about 2.5 h). Then keep the built MIR of every body read and root `Contiguous::read` (half a day) |
| `diff13-2.patch` | Differential cases for `Writer::read_up_to` and `Sealed::read_up_to`: 16 fixed-seed cases, the 4 clause rows judged, 3 mutants | WIP: the Rust builds and its cases reach every outcome; mutants check 303/0; the differential, reports, build and `check.sh` not run. The build fails at `ClausesPage` until a differential run writes the new tally | the follow-up | Differential run, reports, full build, `check.sh` (1.5 h); the 3 mutants (30 min) |
| `diff13-3.patch` | `run.sh` rewrites the Miri table of `differential/COVERAGE.md` on every run; the README sentence about "291 mutants" restated as what `run.sh` enforces | WIP: not run | the follow-up, alone or after `diff13-2` | One differential run |
| `head10-1wip.patch` | Extractor and models for the stack head ad19d7884f: bodies that are one erased log call; atomic read-modify-writes such as `fetch_max` on weak memory; std `HashMap` entry methods returning a `&mut` | WIP: new programs equal Rust, Lean files checked one by one; extractor tests, extract, mutants check, build, `check.sh` not run | the follow-up | A full check (3 h); extract of this branch's Rust must change no generated file |
| `spec83-1.patch` | Paged: `replayChunk_spec` also says a replay that buffers a byte returns a chunk of at least one byte, proved at the generated code (`replayChunk_clause`); an always-empty chunk is refused by a kernel run (`replayChunkEmpty_no_spec`) | WIP: mutants check 300/0; every module that uses a changed declaration builds with 0 sorry; reports, full build, `check.sh` not run | the follow-up (checked with `git apply`; built on the first 13 plus two paged changes) | The full check (1 h of machine time), then land |
| `spec83-wip2.patch` | The base of "ensure returns Ok on a healthy run": a new module `Proofs/HealthyNoInj.lean` (`World.HStable`, `wph_and_hstable`, `World.NoInj`, `noInj_hstable`) and its import | WIP: the file checks on its own with the three standard axioms; not built in the tree | the follow-up, `spec83-1` (checked) | NEXT.md, Paged buffer |

## For the restack to 8820079dd

This patch is for the Rust of 8820079dd: check out the Rust of that commit outside
`verification/`, keeping the `Cargo.toml` exclude line, apply the patch, then run
`extract.sh`. On this branch's Rust it is meaningless.

| Patch | What it is | State | Applies on | Next step |
|---|---|---|---|---|
| `restack9-1wip.patch` | The restack rehearsal, cumulative: the extractor configuration for 8820079dd (the lease fields, the `PageLease` drop root, utils roots, blocked survey entries), the mechanical layer (the `lease` field, 8 mutant anchors) and the behavioural layer so far (`Own`, `Out`, `CacheIdle`, `wp_retire`, `wp_drop_lease`, the counterexample `drop_lease_div`, 11 modules repaired) | WIP: extract rc 0 for all six crates and mutants check 300/0 with the mechanical layer; then single-module builds only; 5 modules fail next, about 200 behind them not built. Built on the first 13 | the follow-up and the Rust of 8820079dd (checked with `git apply`) | NEXT.md Section 4, step 6 |

These patches exist only on this branch. Nothing else holds them.
