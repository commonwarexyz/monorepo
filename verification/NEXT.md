# Next steps: where this work stands and how to continue it

This page is the hand-over. With only this pull request, a new engineer can pick the work up from
here. `README.md` says what is proved and what is not. `HEADLINES.md` prints every proved
statement. `TRUST.md` lists what the proofs rest on. `PROPERTIES.md` sets the direction. This page
does not repeat them. It says what state the tree is in, what is still open, and what to do next.

## 1. State

| | |
|---|---|
| First commit (fd23e184d) | The first-pass tree. Generated from #6087 at 2d102d652 (9 Dec 15:36Z). The base branch `lean-verification-base` holds that commit, so the diff is `verification/` plus one `Cargo.toml` line |
| Its validation (10 Dec 07:4xZ) | Lean build 1706 jobs, 0 sorry. `check.sh` ok (12 items not generated). Extractor tests: 1051 pass. Differential: 1,053,894 pure cases, 1438 async cases, 407 storage traces, 207 raw-memory cases, 0 mismatches. Mutation: 294 of 294 caught (verdicts from the cold run of 10 Dec 04:1xZ, 189 min) |
| Follow-up commit | The same Rust (2d102d652). Adds 26 changes: both blocking findings of the re-audit fixed, clauses for the paged handles and pipelined syncs, a narrower journal crash exception, `Cached::take` generated, function pointers in data. Validation (10 Dec 19:38Z to 20:19Z): Lean build 1722 jobs, 0 sorry. `check.sh` ok (12 items not generated). Extractor tests: 1100 pass, 0 fail. Differential: 1,053,894 pure cases, 1438 async cases, 227 raw-memory cases, the storage traces and the crash search, 0 mismatches; the clause tally passes. Mutation NOT re-run on it (Section 3, Mutation) |
| The Rust stack now | #6087 is at ad19d7884f (10 Dec 18:01Z), rebased onto main 1fd9e24e28. 2d102d652 is no ancestor of it. The runtime crate does not extract there yet (Section 4) |
| Re-audit verdict | NO, on the first commit plus four patches. Of its 18 rows, 2 fixed. 7 new findings, 2 of them blocking. The follow-up fixes both blocking ones (Section 2) |

```text
 2d102d652 ---- fd23e184d (first commit) ---- follow-up commit       <- this PR, one Rust
 #6087, 9 Dec 15:36Z
     .
     .  the stack was rebased twice
     v
 8820079dd (10 Dec 01:33Z) ----------- ad19d7884f (10 Dec 18:01Z)   <- stack head now
   extracts; the proofs need             5 runtime bodies refused; the proofs
   the page-lease repair                 need the same repair and the pruned map
```

## 2. The re-audit, finding by finding

The eleventh audit had 18 findings. A re-audit checked each fix and added 7. One row per finding.
"Follow-up" means the follow-up commit of this PR. The number in parentheses matches the audit
reports.

| Finding | State | Evidence in the tree |
|---|---|---|
| Two std models leak the values they built when a panic hits: `<[T]>::to_vec` and `array::from_fn` (F170, blocking) | Fixed in the follow-up. Both models drop what they built. A new extractor check refuses a model call that makes a value of the caller's type without taking its destructor. `Iterator::collect` is listed as a known wrong model | `Std/UnwindModelTests.lean` (`from_fn_drops_made_when_call_panics`, `to_vec_drops_made_when_clone_panics`), `extractor/src/discards.rs` (`built_drops`; `BUILT_UNDROPPED`, 13 rows on `TRUSTED-RULES.md`), extractor test `rdx_built` |
| The checked-in clause page is stale, and four page sentences contradict each other (F171, blocking) | Fixed in the follow-up. `CLAUSES.md` is a report the build checks. The build also checks the README's count of clauses that no case judges (26) | `Differential/ClausesPage.lean`, `#check_clause_counts` (`Core/LibraryChecks.lean`), `differential/clauses-tally.txt` |
| The paged prefix statement keeps nothing for `start_sync` then `wait_for_sync` (F172) | Fixed in the follow-up. A started sync that a wait then awaits counts | `View.finalS` (`Interface/PagedSpec.lean`), witness `pipelined_reboot_premises_real`, refused `waitNoWait_no_spec` |
| The handle clauses admit a handle that always returns an error (F173) | Fixed in the follow-up. On a healthy run both awaits return Ok | `startSyncAwait_healthy`, `sealAwait_healthy`; refused `startSyncErrH_no_spec`, `sealErrH_no_spec` |
| Two more crash states with no tear and no coincidence pass; a lax twin meets `Pinned`; a README sentence overclaims (F174) | Partly. One state is refused. The section-key state is refused for sync and commit. The failed-reset state stays by design: a reset that fails logs exactly that disk. The lax twin is by design: `Pinned` reads no torn predicate. README fixed | `Proofs/JournalTornScope.lean` (`state1_refused`, `state6_refused`, `state5_excused`), `Interface/MetadataMutants.lean` (`laxPinned_pin`) |
| The Rust side of the raw-memory cases runs one undefined program natively (F175) | Fixed in the follow-up. An aliasing program never runs natively: its expected result is the run of a defined twin. Miri judges every program | `differential/src/pure/raw.rs` (`slice_read_write`), `differential/miri.py` |
| Three items missing from the pages: the failing destroy, the file-limit premise, two writer methods (F176) | Fixed on the pages in the follow-up | README, Known limits (`destroyErr_no_spec`, `CfgFits`); README unwind passages |
| The crash exception excused non-torn states, and the Metadata interface had no bound (F140, blocking) | Partly. Three kinds stay excused, each with a kernel-checked least member (Section 3, Exception bound) | `JournalTornScope.lean`, README Checksums table |
| The paged script statement kept only the bytes synced before the script (F141, blocking) | Partly. It holds at every prefix, pipelined syncs included. No upper bound: that needs a no-coincidence premise | `prefix_then_reboot_real`; `torn_page_coincidence` (a 7-byte append whose CRC-32C equals that of seven zeros) |
| The journal interface admits a sync and a commit that write nothing (F142, blocking) | Partly. The torn exception is pinned at the real journal. Refusing the no-op journal needs a `Spec` instance at the real code, which does not exist yet (Section 3, Fixed journal) | `Live.torn_pin`, `lax_torn_refused` (`Interface/JournalMutants.lean`) |
| The paged interface says nothing of the handles of `start_sync` and `seal` (F143, blocking) | Fixed in the follow-up. Both are clauses. A spent or failing handle is refused. The await after later calls is not covered | `startSyncAwait_spec`, `sealAwait_spec`, their rows in `Differential/Clauses.lean` |
| The README listed 10 premised theorems as proved (F144, blocking) | Fixed in the first commit | `HEADLINES.md` lists the 5 premised journal theorems apart |
| README crash sentences claimed more than the statements (F145, blocking) | Fixed in the follow-up, the top paragraph included | README, the `realPinned` sentences |
| A Metadata destroy that always fails meets the crash statements (F146) | By design, now disclosed: their scripts have no destroy. Only `Spec.destroy_ok` refutes it | `destroyErr_no_spec` |
| Premises that are proof conveniences (F147) | Disclosed, `CfgFits` included | README, Known limits |
| `STATUS.md` rows (F148), Rust doc promises with no theorem (F150), `okPost` allows a panic (F151) | Disclosed well | `STATUS.md`, README |
| Counts that contradict each other (F149) | Partly. The build checks the clause counts. One stale count is left: README says the last mutation check judged 291 mutants; `mutants.py` has 300. Fixed in `wip/` | README, "The differential suite" |
| The stale write-back fix was bypassed by a reference set on two branches (F160, blocking) | Fixed in the first commit: refused, then fixed | extractor tests of that class |
| The drop of a Vec, array or slice stops at the first panicking element (F161, blocking) | Fixed. The class is closed by the F170 check. `Iterator::fold` keeps a gap (Section 3, Dependency models) | `instDestructArray := dropSlice` |
| A README sentence on bodies without unwind drops was false (F162, blocking) | Fixed on the pages. The README says what the model does. Each headline shows how many bodies of its cone run no unwind drops | `STATUS.md` column "unwind", an "unwind:" line per headline |
| Clauses with no differential case (F163) | Disclosed and checked by the build: 26 (5 Metadata `start_sync`, 7 `read_range` and `read_tail`, 8 `Sealed::replay` and `Replay`, 2 journal pins, 4 `read_up_to`) | `ClausesPage.unjudgedKinds` |
| The Miri leg's description and its table (F164) | Partly. Miri judges every program. The Miri table of `COVERAGE.md` is still written by hand; `wip/` makes `run.sh` write it | `differential/COVERAGE.md` |
| The extractor could write an instance before one it needs (F165) | Fixed in the follow-up | extractor tests `rdx_rr_two_guards_field2`, `rdx_order_destruct` |

The re-audit confirmed that no interface or headline statement got weaker through the fixes.

## 3. Open work

Estimates are work time for one engineer who knows this tree. "Not estimated" means nobody has
measured it.

### Fixed journal

| Item | Why it matters | Next step | Rests on | Estimate |
|---|---|---|---|---|
| No `Spec` instance at the real journal (`realSpec`) | Under "some instance" the journal theorems say nothing of the bytes a crash leaves | Item 9: every crash state of every world `Journal::init` passes through is in scope (`KeepsS`) or shows the open's exception. Its first phase, `Checkpoint::open`, is in `wip/` | `init_keepsS_pin` (`JournalRealOpenPin.lean`) | the rows below |
| Phase a at its Ok world | Item 9 | `initPostSafe.ok`, `LiveIdle.copyBytes_crash`, `metaJ_stable` | the `wip/` patches of phase a | half a day |
| Phase d: `Writable::recover` in scope | Item 9 | Generalize `recover_empty_always` from blob 0 to blob lo | `JournalRealInitO3` | 1 day |
| Phase c: `repair_to` in scope | Item 9 | A watermark commit only when none exists, then a sync of the tail | `copiesLe_persist_always`, `vroom6_persist_always`, `repairPin_model` | 1 to 2 days |
| Phase b: `Recovery::open` in scope | Item 9. A torn checksum slot can raise the backed length by coincidence | Give the open's exception a page part, pinned by "every whole crash keeps the upper bound" | `PagedWriterAlwaysOpen`, `PagedWriterAlwaysTruncate`, `PageTorn` | 3 to 5 days |
| Compose phases a to d | Item 9 | A crash-state predicate next to the pin of `init_specX` and `publish_specX` | `publish_specX` | 1 day |
| The handle of init meets the representation | Needed by `realSpec` | `rep_of_init` plus the facts of the Ok world | item 9 | 1 to 2 days |
| Ok on every healthy run | Needed by `realSpec` | Bound the scope (for example `lo * items_per_blob <= m < 2^64 - 1`). The scope admits blobs where `Journal::init` returns `OffsetOverflow` on every run (read in the Rust, not run) | `JournalRealInitHealthy` as template | 3 to 5 days |
| `realSpec`, `prefix_then_open_real`, refusal of the no-op journal | Closes F142 | Build the instance, refuse `noopLiveOps` | every row above | 1 to 2 days |
| `Journal::read` is not generated | No read clause | The first two blockers are done in `wip/`: a cells key for the `RefCell` of `thread_local_cache!`, and a standalone `Vec::resize` model with its unwind path, judged by Rust. Next: the extractor loses the built MIR of the awaited reader ("mir_built was already stolen"): keep a clone of every body it reads, then root `Contiguous::read` and measure. Then `View::try_read_many_sync_into` needs disjoint `&mut` windows (an extractor capability) | the storage `coverage.md` | half a day, then days |
| 5 theorems keep the premise that a caller's buffer owner drops (`OwnerDropsRun`) | `HEADLINES.md` lists them apart | Prove the premise, or a premise-free twin, at those call sites | the three real caller-owner cases stay excluded or premised | not estimated |
| No journal body runs the drops of a panic | Unwind coverage | After Metadata and the paged writer (Unwinding) | | 6 to 10 h |

### Paged buffer

| Item | Why it matters | Next step | Rests on | Estimate |
|---|---|---|---|---|
| `Replay::ensure` returns Ok on a healthy run | A clause without liveness admits a reader that always fails. It does not follow from the existing ensure proof: its Err case does not say which read failed | The base lemmas are in `wip/` (`World.HStable`, `World.NoInj`): make them a module (30 min). Carry the failed demand read's reply and its fresh ticket to the Err outcome, since Rust re-reads a failed read-ahead batch on demand (3 h). Let the sealed handle carry the writer's file bound: a healthy read past 2^63 bytes fails with `OffsetOverflow` (2 h). Then the clause `replayEnsure_healthy` and a refused mutant (3 h) | the premise-free `Replay::ensure` | about 8.5 h |
| A nonempty `Replay::chunk` | The old clause admitted a chunk that is always empty | Done in `wip/`: a replay that buffers a byte returns a chunk of at least one byte (`replayChunk_clause`; refused `replayChunkEmpty_no_spec`). Modules build; run reports, full build, `check.sh` | `bytes::Buf` contract of `chunk` | 1 h of machine time |
| Cache coherence below the partial page | Reads below the last page go through the page cache. Least member: one whole page, offset 0, length 1 | Not started | the page cache invariants | not estimated |
| Upper bound on recovered bytes | Without it, recovery may return bytes no call appended | State it under the premise "no crash state holds a page whose CRC slot verifies over bytes the write did not put there" | `torn_page_coincidence` shows the premise is needed | not estimated |
| `read_up_to` into a caller's buffer | The clauses state a new buffer of `with_capacity` only. No clause for `n >= 2^63` | Restate over a caller's buffer (only its capacity matters) | `readUpTo_spec` | not estimated |
| The await of a handle after later calls; `Writer::new`; the flush of full pages | Not covered (`HEADLINES.md`, `realSpec`) | | | not estimated |
| `finalS` credits a started sync only until the next append or sync | Conservative: Rust's pending sync still covers the earlier bytes | Extend `View.finalS` | `started_keep` | not estimated |

### Metadata

| Item | Why it matters | Next step | Rests on | Estimate |
|---|---|---|---|---|
| Other key and value types | Proved for `u64` keys, `Vec<u64>` values, at most 240 keys per sync | Generalize the codec facts of the store | | not estimated |
| Worlds while a started commit is in flight; dropping its handle | The crash statements cover `start_sync` only through its await | State the in-flight worlds | `Pinned.start_sync_pin` | not estimated |
| A destroy that always fails meets the crash statements | Disclosed (Section 2, F146) | Add destroy to the scripts with a clause | `Spec.destroy_ok` | not estimated |

### Exception bound

The crash statements excuse a disk with a torn unit that passes its CRC-32C check. These kinds
need no checksum coincidence and are still excused. Each has a kernel-checked least member in
`Proofs/JournalTornScope.lean`.

| Kind | Least member | Why it stays |
|---|---|---|
| One landed write over part of a unit | copy 0, bytes 7..12 of copy 1 landed (`state2_excused`) | Open: needs a torn predicate that sees a write over part of a unit |
| A torn copy a reopen does not take | the above on the stale copy, the winner whole (`state3_excused`) | Open: the bound may pick either blob |
| A landed resize with no write logged | copy 1 plus one byte, a resize to 12 landed (`state5_excused`) | By design. A reset that fails at 12 logs exactly this, and `checkpoint_open_stopPin` needs it counted as torn |
| For an open only: a page of any section blob | one whole write over part of a page of section 99 (`state6_open`) | By design. The open reads every blob of its partitions. Sync and commit refuse it (`state6_refused`) |

### Unwinding

A panic in Rust runs the drops of each frame it unwinds through. The model does that only in the
bodies that `unwind_edges` in `extractor/targets.toml` selects. Any other body passes the panic
on without the drops of its own frame.

| Item | State | Next step |
|---|---|---|
| Paged writer | 9 bodies selected. 5 not: `append`, `truncate`, `shrink`, `shrink_to_partial`, `Recovery::open` | Select them, with their proof repair: 4 to 8 h |
| Metadata | Selected in the follow-up: `Inner::put`, `Inner::remove`, `Wrapper::empty`. Ready in `wip/`: `Inner::wait_for_pending`, `Metadata::wait_for_sync`, `Inner::destroy`, `Metadata::destroy` (no interface statement changes; one internal law was false and is refuted at the generated wait) | Then the sync group: `Inner::record_pending` under `unwind_edges` with its lent, then `write_next_version`, `Inner::sync`, `Inner::start_sync`, `Metadata::sync`, `Metadata::start_sync` (4 to 6 h). Then `put_sync` and `Inner::normalize` (2 h) |
| Metadata bodies the extractor refuses when selected | `Inner::init` and `Metadata::init` (they await `Inner::load`, which calls std `HashMap::insert`: no model of insert at a panicking hash or eq, also during a rehash); `upsert_sync` (a callable that takes `&mut V` gets no caller drops); `retain` (`BTreeMap::retain` at a panicking predicate is not modelled, a listed defect). An awaiter is selectable only together with what it awaits | Extractor and model work first: a model of `HashMap::insert` at a panic; callables that take lent over `&mut` arguments; `BTreeMap::retain` |
| Fixed journal | No body selected | After Metadata: 6 to 10 h |
| Page cache write paths | No unwind form. A panic under the write guard leaves the cache cell held in the model, where Rust drops the guard first | Unwind edges for the cache guards. Outside every statement's scope today |

Measured before the Metadata selection, generated functions of the headline cones that run no
unwind drops: paged 289 of 455, buffers 97 of 114, Metadata 165 of 246, journal 346 of 534.
`STATUS.md` prints the current counts.

### Dependency models

| Model | What is wrong | Next step |
|---|---|---|
| `Iterator::collect` | Items pulled before a panicking `next`, and the iterator, are not dropped. Listed as a known wrong model | `FromIterator` models that pull the items. The drop order differs by target: `Vec` drops the iterator first, `FuturesUnordered` the collection first |
| `Iterator::fold` | Drops `self` only at its end, not when `next` or the closure panics. Not yet on the pages | Drop `self` and the accumulator at a panic. List it until then |
| The `built_drops` check | Reads binders, not bodies: a model that takes the destructor and drops nothing passes. An associated type made only through another associated type's bound is not seen | A Rust-judged row per model (the `rdx_built` pattern) |
| `Extend::extend`, `Vec::retain`, `HashTable` insert | The state of a `&mut` argument at a panic is not judged | A Rust-judged case per model |
| `Peekable` and `Vec::resize` (both in `wip/`) | No differential std row yet. Today the Rust judges are drop-log tests | Add std rows with elements whose clone and drop are logged |
| 12 hand models that say less than they model; 2 translation defects | Listed on `TRUST.md` | |

### Extractor

| Shape refused | Where it matters |
|---|---|
| An enum whose drop method changes a field it drops after | Structs only today |
| `Peekable`: an unwind edge that drops a peekable whose drop runs code; a destructor bound on an associated type | Located refusals. The shared-borrow rule that `Peekable::peek` needs is in `wip/`. Next: bind `Destruct` of an associated type, then `peek` at an unwind edge (1 day) |
| Disjoint `&mut` windows over one buffer; a body whose built MIR rustc has already taken | `Journal::read` |
| At ad19d7884f: `try_join!` (a closure holding two `&mut`), `pin!`, a log of the runtime `Error` (it holds an `Arc<io::Error>` whose counts are atomics) | Section 4 |

`extractor/not-generated.allow` lists 12 Commonware items that are not generated: 4 to generate,
8 runtime plumbing.

### Pages and differential

| Item | Next step |
|---|---|
| 26 clauses no case judges (F163) | Cases for the 4 `read_up_to` clauses are in `wip/` (16 fixed-seed cases, 3 mutants), not run end to end: run the differential, reports, build and `check.sh` (1.5 h), then the 3 mutants (30 min). Then steps for `Sealed::replay` and `Replay` (8 rows, 3 h) |
| The 5 Metadata `start_sync` rows say no case awaits the handle. False: the cases await it 36 times | Count `start_sync_spec`, `start_sync_pin` by the `start_sync` step and `await_spec` by the await; `start_sync_ok` needs both steps in the healthy list; `sync_started_spec` needs a token for a sync after a start (2 h) |
| The Miri table of `differential/COVERAGE.md` is written by hand; README says "291 mutants", which no file holds | Both fixed in `wip/`: `run.sh` rewrites the table on every run, and the sentence states what `run.sh` enforces |
| No CI job runs the verification | Add one that runs the cycle of Section 6 |

### Mutation

| | |
|---|---|
| Last full run | 297 of 297 caught, 48 of 48 unedited files pass, 214 min cold. On the tree of 10 Dec 11:2xZ: the first commit plus the first 9 of the follow-up's 26 changes |
| On the first commit | 294 of 294 caught (cached verdicts of a cold run, 189 min) |
| Changed since the last full run | 3 new mutants (300 in all), generated code (Metadata unwind bodies, the calls of `to_vec` and `from_fn`), the std models, the differential programs. Most cached verdicts no longer apply |
| Next step | Run the mutation stage on the follow-up tree. PLANNED: about 3.5 h cold |

## 4. The restack

```text
 9 Dec 15:36Z   2d102d652   #6087          <- this PR's Rust (base lean-verification-base)
 10 Dec 00:14Z  the stack rebased onto main 222416851, which brings main's #5477
 10 Dec 01:33Z  8820079dd   #6087 head     extracts; the proofs need the page-lease repair
 10 Dec 18:01Z  ad19d7884f  #6087 head     rebased onto main 1fd9e24e28, which brings #5479;
                                           the runtime crate does not extract yet
```

### At 8820079dd

What extracts: all six crates. The two new shapes (a function pointer stored in data, a struct
that carries a `&mut` out of a call) and the std hash map entry models are in the follow-up. The
head's extractor configuration (the lease fields, the `PageLease` drop root, utils roots, blocked
survey entries) is in `wip/`.

What the proofs need:

1. Mechanical layer. The writer's page cache handle and id became one `lease` field. Done in
   `wip/`: 28 files, 8 mutant anchors moved, mutants check 300 of 300.
2. Behavioural layer, from main's #5477. Dropping a writer now drops a counted `Arc<PageLease>`
   shared with its sealed handles. The last release retires the blob in the page cache under the
   cache lock.

```text
 drop(Writer)
   |-- drop blob
   |-- drop Arc<PageLease> --(not the last)--> decrement the count
   |                       --(the last)------> PageLease::drop -> CacheRef::retire
   |                                             read lock, read head, unlock
   |                                             cached pages left? write lock, push_back, unlock
   '-- drop buffer (the tip)
```

Statements that change, old words and new. All are internal lemmas so far. No interface
statement changed yet.

| Lemma | Old | New |
|---|---|---|
| `drop_writer_eq` | drops the blob handle, then the tip; "the cache reference drops nothing" | drops the blob handle, then the counted Arc of the lease, then the tip |
| `wp_drop_writer_seq` | two steps, the first does not panic | three steps, neither of the first two panics |
| `wp_drop_writer`, `wp_drop_writer_with` | the blob's count holds a reference and no handle reaches it | `Own`: both counts hold a reference, no task holds the page cache, three distinct cells (blob count, lease count, cache cell); `Out`: no tip handle reaches them |
| `Inv` (fields `alive`, `out`), `CountKept`, `Inv.of_clean` | the blob's count facts | `Own` and `Out` |
| new: `CacheIdle`, `wp_retire`, `wp_drop_lease`, `drop_lease_div` | | retire on an idle cache ends with the cache free; the lease drop releases one reference and retires at the last; the counterexample below |
| `Sealed::new`, the open (`PagedWriterOpenEq`) | take the cache and the blob id | take the lease; the open makes a new lease with its own count cell |
| still to do: `within_drop_writer`, `wp_drop_wr` (journal), `wp_drop_sealed`, open and new, seal, `try_snapshot`, `written` | | the footprint of the lease drop; three counts and the cache cell; a clone of the lease Arc |
| interface words: `seal_healthy`, `trySnapshot_unfailed` | "clones of the blob's Arc" | "clones of the blob's and the lease's Arc" |
| interface: `realSpec`, `CacheOkC` | the cache cell holds a cache | "... and the cache cell holds a cache no task holds". The fingerprints of statements that read `CacheOkC` change |

The drop of a writer or sealed handle lies in the statement cone of 37 of 122 headline names and
of 142 interface declarations. It lies in none of the 942 declarations of the four `Spec` modules.

The new premise "no task holds the page cache's lock". In the model a lock that another task
holds is a world no run releases, so the drop never returns there (`drop_lease_div`). In Rust the
holder releases it in bounded time: no await runs under the lock. The premise is acceptable only
when all three hold:

- its necessity is shown, by that counterexample;
- it is an invariant of the runs, proved: the lock is free at every return without a panic and
  never held across an await. It lives in `Own`, part of the writer invariant, so only the start
  world carries it, and a witness meets it there;
- the panic gap is stated on the pages: the guards of the cache's write paths have no unwind
  edge in the model, so a panic under the write lock leaves it held there (Section 3, Unwinding).

The cache lock is a leaf lock. 7 functions take it.

State of the rehearsal at this head, measured by single-module builds (no full build ran):
repaired and building: `PagedWriterInv`, `PagedWriterInvLaws`, `PagedWriterJournal`,
`PagedSealedFields`, `PagedSealedReplay`, `PagedWriterOpenEq`, `PagedWriterPathFlushSpec`,
`PagedWriterPathFlushLaws`, `PagedWriterPathSync`, `PagedWriterPathShrinkTail`,
`PagedWriterFootOps`. Failing next: `PagedWriterFrames` (one counterexample needs the new
premises), `PagedWriterOpen` (build `Own` for the new writer from an idle cache in the start world),
`PagedSealSpec` (seal clones the lease), `PagedWriterPathShrinkRun`, `FixedJournalLawsDrop` (the
journal's writers share one cache cell). About 200 modules behind them are not built yet. The
patch is in `wip/`.

### At ad19d7884f

Main's #5479 drops cached pages below a blob's pruning bound.

- Mechanical: `Cache` gains `pruned`, `PageLease` gains `bound`.
- The runtime crate does not extract. Five bodies were refused. Three classes are closed in
  `wip/`, each with programs equal to Rust: a closure whose whole body is one erased log call
  (`validated_page`), atomic read-modify-writes such as `fetch_max` on weak memory
  (`PageLease::evict`), and std `HashMap` entry methods that return a `&mut` into the map
  (`Entry::or_insert`: `Residency::link`, `Cache::evict`). Not yet validated end to end.
- Still refused with that patch (479 bodies translate): `CacheRef::read_uncached` (`pin!`),
  `PageLease::read_after_miss` (`try_join!`, one closure holding two `&mut`), and, newly found,
  a log of the runtime `Error` in `validated_page` (it holds an `Arc<io::Error>` whose counts are
  atomics), which blocks every such log.
- Behaviour on covered paths: `CacheRef::retire` now reads `pruned` and removes the blob's entry
  first, so `wp_retire` changes. `PageLease::new` makes a new atomic per open. `Writer::prune`
  and `Sealed::prune` are new public functions.

Every repair for #5477 is needed here too.

### Order, estimate, procedure

| Step | Estimate |
|---|---|
| 1. A full check of the extractor patch for ad19d7884f (extract of this PR's Rust must change no generated file) | 3 h machine, 0.5 h fixes |
| 2. The runtime `Error` log: check arguments of `tracing` field values for their drop only, under the assumption the trust page states | 1.5 h, then 1 h for `Result::and_then` and `inspect_err` models if refused next |
| 3. `pin!`: read it as `Pin::new_unchecked` of the field. Behind it `read_uncached` needs `Blob::read_many` (a stream), `try_next` and a Vec of `&mut` slices | 1.5 h, then 1 to 2 days |
| 4. A `join!` / `try_join!` pass like the `select!` pass, with drop-log tests | 1 day |
| 5. Apply the head's Rust to a copy with the head configuration; extract; `mutants.py --check`; apply the mechanical layer from `wip/` | 1 h |
| 6. Behavioural layer, in order: the open and `Writer::new` (3 h); seal, snapshot, written (2 h); frames, shrink, the rest of the paged proofs (3 to 4 h); the journal with the sealed-handle drop (4 to 6 h); Metadata (1 h); the interface words (2 to 3 h) | about 3 working days to a green rehearsal |
| 7. Fingerprint the statements of all 15 interface modules on both trees and list every change; one full cycle (Section 6); the mutation stage | 1 h, the cycle, then about 3.5 h of mutation |

Procedure: rebuild the branch on the stack head as one signed commit of `verification/` and the
`Cargo.toml` line. Then change this PR's base to `deterministic-storage-contract`.

## 5. Direction

A reviewer read the draft. His three points are true of this tree:

- it considers neither cancel safety nor more than one task at a time;
- every theorem has one caller and a finite script;
- what is assumed should be auditable in Rust: write a Rust function, prove that it does not
  panic, and the function is the property.

Every headline is one task running a finite script of public calls, of any length, with its own
background requests interleaved. No statement says that a cancelled future leaves a state the
next call or a reopen accepts.

The decision: the next theorems are properties written as plain Rust functions. They are
extracted like the production code and proved not to panic for every input and every schedule,
failure and crash point. Today's interface specs stay as the lemma layer under them.
`PROPERTIES.md` gives the form, the checks against vacuity, the first four properties and what
the extractor needs.

## 6. How to work on this tree

### One validation cycle

Measured on the cycle of the first-pass tree (10 Dec 06:12Z to 07:39Z) on 16 cores and 32 GB,
shared with other builds. Run from the repository root.

| Step | Command | Time |
|---|---|---|
| 1 | `verification/extractor/extract.sh` | 2 min |
| 2 | `python3 -B differential/mutants.py --check` (in `verification/`) | seconds |
| 3 | `verification/lean/reports.sh`, then `lake build` in `verification/lean` | 43 min |
| 4 | `reports.sh` and `lake build` again: some reports read the build | 15 min |
| 5 | `verification/check.sh` | 4 min |
| 6 | `verification/extractor/tests/run.sh` | 15 min (47 min on a busier machine) |
| 7 | `DIFF_COVERAGE=0 verification/differential/run.sh 200 1 20000 0` (the cases) | 7 min |
| 8 | `verification/differential/coverage.sh` (`run.sh` without `DIFF_COVERAGE=0` runs it): rewrites `differential/COVERAGE.md` | 9 min |
| 9 | the mutation stage: `python3 -B differential/mutants.py -j 3 <dir>`, over the inputs the differential driver writes into `<dir>` | 189 to 214 min cold, 2 min from the verdict cache |

`reports.sh` alone takes about 15 min: `Headlines.lean` elaborates on one thread. The build fails
on a `sorry`, on an axiom beyond Lean's three, on a stale generated page and on a stale clause
tally.

### Rules that cost us when broken

- Dry-run a list of patches before applying it: `git apply --check`, in order. Never check out
  the whole index over a work tree with unstaged Rust.
- Run `mutants.py --check` right after `extract.sh`. A stale mutant row shows in seconds, not
  after the build.
- A patch that adds clause rows runs the differential's clause tally in its own check.
- Never land a premise removal and a new clause of the same cone together.
- Before calling a pass done, have it audited independently by a reviewer who did not write it.
- State over the public interface only.
- Each new statement comes with a witness, a refused wrong implementation, and the least member
  of each exception.
- A fix names its class and closes the class. Each fix is audited again.

### Rulings in force

- The Rust stays unmodified. The verification adapts to it.
- Checksum coincidences are out of scope.
- Allocation failure: a size that cannot be represented returns `OffsetOverflow`. A size the
  host cannot back aborts.
- A model of a dependency stands alone. It says what the dependency does for every caller, from
  its docs and source, and Rust judges it (the differential std suite). A part it leaves out is
  refused by the extractor and listed on `TRUST.md`.

## 7. Work in progress (`verification/wip/`)

Work that is not in the follow-up commit is in `verification/wip/patches/`. Its
`README.md` lists each patch: what it is, its state, what it applies on, and the next step. A
READY patch passed its own check on the tree it names: extract, mutants check, reports, full
build, `check.sh`, and the extractor tests when it touches the extractor. A WIP patch did not,
and its row says what ran. Apply them in the listed order, with `git apply --check` first. These
patches exist only in this branch.
