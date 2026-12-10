# Verification

Machine-checked proofs about Commonware's Rust: the paged buffer, the Metadata store and the
fixed journal of the storage crate, and the runtime code they call. The Lean definitions the
proofs talk about are generated from the code that the Rust compiler builds, and the Lean
kernel checks every proof. The Rust crates carry no annotation for the proofs: the generated
tree is what the crates of this repository produce (check.sh). Those crates are Commonware's
main with the pull requests #6017, #6018, #6053, #6054 and #6087 applied, in that order, as
those pull requests stood on 9 Dec 2026 at 15:36 UTC. They have been rebased since, and this
tree is not generated from what they hold now.

## What a reader may rely on

Per component: what the kernel checked, stated over the public functions and their documented
behaviour, on the documented `Storage` and `Blob` contract with crashes (not a backend). Each
file holds the theorems named in parentheses, and HEADLINES.md prints each statement with its
four outcomes (Ok or Err, panic, crash, divergence) and everything it rests on.

```text
 Paged writer (runtime/src/utils/buffer/paged)            Proofs/Interface/PagedReal.lean
   proved      the generated writer has an instance of the interface Spec, one clause per
               covered call: Recovery::open, the scan and truncate, append, size, needs_sync,
               reads, read_up_to, read_range, read_tail, sync, start_sync, wait_for_sync,
               try_snapshot,
               snapshot, seal, the await of the handle start_sync or seal returns,
               Sealed::replay and the methods of Replay (realSpec). On a
               healthy run every call of a script returns Ok (open_script_healthy_real),
               and so do start_sync or seal and the await of the handle each returns
               (startSyncAwait_healthy, sealAwait_healthy).
               After a crash at any point of a script, recovery returns bytes that start
               with the bytes synced at the end of every prefix of the script that returned
               Ok, by sync or by start_sync then wait_for_sync, a crash in a later failed
               call included (prefix_then_reboot_real). A
               lower bound only: without a premise on the checksum no upper bound holds,
               a torn page write whose CRC slot verifies recovers bytes no call appended
               (torn_page_coincidence). The older script_then_reboot_real gives only the
               bytes synced before the script
   premises    the page cache meets CacheOk, as the one CacheRef::new returns does
               (newCache_spec). No append completes a page. Reads lie in the page that
               holds the end, or read no byte (at any offset). Room for two pages below
               the file limit. The open that returned the blob handle is still alive,
               as it is for every Blob a caller holds (no clause is false without it,
               and the replay clauses use it)
   not proved  the flush of full pages, Sealed reads below the last page except through a
               replay, Writer::new, seek_to_range, ensure on a healthy run, a
               nonempty chunk. The await of a handle of start_sync or seal after later
               calls. No case of the differential suite calls read_range, read_tail,
               Sealed::replay or a method of Replay (differential/CLAUSES.md)
 Buffers (runtime/src/iobuf)                              Proofs/Interface/BufReal.lean
   proved      IoBuf and IoBufs show their bytes through their public functions, and each
               call keeps the bytes of every other held buffer (realSpec)
   not proved  IoBufMut, IoBufsMut, the Buf trait, split_to, try_into_mut, Clone
 Metadata store (storage/src/metadata)                    Proofs/Interface/MetadataReal.lean
   proved      init on an empty storage returns a store of no entry, each covered call does
               what its doc says, and on a healthy machine init, sync and destroy return Ok
               (realCreated, realSpecFull). After a crash at any point and reopens that may
               crash again, init returns, if Ok, the synced entries or those of a point of
               the script (script_then_open_real), and once a prefix of the script
               returned Ok, the synced entries at its end or later ones
               (prefix_then_open_real). Both but for a disk that holds a copy torn in the
               world of the crash (TornAt), or what a reset left of it, that passes the
               CRC-32C check (realPinned). Not every such disk needs a checksum
               coincidence: Checksums lists crash states that need none. A rolled back
               commit never comes back (no_resurrect_real)
   premises    Metadata<E, u64, Vec<u64>> with at most 240 keys at each sync; a partition
               name the storage accepts (at most 255 bytes); blobs of the default version,
               which no run of the store breaks (versions_default_of_run)
   not proved  other key and value types, stores whose commit takes several writes. That
               dropping the handle start_sync returns neither cancels the sync nor loses a
               failure, which its doc promises
 Fixed journal (storage/src/journal/contiguous/fixed.rs)  Proofs/Interface/JournalReal.lean
   proved      Journal::init on an empty storage returns a journal of no item; size,
               pruning_boundary, sync, commit and append on its fast path return what their
               docs say, and on a healthy machine Ok (realFresh, realAppends,
               live_script_real, script_healthy_real)
   premises    u64 items in one blob, less than one page buffered, a partition prefix of at
               most 246 bytes, no blob in the legacy partition, the page cache built by the
               caller. Some statements also take LawProof.OwnerDropsRun, which no theorem
               proves (Unsafe code and raw memory): HEADLINES.md lists those apart from the
               headlines, and STATUS.md counts the headlines of each component
   not proved  what a crash leaves: the crash states meet a relation Keeps that only the
               clause of init on a crash state pins, and the journal has no instance of
               that clause (init_spec of Spec) yet. So no statement shows that sync or
               commit makes the items durable: the same statements hold of a journal whose
               sync and commit write nothing. Journal::read is not generated, so no
               statement says what a read returns. The rollover to a new blob, prune,
               init_at_size, snapshot, a journal whose blobs lie in the legacy partition
 Storage model (Commonware/Runtime)                       Runtime.Disk.*, Prog.*
   proved      facts of the model itself: a crash after a completion leaves a crash state
               of the disk before it (Disk.complete_crashStates_subset); a run is crash safe
               when each of its issues is (Prog.run_crashSafe)
```

Out of scope by the owner's rule: a torn image whose CRC-32C verifies by coincidence. Not
modelled: an allocation that the host cannot back, which aborts the Rust process. A statement
whose proof still takes a premise no theorem proves is listed apart in HEADLINES.md, with why.

Not proved for any component: what happens after a panic. Rust then runs the destructors of
the live locals while it unwinds. The model runs them only in the bodies that the targets key
`unwind_edges` selects (State of the claims lists them). A body that it does not select passes
a panic on to its caller without the drops of its own frame. It selects some bodies of the
paged writer and of Metadata, and none of the journal, so a panic inside a journal call runs no
drop of the journal's own frames. A statement whose post excludes a panic shows that no panic
happens, so it is not affected. A statement that allows a panic, or states a fact of every world
a run passes through, says nothing of the worlds those destructors pass through (Destructors).

A reader new to the tree has four questions. Each has a short answer here and a full one in a
generated report.

```text
 question                    short answer                                   in full
 what is proved              the headline theorems, stated over the public  HEADLINES.md
                             functions of the crates and their documented
                             behaviour, and the internal lemmas their       LEMMAS.md
                             proofs use
 about which code            the MIR that rustc builds for the extracted    targets.toml,
                             crates, for one build profile                  DESIGN.md
 resting on what             the meaning of Rust, the models of the         TRUST.md
                             dependencies and of the runtime contract,
                             the extractor, the Lean kernel
 what could still be wrong   models known to differ from what they          TRUST.md,
                             model, known defects of the translation,       State of the
                             assumed laws, code without a body, and what    claims below
                             no theorem covers
```

## From Rust to a checked theorem

```text
 runtime/src  storage/src  utils/src  codec/src ...     the production crates, as they are
        |
        |  rustc builds the MIR of every function: before optimisation, before the
        |  borrow checker, which the same compiler run then goes on to run
        v
 extractor/  (a rustc driver)                           refuses, with a source location,
        |                                               what it cannot translate soundly
        v
 lean/Commonware/Extracted/**      generated Lean: one definition per Rust function
        |
        |  given meaning by
        v
 lean/Commonware/Core/**           the meaning of Rust: effects, the world, cells, memory,
                                   interleaving, the rules proofs use
 lean/Commonware/Std/**            models of what is not generated: core, alloc, std, bytes,
 lean/Commonware/Runtime/**        futures, tokio, and the Storage and Blob contract with crashes
        |
        v
 lean/Commonware/Proofs/**         theorems about the generated definitions
 lean/Commonware/Glue/**           generated traits mapped to the runtime model
        |
        |  lake build: the kernel checks every proof, the guards check every module,
        |  and the reports below must equal what the theorems give
        v
 HEADLINES.md  TRUST.md            generated: what is promised, what it rests on
 LEMMAS.md                         generated: the internal lemmas and what each serves
 STATUS.md                         generated: each component, its headlines, what each rests on
```

## The trust boundary

A headline is a theorem about generated definitions. Between it and the running system stand
parts that nobody proves. Each is listed by name in TRUST.md, and each headline of HEADLINES.md
names the parts its statement reaches.

```text
 +----------------------------------------------------------------------------------------+
 | checked by the Lean kernel                                                             |
 |   every proof of every theorem about the generated definitions                         |
 +----------------------------------------------------------------------------------------+
 | written by hand: compared with Rust, not proved                       TRUST.md group   |
 |   Core           the meaning of Rust                                       (a)         |
 |   Std            models of core, alloc and std                             (b)         |
 |                  models of other crates: bytes, futures, tokio ...         (c)         |
 |   Decls          Commonware code not generated yet, declared without       (d)         |
 |                  a body: a theorem that reaches it holds whatever it does              |
 |   Std/Handle     the runtime's task handle                                 (d2)        |
 |   Runtime        the Storage and Blob contract, with crashes               (e)         |
 |   Glue           the generated runtime traits mapped to that contract      (f)         |
 |   targets.toml   what is extracted and what stays declared, each entry with a reason   |
 +----------------------------------------------------------------------------------------+
 | trusted tools: rustc's MIR, the extractor, Lean and its kernel                         |
 +----------------------------------------------------------------------------------------+
 | outside the model: the tokio and io_uring backends, the file system, the executor      |
 | and its wakers, other build profiles and targets                                       |
 +----------------------------------------------------------------------------------------+
```

## State of the claims

What this tree shows, what it assumes, and what is known to be wrong. The block below is
counted from the theorems by the command that writes HEADLINES.md and TRUST.md
(lean/Commonware/Core/TrustPage.lean), and the build fails when it differs from what that
command computes.

<!-- Written by verification/lean/reports.sh up to the end marker. Do not edit. -->
```text
 proved      18 headline theorems: 14 over the public functions of the crates and their
             documented behaviour (Proofs/Interface, which the statement guard checks), 4
             about the storage and crash model. Each states its outcomes as HEADLINES.md
             prints them. The kernel checks every proof. No headline uses an axiom beyond
             propext, Classical.choice and Quot.sound.
 lemmas      59 more listed theorems are internal lemmas (LEMMAS.md): outside
             Proofs/Interface, they may name internal functions or private fields, and they
             may change with any refactor. The proofs of the interface headlines use 23 of
             them and none uses 36
 rests on    besides generated code, the meaning of Rust, the models of dependencies and the
             kernel. Headlines whose statement reaches:
               uninterpreted Commonware code (the claim holds whatever it does)     6
               uninterpreted code or types of dependencies, no model               13
               uninterpreted values of hand models                                 14
               a model that says less or other than what it models                 14
               a hand model of Commonware's own code                               13
               the storage and crash model or a glue instance                      18
               a trusted entry of targets.toml (HUMAN)                             14
                 by kind of claim: observability 14, hand model 13, destructor 13, cell 14,
                 invariant 14, event panic 6
               an entry of targets.toml whose check does not run yet (CHECKABLE)   14
               premises about code written inline                                   0
               none of these                                                        0
 instances   the 25 generated modules close Lean's search to the instances of Rust classes
             (Core/ExtractedGuard.lean). Lean's own classes and some classes of the hand
             models stay open: Lean's search picks their instances
 assumes     14 theorems take a law about code that is assumed, not proved. The build lists
             each such theorem apart, never as a headline (HEADLINES.md, Not headlines: they
             rest on an assumed law). No headline takes one. The laws are below
 findings    15 theorems: counterexamples and limits, listed apart
 scope       out of scope by the owner's rule: a torn image that passes its checksum. The
             statements name it once, as a scope assumption (HEADLINES.md, Findings)
 vacuous     0 theorems: a theorem shows a premise false at the generated store. Listed
             apart, not as headlines
 wrong       12 models say less or other than what they model for some caller, and the
             statements of 14 headlines reach one (TRUST.md, Models that say less or other
             than what they model). 2 defects of the translation are known and not fixed
             (TRUST.md, Known defects of the translation). No entry of targets.toml admits a
             known defect.
 unwinding   a panic runs the drops of its unwind in the bodies that the targets key
             unwind_edges selects: commonware_codec::*, commonware_formatting::*,
             commonware_cryptography::*, commonware_utils::*,
             commonware_storage::metadata::storage::Inner::put,
             commonware_storage::metadata::storage::Inner::remove,
             commonware_storage::metadata::storage::Wrapper::empty,
             commonware_runtime::iobuf::owner::OwnerCell::get,
             commonware_runtime::iobuf::owner::OwnerCell::retain_mut,
             commonware_runtime::iobuf::owner::OwnerCell::set,
             commonware_runtime::iobuf::owner::Owner::with_refs,
             commonware_runtime::iobuf::buf::IoBuf::try_into_mut,
             commonware_runtime::iobuf::buf::IoBuf::split_to,
             commonware_runtime::iobuf::buf::IoBuf::From_bytes_bytes_Bytes::from,
             commonware_runtime::iobuf::buf::IoBuf::Buf::copy_to_bytes,
             commonware_runtime::iobuf::buf::Bytes::From_commonware_runtime_iobuf_buf_IoBuf::from,
             commonware_runtime::iobuf::buf::Vec_U8_Global::From_commonware_runtime_iobuf_buf_IoBuf::from,
             commonware_runtime::iobuf::buf::resolve_range,
             commonware_runtime::iobuf::buf::IoBufMut::freeze,
             commonware_runtime::iobuf::buf::IoBufMut::Buf::copy_to_bytes,
             commonware_runtime::iobuf::buf::IoBufMut::From_commonware_runtime_iobuf_buf_IoBuf::from,
             commonware_runtime::iobuf::bufs::IoBufs::append,
             commonware_runtime::iobuf::bufs::IoBufs::prepend,
             commonware_runtime::iobuf::bufs::IoBufs::canonicalize,
             commonware_runtime::iobuf::bufs::IoBufs::from_chunk_deque,
             commonware_runtime::iobuf::bufs::IoBufs::Buf::copy_to_bytes,
             commonware_runtime::iobuf::bufs::IoBufsInner::Clone::clone,
             commonware_runtime::iobuf::bufs::IoBufsMut::freeze,
             commonware_runtime::iobuf::bufs::IoBufsMut::Buf::copy_to_bytes,
             commonware_runtime::iobuf::bufs::Builder::new,
             commonware_runtime::iobuf::bufs::Builder::finish,
             commonware_runtime::iobuf::bufs::fill_vectored_from_chunks,
             commonware_runtime::iobuf::buf::IoBufMut::truncate,
             commonware_runtime::iobuf::buf::IoBufMut::clear,
             commonware_runtime::iobuf::buf::IoBufMut::BufMut::put_slice,
             commonware_runtime::iobuf::buf::IoBufMut::BufMut::put_bytes,
             commonware_runtime::iobuf::buf::IoBufMut::From_RefSlice::from,
             commonware_runtime::utils::buffer::paged::cache::Batch::read,
             commonware_runtime::utils::buffer::paged::cache::BatchRead::starting,
             commonware_runtime::utils::buffer::paged::cache::BatchRegistry::find_unpublished,
             commonware_runtime::utils::buffer::paged::cache::BatchRegistry::unregister_retired,
             commonware_runtime::utils::buffer::paged::cache::CacheRef::read_cached,
             commonware_runtime::utils::buffer::paged::cache::RetireGuard::Drop::drop,
             commonware_runtime::utils::buffer::paged::cache::Subscription::Drop::drop,
             commonware_runtime::utils::buffer::paged::cache::Subscription::joining,
             commonware_runtime::utils::buffer::paged::cache::Subscription::starting,
             commonware_runtime::utils::buffer::paged::cache::Subscription::take,
             commonware_runtime::utils::buffer::paged::cache::cacheable_page,
             commonware_runtime::utils::buffer::paged::cache::fetch_cacheable_page,
             commonware_runtime::utils::buffer::paged::validate_read_ranges,
             commonware_runtime::utils::buffer::paged::writer::Writer::read_up_to,
             commonware_runtime::utils::buffer::paged::writer::Writer_Append::read_page,
             commonware_runtime::utils::buffer::paged::writer::Writer_Append::read_range,
             commonware_runtime::utils::buffer::paged::writer::Writer_Append::read_tail,
             commonware_runtime::utils::buffer::paged::read::Inflight::wait,
             commonware_runtime::utils::buffer::paged::read::Replay::new,
             commonware_runtime::utils::buffer::paged::read::ReplayBuf::push,
             commonware_runtime::utils::buffer::paged::read::PageReader::new,
             commonware_runtime::utils::buffer::paged::validate_physical_page,
             commonware_runtime::utils::buffer::paged::get_page_with_checksum_from_blob,
             commonware_runtime::utils::buffer::paged::tip::Buffer::replace,
             commonware_runtime::utils::buffer::paged::tip::Buffer::from,
             commonware_runtime::utils::buffer::paged::read::PageReader::top_up,
             commonware_runtime::utils::buffer::paged::sealed::Sealed::read_up_to,
             commonware_runtime::utils::buffer::paged::sealed::Sealed::replay,
             commonware_runtime::utils::buffer::paged::tip::Buffer::append,
             commonware_runtime::utils::buffer::paged::tip::Buffer::retire_tail,
             commonware_runtime::utils::buffer::paged::tip::Buffer::drain_full_pages,
             commonware_runtime::utils::buffer::paged::writer::Writer::append_full_pages,
             commonware_runtime::utils::buffer::paged::writer::Writer::to_physical_pages,
             commonware_runtime::utils::buffer::paged::writer::Writer::recoverable_prefix_len_at_most,
             commonware_runtime::utils::buffer::paged::writer::Writer_Append::read_last_valid_page,
             commonware_runtime::utils::buffer::SyncState::resize,
             commonware_runtime::utils::buffer::SyncState::start_sync,
             commonware_runtime::utils::buffer::SyncState::sync,
             commonware_runtime::utils::buffer::SyncState::wait_for_pending,
             commonware_runtime::utils::buffer::SyncState::write_at,
             commonware_runtime::utils::buffer::paged::writer::Writer::wait_for_sync,
             commonware_runtime::utils::buffer::paged::writer::Writer::append_owned,
             commonware_runtime::utils::buffer::paged::writer::Writer::flush_internal,
             commonware_runtime::utils::buffer::paged::writer::Writer::replay,
             commonware_runtime::utils::buffer::paged::writer::Writer::start_sync,
             commonware_runtime::utils::buffer::paged::writer::Writer::sync,
             commonware_runtime::utils::buffer::paged::writer::Writer_Recovering::sync_shrunk_page,
             commonware_runtime::utils::buffer::paged::writer::Writer_Append::seal,
             commonware_runtime::utils::buffer::paged::writer::Writer_Append::sealed_handle,
             commonware_runtime::utils::buffer::paged::writer::Writer_Append::snapshot.
             Every other body ends the run at the panic, without the drops Rust runs while
             it unwinds (README.md, Destructors)
 tested      by the differential suite, as its last run wrote differential/COVERAGE.md: 821
             generated functions. Tested against the Rust: 163 (by harness: pure 64, forward
             6, async 94, join 5), of which 22 branch and ran on every arm and 141 have no
             branch in their own body and ran. A harness calls 106 more: 106 ran on some
             arms only, 0 never ran. 141 of the tested and called reach code without a body,
             412 more reached. Ran 580, arms 1532 of 2739: an arm is a branch of the
             function's own body. In headline cones 671: every arm 22, no branch and run
             127, called, not run on every arm 83, reached 397, ran 527. Not reached: no
             case yet 23, generic 17, closure: runs inside its parent 55, needs the storage
             model 44, async 1. These counts are older than this tree, which has 830
             generated functions: 9 that the file does not list, and 0 that it lists are
             gone. A run of verification/differential/run.sh rewrites the file. Headlines
             whose statement reaches no generated function that a case ran: 4 of 18.
 ungenerated 12 Commonware items are not generated (extractor/not-generated.allow): 4 still
             to generate, 8 modelled with the runtime this phase. Headlines whose statement
             reaches one: 6 of 18. TRUST.md lists each item with why and the headlines that
             reach it.
```

The assumed laws of the theorems listed apart: what each says, and what would prove it
(the reasons of its entries in the pending list of the guard, Proofs/BundleRegistry.lean).
The column theorems counts every listed theorem whose statement takes the law: those
listed apart and the lemmas and findings that take it too.

```text
 law                     theorems  status
 LawProof.OwnerDropsRun        13  no real instance
   says           The premise of a footprint fact whose run reaches the drop of a `Bytes`
                  through the table `od`: every destructor the table runs performs only
                  buffer effects that are no lock and no rlock. The runtime's table meets it
                  whenever the table of the owner types it does not decode does
                  (`ownerDropsOver_run` of `WithinGen.lean`). So a theorem at the runtime's
                  table assumes it of `Commonware.RawBytes.callerOwners` alone: of the
                  `Drop` of a caller's owner type.
 FixedRecovery.SizedIn          2  no real instance
   says           The size law for the writers stored in a map: `size` of each of them
                  returns its byte size `sz wr` and does nothing else. The extracted
                  `Writer::size` adds two fields with an overflow check, so the law cannot
                  hold of every value of the writer type. It holds of a writer whose buffer
                  end fits a `u64`.
   proved when    Writer::size is generated now: prove the size model
```
<!-- End of the written part. -->

A theorem rests on everything its statement reaches. A function that has no body in Lean
makes the theorem hold for every behaviour of that function, so the theorem says nothing
about what it does:

```text
 theorem about f      f is generated, f calls g        the proof cannot unfold g:
                      g has no body in Lean            the claim holds for every g
                      (not generated yet, no model)    of g's type, so it says
                                                       nothing about what g does
```

So HEADLINES.md names, under each headline, every such function with why it is not
generated, every hand model of Commonware's own code, every model it reaches that is known to
differ from what it models, and every trusted entry of targets.toml that its statement
reaches. TRUST.md has the same as one table.

A theorem whose statement takes an assumed law, a premise about code that has a body in Lean
and that no proof has shown, is no headline: the command lists it apart, whatever its entry in
Proofs/Headlines.lean says. The table at the end of the block says what each such law states
and what would prove it. A theorem of a module outside Proofs/Interface and the storage model
is no headline either, whatever its entry says: LEMMAS.md lists it as an internal lemma, with
the interface statements whose proofs use it.

## What a headline says

Each entry of HEADLINES.md has the same parts, all but the sentence printed from the theorem:

```text
 ### Commonware.Proofs.<...>.<name>                the Lean name
 About generated code: <rust path>.                the functions the conclusion is about
 Target: <one sentence>                            written by hand: what it says, with its
                                                   restrictions
 <the statement as Lean prints it>
 outcomes:
   terminal: return stated, panic never, crash stated, divergence never (total)
 premises about code (...):                        registered hypotheses, or none
 premises about constants written directly without a body:
 rests on ...                                      what the statement reaches besides
                                                   generated code, the meaning of Rust,
                                                   models of dependencies and Lean
 definitions of the proofs the statement uses      by module
 instances: ...                                    whether Lean's search is closed
 differential: cases ran r of the n generated      how much of the code the claim is about
   functions the statement reaches, and a of       a differential case ran: all the code
   the b that the conclusion is about              the statement reaches, and the functions
                                                   its conclusion names
 world premises: <n>, listed in TRUST.md           what must hold of the starting world
 flags: <n>                                        for example: every visited world,
                                                   weak atomic ordering, pending in the cone
```

Read the statement, not the sentence, when it matters. The four outcomes of a run are a
return (Ok or an Err value), a panic, a crash of the process and divergence. A post that
accepts divergence is partial: a run that never ends meets it.

## What could still be wrong

The proofs are checked. What they are about is where a mistake can hide:

```text
 a model differs from what it models     TRUST.md, Models that say less or other than what
                                         they model. Each headline names those it reaches
 the translation differs from Rust       TRUST.md, Known defects of the translation: known
                                         places, not fixed yet. Unknown ones: see the
                                         differential suite, which samples, and the
                                         extractor tests, which pin refusals
 a premise is false of the real code     assumed laws are listed apart. A premise about the
                                         starting world is printed with each headline, and
                                         TRUST.md section (g) lists them
 code has no body in Lean                the claim holds whatever it does: each headline
                                         names such code under "rests on"
 the specification says less than meant  predicates such as Backed, Holds and OldOrStop say
                                         what they mean on bytes in their documentation. A
                                         reader must check them
 what no theorem covers                  Known limits, at the end of this page
```

## Run it

```bash
verification/extractor/extract.sh        # regenerate the Lean from the Rust
(cd verification/lean && lake build)     # check every model, every proof, every guard
verification/check.sh                    # the generated tree is what the Rust produces today
verification/extractor/tests/run.sh      # programs the extractor must accept or must refuse
verification/differential/run.sh         # production Rust against the Lean, same inputs
(cd verification/lean && ./reports.sh)   # rewrite HEADLINES.md, HEADLINES-CONES.md, LEMMAS.md,
                                         # TRUST.md, STATUS.md, BUNDLES.md and the written part
                                         # of this page, then check the names the pages mention
verification/refactor/run.sh             # refactors of the Rust that keep the pub API: does an
                                         # interface statement change, what do the proofs cost
```

The extractor needs the nightly that `extractor/rust-toolchain.toml` pins, with `rustc-dev`.
Lean is pinned in `lean/lean-toolchain` and installed by `elan`. The build fails on a `sorry` in
any module, on an axiom beyond Lean's three, on a stale report, and on each check of
[What keeps the claims honest](#what-keeps-the-claims-honest) that the build runs.

The build checks the reports, not `check.sh`. `lean/Commonware/Proofs/BundleRegistry.lean`
runs `#check_bundles "BUNDLES.md"`, and `lean/Commonware/Proofs/Headlines.lean` runs
`#headlines`, which computes `HEADLINES.md`, `LEMMAS.md`, `HEADLINES-CONES.md`, `TRUST.md` and
the written part of this page, and
`lean/Commonware/Core/LibraryChecks.lean` runs `#status_page`, which computes `STATUS.md` from the
entries that `#headlines` records. Each command
compares the text it computes with the checked-in file (`syncFile` in
`lean/Commonware/Core/BundleCheck.lean`) and logs an error on any difference, so `lake build`
fails on a report that is stale, edited or missing.
`reports.sh` sets `COMMONWARE_WRITE_REPORTS`, under which the three commands write the files
instead of comparing them.

## Layout

```text
verification/
  README.md  DESIGN.md           this page, the design of record
  HEADLINES.md  TRUST.md         generated reports: what is promised, what it rests on
  LEMMAS.md  HEADLINES-CONES.md  generated: the internal lemmas, the cone of each theorem
  STATUS.md                      generated: the status of each component
  targets.toml                   what to extract, what stays declared, with a reason each
  fields.toml                    the proof-side name and the order of each field of the structs
                                 that the proofs name (Core/FieldTable.lean)
  check.sh                       generated tree is current, nothing absolute, allowlist exact,
                                 drops agree with rustc's
  extractor/                     the rustc driver, its tests, not-generated.allow
  differential/                  Rust side of the differential tests
  rc11/                          the RC11 checker of Core against herd7's rc11.cat
  refactor/                      the refactor test: Rust refactors that keep the pub API, the
                                 proof repair of each, run.sh and its runs (RUNS.tsv)
  lean/Commonware/
    Core/                        meaning of Rust: effects, world, cells, memory, interleaving
    Runtime/                     the Storage and Blob contract as a model, with crash cuts
    Std/                         models of core, alloc, std and third-party items
    Extracted/                   generated
    Glue/                        generated trait classes connected to the Runtime model
    LawProof/                    the buffer laws proved from the generated iobuf code
    Proofs/                      theorems
    Differential/                Lean side of the differential tests
```

## The rule

Commonware code is generated. Dependencies are modelled. Proofs are about the generated code.

```text
 kind of code                              how it enters Lean          where it is listed
 Commonware library code, with the unsafe   generated from MIR          Extracted/**
 buffer code over raw memory
 core, alloc, std, bytes, futures, tokio   a hand-written model that   TRUST.md groups (b), (c)
                                           quotes the documentation
 the runtime boundary: Storage, Blob,      a model of the documented   TRUST.md groups (d2), (e)
 and the runtime's own poll plumbing       contract
 Commonware code not generated yet         declared without a body     extractor/not-generated.allow
                                           (an assumption)
```

A model must allow every behaviour of the real thing, and may allow more. A theorem that holds
for every behaviour of the model then holds for the real code. A model that misses a behaviour
breaks that argument. So a model of a dependency states what the dependency does for every
caller, from its documentation and source, never what today's callers happen to need. Where a
model is known to fall short of that, TRUST.md lists it under Models that say less or other
than what they model, and each headline whose statement reaches it names it. Where the storage
model allows less than the Storage and Blob docs, the difference is a premise, listed under
Storage contract points the model narrows.

## A program is a tree of effects

Every generated function has type `... -> M a`. A value of `M a` is a tree. Its leaves are
the ways a computation can end. Its inner nodes are effects, each with one subtree per
possible answer.

```text
 leaves       ret a      returns a
              panic      a Rust panic (overflow check, index, unwrap, assert)
              ub         undefined behaviour (no specification accepts it)
              abort      the process ends itself
              div        never returns

 effects      draw       read one answer of the oracle
              issue r    hand a storage request to the runtime, get a ticket
              wait t     suspend until ticket t is complete        <- the process may die here
              poll t     ask once whether ticket t is complete
              cell op    one atomic step on process memory (locks, atomics, allocations)
              yield      let other tasks run                       <- the process may die here
              emit e     append an event to the trace
              weak op    one step on weak-ordering memory (see Atomic orderings)
              sleep      a poll loop got Pending: wait for a wake  <- the process may die here
                         that may never come (a task operation)
              panicking  std::thread::panicking(): the world answers false
              tls k p    the thread-local static k: its value, then p stored there

 marks        push c     register cleanup c: what a drop of the future at this point must
              pop, here  still run (see Destructors). A mark is a node with one subtree
                         and no effect
```

The world is what an interpreter threads through the tree (`Core/World.lean`):

```text
 World
   disk        every blob: durable bytes and a log of unsynced mutations
   pending     requests issued and not yet completed
   done        replies of completed requests
   next        the ticket the next request gets
   tape, pos   the oracle: an infinite stream of numbers and a read position
   cells       process memory: lock cells, atomic cells, heap allocations
   trace       issue and completion events, and the values of thread-local statics
   weak, views memory and per-task views of the weak-ordering model (see Weak orderings)
```

Nothing in the model is random and nothing is hidden. Every choice the code does not make
itself is a number read from the tape: which task runs next, whether a request fails and
how, whether the process dies at a crash point, which pending request completes in the
background. A theorem is stated for every tape. So it covers every schedule, every injected
failure and every crash point of the model.

A specification says which outcomes are allowed, one predicate per outcome:

```text
 wp m Q w        from world w, every run of m ends in an outcome Q accepts
   ok a w'       returned a in world w'
   panic         a panic is accepted            (False in most headlines)
   crash w'      the process died in world w'
   div           divergence is accepted         (False in total statements)
   ub            never accepted

 wpv V m Q w     wp, and V holds in every world the run passes through
```

HEADLINES.md prints, for each headline, which of the four are excluded, which are allowed,
and which carry a statement.

## Crashes

The disk model follows the documented contract of `Blob`: a write that no completed sync
covers may be torn.

```text
 one blob:   durable bytes | log: write@0 [ab]   write@2 [cd] SYNC   resize 3
                                     \             \                   \
 a crash keeps, for each logged      any subset     all of it           the length stops
 mutation independently:             of its bytes   (WriteOptions::     anywhere on the way
                                                    SYNC)

 a torn write that extends the blob may also leave it at any length up to the write's end
 the log is replayed oldest first: where two writes both landed, the later one wins

 crashStates w d :  d is a disk some such choice leaves, for the log and the
                    requests in flight in world w
```

A crash-safety theorem has the shape "for every crash state `d` of every world the operation can
stop in, `d` satisfies the invariant". Recovery theorems start from `reboot d` (the disk
`d`, no pending request, no process memory) plus the memory the caller builds before it opens
the store, the page cache among it. A reboot alone meets no premise of an open: the page cache's
id counter is an atomic of the weak memory, which a reboot empties (HEADLINES.md, findings
reboot_no_cache and openBytes_reboot).

Where can the process die? The model has crash points at `wait`, `yield`, `sleep` and `abort`
(Core/Exec.lean). A real
process can die anywhere. `Runtime/DeathPoints.lean` proves what closes the gap, and where it
does not close:

```text
 run:   issue a -- wait a -- cell op -- issue b -- wait b -- issue c -- return
          ^           ^         ^          ^          ^          ^
          |           |         |          |          |          death here: no later wait
          +-----------+---------+----------+----------+          can stand for it
          a death at any of these leaves a disk that is a crash
          state at a modelled crash point of a run with the same
          answers so far (Prog.death_covered)

 statement form                                   covers a death at
 wpv, Always (every visited world)                every point
 wp for every tape that states the invariant at   every point  (M.crashSafe_of_wp)
 the return too and excludes panic and divergence
 wp that states it at crash outcomes only         every point up to the last wait, yield or
                                                  sleep
```

`M.crashSafe_of_wp` needs the invariant to be one predicate on disks, the same for every tape,
and it concludes for the visited worlds whose disk is well formed.

Checksums. A torn write can leave bytes whose CRC-32C verifies by coincidence. The owner's
rule puts such a coincidence out of scope, and a statement names it where a crash can reach it:
a disjunct of the conclusion, its exception, on a disk of which the clause promises nothing
more. How tightly the exception is bounded depends on the statement:

```text
 statements                      the exception holds on
 Metadata headlines over         a crash state, or a disk an open of it leaves, with a copy
 Pinned (realPinned,             that passes the check and is a prefix of a copy that the
 script_then_open_real,          crash state holds torn (TornAt) in that world (PinV), in
 prefix_then_open_real)          every world sync, put_sync, upsert_sync and start_sync
                                 pass through. The copy may be either blob of the partition
 Metadata clauses alone          a disk where a blob of the partition passes the check
 (Metadata.Safety.Torn)          (torn_crc). A whole copy passes it too
 journal interface (Live,        a crash state with a unit a reopen checks (a checkpoint
 Appends, Fresh)                 copy, a CRC slot of a page of the blob of a section of the
                                 view, for the open of Spec of any section blob) that passes
                                 the check and is torn (TornAt) at the world of the crash
                                 (torn_pin; open_torn_pin of Spec for the open). Fresh does
                                 not pin Keeps, so these say nothing of the bytes a crash
                                 leaves, and the generated journal has no instance of Spec
                                 yet
 paged writer                    no exception: its crash clauses give a lower bound that
                                 needs no premise on the checksum. An upper bound needs
                                 one (torn_page_coincidence)
```

These bounds are not tight yet. Each is met by some crash states that need no coincidence,
kernel-checked in Proofs/JournalTornScope.lean for the journal's pin:

```text
 crash state                                         why the bound takes it   example
 one write that landed whole over part of a copy     TornAt counts a write    state2_excused
                                                     over part of a copy as
                                                     a tear
 a torn stale copy beside a whole copy that a        either copy may carry    state3_excused
 reopen takes                                        the exception
 a copy cut short by a resize that landed with no    TornAt counts such a     state5_excused
 write logged                                        resize as a tear
 one write that landed whole over part of a page of  the pin of an open      state6_open
 a section blob, for an open                         takes any section key:
                                                     the open reads every
                                                     blob
```

The first and third come from `TornAt` (Runtime/TornUnit.lean), so the Metadata bound has them
too, the second from a bound that may pick either blob, and the fourth from the scope of the
page pin of an open. The pin of sync and commit takes only the blobs of the sections of the
view, so it refuses that page for a view whose items lie in another section
(`state6_refused`). The third stays: the runtime model logs a reset that failed part way as a resize to
the length it reached, and the pin of the open needs that stopped reset torn (`state5_stop`,
`checkpoint_open_stopPin`). So no bound here shows that the exception is a torn write that a
reopen reads. An older copy that a resize leaves whole after a later write over it was dropped
is no such state: a resize may come with an older landed write that ends at its length, so that
crash is whole (`state1_refused`).

Without the bound of `Pinned`, the Metadata formula held with every disk that passes the check
as the exception (`script_then_open_real_lax`, Proofs/Interface/MetadataMutants.lean). No
headline assumes that a coincidence cannot happen: the CRC proviso
`Metadata.Real.CrcOk` is a marked bundle, and TRUST.md lists the headlines that take it.
HEADLINES.md, Findings, lists examples of such disks.

## Async

A storage call is two effects: `issue` hands the request to the runtime and returns a ticket,
`wait` suspends on the ticket. Between them the request is pending and other code runs.

```text
 Rust                         tree
 let f = blob.sync();         issue (sync id)  -> ticket t        nothing awaited yet
 other_work().await;          ...                                 t may complete here, or not
 f.await?;                    wait t           -> reply           crash point

 a pending request completes:  at its wait, at the latest
                               earlier, at any issue, wait or poll of any task, in any order
                               with other pending requests (the oracle decides)
 a dropped future:             runs the cleanups it owes where it stands (the drops Rust
                               runs there, see Destructors) and no further effect of its
                               body. What it issued stays pending and may still complete
 a dropped Handle:             the drop of its future (Std/HandleDrop.lean). A ready handle
                               drops its result, a handle of from_future what its block
                               captured. The handle of a started read or sync drops nothing
                               in the model, where Rust also frees the buffers of a read's
                               reply (TRUST.md, Ownership of handles). The work it started
                               goes on
 a Handle after its result:    spent. Its next poll or await panics, as the receiver behind
                               it does in Rust (Handle.spent in Std/Handle.lean)
```

`futures::join` and `select` inside one task are modelled poll by poll (`Core/PollTree.lean`),
because the order of polls is observable through shared state. A hand-written `Future::poll`
of a type of the generated crates is generated too (the poll rule, DESIGN.md section 6.2), as
`commonware_utils::futures::try_join_all` is. After a Pending the model polls the task again at
any time, or never (`Future.ofPoll` sleeps, Core/OfPoll.lean), where Rust polls it again after a
wake: so no total statement crosses a Pending (`wp_ofPoll_pending_div`). The task context is
erased, and the model has no wakers. So the extractor refuses a poll that reads the context,
and a poll that returns Pending other than as the Pending of an inner poll given its context
(the Pending rule). The runtime's own
`Future::poll` implementations (`Handle`, the shared future of `utils`) are part of the runtime
boundary: they are modelled by their contract, with the Rust lines that justify each clause,
and listed in TRUST.md.

## Shared state: locks and atomics

Process memory is a list of cells. A lock or an atomic is a handle: the index of a cell.
`Arc<T>` of a handle is the handle, so a clone names the same cell.

```text
 Rust                                Lean                       World.cells
 let m = Arc::new(Mutex::new(5));    m  = { id := 7 }           7: value 5, lock free
 let m2 = m.clone();                 m2 = { id := 7 }           (same cell)

 let mut g = m.lock();               cell op: lock 7            7: value 5, lock held
 *g += 1;                            a change of the local g
 drop(g);                            cell op: unlock 7 6        7: value 6, lock free
```

The guard carries a copy of the value and writes it back when it is dropped. That is exact
because nobody else can read the cell while it is held. It is not exact for a guard that is
leaked, mapped, or alive across an `await`. The extractor refuses those where it sees them, and
DESIGN.md section 6.1 states the shapes it does not see.

Tasks interleave one effect at a time. Whenever both sides have a step to take, the oracle
picks the side that moves (`Core/Conc.lean`):

```text
 task A:   lock 7 ........... unlock 7 6 ................. ret
 task B:   ......... lock 7 ............... unlock 7 7 ... ret
               ^ draw       ^ draw        ^ draw            one draw while both can step

 a blocking lock on a held cell:  that branch of the tree never returns. A real run that
                                  gets the lock later is another branch, the one where it
                                  was free. A real deadlock is also a branch that never
                                  returns: only a theorem that excludes divergence rules
                                  it out
 try_lock, async locks:           answer "busy" or "pending", the task goes on
 an atomic operation:             one step on a cell (load, store, swap, compare_exchange,
                                  fetch_add are atomic by construction)
```

A fact about one task alone is worthless once another task can step in between two of its
effects. Facts about shared memory are therefore proved in rely-guarantee form
(`Core/RawConc.lean`):

```text
 task A:   {P0} step {P1} step {P2}        every assertion must survive any step the
                 ^ B may run here          other tasks are allowed to take (the rely)
                                           every step of A must be one the others
                                           tolerate (the guarantee)

 A's guarantee is within B's rely,  B's guarantee is within A's rely
 --------------------------------------------------------------------
 the interleaving of A and B is correct for every schedule            (a theorem of Core)
```

### Atomic orderings

An atomic operation runs in one of two ways, chosen per function in `targets.toml`. As a cell
step it is one step of one global order: exact for `SeqCst`, and for the other orderings an
assumption. As a weak step it runs on the weak-memory model below. Every generated function
that uses an ordering weaker than `SeqCst` runs it as a weak step, except the buffer code of
`runtime/src/iobuf`, which runs its count atomics as cell steps. TRUST.md lists every
generated access with a weaker ordering and the theorem of the weak semantics that covers it,
or says that none does.

Tasks and weak memory. A view belongs to a task, so the combinators differ in who may touch
weak memory (`Core/Conc.lean`, `Core/WeakPar.lean`):

```text
 combinator                    runs                  view                  a weak access
 M.par                         separate tasks        forked, joined again  runs at its task's view
 M.both, join, select          separate tasks        one, shared           is undefined behaviour
 Future.join, Future.select,   futures of one task   that task's view      runs
 M.joinUntil (try_join_all)
```

Two tasks under one shared view would miss outcomes that RC11 allows
(`Core/WeakForkTests.lean` proves one). So that combination has no meaning: no specification
accepts it, and a proof about tasks with weak accesses must use `M.par`.

`Core/Weak.lean` is a model of the weak orderings themselves. It is compared with an
executable version of the RC11 axioms on a generated corpus of small programs, and a model of
the count protocol of `runtime/src/iobuf/owner.rs` is proved over it (`Core/WeakCount.lean`).
No theorem about the generated iobuf code rests on that proof: that code runs its count
atomics as cell steps (`atomic_cells` of targets.toml). The two
agree on the corpus, which includes programs that create a location twice or access one that
does not exist (both undefined behaviour). The executable axioms are in turn compared with
herd7's `rc11.cat`, an independent RC11 checker (`rc11/`). The axioms and herd7 differ on one
rule, where C++20 and Rust changed what the 2017 RC11 paper says about release sequences.
The model itself differs from both in one more way: it is stricter where `SeqCst` accesses
mix with weaker ones (TRUST.md has the witness). All of this is evidence, not a proof that
the model is RC11.

Proofs do not redo this reasoning at each access. A location that only read-modify-write
operations touch (a `fetch_add` counter) behaves as a cell under every interleaving, whatever
the orderings (`Core/WeakRobust.lean`). The same is false for a compare-exchange, whose
failure is a load and may return an old value. The page-cache id counter is such a location,
and the theorems that open a paged writer take it as one.

```text
 atomic x:        history   [ w1: 0 ] [ w2: 1 ] [ w3: 2 ]
 task A has seen up to w3:  a Relaxed load reads 2
 task B has seen up to w1:  a Relaxed load reads 0, 1 or 2      (stale reads are allowed)
 B loads with Acquire a value A stored with Release:  B has now seen what A had seen

 views per task, in two families:  what it may read next (coherence)
                                   what happens-before it (used for every data-race check)
 assumed, stated in TRUST.md:  no load buffering, and SeqCst accesses take their place
                               in one order along program order and reads-from
```

## Mutable references

Lean values are immutable. `&mut` is compiled away using what the borrow checker proved:
while a mutable borrow lives, nobody else observes the borrowed place.

```text
 Rust                                Lean
 fn f(&mut self, x: A) -> R          def f (self : S) (x : A) : M (R × S)
 r = &mut p.a; g(r, y)               let (t, new) ← g p.a y;  let p := { p with a := new }
 r = &p.a                            let r := p.a                      (a frozen copy)

 fn get_mut(&mut self, k) -> Option<&mut V>
                                     get_mut self k : M (Option V × (V → M Self))
                                     the second part writes a new referent back
```

Shapes the rules cannot follow soundly are hard errors of the extractor, not guesses: two
live mutable references into one value, a mutable reference stored in a struct, a reference
whose origin differs between two paths.

## Which impl a call takes

Lean writes several Rust types as one: `&T`, `Box<T>`, a `Pin` over either and an `Arc<T>` that
does not count are `T` (a `Pin` over another pointer is refused), `Vec<T>`, `[T; N]` and `[T]`
are `Array T`, `String` and `str` are `String`. A box, vector or collection over an allocator
other than the global one is refused: its allocator's code would be skipped.
So Lean's instance search could meet a hand instance of another impl than the one rustc chose.
Generated code therefore names the instance of every impl rustc chose, and the build checks
that Lean's search chooses none:

```text
 rustc chose                          generated code passes
 an impl with a generated instance N  (self := N) at a method of the class, else letI N
 an impl with a hand model            letI of the hand instance of its row of NAMED
 an impl of another crate             letI of its stub, if it leaves no method
                                      uninterpreted; else refused (no model)
 a builtin impl (Clone of a pair)     letI of the term of its row of BUILTIN
 a where clause of the caller         the binder of the definition
 the drop glue of a type              letI of the destructor of rustc's type
 anything else                        a hard error of the extractor

 example: in Lean's search, <[u8; 4] as Default>::default() would meet the empty Vec of
          Default for Vec<T>. So it is bound by name, or refused

 each generated file                  what Lean's search sees of the instances of Rust traits
   extracted_no_search B1 ..          the imported ones are hidden, except the bridges B1 ..
   instance N : C T ..                the file's own instance ..
   attribute [-instance] N            .. is hidden right after it
   extracted_end                      fails while an instance of the file is still visible
```

So an instance argument that no letI, binder of the definition or bridge gives fails the build
where it is used. A bridge only turns an instance that the code names into an instance of
another class: the class of a bound that fixes an associated type (`Iterator.Pinned I T` from
`Iterator I`), or back. The build checks that each takes instances of Rust traits only, so it
finds nothing that is not already in scope. TRUSTED-RULES.md lists the tables of names and the
bridges with the reason each cannot pick another impl.

The guard closes Lean's search for the classes of Rust traits. It also hides the instances of
`Ord`, `DecidableEq` and `OfNat` but the canonical ones it lists, so a map key whose order is its
own fails to elaborate, and it refuses two visible instances of a class of the models (`Cell`,
`Awaitable`, `ItemDrop`, ..) that meet one goal. Lean's other classes (arithmetic, monads) and
some classes of the hand models stay open, and Lean's search still picks their instances in
generated code. Such an instance decides nothing that rustc decided, unless its class stands
for a Rust trait.

## Destructors

Drops are effects, emitted where MIR has them. A struct's drop glue is generated from its
fields.

```text
 fn f(w: Writer<B>) -> Result<(), Error> {     f w := do
     let n = w.size();                           let n ← size w
     if n == 0 { return Err(e) }                 if n = 0 then
     ...                                           drop_glue w        <- closes the blob
 }                                                 pure (Err e)
```

The limits, each stated in DESIGN.md and TRUST.md:

- A panic in a body that the targets key `unwind_edges` selects (State of the claims lists
  them) runs the drops that rustc's cleanup chain runs there, then goes on. Every other body
  passes a panic on at once, without the drops of its own frame: Rust runs the destructors of
  its live locals while it unwinds, and the model does not. The key selects some bodies of the
  paged writer and of Metadata, and no body of the journal. A post whose panic outcome is never
  shows that no panic happens, so no unwind runs, and such a theorem is not affected.
  The panic outcome of a post carries no world. But a post that allows a panic, and a fact of
  every visited world (`M.Always`, `wpv`), cover the worlds up to the panic only. They say
  nothing of the worlds that the destructors of the unwind pass through in a body the key does
  not select.
- A future that is dropped runs the cleanups it registered, and a task-level `select` or
  `join` cancels the side it stops. Every drop and every await cleanup of generated code is
  the one rustc's own drop elaboration runs there: a generated future registers, at each
  `await`, the drop of every value that rustc drops on the drop path of that suspension, one
  stack entry per destructor. Where the held value is lent to the callee by `&mut`, Rust drops
  it as the callee left it, so the caller hands its drops to the callee as `lent`, one function
  per destructor, which the callee runs at each of its own awaits on the value as it is there:

  ```text
   drop(future of f) while inner(&mut s) waits, after inner took s.a
     1. inner's future drops its own locals        the part it took
     2. f drops its live locals in reverse order   s among them, as inner left it,
        of declaration                             not as it was before the call
  ```

  An await whose future needs `lent` and is not made by a coroutine of the crate (a
  hand-written future, a model of a dependency) is refused, and so is one where a statement
  other than a move of the future lies between where the future is made and the await. A
  theorem about a run that is not cancelled (every `wp` and crash statement) runs no cleanup
  and is not affected. No statement here yet shows that cancelling a future is safe: a
  footprint statement covers the cleanup's requests but accepts undefined behaviour in it.
  Where Core is known to run these cleanups otherwise than Rust, TRUST.md says so under Known
  defects of the translation.
- `targets.toml` names types whose drop is not emitted (`quiet_drop`, `no_drop`) or is a
  hand model (`drop_models`), each with a reason and the destructors it reaches. The drop
  check confirms, from the drop glue rustc builds for each named type, that it reaches those
  destructors and no others. What the reason says of them is read by a person, not checked.

The extractor decides no drop of its own. It reads built MIR, which rustc builds before it
elaborates drops, and takes every drop from rustc in two compiler sessions
(extractor/src/drops_table.rs, drops_gen.rs):

```text
 session 1   rustc elaborates the drops of a clone of every body. A body that is not async is
 (a table)   checked against the real query, and the drop path of each yield of an async body
             against its drop shim. A table records, per location of built MIR, rustc's drop
             flags and the elaborated form of each drop
 session 2   the extraction. Each drop of built MIR becomes its elaborated tree from the
 (generate)  table, each flag set the table's, and each await the leaves of the drop path of
             its yield
```

## Unsafe code and raw memory

Raw memory is on only for the crates whose entry of targets.toml lists `raw` under `memory`:
the unsafe code of `runtime/src/iobuf` and the model of `Bytes` run over it. There is no general
memory model. Core has exactly the
primitives that code uses, and each is given the meaning the standard library documents,
with undefined behaviour as an outcome that no specification accepts. Where the translation of
such code is known to differ from Rust, TRUST.md says so under Known defects of the
translation.

```text
 a pointer   addr n                     no provenance: null, dangling, a packed descriptor
             into a base size off       points into allocation a, off bytes from its base

 an allocation is one cell of the world:
     cell 12:  bytes [ 61 62 ?? ?? ]  live, heap, layout (4, 1)       ?? = never written
     cell 13:  a Record value          live, heap, layout (40, 8)

 Rust                           outcome
 alloc(layout)                  a new cell
 dealloc(p, layout)             ub unless p is the base of a live heap cell made with layout
 p.add(n)                       ub when n > 0 and the result leaves a live allocation
 slice::from_raw_parts(p, n)    ub when p is null, n > isize::MAX, or a byte is dead, out of
                                bounds or never written
 ptr::write_bytes, copy_*       ub when not live, writable and in bounds
```

A buffer handle (`IoBuf`, `IoBufMut`, `Bytes`) is a small value that points into this memory.
What makes a set of handles valid is an invariant over the whole memory
(`Core/RawRep.lean`):

```text
                 owner word            record (a cell)             block (a cell)
 IoBufMut b       word, by value  ---->  refs: 1                -->  [ 61 62 63 ?? ?? ]
                                         storage: block 12           len 3, cap 5

 IoBuf c    -->  [ word ]  --+
                 (a cell)    +------->  the same record    refs: 2 = handles that name it
 IoBuf c2   -->  [ word ]  --+

 (a buffer that was never shared has no record: its word is a packed descriptor of the
  block, and the first clone promotes it to a record. An IoBuf keeps its word in an atomic
  cell because a clone through a shared reference may replace it)

 Inv:   every count equals the number of handles naming its record
        a mutable handle owns its block alone: no other handle reaches it
        every byte a handle shows is written, every pointer names a live allocation
```

With several tasks, the invariant holds for the handles of all tasks together, and ghost
state records which task holds which handle (`Core/RawConcRep.lean`). A step of one task
may change only cells its own handles reach, with one exception that matters everywhere:

```text
 clone, slice and drop move the count of a record.  Every other handle of that record
 reaches the same count cell.  So "a call leaves the other handles' memory unchanged" is
 false.  What is true:  it leaves it unchanged except shared counts      (LawProof.Spared)
```

### The buffer laws

Proofs about the paged buffer, the Metadata store and the journal never look inside a
buffer. They use the laws of `Std/BufferLaws*.lean`: one statement per operation over a small
vocabulary.

```text
 Bufs w hs        the handles hs are valid together in world w
 view w h         the bytes h shows
 foot w hs        the cells hs reach
 Spared hs w w'   nothing hs reach changed between w and w', except shared counts
 Stays fp w w'    disk, requests, replies and trace are unchanged, no cell disappeared,
                  and of the old cells only those in fp changed. Weak-ordering memory
                  and views are unchanged too

 law for put_slice (shape):
   Bufs w (b :: hs),  src.size < 2^63
   ----------------------------------------------------------------------------
   put_slice b src returns b' with view b' = view b ++ src, Bufs w' (b' :: hs),
   the views of hs unmoved, hs spared, or panics exactly when src does not fit
```

Every law is a theorem about the generated buffer code. A footprint law whose run may drop a
`Bytes` made by `from_owner` takes one premise about its owner (below). `LawProof/` proves each law of
`Std/BufferLaws*.lean` from the bodies the extractor generates for `runtime/src/iobuf` over raw
memory (`Core/RawMem.lean`), drops included: every drop of a buffer runs its generated
destructor. No Commonware buffer type has a hand-written model.

One assumption. The drop of a `Bytes` made by `Bytes::from_owner` runs the destructor of its
owner through the `OwnerDrops` instance of the crate that called `from_owner` (DESIGN.md 4.7).
The runtime's instance decodes one owner type, `BytesOwner` of `runtime/src/iobuf`. At every
other type tag, and for a `Bytes` that an owner's destructor drops, it runs
`RawBytes.callerOwners`: a destructor without a body, the `Drop` of a caller's owner type that
Rust runs and the model does not know. A footprint fact whose run may drop a buffer takes the
premise `LawProof.OwnerDropsRun` of that table: such a destructor performs only cell operations
that take no lock. No theorem proves that premise, so every theorem that takes it is listed
apart from the headlines (State of the claims; TRUST.md, Owners of a Bytes made by from_owner).
The Metadata and paged statements and the journal's `realLive` do without it: their proofs
take the buffers a run drops to be ones the runtime made (`LawProof.Bufs`). The other journal
interface statements still take it, although no run they describe drops a buffer a caller
made: the premise comes from a
footprint lemma of their proofs. HEADLINES.md marks each ARTIFACT PREMISE LEFT, and the
build fails when one no longer takes it, so that list only shrinks.

## Reference counting: Arc and Weak

An `Arc<T>` is translated in one of two ways.

```text
 as its content     a clone is a copy, a drop drops that copy
                    exact when the content's destructor runs no code and nobody observes
                    the count. The extractor refuses any other Arc in this form

 counted            content + one count cell that all clones share      (Std/Arc.lean)
                    Arc::new   makes the cell with 1
                    clone      adds one (aborts past isize::MAX)
                    drop       takes one, and at 1 -> 0 runs the content's destructor
                    a drop at 0 is undefined behaviour
```

The runtime and storage crates use the counted form for every `Arc` whose content's drop runs
code or is a type parameter. So the blob of a paged writer closes when the last of its writer,
sealed handles, readers and the journal's snapshot is dropped, as in Rust.

A statement that drops or clones such a handle says that its count is live
(`Std.Arc.Alive`) and that its count cell lies outside the buffers it talks about.
`Recovery::open` establishes both and the writer's invariant carries them. The journal's
recovery theorems take them as premises about the writers the caller already holds.

A future that is dropped releases the clones it holds through its cleanups. One `Arc` is not
counted: the page cache's `Arc<RwLock<Cache>>` stays its content, on the assumption listed in
`targets.toml` that dropping it only releases memory.

`Weak::upgrade` of a counted `Arc` follows std (`Std/Arc.lean`): it answers None at a strong
count of 0, panics above `isize::MAX`, and otherwise adds one. An `Arc` that is its content
has no count to read, so the extractor refuses `Weak::upgrade` of it. One drop runs earlier
than in Rust: a future with a hand-written poll drops its state at its `Ready` poll, so an
upgrade between that poll and Rust's later drop can answer None where Rust answers Some.

## The differential suite

The proofs say what the generated Lean does. The differential suite checks, on sampled inputs,
that the Lean computes what the compiled Rust computes, and that the hand models allow what
the real dependencies do. It is evidence, not proof: it finds a mistranslation only on the
inputs it tries, and only in the functions it runs.

```text
 the same inputs: random, edge values, seeded storage traces
        |                                         |
        v                                         v
 production Rust, compiled                 generated Lean or a hand model, evaluated
        |                                         |
        +------------------ compare --------------+
           the same result, the same error variant, and a pure call leaves the world
           as it was. Every planted mutation of the Lean side must make a suite fail
```

The last complete mutation check judged 291 mutants over nine harnesses and caught every one.
`mutants.py --check` refuses a mutant whose text occurs more than once in its
definition, so a mutant cannot edit an occurrence the cases may not reach.

Not every clause of the interface is judged. differential/CLAUSES.md lists, per clause, the
cases that drive it and the mutant that violates it. Twenty-six stated clauses have no case that
judges them and no mutant: the five of `Metadata::start_sync` and the await of its handle, the
seven of `read_range` and `read_tail` of the paged writer, the four of `read_up_to` of the paged
writer and its sealed handle, the eight of `Sealed::replay` and `Replay`, and the two that pin
the torn exception of the journal (`torn_pin`, `open_torn_pin`).
The build checks this sentence against the rows (Differential/ClausesPage.lean). The clause of
`Journal::read` is not run, since that function is not generated.

differential/README.md lists the harnesses: what each runs on the Rust side and on the Lean
side.

differential/COVERAGE.md lists every generated function with the harnesses that ran it and how
many arms of its own body ran. An arm is a branch of the function's own body: a function that
only calls others has none, and counts as tested once a case ran it. Under each headline,
HEADLINES.md counts the generated functions its statement reaches and those a case ran.
differential/README.md has the commands and what each comparison asserts.

## What keeps the claims honest

Each of these is a check, not a convention. The rows above check.sh fail `lake build`. The
others fail `check.sh` or a test script, and the integration of a change runs all of them.

```text
 check                          what it stops
 sorry and axiom guard          in any module of the library: a sorry, an axiom, a proof that
                                relies on an axiom beyond Lean's three (native_decide adds
                                one), and an opaque constant that hides a proof. The guard's
                                own modules are judged by the same rules
 bundle guard                   a marked bundle of hypotheses that states a fact about code
                                which has a body in Lean: such a fact must be a theorem. It
                                looks through wrappers of that code in any module, and judges
                                each use of a bundle, also a premise nested in a conclusion,
                                in every module that can name that code
 read-site and read-cone checks a generated read that overlaps a mutation, and a declaration
                                that computes a read's answer without naming the read: every
                                declaration of every kind in every module Lean numbers after
                                the read is checked, and the kernel re-checks its cone with
                                the read as an axiom. Each law of the read has the shape of
                                its kind
 registry                       a proof module the registry does not import, an entry that
                                names nothing
 headline and trust reports     a report that no longer matches the theorems, counts of
                                State of the claims that differ from them, an entry that
                                leaves out a member of its statement's cone that is no
                                generated code, meaning of Rust, model of a dependency or
                                part of Lean, an item of the list of models known to differ
                                whose constants no longer exist, and a blocked or
                                provided-method entry of the opaque list that a declaration
                                with a body contradicts. A theorem whose statement takes an
                                assumed law is listed apart by the command, not by its entry
 positional applications        a term that applies a generated function with @, passing its
                                instance arguments by position: a linter in every module but
                                generated code, on the names the elaborator resolved
 field table                    a proof that names a field, the constructor or a recursor of a
                                generated struct that verification/fields.toml does not list,
                                also by position (rcases, an anonymous constructor): a linter
                                in every module but generated code (Core/FieldTable.lean). The
                                extraction refuses a section that leaves out a field
 module census                  a module of the library that the checks of the whole library
                                (Core/LibraryChecks.lean: read cones, uses of the bundles) do
                                not read, unless the trust page lists it with why
 statement guard                a statement of Proofs/Interface whose walk, through definitions,
                                instances and specification structures, reaches a declaration
                                that rustc does not export, as Extracted/*/visibility.txt
                                records it. Rules in Core/InterfaceGuard.lean, run over every
                                module of Proofs/Interface (Proofs/Interface/StatementGuard.lean).
                                No statement is kept apart
 clause table                   a field of an interface specification with no row in the
                                clause table (Differential/Clauses.lean, printed as
                                differential/CLAUSES.md): the cases that drive it, or why
                                none does (Differential/ClausesCheck.lean)
 promises                       a sentence of the Rust documentation that STATUS.md quotes and
                                the Rust no longer has (Core/PromisePage.lean)
 progress leaves                a definition of the models or of the generated code that
                                writes a yield, or a model that calls one, other than those it
                                lists (#check_progress_leaves, Core/ProgressLeaves.lean)
 model drops                    a hand model that drops a value of a type its caller chooses
                                without taking its destructor as a binder
                                (#check_model_drops, Core/ExtractedGuard.lean)
 check.sh                       a generated file edited by hand or out of date; an item that
                                is declared and not on extractor/not-generated.allow; drops
                                that differ from rustc's own (Destructors). Whether Lean's
                                search is closed in generated files: the instances line of
                                each HEADLINES.md entry
 extractor tests                the extractor accepting a program it must refuse, or the
                                reverse
 differential tests             the Lean of a function computing something else than the
                                compiled Rust on the same inputs: same result, same error
                                variant, world untouched by a pure call. Each suite must
                                catch a set of planted mutations. differential/COVERAGE.md
                                lists, for each generated function, the harnesses that ran
                                it and how many arms of its own body ran
 refactor test                  a refactor of the Rust that keeps its pub API and changes an
                                interface statement (verification/refactor/run.sh, run by
                                hand: STATUS.md, Refactor cost, prints the last run of each)
 names on the pages             a file, a key of targets.toml, a Lean declaration or a
                                section of DESIGN.md that README.md, DESIGN.md or TRUST.md
                                names and the tree does not have (Core/DocMentions.lean,
                                run by reports.sh)
```

A check that judges proofs reads every kind of declaration that can carry a proof (theorems,
definitions, instances, opaque constants, axioms), and picks the modules it reads by the order
in which Lean imports them, not by their names. The sorry guard, the read cones, the bundle
guard, the premise report and the cones of the reports read declarations through one walker,
Core/DeclWalk.lean, so a kind or a module that one reads, each reads. These files hold mutants
that a check must reject: Core/SorryGuardCheck.lean, Core/PositionalCheckTest.lean,
Core/BundleWalkTest.lean, Core/ReadRootTest.lean, Core/DocMentionsTest.lean,
Core/ProgressLeavesTest.lean, Core/ModelDropsTest.lean, Core/UniqueInstancesTest.lean,
Core/FieldTableTest.lean, Proofs/StatementGuardTest.lean and the end of Proofs/ReadSites.lean.

A premise about code that has no body in Lean is a named hypothesis of the theorem. The
bundles of such hypotheses are registered in `Proofs/BundleRegistry.lean`, printed with the
headline in HEADLINES.md, and counted in TRUST.md. The guard checks marked bundles. A
hypothesis written inline in a theorem is not checked by it: it is visible in the statement
that HEADLINES.md prints.

## Known limits

Stated here so nobody has to find them. Each is in DESIGN.md or TRUST.md with its evidence.

- The model targets a 64-bit machine. An allocation that the host cannot back aborts the Rust
  process. The model has no such outcome: there every allocation succeeds. A size that no
  buffer can have is modelled where the code checks it: OffsetOverflow from Blob::read_at,
  read_many and the paged View::read_at, a capacity overflow panic from std's collections
  (TRUST.md, Allocation).
- Weak atomic orderings run on a model that has no load buffering, and that is stricter than
  the language where `SeqCst` accesses mix with weaker ones. Both are stated in TRUST.md. The
  extractor refuses a `SeqCst` access in a crate that uses the model, and it refuses
  `AtomicPtr` there.
- No data-race detection on plain memory, and no Stacked or Tree Borrows aliasing rules.
  Evidence for `owner.rs` there is its own test suite (loom models, Miri).
- A panic in a body that the targets key `unwind_edges` does not select ends the run without
  the destructors Rust runs while it unwinds (Destructors). State of the claims lists the
  bodies that run them. Of the storage crate only some bodies of Metadata are among them, so
  nothing is claimed of the drops of the frames of a journal call, or of a Metadata body the
  key does not select, while a panic unwinds through them.
- A storage read is taken at one instant. The `Blob` contract allows a read that overlaps a
  write to see different stages of it. No proof reasons about such a read (Proofs/ReadSites.lean
  fails the build otherwise), and each headline that reaches a read says so under what it
  rests on.
- Journal::read is not generated: no statement says what a read of the journal returns.
- Condition variables, `Notify` and mapped guards have no model. Code that uses them is not
  generated.
- The runtime backends (tokio, io_uring) are not verified. The proofs are against the
  documented `Storage` and `Blob` contract.
- Several headlines carry restrictions on the state they start from, for example fewer than
  one page buffered in the paged writer, or a Metadata store with `u64` keys, `Vec<u64>`
  values and a bounded number of entries. Each headline's sentence in HEADLINES.md states
  its own.
- A statement that names the journal only as some instance of `Fresh` says nothing of the
  bytes a crash leaves: `Fresh` bounds the torn exception `Torn` (`torn_pin`) but does not pin
  `Keeps`, which an instance may take true of every disk (Proofs/Interface/JournalReal.lean). Such a statement holds as well of a journal whose sync
  and commit write nothing and return Ok. The open of a disk that a crash left (`init_spec`) has no instance
  at the generated journal yet.
- The paged crash statement over a whole script (`script_then_reboot_real`) shows only that
  the bytes synced before the script survive a crash: it says the recovered bytes start with
  the synced bytes of some point of the script, and the start is such a point. On an empty
  blob it does not exclude a recovery of no byte after a sync that returned Ok.
  `prefix_then_reboot_real` gives the bytes synced at the end of each prefix that returned
  Ok. Neither gives an upper bound on the recovered bytes, and none holds without a premise
  on the checksum: after recovery, an append of seven bytes and `start_sync`, a crash that
  keeps the CRC record of the page write and none of the bytes it covers recovers seven zero
  bytes that no call appended, as the CRC-32C of the appended bytes is that of seven zeros
  (`torn_page_coincidence`).
- The Metadata crash statement over a whole script (`script_then_open_real`) has the same
  form. Example: put an entry and sync (Ok), then crash inside a later sync. That statement
  alone does not exclude an open that returns the entries of before the script.
  `prefix_then_open_real` excludes it.
- The Metadata crash statements (`script_real`, `script_then_open_real`,
  `prefix_then_open_real`) name the store as some instance of `Pinned`, and their scripts are
  calls of `Call`: `get`, `put`, `remove`, `sync`, `clear`, `get_mut`, `put_sync`, `keys` and
  `retain`. `Pinned` states no clause of `destroy`, so a store whose `destroy` always returns
  an error and removes no blob meets it as well. Only `destroy_ok` of `Spec`, which the
  generated store meets (`realSpecFull`), refutes such a store (`destroyErr_no_spec` of
  Proofs/Interface/MetadataMutants.lean).
- The paged Spec states the await of the handle that `Writer::start_sync` or `Writer::seal`
  returns right after the call (`startSyncAwait_spec`, `sealAwait_spec`): Ok makes every byte
  durable. An await after later calls on the writer or the sealed handle is not stated.
- The healthy-run clauses of the Metadata and journal interfaces (`init_ok`, `sync_ok` and
  the others built with `okPost`) allow a panic in their post. Where a clause of the same
  call that is not about a healthy run excludes a panic (`sync_spec` beside `sync_ok`),
  only the two together say Ok and no panic.
- Some premises are conveniences of the proofs, not limits of the Rust. The paged statements
  ask that the open of the blob be held, and a released one runs the same. The journal
  statements ask for a tail blob that is not full, where Rust's `Journal::init` rolls over to
  the next blob, for room for six more versions of the checkpoint where it has no watermark
  (`ScopeJ` of Proofs/JournalRealScope.lean), and for a configuration whose blobs and two more
  pages fit the file limit (`CfgFits` of Proofs/JournalRealScopeRest.lean), even of
  `Journal::init` on a storage with no blob, where Rust checks no such bound.
- A `Bytes` whose owner type the runtime's table does not decode drops through a destructor
  without a body. The theorems whose runs may drop one assume that it takes no lock
  (`LawProof.OwnerDropsRun`, Unsafe code and raw memory), and are listed apart from the
  headlines: State of the claims counts them. The journal interface statements that still
  take it do so although no run they describe drops a buffer that a caller made.
  STATUS.md counts the headlines left to each component.
- The Metadata headlines bound the exception of a crash by `PinV` (Checksums). They do not
  bound the worlds after `start_sync` returns while its commit is in flight.
- A local impl of a trait whose Lean class takes a supertrait instance (`DerefMut`) and an
  associated type whose destructor reaches a `Drop` impl of the crate can be written before
  the instance it needs. Lean then rejects that file, so the build fails: no theorem rests on
  it.
- The differential tests sample. They run one task on the deterministic runtime, a minority of
  the generated functions, on the inputs their cases draw: State of the claims counts them by harness, and
  differential/COVERAGE.md lists each function with the harnesses that ran it. Some
  stated clauses have no case that judges them (The differential suite counts them by kind).
- Known defects of the translation and models that differ from what they model are listed in
  TRUST.md and counted in State of the claims. A headline names the models its statement
  reaches, not the defects of the translation.
