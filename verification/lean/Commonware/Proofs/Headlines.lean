import Commonware.Proofs.BundleRegistry
import Commonware.Core.TrustPage
import Commonware.Runtime.ClosureCounterexamples
import Commonware.Runtime.ScenarioLaws
import Commonware.Runtime.WorldRunLaws

/-!
# Headline theorems

The theorems to read first: one or a few for each proof target of `verification/DESIGN.md`
section 8 and for the storage model. An entry is a headline only when its theorem is stated
over the public functions (a module of `Proofs/Interface`) or about the storage model (a module
of `Commonware/Runtime`). Every other entry is an internal lemma, listed with the interface
statements whose proofs use it. `#headlines` checks four files against what it computes:
`verification/HEADLINES.md`, `verification/LEMMAS.md`, `verification/HEADLINES-CONES.md` and
`verification/TRUST.md`. The rules are in `Commonware/Core/TrustPage.lean`.

```text
 entry       a target and the full name of a theorem
 vacuous_by  the theorem that shows a premise of the entry false at the generated store. The
             entry is listed apart, not as a headline
 witness     the theorem that exhibits, at the generated code, a case where every premise of
             the entry holds. The status page prints it for each headline, or none
 finding     a counterexample or a limit. Listed apart, not as a guarantee
 scope       an example of a state that the owner's rule puts out of scope (a torn image that
             passes its checksum). Named on the scope line of the pages, never as a finding
 adequacy    a link between the model and the running system, with its status
 error       a name that does not exist, or a file that differs from the computed text.
             verification/lean/reports.sh writes the files
```

A new headline is one more entry. The owner of a listed theorem that renames it changes the
entry in the same change.
-/

#headlines
  -- Paged buffer (runtime/src/utils/buffer/paged).
  "paged checksum" Commonware.Proofs.Paged.Checksum.validate_page_spec
  "paged checksum" Commonware.Proofs.Paged.Checksum.read_to_bytes
  "paged page arithmetic" Commonware.Proofs.Paged.physical_page_spec
  "paged torn rewrite" Commonware.Proofs.Paged.Checksum.validate_page_torn
  "paged torn rewrite. About one `Blob::write_at` of the image `PagedImage.pageImage`, a \
    call composed by hand: that the generated `Writer::to_physical_pages` returns this image \
    is `to_physical_pages_partial_wp`" Commonware.Proofs.Paged.write_page_image_crashSafe
  "paged torn rewrite. About one `Blob::write_at` of the image `PagedImage.pageImage`, a \
    call composed by hand" Commonware.Proofs.Paged.write_page_image_old_new_or_collision
  "paged torn rewrite. A death at any point of the write, at each visited world with a well \
    formed disk. The conversion of the buffer argument is a premise for every oracle tape"
    Commonware.Proofs.Paged.write_page_image_crashSafe_always
  "paged torn rewrite. A death at any point of the write, at each visited world with a well \
    formed disk. The conversion of the buffer argument is a premise for every oracle tape"
    Commonware.Proofs.Paged.write_page_image_old_new_or_collision_always
  "paged tip" Commonware.Proofs.PagedTip.Laws.append_spec
  "paged tip. A rule: the caller's premise `hQ` must cover the rest of the code, the check \
    that every chunk is one page (`Iterator::all` over `IoBufs::iter`) and the offset check, \
    both of which can panic" Commonware.Proofs.PagedTip.Laws.drain_full_pages_wp
  "paged replay and read. The world predicate `S` is any predicate that reads of the blob keep \
    (`ReadFoot`). Stated at the return and at each wait or yield where the run can die (`wp`), \
    not for a death between them. For crash safety (`S := CrashSafe I`) every visited world is \
    covered by `PagedSealed.wpv_ensure_crashSafe`" Commonware.Proofs.PagedRead.wp_ensure
  "paged replay and read" Commonware.Proofs.PagedSealed.ensure_crashSafe
  "paged replay and read" Commonware.Proofs.PagedSealed.wpv_ensure_crashSafe
  "paged replay and read. `Sealed::replay` issues no storage request: at its return and at \
    its crash outcome the disk, the requests and the ticket counter are those of the start \
    (`Stays`). The count premises `ha` and `ho` hold for a handle that `Sealed::new` or a \
    clone made (`PagedSealed.wp_new_ready`, `PagedSealed.wp_clone_ready`)"
    Commonware.Proofs.PagedSealed.wp_replay
  "paged replay and read. A death at any point of `Sealed::replay` keeps every crash \
    invariant of the start, at each visited world with a well formed disk. The count premises \
    `ha` and `ho` hold for a handle that `Sealed::new` or a clone made \
    (`PagedSealed.wp_new_ready`, `PagedSealed.wp_clone_ready`)"
    Commonware.Proofs.PagedSealed.replay_always
  "paged replay and read. A failed assertion of `PageReader::new` drops the frozen tail, then \
    the blob `Arc` (the blob's destructor when it is the last one), then panics \
    (`PagedRead.reader_new_fail`). Before: an equation to the bare panic, true only while \
    unwind_edges did not select the function. Judged in Rust by \
    verification/extractor/tests/inputs/rdx_uw_args.rs: P 21, the Option, then the last Arc and \
    its content, inside the unwind of the function"
    Commonware.Proofs.PagedRead.reader_new_not_panic
    finding
  "paged replay and read" Commonware.Proofs.PagedView.Laws.writer_read_your_write_tail
  "paged writer path. Restricted to less than one page buffered (`SmallTip`): \
    the flush of full pages is not covered" Commonware.Proofs.PagedPath.sync_durable
  "paged writer path. Restricted to less than one page buffered (`SmallTip`): \
    the flush of full pages is not covered. The destructor of the blob handle is a premise \
    (`BlobDropSafe`, `BlobDropAlways`), which `Blob.close` meets (`blobDropSafe_close`, \
    `blobDropAlways_close`)" Commonware.Proofs.PagedAlways.wpv_sync_durable
  "paged writer path. Given a page cache whose id counter is a weak counter that holds the \
    id (`World.WeakCounter`): a premise about the starting world, which the cache \
    CacheRef::new returns meets (`PagedNewCache.wp_cacheRef_new`)"
    Commonware.Proofs.PagedOpen.open_spec
  "paged writer path. Given a page cache whose id counter is a weak counter that holds the \
    id (`World.WeakCounter`): a premise about the starting world, which the cache \
    CacheRef::new returns meets (`PagedNewCache.wp_cacheRef_new`)"
    Commonware.Proofs.PagedAlways.wpv_open
  "paged writer path. Restricted to less than one page buffered (`SmallTip`): \
    the flush of full pages is not covered. The pages below the new size are valid \
    (`FullBelow`, `LastCovers`), as a forward scan establishes"
    Commonware.Proofs.PagedShrink.truncate_keeps_synced_prefix
  "paged writer path. Restricted to less than one page buffered (`SmallTip`): \
    the flush of full pages is not covered. The pages below the new size are valid \
    (`FullBelow`, `LastCovers`), as a forward scan establishes"
    Commonware.Proofs.PagedAlways.wpv_truncate_keeps_synced_prefix
  "paged writer client" Commonware.Proofs.PagedClient.live_append
  "paged writer client. `Live` holds less than one page buffered (`SmallTip`): \
    the flush of full pages is not covered" Commonware.Proofs.PagedClient.live_read
  "paged writer client. `Live` holds less than one page buffered (`SmallTip`): \
    the flush of full pages is not covered. A death at any point of the call, at each \
    visited world with a well formed disk" Commonware.Proofs.PagedClient.live_read_always
  "paged writer client. `Live` holds less than one page buffered (`SmallTip`): \
    the flush of full pages is not covered" Commonware.Proofs.PagedClient.live_sync
  "paged writer client. `Live` holds less than one page buffered (`SmallTip`): \
    the flush of full pages is not covered" Commonware.Proofs.PagedClient.live_start_sync
  "paged writer client. `Live` holds less than one page buffered (`SmallTip`): \
    the flush of full pages is not covered" Commonware.Proofs.PagedClient.live_wait_for_sync
  "paged writer client. Given a page cache whose id counter is a weak counter that holds the \
    id (`World.WeakCounter`): a premise about the starting world, which the cache \
    CacheRef::new returns meets (`PagedNewCache.wp_cacheRef_new`)"
    Commonware.Proofs.PagedClient.live_open
  "paged writer client. From a reopened writer with less than one page buffered \
    (`Reopened`, `SmallTip`)" Commonware.Proofs.PagedClient.live_scan
  "paged writer client. From a reopened writer with less than one page buffered \
    (`Reopened`, `SmallTip`)" Commonware.Proofs.PagedClient.live_truncate
  -- Paged writer over its public functions (Proofs/Interface/Paged*.lean).
  "paged interface. The statement is the type `Spec`: an abstract view (blob name, page size, \
    bytes, synced bytes), opaque relations `Rep`, `Opened`, `Trimmed` and one clause per \
    public function. Proved for the generated writer on the model storage. Covered: \
    Recovery::open, recoverable_prefix_len from 0, Recovery::truncate to its result, \
    From<Recovery>, append and try_append of data that completes no page (try_append then \
    answers Some), size, needs_sync, \
    read_into, try_read_sync_into and read_at inside the page that holds the end or of no \
    byte at any offset, read_up_to into a new buffer from an offset in or past that page \
    or of no byte (Ok with the bytes available and their count, an error when a byte is \
    asked and none is left, a panic when the buffer has less room), sync (needs_sync then answers no), start_sync (an opaque `Started`: the started sync \
    covers every byte), wait_for_sync (after start_sync: every byte durable), try_snapshot, \
    snapshot, and of the Sealed handle \
    they return (an opaque `SRep` of the captured bytes): size, and read_into, \
    try_read_sync_into, read_at and read_up_to inside its last page or of no byte at any \
    offset, with no \
    I/O, and seal (a sealed \
    handle of the bytes, every crash state keeps the synced bytes). On a blob as \
    Storage::open returns it: Writer::read_range of a range inside the bytes recovery keeps \
    (exactly those bytes) or ending past them (an error), and Writer::read_tail of at most \
    those bytes (their length and the last bytes) or of more (an error), each leaving the \
    disk as it was and Ok on a healthy run. Snapshot's promise that \
    later appends preserve its view: an append that completes no page keeps a sealed \
    handle held apart from the writer (`Both`) standing for its bytes. The bytes of a \
    buffer list read_at returns are stated through its public functions: what \
    IoBufs::coalesce and AsRef<[u8]> return (`Buf.Holds`). Sealed::replay of the handle (a \
    replay of its bytes at position 0 when its pages fit u64) and the methods of Replay \
    (seek_to, ensure, blob_size, is_exhausted, remaining, chunk, advance). Not covered: the \
    flush of full pages, reads below that page, Writer::new, the bounded scan, \
    try_append_value, append_owned, the other reads, read_range and read_tail \
    of a blob with pages past those recovery keeps, Writer::replay, Replay::seek_to_range, \
    an ensure that returns Ok on a healthy run, a nonempty chunk whenever a byte is buffered, \
    and that sync, start_sync and wait_for_sync keep a sealed handle. On a healthy \
    run (no storage request fails, the process is not killed): Recovery::open from a fresh \
    handle returns Ok, and so do recoverable_prefix_len on what it left and \
    Recovery::truncate to its result, so the recovery calls return a writer. From a writer \
    with no failed sync \
    (`Unfailed`, which recovery returns): every call of a script returns Ok with its effect, \
    seal returns Ok, start_sync or seal and the await of the handle it returns return Ok, \
    and try_snapshot and snapshot return. A writer whose started sync failed \
    on an unhealthy run reports that error from the next wait_for_sync or sync, as \
    start_sync's doc says. Wrong writers that do less than the docs say, or fail on a healthy \
    run, have no instance (PagedMutants), nor does an open, a scan or a truncate that \
    returns an error, aborts, panics or never returns on a healthy run (PagedWitnessRuns), \
    nor a truncate that does so, or returns the handle unchanged, only when it shrinks \
    (PagedWitnessShrink), nor readers that return other bytes, an error on a healthy run, Ok \
    past the bytes, or leave a request in flight, or die or never return on a healthy run \
    (PagedReadWitness, PagedReadLoneWitness, PagedReadInflight, PagedReadTailWitness, \
    PagedReadTailAbort). Readers that fail a read of no byte past the end break their clauses \
    (readFailsPast and its siblings, PagedMutants). The cache is a premise \
    (`CacheOk`), which the cache CacheRef::new returns meets (`newCache_spec`), with no \
    I/O and the page size it was given; wrong constructors have no instance \
    (PagedNewCacheWitness). start_sync or seal, then an await of the completion handle it \
    returns: Ok makes every byte durable, an error or a crash keeps the synced bytes, never a \
    panic. Handles that panic when awaited have no instance (startSyncSpent_no_spec, \
    sealSpent_no_spec), nor handles that fail on a healthy run (startSyncErrH_no_spec, \
    sealErrH_no_spec). The await of a handle after later calls is not stated"
    Commonware.Proofs.Interface.Paged.Real.realSpec
    witness Commonware.Proofs.Interface.Paged.Real.recover_runs
  "paged interface. Some instance of the interface at the generated functions is witnessed \
    (each of its relations holds of a real run, and that run is healthy), and under it, from \
    an openable disk, on a run of the recovery calls and a script on which every storage \
    request succeeds: the recovery calls return a writer (Recovery::open, the scan and \
    Recovery::truncate each return Ok: open_healthy, scan_healthy, truncate_healthy), every \
    append, sync, start_sync, wait_for_sync and read of the script returns Ok, and the \
    writer at its end stands for the view at the end of the script. Never an error, a \
    panic, a crash or divergence on such a run"
    Commonware.Proofs.Interface.Paged.Real.open_script_healthy_real
    witness Commonware.Proofs.Interface.Paged.Real.open_script_healthy_premises_real
  "paged interface. Some instance of the interface at the generated functions is witnessed \
    (each of its relations holds of a real run), and under it, from an openable disk (the \
    handle `Storage::open` returns): the recovery calls, a script of writer calls, a crash at \
    any point, then a new run whose caller builds its memory (the page cache among it), \
    `Storage::open` of the name and the recovery calls. No append completes a page and reads \
    lie in the page that holds the end. A crash state recovers bytes that start with the \
    synced bytes of a point of the script: a lower bound with no premise on the checksum, \
    stated at every visited world. It says no more than the bytes synced before the script \
    (Spec.View.synced_trace_iff): the bytes of each sync that returned Ok are kept by \
    prefix_then_reboot_real. The caches of both runs are premises (`CacheOk`, met by \
    the cache CacheRef::new returns: `newCache_spec`), and the cache of a new run is met when \
    its caller holds the memory of the first run. The first run needs room for two pages past its \
    blob below \
    the file limit. Every crash state of every visited world is at most one page longer than \
    that blob, so the new run's room is derived, not assumed"
    Commonware.Proofs.Interface.Paged.Real.script_then_reboot_real
    witness Commonware.Proofs.Interface.Paged.Real.script_reboot_premises_real
  "paged interface, at every prefix of a script. Some instance of the interface at the \
    generated functions is witnessed, and under it, from an openable disk: the recovery calls \
    and a script q1 ++ q2 of writer calls. Once the recovery calls and q1 returned Ok, a crash \
    anywhere in q2 (in every world it passes through, the world of a failed call among them), \
    then a new run on the crash state, recovers bytes that start with the bytes synced at the \
    end of q1, counting a start_sync that wait_for_sync then awaited with only reads between \
    (View.finalS): every sync that returned Ok is kept through every later call, including one \
    that fails. A lower bound with no premise on the checksum. The premises hold at a run whose \
    synced bytes are [1, 2, 3], made durable by sync or by start_sync and wait_for_sync \
    (pipelined_reboot_premises_real). A wait_for_sync that loses them and fails has no \
    instance (waitForSyncForget_no_spec), nor one that returns before the started sync \
    completes (waitNoWait_no_spec)"
    Commonware.Proofs.Interface.Paged.Real.prefix_then_reboot_real
    witness Commonware.Proofs.Interface.Paged.Real.prefix_reboot_premises_real
  "paged interface. Some instance of the interface at the generated functions is witnessed: \
    each of its relations holds of a value the generated code returns. Runs computed by the \
    kernel on a disk with one empty blob and an oracle that injects no failure: the recovery \
    calls, append and sync return Ok and the writer stands for the appended bytes, all synced \
    (Rep), and open, truncate, the recovery calls, start_sync and try_snapshot return values \
    that are Opened, Trimmed, Unfailed, Started and Both. That run is healthy. A new run on a \
    crash state whose caller holds the first run's memory accepts the cache and opens the \
    blob. The cache is built from its fields: the kernel cannot run the generated \
    CacheRef::new, whose page table depends on the uninterpreted hash group of the target"
    Commonware.Proofs.Interface.Paged.Real.recover_runs
  "paged interface. A new run whose caller built nothing accepts no cache: its weak memory is \
    empty and the id counter of a cache is an atomic of the weak memory, so the new run of a \
    statement carries the memory its caller built first"
    Commonware.Proofs.Interface.Paged.Real.reboot_no_cache finding
  "paged interface, the crash seal_spec allows that no storage request causes. A writer that \
    stands for a view, whose blob's Arc count is isize::MAX + 1 (the writer and isize::MAX \
    other handles of the blob), crashes in seal, at the clone in sealed_handle, in a run the \
    kernel computed. It is not a writer with no failed sync: from one, seal returns Ok"
    Commonware.Proofs.Interface.Paged.Real.seal_aborts finding
  "paged interface, recovered bytes that no call appended. Under the witnessed instance, from \
    an empty blob: the recovery calls, an append of seven bytes and start_sync return Ok, and a \
    crash state of the world they return in recovers seven zero bytes. The crash kept, as the \
    Blob contract allows for a write no sync covers, the CRC record of the page write and none \
    of the bytes it covers, and the CRC-32C of the appended bytes is that of seven zero bytes. \
    An upper bound on the recovered bytes needs the premise that no crash state holds a page \
    whose CRC slot verifies over bytes the write did not put there. Run computed by the kernel"
    Commonware.Proofs.Interface.Paged.Real.torn_page_coincidence finding
  "paged interface, the buffer types its reads return. The statement is the type `Buf.Spec`: \
    the buffers a caller holds stand for byte strings through an opaque `Own`, and each shows \
    its bytes through its public functions (AsRef<[u8]>, and IoBufs::coalesce for a list). \
    Clauses: IoBuf::copy_from_slice, IoBuf::len, IoBuf::slice inside the bytes (a crash only \
    when the reference count of the block would pass isize::MAX), Drop of IoBuf, Default and \
    From<IoBuf> for IoBufs, IoBufs::append below 2^63 bytes in all, IoBufs::len and Drop of \
    IoBufs, each keeping the bytes of every other held buffer. Proved for the generated IoBuf \
    and IoBufs from the buffer laws. Wrong buffers have no instance (BufMutants): a copy that \
    drops the last byte, an IoBuf::len or IoBufs::len that returns 0, a Default of one byte, \
    an append that drops the buffer. Not covered: IoBufMut and IoBufsMut, the Buf trait, \
    split_to, try_into_mut, Clone, IoBufs::coalesce as a call, chunk_count, is_empty"
    Commonware.Proofs.Interface.Buf.Real.realSpec
    witness Commonware.Proofs.Interface.Buf.Real.own_witness
  -- Journal durability barrier (storage/src/journal/durability.rs).
  "journal durability barrier. About an Ok return of `observe`: nothing about panic, crash or \
    divergence" Commonware.Proofs.Durability.observe_boundary_le
  "journal durability barrier. About an Ok return of `observe`: nothing about panic, crash or \
    divergence" Commonware.Proofs.Durability.observe_raised
  -- Metadata store over its public functions (Proofs/Interface/Metadata*.lean).
  "Metadata interface, created store. The statement is the type `Created`: an abstract view \
    (entries, synced entries, room), an opaque relation `Rep`, one clause per public function, \
    and the anchor: `Metadata::init` in a new run on a storage with no blob returns, on a \
    healthy run, a handle of a store with no entry. Proved for `Metadata<E, u64, Vec<u64>>` \
    with at most 240 keys at each sync (one page). Covered: init, get, put, remove, sync, \
    clear, get_mut, put_sync, upsert, upsert_sync, keys, retain, destroy (an upsert closure \
    without effects of its own, a retain predicate that keeps its state), start_sync, the \
    await of its handle and sync after it. Not covered: the other calls on the store of a \
    started commit, other key and value types. Ok on a healthy machine: the instance of Spec \
    (realSpecFull)"
    Commonware.Proofs.Interface.Metadata.Real.realCreated
    witness Commonware.Proofs.Interface.Metadata.Real.resurrect_premises_real
  "Metadata interface, live store. The statement is the type `Spec`: `Created`, and on a \
    healthy machine `Metadata::init` of a disk that reopens and whose blobs have the default \
    version, under a partition name the storage accepts (valid characters, at most 255 \
    bytes), `sync`, `put_sync` and `upsert_sync`, `start_sync` and the await of its \
    handle, and `destroy` of a store whose partition name the storage accepts, return Ok, \
    never crash and never diverge (a panic at version u64::MAX is left to the safety \
    clauses). Proved for \
    `Metadata<E, u64, Vec<u64>>` with at most 240 keys at each sync (one page). The version \
    premise is needed: `Storage::open` accepts only the default version, and on a disk whose \
    blob of copy 0 has version 1 init returns `BlobVersionMismatch` on every healthy run \
    (init_ok_needs_versions). So is the name premise: under a valid partition name of 256 \
    bytes init returns an error on every healthy run (init_empty_needs_names). And init, \
    sync, put_sync and upsert_sync make no blob of another version, in every world they \
    pass through (init_versions, sync_versions and their siblings)"
    Commonware.Proofs.Interface.Metadata.Real.realSpecFull
    witness Commonware.Proofs.Interface.Metadata.Real.reopen_put_real
  "Metadata interface, blob versions. No run of the store makes a blob of another version \
    than the default one: every disk that runs of the store leave on a storage that no other \
    code writes, from a storage with no blob, through crashes and new runs (`Written`: init, \
    then a script of get, put, remove, sync, clear, get_mut, put_sync, keys and retain in \
    scope), holds blobs of version 0 or without a version only. So the version premise of \
    init_ok restricts only disks that other code wrote. Proved for every instance of `Spec` \
    at `Metadata<E, u64, Vec<u64>>` (realSpecFull is one) with at most 240 keys at each \
    sync. Not among the calls of a run: destroy, upsert, upsert_sync, start_sync"
    Commonware.Proofs.Interface.Metadata.Real.versions_default_of_run
    witness Commonware.Proofs.Interface.Metadata.Real.written_put_real
  "Metadata interface, bounded exceptions. The statement is the type `Pinned`: `Created`, and \
    in every world that sync, put_sync, upsert_sync or start_sync passes through, also on a \
    run that never returns, every cut of every crash state (the crash state among them, and \
    every disk an open of it leaves when a crash stops its reset of a copy) reopens to the \
    synced entries or to the entries of the commit, or holds a copy that passes the check of \
    a reopen and is a prefix of a copy that the crash state holds torn in that world (PinV): \
    a write the crash tore, or what a reset left of it, that passes the check. TornAt counts \
    some whole outcomes as torn, so such a copy may need no coincidence \
    (Proofs/JournalTornScope.lean). No field reads the instance's `Torn` or `TornCut`. Proved for \
    `Metadata<E, u64, Vec<u64>>` with at most 240 keys at each sync (one page). Not \
    covered: the worlds after start_sync returns while its commit is in flight"
    Commonware.Proofs.Interface.Metadata.Real.realPinned
    witness Commonware.Proofs.Interface.Metadata.Real.script_premises_real
  "Metadata interface. A script of public calls, a crash at any point, `Metadata::init` in \
    the next runs, each of which may crash again. Proved for an instance of `Pinned` at \
    `Metadata<E, u64, Vec<u64>>` with at most 240 keys at each sync (one page): its handles \
    stand for views, among them the handle init returns on a storage with no blob. Covered: \
    get, put, remove, sync, clear, get_mut, put_sync, keys, retain. Not covered: start_sync, \
    destroy, upsert, upsert_sync, other key and value types. Scope: a crash state may also \
    hold a torn image of a commit, or a prefix of one where an open's reset stopped, whose \
    CRC-32C verifies by coincidence; a checksum coincidence is out of scope by the owner's \
    rule. In every world the run passes through, the statement bounds both by the storage \
    model, the same for every instance (PinV): a crash state, or a disk an open of it leaves, \
    that reopens to neither the synced entries nor the entries of a point of the script \
    holds a copy that passes the check and is a prefix of a copy that the crash state holds \
    torn in that world. That bound also admits crash states that need no coincidence \
    (Proofs/JournalTornScope.lean). Without that bound the formula also held with every disk that \
    passes the check, and every disk for a cut, as the exceptions \
    (script_then_open_real_lax), a world the bound refuses (lax_pin_refused). A point of the \
    script can be its start: after a sync that returned Ok this statement alone does not \
    exclude a crash state that reopens to the entries before it; prefix_then_open_real does. \
    Safety only: an error of init of a disk that reopens or of sync on a healthy machine is \
    not excluded"
    Commonware.Proofs.Interface.Metadata.Real.script_then_open_real
    witness Commonware.Proofs.Interface.Metadata.Real.script_premises_real
  "Metadata interface. A script of public calls at the point it speaks of: once the calls of \
    a prefix returned Ok, the handle stands for the view at its end, every cut of every crash \
    state there reopens to the synced entries of that view with no exception, and in every \
    world the next call passes through every cut of every crash state reopens to the synced \
    entries or the entries of that view or of the next call, or holds a copy that passes the \
    check and is a prefix of a copy the crash state holds torn in that world (PinV). So no \
    crash rolls back past a sync that returned Ok, but for such a copy: a checksum \
    coincidence, or a crash state that needs none (Proofs/JournalTornScope.lean). Proved for \
    an instance of `Pinned` at \
    `Metadata<E, u64, Vec<u64>>` with at most 240 keys at each sync (one page). Covered: get, \
    put, remove, sync, clear, get_mut, put_sync, keys, retain"
    Commonware.Proofs.Interface.Metadata.Real.prefix_then_open_real
    witness Commonware.Proofs.Interface.Metadata.Real.prefix_premises_real
  "Metadata interface. No leftover of an interrupted commit survives an open: in every crash \
    state of the world of a handle of the generated store, each blob is empty or passes its \
    checksum. So a commit that the store rolled back never comes back without a checksum \
    coincidence. Proved for an instance of `Created` at `Metadata<E, u64, Vec<u64>>` with at \
    most 240 keys at each sync (one page)"
    Commonware.Proofs.Interface.Metadata.Real.no_resurrect_real
    witness Commonware.Proofs.Interface.Metadata.Real.resurrect_premises_real
  -- Metadata store and the checkpoint on it (metadata/storage.rs, contiguous/checkpoint.rs).
  "Metadata contract. \
    Proved for `Metadata<E, u64, Vec<u64>>` (`K = U64`, `V = VecU64`: the checkpoint \
    store of the fixed journal) with at most 240 entries (`Small`), where a commit is one \
    write of at most one page. Not proved: the key and value types of the other workspace \
    callers, and the write paths of larger stores (`try_join_all` of several writes, \
    storage.rs 455-481, and the overwrite fallback of storage.rs 417-421)"
    Commonware.Proofs.Metadata.Real.realContract
  "Metadata contract. \
    Proved for `Metadata<E, u64, Vec<u64>>` (`K = U64`, `V = VecU64`: the checkpoint \
    store of the fixed journal) with at most 240 entries (`Small`), where a commit is one \
    write of at most one page. Not proved: the key and value types of the other workspace \
    callers, and the write paths of larger stores (`try_join_all` of several writes, \
    storage.rs 455-481, and the overwrite fallback of storage.rs 417-421)"
    Commonware.Proofs.Metadata.Real.realContract_live
  "Checkpoint on Metadata" Commonware.Proofs.Metadata.Real.checkpoint_stage_clear_spec_v
  "Checkpoint on Metadata" Commonware.Proofs.Metadata.Real.checkpoint_persist_crashSafe_v
  "Metadata sync. An error returns with no request in flight. With the reopen: every crash \
    state reopens the store or shows the torn image of the commit, given that every crash \
    state of the start world reopens it. \
    Proved for `Metadata<E, u64, Vec<u64>>` (`K = U64`, `V = VecU64`: the checkpoint \
    store of the fixed journal) with at most 240 entries (`Small`), where a commit is one \
    write of at most one page. Not proved: the key and value types of the other workspace \
    callers, and the write paths of larger stores (`try_join_all` of several writes, \
    storage.rs 455-481, and the overwrite fallback of storage.rs 417-421)"
    Commonware.Proofs.Metadata.Real.sync_safe_v
  "Metadata sync. \
    Proved for `Metadata<E, u64, Vec<u64>>` (`K = U64`, `V = VecU64`: the checkpoint \
    store of the fixed journal) with at most 240 entries (`Small`), where a commit is one \
    write of at most one page. Not proved: the key and value types of the other workspace \
    callers, and the write paths of larger stores (`try_join_all` of several writes, \
    storage.rs 455-481, and the overwrite fallback of storage.rs 417-421)"
    Commonware.Proofs.Metadata.Real.start_sync_safe_v
  "Metadata sync. \
    Proved for `Metadata<E, u64, Vec<u64>>` (`K = U64`, `V = VecU64`: the checkpoint \
    store of the fixed journal) with at most 240 entries (`Small`), where a commit is one \
    write of at most one page. Not proved: the key and value types of the other workspace \
    callers, and the write paths of larger stores (`try_join_all` of several writes, \
    storage.rs 455-481, and the overwrite fallback of storage.rs 417-421)"
    Commonware.Proofs.Metadata.Real.sync_safe_storeContract
  "Metadata sync. \
    Proved for `Metadata<E, u64, Vec<u64>>` (`K = U64`, `V = VecU64`: the checkpoint \
    store of the fixed journal) with at most 240 entries (`Small`), where a commit is one \
    write of at most one page. Not proved: the key and value types of the other workspace \
    callers, and the write paths of larger stores (`try_join_all` of several writes, \
    storage.rs 455-481, and the overwrite fallback of storage.rs 417-421)"
    Commonware.Proofs.Metadata.Real.start_sync_safe_storeContract
  "Metadata checksum, an example of the scope (a checksum coincidence, out of scope by the \
    owner's rule): CRC-32C is affine, so a caller that chooses keys or values can make one \
    particular torn image verify" Commonware.Proofs.Metadata.Real.collides_of_affine_with scope
  "Metadata checksum, an example of the scope (a checksum coincidence, out of scope by the \
    owner's rule)" Commonware.Proofs.Metadata.Real.collision_of_affine scope
  "Metadata shrinking commit" Commonware.Proofs.Metadata.Real.shrink_reset_moves finding
  "Metadata shrinking commit, an example of the scope (a checksum coincidence, out of scope by \
    the owner's rule): an open's reset of a torn copy stops inside the new copy at a length \
    whose last four bytes happen to be the CRC-32C of the bytes before them"
    Commonware.Proofs.Metadata.Real.cut_inside_new_run scope
  "Metadata init" Commonware.Proofs.Metadata.Real.init_safe_v
  "Metadata init" Commonware.Proofs.Metadata.Real.init_frame
  "Checkpoint on Metadata" Commonware.Proofs.Metadata.Real.initFrame_store_always
  "Metadata reopen" Commonware.Proofs.Metadata.Real.durableOf_not_reopen finding
  "Metadata frame" Commonware.Proofs.Metadata.Real.wpd_drop_store
  "Metadata frame, on a model fact" Commonware.Proofs.Metadata.Real.noCell_completion finding
  "Metadata frame, on a model fact" Commonware.Proofs.Metadata.Real.noCell_wait_for_pending finding
  "Metadata frame" Commonware.Proofs.Metadata.Real.destroy_bufs
  "Metadata sync. \
    Proved for `Metadata<E, u64, Vec<u64>>` (`K = U64`, `V = VecU64`: the checkpoint \
    store of the fixed journal) with at most 240 entries (`Small`), where a commit is one \
    write of at most one page. Not proved: the key and value types of the other workspace \
    callers, and the write paths of larger stores (`try_join_all` of several writes, \
    storage.rs 455-481, and the overwrite fallback of storage.rs 417-421)"
    Commonware.Proofs.Metadata.Real.sync_storeR_v
  "Checkpoint on Metadata. \
    Proved for `Metadata<E, u64, Vec<u64>>` (`K = U64`, `V = VecU64`: the checkpoint \
    store of the fixed journal) with at most 240 entries (`Small`), where a commit is one \
    write of at most one page. Not proved: the key and value types of the other workspace \
    callers, and the write paths of larger stores (`try_join_all` of several writes, \
    storage.rs 455-481, and the overwrite fallback of storage.rs 417-421)"
    Commonware.Proofs.Metadata.Real.storeClosed_commit
  "Checkpoint on Metadata. \
    Proved for `Metadata<E, u64, Vec<u64>>` (`K = U64`, `V = VecU64`: the checkpoint \
    store of the fixed journal) with at most 240 entries (`Small`), where a commit is one \
    write of at most one page. Not proved: the key and value types of the other workspace \
    callers, and the write paths of larger stores (`try_join_all` of several writes, \
    storage.rs 455-481, and the overwrite fallback of storage.rs 417-421)"
    Commonware.Proofs.Metadata.Real.storeClosed_commit_always
  "Checkpoint on Metadata" Commonware.Proofs.Metadata.Real.storeClosed_open
  "Checkpoint on Metadata" Commonware.Proofs.Metadata.Real.storeClosed_open_always
  -- Fixed journal over its public functions (Proofs/Interface/Journal*.lean).
  "fixed journal interface. The statement is the type `Live`: an abstract view (size, pruning \
    boundary, synced position, syncs left), an opaque relation `Rep` and one clause per covered \
    public function. Proved for `Journal<Storage, A>`. Covered: size, pruning_boundary, sync, \
    commit. `Rep` holds only for a journal whose items lie in one blob of `{partition}-blobs` \
    from a blob-aligned pruning boundary, with less than one page buffered and a checkpoint that \
    holds the watermark only (no `init_at_size`, no clear). Not covered by `Live`: init, append \
    (`realAppends`), start_sync, \
    prune, destroy, snapshot, append_many, prepare_append, append_prepared, init_at_most, \
    init_at_size, every read, the values of the items (`Rep` holds for every value of them: no \
    read is generated, so `Reads` has no instance). Alone the type says nothing: every set of \
    operations meets it, with a `Rep` that no handle meets (`Live.vacuous`). `realFresh` ties \
    `Rep` to a run of `Journal::init`"
    Commonware.Proofs.Interface.Journal.Real.realLive
    witness Commonware.Proofs.Interface.Journal.Real.init_runs_real
  "fixed journal interface. The generated journal of `u64` items has an instance of `Fresh` at \
    its public functions (`realFresh`). A script of sync, commit, size and pruning_boundary \
    from a handle that meets its `Rep`, with a crash at any point: Ok gives a handle of the \
    view at the end of the script, no panic, no divergence. The crash states meet `Keeps` of \
    the instance, which `Fresh` does not pin, or meet its exception `Torn`, which `Live` \
    pins to a unit torn at the world of the crash (`TornOf`, `torn_pin`: a checkpoint copy \
    that ends in the CRC-32C of the bytes before it, or a CRC slot of a page of the blob of a \
    section of the view that verifies, with bytes that no crash of that world leaves when \
    each pending write and resize lands entirely or not at all). An instance may take \
    `Keeps` true of every disk and \
    `Torn` false, so this says nothing of the bytes a crash leaves: a journal whose sync and \
    commit write nothing meets it (`JournalTornScope.noop_fresh`). Not proved: `init_spec` \
    (what a reopen of a crash state returns)"
    Commonware.Proofs.Interface.Journal.Real.live_script_real
    witness Commonware.Proofs.Interface.Journal.Real.init_runs_real
  "fixed journal interface. The statement is the type `Appends`: `Live` and the clause of append. \
    Proved for `Journal<Storage, u64>` on the fast path of append: the item lands in the blob \
    that holds the pruning boundary without filling it, its eight bytes fit the page the items \
    of that blob end in, and the size after it fits `u64` (`AppendFits`). `Rep` as for `realLive`, \
    and every crash state is in the scope of a reopen: no blob in `{p}`, at most the tail blob \
    in `{p}-blobs`, a watermark in the store, room for a page and for four commits (`RealRepS`). \
    `Keeps` also bounds the items from above: a crash state backs no position at or above the \
    size, but for a torn tail page whose CRC slot verifies by coincidence, torn at the world of \
    the crash, and it is in the scope of the recovery theorems (`KeepsS`, `ScopeJ`, \
    `RealTornS`). \
    Not covered: an append that fills a page or a blob (the slow path, the rollover to a new \
    blob), item types other than `u64`. Alone the type says nothing (`Appends.vacuous`), as for \
    `realLive`"
    Commonware.Proofs.Interface.Journal.Real.realAppends
    witness Commonware.Proofs.Interface.Journal.Real.init_runs_real
  "fixed journal interface. The statement is the type `Fresh`: `Appends`, `Journal::init` in a \
    new run on a storage with no blob returns on every healthy run a handle that meets `Rep` \
    for the view of no item with a sync left (on every run an Ok result does), and on a healthy \
    run sync, commit and append return Ok. Proved for `Journal<Storage, u64>` (`realFresh`). \
    The new run: the caller built the page cache, the partition name is valid and has at most \
    246 bytes (init opens `{partition}-metadata`, nine bytes longer: with 247 bytes it returns \
    an error on every healthy run, init_letters246_refused), the write buffer fits once \
    rounded to whole pages (`NextRunR`, `CfgOk`), and a whole blob and two pages fit the file \
    limit (`NextRunS`, `CfgFits`: not checked by init). `Torn` is pinned to a unit torn at \
    the world of the crash (`torn_pin`). Not pinned: `Keeps`, which only \
    `init_spec` of `Spec` pins (no instance yet): a journal whose sync and commit write \
    nothing also meets `Fresh` (`JournalTornScope.noop_fresh`)"
    Commonware.Proofs.Interface.Journal.Real.realFresh
    witness Commonware.Proofs.Interface.Journal.Real.init_runs_real
  "fixed journal interface. As `live_script_real`, and append on the fast path (`sp.Fits`, at \
    least every view of at most one item from position 0): append returns the positions size, \
    size + 1, ... The crash states meet `Keeps` of the instance, which `Fresh` does not pin, \
    or meet its exception, pinned to a unit torn at the world of the crash (`TornOf`, \
    `torn_pin`): as for `live_script_real`, this says nothing of the bytes a crash leaves"
    Commonware.Proofs.Interface.Journal.Real.append_script_real
    witness Commonware.Proofs.Interface.Journal.Real.init_runs_real
  "fixed journal interface. The same script on a healthy machine: every call returns Ok and the \
    handle stands for the view at the end of the script. Never an error, a panic, a crash or \
    divergence"
    Commonware.Proofs.Interface.Journal.Real.script_healthy_real
    witness Commonware.Proofs.Interface.Journal.Real.init_runs_real
  -- Fixed journal (storage/src/journal/contiguous/fixed.rs).
  "fixed journal recovery arithmetic. The size law of the stored writers (`SizedIn`) is a \
    premise without an instance at the generated `Writer::size` yet"
    Commonware.Proofs.FixedRecovery.recover_bounds_sound_on
  "fixed journal recovery arithmetic. The size law of the stored writers (`SizedIn`) is a \
    premise without an instance at the generated `Writer::size` yet"
    Commonware.Proofs.FixedRecovery.recover_by_walking_lengths_spec_on
  "fixed journal clear and repair. The claims hold unless a torn write of the commit of \
    `repair_to` passes its CRC and is chosen at reopen (it wins the version race or does not \
    decode), its other checkpoint copy as the store kept it. There only the backing of the \
    blobs is claimed: every crash state, exempt or not, backs the retained size. At the \
    return and at each wait or yield where the run can die (`wp`) one bound holds for every \
    crash state of that world (`SafeOr`). At a death at any point (`M.Always`, every visited \
    world) each crash state meets the same claims with a bound of its own and the same \
    retained size. The writers the caller holds keep their counts, and their tips are valid \
    and reach no count cell and no common cell (`WApart`), the buffers of the checkpoint \
    store are valid, and no count cell of a writer and no cell its handles reach is a cell of \
    those buffers"
    Commonware.Proofs.FixedJournal.R3MainAlways.repairLaw_model_always
  "fixed journal. `Writable::recover` is walked on the generated code, with the open of \
    the tail blob when no writer holds it (`recoverLaw_of_debug`). `Supervisor::child` is \
    the runtime model, which panics on a label the runtime refuses and returns the context \
    for the journal's two labels (`R3Pub.child_meta`). It rests on the layout premise \
    `OpenBytes`. Partial: the await of the generated `try_join_all` over the sync \
    handles of the seals polls a handle whose sync the oracle never completes forever, so \
    the recovery may diverge there: no outcome is claimed of such a run. Crash safety is \
    stated in every world a run passes through, also a run that diverges (`wpv`): every \
    crash state backs the floor and meets the journal invariant at a position of its own, \
    so a death at any point, also between two waits, is covered. Where a run returns or \
    dies at a wait, the blobs of every crash state back one position. The claims on Err \
    and at a crash hold unless the \
    checkpoint copies are a \
    stopped reset of a copy, or a torn write of a commit of this run passes its CRC and is \
    chosen at reopen (it wins the version race or does not decode), the other copy as the \
    store kept it: the `finish_clear` or `repair_to` commit on the checkpoint and the \
    recovery that this run's own `Checkpoint::open` and `Recovery::open` return. Such a \
    crash state still backs the durable watermark of the rebooted disk (zero when it records \
    a clear), and every other crash state backs the position"
    Commonware.Proofs.FixedJournal.R3Main.journal_recovery_always
    witness Commonware.Proofs.Interface.Journal.Real.recovery_premises_witness
  "fixed journal recovery. A new run whose weak memory is empty meets no premise `OpenBytes`: \
    the open draws page ids from the counter of the page cache, an atomic of the weak memory, \
    so the world of the call holds the memory the caller built (`R3Reboot.CallerMem`)"
    Commonware.Proofs.Interface.Journal.Real.openBytes_empty_weak finding
  "fixed journal recovery. The premises of journal_recovery_always hold of a new run on every \
    crash state of an empty storage, with a page cache whose counter Atomic::new made"
    Commonware.Proofs.Interface.Journal.Real.newRun_empty_premises
  "fixed journal. Restricted to a journal ready for a sync (`SyncReady`: its items in one tail \
    blob from a blob-aligned start, less than one page buffered, no sync of a predecessor blob \
    pending). A checkpoint store opened with the same configuration, live at the call, stays \
    usable on Ok when its buffers lie apart from the blob set (`Model.Apart`). The only such \
    store a caller can hold is the journal's own checkpoint, which `SyncReady` keeps apart: a second open of its copies replies \
    `blobAlreadyOpen`"
    Commonware.Proofs.FixedJournal.R3Main.journal_commit_others
  "fixed journal. The claims hold unless a torn write of the commit passes its CRC and is \
    chosen at reopen (it wins the version race or does not decode), its other checkpoint copy \
    as the store kept it. Nothing is claimed of such a crash state"
    Commonware.Proofs.FixedJournal.R3Reboot.staged_commit_reboot
  "fixed journal" Commonware.Proofs.FixedJournal.R3Reboot.backed_midblob finding
  "fixed journal. The journal invariants exclude a disk whose checkpoint store does not \
    reopen" Commonware.Proofs.FixedJournal.R3Reboot.corrupt_not_invD_safe
  "fixed journal. A crash state is exempt only by its own checkpoint copies: no exception \
    covers a disk whose two copies fail validation"
    Commonware.Proofs.FixedJournal.R3TornDisk.corrupt_fails
  "fixed journal. An exempt crash state keeps the floor that a statement names from the world \
    before its step: a disk with no journal blob meets the crash predicates of the journal \
    statements above no floor past the first item of blob `lo`, whatever the exception"
    Commonware.Proofs.FixedJournal.R3TornDisk.jSafeOr_no_blob_fails
  "fixed journal recovery, an example of the scope (a checksum coincidence, out of scope by \
    the owner's rule): a copy 0 that fails validation but starts with a copy whose last four \
    bytes are the CRC-32C of the bytes before them, next to an empty copy 1. A stopped reset \
    can leave that copy, which loads a watermark no blob backs"
    Commonware.Proofs.FixedJournal.R3TornDisk.stopView_exempts_fake scope
  "fixed journal recovery. A stopped reset leaves the copies of the disk that loads a \
    watermark no blob backs only from a crash state with an empty copy 1 and a copy 0 that \
    fails validation, which the premise `hs1` of `initTorn_nontrivial` excludes"
    Commonware.Proofs.FixedJournal.R3TornDisk.stopView_fake_fails
  "fixed journal checkpoint, an example of the scope (a checksum coincidence for a chosen \
    size, out of scope by the owner's rule): public calls and two crashes, where the cut copy \
    of a torn checkpoint commit happens to end in its own CRC-32C, lose an item that a returned \
    commit covered: the cut copy holds a clear target no call staged, so the next open clears \
    to T. The disk part rests on the premises of journal_recovery"
    Commonware.Proofs.FixedJournal.ClearSplice.init_clears scope
  "fixed journal. For a commit with a torn write that passes its CRC and is chosen at \
    reopen, the exception is not empty and covers neither a disk whose copies fail validation \
    nor one that loads a watermark no blob backs, for a store handle that is well formed \
    (`Valid`, as every live handle is) or keeps a nonempty copy 1"
    Commonware.Proofs.FixedJournal.R3TornDisk.worst_disks_fail
  "fixed journal. The journal invariants exclude a disk on which `Metadata::init` panics (a \
    copy of version `u64::MAX`)" Commonware.Proofs.FixedJournal.R3TornDisk.vermax_fails
  "fixed journal recovery. When the run reaches `repair_to` and its commit has a torn write \
    that passes its CRC and is chosen at reopen, the exception of recovery is not empty, and \
    for a fresh store or one that has written copy 1 (no crash state with an empty copy 1 next \
    to a copy 0 that fails validation) it covers neither a disk that loads a watermark no \
    blob backs nor one with a copy of version `u64::MAX`"
    Commonware.Proofs.FixedJournal.R3TornDisk.initTorn_nontrivial
  "fixed journal publish. For an unbounded publish whose `repair_to` commit has a torn write \
    that passes its CRC and is chosen at reopen, the exception is not empty and covers neither \
    a disk whose copies fail validation nor one that loads a watermark no blob backs, for a \
    checkpoint whose handle is well formed (`Valid`, as every live handle is) or keeps a \
    nonempty copy 1"
    Commonware.Proofs.FixedJournal.R3TornDisk.pubTorn_nontrivial
  "fixed journal recovery. About the storage model: the read of a whole copy of 2^63 bytes or \
    more fails, which is why the reopen premise bounds each copy below 2^63 bytes"
    Commonware.Proofs.FixedJournal.R3TornDisk.initRoom_size_unreadable
  "fixed journal" Commonware.Proofs.FixedJournal.R3Pub.drop_blob_not_blobStep finding
  "fixed journal recovery. The claims hold unless a torn write of the `finish_clear` commit \
    passes its CRC and is chosen at reopen (it wins the version race or does not decode), its \
    other checkpoint copy as the store kept it. There only the backing of the blobs is \
    claimed: the same position as in every other crash state. The buffers of the checkpoint \
    store are valid"
    Commonware.Proofs.FixedJournal.R3Open.openLaw_model
  "fixed journal recovery" Commonware.Proofs.FixedJournal.R3Open.openBytes_reboot finding
  "fixed journal sync" Commonware.Proofs.FixedJournal.R3Pub.extend_not_pure finding
  "fixed journal sync. Without the floor `k` the per-disk claim of `sync_safe_always` holds \
    on a disk without the journal's blobs"
    Commonware.Proofs.FixedJournal.R3MainAlways.wipedDisk_floor finding
  "fixed journal repair. Two recovered writers on one count cell held at 1 each hold a \
    reference, and their drop is undefined behaviour: `RepairReadyM.counts` excludes them"
    Commonware.Proofs.FixedJournal.R3Pub.pending_drop_needs_counts finding
  -- The storage model itself (Commonware/Runtime).
  "storage model: crash closure" Commonware.Runtime.Disk.complete_crashStates_subset
  "storage model: crash closure" Commonware.Runtime.Disk.closure_fails_open_before_write
  "storage model: crash safety of a run" Commonware.Prog.run_crashSafe
  "storage model: a dropped write lands after a sync"
    Commonware.Runtime.dropped_write_lands_after_sync
  adequacy "tested"
    "Translation. The generated Lean means what the MIR of the extracted crates means, for the
    build profile and target that verification/extractor/extract.sh uses. Evidence: the
    extractor tests and the differential runs of extracted pure functions
    (verification/differential)."
  adequacy "assumed"
    "Build profile. The proofs are about the MIR of one profile. Other profiles, targets and
    features are not covered."
  adequacy "assumed"
    "Async encoding. A future is a computation of Commonware.M. A single poll is now_or_never,
    and a hand-written poll of a generated crate is generated as a poll function (the poll
    rule). select and join run in the order the model fixes. The task context is erased: a
    poll that reads it is refused, and so is a poll that returns Pending other than as the
    Pending of an inner poll given its context. Real executors and wakers are not modelled:
    after a Pending the model polls the task again at any time, or never."
  adequacy "argued"
    "Storage contract. The Blob and Storage model follows the trait docs of runtime/src/lib.rs
    (DESIGN.md section 7). It is not checked against the tokio and io_uring backends or a file
    system."
  adequacy "tested"
    "Crash model. Byte-subset tearing, a resize that stops anywhere and replay in completion
    order. The differential driver replays sequential runtime traces through the model
    (verification/differential/README.md)."
  adequacy "argued"
    "Failed sync. A failed sync changes nothing in the model, and a later Ok sync makes every
    write and resize that completed before it durable, as the doc of Blob::sync says
    (runtime/src/lib.rs). The tokio and io_uring backends keep the error of a failed barrier:
    every later sync, start_sync and SYNC write of that open returns it, and so does every open
    of the name until the name is removed (runtime/src/storage/tracker.rs). After an Err from
    sync, an interface clause states crash safety and no handle, so no clause covers a later
    call on that handle (resultPost of the paged writer, syncPost of Metadata and of the
    journal)."
  adequacy "argued"
    "Ownership of handles. A Blob held through an Arc is counted (Std/Arc.lean): the last clone
    closes it. A bare Blob closes on every drop (Glue/Destructors.lean). A dropped Handle drops
    its future where it stands (Std/HandleDrop.lean). TRUST.md, Ownership of handles."
  adequacy "assumed"
    "World scope. Most headlines start from an idle world with one task (section (g)). Other
    tasks with pending requests are not covered."
  adequacy "assumed"
    "Thread locals, one thread (T1). A thread_local! key holds one value for the whole run
    (World.local?, Std/ThreadLocal.lean). Rust keeps one per thread, so this is exact when every
    poll runs on one thread: the deterministic runtime and a current-thread executor, the scope
    in which atomics are one step each (DESIGN.md 6.1). A task that a multi-thread executor moves
    between threads can read another thread's value there. Each statement that reaches
    LocalKey::with prints this line with what it rests on."
  adequacy "assumed"
    "Thread locals, no thread exit (T2). The thread never exits: a thread-local value is never
    dropped, and with never meets the AccessError of a key read during or after the destruction
    of its value (LocalKey::try_with of std). Each statement that reaches LocalKey::with
    prints this line with what it rests on."
  adequacy "assumed"
    "Progress. A total post says the run terminates in the model. After a Pending of a poll loop
    (a hand-written poll, an in-task join or select, try_join_all, FuturesUnordered) the model may
    never poll the task again (Core M.sleep, wp_ofPoll_pending_div), so a total post never crosses
    one, whatever the poll does: each of them is a Future.ofPoll, and a run diverges where nothing
    wakes the task (futures_pos_poll_hung_once.lean, futures_pos_sleep_join.lean,
    Core/WakeTests.lean). It rests on the leaves alone (Core/ProgressLeaves.lean): a
    backend completes every request and wakes its waker (a ticket wait), tokio's budget check
    wakes its task before its Pending (Handle::ready, the one yield of the models and of the
    generated code, which #check_progress_leaves keeps the only one), and the executor runs a
    woken task. A lock that another task holds never returns in the model, so no total post
    holds under contention. A poll that wakes its own task through its context is refused by
    the extractor (the neg_poll_waker cases of extractor/tests/run.sh): the model has no wakers."
  adequacy "tested"
    "Std models. The models of core, alloc and std collections are compared with Rust std on
    random inputs (differential-std), over u64 and over an element whose clone and drop are
    logged."
  adequacy "argued"
    "Specification. Predicates such as Backed, Holds and OldOrStop state the intended property. Their
    docs say what they mean on bytes. A reader must check them."
  adequacy "argued"
    "Guard. The bundle guard and the premise report walk terms syntactically
    (Core/BundleGuard.lean, Core/PremiseCheck.lean). They look through the definitions, opaque
    constants and structures of every module that comes after guarded code, whatever its name,
    and judge the premises nested in a conclusion as hypotheses."

-- No declaration after the model's read takes a read from the model but through a law of
-- `ReadSites.quietReads` (Proofs/ReadSites.lean).
#check_read_cones stale
