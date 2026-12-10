import Commonware.Differential.Pure

/-!
# Interface clauses and the async cases that drive them

One row per clause of the three interface specifications (`Proofs/Interface/MetadataSpec.lean`,
`PagedSpec.lean`, `JournalSpec.lean`): the outcomes the clause states and the steps of the async
cases (`Async.lean`, `src/storefn`) that call its public function on both sides. Rows marked as no
clause are public functions the cases call that no clause states. `ClausesCheck.lean` checks at
build time that the rows name exactly the clauses of the specifications. The checkers of the async
cases and of the buffer programs print how many cases reached each outcome of each step (the
tally: `Async.main`, `PureMain`), and `ClausesPage.lean` writes `differential/CLAUSES.md` from the
rows and the tally of the last run.

```text
 outcome   a step of a case that ended so
 ok        it returned a value, Ok or not an error
 err       it returned an error
 crash     the process died before it returned
```

A step token `*` counts every step of the case function, so a row about a crash of any call
(`reboot_spec`) or about a value every result line prints (`size_spec` of the journal) counts all
of them. A token `healthy <step>` counts the steps of a run with no injected failure and no
crash before them that lie in the scope of the clause (`Async.healthyOk`, `Async.recoveryIn`):
the clauses of a healthy machine (`init_ok`, `sync_ok`, ...). The checker fails a case where
such a step returns what the clause excludes (`Async.healthyErr`).

An outcome the clause states that no case reaches carries its reason in `why`. Each stated row
names one mutant of `mutants.py` that violates the clause: the mutation check catches it, and
`mutants.py --check` fails when the name matches no mutant. `ClausesPage.lean` fails when an
outcome has neither a case nor a reason, or a reason for an outcome a case reaches.
-/

namespace Commonware.Differential.Clauses

/-- One row: the specification, the clause (a field of it, or a public function with no clause),
the outcomes the clause states, and the steps (case function, step token) that drive it. -/
structure Row where
  spec : String
  clause : String
  outcomes : List String
  steps : List (String × String)
  /-- False for a public function that no clause of the specification states. -/
  stated : Bool := true
  /-- Why no case runs the function, printed in place of the counts, or empty. -/
  note : String := ""
  /-- Per outcome the clause states that no case reaches: why. -/
  why : List (String × String) := []
  /-- A mutant that violates the clause, as `<definition>: <what it breaks>` in the words
  `mutants.py` prints, or `none: <why>`. Empty for a row with no clause. -/
  mutant : String := ""

/-- The case function of the buffer programs (`src/pure/iob.rs`, `IoBufCases.lean`), whose
rows the checker of the pure cases counts: per program that returned, each public function it
calls (`Pure.iobCalls`). -/
def iob : String := "iob"

/-- Whether the buffer programs drive a row: the checker of the pure cases counts it, that of
the async cases the others. -/
def Row.onIob (r : Row) : Bool := r.steps.any (·.1 == iob)

/-- The case functions of the metadata store that call its public functions directly. -/
def metaFns : List String := ["metadata_init", "metadata_sync", "metadata_api"]

private def metaRow (clause : String) (outcomes : List String) (tok : String)
    (fns : List String := ["metadata_api"]) : Row :=
  { spec := "Metadata.Spec", clause, outcomes, steps := fns.map (·, tok) }

private def pagedRow (clause : String) (outcomes : List String) (toks : List String) : Row :=
  { spec := "Paged.Spec", clause, outcomes, steps := toks.map ("paged", ·) }

private def journalRow (clause : String) (outcomes : List String) (toks : List String) : Row :=
  { spec := "Journal.Spec", clause, outcomes, steps := toks.map ("journal", ·) }

private def bufRow (clause : String) (outcomes : List String) (tok : String) : Row :=
  { spec := "Buf.Spec", clause, outcomes, steps := [(iob, tok)] }

/-- The crash of a paged step that issues no request: the abort of a reference count past
`isize::MAX`, which no case reaches. -/
private def noRequest : List (String × String) :=
  [("crash", "the step issues no request; its crash is an abort of a share count past " ++
    "isize::MAX, which no case reaches")]

/-- The error and the crash of a destroy: the cases fail or crash a read, a write, a resize or a
sync (`record.rs`), and a destroy issues close and remove requests only. -/
private def onlyCloseRemove : List (String × String) :=
  let y := "the step issues close and remove requests only, and the cases fail or crash reads, " ++
    "writes, resizes and syncs"
  [("err", y), ("crash", y)]

/-- The error and the crash of an open of a storage with no blob: it opens both copies, which
are empty, and reads neither (`load` of an empty copy). -/
private def onlyOpens : List (String × String) :=
  let y := "an open of a storage with no blob issues opens only, and the cases fail or crash " ++
    "reads, writes, resizes and syncs"
  [("err", y), ("crash", y)]

/-- Why no mutant breaks a clause on the versions of the blobs a commit leaves: a commit writes
and resizes through the handles `init` opened, whose version `init` chose, and opens no blob. -/
private def noOpen : String :=
  "none: a commit writes through the handles init opened and opens no blob, so its blobs keep " ++
    "the version init chose; only an edit that adds an open makes one of another version"

/-- The error and the crash of a wait: it issues no request, and the sync it waits for is one
that start_sync started without awaiting it, which the cases neither fail nor crash. -/
private def startedOnly : List (String × String) :=
  let y := "the wait issues no request, and the cases fail or crash only requests the code " ++
    "awaits as it issues them, not the sync start_sync starts"
  [("err", y), ("crash", y)]

/-- Every row. -/
def table : List Row := [
  { metaRow "init_spec" ["ok", "err", "crash"] "init" metaFns with
    mutant := "init.closure_0: entries of the older copy kept" },
  { metaRow "get_spec" ["ok"] "get" with mutant := "get: get finds no value" },
  { metaRow "put_spec" ["ok"] "put" ["metadata_sync", "metadata_api"] with
    mutant := "put: put keeps the old map" },
  { metaRow "remove_spec" ["ok"] "remove" with
    mutant := "remove: a removal not marked as a change of the key order" },
  { metaRow "sync_spec" ["ok", "err", "crash"] "sync" ["metadata_sync", "metadata_api"] with
    mutant := "write_next_version.closure_0: rewrite without SYNC" },
  { metaRow "reboot_spec" ["crash"] "*" metaFns with
    mutant := "load.closure_0: checksum check dropped" },
  { metaRow "clear_spec" ["ok"] "clear" with mutant := "clear: entries kept by a clear" },
  { metaRow "get_mut_spec" ["ok"] "get_mut" with
    mutant := "get_mut: a value changed through get_mut not marked modified" },
  { metaRow "put_sync_spec" ["ok", "err", "crash"] "put_sync" with
    mutant := "write_next_version.closure_0: overwrite without SYNC" },
  { metaRow "upsert_spec" ["ok"] "upsert" with
    mutant := "upsert: the value an upsert made for a stored key lost" },
  { metaRow "upsert_sync_spec" ["ok", "err", "crash"] "upsert_sync" with
    mutant := "upsert: an upsert of a stored key starts from the default" },
  { metaRow "keys_spec" ["ok"] "keys" with
    mutant := "none: keys' only borrows the map; no edit of it is a wrong map that type-checks" },
  { metaRow "retain_spec" ["ok"] "retain" with mutant := "retain'lend: retain keeps every entry" },
  { metaRow "start_sync_spec" ["ok", "err", "crash"] "start_sync" with
    note := "not judged: no case awaits the handle of a started sync, nor syncs after it, yet"
    mutant := "none: mutants.py has no start_sync mutant; the wrong store startSyncNoop is " ++
      "refused in Lean (startSyncNoop_no_created)" },
  { metaRow "await_spec" ["ok", "err", "crash"] "start_sync" with
    note := "not judged: no case awaits the handle of a started sync, nor syncs after it, yet"
    mutant := "none: mutants.py has no start_sync mutant; the wrong store startSyncNoop is " ++
      "refused in Lean (startSyncNoop_no_created)" },
  { metaRow "sync_started_spec" ["ok", "err", "crash"] "start_sync" with
    note := "not judged: no case awaits the handle of a started sync, nor syncs after it, yet"
    mutant := "none: mutants.py has no start_sync mutant; a sync that skips the wait for the " ++
      "started sync is refused in Lean (syncNoWait_no_safety)" },
  { metaRow "destroy_spec" ["ok", "err", "crash"] "destroy" with
    why := onlyCloseRemove
    mutant := "destroy.closure_0: the whole partition removed for one copy" },
  { metaRow "init_ok" ["ok"] "healthy init" metaFns with
    mutant := "load.closure_0: every copy fails its checksum" },
  { metaRow "sync_ok" ["ok"] "healthy sync" ["metadata_sync", "metadata_api"] with
    mutant := "sync.closure_0: a commit that completed reported as an error" },
  { metaRow "put_sync_ok" ["ok"] "healthy put_sync" with
    mutant := "put_sync.closure_0: a commit that completed reported as an error" },
  { metaRow "upsert_sync_ok" ["ok"] "healthy upsert_sync" with
    mutant := "upsert_sync.closure_0: a commit that completed reported as an error" },
  { metaRow "start_sync_ok" ["ok"] "start_sync" with
    note := "not judged: no case awaits the handle of a started sync on a healthy run, yet"
    mutant := "none: mutants.py has no start_sync mutant; five wrong stores are refused in " ++
      "Lean (startSyncErr_no_spec and its siblings, MetadataMutants)" },
  { metaRow "destroy_ok" ["ok"] "healthy destroy" with
    mutant := "destroy.closure_0: a destroy that completed reported as an error" },
  { metaRow "init_empty" ["ok", "err", "crash"] "empty init" metaFns with
    why := onlyOpens, mutant := "load.closure_0: an empty copy taken for an invalid one" },
  { metaRow "init_empty_versions" ["ok", "err", "crash"] "empty init" metaFns with
    why := onlyOpens, mutant := "init.closure_0: init opens the left copy at version 1" },
  { metaRow "init_versions" ["ok", "err", "crash"] "init" metaFns with
    mutant := "init.closure_0: init opens the left copy at version 1" },
  { metaRow "sync_versions" ["ok", "err", "crash"] "sync" ["metadata_sync", "metadata_api"] with
    mutant := noOpen },
  { metaRow "put_sync_versions" ["ok", "err", "crash"] "put_sync" with mutant := noOpen },
  { metaRow "upsert_sync_versions" ["ok", "err", "crash"] "upsert_sync" with mutant := noOpen },
  { metaRow "sync_pin" ["ok", "err", "crash"] "sync" ["metadata_sync", "metadata_api"] with
    spec := "Metadata.Pinned", mutant := "load.closure_0: checksum check dropped" },
  { metaRow "put_sync_pin" ["ok", "err", "crash"] "put_sync" with
    spec := "Metadata.Pinned", mutant := "load.closure_0: checksum check dropped" },
  { metaRow "upsert_sync_pin" ["ok", "err", "crash"] "upsert_sync" with
    spec := "Metadata.Pinned", mutant := "load.closure_0: checksum check dropped" },
  { metaRow "start_sync_pin" ["ok", "err", "crash"] "start_sync" with
    spec := "Metadata.Pinned"
    note := "not judged: no case awaits the handle of a started sync, nor syncs after it, yet"
    mutant := "none: mutants.py has no start_sync mutant; the world the pin refuses and the " ++
      "lax twin accepts is in Lean (lax_pin_refused)" },
  { pagedRow "open_spec" ["ok", "err", "crash"] ["popen"] with
    mutant := "«open».closure_0: the checksum slot of a torn write not zeroed" },
  { pagedRow "scan_spec" ["ok", "crash"] ["scan"] with
    mutant := "recoverable_prefix_len_at_most.closure_0: the scan reports one byte more" },
  { pagedRow "truncate_spec" ["ok", "err", "crash"] ["truncate"] with
    mutant := "truncate.closure_0: a truncate to the current size shrinks" },
  { pagedRow "into_spec" ["ok"] ["into"] with
    mutant := "«from»: into moves the writer one page on" },
  { pagedRow "append_spec" ["ok", "crash"] ["append"] with
    mutant := "append.closure_0: append keeps none of its bytes" },
  { pagedRow "tryAppend_spec" ["ok"] ["try_append"] with
    mutant := "try_append: try_append loses the bytes it accepted" },
  { pagedRow "size_spec" ["ok"] ["size"] with mutant := "size: size reports one byte more" },
  { pagedRow "needsSync_spec" ["ok"] ["needs_sync"] with
    mutant := "needs_sync: needs_sync negated" },
  { pagedRow "read_spec" ["ok", "crash"] ["read_into"] with
    why := noRequest, mutant := "read_into.closure_0: read_into reads one byte later" },
  { pagedRow "tryRead_spec" ["ok"] ["read"] with
    mutant := "checked_end: a read that ends at the size refused" },
  { pagedRow "readAt_spec" ["ok", "crash"] ["read_at"] with
    why := noRequest, mutant := "read_at.closure_0: Writer::read_at reads one byte later" },
  { pagedRow "readUpTo_spec" ["ok", "err", "crash"] ["read_up_to"] with
    note := "not judged: no differential case calls Writer::read_up_to yet"
    mutant := "none: no case calls it; a read that fails when fewer than len bytes are " ++
      "available is refused in Lean (PagedMutants, readUpToExact_no_spec)" },
  { pagedRow "readUpToSmall_spec" ["panic"] ["read_up_to"] with
    note := "not judged: no differential case calls Writer::read_up_to yet"
    mutant := "none: no case calls it; a read that makes room for the bytes is refused in " ++
      "Lean (PagedMutants, readUpToRoomy_no_spec)" },
  { pagedRow "sync_spec" ["ok", "err", "crash"] ["sync"] with
    mutant := "sync.closure_0: sync leaves the partial page unwritten" },
  { pagedRow "startSync_spec" ["ok", "err", "crash"] ["start_sync"] with
    mutant := "start_sync.closure_0: start_sync leaves the partial page unwritten" },
  -- The step await of a case awaits the handle of its last start_sync or seal: the rows of both
  -- clauses count every await.
  { pagedRow "startSyncAwait_spec" ["ok", "err", "crash"] ["start_sync", "await"] with
    mutant := "start_sync.closure_0: start_sync returns a spent handle" },
  { pagedRow "waitStarted_spec" ["ok", "err", "crash"] ["wait_started"] with
    why := startedOnly
    mutant := "wait_for_sync.closure_0: wait_for_sync fails after the sync completed" },
  { pagedRow "waitForSync_spec" ["ok", "err", "crash"] ["wait_for_sync", "wait_started"] with
    why := startedOnly
    mutant := "wait_for_sync.closure_0: wait_for_sync fails after the sync completed" },
  { pagedRow "trySnapshot_spec" ["ok", "crash"] ["try_snapshot"] with
    why := noRequest, mutant := "try_snapshot: try_snapshot returns no handle" },
  { pagedRow "snapshot_spec" ["ok", "crash"] ["snapshot"] with
    why := noRequest,
    mutant := "sealed_handle: a sealed handle keeps no partial page where the tip holds one" },
  { pagedRow "appendSealed_spec" ["ok", "crash"] ["append_sealed"] with
    why := noRequest, mutant := "append.closure_0: append keeps none of its bytes" },
  { pagedRow "call_healthy" ["ok"] (["append", "append_sealed", "sync", "start_sync",
      "wait_for_sync", "wait_started", "read_into"].map ("healthy " ++ ·)) with
    mutant := "sync.closure_0: a paged sync that completed reported as an error" },
  { pagedRow "seal_healthy" ["ok", "crash"] ["healthy seal"] with
    why := [("crash", "the abort of Arc::clone past isize::MAX references of the blob, which " ++
      "no case reaches: a case holds at most seven")]
    mutant := "seal.closure_0: a seal that completed reported as an error" },
  -- The step await of a case awaits the handle of its last start_sync or seal: the rows of both
  -- clauses count every await of a healthy run.
  { pagedRow "startSyncAwait_healthy" ["ok"] ["healthy await"] with
    mutant := "start_sync.closure_0: start_sync returns a handle that fails" },
  { pagedRow "sealAwait_healthy" ["ok"] ["healthy await"] with
    mutant := "seal.closure_0: seal returns a handle that fails" },
  { pagedRow "open_healthy" ["ok"] ["healthy popen"] with
    mutant := "«open».closure_0: an open that completed reported as an error" },
  { pagedRow "scan_healthy" ["ok"] ["healthy scan"] with
    mutant := "recoverable_prefix_len.closure_0: a scan that completed reported as an error" },
  { pagedRow "truncate_healthy" ["ok"] ["healthy truncate"] with
    mutant := "truncate.closure_0: a truncate that shrank reported as an error" },
  { pagedRow "newCache_spec" ["ok"] ["popen"] with
    mutant := "none: no mutant yet; wrong constructors are refused in Lean (PagedNewCacheWitness)" },
  { pagedRow "cacheOk_exists" ["ok"] ["popen"] with
    mutant := "none: it states that the cache premise of open_spec can be met, a fact of the " ++
      "instance; no call returns what it states" },
  { pagedRow "recover_shows" ["ok", "err", "crash"] ["popen", "scan", "truncate"] with
    mutant := "«open».closure_0: a recovery that trims grows the blob by 128 KiB" },
  { pagedRow "script_shows" ["ok", "err", "crash"] ["append", "sync", "start_sync",
      "wait_for_sync", "wait_started", "read_into", "read_at", "size", "needs_sync", "read"] with
    mutant := "flush_internal.closure_0: a flush writes its pages 128 KiB further" },
  { pagedRow "trySnapshot_unfailed" ["ok"] ["try_snapshot"] with
    mutant := "try_snapshot: try_snapshot panics where it takes a handle" },
  { pagedRow "snapshot_unfailed" ["ok"] ["snapshot"] with
    mutant := "snapshot.closure_0: snapshot panics where it takes a handle" },
  { pagedRow "readRange_spec" ["ok", "err", "crash"] ["read_range"] with
    note := "not judged: no differential case calls Writer::read_range yet"
    mutant := "none: no mutant yet; wrong readers are refused in Lean (PagedReadWitness)" },
  { pagedRow "readRange_healthy" ["ok"] ["healthy read_range"] with
    note := "not judged: no differential case calls Writer::read_range yet"
    mutant := "none: no mutant yet; wrong readers are refused in Lean (PagedReadWitness)" },
  { pagedRow "readPast_spec" ["err", "crash"] ["read_range"] with
    note := "not judged: no differential case calls Writer::read_range yet"
    mutant := "none: no mutant yet; wrong readers are refused in Lean (PagedReadWitness)" },
  { pagedRow "readTail_spec" ["ok", "err", "crash"] ["read_tail"] with
    note := "not judged: no differential case calls Writer::read_tail yet"
    mutant := "none: no mutant yet; wrong readers are refused in Lean (PagedReadTailWitness)" },
  { pagedRow "readTail_healthy" ["ok"] ["healthy read_tail"] with
    note := "not judged: no differential case calls Writer::read_tail yet"
    mutant := "none: no mutant yet; wrong readers are refused in Lean (PagedReadTailWitness)" },
  { pagedRow "readTailPast_spec" ["err", "crash"] ["read_tail"] with
    note := "not judged: no differential case calls Writer::read_tail yet"
    mutant := "none: no mutant yet; wrong readers are refused in Lean (PagedReadTailWitness)" },
  { pagedRow "readTailTorn_spec" ["err"] ["read_tail"] with
    note := "not judged: no differential case calls Writer::read_tail yet"
    mutant := "none: no mutant yet; wrong readers are refused in Lean (PagedReadTailWitness)" },
  { pagedRow "seal_spec" ["ok", "err", "crash"] ["seal"] with
    mutant := "seal.closure_0: seal leaves the partial page unwritten" },
  { pagedRow "sealAwait_spec" ["ok", "err", "crash"] ["seal", "await"] with
    mutant := "seal.closure_0: seal returns a spent handle" },
  { pagedRow "sealedSize_spec" ["ok"] ["sealed_size"] with
    mutant := "size: a sealed handle reports one byte more" },
  { pagedRow "sealedRead_spec" ["ok", "crash"] ["sealed_read"] with
    why := noRequest, mutant := "read_into.closure_0: Sealed::read_into reads one byte later" },
  { pagedRow "sealedTryRead_spec" ["ok"] ["sealed_try_read"] with
    mutant := "try_read_sync_into: Sealed::try_read_sync_into reads one byte later" },
  { pagedRow "sealedReadAt_spec" ["ok", "crash"] ["sealed_read_at"] with
    why := noRequest, mutant := "read_at.closure_0: Sealed::read_at reads one byte later" },
  { pagedRow "sealedReadAtPast_spec" ["err"] ["sealed_read_at"] with
    mutant := "checked_end: checked_end accepts a range past the view" },
  { pagedRow "sealedReadUpTo_spec" ["ok", "err", "crash"] ["sealed_read_up_to"] with
    note := "not judged: no differential case calls Sealed::read_up_to yet"
    mutant := "none: no case calls it; a read that fails when fewer than len bytes are " ++
      "available is refused in Lean (PagedMutants, sealedReadUpToExact_no_spec)" },
  { pagedRow "sealedReadUpToSmall_spec" ["panic"] ["sealed_read_up_to"] with
    note := "not judged: no differential case calls Sealed::read_up_to yet"
    mutant := "none: no case calls it; a read that makes room for the bytes is refused in " ++
      "Lean (PagedMutants, sealedReadUpToRoomy_no_spec)" },
  { pagedRow "sealedReplay_spec" ["ok", "err", "crash"] ["sealed_replay"] with
    note := "not judged: no differential case calls Sealed::replay yet"
    mutant := "none: no mutant yet; wrong replays are refused in Lean (PagedMutants)" },
  { pagedRow "replaySeek_spec" ["ok", "err"] ["replay_seek"] with
    note := "not judged: no differential case calls Replay::seek_to yet"
    mutant := "none: no mutant yet; wrong replays are refused in Lean (PagedMutants)" },
  { pagedRow "replayEnsure_spec" ["ok", "err", "crash"] ["replay_ensure"] with
    note := "not judged: no differential case calls Replay::ensure yet"
    mutant := "none: no mutant yet; wrong replays are refused in Lean (PagedMutants)" },
  { pagedRow "replayBlobSize_spec" ["ok"] ["replay_blob_size"] with
    note := "not judged: no differential case calls Replay::blob_size yet"
    mutant := "none: no mutant yet; wrong replays are refused in Lean (PagedMutants)" },
  { pagedRow "replayIsExhausted_spec" ["ok"] ["replay_is_exhausted"] with
    note := "not judged: no differential case calls Replay::is_exhausted yet"
    mutant := "none: no mutant yet; wrong replays are refused in Lean (PagedMutants)" },
  { pagedRow "replayRemaining_spec" ["ok"] ["replay_remaining"] with
    note := "not judged: no differential case calls Buf::remaining of a replay yet"
    mutant := "none: no mutant yet; wrong replays are refused in Lean (PagedMutants)" },
  { pagedRow "replayChunk_spec" ["ok"] ["replay_chunk"] with
    note := "not judged: no differential case calls Buf::chunk of a replay yet"
    mutant := "none: no mutant yet; wrong replays are refused in Lean (PagedMutants)" },
  { pagedRow "replayAdvance_spec" ["ok"] ["replay_advance"] with
    note := "not judged: no differential case calls Buf::advance of a replay yet"
    mutant := "none: no mutant yet; wrong replays are refused in Lean (PagedMutants)" },
  { journalRow "size_spec" ["ok"] ["*"] with mutant := "size: size reports one more item" },
  { journalRow "pruning_spec" ["ok"] ["*"] with
    mutant := "prune.closure_0: prune reports the blob index as its boundary" },
  { journalRow "sync_spec" ["ok", "err", "crash"] ["jsync"] with
    mutant := "sync.closure_0: the synced journal keeps its state from before the sync" },
  { journalRow "commit_spec" ["ok", "err", "crash"] ["jcommit"] with
    mutant := "commit.closure_0: the committed journal keeps its state from before the commit" },
  { journalRow "append_spec" ["ok", "err", "crash"] ["jappend"] with
    mutant := "append.closure_0: append reports the next position" },
  { journalRow "init_empty" ["ok", "err", "crash"] ["empty jinit"] with
    mutant := "recover_pruning_boundary: a journal with no blob starts at 1" },
  { journalRow "init_spec" ["ok", "err", "crash"] ["jinit"] with
    mutant := "recover_bounds: a watermark at the recovered size taken for corruption" },
  { journalRow "torn_pin" ["crash"] ["jsync", "jcommit"] with
    note := "not judged: the clause pins the torn exception to a unit a reopen checks, torn at " ++
      "the world of the crash inside the sync or commit; a checksum coincidence is outside " ++
      "scope and no case produces one"
    mutant := "none: an instance whose exception holds of every disk that passes the check is " ++
      "refused in Lean (JournalMutants, lax_torn_refused)" },
  { journalRow "open_torn_pin" ["crash"] ["jinit"] with
    note := "not judged: the clause pins the torn exception to a unit a reopen checks, torn at " ++
      "the world of the crash inside the open; a checksum coincidence is outside scope and no " ++
      "case produces one"
    mutant := "none: an instance whose exception holds of every disk that passes the check is " ++
      "refused in Lean (JournalMutants, lax_open_refused)" },
  { journalRow "sync_ok" ["ok"] ["healthy jsync"] with
    mutant := "sync.closure_0: a sync that completed reported as an error" },
  { journalRow "commit_ok" ["ok"] ["healthy jcommit"] with
    mutant := "commit.closure_0: a commit that completed reported as an error" },
  { journalRow "append_ok" ["ok"] ["healthy jappend"] with
    mutant := "append.closure_0: an append that completed reported as an error" },
  { spec := "Journal.Reads", clause := "read_spec", outcomes := ["ok", "err", "crash"],
    steps := [("journal", "jread")],
    note := "not run: Journal::read is not generated (no entry of targets.toml): its reads " ++
      "reach the page cache, where CacheRef::read_after_page_fault is not generated",
    mutant := "none: Journal::read is not generated" },
  { journalRow "append_many" ["ok", "err", "crash"] ["jappend_many"] with stated := false },
  { journalRow "prune" ["ok", "err", "crash"] ["jprune"] with stated := false },
  { journalRow "init_at_size" ["ok", "err", "crash"] ["jinit_at_size"] with stated := false },
  { journalRow "snapshot" ["ok", "err", "crash"] ["jsnapshot"] with
    stated := false
    why := [("err", "the step issues no request"), ("crash", "the step issues no request")] },
  { journalRow "start_sync" ["ok", "err", "crash"] ["jstart_sync"] with stated := false },
  { bufRow "copy_spec" ["ok"] "copy" with
    mutant := "copy_from_slice: copy_from_slice drops the last byte" },
  { bufRow "len_spec" ["ok"] "len" with mutant := "len': len reports one byte more" },
  { bufRow "slice_spec" ["ok", "crash"] "slice" with
    why := [("crash", "the abort of the reference count of the block past isize::MAX " ++
      "handles, which no case reaches: a program holds at most four handles of a block")]
    mutant := "slice: a slice starts one byte later" },
  { bufRow "dropBuf_spec" ["ok"] "dropBuf" with
    mutant := "drop_unless_unique: a release of a shared buffer leaves the count as it was" },
  { bufRow "empty_spec" ["ok"] "empty" with mutant := "default: Default of IoBufs claims a byte" },
  { bufRow "fromBuf_spec" ["ok"] "fromBuf" with
    mutant := "«from»: From<IoBuf> for IoBufs keeps none of the bytes of the buffer" },
  { bufRow "append_spec" ["ok"] "append" with
    mutant := "append: append drops every buffer it is given" },
  { bufRow "bufsLen_spec" ["ok"] "bufsLen" with
    mutant := "len: IoBufs::len reports one byte more" },
  { bufRow "dropBufs_spec" ["ok"] "dropBufs" with
    mutant := "instDestruct: the drop of a list of one buffer keeps the buffer" },
  -- Interface statements that are not fields of a specification (`ClausesCheck.statements`).
  { spec := "Metadata.Real", clause := "no_resurrect_real", outcomes := ["ok"],
    steps := metaFns.map (·, "init")
    mutant := "normalize.closure_0: an open keeps the bytes of an invalid copy" },
  { spec := "Paged.Real", clause := "Witnessed", outcomes := ["ok"],
    steps := ["popen", "append", "sync", "start_sync", "into", "try_snapshot"].map ("paged", ·)
    mutant := "try_snapshot: try_snapshot returns no handle" },
  { spec := "Journal.RepI", clause := "cp_quiet", outcomes := ["ok"], steps := [("journal", "jsync")]
    mutant := "none: a sync that leaves the checkpoint store's sync started issues the requests " ++
      "of the code in its order (record.rs records a started sync when it is issued) and the " ++
      "cases fail no started sync, so no case tells it from the code" }
]

/-- The count of a row for one outcome, from the tally of (case function, step, outcome). -/
def count (tally : List ((String × String × String) × Nat)) (r : Row) (o : String) : Nat :=
  tally.foldl (fun n ((fn, tok, out), k) =>
    if out = o && r.steps.any (fun (f, t) => f = fn && (t = "*" || t = tok)) then n + k else n) 0

/-- The rows `rows` as lines of text: per row the steps that drive it, the count per outcome,
and the mutant. An outcome the row states that no matching case reached shows its reason, or
"none". -/
def render (tally : List ((String × String × String) × Nat)) (rows : List Row) : List String :=
  rows.map fun r =>
    let steps := ", ".intercalate (r.steps.map fun (f, t) => s!"{f} {t}")
    let cells := ", ".intercalate (["ok", "err", "crash"].map fun o =>
      if r.outcomes.contains o then
        match count tally r o, r.why.lookup o with
        | 0, some y => s!"{o}: {y}"
        | 0, none => s!"{o} none"
        | n, some _ => s!"{o} {n} (a case reaches it: drop the reason)"
        | n, none => s!"{o} {n}"
      else s!"{o} -")
    let tag := if r.stated then "" else " (no clause)"
    let cells := if r.note.isEmpty then cells else r.note
    let mutant := if r.mutant.isEmpty then "-" else r.mutant
    s!"| {r.spec} | {r.clause}{tag} | {steps} | {cells} | {mutant} |"

/-- A line of the tally that the checkers print after `tally ` and that `run.sh` keeps in
`differential/clauses-tally.txt`: a case function, a step token, an outcome and the number of
matching cases that reached it, separated by tabs. -/
def tallyLine (key : String × String × String) (n : Nat) : String :=
  s!"{key.1}\t{key.2.1}\t{key.2.2}\t{n}"

/-- The tally of the text of `clauses-tally.txt`. A line that starts with `#` is a comment. A
key on two lines is an error, as `count` would add both. -/
def parseTally (text : String) : Except String (List ((String × String × String) × Nat)) := do
  let mut out : List ((String × String × String) × Nat) := []
  for l in text.splitOn "\n" do
    if l.isEmpty || l.startsWith "#" then continue
    match l.splitOn "\t" with
    | [fn, tok, o, n] =>
      let some k := n.toNat? | throw s!"not a count: {l}"
      if out.any (·.1 == (fn, tok, o)) then throw s!"a key on two lines: {l}"
      out := ((fn, tok, o), k) :: out
    | _ => throw s!"not four fields separated by tabs: {l}"
  return out.reverse

/-- The text of `CLAUSES.md` above its rows. -/
def pageHead : List String := [
  "# Interface clauses and the cases that drive them",
  "",
  "Generated by verification/lean/reports.sh and differential/run.sh",
  "(Commonware/Differential/ClausesPage.lean) from the rows of",
  "Commonware/Differential/Clauses.lean and the counts of the last run of run.sh, which it keeps",
  "in clauses-tally.txt. Do not edit.",
  "Per clause of the interface specifications (Proofs/Interface/*Spec.lean), and per public",
  "function no clause states: the steps that call its public function on both sides, the",
  "matching cases per outcome, and a mutant of mutants.py that violates the clause. An",
  "outcome the clause states that no matching case reached shows why. -: an outcome the",
  "clause does not state. healthy: the steps of a run with no injected failure and no crash",
  "before them, where the checker fails an error the clause excludes.",
  "",
  "| specification | clause | case function and step | matching cases per outcome | mutant |",
  "| --- | --- | --- | --- | --- |"]

/-- The lines of `CLAUSES.md`: its head, the rows that the checker of the async cases counts,
then those of the buffer programs. -/
def page (tally : List ((String × String × String) × Nat)) : List String :=
  pageHead ++ render tally (table.filter (!·.onIob)) ++ render tally (table.filter (·.onIob))

/-- Each outcome that a row without a note states and that neither a matching case nor a
reason covers, and each reason left for an outcome that a case reaches. -/
def gaps (tally : List ((String × String × String) × Nat)) : List String :=
  table.flatMap fun r =>
    if !r.note.isEmpty then [] else
    r.outcomes.filterMap fun o =>
      match count tally r o, r.why.lookup o with
      | 0, none => some s!"{r.spec} {r.clause}: no case reaches {o} and no reason says why"
      | n + 1, some _ => some s!"{r.spec} {r.clause}: {n + 1} cases reach {o}: drop its reason"
      | _, _ => none

end Commonware.Differential.Clauses
