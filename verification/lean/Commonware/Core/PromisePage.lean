import Commonware.Core.RestsOn

/-!
# Promises of the documentation, for the status page

The documentation of a public function promises what a user of the code may rely on. The
headlines state such promises over the public functions (Proofs/Interface). `promises` lists
the promises of the components on the status page that no headline states, or states only in
part, each with the interface theorem and clause that state it, or none:

```text
 field       what it holds
 item        the public item, as Rust names it
 file        the file of its documentation, from the root of the repository
 sentence    a sentence of that documentation, verbatim (the comment markers left out)
 thm clause  the interface theorem and the field of its structure type that state it, or none
 leaves      what that theorem leaves out of the sentence, or why no theorem states it
```

The page prints the line of each sentence, found when the page is written. A sentence that no
longer occurs in its file, a theorem that does not exist and a clause that is no field of the
type of its theorem fail the page.
-/

namespace Commonware.TrustReport

open Lean

/-- A promise of the documentation of a public item and the theorem that states it. -/
structure Promise where
  component : String
  item : String
  file : String
  sentence : String
  thm : Option Name := none
  clause : String := ""
  leaves : String := ""

/-- The prefix of the interface headlines of each component. -/
def ifacePrefix : Name := `Commonware.Proofs.Interface

/-- The promises of the paged buffer, the fixed journal and the Metadata store that no headline
states, or states only in part. -/
def promises : List Promise := [
  -- Metadata (storage/src/metadata).
  { component := "Metadata", item := "Metadata<E, K, V>", file := "storage/src/metadata/mod.rs"
    sentence := "A key-value store optimized for atomically committing a small collection of " ++
      "metadata."
    thm := some (ifacePrefix ++ `Metadata.Real.realSpecFull)
    leaves := "other key and value types than u64 and Vec<u64>: every clause is proved at those " ++
      "two types, from the codec laws of each (MetadataRealCodecLaws), so another pair needs " ++
      "its own codec laws and every clause proof again. More than 240 keys at a sync: the next " ++
      "row" },
  { component := "Metadata", item := "Metadata", file := "storage/src/metadata/mod.rs"
    sentence := "Larger stores write only the changed values, version, and checksum, so large " ++
      "collections with infrequent changes stay cheap to update."
    leaves := "a store of more than one blob page (more than 240 keys) is outside the scope " ++
      "of every clause: its commit joins several writes (try_join_all), which no proof walks" },
  { component := "Metadata", item := "Metadata::init", file := "storage/src/metadata/storage.rs"
    sentence := "Initialize a new [Metadata] instance."
    thm := some (ifacePrefix ++ `Metadata.Real.realSpecFull), clause := "init_ok"
    leaves := "a disk whose blob other code wrote with another blob version: init returns " ++
      "BlobVersionMismatch there (init_ok_needs_versions), and no run of the store writes one " ++
      "(versions_default_of_run)" },
  { component := "Metadata", item := "Metadata::sync", file := "storage/src/metadata/storage.rs"
    sentence := "Atomically commit the current state of [Metadata]."
    thm := some (ifacePrefix ++ `Metadata.Real.realSpecFull), clause := "sync_ok"
    leaves := "a commit of more than 240 keys (the row of larger stores), and a store after " ++
      "2^64 - 2 commits: the version counter overflows there and sync panics (version overflow, " ++
      "a premise of room of every commit)" },
  { component := "Metadata", item := "Metadata::start_sync"
    file := "storage/src/metadata/storage.rs"
    sentence := "At most one sync is in flight: a new call writes nothing until the prior sync " ++
      "completes."
    thm := some (ifacePrefix ++ `Metadata.Real.realSpec), clause := "sync_started_spec"
    leaves := "the calls on the store of a started commit other than the await of its handle " ++
      "and sync (put, get, start_sync, destroy): a store with a commit in flight stands for " ++
      "no view, since a crash may reopen to the entries before the commit or after it. And " ++
      "that the sync after a failed started sync writes nothing: the clause bounds the crash " ++
      "states of its error by those of the started commit and of the next one" },
  { component := "Metadata", item := "Metadata::start_sync"
    file := "storage/src/metadata/storage.rs"
    sentence := "Atomically begin committing the current state of [Metadata], returning a " ++
      "completion handle."
    thm := some (ifacePrefix ++ `Metadata.Real.realSpecFull), clause := "start_sync_ok"
    leaves := "a commit of more than 240 keys (the row of larger stores), and a store after " ++
      "2^64 - 2 commits (the premise of room, as for sync)" },
  { component := "Metadata", item := "Metadata::start_sync"
    file := "storage/src/metadata/storage.rs"
    sentence := "Awaiting the returned [Handle] provides the same guarantee as [Self::sync]."
    thm := some (ifacePrefix ++ `Metadata.Real.realSpec), clause := "await_spec"
    leaves := "the await after other calls on the store that start_sync returned: the clause " ++
      "takes that store as start_sync returned it" },
  { component := "Metadata", item := "Metadata::destroy", file := "storage/src/metadata/storage.rs"
    sentence := "The older copy is removed first, so a reopen after an interrupted destroy finds " ++
      "either the newest generation or an empty store, never a superseded generation."
    thm := some (ifacePrefix ++ `Metadata.Real.realSpec), clause := "destroy_spec"
    leaves := "the report of a failed started sync before the removal" },
  { component := "Metadata", item := "Metadata::retain", file := "storage/src/metadata/storage.rs"
    sentence := "Retain only the keys that satisfy the predicate."
    thm := some (ifacePrefix ++ `Metadata.Real.realSpec), clause := "retain_spec"
    leaves := "a predicate with effects of its own, and a store where every key is present" },
  { component := "Metadata", item := "Metadata::keys", file := "storage/src/metadata/storage.rs"
    sentence := "Iterate over all keys in metadata."
    thm := some (ifacePrefix ++ `Metadata.Real.realSpec), clause := "keys_spec"
    leaves := "an order of the keys: the documentation promises none" },
  -- Paged buffer (runtime/src/utils/buffer/paged).
  { component := "Paged buffer", item := "Writer::append"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Append all bytes in `buf` to the tip of the blob, returning the logical offset " ++
      "at which the first byte was written."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "append_spec"
    leaves := "data that completes a page" },
  { component := "Paged buffer", item := "Writer::append_owned"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Large appends fill the current tip to a page boundary, write complete pages " ++
      "directly to the blob, and leave only a sub-page suffix in the write buffer."
    leaves := "not stated: append_owned is generated, but complete pages reach the blob by the " ++
      "flush of full pages and the page cache, which the proofs do not cover" },
  { component := "Paged buffer", item := "Writer::try_append"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Returns `None` without changing the writer when there is insufficient buffer " ++
      "space."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "tryAppend_spec"
    leaves := "data that completes a page: in scope the clause promises Some" },
  { component := "Paged buffer", item := "Writer::sync"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Flushes buffered data and makes all pending mutations durable."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "sync_spec"
    leaves := "a writer with a page or more buffered: the flush of full pages and the page " ++
      "cache. That sync returns Ok on a healthy run is the clause call_healthy" },
  { component := "Paged buffer", item := "Writer::start_sync"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Awaiting the returned [`Handle`] waits for the same durability guarantee as " ++
      "[`Self::sync`] for the state flushed by this call."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "startSync_spec"
    leaves := "what awaiting the returned Handle makes durable: the clause gives Started, and " ++
      "only wait_for_sync after start_sync is stated to make every byte durable " ++
      "(waitStarted_spec)" },
  { component := "Paged buffer", item := "Writer::start_sync"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Later calls to [`Self::sync`] and writer methods that mutate the blob first " ++
      "wait for any outstanding start_sync handles. A failure of the started sync is " ++
      "reported by the handle and by the next such call."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "call_healthy"
    leaves := "that later calls wait for the handles and that the next call reports a failure: " ++
      "the clause says that on a healthy run no failure is stored (Unfailed) and every call " ++
      "returns Ok, and Rep admits a stored failure" },
  { component := "Paged buffer", item := "Writer::wait_for_sync"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Wait for any started sync to complete without starting a new sync."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "waitStarted_spec"
    leaves := "a sync started by seal, and calls between start_sync and wait_for_sync" },
  { component := "Paged buffer", item := "Writer::read_into"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Reads bytes starting at `offset` into `buf`."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "read_spec"
    leaves := "reads below the page that holds the end of the bytes (the page cache)" },
  { component := "Paged buffer", item := "Recovery::truncate"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Durably retain at most `size` logical bytes."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "truncate_spec"
    leaves := "a size other than the length of the recoverable prefix" },
  { component := "Paged buffer", item := "Writer::new"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Open a paged blob, repairing incomplete tail pages before publishing its writer."
    leaves := "not stated: Writer::new is generated and has no clause; the interface opens a " ++
      "blob by Recovery::open, recoverable_prefix_len and Recovery::truncate" },
  { component := "Paged buffer", item := "Writer::seal"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Consume the write handle, flushing buffered bytes and beginning a sync of the " ++
      "blob."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "seal_spec"
    leaves := "a writer with a page or more buffered" },
  { component := "Paged buffer", item := "Writer::snapshot"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Capture an immutable [`Sealed`] view of the logical bytes."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "snapshot_spec"
    leaves := "a writer with full pages buffered, whose snapshot writes them" },
  { component := "Paged buffer", item := "Writer::try_snapshot"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Capture an immutable [`Sealed`] view of the logical bytes without writing to " ++
      "the blob."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "trySnapshot_spec"
    leaves := "the None answer of a writer with an unwritten full page" },
  { component := "Paged buffer", item := "Writer::read_at"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Read exactly `len` immutable bytes starting at `offset`."
    thm := some (ifacePrefix ++ `Paged.Real.realSpec), clause := "readAt_spec"
    leaves := "reads below the page that holds the end of the bytes (the page cache)" },
  { component := "Paged buffer", item := "Writer::read_up_to"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Reads up to `len` bytes starting at `offset`, but only as many as are " ++
      "available."
    leaves := "not stated: read_up_to is generated, but a read below the page that holds the " ++
      "end of the bytes goes through CacheRef::read_after_page_fault, which is not generated" },
  { component := "Paged buffer", item := "Writer::read_many_into"
    file := "runtime/src/utils/buffer/paged/writer.rs"
    sentence := "Read multiple fixed-size items at sorted byte offsets into a contiguous caller " ++
      "buffer."
    leaves := "not stated: View::read_into_slots and CacheRef::read_cached_many, which it " ++
      "calls, are not generated" },
  -- Fixed journal (storage/src/journal/contiguous/fixed.rs).
  { component := "Fixed journal", item := "Journal::append"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "Append a new item to the journal, returning its position."
    thm := some (ifacePrefix ++ `Journal.Real.realAppends), clause := "append_spec"
    leaves := "items other than u64, an append that fills a page or a blob, and the value of " ++
      "the item (the view holds no item values)" },
  { component := "Fixed journal", item := "Journal::sync"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "Durably persist the current state of the structure, ensuring no recovery is " ++
      "required in the event of a crash following this call."
    thm := some (ifacePrefix ++ `Journal.Real.realLive), clause := "sync_spec"
    leaves := "what a reopen returns, and a sync that returns Err on a healthy disk meets the " ++
      "clause" },
  { component := "Fixed journal", item := "Journal::read"
    file := "storage/src/journal/contiguous/mod.rs"
    sentence := "Read the item at the given position." },
  { component := "Fixed journal", item := "Journal"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "When an append fills the tail blob, the journal rolls over: it seals the full " ++
      "blob, starts an fsync of it, and opens the next blob as the new tail." },
  { component := "Fixed journal", item := "Journal::init"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "Initialize a new `Journal` instance." },
  { component := "Fixed journal", item := "Journal::init_at_most"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "Open a retained prefix containing at most `max_size` items, including pruned " ++
      "positions." },
  { component := "Fixed journal", item := "Journal::init_at_size"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "In the event of a crash during this call, upon restart recovery will ensure the " ++
      "journal is either still in its prior state, or has bounds `size..size`." },
  { component := "Fixed journal", item := "Journal::prune"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "Allow the journal to prune items older than `min_item_pos`." },
  { component := "Fixed journal", item := "Journal::start_sync"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "Awaiting the returned [Handle] guarantees state appended before this call " ++
      "survives a crash." },
  { component := "Fixed journal", item := "Journal::snapshot"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "Capture an owned snapshot ([`Reader`]) over the current journal." },
  { component := "Fixed journal", item := "Journal::append_many"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "Append items to the journal, returning the position of the last item appended." },
  { component := "Fixed journal", item := "Journal::append_prepared"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "Append items encoded by [`Self::prepare_append`], returning the position of " ++
      "the last item appended." },
  { component := "Fixed journal", item := "Journal::destroy"
    file := "storage/src/journal/contiguous/fixed.rs"
    sentence := "If destruction is interrupted, reopening either recovers the journal normally " ++
      "or creates an empty journal at position zero." }]

/-- The text of a line of Rust with its indentation and its comment marker left out. -/
def docText (line : String) : String :=
  let t := line.trimAscii.toString
  let t := if t.startsWith "///" || t.startsWith "//!" then (t.drop 3).toString else t
  t.trimAscii.toString

/-- The line, from 1, at which `sentence` starts in the comments of `text`: the lines are read
without their comment markers and joined with spaces, so a sentence may span lines. -/
def sentenceLine (text sentence : String) : Option Nat := Id.run do
  let lines := (text.splitOn "\n").toArray.map docText
  let head := String.ofList (sentence.toList.take 30)
  for h : i in [0:lines.size] do
    unless (lines[i].splitOn head).length > 1 do continue
    let joined := " ".intercalate (lines.extract i (i + 8)).toList
    if (joined.splitOn sentence).length > 1 then return some (i + 1)
  return none

/-- The theorem and clause of a promise exist: the clause is a field of the structure that the
type of the theorem applies after its binders, its parents included. -/
def clauseExists (env : Environment) (thm : Name) (clause : String) : Bool :=
  match env.find? thm with
  | none => false
  | some ci =>
    if clause.isEmpty then true else
    match ci.type.getForallBody.getAppFn.constName? with
    | some s => (getStructureFieldsFlattened env s).any (·.toString == clause)
    | none => false

/-- The section of the status page on the promises of the documentation. An error names each
promise whose sentence, theorem or clause the tree does not have. -/
def promiseLines (env : Environment) : IO (Array String) := do
  let mut rows : Array String := #[]
  let mut bad : Array String := #[]
  let mut stated := 0
  let mut current := ""
  for p in promises do
    let text ← try IO.FS.readFile ("../../" ++ p.file) catch _ => pure ""
    let line := sentenceLine text p.sentence
    if line.isNone then bad := bad.push s!"{p.item}: no sentence \"{p.sentence}\" in {p.file}"
    if let some t := p.thm then
      unless clauseExists env t p.clause do
        bad := bad.push s!"{p.item}: no theorem {t} with a clause {p.clause}"
    if p.component != current then
      rows := rows ++ #["", s!" {p.component}"]
      current := p.component
    rows := rows.push s!"   {p.item}  {p.file}:{(line.map toString).getD "?"}"
    rows := rows ++ wrapWords 5 s!"\"{p.sentence}\""
    match p.thm with
    | some t =>
      stated := stated + 1
      let short := t.replacePrefix ifacePrefix .anonymous
      let cl := if p.clause.isEmpty then "" else s!", clause {p.clause}"
      rows := rows ++ wrapWords 5 s!"theorem: Interface.{short}{cl}. Leaves out: {p.leaves}"
    | none =>
      if p.leaves.isEmpty then rows := rows.push "     theorem: none"
      else rows := rows ++ wrapWords 5 s!"theorem: none. Why: {p.leaves}"
  unless bad.isEmpty do
    throw (IO.userError s!"promises: {"; ".intercalate bad.toList}")
  return #["", "## Promises of the documentation", ""] ++
    wrapWords 0 ("Each row is a promise that the documentation of a public item of a " ++
      "component makes and that no headline states in full: the item, the file and line of the " ++
      "sentence, the sentence, and the interface theorem and clause that state it with what " ++
      "they leave out, or none (Core/PromisePage.lean). " ++
      s!"{promises.length} promises: {stated} stated in part, {promises.length - stated} by no " ++
      "theorem.") ++ #["", "```text"] ++ rows.extract 1 rows.size ++ #["```"]

end Commonware.TrustReport
