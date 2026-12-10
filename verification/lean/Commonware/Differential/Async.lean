import Commonware.Differential.Clauses
import Commonware.Differential.Pure
import Commonware.Differential.Replay
import Commonware.Glue.Instances
import Commonware.Glue.Destructors
import Commonware.Glue.Supervisor

/-!
# Async storage functions against the production Rust

The Rust driver (`commonware-differential async`, `src/storefn/mod.rs`) runs functions of the
metadata store, the journal checkpoint, the paged writer and the fixed journal on the
deterministic runtime and writes one case per block of lines. This file runs the generated Lean
of the same functions on the storage model, through the instances of `Glue/Instances.lean`, and
checks every line the Rust side wrote.

```text
 Rust case line                         Lean
 disk ..., part ...  (start of run 1)   run 0 replayed on the model: open, SYNC write, close
                                        each copy, then the disk after the crash must be a
                                        crash state of that disk (startRun of Replay.lean)
 step init | put k v | sync | drop      the generated function on the world of the last step
 <request> = <reply>                    the requests the step issued, from World.trace, each
                                        with its reply from World.done: equal, in order
 result ...                             the returned value or error: equal
 vis <name> <bytes>                     the visible bytes of each file a live handle holds
 dur <partition> <name> <bytes>         the runtime's durable bytes are a crash state of the
                                        model's file (checkDur of Replay.lean)
 crash  (after a step's requests)       the model dies at the first wait after which it issued
 disk ..., part ...  (start of the      the same requests, and the runtime's disk is a crash
   next run)                            state of the model's disk with the requests in flight,
                                        a resize among them stopped at the length the runtime
                                        holds (crashDisk, diskAfterCrash_sound_interrupted)
 <request> = err injected               the first wait after which the step does what Rust did
                                        fails with an injected I/O error
```

The oracle answers follow the Rust run, effect by effect (`answersOf`). The Rust side runs with
storage faults off, one task, and awaits each request as it issues it. Answer 0 is that run: no
request completes in the background before it is awaited, the process does not die, no
completion fails, and a choice of a completion takes its first option, which for a live blob
with no unsynced change is the only one. A request the code started and then polls completes
on its own in Rust, so a poll completes the pending requests. A crash point or a failure that
the Rust case names is one wait answering 1 or `injectedIo`. So the answers are fixed by the
Rust run, not read off its replies. A reply of the model that differs from the runtime's is a
mismatch of its request line.

Before its first injected failure and crash, a run is healthy, and the clauses of a healthy
machine hold whatever both sides return (`healthyErr`): a commit of the metadata store or the
journal that returns an error, or an open that fails other than with a corruption error, fails
the case even where Rust and Lean agree. So does an open of a storage with no blob that returns
other than a store or a journal with nothing in it (`emptyOpen`).
-/

namespace Commonware.Differential.Async

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Metadata)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

/-- The store type of the cases: `u64` keys and `VecU64` values, as the journal checkpoint
uses it. -/
abbrev Store := Metadata Storage U64 commonware_utils.sequence.vec_u64.VecU64

/-- The paged writer over the model's blob in its recovery phase, and in its append phase. -/
abbrev RecWriter := commonware_runtime.utils.buffer.paged.writer.Writer Blob
  commonware_runtime.utils.buffer.paged.writer.Recovering
abbrev AppWriter := commonware_runtime.utils.buffer.paged.writer.Writer Blob
  commonware_runtime.utils.buffer.paged.writer.Append

/-- A sealed read handle of the paged writer over the model's blob. -/
abbrev SealedH := commonware_runtime.utils.buffer.paged.sealed.Sealed Blob

/-- The fixed journal of the journal cases, with `u64` items. Both sides call its public
functions (`Journal::init`, `sync`, `append`, ...), on this side the generated ones, as the
interface (`Proofs/Interface/JournalSpec.lean`) states them. -/
abbrev Journal := commonware_storage.journal.contiguous.fixed.Journal Storage U64

/-- The writer of a paged writer case between steps: the recovery, or the writer it turned
into. -/
inductive Wr where
  | recovery (w : RecWriter)
  | writer (w : AppWriter)

/-- The drop of the writer. -/
def Wr.drop : Wr → M Unit
  | .recovery w => core.mem.drop_glue w
  | .writer w => core.mem.drop_glue w

/-- Fuel for one step: a bound on loop iterations and recursion, far above what a case needs. -/
def fuel : Nat := 100000

/-- The oracle of every step: answer 0 at every draw. -/
def tape : Nat → Nat := fun _ => 0

/-- Run 0: write each copy with a SYNC write and close its handle, as the Rust setup does. -/
def setup : List (BlobName × Option Bytes) → M Unit
  | [] => pure ()
  | (_, none) :: rest => setup rest
  | (n, some b) :: rest => do
    match ← Commonware.Runtime.Storage.open ⟨⟩ n.partition n.name with
    | .Ok (blob, _) =>
      if b.size ≠ 0 then
        let _ ← blob.write_at 0 b true
      blob.close
    | .Err _ => pure ()
    setup rest

/-- The name token of a model handle: the hex of its file's name, or, once the file is unlinked,
of the name an open of the trace gave the handle, as the Rust handle keeps it. -/
def nameOf (w : World) (id : Nat) : String :=
  match w.disk.files[id]?.bind (·.name) with
  | some n => hexOf n.name
  | none =>
    let opened := w.trace.findSome? fun
      | .issued t (.open _ n _ _) => match w.reply? t with
        | some (.opened (.Ok (b, _, _))) => if b.id = id then some n else none
        | _ => none
      | _ => none
    (opened.map hexOf).getD "?"

/-- A request as `src/storefn/record.rs` writes it. -/
def requestToks (w : World) : Request → List String
  | .open p n lo hi => ["open", p, hexOf n, toString lo, toString hi]
  | .remove p n => ["remove", p, (n.map hexOf).getD "*"]
  | .scan p => ["scan", p]
  | .read id off len => ["read", nameOf w id, toString off, toString len]
  | .write id off b sync =>
    ["write", nameOf w id, toString off, hexOf b, if sync then "1" else "0"]
  | .resize id len => ["resize", nameOf w id, toString len]
  | .sync id => ["sync", nameOf w id]
  | .close id => ["close", nameOf w id]

/-- Whether a request line shows its reply: a sync shows only an error. `src/storefn/record.rs`
cannot see the reply of a sync that the code started, and the model's sync and started sync
issue the same request, so neither side shows a sync that succeeded. -/
def showsReply : Request → Reply → Bool
  | .sync _, .unit (.Ok _) => false
  | _, _ => true

/-- The request lines of the trace events from index `k` on, each with its reply. -/
def requestLines (w : World) (k : Nat) : List (List String) :=
  (w.trace.drop k).filterMap fun
    | .issued t r => some <| requestToks w r ++ match w.reply? t with
      | some rep => if showsReply r rep then "=" :: renderReply rep else []
      | none => []
    | _ => none

/-- The result tokens of a store: its entries in key order. -/
def entryToks (s : Store) : List String :=
  "result" :: "ok" :: s._0.map.entries.flatMap fun (k, v) => [toString k, toString v._0]

/-- The result tokens of a store or its error. -/
def storeToks : core.result.Result Store commonware_storage.metadata.Error → List String
  | .Ok s => entryToks s
  | .Err e => "result" :: "err" :: Pure.metadataErr e

/-- The visible bytes of every file that a live handle holds, by name. -/
def visLines (w : World) : List (List String) :=
  let live := w.disk.files.filterMap fun f => match f.lease, f.name with
    | .held, some n => some (hexOf n.name, hexOf f.visible)
    | _, _ => none
  (live.toArray.qsort (fun a b => a.1 < b.1)).toList.map fun (n, v) => ["vis", n, v]

/-- The state between steps: the world, the store the last step returned, if any, the drop
of what it returned, and the handle of a started sync that is not awaited yet. -/
structure Run where
  w : World
  store : Option Store
  held : M Unit
  handle : Option (commonware_runtime.utils.handle.Handle Unit) := none
  /-- The checkpoint the last step returned, if any. -/
  cp : Option (commonware_storage.journal.contiguous.checkpoint.Checkpoint Storage) := none
  /-- The paged writer the last step returned, if any. -/
  wr : Option Wr := none
  /-- The sealed handles the steps of a paged writer case took, in order. -/
  sealed : List SealedH := []
  /-- The journal the last step returned, if any. -/
  jr : Option Journal := none
  /-- The wait of the next step, counted from 0, at which the process dies (answer 1) or the
  completion fails (answer `injectedIo`), if any. -/
  special : Option (Nat × Nat) := none

/-- What a step leaves: the next state and the lines it writes, a terminal outcome, or the cut
of a crash with the requests issued before it. -/
inductive Stepped where
  | next (r : Run) (lines : List (List String))
  | stop (lines : List (List String))
  | crashed (w : World) (lines : List (List String))

/--
`Prog.run` that also returns the last world the run reached: the world it returns in, the
crash cut, or the world before the panic, the undefined behaviour or the effect that hangs.
The requests a step issued before it panicked are read off that world.
-/
def runLast {α : Type} : Prog α → World → Outcome α × World
  | .ret a, w => (.ok a w, w)
  | .panic, w => (.panic, w)
  | .ub, w => (.ub, w)
  | .abort, w => (.crash w, w)
  | .div, w => (.div, w)
  | .op e k, w =>
    match w.exec e with
    | .next r w' => runLast (k r) w'
    | .crash w' => (.crash w', w')
    | .hang => (.div, w)
  | .mark _ p, w => runLast p w

/-- The outcome of `runLast` is the outcome of `Prog.run`. -/
theorem runLast_fst {α : Type} (p : Prog α) (w : World) : (runLast p w).1 = p.run w := by
  induction p generalizing w with
  | op e k ih =>
    simp only [runLast, Prog.run]
    cases h : w.exec e <;> simp [ih]
  | mark m p ih => exact ih w
  | _ => rfl

/-- The partition and the name of the blob of the paged writer cases. -/
def pagedPartition : String := "paged"
def pagedName : Bytes := "blob".toUTF8.data

/-- The pages of the page cache of every case, `CACHE_PAGES` of `src/storefn/paged.rs` and
`src/storefn/journal.rs`. -/
def cachePages : core.num.nonzero.NonZero Usize := ⟨4, by decide⟩

/-- The page cache a paged writer case opens its writer with and a journal case its journal, as
Rust makes it: the generated `CacheRef::new` of the page size and `cachePages`. -/
def cacheRef (pageSize : core.num.nonzero.NonZero U16) :
    M commonware_runtime.utils.buffer.paged.cache.CacheRef :=
  commonware_runtime.utils.buffer.paged.cache.CacheRef.new pageSize cachePages

/-- The drop of what a paged writer case holds: the writer, then each sealed handle in the order
the steps took them, as Rust drops the pair that `paged::run` returns. -/
def pagedHeld (wr : Option Wr) (sealed : List SealedH) : M Unit := do
  match wr with
  | some x => x.drop
  | none => pure ()
  sealed.forM core.mem.drop_glue

/-- The state after a step that returned a writer or an error. -/
def keepWr (r : Run) (w : World) (x : Option Wr) : Run :=
  { r with w, wr := x, held := pagedHeld x r.sealed }

/-- The state after a step that took a sealed handle, next to the writer `x` it left. -/
def keepSealed (r : Run) (w : World) (x : Option Wr) (s : SealedH) : Run :=
  let sealed := r.sealed ++ [s]
  { r with w, wr := x, sealed, held := pagedHeld x sealed }

/-- Run a step on the sealed handle number `k` of the state. -/
def withSealed (r : Run) (k : String) (f : SealedH → Except String Stepped) :
    Except String Stepped := do
  match r.sealed[← Pure.nat k]? with
  | some s => f s
  | none => .error s!"no sealed handle {k}"

/-- Run a step on the writer of the state, which must hold one. -/
def withWr (r : Run) (f : Wr → Except String Stepped) : Except String Stepped :=
  match r.wr with
  | some x => f x
  | none => .error "step without a writer"

/-- The state after a step that returned a journal or an error. -/
def keepJr (r : Run) (w : World) : core.result.Result Journal commonware_storage.journal.Error →
    Run
  | .Ok j => { r with w, jr := some j, held := core.mem.drop_glue j }
  | .Err _ => { r with w, jr := none, held := pure () }

/-- A journal computation, then the pruning boundary and the size of the journal it returned, read
through the generated `Journal::pruning_boundary` and `Journal::size`, as the Rust side reads them. -/
def jbounds (m : M (core.result.Result Journal commonware_storage.journal.Error)) :
    M (core.result.Result Journal commonware_storage.journal.Error × List String) := do
  match ← m with
  | .Ok j =>
    let b ← commonware_storage.journal.contiguous.fixed.Journal.pruning_boundary j
    let e ← commonware_storage.journal.contiguous.fixed.Journal.size j
    pure (.Ok j, [toString b, toString e])
  | .Err e => pure (.Err e, [])

/-- A journal computation that returns the journal and a value: the bounds, then the value. -/
def jpair {β : Type} (m : M (core.result.Result (Journal × β) commonware_storage.journal.Error))
    (show_ : β → List String) :
    M (core.result.Result Journal commonware_storage.journal.Error × List String) := do
  match ← m with
  | .Ok (j, x) =>
    let (r, b) ← jbounds (pure (.Ok j))
    pure (r, b ++ show_ x)
  | .Err e => pure (.Err e, [])

/-- The result line of a journal step: the bounds and the values after them, or the error. -/
def jtoks : core.result.Result Journal commonware_storage.journal.Error → List String →
    List String
  | .Ok _, b => "result" :: "ok" :: b
  | .Err e, _ => "result" :: "err" :: Pure.journalErr e

/-- Run a step on the journal of the state, which must hold one. -/
def withJr (r : Run) (f : Journal → Except String Stepped) : Except String Stepped :=
  match r.jr with
  | some j => f j
  | none => .error "step without a journal"

/-- The result line of a call that returned the writer, or its error. -/
def wrToks {α : Type} : core.result.Result α commonware_runtime.Error → List String
  | .Ok _ => ["result", "ok"]
  | .Err e => "result" :: "err" :: Pure.runtimeErr e

/-- The first part of a result. -/
def resFst {α β ε : Type} : core.result.Result (α × β) ε → core.result.Result α ε
  | .Ok (a, _) => .Ok a
  | .Err e => .Err e

/-- The result line of an append: the offset of its first byte, or the error. -/
def offsetToks {α : Type} : core.result.Result (α × U64) commonware_runtime.Error → List String
  | .Ok (_, o) => ["result", "ok", toString o]
  | .Err e => "result" :: "err" :: Pure.runtimeErr e

/-- The writer that a result holds, made a `Wr` by `mk`. -/
def Wr.keep {P : Type} (mk : commonware_runtime.utils.buffer.paged.writer.Writer Blob P → Wr) :
    core.result.Result (commonware_runtime.utils.buffer.paged.writer.Writer Blob P)
      commonware_runtime.Error → Option Wr
  | .Ok w => some (mk w)
  | .Err _ => none

/--
The oracle answers of one effect, from the world before it:

```text
 poll     the background completes every pending request, oldest first, without failure
 wait     no background completion, then 0: the request completes without failure. The wait
          that `special` names answers its own answer: 1 the process dies, injectedIo the
          completion fails, and the answers after it are 0 (a failed write lands no byte)
 draw     `draw`: the choice of a scheduling draw, or of a context's child
 other    0: no background completion, a yield goes on
```

The Rust side awaits each request as it issues it, so no request completes before its await.
A request it started and polls, the sync a sealed blob starts, completes on its own in Rust, so
a poll of it sees it done.
-/
def answersOf (e : Eff) (w : World) (waits : Nat) (special : Option (Nat × Nat))
    (draw : Nat) : List Nat :=
  match e with
  | .poll _ => (List.replicate w.pending.length [1, 0]).flatten ++ [0]
  | .wait t =>
    let bg := if w.pending.any (·.ticket != t) then [0] else []
    bg ++ [match special with
      | some (j, a) => if j = waits then a else 0
      | none => 0]
  | .draw => [draw]
  | _ => []

/-- The oracle answers of one run of `p` from `w`, effect by effect (`answersOf`), as one tape.
`waits` counts the waits so far. -/
def oracleTape {α : Type} (special : Option (Nat × Nat)) (draw : Nat) :
    Prog α → World → Nat → List Nat
  | .op e k, w, waits =>
    let ans := answersOf e w waits special draw
    let used (w' : World) := (List.range w'.pos).map (ans.getD · 0)
    match ({ w with tape := fun i => ans.getD i 0, pos := 0 } : World).exec e with
    | .next r w' =>
      used w' ++ oracleTape special draw (k r) w' (if e matches .wait _ then waits + 1 else waits)
    | .crash w' => used w'
    | .hang => []
  | .mark _ p, w, waits => oracleTape special draw p w waits
  | _, _, _ => []

/-- Run one computation of a step and render its outcome with `ok`. The lines `pre` come
first, then the requests, then the lines of `ok`. The oracle answers are those of
`oracleTape`, so the run is one of the model's own runs (`runLast_fst`). A crash returns its
cut and the requests issued before it. -/
def runStep {α : Type} (r : Run) (m : M α) (ok : α → World → Stepped)
    (pre : List (List String) := []) (draw : Nat := 0) : Stepped :=
  let k := r.w.trace.length
  let answers := oracleTape r.special draw (m.tree fuel) { r.w with tape := tape, pos := 0 } 0
  let (o, last) := runLast (m.tree fuel)
    { r.w with tape := fun i => answers.getD i 0, pos := 0 }
  let stop (what : String) := .stop (pre ++ requestLines last k ++ [["result", what]])
  match o with
  | .ok a w => match ok a w with
    | .next r' lines => .next r' (pre ++ requestLines w k ++ lines)
    | .stop lines => .stop (pre ++ requestLines w k ++ lines)
    | .crashed w' lines => .crashed w' (pre ++ requestLines w k ++ lines)
  | .panic => stop "panic"
  | .ub => stop "ub"
  | .crash w' => .crashed w' (pre ++ requestLines w' k)
  | .div => stop "div"

/-- The metadata configuration of `metadata_init` and `metadata_sync`. -/
def cfg : commonware_storage.metadata.Config Unit := ⟨"meta", ()⟩

/-- The partition prefix of `checkpoint_open`. -/
def prefix_ : String := "cp"

/-- The state after a step that returned a store or an error. A started sync stays pending. -/
def keep (r : Run) (w : World) : core.result.Result Store commonware_storage.metadata.Error → Run
  | .Ok s => { r with w, store := some s, held := core.mem.drop_glue s }
  | .Err _ => { r with w, store := none, held := pure () }

/-- The result line of an optional value. -/
def optToks : Option commonware_utils.sequence.vec_u64.VecU64 → List String
  | some v => ["result", "some", toString v._0]
  | none => ["result", "none"]

/-- The result line of a call that returns nothing. -/
def doneToks : core.result.Result Unit commonware_storage.metadata.Error → List String
  | .Ok () => ["result", "ok"]
  | .Err e => "result" :: "err" :: Pure.metadataErr e

/-- The closure of the `upsert` steps: it adds `x` to the value it finds, wrapping, as the Rust
closure `|v| *v = VecU64::from(u64::from(*v).wrapping_add(x))` does. It owns a `u64`, so its
drop runs nothing. -/
def addTo (x : U64) :
    Commonware.Std.Callable (commonware_utils.sequence.vec_u64.VecU64 →
      M (Unit × commonware_utils.sequence.vec_u64.VecU64)) :=
  Commonware.Std.Callable.plain fun v => pure ((), ⟨v._0 + x⟩)

/-- The keys an iterator over a map's keys yields, through its `next`. -/
partial def drainKeys
    (ks : alloc.collections.btree.map.Keys U64 commonware_utils.sequence.vec_u64.VecU64) :
    M (List U64) := do
  match ← core.iter.traits.iterator.Iterator.next ks with
  | (some k, ks) => return k :: (← drainKeys ks)
  | (none, _) => return []

/-- The checkpoint of the cases. -/
abbrev Cp := commonware_storage.journal.contiguous.checkpoint.Checkpoint Storage

/-- The state after a step that returned a checkpoint or an error. -/
def keepCp (r : Run) (w : World) : core.result.Result Cp commonware_storage.journal.Error → Run
  | .Ok c => { r with w, cp := some c, held := core.mem.drop_glue c }
  | .Err _ => { r with w, cp := none, held := pure () }

/-- The result line of a call that returns the checkpoint. -/
def cpToks : core.result.Result Cp commonware_storage.journal.Error → List String
  | .Ok c => entryToks c.metadata
  | .Err e => "result" :: "err" :: Pure.journalErr e

/-- An optional value as one token. -/
def token : Option U64 → String
  | some v => toString v
  | none => "-"

/-- Run a step on the checkpoint of the state, which must hold one. -/
def withCp (r : Run) (f : Cp → Except String Stepped) : Except String Stepped :=
  match r.cp with
  | some c => f c
  | none => .error "step without a checkpoint"

/-- Run a step on the store of the state, which must hold one. -/
def withStore (r : Run) (f : Store → Except String Stepped) : Except String Stepped :=
  match r.store with
  | some s => f s
  | none => .error "step without a store"

open commonware_runtime.utils.buffer.paged.writer in
/-- The step `append` of a paged writer case, in either phase. -/
def appendStep (r : Run) (b : String) : Except String Stepped := withWr r fun x => do
  let b ← Pure.bytes b
  pure <| match x with
    | .recovery x => runStep r (do (← Writer.append x b).await) fun res w =>
        .next (keepWr r w (Wr.keep .recovery (resFst res))) [offsetToks res]
    | .writer x => runStep r (do (← Writer.append x b).await) fun res w =>
        .next (keepWr r w (Wr.keep .writer (resFst res))) [offsetToks res]

/-- The result line of a `read_into`: the bytes read, or the error. -/
def readIntoToks : core.result.Result Unit commonware_runtime.Error × Array U8 → List String
  | (.Ok (), b) => ["result", "read_into", "ok", hexOf b]
  | (.Err e, _) => "result" :: "err" :: Pure.runtimeErr e

/-- A read that returns a buffer list, then the bytes of the list as the Rust side renders them:
`IoBufs::coalesce`, then `AsRef<[u8]>` of the buffer, which is dropped after. -/
def bufsBytes
    (m : M (core.result.Result commonware_runtime.iobuf.bufs.IoBufs commonware_runtime.Error)) :
    M (core.result.Result (Array U8) commonware_runtime.Error) := do
  match ← m with
  | .Ok bs =>
    let b ← commonware_runtime.iobuf.bufs.IoBufs.coalesce bs
    let bytes ← commonware_runtime.iobuf.buf.IoBuf.AsRef_Slice.as_ref b
    core.mem.drop_glue b
    pure (.Ok bytes)
  | .Err e => pure (.Err e)

/-- The result line of a `read_at`: the bytes of the buffer list, or the error. -/
def readAtToks : core.result.Result (Array U8) commonware_runtime.Error → List String
  | .Ok b => ["result", "read_at", "ok", hexOf b]
  | .Err e => "result" :: "err" :: Pure.runtimeErr e

open commonware_runtime.utils.buffer.paged.writer in
/-- Run one step line of a case. -/
def step (r : Run) : List String → Except String Stepped
  | ["init"] => pure <| runStep r (do (← Metadata.init (E := Storage) ⟨⟩ cfg).await)
      fun res w => .next (keep r w res) [storeToks res]
  | ["put", k, v] => withStore r fun s => do
    let (k, v) := ((← Pure.nat k).toUInt64, (← Pure.nat v).toUInt64)
    pure <| runStep r (Metadata.put (E := Storage) s k ⟨v⟩) fun (prev, s') w =>
      .next (keep r w (.Ok s')) [optToks prev]
  | ["get", k] => withStore r fun s => do
    let k := (← Pure.nat k).toUInt64
    pure <| runStep r (Metadata.get (E := Storage) s k) fun v w => .next { r with w } [optToks v]
  | ["get_mut", k, x] => withStore r fun s => do
    let (k, x) := ((← Pure.nat k).toUInt64, (← Pure.nat x).toUInt64)
    let m := do
      let (o, back, s) ← Metadata.get_mut (E := Storage) s k
      match o with
      | some _ => pure (o, ← back ⟨x⟩)
      | none => pure (o, s)
    pure <| runStep r m fun (o, s) w => .next (keep r w (.Ok s)) [optToks o]
  | ["remove", k] => withStore r fun s => do
    let k := (← Pure.nat k).toUInt64
    pure <| runStep r (Metadata.remove (E := Storage) s k) fun (o, s) w =>
      .next (keep r w (.Ok s)) [optToks o]
  | ["clear"] => withStore r fun s =>
    pure <| runStep r (Metadata.clear (E := Storage) s) fun (_, s) w =>
      .next (keep r w (.Ok s)) [["result", "ok"]]
  | ["keys"] => withStore r fun s =>
    pure <| runStep r (do drainKeys (← Metadata.keys (E := Storage) s)) fun ks w =>
      .next { r with w } ["result" :: "keys" :: ks.map toString]
  | ["upsert", k, x] => withStore r fun s => do
    let (k, x) := ((← Pure.nat k).toUInt64, (← Pure.nat x).toUInt64)
    pure <| runStep r (Metadata.upsert (E := Storage) s k (addTo x)) fun (_, s) w =>
      .next (keep r w (.Ok s)) [["result", "ok"]]
  | ["upsert_sync", k, x] => withStore r fun s => do
    let (k, x) := ((← Pure.nat k).toUInt64, (← Pure.nat x).toUInt64)
    pure <| runStep r (do (← Metadata.upsert_sync (E := Storage) s k (addTo x)).await)
      fun res w => .next (keep r w res) [storeToks res]
  | ["retain", par] => withStore r fun s => do
    -- The closure of the Rust step: keep the entries whose key and value differ in parity when
    -- the token is 1, or agree when it is 0.
    let parity := par = "1"
    let f : Commonware.Std.FnSt Unit
        (Unit → U64 → commonware_utils.sequence.vec_u64.VecU64 → M (Bool × Unit)) :=
      Commonware.Std.FnSt.mk (fun st k v => pure ((((k ^^^ v._0) &&& 1) == 1) == parity, st)) ()
    pure <| runStep r (Metadata.retain (E := Storage) s f) fun (_, s, _) w =>
      .next (keep r w (.Ok s)) [["result", "ok"]]
  | ["put_sync", k, v] => withStore r fun s => do
    let (k, v) := ((← Pure.nat k).toUInt64, (← Pure.nat v).toUInt64)
    pure <| runStep r (do (← Metadata.put_sync (E := Storage) s k ⟨v⟩).await) fun res w =>
      .next (keep r w res) [storeToks res]
  | ["await"] => match r.handle with
    | some h =>
      pure <| runStep r (commonware_runtime.utils.handle.Handle.await h) fun res w =>
        .next { r with w, handle := none } [match res with
          | .Ok () => ["result", "ok"]
          | .Err e => "result" :: "err" :: Pure.runtimeErr e]
    | none => .error "await without a handle"
  | ["destroy"] => withStore r fun s =>
    pure <| runStep r (do (← Metadata.destroy (E := Storage) s).await) fun res w =>
      .next { r with w, store := none, held := pure () } [doneToks res]
  | ["child", kind, label] => do
    let some label := String.fromUTF8? ⟨← Pure.bytes label⟩
      | .error "child label is not UTF-8"
    -- A root context refuses the reserved prefix and a child context accepts it, which the
    -- model leaves to one oracle answer: 0 under a root context, 1 under a child.
    let d := if kind = "root" then 0 else 1
    pure <| runStep r (commonware_runtime.Supervisor.child (Self := Storage) ⟨⟩ label)
      (fun _ w => .next { r with w } [["result", "ok"]]) (draw := d)
  | ["open"] => pure <| runStep r (do
      (← commonware_storage.journal.contiguous.checkpoint.Checkpoint.open (E := Storage) ⟨⟩
        prefix_).await) fun
      | res, w => .next (keepCp r w res) [cpToks res]
  | ["cp_get"] => withCp r fun c =>
    let m := do
      let a ← Checkpoint.watermark c
      let b ← Checkpoint.boundary_hint c
      let t ← Checkpoint.clear_target c
      pure (a, b, t)
    pure <| runStep r m fun (a, b, t) w =>
      .next { r with w } [["result", "get", token a, token b, token t]]
  | ["cp_persist", ipb, b, wm] => withCp r fun c => do
    let (ipb, b) := ((← Pure.nat ipb).toUInt64, (← Pure.nat b).toUInt64)
    let wm := (← Pure.nat wm).toUInt64
    let m := do (← Checkpoint.persist c ipb b wm).await
    pure <| runStep r m fun res w => .next (keepCp r w res) [cpToks res]
  | ["cp_stage_clear", t] => withCp r fun c => do
    let t := (← Pure.nat t).toUInt64
    let m := do (← Checkpoint.stage_clear c t).await
    pure <| runStep r m fun res w => .next (keepCp r w res) [cpToks res]
  | ["cp_finish_clear", ipb, t] => withCp r fun c => do
    let (ipb, t) := ((← Pure.nat ipb).toUInt64, (← Pure.nat t).toUInt64)
    let m := do
      (← Checkpoint.finish_clear c ipb t).await
    pure <| runStep r m fun res w => .next (keepCp r w res) [cpToks res]
  | ["cp_sync"] => withCp r fun c =>
    let m := do (← Checkpoint.sync c).await
    pure <| runStep r m fun res w => .next (keepCp r w res) [cpToks res]
  | ["cp_lower", l] => withCp r fun c => do
    let l := (← Pure.nat l).toUInt64
    let m := Checkpoint.lower_watermark c l
    pure <| runStep r m fun (_, c) w => .next (keepCp r w (.Ok c)) [["result", "ok"]]
  | ["cp_start_watermark_sync", wm] => withCp r fun c => do
    let wm := (← Pure.nat wm).toUInt64
    let m := do
      (← Checkpoint.start_watermark_sync c wm).await
    pure <| runStep r m fun
      | .Ok (c, h), w => .next { keepCp r w (.Ok c) with handle := some h } [cpToks (.Ok c)]
      | .Err e, w => .next (keepCp r w (.Err e)) [cpToks (.Err e)]
  | ["cp_destroy"] => withCp r fun c =>
    let m := do (← Checkpoint.destroy c).await
    pure <| runStep r m fun res w =>
      .next { r with w, cp := none, held := pure () } [match res with
        | .Ok () => ["result", "ok"]
        | .Err e => "result" :: "err" :: Pure.journalErr e]
  | ["popen", ps, cap] => do
    let ps := (← Pure.nat ps).toUInt16
    let cap ← Pure.usize cap
    let nz : core.num.nonzero.NonZero U16 ← if h : ps = 0 then .error "page size 0" else
      pure ⟨ps, h⟩
    let m : M (core.result.Result (RecWriter × U64) commonware_runtime.Error) := do
      match ← (← commonware_runtime.Storage.open (Self := Storage) ⟨⟩ pagedPartition
          pagedName).await with
      | .Err e => pure (.Err e)
      | .Ok (blob, size) =>
        match ← (← Writer_Recovering.«open» (B := Blob) blob size cap
            (← cacheRef nz)).await with
        | .Err e => pure (.Err e)
        | .Ok x => pure (.Ok (x, ← Writer.size x))
    pure <| runStep r m fun
      | .Ok (x, n), w => .next (keepWr r w (some (.recovery x))) [["result", "ok", toString n]]
      | .Err e, w => .next (keepWr r w none) [wrToks (α := Unit) (.Err e)]
  | ["truncate", n] => withWr r fun
    | .recovery x => do
      let n := (← Pure.nat n).toUInt64
      pure <| runStep r (do (← Writer_Recovering.truncate x n).await) fun res w =>
        .next (keepWr r w (Wr.keep .recovery res)) [wrToks res]
    | .writer _ => .error "truncate of a writer that is not a recovery"
  | ["append", b] => appendStep r b
  | ["append_sealed", b] => appendStep r b
  | ["sync"] => if r.wr.isNone then withStore r fun s =>
      pure <| runStep r (do (← Metadata.sync (E := Storage) s).await)
        fun res w => .next (keep r w res) [storeToks res]
    else withWr r fun
    | .recovery x => pure <| runStep r (do (← Writer.sync x).await) fun res w =>
        .next (keepWr r w (Wr.keep .recovery res)) [wrToks res]
    | .writer x => pure <| runStep r (do (← Writer.sync x).await) fun res w =>
        .next (keepWr r w (Wr.keep .writer res)) [wrToks res]
  | ["start_sync"] => if r.wr.isNone then withStore r fun s =>
      pure <| runStep r (do (← Metadata.start_sync (E := Storage) s).await) fun
        | .Ok (s, h), w => .next { keep r w (.Ok s) with handle := some h } [entryToks s]
        | .Err e, w => .next (keep r w (.Err e)) [storeToks (.Err e)]
    else withWr r fun
    | .recovery x => pure <| runStep r (do (← Writer.start_sync x).await) fun
        | .Ok (x, h), w => .next { keepWr r w (some (.recovery x)) with handle := some h }
            [["result", "ok"]]
        | .Err e, w => .next (keepWr r w none) [wrToks (α := Unit) (.Err e)]
    | .writer x => pure <| runStep r (do (← Writer.start_sync x).await) fun
        | .Ok (x, h), w => .next { keepWr r w (some (.writer x)) with handle := some h }
            [["result", "ok"]]
        | .Err e, w => .next (keepWr r w none) [wrToks (α := Unit) (.Err e)]
  | ["try_append", b] => withWr r fun x => do
    let b ← Pure.bytes b
    let tok (o : Option U64) : List String := ["result", "try_append", (o.map toString).getD "none"]
    pure <| match x with
      | .recovery x => runStep r (Writer.try_append x b) fun (o, x) w =>
          .next (keepWr r w (some (.recovery x))) [tok o]
      | .writer x => runStep r (Writer.try_append x b) fun (o, x) w =>
          .next (keepWr r w (some (.writer x))) [tok o]
  | ["wait_for_sync"] | ["wait_started"] => withWr r fun
    | .recovery x => pure <| runStep r (do (← Writer.wait_for_sync x).await) fun res w =>
        .next (keepWr r w (Wr.keep .recovery res)) [wrToks res]
    | .writer x => pure <| runStep r (do (← Writer.wait_for_sync x).await) fun res w =>
        .next (keepWr r w (Wr.keep .writer res)) [wrToks res]
  | ["read_into", off, len] => withWr r fun x => do
    let off := (← Pure.nat off).toUInt64
    let buf : Array U8 := Array.replicate (← Pure.nat len) 0
    let m := match x with
      | .recovery x => do (← Writer.read_into x buf off).await
      | .writer x => do (← Writer.read_into x buf off).await
    pure <| runStep r m fun res w => .next { r with w } [readIntoToks res]
  | ["scan", n] => withWr r fun
    | .recovery x => do
      let n ← Pure.usize n
      let nz : core.num.nonzero.NonZero Usize ← if h : n = ⟨0⟩ then .error "scan buffer 0" else
        pure ⟨n, h⟩
      let m := do (← Writer.recoverable_prefix_len x 0 nz ⟨0⟩).await
      pure <| runStep r m fun res w => .next { r with w } [match res with
        | .Ok k => ["result", "scan", toString k]
        | .Err e => "result" :: "err" :: Pure.runtimeErr e]
    | .writer _ => .error "scan of a writer that is not a recovery"
  | ["into"] => withWr r fun
    | .recovery x => pure <| runStep r
        (Writer_Append.From_commonware_runtime_utils_buffer_paged_writer_Writer.«from» x)
        fun x w => .next (keepWr r w (some (.writer x))) [["result", "ok"]]
    | .writer _ => .error "into of a writer that is not a recovery"
  | ["size"] => withWr r fun x =>
    let m := match x with
      | .recovery x => Writer.size x
      | .writer x => Writer.size x
    pure <| runStep r m fun n w => .next { r with w } [["result", "size", toString n]]
  | ["needs_sync"] => withWr r fun x =>
    let m := match x with
      | .recovery x => Writer.needs_sync x
      | .writer x => Writer.needs_sync x
    pure <| runStep r m fun b w => .next { r with w } [["result", "needs_sync", toString b]]
  | ["read", off, len] => withWr r fun x => do
    let off := (← Pure.nat off).toUInt64
    let buf : Array U8 := Array.replicate (← Pure.nat len) 0
    let m := match x with
      | .recovery x => Writer.try_read_sync_into x buf off
      | .writer x => Writer.try_read_sync_into x buf off
    pure <| runStep r m fun (hit, buf) w =>
      .next { r with w } [["result", "read", toString hit, hexOf buf]]
  | ["read_at", off, len] => withWr r fun x => do
    let off := (← Pure.nat off).toUInt64
    let len ← Pure.usize len
    let m := match x with
      | .recovery x => do (← Writer.read_at x off len).await
      | .writer x => do (← Writer.read_at x off len).await
    pure <| runStep r (bufsBytes m) fun res w => .next { r with w } [readAtToks res]
  | ["try_snapshot"] => withWr r fun
    | .writer x => pure <| runStep r (Writer_Append.try_snapshot x) fun
        | some s, w =>
          .next (keepSealed r w (some (.writer x)) s) [["result", "try_snapshot", "some"]]
        | none, w => .next { r with w } [["result", "try_snapshot", "none"]]
    | .recovery _ => .error "try_snapshot of a recovery"
  | ["snapshot"] => withWr r fun
    | .writer x => pure <| runStep r (do (← Writer_Append.snapshot x).await) fun
        | .Ok (x, s), w => .next (keepSealed r w (some (.writer x)) s) [["result", "ok"]]
        | .Err e, w => .next (keepWr r w none) [wrToks (α := Unit) (.Err e)]
    | .recovery _ => .error "snapshot of a recovery"
  | ["seal"] => withWr r fun
    | .writer x => pure <| runStep r (do (← Writer_Append.«seal» x).await) fun
        | .Ok (s, h), w =>
          .next { keepSealed r w none s with handle := some h } [["result", "ok"]]
        | .Err e, w => .next (keepWr r w none) [wrToks (α := Unit) (.Err e)]
    | .recovery _ => .error "seal of a recovery"
  | ["sealed_size", k] => withSealed r k fun s =>
    pure <| runStep r (commonware_runtime.utils.buffer.paged.sealed.Sealed.size s) fun n w =>
      .next { r with w } [["result", "size", toString n]]
  | ["sealed_read", k, off, len] => withSealed r k fun s => do
    let off := (← Pure.nat off).toUInt64
    let buf : Array U8 := Array.replicate (← Pure.nat len) 0
    let m := do (← commonware_runtime.utils.buffer.paged.sealed.Sealed.read_into s buf off).await
    pure <| runStep r m fun res w => .next { r with w } [readIntoToks res]
  | ["sealed_try_read", k, off, len] => withSealed r k fun s => do
    let off := (← Pure.nat off).toUInt64
    let buf : Array U8 := Array.replicate (← Pure.nat len) 0
    let m := commonware_runtime.utils.buffer.paged.sealed.Sealed.try_read_sync_into s buf off
    pure <| runStep r m fun (hit, buf) w =>
      .next { r with w } [["result", "read", toString hit, hexOf buf]]
  | ["sealed_read_at", k, off, len] => withSealed r k fun s => do
    let off := (← Pure.nat off).toUInt64
    let len ← Pure.usize len
    let m := do (← commonware_runtime.utils.buffer.paged.sealed.Sealed.read_at s off len).await
    pure <| runStep r (bufsBytes m) fun res w => .next { r with w } [readAtToks res]
  | ["jinit", ipb, ps, wb, rb] => do
    let ipb := (← Pure.nat ipb).toUInt64
    let ps := (← Pure.nat ps).toUInt16
    let (wb, rb) := (← Pure.usize wb, ← Pure.usize rb)
    let nonzero {T : Type} [OfNat T 0] [DecidableEq T] (x : T) :
        Except String (core.num.nonzero.NonZero T) :=
      if h : x = 0 then .error "zero in jinit" else pure ⟨x, h⟩
    let (ipb, ps, wb, rb) := (← nonzero ipb, ← nonzero ps, ← nonzero wb, ← nonzero rb)
    let m := do
      let cfg : commonware_storage.journal.contiguous.fixed.Config :=
        ⟨"j", ipb, ← cacheRef ps, wb, rb⟩
      (← commonware_storage.journal.contiguous.fixed.Journal.init (E := Storage) (A := U64) ⟨⟩
        cfg).await
    pure <| runStep r (jbounds m) fun (res, b) w => .next (keepJr r w res) [jtoks res b]
  | ["jinit_at_size", ipb, ps, wb, rb, size] => do
    let ipb := (← Pure.nat ipb).toUInt64
    let ps := (← Pure.nat ps).toUInt16
    let (wb, rb) := (← Pure.usize wb, ← Pure.usize rb)
    let size := (← Pure.nat size).toUInt64
    let nonzero {T : Type} [OfNat T 0] [DecidableEq T] (x : T) :
        Except String (core.num.nonzero.NonZero T) :=
      if h : x = 0 then .error "zero in jinit_at_size" else pure ⟨x, h⟩
    let (ipb, ps, wb, rb) := (← nonzero ipb, ← nonzero ps, ← nonzero wb, ← nonzero rb)
    let m := do
      let cfg : commonware_storage.journal.contiguous.fixed.Config :=
        ⟨"j", ipb, ← cacheRef ps, wb, rb⟩
      (← commonware_storage.journal.contiguous.fixed.Journal.init_at_size (E := Storage) (A := U64)
        ⟨⟩ cfg size).await
    pure <| runStep r (jbounds m) fun (res, b) w => .next (keepJr r w res) [jtoks res b]
  | ["jsync"] => withJr r fun j =>
    pure <| runStep r
      (jbounds (do (← commonware_storage.journal.contiguous.fixed.Journal.sync j).await))
      fun (res, b) w => .next (keepJr r w res) [jtoks res b]
  | ["jcommit"] => withJr r fun j =>
    pure <| runStep r
      (jbounds (do (← commonware_storage.journal.contiguous.fixed.Journal.commit j).await))
      fun (res, b) w => .next (keepJr r w res) [jtoks res b]
  | ["jstart_sync"] => withJr r fun j =>
    let m := do
      match ← (← commonware_storage.journal.contiguous.fixed.Journal.start_sync j).await with
      | .Ok (j, h) =>
        let (_, b) ← jbounds (pure (.Ok j))
        pure (core.result.Result.Ok (j, h), b)
      | .Err e => pure (.Err e, [])
    pure <| runStep r m fun
      | (.Ok (j, h), b), w => .next { keepJr r w (.Ok j) with handle := some h } [jtoks (.Ok j) b]
      | (.Err e, _), w => .next (keepJr r w (.Err e)) [jtoks (.Err e) []]
  | ["jappend", x] => withJr r fun j => do
    let x := (← Pure.nat x).toUInt64
    let m := jpair (do (← commonware_storage.journal.contiguous.fixed.Journal.append j x).await)
      fun pos => [toString pos]
    pure <| runStep r m fun (res, b) w => .next (keepJr r w res) [jtoks res b]
  | "jappend_many" :: xs => withJr r fun j => do
    let xs ← xs.mapM fun x => do pure (← Pure.nat x).toUInt64
    let m := jpair (do
      (← commonware_storage.journal.contiguous.fixed.Journal.append_many j
        (.Flat xs.toArray)).await) fun pos => [toString pos]
    pure <| runStep r m fun (res, b) w => .next (keepJr r w res) [jtoks res b]
  | ["jprune", n] => withJr r fun j => do
    let n := (← Pure.nat n).toUInt64
    let m := jpair (do (← commonware_storage.journal.contiguous.fixed.Journal.prune j n).await)
      fun pruned => [toString pruned]
    pure <| runStep r m fun (res, b) w => .next (keepJr r w res) [jtoks res b]
  | ["jsnapshot"] => withJr r fun j =>
    -- The reader keeps the blobs open: it is dropped in the step, as on the Rust side.
    let m := jpair (do
      match ← (← commonware_storage.journal.contiguous.fixed.Journal.snapshot j).await with
      | .Ok (j, rd) =>
        let shown := [toString rd.bounds.start, toString rd.bounds.«end»]
        core.mem.drop_glue rd
        pure (core.result.Result.Ok (j, shown))
      | .Err e => pure (.Err e)) id
    pure <| runStep r m fun (res, b) w => .next (keepJr r w res) [jtoks res b]
  | ["drop"] =>
    pure <| runStep r r.held
      (fun _ w => .next
        { r with w, store := none, wr := none, sealed := [], jr := none, held := pure () } [])
      (visLines r.w)
  | t => .error s!"unknown step {" ".intercalate t}"

/-- A token for a message: a byte string that is printable text shows as that text. -/
def readable (t : String) : String :=
  match parseBytes t with
  | some b => match String.fromUTF8? (ByteArray.mk b) with
    | some s =>
      if 4 ≤ s.length ∧ s.all (fun c => ' ' ≤ c ∧ c ≤ '~') then s!"\"{s}\"" else t
    | none => t
  | none => t

/-- Fail unless the recorded lines and the model's lines agree, naming the first difference. -/
def expectLines (no : Nat) (rec model : List (List String)) : Check Unit :=
  let n := max rec.length model.length
  match (List.range n).find? fun i => rec[i]? != model[i]? with
  | none => pure ()
  | some i =>
    let show_ (l : Option (List String)) :=
      (l.map fun t => " ".intercalate (t.map (short ∘ readable))).getD "(none)"
    .error s!"line {no + i}: runtime {show_ rec[i]?}, model {show_ model[i]?}"

/-- Whether a line ends the lines a step wrote. -/
def endsStep (l : Line) : Bool :=
  match l.toks with
  | "step" :: _ | "dur" :: _ | ["end"] | ["crash"] => true
  | _ => false

/-- The answer of a wait whose completion fails with an injected I/O error: `c + 2` for the code
`c = 26`, which names no other variant of the runtime's errors, so code receives `Error::Io`
(`ofModel` of Glue/ErrorConv.lean). The answers after it are 0: a failed write leaves no byte
(`failedWrite` with no byte landed and no tail). -/
def injectedIo : Nat := 28

/-- Whether the runtime replied an injected error to a request of the step. -/
def injectedIn (rec_ : List (List String)) : Bool :=
  rec_.any fun t => t.drop (t.length - 3) == ["=", "err", "injected"]

/-- The most waits of a step that a crash or a failure searches. -/
def crashLimit : Nat := 400

/-- The lines of an outcome of a step. -/
def linesOf : Stepped → List (List String)
  | .next _ l | .stop l | .crashed _ l => l

/-- Whether an outcome of a step is a crash. -/
def Stepped.isCrash : Stepped → Bool
  | .crashed .. => true
  | _ => false

/-- The answers that the requests in flight at a cut take when they take effect: 0, except for
a resize. A resize stops at the length the runtime holds under the blob's name after the crash
when that length lies between the length it started from and its target, and at the length it
started from otherwise. -/
def cutChoices (w : World) (obs : RunObs) : Nat → Nat → Nat := fun i _ =>
  match (inflight w)[i]? with
  | some (.resize id len, _) => match w.disk.handle? id with
    | some f =>
      let cur := f.visible.size
      let low := min cur len
      let held := (f.name.bind fun n => (obs.disk.find? (·.1 = n)).bind (·.2)).map (·.size)
      match held with
      | some s => if low ≤ s ∧ s ≤ max cur len then s - low else cur - low
      | none => cur - low
    | none => 0
  | _ => 0

/-- The disk at a cut with the requests in flight taken effect, each with its choice
(`cutChoices`), given the disk `obs` that the runtime holds after the crash. A request the
runtime never issued leaves no trace there that a crash cannot cut away. -/
def crashDisk (w : World) (obs : RunObs) : Disk :=
  Disk.interruptAll ((inflight w).map (·.1)) (cutChoices w obs) w.disk

/-- What one case did, for the summary. -/
structure Seen where
  results : List String
  requests : List String
  /-- Each step of the case with its outcome: ok, err, crash or panic. -/
  outcomes : List (String × String) := []
  /-- The case function. -/
  fn : String := ""
  /-- Whether the runtime replied an injected error in the current run. -/
  sick : Bool := false
  /-- The recovery of a paged writer case as an open in the scope of `open_healthy` left it
  (`Paged.Spec.Opened`): some from that open through the scans after it, with the length the
  last scan returned, none after any other step (`nextOpened`). -/
  opened : Option (Option String) := none
  /-- Whether the current run started on a storage with no blob and no partition, until its
  first step. -/
  empty : Bool := false

/-- The steps whose clauses promise Ok on a healthy run, by case function: `sync_ok`,
`put_sync_ok`, `upsert_sync_ok`, `destroy_ok` of `Metadata.Spec`, `sync_ok`, `commit_ok`,
`append_ok` of `Journal.Spec`, `call_healthy`, `seal_healthy`, `startSyncAwait_healthy` and
`sealAwait_healthy` of `Paged.Spec`. The paged writer's steps are those whose arguments the cases
draw in the scope of `call_healthy`, and the await of a handle that start_sync or seal returned
(`read_at` may end past the size). A page-filling append is outside that scope, and Rust returns
Ok for it all the same. The cases destroy a store of the partition `meta`, which the storage
accepts. -/
def healthyOk (fn tok : String) : Bool :=
  (["metadata_sync", "metadata_api"].contains fn &&
    ["sync", "put_sync", "upsert_sync"].contains tok) ||
  (fn == "metadata_api" && tok == "destroy") ||
  (fn == "journal" && ["jsync", "jcommit", "jappend"].contains tok) ||
  (fn == "paged" && ["append", "append_sealed", "sync", "start_sync", "wait_for_sync",
    "wait_started", "read_into", "seal", "await"].contains tok)

/-- The opens whose clauses promise Ok on a healthy run of a disk that reopens:
`Metadata.Spec.init_ok` and `Journal.Spec.init_spec`. A disk that does not reopen fails the open
with a corruption error. -/
def healthyOpen (fn tok : String) : Bool :=
  (Clauses.metaFns.contains fn && tok == "init") || (fn == "journal" && tok == "jinit")

/-- Whether a step of a paged writer case lies in the scope of a clause of the recovery on a
healthy run, from the recovery state `opened` (`Seen.opened`): `open_healthy`, an open whose
buffer capacity and page size sum to at most `2 ^ 64` (the blobs of the cases lie far below
`fileMax`), `scan_healthy`, a scan of the recovery as such an open left it, and
`truncate_healthy`, a truncate of it to the length a scan returned. -/
def recoveryIn (opened : Option (Option String)) : List String → Bool
  | ["popen", ps, cap] => match Pure.nat ps, Pure.nat cap with
    | .ok ps, .ok cap => cap + ps ≤ 2 ^ 64
    | _, _ => false
  | ["scan", _] => opened.isSome
  | ["truncate", n] => opened == some (some n)
  | _ => false

/-- The recovery state after step `t` with lines `rec_` (`Seen.opened`): an open in the scope of
`open_healthy` that returned Ok starts it, a scan that returned a length keeps it with that
length, every other step ends it. -/
def nextOpened (opened : Option (Option String)) (t : List String)
    (rec_ : List (List String)) : Option (Option String) :=
  match t.head?, rec_.find? (·.head? == some "result") with
  | some "popen", some ("result" :: "ok" :: _) => if recoveryIn opened t then some none else none
  | some "scan", some ["result", "scan", k] => opened.map fun _ => some k
  | _, _ => none

/-- What a step of a healthy run returned that its clause excludes, if any. In the scope of a
clause that promises Ok (`inScope`): every error, and for a step of the paged writer a panic
too, which its clauses exclude (`wph`) where those of the metadata store and the journal leave
it open (`okPost`). For an open of `healthyOpen` (`isOpen`): every error other than a corruption
error. -/
def healthyErr (fn : String) (inScope isOpen : Bool) (rec_ : List (List String)) :
    Option String :=
  let bad := rec_.filter fun t =>
    t.take 2 == ["result", "err"] || (fn == "paged" && t == ["result", "panic"])
  let bad := if inScope then bad
    else if isOpen then bad.filter (!·.contains "corruption") else []
  bad.head?.map (" ".intercalate ·)

/-- The result line of an open of a storage with no blob on a healthy run, by case function:
`init_empty` of `Metadata.Created` (a store with no entry) and of `Journal.Fresh` (a journal with
no item and a pruning boundary of 0). -/
def emptyOpen (fn tok : String) : Option (List String) :=
  if Clauses.metaFns.contains fn && tok == "init" then some ["result", "ok"]
  else if fn == "journal" && tok == "jinit" then some ["result", "ok", "0", "0"]
  else none

/-- Whether the disk and partitions at the start of a run hold nothing. -/
def emptyRun (obs : RunObs) : Bool := obs.disk.all (·.2.isNone) && obs.parts.isEmpty

/-- The first outcome of step `t` with the `j`-th wait answering `a`, for `j` from 0 up, that
`ok` accepts and whose lines are the runtime's `rec_`. -/
def searchWait (r : Run) (t : List String) (rec_ : List (List String)) (a : Nat)
    (ok : Stepped → Bool) : Option Stepped :=
  (List.range crashLimit).findSome? fun j =>
    match step { r with special := some (j, a) } t with
    | .ok s => if ok s && linesOf s == rec_ then some s else none
    | .error _ => none

/-- Check the steps from line `i` on, then the `dur` lines. -/
partial def steps (lines : Array Line) (i : Nat) (r : Run) (seen : Seen) : Check Seen := do
  let some l := lines[i]? | .error "case has no end line"
  match l.toks with
  | "step" :: t => do
    let j := ((List.range (lines.size - i - 1)).find? fun d =>
      endsStep (lines[i + 1 + d]!)).map (i + 1 + ·) |>.getD lines.size
    let rec_ : List (List String) := ((lines.extract (i + 1) j).map (·.toks)).toList
    let seen := { seen with
      results := seen.results ++ (rec_.filterMap fun (t : List String) =>
        if t.head? = some "result" then
          let n := if t[1]? ≠ some "err" then 1 else t.length - 1
          some (" ".intercalate ((t.drop 1).take n |>.map fun x =>
            ((readable x).take 32).toString))
        else none)
      requests := seen.requests ++ rec_.filterMap fun (t : List String) =>
        if t.head? = some "result" ∨ t.head? = some "vis" then none else t.head? }
    -- The runtime died before the last request it recorded returned, or replied an injected
    -- error to a request. The model takes the first wait after which it does the same.
    let crashing := (lines[j]?.map (·.toks)) = some ["crash"]
    let label : Option String :=
      if crashing then some "crash"
      else if rec_.any (fun t => t.take 2 == ["result", "err"]) then some "err"
      else if rec_.any (fun t => t == ["result", "panic"]) then some "panic"
      else if rec_.any (fun t => t.head? == some "result") then some "ok"
      else none
    let seen := match label, t.head? with
      | some o, some tok => { seen with outcomes := seen.outcomes ++ [(tok, o)] }
      | _, _ => seen
    -- A step of a run with no injected failure and no crash so far, in the scope of a clause of
    -- a healthy machine: the clause holds, whatever the model does. Rust and Lean may agree on
    -- an outcome it excludes.
    let tok := t.head?.getD ""
    let healthy := !seen.sick && !crashing && !injectedIn rec_
    let inScope := healthyOk seen.fn tok || (seen.fn == "paged" && recoveryIn seen.opened t)
    let isOpen := healthyOpen seen.fn tok
    if healthy then
      if let some e := healthyErr seen.fn inScope isOpen rec_ then
        .error s!"line {l.no}: {tok} of a healthy run returned \"{e}\", which its clause excludes"
    let seen := match label with
      | some o =>
        if healthy && (inScope || isOpen) then
          { seen with outcomes := seen.outcomes ++ [("healthy " ++ tok, o)] }
        else seen
      | none => seen
    -- An open of a storage with no blob: on a healthy run a store or a journal with nothing in
    -- it (`init_empty`). Its rows count every such open (`empty <step>`).
    let emptyWant := if seen.empty then emptyOpen seen.fn tok else none
    if let some want := emptyWant then
      let got := rec_.find? (·.head? == some "result")
      if healthy && got != some want then
        .error (s!"line {l.no}: {tok} of a storage with no blob on a healthy run returned " ++
          s!"\"{(got.map (" ".intercalate ·)).getD "nothing"}\", which init_empty excludes")
    let seen := match label, emptyWant with
      | some o, some _ => { seen with outcomes := seen.outcomes ++ [("empty " ++ tok, o)] }
      | _, _ => seen
    let seen := { seen with
      sick := seen.sick || injectedIn rec_
      opened := nextOpened seen.opened t rec_
      empty := false }
    let outcome ← if crashing || injectedIn rec_ then
        let a := if crashing then 1 else injectedIo
        match searchWait r t rec_ a (fun s => s.isCrash == crashing) with
        | some s => pure s
        | none => do
          let model := linesOf (← atLine l (step r t))
          expectLines (l.no + 1) rec_ model
          .error s!"line {l.no}: no answer of the model gives the requests of the runtime"
      else atLine l (step r t)
    match outcome with
    | .next r' model => do
      expectLines (l.no + 1) rec_ model
      steps lines j { r' with special := none } seen
    | .stop model => do
      expectLines (l.no + 1) rec_ model
      match lines[j]? with
      | some ⟨_, ["end"]⟩ => pure seen
      | _ => .error s!"line {l.no}: the model stopped, the runtime went on"
    | .crashed w' model => do
      expectLines (l.no + 1) rec_ model
      unless crashing do .error s!"line {l.no}: the model died, the runtime went on"
      let (obs, k) ← atLine l (runObs lines (j + 1) ⟨[], []⟩)
      let st ← atLine l (startRun ⟨crashDisk w' obs, #[], [], [], [], 0, 0, []⟩ 1 obs)
      let r' : Run := { w := Commonware.Runtime.reboot st.d tape, store := none, held := pure () }
      steps lines k r' { seen with sick := false, opened := none, empty := emptyRun obs }
  | _ => do
    let (st, j) ← durLoop lines i ⟨r.w.disk, #[], [], [], [], 0, 0, []⟩
    let _ := st
    match lines[j]? with
    | some ⟨_, ["end"]⟩ => pure seen
    | some l => .error s!"line {l.no}: unexpected {" ".intercalate l.toks}"
    | none => .error "case has no end line"

/-- Check one case: the lines of one block, `case` to `end`. -/
def checkCase (lines : Array Line) : Check Seen := do
  let some l0 := lines[0]? | .error "empty case"
  let (obs, i) ← atLine l0 (runObs lines 1 ⟨[], []⟩)
  let w0 ← match (setup obs.disk.reverse).run fuel (World.init []) with
    | .ok () w => pure w
    | _ => .error s!"line {l0.no}: run 0 did not complete on the model"
  let st ← atLine l0 (startRun ⟨w0.disk, #[], [], [], [], 0, 0, []⟩ 1 obs)
  let r : Run := { w := Commonware.Runtime.reboot st.d tape, store := none, held := pure () }
  steps lines i r
    { results := [], requests := [], fn := (l0.toks[2]?).getD "", empty := emptyRun obs }

/-- The cases of a file: blocks of lines from `case` to `end`. -/
def cases (s : String) : Array (Array Line) := Id.run do
  let mut out := #[]
  let mut cur := #[]
  for l in parseLines s do
    cur := cur.push l
    if l.toks = ["end"] then
      out := out.push cur
      cur := #[]
  return out

/-- Count occurrences. -/
def tally (xs : List String) : List (String × Nat) :=
  xs.foldl (fun acc x => match acc.find? (·.1 = x) with
    | some (_, n) => (x, n + 1) :: acc.filter (·.1 ≠ x)
    | none => (x, 1) :: acc) []

/--
Check every case of a file. Prints the cases and mismatches per function, how often each
result and request kind occurred, the cases outside scope, per case function, step and outcome
how many cases reached it (lines that start with `tally`, from which `ClausesPage.lean` counts
the clauses), and the first mismatch of each function. Returns 1 on any mismatch or when the
file holds no case.

A case whose first line goes on with `scope` and a reason (`src/storefn` `scoped`) is one whose
disks pass a checksum by coincidence: a class the crash search reports as outside scope. It is
checked like any other case and listed apart, with its reason.
-/
def main (path : String) : IO UInt32 := do
  let cs := cases (← IO.FS.readFile path)
  let outside : List String := cs.toList.filterMap fun c => do
    let l ← c[0]?
    guard (l.toks[3]? = some "scope")
    pure s!"{" ".intercalate (l.toks.take 3)}: {" ".intercalate (l.toks.drop 4)}"
  let mut perFn : List (String × Nat × Nat) := []
  let mut firstBad : List (String × String) := []
  let mut results : List String := []
  let mut requests : List String := []
  let mut outcomes : List ((String × String × String) × Nat) := []
  for c in cs do
    let fn := (c[0]?.bind (·.toks[2]?)).getD "?"
    let (n, b) := ((perFn.find? (·.1 = fn)).map (·.2)).getD (0, 0)
    match checkCase c with
    | .ok seen =>
      perFn := (fn, n + 1, b) :: perFn.filter (·.1 ≠ fn)
      results := results ++ seen.results.map (fn ++ ": " ++ ·)
      requests := requests ++ seen.requests
      for (tok, o) in seen.outcomes do
        let key := (fn, tok, o)
        outcomes := match outcomes.find? (·.1 == key) with
          | some (_, n) => (key, n + 1) :: outcomes.filter (·.1 != key)
          | none => (key, 1) :: outcomes
    | .error e =>
      perFn := (fn, n + 1, b + 1) :: perFn.filter (·.1 ≠ fn)
      if (firstBad.find? (·.1 = fn)).isNone then
        firstBad := (fn, s!"case {(c[0]?.bind (·.toks[1]?)).getD "?"}: {e}") :: firstBad
  for (fn, n, b) in perFn.reverse do
    IO.println s!"  {fn}: {n} cases, {b} mismatches"
  for (k, n) in (tally results).toArray.qsort (·.1 < ·.1) do
    IO.println s!"    result {k}: {n}"
  for (k, n) in (tally requests).toArray.qsort (·.1 < ·.1) do
    IO.println s!"    request {k}: {n}"
  for s in outside do
    IO.println s!"  scope {s}"
  for l in (outcomes.map fun (k, n) => Clauses.tallyLine k n).toArray.qsort (· < ·) do
    IO.println s!"tally {l}"
  for (fn, e) in firstBad.reverse do
    IO.println s!"MISMATCH {fn}: {e}"
  let total : Nat := perFn.foldl (fun a (_, n, _) => a + n) 0
  let bad : Nat := perFn.foldl (fun a (_, _, b) => a + b) 0
  IO.println s!"async cases {total} mismatches {bad}"
  return if bad = 0 ∧ 0 < total then 0 else 1

end Commonware.Differential.Async
