import Commonware.Proofs.Interface.MetadataSpec
import Commonware.Proofs.MetadataRealInitCrash
import Commonware.Extracted.commonware_runtime.Funs
import Commonware.Glue.Instances
import Commonware.Glue.Destructors
import Commonware.Proofs.Interface.BufSpec
import Commonware.Runtime.HealthyOracle

/-!
# The interface of runtime::utils::buffer::paged::Writer

What a caller of the paged writer may rely on, stated over its public functions and their
documented behaviour only. A writer stands for a `View` through `Rep`, a field of
`Spec`: a statement that uses `Rep` cannot look inside the writer, so a refactor of the
writer changes the instance of `Spec`, not the statements. The instance at the generated
functions is `Interface/PagedReal.lean`.

```text
 View          what a caller sees
   name        the blob the caller opened, by which a new run finds it again
   ps          the page size of the cache (CacheRef::page_size)
   bytes       every byte appended: what size reports and reads return
   synced      a prefix of bytes that a crash and the recovery of the next run keep

 recovery      Recovery::open on a handle whose durable bytes are c: Opened c
               recoverable_prefix_len from 0: Ok n, n = |load c|, still Opened c
               Recovery::truncate n: Trimmed, with bytes = synced = load c
               From<Recovery>: a writer with the same view
 writer        append data   no page completes: Ok, bytes := bytes ++ data
               try_append    no page completes: Some |bytes| and bytes := bytes ++ data. No
                             I/O
               size          returns |bytes|
               needs_sync    no: every byte is durable (synced := bytes holds)
               read_into     a range in the last page, or an empty buffer at any offset: the
                             bytes of that range
               try_read_sync_into
                             the same ranges: true and the bytes of that range. No I/O
               read_at       the same ranges: Ok, a buffer list that holds the bytes of that
                             range (Buf.Holds: IoBufs::coalesce, AsRef)
               read_up_to    into a new buffer with room for the bytes available, of no
                             byte or from an offset in or past the last page: Ok with a
                             buffer that holds the bytes available and their count, or Err
                             BlobInsufficientLength when a byte is asked and none is left
                             (UpTo). Less room: a panic
               sync          Ok: synced := bytes, and needs_sync then answers no
               start_sync    Ok: synced kept, a completion handle, and the started sync
                             covers every byte (Started)
               wait_for_sync Ok: synced kept. After start_sync (Started): synced := bytes
               try_snapshot  Some sealed handle of the bytes, the writer kept. No I/O
               snapshot      Ok: the writer kept and a sealed handle of the bytes. No I/O
               seal          Ok: a sealed handle of the bytes, the writer consumed. Err: the
                             writer dropped
 the handle    start_sync or seal, then an await of the completion handle it returns:
               Ok makes every byte durable. An error of either call and a crash keep
               synced. Never a panic (startSyncAwait_spec, sealAwait_spec)
 sealed        a read handle stands for the bytes it was captured with (SRep)
               size          returns their length
               read_into, try_read_sync_into, read_at
                             a range in the last page, or no byte at any offset: the bytes of
                             that range. No I/O
               read_at       a nonempty range past the bytes: Err BlobInsufficientLength
                             (OffsetOverflow past u64), nothing changed
               read_up_to    as the writer's, with no I/O
               replay        Ok when its pages fit u64: a replay of the bytes at position 0
 replay        a replay stands for the bytes, a position and what it buffers (RRep)
               seek_to       inside or at the end: Ok, at the offset, nothing buffered,
                             exhausted exactly at the end. Past the end: Err, as it was
               ensure n      Ok(true): n bytes buffered. Ok(false): exhausted, all that is
                             left buffered, fewer than n. Err: a page read failed. The
                             position kept, every crash state as before
               blob_size, is_exhausted, remaining
                             the length of the bytes, the flag, what is buffered
               chunk         a prefix of the buffered bytes. advance k: position + k
 both          the writer and a sealed handle the caller holds apart from it (Both)
               try_snapshot, snapshot
                             return the writer and the new handle apart
               append        no page completes: the handle still stands for its bytes, apart
                             from the writer the append returns
 every call    in every world it passes through, every crash state recovers bytes
               that start with synced (Keeps)
 the blob      the recovery calls and a script of the scope lengthen the blob by at most
               the page after the whole pages (recover_shows, script_shows, load_pages):
               the length Storage::open of a new run returns
 the cache     every cache is accepted in some world with a fresh handle (cacheOk_exists)
 reader        read_range on a blob as Storage::open returns it, its durable bytes c:
                 a range inside load c   Ok: exactly those bytes, or the error of a page
                                         read. On a healthy run: Ok (readRange_healthy)
                 a range that ends past  an error, never Ok, when the blob holds no page
                 load c                  past the pages of load c (readPast_spec)
               read_tail of len bytes on such a blob whose whole pages are the pages of
               load c:
                 len <= |load c|         Ok: |load c| and the last len bytes of load c, or
                                         the error of a page read. On a healthy run: Ok
                                         (readTail_spec, readTail_healthy)
                 len > |load c|          an error, never Ok (readTailPast_spec)
               read_tail of a blob whose length is not whole pages: an error, no I/O
                 (readTailTorn_spec)
               each leaves the disk as it was and nothing in flight, and a crash in one
               adds no crash state: only reads are in flight
 healthy run   no storage request fails, the process is not killed (M.Healthy).
               Recovery::open from a fresh handle returns Ok (open_healthy), and so do
               recoverable_prefix_len from 0 on what it left (scan_healthy) and
               Recovery::truncate to its result (truncate_healthy): the recovery calls return
               a writer (recover_healthy). A writer that recovery returns has no failed sync
               (Unfailed). From such a writer every call of a script returns Ok with the effect
               above and keeps it so (call_healthy), seal returns Ok (seal_healthy), start_sync
               or seal and the await of the handle it returns return Ok
               (startSyncAwait_healthy, sealAwait_healthy), and
               try_snapshot and snapshot return on every run (trySnapshot_unfailed,
               snapshot_unfailed)

 script        a script of writer calls, a crash at any point, then the recovery calls
               of the next run from a fresh handle on the bytes the crash state shows:
               they return a writer holding X = load (those bytes), all synced, and X
               starts with the synced bytes of some point of the script. That says no more
               than the synced bytes of its first point (View.synced_trace_iff)
 prefix        a script q1 ++ q2 whose prefix q1 returned Ok, a crash anywhere in q2 (the
               world of a failed call among them), then the recovery calls of the next run:
               X starts with the synced bytes at the end of q1 (prefix_then_open), counting
               a start_sync that wait_for_sync then awaited with only reads between
               (View.finalS). So every sync that returned Ok is kept through every later call
 from a disk   the recovery calls from a handle Storage::open returned (recoverRun), then
               a script on the writer they return (openThenScript): the same, with the
               recovered view as the first point of the script (open_prefix_then_open)
```

The documented behaviour it states. Writer module: "Appended bytes can be read back immediately
but are not durable until a sync completes" and "an interrupted write loses at most unsynced
bytes" (writer.rs). `Writer::sync`: "Flushes buffered data and makes all pending mutations
durable". `Recovery::open`: "Trims any invalid tail so the blob ends at a checksum-validated
page". `Writer::recoverable_prefix_len`: "Length of the longest contiguous prefix of
well-formed pages on the blob". `Recovery::truncate`: "Durably retain at most `size` logical bytes".

The crash parts give a lower bound only: a crash state recovers bytes that start with synced,
with no premise on the checksum function. No upper bound holds without one: after the recovery
calls, an append of seven bytes and `start_sync`, a crash that keeps the CRC record of the page
write and none of the bytes it covers recovers seven zero bytes, which no call appended, when
the CRC-32C of the appended bytes is that of zeros (`Real.torn_page_coincidence`). An upper bound
needs the premise that no crash state holds a page whose CRC slot verifies over bytes the write
did not put there.

Scope, stated on the script (`ScriptOk`): no append completes a page, reads lie in the page that
holds the end of the bytes, and a `read_at` reads at least one byte. The flush of full pages and
reads through the page cache are not covered. `try_append` has a clause but is no call of a
script. In scope it always appends: the write buffer holds at least two pages
(`adjusted_capacity`), and less than one is buffered. A sealed handle is read in its last page
too. `Writer::snapshot`'s doc says "Later appends
preserve this view": the appends of the scope keep a sealed handle standing for its bytes
(`appendSealed_spec`, `appends_keep_sealed`). The other writer calls are not stated to keep it.
Not covered either: `Writer::new`, the bounded scan, truncate to other sizes,
try_append_value, append_owned, the other reads, read_range past
`load` on a blob with more pages, read_tail of a blob with pages past those of `load`, the
other methods of `Sealed` and `Replay` (`seek_to_range`, `copy_to_bytes`), what `Sealed::replay`
leaves of the handle, a nonempty `chunk` whenever a byte is buffered, a replay on a healthy run,
the writer's methods on a recovery handle, and the await of a completion handle after later
calls: the clauses of the handle await it right after the call that returned it.

What the reader clauses do not say. Those about `load` take a blob with no page past the pages
of `load c` (`readPast_spec`), or whose whole pages are exactly those pages (`readTail_spec`,
`readTail_healthy`, `readTailPast_spec`). The least blob they leave out has one physical page
more: a torn page that a crash left after them, or a valid page after an invalid one. There
`read_tail` takes the logical end from the last page ("The last page is validated first to
determine the logical end"), and `read_range` validates the pages it reads one by one, so both
can answer with bytes of a page that recovery does not keep: `load` describes none of them.
On a healthy run neither reader crashes (`readRange_healthy`, `readTail_healthy`). A page read
returns the only handle of its allocation (`validate_physical_page` slices the frozen page and
drops it), so its slice cannot abort. `read_tail` slices the last page after `read_range` read
the pages before it, and `read_range` changes no memory that existed before it, so that buffer is
still the only handle of its allocation.

Liveness is stated for a writer with no failed sync (`Unfailed`), which recovery returns and
which every call keeps on a healthy run. `Writer::start_sync`: "A failure of the started sync is
reported by the handle and by the next such call", so a writer whose started sync failed on an
unhealthy run returns that error from the next `wait_for_sync` or `sync`, however healthy that
run is (`Rep` admits it, `Unfailed` does not).
-/

namespace Commonware.Proofs.Interface.Paged

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Interface (call wpv_withV)
open Commonware.Proofs.Metadata.Real (bytesAt)

/-! ## What a caller sees -/

/-- The abstract state of a writer: no field of the Rust value. -/
structure View where
  /-- The blob the writer owns, by which a new run opens it again. -/
  name : BlobName
  /-- The page size of the cache: logical bytes per page. -/
  ps : Nat
  /-- Every byte appended: what `size` reports and reads return. -/
  bytes : Bytes
  /-- A prefix of `bytes` that a crash and the recovery of the next run keep. -/
  synced : Bytes

/-- One public call on a writer. -/
inductive Call where
  | append (data : Array U8)
  | size
  | needsSync
  | read (buf : Array U8) (offset : U64)
  | tryRead (buf : Array U8) (offset : U64)
  | readAt (offset : U64) (len : Usize)
  | sync
  | startSync
  | waitForSync

/-- The view after a call that returns Ok. -/
def View.step (a : View) : Call → View
  | .append data => { a with bytes := a.bytes ++ data }
  | .size => a
  | .needsSync => a
  | .read _ _ => a
  | .tryRead _ _ => a
  | .readAt _ _ => a
  | .sync => { a with synced := a.bytes }
  | .startSync => a
  | .waitForSync => a

/-- The views before each call of a script, and the view at its end. -/
def View.trace (a : View) : List Call → List View
  | [] => [a]
  | c :: p => a :: (a.step c).trace p

/-- The view at the end of a script whose calls all return Ok. -/
def View.final (a : View) : List Call → View
  | [] => a
  | c :: p => (a.step c).final p

theorem View.mem_trace_self (a : View) (p : List Call) : a ∈ a.trace p := by
  cases p <;> simp [View.trace]

theorem View.mem_trace_step {a b : View} {c : Call} {p : List Call}
    (h : b ∈ (a.step c).trace p) : b ∈ a.trace (c :: p) := by
  simp only [View.trace, List.mem_cons]
  exact .inr h

theorem View.name_step (a : View) (c : Call) : (a.step c).name = a.name := by
  cases c <;> rfl

theorem View.ps_step (a : View) (c : Call) : (a.step c).ps = a.ps := by
  cases c <;> rfl

/-- The scope of a script: no append completes a page, every read lies in the page that holds
the end of the bytes, and a `read_at` reads at least one byte. -/
def ScriptOk : View → List Call → Prop
  | _, [] => True
  | a, .append data :: p =>
      a.bytes.size % a.ps + data.size < a.ps ∧ ScriptOk (a.step (.append data)) p
  | a, .size :: p => ScriptOk a p
  | a, .needsSync :: p => ScriptOk a p
  | a, .read buf off :: p =>
      a.bytes.size / a.ps * a.ps ≤ off.toNat ∧ off.toNat + buf.size ≤ a.bytes.size ∧
        ScriptOk a p
  | a, .tryRead buf off :: p =>
      a.bytes.size / a.ps * a.ps ≤ off.toNat ∧ off.toNat + buf.size ≤ a.bytes.size ∧
        ScriptOk a p
  | a, .readAt off len :: p =>
      0 < len.val.toNat ∧ a.bytes.size / a.ps * a.ps ≤ off.toNat ∧
        off.toNat + len.val.toNat ≤ a.bytes.size ∧ ScriptOk a p
  | a, .sync :: p => ScriptOk (a.step .sync) p
  | a, .startSync :: p => ScriptOk a p
  | a, .waitForSync :: p => ScriptOk a p

/-! ## Syncs that `start_sync` started and `wait_for_sync` awaited -/

/-- The view after a call that returns Ok, beside whether a sync that `start_sync` started
covers every byte of the view: `start_sync` starts one, the calls that only read keep it, and
`wait_for_sync` after it makes every byte synced (`Writer::wait_for_sync`: "Wait for any
started sync to complete"). An append ends it, as the sync does not cover the bytes it adds,
and so does `sync`, which syncs every byte itself.

```text
 call          view                                      a started sync covers every byte
 start_sync    as before                                 yes
 wait_for_sync synced := bytes when a started sync       no
               covers every byte, else as before
 append        bytes := bytes ++ data                    no
 sync          synced := bytes                           no
 the others    as before                                 as before
```
-/
def View.stepS : View × Bool → Call → View × Bool
  | (a, _), .append data => (a.step (.append data), false)
  | (a, f), .size => (a, f)
  | (a, f), .needsSync => (a, f)
  | (a, f), .read _ _ => (a, f)
  | (a, f), .tryRead _ _ => (a, f)
  | (a, f), .readAt _ _ => (a, f)
  | (a, _), .sync => (a.step .sync, false)
  | (a, _), .startSync => (a, true)
  | (a, f), .waitForSync => (cond f { a with synced := a.bytes } a, false)

/-- `View.stepS` along a script. -/
def View.finalF : View × Bool → List Call → View × Bool
  | x, [] => x
  | x, c :: p => View.finalF (View.stepS x c) p

/-- The view at the end of a script whose calls all return Ok, counting each sync that
`start_sync` started and `wait_for_sync` awaited: `View.final` with more synced bytes. -/
def View.finalS (a : View) (p : List Call) : View := (View.finalF (a, false) p).1

/-- Two views of the same blob, page size and bytes. -/
def View.SameData (a b : View) : Prop := a.name = b.name ∧ a.ps = b.ps ∧ a.bytes = b.bytes

theorem View.SameData.symm {a b : View} (h : a.SameData b) : b.SameData a :=
  ⟨h.1.symm, h.2.1.symm, h.2.2.symm⟩

theorem View.SameData.step {a b : View} (h : a.SameData b) (c : Call) :
    (a.step c).SameData (b.step c) := by
  obtain ⟨h1, h2, h3⟩ := h
  cases c <;> simp only [View.SameData, View.step] <;> exact ⟨h1, h2, by rw [h3]⟩

theorem View.SameData.final {a b : View} (h : a.SameData b) (p : List Call) :
    (a.final p).SameData (b.final p) := by
  induction p generalizing a b with
  | nil => exact h
  | cons c p ih => exact ih (h.step c)

theorem View.stepS_same (x : View × Bool) (c : Call) :
    (View.stepS x c).1.SameData (x.1.step c) := by
  obtain ⟨a, f⟩ := x
  cases c <;> cases f <;> exact ⟨rfl, rfl, rfl⟩

/-- `View.finalS` differs from `View.final` in the synced bytes only. -/
theorem View.finalF_same (x : View × Bool) (p : List Call) :
    (View.finalF x p).1.SameData (x.1.final p) := by
  induction p generalizing x with
  | nil => exact ⟨rfl, rfl, rfl⟩
  | cons c p ih =>
    obtain ⟨h1, h2, h3⟩ := ih (View.stepS x c)
    obtain ⟨g1, g2, g3⟩ := (View.stepS_same x c).final p
    exact ⟨h1.trans g1, h2.trans g2, h3.trans g3⟩

/-- The scope of a script reads only the bytes and the page size of the view. -/
theorem ScriptOk.congr {a b : View} (h : a.SameData b) {p : List Call} (hp : ScriptOk a p) :
    ScriptOk b p := by
  induction p generalizing a b with
  | nil => trivial
  | cons c p ih =>
    have h2 : a.ps = b.ps := h.2.1
    have h3 : a.bytes = b.bytes := h.2.2
    cases c with
    | append data =>
      obtain ⟨hf, hp'⟩ := hp
      exact ⟨by rw [← h2, ← h3]; exact hf, ih (h.step (.append data)) hp'⟩
    | read buf off =>
      obtain ⟨hlo, hhi, hp'⟩ := hp
      exact ⟨by rw [← h2, ← h3]; exact hlo, by rw [← h3]; exact hhi, ih h hp'⟩
    | tryRead buf off =>
      obtain ⟨hlo, hhi, hp'⟩ := hp
      exact ⟨by rw [← h2, ← h3]; exact hlo, by rw [← h3]; exact hhi, ih h hp'⟩
    | readAt off len =>
      obtain ⟨hl, hlo, hhi, hp'⟩ := hp
      exact ⟨hl, by rw [← h2, ← h3]; exact hlo, by rw [← h3]; exact hhi, ih h hp'⟩
    | sync => exact ih (h.step .sync) hp
    | size => exact ih h hp
    | needsSync => exact ih h hp
    | startSync => exact ih h hp
    | waitForSync => exact ih h hp

/-! ## The sealed read handle -/

/-- What a caller of a sealed read handle sees: no field of the Rust value. -/
structure SealedView where
  /-- The page size of the cache: logical bytes per page. -/
  ps : Nat
  /-- The logical bytes the handle was captured with: what `size` reports and reads return. -/
  bytes : Bytes

/-! ## The replay of a sealed handle -/

/-- What a caller of a replay sees: no field of the Rust value. -/
structure ReplayView where
  /-- The bytes of the sealed handle it replays: what it yields, in order. -/
  bytes : Bytes
  /-- The offset in `bytes` of the next byte it yields. -/
  pos : Nat
  /-- How many bytes from `pos` on it holds: what `bytes::Buf::remaining` returns. -/
  buffered : Nat
  /-- Whether it read up to the end of `bytes`: what `Replay::is_exhausted` returns. -/
  exhausted : Bool

/-! ## The disk side -/

/-- A recovery of disk `d` returns, from the blob `nm` with page size `ps`, bytes that start
with `x`. `load ps c` is what recovery keeps of the physical bytes `c` of a blob. -/
def Keeps (load : Nat → Bytes → Bytes) (nm : BlobName) (ps : Nat) (x : Bytes) (d : Disk) :
    Prop :=
  x.toList <+: (load ps (bytesAt d nm)).toList

/-- `b` is a handle in an idle, fresh world `w` with a well formed disk on the blob `nm`, whose
open is alive (lease `held`), whose durable bytes are `c`, nothing logged, and `size` is their
length: what `Storage::open` returns in a new run.

Every handle a caller holds is alive: "A blob represents one open" (`Blob`, runtime/src/lib.rs),
and that open ends only when the blob is dropped. -/
structure Fresh (nm : BlobName) (c : Bytes) (b : Blob) (size : U64) (w : World) : Prop where
  idle : w.pending = []
  fresh : w.Fresh
  wf : w.disk.WellFormed
  file : ∃ f : File, w.disk.handle? b.id = some f ∧ f.lease = .held ∧ f.name = some nm ∧
    f.link = .settled ∧ f.tentative = false ∧ f.log = [] ∧ f.durable = c
  size : size.toNat = c.size

/-- What a call that returns `Result` can leave: Ok satisfies `ok`. Err (the handle is
dropped) and a crash leave every crash state in `I`. Never a panic, never divergence. -/
def resultPost {α : Type} (ok : α → World → Prop) (I : Disk → Prop) : Post (RRes α) where
  ok r w' :=
    match r with
    | .Ok x => ok x w'
    | .Err _ => CrashSafe I w'
  panic := False
  crash w' := CrashSafe I w'
  div := False

/-- What a call returns on a healthy run: Ok with a value that meets `ok`. Never an error, a
panic, a crash or divergence. -/
def okWith {α : Type} (ok : α → World → Prop) : Post (RRes α) where
  ok r w' := ∃ x, r = .Ok x ∧ ok x w'

/-- What awaiting the completion handle of a sync may leave, for a writer of view `a`: Ok makes
every byte of `a` durable, so every crash state recovers bytes that start with them. An error
and a crash keep the synced bytes. Never a panic, never divergence. Each part speaks of a world
whose disk is well formed, as is every world a run reaches from one. -/
def awaitPost (load : Nat → Bytes → Bytes) (a : View) : Post (RRes Unit) where
  ok r w' := w'.disk.WellFormed → CrashSafe (Keeps load a.name a.ps a.synced) w' ∧
    (r = .Ok () → CrashSafe (Keeps load a.name a.ps a.bytes) w')
  panic := False
  crash w' := w'.disk.WellFormed → CrashSafe (Keeps load a.name a.ps a.synced) w'
  div := False

/-! ## The public functions -/

/-- The public functions the interface states, at the Rust types of the model storage. -/
structure Ops where
  /-- `Recovery::open`. -/
  «open» : Blob → U64 → Usize → cache.CacheRef → M (Future (RRes (Writer Blob Recovering)))
  /-- `Writer::recoverable_prefix_len` on a recovery handle. -/
  scan : Writer Blob Recovering → U64 → core.num.nonzero.NonZero Usize →
    commonware_runtime.ReadOptions → M (Future (RRes U64))
  /-- `Recovery::truncate`. -/
  truncate : Writer Blob Recovering → U64 → M (Future (RRes (Writer Blob Recovering)))
  /-- `From<Recovery> for Writer`. -/
  into : Writer Blob Recovering → M (Writer Blob Append)
  /-- `Writer::append`. -/
  append : Writer Blob Append → Array U8 → M (Future (RRes (Writer Blob Append × U64)))
  /-- `Writer::try_append`. -/
  tryAppend : Writer Blob Append → Array U8 → M (Option U64 × Writer Blob Append)
  /-- `Writer::needs_sync`. -/
  needsSync : Writer Blob Append → M Bool
  /-- `Writer::size`. -/
  size : Writer Blob Append → M U64
  /-- `Writer::read_into`. -/
  readInto : Writer Blob Append → Array U8 → U64 → M (Future (RRes Unit × Array U8))
  /-- `Writer::try_read_sync_into`. -/
  tryRead : Writer Blob Append → Array U8 → U64 → M (Bool × Array U8)
  /-- `Writer::read_at`. -/
  readAt : Writer Blob Append → U64 → Usize →
    M (Future (RRes commonware_runtime.iobuf.bufs.IoBufs))
  /-- `Writer::read_up_to`, with a buffer argument of the type it converts to. -/
  readUpTo : Writer Blob Append → U64 → Usize → commonware_runtime.iobuf.buf.IoBufMut →
    M (Future (RRes (commonware_runtime.iobuf.buf.IoBufMut × Usize)))
  /-- `Writer::sync`. -/
  sync : Writer Blob Append → M (Future (RRes (Writer Blob Append)))
  /-- `Writer::start_sync`. -/
  startSync : Writer Blob Append →
    M (Future (RRes (Writer Blob Append × commonware_runtime.utils.handle.Handle Unit)))
  /-- `Writer::wait_for_sync`. -/
  waitForSync : Writer Blob Append → M (Future (RRes (Writer Blob Append)))
  /-- `CacheRef::page_size`. -/
  pageSize : cache.CacheRef → M (core.num.nonzero.NonZero U16)
  /-- `CacheRef::new`. -/
  newCache : core.num.nonzero.NonZero U16 → core.num.nonzero.NonZero Usize → M cache.CacheRef
  /-- `Writer::try_snapshot`. -/
  trySnapshot : Writer Blob Append → M (Option (sealed.Sealed Blob))
  /-- `Writer::snapshot`. -/
  snapshot : Writer Blob Append → M (Future (RRes (Writer Blob Append × sealed.Sealed Blob)))
  /-- `Writer::seal`. -/
  «seal» : Writer Blob Append →
    M (Future (RRes (sealed.Sealed Blob × commonware_runtime.utils.handle.Handle Unit)))
  /-- `Sealed::size`. -/
  sealedSize : sealed.Sealed Blob → M U64
  /-- `Sealed::read_into`. -/
  sealedReadInto : sealed.Sealed Blob → Array U8 → U64 → M (Future (RRes Unit × Array U8))
  /-- `Sealed::try_read_sync_into`. -/
  sealedTryRead : sealed.Sealed Blob → Array U8 → U64 → M (Bool × Array U8)
  /-- `Sealed::read_at`. -/
  sealedReadAt : sealed.Sealed Blob → U64 → Usize →
    M (Future (RRes commonware_runtime.iobuf.bufs.IoBufs))
  /-- `Sealed::read_up_to`, with a buffer argument of the type it converts to. -/
  sealedReadUpTo : sealed.Sealed Blob → U64 → Usize → commonware_runtime.iobuf.buf.IoBufMut →
    M (Future (RRes (commonware_runtime.iobuf.buf.IoBufMut × Usize)))
  /-- `Sealed::replay`. -/
  sealedReplay : sealed.Sealed Blob → core.num.nonzero.NonZero Usize →
    commonware_runtime.ReadOptions → M (RRes (read.Replay Blob))
  /-- `Replay::seek_to`. -/
  replaySeek : read.Replay Blob → U64 → M (RRes Unit × read.Replay Blob)
  /-- `Replay::ensure`. -/
  replayEnsure : read.Replay Blob → Usize → M (Future (RRes Bool × read.Replay Blob))
  /-- `Replay::blob_size`. -/
  replayBlobSize : read.Replay Blob → M U64
  /-- `Replay::is_exhausted`. -/
  replayIsExhausted : read.Replay Blob → M Bool
  /-- `bytes::Buf::remaining` of a replay. -/
  replayRemaining : read.Replay Blob → M Usize
  /-- `bytes::Buf::chunk` of a replay. -/
  replayChunk : read.Replay Blob → M (Array U8)
  /-- `bytes::Buf::advance` of a replay. -/
  replayAdvance : read.Replay Blob → Usize → M (Unit × read.Replay Blob)
  /-- `Writer::read_range`, which reads a blob and takes no writer. -/
  readRange : Blob → core.num.nonzero.NonZero U16 → U64 → Usize →
    commonware_runtime.ReadOptions → M (Future (RRes commonware_runtime.iobuf.bufs.IoBufs))
  /-- `Writer::read_tail`, which reads a blob and takes no writer. -/
  readTail : Blob → U64 → core.num.nonzero.NonZero U16 → Usize →
    commonware_runtime.ReadOptions →
    M (Future (RRes (U64 × commonware_runtime.iobuf.bufs.IoBufs)))

/-! ## Clients of the public functions -/

/-- A client that runs a script on a writer: each call starts where the previous one returned,
and the first error ends the script. The handles `start_sync` returns stay with the caller. -/
def Spec.runScript (ops : Ops) : List Call → Writer Blob Append → M (RRes (Writer Blob Append))
  | [], s => pure (.Ok s)
  | .append data :: p, s => call (ops.append s data) >>= fun r =>
      match r with
      | .Ok x => runScript ops p x.1
      | .Err e => pure (.Err e)
  | .size :: p, s => ops.size s >>= fun _ => runScript ops p s
  | .needsSync :: p, s => ops.needsSync s >>= fun _ => runScript ops p s
  | .read buf off :: p, s => call (ops.readInto s buf off) >>= fun _ => runScript ops p s
  | .tryRead buf off :: p, s => ops.tryRead s buf off >>= fun _ => runScript ops p s
  | .readAt off len :: p, s => call (ops.readAt s off len) >>= fun _ => runScript ops p s
  | .sync :: p, s => call (ops.sync s) >>= fun r =>
      match r with
      | .Ok s' => runScript ops p s'
      | .Err e => pure (.Err e)
  | .startSync :: p, s => call (ops.startSync s) >>= fun r =>
      match r with
      | .Ok x => runScript ops p x.1
      | .Err e => pure (.Err e)
  | .waitForSync :: p, s => call (ops.waitForSync s) >>= fun r =>
      match r with
      | .Ok s' => runScript ops p s'
      | .Err e => pure (.Err e)

/-- The recovery calls of a run as one client of the public functions: `Recovery::open`,
`recoverable_prefix_len` from 0, `Recovery::truncate` to its result and `From<Recovery>`, each
from where the previous one returned Ok. The first error ends it: after an error of the scan the
client returns without dropping the recovery handle. -/
def Spec.recoverRun (ops : Ops) (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions) :
    M (RRes (Writer Blob Append)) :=
  call (ops.open b size cap cr) >>= fun r =>
    match r with
    | .Err e => pure (.Err e)
    | .Ok r => call (ops.scan r 0 buf o) >>= fun n =>
      match n with
      | .Err e => pure (.Err e)
      | .Ok k => call (ops.truncate r k) >>= fun t =>
        match t with
        | .Err e => pure (.Err e)
        | .Ok r' => ops.into r' >>= fun s => pure (.Ok s)

/-- A client that starts a sync and awaits the completion handle it returns: `Writer::start_sync`,
then on Ok the await of the handle. The writer start_sync returns stays with the caller. -/
def Spec.startAwait (ops : Ops) (s : Writer Blob Append) : M (RRes Unit) :=
  call (ops.startSync s) >>= fun r =>
    match r with
    | .Ok x => commonware_runtime.utils.handle.Handle.await x.2
    | .Err e => pure (.Err e)

/-- A client that seals the writer and awaits the completion handle it returns: `Writer::seal`,
then on Ok the await of the handle. The sealed handle stays with the caller. -/
def Spec.sealAwait (ops : Ops) (s : Writer Blob Append) : M (RRes Unit) :=
  call (ops.«seal» s) >>= fun r =>
    match r with
    | .Ok x => commonware_runtime.utils.handle.Handle.await x.2
    | .Err e => pure (.Err e)

/-- A client that reads up to `len` bytes at `off` of a writer into a new buffer:
`IoBufMut::with_capacity n`, then `Writer::read_up_to` with it. -/
def Spec.readUpToNew (ops : Ops) (s : Writer Blob Append) (off : U64) (len n : Usize) :
    M (RRes (commonware_runtime.iobuf.buf.IoBufMut × Usize)) :=
  commonware_runtime.iobuf.buf.IoBufMut.with_capacity n >>= fun b =>
    call (ops.readUpTo s off len b)

/-- A client that reads up to `len` bytes at `off` of a sealed handle into a new buffer:
`IoBufMut::with_capacity n`, then `Sealed::read_up_to` with it. -/
def Spec.sealedReadUpToNew (ops : Ops) (x : sealed.Sealed Blob) (off : U64) (len n : Usize) :
    M (RRes (commonware_runtime.iobuf.buf.IoBufMut × Usize)) :=
  commonware_runtime.iobuf.buf.IoBufMut.with_capacity n >>= fun b =>
    call (ops.sealedReadUpTo x off len b)

/-- What a read of up to `len` bytes at `off` of the bytes `A` returns: "Reads up to `len`
bytes starting at `offset`, but only as many as are available. ... A zero-length read returns
`Ok((bufs, 0))` at any offset. Otherwise returns an error if no bytes are available at the
given offset." No byte asked, or a byte available: Ok with a buffer that holds the bytes of `A`
from `off` on, as many as are available (`min (|A| - off) len`), and their count. A byte asked
and none available: Err `BlobInsufficientLength`. -/
def UpTo (A : Bytes) (off : U64) (len : Usize)
    (r : RRes (commonware_runtime.iobuf.buf.IoBufMut × Usize)) (w : World) : Prop :=
  ((len.val.toNat = 0 ∨ off.toNat < A.size) → ∃ b k, r = .Ok (b, k) ∧
    k.val.toNat = min (A.size - off.toNat) len.val.toNat ∧
    Buf.HoldsMut b (A.extract off.toNat (off.toNat + k.val.toNat)) w) ∧
  (0 < len.val.toNat → A.size ≤ off.toNat → r = .Err .BlobInsufficientLength)

/-- Every crash state of `w` shows at most `B` bytes under `nm`: a bound on the length of the
blob, which `Storage::open` of a new run returns. -/
def ShowsAtMost (nm : BlobName) (B : Nat) (w : World) : Prop :=
  ∀ d, crashStates w d → (bytesAt d nm).size ≤ B

/-! ## The clauses -/

/--
What a caller of the paged writer with public functions `ops` may rely on. Every field after
the first ten is a clause: about a public function, the cache premise, the length of the blob or
a healthy run.

- `Rep a s w`: writer `s` in world `w` stands for view `a`. Opaque to every statement.
- `Opened nm ps c r w`: `r` is a recovery handle that `Recovery::open` returned on the blob `nm`
  whose durable bytes were `c`, with page size `ps`.
- `Trimmed a r w`: `r` is a recovery handle that `Recovery::truncate` returned, standing for `a`.
- `load ps c`: the bytes recovery keeps of the physical bytes `c`. Pinned by `scan_spec` and
  `truncate_spec`, and observable through `size` and `read_into`.
- `CacheOk cr w`: the page cache `cr` can hand out an id in `w`: a premise about the world
  that the caller's cache meets. The cache `CacheRef::new` returns meets it (`newCache_spec`).
- `SRep v x w`: the sealed read handle `x` in world `w` stands for `v`. Opaque to every
  statement.
- `Both a s v x w`: the caller holds the writer `s`, which stands for `a`, and the sealed read
  handle `x`, which stands for `v`, apart from each other. Opaque to every statement.
- `Started a s w`: the writer `s` stands for `a`, and a sync it started covers every byte of
  `a`: what `start_sync` returns. Opaque to every statement.
- `Unfailed a s w`: the writer `s` stands for `a`, no sync it started has failed, and no other
  handle shares its blob: what recovery returns, and what each call of a script keeps on a
  healthy run. Opaque to every statement.
- `RRep q r w`: the replay `r` in world `w` stands for `q`. Opaque to every statement.
-/
structure Spec (ops : Ops) where
  Rep : View → Writer Blob Append → World → Prop
  Opened : BlobName → Nat → Bytes → Writer Blob Recovering → World → Prop
  Trimmed : View → Writer Blob Recovering → World → Prop
  load : Nat → Bytes → Bytes
  CacheOk : cache.CacheRef → World → Prop
  SRep : SealedView → sealed.Sealed Blob → World → Prop
  Both : View → Writer Blob Append → SealedView → sealed.Sealed Blob → World → Prop
  Started : View → Writer Blob Append → World → Prop
  Unfailed : View → Writer Blob Append → World → Prop
  RRep : ReplayView → read.Replay Blob → World → Prop
  /-- A writer has a positive page size, its synced bytes start its bytes, its world is tame
  and every crash state recovers bytes that start with the synced bytes. -/
  rep_safe : ∀ a s w, Rep a s w → 0 < a.ps ∧ a.synced.toList <+: a.bytes.toList ∧
    SafeAt (Keeps load a.name a.ps a.synced) w
  /-- `Recovery::open`: "Trims any invalid tail so the blob ends at a checksum-validated page."
  "All previous writers and disk-backed readers must close before recovery opens": an idle
  world. "Before appending, the tail-page contents must be durable: either pass a blob with
  no writes since it was opened": nothing logged. -/
  open_spec : ∀ nm c b size w cap cr (p : core.num.nonzero.NonZero U16),
    Fresh nm c b size w → CacheOk cr w → ops.pageSize cr = pure p →
    cap.val.toNat + p.val.toNat ≤ 2 ^ 64 →
    c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax →
    wpv (SafeAt (Keeps load nm p.val.toNat (load p.val.toNat c))) (call (ops.open b size cap cr))
      (resultPost (fun r w' => Opened nm p.val.toNat c r w')
        (Keeps load nm p.val.toNat (load p.val.toNat c))) w
  /-- `Writer::recoverable_prefix_len` from 0: "Length of the longest contiguous prefix of
  well-formed pages on the blob." It borrows the handle, which stays usable on every return. -/
  scan_spec : ∀ nm ps c r w buf o, Opened nm ps c r w →
    wpv (SafeAt (Keeps load nm ps (load ps c))) (call (ops.scan r 0 buf o))
      { ok := fun n w' => Opened nm ps c r w' ∧ ∀ k, n = .Ok k → k.toNat = (load ps c).size
        crash := CrashSafe (Keeps load nm ps (load ps c)) } w
  /-- `Recovery::truncate` to the scanned length: "Durably retain at most `size` logical
  bytes." -/
  truncate_spec : ∀ nm ps c r w k, Opened nm ps c r w → k.toNat = (load ps c).size →
    wpv (SafeAt (Keeps load nm ps (load ps c))) (call (ops.truncate r k))
      (resultPost (fun r' w' => Trimmed ⟨nm, ps, load ps c, load ps c⟩ r' w')
        (Keeps load nm ps (load ps c))) w
  /-- `From<Recovery> for Writer`: "Convert recovery into a live writer without flushing or
  syncing. Truncation is already durable." -/
  into_spec : ∀ a r w, Trimmed a r w → ∃ s, ops.into r = pure s ∧ Unfailed a s w
  /-- `Writer::append` of data that completes no page: "Append all bytes in `buf` to the tip of
  the blob, returning the logical offset at which the first byte was written." -/
  append_spec : ∀ a s w data, Rep a s w → a.bytes.size % a.ps + data.size < a.ps →
    wpv (SafeAt (Keeps load a.name a.ps a.synced)) (call (ops.append s data))
      { ok := fun r w' => ∃ s' v, r = .Ok (s', v) ∧ v.toNat = a.bytes.size ∧
          Rep (a.step (.append data)) s' w' } w
  /-- `Writer::try_append` of data that completes no page: "Append `buf` to the write buffer if
  it fits. Returns its logical offset on success. Returns `None` without changing the writer
  when there is insufficient buffer space. Performs no I/O and does not make the append
  durable." Data that completes no page fits: the write buffer holds at least two pages
  (`adjusted_capacity`: "the buffer can hold at least one full page of new data"), so the
  answer is Some. No I/O: the disk and the requests in flight are as before. -/
  tryAppend_spec : ∀ a s w data, Rep a s w → a.bytes.size % a.ps + data.size < a.ps →
    wpv (SafeAt (Keeps load a.name a.ps a.synced)) (ops.tryAppend s data)
      { ok := fun r w' => (∃ v : U64, r.1 = some v ∧ v.toNat = a.bytes.size ∧
            Rep { a with bytes := a.bytes ++ data } r.2 w') ∧
          w'.disk = w.disk ∧ w'.pending = w.pending } w
  /-- `Writer::size`: "Returns the size of the blob", the number of logical bytes, buffered
  ones included. -/
  size_spec : ∀ a s w, Rep a s w → ∃ v, ops.size s = pure v ∧ v.toNat = a.bytes.size
  /-- `Writer::needs_sync`: "Whether [Self::sync] would write buffered bytes, sync the blob, or
  observe a started sync." When it answers no, sync has nothing to do: every byte is durable, and
  the writer stands for the view with all its bytes synced. -/
  needsSync_spec : ∀ a s w, Rep a s w → ∃ b, ops.needsSync s = pure b ∧
    (b = false → Rep { a with synced := a.bytes } s w)
  /-- `Writer::read_into` of a range in the page that holds the end of the bytes, or of an empty
  buffer at any offset: "Reads bytes starting at `offset` into `buf`. An empty `buf` succeeds at
  any offset." The crash part holds in every visited world whose disk is well formed. -/
  read_spec : ∀ a s w buf off, Rep a s w →
    (buf.size = 0 ∨ a.bytes.size / a.ps * a.ps ≤ off.toNat ∧
      off.toNat + buf.size ≤ a.bytes.size) →
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps load a.name a.ps a.synced) v)
      (call (ops.readInto s buf off))
      { ok := fun r w' => r = (.Ok (), a.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          Rep a s w' } w
  /-- `Writer::try_read_sync_into` of a range in the page that holds the end of the bytes, or of
  an empty buffer at any offset: "Read into `buf` if it can be done synchronously without I/O.
  Returns `true` only if all `buf.len()` bytes were satisfied from the page cache and/or the
  in-memory tail." There it returns true with the bytes of the range and performs no I/O: the
  disk and the requests in flight are as before. The crash part holds in every visited world
  whose disk is well formed. -/
  tryRead_spec : ∀ a s w buf off, Rep a s w →
    (buf.size = 0 ∨ a.bytes.size / a.ps * a.ps ≤ off.toNat ∧
      off.toNat + buf.size ≤ a.bytes.size) →
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps load a.name a.ps a.synced) v)
      (ops.tryRead s buf off)
      { ok := fun r w' => r = (true, a.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          Rep a s w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w
  /-- `Writer::read_at` of a range in the page that holds the end of the bytes, or of no byte at
  any offset: "Read exactly `len` immutable bytes starting at `offset`. A zero-length read
  succeeds at any offset." Ok with a buffer list that holds the bytes of the range:
  `IoBufs::coalesce` of it, then `AsRef<[u8]>`, returns them (`Buf.Holds`), none for no byte.
  The crash part holds in every visited world whose disk is well formed. -/
  readAt_spec : ∀ a s w off len, Rep a s w →
    (len.val.toNat = 0 ∨ a.bytes.size / a.ps * a.ps ≤ off.toNat ∧
      off.toNat + len.val.toNat ≤ a.bytes.size) →
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps load a.name a.ps a.synced) v)
      (call (ops.readAt s off len))
      { ok := fun r w' => (∃ bs, r = .Ok bs ∧
          Buf.Holds bs (a.bytes.extract off.toNat (off.toNat + len.val.toNat)) w') ∧
          Rep a s w' } w
  /-- `Writer::read_up_to` into a new buffer with room for the bytes available, of no byte at
  any offset, or from an offset in or past the page that holds the end of the bytes: "Reads up
  to `len` bytes starting at `offset`, but only as many as are available." It returns what
  `UpTo` says, the writer still stands for its view, and the crash part holds in every visited
  world whose disk is well formed. The buffer is `IoBufMut::with_capacity n`, which panics past
  `isize::MAX` (`n < 2 ^ 63`). -/
  readUpTo_spec : ∀ a s w off len n, Rep a s w →
    (len.val.toNat = 0 ∨ a.bytes.size / a.ps * a.ps ≤ off.toNat) →
    min (a.bytes.size - off.toNat) len.val.toNat ≤ n.val.toNat → n.val.toNat < 2 ^ 63 →
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps load a.name a.ps a.synced) v)
      (Spec.readUpToNew ops s off len n)
      { ok := fun r w' => UpTo a.bytes off len r w' ∧ Rep a s w' } w
  /-- `Writer::read_up_to` into a new buffer with less room than the bytes available, at any
  offset: "Panics if `bufs` has less capacity than the number of bytes read, the smaller of
  `len` and the bytes available at `offset`." A panic, nothing else. -/
  readUpToSmall_spec : ∀ a s w off len n, Rep a s w →
    n.val.toNat < min (a.bytes.size - off.toNat) len.val.toNat →
    wp (Spec.readUpToNew ops s off len n) { ok := fun _ _ => False, panic := True } w
  /-- `Writer::sync`: "Flushes buffered data and makes all pending mutations durable." Then
  `needs_sync` ("Whether [Self::sync] would write buffered bytes, sync the blob, or observe a
  started sync") answers no. -/
  sync_spec : ∀ a s w, Rep a s w →
    wpv (SafeAt (Keeps load a.name a.ps a.synced)) (call (ops.sync s))
      (resultPost (fun s' w' => Rep (a.step .sync) s' w' ∧ ops.needsSync s' = pure false)
        (Keeps load a.name a.ps a.synced)) w
  /-- `Writer::start_sync`: "Flushes buffered data and begins making all pending mutations
  durable, returning a completion handle." The synced bytes are kept, and the started sync
  covers every byte (`Started`). -/
  startSync_spec : ∀ a s w, Rep a s w →
    wpv (SafeAt (Keeps load a.name a.ps a.synced)) (call (ops.startSync s))
      (resultPost (fun x w' => Started a x.1 w') (Keeps load a.name a.ps a.synced)) w
  /-- A writer whose started sync covers its bytes stands for its view. -/
  started_rep : ∀ a s w, Started a s w → Rep a s w
  /-- A writer whose started sync covers its bytes still does in a later world where it stands
  for the same view: the calls that only read return the writer value they were given, and what
  it started is a fact of that value. -/
  started_keep : ∀ a s w w', Started a s w → Rep a s w' → Started a s w'
  /-- `Writer::start_sync`, then the await of the handle it returns: "Awaiting the returned
  [Handle] waits for the same durability guarantee as [Self::sync] for the state flushed by this
  call." Ok of the await: every byte is durable. An error of either call and a crash keep the
  synced bytes. The least error: the started sync fails, and the await returns its error. Never a
  panic, never divergence. -/
  startSyncAwait_spec : ∀ a s w, Rep a s w → wp (Spec.startAwait ops s) (awaitPost load a) w
  /-- `Writer::wait_for_sync` after `start_sync`: "Wait for any started sync to complete without
  starting a new sync." Ok: the started sync completed, and it covered every byte
  (`Writer::start_sync`: "Awaiting the returned [Handle] waits for the same durability guarantee
  as [Self::sync] for the state flushed by this call"), so every byte is durable. -/
  waitStarted_spec : ∀ a s w, Started a s w →
    wpv (SafeAt (Keeps load a.name a.ps a.synced)) (call (ops.waitForSync s))
      (resultPost (fun s' w' => Rep { a with synced := a.bytes } s' w')
        (Keeps load a.name a.ps a.synced)) w
  /-- `Writer::wait_for_sync`: "Wait for any started sync to complete without starting a new
  sync." The synced bytes are kept. -/
  waitForSync_spec : ∀ a s w, Rep a s w →
    wpv (SafeAt (Keeps load a.name a.ps a.synced)) (call (ops.waitForSync s))
      (resultPost (fun s' w' => Rep a s' w') (Keeps load a.name a.ps a.synced)) w
  /-- `Writer::try_snapshot`: "Capture an immutable Sealed view of the logical bytes without
  writing to the blob. ... It returns the same view when every full page is already in the
  blob". A writer of the interface holds no full page that is not written: Some handle that
  stands for the bytes, held apart from the writer, which is kept. No I/O: the disk and the
  requests in flight are as before. A crash (the abort of a reference count past `isize::MAX`)
  changes no crash state. -/
  trySnapshot_spec : ∀ a s w, Rep a s w →
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps load a.name a.ps a.synced) v)
      (ops.trySnapshot s)
      { ok := fun r w' => (∃ x, r = some x ∧ Both a s ⟨a.ps, a.bytes⟩ x w') ∧
          w'.disk = w.disk ∧ w'.pending = w.pending
        crash := CrashSafe (Keeps load a.name a.ps a.synced) } w
  /-- `Writer::snapshot`: "Capture an immutable Sealed view of the logical bytes. Buffered full
  pages are written to the blob, and the partial page is copied into the view. Neither is made
  durable." A writer of the interface buffers no full page, so nothing is written: Ok with the
  writer, which stands for the same view, and a handle that stands for the bytes, held apart
  from each other. No I/O: the disk and the requests in flight are as before. Err: never. -/
  snapshot_spec : ∀ a s w, Rep a s w →
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps load a.name a.ps a.synced) v)
      (call (ops.snapshot s))
      { ok := fun r w' => (∃ s' x, r = .Ok (s', x) ∧ Both a s' ⟨a.ps, a.bytes⟩ x w') ∧
          w'.disk = w.disk ∧ w'.pending = w.pending
        crash := CrashSafe (Keeps load a.name a.ps a.synced) } w
  /-- A writer and a sealed handle held apart: each stands for its view. -/
  both_rep : ∀ a s v x w, Both a s v x w → Rep a s w ∧ SRep v x w
  /-- `Writer::append` of data that completes no page, next to a sealed handle the caller holds
  apart from the writer: `Writer::snapshot`'s "Later appends preserve this view, including its
  frozen partial page." As `append_spec`, and the handle still stands for its bytes, apart from
  the writer the append returns. -/
  appendSealed_spec : ∀ a s v x w data, Both a s v x w → a.bytes.size % a.ps + data.size < a.ps →
    wpv (SafeAt (Keeps load a.name a.ps a.synced)) (call (ops.append s data))
      { ok := fun r w' => ∃ s' n, r = .Ok (s', n) ∧ n.toNat = a.bytes.size ∧
          Both (a.step (.append data)) s' v x w' } w
  /-- `Writer::seal`: "Consume the write handle, flushing buffered bytes and beginning a sync of
  the blob. Returns an immutable Sealed read handle plus a completion handle for the started sync.
  Reads through the Sealed handle observe flushed bytes immediately." Ok: a handle that stands for
  the bytes. Err (the writer was dropped), a crash, and every visited world whose disk is well
  formed: every crash state recovers bytes that start with the synced bytes. Never a panic, never
  divergence. "Durability isn't guaranteed until the sync handle completes": the await of the
  completion handle is `sealAwait_spec`. -/
  seal_spec : ∀ a s w, Rep a s w →
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps load a.name a.ps a.synced) v)
      (call (ops.«seal» s))
      (resultPost (fun r w' => SRep ⟨a.ps, a.bytes⟩ r.1 w') (Keeps load a.name a.ps a.synced)) w
  /-- `Writer::seal`, then the await of the handle it returns: "Durability isn't guaranteed until
  the sync handle completes." Ok of the await: every byte is durable. An error of either call and
  a crash keep the synced bytes. The least error: the started sync fails, and the await returns
  its error. Never a panic, never divergence. -/
  sealAwait_spec : ∀ a s w, Rep a s w → wp (Spec.sealAwait ops s) (awaitPost load a) w
  /-- `Sealed::size`: "Returns the size of the blob", the number of bytes of the handle. -/
  sealedSize_spec : ∀ v x w, SRep v x w →
    ∃ n, ops.sealedSize x = pure n ∧ n.toNat = v.bytes.size
  /-- `Sealed::read_into` of a range in the page that holds the end of the bytes, or of an empty
  buffer at any offset: "Reads bytes starting at `offset` into `buf`. An empty `buf` succeeds at
  any offset." No I/O: whatever held of every crash state before the call holds at every world
  it visits whose disk is well formed. -/
  sealedRead_spec : ∀ v x w buf off (I : Disk → Prop), SRep v x w →
    (buf.size = 0 ∨ v.bytes.size / v.ps * v.ps ≤ off.toNat ∧
      off.toNat + buf.size ≤ v.bytes.size) →
    CrashSafe I w →
    wpv (fun u => u.disk.WellFormed → CrashSafe I u) (call (ops.sealedReadInto x buf off))
      { ok := fun r w' => r = (.Ok (), v.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          SRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w
  /-- `Sealed::try_read_sync_into` of a range in the page that holds the end of the bytes, or of
  an empty buffer at any offset: "Read into `buf` if it can be done synchronously without I/O."
  There it returns true with the bytes of the range. No I/O, as `sealedRead_spec`. -/
  sealedTryRead_spec : ∀ v x w buf off (I : Disk → Prop), SRep v x w →
    (buf.size = 0 ∨ v.bytes.size / v.ps * v.ps ≤ off.toNat ∧
      off.toNat + buf.size ≤ v.bytes.size) →
    CrashSafe I w →
    wpv (fun u => u.disk.WellFormed → CrashSafe I u) (ops.sealedTryRead x buf off)
      { ok := fun r w' => r = (true, v.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          SRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w
  /-- `Sealed::read_at` of a range in the page that holds the end of the bytes, or of no byte at
  any offset: "Read exactly `len` immutable bytes starting at `offset`. A zero-length read
  succeeds at any offset." Ok with a buffer list that holds the bytes of the range
  (`Buf.Holds`), none for no byte. No I/O, as `sealedRead_spec`. -/
  sealedReadAt_spec : ∀ v x w off len (I : Disk → Prop), SRep v x w →
    (len.val.toNat = 0 ∨ v.bytes.size / v.ps * v.ps ≤ off.toNat ∧
      off.toNat + len.val.toNat ≤ v.bytes.size) →
    CrashSafe I w →
    wpv (fun u => u.disk.WellFormed → CrashSafe I u) (call (ops.sealedReadAt x off len))
      { ok := fun r w' => (∃ bs, r = .Ok bs ∧
          Buf.Holds bs (v.bytes.extract off.toNat (off.toNat + len.val.toNat)) w') ∧
          SRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w
  /-- `Sealed::read_at` of a range that is not empty and ends past the bytes: `View::checked_end`
  fails it before any buffer or read, with `BlobInsufficientLength`, or `OffsetOverflow` when the
  end overflows `u64`. The world is as before. Never a panic, a crash or divergence. The
  handle `try_snapshot` returns after the example's recovery (`Witnessed`) holds no byte, so every
  nonempty range of it meets the premises. -/
  sealedReadAtPast_spec : ∀ v x w off len, SRep v x w → 0 < len.val.toNat →
    v.bytes.size < off.toNat + len.val.toNat →
    wp (call (ops.sealedReadAt x off len))
      { ok := fun r w' => w' = w ∧ r = .Err (if off.toNat + len.val.toNat < 2 ^ 64 then
          .BlobInsufficientLength else .OffsetOverflow) } w
  /-- `Sealed::read_up_to` into a new buffer with room for the bytes available, of no byte at
  any offset, or from an offset in or past the page that holds the end of the bytes: what
  `UpTo` says, as `readUpTo_spec`. No I/O, as `sealedRead_spec`. -/
  sealedReadUpTo_spec : ∀ v x w off len n (I : Disk → Prop), SRep v x w →
    (len.val.toNat = 0 ∨ v.bytes.size / v.ps * v.ps ≤ off.toNat) →
    min (v.bytes.size - off.toNat) len.val.toNat ≤ n.val.toNat → n.val.toNat < 2 ^ 63 →
    CrashSafe I w →
    wpv (fun u => u.disk.WellFormed → CrashSafe I u) (Spec.sealedReadUpToNew ops x off len n)
      { ok := fun r w' => UpTo v.bytes off len r w' ∧ SRep v x w' ∧ w'.disk = w.disk ∧
          w'.pending = w.pending } w
  /-- `Sealed::read_up_to` into a new buffer with less room than the bytes available, at any
  offset: a panic, nothing else, as `readUpToSmall_spec`. -/
  sealedReadUpToSmall_spec : ∀ v x w off len n, SRep v x w →
    n.val.toNat < min (v.bytes.size - off.toNat) len.val.toNat →
    wp (Spec.sealedReadUpToNew ops x off len n) { ok := fun _ _ => False, panic := True } w
  /-- A replay stands for the bytes of its view from its position on: it buffers no byte past
  the end, and an exhausted one buffers all that is left (`Replay::is_exhausted`: "When
  exhausted, the buffer may still contain data that hasn't been consumed"). -/
  rrep_safe : ∀ q r w, RRep q r w → q.pos + q.buffered ≤ q.bytes.size ∧
    (q.exhausted = true → q.pos + q.buffered = q.bytes.size)
  /-- `Sealed::replay`: "Returns a [Replay] for sequentially reading all logical bytes of the
  sealed view." Ok: a replay of the bytes of the handle at position 0, nothing buffered, not
  exhausted.

  Premises: the handle stands for its bytes, and the disk is well formed (every world a run
  reaches has one).

  Outcomes: Ok as above when the stored pages fit `u64`: one page per `ps` bytes and one for a
  partial page, `ps + 12` physical bytes each (`CHECKSUM_SIZE`). Otherwise Err
  `OffsetOverflow`: its least member is a handle whose stored pages do not fit. No I/O: the disk
  and the requests in flight are as they were, also at a crash (the abort of a reference count
  past `isize::MAX`). Never a panic or divergence. What the call leaves of the handle is not
  stated. -/
  sealedReplay_spec : ∀ v x w bs o, SRep v x w → w.disk.WellFormed →
    wp (ops.sealedReplay x bs o)
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧
          ((v.ps + 12) * ((v.bytes.size + v.ps - 1) / v.ps) < 2 ^ 64 →
            ∃ y, r = .Ok y ∧ RRep ⟨v.bytes, 0, 0, false⟩ y w') ∧
          (2 ^ 64 ≤ (v.ps + 12) * ((v.bytes.size + v.ps - 1) / v.ps) →
            r = .Err .OffsetOverflow)
        crash := fun w' => w'.disk = w.disk ∧ w'.pending = w.pending } w
  /-- `Replay::seek_to`: "Seeks to `offset` in the blob and replays from there to the end of the
  blob, returning `Err(BlobInsufficientLength)` if `offset` exceeds the blob size."

  Premise: the replay stands for its view.

  Outcomes: an offset inside the bytes or at their end: Ok, the replay at that offset with
  nothing buffered, exhausted exactly when the offset is the end ("No byte at or past the end
  is yielded", `seek_to_range`), the disk and the requests in flight as they were. An offset
  past the end: Err `BlobInsufficientLength`, the replay and the world as they were. Never a
  panic, a crash or divergence. -/
  replaySeek_spec : ∀ q r w off, RRep q r w →
    wp (ops.replaySeek r off)
      { ok := fun res w' =>
          (q.bytes.size < off.toNat → res = (.Err .BlobInsufficientLength, r) ∧ w' = w) ∧
          (off.toNat ≤ q.bytes.size → res.1 = .Ok () ∧
            RRep ⟨q.bytes, off.toNat, 0, decide (q.bytes.size ≤ off.toNat)⟩ res.2 w' ∧
            w'.disk = w.disk ∧ w'.pending = w.pending) } w
  /-- `Replay::ensure`: "Ensures at least `n` bytes are available in the buffer." Ok(true): at
  least `n` bytes buffered. Ok(false): "The replay is exhausted with fewer than `n` bytes", so
  every byte left is buffered (`rrep_safe`). The replay stays at its position.

  Premises: the replay stands for its view, and every crash state satisfies `I`.

  Outcomes: Ok as above, or Err (its least member: a read of a stored page that the storage
  fails, as the pages under a sealed handle validate in full). In both the replay stands for
  its bytes at the same position, and every crash state satisfies `I`: the call only reads.
  A crash (the process dies at a wait) leaves every crash state in `I`. Never a panic or
  divergence. -/
  replayEnsure_spec : ∀ q r w n (I : Disk → Prop), RRep q r w → CrashSafe I w →
    wp (call (ops.replayEnsure r n))
      { ok := fun res w' => CrashSafe I w' ∧ ∃ q', RRep q' res.2 w' ∧ q'.bytes = q.bytes ∧
          q'.pos = q.pos ∧
          ((res.1 = .Ok true ∧ n.val.toNat ≤ q'.buffered) ∨
            (res.1 = .Ok false ∧ q'.exhausted = true ∧ q'.buffered < n.val.toNat) ∨
            ∃ e, res.1 = .Err e)
        crash := CrashSafe I } w
  /-- `Replay::blob_size`: "Returns the size of the blob", the number of bytes it replays. -/
  replayBlobSize_spec : ∀ q r w, RRep q r w →
    ∃ n, ops.replayBlobSize r = pure n ∧ n.toNat = q.bytes.size
  /-- `Replay::is_exhausted`: "Returns true if the replay has read up to its end". -/
  replayIsExhausted_spec : ∀ q r w, RRep q r w → ops.replayIsExhausted r = pure q.exhausted
  /-- `bytes::Buf::remaining` of a replay: the number of bytes it buffers from its position. -/
  replayRemaining_spec : ∀ q r w, RRep q r w →
    ∃ n, ops.replayRemaining r = pure n ∧ n.val.toNat = q.buffered
  /-- `bytes::Buf::chunk` of a replay: the next bytes it yields, a prefix of what it buffers.
  No effect. That it is empty only when nothing is buffered (`bytes::Buf`: "chunk() should
  return an empty slice if and only if remaining() returns 0") is not stated. -/
  replayChunk_spec : ∀ q r w, RRep q r w →
    wp (ops.replayChunk r)
      { ok := fun c w' => w' = w ∧
          c.toList <+: (q.bytes.extract q.pos (q.pos + q.buffered)).toList } w
  /-- `bytes::Buf::advance` of a replay by at most what it buffers: the position moves by `cnt`
  and `cnt` fewer bytes are buffered. No I/O: the disk and the requests in flight are as they
  were. Never a panic, a crash or divergence. -/
  replayAdvance_spec : ∀ q r w cnt, RRep q r w → cnt.val.toNat ≤ q.buffered →
    wp (ops.replayAdvance r cnt)
      { ok := fun res w' =>
          RRep ⟨q.bytes, q.pos + cnt.val.toNat, q.buffered - cnt.val.toNat, q.exhausted⟩ res.2 w' ∧
          w'.disk = w.disk ∧ w'.pending = w.pending } w
  /-- The cache premise can be met: for every cache, and every content that leaves room for one
  more page of its page size, some world holds a fresh handle on that content and accepts the
  cache. -/
  cacheOk_exists : ∀ nm c cr (p : core.num.nonzero.NonZero U16), ops.pageSize cr = pure p →
    c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax →
    ∃ w b size, Fresh nm c b size w ∧ CacheOk cr w
  /-- `CacheRef::new` returns a cache that recovery accepts: "Create a shared page-cache handle.
  The cache stores at most `capacity` pages, each exactly `page_size` bytes."

  Premise: fewer than `2 ^ 56` pages, so that every table it allocates stays below
  `isize::MAX` bytes ("Initialization eagerly allocates and zeroes all cache slots").

  Outcomes: Ok with a cache of the page size it was given (`CacheRef::page_size`) that recovery
  accepts (`CacheOk`), with no I/O: the disk and the requests in flight as they were, and a
  fresh handle still fresh. Never a panic, a crash or divergence: the storage model has no
  allocation that the system refuses. -/
  newCache_spec : ∀ (p : core.num.nonzero.NonZero U16) (pages : core.num.nonzero.NonZero Usize) w,
    pages.val.val.toNat < 2 ^ 56 →
    wp (ops.newCache p pages)
      { ok := fun cr w' => CacheOk cr w' ∧ ops.pageSize cr = pure p ∧ w'.disk = w.disk ∧
          w'.pending = w.pending ∧ ∀ nm c b size, Fresh nm c b size w → Fresh nm c b size w' } w
  /-- `Writer::recoverable_prefix_len`: "Length of the longest contiguous prefix of well-formed
  pages on the blob". The whole pages recovery keeps of the physical bytes `c` are pages of `c`,
  each stored with 12 bytes of checksum records (`CHECKSUM_SIZE`). -/
  load_pages : ∀ ps c, 0 < ps → (load ps c).size / ps * (ps + 12) ≤ c.size
  /-- The length of the blob the recovery calls leave: in every crash state of every world they
  pass through, at most one physical page more than the durable bytes `c`. -/
  recover_shows : ∀ nm c b size w cap cr (p : core.num.nonzero.NonZero U16) buf o,
    Fresh nm c b size w → CacheOk cr w → ops.pageSize cr = pure p →
    cap.val.toNat + p.val.toNat ≤ 2 ^ 64 → c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax →
    (Spec.recoverRun ops b size cap cr buf o).Always
      (ShowsAtMost nm (c.size + (p.val.toNat + 12))) w
  /-- The length of the blob a script of the scope leaves: in every crash state of every world it
  passes through, at most `B` when `B` bounds it before and covers the physical page after the
  whole pages of the bytes. -/
  script_shows : ∀ a s w B p, Rep a s w → ScriptOk a p →
    (a.bytes.size / a.ps + 1) * (a.ps + 12) ≤ B → ShowsAtMost a.name B w →
    (Spec.runScript ops p s).Always (ShowsAtMost a.name B) w
  /-- A writer with no failed sync stands for its view. -/
  unfailed_rep : ∀ a s w, Unfailed a s w → Rep a s w
  /-- A writer with no failed sync keeps it whatever the oracle answers from now on. -/
  unfailed_tape : ∀ a s w τ, Unfailed a s w → Unfailed a s (w.withTape τ)
  /-- Every call of a script on a healthy run (`M.Healthy`: no storage request fails, the
  process is not killed): from a writer with no failed sync, in the scope of the call, Ok with
  the documented effect (`View.step`: `Writer::sync` "Flushes buffered data and makes all
  pending mutations durable", `append` adds the bytes), and still no failed sync. Never an
  error, a panic, a crash or divergence. -/
  call_healthy : ∀ a s w c, Unfailed a s w → ScriptOk a [c] →
    wph (Spec.runScript ops [c] s) (okWith fun s' w' => Unfailed (a.step c) s' w') w
  /-- `Writer::seal` on a healthy run, from a writer with no failed sync: Ok with a sealed
  handle of the bytes. Never an error, a panic, a crash or divergence. Such a writer is one that
  recovery returned and the calls of a script kept: no other handle shares its blob, so the
  clone of the blob's `Arc` that the sealed handle takes does not abort. -/
  seal_healthy : ∀ a s w, Unfailed a s w →
    wph (call (ops.«seal» s)) (okWith fun r w' => SRep ⟨a.ps, a.bytes⟩ r.1 w') w
  /-- `Writer::start_sync`, then the await of the handle it returns, on a healthy run, from a
  writer with no failed sync: both Ok. "Awaiting the returned [Handle] waits for the same
  durability guarantee as [Self::sync]", which on such a run holds: no storage request fails.
  With `startSyncAwait_spec`, every byte is then durable. Never an error, a panic, a crash or
  divergence. -/
  startSyncAwait_healthy : ∀ a s w, Unfailed a s w →
    wph (Spec.startAwait ops s) (okWith fun _ _ => True) w
  /-- `Writer::seal`, then the await of the handle it returns, on a healthy run, from a writer
  with no failed sync: both Ok. With `sealAwait_spec`, every byte is then durable. Never an
  error, a panic, a crash or divergence. -/
  sealAwait_healthy : ∀ a s w, Unfailed a s w →
    wph (Spec.sealAwait ops s) (okWith fun _ _ => True) w
  /-- `Writer::try_snapshot` from a writer with no failed sync returns, on every run: never a
  crash, a panic or divergence. What it returns is `trySnapshot_spec`. A crash of it is the abort
  of the clone of the blob's `Arc`, which the handle it returns shares: no other handle shares
  the blob of such a writer. -/
  trySnapshot_unfailed : ∀ a s w, Unfailed a s w →
    wp (ops.trySnapshot s) { ok := fun _ _ => True } w
  /-- `Writer::snapshot` from a writer with no failed sync returns, on every run: never a crash,
  a panic or divergence. What it returns is `snapshot_spec`. -/
  snapshot_unfailed : ∀ a s w, Unfailed a s w →
    wp (call (ops.snapshot s)) { ok := fun _ _ => True } w
  /-- `Recovery::open` on a healthy run (`M.Healthy`: no storage request fails, the process is
  not killed), with the premises of `open_spec`: Ok with a recovery handle of the durable bytes
  `c`. Every request it issues is one the storage serves: it reads pages of the blob, and trims
  and zeroes inside the file. Never an error, a panic, a crash or divergence. -/
  open_healthy : ∀ nm c b size w cap cr (p : core.num.nonzero.NonZero U16),
    Fresh nm c b size w → CacheOk cr w → ops.pageSize cr = pure p →
    cap.val.toNat + p.val.toNat ≤ 2 ^ 64 →
    c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax →
    wph (call (ops.open b size cap cr)) (okWith fun r w' => Opened nm p.val.toNat c r w') w
  /-- `Writer::recoverable_prefix_len` from 0 on a healthy run, on what `Recovery::open` left:
  Ok with the length of the bytes recovery keeps, the handle as before. Every page it reads lies
  in the blob. Never an error, a panic, a crash or divergence. -/
  scan_healthy : ∀ nm ps c r w buf o, Opened nm ps c r w →
    wph (call (ops.scan r 0 buf o))
      (okWith fun k w' => Opened nm ps c r w' ∧ k.toNat = (load ps c).size) w
  /-- `Recovery::truncate` to the scanned length on a healthy run, on what `Recovery::open` and
  the scan left: Ok with a recovery handle that stands for the bytes recovery keeps, all of them
  synced. Every request it issues is one the storage serves: the scan checked the pages below
  the new end and the page that holds it, so a shrink reads a page that validates far enough,
  and its writes and its resize lie in the file. Never an error, a panic, a crash or
  divergence. -/
  truncate_healthy : ∀ nm ps c r w k, Opened nm ps c r w → k.toNat = (load ps c).size →
    wph (call (ops.truncate r k))
      (okWith fun r' w' => Trimmed ⟨nm, ps, load ps c, load ps c⟩ r' w') w
  /-- `Writer::read_range` of a range inside the bytes recovery keeps returns exactly those
  bytes: "Read a logical range directly from a raw paged blob, validating every page it spans."

  Premises: a blob as `Storage::open` returns it (`Fresh`), a page size above 0, at least one
  byte and fewer than `2 ^ 63` (`Buf.Holds` reads them as one buffer), a range inside `load`.

  Outcomes: Ok with a list that holds exactly the bytes of `load` in the range. Err: its least
  member is a page read that the storage fails. Both with the disk as it was and nothing in
  flight. Never a panic, never divergence. A crash leaves the disk as it was and adds no crash
  state (only reads are in flight): its least member is the process dying while a page read is
  in flight. -/
  readRange_spec : ∀ nm c b size w (p : core.num.nonzero.NonZero U16) off len o,
    Fresh nm c b size w → 0 < p.val.toNat → 0 < len.val.toNat → len.val.toNat < 2 ^ 63 →
    off.toNat + len.val.toNat ≤ (load p.val.toNat c).size →
    wp (call (ops.readRange b p off len o))
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧ ∀ bs, r = .Ok bs →
          Buf.Holds bs ((load p.val.toNat c).extract off.toNat (off.toNat + len.val.toNat)) w'
        crash := fun w' => w'.disk = w.disk ∧ ∀ d, crashStates w' d → crashStates w d } w
  /-- `Writer::read_range` of a range inside the bytes recovery keeps returns Ok on a healthy run
  (`M.Healthy`: no storage request fails, the process is not killed).

  Premises: those of `readRange_spec`, and a blob inside the file limit of the storage.

  Outcomes: Ok with a list that holds exactly the bytes of `load` in the range. Never an error,
  a panic, a crash or divergence. -/
  readRange_healthy : ∀ nm c b size w (p : core.num.nonzero.NonZero U16) off len o,
    Fresh nm c b size w → 0 < p.val.toNat → 0 < len.val.toNat → len.val.toNat < 2 ^ 63 →
    off.toNat + len.val.toNat ≤ (load p.val.toNat c).size → c.size + dataOffset ≤ fileMax →
    wph (call (ops.readRange b p off len o))
      { ok := fun r w' => ∃ bs, r = .Ok bs ∧
          Buf.Holds bs ((load p.val.toNat c).extract off.toNat (off.toNat + len.val.toNat)) w' } w
  /-- `Writer::read_range` of a range that ends past the bytes recovery keeps returns an error:
  it "Returns [Error::BlobInsufficientLength] when valid page contents do not cover the whole
  range".

  Premises: a blob as `Storage::open` returns it (`Fresh`), a page size above 0, at least one
  byte, a range that ends past `load`, and a blob that holds no page past the pages of `load`.

  Outcomes: Err, with the disk as it was and nothing in flight. Never Ok, a panic or
  divergence. A crash leaves the disk as it was and adds no crash state: its least member is the
  process dying while a page read is in flight. -/
  readPast_spec : ∀ nm c b size w (p : core.num.nonzero.NonZero U16) off len o,
    Fresh nm c b size w → 0 < p.val.toNat → 0 < len.val.toNat →
    (load p.val.toNat c).size < off.toNat + len.val.toNat →
    c.size ≤ ((load p.val.toNat c).size + p.val.toNat - 1) / p.val.toNat * (p.val.toNat + 12) →
    wp (call (ops.readRange b p off len o))
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧ ∃ e, r = .Err e
        crash := fun w' => w'.disk = w.disk ∧ ∀ d, crashStates w' d → crashStates w d } w
  /-- `Writer::read_tail` of at most the bytes recovery keeps, on a blob whose whole pages are the
  pages of those bytes: "Read the terminal logical range of a raw paged blob and return its
  logical size."

  Premises: a blob as `Storage::open` returns it (`Fresh`) with its length, a page size above 0,
  fewer than `2 ^ 63` bytes (`Buf.Holds` reads them as one buffer) and at most those of `load`,
  and a blob of whole physical pages (`CHECKSUM_SIZE`: 12 bytes each) that are the pages of
  `load`.

  Outcomes: Ok with the length of `load` and a list that holds exactly its last `len` bytes.
  Err: its least member is a page read that the storage fails. Both with the disk as it was and
  nothing in flight. Never a panic (the length check of the function holds), never divergence.
  A crash leaves the disk as it was and adds no crash state: its least member is the process
  dying while a page read is in flight. -/
  readTail_spec : ∀ nm c b size w (p : core.num.nonzero.NonZero U16) len o,
    Fresh nm c b size w → 0 < p.val.toNat → len.val.toNat < 2 ^ 63 →
    len.val.toNat ≤ (load p.val.toNat c).size →
    c.size = ((load p.val.toNat c).size + p.val.toNat - 1) / p.val.toNat * (p.val.toNat + 12) →
    wp (call (ops.readTail b size p len o))
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧ ∀ n bs, r = .Ok (n, bs) →
          n.toNat = (load p.val.toNat c).size ∧
          Buf.Holds bs ((load p.val.toNat c).extract
            ((load p.val.toNat c).size - len.val.toNat) (load p.val.toNat c).size) w'
        crash := fun w' => w'.disk = w.disk ∧ ∀ d, crashStates w' d → crashStates w d } w
  /-- `Writer::read_tail` of at most the bytes recovery keeps returns Ok on a healthy run
  (`M.Healthy`: no storage request fails, the process is not killed).

  Premises: those of `readTail_spec`, and a blob inside the file limit of the storage.

  Outcomes: Ok with the length of `load` and a list that holds exactly its last `len` bytes.
  Never an error, a panic, a crash or divergence. -/
  readTail_healthy : ∀ nm c b size w (p : core.num.nonzero.NonZero U16) len o,
    Fresh nm c b size w → 0 < p.val.toNat → len.val.toNat < 2 ^ 63 →
    len.val.toNat ≤ (load p.val.toNat c).size →
    c.size = ((load p.val.toNat c).size + p.val.toNat - 1) / p.val.toNat * (p.val.toNat + 12) →
    c.size + dataOffset ≤ fileMax →
    wph (call (ops.readTail b size p len o))
      { ok := fun r w' => ∃ n bs, r = .Ok (n, bs) ∧ n.toNat = (load p.val.toNat c).size ∧
          Buf.Holds bs ((load p.val.toNat c).extract
            ((load p.val.toNat c).size - len.val.toNat) (load p.val.toNat c).size) w' } w
  /-- `Writer::read_tail` of more bytes than recovery keeps returns an error, on a blob whose
  whole pages are the pages of those bytes.

  Premises: a blob as `Storage::open` returns it (`Fresh`) with its length, a page size above 0,
  more bytes than `load` holds, and a blob of whole physical pages that are the pages of `load`.

  Outcomes: Err, with the disk as it was and nothing in flight. Never Ok, a panic or
  divergence. A crash leaves the disk as it was and adds no crash state: its least member is the
  process dying while a page read is in flight. -/
  readTailPast_spec : ∀ nm c b size w (p : core.num.nonzero.NonZero U16) len o,
    Fresh nm c b size w → 0 < p.val.toNat → (load p.val.toNat c).size < len.val.toNat →
    c.size = ((load p.val.toNat c).size + p.val.toNat - 1) / p.val.toNat * (p.val.toNat + 12) →
    wp (call (ops.readTail b size p len o))
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧ ∃ e, r = .Err e
        crash := fun w' => w'.disk = w.disk ∧ ∀ d, crashStates w' d → crashStates w d } w
  /-- `Writer::read_tail` of a blob whose length is not a whole number of physical pages returns
  an error before any I/O: "The blob must contain only complete physical pages."

  Premise: the length is not a multiple of the physical page size (`ps + 12` bytes).

  Outcomes: Err, with the disk and the requests in flight as they were. Never Ok, a panic, a
  crash or divergence. -/
  readTailTorn_spec : ∀ b size w (p : core.num.nonzero.NonZero U16) len o,
    size.toNat % (p.val.toNat + 12) ≠ 0 →
    wp (call (ops.readTail b size p len o))
      { ok := fun r w' => w'.disk = w.disk ∧ w'.pending = w.pending ∧ ∃ e, r = .Err e } w

namespace Spec

variable {ops : Ops}

/-! ## Scripts of public calls -/

/-- A world of a script from view `a` whose disk is well formed: every crash state recovers
bytes that start with the synced bytes of some view of the script's trace. -/
def ScriptCrash (sp : Spec ops) (a : View) (p : List Call) (v : World) : Prop :=
  v.disk.WellFormed → ∃ b ∈ a.trace p, CrashSafe (Keeps sp.load a.name a.ps b.synced) v

theorem scriptCrash_of_step (sp : Spec ops) {a : View} {c : Call} {p : List Call} {v : World}
    (h : sp.ScriptCrash (a.step c) p v) : sp.ScriptCrash a (c :: p) v := by
  intro hwf
  obtain ⟨b, hb, hs⟩ := h hwf
  rw [View.name_step, View.ps_step] at hs
  exact ⟨b, View.mem_trace_step hb, hs⟩

theorem scriptCrash_here (sp : Spec ops) {a : View} {p : List Call} {v : World}
    (h : CrashSafe (Keeps sp.load a.name a.ps a.synced) v) : sp.ScriptCrash a p v :=
  fun _ => ⟨a, View.mem_trace_self a p, h⟩

/-- What a script run from view `a` can leave. Ok: a writer of the view at the end of the
script. Err and crash: a crash state of a point of the script. Never a panic, never
divergence. -/
def scriptPost (sp : Spec ops) (a : View) (p : List Call) : Post (RRes (Writer Blob Append)) where
  ok r w' :=
    match r with
    | .Ok s' => sp.Rep (a.final p) s' w'
    | .Err _ => sp.ScriptCrash a p w'
  crash w' := sp.ScriptCrash a p w'

/-- The continuation of a script after a call that keeps or steps the view. -/
theorem script_cont (sp : Spec ops) {a : View} {c : Call} {p : List Call}
    {s : Writer Blob Append} {w : World}
    (h : wpv (sp.ScriptCrash (a.step c) p) (runScript ops p s) (sp.scriptPost (a.step c) p) w) :
    wpv (sp.ScriptCrash a (c :: p)) (runScript ops p s) (sp.scriptPost a (c :: p)) w := by
  refine wpv_mono h ?_ id (fun _ h => sp.scriptCrash_of_step h) id
    (fun _ h => sp.scriptCrash_of_step h)
  intro r w' hr
  cases r with
  | Ok s' => exact hr
  | Err e => exact sp.scriptCrash_of_step hr

/--
A script of `append`, `size`, `needs_sync`, `read_into`, `try_read_sync_into`, `read_at`,
`sync`, `start_sync` and `wait_for_sync` in any order, run from a writer: the composition of
the clauses, with no other premise.

Premises: `Rep a s w`, and the scope of the script (`ScriptOk`): no append completes a page,
every read lies in the page that holds the end of the bytes, a `read_at` reads a byte or more.
- Ok: the writer stands for the view at the end of the script.
- Err (a call failed and dropped the writer): every crash state is a crash state of a point
  of the script.
- panic, divergence: never.
- crash: in every world the run passes through whose disk is well formed, every crash state
  recovers bytes that start with the synced bytes of a point of the script.
-/
theorem script (sp : Spec ops) {a : View} {s : Writer Blob Append} {w : World}
    (h : sp.Rep a s w) (p : List Call) (hp : ScriptOk a p) :
    wpv (sp.ScriptCrash a p) (runScript ops p s) (sp.scriptPost a p) w := by
  induction p generalizing a s w with
  | nil =>
    simp only [runScript, wpv_pure]
    exact ⟨h, sp.scriptCrash_here (sp.rep_safe a s w h).2.2.2⟩
  | cons c p ih =>
    have hV : ∀ v, SafeAt (Keeps sp.load a.name a.ps a.synced) v →
        sp.ScriptCrash a (c :: p) v := fun v hv => sp.scriptCrash_here hv.2
    cases c with
    | append data =>
      obtain ⟨hfit, hp'⟩ := hp
      simp only [runScript]
      refine wpv_bind_of (wpv_mono (sp.append_spec a s w data h hfit) (fun _ _ h => h) id
        (fun _ h => h) id hV) ?_ id (fun _ h => h.elim) id
      rintro r w' ⟨s', v, rfl, -, hr⟩
      exact sp.script_cont (ih hr hp')
    | size =>
      obtain ⟨v, he, -⟩ := sp.size_spec a s w h
      simp only [runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      exact ⟨sp.script_cont (c := .size) (ih h hp), hV w (sp.rep_safe a s w h).2.2⟩
    | needsSync =>
      obtain ⟨v, he, -⟩ := sp.needsSync_spec a s w h
      simp only [runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      exact ⟨sp.script_cont (c := .needsSync) (ih h hp), hV w (sp.rep_safe a s w h).2.2⟩
    | read buf off =>
      obtain ⟨hlo, hhi, hp'⟩ := hp
      simp only [runScript]
      refine wpv_bind_of (wpv_mono (sp.read_spec a s w buf off h (Or.inr ⟨hlo, hhi⟩))
        (fun _ _ h => h) id
        (fun _ h => h) id fun v hv hwf => ⟨a, View.mem_trace_self a _, hv hwf⟩) ?_ id
        (fun _ h => h.elim) id
      rintro r w' ⟨-, hr⟩
      exact sp.script_cont (c := .read buf off) (ih hr hp')
    | tryRead buf off =>
      obtain ⟨hlo, hhi, hp'⟩ := hp
      simp only [runScript]
      refine wpv_bind_of (wpv_mono (sp.tryRead_spec a s w buf off h (Or.inr ⟨hlo, hhi⟩))
        (fun _ _ h => h) id
        (fun _ h => h) id fun v hv hwf => ⟨a, View.mem_trace_self a _, hv hwf⟩) ?_ id
        (fun _ h => h.elim) id
      rintro r w' ⟨-, hr, -, -⟩
      exact sp.script_cont (c := .tryRead buf off) (ih hr hp')
    | readAt off len =>
      obtain ⟨hl0, hlo, hhi, hp'⟩ := hp
      simp only [runScript]
      refine wpv_bind_of (wpv_mono (sp.readAt_spec a s w off len h (Or.inr ⟨hlo, hhi⟩))
        (fun _ _ h => h) id (fun _ h => h) id
        fun v hv hwf => ⟨a, View.mem_trace_self a _, hv hwf⟩) ?_ id
        (fun _ h => h.elim) id
      rintro r w' ⟨-, hr⟩
      exact sp.script_cont (c := .readAt off len) (ih hr hp')
    | sync =>
      simp only [runScript]
      refine wpv_bind_of (wpv_mono (sp.sync_spec a s w h) (fun _ _ h => h) id (fun _ h => h) id
        hV) ?_ id (fun _ h => sp.scriptCrash_here h) id
      intro r w' hr
      cases r with
      | Ok s' => exact sp.script_cont (ih hr.1 hp)
      | Err e =>
        simp only [wpv_pure]
        exact ⟨sp.scriptCrash_here hr, sp.scriptCrash_here hr⟩
    | startSync =>
      simp only [runScript]
      refine wpv_bind_of (wpv_mono (sp.startSync_spec a s w h) (fun _ _ h => h) id (fun _ h => h)
        id hV) ?_ id (fun _ h => sp.scriptCrash_here h) id
      intro r w' hr
      cases r with
      | Ok x => exact sp.script_cont (c := .startSync) (ih (sp.started_rep _ _ _ hr) hp)
      | Err e =>
        simp only [wpv_pure]
        exact ⟨sp.scriptCrash_here hr, sp.scriptCrash_here hr⟩
    | waitForSync =>
      simp only [runScript]
      refine wpv_bind_of (wpv_mono (sp.waitForSync_spec a s w h) (fun _ _ h => h) id
        (fun _ h => h) id hV) ?_ id (fun _ h => sp.scriptCrash_here h) id
      intro r w' hr
      cases r with
      | Ok s' => exact sp.script_cont (c := .waitForSync) (ih hr hp)
      | Err e =>
        simp only [wpv_pure]
        exact ⟨sp.scriptCrash_here hr, sp.scriptCrash_here hr⟩

/-! ## A sealed handle through later appends -/

/--
`Writer::snapshot`: "Later appends preserve this view, including its frozen partial page." A
script of appends run from a writer and a sealed handle the caller holds apart from it.

Premises: `Both a s v x w`, and no append of `ds` completes a page (`ScriptOk`).
- Ok: the writer the script returns stands for the view after the appends, and the handle still
  stands for `v`, apart from it.
- Err, panic, crash, divergence: never.
- Every visited world: every crash state recovers bytes that start with the synced bytes.
-/
theorem appends_keep_sealed (sp : Spec ops) (ds : List (Array U8)) :
    ∀ {a : View} {s : Writer Blob Append} {v : SealedView} {x : sealed.Sealed Blob}
      {w : World}, sp.Both a s v x w → ScriptOk a (ds.map Call.append) →
    wpv (SafeAt (Keeps sp.load a.name a.ps a.synced)) (runScript ops (ds.map Call.append) s)
      { ok := fun r w' => ∃ s', r = .Ok s' ∧
          sp.Both (a.final (ds.map Call.append)) s' v x w' } w := by
  induction ds with
  | nil =>
    intro a s v x w h _
    simp only [List.map_nil, runScript, wpv_pure]
    exact ⟨⟨s, rfl, h⟩, (sp.rep_safe a s w (sp.both_rep a s v x w h).1).2.2⟩
  | cons d ds ih =>
    intro a s v x w h hp
    obtain ⟨hfit, hp'⟩ := hp
    simp only [List.map_cons, runScript]
    refine wpv_bind_of (sp.appendSealed_spec a s v x w d h hfit) ?_ id (fun _ h => h.elim) id
    rintro r w' ⟨s', n, rfl, -, hb⟩
    exact ih hb hp'

/--
A view taken before appends still reads the same bytes after them: `Sealed::read_into` of a
range in the last page of a sealed handle, after a script of appends on the writer it was taken
from.

Premises: `Both a s v x w`, no append of `ds` completes a page, the range starts at or after
the last whole page of `v` and ends at or before its end.
- Ok: the appends return Ok and the read returns the bytes of `v` at the range.
- Err, panic, crash, divergence: never.
-/
theorem sealed_read_after_appends (sp : Spec ops) {a : View} {s : Writer Blob Append}
    {v : SealedView} {x : sealed.Sealed Blob} {w : World} (ds : List (Array U8))
    (buf : Array U8) (off : U64) (h : sp.Both a s v x w) (hp : ScriptOk a (ds.map Call.append))
    (hlo : v.bytes.size / v.ps * v.ps ≤ off.toNat) (hhi : off.toNat + buf.size ≤ v.bytes.size) :
    wp (do
        let r ← runScript ops (ds.map Call.append) s
        let y ← call (ops.sealedReadInto x buf off)
        pure (r, y))
      { ok := fun ry _ => (∃ s', ry.1 = .Ok s') ∧
          ry.2 = (.Ok (), v.bytes.extract off.toNat (off.toNat + buf.size)) } w := by
  rw [wp_bind]
  refine wp_mono (sp.appends_keep_sealed ds h hp).wp ?_ id (fun _ h => h.elim) id
  rintro r w' ⟨s', rfl, hb⟩
  rw [Post.bind_ok, wp_bind]
  refine wp_mono (sp.sealedRead_spec v x w' buf off (fun _ => True)
    (sp.both_rep _ _ _ _ _ hb).2 (Or.inr ⟨hlo, hhi⟩) (fun _ _ => trivial)).wp ?_ id
    (fun _ h => h.elim) id
  rintro y w'' ⟨hy, -⟩
  rw [Post.bind_ok, wp_pure]
  exact ⟨⟨s', rfl⟩, hy⟩

/-! ## The recovery of the next run -/

/-- The recovery calls of a run from handle `b` on the blob `nm` whose durable bytes are `c`,
with page size `ps`: `Recovery::open`, `recoverable_prefix_len` from 0, `Recovery::truncate` to
its result and `From<Recovery>`, each from where the previous one returned Ok. Then the writer
holds `load ps c`, all of it synced. A crash or an Err of open or truncate leaves every crash
state recovering bytes that start with `load ps c`. -/
def RecoverChain (sp : Spec ops) (nm : BlobName) (ps : Nat) (c : Bytes) (b : Blob) (size : U64)
    (cap : Usize) (cr : cache.CacheRef) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (w : World) : Prop :=
  wp (call (ops.open b size cap cr))
    (resultPost (fun r w1 =>
      wp (call (ops.scan r 0 buf o))
        { ok := fun n w2 => ∀ k, n = .Ok k →
            wp (call (ops.truncate r k))
              (resultPost (fun r' w3 => ∃ s, ops.into r' = pure s ∧
                  sp.Rep ⟨nm, ps, sp.load ps c, sp.load ps c⟩ s w3)
                (Keeps sp.load nm ps (sp.load ps c))) w2
          crash := CrashSafe (Keeps sp.load nm ps (sp.load ps c)) } w1)
      (Keeps sp.load nm ps (sp.load ps c))) w

/--
Recovery from a fresh handle: the composition of `open_spec`, `scan_spec`, `truncate_spec` and
`into_spec`.

Premises: `b` is a fresh handle on the blob `nm` with durable bytes `c` (`Fresh`), the cache
`cr` is usable (`CacheOk`) and has page size `p`, the capacity plus a page fits `u64`, and `c`
plus a page fits the file limit of the model.
Outcomes: `RecoverChain`. If every call returns Ok, the writer stands for the view with bytes
and synced bytes `load ps c`. An Err or a crash of open or truncate leaves every crash state
recovering bytes that start with `load ps c`. No call panics or diverges.
-/
theorem recover (sp : Spec ops) {nm : BlobName} {c : Bytes} {b : Blob} {size : U64} {w : World}
    {cap : Usize} {cr : cache.CacheRef} {p : core.num.nonzero.NonZero U16}
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (hf : Fresh nm c b size w) (hc : sp.CacheOk cr w) (hp : ops.pageSize cr = pure p)
    (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) :
    sp.RecoverChain nm p.val.toNat c b size cap cr buf o w := by
  refine wp_mono (sp.open_spec nm c b size w cap cr p hf hc hp hcap hroom).1 ?_ id
    (fun _ h => h) id
  intro r w1 hr
  cases r with
  | Err e => exact hr
  | Ok x =>
    refine wp_mono (sp.scan_spec nm _ c x w1 buf o hr).1 ?_ id (fun _ h => h) id
    rintro n w2 ⟨hO, hn⟩ k hk
    refine wp_mono (sp.truncate_spec nm _ c x w2 k hO (hn k hk)).1 ?_ id (fun _ h => h) id
    intro t w3 ht
    cases t with
    | Err e => exact ht
    | Ok y =>
      obtain ⟨s, he, hs⟩ := sp.into_spec _ y w3 ht
      exact ⟨s, he, sp.unfailed_rep _ _ _ hs⟩

/--
A cache from `CacheRef::new`, then recovery from a fresh handle with it: `newCache_spec` meets
the cache premise of `recover`, so the composition has none.

Premises: `b` is a fresh handle on the blob `nm` with durable bytes `c` (`Fresh`), fewer than
`2 ^ 56` pages of cache, the capacity plus a page fits `u64`, and `c` plus a page fits the file
limit of the model.
Outcomes: `CacheRef::new` returns Ok with a cache of page size `p`, never a panic, a crash or
divergence, and from the world it returns in the recovery calls with that cache meet
`RecoverChain`.
-/
theorem newCache_then_recover (sp : Spec ops) {nm : BlobName} {c : Bytes} {b : Blob} {size : U64}
    {w : World} {cap : Usize} (p : core.num.nonzero.NonZero U16)
    (pages : core.num.nonzero.NonZero Usize) (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (hf : Fresh nm c b size w)
    (hpages : pages.val.val.toNat < 2 ^ 56) (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) :
    wp (ops.newCache p pages)
      { ok := fun cr w' => sp.RecoverChain nm p.val.toNat c b size cap cr buf o w' } w :=
  wp_mono (sp.newCache_spec p pages w hpages)
    (fun _ _ h => sp.recover buf o (h.2.2.2.2 _ _ _ _ hf) h.1 h.2.1 hcap hroom)
    id (fun _ h => h) id

/-! ## A script, a crash anywhere, and the recovery of the next run -/

theorem View.name_of_mem_trace {a b : View} {p : List Call} (h : b ∈ a.trace p) :
    b.name = a.name ∧ b.ps = a.ps := by
  induction p generalizing a with
  | nil =>
    simp only [View.trace, List.mem_singleton] at h
    rw [h]
    exact ⟨rfl, rfl⟩
  | cons c p ih =>
    simp only [View.trace, List.mem_cons] at h
    rcases h with rfl | h
    · exact ⟨rfl, rfl⟩
    · obtain ⟨h1, h2⟩ := ih h
      exact ⟨h1.trans (View.name_step a c), h2.trans (View.ps_step a c)⟩

/-- A crash at world `v`, then the next run. For every crash state `d`, with `X` the bytes
recovery keeps of what `d` shows under `nm`: some view of `bs` has synced bytes that `X` starts
with, and from every fresh handle on the bytes `d` shows under `nm` (what `Storage::open` of
`nm` returns in a new run on `d`) the recovery calls return a writer that holds `X`, all synced
(`RecoverChain`), given a usable cache of page size `ps`. -/
def CrashThenOpen (sp : Spec ops) (nm : BlobName) (ps : Nat) (bs : List View) (v : World) :
    Prop :=
  v.disk.WellFormed → ∀ d, crashStates v d →
    (∃ b ∈ bs, b.synced.toList <+: (sp.load ps (bytesAt d nm)).toList) ∧
    ∀ w' b size cap cr (p : core.num.nonzero.NonZero U16) buf o,
      Fresh nm (bytesAt d nm) b size w' → sp.CacheOk cr w' →
      ops.pageSize cr = pure p → p.val.toNat = ps → cap.val.toNat + ps ≤ 2 ^ 64 →
      (bytesAt d nm).size + (ps + 12) + dataOffset ≤ fileMax →
      sp.RecoverChain nm ps (bytesAt d nm) b size cap cr buf o w'

/-- A world of a script whose crash states each keep the synced bytes of a point of the script
is a world where a crash and the recovery of the next run return those bytes. -/
theorem crashThenOpen_of_scriptCrash (sp : Spec ops) {a : View} {p : List Call} {v : World}
    (hv : sp.ScriptCrash a p v) : sp.CrashThenOpen a.name a.ps (a.trace p) v := by
  intro hwf d hd
  obtain ⟨b, hb, hsafe⟩ := hv hwf
  refine ⟨⟨b, hb, hsafe d hd⟩, fun w' b' size cap cr q buf o hf hcache hq hqe hcap hroom => ?_⟩
  have := sp.recover buf o hf hcache hq (hqe ▸ hcap) (hqe ▸ hroom)
  rw [hqe] at this
  exact this

/--
The end-to-end statement over public calls: run a script of writer calls from a writer, crash
at any point, then run the recovery calls in the next run.

Premises: `Rep a s w` (as `recover` gives), and the scope of the script (`ScriptOk`).
- Ok: the writer stands for the view at the end of the script.
- Err (a call failed and dropped the writer): every crash state is a crash state of a point
  of the script.
- panic, divergence: never.
- In every world the run passes through whose disk is well formed, for every crash state `d`,
  with `X` the bytes recovery keeps of what `d` shows under the blob's name: `X` starts with
  the synced bytes of some point of the script, and from every fresh handle on those bytes
  the recovery calls return, if all are Ok, a writer that holds `X` with all of it synced
  (`CrashThenOpen`).
-/
theorem script_then_open (sp : Spec ops) {a : View} {s : Writer Blob Append} {w : World}
    (h : sp.Rep a s w) (p : List Call) (hp : ScriptOk a p) :
    wpv (sp.CrashThenOpen a.name a.ps (a.trace p)) (runScript ops p s) (sp.scriptPost a p) w := by
  have hs := sp.script h p hp
  exact ⟨hs.1, hs.2.mono fun _ hv => sp.crashThenOpen_of_scriptCrash hv⟩

/-! ## From an openable disk: the recovery calls, then a script -/

/-- The recovery calls, then a script of writer calls on the writer they return. -/
def openThenScript (ops : Ops) (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (p : List Call) : M (RRes (Writer Blob Append)) :=
  recoverRun ops b size cap cr buf o >>= fun r =>
    match r with
    | .Ok s => runScript ops p s
    | .Err e => pure (.Err e)

/-- The view a recovery leaves on the blob `nm` whose durable bytes are `c`: the bytes recovery
keeps, all of them synced. -/
def recovered (sp : Spec ops) (nm : BlobName) (ps : Nat) (c : Bytes) : View :=
  ⟨nm, ps, sp.load ps c, sp.load ps c⟩

/--
The recovery calls from a handle that `Storage::open` returned, as one run.

Premises: as for `recover`: `b` is a fresh handle on the blob `nm` with durable bytes `c`
(`Fresh`), the cache `cr` is usable (`CacheOk`) and has page size `p`, the capacity plus a
page fits `u64`, and `c` plus a page fits the file limit of the model.
- Ok: a writer with no failed sync (`Unfailed`) that stands for the recovered view: bytes and
  synced bytes `load ps c`.
- Err (a call failed): every crash state recovers bytes that start with `load ps c`.
- panic, divergence: never.
- crash: every world the run passes through is tame and each of its crash states recovers
  bytes that start with `load ps c`.
-/
theorem recoverRun_spec (sp : Spec ops) {nm : BlobName} {c : Bytes} {b : Blob} {size : U64}
    {w : World} {cap : Usize} {cr : cache.CacheRef} {p : core.num.nonzero.NonZero U16}
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (hf : Fresh nm c b size w) (hc : sp.CacheOk cr w) (hp : ops.pageSize cr = pure p)
    (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) :
    wpv (SafeAt (Keeps sp.load nm p.val.toNat (sp.load p.val.toNat c)))
      (recoverRun ops b size cap cr buf o)
      (resultPost (fun s w' => sp.Unfailed (sp.recovered nm p.val.toNat c) s w')
        (Keeps sp.load nm p.val.toNat (sp.load p.val.toNat c))) w := by
  unfold recoverRun
  refine wpv_bind_of (wpv_withV (sp.open_spec nm c b size w cap cr p hf hc hp hcap hroom)) ?_ id
    (fun _ h => h.1) id
  rintro r w1 ⟨hr, hv1⟩
  cases r with
  | Err e =>
    simp only [wpv_pure]
    exact ⟨hr, hv1⟩
  | Ok x =>
    refine wpv_bind_of (wpv_withV (sp.scan_spec nm _ c x w1 buf o hr)) ?_ id (fun _ h => h.1) id
    rintro n w2 ⟨⟨hO, hn⟩, hv2⟩
    cases n with
    | Err e =>
      simp only [wpv_pure]
      exact ⟨hv2.2, hv2⟩
    | Ok k =>
      refine wpv_bind_of (wpv_withV (sp.truncate_spec nm _ c x w2 k hO (hn k rfl))) ?_ id
        (fun _ h => h.1) id
      rintro t w3 ⟨ht, hv3⟩
      cases t with
      | Err e =>
        simp only [wpv_pure]
        exact ⟨ht, hv3⟩
      | Ok y =>
        obtain ⟨s, he, hs⟩ := sp.into_spec _ y w3 ht
        simp only [he, pure_bind, wpv_pure]
        exact ⟨hs, hv3⟩

/--
The end-to-end statement from an openable disk: the recovery calls from a handle that
`Storage::open` returned, a script of writer calls on the writer they return, a crash at any
point, then the recovery calls of the next run.

Premises: those of `recoverRun_spec`, and the scope of the script from the recovered view
`a = recovered nm ps c` (`ScriptOk`).
- Ok: the writer stands for the view at the end of the script.
- Err (a call failed and dropped its writer): every crash state is a crash state of a point of
  the script or of the recovery.
- panic, divergence: never.
- In every world the run passes through whose disk is well formed, for every crash state `d`,
  with `X` the bytes recovery keeps of what `d` shows under `nm`: `X` starts with the synced
  bytes of some point of the script (the recovered view is its first point), and from every
  fresh handle on those bytes the recovery calls return, if all are Ok, a writer that holds
  `X` with all of it synced (`CrashThenOpen`).
-/
theorem open_script_then_open (sp : Spec ops) {nm : BlobName} {c : Bytes} {b : Blob}
    {size : U64} {w : World} {cap : Usize} {cr : cache.CacheRef}
    {p : core.num.nonzero.NonZero U16} (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (hf : Fresh nm c b size w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure p) (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) (q : List Call)
    (hq : ScriptOk (sp.recovered nm p.val.toNat c) q) :
    wpv (sp.CrashThenOpen nm p.val.toNat ((sp.recovered nm p.val.toNat c).trace q))
      (openThenScript ops b size cap cr buf o q) (sp.scriptPost (sp.recovered nm p.val.toNat c) q)
      w := by
  have hV : ∀ v, SafeAt (Keeps sp.load nm p.val.toNat (sp.load p.val.toNat c)) v →
      sp.ScriptCrash (sp.recovered nm p.val.toNat c) q v :=
    fun v hv => sp.scriptCrash_here hv.2
  unfold openThenScript
  refine wpv_bind_of (wpv_mono (sp.recoverRun_spec buf o hf hc hp hcap hroom) (fun _ _ h => h) id
    (fun _ h => h) id fun v hv => sp.crashThenOpen_of_scriptCrash (hV v hv)) ?_ id
    (fun _ h => sp.scriptCrash_here (a := sp.recovered nm p.val.toNat c) (p := q) h) id
  intro r w' hr
  cases r with
  | Ok s => exact sp.script_then_open (sp.unfailed_rep _ _ _ hr) q hq
  | Err e =>
    simp only [wpv_pure]
    exact ⟨sp.scriptCrash_here hr, sp.crashThenOpen_of_scriptCrash (sp.scriptCrash_here hr)⟩

/-! ## On a healthy run -/

/-- The scope of a script is the scope of its first call and of the rest from its view. -/
theorem _root_.Commonware.Proofs.Interface.Paged.ScriptOk.cons {a : View} {c : Call}
    {p : List Call} (h : ScriptOk a (c :: p)) : ScriptOk a [c] ∧ ScriptOk (a.step c) p := by
  cases c with
  | append data => exact ⟨⟨h.1, trivial⟩, h.2⟩
  | size => exact ⟨trivial, h⟩
  | needsSync => exact ⟨trivial, h⟩
  | read buf off => exact ⟨⟨h.1, h.2.1, trivial⟩, h.2.2⟩
  | tryRead buf off => exact ⟨⟨h.1, h.2.1, trivial⟩, h.2.2⟩
  | readAt off len => exact ⟨⟨h.1, h.2.1, h.2.2.1, trivial⟩, h.2.2.2⟩
  | sync => exact ⟨trivial, h⟩
  | startSync => exact ⟨trivial, h⟩
  | waitForSync => exact ⟨trivial, h⟩

/-- A script is its first call, then the rest from the writer it returns. -/
theorem runScript_cons (c : Call) (p : List Call) (s : Writer Blob Append) :
    runScript ops (c :: p) s = runScript ops [c] s >>= fun r => match r with
      | .Ok s' => runScript ops p s'
      | .Err e => pure (.Err e) := by
  cases c <;> simp only [runScript, bind_assoc, pure_bind] <;> congr 1 <;> funext r <;>
    cases r <;> simp only [pure_bind]

/--
A script on a healthy run (`M.Healthy`: no storage request fails, the process is not killed),
from a writer with no failed sync: every call returns Ok.

Premises: `Unfailed a s w` (what recovery returns, `recoverRun_spec`), and the scope of the
script (`ScriptOk`).
- Ok: on every healthy run, the writer of the view at the end of the script, still with no
  failed sync: every append, sync, start_sync and wait_for_sync of the script returned Ok.
- Err, panic, crash, divergence: never on a healthy run.
-/
theorem script_healthy (sp : Spec ops) {a : View} {s : Writer Blob Append} {w : World}
    (h : sp.Unfailed a s w) (p : List Call) (hp : ScriptOk a p) :
    wph (runScript ops p s) (okWith fun s' w' => sp.Unfailed (a.final p) s' w') w := by
  induction p generalizing a s w with
  | nil => exact wph_pure ⟨s, rfl, h⟩
  | cons c p ih =>
    obtain ⟨h1, h2⟩ := ScriptOk.cons hp
    rw [runScript_cons]
    refine wph_bind (wph_mono (sp.call_healthy a s w c h h1) ?_ False.elim (fun _ h => h.elim)
      False.elim)
    rintro r w' ⟨s', rfl, hs'⟩
    exact ih hs' h2

/--
`Writer::start_sync`, then `Writer::wait_for_sync`, on a healthy run from a writer with no failed
sync: "Awaiting the returned [`Handle`] waits for the same durability guarantee as [`Self::sync`]
for the state flushed by this call", and the wait returns that sync's result.

Premises: `Unfailed a s w`.
- Ok: on every healthy run, both calls return Ok, and the writer stands for the view with every
  byte synced, with no failed sync.
- Err, panic, crash, divergence: never on a healthy run.
-/
theorem start_wait_healthy (sp : Spec ops) {a : View} {s : Writer Blob Append} {w : World}
    (h : sp.Unfailed a s w) :
    wph (runScript ops [.startSync, .waitForSync] s)
      (okWith fun s' w' => sp.Rep { a with synced := a.bytes } s' w' ∧ sp.Unfailed a s' w') w := by
  have h1 : wp (runScript ops [.startSync, .waitForSync] s)
      { ok := fun r w' => ∀ s', r = .Ok s' → sp.Rep { a with synced := a.bytes } s' w'
        crash := fun _ => True } w := by
    simp only [runScript]
    rw [wp_bind]
    refine wp_mono (sp.startSync_spec a s w (sp.unfailed_rep a s w h)).1 (fun r w1 hr => ?_) id
      (fun _ _ => trivial) id
    rw [Post.bind_ok]
    cases r with
    | Err e =>
      rw [wp_pure]
      rintro s' ⟨⟩
    | Ok x =>
      rw [wp_bind]
      refine wp_mono (sp.waitStarted_spec a x.1 w1 hr).1 (fun r2 w2 hr2 => ?_) id
        (fun _ _ => trivial) id
      rw [Post.bind_ok]
      cases r2 with
      | Err e =>
        rw [wp_pure]
        rintro s' ⟨⟩
      | Ok s2 =>
        rw [wp_pure]
        rintro s' ⟨⟩
        exact hr2
  refine wph_mono (wph_and_wp h1 (sp.script_healthy h [.startSync, .waitForSync] trivial))
    (fun r w' hr => ?_) (fun h => h.2) (fun _ h => h.2) (fun h => h.2)
  obtain ⟨h1', s', rfl, hu⟩ := hr
  exact ⟨s', rfl, h1' s' rfl, hu⟩

/--
The recovery calls from a handle that `Storage::open` returned, then a script on a healthy run.

Premises: those of `recoverRun_spec`, and the scope of the script from the recovered view.
- Ok of the recovery: on every healthy run of the script from where the recovery returned,
  every call returns Ok and the writer stands for the view at the end of the script, with no
  failed sync. On a healthy run the recovery itself returns Ok (`recover_healthy`).
- Err of the recovery, panic, divergence: as `recoverRun_spec` (no claim on the script).
-/
theorem recover_then_healthy (sp : Spec ops) {nm : BlobName} {c : Bytes} {b : Blob}
    {size : U64} {w : World} {cap : Usize} {cr : cache.CacheRef}
    {p : core.num.nonzero.NonZero U16} (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (hf : Fresh nm c b size w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure p) (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) (q : List Call)
    (hq : ScriptOk (sp.recovered nm p.val.toNat c) q) :
    wp (recoverRun ops b size cap cr buf o)
      { ok := fun r w' => ∀ s, r = .Ok s → wph (runScript ops q s)
          (okWith fun s' w'' => sp.Unfailed ((sp.recovered nm p.val.toNat c).final q) s' w'') w'
        crash := fun _ => True } w := by
  refine wp_mono (sp.recoverRun_spec buf o hf hc hp hcap hroom).1 (fun r w' hr => ?_) id
    (fun _ _ => trivial) id
  rintro s rfl
  exact sp.script_healthy hr q hq

/--
The recovery calls on a healthy run (`M.Healthy`: no storage request fails, the process is not
killed), from a handle that `Storage::open` returned: the composition of `open_healthy`,
`scan_healthy`, `truncate_healthy` and `into_spec`.

Premises: those of `recoverRun_spec`: a fresh handle on the blob `nm` with durable bytes `c`
(`Fresh`), a usable cache (`CacheOk`) of page size `p`, the capacity plus a page fits `u64`,
and `c` plus a page fits the file limit of the model.
- Ok: on every healthy run, a writer with no failed sync (`Unfailed`) that stands for the
  recovered view: bytes and synced bytes `load ps c`.
- Err, panic, crash, divergence: never on a healthy run.
-/
theorem recover_healthy (sp : Spec ops) {nm : BlobName} {c : Bytes} {b : Blob} {size : U64}
    {w : World} {cap : Usize} {cr : cache.CacheRef} {p : core.num.nonzero.NonZero U16}
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (hf : Fresh nm c b size w) (hc : sp.CacheOk cr w) (hp : ops.pageSize cr = pure p)
    (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) :
    wph (recoverRun ops b size cap cr buf o)
      (okWith fun s w' => sp.Unfailed (sp.recovered nm p.val.toNat c) s w') w := by
  unfold recoverRun
  refine wph_bind (wph_mono (sp.open_healthy nm c b size w cap cr p hf hc hp hcap hroom)
    (fun r w1 hr => ?_) id (fun _ h => h) id)
  obtain ⟨x, rfl, hO⟩ := hr
  refine wph_bind (wph_mono (sp.scan_healthy nm _ c x w1 buf o hO) (fun n w2 hn => ?_) id
    (fun _ h => h) id)
  obtain ⟨k, rfl, hO2, hk⟩ := hn
  refine wph_bind (wph_mono (sp.truncate_healthy nm _ c x w2 k hO2 hk) (fun t w3 ht => ?_) id
    (fun _ h => h) id)
  obtain ⟨y, rfl, hT⟩ := ht
  obtain ⟨s, he, hs⟩ := sp.into_spec _ y w3 hT
  show wph (ops.into y >>= fun s => pure (core.result.Result.Ok s)) _ w3
  rw [he, pure_bind]
  exact wph_pure ⟨s, rfl, hs⟩

/--
A run healthy from the open: the recovery calls from a handle that `Storage::open` returned, then
a script, on a healthy run (`M.Healthy`: every storage request succeeds, the process is not
killed).

Premises: those of `recoverRun_spec`, and the scope of the script from the recovered view.
- Ok: on every healthy run, the recovery calls and every call of the script return Ok, and the
  writer at the end stands for the view at the end of the script, with no failed sync: no call
  returns an error, and no stored failure of an earlier sync reaches one.
- Err, panic, crash, divergence: never on a healthy run.
-/
theorem open_script_healthy (sp : Spec ops) {nm : BlobName} {c : Bytes} {b : Blob}
    {size : U64} {w : World} {cap : Usize} {cr : cache.CacheRef}
    {p : core.num.nonzero.NonZero U16} (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (hf : Fresh nm c b size w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure p) (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) (q : List Call)
    (hq : ScriptOk (sp.recovered nm p.val.toNat c) q) :
    wph (openThenScript ops b size cap cr buf o q)
      (okWith fun s' w'' => sp.Unfailed ((sp.recovered nm p.val.toNat c).final q) s' w'') w := by
  unfold openThenScript
  refine wph_bind (wph_mono (sp.recover_healthy buf o hf hc hp hcap hroom) (fun r w' hr => ?_)
    id (fun _ h => h) id)
  obtain ⟨s, rfl, hs⟩ := hr
  exact sp.script_healthy hs q hq

/-! ## A script after a prefix that returned Ok

```text
 script        q1 ++ q2, from a writer that stands for a
 q1 returns    Ok, writer s1 in world w1, standing for b = a.final q1
 every world   of q2 from s1, w1 among them, and the world where q2 returns or fails:
               every crash state recovers bytes that start with b.synced
```

Every sync of `q1` that returned Ok is kept through every later call, including one that fails.
-/

/-- A call in scope, then a script in scope from the view the call leaves: a script in scope. -/
theorem _root_.Commonware.Proofs.Interface.Paged.ScriptOk.of_cons {a : View} {c : Call}
    {p : List Call} (h1 : ScriptOk a [c]) (h2 : ScriptOk (a.step c) p) :
    ScriptOk a (c :: p) := by
  cases c with
  | append data => exact ⟨h1.1, h2⟩
  | size => exact h2
  | needsSync => exact h2
  | read buf off => exact ⟨h1.1, h1.2.1, h2⟩
  | tryRead buf off => exact ⟨h1.1, h1.2.1, h2⟩
  | readAt off len => exact ⟨h1.1, h1.2.1, h1.2.2.1, h2⟩
  | sync => exact h2
  | startSync => exact h2
  | waitForSync => exact h2

/-- The scope of a script is the scope of a prefix and of the rest from the view at its end. -/
theorem _root_.Commonware.Proofs.Interface.Paged.ScriptOk.append {a : View}
    {q1 q2 : List Call} (h : ScriptOk a (q1 ++ q2)) :
    ScriptOk a q1 ∧ ScriptOk (a.final q1) q2 := by
  induction q1 generalizing a with
  | nil => exact ⟨trivial, h⟩
  | cons c q1 ih =>
    rw [List.cons_append] at h
    obtain ⟨hc, hr⟩ := ScriptOk.cons h
    obtain ⟨h1, h2⟩ := ih hr
    exact ⟨ScriptOk.of_cons hc h1, h2⟩

theorem View.final_mem_trace (a : View) (p : List Call) : a.final p ∈ a.trace p := by
  induction p generalizing a with
  | nil => exact List.mem_singleton_self a
  | cons c p ih => exact View.mem_trace_step (ih (a.step c))

/-- Along a script the synced bytes only grow: from a view whose synced bytes start its bytes,
every view of the trace has synced bytes that start with those of the first. -/
theorem View.synced_of_mem_trace {a : View} (h : a.synced.toList <+: a.bytes.toList) :
    ∀ {p : List Call} {b : View}, b ∈ a.trace p → a.synced.toList <+: b.synced.toList := by
  intro p
  induction p generalizing a with
  | nil =>
    intro b hb
    simp only [View.trace, List.mem_singleton] at hb
    subst hb
    exact List.prefix_refl _
  | cons c p ih =>
    intro b hb
    simp only [View.trace, List.mem_cons] at hb
    rcases hb with rfl | hb
    · exact List.prefix_refl _
    · have hstep : a.synced.toList <+: (a.step c).synced.toList ∧
          (a.step c).synced.toList <+: (a.step c).bytes.toList := by
        cases c with
        | append data =>
          refine ⟨List.prefix_refl _, ?_⟩
          simp only [View.step, Array.toList_append]
          exact h.trans (List.prefix_append _ _)
        | sync => exact ⟨h, List.prefix_refl _⟩
        | _ => exact ⟨List.prefix_refl _, h⟩
      exact hstep.1.trans (ih hstep.2 hb)

/-- What a crash part that keeps the synced bytes of some view of a script says, from a view whose
synced bytes start its bytes: exactly that it keeps the synced bytes of the first view. So
`script` and `script_then_open` give, for a crash after the first view, only what that view had
synced. -/
theorem View.synced_trace_iff {a : View} (h : a.synced.toList <+: a.bytes.toList)
    (p : List Call) (x : List U8) :
    (∃ b ∈ a.trace p, b.synced.toList <+: x) ↔ a.synced.toList <+: x :=
  ⟨fun ⟨_, hb, hx⟩ => (View.synced_of_mem_trace h hb).trans hx,
    fun hx => ⟨a, View.mem_trace_self a p, hx⟩⟩

/-- A crash state that recovers bytes starting with the synced bytes of some view of a script
from `b` recovers bytes starting with those of `b`: the synced bytes only grow. -/
theorem crashThenOpen_first (sp : Spec ops) {nm : BlobName} {ps : Nat} {b : View}
    {p : List Call} {v : World} (hb : b.synced.toList <+: b.bytes.toList)
    (h : sp.CrashThenOpen nm ps (b.trace p) v) : sp.CrashThenOpen nm ps [b] v := by
  intro hwf d hd
  obtain ⟨⟨x, hx, hpre⟩, hrec⟩ := h hwf d hd
  exact ⟨⟨b, List.mem_singleton_self b, (View.synced_of_mem_trace hb hx).trans hpre⟩, hrec⟩

/-- The rest `q2` of a script from view `a`, run from the writer its prefix `q1` returned, which
stands for the view at the end of `q1`: `script_then_open` there, with every crash state keeping
the synced bytes of that view. -/
theorem script_after_prefix (sp : Spec ops) {a b : View} {q2 : List Call}
    {s1 : Writer Blob Append} {w1 : World} (hnm : b.name = a.name) (hps : b.ps = a.ps)
    (hrep : sp.Rep b s1 w1) (hq2 : ScriptOk b q2) :
    wpv (sp.CrashThenOpen a.name a.ps [b]) (runScript ops q2 s1) (sp.scriptPost b q2) w1 := by
  have hs := sp.script_then_open hrep q2 hq2
  refine ⟨hs.1, hs.2.mono fun v hv => ?_⟩
  have h1 := sp.crashThenOpen_first (sp.rep_safe _ _ _ hrep).2.1 hv
  rw [hnm, hps] at h1
  exact h1

/-- The end of a script whose calls returned Ok, counting each sync that `start_sync` started
and `wait_for_sync` awaited (`View.finalF`): the writer stands for that view. The induction
keeps `Started` while a started sync covers every byte, `Rep` otherwise. -/
theorem script_finalF (sp : Spec ops) (p : List Call) : ∀ (a : View) (f : Bool)
    (s : Writer Blob Append) (w : World), cond f (sp.Started a s w) (sp.Rep a s w) →
    ScriptOk a p →
    wp (runScript ops p s)
      { ok := fun r w' => ∀ s', r = .Ok s' → sp.Rep (View.finalF (a, f) p).1 s' w'
        panic := True, crash := fun _ => True, div := True } w := by
  induction p with
  | nil =>
    intro a f s w h _
    simp only [runScript, wp_pure]
    rintro s' ⟨⟩
    cases f
    · exact h
    · exact sp.started_rep _ _ _ h
  | cons c p ih =>
    intro a f s w h hp
    have hr : sp.Rep a s w := by
      cases f
      · exact h
      · exact sp.started_rep _ _ _ h
    -- A call that returns the writer it was given, which stands for the same view, keeps the
    -- invariant.
    have hkeep : ∀ w', sp.Rep a s w' → cond f (sp.Started a s w') (sp.Rep a s w') :=
      fun w' h' => by
        cases f
        · exact h'
        · exact sp.started_keep a s w w' h h'
    cases c with
    | append data =>
      obtain ⟨hfit, hp'⟩ := hp
      simp only [runScript]
      rw [wp_bind]
      refine wp_mono (sp.append_spec a s w data hr hfit).1 (fun r w' hr' => ?_)
        (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
      obtain ⟨s', v, rfl, -, hrep⟩ := hr'
      rw [Post.bind_ok]
      exact ih _ false _ _ hrep hp'
    | size =>
      obtain ⟨v, he, -⟩ := sp.size_spec a s w hr
      simp only [runScript]
      rw [he, pure_bind]
      exact ih a f s w h hp
    | needsSync =>
      obtain ⟨v, he, -⟩ := sp.needsSync_spec a s w hr
      simp only [runScript]
      rw [he, pure_bind]
      exact ih a f s w h hp
    | read buf off =>
      obtain ⟨hlo, hhi, hp'⟩ := hp
      simp only [runScript]
      rw [wp_bind]
      refine wp_mono (sp.read_spec a s w buf off hr (Or.inr ⟨hlo, hhi⟩)).1 (fun r w' hr' => ?_)
        (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
      rw [Post.bind_ok]
      exact ih a f s w' (hkeep w' hr'.2) hp'
    | tryRead buf off =>
      obtain ⟨hlo, hhi, hp'⟩ := hp
      simp only [runScript]
      rw [wp_bind]
      refine wp_mono (sp.tryRead_spec a s w buf off hr (Or.inr ⟨hlo, hhi⟩)).1
        (fun r w' hr' => ?_) (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
      rw [Post.bind_ok]
      exact ih a f s w' (hkeep w' hr'.2.1) hp'
    | readAt off len =>
      obtain ⟨-, hlo, hhi, hp'⟩ := hp
      simp only [runScript]
      rw [wp_bind]
      refine wp_mono (sp.readAt_spec a s w off len hr (Or.inr ⟨hlo, hhi⟩)).1
        (fun r w' hr' => ?_) (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
      rw [Post.bind_ok]
      exact ih a f s w' (hkeep w' hr'.2) hp'
    | sync =>
      simp only [runScript]
      rw [wp_bind]
      refine wp_mono (sp.sync_spec a s w hr).1 (fun r w' hr' => ?_) (fun _ => trivial)
        (fun _ _ => trivial) (fun _ => trivial)
      rw [Post.bind_ok]
      cases r with
      | Ok s' => exact ih _ false s' w' hr'.1 hp
      | Err e =>
        show wp (pure (core.result.Result.Err e)) _ w'
        rw [wp_pure]
        rintro _ ⟨⟩
    | startSync =>
      simp only [runScript]
      rw [wp_bind]
      refine wp_mono (sp.startSync_spec a s w hr).1 (fun r w' hr' => ?_) (fun _ => trivial)
        (fun _ _ => trivial) (fun _ => trivial)
      rw [Post.bind_ok]
      cases r with
      | Ok x => exact ih a true x.1 w' hr' hp
      | Err e =>
        show wp (pure (core.result.Result.Err e)) _ w'
        rw [wp_pure]
        rintro _ ⟨⟩
    | waitForSync =>
      simp only [runScript]
      rw [wp_bind]
      cases f with
      | false =>
        refine wp_mono (sp.waitForSync_spec a s w h).1 (fun r w' hr' => ?_) (fun _ => trivial)
          (fun _ _ => trivial) (fun _ => trivial)
        rw [Post.bind_ok]
        cases r with
        | Ok s' => exact ih a false s' w' hr' hp
        | Err e =>
        show wp (pure (core.result.Result.Err e)) _ w'
        rw [wp_pure]
        rintro _ ⟨⟩
      | true =>
        refine wp_mono (sp.waitStarted_spec a s w h).1 (fun r w' hr' => ?_) (fun _ => trivial)
          (fun _ _ => trivial) (fun _ => trivial)
        rw [Post.bind_ok]
        cases r with
        | Ok s' =>
          exact ih _ false s' w' hr'
            (ScriptOk.congr (a := a) (b := { a with synced := a.bytes }) ⟨rfl, rfl, rfl⟩ hp)
        | Err e =>
        show wp (pure (core.result.Result.Err e)) _ w'
        rw [wp_pure]
        rintro _ ⟨⟩

/-- `View.finalS` keeps the blob name and page size of the first view of the script. -/
theorem View.finalS_name_ps (a : View) (p : List Call) :
    (a.finalS p).name = a.name ∧ (a.finalS p).ps = a.ps := by
  obtain ⟨h1, h2, -⟩ := View.finalF_same (a, false) p
  obtain ⟨g1, g2⟩ := View.name_of_mem_trace (View.final_mem_trace a p)
  exact ⟨h1.trans g1, h2.trans g2⟩

/-- The recovery calls, then a script whose calls returned Ok, counting each sync that
`start_sync` started and `wait_for_sync` awaited: the writer stands for `View.finalS` of the
recovered view. -/
theorem open_script_finalS (sp : Spec ops) {nm : BlobName} {c : Bytes} {b : Blob}
    {size : U64} {w : World} {cap : Usize} {cr : cache.CacheRef}
    {p : core.num.nonzero.NonZero U16} (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (hf : Fresh nm c b size w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure p) (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) (q : List Call)
    (hq : ScriptOk (sp.recovered nm p.val.toNat c) q) :
    wp (openThenScript ops b size cap cr buf o q)
      { ok := fun r w' => ∀ s', r = .Ok s' →
          sp.Rep ((sp.recovered nm p.val.toNat c).finalS q) s' w'
        panic := True, crash := fun _ => True, div := True } w := by
  unfold openThenScript
  rw [wp_bind]
  refine wp_mono (sp.recoverRun_spec buf o hf hc hp hcap hroom).1 (fun r w1 hr => ?_)
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  rw [Post.bind_ok]
  cases r with
  | Ok s => exact sp.script_finalF q _ false s w1 (sp.unfailed_rep _ _ _ hr) hq
  | Err e =>
    show wp (pure (core.result.Result.Err e)) _ w1
    rw [wp_pure]
    rintro _ ⟨⟩

/--
The end-to-end statement at every prefix of a script: run a script `q1 ++ q2` of writer calls
from a writer. Once the calls of `q1` returned Ok, a crash anywhere in `q2`, then the recovery
calls in the next run, gives back bytes that start with the bytes synced at the end of `q1`.

Premises: `Rep a s w`, the scope of the script `q1 ++ q2` (`ScriptOk`), and the run of `q1` from
`s` in `w` returned Ok with the writer `s1` in world `w1` (`runScript_append`: the run of
`q1 ++ q2` goes on with `q2` from there).
- The writer `s1` stands for `b := a.finalS q1`, the view at the end of `q1` that counts each
  sync that `start_sync` started and `wait_for_sync` then awaited (`View.stepS`).
- Ok of `q2`: the writer stands for the view at the end of the script.
- Err of `q2` (a call failed and dropped the writer), panic, divergence: as in `script`. The
  world of an Err is one the run passes through.
- In every world the run of `q2` from `s1` passes through, `w1` among them, whose disk is well
  formed: every crash state `d` recovers bytes `X` (what recovery keeps of what `d` shows under
  the blob's name) that start with `b.synced`, and from every fresh handle on those bytes the
  recovery calls return, if all are Ok, a writer that holds `X`, all synced (`CrashThenOpen`).
-/
theorem prefix_then_open (sp : Spec ops) {a : View} {s : Writer Blob Append} {w : World}
    (h : sp.Rep a s w) (q1 q2 : List Call) (hq : ScriptOk a (q1 ++ q2))
    {s1 : Writer Blob Append} {w1 : World}
    (hr : (runScript ops q1 s).result w = .ok (.Ok s1) w1) :
    sp.Rep (a.finalS q1) s1 w1 ∧
      wpv (sp.CrashThenOpen a.name a.ps [a.finalS q1]) (runScript ops q2 s1)
        (sp.scriptPost (a.finalS q1) q2) w1 := by
  obtain ⟨hq1, hq2⟩ := ScriptOk.append hq
  have hw := sp.script_finalF q1 a false s w h hq1
  unfold wp at hw
  rw [hr] at hw
  have hrep : sp.Rep (a.finalS q1) s1 w1 := hw s1 rfl
  obtain ⟨hnm, hps⟩ := View.finalS_name_ps a q1
  exact ⟨hrep, sp.script_after_prefix hnm hps hrep
    (ScriptOk.congr (View.finalF_same (a, false) q1).symm hq2)⟩

/--
From an openable disk, at every prefix of a script: the recovery calls from a handle that
`Storage::open` returned and a script `q1 ++ q2` on the writer they return. Once the recovery
calls and `q1` returned Ok, a crash anywhere in `q2`, then the recovery calls in the next run,
gives back bytes that start with the bytes synced at the end of `q1`.

Premises: those of `recoverRun_spec`, the scope of `q1 ++ q2` from the recovered view
`r := sp.recovered nm ps c`, and the recovery calls and `q1` returned Ok with the writer `s1`
in world `w1` (`openThenScript_append`: the run of `q1 ++ q2` goes on with `q2` from there).
- The writer `s1` stands for `b := r.finalS q1`.
- Ok, Err, panic, divergence of `q2`: as in `script`.
- In every world the run of `q2` from `s1` passes through, `w1` among them: as in
  `prefix_then_open`, every crash state recovers bytes that start with `b.synced`.
-/
theorem open_prefix_then_open (sp : Spec ops) {nm : BlobName} {c : Bytes} {b : Blob}
    {size : U64} {w : World} {cap : Usize} {cr : cache.CacheRef}
    {p : core.num.nonzero.NonZero U16} (buf : core.num.nonzero.NonZero Usize)
    (o : commonware_runtime.ReadOptions) (hf : Fresh nm c b size w) (hc : sp.CacheOk cr w)
    (hp : ops.pageSize cr = pure p) (hcap : cap.val.toNat + p.val.toNat ≤ 2 ^ 64)
    (hroom : c.size + (p.val.toNat + 12) + dataOffset ≤ fileMax) (q1 q2 : List Call)
    (hq : ScriptOk (sp.recovered nm p.val.toNat c) (q1 ++ q2)) {s1 : Writer Blob Append}
    {w1 : World} (hr : (openThenScript ops b size cap cr buf o q1).result w = .ok (.Ok s1) w1) :
    sp.Rep ((sp.recovered nm p.val.toNat c).finalS q1) s1 w1 ∧
      wpv (sp.CrashThenOpen nm p.val.toNat [(sp.recovered nm p.val.toNat c).finalS q1])
        (runScript ops q2 s1) (sp.scriptPost ((sp.recovered nm p.val.toNat c).finalS q1) q2)
        w1 := by
  obtain ⟨hq1, hq2⟩ := ScriptOk.append hq
  have hw := sp.open_script_finalS buf o hf hc hp hcap hroom q1 hq1
  unfold wp at hw
  rw [hr] at hw
  have hrep : sp.Rep ((sp.recovered nm p.val.toNat c).finalS q1) s1 w1 := hw s1 rfl
  obtain ⟨hnm, hps⟩ := View.finalS_name_ps (sp.recovered nm p.val.toNat c) q1
  exact ⟨hrep, sp.script_after_prefix hnm hps hrep
    (ScriptOk.congr (View.finalF_same (sp.recovered nm p.val.toNat c, false) q1).symm hq2)⟩

/-- A script `q1 ++ q2` is the script `q1`, then `q2` on the writer it returns. -/
theorem runScript_append (q1 q2 : List Call) (s : Writer Blob Append) :
    runScript ops (q1 ++ q2) s = runScript ops q1 s >>= fun r => match r with
      | .Ok s' => runScript ops q2 s'
      | .Err e => pure (.Err e) := by
  induction q1 generalizing s with
  | nil => simp only [List.nil_append, runScript, pure_bind]
  | cons c q1 ih =>
    rw [List.cons_append, runScript_cons c (q1 ++ q2), runScript_cons c q1, bind_assoc]
    congr 1
    funext r
    cases r with
    | Ok s' => exact ih s'
    | Err e => simp only [pure_bind]

/-- The recovery calls and a script `q1 ++ q2`: the recovery calls and `q1`, then `q2` on the
writer they return. -/
theorem openThenScript_append (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef)
    (buf : core.num.nonzero.NonZero Usize) (o : commonware_runtime.ReadOptions)
    (q1 q2 : List Call) :
    openThenScript ops b size cap cr buf o (q1 ++ q2) =
      openThenScript ops b size cap cr buf o q1 >>= fun r => match r with
        | .Ok s' => runScript ops q2 s'
        | .Err e => pure (.Err e) := by
  unfold openThenScript
  rw [bind_assoc]
  congr 1
  funext r
  cases r with
  | Ok s => exact runScript_append q1 q2 s
  | Err e => simp only [pure_bind]

end Spec

end Commonware.Proofs.Interface.Paged
