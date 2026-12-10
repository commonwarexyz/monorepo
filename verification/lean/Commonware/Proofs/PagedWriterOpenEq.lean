import Commonware.Proofs.PagedWriterOpenScan

/-!
# `Recovery::open`, `From<Recovery>` and `Writer::new` as equations

The generated `open` (`runtime/src/utils/buffer/paged/writer.rs`) is rewritten, with no
hypothesis, into the program `openM`:

```text
 read_last_valid_page          -> (partial, pages, invalid)        Err: drop the blob, return
 if invalid: trim              resize to pages * (ps + 12), sync   Err: drop partial, blob
 adjusted_capacity             round up to pages, at least two
 if partial and not inert:     zero the other slot (SYNC write)    Err: drop partial, blob
 finish                        seed the tip buffer, drop the partial page buffer, take an
                               id from the cache (one fetch_add on its counter), build the
                               writer
```

The checked arithmetic stays in `openM` as it is in the code. The rules of
`PagedWriterOpen.lean` discharge it. A drop of the future of `open` before its first poll
drops the blob handle. At each await it drops what `openM` holds there, one stack entry per
value (`M.withDrops`): the counted `Arc` of the handle, and after the scan first the partial
page it returned. The trim and the zeroing take those cleanups as `cs`.
-/

namespace Commonware.Proofs.PagedOpen

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedRead
open Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedTip (un uz nextMul)

/-! ## `adjusted_capacity` -/

/-- The capacity `open` gives the tip buffer: the request rounded up to whole pages, and at
least two pages. -/
def adjCap (cap ps : Nat) : Nat := max (nextMul cap ps) (ps * 2)

/--
`adjusted_capacity` returns `adjCap` and does not panic.
Hypotheses: the page size is not zero, and the rounded capacity fits a `usize` (`hcap`).
Rust panics in debug builds when the rounding overflows. Two pages always fit (`h2`).
-/
theorem adjusted_capacity_eq (cap : Usize) (ps : U64) (hps : ps.toNat ≠ 0)
    (h2 : ps.toNat * 2 < 2 ^ 64) (hcap : nextMul (un cap) ps.toNat < 2 ^ 64) :
    adjusted_capacity cap ps = pure (uz (adjCap (un cap) ps.toNat)) := by
  have hun : un (U64.toUsize ps) = ps.toNat := by rw [u64_toUsize]
  have h2' : un (2 : Usize) = 2 := rfl
  unfold adjusted_capacity
  simp only [pure_bind, OpenEnv.next_multiple_of cap (U64.toUsize ps) (by rw [hun]; exact hps)
    (by rw [hun]; exact hcap), hun, Commonware.Proofs.PagedTip.umul (U64.toUsize ps) 2
    (by rw [hun, h2']; exact h2), h2', usize_max_eq, ite_self]
  rw [toNat_toUInt64 hcap, toNat_toUInt64 h2]
  rfl

/-- The adjusted capacity is a whole number of pages. -/
theorem adjCap_mod (cap ps : Nat) (hps : 0 < ps) : adjCap cap ps % ps = 0 := by
  unfold adjCap
  rcases Nat.le_total (nextMul cap ps) (ps * 2) with h | h
  · rw [Nat.max_eq_right h]; exact Nat.mul_mod_right _ _
  · rw [Nat.max_eq_left h]; exact Commonware.Proofs.PagedTip.nextMul_mod cap ps hps

/-! ## The program of `open` -/

section program

variable [core.marker.Destruct Blob]

/-- A result of `open`. -/
abbrev OpenRes := RRes (Writer Blob Recovering)

/-- What the scan returns. -/
abbrev Scan := Option (IoBuf × ActiveChecksum × Bool) × U64 × Bool

/-- The error exit of `open`: the counted `Arc` of the blob handle is dropped, then the error
is returned. -/
def failOpen (b : Std.Arc Blob) (e : RErr) : M OpenRes := do
  core.mem.drop_glue b
  pure (.Err e)

/-- The error exit of `open` after the scan: the partial page the scan returned is dropped,
then `failOpen`. -/
def failPart (b : Std.Arc Blob) (part : Option (IoBuf × ActiveChecksum × Bool)) (e : RErr) :
    M OpenRes := do
  core.mem.drop_glue part
  failOpen b e

/-- The trim of an invalid tail (writer.rs:191-199): resize to whole valid pages, then sync.
A drop of the future at either await runs the cleanups `cs`, one stack entry each. -/
def trim (cs : List (M Unit)) (b : Blob) (ps pages : U64) : M (RRes Unit) := do
  let pps ← U64.add ps 12
  let len ← U64.mul pages pps
  let r ← M.withDrops cs (← commonware_runtime.Blob.resize b len)
  match r with
  | .Err e => pure (.Err e)
  | .Ok _ => do
    let r2 ← M.withDrops cs (← commonware_runtime.Blob.sync b)
    pure r2

/-- The zeroing of the slot that does not hold `a` (writer.rs:212-227): one SYNC write of six
zero bytes at the slot of the last page. A drop of the future at the await runs the cleanups
`cs`, one stack entry each. -/
def zeroSlot (cs : List (M Unit)) (st : SyncState) (b : Blob) (ps pages : U64)
    (a : ActiveChecksum) : M (RRes Unit × SyncState) := do
  let pps ← U64.add ps 12
  let t1 ← U64.mul pages pps
  let t2 ← U64.sub t1 12
  let off ← U64.add t2 (6 * slotIndex (otherSlot a.slot)).toUInt64
  M.withDrops cs (SyncState.write_at.closure_0 st b off
    (slotBytes 0 0 : alloc.vec.Vec U8 alloc.alloc.Global) ⟨3⟩)

/-- A run of `trim` does not see its cleanups. -/
theorem wp_trim_cleanup (cs : List (M Unit)) (b : Blob) (ps pages : U64) (Q : Post (RRes Unit))
    (w : World) : wp (trim cs b ps pages) Q w = wp (trim [] b ps pages) Q w := by
  refine wp_congr_erase ?_ Q w
  unfold trim
  simp only [M.erase_bind, M.erase_withDrops]
  congr 1; funext pps; congr 1; funext len; congr 1; funext fut; congr 1; funext r
  cases r <;> simp only [M.erase_bind, M.erase_withDrops]

/-- A run of `zeroSlot` does not see its cleanups. -/
theorem wp_zeroSlot_cleanup (cs : List (M Unit)) (st : SyncState) (b : Blob) (ps pages : U64)
    (a : ActiveChecksum) (Q : Post (RRes Unit × SyncState)) (w : World) :
    wp (zeroSlot cs st b ps pages a) Q w = wp (zeroSlot [] st b ps pages a) Q w := by
  refine wp_congr_erase ?_ Q w
  unfold zeroSlot
  simp only [M.erase_bind, M.erase_withDrops]

/-- The end of `open` (writer.rs:229-250): the bytes of the partial page buffer, or of an empty
buffer, seed the tip buffer, that buffer is dropped, and the writer takes its id from the
counter of the cache. -/
def finish (b : Std.Arc Blob) (cr : cache.CacheRef) (ps pages : U64) (cap : Usize) (st : SyncState)
    (part : Option (IoBuf × ActiveChecksum × Bool)) : M OpenRes := do
  let cp ← (match part with
    | some _ => U64.sub pages 1
    | none => pure pages)
  let off ← U64.mul cp ps
  let data ← core.option.Option.unwrap_or_default (part.map (·.1))
  let bytes ← core.convert.AsRef.as_ref (T := Array U8) data
  let buffer ← tip.Buffer.«from» off bytes cap (U64.toUsize ps)
  core.mem.drop_glue data
  let id ← cache.CacheRef.next_id' cr
  pure (.Ok ⟨.mk, b, cp, part.map (·.2.1), part.map (·.2.1), st, id, cr, buffer⟩)

/-- `open` after the trim (writer.rs:200-250), for the scan result `x` and the state `st0`
the trim left: the capacity, the zeroing of a slot that is not inert, the writer. -/
def openTail (b : Std.Arc Blob) (cr : cache.CacheRef) (ps : U64) (cap : Usize) (x : Scan)
    (st0 : SyncState) : M OpenRes := do
  let cap' ← adjusted_capacity cap ps
  let z ← (match x.1 with
    | some (_, a, false) =>
      zeroSlot [core.mem.drop_glue x.1, core.mem.drop_glue b] st0 b.val ps x.2.1 a
    | _ => pure (.Ok (), st0))
  match z.1 with
  | .Err e => failPart b x.1 e
  | .Ok _ => finish b cr ps x.2.1 cap' z.2 x.1

/-- What `Recovery::open` does. -/
def openM (b : Std.Arc Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef) : M OpenRes := do
  let ps : U64 := (WriterEnv.pageSizeOf cr).val.toUInt64
  let r ← M.withDrop (core.mem.drop_glue b)
    (Writer_Append.read_last_valid_page.closure_0 b.val size ps)
  match r with
  | .Err e => failOpen b e
  | .Ok x => do
    let t ← (if x.2.2 then trim [core.mem.drop_glue x.1, core.mem.drop_glue b] b.val ps x.2.1
      else pure (.Ok ()))
    match t with
    | .Err e => failPart b x.1 e
    | .Ok _ => openTail b cr ps cap x (if x.2.2 then .Clean else .Dirty)

set_option hygiene false in
/-- The part of the proof of `open_eq` after the trim: capacity, zeroing, finish. -/
local macro "open_tail" : tactic => `(tactic| (
  congr 1
  funext cap'
  cases part with
  | none => simp [finish]
  | some x =>
    obtain ⟨buf, a, inert⟩ := x
    cases inert with
    | true => simp [finish]
    | false =>
      simp only [zeroSlot, Slot.other_eq, Slot.offset_eq, widen_usize_u64_eq,
        Checksum.slot_bytes_eq, OpenEnv.to_vec, sync_eq, dont_cache_eq, sync_or_dont_cache,
        SyncState.write_at, ArcBlob.syncState_write_at_eq, pure_bind, bind_assoc,
        Bool.false_eq_true, ite_false]
      congr 1; funext t1
      congr 1; funext t2
      congr 1; funext t3
      congr 1; funext t4
      congr 1; funext z
      obtain ⟨r, st⟩ := z
      cases r with
      | Ok u => simp [finish]
      | Err e =>
        simp [failPart, failOpen, core.ops.try_trait.FromResidual.from_residual,
          core.convert.From.from, PathEnv.drop_cache]))

set_option maxHeartbeats 600000 in
/-- The generated `open` puts the blob handle in a new counted `Arc` (writer.rs:182), then
runs `openM` on it. A drop of the future before its first poll drops the blob handle. No
hypotheses. -/
theorem open_eq (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef) :
    Writer_Recovering.«open».closure_0 b size cap cr =
      M.onDrop (core.mem.drop_glue b) (Std.Arc.new b >>= fun a => openM a size cap cr) := by
  unfold Writer_Recovering.«open».closure_0 openM
  simp only [M.onDrops_pure_bind, M.onDrops_singleton, M.withDrops_singleton,
    WriterEnv.page_size, widen_u64_eq, pure_bind,
    Writer_Append.read_last_valid_page, openTail, ArcBlob.resize_eq, ArcBlob.sync_eq]
  refine congrArg (M.onDrop (core.mem.drop_glue b)) ?_
  refine congrArg (Std.Arc.new b >>= ·) (funext fun a => ?_)
  congr 1
  funext r
  cases r with
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, failOpen, PathEnv.drop_cache]
  | Ok x =>
    obtain ⟨part, pages, invalid⟩ := x
    simp only [core.ops.try_trait.Try.branch, pure_bind]
    cases invalid with
    | false =>
      simp only [Bool.false_eq_true, ite_false, pure_bind]
      open_tail
    | true =>
      simp only [ite_true, trim, bind_assoc]
      congr 1; funext t1
      congr 1; funext t2
      congr 1; funext fut
      show (M.withDrops _ fut >>= _) = (M.withDrops _ fut >>= _)
      congr 1; funext r1
      cases r1 with
      | Err e =>
        simp [failPart, failOpen, core.ops.try_trait.FromResidual.from_residual,
          core.convert.From.from, PathEnv.drop_cache]
      | Ok u =>
        simp only [pure_bind, bind_assoc]
        congr 1; funext fut2
        show (M.withDrops _ fut2 >>= _) = (M.withDrops _ fut2 >>= _)
        congr 1; funext r2
        cases r2 with
        | Err e =>
          simp [failPart, failOpen, core.ops.try_trait.FromResidual.from_residual,
            core.convert.From.from, PathEnv.drop_cache]
        | Ok u2 =>
          simp only [pure_bind]
          open_tail

end program

/-! ## `From<Recovery>` and `Writer::new` -/

/-- The append writer with the fields of a recovery writer (writer.rs:441-458). -/
def toAppend {B : Type} (s : Writer B Recovering) : Writer B Append :=
  ⟨.mk, s.blob, s.current_page, s.partial_page_state, s.durable_page_state, s.sync_state, s.id,
    s.cache_ref, s.buffer⟩

/-- `From<Recovery<B>> for Writer<B>` copies every field. It runs no I/O and cannot fail. No
hypotheses. -/
theorem from_eq {B : Type} (s : Writer B Recovering) :
    Writer_Append.From_commonware_runtime_utils_buffer_paged_writer_Writer.«from» s =
      pure (toAppend s) := rfl

section newProgram

variable [core.marker.Destruct Blob]

/-- `Writer::new` is `Recovery::open` followed by the field copy (writer.rs:464-473). An
error of `open` is returned as it is. A drop of either future before its first poll drops
the blob handle. No hypotheses. -/
theorem new_eq (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef) :
    Writer_Append.new.closure_0 b size cap cr = M.onDrop (core.mem.drop_glue b) (do
      let r ← M.onDrop (core.mem.drop_glue b) (Std.Arc.new b >>= fun a => openM a size cap cr)
      match r with
      | .Ok s => pure (.Ok (toAppend s))
      | .Err e => pure (.Err e)) := by
  unfold Writer_Append.new.closure_0
  simp only [M.onDrops_pure_bind, M.onDrops_singleton, Writer_Recovering.«open», pure_bind,
    open_eq]
  refine congrArg (M.onDrop (core.mem.drop_glue b)) ?_
  show (M.onDrop _ (Std.Arc.new b >>= fun a => openM a size cap cr) >>= _) = _
  congr 1
  funext r
  cases r with
  | Ok s =>
    simp only [core.ops.try_trait.Try.branch, pure_bind, core.convert.Into.into,
      core.convert.From.from, from_eq]
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from]

end newProgram

end Commonware.Proofs.PagedOpen
