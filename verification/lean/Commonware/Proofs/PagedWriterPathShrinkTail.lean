import Commonware.Std.WrapperLaws
import Commonware.Proofs.PagedWriterPathShrink
import Commonware.Proofs.PagedWriterJournal
import Commonware.Proofs.Glue.PagedRead

/-!
# `Recovery::shrink_to_partial` and `Recovery::shrink`

The two private helpers of `Recovery::truncate` in
`runtime/src/utils/buffer/paged/writer.rs`, as extracted: first as equations of computations,
then as rules on the model blob for a writer that was just synced.

```text
 shrink(target)                      q = target / page size, r = target % page size
   sync                              the source page must be durable
   resize to (q + [r > 0]) pages     only when the page count changes. Not atomic at a crash
   r = 0: forget the partial page, current_page := q, empty tip. The resize stays unsynced
   r > 0: shrink_to_partial
            current_page := q
            read page q, check it covers r bytes
            tip := the first r bytes of the page
            sync_shrunk_page         stage, publish, retire: three SYNC writes
            partial_page_state := durable_page_state := the new checksum
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedShrink

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open commonware_runtime.iobuf.buf (IoBuf)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedOpen (OpenEnv)
open Commonware.Proofs.PagedTip (un uz)

/-! ## `shrink_to_partial` as an equation -/

/-- `ReadOptions::DONT_CACHE` is bit 0. -/
theorem read_dont_cache_eq : commonware_runtime.ReadOptions.DONT_CACHE = pure ⟨1⟩ := by
  unfold commonware_runtime.ReadOptions.DONT_CACHE
  rfl

section eqn

variable {B : Type} [commonware_runtime.Blob B]

/--
What `shrink_to_partial` does (writer.rs:380-424). The page is read and validated, the tip
buffer becomes its first `r` bytes, and `sync_shrunk_page` publishes the shorter checksum.
The buffer of the page is dropped on every path after the read, and a drop of the future at
the publication drops it. An error returns the writer as it is at that point. The caller
drops it. The future borrows the writer and owns nothing else: a drop of it before its first
poll runs nothing. A drop at an await runs the cleanups `lent` of the lender on the writer
as it is there, after the drop of the page buffer.
-/
def shrinkToPartial (s : Writer B Recovering) (q r ps tail : U64)
    (lent : List (Writer B Recovering → M Unit) := []) :
    M (core.result.Result Unit RErr × Writer B Recovering) :=
  M.onDrops [] do
  let res ← M.withDrops (lent.map fun e => e (s.withPage q))
    (← get_page_with_checksum_from_blob s.blob q ps ⟨1⟩)
  match res with
  | .Err e => pure (.Err e, s.withPage q)
  | .Ok (buf, old) => do
    let n ← IoBuf.len' buf
    if U64.lt (Usize.toU64 n) r then do
      core.mem.drop_glue buf
      pure (.Err .InvalidChecksum, s.withPage q)
    else do
      let page ← core.convert.AsRef.as_ref (Self := IoBuf) (T := Array U8) buf
      let data ← core.ops.index.Index.index (Self := Array U8)
        (Idx := core.ops.range.RangeTo Usize) page ⟨U64.toUsize r⟩
      let x ← tip.Buffer.replace s.buffer tail data
      let y ← shrunkPage (s.withPageBuf q x.2) q ps (U64.toU16 r)
        (Std.crc32 data) old ((fun _ => core.mem.drop_glue buf) :: lent)
      match y.1 with
      | .Err e => do
        core.mem.drop_glue buf
        pure (.Err e, y.2)
      | .Ok a => do
        core.mem.drop_glue buf
        pure (.Ok (), { y.2 with partial_page_state := some a, durable_page_state := some a })

end eqn

section eqn2

variable {B : Type} [commonware_runtime.Blob B]

/-- The generated `shrink_to_partial` is `shrinkToPartial`, for every `lent`. No hypotheses. -/
theorem shrink_to_partial_eq (s : Writer B Recovering) (q r ps tail : U64)
    (lent : List (Writer B Recovering → M Unit)) :
    Writer_Recovering.shrink_to_partial.closure_0 s q r ps tail lent =
      shrinkToPartial s q r ps tail lent := by
  unfold Writer_Recovering.shrink_to_partial.closure_0 shrinkToPartial
  simp only [M.onDrops_pure_bind, read_dont_cache_eq, pure_bind, Future.await, bind_assoc]
  congr 2
  funext fut
  congr 1
  funext res
  cases res with
  | Err e => simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from]
  | Ok p =>
    obtain ⟨buf, old⟩ := p
    simp only [core.ops.try_trait.Try.branch, pure_bind]
    congr 1
    funext n
    split
    · rfl
    · simp only [pure_bind, commonware_cryptography.crc32.Crc32.checksum_eq,
        Writer_Recovering.sync_shrunk_page, sync_shrunk_page_eq, bind_assoc]
      congr 1
      funext page
      congr 1
      funext data
      congr 1
      funext x
      congr 1
      funext y
      obtain ⟨ry, sy⟩ := y
      cases ry <;> simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]

end eqn2

/-! ## Unsigned 64 bit arithmetic of `shrink` -/

theorem u64_inRange (n : Nat) (h : n < 2 ^ 64) : RInt.InRange U64 (n : Int) := by
  have hs : RInt.signed U64 = false := rfl
  have hb : RInt.bits U64 = 64 := rfl
  simp only [RInt.InRange, RInt.minVal, RInt.maxVal, RInt.lo, RInt.hi, hs, hb,
    Bool.false_eq_true, ite_false]
  omega

/-- A range check on a natural number below `2^64` returns the `u64` with that value. -/
theorem u64_check (n : Nat) (h : n < 2 ^ 64) (v : U64) (hv : v.toNat = n) :
    (RInt.check (n : Int) : M U64) = pure v := by
  have hr := u64_inRange n h
  simp only [RInt.check, hr, ite_true]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange hr, toInt_U64, hv]

/-- `u64 / u64` with a nonzero divisor. -/
theorem u64_div (a b : U64) (h : b.toNat ≠ 0) : U64.div a b = pure (a / b) := by
  have ha := a.toNat_lt
  have hb : RInt.toInt b ≠ 0 := by rw [toInt_U64]; omega
  show RInt.div a b = _
  simp only [RInt.div, hb, ite_false]
  rw [toInt_U64, toInt_U64, Int.tdiv_eq_ediv_of_nonneg (by omega), ← Int.natCast_ediv]
  exact u64_check _ (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) ha) _ (UInt64.toNat_div a b)

/-- `u64 % u64` with a nonzero divisor. -/
theorem u64_rem (a b : U64) (h : b.toNat ≠ 0) : U64.rem a b = pure (a % b) := by
  have ha := a.toNat_lt
  have hb : RInt.toInt b ≠ 0 := by rw [toInt_U64]; omega
  have hmin : ¬(RInt.toInt a = RInt.minVal U64 ∧ RInt.toInt b = -1) := by
    rw [toInt_U64 b]; omega
  have hlt : a.toNat % b.toNat < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.mod_le _ _) ha
  have hmod : Int.tmod (RInt.toInt a) (RInt.toInt b) = ((a.toNat % b.toNat : Nat) : Int) := by
    rw [toInt_U64 a, toInt_U64 b, Int.tmod_eq_emod_of_nonneg (by omega), Int.natCast_emod]
  show RInt.rem a b = _
  simp only [RInt.rem, hb, hmin, ite_false, hmod]
  congr 1
  apply RInt.toInt_inj.mp
  rw [RInt.toInt_ofInt_of_inRange (u64_inRange _ hlt), toInt_U64, UInt64.toNat_mod]

theorem u64_gt (a b : U64) : U64.gt a b = decide (b.toNat < a.toNat) := by
  simp [U64.gt, RInt.gt, toInt_U64]

theorem u64_lt (a b : U64) : U64.lt a b = decide (a.toNat < b.toNat) := by
  simp [U64.lt, RInt.lt, toInt_U64]

/-- `u64::checked_add` as a pure function. -/
def cadd (a b : U64) : Option U64 := if a.toNat + b.toNat < 2 ^ 64 then some (a + b) else none

/-- `u64::checked_mul` as a pure function. -/
def cmul (a b : U64) : Option U64 := if a.toNat * b.toNat < 2 ^ 64 then some (a * b) else none

theorem checked_add_eq (a b : U64) : core.num.U64.checked_add a b = pure (cadd a b) := rfl
theorem checked_mul_eq (a b : U64) : core.num.U64.checked_mul a b = pure (cmul a b) := rfl

theorem cadd_some {a b : U64} (h : a.toNat + b.toNat < 2 ^ 64) :
    ∃ v, cadd a b = some v ∧ v.toNat = a.toNat + b.toNat :=
  ⟨a + b, by simp [cadd, h], by rw [UInt64.toNat_add]; exact Nat.mod_eq_of_lt h⟩

theorem cmul_some {a b : U64} (h : a.toNat * b.toNat < 2 ^ 64) :
    ∃ v, cmul a b = some v ∧ v.toNat = a.toNat * b.toNat :=
  ⟨a * b, by simp [cmul, h], by rw [UInt64.toNat_mul]; exact Nat.mod_eq_of_lt h⟩

/-! ## `shrink` as an equation -/

section eqnS

variable {B : Type} [core.marker.Destruct B] [commonware_runtime.Blob B]

/-- The last step of `shrink` (writer.rs:364-376): publish a shorter partial page, or forget
the partial page at a page boundary. A failed `shrink_to_partial` drops the writer. The writer
is lent to `shrink_to_partial`: a drop of the future while it runs drops the writer as that
call holds it there. -/
def shrinkFinish (s : Writer B Recovering) (q r ps tail : U64) :
    M (core.result.Result (Writer B Recovering) RErr) :=
  if U64.gt r 0 then do
    let x ← shrinkToPartial s q r ps tail [fun s' => core.mem.drop_glue s']
    match x.1 with
    | .Ok _ => pure (.Ok x.2)
    | .Err e => do
      core.mem.drop_glue x.2
      pure (.Err e)
  else do
    let y ← tip.Buffer.replace s.buffer tail #[]
    pure (.Ok (s.atBoundary q y.2))

/-- The resize of `shrink` (writer.rs:359-363): only when the physical size changes. A
failed resize drops the writer. The sync state is lent to the resize: a drop of the future
during the resize drops the writer with the state the resize holds there. -/
def shrinkResize (s : Writer B Recovering) (q r ps tail newSize curSize : U64) :
    M (core.result.Result (Writer B Recovering) RErr) :=
  if newSize != curSize then do
    let x ← resizeSt s.sync_state s.blob newSize
      [fun st => core.mem.drop_glue { s with sync_state := st }]
    match x.1 with
    | .Err e => do
      core.mem.drop_glue { s with sync_state := x.2 }
      pure (.Err e)
    | .Ok _ => shrinkFinish { s with sync_state := x.2 } q r ps tail
  else shrinkFinish s q r ps tail

/-- The physical size `shrink` computes for the writer (writer.rs:346-355). -/
def curSize (s : Writer B Recovering) (pps : U64) : Option U64 :=
  if s.partial_page_state.isSome then
    match cadd s.current_page 1 with
    | some p => cmul p pps
    | none => none
  else cmul s.current_page pps

/-- `shrink` after its sync (writer.rs:334-376): the checked sizes, then the resize and the
last step. An overflow drops the writer and returns `OffsetOverflow`. -/
def shrinkSynced (s : Writer B Recovering) (target ps pps : U64) :
    M (core.result.Result (Writer B Recovering) RErr) :=
  let fail : M (core.result.Result (Writer B Recovering) RErr) := do
    core.mem.drop_glue s
    pure (.Err .OffsetOverflow)
  if ps == 0 then M.panic
  else
    match cadd (target / ps) (if U64.gt (target % ps) 0 then 1 else 0) with
    | none => fail
    | some pages =>
      match cmul pages pps with
      | none => fail
      | some newSize =>
        match cmul (target / ps) ps with
        | none => fail
        | some tail =>
          match curSize s pps with
          | none => fail
          | some cur => shrinkResize s (target / ps) (target % ps) ps tail newSize cur

/-- What `shrink` does (writer.rs:325-377): the page size, a sync that consumes the writer,
then `shrinkSynced` on the writer the sync returns. A drop of the future before its first
poll drops the writer. During the sync the writer is moved into it: the await owes an entry
that runs nothing (the drop flag of the writer is false). -/
def shrinkM (s : Writer B Recovering) (target : U64) :
    M (core.result.Result (Writer B Recovering) RErr) :=
  M.onDrop (core.mem.drop_glue s) <|
  let ps : U64 := (WriterEnv.pageSizeOf s.cache_ref).val.toUInt64
  match cadd ps 12 with
  | none => do
    core.mem.drop_glue s
    pure (.Err .OffsetOverflow)
  | some pps => do
    let r1 ← M.withDrops [pure ()] (Writer.sync.closure_0 s)
    match r1 with
    | .Err e => pure (.Err e)
    | .Ok s1 => shrinkSynced s1 target ps pps

end eqnS

section eqnS2

variable {B : Type} [core.marker.Destruct B] [commonware_runtime.Blob B]

/-- The tail of `shrink` after the sizes are known: the resize and the last step. -/
local macro "shrink_tail" : tactic => `(tactic| (
  unfold shrinkResize shrinkFinish
  simp only [SyncState.resize, resize_state_eq, Future.await, pure_bind, bind_assoc,
    Writer_Recovering.shrink_to_partial, shrink_to_partial_eq]
  split
  · congr 1
    funext x
    obtain ⟨rx, sx⟩ := x
    cases rx with
    | Err e =>
      simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        core.mem.drop_glue_if]
    | Ok u =>
      simp only [pure_bind]
      split
      · congr 1
        funext y
        obtain ⟨ry, sy⟩ := y
        cases ry <;> simp [core.ops.try_trait.FromResidual.from_residual,
          core.convert.From.from, core.mem.drop_glue_if]
      · rfl
  · split
    · congr 1
      funext y
      obtain ⟨ry, sy⟩ := y
      cases ry <;> simp [core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from, core.mem.drop_glue_if]
    · rfl))

/-- The generated `shrink` is `shrinkM`. No hypotheses.
The sync is the extracted `Writer::sync`, left as it is. -/
theorem shrink_eq (s : Writer B Recovering) (target : U64) :
    Writer_Recovering.shrink.closure_0 s target = shrinkM s target := by
  unfold Writer_Recovering.shrink.closure_0 shrinkM
  simp only [M.onDrops_pure_bind, M.onDrops_singleton, M.onDrop_pure_bind, WriterEnv.page_size,
    widen_u64_eq, pure_bind, checked_add_eq,
    checked_mul_eq, core.option.Option.ok_or_eq, core.ops.try_trait.Try.branch]
  congr 1
  cases h1 : cadd (WriterEnv.pageSizeOf s.cache_ref).val.toUInt64 12 with
  | none =>
    simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
      core.mem.drop_glue_if]
  | some pps =>
    simp only [pure_bind, Writer.sync, Future.await, bind_assoc]
    congr 1
    funext r1
    cases r1 with
    | Err e =>
      simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        core.mem.drop_glue_if]
    | Ok s1 =>
      simp only [pure_bind]
      generalize (WriterEnv.pageSizeOf s.cache_ref).val.toUInt64 = ps at h1 ⊢
      unfold shrinkSynced
      by_cases hz : ps = 0
      · subst hz; simp [massert]
      · have hne : ps.toNat ≠ 0 := fun h => hz (UInt64.toNat_inj.mp h)
        have hb : (ps == 0) = false := by simp [hz]
        simp only [hb, massert, Bool.not_false, ite_true, pure_bind, u64_div _ _ hne,
          u64_rem _ _ hne, core.convert.From.from, Bool.false_eq_true, ite_false]
        cases h2 : cadd (target / ps) (if U64.gt (target % ps) 0 = true then 1 else 0) with
        | none =>
          simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
            core.mem.drop_glue_if]
        | some pages =>
          simp only [pure_bind]
          cases h3 : cmul pages pps with
          | none =>
            simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
              core.mem.drop_glue_if]
          | some newSize =>
            simp only [pure_bind]
            cases h4 : cmul (target / ps) ps with
            | none =>
              simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
                core.mem.drop_glue_if]
            | some tail =>
              simp only [pure_bind, core.option.Option.is_some, OpenEnv.and_then,
                Writer_Recovering.shrink.closure_0.closure_0, checked_mul_eq]
              cases hp : s1.partial_page_state.isSome
              · simp only [Bool.false_eq_true, ite_false, pure_bind, curSize, hp]
                cases h5 : cmul s1.current_page pps with
                | none =>
                  simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
                    core.mem.drop_glue_if]
                | some cur =>
                  simp only [pure_bind]
                  shrink_tail
              · simp only [ite_true, pure_bind, curSize, hp]
                cases h5 : cadd s1.current_page 1 with
                | none =>
                  simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
                    core.mem.drop_glue_if]
                | some p =>
                  simp only [pure_bind]
                  cases h6 : cmul p pps with
                  | none =>
                    simp [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
                      core.mem.drop_glue_if]
                  | some cur =>
                    simp only [pure_bind]
                    shrink_tail

end eqnS2

/-! ## Helpers on the model blob -/

section helpers

variable {w : World} {f : File} {nm : BlobName}

/-- A state that is not `Pending` says the same of every idle world with the same file. -/
theorem syncRel_transfer {id : Nat} {st : SyncState} {w' : World} (h : SyncRel id f w st)
    (hi' : w'.pending = []) (hns : ∀ c, st ≠ .Pending c) : SyncRel id f w' st := by
  cases h with
  | clean _ hpin => exact .clean hi' hpin
  | dirty _ => exact .dirty hi'
  | busy t _ _ => exact absurd rfl (hns _)
  | done t r _ _ _ _ => exact absurd rfl (hns _)

theorem syncRel_idle {id : Nat} {st : SyncState} (h : SyncRel id f w st)
    (hns : ∀ c, st ≠ .Pending c) : w.pending = [] := by
  cases h with
  | clean hi _ => exact hi
  | dirty hi => exact hi
  | busy t _ _ => exact absurd rfl (hns _)
  | done t r _ _ _ _ => exact absurd rfl (hns _)

/--
The page read of `shrink_to_partial` on the blob of a writer, in an idle world, with the
buffer handles `hs` the caller holds. A crash adds no crash content. Otherwise the call
returns a `PageOutcome` of the visible bytes, its buffer a new handle in memory valid with
`hs` that reaches new cells only, in an idle world with the same file, and every cell that
existed keeps its contents, so `hs` keep their cells. It never panics.
-/
theorem wp_readPage {b : Blob} (hh : Held b.id f nm w) (hi : w.pending = []) (q ps : U64)
    (o : commonware_runtime.ReadOptions) {hs : List Buf.Handle} (hb : Buf.Bufs w hs)
    (Q : Post (core.result.Result (IoBuf × ActiveChecksum) RErr))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (Cuts f)) w' → Q.crash w')
    (hok : ∀ r w', Held b.id f nm w' → w'.pending = [] →
      Commonware.Proofs.Glue.Laws.PageOutcome w' f.visible q ps r →
      Buf.Bufs w' (Commonware.Proofs.Glue.Laws.pageHandles r ++ hs) →
      Buf.Keeps (Buf.foot w hs) w w' → Buf.Keeps (List.range w.cells.length) w w' →
      Buf.FootFrom [] w w' (Commonware.Proofs.Glue.Laws.pageHandles r) → Q.ok r w') :
    wp (do
      let fut ← get_page_with_checksum_from_blob b q ps o
      Future.await fut) Q w := by
  have hcs : CrashSafe (FileIn b.id nm (Cuts f)) w :=
    (crashSafe_idle_iff hi hh.plain).mpr fun _ h => h
  refine wp_mono
    (Commonware.Proofs.Glue.Laws.get_page_spec hi hh.fresh hh.plain.handle q ps o hb)
    (fun r w' h => ?_) False.elim (fun w' h => ?_) False.elim
  · obtain ⟨hout, hd, hi', hf', hb', hk, -, hkr, -, hff⟩ := h
    exact hok r w' ⟨hf', by rw [hd]; exact hh.wf, by rw [hd]; exact hh.plain⟩ hi' hout hb' hk
      hkr hff
  · rw [h.2]
    exact hcrash _ (CrashSafe.cutAt hcs hi rfl)

/-- The accepted page of a read of page `q` with physical bytes `d0`: the checksum `old`
validates `d0`, and the returned buffer shows the first `old.len` bytes of `d0`. -/
theorem pageOutcome_ok {w' : World} {v d0 : Bytes} {q ps : U64} {buf : IoBuf}
    {old : ActiveChecksum}
    (hpg : v.extract (q.toNat * (ps.toNat + 12)) (q.toNat * (ps.toNat + 12) + (ps.toNat + 12))
      = d0)
    (hout : Commonware.Proofs.Glue.Laws.PageOutcome w' v q ps (.Ok (buf, old))) :
    pageResult d0 = some old ∧ Buf.view w' (.buf buf) = some (d0.extract 0 old.len.toNat) := by
  simp only [Commonware.Proofs.Glue.Laws.PageOutcome, Commonware.Proofs.Glue.Laws.PageIn,
    hpg] at hout
  rcases hout with ⟨-, h⟩ | ⟨_, h, -⟩
  · exact h
  · cases h

end helpers

/-! ## Pages under a resize -/

/-- A resize keeps every page that lies below the new length. -/
theorem pageAt_applyResize (ps : Nat) (c : Bytes) (len i : Nat)
    (hlen : (i + 1) * (ps + 12) ≤ len) (hsz : (i + 1) * (ps + 12) ≤ c.size) :
    pageAt ps (applyResize c len) i = pageAt ps c i :=
  pageAt_congr ps _ _ i (by rw [size_applyResize]; exact hlen) hsz fun j _ hj => by
    rw [getD_applyResize, ite_eq_left (by omega)]

/-! ## `shrink_to_partial` on the model blob -/

theorem toU16_toNat (r : U64) (h : r.toNat < 65536) : (U64.toU16 r).toNat = r.toNat := by
  show (RInt.cast r : U16).toNat = _
  rw [toNat_cast_U64_U16', toInt_U64]
  omega

/-- The slice `&page[..r]` of the bytes a page read returned. -/
theorem index_prefix (d0 : Bytes) (n : Nat) (r : U64) (hr : r.toNat ≤ n) (hn : n ≤ d0.size) :
    core.ops.index.Index.index (Self := Array U8) (Idx := core.ops.range.RangeTo Usize)
      (d0.extract 0 n) ⟨U64.toUsize r⟩ = pure (d0.extract 0 r.toNat) := by
  show (if (RInt.cast r : Usize).val.toNat ≤ (d0.extract 0 n).size then
    pure ((d0.extract 0 n).extract 0 (RInt.cast r : Usize).val.toNat) else M.panic) = _
  rw [toNat_cast_U64_Usize, ite_eq_left (by rw [Array.size_extract]; omega),
    Array.extract_extract, Nat.zero_add, Nat.zero_add, Nat.min_eq_left hr]

/-- The page `m` keeps the first `n` bytes of `d0`, and if `d0` validates to a checksum that
covers at least `n` bytes then so does `m`. Nothing is assumed of `d0`: a page below
`current_page` need not be valid. -/
def KeepsPrefix (d0 : Bytes) (n : Nat) (m : Bytes) : Prop :=
  m.extract 0 n = d0.extract 0 n ∧
    ((∃ c0, pageResult d0 = some c0 ∧ n ≤ c0.len.toNat) →
      ∃ x, pageResult m = some x ∧ n ≤ x.len.toNat)

theorem KeepsPrefix.refl (d0 : Bytes) (n : Nat) : KeepsPrefix d0 n d0 :=
  ⟨rfl, fun h => h⟩

theorem HoldsPrefix.keeps {d0 m : Bytes} {n : Nat} (h : HoldsPrefix d0 n m) :
    KeepsPrefix d0 n m := by
  obtain ⟨x, hx, hl, he⟩ := h
  exact ⟨he, fun _ => ⟨x, hx, hl⟩⟩

section partialRule

variable {w : World} {f : File} {nm : BlobName}

/--
`shrink_to_partial` on the model blob (writer.rs:380-424), as a rule with the three outcomes.
`d0` is page `q` in every crash content before the call (`hpre`). Nothing is assumed of its
validity: the function reads and validates it.

- Crash, or an error (the read fails, no slot verifies, the page covers fewer than `r` bytes,
  or `sync_shrunk_page` fails): every crash state holds a crash content of before with page
  `q` swapped for a page that keeps the first `r` bytes of `d0` and validates far enough if
  `d0` did (`KeepsPrefix`). An error returns a writer with the same blob and cache, whose
  count is live.
- Ok: the page validated to a checksum that covers at least `r` bytes. The state is
  `Clean`, `current_page` is `q`, the tip buffer holds exactly the first `r` bytes of `d0`
  at `tail`, both checksum fields hold a checksum `a` of length `r`, and a read sees the file
  of before with page `q` swapped for a page that validates to `a`, has an inert other slot
  and keeps the first `r` bytes of `d0`. The count of the blob's `Arc` is live and outside
  the footprint of the new tip.
- Ok and Err: of the cells of the start only those of the old tip buffer changed: the
  replacement of the tip drops it. Ok: the new tip reaches new cells only.

The page may cover exactly `r` bytes: the Rust check is `page_data.len() < partial_bytes`.
It never panics. Hypotheses: `Held`, `SyncRel`, `hns` (no sync in flight: `shrink` synced
first), `hfit` (file limit of the model), `hpre`, `hr0`, `hrps`, `htip`, `htps`, `ha` (the
count of the blob's `Arc` holds a reference), `hcnt` (the old tip does not reach that count).
For every `lent`: a run that is not dropped runs none of the cleanups of the lender.
-/
theorem wp_shrinkToPartial {s : Writer Blob Recovering} {d0 : Bytes} (q r ps tail : U64)
    (hh : Held s.blob.val.id f nm w) (hrel : SyncRel s.blob.val.id f w s.sync_state)
    (hns : ∀ c, s.sync_state ≠ .Pending c)
    (hfit : q.toNat * (ps.toNat + 12) + (ps.toNat + 12) + dataOffset ≤ fileMax)
    (hpre : ∀ c1, Cuts f c1 →
      (q.toNat + 1) * (ps.toNat + 12) ≤ c1.size ∧ pageAt ps.toNat c1 q.toNat = d0)
    (hr0 : 0 < r.toNat) (hrps : r.toNat < ps.toNat)
    (htip : PagedTip.Laws.Inv w [] s.buffer) (htps : un s.buffer.page_size = ps.toNat)
    (ha : s.blob.Alive w)
    (hcnt : s.blob.strong.id ∉ Buf.foot w (handles s))
    (Q : Post (core.result.Result Unit RErr × Writer Blob Recovering))
    (hcrash : ∀ w', CrashSafe (FileIn s.blob.val.id nm
      (ShrunkCut f ps.toNat q.toNat (KeepsPrefix d0 r.toNat))) w' → Q.crash w')
    (herr : ∀ e s' w', w'.pending = [] → w'.Fresh → s'.blob = s.blob →
      s'.cache_ref = s.cache_ref → s.blob.Alive w' → CrashSafe (FileIn s.blob.val.id nm
        (ShrunkCut f ps.toNat q.toNat (KeepsPrefix d0 r.toNat))) w' →
        Buf.CellsOut (Buf.foot w (handles s)) w w' → Buf.Bufs w' (handles s') →
        s.blob.strong.id ∉ Buf.foot w' (handles s') →
        Buf.FootFrom (Buf.foot w (handles s)) w w' (handles s') →
        Q.ok (.Err e, s') w')
    (hok : ∀ w' f' b' a, Held s.blob.val.id f' nm w' → SyncRel s.blob.val.id f' w' .Clean →
      PageSwap ps.toNat q.toNat (fun m => pageResult m = some a ∧ inertB m a = true ∧
        m.extract 0 r.toNat = d0.extract 0 r.toNat) f.visible f'.visible →
      a.len.toNat = r.toNat → PagedTip.Laws.Inv w' [] b' →
      PagedTip.Laws.content w' b' = d0.extract 0 r.toNat →
      b'.offset = tail → b'.page_size = s.buffer.page_size → s.blob.Alive w' →
      s.blob.strong.id ∉ Buf.foot w' [.bufs b'.«prefix», .mut b'.tail] →
      Buf.CellsOut (Buf.foot w (handles s)) w w' →
      Buf.FootFrom [] w w' [.bufs b'.«prefix», .mut b'.tail] →
      Q.ok (.Ok (), s.atPartial q b' a) w')
    {lent : List (Writer Blob Recovering → M Unit)} :
    wp (shrinkToPartial s q r ps tail lent) Q w := by
  have hi := syncRel_idle hrel hns
  have hv := hpre _ (Cuts.visible f)
  have hd0 : d0.size = ps.toNat + 12 := by rw [← hv.2]; exact pageAt_size _ _ _ hv.1
  have hholds : ∀ c1, Cuts f c1 → ShrunkCut f ps.toNat q.toNat (KeepsPrefix d0 r.toNat) c1 :=
    fun c1 h1 => ⟨c1, h1, rfl, fun _ _ => rfl, by
      rw [(hpre c1 h1).2]; exact KeepsPrefix.refl _ _⟩
  unfold shrinkToPartial
  rw [wp_onDrops, wp_call_await_drops]
  refine wp_readPage hh hi q ps ⟨1⟩ htip.bufs _ (fun w' h => ?_)
    (fun res w1 hh1 hi1 hout hb1 hk1 hkr1 hff1 => ?_)
  · simp only [Post.bind_crash]
    exact hcrash w' (CrashSafe.file_mono hholds h)
  · rw [Post.bind_ok]
    -- The old tip keeps its cells across the read.
    have hft1 : Buf.foot w1 (handles s) = Buf.foot w (handles s) := Buf.foot_keeps htip.bufs hk1
    have hbt1 : Buf.Bufs w1 (handles s) :=
      PagedTip.Laws.forget_all (own := Commonware.Proofs.Glue.Laws.pageHandles res) hb1
    have hfo1 : Buf.FootFrom (Buf.foot w (handles s)) w w1 (handles s) :=
      fun c hc => .inl (hft1 ▸ hc)
    have ha1 := alive_of_keeps_range ha hkr1
    have hc1 : Buf.CellsOut [] w w1 := ⟨hkr1.1, fun c hc _ => hkr1.2 c (List.mem_range.mpr hc)⟩
    have hltw : s.blob.strong.id < w.cells.length := by
      obtain ⟨n, l, hn, -⟩ := ha; exact lt_of_holds hn
    have hc1' : Buf.CellsOut (Buf.foot w [.bufs s.buffer.«prefix», .mut s.buffer.tail]) w w1 :=
      hc1.mono fun _ h => absurd h List.not_mem_nil
    have hrel1 := syncRel_transfer hrel hi1 hns
    have hs1 : CrashSafe (FileIn s.blob.val.id nm
        (ShrunkCut f ps.toNat q.toNat (KeepsPrefix d0 r.toNat))) w1 :=
      (crashSafe_idle_iff hi1 hh1.plain).mpr hholds
    cases res with
    | Err e =>
      simp only [wp_pure]
      exact herr e _ w1 hi1 hh1.fresh rfl rfl ha1 hs1 hc1' hbt1
        (show s.blob.strong.id ∉ Buf.foot w1 (handles s) by rw [hft1]; exact hcnt) hfo1
    | Ok p =>
      obtain ⟨buf, old⟩ := p
      have hpg : f.visible.extract (q.toNat * (ps.toNat + 12))
          (q.toNat * (ps.toNat + 12) + (ps.toNat + 12)) = d0 := by
        rw [← page_end]; exact hv.2
      obtain ⟨hres, hbuf⟩ := pageOutcome_ok hpg hout
      -- The read keeps the tip's cells: the tip keeps its invariant beside the page buffer.
      have hbb : Buf.Bufs w1 (.buf buf :: .bufs s.buffer.«prefix» :: .mut s.buffer.tail :: []) :=
        hb1
      obtain ⟨htip1, -, -⟩ := htip.frame hk1
      have htipB := htip1.with (PagedTip.Laws.bufs_unrot hbb)
      obtain ⟨⟨h12, _, hlen0, _⟩, hsl⟩ := pageResult_sound d0 old hres
      rw [hsl] at hlen0
      have hlen : old.len.toNat ≤ d0.size - 12 := hlen0
      have h16 := old.len.toNat_lt
      obtain ⟨a, ha, has⟩ := Buf.buf_view hbb
      rw [hbuf, Option.some.injEq] at ha
      have hbs : Buf.blen buf = old.len.toNat := by
        rw [← has, ← ha, Array.size_extract]; omega
      have hcond : U64.lt (Usize.toU64 ⟨(Buf.blen buf).toUInt64⟩) r =
          decide (old.len.toNat < r.toNat) := by
        rw [u64_lt, PagedTip.toU64_toNat]
        show decide (un (uz (Buf.blen buf)) < r.toNat) = _
        rw [hbs, PagedTip.un_uz _ (by omega)]
      dsimp only
      rw [Buf.buf_len'_eq, pure_bind]
      simp only [hcond]
      by_cases hshort : old.len.toNat < r.toNat
      · simp only [hshort, decide_true, ite_true]
        -- The page buffer is dropped. It reached new cells only.
        rw [wp_bind]
        refine wp_mono (Buf.wp_and (Buf.drop_buf hbb) (Buf.drop_buf_stays buf w1 hbb))
          (fun _ w1b h => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
        obtain ⟨⟨hbb1, hspb, -⟩, hstb⟩ := h
        rw [Post.bind_ok, wp_pure]
        obtain ⟨hib, hfb, -⟩ := idle_of_stays hstb hi1 hh1.fresh
        have hcb := Buf.CellsOut.of_stays hstb
        have hftb : Buf.foot w1b (handles s) = Buf.foot w (handles s) :=
          (hspb.foot hbt1).trans hft1
        exact herr _ _ w1b hib hfb rfl rfl
          (alive_of_cellsOut ha1 hcb (hff1.not_mem List.not_mem_nil hltw))
          (crashSafe_of_stays hs1 hstb) (cellsOut_new hc1' hff1 hcb) hbb1
          (show s.blob.strong.id ∉ Buf.foot w1b (handles s) by rw [hftb]; exact hcnt)
          fun c hc => .inl (by rw [← hftb]; exact hc)
      · have hle : r.toNat ≤ old.len.toNat := Nat.le_of_not_lt hshort
        have hn16 : (U64.toU16 r).toNat = r.toNat := toU16_toNat r (by omega)
        have hconv : ∀ c', ShrunkCut f ps.toNat q.toNat (ShrinkStep d0 old (U64.toU16 r)
            (Std.crc32 (d0.extract 0 r.toNat))) c' →
            ShrunkCut f ps.toNat q.toNat (KeepsPrefix d0 r.toNat) c' := by
          rintro c' ⟨c1, h1, hsw⟩
          refine ⟨c1, h1, hsw.mono fun m hm => ?_⟩
          have := Shrinking.holds hres (by omega) (by omega) (by rw [hn16]) hm.shrinking
          rw [hn16] at this
          exact this.keeps
        have hseed : PagedTip.SeedOk (d0.extract 0 r.toNat) s.buffer.page_size := by
          refine ⟨by rw [Array.size_extract, htps]; omega, Or.inr ?_⟩
          rw [htps]; unfold fileMax dataOffset at hfit; omega
        simp only [hshort, decide_false, Bool.false_eq_true, ite_false]
        -- The page bytes, read in place, then the tip seeded with their first `r` bytes.
        refine PagedTip.Laws.wp_seq' (Buf.buf_as_ref hbb) fun page w1' hpage => ?_
        obtain ⟨rfl, hpage⟩ := hpage
        rw [hbuf, Option.some.injEq] at hpage
        subst hpage
        rw [index_prefix d0 old.len.toNat r hle (by omega), pure_bind]
        refine PagedTip.Laws.wp_seq (PagedTip.Laws.replace_spec htipB tail
          (d0.extract 0 r.toNat) (by rw [Array.size_extract]; have := hd0; omega)) ?_
          (fun hp => (hp hseed).elim) (fun _ h => h.elim) (fun h => h.elim)
        rintro ⟨u, b'⟩ w2 ⟨hinv2, hcont2, hoff, -, hpsz, -, -, -, hr2, hst2, hff2⟩
        -- The replacement changed, of the cells that existed, those of the old tip only, and
        -- the new tip reaches new cells only: the count cell stays live and outside the new
        -- tip's footprint. The page buffer reached new cells, which the old tip does not reach.
        have hft : Buf.foot w1' [.bufs s.buffer.«prefix», .mut s.buffer.tail] =
            Buf.foot w [.bufs s.buffer.«prefix», .mut s.buffer.tail] := Buf.foot_keeps htip.bufs hk1
        have hnil : s.blob.strong.id ∉ Buf.foot w1' [] := by
          rw [Buf.foot_nil]; exact List.not_mem_nil
        have ha2 := alive_of_cellsOut ha1 (Buf.CellsOut.of_stays hst2) (by rw [hft]; exact hcnt)
        have hlt1 : s.blob.strong.id < w1'.cells.length := by
          obtain ⟨n, l, hn, -⟩ := ha1; exact lt_of_holds hn
        have ho2 := hff2.not_mem hnil hlt1
        have hc2 : Buf.CellsOut (Buf.foot w [.bufs s.buffer.«prefix», .mut s.buffer.tail]) w w2 :=
          hc1'.trans (by rw [← hft]; exact Buf.CellsOut.of_stays hst2) fun _ _ h => h
        have hfb2 : Buf.foot w2 [.buf buf] = Buf.foot w1' [.buf buf] :=
          Buf.foot_keeps (PagedTip.Laws.bufs_sub hbb (List.singleton_sublist.mpr (by simp)))
            ⟨hst2.2.2.2.2.2.2.2.2.2.1, fun c hc => hst2.2.2.2.2.2.2.2.2.2.2 c
              (Buf.foot_lt (PagedTip.Laws.bufs_sub hbb (List.singleton_sublist.mpr (by simp)))
                c hc) fun hm => by
                have hlo := Buf.foot_lt htip.bufs c (by rw [← hft]; exact hm)
                rcases hff1 c hc with h | h
                · cases h
                · omega⟩
        have hkc : ∀ {v : World}, Buf.Keeps (List.range w.cells.length) w2 v →
            Buf.Keeps [s.blob.strong.id] w2 v := fun h => Buf.keeps_mono h fun x hx => by
          rw [List.mem_singleton] at hx; subst hx; exact List.mem_range.mpr hltw
        -- After the publication the page buffer is dropped: it reached new cells only.
        have hsub : ∀ {v : World}, Buf.Bufs v [.bufs b'.«prefix», .mut b'.tail, .buf buf] →
            Buf.Keeps (Buf.foot w2 [.bufs b'.«prefix», .mut b'.tail, .buf buf]) w2 v →
            Buf.Bufs v (.buf buf :: [.bufs b'.«prefix», .mut b'.tail]) ∧
              Buf.FootFrom [] w v [.buf buf] := fun hb hk => by
          refine ⟨Buf.perm hb (by
            have h := List.perm_middle (l₁ := [Buf.Handle.bufs b'.«prefix», Buf.Handle.mut
              b'.tail]) (a := Buf.Handle.buf buf) (l₂ := [])
            simpa using h), footFrom_of_foot hff1 ((Buf.foot_keeps
              (PagedTip.Laws.bufs_sub hinv2.bufs (List.singleton_sublist.mpr (by simp)))
              (Buf.keeps_mono hk (Buf.foot_mono fun x hx => by
                simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
                subst hx; simp))).trans hfb2)⟩
        rw [wp_bind]
        refine wp_shrunkPage (s := s.withPageBuf q b')
          (ks := List.range w.cells.length) q ps
          (U64.toU16 r) (Std.crc32 (d0.extract 0 r.toNat)) (held_rest hh1 hr2)
          (syncRel_rest hrel1 hr2) hinv2.bufs
          (fun k hk => Nat.lt_of_lt_of_le (List.mem_range.mp hk) hc2.1) hfit hd0 hpre _
          (fun w' h => ?_) (fun e st' w' hbw hkw hkk hi' hf' h => ?_)
          (fun w3 f3 hb3 hk3 hkk3 hh3 hrel3 hsw => ?_)
        · simp only [Post.bind_crash]
          exact hcrash w' (CrashSafe.file_mono hconv h)
        · simp only [Post.bind_ok]
          obtain ⟨hbw', hffw⟩ := hsub hbw hkw
          rw [wp_bind]
          refine wp_mono (Buf.wp_and (Buf.drop_buf hbw') (Buf.drop_buf_stays buf w' hbw'))
            (fun _ w'' hd => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
          obtain ⟨⟨hbd, hspd, -⟩, hstd⟩ := hd
          rw [Post.bind_ok, wp_pure]
          obtain ⟨hid, hfd, -⟩ := idle_of_stays hstd hi' hf'
          have hcd := Buf.CellsOut.of_stays hstd
          have hfed : Buf.foot w'' [.bufs b'.«prefix», .mut b'.tail] =
              Buf.foot w2 [.bufs b'.«prefix», .mut b'.tail] :=
            (hspd.foot (PagedTip.Laws.bufs_sub hbw' (List.sublist_cons_self _ _))).trans
              (Buf.foot_keeps hinv2.forget.bufs (Buf.keeps_mono hkw (Buf.foot_mono fun x hx => by
                simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
                rcases hx with rfl | rfl <;> simp)))
          exact herr e _ w'' hid hfd rfl rfl
            (alive_of_cellsOut (alive_of_keeps ha2 (hkc hkk)) hcd
              (hffw.not_mem List.not_mem_nil hltw))
            (crashSafe_of_stays (CrashSafe.file_mono hconv h) hstd)
            (cellsOut_new (cellsOut_nil_keeps hc2 hkk) hffw hcd) hbd
            (show s.blob.strong.id ∉ Buf.foot w'' [.bufs b'.«prefix», .mut b'.tail] by
              rw [hfed]; exact ho2)
            fun c hc => by
              change c ∈ Buf.foot w'' [.bufs b'.«prefix», .mut b'.tail] at hc
              rw [hfed] at hc
              rcases hff2 c hc with h | h
              · rw [Buf.foot_nil] at h; exact absurd h List.not_mem_nil
              · exact .inr (Nat.le_trans hc1.1 h)
        · simp only [Post.bind_ok]
          obtain ⟨h1, _, h3, h4⟩ :=
            Retired.facts hres (by omega) (by omega) (by rw [hn16]) hsw.2.2
          have hmv := hinv2.frame hk3
          have hfe : Buf.foot w3 [.bufs b'.«prefix», .mut b'.tail] =
              Buf.foot w2 [.bufs b'.«prefix», .mut b'.tail] :=
            Buf.foot_keeps hinv2.forget.bufs
              (Buf.keeps_mono hk3 (Buf.foot_mono fun x hx => by
                simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
                rcases hx with rfl | rfl <;> simp))
          obtain ⟨hb3', hffw⟩ := hsub hb3 hk3
          rw [wp_bind]
          refine wp_mono (Buf.wp_and (Buf.drop_buf hb3') (Buf.drop_buf_stays buf w3 hb3'))
            (fun _ w4 hd => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
          obtain ⟨⟨hb4, hsp4, hu4⟩, hst4⟩ := hd
          rw [Post.bind_ok, wp_pure]
          obtain ⟨hinv4, hcont4⟩ :=
            hmv.1.forget.of_views hb4 (hu4 _ (by simp)) (hu4 _ (by simp))
          have hfe4 : Buf.foot w4 [.bufs b'.«prefix», .mut b'.tail] =
              Buf.foot w3 [.bufs b'.«prefix», .mut b'.tail] :=
            hsp4.foot (PagedTip.Laws.bufs_sub hb3' (List.sublist_cons_self _ _))
          have hcd := Buf.CellsOut.of_stays hst4
          have hr4 := PagedTip.Laws.Stays.rest hst4
          have ho4 : s.blob.strong.id ∉ Buf.foot w4 [.bufs b'.«prefix», .mut b'.tail] := by
            rw [hfe4, hfe]; exact ho2
          exact hok w4 f3 b' _ (held_rest hh3 hr4) (syncRel_rest hrel3 hr4)
            ⟨hsw.1, hsw.2.1, h1, h3, by rw [← hn16]; exact h4⟩
            hn16 hinv4 (hcont4.trans (hmv.2.1.trans hcont2)) hoff hpsz
            (alive_of_cellsOut (alive_of_keeps ha2 (hkc hkk3)) hcd
              (hffw.not_mem List.not_mem_nil hltw)) ho4
            (cellsOut_new (cellsOut_nil_keeps hc2 hkk3) hffw hcd) fun c hc => by
              rw [hfe4, hfe] at hc
              rcases hff2 c hc with h | h
              · rw [Buf.foot_nil] at h; exact absurd h List.not_mem_nil
              · exact .inr (Nat.le_trans hc1.1 h)

end partialRule

/-! ## The states `shrink` leaves -/

open Commonware.Proofs.PagedJournal (synced PrefixHeld ValidPrefix IsPre)

/-- The crash contents after the sync of `shrink`: the first `q` pages are those of the
synced file `v` byte for byte and, for `r > 0`, page `q` lies inside the file and keeps its
first `r` bytes (`KeepsPrefix`). No page of `v` is assumed valid. -/
def Trunc (ps : Nat) (v : Bytes) (q r : Nat) (c : Bytes) : Prop :=
  (∀ i, i < q → pageAt ps c i = pageAt ps v i) ∧
    (r ≠ 0 → (q + 1) * (ps + 12) ≤ c.size ∧ KeepsPrefix (pageAt ps v q) r (pageAt ps c q))

/-- What the last step of `shrink` uses of the synced file `v` and of the target
`q * ps + r`: the first `q` pages lie inside `v`, for `r > 0` page `q` does too, and the
result stays inside the file limit of the storage model. -/
structure TailFacts (ps : Nat) (v : Bytes) (q r : Nat) : Prop where
  ps_pos : 0 < ps
  r_lt : r < ps
  size : q * (ps + 12) ≤ v.size
  page : r ≠ 0 → (q + 1) * (ps + 12) ≤ v.size
  fit : (q + 1) * (ps + 12) + dataOffset ≤ fileMax

/-- The file `f2` holds exactly `n` pages for a read, and every crash content of it holds at
least `n` pages. The first `n` pages are those of `v`. -/
structure Keeps (ps : Nat) (v : Bytes) (n : Nat) (f2 : File) : Prop where
  size : f2.visible.size = n * (ps + 12)
  cuts : ∀ c, Cuts f2 c →
    n * (ps + 12) ≤ c.size ∧ ∀ i, i < n → pageAt ps c i = pageAt ps v i

theorem extract_get_lt (m : Bytes) (r j : Nat) (hj : j < r) : (m.extract 0 r)[j]? = m[j]? := by
  rw [Array.getElem?_extract]
  by_cases h : j < m.size
  · rw [ite_eq_left (by omega), Nat.zero_add]
  · rw [ite_eq_right (by omega), Array.getElem?_eq_none (by omega)]

section invs

variable {w : World} {nm : BlobName} {v : Bytes}

/-- The invariant after a shrink to a page boundary: no partial page, an empty tip, a file
that keeps the full pages, and a live count of the blob's `Arc` outside the tip's footprint.
In a `Dirty` state (the resize is not synced) the ghost is the full pages, which every crash
content keeps. Every crash content the ghost allows keeps the pages of `v` below
`current_page`. -/
theorem inv_boundary {s2 : Writer Blob Recovering} {f2 : File} (hps : 0 < psOf s2)
    (hk : Keeps (psOf s2) v (cpOf s2) f2)
    (hh2 : Held s2.blob.val.id f2 nm w) (hrel2 : SyncRel s2.blob.val.id f2 w s2.sync_state)
    (hns : ∀ c, s2.sync_state ≠ .Pending c) (hb : PagedTip.Laws.Inv w [] s2.buffer)
    (hoff : s2.buffer.offset.toNat = cpOf s2 * psOf s2)
    (hbps : un s2.buffer.page_size = psOf s2) (hpp : s2.partial_page_state = none)
    (hdp : s2.durable_page_state = none) (ha : s2.blob.Alive w)
    (ho : s2.blob.strong.id ∉ Buf.foot w (handles s2)) :
    ∃ g', Inv s2 w g' ∧ g'.nm = nm ∧ g'.f = f2 ∧
      ∀ c, Dur (psOf s2) g' c ∨ Dur (psOf s2) (cleanGhost s2 g'.f g'.nm) c →
        ∀ i, i < cpOf s2 → pageAt (psOf s2) c i = pageAt (psOf s2) v i := by
  have hvp := (hk.cuts _ (Cuts.visible f2)).2
  have hshape : Shape s2 w := ⟨hps, hb, hbps, hoff, fun _ => hdp⟩
  have hvis : Vis s2 (tipOf w s2) f2.visible := by
    refine ⟨?_, fun a h => (by rw [hpp] at h; cases h)⟩
    rw [hk.size, hpp]
    rfl
  cases hst : s2.sync_state with
  | Pending c => exact absurd hst (hns c)
  | Clean =>
    have hcl : cleanB s2.sync_state = true := by rw [hst]; rfl
    have hinv := Inv.of_clean (nm := nm) hh2 hrel2 hcl hshape hvis ha ho
    refine ⟨_, hinv, rfl, rfl, fun c hc i hi => ?_⟩
    rcases hc with hc | hc <;> exact (hc.2.1 i hi).trans (hvp i hi)
  | Dirty =>
    refine ⟨⟨f2, nm, cpOf s2, f2.visible, none⟩, ⟨hh2, hrel2, hshape, hvis, Nat.le_refl _,
      fun _ _ => rfl, fun c hc => ?_, fun d0 a hd => (by cases hd), fun _ => ?_, fun hcl => ?_,
      ha, ho⟩, rfl, rfl, fun c hc i hi => ?_⟩
    · exact ⟨(hk.cuts c hc).1, fun i hi => ((hk.cuts c hc).2 i hi).trans (hvp i hi).symm,
        fun d0 a hd => (by cases hd)⟩
    · rw [hdp]
      simp
    · rw [hst] at hcl
      cases hcl
    · rcases hc with hc | hc <;> exact (hc.2.1 i hi).trans (hvp i hi)

/-- The invariant after a shrink to a partial page: the state is `Clean`, the file ends with
page `current_page`, which validates to `partial_page_state` with an inert other slot, the
tip holds the bytes that checksum covers, and the count of the blob's `Arc` is live outside
the tip's footprint. Every crash content the ghost allows is `Trunc`: it keeps the earlier
pages of `v` and a page `current_page` that validates and keeps the first `r` bytes. -/
theorem inv_partial {s3 : Writer Blob Recovering} {f3 : File} {a : ActiveChecksum} {r : Nat}
    (hps : 0 < psOf s3) (hrl : r < psOf s3)
    (hvsz : (cpOf s3 + 1) * (psOf s3 + 12) ≤ v.size)
    (hh3 : Held s3.blob.val.id f3 nm w) (hrel3 : SyncRel s3.blob.val.id f3 w s3.sync_state)
    (hcl : cleanB s3.sync_state = true)
    (hsize : f3.visible.size = (cpOf s3 + 1) * (psOf s3 + 12))
    (hbelow : ∀ i, i < cpOf s3 → pageAt (psOf s3) f3.visible i = pageAt (psOf s3) v i)
    (hpage : pageResult (pageAt (psOf s3) f3.visible (cpOf s3)) = some a ∧
      inertB (pageAt (psOf s3) f3.visible (cpOf s3)) a = true ∧
      (pageAt (psOf s3) f3.visible (cpOf s3)).extract 0 r =
        (pageAt (psOf s3) v (cpOf s3)).extract 0 r)
    (hpp : s3.partial_page_state = some a) (hlen : a.len.toNat = r)
    (hb : PagedTip.Laws.Inv w [] s3.buffer)
    (hcont : PagedTip.Laws.content w s3.buffer = (pageAt (psOf s3) v (cpOf s3)).extract 0 r)
    (hoff : s3.buffer.offset.toNat = cpOf s3 * psOf s3)
    (hbps : un s3.buffer.page_size = psOf s3) (ha : s3.blob.Alive w)
    (ho : s3.blob.strong.id ∉ Buf.foot w (handles s3)) :
    ∃ g', Inv s3 w g' ∧ g'.nm = nm ∧ g'.f = f3 ∧
      ∀ c, Dur (psOf s3) g' c ∨ Dur (psOf s3) (cleanGhost s3 g'.f g'.nm) c →
        Trunc (psOf s3) v (cpOf s3) r c := by
  have hpv := pageAt_size _ _ _ hvsz
  have hp3 := pageAt_size _ _ _ (Nat.le_of_eq hsize.symm)
  have hcs : (tipOf w s3).size = r := by
    show (PagedTip.Laws.content w s3.buffer).size = r
    rw [hcont, Array.size_extract, hpv]; omega
  have hshape : Shape s3 w :=
    ⟨hps, hb, hbps, hoff, fun h => (by rw [hpp] at h; cases h)⟩
  have hvis : Vis s3 (tipOf w s3) f3.visible := by
    refine ⟨?_, fun a' ha' => ?_⟩
    · rw [hsize, hpp]
      rfl
    · rw [hpp] at ha'
      cases ha'
      refine ⟨hpage.1, by omega, hpage.2.1, by omega, fun j hj => ?_⟩
      show (PagedTip.Laws.content w s3.buffer)[j]? = _
      rw [hcont, ← hpage.2.2, extract_get_lt _ _ _ (by omega)]
  have hinv := Inv.of_clean (nm := nm) hh3 hrel3 hcl hshape hvis ha ho
  refine ⟨_, hinv, rfl, rfl, fun c hc => ?_⟩
  have hd : Dur (psOf s3) (cleanGhost s3 f3 nm) c := by
    rcases hc with hc | hc <;> exact hc
  obtain ⟨hin, hkept⟩ := hd.2.2 (pageAt (psOf s3) f3.visible (cpOf s3)) a
    (by simp [cleanGhost, hpp])
  refine ⟨fun i hi => (hd.2.1 i hi).trans (hbelow i hi), fun _ => ⟨hin, ?_, fun _ => ?_⟩⟩
  · have hk : (pageAt (psOf s3) c (cpOf s3)).extract 0 a.len.toNat =
        (pageAt (psOf s3) f3.visible (cpOf s3)).extract 0 a.len.toNat :=
      TornRewrite.prefix_eq hkept (by rw [hp3]; omega)
    rw [hlen] at hk
    rw [hk, hpage.2.2]
  · obtain ⟨x, hx, hax, _⟩ := Commonware.Proofs.PagedJournal.kept_result hkept hpage.1
    exact ⟨x, hx, by omega⟩

end invs

/-! ## The last step of `shrink` on the model blob -/

section finishRule

variable [core.marker.Destruct Blob] {w : World} {nm : BlobName} {v : Bytes}

/--
The last step of `shrink` (writer.rs:364-376) on the model blob. `v` is the synced file,
`f2` the file after the resize (or the synced file when the page count did not change), and
the target is `q * ps + r`. No page of `v` is assumed valid.

- Crash or error (the writer is dropped): every crash state is `Trunc`: it keeps the first
  `q` pages of `v` and, for `r > 0`, a page `q` that keeps its first `r` bytes and validates
  far enough if page `q` of `v` did. An invalid or too short page `q` is such an error. Of
  the cells of the start only the count cell of the blob's `Arc` and the cells of the tip
  buffer changed.
- Ok: the invariant holds for the returned writer on the same blob and cache, with `q` full
  page slots and a tip that holds the first `r` bytes of page `q` of `v`. Every crash
  content its ghost allows is `Trunc`. Of the cells of the start only those of the old tip
  buffer changed (the replacement drops it), and the new tip reaches new cells only.

It never panics. Hypotheses: `BlobDropSafe`, `TailFacts`, `Keeps`, `Held`, `SyncRel`, no
sync in flight, the tip buffer of the synced writer, `ha`: the count of the blob's `Arc`
holds a reference, the writer's own, and `hcnt`: the tip does not reach that count.
-/
theorem wp_shrinkFinish (hdrop : BlobDropSafe) {s : Writer Blob Recovering} {f2 : File}
    (q r psU tail : U64) (hps : psU.toNat = psOf s) (htail : tail.toNat = q.toNat * psU.toNat)
    (hT : TailFacts psU.toNat v q.toNat r.toNat)
    (hk : Keeps psU.toNat v (q.toNat + if r.toNat = 0 then 0 else 1) f2)
    (hh2 : Held s.blob.val.id f2 nm w) (hrel2 : SyncRel s.blob.val.id f2 w s.sync_state)
    (hns : ∀ c, s.sync_state ≠ .Pending c) (htip : PagedTip.Laws.Inv w [] s.buffer)
    (htps : un s.buffer.page_size = psU.toNat) (ha : s.blob.Alive w)
    (hcnt : s.blob.strong.id ∉ Buf.foot w (handles s))
    (Q : Post (core.result.Result (Writer Blob Recovering) RErr))
    (hcrash : ∀ w', CrashSafe (FileIn s.blob.val.id nm (Trunc psU.toNat v q.toNat r.toNat)) w' →
      Q.crash w')
    (herr : ∀ e w', CrashSafe (FileIn s.blob.val.id nm (Trunc psU.toNat v q.toNat r.toNat)) w' →
      Buf.CellsOut (s.blob.strong.id :: Buf.foot w (handles s)) w w' → Q.ok (.Err e) w')
    (hok : ∀ s' w' g', Inv s' w' g' → g'.nm = nm → s'.blob = s.blob →
      s'.cache_ref = s.cache_ref → cpOf s' = q.toNat →
      tipOf w' s' = (pageAt psU.toNat v q.toNat).extract 0 r.toNat →
      (∀ i, i < q.toNat → pageAt psU.toNat g'.f.visible i = pageAt psU.toNat v i) →
      (∀ c, Dur (psOf s') g' c ∨ Dur (psOf s') (cleanGhost s' g'.f g'.nm) c →
        Trunc psU.toNat v q.toNat r.toNat c) → Buf.CellsOut (Buf.foot w (handles s)) w w' →
      Buf.FootFrom [] w w' (handles s') → Q.ok (.Ok s') w') :
    wp (shrinkFinish s q r psU tail) Q w := by
  have hvis2 := (hk.cuts _ (Cuts.visible f2)).2
  unfold shrinkFinish
  rw [u64_gt]
  by_cases hr : r.toNat = 0
  · have hg : decide ((0 : U64).toNat < r.toNat) = false := by rw [hr]; rfl
    simp only [hg, Bool.false_eq_true, ite_false]
    simp only [hr, ite_true, Nat.add_zero] at hk hvis2
    have hseed : PagedTip.SeedOk #[] s.buffer.page_size :=
      ⟨by rw [htps]; exact hT.ps_pos, Or.inl rfl⟩
    refine PagedTip.Laws.wp_seq (PagedTip.Laws.replace_spec htip tail #[] (by simp)) ?_
      (fun hp => (hp hseed).elim) (fun _ h => h.elim) (fun h => h.elim)
    rintro ⟨u, b'⟩ w' ⟨hinv', hcont, hoff, -, hpsz, -, -, -, hr', hst', hff'⟩
    rw [wp_pure]
    -- The replacement changed, of the cells that existed, those of the old tip only, and the
    -- new tip reaches new cells only.
    have hnil : s.blob.strong.id ∉ Buf.foot w [] := by rw [Buf.foot_nil]; exact List.not_mem_nil
    have ha' := alive_of_cellsOut ha (Buf.CellsOut.of_stays hst') hcnt
    have ho' := hff'.not_mem hnil (by obtain ⟨n, l, hn, -⟩ := ha; exact lt_of_holds hn)
    have hps0 := hT.ps_pos
    rw [hps] at hk htail htps hps0
    obtain ⟨g', hI, hnm, hf, hcr⟩ := inv_boundary (v := v)
      (s2 := s.atBoundary q b')
      hps0 hk (held_rest hh2 hr') (syncRel_rest hrel2 hr') hns hinv'
      (by show b'.offset.toNat = _; rw [hoff]; exact htail)
      (by show un b'.page_size = _; rw [hpsz]; exact htps) rfl rfl ha' ho'
    refine hok _ w' g' hI hnm rfl rfl rfl ?_ (fun i hi => by rw [hf]; exact hvis2 i hi)
      (fun c hc => ⟨?_, fun hne => absurd hr hne⟩) (Buf.CellsOut.of_stays hst')
      (by rw [Buf.foot_nil] at hff'; exact hff')
    · show PagedTip.Laws.content w' b' = _
      rw [hcont, hr]
      simp
    · rw [hps]
      exact hcr c hc
  · have hg : decide ((0 : U64).toNat < r.toNat) = true :=
      decide_eq_true (Nat.pos_of_ne_zero hr)
    simp only [hg, ite_true]
    simp only [hr, ite_false] at hk hvis2
    have hvsz := hT.page hr
    have hfit := hT.fit
    have hrl := hT.r_lt
    have hps0 := hT.ps_pos
    have hconv : ∀ c', ShrunkCut f2 psU.toNat q.toNat
        (KeepsPrefix (pageAt psU.toNat v q.toNat) r.toNat) c' →
        Trunc psU.toNat v q.toNat r.toNat c' := by
      rintro c' ⟨c1, hc1, hsz, hbel, hhold⟩
      have hk1 := hk.cuts c1 hc1
      exact ⟨fun i hi => (hbel i hi).trans (hk1.2 i (by omega)),
        fun _ => ⟨by rw [hsz]; exact hk1.1, hhold⟩⟩
    rw [wp_bind]
    apply wp_wf hh2.wf
    refine wp_shrinkToPartial (d0 := pageAt psU.toNat v q.toNat) q r psU tail hh2
      hrel2 hns (by rw [page_end] at hfit; exact hfit)
      (fun c1 h1 => ⟨(hk.cuts c1 h1).1, (hk.cuts c1 h1).2 _ (by omega)⟩) (by omega) hrl htip
      htps ha hcnt _ (fun w' h _ => ?_)
      (fun e s' w' hi' hf' hbl _ ha' h hc' hbs hos hfs hwf' => ?_)
      (fun w3 f3 b' a hh3 hrel3 hsw hlen hinv' hcont hoff hpsz ha3 ho3 hc3 hf3 _ => ?_)
    · simp only [Post.bind_crash]
      exact hcrash w' (CrashSafe.file_mono hconv h)
    · simp only [Post.bind_ok]
      rw [wp_bind]
      refine wp_drop_writer hdrop s' hi' hf' hwf' (CrashSafe.file_mono hconv h)
        (by rw [hbl]; exact ha') hbs (by rw [hbl]; exact hos) _
        (fun w'' h'' hc'' => ?_) (fun w'' h'' => ?_)
      · rw [Post.bind_ok, wp_pure]
        exact herr e w'' h'' (cellsOut_drop hc' hfs (by rw [hbl] at hc''; exact hc''))
      · simp only [Post.bind_crash]
        exact hcrash w'' h''
    · simp only [Post.bind_ok, wp_pure]
      have hsize : f3.visible.size = (q.toNat + 1) * (psU.toNat + 12) := by
        rw [hsw.1, hk.size]
      have hbelow : ∀ i, i < q.toNat →
          pageAt psU.toNat f3.visible i = pageAt psU.toNat v i :=
        fun i hi => (hsw.2.1 i hi).trans (hvis2 i (by omega))
      have hpg := hsw.2.2
      rw [hps] at hsize hbelow hpg hcont htail htps hvsz hrl hps0
      obtain ⟨g', hI, hnm, hf, hcr⟩ := inv_partial (v := v) (r := r.toNat)
        (s3 := s.atPartial q b' a)
        hps0 hrl hvsz hh3 hrel3 rfl hsize hbelow hpg rfl hlen hinv' hcont
        (by show b'.offset.toNat = _; rw [hoff]; exact htail)
        (by show un b'.page_size = _; rw [hpsz]; exact htps) ha3 ho3
      refine hok _ w3 g' hI hnm rfl rfl rfl ?_ (fun i hi => ?_) (fun c hc => ?_) hc3 hf3
      · rw [hps]; exact hcont
      · rw [hf, hps]; exact hbelow i hi
      · rw [hps]; exact hcr c hc

end finishRule

/-! ## What a synced writer gives the last step -/

section facts

open Commonware.Proofs.PagedJournal (Agree payload_get pageAt_get dataOf_size)

variable {w : World} {g : Ghost} {s : Writer Blob Recovering}

/-- After a sync less than one page is buffered: the flushed partial page covers the tip. -/
theorem flushed_tip_lt (hinv : Inv s w g) (hfl : Flushed s) :
    (tipOf w s).size < psOf s := by
  by_cases h : (tipOf w s).size = 0
  · rw [h]; exact hinv.shape.ps_pos
  · obtain ⟨a, ha, hal⟩ := hinv.shape.flushed_tip hfl h
    have := (hinv.vis.part a ha).2.1
    omega

/-- The facts the last step of `shrink` needs, for a target below the length of a synced
writer: `TailFacts` of the visible file, with at most `current_page` page slots left. -/
theorem tailFacts_of_inv (hinv : Inv s w g) (hfl : Flushed s) (hfits : Fits s) {T : Nat}
    (hlt : T < PagedInv.sizeOf s) :
    TailFacts (psOf s) g.f.visible (T / psOf s) (T % psOf s) ∧ T / psOf s ≤ cpOf s := by
  have hps := hinv.shape.ps_pos
  have ht := flushed_tip_lt hinv hfl
  have hdm := Nat.div_add_mod' T (psOf s)
  have hml := Nat.mod_lt T hps
  rw [hinv.shape.sizeOf_eq] at hlt
  have hq : T / psOf s ≤ cpOf s := by
    apply Nat.le_of_lt_succ
    apply Nat.lt_of_mul_lt_mul_right (a := psOf s)
    rw [Nat.succ_mul]
    omega
  have hvs := hinv.vis.size
  have hcpv : cpOf s * (psOf s + 12) ≤ g.f.visible.size := by
    rw [hvs]; exact Nat.mul_le_mul_right _ (Nat.le_add_right _ _)
  have hfit : (cpOf s + 1) * (psOf s + 12) + dataOffset ≤ fileMax := by
    have h1 : (cpOf s + 1) * (psOf s + 12) ≤
        (cpOf s + un s.buffer.len / psOf s + 1) * (psOf s + 12) :=
      Nat.mul_le_mul_right _ (Nat.add_le_add_right (Nat.le_add_right _ _) 1)
    unfold Fits at hfits
    omega
  have hq0 : T / psOf s * (psOf s + 12) ≤ cpOf s * (psOf s + 12) :=
    Nat.mul_le_mul_right _ hq
  have hq1 : (T / psOf s + 1) * (psOf s + 12) ≤ (cpOf s + 1) * (psOf s + 12) :=
    Nat.mul_le_mul_right _ (by omega)
  refine ⟨⟨hps, hml, by omega, fun hr => ?_, by omega⟩, hq⟩
  rcases Nat.lt_or_ge (T / psOf s) (cpOf s) with hlt' | hge
  · have h1 : (T / psOf s + 1) * (psOf s + 12) ≤ cpOf s * (psOf s + 12) :=
      Nat.mul_le_mul_right _ hlt'
    omega
  · have hqe : T / psOf s = cpOf s := by omega
    rw [hqe] at hdm ⊢
    have hne : (tipOf w s).size ≠ 0 := by omega
    obtain ⟨a, ha, hal⟩ := hinv.shape.flushed_tip hfl hne
    rw [hvs, ha]
    exact Nat.le_refl _

/-- When the target ends in the tip page of a synced writer, that page validates to a
checksum that covers more than the rest of the target: it is the flushed partial page. -/
theorem tip_page_valid (hinv : Inv s w g) (hfl : Flushed s) {T : Nat}
    (hlt : T < PagedInv.sizeOf s) (hq : T / psOf s = cpOf s) :
    ∃ c0, pageResult (pageAt (psOf s) g.f.visible (cpOf s)) = some c0 ∧
      T % psOf s < c0.len.toNat := by
  have hdm := Nat.div_add_mod' T (psOf s)
  rw [hinv.shape.sizeOf_eq] at hlt
  rw [hq] at hdm
  have hne : (tipOf w s).size ≠ 0 := by omega
  obtain ⟨a, ha, hal⟩ := hinv.shape.flushed_tip hfl hne
  exact ⟨a, (hinv.vis.part a ha).1, by omega⟩

/-- Every logical byte of a synced writer is on the visible file: the pages below
`current_page` hold the full pages and the flushed partial page holds the tip. Content only,
no page is assumed valid. -/
theorem agree_of_flushed (hinv : Inv s w g) (hfl : Flushed s) :
    Agree (psOf s) g.f.visible (dataOf w s g.f) := by
  have hps := hinv.shape.ps_pos
  have hsz := Commonware.Proofs.PagedJournal.Inv.vis_size hinv
  have hpsz := Commonware.Proofs.PagedJournal.payload_size hsz
  have hD := dataOf_size hinv
  intro i k hk hj
  rw [hD] at hj
  rw [hinv.shape.sizeOf_eq] at hj
  show _ = (payload (psOf s) g.f.visible (cpOf s) ++ tipOf w s)[i * psOf s + k]?
  rw [Array.getElem?_append, hpsz]
  have ht := flushed_tip_lt hinv hfl
  by_cases hi : i * psOf s + k < cpOf s * psOf s
  · rw [ite_eq_left hi]
    have hic : i < cpOf s := by
      apply Nat.lt_of_mul_lt_mul_right (a := psOf s)
      omega
    exact (payload_get hsz hic hk).symm
  · rw [ite_eq_right hi]
    have hic : i = cpOf s := by
      rcases Nat.lt_or_ge (cpOf s) i with h | h
      · have := Nat.mul_le_mul_right (psOf s) (show cpOf s + 1 ≤ i from h)
        rw [Nat.succ_mul] at this
        omega
      · rcases Nat.lt_or_ge i (cpOf s) with h' | h'
        · have := Nat.mul_le_mul_right (psOf s) (show i + 1 ≤ cpOf s from h')
          rw [Nat.succ_mul] at this
          omega
        · omega
    subst hic
    have hkt : k < (tipOf w s).size := by omega
    obtain ⟨a, ha, hal⟩ := hinv.shape.flushed_tip hfl (by omega)
    rw [show cpOf s * psOf s + k - cpOf s * psOf s = k by omega,
      (hinv.vis.part a ha).2.2.2.2 k (by omega), pageAt_get _ _ _ k (by omega)]

end facts

/-! ## The logical bytes below the target -/

section data

open Commonware.Proofs.PagedJournal (prefixHeld_iff Agree payload_get pageAt_get dataOf_size
  FullPage.inside decomp get_extract)

/-- A file that holds the logical bytes `D` holds the first `q * ps + r` of them in its first
`q` pages and the first `r` bytes of page `q`. -/
theorem extract_of_agree {ps : Nat} {v D : Bytes} (hps : 0 < ps) (ha : Agree ps v D) {q r : Nat}
    (hr : r < ps) (hT : q * ps + r ≤ D.size) (hq : q * (ps + 12) ≤ v.size)
    (hpage : r ≠ 0 → (q + 1) * (ps + 12) ≤ v.size) :
    D.extract 0 (q * ps + r) =
      payload ps v q ++ (pageAt ps v q).extract 0 r := by
  have hpsz := Commonware.Proofs.PagedJournal.payload_size hq
  have hxs : ((pageAt ps v q).extract 0 r).size = r := by
    by_cases h0 : r = 0
    · subst h0; simp
    · rw [Array.size_extract, pageAt_size ps v q (hpage h0)]; omega
  apply Array.ext_getElem?
  intro j
  rw [Array.getElem?_append, hpsz]
  by_cases hj : j < q * ps + r
  · rw [get_extract D 0 _ j (by omega) (by omega), Nat.zero_add]
    obtain ⟨i, k, hk, rfl⟩ := decomp hps j
    rw [← ha i k hk (by omega)]
    by_cases hi : i * ps + k < q * ps
    · rw [ite_eq_left hi]
      have hiq : i < q := by
        apply Nat.lt_of_mul_lt_mul_right (a := ps)
        omega
      exact (payload_get hq hiq hk).symm
    · rw [ite_eq_right hi]
      have hiq : i = q := by
        rcases Nat.lt_or_ge q i with h | h
        · have := Nat.mul_le_mul_right ps (show q + 1 ≤ i from h)
          rw [Nat.succ_mul] at this
          omega
        · rcases Nat.lt_or_ge i q with h' | h'
          · have := Nat.mul_le_mul_right ps (show i + 1 ≤ q from h')
            rw [Nat.succ_mul] at this
            omega
          · omega
      subst hiq
      rw [show i * ps + k - i * ps = k by omega, extract_get_lt _ _ _ (by omega),
        pageAt_get ps v i k (by omega)]
  · rw [Array.getElem?_eq_none (by rw [Array.size_extract]; omega), ite_eq_right (by omega),
      Array.getElem?_eq_none (by rw [hxs]; omega)]

end data

end Commonware.Proofs.PagedShrink
