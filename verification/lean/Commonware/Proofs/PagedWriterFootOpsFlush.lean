import Commonware.Proofs.PagedWriterFootOpsOpen

/-!
# The flush of the paged writer works on its own blob

The generated `Writer::flush_internal` (`runtime/src/utils/buffer/paged/writer.rs`), walked
with footprints, and `sync` and `start_sync` on top of it. With less than one page buffered
(`SmallTip`) every step is generated code, a buffer call, or a step of `SyncState`:

```text
 has_flush_work          field arithmetic, no effect
 wait_for_pending        until_waitPending_quiet
 drain_full_pages        drain_small: the buffer as it is, chunks of length zero
 Buffer::partial         buffer calls
 to_physical_pages       buffer calls and a checksum: the length of the chunks is zero, so no
                         full page is built (IoBufs::iter is not generated)
 cache_pages             not reached: pages_to_cache = len / page size = 0
 write_at                until_writeAt_quiet
```

A full page is not covered: it reaches `IoBufs::iter`, which is not generated, and, through
`CacheRef::cache_pages`, `Cache::get_or_insert_mut` of commonware_utils, whose hashbrown table
operations have no model.
-/

namespace Commonware.Proofs.PagedFootOps

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState Completion)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.PagedFoot (OwnBlob)
open Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv Commonware.Proofs.PagedBuild
open Commonware.Proofs.PagedTip (un uz)

/-! ## The sync state on the path of a flush -/

section quiet

variable {B : Eff → Prop}

/-- Quiet sync state: no sync in flight. -/
def Quiet (st : SyncState) : Prop := st = .Clean ∨ st = .Dirty

theorem tkOk_of_quiet {st : SyncState} (h : Quiet st) : TkOk st := by
  rcases h with rfl | rfl
  · exact tkOk_clean
  · exact tkOk_dirty

theorem until_waitPending_quiet {id : Nat} {st : SyncState} {lent : List (SyncState → M Unit)}
    (hst : TkOk st) (hl : ∀ e ∈ lent, ∀ x, (e x).Within (OwnBlob id)) :
    (waitPending st lent).Until (OwnBlob id) B
      (fun x => TkOk x.2 ∧ (x.1 = .Ok () → Quiet x.2)) := by
  unfold waitPending
  refine M.until_onDrops_nil ?_
  cases st with
  | Clean => exact M.until_pure _ ⟨tkOk_clean, fun _ => Or.inl rfl⟩
  | Dirty => exact M.until_pure _ ⟨tkOk_dirty, fun _ => Or.inr rfl⟩
  | Pending c =>
    obtain ⟨t, rfl⟩ := hst c rfl
    refine (M.until_unwinding (M.forall_within_map hl _) (M.until_withDrops
      (M.forall_within_map hl _)
      (M.until_onDrops_nil (within_completion (id := id) t).until))).bind fun r _ => ?_
    cases r with
    | Ok _ => exact M.until_pure _ ⟨tkOk_clean, fun _ => Or.inl rfl⟩
    | Err _ => exact M.until_pure _ ⟨hst, fun h => by cases h⟩

/-- `SyncState::write_at` from a state whose stored completion is a sync: the wait, the write
of the bytes the converted buffers show, and maybe one sync of the blob. On `Ok` no sync is in
flight, and after a SYNC write the state is `Clean`. Premises: the conversion of the argument
performs buffer effects only, and its drop on the error path of the wait stays in the
footprint, and so does each cleanup of the lender (`hl`). -/
theorem until_writeAt_quiet {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 IoBufs] {st : SyncState} {lent : List (SyncState → M Unit)}
    (hst : TkOk st) (b : Blob) (off : U64) (bufs : Impl1)
    (hinto : (core.convert.Into.into (T := IoBufs) bufs).Within Buf.BufEff)
    (hdb : (core.mem.drop_glue bufs).Within (OwnBlob b.id))
    (hl : ∀ e ∈ lent, ∀ x, (e x).Within (OwnBlob b.id))
    (o : commonware_runtime.WriteOptions) :
    (writeAt st b off bufs o lent).Until (OwnBlob b.id) B
      (fun x => TkOk x.2 ∧ (x.1 = .Ok () → Quiet x.2 ∧ (syncBit o = true → x.2 = .Clean))) := by
  have hcs : ∀ st', ∀ c ∈ (pure () :: lent.map fun e => e st'), c.Within (OwnBlob b.id) :=
    fun st' => M.forall_within_cons (M.within_pure _) (M.forall_within_map hl st')
  unfold writeAt
  refine M.until_onDrops (M.forall_within_cons hdb M.forall_within_nil) ?_
  refine (until_waitPending_quiet hst (fun e he x => (List.mem_cons.mp he).elim
    (fun h => h ▸ hdb) (fun h => hl e h x))).bind fun x hx => ?_
  obtain ⟨r, st1⟩ := x
  have hu : ∀ st', ∀ c ∈ lent.map fun e => e st', c.Within (OwnBlob b.id) :=
    fun st' => M.forall_within_map hl st'
  cases r with
  | Err e =>
    exact (M.until_unwinding (hu _) hdb.until).bind fun _ _ =>
      M.until_pure _ ⟨hx.1, fun h => by cases h⟩
  | Ok _ =>
    simp only [blob_write_at_world, pure_bind, blob_sync, M.unwinding_pure]
    refine (M.until_unwinding (hu _) (PagedFoot.within_ownBlob_of_buf hinto).until).bind
      fun io _ => ?_
    have hw : ∀ o', (writeAtFut b off io o').Within (OwnBlob b.id) :=
      fun o' => PagedFoot.within_writeAtFut off io (PagedFoot.within_into_self io) o'
    cases hs : syncBit o
    · simp only [Bool.false_eq_true, ite_false]
      refine (M.until_unwinding (hu _) (M.until_withDrops (hcs _) (hw o).until)).bind
        fun r _ => ?_
      cases r
      · exact M.until_pure _ ⟨tkOk_dirty, fun _ => ⟨Or.inr rfl, fun h => by cases h⟩⟩
      · exact M.until_pure _ ⟨hx.1, fun h => by cases h⟩
    · simp only [ite_true]
      cases st1 with
      | Clean =>
        refine (M.until_unwinding (hu _) (M.until_withDrops (hcs _) (hw o).until)).bind
          fun r _ => ?_
        exact M.until_pure _ ⟨tkOk_clean, fun _ => ⟨Or.inl rfl, fun _ => rfl⟩⟩
      | Pending _ => exact ((hx.2 rfl).elim (fun h => nomatch h) (fun h => nomatch h))
      | Dirty =>
        refine (M.until_unwinding (hu _) (M.until_withDrops (hcs _) (hw _).until)).bind
          fun r _ => ?_
        cases r
        · refine (M.until_unwinding (hu _)
            (M.until_withDrops (hcs _) PagedFoot.within_syncFut.until)).bind fun r2 _ => ?_
          cases r2
          · exact M.until_pure _ ⟨tkOk_clean, fun _ => ⟨Or.inl rfl, fun _ => rfl⟩⟩
          · exact M.until_pure _ ⟨tkOk_dirty, fun h => by cases h⟩
        · exact M.until_pure _ ⟨tkOk_dirty, fun h => by cases h⟩

end quiet

/-! ## The steps of the flush that hold buffers -/

section leaves

variable {A : Eff → Prop}

/-- `Buffer::partial` performs buffer effects only. -/
theorem within_partial (b : tip.Buffer) (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (tip.Buffer.«partial» b).Within A :=
  (show (tip.Buffer.«partial» b).Within Buf.BufEff by
    unfold tip.Buffer.«partial»; wauto; all_goals exact Buf.as_ref_within _).mono hA

/-- Zero divided by any `usize` is zero where it returns. -/
theorem until_div_zero {B : Eff → Prop} (y : Usize) :
    (Usize.div (0 : Usize) y).Until A B (fun r => r = 0) := by
  by_cases hb : RInt.toInt y = 0
  · simp only [Usize.div, RInt.div, hb, ite_true]
    exact M.until_panic
  · rw [usize_div_eq 0 y 0 hb (by simp [Int.zero_tdiv])]
    exact M.until_pure _ rfl

/-- `to_physical_pages` with a list of full pages of length zero builds the partial page only:
buffer calls and a checksum, no full page. -/
theorem within_to_physical_pages_empty [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {B : Type} [commonware_runtime.Blob B] {Phase : Type}
    (self : Writer B Phase) (fp : IoBufs) (hfp : IoBufs.len fp = pure (0 : Usize))
    (pp : Array U8) (inc : Bool) (flushed durable : Option ActiveChecksum)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (Writer.to_physical_pages self fp pp inc flushed durable).Within A := by
  suffices h : (Writer.to_physical_pages self fp pp inc flushed durable).Until Buf.BufEff
      (fun _ => False) (fun _ => True) from (within_of_until h).mono hA
  have hgt0 : Usize.gt (0 : Usize) 0 = false := by decide
  unfold Writer.to_physical_pages
  simp only [WriterEnv.page_size, widen_usize_eq, pure_bind, hfp]
  refine (within_add _ _).until.bind fun _ _ => ?_
  refine (M.within_massert _).until.bind fun _ _ => ?_
  refine (until_div_zero _).bind fun n hn => ?_
  subst hn
  simp only [hgt0, Bool.false_eq_true, ite_false, core.slice.Slice.len, partial_page_dirty_eq,
    commonware_cryptography.crc32.Crc32.checksum_eq, build_crc_record_eq,
    Commonware.Proofs.Paged.Checksum.to_bytes_eq,
    Commonware.LawProof.put_slice_lent _ _ [_, _], Commonware.LawProof.put_bytes_lent _ _ _ [_, _],
    List.map_cons, List.map_nil]
  refine M.Within.until ?_
  wauto
  all_goals first
    | with_reducible exact Buf.bufs_default_within
    | with_reducible exact Buf.with_capacity_within _
    | with_reducible exact Buf.put_within _ _
    | with_reducible exact Buf.freeze_within _
    | with_reducible exact Buf.append_within _ _
    | (refine within_append_lent _ _ _ (fun _ => ?_) (fun _ h => h)
       simp only [List.map_cons, List.map_nil]
       exact allWithin_cons (within_drop_glue_if_false _)
         (allWithin_cons (within_drop_iobufs _) allWithin_nil))

end leaves

/-! ## The flush -/

section flush

variable {Phase : Type} {B : Eff → Prop}

/-- What `flush_internal` keeps of the writer on every return: the blob, the cache, the tip
buffer and `current_page`. Its sync state awaits only tickets. After an `Ok(true)` (a write
with SYNC) it is `Clean` and the durable checksum is the one just flushed. -/
def FlushRet (s : Writer Blob Phase) (x : RRes Bool × Writer Blob Phase) : Prop :=
  x.2.blob = s.blob ∧ x.2.cache_ref = s.cache_ref ∧ x.2.buffer = s.buffer ∧
    x.2.current_page = s.current_page ∧ TkOk x.2.sync_state ∧
    (x.1 = .Ok true → x.2.sync_state = .Clean ∧
      x.2.durable_page_state = x.2.partial_page_state)

/-- Every cleanup of `cs ++ ds` is within a footprint when every cleanup of each part is. -/
theorem forall_within_append {A : Eff → Prop} {cs ds : List (M Unit)}
    (hc : ∀ c ∈ cs, c.Within A) (hd : ∀ d ∈ ds, d.Within A) : ∀ c ∈ cs ++ ds, c.Within A :=
  fun c h => (List.mem_append.1 h).elim (hc c) (hd c)

/-- Closes `∀ c ∈ cs, c.Within (OwnBlob id)` for the cleanups of an unwind edge of the flush:
drops of buffer lists under their flags, and the cleanups of the lender `hl` on a writer with
the blob of the flushed one. -/
local macro "cleanups" hl:term : tactic => `(tactic| repeat' (first
  | exact M.forall_within_nil
  | refine M.forall_within_cons ?_ ?_
  | refine forall_within_append ?_ ?_
  | (intro c hc
     obtain ⟨e, he, hce⟩ := List.mem_map.1 hc
     subst hce
     exact $hl e he _ rfl)
  | (intro c hc
     obtain ⟨e', he', hce⟩ := List.mem_map.1 hc
     subst hce
     obtain ⟨e, he, hee⟩ := List.mem_map.1 he'
     subst hee
     exact $hl e he _ rfl)
  | exact within_drop_bufs _
  | refine within_drop_glue_if _ _ ?_))

/-- A step under the cleanups `cs` of its unwind edge, then the rest: the cleanups run only at a
panic of the step. -/
theorem until_unw_bind {α β : Type} {A B : Eff → Prop} {Q : α → Prop} {P : β → Prop}
    {cs : List (M Unit)} {m : M α} {f : α → M β} (hm : m.Until A B Q)
    (hf : ∀ a, Q a → (f a).Until A B P) (hc : ∀ c ∈ cs, c.Within A) :
    (M.unwinding cs m >>= f).Until A B P :=
  (M.until_unwinding hc hm).bind hf

/--
The generated `flush_internal` with less than one page buffered issues requests on the blob of
the writer only and keeps the blob, the cache, the tip buffer and `current_page` (`FlushRet`).

Premises: `Fields` (the page size of the tip buffer is the one of the cache, and not zero),
`SmallTip` (less than one page buffered: the full-page path reaches `IoBufs::iter`, which is
not generated, and, through `CacheRef::cache_pages`, `Cache::get_or_insert_mut` of
commonware_utils, whose hashbrown table operations have no model), `hst` (a stored
completion is the one of a started sync), `hl` (each cleanup of the lender stays in the
footprint on every writer with the blob of `s`).
Outcomes: ok and Err both satisfy `FlushRet`. Panic and divergence are not excluded here
(`flush_partial_wp` excludes them). A crash can happen at any effect, all of which are in the
footprint. Rests on `drain_small_lent`. A panic runs the drops of the frame and the cleanups of
the lender first: they stay in the footprint as well.
-/
theorem until_flush_internal [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Phase) (hs : Fields s)
    (hsm : SmallTip s) (hst : TkOk s.sync_state) (wpp sync : Bool)
    {lent : List (Writer Blob Phase → M Unit)}
    (hl : ∀ e ∈ lent, ∀ x : Writer Blob Phase, x.blob = s.blob →
      (e x).Within (OwnBlob s.blob.val.id)) :
    (Writer.flush_internal.closure_0 s wpp sync lent).Until (OwnBlob s.blob.val.id) B
      (FlushRet s) := by
  have hrl : ∀ e ∈ lent.map (fun (e : Writer Blob Phase → M Unit) (t : SyncState) =>
      e { s with sync_state := t }), ∀ t, (e t).Within (OwnBlob s.blob.val.id) := by
    intro e he t
    obtain ⟨e', he', rfl⟩ := List.mem_map.1 he
    exact hl e' he' _ rfl
  have hlt : un s.buffer.len < psOf s := hsm
  have hpsU : (⟨(WriterEnv.pageSizeOf s.cache_ref).val.toUInt64⟩ : Usize) = psU s := rfl
  have hne := psU_ne_zero s hs.ps_pos
  have hdiv : Usize.div s.buffer.len (psU s) = pure (0 : Usize) := by
    rw [PagedTip.udiv _ _ (by rw [un_psU]; exact Nat.ne_of_gt hs.ps_pos), un_psU,
      Nat.div_eq_of_lt hlt]
    rfl
  have hgt0 : Usize.gt (0 : Usize) 0 = false := by decide
  unfold Writer.flush_internal.closure_0
  simp only [M.onDrops_pure_bind, has_flush_work_eq s wpp hs.ps_pos, pure_bind, M.unwinding_pure]
  refine M.until_onDrops_nil ?_
  refine until_ite _ (fun _ => ?_) (fun _ => M.until_pure _ ⟨rfl, rfl, rfl, rfl, hst, nofun⟩)
  simp only [SyncState.wait_for_pending, pure_bind, wait_for_pending_eq, Future.await,
    M.unwinding_pure]
  refine (until_waitPending_quiet hst hrl).bind fun x hx => ?_
  obtain ⟨r, st1⟩ := x
  cases r with
  | Err e =>
    simp only [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, pure_bind, M.unwinding_pure]
    exact M.until_pure _ ⟨rfl, rfl, rfl, rfl, hx.1, nofun⟩
  | Ok _ =>
    have hk : TkOk st1 := hx.1
    have hps' : un s.buffer.page_size ≠ 0 := by rw [hs.tip_ps]; exact Nat.ne_of_gt hs.ps_pos
    have hlt' : un s.buffer.len < un s.buffer.page_size := by rw [hs.tip_ps]; exact hlt
    simp only [core.ops.try_trait.Try.branch, pure_bind, is_clean_eq, M.unwinding_pure]
    cases cleanB st1 <;> cases sync <;>
      simp only [Bool.false_eq_true, ite_false, ite_true, WriterEnv.page_size, widen_usize_eq,
        pure_bind, PagedTip.len_eq, hpsU, hne, massert, Bool.not_false, hdiv, PathEnv.as_ref,
        hgt0, step_cp, M.unwinding_pure, core.option.Option.as_ref]
    all_goals (
      refine M.Until.bind (drain_small_lent s.buffer hps' hlt'
        (fun _ h => PagedFoot.ownBlob_of_bufEff h) ?_) fun y hy => ?_
      · cleanups hl
      obtain ⟨d, b'⟩ := y
      obtain ⟨hb', hd⟩ := hy
      dsimp only at hb' hd
      subst hb'
      refine until_unw_bind (within_partial _).until (fun t _ => ?_) (by cleanups hl)
      refine until_unw_bind (within_to_physical_pages_empty _ d hd _ _ _ _).until
        (fun z _ => ?_) (by cleanups hl)
      refine until_unw_bind ((Buf.bufs_is_empty_within _).mono fun _ h =>
        PagedFoot.ownBlob_of_bufEff h).until (fun e _ => ?_) (by cleanups hl)
      refine until_ite _ (fun _ => M.until_unwinding (by cleanups hl) M.until_panic)
        (fun _ => ?_)
      refine until_unw_bind (within_add _ _).until (fun _ _ => ?_) (by cleanups hl)
      refine until_unw_bind (within_mul _ _).until (fun _ _ => ?_) (by cleanups hl)
      simp only [widen_u64_eq, pure_bind, M.unwinding_pure]
      refine until_unw_bind (within_mul _ _).until (fun _ _ => ?_) (by cleanups hl)
      refine until_ite _ (fun _ => ?_)
        (fun _ => M.until_unwinding (by cleanups hl) M.until_panic)
      simp only [sync_eq, dont_cache_eq, sync_or_dont_cache, SyncState.write_at, write_at_eq,
        pure_bind, M.unwinding_pure]
      refine (until_writeAt_quiet hk s.blob.val _ _ (PagedFoot.within_into_self _)
        (within_drop_bufs _) (fun e he t => (List.mem_append.1 he).elim
          (fun h => by rw [List.mem_singleton] at h; subst h; exact within_drop_bufs _)
          (fun h => by
            obtain ⟨e', he', rfl⟩ := List.mem_map.1 h
            exact hl e' he' _ rfl)) _).bind fun y hy => ?_
      obtain ⟨r2, st2⟩ := y
      cases r2 <;>
        simp only [core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
          pure_bind, core.ops.try_trait.Try.branch, M.unwinding_pure]
      all_goals refine until_unw_bind (within_drop_bufs _).until (fun _ _ => ?_) (by cleanups hl)
      all_goals refine M.until_pure _ ⟨rfl, rfl, rfl, rfl, hy.1, fun h => ?_⟩
      all_goals first | (cases h; done) | exact ⟨(hy.2 rfl).2 rfl, rfl⟩)

end flush

/-! ## Sync and start_sync -/

section writer

variable [core.marker.Destruct Blob] {Phase : Type} {B : Eff → Prop}

/-- `syncW`: the flush, then maybe one sync of the blob. An error drops the writer. -/
theorem until_syncW [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (s : Writer Blob Phase) (hs : Fields s) (hsm : SmallTip s)
    (hst : TkOk s.sync_state) : (syncW s).Until (OwnBlob s.blob.val.id) B (WRet s) := by
  unfold syncW
  have hw := within_drop_writer hdrop s
  have hlw : ∀ e ∈ [fun s' : Writer Blob Phase => core.mem.drop_glue s'], ∀ x : Writer Blob Phase,
      x.blob = s.blob → (e x).Within (OwnBlob s.blob.val.id) := by
    intro e he x hx
    rw [List.mem_singleton] at he
    subst he
    have h := within_drop_writer hdrop x
    rwa [hx] at h
  refine M.until_onDrop hw ((until_flush_internal s hs hsm hst true true hlw).bind
    fun x hx => ?_)
  obtain ⟨r, s1⟩ := x
  obtain ⟨hb, -, -, -, hk, -⟩ := hx
  have hid : s1.blob.val.id = s.blob.val.id := by rw [hb]
  have hw1 : (core.mem.drop_glue s1).Within (OwnBlob s.blob.val.id) := by
    rw [← hid]; exact within_drop_writer hdrop s1
  cases r with
  | Err e => exact until_drop_err hdrop s1 hid _ fun _ h => nomatch h
  | Ok v =>
    cases v with
    | true => exact M.until_pure _ fun s' h => by cases h; exact ⟨hb, hk⟩
    | false =>
      refine (until_id hid (until_syncSt hk s1.blob.val fun e he st => by
        rw [List.mem_singleton] at he
        subst he
        exact within_drop_writer hdrop { s1 with sync_state := st })).bind fun y hy => ?_
      obtain ⟨r2, st2⟩ := y
      cases r2 with
      | Err e =>
        exact until_drop_err hdrop { s1 with sync_state := st2 } hid _ fun _ h => nomatch h
      | Ok _ => exact M.until_pure _ fun s' h => by cases h; exact ⟨hb, hy⟩

/-- The generated `Writer::sync` on the model blob issues requests on the blob of the writer
only. Premises: `hdrop` (the destructor of the blob handle stays on its blob), `Fields`,
`SmallTip` (as `until_flush_internal`), `hst` (a stored completion is the one of a started
sync, as `SyncRel` gives). Outcomes: an Ok writer holds the same blob and awaits only tickets.
Panic and divergence are not excluded here. -/
theorem until_sync [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (s : Writer Blob Phase) (hs : Fields s) (hsm : SmallTip s)
    (hst : TkOk s.sync_state) :
    (Writer.sync.closure_0 s).Until (OwnBlob s.blob.val.id) B (WRet s) := by
  rw [sync_writer_eq]
  exact until_syncW hdrop s hs hsm hst

/-- The generated `Writer::start_sync`: the flush and at most one started sync of the blob.
The handle it returns waits for a ticket only. Premises and outcomes: as `until_sync`. -/
theorem until_start_sync [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (s : Writer Blob Phase) (hs : Fields s) (hsm : SmallTip s)
    (hst : TkOk s.sync_state) :
    (Writer.start_sync.closure_0 s).Until (OwnBlob s.blob.val.id) B
      (fun r => ∀ x, r = .Ok x → x.1.blob = s.blob ∧ TkOk x.1.sync_state) := by
  rw [start_sync_writer_eq]
  unfold startSyncW
  have hw := within_drop_writer hdrop s
  have hlw : ∀ e ∈ [fun s' : Writer Blob Phase => core.mem.drop_glue s'], ∀ x : Writer Blob Phase,
      x.blob = s.blob → (e x).Within (OwnBlob s.blob.val.id) := by
    intro e he x hx
    rw [List.mem_singleton] at he
    subst he
    have h := within_drop_writer hdrop x
    rwa [hx] at h
  refine M.until_onDrop hw ((until_flush_internal s hs hsm hst true false hlw).bind
    fun x hx => ?_)
  obtain ⟨r, s1⟩ := x
  obtain ⟨hb, -, -, -, hk, -⟩ := hx
  have hid : s1.blob.val.id = s.blob.val.id := by rw [hb]
  have hw1 : (core.mem.drop_glue s1).Within (OwnBlob s.blob.val.id) := by
    rw [← hid]; exact within_drop_writer hdrop s1
  cases r with
  | Err e => exact until_drop_err hdrop s1 hid _ fun _ h => nomatch h
  | Ok _ =>
    refine (until_id hid (until_startSyncSt hk s1.blob.val fun e he st => by
      rw [List.mem_singleton] at he
      subst he
      exact within_drop_writer hdrop { s1 with sync_state := st })).bind fun y hy => ?_
    exact M.until_pure _ fun x h => by cases h; exact ⟨hb, hy⟩

end writer

end Commonware.Proofs.PagedFootOps
