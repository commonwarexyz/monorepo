import Commonware.Proofs.PagedWriterFootOpsFlush
import Commonware.Proofs.PagedWriterPathTruncate
import Commonware.Proofs.PagedWriterPathAppend

/-!
# `shrink`, `sync_shrunk_page`, `shrink_to_partial`, `size`, `From<Recovery>` and `new`
work on the blob of the writer

Each operation, through its normal form, issues requests on the blob of the writer only. A
step that returns a writer keeps its blob and a sync state that stores only
the completion of a started sync (`WRet`), so the next step stays on the same blob.
-/

namespace Commonware.Proofs.PagedFootOps

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open commonware_runtime.iobuf.bufs (IoBufs IoBufsMut)
open Commonware.Proofs.PagedFoot (OwnBlob)
open Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv Commonware.Proofs.PagedOpen
open Commonware.Proofs.PagedShrink

/-! ## Operations without I/O -/

section pure

variable {A : Eff → Prop} {Phase : Type}

theorem within_checked_add (a b : U64) : (core.num.U64.checked_add a b).Within A := by
  rw [checked_add_eq]; exact M.within_pure _

theorem within_checked_mul (a b : U64) : (core.num.U64.checked_mul a b).Within A := by
  rw [checked_mul_eq]; exact M.within_pure _

theorem within_ok_or {T E : Type} [core.marker.Destruct E] [Commonware.Std.QuietDrop E]
    (o : Option T) (e : E) : (core.option.Option.ok_or o e).Within A := by
  rw [core.option.Option.ok_or_eq]; split <;> exact M.within_pure _

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_checked_add _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_checked_mul _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_ok_or _ _)

theorem within_option_expect {T : Type} (o : Option T) (msg : String) :
    (core.option.Option.expect o msg).Within A := by
  unfold core.option.Option.expect; split <;> wauto

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_option_expect _ _)

theorem within_buffer_size (b : tip.Buffer) : (tip.Buffer.size b).Within A := by
  unfold tip.Buffer.size; wauto

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_buffer_size _)

/-- `Writer::size` has no effect. -/
theorem within_size {B : Type} (s : Writer B Phase) : (Writer.size s).Within A := by
  unfold Writer.size; wauto

/-- `From<Recovery>` has no effect. -/
theorem within_from {B : Type} (s : Writer B Recovering) :
    (Writer_Append.From_commonware_runtime_utils_buffer_paged_writer_Writer.«from» s).Within A :=
  by rw [PagedOpen.from_eq]; exact M.within_pure _

end pure

/-! ## Reading a page with its checksum -/

section page

variable {A : Eff → Prop}

theorem within_physical_page (n ps : U64) : (physical_page n ps).Within A := by
  unfold physical_page; wauto
  all_goals first
    | exact M.within_pure _
    | (simp only [core.convert.TryFrom.try_from]; wauto)
    | (unfold physical_page.closure_0; wauto)

/-- `AsRef<[u8]>` of `IoBufMut` performs buffer effects only. -/
theorem within_bufmut_as_ref (x : IoBufMut) (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (core.convert.AsRef.as_ref x : M (Array U8)).Within A :=
  (Buf.as_ref_within x).mono hA

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_bufmut_as_ref _)

/-- `validate_physical_page` performs buffer effects only. -/
theorem within_validate_physical_page [LawProof.OwnerDropsRun RawBytes.callerOwners] (p : IoBufMut)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) : (validate_physical_page p).Within A := by
  unfold validate_physical_page; wauto
  all_goals first
    | with_reducible exact M.within_pure _
    | (simp only [core.convert.From.from]; wauto)

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_physical_page _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_validate_physical_page _)

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_allocate_page _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_put_slice _ _)

/-- `Default` of `IoBufs` performs buffer effects only. -/
theorem within_bufs_default (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (core.default.Default.default (Self := IoBufs)).Within A :=
  Buf.bufs_default_within.mono hA

/-- `Default` of `IoBufMut` performs buffer effects only. -/
theorem within_bufmut_default (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (core.default.Default.default (Self := IoBufMut)).Within A :=
  Buf.default_mut_within.mono hA

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_bufs_default)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_bufmut_default)

/-- `get_page_with_checksum_from_blob` on the model blob only reads that blob. -/
theorem within_get_page_ro [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : Blob) (q ps : U64) (o : commonware_runtime.ReadOptions) :
    (get_page_with_checksum_from_blob.closure_0 b q ps o).Within (PagedFoot.ReadOwn b.id) := by
  unfold get_page_with_checksum_from_blob.closure_0
  simp only [M.onDrops_pure_bind, blob_read_at_world, pure_bind]
  refine M.within_onDrops_nil ?_
  wauto

/-- `get_page_with_checksum_from_blob` on the model blob reads that blob only. -/
theorem within_get_page [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : Blob) (q ps : U64) (o : commonware_runtime.ReadOptions) :
    (get_page_with_checksum_from_blob.closure_0 b q ps o).Within (OwnBlob b.id) :=
  (within_get_page_ro b q ps o).mono fun _ => PagedFoot.ownBlob_of_readOwn


/-- `Buffer::replace` performs buffer effects only. -/
theorem within_replace [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (buf : tip.Buffer) (off : U64) (data : Array U8)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (tip.Buffer.replace buf off data).Within A := by
  unfold tip.Buffer.replace
  simp only [List.map_nil, List.append_nil, put_slice_lent1]
  wauto

/-- `Buffer::replace` performs buffer effects only, and the buffer it returns takes the offset,
counts the bytes of `data` and keeps the capacity and the page size of `buf`. What the new
handles show is the business of `PagedTip.Laws.replace_spec`. -/
theorem until_replace [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {B : Eff → Prop} (buf : tip.Buffer) (off : U64) (data : Array U8)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (tip.Buffer.replace buf off data).Until A B fun x => x.2.offset = off ∧
      x.2.capacity = buf.capacity ∧ x.2.page_size = buf.page_size ∧
      x.2.len = core.slice.raw_len data := by
  unfold tip.Buffer.replace
  simp only [core.slice.Slice.len, pure_bind, List.map_nil, List.append_nil, M.unwinding_nil,
    M.unwinding_pure, put_slice_lent1]
  have hd : ∀ (b : Bool) (t : IoBufMut), M.AllWithin A [core.mem.drop_glue_if b t] :=
    fun b t => ⟨within_drop_glue_if _ _ (within_drop_iobufmut _ hA), trivial⟩
  refine until_ite _ (fun _ => ?_) (fun _ => M.until_panic)
  refine (within_allocate_page _ _ hA).until.bind fun t _ => ?_
  refine (M.within_unwinding_all (hd _ _) (within_put_slice_nil _ _ hA)).until.bind
    fun x _ => ?_
  obtain ⟨_, t'⟩ := x
  refine (M.within_unwinding_all (hd _ _) (within_bufs_default hA)).until.bind fun p _ => ?_
  refine (M.within_unwinding_all (hd _ _) ((Buf.drop_bufs_within _).mono hA)).until.bind
    fun _ _ => ?_
  refine (M.within_unwinding_all (hd _ _) (within_drop_iobufmut _ hA)).until.bind fun _ _ => ?_
  exact M.until_pure _ ⟨rfl, rfl, rfl, rfl⟩

end page

/-! ## `sync_shrunk_page` and `shrink_to_partial` -/

section shrink

variable {B : Eff → Prop}

/-- `sync_shrunk_page`: three SYNC writes of the slot bytes on the blob of the writer.
Premise `hl`: each cleanup of the lender stays on that blob on every writer with that blob. -/
theorem until_shrunkPage [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (hst : TkOk s.sync_state)
    (page ps : U64) (newLen : U16) (newCrc : U32) (old : ActiveChecksum)
    {lent : List (Writer Blob Recovering → M Unit)}
    (hl : ∀ e ∈ lent, ∀ x : Writer Blob Recovering, x.blob = s.blob →
      (e x).Within (OwnBlob s.blob.val.id)) :
    (shrunkPage s page ps newLen newCrc old lent).Until (OwnBlob s.blob.val.id) B
      (fun x => x.2.blob = s.blob ∧ TkOk x.2.sync_state) := by
  have hrl : ∀ e ∈ lent.map (fun (e : Writer Blob Recovering → M Unit) (st : SyncState) =>
      e { s with sync_state := st }), ∀ st, (e st).Within (OwnBlob s.blob.val.id) := by
    intro e he st
    obtain ⟨e', he', rfl⟩ := List.mem_map.1 he
    exact hl e' he' _ rfl
  unfold shrunkPage
  refine M.until_onDrops_nil ?_
  split
  · exact M.until_pure _ ⟨rfl, hst⟩
  · split
    · exact M.until_pure _ ⟨rfl, hst⟩
    · refine (until_writeAt hst s.blob.val _ _ (PagedFoot.within_into_vec _)
        (within_drop_vec _) hrl _).bind fun x1 h1 => ?_
      obtain ⟨r1, st1⟩ := x1
      cases r1 with
      | Err e => exact M.until_pure _ ⟨rfl, h1⟩
      | Ok _ =>
        refine (until_writeAt h1 s.blob.val _ _ (PagedFoot.within_into_vec _)
          (within_drop_vec _) hrl _).bind fun x2 h2 => ?_
        obtain ⟨r2, st2⟩ := x2
        cases r2 with
        | Err e => exact M.until_pure _ ⟨rfl, h2⟩
        | Ok _ =>
          dsimp only
          split
          · exact M.until_pure _ ⟨rfl, h2⟩
          · refine (until_writeAt h2 s.blob.val _ _ (PagedFoot.within_into_vec _)
              (within_drop_vec _) hrl _).bind fun x3 h3 => ?_
            obtain ⟨r3, st3⟩ := x3
            cases r3 with
            | Err e => exact M.until_pure _ ⟨rfl, h3⟩
            | Ok _ => exact M.until_pure _ ⟨rfl, h3⟩

/-- The generated `sync_shrunk_page` stays on the blob of the writer. Premises: `hst`, `hl`
(as `until_shrunkPage`). -/
theorem until_sync_shrunk_page [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (hst : TkOk s.sync_state)
    (page ps : U64) (newLen : U16) (newCrc : U32) (old : ActiveChecksum)
    {lent : List (Writer Blob Recovering → M Unit)}
    (hl : ∀ e ∈ lent, ∀ x : Writer Blob Recovering, x.blob = s.blob →
      (e x).Within (OwnBlob s.blob.val.id)) :
    (Writer_Recovering.sync_shrunk_page.closure_0 s page ps newLen newCrc old lent).Until
      (OwnBlob s.blob.val.id) B (fun x => x.2.blob = s.blob ∧ TkOk x.2.sync_state) := by
  rw [sync_shrunk_page_eq]
  exact until_shrunkPage s hst page ps newLen newCrc old hl

/-- `shrink_to_partial`: the read of the page, the tip replaced, `sync_shrunk_page`. Premise
`hl`: as `until_shrunkPage`. -/
theorem until_shrinkToPartial [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (hst : TkOk s.sync_state)
    (q r ps tail : U64) {lent : List (Writer Blob Recovering → M Unit)}
    (hl : ∀ e ∈ lent, ∀ x : Writer Blob Recovering, x.blob = s.blob →
      (e x).Within (OwnBlob s.blob.val.id)) :
    (shrinkToPartial s q r ps tail lent).Until (OwnBlob s.blob.val.id) B
      (fun x => x.2.blob = s.blob ∧ TkOk x.2.sync_state) := by
  unfold shrinkToPartial
  simp only [get_page_with_checksum_from_blob, pure_bind, ArcBlob.get_page_eq]
  refine M.until_onDrops_nil ?_
  refine (M.until_withDrops (fun c hc => by
      obtain ⟨e, he, rfl⟩ := List.mem_map.1 hc
      exact hl e he _ rfl)
    (within_get_page s.blob.val q ps _).until).bind fun res _ => ?_
  cases res with
  | Err e => exact M.until_pure _ ⟨rfl, hst⟩
  | Ok p =>
    obtain ⟨buf, old⟩ := p
    dsimp only
    rw [Buf.buf_len'_eq, pure_bind]
    refine until_ite _ (fun _ => (within_drop_iobuf buf).until.bind fun _ _ =>
      M.until_pure _ ⟨rfl, hst⟩) (fun _ => ?_)
    refine (within_as_ref buf).until.bind fun page _ => ?_
    refine (within_index_to _ _).until.bind fun data _ => ?_
    refine (within_replace _ _ _).until.bind fun x _ => ?_
    refine (until_shrunkPage (s.withPageBuf q x.2) hst q ps _ _ old
      fun e he x hx => (List.mem_cons.1 he).elim (fun h => h ▸ within_drop_iobuf buf)
        (fun h => hl e h x hx)).bind fun y hy => ?_
    obtain ⟨ry, sy⟩ := y
    obtain ⟨hb, hk⟩ := hy
    cases ry with
    | Err e => exact (within_drop_iobuf buf).until.bind fun _ _ => M.until_pure _ ⟨hb, hk⟩
    | Ok a => exact (within_drop_iobuf buf).until.bind fun _ _ => M.until_pure _ ⟨hb, hk⟩

/-- The generated `shrink_to_partial` stays on the blob of the writer. Premises: `hst`, `hl`
(as `until_shrunkPage`). -/
theorem until_shrink_to_partial [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (hst : TkOk s.sync_state)
    (q r ps tail : U64) {lent : List (Writer Blob Recovering → M Unit)}
    (hl : ∀ e ∈ lent, ∀ x : Writer Blob Recovering, x.blob = s.blob →
      (e x).Within (OwnBlob s.blob.val.id)) :
    (Writer_Recovering.shrink_to_partial.closure_0 s q r ps tail lent).Until
      (OwnBlob s.blob.val.id) B (fun x => x.2.blob = s.blob ∧ TkOk x.2.sync_state) := by
  rw [shrink_to_partial_eq]
  exact until_shrinkToPartial s hst q r ps tail hl

end shrink

/-! ## `shrink` -/

/-- A claim on a result of a writer on the same blob is a claim on one of `s`. -/
theorem wret_trans {s s1 : Writer Blob Recovering} (hb : s1.blob = s.blob)
    {r : core.result.Result (Writer Blob Recovering) RErr} (h : (WRet s1) r) : (WRet s) r :=
  fun s' hr => ⟨(h s' hr).1.trans hb, (h s' hr).2⟩

section shrinkW

variable {B : Eff → Prop} [core.marker.Destruct Blob]
  (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))

include hdrop

/-- The last step of `shrink`: `shrink_to_partial` or a replaced tip. -/
theorem until_shrinkFinish [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (hst : TkOk s.sync_state)
    (q r ps tail : U64) :
    (shrinkFinish s q r ps tail).Until (OwnBlob s.blob.val.id) B (WRet s) := by
  unfold shrinkFinish
  refine until_ite _ (fun _ => ?_) (fun _ => ?_)
  · refine (until_shrinkToPartial s hst q r ps tail fun e he x hx => by
      rw [List.mem_singleton] at he
      subst he
      have h := within_drop_writer hdrop x
      rwa [hx] at h).bind fun x hx => ?_
    obtain ⟨rx, sx⟩ := x
    obtain ⟨hb, hk⟩ := hx
    cases rx with
    | Ok _ => exact M.until_pure _ fun s' h => by cases h; exact ⟨hb, hk⟩
    | Err e =>
      exact until_drop_err hdrop sx (by rw [hb]) _ fun _ h => nomatch h
  · refine (within_replace _ _ _).until.bind fun y _ => ?_
    exact M.until_pure _ fun s' h => by cases h; exact ⟨rfl, hst⟩

/-- The resize of `shrink`, then its last step. -/
theorem until_shrinkResize [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (hst : TkOk s.sync_state)
    (q r ps tail newSize cur : U64) :
    (shrinkResize s q r ps tail newSize cur).Until (OwnBlob s.blob.val.id) B (WRet s) := by
  unfold shrinkResize
  refine until_ite _ (fun _ => ?_) (fun _ => until_shrinkFinish hdrop s hst q r ps tail)
  refine (until_resizeSt hst s.blob.val newSize fun e he st => by
    rw [List.mem_singleton] at he
    subst he
    exact within_drop_writer hdrop { s with sync_state := st }).bind fun x hx => ?_
  obtain ⟨rx, sx⟩ := x
  cases rx with
  | Err e =>
    exact until_drop_err hdrop { s with sync_state := sx } rfl _ fun _ h => nomatch h
  | Ok _ =>
    exact until_shrinkFinish hdrop { s with sync_state := sx } hx q r ps tail

/-- `shrink` after its sync: the checked sizes, the resize and the last step. -/
theorem until_shrinkSynced [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) (hst : TkOk s.sync_state)
    (target ps pps : U64) :
    (shrinkSynced s target ps pps).Until (OwnBlob s.blob.val.id) B (WRet s) := by
  unfold shrinkSynced
  dsimp only
  repeat' (first
    | exact M.until_panic
    | exact until_drop_err hdrop s rfl _ fun _ h => nomatch h
    | exact until_shrinkResize hdrop s hst _ _ _ _ _ _
    | split)

/--
The generated `shrink` on the model blob stays on the blob of the writer. Premises: `hdrop`,
`Shape`, `SmallTip` (for its `sync`, as `until_flush_internal`), `hst`.
-/
theorem until_shrink [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Recovering) {w0 : World} (hs : Shape s w0) (hsm : SmallTip s)
    (hst : TkOk s.sync_state) (target : U64) :
    (Writer_Recovering.shrink.closure_0 s target).Until (OwnBlob s.blob.val.id) B (WRet s) := by
  rw [shrink_eq]
  unfold shrinkM
  refine M.until_onDrop (within_drop_writer hdrop s) ?_
  dsimp only
  split
  · exact until_drop_err hdrop s rfl _ fun _ h => nomatch h
  · refine (M.until_withDrops (M.forall_within_cons (M.within_pure _) M.forall_within_nil)
      (until_sync hdrop s hs.fields hsm hst)).bind fun r1 h1 => ?_
    cases r1 with
    | Err e => exact M.until_pure _ fun _ h => nomatch h
    | Ok s1 =>
      obtain ⟨hb, hk⟩ := h1 s1 rfl
      exact (until_id (by rw [hb]) (until_shrinkSynced hdrop s1 hk target _ _)).mono
        fun _ h => wret_trans hb h

end shrinkW

/-! ## Appends and `new` -/

section append

variable {A : Eff → Prop} {Phase : Type}

theorem within_branch_option {T : Type} (o : Option T) :
    (core.ops.try_trait.Try.branch o).Within A := by
  cases o <;> exact M.within_pure _

theorem within_from_residual_option {T : Type} (o : Option Empty) :
    (core.ops.try_trait.FromResidual.from_residual (Self := Option T) o).Within A :=
  M.within_pure _

theorem within_usize_checked_add (a b : Usize) : (core.num.Usize.checked_add a b).Within A := by
  rw [PagedTip.TipEnv.checked_add]; exact M.within_pure _

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_branch_option _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_from_residual_option _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_usize_checked_add _ _)

theorem within_bufmut_capacity (t : IoBufMut) : t.capacity.Within A := by
  rw [Buf.capacity_eq]; exact M.within_pure _

theorem within_bufmut_len (t : IoBufMut) : t.len'.Within A := by
  rw [Buf.mut_len'_eq]; exact M.within_pure _

theorem within_buf_len (t : IoBuf) : t.len'.Within A := by
  rw [Buf.buf_len'_eq]; exact M.within_pure _

theorem within_usize_is_multiple_of (a b : Usize) :
    (core.num.Usize.is_multiple_of a b).Within A := M.within_pure _

theorem within_usize_saturating_sub (a b : Usize) :
    (core.num.Usize.saturating_sub a b).Within A := M.within_pure _

theorem within_usize_min (a b : Usize) : (core.cmp.Ord.min a b).Within A := M.within_pure _

theorem within_checked_next_multiple_of (a b : Usize) :
    (core.num.Usize.checked_next_multiple_of a b).Within A := by
  unfold core.num.Usize.checked_next_multiple_of; split <;> exact M.within_pure _

/-- `IoBufMut::with_capacity` performs buffer effects only. -/
theorem within_with_capacity (n : Usize) (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (commonware_runtime.iobuf.buf.IoBufMut.with_capacity n).Within A :=
  (Buf.with_capacity_within n).mono hA

theorem within_mem_replace {T : Type} (a b : T) : (core.mem.replace a b).Within A :=
  M.within_pure _

/-- `IoBufs::append` performs buffer effects only. -/
theorem within_bufs_append [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (x : IoBufs) (t : IoBuf) (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (x.append t).Within A :=
  (Buf.append_within x t).mono hA

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_bufmut_capacity _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_bufmut_len _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_buf_len _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_usize_is_multiple_of _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_usize_saturating_sub _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_usize_min _ _)
macro_rules
  | `(tactic| wleaf) => `(tactic| with_reducible exact within_checked_next_multiple_of _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_with_capacity _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_mem_replace _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_bufs_append _ _)

theorem within_tail_spare (b : tip.Buffer) : (tip.Buffer.tail_spare b).Within A := by
  unfold tip.Buffer.tail_spare; wauto

/-- `Buffer::allocate_growth` performs buffer effects only. -/
theorem within_allocate_growth (b : tip.Buffer) (x y : Usize)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (tip.Buffer.allocate_growth b x y).Within A := by
  unfold tip.Buffer.allocate_growth; wauto

theorem within_split_at (a : Array U8) (n : Usize) :
    (core.slice.Slice.split_at a n).Within A := by
  unfold core.slice.Slice.split_at; wauto

/-- A list of cleanups within `A` is within every larger set of effects. -/
theorem allWithin_mono {B : Eff → Prop} (hAB : ∀ e, A e → B e) :
    ∀ {cs : List (M Unit)}, M.AllWithin A cs → M.AllWithin B cs
  | [], _ => trivial
  | _ :: _, h => ⟨M.Within.mono hAB h.1, allWithin_mono hAB h.2⟩

/-- `Buffer::retire_tail` performs buffer effects only, under a lent of the caller whose
entries perform buffer effects only. -/
theorem within_retire_tail [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : tip.Buffer) (t : IoBufMut) (lent : List (tip.Buffer → M Unit))
    (hl : ∀ x, M.AllWithin LawProof.BufEff (lent.map fun e => e x))
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (tip.Buffer.retire_tail b t lent).Within A := by
  unfold tip.Buffer.retire_tail
  wauto
  all_goals first
    | exact allWithin_mono hA (hl _)
    | (refine within_append_lent _ _ _ (fun _ => ?_) hA
       simp only [List.map_cons, List.map_map, List.cons_append, List.nil_append]
       exact allWithin_cons (within_drop_glue_if_false _) (hl _))

/-- A lent of one quiet entry performs no effect. -/
theorem allWithin_quiet {T U : Type} [core.marker.Destruct U] (u : U) :
    ∀ x : T, M.AllWithin A ([fun _ : T => core.mem.drop_glue_if false u].map fun e => e x) :=
  fun _ => allWithin_cons (within_drop_glue_if_false _) allWithin_nil

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_tail_spare _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_allocate_growth _ _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_split_at _ _)
macro_rules | `(tactic| wleaf) => `(tactic|
  with_reducible exact within_retire_tail _ _ _ (allWithin_quiet _))
/-- The empty lent performs no effect, in the form a reducible match sees. -/
theorem allWithin_nil_map {T : Type} :
    ∀ x : T, M.AllWithin A (([] : List (T → M Unit)).map fun e => e x) :=
  fun _ => trivial

macro_rules | `(tactic| wleaf) => `(tactic|
  with_reducible exact within_retire_tail _ _ [] allWithin_nil_map)

/-- `Buffer::append` performs buffer effects only. -/
theorem within_tip_append [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : tip.Buffer) (data : Array U8)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (tip.Buffer.append b data).Within A := by
  unfold tip.Buffer.append
  simp only [List.map_nil, List.append_nil, put_slice_lent1]
  wauto

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_tip_append _ _)

/-- `Buffer::try_append` performs buffer effects only. -/
theorem within_tip_try_append [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : tip.Buffer) (data : Array U8)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (tip.Buffer.try_append b data).Within A := by
  unfold tip.Buffer.try_append; wauto

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_tip_try_append _ _)

/-- `Writer::try_append` performs buffer effects only, for every writer and every data. -/
theorem within_try_append [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {B : Type} (s : Writer B Phase) (data : Array U8)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (Writer.try_append s data).Within A := by
  unfold Writer.try_append; wauto

variable [core.marker.Destruct Blob]

/-- `Writer::new` is `open` and a field copy: the footprint of `within_open`. -/
theorem within_new [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hdrop : ∀ b : Blob, (core.mem.drop_glue b).Within (OwnBlob b.id))
    (b : Blob) (size : U64) (cap : Usize) (cr : cache.CacheRef) :
    (Writer_Append.new.closure_0 b size cap cr).Within
      (fun e => OwnBlob b.id e ∨ CounterOp (OpenEnv.counter cr).id e) := by
  rw [new_eq]
  have hd : (core.mem.drop_glue b).Within
      (fun e => OwnBlob b.id e ∨ CounterOp (OpenEnv.counter cr).id e) :=
    (hdrop b).mono fun _ h => Or.inl h
  refine M.within_onDrop hd ((M.within_onDrop hd (within_of_until (P := fun _ => True)
    (M.Until.bind (until_arc_new b fun _ => Or.inl trivial) fun a ha => ?_))).bind fun r => ?_)
  · exact until_openM (B := fun _ => False)
      (A := fun e => OwnBlob b.id e ∨ CounterOp (OpenEnv.counter cr).id e) hdrop a
      (fun _ h => Or.inl (by rw [← ha]; exact h)) size cap cr (Or.inl fun _ h => Or.inr h)
  · cases r <;> exact M.within_pure _

end append

end Commonware.Proofs.PagedFootOps
