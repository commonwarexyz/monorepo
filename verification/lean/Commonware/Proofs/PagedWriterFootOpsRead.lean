import Commonware.Std.WrapperLaws
import Commonware.Proofs.PagedWriterFootOps
import Commonware.Proofs.PagedWriterOpenEq
import Commonware.Std.FormatterLaws

/-!
# The footprints of the parts of `Recovery::open` before its id

The generated callees of `open` (`runtime/src/utils/buffer/paged/writer.rs`) other than
`CacheRef::next_id`: the pure helpers, the scan `read_last_valid_page`, the trim and the
zeroing of a slot. Each is within the footprint of its blob, for every argument. None of these
footprints has a weak effect, so each part keeps a weak counter (`World.stable_weakCounter`).

```text
 read_last_valid_page   reads of the blob, a loop           ReadOwn
 trim                   resize and sync of the blob          OwnBlob
 zero the other slot    one SYNC write of the blob           OwnBlob
```
-/

namespace Commonware.Proofs.PagedFootOps

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState Completion)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open commonware_runtime.iobuf.bufs (IoBufs IoBufsMut)
open Commonware.Proofs.PagedFoot (OwnBlob)
open Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv Commonware.Proofs.PagedOpen
open Commonware.Proofs.PagedTip (un uz)

/-! ## Pure callees -/

section callees

variable {T : Type} [RInt T] {A : Eff → Prop}

theorem within_check (i : Int) : (RInt.check (T := T) i).Within A :=
  M.within_ite _ (M.within_pure _) M.within_panic

theorem within_add (x y : T) : (RInt.add x y).Within A := within_check _
theorem within_sub (x y : T) : (RInt.sub x y).Within A := within_check _
theorem within_mul (x y : T) : (RInt.mul x y).Within A := within_check _

theorem within_div (x y : T) : (RInt.div x y).Within A :=
  M.within_ite _ M.within_panic (within_check _)

theorem within_rem (x y : T) : (RInt.rem x y).Within A :=
  M.within_ite _ M.within_panic (M.within_ite _ M.within_panic (M.within_pure _))

/-- `BufMut::put_slice` of `IoBufMut` performs buffer effects only. -/
theorem within_put_slice (t : IoBufMut) (src : Array U8)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (bytes.buf.buf_mut.BufMut.put_slice t src).Within A :=
  (Buf.put_within t src).mono hA

/-- `BufMut::put_bytes` of `IoBufMut` performs buffer effects only. -/
theorem within_put_bytes (t : IoBufMut) (val : U8) (cnt : Usize)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (bytes.buf.buf_mut.BufMut.put_bytes t val cnt).Within A :=
  (Buf.put_bytes_within t val cnt).mono hA

/-- `IoBufs::append` under a lent of the caller whose entries perform buffer effects only. -/
theorem within_append_lent [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufs) (c : IoBuf) (lent : List (IoBufs → M Unit))
    (hl : ∀ x, M.AllWithin LawProof.BufEff (lent.map fun e => e x))
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (IoBufs.append b c lent).Within A :=
  M.Within.mono hA (LawProof.append_within_lent b c lent hl)

/-- `put_slice` lent no drops performs buffer effects only. -/
theorem within_put_slice_nil (t : IoBufMut) (src : Array U8)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (IoBufMut.BufMut.put_slice t src []).Within A :=
  within_put_slice t src hA

/-- `put_bytes` lent no drops performs buffer effects only. -/
theorem within_put_bytes_nil (t : IoBufMut) (val : U8) (cnt : Usize)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (IoBufMut.BufMut.put_bytes t val cnt []).Within A :=
  within_put_bytes t val cnt hA

/-- `Buffer::allocate_page` performs buffer effects only. -/
theorem within_allocate_page (ps needed : Usize) (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (tip.Buffer.allocate_page ps needed).Within A := by
  unfold tip.Buffer.allocate_page
  dsimp only
  split
  · exact (Buf.default_mut_within.mono hA).bind fun _ => M.within_pure _
  · exact ((Buf.with_capacity_within _).mono hA).bind fun _ => M.within_pure _

/-! ## Markers of unwind edges

A body that `unwind_edges` selects has `M.unwinding cs stmt` around each statement whose
unwind edge drops a value that runs code. The walk splits such a goal into one goal per cleanup
and one for the statement (`M.within_unwinding_all`). A cleanup is a drop under a flag: the
flag `false` says the place moved out, and then the drop runs nothing. A function that takes
lent drops (`sync_lent`) has its caller's entries in the list. -/

section markers

variable {A : Eff → Prop}

theorem within_drop_glue_if_false {T : Type} [core.marker.Destruct T] (x : T) :
    (core.mem.drop_glue_if false x).Within A :=
  M.within_pure _

theorem within_drop_glue_if {T : Type} [core.marker.Destruct T] (b : Bool) (x : T)
    (h : (core.mem.drop_glue x).Within A) : (core.mem.drop_glue_if b x).Within A := by
  cases b
  · exact M.within_pure _
  · exact h

theorem allWithin_nil : M.AllWithin A [] := trivial

theorem allWithin_cons {c : M Unit} {cs : List (M Unit)} (hc : c.Within A)
    (hs : M.AllWithin A cs) : M.AllWithin A (c :: cs) :=
  ⟨hc, hs⟩

theorem allWithin_append {l₁ l₂ : List (M Unit)} (h₁ : M.AllWithin A l₁)
    (h₂ : M.AllWithin A l₂) : M.AllWithin A (l₁ ++ l₂) := by
  induction l₁ with
  | nil => exact h₂
  | cons c cs ih => exact ⟨h₁.1, ih h₁.2⟩

theorem allWithin_map_nil {T : Type} (f : T → M Unit) : M.AllWithin A (List.map f []) :=
  trivial

end markers

/-- `put_slice` lent one entry: the call lent none, under one scope of that entry on its
handle (`put_slice_lent`). -/
theorem put_slice_lent1 (b : IoBufMut) (src : Array U8) (e : IoBufMut → M Unit) :
    IoBufMut.BufMut.put_slice b src [e] =
      M.unwinding [e b] (IoBufMut.BufMut.put_slice b src []) := by
  rw [Commonware.LawProof.put_slice_lent]; rfl

/-- `Buffer::from` performs buffer effects only, for every argument. -/
theorem within_buffer_from [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (offset : U64) (data : Array U8) (capacity ps : Usize)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (tip.Buffer.«from» offset data capacity ps).Within A := by
  unfold tip.Buffer.«from»
  simp only [PagedTip.TipEnv.is_multiple_of, core.slice.Slice.len, put_slice_lent1]
  repeat' (first
    | with_reducible exact M.within_pure _
    | exact M.within_panic
    | (dsimp only)
    | refine M.Within.bind (within_allocate_page _ _) fun _ => ?_
    | refine M.Within.bind (M.within_unwinding_all ?_ (within_put_slice _ _)) fun _ => ?_
    | refine M.Within.bind (M.within_unwinding_all ?_ (Buf.bufs_default_within.mono hA))
        fun _ => ?_
    | refine M.Within.bind (M.within_unwinding_all ?_ (M.within_pure _)) fun _ => ?_
    | with_reducible refine M.Within.bind (M.within_pure _) fun _ => ?_
    | with_reducible exact allWithin_nil
    | with_reducible refine allWithin_cons ?_ ?_
    | with_reducible exact within_drop_glue_if_false _
    | with_reducible refine within_drop_glue_if _ _ ?_
    | exact (Buf.drop_mut_within _).mono hA
    | exact (Buf.drop_bufs_within _).mono hA
    | split)

/-- One footprint lemma for a leaf. Extended by `macro_rules` after each callee lemma. -/
syntax "wleaf" : tactic

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact M.within_pure _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact M.within_panic)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact M.within_unreachable)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact M.within_massert _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_check _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_add _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_sub _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_mul _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_div _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_rem _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_put_slice _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_put_bytes _ _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_put_slice_nil _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_put_bytes_nil _ _ _)

/-- Push a footprint goal through lets, binds and branches. Leaves without a lemma stay
open. -/
macro "wauto" : tactic => `(tactic| repeat' (first
  | wleaf
  | (dsimp only)
  | with_reducible refine M.Within.bind ?_ fun _ => ?_
  | split))

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact allWithin_nil)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact allWithin_map_nil _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible refine allWithin_cons ?_ ?_)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible refine allWithin_append ?_ ?_)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible refine within_drop_glue_if _ _ ?_)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_drop_glue_if_false _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible refine M.within_unwinding_all ?_ ?_)

theorem within_slice_len {U : Type} (a : Array U) : (core.slice.Slice.len a).Within A :=
  M.within_pure _

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_slice_len _)

theorem within_branch {T E : Type} (r : core.result.Result T E) :
    (core.ops.try_trait.Try.branch r).Within A := by
  cases r <;> exact M.within_pure _

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_branch _)

/-- `Result::expect` performs the effects of the error's `Debug::fmt` on the formatter of the
message and of its drop before its panic, so its footprint is the footprint of those two. -/
theorem within_expect {T E : Type} [core.fmt.Debug E] [core.marker.Destruct E]
    (r : core.result.Result T E) (msg : String)
    (hd : ∀ e : E, (core.fmt.Debug.fmt e (core.fmt.Formatter.ofString (msg ++ ": "))).Within A)
    (hdrop : ∀ e : E, (core.mem.drop_glue e).Within A) :
    (core.result.Result.expect r msg).Within A := by
  cases r with
  | Ok x => exact M.within_pure _
  | Err e => exact Commonware.Std.Fmt.within_unwrapFailed msg e (hd e) (hdrop e)

theorem within_is_none {T : Type} (o : Option T) : (core.option.Option.is_none o).Within A := by
  unfold core.option.Option.is_none; wauto

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_is_none _)

theorem within_index_from {T : Type} (a : Array T) (r : core.ops.range.RangeFrom Usize) :
    (core.ops.index.Index.index (Self := Array T) a r).Within A := by
  simp only [core.ops.index.Index.index]; wauto

theorem within_index_to {T : Type} (a : Array T) (r : core.ops.range.RangeTo Usize) :
    (core.ops.index.Index.index (Self := Array T) a r).Within A := by
  simp only [core.ops.index.Index.index]; wauto

theorem within_index_range {T : Type} (a : Array T) (r : core.ops.range.Range Usize) :
    (core.ops.index.Index.index (Self := Array T) a r).Within A := by
  simp only [core.ops.index.Index.index]; wauto

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_index_from _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_index_to _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_index_range _ _)

/-- `AsRef<[u8]>` of `IoBuf` performs buffer effects only. -/
theorem within_as_ref (x : IoBuf) (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (core.convert.AsRef.as_ref (Self := IoBuf) (T := Array U8) x).Within A :=
  (Buf.buf_as_ref_within x).mono hA

/-- `IoBufsMut::coalesce` performs buffer effects only. -/
theorem within_coalesce_buf [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (x : IoBufsMut) (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (IoBufsMut.coalesce x).Within A :=
  (Buf.coalesce_within x).mono hA

/-- `IoBufMut::freeze` performs buffer effects only. -/
theorem within_freeze_buf [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (x : IoBufMut) (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (IoBufMut.freeze x).Within A :=
  (Buf.freeze_within x).mono hA

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_coalesce_buf _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_freeze_buf _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_as_ref _)

theorem within_map_err {T E F : Type} (r : core.result.Result T E) (op : E → M F)
    (h : ∀ e, (op e).Within A) : (core.result.Result.map_err r op).Within A := by
  unfold core.result.Result.map_err
  cases r
  · exact M.within_pure _
  · exact (h _).bind fun _ => M.within_pure _

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible refine within_map_err _ _ fun _ => ?_)

theorem within_bufTryGet {T : Type} (n : Nat) (ofNat : Nat → T)
    (x : commonware_codec.buf.Copying) : (Commonware.Std.bufTryGet n ofNat x).Within A := by
  unfold Commonware.Std.bufTryGet
  simp only [bytes.buf.buf_impl.Buf.remaining, bytes.buf.buf_impl.Buf.chunk,
    bytes.buf.buf_impl.Buf.advance, commonware_codec.buf.Copying.Buf.remaining,
    commonware_codec.buf.Copying.Buf.chunk, commonware_codec.buf.Copying.Buf.advance,
    bytes.buf.buf_impl.Buf.copy_to_slice, commonware_codec.buf.Copying.Buf.copy_to_slice]
  wauto

theorem within_u16_read (x : commonware_codec.buf.Copying) :
    (commonware_codec.types.primitives.U16.Read.read_cfg x ()).Within A := by
  unfold commonware_codec.types.primitives.U16.Read.read_cfg
    bytes.buf.buf_impl.Buf.try_get_u16
  wauto
  all_goals first
    | exact within_bufTryGet _ _ _
    | (unfold commonware_codec.types.primitives.U16.Read.read_cfg.closure_0; wauto)

theorem within_u32_read (x : commonware_codec.buf.Copying) :
    (commonware_codec.types.primitives.U32.Read.read_cfg x ()).Within A := by
  unfold commonware_codec.types.primitives.U32.Read.read_cfg
    bytes.buf.buf_impl.Buf.try_get_u32
  wauto
  all_goals first
    | exact within_bufTryGet _ _ _
    | (unfold commonware_codec.types.primitives.U32.Read.read_cfg.closure_0; wauto)

/-- The early exit of `?` on a `Result` converts the error with `From`. -/
theorem within_from_residual {T E F : Type} [core.convert.From F E]
    (r : core.result.Result Empty E)
    (h : ∀ e : E, (core.convert.From.from (Self := F) e).Within A) :
    (core.ops.try_trait.FromResidual.from_residual (Self := core.result.Result T F) r).Within
      A := by
  cases r with
  | Ok v => exact nomatch v
  | Err e => exact (h e).bind fun _ => M.within_pure _

macro_rules | `(tactic| wleaf) => `(tactic|
  ((with_reducible refine within_from_residual _ fun _ => ?_); try exact M.within_pure _))

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_u16_read _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_u32_read _)

theorem within_checksum_read (x : commonware_codec.buf.Copying) :
    (commonware_codec.extensions.ReadExt.read (Self := Checksum) x).Within A := by
  simp only [commonware_codec.extensions.ReadExt.read, commonware_codec.codec.Read.read_cfg,
    commonware_codec.codec.Read.Cfg_Unit.read_cfg, Checksum.Read.read_cfg]
  wauto
  all_goals done

theorem within_authoritative (c : Checksum) : (Checksum.authoritative c).Within A := by
  unfold Checksum.authoritative; wauto; all_goals done

theorem within_get_slot (c : Checksum) (sl : Slot) : (Checksum.get_slot c sl).Within A := by
  unfold Checksum.get_slot; wauto; all_goals done

theorem within_slot_other (sl : Slot) : (Slot.other sl).Within A := by
  unfold Slot.other; wauto; all_goals done

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_checksum_read _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_authoritative _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_get_slot _ _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_slot_other _)

theorem within_crc32 (a : Array U8) :
    (commonware_cryptography.crc32.Crc32.checksum a).Within A := by
  rw [commonware_cryptography.crc32.Crc32.checksum_eq]; wauto; all_goals done

theorem within_active_new (sl : Slot) (len : U16) (crc : U32) :
    (ActiveChecksum.new sl len crc).Within A := by
  unfold ActiveChecksum.new; wauto; all_goals done

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_crc32 _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_active_new _ _ _)

theorem within_validate_slot (c : Checksum) (sl : Slot) (buf : Array U8) (u : Usize) :
    (Checksum.validate_slot c sl buf u).Within A := by
  unfold Checksum.validate_slot; wauto; all_goals done

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_validate_slot _ _ _ _)

theorem within_is_some_and {T : Type} (o : Option T) (f : T → M Bool)
    (h : ∀ x, (f x).Within A) : (core.option.Option.is_some_and o f).Within A := by
  unfold core.option.Option.is_some_and
  cases o
  · exact M.within_pure _
  · exact h _

/-! A checksum record decodes from any byte string, or fails with `EndOfBuffer` only: each of its
four fields is a `u16` or `u32` read, whose error is `EndOfBuffer` (codec primitives.rs). So the
`expect` of `validate_page` and `other_slot_is_inert` formats and drops nothing but that error,
whatever the length of the slice. -/

/-- The claim on the result of a codec read: its only error is `EndOfBuffer`. -/
abbrev EobOnly {T R : Type} (p : core.result.Result T commonware_codec.error.Error × R) : Prop :=
  ∀ e, p.1 = .Err e → e = .EndOfBuffer

theorem eobOnly_ok {T R : Type} (v : T) (y : R) :
    EobOnly ((.Ok v : core.result.Result T commonware_codec.error.Error), y) :=
  fun _ h => by cases h

theorem eobOnly_eob {T R : Type} (y : R) :
    EobOnly ((.Err .EndOfBuffer : core.result.Result T commonware_codec.error.Error), y) :=
  fun _ h => by cases h; rfl

theorem until_u16_read_eob {B : Eff → Prop} (x : commonware_codec.buf.Copying) :
    (commonware_codec.types.primitives.U16.Read.read_cfg x ()).Until A B EobOnly := by
  unfold commonware_codec.types.primitives.U16.Read.read_cfg
  refine M.Until.bind (P := fun _ => True) ?_ fun p _ => ?_
  · refine M.Within.until ?_
    unfold bytes.buf.buf_impl.Buf.try_get_u16
    wauto
    all_goals exact within_bufTryGet _ _ _
  · obtain ⟨t3, t6⟩ := p
    cases t3 <;>
      simp only [core.result.Result.map_err,
        commonware_codec.types.primitives.U16.Read.read_cfg.closure_0, pure_bind]
    · exact M.until_pure _ (eobOnly_ok _ _)
    · exact M.until_pure _ (eobOnly_eob _)

theorem until_u32_read_eob {B : Eff → Prop} (x : commonware_codec.buf.Copying) :
    (commonware_codec.types.primitives.U32.Read.read_cfg x ()).Until A B EobOnly := by
  unfold commonware_codec.types.primitives.U32.Read.read_cfg
  refine M.Until.bind (P := fun _ => True) ?_ fun p _ => ?_
  · refine M.Within.until ?_
    unfold bytes.buf.buf_impl.Buf.try_get_u32
    wauto
    all_goals exact within_bufTryGet _ _ _
  · obtain ⟨t3, t6⟩ := p
    cases t3 <;>
      simp only [core.result.Result.map_err,
        commonware_codec.types.primitives.U32.Read.read_cfg.closure_0, pure_bind]
    · exact M.until_pure _ (eobOnly_ok _ _)
    · exact M.until_pure _ (eobOnly_eob _)

/-- `Read for Checksum` from any byte string returns a record or `EndOfBuffer`. -/
theorem until_checksum_read_eob {B : Eff → Prop} (x : commonware_codec.buf.Copying) :
    (commonware_codec.extensions.ReadExt.read (Self := Checksum) x).Until A B EobOnly := by
  simp only [commonware_codec.extensions.ReadExt.read, commonware_codec.codec.Read.read_cfg,
    commonware_codec.codec.Read.Cfg_Unit.read_cfg, Checksum.Read.read_cfg, bind_assoc, pure_bind]
  repeat' (first
    | exact M.until_pure _ (eobOnly_ok _ _)
    | exact M.until_pure _ (eobOnly_eob _)
    | (refine M.Until.bind (until_u16_read_eob _) ?_; rintro ⟨r, y⟩ hp; rcases r with v | e)
    | (refine M.Until.bind (until_u32_read_eob _) ?_; rintro ⟨r, y⟩ hp; rcases r with v | e)
    | (obtain rfl := hp _ rfl
       simp only [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
         core.convert.From.from, pure_bind])
    | simp only [core.ops.try_trait.Try.branch, pure_bind, bind_assoc])

/-- `Result::expect` of a codec result whose only error is `EndOfBuffer`: on that error it
formats `EndOfBuffer` into the message, which writes a `String`, and drops it, which runs no
code. -/
theorem within_expect_eob {T : Type} (r : core.result.Result T commonware_codec.error.Error)
    (msg : String) (hr : ∀ e, r = .Err e → e = .EndOfBuffer) :
    (@core.result.Result.expect T commonware_codec.error.Error
      commonware_codec.«commonware_codec::error::{impl#2}»
      commonware_codec.error.Error.instDestruct r msg).Within A := by
  cases r with
  | Ok x => exact M.within_pure _
  | Err e =>
    obtain rfl := hr e rfl
    refine Commonware.Std.Fmt.within_unwrapFailed msg _ ?_ (M.within_pure _)
    simp only [core.fmt.Debug.fmt, commonware_codec.error.Error.Debug.fmt,
      core.fmt.Formatter.write_str_ofString, pure_bind]
    exact M.within_pure _

/-- A footprint walk past the decode of a checksum record keeps the claim on its error. -/
theorem within_bind_checksum_read {β : Type} (x : commonware_codec.buf.Copying)
    {f : core.result.Result Checksum commonware_codec.error.Error × commonware_codec.buf.Copying →
      M β}
    (hf : ∀ p, EobOnly p → (f p).Within A) :
    (commonware_codec.extensions.ReadExt.read (Self := Checksum) x >>= f).Within A :=
  within_of_until ((until_checksum_read_eob x).bind fun p hp => (hf p hp).until)

macro_rules | `(tactic| wleaf) => `(tactic|
  with_reducible refine within_bind_checksum_read _ fun _ _ => ?_)
macro_rules | `(tactic| wleaf) => `(tactic|
  with_reducible exact within_expect_eob _ _ (by assumption))

/-- `validate_page` has no effect, for every buffer. -/
theorem within_validate_page (buf : Array U8) : (Checksum.validate_page buf).Within A := by
  unfold Checksum.validate_page; wauto; all_goals done

/-- `other_slot_is_inert` has no effect, for every buffer. -/
theorem within_other_slot_is_inert (buf : Array U8) (a : ActiveChecksum) :
    (Checksum.other_slot_is_inert buf a).Within A := by
  unfold Checksum.other_slot_is_inert; wauto
  · simp only [core.cmp.PartialEq.eq]; wauto
    all_goals exact M.within_pure _
  · refine within_is_some_and _ _ fun _ => ?_
    unfold Checksum.other_slot_is_inert.closure_0; wauto

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_validate_page _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_other_slot_is_inert _ _)

/-- `IoBuf::slice` performs buffer effects only. -/
theorem within_iobuf_slice (b : IoBuf) (r : core.ops.range.RangeTo Usize)
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) : (IoBuf.slice b r).Within A :=
  (Buf.slice_within_of (fun _ => M.within_pure _) (fun _ => M.within_pure _)
    (fun _ => M.within_pure _) b r).mono hA

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_iobuf_slice _ _)

/-- The drop of an `IoBuf` performs buffer effects only. -/
theorem within_drop_iobuf [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : IoBuf) (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (core.mem.drop_glue b).Within A :=
  (Buf.drop_buf_within b).mono hA

/-- The drop of an `IoBufMut` performs buffer effects only. -/
theorem within_drop_iobufmut [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufMut) (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (core.mem.drop_glue b).Within A :=
  (Buf.drop_mut_within b).mono hA

/-- The drop of an `IoBufs` performs buffer effects only. -/
theorem within_drop_iobufs [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufs) (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (core.mem.drop_glue b).Within A :=
  (Buf.drop_bufs_within b).mono hA

/-- The drop of an optional page with two parts whose drops run nothing (the page state of
`read_last_valid_page`: the page, its checksum, a flag) performs buffer effects only. -/
theorem within_drop_page_triple [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {T U : Type} {iT : core.marker.Destruct T}
    {iU : core.marker.Destruct U} [@Commonware.Std.QuietDrop T iT]
    [@Commonware.Std.QuietDrop U iU] (r : Option (IoBuf × T × U))
    (hA : ∀ e, Buf.BufEff e → A e := by bufeff) :
    (@core.mem.drop_glue _ (@instDestructOption _ (@instDestructProd _ _ IoBuf.instDestruct
      (@instDestructProd _ _ iT iU))) r).Within A := by
  cases r with
  | none => exact M.within_pure _
  | some x =>
    obtain ⟨b, t, u⟩ := x
    show (M.dropParts [core.mem.drop_glue b,
      M.dropParts [@core.mem.drop_glue _ iT t, @core.mem.drop_glue _ iU u]]).Within A
    refine M.within_dropParts fun c hc => ?_
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
    rcases hc with rfl | rfl
    · exact within_drop_iobuf b hA
    · refine M.within_dropParts fun c hc => ?_
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
      rcases hc with rfl | rfl <;> (rw [Commonware.Std.QuietDrop.drop_eq]; exact M.within_pure _)

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_drop_iobuf _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_drop_iobufmut _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_drop_iobufs _)
macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_drop_page_triple _)
macro_rules | `(tactic| wleaf) => `(tactic|
  with_reducible exact PagedFoot.within_readAtFut_ro _ _)

theorem within_read_options_default :
    (core.default.Default.default (Self := commonware_runtime.ReadOptions)).Within A :=
  M.within_pure _

macro_rules | `(tactic| wleaf) => `(tactic| with_reducible exact within_read_options_default)

end callees

/-! ## `read_last_valid_page` -/

section scan

variable {σ ρ : Type} {A B : Eff → Prop}

/-- A loop whose body keeps an invariant of its state is within the footprint. -/
theorem within_rustLoop_inv {body : σ → M (σ ⊕ ρ)} (I : σ → Prop)
    (h : ∀ s, I s → (body s).Until A (fun _ => False) (fun x => match x with
      | .inl s' => I s'
      | .inr _ => True))
    {init : σ} (hi : I init) : (rustLoop body init).Within A :=
  within_of_until (until_rustLoop (Q := fun _ => True) I h hi)

/-- Push an `Until` goal with a claim on the result through lets, binds and branches. The
claim is checked at each `pure`, every callee goes to `wleaf`. -/
macro "uauto" : tactic => `(tactic| repeat' (first
  | ((with_reducible refine M.until_pure _ ?_); first | rfl | trivial)
  | with_reducible exact M.until_panic
  | with_reducible exact M.Within.until M.within_unreachable
  | (dsimp only)
  | with_reducible refine M.Until.bind (P := fun _ => True) ?_ fun _ _ => ?_
  | (refine M.Within.until ?_; wleaf)
  | split))

/-- The generated `read_last_valid_page` on the model blob only reads that blob, for every
size and page size and every reply of the reads, with the read future that hands back a buffer
in memory (`blob_read_at_world`). -/
theorem within_read_last_valid_page_world [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : Blob)
    (size ps : U64) :
    (Writer_Append.read_last_valid_page.closure_0 b size ps).Within (PagedFoot.ReadOwn b.id) := by
  unfold Writer_Append.read_last_valid_page.closure_0
  simp only [M.onDrops_pure_bind, blob_read_at_world, pure_bind]
  refine M.within_onDrops_nil ?_
  wauto
  refine within_rustLoop_inv (fun s => s.1 = b) (fun s hs => ?_) rfl
  obtain ⟨b', ps', pps', lpe, inv⟩ := s
  dsimp only at hs
  subst hs
  uauto
  -- The cleanups of the page and the steps under them, split off by the marker rule.
  all_goals wauto

/-- `within_read_last_valid_page_world` in the footprint of the blob. -/
theorem within_read_last_valid_page [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : Blob) (size ps : U64) :
    (Writer_Append.read_last_valid_page.closure_0 b size ps).Within (OwnBlob b.id) :=
  (within_read_last_valid_page_world b size ps).mono fun _ => PagedFoot.ownBlob_of_readOwn

end scan

/-! ## Trim and zeroing -/

section trimZero

variable {A : Eff → Prop}

theorem within_drop_vec (a : alloc.vec.Vec U8 alloc.alloc.Global) :
    (core.mem.drop_glue a).Within A := by
  show (Commonware.Std.dropSlice a.toList).Within A
  rw [Commonware.Std.dropSlice_pure (fun _ => rfl)]
  exact M.within_pure _

/-- The trim of an invalid tail: a resize and a sync of the blob. Premise: `hc`, the cleanups
that a drop of the future runs at either await stay on the blob. -/
theorem within_trim {cs : List (M Unit)} {b : Blob} (hc : ∀ c ∈ cs, c.Within (OwnBlob b.id))
    (ps pages : U64) : (trim cs b ps pages).Within (OwnBlob b.id) := by
  unfold trim
  simp only [blob_resize, blob_sync, pure_bind]
  refine (within_add (T := U64) _ _).bind fun _ => (within_mul (T := U64) _ _).bind fun _ => ?_
  refine (M.within_withDrops hc (PagedFoot.within_resizeFut _)).bind fun r => ?_
  cases r
  · exact M.within_withDrops hc PagedFoot.within_syncFut
  · exact M.within_pure _

/-- The zeroing of the other slot: one SYNC write of the blob, from `Clean` or `Dirty`.
Premise: `hc`, the cleanups that a drop of the future runs at the await stay on the blob. -/
theorem within_zeroSlot [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {cs : List (M Unit)} {st : SyncState} {b : Blob}
    (hc : ∀ c ∈ cs, c.Within (OwnBlob b.id)) (hst : TkOk st) (ps pages : U64)
    (a : ActiveChecksum) : (zeroSlot cs st b ps pages a).Within (OwnBlob b.id) := by
  unfold zeroSlot
  simp only [write_at_eq]
  refine (within_add (T := U64) _ _).bind fun _ => (within_mul (T := U64) _ _).bind fun _ =>
    (within_sub (T := U64) _ _).bind fun _ => (within_add (T := U64) _ _).bind fun _ => ?_
  exact M.within_withDrops hc (within_of_until
    (until_writeAt (B := fun _ => False) (lent := []) hst b _ _ (PagedFoot.within_into_vec _)
      (within_drop_vec _) (fun _ h => nomatch h) _))

end trimZero

end Commonware.Proofs.PagedFootOps
