import Commonware.Proofs.Interface.BufSpec
import Commonware.Proofs.BufCoalesce
import Commonware.Std.BufferLaws

/-!
# The bytes a buffer holds: from the vocabulary of the buffer laws

The interface names the bytes of a buffer through public functions (`Interface/BufSpec.lean`).
The proofs know a buffer through the vocabulary of `Std/BufferLaws.lean`: a valid handle
(`Bufs`) and its readable bytes (`view`). The lemmas here connect the two: a valid buffer holds
its view.

```text
 lemma              buffer                  premise                      from
 holdsBuf_of        IoBuf                   valid, view x                buf_as_ref
 holdsMut_of        IoBufMut                valid, view x                as_ref
 holds_single       IoBufs of one chunk     the chunk valid, view x      coalesce_bufs_single
 holds_of           IoBufs                  valid, view x, |x| < 2^63    coalesce_bufs_of
 holdsMuts_of       IoBufsMut               valid, view x, |x| < 2^63    coalesce_of
 into_holds         From<IoBufMut> for      valid                        freeze
                    IoBufs
 default_holds      Default for IoBufs      -                            default_buf
```

A list of two or more chunks of `2 ^ 63` bytes or more holds nothing: its `coalesce` panics in
`with_capacity`.
-/

namespace Commonware.Proofs.Interface.Buf

open Commonware Commonware.LawProof
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- A valid `IoBuf` holds its readable bytes. -/
theorem holdsBuf_of {w : World} {b : IoBuf} {hs : List Handle} (hb : Bufs w (.buf b :: hs))
    {x : Array U8} (hv : view w (.buf b) = some x) : HoldsBuf b x w := by
  have h : wp (IoBuf.AsRef_Slice.as_ref b)
      { ok := fun a w' => w' = w ∧ view w (.buf b) = some a } w := buf_as_ref hb
  refine wp_mono h ?_ id (fun _ h => h) id
  rintro a w' ⟨-, ha⟩
  rw [hv] at ha
  exact (Option.some.inj ha).symm

/-- A valid `IoBufMut` holds its readable bytes. -/
theorem holdsMut_of {w : World} {b : IoBufMut} {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) {x : Array U8} (hv : view w (.mut b) = some x) :
    HoldsMut b x w := by
  have h : wp (IoBufMut.AsRef_Slice.as_ref b)
      { ok := fun a w' => w' = w ∧ view w (.mut b) = some a } w := as_ref hb
  refine wp_mono h ?_ id (fun _ h => h) id
  rintro a w' ⟨-, ha⟩
  rw [hv] at ha
  exact (Option.some.inj ha).symm

/-- A list of one valid chunk holds the readable bytes of the chunk. -/
theorem holds_single {w : World} {c : IoBuf} {hs : List Handle} (hb : Bufs w (.buf c :: hs))
    {x : Array U8} (hv : view w (.buf c) = some x) : Holds ⟨.Single c⟩ x w := by
  unfold Holds
  rw [coalesce_bufs_single, pure_bind]
  exact holdsBuf_of hb hv

/-- A valid `IoBufs` of fewer than `2 ^ 63` readable bytes holds them. -/
theorem holds_of {w : World} {b : IoBufs} {hs : List Handle} (hb : Bufs w (.bufs b :: hs))
    {x : Array U8} (hv : view w (.bufs b) = some x) (hn : x.size < 2 ^ 63) : Holds b x w := by
  unfold Holds
  rw [wp_bind]
  refine wp_mono (coalesce_bufs_of hb fun v hv' => by rw [hv] at hv'; cases hv'; exact hn) ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro m w' ⟨hb', hv', -, -⟩
  exact holdsBuf_of hb' (hv'.trans hv)

/-- A valid `IoBufsMut` of fewer than `2 ^ 63` readable bytes holds them. -/
theorem holdsMuts_of {w : World} {b : IoBufsMut} {hs : List Handle}
    (hb : Bufs w (.muts b :: hs)) {x : Array U8} (hv : view w (.muts b) = some x)
    (hn : x.size < 2 ^ 63) : HoldsMuts b x w := by
  unfold HoldsMuts
  rw [wp_bind]
  refine wp_mono (coalesce_of hb fun v hv' => by rw [hv] at hv'; cases hv'; exact hn) ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro m w' ⟨hb', hv', -, -⟩
  exact holdsMut_of hb' (hv'.trans hv)

/-- `From<IoBufMut> for IoBufs`: `into_bufs` of `Std/BufferLaws.lean`, and the list it returns
holds the readable bytes of the buffer. Premise: `b` is valid with `hs`. Outcomes: ok only. -/
theorem into_holds {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.From.from (Self := IoBufs) b)
      { ok := fun y w' => Bufs w' (.bufs y :: hs) ∧ view w' (.bufs y) = view w (.mut b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
          ∧ ∀ x, view w (.mut b) = some x → Holds y x w' } w := by
  show wp (IoBufs.From_commonware_runtime_iobuf_buf_IoBufMut.«from» b) _ w
  unfold IoBufs.From_commonware_runtime_iobuf_buf_IoBufMut.«from»
  rw [wp_bind]
  refine wp_mono (freeze hb) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  rintro y w' ⟨hb', hv, hk, hu⟩
  simp only [Post.bind_ok, wp_pure]
  exact ⟨bufs_iff.mpr ⟨hb', trivial⟩, (view_single_bufs w' y).trans hv, hk, hu,
    fun x hx => holds_single hb' (hv.trans hx)⟩

/-- `Default for IoBufs`: `bufs_default` of `Std/BufferLawsOps.lean`, and the list it returns
holds no byte. Premise: the handles `hs` are valid together. Outcomes: ok only. -/
theorem default_holds {w : World} {hs : List Handle} (hb : Bufs w hs) :
    wp (core.default.Default.default (Self := IoBufs))
      { ok := fun y w' => Bufs w' (.bufs y :: hs) ∧ Holds y #[] w' } w := by
  show wp IoBufs.Default.default _ w
  unfold IoBufs.Default.default
  rw [wp_bind]
  refine wp_mono (default_buf hb) ?_ (fun h => h) (fun _ h => h) (fun h => h)
  rintro y w' ⟨hb', hv, -, -⟩
  simp only [Post.bind_ok, wp_pure]
  exact ⟨bufs_iff.mpr ⟨hb', trivial⟩, holds_single hb' hv⟩

end Commonware.Proofs.Interface.Buf
