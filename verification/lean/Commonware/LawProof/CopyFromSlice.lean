import Commonware.LawProof.BlockRec
import Commonware.LawProof.PutSlice

/-!
# `IoBuf::copy_from_slice` over the generated code

The generated `IoBuf::copy_from_slice(data)` is `IoBufMut::from(data).freeze()`, and
`From<&[u8]> for IoBufMut` is `with_capacity(data.len())` then `put_slice(data)`:

```text
 step                       law              what it gives
 with_capacity(len)         with_capacity    an empty valid handle of capacity len
 put_slice(data)            put_slice        the view data, no panic: data fits exactly
 freeze()                   freeze           an IoBuf with the same view
```

`with_capacity` and `put_slice` are proved over the generated code. `freeze` is the premise
`FreezeLaw`, the law `freeze` of `Std/BufferLaws.lean` in its exact statement.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The law `freeze` of `Std/BufferLaws.lean` over the generated `IoBufMut::freeze`. -/
def FreezeLaw : Prop :=
  ∀ {w : World} {b : IoBufMut} {hs : List Handle}, Bufs w (.mut b :: hs) →
    wp (IoBufMut.freeze b)
      { ok := fun y w' => Bufs w' (.buf y :: hs) ∧ view w' (.buf y) = view w (.mut b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w

/-- An `IoBufMut` of length 0 shows no bytes. -/
theorem view_mut_empty {w : World} {b : IoBufMut} (h : len b = 0) :
    view w (.mut b) = some #[] := by
  simp only [view]
  simp only [Handle.h, viewBytes]
  unfold bytesAt
  unfold len at h
  rw [if_pos h]
  rfl

/--
`copy_from_slice` of `Std/BufferLawsOps.lean` over the generated `IoBuf::copy_from_slice`, from
the law `freeze`: a new handle of a copy of `data`, valid with the others, and nothing of theirs
changed.
Premises: `FreezeLaw`, the handles `hs` are valid together, and `data` has fewer than
`2 ^ 63` bytes, as every Rust slice.
Outcomes: ok only. No panic: `with_capacity` panics only above `isize::MAX` bytes and
`put_slice` only when `data` does not fit, and the capacity is `data.len()`. No UB, no crash,
no divergence.
-/
theorem copy_from_slice_of (hfreeze : FreezeLaw) {w : World} {hs : List Handle}
    (data : Array U8) (hb : Bufs w hs) (hdata : data.size < 2 ^ 63) :
    wp (IoBuf.copy_from_slice data)
      { ok := fun b w' => Bufs w' (.buf b :: hs) ∧ view w' (.buf b) = some data
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  have hk : (core.slice.raw_len data).val.toNat = data.size :=
    raw_len_toNat (by unfold isizeMax; omega)
  unfold IoBuf.copy_from_slice
  rw [wp_bind]
  show wp (IoBufMut.From_RefSlice.«from» data) _ w
  unfold IoBufMut.From_RefSlice.«from»
  rw [wp_bind, core.slice.Slice.len_eq, wp_pure]
  simp only [Post.bind_ok]
  rw [wp_bind]
  refine wp_mono (with_capacity (core.slice.raw_len data) hb) ?_ ?_ (fun _ h => h.elim)
    (fun h => h.elim)
  · rintro b1 w1 ⟨hb1, hlen1, hcap1, -, hk1, hu1⟩
    simp only [Post.bind_ok]
    rw [wp_bind, put_slice_lent]
    refine M.wp_unwinding _ _ _ _ (by simp) ?_
    refine wp_mono (put_slice data hb1 hdata) ?_ ?_ (fun _ h => h.elim) (fun h => h.elim)
    · rintro ⟨t5, b2⟩ w2 ⟨hb2, hv2, -, -, hk2, hu2⟩
      simp only at hb2 hv2
      simp only [Post.bind_ok, wp_pure]
      refine wp_mono (hfreeze hb2) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
      rintro y w3 ⟨hb3, hv3, hk3, hu3⟩
      refine ⟨hb3, ?_, keeps_trans_foot hk1 (keeps_trans_foot hk2 hk3),
        fun h hh => (hu3 h hh).trans ((hu2 h hh).trans (hu1 h hh))⟩
      rw [hv3, hv2, view_mut_empty hlen1]
      simp
    · intro hp
      rw [hcap1, hlen1, hk] at hp
      omega
  · intro hp
    rw [hk] at hp
    exact hp (by omega)

end Commonware.LawProof
