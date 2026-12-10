import Commonware.LawProof.Trunc

/-!
# `IoBufMut::set_len` over the generated `iobuf`

The generated body reads the capacity, panics when the new length exceeds it, and otherwise
writes the field `len`. No cell is read or written. The handle stays valid when the bytes up
to the new length are written: its `Rep` holds for that length, and the other parts of `Inv`
read no length (`live_set`).

`setLen b n` stores `n` in a `usize` field, so its length is `n` only below `2 ^ 64`.
The law files apply it to `n.val.toNat` of a `Usize`, which is always below.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/--
`set_len_eq` of `Std/BufferLaws.lean`: the generated `IoBufMut::set_len` sets the length
when it is at most the capacity and panics otherwise.
Premises: none.
Outcomes: ok with `setLen b n` and no cell touched, or a panic exactly when `n` exceeds
the capacity. No UB, crash or divergence.
-/
theorem set_len_eq (b : IoBufMut) (n : Usize) :
    IoBufMut.set_len b n =
      if n.val.toNat ≤ cap b then pure ((), setLen b n.val.toNat) else M.panic := by
  have hc : (⟨(cap b).toUInt64⟩ : Usize) = b.cap :=
    usize_ext (UInt64.toNat_ofNat_of_lt' b.cap.val.toNat_lt)
  have hle : Usize.le n b.cap = decide (n.val.toNat ≤ cap b) := by
    have e : RInt.toInt n ≤ RInt.toInt b.cap ↔ n.val.toNat ≤ cap b := by
      show (n.val.toNat : Int) ≤ (b.cap.val.toNat : Int) ↔ _
      unfold cap; omega
    simp only [Usize.le, RInt.le, e]
  unfold IoBufMut.set_len
  simp only [capacity_eq, pure_bind, hc, hle]
  by_cases h : n.val.toNat ≤ cap b
  · simp [h, setLen]
  · simp [h]

/-- `setLen_len` of `Std/BufferLaws.lean` with the bound that the `usize` field needs. -/
theorem setLen_len (b : IoBufMut) {n : Nat} (hn : n < 2 ^ 64) : len (setLen b n) = n := by
  unfold len setLen
  exact UInt64.toNat_ofNat_of_lt' hn

/-- `setLen_len` as stated (no bound) is false: a length of `2 ^ 64` wraps to 0. -/
theorem setLen_len_false (b : IoBufMut) : len (setLen b (2 ^ 64)) ≠ 2 ^ 64 := by
  show ((2 ^ 64 : Nat).toUInt64).toNat ≠ 2 ^ 64
  decide

/-- `setLen_cap` of `Std/BufferLaws.lean`. -/
theorem setLen_cap (b : IoBufMut) (n : Nat) : cap (setLen b n) = cap b := rfl

/--
`setLen_ok` of `Std/BufferLaws.lean` over the generated `IoBufMut`: after `set_len(n)` over `n`
written bytes the handle is valid with the others, its readable bytes are those `n`, and its
capacity holds the same bytes.
Premises: the handle is valid with `hs`, `n` is at most the capacity, and the first `n` bytes
of the capacity are written.
Outcomes: a statement about one world. No cell is read or written.
-/
theorem setLen_ok {w : World} {b : IoBufMut} {hs : List Handle} {n : Nat}
    (hb : Bufs w (.mut b :: hs)) (hn : n ≤ cap b) (hw : (region w b n).isSome) :
    Bufs w (.mut (setLen b n) :: hs) ∧ view w (.mut (setLen b n)) = region w b n
      ∧ ∀ k, region w (setLen b n) k = region w b k := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  have hn64 : n < 2 ^ 64 := by
    have := b.cap.val.toNat_lt
    unfold cap at hn
    have hs : UInt64.size = 2 ^ 64 := rfl
    omega
  have hlen : (setLen b n).len.val.toNat = n := setLen_len b hn64
  have hn' : n ≤ b.cap.val.toNat := hn
  have hbs : (bytesAt w b.ptr n).isSome = true := by
    unfold region at hw
    simp only [hn', ite_true, Option.isSome_map] at hw
    exact hw
  refine ⟨?_, ?_, fun k => by simp [region, setLen]⟩
  · obtain ⟨rest, hk, hperm, -⟩ := held_index hbg
    have hshape : shape (Handle.mut (setLen b n)).h = shape (Handle.mut b).h := by
      simp [Handle.h, shape, setLen]
    have hrep' : repH D (cellsLess D (cellsOf w) g.over) (Handle.mut (setLen b n)).h = true := by
      simp only [Handle.h, repH]
      rw [hlen]
      show repMut D _ b.ptr _ b.cap.val.toNat b.owner._0 = true
      refine repMut_len hrep hn' ?_
      simp only [bytesAt_cellsLess]
      exact hbs
    exact ⟨⟨i, _, live_set (e' := (i, (Handle.mut (setLen b n)).h)) hk rfl hshape hrep' hbg.1,
      hbg.2.1, rest, perm_set hk hperm⟩, by canons⟩
  · simp only [view, Handle.h, viewBytes, hlen, region, hn', ite_true]
    rfl

end Commonware.LawProof
