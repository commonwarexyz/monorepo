import Commonware.LawProof.IntoBytes
import Commonware.LawProof.PutSlice
import Commonware.LawProof.SetLen

/-!
# Writes into the spare capacity of `IoBufMut`

`BufMut::chunk_mut` of the generated `IoBufMut` gives the region after the readable bytes,
and `BufMut::advance_mut(n)` makes `n` more bytes readable. A caller that copies `src` into
the start of that region and then advances by `src.len()` leaves the world and the handle
that `put_slice(src)` leaves.

```text
 b: | readable | spare ............ |    chunk_mut b: the region (ptr + len, cap - len)
 copy src into the region at 0          the block holds readable ++ src ++ the rest
 advance_mut(src.len())                 setLen b (len + src.len()): view = view b ++ src
```

`spare_put` reads that world and handle off the law `put_slice`: the generated `put_slice`
writes the same bytes into the same cell (`put_slice_world`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- A native view with an extent lies in a heap block of at most `isize::MAX` bytes. -/
theorem nativeView_block_size {w : World} {base : Ptr} {l : Layout} {p : Ptr} {n cap : Nat}
    (h : nativeView w base l p n (some cap) = true) :
    ∃ a b s o x bl, p = .into a b s o ∧ allocOf w a = some x ∧ x.live = true ∧
      x.writable = true ∧ x.content = .bytes bl ∧ bl.length = s ∧ o + cap = s ∧
      s ≤ isizeMax := by
  match base, p, h with
  | .into a b s 0, .into a' b' s' o, h =>
    simp only [nativeView, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨hb, hs⟩, ha⟩, hb'⟩, hs'⟩, -⟩, he⟩, -⟩ := h
    have hsz := heapBlock_size hb
    obtain ⟨x, bl, hx, hl, hw, hcx, hlen⟩ := heapBlock_facts hb
    subst ha hb' hs'
    exact ⟨_, _, _, o, x, bl, rfl, hx, hl, hw, hcx, by omega, he, by omega⟩
  | .into _ _ _ (_ + 1), _, h => simp [nativeView] at h
  | .addr _, _, h => simp [nativeView] at h
  | .into _ _ _ 0, .addr _, h => simp [nativeView] at h

/-- `Rep` of an `IoBufMut` with capacity: its block (`repMut_block`), of at most
`isize::MAX` bytes. -/
theorem repMut_block_size {D' : Decoders} {w : World} {p : Ptr} {n cap : Nat} {word : Ptr}
    (h : repMut D' w p n cap word = true) (hc : 0 < cap) :
    ∃ a base s o x bl, p = .into a base s o ∧ allocOf w a = some x ∧ x.live = true ∧
      x.writable = true ∧ x.content = .bytes bl ∧ bl.length = s ∧ o + cap = s ∧
      s ≤ isizeMax := by
  unfold repMut at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨-, h⟩ := h
  match word, p, h with
  | .addr 0, _, h =>
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    omega
  | .addr (d + 1), .into a base s o, h =>
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨-, -⟩, -⟩, hb⟩, hs⟩, ho⟩, -⟩ := h
    have hsz := heapBlock_size hb
    obtain ⟨x, bl, hx, hl, hw, hcx, hlen⟩ := heapBlock_facts hb
    exact ⟨a, base, s, o, x, bl, rfl, hx, hl, hw, hcx, by simp only at hlen; omega, by omega,
      by simp only at hsz; omega⟩
  | .addr (d + 1), .addr _, h => simp at h
  | .into r b s o, p, h =>
    simp only at h
    split at h
    · simp only [Bool.and_eq_true] at h
      exact nativeView_block_size h.2
    · cases h

/--
`BufMut::chunk_mut` of the generated `IoBufMut`: the region of the bytes after the readable
ones, inside the block of `b`, and `b` itself.
Premises: the handle is valid with `hs` and has room (`len b < cap b`).
Outcomes: ok with the region `(ptr + len, cap - len)` and `b`, the world unchanged. No panic,
UB, crash or divergence. The block has at most `isize::MAX` bytes.
-/
theorem chunk_mut_spare {w : World} {b : IoBufMut} {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) (hroom : len b < cap b) :
    ∃ a base s o x bl slot, b.ptr = .into a base s o ∧ w.cells[a]? = some slot ∧
      allocOf w a = some x ∧ x.live = true ∧ x.writable = true ∧ x.content = .bytes bl ∧
      bl.length = s ∧ o + cap b = s ∧ s ≤ isizeMax ∧
      ∀ Q : Post (UninitSlice × IoBufMut),
        wp (bytes.buf.buf_mut.BufMut.chunk_mut b) Q w =
          Q.ok (⟨.into a base s (o + len b), cap b - len b⟩, b) w := by
  obtain ⟨⟨i, g, hbg⟩, -⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  obtain ⟨-, -, hncap, -⟩ := repMut_facts hrep
  obtain ⟨a, base, s, o, x, bl, hp, hx, hl, hw, hcx, hbl, hos, hsz⟩ :=
    repMut_block_size hrep (by unfold len cap at hroom; omega)
  rw [lessOf, allocOf_cellsLess] at hx
  obtain ⟨slot, hslot⟩ : ∃ slot, w.cells[a]? = some slot := by
    unfold allocOf cellAs at hx
    cases h : w.cells[a]? with
    | none => rw [h] at hx; cases hx
    | some sl => exact ⟨sl, rfl⟩
  refine ⟨a, base, s, o, x, bl, slot, hp, hslot, hx, hl, hw, hcx, hbl, hos, hsz, fun Q => ?_⟩
  unfold len cap at *
  have hlt := b.cap.val.toNat_lt
  have hU : UInt64.size = 2 ^ 64 := rfl
  have hk : (⟨(b.cap.val.toNat - b.len.val.toNat).toUInt64⟩ : Usize).val.toNat =
      b.cap.val.toNat - b.len.val.toNat := UInt64.toNat_ofNat_of_lt' (by omega)
  show wp (IoBufMut.BufMut.chunk_mut b) Q w = _
  unfold IoBufMut.BufMut.chunk_mut
  simp only [pure_bind, wp_bind]
  rw [hp, wp_add_in hx hl (by omega)]
  simp only [Post.bind_ok, usize_sub_pure hncap, pure_bind, hk]
  have hgt : ¬ b.cap.val.toNat - b.len.val.toNat > isizeMax := by omega
  have hn0 : ¬ b.cap.val.toNat - b.len.val.toNat = 0 := by omega
  unfold UninitSlice.fromRawPartsMut
  simp only [hgt, hn0, ite_false, load, wp_bind, wp_readCell]
  have hc' : (w.cells[a]?.bind fun s => (Cell.dec s.value : Option Alloc)) = some x := hx
  rw [hc']
  have hfit : o + b.len.val.toNat + (b.cap.val.toNat - b.len.val.toNat) ≤ bl.length := by
    omega
  simp [hcx, hl, hw, hfit]

/--
`BufMut::chunk_mut` of a valid `IoBufMut` without capacity: the empty region at its pointer,
and `b` itself.
Premises: the handle is valid with `hs` and has capacity 0.
Outcomes: ok with that region and `b`, the world unchanged. No panic, UB, crash or divergence.
-/
theorem chunk_mut_empty {w : World} {b : IoBufMut} {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) (hc : cap b = 0) (Q : Post (UninitSlice × IoBufMut)) :
    wp (bytes.buf.buf_mut.BufMut.chunk_mut b) Q w = Q.ok (⟨b.ptr, 0⟩, b) w := by
  have hnn := mut_nonnull hb
  obtain ⟨⟨i, g, hbg⟩, -⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  obtain ⟨-, -, hncap, -⟩ := repMut_facts hrep
  unfold cap at hc
  have hl0 : b.len.val.toNat = 0 := by omega
  show wp (IoBufMut.BufMut.chunk_mut b) Q w = _
  unfold IoBufMut.BufMut.chunk_mut
  simp only [pure_bind, wp_bind, Raw.add, hl0, ite_true, wp_pure, Post.bind_ok,
    usize_sub_pure hncap, hc]
  simp [UninitSlice.fromRawPartsMut, hnn]

/--
`UninitSlice::copy_from_slice(src)` into a region of a block that `allocOf` names: the
world in which the block holds `src` at the region (`withBytes`, as `put_slice` leaves it).
Premises: cell `a` holds a live, writable byte allocation `x` with stored bytes `bl`, `src`
is not empty, and the region fits. Outcomes: ok in that world. No panic (the lengths agree),
UB, crash or divergence.
-/
theorem wp_copyFromSlice_block {w : World} {a base s o : Nat} {x : Alloc}
    {bl : List (Option U8)} {slot : CellSlot} (hx : allocOf w a = some x)
    (hslot : w.cells[a]? = some slot) (hl : x.live = true) (hw : x.writable = true)
    (hc : x.content = .bytes bl) (src : Array U8) (h0 : src.size ≠ 0)
    (hfit : o + src.size ≤ bl.length) (Q : Post Unit) :
    wp (UninitSlice.copyFromSlice ⟨.into a base s o, src.size⟩ src) Q w =
      Q.ok () (withBytes w a slot x (storeAt bl (src.toList.map some) o)) := by
  have htake : src.toList.take src.size = src.toList := List.take_of_length_le (by simp)
  have hne : src.toList.map some ≠ [] := by
    intro h
    have := congrArg List.length h
    simp only [List.length_map, Array.length_toList, List.length_nil] at this
    exact h0 this
  simp only [UninitSlice.copyFromSlice, massert, decide_true, ↓reduceIte, pure_bind,
    copyFromValue, Nat.le_refl, htake]
  exact wp_writeRegion_bytes hx hslot hl hw hc hne (by simpa using hfit) Q

/--
`BufMut::advance_mut(n)` of the generated `IoBufMut` with room for `n`: the length grows by
`n`. No cell is read or written. The bytes need not be written: the caller of this unsafe
method promises that (Rust), and `spare_put` shows the handle valid when they are.
Premises: the length is at most the capacity and `n` fits in the spare capacity.
Outcomes: ok with `setLen b (len b + n)`. No panic, UB, crash or divergence.
-/
theorem advance_mut_eq (b : IoBufMut) (n : Usize) (hlc : len b ≤ cap b)
    (hn : n.val.toNat ≤ cap b - len b) :
    bytes.buf.buf_mut.BufMut.advance_mut b n = pure ((), setLen b (len b + n.val.toNat)) := by
  unfold len cap at *
  have hlt := b.cap.val.toNat_lt
  have hU : UInt64.size = 2 ^ 64 := rfl
  have hk : (⟨(b.cap.val.toNat - b.len.val.toNat).toUInt64⟩ : Usize).val.toNat =
      b.cap.val.toNat - b.len.val.toNat := UInt64.toNat_ofNat_of_lt' (by omega)
  show IoBufMut.BufMut.advance_mut b n = _
  unfold IoBufMut.BufMut.advance_mut
  simp only [usize_sub_pure hlc, pure_bind, usize_gt, hk]
  have hng : ¬ b.cap.val.toNat - b.len.val.toNat < n.val.toNat := by omega
  simp only [hng, decide_false, Bool.false_eq_true, ite_false]
  rw [usize_add_pure (by omega)]
  simp only [pure_bind, setLen]

/--
A copy of `src` into the spare capacity of `b` right after its readable bytes, followed by
`advance_mut(src.len())`: the world and handle that `put_slice(src)` leaves. The handle
`setLen b (len b + src.size)` is valid with the others, shows the old bytes followed by
`src`, and the others keep their cells and bytes.
Premises: the handle is valid with `hs`, cell `a` is its block (from `chunk_mut_spare`),
`src` is not empty, has fewer than `2 ^ 63` bytes, and fits in the spare capacity.
Outcomes: a statement about one world.
-/
theorem spare_put {w : World} {b : IoBufMut} {hs : List Handle} (src : Array U8)
    {a base s o : Nat} {x : Alloc} {bl : List (Option U8)} {slot : CellSlot}
    (hb : Bufs w (.mut b :: hs)) (hp : b.ptr = .into a base s o)
    (hslot : w.cells[a]? = some slot) (hx : allocOf w a = some x) (hc : x.content = .bytes bl)
    (hsrc : src.size < 2 ^ 63) (h0 : src.size ≠ 0) (hfit : len b + src.size ≤ cap b) :
    let w' := withBytes w a slot x (storeAt bl (src.toList.map some) (o + len b))
    Bufs w' (.mut (setLen b (len b + src.size)) :: hs)
      ∧ view w' (.mut (setLen b (len b + src.size))) = (view w (.mut b)).map (· ++ src)
      ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' := by
  have hsrc' : src.size ≤ isizeMax := by unfold isizeMax; omega
  have h1 := put_slice_world src hb hsrc'
  have h2 := put_slice src hb hsrc
  unfold wp at h1 h2
  cases hr : (bytes.buf.buf_mut.BufMut.put_slice b src).result w with
  | ok r w' =>
    rw [hr] at h1 h2
    simp only [Post.holds] at h1 h2
    obtain ⟨hptr, hcap, hown, hlen, -, hcase⟩ := h1
    obtain ⟨hb', hview, -, -, hk, hu⟩ := h2
    rcases hcase with ⟨hk0, -⟩ | ⟨-, a', base', s', o', x', bl', slot', hp', hslot', hx', hc', -, hw'⟩
    · exact absurd hk0 h0
    · rw [hp] at hp'
      obtain ⟨rfl, rfl, rfl, rfl⟩ : a = a' ∧ base = base' ∧ s = s' ∧ o = o' := by
        cases hp'; exact ⟨rfl, rfl, rfl, rfl⟩
      rw [hslot] at hslot'
      cases hslot'
      rw [hx] at hx'
      cases hx'
      rw [hc] at hc'
      cases hc'
      have hcb := b.cap.val.toNat_lt
      have hr2 : r.2 = setLen b (len b + src.size) := by
        obtain ⟨_, ⟨p2, l2, c2, o2⟩⟩ := r
        obtain ⟨p1, l1, c1, o1⟩ := b
        simp only at hptr hcap hown hlen hcb ⊢
        subst hptr hown hcap
        unfold setLen
        congr
        apply usize_ext
        simp only [len, cap] at hlen hfit ⊢
        have hU : UInt64.size = 2 ^ 64 := rfl
        rw [hlen]
        exact (UInt64.toNat_ofNat_of_lt' (by omega)).symm
      rw [hr2] at hb' hview
      subst hw'
      exact ⟨hb', hview, hk, hu⟩
  | panic =>
    rw [hr] at h1
    simp only [Post.holds] at h1
    omega
  | _ => rw [hr] at h1; simp [Post.holds] at h1

end Commonware.LawProof
