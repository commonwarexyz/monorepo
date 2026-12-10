import Commonware.LawProof.Trunc

/-!
# `AsMut<[u8]>` of `IoBufMut` and the end of its borrow

The law `as_mut` of `Std/BufferLaws.lean` over the generated code. The borrow reads the
readable bytes in place (`fromRawPartsMut`, which checks that the block is writable). Its end
writes bytes of the same length over them and returns the same handle. That write changes one
cell, the block, so the handle stays valid (`live_rewrite`) and the other handles keep their
cells and bytes (`sole_not_mem_footH`), as for `put_slice`.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- After the region `[o, o + v.length)` of a live byte allocation is overwritten with `v`, the
view there shows `v`. -/
theorem bytesAt_store {w : World} {a base s o : Nat} {x : Alloc} {bl : List (Option U8)}
    {v : List U8} {slot : CellSlot} (hslot : w.cells[a]? = some slot) (hl : x.live = true)
    (hfit : o + v.length ≤ bl.length) :
    bytesAt (withBytes w a slot x (storeAt bl (v.map some) o)) (.into a base s o) v.length =
      some v := by
  have hlt : a < w.cells.length := (List.getElem?_eq_some_iff.mp hslot).1
  by_cases h0 : v.length = 0
  · rw [List.eq_nil_of_length_eq_zero h0]; simp [bytesAt]
  · unfold bytesAt
    simp only [h0, ite_false]
    have hx' : allocOf (withBytes w a slot x (storeAt bl (v.map some) o)) a =
        some { x with content := .bytes (storeAt bl (v.map some) o) } := by
      unfold allocOf cellAs withBytes
      simp only [World.setCell, List.getElem?_set_self hlt, Option.bind_some, Cell.dec_enc]
    rw [hx']
    have hlen : (storeAt bl (v.map some) o).length = bl.length := by
      simp only [storeAt, List.length_append, List.length_take, List.length_map, List.length_drop]
      omega
    have hfit' : (x.live && decide (o + v.length ≤ (storeAt bl (v.map some) o).length)) = true := by
      simp only [hl, hlen, Bool.true_and, decide_eq_true_eq]; exact hfit
    simp only [Option.bind_some, Alloc.region, hfit', ite_true]
    have hwin : ((storeAt bl (v.map some) o).drop o).take v.length = v.map some := by
      unfold storeAt
      rw [List.append_assoc, List.drop_left' (by simp; omega),
        List.take_left' (by simp)]
    rw [hwin, allInit_map_some]

/-- The end of the borrow of a valid `IoBufMut` with readable bytes: `v` over them, the same
handle back, valid with the others, which keep their cells and bytes. -/
theorem as_mut_write {w₁ : World} {b : IoBufMut} {hs' : List Handle} {v : Array U8}
    (hb : Bufs w₁ (.mut b :: hs')) (hv : v.size = len b) (h0 : 0 < len b) :
    wp (writeRegion b.ptr (v.toList.map some))
      { ok := fun _ w₂ => Bufs w₂ (.mut b :: hs') ∧ view w₂ (.mut b) = some v
          ∧ Keeps (foot w₁ hs') w₁ w₂ ∧ Unmoved hs' w₁ w₂ } w₁ := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  obtain ⟨-, -, hncap, -⟩ := repMut_facts hrep
  have hcap0 : 0 < b.cap.val.toNat := by unfold len at h0; omega
  obtain ⟨a, base, s, o, x, bl, hp, hx, hl, hw, hc, hbl, hos⟩ := repMut_block hrep hcap0
  rw [lessOf, allocOf_cellsLess] at hx
  obtain ⟨slot, hslot⟩ : ∃ slot, w₁.cells[a]? = some slot := by
    unfold allocOf cellAs at hx
    cases h : w₁.cells[a]? with
    | none => rw [h] at hx; cases hx
    | some sl => exact ⟨sl, rfl⟩
  have hne : v.toList.map some ≠ [] := by
    intro h
    have := congrArg List.length h
    simp only [List.length_map, Array.length_toList, List.length_nil] at this
    unfold len at hv h0; omega
  have hfit : o + (v.toList.map some).length ≤ bl.length := by
    simp only [List.length_map, Array.length_toList]; unfold len at hv; omega
  rw [hp, wp_writeRegion_bytes hx hslot hl hw hc hne hfit]
  have hg := grown_storeAt (src := v.toList) (off := o) (by simpa using hfit)
  have hr := rewrite_withBytes hslot hx hc hg
  obtain ⟨rest, hk, hperm, hothers⟩ := held_index hbg
  have hp' : allocId b.ptr = some a := by rw [hp]; rfl
  have hnot : ∀ h ∈ hs', ∀ e ∈ h.parts, a ∉ footH D w₁ e := by
    intro h hh e he
    obtain ⟨j, hj, hjk⟩ := hothers h hh e he
    have hkh : g.handles[g.held.idxOf (i, (Handle.mut b).h)]? = some (Handle.mut b).h := by
      unfold Ghost.handles; rw [List.getElem?_map, hk]; rfl
    have hjh : g.handles[j]? = some e := by
      unfold Ghost.handles; rw [List.getElem?_map, hj]; rfl
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    have := sole_not_mem_footH hbg.1.1 hkh hjh (Ne.symm hjk) (.inl hcap0) hp' hy
    simp only at this
    exact fun hm => this (by rwa [← footH_lessOf w₁ g y.h] at hm)
  refine ⟨?_, ?_, ⟨Nat.le_of_eq hr.1.symm, fun c hc' => ?_⟩, fun h hh => ?_⟩
  · have hrep' : repH D (cellsLess D (cellsOf (withBytes w₁ a slot x
        (storeAt bl (v.toList.map some) o))) g.over) (Handle.mut b).h = true :=
      (hr.toCells.cellsLess g.over).repH_mono (rep_of_bufsAt hbg (List.mem_cons_self ..))
    exact ⟨⟨i, _, live_rewrite (e' := (i, (Handle.mut b).h)) hr.toCells hk rfl rfl hrep' hbg.1,
      hbg.2.1, rest, perm_set hk hperm⟩, by canons⟩
  · have hlv : v.toList.length = b.len.val.toNat := by rw [Array.length_toList]; exact hv
    simp only [view, Handle.h, viewBytes]
    rw [hp, ← hlv, bytesAt_store hslot hl (by simpa using hfit)]
    simp
  · have hca : c ≠ a := by
      intro he
      subst he
      obtain ⟨h, hh, e, he, hm⟩ := mem_foot.mp hc'
      exact hnot h hh e he hm
    exact hr.2.1 c hca
  · refine view_congr fun e he => ?_
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    exact viewBytes_rewrite hr (hnot h hh _ he) hy

/--
`AsMut<[u8]>` of `IoBufMut` (the law `as_mut` of `Std/BufferLaws.lean`): the readable bytes,
and the end of the borrow. Premise: the handle is valid with others. Ok: the world is unchanged and
the result is the view. Ending the borrow with bytes of the same length, in any later world where
the handle is valid with `hs'`, makes them the readable bytes, returns the same handle (length and
capacity kept), and keeps the cells and bytes of `hs'`. No panic, undefined behaviour, crash or
divergence, in either part.
-/
theorem as_mut {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsMut.as_mut (T := Array U8) b)
      { ok := fun r w' => w' = w ∧ view w (.mut b) = some r.1
          ∧ ∀ (w₁ : World) (hs' : List Handle) (v : Array U8), Bufs w₁ (.mut b :: hs') →
            v.size = len b →
            wp (r.2 v)
              { ok := fun b' w₂ => Bufs w₂ (.mut b' :: hs') ∧ view w₂ (.mut b') = some v
                  ∧ len b' = len b ∧ cap b' = cap b
                  ∧ Keeps (foot w₁ hs') w₁ w₂ ∧ Unmoved hs' w₁ w₂ } w₁ } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  obtain ⟨hf, hbs, -, -⟩ := repMut_fits hrep
  obtain ⟨hnn, hn⟩ := hf.nonnull
  rw [lessOf, bytesAt_cellsLess] at hbs
  obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hbs
  show wp (do let (r, wb, _) ← IoBufMut.AsMut_Slice.as_mut b; pure (r, wb)) _ w
  unfold IoBufMut.AsMut_Slice.as_mut fromRawPartsMut
  simp only [wp_bind, wp_pure, Post.bind_ok]
  rw [wp_fromRawParts_of_bytesAt hbs (fun _ => hnn) hn]
  simp only [Post.bind_ok]
  by_cases h0 : b.len.val.toNat = 0
  · simp only [h0, ite_true, wp_pure, Post.bind_ok]
    rw [h0] at hbs
    refine ⟨by simp, by simp [view, Handle.h, viewBytes, h0, hbs], fun w₁ hs' v hb1 hv => ?_⟩
    have hv0 : v.size = 0 := by unfold len at hv; omega
    simp only [hv0, ite_true, wp_bind, wp_pure, Post.bind_ok]
    have hve : v = #[] := Array.eq_empty_of_size_eq_zero hv0
    subst hve
    exact ⟨hb1, by simp [view, Handle.h, viewBytes, h0, bytesAt], by simp, by simp,
      keeps_refl _ _, fun _ _ => rfl⟩
  · simp only [h0, ite_false]
    have hcap0 : 0 < b.cap.val.toNat := by
      obtain ⟨-, -, hncap, -⟩ := repMut_facts hrep; omega
    obtain ⟨a, base, s, o, x, bl, hp, hx, hl, hw, hc, hbl, hos⟩ := repMut_block hrep hcap0
    rw [lessOf, allocOf_cellsLess] at hx
    rw [hp]
    simp only [load, wp_bind, wp_readCell]
    have hcx : (w.cells[a]?.bind fun s => (Cell.dec s.value : Option Alloc)) = some x := hx
    rw [hcx]
    simp only [Post.bind_ok, hw, Bool.not_true, Bool.false_eq_true, ite_false, wp_pure]
    refine ⟨by simp, by simp [view, Handle.h, viewBytes, hbs], fun w₁ hs' v hb1 hv => ?_⟩
    have hvn : v.size = b.len.val.toNat := hv
    simp only [hvn, ite_true, wp_bind]
    rw [← hp]
    exact wp_mono (as_mut_write hb1 hv (by unfold len; omega))
      (fun _ w₂ ⟨h1, h2, h3, h4⟩ => by
        simp only [Post.bind_ok, wp_pure]
        exact ⟨h1, h2, by simp, by simp, h3, h4⟩)
      (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)

end Commonware.LawProof
