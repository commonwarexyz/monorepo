import Commonware.LawProof.CountLive

/-!
# What a count step leaves of every handle: spared, not kept

A `fetch_add` or `fetch_sub` writes one count cell. Every handle of the record reaches that cell
(`footH` names the record's cells, its count among them), so the step keeps the footprint of no
such handle (`not_keeps_count`). It spares every list of handles: no cell is lost and every cell
other than the count reads the same (`spared_count`). Views and footprints are unchanged.

```text
 handle of the record    Keeps (foot w [h]) w w'   false: the count cell is in foot w [h]
 any handles hs          Spared hs w w'            true: the only changed cell holds a usize
                         Unmoved hs w w'           true: no allocation changed
                         foot w' hs = foot w hs    true: no allocation or pointer cell changed
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

section Frame

variable {w : World} {k : Nat} {u u' : Usize} {lk : LockState}

theorem cells_count (s : CellSlot) (c : Nat) (hc : c ≠ k) :
    (w.setCell k s).cells[c]? = w.cells[c]? := by
  simp only [World.setCell, List.getElem?_set_ne (Ne.symm hc)]

theorem allocOf_count (hk : w.cells[k]? = some ⟨Cell.enc u, lk⟩) (a : Nat) :
    allocOf (w.setCell k ⟨Cell.enc u', lk⟩) a = allocOf w a := by
  have hlt : k < w.cells.length := (List.getElem?_eq_some_iff.mp hk).1
  unfold allocOf cellAs
  by_cases hak : a = k
  · subst hak
    simp only [World.setCell, List.getElem?_set_self hlt, hk, Option.bind_some]
    rw [alloc_dec_enc_usize, alloc_dec_enc_usize]
  · rw [cells_count _ a hak]

theorem ptr_count (hk : w.cells[k]? = some ⟨Cell.enc u, lk⟩) (a : Nat) :
    cellAs (T := Ptr) (w.setCell k ⟨Cell.enc u', lk⟩) a = cellAs (T := Ptr) w a := by
  have hlt : k < w.cells.length := (List.getElem?_eq_some_iff.mp hk).1
  unfold cellAs
  by_cases hak : a = k
  · subst hak
    simp only [World.setCell, List.getElem?_set_self hlt, hk, Option.bind_some]
    rw [ptr_dec_enc_usize, ptr_dec_enc_usize]
  · rw [cells_count _ a hak]

/-- A write of a count cell spares every list of handles. -/
theorem spared_count (hk : w.cells[k]? = some ⟨Cell.enc u, lk⟩) (hs : List Handle) :
    Spared hs w (w.setCell k ⟨Cell.enc u', lk⟩) := by
  have hlt : k < w.cells.length := (List.getElem?_eq_some_iff.mp hk).1
  refine ⟨by simp [World.setCell], fun c _ => ?_⟩
  by_cases hck : c = k
  · subst hck
    refine .inr ⟨?_, ?_, ?_⟩
    · simp [cellAs, hk]
    · simp [cellAs, World.setCell, List.getElem?_set_self hlt]
    · simp [World.setCell, List.getElem?_set_self hlt, hk]
  · exact .inl (cells_count _ c hck)

/-- A write of a count cell moves no view. -/
theorem unmoved_count (hk : w.cells[k]? = some ⟨Cell.enc u, lk⟩) (hs : List Handle) :
    Unmoved hs w (w.setCell k ⟨Cell.enc u', lk⟩) :=
  unmoved_of_parts fun _ _ _ _ => viewBytes_shape (allocOf_count hk) _

/-- A write of a count cell changes no footprint. -/
theorem foot_count (hk : w.cells[k]? = some ⟨Cell.enc u, lk⟩) (hs : List Handle) :
    foot (w.setCell k ⟨Cell.enc u', lk⟩) hs = foot w hs := by
  exact foot_congr (footH_congr (allocOf_count hk) (ptr_count hk))

/-- A write of a cell that the footprint `fp` names changes nothing outside `fp`. -/
theorem stays_count (s : CellSlot) {fp : List Nat} (hkf : k ∈ fp) : Stays fp w (w.setCell k s) :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _, by simp [World.setCell],
    fun c _ hc => cells_count _ c (fun e => hc (e ▸ hkf))⟩

end Frame

/-- The count cell of a record is in the footprint of every handle whose word names it. -/
theorem count_in_footH {w : World} {x : H} {word : Ptr} {r : Nat} {rec : RecordV}
    (hxw : wordOf w x = some word) (hrec : recordAt D w word = some (r, rec))
    (hxs : ∀ b, x ≠ .bytes b) : rec.refs.id ∈ footH D w x := by
  obtain ⟨⟨b0, s0, rfl⟩, hro, -⟩ := recordAt_spec hrec
  have hrc : rec.refs.id ∈ recordFoot D w r := by
    unfold recordFoot recordCells
    rw [hro]
    simp
  cases x with
  | buf p n c =>
    simp only [wordOf] at hxw
    simp only [footH, hxw, recordId]
    simp [hrc]
  | bufMut p n cap wd =>
    simp only [wordOf, Option.some.injEq] at hxw
    subst hxw
    simp [footH, recordId, hrc]
  | token wd =>
    simp only [wordOf, Option.some.injEq] at hxw
    subst hxw
    simp [footH, recordId, hrc]
  | bytes b => exact absurd rfl (hxs b)
  | own c => simp [wordOf] at hxw
  | arc c => simp [wordOf] at hxw
  | weak c => simp [wordOf] at hxw

/-- A count step keeps the footprint of no handle of the record: the count cell changed. -/
theorem not_keeps_count {w : World} {k : Nat} {u u' : Usize} {lk : LockState}
    (hk : w.cells[k]? = some ⟨Cell.enc u, lk⟩) (hne : u' ≠ u) {fp : List Nat} (hkf : k ∈ fp) :
    ¬ Keeps fp w (w.setCell k ⟨Cell.enc u', lk⟩) := fun ⟨_, h⟩ => by
  have hlt : k < w.cells.length := (List.getElem?_eq_some_iff.mp hk).1
  have e := h k hkf
  simp only [World.setCell, List.getElem?_set_self hlt, hk, Option.some.injEq,
    CellSlot.mk.injEq, and_true] at e
  exact hne (Cell.enc_inj e)

end Commonware.LawProof
