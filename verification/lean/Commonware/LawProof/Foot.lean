import Commonware.LawProof.Basic

/-!
# The footprint of valid handles

Two facts about `footH` (`Core/RawConcRep.lean`), each stated once for every law that frames:
what it reads, and that its cells exist.

```text
 lemma          statement                                      used by
 footH_congr    footH reads only allocations and pointer       every frame: foot w hs is the
                cells, so two worlds that agree on those       same set where Live reads the
                give the same cells                            counting layer (lessOf)
 footH_lt       every cell that footH reaches from a handle    foot_lt, and with it every law
                satisfying Rep exists                          that makes new cells
 foot_lt        the cells of valid handles exist               the law of BufferLawsGuar
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-! ## What the footprint reads -/

theorem ptr_dec_none_of_usize {v : Val} {u : Usize} (h : (Cell.dec v : Option Usize) = some u) :
    (Cell.dec v : Option Ptr) = none := by
  cases v with
  | unit => simp [Cell.dec] at h
  | int i => rfl
  | pair a b => simp [Cell.dec] at h

theorem ptr_dec_enc_usize (u : Usize) : (Cell.dec (Cell.enc u) : Option Ptr) = none := rfl

theorem cellAs_ptr_lowerCount (v : World) (c a : Nat) :
    cellAs (T := Ptr) (lowerCount v c) a = cellAs (T := Ptr) v a := by
  unfold lowerCount
  split
  · rename_i slot u hs hu
    unfold cellAs
    by_cases hac : a = c
    · subst hac
      have hsome : v.cells[a]? = some slot := hs
      have hlt : a < v.cells.length := by
        rcases List.getElem?_eq_some_iff.mp hsome with ⟨h, -⟩
        exact h
      rw [List.getElem?_set_self hlt, hsome]
      unfold cellAs at hu
      rw [hsome] at hu
      simp only [Option.bind_some] at hu ⊢
      rw [ptr_dec_none_of_usize hu]
      exact ptr_dec_enc_usize _
    · rw [List.getElem?_set_ne (Ne.symm hac)]
  · rfl

theorem lowerCount_length (v : World) (c : Nat) :
    (lowerCount v c).cells.length = v.cells.length := by
  unfold lowerCount
  split <;> simp

theorem foldl_lowerCount (D' : Decoders) (w0 : World) (over : List (Nat × H)) :
    ∀ (v : World), (∀ a, cellAs (T := Ptr) (over.foldl (fun v e => match overCell D' w0 e.2 with
      | some c => lowerCount v c
      | none => v) v) a = cellAs (T := Ptr) v a) ∧
      (over.foldl (fun v e => match overCell D' w0 e.2 with
      | some c => lowerCount v c
      | none => v) v).cells.length = v.cells.length := by
  induction over with
  | nil => intro v; exact ⟨fun _ => rfl, rfl⟩
  | cons e es ih =>
    intro v
    simp only [List.foldl_cons]
    refine ⟨fun a => ?_, ?_⟩
    · rw [(ih _).1]
      split
      · exact cellAs_ptr_lowerCount v _ a
      · rfl
    · rw [(ih _).2]
      split
      · exact lowerCount_length v _
      · rfl

/-- Taking references back changes no pointer cell. -/
theorem cellAs_ptr_cellsLess (D' : Decoders) (w : World) (over : List (Nat × H)) (a : Nat) :
    cellAs (T := Ptr) (cellsLess D' (cellsOf w) over) a = cellAs (T := Ptr) w a :=
  (foldl_lowerCount D' (cellsOf w) over (cellsOf w)).1 a

/-- Taking references back removes no cell. -/
theorem lessOf_length (w : World) (g : Ghost) : (lessOf w g).cells.length = w.cells.length :=
  (foldl_lowerCount D (cellsOf w) g.over (cellsOf w)).2

theorem recordOf_congr {D' : Decoders} {w w' : World} (ha : ∀ a, allocOf w' a = allocOf w a)
    (r : Nat) : recordOf D' w' r = recordOf D' w r := by
  unfold recordOf
  rw [ha]

theorem recordCells_congr {D' : Decoders} {w w' : World} (ha : ∀ a, allocOf w' a = allocOf w a) :
    recordCells D' w' = recordCells D' w := by
  funext r
  unfold recordCells
  rw [recordOf_congr ha]

theorem bytesCells_congr {D' : Decoders} {w w' : World} (ha : ∀ a, allocOf w' a = allocOf w a) :
    bytesCells D' w' = bytesCells D' w := by
  funext b
  unfold bytesCells
  rw [recordCells_congr ha]

theorem recordFoot_congr {D' : Decoders} {w w' : World} (ha : ∀ a, allocOf w' a = allocOf w a) :
    recordFoot D' w' = recordFoot D' w := by
  funext r
  unfold recordFoot
  rw [recordCells_congr ha, recordOf_congr ha, bytesCells_congr ha]

/-- (C) The footprint of a handle reads only allocations and pointer cells. -/
theorem footH_congr {D' : Decoders} {w w' : World} (ha : ∀ a, allocOf w' a = allocOf w a)
    (hp : ∀ c, cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c) (h : H) :
    footH D' w' h = footH D' w h := by
  cases h <;> simp only [footH, hp, recordFoot_congr ha, bytesCells_congr ha]

/-- The footprint is the same where `Live` reads the counting layer. -/
theorem footH_lessOf (w : World) (g : Ghost) (h : H) : footH D (lessOf w g) h = footH D w h :=
  footH_congr (allocOf_cellsLess D w g.over) (cellAs_ptr_cellsLess D w g.over) h

/-! ## The cells of the footprint exist -/

theorem cellAs_lt {T : Type} [Cell T] {w : World} {c : Nat} {x : T} (h : cellAs w c = some x) :
    c < w.cells.length := by
  unfold cellAs at h
  cases hc : w.cells[c]? with
  | none => rw [hc] at h; cases h
  | some s => exact (List.getElem?_eq_some_iff.mp hc).1

theorem allocOf_lt {w : World} {a : Nat} {x : Alloc} (h : allocOf w a = some x) :
    a < w.cells.length :=
  cellAs_lt h

theorem provOk_lt {w : World} {p : Ptr} (h : provOk w p = true) :
    ∀ a ∈ (allocId p).toList, a < w.cells.length := by
  intro a ha
  cases p with
  | addr _ => simp [allocId] at ha
  | into a' b s o =>
    simp only [allocId, Option.toList_some, List.mem_singleton] at ha
    subst ha
    simp only [provOk] at h
    cases hx : allocOf w a with
    | none => rw [hx] at h; cases h
    | some x => exact allocOf_lt hx

theorem countAt_lt {w : World} {c : Atomic Usize} {f : Nat → Bool}
    (h : (countAt w c).any f = true) : c.id < w.cells.length := by
  unfold countAt at h
  cases hc : cellAs (T := Usize) w c.id with
  | none => rw [hc] at h; cases h
  | some u => exact cellAs_lt hc

theorem countAt_lt_of_eq {w : World} {c : Atomic Usize} {k : Nat} (h : countAt w c = some k) :
    c.id < w.cells.length :=
  countAt_lt (f := fun _ => true) (by rw [h]; rfl)

theorem recordAt_spec {D' : Decoders} {w : World} {word : Ptr} {r : Nat} {rec : RecordV}
    (h : recordAt D' w word = some (r, rec)) :
    (∃ b s, word = .into r b s 0) ∧ recordOf D' w r = some rec ∧ r < w.cells.length := by
  match word, h with
  | .into r' b s 0, h =>
    simp only [recordAt] at h
    cases hx : allocOf w r' with
    | none => rw [hx] at h; cases h
    | some x =>
      rw [hx] at h
      simp only at h
      split at h
      · cases hc : x.content with
        | bytes _ => rw [hc] at h; cases h
        | typed ty v =>
          rw [hc] at h
          cases v with
          | none => cases h
          | some v =>
            simp only at h
            split at h
            · rename_i hty
              simp only [Option.map_eq_some_iff, Prod.mk.injEq] at h
              obtain ⟨rec', hrec, rfl, rfl⟩ := h
              refine ⟨⟨b, s, rfl⟩, ?_, allocOf_lt hx⟩
              simp only [recordOf, hx, Option.bind_some, hc, hty, ite_true, hrec]
            · cases h
      · cases h
  | .into _ _ _ (_ + 1), h => simp [recordAt] at h
  | .addr _, h => simp [recordAt] at h

theorem recordCells_lt {D' : Decoders} {w : World} {r : Nat} {rec : RecordV}
    (hr : recordOf D' w r = some rec) (hlt : r < w.cells.length)
    (hc : rec.refs.id < w.cells.length)
    (hb : ∀ base l, rec.storage = .native base l →
      ∀ a ∈ (allocId base).toList, a < w.cells.length) :
    ∀ c ∈ recordCells D' w r, c < w.cells.length := by
  intro c hcm
  unfold recordCells at hcm
  rw [hr] at hcm
  simp only [List.mem_cons] at hcm
  rcases hcm with rfl | rfl | hm
  · exact hlt
  · exact hc
  · cases hs : rec.storage with
    | native base l => rw [hs] at hm; exact hb base l hs c hm
    | external _ => rw [hs] at hm; cases hm

theorem nativeView_base_lt {w : World} {base : Ptr} {l : Layout} {p : Ptr} {n : Nat}
    {e : Option Nat} (h : nativeView w base l p n e = true) :
    ∀ a ∈ (allocId base).toList, a < w.cells.length := by
  match base, p, h with
  | .into a b s 0, .into a' b' s' o, h =>
    simp only [nativeView, Bool.and_eq_true] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨hb, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := h
    obtain ⟨x, -, hx, -⟩ := heapBlock_spec hb
    intro c hc
    simp only [allocId, Option.toList_some, List.mem_singleton] at hc
    subst hc
    exact allocOf_lt hx
  | .into _ _ _ (_ + 1), _, h => simp [nativeView] at h
  | .addr _, _, h => simp [nativeView] at h
  | .into _ _ _ 0, .addr _, h => simp [nativeView] at h

/-- The cells of a native record that a word names exist. -/
theorem native_cells_lt {D' : Decoders} {w : World} {word : Ptr} {r' : Nat}
    {refs : Atomic Usize} {base : Ptr} {l : Layout} {p : Ptr} {n : Nat} {e : Option Nat}
    (h : recordAt D' w word = some (r', ⟨refs, .native base l⟩))
    (hc : refs.id < w.cells.length) (hv : nativeView w base l p n e = true) :
    ∀ c ∈ (recordId (some word)).toList.flatMap (recordFoot D' w), c < w.cells.length := by
  obtain ⟨⟨b, s, rfl⟩, hr, hlt⟩ := recordAt_spec h
  intro c hcm
  simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
    List.append_nil] at hcm
  unfold recordFoot at hcm
  rw [hr] at hcm
  simp only [List.append_nil] at hcm
  exact recordCells_lt hr hlt hc (fun base' l' hs => by
    simp only [StorageV.native.injEq] at hs
    obtain ⟨rfl, rfl⟩ := hs
    exact nativeView_base_lt hv) c hcm

/-- A word that is not a record pointer names no record cells. -/
theorem recordId_none_of {word : Ptr} (h : ∀ r b s, word ≠ .into r b s 0) :
    recordId (some word) = none := by
  match word with
  | .addr _ => rfl
  | .into r b s 0 => exact absurd rfl (h r b s)
  | .into _ _ _ (_ + 1) => rfl

theorem repBufCore_cells_lt {D' : Decoders} {w : World} {p : Ptr} {n : Nat} {word : Ptr}
    (h : repBufCore D' w p n word = true) :
    ∀ c ∈ (allocId p).toList ++ (recordId (some word)).toList.flatMap (recordFoot D' w),
      c < w.cells.length := by
  have hprov := (repBufCore_fits h).2.2
  intro c hcm
  rcases List.mem_append.mp hcm with hm | hm
  · exact provOk_lt hprov c hm
  · unfold repBufCore at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    match word, h with
    | .addr _, _ => simp [recordId] at hm
    | .into r b s o, h =>
      simp only at h
      split at h
      · rename_i r' refs base l hrec
        simp only [Bool.and_eq_true] at h
        exact native_cells_lt hrec (countAt_lt h.1) h.2 c hm
      · cases h

theorem mem_recordFoot_of_cells {D' : Decoders} {w : World} {r c : Nat}
    (h : c ∈ recordCells D' w r) : c ∈ recordFoot D' w r := by
  unfold recordFoot
  exact List.mem_append_left _ h

theorem bytesCells_lt {D' : Decoders} {w : World} {b : Bytes} (h : repBytes D' w b = true) :
    ∀ c ∈ bytesCells D' w b, c < w.cells.length := by
  have hprov := (repBytes_fits h).2
  intro c hcm
  unfold bytesCells at hcm
  rcases List.mem_append.mp hcm with hm | hm
  · exact provOk_lt hprov c hm
  · unfold repBytes at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    split at hm
    · cases hm
    · rename_i base l cnt hk
      rw [hk] at h
      simp only [Bool.and_eq_true] at h
      simp only [List.mem_cons] at hm
      rcases hm with rfl | hm
      · exact countAt_lt h.1
      · exact nativeView_base_lt h.2 c hm
    · rename_i tag v cnt hk
      rw [hk] at h
      simp only [Bool.and_eq_true] at h
      obtain ⟨hcnt, h⟩ := h
      simp only [List.mem_cons] at hm
      rcases hm with rfl | hm
      · exact countAt_lt hcnt
      · split at hm
        · rename_i o ho
          rw [ho] at h
          simp only [Bool.and_eq_true] at h
          obtain ⟨⟨hcore, -⟩, -⟩ := h
          have := repBufCore_cells_lt hcore c
          rcases List.mem_append.mp hm with hm' | hm'
          · exact this (List.mem_append_left _ hm')
          · apply this (List.mem_append_right _ _)
            simp only [List.mem_flatMap] at hm' ⊢
            obtain ⟨r, hr, hc⟩ := hm'
            exact ⟨r, hr, mem_recordFoot_of_cells hc⟩
        · cases hm

theorem repBuf_cells_lt {D' : Decoders} {w : World} {p : Ptr} {n : Nat} {word : Ptr}
    (h : repBuf D' w p n word = true) :
    ∀ c ∈ (allocId p).toList ++ (recordId (some word)).toList.flatMap (recordFoot D' w),
      c < w.cells.length := by
  unfold repBuf at h
  simp only [Bool.or_eq_true] at h
  rcases h with h | h
  · exact repBufCore_cells_lt h
  · split at h
    · rename_i r' refs bs hrec
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨⟨⟨hprov, hcnt⟩, -⟩, hrb⟩, -⟩ := h
      intro c hcm
      rcases List.mem_append.mp hcm with hm | hm
      · exact provOk_lt hprov c hm
      · obtain ⟨⟨b, s, rfl⟩, hr, hlt⟩ := recordAt_spec hrec
        simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
          List.append_nil] at hm
        unfold recordFoot at hm
        rw [hr] at hm
        simp only at hm
        rcases List.mem_append.mp hm with hm | hm
        · exact recordCells_lt hr hlt (countAt_lt hcnt) (fun _ _ hs => by cases hs) c hm
        · exact bytesCells_lt hrb c hm
    · cases h

theorem repMut_cells_lt {D' : Decoders} {w : World} {p : Ptr} {n cap : Nat} {word : Ptr}
    (h : repMut D' w p n cap word = true) :
    ∀ c ∈ (allocId p).toList ++ (recordId (some word)).toList.flatMap (recordFoot D' w),
      c < w.cells.length := by
  have hprov := (repMut_fits h).2.2.1
  intro c hcm
  rcases List.mem_append.mp hcm with hm | hm
  · exact provOk_lt hprov c hm
  · unfold repMut at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    match word, h with
    | .addr _, _ => simp [recordId] at hm
    | .into r b s o, h =>
      simp only at h
      split at h
      · rename_i r' refs base l hrec
        simp only [Bool.and_eq_true, beq_iff_eq] at h
        exact native_cells_lt hrec (countAt_lt_of_eq h.1) h.2 c hm
      · cases h

/-- Every cell that the footprint of a buffer handle satisfying `Rep` reaches exists. -/
theorem footH_lt {w : World} {x : Handle} (hr : repH D w x.h = true)
    (hx : x.Single := by trivial) : ∀ c ∈ footH D w x.h, c < w.cells.length := by
  cases x with
  | bufs b => exact hx.elim
  | muts b => exact hx.elim
  | «mut» b => exact repMut_cells_lt hr
  | buf b =>
    simp only [Handle.h, repH, Option.any_eq_true] at hr
    obtain ⟨word, hword, hrep⟩ := hr
    intro c hc
    simp only [Handle.h, footH] at hc
    rcases List.mem_cons.mp hc with rfl | hc
    · exact cellAs_lt hword
    · rw [hword] at hc
      exact repBuf_cells_lt hrep c hc
  | bytes b => exact bytesCells_lt hr

/-- `foot_lt` of `Std/BufferLawsGuar.lean`: the cells of valid handles exist.
Premise: the handles are valid together. -/
theorem foot_lt {w : World} {hs : List Handle} (hb : Bufs w hs) :
    ∀ c ∈ foot w hs, c < w.cells.length := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  intro c hc
  obtain ⟨x, hx, e, he, hc⟩ := mem_foot.mp hc
  have hrep := rep_part hbg hx he
  obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
  rw [← footH_lessOf w g] at hc
  have := footH_lt hrep hy c hc
  rwa [lessOf_length] at this

end Commonware.LawProof
