import Commonware.LawProof.Foot

/-!
# The vocabulary laws over the generated meaning

The laws of `Std/BufferLaws.lean` and `Std/BufferLawsGuar.lean` that speak only of the
vocabulary (`Keeps`, `Spared`, `Stays`, `CellsOut`, `FootFrom`, `foot`), proved or refuted
for the words of `Vocab.lean`. Most hold because a footprint is a union over the handles. The
others turn on what `footH` (`Core/RawConcRep.lean`) reads.

```text
 footH of an IoBuf reads           so a step that keeps the cells of foot w hs
 its owner cell (in the foot)      keeps the owner word
 the record its word names (in     keeps the record, when it exists in w
 the foot when it exists)
 a record that does not exist in   may make it: foot w' hs then has the new
 w (not in the foot)               record's cells besides those of foot w hs
```

So a footprint only grows across a step that keeps its cells (`foot_sub`), and stays equal when
every record its handles name exists, which `Rep` asks (`foot_keeps_of_bufs`). A law that
states the equality for any handle is false: `dangBuf` below names a record that `dangBad` does
not have and `dangGood` has.

```text
 law                     verdict here
 spared_of_keeps,        PROVED as stated. Spared, trans, mono, tail, append, len: a count
   spared_refl, Spared.*   holds a usize, so it is no pointer or allocation that footH reads
 Spared.foot             FALSE as stated (spared_foot_false), PROVED with Bufs w hs
 foot_keeps              FALSE as stated (foot_keeps_false), PROVED with Bufs w hs, PROVED
                         for equal cells (foot_of_cells), inclusion PROVED (foot_sub)
 keeps_trans_foot        PROVED as stated (through foot_sub)
 FootFrom.keeps          FALSE as stated (footFrom_keeps_false), PROVED with Bufs w1 hs
 FootFrom.step           FALSE as stated (footFrom_step_false), PROVED with Bufs w hs
 the others              PROVED as stated
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## Footprints are unions over the handles -/

theorem keeps_of_cells {fp : List Nat} {w w' : World} (h : w'.cells = w.cells) :
    Keeps fp w w' :=
  ⟨by rw [h]; exact Nat.le_refl _, fun _ _ => by rw [h]⟩

theorem keeps_refl (fp : List Nat) (w : World) : Keeps fp w w :=
  keeps_of_cells rfl

/-- A step that keeps the cells of a footprint keeps those of a smaller one. -/
theorem keeps_mono {fp fp' : List Nat} {w w' : World} (h : Keeps fp w w')
    (hsub : ∀ c ∈ fp', c ∈ fp) : Keeps fp' w w' :=
  ⟨h.1, fun i hi => h.2 i (hsub i hi)⟩

/-- The footprint of fewer handles lies in the footprint of more. -/
theorem foot_mono {w : World} {hs hs' : List Handle} (h : ∀ x ∈ hs, x ∈ hs') :
    ∀ c ∈ foot w hs, c ∈ foot w hs' := by
  intro c hc
  simp only [foot, List.mem_flatMap] at hc ⊢
  obtain ⟨x, hx, hc⟩ := hc
  exact ⟨x, h x hx, hc⟩

/-- The footprint of `h :: hs` is that of `h` with that of `hs`. -/
theorem foot_cons {w : World} {h : Handle} {hs : List Handle} :
    ∀ c ∈ foot w (h :: hs), c ∈ foot w [h] ∨ c ∈ foot w hs := by
  intro c hc
  simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil,
    List.mem_append] at hc ⊢
  exact hc

/-- The footprint of `hs ++ hs'` is that of `hs` with that of `hs'`. -/
theorem foot_append {w : World} {hs hs' : List Handle} :
    ∀ c ∈ foot w (hs ++ hs'), c ∈ foot w hs ∨ c ∈ foot w hs' := by
  intro c hc
  simp only [foot, List.flatMap_append, List.mem_append] at hc
  exact hc

/-- A step that keeps the cells of `h :: hs` keeps those of `hs`. -/
theorem keeps_tail {w w' : World} {h : Handle} {hs : List Handle}
    (hk : Keeps (foot w (h :: hs)) w w') : Keeps (foot w hs) w w' :=
  keeps_mono hk (foot_mono fun _ hx => List.mem_cons_of_mem _ hx)

/-! ## The rest of the world -/

theorem Stays.trans {fp : List Nat} {w₁ w₂ w₃ : World} (h₁ : Stays fp w₁ w₂)
    (h₂ : Stays fp w₂ w₃) : Stays fp w₁ w₃ := by
  obtain ⟨a1, b1, c1, d1, e1, f1, x1, y1, g1, l1, k1⟩ := h₁
  obtain ⟨a2, b2, c2, d2, e2, f2, x2, y2, g2, l2, k2⟩ := h₂
  refine ⟨a2.trans a1, b2.trans b1, c2.trans c1, d2.trans d1, e2.trans e1, f2.trans f1,
    x2.trans x1, y2.trans y1, Nat.le_trans g1 g2, Nat.le_trans l1 l2, fun c hc hf => ?_⟩
  exact (k2 c (Nat.lt_of_lt_of_le hc l1) hf).trans (k1 c hc hf)

/-- A larger set of cells that may change. -/
theorem Stays.mono {fp fp' : List Nat} {w w' : World} (h : Stays fp w w')
    (hsub : ∀ c ∈ fp, c ∈ fp') : Stays fp' w w' := by
  obtain ⟨a, b, c, d, e, f, x, y, g, l, k⟩ := h
  exact ⟨a, b, c, d, e, f, x, y, g, l, fun z hz hf => k z hz fun h => hf (hsub z h)⟩

/-- A cell outside `fp` keeps its slot across a step that leaves the rest of the world. -/
theorem Stays.slot {fp : List Nat} {w w' : World} (h : Stays fp w w') {c : Nat} (hc : c ∉ fp)
    {x : CellSlot} (hx : w.cells[c]? = some x) : w'.cells[c]? = some x := by
  obtain ⟨-, -, -, -, -, -, -, -, -, -, hk⟩ := h
  have hlt : c < w.cells.length := by
    rcases Nat.lt_or_ge c w.cells.length with h | h
    · exact h
    · rw [List.getElem?_eq_none h] at hx; exact nomatch hx
  exact (hk c hlt hc).trans hx

/-- A call that takes no handle keeps every cell that existed. -/
theorem stays_foot_nil {w w' : World} : Stays (foot w []) w w' ↔ Stays [] w w' := by
  rw [foot_nil]

theorem CellsOut.refl (fp : List Nat) (w : World) : CellsOut fp w w :=
  ⟨Nat.le_refl _, fun _ _ _ => rfl⟩

theorem CellsOut.of_stays {fp : List Nat} {w w' : World} (h : Stays fp w w') :
    CellsOut fp w w' :=
  ⟨h.2.2.2.2.2.2.2.2.2.1, h.2.2.2.2.2.2.2.2.2.2⟩

theorem CellsOut.of_cells {fp : List Nat} {w w' : World} (h : w'.cells = w.cells) :
    CellsOut fp w w' :=
  ⟨by rw [h]; exact Nat.le_refl _, fun _ _ _ => by rw [h]⟩

/-- A larger set of cells that may change. -/
theorem CellsOut.mono {fp fp' : List Nat} {w w' : World} (h : CellsOut fp w w')
    (hsub : ∀ c ∈ fp, c ∈ fp') : CellsOut fp' w w' :=
  ⟨h.1, fun c hc hf => h.2 c hc fun hm => hf (hsub c hm)⟩

/-- Two steps in sequence: the second changes, of the cells of `w`, only cells of `fp`. -/
theorem CellsOut.trans {fp fp' : List Nat} {w w₁ w₂ : World} (h₁ : CellsOut fp w w₁)
    (h₂ : CellsOut fp' w₁ w₂) (hsub : ∀ c, c < w.cells.length → c ∈ fp' → c ∈ fp) :
    CellsOut fp w w₂ :=
  ⟨Nat.le_trans h₁.1 h₂.1, fun c hc hf =>
    (h₂.2 c (Nat.lt_of_lt_of_le hc h₁.1) fun hm => hf (hsub c hc hm)).trans (h₁.2 c hc hf)⟩

/-- A cell outside `fp` keeps its slot. -/
theorem CellsOut.slot {fp : List Nat} {w w' : World} (h : CellsOut fp w w') {c : Nat}
    (hc : c ∉ fp) {x : CellSlot} (hx : w.cells[c]? = some x) : w'.cells[c]? = some x := by
  have hlt : c < w.cells.length := by
    rcases Nat.lt_or_ge c w.cells.length with h | h
    · exact h
    · rw [List.getElem?_eq_none h] at hx; exact nomatch hx
  exact (h.2 c hlt hc).trans hx

/-- A step whose call took handles `xs` made from `fp` and new cells changes, of the cells of
`w`, only cells of `fp`. -/
theorem CellsOut.step {fp : List Nat} {xs : List Handle} {w w₁ w₂ : World}
    (h₁ : CellsOut fp w w₁) (hx : FootFrom fp w w₁ xs) (h₂ : CellsOut (foot w₁ xs) w₁ w₂) :
    CellsOut fp w w₂ :=
  h₁.trans h₂ fun c hc hm => by
    rcases hx c hm with h | h
    · exact h
    · omega

/-- `CellsOut.step` with the rest of the world: the second step is a buffer call. -/
theorem Stays.step {fp : List Nat} {xs : List Handle} {w w₁ w₂ : World} (h₁ : Stays fp w w₁)
    (hx : FootFrom fp w w₁ xs) (h₂ : Stays (foot w₁ xs) w₁ w₂) : Stays fp w w₂ := by
  have hc := (CellsOut.of_stays h₁).step hx (CellsOut.of_stays h₂)
  obtain ⟨a1, b1, c1, d1, e1, f1, x1, y1, g1, -⟩ := h₁
  obtain ⟨a2, b2, c2, d2, e2, f2, x2, y2, g2, -⟩ := h₂
  exact ⟨a2.trans a1, b2.trans b1, c2.trans c1, d2.trans d1, e2.trans e1, f2.trans f1,
    x2.trans x1, y2.trans y1, Nat.le_trans g1 g2, hc.1, hc.2⟩

/-! ## Where the cells of new handles come from -/

/-- A cell of `w` outside `fp` is not reached by handles made from `fp` and new cells. -/
theorem FootFrom.not_mem {fp : List Nat} {w w' : World} {hs : List Handle}
    (h : FootFrom fp w w' hs) {c : Nat} (hc : c ∉ fp) (hlt : c < w.cells.length) :
    c ∉ foot w' hs := fun hm => by
  rcases h c hm with h1 | h1
  · exact hc h1
  · omega

/-- No handle reaches a cell. -/
theorem FootFrom.nil (fp : List Nat) (w w' : World) : FootFrom fp w w' [] := by
  intro c hc; rw [foot_nil] at hc; exact absurd hc List.not_mem_nil

/-- Handles among `own` reach the cells of `own`. -/
theorem FootFrom.sub {w : World} {own hs : List Handle} (h : ∀ x ∈ hs, x ∈ own) :
    FootFrom (foot w own) w w hs :=
  fun c hc => .inl (foot_mono h c hc)

/-- The handles of two lists made from `fp` and new cells. -/
theorem FootFrom.append {fp : List Nat} {w w' : World} {hs hs' : List Handle}
    (h : FootFrom fp w w' hs) (h' : FootFrom fp w w' hs') : FootFrom fp w w' (hs ++ hs') :=
  fun c hc => (foot_append c hc).elim (h c) (h' c)

/-- Fewer handles. -/
theorem FootFrom.mono {fp : List Nat} {w w' : World} {hs hs' : List Handle}
    (h : FootFrom fp w w' hs) (hsub : ∀ x ∈ hs', x ∈ hs) : FootFrom fp w w' hs' :=
  fun c hc => h c (foot_mono hsub c hc)

/-- A handle made by a call on handles `xs` that were made from `fp` and new cells. -/
theorem FootFrom.trans {fp : List Nat} {w w₁ w₂ : World} {xs ys : List Handle}
    (h₁ : FootFrom fp w w₁ xs) (hl : w.cells.length ≤ w₁.cells.length)
    (h₂ : FootFrom (foot w₁ xs) w₁ w₂ ys) : FootFrom fp w w₂ ys := fun c hc =>
  (h₂ c hc).elim (h₁ c) fun h => .inr (Nat.le_trans hl h)

/-- A larger set of source cells. -/
theorem FootFrom.widen {fp fp' : List Nat} {w w' : World} {hs : List Handle}
    (h : FootFrom fp w w' hs) (hsub : ∀ c ∈ fp, c ∈ fp') : FootFrom fp' w w' hs :=
  fun c hc => (h c hc).imp_left (hsub c)

/-! ## Spared -/

/-- A step that keeps every cell the handles reach spares them. -/
theorem spared_of_keeps {hs : List Handle} {w w' : World} (h : Keeps (foot w hs) w w') :
    Spared hs w w' :=
  ⟨h.1, fun c hc => .inl (h.2 c hc)⟩

theorem spared_refl (hs : List Handle) (w : World) : Spared hs w w :=
  spared_of_keeps (keeps_refl _ _)

/-- No cell disappears across a step that spares handles. -/
theorem Spared.len {hs : List Handle} {w w' : World} (h : Spared hs w w') :
    w.cells.length ≤ w'.cells.length :=
  h.1

/-- Fewer handles are spared too. -/
theorem Spared.mono {hs hs' : List Handle} {w w' : World} (h : Spared hs w w')
    (hsub : ∀ x ∈ hs', x ∈ hs) : Spared hs' w w' :=
  ⟨h.1, fun c hc => h.2 c (foot_mono hsub c hc)⟩

theorem Spared.tail {h : Handle} {hs : List Handle} {w w' : World} (hh : Spared (h :: hs) w w') :
    Spared hs w w' :=
  hh.mono fun _ hx => List.mem_cons_of_mem _ hx

/-- Handles spared across a step together with handles spared across it are spared together. -/
theorem Spared.append {hs ks : List Handle} {w w' : World} (h₁ : Spared hs w w')
    (h₂ : Spared ks w w') : Spared (hs ++ ks) w w' :=
  ⟨h₁.1, fun c hc => (foot_append c hc).elim (h₁.2 c) (h₂.2 c)⟩

/-! ## What the footprint reads

A count holds a `usize`, and a value that decodes as a `usize` decodes as no pointer and no
allocation. So a cell that only moved a count reads the same to `footH`. -/

/-- A cell that holds a count holds no pointer. -/
theorem cellAs_ptr_of_count {w : World} {c : Nat} (h : (cellAs (T := Usize) w c).isSome) :
    cellAs (T := Ptr) w c = none := by
  unfold cellAs at h ⊢
  cases hc : w.cells[c]? with
  | none => rfl
  | some s =>
    rw [hc] at h
    simp only [Option.bind_some, Option.isSome_iff_exists] at h ⊢
    obtain ⟨u, hu⟩ := h
    exact ptr_dec_none_of_usize hu

/-- A cell that holds a count holds no allocation. -/
theorem allocOf_of_count {w : World} {c : Nat} (h : (cellAs (T := Usize) w c).isSome) :
    allocOf w c = none := by
  unfold allocOf cellAs at *
  cases hc : w.cells[c]? with
  | none => rfl
  | some s =>
    rw [hc] at h
    simp only [Option.bind_some, Option.isSome_iff_exists] at h ⊢
    obtain ⟨u, hu⟩ := h
    exact alloc_dec_none_of_usize hu

theorem Same.cellAs_ptr {w w' : World} {c : Nat} (h : Same w w' c) :
    cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c := by
  rcases h with h | ⟨h1, h2, -⟩
  · unfold cellAs; rw [h]
  · rw [cellAs_ptr_of_count h1, cellAs_ptr_of_count h2]

theorem Same.alloc {w w' : World} {c : Nat} (h : Same w w' c) :
    Rep.allocOf w' c = Rep.allocOf w c := by
  rcases h with h | ⟨h1, h2, -⟩
  · unfold allocOf cellAs; rw [h]
  · rw [allocOf_of_count h1, allocOf_of_count h2]

theorem Same.record {D' : Decoders} {w w' : World} {r : Nat} (h : Same w w' r) :
    Rep.recordOf D' w' r = Rep.recordOf D' w r := by
  unfold Rep.recordOf; rw [h.alloc]

/-- Two steps that each keep a cell or move only its count. -/
theorem Same.trans {w w₁ w₂ : World} {c : Nat} (h₁ : Same w w₁ c) (h₂ : Same w₁ w₂ c) :
    Same w w₂ c := by
  rcases h₁ with h₁ | ⟨a1, b1, l1⟩ <;> rcases h₂ with h₂ | ⟨a2, b2, l2⟩
  · exact .inl (h₂.trans h₁)
  · refine .inr ⟨?_, b2, by rw [l2, h₁]⟩
    unfold cellAs at a2 ⊢
    rw [h₁] at a2
    exact a2
  · refine .inr ⟨a1, ?_, by rw [h₂, l1]⟩
    unfold cellAs at b1 ⊢
    rw [h₂]
    exact b1
  · exact .inr ⟨a1, b2, l2.trans l1⟩

theorem recordCells_of_same {D' : Decoders} {w w' : World} {r : Nat} (h : Same w w' r) :
    recordCells D' w' r = recordCells D' w r := by
  unfold recordCells; rw [h.record]

/-- A record that has cells has its own cell among them. -/
theorem self_mem_recordCells {D' : Decoders} {w : World} {r c : Nat}
    (hc : c ∈ recordCells D' w r) : r ∈ recordCells D' w r := by
  unfold recordCells at hc ⊢
  revert hc
  cases recordOf D' w r with
  | none => intro hc; cases hc
  | some rec => intro _; exact List.mem_cons_self ..

theorem recordCells_sub {D' : Decoders} {w w' : World} {r : Nat}
    (hs : ∀ c ∈ recordCells D' w r, Same w w' c) :
    ∀ c ∈ recordCells D' w r, c ∈ recordCells D' w' r := by
  intro c hc
  rw [recordCells_of_same (hs r (self_mem_recordCells hc))]
  exact hc

theorem bytesCells_sub {D' : Decoders} {w w' : World} {b : Bytes}
    (hs : ∀ c ∈ bytesCells D' w b, Same w w' c) :
    ∀ c ∈ bytesCells D' w b, c ∈ bytesCells D' w' b := by
  intro c hc
  unfold bytesCells at hc hs ⊢
  rcases List.mem_append.mp hc with h | h
  · exact List.mem_append_left _ h
  · refine List.mem_append_right _ ?_
    have hs' := fun c hc => hs c (List.mem_append_right _ hc)
    rcases hk : b.kind with _ | ⟨base, l, cnt⟩ | ⟨tag, v, cnt⟩
    · simp only [hk] at h; cases h
    · simp only [hk] at h ⊢; exact h
    · simp only [hk] at h hs' ⊢
      rcases List.mem_cons.mp h with h | h
      · exact List.mem_cons.mpr (.inl h)
      · refine List.mem_cons.mpr (.inr ?_)
        cases ho : D'.owner tag v with
        | none => simp only [ho] at h; cases h
        | some o =>
          simp only [ho] at h hs' ⊢
          rcases List.mem_append.mp h with h | h
          · exact List.mem_append_left _ h
          · refine List.mem_append_right _ ?_
            simp only [List.mem_flatMap] at h ⊢
            obtain ⟨r, hr, hc⟩ := h
            refine ⟨r, hr, recordCells_sub (fun c' hc' => hs' c' ?_) c hc⟩
            exact List.mem_cons_of_mem _
              (List.mem_append_right _ (List.mem_flatMap.mpr ⟨r, hr, hc'⟩))

theorem recordFoot_sub {D' : Decoders} {w w' : World} {r : Nat}
    (hs : ∀ c ∈ recordFoot D' w r, Same w w' c) :
    ∀ c ∈ recordFoot D' w r, c ∈ recordFoot D' w' r := by
  intro c hc
  cases hr : recordOf D' w r with
  | none =>
    have h0 : recordFoot D' w r = [] := by
      unfold recordFoot recordCells; rw [hr]; rfl
    rw [h0] at hc; cases hc
  | some rec =>
    have hr0 : r ∈ recordCells D' w r := by
      unfold recordCells; rw [hr]; exact List.mem_cons_self ..
    have hsr : Same w w' r := hs r (List.mem_append_left _ hr0)
    unfold recordFoot at hc hs ⊢
    rw [recordCells_of_same hsr, hsr.record]
    rcases List.mem_append.mp hc with h | h
    · exact List.mem_append_left _ h
    · refine List.mem_append_right _ ?_
      rw [hr] at h hs ⊢
      obtain ⟨refs, st⟩ := rec
      cases st with
      | native base l => cases h
      | external b =>
        exact bytesCells_sub (fun c' hc' => hs c' (List.mem_append_right _ hc')) c h

theorem flatMap_recordFoot_sub {D' : Decoders} {w w' : World} {l : List Nat}
    (hs : ∀ c ∈ l.flatMap (recordFoot D' w), Same w w' c) :
    ∀ c ∈ l.flatMap (recordFoot D' w), c ∈ l.flatMap (recordFoot D' w') := by
  intro c hc
  simp only [List.mem_flatMap] at hc ⊢
  obtain ⟨r, hr, hc⟩ := hc
  exact ⟨r, hr, recordFoot_sub (fun c' hc' => hs c' (List.mem_flatMap.mpr ⟨r, hr, hc'⟩)) c hc⟩

/-- The footprint of a handle grows across a step that keeps each of its cells or moves only a
count: `footH` reads its owner cell and the records it names, which are in it when they exist. -/
theorem footH_sub {D' : Decoders} {w w' : World} {h : H}
    (hs : ∀ c ∈ footH D' w h, Same w w' c) : ∀ c ∈ footH D' w h, c ∈ footH D' w' h := by
  intro c hc
  cases h with
  | buf p n cell =>
    simp only [footH] at hc hs ⊢
    rw [(hs cell.id (List.mem_append_left _ (List.mem_cons_self ..))).cellAs_ptr]
    rcases List.mem_append.mp hc with h1 | h1
    · exact List.mem_append_left _ h1
    · exact List.mem_append_right _
        (flatMap_recordFoot_sub (fun c' hc' => hs c' (List.mem_append_right _ hc')) c h1)
  | bufMut p n cap word =>
    simp only [footH] at hc hs ⊢
    rcases List.mem_append.mp hc with h1 | h1
    · exact List.mem_append_left _ h1
    · exact List.mem_append_right _
        (flatMap_recordFoot_sub (fun c' hc' => hs c' (List.mem_append_right _ hc')) c h1)
  | bytes b => exact bytesCells_sub hs c hc
  | token word => exact flatMap_recordFoot_sub hs c hc
  | own c' =>
    simp only [footH] at hc hs ⊢
    rcases List.mem_cons.mp hc with h1 | h1
    · exact List.mem_cons.mpr (.inl h1)
    · exact List.mem_cons.mpr
        (.inr (recordFoot_sub (fun c'' hc'' => hs c'' (List.mem_cons_of_mem _ hc'')) c h1))
  | arc a => exact hc
  | weak a => exact hc

/-- The footprint grows across a step that keeps each of its cells or moves only counts. -/
theorem foot_sub_of_same {w w' : World} {hs : List Handle} (h : ∀ c ∈ foot w hs, Same w w' c) :
    ∀ c ∈ foot w hs, c ∈ foot w' hs := by
  intro c hc
  obtain ⟨x, hx, e, he, hc⟩ := mem_foot.mp hc
  exact mem_foot.mpr ⟨x, hx, e, he,
    footH_sub (fun c' hc' => h c' (mem_foot.mpr ⟨x, hx, e, he, hc'⟩)) c hc⟩

/-- A step that keeps the cells of a footprint keeps them in the footprint. -/
theorem foot_sub {w w' : World} {hs : List Handle} (h : Keeps (foot w hs) w w') :
    ∀ c ∈ foot w hs, c ∈ foot w' hs :=
  foot_sub_of_same fun c hc => .inl (h.2 c hc)

/-- Two steps that each keep the cells of `hs` keep them together. -/
theorem keeps_trans_foot {w w₁ w₂ : World} {hs : List Handle} (h₁ : Keeps (foot w hs) w w₁)
    (h₂ : Keeps (foot w₁ hs) w₁ w₂) : Keeps (foot w hs) w w₂ :=
  ⟨Nat.le_trans h₁.1 h₂.1, fun i hi => (h₂.2 i (foot_sub h₁ i hi)).trans (h₁.2 i hi)⟩

theorem Spared.trans {hs : List Handle} {w w₁ w₂ : World} (h₁ : Spared hs w w₁)
    (h₂ : Spared hs w₁ w₂) : Spared hs w w₂ :=
  ⟨Nat.le_trans h₁.1 h₂.1,
    fun c hc => (h₁.2 c hc).trans (h₂.2 c (foot_sub_of_same h₁.2 c hc))⟩

/-- A step that changes no cell keeps the footprint. -/
theorem foot_of_cells {w w' : World} {hs : List Handle} (h : w'.cells = w.cells) :
    foot w' hs = foot w hs := by
  have ha : ∀ a, allocOf w' a = allocOf w a := fun a => by unfold allocOf cellAs; rw [h]
  have hp : ∀ c, cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c := fun c => by
    unfold cellAs; rw [h]
  rw [foot_eq, foot_eq, funext (footH_congr (D' := D) ha hp)]

/-! ## A handle that names a record its world does not have -/

/-- An `IoBuf` with an empty view whose owner word names a record. -/
def dangSetup : M IoBuf := do
  let o ← Owner.new (.External ⟨.addr 1, 0, .static⟩)
  let c ← OwnerCell.new o
  pure ⟨.addr 1, (0 : Usize), c⟩

/-- The world the setup leaves: the count, the record and the owner cell. -/
def dangGood : World :=
  match dangSetup.run 60 World.init with
  | .ok _ w => w
  | _ => World.init

/-- The handle the setup makes. -/
def dangBuf : IoBuf :=
  match dangSetup.run 60 World.init with
  | .ok b _ => b
  | _ => ⟨.null, 0, ⟨⟨0⟩⟩⟩

/-- `dangGood` with the record cell overwritten by the count: the word of `dangBuf` names a
record that does not exist. -/
def dangBad : World :=
  { dangGood with cells := dangGood.cells.set 1 (dangGood.cells.getD 0 default) }

theorem dang_keeps : Keeps (foot dangBad [.buf dangBuf]) dangBad dangGood := by
  unfold Keeps; decide

theorem dang_foot : foot dangGood [.buf dangBuf] ≠ foot dangBad [.buf dangBuf] := by decide

/-- `foot_keeps` of `Std/BufferLawsGuar.lean` is false: keeping the cells of a footprint does not
keep the footprint when a handle names a record that does not exist. -/
theorem foot_keeps_false :
    ¬ ∀ (w w' : World) (hs : List Handle), Keeps (foot w hs) w w' → foot w' hs = foot w hs :=
  fun h => dang_foot (h _ _ _ dang_keeps)

/-- `Spared.foot` of `Std/BufferLawsGuar.lean` is false for the same handle. -/
theorem spared_foot_false :
    ¬ ∀ (w w' : World) (hs : List Handle), Spared hs w w' → foot w' hs = foot w hs :=
  fun h => dang_foot (h _ _ _ (spared_of_keeps dang_keeps))

/-- `FootFrom.keeps` of `Std/BufferLawsGuar.lean` is false: the record the step makes is an old
cell outside `fp`. -/
theorem footFrom_keeps_false :
    ¬ ∀ (fp : List Nat) (w w₁ w₂ : World) (hs : List Handle),
      FootFrom fp w w₁ hs → Keeps (foot w₁ hs) w₁ w₂ → FootFrom fp w w₂ hs := by
  intro h
  have := h (foot dangBad [.buf dangBuf]) dangBad dangBad dangGood [.buf dangBuf]
    (FootFrom.sub fun _ hx => hx) dang_keeps
  exact absurd this (by unfold FootFrom; decide)

/-- `FootFrom.step` of `Std/BufferLawsGuar.lean` is false: cell 1 is in no footprint of
`dangBad` and in the footprint of `dangBuf` in `dangGood`. -/
theorem footFrom_step_false :
    ¬ ∀ (fp : List Nat) (w w' : World) (y : Handle) (hs : List Handle),
      FootFrom fp w w' [y] → Keeps (foot w hs) w w' → ∀ c, c ∉ fp → c ∉ foot w hs →
        c < w.cells.length → c ∉ foot w' (y :: hs) := by
  intro h
  exact h [] dangBad dangGood (.bytes ⟨.addr 1, 0, .static⟩) [.buf dangBuf]
    (by unfold FootFrom; decide) dang_keeps 1 (by decide) (by decide) (by decide) (by decide)


/-! ## Valid handles reach the same cells

`Rep` asks every record that a handle names, and the owner record of every share it keeps, to
exist. Then `footH` reads only cells of the footprint, and a step that keeps them, or moves only
counts, keeps the footprint. -/

/-- The record that a `from_owner` share names through its owner word. -/
def ownerRec (D' : Decoders) (b : Bytes) : List Nat :=
  match b.kind with
  | .owner tag v _ =>
    match D'.owner tag v with
    | some o => (recordId (some o.word)).toList
    | none => []
  | _ => []

/-- Record `r` exists, and so does the owner record of the `Bytes` it keeps. -/
def RecClosed (D' : Decoders) (w : World) (r : Nat) : Prop :=
  (recordOf D' w r).isSome ∧
    ∀ refs b, recordOf D' w r = some ⟨refs, .external b⟩ →
      ∀ r2 ∈ ownerRec D' b, (recordOf D' w r2).isSome

/-- Every record that `footH` consults from the handle exists. -/
def Closed (D' : Decoders) (w : World) : Handle → Prop
  | .mut b => ∀ r, recordId (some b.owner._0) = some r → RecClosed D' w r
  | .buf b => ∀ r, recordId (cellAs w b.owner._0.id) = some r → RecClosed D' w r
  | .bytes b => ∀ r2 ∈ ownerRec D' b, (recordOf D' w r2).isSome
  | .bufs _ => True
  | .muts _ => True

theorem flatMap_congr' {α β : Type} {l : List α} {f g : α → List β}
    (h : ∀ x ∈ l, f x = g x) : l.flatMap f = l.flatMap g := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.flatMap_cons]
    rw [h x (List.mem_cons_self ..), ih fun y hy => h y (List.mem_cons_of_mem _ hy)]

theorem mem_recordCells_of_isSome {D' : Decoders} {w : World} {r : Nat}
    (h : (recordOf D' w r).isSome) : r ∈ recordCells D' w r := by
  obtain ⟨rec, hrec⟩ := Option.isSome_iff_exists.mp h
  unfold recordCells; rw [hrec]; exact List.mem_cons_self ..

theorem bytesCells_eq {D' : Decoders} {w w' : World} {b : Bytes}
    (hcl : ∀ r2 ∈ ownerRec D' b, (recordOf D' w r2).isSome)
    (hs : ∀ c ∈ bytesCells D' w b, Same w w' c) : bytesCells D' w' b = bytesCells D' w b := by
  unfold bytesCells at hs ⊢
  congr 1
  have hs' := fun c hc => hs c (List.mem_append_right _ hc)
  unfold ownerRec at hcl
  rcases hk : b.kind with _ | ⟨base, l, cnt⟩ | ⟨tag, v, cnt⟩
  · rfl
  · rfl
  · simp only [hk] at hs' hcl ⊢
    cases ho : D'.owner tag v with
    | none => rfl
    | some o =>
      simp only [ho] at hs' hcl ⊢
      cases hid : recordId (some o.word) with
      | none => rfl
      | some r2 =>
        simp only [hid, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
          List.append_nil] at hs' hcl ⊢
        have hr2 := mem_recordCells_of_isSome (hcl r2 (List.mem_singleton_self _))
        rw [recordCells_of_same (hs' r2 (List.mem_cons_of_mem _ (List.mem_append_right _ hr2)))]

theorem recordFoot_eq {D' : Decoders} {w w' : World} {r : Nat} (hcl : RecClosed D' w r)
    (hs : ∀ c ∈ recordFoot D' w r, Same w w' c) : recordFoot D' w' r = recordFoot D' w r := by
  have hsr : Same w w' r := hs r (List.mem_append_left _ (mem_recordCells_of_isSome hcl.1))
  unfold recordFoot at hs ⊢
  rw [recordCells_of_same hsr, hsr.record]
  congr 1
  obtain ⟨rec, hrec⟩ := Option.isSome_iff_exists.mp hcl.1
  rw [hrec] at hs ⊢
  obtain ⟨refs, st⟩ := rec
  cases st with
  | native base l => rfl
  | external b =>
    exact bytesCells_eq (hcl.2 refs b hrec) (fun c hc => hs c (List.mem_append_right _ hc))

theorem flatMap_recordFoot_eq {D' : Decoders} {w w' : World} {l : List Nat}
    (hcl : ∀ r ∈ l, RecClosed D' w r) (hs : ∀ c ∈ l.flatMap (recordFoot D' w), Same w w' c) :
    l.flatMap (recordFoot D' w') = l.flatMap (recordFoot D' w) :=
  flatMap_congr' fun r hr =>
    recordFoot_eq (hcl r hr) fun c hc => hs c (List.mem_flatMap.mpr ⟨r, hr, hc⟩)

/-- The footprint of a handle whose records exist is the same after a step that keeps each of
its cells or moves only a count. -/
theorem footH_eq {w w' : World} {x : Handle} (hcl : Closed D w x)
    (hs : ∀ c ∈ footH D w x.h, Same w w' c) (hx : x.Single := by trivial) :
    footH D w' x.h = footH D w x.h := by
  cases x with
  | bufs b => exact hx.elim
  | muts b => exact hx.elim
  | «mut» b =>
    simp only [Handle.h, footH] at hs ⊢
    congr 1
    exact flatMap_recordFoot_eq (fun r hr => hcl r (by
      revert hr; cases recordId (some b.owner._0) <;> simp <;> omega))
      (fun c hc => hs c (List.mem_append_right _ hc))
  | buf b =>
    simp only [Handle.h, footH] at hs ⊢
    rw [(hs b.owner._0.id (List.mem_append_left _ (List.mem_cons_self ..))).cellAs_ptr]
    congr 1
    exact flatMap_recordFoot_eq (fun r hr => hcl r (by
      revert hr; cases recordId (cellAs (T := Ptr) w b.owner._0.id) <;> simp <;> omega))
      (fun c hc => hs c (List.mem_append_right _ hc))
  | bytes b => exact bytesCells_eq hcl hs

/-- What `Rep` of a view under a descriptor or native record word says of its record. -/
theorem repBufCore_record {D' : Decoders} {w : World} {p : Ptr} {n : Nat} {word : Ptr} {r : Nat}
    (h : repBufCore D' w p n word = true) (hid : recordId (some word) = some r) :
    ∃ refs base l, recordOf D' w r = some ⟨refs, .native base l⟩ := by
  match word, hid, h with
  | .into r' b s 0, hid, h =>
    simp only [recordId, Option.some.injEq] at hid
    subst hid
    unfold repBufCore at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    split at h
    · rename_i r'' refs base l hrec
      obtain ⟨⟨b', s', he⟩, hr, -⟩ := recordAt_spec hrec
      simp only [Ptr.into.injEq] at he
      obtain ⟨rfl, -, -, -⟩ := he
      exact ⟨refs, base, l, hr⟩
    · cases h

/-- What `Rep` of a `Bytes` says of its owner record. -/
theorem repBytes_ownerRec {D' : Decoders} {w : World} {b : Bytes} (h : repBytes D' w b = true) :
    ∀ r2 ∈ ownerRec D' b, (recordOf D' w r2).isSome := by
  intro r2 hr2
  unfold ownerRec at hr2
  unfold repBytes at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨-, h⟩ := h
  rcases hk : b.kind with _ | ⟨base, l, cnt⟩ | ⟨tag, v, cnt⟩
  · simp only [hk] at hr2; cases hr2
  · simp only [hk] at hr2; cases hr2
  · simp only [hk] at hr2 h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    cases ho : D'.owner tag v with
    | none => simp only [ho] at hr2; cases hr2
    | some o =>
      simp only [ho, Bool.and_eq_true] at hr2 h
      obtain ⟨⟨hcore, -⟩, -⟩ := h
      have hid : recordId (some o.word) = some r2 := by
        revert hr2; cases recordId (some o.word) <;> simp <;> omega
      obtain ⟨refs, base, l, hr⟩ := repBufCore_record hcore hid
      rw [hr]; rfl

/-- Every record that a handle satisfying `Rep` names exists. -/
theorem closed_of_rep {D' : Decoders} {w : World} {x : Handle} (h : repH D' w x.h = true) :
    Closed D' w x := by
  cases x with
  | bufs b => trivial
  | muts b => trivial
  | «mut» b =>
    intro r hid
    simp only [Handle.h, repH] at h
    unfold repMut at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    match hw : b.owner._0, hid, h with
    | .into r' bb s 0, hid, h =>
      simp only [recordId, Option.some.injEq] at hid
      subst hid
      simp only at h
      split at h
      · rename_i r'' refs base l hrec
        obtain ⟨⟨b', s', he⟩, hr, -⟩ := recordAt_spec hrec
        simp only [Ptr.into.injEq] at he
        obtain ⟨rfl, -, -, -⟩ := he
        refine ⟨by rw [hr]; rfl, fun refs' b2 h2 => ?_⟩
        rw [hr] at h2; cases h2
      · cases h
  | buf b =>
    intro r hid
    simp only [Handle.h, repH, Option.any_eq_true] at h
    obtain ⟨word, hword, hrep⟩ := h
    rw [hword] at hid
    unfold repBuf at hrep
    simp only [Bool.or_eq_true] at hrep
    rcases hrep with hcore | hext
    · obtain ⟨refs, base, l, hr⟩ := repBufCore_record hcore hid
      refine ⟨by rw [hr]; rfl, fun refs' b2 h2 => ?_⟩
      rw [hr] at h2; cases h2
    · split at hext
      · rename_i r' refs bs hrec
        simp only [Bool.and_eq_true] at hext
        obtain ⟨⟨⟨⟨-, -⟩, -⟩, hrb⟩, -⟩ := hext
        obtain ⟨⟨b', s', rfl⟩, hr, -⟩ := recordAt_spec hrec
        simp only [recordId, Option.some.injEq] at hid
        subst hid
        refine ⟨by rw [hr]; rfl, fun refs' b2 h2 => ?_⟩
        rw [hr] at h2
        simp only [Option.some.injEq, RecordV.mk.injEq, StorageV.external.injEq] at h2
        obtain ⟨-, rfl⟩ := h2
        exact repBytes_ownerRec hrb
      · cases hext
  | bytes b => exact repBytes_ownerRec h

/-- `Closed` reads only allocations and pointer cells. -/
theorem Closed.congr {D' : Decoders} {v w : World} {x : Handle}
    (ha : ∀ a, allocOf w a = allocOf v a) (hp : ∀ c, cellAs (T := Ptr) w c = cellAs (T := Ptr) v c)
    (h : Closed D' v x) : Closed D' w x := by
  have hr : ∀ r, recordOf D' w r = recordOf D' v r := recordOf_congr ha
  cases x with
  | bufs b => trivial
  | muts b => trivial
  | «mut» b =>
    intro r hid
    obtain ⟨h1, h2⟩ := h r hid
    exact ⟨by rw [hr]; exact h1, fun refs b2 h3 r2 hr2 => by
      rw [hr]; exact h2 refs b2 (by rw [← hr]; exact h3) r2 hr2⟩
  | buf b =>
    intro r hid
    rw [hp] at hid
    obtain ⟨h1, h2⟩ := h r hid
    exact ⟨by rw [hr]; exact h1, fun refs b2 h3 r2 hr2 => by
      rw [hr]; exact h2 refs b2 (by rw [← hr]; exact h3) r2 hr2⟩
  | bytes b => exact fun r2 hr2 => by rw [hr]; exact h r2 hr2

/-- Every record that a valid handle names exists. -/
theorem closed_of_bufsAt {w : World} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w hs i g) {x : Handle} (hx : x ∈ hs) (hs1 : x.Single := by trivial) :
    Closed D w x :=
  (closed_of_rep (rep_of_bufsAt hb hx hs1)).congr
    (fun a => (allocOf_cellsLess D w g.over a).symm)
    (fun c => (cellAs_ptr_cellsLess D w g.over c).symm)

/-- Every part of a valid handle is the handle of one buffer whose records exist. -/
theorem closed_part {w : World} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w hs i g) {x : Handle} (hx : x ∈ hs) {e : H} (he : e ∈ x.parts) :
    ∃ y : Handle, y.Single ∧ e = y.h ∧ Closed D w y := by
  obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
  exact ⟨y, hy, rfl, (closed_of_rep (rep_part hb hx he)).congr
    (fun a => (allocOf_cellsLess D w g.over a).symm)
    (fun c => (cellAs_ptr_cellsLess D w g.over c).symm)⟩

/-- `Spared.foot` of `Std/BufferLawsGuar.lean` with the premise it needs: the handles are valid.
Then they reach the same cells afterwards. -/
theorem Spared.foot {hs : List Handle} {w w' : World} (h : Spared hs w w') (hb : Bufs w hs) :
    foot w' hs = foot w hs := by
  obtain ⟨⟨i, g, hbg⟩, -⟩ := hb
  rw [foot_eq, foot_eq]
  refine flatMap_congr' fun e he => ?_
  obtain ⟨x, hx, hex⟩ := List.mem_flatMap.mp he
  obtain ⟨y, hy, rfl, hcl⟩ := closed_part hbg hx hex
  exact footH_eq hcl (fun c hc => h.2 c (mem_foot.mpr ⟨x, hx, _, hex, hc⟩)) hy

/-- `foot_keeps` of `Std/BufferLawsGuar.lean` with the premise it needs: the handles are valid. -/
theorem foot_keeps {w w' : World} {hs : List Handle} (hb : Bufs w hs)
    (h : Keeps (foot w hs) w w') : foot w' hs = foot w hs :=
  (spared_of_keeps h).foot hb

/-- `FootFrom.keeps` of `Std/BufferLawsGuar.lean` with the premise it needs: the handles are
valid in the middle world. -/
theorem FootFrom.keeps {fp : List Nat} {w w₁ w₂ : World} {hs : List Handle}
    (h : FootFrom fp w w₁ hs) (hk : Keeps (foot w₁ hs) w₁ w₂) (hb : Bufs w₁ hs) :
    FootFrom fp w w₂ hs := by
  intro c hc; rw [foot_keeps hb hk] at hc; exact h c hc

/-- `FootFrom.step` of `Std/BufferLawsGuar.lean` with the premise it needs: the handles kept
aside are valid. -/
theorem FootFrom.step {fp : List Nat} {w w' : World} {y : Handle} {hs : List Handle}
    (hy : FootFrom fp w w' [y]) (hk : Keeps (foot w hs) w w') (hb : Bufs w hs) {c : Nat}
    (hcf : c ∉ fp) (hc : c ∉ foot w hs) (hlt : c < w.cells.length) : c ∉ foot w' (y :: hs) :=
  fun hm => by
    rcases foot_cons c hm with h1 | h1
    · exact hy.not_mem hcf hlt h1
    · rw [foot_keeps hb hk] at h1; exact hc h1

end Commonware.LawProof
