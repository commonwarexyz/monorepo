import Commonware.LawProof.Extend
import Commonware.LawProof.CountShape

/-!
# A new cell that holds a word: `IoBuf::default`

`Default for IoBuf` makes one new cell, an owner cell that holds the empty word, and a handle
with a dangling pointer, no bytes and that cell. A new cell that holds neither an allocation
nor a count changes nothing that the named handles read: their allocations and counts read
the same, and their owner cells are older cells (`live_grow`). The new handle then joins the
held entries. It names no record, holds no `Bytes`, owns no block and reaches no view, and its
owner cell is new, so no list of `Separate` names it: each cell those lists name exists in the
old world (`claims_lt`, `countCells_lt` and their siblings).

```text
 cell       0 .......................... n-1 | n
 before     allocations, counts, words       |
 after      the same                         | the empty word: owner cell of the new IoBuf
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## A new cell that holds no allocation and no count -/

/-- A value that decodes as a word decodes as no allocation. -/
theorem alloc_dec_none_of_ptr {v : Val} {p : Ptr} (h : (Cell.dec v : Option Ptr) = some p) :
    (Cell.dec v : Option Alloc) = none := by
  cases hx : (Cell.dec v : Option Alloc) with
  | none => rfl
  | some x => rw [ptr_dec_none_of_alloc hx] at h; cases h

/-- A value that decodes as a word decodes as no count. -/
theorem usize_dec_none_of_ptr {v : Val} {p : Ptr} (h : (Cell.dec v : Option Ptr) = some p) :
    (Cell.dec v : Option Usize) = none := by
  cases hx : (Cell.dec v : Option Usize) with
  | none => rfl
  | some u => rw [ptr_dec_none_of_usize hx] at h; cases h

/-- `v'` has the cells of `v` and one more at the end, which holds neither an allocation nor
a count. -/
def Grows (v v' : World) : Prop :=
  ∃ s : CellSlot, v'.cells = v.cells ++ [s] ∧ (Cell.dec s.value : Option Alloc) = none ∧
    (Cell.dec s.value : Option Usize) = none

/-- A new cell that holds a word. -/
theorem grows_addCell (w : World) (p : Ptr) (lk : LockState) :
    Grows w (w.addCell ⟨Cell.enc p, lk⟩) :=
  ⟨_, rfl, alloc_dec_none_of_ptr (Cell.dec_enc p), usize_dec_none_of_ptr (Cell.dec_enc p)⟩

section Grows

variable {D' : Decoders} {v v' : World}

theorem Grows.length (h : Grows v v') : v'.cells.length = v.cells.length + 1 := by
  obtain ⟨s, he, -, -⟩ := h
  rw [he, List.length_append, List.length_singleton]

theorem Grows.cell_lt (h : Grows v v') {c : Nat} (hc : c < v.cells.length) :
    v'.cells[c]? = v.cells[c]? := by
  obtain ⟨s, he, -, -⟩ := h
  rw [he, List.getElem?_append_left hc]

/-- A typed read that the new cell does not decode as reads the same in both. -/
theorem Grows.dec {T : Type} [Cell T] (h : Grows v v')
    (hT : ∀ s : CellSlot, (Cell.dec s.value : Option Alloc) = none →
      (Cell.dec s.value : Option Usize) = none → (Cell.dec s.value : Option T) = none)
    (c : Nat) : cellAs (T := T) v' c = cellAs (T := T) v c := by
  obtain ⟨s, he, ha, hu⟩ := h
  unfold cellAs
  rw [he]
  rcases Nat.lt_or_ge c v.cells.length with hc | hc
  · rw [List.getElem?_append_left hc]
  · rw [List.getElem?_append_right hc, List.getElem?_eq_none hc]
    cases hk : c - v.cells.length with
    | zero => simp [hT s ha hu]
    | succ k => simp

theorem Grows.alloc (h : Grows v v') (a : Nat) : allocOf v' a = allocOf v a :=
  h.dec (fun _ ha _ => ha) a

theorem Grows.usize (h : Grows v v') (c : Nat) :
    cellAs (T := Usize) v' c = cellAs (T := Usize) v c :=
  h.dec (fun _ _ hu => hu) c

theorem Grows.count (h : Grows v v') (c : Atomic Usize) : countAt v' c = countAt v c := by
  unfold countAt; rw [h.usize]

theorem Grows.ptr_lt (h : Grows v v') {c : Nat} (hc : c < v.cells.length) :
    cellAs (T := Ptr) v' c = cellAs (T := Ptr) v c := by
  unfold cellAs; rw [h.cell_lt hc]

theorem Grows.recordAt (h : Grows v v') : Rep.recordAt D' v' = Rep.recordAt D' v :=
  recordAt_shape h.alloc

theorem Grows.lowerCount (h : Grows v v') (c : Nat) :
    Grows (Rep.lowerCount v c) (Rep.lowerCount v' c) := by
  have hu := h.usize c
  obtain ⟨s, he, ha, hs⟩ := h
  unfold Rep.lowerCount
  rw [hu]
  rcases Nat.lt_or_ge c v.cells.length with hc | hc
  · have hcc : v'.cells[c]? = v.cells[c]? := by rw [he, List.getElem?_append_left hc]
    rw [hcc]
    split
    · refine ⟨s, ?_, ha, hs⟩
      show (v'.cells.set c _) = v.cells.set c _ ++ [s]
      rw [he, List.set_append_left _ _ hc]
    · exact ⟨s, he, ha, hs⟩
  · have hn : cellAs (T := Usize) v c = none := by
      unfold cellAs; rw [List.getElem?_eq_none hc]; rfl
    rw [hn]
    split
    · rename_i hx; cases hx
    · split
      · rename_i hx; cases hx
      · exact ⟨s, he, ha, hs⟩

/-- Taking the references past the limit back keeps the new cell, which holds no count. -/
theorem Grows.cellsLess {w w' : World} (h : Grows (cellsOf w) (cellsOf w'))
    (over : List (Nat × H)) :
    Grows (Rep.cellsLess D' (cellsOf w) over) (Rep.cellsLess D' (cellsOf w') over) := by
  have ho : overCell D' (cellsOf w') = overCell D' (cellsOf w) := by
    funext y; cases y <;> simp only [overCell, h.recordAt]
  unfold Rep.cellsLess
  rw [ho]
  suffices hgen : ∀ u u', Grows u u' →
      Grows (over.foldl (fun v e => match overCell D' (cellsOf w) e.2 with
        | some c => Rep.lowerCount v c
        | none => v) u)
        (over.foldl (fun v e => match overCell D' (cellsOf w) e.2 with
        | some c => Rep.lowerCount v c
        | none => v) u') from hgen _ _ h
  induction over with
  | nil => intro u u' hu; exact hu
  | cons e es ih =>
    intro u u' hu
    simp only [List.foldl_cons]
    apply ih
    split
    · exact hu.lowerCount _
    · exact hu

/-- The owner cell of a handle whose `Rep` holds exists. -/
theorem ownerCell_lt {y : H} (hr : repH D' v y = true) {p : Ptr} {m : Nat} {c : Atomic Ptr}
    (hy : y = .buf p m c) : c.id < v.cells.length := by
  subst hy
  simp only [repH, Option.any_eq_true] at hr
  obtain ⟨word, hword, -⟩ := hr
  exact cellAs_lt hword

/-- A handle whose owner cell is old reads the same word. -/
theorem Grows.wordOf (h : Grows v v') {y : H}
    (hc : ∀ p m c, y = .buf p m c → c.id < v.cells.length) : wordOf v' y = wordOf v y := by
  cases y with
  | buf p m c => simp only [Rep.wordOf]; exact h.ptr_lt (hc p m c rfl)
  | _ => rfl

theorem countsOk_words {w w' : World} {l : List H} (ha : ∀ a, allocOf w' a = allocOf w a)
    (hc : ∀ c, countAt w' c = countAt w c) (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) :
    countsOk D' w' l = countsOk D' w l := by
  have ht : tokens D' w' l = tokens D' w l := funext (tokens_shape ha hw)
  have hca : countAt w' = countAt w := funext hc
  unfold countsOk
  rw [words_shape hw, ownerShares_shape ha hw, recordAt_shape ha, ht, hca]

theorem sharesOk_words {w w' : World} {l : List H} (ha : ∀ a, allocOf w' a = allocOf w a)
    (hc : ∀ c, countAt w' c = countAt w c) (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) :
    sharesOk D' w' l = sharesOk D' w l := by
  have hca : countAt w' = countAt w := funext hc
  unfold sharesOk
  rw [allBytes_shape ha hw, hca]

/-- `Inv` survives a new cell that holds no allocation and no count. -/
theorem Grows.inv {l : List H} (h : Grows v v') (hinv : Rep.Inv D' v l = true) :
    Rep.Inv D' v' l = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hw : ∀ y ∈ l, Rep.wordOf v' y = Rep.wordOf v y :=
    fun y hy => h.wordOf fun _ _ _ he => ownerCell_lt (hreps y hy) he
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩
  · exact repH_reads (by rw [h.length]; omega) h.alloc (fun c => by rw [h.count])
      (fun c => by rw [h.count]) (hw y hy) (fun _ _ _ _ _ _ _ _ => by rw [h.count]) (hreps y hy)
  · rw [countsOk_words h.alloc h.count hw]; exact hco
  · rw [sharesOk_words h.alloc h.count hw]; exact hsh
  · rw [disjoint_shape h.alloc hw]; exact hdis
  · rw [separate_shape h.alloc hw]; exact hsep

end Grows

/-- (F) A new cell that holds neither an allocation nor a count keeps the counting layer. -/
theorem live_grow {w w' : World} {g : Ghost} (h : Grows w w') (hl : Live D (w, g)) :
    Live D (w', g) := by
  obtain ⟨hinv, harc, hok⟩ := hl
  have hc : Grows (cellsOf w) (cellsOf w') := h
  have hv := hc.cellsLess (D' := D) g.over
  refine ⟨hv.inv hinv, ?_, hok⟩
  have hreps := (inv_parts hinv).1
  have hw : ∀ y ∈ g.handles, wordOf (cellsOf w') y = wordOf (cellsOf w) y := by
    intro y hy
    exact hc.wordOf fun p m c he =>
      Nat.lt_of_lt_of_eq (ownerCell_lt (hreps y hy) he) (lessOf_length w g)
  have hca : countAt (cellsOf w') = countAt (cellsOf w) := funext hc.count
  change arcsOk D (cellsOf w) g = true at harc
  show arcsOk D (cellsOf w') g = true
  unfold arcsOk at harc ⊢
  rw [Bool.and_eq_true] at harc ⊢
  exact ⟨by rw [hca]; exact harc.1, overApart_same harc.2
    (fun e he => overStays_ext ((overApart_iff.mp harc.2).2 e he) (fun c _ => hc.alloc c)
      (by rw [hc.length]; omega))
    (by rw [hc.length]; omega) (fun y hy => claimsH_word (recordOf_congr hc.alloc) (hw y hy))⟩

/-! ## Every cell that the lists of `Separate` name exists -/

section Cells

variable {D' : Decoders} {u : World} {l : List H}

/-- A `Bytes` that holds a count is valid: a named one by its `Rep`, an inner one by the
storage check of the record that keeps it. -/
theorem repBytes_of_allBytes (hreps : ∀ y ∈ l, repH D' u y = true) {b : Bytes}
    (hb : b ∈ allBytes D' u l) : repBytes D' u b = true := by
  unfold allBytes at hb
  rcases List.mem_append.mp hb with hb | hb
  · obtain ⟨y, hy, hyb⟩ := List.mem_filterMap.mp hb
    cases y with
    | bytes b' =>
      simp only [Option.some.injEq] at hyb
      subst hyb
      exact hreps _ hy
    | _ => simp at hyb
  · obtain ⟨⟨r, b'⟩, hm, rfl⟩ := List.mem_map.mp hb
    unfold innerBytes at hm
    rw [mem_dedup, List.mem_filterMap] at hm
    obtain ⟨y, hy, hyr⟩ := hm
    cases hw : wordOf u y with
    | none => rw [hw] at hyr; cases hyr
    | some word =>
      rw [hw] at hyr
      simp only [Option.bind_some] at hyr
      split at hyr
      · rename_i r' refs b'' hrec
        simp only [Option.some.injEq, Prod.mk.injEq] at hyr
        obtain ⟨rfl, rfl⟩ := hyr
        have := storageOk_of_repH (hreps y hy) hw hrec
        rwa [storageOk_external] at this
      · cases hyr

/-- The record that a view's word names keeps valid storage. -/
theorem storageOk_of_repBufCore {p : Ptr} {n : Nat} {word : Ptr} {r : Nat} {rec : RecordV}
    (h : repBufCore D' u p n word = true) (hrec : recordAt D' u word = some (r, rec)) :
    storageOk D' u rec.storage = true := by
  obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
  obtain ⟨refs, st⟩ := rec
  unfold repBufCore at h
  simp only [hrec] at h
  cases st with
  | native base lay =>
    simp only [Bool.and_eq_true] at h
    exact storageOk_of_nativeView h.2.2
  | external bs => simp at h

/-- The record that a word of the handles or of a share names keeps valid storage. -/
theorem records_storage (hreps : ∀ y ∈ l, repH D' u y = true) {r : Nat} {rec : RecordV}
    (hm : (r, rec) ∈ records D' u l) : storageOk D' u rec.storage = true := by
  unfold records at hm
  rw [mem_dedup, List.mem_filterMap] at hm
  obtain ⟨word, hw, hrec⟩ := hm
  rcases List.mem_append.mp hw with hw | hw
  · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw
    exact storageOk_of_repH (hreps y hy) hyw hrec
  · obtain ⟨⟨cid, word'⟩, hs, rfl⟩ := List.mem_map.mp hw
    unfold ownerShares at hs
    rw [mem_dedup, List.mem_filterMap] at hs
    obtain ⟨b, hb, hbs⟩ := hs
    have hrb := repBytes_of_allBytes hreps hb
    obtain ⟨ptr, len, kind⟩ := b
    cases kind with
    | owner tag val cnt =>
      cases ho : D'.owner tag val with
      | none => simp [ho] at hbs
      | some o =>
        simp only [ho, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hbs
        obtain ⟨-, rfl⟩ := hbs
        unfold repBytes at hrb
        simp only [ho, Bool.and_eq_true] at hrb
        exact storageOk_of_repBufCore hrb.2.2.1.1 hrec
    | _ => simp at hbs

/-- The block of a native storage exists. -/
theorem storageOk_alloc_lt {base : Ptr} {lay : Layout}
    (h : storageOk D' u (.native base lay) = true) {a : Nat} (ha : allocId base = some a) :
    a < u.cells.length := by
  match base, h, ha with
  | .into a' b s 0, h, ha =>
    simp only [allocId, Option.some.injEq] at ha
    subst ha
    rw [storageOk_native] at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨x, -, hx, -⟩ := heapBlock_spec h.1
    exact allocOf_lt hx
  | .into _ _ _ (_ + 1), h, _ => simp [storageOk] at h
  | .addr _, h, _ => simp [storageOk] at h

/-- The allocation of a valid handle's view exists. -/
theorem viewAlloc_lt {y : H} (hr : repH D' u y = true) {a : Nat} (ha : viewAlloc y = some a) :
    a < u.cells.length := by
  cases y with
  | buf p m c =>
    simp only [repH, Option.any_eq_true] at hr
    obtain ⟨word, -, hrep⟩ := hr
    match p, ha with
    | .into a' _ _ _, ha =>
      simp only [viewAlloc, Option.some.injEq] at ha
      subst ha
      exact repBuf_cells_lt hrep _ (List.mem_append_left _ (by simp [allocId]))
    | .addr _, ha => simp [viewAlloc] at ha
  | bufMut p m cap word =>
    match p, ha with
    | .into a' _ _ _, ha =>
      simp only [viewAlloc, Option.some.injEq] at ha
      subst ha
      exact repMut_cells_lt hr _ (List.mem_append_left _ (by simp [allocId]))
    | .addr _, ha => simp [viewAlloc] at ha
  | bytes b =>
    obtain ⟨p, n, k⟩ := b
    match p, ha with
    | .into a' _ _ _, ha =>
      simp only [viewAlloc, Option.some.injEq] at ha
      subst ha
      exact bytesCells_lt hr _ (List.mem_append_left _ (by simp [allocId]))
    | .addr _, ha => simp [viewAlloc] at ha
  | _ => simp [viewAlloc] at ha

theorem ownerCells_lt (hinv : Rep.Inv D' u l = true) {c : Nat} (hc : c ∈ ownerCells l) :
    c < u.cells.length := by
  obtain ⟨hreps, -, -, -, -⟩ := inv_parts hinv
  unfold ownerCells at hc
  obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
  cases y with
  | buf p m cc =>
    simp only [Option.some.injEq] at hyc
    subst hyc
    exact ownerCell_lt (hreps _ hy) rfl
  | _ => simp at hyc

theorem countCells_lt (hinv : Rep.Inv D' u l = true) {c : Nat}
    (hc : c ∈ (countCells D' u l).map (·.1)) : c < u.cells.length := by
  obtain ⟨-, hco, hsh, -, -⟩ := inv_parts hinv
  unfold countCells at hc
  rw [List.map_append, List.mem_append] at hc
  rcases hc with hc | hc
  · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
    obtain ⟨⟨r, rec⟩, hm, rfl⟩ := List.mem_map.mp hk
    unfold records at hm
    rw [mem_dedup, List.mem_filterMap] at hm
    obtain ⟨word, hw, hrec⟩ := hm
    unfold countsOk at hco
    simp only [List.all_eq_true] at hco
    have h1 := hco word hw
    obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec hrec
    simp only [recordId, hrec, beq_iff_eq] at h1
    exact countAt_lt_of_eq h1
  · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
    obtain ⟨b, hb, hbk⟩ := List.mem_filterMap.mp hk
    cases hcnt : b.kind.count? with
    | none => rw [hcnt] at hbk; cases hbk
    | some cnt =>
      rw [hcnt] at hbk
      simp only [Option.map_some, Option.some.injEq] at hbk
      subst hbk
      unfold sharesOk at hsh
      simp only [List.all_eq_true] at hsh
      have h1 := hsh b hb
      rw [hcnt] at h1
      simp only [beq_iff_eq] at h1
      exact countAt_lt_of_eq h1

theorem claims_lt (hinv : Rep.Inv D' u l = true) {c : Nat}
    (hc : c ∈ (claims D' u l).map (·.2)) : c < u.cells.length := by
  obtain ⟨hreps, -, -, -, -⟩ := inv_parts hinv
  rw [claims_blocks] at hc
  simp only [List.mem_append] at hc
  rcases hc with ((hc | hc) | hc) | hc
  · obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
    unfold descBlock at hyc
    split at hyc
    · exact viewAlloc_lt (hreps y hy) hyc
    · cases hyc
  · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
    obtain ⟨⟨cid, o⟩, ho, hok⟩ := List.mem_filterMap.mp hk
    simp only at hok
    split at hok
    · cases hp : allocId o.ptr with
      | none => rw [hp] at hok; cases hok
      | some a =>
        rw [hp] at hok
        simp only [Option.map_some, Option.some.injEq] at hok
        subst hok
        unfold ownerViews at ho
        rw [mem_dedup, List.mem_filterMap] at ho
        obtain ⟨b, hb, hbo⟩ := ho
        have hrb := repBytes_of_allBytes hreps hb
        obtain ⟨ptr, len, kind⟩ := b
        cases kind with
        | owner tag val cnt =>
          cases hD : D'.owner tag val with
          | none => simp [hD] at hbo
          | some o' =>
            simp only [hD, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hbo
            obtain ⟨-, rfl⟩ := hbo
            exact bytesCells_lt hrb a (by simp [bytesCells, hD, hp])
        | _ => simp at hbo
    · cases hok
  · obtain ⟨⟨r, rec⟩, hm, hrc⟩ := List.mem_filterMap.mp hc
    obtain ⟨refs, st⟩ := rec
    cases st with
    | native base lay => exact storageOk_alloc_lt (records_storage hreps hm) hrc
    | external _ => cases hrc
  · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
    rw [mem_dedup, List.mem_filterMap] at hk
    obtain ⟨b, hb, hbk⟩ := hk
    have hrb := repBytes_of_allBytes hreps hb
    obtain ⟨ptr, len, kind⟩ := b
    cases kind with
    | heap base lay cnt =>
      cases hp : allocId base with
      | none => simp [hp] at hbk
      | some a =>
        simp only [hp, Option.map_some, Option.some.injEq] at hbk
        subst hbk
        exact bytesCells_lt hrb a (by simp [bytesCells, hp])
    | _ => simp at hbk

theorem viewAllocs_lt (hinv : Rep.Inv D' u l = true) {c : Nat}
    (hc : c ∈ l.filterMap viewAlloc) : c < u.cells.length := by
  obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
  exact viewAlloc_lt ((inv_parts hinv).1 y hy) hyc

theorem recordIds_lt {c : Nat} (hc : c ∈ (records D' u l).map (·.1)) : c < u.cells.length := by
  obtain ⟨⟨r, rec⟩, hm, rfl⟩ := List.mem_map.mp hc
  unfold records at hm
  rw [mem_dedup, List.mem_filterMap] at hm
  obtain ⟨word, -, hrec⟩ := hm
  exact (recordAt_spec hrec).2.2

theorem owned_lt (hinv : Rep.Inv D' u l = true) {c : Nat} (hc : H.own c ∈ l) :
    c < u.cells.length := by
  exact (repH_own_iff.mp ((inv_parts hinv).1 _ hc)).1.1

/-- The count cell of a held `Arc` reference or `Weak` exists. -/
theorem arcCells_lt {g : Ghost} (h : arcsOk D' u g = true) {c : Nat}
    (hc : c ∈ arcCells g.handles) : c < u.cells.length := by
  unfold arcCells Ghost.handles at hc
  obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
  obtain ⟨e, he, rfl⟩ := List.mem_map.mp hy
  unfold arcsOk at h
  simp only [Bool.and_eq_true, List.all_eq_true] at h
  have h1 := h.1 e (List.mem_append_left _ he)
  obtain ⟨j, y⟩ := e
  cases y with
  | arc cc =>
    simp only [arcCell, Option.some.injEq] at hyc
    subst hyc
    simp only [Bool.and_eq_true, beq_iff_eq] at h1
    exact countAt_lt_of_eq h1.1
  | weak cc =>
    simp only [arcCell, Option.some.injEq] at hyc
    subst hyc
    simp only [beq_iff_eq] at h1
    exact countAt_lt_of_eq h1
  | _ => simp [arcCell] at hyc

end Cells

/-! ## The handle of `IoBuf::default()` -/

/-- The handle of `IoBuf::default()`: a dangling pointer at address `d`, no bytes, and owner
cell `c`, which holds the empty word. -/
def nullBufH (d : Nat) (c : Atomic Ptr) : H := .buf (.addr d) 0 c

section NullBuf

variable {D' : Decoders} {u : World} {l : List H} {d : Nat} {cc : Atomic Ptr}

theorem innerOf_nullBuf (hcell : cellAs (T := Ptr) u cc.id = some (.addr 0)) :
    innerOf D' u (nullBufH d cc) = none := by
  unfold innerOf
  simp only [nullBufH, wordOf, hcell, Option.bind_some]
  rfl

theorem allBytes_nullBuf (hcell : cellAs (T := Ptr) u cc.id = some (.addr 0)) :
    allBytes D' u (l ++ [nullBufH d cc]) = allBytes D' u l := by
  have := allBytes_remove (D' := D') (w := u) (l1 := l) (l2 := []) (x := nullBufH d cc) rfl
    (innerOf_nullBuf hcell)
  rw [List.append_nil] at this
  exact this.symm

theorem ownerShares_nullBuf (hcell : cellAs (T := Ptr) u cc.id = some (.addr 0)) :
    ownerShares D' u (l ++ [nullBufH d cc]) = ownerShares D' u l := by
  unfold ownerShares; rw [allBytes_nullBuf hcell]

theorem tokens_nullBuf (hcell : cellAs (T := Ptr) u cc.id = some (.addr 0)) (r : Nat) :
    tokens D' u (l ++ [nullBufH d cc]) r = tokens D' u l r := by
  have := tokens_remove (D' := D') (w := u) (l1 := l) (l2 := []) (x := nullBufH d cc) rfl
    (innerOf_nullBuf hcell) (r := r) (by simp [nullBufH, wordOf, hcell, recordId])
  rw [List.append_nil] at this
  exact this.symm

theorem records_nullBuf (hcell : cellAs (T := Ptr) u cc.id = some (.addr 0)) :
    records D' u (l ++ [nullBufH d cc]) = records D' u l := by
  unfold records
  rw [ownerShares_nullBuf hcell]
  simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, List.append_nil,
    nullBufH, wordOf, hcell, recordAt_null]

theorem countCells_nullBuf (hcell : cellAs (T := Ptr) u cc.id = some (.addr 0)) :
    countCells D' u (l ++ [nullBufH d cc]) = countCells D' u l := by
  unfold countCells; rw [records_nullBuf hcell, allBytes_nullBuf hcell]

theorem countsOk_nullBuf (hcell : cellAs (T := Ptr) u cc.id = some (.addr 0))
    (h : countsOk D' u l = true) : countsOk D' u (l ++ [nullBufH d cc]) = true := by
  unfold countsOk at h ⊢
  rw [ownerShares_nullBuf hcell]
  simp only [List.all_eq_true] at h ⊢
  intro word hw
  rcases List.mem_append.mp hw with hw | hw
  · rw [List.filterMap_append] at hw
    rcases List.mem_append.mp hw with hw | hw
    · have h1 := h word (List.mem_append_left _ hw)
      split at h1 <;> simp_all [tokens_nullBuf hcell]
    · simp only [nullBufH, wordOf, hcell, List.filterMap_cons, List.filterMap_nil,
        List.mem_singleton] at hw
      subst hw
      rfl
  · have h1 := h word (List.mem_append_right _ hw)
    split at h1 <;> simp_all [tokens_nullBuf hcell]

theorem sharesOk_nullBuf (hcell : cellAs (T := Ptr) u cc.id = some (.addr 0)) :
    sharesOk D' u (l ++ [nullBufH d cc]) = sharesOk D' u l := by
  unfold sharesOk; rw [allBytes_nullBuf hcell]

theorem viewAllocs_nullBuf (hcell : cellAs (T := Ptr) u cc.id = some (.addr 0)) :
    viewAllocs D' u (nullBufH d cc) = [] := by
  unfold viewAllocs
  have := allBytes_nullBuf (D' := D') (l := []) (d := d) hcell
  simp only [List.nil_append] at this
  rw [this]
  rfl

theorem repH_nullBuf (hcell : cellAs (T := Ptr) u cc.id = some (.addr 0)) (hd0 : d ≠ 0)
    (hd : d ≤ usizeMax) : repH D' u (nullBufH d cc) = true := by
  simp only [nullBufH, repH, hcell, Option.any_some]
  unfold repBuf repBufCore provOk noProv
  simp [Ptr.isNull, Ptr.address, hd0, hd]

/-- `Separate` with the handle of `IoBuf::default()` added, whose owner cell no list of
`Separate` names. -/
theorem separate_nullBuf (hs : Separate D' u l = true)
    (hcell : cellAs (T := Ptr) u cc.id = some (.addr 0))
    (hO : cc.id ∉ ownerCells l) (hC : cc.id ∉ (countCells D' u l).map (·.1))
    (hA : cc.id ∉ arcCells l) (hB : cc.id ∉ (claims D' u l).map (·.2))
    (hV : cc.id ∉ l.filterMap viewAlloc) (hR : cc.id ∉ (records D' u l).map (·.1))
    (hW : H.own cc.id ∉ l) :
    Separate D' u (l ++ [nullBufH d cc]) = true := by
  have hab := allBytes_nullBuf (D' := D') (l := l) (d := d) hcell
  have hre := records_nullBuf (D' := D') (l := l) (d := d) hcell
  have hov : ownerViews D' u (l ++ [nullBufH d cc]) = ownerViews D' u l := by
    unfold ownerViews; rw [hab]
  have hdb : descBlock u (nullBufH d cc) = none := by
    unfold descBlock; simp [nullBufH, wordOf, hcell, isDesc]
  have hbl : (claims D' u (l ++ [nullBufH d cc])).map (·.2) = (claims D' u l).map (·.2) := by
    rw [claims_blocks, claims_blocks, hov, hre, hab, List.filterMap_append]
    simp only [List.filterMap_cons, List.filterMap_nil, List.append_nil, hdb]
  have hcc := countCells_nullBuf (D' := D') (l := l) (d := d) hcell
  have hoc : ownerCells (l ++ [nullBufH d cc]) = ownerCells l ++ [cc.id] := by
    unfold ownerCells; simp [List.filterMap_append, nullBufH]
  have hac : arcCells (l ++ [nullBufH d cc]) = arcCells l := by
    unfold arcCells; simp [List.filterMap_append, nullBufH, arcCell]
  have hva : (l ++ [nullBufH d cc]).filterMap viewAlloc = l.filterMap viewAlloc := by
    simp [List.filterMap_append, nullBufH, viewAlloc]
  unfold Separate at hs ⊢
  simp only [hbl, hcc, hre, hoc, hac, hva]
  simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, List.append_nil,
    nullBufH]
  simp only [Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    Bool.not_eq_true'] at hs ⊢
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := hs
  have hnC : cc.id ∉ dedup ((countCells D' u l).map (·.1)) := fun h => hC (mem_dedup.mp h)
  have hnA : cc.id ∉ dedup (arcCells l) := fun h => hA (mem_dedup.mp h)
  have hnot : cc.id ∉ ownerCells l ++ dedup ((countCells D' u l).map (·.1)) ++
      dedup (arcCells l) := by
    simp only [List.mem_append, not_or]; exact ⟨⟨hO, hnC⟩, hnA⟩
  have hnAl : cc.id ∉ (claims D' u l).map (·.2) ++ l.filterMap viewAlloc ++
      (records D' u l).map (·.1) := by
    simp only [List.mem_append, not_or]; exact ⟨⟨hB, hV⟩, hR⟩
  refine ⟨⟨⟨⟨⟨h1, h2⟩, ?_⟩, ?_⟩, h5⟩, ?_⟩
  · apply allDistinct_of_nodup
    have hn3 := allDistinct_nodup h3
    have hperm : (ownerCells l ++ [cc.id] ++ dedup ((countCells D' u l).map (·.1)) ++
        dedup (arcCells l)).Perm (cc.id :: (ownerCells l ++
          dedup ((countCells D' u l).map (·.1)) ++ dedup (arcCells l))) := by
      simp only [List.append_assoc, List.singleton_append]
      exact List.perm_middle
    rw [hperm.nodup_iff, List.nodup_cons]
    exact ⟨hnot, hn3⟩
  · intro z hz
    simp only [List.mem_append, List.mem_singleton] at hz
    rcases hz with ((hz | rfl) | hz) | hz
    · exact h4 z (by simp only [List.mem_append]; exact .inl (.inl hz))
    · rw [← Bool.not_eq_true, List.contains_iff_mem]; exact hnAl
    · exact h4 z (by simp only [List.mem_append]; exact .inl (.inr hz))
    · exact h4 z (by simp only [List.mem_append]; exact .inr hz)
  · intro z hz
    have h6z := h6 z hz
    have hzc : z ≠ cc.id := by
      rintro rfl
      obtain ⟨y, hy, hyz⟩ := List.mem_filterMap.mp hz
      cases y with
      | own c' => simp only [Option.some.injEq] at hyz; subst hyz; exact hW hy
      | _ => simp at hyz
    rw [← Bool.not_eq_true, List.contains_iff_mem] at h6z ⊢
    intro hm
    apply h6z
    simp only [List.mem_append, List.mem_singleton] at hm ⊢
    rcases hm with (hm | (((hm | hm) | hm) | hm)) | hm
    · exact .inl (.inl hm)
    · exact .inl (.inr (.inl (.inl hm)))
    · exact absurd hm hzc
    · exact .inl (.inr (.inl (.inr hm)))
    · exact .inl (.inr (.inr hm))
    · exact .inr hm

end NullBuf

/-- `Inv` with the handle of `IoBuf::default()` added, whose owner cell is the new cell. -/
theorem inv_nullBuf {D' : Decoders} {u u' : World} {l : List H} {d : Nat} (h : Grows u u')
    (hinv : Rep.Inv D' u l = true) (harc : ∀ c ∈ arcCells l, c < u.cells.length)
    (hcell : cellAs (T := Ptr) u' u.cells.length = some (.addr 0)) (hd0 : d ≠ 0)
    (hd : d ≤ usizeMax) :
    Rep.Inv D' u' (l ++ [nullBufH d ⟨u.cells.length⟩]) = true := by
  have hinv' := h.inv hinv
  obtain ⟨hreps0, -, -, -, -⟩ := inv_parts hinv
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv'
  have hw : ∀ y ∈ l, wordOf u' y = wordOf u y :=
    fun y hy => h.wordOf fun _ _ _ he => ownerCell_lt (hreps0 y hy) he
  have hne : ∀ {c : Nat}, c < u.cells.length → c ≠ u.cells.length := fun hc he => by omega
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, countsOk_nullBuf hcell hco⟩, ?_⟩, ?_⟩, ?_⟩
  · rcases List.mem_append.mp hy with hy | hy
    · exact hreps y hy
    · rw [List.mem_singleton] at hy
      subst hy
      exact repH_nullBuf hcell hd0 hd
  · rw [sharesOk_nullBuf hcell]; exact hsh
  · refine disjoint_append hdis rfl fun _ _ _ _ _ => ?_
    rw [viewAllocs_nullBuf hcell]
    simp
  · refine separate_nullBuf hsep hcell (fun hm => hne (ownerCells_lt hinv hm) rfl) ?_
      (fun hm => hne (harc _ hm) rfl) ?_ (fun hm => hne (viewAllocs_lt hinv hm) rfl) ?_
      (fun hm => hne (owned_lt hinv hm) rfl)
    · rw [countCells_shape h.alloc hw]; exact fun hm => hne (countCells_lt hinv hm) rfl
    · rw [claims_shape h.alloc hw]; exact fun hm => hne (claims_lt hinv hm) rfl
    · rw [records_shape h.alloc hw]; exact fun hm => hne (recordIds_lt hm) rfl

/-- The new cell of `Atomic::new(p)` reads `p`. -/
theorem cellAs_addCell (w : World) (p : Ptr) (lk : LockState) :
    cellAs (T := Ptr) (w.addCell ⟨Cell.enc p, lk⟩) w.cells.length = some p := by
  unfold cellAs World.addCell
  simp [Cell.dec_enc]

/-- (F) The counting layer with one more held entry, task `i`'s handle of `IoBuf::default()`,
whose owner cell is the new cell. -/
theorem live_nullBuf {w : World} {g : Ghost} {i d : Nat} (hl : Live D (w, g)) (hd0 : d ≠ 0)
    (hd : d ≤ usizeMax) :
    Live D (w.addCell ⟨Cell.enc Ptr.null, .free⟩,
      ⟨g.held ++ [(i, nullBufH d ⟨w.cells.length⟩)], g.over⟩) := by
  have h := grows_addCell w Ptr.null .free
  obtain ⟨-, harc', -⟩ := live_grow h hl
  obtain ⟨hinv, harc, hok⟩ := hl
  have hc : Grows (cellsOf w) (cellsOf (w.addCell ⟨Cell.enc Ptr.null, .free⟩)) := h
  have hv := hc.cellsLess (D' := D) g.over
  have hcell0 := cellAs_addCell w Ptr.null .free
  have hh : (⟨g.held ++ [(i, nullBufH d ⟨w.cells.length⟩)], g.over⟩ : Ghost).handles =
      g.handles ++ [nullBufH d ⟨w.cells.length⟩] := by
    simp [Ghost.handles]
  have hlen : (cellsLess D (cellsOf w) g.over).cells.length = w.cells.length := lessOf_length w g
  refine ⟨?_, ?_, hok⟩
  · show Rep.Inv D (cellsLess D (cellsOf (w.addCell ⟨Cell.enc Ptr.null, .free⟩)) g.over)
      (⟨g.held ++ [(i, nullBufH d ⟨w.cells.length⟩)], g.over⟩ : Ghost).handles = true
    rw [hh]
    have hcell : cellAs (T := Ptr) (cellsLess D (cellsOf (w.addCell ⟨Cell.enc Ptr.null, .free⟩))
        g.over) (cellsLess D (cellsOf w) g.over).cells.length = some (.addr 0) := by
      rw [cellAs_ptr_cellsLess, hlen]; exact hcell0
    have harcs : ∀ c ∈ arcCells g.handles, c < (cellsLess D (cellsOf w) g.over).cells.length := by
      intro c hm
      rw [hlen]
      exact arcCells_lt (u := cellsOf w) harc hm
    have := inv_nullBuf hv hinv harcs hcell hd0 hd
    rwa [hlen] at this
  · change arcsOk D (cellsOf (w.addCell ⟨Cell.enc Ptr.null, .free⟩)) g = true at harc'
    show arcsOk D (cellsOf (w.addCell ⟨Cell.enc Ptr.null, .free⟩))
      ⟨g.held ++ [(i, nullBufH d ⟨w.cells.length⟩)], g.over⟩ = true
    have hcell' : cellAs (T := Ptr) (cellsOf (w.addCell ⟨Cell.enc Ptr.null, .free⟩))
        (⟨w.cells.length⟩ : Atomic Ptr).id = some (.addr 0) := hcell0
    have hap : overApart D (cellsOf w) g = true := ((Bool.and_eq_true _ _).mp harc).2
    have hreps := (inv_parts hinv).1
    have hw : ∀ y ∈ g.handles,
        wordOf (cellsOf (w.addCell ⟨Cell.enc Ptr.null, .free⟩)) y = wordOf (cellsOf w) y := by
      intro y hy
      exact hc.wordOf fun p m c he =>
        Nat.lt_of_lt_of_eq (ownerCell_lt (hreps y hy) he) (lessOf_length w g)
    have hov : overApart D (cellsOf (w.addCell ⟨Cell.enc Ptr.null, .free⟩))
        ⟨g.held ++ [(i, nullBufH d ⟨w.cells.length⟩)], g.over⟩ = true := by
      refine overApart_mono hap (fun _ he => he)
        (fun e he => overStays_ext ((overApart_iff.mp hap).2 e he) (fun c _ => hc.alloc c)
          (by rw [hc.length]; omega))
        (by rw [hc.length]; omega) (fun y hy => ?_)
      rw [hh, heldClaims_append, List.mem_append] at hy
      rcases hy with hy | hy
      · left
        rwa [heldClaims_eq fun x hx => claimsH_word (recordOf_congr hc.alloc) (hw x hx)] at hy
      · right; right
        simp [heldClaims, claimsH, nullBufH, hcell', allocId, recordId] at hy
        rw [hy]
        exact overFree_of_le hap (Nat.le_refl _)
    have hr1 : ∀ c, arcRefs (g.held ++ [(i, nullBufH d ⟨w.cells.length⟩)] ++ g.over) c =
        arcRefs (g.held ++ g.over) c := fun c => by
      unfold arcRefs
      simp [List.filter_append, nullBufH]
    have hr2 : ∀ c, arcRefs (g.held ++ [(i, nullBufH d ⟨w.cells.length⟩)]) c = arcRefs g.held c :=
      fun c => arcRefs_token g.held (i, nullBufH d ⟨w.cells.length⟩) rfl c
    unfold arcsOk at harc' ⊢
    rw [Bool.and_eq_true] at harc' ⊢
    refine ⟨?_, hov⟩
    rw [List.all_eq_true] at harc' ⊢
    intro e he
    simp only [List.mem_append, List.mem_singleton] at he
    rcases e with ⟨j, y⟩
    rcases he with (he | he) | he
    · have h0 := harc'.1 (j, y) (List.mem_append_left _ he)
      cases y with
      | arc c => simp only [hr1, hr2] at h0 ⊢; exact h0
      | weak c => simp only [hr1] at h0 ⊢; exact h0
      | _ => rfl
    · cases he; rfl
    · have h0 := harc'.1 (j, y) (List.mem_append_right _ he)
      cases y with
      | arc c => simp only [hr1, hr2] at h0 ⊢; exact h0
      | weak c => simp only [hr1] at h0 ⊢; exact h0
      | _ => rfl

/-! ## The law -/

theorem wp_default_buf (Q : Post IoBuf) (w : World) :
    wp (core.default.Default.default (Self := IoBuf)) Q w =
      Q.ok ⟨Ptr.dangling 1, 0, ⟨⟨w.cells.length⟩⟩⟩ (w.addCell ⟨Cell.enc Ptr.null, .free⟩) := by
  show wp IoBuf.Default.default Q w = _
  unfold IoBuf.Default.default OwnerCell.empty OwnerCell.new Owner.empty Commonware.Sync.Atomic.new
  simp only [wp_bind, wp_pure, Post.bind_ok, wp_newCell]

/--
`default_buf` of `Std/BufferLawsOps.lean` over the generated `Default for IoBuf`: a handle
without bytes, valid with the others, and nothing of theirs changed.
Premise: the handles `hs` are valid together.
Outcomes: ok only (the code makes one new cell, which holds the empty word): no panic, no UB,
no crash, no divergence.
-/
theorem default_buf {w : World} {hs : List Handle} (hb : Bufs w hs) :
    wp (core.default.Default.default (Self := IoBuf))
      { ok := fun b w' => Bufs w' (.buf b :: hs) ∧ view w' (.buf b) = some #[]
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  rw [wp_default_buf]
  have hg := grows_addCell w Ptr.null .free
  have hlt := foot_lt hb
  obtain ⟨⟨i, g, hl, ho, rest, hp⟩, hcn⟩ := hb
  refine ⟨⟨⟨i, ⟨g.held ++ [(i, nullBufH 1 ⟨w.cells.length⟩)], g.over⟩,
    live_nullBuf hl (by decide) (by decide), ho, rest, ?_⟩, hcn.cons trivial⟩, rfl,
    ⟨by rw [hg.length]; omega, fun c hc => hg.cell_lt (hlt c hc)⟩,
    unmoved_of_parts fun _ _ e _ => viewBytes_shape hg.alloc e⟩
  show ((i, nullBufH 1 ⟨w.cells.length⟩) :: (entries i hs ++ rest)).Perm
    (g.held ++ [(i, nullBufH 1 ⟨w.cells.length⟩)])
  exact (List.perm_append_singleton _ _).symm.trans (hp.append_right _)

/--
`default_buf_stays` of `Std/BufferLawsGuar.lean` over the generated code: a return changes no
cell that existed. Premise: none. Outcomes: ok only.
-/
theorem default_buf_stays (w : World) :
    wp (core.default.Default.default (Self := IoBuf)) (staysPost (foot w []) w) w := by
  rw [wp_default_buf]
  have hg := grows_addCell w Ptr.null .free
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _, by rw [hg.length]; omega,
    fun c hc _ => hg.cell_lt hc⟩

/--
`default_buf_fresh` of `Std/BufferLawsGuar.lean` over the generated code: the new handle
reaches only its new owner cell. Premise: none. Outcomes: ok only.
-/
theorem default_buf_fresh (w : World) :
    wp (core.default.Default.default (Self := IoBuf))
      (freshPost (foot w []) w fun b => [.buf b]) w := by
  rw [wp_default_buf]
  intro c hc
  have hr : recordId (cellAs (T := Ptr) (w.addCell ⟨Cell.enc Ptr.null, .free⟩) w.cells.length) =
      none := by
    rw [cellAs_addCell]; rfl
  have h0 : foot (w.addCell ⟨Cell.enc Ptr.null, .free⟩)
      [Handle.buf ⟨Ptr.dangling 1, 0, ⟨⟨w.cells.length⟩⟩⟩] = [w.cells.length] := by
    simp [foot, footOf, Handle.h, footH, hr, allocId, Ptr.dangling]
  rw [h0, List.mem_singleton] at hc
  exact .inr (Nat.le_of_eq hc.symm)

end Commonware.LawProof

