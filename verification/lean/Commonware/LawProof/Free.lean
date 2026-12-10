import Commonware.LawProof.Rewrite
import Commonware.LawProof.CountStep

/-!
# A free keeps the counting layer of the other handles (L, for frees)

`dealloc` (`Core/RawMem.lean`) leaves the cell of an allocation in place and marks the allocation
dead and empty. A release frees the block of the handle it ends, and for a record also the record.

```text
 what Inv reads              across the free of the cells F
 pointer cells, counts       the same: a cell of F holds an allocation before and after
 allocation exists           the same: no cell goes away (provOk)
 records (recordAt)          the same for a word that names no cell of F, or names one that
                             holds no record
 bytes, blocks, views        the same at a pointer whose allocation is not in F, and at any
                             pointer for 0 bytes
```

So `Rep` of a handle that reaches no view in F and decodes no record of F is the same
(`repH_freed`), and so are the other parts of `Inv` over handles that decode no record of F
(`parts_freed`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-- An allocation after `dealloc`: dead and empty. -/
def freedOf (x : Alloc) : Alloc := { x with live := false, content := .bytes [] }

/-- `w'` is `w` with the allocations of the cells `F` freed: each keeps its slot, its allocation
is dead and empty, and every other cell is the same. -/
def Freed (F : List Nat) (w w' : World) : Prop :=
  w'.cells.length = w.cells.length ∧ (∀ c, c ∉ F → w'.cells[c]? = w.cells[c]?) ∧
    ∀ c ∈ F, ∃ slot x, w.cells[c]? = some slot ∧ (Cell.dec slot.value : Option Alloc) = some x ∧
      w'.cells[c]? = some { slot with value := Cell.enc (freedOf x) }

/-- Cell `c` holds a heap allocation that is no byte block: a record or another boxed value. -/
def Boxed (v : World) (c : Nat) : Prop :=
  ∃ x, allocOf v c = some x ∧ x.heap = true ∧ ∀ bs, x.content ≠ .bytes bs

/-- A pointer names no freed allocation, or a boxed one. -/
def Outside (F : List Nat) (w : World) (p : Ptr) : Prop :=
  ∀ a, allocId p = some a → a ∈ F → Boxed w a

theorem boxed_heapBlock {v : World} {c : Nat} (hc : Boxed v c) (b : Nat) (l : Layout) :
    Rep.heapBlock v c b l = false := by
  obtain ⟨x, hx, -, hb⟩ := hc
  unfold Rep.heapBlock
  rw [hx]
  simp only
  cases hcx : x.content with
  | bytes bs => exact absurd hcx (hb bs)
  | typed _ _ => simp

section Freed

variable {F : List Nat} {w w' : World}

theorem Freed.toCells (h : Freed F w w') : Freed F (cellsOf w) (cellsOf w') := h

theorem Freed.ptr (h : Freed F w w') (c : Nat) :
    cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c := by
  obtain ⟨-, hother, hmem⟩ := h
  unfold cellAs
  by_cases hc : c ∈ F
  · obtain ⟨slot, x, hs, hx, hs'⟩ := hmem c hc
    rw [hs, hs']
    simp only [Option.bind_some]
    rw [ptr_dec_none_of_alloc hx, ptr_dec_none_of_alloc (Cell.dec_enc _)]
  · rw [hother c hc]

theorem Freed.usize (h : Freed F w w') (c : Nat) :
    cellAs (T := Usize) w' c = cellAs (T := Usize) w c := by
  obtain ⟨-, hother, hmem⟩ := h
  unfold cellAs
  by_cases hc : c ∈ F
  · obtain ⟨slot, x, hs, hx, hs'⟩ := hmem c hc
    rw [hs, hs']
    simp only [Option.bind_some]
    rw [usize_dec_none_of_alloc hx, usize_dec_none_of_alloc (Cell.dec_enc _)]
  · rw [hother c hc]

theorem Freed.count (h : Freed F w w') (c : Atomic Usize) : countAt w' c = countAt w c := by
  unfold countAt; rw [h.usize]

theorem Freed.alloc_ne (h : Freed F w w') {c : Nat} (hc : c ∉ F) : allocOf w' c = allocOf w c := by
  unfold allocOf cellAs; rw [h.2.1 c hc]

/-- The allocation of a freed cell before and after. -/
theorem Freed.alloc_mem (h : Freed F w w') {c : Nat} (hc : c ∈ F) :
    ∃ x, allocOf w c = some x ∧ allocOf w' c = some (freedOf x) := by
  obtain ⟨slot, x, hs, hx, hs'⟩ := h.2.2 c hc
  refine ⟨x, ?_, ?_⟩
  · unfold allocOf cellAs; rw [hs]; exact hx
  · unfold allocOf cellAs; rw [hs']; simp only [Option.bind_some]; exact Cell.dec_enc _

theorem Freed.isSome (h : Freed F w w') (c : Nat) :
    (allocOf w' c).isSome = (allocOf w c).isSome := by
  by_cases hc : c ∈ F
  · obtain ⟨x, hx, hx'⟩ := h.alloc_mem hc
    rw [hx, hx']; rfl
  · rw [h.alloc_ne hc]

theorem Freed.provOk (h : Freed F w w') (p : Ptr) : provOk w' p = provOk w p := by
  cases p with
  | addr _ => rfl
  | into c _ _ _ =>
    simp only [Rep.provOk]
    by_cases hc : c ∈ F
    · obtain ⟨x, hx, hx'⟩ := h.alloc_mem hc
      rw [hx, hx']; rfl
    · rw [h.alloc_ne hc]

/-- The cells keep their slots when the same slot is set in both worlds outside `F`. -/
theorem Freed.set (h : Freed F w w') {c : Nat} (hc : c ∉ F) (s : CellSlot) :
    Freed F { w with cells := w.cells.set c s } { w' with cells := w'.cells.set c s } := by
  obtain ⟨hlen, hother, hmem⟩ := h
  refine ⟨by simp [hlen], fun c' hc' => ?_, fun c' hc' => ?_⟩
  · simp only [List.getElem?_set, hlen]
    split
    · rfl
    · exact hother c' hc'
  · have hne : c ≠ c' := fun e => hc (e ▸ hc')
    obtain ⟨slot, x, hs, hx, hs'⟩ := hmem c' hc'
    refine ⟨slot, x, ?_, hx, ?_⟩
    · simp only [List.getElem?_set_ne hne]; exact hs
    · simp only [List.getElem?_set_ne hne]; exact hs'

theorem Freed.lowerCount (h : Freed F w w') (c : Nat) :
    Freed F (lowerCount w c) (lowerCount w' c) := by
  unfold Rep.lowerCount
  rw [h.usize c]
  by_cases hc : c ∈ F
  · obtain ⟨slot, x, hs, hx, hs'⟩ := h.2.2 c hc
    have hn : cellAs (T := Usize) w c = none := by
      unfold cellAs; rw [hs]; simp only [Option.bind_some]; exact usize_dec_none_of_alloc hx
    rw [hn]
    split <;> split <;> first | exact h | simp_all
  · rw [h.2.1 c hc]
    split
    · exact h.set hc _
    · exact h

/-- The lowering of the counts that references past the limit raised keeps a free, when both
worlds name the same count cells. -/
theorem Freed.cellsLess {D' : Decoders} {over : List (Nat × H)}
    (hov : ∀ e ∈ over, overCell D' w' e.2 = overCell D' w e.2) (h : Freed F w w') :
    Freed F (cellsLess D' w over) (cellsLess D' w' over) := by
  unfold Rep.cellsLess
  suffices hs : ∀ (l : List (Nat × H)), (∀ e ∈ l, overCell D' w' e.2 = overCell D' w e.2) →
      ∀ v v', Freed F v v' →
        Freed F (l.foldl (fun v e => match overCell D' w e.2 with
            | some c => Rep.lowerCount v c | none => v) v)
          (l.foldl (fun v e => match overCell D' w' e.2 with
            | some c => Rep.lowerCount v c | none => v) v') from hs over hov w w' h
  intro l
  induction l with
  | nil => intro _ v v' hv; exact hv
  | cons e es ih =>
    intro hl v v' hv
    simp only [List.foldl_cons]
    apply ih (fun e' he' => hl e' (List.mem_cons_of_mem _ he'))
    rw [hl e (List.mem_cons_self ..)]
    split
    · exact hv.lowerCount _
    · exact hv

theorem Freed.recordAt {D' : Decoders} (h : Freed F w w') {word : Ptr}
    (hw : ∀ r, recordId (some word) = some r → r ∈ F → Rep.recordAt D' w word = none) :
    Rep.recordAt D' w' word = Rep.recordAt D' w word := by
  match word, hw with
  | .addr _, _ => rfl
  | .into _ _ _ (_ + 1), _ => rfl
  | .into r b s 0, hw =>
    by_cases hr : r ∈ F
    · rw [hw r rfl hr]
      obtain ⟨x, -, hx'⟩ := h.alloc_mem hr
      unfold Rep.recordAt
      simp [hx', freedOf]
    · unfold Rep.recordAt
      simp only [h.alloc_ne hr]

/-- A free leaves each record or ends it. -/
theorem Freed.recGone {D' : Decoders} (h : Freed F w w') : RecGone D' w w' := by
  intro r
  by_cases hr : r ∈ F
  · right
    obtain ⟨x, -, hx'⟩ := h.alloc_mem hr
    unfold Rep.recordOf
    rw [hx']
    simp [freedOf]
  · left
    unfold Rep.recordOf
    rw [h.alloc_ne hr]

theorem Freed.bytesAt (h : Freed F w w') {p : Ptr} {n : Nat}
    (hp : n = 0 ∨ Outside F w p) : Rep.bytesAt w' p n = Rep.bytesAt w p n := by
  unfold Rep.bytesAt
  by_cases hn : n = 0
  · simp [hn]
  · rcases hp with hp | hp
    · exact absurd hp hn
    · cases p with
      | addr _ => simp [hn]
      | into a b s o =>
        simp only [hn, ite_false]
        by_cases ha : a ∈ F
        · obtain ⟨x, hx, -, hb⟩ := hp a rfl ha
          obtain ⟨x', hx0, hx'⟩ := h.alloc_mem ha
          rw [hx0] at hx
          cases hx
          rw [hx0, hx']
          simp only [Option.bind_some, Alloc.region, freedOf]
          cases hc : x.content with
          | bytes bs => exact absurd hc (hb bs)
          | typed _ _ => simp
        · rw [h.alloc_ne ha]

theorem Freed.heapBlock (h : Freed F w w') {a b : Nat} {l : Layout} (ha : a ∉ F) :
    Rep.heapBlock w' a b l = Rep.heapBlock w a b l := by
  unfold Rep.heapBlock; rw [h.alloc_ne ha]

theorem Freed.heapBlock_mem (h : Freed F w w') {a b : Nat} {l : Layout} (ha : a ∈ F) :
    Rep.heapBlock w' a b l = false := by
  obtain ⟨x, -, hx'⟩ := h.alloc_mem ha
  unfold Rep.heapBlock
  simp [hx', freedOf]

theorem Freed.staticView (h : Freed F w w') {p : Ptr} {n : Nat}
    (hp : Outside F w p) : Rep.staticView w' p n = Rep.staticView w p n := by
  cases p with
  | addr _ => rfl
  | into a b s o =>
    unfold Rep.staticView
    simp only
    by_cases ha : a ∈ F
    · obtain ⟨x, hx, hh, -⟩ := hp a rfl ha
      obtain ⟨x', hx0, hx'⟩ := h.alloc_mem ha
      rw [hx0] at hx
      cases hx
      rw [hx0, hx']
      simp [freedOf, hh]
    · rw [h.alloc_ne ha, h.bytesAt (.inr hp)]

theorem Freed.nativeView (h : Freed F w w') {base : Ptr} {l : Layout} {p : Ptr} {n : Nat}
    {e : Option Nat} (hp : Outside F w p) :
    Rep.nativeView w' base l p n e = Rep.nativeView w base l p n e := by
  match base, p, hp with
  | .into a b s 0, .into a' b' s' o, hp =>
    unfold Rep.nativeView
    simp only
    rw [h.bytesAt (.inr hp)]
    by_cases ha : a ∈ F
    · rw [h.heapBlock_mem ha]
      by_cases hea : a' = a
      · subst hea
        simp [boxed_heapBlock (hp a' rfl ha)]
      · have hne : (a' == a) = false := by simp only [beq_eq_false_iff_ne]; exact hea
        simp [hne]
    · rw [h.heapBlock ha]
  | .into _ _ _ (_ + 1), _, _ => rfl
  | .addr _, _, _ => rfl
  | .into _ _ _ 0, .addr _, _ => rfl

end Freed


/-! ## Rep under a free -/

/-- The owner word of a `from_owner` share. -/
def shareWord (D' : Decoders) (b : Bytes) : Option Ptr :=
  match b.kind with
  | .owner tag v _ => (D'.owner tag v).map (·.word)
  | _ => none

/-- A free takes no record that `word` decodes: the word names no freed cell, or one that holds
no record. -/
def Spares (D' : Decoders) (F : List Nat) (w : World) (word : Ptr) : Prop :=
  ∀ r, recordId (some word) = some r → r ∈ F → recordAt D' w word = none

/-- The words whose records the `Rep` of a handle decodes: its own word and the owner words of
the `Bytes` it reaches. -/
def repWords (D' : Decoders) (w : World) (y : H) : List Ptr :=
  (wordOf w y).toList ++ (allBytes D' w [y]).filterMap (shareWord D')

section RepFreed

variable {F : List Nat} {w w' : World} {D' : Decoders}

theorem repBufCore_freed (h : Freed F w w') {p : Ptr} {n : Nat} {word : Ptr}
    (hp : Outside F w p) (hw : Spares D' F w word) :
    repBufCore D' w' p n word = repBufCore D' w p n word := by
  have hca : countAt w' = countAt w := funext h.count
  have hsv : ∀ n, Rep.staticView w' p n = Rep.staticView w p n := fun _ => h.staticView hp
  have hbA : ∀ n, Rep.bytesAt w' p n = Rep.bytesAt w p n := fun _ => h.bytesAt (.inr hp)
  have hnv : ∀ base l n e, Rep.nativeView w' base l p n e = Rep.nativeView w base l p n e :=
    fun _ _ _ _ => h.nativeView hp
  have hpo : ∀ q, Rep.provOk w' q = Rep.provOk w q := h.provOk
  cases word with
  | addr d =>
    cases p with
    | addr q => unfold repBufCore; rcases d with _ | d <;> simp only [hpo, hsv]
    | into a b s o =>
      have hhb : ∀ b l, Rep.heapBlock w' a b l = Rep.heapBlock w a b l := by
        intro b l
        by_cases ha : a ∈ F
        · rw [h.heapBlock_mem ha, boxed_heapBlock (hp a rfl ha)]
        · exact h.heapBlock ha
      unfold repBufCore
      rcases d with _ | d <;> simp only [hpo, hsv, hbA, hhb]
  | into r b s o =>
    have hra := h.recordAt (D' := D') hw
    unfold repBufCore
    simp only [hpo, hra, hca, hnv]

theorem repBytes_freed (h : Freed F w w') {b : Bytes} (hp : Outside F w b.ptr)
    (ho : ∀ tag v c o, b.kind = .owner tag v c → D'.owner tag v = some o →
      Outside F w o.ptr ∧ Spares D' F w o.word) :
    repBytes D' w' b = repBytes D' w b := by
  obtain ⟨ptr, len, kind⟩ := b
  have hca : countAt w' = countAt w := funext h.count
  have hpo : ∀ q, Rep.provOk w' q = Rep.provOk w q := h.provOk
  cases kind with
  | static => unfold repBytes; simp only [hpo, h.staticView hp]
  | heap base l c => unfold repBytes; simp only [hpo, hca, h.nativeView hp]
  | owner tag v c =>
    unfold repBytes
    simp only [hpo, hca, h.bytesAt (.inr hp)]
    cases hd : D'.owner tag v with
    | none => rfl
    | some o =>
      obtain ⟨hop, how⟩ := ho tag v c o rfl hd
      simp only [repBufCore_freed h hop how]

theorem repBuf_freed (h : Freed F w w') {p : Ptr} {n : Nat} {word : Ptr}
    (hp : Outside F w p) (hw : Spares D' F w word)
    (hx : ∀ r refs bs, recordAt D' w word = some (r, ⟨refs, .external bs⟩) →
      Outside F w bs.ptr ∧ ∀ tag v c o, bs.kind = .owner tag v c → D'.owner tag v = some o →
        Outside F w o.ptr ∧ Spares D' F w o.word) :
    repBuf D' w' p n word = repBuf D' w p n word := by
  unfold repBuf
  rw [repBufCore_freed h hp hw, h.recordAt hw]
  cases hr : recordAt D' w word with
  | none => rfl
  | some rr =>
    obtain ⟨r, refs, st⟩ := rr
    cases st with
    | native base l => rfl
    | external bs =>
      obtain ⟨hbp, hbo⟩ := hx r refs bs hr
      simp only [h.provOk, h.count, repBytes_freed h hbp hbo, h.bytesAt (.inr hp)]

theorem repMut_freed (h : Freed F w w') {p : Ptr} {n cap : Nat} {word : Ptr}
    (hp : Outside F w p) (hw : Spares D' F w word) :
    repMut D' w' p n cap word = repMut D' w p n cap word := by
  have hca : countAt w' = countAt w := funext h.count
  have hbA : ∀ n, Rep.bytesAt w' p n = Rep.bytesAt w p n := fun _ => h.bytesAt (.inr hp)
  have hnv : ∀ base l n e, Rep.nativeView w' base l p n e = Rep.nativeView w base l p n e :=
    fun _ _ _ _ => h.nativeView hp
  have hpo : ∀ q, Rep.provOk w' q = Rep.provOk w q := h.provOk
  cases word with
  | addr d =>
    cases p with
    | addr q => unfold repMut; rcases d with _ | d <;> simp only [hpo]
    | into a b s o =>
      have hhb : ∀ b l, Rep.heapBlock w' a b l = Rep.heapBlock w a b l := by
        intro b l
        by_cases ha : a ∈ F
        · rw [h.heapBlock_mem ha, boxed_heapBlock (hp a rfl ha)]
        · exact h.heapBlock ha
      unfold repMut
      rcases d with _ | d <;> simp only [hpo, hbA, hhb]
  | into r b s o =>
    have hra := h.recordAt (D' := D') hw
    unfold repMut
    simp only [hpo, hra, hca, hnv]

theorem viewAlloc_into {y : H} {p : Ptr} (hy : viewPtr y = some p) (hb : ∀ b, y ≠ .bytes b)
    {a : Nat} (ha : allocId p = some a) : viewAlloc y = some a := by
  cases y with
  | buf p' n c =>
    simp only [viewPtr, Option.some.injEq] at hy; subst hy
    cases p' with
    | addr _ => cases ha
    | into a' _ _ _ => simp only [allocId, Option.some.injEq] at ha; subst ha; rfl
  | bufMut p' n cap word =>
    simp only [viewPtr, Option.some.injEq] at hy; subst hy
    cases p' with
    | addr _ => cases ha
    | into a' _ _ _ => simp only [allocId, Option.some.injEq] at ha; subst ha; rfl
  | bytes b => exact absurd rfl (hb b)
  | token _ => cases hy
  | own _ => cases hy
  | arc _ => cases hy
  | weak _ => cases hy

/-- `Rep` of a handle is the same after a free that takes no view it reaches, no record it
decodes, not the cell it owns, and of a token no cell of its footprint but boxed ones. -/
theorem repH_freed (h : Freed F w w') {y : H}
    (hv : (∀ word, y ≠ .token word) → ∀ c ∈ F, c ∈ viewAllocs D' w y → Boxed w c)
    (hw : ∀ word ∈ repWords D' w y, Spares D' F w word)
    (ho : ∀ c, y = .own c → c ∉ F)
    (ht : ∀ word, y = .token word → ∀ c ∈ F, c ∈ footH D' w y → Boxed w c) :
    repH D' w' y = repH D' w y := by
  by_cases htok : ∃ word, y = .token word
  · obtain ⟨word, rfl⟩ := htok
    have hword : Spares D' F w word := hw word (List.mem_append_left _ (by simp [wordOf]))
    have hbx := ht word rfl
    unfold repH
    simp only [h.recordAt hword, h.count]
    cases hrec : recordAt D' w word with
    | none => rfl
    | some e =>
      obtain ⟨r, refs, st⟩ := e
      simp only []
      congr 1
      obtain ⟨⟨b0, s0, rfl⟩, hro, -⟩ := recordAt_spec hrec
      have hfoot : ∀ c, c ∈ recordFoot D' w r → c ∈ F → Boxed w c := fun c hc hcF =>
        hbx c hcF (by
          show c ∈ (recordId (some (Ptr.into r b0 s0 0))).toList.flatMap (recordFoot D' w)
          simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
            List.append_nil]
          exact hc)
      cases st with
      | native base l =>
        match base with
        | .into a b s 0 =>
          rw [storageOk_native, storageOk_native]
          by_cases haF : a ∈ F
          · have hb := hfoot a (by
              unfold recordFoot recordCells
              rw [hro]
              simp [allocId]) haF
            rw [h.heapBlock_mem haF, boxed_heapBlock hb]
          · rw [h.heapBlock haF]
        | .into _ _ _ (_ + 1) => rfl
        | .addr _ => rfl
      | external bs =>
        rw [storageOk_external, storageOk_external]
        have hbc : ∀ c, c ∈ bytesCells D' w bs → c ∈ F → Boxed w c := fun c hc =>
          hfoot c (by unfold recordFoot; rw [hro]; exact List.mem_append_right _ hc)
        have hmem : bs ∈ allBytes D' w [.token (.into r b0 s0 0)] :=
          mem_allBytes_inner (r := r) (refs := refs) (List.mem_singleton_self _)
            (by simp [wordOf, hrec])
        apply repBytes_freed h
        · intro a ha haF
          exact hbc a (by unfold bytesCells; rw [ha]; simp) haF
        · intro tag v c o hk ho
          refine ⟨fun a ha haF => hbc a ?_ haF, hw o.word ?_⟩
          · unfold bytesCells; rw [hk]; simp [ho, ha]
          · exact List.mem_append_right _ (List.mem_filterMap.mpr
              ⟨bs, hmem, by simp [shareWord, hk, ho]⟩)
  have hv := hv (fun word e => htok ⟨word, e⟩)
  have hout : ∀ {p : Ptr}, (∀ a, allocId p = some a → a ∈ viewAllocs D' w y) →
      Outside F w p :=
    fun hm a ha haF => hv a haF (hm a ha)
  have hown : ∀ {p : Ptr}, viewPtr y = some p → (∀ b, y ≠ .bytes b) → Outside F w p :=
    fun hy hb => hout fun a ha => mem_viewAllocs_own (viewAlloc_into hy hb ha)
  have hbytes : ∀ b ∈ allBytes D' w [y], Outside F w b.ptr ∧ ∀ tag v c o,
      b.kind = .owner tag v c → D'.owner tag v = some o →
        Outside F w o.ptr ∧ Spares D' F w o.word := by
    intro b hb
    refine ⟨hout fun a ha => mem_viewAllocs_bytes hb ha,
      fun tag v c o hk hd => ⟨hout fun a ha => mem_viewAllocs_owner hb hk hd ha, hw _ ?_⟩⟩
    exact List.mem_append_right _ (List.mem_filterMap.mpr ⟨b, hb, by simp [shareWord, hk, hd]⟩)
  have hword : ∀ word, wordOf w y = some word → Spares D' F w word :=
    fun word hwy => hw word (List.mem_append_left _ (by simp [hwy]))
  cases y with
  | buf p n c =>
    unfold repH
    simp only
    rw [h.ptr]
    cases hc : cellAs (T := Ptr) w c.id with
    | none => rfl
    | some word =>
      simp only [Option.any_some]
      refine repBuf_freed h (hown rfl (fun _ e => by cases e)) (hword word hc) ?_
      intro r refs bs hr
      exact hbytes bs (mem_allBytes_inner (r := r) (refs := refs) (List.mem_singleton_self _)
        (by simp [wordOf, hc, hr]))
  | bufMut p n cap word =>
    unfold repH
    exact repMut_freed h (hown rfl (fun _ e => by cases e)) (hword word rfl)
  | bytes b =>
    unfold repH
    have hb := hbytes b (mem_allBytes_named (List.mem_singleton_self _))
    exact repBytes_freed h hb.1 hb.2
  | token word => exact absurd ⟨word, rfl⟩ htok
  | own c =>
    unfold repH
    have ha := h.alloc_ne (ho c rfl)
    simp only [h.1, ha, recordLooks_congr (recordOf_local (D' := D') ha)]
  | arc c => rfl
  | weak c => rfl

end RepFreed

/-! ## The other parts of Inv under a free -/

/-- The words that the parts of `Inv` other than `Rep` decode as records. -/
def partWords (D' : Decoders) (w : World) (l : List H) : List Ptr :=
  l.filterMap (wordOf w) ++ (ownerShares D' w l).map (·.2)

section PartsFreed

variable {F : List Nat} {w w' : World} {D' : Decoders} {l : List H}

/-- The parts of `Inv` other than `Rep` read pointer cells, counts and the records that the
words of the handles and of their shares decode. -/
theorem parts_freed (h : Freed F w w') (hw : ∀ word ∈ partWords D' w l, Spares D' F w word) :
    countsOk D' w' l = countsOk D' w l ∧ sharesOk D' w' l = sharesOk D' w l ∧
      disjoint D' w' l = disjoint D' w l ∧ Separate D' w' l = Separate D' w l ∧
        countCells D' w' l = countCells D' w l := by
  have hwo : wordOf w' = wordOf w := funext fun y => by cases y <;> simp [wordOf, h.ptr]
  have hca : countAt w' = countAt w := funext h.count
  have hra : ∀ word ∈ partWords D' w l, recordAt D' w' word = recordAt D' w word :=
    fun word hm => h.recordAt (hw word hm)
  have hrl : ∀ y ∈ l, (wordOf w y).bind (recordAt D' w') = (wordOf w y).bind (recordAt D' w) := by
    intro y hy
    cases hwy : wordOf w y with
    | none => rfl
    | some word =>
      simp only [Option.bind_some]
      exact hra word (List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, hy, hwy⟩))
  have hin : ∀ l', (∀ y ∈ l', y ∈ l) → innerBytes D' w' l' = innerBytes D' w l' := by
    intro l' hl'
    unfold innerBytes
    rw [hwo]
    congr 1
    exact filterMap_congr_mem fun y hy => by rw [hrl y (hl' y hy)]
  have hab : ∀ l', (∀ y ∈ l', y ∈ l) → allBytes D' w' l' = allBytes D' w l' := by
    intro l' hl'; unfold allBytes; rw [hin l' hl']
  have hos : ownerShares D' w' l = ownerShares D' w l := by
    unfold ownerShares; rw [hab l fun _ hy => hy]
  have hto : tokens D' w' l = tokens D' w l := by
    funext r; unfold tokens; rw [hwo, hos]
  have hre : records D' w' l = records D' w l := by
    unfold records
    rw [hwo, hos]
    congr 1
    exact filterMap_congr_mem fun word hm => hra word hm
  have hov : ownerViews D' w' l = ownerViews D' w l := by
    unfold ownerViews; rw [hab l fun _ hy => hy]
  have hcl : claims D' w' l = claims D' w l := by
    unfold claims; rw [hwo, hov, hre, hab l fun _ hy => hy]
  have hcc : countCells D' w' l = countCells D' w l := by
    unfold countCells; rw [hre, hab l fun _ hy => hy]
  have hso : soleAlloc w' = soleAlloc w := by funext y; unfold soleAlloc; rw [hwo]
  have hva : ∀ y ∈ l, viewAllocs D' w' y = viewAllocs D' w y := by
    intro y hy
    unfold viewAllocs
    rw [hab [y] (by simpa using hy)]
  refine ⟨?_, ?_, ?_, ?_, hcc⟩
  · unfold countsOk
    rw [hwo, hos, hto]
    apply all_congr_mem
    intro word hm
    rw [hra word hm, hca]
  · unfold sharesOk; rw [hab l fun _ hy => hy, hca]
  · unfold disjoint
    rw [hso]
    apply all_congr_mem
    intro i _
    apply all_congr_mem
    intro j _
    congr 1
    split
    · next hi hj e1 e2 => rw [hva hj (List.mem_of_getElem? e2)]
    · rfl
  · unfold Separate; rw [hcl, hcc, hre]

end PartsFreed


/-! ## Inv without a handle that holds nothing shared -/

section Lists

variable {α : Type}

theorem allDistinct_of_nodup [BEq α] [LawfulBEq α] : ∀ {l : List α}, l.Nodup → allDistinct l = true
  | [], _ => rfl
  | x :: xs, h => by
    rw [List.nodup_cons] at h
    simp only [allDistinct, Bool.and_eq_true, Bool.not_eq_true']
    refine ⟨?_, allDistinct_of_nodup h.2⟩
    cases hc : xs.contains x with
    | false => rfl
    | true => exact absurd (List.contains_iff_mem.mp hc) h.1

theorem dedup_nodup [BEq α] [LawfulBEq α] (l : List α) : (dedup l).Nodup := by
  unfold dedup
  suffices h : ∀ acc : List α, acc.Nodup →
      (l.foldl (fun acc x => if acc.contains x then acc else acc ++ [x]) acc).Nodup from h [] .nil
  induction l with
  | nil => intro acc h; exact h
  | cons y ys ih =>
    intro acc h
    simp only [List.foldl_cons]
    apply ih
    split
    · exact h
    · next hc =>
      rw [List.nodup_append]
      refine ⟨h, by simp, fun a ha b hb e => ?_⟩
      rw [List.mem_singleton] at hb
      subst hb e
      exact hc (List.contains_iff_mem.mpr ha)

/-- Duplicate-free parts of the two halves of a duplicate-free list form one. -/
theorem nodup_append_sub {A B A' B' : List α} (h : (A ++ B).Nodup) (hA : A'.Nodup)
    (hB : B'.Nodup) (hA' : ∀ a ∈ A', a ∈ A) (hB' : ∀ b ∈ B', b ∈ B) : (A' ++ B').Nodup := by
  rw [List.nodup_append] at h ⊢
  exact ⟨hA, hB, fun a ha b hb => h.2.2 a (hA' a ha) b (hB' b hb)⟩

/-- A symmetric relation that holds pairwise along a list holds between any two of its
distinct elements. -/
theorem pairwise_ne {R : α → α → Prop} (hs : ∀ {x y}, R x y → R y x) :
    ∀ {l : List α}, l.Pairwise R → ∀ x ∈ l, ∀ y ∈ l, x ≠ y → R x y
  | [], _, x, hx, _, _, _ => nomatch hx
  | z :: zs, h, x, hx, y, hy, hxy => by
    rw [List.pairwise_cons] at h
    rcases List.mem_cons.mp hx with hx' | hx'
    · rcases List.mem_cons.mp hy with hy' | hy'
      · exact absurd (hx'.trans hy'.symm) hxy
      · rw [hx']; exact h.1 y hy'
    · rcases List.mem_cons.mp hy with hy' | hy'
      · rw [hy']; exact hs (h.1 x hx')
      · exact pairwise_ne hs h.2 x hx' y hy' hxy

/-- A duplicate-free list whose elements lie in a list keeps the pairwise facts of a symmetric
relation. -/
theorem pairwise_sub {R : α → α → Prop} (hs : ∀ {x y}, R x y → R y x) {l : List α}
    (h : l.Pairwise R) : ∀ {l' : List α}, l'.Nodup → (∀ x ∈ l', x ∈ l) → l'.Pairwise R
  | [], _, _ => .nil
  | z :: zs, hn, hsub => by
    rw [List.nodup_cons] at hn
    refine List.Pairwise.cons (fun y hy => ?_) (pairwise_sub hs h hn.2
      fun x hx => hsub x (List.mem_cons_of_mem _ hx))
    exact pairwise_ne hs h z (hsub z (List.mem_cons_self ..)) y
      (hsub y (List.mem_cons_of_mem _ hy)) (fun e => hn.1 (e ▸ hy))

/-- The image of a duplicate-free list inside another keeps the images apart. -/
theorem nodup_filterMap_sub {β : Type} {f : α → Option β} {l l' : List α}
    (h : (l.filterMap f).Nodup) (hn : l'.Nodup) (hsub : ∀ x ∈ l', x ∈ l) :
    (l'.filterMap f).Nodup := by
  unfold List.Nodup at h ⊢
  rw [List.pairwise_filterMap] at h ⊢
  refine pairwise_sub (fun hr b hb b' hb' => fun e => hr b' hb' b hb e.symm) h hn hsub

theorem contains_false_sub [BEq α] [LawfulBEq α] {X Y : List α} {c : α} (h : ∀ a ∈ X, a ∈ Y)
    (hy : Y.contains c = false) : X.contains c = false := by
  cases hx : X.contains c with
  | false => rfl
  | true =>
    have := h c (List.contains_iff_mem.mp hx)
    rw [List.contains_iff_mem.mpr this] at hy
    cases hy

theorem not_contains_sub [BEq α] [LawfulBEq α] {X Y : List α} {c : α} (h : ∀ a ∈ X, a ∈ Y)
    (hy : (!Y.contains c) = true) : (!X.contains c) = true := by
  rw [Bool.not_eq_true'] at hy ⊢
  exact contains_false_sub h hy

theorem range_filterMap {β : Type} (f : α → Option β) :
    ∀ l : List α, (List.range l.length).filterMap (fun i => l[i]?.bind f) = l.filterMap f
  | [] => rfl
  | x :: xs => by
    rw [List.length_cons, List.range_succ_eq_map, List.filterMap_cons, List.filterMap_map]
    have ih := range_filterMap f xs
    simp only [List.getElem?_cons_zero, Option.bind_some, Function.comp_def,
      List.getElem?_cons_succ, List.filterMap_cons]
    rw [ih]

end Lists

section Remove

variable {D' : Decoders} {w : World} {l1 l2 : List H} {x : H}

/-- The inner `Bytes` of a handle's external record, with the record. -/
def innerOf (D' : Decoders) (w : World) (h : H) : Option (Nat × Bytes) :=
  match (wordOf w h).bind (recordAt D' w) with
  | some (r, ⟨_, .external b⟩) => some (r, b)
  | _ => none

/-- The named `Bytes` of a handle. -/
def namedOf : H → Option Bytes
  | .bytes b => some b
  | _ => none

/-- The heap block a descriptor handle holds. -/
def descBlock (w : World) (h : H) : Option Nat :=
  if isDesc (wordOf w h) then viewAlloc h else none

theorem innerBytes_eq (D' : Decoders) (w : World) (l : List H) :
    innerBytes D' w l = dedup (l.filterMap (innerOf D' w)) := rfl

theorem allBytes_eq (D' : Decoders) (w : World) (l : List H) :
    allBytes D' w l = l.filterMap namedOf ++ (innerBytes D' w l).map (·.2) := by
  unfold allBytes
  congr 1

theorem filterMap_remove {β : Type} {f : H → Option β} (hx : f x = none) :
    (l1 ++ l2).filterMap f = (l1 ++ x :: l2).filterMap f := by
  simp [List.filterMap_append, List.filterMap_cons, hx]

theorem allBytes_remove (hxb : namedOf x = none) (hxi : innerOf D' w x = none) :
    allBytes D' w (l1 ++ l2) = allBytes D' w (l1 ++ x :: l2) := by
  rw [allBytes_eq, allBytes_eq, innerBytes_eq, innerBytes_eq, filterMap_remove hxb,
    filterMap_remove hxi]

theorem ownerShares_remove (hxb : namedOf x = none) (hxi : innerOf D' w x = none) :
    ownerShares D' w (l1 ++ l2) = ownerShares D' w (l1 ++ x :: l2) := by
  unfold ownerShares; rw [allBytes_remove hxb hxi]

theorem tokens_remove (hxb : namedOf x = none) (hxi : innerOf D' w x = none) {r : Nat}
    (hxr : recordId (wordOf w x) ≠ some r) :
    tokens D' w (l1 ++ l2) r = tokens D' w (l1 ++ x :: l2) r := by
  unfold tokens
  rw [ownerShares_remove hxb hxi]
  simp [List.filter_append, List.filter_cons, hxr]

/-- A handle at another position that names the same record makes two tokens. -/
theorem tokens_two {l : List H} {r : Nat} {k j : Nat} {y z : H} (hk : l[k]? = some y)
    (hj : l[j]? = some z) (hkj : k ≠ j) (hy : recordId (wordOf w y) = some r)
    (hz : recordId (wordOf w z) = some r) : 2 ≤ tokens D' w l r := by
  unfold tokens
  have := two_le_length_filter (p := fun h => recordId (wordOf w h) == some r) hk hj hkj
    (by simp [hy]) (by simp [hz])
  omega

/-- A handle and a share that name the same record make two tokens. -/
theorem tokens_share {l : List H} {r : Nat} {y : H} (hy : y ∈ l)
    (hyr : recordId (wordOf w y) = some r) {s : Nat × Ptr} (hs : s ∈ ownerShares D' w l)
    (hsr : recordId (some s.2) = some r) : 2 ≤ tokens D' w l r := by
  unfold tokens
  have h1 : 0 < (l.filter fun h => recordId (wordOf w h) == some r).length :=
    List.length_filter_pos_iff.mpr ⟨y, hy, by simp [hyr]⟩
  have h2 : 0 < ((ownerShares D' w l).filter fun s => recordId (some s.2) == some r).length :=
    List.length_filter_pos_iff.mpr ⟨s, hs, by simp [hsr]⟩
  omega

theorem getElem?_remove {i : Nat} {y : H} (hi : (l1 ++ l2)[i]? = some y) :
    (l1 ++ x :: l2)[if i < l1.length then i else i + 1]? = some y := by
  split
  · next h => rw [List.getElem?_append_left h]; rwa [List.getElem?_append_left h] at hi
  · next h =>
    rw [List.getElem?_append_right (by omega)] at hi ⊢
    rw [show i + 1 - l1.length = (i - l1.length) + 1 by omega, List.getElem?_cons_succ]
    exact hi

theorem mem_remove {y : H} (hy : y ∈ l1 ++ l2) : y ∈ l1 ++ x :: l2 := by
  simp only [List.mem_append, List.mem_cons] at hy ⊢
  rcases hy with h | h
  · exact .inl h
  · exact .inr (.inr h)

/-- No word of the others and no share names the record of a handle that holds its only token. -/
theorem not_names_of_one (hxb : namedOf x = none) (hxi : innerOf D' w x = none) {r : Nat}
    (hxr : recordId (wordOf w x) = some r) (h1 : tokens D' w (l1 ++ x :: l2) r = 1)
    {word : Ptr} (hw : word ∈ partWords D' w (l1 ++ l2)) : recordId (some word) ≠ some r := by
  intro hwr
  unfold partWords at hw
  rcases List.mem_append.mp hw with hw | hw
  · obtain ⟨y, hy, hwy⟩ := List.mem_filterMap.mp hw
    obtain ⟨i, hi⟩ := List.mem_iff_getElem?.mp hy
    have hk := getElem?_remove (x := x) hi
    have hx : (l1 ++ x :: l2)[l1.length]? = some x := by simp
    have hne : (if i < l1.length then i else i + 1) ≠ l1.length := by split <;> omega
    have := tokens_two (D' := D') hk hx hne (by rw [hwy]; exact hwr) hxr
    omega
  · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw
    rw [ownerShares_remove hxb hxi] at hs
    have hxm : x ∈ l1 ++ x :: l2 := List.mem_append_right _ (List.mem_cons_self ..)
    have := tokens_share (D' := D') hxm hxr hs hwr
    omega


theorem sublist_remove : (l1 ++ l2).Sublist (l1 ++ x :: l2) :=
  List.Sublist.append (List.Sublist.refl l1) (List.sublist_cons_self x l2)

theorem countsOk_remove (hc : countsOk D' w (l1 ++ x :: l2) = true) (hxb : namedOf x = none)
    (hxi : innerOf D' w x = none)
    (hxr : ∀ r, recordId (wordOf w x) = some r → tokens D' w (l1 ++ x :: l2) r = 1) :
    countsOk D' w (l1 ++ l2) = true := by
  simp only [countsOk, List.all_eq_true] at hc ⊢
  intro word hw
  have hw' : word ∈ partWords D' w (l1 ++ l2) := hw
  have hwl : word ∈ (l1 ++ x :: l2).filterMap (wordOf w) ++
      (ownerShares D' w (l1 ++ x :: l2)).map (·.2) := by
    rw [← ownerShares_remove hxb hxi]
    rcases List.mem_append.mp hw with h | h
    · exact List.mem_append_left _ (sublist_remove.filterMap _ |>.subset h)
    · exact List.mem_append_right _ h
  have h1 := hc word hwl
  cases hid : recordId (some word) with
  | none => simp only [hid]
  | some r =>
    have hne : recordId (wordOf w x) ≠ some r := fun hxr' =>
      not_names_of_one hxb hxi hxr' (hxr r hxr') hw' hid
    cases hra : recordAt D' w word with
    | none => simp [hid, hra] at h1
    | some e =>
      obtain ⟨r', rec⟩ := e
      simp only [hid, hra] at h1 ⊢
      rw [tokens_remove hxb hxi hne]
      exact h1

theorem sharesOk_remove (hxb : namedOf x = none) (hxi : innerOf D' w x = none) :
    sharesOk D' w (l1 ++ l2) = sharesOk D' w (l1 ++ x :: l2) := by
  unfold sharesOk; rw [allBytes_remove hxb hxi]

theorem disjoint_remove (hd : disjoint D' w (l1 ++ x :: l2) = true) :
    disjoint D' w (l1 ++ l2) = true := by
  apply disjoint_of_pairs
  intro i j hi hj ei ej hij a ha
  have ei' := getElem?_remove (x := x) ei
  have ej' := getElem?_remove (x := x) ej
  exact disjoint_pair hd ei' ej' (by split <;> split <;> omega) ha

theorem mem_records_remove (hxb : namedOf x = none) (hxi : innerOf D' w x = none)
    {e : Nat × RecordV} (he : e ∈ records D' w (l1 ++ l2)) : e ∈ records D' w (l1 ++ x :: l2) := by
  unfold records at he ⊢
  rw [mem_dedup] at he ⊢
  obtain ⟨word, hw, hr⟩ := List.mem_filterMap.mp he
  refine List.mem_filterMap.mpr ⟨word, ?_, hr⟩
  rw [← ownerShares_remove hxb hxi]
  rcases List.mem_append.mp hw with h | h
  · exact List.mem_append_left _ (sublist_remove.filterMap _ |>.subset h)
  · exact List.mem_append_right _ h

theorem mem_countCells_remove (hxb : namedOf x = none) (hxi : innerOf D' w x = none)
    {k : Nat × (Nat ⊕ Kind)} (hk : k ∈ countCells D' w (l1 ++ l2)) :
    k ∈ countCells D' w (l1 ++ x :: l2) := by
  unfold countCells at hk ⊢
  rw [← allBytes_remove hxb hxi]
  rcases List.mem_append.mp hk with h | h
  · obtain ⟨e, he, rfl⟩ := List.mem_map.mp h
    exact List.mem_append_left _ (List.mem_map.mpr ⟨e, mem_records_remove hxb hxi he, rfl⟩)
  · exact List.mem_append_right _ h

theorem record_blocks (D' : Decoders) (w : World) (l : List H) :
    ((records D' w l).filterMap fun
      | (r, ⟨_, .native base _⟩) => (allocId base).map ((Holder.record r, ·))
      | _ => none).map (·.2) = (records D' w l).filterMap (fun
        | (_, ⟨_, .native base _⟩) => allocId base
        | _ => none) := by
  rw [List.map_filterMap]
  apply filterMap_congr_mem
  intro e _
  obtain ⟨r, refs, st⟩ := e
  cases st with
  | native base l =>
    simp only
    generalize allocId base = o
    cases o <;> rfl
  | external b => rfl

/-- The blocks that `claims` lists, by kind of holder. -/
theorem claims_blocks (D' : Decoders) (w : World) (l : List H) :
    (claims D' w l).map (·.2) =
      l.filterMap (descBlock w)
        ++ ((ownerViews D' w l).filterMap fun (c, o) =>
            if isDesc (some o.word) then (allocId o.ptr).map ((Holder.descShare c, ·)) else none).map
            (·.2)
        ++ (records D' w l).filterMap (fun
            | (_, ⟨_, .native base _⟩) => allocId base
            | _ => none)
        ++ (dedup ((allBytes D' w l).filterMap fun
            | ⟨_, _, .heap base _ c⟩ => (allocId base).map ((Holder.share c.id, ·))
            | _ => none)).map (·.2) := by
  rw [← record_blocks, ← range_filterMap (descBlock w) l]
  unfold claims
  simp only [List.map_append]
  congr 1
  congr 1
  congr 1
  rw [List.map_filterMap]
  apply filterMap_congr_mem
  intro i _
  cases l[i]? with
  | none => rfl
  | some h =>
    simp only [Option.bind_some, descBlock]
    split
    · cases viewAlloc h <;> rfl
    · rfl

/-- `Separate` without one handle, when the `Bytes` stay and the records and count cells
of the shorter list are among those of the longer one. -/
theorem separate_remove_of (hs : Separate D' w (l1 ++ x :: l2) = true)
    (hab : allBytes D' w (l1 ++ l2) = allBytes D' w (l1 ++ x :: l2))
    (hrec : ∀ e ∈ records D' w (l1 ++ l2), e ∈ records D' w (l1 ++ x :: l2))
    (hcc : ∀ k ∈ countCells D' w (l1 ++ l2), k ∈ countCells D' w (l1 ++ x :: l2)) :
    Separate D' w (l1 ++ l2) = true := by
  have hov : ownerViews D' w (l1 ++ l2) = ownerViews D' w (l1 ++ x :: l2) := by
    unfold ownerViews; rw [hab]
  have hsub := sublist_remove (l1 := l1) (l2 := l2) (x := x)
  unfold Separate at hs ⊢
  simp only [Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    Bool.not_eq_true', decide_eq_true_eq] at hs ⊢
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := hs
  -- the blocks of the shorter list lie among the blocks of the longer one, without repeats
  have hb1 := allDistinct_nodup h1
  rw [claims_blocks] at hb1
  have hbl : ∀ c ∈ (claims D' w (l1 ++ l2)).map (·.2), c ∈ (claims D' w (l1 ++ x :: l2)).map (·.2) := by
    intro c hc
    rw [claims_blocks] at hc ⊢
    rw [hov, hab] at hc
    simp only [List.mem_append] at hc ⊢
    rcases hc with ((hc | hc) | hc) | hc
    · exact .inl (.inl (.inl ((hsub.filterMap _).subset hc)))
    · exact .inl (.inl (.inr hc))
    · obtain ⟨e, he, hce⟩ := List.mem_filterMap.mp hc
      exact .inl (.inr (List.mem_filterMap.mpr ⟨e, hrec e he, hce⟩))
    · exact .inr hc
  have hbn : ((claims D' w (l1 ++ l2)).map (·.2)).Nodup := by
    rw [claims_blocks, hov, hab]
    refine nodup_append_sub hb1 ?_ (hb1.sublist (List.sublist_append_right _ _)) ?_ (fun _ h => h)
    · refine nodup_append_sub (hb1.sublist (List.sublist_append_left _ _)) ?_ ?_ ?_ ?_
      · refine nodup_append_sub ((hb1.sublist (List.sublist_append_left _ _)).sublist
          (List.sublist_append_left _ _)) ?_ ?_ ?_ (fun _ h => h)
        · exact ((((hb1.sublist (List.sublist_append_left _ _)).sublist
            (List.sublist_append_left _ _)).sublist (List.sublist_append_left _ _)).sublist
            (hsub.filterMap _))
        · exact (((hb1.sublist (List.sublist_append_left _ _)).sublist
            (List.sublist_append_left _ _)).sublist (List.sublist_append_right _ _))
        · exact fun _ h => (hsub.filterMap _).subset h
      · exact nodup_filterMap_sub ((hb1.sublist (List.sublist_append_left _ _)).sublist
          (List.sublist_append_right _ _)) (dedup_nodup _) hrec
      · intro c hc
        simp only [List.mem_append] at hc ⊢
        rcases hc with hc | hc
        · exact .inl ((hsub.filterMap _).subset hc)
        · exact .inr hc
      · intro c hc
        obtain ⟨e, he, hce⟩ := List.mem_filterMap.mp hc
        exact List.mem_filterMap.mpr ⟨e, hrec e he, hce⟩
    · intro c hc
      simp only [List.mem_append] at hc ⊢
      rcases hc with (hc | hc) | hc
      · exact .inl (.inl ((hsub.filterMap _).subset hc))
      · exact .inl (.inr hc)
      · obtain ⟨e, he, hce⟩ := List.mem_filterMap.mp hc
        exact .inr (List.mem_filterMap.mpr ⟨e, hrec e he, hce⟩)
  -- atomics and allocations
  have hown : ∀ c ∈ ownerCells (l1 ++ l2), c ∈ ownerCells (l1 ++ x :: l2) :=
    fun _ h => (hsub.filterMap _).subset h
  have harc : ∀ c ∈ arcCells (l1 ++ l2), c ∈ arcCells (l1 ++ x :: l2) :=
    fun _ h => (hsub.filterMap _).subset h
  have hcnt : ∀ c ∈ (countCells D' w (l1 ++ l2)).map (·.1),
      c ∈ (countCells D' w (l1 ++ x :: l2)).map (·.1) := by
    intro c hc
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
    exact List.mem_map.mpr ⟨k, hcc k hk, rfl⟩
  have hatom : ∀ c ∈ ownerCells (l1 ++ l2) ++ dedup ((countCells D' w (l1 ++ l2)).map (·.1))
      ++ dedup (arcCells (l1 ++ l2)), c ∈ ownerCells (l1 ++ x :: l2)
        ++ dedup ((countCells D' w (l1 ++ x :: l2)).map (·.1)) ++ dedup (arcCells (l1 ++ x :: l2)) := by
    intro c hc
    simp only [List.mem_append, mem_dedup] at hc ⊢
    rcases hc with (hc | hc) | hc
    · exact .inl (.inl (hown c hc))
    · exact .inl (.inr (hcnt c hc))
    · exact .inr (harc c hc)
  have halloc : ∀ c ∈ (claims D' w (l1 ++ l2)).map (·.2) ++ (l1 ++ l2).filterMap viewAlloc
      ++ (records D' w (l1 ++ l2)).map (·.1), c ∈ (claims D' w (l1 ++ x :: l2)).map (·.2)
        ++ (l1 ++ x :: l2).filterMap viewAlloc ++ (records D' w (l1 ++ x :: l2)).map (·.1) := by
    intro c hc
    simp only [List.mem_append] at hc ⊢
    rcases hc with (hc | hc) | hc
    · exact .inl (.inl (hbl c hc))
    · exact .inl (.inr ((hsub.filterMap _).subset hc))
    · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hc
      exact .inr (List.mem_map.mpr ⟨e, hrec e he, rfl⟩)
  have hownd : ∀ c ∈ (l1 ++ l2).filterMap (fun | .own c => some c | _ => none),
      c ∈ (l1 ++ x :: l2).filterMap (fun | .own c => some c | _ => none) :=
    fun _ h => (hsub.filterMap _).subset h
  refine ⟨⟨⟨⟨⟨allDistinct_of_nodup hbn, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩
  · intro k hk k' hk'
    exact h2 k (hcc k hk) k' (hcc k' hk')
  · have ha := allDistinct_nodup h3
    refine allDistinct_of_nodup (nodup_append_sub ha ?_ (dedup_nodup _) ?_ ?_)
    · refine nodup_append_sub (ha.sublist (List.sublist_append_left _ _)) ?_ (dedup_nodup _) ?_ ?_
      · exact ((ha.sublist (List.sublist_append_left _ _)).sublist
          (List.sublist_append_left _ _)).sublist (hsub.filterMap _)
      · exact hown
      · intro c hc; rw [mem_dedup] at hc ⊢; exact hcnt c hc
    · intro c hc
      simp only [List.mem_append] at hc ⊢
      rcases hc with hc | hc
      · exact .inl (hown c hc)
      · rw [mem_dedup] at hc ⊢; exact .inr (hcnt c hc)
    · intro c hc; rw [mem_dedup] at hc ⊢; exact harc c hc
  · intro c hc
    exact contains_false_sub halloc (h4 c (hatom c hc))
  · exact allDistinct_of_nodup ((allDistinct_nodup h5).sublist (hsub.filterMap _))
  · intro c hc
    refine contains_false_sub (fun a ha => ?_) (h6 c (hownd c hc))
    rcases List.mem_append.mp ha with ha | ha
    · rcases List.mem_append.mp ha with ha | ha
      · exact List.mem_append_left _ (List.mem_append_left _ (hbl a ha))
      · exact List.mem_append_left _ (List.mem_append_right _ (hatom a ha))
    · exact List.mem_append_right _ (halloc a ha)

theorem separate_remove (hs : Separate D' w (l1 ++ x :: l2) = true) (hxb : namedOf x = none)
    (hxi : innerOf D' w x = none) : Separate D' w (l1 ++ l2) = true :=
  separate_remove_of hs (allBytes_remove hxb hxi) (fun _ he => mem_records_remove hxb hxi he)
    (fun _ hk => mem_countCells_remove hxb hxi hk)

end Remove


/-! ## Live after a release -/

section LiveFree

variable {D' : Decoders} {v : World}

theorem mem_allBytes_split {l : List H} {b : Bytes} (hb : b ∈ allBytes D' v l) :
    ∃ y ∈ l, b ∈ allBytes D' v [y] := by
  rw [allBytes_eq] at hb
  rcases List.mem_append.mp hb with hb | hb
  · obtain ⟨y, hy, hby⟩ := List.mem_filterMap.mp hb
    refine ⟨y, hy, ?_⟩
    rw [allBytes_eq]
    exact List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, List.mem_singleton_self _, hby⟩)
  · obtain ⟨⟨r, b'⟩, hm, rfl⟩ := List.mem_map.mp hb
    rw [innerBytes_eq, mem_dedup] at hm
    obtain ⟨y, hy, hiy⟩ := List.mem_filterMap.mp hm
    refine ⟨y, hy, ?_⟩
    rw [allBytes_eq, innerBytes_eq]
    refine List.mem_append_right _ (List.mem_map.mpr ⟨(r, b'), ?_, rfl⟩)
    rw [mem_dedup]
    exact List.mem_filterMap.mpr ⟨y, List.mem_singleton_self _, hiy⟩

/-- Every word that the parts of `Inv` decode is one that the `Rep` of some handle decodes. -/
theorem partWords_repWords {l : List H} {word : Ptr} (hw : word ∈ partWords D' v l) :
    ∃ y ∈ l, word ∈ repWords D' v y := by
  unfold partWords at hw
  rcases List.mem_append.mp hw with hw | hw
  · obtain ⟨y, hy, hwy⟩ := List.mem_filterMap.mp hw
    exact ⟨y, hy, List.mem_append_left _ (by simp [hwy])⟩
  · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw
    unfold ownerShares at hs
    rw [mem_dedup] at hs
    obtain ⟨b, hb, hbs⟩ := List.mem_filterMap.mp hs
    obtain ⟨y, hy, hby⟩ := mem_allBytes_split hb
    refine ⟨y, hy, List.mem_append_right _ (List.mem_filterMap.mpr ⟨b, hby, ?_⟩)⟩
    obtain ⟨ptr, len, kind⟩ := b
    cases kind with
    | static => cases hbs
    | heap _ _ _ => cases hbs
    | owner tag val c =>
      simp only [Option.map_eq_some_iff] at hbs
      obtain ⟨o, ho, rfl⟩ := hbs
      simp [shareWord, ho]

theorem filter_remove {α : Type} {p : α → Bool} {l1 l2 : List α} {x : α} (hx : p x = false) :
    (l1 ++ l2).filter p = (l1 ++ x :: l2).filter p := by
  simp [List.filter_append, List.filter_cons, hx]

end LiveFree

section LiveFree2

variable {F : List Nat} {w w' : World} {g : Ghost} {H1 H2 : List (Nat × H)} {e : Nat × H}

/--
The counting layer after a release by the holder of entry `e`: the release freed the cells
`F` and the entry leaves the ghost.
Premises, over the world `Live` reads (`lessOf w g`): the entry holds no `Bytes` and no
`Arc`, and its record, if any, counts it alone. No other handle reaches a view in `F`, decodes
a record of `F`, or owns a cell of `F`, no other token reaches a cell of `F` but a boxed
one, and every reference past the limit names the same count cell in both worlds.
Outcomes: a statement about worlds.
-/
theorem live_free (hlive : Live D (w, g)) (hheld : g.held = H1 ++ e :: H2)
    (hF : Freed F (cellsOf w) (cellsOf w'))
    (hover : ∀ o ∈ g.over, overCell D (cellsOf w') o.2 = overCell D (cellsOf w) o.2)
    (hxb : namedOf e.2 = none) (hxa : arcCell e.2 = none)
    (hxi : innerOf D (lessOf w g) e.2 = none)
    (hxr : ∀ r, recordId (wordOf (lessOf w g) e.2) = some r → tokens D (lessOf w g) g.handles r = 1)
    (hv : ∀ y ∈ (H1 ++ H2).map (·.2), (∀ word, y ≠ .token word) →
      ∀ c ∈ F, c ∈ viewAllocs D (lessOf w g) y → Boxed (lessOf w g) c)
    (hw : ∀ y ∈ (H1 ++ H2).map (·.2), ∀ word ∈ repWords D (lessOf w g) y,
      Spares D F (lessOf w g) word)
    (ho : ∀ c, H.own c ∈ (H1 ++ H2).map (·.2) → c ∉ F)
    (ht : ∀ y ∈ (H1 ++ H2).map (·.2), ∀ word, y = .token word → ∀ c ∈ F,
      c ∈ footH D (lessOf w g) y → Boxed (lessOf w g) c) :
    Live D (w', ⟨H1 ++ H2, g.over⟩) := by
  obtain ⟨hinv, harcs, hok⟩ := hlive
  have hF' : Freed F (lessOf w g) (cellsLess D (cellsOf w') g.over) := Freed.cellsLess hover hF
  have hhand : g.handles = H1.map (·.2) ++ e.2 :: H2.map (·.2) := by
    unfold Ghost.handles; rw [hheld]; simp
  have hl' : (H1 ++ H2).map (·.2) = H1.map (·.2) ++ H2.map (·.2) := List.map_append ..
  have hhand' : (⟨H1 ++ H2, g.over⟩ : Ghost).handles = H1.map (·.2) ++ H2.map (·.2) := hl'
  have hinv' : Rep.Inv D (lessOf w g) g.handles = true := hinv
  rw [hhand] at hinv' hxr
  rw [hl'] at hv hw ho ht
  obtain ⟨hreps, hcounts, hshares, hdisj, hsep⟩ := inv_parts hinv'
  have hpw : ∀ word ∈ partWords D (lessOf w g) (H1.map (·.2) ++ H2.map (·.2)),
      Spares D F (lessOf w g) word := by
    intro word hm
    obtain ⟨y, hy, hwy⟩ := partWords_repWords hm
    exact hw y hy word hwy
  obtain ⟨p1, p2, p3, p4, p5⟩ := parts_freed hF' hpw
  refine ⟨?_, ?_, hok⟩
  · show Rep.Inv D (cellsLess D (cellsOf w') g.over) (⟨H1 ++ H2, g.over⟩ : Ghost).handles = true
    rw [hhand']
    unfold Rep.Inv
    simp only [Bool.and_eq_true, List.all_eq_true]
    refine ⟨⟨⟨⟨fun y hy => ?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩
    · rw [repH_freed hF' (hv y hy) (hw y hy) (fun c hc => ho c (hc ▸ hy)) (ht y hy)]
      exact hreps y (mem_remove hy)
    · rw [p1]; exact countsOk_remove hcounts hxb hxi hxr
    · rw [p2, sharesOk_remove hxb hxi]; exact hshares
    · rw [p3]; exact disjoint_remove hdisj
    · rw [p4]; exact separate_remove hsep hxb hxi
  · -- the Arc counts read no record, and the references past the limit keep apart
    have hca : countAt (cellsOf w') = countAt (cellsOf w) := funext hF.count
    have hrefs : ∀ c, arcRefs ((H1 ++ H2) ++ g.over) c = arcRefs (g.held ++ g.over) c := by
      intro c
      unfold arcRefs
      rw [hheld, List.append_assoc, List.append_assoc, List.cons_append]
      rw [filter_remove (x := e)]
      cases he : e.2 <;> simp_all [arcCell]
    have hrefs' : ∀ c, arcRefs (H1 ++ H2) c = arcRefs g.held c := by
      intro c
      unfold arcRefs
      rw [hheld, filter_remove (x := e)]
      cases he : e.2 <;> simp_all [arcCell]
    have hsub : ∀ o ∈ (H1 ++ H2) ++ g.over, o ∈ g.held ++ g.over := by
      intro o ho'
      rw [hheld]
      simp only [List.mem_append, List.mem_cons] at ho' ⊢
      rcases ho' with (h | h) | h
      · exact .inl (.inl h)
      · exact .inl (.inr (.inr h))
      · exact .inr h
    unfold arcsOk at harcs ⊢
    simp only [Bool.and_eq_true, List.all_eq_true] at harcs ⊢
    obtain ⟨ha1, ha2⟩ := harcs
    refine ⟨fun o ho' => ?_, ?_⟩
    · have h1 := ha1 o (hsub o ho')
      split at h1 <;> simp_all
    · -- overApart: the claims of the rest were claims before, and the references past the
      -- limit keep their claims or lose those of freed records
      have hat : ∀ o ∈ g.over, ∀ word, o.2 = .token word →
          recordAt D (cellsOf w') word = recordAt D (cellsOf w) word := by
        intro o ho word hw
        apply hF.recordAt
        intro r hid hr
        have h1 := hover o ho
        rw [hw] at h1
        match word, hid with
        | .into r b s 0, rfl =>
          obtain ⟨x, -, hx'⟩ := hF.alloc_mem hr
          have hn : recordAt D (cellsOf w') (.into r b s 0) = none := by
            unfold Rep.recordAt
            simp [hx', freedOf]
          change (recordAt D (cellsOf w') _).map (·.2.refs.id) =
            (recordAt D (cellsOf w) _).map (·.2.refs.id) at h1
          rw [hn] at h1
          cases hq : recordAt D (cellsOf w) (.into r b s 0) with
          | none => rfl
          | some q => rw [hq] at h1; cases h1
      refine overApart_mono ha2 (fun _ he => he)
        (fun o ho => overStays_rec ((overApart_iff.mp ha2).2 o ho)
          (fun r _ => hF.recGone r) (fun word hw => hat o ho word hw) (Nat.le_of_eq hF.1.symm))
        (Nat.le_of_eq hF.1.symm) (fun y hy => .inl ?_)
      obtain ⟨x, hx, hyx⟩ := mem_heldClaims.mp hy
      refine mem_heldClaims.mpr ⟨x, ?_, claimsH_stays hF.recGone hF.ptr hyx⟩
      rw [hhand'] at hx
      rw [hhand]
      exact mem_remove hx

end LiveFree2

end Commonware.LawProof
