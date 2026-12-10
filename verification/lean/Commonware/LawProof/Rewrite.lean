import Commonware.LawProof.Sole
import Commonware.LawProof.Writes

/-!
# A write of bytes keeps the counting layer (L, for writes)

A write into the block of an `IoBufMut` (`put_slice`, the end of `as_mut`) changes one cell:
the bytes of a byte allocation. Its live flag, base, layout, writability and number of bytes
stay, and the bytes that were written stay written.

```text
 what Inv reads                 across such a write
 pointer cells, counts          the same: cell a holds an allocation, never a pointer or a count
 records (recordAt)             the same: cell a holds bytes, a record is typed
 heapBlock, provOk, live        the same: the allocation keeps its shape and size
 bytesAt p n is some            stays some: a written byte stays written
```

So every `Rep` that held still holds (`repH_mono`), and the parts of `Inv` that read no bytes
(`countsOk`, `sharesOk`, `disjoint`, `Separate`) keep their value (`Reads`). The handle that
wrote gets a new length, which those parts do not read either (`shape`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-! ## Decoding -/

theorem ptr_dec_none_of_alloc {v : Val} {x : Alloc} (h : (Cell.dec v : Option Alloc) = some x) :
    (Cell.dec v : Option Ptr) = none := by
  match v, h with
  | .unit, h => simp [Cell.dec] at h
  | .int _, h => simp [Cell.dec] at h
  | .pair _ .unit, h => simp [Cell.dec] at h
  | .pair _ (.int _), h => simp [Cell.dec] at h
  | .pair _ (.pair .unit _), h => simp [Cell.dec] at h
  | .pair _ (.pair (.int _) _), h => simp [Cell.dec] at h
  | .pair _ (.pair (.pair _ _) _), _ => rfl

theorem usize_dec_none_of_alloc {v : Val} {x : Alloc} (h : (Cell.dec v : Option Alloc) = some x) :
    (Cell.dec v : Option Usize) = none := by
  match v, h with
  | .unit, h => simp [Cell.dec] at h
  | .int _, h => simp [Cell.dec] at h
  | .pair _ _, _ => rfl

/-! ## The write -/

/-- The bytes `bl'` are as many as `bl`, and a byte written in `bl` is written in `bl'`. -/
def Grown (bl bl' : List (Option U8)) : Prop :=
  bl'.length = bl.length ∧
    ∀ (i : Nat) (u : U8), bl[i]? = some (some u) → ∃ u' : U8, bl'[i]? = some (some u')

/-- `w'` is `w` with new bytes in the byte allocation of cell `a`: every other cell is the same,
and cell `a` keeps its slot and its allocation but for its bytes (`Grown`). -/
def Rewrite (a : Nat) (w w' : World) : Prop :=
  w'.cells.length = w.cells.length ∧ (∀ c, c ≠ a → w'.cells[c]? = w.cells[c]?) ∧
    ∃ slot x bl bl', w.cells[a]? = some slot ∧ (Cell.dec slot.value : Option Alloc) = some x ∧
      x.content = .bytes bl ∧ Grown bl bl' ∧
      w'.cells[a]? = some { slot with value := Cell.enc ({ x with content := .bytes bl' } : Alloc) }

section Rewrite

variable {a : Nat} {w w' : World}

theorem Rewrite.toCells (h : Rewrite a w w') : Rewrite a (Rep.cellsOf w) (Rep.cellsOf w') := h

theorem Rewrite.ptr (h : Rewrite a w w') (c : Nat) :
    cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c := by
  obtain ⟨-, hother, slot, x, bl, bl', hs, hx, -, -, hs'⟩ := h
  unfold cellAs
  by_cases hc : c = a
  · subst hc
    rw [hs, hs']
    simp only [Option.bind_some]
    rw [ptr_dec_none_of_alloc hx, ptr_dec_none_of_alloc (Cell.dec_enc _)]
  · rw [hother c hc]

theorem Rewrite.usize (h : Rewrite a w w') (c : Nat) :
    cellAs (T := Usize) w' c = cellAs (T := Usize) w c := by
  obtain ⟨-, hother, slot, x, bl, bl', hs, hx, -, -, hs'⟩ := h
  unfold cellAs
  by_cases hc : c = a
  · subst hc
    rw [hs, hs']
    simp only [Option.bind_some]
    rw [usize_dec_none_of_alloc hx, usize_dec_none_of_alloc (Cell.dec_enc _)]
  · rw [hother c hc]

theorem Rewrite.count (h : Rewrite a w w') (c : Atomic Usize) :
    Rep.countAt w' c = Rep.countAt w c := by
  unfold Rep.countAt; rw [h.usize]

theorem Rewrite.alloc_ne (h : Rewrite a w w') {c : Nat} (hc : c ≠ a) :
    allocOf w' c = allocOf w c := by
  unfold allocOf cellAs; rw [h.2.1 c hc]

/-- The allocation of cell `a` before and after the write. -/
theorem Rewrite.alloc_a (h : Rewrite a w w') :
    ∃ x bl bl', allocOf w a = some x ∧ x.content = .bytes bl ∧ Grown bl bl' ∧
      allocOf w' a = some { x with content := .bytes bl' } := by
  obtain ⟨-, -, slot, x, bl, bl', hs, hx, hc, hg, hs'⟩ := h
  refine ⟨x, bl, bl', ?_, hc, hg, ?_⟩
  · unfold allocOf cellAs; rw [hs]; exact hx
  · unfold allocOf cellAs; rw [hs']; simp only [Option.bind_some]; exact Cell.dec_enc _

theorem Rewrite.isSome (h : Rewrite a w w') (c : Nat) :
    (allocOf w' c).isSome = (allocOf w c).isSome := by
  by_cases hc : c = a
  · subst hc
    obtain ⟨x, bl, bl', hx, -, -, hx'⟩ := h.alloc_a
    rw [hx, hx']; rfl
  · rw [h.alloc_ne hc]

theorem Rewrite.provOk (h : Rewrite a w w') (p : Ptr) : provOk w' p = provOk w p := by
  cases p with
  | addr _ => rfl
  | into c _ _ _ =>
    simp only [Rep.provOk]
    by_cases hc : c = a
    · subst hc
      obtain ⟨x, bl, bl', hx, -, -, hx'⟩ := h.alloc_a
      rw [hx, hx']; rfl
    · rw [h.alloc_ne hc]

theorem Rewrite.recordAt {D' : Decoders} (h : Rewrite a w w') (word : Ptr) :
    recordAt D' w' word = recordAt D' w word := by
  match word with
  | .addr _ => rfl
  | .into _ _ _ (_ + 1) => rfl
  | .into r b s 0 =>
    by_cases hr : r = a
    · subst hr
      obtain ⟨x, bl, bl', hx, hc, -, hx'⟩ := h.alloc_a
      simp only [Rep.recordAt, hx, hx', hc]
    · simp only [Rep.recordAt, h.alloc_ne hr]

theorem Rewrite.recordOf {D' : Decoders} (h : Rewrite a w w') (r : Nat) :
    recordOf D' w' r = recordOf D' w r := by
  by_cases hr : r = a
  · subst hr
    obtain ⟨x, bl, bl', hx, hc, -, hx'⟩ := h.alloc_a
    simp only [Rep.recordOf, hx, hx', hc, Option.bind_some]
  · simp only [Rep.recordOf, h.alloc_ne hr]

theorem Rewrite.heapBlock (h : Rewrite a w w') (c b : Nat) (l : Layout) :
    heapBlock w' c b l = heapBlock w c b l := by
  by_cases hc : c = a
  · subst hc
    obtain ⟨x, bl, bl', hx, hcx, hg, hx'⟩ := h.alloc_a
    have hlen : bl'.length = bl.length := hg.1
    simp only [Rep.heapBlock, hx, hx', hcx]
    rw [hlen]
  · simp only [Rep.heapBlock, h.alloc_ne hc]

theorem allInit_isSome_iff :
    ∀ {l : List (Option U8)}, (allInit l).isSome = true ↔ ∀ x ∈ l, x.isSome = true
  | [] => by simp [allInit]
  | b :: bs => by
    cases b with
    | none => simp [allInit]
    | some u =>
      have ih := allInit_isSome_iff (l := bs)
      cases hb : allInit bs with
      | none => rw [hb] at ih; simp [allInit, hb] at ih ⊢; exact ih
      | some xs => rw [hb] at ih; simp [allInit, hb] at ih ⊢; exact ih

theorem Grown.allInit {bl bl' : List (Option U8)} (h : Grown bl bl') (o n : Nat)
    (hw : (allInit ((bl.drop o).take n)).isSome = true) :
    (allInit ((bl'.drop o).take n)).isSome = true := by
  rw [allInit_isSome_iff] at hw ⊢
  intro x hx
  obtain ⟨i, hi⟩ := List.mem_iff_getElem?.mp hx
  rw [List.getElem?_take, List.getElem?_drop] at hi
  split at hi
  · rename_i hin
    have hlt : o + i < bl.length := by
      rw [← h.1]
      exact (List.getElem?_eq_some_iff.mp hi).1
    obtain ⟨y, hy⟩ : ∃ y, bl[o + i]? = some y := ⟨_, List.getElem?_eq_getElem hlt⟩
    have hym : y ∈ (bl.drop o).take n := by
      refine List.mem_iff_getElem?.mpr ⟨i, ?_⟩
      rw [List.getElem?_take, List.getElem?_drop, if_pos hin, hy]
    have hys := hw y hym
    obtain ⟨u, rfl⟩ := Option.isSome_iff_exists.mp hys
    obtain ⟨u', hu'⟩ := h.2 _ u hy
    rw [hu'] at hi
    cases hi
    rfl
  · cases hi

theorem Rewrite.bytesAt_mono (h : Rewrite a w w') {p : Ptr} {n : Nat}
    (hb : (bytesAt w p n).isSome) : (bytesAt w' p n).isSome := by
  unfold bytesAt at hb ⊢
  split
  · rfl
  · rename_i hn
    simp only [hn, ite_false] at hb
    match p with
    | .addr _ => simp at hb
    | .into c b s o =>
      simp only at hb ⊢
      by_cases hc : c = a
      · subst hc
        obtain ⟨x, bl, bl', hx, hcx, hg, hx'⟩ := h.alloc_a
        rw [hx] at hb
        rw [hx']
        simp only [Option.bind_some, Alloc.region, hcx] at hb ⊢
        by_cases hfit : x.live = true ∧ o + n ≤ bl.length
        · have hfit' : (x.live && decide (o + n ≤ bl'.length)) = true := by
            simp only [Bool.and_eq_true, decide_eq_true_eq, hg.1]; exact hfit
          have hfit0 : (x.live && decide (o + n ≤ bl.length)) = true := by
            simp only [Bool.and_eq_true, decide_eq_true_eq]; exact hfit
          simp only [hfit', hfit0, ite_true, Option.bind_some] at hb ⊢
          exact hg.allInit o n hb
        · have hfit0 : (x.live && decide (o + n ≤ bl.length)) = false := by
            simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
            by_cases hl : x.live = true
            · exact .inr fun h' => hfit ⟨hl, h'⟩
            · exact .inl (by simpa using hl)
          simp only [hfit0] at hb
          simp at hb
      · rw [h.alloc_ne hc]; exact hb

theorem Rewrite.bytesAt_eq (h : Rewrite a w w') {p : Ptr} (hp : allocId p ≠ some a) (n : Nat) :
    bytesAt w' p n = bytesAt w p n := by
  unfold bytesAt
  split
  · rfl
  · match p with
    | .addr _ => rfl
    | .into c b s o =>
      have hc : c ≠ a := fun he => hp (by rw [he]; rfl)
      simp only [h.alloc_ne hc]


theorem Rewrite.staticView_mono (h : Rewrite a w w') {p : Ptr} {n : Nat}
    (hs : staticView w p n = true) : staticView w' p n = true := by
  match p, hs with
  | .addr _, hs => simp [staticView] at hs
  | .into c b s o, hs =>
    simp only [staticView] at hs ⊢
    by_cases hc : c = a
    · subst hc
      obtain ⟨x, bl, bl', hx, hcx, hg, hx'⟩ := h.alloc_a
      rw [hx] at hs
      rw [hx']
      simp only [Bool.and_eq_true] at hs ⊢
      obtain ⟨⟨⟨⟨⟨⟨⟨hs1, hb⟩, hs2⟩, hs3⟩, hs4⟩, hs5⟩, hs6⟩, hs7⟩ := hs
      refine ⟨⟨⟨⟨⟨⟨⟨hs1, h.bytesAt_mono hb⟩, hs2⟩, hs3⟩, hs4⟩, hs5⟩, hs6⟩, ?_⟩
      rw [hcx] at hs7
      simpa only [hg.1] using hs7
    · rw [h.alloc_ne hc, h.bytesAt_eq (p := .into c b s o) (by simp [allocId, hc])]
      exact hs

theorem Rewrite.nativeView_mono (h : Rewrite a w w') {base : Ptr} {l : Layout} {p : Ptr} {n : Nat}
    {e : Option Nat} (hv : nativeView w base l p n e = true) :
    nativeView w' base l p n e = true := by
  match base, p, hv with
  | .into a0 b0 s0 0, .into a' b' s' o, hv =>
    simp only [nativeView, Bool.and_eq_true, h.heapBlock] at hv ⊢
    obtain ⟨hv1, hb⟩ := hv
    exact ⟨hv1, h.bytesAt_mono hb⟩
  | .into _ _ _ (_ + 1), _, hv => simp [nativeView] at hv
  | .addr _, _, hv => simp [nativeView] at hv
  | .into _ _ _ 0, .addr _, hv => simp [nativeView] at hv

theorem Rewrite.repBufCore_mono {D' : Decoders} (h : Rewrite a w w') {p : Ptr} {n : Nat}
    {word : Ptr} (hr : repBufCore D' w p n word = true) : repBufCore D' w' p n word = true := by
  unfold repBufCore at hr ⊢
  rw [h.provOk]
  simp only [Bool.and_eq_true] at hr ⊢
  refine ⟨hr.1, ?_⟩
  obtain ⟨-, hr⟩ := hr
  match word, p, hr with
  | .addr 0, p, hr =>
    simp only [Bool.and_eq_true, Bool.or_eq_true] at hr ⊢
    exact ⟨hr.1, hr.2.imp id h.staticView_mono⟩
  | .addr (d + 1), .into c b s o, hr =>
    simp only [Bool.and_eq_true, h.heapBlock] at hr ⊢
    exact ⟨hr.1, h.bytesAt_mono hr.2⟩
  | .addr (d + 1), .addr _, hr => simp at hr
  | .into r b s o, p, hr =>
    simp only at hr ⊢
    rw [h.recordAt]
    split
    · rename_i r' refs base l' hrec
      rw [hrec] at hr
      simp only [Bool.and_eq_true, h.count] at hr ⊢
      exact ⟨hr.1, h.nativeView_mono hr.2⟩
    · rename_i hne
      split at hr
      · rename_i r' refs base l' hrec
        exact absurd hrec (hne r' refs base l')
      · exact hr

theorem Rewrite.repBytes_mono {D' : Decoders} (h : Rewrite a w w') {b : Bytes}
    (hr : repBytes D' w b = true) : repBytes D' w' b = true := by
  unfold repBytes at hr ⊢
  rw [h.provOk]
  simp only [Bool.and_eq_true] at hr ⊢
  refine ⟨hr.1, ?_⟩
  obtain ⟨-, hr⟩ := hr
  rcases hk : b.kind with _ | ⟨base, l', cnt⟩ | ⟨tag, val, cnt⟩
  · simp only [hk, Bool.or_eq_true] at hr ⊢
    exact hr.imp id h.staticView_mono
  · simp only [hk, Bool.and_eq_true, h.count] at hr ⊢
    exact ⟨hr.1, h.nativeView_mono hr.2⟩
  · simp only [hk, Bool.and_eq_true, h.count] at hr ⊢
    refine ⟨hr.1, ?_⟩
    obtain ⟨-, hr⟩ := hr
    split at hr
    · rename_i o ho
      simp only [Bool.and_eq_true] at hr ⊢
      exact ⟨⟨h.repBufCore_mono hr.1.1, hr.1.2⟩, h.bytesAt_mono hr.2⟩
    · cases hr

theorem Rewrite.repBuf_mono {D' : Decoders} (h : Rewrite a w w') {p : Ptr} {n : Nat}
    {word : Ptr} (hr : repBuf D' w p n word = true) : repBuf D' w' p n word = true := by
  unfold repBuf at hr ⊢
  simp only [Bool.or_eq_true] at hr ⊢
  rcases hr with hr | hr
  · exact .inl (h.repBufCore_mono hr)
  · refine .inr ?_
    rw [h.recordAt]
    split at hr
    · rename_i r' refs bs hrec
      simp only [Bool.and_eq_true, h.provOk, h.count] at hr ⊢
      obtain ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩ := hr
      exact ⟨⟨⟨⟨h1, h2⟩, h3⟩, h.repBytes_mono h4⟩, h.bytesAt_mono h5⟩
    · cases hr

theorem Rewrite.repMut_mono {D' : Decoders} (h : Rewrite a w w') {p : Ptr} {n cap : Nat}
    {word : Ptr} (hr : repMut D' w p n cap word = true) : repMut D' w' p n cap word = true := by
  unfold repMut at hr ⊢
  rw [h.provOk]
  simp only [Bool.and_eq_true] at hr ⊢
  refine ⟨hr.1, ?_⟩
  obtain ⟨-, hr⟩ := hr
  match word, p, hr with
  | .addr 0, p, hr => exact hr
  | .addr (d + 1), .into c b s o, hr =>
    simp only [Bool.and_eq_true, h.heapBlock] at hr ⊢
    exact ⟨hr.1, h.bytesAt_mono hr.2⟩
  | .addr (d + 1), .addr _, hr => simp at hr
  | .into r b s o, p, hr =>
    simp only at hr ⊢
    rw [h.recordAt]
    split
    · rename_i r' refs base l' hrec
      rw [hrec] at hr
      simp only [Bool.and_eq_true, h.count] at hr ⊢
      exact ⟨hr.1, h.nativeView_mono hr.2⟩
    · rename_i hne
      split at hr
      · rename_i r' refs base l' hrec
        exact absurd hrec (hne r' refs base l')
      · exact hr

/-- A write of bytes keeps the storage check of a record. -/
theorem Rewrite.storageOk_mono {D' : Decoders} (h : Rewrite a w w') {st : StorageV}
    (hs : storageOk D' w st = true) : storageOk D' w' st = true := by
  match st, hs with
  | .native (.into c b s 0) l, hs =>
    rw [storageOk_native] at hs ⊢
    rw [h.heapBlock]
    exact hs
  | .native (.into _ _ _ (_ + 1)) _, hs => exact hs
  | .native (.addr _) _, hs => exact hs
  | .external b, hs =>
    rw [storageOk_external] at hs ⊢
    exact h.repBytes_mono hs

/-- A write of bytes keeps the `Rep` of every handle. -/
theorem Rewrite.repH_mono {D' : Decoders} (h : Rewrite a w w') {y : H}
    (hr : repH D' w y = true) : repH D' w' y = true := by
  cases y with
  | buf p n c =>
    simp only [repH, Option.any_eq_true, h.ptr] at hr ⊢
    obtain ⟨word, hw, hrb⟩ := hr
    exact ⟨word, hw, h.repBuf_mono hrb⟩
  | bufMut p n cap word => exact h.repMut_mono hr
  | bytes b => exact h.repBytes_mono hr
  | token word =>
    simp only [repH, h.recordAt] at hr ⊢
    split at hr
    · rename_i r rec hrec
      simp only [h.count, Bool.and_eq_true] at hr ⊢
      exact ⟨hr.1, h.storageOk_mono hr.2⟩
    · cases hr
  | own c =>
    rw [repH_own_iff] at hr ⊢
    obtain ⟨⟨hc, hlive⟩, hlk⟩ := hr
    have hc' : c < w'.cells.length := by rw [h.1]; exact hc
    by_cases hca : c = a
    · subst hca
      obtain ⟨x, bl, bl', hx, -, -, hx'⟩ := h.alloc_a
      rw [hx] at hlive
      refine ⟨⟨hc', by rw [hx']; exact hlive⟩, looks_own_of hc' fun refs b hro => ?_⟩
      simp [Rep.recordOf, hx'] at hro
    · have ha := h.alloc_ne hca
      exact ⟨⟨hc', by rw [ha]; exact hlive⟩,
        looks_own_mono (recordOf_local ha) (Nat.le_of_eq h.1.symm) hlk⟩
  | arc c => rfl
  | weak c => rfl

end Rewrite


/-! ## The parts of Inv that read no bytes -/

section Reads

variable {D' : Decoders} {w w' : World}

/-- What the parts of `Inv` other than `Rep` read: pointer cells, records and counts. -/
structure Reads (D' : Decoders) (w w' : World) : Prop where
  ptrs : ∀ c, cellAs (T := Ptr) w' c = cellAs (T := Ptr) w c
  recs : ∀ word, recordAt D' w' word = recordAt D' w word
  cnts : ∀ c, countAt w' c = countAt w c

theorem Rewrite.reads {a : Nat} (h : Rewrite a w w') : Reads D' w w' :=
  ⟨h.ptr, h.recordAt, h.count⟩

theorem Reads.parts (h : Reads D' w w') :
    (∀ l, countsOk D' w' l = countsOk D' w l) ∧ (∀ l, sharesOk D' w' l = sharesOk D' w l) ∧
      (∀ l, disjoint D' w' l = disjoint D' w l) ∧ (∀ l, Separate D' w' l = Separate D' w l) := by
  have hwo : wordOf w' = wordOf w := funext fun y => by cases y <;> simp [wordOf, h.ptrs]
  have hra : recordAt D' w' = recordAt D' w := funext h.recs
  have hca : countAt w' = countAt w := funext h.cnts
  have hin : innerBytes D' w' = innerBytes D' w := by funext l; unfold innerBytes; rw [hwo, hra]
  have hab : allBytes D' w' = allBytes D' w := by funext l; unfold allBytes; rw [hin]
  have hos : ownerShares D' w' = ownerShares D' w := by funext l; unfold ownerShares; rw [hab]
  have hto : tokens D' w' = tokens D' w := by funext l r; unfold tokens; rw [hwo, hos]
  have hre : records D' w' = records D' w := by funext l; unfold records; rw [hwo, hos, hra]
  have hov : ownerViews D' w' = ownerViews D' w := by funext l; unfold ownerViews; rw [hab]
  have hcl : claims D' w' = claims D' w := by funext l; unfold claims; rw [hwo, hov, hre, hab]
  have hcc : countCells D' w' = countCells D' w := by funext l; unfold countCells; rw [hre, hab]
  have hso : soleAlloc w' = soleAlloc w := by funext y; unfold soleAlloc; rw [hwo]
  have hva : viewAllocs D' w' = viewAllocs D' w := by funext y; unfold viewAllocs; rw [hab]
  refine ⟨fun l => ?_, fun l => ?_, fun l => ?_, fun l => ?_⟩
  · unfold countsOk; rw [hwo, hos, hra, hca, hto]
  · unfold sharesOk; rw [hab, hca]
  · unfold disjoint; rw [hso, hva]
  · unfold Separate; rw [hcl, hcc, hre]

/-- The count cells of named handles read no count and no length. -/
theorem Reads.countCells_eq (h : Reads D' w w') : countCells D' w' = countCells D' w := by
  have hwo : wordOf w' = wordOf w := funext fun y => by cases y <;> simp [wordOf, h.ptrs]
  have hra : recordAt D' w' = recordAt D' w := funext h.recs
  have hin : innerBytes D' w' = innerBytes D' w := by funext l; unfold innerBytes; rw [hwo, hra]
  have hab : allBytes D' w' = allBytes D' w := by funext l; unfold allBytes; rw [hin]
  have hos : ownerShares D' w' = ownerShares D' w := by funext l; unfold ownerShares; rw [hab]
  have hre : records D' w' = records D' w := by funext l; unfold records; rw [hwo, hos, hra]
  funext l; unfold countCells; rw [hre, hab]

end Reads

/-! ## The parts of Inv that read no length -/

/-- A handle with the length of an `IoBufMut` forgotten. Only `Rep` reads that length. -/
def shape : H → H
  | .bufMut p _ cap word => .bufMut p 0 cap word
  | y => y

section Shape

variable {D' : Decoders} {w : World}

@[simp] theorem wordOf_shape (y : H) : wordOf w (shape y) = wordOf w y := by cases y <;> rfl
@[simp] theorem viewAlloc_shape (y : H) : viewAlloc (shape y) = viewAlloc y := by
  cases y with
  | bufMut p _ _ _ => cases p <;> rfl
  | _ => rfl
@[simp] theorem soleAlloc_mapShape (y : H) : soleAlloc w (shape y) = soleAlloc w y := by
  cases y with
  | bufMut p _ _ word => cases p <;> cases word <;> rfl
  | _ => rfl

theorem filterMap_map_shape {β : Type} (f : H → Option β) (hf : ∀ y, f (shape y) = f y)
    (l : List H) : (l.map shape).filterMap f = l.filterMap f := by
  rw [List.filterMap_map]
  congr 1
  funext y
  exact hf y

theorem own_mem_mapShape {l : List H} {c : Nat} : H.own c ∈ l.map shape ↔ H.own c ∈ l := by
  rw [List.mem_map]
  constructor
  · rintro ⟨y, hy, he⟩
    cases y <;> cases he
    exact hy
  · exact fun h => ⟨_, h, rfl⟩

theorem arcCells_mapShape (l : List H) : arcCells (l.map shape) = arcCells l :=
  filterMap_map_shape arcCell (fun y => by cases y <;> rfl) l

theorem filterMap_congr' {α β : Type} {f g : α → Option β} {l : List α}
    (h : ∀ x ∈ l, f x = g x) : l.filterMap f = l.filterMap g := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.filterMap_cons]
    rw [h x (List.mem_cons_self ..), ih fun y hy => h y (List.mem_cons_of_mem _ hy)]

theorem innerBytes_mapShape (l : List H) : innerBytes D' w (l.map shape) = innerBytes D' w l := by
  unfold innerBytes
  rw [filterMap_map_shape _ (fun y => by simp only [wordOf_shape])]

theorem allBytes_mapShape (l : List H) : allBytes D' w (l.map shape) = allBytes D' w l := by
  unfold allBytes
  rw [innerBytes_mapShape, filterMap_map_shape _ (fun y => by cases y <;> rfl)]

theorem ownerShares_mapShape (l : List H) :
    ownerShares D' w (l.map shape) = ownerShares D' w l := by
  unfold ownerShares; rw [allBytes_mapShape]

theorem tokens_mapShape (l : List H) (r : Nat) : tokens D' w (l.map shape) r = tokens D' w l r := by
  unfold tokens
  rw [ownerShares_mapShape, List.filter_map, List.length_map]
  congr 3
  funext y
  simp only [Function.comp_apply, wordOf_shape]

theorem records_mapShape (l : List H) : records D' w (l.map shape) = records D' w l := by
  unfold records
  rw [ownerShares_mapShape, filterMap_map_shape _ (fun y => wordOf_shape y)]

theorem ownerViews_mapShape (l : List H) : ownerViews D' w (l.map shape) = ownerViews D' w l := by
  unfold ownerViews; rw [allBytes_mapShape]

theorem claims_mapShape (l : List H) : claims D' w (l.map shape) = claims D' w l := by
  unfold claims
  rw [ownerViews_mapShape, records_mapShape, allBytes_mapShape, List.length_map]
  congr 1; congr 1; congr 1
  apply filterMap_congr'
  intro i _
  rw [List.getElem?_map]
  cases l[i]? with
  | none => rfl
  | some y => simp only [Option.map_some, wordOf_shape, viewAlloc_shape]

theorem countCells_mapShape (l : List H) : countCells D' w (l.map shape) = countCells D' w l := by
  unfold countCells; rw [records_mapShape, allBytes_mapShape]

theorem viewAllocs_mapShape (y : H) : viewAllocs D' w (shape y) = viewAllocs D' w y := by
  unfold viewAllocs
  rw [viewAlloc_shape]
  have : allBytes D' w [shape y] = allBytes D' w [y] := allBytes_mapShape [y]
  rw [this]

theorem countsOk_shape (l : List H) : countsOk D' w (l.map shape) = countsOk D' w l := by
  unfold countsOk
  rw [ownerShares_mapShape, filterMap_map_shape _ (fun y => wordOf_shape y)]
  simp only [tokens_mapShape]

theorem sharesOk_shape (l : List H) : sharesOk D' w (l.map shape) = sharesOk D' w l := by
  unfold sharesOk; rw [allBytes_mapShape]

theorem disjoint_mapShape (l : List H) : disjoint D' w (l.map shape) = disjoint D' w l := by
  unfold disjoint
  rw [List.length_map]
  congr 1
  funext i
  congr 1
  funext j
  rw [List.getElem?_map, List.getElem?_map]
  cases l[i]? <;> cases l[j]? <;> simp [soleAlloc_mapShape, viewAllocs_mapShape]

theorem Separate_shape (l : List H) : Separate D' w (l.map shape) = Separate D' w l := by
  have ho : ownerCells (l.map shape) = ownerCells l := by
    unfold ownerCells; rw [filterMap_map_shape _ (fun y => by cases y <;> rfl)]
  have ha : arcCells (l.map shape) = arcCells l := by
    unfold arcCells; rw [filterMap_map_shape _ (fun y => by cases y <;> rfl)]
  have hv : (l.map shape).filterMap viewAlloc = l.filterMap viewAlloc :=
    filterMap_map_shape _ viewAlloc_shape l
  unfold Separate
  rw [claims_mapShape, countCells_mapShape, records_mapShape, ho, ha, hv,
    filterMap_map_shape _ (fun y => by cases y <;> rfl)]

/-- The parts of `Inv` other than `Rep` keep their value when the length of one handle changes. -/
theorem parts_set {l : List H} {k : Nat} {x y : H} (hk : l[k]? = some x) (hs : shape y = shape x) :
    countsOk D' w (l.set k y) = countsOk D' w l ∧ sharesOk D' w (l.set k y) = sharesOk D' w l ∧
      disjoint D' w (l.set k y) = disjoint D' w l ∧
        Separate D' w (l.set k y) = Separate D' w l := by
  have hm : (l.set k y).map shape = l.map shape := by
    rw [List.map_set, hs]
    obtain ⟨hlt, hx⟩ := List.getElem?_eq_some_iff.mp hk
    have : (l.map shape)[k]'(by simpa using hlt) = shape x := by simp [hx]
    rw [← this, List.set_getElem_self]
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [← countsOk_shape, hm, countsOk_shape]
  · rw [← sharesOk_shape, hm, sharesOk_shape]
  · rw [← disjoint_mapShape, hm, disjoint_mapShape]
  · rw [← Separate_shape, hm, Separate_shape]

end Shape


/-! ## The counting layer across the write -/

section Live

variable {a : Nat} {w w' : World}

theorem Rewrite.lowerCount {v v' : World} (h : Rewrite a v v') (c : Nat) :
    Rewrite a (lowerCount v c) (lowerCount v' c) := by
  by_cases hc : c = a
  · subst hc
    obtain ⟨slot, x, bl, bl', hs, hx, -, -, hs'⟩ := h.2.2
    have h1 : cellAs (T := Usize) v c = none := by
      unfold cellAs; rw [hs]; exact usize_dec_none_of_alloc hx
    have h2 : cellAs (T := Usize) v' c = none := by
      unfold cellAs; rw [hs']; exact usize_dec_none_of_alloc (Cell.dec_enc _)
    have e1 : Rep.lowerCount v c = v := by
      unfold Rep.lowerCount; rw [h1]; cases v.cells[c]? <;> rfl
    have e2 : Rep.lowerCount v' c = v' := by
      unfold Rep.lowerCount; rw [h2]; cases v'.cells[c]? <;> rfl
    rw [e1, e2]; exact h
  · obtain ⟨hlen, hother, slot, x, bl, bl', hs, hx, hcx, hg, hs'⟩ := h
    have hcc : v'.cells[c]? = v.cells[c]? := hother c hc
    have hcu : cellAs (T := Usize) v' c = cellAs (T := Usize) v c := by unfold cellAs; rw [hcc]
    unfold Rep.lowerCount
    rw [hcc, hcu]
    split
    · rename_i slot0 u _ _
      refine ⟨by simp [hlen], fun c' hc' => ?_, slot, x, bl, bl', ?_, hx, hcx, hg, ?_⟩
      · simp only [List.getElem?_set, hlen]
        split
        · rfl
        · exact hother c' hc'
      · simp only [List.getElem?_set, if_neg hc]; exact hs
      · simp only [List.getElem?_set, if_neg hc]; exact hs'
    · exact ⟨hlen, hother, slot, x, bl, bl', hs, hx, hcx, hg, hs'⟩

theorem Rewrite.cellsLess (h : Rewrite a (Rep.cellsOf w) (Rep.cellsOf w'))
    (over : List (Nat × H)) :
    Rewrite a (Rep.cellsLess D (Rep.cellsOf w) over) (Rep.cellsLess D (Rep.cellsOf w') over) := by
  have ho : overCell D (Rep.cellsOf w') = overCell D (Rep.cellsOf w) := by
    funext y; cases y <;> simp [overCell, h.recordAt]
  unfold Rep.cellsLess
  rw [ho]
  suffices hgen : ∀ v v', Rewrite a v v' →
      Rewrite a (over.foldl (fun v e => match overCell D (Rep.cellsOf w) e.2 with
        | some c => Rep.lowerCount v c
        | none => v) v)
        (over.foldl (fun v e => match overCell D (Rep.cellsOf w) e.2 with
        | some c => Rep.lowerCount v c
        | none => v) v') from hgen _ _ h
  induction over with
  | nil => intro v v' hv; exact hv
  | cons e es ih =>
    intro v v' hv
    simp only [List.foldl_cons]
    apply ih
    split
    · exact hv.lowerCount _
    · exact hv

/-- An entry with the length of an `IoBufMut` forgotten. -/
def eshape (e : Nat × H) : Nat × H := (e.1, shape e.2)

theorem arcsOk_eshape (v : World) (held over : List (Nat × H)) :
    arcsOk D v ⟨held.map eshape, over⟩ = arcsOk D v ⟨held, over⟩ := by
  have hr : ∀ c, arcRefs (held.map eshape ++ over) c = arcRefs (held ++ over) c := by
    intro c
    unfold arcRefs
    rw [List.filter_append, List.filter_append, List.length_append, List.length_append,
      List.filter_map, List.length_map]
    congr 2
    apply List.filter_congr
    intro e _
    obtain ⟨i, y⟩ := e
    cases y <;> rfl
  have hr' : ∀ c, arcRefs (held.map eshape) c = arcRefs held c := by
    intro c
    unfold arcRefs
    rw [List.filter_map, List.length_map]
    congr 1
    apply List.filter_congr
    intro e _
    obtain ⟨i, y⟩ := e
    cases y <;> rfl
  have hh : Ghost.handles ⟨held.map eshape, over⟩ = (Ghost.handles ⟨held, over⟩).map shape := by
    simp [Ghost.handles, eshape, List.map_map, Function.comp_def]
  have hcl : heldClaims D v (Ghost.handles ⟨held.map eshape, over⟩) =
      heldClaims D v (Ghost.handles ⟨held, over⟩) := by
    rw [hh]
    unfold heldClaims
    rw [List.flatMap_map]
    congr 1
    funext y
    cases y <;> rfl
  have hov : overApart D v ⟨held.map eshape, over⟩ = overApart D v ⟨held, over⟩ :=
    overApart_congr (fun y => by rw [hcl]) rfl (fun _ => rfl) (fun _ => rfl) rfl
  unfold arcsOk
  rw [hov]
  congr 1
  simp only [List.all_append, List.all_map, hr, hr']
  congr 2
  funext e
  obtain ⟨i, y⟩ := e
  cases y <;> rfl

/--
A write of bytes to cell `a` keeps the counting layer, when one held entry is replaced by an
entry of the same task and shape whose `Rep` holds afterwards: the writer with its new length.
-/
theorem live_rewrite (hr : Rewrite a (cellsOf w) (cellsOf w')) {g : Ghost} {k : Nat}
    {e e' : Nat × H} (hk : g.held[k]? = some e) (he1 : e'.1 = e.1)
    (hshape : shape e'.2 = shape e.2)
    (hrep : repH D (cellsLess D (cellsOf w') g.over) e'.2 = true) (hlive : Live D (w, g)) :
    Live D (w', ⟨g.held.set k e', g.over⟩) := by
  obtain ⟨hinv, harcs, hover⟩ := hlive
  have hv := hr.cellsLess g.over
  have hkh : g.handles[k]? = some e.2 := by
    unfold Ghost.handles; rw [List.getElem?_map, hk]; rfl
  have hset : (⟨g.held.set k e', g.over⟩ : Ghost).handles = g.handles.set k e'.2 := by
    unfold Ghost.handles; simp [List.map_set]
  refine ⟨?_, ?_, hover⟩
  · show Rep.Inv D (cellsLess D (cellsOf w') g.over) (⟨g.held.set k e', g.over⟩ : Ghost).handles
      = true
    rw [hset]
    obtain ⟨hreps, hcounts, hshares, hdisj, hsep⟩ := inv_parts hinv
    obtain ⟨p1, p2, p3, p4⟩ := parts_set (D' := D) (w := cellsLess D (cellsOf w') g.over) hkh hshape
    obtain ⟨q1, q2, q3, q4⟩ := (hv.reads (D' := D)).parts
    unfold Rep.Inv
    simp only [Bool.and_eq_true, List.all_eq_true]
    refine ⟨⟨⟨⟨fun y hy => ?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩
    · obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hy
      rw [List.getElem?_set] at hj
      split at hj
      · split at hj
        · cases hj; exact hrep
        · cases hj
      · exact hv.repH_mono (hreps y (List.mem_of_getElem? hj))
    · rw [p1, q1]; exact hcounts
    · rw [p2, q2]; exact hshares
    · rw [p3, q3]; exact hdisj
    · rw [p4, q4]; exact hsep
  · have hc : arcsOk D (cellsOf w') g = arcsOk D (cellsOf w) g := by
      have hca : countAt (cellsOf w') = countAt (cellsOf w) := funext hr.count
      have hov : overApart D (cellsOf w') g = overApart D (cellsOf w) g :=
        overApart_congr_rec (fun _ => Iff.rfl) rfl hr.recordAt hr.recordOf hr.ptr hr.1
      unfold arcsOk; rw [hca, hov]
    have hm : (g.held.set k e').map eshape = g.held.map eshape := by
      rw [List.map_set]
      obtain ⟨hlt, hx⟩ := List.getElem?_eq_some_iff.mp hk
      have h1 : eshape e' = eshape e := by
        unfold eshape; rw [he1, hshape]
      have : (g.held.map eshape)[k]'(by simpa using hlt) = eshape e := by simp [hx]
      rw [h1, ← this, List.set_getElem_self]
    rw [← arcsOk_eshape, hm, arcsOk_eshape]
    rw [← hc] at harcs
    exact harcs

end Live

end Commonware.LawProof
