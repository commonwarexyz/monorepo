import Commonware.LawProof.Promote
import Commonware.LawProof.BlockRec

/-!
# The counting layer after the promotion of a descriptor

The generated `OwnerCell::promote` boxes a record over the block of a descriptor `IoBuf` and
stores the record word in the owner cell. The handle keeps its view. Its block changes holder:
the handle held it as a descriptor, the new record holds it now.

```text
 cell      0 ....... c ....... a ....... n-1 | n            | n+1
 before    descriptor word in c, block a     |              |
 after     record word in c, block a         | count: 1     | record (count n, native block a)
```

The proof reads the promotion as two steps. With the count at 1 the record counts exactly the
handle (`live_desc_record`). The generated code stores 2: the second reference is the token of the
clone or slice in flight, one count step later (`live_count_up`).

A reference past the limit whose word named no record before can name the new record. It lowered
no count, so the ghost drops it first (`keepOver`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## A new word in an owner cell -/

/-- `v'` is `v` with the word in cell `c` replaced by another word. -/
def SetWord (c : Nat) (v v' : World) : Prop :=
  ∃ s s', v.cells[c]? = some s ∧ (Cell.dec s.value : Option Ptr).isSome ∧
    (Cell.dec s'.value : Option Ptr).isSome ∧ v'.cells = v.cells.set c s'

section SetWord

variable {c : Nat} {v v' : World}

theorem SetWord.length (h : SetWord c v v') : v'.cells.length = v.cells.length := by
  obtain ⟨s, s', -, -, -, he⟩ := h
  rw [he, List.length_set]

theorem SetWord.cell_ne (h : SetWord c v v') {j : Nat} (hj : j ≠ c) :
    v'.cells[j]? = v.cells[j]? := by
  obtain ⟨s, s', -, -, -, he⟩ := h
  rw [he, List.getElem?_set_ne (Ne.symm hj)]

/-- Both slots of cell `c` decode as words, so as no allocation and no count. -/
theorem SetWord.slots (h : SetWord c v v') :
    (Rep.cellAs (T := Alloc) v c = none ∧ Rep.cellAs (T := Alloc) v' c = none) ∧
      (Rep.cellAs (T := Usize) v c = none ∧ Rep.cellAs (T := Usize) v' c = none) := by
  obtain ⟨s, s', hs, h1, h2, he⟩ := h
  have hlt : c < v.cells.length := (List.getElem?_eq_some_iff.mp hs).1
  obtain ⟨p, hp⟩ := Option.isSome_iff_exists.mp h1
  obtain ⟨p', hp'⟩ := Option.isSome_iff_exists.mp h2
  have e : v'.cells[c]? = some s' := by rw [he, List.getElem?_set_self hlt]
  unfold Rep.cellAs
  rw [hs, e, Option.bind_some, Option.bind_some, Option.bind_some, Option.bind_some,
    alloc_dec_none_of_ptr hp, alloc_dec_none_of_ptr hp', usize_dec_none_of_ptr hp,
    usize_dec_none_of_ptr hp']
  exact ⟨⟨rfl, rfl⟩, rfl, rfl⟩

theorem SetWord.alloc (h : SetWord c v v') (a : Nat) : allocOf v' a = allocOf v a := by
  by_cases ha : a = c
  · subst ha
    obtain ⟨⟨h1, h2⟩, -⟩ := h.slots
    exact h2.trans h1.symm
  · unfold allocOf Rep.cellAs
    rw [h.cell_ne ha]

theorem SetWord.usize (h : SetWord c v v') (j : Nat) :
    Rep.cellAs (T := Usize) v' j = Rep.cellAs (T := Usize) v j := by
  by_cases hj : j = c
  · subst hj
    obtain ⟨-, h1, h2⟩ := h.slots
    exact h2.trans h1.symm
  · unfold Rep.cellAs
    rw [h.cell_ne hj]

theorem SetWord.count (h : SetWord c v v') (cnt : Atomic Usize) :
    countAt v' cnt = countAt v cnt := by
  unfold countAt
  rw [h.usize]

theorem SetWord.ptr_ne (h : SetWord c v v') {j : Nat} (hj : j ≠ c) :
    Rep.cellAs (T := Ptr) v' j = Rep.cellAs (T := Ptr) v j := by
  unfold Rep.cellAs
  rw [h.cell_ne hj]

theorem SetWord.toCells (h : SetWord c v v') : SetWord c (cellsOf v) (cellsOf v') := h

theorem lowerCount_of_none {u : World} {j : Nat} (hj : Rep.cellAs (T := Usize) u j = none) :
    Rep.lowerCount u j = u := by
  unfold Rep.lowerCount
  rw [hj]
  split <;> first | rfl | simp_all

theorem SetWord.lowerCount (h : SetWord c v v') (j : Nat) :
    SetWord c (Rep.lowerCount v j) (Rep.lowerCount v' j) := by
  by_cases hj : j = c
  · subst hj
    obtain ⟨-, h1, h2⟩ := h.slots
    rw [lowerCount_of_none h1, lowerCount_of_none h2]
    exact h
  · obtain ⟨s, s', hs, h1, h2, he⟩ := h
    have hcj := SetWord.cell_ne ⟨s, s', hs, h1, h2, he⟩ hj
    have huj := SetWord.usize ⟨s, s', hs, h1, h2, he⟩ j
    unfold Rep.lowerCount
    rw [hcj, huj]
    cases hsj : v.cells[j]? with
    | none => exact ⟨s, s', hs, h1, h2, he⟩
    | some sj =>
      cases huv : Rep.cellAs (T := Usize) v j with
      | none => exact ⟨s, s', hs, h1, h2, he⟩
      | some u =>
        refine ⟨s, s', ?_, h1, h2, ?_⟩
        · show (v.cells.set j _)[c]? = some s
          rw [List.getElem?_set_ne hj]
          exact hs
        · show v'.cells.set j _ = (v.cells.set j _).set c s'
          rw [he]
          exact List.set_comm _ _ (Ne.symm hj)

theorem SetWord.cellsLess {D' : Decoders} (h : SetWord c v v') (over : List (Nat × H)) :
    SetWord c (Rep.cellsLess D' (cellsOf v) over) (Rep.cellsLess D' (cellsOf v') over) := by
  have ho : overCell D' (cellsOf v') = overCell D' (cellsOf v) :=
    overCell_shape fun a => h.toCells.alloc a
  unfold Rep.cellsLess
  rw [ho]
  suffices hgen : ∀ u u', SetWord c u u' →
      SetWord c (over.foldl (fun u0 e => match overCell D' (cellsOf v) e.2 with
        | some k => Rep.lowerCount u0 k
        | none => u0) u)
        (over.foldl (fun u0 e => match overCell D' (cellsOf v) e.2 with
        | some k => Rep.lowerCount u0 k
        | none => u0) u') from hgen _ _ h.toCells
  induction over with
  | nil => intro u u' hu; exact hu
  | cons e es ih =>
    intro u u' hu
    simp only [List.foldl_cons]
    apply ih
    split
    · exact hu.lowerCount _
    · exact hu

end SetWord

/-! ## A handle whose word names a native record or no record -/

section Cons

variable {D' : Decoders} {u : World} {l : List H} {x : H} {word : Ptr} {r : Nat}
  {cnt : Atomic Usize} {base : Ptr} {lay : Layout}

theorem innerOf_native (hxw : wordOf u x = some word)
    (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩)) :
    innerOf D' u x = none := by
  unfold innerOf
  rw [hxw, Option.bind_some, hrec]

theorem innerOf_noRec (hxr : ∀ word, wordOf u x = some word → Rep.recordAt D' u word = none) :
    innerOf D' u x = none := by
  unfold innerOf
  cases h : wordOf u x with
  | none => rfl
  | some word => rw [Option.bind_some, hxr word h]

theorem allBytes_cons (hxb : namedOf x = none) (hxi : innerOf D' u x = none) :
    allBytes D' u (x :: l) = allBytes D' u l := by
  have h := allBytes_remove (D' := D') (w := u) (l1 := []) (l2 := l) hxb hxi
  simp only [List.nil_append] at h
  exact h.symm

theorem ownerShares_cons (hxb : namedOf x = none) (hxi : innerOf D' u x = none) :
    ownerShares D' u (x :: l) = ownerShares D' u l := by
  unfold ownerShares
  rw [allBytes_cons hxb hxi]

theorem ownerViews_cons (hxb : namedOf x = none) (hxi : innerOf D' u x = none) :
    ownerViews D' u (x :: l) = ownerViews D' u l := by
  unfold ownerViews
  rw [allBytes_cons hxb hxi]

theorem tokens_consRec (hxb : namedOf x = none) (hxw : wordOf u x = some word)
    (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩)) (r' : Nat) :
    tokens D' u (x :: l) r' = (if r = r' then 1 else 0) + tokens D' u l r' := by
  have hid : recordId (wordOf u x) = some r := by rw [hxw]; exact recordId_of_recordAt hrec
  unfold tokens
  rw [ownerShares_cons hxb (innerOf_native hxw hrec), List.filter_cons, hid]
  by_cases h : r = r'
  · subst h
    simp only [beq_self_eq_true, ↓reduceIte, List.length_cons]
    omega
  · have hne : (some r == some r') = false := by simp [h]
    simp only [hne, Bool.false_eq_true, ↓reduceIte, h, Nat.zero_add]

theorem tokens_consNone (hxb : namedOf x = none) (hxi : innerOf D' u x = none)
    (hxr : recordId (wordOf u x) = none) (r' : Nat) :
    tokens D' u (x :: l) r' = tokens D' u l r' := by
  unfold tokens
  rw [ownerShares_cons hxb hxi, List.filter_cons, hxr]
  simp

theorem records_consRec (hxb : namedOf x = none) (hxw : wordOf u x = some word)
    (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩))
    (hfr : ∀ q ∈ records D' u l, q.1 ≠ r) :
    records D' u (x :: l) = (r, ⟨cnt, .native base lay⟩) :: records D' u l := by
  have hf : (x :: l).filterMap (wordOf u) = word :: l.filterMap (wordOf u) := by
    simp [hxw]
  unfold records
  rw [ownerShares_cons hxb (innerOf_native hxw hrec), hf, List.cons_append,
    List.filterMap_cons, hrec]
  apply dedup_cons_fresh
  intro hm
  exact hfr _ (mem_dedup.mpr hm) rfl

theorem records_consNone (hxb : namedOf x = none)
    (hxr : ∀ word, wordOf u x = some word → Rep.recordAt D' u word = none) :
    records D' u (x :: l) = records D' u l := by
  unfold records
  rw [ownerShares_cons hxb (innerOf_noRec hxr)]
  congr 1
  cases h : wordOf u x with
  | none => simp [h]
  | some word => simp [h, hxr word h]

theorem countCells_consRec (hxb : namedOf x = none) (hxw : wordOf u x = some word)
    (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩))
    (hfr : ∀ q ∈ records D' u l, q.1 ≠ r) :
    countCells D' u (x :: l) = (cnt.id, .inl r) :: countCells D' u l := by
  unfold countCells
  rw [records_consRec hxb hxw hrec hfr, allBytes_cons hxb (innerOf_native hxw hrec)]
  rfl

theorem countCells_consNone (hxb : namedOf x = none)
    (hxr : ∀ word, wordOf u x = some word → Rep.recordAt D' u word = none) :
    countCells D' u (x :: l) = countCells D' u l := by
  unfold countCells
  rw [records_consNone hxb hxr, allBytes_cons hxb (innerOf_noRec hxr)]

end Cons

/-! ## `disjoint` and `Separate` after the promotion -/

section Parts

variable {D' : Decoders}

/-- `disjoint` holds in `u'` when each handle owns in `u'` no block or the block it owned in `u`,
and reaches the same views. -/
theorem disjoint_promote {u u' : World} {l : List H} (hd : disjoint D' u l = true)
    (hsole : ∀ y ∈ l, soleAlloc u' y = none ∨ soleAlloc u' y = soleAlloc u y)
    (hview : ∀ y ∈ l, viewAllocs D' u' y = viewAllocs D' u y) :
    disjoint D' u' l = true := by
  apply disjoint_of_pairs
  intro i j hi hj ei ej hij a ha
  rw [hview hj (List.mem_of_getElem? ej)]
  rcases hsole hi (List.mem_of_getElem? ei) with h0 | h1
  · rw [h0] at ha
    cases ha
  · rw [h1] at ha
    exact disjoint_pair hd ei ej hij ha

/-- `Separate` after the promotion: the blocks are the same up to order, the count cells and the
records gain the new count cell and record, which lie at or past `N`, where every cell the lists
of `Separate` name lies below `N`. -/
theorem separate_promote {u u' : World} {l : List H} {r N : Nat} {cnt : Atomic Usize}
    {rec : RecordV} (hs : Separate D' u l = true)
    (hbl : ((claims D' u' l).map (·.2)).Perm ((claims D' u l).map (·.2)))
    (hcc : countCells D' u' l = (cnt.id, .inl r) :: countCells D' u l)
    (hre : records D' u' l = (r, rec) :: records D' u l)
    (hB : ∀ c ∈ (claims D' u l).map (·.2), c < N) (hO : ∀ c ∈ ownerCells l, c < N)
    (hC : ∀ c ∈ (countCells D' u l).map (·.1), c < N) (hA : ∀ c ∈ arcCells l, c < N)
    (hW : ∀ c, H.own c ∈ l → c < N) (hV : ∀ c ∈ l.filterMap viewAlloc, c < N)
    (hR : ∀ c ∈ (records D' u l).map (·.1), c < N)
    (hc : N ≤ cnt.id) (hr : N ≤ r) (hcr : cnt.id ≠ r) :
    Separate D' u' l = true := by
  have hc0 : cnt.id ∉ (countCells D' u l).map (·.1) := fun h => by have := hC _ h; omega
  have hmb : ∀ x, x ∈ (claims D' u' l).map (·.2) ↔ x ∈ (claims D' u l).map (·.2) :=
    fun x => hbl.mem_iff
  unfold Separate at hs ⊢
  rw [hcc, hre]
  simp only [List.map_cons]
  rw [dedup_cons_fresh hc0]
  simp only [Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    Bool.not_eq_true'] at hs ⊢
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := hs
  have hold : ∀ x, x ∈ ownerCells l ++ dedup ((countCells D' u l).map (·.1)) ++
      dedup (arcCells l) → x < N := fun x hx => by
    simp only [List.mem_append, mem_dedup] at hx
    rcases hx with (h | h) | h
    · exact hO _ h
    · exact hC _ h
    · exact hA _ h
  refine ⟨⟨⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩, h5⟩, ?_⟩
  · apply allDistinct_of_nodup
    rw [hbl.nodup_iff]
    exact allDistinct_nodup h1
  · intro k hk k' hk'
    rcases List.mem_cons.mp hk with rfl | hk <;> rcases List.mem_cons.mp hk' with rfl | hk'
    · exact .inr rfl
    · left; have := hC _ (List.mem_map_of_mem hk'); dsimp only; omega
    · left; have := hC _ (List.mem_map_of_mem hk); dsimp only; omega
    · exact h2 k hk k' hk'
  · apply allDistinct_of_nodup
    have hn := allDistinct_nodup h3
    rw [List.append_assoc] at hn
    rw [List.append_assoc, List.cons_append, List.perm_middle.nodup_iff, List.nodup_cons]
    refine ⟨fun h => ?_, hn⟩
    have := hold _ (by rw [List.append_assoc]; exact h)
    omega
  · intro x hx
    rw [← Bool.not_eq_true, List.contains_iff_mem]
    intro hm
    simp only [List.mem_append, List.mem_cons, hmb] at hm
    by_cases hx0 : x = cnt.id
    · subst hx0
      rcases hm with (hm | hm) | hm | hm
      · have := hB _ hm; omega
      · have := hV _ hm; omega
      · exact hcr hm
      · have := hR _ hm; omega
    · have hx' : x ∈ ownerCells l ++ dedup ((countCells D' u l).map (·.1)) ++
          dedup (arcCells l) := by
        simp only [List.mem_append, List.mem_cons, hx0, false_or] at hx ⊢
        exact hx
      have hxN := hold x hx'
      have h4x := h4 x hx'
      rw [← Bool.not_eq_true, List.contains_iff_mem] at h4x
      apply h4x
      simp only [List.mem_append]
      rcases hm with (hm | hm) | hm | hm
      · exact .inl (.inl hm)
      · exact .inl (.inr hm)
      · omega
      · exact .inr hm
  · intro x hx
    have hxN : x < N := by
      obtain ⟨y, hy, hyx⟩ := List.mem_filterMap.mp hx
      cases y with
      | own c => simp only [Option.some.injEq] at hyx; subst hyx; exact hW _ hy
      | _ => simp at hyx
    have hxc : ¬ x = cnt.id := by omega
    have hxr : ¬ x = r := by omega
    have h6x := h6 x hx
    rw [← Bool.not_eq_true, List.contains_iff_mem] at h6x ⊢
    intro hm
    apply h6x
    simp only [List.mem_append, List.mem_cons, hmb, hxc, hxr, false_or] at hm ⊢
    exact hm

end Parts


section ConsOk

variable {D' : Decoders} {u : World} {l : List H} {x : H} {word : Ptr} {r : Nat}
  {cnt : Atomic Usize} {base : Ptr} {lay : Layout}

theorem countsOk_consNone (hxb : namedOf x = none) (hxw : wordOf u x = some word)
    (hxr : recordId (some word) = none) :
    countsOk D' u (x :: l) = countsOk D' u l := by
  have hrn : ∀ wd, wordOf u x = some wd → Rep.recordAt D' u wd = none := by
    intro wd h
    rw [hxw] at h
    cases h
    exact recordAt_of_recordId_none hxr u
  have hxi := innerOf_noRec hrn
  have ht : tokens D' u (x :: l) = tokens D' u l :=
    funext (tokens_consNone hxb hxi (by rw [hxw]; exact hxr))
  have hf : (x :: l).filterMap (wordOf u) = word :: l.filterMap (wordOf u) := by simp [hxw]
  unfold countsOk
  simp only [ownerShares_cons hxb hxi, ht, hf, List.cons_append, List.all_cons, hxr,
    Bool.true_and]

theorem countsOk_consRec (hxb : namedOf x = none) (hxw : wordOf u x = some word)
    (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩))
    (hfr : ∀ q ∈ records D' u l, q.1 ≠ r) (hco : countsOk D' u l = true)
    (hc1 : countAt u cnt = some 1) : countsOk D' u (x :: l) = true := by
  have ht0 : tokens D' u l r = 0 := tokens_fresh hco hfr
  have hf : (x :: l).filterMap (wordOf u) = word :: l.filterMap (wordOf u) := by simp [hxw]
  unfold countsOk at hco ⊢
  simp only [ownerShares_cons hxb (innerOf_native hxw hrec), hf] 
  simp only [List.all_eq_true] at hco ⊢
  intro w' hw'
  rw [List.cons_append, List.mem_cons] at hw'
  rcases hw' with rfl | hw'
  · rw [recordId_of_recordAt hrec, hrec]
    simp only [tokens_consRec hxb hxw hrec, ↓reduceIte, ht0, hc1]
    rfl
  · have h1 := hco w' hw'
    cases hq : Rep.recordAt D' u w' with
    | none =>
      rw [hq] at h1
      revert h1
      cases recordId (some w') <;> exact id
    | some q =>
      obtain ⟨y, rec'⟩ := q
      have hy : y ≠ r := hfr _ (mem_dedup.mpr (List.mem_filterMap.mpr ⟨w', hw', hq⟩))
      have hid : recordId (some w') = some y := recordId_of_recordAt hq
      have hy' : ¬ r = y := Ne.symm hy
      rw [hq, hid] at h1
      rw [hid]
      simp only [tokens_consRec hxb hxw hrec, hy', ↓reduceIte, Nat.zero_add]
      exact h1

end ConsOk

theorem ownerCells_nodup {D' : Decoders} {u : World} {l : List H} (hs : Separate D' u l = true) :
    (ownerCells l).Nodup := by
  unfold Separate at hs
  simp only [Bool.and_eq_true] at hs
  obtain ⟨⟨⟨⟨⟨-, -⟩, h3⟩, -⟩, -⟩, -⟩ := hs
  exact (allDistinct_nodup h3).sublist
    ((List.sublist_append_left _ _).trans (List.sublist_append_left _ _))

/-- (P) `Inv` after the promotion of the descriptor of the first handle: its owner cell `cc`
holds in `u'` the word of a record of `u` that counts 1 and keeps the descriptor's block `a`.
The record and its count cell lie at or past `N`, every cell that the lists of `Separate` name
lies below `N`. -/
theorem inv_promote {D' : Decoders} {u u' : World} {l : List H} {p : Ptr} {n : Nat}
    {cc : Atomic Ptr} {d a bb s o r N : Nat} {word : Ptr} {cnt : Atomic Usize} {lay : Layout}
    (hsw : SetWord cc.id u u') (hinv : Rep.Inv D' u (.buf p n cc :: l) = true)
    (hp : p = .into a bb s o)
    (hd : Rep.cellAs (T := Ptr) u cc.id = some (.addr d)) (hd1 : d % 2 = 1)
    (hw' : Rep.cellAs (T := Ptr) u' cc.id = some word)
    (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native (.into a bb s 0) lay⟩))
    (hc1 : countAt u cnt = some 1) (hrep : repBuf D' u' p n word = true)
    (hB : ∀ c ∈ (claims D' u (.buf p n cc :: l)).map (·.2), c < N)
    (hO : ∀ c ∈ ownerCells (.buf p n cc :: l), c < N)
    (hC : ∀ c ∈ (countCells D' u (.buf p n cc :: l)).map (·.1), c < N)
    (hA : ∀ c ∈ arcCells (.buf p n cc :: l), c < N)
    (hW : ∀ c, H.own c ∈ (H.buf p n cc :: l) → c < N)
    (hV : ∀ c ∈ (H.buf p n cc :: l).filterMap viewAlloc, c < N)
    (hR : ∀ c ∈ (records D' u (.buf p n cc :: l)).map (·.1), c < N)
    (hc : N ≤ cnt.id) (hr : N ≤ r) (hcr : cnt.id ≠ r) :
    Rep.Inv D' u' (.buf p n cc :: l) = true ∧
      countCells D' u' (.buf p n cc :: l) =
        (cnt.id, .inl r) :: countCells D' u (.buf p n cc :: l) := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have ha := hsw.alloc
  have hcount := hsw.count
  -- The other handles read the same words: their owner cells are not `cc`.
  have hnd := ownerCells_nodup hsep
  rw [show ownerCells (H.buf p n cc :: l) = cc.id :: ownerCells l from rfl,
    List.nodup_cons] at hnd
  have hwl : ∀ y ∈ l, wordOf u' y = wordOf u y := by
    intro y hy
    cases y with
    | buf q m c' =>
      have hne : c'.id ≠ cc.id := fun he => hnd.1 (he ▸ mem_ownerCells hy)
      exact hsw.ptr_ne hne
    | _ => rfl
  have hrec' : Rep.recordAt D' u' word = some (r, ⟨cnt, .native (.into a bb s 0) lay⟩) := by
    rw [recordAt_shape ha]; exact hrec
  obtain ⟨⟨bw, sw, hword⟩, -, -⟩ := recordAt_spec hrec
  have hxw' : wordOf u' (.buf p n cc) = some word := hw'
  have hxw : wordOf u (.buf p n cc) = some (.addr d) := hd
  have hxb : namedOf (H.buf p n cc) = none := rfl
  have hxr : ∀ wd, wordOf u (.buf p n cc) = some wd → Rep.recordAt D' u wd = none := by
    intro wd h
    rw [hxw] at h
    cases h
    rfl
  have hxi : innerOf D' u (.buf p n cc) = none := innerOf_noRec hxr
  have hxi' : innerOf D' u' (.buf p n cc) = none := innerOf_native hxw' hrec'
  -- The lists gain the new record and its count cell.
  have hrecl : records D' u' l = records D' u l := records_shape ha hwl
  have hrecu : records D' u (.buf p n cc :: l) = records D' u l := records_consNone hxb hxr
  have hfr : ∀ q ∈ records D' u' l, q.1 ≠ r := fun q hq he => by
    rw [hrecl, ← hrecu] at hq
    have := hR _ (List.mem_map_of_mem hq)
    omega
  have hre : records D' u' (.buf p n cc :: l) =
      (r, ⟨cnt, .native (.into a bb s 0) lay⟩) :: records D' u (.buf p n cc :: l) := by
    rw [records_consRec hxb hxw' hrec' hfr, hrecl, hrecu]
  have hcc : countCells D' u' (.buf p n cc :: l) =
      (cnt.id, .inl r) :: countCells D' u (.buf p n cc :: l) := by
    rw [countCells_consRec hxb hxw' hrec' hfr, countCells_shape ha hwl,
      countCells_consNone hxb hxr]
  -- Rep of every handle.
  have hlen : u.cells.length ≤ u'.cells.length := Nat.le_of_eq hsw.length.symm
  have hreps' : ∀ y ∈ H.buf p n cc :: l, repH D' u' y = true := by
    intro y hy
    rcases List.mem_cons.mp hy with rfl | hy
    · simp only [repH, hw', Option.any_some]
      exact hrep
    · exact repH_reads hlen ha (fun c => by rw [hcount]) (fun c => by rw [hcount]) (hwl y hy)
        (fun _ _ _ _ _ _ _ _ => by rw [hcount]) (hreps y (List.mem_cons_of_mem _ hy))
  -- The counts.
  have hcol : countsOk D' u l = true := by
    rw [← countsOk_consNone hxb hxw (rfl : recordId (some (Ptr.addr d)) = none)]
    exact hco
  have hcol' : countsOk D' u' l = true := by
    rw [countsOk_words ha hcount hwl]
    exact hcol
  have hco' := countsOk_consRec hxb hxw' hrec' hfr hcol' (by rw [hcount]; exact hc1)
  have hsh' : sharesOk D' u' (.buf p n cc :: l) = true := by
    have hca : countAt u' = countAt u := funext hcount
    unfold sharesOk at hsh ⊢
    rw [allBytes_cons hxb hxi', allBytes_shape ha hwl, hca]
    rw [allBytes_cons hxb hxi] at hsh
    exact hsh
  -- Who owns which block.
  have hdis' : disjoint D' u' (.buf p n cc :: l) = true := by
    refine disjoint_promote hdis (fun y hy => ?_) (fun y hy => ?_)
    · rcases List.mem_cons.mp hy with rfl | hy
      · left
        unfold soleAlloc
        rw [hxw', hword, hp]
      · exact .inr (soleAlloc_shape (hwl y hy))
    · rcases List.mem_cons.mp hy with rfl | hy
      · unfold viewAllocs
        rw [allBytes_cons (l := []) hxb hxi', allBytes_cons (l := []) hxb hxi]
        rfl
      · exact viewAllocs_shape ha (hwl y hy)
  have hdb : ∀ y ∈ l, descBlock u' y = descBlock u y := fun y hy => by
    unfold descBlock
    rw [hwl y hy]
  have hdx' : descBlock u' (.buf p n cc) = none := by
    unfold descBlock
    rw [hxw', hword]
    rfl
  have hdx : descBlock u (.buf p n cc) = some a := by
    unfold descBlock
    rw [hxw, hp]
    simp [isDesc, hd1, viewAlloc]
  have e : ∀ (X Y Z W : List Nat), (X ++ Y ++ (a :: Z) ++ W).Perm ((a :: X) ++ Y ++ Z ++ W) :=
    fun X Y Z W => by
      simpa only [List.cons_append] using
        (List.perm_middle (a := a) (l₁ := X ++ Y) (l₂ := Z)).append_right W
  have hbl : ((claims D' u' (.buf p n cc :: l)).map (·.2)).Perm
      ((claims D' u (.buf p n cc :: l)).map (·.2)) := by
    rw [claims_blocks, claims_blocks]
    simp only [List.filterMap_cons, hdx', hdx, filterMap_congr_mem hdb,
      ownerViews_cons hxb hxi', ownerViews_cons hxb hxi, ownerViews_shape ha hwl, hre,
      allBytes_cons hxb hxi', allBytes_cons hxb hxi, allBytes_shape ha hwl, allocId]
    exact e _ _ _ _
  have hsep' := separate_promote hsep hbl hcc hre hB hO hC hA hW hV hR hc hr hcr
  refine ⟨?_, hcc⟩
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  exact ⟨⟨⟨⟨hreps', hco'⟩, hsh'⟩, hdis'⟩, hsep'⟩

/-! ## The promotion worlds -/

/-- The world after the promotion of the descriptor in cell `c` (slot `slot`), with the record
count `u`: the count cell, the record over the block at `base`, and cell `c` holding its word.
The generated code makes it with `u = 2` (`promW`). -/
def promU (w : World) (u : Usize) (c : Nat) (slot : CellSlot) (base : Ptr) (l : Layout) : World :=
  (refsW w u base l).setCell c { slot with value := Cell.enc (refsP w u) }

theorem promW_eq (w : World) (c : Nat) (slot : CellSlot) (base : Ptr) (l : Layout) :
    promW w c slot base l = promU w 2 c slot base l := rfl

theorem ext_refsW (w : World) (u : Usize) (base : Ptr) (l : Layout) :
    Ext (cellsOf w) (cellsOf (refsW w u base l)) :=
  ⟨_, show ((w.cells ++ [_]) ++ [_]) = w.cells ++ _ by rw [List.append_assoc]⟩

/-- The count cell of the promotion holds `u`. -/
theorem refsW_count (w : World) (u : Usize) (base : Ptr) (l : Layout) :
    (refsW w u base l).cells[w.cells.length]? = some ⟨Cell.enc u, .free⟩ := by
  simp only [refsW, World.addCell, World.draw]
  rw [List.getElem?_append_left (by simp), List.getElem?_append_right (Nat.le_refl _),
    Nat.sub_self]
  rfl

theorem allocOf_refsW_rec (w : World) (u : Usize) (base : Ptr) (l : Layout) :
    allocOf (refsW w u base l) (w.cells.length + 1) =
      some (recBox (w.addCell ⟨Cell.enc u, .free⟩).draw.1 w.cells.length base l) := by
  unfold allocOf Rep.cellAs
  simp only [refsW, World.addCell, World.draw]
  rw [List.getElem?_append_right (by simp), List.length_append, List.length_singleton,
    Nat.sub_self, List.getElem?_cons_zero, Option.bind_some]
  exact Cell.dec_enc _

theorem refsP_into (w : World) (u : Usize) :
    refsP w u = .into (w.cells.length + 1)
      (place ⟨40, 8⟩ (w.addCell ⟨Cell.enc u, .free⟩).draw.1) 40 0 := by
  simp [refsP, World.addCell]

/-- The word of the promotion names the new record: its count cell and the block at `base`. -/
theorem recordAt_refsW (w : World) (u : Usize) (base : Ptr) (l : Layout) :
    Rep.recordAt D (refsW w u base l) (refsP w u) =
      some (w.cells.length + 1, ⟨⟨w.cells.length⟩, .native base l⟩) := by
  have hv : (Layout.mk 40 8).valid = true := by decide
  obtain ⟨hp0, hpa, hpe⟩ := Counterexamples.place_bounds hv (by decide)
    (w.addCell ⟨Cell.enc u, .free⟩).draw.1
  have hp2 : place ⟨40, 8⟩ (w.addCell ⟨Cell.enc u, .free⟩).draw.1 % 2 = 0 := by
    have := hpa
    dsimp only at this
    omega
  rw [refsP_into]
  unfold Rep.recordAt
  simp only [allocOf_refsW_rec]
  simp only [recBox, D, beq_self_eq_true, Bool.and_true, hp0, decide_true, hpa, hpe, hp2,
    ↓reduceIte, Cell.dec_enc, Option.map_some]
  rfl

theorem setWord_promU {w : World} {c : Nat} {slot : CellSlot} {d : Nat} (u : Usize) (base : Ptr)
    (l : Layout) (hs : w.cells[c]? = some slot)
    (hdec : (Cell.dec slot.value : Option Ptr) = some (.addr d)) :
    SetWord c (refsW w u base l) (promU w u c slot base l) :=
  ⟨slot, _, refsW_cell u base l hs, by rw [hdec]; rfl, by simp [Cell.dec_enc], rfl⟩

/-- What the `Rep` of a descriptor view says of its block. -/
theorem repBufCore_desc {D' : Decoders} {v : World} {a bb s o n d : Nat}
    (h : repBufCore D' v (.into a bb s o) n (.addr d) = true) (hd : d % 2 = 1) :
    provOk v (.into a bb s o) = true ∧ d < 2 ^ 64 ∧
      heapBlock v a bb ⟨(unpack64 d).size, (unpack64 d).align⟩ = true ∧
      s = (unpack64 d).size ∧ o + n + (unpack64 d).tail = (unpack64 d).size ∧
      (bytesAt v (.into a bb s o) n).isSome = true := by
  unfold repBufCore at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨hprov, h⟩ := h
  match d, h, hd with
  | 0, _, hd => simp at hd
  | d + 1, h, _ =>
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨-, hd64⟩, hb⟩, hs⟩, hoe⟩, hby⟩ := h
    exact ⟨hprov, hd64, hb, hs, hoe, hby⟩



/-! ## Live after the promotion -/

/-- (P) The counting layer after the promotion of a held descriptor `IoBuf`, read with the record
count at 1: the record counts exactly the handle. The references past the limit that lowered no
cell leave the ghost. -/
theorem live_desc_record {w : World} {g : Ghost} {i : Nat} {b : IoBuf} {slot : CellSlot}
    {d a bb s o : Nat} {base : Ptr} {lay : Layout} (hl : Live D (w, g))
    (hx : (i, (Handle.buf b).h) ∈ g.held) (hp : b.ptr = .into a bb s o) (hd : d % 2 = 1)
    (hs : w.cells[b.owner._0.id]? = some slot)
    (hdec : (Cell.dec slot.value : Option Ptr) = some (.addr d))
    (hbase : base = .into a bb s 0) (hlay : lay = ⟨(unpack64 d).size, (unpack64 d).align⟩) :
    Live D (promU w 1 b.owner._0.id slot base lay,
      ⟨g.held, g.over.filter (keepOver D (cellsOf w) (cellsOf (refsW w 1 base lay)))⟩) := by
  subst hbase
  have hE := ext_refsW w 1 (.into a bb s 0) lay
  have hl1 := live_filterOver hl (keepOver D (cellsOf w) (cellsOf (refsW w 1 (.into a bb s 0) lay)))
    fun e _ hk => keepOver_false hE hk
  have hkeep : ∀ e ∈ g.over.filter
      (keepOver D (cellsOf w) (cellsOf (refsW w 1 (.into a bb s 0) lay))),
      overCell D (cellsOf (refsW w 1 (.into a bb s 0) lay)) e.2 = overCell D (cellsOf w) e.2 ∧
        ∀ c, overCell D (cellsOf w) e.2 = some c → c < w.cells.length :=
    fun e he => keepOver_true (List.mem_filter.mp he).2
  have hl2 := live_ext hl1 hE fun e he => (hkeep e he).1
  generalize g.over.filter (keepOver D (cellsOf w) (cellsOf (refsW w 1 (.into a bb s 0) lay))) =
    over' at hl1 hl2 hkeep ⊢
  obtain ⟨hinv1, harc1, -⟩ := hl1
  obtain ⟨hinv2, harc2, hok2⟩ := hl2
  change Rep.Inv D (Rep.cellsLess D (cellsOf w) over') g.handles = true at hinv1
  change Rep.Inv D (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
    g.handles = true at hinv2
  change arcsOk D (cellsOf w) ⟨g.held, over'⟩ = true at harc1
  change arcsOk D (cellsOf (refsW w 1 (.into a bb s 0) lay)) ⟨g.held, over'⟩ = true at harc2
  -- The promoted handle goes first.
  have hxm : H.buf b.ptr b.len.val.toNat b.owner._0 ∈ g.handles :=
    List.mem_map.mpr ⟨_, hx, rfl⟩
  obtain ⟨l1, l2, hsplit⟩ := List.append_of_mem hxm
  have hperm : g.handles.Perm (H.buf b.ptr b.len.val.toNat b.owner._0 :: (l1 ++ l2)) := by
    rw [hsplit]
    exact List.perm_middle
  have hinvU := hinv1
  rw [inv_perm hperm] at hinvU
  have hinvU0 := hinv2
  rw [inv_perm hperm] at hinvU0
  -- The worlds of the counting layer.
  have hEl : Ext (Rep.cellsLess D (cellsOf w) over')
      (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over') :=
    hE.cellsLess fun e he => .inl (hkeep e he).1
  have hsw0 := setWord_promU (w := w) 1 (.into a bb s 0) lay hs hdec
  have hsw := hsw0.cellsLess (D' := D) over'
  have hlen0 : (Rep.cellsLess D (cellsOf w) over').cells.length = w.cells.length :=
    lessOf_length w ⟨g.held, over'⟩
  -- The word, the record and its count.
  have hd0 : Rep.cellAs (T := Ptr) (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay))
      over') b.owner._0.id = some (.addr d) := by
    rw [cellAs_ptr_cellsLess]
    unfold Rep.cellAs
    rw [refsW_cell 1 _ lay hs, Option.bind_some, hdec]
  have hw1 : Rep.cellAs (T := Ptr) (Rep.cellsLess D
      (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay)) over') b.owner._0.id =
      some (refsP w 1) := by
    rw [cellAs_ptr_cellsLess]
    have hlt : b.owner._0.id < (refsW w 1 (.into a bb s 0) lay).cells.length :=
      (List.getElem?_eq_some_iff.mp (refsW_cell 1 _ lay hs)).1
    unfold Rep.cellAs promU World.setCell
    rw [List.getElem?_set_self hlt, Option.bind_some, Cell.dec_enc]
  have hrec0 : Rep.recordAt D (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
      (refsP w 1) =
      some (w.cells.length + 1, ⟨⟨w.cells.length⟩, .native (.into a bb s 0) lay⟩) := by
    rw [recordAt_cellsLess]
    exact recordAt_refsW w 1 _ lay
  have hc1 : countAt (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
      ⟨w.cells.length⟩ = some 1 := by
    rw [countAt_cellsLess]
    have hz : over'.filter (fun e => overCell D (cellsOf (refsW w 1 (.into a bb s 0) lay)) e.2 ==
        some w.cells.length) = [] := by
      rw [List.filter_eq_nil_iff]
      intro e he
      obtain ⟨h1, h2⟩ := hkeep e he
      rw [h1]
      cases hc : overCell D (cellsOf w) e.2 with
      | none => simp
      | some c => have := h2 c hc; simp; omega
    have h0' : overIn D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over' w.cells.length = 0 := by
      unfold overIn
      rw [hz]
      rfl
    have hk : countAt (refsW w 1 (.into a bb s 0) lay) ⟨w.cells.length⟩ = some 1 := by
      unfold countAt Rep.cellAs
      rw [refsW_count, Option.bind_some, Cell.dec_enc]
      rfl
    rw [hk]
    simp only [Option.map_some, h0']
  -- The descriptor view is a view of the record's block.
  have hrepx : repH D (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
      (Handle.buf b).h = true := (inv_parts hinvU0).1 _ (List.mem_cons_self ..)
  have hcore : repBufCore D (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
      b.ptr b.len.val.toNat (.addr d) = true := by
    have h1 : repBuf D (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
        b.ptr b.len.val.toNat (.addr d) = true := by
      simp only [Handle.h, repH, hd0, Option.any_some] at hrepx
      exact hrepx
    unfold repBuf at h1
    rcases Bool.or_eq_true_iff.mp h1 with h | h
    · exact h
    · simp [Rep.recordAt] at h
  rw [hp] at hcore
  obtain ⟨hprov, -, hhb, hsz, hoe, hby⟩ := repBufCore_desc hcore hd
  have ha1 := hsw.alloc
  have hrep : repBuf D (Rep.cellsLess D
      (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay)) over') b.ptr b.len.val.toNat
      (refsP w 1) = true := by
    have hrec1 := hrec0
    rw [← recordAt_shape ha1] at hrec1
    have hc11 := hc1
    rw [← hsw.count] at hc11
    rw [hp]
    unfold repBuf
    rw [Bool.or_eq_true]
    left
    unfold repBufCore
    rw [provOk_shape ha1, hprov, Bool.true_and]
    rw [refsP_into] at hrec1 ⊢
    simp only [hrec1, hc11, Option.any_some]
    subst hlay
    rw [nativeView_into, heapBlock_shape ha1, hhb, bytesAt_shape ha1, hby]
    have hle : o + b.len.val.toNat ≤ (unpack64 d).size := by omega
    simp [countOk, maxRefcount, isizeMax, hsz, hle]
  -- Inv after the promotion.
  obtain ⟨hwR, hRR, hSR⟩ := hEl.reads hinvU
  have hN : ∀ c, c < (Rep.cellsLess D (cellsOf w) over').cells.length → c < w.cells.length :=
    fun c h => by rwa [hlen0] at h
  obtain ⟨hinvU1, hccU⟩ := inv_promote (N := w.cells.length) hsw hinvU0 hp hd0 hd hw1 hrec0 hc1
    hrep
    (fun c hc => by rw [claims_loc hwR hRR hSR] at hc; exact hN _ (claims_lt hinvU hc))
    (fun c hc => hN _ (ownerCells_lt hinvU hc))
    (fun c hc => by rw [countCells_loc hwR hRR hSR] at hc; exact hN _ (countCells_lt hinvU hc))
    (fun c hc => arcCells_lt harc1 ((hperm.filterMap _).symm.subset hc))
    (fun c hc => hN _ (owned_lt hinvU hc))
    (fun c hc => hN _ (viewAllocs_lt hinvU hc))
    (fun c hc => by rw [records_loc hwR hRR hSR] at hc; exact hN _ (recordIds_lt hc))
    (Nat.le_refl _) (Nat.le_succ _) (show w.cells.length ≠ w.cells.length + 1 by omega)
  refine ⟨?_, ?_, hok2⟩
  · show Rep.Inv D (Rep.cellsLess D
      (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay)) over') g.handles = true
    rw [inv_perm hperm]
    exact hinvU1
  · -- The `Arc` counts, and what the references past the limit keep apart from.
    have hcnt : ∀ c, countAt (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay)) c =
        countAt (cellsOf (refsW w 1 (.into a bb s 0) lay)) c := hsw0.toCells.count
    have hoc : overCell D (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay)) =
        overCell D (cellsOf (refsW w 1 (.into a bb s 0) lay)) := overCell_shape hsw0.toCells.alloc
    have hmc : mutCounts D (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay))
        g.handles = mutCounts D (cellsOf (refsW w 1 (.into a bb s 0) lay)) g.handles := by
      unfold mutCounts
      rw [recordAt_shape hsw0.toCells.alloc]
    have hshP : countCells D (Rep.cellsLess D
        (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay)) over') g.handles =
        countCells D (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay)) g.handles :=
      countCells_shape
        (allocOf_cellsLess D (promU w 1 b.owner._0.id slot (.into a bb s 0) lay) over')
        (fun h _ => wordOf_cellsLess D (promU w 1 b.owner._0.id slot (.into a bb s 0) lay) over' h)
    have hshR : countCells D (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
        g.handles = countCells D (cellsOf (refsW w 1 (.into a bb s 0) lay)) g.handles :=
      countCells_shape (allocOf_cellsLess D (refsW w 1 (.into a bb s 0) lay) over')
        (fun h _ => wordOf_cellsLess D (refsW w 1 (.into a bb s 0) lay) over' h)
    have h1 := harc1
    unfold arcsOk at h1
    rw [Bool.and_eq_true] at h1
    unfold arcsOk at harc2 ⊢
    rw [Bool.and_eq_true, List.all_eq_true] at harc2 ⊢
    refine ⟨fun e he => ?_, ?_⟩
    · have h0 := harc2.1 e he
      rcases e with ⟨j, y⟩
      cases y with
      | arc c => simp only [hcnt] at h0 ⊢; exact h0
      | weak c => simp only [hcnt] at h0 ⊢; exact h0
      | _ => rfl
    · have hE0 : ∀ c < (cellsOf w).cells.length,
          allocOf (cellsOf (refsW w 1 (.into a bb s 0) lay)) c = allocOf (cellsOf w) c :=
        fun c hc => by unfold allocOf Rep.cellAs; rw [hE.cell_lt hc]
      have hfree : ∀ c, w.cells.length ≤ c →
          OverFree D (cellsOf (refsW w 1 (.into a bb s 0) lay)) ⟨g.held, over'⟩ c := fun c hc =>
        overFree_ext (g := ⟨g.held, over'⟩) h1.2 rfl hE0 hE.length hc
      have hd0' : Rep.cellAs (T := Ptr) (cellsOf (refsW w 1 (.into a bb s 0) lay))
          b.owner._0.id = some (.addr d) := by
        have := hd0; rw [cellAs_ptr_cellsLess] at this; exact this
      have hw1' : Rep.cellAs (T := Ptr)
          (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay)) b.owner._0.id =
          some (refsP w 1) := by
        have := hw1; rw [cellAs_ptr_cellsLess] at this; exact this
      have hro1 : recordOf D (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay))
          (w.cells.length + 1) = some ⟨⟨w.cells.length⟩, .native (.into a bb s 0) lay⟩ := by
        rw [recordOf_congr hsw0.toCells.alloc]
        have := (recordAt_spec hrec0).2.1
        rw [recordOf_congr (allocOf_cellsLess D _ over')] at this
        exact this
      have hdesc : isDesc (some (Ptr.addr d)) = true := by simp [isDesc, hd]
      have hfreeX : OverFree D (cellsOf (refsW w 1 (.into a bb s 0) lay)) ⟨g.held, over'⟩ a := by
        refine overFree_of_own harc2.2 (mem_heldClaims.mpr ⟨_, hxm, ?_⟩)
        simp [claimsH, hd0', hdesc, hp, allocId]
      refine overApart_mono harc2.2 (fun _ h => h)
        (overStays_allocs harc2.2 hsw0.toCells.alloc (Nat.le_of_eq hsw0.length.symm))
        (Nat.le_of_eq hsw0.length.symm) fun y hy => ?_
      obtain ⟨z, hz, hyz⟩ := mem_heldClaims.mp hy
      by_cases hzw : wordOf (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay)) z =
          wordOf (cellsOf (refsW w 1 (.into a bb s 0) lay)) z
      · rw [claimsH_word (recordOf_congr hsw0.toCells.alloc) hzw] at hyz
        exact .inl (mem_heldClaims.mpr ⟨z, hz, hyz⟩)
      · -- an IoBuf over the promoted owner cell: it held its cells alone, or they are new
        cases z with
        | buf p' n' c' =>
          have hc' : c'.id = b.owner._0.id := by
            apply Classical.byContradiction
            intro hne
            exact hzw (hsw0.toCells.ptr_ne hne)
          have hcw0 : Rep.cellAs (T := Ptr) (cellsOf (refsW w 1 (.into a bb s 0) lay)) c'.id =
              some (.addr d) := by rw [hc']; exact hd0'
          have hcw1 : Rep.cellAs (T := Ptr)
              (cellsOf (promU w 1 b.owner._0.id slot (.into a bb s 0) lay)) c'.id =
              some (refsP w 1) := by rw [hc']; exact hw1'
          have hown : ∀ c, (c = c'.id ∨ allocId p' = some c) →
              OverFree D (cellsOf (refsW w 1 (.into a bb s 0) lay)) ⟨g.held, over'⟩ c := by
            intro c hc
            refine overFree_of_own harc2.2 (mem_heldClaims.mpr ⟨_, hz, ?_⟩)
            rcases hc with rfl | hc
            · simp [claimsH]
            · simp [claimsH, hcw0, hdesc, hc]
          have hfoot := mem_footH_of_claim hyz
          obtain ⟨⟨b1, s1, hwd⟩, -, -⟩ := recordAt_spec hrec0
          simp [footH, hcw1, hwd, recordId, recordFoot, recordCells, hro1] at hfoot
          refine .inr (.inr ?_)
          rcases hfoot with h | h | h | h | h
          · exact hown _ (.inl h)
          · exact hown _ (.inr h)
          · exact hfree _ (by omega)
          · exact hfree _ (by omega)
          · have ha' : y.fst = a := by simp [allocId] at h; omega
            rw [ha']; exact hfreeX
        | _ => exact absurd rfl hzw

/-! ## The generated promotion: one count step after the world of count 1 -/

theorem refsP_one_two (w : World) : refsP w 1 = refsP w 2 := by
  simp [refsP, World.addCell, World.draw]

theorem wrapAdd_one_one : Atomic.wrapAdd (1 : Usize) (1 : Usize) = (2 : Usize) := by decide

/-- The world of the generated promotion is the world of count 1 after one count step. -/
theorem promU_two (w : World) {c : Nat} (slot : CellSlot) (base : Ptr) (l : Layout)
    (hc : c < w.cells.length) :
    promU w 2 c slot base l = upAt (promU w 1 c slot base l) w.cells.length 1 .free := by
  have h12 := refsP_one_two w
  unfold promU upAt refsW World.setCell World.addCell World.draw
  rw [← h12, wrapAdd_one_one]
  simp only [World.mk.injEq, true_and, and_true]
  rw [List.set_comm _ _ (by omega : c ≠ w.cells.length)]
  congr 1
  rw [List.append_assoc, List.append_assoc, List.set_append_right _ _ (Nat.le_refl _), Nat.sub_self]
  rfl

end Commonware.LawProof
