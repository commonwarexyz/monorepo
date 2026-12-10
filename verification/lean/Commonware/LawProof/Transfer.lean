import Commonware.LawProof.PromoteLive
import Commonware.LawProof.Perm

/-!
# One handle replaced by another that holds the same token

`IoBufMut::freeze` ends an `IoBufMut` and makes an `IoBuf` of the same view. The `IoBuf` holds
what the `IoBufMut` held: the reference of a record, or the block of a descriptor. Its owner cell
is new and holds the record word, or the descriptor with the spare capacity as its tail.

```text
 before   handles x :: l        x = bufMut p n cap word
 after    handles z :: l        z = buf p n N, cell N new, holds word'
          word' = word                       a record: the same reference
          word' = word with tail cap - n     a descriptor: the same block
```

Every list that `Inv` reads names the same records, counts and blocks for `z :: l` as for
`x :: l`. Only the owner cells gain `N`, a cell that no list names (`inv_swap`).

When the tail does not fit a descriptor, `freeze` first boxes a record with count 1 over the
block (`Descriptor::into_record`): the descriptor `IoBufMut` becomes an `IoBufMut` of the new
record (`inv_descRec`, `live_descRec`), which then swaps as above.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-! ## The lists of `Inv` with the head replaced -/

section Swap

variable {D' : Decoders} {v : World} {l : List H} {x z : H} {word word' : Ptr}

theorem viewAlloc_bufMut (q : Ptr) (m c : Nat) (wd : Ptr) :
    viewAlloc (.bufMut q m c wd) = allocId q := by
  cases q <;> rfl

theorem tokens_swap (hxb : namedOf x = none) (hzb : namedOf z = none)
    (hxi : innerOf D' v x = none) (hzi : innerOf D' v z = none)
    (hid : recordId (wordOf v z) = recordId (wordOf v x)) (r : Nat) :
    tokens D' v (z :: l) r = tokens D' v (x :: l) r := by
  unfold tokens
  rw [ownerShares_cons hzb hzi, ownerShares_cons hxb hxi, List.filter_cons, List.filter_cons, hid]
  split <;> simp

theorem records_swap (hxb : namedOf x = none) (hzb : namedOf z = none)
    (hxi : innerOf D' v x = none) (hzi : innerOf D' v z = none)
    (hzw : wordOf v z = some word') (hxw : wordOf v x = some word)
    (hrec : recordAt D' v word' = recordAt D' v word) :
    records D' v (z :: l) = records D' v (x :: l) := by
  unfold records
  rw [ownerShares_cons hzb hzi, ownerShares_cons hxb hxi]
  simp only [List.filterMap_cons, hzw, hxw, List.cons_append, hrec]

theorem countCells_swap (hxb : namedOf x = none) (hzb : namedOf z = none)
    (hxi : innerOf D' v x = none) (hzi : innerOf D' v z = none)
    (hzw : wordOf v z = some word') (hxw : wordOf v x = some word)
    (hrec : recordAt D' v word' = recordAt D' v word) :
    countCells D' v (z :: l) = countCells D' v (x :: l) := by
  unfold countCells
  rw [records_swap hxb hzb hxi hzi hzw hxw hrec, allBytes_cons hzb hzi, allBytes_cons hxb hxi]

theorem countsOk_swap (hxb : namedOf x = none) (hzb : namedOf z = none)
    (hxi : innerOf D' v x = none) (hzi : innerOf D' v z = none)
    (hzw : wordOf v z = some word') (hxw : wordOf v x = some word)
    (hid : recordId (some word') = recordId (some word))
    (hrec : recordAt D' v word' = recordAt D' v word) :
    countsOk D' v (z :: l) = countsOk D' v (x :: l) := by
  have ht : tokens D' v (z :: l) = tokens D' v (x :: l) := funext fun r =>
    tokens_swap hxb hzb hxi hzi (by rw [hzw, hxw]; exact hid) r
  unfold countsOk
  rw [ownerShares_cons hzb hzi, ownerShares_cons hxb hxi, ht]
  simp only [List.filterMap_cons, hzw, hxw, List.cons_append, List.all_cons, hid, hrec]

theorem viewAllocs_swap (hxb : namedOf x = none) (hzb : namedOf z = none)
    (hxi : innerOf D' v x = none) (hzi : innerOf D' v z = none)
    (hva : viewAlloc z = viewAlloc x) : viewAllocs D' v z = viewAllocs D' v x := by
  unfold viewAllocs
  rw [allBytes_cons (l := []) hzb hzi, allBytes_cons (l := []) hxb hxi, hva]

theorem disjoint_swap (hd : disjoint D' v (x :: l) = true)
    (hview : viewAllocs D' v z = viewAllocs D' v x)
    (hsole : soleAlloc v z = none ∨ soleAlloc v z = soleAlloc v x) :
    disjoint D' v (z :: l) = true := by
  apply disjoint_of_pairs
  intro i j hi hj ei ej hij a ha
  have hx0 : (x :: l)[0]? = some x := rfl
  cases i with
  | zero =>
    simp only [List.getElem?_cons_zero, Option.some.injEq] at ei
    subst ei
    have ha' : soleAlloc v x = some a := by
      rcases hsole with h0 | h1
      · rw [h0] at ha; cases ha
      · rw [← h1]; exact ha
    cases j with
    | zero => exact absurd rfl hij
    | succ j => exact disjoint_pair hd hx0 (by simpa using ej) hij ha'
  | succ i =>
    have ei' : (x :: l)[i + 1]? = some hi := by simpa using ei
    cases j with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at ej
      subst ej
      rw [hview]
      exact disjoint_pair hd ei' hx0 hij ha
    | succ j => exact disjoint_pair hd ei' (by simpa using ej) hij ha

end Swap

/-! ## `Separate` with a new owner cell at the head -/

section SwapSep

variable {D' : Decoders} {v : World} {l : List H} {p : Ptr} {n cap N : Nat} {word : Ptr}

/-- `Separate` after an `IoBufMut` at the head becomes an `IoBuf` with the same blocks, counts
and records, whose owner cell `N` no list of `Separate` names. -/
theorem separate_swap (hs : Separate D' v (.bufMut p n cap word :: l) = true)
    (hbl : (claims D' v (.buf p n ⟨N⟩ :: l)).map (·.2) =
      (claims D' v (.bufMut p n cap word :: l)).map (·.2))
    (hcc : countCells D' v (.buf p n ⟨N⟩ :: l) = countCells D' v (.bufMut p n cap word :: l))
    (hre : records D' v (.buf p n ⟨N⟩ :: l) = records D' v (.bufMut p n cap word :: l))
    (hO : N ∉ ownerCells l) (hC : N ∉ (countCells D' v (.bufMut p n cap word :: l)).map (·.1))
    (hA : N ∉ arcCells l) (hB : N ∉ (claims D' v (.bufMut p n cap word :: l)).map (·.2))
    (hV : N ∉ (H.bufMut p n cap word :: l).filterMap viewAlloc)
    (hR : N ∉ (records D' v (.bufMut p n cap word :: l)).map (·.1)) (hW : H.own N ∉ l) :
    Separate D' v (.buf p n ⟨N⟩ :: l) = true := by
  have hoc : ownerCells (H.buf p n ⟨N⟩ :: l) =
      N :: ownerCells (H.bufMut p n cap word :: l) := rfl
  have hac : arcCells (H.buf p n ⟨N⟩ :: l) = arcCells (H.bufMut p n cap word :: l) := rfl
  have hva : (H.buf p n ⟨N⟩ :: l).filterMap viewAlloc =
      (H.bufMut p n cap word :: l).filterMap viewAlloc := by
    simp only [List.filterMap_cons, viewAlloc_buf, viewAlloc_bufMut]
  have hOx : N ∉ ownerCells (H.bufMut p n cap word :: l) := hO
  have hAx : N ∉ arcCells (H.bufMut p n cap word :: l) := hA
  have hWx : ∀ c, H.own c ∈ (H.bufMut p n cap word :: l) → c ≠ N := fun c hc e => by
    subst e
    rcases List.mem_cons.mp hc with h | h
    · cases h
    · exact hW h
  unfold Separate at hs ⊢
  simp only [hbl, hcc, hre, hoc, hac, hva]
  simp only [Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    Bool.not_eq_true'] at hs ⊢
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := hs
  have hnC : N ∉ dedup ((countCells D' v (H.bufMut p n cap word :: l)).map (·.1)) :=
    fun h => hC (mem_dedup.mp h)
  have hnA : N ∉ dedup (arcCells (H.bufMut p n cap word :: l)) := fun h => hAx (mem_dedup.mp h)
  have hnot : N ∉ ownerCells (H.bufMut p n cap word :: l) ++
      dedup ((countCells D' v (H.bufMut p n cap word :: l)).map (·.1)) ++
      dedup (arcCells (H.bufMut p n cap word :: l)) := by
    simp only [List.mem_append, not_or]; exact ⟨⟨hOx, hnC⟩, hnA⟩
  have hnAl : N ∉ (claims D' v (H.bufMut p n cap word :: l)).map (·.2) ++
      (H.bufMut p n cap word :: l).filterMap viewAlloc ++
      (records D' v (H.bufMut p n cap word :: l)).map (·.1) := by
    simp only [List.mem_append, not_or]; exact ⟨⟨hB, hV⟩, hR⟩
  refine ⟨⟨⟨⟨⟨h1, h2⟩, ?_⟩, ?_⟩, h5⟩, ?_⟩
  · apply allDistinct_of_nodup
    rw [List.cons_append, List.cons_append, List.nodup_cons]
    exact ⟨hnot, allDistinct_nodup h3⟩
  · intro c hc
    rw [List.cons_append, List.cons_append, List.mem_cons] at hc
    rcases hc with rfl | hc
    · rw [← Bool.not_eq_true, List.contains_iff_mem]
      exact hnAl
    · exact h4 c hc
  · intro c hc
    have h6c := h6 c hc
    have hcN : c ≠ N := by
      obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
      cases y with
      | own c' =>
        simp only [Option.some.injEq] at hyc
        subst hyc
        intro e
        subst e
        rcases List.mem_cons.mp hy with h | h
        · cases h
        · exact hW h
      | _ => simp at hyc
    rw [← Bool.not_eq_true, List.contains_iff_mem] at h6c ⊢
    intro hm
    apply h6c
    rcases List.mem_append.mp hm with hm | hm
    · rcases List.mem_append.mp hm with hm | hm
      · exact List.mem_append_left _ (List.mem_append_left _ hm)
      · refine List.mem_append_left _ (List.mem_append_right _ ?_)
        rcases List.mem_append.mp hm with hm | hm
        · rcases List.mem_append.mp hm with hm | hm
          · rcases List.mem_cons.mp hm with e | hm
            · exact absurd e hcN
            · exact List.mem_append_left _ (List.mem_append_left _ hm)
          · exact List.mem_append_left _ (List.mem_append_right _ hm)
        · exact List.mem_append_right _ hm
    · exact List.mem_append_right _ hm

end SwapSep

/-! ## `Inv` and `Live` after the swap -/

section SwapInv

variable {D' : Decoders}

/-- A valid `IoBufMut` keeps no `Bytes`: its word is empty, a descriptor or a native record. -/
theorem innerOf_mut {v : World} {p : Ptr} {n cap : Nat} {word : Ptr}
    (h : repMut D' v p n cap word = true) : innerOf D' v (.bufMut p n cap word) = none := by
  cases hr : recordAt D' v word with
  | none => simp [innerOf, wordOf, hr]
  | some q =>
    obtain ⟨r', refs, st⟩ := q
    cases st with
    | native base lay => simp [innerOf, wordOf, hr]
    | external bs =>
      cases word with
      | addr d => simp [recordAt] at hr
      | into a b s o =>
        unfold repMut at h
        simp [hr] at h

/-- The `IoBuf` owns a block alone exactly when its word is a descriptor, and then the block of
the `IoBufMut`, which holds a descriptor too. -/
theorem soleAlloc_swap {v : World} {p : Ptr} {n cap N : Nat} {word word' : Ptr}
    (hcell : cellAs (T := Ptr) v N = some word') (hd : isDesc (some word') = isDesc (some word)) :
    soleAlloc v (.buf p n ⟨N⟩) = none ∨
      soleAlloc v (.buf p n ⟨N⟩) = soleAlloc v (.bufMut p n cap word) := by
  cases p with
  | addr q => exact .inl rfl
  | into a b s o =>
    have hz : wordOf v (H.buf (.into a b s o) n ⟨N⟩) = some word' := hcell
    unfold soleAlloc
    rw [hz]
    cases word' with
    | into _ _ _ _ => exact .inl rfl
    | addr d' =>
      by_cases h1 : d' % 2 = 1
      · right
        have hd' : isDesc (some word) = true := by
          rw [← hd]; simp [isDesc, h1]
        cases word with
        | into _ _ _ _ => simp [isDesc] at hd'
        | addr d =>
          have h2 : d % 2 = 1 := by simpa [isDesc] using hd'
          simp [wordOf, h1, h2]
      · left
        simp [h1]

/-- (S) `Inv` after the `IoBufMut` at the head becomes an `IoBuf` over the same view, whose
owner cell `N` holds a word with the same token: the same record word, or a descriptor where the
`IoBufMut` held one. No list of `Inv` names `N`. -/
theorem inv_swap {v : World} {l : List H} {p : Ptr} {n cap N : Nat} {word word' : Ptr}
    (hinv : Rep.Inv D' v (.bufMut p n cap word :: l) = true)
    (hcell : cellAs (T := Ptr) v N = some word')
    (hid : recordId (some word') = recordId (some word))
    (hrec : recordAt D' v word' = recordAt D' v word)
    (hd : isDesc (some word') = isDesc (some word))
    (hrz : repBuf D' v p n word' = true)
    (hO : N ∉ ownerCells l) (hC : N ∉ (countCells D' v (.bufMut p n cap word :: l)).map (·.1))
    (hA : N ∉ arcCells l) (hB : N ∉ (claims D' v (.bufMut p n cap word :: l)).map (·.2))
    (hV : N ∉ (H.bufMut p n cap word :: l).filterMap viewAlloc)
    (hR : N ∉ (records D' v (.bufMut p n cap word :: l)).map (·.1)) (hW : H.own N ∉ l) :
    Rep.Inv D' v (.buf p n ⟨N⟩ :: l) = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hxb : namedOf (H.bufMut p n cap word) = none := rfl
  have hzb : namedOf (H.buf p n ⟨N⟩) = none := rfl
  have hzw : wordOf v (H.buf p n ⟨N⟩) = some word' := hcell
  have hxw : wordOf v (H.bufMut p n cap word) = some word := rfl
  have hxi : innerOf D' v (.bufMut p n cap word) = none :=
    innerOf_mut (hreps _ (List.mem_cons_self ..))
  have hzi : innerOf D' v (.buf p n ⟨N⟩) = none := by
    have e : (wordOf v (H.buf p n ⟨N⟩)).bind (recordAt D' v) =
        (wordOf v (H.bufMut p n cap word)).bind (recordAt D' v) := by
      rw [hzw, hxw]; exact hrec
    unfold innerOf at hxi ⊢
    rw [e]
    exact hxi
  have hva : viewAlloc (H.buf p n ⟨N⟩) = viewAlloc (H.bufMut p n cap word) := by
    rw [viewAlloc_buf, viewAlloc_bufMut]
  have hdb : descBlock v (H.buf p n ⟨N⟩) = descBlock v (H.bufMut p n cap word) := by
    unfold descBlock
    rw [hzw, hxw, hd, hva]
  have hbl : (claims D' v (.buf p n ⟨N⟩ :: l)).map (·.2) =
      (claims D' v (.bufMut p n cap word :: l)).map (·.2) := by
    rw [claims_blocks, claims_blocks, ownerViews_cons hzb hzi, ownerViews_cons hxb hxi,
      records_swap hxb hzb hxi hzi hzw hxw hrec, allBytes_cons hzb hzi, allBytes_cons hxb hxi]
    simp only [List.filterMap_cons, hdb]
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩
  · rcases List.mem_cons.mp hy with rfl | hy
    · show (cellAs (T := Ptr) v N).any (repBuf D' v p n) = true
      rw [hcell]
      exact hrz
    · exact hreps y (List.mem_cons_of_mem _ hy)
  · rw [countsOk_swap hxb hzb hxi hzi hzw hxw hid hrec]
    exact hco
  · unfold sharesOk at hsh ⊢
    rw [allBytes_cons hzb hzi]
    rw [allBytes_cons hxb hxi] at hsh
    exact hsh
  · exact disjoint_swap hdis (viewAllocs_swap hxb hzb hxi hzi hva) (soleAlloc_swap hcell hd)
  · exact separate_swap hsep hbl (countCells_swap hxb hzb hxi hzi hzw hxw hrec)
      (records_swap hxb hzb hxi hzi hzw hxw hrec) hO hC hA hB hV hR hW

end SwapInv

section SwapLive

theorem arcRefs_cons_none {j : Nat} {y : H} (hy : arcCell y = none) (L : List (Nat × H))
    (c : Atomic Usize) : arcRefs ((j, y) :: L) c = arcRefs L c := by
  have hne : (y == H.arc c) = false := by
    cases y <;> simp_all [arcCell]
  unfold arcRefs
  rw [List.filter_cons]
  simp [hne]

/-- `arcsOk` after a held handle that is no `Arc` is replaced by another that is none, each of
whose claims was a held claim or lies on a cell that no reference past the limit claims. -/
theorem arcsOk_swap {v : World} {held over : List (Nat × H)} {i : Nat} {x z : H}
    (hxa : arcCell x = none) (hza : arcCell z = none)
    (hcl : ∀ y ∈ claimsH D v z, y ∈ heldClaims D v (x :: held.map (·.2)) ∨
      OverFree D v ⟨(i, x) :: held, over⟩ y.1)
    (h : arcsOk D v ⟨(i, x) :: held, over⟩ = true) :
    arcsOk D v ⟨(i, z) :: held, over⟩ = true := by
  have hr : ∀ c, arcRefs ((i, z) :: held ++ over) c = arcRefs ((i, x) :: held ++ over) c :=
    fun c => by
      rw [List.cons_append, List.cons_append, arcRefs_cons_none hza, arcRefs_cons_none hxa]
  have hr' : ∀ c, arcRefs ((i, z) :: held) c = arcRefs ((i, x) :: held) c := fun c => by
    rw [arcRefs_cons_none hza, arcRefs_cons_none hxa]
  have hhz : (⟨(i, z) :: held, over⟩ : Ghost).handles = z :: held.map (·.2) := rfl
  have hhx : (⟨(i, x) :: held, over⟩ : Ghost).handles = x :: held.map (·.2) := rfl
  unfold arcsOk at h ⊢
  simp only [Bool.and_eq_true, List.all_eq_true] at h ⊢
  obtain ⟨h1, h2⟩ := h
  refine ⟨fun e he => ?_, ?_⟩
  · rw [List.cons_append, List.mem_cons] at he
    rcases he with rfl | he
    · cases z <;> simp_all [arcCell]
    · have := h1 e (by rw [List.cons_append]; exact List.mem_cons_of_mem _ he)
      rcases e with ⟨j, y⟩
      cases y <;> simp_all
  · refine overApart_mono h2 (fun _ h => h)
      (fun e he => overStays_same ((overApart_iff.mp h2).2 e he)) (Nat.le_refl _) fun y hy => ?_
    rw [hhz, heldClaims_cons] at hy
    rcases List.mem_append.mp hy with hy | hy
    · rcases hcl y hy with h | h
      · exact .inl (by rw [hhx]; exact h)
      · exact .inr (.inr h)
    · exact .inl (by rw [hhx, heldClaims_cons]; exact List.mem_append_right _ hy)

theorem innerOf_cellsLess (w : World) (over : List (Nat × H)) (y : H) :
    innerOf D (cellsLess D (cellsOf w) over) y = innerOf D (cellsOf w) y := by
  unfold innerOf
  rw [wordOf_cellsLess, recordAt_cellsLess]

/-- The `IoBufMut` records of a list with an `IoBuf` at the head are among those with any
handle there. -/
theorem mutCounts_swap {v : World} {L : List H} {x : H} {p : Ptr} {n N : Nat} {c : Nat}
    (hc : c ∈ mutCounts D v (.buf p n ⟨N⟩ :: L)) : c ∈ mutCounts D v (x :: L) := by
  unfold mutCounts at hc ⊢
  obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
  rcases List.mem_cons.mp hy with rfl | hy
  · simp at hyc
  · exact List.mem_filterMap.mpr ⟨y, List.mem_cons_of_mem _ hy, hyc⟩

/-- (S) The counting layer after the held `IoBufMut` of task `i` becomes an `IoBuf` over the same
view, whose owner cell is the next cell and holds `word'`: a word with the same token as `word`,
the same record word or a descriptor where `word` is one. `hrep` checks the new view wherever the
`IoBufMut` is valid. -/
theorem live_swap {w : World} {g : Ghost} {held : List (Nat × H)} {i : Nat} {p : Ptr}
    {n cap : Nat} {word word' : Ptr} {lk : LockState}
    (hl : Live D (w, g)) (hg : g.held = (i, .bufMut p n cap word) :: held)
    (hid : recordId (some word') = recordId (some word))
    (hrec : ∀ v, recordAt D v word' = recordAt D v word)
    (hd : isDesc (some word') = isDesc (some word))
    (hrep : ∀ v, repMut D v p n cap word = true → repBuf D v p n word' = true) :
    Live D (w.addCell ⟨Cell.enc word', lk⟩,
      ⟨(i, .buf p n ⟨w.cells.length⟩) :: held, g.over⟩) := by
  have h := grows_addCell w word' lk
  obtain ⟨-, harc', -⟩ := live_grow h hl
  obtain ⟨hinv, harc, hok⟩ := hl
  change Rep.Inv D (cellsLess D (cellsOf w) g.over) g.handles = true at hinv
  change arcsOk D (cellsOf w) g = true at harc
  change arcsOk D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩)) g = true at harc'
  have hc : Grows (cellsOf w) (cellsOf (w.addCell ⟨Cell.enc word', lk⟩)) := h
  have hv := hc.cellsLess (D' := D) g.over
  have hlen : (cellsLess D (cellsOf w) g.over).cells.length = w.cells.length := lessOf_length w g
  have hh1 : g.handles = .bufMut p n cap word :: held.map (·.2) := by simp [Ghost.handles, hg]
  rw [hh1] at hinv
  have hinv1 := hv.inv hinv
  obtain ⟨hreps0, -, -, -, -⟩ := inv_parts hinv
  have hw : ∀ y ∈ H.bufMut p n cap word :: held.map (·.2),
      wordOf (cellsLess D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩)) g.over) y =
        wordOf (cellsLess D (cellsOf w) g.over) y := fun y hy =>
    hv.wordOf (fun _ _ _ he => ownerCell_lt (hreps0 y hy) he)
  obtain ⟨hO, hC, hB, hV, hR, hW⟩ := fresh_lists (D' := D)
    (l := H.bufMut p n cap word :: held.map (·.2)) hinv (fun y hy => hy) rfl rfl rfl
  rw [hlen] at hO hC hB hV hR hW
  have hcell : cellAs (T := Ptr) (cellsLess D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩)) g.over)
      w.cells.length = some word' := by
    rw [cellAs_ptr_cellsLess]; exact cellAs_addCell w word' lk
  have hrx : repMut D (cellsLess D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩)) g.over) p n cap
      word = true := (inv_parts hinv1).1 _ (List.mem_cons_self ..)
  have hg0 : g = ⟨(i, .bufMut p n cap word) :: held, g.over⟩ := by
    rcases g with ⟨gh, go⟩
    dsimp only at hg ⊢
    rw [hg]
  have hA : w.cells.length ∉ arcCells (held.map (·.2)) := fun hm => by
    have hm' : w.cells.length ∈ arcCells g.handles := by rw [hh1]; exact hm
    have := arcCells_lt (u := cellsOf w) harc hm'
    exact Nat.lt_irrefl _ this
  refine ⟨?_, ?_, hok⟩
  · show Rep.Inv D (cellsLess D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩)) g.over)
      (H.buf p n ⟨w.cells.length⟩ :: held.map (·.2)) = true
    refine inv_swap hinv1 hcell hid (hrec _) hd (hrep _ hrx) hO ?_ hA ?_ hV ?_
      (fun hm => hW (List.mem_cons_of_mem _ hm))
    · rw [countCells_shape hv.alloc hw]; exact hC
    · rw [claims_shape hv.alloc hw]; exact hB
    · rw [records_shape hv.alloc hw]; exact hR
  · show arcsOk D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩))
      ⟨(i, .buf p n ⟨w.cells.length⟩) :: held, g.over⟩ = true
    rw [hg0] at harc'
    have hxi : innerOf D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩)) (.bufMut p n cap word) =
        none := by
      rw [← innerOf_cellsLess]; exact innerOf_mut hrx
    have hzw : wordOf (cellsOf (w.addCell ⟨Cell.enc word', lk⟩))
        (H.buf p n ⟨w.cells.length⟩) = some word' := cellAs_addCell w word' lk
    have hzi : innerOf D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩))
        (.buf p n ⟨w.cells.length⟩) = none := by
      have e : (wordOf (cellsOf (w.addCell ⟨Cell.enc word', lk⟩))
          (H.buf p n ⟨w.cells.length⟩)).bind
            (recordAt D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩))) =
          (wordOf (cellsOf (w.addCell ⟨Cell.enc word', lk⟩)) (H.bufMut p n cap word)).bind
            (recordAt D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩))) := by
        rw [hzw]; exact hrec _
      unfold innerOf at hxi ⊢
      rw [e]
      exact hxi
    have hap' : overApart D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩))
        ⟨(i, .bufMut p n cap word) :: held, g.over⟩ = true :=
      ((Bool.and_eq_true _ _).mp harc').2
    refine arcsOk_swap rfl rfl (fun y hy => .inr ?_) harc'
    have hfoot := mem_footH_of_claim hy
    simp only [footH, List.mem_cons, List.mem_append] at hfoot
    rw [show Rep.cellAs (T := Ptr) (cellsOf (w.addCell ⟨Cell.enc word', lk⟩)) w.cells.length =
      some word' from hzw, hid] at hfoot
    have hown : ∀ c ∈ (allocId p).toList ++ (recordId (some word)).toList.flatMap
        (recordFoot D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩))),
        OverFree D (cellsOf (w.addCell ⟨Cell.enc word', lk⟩))
          ⟨(i, .bufMut p n cap word) :: held, g.over⟩ c := fun c hcm =>
      overFree_of_own hap' (mem_heldClaims.mpr ⟨_, List.mem_cons_self, by
        simp only [claimsH]; exact List.mem_map.mpr ⟨c, hcm, rfl⟩⟩)
    rcases hfoot with (h | h) | h
    · -- the new owner cell
      rw [h]
      exact overFree_ext (g := g) ((Bool.and_eq_true _ _).mp harc).2 rfl
        (fun c _ => hc.alloc c) (by rw [hc.length]; omega) (Nat.le_refl _)
    · exact hown _ (List.mem_append_left _ h)
    · exact hown _ (List.mem_append_right _ h)

end SwapLive

/-! ## A descriptor `IoBufMut` hands its block to a new record -/

section DescRec

variable {D' : Decoders} {v : World} {l : List H} {p : Ptr} {n cap d r N : Nat} {word : Ptr}
  {cnt : Atomic Usize} {rec : RecordV}

/-- `Separate` after the descriptor `IoBufMut` at the head becomes an `IoBufMut` of a record that
keeps its block: the blocks are the same up to order, the count cells and the records gain the
new count cell and record, which lie at or past `N`, where every cell the lists of `Separate`
name lies below `N`. -/
theorem separate_descRec (hs : Separate D' v (.bufMut p n cap (.addr d) :: l) = true)
    (hbl : ((claims D' v (.bufMut p n cap word :: l)).map (·.2)).Perm
      ((claims D' v (.bufMut p n cap (.addr d) :: l)).map (·.2)))
    (hcc : countCells D' v (.bufMut p n cap word :: l) =
      (cnt.id, .inl r) :: countCells D' v (.bufMut p n cap (.addr d) :: l))
    (hre : records D' v (.bufMut p n cap word :: l) =
      (r, rec) :: records D' v (.bufMut p n cap (.addr d) :: l))
    (hB : ∀ c ∈ (claims D' v (.bufMut p n cap (.addr d) :: l)).map (·.2), c < N)
    (hO : ∀ c ∈ ownerCells l, c < N)
    (hC : ∀ c ∈ (countCells D' v (.bufMut p n cap (.addr d) :: l)).map (·.1), c < N)
    (hA : ∀ c ∈ arcCells l, c < N) (hW : ∀ c, H.own c ∈ l → c < N)
    (hV : ∀ c ∈ (H.bufMut p n cap (.addr d) :: l).filterMap viewAlloc, c < N)
    (hR : ∀ c ∈ (records D' v (.bufMut p n cap (.addr d) :: l)).map (·.1), c < N)
    (hc : N ≤ cnt.id) (hr : N ≤ r) (hcr : cnt.id ≠ r) :
    Separate D' v (.bufMut p n cap word :: l) = true := by
  have hva : (H.bufMut p n cap word :: l).filterMap viewAlloc =
      (H.bufMut p n cap (.addr d) :: l).filterMap viewAlloc := by
    simp only [List.filterMap_cons, viewAlloc_bufMut]
  have hoc : ownerCells (H.bufMut p n cap word :: l) =
      ownerCells (H.bufMut p n cap (.addr d) :: l) := rfl
  have hac : arcCells (H.bufMut p n cap word :: l) =
      arcCells (H.bufMut p n cap (.addr d) :: l) := rfl
  have hO' : ∀ c ∈ ownerCells (H.bufMut p n cap (.addr d) :: l), c < N := hO
  have hA' : ∀ c ∈ arcCells (H.bufMut p n cap (.addr d) :: l), c < N := hA
  have hc0 : cnt.id ∉ (countCells D' v (.bufMut p n cap (.addr d) :: l)).map (·.1) :=
    fun h => by have := hC _ h; omega
  have hmb : ∀ c, c ∈ (claims D' v (.bufMut p n cap word :: l)).map (·.2) ↔
      c ∈ (claims D' v (.bufMut p n cap (.addr d) :: l)).map (·.2) := fun c => hbl.mem_iff
  unfold Separate at hs ⊢
  rw [hcc, hre, hoc, hac, hva]
  simp only [List.map_cons]
  rw [dedup_cons_fresh hc0]
  simp only [Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    Bool.not_eq_true'] at hs ⊢
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := hs
  have hold : ∀ c, c ∈ ownerCells (H.bufMut p n cap (.addr d) :: l) ++
      dedup ((countCells D' v (.bufMut p n cap (.addr d) :: l)).map (·.1)) ++
      dedup (arcCells (H.bufMut p n cap (.addr d) :: l)) → c < N := fun c hx => by
    simp only [List.mem_append, mem_dedup] at hx
    rcases hx with (h | h) | h
    · exact hO' _ h
    · exact hC _ h
    · exact hA' _ h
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
  · intro c hx
    rw [← Bool.not_eq_true, List.contains_iff_mem]
    intro hm
    simp only [List.mem_append, List.mem_cons, hmb] at hm
    by_cases hx0 : c = cnt.id
    · subst hx0
      rcases hm with (hm | hm) | hm | hm
      · have := hB _ hm; omega
      · have := hV _ hm; omega
      · exact hcr hm
      · have := hR _ hm; omega
    · have hx' : c ∈ ownerCells (H.bufMut p n cap (.addr d) :: l) ++
          dedup ((countCells D' v (.bufMut p n cap (.addr d) :: l)).map (·.1)) ++
          dedup (arcCells (H.bufMut p n cap (.addr d) :: l)) := by
        simp only [List.mem_append, List.mem_cons, hx0, false_or] at hx ⊢
        exact hx
      have hxN := hold c hx'
      have h4x := h4 c hx'
      rw [← Bool.not_eq_true, List.contains_iff_mem] at h4x
      apply h4x
      simp only [List.mem_append]
      rcases hm with (hm | hm) | hm | hm
      · exact .inl (.inl hm)
      · exact .inl (.inr hm)
      · omega
      · exact .inr hm
  · intro c hx
    have hxN : c < N := by
      obtain ⟨y, hy, hyx⟩ := List.mem_filterMap.mp hx
      cases y with
      | own c' =>
        simp only [Option.some.injEq] at hyx
        subst hyx
        rcases List.mem_cons.mp hy with h | h
        · cases h
        · exact hW _ h
      | _ => simp at hyx
    have hxc : ¬ c = cnt.id := by omega
    have hxr : ¬ c = r := by omega
    have h6x := h6 c hx
    rw [← Bool.not_eq_true, List.contains_iff_mem] at h6x ⊢
    intro hm
    apply h6x
    simp only [List.mem_append, List.mem_cons, hmb, hxc, hxr, false_or] at hm ⊢
    exact hm

/-- (R) `Inv` after the descriptor `IoBufMut` at the head becomes an `IoBufMut` of the same view
under a record that counts 1 and keeps the descriptor's block `a`. The record and its count cell
lie at or past `N`, every cell that the lists of `Separate` name lies below `N`. -/
theorem inv_descRec {a bb s o : Nat} {base : Ptr} {lay : Layout}
    (hinv : Rep.Inv D' v (.bufMut (.into a bb s o) n cap (.addr d) :: l) = true)
    (hd : d % 2 = 1) (hrec : recordAt D' v word = some (r, ⟨cnt, .native base lay⟩))
    (hba : allocId base = some a) (hc1 : countAt v cnt = some 1)
    (hrep : repMut D' v (.into a bb s o) n cap word = true)
    (hB : ∀ c ∈ (claims D' v (.bufMut (.into a bb s o) n cap (.addr d) :: l)).map (·.2), c < N)
    (hO : ∀ c ∈ ownerCells l, c < N)
    (hC : ∀ c ∈ (countCells D' v (.bufMut (.into a bb s o) n cap (.addr d) :: l)).map (·.1),
      c < N)
    (hA : ∀ c ∈ arcCells l, c < N) (hW : ∀ c, H.own c ∈ l → c < N)
    (hV : ∀ c ∈ (H.bufMut (.into a bb s o) n cap (.addr d) :: l).filterMap viewAlloc, c < N)
    (hR : ∀ c ∈ (records D' v (.bufMut (.into a bb s o) n cap (.addr d) :: l)).map (·.1),
      c < N)
    (hc : N ≤ cnt.id) (hr : N ≤ r) (hcr : cnt.id ≠ r) :
    Rep.Inv D' v (.bufMut (.into a bb s o) n cap word :: l) = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hxb : namedOf (H.bufMut (.into a bb s o) n cap (.addr d)) = none := rfl
  have hxr : ∀ w', wordOf v (H.bufMut (.into a bb s o) n cap (.addr d)) = some w' →
      recordAt D' v w' = none := fun w' hw => by
    simp only [wordOf, Option.some.injEq] at hw
    subst hw
    rfl
  have hxi : innerOf D' v (H.bufMut (.into a bb s o) n cap (.addr d)) = none := innerOf_noRec hxr
  have hrl : records D' v (.bufMut (.into a bb s o) n cap (.addr d) :: l) = records D' v l :=
    records_consNone hxb hxr
  have hfr : ∀ q ∈ records D' v l, q.1 ≠ r := fun q hq he => by
    rw [← hrl] at hq
    have := hR _ (List.mem_map_of_mem hq)
    rw [he] at this
    omega
  have hco' : countsOk D' v l = true := by
    have := countsOk_remove (D' := D') (w := v) (l1 := []) (l2 := l) hco hxb hxi
      (fun r' hr' => by simp [wordOf, recordId] at hr')
    simpa using this
  have hsh' : sharesOk D' v l = true := by
    have := sharesOk_remove (D' := D') (w := v) (l1 := []) (l2 := l) hxb hxi
    simp only [List.nil_append] at this
    rw [this]; exact hsh
  have hdbx : descBlock v (H.bufMut (.into a bb s o) n cap (.addr d)) = some a := by
    simp [descBlock, wordOf, isDesc, hd, viewAlloc]
  have hdb : descBlock v (H.bufMut (.into a bb s o) n cap word) = none := by
    obtain ⟨⟨b', s', rfl⟩, -, -⟩ := recordAt_spec hrec
    rfl
  have hbx : (claims D' v (.bufMut (.into a bb s o) n cap (.addr d) :: l)).map (·.2) =
      a :: (claims D' v l).map (·.2) := by
    rw [claims_blocks, claims_blocks, ownerViews_cons hxb hxi, hrl, allBytes_cons hxb hxi]
    simp only [List.filterMap_cons, hdbx, List.cons_append]
  have hbl : ((claims D' v (.bufMut (.into a bb s o) n cap word :: l)).map (·.2)).Perm
      ((claims D' v (.bufMut (.into a bb s o) n cap (.addr d) :: l)).map (·.2)) := by
    rw [hbx, claims_blocks, claims_blocks, ownerViews_recCons hrec, records_recCons hrec hfr,
      allBytes_recCons hrec]
    simp only [List.filterMap_cons, hdb, hba, List.append_assoc]
    have e : ∀ (X Y Z : List Nat), (X ++ (Y ++ a :: Z)).Perm (a :: (X ++ (Y ++ Z))) :=
      fun X Y Z => by rw [← List.append_assoc, ← List.append_assoc]; exact List.perm_middle
    exact e _ _ _
  have hsole : soleAlloc v (H.bufMut (.into a bb s o) n cap word) =
      soleAlloc v (H.bufMut (.into a bb s o) n cap (.addr d)) := by
    obtain ⟨⟨b', s', rfl⟩, -, -⟩ := recordAt_spec hrec
    simp [soleAlloc, wordOf, hd]
  have hview : viewAllocs D' v (H.bufMut (.into a bb s o) n cap word) =
      viewAllocs D' v (H.bufMut (.into a bb s o) n cap (.addr d)) := by
    rw [viewAllocs_rec hrec, viewAllocs_desc]
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, countsOk_recCons hrec hfr hco' hc1⟩, ?_⟩, ?_⟩, ?_⟩
  · rcases List.mem_cons.mp hy with rfl | hy
    · exact hrep
    · exact hreps y (List.mem_cons_of_mem _ hy)
  · rw [sharesOk_recCons hrec]; exact hsh'
  · exact disjoint_swap hdis hview (.inr hsole)
  · refine separate_descRec (rec := ⟨cnt, .native base lay⟩) hsep hbl ?_ ?_ hB hO hC hA hW hV
      hR      hc hr hcr
    · rw [countCells_recCons hrec hfr, countCells_consNone hxb hxr]
    · rw [records_recCons hrec hfr, hrl]

/-- What the `Rep` of a descriptor `IoBufMut` says of its block. -/
theorem repMut_desc {u : World} {a bb s o d : Nat}
    (h : repMut D' u (.into a bb s o) n cap (.addr d) = true) (hd : d % 2 = 1) :
    n ≤ cap ∧ provOk u (.into a bb s o) = true ∧ d < 2 ^ 64 ∧ (unpack64 d).tail = 0 ∧
      heapBlock u a bb ⟨(unpack64 d).size, (unpack64 d).align⟩ = true ∧
      s = (unpack64 d).size ∧ o + cap = (unpack64 d).size ∧
      (bytesAt u (.into a bb s o) n).isSome = true := by
  obtain ⟨m, rfl⟩ : ∃ m, d = m + 1 := ⟨d - 1, by omega⟩
  rw [repMut_desc_eq] at h
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
  obtain ⟨⟨hnc, hprov⟩, ⟨⟨⟨⟨⟨⟨-, hd64⟩, ht⟩, hhb⟩, hsz⟩, hoe⟩, hby⟩⟩ := h
  exact ⟨hnc, hprov, hd64, ht, hhb, hsz, hoe, hby⟩

end DescRec

/-- (R) The counting layer after the held descriptor `IoBufMut` of task `i`, at the head of the
ghost, becomes an `IoBufMut` of the record that `Owner::with_refs` boxes over its block with
count 1. The references past the limit that lowered no cell leave the ghost. -/
theorem live_descRec {w : World} {g : Ghost} {held : List (Nat × H)} {i : Nat}
    {a bb s o n cap d : Nat} (hl : Live D (w, g))
    (hg : g.held = (i, .bufMut (.into a bb s o) n cap (.addr d)) :: held) (hd : d % 2 = 1) :
    Live D (refsW w 1 (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩,
      ⟨(i, .bufMut (.into a bb s o) n cap (refsP w 1)) :: held,
        g.over.filter (keepOver D (cellsOf w)
          (cellsOf (refsW w 1 (.into a bb s 0)
            ⟨(unpack64 d).size, (unpack64 d).align⟩)))⟩) := by
  generalize hlay : (⟨(unpack64 d).size, (unpack64 d).align⟩ : Layout) = lay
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
  have hh : g.handles = .bufMut (.into a bb s o) n cap (.addr d) :: held.map (·.2) := by
    simp [Ghost.handles, hg]
  rw [hh] at hinv1 hinv2
  have hEl : Ext (Rep.cellsLess D (cellsOf w) over')
      (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over') :=
    hE.cellsLess fun e he => .inl (hkeep e he).1
  have hlen0 : (Rep.cellsLess D (cellsOf w) over').cells.length = w.cells.length :=
    lessOf_length w ⟨g.held, over'⟩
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
  -- The descriptor view, under the new record.
  have hrx : repMut D (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
      (.into a bb s o) n cap (.addr d) = true := (inv_parts hinv2).1 _ (List.mem_cons_self ..)
  have hrep : repMut D (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
      (.into a bb s o) n cap (refsP w 1) = true := by
    obtain ⟨hnc, hprov, -, -, hhb, hsz, hoe, hby⟩ := repMut_desc hrx hd
    unfold repMut
    rw [refsP_into] at hrec0 ⊢
    simp only [hrec0, hc1, hnc, hprov, decide_true, Bool.true_and, beq_self_eq_true]
    subst hlay
    rw [nativeView_into, hhb, hby]
    simp [hsz]
    omega
  -- Inv with the new handle.
  obtain ⟨hwR, hRR, hSR⟩ := hEl.reads hinv1
  refine ⟨?_, ?_, hok2⟩
  · show Rep.Inv D (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
      (H.bufMut (.into a bb s o) n cap (refsP w 1) :: held.map (·.2)) = true
    refine inv_descRec (N := w.cells.length) hinv2 hd hrec0 rfl hc1 hrep ?_ ?_ ?_ ?_ ?_ ?_ ?_
      (Nat.le_refl _) (by omega) (by simp)
    · rw [claims_loc hwR hRR hSR, ← hlen0]; exact fun c hm => claims_lt hinv1 hm
    · rw [← hlen0]; exact fun c hm => ownerCells_lt hinv1 hm
    · rw [countCells_loc hwR hRR hSR, ← hlen0]; exact fun c hm => countCells_lt hinv1 hm
    · intro c hm
      have hm' : c ∈ arcCells (⟨g.held, over'⟩ : Ghost).handles := by
        show c ∈ arcCells g.handles
        rw [hh]
        exact hm
      exact arcCells_lt harc1 hm'
    · rw [← hlen0]; exact fun c hm => owned_lt hinv1 (List.mem_cons_of_mem _ hm)
    · rw [← hlen0]; exact fun c hm => viewAllocs_lt hinv1 hm
    · rw [records_loc hwR hRR hSR, ← hlen0]; exact fun c hm => recordIds_lt hm
  · rw [hg] at harc1 harc2
    have hxr : ∀ w', wordOf (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
        (H.bufMut (.into a bb s o) n cap (.addr d)) = some w' →
        Rep.recordAt D (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over') w' =
          none := fun w' hw => by
      simp only [wordOf, Option.some.injEq] at hw
      subst hw
      rfl
    have hfrU : ∀ q ∈ records D
        (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
        (held.map (·.2)), q.1 ≠ w.cells.length + 1 := fun q hq he => by
      rw [← records_consNone (x := H.bufMut (.into a bb s o) n cap (.addr d)) rfl hxr,
        records_loc hwR hRR hSR] at hq
      have := recordIds_lt (List.mem_map_of_mem (f := (·.1)) hq)
      rw [hlen0, he] at this
      omega
    have hsh : ∀ L, countCells D
        (Rep.cellsLess D (cellsOf (refsW w 1 (.into a bb s 0) lay)) over')
        L = countCells D (cellsOf (refsW w 1 (.into a bb s 0) lay)) L := fun L =>
      countCells_shape (allocOf_cellsLess D (refsW w 1 (.into a bb s 0) lay) over')
        (fun h _ => wordOf_cellsLess D (refsW w 1 (.into a bb s 0) lay) over' h)
    have hcc : (countCells D (cellsOf (refsW w 1 (.into a bb s 0) lay))
        (H.bufMut (.into a bb s o) n cap (refsP w 1) :: held.map (·.2))).map (·.1) =
        w.cells.length :: (countCells D (cellsOf (refsW w 1 (.into a bb s 0) lay))
          (H.bufMut (.into a bb s o) n cap (.addr d) :: held.map (·.2))).map (·.1) := by
      rw [← hsh, ← hsh, countCells_recCons hrec0 hfrU, countCells_consNone rfl hxr]
      rfl
    have hrecP : Rep.recordAt D (cellsOf (refsW w 1 (.into a bb s 0) lay)) (refsP w 1) =
        some (w.cells.length + 1, ⟨⟨w.cells.length⟩, .native (.into a bb s 0) lay⟩) :=
      recordAt_refsW w 1 _ lay
    have hmc : mutCounts D (cellsOf (refsW w 1 (.into a bb s 0) lay))
        (H.bufMut (.into a bb s o) n cap (refsP w 1) :: held.map (·.2)) =
        w.cells.length :: mutCounts D (cellsOf (refsW w 1 (.into a bb s 0) lay))
          (H.bufMut (.into a bb s o) n cap (.addr d) :: held.map (·.2)) := by
      have hx0 : Rep.recordAt D (cellsOf (refsW w 1 (.into a bb s 0) lay)) (.addr d) = none := rfl
      unfold mutCounts
      rw [List.filterMap_cons, List.filterMap_cons]
      simp only [hrecP, hx0, Option.map_some, Option.map_none]
    have hr0 : ∀ (L : List (Nat × H)) c,
        arcRefs ((i, H.bufMut (.into a bb s o) n cap (.addr d)) :: L) c = arcRefs L c :=
      fun L c => arcRefs_cons_none rfl L c
    have hr1 : ∀ (L : List (Nat × H)) c,
        arcRefs ((i, H.bufMut (.into a bb s o) n cap (refsP w 1)) :: L) c = arcRefs L c :=
      fun L c => arcRefs_cons_none rfl L c
    unfold arcsOk at harc1 harc2 ⊢
    rw [Bool.and_eq_true, List.all_eq_true] at harc1 harc2 ⊢
    refine ⟨fun e he => ?_, ?_⟩
    · rw [List.cons_append, List.mem_cons] at he
      rcases he with rfl | he
      · rfl
      · have h0 := harc2.1 e (by rw [List.cons_append]; exact List.mem_cons_of_mem _ he)
        rcases e with ⟨j, y⟩
        cases y with
        | arc c => simp only [List.cons_append, hr0, hr1] at h0 ⊢; exact h0
        | weak c => simp only [List.cons_append, hr0, hr1] at h0 ⊢; exact h0
        | _ => rfl
    · have hE0 : ∀ c < (cellsOf w).cells.length,
          allocOf (cellsOf (refsW w 1 (.into a bb s 0) lay)) c = allocOf (cellsOf w) c :=
        fun c hc => by unfold allocOf Rep.cellAs; rw [hE.cell_lt hc]
      have hfree : ∀ c, w.cells.length ≤ c → OverFree D (cellsOf (refsW w 1 (.into a bb s 0) lay))
          ⟨(i, H.bufMut (.into a bb s o) n cap (.addr d)) :: held, over'⟩ c := fun c hc =>
        overFree_ext harc1.2 rfl hE0 hE.length hc
      have hhz : (⟨(i, H.bufMut (.into a bb s o) n cap (refsP w 1)) :: held, over'⟩ :
          Ghost).handles = H.bufMut (.into a bb s o) n cap (refsP w 1) :: held.map (·.2) := rfl
      have hhx : (⟨(i, H.bufMut (.into a bb s o) n cap (.addr d)) :: held, over'⟩ :
          Ghost).handles = H.bufMut (.into a bb s o) n cap (.addr d) :: held.map (·.2) := rfl
      refine overApart_mono harc2.2 (fun _ h => h)
        (fun e he => overStays_same ((overApart_iff.mp harc2.2).2 e he)) (Nat.le_refl _)
        fun y hy => ?_
      rw [hhz, heldClaims_cons] at hy
      rcases List.mem_append.mp hy with hy | hy
      · -- the record's cells are new, its block is the one the IoBufMut held
        simp only [claimsH, List.mem_map] at hy
        obtain ⟨c, hc, rfl⟩ := hy
        obtain ⟨⟨b1, s1, hwd⟩, hro, -⟩ := recordAt_spec hrecP
        have hc' : c = a ∨ w.cells.length ≤ c := by
          simp [hwd, recordId, recordFoot, recordCells, hro, allocId] at hc
          omega
        rcases hc' with rfl | hc'
        · refine .inl ?_
          rw [hhx, heldClaims_cons]
          exact List.mem_append_left _ (by simp [claimsH, allocId, recordId])
        · exact .inr (.inr (hfree c hc'))
      · exact .inl (by rw [hhx, heldClaims_cons]; exact List.mem_append_right _ hy)

end Commonware.LawProof
