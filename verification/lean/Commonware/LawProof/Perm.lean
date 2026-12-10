import Commonware.LawProof.Free

/-!
# The order of the named handles does not matter to `Inv` and `Live`

`Inv` reads its handles through lists that `dedup` keeps in first-occurrence order (records,
inner `Bytes`, shares, claims), and `disjoint` reads positions. Every check over them is a
membership, a count, a pairwise check or `allDistinct`, so a permutation of the handles leaves
`Inv` as it was. A proof that ends one handle may therefore move it last first.

```text
 list                 read as                       after a permutation
 records, claims ...  members, allDistinct           a permutation (nodup, same members)
 tokens, sharesOk     lengths of filters             the same lengths
 disjoint             every pair of positions        every pair of positions
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

section Lists

variable {α : Type}

theorem dedup_perm [BEq α] [LawfulBEq α] {l l' : List α} (h : l.Perm l') :
    (dedup l).Perm (dedup l') :=
  (List.perm_ext_iff_of_nodup (dedup_nodup l) (dedup_nodup l')).mpr fun a => by
    rw [mem_dedup, mem_dedup]; exact h.mem_iff

theorem allDistinct_perm [BEq α] [LawfulBEq α] {l l' : List α} (h : l.Perm l') :
    allDistinct l = allDistinct l' := by
  apply Bool.eq_iff_iff.mpr
  exact ⟨fun hd => allDistinct_of_nodup (h.nodup_iff.mp (allDistinct_nodup hd)),
    fun hd => allDistinct_of_nodup (h.nodup_iff.mpr (allDistinct_nodup hd))⟩

theorem all_perm {l l' : List α} (h : l.Perm l') (p : α → Bool) : l.all p = l'.all p := by
  apply Bool.eq_iff_iff.mpr
  simp only [List.all_eq_true]
  exact ⟨fun H x hx => H x (h.mem_iff.mpr hx), fun H x hx => H x (h.mem_iff.mp hx)⟩

end Lists

section Inv

variable {D' : Decoders} {w : World} {l l' : List H}

theorem innerBytes_perm (h : l.Perm l') : (innerBytes D' w l).Perm (innerBytes D' w l') :=
  dedup_perm (h.filterMap _)

theorem allBytes_perm (h : l.Perm l') : (allBytes D' w l).Perm (allBytes D' w l') :=
  (h.filterMap _).append ((innerBytes_perm h).map _)

theorem ownerShares_perm (h : l.Perm l') : (ownerShares D' w l).Perm (ownerShares D' w l') :=
  dedup_perm ((allBytes_perm h).filterMap _)

theorem ownerViews_perm (h : l.Perm l') : (ownerViews D' w l).Perm (ownerViews D' w l') :=
  dedup_perm ((allBytes_perm h).filterMap _)

theorem records_perm (h : l.Perm l') : (records D' w l).Perm (records D' w l') :=
  dedup_perm (((h.filterMap _).append ((ownerShares_perm h).map _)).filterMap _)

theorem countCells_perm (h : l.Perm l') : (countCells D' w l).Perm (countCells D' w l') :=
  ((records_perm h).map _).append ((allBytes_perm h).filterMap _)

theorem blocks_perm (h : l.Perm l') :
    ((claims D' w l).map (·.2)).Perm ((claims D' w l').map (·.2)) := by
  rw [claims_blocks, claims_blocks]
  exact (((h.filterMap _).append (((ownerViews_perm h).filterMap _).map _)).append
    ((records_perm h).filterMap _)).append ((dedup_perm ((allBytes_perm h).filterMap _)).map _)

theorem tokens_perm (h : l.Perm l') (r : Nat) : tokens D' w l r = tokens D' w l' r := by
  unfold tokens
  rw [(h.filter _).length_eq, ((ownerShares_perm h).filter _).length_eq]

theorem countsOk_perm (h : l.Perm l') : countsOk D' w l = countsOk D' w l' := by
  have e : ∀ r, tokens D' w l r = tokens D' w l' r := tokens_perm h
  unfold countsOk
  simp only [e]
  exact all_perm ((h.filterMap _).append ((ownerShares_perm h).map _)) _

theorem sharesOk_perm (h : l.Perm l') : sharesOk D' w l = sharesOk D' w l' := by
  have hp := allBytes_perm (D' := D') (w := w) h
  have e : ∀ p : Bytes → Bool,
      ((allBytes D' w l).filter p).length = ((allBytes D' w l').filter p).length :=
    fun p => (hp.filter p).length_eq
  unfold sharesOk
  simp only [e]
  exact all_perm hp _

/-- What `disjoint` asks of two handles at different positions. -/
def DisRel (D' : Decoders) (w : World) (x y : H) : Prop :=
  ∀ a, soleAlloc w x = some a → a ∉ viewAllocs D' w y

theorem disjoint_pairwise :
    disjoint D' w l = true ↔ l.Pairwise (fun x y => DisRel D' w x y ∧ DisRel D' w y x) := by
  rw [List.pairwise_iff_getElem]
  constructor
  · intro hd i j hi hj hij
    exact ⟨fun a ha => disjoint_pair hd (List.getElem?_eq_getElem hi)
        (List.getElem?_eq_getElem hj) (by omega) ha,
      fun a ha => disjoint_pair hd (List.getElem?_eq_getElem hj)
        (List.getElem?_eq_getElem hi) (by omega) ha⟩
  · intro hp
    apply disjoint_of_pairs
    intro i j hi hj hgi hgj hij a ha
    obtain ⟨hil, rfl⟩ := List.getElem?_eq_some_iff.mp hgi
    obtain ⟨hjl, rfl⟩ := List.getElem?_eq_some_iff.mp hgj
    rcases Nat.lt_or_gt_of_ne hij with hlt | hgt
    · exact (hp i j hil hjl hlt).1 a ha
    · exact (hp j i hjl hil hgt).2 a ha

theorem disjoint_perm (h : l.Perm l') : disjoint D' w l = disjoint D' w l' := by
  apply Bool.eq_iff_iff.mpr
  rw [disjoint_pairwise, disjoint_pairwise]
  exact List.Perm.pairwise_iff (fun hxy => ⟨hxy.2, hxy.1⟩) h

theorem separate_perm (h : l.Perm l') : Separate D' w l = Separate D' w l' := by
  have hb := blocks_perm (D' := D') (w := w) h
  have hc := countCells_perm (D' := D') (w := w) h
  have hat : (ownerCells l ++ dedup ((countCells D' w l).map (·.1)) ++ dedup (arcCells l)).Perm
      (ownerCells l' ++ dedup ((countCells D' w l').map (·.1)) ++ dedup (arcCells l')) :=
    ((h.filterMap _).append (dedup_perm (hc.map _))).append (dedup_perm (h.filterMap _))
  have hal : ((claims D' w l).map (·.2) ++ l.filterMap viewAlloc ++ (records D' w l).map (·.1)).Perm
      ((claims D' w l').map (·.2) ++ l'.filterMap viewAlloc ++ (records D' w l').map (·.1)) :=
    (hb.append (h.filterMap _)).append ((records_perm h).map _)
  have e1 := allDistinct_perm hb
  have e2 : ∀ p, (countCells D' w l).all p = (countCells D' w l').all p := all_perm hc
  have e3 := allDistinct_perm hat
  have e4 : ∀ p, (ownerCells l ++ dedup ((countCells D' w l).map (·.1)) ++
      dedup (arcCells l)).all p = (ownerCells l' ++ dedup ((countCells D' w l').map (·.1)) ++
      dedup (arcCells l')).all p := all_perm hat
  have e5 : ∀ c, ((claims D' w l).map (·.2) ++ l.filterMap viewAlloc ++
      (records D' w l).map (·.1)).contains c = ((claims D' w l').map (·.2) ++
      l'.filterMap viewAlloc ++ (records D' w l').map (·.1)).contains c :=
    fun _ => hal.contains_eq
  have e8 : ∀ c, ((claims D' w l).map (·.2) ++ (ownerCells l ++
      dedup ((countCells D' w l).map (·.1)) ++ dedup (arcCells l)) ++
      ((claims D' w l).map (·.2) ++ l.filterMap viewAlloc ++ (records D' w l).map (·.1))).contains c =
      ((claims D' w l').map (·.2) ++ (ownerCells l' ++ dedup ((countCells D' w l').map (·.1)) ++
      dedup (arcCells l')) ++ ((claims D' w l').map (·.2) ++ l'.filterMap viewAlloc ++
      (records D' w l').map (·.1))).contains c :=
    fun _ => ((hb.append hat).append hal).contains_eq
  unfold Separate
  simp only [e1, e2, e3, e4, e5, e8]
  rw [allDistinct_perm (h.filterMap _), all_perm (h.filterMap _)]

/-- `Inv` does not depend on the order of the handles. -/
theorem inv_perm (h : l.Perm l') : Inv D' w l = Inv D' w l' := by
  unfold Rep.Inv
  rw [all_perm h, countsOk_perm h, sharesOk_perm h, disjoint_perm h, separate_perm h]

end Inv

section Live

theorem arcRefs_perm {l l' : List (Nat × H)} (h : l.Perm l') (c : Atomic Usize) :
    arcRefs l c = arcRefs l' c := by
  unfold arcRefs
  exact (h.filter _).length_eq

theorem arcsOk_perm {D' : Decoders} {v : World} {g : Ghost} {held' : List (Nat × H)}
    (h : g.held.Perm held') : arcsOk D' v g = arcsOk D' v ⟨held', g.over⟩ := by
  have hho : (g.held ++ g.over).Perm (held' ++ g.over) := h.append_right _
  have hhand : (g.held.map (·.2)).Perm (held'.map (·.2)) := h.map _
  have e1 : ∀ c, arcRefs (g.held ++ g.over) c = arcRefs (held' ++ g.over) c := arcRefs_perm hho
  have e2 : ∀ c, arcRefs g.held c = arcRefs held' c := arcRefs_perm h
  have e5 : ∀ p, (g.held ++ g.over).all p = (held' ++ g.over).all p := all_perm hho
  have hov : overApart D' v g = overApart D' v ⟨held', g.over⟩ :=
    (overApart_congr (g := g) (g' := ⟨held', g.over⟩) (w := v) (w' := v)
      (fun _ => (mem_heldClaims_perm hhand).symm) rfl (fun _ => rfl) (fun _ => rfl) rfl).symm
  unfold arcsOk
  rw [hov]
  simp only [e1, e2, e5]

/-- `Live` does not depend on the order of the held handles. -/
theorem live_perm {w : World} {g : Ghost} {held' : List (Nat × H)} (hl : Live D (w, g))
    (h : g.held.Perm held') : Live D (w, ⟨held', g.over⟩) := by
  obtain ⟨hinv, harcs, hok⟩ := hl
  refine ⟨?_, ?_, hok⟩
  · have e := inv_perm (D' := D) (w := cellsLess D (cellsOf w) g.over) (h.map (·.2))
    show Inv D (cellsLess D (cellsOf w) g.over) (held'.map (·.2)) = true
    rw [← e]
    exact hinv
  · show arcsOk D (cellsOf w) ⟨held', g.over⟩ = true
    rw [← arcsOk_perm h]
    exact harcs

end Live

end Commonware.LawProof
