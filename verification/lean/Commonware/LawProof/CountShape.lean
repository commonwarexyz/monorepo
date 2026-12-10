import Commonware.LawProof.Sole
import Commonware.LawProof.VocabLaws

/-!
# What the counting layer reads of a world

`Inv` (`Core/RawRep.lean`) reads a world through three windows: allocations (`allocOf`), the
owner words of the named handles (`wordOf`), and count values (`countAt`). The parts of `Inv`
that read no count agree between two worlds that agree on the first two windows. A step that
moves a count, or adds a cell that holds a word, changes only what the third window or the new
handle reads.

```text
 read through        parts of Inv and of the law vocabulary
 allocOf             recordAt, bytesAt, heapBlock, staticView, nativeView, provOk, viewBytes
 wordOf of l         tokens, records, claims, countCells, disjoint, Separate, footH
 countAt             repH (countOk, shareCountOk, the count 1 of an IoBufMut record),
                     countsOk, sharesOk
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-! ## Lists -/

theorem filterMap_congr_mem {α β : Type} {f g : α → Option β} :
    ∀ {l : List α}, (∀ x ∈ l, f x = g x) → l.filterMap f = l.filterMap g
  | [], _ => rfl
  | x :: xs, h => by
    simp only [List.filterMap_cons]
    rw [h x (List.mem_cons_self ..),
      filterMap_congr_mem fun y hy => h y (List.mem_cons_of_mem _ hy)]

theorem all_congr_mem {α : Type} {f g : α → Bool} :
    ∀ {l : List α}, (∀ x ∈ l, f x = g x) → l.all f = l.all g
  | [], _ => rfl
  | x :: xs, h => by
    simp only [List.all_cons]
    rw [h x (List.mem_cons_self ..), all_congr_mem fun y hy => h y (List.mem_cons_of_mem _ hy)]

/-- `dedup` keeps the first occurrence, so a later copy of a member changes nothing. -/
theorem dedup_insert {α : Type} [BEq α] [LawfulBEq α] {A B : List α} {z : α} (hz : z ∈ A) :
    dedup (A ++ z :: B) = dedup (A ++ B) := by
  unfold dedup
  rw [List.foldl_append, List.foldl_append, List.foldl_cons]
  congr 1
  have hc : (A.foldl (fun acc x => if acc.contains x then acc else acc ++ [x]) []).contains z :=
    List.contains_iff_mem.mpr (mem_dedup.mpr hz)
  simp only [hc, ite_true]

theorem dedup_append_mem {α : Type} [BEq α] [LawfulBEq α] {A : List α} {z : α} (hz : z ∈ A) :
    dedup (A ++ [z]) = dedup A := by
  have := dedup_insert (B := []) hz
  simpa using this

/-! ## Allocations -/

section Shape

variable {D' : Decoders} {w w' : World}

theorem provOk_shape (ha : ∀ a, allocOf w' a = allocOf w a) : provOk w' = provOk w := by
  funext p
  cases p <;> simp only [provOk, ha]

theorem bytesAt_shape (ha : ∀ a, allocOf w' a = allocOf w a) : bytesAt w' = bytesAt w := by
  funext p n
  exact bytesAt_congr ha p n

theorem staticView_shape (ha : ∀ a, allocOf w' a = allocOf w a) :
    staticView w' = staticView w := by
  funext p n
  cases p <;> simp only [staticView, ha, bytesAt_shape ha]

theorem heapBlock_shape (ha : ∀ a, allocOf w' a = allocOf w a) : heapBlock w' = heapBlock w := by
  funext a b l
  simp only [heapBlock, ha]

theorem nativeView_shape (ha : ∀ a, allocOf w' a = allocOf w a) :
    nativeView w' = nativeView w := by
  funext base l p n e
  unfold nativeView
  simp only [heapBlock_shape ha, bytesAt_shape ha]

theorem recordAt_shape (ha : ∀ a, allocOf w' a = allocOf w a) :
    recordAt D' w' = recordAt D' w := by
  funext word
  unfold recordAt
  simp only [ha]

theorem viewBytes_shape (ha : ∀ a, allocOf w' a = allocOf w a) (h : H) :
    viewBytes w' h = viewBytes w h := by
  cases h <;> simp only [viewBytes, bytesAt_shape ha]

/-! ## Owner words -/

variable {l : List H}

theorem innerBytes_shape (ha : ∀ a, allocOf w' a = allocOf w a)
    (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) : innerBytes D' w' l = innerBytes D' w l := by
  unfold innerBytes
  rw [recordAt_shape ha]
  congr 1
  exact filterMap_congr_mem fun h hh => by rw [hw h hh]

theorem allBytes_shape (ha : ∀ a, allocOf w' a = allocOf w a)
    (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) : allBytes D' w' l = allBytes D' w l := by
  unfold allBytes
  rw [innerBytes_shape ha hw]

theorem ownerShares_shape (ha : ∀ a, allocOf w' a = allocOf w a)
    (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) : ownerShares D' w' l = ownerShares D' w l := by
  unfold ownerShares
  rw [allBytes_shape ha hw]

theorem tokens_shape (ha : ∀ a, allocOf w' a = allocOf w a)
    (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) (r : Nat) : tokens D' w' l r = tokens D' w l r := by
  unfold tokens
  rw [ownerShares_shape ha hw, List.filter_congr fun h hh => by rw [hw h hh]]

theorem words_shape (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) :
    l.filterMap (wordOf w') = l.filterMap (wordOf w) :=
  filterMap_congr_mem fun h hh => hw h hh

theorem records_shape (ha : ∀ a, allocOf w' a = allocOf w a)
    (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) : records D' w' l = records D' w l := by
  unfold records
  rw [words_shape hw, ownerShares_shape ha hw, recordAt_shape ha]

theorem ownerViews_shape (ha : ∀ a, allocOf w' a = allocOf w a)
    (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) : ownerViews D' w' l = ownerViews D' w l := by
  unfold ownerViews
  rw [allBytes_shape ha hw]

theorem claims_shape (ha : ∀ a, allocOf w' a = allocOf w a)
    (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) : claims D' w' l = claims D' w l := by
  unfold claims
  rw [ownerViews_shape ha hw, records_shape ha hw, allBytes_shape ha hw]
  congr 3
  apply filterMap_congr_mem
  intro i _
  split
  · next h hi => rw [hw h (List.mem_of_getElem? hi)]
  · rfl

theorem countCells_shape (ha : ∀ a, allocOf w' a = allocOf w a)
    (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) : countCells D' w' l = countCells D' w l := by
  unfold countCells
  rw [records_shape ha hw, allBytes_shape ha hw]

theorem separate_shape (ha : ∀ a, allocOf w' a = allocOf w a)
    (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) : Separate D' w' l = Separate D' w l := by
  unfold Separate
  rw [claims_shape ha hw, countCells_shape ha hw, records_shape ha hw]

theorem soleAlloc_shape {h : H} (hh : wordOf w' h = wordOf w h) :
    soleAlloc w' h = soleAlloc w h := by
  unfold soleAlloc
  rw [hh]

theorem viewAllocs_shape (ha : ∀ a, allocOf w' a = allocOf w a) {h : H}
    (hh : wordOf w' h = wordOf w h) : viewAllocs D' w' h = viewAllocs D' w h := by
  unfold viewAllocs
  rw [allBytes_shape (l := [h]) ha (by simpa using hh)]

theorem disjoint_shape (ha : ∀ a, allocOf w' a = allocOf w a)
    (hw : ∀ h ∈ l, wordOf w' h = wordOf w h) : disjoint D' w' l = disjoint D' w l := by
  unfold disjoint
  apply all_congr_mem
  intro i _
  apply all_congr_mem
  intro j _
  congr 1
  split
  · next hi hj e1 e2 =>
    rw [soleAlloc_shape (hw hi (List.mem_of_getElem? e1)),
      viewAllocs_shape ha (hw hj (List.mem_of_getElem? e2))]
  · rfl

theorem footH_shape (ha : ∀ a, allocOf w' a = allocOf w a) {h : H}
    (hh : wordOf w' h = wordOf w h) : footH D' w' h = footH D' w h := by
  cases h <;> simp only [wordOf] at hh <;>
    simp only [footH, hh, recordFoot_congr ha, bytesCells_congr ha]

end Shape

end Commonware.LawProof
