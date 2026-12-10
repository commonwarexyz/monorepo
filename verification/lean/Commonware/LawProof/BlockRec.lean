import Commonware.LawProof.Block

/-!
# A new block under a new record keeps the counting layer: `with_capacity` and `zeroed`

From `2 ^ 40` bytes no descriptor word holds the size. The generated `Owner::native` then
takes the record path: a count cell that holds 1, then a boxed record that names the count cell
and the block. The new `IoBufMut` holds the word of that record.

```text
 cell     0 ........ k-1 | k          | k+1            | k+2
 before   other cells    |            |                |
 after    the same       | the block  | count cell: 1  | record (count k+1, native block k)
 handle   IoBufMut { ptr = block k, len, cap = n, owner = word of record k+2 }
```

A reference past the limit whose word named no record in the old world can name the new one:
its word may point at a cell that did not exist yet. It lowered no count, so the ghost drops it
first (`keepOver`). Every other reference lowers the same count in both worlds. The new
handle goes first in the ghost, where the lists that `Inv` reads gain their new head.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- `dedup` of a list whose head occurs nowhere else keeps the head first. -/
theorem dedup_cons_fresh {α : Type} [BEq α] [LawfulBEq α] {x : α} {L : List α} (hx : x ∉ L) :
    dedup (x :: L) = x :: dedup L := by
  suffices h : ∀ (L acc : List α), x ∉ L →
      L.foldl (fun acc y => if acc.contains y then acc else acc ++ [y]) (x :: acc) =
        x :: L.foldl (fun acc y => if acc.contains y then acc else acc ++ [y]) acc by
    unfold dedup
    rw [List.foldl_cons]
    exact h L [] hx
  intro L
  induction L with
  | nil => intro _ _; rfl
  | cons y ys ih =>
    intro acc hL
    have hy : (y == x) = false := by
      rw [beq_eq_false_iff_ne]
      exact fun e => hL (e ▸ List.mem_cons_self ..)
    have hys : x ∉ ys := fun h => hL (List.mem_cons_of_mem _ h)
    simp only [List.foldl_cons, List.contains_cons, hy, Bool.false_or]
    split
    · exact ih acc hys
    · exact ih (acc ++ [y]) hys

/-- A word that names a record has that record's id. -/
theorem recordId_of_recordAt {D' : Decoders} {u : World} {word : Ptr} {q : Nat × RecordV}
    (h : Rep.recordAt D' u word = some q) : recordId (some word) = some q.1 := by
  obtain ⟨r, rec⟩ := q
  obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec h
  rfl

/-- A record that no record of the handles has the id of holds no token of theirs. -/
theorem tokens_fresh {D' : Decoders} {u : World} {l : List H} {r : Nat}
    (hco : countsOk D' u l = true) (hfr : ∀ q ∈ records D' u l, q.1 ≠ r) :
    tokens D' u l r = 0 := by
  have key : ∀ w', w' ∈ l.filterMap (wordOf u) ++ (ownerShares D' u l).map (·.2) →
      recordId (some w') ≠ some r := by
    intro w' hw hid
    obtain ⟨q, hq⟩ := recordAt_of_countsOk hco hw hid
    have h1 := recordId_of_recordAt hq
    rw [hid, Option.some.injEq] at h1
    exact hfr q (mem_dedup.mpr (List.mem_filterMap.mpr ⟨w', hw, hq⟩)) h1.symm
  unfold tokens
  have h1 : (l.filter fun h => recordId (wordOf u h) == some r) = [] := by
    rw [List.filter_eq_nil_iff]
    intro h hh
    cases hwh : wordOf u h with
    | none => simp [recordId]
    | some w' =>
      have := key w' (List.mem_append_left _ (List.mem_filterMap.mpr ⟨h, hh, hwh⟩))
      simpa using this
  have h2 : ((ownerShares D' u l).filter fun s => recordId (some s.2) == some r) = [] := by
    rw [List.filter_eq_nil_iff]
    intro s hs
    have := key s.2 (List.mem_append_right _ (List.mem_map_of_mem hs))
    simpa using this
  rw [h1, h2]
  rfl

/-! ## A handle of a new native record joins the named handles first -/

section RecCons

variable {D' : Decoders} {u : World} {l : List H} {p : Ptr} {len cap : Nat} {word : Ptr}
  {r : Nat} {cnt : Atomic Usize} {base : Ptr} {lay : Layout}

theorem innerOf_rec (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩)) :
    innerOf D' u (.bufMut p len cap word) = none := by
  unfold innerOf
  rw [show (wordOf u (.bufMut p len cap word)).bind (Rep.recordAt D' u) =
    Rep.recordAt D' u word from rfl, hrec]

theorem allBytes_recCons (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩)) :
    allBytes D' u (.bufMut p len cap word :: l) = allBytes D' u l :=
  (allBytes_remove (D' := D') (w := u) (l1 := []) (l2 := l) (x := .bufMut p len cap word) rfl
    (innerOf_rec hrec)).symm

theorem ownerShares_recCons (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩)) :
    ownerShares D' u (.bufMut p len cap word :: l) = ownerShares D' u l := by
  unfold ownerShares; rw [allBytes_recCons hrec]

theorem ownerViews_recCons (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩)) :
    ownerViews D' u (.bufMut p len cap word :: l) = ownerViews D' u l := by
  unfold ownerViews; rw [allBytes_recCons hrec]

theorem tokens_recCons (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩))
    (r' : Nat) :
    tokens D' u (.bufMut p len cap word :: l) r' =
      (if r = r' then 1 else 0) + tokens D' u l r' := by
  have hid : recordId (wordOf u (.bufMut p len cap word)) = some r := recordId_of_recordAt hrec
  unfold tokens
  rw [ownerShares_recCons hrec, List.filter_cons, hid]
  by_cases h : r = r'
  · subst h
    simp only [beq_self_eq_true, ↓reduceIte, List.length_cons]
    omega
  · have hne : (some r == some r') = false := by simp [h]
    simp only [hne, Bool.false_eq_true, ↓reduceIte, h, Nat.zero_add]

theorem records_recCons (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩))
    (hfr : ∀ q ∈ records D' u l, q.1 ≠ r) :
    records D' u (.bufMut p len cap word :: l) =
      (r, ⟨cnt, .native base lay⟩) :: records D' u l := by
  unfold records
  rw [ownerShares_recCons hrec,
    show (List.filterMap (wordOf u) (.bufMut p len cap word :: l)) =
      word :: l.filterMap (wordOf u) from rfl,
    List.cons_append, List.filterMap_cons, hrec]
  apply dedup_cons_fresh
  intro hm
  exact hfr _ (mem_dedup.mpr hm) rfl

theorem countCells_recCons (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩))
    (hfr : ∀ q ∈ records D' u l, q.1 ≠ r) :
    countCells D' u (.bufMut p len cap word :: l) = (cnt.id, .inl r) :: countCells D' u l := by
  unfold countCells
  rw [records_recCons hrec hfr, allBytes_recCons hrec]
  rfl

theorem countsOk_recCons (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩))
    (hfr : ∀ q ∈ records D' u l, q.1 ≠ r) (hco : countsOk D' u l = true)
    (hc1 : countAt u cnt = some 1) :
    countsOk D' u (.bufMut p len cap word :: l) = true := by
  have ht0 : tokens D' u l r = 0 := tokens_fresh hco hfr
  unfold countsOk at hco ⊢
  rw [ownerShares_recCons hrec]
  simp only [List.all_eq_true] at hco ⊢
  intro w' hw'
  rw [show (List.filterMap (wordOf u) (.bufMut p len cap word :: l)) =
      word :: l.filterMap (wordOf u) from rfl, List.cons_append, List.mem_cons] at hw'
  rcases hw' with rfl | hw'
  · rw [recordId_of_recordAt hrec, hrec]
    simp only [tokens_recCons hrec, ↓reduceIte, ht0, hc1]
    rfl
  · have h1 := hco w' hw'
    cases hq : Rep.recordAt D' u w' with
    | none =>
      rw [hq] at h1
      revert h1
      cases recordId (some w') <;> exact id
    | some q =>
      obtain ⟨x, rec'⟩ := q
      have hx : x ≠ r := hfr _ (mem_dedup.mpr (List.mem_filterMap.mpr ⟨w', hw', hq⟩))
      have hid : recordId (some w') = some x := recordId_of_recordAt hq
      have hx' : ¬ r = x := Ne.symm hx
      rw [hq, hid] at h1
      rw [hid]
      simp only [tokens_recCons hrec, hx', ↓reduceIte, Nat.zero_add]
      exact h1

theorem sharesOk_recCons (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩)) :
    sharesOk D' u (.bufMut p len cap word :: l) = sharesOk D' u l := by
  unfold sharesOk; rw [allBytes_recCons hrec]

theorem viewAllocs_rec {a b s o : Nat}
    (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩)) :
    viewAllocs D' u (.bufMut (.into a b s o) len cap word) = [a] := by
  unfold viewAllocs
  have := allBytes_recCons (l := []) (p := .into a b s o) (len := len) (cap := cap) hrec
  rw [this]
  rfl


/-- `Separate` with a handle of a new native record put first. Its block `a`, count cell and
record lie at or past `N`, and every cell the lists of `Separate` name for the others lies
below `N`. -/
theorem separate_recCons {a b s o N : Nat} (hs : Separate D' u l = true)
    (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩))
    (hba : allocId base = some a)
    (hB : ∀ x ∈ (claims D' u l).map (·.2), x < N) (hO : ∀ x ∈ ownerCells l, x < N)
    (hC : ∀ x ∈ (countCells D' u l).map (·.1), x < N) (hA : ∀ x ∈ arcCells l, x < N)
    (hW : ∀ x, H.own x ∈ l → x < N) (hV : ∀ x ∈ l.filterMap viewAlloc, x < N)
    (hR : ∀ x ∈ (records D' u l).map (·.1), x < N)
    (ha : N ≤ a) (hc : N ≤ cnt.id) (hr : N ≤ r) (hac : a ≠ cnt.id) (hcr : cnt.id ≠ r) :
    Separate D' u (.bufMut (.into a b s o) len cap word :: l) = true := by
  have hfr : ∀ q ∈ records D' u l, q.1 ≠ r := fun q hq he => by
    have := hR _ (List.mem_map_of_mem hq); omega
  have hab := allBytes_recCons (l := l) (p := .into a b s o) (len := len) (cap := cap) hrec
  have hre := records_recCons (l := l) (p := .into a b s o) (len := len) (cap := cap) hrec hfr
  have hcc := countCells_recCons (l := l) (p := .into a b s o) (len := len) (cap := cap) hrec hfr
  have hov := ownerViews_recCons (l := l) (p := .into a b s o) (len := len) (cap := cap) hrec
  have hdb : descBlock u (.bufMut (.into a b s o) len cap word) = none := by
    obtain ⟨⟨b', s', rfl⟩, -, -⟩ := recordAt_spec hrec
    rfl
  have hbl : ((claims D' u (.bufMut (.into a b s o) len cap word :: l)).map (·.2)).Perm
      (a :: (claims D' u l).map (·.2)) := by
    rw [claims_blocks, claims_blocks, hov, hre, hab]
    simp only [List.filterMap_cons, hdb, hba, List.append_assoc]
    have e : ∀ (X Y Z : List Nat), (X ++ (Y ++ a :: Z)).Perm (a :: (X ++ (Y ++ Z))) :=
      fun X Y Z => by rw [← List.append_assoc, ← List.append_assoc]; exact List.perm_middle
    exact e _ _ _
  have hmb : ∀ x, x ∈ (claims D' u (.bufMut (.into a b s o) len cap word :: l)).map (·.2) ↔
      x = a ∨ x ∈ (claims D' u l).map (·.2) := fun x => by
    rw [hbl.mem_iff, List.mem_cons]
  have hoc : ownerCells (.bufMut (.into a b s o) len cap word :: l) = ownerCells l := rfl
  have hac' : arcCells (.bufMut (.into a b s o) len cap word :: l) = arcCells l := rfl
  have hva : (H.bufMut (.into a b s o) len cap word :: l).filterMap viewAlloc =
      a :: l.filterMap viewAlloc := rfl
  have hc0 : cnt.id ∉ (countCells D' u l).map (·.1) := fun h => by have := hC _ h; omega
  unfold Separate at hs ⊢
  rw [hcc, hoc, hac', hva, hre]
  simp only [List.map_cons, List.filterMap_cons]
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
    rw [hbl.nodup_iff, List.nodup_cons]
    exact ⟨fun h => by have := hB _ h; omega, allDistinct_nodup h1⟩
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
      rcases hm with ((hm | hm) | hm | hm) | hm | hm
      · exact hac hm.symm
      · have := hB _ hm; omega
      · exact hac hm.symm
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
      rcases hm with ((hm | hm) | hm | hm) | hm | hm
      · omega
      · exact .inl (.inl hm)
      · omega
      · exact .inl (.inr hm)
      · omega
      · exact .inr hm
  · intro x hx
    have hxN : x < N := by
      obtain ⟨y, hy, hyx⟩ := List.mem_filterMap.mp hx
      cases y with
      | own c => simp only [Option.some.injEq] at hyx; subst hyx; exact hW _ hy
      | _ => simp at hyx
    have hxa : ¬ x = a := by omega
    have hxc : ¬ x = cnt.id := by omega
    have hxr : ¬ x = r := by omega
    have h6x := h6 x hx
    rw [← Bool.not_eq_true, List.contains_iff_mem] at h6x ⊢
    intro hm
    apply h6x
    simp only [List.mem_append, List.mem_cons, hmb, hxa, hxc, hxr, false_or] at hm ⊢
    exact hm

end RecCons

/-- (F) `Inv` with a handle of a new native record put first. Its block, count cell and record
are cells past the old world, and the count cell holds 1. -/
theorem inv_consRec {D' : Decoders} {u0 u : World} {l : List H} (hE : Ext u0 u)
    (hinv : Rep.Inv D' u0 l = true) (harc : ∀ c ∈ arcCells l, c < u0.cells.length)
    {a b s o len cap r : Nat} {word : Ptr} {cnt : Atomic Usize} {base : Ptr} {lay : Layout}
    (ha : u0.cells.length ≤ a) (hc : u0.cells.length ≤ cnt.id) (hr : u0.cells.length ≤ r)
    (hac : a ≠ cnt.id) (hcr : cnt.id ≠ r)
    (hrec : Rep.recordAt D' u word = some (r, ⟨cnt, .native base lay⟩))
    (hba : allocId base = some a) (hc1 : countAt u cnt = some 1)
    (hrep : repH D' u (.bufMut (.into a b s o) len cap word) = true) :
    Rep.Inv D' u (.bufMut (.into a b s o) len cap word :: l) = true := by
  have hinv' := inv_ext hE hinv
  obtain ⟨hreps0, -, -, -, -⟩ := inv_parts hinv
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv'
  obtain ⟨hw, hR, hS⟩ := hE.reads hinv
  have hrl : records D' u l = records D' u0 l := records_loc hw hR hS
  have hfr : ∀ q ∈ records D' u l, q.1 ≠ r := fun q hq he => by
    rw [hrl] at hq
    have := recordIds_lt (List.mem_map_of_mem (f := (·.1)) hq)
    omega
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, countsOk_recCons hrec hfr hco hc1⟩, ?_⟩, ?_⟩, ?_⟩
  · rcases List.mem_cons.mp hy with rfl | hy
    · exact hrep
    · exact hreps y hy
  · rw [sharesOk_recCons hrec]; exact hsh
  · rw [disjoint_perm (List.perm_append_singleton _ _).symm]
    refine disjoint_snoc hdis (fun a' ha' y hy => ?_) (fun i hi a' ei ha' => ?_)
    · have hda : soleAlloc u (.bufMut (.into a b s o) len cap word) = some a := by
        obtain ⟨⟨b', s', rfl⟩, -, -⟩ := recordAt_spec hrec
        rfl
      rw [hda, Option.some.injEq] at ha'
      subst ha'
      rw [viewAllocs_loc (hw y hy) (hR y hy)]
      exact fun hm => by have := mem_viewAllocs_lt (hreps0 y hy) hm; omega
    · rw [viewAllocs_rec hrec, List.mem_singleton]
      have hy := List.mem_of_getElem? ei
      rw [soleAlloc_shape (hw hi hy)] at ha'
      have := soleAlloc_lt (hreps0 hi hy) ha'
      omega
  · refine separate_recCons (N := u0.cells.length) hsep hrec hba ?_ ?_ ?_ harc ?_ ?_ ?_ ha hc hr
      hac hcr
    · rw [claims_loc hw hR hS]; exact fun x hm => claims_lt hinv hm
    · exact fun x hm => ownerCells_lt hinv hm
    · rw [countCells_loc hw hR hS]; exact fun x hm => countCells_lt hinv hm
    · exact fun x hm => owned_lt hinv hm
    · exact fun x hm => viewAllocs_lt hinv hm
    · rw [hrl]; exact fun x hm => recordIds_lt hm

/-! ## References past the limit that keep their count -/

section Keep

variable {D' : Decoders}

/-- A reference past the limit keeps its count in a world `v'` of new cells when it lowers the
same count there as in `v`, and that count is a cell of `v`. -/
def keepOver (D' : Decoders) (v v' : World) (e : Nat × H) : Bool :=
  decide (overCell D' v' e.2 = overCell D' v e.2) && (overCell D' v e.2).all (· < v.cells.length)

/-- New cells keep the count a reference lowers. -/
theorem overCell_ext {v v' : World} (h : Ext v v') {y : H} {c : Nat}
    (hc : overCell D' v y = some c) : overCell D' v' y = some c := by
  cases y with
  | token word =>
    change (Rep.recordAt D' v word).map (·.2.refs.id) = some c at hc
    change (Rep.recordAt D' v' word).map (·.2.refs.id) = some c
    cases hq : Rep.recordAt D' v word with
    | none => rw [hq] at hc; cases hc
    | some q => rw [hq] at hc; rw [h.recordAt hq]; exact hc
  | bytes b => exact hc
  | _ => cases hc

theorem keepOver_true {v v' : World} {e : Nat × H} (hk : keepOver D' v v' e = true) :
    overCell D' v' e.2 = overCell D' v e.2 ∧
      ∀ c, overCell D' v e.2 = some c → c < v.cells.length := by
  unfold keepOver at hk
  rw [Bool.and_eq_true, decide_eq_true_eq] at hk
  refine ⟨hk.1, fun c hc => ?_⟩
  have := hk.2
  rw [hc] at this
  simpa using this

/-- A reference that does not keep its count lowered none in the old world, and is no `Arc`
or `Weak`. -/
theorem keepOver_false {v v' : World} (h : Ext v v') {e : Nat × H}
    (hk : keepOver D' v v' e = false) :
    (∀ c, overCell D' v e.2 = some c → v.cells.length ≤ c) ∧ arcCell e.2 = none := by
  unfold keepOver at hk
  rw [Bool.and_eq_false_iff, decide_eq_false_iff_not] at hk
  constructor
  · intro c hc
    rcases hk with hk | hk
    · exact absurd ((overCell_ext h hc).trans hc.symm) hk
    · rw [hc] at hk
      simp only [Option.all_some, decide_eq_false_iff_not] at hk
      omega
  · obtain ⟨j, y⟩ := e
    cases y with
    | arc c => rcases hk with hk | hk <;> first | exact absurd rfl hk | cases hk
    | weak c => rcases hk with hk | hk <;> first | exact absurd rfl hk | cases hk
    | _ => rfl

/-- Dropping references past the limit that lower no cell of `u` keeps the lowered cells. -/
theorem cellsLess_filter {u : World} {over : List (Nat × H)} (q : Nat × H → Bool)
    (hq : ∀ e ∈ over, q e = false → ∀ c, overCell D' u e.2 = some c → u.cells.length ≤ c) :
    Rep.cellsLess D' u (over.filter q) = Rep.cellsLess D' u over := by
  unfold Rep.cellsLess
  suffices hs : ∀ (l : List (Nat × H)), (∀ e ∈ l, q e = false →
      ∀ c, overCell D' u e.2 = some c → u.cells.length ≤ c) →
      ∀ v : World, v.cells.length = u.cells.length →
        (l.filter q).foldl (fun v e => match overCell D' u e.2 with
          | some c => Rep.lowerCount v c | none => v) v =
        l.foldl (fun v e => match overCell D' u e.2 with
          | some c => Rep.lowerCount v c | none => v) v from hs over hq u rfl
  intro l
  induction l with
  | nil => intro _ _ _; rfl
  | cons e es ih =>
    intro hl v hv
    have ih' := ih (fun e' he' => hl e' (List.mem_cons_of_mem _ he'))
    rw [List.filter_cons]
    cases hqe : q e with
    | true =>
      simp only [↓reduceIte, List.foldl_cons]
      cases hc : overCell D' u e.2 with
      | none => exact ih' v hv
      | some c => exact ih' _ (by rw [lowerCount_length]; exact hv)
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, List.foldl_cons]
      cases hc : overCell D' u e.2 with
      | none => exact ih' v hv
      | some c =>
        have hc' := hl e (List.mem_cons_self ..) hqe c hc
        dsimp only
        rw [lowerCount_none (by rw [hv]; exact hc')]
        exact ih' v hv

end Keep

/-- The counting layer without the references past the limit that lower no cell and are no
`Arc` or `Weak`. -/
theorem live_filterOver {w : World} {g : Ghost} (hl : Live D (w, g)) (q : Nat × H → Bool)
    (hq : ∀ e ∈ g.over, q e = false →
      (∀ c, overCell D (cellsOf w) e.2 = some c → w.cells.length ≤ c) ∧ arcCell e.2 = none) :
    Live D (w, ⟨g.held, g.over.filter q⟩) := by
  obtain ⟨hinv, harc, hok⟩ := hl
  have hr : ∀ c, arcRefs (g.held ++ g.over.filter q) c = arcRefs (g.held ++ g.over) c := by
    intro c
    unfold arcRefs
    rw [List.filter_append, List.filter_append, List.length_append, List.length_append,
      List.filter_filter]
    congr 2
    apply List.filter_congr
    intro e he
    cases hqe : q e with
    | true => simp
    | false =>
      have h2 := (hq e he hqe).2
      obtain ⟨j, y⟩ := e
      cases y <;> first | rfl | cases h2
  refine ⟨?_, ?_, ?_⟩
  · show Rep.Inv D (Rep.cellsLess D (cellsOf w) (g.over.filter q)) g.handles = true
    rw [cellsLess_filter q fun e he hqe => (hq e he hqe).1]
    exact hinv
  · change arcsOk D (cellsOf w) g = true at harc
    show arcsOk D (cellsOf w) ⟨g.held, g.over.filter q⟩ = true
    unfold arcsOk at harc ⊢
    rw [Bool.and_eq_true, List.all_eq_true] at harc ⊢
    refine ⟨fun e he => ?_, overApart_mono harc.2 (fun e he => (List.mem_filter.mp he).1)
      (fun e he => overStays_same ((overApart_iff.mp harc.2).2 e (List.mem_filter.mp he).1))
      (Nat.le_refl _) fun y hy => .inl hy⟩
    have he' : e ∈ g.held ++ g.over := by
      rcases List.mem_append.mp he with he | he
      · exact List.mem_append_left _ he
      · exact List.mem_append_right _ ((List.mem_filter.mp he).1)
    have h0 := harc.1 e he'
    simp only [hr]
    exact h0
  · exact ⟨(List.Sublist.map _ List.filter_sublist).nodup hok.1,
      fun e he => hok.2 e ((List.mem_filter.mp he).1)⟩

/-! ## The world of the record path -/

theorem allocW_length (w : World) (l : Layout) (z : Bool) :
    (allocW w l z).cells.length = w.cells.length + 1 := by
  show (w.cells ++ [_]).length = _
  simp

theorem ext_recW (w : World) (n : Nat) (z : Bool) : Ext (cellsOf w) (cellsOf (recW w n z)) :=
  let ⟨new, he⟩ := recW_cells w n z
  ⟨new, he⟩

theorem ext_allocW_recW (w : World) (n : Nat) (z : Bool) :
    Ext (cellsOf (allocW w ⟨n, 1⟩ z)) (cellsOf (recW w n z)) :=
  ⟨_, show ((w.cells ++ [_]) ++ [_]) ++ [_] = (w.cells ++ [_]) ++ _ by rw [List.append_assoc]⟩

theorem allocOf_recW (w : World) (n : Nat) (z : Bool) :
    allocOf (recW w n z) w.cells.length = some (newBlock ⟨n, 1⟩ w.draw.1 z) :=
  (ext_allocW_recW w n z).alloc (allocOf_allocW w ⟨n, 1⟩ z)

/-- The count cell of the record path holds 1. -/
theorem countAt_recW (w : World) (n : Nat) (z : Bool) :
    countAt (recW w n z) ⟨w.cells.length + 1⟩ = some 1 := by
  have hc : (recW w n z).cells[w.cells.length + 1]? = some ⟨Cell.enc (1 : Usize), .free⟩ := by
    rw [← allocW_length w ⟨n, 1⟩ z]
    exact World.addCell_get_old (World.addCell_get_new _ _) _
  unfold countAt Rep.cellAs
  rw [hc, Option.bind_some, Cell.dec_enc]
  rfl

/-- The word of the record path names the new record: its count cell and the new block. -/
theorem recordAt_recW (w : World) (n : Nat) (z : Bool) :
    Rep.recordAt D (cellsOf (recW w n z)) (nativeRecP (allocW w ⟨n, 1⟩ z)) =
      some (w.cells.length + 2, ⟨⟨w.cells.length + 1⟩, .native (allocP w ⟨n, 1⟩) ⟨n, 1⟩⟩) := by
  have hv : (Layout.mk 40 8).valid = true := by decide
  obtain ⟨hp0, hpa, hpe⟩ := Counterexamples.place_bounds hv (by decide)
    ((allocW w ⟨n, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).draw.1
  have h2 : ((allocW w ⟨n, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).cells.length =
      w.cells.length + 2 := by
    show ((w.cells ++ [_]) ++ [_]).length = _
    simp
  have ha : allocOf (cellsOf (recW w n z))
      ((allocW w ⟨n, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).cells.length =
      some (recBox ((allocW w ⟨n, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).draw.1
        (allocW w ⟨n, 1⟩ z).cells.length (allocP w ⟨n, 1⟩) ⟨n, 1⟩) := by
    unfold allocOf Rep.cellAs
    rw [show (cellsOf (recW w n z)).cells = (recW w n z).cells from rfl, recW_eq,
      List.getElem?_append_right (Nat.le_refl _), Nat.sub_self, List.getElem?_cons_zero,
      Option.bind_some]
    exact Cell.dec_enc _
  have hp2 : place ⟨40, 8⟩
      ((allocW w ⟨n, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).draw.1 % 2 = 0 := by
    have := hpa
    dsimp only at this
    omega
  unfold nativeRecP Rep.recordAt
  simp only [ha]
  simp only [recBox, D, beq_self_eq_true, Bool.and_true, hp0, decide_true, hpa, hpe, hp2,
    ↓reduceIte, Cell.dec_enc, Option.map_some, h2, allocW_length]
  rfl

/-! ## The new handle of the record path joins the counting layer -/

/-- (F) The `Rep` of the `IoBufMut` of a new block under a record that counts 1 and keeps the
block. -/
theorem repMut_newRec {D' : Decoders} {u : World} {a n k : Nat} {z : Bool} {len R B r : Nat}
    {word : Ptr} {cnt : Atomic Usize} (hw : word = .into R B 40 0)
    (hx : allocOf u a = some (newBlock ⟨n, 1⟩ k z)) (h0 : 0 < n) (hn : n < 2 ^ 63)
    (hlen : len ≤ n)
    (hrec : Rep.recordAt D' u word =
      some (r, ⟨cnt, .native (.into a (place ⟨n, 1⟩ k) n 0) ⟨n, 1⟩⟩))
    (hc1 : countAt u cnt = some 1)
    (hb : (bytesAt u (.into a (place ⟨n, 1⟩ k) n 0) len).isSome = true) :
    repMut D' u (.into a (place ⟨n, 1⟩ k) n 0) len n word = true := by
  subst hw
  have hv := layout_valid_one hn
  obtain ⟨-, -, hpe⟩ := Counterexamples.place_bounds hv h0 k
  have hhb := heapBlock_newBlock (n := n) (k := k) hx h0 hn
  have hprov : provOk u (.into a (place ⟨n, 1⟩ k) n 0) = true := by
    unfold Rep.provOk
    dsimp only
    rw [hx]
    simp only [Option.any_some, newBlock, decide_eq_true_eq]
    exact hpe
  unfold Rep.repMut
  simp only [hrec, hc1, hprov, hlen, decide_true, Bool.true_and, beq_self_eq_true]
  unfold Rep.nativeView
  simp only [hhb, hb, beq_self_eq_true, Nat.zero_add, hlen, decide_true, Bool.and_true]

/-- (F) The counting layer with task `i`'s new `IoBufMut` of a new block of `n` bytes under a
new native record, put first. The references past the limit that lowered no cell leave the
ghost. -/
theorem live_newRec {w : World} {g : Ghost} {i n len : Nat} {z : Bool} (hl : Live D (w, g))
    (h0 : 0 < n) (hn : n < 2 ^ 63) (hlen : len ≤ n)
    (hb : (bytesAt (recW w n z) (allocP w ⟨n, 1⟩) len).isSome = true) :
    Live D (recW w n z,
      ⟨(i, .bufMut (allocP w ⟨n, 1⟩) len n (nativeRecP (allocW w ⟨n, 1⟩ z))) :: g.held,
        g.over.filter (keepOver D (cellsOf w) (cellsOf (recW w n z)))⟩) := by
  have hE := ext_recW w n z
  have hl1 := live_filterOver hl (keepOver D (cellsOf w) (cellsOf (recW w n z)))
    fun e _ hk => keepOver_false hE hk
  have hkeep : ∀ e ∈ g.over.filter (keepOver D (cellsOf w) (cellsOf (recW w n z))),
      overCell D (cellsOf (recW w n z)) e.2 = overCell D (cellsOf w) e.2 ∧
        ∀ c, overCell D (cellsOf w) e.2 = some c → c < w.cells.length :=
    fun e he => keepOver_true (List.mem_filter.mp he).2
  have hl2 := live_ext hl1 hE fun e he => (hkeep e he).1
  generalize g.over.filter (keepOver D (cellsOf w) (cellsOf (recW w n z))) = over'
    at hl1 hl2 hkeep ⊢
  obtain ⟨hinv1, harc1, -⟩ := hl1
  obtain ⟨-, harc2, hok2⟩ := hl2
  change Rep.Inv D (Rep.cellsLess D (cellsOf w) over') g.handles = true at hinv1
  change arcsOk D (cellsOf w) ⟨g.held, over'⟩ = true at harc1
  change arcsOk D (cellsOf (recW w n z)) ⟨g.held, over'⟩ = true at harc2
  have hEl : Ext (Rep.cellsLess D (cellsOf w) over')
      (Rep.cellsLess D (cellsOf (recW w n z)) over') :=
    hE.cellsLess fun e he => .inl (hkeep e he).1
  have hlen0 : (Rep.cellsLess D (cellsOf w) over').cells.length = w.cells.length :=
    lessOf_length w ⟨g.held, over'⟩
  have hrec0 := recordAt_recW w n z
  have hrecU : Rep.recordAt D (Rep.cellsLess D (cellsOf (recW w n z)) over')
      (nativeRecP (allocW w ⟨n, 1⟩ z)) =
      some (w.cells.length + 2, ⟨⟨w.cells.length + 1⟩, .native (allocP w ⟨n, 1⟩) ⟨n, 1⟩⟩) := by
    rw [recordAt_cellsLess]; exact hrec0
  have hc1 : countAt (Rep.cellsLess D (cellsOf (recW w n z)) over') ⟨w.cells.length + 1⟩ =
      some 1 := by
    rw [countAt_cellsLess, countAt_recW]
    have hz : over'.filter (fun e => overCell D (cellsOf (recW w n z)) e.2 ==
        some (w.cells.length + 1)) = [] := by
      rw [List.filter_eq_nil_iff]
      intro e he
      obtain ⟨h1, h2⟩ := hkeep e he
      rw [h1]
      cases hc : overCell D (cellsOf w) e.2 with
      | none => simp
      | some c => have := h2 c hc; simp; omega
    have h0' : overIn D (cellsOf (recW w n z)) over' (w.cells.length + 1) = 0 := by
      unfold overIn; rw [hz]; rfl
    simp only [Option.map_some, h0']
  have hx : allocOf (Rep.cellsLess D (cellsOf (recW w n z)) over') w.cells.length =
      some (newBlock ⟨n, 1⟩ w.draw.1 z) := by
    rw [allocOf_cellsLess]; exact allocOf_recW w n z
  have hb' : (bytesAt (Rep.cellsLess D (cellsOf (recW w n z)) over') (allocP w ⟨n, 1⟩)
      len).isSome = true := by
    rw [bytesAt_cellsLess]; exact hb
  have hrep := repMut_newRec (D' := D) (a := w.cells.length) (k := w.draw.1) rfl hx h0 hn hlen
    hrecU hc1 hb'
  obtain ⟨hw, hR, hS⟩ := hEl.reads hinv1
  have hfrU : ∀ q ∈ records D (Rep.cellsLess D (cellsOf (recW w n z)) over') g.handles,
      q.1 ≠ w.cells.length + 2 := fun q hq he => by
    rw [records_loc hw hR hS] at hq
    have := recordIds_lt (List.mem_map_of_mem (f := (·.1)) hq)
    omega
  refine ⟨?_, ?_, hok2⟩
  · exact inv_consRec hEl hinv1 (by rw [hlen0]; exact fun c hc => arcCells_lt harc1 hc)
      (by omega) (by dsimp only; omega) (by omega) (by simp) (by simp) hrecU rfl hc1 hrep
  · have hsh : ∀ l, countCells D (Rep.cellsLess D (cellsOf (recW w n z)) over') l =
        countCells D (cellsOf (recW w n z)) l := fun l =>
      countCells_shape (allocOf_cellsLess D (recW w n z) over')
        (fun h _ => wordOf_cellsLess D (recW w n z) over' h)
    have hcc : (countCells D (cellsOf (recW w n z)) (.bufMut (allocP w ⟨n, 1⟩) len n
        (nativeRecP (allocW w ⟨n, 1⟩ z)) :: g.handles)).map (·.1) =
        (w.cells.length + 1) :: (countCells D (cellsOf (recW w n z)) g.handles).map (·.1) := by
      rw [← hsh, ← hsh, countCells_recCons hrecU hfrU]
      rfl
    have hmc : mutCounts D (cellsOf (recW w n z)) (.bufMut (allocP w ⟨n, 1⟩) len n
        (nativeRecP (allocW w ⟨n, 1⟩ z)) :: g.handles) =
        (w.cells.length + 1) :: mutCounts D (cellsOf (recW w n z)) g.handles := by
      unfold mutCounts
      rw [List.filterMap_cons]
      simp only [hrec0, Option.map_some]
    have hr : ∀ L c, arcRefs ((i, H.bufMut (allocP w ⟨n, 1⟩) len n
        (nativeRecP (allocW w ⟨n, 1⟩ z))) :: L) c = arcRefs L c := fun L c => by
      unfold arcRefs
      rw [List.filter_cons]
      simp
    unfold arcsOk at harc1 harc2 ⊢
    rw [Bool.and_eq_true, List.all_eq_true] at harc1 harc2 ⊢
    refine ⟨fun e he => ?_, ?_⟩
    · rw [List.cons_append, List.mem_cons] at he
      rcases he with rfl | he
      · rfl
      · have h0 := harc2.1 e he
        rcases e with ⟨j, y⟩
        cases y with
        | arc c => simp only [List.cons_append, hr] at h0 ⊢; exact h0
        | weak c => simp only [List.cons_append, hr] at h0 ⊢; exact h0
        | _ => rfl
    · have hfree : ∀ c, w.cells.length ≤ c →
          OverFree D (cellsOf (recW w n z)) ⟨g.held, over'⟩ c := fun c hc =>
        overFree_ext (g := ⟨g.held, over'⟩) harc1.2 rfl
          (fun c hc => by unfold allocOf Rep.cellAs; rw [hE.cell_lt hc]) hE.length hc
      have hh' : (⟨(i, H.bufMut (allocP w ⟨n, 1⟩) len n (nativeRecP (allocW w ⟨n, 1⟩ z))) ::
          g.held, over'⟩ : Ghost).handles = _ :: g.handles := rfl
      have hnew : ∀ y ∈ claimsH D (cellsOf (recW w n z))
          (.bufMut (allocP w ⟨n, 1⟩) len n (nativeRecP (allocW w ⟨n, 1⟩ z))),
          w.cells.length ≤ y.1 := by
        intro y hy
        have h1 := mem_footH_of_claim hy
        obtain ⟨⟨b0, s0, hwd⟩, hro, -⟩ := recordAt_spec hrec0
        rw [hwd] at h1
        simp [footH, recordId, recordFoot, recordCells, hro, allocP, allocId] at h1
        omega
      refine overApart_mono harc2.2 (fun _ h => h)
        (fun e he => overStays_same ((overApart_iff.mp harc2.2).2 e he)) (Nat.le_refl _)
        fun y hy => ?_
      rw [hh', heldClaims_cons] at hy
      rcases List.mem_append.mp hy with hy | hy
      · exact .inr (.inr (hfree y.1 (hnew y hy)))
      · exact .inl hy

/-! ## The laws for every size -/

/-- (F) `Bufs` with the new `IoBufMut` of the record path. -/
theorem bufs_newRec {w : World} {hs : List Handle} {n : Nat} {len cap : Usize} {z : Bool}
    (hb : Bufs w hs) (h0 : 0 < n) (hn : n < 2 ^ 63) (hcap : cap.val.toNat = n)
    (hlen : len.val.toNat ≤ n)
    (hbytes : (bytesAt (recW w n z) (allocP w ⟨n, 1⟩) len.val.toNat).isSome = true) :
    Bufs (recW w n z) (.mut ⟨allocP w ⟨n, 1⟩, len, cap, ⟨nativeRecP (allocW w ⟨n, 1⟩ z)⟩⟩ :: hs) ∧
      Keeps (foot w hs) w (recW w n z) ∧ Unmoved hs w (recW w n z) := by
  have hku := keeps_unmoved_ext hb (recW_cells w n z)
  obtain ⟨⟨i, g, hl, ho, rest, hp⟩, hcn⟩ := hb
  have hL := live_newRec (i := i) hl h0 hn hlen hbytes
  have hX : Handle.h (.mut ⟨allocP w ⟨n, 1⟩, len, cap, ⟨nativeRecP (allocW w ⟨n, 1⟩ z)⟩⟩) =
      .bufMut (allocP w ⟨n, 1⟩) len.val.toNat n (nativeRecP (allocW w ⟨n, 1⟩ z)) := by
    show H.bufMut _ _ cap.val.toNat _ = _
    rw [hcap]
  refine ⟨⟨⟨i, _, hL, fun ⟨y, hy⟩ => ho ⟨y, (List.mem_filter.mp hy).1⟩, rest, ?_⟩, by canons⟩, hku⟩
  rw [entries_cons_mut, hX, List.cons_append]
  exact hp.cons _

/--
`with_capacity` of `Std/BufferLaws.lean` over the generated `IoBufMut::with_capacity`: an empty
handle of capacity `n` over a new block, valid with the others, and nothing of theirs changed.
Premise: the handles `hs` are valid together.
Outcomes: ok for `n` at most `isize::MAX` (no new cell for `n = 0`, one new block below
`2 ^ 40`, from `2 ^ 40` the block, a count cell and a record), or a panic for a larger `n`.
No UB, crash or divergence.
-/
theorem with_capacity {w : World} {hs : List Handle} (n : Usize) (hb : Bufs w hs) :
    wp (IoBufMut.with_capacity n)
      { ok := fun b w' => Bufs w' (.mut b :: hs) ∧ len b = 0 ∧ cap b = n.val.toNat
          ∧ n.val.toNat < 2 ^ 63 ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
        panic := ¬ n.val.toNat < 2 ^ 63 } w := by
  by_cases hd : n.val.toNat < 2 ^ 40
  · exact with_capacity_desc n hb hd
  by_cases hbig : n.val.toNat < 2 ^ 63
  · rw [wp_with_capacity_rec (by omega) hbig]
    obtain ⟨hB, hk, hu⟩ := bufs_newRec (len := 0) (cap := n) (z := false) hb (by omega) hbig rfl
      (Nat.zero_le _) rfl
    exact ⟨hB, rfl, rfl, hbig, hk, hu⟩
  · rw [wp_with_capacity_big (by omega)]
    exact hbig

/--
`zeroed` of `Std/BufferLawsOps.lean` over the generated `IoBufMut::zeroed`: `n` readable zero
bytes and capacity `n` over a new zeroed block, valid with the others, and nothing of theirs
changed.
Premise: the handles `hs` are valid together.
Outcomes: ok for `n` at most `isize::MAX` (as `with_capacity`, with the block zeroed), or a
panic for a larger `n`. No UB, crash or divergence.
-/
theorem zeroed {w : World} {hs : List Handle} (n : Usize) (hb : Bufs w hs) :
    wp (IoBufMut.zeroed n)
      { ok := fun b w' => Bufs w' (.mut b :: hs) ∧ len b = n.val.toNat ∧ cap b = n.val.toNat
          ∧ view w' (.mut b) = some (Array.replicate n.val.toNat 0) ∧ n.val.toNat < 2 ^ 63
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
        panic := ¬ n.val.toNat < 2 ^ 63 } w := by
  by_cases hd : n.val.toNat < 2 ^ 40
  · exact zeroed_desc n hb hd
  by_cases hbig : n.val.toNat < 2 ^ 63
  · rw [wp_zeroed_rec (by omega) hbig]
    have hbz := bytesAt_newBlock (u := recW w n.val.toNat true) (allocOf_recW w n.val.toNat true)
    obtain ⟨hB, hk, hu⟩ := bufs_newRec (len := n) (cap := n) (z := true) hb (by omega) hbig rfl
      (Nat.le_refl _) (by unfold allocP; rw [hbz]; rfl)
    refine ⟨hB, rfl, rfl, ?_, hbig, hk, hu⟩
    simp only [view]
    show (bytesAt _ (allocP w ⟨n.val.toNat, 1⟩) n.val.toNat).map List.toArray = _
    unfold allocP
    rw [hbz]
    simp
  · rw [wp_zeroed_big (by omega)]
    exact hbig

end Commonware.LawProof
