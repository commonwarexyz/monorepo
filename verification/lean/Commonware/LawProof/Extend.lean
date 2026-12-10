import Commonware.LawProof.LiveDown

/-!
# A new handle that reaches no cell: `IoBufMut::default`

`Default for IoBufMut` makes a handle with a dangling pointer, no bytes, no capacity and the
empty owner word. It reads and writes no cell, so the world stays and the counting layer holds
with one more held entry for it: that entry names no record, holds no `Bytes`, owns no block,
reaches no view and adds no count, owner, `Arc` or owned cell.

```text
 part of Inv     the list l ++ [x] against l
 Rep             Rep of x: a non-null dangling pointer, no provenance, cap 0
 countsOk        one more word, the empty one, which names no record: the same tokens
 sharesOk        the same Bytes
 disjoint        x owns no block alone and reaches no view
 Separate        the same blocks, counts, records, owner, Arc and owned cells
 arcsOk          x is no Arc reference and adds no count of an IoBufMut's record
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The handle of `IoBufMut::default()` with its dangling pointer at address `d`. -/
def nullMutH (d : Nat) : H := .bufMut (.addr d) 0 0 (.addr 0)

section Null

variable {D' : Decoders} {v : World} {l : List H} {d : Nat}

theorem wordOf_null : wordOf v (nullMutH d) = some (.addr 0) := rfl

theorem recordAt_null : recordAt D' v (.addr 0) = none := rfl

theorem descBlock_null : descBlock v (nullMutH d) = none := rfl

theorem arcCell_null : arcCell (nullMutH d) = none := rfl

theorem viewAlloc_null : viewAlloc (nullMutH d) = none := rfl

theorem allBytes_null : allBytes D' v (l ++ [nullMutH d]) = allBytes D' v l := by
  have := allBytes_remove (D' := D') (w := v) (l1 := l) (l2 := []) (x := nullMutH d) rfl rfl
  rw [List.append_nil] at this
  exact this.symm

theorem ownerShares_null : ownerShares D' v (l ++ [nullMutH d]) = ownerShares D' v l := by
  unfold ownerShares; rw [allBytes_null]

theorem tokens_null (r : Nat) : tokens D' v (l ++ [nullMutH d]) r = tokens D' v l r := by
  have := tokens_remove (D' := D') (w := v) (l1 := l) (l2 := []) (x := nullMutH d) rfl rfl
    (r := r) (by simp [nullMutH, wordOf, recordId])
  rw [List.append_nil] at this
  exact this.symm

theorem records_null : records D' v (l ++ [nullMutH d]) = records D' v l := by
  unfold records
  rw [ownerShares_null]
  simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, List.append_nil,
    wordOf_null, recordAt_null]

theorem countsOk_null (h : countsOk D' v l = true) :
    countsOk D' v (l ++ [nullMutH d]) = true := by
  unfold countsOk at h ⊢
  rw [ownerShares_null]
  simp only [List.all_eq_true] at h ⊢
  intro word hw
  rcases List.mem_append.mp hw with hw | hw
  · rw [List.filterMap_append] at hw
    rcases List.mem_append.mp hw with hw | hw
    · have h1 := h word (List.mem_append_left _ hw)
      split at h1 <;> simp_all [tokens_null]
    · simp only [nullMutH, wordOf, List.filterMap_cons, List.filterMap_nil,
        List.mem_singleton] at hw
      subst hw
      rfl
  · have h1 := h word (List.mem_append_right _ hw)
    split at h1 <;> simp_all [tokens_null]

theorem sharesOk_null : sharesOk D' v (l ++ [nullMutH d]) = sharesOk D' v l := by
  unfold sharesOk; rw [allBytes_null]

theorem disjoint_null (h : disjoint D' v l = true) :
    disjoint D' v (l ++ [nullMutH d]) = true := by
  rw [disjoint_pairwise] at h ⊢
  rw [List.pairwise_append]
  refine ⟨h, List.pairwise_singleton _ _, fun y _ z hz => ?_⟩
  rw [List.mem_singleton] at hz
  subst hz
  refine ⟨fun a _ ha => ?_, fun a ha => ?_⟩
  · have hv : viewAllocs D' v (nullMutH d) = [] := rfl
    rw [hv] at ha
    cases ha
  · cases ha

theorem separate_null : Separate D' v (l ++ [nullMutH d]) = Separate D' v l := by
  have hcc : countCells D' v (l ++ [nullMutH d]) = countCells D' v l := by
    unfold countCells; rw [records_null, allBytes_null]
  have hov : ownerViews D' v (l ++ [nullMutH d]) = ownerViews D' v l := by
    unfold ownerViews; rw [allBytes_null]
  have hbl : (claims D' v (l ++ [nullMutH d])).map (·.2) = (claims D' v l).map (·.2) := by
    rw [claims_blocks, claims_blocks, hov, records_null, allBytes_null, List.filterMap_append]
    simp only [List.filterMap_cons, List.filterMap_nil, List.append_nil, descBlock_null]
  have hoc : ownerCells (l ++ [nullMutH d]) = ownerCells l := by
    unfold ownerCells
    simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, List.append_nil,
      nullMutH]
  have hac : arcCells (l ++ [nullMutH d]) = arcCells l := by
    unfold arcCells
    simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, List.append_nil,
      arcCell_null]
  have hva : (l ++ [nullMutH d]).filterMap viewAlloc = l.filterMap viewAlloc := by
    simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, List.append_nil,
      viewAlloc_null]
  unfold Separate
  simp only [hbl, hcc, records_null, hoc, hac, hva]
  simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, List.append_nil,
    nullMutH]

/-- `Rep` of the handle of `IoBufMut::default()`. -/
theorem repH_null (hd0 : d ≠ 0) (hd : d ≤ usizeMax) : repH D' v (nullMutH d) = true := by
  show repMut D' v (.addr d) 0 0 (.addr 0) = true
  unfold repMut provOk noProv
  simp [Ptr.isNull, Ptr.address, hd0, hd]

/-- `Inv` holds with the handle of `IoBufMut::default()` added. -/
theorem inv_null (h : Rep.Inv D' v l = true) (hd0 : d ≠ 0) (hd : d ≤ usizeMax) :
    Rep.Inv D' v (l ++ [nullMutH d]) = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts h
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, countsOk_null hco⟩, by rw [sharesOk_null]; exact hsh⟩,
    disjoint_null hdis⟩, by rw [separate_null]; exact hsep⟩
  rcases List.mem_append.mp hy with hy | hy
  · exact hreps y hy
  · rw [List.mem_singleton] at hy
    subst hy
    exact repH_null hd0 hd

end Null

/-- (F) The counting layer with one more held entry, task `i`'s handle of
`IoBufMut::default()`. -/
theorem live_null {w : World} {g : Ghost} {i d : Nat} (hl : Live D (w, g)) (hd0 : d ≠ 0)
    (hd : d ≤ usizeMax) : Live D (w, ⟨g.held ++ [(i, nullMutH d)], g.over⟩) := by
  obtain ⟨hinv, harc, hok⟩ := hl
  have hh : (⟨g.held ++ [(i, nullMutH d)], g.over⟩ : Ghost).handles =
      g.handles ++ [nullMutH d] := by
    simp [Ghost.handles]
  refine ⟨?_, ?_, hok⟩
  · show Rep.Inv D (cellsLess D (cellsOf w) g.over)
      (⟨g.held ++ [(i, nullMutH d)], g.over⟩ : Ghost).handles = true
    rw [hh]
    exact inv_null hinv hd0 hd
  · change arcsOk D (cellsOf w) g = true at harc
    show arcsOk D (cellsOf w) ⟨g.held ++ [(i, nullMutH d)], g.over⟩ = true
    have hov : overApart D (cellsOf w) ⟨g.held ++ [(i, nullMutH d)], g.over⟩ =
        overApart D (cellsOf w) g := by
      refine overApart_congr (fun y => ?_) rfl (fun _ => rfl) (fun _ => rfl) rfl
      rw [hh, heldClaims_append]
      simp [heldClaims, claimsH, nullMutH, allocId, recordId]
    have hr1 : ∀ c, arcRefs (g.held ++ [(i, nullMutH d)] ++ g.over) c =
        arcRefs (g.held ++ g.over) c := fun c => by
      unfold arcRefs
      simp [List.filter_append, nullMutH]
    have hr2 : ∀ c, arcRefs (g.held ++ [(i, nullMutH d)]) c = arcRefs g.held c :=
      fun c => arcRefs_token g.held (i, nullMutH d) rfl c
    unfold arcsOk at harc ⊢
    rw [Bool.and_eq_true] at harc ⊢
    refine ⟨?_, hov.trans harc.2⟩
    rw [List.all_eq_true] at harc ⊢
    intro e he
    simp only [List.mem_append, List.mem_singleton] at he
    rcases e with ⟨j, h⟩
    rcases he with (he | he) | he
    · have h0 := harc.1 (j, h) (List.mem_append_left _ he)
      cases h with
      | arc c => simp only [hr1, hr2] at h0 ⊢; exact h0
      | weak c => simp only [hr1] at h0 ⊢; exact h0
      | _ => rfl
    · cases he; rfl
    · have h0 := harc.1 (j, h) (List.mem_append_right _ he)
      cases h with
      | arc c => simp only [hr1, hr2] at h0 ⊢; exact h0
      | weak c => simp only [hr1] at h0 ⊢; exact h0
      | _ => rfl

/-! ## The law -/

theorem wp_default_mut (Q : Post IoBufMut) (w : World) :
    wp (core.default.Default.default (Self := IoBufMut)) Q w =
      Q.ok ⟨Ptr.dangling 1, 0, 0, ⟨Ptr.null⟩⟩ w := by
  show wp IoBufMut.Default.default Q w = _
  unfold IoBufMut.Default.default Owner.empty
  simp only [wp_bind, wp_pure, Post.bind_ok]

/--
`default_mut` of `Std/BufferLawsOps.lean` over the generated `Default for IoBufMut`: a
handle without bytes or capacity, valid with the others, and nothing else changed.
Premise: the handles `hs` are valid together.
Outcomes: ok only (the code makes a value and touches no cell): no panic, no UB, no crash, no
divergence.
-/
theorem default_mut {w : World} {hs : List Handle} (hb : Bufs w hs) :
    wp (core.default.Default.default (Self := IoBufMut))
      { ok := fun b w' => Bufs w' (.mut b :: hs) ∧ len b = 0 ∧ cap b = 0
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  rw [wp_default_mut]
  obtain ⟨⟨i, g, hl, ho, rest, hp⟩, hcn⟩ := hb
  refine ⟨⟨⟨i, ⟨g.held ++ [(i, nullMutH 1)], g.over⟩, live_null hl (by decide) (by decide), ho,
    rest, ?_⟩, hcn.cons trivial⟩, rfl, rfl, ⟨Nat.le_refl _, fun _ _ => rfl⟩, fun _ _ => rfl⟩
  show ((i, nullMutH 1) :: (entries i hs ++ rest)).Perm (g.held ++ [(i, nullMutH 1)])
  exact (List.perm_append_singleton _ _).symm.trans (hp.append_right _)

/--
`default_mut_stays` of `Std/BufferLawsGuar.lean` over the generated code: a return leaves the
world as it was. Premise: none. Outcomes: ok only.
-/
theorem default_mut_stays (w : World) :
    wp (core.default.Default.default (Self := IoBufMut)) (staysPost (foot w []) w) w := by
  rw [wp_default_mut]
  exact stays_refl _ w

/--
`default_mut_fresh` of `Std/BufferLawsGuar.lean` over the generated code: the new handle
reaches no cell. Premise: none. Outcomes: ok only.
-/
theorem default_mut_fresh (w : World) :
    wp (core.default.Default.default (Self := IoBufMut))
      (freshPost (foot w []) w fun b => [.mut b]) w := by
  rw [wp_default_mut]
  intro c hc
  have h0 : foot w [Handle.mut ⟨Ptr.dangling 1, 0, 0, ⟨Ptr.null⟩⟩] = [] := rfl
  rw [h0] at hc
  cases hc

end Commonware.LawProof
