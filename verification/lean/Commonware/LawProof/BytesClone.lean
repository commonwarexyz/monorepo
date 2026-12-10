import Commonware.LawProof.ShareRelease
import Commonware.LawProof.CloneLaw

/-!
# `Clone for Bytes` over the raw-memory `Bytes`

`Bytes::clone` (`Std/BytesRaw.lean`) returns the same view and, for a shared `Bytes`, takes one
more reference with `fetch_add` on its count (`Count::retain`), then aborts when the old count was
above `isize::MAX`. The clone is a second named entry of the same `Bytes`: every list that `Inv`
reads keeps its members, and the count of the share counts one more holder (`inv_bytes_dup`).

```text
 kind     count u        world after             outcome
 static   none           the same                ok, the same Bytes
 shared   u <= isizeMax  count u -> u + 1        ok, the same Bytes, one more holder
 shared   u > isizeMax   count u -> u + 1        crash (abort), only the count changed
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-! ## A second entry of a named `Bytes` -/

section Dup

variable {D' : Decoders} {w w' : World} {l : List H} {b : Bytes}

theorem dedup_perm_of_mem {α : Type} [BEq α] [LawfulBEq α] {A B : List α}
    (h : ∀ x, x ∈ A ↔ x ∈ B) : (dedup A).Perm (dedup B) :=
  (List.perm_ext_iff_of_nodup (dedup_nodup A) (dedup_nodup B)).mpr fun a => by
    rw [mem_dedup, mem_dedup]; exact h a

/-- The `Bytes` of a list with a second entry of a named `Bytes`: the same members. -/
theorem mem_allBytes_bdup (hb : H.bytes b ∈ l) (x : Bytes) :
    x ∈ allBytes D' w (l ++ [.bytes b]) ↔ x ∈ allBytes D' w l := by
  have hp : (allBytes D' w (l ++ [.bytes b])).Perm (b :: allBytes D' w l) := by
    have e := allBytes_named_remove (D' := D') (v := w) (l1 := l) (l2 := []) (bs := b)
    rw [List.append_nil] at e
    exact e
  rw [hp.mem_iff, List.mem_cons]
  constructor
  · rintro (rfl | h)
    · exact mem_allBytes_named hb
    · exact h
  · exact .inr

theorem filterMap_allBytes_bdup {β : Type} (hb : H.bytes b ∈ l) (f : Bytes → Option β) (x : β) :
    x ∈ (allBytes D' w (l ++ [.bytes b])).filterMap f ↔ x ∈ (allBytes D' w l).filterMap f := by
  simp only [List.mem_filterMap]
  constructor
  · rintro ⟨y, hy, hyx⟩; exact ⟨y, (mem_allBytes_bdup hb y).mp hy, hyx⟩
  · rintro ⟨y, hy, hyx⟩; exact ⟨y, (mem_allBytes_bdup hb y).mpr hy, hyx⟩

theorem ownerShares_bdup (hb : H.bytes b ∈ l) :
    (ownerShares D' w (l ++ [.bytes b])).Perm (ownerShares D' w l) := by
  unfold ownerShares
  exact dedup_perm_of_mem (filterMap_allBytes_bdup hb _)

theorem ownerViews_bdup (hb : H.bytes b ∈ l) :
    (ownerViews D' w (l ++ [.bytes b])).Perm (ownerViews D' w l) := by
  unfold ownerViews
  exact dedup_perm_of_mem (filterMap_allBytes_bdup hb _)

theorem words_bdup : (l ++ [H.bytes b]).filterMap (wordOf w) = l.filterMap (wordOf w) := by
  have hz : wordOf w (H.bytes b) = none := rfl
  simp [List.filterMap_append, List.filterMap_cons, hz]

theorem tokens_bdup (hb : H.bytes b ∈ l) (r : Nat) :
    tokens D' w (l ++ [.bytes b]) r = tokens D' w l r := by
  unfold tokens
  rw [((ownerShares_bdup hb).filter _).length_eq, List.filter_append, List.length_append]
  have hz : (recordId (wordOf w (H.bytes b)) == some r) = false := rfl
  simp [List.filter_cons, hz]

theorem records_bdup (hb : H.bytes b ∈ l) :
    (records D' w (l ++ [.bytes b])).Perm (records D' w l) := by
  unfold records
  rw [words_bdup]
  refine dedup_perm_of_mem fun x => ?_
  simp only [List.mem_filterMap, List.mem_append, List.mem_map]
  have hos := fun s => (ownerShares_bdup (D' := D') (w := w) hb).mem_iff (a := s)
  constructor
  · rintro ⟨y, hy, hyx⟩
    refine ⟨y, ?_, hyx⟩
    rcases hy with hy | ⟨s, hs, hsy⟩
    · exact .inl hy
    · exact .inr ⟨s, (hos s).mp hs, hsy⟩
  · rintro ⟨y, hy, hyx⟩
    refine ⟨y, ?_, hyx⟩
    rcases hy with hy | ⟨s, hs, hsy⟩
    · exact .inl hy
    · exact .inr ⟨s, (hos s).mpr hs, hsy⟩

theorem countCells_bdup_sub (hb : H.bytes b ∈ l) {k : Nat × (Nat ⊕ Kind)}
    (hk : k ∈ countCells D' w (l ++ [.bytes b])) : k ∈ countCells D' w l := by
  unfold countCells at hk ⊢
  rcases List.mem_append.mp hk with hk | hk
  · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hk
    exact List.mem_append_left _ (List.mem_map.mpr ⟨e, (records_bdup hb).subset he, rfl⟩)
  · exact List.mem_append_right _ ((filterMap_allBytes_bdup hb _ k).mp hk)


/--
`Inv` after a second entry of a named `Bytes` `b`, in a world with the same allocations and
words and the same counts but that of `b`, which is one higher and at most `isize::MAX + 1`. A
static `Bytes` holds no count, so its world may be the same.
Premises: `Inv` of the list, `b` a member, and the world after as stated.
Outcomes: a statement about worlds.
-/
theorem inv_bytes_dup (hinv : Inv D' w l = true) (hb : H.bytes b ∈ l)
    (hlen : w'.cells.length = w.cells.length) (ha : ∀ a, allocOf w' a = allocOf w a)
    (hp : ∀ a, cellAs (T := Ptr) w' a = cellAs (T := Ptr) w a)
    (hk : ∀ d : Atomic Usize, (∀ c, b.kind.count? = some c → d.id ≠ c.id) →
      countAt w' d = countAt w d)
    (hc : ∀ c, b.kind.count? = some c →
      ∃ k, countAt w c = some k ∧ countAt w' c = some (k + 1) ∧ k ≤ isizeMax) :
    Inv D' w' (l ++ [.bytes b]) = true := by
  obtain ⟨hrep, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hwo : ∀ y, wordOf w' y = wordOf w y := fun y => by cases y <;> simp only [wordOf, hp]
  have hwl : ∀ L : List H, ∀ y ∈ L, wordOf w' y = wordOf w y := fun _ y _ => hwo y
  have hbA : b ∈ allBytes D' w l := mem_allBytes_named hb
  have hsh0 := hsh
  unfold sharesOk at hsh0
  dsimp only at hsh0

  -- The count of b counts its holders, b among them.
  have hcnt : ∀ c, b.kind.count? = some c → ∀ k, countAt w c = some k → 1 ≤ k := by
    intro c hcb k hk0
    have h0 := (List.all_eq_true.mp hsh0) b hbA
    rw [hcb] at h0
    dsimp only at h0
    rw [hk0, beq_iff_eq, Option.some.injEq] at h0
    have : 0 < ((allBytes D' w l).filter fun b' => b'.kind.count?.map (·.id) == some c.id).length :=
      List.length_filter_pos_iff.mpr ⟨b, hbA, by simp [hcb]⟩
    omega

  -- The three ways Rep reads a count agree.
  have hok : ∀ c', (countAt w' c').any countOk = (countAt w c').any countOk := by
    intro c'
    by_cases hm : ∃ c, b.kind.count? = some c ∧ c'.id = c.id
    · obtain ⟨c, hcb, hcc⟩ := hm
      obtain ⟨k, hk0, hk1, hkm⟩ := hc c hcb
      have h1 := hcnt c hcb k hk0
      rw [countAt_id hcc, countAt_id (v := w) hcc, ← countAt_id (c := c) rfl,
        ← countAt_id (v := w) (c := c) rfl, hk0, hk1]
      have hm : maxRefcount = isizeMax := rfl
      have e1 : countOk (k + 1) = true := by
        simp only [countOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      have e2 : countOk k = true := by
        simp only [countOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      rw [Option.any_some, Option.any_some, e1, e2]
    · rw [hk c' fun c hcb hcc => hm ⟨c, hcb, hcc⟩]
  have hshr : ∀ c', (countAt w' c').any shareCountOk = (countAt w c').any shareCountOk := by
    intro c'
    by_cases hm : ∃ c, b.kind.count? = some c ∧ c'.id = c.id
    · obtain ⟨c, hcb, hcc⟩ := hm
      obtain ⟨k, hk0, hk1, hkm⟩ := hc c hcb
      have h1 := hcnt c hcb k hk0
      rw [countAt_id hcc, countAt_id (v := w) hcc, ← countAt_id (c := c) rfl,
        ← countAt_id (v := w) (c := c) rfl, hk0, hk1]
      have e1 : shareCountOk (k + 1) = true := by
        simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      have e2 : shareCountOk k = true := by
        simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      rw [Option.any_some, Option.any_some, e1, e2]
    · rw [hk c' fun c hcb hcc => hm ⟨c, hcb, hcc⟩]
  have hone : ∀ y ∈ l, ∀ p n cap wd, y = .bufMut p n cap wd → ∀ r rec,
      recordAt D' w wd = some (r, rec) →
        (countAt w' rec.refs == some 1) = (countAt w rec.refs == some 1) := by
    intro y hy p n cap wd hye r rec hr
    have hwd : wd ∈ l.filterMap (wordOf w) := List.mem_filterMap.mpr ⟨y, hy, by rw [hye]; rfl⟩
    have hrr := mem_records (List.mem_append_left _ hwd) hr
    rw [hk rec.refs fun c hcb e => share_ne_record hsep hrr hbA hcb e.symm]
  have hrep' : ∀ y ∈ l ++ [.bytes b], repH D' w' y = true := by
    intro y hy
    have hy' : y ∈ l := by
      rcases List.mem_append.mp hy with h | h
      · exact h
      · rw [List.mem_singleton] at h; rw [h]; exact hb
    exact repH_reads (Nat.le_of_eq hlen.symm) ha hok hshr (hwo y)
      (fun p n cap wd he r rec hr => hone y hy' p n cap wd he r rec hr) (hrep y hy')

  -- Every record counts its tokens: the tokens did not change.
  have hco' : countsOk D' w' (l ++ [.bytes b]) = true := by
    unfold countsOk
    rw [List.all_eq_true]
    intro w0 hw0
    have hw0' : w0 ∈ l.filterMap (wordOf w) ++ (ownerShares D' w l).map (·.2) := by
      rw [words_shape (hwl _), ownerShares_shape ha (hwl _), words_bdup] at hw0
      rcases List.mem_append.mp hw0 with h | h
      · exact List.mem_append_left _ h
      · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp h
        exact List.mem_append_right _ (List.mem_map.mpr ⟨s, (ownerShares_bdup hb).subset hs, rfl⟩)
    have h0 := (List.all_eq_true.mp hco) w0 hw0'
    rw [recordAt_shape ha]
    revert h0
    cases recordId (some w0) with
    | none => intro _; rfl
    | some r0 =>
      cases hq : recordAt D' w w0 with
      | none => intro h0; exact h0
      | some q =>
        obtain ⟨r1, rec1⟩ := q
        intro h0
        simp only [beq_iff_eq] at h0 ⊢
        have hrr := mem_records hw0' hq
        rw [tokens_shape ha (hwl _), tokens_bdup hb,
          hk rec1.refs fun c hcb e => share_ne_record hsep hrr hbA hcb e.symm]
        exact h0

  -- Every share counts its Bytes: b's share counts one more.
  have hlenf : ∀ q : Bytes → Bool, ((allBytes D' w (l ++ [.bytes b])).filter q).length =
      ((allBytes D' w l).filter q).length + (if q b then 1 else 0) := by
    intro q
    have e := filter_named_remove (D' := D') (v := w) (l1 := l) (l2 := []) (bs := b) q
    rw [List.append_nil] at e
    exact e
  have hsh' : sharesOk D' w' (l ++ [.bytes b]) = true := by
    unfold sharesOk
    dsimp only
    rw [allBytes_shape ha (hwl _), List.all_eq_true]
    intro x hx
    have hx0 : x ∈ allBytes D' w l := (mem_allBytes_bdup hb x).mp hx
    have h0 := (List.all_eq_true.mp hsh0) x hx0
    revert h0
    cases hxc : x.kind.count? with
    | none => intro _; rfl
    | some c' =>
      simp only [beq_iff_eq]
      intro h0
      rw [hlenf]
      by_cases hm : ∃ c, b.kind.count? = some c ∧ c'.id = c.id
      · obtain ⟨c, hcb, hcc⟩ := hm
        obtain ⟨k, hk0, hk1, -⟩ := hc c hcb
        have hqb : (b.kind.count?.map (·.id) == some c'.id) = true := by simp [hcb, hcc]
        rw [if_pos hqb, countAt_id hcc, ← countAt_id (c := c) rfl, hk1]
        rw [countAt_id hcc, ← countAt_id (c := c) rfl, hk0] at h0
        rw [← Option.some.inj h0]
      · have hqb : ¬ ((b.kind.count?.map (·.id) == some c'.id) = true) := by
          intro h
          apply hm
          cases hcb : b.kind.count? with
          | none => rw [hcb] at h; cases h
          | some c =>
            rw [hcb] at h
            simp at h
            exact ⟨c, rfl, h.symm⟩
        rw [if_neg hqb, Nat.add_zero, hk c' fun c hcb hcc => hm ⟨c, hcb, hcc⟩]
        exact h0

  -- No sole block lies in a view of the new entry: its views are those of b.
  have hdis' : disjoint D' w' (l ++ [.bytes b]) = true := by
    rw [disjoint_shape ha (hwl _), disjoint_pairwise, List.pairwise_append]
    refine ⟨disjoint_pairwise.mp hdis, List.pairwise_singleton _ _, fun x hx y hy => ?_⟩
    rw [List.mem_singleton] at hy
    subst hy
    refine ⟨fun a hsa hm => ?_, fun a hsa => by cases hsa⟩
    obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hb
    obtain ⟨p0, hp0⟩ := List.mem_iff_getElem?.mp hx
    by_cases hpj : p0 = j
    · subst hpj
      rw [hp0, Option.some.injEq] at hj
      subst hj
      cases hsa
    · exact disjoint_pair hdis hp0 hj hpj hsa hm

  -- Separate: every list keeps its members, and the new view is a view of the list.
  have hsepS : Separate D' w (l ++ [.bytes b]) = true := by
    obtain ⟨hnd, -⟩ := separate_parts hsep
    have hsep1 := hsep
    rw [separate_eq] at hsep1
    simp only [Bool.and_eq_true] at hsep1
    obtain ⟨⟨⟨⟨⟨-, -⟩, hatd⟩, -⟩, hownd⟩, -⟩ := hsep1
    have hatn := allDistinct_nodup hatd
    have hown := allDistinct_nodup hownd
    have hz0 : descBlock w (H.bytes b) = none := rfl
    have hdb : (l ++ [H.bytes b]).filterMap (descBlock w) = l.filterMap (descBlock w) := by
      simp [List.filterMap_append, List.filterMap_cons, hz0]
    obtain ⟨hbn, hbl⟩ := blocks_sub (D' := D') (v := w) (v' := w) (l := l)
      (l' := l ++ [H.bytes b]) (by rw [hdb]; exact List.Sublist.refl _)
      (fun e he => (ownerViews_bdup hb).subset he) (fun e he => (records_bdup hb).subset he)
      (fun x hx => (mem_allBytes_bdup hb x).mp hx) hnd
    have hoc : ownerCells (l ++ [.bytes b]) = ownerCells l := by
      simp [ownerCells, List.filterMap_append]
    have hz1 : arcCell (H.bytes b) = none := rfl
    have hac : arcCells (l ++ [.bytes b]) = arcCells l := by
      simp [arcCells, List.filterMap_append, List.filterMap_cons, hz1]
    have hso : sepOwned (l ++ [.bytes b]) = sepOwned l := by
      simp [sepOwned, List.filterMap_append]
    have hocn : (ownerCells l).Nodup := by
      unfold sepAtomics at hatn
      exact (List.nodup_append.mp (List.nodup_append.mp hatn).1).1
    refine separate_of_sub hsep hbn hbl (fun k hk' => countCells_bdup_sub hb hk')
      (by rw [hoc]; exact hocn) (fun c hc' => by rw [hoc] at hc'; exact hc')
      (fun c hc' => by rw [hac] at hc'; exact hc') (fun e he => (records_bdup hb).subset he) ?_
      (by rw [hso]; exact hown) (fun c hc' => by rw [hso] at hc'; exact hc')
    intro c hc'
    left
    refine List.mem_append_left _ (List.mem_append_right _ ?_)
    rw [List.filterMap_append] at hc'
    rcases List.mem_append.mp hc' with h | h
    · exact h
    · obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp h
      rw [List.mem_singleton] at hy
      subst hy
      exact List.mem_filterMap.mpr ⟨_, hb, hyc⟩
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  exact ⟨⟨⟨⟨hrep', hco'⟩, hsh'⟩, hdis'⟩, by rw [separate_shape ha (hwl _)]; exact hsepS⟩

end Dup


/-- The share count of a valid shared `Bytes` is one that `Rep` accepts. -/
theorem repBytes_count {D' : Decoders} {v : World} {b : Bytes} {c : Atomic Usize}
    (hr : repBytes D' v b = true) (hc : b.kind.count? = some c) :
    (countAt v c).any shareCountOk = true := by
  obtain ⟨ptr, len, kind⟩ := b
  cases kind with
  | static => cases hc
  | heap base lay c' =>
    cases hc
    unfold repBytes at hr
    simp only [Bool.and_eq_true] at hr
    exact hr.2.1
  | owner tag val c' =>
    cases hc
    unfold repBytes at hr
    simp only [Bool.and_eq_true] at hr
    exact hr.2.1

/-- (K) A held `Bytes` cloned by task `i`: a second entry of it, held by `i`, after the raw count
of its share went from `v` to `v + 1` with `v` at most `isize::MAX`, or in the same world for a
static `Bytes`. -/
theorem live_bytes_dup {w w' : World} {g : Ghost} {i : Nat} {b : Bytes}
    (hl : Live D (w, g)) (hb : (i, H.bytes b) ∈ g.held)
    (hw : (b.kind.count? = none ∧ w' = w) ∨
      ∃ c v, b.kind.count? = some c ∧ CountUp w w' c.id v ∧ v ≤ isizeMax) :
    Live D (w', ⟨g.held ++ [(i, .bytes b)], g.over⟩) := by
  have hinv0 : Rep.Inv D (lessOf w g) g.handles = true := hl.1
  have hbm : H.bytes b ∈ g.handles := List.mem_map.mpr ⟨_, hb, rfl⟩
  have hrb : repBytes D (lessOf w g) b = true := (inv_parts hinv0).1 _ hbm
  -- What the step keeps of the raw cells.
  have hstep : (∀ a, allocOf w' a = allocOf w a) ∧
      (∀ a, cellAs (T := Ptr) w' a = cellAs (T := Ptr) w a) ∧
      w'.cells.length = w.cells.length ∧
      ∀ d : Atomic Usize, (∀ c, b.kind.count? = some c → d.id ≠ c.id) →
        countAt w' d = countAt w d := by
    rcases hw with ⟨-, rfl⟩ | ⟨c, v, hcb, hu, -⟩
    · exact ⟨fun _ => rfl, fun _ => rfl, rfl, fun _ _ => rfl⟩
    · exact ⟨fun a => hu.alloc a, hu.ptr, hu.len, fun d hd => hu.other d (hd c hcb)⟩
  obtain ⟨ha, hp, hlen, hk⟩ := hstep
  have ha1 : ∀ a, allocOf (cellsOf w') a = allocOf (cellsOf w) a := ha
  have hoc : overCell D (cellsOf w') = overCell D (cellsOf w) := overCell_shape ha1
  have hov : ∀ k, overIn D (cellsOf w') g.over k = overIn D (cellsOf w) g.over k := fun k => by
    unfold overIn; rw [hoc]
  -- Inv of the lowered cells with the second entry.
  have hinv : Rep.Inv D (lessOf w' g) (g.handles ++ [.bytes b]) = true := by
    refine inv_bytes_dup hinv0 hbm (by rw [lessOf_length, lessOf_length, hlen])
      (fun a => by unfold lessOf; rw [allocOf_cellsLess, allocOf_cellsLess, ha])
      (fun a => by unfold lessOf; rw [cellAs_ptr_cellsLess, cellAs_ptr_cellsLess, hp])
      (fun d hd => by unfold lessOf; rw [countAt_cellsLess, countAt_cellsLess, hk d hd, hov]) ?_
    intro c hcb
    rcases hw with ⟨hn, -⟩ | ⟨c0, v, hcb0, hu, hv⟩
    · rw [hn] at hcb; cases hcb
    · rw [hcb0, Option.some.injEq] at hcb
      subst hcb
      obtain ⟨k0, hk0, hok0⟩ := any_some_of (repBytes_count hrb hcb0)
      have hold : countAt w c0 = some v := (countAt_id rfl).trans hu.old
      have hnew : countAt w' c0 = some (v + 1) := (countAt_id rfl).trans hu.new
      have hlo : countAt (lessOf w g) c0 = some (v - overIn D (cellsOf w) g.over c0.id) := by
        unfold lessOf; rw [countAt_cellsLess, hold]; rfl
      rw [hlo, Option.some.injEq] at hk0
      simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq] at hok0
      refine ⟨v - overIn D (cellsOf w) g.over c0.id, hlo, ?_, by omega⟩
      unfold lessOf
      rw [countAt_cellsLess, hnew, hov]
      simp only [Option.map_some, Option.some.injEq]
      omega
  have hcmem : ∀ c, b.kind.count? = some c →
      c.id ∈ (countCells D (lessOf w g) g.handles).map (·.1) :=
    fun c hcb => mem_countCells_bytes (mem_allBytes_named hbm) hcb
  have hmap : (g.held ++ [(i, H.bytes b)]).map (·.2) = g.handles ++ [.bytes b] := by
    simp [Ghost.handles]
  have hwc : ∀ y, wordOf (cellsOf w') y = wordOf (cellsOf w) y := fun y => by
    cases y <;> simp only [wordOf] <;> exact hp _
  have h1 : Inv D (cellsLess D (cellsOf w') g.over)
      ((g.held ++ [(i, H.bytes b)]).map (·.2)) = true := by
    rw [hmap]; exact hinv
  have h2 : ∀ e ∈ g.held ++ [(i, H.bytes b)], (arcCell e.2).isSome → e ∈ g.held := by
    intro e he harc
    rcases List.mem_append.mp he with he | he
    · exact he
    · rw [List.mem_singleton] at he; subst he; cases harc
  have h3 : ∀ c, arcRefs (g.held ++ [(i, H.bytes b)]) c = arcRefs g.held c :=
    fun c => arcRefs_token g.held (i, .bytes b) rfl c
  have h4 : ∀ e ∈ g.held ++ g.over, ∀ c : Atomic Usize, arcCell e.2 = some c.id →
      countAt w' c = countAt w c := by
    intro e he c hc
    refine hk c fun c0 hcb e0 => ?_
    exact arc_ne_cnt hl (hcmem c0 hcb) he hc e0
  have hstay : ∀ o ∈ g.over, OverStays D (cellsOf w) (cellsOf w') o.2 :=
    overStays_allocs ((Bool.and_eq_true _ _).mp hl.2.1).2 ha1 (Nat.le_of_eq hlen.symm)
  have hx := live_of (w' := w') (held' := g.held ++ [(i, H.bytes b)]) hl h1 h2 h3 h4 hstay
    (Nat.le_of_eq hlen.symm) fun y hy => .inl (heldClaims_of_sub
      (fun z _ => claimsH_shape ha1 hwc z) (fun z hz => by
        rw [hmap] at hz
        rcases List.mem_append.mp hz with hz | hz
        · exact hz
        · rw [List.mem_singleton] at hz; rw [hz]; exact hbm) hy)
  exact hx


/-! ## The generated clone -/

/-- `Count::retain` of a count that holds `u > 0`: one `fetch_add`, then an abort when `u` is above
`isize::MAX`. Ok or crash: no panic, no UB, no divergence. -/
theorem wp_count_retain {v : World} {c : Atomic Usize} {u : Usize} {lk : LockState}
    (hk : v.cells[c.id]? = some ⟨Cell.enc u, lk⟩) (hu : u.val.toNat ≠ 0) (Q : Post Unit) :
    wp (Commonware.Std.Count.retain c) Q v =
      if isizeMax < u.val.toNat then Q.crash (upAt v c.id u lk)
      else Q.ok () (upAt v c.id u lk) := by
  unfold Commonware.Std.Count.retain
  rw [wp_bind, Atomic.wp_fetch_add_of_holds hk]
  have e1 : (⟨1⟩ : Usize) = (1 : Usize) := rfl
  simp only [Post.bind_ok, hu, ite_false, upAt, e1]
  by_cases h : isizeMax < u.val.toNat
  · simp [h]
  · simp [h]

/-- The clone of a shared `Bytes` whose count cell holds `u > 0`: the same `Bytes` after the count
step, or the abort after it when `u` is above `isize::MAX`. -/
theorem wp_bytes_clone_shared {v : World} {b : Bytes} {c : Atomic Usize} {u : Usize}
    {lk : LockState} (hc : b.kind.count? = some c) (hk : v.cells[c.id]? = some ⟨Cell.enc u, lk⟩)
    (hu : u.val.toNat ≠ 0) (Q : Post Bytes) :
    wp (Bytes.clone b) Q v =
      if isizeMax < u.val.toNat then Q.crash (upAt v c.id u lk) else Q.ok b (upAt v c.id u lk) := by
  unfold Bytes.clone
  simp only [hc]
  rw [wp_bind, wp_count_retain hk hu]
  by_cases h : isizeMax < u.val.toNat
  · simp [h]
  · simp [h]

/-- The clone of a static `Bytes` returns it and changes nothing. -/
theorem wp_bytes_clone_static {v : World} {b : Bytes} (hc : b.kind.count? = none)
    (Q : Post Bytes) : wp (Bytes.clone b) Q v = Q.ok b v := by
  unfold Bytes.clone
  simp only [hc, wp_pure]

/--
`bytes_clone` of `Std/BufferLawsBytes.lean` for the raw-memory `Bytes` over `Bytes::clone`: a
second handle of the same bytes, valid with the others, which are spared and show the same bytes.
Premise: `b` is valid with `hs`.
Outcomes: ok as stated; or a crash (the abort of a clone whose old share count is above
`isize::MAX`) in a world that differs from the start only in the cells of `b` (its count). No
panic, no UB, no divergence.
-/
theorem bytes_clone_law {w : World} {b : Bytes} {hs : List Handle}
    (hb : Bufs w (.bytes b :: hs)) :
    wp (Bytes.clone b)
      { ok := fun c w' => Bufs w' (.bytes c :: .bytes b :: hs)
          ∧ view w' (.bytes c) = view w (.bytes b)
          ∧ Spared hs w w' ∧ Unmoved (.bytes b :: hs) w w'
        crash := fun w' => Stays (foot w [.bytes b]) w w' } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hl := hbg.1
  have hmem : (i, H.bytes b) ∈ g.held := held_of_bufsAt hbg (List.mem_cons_self ..)
  -- The held list with the clone's entry holds the named handles.
  have hperm : ∃ rest, (entries i (.bytes b :: .bytes b :: hs) ++ rest).Perm
      (g.held ++ [(i, H.bytes b)]) := by
    obtain ⟨rest, hp⟩ := hbg.2.2
    refine ⟨rest, ?_⟩
    have e : entries i (.bytes b :: .bytes b :: hs) ++ rest =
        (i, H.bytes b) :: (entries i (.bytes b :: hs) ++ rest) := rfl
    rw [e]
    exact (hp.cons _).trans (List.perm_append_singleton _ _).symm
  have hi : ∀ w', ¬ OverBy i (w', (⟨g.held ++ [(i, H.bytes b)], g.over⟩ : Ghost)) :=
    fun w' ⟨h, hm⟩ => hbg.2.1 ⟨h, hm⟩
  cases hcb : b.kind.count? with
  | none =>
    rw [wp_bytes_clone_static hcb]
    have hl' := live_bytes_dup (w' := w) hl hmem (.inl ⟨hcb, rfl⟩)
    exact ⟨⟨⟨i, _, hl', hi w, hperm⟩, by canons⟩, rfl, spared_refl _ _, fun _ _ => rfl⟩
  | some c =>
    have hrb : repBytes D (lessOf w g) b = true := rep_of_bufsAt hbg (List.mem_cons_self ..)
    obtain ⟨u, lk, hk, hu⟩ := raised_count (raisedTo_lessOf w g) (repBytes_count hrb hcb)
    rw [wp_bytes_clone_shared hcb hk hu]
    by_cases hmx : isizeMax < u.val.toNat
    · -- The abort: only the count changed, a cell of b.
      simp only [hmx, ite_true]
      refine (onlyIn_setCell w c.id _).stays fun x hx => ?_
      rw [List.mem_singleton] at hx
      subst hx
      simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil, Handle.h,
          footH]
      obtain ⟨ptr, len, kind⟩ := b
      cases kind with
      | static => cases hcb
      | heap base lay c' =>
        cases hcb
        simp [bytesCells]
      | owner tag val c' =>
        cases hcb
        simp [bytesCells]
    · simp only [hmx, ite_false]
      have hu1 : u.val.toNat + 1 < 2 ^ 64 := by
        have : isizeMax < 2 ^ 63 := by decide
        omega
      have hCU := countUp_fetch_add hk hu1
      have hl' := live_bytes_dup hl hmem (.inr ⟨c, u.val.toNat, hcb, hCU, by omega⟩)
      have hun := unmoved_count (u' := Atomic.wrapAdd u (1 : Usize)) hk (.bytes b :: hs)
      exact ⟨⟨⟨i, _, hl', hi _, hperm⟩, by canons⟩, hun _ (List.mem_cons_self ..),
          spared_count hk hs, hun⟩

end Commonware.LawProof

