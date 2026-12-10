import Commonware.LawProof.CountDown
import Commonware.LawProof.CountLive

/-!
# The counting layer after one step down of a record count (K)

The drop of a shared `IoBuf` (`drop_unless_unique`, count above 1) runs `fetch_sub` on the raw
count cell. `Live` reads the counts with the references past the limit taken back
(`cellsLess`), so the raw step is a step of the lowered cells (`countUp_lower` read with the
worlds swapped), and `inv_drop_shared` gives `Inv` without the dropped handle. A permutation
of the held list (`live_perm`) puts that handle last first.

```text
 ghost before                         raw step                  ghost after
 held = rest ++ [(i, buf b)]          k: u + 1 -> u             held = rest
 a member of rest has b's word        (record of b's word)      over unchanged
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-- (K) `fetch_sub(1)` on the count of the record of an `IoBuf` that task `i` holds last,
while another held handle (no `IoBufMut`) has the same word: the counting layer holds
without the dropped handle. -/
theorem live_count_down {w w' : World} {g : Ghost} {rest : List (Nat × H)} {i : Nat}
    {z : H} {p : Ptr} {n : Nat} {c : Atomic Ptr} {word : Ptr} {r : Nat} {rec : RecordV} {u : Nat}
    (hl : Live D (w, g)) (hg : g.held = rest ++ [(i, .buf p n c)])
    (hcw : cellAs (T := Ptr) w c.id = some word) (hrec : recordAt D w word = some (r, rec))
    (hz : z ∈ rest.map (·.2)) (hzw : wordOf w z = some word)
    (hzm : ∀ p n cap wd, z ≠ .bufMut p n cap wd) (hu : CountUp w' w rec.refs.id u) :
    Live D (w', ⟨rest, g.over⟩) := by
  obtain ⟨hinv, harc, hok⟩ := hl
  have hh : g.handles = rest.map (·.2) ++ [.buf p n c] := by
    simp [Ghost.handles, hg]
  have hh' : (⟨rest, g.over⟩ : Ghost).handles = rest.map (·.2) := rfl
  change Rep.Inv D (cellsLess D (cellsOf w) g.over) g.handles = true at hinv
  rw [hh] at hinv
  change arcsOk D (cellsOf w) g = true at harc
  have haW : ∀ a, allocOf (cellsLess D (cellsOf w) g.over) a = allocOf w a :=
    allocOf_cellsLess D w g.over
  have hwW : ∀ h, wordOf (cellsLess D (cellsOf w) g.over) h = wordOf w h := fun h => by
    cases h <;> simp only [wordOf, cellAs_ptr_cellsLess]
  have hwc : ∀ h, wordOf (cellsOf w) h = wordOf w h := fun h => by cases h <;> rfl
  have hcw' : cellAs (T := Ptr) (cellsLess D (cellsOf w) g.over) c.id = some word := by
    rw [cellAs_ptr_cellsLess]; exact hcw
  have hrec' : recordAt D (cellsLess D (cellsOf w) g.over) word = some (r, rec) := by
    rw [recordAt_shape haW]; exact hrec
  have hzw' : wordOf (cellsLess D (cellsOf w) g.over) z = some word := (hwW z).trans hzw
  have hxw' : wordOf (cellsLess D (cellsOf w) g.over) (H.buf p n c) = some word := hcw'
  obtain ⟨-, hco, -, -, hsep⟩ := inv_parts hinv
  have hwords : word ∈ (rest.map (·.2) ++ [H.buf p n c]).filterMap
      (wordOf (cellsLess D (cellsOf w) g.over)) :=
    List.mem_filterMap.mpr ⟨_, List.mem_append_right _ (List.mem_singleton_self _), hxw'⟩
  have hcnt := countsOk_word hco hwords hrec'
  have hlow : countAt (cellsLess D (cellsOf w) g.over) rec.refs =
      some (u + 1 - overIn D (cellsOf w) g.over rec.refs.id) := by
    rw [countAt_cellsLess, (countAt_id rfl).trans hu.new]
    rfl
  have h2 : 2 ≤ tokens D (cellsLess D (cellsOf w) g.over) (rest.map (·.2) ++ [H.buf p n c]) r := by
    obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
    unfold tokens
    rw [List.filter_append, List.length_append]
    have h1 : 0 < ((rest.map (·.2)).filter fun h =>
        recordId (wordOf (cellsLess D (cellsOf w) g.over) h) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨z, hz, by simp [hzw', hw0, recordId]⟩
    have h3 : 0 < ([H.buf p n c].filter fun h =>
        recordId (wordOf (cellsLess D (cellsOf w) g.over) h) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨_, List.mem_singleton_self _, by simp [hxw', hw0, recordId]⟩
    omega
  have hoc : overCell D (cellsOf w') = overCell D (cellsOf w) :=
    overCell_shape fun a => (hu.alloc a).symm
  have hin : overIn D (cellsOf w') g.over rec.refs.id = overIn D (cellsOf w) g.over rec.refs.id := by
    unfold overIn; rw [hoc]
  have hm : overIn D (cellsOf w') g.over rec.refs.id ≤ u := by
    rw [hlow] at hcnt
    have := Option.some.inj hcnt
    rw [hin]
    omega
  have hu' := countUp_lower (D' := D) hu g.over hm
  have hinv' := inv_drop_shared hinv hcw' hrec' hz hzw' hzm hu'

  -- the counts the references past the limit keep apart from are the same
  have ha1 : ∀ a, allocOf (cellsOf w') a = allocOf (cellsOf w) a := fun a => (hu.alloc a).symm
  have hw1 : ∀ h ∈ rest.map (·.2), wordOf (cellsOf w') h = wordOf (cellsOf w) h :=
    fun h _ => (hu.word h).symm
  have hbz : wordOf (cellsOf w) (H.buf p n c) = wordOf (cellsOf w) z := by
    rw [hwc, hwc, hzw]; exact hcw
  have hrr : (r, rec) ∈ records D (cellsLess D (cellsOf w) g.over)
      (rest.map (·.2) ++ [H.buf p n c]) :=
    mem_records (List.mem_append_left _ hwords) hrec'
  have hshc : countCells D (cellsLess D (cellsOf w) g.over) (rest.map (·.2) ++ [H.buf p n c]) =
      countCells D (cellsOf w) (rest.map (·.2) ++ [H.buf p n c]) :=
    countCells_shape (fun a => allocOf_cellsLess D w g.over a) (fun h _ => hwW h)
  have hkc : rec.refs.id ∈
      (countCells D (cellsOf w) (rest.map (·.2) ++ [H.buf p n c])).map (·.1) := by
    have h1 := mem_countCells_record hrr
    rwa [hshc] at h1
  have e1 : ∀ d : Atomic Usize,
      arcRefs (rest ++ [(i, .buf p n c)] ++ g.over) d = arcRefs (rest ++ g.over) d :=
    fun d => by
      have := arcRefs_step rest g.over (i, .buf p n c) rfl (fun _ => true) d (fun _ _ _ => rfl)
      rwa [List.filter_eq_self.mpr (fun _ _ => rfl)] at this
  have e2 : ∀ d, arcRefs (rest ++ [(i, .buf p n c)]) d = arcRefs rest d :=
    fun d => arcRefs_token _ _ rfl d
  refine ⟨?_, ?_, hok⟩
  · show Rep.Inv D (cellsLess D (cellsOf w') g.over) (rest.map (·.2)) = true
    exact hinv'
  · unfold arcsOk at harc ⊢
    rw [Bool.and_eq_true] at harc ⊢
    obtain ⟨harc, hapart⟩ := harc
    rw [hg] at harc
    have hov : overApart D (cellsOf w') ⟨rest, g.over⟩ = true := by
      refine overApart_mono hapart (fun _ he => he) (fun o ho => overStays_ext
        ((overApart_iff.mp hapart).2 o ho) (fun c _ => ha1 c) (Nat.le_of_eq hu.len))
        (Nat.le_of_eq hu.len) (fun y hy => .inl ?_)
      rw [heldClaims_eq (w := cellsOf w) fun x _ =>
        claimsH_congr ha1 (fun a => (hu.ptr a).symm) x] at hy
      obtain ⟨x, hx, hyx⟩ := mem_heldClaims.mp hy
      refine mem_heldClaims.mpr ⟨x, ?_, hyx⟩
      rw [hh'] at hx
      rw [hh]
      exact List.mem_append_left _ hx
    refine ⟨?_, hov⟩
    have hap : ∀ e ∈ g.over, ((arcCell e.2).all fun d =>
        !((countCells D (cellsOf w) (rest.map (·.2) ++ [H.buf p n c])).map (·.1)).contains d)
          = true := by
      intro e he
      have h1 := (overApart_mem hapart he).1
      rw [hh] at h1
      exact h1
    rw [List.all_eq_true] at harc ⊢
    have hne : ∀ (j : Nat) (h : H) (d : Atomic Usize), arcCell h = some d.id →
        (j, h) ∈ rest ++ [(i, .buf p n c)] ++ g.over → d.id ≠ rec.refs.id := by
      intro j h d hc hm
      rcases List.mem_append.mp hm with hm | hm
      · exact arc_ne_count hsep hrr
          (by rw [← hh]; exact List.mem_map.mpr ⟨_, by rw [hg]; exact hm, rfl⟩) hc
      · have h1 := hap (j, h) hm
        simp only [hc, Option.all_some] at h1
        intro heq
        rw [heq] at h1
        simp [hkc] at h1
    intro e he
    rcases e with ⟨j, h⟩
    have hm : (j, h) ∈ rest ++ [(i, .buf p n c)] ++ g.over := by
      rcases List.mem_append.mp he with he | he
      · exact List.mem_append_left _ (List.mem_append_left _ he)
      · exact List.mem_append_right _ he
    have h0 := harc (j, h) hm
    cases h with
    | arc d =>
      have hc := hne j _ d rfl hm
      simp only at h0
      simp only [e1 d, e2 d, countAt_cellsOf, ← hu.other d hc] at h0 ⊢
      exact h0
    | weak d =>
      have hc := hne j _ d rfl hm
      simp only at h0
      simp only [e1 d, countAt_cellsOf, ← hu.other d hc] at h0 ⊢
      exact h0
    | _ => rfl

end Commonware.LawProof
