import Commonware.LawProof.LiveDown
import Commonware.LawProof.Perm

/-!
# A reference past the limit becomes a held token

`Live` lowers each count cell by the references taken past the limit (`Ghost.over`). When the
last held reference of a record goes while such references remain, the generated drop only
lowers the raw count. The ghost then trades one reference past the limit for a held token of
the task that took it (`live_trade`), so a held twin with the same word exists and the count
step down of `live_count_down` applies.

```text
 count cell k     raw u   over lowers m   lowered u - m = tokens
 before trade     u       m               t       (t held tokens)
 after trade      u       m - 1           t + 1   (one more held token, one less over)
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

section Trade

variable {D' : Decoders}

theorem overIn_perm {w0 : World} {over over' : List (Nat × H)} (h : over.Perm over') (c : Nat) :
    overIn D' w0 over c = overIn D' w0 over' c := by
  unfold overIn
  exact (h.filter _).length_eq

/-- Erasing one reference past the limit that lowers `k` lowers `k` once less. -/
theorem overIn_erase {w0 : World} {over : List (Nat × H)} {o : Nat × H} (ho : o ∈ over)
    {k : Nat} (hk : overCell D' w0 o.2 = some k) (c : Nat) :
    overIn D' w0 over c = (if k = c then 1 else 0) + overIn D' w0 (over.erase o) c := by
  rw [overIn_perm (List.perm_cons_erase ho) c]
  unfold overIn
  rw [List.filter_cons, hk]
  by_cases h : k = c
  · subst h
    simp only [beq_self_eq_true, ↓reduceIte, List.length_cons]
    omega
  · have hne : (some k == some c) = false := by simp [h]
    simp only [hne, Bool.false_eq_true, ↓reduceIte, h, Nat.zero_add]

/-- Taking one reference past the limit back raises its count cell by one in the lowered
world, when the lowered count is positive. -/
theorem countUp_trade {w : World} {over : List (Nat × H)} {o : Nat × H} (ho : o ∈ over)
    {k : Nat} (hk : overCell D' (cellsOf w) o.2 = some k) {v : Nat}
    (hold : countAt (cellsLess D' (cellsOf w) over) ⟨k⟩ = some v) (hpos : 1 ≤ v) :
    CountUp (cellsLess D' (cellsOf w) over) (cellsLess D' (cellsOf w) (over.erase o)) k v := by
  have hin := overIn_erase (D' := D') (w0 := cellsOf w) ho hk
  rw [countAt_cellsLess] at hold
  dsimp only at hold
  obtain ⟨u, hu, huv⟩ := Option.map_eq_some_iff.mp hold
  have hk1 := hin k
  simp only [↓reduceIte] at hk1
  refine ⟨fun a => ?_, fun a => ?_, ?_, fun c hc => ?_, ?_, ?_⟩
  · rw [allocOf_cellsLess, allocOf_cellsLess]
  · rw [cellAs_ptr_cellsLess, cellAs_ptr_cellsLess]
  · exact ((foldl_lowerCount D' (cellsOf w) (over.erase o) (cellsOf w)).2).trans
      ((foldl_lowerCount D' (cellsOf w) over (cellsOf w)).2).symm
  · have hkc : ¬ k = c.id := fun h => hc h.symm
    rw [countAt_cellsLess, countAt_cellsLess, hin c.id]
    simp only [hkc, ↓reduceIte, Nat.zero_add]
  · rw [countAt_cellsLess, hu]
    exact congrArg some huv
  · rw [countAt_cellsLess, hu]
    show some (u - overIn D' (cellsOf w) (over.erase o) k) = some (v + 1)
    exact congrArg some (by omega)

end Trade

/-- (K) A reference past the limit to the record of a held handle `x` (no `IoBufMut`) becomes a
held token of the task that took it. Only the ghost moves: the world is the same. Premise: the
record has at most `isize::MAX` tokens. -/
theorem live_trade {w : World} {g : Ghost} {i : Nat} {x : H} {word : Ptr} {r : Nat}
    {rec : RecordV} {o : Nat × H} (hl : Live D (w, g)) (hx : (i, x) ∈ g.held)
    (hxw : wordOf w x = some word) (hxm : ∀ p n cap wd, x ≠ .bufMut p n cap wd)
    (hrec : recordAt D w word = some (r, rec)) (ho : o ∈ g.over)
    (hoc : overCell D (cellsOf w) o.2 = some rec.refs.id)
    (hv : tokens D (cellsLess D (cellsOf w) g.over) g.handles r ≤ isizeMax) :
    Live D (w, ⟨g.held ++ [(o.1, .token word)], g.over.erase o⟩) := by
  obtain ⟨hinv, harc, hok⟩ := hl
  change Rep.Inv D (cellsLess D (cellsOf w) g.over) g.handles = true at hinv
  change arcsOk D (cellsOf w) g = true at harc
  have haW : ∀ a, allocOf (cellsLess D (cellsOf w) g.over) a = allocOf w a :=
    allocOf_cellsLess D w g.over
  have hwW : ∀ h, wordOf (cellsLess D (cellsOf w) g.over) h = wordOf w h := fun h => by
    cases h <;> simp only [wordOf, cellAs_ptr_cellsLess]
  have hxl : x ∈ g.handles := List.mem_map.mpr ⟨(i, x), hx, rfl⟩
  have hxw' : wordOf (cellsLess D (cellsOf w) g.over) x = some word := (hwW x).trans hxw
  have hrec' : recordAt D (cellsLess D (cellsOf w) g.over) word = some (r, rec) := by
    rw [recordAt_shape haW]; exact hrec
  obtain ⟨-, hco, -, -, -⟩ := inv_parts hinv
  have hwords : word ∈ g.handles.filterMap (wordOf (cellsLess D (cellsOf w) g.over)) :=
    List.mem_filterMap.mpr ⟨x, hxl, hxw'⟩
  have hcnt := countsOk_word hco hwords hrec'
  have hpos : 1 ≤ tokens D (cellsLess D (cellsOf w) g.over) g.handles r := by
    unfold tokens
    obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
    have : 0 < (g.handles.filter fun h =>
        recordId (wordOf (cellsLess D (cellsOf w) g.over) h) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨x, hxl, by simp [hxw', hw0, recordId]⟩
    omega
  have hu := countUp_trade (D' := D) (w := w) ho hoc
    ((countAt_id (c := rec.refs) rfl).symm.trans hcnt) hpos
  have hinv' := inv_count_up hinv hu hxl hxw' hxm hrec' (by simp only [maxRefcount]; omega)
  have hh : (⟨g.held ++ [(o.1, .token word)], g.over.erase o⟩ : Ghost).handles =
      g.handles ++ [.token word] := by
    simp [Ghost.handles]
  have hr1 : ∀ c, arcRefs (g.held ++ [(o.1, .token word)] ++ g.over.erase o) c =
      arcRefs (g.held ++ g.over) c := fun c => by
    have hop : (o.2 == H.arc c) = false := by
      obtain ⟨j, y⟩ := o
      cases y with
      | arc c' => cases hoc
      | _ => simp
    have hpe := ((List.perm_cons_erase ho).filter (fun e : Nat × H => e.2 == H.arc c)).length_eq
    rw [List.filter_cons, hop] at hpe
    have htk : ((o.1, H.token word).2 == H.arc c) = false := by simp
    unfold arcRefs
    simp only [List.filter_append, List.length_append, List.filter_cons, htk, List.filter_nil]
    simp only [Bool.false_eq_true, ↓reduceIte, List.length_nil, Nat.add_zero] at hpe ⊢
    omega
  have hr2 : ∀ c, arcRefs (g.held ++ [(o.1, .token word)]) c = arcRefs g.held c :=
    fun c => arcRefs_token _ _ rfl c
  refine ⟨?_, ?_, ?_⟩
  · show Rep.Inv D (cellsLess D (cellsOf w) (g.over.erase o))
      ((g.held ++ [((o.1, H.token word) : Nat × H)]).map (·.2)) = true
    rw [List.map_append]
    exact hinv'
  · unfold arcsOk at harc ⊢
    rw [Bool.and_eq_true, List.all_eq_true] at harc ⊢
    refine ⟨fun e he => ?_, ?_⟩
    · have he' : e ∈ g.held ++ g.over ∨ e = (o.1, .token word) := by
        simp only [List.mem_append, List.mem_singleton] at he ⊢
        rcases he with (he | he) | he
        · exact .inl (.inl he)
        · exact .inr he
        · exact .inl (.inr (List.mem_of_mem_erase he))
      rcases he' with he' | rfl
      · have h0 := harc.1 e he'
        rcases e with ⟨j, y⟩
        cases y with
        | arc c => simp only [hr1, hr2] at h0 ⊢; exact h0
        | weak c => simp only [hr1] at h0 ⊢; exact h0
        | _ => rfl
      · rfl
    · refine overApart_mono harc.2 (fun e he => List.mem_of_mem_erase he)
        (fun e he => overStays_same ((overApart_iff.mp harc.2).2 e (List.mem_of_mem_erase he)))
        (Nat.le_refl _) (fun y hy => .inl ?_)
      rw [hh, heldClaims_append, List.mem_append] at hy
      rcases hy with hy | hy
      · exact hy
      · rw [heldClaims_cons, claimsH_token (w := cellsOf w) hrec] at hy
        rcases List.mem_append.mp hy with hy | hy
        · exact mem_heldClaims.mpr
            ⟨x, hxl, recordClaims_sub_of_word (w := cellsOf w) hxw hrec hxm hy⟩
        · simp [heldClaims] at hy
  · exact ⟨((List.erase_sublist).map _).nodup hok.1,
      fun e he => hok.2 e (List.mem_of_mem_erase he)⟩

/-- A count cell that the references past the limit lower is lowered by one of them. -/
theorem exists_over_of_pos {D' : Decoders} {w0 : World} {over : List (Nat × H)} {k : Nat}
    (h : 0 < overIn D' w0 over k) : ∃ o ∈ over, overCell D' w0 o.2 = some k := by
  unfold overIn at h
  obtain ⟨o, ho⟩ := List.exists_mem_of_length_pos h
  obtain ⟨hm, he⟩ := List.mem_filter.mp ho
  exact ⟨o, hm, by simpa using he⟩

/-- (K) The drop of a held `IoBuf` whose record count also holds a reference past the limit:
trade that reference for a held token, then step the count down. The counting layer holds after
`fetch_sub` without the dropped handle and with the token of the task that took the reference.
Premise: the record has at most `isize::MAX` tokens. -/
theorem live_release_over {w w' : World} {g : Ghost} {rest : List (Nat × H)} {i : Nat}
    {p : Ptr} {n : Nat} {c : Atomic Ptr} {word : Ptr} {r : Nat} {rec : RecordV} {u : Nat}
    {o : Nat × H} (hl : Live D (w, g)) (hg : g.held = rest ++ [(i, .buf p n c)])
    (hcw : cellAs (T := Ptr) w c.id = some word) (hrec : recordAt D w word = some (r, rec))
    (ho : o ∈ g.over) (hoc : overCell D (cellsOf w) o.2 = some rec.refs.id)
    (hv : tokens D (cellsLess D (cellsOf w) g.over) g.handles r ≤ isizeMax)
    (hu : CountUp w' w rec.refs.id u) :
    Live D (w', ⟨rest ++ [(o.1, .token word)], g.over.erase o⟩) := by
  have hx : (i, H.buf p n c) ∈ g.held := by
    rw [hg]; exact List.mem_append_right _ (List.mem_singleton_self _)
  have hxm : ∀ p' n' cap wd, H.buf p n c ≠ .bufMut p' n' cap wd := fun _ _ _ _ h => nomatch h
  have h1 : Live D (w, ⟨g.held ++ [(o.1, H.token word)], g.over.erase o⟩) :=
    live_trade (x := H.buf p n c) hl hx hcw hxm hrec ho hoc hv
  have hp : (g.held ++ [(o.1, H.token word)]).Perm
      ((rest ++ [(o.1, H.token word)]) ++ [(i, H.buf p n c)]) := by
    rw [hg, List.append_assoc, List.append_assoc]
    exact List.Perm.append_left rest List.perm_append_comm
  have h2 := live_perm (g := ⟨g.held ++ [(o.1, H.token word)], g.over.erase o⟩)
    (held' := (rest ++ [(o.1, H.token word)]) ++ [(i, H.buf p n c)]) h1 hp
  have hz : H.token word ∈ (rest ++ [(o.1, H.token word)]).map (·.2) :=
    List.mem_map.mpr ⟨(o.1, .token word), List.mem_append_right _ (List.mem_singleton_self _), rfl⟩
  have hzm : ∀ p' n' cap wd, H.token word ≠ .bufMut p' n' cap wd := fun _ _ _ _ h => nomatch h
  exact live_count_down
    (g := ⟨(rest ++ [(o.1, H.token word)]) ++ [(i, H.buf p n c)],
      (⟨g.held ++ [(o.1, H.token word)], g.over.erase o⟩ : Ghost).over⟩)
    (rest := rest ++ [(o.1, H.token word)]) (z := H.token word) h2 rfl hcw hrec hz rfl hzm hu

end Commonware.LawProof
