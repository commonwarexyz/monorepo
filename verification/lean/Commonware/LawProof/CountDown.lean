import Commonware.LawProof.Perm

/-!
# One step down of a record count (K)

`Owner::drop_unless_unique` (owner.rs) takes one from the count of a record with `fetch_sub`
when the count reads above 1. The reference that the step gives up is a ghost `token` at the
end of the list (`Perm.inv_perm` moves it there), and another handle keeps the record. This is
`CountStep.inv_count_up` read backwards.

```text
 before                               fetch_sub on cell k             after
 Inv over l ++ [token word], a        k: u + 1 -> u, no other cell    Inv over l
 member of l has the same word
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

section Token

variable {D' : Decoders} {w : World} {l : List H}

/-- `Rep` of an `IoBuf` over a record lets a token of that record see its count. -/
theorem repBuf_count {p : Ptr} {n : Nat} {word : Ptr} {r : Nat} {rec : RecordV}
    (h : repBuf D' w p n word = true) (hrec : recordAt D' w word = some (r, rec)) :
    (countAt w rec.refs).any countOk = true := by
  obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
  unfold repBuf repBufCore at h
  rw [hrec] at h
  rcases rec with ⟨refs, st⟩
  cases hc : (countAt w refs).any countOk
  · exfalso
    cases st <;> simp [hc] at h
  · rfl

/-- An `IoBuf` over a record at the end of the list gives its reference to a token, while a
member `z` of `l` has the same word: `Inv` still holds. -/
theorem inv_buf_token {z : H} {p : Ptr} {n : Nat} {c : Atomic Ptr} {word : Ptr} {r : Nat}
    {rec : RecordV} (hinv : Inv D' w (l ++ [.buf p n c]) = true)
    (hcw : cellAs (T := Ptr) w c.id = some word) (hrec : recordAt D' w word = some (r, rec))
    (hz : z ∈ l) (hzw : wordOf w z = some word) :
    Inv D' w (l ++ [.token word]) = true := by
  obtain ⟨hrep, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
  have hxw : wordOf w (H.buf p n c) = some (.into r b0 s0 0) := hcw
  have hxz : wordOf w (H.buf p n c) = wordOf w z := by rw [hxw, hzw]
  have htz : wordOf w (H.token (.into r b0 s0 0)) = wordOf w z := by rw [hzw]; rfl
  have hxb : ∀ b, H.buf p n c ≠ .bytes b := fun _ h => nomatch h
  have htb : ∀ b, H.token (.into r b0 s0 0) ≠ .bytes b := fun _ h => nomatch h
  have eall : allBytes D' w (l ++ [H.token (.into r b0 s0 0)]) =
      allBytes D' w (l ++ [H.buf p n c]) := by
    rw [allBytes_dup hz htz htb, allBytes_dup hz hxz hxb]
  have esh : ownerShares D' w (l ++ [H.token (.into r b0 s0 0)]) =
      ownerShares D' w (l ++ [H.buf p n c]) := by
    rw [ownerShares_dup hz htz htb, ownerShares_dup hz hxz hxb]
  have ewords : (l ++ [H.token (.into r b0 s0 0)]).filterMap (wordOf w) =
      (l ++ [H.buf p n c]).filterMap (wordOf w) := by
    simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, hxw]
    rfl
  have etok : ∀ r0, tokens D' w (l ++ [H.token (.into r b0 s0 0)]) r0 =
      tokens D' w (l ++ [H.buf p n c]) r0 := by
    intro r0
    unfold tokens
    rw [esh]
    have htw : wordOf w (H.token (.into r b0 s0 0)) = some (.into r b0 s0 0) := rfl
    simp only [List.filter_append, List.filter_cons, List.filter_nil, hxw, htw,
      List.length_append]
    by_cases hc : (recordId (some (Ptr.into r b0 s0 0)) == some r0) = true <;>
      simp only [hc, ite_true, ite_false, Bool.false_eq_true, List.length_cons, List.length_nil]
  have hrep' : ∀ h ∈ l ++ [H.token (.into r b0 s0 0)], repH D' w h = true := by
    intro h hh
    rcases List.mem_append.mp hh with hh | hh
    · exact hrep h (List.mem_append_left _ hh)
    · rw [List.mem_singleton] at hh
      subst hh
      have hx := hrep (H.buf p n c) (List.mem_append_right _ (List.mem_singleton_self _))
      have hst := storageOk_of_repH hx hxw hrec
      simp only [repH, hcw, Option.any_some] at hx
      simp only [repH, hrec, Bool.and_eq_true]
      exact ⟨repBuf_count hx hrec, hst⟩
  have hco' : countsOk D' w (l ++ [H.token (.into r b0 s0 0)]) = true := by
    unfold countsOk at hco ⊢
    rw [ewords, esh]
    simp only [etok]
    exact hco
  have hsh' : sharesOk D' w (l ++ [H.token (.into r b0 s0 0)]) = true := by
    unfold sharesOk at hsh ⊢
    rw [eall]
    exact hsh
  have hdis' : disjoint D' w (l ++ [H.token (.into r b0 s0 0)]) = true := by
    rw [disjoint_pairwise] at hdis ⊢
    rw [List.pairwise_append] at hdis ⊢
    obtain ⟨hl, -, hlx⟩ := hdis
    refine ⟨hl, List.pairwise_singleton _ _, fun a ha b hb => ?_⟩
    rw [List.mem_singleton] at hb
    subst hb
    have hax := hlx a ha _ (List.mem_singleton_self _)
    refine ⟨fun a' hs hm => hax.1 a' hs (viewAllocs_token hxw hxb hm), fun a' hs => ?_⟩
    rw [soleAlloc_token] at hs
    cases hs
  have hsepl : Separate D' w l = true := by
    have h0 := separate_remove_of (l1 := l) (l2 := []) hsep
      (by rw [List.append_nil, allBytes_dup hz hxz hxb])
      (fun e he => by rw [records_dup hz hxz hxb]; rwa [List.append_nil] at he)
      (fun k hk => by rw [countCells_dup hz hxz hxb]; rwa [List.append_nil] at hk)
    rwa [List.append_nil] at h0
  have hsep' : Separate D' w (l ++ [H.token (.into r b0 s0 0)]) = true := by
    rw [separate_token hz hzw rfl]; exact hsepl
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  exact ⟨⟨⟨⟨hrep', hco'⟩, hsh'⟩, hdis'⟩, hsep'⟩

end Token

section Down

variable {D' : Decoders} {w w' : World} {l : List H}

/-- (K) `fetch_sub(1)` on the count of a record that a token at the end of `l ++ [token]`
holds, while a member `z` of `l` (no `IoBufMut`) has the same word: `Inv` holds over `l`.
The step is `CountUp` from the world after to the world before. -/
theorem inv_count_down {z : H} {word : Ptr} {r : Nat} {rec : RecordV} {u : Nat}
    (hinv : Inv D' w (l ++ [.token word]) = true) (hu : CountUp w' w rec.refs.id u)
    (hz : z ∈ l) (hzw : wordOf w z = some word) (hzm : ∀ p n cap wd, z ≠ .bufMut p n cap wd)
    (hrec : recordAt D' w word = some (r, rec)) :
    Inv D' w' l = true := by
  obtain ⟨hrep, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have ha : ∀ a, allocOf w' a = allocOf w a := fun a => (hu.alloc a).symm
  have hw : ∀ h, wordOf w' h = wordOf w h := fun h => (hu.word h).symm
  have hwl : ∀ h ∈ l, wordOf w' h = wordOf w h := fun h _ => hw h
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
  subst hword
  have hzb : ∀ b, z ≠ .bytes b := fun b he => by rw [he] at hzw; simp [wordOf] at hzw
  have ht : wordOf w (.token (.into r b0 s0 0)) = wordOf w z := by rw [hzw]; rfl
  have htb : ∀ b, H.token (.into r b0 s0 0) ≠ .bytes b := fun _ h => nomatch h
  have hsepl : Separate D' w l = true := by
    rw [← separate_token hz hzw rfl]; exact hsep
  have hwords : Ptr.into r b0 s0 0 ∈ l.filterMap (wordOf w) :=
    List.mem_filterMap.mpr ⟨z, hz, hzw⟩
  have hwords' :
      Ptr.into r b0 s0 0 ∈ (l ++ [H.token (.into r b0 s0 0)]).filterMap (wordOf w) := by
    rw [List.filterMap_append]; exact List.mem_append_left _ hwords
  have hrr : (r, rec) ∈ records D' w l := mem_records (List.mem_append_left _ hwords) hrec
  have hrr' : (r, rec) ∈ records D' w (l ++ [.token (.into r b0 s0 0)]) :=
    mem_records (List.mem_append_left _ hwords') hrec
  have hold : countAt w' rec.refs = some u := (countAt_id rfl).trans hu.old
  have hnew : countAt w rec.refs = some (u + 1) := (countAt_id rfl).trans hu.new
  have hv : u + 1 = tokens D' w l r + 1 := by
    have e := countsOk_word hco hwords' hrec
    rw [hnew, tokens_token hz hzw] at e
    simp only [recordId, if_pos rfl] at e
    exact Option.some.inj e
  have hu1 : 1 ≤ u := by
    have : 0 < (l.filter fun h => recordId (wordOf w h) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨z, hz, by simp [hzw, recordId]⟩
    unfold tokens at hv
    omega
  have hmax : u + 1 ≤ maxRefcount + 1 := by
    have h1 := hrep (.token (.into r b0 s0 0)) (List.mem_append_right _ (List.mem_singleton_self _))
    simp only [repH, hrec, hnew, Option.any_some, countOk, Bool.and_eq_true,
      decide_eq_true_eq] at h1
    exact h1.1.2

  -- the three ways Rep reads a count agree
  have hok : ∀ c, (countAt w' c).any countOk = (countAt w c).any countOk := by
    intro c
    by_cases hc : c.id = rec.refs.id
    · rw [countAt_id (v := w') hc, countAt_id (v := w) hc, ← countAt_id (c := rec.refs) rfl,
        ← countAt_id (v := w) (c := rec.refs) rfl, hold, hnew]
      have e1 : countOk u = true := by
        simp only [countOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      have e2 : countOk (u + 1) = true := by
        simp only [countOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      rw [Option.any_some, Option.any_some, e1, e2]
    · rw [hu.other c hc]
  have hshr : ∀ c, (countAt w' c).any shareCountOk = (countAt w c).any shareCountOk := by
    intro c
    by_cases hc : c.id = rec.refs.id
    · rw [countAt_id (v := w') hc, countAt_id (v := w) hc, ← countAt_id (c := rec.refs) rfl,
        ← countAt_id (v := w) (c := rec.refs) rfl, hold, hnew]
      simp only [maxRefcount] at hmax
      have e1 : shareCountOk u = true := by
        simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      have e2 : shareCountOk (u + 1) = true := by
        simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      rw [Option.any_some, Option.any_some, e1, e2]
    · rw [hu.other c hc]
  have hone : ∀ h ∈ l, ∀ p n cap wd, h = .bufMut p n cap wd → ∀ r' rec',
      recordAt D' w wd = some (r', rec') →
        (countAt w' rec'.refs == some 1) = (countAt w rec'.refs == some 1) := by
    intro h hh p n cap wd hhe r' rec' hr'
    by_cases hc : rec'.refs.id = rec.refs.id
    · have hwd : wd ∈ l.filterMap (wordOf w) :=
        List.mem_filterMap.mpr ⟨h, hh, by rw [hhe]; rfl⟩
      have hrr2 : (r', rec') ∈ records D' w l := mem_records (List.mem_append_left _ hwd) hr'
      have her : r' = r := record_of_count hsepl hrr2 hrr hc
      subst her
      obtain ⟨i, hi⟩ := List.mem_iff_getElem?.mp hz
      obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hh
      have hij : i ≠ j := fun e => by
        subst e
        rw [hi, hhe] at hj
        exact hzm p n cap wd (Option.some.inj hj)
      obtain ⟨⟨b1, s1, hwd1⟩, -, -⟩ := recordAt_spec hr'
      have h2 : 2 ≤ u := by
        have := two_le_length_filter (p := fun h => recordId (wordOf w h) == some r') hi hj hij
          (by simp [hzw, recordId]) (by rw [hhe, hwd1]; simp [wordOf, recordId])
        unfold tokens at hv
        omega
      rw [countAt_id (v := w') hc, countAt_id (v := w) hc, ← countAt_id (c := rec.refs) rfl,
        ← countAt_id (v := w) (c := rec.refs) rfl, hold, hnew]
      have e1 : (some u == some 1) = false := by
        rw [beq_eq_false_iff_ne, ne_eq, Option.some.injEq]; omega
      have e2 : (some (u + 1) == some 1) = false := by
        rw [beq_eq_false_iff_ne, ne_eq, Option.some.injEq]; omega
      rw [e1, e2]
    · rw [hu.other _ hc]

  -- Rep of every handle
  have hrep' : ∀ h ∈ l, repH D' w' h = true := fun h hh =>
    repH_reads (Nat.le_of_eq hu.len) ha hok hshr (hw h)
      (fun p n cap wd he r' rec' hr' => hone h hh p n cap wd he r' rec' hr')
      (hrep h (List.mem_append_left _ hh))

  -- every record counts its tokens: one fewer for r
  have hco' : countsOk D' w' l = true := by
    unfold countsOk
    rw [List.all_eq_true]
    intro word0 hw0
    rw [words_shape hwl, ownerShares_shape ha hwl] at hw0
    have hw0' : word0 ∈ (l ++ [H.token (.into r b0 s0 0)]).filterMap (wordOf w) ++
        (ownerShares D' w (l ++ [.token (.into r b0 s0 0)])).map (·.2) := by
      rw [ownerShares_dup hz ht htb, List.filterMap_append]
      rcases List.mem_append.mp hw0 with h | h
      · exact List.mem_append_left _ (List.mem_append_left _ h)
      · exact List.mem_append_right _ h
    have hchk := (List.all_eq_true.mp hco) word0 hw0'
    rw [recordAt_shape ha]
    revert hchk
    rcases h0 : recordAt D' w word0 with _ | ⟨r0', rec0⟩
    · cases recordId (some word0) <;> simp
    · obtain ⟨⟨b1, s1, hw1⟩, -, -⟩ := recordAt_spec h0
      subst hw1
      simp only [recordId]
      rw [tokens_shape ha hwl, tokens_token hz hzw]
      intro hchk
      by_cases her : r0' = r
      · subst her
        have he := recordAt_same h0 hrec
        subst he
        rw [hold]
        rw [hnew, beq_iff_eq, Option.some.injEq] at hchk
        simp only [recordId, if_pos rfl] at hchk
        simp only [beq_iff_eq, Option.some.injEq]
        omega
      · have hc : rec0.refs.id ≠ rec.refs.id := fun e =>
          her (record_of_count hsep (mem_records hw0' h0) hrr' e)
        rw [← hu.other _ hc]
        have hne : ¬ (some r = some r0') := fun e => her (Option.some.inj e).symm
        simp only [recordId, if_neg hne, Nat.add_zero] at hchk
        exact hchk

  -- every share counts its Bytes: no share counts in cell k
  have hsh' : sharesOk D' w' l = true := by
    unfold sharesOk at hsh ⊢
    rw [allBytes_shape ha hwl]
    rw [allBytes_dup hz ht htb] at hsh
    rw [List.all_eq_true] at hsh ⊢
    intro b hb
    have hcb := hsh b hb
    revert hcb
    cases hk : b.kind.count? with
    | none => exact id
    | some c =>
      simp only []
      rw [← hu.other c (share_ne_record hsepl hrr hb hk)]
      exact id
  have hdis' : disjoint D' w' l = true := by
    rw [disjoint_shape ha hwl]
    rw [disjoint_pairwise] at hdis ⊢
    exact List.Pairwise.sublist (List.sublist_append_left _ _) hdis
  have hsep' : Separate D' w' l = true := by
    rw [separate_shape ha hwl]; exact hsepl
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  exact ⟨⟨⟨⟨hrep', hco'⟩, hsh'⟩, hdis'⟩, hsep'⟩

/-- (K) The drop of a shared `IoBuf` at the end of the list: a member `z` of `l` (no
`IoBufMut`) keeps the record with the same word, and `fetch_sub` takes the count from
`u + 1` to `u`. `Inv` holds over `l`. -/
theorem inv_drop_shared {z : H} {p : Ptr} {n : Nat} {c : Atomic Ptr} {word : Ptr} {r : Nat}
    {rec : RecordV} {u : Nat} (hinv : Inv D' w (l ++ [.buf p n c]) = true)
    (hcw : cellAs (T := Ptr) w c.id = some word) (hrec : recordAt D' w word = some (r, rec))
    (hz : z ∈ l) (hzw : wordOf w z = some word) (hzm : ∀ p n cap wd, z ≠ .bufMut p n cap wd)
    (hu : CountUp w' w rec.refs.id u) : Inv D' w' l = true :=
  inv_count_down (inv_buf_token hinv hcw hrec hz hzw) hu hz hzw hzm hrec

end Down

end Commonware.LawProof
