import Commonware.LawProof.ExternalRelease

/-!
# The last share of a `from_owner` `Bytes` over a record word

`Bytes::drop` of the last share of a `from_owner` `Bytes` takes its count to 0, then the owner's
destructor releases the owner's view: under a native record word, `drop_unless_unique` steps the
record's count down, or frees the block and the record at count 1. The counting layer follows a
token: the held `Bytes` becomes a held token of the owner word (`live_bytes_token`), its count
cell then reaches no handle, and the token's release is the release of an `IoBuf`'s reference.

```text
 step                               ghost of task i                     lemma
 the Bytes, sole holder of count c  held = H1 ++ (i, bytes bs) :: H2
 (no step)                          held = H1 ++ (i, token word) :: H2   live_bytes_token
 c := 0                             the same                            live_count_free
 count u >= 2 -> u - 1              held = H1 ++ H2 (after a trade)     live_token_down
 count 1: block and record freed    held = H1 ++ H2                     live_free
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

section TokenDown

variable {D' : Decoders} {w w' : World} {l : List H}

/-- (K) `fetch_sub(1)` on the count of a native record that a token at the end of
`l ++ [token]` holds, while another token of `l` (a handle or a share) keeps the record: `Inv`
holds over `l`. The step is `CountUp` from the world after to the world before. -/
theorem inv_token_down {word : Ptr} {r : Nat} {refs : Atomic Usize} {base : Ptr} {lay : Layout}
    {u : Nat} (hinv : Inv D' w (l ++ [.token word]) = true) (hu : CountUp w' w refs.id u)
    (hrec : recordAt D' w word = some (r, ⟨refs, .native base lay⟩))
    (h1 : 1 ≤ tokens D' w l r) :
    Inv D' w' l = true := by
  obtain ⟨hrep, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have ha : ∀ a, allocOf w' a = allocOf w a := fun a => (hu.alloc a).symm
  have hw : ∀ h, wordOf w' h = wordOf w h := fun h => (hu.word h).symm
  have hwl : ∀ h ∈ l, wordOf w' h = wordOf w h := fun h _ => hw h
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
  subst hword
  have hxb : namedOf (H.token (.into r b0 s0 0)) = none := rfl
  have hxi : innerOf D' w (H.token (.into r b0 s0 0)) = none := by
    unfold innerOf; simp [wordOf, hrec]
  have hAB : allBytes D' w (l ++ [H.token (.into r b0 s0 0)]) = allBytes D' w l := by
    have := allBytes_remove (D' := D') (w := w) (l1 := l) (l2 := []) hxb hxi
    simpa using this.symm
  have hOS : ownerShares D' w (l ++ [H.token (.into r b0 s0 0)]) = ownerShares D' w l := by
    have := ownerShares_remove (D' := D') (w := w) (l1 := l) (l2 := []) hxb hxi
    simpa using this.symm
  have hsepl : Separate D' w l = true := by
    have := separate_remove (l1 := l) (l2 := []) hsep hxb hxi
    simpa using this
  have htok : ∀ r0, tokens D' w (l ++ [H.token (.into r b0 s0 0)]) r0 =
      tokens D' w l r0 + (if recordId (some (Ptr.into r b0 s0 0)) = some r0 then 1 else 0) := by
    intro r0
    unfold tokens
    rw [hOS, List.filter_append, List.length_append]
    by_cases h : r = r0
    · subst h; simp [wordOf, recordId]; omega
    · have h' : ¬ (some r = some r0) := fun e => h (Option.some.inj e)
      simp [wordOf, recordId, h, h']
  have hwords' :
      Ptr.into r b0 s0 0 ∈ (l ++ [H.token (.into r b0 s0 0)]).filterMap (wordOf w) := by
    rw [List.filterMap_append]
    exact List.mem_append_right _ (by simp [wordOf])
  have hrr' : (r, (⟨refs, .native base lay⟩ : RecordV)) ∈
      records D' w (l ++ [.token (.into r b0 s0 0)]) :=
    mem_records (List.mem_append_left _ hwords') hrec
  have hold : countAt w' refs = some u := (countAt_id rfl).trans hu.old
  have hnew : countAt w refs = some (u + 1) := (countAt_id rfl).trans hu.new
  have hv : u + 1 = tokens D' w l r + 1 := by
    have e := countsOk_word hco hwords' hrec
    rw [hnew, htok] at e
    simp only [recordId, if_pos rfl] at e
    exact Option.some.inj e
  have hu1 : 1 ≤ u := by omega
  have hmax : u + 1 ≤ maxRefcount + 1 := by
    have h0 := hrep (.token (.into r b0 s0 0)) (List.mem_append_right _ (List.mem_singleton_self _))
    simp only [repH, hrec, hnew, Option.any_some, countOk, Bool.and_eq_true,
      decide_eq_true_eq] at h0
    exact h0.1.2

  -- the three ways Rep reads a count agree
  have hok : ∀ c, (countAt w' c).any countOk = (countAt w c).any countOk := by
    intro c
    by_cases hc : c.id = refs.id
    · rw [countAt_id (v := w') hc, countAt_id (v := w) hc, ← countAt_id (c := refs) rfl,
        ← countAt_id (v := w) (c := refs) rfl, hold, hnew]
      have e1 : countOk u = true := by
        simp only [countOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      have e2 : countOk (u + 1) = true := by
        simp only [countOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      rw [Option.any_some, Option.any_some, e1, e2]
    · rw [hu.other c hc]
  have hshr : ∀ c, (countAt w' c).any shareCountOk = (countAt w c).any shareCountOk := by
    intro c
    by_cases hc : c.id = refs.id
    · rw [countAt_id (v := w') hc, countAt_id (v := w) hc, ← countAt_id (c := refs) rfl,
        ← countAt_id (v := w) (c := refs) rfl, hold, hnew]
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
    by_cases hc : rec'.refs.id = refs.id
    · -- An IoBufMut of the record would see count 1, but the token is a second reference.
      exfalso
      have hm := hrep h (List.mem_append_left _ hh)
      rw [hhe] at hm
      have hc1 := (repMut_count hm hr').1
      rw [countAt_id hc, ← countAt_id (c := refs) rfl, hnew] at hc1
      have hu0 : u = 0 := by have := Option.some.inj hc1; omega
      have hwd : wd ∈ (l ++ [H.token (.into r b0 s0 0)]).filterMap (wordOf w) :=
        List.mem_filterMap.mpr ⟨h, List.mem_append_left _ hh, by rw [hhe]; rfl⟩
      have hrr2 := mem_records (List.mem_append_left _ hwd) hr'
      have her : r' = r := record_of_count hsep hrr2 hrr' hc
      subst her
      obtain ⟨⟨b1, s1, hwd1⟩, -, -⟩ := recordAt_spec hr'
      have h2 : 1 ≤ tokens D' w l r' := by
        have : 0 < (l.filter fun h => recordId (wordOf w h) == some r').length :=
          List.length_filter_pos_iff.mpr ⟨h, hh, by rw [hhe, hwd1]; simp [wordOf, recordId]⟩
        unfold tokens; omega
      omega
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
      rw [hOS, List.filterMap_append]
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
      rw [tokens_shape ha hwl, htok]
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
      · have hc : rec0.refs.id ≠ refs.id := fun e =>
          her (record_of_count hsep (mem_records hw0' h0) hrr' e)
        rw [← hu.other _ hc]
        have hne : ¬ (some r = some r0') := fun e => her (Option.some.inj e).symm
        simp only [recordId, if_neg hne, Nat.add_zero] at hchk
        exact hchk

  -- every share counts its Bytes: no share counts in the record's cell
  have hsh' : sharesOk D' w' l = true := by
    unfold sharesOk at hsh ⊢
    rw [allBytes_shape ha hwl]
    rw [hAB] at hsh
    rw [List.all_eq_true] at hsh ⊢
    intro b hb
    have hcb := hsh b hb
    revert hcb
    cases hk : b.kind.count? with
    | none => exact id
    | some c =>
      simp only []
      rw [← hu.other c (share_ne_record hsep hrr' (by rw [hAB]; exact hb) hk)]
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

end TokenDown


/-! ## The held `Bytes` becomes a token of its owner word -/

section BytesToken

theorem dedup_cons_perm' {α : Type} [BEq α] [LawfulBEq α] {B : List α} {y : α} (hy : y ∉ B) :
    (dedup (y :: B)).Perm (y :: dedup B) := by
  simpa using dedup_cons_perm (A := []) (B := B) (y := y) (by simpa using hy)

/--
`Inv` after a `from_owner` `Bytes` that holds its count alone gives its place in the list to a
token of its owner word, a native record: the same world. The record keeps its tokens: the token
replaces the share.
Premises: `Inv` of the list with the `Bytes`, its owner's word names a native record, and no other
`Bytes` holds its count.
Outcomes: a statement about one world. It also gives that the counts of the new list are counts
of the old one.
-/
theorem inv_bytes_token {v : World} {l1 l2 : List H} {bs : Bytes} {tag : Nat} {val : Val}
    {c : Atomic Usize} {o : OwnerV} {r : Nat} {refs : Atomic Usize} {base : Ptr} {lay : Layout}
    (hinv : Rep.Inv D v (l1 ++ .bytes bs :: l2) = true)
    (hk : bs.kind = .owner tag val c) (ho : D.owner tag val = some o)
    (hrec : recordAt D v o.word = some (r, ⟨refs, .native base lay⟩))
    (hm1 : ∀ b ∈ allBytes D v (l1 ++ l2), ∀ c', b.kind.count? = some c' → c'.id ≠ c.id) :
    Rep.Inv D v (l1 ++ .token o.word :: l2) = true ∧
      ∀ k ∈ countCells D v (l1 ++ .token o.word :: l2),
        k ∈ countCells D v (l1 ++ .bytes bs :: l2) := by
  have hsep0 := (inv_parts hinv).2.2.2.2
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hxb : namedOf (H.token o.word) = none := rfl
  have hxi : innerOf D v (H.token o.word) = none := by
    unfold innerOf; simp [wordOf, hrec]
  have hAn : allBytes D v (l1 ++ .token o.word :: l2) = allBytes D v (l1 ++ l2) :=
    (allBytes_remove hxb hxi).symm
  have hAo : (allBytes D v (l1 ++ .bytes bs :: l2)).Perm (bs :: allBytes D v (l1 ++ l2)) :=
    allBytes_named_remove
  have hAsub : ∀ b ∈ allBytes D v (l1 ++ .token o.word :: l2),
      b ∈ allBytes D v (l1 ++ .bytes bs :: l2) := fun b hb => by
    rw [hAn] at hb; exact hAo.symm.subset (List.mem_cons_of_mem _ hb)
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec

  -- The shares: the old ones are the new ones and the share of the Bytes.
  have hOS : (ownerShares D v (l1 ++ .bytes bs :: l2)).Perm
      ((c.id, o.word) :: ownerShares D v (l1 ++ .token o.word :: l2)) := by
    unfold ownerShares
    rw [hAn]
    refine (dedup_perm (hAo.filterMap _)).trans ?_
    obtain ⟨ptr, len, kind⟩ := bs
    simp only at hk
    subst hk
    simp only [List.filterMap_cons, ho, Option.map_some]
    refine dedup_cons_perm' fun hm => ?_
    obtain ⟨b, hb, hfb⟩ := List.mem_filterMap.mp hm
    obtain ⟨ptr', len', kind'⟩ := b
    cases kind' with
    | static => cases hfb
    | heap _ _ _ => cases hfb
    | owner tag' val' c' =>
      cases ho' : D.owner tag' val' with
      | none => simp [ho'] at hfb
      | some o' =>
        simp only [ho', Option.map_some, Option.some.injEq, Prod.mk.injEq] at hfb
        exact hm1 _ hb c' rfl hfb.1
  have hOSsub : ∀ s ∈ ownerShares D v (l1 ++ .token o.word :: l2),
      s ∈ ownerShares D v (l1 ++ .bytes bs :: l2) := fun s hs =>
    hOS.symm.subset (List.mem_cons_of_mem _ hs)
  have hwo : o.word ∈ (ownerShares D v (l1 ++ .bytes bs :: l2)).map (·.2) :=
    List.mem_map.mpr ⟨_, hOS.symm.subset (List.mem_cons_self ..), rfl⟩
  have hwz : (l1 ++ .bytes bs :: l2).filterMap (wordOf v) = (l1 ++ l2).filterMap (wordOf v) := by
    have hz : wordOf v (H.bytes bs) = none := rfl
    simp [List.filterMap_append, List.filterMap_cons, hz]
  have hwords : ∀ w0 ∈ (l1 ++ .token o.word :: l2).filterMap (wordOf v) ++
      (ownerShares D v (l1 ++ .token o.word :: l2)).map (·.2),
      w0 ∈ (l1 ++ .bytes bs :: l2).filterMap (wordOf v) ++
        (ownerShares D v (l1 ++ .bytes bs :: l2)).map (·.2) := by
    intro w0 hw0
    rcases List.mem_append.mp hw0 with hw0 | hw0
    · rw [List.filterMap_append, List.filterMap_cons] at hw0
      rcases List.mem_append.mp hw0 with hw0 | hw0
      · rw [hwz]
        exact List.mem_append_left _
          (by rw [List.filterMap_append]; exact List.mem_append_left _ hw0)
      · simp only [wordOf, List.mem_cons] at hw0
        rcases hw0 with rfl | hw0
        · exact List.mem_append_right _ hwo
        · rw [hwz]
          exact List.mem_append_left _
            (by rw [List.filterMap_append]; exact List.mem_append_right _ hw0)
    · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw0
      exact List.mem_append_right _ (List.mem_map.mpr ⟨s, hOSsub s hs, rfl⟩)
  have htok : ∀ r0, tokens D v (l1 ++ .token o.word :: l2) r0 =
      tokens D v (l1 ++ .bytes bs :: l2) r0 := by
    intro r0
    unfold tokens
    rw [(hOS.filter _).length_eq]
    have ez : (recordId (wordOf v (H.bytes bs)) == some r0) = false := rfl
    simp only [List.filter_append, List.filter_cons, ez, List.length_append, List.filter_cons]
    by_cases h : recordId (some o.word) = some r0
    · simp [wordOf, h]; omega
    · simp [wordOf, h]
  have hrecs : ∀ e ∈ records D v (l1 ++ .token o.word :: l2),
      e ∈ records D v (l1 ++ .bytes bs :: l2) := by
    intro e he
    unfold records at he ⊢
    rw [mem_dedup, List.mem_filterMap] at he ⊢
    obtain ⟨w0, hw0, he0⟩ := he
    exact ⟨w0, hwords w0 hw0, he0⟩
  have hcc : ∀ k ∈ countCells D v (l1 ++ .token o.word :: l2),
      k ∈ countCells D v (l1 ++ .bytes bs :: l2) := by
    intro k hk'
    unfold countCells at hk' ⊢
    rcases List.mem_append.mp hk' with hk' | hk'
    · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hk'
      exact List.mem_append_left _ (List.mem_map.mpr ⟨e, hrecs e he, rfl⟩)
    · obtain ⟨b, hb, hbk⟩ := List.mem_filterMap.mp hk'
      exact List.mem_append_right _ (List.mem_filterMap.mpr ⟨b, hAsub b hb, hbk⟩)
  refine ⟨?_, hcc⟩

  -- The token is valid: the owner's view lies in the record's block.
  have hrb : repBytes D v bs = true := hreps _ (List.mem_append_right _ (List.mem_cons_self ..))
  have htk : repH D v (.token o.word) = true := by
    obtain ⟨ptr, len, kind⟩ := bs
    simp only at hk
    subst hk
    unfold repBytes at hrb
    simp only [Bool.and_eq_true, ho] at hrb
    obtain ⟨-, -, ⟨⟨hcore, -⟩, -⟩⟩ := hrb
    unfold repBufCore at hcore
    rw [hword] at hcore
    simp only [Bool.and_eq_true] at hcore
    obtain ⟨-, hcore⟩ := hcore
    rw [← hword, hrec] at hcore
    simp only [Bool.and_eq_true] at hcore
    obtain ⟨hcnt, hnv⟩ := hcore
    simp only [repH, hrec, Bool.and_eq_true]
    refine ⟨hcnt, ?_⟩
    unfold nativeView at hnv
    unfold storageOk
    split at hnv
    · simp only [Bool.and_eq_true] at hnv
      obtain ⟨⟨⟨⟨⟨⟨⟨hhb, hsl⟩, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hnv
      simp only [Bool.and_eq_true]
      exact ⟨hhb, hsl⟩
    · cases hnv

  -- The parts of Inv.
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩
  · rcases List.mem_append.mp hy with hy | hy
    · exact hreps y (List.mem_append_left _ hy)
    rcases List.mem_cons.mp hy with rfl | hy
    · exact htk
    · exact hreps y (List.mem_append_right _ (List.mem_cons_of_mem _ hy))
  · unfold countsOk at hco ⊢
    rw [List.all_eq_true] at hco ⊢
    intro w0 hw0
    have h0 := hco w0 (hwords w0 hw0)
    revert h0
    cases recordId (some w0) with
    | none => intro _; rfl
    | some r0 =>
      cases recordAt D v w0 with
      | none => intro h0; cases h0
      | some q =>
        intro h0
        simp only [beq_iff_eq] at h0 ⊢
        rw [htok r0]
        exact h0
  · unfold sharesOk at hsh ⊢
    rw [List.all_eq_true] at hsh ⊢
    intro b hb
    have h0 := hsh b (hAsub b hb)
    rw [hAn] at hb
    revert h0
    cases hbk : b.kind.count? with
    | none => intro _; rfl
    | some c' =>
      simp only [beq_iff_eq]
      intro h0
      rw [h0, hAn, (hAo.filter _).length_eq, List.filter_cons]
      have hne : c'.id ≠ c.id := hm1 b hb c' hbk
      have : (bs.kind.count?.map (·.id) == some c'.id) = false := by
        rw [hk]; simp [Kind.count?, Ne.symm hne]
      simp [this]
  · rw [disjoint_pairwise] at hdis ⊢
    rw [List.pairwise_append, List.pairwise_cons] at hdis ⊢
    obtain ⟨hp1, ⟨hxl2, hp2⟩, hcross⟩ := hdis
    have hts : ∀ a, soleAlloc v (H.token o.word) = some a → False := fun a h => by cases h
    have htv : ∀ a, a ∉ viewAllocs D v (H.token o.word) := fun a hm => by
      have hab : allBytes D v [H.token o.word] = [] := by
        rw [allBytes_eq, innerBytes_eq]; simp [namedOf, hxi, dedup]
      unfold viewAllocs at hm
      rw [hab] at hm
      simp [viewAlloc] at hm
    refine ⟨hp1, ⟨fun y _ => ⟨fun a ha => (hts a ha).elim, fun a _ hm => htv a hm⟩, hp2⟩,
      fun a ha b hb => ?_⟩
    rcases List.mem_cons.mp hb with rfl | hb
    · exact ⟨fun c' _ hm => htv c' hm, fun c' hc' => (hts c' hc').elim⟩
    · exact hcross a ha b (List.mem_cons_of_mem _ hb)
  · obtain ⟨hnd, -⟩ := separate_parts hsep0
    have hsep1 := hsep0
    rw [separate_eq] at hsep1
    simp only [Bool.and_eq_true] at hsep1
    obtain ⟨⟨⟨⟨⟨-, -⟩, hatd⟩, -⟩, hownd⟩, -⟩ := hsep1
    have hatn := allDistinct_nodup hatd
    have hown := allDistinct_nodup hownd
    have hdb : (l1 ++ .token o.word :: l2).filterMap (descBlock v) =
        (l1 ++ .bytes bs :: l2).filterMap (descBlock v) := by
      simp [List.filterMap_append, descBlock, wordOf, hword, isDesc]
    obtain ⟨hbn, hbl⟩ := blocks_sub (D' := D) (v := v) (v' := v)
      (l := l1 ++ .bytes bs :: l2) (l' := l1 ++ .token o.word :: l2)
      (by rw [hdb]; exact List.Sublist.refl _)
      (fun e he => by
        unfold ownerViews at he ⊢
        rw [mem_dedup, List.mem_filterMap] at he ⊢
        obtain ⟨b, hb, hbe⟩ := he
        exact ⟨b, hAsub b hb, hbe⟩)
      hrecs hAsub hnd
    have hoc : ownerCells (l1 ++ .token o.word :: l2) = ownerCells (l1 ++ .bytes bs :: l2) := by
      simp [ownerCells, List.filterMap_append]
    have hz1 : arcCell (H.token o.word) = none := rfl
    have hz2 : arcCell (H.bytes bs) = none := rfl
    have hac : arcCells (l1 ++ .token o.word :: l2) = arcCells (l1 ++ .bytes bs :: l2) := by
      simp [arcCells, List.filterMap_append, List.filterMap_cons, hz1, hz2]
    have hso : sepOwned (l1 ++ .token o.word :: l2) = sepOwned (l1 ++ .bytes bs :: l2) := by
      simp [sepOwned, List.filterMap_append]
    have hocn : (ownerCells (l1 ++ .bytes bs :: l2)).Nodup := by
      unfold sepAtomics at hatn
      exact (List.nodup_append.mp (List.nodup_append.mp hatn).1).1
    refine separate_of_sub hsep0 hbn hbl hcc (by rw [hoc]; exact hocn)
      (fun c' hc' => by rw [hoc] at hc'; exact hc') (fun c' hc' => by rw [hac] at hc'; exact hc')
      hrecs ?_ (by rw [hso]; exact hown) (fun c' hc' => by rw [hso] at hc'; exact hc')
    intro c' hc'
    left
    refine List.mem_append_left _ (List.mem_append_right _ ?_)
    obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc'
    refine List.mem_filterMap.mpr ⟨y, ?_, hyc⟩
    rcases List.mem_append.mp hy with hy | hy
    · exact List.mem_append_left _ hy
    rcases List.mem_cons.mp hy with rfl | hy
    · cases hyc
    · exact List.mem_append_right _ (List.mem_cons_of_mem _ hy)


/-- The held `Bytes` that holds its count alone gives its place to a held token of its owner word,
a native record, in the same world. The counts of the new ghost are counts of the old one. -/
theorem live_bytes_token {v : World} {g : Ghost} {H1 H2 : List (Nat × H)} {i : Nat} {bs : Bytes}
    {tag : Nat} {val : Val} {c : Atomic Usize} {o : OwnerV} {r : Nat} {refs : Atomic Usize}
    {base : Ptr} {lay : Layout}
    (hl : Live D (v, g)) (hheld : g.held = H1 ++ (i, .bytes bs) :: H2)
    (hk : bs.kind = .owner tag val c) (ho : D.owner tag val = some o)
    (hrec : recordAt D v o.word = some (r, ⟨refs, .native base lay⟩))
    (hm1 : ∀ b ∈ allBytes D (lessOf v g) ((H1 ++ H2).map (·.2)), ∀ c',
      b.kind.count? = some c' → c'.id ≠ c.id) :
    Live D (v, ⟨H1 ++ (i, .token o.word) :: H2, g.over⟩) ∧
      ∀ k ∈ countCells D (lessOf v g) ((H1 ++ (i, .token o.word) :: H2).map (·.2)),
        k ∈ countCells D (lessOf v g) g.handles := by
  have hh := handles_split hheld
  have hh1 : (H1 ++ (i, .token o.word) :: H2).map (·.2) =
      H1.map (·.2) ++ .token o.word :: H2.map (·.2) := by simp
  have hall : ∀ a, allocOf (lessOf v g) a = allocOf v a := allocOf_cellsLess D v g.over
  have hinv : Rep.Inv D (lessOf v g) (H1.map (·.2) ++ .bytes bs :: H2.map (·.2)) = true := by
    rw [← hh]; exact hl.1
  have hrecL : recordAt D (lessOf v g) o.word = some (r, ⟨refs, .native base lay⟩) := by
    rw [recordAt_shape hall]; exact hrec
  have hm1' : ∀ b ∈ allBytes D (lessOf v g) (H1.map (·.2) ++ H2.map (·.2)), ∀ c',
      b.kind.count? = some c' → c'.id ≠ c.id := by rw [← List.map_append]; exact hm1
  obtain ⟨hinv1, hcc⟩ := inv_bytes_token hinv hk ho hrecL hm1'
  have hwo : ∀ l : List H, ∀ y ∈ l, wordOf (lessOf v g) y = wordOf (cellsOf v) y := fun _ y _ => by
    cases y <;> simp only [wordOf, lessOf, cellAs_ptr_cellsLess] <;> rfl
  have ha : ∀ a, allocOf (lessOf v g) a = allocOf (cellsOf v) a := fun a => (hall a)
  have hrest : ∀ e ∈ H1 ++ (i, .token o.word) :: H2, e ≠ (i, .token o.word) → e ∈ g.held := by
    intro e he hne
    rw [hheld]
    simp only [List.mem_append, List.mem_cons] at he ⊢
    rcases he with he | he | he
    · exact .inl he
    · exact absurd he hne
    · exact .inr (.inr he)
  refine ⟨?_, fun k hk' => by rw [hh1] at hk'; rw [hh]; exact hcc k hk'⟩
  exact live_of (held' := H1 ++ (i, .token o.word) :: H2) hl
    (by rw [hh1]; exact hinv1)
    (fun e he harc' => by
      by_cases hne : e = (i, .token o.word)
      · subst hne; cases harc'
      · exact hrest e he hne)
    (fun c => by rw [hheld]; simp [arcRefs, List.filter_append, List.filter_cons])
    (fun _ _ _ _ => rfl)
    (fun o' ho' => overStays_same
      ((overApart_iff.mp ((Bool.and_eq_true _ _).mp hl.2.1).2).2 o' ho'))
    (Nat.le_refl _) fun y hy => .inl (by
      obtain ⟨z, hz, hyz⟩ := mem_heldClaims.mp hy
      rw [hh1] at hz
      rcases List.mem_append.mp hz with hz | hz
      · exact mem_heldClaims.mpr ⟨z, by rw [hh]; exact List.mem_append_left _ hz, hyz⟩
      rcases List.mem_cons.mp hz with rfl | hz
      · -- the token claims the cells of the owner record that the Bytes claimed
        refine mem_heldClaims.mpr ⟨.bytes bs, by
          rw [hh]; exact List.mem_append_right _ List.mem_cons_self, ?_⟩
        have hrecC : recordAt D (cellsOf v) o.word = some (r, ⟨refs, .native base lay⟩) := hrec
        rw [claimsH_token hrecC] at hyz
        obtain ⟨⟨b0, s0, hwd⟩, hro, -⟩ := recordAt_spec hrecC
        have hrc : recordClaims D (cellsOf v) r = recordCellClaims D (cellsOf v) r := by
          unfold recordClaims; rw [hro]; simp
        rw [hrc] at hyz
        show y ∈ bytesClaims D (cellsOf v) bs
        obtain ⟨ptr, len, kind⟩ := bs
        simp only at hk
        subst hk
        simp [bytesClaims, ho, hwd, recordId, hyz]
      · exact mem_heldClaims.mpr ⟨z, by
          rw [hh]; exact List.mem_append_right _ (List.mem_cons_of_mem _ hz), hyz⟩)

/-- A write of a count cell that no held handle counts in and no `Arc` entry names keeps the
counting layer: `Inv` reads no other count (`inv_cnt`). -/
theorem live_count_free {v : World} {g : Ghost} {k : Nat} {u u' : Usize} {lk : LockState}
    (hl : Live D (v, g)) (hk : v.cells[k]? = some ⟨Cell.enc u, lk⟩)
    (hnc : k ∉ (countCells D (lessOf v g) g.handles).map (·.1))
    (hna : ∀ e ∈ g.held ++ g.over, arcCell e.2 ≠ some k) :
    Live D (v.setCell k ⟨Cell.enc u', lk⟩, g) := by
  have ha : ∀ a, allocOf (cellsOf (v.setCell k ⟨Cell.enc u', lk⟩)) a = allocOf (cellsOf v) a :=
    allocOf_count hk
  have hoc : overCell D (cellsOf (v.setCell k ⟨Cell.enc u', lk⟩)) = overCell D (cellsOf v) :=
    overCell_shape ha
  have hother : ∀ d : Atomic Usize, d.id ≠ k →
      countAt (v.setCell k ⟨Cell.enc u', lk⟩) d = countAt v d := fun d hd => by
    unfold countAt; rw [cellAs_setCell_ne _ hd]
  have hinv : Rep.Inv D (Rep.cellsLess D (cellsOf (v.setCell k ⟨Cell.enc u', lk⟩)) g.over)
      g.handles = true := by
    have e := inv_cnt (D' := D) (l := g.handles)
      (w := lessOf v g) (w' := lessOf (v.setCell k ⟨Cell.enc u', lk⟩) g)
      (by rw [lessOf_length, lessOf_length]; simp [World.setCell])
      (fun a => by rw [allocOf_less_count hk g g])
      (fun a => by unfold lessOf; rw [cellAs_ptr_cellsLess, cellAs_ptr_cellsLess, ptr_count hk])
      (fun d hd => by
        have hdk : d.id ≠ k := fun e => hnc (e ▸ hd)
        unfold lessOf
        rw [countAt_cellsLess, countAt_cellsLess, hother d hdk]
        unfold overIn
        rw [hoc])
    have h0 : Rep.Inv D (lessOf v g) g.handles = true := hl.1
    rw [← e] at h0
    exact h0
  exact live_of (held' := g.held) hl hinv (fun e he _ => he) (fun _ => rfl)
    (fun e he c hc => hother c fun h => hna e he (by rw [hc, h]))
    (overStays_allocs ((Bool.and_eq_true _ _).mp hl.2.1).2 ha
      (by show v.cells.length ≤ (v.setCell k _).cells.length; simp [World.setCell]))
    (by simp [World.setCell]) fun y hy => .inl (heldClaims_of_sub (fun z _ => claimsH_shape ha
      (fun y => by
        cases y with
        | buf _ _ cc => exact ptr_count hk cc.id
        | _ => rfl) z) (fun _ h => h) hy)

end BytesToken


/-! ## The release of a held token of a native record -/

section TokenRelease

/-- (K) `fetch_sub(1)` on the count of the native record of a token that task `i` holds last,
while another token of the rest (a handle or a share) keeps the record: the counting layer holds
without the token. -/
theorem live_token_down {w w' : World} {g : Ghost} {rest : List (Nat × H)} {i : Nat}
    {word : Ptr} {r : Nat} {refs : Atomic Usize} {base : Ptr} {lay : Layout} {u : Nat}
    (hl : Live D (w, g)) (hg : g.held = rest ++ [(i, .token word)])
    (hrec : recordAt D w word = some (r, ⟨refs, .native base lay⟩))
    (h1 : 1 ≤ tokens D (lessOf w g) (rest.map (·.2)) r)
    (hu : CountUp w' w refs.id u) :
    Live D (w', ⟨rest, g.over⟩) := by
  have hh : g.handles = rest.map (·.2) ++ [.token word] := by simp [Ghost.handles, hg]
  have haW : ∀ a, allocOf (lessOf w g) a = allocOf w a := allocOf_cellsLess D w g.over
  have hrecL : recordAt D (lessOf w g) word = some (r, ⟨refs, .native base lay⟩) := by
    rw [recordAt_shape haW]; exact hrec
  have hinv : Rep.Inv D (lessOf w g) (rest.map (·.2) ++ [.token word]) = true := by
    rw [← hh]; exact hl.1
  obtain ⟨-, hco, -, -, -⟩ := inv_parts hinv
  have hwords : word ∈ (rest.map (·.2) ++ [H.token word]).filterMap (wordOf (lessOf w g)) :=
    List.mem_filterMap.mpr ⟨_, List.mem_append_right _ (List.mem_singleton_self _), rfl⟩
  have hcnt := countsOk_word hco hwords hrecL
  have hlow : countAt (lessOf w g) refs =
      some (u + 1 - overIn D (cellsOf w) g.over refs.id) := by
    unfold lessOf; rw [countAt_cellsLess, (countAt_id rfl).trans hu.new]; rfl
  obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
  have htpos : 1 ≤ tokens D (lessOf w g) (rest.map (·.2) ++ [.token word]) r := by
    have : 0 < ((rest.map (·.2) ++ [H.token word]).filter
        fun h => recordId (wordOf (lessOf w g) h) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨_, List.mem_append_right _ (List.mem_singleton_self _),
        by simp [wordOf, hw0, recordId]⟩
    unfold tokens; omega
  rw [hlow, Option.some.injEq] at hcnt
  have ha1 : ∀ a, allocOf (cellsOf w') a = allocOf (cellsOf w) a := fun a => (hu.alloc a).symm
  have hoc : overCell D (cellsOf w') = overCell D (cellsOf w) := overCell_shape ha1
  have hin : overIn D (cellsOf w') g.over refs.id = overIn D (cellsOf w) g.over refs.id := by
    unfold overIn; rw [hoc]
  have hm : overIn D (cellsOf w') g.over refs.id ≤ u := by rw [hin]; omega
  have hu' := countUp_lower (D' := D) hu g.over hm
  have hinv' := inv_token_down hinv hu' hrecL h1
  have hrr : (r, (⟨refs, .native base lay⟩ : RecordV)) ∈ records D (lessOf w g) g.handles := by
    rw [hh]; exact mem_records (List.mem_append_left _ hwords) hrecL
  have hkc := mem_countCells_record hrr
  have hwc : ∀ y, wordOf (cellsOf w') y = wordOf (cellsOf w) y := fun y => (hu.word y).symm
  have hsubl : (rest.map (·.2)).Sublist g.handles := by rw [hh]; exact List.sublist_append_left _ _
  exact live_of (held' := rest) hl hinv'
    (fun e he _ => by rw [hg]; exact List.mem_append_left _ he)
    (fun d => by rw [hg]; exact (arcRefs_token _ _ rfl d).symm)
    (fun e he d hd => (hu.other d (arc_ne_cnt hl hkc he hd)).symm)
    (overStays_allocs ((Bool.and_eq_true _ _).mp hl.2.1).2 ha1 (Nat.le_of_eq hu.len))
    (Nat.le_of_eq hu.len) fun y hy => .inl (heldClaims_of_sub
      (fun z _ => claimsH_shape ha1 hwc z) (fun z hz => hsubl.subset hz) hy)

/-- (K) The release of a held token of a native record whose count also holds a reference past
the limit: trade that reference for a held token, then step the count down. -/
theorem live_token_over {w w' : World} {g : Ghost} {rest : List (Nat × H)} {i : Nat}
    {word : Ptr} {r : Nat} {refs : Atomic Usize} {base : Ptr} {lay : Layout} {u : Nat}
    {o : Nat × H} (hl : Live D (w, g)) (hg : g.held = rest ++ [(i, .token word)])
    (hrec : recordAt D w word = some (r, ⟨refs, .native base lay⟩))
    (ho : o ∈ g.over) (hoc : overCell D (cellsOf w) o.2 = some refs.id)
    (hv : tokens D (cellsLess D (cellsOf w) g.over) g.handles r ≤ isizeMax)
    (hu : CountUp w' w refs.id u) :
    Live D (w', ⟨rest ++ [(o.1, .token word)], g.over.erase o⟩) := by
  have hx : (i, H.token word) ∈ g.held := by
    rw [hg]; exact List.mem_append_right _ (List.mem_singleton_self _)
  have hxm : ∀ p' n' cap wd, H.token word ≠ .bufMut p' n' cap wd := fun _ _ _ _ h => nomatch h
  have h1 : Live D (w, ⟨g.held ++ [(o.1, H.token word)], g.over.erase o⟩) :=
    live_trade (x := H.token word) hl hx rfl hxm hrec ho hoc hv
  have hp : (g.held ++ [(o.1, H.token word)]).Perm
      ((rest ++ [(o.1, H.token word)]) ++ [(i, H.token word)]) := by
    rw [hg, List.append_assoc, List.append_assoc]
    exact List.Perm.append_left rest List.perm_append_comm
  have h2 := live_perm (g := ⟨g.held ++ [(o.1, H.token word)], g.over.erase o⟩)
    (held' := (rest ++ [(o.1, H.token word)]) ++ [(i, H.token word)]) h1 hp
  obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
  have ht : 1 ≤ tokens D (lessOf w ⟨(rest ++ [(o.1, H.token word)]) ++ [(i, H.token word)],
      g.over.erase o⟩) ((rest ++ [(o.1, H.token word)]).map (·.2)) r := by
    have : 0 < (((rest ++ [(o.1, H.token word)]).map (·.2)).filter fun h =>
        recordId (wordOf (lessOf w ⟨(rest ++ [(o.1, H.token word)]) ++ [(i, H.token word)],
          g.over.erase o⟩) h) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨H.token word, List.mem_map.mpr ⟨(o.1, .token word),
        List.mem_append_right _ (List.mem_singleton_self _), rfl⟩, by simp [wordOf, hw0, recordId]⟩
    unfold tokens; omega
  exact live_token_down (g := ⟨(rest ++ [(o.1, H.token word)]) ++ [(i, H.token word)],
    g.over.erase o⟩) (rest := rest ++ [(o.1, H.token word)]) h2 rfl hrec ht hu


/--
The last token of a native record released at raw count 1: the record's block and the record are
freed. No other held handle reaches the record, so no other footprint holds either cell.
Premises: `Live` with the token held by task `i`, its record is native with raw count 1 and a
block `a` of bytes, and `hs` held by `i` in the rest of the held list.
Outcomes: a statement about worlds.
-/
theorem out_token_free {v : World} {g : Ghost} {H1 H2 : List (Nat × H)} {i : Nat}
    {hs : List Handle} {word : Ptr} {r : Nat} {refs : Atomic Usize} {a bb : Nat} {lay : Layout}
    {xa : Alloc} {bl : List (Option U8)}
    (hl : Live D (v, g)) (hheld : g.held = H1 ++ (i, .token word) :: H2)
    (hhs : ∃ rest, (entries i hs ++ rest).Perm (H1 ++ H2))
    (hrec : recordAt D v word = some (r, ⟨refs, .native (.into a bb lay.size 0) lay⟩))
    (hone : countAt v refs = some 1)
    (hxa : allocOf v a = some xa) (hha : xa.heap = true) (hca : xa.content = .bytes bl)
    (hne : a ≠ r) :
    Live D (freeAt (freeAt v a) r, ⟨H1 ++ H2, g.over⟩) ∧
      Spared hs v (freeAt (freeAt v a) r) ∧ Unmoved hs v (freeAt (freeAt v a) r) := by
  have hinv0 : Rep.Inv D (lessOf v g) g.handles = true := hl.1
  have hhand : g.handles = H1.map (·.2) ++ H.token word :: H2.map (·.2) := by
    unfold Ghost.handles; rw [hheld]; simp
  have hinv := hinv0
  rw [hhand] at hinv
  obtain ⟨hreps, hcounts, -, -, hsep⟩ := inv_parts hinv
  obtain ⟨hnd, -⟩ := separate_parts hsep
  have hall : ∀ a, allocOf (lessOf v g) a = allocOf v a := allocOf_cellsLess D v g.over
  have hrecL : recordAt D (lessOf v g) word =
      some (r, ⟨refs, .native (.into a bb lay.size 0) lay⟩) := by
    rw [recordAt_shape hall]; exact hrec
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
  have hxr0 : recordId (wordOf (lessOf v g) (H.token word)) = some r := by
    simp [wordOf, hword, recordId]
  have hkx : (H1.map (·.2) ++ H.token word :: H2.map (·.2))[(H1.map (·.2)).length]? =
      some (H.token word) := by simp
  have hmemx : H.token word ∈ H1.map (·.2) ++ H.token word :: H2.map (·.2) :=
    List.mem_append_right _ (List.mem_cons_self ..)

  -- The token is the record's only token: raw count 1 = tokens + references past the limit.
  have hwb : word ∈ (H1.map (·.2) ++ H.token word :: H2.map (·.2)).filterMap
      (wordOf (lessOf v g)) := List.mem_filterMap.mpr ⟨_, hmemx, rfl⟩
  have htokc := countsOk_word hcounts hwb hrecL
  have hraw : countAt (lessOf v g) refs = some (1 - overIn D (cellsOf v) g.over refs.id) := by
    unfold lessOf; rw [countAt_cellsLess, hone]; rfl
  have hpos : 1 ≤ tokens D (lessOf v g) (H1.map (·.2) ++ H.token word :: H2.map (·.2)) r := by
    have : 0 < ((H1.map (·.2) ++ H.token word :: H2.map (·.2)).filter
        fun y => recordId (wordOf (lessOf v g) y) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨_, hmemx, by simp [hxr0]⟩
    unfold tokens; omega
  rw [hraw, Option.some.injEq] at htokc
  have h1 : tokens D (lessOf v g) (H1.map (·.2) ++ H.token word :: H2.map (·.2)) r = 1 := by
    omega
  have hov0 : overIn D (cellsOf v) g.over refs.id = 0 := by omega
  have hxi : innerOf D (lessOf v g) (H.token word) = none := by
    unfold innerOf; simp [wordOf, hrecL]

  -- No other held handle reaches the record.
  have hpos2 : ∀ y ∈ H1.map (·.2) ++ H2.map (·.2), ∃ j,
      (H1.map (·.2) ++ H.token word :: H2.map (·.2))[j]? = some y ∧
        j ≠ (H1.map (·.2)).length := by
    intro y hy
    obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hy
    exact ⟨_, getElem?_remove hj, by split <;> omega⟩
  have hreach : ∀ y ∈ H1.map (·.2) ++ H2.map (·.2), ¬ Reaches (lessOf v g) y (.record r) := by
    intro y hy hre
    rcases hre with hre | ⟨b, hb, tag, val, cnt, o, hk, ho, hid⟩
    · obtain ⟨j, hj, hjk⟩ := hpos2 y hy
      have := tokens_two (D' := D) hkx hj (Ne.symm hjk) hxr0 hre
      omega
    · have hb' := allBytes_sub (mem_remove (x := H.token word) hy) hb
      have hs := mem_ownerShares hb' hk ho
      have := tokens_share (D' := D) hmemx hxr0 hs hid
      omega
  have hnn : ∀ word' ∈ partWords D (lessOf v g) (H1.map (·.2) ++ H2.map (·.2)),
      recordId (some word') ≠ some r :=
    fun word' hw => not_names_of_one rfl hxi hxr0 h1 hw

  -- The cells freed: the block, claimed by the record, and the record.
  obtain ⟨b1, xr, val, rg, -, hxr, -, -, hhr, -, hcr, -⟩ := record_val hrec
  have hboxL : Boxed (lessOf v g) r := ⟨xr, by rw [hall]; exact hxr, hhr,
    fun bs h => by rw [hcr] at h; cases h⟩
  have hbox : Boxed v r := ⟨xr, hxr, hhr, fun bs h => by rw [hcr] at h; cases h⟩
  have hxaL : allocOf (lessOf v g) a = some xa := by rw [hall]; exact hxa
  have hblkL : ∃ xa bl, allocOf (lessOf v g) a = some xa ∧ xa.heap = true ∧
      xa.content = .bytes bl := ⟨xa, bl, hxaL, hha, hca⟩
  have hheapL : ∃ xa, allocOf (lessOf v g) a = some xa ∧ xa.heap = true := ⟨xa, hxaL, hha⟩
  have hrr : (r, (⟨refs, .native (.into a bb lay.size 0) lay⟩ : RecordV)) ∈
      records D (lessOf v g) (H1.map (·.2) ++ H.token word :: H2.map (·.2)) :=
    mem_records (List.mem_append_left _ hwb) hrecL
  have hcl : (Holder.record r, a) ∈
      claims D (lessOf v g) (H1.map (·.2) ++ H.token word :: H2.map (·.2)) :=
    mem_claims_record hrr rfl rfl
  have hxr' : allocOf (freeAt v a) r = some xr := by
    rw [allocOf_freeAt_ne (Ne.symm hne)]; exact hxr
  have hF : Freed [a, r] v (freeAt (freeAt v a) r) :=
    (freed_freeAt hxa).trans (freed_freeAt hxr') fun c hc hcF => by
      simp only [List.mem_singleton] at hc hcF
      exact hne (hcF.symm.trans hc)
  have hmapl : (H1 ++ H2).map (·.2) = H1.map (·.2) ++ H2.map (·.2) := List.map_append ..

  -- References past the limit name the same count cells: none names the freed record's.
  have hover : ∀ o ∈ g.over, overCell D (cellsOf (freeAt (freeAt v a) r)) o.2 =
      overCell D (cellsOf v) o.2 := by
    intro o ho
    obtain ⟨j, y⟩ := o
    cases y with
    | token word' =>
      simp only [overCell]
      rw [hF.toCells.recordAt (D' := D) ?_]
      intro c hrc hcF
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
      rcases hcF with hc | hc
      · rw [hc] at hrc
        exact recordAt_bytes_none hxa hca hrc
      · rw [hc] at hrc
        cases hro : recordAt D (cellsOf v) word' with
        | none => rfl
        | some e =>
          exfalso
          obtain ⟨c', rec'⟩ := e
          have hrec0 : recordAt D (cellsOf v) word =
              some (r, ⟨refs, .native (.into a bb lay.size 0) lay⟩) := hrec
          obtain ⟨⟨b2, s2, hw2⟩, -, -⟩ := recordAt_spec hro
          have hcr' : c' = r := by rw [hw2] at hrc; simpa [recordId] using hrc
          have hro' : recordAt D (cellsOf v) word' = some (r, rec') := by rw [hro, hcr']
          have he := recordAt_same hro' hrec0
          have hp' : 0 < overIn D (cellsOf v) g.over refs.id :=
            List.length_filter_pos_iff.mpr ⟨_, ho, by simp [overCell, hro', he]⟩
          omega
    | _ => rfl

  -- The counting layer after the release.
  have hlive' : Live D (freeAt (freeAt v a) r, ⟨H1 ++ H2, g.over⟩) := by
    have hxr : ∀ r', recordId (wordOf (lessOf v g) (H.token word)) = some r' →
        tokens D (lessOf v g) g.handles r' = 1 := by
      intro r' hr'
      rw [hxr0] at hr'
      cases hr'
      rw [hhand]
      exact h1
    refine live_free hl hheld hF.toCells hover rfl rfl hxi hxr ?_ ?_ ?_ ?_
    · rw [hmapl]
      intro y hy _ c hcF hm
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
      rcases hcF with hc | hc
      · rw [hc] at hm
        exact absurd (view_reach hnd hcl hheapL hreps (mem_remove hy) hm) (hreach y hy)
      · rw [hc]; exact hboxL
    · rw [hmapl]
      intro y hy word' hw c hrc hcF
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
      rcases hcF with hc | hc
      · rw [hc] at hrc
        exact recordAt_bytes_none hxaL hca hrc
      · rw [hc] at hrc
        exact absurd hrc (hnn word' (repWords_partWords hy hw))
    · rw [hmapl]
      intro c hc hcF
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
      rcases hcF with hc' | hc'
      · rw [hc'] at hc
        exact own_not_claim hsep (mem_remove hc) hcl
      · rw [hc'] at hc
        exact (own_apart hsep (mem_remove hc)).2 (List.mem_map.mpr ⟨_, hrr, rfl⟩)
    · rw [hmapl]
      intro y hy word' hyw c hcF hm
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
      rcases hcF with hc | hc
      · rw [hc] at hm
        subst hyw
        exact absurd (token_reach hinv hcl hblkL (mem_remove hy) hm) (hreach _ hy)
      · rw [hc]; exact hboxL

  -- What the handles hs see.
  have hin : ∀ x ∈ hs, ∀ e ∈ x.parts, e ∈ H1.map (·.2) ++ H2.map (·.2) := fun x hx e he => by
    rw [← hmapl]; exact mem_rest_of_hs hhs hx he
  refine ⟨hlive', ⟨Nat.le_of_eq hF.1.symm, fun c hc => .inl (hF.2.1 c ?_)⟩, fun x hx => ?_⟩
  · intro hcF
    obtain ⟨x, hx, e, he, hxc⟩ := mem_foot.mp hc
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    rw [← footH_lessOf v g] at hxc
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
    rcases hcF with hc' | hc'
    · rw [hc'] at hxc
      exact hreach _ (hin x hx _ he)
        (foot_reach hinv hcl hblkL (mem_remove (hin x hx _ he)) hxc hy)
    · rw [hc'] at hxc
      obtain ⟨word', hw', hwc⟩ :=
        boxed_footH hboxL (hreps y.h (mem_remove (hin x hx _ he))) hxc hy
      exact hnn word' (repWords_partWords (hin x hx _ he) hw') hwc
  · refine view_congr fun e he => ?_
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    have hout : ∀ {p : Ptr}, (∀ a', allocId p = some a' → viewAlloc y.h = some a') →
        Outside [a, r] v p := by
      intro p hpa a' ha haF
      simp only [List.mem_cons, List.not_mem_nil, or_false] at haF
      rcases haF with h' | h'
      · rw [h'] at ha
        exact absurd (view_reach hnd hcl hheapL hreps (mem_remove (hin x hx _ he))
          (mem_viewAllocs_own (hpa a ha))) (hreach _ (hin x hx _ he))
      · rw [h']; exact hbox
    cases y with
    | bufs _ => exact hy.elim
    | muts _ => exact hy.elim
    | «mut» b' =>
      simp only [Handle.h, viewBytes]
      rw [hF.bytesAt (.inr (hout fun a ha => viewAlloc_of_allocId (x := .mut b') ha))]
    | buf b' =>
      simp only [Handle.h, viewBytes]
      rw [hF.bytesAt (.inr (hout fun a ha => viewAlloc_of_allocId (x := .buf b') ha))]
    | bytes b' =>
      simp only [Handle.h, viewBytes]
      rw [hF.bytesAt (.inr (hout fun a ha => viewAlloc_of_allocId (x := .bytes b') ha))]

end TokenRelease


/-! ## The release of the owner's view under a native record word -/

section Release

variable [OD : OwnerDrops]

/-- With a native record word whose raw count is 1, the generated `release_view` frees the
block, then the record. -/
theorem release_view_native_one {v : World} {word p : Ptr} {e : Usize} {r : Nat}
    {refs : Atomic Usize} {a bb : Nat} {l : Layout} {xa : Alloc}
    (hrec : recordAt D v word = some (r, ⟨refs, .native (.into a bb l.size 0) l⟩))
    (hu : cellAs (T := Usize) v refs.id = some 1)
    (hxa : allocOf v a = some xa) (hla : xa.live = true) (hha : xa.heap = true)
    (hba : xa.base = bb) (hya : xa.layout = l) (hza : 0 < l.size) (hne : a ≠ r) (Q : Post Unit) :
    wp (Owner.release_view ⟨word⟩ p e) Q v = Q.ok () (freeAt (freeAt v a) r) := by
  obtain ⟨b, x, val, rg, rfl, hx, hl, hb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrec
  obtain ⟨b1, s1, x1, hw1, -, -, -, -, -, -, -, hb0, hev⟩ := recordAt_alloc hrec
  cases hw1
  obtain ⟨lk, hlk⟩ := usize_holds hu
  have hrg : rg.storage = .Native (.into a xa.base l.size 0) l := by
    rw [hba]
    cases hs : rg.storage with
    | Native b' l' => rw [hs] at hst; cases hst; rfl
    | External _ => rw [hs] at hst; cases hst
  have hcnt : cellAs (T := Usize) v rg.refs.id = some 1 := by rw [hrefs]; exact hu
  unfold Owner.release_view
  simp only [drop_view_record hrec]
  rw [wp_bind, wp_drop_unless_unique hrec hlk]
  simp only [ite_true, Post.bind_ok]
  rw [wp_bind, wp_release_native' hx hl hb hh hy hc hd hev hb0 hrg hcnt hxa hla hha hya hza hne]
  simp only [Post.bind_ok, wp_pure]

/-- With a record word whose raw count `u` is not 1, the generated `release_view` takes one from
the count and writes no other cell. -/
theorem release_view_down {v : World} {word p : Ptr} {e : Usize} {r : Nat} {rec : RecordV}
    {u : Usize} {lk : LockState} (hrec : recordAt D v word = some (r, rec))
    (hk : v.cells[rec.refs.id]? = some ⟨Cell.enc u, lk⟩) (hu : u ≠ 1) (Q : Post Unit) :
    wp (Owner.release_view ⟨word⟩ p e) Q v =
      Q.ok () (v.setCell rec.refs.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩) := by
  unfold Owner.release_view
  simp only [drop_view_record hrec]
  rw [wp_bind, wp_drop_unless_unique hrec hk]
  simp only [hu, ite_false, Post.bind_ok, Bool.false_eq_true, pure_bind, wp_pure]

end Release

/-! ## The last share over a native record -/

/-- A token of a native record added to the handles adds one token of the record. -/
theorem tokens_snoc_token {D' : Decoders} {w : World} {l : List H} {word : Ptr} {r : Nat}
    {refs : Atomic Usize} {base : Ptr} {lay : Layout}
    (hrec : recordAt D' w word = some (r, ⟨refs, .native base lay⟩)) :
    tokens D' w (l ++ [.token word]) r = tokens D' w l r + 1 := by
  have hxi : innerOf D' w (H.token word) = none := by unfold innerOf; simp [wordOf, hrec]
  have hOS : ownerShares D' w (l ++ [H.token word]) = ownerShares D' w l := by
    have := ownerShares_remove (D' := D') (w := w) (l1 := l) (l2 := []) rfl hxi
    simpa using this.symm
  obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
  have hp : (recordId (wordOf w (H.token word)) == some r) = true := by
    simp [wordOf, hw0, recordId]
  unfold tokens
  rw [hOS, List.filter_append, List.length_append,
    List.filter_cons_of_pos (p := fun h => recordId (wordOf w h) == some r) hp]
  simp only [List.filter_nil, List.length_cons, List.length_nil]
  omega

/-- After the held `Bytes` gave its place to a token, no handle of the new ghost counts in the
share count that the `Bytes` held alone. -/
theorem share_cell_free {v : World} {g : Ghost} {H1 H2 : List (Nat × H)} {i : Nat} {bs : Bytes}
    {c : Atomic Usize} {word : Ptr} (hl : Live D (v, g))
    (hheld : g.held = H1 ++ (i, .bytes bs) :: H2) (hc : bs.kind.count? = some c)
    (hm1 : ∀ b ∈ allBytes D (lessOf v g) ((H1 ++ H2).map (·.2)), ∀ c',
      b.kind.count? = some c' → c'.id ≠ c.id)
    (hxi : innerOf D (lessOf v g) (H.token word) = none)
    (hcc : ∀ k ∈ countCells D (lessOf v g) ((H1 ++ (i, .token word) :: H2).map (·.2)),
      k ∈ countCells D (lessOf v g) g.handles) :
    c.id ∉ (countCells D (lessOf v g) ((H1 ++ (i, .token word) :: H2).map (·.2))).map (·.1) := by
  intro hm
  obtain ⟨k, hk, hk1⟩ := List.mem_map.mp hm
  have hinv0 : Rep.Inv D (lessOf v g) g.handles = true := hl.1
  obtain ⟨-, -, -, -, hsep⟩ := inv_parts hinv0
  have hbm : H.bytes bs ∈ g.handles := by rw [handles_split hheld]; simp
  have hcold := mem_countCells_share (D' := D) (w := lessOf v g) (mem_allBytes_named hbm) hc
  have h2 := countCells_unique hsep (hcc k hk) hcold hk1
  have hmap : (H1 ++ (i, .token word) :: H2).map (·.2) =
      H1.map (·.2) ++ .token word :: H2.map (·.2) := by simp
  rw [hmap] at hk
  unfold countCells at hk
  rcases List.mem_append.mp hk with hk | hk
  · obtain ⟨⟨r0, rec0⟩, -, rfl⟩ := List.mem_map.mp hk
    simp at h2
  · obtain ⟨b, hb, hbk⟩ := List.mem_filterMap.mp hk
    rw [← allBytes_remove rfl hxi, ← List.map_append] at hb
    cases hbc : b.kind.count? with
    | none => rw [hbc] at hbk; cases hbk
    | some c' =>
      rw [hbc] at hbk
      simp only [Option.map_some, Option.some.injEq] at hbk
      subst hbk
      exact hm1 b hb c' hbc hk1


/--
The case `ShareNativeLast` of the drop of a held `Bytes`: the last share of a `from_owner`
`Bytes` whose owner word names a native record. The drop takes the share count to 0, then the
owner's destructor releases its view: the record count steps down, or at raw count 1 the record's
block and the record are freed. The handles the task still holds stay valid, are spared and show
the same bytes.
Premises: as `ShareNativeLast` states.
Outcomes: ok only (the equation holds for every postcondition). No panic: `release_record`
asserts the count 1 it reads. No UB: every count is positive, the frees are of live heap
allocations with the layouts they were made with, and the nested owner drop is not reached. No
crash, no divergence.
-/
theorem share_native_last : ShareNativeLast := by
  intro v g H1 H2 i hs ptr len val c o r u lk hl hheld hi hhs ho hid hk h1
  have hinv0 : Rep.Inv D (lessOf v g) g.handles = true := hl.1
  have hbm : H.bytes ⟨ptr, len, .owner ownerTag val c⟩ ∈ g.handles := by
    rw [handles_split hheld]; simp
  have hrb : repBytes D (lessOf v g) ⟨ptr, len, .owner ownerTag val c⟩ = true :=
    (inv_parts hinv0).1 _ hbm
  have hbA : (⟨ptr, len, .owner ownerTag val c⟩ : Bytes) ∈ allBytes D (lessOf v g) g.handles :=
    mem_allBytes_named hbm
  have hR := raisedTo_lessOf v g
  have hall : ∀ a, allocOf (lessOf v g) a = allocOf v a := allocOf_cellsLess D v g.over
  have hcu : cellAs (T := Usize) v c.id = some u := by
    unfold cellAs; rw [hk]; simp [Cell.dec_enc]

  -- The owner decodes, and its word names a native record with a block.
  obtain ⟨bo, hdec, rfl⟩ : ∃ bo : BytesOwner, (Cell.dec val : Option BytesOwner) = some bo ∧
      o = ⟨bo.owner._0, bo.ptr, bo.len.val.toNat⟩ := by
    cases hd : (Cell.dec val : Option BytesOwner) with
    | none =>
      have hn : D.owner ownerTag val = none := by simp [D, hd]
      rw [hn] at ho; cases ho
    | some bo =>
      have hs' : D.owner ownerTag val = some ⟨bo.owner._0, bo.ptr, bo.len.val.toNat⟩ := by
        simp [D, hd]
      rw [hs'] at ho
      exact ⟨bo, rfl, (Option.some.inj ho).symm⟩
  have hcore : repBufCore D (lessOf v g) bo.ptr bo.len.val.toNat bo.owner._0 = true :=
    repBytes_owner_core hrb rfl ho
  have hid' : recordId (some bo.owner._0) = some r := hid
  rcases (repBufCore_facts hcore).raise hR with hw0 | ⟨d, -, -, -, -, -, -, hw, -⟩ |
      ⟨r', refs, a, bb, lay, xa, u2, bl, hrec, hu2, hxa, hla, hha, hba, hya, hza, hne, hca⟩
  · rw [hw0] at hid'; cases hid'
  · rw [hw] at hid'; cases hid'
  obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
  have hrecL : recordAt D (lessOf v g) bo.owner._0 =
      some (r', ⟨refs, .native (.into a bb lay.size 0) lay⟩) := by
    rw [recordAt_shape hall]; exact hrec
  have hm1 := last_share hl hheld rfl hk h1

  -- The Bytes becomes a token of the owner word, then its count cell is written.
  obtain ⟨hlT, hccT⟩ := live_bytes_token hl hheld rfl ho hrec hm1
  have hlT' : Live D (v, ⟨H1 ++ (i, .token bo.owner._0) :: H2, g.over⟩) := hlT
  have hxiT : innerOf D (lessOf v g) (H.token bo.owner._0) = none := by
    unfold innerOf; simp [wordOf, hrecL]
  have hnc := share_cell_free (word := bo.owner._0) hl hheld rfl hm1 hxiT hccT
  have hcmem : c.id ∈ (countCells D (lessOf v g) g.handles).map (·.1) :=
    mem_countCells_bytes hbA rfl
  have hna : ∀ e ∈ (⟨H1 ++ (i, .token bo.owner._0) :: H2, g.over⟩ : Ghost).held ++ g.over,
      arcCell e.2 ≠ some c.id := by
    intro e he hd
    have he' : e = (i, .token bo.owner._0) ∨ e ∈ g.held ++ g.over := by
      rcases List.mem_append.mp he with he | he
      · rcases List.mem_append.mp he with he | he
        · exact .inr (List.mem_append_left _ (by rw [hheld]; exact List.mem_append_left _ he))
        · rcases List.mem_cons.mp he with he | he
          · exact .inl he
          · exact .inr (List.mem_append_left _
              (by rw [hheld]; exact List.mem_append_right _ (List.mem_cons_of_mem _ he)))
      · exact .inr (List.mem_append_right _ he)
    rcases he' with rfl | he'
    · cases hd
    · exact arc_ne_cnt hl hcmem he' hd rfl
  have hl1 := live_count_free (u' := Atomic.wrapSub u ⟨1⟩) hlT' hk hnc hna

  -- What the release of the owner's view reads after the count write.
  have hcr : refs.id ≠ c.id := by
    have hs := mem_ownerShares hbA rfl ho
    have hrr := mem_records (List.mem_append_right _ (List.mem_map.mpr ⟨_, hs, rfl⟩)) hrecL
    exact fun e => share_ne_record (inv_parts hinv0).2.2.2.2 hrr hbA rfl e.symm
  have hrec1 : recordAt D (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) bo.owner._0 =
      some (r', ⟨refs, .native (.into a bb lay.size 0) lay⟩) := by
    rw [recordAt_shape (allocOf_count hk)]; exact hrec
  have hu21 : cellAs (T := Usize) (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) refs.id =
      some u2 := by
    rw [cellAs_setCell_ne _ hcr]; exact hu2
  have hxa1 : allocOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) a = some xa := by
    rw [allocOf_count hk]; exact hxa
  have hcok : (countAt (lessOf v g) refs).any countOk = true := by
    have h := hcore
    unfold repBufCore at h
    rw [hw0] at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    rw [← hw0, hrecL] at h
    simp only [Bool.and_eq_true] at h
    exact h.1
  have hpos2 : 1 ≤ u2.val.toNat := by
    obtain ⟨k0, hk0, hok0⟩ := any_some_of hcok
    have hlow : countAt (lessOf v g) refs =
        some (u2.val.toNat - overIn D (cellsOf v) g.over refs.id) := by
      unfold lessOf; rw [countAt_cellsLess]; unfold countAt; rw [hu2]; rfl
    rw [hlow, Option.some.injEq] at hk0
    simp only [countOk, Bool.and_eq_true, decide_eq_true_eq] at hok0
    omega
  have hown : bo.owner = ⟨bo.owner._0⟩ := rfl
  by_cases hone2 : u2 = 1
  · -- Raw count 1: the block and the record are freed.
    subst hone2
    obtain ⟨b1, xr, valr, rg, -, hxr, -, -, hhr, -, hcrr, -⟩ := record_val hrec
    obtain ⟨hlive3, hsp3, hun3⟩ := out_token_free hl1 rfl hhs hrec1
      (by unfold countAt; rw [hu21]; rfl) hxa1 hha hca hne
    refine ⟨freeAt (freeAt (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) a) r',
      fun Q => wp_owner_last hk h1 hdec (fun Q' => ?_) Q, ⟨H1 ++ H2, g.over⟩,
      bufsAt_rest hlive3 hi hhs, (spared_count hk hs).trans hsp3,
      fun x hx => (hun3 x hx).trans (unmoved_count (u' := Atomic.wrapSub u ⟨1⟩) hk hs x hx),
      fun c' hc' => own_rest hheld hc', fun r0 h0 => ?_⟩
    · rw [hown]
      exact release_view_native_one (OD := Commonware.RawBytes.callerOwners) hrec1 hu21
        hxa1 hla hha hba hya hza hne Q'
    · have hxr1 : allocOf (freeAt (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) a) r' =
          some xr := by
        rw [allocOf_freeAt_ne (Ne.symm hne), allocOf_count hk]; exact hxr
      rw [(onlyIn_freeAt hxr1).2.2 r0 (by simpa using h0.ne_record hrec),
        (onlyIn_freeAt hxa1).2.2 r0 (by simpa using h0.ne_bytes hxa hca),
        (onlyIn_setCell v c.id _).2.2 r0 (by simpa using h0.ne_usize hcu)]
  · -- Raw count above 1: one taken from the record count.
    obtain ⟨lk2, hlk2⟩ := usize_holds hu21
    have hu2' : u2.val.toNat ≠ 1 := fun e => hone2 (by
      obtain ⟨w2⟩ := u2
      congr 1
      exact UInt64.toNat_inj.mp e)
    have hCU := countUp_sub hlk2 hpos2
    have hperm : (H1 ++ (i, .token bo.owner._0) :: H2).Perm
        ((H1 ++ H2) ++ [(i, .token bo.owner._0)]) :=
      List.perm_middle.trans (List.perm_append_singleton (i, H.token bo.owner._0) (H1 ++ H2)).symm
    have hlL := live_perm hl1 hperm
    have hwp : ∀ Q, wp (core.mem.drop_glue (⟨ptr, len, .owner ownerTag val c⟩ : Bytes)) Q v =
        Q.ok () ((v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩).setCell refs.id
          ⟨Cell.enc (Atomic.wrapSub u2 1), lk2⟩) := fun Q =>
      wp_owner_last hk h1 hdec (fun Q' => by
        rw [hown]
        exact release_view_down (OD := Commonware.RawBytes.callerOwners) hrec1 hlk2
          hone2 Q') Q
    have hsp : Spared hs v ((v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩).setCell
        refs.id ⟨Cell.enc (Atomic.wrapSub u2 1), lk2⟩) :=
      (spared_count hk hs).trans (spared_count hlk2 hs)
    have hun : Unmoved hs v ((v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩).setCell
        refs.id ⟨Cell.enc (Atomic.wrapSub u2 1), lk2⟩) := fun x hx =>
      (unmoved_count hlk2 hs x hx).trans (unmoved_count (u' := Atomic.wrapSub u ⟨1⟩) hk hs x hx)
    have hemp : ∀ r0, EmptiedAt v r0 →
        ((v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩).setCell
          refs.id ⟨Cell.enc (Atomic.wrapSub u2 1), lk2⟩).cells[r0]? = v.cells[r0]? := by
      intro r0 h0
      rw [(onlyIn_setCell _ refs.id _).2.2 r0 (by simpa using h0.ne_usize hu2),
        (onlyIn_setCell v c.id _).2.2 r0 (by simpa using h0.ne_usize hcu)]
    by_cases htr : 1 ≤ tokens D (lessOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩)
        ⟨(H1 ++ H2) ++ [(i, .token bo.owner._0)], g.over⟩) ((H1 ++ H2).map (·.2)) r'
    · -- Another token keeps the record.
      have hl2 := live_token_down hlL rfl hrec1 htr hCU
      exact ⟨_, hwp, ⟨H1 ++ H2, g.over⟩, bufsAt_rest hl2 hi hhs, hsp, hun,
        fun c' hc' => own_rest hheld hc', hemp⟩
    · -- References past the limit hold the rest of the raw count: one becomes a held token.
      have hinvL : Rep.Inv D (lessOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩)
          ⟨(H1 ++ H2) ++ [(i, H.token bo.owner._0)], g.over⟩)
          (((H1 ++ H2) ++ [(i, H.token bo.owner._0)]).map (fun e : Nat × H => e.2)) = true :=
        hlL.1
      obtain ⟨-, hcoL, -, -, -⟩ := inv_parts hinvL
      have hrecLL : recordAt D (lessOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩)
          ⟨(H1 ++ H2) ++ [(i, .token bo.owner._0)], g.over⟩) bo.owner._0 =
          some (r', ⟨refs, .native (.into a bb lay.size 0) lay⟩) := by
        have hallL : ∀ a', allocOf (lessOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩)
            ⟨(H1 ++ H2) ++ [(i, .token bo.owner._0)], g.over⟩) a' =
            allocOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) a' :=
          allocOf_cellsLess D _ g.over
        rw [recordAt_shape hallL]; exact hrec1
      have hwbL : bo.owner._0 ∈
          (((H1 ++ H2) ++ [(i, H.token bo.owner._0)]).map (fun e : Nat × H => e.2)).filterMap
          (wordOf (lessOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩)
            ⟨(H1 ++ H2) ++ [(i, H.token bo.owner._0)], g.over⟩)) :=
        List.mem_filterMap.mpr ⟨H.token bo.owner._0, by simp, rfl⟩
      have hcntL : countAt (lessOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩)
          ⟨(H1 ++ H2) ++ [(i, H.token bo.owner._0)], g.over⟩) refs =
          some (tokens D (lessOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩)
            ⟨(H1 ++ H2) ++ [(i, H.token bo.owner._0)], g.over⟩)
            (((H1 ++ H2) ++ [(i, H.token bo.owner._0)]).map (fun e : Nat × H => e.2)) r') :=
        countsOk_word hcoL hwbL hrecLL
      have hmapL : ((H1 ++ H2) ++ [(i, H.token bo.owner._0)]).map (·.2) =
          (H1 ++ H2).map (·.2) ++ [.token bo.owner._0] := by simp
      rw [hmapL, tokens_snoc_token hrecLL] at hcntL
      have ht0 : tokens D (lessOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩)
          ⟨(H1 ++ H2) ++ [(i, .token bo.owner._0)], g.over⟩) ((H1 ++ H2).map (·.2)) r' = 0 := by
        omega
      have hlow : countAt (lessOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩)
          ⟨(H1 ++ H2) ++ [(i, .token bo.owner._0)], g.over⟩) refs =
          some (u2.val.toNat - overIn D (cellsOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩),
            lk⟩)) g.over refs.id) := by
        unfold lessOf; rw [countAt_cellsLess]; unfold countAt; rw [hu21]; rfl
      rw [hlow, ht0, Option.some.injEq] at hcntL
      have hov : 0 < overIn D (cellsOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩))
          g.over refs.id := by omega
      obtain ⟨o', ho', hoc'⟩ := exists_over_of_pos hov
      have htL : tokens D (lessOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩)
          ⟨(H1 ++ H2) ++ [(i, H.token bo.owner._0)], g.over⟩)
          (((H1 ++ H2) ++ [(i, H.token bo.owner._0)]).map (fun e : Nat × H => e.2)) r' = 1 := by
        rw [hmapL, tokens_snoc_token hrecLL, ht0]
      have hv : tokens D (lessOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩)
          ⟨(H1 ++ H2) ++ [(i, H.token bo.owner._0)], g.over⟩)
          (((H1 ++ H2) ++ [(i, H.token bo.owner._0)]).map (fun e : Nat × H => e.2)) r' ≤
          isizeMax := by
        rw [htL]; decide
      have hl2 := live_token_over hlL rfl hrec1 ho' hoc' hv hCU
      refine ⟨_, hwp, _, ⟨hl2, ?_, ?_⟩, hsp, hun, ?_, hemp⟩
      · rintro ⟨h, hm⟩
        exact hi ⟨h, List.mem_of_mem_erase hm⟩
      · obtain ⟨rest0, hp0⟩ := hhs
        refine ⟨rest0 ++ [(o'.1, H.token bo.owner._0)], ?_⟩
        rw [← List.append_assoc]
        exact hp0.append_right _
      · intro c' hc'
        have hc'' : H.own c' ∈ ((H1 ++ H2) ++ [(o'.1, H.token bo.owner._0)]).map
            (fun e : Nat × H => e.2) := hc'
        rw [List.map_append] at hc''
        rcases List.mem_append.mp hc'' with h | h
        · exact own_rest hheld h
        · simp at h

/-! ## The laws without a premise -/

/--
`DropBufExternalOne`: under an external record word whose raw count is 1 the generated
`IoBuf::drop` empties the record, drops the `Bytes` it keeps, then frees the record. The other
handles stay valid, are spared and show the same bytes.
Premises: as `DropBufExternalOne` states.
Outcomes: ok only. No panic, no UB, no crash, no divergence.
-/
theorem drop_buf_external_one : DropBufExternalOne :=
  drop_buf_external_one_of share_native_last

/--
`drop_buf` of `Std/BufferLawsOps.lean` over the generated `IoBuf::drop`: the other handles stay
valid, are spared and show the same bytes. Every owner word and raw count.
Premise: the handle is valid with `hs`.
Outcomes: ok only. No panic, no UB, no crash, no divergence.
-/
theorem drop_buf_law {w : World} {b : IoBuf} {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w :=
  drop_buf_of_share share_native_last hb

/--
`bytes_drop` of `Std/BufferLawsBytes.lean` for the raw-memory `Bytes` over the generated
`Bytes::drop`: the other handles stay valid, are spared and show the same bytes. Every kind and
share count.
Premise: `b` is valid with `hs`.
Outcomes: ok only. No panic, no UB, no crash, no divergence.
-/
theorem bytes_drop_law {w : World} {b : Bytes} {hs : List Handle}
    (hb : Bufs w (.bytes b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w :=
  bytes_drop_law_of share_native_last hb

end Commonware.LawProof

