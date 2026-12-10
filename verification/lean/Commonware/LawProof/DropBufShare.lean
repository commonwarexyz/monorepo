import Commonware.LawProof.DropBufNative

/-!
# `drop_buf` at a shared count whose other tokens are `from_owner` shares

The drop of a held `IoBuf` at raw count `u + 1 >= 2` takes one from its record's count. When no
other held handle has its word, the other tokens of the record are `from_owner` shares: `Bytes`
made from an `IoBuf` of the record (`ownerShares`). The record stays named through them, so
`Inv` holds without the dropped handle at count `u`: the case `LiveShareDown` of `drop_buf`.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## Who names a record -/

/-- Two words that name the same record are one word. -/
theorem word_eq_of_record {v : World} {w1 w2 : Ptr} {r : Nat} {rec1 rec2 : RecordV}
    (h1 : recordAt D v w1 = some (r, rec1)) (h2 : recordAt D v w2 = some (r, rec2)) :
    w1 = w2 := by
  obtain ⟨b1, x1, -, -, rfl, hx1, -, hb1, -⟩ := record_val h1
  obtain ⟨b2, x2, -, -, rfl, hx2, -, hb2, -⟩ := record_val h2
  rw [hx1] at hx2
  cases hx2
  rw [← hb1, ← hb2]

/-- A valid handle whose word names record `r` holds the word of `r`. -/
theorem wordOf_of_names {v : World} {h : H} (hr : repH D v h = true) {r : Nat} {word : Ptr}
    {rec : RecordV} (hn : recordId (wordOf v h) = some r)
    (hrec : recordAt D v word = some (r, rec)) : wordOf v h = some word := by
  cases hw : wordOf v h with
  | none => rw [hw] at hn; cases hn
  | some wy =>
    rw [hw] at hn
    obtain ⟨r', b', s', rfl⟩ : ∃ r' b' s', wy = .into r' b' s' 0 :=
      Classical.byContradiction fun hne => by
        rw [recordId_none_of fun r b s he => hne ⟨r, b, s, he⟩] at hn
        cases hn
    cases hra : recordAt D v (.into r' b' s' 0) with
    | some q =>
      obtain ⟨r2, rec2⟩ := q
      obtain ⟨⟨b2, s2, hw2⟩, -, -⟩ := recordAt_spec hra
      cases hw2
      have hrr : r' = r := by simpa [recordId] using hn
      subst hrr
      rw [word_eq_of_record hra hrec]
    | none =>
      exfalso
      cases h with
      | buf p n c =>
        simp only [wordOf] at hw
        simp only [repH, hw, Option.any_some] at hr
        unfold repBuf repBufCore at hr
        simp [hra] at hr
      | bufMut p n cap wd =>
        simp only [wordOf, Option.some.injEq] at hw
        subst hw
        unfold repH repMut at hr
        simp [hra] at hr
      | token wd =>
        simp only [wordOf, Option.some.injEq] at hw
        subst hw
        unfold repH at hr
        simp [hra] at hr
      | bytes _ => simp [wordOf] at hw
      | own _ => simp [wordOf] at hw
      | arc _ => simp [wordOf] at hw
      | weak _ => simp [wordOf] at hw

/-- The record that a `from_owner` share names is a native record: `repBytes` asks the owner's
view be one that `repBufCore` accepts. -/
theorem share_record {v : World} {l : List H} (hreps : ∀ y ∈ l, repH D v y = true)
    {s : Nat × Ptr} (hs : s ∈ ownerShares D v l) {r : Nat} (hsr : recordId (some s.2) = some r) :
    ∃ refs base lay, recordAt D v s.2 = some (r, ⟨refs, .native base lay⟩) := by
  unfold ownerShares at hs
  rw [mem_dedup, List.mem_filterMap] at hs
  obtain ⟨bb, hbb, hs⟩ := hs
  have hrb := repBytes_of_allBytes hreps hbb
  obtain ⟨ptr, len, kind⟩ := bb
  cases kind with
  | owner tag val cnt =>
    cases ho : D.owner tag val with
    | none => simp [ho] at hs
    | some o =>
      simp only [ho, Option.map_some, Option.some.injEq] at hs
      subst hs
      unfold repBytes at hrb
      simp only [Bool.and_eq_true, ho] at hrb
      obtain ⟨-, -, ⟨hc, -⟩, -⟩ := hrb
      simp only at hsr ⊢
      obtain ⟨r', b', s', hw⟩ : ∃ r' b' s', o.word = .into r' b' s' 0 :=
        Classical.byContradiction fun hne => by
          rw [recordId_none_of fun r b s he => hne ⟨r, b, s, he⟩] at hsr
          cases hsr
      rw [hw] at hc hsr ⊢
      simp only [recordId, Option.some.injEq] at hsr
      subst hsr
      unfold repBufCore at hc
      cases hra : recordAt D v (.into r' b' s' 0) with
      | none => simp [hra] at hc
      | some q =>
        obtain ⟨r2, refs, st⟩ := q
        obtain ⟨⟨b2, s2, hw2⟩, -, -⟩ := recordAt_spec hra
        cases hw2
        cases st with
        | native base lay => exact ⟨refs, base, lay, rfl⟩
        | external _ => simp [hra] at hc
  | _ => simp at hs

/-- When a held handle that names record `r` is not its only token and no other held handle has
its word, a `from_owner` share names `r`. -/
theorem share_of_two {v : World} {l : List H} {x : H} (hreps : ∀ y ∈ l, repH D v y = true)
    {word : Ptr} {r : Nat} {rec : RecordV} (hrec : recordAt D v word = some (r, rec))
    (h2 : 2 ≤ tokens D v (l ++ [x]) r) (hz : ∀ z ∈ l, wordOf v z ≠ some word) :
    ∃ s ∈ ownerShares D v (l ++ [x]), recordId (some s.2) = some r := by
  unfold tokens at h2
  rw [List.filter_append, List.length_append] at h2
  have hf : (l.filter fun h => recordId (wordOf v h) == some r).length = 0 := by
    rw [List.length_eq_zero_iff, List.filter_eq_nil_iff]
    intro z hz' hzr
    have hzr' : recordId (wordOf v z) = some r := by simpa using hzr
    exact hz z hz' (wordOf_of_names (hreps z hz') hzr' hrec)
  have hx1 := List.length_filter_le (fun h => recordId (wordOf v h) == some r) [x]
  have hpos : 0 < ((ownerShares D v (l ++ [x])).filter
      fun s => recordId (some s.2) == some r).length := by
    simp only [List.length_singleton] at hx1
    omega
  obtain ⟨s, hs⟩ := List.exists_mem_of_length_pos hpos
  obtain ⟨hs1, hs2⟩ := List.mem_filter.mp hs
  exact ⟨s, hs1, by simpa using hs2⟩


/-! ## The count step down with a share twin -/

/-- (K) `fetch_sub(1)` on the count of the native record of an `IoBuf` at the end of
`l ++ [buf]`, while a `from_owner` share of `l` has the same word: `Inv` holds over `l`. The
step is `CountUp` from the world after to the world before. -/
theorem inv_drop_share {v v' : World} {l : List H} {p : Ptr} {n : Nat} {c : Atomic Ptr}
    {word : Ptr} {r : Nat} {refs : Atomic Usize} {base : Ptr} {lay : Layout} {u : Nat}
    (hinv : Inv D v (l ++ [.buf p n c]) = true)
    (hcw : cellAs (T := Ptr) v c.id = some word)
    (hrec : recordAt D v word = some (r, ⟨refs, .native base lay⟩))
    (hs : ∃ s ∈ ownerShares D v l, s.2 = word)
    (hu : CountUp v' v refs.id u) : Inv D v' l = true := by
  obtain ⟨hrep, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have ha : ∀ a, allocOf v' a = allocOf v a := fun a => (hu.alloc a).symm
  have hw : ∀ h, wordOf v' h = wordOf v h := fun h => (hu.word h).symm
  have hwl : ∀ h ∈ l, wordOf v' h = wordOf v h := fun h _ => hw h
  have hxb : namedOf (H.buf p n c) = none := rfl
  have hxi : innerOf D v (H.buf p n c) = none := by
    unfold innerOf
    simp [wordOf, hcw, hrec]
  have hos : ownerShares D v (l ++ [H.buf p n c]) = ownerShares D v l := by
    have := ownerShares_remove (D' := D) (w := v) (l1 := l) (l2 := []) hxb hxi
    simpa using this.symm
  have hsepl : Separate D v l = true := by
    have := separate_remove (l1 := l) (l2 := []) hsep hxb hxi
    simpa using this
  have hdisl : disjoint D v l = true := by
    have := disjoint_remove (l1 := l) (l2 := []) (x := H.buf p n c) hdis
    simpa using this
  have hshl : sharesOk D v l = true := by
    have := sharesOk_remove (D' := D) (w := v) (l1 := l) (l2 := []) hxb hxi
    simp only [List.append_nil] at this
    rw [this]; exact hsh
  obtain ⟨s, hsm, hsw⟩ := hs
  have hwsh : word ∈ (ownerShares D v l).map (·.2) := List.mem_map.mpr ⟨s, hsm, hsw⟩
  have hrr : (r, (⟨refs, .native base lay⟩ : RecordV)) ∈ records D v l :=
    mem_records (List.mem_append_right _ hwsh) hrec
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
  have hxr : recordId (wordOf v (H.buf p n c)) = some r := by
    simp [wordOf, hcw, hword, recordId]
  have hwords' : word ∈ (l ++ [H.buf p n c]).filterMap (wordOf v) :=
    List.mem_filterMap.mpr ⟨_, List.mem_append_right _ (List.mem_singleton_self _), hcw⟩
  have hrr' : (r, (⟨refs, .native base lay⟩ : RecordV)) ∈ records D v (l ++ [H.buf p n c]) :=
    mem_records (List.mem_append_left _ hwords') hrec
  have hold : countAt v' refs = some u := (countAt_id rfl).trans hu.old
  have hnew : countAt v refs = some (u + 1) := (countAt_id rfl).trans hu.new
  have htx : tokens D v (l ++ [H.buf p n c]) r = tokens D v l r + 1 := by
    unfold tokens
    rw [hos, List.filter_append, List.length_append]
    have : ([H.buf p n c].filter fun h => recordId (wordOf v h) == some r).length = 1 := by
      simp [hxr]
    omega
  have hv : u + 1 = tokens D v l r + 1 := by
    have e := countsOk_word hco hwords' hrec
    rw [hnew, htx] at e
    exact Option.some.inj e
  have hu1 : 1 ≤ u := by
    have : 0 < ((ownerShares D v l).filter fun s => recordId (some s.2) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨s, hsm, by simp [hsw, hword, recordId]⟩
    unfold tokens at hv
    omega
  have hmax : u + 1 ≤ maxRefcount + 1 := by
    have hx := hrep (H.buf p n c) (List.mem_append_right _ (List.mem_singleton_self _))
    simp only [repH, hcw, Option.any_some] at hx
    unfold repBuf at hx
    rw [hrec] at hx
    have hcore : repBufCore D v p n word = true := by simpa using hx
    subst hword
    unfold repBufCore at hcore
    simp only [Bool.and_eq_true, hrec] at hcore
    obtain ⟨-, hc1, -⟩ := hcore
    rw [hnew] at hc1
    simp only [Option.any_some, countOk, Bool.and_eq_true, decide_eq_true_eq] at hc1
    exact hc1.2

  -- the three ways Rep reads a count agree
  have hok : ∀ c, (countAt v' c).any countOk = (countAt v c).any countOk := by
    intro c
    by_cases hc : c.id = refs.id
    · rw [countAt_id (v := v') hc, countAt_id (v := v) hc, ← countAt_id (c := refs) rfl,
        ← countAt_id (v := v) (c := refs) rfl, hold, hnew]
      have e1 : countOk u = true := by
        simp only [countOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      have e2 : countOk (u + 1) = true := by
        simp only [countOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      rw [Option.any_some, Option.any_some, e1, e2]
    · rw [hu.other c hc]
  have hshr : ∀ c, (countAt v' c).any shareCountOk = (countAt v c).any shareCountOk := by
    intro c
    by_cases hc : c.id = refs.id
    · rw [countAt_id (v := v') hc, countAt_id (v := v) hc, ← countAt_id (c := refs) rfl,
        ← countAt_id (v := v) (c := refs) rfl, hold, hnew]
      simp only [maxRefcount] at hmax
      have e1 : shareCountOk u = true := by
        simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      have e2 : shareCountOk (u + 1) = true := by
        simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      rw [Option.any_some, Option.any_some, e1, e2]
    · rw [hu.other c hc]
  have hone : ∀ h ∈ l, ∀ p n cap wd, h = .bufMut p n cap wd → ∀ r' rec',
      recordAt D v wd = some (r', rec') →
        (countAt v' rec'.refs == some 1) = (countAt v rec'.refs == some 1) := by
    intro h hh p' n' cap wd hhe r' rec' hr'
    by_cases hc : rec'.refs.id = refs.id
    · have hwd : wd ∈ l.filterMap (wordOf v) :=
        List.mem_filterMap.mpr ⟨h, hh, by rw [hhe]; rfl⟩
      have hrr2 : (r', rec') ∈ records D v l := mem_records (List.mem_append_left _ hwd) hr'
      have her : r' = r := record_of_count hsepl hrr2 hrr hc
      obtain ⟨⟨b1, s1, hwd1⟩, -, -⟩ := recordAt_spec hr'
      have h2 : 2 ≤ u := by
        have := tokens_share (D' := D) (w := v) hh (by rw [hhe, hwd1, her]; rfl) hsm
          (by simp [hsw, hword, recordId])
        omega
      rw [countAt_id (v := v') hc, countAt_id (v := v) hc, ← countAt_id (c := refs) rfl,
        ← countAt_id (v := v) (c := refs) rfl, hold, hnew]
      have e1 : (some u == some 1) = false := by
        rw [beq_eq_false_iff_ne, ne_eq, Option.some.injEq]; omega
      have e2 : (some (u + 1) == some 1) = false := by
        rw [beq_eq_false_iff_ne, ne_eq, Option.some.injEq]; omega
      rw [e1, e2]
    · rw [hu.other _ hc]

  -- Rep of every handle
  have hrep' : ∀ h ∈ l, repH D v' h = true := fun h hh =>
    repH_reads (Nat.le_of_eq hu.len) ha hok hshr (hw h)
      (fun p n cap wd he r' rec' hr' => hone h hh p n cap wd he r' rec' hr')
      (hrep h (List.mem_append_left _ hh))

  -- every record counts its tokens: one fewer for r
  have hco' : countsOk D v' l = true := by
    unfold countsOk
    rw [List.all_eq_true]
    intro word0 hw0
    rw [words_shape hwl, ownerShares_shape ha hwl] at hw0
    have hw0' : word0 ∈ (l ++ [H.buf p n c]).filterMap (wordOf v) ++
        (ownerShares D v (l ++ [H.buf p n c])).map (·.2) := by
      rw [hos, List.filterMap_append]
      rcases List.mem_append.mp hw0 with h | h
      · exact List.mem_append_left _ (List.mem_append_left _ h)
      · exact List.mem_append_right _ h
    have hchk := (List.all_eq_true.mp hco) word0 hw0'
    rw [recordAt_shape ha]
    revert hchk
    rcases h0 : recordAt D v word0 with _ | ⟨r0', rec0⟩
    · cases recordId (some word0) <;> simp
    · obtain ⟨⟨b1, s1, hw1⟩, -, -⟩ := recordAt_spec h0
      subst hw1
      simp only [recordId]
      rw [tokens_shape ha hwl]
      intro hchk
      by_cases her : r0' = r
      · subst her
        have he := recordAt_same h0 hrec
        subst he
        rw [hold]
        rw [hnew, htx, beq_iff_eq, Option.some.injEq] at hchk
        simp only [beq_iff_eq, Option.some.injEq]
        omega
      · have hc : rec0.refs.id ≠ refs.id := fun e =>
          her (record_of_count hsep (mem_records hw0' h0) hrr' e)
        rw [← hu.other _ hc]
        have hne : recordId (wordOf v (H.buf p n c)) ≠ some r0' := by
          rw [hxr]; exact fun e => her (Option.some.inj e).symm
        have e := tokens_remove (D' := D) (w := v) (l1 := l) (l2 := []) hxb hxi hne
        simp only [List.append_nil] at e
        rw [← e] at hchk
        exact hchk

  -- every share counts its Bytes: no share counts in the record's cell
  have hsh' : sharesOk D v' l = true := by
    unfold sharesOk at hshl ⊢
    rw [allBytes_shape ha hwl]
    rw [List.all_eq_true] at hshl ⊢
    intro b hb
    have hcb := hshl b hb
    revert hcb
    cases hk : b.kind.count? with
    | none => exact id
    | some c' =>
      simp only []
      rw [← hu.other c' (share_ne_record hsepl hrr hb hk)]
      exact id
  have hdis' : disjoint D v' l = true := by rw [disjoint_shape ha hwl]; exact hdisl
  have hsep' : Separate D v' l = true := by rw [separate_shape ha hwl]; exact hsepl
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  exact ⟨⟨⟨⟨hrep', hco'⟩, hsh'⟩, hdis'⟩, hsep'⟩


/-! ## The counting layer -/

/--
The case `LiveShareDown` of `drop_buf`: `fetch_sub(1)` on the count of the record of an `IoBuf`
that task `i` holds last, when no other held handle has its word and the record has another
token: that token is a `from_owner` share, and the counting layer holds without the dropped
handle.
Premises: as `LiveShareDown` states.
Outcomes: a statement about worlds.
-/
theorem live_share_down : LiveShareDown := by
  intro w w' g rest i p n c word r rec u hl hg hcw hrec h2 hz hu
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
  have hxw' : wordOf (cellsLess D (cellsOf w) g.over) (H.buf p n c) = some word := hcw'
  obtain ⟨hreps, hco, -, -, hsep⟩ := inv_parts hinv

  -- The other token is a from_owner share with the word, and the record is native.
  have h2' : 2 ≤ tokens D (cellsLess D (cellsOf w) g.over) (rest.map (·.2) ++ [H.buf p n c]) r := by
    have e := h2
    unfold lessOf at e
    rw [hh] at e
    exact e
  obtain ⟨s, hsm, hsr⟩ := share_of_two (fun y hy => hreps y (List.mem_append_left _ hy)) hrec' h2'
    (fun z hzm hzw => hz z hzm ((hwW z).symm.trans hzw))
  obtain ⟨refs, base, lay, hrs⟩ := share_record hreps hsm hsr
  have hsw : s.2 = word := word_eq_of_record hrs hrec'
  rw [hsw] at hrs
  have hrecn : rec = ⟨refs, .native base lay⟩ := recordAt_same hrec' hrs
  subst hrecn
  have hxi : innerOf D (cellsLess D (cellsOf w) g.over) (H.buf p n c) = none := by
    unfold innerOf
    simp [wordOf, hcw', hrec']
  have hos : ownerShares D (cellsLess D (cellsOf w) g.over) (rest.map (·.2) ++ [H.buf p n c]) =
      ownerShares D (cellsLess D (cellsOf w) g.over) (rest.map (·.2)) := by
    have := ownerShares_remove (D' := D) (w := cellsLess D (cellsOf w) g.over)
      (l1 := rest.map (·.2)) (l2 := []) (x := H.buf p n c) rfl hxi
    simpa using this.symm
  rw [hos] at hsm

  -- The count step read in the lowered worlds.
  have hwords : word ∈ (rest.map (·.2) ++ [H.buf p n c]).filterMap
      (wordOf (cellsLess D (cellsOf w) g.over)) :=
    List.mem_filterMap.mpr ⟨_, List.mem_append_right _ (List.mem_singleton_self _), hxw'⟩
  have hcnt := countsOk_word hco hwords hrec'
  have hlow : countAt (cellsLess D (cellsOf w) g.over) refs =
      some (u + 1 - overIn D (cellsOf w) g.over refs.id) := by
    rw [countAt_cellsLess, (countAt_id rfl).trans hu.new]
    rfl
  have hoc : overCell D (cellsOf w') = overCell D (cellsOf w) :=
    overCell_shape fun a => (hu.alloc a).symm
  have hin : overIn D (cellsOf w') g.over refs.id = overIn D (cellsOf w) g.over refs.id := by
    unfold overIn; rw [hoc]
  have hm : overIn D (cellsOf w') g.over refs.id ≤ u := by
    rw [hlow] at hcnt
    have := Option.some.inj hcnt
    rw [hin]
    omega
  have hu' := countUp_lower (D' := D) hu g.over hm
  have hinv' := inv_drop_share hinv hcw' hrec' ⟨s, hsm, hsw⟩ hu'

  -- The counts the references past the limit keep apart from: the same cells.
  have ha1 : ∀ a, allocOf (cellsOf w') a = allocOf (cellsOf w) a := fun a => (hu.alloc a).symm
  have hp1 : ∀ a, cellAs (T := Ptr) (cellsOf w') a = cellAs (T := Ptr) (cellsOf w) a :=
    fun a => (hu.ptr a).symm
  have hov : overApart D (cellsOf w') ⟨rest, g.over⟩ = true := by
    have hap := ((Bool.and_eq_true _ _).mp harc).2
    have hlen : (cellsOf w).cells.length ≤ (cellsOf w').cells.length := Nat.le_of_eq hu.len
    refine overApart_mono hap (fun _ he => he)
      (fun e he => overStays_ext ((overApart_iff.mp hap).2 e he) (fun c _ => ha1 c) hlen) hlen
      fun y hy => .inl ?_
    rw [heldClaims_eq (fun x _ => claimsH_congr ha1 hp1 x)] at hy
    rw [hh, heldClaims_append]
    exact List.mem_append_left _ hy
  have hrr : (r, (⟨refs, .native base lay⟩ : RecordV)) ∈ records D (cellsLess D (cellsOf w) g.over)
      (rest.map (·.2) ++ [H.buf p n c]) :=
    mem_records (List.mem_append_left _ hwords) hrec'
  have hshc : countCells D (cellsLess D (cellsOf w) g.over) (rest.map (·.2) ++ [H.buf p n c]) =
      countCells D (cellsOf w) (rest.map (·.2) ++ [H.buf p n c]) :=
    countCells_shape (fun a => allocOf_cellsLess D w g.over a) (fun h _ => hwW h)
  have hkc : refs.id ∈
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
    obtain ⟨harc, hapart⟩ := (Bool.and_eq_true _ _).mp harc
    rw [hg] at harc
    refine (Bool.and_eq_true _ _).mpr ⟨?_, hov⟩
    have hap : ∀ e ∈ g.over, ((arcCell e.2).all fun d =>
        !((countCells D (cellsOf w) (rest.map (·.2) ++ [H.buf p n c])).map (·.1)).contains d)
          = true := by
      intro e he
      have h1 := (overApart_mem hapart he).1
      rw [hh] at h1
      exact h1
    rw [List.all_eq_true] at harc ⊢
    have hne : ∀ (j : Nat) (h : H) (d : Atomic Usize), arcCell h = some d.id →
        (j, h) ∈ rest ++ [(i, .buf p n c)] ++ g.over → d.id ≠ refs.id := by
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


/-! ## The law with one case open -/

/--
`drop_buf` of `Std/BufferLawsOps.lean` over the generated `IoBuf::drop`, with its one open case
as the premise: an external record whose raw count is 1. The other handles stay valid, are
spared and show the same bytes.
Premises: `DropBufExternalOne`, and the handle is valid with `hs`.
Outcomes: ok only. No panic, no UB, no crash, no divergence, in every case but the premise's.
-/
theorem drop_buf_of_external (hext : DropBufExternalOne) {w : World} {b : IoBuf}
    {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Spared hs w w' ∧ Unmoved hs w w' } w :=
  drop_buf_of drop_buf_desc drop_buf_native_one hext live_share_down hb

end Commonware.LawProof
