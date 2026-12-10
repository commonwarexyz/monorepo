import Commonware.LawProof.Localize
import Commonware.LawProof.BlockRec
import Commonware.LawProof.Extend
import Commonware.LawProof.Frame
import Commonware.LawProof.MutOver
import Commonware.LawProof.PutSlice

/-!
# Joining valid handle lists over the generated buffers

`Std/BufferLawsJoin.lean` states `bufs_join_mut`: valid `IoBufMut` handles `ms` join valid
handles `hs` whose cells they do not reach. Over the generated buffers `Bufs` names a ghost in
which one task holds the handles. The proof builds one ghost for both lists.

```text
 Bufs w hs, ghost g       bufsAt_localize (L2)     ghost g' of hs: every entry, held or past
                          ------------------->      the limit, reaches only cells of foot w hs
 Bufs w [m], ghost g1     Rep of m, raw count       m reaches only cells of foot w [m], which
                          (raw_count_mut)           no reference past the limit lowers
 g' with m held           inv_addMut, arcsOk_add    Live: m is apart from every entry of g'
```

A list of `IoBufMut` handles joins one handle at a time: in a valid list the cells of an
`IoBufMut` are no cells of the other handles (`mut_foot_apart`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf

/-! ## The lists of `Inv` lie in the footprints of the handles -/

section InFoot

variable {v : World} {l : List H}

/-- The views a handle reaches are cells of its footprint. -/
theorem viewAllocs_footH (y : H) : ∀ a ∈ viewAllocs D v y, a ∈ footH D v y := by
  intro a ha
  unfold viewAllocs at ha
  rcases List.mem_append.mp ha with ha | ha
  · exact viewAlloc_footH (Option.mem_toList.mp ha)
  · obtain ⟨b, hb, hab⟩ := List.mem_flatMap.mp ha
    obtain ⟨y', hy', hsub⟩ := bytesCells_in_foot hb
    rw [List.mem_singleton.mp hy'] at hsub
    apply hsub
    unfold bytesCells
    rcases List.mem_append.mp hab with h1 | h1
    · exact List.mem_append_left _ h1
    · refine List.mem_append_right _ ?_
      obtain ⟨ptr, len, kind⟩ := b
      cases kind with
      | static => simp at h1
      | heap base l' cnt => simp at h1
      | owner tag val cnt =>
        simp only at h1 ⊢
        cases ho : D.owner tag val with
        | none => rw [ho] at h1; cases h1
        | some o =>
          rw [ho] at h1
          simp only [Option.bind_some] at h1
          exact List.mem_cons_of_mem _ (List.mem_append_left _ h1)

/-- The block a handle owns alone is a cell of its footprint. -/
theorem soleAlloc_footH {y : H} {a : Nat} (h : soleAlloc v y = some a) : a ∈ footH D v y := by
  unfold soleAlloc at h
  split at h
  · simp only [Option.some.injEq] at h; subst h; exact List.mem_cons_self
  · split at h
    · simp only [Option.some.injEq] at h; subst h; exact viewAlloc_footH rfl
    · cases h
  · split at h
    · simp only [Option.some.injEq] at h; subst h; exact viewAlloc_footH rfl
    · cases h
  · simp only [Option.some.injEq] at h; subst h; exact viewAlloc_footH rfl
  · cases h

/-- The cells of a record a handle of a list names lie in the footprint of a handle of the
list. -/
theorem records_in_foot {r : Nat} {rec : RecordV} (hm : (r, rec) ∈ records D v l) :
    ∃ y ∈ l, ∀ c ∈ recordCells D v r, c ∈ footH D v y := by
  unfold records at hm
  rw [mem_dedup] at hm
  obtain ⟨word, hw, hr⟩ := List.mem_filterMap.mp hm
  rcases List.mem_append.mp hw with hw | hw
  · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw
    exact ⟨y, hy, fun c hc => recordFoot_in_foot hyw hr (recordFoot_cells hc)⟩
  · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw
    exact shareCells_in_foot hs hr

theorem recordIds_in_foot {c : Nat} (hc : c ∈ (records D v l).map (·.1)) :
    ∃ y ∈ l, c ∈ footH D v y := by
  obtain ⟨⟨r, rec⟩, hm, rfl⟩ := List.mem_map.mp hc
  obtain ⟨y, hy, hsub⟩ := records_in_foot hm
  have hro : recordOf D v r = some rec := by
    unfold records at hm
    rw [mem_dedup] at hm
    obtain ⟨word, -, hr⟩ := List.mem_filterMap.mp hm
    exact (recordAt_spec hr).2.1
  exact ⟨y, hy, hsub _ (recordCells_self hro).1⟩

theorem claims_in_foot {c : Nat} (hc : c ∈ (claims D v l).map (·.2)) :
    ∃ y ∈ l, c ∈ footH D v y := by
  rw [claims_blocks] at hc
  simp only [List.mem_append] at hc
  rcases hc with ((hc | hc) | hc) | hc
  · obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
    unfold descBlock at hyc
    split at hyc
    · exact ⟨y, hy, viewAlloc_footH hyc⟩
    · cases hyc
  · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
    obtain ⟨⟨cid, o⟩, ho, hok⟩ := List.mem_filterMap.mp hk
    simp only at hok
    split at hok
    · cases hp : allocId o.ptr with
      | none => rw [hp] at hok; cases hok
      | some a =>
        rw [hp] at hok
        simp only [Option.map_some, Option.some.injEq] at hok
        subst hok
        unfold ownerViews at ho
        rw [mem_dedup, List.mem_filterMap] at ho
        obtain ⟨b, hb, hbo⟩ := ho
        obtain ⟨y, hy, hsub⟩ := bytesCells_in_foot hb
        refine ⟨y, hy, hsub _ ?_⟩
        obtain ⟨ptr, len, kind⟩ := b
        cases kind with
        | owner tag val cnt =>
          cases hD : D.owner tag val with
          | none => simp [hD] at hbo
          | some o' =>
            simp only [hD, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hbo
            obtain ⟨-, rfl⟩ := hbo
            simp [bytesCells, hD, hp]
        | _ => simp at hbo
    · cases hok
  · obtain ⟨⟨r, rec⟩, hm, hrc⟩ := List.mem_filterMap.mp hc
    obtain ⟨y, hy, hsub⟩ := records_in_foot hm
    refine ⟨y, hy, hsub _ ?_⟩
    have hro : recordOf D v r = some rec := by
      unfold records at hm
      rw [mem_dedup] at hm
      obtain ⟨word, -, hr⟩ := List.mem_filterMap.mp hm
      exact (recordAt_spec hr).2.1
    obtain ⟨refs, st⟩ := rec
    cases st with
    | native base lay => exact (recordCells_self hro).2.2 base lay rfl c hrc
    | external _ => cases hrc
  · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
    rw [mem_dedup, List.mem_filterMap] at hk
    obtain ⟨b, hb, hbk⟩ := hk
    obtain ⟨y, hy, hsub⟩ := bytesCells_in_foot hb
    refine ⟨y, hy, hsub _ ?_⟩
    obtain ⟨ptr, len, kind⟩ := b
    cases kind with
    | heap base lay cnt =>
      cases hp : allocId base with
      | none => simp [hp] at hbk
      | some a =>
        simp only [hp, Option.map_some, Option.some.injEq] at hbk
        subst hbk
        simp [bytesCells, hp]
    | _ => simp at hbk

theorem ownerCells_in_foot {c : Nat} (hc : c ∈ ownerCells l) :
    ∃ y ∈ l, c ∈ footH D v y := by
  unfold ownerCells at hc
  obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
  cases y with
  | buf p m cc =>
    simp only [Option.some.injEq] at hyc
    subst hyc
    exact ⟨_, hy, by simp [footH]⟩
  | _ => simp at hyc

theorem countCells_in_foot {c : Nat} (hc : c ∈ (countCells D v l).map (·.1)) :
    ∃ y ∈ l, c ∈ footH D v y := by
  obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
  exact countCell_in_foot hk

theorem arcCells_in_foot {c : Nat} (hc : c ∈ arcCells l) : ∃ y ∈ l, c ∈ footH D v y := by
  unfold arcCells at hc
  obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
  cases y with
  | arc cc =>
    simp only [arcCell, Option.some.injEq] at hyc; subst hyc; exact ⟨_, hy, by simp [footH]⟩
  | weak cc =>
    simp only [arcCell, Option.some.injEq] at hyc; subst hyc; exact ⟨_, hy, by simp [footH]⟩
  | _ => simp [arcCell] at hyc

theorem viewAllocL_in_foot {c : Nat} (hc : c ∈ l.filterMap viewAlloc) :
    ∃ y ∈ l, c ∈ footH D v y := by
  obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
  exact ⟨y, hy, viewAlloc_footH hyc⟩

theorem own_in_foot {c : Nat} (hc : H.own c ∈ l) : ∃ y ∈ l, c ∈ footH D v y :=
  ⟨_, hc, List.mem_cons_self⟩

end InFoot

/-! ## One more `IoBufMut` that reaches no cell of the others -/

section AddMut

variable {v : World}

/-- `Separate` with a handle of a native record put first whose block `a`, count cell and record
are no cells of `F`, which holds every cell the lists of `Separate` name for the others. -/
theorem separate_recCons_out {a b s o : Nat} {l : List H} {len cap : Nat} {word : Ptr} {r : Nat}
    {cnt : Atomic Usize} {base : Ptr} {lay : Layout} {F : List Nat} (hs : Separate D v l = true)
    (hrec : Rep.recordAt D v word = some (r, ⟨cnt, .native base lay⟩))
    (hba : allocId base = some a)
    (hB : ∀ x ∈ (claims D v l).map (·.2), x ∈ F) (hO : ∀ x ∈ ownerCells l, x ∈ F)
    (hC : ∀ x ∈ (countCells D v l).map (·.1), x ∈ F) (hA : ∀ x ∈ arcCells l, x ∈ F)
    (hW : ∀ x, H.own x ∈ l → x ∈ F) (hV : ∀ x ∈ l.filterMap viewAlloc, x ∈ F)
    (hR : ∀ x ∈ (records D v l).map (·.1), x ∈ F)
    (ha : a ∉ F) (hc : cnt.id ∉ F) (hr : r ∉ F) (hac : a ≠ cnt.id) (hcr : cnt.id ≠ r) :
    Separate D v (.bufMut (.into a b s o) len cap word :: l) = true := by
  have hfr : ∀ q ∈ records D v l, q.1 ≠ r := fun q hq he =>
    hr (he ▸ hR _ (List.mem_map_of_mem hq))
  have hab := allBytes_recCons (l := l) (p := .into a b s o) (len := len) (cap := cap) hrec
  have hre := records_recCons (l := l) (p := .into a b s o) (len := len) (cap := cap) hrec hfr
  have hcc := countCells_recCons (l := l) (p := .into a b s o) (len := len) (cap := cap) hrec hfr
  have hov := ownerViews_recCons (l := l) (p := .into a b s o) (len := len) (cap := cap) hrec
  have hdb : descBlock v (.bufMut (.into a b s o) len cap word) = none := by
    obtain ⟨⟨b', s', rfl⟩, -, -⟩ := recordAt_spec hrec
    rfl
  have hbl : ((claims D v (.bufMut (.into a b s o) len cap word :: l)).map (·.2)).Perm
      (a :: (claims D v l).map (·.2)) := by
    rw [claims_blocks, claims_blocks, hov, hre, hab]
    simp only [List.filterMap_cons, hdb, hba, List.append_assoc]
    have e : ∀ (X Y Z : List Nat), (X ++ (Y ++ a :: Z)).Perm (a :: (X ++ (Y ++ Z))) :=
      fun X Y Z => by rw [← List.append_assoc, ← List.append_assoc]; exact List.perm_middle
    exact e _ _ _
  have hmb : ∀ x, x ∈ (claims D v (.bufMut (.into a b s o) len cap word :: l)).map (·.2) ↔
      x = a ∨ x ∈ (claims D v l).map (·.2) := fun x => by
    rw [hbl.mem_iff, List.mem_cons]
  have hoc : ownerCells (.bufMut (.into a b s o) len cap word :: l) = ownerCells l := rfl
  have hac' : arcCells (.bufMut (.into a b s o) len cap word :: l) = arcCells l := rfl
  have hva : (H.bufMut (.into a b s o) len cap word :: l).filterMap viewAlloc =
      a :: l.filterMap viewAlloc := rfl
  have hc0 : cnt.id ∉ (countCells D v l).map (·.1) := fun h => hc (hC _ h)
  unfold Separate at hs ⊢
  rw [hcc, hoc, hac', hva, hre]
  simp only [List.map_cons, List.filterMap_cons]
  rw [dedup_cons_fresh hc0]
  simp only [Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    Bool.not_eq_true'] at hs ⊢
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := hs
  have hold : ∀ x, x ∈ ownerCells l ++ dedup ((countCells D v l).map (·.1)) ++
      dedup (arcCells l) → x ∈ F := fun x hx => by
    simp only [List.mem_append, mem_dedup] at hx
    rcases hx with (h | h) | h
    · exact hO _ h
    · exact hC _ h
    · exact hA _ h
  refine ⟨⟨⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩, h5⟩, ?_⟩
  · apply allDistinct_of_nodup
    rw [hbl.nodup_iff, List.nodup_cons]
    exact ⟨fun h => ha (hB _ h), allDistinct_nodup h1⟩
  · intro k hk k' hk'
    rcases List.mem_cons.mp hk with rfl | hk <;> rcases List.mem_cons.mp hk' with rfl | hk'
    · exact .inr rfl
    · left
      intro he
      simp only at he
      exact hc (by rw [he]; exact hC _ (List.mem_map_of_mem hk'))
    · left
      intro he
      simp only at he
      exact hc (by rw [← he]; exact hC _ (List.mem_map_of_mem hk))
    · exact h2 k hk k' hk'
  · apply allDistinct_of_nodup
    have hn := allDistinct_nodup h3
    rw [List.append_assoc] at hn
    rw [List.append_assoc, List.cons_append, List.perm_middle.nodup_iff, List.nodup_cons]
    refine ⟨fun h => hc (hold _ (by rw [List.append_assoc]; exact h)), hn⟩
  · intro x hx
    rw [← Bool.not_eq_true, List.contains_iff_mem]
    intro hm
    simp only [List.mem_append, List.mem_cons, hmb] at hm
    by_cases hx0 : x = cnt.id
    · subst hx0
      rcases hm with ((hm | hm) | hm | hm) | hm | hm
      · exact hac hm.symm
      · exact hc (hB _ hm)
      · exact hac hm.symm
      · exact hc (hV _ hm)
      · exact hcr hm
      · exact hc (hR _ hm)
    · have hx' : x ∈ ownerCells l ++ dedup ((countCells D v l).map (·.1)) ++
          dedup (arcCells l) := by
        simp only [List.mem_append, List.mem_cons, hx0, false_or] at hx ⊢
        exact hx
      have hxF := hold x hx'
      have h4x := h4 x hx'
      rw [← Bool.not_eq_true, List.contains_iff_mem] at h4x
      apply h4x
      simp only [List.mem_append]
      rcases hm with ((hm | hm) | hm | hm) | hm | hm
      · exact absurd (hm ▸ hxF) ha
      · exact .inl (.inl hm)
      · exact absurd (hm ▸ hxF) ha
      · exact .inl (.inr hm)
      · exact absurd (hm ▸ hxF) hr
      · exact .inr hm
  · intro x hx
    have hxF : x ∈ F := by
      obtain ⟨y, hy, hyx⟩ := List.mem_filterMap.mp hx
      cases y with
      | own c => simp only [Option.some.injEq] at hyx; subst hyx; exact hW _ hy
      | _ => simp at hyx
    have hxa : ¬ x = a := fun he => ha (he ▸ hxF)
    have hxc : ¬ x = cnt.id := fun he => hc (he ▸ hxF)
    have hxr : ¬ x = r := fun he => hr (he ▸ hxF)
    have h6x := h6 x hx
    rw [← Bool.not_eq_true, List.contains_iff_mem] at h6x ⊢
    intro hm
    apply h6x
    simp only [List.mem_append, List.mem_cons, hmb, hxa, hxc, hxr, false_or] at hm ⊢
    exact hm

/-- `Inv` with one more `IoBufMut` that reaches no cell of the handles of the list. -/
theorem inv_addMut {l : List H} {p : Ptr} {n cap : Nat} {word : Ptr}
    (hinv : Rep.Inv D v l = true) (hz : repMut D v p n cap word = true)
    (hap : ∀ y ∈ l, ∀ c ∈ footH D v (.bufMut p n cap word), c ∉ footH D v y) :
    Rep.Inv D v (l ++ [.bufMut p n cap word]) = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hrepZ : repH D v (.bufMut p n cap word) = true := hz
  by_cases hnull : cap = 0 ∧ word = .addr 0
  · obtain ⟨rfl, rfl⟩ := hnull
    obtain ⟨-, -, hn0, hnn⟩ := repMut_facts hz
    have hn : n = 0 := by omega
    subst hn
    cases p with
    | into a b s o => simp [repMut, noProv] at hz
    | addr d =>
      have hd0 : d ≠ 0 := by
        have := hnn rfl
        simpa [Ptr.isNull, Ptr.address] using this
      have hd : d ≤ usizeMax := by
        unfold repMut at hz
        simp only [Bool.and_eq_true, decide_eq_true_eq, provOk] at hz
        exact hz.1.2
      exact inv_null hinv hd0 hd
  · have hcap : 0 < cap ∨ word ≠ .addr 0 := by
      by_cases hc0 : cap = 0
      · exact .inr fun hw => hnull ⟨hc0, hw⟩
      · exact .inl (Nat.pos_of_ne_zero hc0)
    obtain ⟨a, b, s, o, rfl⟩ : ∃ a b s o, p = .into a b s o := by
      cases p with
      | into a b s o => exact ⟨a, b, s, o, rfl⟩
      | addr d =>
        exfalso
        cases word with
        | addr d' =>
          cases d' with
          | zero =>
            rcases hcap with hcap | hcap
            · unfold repMut at hz
              simp only [Bool.and_eq_true, beq_iff_eq] at hz
              omega
            · exact hcap rfl
          | succ d' => simp [repMut] at hz
        | into r b' s' o' =>
          unfold repMut at hz
          simp only [Bool.and_eq_true] at hz
          obtain ⟨-, hz⟩ := hz
          split at hz
          · simp only [Bool.and_eq_true] at hz
            simp [nativeView] at hz
          · cases hz
    have hp : allocId (Ptr.into a b s o) = some a := rfl
    obtain ⟨⟨xa, bl, hxa, hca⟩, hshape⟩ := repMut_shape hz hcap hp
    have ha : a ∈ footH D v (.bufMut (.into a b s o) n cap word) := by simp [footH, allocId]
    rcases hshape with ⟨d, rfl, hd⟩ | ⟨r, refs, base, lay, hrec, hc1, hbase⟩
    · -- a descriptor word: the block is the only cell
      have hsole : soleAlloc v (.bufMut (.into a b s o) n cap (.addr d)) = some a := by
        simp [soleAlloc, wordOf, hd]
      unfold Rep.Inv
      simp only [Bool.and_eq_true, List.all_eq_true]
      refine ⟨⟨⟨⟨fun y hy => ?_, countsOk_desc hco⟩, by rw [sharesOk_desc]; exact hsh⟩, ?_⟩,
        ?_⟩
      · rcases List.mem_append.mp hy with hy | hy
        · exact hreps y hy
        · rw [List.mem_singleton] at hy; subst hy; exact hrepZ
      · refine disjoint_snoc hdis (fun a' ha' y hy hm => ?_) (fun i hi a' ei ha' hm => ?_)
        · rw [hsole, Option.some.injEq] at ha'
          subst ha'
          exact hap y hy _ ha (viewAllocs_footH y _ hm)
        · rw [viewAllocs_desc, List.mem_singleton] at hm
          subst hm
          exact hap hi (List.mem_of_getElem? ei) _ ha (soleAlloc_footH ha')
      · refine separate_desc hsep hd ?_ ?_ ?_ ?_ ?_
        · intro hm; obtain ⟨y, hy, hc⟩ := claims_in_foot hm; exact hap y hy _ ha hc
        · intro hm; obtain ⟨y, hy, hc⟩ := ownerCells_in_foot hm; exact hap y hy _ ha hc
        · intro hm; obtain ⟨y, hy, hc⟩ := countCells_in_foot hm; exact hap y hy _ ha hc
        · intro hm; obtain ⟨y, hy, hc⟩ := arcCells_in_foot hm; exact hap y hy _ ha hc
        · intro hm; obtain ⟨y, hy, hc⟩ := own_in_foot hm; exact hap y hy _ ha hc
    · -- a record word: the block, the record and its count, put first
      have hro : recordOf D v r = some ⟨refs, .native base lay⟩ := (recordAt_spec hrec).2.1
      have hrc : r ∈ footH D v (.bufMut (.into a b s o) n cap word) :=
        recordFoot_in_foot (y := .bufMut (.into a b s o) n cap word) rfl hrec
          (recordFoot_cells (recordCells_self hro).1)
      have hcc : refs.id ∈ footH D v (.bufMut (.into a b s o) n cap word) :=
        recordFoot_in_foot (y := .bufMut (.into a b s o) n cap word) rfl hrec
          (recordFoot_cells (recordCells_self hro).2.1)
      have hac : a ≠ refs.id := fun he => by
        have h1 := alloc_not_usize hxa
        rw [he] at h1
        unfold countAt at hc1
        rw [h1] at hc1
        cases hc1
      have hcr : refs.id ≠ r := fun he => by
        obtain ⟨x, ty, val, hx, -⟩ := recordOf_typed hro
        have h1 := alloc_not_usize hx
        rw [← he] at h1
        unfold countAt at hc1
        rw [h1] at hc1
        cases hc1
      have hfr : ∀ q ∈ records D v l, q.1 ≠ r := fun q hq he => by
        obtain ⟨y, hy, hc⟩ := recordIds_in_foot (List.mem_map_of_mem (f := (·.1)) hq)
        exact hap y hy _ hrc (he ▸ hc)
      have hF : ∀ c ∈ footH D v (.bufMut (.into a b s o) n cap word),
          c ∉ l.flatMap (footH D v) :=
        fun c hc hm => by
          obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hm
          exact hap y hy c hc hcy
      have hin : ∀ x, (∃ y ∈ l, x ∈ footH D v y) → x ∈ l.flatMap (footH D v) :=
        fun x ⟨y, hy, hx⟩ => List.mem_flatMap.mpr ⟨y, hy, hx⟩
      have hcons : Rep.Inv D v (.bufMut (.into a b s o) n cap word :: l) = true := by
        unfold Rep.Inv
        simp only [Bool.and_eq_true, List.all_eq_true]
        refine ⟨⟨⟨⟨fun y hy => ?_, countsOk_recCons hrec hfr hco hc1⟩,
          by rw [sharesOk_recCons hrec]; exact hsh⟩, ?_⟩, ?_⟩
        · rcases List.mem_cons.mp hy with rfl | hy
          · exact hrepZ
          · exact hreps y hy
        · rw [disjoint_perm (List.perm_append_singleton _ _).symm]
          refine disjoint_snoc hdis (fun a' ha' y hy hm => ?_) (fun i hi a' ei ha' hm => ?_)
          · have hsole : soleAlloc v (.bufMut (.into a b s o) n cap word) = some a := by
              obtain ⟨⟨b', s', rfl⟩, -, -⟩ := recordAt_spec hrec
              rfl
            rw [hsole, Option.some.injEq] at ha'
            subst ha'
            exact hap y hy _ ha (viewAllocs_footH y _ hm)
          · rw [viewAllocs_rec hrec, List.mem_singleton] at hm
            subst hm
            exact hap hi (List.mem_of_getElem? ei) _ ha (soleAlloc_footH ha')
        · exact separate_recCons_out hsep hrec hbase
            (fun x hx => hin x (claims_in_foot hx)) (fun x hx => hin x (ownerCells_in_foot hx))
            (fun x hx => hin x (countCells_in_foot hx)) (fun x hx => hin x (arcCells_in_foot hx))
            (fun x hx => hin x (own_in_foot hx)) (fun x hx => hin x (viewAllocL_in_foot hx))
            (fun x hx => hin x (recordIds_in_foot hx)) (hF a ha) (hF _ hcc) (hF r hrc) hac hcr
      rw [inv_perm (List.perm_append_singleton _ _)]
      exact hcons

end AddMut

/-! ## One `IoBufMut` joins valid handles -/

section JoinOne

/-- The count a reference past the limit lowers is a cell of its footprint, claimed as a
count. -/
theorem overCell_footH {D' : Decoders} {u : World} {h : H} {c : Nat}
    (hc : overCell D' u h = some c) :
    c ∈ footH D' u h ∧ ∃ k, overSort D' u h = some (c, k) := by
  cases h with
  | token word =>
    simp only [overCell, Option.map_eq_some_iff] at hc
    obtain ⟨⟨r, rec⟩, hr, rfl⟩ := hc
    obtain ⟨-, hro, -⟩ := recordAt_spec hr
    exact ⟨recordFoot_in_foot (y := .token word) rfl hr
      (recordFoot_cells (recordCells_self hro).2.1), .inl r, by simp [overSort, hr]⟩
  | bytes b =>
    simp only [overCell, Option.map_eq_some_iff] at hc
    obtain ⟨cnt, hcnt, rfl⟩ := hc
    refine ⟨?_, .inr b.kind, by simp [overSort, hcnt]⟩
    obtain ⟨ptr, len, kind⟩ := b
    cases kind <;> simp_all [Kind.count?, footH, bytesCells]
  | _ => simp [overCell] at hc

/-- Taking back references past the limit that lower no count at cell `c` keeps that cell. -/
theorem cellsLess_cell {D' : Decoders} {u : World} {over : List (Nat × H)} {c : Nat}
    (h : ∀ e ∈ over, overCell D' u e.2 ≠ some c) :
    (cellsLess D' u over).cells[c]? = u.cells[c]? := by
  unfold cellsLess
  suffices hs : ∀ (l : List (Nat × H)), (∀ e ∈ l, overCell D' u e.2 ≠ some c) →
      ∀ v : World,
      (l.foldl (fun v e => match overCell D' u e.2 with
        | some c' => lowerCount v c' | none => v) v).cells[c]? = v.cells[c]? from hs over h u
  intro l
  induction l with
  | nil => intro _ v; rfl
  | cons e es ih =>
    intro hl v
    rw [List.foldl_cons, ih (fun e' he' => hl e' (List.mem_cons_of_mem _ he'))]
    have he := hl e List.mem_cons_self
    cases ho : overCell D' u e.2 with
    | none => rfl
    | some c0 =>
      have hne : c ≠ c0 := fun h' => he (by rw [ho, h'])
      exact lowerCount_ne hne

/-- `Rep` of a handle holds in one world of the counting layer when it holds in another and
neither takes back a reference past the limit that lowers a cell of its footprint. -/
theorem repH_cellsLess {w : World} {o1 o2 : List (Nat × H)} {z : H}
    (h1 : ∀ e ∈ o1, ∀ c ∈ footH D w z, overCell D (cellsOf w) e.2 ≠ some c)
    (h2 : ∀ e ∈ o2, ∀ c ∈ footH D w z, overCell D (cellsOf w) e.2 ≠ some c)
    (h : repH D (cellsLess D (cellsOf w) o1) z = true) :
    repH D (cellsLess D (cellsOf w) o2) z = true := by
  have hf1 : footH D (cellsLess D (cellsOf w) o1) z = footH D w z := footH_lessOf w ⟨[], o1⟩ z
  have hc : ∀ c ∈ footH D w z, (cellsLess D (cellsOf w) o2).cells[c]? =
      (cellsLess D (cellsOf w) o1).cells[c]? := fun c hc => by
    rw [cellsLess_cell fun e he => h2 e he c hc, cellsLess_cell fun e he => h1 e he c hc]
  refine repH_at (l := [z]) (List.mem_singleton_self z) (F := footH D w z) (K := footH D w z)
    ⟨fun c _ => by rw [allocOf_cellsLess, allocOf_cellsLess],
      fun c _ => by rw [cellAs_ptr_cellsLess, cellAs_ptr_cellsLess],
      fun c hc' => by unfold cellAs; rw [hc c hc'],
      by rw [cellsLess_length, cellsLess_length]; exact Nat.le_refl _⟩
    (by rw [hf1]; exact fun c hc => hc) (fun c hc' => ?_) h
  obtain ⟨y, hy, hcy⟩ := countCells_in_foot hc'
  rw [List.mem_singleton.mp hy, hf1] at hcy
  exact hcy

/-- A valid `IoBufMut` joins valid handles whose cells it does not reach. The ghost of `hs`,
cut down to the footprint of `hs`, holds the `IoBufMut` too: its cells are held alone, so
no reference past the limit lowers them, and they are none of the entries' cells. -/
theorem bufs_join_one {w : World} {b : IoBufMut} {hs : List Handle} (hm : Bufs w [.mut b])
    (hh : Bufs w hs) (hd : ∀ c ∈ foot w [.mut b], c ∉ foot w hs) : Bufs w (.mut b :: hs) := by
  obtain ⟨⟨i, g, hg⟩, hch⟩ := hh
  obtain ⟨g', ⟨hl', hno', rest', hperm'⟩, hF, -⟩ := bufsAt_localize hg
  obtain ⟨⟨i1, g1, hl1, -, rest1, hperm1⟩, -⟩ := hm
  have hzfoot : ∀ c ∈ footH D w (Handle.mut b).h, c ∈ foot w [.mut b] := fun c hc =>
    mem_foot.mpr ⟨.mut b, List.mem_singleton_self _, _, List.mem_singleton_self _, hc⟩
  have hf0 : ∀ y : H, footH D (cellsOf w) y = footH D w y := fun y =>
    footH_lessOf w ⟨[], []⟩ y
  have hz1 : (Handle.mut b).h ∈ g1.handles := by
    have hm1 : (i1, (Handle.mut b).h) ∈ g1.held :=
      hperm1.subset (List.mem_append_left _ (by rw [entries_cons_mut]; exact List.mem_cons_self))
    exact List.mem_map.mpr ⟨_, hm1, rfl⟩
  -- No reference past the limit of g1 lowers a cell of the IoBufMut: it holds them alone.
  have hfree1 : ∀ e ∈ g1.over, ∀ c ∈ footH D w (Handle.mut b).h,
      overCell D (cellsOf w) e.2 ≠ some c := by
    intro e he c hc hov
    have hap1 : overApart D (cellsOf w) g1 = true := ((Bool.and_eq_true _ _).mp hl1.2.1).2
    have hown : (c, Claim.own) ∈ heldClaims D (cellsOf w) g1.handles := by
      refine List.mem_flatMap.mpr ⟨_, hz1, ?_⟩
      have hc' : c ∈ footH D (cellsOf w) (Handle.mut b).h := by rw [hf0]; exact hc
      simp only [Handle.h, claimsH] at hc' ⊢
      exact List.mem_map.mpr ⟨c, hc', rfl⟩
    obtain ⟨-, k, hk⟩ := overCell_footH hov
    exact overFree_of_own hap1 hown _
      (mem_overClaimsOf.mpr ⟨e, he, count_mem_overClaims hk⟩) rfl
  -- The references past the limit of g' lower only cells of foot w hs.
  have hfree' : ∀ e ∈ g'.over, ∀ c ∈ footH D w (Handle.mut b).h,
      overCell D (cellsOf w) e.2 ≠ some c := by
    intro e he c hc hov
    have hce := (overCell_footH hov).1
    rw [hf0] at hce
    exact hd c (hzfoot c hc) (hF e (List.mem_append_right _ he) c hce)
  have hrep1 : repH D (lessOf w g1) (Handle.mut b).h = true := (inv_parts hl1.1).1 _ hz1
  have hrep' : repH D (lessOf w g') (Handle.mut b).h = true := repH_cellsLess hfree1 hfree' hrep1
  have hinv : Rep.Inv D (lessOf w g') (g'.handles ++ [(Handle.mut b).h]) = true := by
    refine inv_addMut hl'.1 hrep' fun y hy c hc hcy => ?_
    rw [footH_lessOf] at hc hcy
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hy
    exact hd c (hzfoot c hc) (hF e (List.mem_append_left _ he) c hcy)
  have hcl : ∀ y ∈ claimsH D (cellsOf w) (Handle.mut b).h,
      y ∈ heldClaims D (cellsOf w) (g'.held.map (·.2)) ∨
        ∀ x ∈ overClaimsOf D (cellsOf w) g'.over, y.1 = x.1 → x.2.Shares y.2 = true := by
    refine fun y hy => .inr fun x hx hxy => absurd ?_ (hd y.1 (hzfoot _ ?_))
    · obtain ⟨e, he, hxe⟩ := mem_overClaimsOf.mp hx
      have := mem_footH_of_claim hxe
      rw [hf0] at this
      rw [hxy]
      exact hF e (List.mem_append_right _ he) _ this
    · have := mem_footH_of_claim hy
      rw [hf0] at this
      exact this
  refine ⟨⟨i, ⟨g'.held ++ [(i, (Handle.mut b).h)], g'.over⟩, ⟨?_, ?_, hl'.2.2⟩, hno', rest',
    ?_⟩,
    fun h hm => ?_⟩
  · show Rep.Inv D (lessOf w g') ((g'.held ++ [(i, (Handle.mut b).h)]).map (·.2)) = true
    rw [List.map_append]
    exact hinv
  · exact arcsOk_add (e := (i, (Handle.mut b).h)) rfl hl'.2.1 hcl
  · rw [entries_cons_mut, List.cons_append]
    exact ((hperm'.cons _).trans (List.perm_append_singleton _ _).symm)
  · rcases List.mem_cons.mp hm with rfl | hm
    · trivial
    · exact hch h hm

end JoinOne

/-! ## Two `IoBufMut` handles of a valid list are apart -/

section MutApart

variable {v : World}

theorem nativeView_alloc {base : Ptr} {lay : Layout} {p : Ptr} {n : Nat} {e : Option Nat}
    (h : nativeView v base lay p n e = true) : ∃ a, allocId base = some a ∧ allocId p = some a := by
  cases base with
  | addr _ => cases p <;> simp [nativeView] at h
  | into a b s o =>
    cases p with
    | addr _ => cases o <;> simp [nativeView] at h
    | into a' b' s' o' =>
      cases o with
      | zero =>
        simp only [nativeView, Bool.and_eq_true, beq_iff_eq] at h
        exact ⟨a, rfl, by rw [h.1.1.1.1.1.2]; rfl⟩
      | succ _ => simp [nativeView] at h

/-- A valid `IoBufMut` whose view has an allocation has capacity or a non-null word. -/
theorem mut_cap {b : IoBufMut} (hz : repH D v (Handle.mut b).h = true) {a : Nat}
    (hp : allocId b.ptr = some a) : 0 < b.cap.val.toNat ∨ b.owner._0 ≠ .addr 0 := by
  by_cases hw : b.owner._0 = .addr 0
  · have hz' : repMut D v b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true := hz
    unfold repMut at hz'
    rw [hw] at hz'
    cases hpp : b.ptr with
    | addr _ => rw [hpp] at hp; cases hp
    | into a b s o => rw [hpp] at hz'; simp [noProv] at hz'
  · exact .inr hw

/-- Every cell an `IoBufMut` reaches is its block, which holds bytes, or the record its word
names, whose count is 1, or that count. -/
theorem mut_foot_cases {b : IoBufMut} (hz : repH D v (Handle.mut b).h = true) {c : Nat}
    (hc : c ∈ footH D v (Handle.mut b).h) :
    allocId b.ptr = some c ∨
    ∃ r refs base lay, recordAt D v b.owner._0 = some (r, ⟨refs, .native base lay⟩) ∧
      countAt v refs = some 1 ∧ (c = r ∨ c = refs.id) := by
  have hz' : repMut D v b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true := hz
  simp only [Handle.h, footH] at hc
  rcases List.mem_append.mp hc with hc | hc
  · cases ha : allocId b.ptr with
    | none => rw [ha] at hc; cases hc
    | some a =>
      rw [ha, Option.toList_some, List.mem_singleton] at hc
      subst hc
      exact .inl rfl
  · cases hid : recordId (some b.owner._0) with
    | none => rw [hid] at hc; cases hc
    | some r =>
      rw [hid] at hc
      simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil] at hc
      obtain ⟨rec, hrec⟩ := repMut_recordAt hz' hid
      obtain ⟨h1, base, lay, hst, hnv⟩ := repMut_count hz' hrec
      obtain ⟨refs, st⟩ := rec
      simp only at hst
      subst hst
      have hro : recordOf D v r = some ⟨refs, .native base lay⟩ := (recordAt_spec hrec).2.1
      simp only [recordFoot, recordCells, hro, List.append_nil, List.mem_cons] at hc
      rcases hc with rfl | rfl | hc
      · exact .inr ⟨_, refs, base, lay, hrec, h1, .inl rfl⟩
      · exact .inr ⟨r, _, base, lay, hrec, h1, .inr rfl⟩
      · obtain ⟨a, hba, hpa⟩ := nativeView_alloc hnv
        rw [hba, Option.toList_some, List.mem_singleton] at hc
        subst hc
        exact .inl hpa

/-- Two `IoBufMut` handles at two positions of a list that `Inv` checks reach no common cell. -/
theorem mut_mut_apart {L : List H} (hinv : Rep.Inv D v L = true) {k j : Nat} {b b' : IoBufMut}
    (hk : L[k]? = some (Handle.mut b).h) (hj : L[j]? = some (Handle.mut b').h) (hkj : k ≠ j) :
    ∀ c ∈ footH D v (Handle.mut b).h, c ∉ footH D v (Handle.mut b').h := by
  obtain ⟨hreps, hco, -, -, hsep⟩ := inv_parts hinv
  have hblk : ∀ {k j : Nat} {b b' : IoBufMut}, L[k]? = some (Handle.mut b).h →
      L[j]? = some (Handle.mut b').h → k ≠ j → ∀ c, allocId b.ptr = some c →
        c ∉ footH D v (Handle.mut b').h := by
    intro k j b b' hk hj hkj c hp
    exact sole_not_mem_footH (x := .mut b') hinv hk hj hkj
      (mut_cap (hreps _ (List.mem_of_getElem? hk)) hp) hp
  have hname : ∀ {k : Nat} {x : IoBufMut} {r : Nat} {rec : RecordV},
      L[k]? = some (Handle.mut x).h → recordAt D v x.owner._0 = some (r, rec) →
        x.owner._0 ∈ L.filterMap (wordOf v) ∧
          (fun h => recordId (wordOf v h) == some r) (Handle.mut x).h = true := by
    intro k x r rec hk hrec
    refine ⟨List.mem_filterMap.mpr ⟨_, List.mem_of_getElem? hk, rfl⟩, ?_⟩
    obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
    simp [Handle.h, wordOf, hw0, recordId]
  intro c hc hc'
  rcases mut_foot_cases (hreps _ (List.mem_of_getElem? hk)) hc with hp | ⟨r, refs, base, lay,
    hrec, h1, hcr⟩
  · exact hblk hk hj hkj c hp hc'
  · rcases mut_foot_cases (hreps _ (List.mem_of_getElem? hj)) hc' with hp' | ⟨r', refs', base',
      lay', hrec', h1', hcr'⟩
    · exact hblk hj hk (Ne.symm hkj) c hp' hc
    · obtain ⟨hwk, hpk⟩ := hname hk hrec
      obtain ⟨hwj, hpj⟩ := hname hj hrec'
      have hsame : r ≠ r' := by
        intro he
        subst he
        have htok := countsOk_word hco hwk hrec
        rw [h1, Option.some.injEq] at htok
        have h2 := two_le_length_filter (p := fun h => recordId (wordOf v h) == some r) hk hj hkj
          hpk hpj
        unfold tokens at htok
        omega
      have hcount : ∀ {r0 : Nat} {refs0 : Atomic Usize} {x : Nat},
          countAt v refs0 = some 1 → x = refs0.id → ∀ {rec0 : RecordV},
            recordOf D v r0 = some rec0 →
            x ≠ r0 := by
        intro r0 refs0 x hc1 hx rec0 hro he
        obtain ⟨y, ty, val, hy, -⟩ := recordOf_typed hro
        have := alloc_not_usize hy
        rw [← he, hx] at this
        unfold countAt at hc1
        rw [this] at hc1
        cases hc1
      rcases hcr with rfl | rfl <;> rcases hcr' with he | he
      · exact hsame he
      · exact hcount h1' he (recordAt_spec hrec).2.1 rfl
      · exact hcount h1 rfl (recordAt_spec hrec').2.1 he
      · -- one count counts for one record
        unfold Separate at hsep
        simp only [Bool.and_eq_true, List.all_eq_true] at hsep
        obtain ⟨⟨⟨⟨⟨-, h2⟩, -⟩, -⟩, -⟩, -⟩ := hsep
        have hm : ∀ {r0 : Nat} {refs0 : Atomic Usize} {base0 : Ptr} {lay0 : Layout} {x : IoBufMut},
            x.owner._0 ∈ L.filterMap (wordOf v) →
            recordAt D v x.owner._0 = some (r0, ⟨refs0, .native base0 lay0⟩) →
              (refs0.id, Sum.inl r0) ∈ countCells D v L := by
          intro r0 refs0 base0 lay0 x hw hr
          unfold countCells
          exact List.mem_append_left _
            (List.mem_map.mpr ⟨_, mem_records (List.mem_append_left _ hw) hr, rfl⟩)
        have := h2 _ (hm hwk hrec) _ (hm hwj hrec')
        simp only [bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq, Sum.inl.injEq] at this
        rcases this with h | h
        · exact h he
        · exact hsame h

end MutApart

/-! ## The law -/

/-- In valid handles the cells of an `IoBufMut` are no cells of the other `IoBufMut` handles. -/
theorem mut_foot_apart {w : World} {b : IoBufMut} {rest : List Handle}
    (hb : Bufs w (.mut b :: rest)) (hmut : ∀ h ∈ rest, ∃ b', h = .mut b') :
    ∀ c ∈ foot w [.mut b], c ∉ foot w rest := by
  obtain ⟨⟨i, g, hbg⟩, -⟩ := hb
  obtain ⟨-, hk, -, hother⟩ := held_index (x := .mut b) hbg
  intro c hc hc'
  rw [mem_foot] at hc hc'
  obtain ⟨h0, hh0, e0, he0, hce0⟩ := hc
  obtain ⟨h1, hh1, e1, he1, hce1⟩ := hc'
  obtain ⟨b', rfl⟩ := hmut h1 hh1
  rw [List.mem_singleton] at hh0
  subst hh0
  have he0' : e0 = (Handle.mut b).h := List.mem_singleton.mp he0
  have he1' : e1 = (Handle.mut b').h := List.mem_singleton.mp he1
  subst he0' he1'
  obtain ⟨j, hj, hne⟩ := hother _ hh1 _ he1
  have hk' : g.handles[g.held.idxOf (i, (Handle.mut b).h)]? = some (Handle.mut b).h := by
    unfold Ghost.handles
    rw [List.getElem?_map, hk]
    rfl
  have hj' : g.handles[j]? = some (Handle.mut b').h := by
    unfold Ghost.handles
    rw [List.getElem?_map, hj]
    rfl
  exact mut_mut_apart hbg.1.1 hk' hj' (Ne.symm hne) c
    (by show c ∈ footH D (lessOf w g) _; rw [footH_lessOf]; exact hce0)
    (by show c ∈ footH D (lessOf w g) _; rw [footH_lessOf]; exact hce1)

/-- Valid `IoBufMut` handles join valid handles whose cells they do not reach.

Premises: `ms` and `hs` are each valid in `w`, every handle of `ms` is an `IoBufMut`, and no
cell of `foot w ms` is a cell of `foot w hs`. A fact about one world: no operation runs, so
no panic, crash or divergence. -/
theorem bufs_join_mut {w : World} {ms hs : List Handle} (hm : Bufs w ms) (hh : Bufs w hs)
    (_hmut : ∀ h ∈ ms, ∃ b, h = .mut b) (_hd : ∀ c ∈ foot w ms, c ∉ foot w hs) :
    Bufs w (ms ++ hs) := by
  induction ms with
  | nil => simpa using hh
  | cons m rest ih =>
    obtain ⟨b, rfl⟩ := _hmut m List.mem_cons_self
    have hmr : ∀ h ∈ rest, ∃ b', h = .mut b' := fun h hh' => _hmut h (List.mem_cons_of_mem _ hh')
    have hsplit : ∀ c, c ∈ foot w (.mut b :: rest) ↔ c ∈ foot w [.mut b] ∨ c ∈ foot w rest :=
      fun c => by simp only [foot, List.flatMap_cons, List.flatMap_nil, List.append_nil,
        List.mem_append]
    have hrest := ih (forget hm) hmr fun c hc => _hd c ((hsplit c).mpr (.inr hc))
    refine bufs_join_one (bufs_head hm) hrest fun c hc hc' => ?_
    have hfa : foot w (rest ++ hs) = foot w rest ++ foot w hs := List.flatMap_append ..
    have hc'' : c ∈ foot w (rest ++ hs) := hc'
    rw [hfa, List.mem_append] at hc''
    rcases hc'' with h1 | h1
    · exact mut_foot_apart hm hmr c hc h1
    · exact _hd c ((hsplit c).mpr (.inl hc)) h1

end Commonware.LawProof
