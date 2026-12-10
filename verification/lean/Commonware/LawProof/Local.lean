import Commonware.LawProof.Perm
import Commonware.LawProof.Ext

/-!
# The counting layer reads only the footprints of its entries (L1)

`Live` (`Core/RawConcRep.lean`) reads the world through the entries of its ghost, and
`footH` names the cells an entry reaches. Every check reads an allocation, an owner cell or
a count, and each of those lies in a footprint:

```text
 part of Live              what it reads
 Rep of an entry           the allocations and the owner cell of its footprint, the counts
                           of the records and shares it reaches
 countsOk, sharesOk        the words of the entries, the records they name, the counts
 disjoint, Separate        the words and the records (and cell ids, which no world changes)
 cellsLess, overApart      the count that each reference past the limit raised, the records
                           of its word, the claims of the held entries
```

So a world that keeps the cells of a set `F` that holds every footprint of the ghost and every
record an entry looks up keeps `Live` (`live_at`). A looked-up record that is gone is in no
footprint: the owner record of a `Bytes` past the limit or of one an owned record keeps may be
freed, and a write outside `F` may put a record there. `inv_at` is the same fact for `Inv`
alone, with the reads split: allocations and pointers at the cells of `F`, counts at the count
cells of the handles.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-- `u'` reads as `u` does at the cells of `F` (the allocation and the pointer each holds)
and at the count cells of `K`, and has every cell of `u`. -/
structure ReadsAt (F K : List Nat) (u u' : World) : Prop where
  alloc : ∀ c ∈ F, allocOf u' c = allocOf u c
  ptr : ∀ c ∈ F, cellAs (T := Ptr) u' c = cellAs (T := Ptr) u c
  count : ∀ c ∈ K, cellAs (T := Usize) u' c = cellAs (T := Usize) u c
  len : u.cells.length ≤ u'.cells.length

/-- `u'` reads record `r` with fields `rec` as `u` does: the record, its count and its native
block. -/
def RecAgree (u u' : World) (r : Nat) (rec : RecordV) : Prop :=
  allocOf u' r = allocOf u r ∧ countAt u' rec.refs = countAt u rec.refs ∧
    ∀ base l, rec.storage = .native base l → ∀ a, allocId base = some a →
      allocOf u' a = allocOf u a

section At

variable {D' : Decoders} {u u' : World}

theorem provOk_at {p : Ptr} (hp : ∀ a, allocId p = some a → allocOf u' a = allocOf u a) :
    provOk u' p = provOk u p := by
  cases p with
  | addr n => rfl
  | into a b s o => simp only [provOk]; rw [hp a rfl]

theorem bytesAt_at {p : Ptr} (hp : ∀ a, allocId p = some a → allocOf u' a = allocOf u a)
    (n : Nat) : bytesAt u' p n = bytesAt u p n := by
  cases p with
  | addr _ => rfl
  | into a b s o => simp only [bytesAt]; rw [hp a rfl]

theorem staticView_at {p : Ptr} (hp : ∀ a, allocId p = some a → allocOf u' a = allocOf u a)
    (n : Nat) : staticView u' p n = staticView u p n := by
  cases p with
  | addr _ => rfl
  | into a b s o => simp only [staticView]; rw [hp a rfl, bytesAt_at hp]

theorem heapBlock_at {a : Nat} (ha : allocOf u' a = allocOf u a) (b : Nat) (l : Layout) :
    heapBlock u' a b l = heapBlock u a b l := by
  unfold heapBlock; rw [ha]

theorem nativeView_at {base p : Ptr}
    (hb : ∀ a, allocId base = some a → allocOf u' a = allocOf u a)
    (hp : ∀ a, allocId p = some a → allocOf u' a = allocOf u a) (l : Layout) (n : Nat)
    (e : Option Nat) : nativeView u' base l p n e = nativeView u base l p n e := by
  cases base with
  | addr _ => cases p <;> rfl
  | into a b s o =>
    cases o with
    | succ _ => cases p <;> rfl
    | zero =>
      cases p with
      | addr _ => rfl
      | into a' b' s' o' =>
        simp only [nativeView]; rw [heapBlock_at (hb a rfl), bytesAt_at hp]

theorem recordAt_at {word : Ptr}
    (hr : ∀ r, recordId (some word) = some r → allocOf u' r = allocOf u r) :
    recordAt D' u' word = recordAt D' u word := by
  cases word with
  | addr _ => rfl
  | into r b s o =>
    cases o with
    | succ _ => rfl
    | zero => simp only [recordAt]; rw [hr r rfl]

theorem recordAt_at_some {word : Ptr} {r : Nat} {rec : RecordV}
    (hrec : recordAt D' u word = some (r, rec)) (ha : allocOf u' r = allocOf u r) :
    recordAt D' u' word = some (r, rec) := by
  obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec hrec
  rw [recordAt_at (fun r0 h0 => by
    simp only [recordId, Option.some.injEq] at h0; subst h0; exact ha)]
  exact hrec

theorem countAt_at {c : Atomic Usize}
    (h : cellAs (T := Usize) u' c.id = cellAs (T := Usize) u c.id) :
    countAt u' c = countAt u c := by
  unfold countAt; rw [h]

theorem repBufCore_at {p : Ptr} {n : Nat} {word : Ptr}
    (hp : ∀ a, allocId p = some a → allocOf u' a = allocOf u a)
    (hrec : ∀ r rec, recordAt D' u word = some (r, rec) → RecAgree u u' r rec)
    (h : repBufCore D' u p n word = true) : repBufCore D' u' p n word = true := by
  unfold repBufCore at h ⊢
  rw [provOk_at hp]
  cases word with
  | addr d =>
    cases d with
    | zero => simp only at h ⊢; rw [staticView_at hp]; exact h
    | succ d =>
      cases p with
      | addr _ => simp at h
      | into a b s o =>
        simp only at h ⊢; rw [heapBlock_at (hp a rfl), bytesAt_at hp]; exact h
  | into r b s o =>
    simp only at h ⊢
    cases hr : recordAt D' u (.into r b s o) with
    | none => rw [hr] at h; simp at h
    | some q =>
      obtain ⟨r', refs, st⟩ := q
      obtain ⟨har, hcnt, hbase⟩ := hrec r' ⟨refs, st⟩ hr
      rw [recordAt_at_some hr har]
      rw [hr] at h
      cases st with
      | native base l =>
        simp only at h hcnt hbase ⊢
        rw [hcnt, nativeView_at (hbase base l rfl) hp]; exact h
      | external _ => simp at h

theorem repBytes_at {b : Bytes}
    (hp : ∀ a, allocId b.ptr = some a → allocOf u' a = allocOf u a)
    (hk : ∀ c, b.kind.count? = some c → countAt u' c = countAt u c)
    (hheap : ∀ base l c, b.kind = .heap base l c →
      ∀ a, allocId base = some a → allocOf u' a = allocOf u a)
    (hown : ∀ tag v c o, b.kind = .owner tag v c → D'.owner tag v = some o →
      (∀ a, allocId o.ptr = some a → allocOf u' a = allocOf u a) ∧
        ∀ r rec, recordAt D' u o.word = some (r, rec) → RecAgree u u' r rec)
    (h : repBytes D' u b = true) : repBytes D' u' b = true := by
  obtain ⟨ptr, len, kind⟩ := b
  unfold repBytes at h ⊢
  simp only at h ⊢ hp hk hheap hown
  rw [provOk_at hp]
  cases kind with
  | static => simp only at h ⊢; rw [staticView_at hp]; exact h
  | heap base l c =>
    simp only at h ⊢
    rw [hk c rfl, nativeView_at (hheap base l c rfl) hp]; exact h
  | owner tag v c =>
    simp only at h ⊢
    rw [hk c rfl]
    cases ho : D'.owner tag v with
    | none => rw [ho] at h; simp at h
    | some o =>
      rw [ho] at h
      simp only [Bool.and_eq_true] at h ⊢
      obtain ⟨hpo, hro⟩ := hown tag v c o rfl ho
      obtain ⟨h1, h2, ⟨h3, h4⟩, h5⟩ := h
      exact ⟨h1, h2, ⟨repBufCore_at hpo hro h3, h4⟩, by rw [bytesAt_at hp]; exact h5⟩

theorem repBuf_at {p : Ptr} {n : Nat} {word : Ptr}
    (hp : ∀ a, allocId p = some a → allocOf u' a = allocOf u a)
    (hrec : ∀ r rec, recordAt D' u word = some (r, rec) → RecAgree u u' r rec)
    (hext : ∀ r refs b, recordAt D' u word = some (r, ⟨refs, .external b⟩) →
      repBytes D' u b = true → repBytes D' u' b = true)
    (h : repBuf D' u p n word = true) : repBuf D' u' p n word = true := by
  unfold repBuf at h ⊢
  simp only [Bool.or_eq_true] at h ⊢
  rcases h with h | h
  · exact .inl (repBufCore_at hp hrec h)
  · right
    cases hr : recordAt D' u word with
    | none => rw [hr] at h; simp at h
    | some q =>
      obtain ⟨r, refs, st⟩ := q
      obtain ⟨har, hcnt, -⟩ := hrec r ⟨refs, st⟩ hr
      rw [recordAt_at_some hr har]
      rw [hr] at h
      cases st with
      | native _ _ => simp at h
      | external b =>
        simp only at hcnt
        simp only [Bool.and_eq_true] at h ⊢
        obtain ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩ := h
        exact ⟨⟨⟨⟨by rw [provOk_at hp]; exact h1, by rw [hcnt]; exact h2⟩, h3⟩,
          hext r refs b hr h4⟩, by rw [bytesAt_at hp]; exact h5⟩

theorem repMut_at {p : Ptr} {n cap : Nat} {word : Ptr}
    (hp : ∀ a, allocId p = some a → allocOf u' a = allocOf u a)
    (hrec : ∀ r rec, recordAt D' u word = some (r, rec) → RecAgree u u' r rec)
    (h : repMut D' u p n cap word = true) : repMut D' u' p n cap word = true := by
  unfold repMut at h ⊢
  rw [provOk_at hp]
  cases word with
  | addr d =>
    cases d with
    | zero => exact h
    | succ d =>
      cases p with
      | addr _ => simp at h
      | into a b s o =>
        simp only at h ⊢; rw [heapBlock_at (hp a rfl), bytesAt_at hp]; exact h
  | into r b s o =>
    simp only at h ⊢
    cases hr : recordAt D' u (.into r b s o) with
    | none => rw [hr] at h; simp at h
    | some q =>
      obtain ⟨r', refs, st⟩ := q
      obtain ⟨har, hcnt, hbase⟩ := hrec r' ⟨refs, st⟩ hr
      rw [recordAt_at_some hr har]
      rw [hr] at h
      cases st with
      | native base l =>
        simp only at h hcnt hbase ⊢
        rw [hcnt, nativeView_at (hbase base l rfl) hp]; exact h
      | external _ => simp at h

theorem storageOk_at {st : StorageV}
    (hnat : ∀ base l, st = .native base l → ∀ a, allocId base = some a →
      allocOf u' a = allocOf u a)
    (hext : ∀ b, st = .external b → repBytes D' u b = true → repBytes D' u' b = true)
    (h : storageOk D' u st = true) : storageOk D' u' st = true := by
  cases st with
  | native base l =>
    cases base with
    | addr _ => simp [storageOk] at h
    | into c b s o =>
      cases o with
      | succ _ => simp [storageOk] at h
      | zero =>
        rw [storageOk_native] at h ⊢
        rw [heapBlock_at (hnat _ l rfl c rfl)]; exact h
  | external b => exact hext b rfl h

end At


/-! ## What the footprint holds -/

section Foot

variable {D' : Decoders} {u : World}

theorem recordCells_self {r : Nat} {rec : RecordV} (h : recordOf D' u r = some rec) :
    r ∈ recordCells D' u r ∧ rec.refs.id ∈ recordCells D' u r ∧
      ∀ base l, rec.storage = .native base l → ∀ a, allocId base = some a →
        a ∈ recordCells D' u r := by
  unfold recordCells
  simp only [h]
  refine ⟨List.mem_cons_self .., List.mem_cons_of_mem _ (List.mem_cons_self ..), ?_⟩
  intro base l hs a ha
  simp [hs, ha]

theorem recordFoot_cells {r c : Nat} (h : c ∈ recordCells D' u r) : c ∈ recordFoot D' u r := by
  unfold recordFoot; exact List.mem_append_left _ h

theorem recordFoot_bytes {r : Nat} {refs : Atomic Usize} {b : Bytes}
    (h : recordOf D' u r = some ⟨refs, .external b⟩) {c : Nat} (hc : c ∈ bytesCells D' u b) :
    c ∈ recordFoot D' u r := by
  unfold recordFoot; rw [h]; exact List.mem_append_right _ hc

/-- The record that a handle's word names lies in the handle's footprint. -/
theorem recordFoot_in_foot {y : H} {word : Ptr} (hw : wordOf u y = some word) {r : Nat}
    {rec : RecordV} (hr : recordAt D' u word = some (r, rec)) {c : Nat}
    (hc : c ∈ recordFoot D' u r) : c ∈ footH D' u y := by
  obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec hr
  cases y with
  | buf p n cell =>
    simp only [wordOf] at hw
    simp [footH, hw, recordId, hc]
  | bufMut p n cap wd =>
    simp only [wordOf, Option.some.injEq] at hw
    subst hw
    simp [footH, recordId, hc]
  | token wd =>
    simp only [wordOf, Option.some.injEq] at hw
    subst hw
    simp [footH, recordId, hc]
  | bytes _ => simp [wordOf] at hw
  | own _ => simp [wordOf] at hw
  | arc _ => simp [wordOf] at hw
  | weak _ => simp [wordOf] at hw

/-- A `Bytes` of a list lies in the footprint of a handle of the list: its own, or that of the
handle whose external record keeps it. -/
theorem bytesCells_in_foot {l : List H} {b : Bytes} (hb : b ∈ allBytes D' u l) :
    ∃ y ∈ l, ∀ c ∈ bytesCells D' u b, c ∈ footH D' u y := by
  unfold allBytes at hb
  rcases List.mem_append.mp hb with hb | hb
  · obtain ⟨y, hy, hyb⟩ := List.mem_filterMap.mp hb
    cases y with
    | bytes b' =>
      simp only [Option.some.injEq] at hyb
      subst hyb
      exact ⟨.bytes b', hy, fun c hc => hc⟩
    | _ => simp at hyb
  · obtain ⟨⟨r, b'⟩, hm, rfl⟩ := List.mem_map.mp hb
    unfold innerBytes at hm
    rw [mem_dedup] at hm
    obtain ⟨y, hy, hyb⟩ := List.mem_filterMap.mp hm
    refine ⟨y, hy, fun c hc => ?_⟩
    cases hw : wordOf u y with
    | none => rw [hw] at hyb; simp at hyb
    | some word =>
      rw [hw] at hyb
      simp only [Option.bind_some] at hyb
      cases hwr : recordAt D' u word with
      | none => rw [hwr] at hyb; simp at hyb
      | some q =>
        rw [hwr] at hyb
        obtain ⟨r0, refs, st⟩ := q
        cases st with
        | native _ _ => simp at hyb
        | external b0 =>
          simp only [Option.some.injEq, Prod.mk.injEq] at hyb
          obtain ⟨rfl, rfl⟩ := hyb
          obtain ⟨-, hro, -⟩ := recordAt_spec hwr
          exact recordFoot_in_foot hw hwr (recordFoot_bytes hro hc)

/-- The record that a share of a list names lies in the footprint of a handle of the list. -/
theorem shareCells_in_foot {l : List H} {s : Nat × Ptr} (hs : s ∈ ownerShares D' u l) {r : Nat}
    {rec : RecordV} (hr : recordAt D' u s.2 = some (r, rec)) :
    ∃ y ∈ l, ∀ c ∈ recordCells D' u r, c ∈ footH D' u y := by
  unfold ownerShares at hs
  rw [mem_dedup] at hs
  obtain ⟨b, hb, hbs⟩ := List.mem_filterMap.mp hs
  obtain ⟨y, hy, hsub⟩ := bytesCells_in_foot hb
  refine ⟨y, hy, fun c hc => hsub c ?_⟩
  obtain ⟨ptr, len, kind⟩ := b
  cases kind with
  | owner tag v cnt =>
    simp only at hbs
    cases ho : D'.owner tag v with
    | none => rw [ho] at hbs; simp at hbs
    | some o =>
      rw [ho] at hbs
      simp only [Option.map_some, Option.some.injEq] at hbs
      subst hbs
      obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hr
      simp only at hword
      simp [bytesCells, ho, hword, recordId, hc]
  | _ => simp at hbs

/-- Every count cell of a list lies in the footprint of a handle of the list. -/
theorem countCell_in_foot {l : List H} {k : Nat × (Nat ⊕ Kind)} (hk : k ∈ countCells D' u l) :
    ∃ y ∈ l, k.1 ∈ footH D' u y := by
  unfold countCells at hk
  rcases List.mem_append.mp hk with hk | hk
  · obtain ⟨⟨r, rec⟩, hm, rfl⟩ := List.mem_map.mp hk
    unfold records at hm
    rw [mem_dedup] at hm
    obtain ⟨word, hw, hr⟩ := List.mem_filterMap.mp hm
    obtain ⟨-, hro, -⟩ := recordAt_spec hr
    have hrefs := (recordCells_self hro).2.1
    rcases List.mem_append.mp hw with hw | hw
    · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw
      exact ⟨y, hy, recordFoot_in_foot hyw hr (recordFoot_cells hrefs)⟩
    · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw
      obtain ⟨y, hy, hsub⟩ := shareCells_in_foot hs hr
      exact ⟨y, hy, hsub _ hrefs⟩
  · obtain ⟨b, hb, hbk⟩ := List.mem_filterMap.mp hk
    obtain ⟨y, hy, hsub⟩ := bytesCells_in_foot hb
    refine ⟨y, hy, hsub _ ?_⟩
    cases hc : b.kind.count? with
    | none => rw [hc] at hbk; simp at hbk
    | some c =>
      rw [hc] at hbk
      simp only [Option.map_some, Option.some.injEq] at hbk
      subst hbk
      obtain ⟨ptr, len, kind⟩ := b
      cases kind <;> simp_all [bytesCells, Kind.count?]

end Foot

/-! ## Inv reads only footprints and count cells -/

section InvAt

variable {D' : Decoders} {u u' : World}

theorem recAgree_of {F K : List Nat} (hR : ReadsAt F K u u') {r : Nat} {rec : RecordV}
    (hro : recordOf D' u r = some rec) (hF : ∀ c ∈ recordCells D' u r, c ∈ F)
    (hK : rec.refs.id ∈ K) : RecAgree u u' r rec := by
  obtain ⟨h1, -, h3⟩ := recordCells_self hro
  exact ⟨hR.alloc r (hF r h1), countAt_at (hR.count _ hK),
    fun base l hs a ha => hR.alloc a (hF a (h3 base l hs a ha))⟩

theorem repBytes_at_of {l : List H} {F K : List Nat} (hR : ReadsAt F K u u') {b : Bytes}
    (hb : b ∈ allBytes D' u l) (hF : ∀ c ∈ bytesCells D' u b, c ∈ F)
    (hK : ∀ c ∈ (countCells D' u l).map (·.1), c ∈ K)
    (h : repBytes D' u b = true) : repBytes D' u' b = true := by
  refine repBytes_at ?_ ?_ ?_ ?_ h
  · intro a ha; apply hR.alloc; apply hF; simp [bytesCells, ha]
  · intro c hc; exact countAt_at (hR.count _ (hK _ (mem_countCells_bytes hb hc)))
  · intro base l c hk a ha; apply hR.alloc; apply hF; simp [bytesCells, hk, ha]
  · intro tag v c o hk ho
    refine ⟨fun a ha => hR.alloc a (hF a (by simp [bytesCells, hk, ho, ha])), ?_⟩
    intro r rec hr
    obtain ⟨⟨b0, s0, hword⟩, hro, -⟩ := recordAt_spec hr
    have hs : (c.id, o.word) ∈ ownerShares D' u l := mem_ownerShares hb hk ho
    have hm : (r, rec) ∈ records D' u l :=
      mem_records (List.mem_append_right _ (List.mem_map_of_mem hs)) hr
    refine recAgree_of hR hro (fun x hx => hF x ?_) (hK _ (mem_countCells_record hm))
    simp [bytesCells, hk, ho, hword, recordId, hx]

/-- `Rep` of a handle of `l` holds where it held, when the world reads the same at the cells of
its footprint and at the count cells of `l`. -/
theorem repH_at {l : List H} {y : H} (hy : y ∈ l) {F K : List Nat} (hR : ReadsAt F K u u')
    (hF : ∀ c ∈ footH D' u y, c ∈ F) (hK : ∀ c ∈ (countCells D' u l).map (·.1), c ∈ K)
    (h : repH D' u y = true) : repH D' u' y = true := by
  have hrec : ∀ word, wordOf u y = some word → ∀ r rec, recordAt D' u word = some (r, rec) →
      RecAgree u u' r rec := by
    intro word hw r rec hr
    obtain ⟨-, hro, -⟩ := recordAt_spec hr
    have hm : (r, rec) ∈ records D' u l :=
      mem_records (List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, hy, hw⟩)) hr
    exact recAgree_of hR hro (fun c hc => hF c (recordFoot_in_foot hw hr (recordFoot_cells hc)))
      (hK _ (mem_countCells_record hm))
  have hext : ∀ word, wordOf u y = some word → ∀ r refs b,
      recordAt D' u word = some (r, ⟨refs, .external b⟩) →
      repBytes D' u b = true → repBytes D' u' b = true := by
    intro word hw r refs b hr hb
    obtain ⟨-, hro, -⟩ := recordAt_spec hr
    have hbind : (wordOf u y).bind (recordAt D' u) = some (r, ⟨refs, .external b⟩) := by
      rw [hw]; exact hr
    exact repBytes_at_of hR (mem_allBytes_inner hy hbind)
      (fun c hc => hF c (recordFoot_in_foot hw hr (recordFoot_bytes hro hc))) hK hb
  cases y with
  | buf p n c =>
    have hc : cellAs (T := Ptr) u' c.id = cellAs (T := Ptr) u c.id :=
      hR.ptr _ (hF _ (by simp [footH]))
    simp only [repH, hc] at h ⊢
    cases hw : cellAs (T := Ptr) u c.id with
    | none => rw [hw] at h; simp at h
    | some word =>
      rw [hw] at h
      simp only [Option.any_some] at h ⊢
      exact repBuf_at (fun a ha => hR.alloc a (hF a (by simp [footH, ha])))
        (hrec word hw) (hext word hw) h
  | bufMut p n cap word =>
    simp only [repH] at h ⊢
    exact repMut_at (fun a ha => hR.alloc a (hF a (by simp [footH, ha]))) (hrec word rfl) h
  | bytes b =>
    simp only [repH] at h ⊢
    exact repBytes_at_of hR (mem_allBytes_named hy) (fun c hc => hF c hc) hK h
  | token word =>
    simp only [repH] at h ⊢
    cases hr : recordAt D' u word with
    | none => rw [hr] at h; simp at h
    | some q =>
      obtain ⟨r, refs, st⟩ := q
      obtain ⟨har, hcnt, hbase⟩ := hrec word rfl r ⟨refs, st⟩ hr
      rw [recordAt_at_some hr har]
      rw [hr] at h
      simp only [Bool.and_eq_true] at h ⊢
      simp only at hcnt hbase
      refine ⟨by rw [hcnt]; exact h.1, storageOk_at hbase ?_ h.2⟩
      intro b hs hb
      subst hs
      exact hext word rfl r refs b hr hb
  | own c =>
    rw [repH_own_iff] at h ⊢
    have ha := hR.alloc c (hF c (by simp [footH]))
    exact ⟨⟨Nat.lt_of_lt_of_le h.1.1 hR.len, by rw [ha]; exact h.1.2⟩,
      looks_own_mono (recordOf_local ha) hR.len h.2⟩
  | arc c => rfl
  | weak c => rfl

/-- What the counting parts of `Inv` read of valid handles reads the same: their words and the
records their words and shares name. -/
theorem reads_at {l : List H} {F K : List Nat} (hinv : Inv D' u l = true)
    (hR : ReadsAt F K u u') (hF : ∀ y ∈ l, ∀ c ∈ footH D' u y, c ∈ F) :
    (∀ y ∈ l, wordOf u' y = wordOf u y) ∧
    (∀ word ∈ l.filterMap (wordOf u) ++ (ownerShares D' u l).map (·.2),
      recordAt D' u' word = recordAt D' u word) := by
  obtain ⟨-, hco, -, -, -⟩ := inv_parts hinv
  refine ⟨fun y hy => ?_, fun word hm => ?_⟩
  · cases y with
    | buf p n c => exact hR.ptr _ (hF _ hy _ (by simp [footH]))
    | _ => rfl
  · cases hid : recordId (some word) with
    | none => rw [recordAt_of_recordId_none hid, recordAt_of_recordId_none hid]
    | some r =>
      obtain ⟨q, hq⟩ := recordAt_of_countsOk hco hm hid
      obtain ⟨r', rec⟩ := q
      obtain ⟨-, hro, -⟩ := recordAt_spec hq
      rw [hq]
      apply recordAt_at_some hq
      apply hR.alloc
      rcases List.mem_append.mp hm with hm | hm
      · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hm
        exact hF y hy _ (recordFoot_in_foot hyw hq (recordFoot_cells (recordCells_self hro).1))
      · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hm
        obtain ⟨y, hy, hsub⟩ := shareCells_in_foot hs hq
        exact hF y hy _ (hsub _ (recordCells_self hro).1)

/-- (L1, Inv) `Inv` of `l` holds where it held, when the world reads the same at a set of cells
that holds the footprint of each handle (allocations and pointers) and at the count cells of
`l`. -/
theorem inv_at {l : List H} {F K : List Nat} (hinv : Inv D' u l = true) (hR : ReadsAt F K u u')
    (hF : ∀ y ∈ l, ∀ c ∈ footH D' u y, c ∈ F)
    (hK : ∀ c ∈ (countCells D' u l).map (·.1), c ∈ K) : Inv D' u' l = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  obtain ⟨hw, hW⟩ := reads_at hinv hR hF
  have hRw : ∀ y ∈ l, ∀ word, wordOf u y = some word →
      recordAt D' u' word = recordAt D' u word := fun y hy word hwd =>
    hW word (List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, hy, hwd⟩))
  have hS : ∀ s ∈ ownerShares D' u l, recordAt D' u' s.2 = recordAt D' u s.2 := fun s hs =>
    hW s.2 (List.mem_append_right _ (List.mem_map_of_mem hs))
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => repH_at hy hR (hF y hy) hK (hreps y hy), ?_⟩, ?_⟩, ?_⟩, ?_⟩
  · unfold countsOk at hco ⊢
    rw [words_shape hw, ownerShares_loc hw hRw]
    rw [List.all_eq_true] at hco ⊢
    intro word hm
    have h0 := hco word hm
    rw [hW word hm]
    cases hid : recordId (some word) with
    | none => rfl
    | some r =>
      rw [hid] at h0
      cases hq : recordAt D' u word with
      | none => rw [hq] at h0; cases h0
      | some q =>
        rw [hq] at h0
        obtain ⟨r', rec⟩ := q
        simp only [beq_iff_eq] at h0 ⊢
        have hm' : (r', rec) ∈ records D' u l := mem_records hm hq
        rw [tokens_loc hw hRw, countAt_at (hR.count _ (hK _ (mem_countCells_record hm')))]
        exact h0
  · unfold sharesOk at hsh ⊢
    rw [allBytes_loc hw hRw]
    rw [List.all_eq_true] at hsh ⊢
    intro b hb
    have h0 := hsh b hb
    split
    · rename_i c hc
      rw [hc] at h0
      simp only [beq_iff_eq] at h0 ⊢
      rw [countAt_at (hR.count _ (hK _ (mem_countCells_bytes hb hc)))]
      exact h0
    · rfl
  · rw [disjoint_loc hw hRw]; exact hdis
  · rw [separate_loc hw hRw hS]; exact hsep

end InvAt

/-! ## Live reads only footprints -/

section LiveAt

variable {D' : Decoders}

theorem lowerCount_ne {v : World} {c0 c : Nat} (h : c ≠ c0) :
    (lowerCount v c0).cells[c]? = v.cells[c]? := by
  unfold lowerCount
  split
  · simp only [List.getElem?_set]
    split
    · rename_i he; exact absurd he.symm h
    · rfl
  · rfl

theorem lowerCount_same {v v' : World} {c : Nat} (h : v'.cells[c]? = v.cells[c]?) :
    (lowerCount v' c).cells[c]? = (lowerCount v c).cells[c]? := by
  have hu : cellAs (T := Usize) v' c = cellAs (T := Usize) v c := by unfold cellAs; rw [h]
  unfold lowerCount
  rw [h, hu]
  cases hs : v.cells[c]? with
  | none => simpa [hs] using h
  | some slot =>
    cases hx : cellAs (T := Usize) v c with
    | none => simpa [hs] using h
    | some x =>
      have h1 : c < v'.cells.length := (List.getElem?_eq_some_iff.mp (h.trans hs)).1
      have h2 : c < v.cells.length := (List.getElem?_eq_some_iff.mp hs).1
      simp [h1, h2]

/-- Taking the references past the limit back keeps two worlds equal on `F`, when each
reference lowers the same count in both. -/
theorem cellsLess_agree {u u' : World} {over : List (Nat × H)} {F : List Nat}
    (hov : ∀ e ∈ over, overCell D' u' e.2 = overCell D' u e.2)
    (hk : ∀ c ∈ F, u'.cells[c]? = u.cells[c]?) :
    ∀ c ∈ F, (cellsLess D' u' over).cells[c]? = (cellsLess D' u over).cells[c]? := by
  unfold cellsLess
  suffices hs : ∀ (l : List (Nat × H)), (∀ e ∈ l, overCell D' u' e.2 = overCell D' u e.2) →
      ∀ v v' : World, (∀ c ∈ F, v'.cells[c]? = v.cells[c]?) →
      ∀ c ∈ F, (l.foldl (fun v e => match overCell D' u' e.2 with
          | some c => lowerCount v c | none => v) v').cells[c]? =
        (l.foldl (fun v e => match overCell D' u e.2 with
          | some c => lowerCount v c | none => v) v).cells[c]? from hs over hov u u' hk
  intro l
  induction l with
  | nil => intro _ v v' hv; exact hv
  | cons e es ih =>
    intro hl v v' hv
    simp only [List.foldl_cons]
    rw [hl e (List.mem_cons_self ..)]
    apply ih (fun e' he' => hl e' (List.mem_cons_of_mem _ he'))
    cases overCell D' u e.2 with
    | none => exact hv
    | some c0 =>
      intro c hc
      by_cases hcc : c = c0
      · subst hcc; exact lowerCount_same (hv c hc)
      · rw [lowerCount_ne hcc, lowerCount_ne hcc]; exact hv c hc

theorem cellsLess_length (u : World) (over : List (Nat × H)) :
    (cellsLess D' u over).cells.length = u.cells.length :=
  (foldl_lowerCount D' u over u).2


/-- (L1) A world that keeps the cells of `F` keeps `Live`, when `F` holds the footprint of every
entry of the ghost, held or past the limit, and every record such an entry looks up (`looksH`),
and no cell is lost. -/
theorem live_at {w w' : World} {g : Ghost} {F : List Nat} (hl : Live D' (w, g))
    (hF : ∀ e ∈ g.held ++ g.over, ∀ c ∈ footH D' w e.2, c ∈ F)
    (hL : ∀ e ∈ g.held ++ g.over, ∀ r ∈ looksH D' w e.2, r ∈ F)
    (hk : ∀ c ∈ F, w'.cells[c]? = w.cells[c]?) (hlen : w.cells.length ≤ w'.cells.length) :
    Live D' (w', g) := by
  obtain ⟨hinv, harc, hok⟩ := hl
  have hA : ∀ c ∈ F, allocOf w' c = allocOf w c := fun c hc => by
    unfold allocOf cellAs; rw [hk c hc]
  have hU : ∀ c ∈ F, cellAs (T := Usize) w' c = cellAs (T := Usize) w c := fun c hc => by
    unfold cellAs; rw [hk c hc]
  have hap : overApart D' (cellsOf w) g = true := ((Bool.and_eq_true _ _).mp harc).2

  -- the record of each token past the limit reads the same in both worlds
  have hat : ∀ e ∈ g.over, ∀ word, e.2 = .token word →
      recordAt D' w' word = recordAt D' w word := by
    intro e he word hw
    have hk' := (overApart_iff.mp hap).2 e he
    rw [hw, overKept_eq, Bool.and_eq_true] at hk'
    obtain ⟨⟨r, rec⟩, hr⟩ := overKind_token hk'.1
    have hr' : recordAt D' w word = some (r, rec) := hr
    obtain ⟨⟨b, s, hword⟩, hro, -⟩ := recordAt_spec hr'
    have hrF : r ∈ F := hF e (List.mem_append_right _ he) r (by
      rw [hw, hword]
      simpa [footH, recordId] using recordFoot_cells (recordCells_self hro).1)
    rw [recordAt_at_some hr' (hA r hrF), hr']
  have hov : ∀ e ∈ g.over, overCell D' (cellsOf w') e.2 = overCell D' (cellsOf w) e.2 := by
    intro e he
    rcases e with ⟨j, y⟩
    cases y with
    | token word =>
      show (recordAt D' w' word).map _ = (recordAt D' w word).map _
      rw [hat _ he word rfl]
    | _ => rfl

  -- the worlds that Inv reads agree on F
  have hcells := cellsLess_agree (D' := D') (over := g.over) hov
    (fun c hc => (hk c hc : (cellsOf w').cells[c]? = (cellsOf w).cells[c]?))
  have hfoot : ∀ y, footH D' (cellsLess D' (cellsOf w) g.over) y = footH D' w y :=
    footH_congr (allocOf_cellsLess D' w g.over) (cellAs_ptr_cellsLess D' w g.over)
  have hR : ReadsAt F F (cellsLess D' (cellsOf w) g.over) (cellsLess D' (cellsOf w') g.over) := by
    refine ⟨fun c hc => ?_, fun c hc => ?_, fun c hc => ?_, ?_⟩
    · unfold allocOf cellAs; rw [hcells c hc]
    · unfold cellAs; rw [hcells c hc]
    · unfold cellAs; rw [hcells c hc]
    · rw [cellsLess_length, cellsLess_length]; exact hlen
  have hFh : ∀ y ∈ g.handles, ∀ c ∈ footH D' (cellsLess D' (cellsOf w) g.over) y, c ∈ F := by
    intro y hy c hc
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hy
    rw [hfoot] at hc
    exact hF e (List.mem_append_left _ he) c hc
  have hK : ∀ c ∈ (countCells D' (cellsLess D' (cellsOf w) g.over) g.handles).map (·.1),
      c ∈ F := by
    intro c hc
    obtain ⟨k, hk', rfl⟩ := List.mem_map.mp hc
    obtain ⟨y, hy, hky⟩ := countCell_in_foot hk'
    exact hFh y hy _ hky
  refine ⟨inv_at hinv hR hFh hK, ?_, hok⟩

  -- every entry claims the same: its word and the records it looks up read the same
  have hcl : ∀ e ∈ g.held ++ g.over,
      claimsH D' (cellsOf w') e.2 = claimsH D' (cellsOf w) e.2 := by
    intro e he
    refine claimsH_looks (fun r hr => recordOf_local (hA r (hL e he r hr))) ?_
    rcases e with ⟨j, y⟩
    cases y with
    | buf p n c =>
      show cellAs (T := Ptr) w' c.id = cellAs (T := Ptr) w c.id
      unfold cellAs; rw [hk c.id (hF _ he c.id (by simp [footH]))]
    | _ => rfl
  change arcsOk D' (cellsOf w) g = true at harc
  show arcsOk D' (cellsOf w') g = true
  unfold arcsOk at harc ⊢
  rw [Bool.and_eq_true] at harc ⊢
  refine ⟨?_, ?_⟩
  · rw [List.all_eq_true] at harc ⊢
    intro e he
    have h0 := harc.1 e he
    have hc : ∀ c : Atomic Usize, (e.2 = .arc c ∨ e.2 = .weak c) →
        countAt (cellsOf w') c = countAt (cellsOf w) c := by
      intro c hce
      apply countAt_at
      exact hU _ (hF e he _ (by rcases hce with h | h <;> simp [h, footH]))
    rcases e with ⟨j, y⟩
    cases y with
    | arc c =>
      simp only [Bool.and_eq_true, beq_iff_eq] at h0 ⊢
      exact ⟨by rw [hc c (.inl rfl)]; exact h0.1, h0.2⟩
    | weak c =>
      simp only [beq_iff_eq] at h0 ⊢
      rw [hc c (.inr rfl)]; exact h0
    | _ => rfl
  · refine overApart_same hap (fun e he => ⟨fun x hx => ?_, ?_⟩) hlen fun y hy => ?_
    · rwa [hcl e (List.mem_append_right _ he)] at hx
    · have hk' := (overApart_iff.mp hap).2 e he
      rw [overKept_eq, Bool.and_eq_true] at hk'
      exact overKind_mono hk'.1 (fun word hw => hat e he word hw) hlen
    · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hy
      exact hcl e (List.mem_append_left _ he)

end LiveAt

end Commonware.LawProof
