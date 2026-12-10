import Commonware.LawProof.Free

/-!
# A boxed cell lies in a footprint only as a named record

A record is a heap allocation that holds a typed value. `Rep` reads the contents of a heap
allocation only as a byte block (`heapBlock`, `nativeView`), or as a record that a word decodes.
So a cell that holds a typed heap allocation lies in the footprint of a valid `IoBuf`, `IoBufMut`
or `Bytes` only as a record that the handle's word or one of its shares names (`boxed_footH`).
The release of a record that only its releaser names takes no cell of another handle.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-- A share's owner word names record `c`. -/
def ShareNames (D' : Decoders) (b : Bytes) (c : Nat) : Prop :=
  ∃ word, shareWord D' b = some word ∧ recordId (some word) = some c

section Boxed

variable {D' : Decoders} {v : World} {c : Nat}

theorem any_some_of {α : Type} {p : α → Bool} {o : Option α} (h : o.any p = true) :
    ∃ y, o = some y ∧ p y = true := by
  cases o with
  | none => cases h
  | some y => exact ⟨y, rfl, h⟩

theorem Boxed.heapBlock (hc : Boxed v c) (b : Nat) (l : Layout) :
    Rep.heapBlock v c b l = false := boxed_heapBlock hc b l

theorem Boxed.staticView (hc : Boxed v c) {p : Ptr} (hp : allocId p = some c) (n : Nat) :
    Rep.staticView v p n = false := by
  obtain ⟨x, hx, hh, -⟩ := hc
  match p, hp with
  | .into a b s o, hp =>
    simp only [allocId, Option.some.injEq] at hp
    subst hp
    unfold Rep.staticView
    simp [hx, hh]

theorem Boxed.nativeView (hc : Boxed v c) {base : Ptr} {l : Layout} {p : Ptr} {n : Nat}
    {e : Option Nat} (h : Rep.nativeView v base l p n e = true) :
    allocId p ≠ some c ∧ allocId base ≠ some c := by
  match base, p, h with
  | .into a b s 0, .into a' b' s' o, h =>
    unfold Rep.nativeView at h
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨hb, -⟩, ha⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := h
    subst ha
    have hne : a' ≠ c := fun e => by subst e; rw [hc.heapBlock] at hb; cases hb
    simp [allocId, hne]
  | .into _ _ _ (_ + 1), _, h => unfold Rep.nativeView at h; simp at h
  | .addr _, _, h => unfold Rep.nativeView at h; simp at h
  | .into _ _ _ 0, .addr _, h => unfold Rep.nativeView at h; simp at h

theorem Boxed.usize (hc : Boxed v c) : cellAs (T := Usize) v c = none := by
  obtain ⟨x, hx, -, -⟩ := hc
  unfold allocOf cellAs at hx
  unfold cellAs
  cases hs : v.cells[c]? with
  | none => rfl
  | some slot =>
    rw [hs] at hx
    simp only [Option.bind_some] at hx ⊢
    exact usize_dec_none_of_alloc hx

theorem Boxed.count (hc : Boxed v c) {refs : Atomic Usize} {k : Nat}
    (h : countAt v refs = some k) : refs.id ≠ c := by
  intro e
  subst e
  simp [countAt, hc.usize] at h

theorem Boxed.ptr (hc : Boxed v c) {k : Nat} {p : Ptr} (h : cellAs (T := Ptr) v k = some p) :
    k ≠ c := by
  intro e
  subst e
  obtain ⟨x, hx, -, -⟩ := hc
  unfold allocOf cellAs at hx
  unfold cellAs at h
  cases hs : v.cells[k]? with
  | none => rw [hs] at h; cases h
  | some slot =>
    rw [hs] at hx h
    simp only [Option.bind_some] at hx h
    rw [ptr_dec_none_of_alloc hx] at h
    cases h

/-- The record cells of a record whose count and native block `Rep` checked. -/
theorem Boxed.native (hc : Boxed v c) {word : Ptr} {r' : Nat} {refs : Atomic Usize} {base : Ptr}
    {l : Layout} {p : Ptr} {n : Nat} {e : Option Nat} {k : Nat}
    (h : recordAt D' v word = some (r', ⟨refs, .native base l⟩)) (hk : countAt v refs = some k)
    (hv : Rep.nativeView v base l p n e = true)
    (hm : c ∈ (recordId (some word)).toList.flatMap (recordFoot D' v)) :
    recordId (some word) = some c := by
  obtain ⟨⟨b, s, rfl⟩, hr, -⟩ := recordAt_spec h
  simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
    List.append_nil] at hm ⊢
  unfold recordFoot recordCells at hm
  rw [hr] at hm
  simp only [List.append_nil, List.mem_cons] at hm
  rcases hm with rfl | rfl | hm
  · rfl
  · exact absurd rfl (hc.count hk)
  · exact absurd (Option.mem_toList.mp hm) (hc.nativeView hv).2

theorem Boxed.repBufCore (hc : Boxed v c) {p : Ptr} {n : Nat} {word : Ptr}
    (h : Rep.repBufCore D' v p n word = true) :
    allocId p ≠ some c ∧
      (c ∈ (recordId (some word)).toList.flatMap (recordFoot D' v) →
        recordId (some word) = some c) := by
  unfold Rep.repBufCore at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨-, h⟩ := h
  match word, h with
  | .addr 0, h =>
    simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at h
    refine ⟨fun hp => ?_, fun hm => by simp [recordId] at hm⟩
    rcases h.2 with ⟨-, hn⟩ | hs
    · cases p with
      | addr _ => cases hp
      | into _ _ _ _ => simp [noProv] at hn
    · rw [hc.staticView hp] at hs; cases hs
  | .addr (d + 1), h =>
    refine ⟨fun hp => ?_, fun hm => by simp [recordId] at hm⟩
    match p, hp, h with
    | .into a b s o, hp, h =>
      simp only [allocId, Option.some.injEq] at hp
      subst hp
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨⟨⟨⟨-, -⟩, hb⟩, -⟩, -⟩, -⟩ := h
      rw [hc.heapBlock] at hb; cases hb
  | .into r b s o, h =>
    simp only at h
    split at h
    · rename_i r' refs base l hrec
      simp only [Bool.and_eq_true] at h
      obtain ⟨hk, hv⟩ := h
      obtain ⟨k, hk', -⟩ := any_some_of hk
      exact ⟨(hc.nativeView hv).1, fun hm => hc.native hrec hk' hv hm⟩
    · cases h

theorem Boxed.repBytes_ptr (hc : Boxed v c) {b : Bytes} (h : Rep.repBytes D' v b = true) :
    allocId b.ptr ≠ some c := by
    intro hp
    unfold Rep.repBytes at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    obtain ⟨ptr, len, kind⟩ := b
    simp only at hp h
    cases kind with
    | static =>
      simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at h
      rcases h with ⟨⟨-, -⟩, hn⟩ | hs
      · cases ptr with
        | addr _ => cases hp
        | into _ _ _ _ => simp [noProv] at hn
      · rw [hc.staticView hp] at hs; cases hs
    | heap base l cnt =>
      simp only [Bool.and_eq_true] at h
      exact (hc.nativeView h.2).1 hp
    | owner tag val cnt =>
      simp only [Bool.and_eq_true] at h
      obtain ⟨-, h⟩ := h
      split at h
      · rename_i o ho
        simp only [Bool.and_eq_true] at h
        obtain ⟨⟨hcore, hwi⟩, -⟩ := h
        have h1 := (hc.repBufCore hcore).1
        match hop : o.ptr, ptr, hwi, hp with
        | .into a1 b1 s1 o1, .into a2 b2 s2 o2, hwi, hp =>
          simp only [within, Bool.and_eq_true, beq_iff_eq] at hwi
          obtain ⟨⟨⟨⟨ha, -⟩, -⟩, -⟩, -⟩ := hwi
          simp only [allocId, Option.some.injEq] at hp
          apply h1
          rw [hop]
          simp only [allocId, Option.some.injEq]
          rw [← ha, hp]
        | .addr _, .into _ _ _ _, hwi, hp =>
          simp [within, noProv] at hwi
        | _, .addr _, _, hp => cases hp
      · cases h

theorem Boxed.repBytes (hc : Boxed v c) {b : Bytes} (h : Rep.repBytes D' v b = true)
    (hm : c ∈ bytesCells D' v b) : ShareNames D' b c := by
  have hptr := hc.repBytes_ptr h
  unfold bytesCells at hm
  rcases List.mem_append.mp hm with hm | hm
  · exact absurd (Option.mem_toList.mp hm) hptr
  unfold Rep.repBytes at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨-, h⟩ := h
  obtain ⟨ptr, len, kind⟩ := b
  cases kind with
  | static => cases hm
  | heap base l cnt =>
    simp only [Bool.and_eq_true] at h
    obtain ⟨⟨k, hk, -⟩, hv⟩ := And.intro (any_some_of h.1) h.2
    simp only [List.mem_cons] at hm
    rcases hm with rfl | hm
    · exact absurd rfl (hc.count hk)
    · exact absurd (Option.mem_toList.mp hm) (hc.nativeView hv).2
  | owner tag val cnt =>
    simp only [Bool.and_eq_true] at h
    obtain ⟨hk, h⟩ := h
    obtain ⟨k, hk, -⟩ := any_some_of hk
    simp only [List.mem_cons] at hm
    rcases hm with rfl | hm
    · exact absurd rfl (hc.count hk)
    · split at hm
      · rename_i o ho
        rw [ho] at h
        simp only [Bool.and_eq_true] at h
        obtain ⟨⟨hcore, -⟩, -⟩ := h
        have h1 := hc.repBufCore hcore
        rcases List.mem_append.mp hm with hm | hm
        · exact absurd (Option.mem_toList.mp hm) h1.1
        · refine ⟨o.word, by simp [shareWord, ho], h1.2 ?_⟩
          simp only [List.mem_flatMap] at hm ⊢
          obtain ⟨r, hr, hc'⟩ := hm
          exact ⟨r, hr, mem_recordFoot_of_cells hc'⟩
      · cases hm


theorem Boxed.repMut (hc : Boxed v c) {p : Ptr} {n cap : Nat} {word : Ptr}
    (h : Rep.repMut D' v p n cap word = true) :
    allocId p ≠ some c ∧
      (c ∈ (recordId (some word)).toList.flatMap (recordFoot D' v) →
        recordId (some word) = some c) := by
  unfold Rep.repMut at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨-, -⟩, h⟩ := h
  match word, h with
  | .addr 0, h =>
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    refine ⟨fun hp => ?_, fun hm => by simp [recordId] at hm⟩
    obtain ⟨-, hn⟩ := h
    cases p with
    | addr _ => cases hp
    | into _ _ _ _ => simp [noProv] at hn
  | .addr (d + 1), h =>
    refine ⟨fun hp => ?_, fun hm => by simp [recordId] at hm⟩
    match p, hp, h with
    | .into a b s o, hp, h =>
      simp only [allocId, Option.some.injEq] at hp
      subst hp
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨⟨⟨⟨⟨-, -⟩, -⟩, hb⟩, -⟩, -⟩, -⟩ := h
      rw [hc.heapBlock] at hb; cases hb
  | .into r b s o, h =>
    simp only at h
    split at h
    · rename_i r' refs base l hrec
      simp only [Bool.and_eq_true, beq_iff_eq] at h
      obtain ⟨hk, hv⟩ := h
      exact ⟨(hc.nativeView hv).1, fun hm => hc.native hrec hk hv hm⟩
    · cases h

theorem Boxed.repBuf (hc : Boxed v c) {p : Ptr} {n : Nat} {word : Ptr}
    (h : Rep.repBuf D' v p n word = true) :
    allocId p ≠ some c ∧
      (c ∈ (recordId (some word)).toList.flatMap (recordFoot D' v) →
        recordId (some word) = some c ∨ ∃ r refs bs,
          recordAt D' v word = some (r, ⟨refs, .external bs⟩) ∧ ShareNames D' bs c) := by
  unfold Rep.repBuf at h
  simp only [Bool.or_eq_true] at h
  rcases h with h | h
  · have := hc.repBufCore h
    exact ⟨this.1, fun hm => .inl (this.2 hm)⟩
  · split at h
    · rename_i r' refs bs hrec
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨⟨⟨-, hcnt⟩, hwi⟩, hrb⟩, -⟩ := h
      obtain ⟨k, hk, -⟩ := any_some_of hcnt
      have hbp := hc.repBytes_ptr hrb
      refine ⟨fun hp => ?_, fun hm => ?_⟩
      · match hq : bs.ptr, p, hwi, hp with
        | .into a1 b1 s1 o1, .into a2 b2 s2 o2, hwi, hp =>
          simp only [within, Bool.and_eq_true, beq_iff_eq] at hwi
          obtain ⟨⟨⟨⟨ha, -⟩, -⟩, -⟩, -⟩ := hwi
          simp only [allocId, Option.some.injEq] at hp
          apply hbp
          rw [hq]
          simp only [allocId, Option.some.injEq]
          rw [← ha, hp]
        | .addr _, .into _ _ _ _, hwi, hp =>
          simp [within, noProv] at hwi
        | _, .addr _, _, hp => cases hp
      · obtain ⟨⟨b, s, rfl⟩, hr, -⟩ := recordAt_spec hrec
        simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
          List.append_nil] at hm ⊢
        unfold recordFoot recordCells at hm
        rw [hr] at hm
        simp only [List.append_nil, List.mem_append, List.mem_cons, List.not_mem_nil,
          or_false] at hm
        rcases hm with (rfl | rfl) | hm
        · exact .inl rfl
        · exact absurd rfl (hc.count hk)
        · exact .inr ⟨r', refs, bs, hrec, hc.repBytes hrb hm⟩
    · cases h

/-- A boxed cell in the footprint of a valid `IoBuf`, `IoBufMut` or `Bytes` is a record that the
handle's word or one of its shares names. -/
theorem boxed_footH (hc : Boxed v c) {x : Handle} (hr : repH D' v x.h = true)
    (hm : c ∈ footH D' v x.h) (hsx : x.Single := by trivial) :
    ∃ word ∈ repWords D' v x.h, recordId (some word) = some c := by
  cases x with
  | bufs b => exact hsx.elim
  | muts b => exact hsx.elim
  | «mut» b =>
    simp only [Handle.h] at hr hm
    unfold repH at hr
    unfold footH at hm
    simp only at hr hm
    have h := hc.repMut hr
    rcases List.mem_append.mp hm with hm | hm
    · exact absurd (Option.mem_toList.mp hm) h.1
    · exact ⟨b.owner._0, List.mem_append_left _ (by simp [wordOf, Handle.h]), h.2 hm⟩
  | buf b =>
    simp only [Handle.h] at hr hm
    unfold repH at hr
    unfold footH at hm
    simp only at hr hm
    obtain ⟨word, hword, hrep⟩ := any_some_of hr
    have h := hc.repBuf hrep
    rcases List.mem_cons.mp hm with rfl | hm
    · exact absurd rfl (hc.ptr hword)
    rw [hword] at hm
    rcases List.mem_append.mp hm with hm | hm
    · exact absurd (Option.mem_toList.mp hm) h.1
    · rcases h.2 hm with hn | ⟨r, refs, bs, hrec, sw, hsw, hn⟩
      · exact ⟨word, List.mem_append_left _ (by simp [wordOf, Handle.h, hword]), hn⟩
      · refine ⟨sw, List.mem_append_right _ (List.mem_filterMap.mpr ⟨bs, ?_, hsw⟩), hn⟩
        exact mem_allBytes_inner (r := r) (refs := refs) (List.mem_singleton_self _)
          (by simp [wordOf, Handle.h, hword, hrec])
  | bytes b =>
    simp only [Handle.h] at hr hm
    unfold repH at hr
    unfold footH at hm
    simp only at hr hm
    obtain ⟨sw, hsw, hn⟩ := hc.repBytes hr hm
    exact ⟨sw, List.mem_append_right _ (List.mem_filterMap.mpr
      ⟨b, mem_allBytes_named (List.mem_singleton_self _), hsw⟩), hn⟩

end Boxed

end Commonware.LawProof
