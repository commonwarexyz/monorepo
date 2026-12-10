import Commonware.LawProof.OverKept

/-!
# A sole block lies in the footprint of no other handle (S)

A block that one handle owns alone (`soleAlloc`: the block of an `IoBufMut`) changes under
writes of that handle only. This file proves that no other handle reaches it, from `Inv`
(`Core/RawRep.lean`), cell by cell of the other handle's footprint:

```text
 cell of footH of the other handle      why it is not the block a
 its owner cell, a count cell           Separate: an atomic is no allocation, and a is the
                                        view allocation of a named handle
 a view allocation it reaches           disjoint: viewAllocs of another handle miss a
 a record                               a holds bytes, a record holds a typed value
 the native block of a record, the      Separate: a block has one holder. The holder of a
 block of a heap share                  is the IoBufMut itself (a descriptor) or its record,
                                        whose count is 1, so no other handle names it
```

The handles are those of a list that `Inv` checks, by position: `Bufs` names them through a
permutation of the held entries, and `held_index` finds distinct positions for distinct names.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-! ## Lists -/

theorem allDistinct_nodup {α : Type} [BEq α] [LawfulBEq α] :
    ∀ {l : List α}, allDistinct l = true → l.Nodup
  | [], _ => List.nodup_nil
  | x :: xs, h => by
    simp only [allDistinct, Bool.and_eq_true, Bool.not_eq_true'] at h
    refine List.nodup_cons.mpr ⟨fun hx => ?_, allDistinct_nodup h.2⟩
    have := List.contains_iff_mem.mpr hx
    rw [h.1] at this
    cases this

/-- Two members of a list whose images are distinct in order are equal when their images are. -/
theorem nodup_map_inj {α β : Type} {f : α → β} :
    ∀ {l : List α}, (l.map f).Nodup → ∀ {x y : α}, x ∈ l → y ∈ l → f x = f y → x = y
  | [], _, _, _, hx, _, _ => nomatch hx
  | z :: zs, h, x, y, hx, hy, he => by
    simp only [List.map_cons, List.nodup_cons, List.mem_map] at h
    obtain ⟨hz, hzs⟩ := h
    rcases List.mem_cons.mp hx with hx1 | hx2 <;> rcases List.mem_cons.mp hy with hy1 | hy2
    · rw [hx1, hy1]
    · rw [hx1] at he; exact absurd ⟨y, hy2, he.symm⟩ hz
    · rw [hy1] at he; exact absurd ⟨x, hx2, he⟩ hz
    · exact nodup_map_inj hzs hx2 hy2 he

/-- Two positions of a list that satisfy `p` make a filter of length at least 2. -/
theorem two_le_length_filter {α : Type} {p : α → Bool} :
    ∀ {l : List α} {k j : Nat} {x y : α}, l[k]? = some x → l[j]? = some y → k ≠ j →
      p x = true → p y = true → 2 ≤ (l.filter p).length
  | [], k, _, _, _, hk, _, _, _, _ => by simp at hk
  | z :: zs, k, j, x, y, hk, hj, hkj, hx, hy => by
    cases k with
    | zero =>
      cases j with
      | zero => exact absurd rfl hkj
      | succ j =>
        have hz : z = x := by simpa using hk
        have hj' : zs[j]? = some y := by simpa using hj
        have : 0 < (zs.filter p).length :=
          List.length_filter_pos_iff.mpr ⟨y, List.mem_of_getElem? hj', hy⟩
        rw [List.filter_cons_of_pos (by rw [hz]; exact hx), List.length_cons]
        omega
    | succ k =>
      cases j with
      | zero =>
        have hz : z = y := by simpa using hj
        have hk' : zs[k]? = some x := by simpa using hk
        have : 0 < (zs.filter p).length :=
          List.length_filter_pos_iff.mpr ⟨x, List.mem_of_getElem? hk', hx⟩
        rw [List.filter_cons_of_pos (by rw [hz]; exact hy), List.length_cons]
        omega
      | succ j =>
        simp only [List.getElem?_cons_succ] at hk hj
        have := two_le_length_filter (p := p) hk hj (fun h => hkj (by rw [h])) hx hy
        simp only [List.filter_cons]
        split <;> (try simp only [List.length_cons]) <;> omega

/-- A member of `l.erase x` sits in `l` at a position other than the first one of `x`. -/
theorem idx_other {α : Type} [BEq α] [LawfulBEq α] :
    ∀ {l : List α} {x y : α}, x ∈ l → y ∈ l.erase x → ∃ j, l[j]? = some y ∧ j ≠ l.idxOf x
  | [], _, _, hx, _ => nomatch hx
  | z :: zs, x, y, hx, hy => by
    by_cases hzx : z = x
    · subst hzx
      simp only [List.erase_cons_head] at hy
      obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hy
      exact ⟨j + 1, by simpa using hj, by simp [List.idxOf_cons_self]⟩
    · have hx' : x ∈ zs := by
        rcases List.mem_cons.mp hx with h | h
        · exact absurd h.symm hzx
        · exact h
      rw [List.erase_cons_tail (by simpa using hzx)] at hy
      have hidx : (z :: zs).idxOf x = zs.idxOf x + 1 := by
        simp [List.idxOf_cons, hzx]
      rcases List.mem_cons.mp hy with rfl | hy
      · exact ⟨0, rfl, by omega⟩
      · obtain ⟨j, hj, hne⟩ := idx_other hx' hy
        exact ⟨j + 1, by simpa using hj, by omega⟩

/-- Setting the position of `x` to `y` in a permutation of `x :: e` gives one of `y :: e`. -/
theorem perm_set {α : Type} {l e : List α} {k : Nat} {x y : α} (hk : l[k]? = some x)
    (hp : (x :: e).Perm l) : (y :: e).Perm (l.set k y) := by
  obtain ⟨hlt, hx⟩ := List.getElem?_eq_some_iff.mp hk
  have h1 : l = l.take k ++ x :: l.drop (k + 1) := by
    conv => lhs; rw [← List.take_append_drop k l]
    rw [List.drop_eq_getElem_cons hlt, hx]
  have h2 : l.set k y = l.take k ++ y :: l.drop (k + 1) := by
    rw [List.set_eq_take_append_cons_drop, ite_eq_left_iff.mpr (fun h => absurd hlt h)]
  have h3 : (x :: e).Perm (x :: (l.take k ++ l.drop (k + 1))) := by
    refine hp.trans ?_
    conv => lhs; rw [h1]
    exact List.perm_middle
  have h4 : e.Perm (l.take k ++ l.drop (k + 1)) := (List.perm_cons x).mp h3
  rw [h2]
  exact ((List.perm_cons y).mpr h4).trans List.perm_middle.symm


/-! ## Who is in the lists of Inv -/

section Members

variable {D' : Decoders} {v : World} {l : List H}

theorem mem_innerBytes {y : H} (hy : y ∈ l) {r : Nat} {refs : Atomic Usize} {b : Bytes}
    (h : (wordOf v y).bind (recordAt D' v) = some (r, ⟨refs, .external b⟩)) :
    (r, b) ∈ innerBytes D' v l := by
  unfold innerBytes
  rw [mem_dedup, List.mem_filterMap]
  exact ⟨y, hy, by rw [h]⟩

theorem mem_allBytes_inner {y : H} (hy : y ∈ l) {r : Nat} {refs : Atomic Usize} {b : Bytes}
    (h : (wordOf v y).bind (recordAt D' v) = some (r, ⟨refs, .external b⟩)) :
    b ∈ allBytes D' v l :=
  List.mem_append_right _ (List.mem_map.mpr ⟨(r, b), mem_innerBytes hy h, rfl⟩)

theorem mem_allBytes_named {b : Bytes} (hy : H.bytes b ∈ l) : b ∈ allBytes D' v l :=
  List.mem_append_left _ (List.mem_filterMap.mpr ⟨.bytes b, hy, rfl⟩)

theorem mem_ownerShares {b : Bytes} (hb : b ∈ allBytes D' v l) {tag : Nat} {val : Val}
    {cnt : Atomic Usize} (hk : b.kind = .owner tag val cnt) {o : OwnerV}
    (ho : D'.owner tag val = some o) : (cnt.id, o.word) ∈ ownerShares D' v l := by
  unfold ownerShares
  rw [mem_dedup, List.mem_filterMap]
  refine ⟨b, hb, ?_⟩
  obtain ⟨ptr, len, kind⟩ := b
  simp only at hk
  subst hk
  simp [ho]

theorem mem_records {word : Ptr}
    (hw : word ∈ l.filterMap (wordOf v) ++ (ownerShares D' v l).map (·.2)) {r : Nat}
    {rec : RecordV} (h : recordAt D' v word = some (r, rec)) : (r, rec) ∈ records D' v l := by
  unfold records
  rw [mem_dedup, List.mem_filterMap]
  exact ⟨word, hw, h⟩

theorem mem_countCells_record {r : Nat} {rec : RecordV} (h : (r, rec) ∈ records D' v l) :
    rec.refs.id ∈ (countCells D' v l).map (·.1) := by
  unfold countCells
  simp only [List.map_append, List.map_map, List.mem_append, List.mem_map]
  exact .inl ⟨(r, rec), h, rfl⟩

theorem mem_countCells_bytes {b : Bytes} (hb : b ∈ allBytes D' v l) {cnt : Atomic Usize}
    (hc : b.kind.count? = some cnt) : cnt.id ∈ (countCells D' v l).map (·.1) := by
  unfold countCells
  simp only [List.map_append, List.mem_append, List.mem_map]
  refine .inr ⟨(cnt.id, .inr b.kind), List.mem_filterMap.mpr ⟨b, hb, by rw [hc]; rfl⟩, rfl⟩

theorem mem_claims_record {r : Nat} {rec : RecordV} (h : (r, rec) ∈ records D' v l)
    {base : Ptr} {lay : Layout} (hs : rec.storage = .native base lay) {c : Nat}
    (hc : allocId base = some c) : (Holder.record r, c) ∈ claims D' v l := by
  unfold claims
  refine List.mem_append_left _ (List.mem_append_right _ (List.mem_filterMap.mpr ⟨(r, rec), h, ?_⟩))
  obtain ⟨refs, st⟩ := rec
  simp only at hs
  subst hs
  simp [hc]

theorem mem_claims_share {b : Bytes} (hb : b ∈ allBytes D' v l) {base : Ptr} {lay : Layout}
    {cnt : Atomic Usize} (hk : b.kind = .heap base lay cnt) {c : Nat}
    (hc : allocId base = some c) : (Holder.share cnt.id, c) ∈ claims D' v l := by
  unfold claims
  refine List.mem_append_right _ (mem_dedup.mpr (List.mem_filterMap.mpr ⟨b, hb, ?_⟩))
  obtain ⟨ptr, len, kind⟩ := b
  simp only at hk
  subst hk
  simp [hc]

theorem mem_claims_desc {k : Nat} {x : H} (hk : l[k]? = some x) (hd : isDesc (wordOf v x) = true)
    {a : Nat} (ha : viewAlloc x = some a) : (Holder.descHandle k, a) ∈ claims D' v l := by
  unfold claims
  refine List.mem_append_left _ (List.mem_append_left _ (List.mem_append_left _
    (List.mem_filterMap.mpr ⟨k, List.mem_range.mpr (List.getElem?_eq_some_iff.mp hk).1, ?_⟩)))
  simp [hk, hd, ha]

theorem mem_viewAllocs_own {y : H} {a : Nat} (h : viewAlloc y = some a) :
    a ∈ viewAllocs D' v y := by
  unfold viewAllocs
  exact List.mem_append_left _ (by rw [h]; exact List.mem_singleton_self _)

theorem mem_viewAllocs_bytes {y : H} {b : Bytes} (hb : b ∈ allBytes D' v [y]) {a : Nat}
    (h : allocId b.ptr = some a) : a ∈ viewAllocs D' v y := by
  unfold viewAllocs
  refine List.mem_append_right _ (List.mem_flatMap.mpr ⟨b, hb, ?_⟩)
  exact List.mem_append_left _ (by rw [h]; exact List.mem_singleton_self _)

theorem mem_viewAllocs_owner {y : H} {b : Bytes} (hb : b ∈ allBytes D' v [y]) {tag : Nat}
    {val : Val} {cnt : Atomic Usize} (hk : b.kind = .owner tag val cnt) {o : OwnerV}
    (ho : D'.owner tag val = some o) {a : Nat} (h : allocId o.ptr = some a) :
    a ∈ viewAllocs D' v y := by
  unfold viewAllocs
  refine List.mem_append_right _ (List.mem_flatMap.mpr ⟨b, hb, ?_⟩)
  refine List.mem_append_right _ ?_
  rw [hk]
  simp [ho, h]

end Members

/-! ## What Inv gives -/

theorem inv_parts {D' : Decoders} {v : World} {l : List H} (h : Rep.Inv D' v l = true) :
    (∀ x ∈ l, repH D' v x = true) ∧ countsOk D' v l = true ∧ sharesOk D' v l = true ∧
      disjoint D' v l = true ∧ Separate D' v l = true := by
  unfold Rep.Inv at h
  simp only [Bool.and_eq_true, List.all_eq_true] at h
  exact ⟨h.1.1.1.1, h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩

/-- `disjoint` at two positions. -/
theorem disjoint_pair {D' : Decoders} {v : World} {l : List H} (h : disjoint D' v l = true)
    {k j : Nat} {x y : H} (hk : l[k]? = some x) (hj : l[j]? = some y) (hkj : k ≠ j) {a : Nat}
    (ha : soleAlloc v x = some a) : a ∉ viewAllocs D' v y := by
  unfold disjoint at h
  rw [List.all_eq_true] at h
  have h1 := h k (List.mem_range.mpr (List.getElem?_eq_some_iff.mp hk).1)
  rw [List.all_eq_true] at h1
  have h2 := h1 j (List.mem_range.mpr (List.getElem?_eq_some_iff.mp hj).1)
  have hb : (k == j) = false := by simp [hkj]
  simp only [hb, Bool.false_or, hk, hj, ha, Bool.not_eq_true'] at h2
  intro hm
  rw [List.contains_iff_mem.mpr hm] at h2
  cases h2

/-- `Separate`: a block has one holder, and no atomic is an allocation of the handles. -/
theorem separate_parts {D' : Decoders} {v : World} {l : List H} (h : Separate D' v l = true) :
    ((claims D' v l).map (·.2)).Nodup ∧
      ∀ c, (c ∈ ownerCells l ∨ c ∈ (countCells D' v l).map (·.1)) →
        c ∉ l.filterMap viewAlloc := by
  unfold Separate at h
  simp only [Bool.and_eq_true, List.all_eq_true] at h
  obtain ⟨⟨⟨⟨⟨h1, -⟩, -⟩, h4⟩, -⟩, -⟩ := h
  refine ⟨allDistinct_nodup h1, fun c hc hm => ?_⟩
  have h5 := h4 c (by
    rcases hc with hc | hc
    · exact List.mem_append_left _ (List.mem_append_left _ hc)
    · exact List.mem_append_left _ (List.mem_append_right _ (mem_dedup.mpr hc)))
  have h6 := List.contains_iff_mem.mpr
    (List.mem_append_left _ (List.mem_append_right _ hm) :
      c ∈ (claims D' v l).map (·.2) ++ l.filterMap viewAlloc ++ (records D' v l).map (·.1))
  rw [h6] at h5
  cases h5


/-- `countsOk` at the word of a named handle: its record counts exactly its tokens. -/
theorem countsOk_word {D' : Decoders} {v : World} {l : List H} (h : countsOk D' v l = true)
    {word : Ptr} (hw : word ∈ l.filterMap (wordOf v)) {r : Nat} {rec : RecordV}
    (hrec : recordAt D' v word = some (r, rec)) : countAt v rec.refs = some (tokens D' v l r) := by
  unfold countsOk at h
  simp only [List.all_eq_true] at h
  have h1 := h word (List.mem_append_left _ hw)
  obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec hrec
  simp only [recordId, hrec, beq_iff_eq] at h1
  exact h1

/-- What `Rep` of an `IoBufMut` with capacity or a non-null word says of its block and word. -/
theorem repMut_shape {D' : Decoders} {w : World} {p : Ptr} {n cap : Nat} {word : Ptr} {a : Nat}
    (h : repMut D' w p n cap word = true) (hcap : 0 < cap ∨ word ≠ .addr 0)
    (hp : allocId p = some a) :
    (∃ x bl, allocOf w a = some x ∧ x.content = .bytes bl) ∧
      ((∃ d, word = .addr d ∧ d % 2 = 1) ∨
        ∃ rb refs base lay, recordAt D' w word = some (rb, ⟨refs, .native base lay⟩) ∧
          countAt w refs = some 1 ∧ allocId base = some a) := by
  unfold repMut at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨-, h⟩ := h
  match word, p, hp, h with
  | .addr 0, _, _, h =>
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    rcases hcap with hcap | hcap
    · omega
    · exact absurd rfl hcap
  | .addr (d + 1), .into a' b s o, hp, h =>
    simp only [allocId, Option.some.injEq] at hp
    subst hp
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨hd, -⟩, -⟩, hb⟩, -⟩, -⟩, -⟩ := h
    obtain ⟨x, bl, hx, -, -, -, -, -, -, -, hc, -⟩ := heapBlock_spec hb
    exact ⟨⟨x, bl, hx, hc⟩, .inl ⟨d + 1, rfl, hd⟩⟩
  | .into r b s o, p, hp, h =>
    simp only at h
    split at h
    · rename_i r' refs base lay hrec
      simp only [Bool.and_eq_true, beq_iff_eq] at h
      obtain ⟨hcnt, hv⟩ := h
      match base, p, hp, hv with
      | .into a0 b0 s0 0, .into a' b' s' o', hp, hv =>
        simp only [allocId, Option.some.injEq] at hp
        subst hp
        simp only [nativeView, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hv
        obtain ⟨⟨⟨⟨⟨⟨⟨hb, -⟩, ha⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hv
        subst ha
        obtain ⟨x, bl, hx, -, -, -, -, -, -, -, hc, -⟩ := heapBlock_spec hb
        exact ⟨⟨x, bl, hx, hc⟩, .inr ⟨r', refs, _, lay, hrec, hcnt, rfl⟩⟩
    · cases h

/-- What `Rep` of a view under a record word says of its record, as `recordAt` reads it. -/
theorem repBufCore_recordAt {D' : Decoders} {w : World} {p : Ptr} {n : Nat} {word : Ptr} {r : Nat}
    (h : repBufCore D' w p n word = true) (hid : recordId (some word) = some r) :
    ∃ refs base lay, recordAt D' w word = some (r, ⟨refs, .native base lay⟩) := by
  match word, hid, h with
  | .into r' b s 0, hid, h =>
    simp only [recordId, Option.some.injEq] at hid
    subst hid
    unfold repBufCore at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    split at h
    · rename_i r'' refs base l hrec
      obtain ⟨⟨b', s', he⟩, -, -⟩ := recordAt_spec hrec
      simp only [Ptr.into.injEq] at he
      obtain ⟨rfl, -, -, -⟩ := he
      exact ⟨refs, base, l, hrec⟩
    · cases h

/-- Where a cell of a valid handle's footprint comes from: what tells it apart from a block that
another handle holds alone. -/
inductive FootCell (v : World) (l : List H) (y : H) (c : Nat) : Prop where
  | owner : c ∈ ownerCells l → FootCell v l y c
  | view : c ∈ viewAllocs D v y → FootCell v l y c
  | count : c ∈ (countCells D v l).map (·.1) → FootCell v l y c
  | record (x : Alloc) (ty : Nat) (val : Option Val) :
      allocOf v c = some x → x.content = .typed ty val → FootCell v l y c
  | native (r : Nat) (rec : RecordV) (base : Ptr) (lay : Layout) :
      (r, rec) ∈ records D v l → rec.storage = .native base lay → allocId base = some c →
      (recordId (wordOf v y) = some r ∨ ∃ s ∈ ownerShares D v l, recordId (some s.2) = some r) →
      FootCell v l y c
  | share (cnt : Nat) : (Holder.share cnt, c) ∈ claims D v l → FootCell v l y c

theorem recordOf_typed {D' : Decoders} {w : World} {r : Nat} {rec : RecordV}
    (h : recordOf D' w r = some rec) :
    ∃ x ty val, allocOf w r = some x ∧ x.content = .typed ty val := by
  unfold recordOf at h
  cases hx : allocOf w r with
  | none => rw [hx] at h; cases h
  | some x =>
    rw [hx] at h
    simp only [Option.bind_some] at h
    cases hc : x.content with
    | bytes _ => rw [hc] at h; cases h
    | typed ty val => exact ⟨x, ty, val, rfl, hc⟩

/-- The cells of a record that a word of the handles names. -/
theorem recordCells_cases {v : World} {l : List H} {y : H} {word : Ptr}
    (hw : word ∈ l.filterMap (wordOf v) ++ (ownerShares D v l).map (·.2)) {r : Nat}
    {rec : RecordV} (hrec : recordAt D v word = some (r, rec))
    (hprov : recordId (wordOf v y) = some r ∨
      ∃ s ∈ ownerShares D v l, recordId (some s.2) = some r)
    {c : Nat} (hc : c ∈ recordCells D v r) : FootCell v l y c := by
  obtain ⟨-, hr, -⟩ := recordAt_spec hrec
  have hmem := mem_records hw hrec
  unfold recordCells at hc
  rw [hr] at hc
  simp only [List.mem_cons] at hc
  rcases hc with rfl | rfl | hc
  · obtain ⟨x, ty, val, hx, hcx⟩ := recordOf_typed hr
    exact .record x ty val hx hcx
  · exact .count (mem_countCells_record hmem)
  · obtain ⟨refs, st⟩ := rec
    cases st with
    | external _ => cases hc
    | native base lay =>
      cases hb : allocId base with
      | none => simp only [hb] at hc; cases hc
      | some c' =>
        simp only [hb, Option.toList_some, List.mem_singleton] at hc
        subst hc
        exact .native r _ base lay hmem rfl hb hprov

/-- The cells of a `Bytes` that a handle keeps. -/
theorem bytesCells_cases {v : World} {l : List H} {y : H} {b : Bytes}
    (hb : b ∈ allBytes D v l) (hby : b ∈ allBytes D v [y]) (hrep : repBytes D v b = true)
    {c : Nat} (hc : c ∈ bytesCells D v b) : FootCell v l y c := by
  unfold bytesCells at hc
  rcases List.mem_append.mp hc with hc | hc
  · cases hp : allocId b.ptr with
    | none => rw [hp] at hc; cases hc
    | some c' =>
      rw [hp] at hc
      simp only [Option.toList_some, List.mem_singleton] at hc
      subst hc
      exact .view (mem_viewAllocs_bytes hby hp)
  · unfold repBytes at hrep
    simp only [Bool.and_eq_true] at hrep
    obtain ⟨-, hrep⟩ := hrep
    rcases hk : b.kind with _ | ⟨base, lay, cnt⟩ | ⟨tag, val, cnt⟩
    · simp only [hk] at hc; cases hc
    · simp only [hk, List.mem_cons] at hc
      rcases hc with rfl | hc
      · exact .count (mem_countCells_bytes hb (by rw [hk]; rfl))
      · cases hp : allocId base with
        | none => rw [hp] at hc; cases hc
        | some c' =>
          rw [hp] at hc
          simp only [Option.toList_some, List.mem_singleton] at hc
          subst hc
          exact .share cnt.id (mem_claims_share hb hk hp)
    · simp only [hk, List.mem_cons] at hc hrep
      rcases hc with rfl | hc
      · exact .count (mem_countCells_bytes hb (by rw [hk]; rfl))
      · cases ho : D.owner tag val with
        | none => rw [ho] at hc; cases hc
        | some o =>
          rw [ho] at hc
          simp only [ho, Bool.and_eq_true] at hrep
          obtain ⟨-, ⟨hcore, -⟩, -⟩ := hrep
          rcases List.mem_append.mp hc with hc | hc
          · cases hp : allocId o.ptr with
            | none => rw [hp] at hc; cases hc
            | some c' =>
              rw [hp] at hc
              simp only [Option.toList_some, List.mem_singleton] at hc
              subst hc
              exact .view (mem_viewAllocs_owner hby hk ho hp)
          · cases hid : recordId (some o.word) with
            | none => rw [hid] at hc; cases hc
            | some r2 =>
              rw [hid] at hc
              simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil,
                List.append_nil] at hc
              obtain ⟨refs, base, lay, hrec⟩ := repBufCore_recordAt hcore hid
              have hs := mem_ownerShares hb hk ho
              exact recordCells_cases
                (List.mem_append_right _ (List.mem_map.mpr ⟨_, hs, rfl⟩)) hrec
                (.inr ⟨_, hs, hid⟩) hc


theorem mem_ownerCells {l : List H} {p : Ptr} {n : Nat} {c : Atomic Ptr} (h : H.buf p n c ∈ l) :
    c.id ∈ ownerCells l :=
  List.mem_filterMap.mpr ⟨_, h, rfl⟩

theorem viewAlloc_of_allocId {x : Handle} {a : Nat}
    (h : allocId (match x with
      | .mut b => b.ptr | .buf b => b.ptr | .bytes b => b.ptr | _ => .addr 0) = some a) :
    viewAlloc x.h = some a := by
  cases x with
  | bufs b => simp [allocId] at h
  | muts b => simp [allocId] at h
  | «mut» b =>
    simp only at h
    cases hp : b.ptr with
    | addr _ => rw [hp] at h; cases h
    | into a' _ _ _ =>
      rw [hp] at h; simp only [allocId, Option.some.injEq] at h; subst h
      simp [Handle.h, hp, viewAlloc]
  | buf b =>
    simp only at h
    cases hp : b.ptr with
    | addr _ => rw [hp] at h; cases h
    | into a' _ _ _ =>
      rw [hp] at h; simp only [allocId, Option.some.injEq] at h; subst h
      simp [Handle.h, hp, viewAlloc]
  | bytes b =>
    simp only at h
    obtain ⟨ptr, len, kind⟩ := b
    cases ptr with
    | addr _ => cases h
    | into a' _ _ _ =>
      simp only [allocId, Option.some.injEq] at h; subst h; simp [Handle.h, viewAlloc]

/-- What `Rep` of an `IoBufMut` under a record word says of its record. -/
theorem repMut_recordAt {D' : Decoders} {w : World} {p : Ptr} {n cap : Nat} {word : Ptr} {r : Nat}
    (h : repMut D' w p n cap word = true) (hid : recordId (some word) = some r) :
    ∃ rec, recordAt D' w word = some (r, rec) := by
  match word, hid, h with
  | .into r' b s 0, hid, h =>
    simp only [recordId, Option.some.injEq] at hid
    subst hid
    unfold repMut at h
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    split at h
    · rename_i r'' refs base l hrec
      obtain ⟨⟨b', s', he⟩, -, -⟩ := recordAt_spec hrec
      simp only [Ptr.into.injEq] at he
      obtain ⟨rfl, -, -, -⟩ := he
      exact ⟨_, hrec⟩
    · cases h

/-- The record a valid handle names keeps valid storage: the native block that every view of
the record lies in, or the valid `Bytes` that the record keeps. -/
theorem storageOk_of_repH {D' : Decoders} {w : World} {x : H} {word : Ptr} {r : Nat}
    {rec : RecordV} (hr : repH D' w x = true) (hxw : wordOf w x = some word)
    (hrec : recordAt D' w word = some (r, rec)) : storageOk D' w rec.storage = true := by
  obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
  obtain ⟨refs, st⟩ := rec
  cases x with
  | buf p n c =>
    simp only [wordOf] at hxw
    simp only [repH, hxw, Option.any_some] at hr
    unfold repBuf repBufCore at hr
    simp only [hrec] at hr
    cases st with
    | native base l =>
      simp only [Bool.or_false, Bool.and_eq_true] at hr
      exact storageOk_of_nativeView hr.2.2
    | external bs =>
      simp only [Bool.and_false, Bool.false_or, Bool.and_eq_true] at hr
      rw [storageOk_external]
      exact hr.1.2
  | bufMut p n cap wd =>
    simp only [wordOf, Option.some.injEq] at hxw
    subst hxw
    simp only [repH] at hr
    unfold repMut at hr
    simp only [hrec] at hr
    cases st with
    | native base l =>
      simp only [Bool.and_eq_true] at hr
      exact storageOk_of_nativeView hr.2.2
    | external bs => simp at hr
  | token wd =>
    simp only [wordOf, Option.some.injEq] at hxw
    subst hxw
    simp only [repH, hrec, Bool.and_eq_true] at hr
    exact hr.2
  | bytes b => simp [wordOf] at hxw
  | own c => simp [wordOf] at hxw
  | arc c => simp [wordOf] at hxw
  | weak c => simp [wordOf] at hxw

/-- The cells that the record of a named handle's word reaches. -/
theorem recordFoot_cases {v : World} {l : List H} {y : H} {word : Ptr} (hy : y ∈ l)
    (hwy : wordOf v y = some word) {r : Nat} {rec : RecordV}
    (hrec : recordAt D v word = some (r, rec))
    (hin : ∀ refs b, rec = ⟨refs, .external b⟩ → repBytes D v b = true)
    {c : Nat} (hc : c ∈ recordFoot D v r) : FootCell v l y c := by
  have hw : word ∈ l.filterMap (wordOf v) ++ (ownerShares D v l).map (·.2) :=
    List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, hy, hwy⟩)
  obtain ⟨⟨b0, s0, rfl⟩, hr, -⟩ := recordAt_spec hrec
  have hprov : recordId (wordOf v y) = some r ∨
      ∃ s ∈ ownerShares D v l, recordId (some s.2) = some r := .inl (by rw [hwy]; rfl)
  unfold recordFoot at hc
  rcases List.mem_append.mp hc with hc | hc
  · exact recordCells_cases hw hrec hprov hc
  · rw [hr] at hc
    obtain ⟨refs, st⟩ := rec
    cases st with
    | native _ _ => cases hc
    | external bb =>
      have hbind : (wordOf v y).bind (recordAt D v) = some (r, ⟨refs, .external bb⟩) := by
        rw [hwy]; exact hrec
      exact bytesCells_cases (mem_allBytes_inner hy hbind)
        (mem_allBytes_inner (List.mem_singleton_self y) hbind) (hin refs bb rfl) hc

/-- Every cell of the footprint of a valid buffer handle of the list is a `FootCell`. -/
theorem footH_cases {v : World} {l : List H} {x : Handle} (hx : x.h ∈ l)
    (hrep : repH D v x.h = true) {c : Nat} (hc : c ∈ footH D v x.h)
    (hsx : x.Single := by trivial) : FootCell v l x.h c := by
  cases x with
  | bufs b => exact hsx.elim
  | muts b => exact hsx.elim
  | «mut» b =>
    have hrep' : repMut D v b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true := hrep
    simp only [Handle.h, footH] at hc
    rcases List.mem_append.mp hc with hc | hc
    · cases hp : allocId b.ptr with
      | none => rw [hp] at hc; cases hc
      | some c' =>
        rw [hp] at hc
        simp only [Option.toList_some, List.mem_singleton] at hc
        subst hc
        exact .view (mem_viewAllocs_own (viewAlloc_of_allocId (x := .mut b) hp))
    · cases hid : recordId (some b.owner._0) with
      | none => rw [hid] at hc; cases hc
      | some r =>
        rw [hid] at hc
        simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil] at hc
        obtain ⟨rec, hrec⟩ := repMut_recordAt hrep' hid
        refine recordFoot_cases hx rfl hrec (fun refs bb he => ?_) hc
        subst he
        exfalso
        unfold repMut at hrep'
        simp only [Bool.and_eq_true] at hrep'
        obtain ⟨-, hrep'⟩ := hrep'
        obtain ⟨⟨b0, s0, hw⟩, -, -⟩ := recordAt_spec hrec
        rw [hw] at hrep' hrec
        simp only [hrec] at hrep'
        cases hrep'
  | buf b =>
    simp only [Handle.h, repH, Option.any_eq_true] at hrep
    obtain ⟨word, hword, hrb⟩ := hrep
    simp only [Handle.h, footH] at hc
    rcases List.mem_append.mp hc with hc | hc
    · rcases List.mem_cons.mp hc with rfl | hc
      · exact .owner (mem_ownerCells hx)
      · cases hp : allocId b.ptr with
        | none => rw [hp] at hc; cases hc
        | some c' =>
          rw [hp] at hc
          simp only [Option.toList_some, List.mem_singleton] at hc
          subst hc
          exact .view (mem_viewAllocs_own (viewAlloc_of_allocId (x := .buf b) hp))
    · rw [hword] at hc
      cases hid : recordId (some word) with
      | none => rw [hid] at hc; cases hc
      | some r =>
        rw [hid] at hc
        simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil] at hc
        unfold repBuf at hrb
        simp only [Bool.or_eq_true] at hrb
        rcases hrb with hcore | hext
        · obtain ⟨refs, base, lay, hrec⟩ := repBufCore_recordAt hcore hid
          exact recordFoot_cases hx hword hrec (fun _ _ he => by cases he) hc
        · split at hext
          · rename_i r' refs bs hrec
            simp only [Bool.and_eq_true] at hext
            obtain ⟨⟨⟨⟨-, -⟩, -⟩, hrbs⟩, -⟩ := hext
            obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
            simp only [recordId, Option.some.injEq] at hid
            subst hid
            exact recordFoot_cases hx hword hrec (fun refs' bb he => by
              simp only [RecordV.mk.injEq, StorageV.external.injEq] at he
              obtain ⟨-, rfl⟩ := he
              exact hrbs) hc
          · cases hext
  | bytes b =>
    have hm := mem_allBytes_named (D' := D) (v := v) hx
    have hm1 := mem_allBytes_named (D' := D) (v := v) (List.mem_singleton_self (H.bytes b))
    exact bytesCells_cases hm hm1 hrep hc

/-- Every cell of the footprint of a valid token of the list is a `FootCell`. -/
theorem footH_cases_token {v : World} {l : List H} {word : Ptr} (hy : H.token word ∈ l)
    (hrep : repH D v (.token word) = true) {c : Nat} (hc : c ∈ footH D v (.token word)) :
    FootCell v l (.token word) c := by
  simp only [repH] at hrep
  cases hrec : recordAt D v word with
  | none => rw [hrec] at hrep; cases hrep
  | some e =>
    obtain ⟨r, rec⟩ := e
    rw [hrec] at hrep
    simp only [Bool.and_eq_true] at hrep
    obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
    unfold footH at hc
    simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
      List.append_nil] at hc
    exact recordFoot_cases hy rfl hrec (fun refs bb he => by subst he; exact hrep.2) hc

/-- (S) The block of an `IoBufMut` with capacity, named at position `k` of a list that `Inv`
checks, lies in the footprint of no handle at another position whose footprint cells are
`FootCell`s. -/
theorem sole_not_mem_foot {v : World} {l : List H} (hinv : Rep.Inv D v l = true) {k j : Nat}
    {p : Ptr} {n cap : Nat} {word : Ptr} {y : H}
    (hk : l[k]? = some (.bufMut p n cap word)) (hj : l[j]? = some y) (hkj : k ≠ j)
    (hcap : 0 < cap ∨ word ≠ .addr 0) {a : Nat} (hp : allocId p = some a)
    (hcases : ∀ c, c ∈ footH D v y → FootCell v l y c) :
    a ∉ footH D v y := by
  obtain ⟨hreps, hcounts, -, hdisj, hsep⟩ := inv_parts hinv
  obtain ⟨hnodup, hatom⟩ := separate_parts hsep
  have hrepb : repMut D v p n cap word = true := hreps _ (List.mem_of_getElem? hk)
  obtain ⟨⟨xa, bl, hxa, hca⟩, hshape⟩ := repMut_shape hrepb hcap hp
  have hva : viewAlloc (.bufMut p n cap word) = some a := by
    cases p with
    | addr _ => cases hp
    | into a' _ _ _ => simp only [allocId, Option.some.injEq] at hp; subst hp; rfl
  have hval : a ∈ l.filterMap viewAlloc := List.mem_filterMap.mpr ⟨_, List.mem_of_getElem? hk, hva⟩
  have hsole : soleAlloc v (.bufMut p n cap word) = some a := by
    cases p with
    | addr _ => cases hp
    | into a' _ _ _ =>
      simp only [allocId, Option.some.injEq] at hp
      subst hp
      rcases hshape with ⟨d, rfl, hd⟩ | ⟨rb, refs, base, lay, hrec, -, -⟩
      · simp [soleAlloc, wordOf, hd]
      · obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
        simp [soleAlloc, wordOf]
  have hwb : word ∈ l.filterMap (wordOf v) :=
    List.mem_filterMap.mpr ⟨_, List.mem_of_getElem? hk, rfl⟩
  -- The claim of the block: the handle's own when a descriptor, its record's otherwise.
  obtain ⟨hb, hbclaim, hbrec, hbns⟩ : ∃ hb, (hb, a) ∈ claims D v l ∧
      (∀ r, hb = .record r → ∃ refs base lay,
        recordAt D v word = some (r, ⟨refs, .native base lay⟩) ∧ countAt v refs = some 1) ∧
      ∀ c, hb ≠ .share c := by
    rcases hshape with ⟨d, rfl, hd⟩ | ⟨rb, refs, base, lay, hrec, hcnt, hbase⟩
    · exact ⟨.descHandle k, mem_claims_desc hk (by simp [isDesc, wordOf, hd]) hva,
        (fun r he => by cases he), (fun c he => by cases he)⟩
    · refine ⟨.record rb, mem_claims_record (mem_records (List.mem_append_left _ hwb) hrec) rfl
        hbase, fun r he => ?_, (fun c he => by cases he)⟩
      cases he
      exact ⟨refs, base, lay, hrec, hcnt⟩
  intro hm
  cases hcases a hm with
  | owner h => exact hatom a (.inl h) hval
  | view h => exact disjoint_pair hdisj hk hj hkj hsole h
  | count h => exact hatom a (.inr h) hval
  | record x' ty val hx' hc' =>
    rw [hxa] at hx'
    cases hx'
    rw [hca] at hc'
    cases hc'
  | native r rec base lay hmem hst hc hprov =>
    have he := nodup_map_inj hnodup (mem_claims_record hmem hst hc) hbclaim rfl
    simp only [Prod.mk.injEq] at he
    obtain ⟨refs, base', lay', hrec, hcnt⟩ := hbrec r he.1.symm
    have htok := countsOk_word hcounts hwb hrec
    rw [hcnt, Option.some.injEq] at htok
    obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
    have hpb : (recordId (wordOf v (.bufMut p n cap word)) == some r) = true := by
      simp [wordOf, hw0, recordId]
    unfold tokens at htok
    rcases hprov with hprov | ⟨s, hs, hsr⟩
    · have h2 := two_le_length_filter (p := fun h => recordId (wordOf v h) == some r) hk hj hkj hpb
        (by simp [hprov])
      omega
    · have h1 : 0 < (l.filter fun h => recordId (wordOf v h) == some r).length :=
        List.length_filter_pos_iff.mpr ⟨_, List.mem_of_getElem? hk, hpb⟩
      have h2 : 0 < ((ownerShares D v l).filter fun s => recordId (some s.2) == some r).length :=
        List.length_filter_pos_iff.mpr ⟨s, hs, by simp [hsr]⟩
      omega
  | share cnt h =>
    have he := nodup_map_inj hnodup h hbclaim rfl
    simp only [Prod.mk.injEq] at he
    exact hbns cnt he.1.symm

/-- (S) The block of an `IoBufMut` with capacity, named at position `k` of a list that `Inv`
checks, lies in the footprint of no buffer handle at another position. -/
theorem sole_not_mem_footH {v : World} {l : List H} (hinv : Rep.Inv D v l = true) {k j : Nat}
    {p : Ptr} {n cap : Nat} {word : Ptr} {x : Handle}
    (hk : l[k]? = some (.bufMut p n cap word)) (hj : l[j]? = some x.h) (hkj : k ≠ j)
    (hcap : 0 < cap ∨ word ≠ .addr 0) {a : Nat} (hp : allocId p = some a)
    (hsx : x.Single := by trivial) : a ∉ footH D v x.h :=
  sole_not_mem_foot hinv hk hj hkj hcap hp fun _ hc =>
    footH_cases (List.mem_of_getElem? hj) ((inv_parts hinv).1 _ (List.mem_of_getElem? hj)) hc hsx

end Commonware.LawProof
