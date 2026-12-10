import Commonware.LawProof.CountShape

/-!
# One step of a record count (K)

`Owner::clone_shared` (owner.rs) adds one to the count of a record with `fetch_add`, and
`drop_unless_unique` takes one with `fetch_sub`. Between such a step and the new handle that it
pays for, the reference is a ghost `token` (`Core/RawRep.lean`). This file proves what the
step does to `Inv`.

```text
 before                         fetch_add on cell k               after
 Inv over l, x in l names       k: v -> v + 1, no other cell      Inv over l ++ [token word]
 record r with count cell k                                        (v + 1 <= MAX_REFCOUNT + 1)
```

The step reads and writes no allocation and no pointer cell, so every part of `Inv` that reads
no count is the same (`CountShape.lean`). The count of `r` grows with its tokens. Every other
count is unchanged, and no other record or share counts in cell `k` (`Separate`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

section Reads

variable {D' : Decoders} {w w' : World}

theorem repBufCore_reads (ha : ∀ a, allocOf w' a = allocOf w a)
    (hok : ∀ c, (countAt w' c).any countOk = (countAt w c).any countOk) (p : Ptr) (n : Nat)
    (word : Ptr) : repBufCore D' w' p n word = repBufCore D' w p n word := by
  unfold repBufCore
  simp only [provOk_shape ha, staticView_shape ha, heapBlock_shape ha, bytesAt_shape ha,
    recordAt_shape ha, nativeView_shape ha, hok]

theorem repBytes_reads (ha : ∀ a, allocOf w' a = allocOf w a)
    (hok : ∀ c, (countAt w' c).any countOk = (countAt w c).any countOk)
    (hsh : ∀ c, (countAt w' c).any shareCountOk = (countAt w c).any shareCountOk) (b : Bytes) :
    repBytes D' w' b = repBytes D' w b := by
  unfold repBytes
  simp only [provOk_shape ha, staticView_shape ha, nativeView_shape ha, bytesAt_shape ha,
    repBufCore_reads ha hok, hsh]

theorem repBuf_reads (ha : ∀ a, allocOf w' a = allocOf w a)
    (hok : ∀ c, (countAt w' c).any countOk = (countAt w c).any countOk)
    (hsh : ∀ c, (countAt w' c).any shareCountOk = (countAt w c).any shareCountOk) (p : Ptr)
    (n : Nat) (word : Ptr) : repBuf D' w' p n word = repBuf D' w p n word := by
  unfold repBuf
  simp only [repBufCore_reads ha hok, recordAt_shape ha, provOk_shape ha, hok,
    repBytes_reads ha hok hsh, bytesAt_shape ha]

theorem storageOk_reads (ha : ∀ a, allocOf w' a = allocOf w a)
    (hok : ∀ c, (countAt w' c).any countOk = (countAt w c).any countOk)
    (hsh : ∀ c, (countAt w' c).any shareCountOk = (countAt w c).any shareCountOk)
    (st : StorageV) : storageOk D' w' st = storageOk D' w st := by
  match st with
  | .native (.into c b s 0) l => rw [storageOk_native, storageOk_native, heapBlock_shape ha]
  | .native (.into _ _ _ (_ + 1)) _ => rfl
  | .native (.addr _) _ => rfl
  | .external bs => rw [storageOk_external, storageOk_external, repBytes_reads ha hok hsh]

theorem repMut_reads (ha : ∀ a, allocOf w' a = allocOf w a) {p : Ptr} {n cap : Nat} {word : Ptr}
    (hone : ∀ r rec, recordAt D' w word = some (r, rec) →
      (countAt w' rec.refs == some 1) = (countAt w rec.refs == some 1)) :
    repMut D' w' p n cap word = repMut D' w p n cap word := by
  unfold repMut
  simp only [provOk_shape ha, heapBlock_shape ha, bytesAt_shape ha, recordAt_shape ha,
    nativeView_shape ha]
  cases word with
  | addr d => rfl
  | into a b s o =>
    simp only
    cases hr : recordAt D' w (.into a b s o) with
    | none => rfl
    | some rr =>
      obtain ⟨r, refs, st⟩ := rr
      cases st with
      | native base l => simp only [hone r ⟨refs, .native base l⟩ hr]
      | external bs => rfl

/-- `Rep` of one handle survives a step that keeps allocations, the handle's word, and the
three ways `Rep` reads a count, and that removes no cell. -/
theorem repH_reads (hlen : w.cells.length ≤ w'.cells.length) (ha : ∀ a, allocOf w' a = allocOf w a)
    (hok : ∀ c, (countAt w' c).any countOk = (countAt w c).any countOk)
    (hsh : ∀ c, (countAt w' c).any shareCountOk = (countAt w c).any shareCountOk) {h : H}
    (hw : wordOf w' h = wordOf w h)
    (hone : ∀ p n cap word, h = .bufMut p n cap word → ∀ r rec,
      recordAt D' w word = some (r, rec) →
        (countAt w' rec.refs == some 1) = (countAt w rec.refs == some 1))
    (hr : repH D' w h = true) : repH D' w' h = true := by
  cases h with
  | buf p n c =>
    simp only [wordOf] at hw
    simp only [repH, hw] at hr ⊢
    rw [show repBuf D' w' p n = repBuf D' w p n from funext (repBuf_reads ha hok hsh p n)]
    exact hr
  | bufMut p n cap word =>
    simp only [repH] at hr ⊢
    rw [repMut_reads ha (hone p n cap word rfl)]
    exact hr
  | bytes b =>
    simp only [repH] at hr ⊢
    rw [repBytes_reads ha hok hsh]
    exact hr
  | token word =>
    simp only [repH] at hr ⊢
    rw [recordAt_shape ha]
    simp only [hok, storageOk_reads ha hok hsh]
    exact hr
  | own c =>
    rw [repH_own_iff] at hr ⊢
    exact ⟨⟨Nat.lt_of_lt_of_le hr.1.1 hlen, by rw [ha]; exact hr.1.2⟩,
      looks_own_mono (recordOf_congr ha c) hlen hr.2⟩
  | arc c => rfl
  | weak c => rfl

end Reads

/-! ## Count cells have one owner -/

section Counts

variable {D' : Decoders} {w : World} {l : List H}

theorem mem_countCells_rec {r : Nat} {rec : RecordV} (h : (r, rec) ∈ records D' w l) :
    (rec.refs.id, (.inl r : Nat ⊕ Kind)) ∈ countCells D' w l := by
  unfold countCells
  exact List.mem_append_left _ (List.mem_map.mpr ⟨(r, rec), h, rfl⟩)

theorem mem_countCells_share {b : Bytes} (hb : b ∈ allBytes D' w l) {c : Atomic Usize}
    (hc : b.kind.count? = some c) : (c.id, (.inr b.kind : Nat ⊕ Kind)) ∈ countCells D' w l := by
  unfold countCells
  exact List.mem_append_right _ (List.mem_filterMap.mpr ⟨b, hb, by rw [hc]; rfl⟩)

theorem countCells_unique (hs : Separate D' w l = true) {a b : Nat × (Nat ⊕ Kind)}
    (ha : a ∈ countCells D' w l) (hb : b ∈ countCells D' w l) (h : a.1 = b.1) : a.2 = b.2 := by
  unfold Separate at hs
  simp only [Bool.and_eq_true, List.all_eq_true] at hs
  have h2 := hs.1.1.1.1.2 a ha b hb
  simp only [h, bne_self_eq_false, Bool.false_or, beq_iff_eq] at h2
  exact h2

/-- Two records that a named handle or share holds have distinct count cells. -/
theorem record_of_count (hs : Separate D' w l = true) {r1 r2 : Nat} {rec1 rec2 : RecordV}
    (h1 : (r1, rec1) ∈ records D' w l) (h2 : (r2, rec2) ∈ records D' w l)
    (he : rec1.refs.id = rec2.refs.id) : r1 = r2 := by
  have := countCells_unique hs (mem_countCells_rec h1) (mem_countCells_rec h2) he
  simpa using this

/-- No share counts in the count cell of a record. -/
theorem share_ne_record (hs : Separate D' w l = true) {r : Nat} {rec : RecordV}
    (hr : (r, rec) ∈ records D' w l) {b : Bytes} (hb : b ∈ allBytes D' w l) {c : Atomic Usize}
    (hc : b.kind.count? = some c) : c.id ≠ rec.refs.id := fun he => by
  have := countCells_unique hs (mem_countCells_share hb hc) (mem_countCells_rec hr) he
  simp at this

/-- Two words of one record name the same record value. -/
theorem recordAt_same {w1 w2 : Ptr} {r : Nat} {rec1 rec2 : RecordV}
    (h1 : recordAt D' w w1 = some (r, rec1)) (h2 : recordAt D' w w2 = some (r, rec2)) :
    rec1 = rec2 := by
  have e1 := (recordAt_spec h1).2.1
  have e2 := (recordAt_spec h2).2.1
  rw [e1] at e2
  exact Option.some.inj e2

theorem countAt_id {v : World} {c : Atomic Usize} {k : Nat} (h : c.id = k) :
    countAt v c = countAt v ⟨k⟩ := by
  unfold countAt
  rw [h]

end Counts

/-! ## A handle that adds no record, share or block -/

section Dup

variable {D' : Decoders} {w : World} {l : List H}

/-- Appending members changes nothing that `dedup` keeps. -/
theorem dedup_append_sub {α : Type} [BEq α] [LawfulBEq α] {A B : List α} (h : ∀ b ∈ B, b ∈ A) :
    dedup (A ++ B) = dedup A := by
  unfold dedup
  rw [List.foldl_append]
  generalize hacc : A.foldl (fun acc x => if acc.contains x then acc else acc ++ [x]) [] = acc
  have hmem : ∀ b ∈ B, acc.contains b = true := fun b hb => by
    rw [← hacc]
    exact List.contains_iff_mem.mpr (mem_dedup.mpr (h b hb))
  clear hacc h
  induction B with
  | nil => rfl
  | cons b bs ih =>
    rw [List.foldl_cons]
    simp only [hmem b (List.mem_cons_self ..), ↓reduceIte]
    exact ih fun c hc => hmem c (List.mem_cons_of_mem _ hc)

theorem dedup_insert_sub {α : Type} [BEq α] [LawfulBEq α] {A Z B : List α}
    (h : ∀ b ∈ Z, b ∈ A) : dedup (A ++ Z ++ B) = dedup (A ++ B) := by
  have e := dedup_append_sub h
  unfold dedup at e ⊢
  rw [List.foldl_append] at e
  rw [List.foldl_append, List.foldl_append, e, List.foldl_append]

theorem innerBytes_dup {x z : H} (hx : x ∈ l) (hz : wordOf w z = wordOf w x) :
    innerBytes D' w (l ++ [z]) = innerBytes D' w l := by
  unfold innerBytes
  rw [List.filterMap_append]
  apply dedup_append_sub
  intro e he
  simp only [List.mem_filterMap, List.mem_singleton] at he ⊢
  obtain ⟨_, rfl, hfe⟩ := he
  exact ⟨x, hx, by rw [← hz]; exact hfe⟩

theorem allBytes_dup {x z : H} (hx : x ∈ l) (hz : wordOf w z = wordOf w x)
    (hzb : ∀ b, z ≠ .bytes b) : allBytes D' w (l ++ [z]) = allBytes D' w l := by
  unfold allBytes
  rw [List.filterMap_append, innerBytes_dup hx hz]
  cases z with
  | bytes b => exact absurd rfl (hzb b)
  | _ => simp

theorem ownerShares_dup {x z : H} (hx : x ∈ l) (hz : wordOf w z = wordOf w x)
    (hzb : ∀ b, z ≠ .bytes b) : ownerShares D' w (l ++ [z]) = ownerShares D' w l := by
  unfold ownerShares
  rw [allBytes_dup hx hz hzb]

theorem ownerViews_dup {x z : H} (hx : x ∈ l) (hz : wordOf w z = wordOf w x)
    (hzb : ∀ b, z ≠ .bytes b) : ownerViews D' w (l ++ [z]) = ownerViews D' w l := by
  unfold ownerViews
  rw [allBytes_dup hx hz hzb]

theorem records_dup {x z : H} (hx : x ∈ l) (hz : wordOf w z = wordOf w x)
    (hzb : ∀ b, z ≠ .bytes b) : records D' w (l ++ [z]) = records D' w l := by
  unfold records
  rw [ownerShares_dup hx hz hzb, List.filterMap_append, List.filterMap_append,
    List.filterMap_append, List.filterMap_append]
  apply dedup_insert_sub
  intro e he
  simp only [List.mem_filterMap, List.mem_singleton] at he ⊢
  obtain ⟨word, ⟨_, rfl, hwz⟩, hre⟩ := he
  exact ⟨word, ⟨x, hx, by rw [← hz]; exact hwz⟩, hre⟩

theorem claims_dup {x z : H} (hx : x ∈ l) (hz : wordOf w z = wordOf w x)
    (hzb : ∀ b, z ≠ .bytes b) (hzd : isDesc (wordOf w z) = false) :
    claims D' w (l ++ [z]) = claims D' w l := by
  unfold claims
  rw [ownerViews_dup hx hz hzb, records_dup hx hz hzb, allBytes_dup hx hz hzb]
  congr 3
  rw [List.length_append, List.length_singleton, List.range_succ, List.filterMap_append]
  simp only [List.filterMap_cons, List.filterMap_nil,
    List.getElem?_append_right (Nat.le_refl _), Nat.sub_self, List.getElem?_cons_zero, hzd,
    Bool.false_eq_true, ↓reduceIte, List.append_nil]
  apply filterMap_congr_mem
  intro i hi
  rw [List.getElem?_append_left (List.mem_range.mp hi)]

theorem countCells_dup {x z : H} (hx : x ∈ l) (hz : wordOf w z = wordOf w x)
    (hzb : ∀ b, z ≠ .bytes b) : countCells D' w (l ++ [z]) = countCells D' w l := by
  unfold countCells
  rw [records_dup hx hz hzb, allBytes_dup hx hz hzb]

/-- A token of a record that a member already holds changes nothing that `Separate` reads. -/
theorem separate_token {x : H} {word : Ptr} (hx : x ∈ l) (hxw : wordOf w x = some word)
    (hd : isDesc (some word) = false) :
    Separate D' w (l ++ [.token word]) = Separate D' w l := by
  have hz : wordOf w (.token word) = wordOf w x := by rw [hxw]; rfl
  have hzb : ∀ b, H.token word ≠ .bytes b := fun _ h => nomatch h
  unfold Separate
  rw [claims_dup hx hz hzb (by rw [hz, hxw]; exact hd), countCells_dup hx hz hzb,
    records_dup hx hz hzb]
  simp only [ownerCells, arcCells, List.filterMap_append, List.filterMap_cons, List.filterMap_nil,
    arcCell, viewAlloc, List.append_nil]

theorem disjoint_of_pairs (h : ∀ (i j : Nat) (hi hj : H), l[i]? = some hi → l[j]? = some hj →
    i ≠ j → ∀ a, soleAlloc w hi = some a → a ∉ viewAllocs D' w hj) : disjoint D' w l = true := by
  unfold disjoint
  rw [List.all_eq_true]
  intro i _
  rw [List.all_eq_true]
  intro j _
  by_cases hij : i = j
  · simp [hij]
  · have hb : (i == j) = false := by simp [hij]
    rw [hb, Bool.false_or]
    split
    · next hi hj e1 e2 =>
      split
      · next a ha =>
        cases hc : (viewAllocs D' w hj).contains a with
        | false => rfl
        | true => exact absurd (List.contains_iff_mem.mp hc) (h i j hi hj e1 e2 hij a ha)
      · rfl
    · rfl

/-- A handle that owns no block alone and reaches no sole block of a member keeps `disjoint`. -/
theorem disjoint_append {z : H} (hd : disjoint D' w l = true) (hz1 : soleAlloc w z = none)
    (hz2 : ∀ (i : Nat) (hi : H) (a : Nat), l[i]? = some hi → soleAlloc w hi = some a →
      a ∉ viewAllocs D' w z) :
    disjoint D' w (l ++ [z]) = true := by
  apply disjoint_of_pairs
  intro i j hi hj ei ej hij a ha
  have li := (List.getElem?_eq_some_iff.mp ei).1
  have lj := (List.getElem?_eq_some_iff.mp ej).1
  simp only [List.length_append, List.length_singleton] at li lj
  rcases Nat.lt_or_ge i l.length with hi' | hi'
  · rw [List.getElem?_append_left hi'] at ei
    rcases Nat.lt_or_ge j l.length with hj' | hj'
    · rw [List.getElem?_append_left hj'] at ej
      exact disjoint_pair hd ei ej hij ha
    · have : j = l.length := by omega
      subst this
      rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self] at ej
      simp only [List.getElem?_cons_zero, Option.some.injEq] at ej
      subst ej
      exact hz2 i hi a ei ha
  · have : i = l.length := by omega
    subst this
    rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self] at ei
    simp only [List.getElem?_cons_zero, Option.some.injEq] at ei
    subst ei
    rw [hz1] at ha
    cases ha

theorem soleAlloc_token (word : Ptr) : soleAlloc w (.token word) = none := rfl

/-- A handle whose word names a record, other than an `IoBufMut`, owns no block alone. -/
theorem soleAlloc_record {x : H} {r b s : Nat} (hxw : wordOf w x = some (.into r b s 0))
    (hxm : ∀ p n cap wd, x ≠ .bufMut p n cap wd) : soleAlloc w x = none := by
  cases x with
  | buf p n c =>
    simp only [wordOf] at hxw
    cases p <;> simp [soleAlloc, wordOf, hxw]
  | bufMut p n cap wd => exact absurd rfl (hxm p n cap wd)
  | token wd => rfl
  | _ => simp [wordOf] at hxw

/-- A token reaches the views that a handle of the same word reaches. -/
theorem viewAllocs_token {x : H} {word : Ptr} (hxw : wordOf w x = some word)
    (hxb : ∀ b, x ≠ .bytes b) {a : Nat} (ha : a ∈ viewAllocs D' w (.token word)) :
    a ∈ viewAllocs D' w x := by
  have hz : wordOf w (.token word) = wordOf w x := by rw [hxw]; rfl
  have e1 : innerBytes D' w [.token word] = innerBytes D' w [x] := by
    unfold innerBytes
    simp only [List.filterMap_cons, List.filterMap_nil, hz]
  have e : allBytes D' w [.token word] = allBytes D' w [x] := by
    unfold allBytes
    rw [e1]
    cases x with
    | bytes b => exact absurd rfl (hxb b)
    | _ => rfl
  unfold viewAllocs at ha ⊢
  rw [e] at ha
  simp only [viewAlloc, Option.toList_none, List.nil_append] at ha
  exact List.mem_append_right _ ha

theorem tokens_token {x : H} {word : Ptr} (hx : x ∈ l) (hxw : wordOf w x = some word) (r0 : Nat) :
    tokens D' w (l ++ [.token word]) r0 =
      tokens D' w l r0 + (if recordId (some word) = some r0 then 1 else 0) := by
  have hz : wordOf w (.token word) = wordOf w x := by rw [hxw]; rfl
  unfold tokens
  rw [ownerShares_dup hx hz (fun _ h => nomatch h), List.filter_append, List.length_append]
  by_cases he : recordId (some word) = some r0
  · simp [wordOf, he]
    omega
  · simp [wordOf, he]

end Dup

/-! ## The count step -/

/-- A step of count cell `k` from `v` to `v + 1`: the same allocations and pointer cells, no
other count moved, no cell added. What `fetch_add(1)` on a record count does. -/
structure CountUp (w w' : World) (k v : Nat) : Prop where
  alloc : ∀ a, allocOf w' a = allocOf w a
  ptr : ∀ a, cellAs (T := Ptr) w' a = cellAs (T := Ptr) w a
  len : w'.cells.length = w.cells.length
  other : ∀ c : Atomic Usize, c.id ≠ k → countAt w' c = countAt w c
  old : countAt w ⟨k⟩ = some v
  new : countAt w' ⟨k⟩ = some (v + 1)

theorem CountUp.word {w w' : World} {k v : Nat} (hu : CountUp w w' k v) (h : H) :
    wordOf w' h = wordOf w h := by
  cases h <;> simp only [wordOf, hu.ptr]

section Step

variable {D' : Decoders} {w w' : World} {l : List H}

/-- (K) `fetch_add(1)` on the count of a record that a member `x` of `l` names, with the new
count at most `MAX_REFCOUNT + 1`: `Inv` holds over `l` and one more token of the record.
`x` is not an `IoBufMut`: its record counts 1 and no second reference exists. -/
theorem inv_count_up {x : H} {word : Ptr} {r : Nat} {rec : RecordV} {v : Nat}
    (hinv : Inv D' w l = true) (hu : CountUp w w' rec.refs.id v) (hx : x ∈ l)
    (hxw : wordOf w x = some word) (hxm : ∀ p n cap wd, x ≠ .bufMut p n cap wd)
    (hrec : recordAt D' w word = some (r, rec)) (hmax : v + 1 ≤ maxRefcount + 1) :
    Inv D' w' (l ++ [.token word]) = true := by
  obtain ⟨hrep, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have ha := hu.alloc
  have hw := hu.word
  have hwl : ∀ h ∈ l ++ [.token word], wordOf w' h = wordOf w h := fun h _ => hw h
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
  subst hword
  have hxb : ∀ b, x ≠ .bytes b := fun b he => by rw [he] at hxw; simp [wordOf] at hxw
  have hz : wordOf w (.token (.into r b0 s0 0)) = wordOf w x := by rw [hxw]; rfl
  have hzb : ∀ b, H.token (.into r b0 s0 0) ≠ .bytes b := fun _ h => nomatch h
  have hwords : Ptr.into r b0 s0 0 ∈ l.filterMap (wordOf w) :=
    List.mem_filterMap.mpr ⟨x, hx, hxw⟩
  have hrr : (r, rec) ∈ records D' w l := mem_records (List.mem_append_left _ hwords) hrec
  have hold : countAt w rec.refs = some v := (countAt_id rfl).trans hu.old
  have hnew : countAt w' rec.refs = some (v + 1) := (countAt_id rfl).trans hu.new
  have hv : v = tokens D' w l r :=
    Option.some.inj (hold.symm.trans (countsOk_word hco hwords hrec))
  have h1 : 1 ≤ v := by
    rw [hv]
    unfold tokens
    have : 0 < (l.filter fun h => recordId (wordOf w h) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨x, hx, by simp [hxw, recordId]⟩
    omega

  -- the three ways Rep reads a count agree
  have hok : ∀ c, (countAt w' c).any countOk = (countAt w c).any countOk := by
    intro c
    by_cases hc : c.id = rec.refs.id
    · rw [countAt_id (v := w') hc, countAt_id (v := w) hc, ← countAt_id (c := rec.refs) rfl,
        ← countAt_id (v := w) (c := rec.refs) rfl, hnew, hold]
      have e1 : countOk (v + 1) = true := by
        simp only [maxRefcount] at hmax
        simp [countOk, maxRefcount]
        omega
      have e2 : countOk v = true := by
        simp only [maxRefcount] at hmax
        simp only [countOk, Bool.and_eq_true, decide_eq_true_eq, maxRefcount]
        exact ⟨h1, decide_eq_true (by omega)⟩
      rw [Option.any_some, Option.any_some, e1, e2]
    · rw [hu.other c hc]
  have hshr : ∀ c, (countAt w' c).any shareCountOk = (countAt w c).any shareCountOk := by
    intro c
    by_cases hc : c.id = rec.refs.id
    · rw [countAt_id (v := w') hc, countAt_id (v := w) hc, ← countAt_id (c := rec.refs) rfl,
        ← countAt_id (v := w) (c := rec.refs) rfl, hnew, hold]
      have e1 : shareCountOk (v + 1) = true := by
        simp only [maxRefcount] at hmax; simp [shareCountOk]; omega
      have e2 : shareCountOk v = true := by
        simp only [maxRefcount] at hmax
        simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq]
        exact ⟨h1, by omega⟩
      rw [Option.any_some, Option.any_some, e1, e2]
    · rw [hu.other c hc]
  have hone : ∀ h ∈ l, ∀ p n cap wd, h = .bufMut p n cap wd → ∀ r' rec',
      recordAt D' w wd = some (r', rec') →
        (countAt w' rec'.refs == some 1) = (countAt w rec'.refs == some 1) := by
    intro h hh p n cap wd hhe r' rec' hr'
    by_cases hc : rec'.refs.id = rec.refs.id
    · have hwd : wd ∈ l.filterMap (wordOf w) :=
        List.mem_filterMap.mpr ⟨h, hh, by rw [hhe]; rfl⟩
      have hrr' : (r', rec') ∈ records D' w l := mem_records (List.mem_append_left _ hwd) hr'
      have her : r' = r := record_of_count hsep hrr' hrr hc
      subst her
      obtain ⟨i, hi⟩ := List.mem_iff_getElem?.mp hx
      obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hh
      have hij : i ≠ j := fun e => by
        subst e
        rw [hi, hhe] at hj
        exact hxm p n cap wd (Option.some.inj hj)
      obtain ⟨⟨b1, s1, hwd1⟩, -, -⟩ := recordAt_spec hr'
      have h2 : 2 ≤ v := by
        rw [hv]
        unfold tokens
        have := two_le_length_filter (p := fun h => recordId (wordOf w h) == some r') hi hj hij
          (by simp [hxw, recordId]) (by rw [hhe, hwd1]; simp [wordOf, recordId])
        omega
      rw [countAt_id (v := w') hc, countAt_id (v := w) hc, ← countAt_id (c := rec.refs) rfl,
        ← countAt_id (v := w) (c := rec.refs) rfl, hnew, hold]
      have e1 : (some (v + 1) == some 1) = false := by
        rw [beq_eq_false_iff_ne, ne_eq, Option.some.injEq]; omega
      have e2 : (some v == some 1) = false := by
        rw [beq_eq_false_iff_ne, ne_eq, Option.some.injEq]; omega
      rw [e1, e2]
    · rw [hu.other _ hc]

  -- Rep of every handle
  have hrep' : ∀ h ∈ l ++ [.token (.into r b0 s0 0)], repH D' w' h = true := by
    intro h hh
    rcases List.mem_append.mp hh with hh | hh
    · exact repH_reads (Nat.le_of_eq hu.len.symm) ha hok hshr (hw h)
        (fun p n cap wd he r' rec' hr' => hone h hh p n cap wd he r' rec' hr') (hrep h hh)
    · rw [List.mem_singleton] at hh
      subst hh
      have e1 : countOk (v + 1) = true := by
        simp only [maxRefcount] at hmax
        simp [countOk, maxRefcount]
        omega
      have hst : storageOk D' w' rec.storage = true := by
        rw [storageOk_reads ha hok hshr]
        exact storageOk_of_repH (hrep x hx) hxw hrec
      simp only [repH, recordAt_shape ha, hrec, hnew, Option.any_some, e1, hst, Bool.and_self]

  -- every record counts its tokens: one more for r
  have hco' : countsOk D' w' (l ++ [.token (.into r b0 s0 0)]) = true := by
    unfold countsOk
    rw [List.all_eq_true]
    intro word0 hw0
    have hw0' : word0 ∈ l.filterMap (wordOf w) ++ (ownerShares D' w l).map (·.2) := by
      rw [words_shape hwl, ownerShares_shape ha hwl, ownerShares_dup hx hz hzb,
        List.filterMap_append] at hw0
      simp only [List.filterMap_cons, List.filterMap_nil, wordOf, List.mem_append,
        List.mem_singleton] at hw0
      rcases hw0 with (h | h) | h
      · exact List.mem_append_left _ h
      · subst h; exact List.mem_append_left _ hwords
      · exact List.mem_append_right _ h
    have hchk := (List.all_eq_true.mp hco) word0 hw0'
    rw [recordAt_shape ha]
    revert hchk
    rcases h0 : recordAt D' w word0 with _ | ⟨r0', rec0⟩
    · cases recordId (some word0) <;> simp
    · obtain ⟨⟨b1, s1, hw1⟩, -, -⟩ := recordAt_spec h0
      subst hw1
      simp only [recordId]
      rw [tokens_shape ha hwl, tokens_token hx hxw]
      intro hchk
      by_cases her : r0' = r
      · subst her
        have he := recordAt_same h0 hrec
        subst he
        rw [hnew]
        rw [hold, beq_iff_eq, Option.some.injEq] at hchk
        simp only [recordId, ite_true, beq_iff_eq, Option.some.injEq]
        omega
      · have hc : rec0.refs.id ≠ rec.refs.id := fun e =>
          her (record_of_count hsep (mem_records hw0' h0) hrr e)
        rw [hu.other _ hc]
        have hne : ¬ (some r = some r0') := fun e => her (Option.some.inj e).symm
        simp only [recordId, hne, ite_false, Nat.add_zero]
        exact hchk

  -- every share counts its Bytes: no share counts in cell k
  have hsh' : sharesOk D' w' (l ++ [.token (.into r b0 s0 0)]) = true := by
    unfold sharesOk at hsh ⊢
    rw [allBytes_shape ha hwl, allBytes_dup hx hz hzb]
    rw [List.all_eq_true] at hsh ⊢
    intro b hb
    have hcb := hsh b hb
    revert hcb
    cases hk : b.kind.count? with
    | none => exact id
    | some c =>
      simp only []
      rw [hu.other c (share_ne_record hsep hrr hb hk)]
      exact id

  -- no sole block is reached by the token
  have hdis' : disjoint D' w' (l ++ [.token (.into r b0 s0 0)]) = true := by
    rw [disjoint_shape ha hwl]
    apply disjoint_append hdis (soleAlloc_token _)
    intro i hi a ei hs hm
    have hm' := viewAllocs_token hxw hxb hm
    obtain ⟨j, ej⟩ := List.mem_iff_getElem?.mp hx
    by_cases hij : i = j
    · subst hij
      rw [ei] at ej
      cases Option.some.inj ej
      rw [soleAlloc_record hxw hxm] at hs
      cases hs
    · exact disjoint_pair hdis ei ej hij hs hm'
  have hsep' : Separate D' w' (l ++ [.token (.into r b0 s0 0)]) = true := by
    rw [separate_shape ha hwl, separate_token hx hxw rfl]
    exact hsep
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  exact ⟨⟨⟨⟨hrep', hco'⟩, hsh'⟩, hdis'⟩, hsep'⟩

end Step

end Commonware.LawProof
