import Commonware.LawProof.Grow

/-!
# New cells at the end keep the counting layer

The generated code makes an allocation, a count cell or a record as a new cell at the end of
the world (`newCell`). Every cell that existed reads the same afterwards. Each check of `Rep`
reads cells that exist, so every `Rep` that held still holds (`Ext.repH`). The parts of
`Inv` that count and separate read the words of the named handles and the records those words
name, which exist and read the same (`inv_ext`). A reference past the limit that names no new
cell lowers the same count afterwards (`live_ext`). One that names a cell that does not exist
yet lowers nothing, and dropping it from the ghost keeps `Live` (`live_clean`).

```text
 cell     0 ........................ n-1 | n ... n+k-1
 before   allocations, counts, words     |
 after    the same                       | the new cells
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-- `v'` has the cells of `v` and possibly more at the end. -/
def Ext (v v' : World) : Prop := ∃ new : List CellSlot, v'.cells = v.cells ++ new

section Ext

variable {D' : Decoders} {v v' : World}

theorem Ext.refl (v : World) : Ext v v := ⟨[], by simp⟩

theorem Ext.trans {u : World} (h1 : Ext u v) (h2 : Ext v v') : Ext u v' := by
  obtain ⟨n1, e1⟩ := h1
  obtain ⟨n2, e2⟩ := h2
  exact ⟨n1 ++ n2, by rw [e2, e1, List.append_assoc]⟩

theorem Ext.length (h : Ext v v') : v.cells.length ≤ v'.cells.length := by
  obtain ⟨n, e⟩ := h
  rw [e, List.length_append]
  omega

theorem Ext.cell_lt (h : Ext v v') {c : Nat} (hc : c < v.cells.length) :
    v'.cells[c]? = v.cells[c]? := by
  obtain ⟨n, e⟩ := h
  rw [e, List.getElem?_append_left hc]

theorem Ext.cellAs {T : Type} [Cell T] (h : Ext v v') {c : Nat} {x : T}
    (hx : Rep.cellAs v c = some x) : Rep.cellAs v' c = some x := by
  have hc := cellAs_lt hx
  unfold Rep.cellAs at hx ⊢
  rw [h.cell_lt hc]
  exact hx

theorem Ext.alloc (h : Ext v v') {a : Nat} {x : Alloc} (hx : allocOf v a = some x) :
    allocOf v' a = some x :=
  h.cellAs hx

theorem Ext.count (h : Ext v v') {c : Atomic Usize} {k : Nat} (hx : countAt v c = some k) :
    countAt v' c = some k := by
  unfold Rep.countAt at hx ⊢
  cases hc : Rep.cellAs (T := Usize) v c.id with
  | none => rw [hc] at hx; cases hx
  | some u => rw [h.cellAs hc]; rw [hc] at hx; exact hx

theorem Ext.count_any (h : Ext v v') {c : Atomic Usize} {f : Nat → Bool}
    (hx : (countAt v c).any f = true) : (countAt v' c).any f = true := by
  cases hc : countAt v c with
  | none => rw [hc] at hx; cases hx
  | some k => rw [h.count hc]; rw [hc] at hx; exact hx

theorem Ext.provOk (h : Ext v v') {p : Ptr} (hp : Rep.provOk v p = true) :
    Rep.provOk v' p = true := by
  cases p with
  | addr _ => exact hp
  | into a b s o =>
    unfold Rep.provOk at hp ⊢
    dsimp only at hp ⊢
    cases hc : allocOf v a with
    | none => rw [hc] at hp; cases hp
    | some x => rw [h.alloc hc]; rw [hc] at hp; exact hp

theorem Ext.bytesAt_into (h : Ext v v') {a : Nat} {x : Alloc} (hx : allocOf v a = some x)
    (b s o n : Nat) : Rep.bytesAt v' (.into a b s o) n = Rep.bytesAt v (.into a b s o) n := by
  unfold Rep.bytesAt
  dsimp only
  rw [h.alloc hx, hx]

theorem Ext.bytesAt (h : Ext v v') {p : Ptr} {n : Nat} {bs : List U8}
    (hb : Rep.bytesAt v p n = some bs) : Rep.bytesAt v' p n = some bs := by
  by_cases hn : n = 0
  · subst hn
    unfold Rep.bytesAt at hb ⊢
    exact hb
  · match p with
    | .addr _ =>
      unfold Rep.bytesAt at hb
      simp only [hn, ↓reduceIte] at hb
      cases hb
    | .into a b s o =>
      cases hc : allocOf v a with
      | none =>
        unfold Rep.bytesAt at hb
        simp only [hn, ↓reduceIte] at hb
        rw [hc] at hb
        cases hb
      | some x => rw [h.bytesAt_into hc]; exact hb

theorem Ext.bytesAt_isSome (h : Ext v v') {p : Ptr} {n : Nat}
    (hb : (Rep.bytesAt v p n).isSome = true) : (Rep.bytesAt v' p n).isSome = true := by
  cases hc : Rep.bytesAt v p n with
  | none => rw [hc] at hb; cases hb
  | some bs => rw [h.bytesAt hc]; rfl

theorem Ext.heapBlock_eq (h : Ext v v') {a : Nat} {x : Alloc} (hx : allocOf v a = some x)
    (b : Nat) (l : Layout) : Rep.heapBlock v' a b l = Rep.heapBlock v a b l := by
  unfold Rep.heapBlock
  rw [h.alloc hx, hx]

theorem Ext.heapBlock (h : Ext v v') {a b : Nat} {l : Layout} (hb : Rep.heapBlock v a b l = true) :
    Rep.heapBlock v' a b l = true := by
  cases hc : allocOf v a with
  | none => unfold Rep.heapBlock at hb; rw [hc] at hb; cases hb
  | some x => rw [h.heapBlock_eq hc]; exact hb

theorem Ext.staticView (h : Ext v v') {p : Ptr} {n : Nat} (hs : Rep.staticView v p n = true) :
    Rep.staticView v' p n = true := by
  match p with
  | .addr _ => exact hs
  | .into a b s o =>
    unfold Rep.staticView at hs ⊢
    dsimp only at hs ⊢
    cases hc : allocOf v a with
    | none => rw [hc] at hs; cases hs
    | some x => rw [h.alloc hc, h.bytesAt_into hc]; rw [hc] at hs; exact hs

/-- `nativeView` of a base and a view with provenance, by its checks. -/
theorem nativeView_into (w : World) (a b s a' b' s' o n : Nat) (l : Layout) (e : Option Nat) :
    Rep.nativeView w (.into a b s 0) l (.into a' b' s' o) n e =
      (Rep.heapBlock w a b l && s == l.size && a' == a && b' == b && s' == s && decide (o + n ≤ s)
        && (match e with | some x => o + x == s | none => true)
        && (Rep.bytesAt w (.into a' b' s' o) n).isSome) := rfl

theorem Ext.nativeView (h : Ext v v') {base : Ptr} {l : Layout} {p : Ptr} {n : Nat}
    {e : Option Nat} (hv : Rep.nativeView v base l p n e = true) :
    Rep.nativeView v' base l p n e = true := by
  match base, p with
  | .into a b s 0, .into a' b' s' o =>
    rw [nativeView_into] at hv ⊢
    cases hc : allocOf v a with
    | none =>
      have : Rep.heapBlock v a b l = false := by unfold Rep.heapBlock; rw [hc]
      rw [this] at hv; cases hv
    | some x =>
      by_cases ha : a' = a
      · subst ha
        rw [h.heapBlock_eq hc, h.bytesAt_into hc]
        exact hv
      · have : (a' == a) = false := by simp [ha]
        simp only [this, Bool.and_false, Bool.false_and] at hv
        cases hv
  | .into _ _ _ (_ + 1), _ => exact hv
  | .addr _, _ => exact hv
  | .into _ _ _ 0, .addr _ => exact hv

theorem Ext.recordAt (h : Ext v v') {word : Ptr} {q : Nat × RecordV}
    (hr : Rep.recordAt D' v word = some q) : Rep.recordAt D' v' word = some q := by
  obtain ⟨r, rec⟩ := q
  obtain ⟨⟨b, s, rfl⟩, -, hlt⟩ := recordAt_spec hr
  rw [recordAt_congr (r := r) rfl (h.cell_lt hlt)]
  exact hr

theorem Ext.recordOf (h : Ext v v') {r : Nat} {rec : RecordV}
    (hr : Rep.recordOf D' v r = some rec) : Rep.recordOf D' v' r = some rec := by
  unfold Rep.recordOf at hr ⊢
  cases hc : allocOf v r with
  | none => rw [hc] at hr; cases hr
  | some x => rw [h.alloc hc]; rw [hc] at hr; exact hr

theorem Ext.repBufCore (h : Ext v v') {p : Ptr} {n : Nat} {word : Ptr}
    (hr : repBufCore D' v p n word = true) : repBufCore D' v' p n word = true := by
  unfold Rep.repBufCore at hr ⊢
  simp only [Bool.and_eq_true] at hr ⊢
  refine ⟨h.provOk hr.1, ?_⟩
  obtain ⟨-, hr⟩ := hr
  match word, p, hr with
  | .addr 0, p, hr =>
    simp only [Bool.and_eq_true, Bool.or_eq_true] at hr ⊢
    exact ⟨hr.1, hr.2.imp id h.staticView⟩
  | .addr (d + 1), .into c b s o, hr =>
    simp only [Bool.and_eq_true] at hr ⊢
    obtain ⟨⟨⟨⟨⟨hA, hB⟩, hC⟩, hD⟩, hE⟩, hF⟩ := hr
    exact ⟨⟨⟨⟨⟨hA, hB⟩, h.heapBlock hC⟩, hD⟩, hE⟩, h.bytesAt_isSome hF⟩
  | .addr (d + 1), .addr _, hr => simp at hr
  | .into r b s o, p, hr =>
    simp only at hr ⊢
    split at hr
    · rename_i r' refs base l' hrec
      rw [h.recordAt hrec]
      simp only [Bool.and_eq_true] at hr ⊢
      exact ⟨h.count_any hr.1, h.nativeView hr.2⟩
    · cases hr

theorem Ext.repBytes (h : Ext v v') {b : Bytes} (hr : repBytes D' v b = true) :
    repBytes D' v' b = true := by
  unfold Rep.repBytes at hr ⊢
  simp only [Bool.and_eq_true] at hr ⊢
  refine ⟨h.provOk hr.1, ?_⟩
  obtain ⟨-, hr⟩ := hr
  rcases hk : b.kind with _ | ⟨base, l', cnt⟩ | ⟨tag, val, cnt⟩
  · simp only [hk, Bool.or_eq_true] at hr ⊢
    exact hr.imp id h.staticView
  · simp only [hk, Bool.and_eq_true] at hr ⊢
    exact ⟨h.count_any hr.1, h.nativeView hr.2⟩
  · simp only [hk, Bool.and_eq_true] at hr ⊢
    refine ⟨h.count_any hr.1, ?_⟩
    obtain ⟨-, hr⟩ := hr
    split at hr
    · rename_i o ho
      simp only [Bool.and_eq_true] at hr ⊢
      exact ⟨⟨h.repBufCore hr.1.1, hr.1.2⟩, h.bytesAt_isSome hr.2⟩
    · cases hr

theorem Ext.repBuf (h : Ext v v') {p : Ptr} {n : Nat} {word : Ptr}
    (hr : repBuf D' v p n word = true) : repBuf D' v' p n word = true := by
  unfold Rep.repBuf at hr ⊢
  simp only [Bool.or_eq_true] at hr ⊢
  rcases hr with hr | hr
  · exact .inl (h.repBufCore hr)
  · refine .inr ?_
    split at hr
    · rename_i r' refs bs hrec
      rw [h.recordAt hrec]
      simp only [Bool.and_eq_true] at hr ⊢
      obtain ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩ := hr
      exact ⟨⟨⟨⟨h.provOk h1, h.count_any h2⟩, h3⟩, h.repBytes h4⟩, h.bytesAt_isSome h5⟩
    · cases hr

theorem Ext.repMut (h : Ext v v') {p : Ptr} {n cap : Nat} {word : Ptr}
    (hr : repMut D' v p n cap word = true) : repMut D' v' p n cap word = true := by
  unfold Rep.repMut at hr ⊢
  simp only [Bool.and_eq_true] at hr ⊢
  refine ⟨⟨hr.1.1, h.provOk hr.1.2⟩, ?_⟩
  obtain ⟨-, hr⟩ := hr
  match word, p, hr with
  | .addr 0, p, hr => exact hr
  | .addr (d + 1), .into c b s o, hr =>
    simp only [Bool.and_eq_true] at hr ⊢
    obtain ⟨⟨⟨⟨⟨⟨hA, hB⟩, hT⟩, hC⟩, hD⟩, hE⟩, hF⟩ := hr
    exact ⟨⟨⟨⟨⟨⟨hA, hB⟩, hT⟩, h.heapBlock hC⟩, hD⟩, hE⟩, h.bytesAt_isSome hF⟩
  | .addr (d + 1), .addr _, hr => simp at hr
  | .into r b s o, p, hr =>
    simp only at hr ⊢
    split at hr
    · rename_i r' refs base l' hrec
      rw [h.recordAt hrec]
      simp only [Bool.and_eq_true, beq_iff_eq] at hr ⊢
      exact ⟨h.count hr.1, h.nativeView hr.2⟩
    · cases hr

theorem Ext.storageOk (h : Ext v v') {st : StorageV} (hs : storageOk D' v st = true) :
    storageOk D' v' st = true := by
  match st, hs with
  | .native (.into c b s 0) l, hs =>
    rw [storageOk_native] at hs ⊢
    simp only [Bool.and_eq_true] at hs ⊢
    exact ⟨h.heapBlock hs.1, hs.2⟩
  | .native (.into _ _ _ (_ + 1)) _, hs => exact hs
  | .native (.addr _) _, hs => exact hs
  | .external b, hs =>
    rw [storageOk_external] at hs ⊢
    exact h.repBytes hs

/-- (E) Every `Rep` that held still holds after new cells at the end. -/
theorem Ext.repH (h : Ext v v') {y : H} (hr : repH D' v y = true) : repH D' v' y = true := by
  cases y with
  | buf p n c =>
    change (Rep.cellAs (T := Ptr) v c.id).any (Rep.repBuf D' v p n) = true at hr
    change (Rep.cellAs (T := Ptr) v' c.id).any (Rep.repBuf D' v' p n) = true
    cases hc : Rep.cellAs (T := Ptr) v c.id with
    | none => rw [hc] at hr; cases hr
    | some word =>
      rw [h.cellAs hc]; rw [hc] at hr
      exact h.repBuf hr
  | bufMut p n cap word => exact h.repMut hr
  | bytes b => exact h.repBytes hr
  | token word =>
    unfold Rep.repH at hr ⊢
    simp only at hr ⊢
    split at hr
    · rename_i r rec hrec
      rw [h.recordAt hrec]
      simp only [Bool.and_eq_true] at hr ⊢
      exact ⟨h.count_any hr.1, h.storageOk hr.2⟩
    · cases hr
  | own c =>
    rw [repH_own_iff] at hr ⊢
    obtain ⟨⟨hc, hlive⟩, hlk⟩ := hr
    have he : allocOf v' c = allocOf v c := by
      unfold allocOf Rep.cellAs; rw [h.cell_lt hc]
    exact ⟨⟨Nat.lt_of_lt_of_le hc h.length, by rw [he]; exact hlive⟩,
      looks_own_mono (recordOf_local he) h.length hlk⟩
  | arc c => rfl
  | weak c => rfl

/-- (E) The claims of a valid entry are the same after new cells at the end: every record it
looks up lies in a cell that exists. -/
theorem claimsH_ext (h : Ext v v') {y : H} (hr : repH D' v y = true) :
    claimsH D' v' y = claimsH D' v y := by
  refine claimsH_looks (fun r hm => recordOf_local ?_) ?_
  · have hlt := looksH_lt hr r hm
    unfold allocOf Rep.cellAs
    rw [h.cell_lt hlt]
  · cases y with
    | buf p m c =>
      have hc := ownerCell_lt hr rfl
      show Rep.cellAs v' c.id = Rep.cellAs v c.id
      unfold Rep.cellAs
      rw [h.cell_lt hc]
    | _ => rfl

end Ext

/-! ## What the counting parts of `Inv` read -/

section Loc

variable {D' : Decoders} {w w' : World} {l : List H}

/-- A word that names no record cell reads as no record in every world. -/
theorem recordAt_of_recordId_none {word : Ptr} (h : recordId (some word) = none) (u : World) :
    Rep.recordAt D' u word = none := by
  match word, h with
  | .addr _, _ => rfl
  | .into _ _ _ (_ + 1), _ => rfl

theorem innerBytes_loc (hw : ∀ y ∈ l, wordOf w' y = wordOf w y)
    (hR : ∀ y ∈ l, ∀ word, wordOf w y = some word →
      Rep.recordAt D' w' word = Rep.recordAt D' w word) :
    innerBytes D' w' l = innerBytes D' w l := by
  unfold innerBytes
  congr 1
  apply filterMap_congr_mem
  intro y hy
  rw [hw y hy]
  cases hwd : wordOf w y with
  | none => rfl
  | some word => simp only [Option.bind_some]; rw [hR y hy word hwd]

theorem allBytes_loc (hw : ∀ y ∈ l, wordOf w' y = wordOf w y)
    (hR : ∀ y ∈ l, ∀ word, wordOf w y = some word →
      Rep.recordAt D' w' word = Rep.recordAt D' w word) :
    allBytes D' w' l = allBytes D' w l := by
  unfold allBytes
  rw [innerBytes_loc hw hR]

theorem ownerShares_loc (hw : ∀ y ∈ l, wordOf w' y = wordOf w y)
    (hR : ∀ y ∈ l, ∀ word, wordOf w y = some word →
      Rep.recordAt D' w' word = Rep.recordAt D' w word) :
    ownerShares D' w' l = ownerShares D' w l := by
  unfold ownerShares
  rw [allBytes_loc hw hR]

theorem tokens_loc (hw : ∀ y ∈ l, wordOf w' y = wordOf w y)
    (hR : ∀ y ∈ l, ∀ word, wordOf w y = some word →
      Rep.recordAt D' w' word = Rep.recordAt D' w word) (r : Nat) :
    tokens D' w' l r = tokens D' w l r := by
  unfold tokens
  rw [ownerShares_loc hw hR, List.filter_congr fun h hh => by rw [hw h hh]]

theorem records_loc (hw : ∀ y ∈ l, wordOf w' y = wordOf w y)
    (hR : ∀ y ∈ l, ∀ word, wordOf w y = some word →
      Rep.recordAt D' w' word = Rep.recordAt D' w word)
    (hS : ∀ s ∈ ownerShares D' w l, Rep.recordAt D' w' s.2 = Rep.recordAt D' w s.2) :
    records D' w' l = records D' w l := by
  unfold records
  rw [words_shape hw, ownerShares_loc hw hR]
  congr 1
  apply filterMap_congr_mem
  intro word hword
  rcases List.mem_append.mp hword with hm | hm
  · obtain ⟨y, hy, hwd⟩ := List.mem_filterMap.mp hm
    exact hR y hy word hwd
  · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hm
    exact hS s hs

theorem ownerViews_loc (hw : ∀ y ∈ l, wordOf w' y = wordOf w y)
    (hR : ∀ y ∈ l, ∀ word, wordOf w y = some word →
      Rep.recordAt D' w' word = Rep.recordAt D' w word) :
    ownerViews D' w' l = ownerViews D' w l := by
  unfold ownerViews
  rw [allBytes_loc hw hR]

theorem claims_loc (hw : ∀ y ∈ l, wordOf w' y = wordOf w y)
    (hR : ∀ y ∈ l, ∀ word, wordOf w y = some word →
      Rep.recordAt D' w' word = Rep.recordAt D' w word)
    (hS : ∀ s ∈ ownerShares D' w l, Rep.recordAt D' w' s.2 = Rep.recordAt D' w s.2) :
    claims D' w' l = claims D' w l := by
  unfold claims
  rw [ownerViews_loc hw hR, records_loc hw hR hS, allBytes_loc hw hR]
  congr 3
  apply filterMap_congr_mem
  intro i _
  split
  · next h hi => rw [hw h (List.mem_of_getElem? hi)]
  · rfl

theorem countCells_loc (hw : ∀ y ∈ l, wordOf w' y = wordOf w y)
    (hR : ∀ y ∈ l, ∀ word, wordOf w y = some word →
      Rep.recordAt D' w' word = Rep.recordAt D' w word)
    (hS : ∀ s ∈ ownerShares D' w l, Rep.recordAt D' w' s.2 = Rep.recordAt D' w s.2) :
    countCells D' w' l = countCells D' w l := by
  unfold countCells
  rw [records_loc hw hR hS, allBytes_loc hw hR]

theorem separate_loc (hw : ∀ y ∈ l, wordOf w' y = wordOf w y)
    (hR : ∀ y ∈ l, ∀ word, wordOf w y = some word →
      Rep.recordAt D' w' word = Rep.recordAt D' w word)
    (hS : ∀ s ∈ ownerShares D' w l, Rep.recordAt D' w' s.2 = Rep.recordAt D' w s.2) :
    Separate D' w' l = Separate D' w l := by
  unfold Separate
  rw [claims_loc hw hR hS, countCells_loc hw hR hS, records_loc hw hR hS]

theorem viewAllocs_loc {y : H} (hw : wordOf w' y = wordOf w y)
    (hR : ∀ word, wordOf w y = some word → Rep.recordAt D' w' word = Rep.recordAt D' w word) :
    viewAllocs D' w' y = viewAllocs D' w y := by
  unfold viewAllocs
  rw [allBytes_loc (l := [y]) (by simpa using hw) (by simpa using hR)]

theorem disjoint_loc (hw : ∀ y ∈ l, wordOf w' y = wordOf w y)
    (hR : ∀ y ∈ l, ∀ word, wordOf w y = some word →
      Rep.recordAt D' w' word = Rep.recordAt D' w word) :
    disjoint D' w' l = disjoint D' w l := by
  unfold disjoint
  apply all_congr_mem
  intro i _
  apply all_congr_mem
  intro j _
  congr 1
  split
  · next hi hj e1 e2 =>
    rw [soleAlloc_shape (hw hi (List.mem_of_getElem? e1)),
      viewAllocs_loc (hw hj (List.mem_of_getElem? e2)) (hR hj (List.mem_of_getElem? e2))]
  · rfl

end Loc

/-! ## Inv after new cells -/

section InvExt

variable {D' : Decoders} {v v' : World} {l : List H}

/-- Every word that `countsOk` reads and that names a record cell names a record. -/
theorem recordAt_of_countsOk (hco : countsOk D' v l = true) {word : Ptr}
    (hm : word ∈ l.filterMap (wordOf v) ++ (ownerShares D' v l).map (·.2)) {r : Nat}
    (hid : recordId (some word) = some r) : ∃ q, Rep.recordAt D' v word = some q := by
  unfold countsOk at hco
  rw [List.all_eq_true] at hco
  have := hco word hm
  rw [hid] at this
  cases hq : Rep.recordAt D' v word with
  | none => rw [hq] at this; cases this
  | some q => exact ⟨q, rfl⟩

/-- A word that `countsOk` reads names the same record after new cells. -/
theorem Ext.recordAt_word (h : Ext v v') (hco : countsOk D' v l = true) {word : Ptr}
    (hm : word ∈ l.filterMap (wordOf v) ++ (ownerShares D' v l).map (·.2)) :
    Rep.recordAt D' v' word = Rep.recordAt D' v word := by
  cases hid : recordId (some word) with
  | none => rw [recordAt_of_recordId_none hid, recordAt_of_recordId_none hid]
  | some r =>
    obtain ⟨q, hq⟩ := recordAt_of_countsOk hco hm hid
    rw [h.recordAt hq, hq]

/-- The owner word of a valid handle reads the same after new cells. -/
theorem Ext.wordOf_rep (h : Ext v v') {y : H} (hr : Rep.repH D' v y = true) :
    wordOf v' y = wordOf v y := by
  cases y with
  | buf p m c =>
    have hc := ownerCell_lt hr rfl
    show Rep.cellAs v' c.id = Rep.cellAs v c.id
    unfold Rep.cellAs
    rw [h.cell_lt hc]
  | _ => rfl

/-- What the counting parts of `Inv` read of valid handles reads the same after new cells. -/
theorem Ext.reads (h : Ext v v') (hinv : Rep.Inv D' v l = true) :
    (∀ y ∈ l, wordOf v' y = wordOf v y) ∧
    (∀ y ∈ l, ∀ word, wordOf v y = some word →
      Rep.recordAt D' v' word = Rep.recordAt D' v word) ∧
    (∀ s ∈ ownerShares D' v l, Rep.recordAt D' v' s.2 = Rep.recordAt D' v s.2) := by
  obtain ⟨hreps, hco, -, -, -⟩ := inv_parts hinv
  exact ⟨fun y hy => h.wordOf_rep (hreps y hy), fun y hy word hwd =>
    h.recordAt_word hco (List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, hy, hwd⟩)),
    fun s hs => h.recordAt_word hco (List.mem_append_right _ (List.mem_map_of_mem hs))⟩

/-- (E) `Inv` survives new cells at the end of the world. -/
theorem inv_ext (h : Ext v v') (hinv : Rep.Inv D' v l = true) : Rep.Inv D' v' l = true := by
  obtain ⟨hw, hR, hS⟩ := h.reads hinv
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => h.repH (hreps y hy), ?_⟩, ?_⟩, ?_⟩, ?_⟩
  · have hW : ∀ word ∈ l.filterMap (wordOf v) ++ (ownerShares D' v l).map (·.2),
        Rep.recordAt D' v' word = Rep.recordAt D' v word := fun word hm => h.recordAt_word hco hm
    unfold countsOk at hco ⊢
    rw [words_shape hw, ownerShares_loc hw hR]
    rw [List.all_eq_true] at hco ⊢
    intro word hm
    have h0 := hco word hm
    rw [hW word hm]
    cases hid : recordId (some word) with
    | none => rfl
    | some r =>
      rw [hid] at h0
      cases hq : Rep.recordAt D' v word with
      | none => rw [hq] at h0; cases h0
      | some q =>
        rw [hq] at h0
        simp only [beq_iff_eq] at h0 ⊢
        rw [tokens_loc hw hR, h.count h0]
  · unfold sharesOk at hsh ⊢
    rw [allBytes_loc hw hR]
    rw [List.all_eq_true] at hsh ⊢
    intro b hb
    have h0 := hsh b hb
    split
    · rename_i c hc
      rw [hc] at h0
      simp only [beq_iff_eq] at h0 ⊢
      exact h.count h0
    · rfl
  · rw [disjoint_loc hw hR]; exact hdis
  · rw [separate_loc hw hR hS]; exact hsep

end InvExt

/-! ## The references past the limit -/

section Over

variable {D' : Decoders}

theorem lowerCount_none {v : World} {c : Nat} (hc : v.cells.length ≤ c) : lowerCount v c = v := by
  unfold Rep.lowerCount
  rw [List.getElem?_eq_none hc]

theorem Ext.lowerCount {v v' : World} (h : Ext v v') (c : Nat) :
    Ext (Rep.lowerCount v c) (Rep.lowerCount v' c) := by
  obtain ⟨new, e⟩ := h
  rcases Nat.lt_or_ge c v.cells.length with hc | hc
  · have hs : v'.cells[c]? = v.cells[c]? := by rw [e, List.getElem?_append_left hc]
    have hu : Rep.cellAs (T := Usize) v' c = Rep.cellAs (T := Usize) v c := by
      unfold Rep.cellAs; rw [hs]
    unfold Rep.lowerCount
    rw [hs, hu]
    split
    · refine ⟨new, ?_⟩
      show v'.cells.set c _ = v.cells.set c _ ++ new
      rw [e, List.set_append_left _ _ hc]
    · exact ⟨new, e⟩
  · rw [lowerCount_none hc]
    unfold Rep.lowerCount
    split
    · rename_i slot u _ _
      refine ⟨new.set (c - v.cells.length)
        { slot with value := Cell.enc (usize (u.val.toNat - 1)) }, ?_⟩
      show v'.cells.set c _ = v.cells ++ _
      rw [e, List.set_append_right _ _ hc]
    · exact ⟨new, e⟩

theorem Ext.lowerCount_right {v v' : World} (h : Ext v v') {c : Nat} (hc : v.cells.length ≤ c) :
    Ext v (Rep.lowerCount v' c) := by
  have := h.lowerCount c
  rwa [lowerCount_none hc] at this

/-- Taking the references past the limit back keeps new cells at the end, when each reference
lowers the same count in both worlds, or lowers none in the old world and a new cell or none in
the new one. -/
theorem Ext.cellsLess {u u' : World} (h : Ext u u') {over : List (Nat × H)}
    (hov : ∀ e ∈ over, overCell D' u' e.2 = overCell D' u e.2 ∨
      (overCell D' u e.2 = none ∧ ∀ c, overCell D' u' e.2 = some c → u.cells.length ≤ c)) :
    Ext (Rep.cellsLess D' u over) (Rep.cellsLess D' u' over) := by
  unfold Rep.cellsLess
  suffices hs : ∀ (l : List (Nat × H)), (∀ e ∈ l, overCell D' u' e.2 = overCell D' u e.2 ∨
      (overCell D' u e.2 = none ∧ ∀ c, overCell D' u' e.2 = some c → u.cells.length ≤ c)) →
      ∀ v v', Ext v v' → v.cells.length = u.cells.length →
        Ext (l.foldl (fun v e => match overCell D' u e.2 with
            | some c => Rep.lowerCount v c | none => v) v)
          (l.foldl (fun v e => match overCell D' u' e.2 with
            | some c => Rep.lowerCount v c | none => v) v') from hs over hov u u' h rfl
  intro l
  induction l with
  | nil => intro _ v v' hv _; exact hv
  | cons e es ih =>
    intro hl v v' hv hlen
    simp only [List.foldl_cons]
    have hlen' : ∀ c, (Rep.lowerCount v c).cells.length = u.cells.length := fun c => by
      rw [lowerCount_length]; exact hlen
    have ih' := ih (fun e' he' => hl e' (List.mem_cons_of_mem _ he'))
    rcases hl e (List.mem_cons_self ..) with he | ⟨he0, he1⟩
    · cases hc : overCell D' u e.2 with
      | none =>
        have hc' : overCell D' u' e.2 = none := by rw [he, hc]
        simp only [hc']
        exact ih' _ _ hv hlen
      | some c =>
        have hc' : overCell D' u' e.2 = some c := by rw [he, hc]
        simp only [hc']
        exact ih' _ _ (hv.lowerCount c) (hlen' c)
    · cases hc' : overCell D' u' e.2 with
      | none => simp only [he0]; exact ih' _ _ hv hlen
      | some c =>
        simp only [he0]
        exact ih' _ _ (hv.lowerCount_right (by rw [hlen]; exact he1 c hc')) hlen

theorem wordOf_cellsLess (D' : Decoders) (w : World) (over : List (Nat × H)) (y : H) :
    wordOf (Rep.cellsLess D' (cellsOf w) over) y = wordOf (cellsOf w) y := by
  cases y with
  | buf p m c => exact cellAs_ptr_cellsLess D' w over c.id
  | _ => rfl

theorem recordAt_cellsLess (D' : Decoders) (w : World) (over : List (Nat × H)) :
    Rep.recordAt D' (Rep.cellsLess D' (cellsOf w) over) = Rep.recordAt D' (cellsOf w) :=
  recordAt_shape fun a => allocOf_cellsLess D' w over a

/-- (E) New cells at the end keep the counting layer, when each reference past the limit lowers
the same count in both worlds. -/
theorem live_ext {w w' : World} {g : Ghost} (hl : Live D (w, g))
    (h : Ext (cellsOf w) (cellsOf w'))
    (hov : ∀ e ∈ g.over, overCell D (cellsOf w') e.2 = overCell D (cellsOf w) e.2) :
    Live D (w', g) := by
  obtain ⟨hinv, harc, hok⟩ := hl
  have hE : Ext (Rep.cellsLess D (cellsOf w) g.over) (Rep.cellsLess D (cellsOf w') g.over) :=
    h.cellsLess fun e he => .inl (hov e he)
  refine ⟨inv_ext hE hinv, ?_, hok⟩
  change arcsOk D (cellsOf w) g = true at harc
  show arcsOk D (cellsOf w') g = true
  unfold arcsOk at harc ⊢
  rw [Bool.and_eq_true] at harc ⊢
  refine ⟨?_, ?_⟩
  · rw [List.all_eq_true] at harc ⊢
    intro e he
    have h0 := harc.1 e he
    rcases e with ⟨j, y⟩
    cases y with
    | arc c =>
      simp only [Bool.and_eq_true, beq_iff_eq] at h0 ⊢
      exact ⟨h.count h0.1, h0.2⟩
    | weak c =>
      simp only [beq_iff_eq] at h0 ⊢
      exact h.count h0
    | _ => rfl

  -- the held claims stay, and so does each reference past the limit
  · have hless : ∀ u : World, ∀ y, claimsH D (Rep.cellsLess D (cellsOf u) g.over) y =
        claimsH D (cellsOf u) y := fun u y => by
      have ha : ∀ a, allocOf (Rep.cellsLess D (cellsOf u) g.over) a = allocOf (cellsOf u) a :=
        allocOf_cellsLess D u g.over
      have hp : ∀ c, Rep.cellAs (T := Ptr) (Rep.cellsLess D (cellsOf u) g.over) c =
          Rep.cellAs (T := Ptr) (cellsOf u) c := cellAs_ptr_cellsLess D u g.over
      exact claimsH_congr ha hp y
    have hcl : ∀ y ∈ g.handles, claimsH D (cellsOf w') y = claimsH D (cellsOf w) y :=
        fun y hy => by
      rw [← hless w', ← hless w]
      exact claimsH_ext hE ((inv_parts hinv).1 y hy)
    have ha : ∀ c < (cellsOf w).cells.length, allocOf (cellsOf w') c = allocOf (cellsOf w) c :=
      fun c hc => by unfold allocOf Rep.cellAs; rw [h.cell_lt hc]
    exact overApart_same harc.2
      (fun e he => overStays_ext ((overApart_iff.mp harc.2).2 e he) ha h.length) h.length hcl

end Over

end Commonware.LawProof
