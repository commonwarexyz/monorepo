import Commonware.LawProof.Alloc

/-!
# A new byte block keeps the counting layer: `with_capacity` and `zeroed`

`IoBufMut::with_capacity(n)` and `IoBufMut::zeroed(n)` allocate one new block. For a size the
40 bits of a descriptor hold, the handle names it by a descriptor word: no record, no count, no
`Bytes`. The block is a new cell, so no list of `Separate` names it, and the cells every other
handle reads stay (`live_ext`). The new handle then joins the held entries (`live_newDesc`).

```text
 cell       0 .......................... n-1 | n
 before     allocations, counts, words       |
 after      the same                         | the block: n bytes, layout (n, 1)
 handle     IoBufMut { ptr = (n, base, n, 0), len, cap = n, owner = n * 2^24 + 1 }
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## A handle with a descriptor word joins the named handles -/

section DescSnoc

variable {D' : Decoders} {u : World} {l : List H} {p : Ptr} {len cap d : Nat}

theorem innerOf_desc : innerOf D' u (.bufMut p len cap (.addr d)) = none := by
  unfold innerOf
  rw [show (wordOf u (.bufMut p len cap (.addr d))).bind (Rep.recordAt D' u) =
    Rep.recordAt D' u (.addr d) from rfl, recordAt_of_recordId_none rfl]

theorem allBytes_desc : allBytes D' u (l ++ [.bufMut p len cap (.addr d)]) = allBytes D' u l := by
  have := allBytes_remove (D' := D') (w := u) (l1 := l) (l2 := [])
    (x := .bufMut p len cap (.addr d)) rfl innerOf_desc
  rw [List.append_nil] at this
  exact this.symm

theorem ownerShares_desc :
    ownerShares D' u (l ++ [.bufMut p len cap (.addr d)]) = ownerShares D' u l := by
  unfold ownerShares; rw [allBytes_desc]

theorem tokens_desc (r : Nat) :
    tokens D' u (l ++ [.bufMut p len cap (.addr d)]) r = tokens D' u l r := by
  have := tokens_remove (D' := D') (w := u) (l1 := l) (l2 := [])
    (x := .bufMut p len cap (.addr d)) rfl innerOf_desc (r := r) (fun h => nomatch h)
  rw [List.append_nil] at this
  exact this.symm

theorem records_desc : records D' u (l ++ [.bufMut p len cap (.addr d)]) = records D' u l := by
  unfold records
  rw [ownerShares_desc]
  simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil]
  rw [show wordOf u (.bufMut p len cap (.addr d)) = some (.addr d) from rfl]
  simp only [List.filterMap_cons, List.filterMap_nil, recordAt_of_recordId_none
    (D' := D') (word := .addr d) rfl u, List.append_nil]

theorem countCells_desc :
    countCells D' u (l ++ [.bufMut p len cap (.addr d)]) = countCells D' u l := by
  unfold countCells; rw [records_desc, allBytes_desc]

theorem countsOk_desc (h : countsOk D' u l = true) :
    countsOk D' u (l ++ [.bufMut p len cap (.addr d)]) = true := by
  unfold countsOk at h ⊢
  rw [ownerShares_desc]
  simp only [List.all_eq_true] at h ⊢
  intro word hw
  rcases List.mem_append.mp hw with hw | hw
  · rw [List.filterMap_append] at hw
    rcases List.mem_append.mp hw with hw | hw
    · have h1 := h word (List.mem_append_left _ hw)
      simp only [tokens_desc]
      exact h1
    · have hz : wordOf u (.bufMut p len cap (.addr d)) = some (.addr d) := rfl
      simp only [List.filterMap_cons, List.filterMap_nil, hz, List.mem_singleton] at hw
      subst hw
      rfl
  · have h1 := h word (List.mem_append_right _ hw)
    simp only [tokens_desc]
    exact h1

theorem sharesOk_desc :
    sharesOk D' u (l ++ [.bufMut p len cap (.addr d)]) = sharesOk D' u l := by
  unfold sharesOk; rw [allBytes_desc]

theorem viewAllocs_desc {a b s o : Nat} :
    viewAllocs D' u (.bufMut (.into a b s o) len cap (.addr d)) = [a] := by
  unfold viewAllocs
  have := allBytes_desc (D' := D') (u := u) (l := []) (p := .into a b s o) (len := len)
    (cap := cap) (d := d)
  simp only [List.nil_append] at this
  rw [this]
  rfl

/-- `disjoint` with one more handle: its sole block, if any, lies in no view of a member, and no
sole block of a member lies in its views. -/
theorem disjoint_snoc {w : World} {z : H} (hd : disjoint D' w l = true)
    (hz1 : ∀ a, soleAlloc w z = some a → ∀ y ∈ l, a ∉ viewAllocs D' w y)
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
    have hj' : j < l.length := by omega
    rw [List.getElem?_append_left hj'] at ej
    exact hz1 a ha hj (List.mem_of_getElem? ej)

/-- `Separate` with a descriptor handle added whose block no list of `Separate` names. -/
theorem separate_desc {a b s o : Nat} (hs : Separate D' u l = true) (hd : d % 2 = 1)
    (hB : a ∉ (claims D' u l).map (·.2)) (hO : a ∉ ownerCells l)
    (hC : a ∉ (countCells D' u l).map (·.1)) (hA : a ∉ arcCells l) (hW : H.own a ∉ l) :
    Separate D' u (l ++ [.bufMut (.into a b s o) len cap (.addr d)]) = true := by
  have hab := allBytes_desc (D' := D') (u := u) (l := l) (p := .into a b s o) (len := len)
    (cap := cap) (d := d)
  have hre := records_desc (D' := D') (u := u) (l := l) (p := .into a b s o) (len := len)
    (cap := cap) (d := d)
  have hov : ownerViews D' u (l ++ [.bufMut (.into a b s o) len cap (.addr d)]) =
      ownerViews D' u l := by
    unfold ownerViews; rw [hab]
  have hdb : descBlock u (.bufMut (.into a b s o) len cap (.addr d)) = some a := by
    unfold descBlock
    have : isDesc (wordOf u (.bufMut (.into a b s o) len cap (.addr d))) = true := by
      show (d % 2 == 1) = true
      simp [hd]
    simp only [this, ↓reduceIte]
    rfl
  have hbl : ((claims D' u (l ++ [.bufMut (.into a b s o) len cap (.addr d)])).map (·.2)).Perm
      (a :: (claims D' u l).map (·.2)) := by
    rw [claims_blocks, claims_blocks, hov, hre, hab, List.filterMap_append]
    simp only [List.filterMap_cons, List.filterMap_nil, hdb, List.append_assoc,
      List.singleton_append]
    exact List.perm_middle
  have hcc := countCells_desc (D' := D') (u := u) (l := l) (p := .into a b s o) (len := len)
    (cap := cap) (d := d)
  have hoc : ownerCells (l ++ [.bufMut (.into a b s o) len cap (.addr d)]) = ownerCells l := by
    unfold ownerCells; simp [List.filterMap_append]
  have hac : arcCells (l ++ [.bufMut (.into a b s o) len cap (.addr d)]) = arcCells l := by
    unfold arcCells; simp [List.filterMap_append, arcCell]
  have hva : (l ++ [H.bufMut (.into a b s o) len cap (.addr d)]).filterMap viewAlloc =
      l.filterMap viewAlloc ++ [a] := by
    simp [List.filterMap_append, viewAlloc]
  have hmb : ∀ x, x ∈ (claims D' u (l ++ [.bufMut (.into a b s o) len cap (.addr d)])).map (·.2) ↔
      x = a ∨ x ∈ (claims D' u l).map (·.2) := fun x => by
    rw [hbl.mem_iff, List.mem_cons]
  unfold Separate at hs ⊢
  rw [hcc, hoc, hac, hva, hre]
  simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, List.append_nil]
  simp only [Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    Bool.not_eq_true'] at hs ⊢
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := hs
  have hnAt : a ∉ ownerCells l ++ dedup ((countCells D' u l).map (·.1)) ++ dedup (arcCells l) := by
    simp only [List.mem_append, not_or]
    exact ⟨⟨hO, fun h => hC (mem_dedup.mp h)⟩, fun h => hA (mem_dedup.mp h)⟩
  refine ⟨⟨⟨⟨⟨?_, h2⟩, h3⟩, ?_⟩, h5⟩, ?_⟩
  · apply allDistinct_of_nodup
    rw [hbl.nodup_iff, List.nodup_cons]
    exact ⟨hB, allDistinct_nodup h1⟩
  · intro z hz
    have h4z := h4 z hz
    have hza : z ≠ a := fun he => hnAt (he ▸ hz)
    rw [← Bool.not_eq_true, List.contains_iff_mem] at h4z ⊢
    intro hm
    apply h4z
    simp only [List.mem_append, List.mem_singleton, hmb] at hm ⊢
    rcases hm with ((hm | hm) | (hm | hm)) | hm
    · exact absurd hm hza
    · exact .inl (.inl hm)
    · exact .inl (.inr hm)
    · exact absurd hm hza
    · exact .inr hm
  · intro z hz
    have h6z := h6 z hz
    have hza : z ≠ a := by
      rintro rfl
      obtain ⟨y, hy, hyz⟩ := List.mem_filterMap.mp hz
      cases y with
      | own c' => simp only [Option.some.injEq] at hyz; subst hyz; exact hW hy
      | _ => simp at hyz
    rw [← Bool.not_eq_true, List.contains_iff_mem] at h6z ⊢
    intro hm
    apply h6z
    simp only [List.mem_append, List.mem_singleton, hmb] at hm ⊢
    rcases hm with ((hm | hm) | hm) | (((hm | hm) | (hm | hm)) | hm)
    · exact absurd hm hza
    · exact .inl (.inl hm)
    · exact .inl (.inr hm)
    · exact absurd hm hza
    · exact .inr (.inl (.inl hm))
    · exact .inr (.inl (.inr hm))
    · exact absurd hm hza
    · exact .inr (.inr hm)

/-- Every allocation a valid handle's views lie in exists. -/
theorem mem_viewAllocs_lt {y : H} (hr : repH D' u y = true) {a : Nat}
    (ha : a ∈ viewAllocs D' u y) : a < u.cells.length := by
  unfold viewAllocs at ha
  rcases List.mem_append.mp ha with ha | ha
  · exact viewAlloc_lt hr (Option.mem_toList.mp ha)
  · obtain ⟨b, hb, hab⟩ := List.mem_flatMap.mp ha
    have hrb := repBytes_of_allBytes (l := [y])
      (fun y' hy' => by rw [List.mem_singleton.mp hy']; exact hr) hb
    apply bytesCells_lt hrb
    unfold bytesCells
    rcases List.mem_append.mp hab with h1 | h1
    · exact List.mem_append_left _ h1
    · refine List.mem_append_right _ ?_
      cases hk : b.kind with
      | static => rw [hk] at h1; simp at h1
      | heap base l' cnt => rw [hk] at h1; simp at h1
      | owner tag val cnt =>
        rw [hk] at h1
        simp only at h1 ⊢
        cases ho : D'.owner tag val with
        | none => rw [ho] at h1; cases h1
        | some o =>
          rw [ho] at h1
          simp only [Option.bind_some] at h1
          exact List.mem_cons_of_mem _ (List.mem_append_left _ h1)

/-- The sole block of a valid handle exists. -/
theorem soleAlloc_lt {y : H} (hr : repH D' u y = true) {a : Nat} (ha : soleAlloc u y = some a) :
    a < u.cells.length := by
  unfold soleAlloc at ha
  split at ha
  · simp only [Option.some.injEq] at ha
    subst ha
    exact (repH_own_iff.mp hr).1.1
  · split at ha
    · simp only [Option.some.injEq] at ha; subst ha
      exact viewAlloc_lt hr rfl
    · cases ha
  · split at ha
    · simp only [Option.some.injEq] at ha; subst ha
      exact viewAlloc_lt hr rfl
    · cases ha
  · simp only [Option.some.injEq] at ha; subst ha
    exact viewAlloc_lt hr rfl
  · cases ha

end DescSnoc

/-- (F) `Inv` with a descriptor handle added whose block is the first new cell. -/
theorem inv_snocDesc {D' : Decoders} {u0 u : World} {l : List H} (hE : Ext u0 u)
    (hinv : Rep.Inv D' u0 l = true) (harc : ∀ c ∈ arcCells l, c < u0.cells.length)
    {a b s o len cap d : Nat} (ha : a = u0.cells.length) (hd : d % 2 = 1)
    (hrep : repH D' u (.bufMut (.into a b s o) len cap (.addr d)) = true) :
    Rep.Inv D' u (l ++ [.bufMut (.into a b s o) len cap (.addr d)]) = true := by
  subst ha
  have hinv' := inv_ext hE hinv
  obtain ⟨hreps0, -, -, -, -⟩ := inv_parts hinv
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv'
  obtain ⟨hw, hR, hS⟩ := hE.reads hinv
  have hne : ∀ {c : Nat}, c < u0.cells.length → c ≠ u0.cells.length := fun hc he => by omega
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, countsOk_desc hco⟩, ?_⟩, ?_⟩, ?_⟩
  · rcases List.mem_append.mp hy with hy | hy
    · exact hreps y hy
    · rw [List.mem_singleton] at hy; subst hy; exact hrep
  · rw [sharesOk_desc]; exact hsh
  · refine disjoint_snoc hdis (fun a ha y hy => ?_) (fun i hi a ei ha => ?_)
    · have hda : soleAlloc u (.bufMut (.into u0.cells.length b s o) len cap (.addr d)) =
          some u0.cells.length := by
        show (if d % 2 = 1 then some u0.cells.length else none) = _
        simp [hd]
      rw [hda, Option.some.injEq] at ha
      subst ha
      rw [viewAllocs_loc (hw y hy) (hR y hy)]
      exact fun hm => hne (mem_viewAllocs_lt (hreps0 y hy) hm) rfl
    · rw [viewAllocs_desc, List.mem_singleton]
      have hy := List.mem_of_getElem? ei
      rw [soleAlloc_shape (hw hi hy)] at ha
      exact hne (soleAlloc_lt (hreps0 hi hy) ha)
  · refine separate_desc hsep hd ?_ ?_ ?_ (fun hm => hne (harc _ hm) rfl) ?_
    · rw [claims_loc hw hR hS]; exact fun hm => hne (claims_lt hinv hm) rfl
    · exact fun hm => hne (ownerCells_lt hinv hm) rfl
    · rw [countCells_loc hw hR hS]; exact fun hm => hne (countCells_lt hinv hm) rfl
    · exact fun hm => hne (owned_lt hinv hm) rfl

/-! ## The new block -/

section NewBlock

variable {D' : Decoders} {u : World} {a n k : Nat} {z : Bool}

theorem heapBlock_newBlock (hx : allocOf u a = some (newBlock ⟨n, 1⟩ k z)) (h0 : 0 < n)
    (hn : n < 2 ^ 63) : heapBlock u a (place ⟨n, 1⟩ k) ⟨n, 1⟩ = true := by
  have hv := layout_valid_one hn
  obtain ⟨hp0, -, hpe⟩ := Counterexamples.place_bounds hv h0 k
  unfold Rep.heapBlock
  rw [hx]
  simp only [newBlock, List.length_replicate, Nat.mod_one, hv, h0, hp0, hpe, beq_self_eq_true,
    decide_true, Bool.and_true]

theorem bytesAt_newBlock (hx : allocOf u a = some (newBlock ⟨n, 1⟩ k true)) :
    bytesAt u (.into a (place ⟨n, 1⟩ k) n 0) n = some (List.replicate n 0) := by
  unfold Rep.bytesAt
  by_cases hn0 : n = 0
  · subst hn0; rfl
  · simp only [hn0, ↓reduceIte]
    rw [hx]
    simp only [Option.bind_some, Alloc.region, newBlock, ↓reduceIte, List.length_replicate,
      Nat.zero_add, Nat.le_refl, decide_true, Bool.and_self, List.drop_zero]
    rw [List.take_of_length_le (by simp)]
    clear hx hn0
    induction n with
    | zero => rfl
    | succ m ih => simp only [List.replicate_succ, allInit, ih]; rfl

/-- `repMut` of a view with provenance under a descriptor word, by its checks. -/
theorem repMut_desc_eq (u : World) (a b s o len cap m : Nat) :
    repMut D' u (.into a b s o) len cap (.addr (m + 1)) =
      (decide (len ≤ cap) && provOk u (.into a b s o) &&
        ((m + 1) % 2 == 1 && decide (m + 1 < 2 ^ 64) && (unpack64 (m + 1)).tail == 0
          && heapBlock u a b ⟨(unpack64 (m + 1)).size, (unpack64 (m + 1)).align⟩
          && s == (unpack64 (m + 1)).size && o + cap == (unpack64 (m + 1)).size
          && (bytesAt u (.into a b s o) len).isSome)) := rfl

/-- (F) The `Rep` of the `IoBufMut` of a new block under its descriptor word. -/
theorem repMut_newBlock {len : Nat} (hx : allocOf u a = some (newBlock ⟨n, 1⟩ k z))
    (h0 : 0 < n) (hn : n < 2 ^ 40) (hlen : len ≤ n)
    (hb : (bytesAt u (.into a (place ⟨n, 1⟩ k) n 0) len).isSome = true) :
    repMut D' u (.into a (place ⟨n, 1⟩ k) n 0) len n (.addr (descWord n)) = true := by
  have hv := layout_valid_one (n := n) (by omega)
  obtain ⟨-, -, hpe⟩ := Counterexamples.place_bounds hv h0 k
  have hhb := heapBlock_newBlock (n := n) (k := k) hx h0 (by omega)
  have hu : unpack64 (n * 2 ^ 24 + 1) = ⟨n, 1, 0⟩ := unpack_descWord n
  have hprov : provOk u (.into a (place ⟨n, 1⟩ k) n 0) = true := by
    unfold Rep.provOk
    dsimp only
    rw [hx]
    simp only [Option.any_some, newBlock, decide_eq_true_eq]
    exact hpe
  have h1 : (n * 2 ^ 24 + 1) % 2 = 1 := by omega
  have h2 : n * 2 ^ 24 + 1 < 2 ^ 64 := by omega
  show repMut D' u (.into a (place ⟨n, 1⟩ k) n 0) len n (.addr (n * 2 ^ 24 + 1)) = true
  rw [repMut_desc_eq, hu]
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq]
  exact ⟨⟨hlen, hprov⟩, ⟨⟨⟨⟨⟨⟨h1, h2⟩, trivial⟩, hhb⟩, trivial⟩, by simp⟩, hb⟩⟩

end NewBlock

/-- A new cell that holds no record keeps every record: one that holds bytes or no allocation. -/
theorem recordAt_snocBytes {D' : Decoders} {v v' : World} {s : CellSlot}
    (he : v'.cells = v.cells ++ [s])
    (hs : ∀ x : Alloc, (Cell.dec s.value : Option Alloc) = some x → ∃ bs, x.content = .bytes bs) :
    Rep.recordAt D' v' = Rep.recordAt D' v := by
  have hE : Ext v v' := ⟨[s], he⟩
  funext word
  cases hq : Rep.recordAt D' v word with
  | some q => exact hE.recordAt hq
  | none =>
    cases hq' : Rep.recordAt D' v' word with
    | none => rfl
    | some q' =>
      exfalso
      obtain ⟨r, rec⟩ := q'
      obtain ⟨⟨b, s', rfl⟩, hrec, hlt⟩ := recordAt_spec hq'
      rcases Nat.lt_or_ge r v.cells.length with hr | hr
      · rw [recordAt_congr (r := r) rfl (hE.cell_lt hr), hq] at hq'
        cases hq'
      · have hr' : r = v.cells.length := by
          rw [he, List.length_append, List.length_singleton] at hlt; omega
        subst hr'
        unfold recordOf at hrec
        have hal : allocOf v' v.cells.length = Cell.dec s.value := by
          unfold allocOf Rep.cellAs
          rw [he, List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]
          rfl
        rw [hal] at hrec
        cases hx : (Cell.dec s.value : Option Alloc) with
        | none => rw [hx] at hrec; cases hrec
        | some x =>
          obtain ⟨bs, hb⟩ := hs x hx
          rw [hx] at hrec
          simp only [Option.bind_some, hb] at hrec
          cases hrec

theorem recordAt_allocW (D' : Decoders) (w : World) (l : Layout) (z : Bool) :
    Rep.recordAt D' (cellsOf (allocW w l z)) = Rep.recordAt D' (cellsOf w) :=
  recordAt_snocBytes rfl fun x hx => by
    rw [Cell.dec_enc, Option.some.injEq] at hx
    exact ⟨_, by rw [← hx]; rfl⟩

theorem allocOf_allocW (w : World) (l : Layout) (z : Bool) :
    allocOf (allocW w l z) w.cells.length = some (newBlock l w.draw.1 z) := by
  unfold allocOf Rep.cellAs
  show ((w.cells ++ [(⟨Cell.enc (newBlock l w.draw.1 z), .free⟩ : CellSlot)])[w.cells.length]?).bind
    (fun s => Cell.dec s.value) = _
  rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self, List.getElem?_cons_zero,
    Option.bind_some]
  exact Cell.dec_enc _

/-- (F) The counting layer with task `i`'s new `IoBufMut` of a new block of `n` bytes under a
descriptor word, with `len` readable bytes. -/
theorem live_newDesc {w : World} {g : Ghost} {i n len : Nat} {z : Bool} (hl : Live D (w, g))
    (h0 : 0 < n) (hn : n < 2 ^ 40) (hlen : len ≤ n)
    (hb : (bytesAt (allocW w ⟨n, 1⟩ z) (allocP w ⟨n, 1⟩) len).isSome = true) :
    Live D (allocW w ⟨n, 1⟩ z,
      ⟨g.held ++ [(i, .bufMut (allocP w ⟨n, 1⟩) len n (.addr (descWord n)))], g.over⟩) := by
  have hE : Ext (cellsOf w) (cellsOf (allocW w ⟨n, 1⟩ z)) := ⟨[_], rfl⟩
  have hrec := recordAt_allocW D w ⟨n, 1⟩ z
  have hov : ∀ e ∈ g.over, overCell D (cellsOf (allocW w ⟨n, 1⟩ z)) e.2 =
      overCell D (cellsOf w) e.2 := fun e _ => by
    rcases e with ⟨j, y⟩
    cases y with
    | token word =>
      show (Rep.recordAt D (cellsOf (allocW w ⟨n, 1⟩ z)) word).map (·.2.refs.id) =
        (Rep.recordAt D (cellsOf w) word).map (·.2.refs.id)
      rw [hrec]
    | _ => rfl
  obtain ⟨-, harc1, hok⟩ := live_ext hl hE hov
  obtain ⟨hinv0, harc0, -⟩ := hl
  have hEl : Ext (lessOf w g) (lessOf (allocW w ⟨n, 1⟩ z) g) :=
    hE.cellsLess fun e he => .inl (hov e he)
  have hx : allocOf (lessOf (allocW w ⟨n, 1⟩ z) g) w.cells.length =
      some (newBlock ⟨n, 1⟩ w.draw.1 z) := by
    unfold lessOf
    rw [allocOf_cellsLess]
    exact allocOf_allocW w ⟨n, 1⟩ z
  have hb' : (bytesAt (lessOf (allocW w ⟨n, 1⟩ z) g) (allocP w ⟨n, 1⟩) len).isSome = true := by
    unfold lessOf
    rw [bytesAt_cellsLess]
    exact hb
  have hrep : repH D (lessOf (allocW w ⟨n, 1⟩ z) g)
      (.bufMut (allocP w ⟨n, 1⟩) len n (.addr (descWord n))) = true :=
    repMut_newBlock (D' := D) hx h0 hn hlen hb'
  have hd : descWord n % 2 = 1 := by unfold descWord; omega
  have hh : (⟨g.held ++ [(i, .bufMut (allocP w ⟨n, 1⟩) len n (.addr (descWord n)))], g.over⟩ :
      Ghost).handles = g.handles ++ [.bufMut (allocP w ⟨n, 1⟩) len n (.addr (descWord n))] := by
    simp [Ghost.handles]
  have harcs : ∀ c ∈ arcCells g.handles, c < (lessOf w g).cells.length := by
    intro c hm
    rw [lessOf_length]
    exact arcCells_lt (u := cellsOf w) harc0 hm
  refine ⟨?_, ?_, hok⟩
  · show Rep.Inv D (lessOf (allocW w ⟨n, 1⟩ z) _) _ = true
    rw [hh]
    exact inv_snocDesc hEl hinv0 harcs (lessOf_length w g).symm hd hrep
  · show arcsOk D (cellsOf (allocW w ⟨n, 1⟩ z))
      ⟨g.held ++ [(i, .bufMut (allocP w ⟨n, 1⟩) len n (.addr (descWord n)))], g.over⟩ = true
    have hap0 : overApart D (cellsOf w) g = true := ((Bool.and_eq_true _ _).mp harc0).2
    refine arcsOk_add rfl harc1 fun y hy => .inr fun x hx hxy => ?_
    have hy1 : y.1 = w.cells.length := by
      simp [claimsH, allocP, allocId, recordId] at hy
      subst hy
      rfl
    exact absurd (hxy.symm.trans hy1) (overFree_ext (g := g) hap0 rfl
      (fun c hc => by unfold allocOf Rep.cellAs; rw [hE.cell_lt hc]) hE.length (Nat.le_refl _) x hx)

/-! ## What `with_capacity` and `zeroed` leave of the world -/

theorem stays_allocW (fp : List Nat) (w : World) (l : Layout) (z : Bool) :
    Stays fp w (allocW w l z) := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_, ?_⟩
  · show w.pos ≤ w.pos + 1; omega
  · show w.cells.length ≤ (w.cells ++ [_]).length; simp
  · intro c hc _
    show (w.cells ++ [_])[c]? = _
    rw [List.getElem?_append_left hc]

theorem recW_cells (w : World) (n : Nat) (z : Bool) :
    ∃ new, (recW w n z).cells = w.cells ++ new :=
  ⟨_, show ((w.cells ++ [_]) ++ [_]) ++ [_] = _ by rw [List.append_assoc, List.append_assoc]⟩

theorem stays_recW (fp : List Nat) (w : World) (n : Nat) (z : Bool) : Stays fp w (recW w n z) := by
  obtain ⟨new, he⟩ := recW_cells w n z
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_, ?_⟩
  · show w.pos ≤ w.pos + 1 + 1; omega
  · rw [he, List.length_append]; omega
  · intro c hc _
    rw [he, List.getElem?_append_left hc]

/--
`with_capacity_stays` of `Std/BufferLawsGuar.lean` over the generated code: a return changes no
cell that existed. Premise: none. Outcomes: ok (new cells only), or a panic for a capacity above
`isize::MAX` (the post accepts it).
-/
theorem with_capacity_stays (n : Usize) (w : World) :
    wp (IoBufMut.with_capacity n) (staysPost (foot w []) w) w := by
  by_cases h0 : n.val.toNat = 0
  · rw [wp_with_capacity_zero h0]; exact stays_refl _ _
  by_cases hn : n.val.toNat < 2 ^ 40
  · rw [wp_with_capacity_desc (by omega) hn]; exact stays_allocW _ _ _ _
  by_cases hn' : n.val.toNat < 2 ^ 63
  · rw [wp_with_capacity_rec (by omega) hn']; exact stays_recW _ _ _ _
  · rw [wp_with_capacity_big (by omega)]; trivial

/--
`zeroed_stays` of `Std/BufferLawsGuar.lean` over the generated code: a return changes no cell
that existed. Premise: none. Outcomes: ok (new cells only), or a panic for a length above
`isize::MAX` (the post accepts it).
-/
theorem zeroed_stays (n : Usize) (w : World) :
    wp (IoBufMut.zeroed n) (staysPost (foot w []) w) w := by
  by_cases h0 : n.val.toNat = 0
  · rw [wp_zeroed_zero h0]; exact stays_refl _ _
  by_cases hn : n.val.toNat < 2 ^ 40
  · rw [wp_zeroed_desc (by omega) hn]; exact stays_allocW _ _ _ _
  by_cases hn' : n.val.toNat < 2 ^ 63
  · rw [wp_zeroed_rec (by omega) hn']; exact stays_recW _ _ _ _
  · rw [wp_zeroed_big (by omega)]; trivial

/-- The count cell, record and world of the record path. -/
theorem recW_eq (w : World) (n : Nat) (z : Bool) :
    (recW w n z).cells =
      ((allocW w ⟨n, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).cells ++
        [⟨Cell.enc (recBox ((allocW w ⟨n, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).draw.1
          (allocW w ⟨n, 1⟩ z).cells.length (allocP w ⟨n, 1⟩) ⟨n, 1⟩), .free⟩] := rfl

/-- The record of the record path, read through `D`. -/
theorem recordOf_recW (w : World) (n : Nat) (z : Bool) :
    recordOf D (recW w n z)
        ((allocW w ⟨n, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).cells.length =
      some ⟨⟨(allocW w ⟨n, 1⟩ z).cells.length⟩, .native (allocP w ⟨n, 1⟩) ⟨n, 1⟩⟩ := by
  have ha : allocOf (recW w n z)
      ((allocW w ⟨n, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).cells.length =
      some (recBox ((allocW w ⟨n, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).draw.1
        (allocW w ⟨n, 1⟩ z).cells.length (allocP w ⟨n, 1⟩) ⟨n, 1⟩) := by
    unfold allocOf Rep.cellAs
    rw [recW_eq, List.getElem?_append_right (Nat.le_refl _), Nat.sub_self, List.getElem?_cons_zero,
      Option.bind_some]
    exact Cell.dec_enc _
  unfold recordOf
  rw [ha, Option.bind_some]
  show (if recordTag == recordTag then D.record (Cell.enc (nativeRec _ _ _)) else none) = _
  simp only [beq_self_eq_true, ↓reduceIte, D, Cell.dec_enc, Option.map_some]
  rfl

/-- The cells of the `IoBufMut` of the record path: its block, its count cell and its record,
all new. -/
theorem foot_recMut (w : World) (n len : Usize) (z : Bool) :
    ∀ c ∈ foot (recW w n.val.toNat z) [.mut (recMut w n len z)], w.cells.length ≤ c := by
  intro c hc
  have hf : foot (recW w n.val.toNat z) [.mut (recMut w n len z)] =
      [w.cells.length] ++ (recordFoot D (recW w n.val.toNat z)
        ((allocW w ⟨n.val.toNat, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).cells.length ++ [])
        ++ [] := rfl
  have hr := recordOf_recW w n.val.toNat z
  have hrf : recordFoot D (recW w n.val.toNat z)
      ((allocW w ⟨n.val.toNat, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).cells.length =
      [((allocW w ⟨n.val.toNat, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).cells.length,
        (allocW w ⟨n.val.toNat, 1⟩ z).cells.length, w.cells.length] := by
    unfold recordFoot recordCells
    rw [hr]
    rfl
  have h1 : (allocW w ⟨n.val.toNat, 1⟩ z).cells.length = w.cells.length + 1 := by
    show (w.cells ++ [_]).length = _
    simp
  have h2 : ((allocW w ⟨n.val.toNat, 1⟩ z).addCell ⟨Cell.enc (1 : Usize), .free⟩).cells.length =
      w.cells.length + 2 := by
    show ((w.cells ++ [_]) ++ [_]).length = _
    simp
  rw [hf, hrf, h1, h2] at hc
  simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hc
  omega

/--
`with_capacity_fresh` of `Std/BufferLawsGuar.lean` over the generated code: the new handle
reaches only new cells (its block, and on the record path its count cell and record). Premise:
none. Outcomes: ok, or a panic for a capacity above `isize::MAX`.
-/
theorem with_capacity_fresh (n : Usize) (w : World) :
    wp (IoBufMut.with_capacity n) (freshPost (foot w []) w fun b => [.mut b]) w := by
  by_cases h0 : n.val.toNat = 0
  · rw [wp_with_capacity_zero h0]
    intro c hc
    simp [foot, footOf, Handle.h, footH, allocId, Ptr.dangling, Ptr.null, recordId] at hc
  by_cases hn : n.val.toNat < 2 ^ 40
  · rw [wp_with_capacity_desc (by omega) hn]
    intro c hc
    simp [foot, footOf, Handle.h, footH, descMut, allocP, allocId, recordId] at hc
    exact .inr (Nat.le_of_eq hc.symm)
  by_cases hn' : n.val.toNat < 2 ^ 63
  · rw [wp_with_capacity_rec (by omega) hn']
    exact fun c hc => .inr (foot_recMut w n 0 false c hc)
  · rw [wp_with_capacity_big (by omega)]; trivial

/--
`zeroed_fresh` of `Std/BufferLawsGuar.lean` over the generated code: the new handle reaches only
new cells. Premise: none. Outcomes: ok, or a panic for a length above `isize::MAX`.
-/
theorem zeroed_fresh (n : Usize) (w : World) :
    wp (IoBufMut.zeroed n) (freshPost (foot w []) w fun b => [.mut b]) w := by
  by_cases h0 : n.val.toNat = 0
  · rw [wp_zeroed_zero h0]
    intro c hc
    simp [foot, footOf, Handle.h, footH, allocId, Ptr.dangling, Ptr.null, recordId] at hc
  by_cases hn : n.val.toNat < 2 ^ 40
  · rw [wp_zeroed_desc (by omega) hn]
    intro c hc
    simp [foot, footOf, Handle.h, footH, descMut, allocP, allocId, recordId] at hc
    exact .inr (Nat.le_of_eq hc.symm)
  by_cases hn' : n.val.toNat < 2 ^ 63
  · rw [wp_zeroed_rec (by omega) hn']
    exact fun c hc => .inr (foot_recMut w n n true c hc)
  · rw [wp_zeroed_big (by omega)]; trivial

/-! ## The laws for a size a descriptor holds -/

theorem viewAlloc_mem_footH {D' : Decoders} {w : World} {y : H} {a : Nat}
    (ha : viewAlloc y = some a) : a ∈ footH D' w y := by
  match y, ha with
  | .buf (.into a' _ _ _) _ c, ha =>
    cases ha; exact List.mem_cons_of_mem _ (List.mem_append_left _ (List.mem_singleton.mpr rfl))
  | .bufMut (.into a' _ _ _) _ _ _, ha =>
    cases ha; exact List.mem_append_left _ (List.mem_singleton.mpr rfl)
  | .bytes ⟨.into a' _ _ _, _, _⟩, ha =>
    cases ha; exact List.mem_append_left _ (List.mem_singleton.mpr rfl)

/-- New cells at the end keep what the named handles read and show. -/
theorem keeps_unmoved_ext {w w' : World} {hs : List Handle} (hb : Bufs w hs)
    (he : ∃ new, w'.cells = w.cells ++ new) : Keeps (foot w hs) w w' ∧ Unmoved hs w w' := by
  obtain ⟨new, he⟩ := he
  have hlt := foot_lt hb
  have hcl : ∀ c, c < w.cells.length → w'.cells[c]? = w.cells[c]? := fun c hc => by
    rw [he, List.getElem?_append_left hc]
  refine ⟨⟨by rw [he, List.length_append]; omega, fun c hc => hcl c (hlt c hc)⟩,
    unmoved_of_parts fun h hh e he' => ?_⟩
  rw [viewBytes_congr fun a ha => hcl a (hlt a (mem_foot.mpr
    ⟨h, hh, e, he', viewAlloc_mem_footH ha⟩))]

/-- (F) `Bufs` with the new `IoBufMut` of a new block of `n < 2 ^ 40` bytes. -/
theorem bufs_newDesc {w : World} {hs : List Handle} {n : Nat} {len cap : Usize} {z : Bool}
    (hb : Bufs w hs) (h0 : 0 < n) (hn : n < 2 ^ 40) (hcap : cap.val.toNat = n)
    (hlen : len.val.toNat ≤ n)
    (hbytes : (bytesAt (allocW w ⟨n, 1⟩ z) (allocP w ⟨n, 1⟩) len.val.toNat).isSome = true) :
    Bufs (allocW w ⟨n, 1⟩ z) (.mut ⟨allocP w ⟨n, 1⟩, len, cap, ⟨.addr (descWord n)⟩⟩ :: hs) ∧
      Keeps (foot w hs) w (allocW w ⟨n, 1⟩ z) ∧ Unmoved hs w (allocW w ⟨n, 1⟩ z) := by
  have hku : Keeps (foot w hs) w (allocW w ⟨n, 1⟩ z) ∧ Unmoved hs w (allocW w ⟨n, 1⟩ z) :=
    keeps_unmoved_ext hb ⟨[⟨Cell.enc (newBlock ⟨n, 1⟩ w.draw.1 z), .free⟩], rfl⟩
  obtain ⟨⟨i, g, hl, ho, rest, hp⟩, hcn⟩ := hb
  have hL := live_newDesc (i := i) hl h0 hn hlen hbytes
  have hX : Handle.h (.mut ⟨allocP w ⟨n, 1⟩, len, cap, ⟨.addr (descWord n)⟩⟩) =
      .bufMut (allocP w ⟨n, 1⟩) len.val.toNat n (.addr (descWord n)) := by
    show H.bufMut _ _ cap.val.toNat _ = _
    rw [hcap]
  have he : entries i (.mut ⟨allocP w ⟨n, 1⟩, len, cap, ⟨.addr (descWord n)⟩⟩ :: hs) ++ rest =
      (i, .bufMut (allocP w ⟨n, 1⟩) len.val.toNat n (.addr (descWord n))) ::
        (entries i hs ++ rest) := by
    rw [entries_cons_mut, hX]
    rfl
  refine ⟨⟨⟨i, _, hL, fun ⟨y, hy⟩ => ho ⟨y, hy⟩, rest, ?_⟩, by canons⟩, hku⟩
  rw [he]
  exact (List.perm_append_singleton _ _).symm.trans (hp.append_right _)

/--
`with_capacity` of `Std/BufferLaws.lean` over the generated `IoBufMut::with_capacity`, for a
capacity below `2 ^ 40`: an empty handle of capacity `n` over a new block, valid with the
others, and nothing of theirs changed.
Premises: the handles `hs` are valid together, and `n < 2 ^ 40` (a descriptor holds the size).
Outcomes: ok only (one new cell holds the block, or none for `n = 0`). No panic, UB, crash or
divergence. From `2 ^ 40` the generated code makes a record and a count cell instead: that case
of the law is open.
-/
theorem with_capacity_desc {w : World} {hs : List Handle} (n : Usize) (hb : Bufs w hs)
    (hn : n.val.toNat < 2 ^ 40) :
    wp (IoBufMut.with_capacity n)
      { ok := fun b w' => Bufs w' (.mut b :: hs) ∧ len b = 0 ∧ cap b = n.val.toNat
          ∧ n.val.toNat < 2 ^ 63 ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
        panic := ¬ n.val.toNat < 2 ^ 63 } w := by
  by_cases h0 : n.val.toNat = 0
  · rw [wp_with_capacity_zero h0]
    have := default_mut hb
    rw [wp_default_mut] at this
    obtain ⟨hB, hl, hc, hk, hu⟩ := this
    exact ⟨hB, hl, by rw [hc, h0], by omega, hk, hu⟩
  · rw [wp_with_capacity_desc (by omega) hn]
    obtain ⟨hB, hk, hu⟩ := bufs_newDesc (len := 0) (cap := n) (z := false) hb (by omega) hn rfl
      (Nat.zero_le _) rfl
    exact ⟨hB, rfl, rfl, by omega, hk, hu⟩

/--
`zeroed` of `Std/BufferLawsOps.lean` over the generated `IoBufMut::zeroed`, for a length below
`2 ^ 40`: `n` readable zero bytes and capacity `n` over a new zeroed block, valid with the
others, and nothing of theirs changed.
Premises: the handles `hs` are valid together, and `n < 2 ^ 40`.
Outcomes: ok only. No panic, UB, crash or divergence. From `2 ^ 40` the generated code makes a
record and a count cell instead: that case of the law is open.
-/
theorem zeroed_desc {w : World} {hs : List Handle} (n : Usize) (hb : Bufs w hs)
    (hn : n.val.toNat < 2 ^ 40) :
    wp (IoBufMut.zeroed n)
      { ok := fun b w' => Bufs w' (.mut b :: hs) ∧ len b = n.val.toNat ∧ cap b = n.val.toNat
          ∧ view w' (.mut b) = some (Array.replicate n.val.toNat 0) ∧ n.val.toNat < 2 ^ 63
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
        panic := ¬ n.val.toNat < 2 ^ 63 } w := by
  by_cases h0 : n.val.toNat = 0
  · rw [wp_zeroed_zero h0]
    have := default_mut hb
    rw [wp_default_mut] at this
    obtain ⟨hB, hl, hc, hk, hu⟩ := this
    refine ⟨hB, by rw [hl, h0], by rw [hc, h0], ?_, by omega, hk, hu⟩
    rw [h0]
    rfl
  · rw [wp_zeroed_desc (by omega) hn]
    have hx := allocOf_allocW w ⟨n.val.toNat, 1⟩ true
    have hbz := bytesAt_newBlock (u := allocW w ⟨n.val.toNat, 1⟩ true) hx
    obtain ⟨hB, hk, hu⟩ := bufs_newDesc (len := n) (cap := n) (z := true) hb (by omega) hn rfl
      (Nat.le_refl _) (by unfold allocP; rw [hbz]; rfl)
    refine ⟨hB, rfl, rfl, ?_, by omega, hk, hu⟩
    simp only [view]
    show (bytesAt _ (allocP w ⟨n.val.toNat, 1⟩) n.val.toNat).map List.toArray = _
    unfold allocP
    rw [hbz]
    simp

end Commonware.LawProof
