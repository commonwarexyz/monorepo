import Commonware.LawProof.IntoBytesStatic
import Commonware.LawProof.PromoteOwner
import Commonware.LawProof.BytesClone

/-!
# `From<IoBuf> for Bytes` on the owner path

Under a descriptor word, or a record word whose record keeps a native block, the generated code
moves the `IoBuf` into a `BytesOwner` (`ManuallyDrop`, no drop) and returns
`Bytes::from_owner` of it: a new count cell at 1, and the view the owner's `as_ref` reads.

```text
 before   held  (i, buf p n c)          c holds word (descriptor d, or record r)
 after    held  (i, bytes <p, n, owner ownerTag (enc (word, p, n)) N>)
          cell N new, holds 1           the share's count
 word     descriptor: the block a of p moves from the IoBuf's claim to the share's claim
          record r: its token moves from the IoBuf's word to the share's owner word
```

Every list of `Inv` keeps its members but for the new count cell, which no list names before
(`inv_ownerSwap`). The owner cell `c` of the `IoBuf` stays in the world and leaves the lists.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The `from_owner` share that `Owner::into_bytes(p, len)` makes of `word` over count cell `N`. -/
def ownerB (word p : Ptr) (len : Usize) (N : Nat) : RawBytes.Bytes :=
  ⟨p, len.val.toNat, .owner ownerTag (Cell.enc (BytesOwner.mk ⟨word⟩ p len)) ⟨N⟩⟩

/-- The world after `Bytes::from_owner`: one new count cell at 1. -/
def ownerW (w : World) : World := w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩

theorem D_owner_ownerB (word p : Ptr) (len : Usize) :
    D.owner ownerTag (Cell.enc (BytesOwner.mk ⟨word⟩ p len)) = some ⟨word, p, len.val.toNat⟩ := by
  simp [D, Cell.dec_enc]

/-- `Owner::into_bytes` of a view whose bytes are written. Ok only. -/
theorem wp_into_bytes_owner {w : World} {word p : Ptr} {len : Usize} {bs : List U8}
    (hb : bytesAt w p len.val.toNat = some bs) (hnull : p.isNull = false)
    (hn : len.val.toNat ≤ isizeMax) (Q : Post RawBytes.Bytes) :
    wp (Owner.into_bytes ⟨word⟩ p len) Q w =
      Q.ok (ownerB word p len w.cells.length) (ownerW w) := by
  have hE : Ext w (ownerW w) := ⟨[_], rfl⟩
  have hb' : bytesAt (ownerW w) p len.val.toNat = some bs := hE.bytesAt hb
  unfold Owner.into_bytes Bytes.fromOwner BytesOwner.as_ref_at fromRawPartsAt Atomic.new
  simp only [wp_bind, Post.bind_ok, wp_newCell, pure_bind, bind_assoc, M.unwinding_bind,
    M.unwinding_pure]
  -- `as_ref` returns, so the drop on its unwind edge does not run.
  have hne : (fromRawParts p len.val.toNat).result (ownerW w) ≠ .panic := fun e => by
    have h := wp_fromRawParts_of_bytesAt hb' (fun _ => hnull) hn { ok := fun _ _ => True }
    rw [wp_def, e] at h
    simp [Post.holds] at h
  show wp (M.unwinding _ (fromRawParts p len.val.toNat)) _ (ownerW w) = _
  rw [wp_def, M.result_unwinding _ _ _ hne, ← wp_def]
  rw [wp_fromRawParts_of_bytesAt hb' (fun _ => hnull) hn]
  simp only [Post.bind_ok, wp_pure]
  rfl

/-! ## The lists of `Inv` with the share in place of the `IoBuf` -/

section Swap

variable {u : World} {l : List H} {p : Ptr} {oc : Atomic Ptr} {word : Ptr} {len : Usize} {N : Nat}

theorem allBytes_ownerB :
    allBytes D u (.bytes (ownerB word p len N) :: l) = ownerB word p len N :: allBytes D u l := by
  rw [allBytes_eq, allBytes_eq, innerBytes_eq, innerBytes_eq]
  rfl

/-- A share whose count cell no count of the list names is new among its shares. -/
theorem ownerShares_ownerB (hfr : N ∉ (countCells D u l).map (·.1)) :
    ownerShares D u (.bytes (ownerB word p len N) :: l) = (N, word) :: ownerShares D u l := by
  unfold ownerShares
  rw [allBytes_ownerB, List.filterMap_cons]
  simp only [ownerB, D_owner_ownerB, Option.map_some]
  apply dedup_cons_fresh
  intro hm
  obtain ⟨b, hb, hbe⟩ := List.mem_filterMap.mp hm
  obtain ⟨bp, bl, bk⟩ := b
  cases bk with
  | static => cases hbe
  | heap _ _ _ => cases hbe
  | owner tag v cnt =>
    simp only [Option.map_eq_some_iff] at hbe
    obtain ⟨o, -, he⟩ := hbe
    have hcN : cnt.id = N := (Prod.mk.inj he).1
    exact hfr (hcN ▸ mem_countCells_bytes hb rfl)

theorem ownerViews_ownerB (hfr : N ∉ (countCells D u l).map (·.1)) :
    ownerViews D u (.bytes (ownerB word p len N) :: l) =
      (N, ⟨word, p, len.val.toNat⟩) :: ownerViews D u l := by
  unfold ownerViews
  rw [allBytes_ownerB, List.filterMap_cons]
  simp only [ownerB, D_owner_ownerB, Option.map_some]
  apply dedup_cons_fresh
  intro hm
  obtain ⟨b, hb, hbe⟩ := List.mem_filterMap.mp hm
  obtain ⟨bp, bl, bk⟩ := b
  cases bk with
  | static => cases hbe
  | heap _ _ _ => cases hbe
  | owner tag v cnt =>
    simp only [Option.map_eq_some_iff] at hbe
    obtain ⟨o, -, he⟩ := hbe
    have hcN : cnt.id = N := (Prod.mk.inj he).1
    exact hfr (hcN ▸ mem_countCells_bytes hb rfl)

variable (hxw : cellAs (T := Ptr) u oc.id = some word)
  (hxi : innerOf D u (.buf p len.val.toNat oc) = none)
  (hfr : N ∉ (countCells D u l).map (·.1))
include hxw hxi hfr

theorem words_ownerB :
    ((.bytes (ownerB word p len N) :: l).filterMap (wordOf u) ++
        (ownerShares D u (.bytes (ownerB word p len N) :: l)).map (·.2)).Perm
      ((H.buf p len.val.toNat oc :: l).filterMap (wordOf u) ++
        (ownerShares D u (H.buf p len.val.toNat oc :: l)).map (·.2)) := by
  rw [ownerShares_ownerB hfr, ownerShares_cons rfl hxi]
  have h1 : (H.bytes (ownerB word p len N) :: l).filterMap (wordOf u) = l.filterMap (wordOf u) :=
    rfl
  have hx : wordOf u (H.buf p len.val.toNat oc) = some word := hxw
  have h2 : (H.buf p len.val.toNat oc :: l).filterMap (wordOf u) =
      word :: l.filterMap (wordOf u) := by
    simp only [List.filterMap_cons, hx]
  rw [h1, h2, List.map_cons]
  exact List.perm_middle

theorem records_ownerB :
    (records D u (.bytes (ownerB word p len N) :: l)).Perm
      (records D u (H.buf p len.val.toNat oc :: l)) := by
  unfold records
  exact dedup_perm_of_mem fun e => ((words_ownerB hxw hxi hfr).filterMap _).mem_iff

theorem tokens_ownerB (r : Nat) :
    tokens D u (.bytes (ownerB word p len N) :: l) r =
      tokens D u (H.buf p len.val.toNat oc :: l) r := by
  unfold tokens
  rw [ownerShares_ownerB hfr, ownerShares_cons rfl hxi]
  have hx : wordOf u (H.buf p len.val.toNat oc) = some word := hxw
  have hzf : (recordId (wordOf u (H.bytes (ownerB word p len N))) == some r) = false := rfl
  have hxt : (recordId (wordOf u (H.buf p len.val.toNat oc)) == some r) =
      (recordId (some word) == some r) := by rw [hx]
  simp only [List.filter_cons, hzf, hxt, Bool.false_eq_true, ↓reduceIte]
  cases (recordId (some word) == some r) <;> simp <;> omega

theorem countCells_ownerB (k : Nat × (Nat ⊕ Kind)) :
    k ∈ countCells D u (.bytes (ownerB word p len N) :: l) ↔
      k = (N, .inr (ownerB word p len N).kind) ∨
        k ∈ countCells D u (H.buf p len.val.toNat oc :: l) := by
  have hr := fun e =>
    (records_ownerB (l := l) (p := p) (len := len) (N := N) hxw hxi hfr).mem_iff (a := e)
  unfold countCells
  rw [allBytes_ownerB, allBytes_cons rfl hxi, List.filterMap_cons]
  simp only [ownerB, Kind.count?, Option.map_some, List.mem_append, List.mem_map, List.mem_cons]
  constructor
  · rintro (⟨e, he, rfl⟩ | hk | hk)
    · exact .inr (.inl ⟨e, (hr e).mp he, rfl⟩)
    · exact .inl hk
    · exact .inr (.inr hk)
  · rintro (hk | ⟨e, he, rfl⟩ | hk)
    · exact .inr (.inl hk)
    · exact .inl ⟨e, (hr e).mpr he, rfl⟩
    · exact .inr (.inr hk)

theorem countsOk_ownerB (hco : countsOk D u (H.buf p len.val.toNat oc :: l) = true) :
    countsOk D u (.bytes (ownerB word p len N) :: l) = true := by
  have ht : tokens D u (.bytes (ownerB word p len N) :: l) =
      tokens D u (H.buf p len.val.toNat oc :: l) := funext (tokens_ownerB hxw hxi hfr)
  unfold countsOk at hco ⊢
  rw [ht]
  rw [List.all_eq_true] at hco ⊢
  intro w0 hw0
  exact hco w0 ((words_ownerB hxw hxi hfr).subset hw0)

omit hxw in
theorem sharesOk_ownerB (hN : countAt u ⟨N⟩ = some 1)
    (hsh : sharesOk D u (H.buf p len.val.toNat oc :: l) = true) :
    sharesOk D u (.bytes (ownerB word p len N) :: l) = true := by
  unfold sharesOk at hsh ⊢
  dsimp only at hsh ⊢
  rw [allBytes_cons rfl hxi] at hsh
  rw [allBytes_ownerB]
  have hno : ∀ b ∈ allBytes D u l, ∀ c, b.kind.count? = some c → c.id ≠ N := fun b hb c hc e =>
    hfr (e ▸ mem_countCells_bytes hb hc)
  rw [List.all_eq_true] at hsh ⊢
  intro b hb
  rcases List.mem_cons.mp hb with rfl | hb
  · show (countAt u ⟨N⟩ == some ((ownerB word p len N :: allBytes D u l).filter
      fun b' => b'.kind.count?.map (·.id) == some N).length) = true
    rw [List.filter_cons]
    have hf0 : ((allBytes D u l).filter fun b' => b'.kind.count?.map (·.id) == some N) = [] := by
      rw [List.filter_eq_nil_iff]
      intro b' hb' hm
      cases hc : b'.kind.count? with
      | none => rw [hc] at hm; cases hm
      | some c =>
        rw [hc] at hm
        simp only [Option.map_some, beq_iff_eq, Option.some.injEq] at hm
        exact hno b' hb' c hc hm
    have hz : ((ownerB word p len N).kind.count?.map (·.id) == some N) = true := by
      simp [ownerB, Kind.count?]
    simp only [hz, ↓reduceIte, hf0, List.length_cons, List.length_nil, hN]
    rfl
  · have h0 := hsh b hb
    revert h0
    cases hc : b.kind.count? with
    | none => intro _; rfl
    | some c' =>
      intro h0
      have hne : c'.id ≠ N := hno b hb c' hc
      have hz : ((ownerB word p len N).kind.count?.map (·.id) == some c'.id) = false := by
        simp [ownerB, Kind.count?, Ne.symm hne]
      simp only [List.filter_cons, hz, Bool.false_eq_true, ↓reduceIte]
      exact h0

end Swap

/-- The views a `from_owner` share over the view of an `IoBuf` reaches: that view's allocation. -/
theorem viewAllocs_ownerB {u : World} {p : Ptr} {oc : Atomic Ptr} {word : Ptr} {len : Usize}
    {N : Nat} (hxi : innerOf D u (.buf p len.val.toNat oc) = none) (a : Nat) :
    a ∈ viewAllocs D u (.bytes (ownerB word p len N)) ↔
      a ∈ viewAllocs D u (.buf p len.val.toNat oc) := by
  have hz : viewAllocs D u (.bytes (ownerB word p len N)) =
      (allocId p).toList ++ ((allocId p).toList ++ (allocId p).toList) := by
    have hv : viewAlloc (.bytes (ownerB word p len N)) = allocId p := by
      unfold ownerB; cases p <;> rfl
    have ha : allBytes D u [.bytes (ownerB word p len N)] = [ownerB word p len N] := rfl
    unfold viewAllocs
    rw [hv, ha]
    simp [ownerB, D_owner_ownerB]
  have hx : viewAllocs D u (.buf p len.val.toNat oc) = (allocId p).toList := by
    have hv : viewAlloc (.buf p len.val.toNat oc) = allocId p := by cases p <;> rfl
    have h0 : allBytes D u [] = [] := rfl
    unfold viewAllocs
    rw [hv, allBytes_cons (l := []) rfl hxi, h0]
    simp
  rw [hz, hx]
  simp

/-- `disjoint` after the head is replaced by a handle that owns no block alone and reaches the
views of the old head. -/
theorem disjoint_swap_mem {D' : Decoders} {v : World} {l : List H} {x z : H}
    (hd : disjoint D' v (x :: l) = true)
    (hview : ∀ a, a ∈ viewAllocs D' v z → a ∈ viewAllocs D' v x)
    (hsole : soleAlloc v z = none) :
    disjoint D' v (z :: l) = true := by
  apply disjoint_of_pairs
  intro i j hi hj ei ej hij a ha
  have hx0 : (x :: l)[0]? = some x := rfl
  cases i with
  | zero =>
    simp only [List.getElem?_cons_zero, Option.some.injEq] at ei
    subst ei
    rw [hsole] at ha
    cases ha
  | succ i =>
    have ei' : (x :: l)[i + 1]? = some hi := by simpa using ei
    cases j with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at ej
      subst ej
      exact fun hm => disjoint_pair hd ei' hx0 hij ha (hview a hm)
    | succ j => exact disjoint_pair hd ei' (by simpa using ej) hij ha

/-! ## `Separate` and `Inv` after the swap -/

section SwapSep

variable {u : World} {l : List H} {p : Ptr} {oc : Atomic Ptr} {word : Ptr} {len : Usize} {N : Nat}

/-- The blocks after the swap are those before, up to order: a descriptor's block moves from
the `IoBuf`'s claim to the share's claim. -/
theorem blocks_ownerB (hxw : cellAs (T := Ptr) u oc.id = some word)
    (hxi : innerOf D u (.buf p len.val.toNat oc) = none)
    (hfr : N ∉ (countCells D u l).map (·.1)) :
    ((claims D u (.bytes (ownerB word p len N) :: l)).map (·.2)).Perm
      ((claims D u (H.buf p len.val.toNat oc :: l)).map (·.2)) := by
  rw [claims_blocks, claims_blocks, ownerViews_ownerB hfr, ownerViews_cons rfl hxi,
    allBytes_ownerB, allBytes_cons rfl hxi]
  have hdz : descBlock u (H.bytes (ownerB word p len N)) = none := rfl
  have hdx : descBlock u (H.buf p len.val.toNat oc) =
      if isDesc (some word) then allocId p else none := by
    unfold descBlock
    rw [show wordOf u (H.buf p len.val.toNat oc) = some word from hxw]
    cases p <;> rfl
  simp only [List.filterMap_cons, hdz, hdx]
  simp only [ownerB]
  refine List.Perm.append (List.Perm.append ?_ (List.Perm.filterMap _ (records_ownerB hxw hxi hfr)))
    (List.Perm.refl _)
  cases isDesc (some word) <;> cases allocId p <;> simp [List.perm_middle]

/-- `Separate` after the `IoBuf` at the head becomes the share: the blocks are the same up to
order, the counts gain the share's count cell `N`, below which every cell the lists name lies. -/
theorem separate_ownerSwap (hs : Separate D u (H.buf p len.val.toNat oc :: l) = true)
    (hbl : ((claims D u (.bytes (ownerB word p len N) :: l)).map (·.2)).Perm
      ((claims D u (H.buf p len.val.toNat oc :: l)).map (·.2)))
    (hcc : ∀ k, k ∈ countCells D u (.bytes (ownerB word p len N) :: l) ↔
      k = (N, .inr (ownerB word p len N).kind) ∨ k ∈ countCells D u (H.buf p len.val.toNat oc :: l))
    (hre : ∀ e, e ∈ records D u (.bytes (ownerB word p len N) :: l) ↔
      e ∈ records D u (H.buf p len.val.toNat oc :: l))
    (hvz : (H.bytes (ownerB word p len N) :: l).filterMap viewAlloc =
      (H.buf p len.val.toNat oc :: l).filterMap viewAlloc)
    (hB : ∀ c ∈ (claims D u (H.buf p len.val.toNat oc :: l)).map (·.2), c < N)
    (hO : ∀ c ∈ ownerCells l, c < N)
    (hC : ∀ c ∈ (countCells D u (H.buf p len.val.toNat oc :: l)).map (·.1), c < N)
    (hA : ∀ c ∈ arcCells l, c < N) (hW : ∀ c, H.own c ∈ l → c < N)
    (hV : ∀ c ∈ (H.buf p len.val.toNat oc :: l).filterMap viewAlloc, c < N)
    (hR : ∀ c ∈ (records D u (H.buf p len.val.toNat oc :: l)).map (·.1), c < N) :
    Separate D u (.bytes (ownerB word p len N) :: l) = true := by
  have hoz : ownerCells (H.bytes (ownerB word p len N) :: l) = ownerCells l := rfl
  have hox : ownerCells (H.buf p len.val.toNat oc :: l) = oc.id :: ownerCells l := rfl
  have haz : arcCells (H.bytes (ownerB word p len N) :: l) = arcCells l := rfl
  have hax : arcCells (H.buf p len.val.toNat oc :: l) = arcCells l := rfl
  rw [separate_eq] at hs ⊢
  have hsoz : sepOwned (H.bytes (ownerB word p len N) :: l) = sepOwned l := rfl
  have hsox : sepOwned (H.buf p len.val.toNat oc :: l) = sepOwned l := rfl
  have hatZ : ∀ c ∈ sepAtomics D u (H.bytes (ownerB word p len N) :: l),
      c = N ∨ c ∈ sepAtomics D u (H.buf p len.val.toNat oc :: l) := by
    intro c hc
    unfold sepAtomics at hc ⊢
    rw [hoz, haz] at hc
    rw [hox, hax]
    simp only [List.mem_append, mem_dedup, List.mem_map, List.mem_cons] at hc ⊢
    rcases hc with (hc | ⟨k, hk, rfl⟩) | hc
    · exact .inr (.inl (.inl (.inr hc)))
    · rcases (hcc k).mp hk with rfl | hk
      · exact .inl rfl
      · exact .inr (.inl (.inr ⟨k, hk, rfl⟩))
    · exact .inr (.inr hc)
  have hal : ∀ c, c ∈ sepAllocs D u (H.bytes (ownerB word p len N) :: l) ↔
      c ∈ sepAllocs D u (H.buf p len.val.toNat oc :: l) := by
    intro c
    unfold sepAllocs
    simp only [List.mem_append, hbl.mem_iff, hvz, List.mem_map, hre]
  have hNal : N ∉ sepAllocs D u (H.buf p len.val.toNat oc :: l) := by
    unfold sepAllocs
    simp only [List.mem_append, not_or]
    exact ⟨⟨fun h => Nat.lt_irrefl _ (hB _ h), fun h => Nat.lt_irrefl _ (hV _ h)⟩,
      fun h => Nat.lt_irrefl _ (hR _ h)⟩
  obtain ⟨h15, h6⟩ := (Bool.and_eq_true _ _).mp hs
  obtain ⟨h14, h5⟩ := (Bool.and_eq_true _ _).mp h15
  obtain ⟨h13, h4⟩ := (Bool.and_eq_true _ _).mp h14
  obtain ⟨h12, h3⟩ := (Bool.and_eq_true _ _).mp h13
  obtain ⟨h1, h2⟩ := (Bool.and_eq_true _ _).mp h12
  rw [List.all_eq_true] at h2 h4 h6
  refine (Bool.and_eq_true _ _).mpr ⟨(Bool.and_eq_true _ _).mpr ⟨(Bool.and_eq_true _ _).mpr
    ⟨(Bool.and_eq_true _ _).mpr ⟨(Bool.and_eq_true _ _).mpr ⟨?_, ?_⟩, ?_⟩, ?_⟩,
    by rw [hsoz]; rw [hsox] at h5; exact h5⟩, ?_⟩
  · exact allDistinct_of_nodup (hbl.nodup_iff.mpr (allDistinct_nodup h1))
  · rw [List.all_eq_true]
    intro k hk
    rw [List.all_eq_true]
    intro k' hk'
    rcases (hcc k).mp hk with rfl | hk <;> rcases (hcc k').mp hk' with rfl | hk'
    · simp
    · have := hC _ (List.mem_map_of_mem hk')
      simp only [bne_iff_ne, ne_eq, Bool.or_eq_true]
      exact .inl (by omega)
    · have := hC _ (List.mem_map_of_mem hk)
      simp only [bne_iff_ne, ne_eq, Bool.or_eq_true]
      exact .inl (by omega)
    · have h2k := h2 k hk
      rw [List.all_eq_true] at h2k
      exact h2k k' hk'
  · have hn := allDistinct_nodup h3
    unfold sepAtomics at hn ⊢
    rw [hox, hax] at hn
    rw [hoz, haz]
    obtain ⟨hn12, hn3, hd3⟩ := List.nodup_append.mp hn
    obtain ⟨hn1, -, hd12⟩ := List.nodup_append.mp hn12
    apply allDistinct_of_nodup
    refine List.nodup_append.mpr ⟨List.nodup_append.mpr ⟨(List.nodup_cons.mp hn1).2,
      dedup_nodup _, ?_⟩, dedup_nodup _, ?_⟩
    · intro a ha b hb hab
      subst hab
      rw [mem_dedup] at hb
      obtain ⟨k, hk, hka⟩ := List.mem_map.mp hb
      rcases (hcc k).mp hk with rfl | hk
      · have := hO a ha
        dsimp only at hka
        omega
      · exact hd12 a (List.mem_cons_of_mem _ ha) a (mem_dedup.mpr (List.mem_map.mpr ⟨k, hk, hka⟩))
          rfl
    · intro a ha b hb hab
      subst hab
      rcases List.mem_append.mp ha with ha | ha
      · exact hd3 a (List.mem_append_left _ (List.mem_cons_of_mem _ ha)) a hb rfl
      · rw [mem_dedup] at ha
        obtain ⟨k, hk, hka⟩ := List.mem_map.mp ha
        rcases (hcc k).mp hk with rfl | hk
        · have := hA a (mem_dedup.mp hb)
          dsimp only at hka
          omega
        · exact hd3 a (List.mem_append_right _ (mem_dedup.mpr (List.mem_map.mpr ⟨k, hk, hka⟩))) a
            hb rfl
  · rw [List.all_eq_true]
    intro c hc
    refine not_contains_of_not_mem fun hm => ?_
    have hm' := (hal c).mp hm
    rcases hatZ c hc with rfl | hcX
    · exact hNal hm'
    · exact not_mem_of_not_contains (h4 c hcX) hm'
  · rw [List.all_eq_true]
    intro c hc
    rw [hsoz] at hc
    have hcN : c < N := by
      unfold sepOwned at hc
      obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
      cases y with
      | own c' => cases hyc; exact hW _ hy
      | _ => cases hyc
    have h60 := not_mem_of_not_contains (h6 c (by rw [hsox]; exact hc))
    refine not_contains_of_not_mem fun hm => h60 ?_
    rcases List.mem_append.mp hm with hm | hm
    · rcases List.mem_append.mp hm with hm | hm
      · exact List.mem_append_left _ (List.mem_append_left _ (hbl.mem_iff.mp hm))
      · rcases hatZ c hm with rfl | hm
        · omega
        · exact List.mem_append_left _ (List.mem_append_right _ hm)
    · exact List.mem_append_right _ ((hal c).mp hm)

end SwapSep

/-- The counts of a list are counts of the list with an `IoBuf` added that keeps no `Bytes`. -/
theorem countCells_sub_buf {u : World} {l : List H} {p : Ptr} {n : Nat} {oc : Atomic Ptr}
    {word : Ptr} (hxw : cellAs (T := Ptr) u oc.id = some word)
    (hxi : innerOf D u (.buf p n oc) = none) {k : Nat × (Nat ⊕ Kind)}
    (hk : k ∈ countCells D u l) : k ∈ countCells D u (H.buf p n oc :: l) := by
  have hx : wordOf u (H.buf p n oc) = some word := hxw
  unfold countCells at hk ⊢
  rw [allBytes_cons rfl hxi]
  rcases List.mem_append.mp hk with hk | hk
  · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hk
    refine List.mem_append_left _ (List.mem_map.mpr ⟨e, ?_, rfl⟩)
    unfold records at he ⊢
    rw [mem_dedup] at he ⊢
    obtain ⟨w0, hw0, he0⟩ := List.mem_filterMap.mp he
    refine List.mem_filterMap.mpr ⟨w0, ?_, he0⟩
    rw [ownerShares_cons rfl hxi]
    rcases List.mem_append.mp hw0 with h | h
    · refine List.mem_append_left _ ?_
      simp only [List.filterMap_cons, hx]
      exact List.mem_cons_of_mem _ h
    · exact List.mem_append_right _ h
  · exact List.mem_append_right _ hk

/-- (S) `Inv` after the `IoBuf` at the head, whose word is a descriptor or a record that keeps
a native block, becomes the `from_owner` share of that word over count cell `N`, which counts 1.
Every cell that the lists of `Inv` name lies below `N`. -/
theorem inv_ownerSwap {u : World} {l : List H} {p : Ptr} {oc : Atomic Ptr} {word : Ptr}
    {len : Usize} {N : Nat}
    (hinv : Rep.Inv D u (H.buf p len.val.toNat oc :: l) = true)
    (hxw : cellAs (T := Ptr) u oc.id = some word)
    (hxi : innerOf D u (.buf p len.val.toNat oc) = none)
    (hcore : repBufCore D u p len.val.toNat word = true) (hn0 : len.val.toNat ≠ 0)
    (hN : countAt u ⟨N⟩ = some 1)
    (hO : ∀ c ∈ ownerCells l, c < N)
    (hC : ∀ c ∈ (countCells D u (H.buf p len.val.toNat oc :: l)).map (·.1), c < N)
    (hA : ∀ c ∈ arcCells l, c < N) (hW : ∀ c, H.own c ∈ l → c < N)
    (hB : ∀ c ∈ (claims D u (H.buf p len.val.toNat oc :: l)).map (·.2), c < N)
    (hV : ∀ c ∈ (H.buf p len.val.toNat oc :: l).filterMap viewAlloc, c < N)
    (hR : ∀ c ∈ (records D u (H.buf p len.val.toNat oc :: l)).map (·.1), c < N) :
    Rep.Inv D u (.bytes (ownerB word p len N) :: l) = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hx : wordOf u (H.buf p len.val.toNat oc) = some word := hxw
  have hsubC : ∀ k ∈ countCells D u l, k ∈ countCells D u (H.buf p len.val.toNat oc :: l) :=
    fun k hk => countCells_sub_buf hxw hxi hk
  have hfr : N ∉ (countCells D u l).map (·.1) := fun hm => by
    obtain ⟨k, hk, he⟩ := List.mem_map.mp hm
    have := hC _ (List.mem_map.mpr ⟨k, hsubC k hk, he⟩)
    omega
  obtain ⟨hf, hbs, hpv⟩ := repBufCore_fits hcore
  obtain ⟨a, b, s, o, rfl, -, -, -⟩ := hf.resolve_right fun h => hn0 h.1
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, countsOk_ownerB hxw hxi hfr hco⟩, sharesOk_ownerB hxi hfr hN hsh⟩,
    disjoint_swap_mem hdis (fun c hc => (viewAllocs_ownerB hxi c).mp hc) rfl⟩,
    separate_ownerSwap hsep (blocks_ownerB hxw hxi hfr) (countCells_ownerB hxw hxi hfr)
      (fun e => (records_ownerB hxw hxi hfr).mem_iff) rfl hB hO hC hA hW hV hR⟩
  rcases List.mem_cons.mp hy with rfl | hy
  · show repBytes D u (ownerB word (.into a b s o) len N) = true
    unfold repBytes
    simp [ownerB, D_owner_ownerB, hN, hcore, hbs, hpv, within, shareCountOk, isizeMax]
  · exact hreps y (List.mem_cons_of_mem _ hy)

/-! ## The counting layer after the swap -/

/-- The new cell of `Bytes::from_owner` holds a count: no record reads differently. -/
theorem recordAt_ownerW (D' : Decoders) (w : World) :
    Rep.recordAt D' (cellsOf (ownerW w)) = Rep.recordAt D' (cellsOf w) :=
  recordAt_snocBytes rfl fun x hx => by
    rw [alloc_dec_enc_usize] at hx
    cases hx

theorem countAt_ownerW (w : World) : countAt (ownerW w) ⟨w.cells.length⟩ = some 1 := by
  unfold countAt cellAs ownerW World.addCell
  simp [Cell.dec_enc]

/-- (S) The counting layer after the held `IoBuf` of task `i`, whose word is a descriptor or a
record that keeps a native block, becomes the `from_owner` share of that word over the new
count cell. -/
theorem live_ownerSwap {w : World} {g : Ghost} {held : List (Nat × H)} {i : Nat} {p : Ptr}
    {oc : Atomic Ptr} {word : Ptr} {len : Usize}
    (hl : Live D (w, g)) (hg : g.held = (i, .buf p len.val.toNat oc) :: held)
    (hxw : cellAs (T := Ptr) w oc.id = some word)
    (hnat : ∀ r rv, recordAt D w word = some (r, rv) → ∃ base lay, rv.storage = .native base lay)
    (hcore : repBufCore D (lessOf w g) p len.val.toNat word = true) (hn0 : len.val.toNat ≠ 0) :
    Live D (ownerW w, ⟨(i, .bytes (ownerB word p len w.cells.length)) :: held, g.over⟩) := by
  have hE : Ext (cellsOf w) (cellsOf (ownerW w)) := ⟨[_], rfl⟩
  have hrec := recordAt_ownerW D w
  have hov : ∀ e ∈ g.over, overCell D (cellsOf (ownerW w)) e.2 = overCell D (cellsOf w) e.2 :=
    fun e _ => by
      rcases e with ⟨j, y⟩
      cases y with
      | token word =>
        show (Rep.recordAt D (cellsOf (ownerW w)) word).map (·.2.refs.id) =
          (Rep.recordAt D (cellsOf w) word).map (·.2.refs.id)
        rw [hrec]
      | _ => rfl
  have hsort : ∀ e ∈ g.over, overSort D (cellsOf (ownerW w)) e.2 = overSort D (cellsOf w) e.2 :=
    fun e he => overSort_eq_of_overCell (hov e he)
  have hl1 := live_ext hl hE hov
  obtain ⟨hinv0, harc0, hok⟩ := hl
  obtain ⟨hinv1, harc1, -⟩ := hl1
  have hEl : Ext (lessOf w g) (lessOf (ownerW w) g) := hE.cellsLess fun e he => .inl (hov e he)
  have hlen : (lessOf w g).cells.length = w.cells.length := lessOf_length w g
  have hh : g.handles = H.buf p len.val.toNat oc :: held.map (·.2) := by simp [Ghost.handles, hg]
  have hap0 := ((Bool.and_eq_true _ _).mp harc0).2
  have hfreeN : ∀ x ∈ overClaimsOf D (cellsOf (ownerW w)) g.over, x.1 ≠ w.cells.length :=
    overFree_ext (g := g) hap0 rfl (fun c hc => by unfold allocOf Rep.cellAs; rw [hE.cell_lt hc])
      hE.length (Nat.le_refl _)
  -- The facts of the head at the lowered world after the new cell.
  have hxw1 : cellAs (T := Ptr) (lessOf (ownerW w) g) oc.id = some word := by
    unfold lessOf; rw [cellAs_ptr_cellsLess]; exact hE.cellAs hxw
  have hxi_of : ∀ v : World, wordOf v (H.buf p len.val.toNat oc) = some word →
      Rep.recordAt D v word = Rep.recordAt D w word →
        innerOf D v (.buf p len.val.toNat oc) = none :=
    fun v hv hr => by
      unfold innerOf
      rw [hv, Option.bind_some, hr]
      cases hq : Rep.recordAt D w word with
      | none => rfl
      | some q =>
        obtain ⟨r, rv⟩ := q
        obtain ⟨base, lay, hst⟩ := hnat r rv hq
        obtain ⟨refs, st⟩ := rv
        simp only at hst
        subst hst
        rfl
  have hxi1 : innerOf D (lessOf (ownerW w) g) (.buf p len.val.toNat oc) = none :=
    hxi_of _ hxw1 (by unfold lessOf; rw [recordAt_cellsLess, hrec]; rfl)
  have hN : countAt (lessOf (ownerW w) g) ⟨w.cells.length⟩ = some 1 := by
    have h0 : overIn D (cellsOf (ownerW w)) g.over w.cells.length = 0 := by
      unfold overIn
      rw [List.length_eq_zero_iff, List.filter_eq_nil_iff]
      intro e he hm
      simp only [beq_iff_eq] at hm
      obtain ⟨t, ht⟩ := overSort_of_overCell hm
      exact hfreeN _ (mem_overClaimsOf.mpr ⟨e, he, count_mem_overClaims ht⟩) rfl
    unfold lessOf
    rw [countAt_cellsLess, countAt_ownerW, h0]
    rfl
  rw [hh] at hinv0 hinv1
  obtain ⟨hw, hR, hS⟩ := hEl.reads hinv0
  have hne : ∀ {c : Nat}, c < (lessOf w g).cells.length → c < w.cells.length := fun hc => by
    omega
  have hinv' : Rep.Inv D (lessOf (ownerW w) g)
      (.bytes (ownerB word p len w.cells.length) :: held.map (·.2)) = true := by
    refine inv_ownerSwap hinv1 hxw1 hxi1 (hEl.repBufCore hcore) hn0 hN
      (fun c hc => hne (ownerCells_lt hinv0 (List.mem_cons_of_mem _ hc))) ?_
      (fun c hc => by
        have hm : c ∈ arcCells g.handles := by rw [hh]; exact hc
        have := arcCells_lt (u := cellsOf w) harc0 hm
        exact this)
      (fun c hc => hne (owned_lt hinv0 (List.mem_cons_of_mem _ hc))) ?_
      (fun c hc => hne (viewAllocs_lt hinv0 hc)) ?_
    · rw [countCells_loc hw hR hS]; exact fun c hc => hne (countCells_lt hinv0 hc)
    · rw [claims_loc hw hR hS]; exact fun c hc => hne (claims_lt hinv0 hc)
    · rw [records_loc hw hR hS]; exact fun c hc => hne (recordIds_lt hc)
  refine ⟨hinv', ?_, hok⟩
  -- arcsOk: the share is no Arc, and it claims what the IoBuf claimed through its word, or the
  -- new count cell, which no reference past the limit claims.
  change arcsOk D (cellsOf (ownerW w)) g = true at harc1
  have hg0 : g = ⟨(i, .buf p len.val.toNat oc) :: held, g.over⟩ := by
    rcases g with ⟨gh, go⟩
    dsimp only at hg ⊢
    rw [hg]
  rw [hg0] at harc1
  have hap := ((Bool.and_eq_true _ _).mp harc1).2
  have hxw' : cellAs (T := Ptr) (cellsOf (ownerW w)) oc.id = some word := hE.cellAs hxw
  have hbuf : claimsH D (cellsOf (ownerW w)) (.buf p len.val.toNat oc) =
      (oc.id, .own) :: (allocId p).toList.map (·, if isDesc (some word) then .own else .view)
        ++ (recordId (some word)).toList.flatMap (recordClaims D (cellsOf (ownerW w))) := by
    simp only [claimsH, hxw']
  have hold : ∀ x ∈ claimsH D (cellsOf (ownerW w)) (.buf p len.val.toNat oc),
      x ∈ heldClaims D (cellsOf (ownerW w)) (.buf p len.val.toNat oc :: held.map (·.2)) :=
    fun x hx => by rw [heldClaims_cons]; exact List.mem_append_left _ hx
  -- The view's block: held alone by the IoBuf under a descriptor word, a view under a record word.
  have hA : ∀ a ∈ (allocId p).toList, ∀ c : Claim, (isDesc (some word) = false → c = .view) →
      (a, c) ∈ heldClaims D (cellsOf (ownerW w)) (.buf p len.val.toNat oc :: held.map (·.2)) ∨
        OverFree D (cellsOf (ownerW w)) ⟨(i, .buf p len.val.toNat oc) :: held, g.over⟩ a := by
    intro a ha c hc
    cases hd : isDesc (some word)
    · rw [hc hd]
      refine .inl (hold _ ?_)
      rw [hbuf, hd]
      exact List.mem_cons_of_mem _ (List.mem_append_left _ (List.mem_map.mpr ⟨a, ha, rfl⟩))
    · refine .inr (overFree_of_own hap (hold _ ?_))
      rw [hbuf, hd]
      exact List.mem_cons_of_mem _ (List.mem_append_left _ (List.mem_map.mpr ⟨a, ha, rfl⟩))
  refine arcsOk_swap rfl rfl (fun y hy => ?_) harc1
  simp only [claimsH, bytesClaims, ownerB, D_owner_ownerB] at hy
  rcases List.mem_append.mp hy with hy | hy
  · obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hy
    exact hA a ha _ fun _ => rfl
  · rcases List.mem_cons.mp hy with rfl | hy
    · exact .inr hfreeN
    · rcases List.mem_append.mp hy with hy | hy
      · obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hy
        exact hA a ha _ fun hd => by rw [hd]; rfl
      · -- The cells of the record of a record word: the IoBuf claimed them through its word.
        obtain ⟨r, hr, hy⟩ := List.mem_flatMap.mp hy
        refine .inl (hold _ ?_)
        rw [hbuf]
        exact List.mem_cons_of_mem _
          (List.mem_append_right _ (List.mem_flatMap.mpr ⟨r, hr, recordClaims_cell hy⟩))

/-! ## The law on the owner path -/

/--
`into_bytes_view` on the owner path: an `IoBuf` with readable bytes whose word is a descriptor or
a record that keeps a native block becomes a `from_owner` share of the same view and word, over a
new count cell at 1, valid with the others, which keep every cell. The share reaches the view's
block, the record of the word and the new count cell.
Premises: the handle is valid with `hs` and has readable bytes, its owner cell holds `word`,
which names no record with external storage, and the generated code takes the owner path at that
word (`from_bytes_desc_eq`, `from_bytes_record_eq`). Outcomes: ok only. No panic, no UB (the
view is written and at most `isize::MAX` bytes), no crash, no divergence.
-/
theorem into_bytes_view_owner {w : World} {b : IoBuf} {hs : List Handle} {word : Ptr}
    (hb : Bufs w (.buf b :: hs)) (h0 : b.len.val.toNat ≠ 0)
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hnat : ∀ r rv, recordAt D w word = some (r, rv) → ∃ base lay, rv.storage = .native base lay)
    (hpath : ∀ Q, wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) Q w =
      wp (Owner.into_bytes ⟨word⟩ b.ptr b.len) Q w) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) (intoBytesPost w b hs) w := by
  have hb0 := hb
  obtain ⟨⟨i, g, hl, ho, rest, hp⟩, hcn⟩ := hb
  have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
    rep_of_bufsAt ⟨hl, ho, rest, hp⟩ (List.mem_cons_self ..)
  simp only [Handle.h, repH, Option.any_eq_true] at hrep
  obtain ⟨word', hw', hrb⟩ := hrep
  have hww : word' = word := by
    unfold lessOf at hw'
    rw [cellAs_ptr_cellsLess] at hw'
    exact Option.some.inj (hw'.symm.trans hcw)
  subst hww
  have hcore : repBufCore D (lessOf w g) b.ptr b.len.val.toNat word' = true := by
    unfold repBuf at hrb
    simp only [Bool.or_eq_true] at hrb
    rcases hrb with h | h
    · exact h
    · exfalso
      have hr : recordAt D (lessOf w g) word' = recordAt D w word' := by
        unfold lessOf; rw [recordAt_cellsLess]; rfl
      rw [hr] at h
      cases hq : recordAt D w word' with
      | none => rw [hq] at h; cases h
      | some q =>
        obtain ⟨r, rv⟩ := q
        obtain ⟨base, lay, hst⟩ := hnat r rv hq
        obtain ⟨refs, st⟩ := rv
        simp only at hst
        subst hst
        rw [hq] at h
        cases h
  obtain ⟨hf, hbs, -⟩ := repBufCore_fits hcore
  obtain ⟨hnn, hn⟩ := hf.nonnull
  rw [lessOf, bytesAt_cellsLess] at hbs
  obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hbs
  rw [hpath, wp_into_bytes_owner hbs hnn hn]
  have hl' := live_perm hl hp.symm
  have hL := live_ownerSwap (g := ⟨entries i (.buf b :: hs) ++ rest, g.over⟩) hl' rfl hcw hnat
    hcore h0
  have hku := keeps_unmoved_ext (forget hb0) (w' := ownerW w) ⟨[_], rfl⟩
  have hE : Ext w (ownerW w) := ⟨[_], rfl⟩
  refine ⟨⟨⟨i, _, hL, fun ⟨h, hh⟩ => ho ⟨h, hh⟩, rest, List.Perm.refl _⟩, by canons⟩, ?_,
    spared_of_keeps hku.1, hku.2, ?_⟩
  · show (bytesAt (ownerW w) b.ptr b.len.val.toNat).map List.toArray =
      (bytesAt w b.ptr b.len.val.toNat).map List.toArray
    rw [hE.bytesAt hbs, hbs]
  · -- The share reaches the view's block, its new count cell and the record of the word.
    have hcl := closed_of_bufsAt ⟨hl, ho, rest, hp⟩ (List.mem_cons_self ..)
    have hfb : ∀ c, c ∈ (allocId b.ptr).toList ∨
        c ∈ (recordId (some word')).toList.flatMap (recordCells D (ownerW w)) →
        c ∈ foot w [.buf b] := by
      intro c hc
      simp only [foot_cons_eq, foot_nil, List.append_nil, footOf]
      simp only [Handle.h, footH, hcw]
      rcases hc with h | h
      · exact List.mem_append_left _ (List.mem_cons_of_mem _ h)
      · obtain ⟨r, hr, hcr⟩ := List.mem_flatMap.mp h
        have hrid : recordId (some word') = some r := by
          cases hq : recordId (some word') with
          | none => rw [hq] at hr; cases hr
          | some r' => rw [hq] at hr; rw [List.mem_singleton.mp hr]
        obtain ⟨rec, hrec⟩ := Option.isSome_iff_exists.mp
          (hcl r (by rw [hcw]; exact hrid)).1
        have hrc : recordCells D (ownerW w) r = recordCells D w r := by
          unfold recordCells; rw [hE.recordOf hrec, hrec]
        rw [hrc] at hcr
        have hr' : r ∈ (recordId (some word')).toList := by
          rw [hrid]; exact List.mem_singleton_self _
        exact List.mem_append_right _
          (List.mem_flatMap.mpr ⟨r, hr', List.mem_append_left _ hcr⟩)
    intro c hc
    simp only [foot_cons_eq, foot_nil, List.append_nil, footOf] at hc
    simp only [Handle.h, footH, ownerB, bytesCells, D_owner_ownerB, List.mem_append,
      List.mem_cons] at hc
    rcases hc with h | h | h | h
    · exact .inl (hfb c (.inl h))
    · exact .inr (Nat.le_of_eq h.symm)
    · exact .inl (hfb c (.inl h))
    · exact .inl (hfb c (.inr h))

end Commonware.LawProof
