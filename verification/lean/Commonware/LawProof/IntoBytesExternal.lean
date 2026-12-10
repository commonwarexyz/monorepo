import Commonware.LawProof.IntoBytesOwner

/-!
# `From<IoBuf> for Bytes` on the external path

Under a record word whose record keeps an external `Bytes` (`IoBuf::from(Bytes)`), the
generated code slices the kept `Bytes` at the view's offset: one clone of it (`fetch_add` on its
share count, abort past `isize::MAX`), then the `IoBuf` drops.

```text
 IoBuf view          p .. p+n            inside the kept view q .. q+m (same allocation)
 offset              addr p - addr q     no underflow (q <= p), no overflow (the block ends
                                         at or below usize::MAX)
 new Bytes           <p, n, kind of the kept Bytes>: one more holder of its share count
 crash               the abort of the clone: only the share count changed, a cell of the record
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## Views inside views -/

/-- A view inside a view inside a third lies inside the third. -/
theorem within_trans {q r p : Ptr} {m k n : Nat} (h1 : within q m r k = true)
    (h2 : within r k p n = true) (hn : 0 < n) : within q m p n = true := by
  match q, r, p, h1, h2 with
  | .into a b s oq, .into a' b' s' or, .into a'' b'' s'' o, h1, h2 =>
    simp only [within, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h1 h2 ⊢
    obtain ⟨⟨⟨⟨rfl, rfl⟩, rfl⟩, h11⟩, h12⟩ := h1
    obtain ⟨⟨⟨⟨rfl, rfl⟩, rfl⟩, h21⟩, h22⟩ := h2
    exact ⟨⟨⟨⟨rfl, rfl⟩, rfl⟩, by omega⟩, by omega⟩
  | .addr _, .into .., _, h1, _ => simp [within, noProv] at h1
  | _, .addr _, .into .., _, h2 => simp [within, noProv] at h2
  | _, _, .addr _, _, h2 =>
    have h0 : n = 0 := by
      revert h2
      cases r <;> simp only [within, Bool.and_eq_true, beq_iff_eq] <;> intro h2 <;> exact h2.1.1.1.1
    omega

/-- The base of a view with bytes: the allocation's base, and the block ends at or below
`usize::MAX`. -/
def BaseOk (p : Ptr) : Prop := ∀ a bb s o, p = .into a bb s o → bb + s ≤ usizeMax

theorem baseOk_addr (d : Nat) : BaseOk (.addr d) := fun _ _ _ _ h => by cases h

theorem baseOk_of_staticView {w : World} {p : Ptr} {n : Nat} (hs : staticView w p n = true)
    (hp : provOk w p = true) : BaseOk p := by
  intro a bb s o he
  subst he
  simp only [staticView] at hs
  simp only [provOk] at hp
  cases hx : allocOf w a with
  | none => rw [hx] at hs; cases hs
  | some x =>
    rw [hx] at hs hp
    simp only [Option.any_some, decide_eq_true_eq] at hp
    simp only [Bool.and_eq_true, beq_iff_eq] at hs
    obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hl, hw⟩, hh⟩, hb⟩, hsz⟩, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hs
    omega

theorem baseOk_of_nativeView {w : World} {base : Ptr} {l : Layout} {p : Ptr} {n : Nat}
    {e : Option Nat} (h : nativeView w base l p n e = true) : BaseOk p := by
  intro a bb s o he
  subst he
  match base, h with
  | .into a' b' s' 0, h =>
    simp only [nativeView, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨hb, hs⟩, rfl⟩, rfl⟩, rfl⟩, -⟩, -⟩, -⟩ := h
    have := (heapBlock_bounds hb).2
    omega

theorem baseOk_of_repBufCore {D' : Decoders} {w : World} {p : Ptr} {n : Nat} {word : Ptr}
    (h : repBufCore D' w p n word = true) (hn : 0 < n) : BaseOk p := by
  unfold repBufCore at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨hpv, h⟩ := h
  split at h
  · simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at h
    rcases h.2 with h' | h'
    · omega
    · exact baseOk_of_staticView h' hpv
  · rename_i d hd
    split at h
    · rename_i a bb s o
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
      obtain ⟨⟨⟨⟨⟨-, -⟩, hb⟩, hs⟩, -⟩, -⟩ := h
      intro a' bb' s' o' he
      cases he
      have := (heapBlock_bounds hb).2
      dsimp only at this
      omega
    · cases h
  · split at h
    · simp only [Bool.and_eq_true] at h
      exact baseOk_of_nativeView h.2
    · cases h

theorem baseOk_of_repBytes {D' : Decoders} {w : World} {b : Bytes} (h : repBytes D' w b = true)
    (hn : 0 < b.len) : BaseOk b.ptr := by
  obtain ⟨q, m, k⟩ := b
  simp only at hn ⊢
  unfold repBytes at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨hpv, h⟩ := h
  cases k with
  | static =>
    simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at h
    rcases h with h | h
    · omega
    · exact baseOk_of_staticView h hpv
  | heap base l c =>
    simp only [Bool.and_eq_true] at h
    exact baseOk_of_nativeView h.2
  | owner tag v c =>
    simp only [Bool.and_eq_true] at h
    obtain ⟨-, h⟩ := h
    split at h
    · rename_i o ho
      simp only [Bool.and_eq_true] at h
      obtain ⟨⟨hc, hwin⟩, -⟩ := h
      intro a bb s oo he
      subst he
      match o, hc, hwin with
      | ⟨word, .into a' b' s' oq, olen⟩, hc, hwin =>
        simp only [within, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hwin
        obtain ⟨⟨⟨⟨rfl, rfl⟩, rfl⟩, h1⟩, h2⟩ := hwin
        exact baseOk_of_repBufCore hc (show 0 < olen by omega) _ _ _ _ rfl
      | ⟨word, .addr d, olen⟩, hc, hwin =>
        simp [within, noProv] at hwin
    · cases h

/-- A view inside a valid `Bytes`, written and with provenance where it has bytes, is a valid
`Bytes` of the same kind. -/
theorem repBytes_sub {D' : Decoders} {w : World} {ib : Bytes} {p : Ptr} {n : Nat}
    (hr : repBytes D' w ib = true) (hwin : within ib.ptr ib.len p n = true) (hn : 0 < n)
    (hbs : (bytesAt w p n).isSome = true) (hpv : provOk w p = true) :
    repBytes D' w ⟨p, n, ib.kind⟩ = true := by
  obtain ⟨q, m, k⟩ := ib
  simp only at hwin ⊢
  match q, p, hwin with
  | .into a bb s oq, .into a' bb' s' o, hwin =>
    have hw2 := hwin
    simp only [within, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hw2
    obtain ⟨⟨⟨⟨rfl, rfl⟩, rfl⟩, h1⟩, h2⟩ := hw2
    unfold repBytes at hr ⊢
    simp only [Bool.and_eq_true] at hr ⊢
    obtain ⟨-, hr⟩ := hr
    refine ⟨hpv, ?_⟩
    cases k with
    | static =>
      simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hr ⊢
      rcases hr with hr | hr
      · omega
      · right
        simp only [staticView] at hr ⊢
        cases hx : allocOf w a' with
        | none => rw [hx] at hr; cases hr
        | some x =>
          rw [hx] at hr
          simp only [Bool.and_eq_true, decide_eq_true_eq] at hr ⊢
          obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hl, hw⟩, hh⟩, hb⟩, hsz⟩, hon⟩, -⟩, hsi⟩, hb0⟩, hs0⟩, hv⟩, hal⟩, hc⟩ :=
            hr
          exact ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hl, hw⟩, hh⟩, hb⟩, hsz⟩, by omega⟩, hbs⟩, hsi⟩, hb0⟩, hs0⟩, hv⟩, hal⟩,
            hc⟩
    | heap base l c =>
      simp only [Bool.and_eq_true] at hr ⊢
      obtain ⟨hc, hnv⟩ := hr
      refine ⟨hc, ?_⟩
      match base, hnv with
      | .into a'' b'' s'' 0, hnv =>
        simp only [nativeView, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hnv ⊢
        obtain ⟨⟨⟨⟨⟨⟨⟨hb, hs⟩, ha⟩, hbb⟩, hss⟩, hon⟩, -⟩, -⟩ := hnv
        exact ⟨⟨⟨⟨⟨⟨⟨hb, hs⟩, ha⟩, hbb⟩, hss⟩, by omega⟩, trivial⟩, hbs⟩
    | owner tag v c =>
      simp only [Bool.and_eq_true] at hr ⊢
      obtain ⟨hc, hrest⟩ := hr
      refine ⟨hc, ?_⟩
      split at hrest
      · simp only [Bool.and_eq_true] at hrest ⊢
        obtain ⟨⟨hcore, hw1⟩, -⟩ := hrest
        exact ⟨⟨hcore, within_trans hw1 hwin hn⟩, hbs⟩
      · cases hrest
  | .addr _, _, hwin =>
    have h0 : n = 0 := by
      revert hwin
      cases p <;> simp only [within, Bool.and_eq_true, beq_iff_eq] <;> intro h <;> exact h.1.1.1.1
    omega
  | .into .., .addr _, hwin =>
    simp [within, noProv] at hwin

/-! ## A slice of a kept `Bytes` joins the handles -/

section Slice

variable {D' : Decoders} {w w' : World} {l : List H} {b y : Bytes}

/-- A function that reads only the kind of a `Bytes`. -/
def OfKind {β : Type} (f : Bytes → Option β) : Prop := ∀ x x' : Bytes, x.kind = x'.kind → f x = f x'

/-- What a function of the kind reads of the `Bytes` with a new one of the kind of a held one. -/
theorem mem_filterMap_slice {β : Type} (hbA : b ∈ allBytes D' w l) (hk : y.kind = b.kind)
    {f : Bytes → Option β} (hf : OfKind f) (z : β) :
    z ∈ (allBytes D' w (l ++ [.bytes y])).filterMap f ↔ z ∈ (allBytes D' w l).filterMap f := by
  have hp : (allBytes D' w (l ++ [.bytes y])).Perm (y :: allBytes D' w l) := by
    have e := allBytes_named_remove (D' := D') (v := w) (l1 := l) (l2 := []) (bs := y)
    rw [List.append_nil] at e
    exact e
  rw [(hp.filterMap f).mem_iff, List.filterMap_cons]
  cases hfy : f y with
  | none => exact Iff.rfl
  | some z' =>
    constructor
    · intro hz
      rcases List.mem_cons.mp hz with rfl | hz
      · exact List.mem_filterMap.mpr ⟨b, hbA, by rw [← hf y b hk]; exact hfy⟩
      · exact hz
    · exact List.mem_cons_of_mem _

theorem ofKind_ownerShare : OfKind (β := Nat × Ptr) fun
    | ⟨_, _, .owner tag v c⟩ => (D'.owner tag v).map fun o => (c.id, o.word)
    | _ => none := fun x x' h => by
  obtain ⟨_, _, xk⟩ := x
  obtain ⟨_, _, xk'⟩ := x'
  simp only at h
  subst h
  cases xk <;> rfl

theorem ownerShares_slice (hbA : b ∈ allBytes D' w l) (hk : y.kind = b.kind) :
    (ownerShares D' w (l ++ [.bytes y])).Perm (ownerShares D' w l) := by
  unfold ownerShares
  exact dedup_perm_of_mem (mem_filterMap_slice hbA hk ofKind_ownerShare)

theorem ownerViews_slice (hbA : b ∈ allBytes D' w l) (hk : y.kind = b.kind) :
    (ownerViews D' w (l ++ [.bytes y])).Perm (ownerViews D' w l) := by
  unfold ownerViews
  refine dedup_perm_of_mem (mem_filterMap_slice hbA hk fun x x' h => ?_)
  obtain ⟨_, _, xk⟩ := x
  obtain ⟨_, _, xk'⟩ := x'
  simp only at h
  subst h
  cases xk <;> rfl

theorem tokens_slice (hbA : b ∈ allBytes D' w l) (hk : y.kind = b.kind) (r : Nat) :
    tokens D' w (l ++ [.bytes y]) r = tokens D' w l r := by
  unfold tokens
  rw [((ownerShares_slice hbA hk).filter _).length_eq, List.filter_append, List.length_append]
  have hz : (recordId (wordOf w (H.bytes y)) == some r) = false := rfl
  simp [hz]

theorem records_slice (hbA : b ∈ allBytes D' w l) (hk : y.kind = b.kind) :
    (records D' w (l ++ [.bytes y])).Perm (records D' w l) := by
  unfold records
  rw [words_bdup]
  refine dedup_perm_of_mem fun x => ?_
  simp only [List.mem_filterMap, List.mem_append, List.mem_map]
  have hos := fun s => (ownerShares_slice (D' := D') (w := w) hbA hk).mem_iff (a := s)
  constructor
  · rintro ⟨z, hz, hzx⟩
    refine ⟨z, ?_, hzx⟩
    rcases hz with hz | ⟨s, hs, hsz⟩
    · exact .inl hz
    · exact .inr ⟨s, (hos s).mp hs, hsz⟩
  · rintro ⟨z, hz, hzx⟩
    refine ⟨z, ?_, hzx⟩
    rcases hz with hz | ⟨s, hs, hsz⟩
    · exact .inl hz
    · exact .inr ⟨s, (hos s).mpr hs, hsz⟩

theorem countCells_slice_sub (hbA : b ∈ allBytes D' w l) (hk : y.kind = b.kind)
    {k : Nat × (Nat ⊕ Kind)} (hk' : k ∈ countCells D' w (l ++ [.bytes y])) :
    k ∈ countCells D' w l := by
  unfold countCells at hk' ⊢
  rcases List.mem_append.mp hk' with hk' | hk'
  · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hk'
    exact List.mem_append_left _ (List.mem_map.mpr ⟨e, (records_slice hbA hk).subset he, rfl⟩)
  · refine List.mem_append_right _ ((mem_filterMap_slice hbA hk (fun x x' h => ?_) k).mp hk')
    rw [h]

theorem blocks_slice (hbA : b ∈ allBytes D' w l) (hk : y.kind = b.kind) :
    ((claims D' w (l ++ [.bytes y])).map (·.2)).Perm ((claims D' w l).map (·.2)) := by
  rw [claims_blocks, claims_blocks]
  have hdb : (l ++ [H.bytes y]).filterMap (descBlock w) = l.filterMap (descBlock w) := by
    have hz : descBlock w (H.bytes y) = none := rfl
    simp [List.filterMap_append, hz]
  rw [hdb]
  refine List.Perm.append (List.Perm.append (List.Perm.append (List.Perm.refl _)
    (((ownerViews_slice hbA hk).filterMap _).map _)) ((records_slice hbA hk).filterMap _)) ?_
  refine List.Perm.map _ (dedup_perm_of_mem (mem_filterMap_slice hbA hk fun x x' h => ?_))
  obtain ⟨_, _, xk⟩ := x
  obtain ⟨_, _, xk'⟩ := x'
  simp only at h
  subst h
  cases xk <;> rfl

/--
`Inv` after a new named `Bytes` `y` of the kind of a `Bytes` `b` that the handles hold (named or
kept by a record), in a world with the same allocations and words and the same counts but that
of `b`, which is one higher and at most `isize::MAX + 1`. `y` is valid, its view's allocation is
the view of a handle, and no sole block lies in its views. A static kind holds no count.
-/
theorem inv_bytes_slice (hinv : Inv D' w l = true) (hbA : b ∈ allBytes D' w l)
    (hk : y.kind = b.kind) (hry : repBytes D' w y = true)
    (hdisj : ∀ (i : Nat) (hi : H) (a : Nat), l[i]? = some hi → soleAlloc w hi = some a →
      a ∉ viewAllocs D' w (.bytes y))
    (hva : ∀ a, allocId y.ptr = some a → a ∈ l.filterMap viewAlloc)
    (hlen : w'.cells.length = w.cells.length) (ha : ∀ a, allocOf w' a = allocOf w a)
    (hp : ∀ a, cellAs (T := Ptr) w' a = cellAs (T := Ptr) w a)
    (hkc : ∀ d : Atomic Usize, (∀ c, b.kind.count? = some c → d.id ≠ c.id) →
      countAt w' d = countAt w d)
    (hc : ∀ c, b.kind.count? = some c →
      ∃ k, countAt w c = some k ∧ countAt w' c = some (k + 1) ∧ k ≤ isizeMax) :
    Inv D' w' (l ++ [.bytes y]) = true := by
  obtain ⟨hrep, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hwo : ∀ z, wordOf w' z = wordOf w z := fun z => by cases z <;> simp only [wordOf, hp]
  have hwl : ∀ L : List H, ∀ z ∈ L, wordOf w' z = wordOf w z := fun _ z _ => hwo z
  have hsh0 := hsh
  unfold sharesOk at hsh0
  dsimp only at hsh0

  -- The count of b counts its holders, b among them.
  have hcnt : ∀ c, b.kind.count? = some c → ∀ k, countAt w c = some k → 1 ≤ k := by
    intro c hcb k hk0
    have h0 := (List.all_eq_true.mp hsh0) b hbA
    rw [hcb] at h0
    dsimp only at h0
    rw [hk0, beq_iff_eq, Option.some.injEq] at h0
    have : 0 < ((allBytes D' w l).filter fun b' => b'.kind.count?.map (·.id) == some c.id).length :=
      List.length_filter_pos_iff.mpr ⟨b, hbA, by simp [hcb]⟩
    omega

  -- The three ways Rep reads a count agree.
  have hok : ∀ c', (countAt w' c').any countOk = (countAt w c').any countOk := by
    intro c'
    by_cases hm : ∃ c, b.kind.count? = some c ∧ c'.id = c.id
    · obtain ⟨c, hcb, hcc⟩ := hm
      obtain ⟨k, hk0, hk1, hkm⟩ := hc c hcb
      have h1 := hcnt c hcb k hk0
      rw [countAt_id hcc, countAt_id (v := w) hcc, ← countAt_id (c := c) rfl,
        ← countAt_id (v := w) (c := c) rfl, hk0, hk1]
      have hm : maxRefcount = isizeMax := rfl
      have e1 : countOk (k + 1) = true := by
        simp only [countOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      have e2 : countOk k = true := by
        simp only [countOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      rw [Option.any_some, Option.any_some, e1, e2]
    · rw [hkc c' fun c hcb hcc => hm ⟨c, hcb, hcc⟩]
  have hshr : ∀ c', (countAt w' c').any shareCountOk = (countAt w c').any shareCountOk := by
    intro c'
    by_cases hm : ∃ c, b.kind.count? = some c ∧ c'.id = c.id
    · obtain ⟨c, hcb, hcc⟩ := hm
      obtain ⟨k, hk0, hk1, hkm⟩ := hc c hcb
      have h1 := hcnt c hcb k hk0
      rw [countAt_id hcc, countAt_id (v := w) hcc, ← countAt_id (c := c) rfl,
        ← countAt_id (v := w) (c := c) rfl, hk0, hk1]
      have e1 : shareCountOk (k + 1) = true := by
        simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      have e2 : shareCountOk k = true := by
        simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq]; omega
      rw [Option.any_some, Option.any_some, e1, e2]
    · rw [hkc c' fun c hcb hcc => hm ⟨c, hcb, hcc⟩]
  have hone : ∀ z ∈ l, ∀ p n cap wd, z = .bufMut p n cap wd → ∀ r rec,
      recordAt D' w wd = some (r, rec) →
        (countAt w' rec.refs == some 1) = (countAt w rec.refs == some 1) := by
    intro z hz p n cap wd hze r rec hr
    have hwd : wd ∈ l.filterMap (wordOf w) := List.mem_filterMap.mpr ⟨z, hz, by rw [hze]; rfl⟩
    have hrr := mem_records (List.mem_append_left _ hwd) hr
    rw [hkc rec.refs fun c hcb e => share_ne_record hsep hrr hbA hcb e.symm]
  have hrep' : ∀ z ∈ l ++ [.bytes y], repH D' w' z = true := by
    intro z hz
    rcases List.mem_append.mp hz with hz | hz
    · exact repH_reads (Nat.le_of_eq hlen.symm) ha hok hshr (hwo z)
        (fun p n cap wd he r rec hr => hone z hz p n cap wd he r rec hr) (hrep z hz)
    · rw [List.mem_singleton] at hz
      subst hz
      exact repH_reads (Nat.le_of_eq hlen.symm) ha hok hshr (hwo _)
        (fun _ _ _ _ he => by cases he) hry

  -- Every record counts its tokens: the tokens did not change.
  have hco' : countsOk D' w' (l ++ [.bytes y]) = true := by
    unfold countsOk
    rw [List.all_eq_true]
    intro w0 hw0
    have hw0' : w0 ∈ l.filterMap (wordOf w) ++ (ownerShares D' w l).map (·.2) := by
      rw [words_shape (hwl _), ownerShares_shape ha (hwl _), words_bdup] at hw0
      rcases List.mem_append.mp hw0 with h | h
      · exact List.mem_append_left _ h
      · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp h
        exact List.mem_append_right _
          (List.mem_map.mpr ⟨s, (ownerShares_slice hbA hk).subset hs, rfl⟩)
    have h0 := (List.all_eq_true.mp hco) w0 hw0'
    rw [recordAt_shape ha]
    revert h0
    cases recordId (some w0) with
    | none => intro _; rfl
    | some r0 =>
      cases hq : recordAt D' w w0 with
      | none => intro h0; exact h0
      | some q =>
        obtain ⟨r1, rec1⟩ := q
        intro h0
        simp only [beq_iff_eq] at h0 ⊢
        have hrr := mem_records hw0' hq
        rw [tokens_shape ha (hwl _), tokens_slice hbA hk,
          hkc rec1.refs fun c hcb e => share_ne_record hsep hrr hbA hcb e.symm]
        exact h0

  -- Every share counts its Bytes: the share of b counts one more, y.
  have hlenf : ∀ q : Bytes → Bool, ((allBytes D' w (l ++ [.bytes y])).filter q).length =
      ((allBytes D' w l).filter q).length + (if q y then 1 else 0) := by
    intro q
    have e := filter_named_remove (D' := D') (v := w) (l1 := l) (l2 := []) (bs := y) q
    rw [List.append_nil] at e
    exact e
  have hqy : ∀ c' : Atomic Usize, (y.kind.count?.map (·.id) == some c'.id) =
      (b.kind.count?.map (·.id) == some c'.id) := fun c' => by rw [hk]
  have hsh' : sharesOk D' w' (l ++ [.bytes y]) = true := by
    unfold sharesOk
    dsimp only
    rw [allBytes_shape ha (hwl _), List.all_eq_true]
    intro x hx
    have hx0 : x = y ∨ x ∈ allBytes D' w l := by
      have e := mem_allBytes_named_remove (D' := D') (v := w) (l1 := l) (l2 := []) (bs := y)
        (b := x) hx
      rw [List.append_nil] at e
      exact e
    -- The count of x's share before, from the share of a held Bytes of that kind.
    have hold : ∀ c', x.kind.count? = some c' →
        countAt w c' = some ((allBytes D' w l).filter
          fun b' => b'.kind.count?.map (·.id) == some c'.id).length := by
      intro c' hxc
      rcases hx0 with rfl | hx0
      · have h0 := (List.all_eq_true.mp hsh0) b hbA
        rw [← hk, hxc] at h0
        simpa using h0
      · have h0 := (List.all_eq_true.mp hsh0) x hx0
        rw [hxc] at h0
        simpa using h0
    cases hxc : x.kind.count? with
    | none => rfl
    | some c' =>
      simp only [beq_iff_eq]
      have h0 := hold c' hxc
      rw [hlenf]
      by_cases hm : ∃ c, b.kind.count? = some c ∧ c'.id = c.id
      · obtain ⟨c, hcb, hcc⟩ := hm
        obtain ⟨k, hk0, hk1, -⟩ := hc c hcb
        have hqb : (y.kind.count?.map (·.id) == some c'.id) = true := by
          rw [hqy]; simp [hcb, hcc]
        simp only [hqb, ↓reduceIte]
        rw [countAt_id hcc, ← countAt_id (c := c) rfl, hk1]
        rw [countAt_id hcc, ← countAt_id (c := c) rfl, hk0] at h0
        rw [← Option.some.inj h0]
      · have hqb : ¬ ((y.kind.count?.map (·.id) == some c'.id) = true) := by
          rw [hqy]
          intro h
          apply hm
          cases hcb : b.kind.count? with
          | none => rw [hcb] at h; cases h
          | some c =>
            rw [hcb] at h
            simp at h
            exact ⟨c, rfl, h.symm⟩
        simp only [hqb]
        rw [hkc c' fun c hcb hcc => hm ⟨c, hcb, hcc⟩]
        exact h0

  -- No sole block lies in a view of the new entry.
  have hdis' : disjoint D' w' (l ++ [.bytes y]) = true := by
    rw [disjoint_shape ha (hwl _)]
    exact disjoint_snoc hdis (fun a hsa => by cases hsa) hdisj

  -- Separate: every list keeps its members, and the new view is a view of the list.
  have hsepS : Separate D' w (l ++ [.bytes y]) = true := by
    obtain ⟨hnd, -⟩ := separate_parts hsep
    have hsep1 := hsep
    rw [separate_eq] at hsep1
    simp only [Bool.and_eq_true] at hsep1
    obtain ⟨⟨⟨⟨⟨-, -⟩, hatd⟩, -⟩, hownd⟩, -⟩ := hsep1
    have hatn := allDistinct_nodup hatd
    have hown := allDistinct_nodup hownd
    have hbp := blocks_slice (D' := D') (w := w) (l := l) hbA hk
    have hoc : ownerCells (l ++ [.bytes y]) = ownerCells l := by
      simp [ownerCells, List.filterMap_append]
    have hz1 : arcCell (H.bytes y) = none := rfl
    have hac : arcCells (l ++ [.bytes y]) = arcCells l := by
      simp [arcCells, List.filterMap_append, hz1]
    have hso : sepOwned (l ++ [.bytes y]) = sepOwned l := by
      simp [sepOwned, List.filterMap_append]
    have hocn : (ownerCells l).Nodup := by
      unfold sepAtomics at hatn
      exact (List.nodup_append.mp (List.nodup_append.mp hatn).1).1
    refine separate_of_sub hsep (hbp.nodup_iff.mpr hnd) (fun c hc' => hbp.subset hc')
      (fun k hk' => countCells_slice_sub hbA hk hk')
      (by rw [hoc]; exact hocn) (fun c hc' => by rw [hoc] at hc'; exact hc')
      (fun c hc' => by rw [hac] at hc'; exact hc') (fun e he => (records_slice hbA hk).subset he)
      ?_ (by rw [hso]; exact hown) (fun c hc' => by rw [hso] at hc'; exact hc')
    intro c hc'
    left
    refine List.mem_append_left _ (List.mem_append_right _ ?_)
    rw [List.filterMap_append] at hc'
    rcases List.mem_append.mp hc' with h | h
    · exact h
    · have hv : viewAlloc (H.bytes y) = allocId y.ptr := by
        obtain ⟨yp, yl, yk⟩ := y; cases yp <;> rfl
      cases hpa : allocId y.ptr with
      | none => simp [hv, hpa] at h
      | some a =>
        simp only [List.filterMap_cons, List.filterMap_nil, hv, hpa, List.mem_singleton] at h
        subst h
        exact hva _ hpa
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  exact ⟨⟨⟨⟨hrep', hco'⟩, hsh'⟩, hdis'⟩, by rw [separate_shape ha (hwl _)]; exact hsepS⟩

end Slice

/-- The view block of a handle is claimed by it as a view, or held alone. -/
theorem viewAlloc_claim {D' : Decoders} {v : World} {z : H} {a : Nat} (h : viewAlloc z = some a) :
    (a, Claim.view) ∈ claimsH D' v z ∨ (a, Claim.own) ∈ claimsH D' v z := by
  cases z with
  | buf p n c =>
    cases p with
    | addr _ => cases h
    | into a' _ _ _ =>
      simp only [viewAlloc, Option.some.injEq] at h
      subst h
      cases hd : isDesc (cellAs (T := Ptr) v c.id)
      · left; simp [claimsH, allocId, hd]
      · right; simp [claimsH, allocId, hd]
  | bufMut p n cap word =>
    cases p with
    | addr _ => cases h
    | into a' _ _ _ =>
      simp only [viewAlloc, Option.some.injEq] at h
      subst h
      right; simp [claimsH, allocId]
  | bytes b =>
    obtain ⟨p, len, kind⟩ := b
    cases p with
    | addr _ => cases h
    | into a' _ _ _ =>
      simp only [viewAlloc, Option.some.injEq] at h
      subst h
      left; simp [claimsH, bytesClaims, allocId]
  | _ => cases h

/-- A claim of a `Bytes` of the kind of `b` is a view claim on its own view or a claim of `b`. -/
theorem bytesClaims_kind {D' : Decoders} {v : World} {b y : Bytes} (hk : y.kind = b.kind)
    {x : Nat × Claim} (hx : x ∈ bytesClaims D' v y) :
    x ∈ (allocId y.ptr).toList.map (·, Claim.view) ∨ x ∈ bytesClaims D' v b := by
  unfold bytesClaims at hx ⊢
  rw [hk] at hx
  rcases List.mem_append.mp hx with hx | hx
  · exact .inl hx
  · exact .inr (List.mem_append_right _ hx)

/-- (K) The counting layer after task `i` takes a new `Bytes` `y` of the kind of a `Bytes` `b` the
held handles hold: the raw count of `b`'s share went from `v` to `v + 1` with `v` at most
`isize::MAX`, or the world is the same for a static kind. `y` is valid, its view's allocation is
the view of a held handle, and no sole block lies in its views. -/
theorem live_bytes_slice {w w' : World} {g : Ghost} {i : Nat} {b y : Bytes}
    (hl : Live D (w, g)) (hbA : b ∈ allBytes D (lessOf w g) g.handles) (hk : y.kind = b.kind)
    (hry : repBytes D (lessOf w g) y = true)
    (hdisj : ∀ (j : Nat) (hj : H) (a : Nat), g.handles[j]? = some hj →
      soleAlloc (lessOf w g) hj = some a → a ∉ viewAllocs D (lessOf w g) (.bytes y))
    (hva : ∀ a, allocId y.ptr = some a → a ∈ g.handles.filterMap viewAlloc)
    (hw : (b.kind.count? = none ∧ w' = w) ∨
      ∃ c v, b.kind.count? = some c ∧ CountUp w w' c.id v ∧ v ≤ isizeMax) :
    Live D (w', ⟨g.held ++ [(i, .bytes y)], g.over⟩) := by
  have hinv0 : Rep.Inv D (lessOf w g) g.handles = true := hl.1
  have hrb : repBytes D (lessOf w g) b = true :=
    repBytes_of_allBytes (inv_parts hinv0).1 hbA
  -- What the step keeps of the raw cells.
  have hstep : (∀ a, allocOf w' a = allocOf w a) ∧
      (∀ a, cellAs (T := Ptr) w' a = cellAs (T := Ptr) w a) ∧
      w'.cells.length = w.cells.length ∧
      ∀ d : Atomic Usize, (∀ c, b.kind.count? = some c → d.id ≠ c.id) →
        countAt w' d = countAt w d := by
    rcases hw with ⟨-, rfl⟩ | ⟨c, v, hcb, hu, -⟩
    · exact ⟨fun _ => rfl, fun _ => rfl, rfl, fun _ _ => rfl⟩
    · exact ⟨fun a => hu.alloc a, hu.ptr, hu.len, fun d hd => hu.other d (hd c hcb)⟩
  obtain ⟨ha, hp, hlen, hk'⟩ := hstep
  have ha1 : ∀ a, allocOf (cellsOf w') a = allocOf (cellsOf w) a := ha
  have hoc : overCell D (cellsOf w') = overCell D (cellsOf w) := overCell_shape ha1
  have hov : ∀ k, overIn D (cellsOf w') g.over k = overIn D (cellsOf w) g.over k := fun k => by
    unfold overIn; rw [hoc]
  -- Inv of the lowered cells with the new entry.
  have hinv : Rep.Inv D (lessOf w' g) (g.handles ++ [.bytes y]) = true := by
    refine inv_bytes_slice hinv0 hbA hk hry hdisj hva
      (by rw [lessOf_length, lessOf_length, hlen])
      (fun a => by unfold lessOf; rw [allocOf_cellsLess, allocOf_cellsLess, ha])
      (fun a => by unfold lessOf; rw [cellAs_ptr_cellsLess, cellAs_ptr_cellsLess, hp])
      (fun d hd => by unfold lessOf; rw [countAt_cellsLess, countAt_cellsLess, hk' d hd, hov]) ?_
    intro c hcb
    rcases hw with ⟨hn, -⟩ | ⟨c0, v, hcb0, hu, hv⟩
    · rw [hn] at hcb; cases hcb
    · rw [hcb0, Option.some.injEq] at hcb
      subst hcb
      obtain ⟨k0, hk0, hok0⟩ := any_some_of (repBytes_count hrb hcb0)
      have hold : countAt w c0 = some v := (countAt_id rfl).trans hu.old
      have hnew : countAt w' c0 = some (v + 1) := (countAt_id rfl).trans hu.new
      have hlo : countAt (lessOf w g) c0 = some (v - overIn D (cellsOf w) g.over c0.id) := by
        unfold lessOf; rw [countAt_cellsLess, hold]; rfl
      rw [hlo, Option.some.injEq] at hk0
      simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq] at hok0
      refine ⟨v - overIn D (cellsOf w) g.over c0.id, hlo, ?_, by omega⟩
      unfold lessOf
      rw [countAt_cellsLess, hnew, hov]
      simp only [Option.map_some, Option.some.injEq]
      omega
  have hbA1 : b ∈ allBytes D (cellsOf w) g.handles := by
    have e := allBytes_shape (D' := D) (l := g.handles) (fun a => allocOf_cellsLess D w g.over a)
      (fun z _ => wordOf_cellsLess D w g.over z)
    unfold lessOf at hbA
    rw [e] at hbA
    exact hbA
  have hcmem : ∀ c, b.kind.count? = some c →
      c.id ∈ (countCells D (lessOf w g) g.handles).map (·.1) :=
    fun c hcb => mem_countCells_bytes hbA hcb
  have hmap : (g.held ++ [(i, H.bytes y)]).map (·.2) = g.handles ++ [.bytes y] := by
    simp [Ghost.handles]
  have hwc : ∀ z, wordOf (cellsOf w') z = wordOf (cellsOf w) z := fun z => by
    cases z <;> simp only [wordOf] <;> exact hp _
  have h1 : Inv D (cellsLess D (cellsOf w') g.over)
      ((g.held ++ [(i, H.bytes y)]).map (·.2)) = true := by
    rw [hmap]; exact hinv
  have h2 : ∀ e ∈ g.held ++ [(i, H.bytes y)], (arcCell e.2).isSome → e ∈ g.held := by
    intro e he harc
    rcases List.mem_append.mp he with he | he
    · exact he
    · rw [List.mem_singleton] at he; subst he; cases harc
  have h3 : ∀ c, arcRefs (g.held ++ [(i, H.bytes y)]) c = arcRefs g.held c :=
    fun c => arcRefs_token g.held (i, .bytes y) rfl c
  have h4 : ∀ e ∈ g.held ++ g.over, ∀ c : Atomic Usize, arcCell e.2 = some c.id →
      countAt w' c = countAt w c := by
    intro e he c hc
    refine hk' c fun c0 hcb e0 => ?_
    exact arc_ne_cnt hl (hcmem c0 hcb) he hc e0
  have hap := ((Bool.and_eq_true _ _).mp hl.2.1).2
  have hcl : ∀ z, claimsH D (cellsOf w') z = claimsH D (cellsOf w) z := claimsH_shape ha1 hwc
  refine live_of (w' := w') (held' := g.held ++ [(i, H.bytes y)]) hl h1 h2 h3 h4
    (overStays_allocs hap ha1 (Nat.le_of_eq hlen.symm)) (Nat.le_of_eq hlen.symm) fun x hx => ?_
  rw [hmap, heldClaims_append, heldClaims_eq fun z _ => hcl z] at hx
  rcases List.mem_append.mp hx with hx | hx
  · exact .inl hx
  -- The new Bytes claims its view, which a held handle claims as a view or holds alone, and what
  -- the share of `b` keeps, which the handle that holds `b` claims.
  have hown : ∀ z ∈ g.handles, (x.1, Claim.own) ∈ claimsH D (cellsOf w) z →
      OverFree D (cellsOf w) g x.1 :=
    fun z hz h => overFree_of_own hap (mem_heldClaims.mpr ⟨z, hz, h⟩)
  rw [heldClaims_cons, hcl] at hx
  rcases List.mem_append.mp hx with hx | hx
  · rcases bytesClaims_kind hk hx with hx | hx
    · obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hx
      obtain ⟨z, hz, hza⟩ := List.mem_filterMap.mp (hva a (Option.mem_toList.mp ha))
      rcases viewAlloc_claim (D' := D) (v := cellsOf w) hza with h | h
      · exact .inl (mem_heldClaims.mpr ⟨z, hz, h⟩)
      · exact .inr (hown z hz h)
    · obtain ⟨z, hz, hsub⟩ := bytesClaims_in hbA1
      rcases hsub x hx with h | h
      · exact .inl (mem_heldClaims.mpr ⟨z, hz, h⟩)
      · exact .inr (hown z hz h)
  · simp [heldClaims] at hx

/-! ## The law on the external path -/

/-- `p.add(k)` inside a live allocation. Ok only. -/
theorem wp_raw_add {w : World} {a bb s o k : Nat} {x : Alloc} (hx : allocOf w a = some x)
    (hl : x.live = true) (hk : o + k ≤ s) (Q : Post Ptr) :
    wp (Raw.add (.into a bb s o) k) Q w = Q.ok (.into a bb s (o + k)) w := by
  unfold Raw.add
  by_cases h0 : k = 0
  · subst h0
    simp [wp_pure]
  · simp only [h0, ↓reduceIte, load, wp_bind, wp_readCell]
    have hc : (w.cells[a]?.bind fun s => (Cell.dec s.value : Option Alloc)) = some x := hx
    rw [hc]
    simp [hl, hk, wp_pure]

/-- The views of a new `Bytes` over the view of an `IoBuf`, of the kind of the `Bytes` its record
keeps, are views of the `IoBuf`. -/
theorem viewAllocs_slice_mem {D' : Decoders} {v : World} {x : H} {r : Nat} {ib y : Bytes}
    (hxi : innerOf D' v x = some (r, ib)) (hxn : namedOf x = none)
    (hva : allocId y.ptr = viewAlloc x) (hk : y.kind = ib.kind) {a : Nat}
    (ha : a ∈ viewAllocs D' v (.bytes y)) : a ∈ viewAllocs D' v x := by
  have hx1 : allBytes D' v [x] = [ib] := by
    rw [allBytes_eq, innerBytes_eq]
    simp [hxn, hxi, dedup]
  have hy1 : allBytes D' v [.bytes y] = [y] := rfl
  have hvy : viewAlloc (.bytes y) = allocId y.ptr := by
    obtain ⟨yp, yl, yk⟩ := y; cases yp <;> rfl
  unfold viewAllocs at ha ⊢
  rw [hy1, hvy] at ha
  rw [hx1]
  simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.mem_append] at ha ⊢
  rcases ha with ha | ha | ha
  · exact .inl (by rw [← hva]; exact ha)
  · exact .inl (by rw [← hva]; exact ha)
  · exact .inr (.inr (by rw [← hk]; exact ha))

/-- What the slice of the kept `Bytes` leaves: a `Bytes` of its kind over the view of `b`, the
same allocations, `b` and the slice held with the others, which keep their cells and bytes; or
the abort of the clone, which changes only cells of `b`. -/
def extSlicePost (w : World) (b : IoBuf) (hs : List Handle) (ib : Bytes) : Post RawBytes.Bytes where
  ok y w1 := y = ⟨b.ptr, b.len.val.toNat, ib.kind⟩ ∧ (∀ a', allocOf w1 a' = allocOf w a') ∧
    Bufs w1 (.buf b :: .bytes y :: hs) ∧ Spared (.buf b :: hs) w w1 ∧ Unmoved hs w w1
  panic := False
  crash w1 := Stays (foot w [.buf b]) w w1
  div := False

/--
The external path up to the drop of `b`: the offset of the view of `b` in the kept `Bytes` `ib`
and its end fit a `usize`, and the generated `Bytes::slice` of `ib` there gives a `Bytes` of the
kind of `ib` over the view of `b`, held with `b` and the others.
Premises: the handle is valid with `hs` and has readable bytes, its owner cell holds `word`,
whose record keeps `ib` (external storage). Outcomes of the slice: ok as stated; or a crash, the
abort of the clone when the share count of `ib` is above `isize::MAX`, in a world that differs
from the start only in that count, a cell of the record's `Bytes`. No panic, no UB, no
divergence.
-/
theorem external_slice {w : World} {b : IoBuf} {hs : List Handle} {word : Ptr}
    {r : Nat} {refs : Atomic Usize} {ib : Bytes}
    (hb : Bufs w (.buf b :: hs)) (h0 : b.len.val.toNat ≠ 0)
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, ⟨refs, .external ib⟩)) :
    ib.ptr.address ≤ b.ptr.address ∧ b.ptr.address < 2 ^ 64 ∧
      b.ptr.address - ib.ptr.address + b.len.val.toNat < 2 ^ 64 ∧
      wp (ib.slice (b.ptr.address - ib.ptr.address)
        (some (b.ptr.address - ib.ptr.address + b.len.val.toNat))) (extSlicePost w b hs ib) w := by
  have hb0 := hb
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH, Option.any_eq_true] at hrep
  obtain ⟨word', hw', hrb⟩ := hrep
  have hww : word' = word := by
    unfold lessOf at hw'
    rw [cellAs_ptr_cellsLess] at hw'
    exact Option.some.inj (hw'.symm.trans hcw)
  subst hww
  have hrecL : recordAt D (lessOf w g) word' = some (r, ⟨refs, .external ib⟩) := by
    unfold lessOf; rw [recordAt_cellsLess]; exact hrec
  obtain ⟨⟨b0, s0, hwd⟩, hrof, -⟩ := recordAt_spec hrec
  -- The view of the IoBuf lies in the view of the kept Bytes.
  have hext : provOk (lessOf w g) b.ptr = true ∧ within ib.ptr ib.len b.ptr b.len.val.toNat = true ∧
      repBytes D (lessOf w g) ib = true ∧
        (bytesAt (lessOf w g) b.ptr b.len.val.toNat).isSome = true := by
    unfold repBuf at hrb
    simp only [Bool.or_eq_true] at hrb
    rcases hrb with h | h
    · exfalso
      subst hwd
      simp [repBufCore, hrecL] at h
    · rw [hrecL] at h
      simp only [Bool.and_eq_true] at h
      exact ⟨h.1.1.1.1, h.1.1.2, h.1.2, h.2⟩
  obtain ⟨hpv, hwin, hrib, hbsL⟩ := hext
  have hn0 : 0 < b.len.val.toNat := Nat.pos_of_ne_zero h0
  -- The two views and their offsets.
  obtain ⟨a, bb, s, oq, hq⟩ : ∃ a bb s oq, ib.ptr = .into a bb s oq := by
    cases hq : ib.ptr with
    | into a bb s oq => exact ⟨a, bb, s, oq, rfl⟩
    | addr d =>
      rw [hq] at hwin
      have : b.len.val.toNat = 0 := by
        revert hwin
        cases b.ptr <;> simp only [within, Bool.and_eq_true, beq_iff_eq] <;> intro h <;>
          exact h.1.1.1.1
      omega
  obtain ⟨o, hp⟩ : ∃ o, b.ptr = .into a bb s o := by
    cases hp : b.ptr with
    | into a' bb' s' o =>
      rw [hq, hp] at hwin
      simp only [within, Bool.and_eq_true, beq_iff_eq] at hwin
      obtain ⟨⟨⟨⟨rfl, rfl⟩, rfl⟩, -⟩, -⟩ := hwin
      exact ⟨o, rfl⟩
    | addr d =>
      rw [hq, hp] at hwin
      simp [within, noProv] at hwin
  have hwin' := hwin
  rw [hq, hp] at hwin'
  simp only [within, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, true_and] at hwin'
  obtain ⟨hoq, hon⟩ := hwin'
  have hm0 : 0 < ib.len := by omega
  have hbase := baseOk_of_repBytes hrib hm0 a bb s oq hq
  obtain ⟨hfit, -⟩ := repBytes_fits hrib
  rw [hq] at hfit
  obtain ⟨a', bb', s', oq', he, -, hoqs, hsmax⟩ := hfit.resolve_right fun h => by omega
  simp only [Ptr.into.injEq] at he
  obtain ⟨rfl, rfl, rfl, rfl⟩ := he
  have hU : usizeMax = 2 ^ 64 - 1 := rfl
  -- The offset and the end fit.
  have hoff : b.ptr.address - ib.ptr.address = o - oq := by
    rw [hq, hp]; simp only [Ptr.address]; omega
  refine ⟨by rw [hq, hp]; simp only [Ptr.address]; omega,
    by rw [hp]; simp only [Ptr.address]; omega,
    by rw [hq, hp]; simp only [Ptr.address]; omega, ?_⟩
  rw [hoff]
  -- Facts for the step: the view's bytes, its live allocation, the held handle.
  have hbsw : (bytesAt w b.ptr b.len.val.toNat).isSome = true := by
    rw [lessOf, bytesAt_cellsLess] at hbsL; exact hbsL
  obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hbsw
  obtain ⟨x, hx, hxl⟩ : ∃ x, allocOf w a = some x ∧ x.live = true := by
    have hbs' := hbs
    rw [hp] at hbs'
    simp only [bytesAt, h0, ↓reduceIte] at hbs'
    cases hxa : allocOf w a with
    | none => simp [hxa] at hbs'
    | some x =>
      refine ⟨x, rfl, ?_⟩
      simp only [hxa, Option.bind_some, Alloc.region] at hbs'
      split at hbs'
      · split at hbs'
        · rename_i hc; simp only [Bool.and_eq_true] at hc; exact hc.1
        · cases hbs'
      · cases hbs'
  have hmem : (i, (Handle.buf b).h) ∈ g.held := held_of_bufsAt hbg (List.mem_cons_self ..)
  have hxm : (Handle.buf b).h ∈ g.handles := List.mem_map.mpr ⟨_, hmem, rfl⟩
  have hinvL := hbg.1.1
  obtain ⟨-, -, -, hdisL, -⟩ := inv_parts hinvL
  have hxw' : wordOf (lessOf w g) (Handle.buf b).h = some word' := by
    show cellAs (T := Ptr) (lessOf w g) b.owner._0.id = some word'
    unfold lessOf; rw [cellAs_ptr_cellsLess]; exact hcw
  have hxi : innerOf D (lessOf w g) (Handle.buf b).h = some (r, ib) := by
    unfold innerOf; rw [hxw', Option.bind_some, hrecL]
  have hbA : ib ∈ allBytes D (lessOf w g) g.handles :=
    mem_allBytes_inner hxm (by rw [hxw', Option.bind_some, hrecL])
  have hry : repBytes D (lessOf w g) ⟨b.ptr, b.len.val.toNat, ib.kind⟩ = true :=
    repBytes_sub hrib hwin hn0 hbsL hpv
  have hvx : allocId b.ptr = viewAlloc (Handle.buf b).h := by
    show allocId b.ptr = viewAlloc (.buf b.ptr _ _)
    rw [hp]; rfl
  have hdisj : ∀ (j : Nat) (hj : H) (a' : Nat), g.handles[j]? = some hj →
      soleAlloc (lessOf w g) hj = some a' →
      a' ∉ viewAllocs D (lessOf w g) (.bytes ⟨b.ptr, b.len.val.toNat, ib.kind⟩) := by
    intro j hj a' ej hsj hm
    have hxv := viewAllocs_slice_mem (y := ⟨b.ptr, b.len.val.toNat, ib.kind⟩) hxi rfl hvx rfl hm
    obtain ⟨jx, ejx⟩ := List.mem_iff_getElem?.mp hxm
    by_cases hjj : j = jx
    · subst hjj
      rw [ejx, Option.some.injEq] at ej
      subst ej
      have hsn : soleAlloc (lessOf w g) (Handle.buf b).h = none := by
        unfold soleAlloc
        rw [hxw', hwd]
        simp only [Handle.h, hp]
      rw [hsn] at hsj
      cases hsj
    · exact disjoint_pair hdisL ej ejx hjj hsj hxv
  have hva : ∀ a', allocId (⟨b.ptr, b.len.val.toNat, ib.kind⟩ : Bytes).ptr = some a' →
      a' ∈ g.handles.filterMap viewAlloc := fun a' ha' =>
    List.mem_filterMap.mpr ⟨_, hxm, by rw [← hvx]; exact ha'⟩
  have hlive := hbg.1
  obtain ⟨-, ho, rest, hperm⟩ := hbg
  have hbufs : ∀ w1 : World,
      Live D (w1, ⟨g.held ++ [(i, .bytes ⟨b.ptr, b.len.val.toNat, ib.kind⟩)], g.over⟩) →
      Bufs w1 (.buf b :: .bytes ⟨b.ptr, b.len.val.toNat, ib.kind⟩ :: hs) := fun w1 hL => by
    refine ⟨⟨i, _, hL, fun ⟨h, hh⟩ => ho ⟨h, hh⟩, rest, ?_⟩, by canons⟩
    have hp' : ((i, (Handle.buf b).h) :: (entries i hs ++ rest)).Perm g.held := hperm
    show ((i, (Handle.buf b).h) :: (i, .bytes ⟨b.ptr, b.len.val.toNat, ib.kind⟩) ::
      (entries i hs ++ rest)).Perm (g.held ++ [(i, .bytes ⟨b.ptr, b.len.val.toNat, ib.kind⟩)])
    exact (List.Perm.swap _ _ _).trans
      ((List.perm_append_singleton _ _).symm.trans (hp'.append_right _))
  have hy : ∀ r1 : RawBytes.Bytes, r1 = ib →
      RawBytes.Bytes.mk (Ptr.into a bb s (oq + (o - oq))) (o - oq + b.len.val.toNat - (o - oq))
        r1.kind = ⟨b.ptr, b.len.val.toNat, ib.kind⟩ := by
    rintro r1 rfl
    rw [hp]
    have e1 : oq + (o - oq) = o := by omega
    have e2 : o - oq + b.len.val.toNat - (o - oq) = b.len.val.toNat := by omega
    rw [e1, e2]
  -- The slice: its checks pass, then the clone.
  unfold Bytes.slice
  have hc1 : decide (o - oq ≤ o - oq + b.len.val.toNat) = true := by simp
  have hc2 : decide (o - oq + b.len.val.toNat ≤ ib.len) = true := by simp; omega
  have hne : ¬ (o - oq + b.len.val.toNat = o - oq) := by omega
  simp only [Option.getD_some, massert, hc1, hc2, ↓reduceIte, pure_bind, hne]
  rw [wp_bind]
  cases hcb : ib.kind.count? with
  | none =>
    rw [wp_bytes_clone_static hcb]
    simp only [Post.bind_ok]
    rw [wp_bind, hq, wp_raw_add hx hxl (by omega)]
    simp only [Post.bind_ok, wp_pure]
    rw [hy ib rfl]
    exact ⟨rfl, fun _ => rfl,
      hbufs w (live_bytes_slice hlive hbA rfl hry hdisj hva (.inl ⟨hcb, rfl⟩)),
      spared_refl _ _, fun _ _ => rfl⟩
  | some c =>
    obtain ⟨u, lk, hk, hu⟩ := raised_count (raisedTo_lessOf w g) (repBytes_count hrib hcb)
    rw [wp_bytes_clone_shared hcb hk hu]
    by_cases hmx : isizeMax < u.val.toNat
    · -- The abort: only the count changed, a cell of the record's Bytes.
      simp only [hmx, ite_true]
      refine (onlyIn_setCell w c.id _).stays fun z hz => ?_
      rw [List.mem_singleton] at hz
      subst hz
      have hcw0 : cellAs (T := Ptr) w b.owner._0.id = some (.into r b0 s0 0) := by
        rw [hcw, hwd]
      simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil, Handle.h,
          footH,
        hcw0, recordId, Option.toList_some, recordFoot, hrof, List.mem_cons, List.mem_append]
      right; right
      obtain ⟨ip, il, ik⟩ := ib
      cases ik with
      | static => cases hcb
      | heap base lay c' => cases hcb; simp [bytesCells]
      | owner tag val c' => cases hcb; simp [bytesCells]
    · simp only [hmx, ite_false, Post.bind_ok]
      have hu1 : u.val.toNat + 1 < 2 ^ 64 := by
        have : isizeMax < 2 ^ 63 := by decide
        omega
      have hCU := countUp_fetch_add hk hu1
      have hx1 : allocOf (upAt w c.id u lk) a = some x := by rw [← hx]; exact hCU.alloc a
      rw [wp_bind, hq, wp_raw_add hx1 hxl (by omega)]
      simp only [Post.bind_ok, wp_pure]
      rw [hy ib rfl]
      exact ⟨rfl, hCU.alloc,
        hbufs _ (live_bytes_slice hlive hbA rfl hry hdisj hva
          (.inr ⟨c, u.val.toNat, hcb, hCU, by omega⟩)),
        spared_count hk _, unmoved_count hk hs⟩

/-- The cells of a `Bytes` of the kind of the `Bytes` that the external record of `b` keeps,
over the view of `b`, are cells of `b`. -/
theorem slice_foot_sub {v : World} {b : IoBuf} {word : Ptr} {r : Nat} {refs : Atomic Usize}
    {ib : Bytes} (hcw : cellAs (T := Ptr) v b.owner._0.id = some word)
    (hrec : recordAt D v word = some (r, ⟨refs, .external ib⟩)) (n : Nat) :
    ∀ c ∈ foot v [.bytes ⟨b.ptr, n, ib.kind⟩], c ∈ foot v [.buf b] := by
  obtain ⟨⟨b0, s0, hwd⟩, hrof, -⟩ := recordAt_spec hrec
  have hcw0 : cellAs (T := Ptr) v b.owner._0.id = some (.into r b0 s0 0) := by rw [hcw, hwd]
  intro c hc
  simp only [foot_cons_eq, foot_nil, List.append_nil, footOf] at hc ⊢
  simp only [Handle.h, footH, bytesCells] at hc
  simp only [Handle.h, footH, hcw0, recordId, Option.toList_some, List.flatMap_cons,
    List.flatMap_nil, List.append_nil, recordFoot, hrof, bytesCells]
  rcases List.mem_append.mp hc with h | h
  · exact List.mem_append_left _ (List.mem_cons_of_mem _ h)
  · exact List.mem_append_right _ (List.mem_append_right _ (List.mem_append_right _ h))

/--
`into_bytes_view` on the external path: an `IoBuf` with readable bytes whose record keeps a
`Bytes` gives the slice of that `Bytes` over the same view: a new `Bytes` of its kind, valid with
the others, which reaches cells of `b` only, and the drop of the `IoBuf` spares the others.
Premises: the handle is valid with `hs` and has readable bytes, its owner cell holds `word`,
whose record keeps `ib` (external storage). Outcomes: ok as stated; or a crash, the abort of the
clone when the share count of `ib` is above `isize::MAX`, in a world that differs from the start
only in that count, a cell of the record's `Bytes`. No panic (the offset and the end are checked
and fit), no UB, no divergence.
-/
theorem into_bytes_view_external {w : World} {b : IoBuf} {hs : List Handle} {word : Ptr}
    {r : Nat} {refs : Atomic Usize} {ib : Bytes}
    (hb : Bufs w (.buf b :: hs)) (h0 : b.len.val.toNat ≠ 0)
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, ⟨refs, .external ib⟩)) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) (intoBytesPost w b hs) w := by
  obtain ⟨h1, h64, h2, hsl⟩ := external_slice hb h0 hcw hrec
  obtain ⟨rg, hst, hextEq, -⟩ := from_bytes_record_eq h0 hcw hrec (intoBytesPost w b hs)
  have hrg : rg.storage = .External ib := by
    cases h : rg.storage with
    | Native _ _ => rw [h] at hst; cases hst
    | External bs => rw [h] at hst; cases hst; rfl
  rw [hextEq ib hrg h1 h64 h2, wp_bind]
  refine M.wp_unwinding _ _ _ _ id
    (wp_mono hsl ?_ (fun h => h.elim) (fun _ h => h) (fun h => h.elim))
  rintro y w1 ⟨rfl, ha1, hB, hsp, hun⟩
  simp only [Post.bind_ok]
  rw [wp_bind]
  refine wp_mono (drop_buf_law hB) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro _ w2 ⟨hb2, hsp2, hun2⟩
  simp only [Post.bind_ok, wp_pure]
  refine ⟨hb2, ?_, hsp.tail.trans hsp2.tail,
    fun h hh => (hun2 h (List.mem_cons_of_mem _ hh)).trans (hun h hh), ?_⟩
  · rw [hun2 _ (List.mem_cons_self ..)]
    show (bytesAt w1 b.ptr b.len.val.toNat).map List.toArray =
      (bytesAt w b.ptr b.len.val.toNat).map List.toArray
    rw [bytesAt_congr ha1]
  · -- The slice reaches the cells it reached before the drop, cells of `b`.
    obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
    obtain ⟨⟨b0, s0, hwd⟩, hrof, -⟩ := recordAt_spec hrec
    have hsub := slice_foot_sub hcw hrec b.len.val.toNat
    have hcl : Closed D w (.bytes ⟨b.ptr, b.len.val.toNat, ib.kind⟩) := fun r2 hr2 =>
      ((closed_of_bufsAt hbg (List.mem_cons_self ..)) r (by rw [hcw, hwd]; rfl)).2 refs ib hrof
        r2 hr2
    have he1 : footH D w1 (Handle.bytes ⟨b.ptr, b.len.val.toNat, ib.kind⟩).h =
        footH D w (Handle.bytes ⟨b.ptr, b.len.val.toNat, ib.kind⟩).h :=
      footH_eq hcl fun c hc => hsp.2 c (by
        rw [foot_cons_eq]
        refine List.mem_append_left _ ?_
        have h1 := hsub c (by simp only [foot_cons_eq, foot_nil, List.append_nil, footOf]; exact hc)
        simp only [foot_cons_eq, foot_nil, List.append_nil, footOf] at h1
        exact h1)
    obtain ⟨⟨i1, g1, hbg1⟩, hcn⟩ := hB
    have he2 : footH D w2 (Handle.bytes ⟨b.ptr, b.len.val.toNat, ib.kind⟩).h =
        footH D w1 (Handle.bytes ⟨b.ptr, b.len.val.toNat, ib.kind⟩).h :=
      footH_eq (closed_of_bufsAt hbg1 (List.mem_cons_of_mem _ (List.mem_cons_self ..)))
        fun c hc => hsp2.2 c (by rw [foot_cons_eq]; exact List.mem_append_left _ hc)
    intro c hc
    refine .inl (hsub c ?_)
    simp only [foot_cons_eq, foot_nil, List.append_nil, footOf] at hc ⊢
    rw [he2, he1] at hc
    exact hc

end Commonware.LawProof
