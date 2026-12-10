import Commonware.LawProof.IntoMutSpared
import Commonware.LawProof.Extend

/-!
# `From<IoBuf> for Bytes` over the generated code: the steps by owner word

The generated `From<IoBuf> for Bytes` (buf.rs) takes one of four paths:

```text
 path        when                               what it does
 empty       len = 0                            Bytes::new, then the IoBuf's drop
 static      empty owner word, len > 0          Bytes::from_static of the view, then the drop
 external    record word, External storage      a slice of the record's Bytes (a clone that
                                                aborts past isize::MAX), then the drop
 owner       descriptor or Native record word   Bytes::from_owner of the IoBuf's owner: a new
                                                count cell at 1, the IoBuf is moved, not dropped
```

This file gives the step of each path as an equation of the generated function
(`from_bytes_static_eq`, `from_bytes_desc_eq`, `from_bytes_record_eq`), proves the law
`into_bytes_view` on the
empty path (`into_bytes_view_empty`), and shows that a static `Bytes` joins the held handles
(`live_static`): it claims no cell, and its view, when it has one, lies in an allocation that
no list of `Inv` names.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## A static `Bytes` joins the handles -/

/-- The handle of a static `Bytes`: no count. -/
def staticB (p : Ptr) (n : Nat) : H := .bytes ⟨p, n, .static⟩

/-- The handle of an empty static `Bytes` at address `a`: no provenance, no count. -/
def staticH (a : Nat) : H := staticB (.addr a) 0

section Static

variable {D' : Decoders} {v : World} {l : List H} {p : Ptr} {n : Nat}

theorem allBytes_static :
    allBytes D' v (l ++ [staticB p n]) =
      l.filterMap namedOf ++ (⟨p, n, .static⟩ : Bytes) :: (innerBytes D' v l).map (·.2) := by
  have hi : innerOf D' v (staticB p n) = none := rfl
  have hn : namedOf (staticB p n) = some ⟨p, n, .static⟩ := rfl
  rw [allBytes_eq, innerBytes_eq, innerBytes_eq]
  simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, hi, hn,
    List.append_nil, List.append_assoc, List.singleton_append]

/-- A list that the static `Bytes` adds nothing to reads the old handles. -/
theorem filterMap_allBytes_static {β : Type} {f : Bytes → Option β}
    (hf : f ⟨p, n, .static⟩ = none) :
    (allBytes D' v (l ++ [staticB p n])).filterMap f =
      (allBytes D' v l).filterMap f := by
  rw [allBytes_static, allBytes_eq]
  simp [List.filterMap_append, hf]

theorem ownerShares_static :
    ownerShares D' v (l ++ [staticB p n]) = ownerShares D' v l := by
  unfold ownerShares
  rw [filterMap_allBytes_static rfl]

theorem ownerViews_static :
    ownerViews D' v (l ++ [staticB p n]) = ownerViews D' v l := by
  unfold ownerViews
  rw [filterMap_allBytes_static rfl]

theorem records_static : records D' v (l ++ [staticB p n]) = records D' v l := by
  unfold records
  rw [ownerShares_static]
  simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, List.append_nil,
    staticB, wordOf]

theorem countCells_static :
    countCells D' v (l ++ [staticB p n]) = countCells D' v l := by
  unfold countCells
  rw [records_static, filterMap_allBytes_static rfl]

theorem tokens_static (r : Nat) :
    tokens D' v (l ++ [staticB p n]) r = tokens D' v l r := by
  unfold tokens
  rw [ownerShares_static]
  simp [List.filter_append, staticB, wordOf, recordId]

theorem countsOk_static :
    countsOk D' v (l ++ [staticB p n]) = countsOk D' v l := by
  have hw : wordOf v (staticB p n) = none := rfl
  unfold countsOk
  rw [ownerShares_static]
  simp only [List.filterMap_append, List.filterMap_cons, List.filterMap_nil, List.append_nil, hw,
    tokens_static]

theorem sharesOk_static :
    sharesOk D' v (l ++ [staticB p n]) = sharesOk D' v l := by
  unfold sharesOk
  rw [allBytes_static, allBytes_eq]
  simp [List.all_append, List.filter_append, Kind.count?]

theorem viewAllocs_static :
    viewAllocs D' v (staticB p n) = (allocId p).toList ++ (allocId p).toList := by
  have hv : viewAlloc (staticB p n) = allocId p := by cases p <;> rfl
  have ha : allBytes D' v [staticB p n] = [⟨p, n, .static⟩] := rfl
  unfold viewAllocs
  rw [hv, ha]
  simp

/-- No sole block of the handles lies at the allocation of the new view. -/
theorem disjoint_static (h : disjoint D' v l = true)
    (hf : ∀ a, allocId p = some a → ∀ (j : Nat) (hj : H), l[j]? = some hj →
      soleAlloc v hj ≠ some a) :
    disjoint D' v (l ++ [staticB p n]) = true := by
  refine disjoint_snoc h (fun a ha => by cases ha) (fun j hj a ej ha hm => ?_)
  rw [viewAllocs_static, List.mem_append, or_self] at hm
  exact hf a (Option.mem_toList.mp hm) j hj ej ha

/-- No owner, count, `Arc` or owned cell is the allocation of the new view. -/
theorem separate_static (h : Separate D' v l = true)
    (hf : ∀ a, allocId p = some a → a ∉ sepAtomics D' v l ∧ a ∉ sepOwned l) :
    Separate D' v (l ++ [staticB p n]) = true := by
  have hbl : (claims D' v (l ++ [staticB p n])).map (·.2) =
      (claims D' v l).map (·.2) := by
    have hd : descBlock v (staticB p n) = none := rfl
    rw [claims_blocks, claims_blocks, ownerViews_static, records_static,
      filterMap_allBytes_static rfl, List.filterMap_append]
    simp only [List.filterMap_cons, List.filterMap_nil, List.append_nil, hd]
  have hoc : ownerCells (l ++ [staticB p n]) = ownerCells l := by
    simp [ownerCells, List.filterMap_append, staticB]
  have hac : arcCells (l ++ [staticB p n]) = arcCells l := by
    simp [arcCells, List.filterMap_append, arcCell, staticB]
  have hso : sepOwned (l ++ [staticB p n]) = sepOwned l := by
    simp [sepOwned, List.filterMap_append, staticB]
  obtain ⟨hnd, -⟩ := separate_parts h
  have h1 := h
  rw [separate_eq] at h1
  simp only [Bool.and_eq_true] at h1
  obtain ⟨⟨⟨⟨⟨-, -⟩, hatd⟩, -⟩, hownd⟩, -⟩ := h1
  have hatn := allDistinct_nodup hatd
  have hown := allDistinct_nodup hownd
  have hocn : (ownerCells l).Nodup := by
    unfold sepAtomics at hatn
    exact (List.nodup_append.mp (List.nodup_append.mp hatn).1).1
  refine separate_of_sub h (by rw [hbl]; exact hnd) (fun c hc => by rw [hbl] at hc; exact hc)
    (fun k hk => by rw [countCells_static] at hk; exact hk)
    (by rw [hoc]; exact hocn) (fun c hc => by rw [hoc] at hc; exact hc)
    (fun c hc => by rw [hac] at hc; exact hc) (fun e he => by rw [records_static] at he; exact he)
    ?_ (by rw [hso]; exact hown) (fun c hc => by rw [hso] at hc; exact hc)
  intro c hc
  rw [List.filterMap_append] at hc
  rcases List.mem_append.mp hc with hc | hc
  · exact .inl (List.mem_append_left _ (List.mem_append_right _ hc))
  · right
    have hv : viewAlloc (staticB p n) = allocId p := by cases p <;> rfl
    cases hp : allocId p with
    | none => simp [hv, hp] at hc
    | some a =>
      simp only [List.filterMap_cons, List.filterMap_nil, hv, hp, List.mem_singleton] at hc
      subst hc
      exact hf _ hp

/-- `Inv` holds with a valid static `Bytes` added whose view lies in no cell of the lists. -/
theorem inv_static (h : Rep.Inv D' v l = true) (hrep : repBytes D' v ⟨p, n, .static⟩ = true)
    (hfd : ∀ a, allocId p = some a → ∀ (j : Nat) (hj : H), l[j]? = some hj →
      soleAlloc v hj ≠ some a)
    (hfs : ∀ a, allocId p = some a → a ∉ sepAtomics D' v l ∧ a ∉ sepOwned l) :
    Rep.Inv D' v (l ++ [staticB p n]) = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts h
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, by rw [countsOk_static]; exact hco⟩,
    by rw [sharesOk_static]; exact hsh⟩, disjoint_static hdis hfd⟩, separate_static hsep hfs⟩
  rcases List.mem_append.mp hy with hy | hy
  · exact hreps y hy
  · rw [List.mem_singleton] at hy
    subst hy
    exact hrep

/-- `Rep` of an empty static `Bytes` at a non-null address. -/
theorem repH_static {a : Nat} (ha0 : a ≠ 0) (ha : a ≤ usizeMax) :
    repBytes D' v ⟨.addr a, 0, .static⟩ = true := by
  unfold repBytes provOk noProv
  simp [Ptr.isNull, Ptr.address, ha0, ha]

end Static

/-- (F) The counting layer with one more held entry: task `i`'s static `Bytes`, valid where the
others are, whose view lies in no cell that the lists of `Inv` keep apart or hold alone. -/
theorem live_static {w : World} {g : Ghost} {i : Nat} {p : Ptr} {n : Nat} (hl : Live D (w, g))
    (hrep : repBytes D (lessOf w g) ⟨p, n, .static⟩ = true)
    (hfd : ∀ a, allocId p = some a → ∀ (j : Nat) (hj : H), g.handles[j]? = some hj →
      soleAlloc (lessOf w g) hj ≠ some a)
    (hfs : ∀ a, allocId p = some a →
      a ∉ sepAtomics D (lessOf w g) g.handles ∧ a ∉ sepOwned g.handles)
    (hfree : ∀ a, allocId p = some a → OverFree D (cellsOf w) g a) :
    Live D (w, ⟨g.held ++ [(i, staticB p n)], g.over⟩) := by
  obtain ⟨hinv, harc, hok⟩ := hl
  have hh : (⟨g.held ++ [(i, staticB p n)], g.over⟩ : Ghost).handles =
      g.handles ++ [staticB p n] := by
    simp [Ghost.handles]
  refine ⟨?_, ?_, hok⟩
  · show Rep.Inv D (cellsLess D (cellsOf w) g.over)
      (⟨g.held ++ [(i, staticB p n)], g.over⟩ : Ghost).handles = true
    rw [hh]
    exact inv_static hinv hrep hfd hfs
  · change arcsOk D (cellsOf w) g = true at harc
    show arcsOk D (cellsOf w) ⟨g.held ++ [(i, staticB p n)], g.over⟩ = true
    have hr1 : ∀ c, arcRefs (g.held ++ [(i, staticB p n)] ++ g.over) c =
        arcRefs (g.held ++ g.over) c := fun c => by
      unfold arcRefs
      simp [List.filter_append, staticB]
    have hr2 : ∀ c, arcRefs (g.held ++ [(i, staticB p n)]) c = arcRefs g.held c :=
      fun c => arcRefs_token g.held (i, staticB p n) rfl c
    unfold arcsOk at harc ⊢
    rw [Bool.and_eq_true] at harc ⊢
    refine ⟨?_, overApart_mono harc.2 (fun _ h => h)
      (fun e he => overStays_same ((overApart_iff.mp harc.2).2 e he)) (Nat.le_refl _)
      fun y hy => ?_⟩
    rotate_left
    · rw [hh, heldClaims_append] at hy
      rcases List.mem_append.mp hy with hy | hy
      · exact .inl hy
      · -- the view of the static Bytes lies in a cell no reference past the limit claims
        have hy' : y ∈ claimsH D (cellsOf w) (staticB p n) := by
          simpa [heldClaims] using hy
        have hc := mem_footH_of_claim hy'
        cases hpa : allocId p with
        | none => simp [footH, bytesCells, staticB, hpa] at hc
        | some a0 =>
          have h1 : y.1 = a0 := by simpa [footH, bytesCells, staticB, hpa] using hc
          rw [h1]
          exact .inr (.inr (hfree a0 hpa))
    rw [List.all_eq_true] at harc ⊢
    intro e he
    simp only [List.mem_append, List.mem_singleton] at he
    rcases e with ⟨j, y⟩
    rcases he with (he | he) | he
    · have h0 := harc.1 (j, y) (List.mem_append_left _ he)
      cases y with
      | arc c => simp only [hr1, hr2] at h0 ⊢; exact h0
      | weak c => simp only [hr1] at h0 ⊢; exact h0
      | _ => rfl
    · cases he
      rfl
    · have h0 := harc.1 (j, y) (List.mem_append_right _ he)
      cases y with
      | arc c => simp only [hr1, hr2] at h0 ⊢; exact h0
      | weak c => simp only [hr1] at h0 ⊢; exact h0
      | _ => rfl

/-- `Bytes::new` is valid with every valid list of handles. -/
theorem bufs_new {w : World} {hs : List Handle} (hb : Bufs w hs) :
    Bufs w (.bytes RawBytes.Bytes.new :: hs) := by
  obtain ⟨⟨i, g, hl, ho, rest, hp⟩, hcn⟩ := hb
  refine ⟨⟨i, ⟨g.held ++ [(i, staticH 1)], g.over⟩,
    live_static hl (repH_static (D' := D) (by decide) (by decide)) (fun a ha => by cases ha)
      (fun a ha => by cases ha) (fun a ha => by cases ha), ho, rest, ?_⟩, by canons⟩
  show ((i, staticH 1) :: (entries i hs ++ rest)).Perm (g.held ++ [(i, staticH 1)])
  exact (List.perm_append_singleton _ _).symm.trans (hp.append_right _)

/-! ## The steps of the generated code -/

theorem usize_sub_pure {x y : Usize} (h : y.val.toNat ≤ x.val.toNat) :
    Usize.sub x y = pure ⟨(x.val.toNat - y.val.toNat).toUInt64⟩ := by
  show RInt.check (RInt.toInt x - RInt.toInt y) = _
  have hx := x.val.toNat_lt
  have hr : RInt.InRange Usize (RInt.toInt x - RInt.toInt y) := by
    rw [toInt_usize', toInt_usize']
    constructor <;> simp [RInt.minVal, RInt.maxVal, RInt.lo, RInt.hi] <;> omega
  unfold RInt.check
  rw [ite_eq_left_iff.mpr (fun h' => absurd hr h')]
  have e := RInt.toInt_ofInt_of_inRange (T := Usize) hr
  generalize (RInt.ofInt (RInt.toInt x - RInt.toInt y) : Usize) = z at e ⊢
  rcases z with ⟨v⟩
  rw [toInt_usize', toInt_usize', toInt_usize'] at e
  have hv : v.toNat = x.val.toNat - y.val.toNat := by
    have : (v.toNat : Int) = (x.val.toNat : Int) - (y.val.toNat : Int) := e
    omega
  congr 2
  apply UInt64.toNat_inj.mp
  have hU : UInt64.size = 2 ^ 64 := rfl
  rw [UInt64.toNat_ofNat_of_lt' (by omega), hv]

theorem usize_add_pure {x y : Usize} (h : x.val.toNat + y.val.toNat < 2 ^ 64) :
    Usize.add x y = pure ⟨(x.val.toNat + y.val.toNat).toUInt64⟩ := by
  show RInt.check (RInt.toInt x + RInt.toInt y) = _
  have hr : RInt.InRange Usize (RInt.toInt x + RInt.toInt y) := by
    rw [toInt_usize', toInt_usize']
    constructor <;> simp [RInt.minVal, RInt.maxVal, RInt.lo, RInt.hi] <;> omega
  unfold RInt.check
  rw [ite_eq_left_iff.mpr (fun h' => absurd hr h')]
  have e := RInt.toInt_ofInt_of_inRange (T := Usize) hr
  generalize (RInt.ofInt (RInt.toInt x + RInt.toInt y) : Usize) = z at e ⊢
  rcases z with ⟨v⟩
  rw [toInt_usize', toInt_usize', toInt_usize'] at e
  have hv : v.toNat = x.val.toNat + y.val.toNat := by
    have : (v.toNat : Int) = (x.val.toNat : Int) + (y.val.toNat : Int) := e
    omega
  congr 2
  apply UInt64.toNat_inj.mp
  rw [UInt64.toNat_ofNat_of_lt' h, hv]

theorem addrOf_toNat {p : Ptr} (h : p.address < 2 ^ 64) : (addrOf p).val.toNat = p.address :=
  usize_toNat h

/-- The static path: the empty owner word and readable bytes. The code reads the view, makes a
`'static` slice of it, then drops the `IoBuf`, which a panic of the first two would drop as it
unwinds. -/
theorem from_bytes_static_eq {w : World} {b : IoBuf} (h0 : b.len.val.toNat ≠ 0)
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some (.addr 0)) (Q : Post RawBytes.Bytes) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) Q w =
      wp (do
        let v ← M.unwinding [core.mem.drop_glue b] (fromRawParts b.ptr b.len.val.toNat)
        let y ← M.unwinding [core.mem.drop_glue b] (Bytes.fromStatic v)
        core.mem.drop_glue b
        pure y) Q w := by
  show wp (Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from» b) Q w = _
  unfold Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from»
  simp only [bind_assoc, pure_bind]
  rw [buf_is_empty_eq]
  simp only [pure_bind, M.unwinding_pure]
  have hb0 : (blen b == 0) = false := by simp [blen, h0]
  rw [hb0]
  simp only [Bool.false_eq_true, ↓reduceIte]
  rw [wp_bind, wp_ownerCell_get _ hcw]
  simp only [Post.bind_ok, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil,
    descriptor_eq, is_empty_eq, Ptr.address, Nat.zero_mod, pure_bind,
    Nat.zero_ne_one, ↓reduceIte, core.option.Option.is_none, Option.isNone_none, beq_self_eq_true,
    core.mem.drop_glue_if]

/-- The descriptor path: `Bytes::from_owner` over the word, and no drop. -/
theorem from_bytes_desc_eq {w : World} {b : IoBuf} {d : Nat} (h0 : b.len.val.toNat ≠ 0)
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some (.addr d)) (hd : d % 2 = 1)
    (Q : Post RawBytes.Bytes) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) Q w =
      wp (Owner.into_bytes ⟨.addr d⟩ b.ptr b.len) Q w := by
  show wp (Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from» b) Q w = _
  unfold Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from»
  simp only [bind_assoc, pure_bind]
  rw [buf_is_empty_eq]
  simp only [pure_bind, M.unwinding_pure]
  have hb0 : (blen b == 0) = false := by simp [blen, h0]
  rw [hb0]
  simp only [Bool.false_eq_true, ↓reduceIte]
  rw [wp_bind, wp_ownerCell_get _ hcw]
  simp only [Post.bind_ok, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil,
    descriptor_eq, Ptr.address, hd, pure_bind, ↓reduceIte,
    core.option.Option.is_none, Option.isNone_some, Bool.false_eq_true, bind_pure,
    core.mem.drop_glue_if]

/-- The record paths: the code reads the record's storage through the word. Under `External`
storage it slices the kept `Bytes` at the view's offset (no underflow, no overflow when the view
lies after the kept one and its end fits a `usize`), then drops the `IoBuf`. Under `Native`
storage it is `Bytes::from_owner` over the word. -/
theorem from_bytes_record_eq {w : World} {b : IoBuf} {word : Ptr} {r : Nat} {rv : RecordV}
    (h0 : b.len.val.toNat ≠ 0)
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, rv)) (Q : Post RawBytes.Bytes) :
    ∃ rg : Record, storageV rg.storage = rv.storage ∧
    (∀ ib, rg.storage = .External ib → ib.ptr.address ≤ b.ptr.address → b.ptr.address < 2 ^ 64 →
      b.ptr.address - ib.ptr.address + b.len.val.toNat < 2 ^ 64 →
      wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) Q w =
        wp (do
          let ret ← M.unwinding [core.mem.drop_glue b] (ib.slice (b.ptr.address - ib.ptr.address)
            (some (b.ptr.address - ib.ptr.address + b.len.val.toNat)))
          core.mem.drop_glue b
          pure ret) Q w) ∧
    (∀ base l, rg.storage = .Native base l →
      wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) Q w =
        wp (Owner.into_bytes ⟨word⟩ b.ptr b.len) Q w) := by
  obtain ⟨b0, x, val, rg, rfl, hx, hl, hb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrec
  refine ⟨rg, hst, ?_⟩
  have gs : ∀ Q : Post Storage, wp (Ref.get (Ref.field (Ref.ofPtr (R := Record)
      RECORD_TAG (.into r b0 40 0)) fun v => v.storage)) Q w = Q.ok rg.storage w :=
    fun Q => by rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have gv : ∀ (Q' : Post RawBytes.Bytes) (f : Record → Option RawBytes.Bytes) (t : RawBytes.Bytes),
      f rg = some t →
      wp (Ref.get (⟨.into r b0 40 0, RECORD_TAG, f⟩ : Ref Record RawBytes.Bytes)) Q' w =
        Q'.ok t w :=
    fun Q' f t hf => by
      rw [wp_ref_get (⟨.into r b0 40 0, RECORD_TAG, f⟩ : Ref Record RawBytes.Bytes)
        rfl rfl hx hl hb hc hd Q']
      dsimp only
      rw [hf]
  have hpre : wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) Q w =
      wp (match rg.storage with
        | .External _ => do
          let r4 ← Ref.get (⟨.into r b0 40 0, RECORD_TAG, fun v => match v.storage with
            | .External x0 => some x0 | _ => none⟩ : Ref Record RawBytes.Bytes)
          let t56 ← M.unwinding [core.mem.drop_glue b] (Usize.sub (addrOf b.ptr) (addrOf r4.asPtr))
          let t57 ← M.unwinding [core.mem.drop_glue b] (Usize.add t56 b.len)
          let r5 ← Ref.get (⟨.into r b0 40 0, RECORD_TAG, fun v => match v.storage with
            | .External x0 => some x0 | _ => none⟩ : Ref Record RawBytes.Bytes)
          let ret ← M.unwinding [core.mem.drop_glue b] (r5.slice t56.val.toNat (some t57.val.toNat))
          core.mem.drop_glue b
          pure ret
        | _ => Owner.into_bytes ⟨.into r b0 40 0⟩ b.ptr b.len) Q w := by
    show wp (Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from» b) Q w = _
    unfold Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from»
    simp only [bind_assoc, pure_bind]
    rw [buf_is_empty_eq]
    simp only [pure_bind, M.unwinding_pure]
    have hb0 : (blen b == 0) = false := by simp [blen, h0]
    rw [hb0]
    simp only [Bool.false_eq_true, ↓reduceIte]
    rw [wp_bind, wp_ownerCell_get _ hcw]
    simp only [Post.bind_ok, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil,
      descriptor_record hrec, is_empty_record hrec, pure_bind,
      Bool.false_eq_true, ↓reduceIte, core.option.Option.is_none, Option.isNone_none]
    unfold Owner.storage Owner.record
    simp only [is_empty_record hrec, pure_bind, Bool.false_eq_true, ↓reduceIte, M.unwinding_pure,
      M.unwinding_cons_pure, M.unwinding_nil, core.mem.drop_glue_if]
    rw [wp_bind, gs]
    simp only [Post.bind_ok]
    cases rg.storage with
    | Native base l => simp only [bind_pure]
    | External ib => rfl
  refine ⟨fun ib hs h1 h64 h2 => ?_, fun base l hs => ?_⟩
  · rw [hpre, hs]
    simp only []
    rw [wp_bind, gv _ _ ib (by simp [hs])]
    simp only [Post.bind_ok, RawBytes.Bytes.asPtr]
    have hib : ib.ptr.address < 2 ^ 64 := by omega
    have hU : UInt64.size = 2 ^ 64 := rfl
    rw [usize_sub_pure (by rw [addrOf_toNat h64, addrOf_toNat hib]; exact h1)]
    simp only [pure_bind, addrOf_toNat h64, addrOf_toNat hib, M.unwinding_pure]
    rw [usize_add_pure (by rw [UInt64.toNat_ofNat_of_lt' (by omega)]; exact h2)]
    simp only [pure_bind, M.unwinding_pure,
      UInt64.toNat_ofNat_of_lt' (show b.ptr.address - ib.ptr.address < 2 ^ 64 by omega)]
    rw [wp_bind, gv _ _ ib (by simp [hs])]
    simp only [Post.bind_ok, UInt64.toNat_ofNat_of_lt' h2]
  · rw [hpre, hs]

/-- What `into_bytes_view` promises (Std/BufferLawsBytes.lean), over the `Bytes` of the
generated code, with what `into_bytes_fresh` (Std/BufferLawsGuar.lean) promises: the new `Bytes`
reaches cells of `b` or new cells. -/
def intoBytesPost (w : World) (b : IoBuf) (hs : List Handle) : Post RawBytes.Bytes where
  ok y w' := Bufs w' (.bytes y :: hs) ∧ view w' (.bytes y) = view w (.buf b)
    ∧ Spared hs w w' ∧ Unmoved hs w w' ∧ FootFrom (foot w [.buf b]) w w' [.bytes y]
  crash w' := Stays (foot w [.buf b]) w w'

/--
`into_bytes_view` on the empty path: an `IoBuf` of length 0 gives `Bytes::new`, valid with the
other handles, showing the same (empty) bytes and reaching no cell, and the drop of the `IoBuf`
spares the others.
Premises: the handle is valid with `hs`, and its length is 0.
Outcomes: ok only. No panic, no UB, no crash, no divergence.
-/
theorem into_bytes_view_empty {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) (h0 : b.len = 0) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) (intoBytesPost w b hs) w := by
  rw [into_bytes_empty b h0, wp_bind]
  refine wp_mono (drop_buf_law hb) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro _ w' ⟨hb', hsp, hun⟩
  simp only [Post.bind_ok, wp_pure]
  refine ⟨bufs_new hb', ?_, hsp, hun, fun c hc => ?_⟩
  · have hl : b.len.val.toNat = 0 := by rw [h0]; rfl
    simp [view, Handle.h, viewBytes, bytesAt, hl, RawBytes.Bytes.new]
  · simp [foot, footOf, Handle.h, footH, bytesCells, RawBytes.Bytes.new, Ptr.dangling,
      allocId] at hc

end Commonware.LawProof
