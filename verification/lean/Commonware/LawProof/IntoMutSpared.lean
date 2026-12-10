import Commonware.LawProof.IntoMut
import Commonware.LawProof.DropBufNative
import Commonware.LawProof.Transfer
import Commonware.LawProof.MutOver
import Commonware.LawProof.SliceLaw
import Commonware.LawProof.Writes

/-!
# `From<IoBuf> for IoBufMut` reuses the block: `into_mut_spared` over the generated code

`IoBuf::try_into_mut` hands the block of the `IoBuf` to the new `IoBufMut` when the `IoBuf` is
its only handle. Nothing is written: the `IoBuf` ends without its drop (`ManuallyDrop`), its
owner cell is left, and the `IoBufMut` keeps the word itself.

```text
 owner word of b          the IoBufMut                         its capacity
 descriptor d, tail t     view of b, d without its tail        len + t
 native record, count 1   view of b, the same record word      block size - view offset
 anything else            the copy of IoBuf.lean, then b drops
```

`Inv` after the swap (`inv_unswap`) reads the same records, counts and blocks, and the owner cell
leaves its lists. The `IoBufMut` owns its block alone, so no other view may lie there. A
descriptor's block was the `IoBuf`'s alone already. A record that counts 1 has one token, so its
claim is the only claim on its block (`native_sole`). No reference past the limit counts in that
record: `is_unique` read the raw count 1, and the count `Inv` sees is that count less the
references past the limit, and at least the one token (`native_one`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- A tail below `2 ^ 17` fills bits 7 to 23, which the complement of the tail mask clears. -/
theorem tailBits_and_notMask {t : Nat} (ht : t < 2 ^ 17) :
    t * 128 &&& (2 ^ 64 - 1 - 16777088) = 0 := by
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_and, Nat.zero_testBit]
  by_cases h24 : 24 ≤ i
  · have := Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (show t * 128 < 2 ^ 24 by omega)
      (Nat.pow_le_pow_right (by decide) h24))
    rw [this, Bool.false_and]
  · by_cases h7 : 7 ≤ i
    · have key : ∀ j, j < 24 → 7 ≤ j → (2 ^ 64 - 1 - 16777088 : Nat).testBit j = false := by
        decide
      rw [key i (by omega) h7, Bool.and_false]
    · rw [show t * 128 = t * 2 ^ 7 by rfl, Nat.testBit_mul_two_pow]
      simp only [show ¬ (7 ≤ i) from h7, decide_false, Bool.false_and]

/-- The complement of the tail mask clears the tail field of a descriptor word. -/
theorem and_notMask_eq {d : Nat} (hd : d < 2 ^ 64) :
    d &&& (2 ^ 64 - 1 - 16777088) = d - (unpack64 d).tail * 128 := by
  unfold unpack64
  dsimp only
  have h0 : (d - d / 2 ^ 7 % 2 ^ 17 * 128) / 2 ^ 7 % 2 ^ 17 = 0 := by omega
  have e : d = (d - d / 2 ^ 7 % 2 ^ 17 * 128) ||| d / 2 ^ 7 % 2 ^ 17 * 128 := by
    rw [or_tail h0 (by omega)]; omega
  conv => lhs; rw [e]
  rw [Nat.and_or_distrib_right, and_notMask (by omega) h0,
    tailBits_and_notMask (by omega), Nat.or_zero]

/-- A descriptor word without its tail field has the same size and alignment and no tail. -/
theorem unpack_clear (d : Nat) :
    unpack64 (d - (unpack64 d).tail * 128) = ⟨(unpack64 d).size, (unpack64 d).align, 0⟩ := by
  unfold unpack64
  dsimp only
  have e1 : (d - d / 2 ^ 7 % 2 ^ 17 * 128) / 2 ^ 24 = d / 2 ^ 24 := by omega
  have e2 : (d - d / 2 ^ 7 % 2 ^ 17 * 128) / 2 % 2 ^ 6 = d / 2 % 2 ^ 6 := by omega
  have e3 : (d - d / 2 ^ 7 % 2 ^ 17 * 128) / 2 ^ 7 % 2 ^ 17 = 0 := by omega
  rw [e1, e2, e3]

/-- The generated `Descriptor::tail` reads the tail field. Ok only. -/
theorem desc_tail_eq {d : Nat} (hd64 : d < 2 ^ 64) :
    Descriptor.tail ⟨addrOf (.addr d)⟩ = pure ⟨UInt64.ofNat (unpack64 d).tail⟩ := by
  unfold Descriptor.tail
  rw [show addrOf (.addr d) = ⟨UInt64.ofNat d⟩ from rfl]
  dsimp only
  rw [fields_eq, show (UInt64.ofNat d).toNat = d from UInt64.toNat_ofNat_of_lt' hd64, pure_bind]
  rfl

/-- The generated `Descriptor::without_tail` clears the tail field. Ok only. -/
theorem without_tail_eq {d : Nat} (hd64 : d < 2 ^ 64) :
    Descriptor.without_tail ⟨addrOf (.addr d)⟩ =
      pure ⟨addrOf (.addr (d - (unpack64 d).tail * 128))⟩ := by
  unfold Descriptor.without_tail FORMAT FORMAT_64
  simp only [pure_bind, tail_mask_eq, toUsize_eq]
  congr 2
  show (⟨UInt64.ofNat d &&& ~~~(UInt64.ofNat 16777088)⟩ : Usize) = ⟨UInt64.ofNat _⟩
  congr 1
  apply UInt64.toNat_inj.mp
  rw [UInt64.toNat_and, UInt64.toNat_not, UInt64.toNat_ofNat', UInt64.toNat_ofNat',
    UInt64.toNat_ofNat', Nat.mod_eq_of_lt hd64]
  rw [show UInt64.size - 1 - 16777088 % 2 ^ 64 = 2 ^ 64 - 1 - 16777088 from rfl,
    and_notMask_eq hd64, show (Ptr.addr (d - (unpack64 d).tail * 128)).address =
      d - (unpack64 d).tail * 128 from rfl, Nat.mod_eq_of_lt (by omega)]

/-- An `IoBuf` view under a descriptor word is an `IoBufMut` view under the descriptor without
its tail, whose spare capacity is the tail. -/
theorem repMut_of_buf_desc {v : World} {a bb s o n d : Nat}
    (h : repBuf D v (.into a bb s o) n (.addr d) = true) (hd : d % 2 = 1) :
    repMut D v (.into a bb s o) n (n + (unpack64 d).tail)
      (.addr (d - (unpack64 d).tail * 128)) = true := by
  obtain ⟨m, rfl⟩ : ∃ m, d = m + 1 := ⟨d - 1, by omega⟩
  have hc : repBufCore D v (.into a bb s o) n (.addr (m + 1)) = true := by
    unfold repBuf at h
    simpa [recordAt] using h
  rw [repBufCore_desc_eq] at hc
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hc
  obtain ⟨hprov, ⟨⟨⟨⟨⟨-, hd64⟩, hhb⟩, hsz⟩, hoe⟩, hby⟩⟩ := hc
  have ht : (unpack64 (m + 1)).tail = (m + 1) / 2 ^ 7 % 2 ^ 17 := rfl
  have hu := unpack_clear (m + 1)
  obtain ⟨m0, hm0⟩ : ∃ m0, m + 1 - (unpack64 (m + 1)).tail * 128 = m0 + 1 :=
    ⟨m + 1 - (unpack64 (m + 1)).tail * 128 - 1, by omega⟩
  rw [hm0, repMut_desc_eq, ← hm0, hu]
  simp only [hprov, hhb, hby, Bool.and_true, Bool.and_eq_true, beq_iff_eq,
    decide_eq_true_eq, beq_self_eq_true]
  omega


/-- The generated `Into<Owner>` of a descriptor gives back its word. Ok only. -/
theorem into_desc_eq {d : Nat} (hd64 : d < 2 ^ 64) :
    (core.convert.Into.into (Self := Descriptor) (T := Owner) ⟨addrOf (.addr d)⟩ : M Owner) =
      pure ⟨.addr d⟩ :=
  from_desc_eq hd64

/-- `From<IoBuf> for IoBufMut` at a descriptor word: the `IoBufMut` of the same view, whose
spare capacity is the tail and whose word is the descriptor without its tail. It reads the owner
cell and writes nothing.
Premises: the owner cell holds an odd word below `2 ^ 64`. Outcomes: ok only. -/
theorem wp_into_mut_desc {w : World} {b : IoBuf} {d : Nat}
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some (.addr d)) (hd : d % 2 = 1)
    (hd64 : d < 2 ^ 64) (Q : Post IoBufMut) :
    wp (core.convert.From.«from» (Self := IoBufMut) b) Q w =
      Q.ok ⟨b.ptr, b.len, ⟨b.len.val + UInt64.ofNat (unpack64 d).tail⟩,
        ⟨.addr (d - (unpack64 d).tail * 128)⟩⟩ w := by
  show wp (IoBufMut.From_commonware_runtime_iobuf_buf_IoBuf.«from» b) Q w = _
  unfold IoBufMut.From_commonware_runtime_iobuf_buf_IoBuf.«from» IoBuf.try_into_mut
  simp only [bind_assoc, pure_bind]
  rw [wp_bind, wp_ownerCell_get _ hcw]
  simp only [Post.bind_ok, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil,
    descriptor_eq, Ptr.address, hd, ↓reduceIte, pure_bind, bind_assoc,
    desc_tail_eq hd64, without_tail_eq hd64, core.num.Usize.wrapping_add_eq]
  rw [into_desc_eq (by omega)]
  simp only [pure_bind, core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte, wp_pure,
    M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]

/-- `From<IoBuf> for IoBufMut` at a native record whose raw count is 1: the `IoBufMut` of the
same view and word, whose capacity runs from the view to the end of the block. It reads the owner
cell, the record and its count, and writes nothing.
Premises: the record keeps block `a` of `s` bytes at `bb`, which ends below `2 ^ 64`, and the
view starts at offset `o` and ends in the block. Outcomes: ok only: the checked subtraction,
`expect` and both asserts pass. -/
theorem wp_into_mut_native {w : World} {b : IoBuf} {word : Ptr} {r : Nat} {refs : Atomic Usize}
    {a bb s o : Nat} {lay : Layout}
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, ⟨refs, .native (.into a bb s 0) lay⟩))
    (hu : cellAs (T := Usize) w refs.id = some 1)
    (hp : b.ptr = .into a bb s o) (hs : s = lay.size) (hon : o + b.len.val.toNat ≤ s)
    (hfit : bb + s < 2 ^ 64) {Q : Post IoBufMut}
    (hq : ∀ c : Usize, c.val.toNat = s - o → Q.ok ⟨b.ptr, b.len, c, ⟨word⟩⟩ w) :
    wp (core.convert.From.«from» (Self := IoBufMut) b) Q w := by
  have hU : UInt64.size = 2 ^ 64 := rfl
  obtain ⟨b0, x, val, rg, rfl, hx, hl, hb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrec
  have hrg : rg.storage = .Native (.into a bb s 0) lay := by
    cases h : rg.storage with
    | Native b' l' => rw [h] at hst; cases hst; rfl
    | External _ => rw [h] at hst; cases hst
  have gs : ∀ Q : Post Storage, wp (Ref.get (Ref.field (Ref.ofPtr (R := Record)
      RECORD_TAG (.into r b0 40 0)) fun v => v.storage)) Q w = Q.ok rg.storage w :=
    fun Q => by rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
      wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b0 40 0))
        fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have hu' : cellAs (T := Usize) w rg.refs.id = some 1 := by rw [hrefs]; exact hu
  show wp (IoBufMut.From_commonware_runtime_iobuf_buf_IoBuf.«from» b) Q w
  unfold IoBufMut.From_commonware_runtime_iobuf_buf_IoBuf.«from» IoBuf.try_into_mut
  simp only [bind_assoc, pure_bind]
  rw [wp_bind, wp_ownerCell_get _ hcw]
  simp only [Post.bind_ok, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil,
    descriptor_record hrec, is_empty_record hrec, pure_bind,
    Bool.false_eq_true, ↓reduceIte]
  unfold Owner.storage Owner.record
  simp only [is_empty_record hrec, pure_bind, Bool.false_eq_true, ↓reduceIte, bind_assoc,
    M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
  rw [wp_bind, gs]
  simp only [Post.bind_ok, hrg, bind_assoc]
  rw [wp_bind, gs]
  simp only [Post.bind_ok, hrg, bind_assoc]
  rw [wp_bind, gs]
  simp only [Post.bind_ok, hrg, bind_assoc]
  unfold Owner.is_unique Owner.refs Owner.record
  simp only [pure_bind, bind_assoc]
  rw [wp_bind, wp_unwinding_of_ok (fun Q => by
    rw [wp_bind, gf]; simp only [Post.bind_ok]; rw [wp_bind, wp_load_usize _ hu' _ rfl]
    simp only [Post.bind_ok, wp_pure]
    rfl)]
  simp only [Post.bind_ok, beq_self_eq_true, ↓reduceIte, bind_assoc, core.mem.drop_glue_if,
    Bool.false_eq_true, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
  have hca : core.num.Usize.checked_sub (addrOf b.ptr) (addrOf (.into a bb s 0)) =
      pure (some (usize o)) := by
    rw [hp]
    unfold core.num.Usize.checked_sub addrOf usize Ptr.address
    have h1 : (bb + 0).toUInt64 ≤ (bb + o).toUInt64 := by
      rw [UInt64.le_iff_toNat_le, UInt64.toNat_ofNat_of_lt' (by omega),
        UInt64.toNat_ofNat_of_lt' (by omega)]
      omega
    simp only [h1, ↓reduceIte]
    congr 3
    apply UInt64.toNat_inj.mp
    rw [UInt64.toNat_sub_of_le _ _ h1, UInt64.toNat_ofNat_of_lt' (by omega),
      UInt64.toNat_ofNat_of_lt' (by omega), UInt64.toNat_ofNat_of_lt' (by omega)]
    omega
  have hsz : lay.sizeU.val.toNat = s := by
    rw [hs]; exact UInt64.toNat_ofNat_of_lt' (by omega)
  have ho : (usize o).val.toNat = o := usize_toNat (by omega)
  simp only [hca, pure_bind, core.option.Option.expect, usize_le, hsz, ho,
    show o ≤ s by omega, decide_true, ↓reduceIte, bind_assoc, core.mem.drop_glue_if,
    Bool.false_eq_true, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
  rw [wp_bind]
  refine wp_usize_sub_of (by rw [hsz, ho]; omega) fun z hz => ?_
  rw [hsz, ho] at hz
  simp only [Post.bind_ok, hz, show b.len.val.toNat ≤ s - o by omega, decide_true,
    ↓reduceIte, pure_bind, wp_pure, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
  exact hq z hz


section Unswap

variable {D' : Decoders} {v : World} {l : List H} {p : Ptr} {n cap : Nat} {c : Atomic Ptr}
  {word word' : Ptr}

/-- `Separate` after the `IoBuf` at the head becomes an `IoBufMut` with the same blocks, counts
and records: the owner cell of the `IoBuf` leaves the lists. -/
theorem separate_unswap (hs : Separate D' v (.buf p n c :: l) = true)
    (hbl : (claims D' v (.bufMut p n cap word' :: l)).map (·.2) =
      (claims D' v (.buf p n c :: l)).map (·.2))
    (hcc : countCells D' v (.bufMut p n cap word' :: l) = countCells D' v (.buf p n c :: l))
    (hre : records D' v (.bufMut p n cap word' :: l) = records D' v (.buf p n c :: l)) :
    Separate D' v (.bufMut p n cap word' :: l) = true := by
  have hoc : ownerCells (H.buf p n c :: l) = c.id :: ownerCells (H.bufMut p n cap word' :: l) :=
    rfl
  have hac : arcCells (H.bufMut p n cap word' :: l) = arcCells (H.buf p n c :: l) := rfl
  have hva : (H.bufMut p n cap word' :: l).filterMap viewAlloc =
      (H.buf p n c :: l).filterMap viewAlloc := by
    simp only [List.filterMap_cons, viewAlloc_buf, viewAlloc_bufMut]
  unfold Separate at hs ⊢
  simp only [hbl, hcc, hre, hac, hva]
  rw [hoc] at hs
  simp only [Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    Bool.not_eq_true', List.cons_append] at hs ⊢
  obtain ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩ := hs
  simp only [allDistinct, Bool.and_eq_true] at h3
  refine ⟨⟨⟨⟨⟨h1, h2⟩, h3.2⟩, fun x hx => h4 x (List.mem_cons_of_mem _ hx)⟩, ?_⟩, ?_⟩
  · exact h5
  · intro x hx
    refine contains_false_sub (fun y hy => ?_) (h6 x ?_)
    · exact (((List.Sublist.refl _).append (List.sublist_cons_self _ _)).append
        (List.Sublist.refl _)).subset hy
    · exact hx

/-- `disjoint` after the head is replaced by a handle that reaches the same views, when the block
the new head owns alone lies in no other handle's views. -/
theorem disjoint_unswap {x z : H} (hd : disjoint D' v (x :: l) = true)
    (hview : viewAllocs D' v z = viewAllocs D' v x)
    (hsole : ∀ a, soleAlloc v z = some a →
      ∀ (j : Nat) (y : H), l[j]? = some y → a ∉ viewAllocs D' v y) :
    disjoint D' v (z :: l) = true := by
  apply disjoint_of_pairs
  intro i j hi hj ei ej hij a ha
  have hx0 : (x :: l)[0]? = some x := rfl
  cases i with
  | zero =>
    simp only [List.getElem?_cons_zero, Option.some.injEq] at ei
    subst ei
    cases j with
    | zero => exact absurd rfl hij
    | succ j => exact hsole a ha j hj (by simpa using ej)
  | succ i =>
    have ei' : (x :: l)[i + 1]? = some hi := by simpa using ei
    cases j with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at ej
      subst ej
      rw [hview]
      exact disjoint_pair hd ei' hx0 hij ha
    | succ j => exact disjoint_pair hd ei' (by simpa using ej) hij ha

/-- (S) `Inv` after the `IoBuf` at the head becomes an `IoBufMut` over the same view whose word
has the token of the `IoBuf`'s word: the same record word, or a descriptor where the `IoBuf` held
one. The block the `IoBufMut` owns alone lies in no other view (`hsole`). -/
theorem inv_unswap (hinv : Rep.Inv D' v (.buf p n c :: l) = true)
    (hcell : cellAs (T := Ptr) v c.id = some word)
    (hid : recordId (some word') = recordId (some word))
    (hrec : recordAt D' v word' = recordAt D' v word)
    (hd : isDesc (some word') = isDesc (some word))
    (hrz : repMut D' v p n cap word' = true)
    (hsole : ∀ a, soleAlloc v (.bufMut p n cap word') = some a →
      ∀ (j : Nat) (y : H), l[j]? = some y → a ∉ viewAllocs D' v y) :
    Rep.Inv D' v (.bufMut p n cap word' :: l) = true := by
  obtain ⟨hreps, hco, hsh, hdis, hsep⟩ := inv_parts hinv
  have hxb : namedOf (H.buf p n c) = none := rfl
  have hzb : namedOf (H.bufMut p n cap word') = none := rfl
  have hxw : wordOf v (H.buf p n c) = some word := hcell
  have hzw : wordOf v (H.bufMut p n cap word') = some word' := rfl
  have hzi : innerOf D' v (.bufMut p n cap word') = none := innerOf_mut hrz
  have hxi : innerOf D' v (.buf p n c) = none := by
    have e : (wordOf v (H.buf p n c)).bind (recordAt D' v) =
        (wordOf v (H.bufMut p n cap word')).bind (recordAt D' v) := by
      rw [hzw, hxw]; exact hrec.symm
    unfold innerOf at hzi ⊢
    rw [e]
    exact hzi
  have hva : viewAlloc (H.bufMut p n cap word') = viewAlloc (H.buf p n c) := by
    rw [viewAlloc_buf, viewAlloc_bufMut]
  have hdb : descBlock v (H.bufMut p n cap word') = descBlock v (H.buf p n c) := by
    unfold descBlock
    rw [hzw, hxw, hd, hva]
  have hbl : (claims D' v (.bufMut p n cap word' :: l)).map (·.2) =
      (claims D' v (.buf p n c :: l)).map (·.2) := by
    rw [claims_blocks, claims_blocks, ownerViews_cons hzb hzi, ownerViews_cons hxb hxi,
      records_swap hxb hzb hxi hzi hzw hxw hrec, allBytes_cons hzb hzi, allBytes_cons hxb hxi]
    simp only [List.filterMap_cons, hdb]
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  refine ⟨⟨⟨⟨fun y hy => ?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩
  · rcases List.mem_cons.mp hy with rfl | hy
    · exact hrz
    · exact hreps y (List.mem_cons_of_mem _ hy)
  · rw [countsOk_swap hxb hzb hxi hzi hzw hxw hid hrec]
    exact hco
  · unfold sharesOk at hsh ⊢
    rw [allBytes_cons hzb hzi]
    rw [allBytes_cons hxb hxi] at hsh
    exact hsh
  · exact disjoint_unswap hdis (viewAllocs_swap hxb hzb hxi hzi hva) hsole
  · exact separate_unswap hsep hbl (countCells_swap hxb hzb hxi hzi hzw hxw hrec)
      (records_swap hxb hzb hxi hzi hzw hxw hrec)

end Unswap

/-- `arcsOk` after a held handle that is no `Arc` is replaced by another that is none, each of
whose claims was a held claim or lies on a cell that no reference past the limit claims. -/
theorem arcsOk_unswap {v : World} {held over : List (Nat × H)} {i : Nat} {x z : H}
    (hxa : arcCell x = none) (hza : arcCell z = none)
    (hcl : ∀ y ∈ claimsH D v z, y ∈ heldClaims D v (x :: held.map (·.2)) ∨
      OverFree D v ⟨(i, x) :: held, over⟩ y.1)
    (h : arcsOk D v ⟨(i, x) :: held, over⟩ = true) :
    arcsOk D v ⟨(i, z) :: held, over⟩ = true := by
  have hr : ∀ c, arcRefs ((i, z) :: held ++ over) c = arcRefs ((i, x) :: held ++ over) c :=
    fun c => by
      rw [List.cons_append, List.cons_append, arcRefs_cons_none hza, arcRefs_cons_none hxa]
  have hr' : ∀ c, arcRefs ((i, z) :: held) c = arcRefs ((i, x) :: held) c := fun c => by
    rw [arcRefs_cons_none hza, arcRefs_cons_none hxa]
  have hhz : (⟨(i, z) :: held, over⟩ : Ghost).handles = z :: held.map (·.2) := rfl
  have hhx : (⟨(i, x) :: held, over⟩ : Ghost).handles = x :: held.map (·.2) := rfl
  unfold arcsOk at h ⊢
  simp only [Bool.and_eq_true, List.all_eq_true] at h ⊢
  obtain ⟨h1, h2⟩ := h
  refine ⟨fun e he => ?_, ?_⟩
  · rw [List.cons_append, List.mem_cons] at he
    rcases he with rfl | he
    · cases z <;> simp_all [arcCell]
    · have := h1 e (by rw [List.cons_append]; exact List.mem_cons_of_mem _ he)
      rcases e with ⟨j, y⟩
      cases y <;> simp_all
  · refine overApart_mono h2 (fun _ h => h)
      (fun e he => overStays_same ((overApart_iff.mp h2).2 e he)) (Nat.le_refl _) fun y hy => ?_
    rw [hhz, heldClaims_cons] at hy
    rcases List.mem_append.mp hy with hy | hy
    · rcases hcl y hy with h | h
      · exact .inl (by rw [hhx]; exact h)
      · exact .inr (.inr h)
    · exact .inl (by rw [hhx, heldClaims_cons]; exact List.mem_append_right _ hy)


/-- (S) The counting layer after the held `IoBuf` of task `i` becomes an `IoBufMut` over the same
view in the same world: the reuse of `try_into_mut`. The owner cell of the `IoBuf` is left. The
`IoBufMut` holds every cell of its footprint alone, so no reference past the limit may claim one
(`hfz`). -/
theorem live_unswap {w : World} {g : Ghost} {held : List (Nat × H)} {i : Nat} {p : Ptr}
    {n cap : Nat} {c : Atomic Ptr} {word word' : Ptr}
    (hl : Live D (w, g)) (hg : g.held = (i, .buf p n c) :: held)
    (hcell : cellAs (T := Ptr) w c.id = some word)
    (hid : recordId (some word') = recordId (some word))
    (hrec : ∀ v, recordAt D v word' = recordAt D v word)
    (hd : isDesc (some word') = isDesc (some word))
    (hrz : repMut D (lessOf w g) p n cap word' = true)
    (hsole : ∀ a, soleAlloc (lessOf w g) (.bufMut p n cap word') = some a →
      ∀ (j : Nat) (y : H), (held.map (·.2))[j]? = some y → a ∉ viewAllocs D (lessOf w g) y)
    (hfz : ∀ c ∈ footH D (cellsOf w) (.bufMut p n cap word'), OverFree D (cellsOf w) g c) :
    Live D (w, ⟨(i, .bufMut p n cap word') :: held, g.over⟩) := by
  obtain ⟨hinv, harc, hok⟩ := hl
  have hh1 : g.handles = .buf p n c :: held.map (·.2) := by simp [Ghost.handles, hg]
  have hzi0 : innerOf D (lessOf w g) (.bufMut p n cap word') = none := innerOf_mut hrz
  have hzi : innerOf D (cellsOf w) (.bufMut p n cap word') = none := by
    rw [← innerOf_cellsLess w g.over]; exact hzi0
  have hxw : wordOf (cellsOf w) (H.buf p n c) = some word := hcell
  have hxi : innerOf D (cellsOf w) (.buf p n c) = none := by
    have e : (wordOf (cellsOf w) (H.buf p n c)).bind (recordAt D (cellsOf w)) =
        (wordOf (cellsOf w) (H.bufMut p n cap word')).bind (recordAt D (cellsOf w)) := by
      rw [hxw]; exact (hrec _).symm
    unfold innerOf at hzi ⊢
    rw [e]
    exact hzi
  refine ⟨?_, ?_, hok⟩
  · show Rep.Inv D (lessOf w g) (H.bufMut p n cap word' :: held.map (·.2)) = true
    change Rep.Inv D (lessOf w g) g.handles = true at hinv
    rw [hh1] at hinv
    exact inv_unswap hinv (by rw [lessOf_cellAs]; exact hcell) hid (hrec _) hd hrz hsole
  · show arcsOk D (cellsOf w) ⟨(i, .bufMut p n cap word') :: held, g.over⟩ = true
    have hg0 : g = ⟨(i, .buf p n c) :: held, g.over⟩ := by
      rcases g with ⟨gh, go⟩
      dsimp only at hg ⊢
      rw [hg]
    change arcsOk D (cellsOf w) g = true at harc
    rw [hg0] at harc
    exact arcsOk_unswap rfl rfl (fun y hy => .inr (hfz y.1 (mem_footH_of_claim hy))) harc


/-- What the raw count 1 of the native record of a held `IoBuf` tells: `Inv` sees the count 1,
the `IoBuf` is the record's only token, and no reference past the limit counts in the record. -/
theorem native_one {w : World} {g : Ghost} {held : List (Nat × H)} {i : Nat} {p : Ptr}
    {n : Nat} {c : Atomic Ptr} {word : Ptr} {r : Nat} {rec : RecordV}
    (hl : Live D (w, g)) (hg : g.held = (i, .buf p n c) :: held)
    (hcell : cellAs (T := Ptr) w c.id = some word)
    (hrec : recordAt D (lessOf w g) word = some (r, rec))
    (hu : countAt w rec.refs = some 1) :
    countAt (lessOf w g) rec.refs = some 1 ∧ tokens D (lessOf w g) g.handles r = 1 ∧
      ∀ e ∈ g.over, overCell D (cellsOf w) e.2 ≠ some rec.refs.id := by
  obtain ⟨hinv, -, -⟩ := hl
  obtain ⟨-, hco, -, -, -⟩ := inv_parts hinv
  have hh1 : g.handles = .buf p n c :: held.map (·.2) := by simp [Ghost.handles, hg]
  have hxw : wordOf (lessOf w g) (H.buf p n c) = some word := by
    show cellAs (T := Ptr) (lessOf w g) c.id = some word
    rw [lessOf_cellAs]; exact hcell
  have hw : word ∈ g.handles.filterMap (wordOf (lessOf w g)) := by
    rw [hh1]; exact List.mem_filterMap.mpr ⟨_, List.mem_cons_self .., hxw⟩
  have hc : countAt (lessOf w g) rec.refs = some (tokens D (lessOf w g) g.handles r) :=
    countsOk_word hco hw hrec
  have hc' := countAt_cellsLess D w g.over rec.refs
  change countAt (lessOf w g) rec.refs = _ at hc'
  rw [hu] at hc'
  obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
  have hxr : (recordId (wordOf (lessOf w g) (H.buf p n c)) == some r) = true := by
    simp [hxw, hw0, recordId]
  have h1 : 0 < tokens D (lessOf w g) g.handles r := by
    unfold tokens
    have : 0 < (g.handles.filter fun h => recordId (wordOf (lessOf w g) h) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨_, by rw [hh1]; exact List.mem_cons_self .., hxr⟩
    omega
  rw [hc] at hc'
  simp only [Option.map_some, Option.some.injEq] at hc'
  have hov : overIn D (cellsOf w) g.over rec.refs.id = 0 := by omega
  refine ⟨by rw [hc]; congr 1; omega, by omega, fun e he hoe => ?_⟩
  unfold overIn at hov
  rw [List.length_eq_zero_iff, List.filter_eq_nil_iff] at hov
  exact hov e he (by simp [hoe])

/-- The block of a native record whose only token is the `IoBuf` at the head lies in no view of
another handle: the record's claim is the only claim on it (`view_not_in`). -/
theorem native_sole {v : World} {l : List H} {p : Ptr} {n cap : Nat} {c : Atomic Ptr}
    {word : Ptr} {r : Nat} {rec : RecordV}
    (hinv : Rep.Inv D v (.buf p n c :: l) = true)
    (hcell : cellAs (T := Ptr) v c.id = some word)
    (hrec : recordAt D v word = some (r, rec))
    (h1 : tokens D v (.buf p n c :: l) r = 1)
    (hrz : repMut D v p n cap word = true) :
    ∀ a, soleAlloc v (.bufMut p n cap word) = some a →
      ∀ (j : Nat) (y : H), l[j]? = some y → a ∉ viewAllocs D v y := by
  intro a ha j y hj
  obtain ⟨hreps, -, -, -, hsep⟩ := inv_parts hinv
  obtain ⟨hnd, -⟩ := separate_parts hsep
  obtain ⟨-, base, lay, hst, hnv⟩ := repMut_count hrz hrec
  have hxw : wordOf v (H.buf p n c) = some word := hcell
  have hx : H.buf p n c ∈ H.buf p n c :: l := List.mem_cons_self ..
  have hwx : word ∈ (H.buf p n c :: l).filterMap (wordOf v) :=
    List.mem_filterMap.mpr ⟨_, hx, hxw⟩
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
  have hpa : allocId p = some a := by
    subst hword
    cases p with
    | addr _ => simp [soleAlloc] at ha
    | into a' _ _ _ => simp [soleAlloc, wordOf] at ha; simp [allocId, ha]
  obtain ⟨hba, hheap⟩ : allocId base = some a ∧ ∃ xa, allocOf v a = some xa ∧ xa.heap = true := by
    match base, p, hnv, hpa with
    | .into a1 b1 s1 0, .into a2 b2 s2 o2, hnv, hpa =>
      rw [nativeView_into] at hnv
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hnv
      obtain ⟨⟨⟨⟨⟨⟨⟨hhb, -⟩, ha2⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hnv
      simp only [allocId, Option.some.injEq] at hpa
      subst hpa ha2
      obtain ⟨xa, -, hxa, -, hh, -⟩ := heapBlock_spec hhb
      exact ⟨rfl, xa, hxa, hh⟩
  have hcl : (Holder.record r, a) ∈ claims D v (H.buf p n c :: l) :=
    mem_claims_record (mem_records (List.mem_append_left _ hwx) hrec) hst hba
  have hxr : recordId (wordOf v (H.buf p n c)) = some r := by simp [hxw, hword, recordId]
  have hshr : ∀ s ∈ ownerShares D v (H.buf p n c :: l), recordId (some s.2) ≠ some r :=
    fun s hs hsr => by
      have := tokens_share (D' := D) hx hxr hs hsr
      omega
  have hj' : (H.buf p n c :: l)[j + 1]? = some y := by simpa using hj
  have hny : recordId (wordOf v y) ≠ some r := fun hyr => by
    have := tokens_two (D' := D) (k := 0) (j := j + 1) rfl hj' (by omega) hxr hyr
    omega
  exact view_not_in hnd hcl hheap hshr hreps hj' hny


/-- An `IoBuf` view under a native record that `Inv` counts 1 is an `IoBufMut` view under the
same word whose capacity runs to the end of the block. -/
theorem repMut_of_buf_native {v : World} {a bb s o n : Nat} {word : Ptr} {r : Nat}
    {refs : Atomic Usize} {lay : Layout}
    (h : repBuf D v (.into a bb s o) n word = true)
    (hrec : recordAt D v word = some (r, ⟨refs, .native (.into a bb s 0) lay⟩))
    (h1 : countAt v refs = some 1) :
    repMut D v (.into a bb s o) n (s - o) word = true := by
  have hc : repBufCore D v (.into a bb s o) n word = true := by
    unfold repBuf at h
    simpa [hrec] using h
  obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
  unfold repBufCore at hc
  simp only [Bool.and_eq_true, hrec] at hc
  obtain ⟨hprov, -, hnv⟩ := hc
  rw [nativeView_into] at hnv
  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hnv
  obtain ⟨⟨⟨⟨⟨⟨⟨hhb, hsz⟩, -⟩, -⟩, -⟩, hon⟩, -⟩, hby⟩ := hnv
  unfold repMut
  simp only [hrec, h1, hprov, nativeView_into, hhb, hby, Bool.and_eq_true, decide_eq_true_eq,
    beq_self_eq_true, beq_iff_eq, Bool.true_and, Bool.and_true]
  omega


/-- The handle of a reuse reaches cells of `b`: its view's block and the record of its word,
which is the word of `b` or no record. -/
theorem foot_reuse {w : World} {b : IoBuf} {m : IoBufMut} (hp : m.ptr = b.ptr)
    (hw : recordId (some m.owner._0) = none ∨
      recordId (some m.owner._0) = recordId (cellAs (T := Ptr) w b.owner._0.id)) :
    FootFrom (foot w [.buf b]) w w [.mut m] := by
  intro c hc
  left
  rw [foot_mut_eq, hp] at hc
  rw [foot_buf_eq]
  rcases List.mem_append.mp hc with hc | hc
  · exact List.mem_cons_of_mem _ (List.mem_append_left _ hc)
  · rcases hw with hw | hw
    · rw [hw] at hc; cases hc
    · rw [hw] at hc
      exact List.mem_cons_of_mem _ (List.mem_append_right _ hc)

/-- The descriptor path of `From<IoBuf> for IoBufMut` gives `intoMutPost`.
Premises: the handles are valid, the owner cell of `b` holds a descriptor. Outcomes: ok only. -/
theorem reuse_desc {w : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost}
    {d a bb s o : Nat} (hbg : BufsAt w (.buf b :: hs) i g)
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some (.addr d)) (hd : d % 2 = 1)
    (hd64 : d < 2 ^ 64) (hp : b.ptr = .into a bb s o)
    (hoe : o + b.len.val.toNat + (unpack64 d).tail = (unpack64 d).size)
    (hcs : Canons hs := by canons) :
    wp (core.convert.From.«from» (Self := IoBufMut) b) (intoMutPost w b hs) w := by
  rw [wp_into_mut_desc hcw hd hd64]
  have hrep : (cellAs (T := Ptr) (lessOf w g) b.owner._0.id).any
      (repBuf D (lessOf w g) b.ptr b.len.val.toNat) = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  have hrb : repBuf D (lessOf w g) b.ptr b.len.val.toNat (.addr d) = true := by
    rw [lessOf_cellAs, hcw] at hrep
    simpa using hrep
  have hU : UInt64.size = 2 ^ 64 := rfl
  have hsz : (unpack64 d).size < 2 ^ 40 := by unfold unpack64; dsimp only; omega
  have htl : (unpack64 d).tail < 2 ^ 17 := by unfold unpack64; dsimp only; omega
  have hcapn : (b.len.val + UInt64.ofNat (unpack64 d).tail).toNat =
      b.len.val.toNat + (unpack64 d).tail := by
    rw [UInt64.toNat_add, UInt64.toNat_ofNat_of_lt' (by omega)]
    exact Nat.mod_eq_of_lt (by omega)
  have hrz : repMut D (lessOf w g) b.ptr b.len.val.toNat
      (b.len.val + UInt64.ofNat (unpack64 d).tail).toNat
      (.addr (d - (unpack64 d).tail * 128)) = true := by
    rw [hcapn, hp]
    rw [hp] at hrb
    exact repMut_of_buf_desc hrb hd
  have hd' : (d - (unpack64 d).tail * 128) % 2 = 1 := by unfold unpack64; dsimp only; omega
  obtain ⟨hl, ho, rest, hperm⟩ := hbg
  have hl' := live_perm hl hperm.symm
  have hdis : disjoint D (lessOf w g) ((Handle.buf b).h :: (entries i hs ++ rest).map (·.2)) =
      true := (inv_parts hl'.1).2.2.2.1
  have hl2 := live_unswap (g := ⟨entries i (Handle.buf b :: hs) ++ rest, g.over⟩)
    (held := entries i hs ++ rest) (i := i) (word' := .addr (d - (unpack64 d).tail * 128))
    hl' rfl hcw rfl (fun _ => rfl) (by simp [isDesc, hd, hd'])
    hrz (fun a' ha' j y hj => ?_) (fun c hc => by
      have hap := ((Bool.and_eq_true _ _).mp hl'.2.1).2
      refine overFree_of_own hap
        (mem_heldClaims.mpr ⟨_, List.mem_map.mpr ⟨_, List.mem_cons_self, rfl⟩, ?_⟩)
      rw [hp] at hc
      simp [footH, allocId, recordId] at hc
      subst hc
      have hcw' : Rep.cellAs (T := Ptr) (cellsOf w) b.owner._0.id = some (.addr d) := hcw
      simp [Handle.h, claimsH, hcw', isDesc, hd, hp, allocId])
  · refine ⟨⟨⟨i, _, hl2, fun ⟨h, hh⟩ => ho ⟨h, hh⟩, rest, List.Perm.refl _⟩, by canons⟩, rfl, rfl,
      spared_refl _ _, fun _ _ => rfl, foot_reuse rfl (.inl rfl)⟩
  · have hs1 : soleAlloc (lessOf w g) (Handle.buf b).h = some a := by
      show soleAlloc (lessOf w g) (.buf b.ptr b.len.val.toNat b.owner._0) = some a
      rw [hp]
      simp [soleAlloc, wordOf, lessOf_cellAs, hcw, hd]
    have ha : a' = a := by
      rw [hp] at ha'
      simp [soleAlloc, wordOf, hd'] at ha'
      exact ha'.symm
    subst ha
    exact disjoint_pair hdis (k := 0) (j := j + 1) rfl (by simpa using hj) (by omega) hs1


/-- A heap block ends at or below `usize::MAX`. -/
theorem heapBlock_end {v : World} {a bb : Nat} {l : Layout} (h : heapBlock v a bb l = true) :
    bb + l.size ≤ usizeMax := by
  unfold heapBlock at h
  split at h
  · simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    exact h.2
  · cases h

/-! ## References past the limit that no held handle backs

`Inv` counts the reference that the owner of a `from_owner` share holds to its record only
while a held `Bytes` holds the share. A share whose `Bytes` are all past the limit lowers a count
that `Inv` reads nowhere, and its owner reference is counted nowhere: `Live` admits it over a
record whose count is 1 (`ClaimHoles.orphanShare`). No run reaches that state, since the owner's
reference raises the count. A witness of `Bufs` may leave out every reference past the limit whose
count no held handle counts (`live_backed`). Then no reference past the limit reaches a cell of an
`IoBuf` whose native record counts 1 (`native_overFree`).
-/

/-- A reference past the limit whose count, if it lowers one, the held handles count. -/
def overBacked (D' : Decoders) (v : World) (hs : List H) (e : Nat × H) : Bool :=
  (overCell D' v e.2).all fun c => ((countCells D' v hs).map (·.1)).contains c

/-- (S) `Live` without the references past the limit that no held handle backs: `Inv` reads none
of the counts they lower. -/
theorem live_backed {w : World} {g : Ghost} (hl : Live D (w, g)) :
    Live D (w, ⟨g.held, g.over.filter (overBacked D (cellsOf w) g.handles)⟩) := by
  obtain ⟨hinv, harc, hok⟩ := hl
  have hdrop : ∀ e ∈ g.over, overBacked D (cellsOf w) g.handles e = false →
      ∃ c, overCell D (cellsOf w) e.2 = some c ∧
        c ∉ (countCells D (cellsOf w) g.handles).map (·.1) := by
    intro e _ he
    unfold overBacked at he
    cases hc : overCell D (cellsOf w) e.2 with
    | none => rw [hc] at he; cases he
    | some c =>
      rw [hc] at he
      refine ⟨c, rfl, fun hm => ?_⟩
      simp only [Option.all_some] at he
      rw [List.contains_iff_mem.mpr hm] at he
      cases he
  have hov : ∀ c ∈ (countCells D (cellsOf w) g.handles).map (·.1),
      overIn D (cellsOf w) (g.over.filter (overBacked D (cellsOf w) g.handles)) c =
        overIn D (cellsOf w) g.over c := by
    intro c hc
    unfold overIn
    rw [List.filter_filter]
    congr 1
    apply List.filter_congr
    intro e he
    cases hq : overBacked D (cellsOf w) g.handles e with
    | true => simp
    | false =>
      obtain ⟨c', hc', hn⟩ := hdrop e he hq
      have hne : c' ≠ c := fun h => hn (h ▸ hc)
      simp [hc', hne]
  refine ⟨?_, ?_, ?_⟩
  · -- Inv: the references left out lower only counts that Inv does not read.
    show Rep.Inv D (lessOf w ⟨g.held, g.over.filter (overBacked D (cellsOf w) g.handles)⟩)
      g.handles = true
    change Rep.Inv D (lessOf w g) g.handles = true at hinv
    have hsh : countCells D (lessOf w g) g.handles = countCells D (cellsOf w) g.handles :=
      countCells_shape (fun a => allocOf_cellsLess D w g.over a)
        (fun y _ => wordOf_cellsLess D w g.over y)
    rw [inv_cnt (w := lessOf w g)
      (w' := lessOf w ⟨g.held, g.over.filter (overBacked D (cellsOf w) g.handles)⟩)
      ((lessOf_length w _).trans (lessOf_length w g).symm)
      (fun a => by unfold lessOf; rw [allocOf_cellsLess, allocOf_cellsLess])
      (fun a => by rw [lessOf_cellAs, lessOf_cellAs])
      (fun d hd => by
        rw [hsh] at hd
        unfold lessOf
        rw [countAt_cellsLess, countAt_cellsLess, hov d.id hd])]
    exact hinv
  · -- arcsOk: the references left out are no Arc, and overApart loses only constraints.
    change arcsOk D (cellsOf w) g = true at harc
    show arcsOk D (cellsOf w) ⟨g.held, g.over.filter (overBacked D (cellsOf w) g.handles)⟩ = true
    have hr : ∀ c, arcRefs (g.held ++ g.over.filter (overBacked D (cellsOf w) g.handles)) c =
        arcRefs (g.held ++ g.over) c := by
      intro c
      unfold arcRefs
      rw [List.filter_append, List.filter_append, List.length_append, List.length_append,
        List.filter_filter]
      congr 2
      apply List.filter_congr
      intro e he
      cases hqe : overBacked D (cellsOf w) g.handles e with
      | true => simp
      | false =>
        obtain ⟨c', hc', -⟩ := hdrop e he hqe
        obtain ⟨j, y⟩ := e
        cases y <;> first | rfl | simp [overCell] at hc'
    unfold arcsOk at harc ⊢
    rw [Bool.and_eq_true, List.all_eq_true] at harc ⊢
    refine ⟨fun e he => ?_, overApart_mono harc.2 (fun e he => (List.mem_filter.mp he).1)
      (fun e he => overStays_same ((overApart_iff.mp harc.2).2 e (List.mem_filter.mp he).1))
      (Nat.le_refl _) fun y hy => .inl hy⟩
    have he' : e ∈ g.held ++ g.over := by
      rcases List.mem_append.mp he with he | he
      · exact List.mem_append_left _ he
      · exact List.mem_append_right _ ((List.mem_filter.mp he).1)
    have h0 := harc.1 e he'
    simp only [hr]
    exact h0
  · exact ⟨(List.Sublist.map _ List.filter_sublist).nodup hok.1,
      fun e he => hok.2 e ((List.mem_filter.mp he).1)⟩

/-- The roles of the claims on the cells of a record: the record, its count, its native
block. -/
def recRole : Claim → Bool
  | .record => true
  | .count (.inl _) => true
  | .block (.inl _) => true
  | _ => false

theorem recordCellClaims_recRole {v : World} {r : Nat} {x : Nat × Claim}
    (hx : x ∈ recordCellClaims D v r) : recRole x.2 = true := by
  unfold recordCellClaims at hx
  cases hro : recordOf D v r with
  | none => rw [hro] at hx; cases hx
  | some rec =>
    rw [hro] at hx
    obtain ⟨refs, st⟩ := rec
    simp only [List.mem_cons] at hx
    rcases hx with rfl | rfl | hx
    · rfl
    · rfl
    · cases st with
      | native base l =>
        obtain ⟨a, -, rfl⟩ := List.mem_map.mp hx
        rfl
      | external b => cases hx

/-- A claim of a `Bytes` in a role of a record's cells is a claim on the cells of its owner
record. -/
theorem bytesClaims_recRole {v : World} {b : Bytes} {x : Nat × Claim}
    (hx : x ∈ bytesClaims D v b) (hr : recRole x.2 = true) :
    ∃ r0, ownerRecord D b = some r0 ∧ x ∈ recordCellClaims D v r0 := by
  obtain ⟨ptr, len, kind⟩ := b
  unfold bytesClaims at hx
  rcases List.mem_append.mp hx with hx | hx
  · obtain ⟨a, -, rfl⟩ := List.mem_map.mp hx
    simp [recRole] at hr
  · cases kind with
    | static => cases hx
    | heap base l c =>
      rcases List.mem_cons.mp hx with rfl | hx
      · simp [recRole] at hr
      · obtain ⟨a, -, rfl⟩ := List.mem_map.mp hx
        simp [recRole] at hr
    | owner tag val c =>
      rcases List.mem_cons.mp hx with rfl | hx
      · simp [recRole] at hr
      · cases ho : D.owner tag val with
        | none => rw [ho] at hx; cases hx
        | some o =>
          rw [ho] at hx
          rcases List.mem_append.mp hx with hx | hx
          · obtain ⟨a, -, rfl⟩ := List.mem_map.mp hx
            revert hr
            dsimp only
            split <;> simp [recRole]
          · obtain ⟨r0, hr0, hx⟩ := List.mem_flatMap.mp hx
            refine ⟨r0, ?_, hx⟩
            simp only [ownerRecord, ho, Option.bind_some]
            exact Option.mem_toList.mp hr0

/-- A claim of record `r` in a role of a record's cells is a claim on the cells of a record
that `r` looks up. -/
theorem recordClaims_recRole {v : World} {r : Nat} {x : Nat × Claim}
    (hx : x ∈ recordClaims D v r) (hr : recRole x.2 = true) :
    ∃ r0 ∈ recordLooks D v r, x ∈ recordCellClaims D v r0 := by
  unfold recordClaims at hx
  rcases List.mem_append.mp hx with hx | hx
  · exact ⟨r, by unfold recordLooks; exact List.mem_cons_self, hx⟩
  · cases hro : recordOf D v r with
    | none => rw [hro] at hx; cases hx
    | some rec =>
      obtain ⟨refs, st⟩ := rec
      cases st with
      | native base l => rw [hro] at hx; cases hx
      | external b =>
        rw [hro] at hx
        obtain ⟨r0, hor, hx⟩ := bytesClaims_recRole hx hr
        exact ⟨r0, by simp [recordLooks, hro, hor], hx⟩

/-- A claim of an entry in a role of a record's cells is a claim on the cells of a record that
the entry looks up (`looksH`). -/
theorem claimsH_recRole {v : World} {y : H} {x : Nat × Claim} (hx : x ∈ claimsH D v y)
    (hr : recRole x.2 = true) : ∃ r0 ∈ looksH D v y, x ∈ recordCellClaims D v r0 := by
  cases y with
  | buf p n c =>
    simp only [claimsH, List.cons_append, List.mem_cons, List.mem_append] at hx
    rcases hx with rfl | hx | hx
    · simp [recRole] at hr
    · obtain ⟨a, -, rfl⟩ := List.mem_map.mp hx
      revert hr
      dsimp only
      split <;> simp [recRole]
    · obtain ⟨r', hr', hx⟩ := List.mem_flatMap.mp hx
      obtain ⟨r0, h0, hx⟩ := recordClaims_recRole hx hr
      exact ⟨r0, List.mem_flatMap.mpr ⟨r', hr', h0⟩, hx⟩
  | bufMut p n cap word =>
    simp only [claimsH] at hx
    obtain ⟨a, -, rfl⟩ := List.mem_map.mp hx
    simp [recRole] at hr
  | bytes b =>
    obtain ⟨r0, hor, hx⟩ := bytesClaims_recRole hx hr
    exact ⟨r0, by simp [looksH, hor], hx⟩
  | token word =>
    obtain ⟨r', hr', hx⟩ := List.mem_flatMap.mp hx
    obtain ⟨r0, h0, hx⟩ := recordClaims_recRole hx hr
    exact ⟨r0, List.mem_flatMap.mpr ⟨r', hr', h0⟩, hx⟩
  | own c =>
    simp only [claimsH] at hx
    obtain ⟨a, -, rfl⟩ := List.mem_map.mp hx
    simp [recRole] at hr
  | arc c =>
    simp only [claimsH, List.mem_singleton] at hx
    subst hx
    simp [recRole] at hr
  | weak c =>
    simp only [claimsH, List.mem_singleton] at hx
    subst hx
    simp [recRole] at hr

/-- A claim on the cells of record `r0` that names record `r` (its count, its block, or the
record on cell `r`) is one of record `r`. -/
theorem recordCellClaims_eq {v : World} {r0 r : Nat} {x : Nat × Claim}
    (hx : x ∈ recordCellClaims D v r0)
    (h : x.2 = .count (.inl r) ∨ x.2 = .block (.inl r) ∨ (x.2 = .record ∧ x.1 = r)) :
    r0 = r := by
  unfold recordCellClaims at hx
  cases hro : recordOf D v r0 with
  | none => rw [hro] at hx; cases hx
  | some rec =>
    rw [hro] at hx
    obtain ⟨refs, st⟩ := rec
    simp only [List.mem_cons] at hx
    rcases hx with rfl | rfl | hx
    · rcases h with h | h | ⟨-, h⟩ <;> simp_all
    · rcases h with h | h | ⟨h, -⟩ <;> simp_all
    · cases st with
      | native base l =>
        obtain ⟨a, -, rfl⟩ := List.mem_map.mp hx
        rcases h with h | h | ⟨h, -⟩ <;> simp_all
      | external b => cases hx

/-- A view claim of a `Bytes` is on its own view or on the view of its owner. -/
theorem bytesClaims_view {v : World} {b : Bytes} {a : Nat}
    (hx : (a, Claim.view) ∈ bytesClaims D v b) :
    allocId b.ptr = some a ∨ ∃ tag val cc o, b.kind = .owner tag val cc ∧
      D.owner tag val = some o ∧ allocId o.ptr = some a := by
  obtain ⟨ptr, len, kind⟩ := b
  unfold bytesClaims at hx
  rcases List.mem_append.mp hx with hx | hx
  · obtain ⟨a', ha', he⟩ := List.mem_map.mp hx
    simp only [Prod.mk.injEq] at he
    left
    rw [← he.1]
    exact Option.mem_toList.mp ha'
  · cases kind with
    | static => cases hx
    | heap base l c =>
      rcases List.mem_cons.mp hx with he | hx
      · simp at he
      · obtain ⟨a', -, he⟩ := List.mem_map.mp hx
        simp at he
    | owner tag val c =>
      rcases List.mem_cons.mp hx with he | hx
      · simp at he
      · cases ho : D.owner tag val with
        | none => rw [ho] at hx; cases hx
        | some o =>
          rw [ho] at hx
          rcases List.mem_append.mp hx with hx | hx
          · obtain ⟨a', ha', he⟩ := List.mem_map.mp hx
            simp only [Prod.mk.injEq] at he
            right
            exact ⟨tag, val, c, o, rfl, ho, by rw [← he.1]; exact Option.mem_toList.mp ha'⟩
          · obtain ⟨r0, -, hx⟩ := List.mem_flatMap.mp hx
            have := recordCellClaims_recRole hx
            simp [recRole] at this

/-- A `Bytes` past the limit that the held handles back: a held `Bytes` has its kind. -/
theorem backed_bytes {v : World} {g : Ghost} (hap : overApart D v g = true) {e : Nat × H}
    (he : e ∈ g.over) (hb : overBacked D v g.handles e = true) {z : Bytes} (hz : e.2 = .bytes z)
    {cc : Atomic Usize} (hc : z.kind.count? = some cc) :
    ∃ β ∈ allBytes D v g.handles, β.kind = z.kind := by
  have hoc : overCell D v e.2 = some cc.id := by rw [hz]; simp [overCell, hc]
  unfold overBacked at hb
  rw [hoc, Option.all_some] at hb
  obtain ⟨k, hk, hk1⟩ := List.mem_map.mp (List.contains_iff_mem.mp hb)
  have hx : (cc.id, Claim.count (.inr z.kind)) ∈ overClaimsOf D v g.over :=
    mem_overClaimsOf.mpr ⟨e, he, by rw [hz]; exact count_mem_bytesClaims hc⟩
  rcases count_mem_heldClaims hk with hy | hy
  · have hsh := overApart_held hap hx hy hk1
    simp only [Claim.Shares, beq_iff_eq] at hsh
    unfold countCells at hk
    rcases List.mem_append.mp hk with hk | hk
    · obtain ⟨⟨r, rec⟩, -, rfl⟩ := List.mem_map.mp hk
      cases hsh
    · obtain ⟨β, hβ, hβk⟩ := List.mem_filterMap.mp hk
      refine ⟨β, hβ, ?_⟩
      cases hβc : β.kind.count? with
      | none => rw [hβc] at hβk; cases hβk
      | some c' =>
        rw [hβc] at hβk
        simp only [Option.map_some, Option.some.injEq] at hβk
        subst hβk
        simp only [Sum.inr.injEq] at hsh
        exact hsh.symm
  · have := overApart_held hap hx hy hk1
    rw [Claim.shares_own] at this
    cases this

/-- A token past the limit of an external record that the held handles back: a held handle
names the record, so the `Bytes` that the record keeps is held. The owner of a held share
names no external record (`repBytes`). -/
theorem backed_token {w : World} {g : Ghost} (hl : Live D (w, g)) {e : Nat × H}
    (he : e ∈ g.over) (hb : overBacked D (cellsOf w) g.handles e = true) {wd : Ptr}
    (hz : e.2 = .token wd) {r' : Nat} {refs' : Atomic Usize} {b' : Bytes}
    (hr : recordAt D (cellsOf w) wd = some (r', ⟨refs', .external b'⟩)) :
    b' ∈ allBytes D (cellsOf w) g.handles := by
  have hap : overApart D (cellsOf w) g = true := ((Bool.and_eq_true _ _).mp hl.2.1).2
  have hoc : overCell D (cellsOf w) e.2 = some refs'.id := by rw [hz]; simp [overCell, hr]
  unfold overBacked at hb
  rw [hoc, Option.all_some] at hb
  obtain ⟨k, hk, hk1⟩ := List.mem_map.mp (List.contains_iff_mem.mp hb)
  have hsort : overSort D (cellsOf w) (.token wd) = some (refs'.id, .inl r') := by
    simp [overSort, hr]
  have hx : (refs'.id, Claim.count (.inl r')) ∈ overClaimsOf D (cellsOf w) g.over :=
    mem_overClaimsOf.mpr ⟨e, he, by rw [hz]; exact count_mem_overClaims hsort⟩
  have hk2 : k.2 = .inl r' := by
    rcases count_mem_heldClaims hk with hy | hy
    · have hsh := overApart_held hap hx hy hk1
      simp only [Claim.Shares, beq_iff_eq] at hsh
      exact hsh.symm
    · have := overApart_held hap hx hy hk1
      rw [Claim.shares_own] at this
      cases this
  unfold countCells at hk
  rcases List.mem_append.mp hk with hk | hk
  · obtain ⟨⟨r0, rec0⟩, hm, rfl⟩ := List.mem_map.mp hk
    simp only [Sum.inl.injEq] at hk2
    subst r0
    unfold records at hm
    rw [mem_dedup] at hm
    obtain ⟨word0, hw0, hr0⟩ := List.mem_filterMap.mp hm
    obtain ⟨-, hro0, -⟩ := recordAt_spec hr0
    obtain ⟨-, hro, -⟩ := recordAt_spec hr
    rw [hro] at hro0
    cases hro0
    rcases List.mem_append.mp hw0 with hw0 | hw0
    · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw0
      exact mem_allBytes_inner hy (by rw [hyw, Option.bind_some]; exact hr0)
    · -- The owner word of a held share names a native record only.
      exfalso
      obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw0
      unfold ownerShares at hs
      rw [mem_dedup] at hs
      obtain ⟨β, hβ, hβs⟩ := List.mem_filterMap.mp hs
      have hβL : β ∈ allBytes D (lessOf w g) g.handles := by
        unfold lessOf
        rw [allBytes_shape (fun a => allocOf_cellsLess D w g.over a)
          (fun y _ => wordOf_cellsLess D w g.over y)]
        exact hβ
      have hrep := repBytes_of_allBytes (inv_parts hl.1).1 hβL
      obtain ⟨ptr, len, kind⟩ := β
      cases kind with
      | owner tag val cc =>
        cases ho : D.owner tag val with
        | none => simp [ho] at hβs
        | some o =>
          simp only [ho, Option.map_some, Option.some.injEq] at hβs
          subst hβs
          have hrL : recordAt D (lessOf w g) o.word = some (r', ⟨refs', .external b'⟩) := by
            unfold lessOf; rw [recordAt_cellsLess]; exact hr0
          unfold repBytes at hrep
          simp only [ho, Bool.and_eq_true] at hrep
          obtain ⟨-, -, ⟨⟨hcore, -⟩, -⟩⟩ := hrep
          obtain ⟨⟨b1, s1, hwo⟩, -, -⟩ := recordAt_spec hrL
          rw [hwo] at hcore hrL
          unfold lessOf at hrL
          unfold repBufCore at hcore
          simp only [hrL, Bool.and_false] at hcore
          cases hcore
      | _ => simp at hβs
  · obtain ⟨β, -, hβk⟩ := List.mem_filterMap.mp hk
    cases hβc : β.kind.count? with
    | none => rw [hβc] at hβk; cases hβk
    | some c' =>
      rw [hβc] at hβk
      simp only [Option.map_some, Option.some.injEq] at hβk
      subst hβk
      cases hk2

theorem Claim.shares_record {x : Claim} (h : x.Shares .record = true) : x = .record := by
  cases x <;> simp_all [Claim.Shares]

theorem Claim.shares_count {x : Claim} {k : Nat ⊕ Kind} (h : x.Shares (.count k) = true) :
    x = .count k := by
  cases x <;> simp_all [Claim.Shares]

theorem Claim.shares_view_block {x : Claim} {r : Nat} (h1 : x.Shares .view = true)
    (h2 : x.Shares (.block (.inl r)) = true) : x = .view ∨ x = .block (.inl r) := by
  cases x <;> simp_all [Claim.Shares]

/-- (S) When every reference past the limit is backed, none claims a cell of an `IoBuf` at the
head whose word names a native record whose raw count is 1. The `IoBuf` is the record's only
token (`native_one`): no reference past the limit lowers its count, no held share is over it,
and no other handle's view lies in its block (`native_sole`). A token past the limit of
another record, or a `Bytes` past the limit, reaches the record or its block only through a
`Bytes` that a held handle holds too (`backed_bytes`, `backed_token`). -/
theorem native_overFree {w : World} {g : Ghost} {held : List (Nat × H)} {i : Nat} {p : Ptr}
    {n : Nat} {c : Atomic Ptr} {word : Ptr} {r : Nat} {refs : Atomic Usize} {base : Ptr}
    {lay : Layout}
    (hl : Live D (w, g)) (hg : g.held = (i, .buf p n c) :: held)
    (hcell : cellAs (T := Ptr) w c.id = some word)
    (hrec : recordAt D w word = some (r, ⟨refs, .native base lay⟩))
    (hu : countAt w refs = some 1)
    (hback : ∀ e ∈ g.over, overBacked D (cellsOf w) g.handles e = true) :
    ∀ c0 ∈ footH D (cellsOf w) (.buf p n c), OverFree D (cellsOf w) g c0 := by
  have hap : overApart D (cellsOf w) g = true := ((Bool.and_eq_true _ _).mp hl.2.1).2
  have hrecV : recordAt D (cellsOf w) word = some (r, ⟨refs, .native base lay⟩) := by
    rw [recordAt_shape (fun _ => rfl)]; exact hrec
  have hrecL : recordAt D (lessOf w g) word = some (r, ⟨refs, .native base lay⟩) := by
    unfold lessOf; rw [recordAt_cellsLess]; exact hrecV
  obtain ⟨h1L, htok, hov⟩ := native_one hl hg hcell hrecL hu
  have hh : g.handles = .buf p n c :: held.map (·.2) := by simp [Ghost.handles, hg]
  have hinv : Rep.Inv D (lessOf w g) (.buf p n c :: held.map (·.2)) = true := by
    have h0 : Rep.Inv D (lessOf w g) g.handles = true := hl.1
    rw [hh] at h0
    exact h0
  obtain ⟨⟨b0, s0, hw0⟩, hro, -⟩ := recordAt_spec hrecV
  have hcellL : cellAs (T := Ptr) (lessOf w g) c.id = some word := by
    rw [lessOf_cellAs]; exact hcell
  have hcellV : cellAs (T := Ptr) (cellsOf w) c.id = some word := hcell

  -- The view of the IoBuf lies in the record's block a.
  have hrb : repBuf D (lessOf w g) p n word = true := by
    have h0 := (inv_parts hinv).1 _ List.mem_cons_self
    simp only [repH, hcellL, Option.any_some] at h0
    exact h0
  have hcore : repBufCore D (lessOf w g) p n word = true := by
    unfold repBuf at hrb
    simpa [hrecL] using hrb
  have hnv : nativeView (lessOf w g) base lay p n none = true := by
    rw [hw0] at hcore hrecL
    unfold repBufCore at hcore
    simp only [Bool.and_eq_true, hrecL] at hcore
    exact hcore.2.2
  obtain ⟨a, bb, s, o, hbase, hp⟩ : ∃ a bb s o, base = .into a bb s 0 ∧ p = .into a bb s o := by
    match base, p, hnv with
    | .into a1 b1 s1 0, .into a2 b2 s2 o2, hnv =>
      rw [nativeView_into] at hnv
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hnv
      obtain ⟨⟨⟨⟨⟨⟨⟨-, -⟩, ha⟩, hb⟩, hs⟩, -⟩, -⟩, -⟩ := hnv
      subst ha hb hs
      exact ⟨a2, b2, s2, o2, rfl, rfl⟩
  subst hbase hp
  have hrz : repMut D (lessOf w g) (.into a bb s o) n (s - o) word = true :=
    repMut_of_buf_native hrb hrecL h1L
  have htok' : tokens D (lessOf w g) (.buf (.into a bb s o) n c :: held.map (·.2)) r = 1 := by
    rw [← hh]; exact htok
  have hsole := native_sole hinv hcellL hrecL htok' hrz
  have hsa : soleAlloc (lessOf w g) (.bufMut (.into a bb s o) n (s - o) word) = some a := by
    rw [hw0]; rfl
  have hAB : ∀ β ∈ allBytes D (cellsOf w) g.handles, β ∈ allBytes D (lessOf w g) g.handles := by
    intro β hβ
    unfold lessOf
    rw [allBytes_shape (fun a => allocOf_cellsLess D w g.over a)
      (fun y _ => wordOf_cellsLess D w g.over y)]
    exact hβ

  -- No held Bytes has its view, or its owner's view, in the block a.
  have hview : ∀ β ∈ allBytes D (cellsOf w) g.handles, (allocId β.ptr = some a ∨
      ∃ tag val cc o', β.kind = .owner tag val cc ∧ D.owner tag val = some o' ∧
        allocId o'.ptr = some a) → False := by
    intro β hβ hin
    obtain ⟨h, hmem, hβh⟩ := mem_allBytes_split (hAB β hβ)
    have hav : a ∈ viewAllocs D (lessOf w g) h := by
      unfold viewAllocs
      refine List.mem_append_right _ (List.mem_flatMap.mpr ⟨β, hβh, ?_⟩)
      rcases hin with hin | ⟨tag, val, cc, o', hk, ho, hpo⟩
      · exact List.mem_append_left _ (Option.mem_toList.mpr hin)
      · refine List.mem_append_right _ ?_
        rw [hk]
        simp [ho, hpo]
    rw [hh] at hmem
    rcases List.mem_cons.mp hmem with rfl | hmem
    · have h0 : allBytes D (lessOf w g) [.buf (.into a bb s o) n c] = [] := by
        simp [allBytes, innerBytes, wordOf, hcellL, hrecL, dedup]
      rw [h0] at hβh
      cases hβh
    · obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hmem
      exact hsole a hsa j h hj hav

  -- No held Bytes is a share over r: the IoBuf is the record's only token.
  have hxr : recordId (wordOf (lessOf w g) (H.buf (.into a bb s o) n c)) = some r := by
    simp [wordOf, hcellL, hw0, recordId]
  have hshare : ∀ β ∈ allBytes D (cellsOf w) g.handles, ownerRecord D β ≠ some r := by
    intro β hβ hor
    obtain ⟨ptr, len, kind⟩ := β
    cases kind with
    | owner tag val cc =>
      cases ho : D.owner tag val with
      | none => simp [ownerRecord, ho] at hor
      | some o' =>
        simp only [ownerRecord, ho, Option.bind_some] at hor
        have hs : (cc.id, o'.word) ∈ ownerShares D (lessOf w g) g.handles := by
          unfold ownerShares
          rw [mem_dedup]
          exact List.mem_filterMap.mpr ⟨_, hAB _ hβ, by simp [ho]⟩
        have h2 := tokens_share (D' := D) (by rw [hh]; exact List.mem_cons_self) hxr hs hor
        omega
    | _ => simp [ownerRecord] at hor

  -- The claims and the footprint of the IoBuf.
  have hxmem : H.buf (.into a bb s o) n c ∈ g.handles := by rw [hh]; exact List.mem_cons_self
  have hxc : claimsH D (cellsOf w) (.buf (.into a bb s o) n c) =
      [(c.id, .own), (a, .view), (r, .record), (refs.id, .count (.inl r)),
        (a, .block (.inl r))] := by
    simp [claimsH, hcellV, hw0, isDesc, recordId, recordClaims, recordCellClaims, hro, allocId]
  have hheld : ∀ x ∈ [(c.id, Claim.own), (a, .view), (r, .record), (refs.id, .count (.inl r)),
      (a, .block (.inl r))], x ∈ heldClaims D (cellsOf w) g.handles :=
    fun x hx => mem_heldClaims.mpr ⟨_, hxmem, by rw [hxc]; exact hx⟩
  have hfoot : footH D (cellsOf w) (.buf (.into a bb s o) n c) = [c.id, a, r, refs.id, a] := by
    simp [footH, hcellV, hw0, recordId, recordFoot, recordCells, hro, allocId]

  intro c0 hc0 y hy hyc
  obtain ⟨e, he, hye⟩ := mem_overClaimsOf.mp hy
  have hsh : ∀ x ∈ heldClaims D (cellsOf w) g.handles, x.1 = y.1 → y.2.Shares x.2 = true :=
    fun x hx hxy => overApart_held hap hy hx hxy
  have hkept : overKind D (cellsOf w) e.2 = true := by
    have h0 := (overApart_iff.mp hap).2 e he
    rw [overKept_eq, Bool.and_eq_true] at h0
    exact h0.1

  -- A reference past the limit that looks up r: a token of r, whose count no reference past the
  -- limit lowers, or a share over r, which a held Bytes backs.
  have hlooks : r ∈ looksH D (cellsOf w) e.2 → False := by
    intro hr0
    rcases e with ⟨j, y'⟩
    cases y' with
    | token wd =>
      obtain ⟨⟨r1, refs1, st1⟩, hq⟩ := overKind_token hkept
      obtain ⟨⟨b1, s1, hwd⟩, hroq, -⟩ := recordAt_spec hq
      simp only [looksH, hwd, recordId, Option.toList_some, List.flatMap_cons,
        List.flatMap_nil, List.append_nil] at hr0
      unfold recordLooks at hr0
      rcases List.mem_cons.mp hr0 with hrq | hr0
      · rw [← hrq, hro] at hroq
        cases hroq
        exact hov _ he (by
          show (recordAt D (cellsOf w) wd).map (·.2.refs.id) = some refs.id
          rw [hq]
          rfl)
      · rw [hroq] at hr0
        cases st1 with
        | native base1 l1 => cases hr0
        | external b' =>
          exact hshare b' (backed_token hl he (hback _ he) rfl hq) (Option.mem_toList.mp hr0)
    | bytes z =>
      simp only [looksH] at hr0
      have hor := Option.mem_toList.mp hr0
      obtain ⟨ptr, len, kind⟩ := z
      cases kind with
      | owner tag val cc =>
        obtain ⟨β, hβ, hβk⟩ := backed_bytes hap he (hback _ he) rfl (cc := cc) rfl
        exact hshare β hβ (by unfold ownerRecord; rw [hβk]; exact hor)
      | _ => simp [ownerRecord] at hor
    | arc _ => simp [looksH] at hr0
    | weak _ => simp [looksH] at hr0
    | buf _ _ _ => simp [overKind] at hkept
    | bufMut _ _ _ _ => simp [overKind] at hkept
    | own _ => simp [overKind] at hkept

  -- A claim in a role of the record's cells looks up r.
  have hrecC : (y.2 = .count (.inl r) ∨ y.2 = .block (.inl r) ∨ (y.2 = .record ∧ y.1 = r)) →
      False := by
    intro hrole
    have hrr : recRole y.2 = true := by
      rcases hrole with h | h | ⟨h, -⟩ <;> rw [h] <;> rfl
    obtain ⟨r0, hr0, hy0⟩ := claimsH_recRole hye hrr
    rw [recordCellClaims_eq hy0 hrole] at hr0
    exact hlooks hr0

  -- A view claim on the block a: the view of a Bytes past the limit lies in what its count
  -- keeps, so a held Bytes of its kind has its view or its owner's view in a.
  have hviewC : y.2 = .view → y.1 = a → False := by
    intro hv ha
    have hya : (a, Claim.view) ∈ claimsH D (cellsOf w) e.2 := by
      rw [← ha, ← hv]; exact hye
    rcases e with ⟨j, y'⟩
    cases y' with
    | bytes z =>
      have hzk : viewKept D z = true := by
        simp only [overKind, Bool.and_eq_true] at hkept
        exact hkept.1
      rcases bytesClaims_view hya with hz | ⟨tag, val, cc, o', hk, ho, hpo⟩
      · obtain ⟨ptr, len, kind⟩ := z
        cases kind with
        | static => simp [viewKept] at hzk
        | heap base' l' cc' =>
          simp only [viewKept, beq_iff_eq] at hzk
          have hba : allocId base' = some a := by rw [← hzk]; exact hz
          have hzb : (a, Claim.block (.inr (Kind.heap base' l' cc'))) ∈
              claimsH D (cellsOf w) (.bytes ⟨ptr, len, .heap base' l' cc'⟩) := by
            simp [claimsH, bytesClaims, hba]
          have h0 := overApart_held hap (mem_overClaimsOf.mpr ⟨_, he, hzb⟩)
            (hheld (a, .block (.inl r)) (by simp)) rfl
          simp [Claim.Shares] at h0
        | owner tag val cc =>
          simp only at hz
          simp only [viewKept, hz, Option.all_some, Option.any_eq_true, beq_iff_eq] at hzk
          obtain ⟨o', ho, hpo⟩ := hzk
          obtain ⟨β, hβ, hβk⟩ := backed_bytes hap he (hback _ he) rfl (cc := cc) rfl
          exact hview β hβ (.inr ⟨tag, val, cc, o', hβk, ho, hpo⟩)
      · obtain ⟨β, hβ, hβk⟩ :=
          backed_bytes hap he (hback _ he) rfl (cc := cc) (by rw [hk]; rfl)
        exact hview β hβ (.inr ⟨tag, val, cc, o', hβk.trans hk, ho, hpo⟩)
    | token wd =>
      obtain ⟨⟨r1, refs1, st1⟩, hq⟩ := overKind_token hkept
      obtain ⟨⟨b1, s1, hwd⟩, hroq, -⟩ := recordAt_spec hq
      have hya' : (a, Claim.view) ∈ recordClaims D (cellsOf w) r1 := by
        simpa [claimsH, hwd, recordId] using hya
      unfold recordClaims at hya'
      rcases List.mem_append.mp hya' with h | h
      · have h0 := recordCellClaims_recRole h
        simp [recRole] at h0
      · rw [hroq] at h
        cases st1 with
        | native base1 l1 => cases h
        | external b' =>
          exact hview b' (backed_token hl he (hback _ he) rfl hq) (bytesClaims_view h)
    | arc _ => simp [claimsH] at hya
    | weak _ => simp [claimsH] at hya
    | buf _ _ _ => simp [overKind] at hkept
    | bufMut _ _ _ _ => simp [overKind] at hkept
    | own _ => simp [overKind] at hkept

  -- Each cell of the IoBuf, with the role that the IoBuf's claim there leaves.
  rw [hfoot] at hc0
  simp only [List.mem_cons, List.mem_singleton, List.not_mem_nil, or_false] at hc0
  have hblock : y.1 = a → False := fun hya => by
    have h1 := hsh (a, .view) (hheld _ (by simp)) hya.symm
    have h2 := hsh (a, .block (.inl r)) (hheld _ (by simp)) hya.symm
    rcases Claim.shares_view_block h1 h2 with h | h
    · exact hviewC h hya
    · exact hrecC (.inr (.inl h))
  rcases hc0 with h | h | h | h | h <;> rw [h] at hyc
  · have h0 := hsh (c.id, .own) (hheld _ (by simp)) hyc.symm
    rw [Claim.shares_own] at h0
    cases h0
  · exact hblock hyc
  · have h1 := hsh (r, .record) (hheld _ (by simp)) hyc.symm
    exact hrecC (.inr (.inr ⟨Claim.shares_record h1, hyc⟩))
  · have h1 := hsh (refs.id, .count (.inl r)) (hheld _ (by simp)) hyc.symm
    exact hrecC (.inl (Claim.shares_count h1))
  · exact hblock hyc

/-- The path of `From<IoBuf> for IoBufMut` at a native record whose raw count is 1 gives
`intoMutPost`, for a witness in which no reference past the limit claims a cell of `b`.
Premises: the handles are valid, the owner cell of `b` holds that record word. Outcomes: ok only. -/
theorem reuse_native_of {w : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost}
    {word : Ptr} {r : Nat} {refs : Atomic Usize} {base : Ptr} {lay : Layout}
    (hbg : BufsAt w (.buf b :: hs) i g)
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, ⟨refs, .native base lay⟩))
    (hu : cellAs (T := Usize) w refs.id = some 1)
    (hfz : ∀ c ∈ footH D (cellsOf w) (Handle.buf b).h, OverFree D (cellsOf w) g c)
    (hcs : Canons hs := by canons) :
    wp (core.convert.From.«from» (Self := IoBufMut) b) (intoMutPost w b hs) w := by
  have hrep : (cellAs (T := Ptr) (lessOf w g) b.owner._0.id).any
      (repBuf D (lessOf w g) b.ptr b.len.val.toNat) = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  have hrb : repBuf D (lessOf w g) b.ptr b.len.val.toNat word = true := by
    rw [lessOf_cellAs, hcw] at hrep
    simpa using hrep
  have hrecL : recordAt D (lessOf w g) word = some (r, ⟨refs, .native base lay⟩) := by
    rw [lessOf, recordAt_cellsLess, recordAt_shape (fun _ => rfl)]
    exact hrec
  have hc : repBufCore D (lessOf w g) b.ptr b.len.val.toNat word = true := by
    unfold repBuf at hrb
    simpa [hrecL] using hrb
  obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
  have hnv : nativeView (lessOf w g) base lay b.ptr b.len.val.toNat none = true := by
    rw [hw0] at hc hrecL
    unfold repBufCore at hc
    simp only [Bool.and_eq_true, hrecL] at hc
    exact hc.2.2
  obtain ⟨a, bb, s, o, rfl, hp, hhb, hsl, hon⟩ : ∃ a bb s o, base = .into a bb s 0 ∧
      b.ptr = .into a bb s o ∧ heapBlock (lessOf w g) a bb lay = true ∧ s = lay.size ∧
      o + b.len.val.toNat ≤ s := by
    match base, hq : b.ptr, hnv with
    | .into a1 b1 s1 0, .into a2 b2 s2 o2, hnv =>
      rw [nativeView_into] at hnv
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hnv
      obtain ⟨⟨⟨⟨⟨⟨⟨hhb, hsz⟩, ha⟩, hb⟩, hs⟩, hon⟩, -⟩, -⟩ := hnv
      subst ha hb hs
      exact ⟨a2, b2, s2, o2, rfl, rfl, hhb, hsz, hon⟩
  have hfit : bb + s < 2 ^ 64 := by
    have := heapBlock_end hhb
    unfold usizeMax at this
    omega
  have hu1 : countAt w refs = some 1 := by unfold countAt; rw [hu]; rfl
  refine wp_into_mut_native hcw hrec hu hp hsl hon hfit fun cap hcap => ?_
  obtain ⟨hl, ho, rest, hperm⟩ := hbg
  have hl' := live_perm hl hperm.symm
  obtain ⟨h1L, htok, hov⟩ := native_one (g := ⟨entries i (Handle.buf b :: hs) ++ rest, g.over⟩)
    (held := entries i hs ++ rest) hl' rfl hcw hrecL hu1
  have hrz : repMut D (lessOf w g) b.ptr b.len.val.toNat cap.val.toNat word = true := by
    rw [hcap, hp]
    rw [hp] at hrb
    exact repMut_of_buf_native hrb hrecL h1L
  have hinv : Rep.Inv D (lessOf w g) ((Handle.buf b).h :: (entries i hs ++ rest).map (·.2)) =
      true := hl'.1
  have hl2 := live_unswap (g := ⟨entries i (Handle.buf b :: hs) ++ rest, g.over⟩)
    (held := entries i hs ++ rest) (i := i) (word' := word) hl' rfl hcw rfl (fun _ => rfl) rfl
    hrz (native_sole hinv (by rw [lessOf_cellAs]; exact hcw) hrecL htok hrz) ?_
  · exact ⟨⟨⟨i, _, hl2, fun ⟨h, hh⟩ => ho ⟨h, hh⟩, rest, List.Perm.refl _⟩, by canons⟩, rfl, rfl,
      spared_refl _ _, fun _ _ => rfl, foot_reuse rfl (.inr (by rw [hcw]))⟩
  · intro c hc
    apply hfz c
    simp only [footH, Handle.h] at hc ⊢
    rw [show Rep.cellAs (T := Ptr) (cellsOf w) b.owner._0.id = some word from hcw]
    rcases List.mem_append.mp hc with hc | hc
    · exact List.mem_append_left _ (List.mem_cons_of_mem _ hc)
    · exact List.mem_append_right _ hc

/-- The path of `From<IoBuf> for IoBufMut` at a native record whose raw count is 1 gives
`intoMutPost`. The witness leaves out the references past the limit that no held handle backs
(`live_backed`), and then none claims a cell of `b` (`native_overFree`).
Premises: the handles are valid, the owner cell of `b` holds that record word. Outcomes: ok only. -/
theorem reuse_native {w : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost}
    {word : Ptr} {r : Nat} {refs : Atomic Usize} {base : Ptr} {lay : Layout}
    (hbg : BufsAt w (.buf b :: hs) i g)
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, ⟨refs, .native base lay⟩))
    (hu : cellAs (T := Usize) w refs.id = some 1)
    (hcs : Canons hs := by canons) :
    wp (core.convert.From.«from» (Self := IoBufMut) b) (intoMutPost w b hs) w := by
  obtain ⟨hl, ho, rest, hperm⟩ := hbg
  have hl' := live_backed (live_perm hl hperm.symm)
  have hu1 : countAt w refs = some 1 := by unfold countAt; rw [hu]; rfl
  refine reuse_native_of ⟨hl', fun ⟨h, hh⟩ => ho ⟨h, (List.mem_filter.mp hh).1⟩, rest,
    List.Perm.refl _⟩ hcw hrec hu ?_
  exact native_overFree hl' rfl hcw hrec hu1 fun e he => (List.mem_filter.mp he).2


/-- `From<IoBuf> for IoBufMut` at an external record, or at a native record whose raw count is
not 1, runs the copy. Premises: the owner cell holds the record word and the count cell a
`usize`. Outcomes: those of the copy. -/
theorem wp_into_mut_copy {w : World} {b : IoBuf} {word : Ptr} {r : Nat} {rv : RecordV}
    {u : Usize} (hcw : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, rv)) (hu : cellAs (T := Usize) w rv.refs.id = some u)
    (hsh : ∀ base lay, rv.storage = .native base lay → u ≠ 1) {Q : Post IoBufMut}
    (hq : wp (M.unwinding [core.mem.drop_glue b] (core.convert.AsRef.as_ref (T := Array U8) b) >>=
      fun t7 => M.unwinding [core.mem.drop_glue b] (IoBufMut.From_RefSlice.«from» t7) >>=
        fun ret => core.mem.drop_glue b >>= fun _ => pure ret) Q w) :
    wp (core.convert.From.«from» (Self := IoBufMut) b) Q w := by
  obtain ⟨b0, x, val, rg, rfl, hx, hl, hb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrec
  have gs : ∀ Q : Post Storage, wp (Ref.get (Ref.field (Ref.ofPtr (R := Record)
      RECORD_TAG (.into r b0 40 0)) fun v => v.storage)) Q w = Q.ok rg.storage w :=
    fun Q => by rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
      wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b0 40 0))
        fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have hu' : cellAs (T := Usize) w rg.refs.id = some u := by rw [hrefs]; exact hu
  show wp (IoBufMut.From_commonware_runtime_iobuf_buf_IoBuf.«from» b) Q w
  unfold IoBufMut.From_commonware_runtime_iobuf_buf_IoBuf.«from» IoBuf.try_into_mut
  simp only [bind_assoc, pure_bind]
  rw [wp_bind, wp_ownerCell_get _ hcw]
  simp only [Post.bind_ok, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil,
    descriptor_record hrec, is_empty_record hrec, pure_bind,
    Bool.false_eq_true, ↓reduceIte]
  unfold Owner.storage Owner.record
  simp only [is_empty_record hrec, pure_bind, Bool.false_eq_true, ↓reduceIte, bind_assoc,
    M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
  rw [wp_bind, gs]
  cases hs' : rg.storage with
  | External bs =>
    simp only [Post.bind_ok, core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte, pure_bind,
      M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
    exact hq
  | Native base lay =>
    have hu1 : u ≠ 1 := hsh base lay (by rw [← hst, hs']; rfl)
    simp only [Post.bind_ok, bind_assoc]
    rw [wp_bind, gs]
    simp only [Post.bind_ok, hs', bind_assoc]
    rw [wp_bind, gs]
    simp only [Post.bind_ok, hs', bind_assoc]
    unfold Owner.is_unique Owner.refs Owner.record
    simp only [pure_bind, bind_assoc]
    rw [wp_bind, wp_unwinding_of_ok (fun Q => by
      rw [wp_bind, gf]; simp only [Post.bind_ok]; rw [wp_bind, wp_load_usize _ hu' _ rfl]
      simp only [Post.bind_ok, wp_pure]
      rfl)]
    have hf : (u == 1) = false := by simpa using hu1
    simp only [Post.bind_ok, hf, Bool.false_eq_true, ↓reduceIte, core.mem.drop_glue_if,
      pure_bind, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
    exact hq

/--
`From<IoBuf> for IoBufMut` over the generated code: a valid `IoBufMut` of the bytes of `b`, the
others spared and unmoved, and the new handle reaches cells of `b` or new cells.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: ok only. A descriptor, or a native record whose raw count is 1, hands its block over and
the world does not change. Otherwise the bytes are copied and `b` is dropped. No panic, UB,
crash or divergence.
-/
theorem into_mut_full {w : World} {hs : List Handle} (b : IoBuf) (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufMut) b) (intoMutPost w b hs) w := by
  have hb0 := hb
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  obtain ⟨word, hcw, hcase⟩ := clone_word_cases hbg
  rcases hcase with h0 | ⟨d, a, bb, s, o, x, slot, hw, hp, hd, hd64, -, -, hoe, -, -, -⟩ |
    ⟨r, rv, u, lk, hrec, hk⟩
  · subst h0
    show wp (IoBufMut.From_commonware_runtime_iobuf_buf_IoBuf.«from» b) _ w
    unfold IoBufMut.From_commonware_runtime_iobuf_buf_IoBuf.«from» IoBuf.try_into_mut
    simp only [bind_assoc, pure_bind]
    rw [wp_bind, wp_ownerCell_get _ hcw]
    simp only [Post.bind_ok, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil,
    descriptor_eq, is_empty_eq, Ptr.address, pure_bind, Nat.zero_mod,
      Nat.zero_ne_one, ↓reduceIte, beq_self_eq_true]
    by_cases hl : (b.len == 0) = true
    · simp only [hl, ↓reduceIte, bind_assoc, pure_bind, core.mem.drop_glue_if,
        Bool.false_eq_true, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
      refine default_path_wp b hb0 ?_
      have := congrArg (fun z : Usize => z.val.toNat) (beq_iff_eq.mp hl)
      exact this
    · simp only [hl, ↓reduceIte, Bool.false_eq_true, pure_bind, core.mem.drop_glue_if,
        M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]
      exact copy_path_wp b hb0
  · subst hw
    exact reuse_desc hbg hcw hd hd64 hp hoe
  · have hu : cellAs (T := Usize) w rv.refs.id = some u := by
      unfold cellAs; rw [hk]; simp [Cell.dec_enc]
    obtain ⟨refs, st⟩ := rv
    by_cases h1 : (∃ base lay, st = .native base lay) ∧ u = 1
    · obtain ⟨⟨base, lay, rfl⟩, rfl⟩ := h1
      exact reuse_native hbg hcw hrec hu
    · refine wp_into_mut_copy hcw hrec hu (fun base lay hst hu1 => h1 ⟨⟨base, lay, hst⟩, hu1⟩)
        (copy_path_wp b hb0)


/--
`into_mut_spared` of `Std/BufferLawsOps.lean` over the generated `From<IoBuf> for IoBufMut`: a
valid `IoBufMut` of the same readable bytes, the others spared and unmoved.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: ok only (`into_mut_full`). No panic, UB, crash or divergence.
-/
theorem into_mut_spared {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufMut) b)
      { ok := fun m w' => Bufs w' (.mut m :: hs) ∧ view w' (.mut m) = view w (.buf b)
          ∧ len m = blen b ∧ Spared hs w w' ∧ Unmoved hs w w' } w :=
  wp_mono (into_mut_full b hb)
    (fun _ _ h => ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1, h.2.2.2.2.1⟩)
    (fun h => h) (fun _ h => h) (fun h => h)

/--
`into_mut_fresh` of `Std/BufferLawsGuar.lean` over the generated code: the new `IoBufMut`
reaches cells of `b` or new cells.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: ok only (`into_mut_full`). The post allows the others.
-/
theorem into_mut_fresh (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufMut) b)
      (freshPost (foot w [.buf b]) w fun y => [.mut y]) w :=
  wp_mono (into_mut_full b hb) (fun _ _ h => h.2.2.2.2.2) (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)

/--
`into_mut_stays` of `Std/BufferLawsGuar.lean` over the generated code: a return changes no cell
that existed outside the footprint of `b`, and nothing but cells and the oracle position.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: ok only (`into_mut_full`), with `into_mut_always` at the end world. The post allows
the others.
-/
theorem into_mut_stays (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufMut) b) (staysPost (foot w [.buf b]) w) w := by
  have hw := into_mut_full b hb
  have ha := into_mut_always b hb
  unfold wp at hw ⊢
  cases hr : (core.convert.From.«from» (Self := IoBufMut) b).result w with
  | ok m w' => exact ha.result_ok hr
  | panic => trivial
  | ub => rw [hr] at hw; exact hw.elim
  | crash w' => trivial
  | div => trivial

end Commonware.LawProof
