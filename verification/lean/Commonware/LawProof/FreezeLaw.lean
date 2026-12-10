import Commonware.LawProof.Transfer
import Commonware.LawProof.DropMut
import Commonware.LawProof.CopyFromSlice

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

theorem tail_div_eq (t : Usize) :
    (RInt.ofInt (((UInt64.toNat (RInt.ofInt (t.val.toNat : Int) : UInt64)) : Int) / 131072) :
      UInt64) = UInt64.ofNat (t.val.toNat / 131072) := by
  have hu : t.val.toNat < 2 ^ 64 := t.val.toNat_lt
  rw [toNat_ofInt_nat, Nat.mod_eq_of_lt hu]
  have e1 : ((t.val.toNat : Int) / 131072) = ((t.val.toNat / 131072 : Nat) : Int) := by omega
  rw [e1, ofInt_u64]

theorem tail_mul_eq (t : Usize) :
    (RInt.ofInt (((UInt64.toNat (RInt.ofInt (t.val.toNat : Int) : UInt64)) : Int) * 128) :
      UInt64) = UInt64.ofNat (t.val.toNat * 128) := by
  have hu : t.val.toNat < 2 ^ 64 := t.val.toNat_lt
  rw [toNat_ofInt_nat, Nat.mod_eq_of_lt hu]
  have e1 : ((t.val.toNat : Int) * 128) = ((t.val.toNat * 128 : Nat) : Int) := by omega
  rw [e1, ofInt_u64]

theorem tail_field_fit {t : Usize} (ht : t.val.toNat < 2 ^ 17) :
    Format.tail_field F64 t = pure (some (t.val * 128)) := by
  unfold Format.tail_field
  simp only [tail_shift_eq, pure_bind, massert, U64.shr, U64.shl, RInt.shr, RInt.shl,
    toInt_u64, toInt_u32, Usize.toU64, RInt.cast, toInt_usize]
  simp (config := { decide := true })
  rw [tail_div_eq, tail_mul_eq, show t.val.toNat / 131072 = 0 by omega]
  have e3 : UInt64.ofNat (t.val.toNat * 128) = t.val * 128 := by
    apply UInt64.toNat_inj.mp
    rw [UInt64.toNat_ofNat', UInt64.toNat_mul]
    rfl
  simp [e3]

theorem tail_field_big {t : Usize} (ht : 2 ^ 17 ≤ t.val.toNat) :
    Format.tail_field F64 t = pure none := by
  unfold Format.tail_field
  simp only [tail_shift_eq, pure_bind, massert, U64.shr, U64.shl, RInt.shr, RInt.shl,
    toInt_u64, toInt_u32, Usize.toU64, RInt.cast, toInt_usize]
  simp (config := { decide := true })
  have hu : t.val.toNat < 2 ^ 64 := t.val.toNat_lt
  have hne : UInt64.ofNat (t.val.toNat / 131072) ≠ 0 := by
    intro h
    have := congrArg UInt64.toNat h
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega)] at this
    simp at this
    omega
  rw [tail_div_eq]
  intro h
  exact absurd h hne

/-- Bits 7 to 23 of a word whose tail field is zero are clear, so the complement of the tail
mask keeps the word. -/
theorem and_notMask {d : Nat} (hd : d < 2 ^ 64) (ht : d / 2 ^ 7 % 2 ^ 17 = 0) :
    d &&& (2 ^ 64 - 1 - 16777088) = d := by
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_and]
  cases hdi : d.testBit i with
  | false => rfl
  | true =>
    rw [Bool.true_and]
    by_cases h64 : 64 ≤ i
    · have := Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hd (Nat.pow_le_pow_right (by decide) h64))
      rw [hdi] at this
      cases this
    · by_cases hmid : 7 ≤ i ∧ i < 24
      · exfalso
        have h1 := Nat.testBit_mod_two_pow (d / 2 ^ 7) 17 (i - 7)
        rw [ht, Nat.zero_testBit, Nat.testBit_div_two_pow, show i - 7 + 7 = i by omega, hdi] at h1
        simp at h1
        omega
      · have key : ∀ j, j < 64 → ¬ (7 ≤ j ∧ j < 24) →
            (2 ^ 64 - 1 - 16777088 : Nat).testBit j = true := by
          decide
        exact key i (by omega) hmid

/-- A tail below `2 ^ 17` fills only the tail field, which is clear. -/
theorem or_tail {d t : Nat} (ht0 : d / 2 ^ 7 % 2 ^ 17 = 0) (ht : t < 2 ^ 17) :
    d ||| t * 128 = d + t * 128 := by
  have hL : d % 2 ^ 24 < 2 ^ 7 := by omega
  have e1 : 2 ^ 24 * (d / 2 ^ 24) + d % 2 ^ 24 = 2 ^ 24 * (d / 2 ^ 24) ||| d % 2 ^ 24 :=
    Nat.two_pow_add_eq_or_of_lt (by omega) _
  have e2 : 2 ^ 7 * t + d % 2 ^ 24 = 2 ^ 7 * t ||| d % 2 ^ 24 := Nat.two_pow_add_eq_or_of_lt hL t
  have e3 : 2 ^ 24 * (d / 2 ^ 24) + (2 ^ 7 * t + d % 2 ^ 24) =
      2 ^ 24 * (d / 2 ^ 24) ||| (2 ^ 7 * t + d % 2 ^ 24) :=
    Nat.two_pow_add_eq_or_of_lt (by omega) _
  have hd : d = 2 ^ 24 * (d / 2 ^ 24) + d % 2 ^ 24 := by omega
  have hT : t * 128 = 2 ^ 7 * t := by omega
  calc d ||| t * 128
      = (2 ^ 24 * (d / 2 ^ 24) ||| d % 2 ^ 24) ||| 2 ^ 7 * t := by rw [← e1, ← hd, hT]
    _ = 2 ^ 24 * (d / 2 ^ 24) ||| (2 ^ 7 * t ||| d % 2 ^ 24) := by
        rw [Nat.or_assoc, Nat.or_comm (d % 2 ^ 24)]
    _ = d + t * 128 := by rw [← e2, ← e3]; omega

theorem with_tail_fit (word : U64) {t : Usize} (ht : t.val.toNat < 2 ^ 17) :
    Format.with_tail F64 word t = pure (some (word &&& ~~~16777088 ||| t.val * 128)) := by
  unfold Format.with_tail
  simp only [tail_field_fit ht, pure_bind, tail_mask_eq, U64.and, U64.or, U64.not]

theorem with_tail_big (word : U64) {t : Usize} (ht : 2 ^ 17 ≤ t.val.toNat) :
    Format.with_tail F64 word t = pure none := by
  unfold Format.with_tail
  simp only [tail_field_big ht, pure_bind]

theorem toU64_mk (u : UInt64) : (Usize.toU64 ⟨u⟩ : U64) = u := by
  apply UInt64.toNat_inj.mp
  show UInt64.toNat (RInt.ofInt (u.toNat : Int)) = _
  rw [toNat_ofInt_nat]; exact Nat.mod_eq_of_lt u.toNat_lt

theorem desc_with_tail_fit (u : UInt64) {t : Usize} (ht : t.val.toNat < 2 ^ 17) :
    Descriptor.with_tail ⟨⟨u⟩⟩ t =
      pure (some ⟨U64.toUsize (u &&& ~~~16777088 ||| t.val * 128)⟩) := by
  unfold Descriptor.with_tail FORMAT FORMAT_64
  simp only [toU64_mk, pure_bind, with_tail_fit _ ht]

theorem desc_with_tail_big (u : UInt64) {t : Usize} (ht : 2 ^ 17 ≤ t.val.toNat) :
    Descriptor.with_tail ⟨⟨u⟩⟩ t = pure none := by
  unfold Descriptor.with_tail FORMAT FORMAT_64
  simp only [toU64_mk, pure_bind, with_tail_big _ ht]

theorem toUsize_eq (X : UInt64) : (U64.toUsize X : Usize) = addrOf (.addr X.toNat) := by
  show (RInt.ofInt (RInt.toInt X) : Usize) = _
  rw [toInt_u64, ofInt_usize]
  rfl

/-- The word `with_tail` makes of a descriptor `d` without a tail and a tail `t` that fits. -/
theorem tail_word {d t : Nat} (hd64 : d < 2 ^ 64) (ht0 : d / 2 ^ 7 % 2 ^ 17 = 0) (ht : t < 2 ^ 17)
    (tv : UInt64) (htv : tv.toNat = t) :
    (UInt64.ofNat d &&& ~~~16777088 ||| tv * 128).toNat = d + t * 128 := by
  rw [UInt64.toNat_or, UInt64.toNat_and, UInt64.toNat_not, UInt64.toNat_ofNat', UInt64.toNat_mul,
    htv, Nat.mod_eq_of_lt hd64]
  rw [show UInt64.size - 1 - (16777088 : UInt64).toNat = 2 ^ 64 - 1 - 16777088 from rfl,
    and_notMask hd64 ht0, show (128 : UInt64).toNat = 128 from rfl, Nat.mod_eq_of_lt (by omega)]
  exact or_tail ht0 ht

/-- The generated `Owner::frozen` of a word that is no descriptor (empty or a record): the word
itself. Ok only. -/
theorem frozen_noDesc {o : Owner} (h : ¬ o._0.address % 2 = 1) (p : Ptr) (n c : Usize) :
    Owner.frozen o p n c = pure o := by
  unfold Owner.frozen
  simp only [descriptor_eq, if_neg h, pure_bind]

/-- The generated `Owner::frozen` of a descriptor `d` without a tail, for `n` readable bytes of
capacity `c` whose spare capacity fits a tail: the descriptor with tail `c - n`. Ok only. -/
theorem frozen_fit {d : Nat} (hd : d % 2 = 1) (hd64 : d < 2 ^ 64) (ht0 : (unpack64 d).tail = 0)
    (p : Ptr) {n c : Usize} (hnc : n.val.toNat ≤ c.val.toNat)
    (hfit : c.val.toNat - n.val.toNat < 2 ^ 17) :
    Owner.frozen ⟨.addr d⟩ p n c =
      pure ⟨.addr (d + (c.val.toNat - n.val.toNat) * 128)⟩ := by
  have ht0' : d / 2 ^ 7 % 2 ^ 17 = 0 := ht0
  have hsub : (c.val - n.val).toNat = c.val.toNat - n.val.toNat :=
    UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr hnc)
  have hlt : d + (c.val.toNat - n.val.toNat) * 128 < 2 ^ 64 := by omega
  have hw : Descriptor.with_tail ⟨addrOf (.addr d)⟩ ⟨c.val - n.val⟩ =
      pure (some ⟨addrOf (.addr (d + (c.val.toNat - n.val.toNat) * 128))⟩) := by
    rw [show addrOf (.addr d) = ⟨UInt64.ofNat d⟩ from rfl,
      desc_with_tail_fit _ (by rw [hsub]; exact hfit), toUsize_eq,
      tail_word hd64 ht0' hfit _ hsub]
  unfold Owner.frozen
  simp only [descriptor_eq, Ptr.address, hd, ↓reduceIte, pure_bind,
    core.num.Usize.wrapping_sub_eq, hw, core.option.Option.map_or_else, from_desc_eq hlt]

/-- The generated `Owner::frozen` of a descriptor `d` whose spare capacity does not fit a tail:
`Descriptor::into_record` boxes a record with count 1 over the block. Ok only. -/
theorem wp_frozen_big {w : World} {d a bb s o : Nat} {n c : Usize} {x : Alloc}
    (hd : d % 2 = 1) (hd64 : d < 2 ^ 64) (hx : allocOf w a = some x) (hl : x.live = true)
    (hoe : o + c.val.toNat + (unpack64 d).tail = (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true)
    (hnc : n.val.toNat ≤ c.val.toNat) (hbig : 2 ^ 17 ≤ c.val.toNat - n.val.toNat)
    (Q : Post Owner) :
    wp (Owner.frozen ⟨.addr d⟩ (.into a bb s o) n c) Q w =
      Q.ok ⟨refsP w 1⟩
        (refsW w 1 (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩) := by
  have hsub : (c.val - n.val).toNat = c.val.toNat - n.val.toNat :=
    UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr hnc)
  have hw : Descriptor.with_tail ⟨addrOf (.addr d)⟩ ⟨c.val - n.val⟩ = pure none := by
    rw [show addrOf (.addr d) = ⟨UInt64.ofNat d⟩ from rfl]
    exact desc_with_tail_big _ (by rw [hsub]; exact hbig)
  unfold Owner.frozen
  simp only [descriptor_eq, Ptr.address, hd, ↓reduceIte, pure_bind,
    core.num.Usize.wrapping_sub_eq, hw, core.option.Option.map_or_else]
  unfold Owner.frozen.closure_0 Descriptor.into_record
  simp only [bind_pure]
  rw [wp_into_record_desc hd64 hx hl hoe hv]

theorem usize_eq_zero {u : Usize} (h0 : u.val.toNat = 0) : u = 0 := by
  have hv : u.val = 0 := UInt64.toNat_inj.mp (by rw [h0]; rfl)
  cases u with
  | mk v => simp only at hv; subst hv; rfl

/-- The generated `IoBufMut::freeze` of a handle without readable bytes: its drop, then
`IoBuf::default`. -/
theorem freeze_zero {b : IoBufMut} (h0 : b.len.val.toNat = 0) :
    IoBufMut.freeze b = (core.marker.Destruct.drop_glue b >>= fun _ =>
      core.default.Default.default (Self := IoBuf)) := by
  have e : (b.len == (0 : Usize)) = true := by rw [usize_eq_zero h0]; rfl
  unfold IoBufMut.freeze
  simp only [e, ↓reduceIte, core.mem.drop_glue, bind_pure, core.mem.drop_glue_if,
    Bool.false_eq_true, M.unwinding_cons_pure, M.unwinding_nil]

/-- The generated `IoBufMut::freeze` of a handle with readable bytes: the frozen word in a new
owner cell, over the same view. A panic of `Owner::frozen` drops the handle as it unwinds. -/
theorem freeze_pos {b : IoBufMut} (h0 : 0 < b.len.val.toNat) :
    IoBufMut.freeze b = (M.unwinding [core.mem.drop_glue b]
      (Owner.frozen b.owner b.ptr b.len b.cap) >>= fun o =>
        OwnerCell.new o >>= fun c => pure ⟨b.ptr, b.len, c⟩) := by
  unfold IoBufMut.freeze
  simp only [usize_ne_zero h0, Bool.false_eq_true, ↓reduceIte, pure_bind, bind_pure,
    core.mem.drop_glue_if, M.unwinding_pure, M.unwinding_cons_pure, M.unwinding_nil]

/-! ## The stepping of the generated `freeze` by owner word -/

/-- The generated `freeze` of a handle with readable bytes whose word is no descriptor: a new
owner cell that holds the word. Ok only. -/
theorem wp_freeze_noDesc {b : IoBufMut} (h0 : 0 < b.len.val.toNat)
    (hev : ¬ b.owner._0.address % 2 = 1) (Q : Post IoBuf) (w : World) :
    wp (IoBufMut.freeze b) Q w =
      Q.ok ⟨b.ptr, b.len, ⟨⟨w.cells.length⟩⟩⟩
        (w.addCell ⟨Cell.enc b.owner._0, .free⟩) := by
  rw [freeze_pos h0, frozen_noDesc hev, M.unwinding_pure, pure_bind, wp_bind, wp_owner_new]
  simp only [Post.bind_ok, wp_pure]

/-- The generated `freeze` of a descriptor handle whose spare capacity fits a tail: a new owner
cell that holds the descriptor with that tail. Ok only. -/
theorem wp_freeze_fit {b : IoBufMut} {d : Nat} (h0 : 0 < b.len.val.toNat)
    (hw : b.owner._0 = .addr d) (hd : d % 2 = 1) (hd64 : d < 2 ^ 64) (ht0 : (unpack64 d).tail = 0)
    (hnc : b.len.val.toNat ≤ b.cap.val.toNat)
    (hfit : b.cap.val.toNat - b.len.val.toNat < 2 ^ 17) (Q : Post IoBuf) (w : World) :
    wp (IoBufMut.freeze b) Q w =
      Q.ok ⟨b.ptr, b.len, ⟨⟨w.cells.length⟩⟩⟩ (w.addCell ⟨Cell.enc
        (Ptr.addr (d + (b.cap.val.toNat - b.len.val.toNat) * 128)), .free⟩) := by
  have ho : b.owner = ⟨.addr d⟩ := by rw [← hw]
  rw [freeze_pos h0, ho, frozen_fit hd hd64 ht0 _ hnc hfit, M.unwinding_pure, pure_bind, wp_bind,
    wp_owner_new]
  simp only [Post.bind_ok, wp_pure]

/-- The generated `freeze` of a descriptor handle whose spare capacity does not fit a tail: a
record with count 1 over the block, then a new owner cell that holds the record word. Ok only. -/
theorem wp_freeze_big {w : World} {b : IoBufMut} {d a bb s o : Nat} {x : Alloc}
    (h0 : 0 < b.len.val.toNat) (hw : b.owner._0 = .addr d) (hp : b.ptr = .into a bb s o)
    (hd : d % 2 = 1) (hd64 : d < 2 ^ 64) (hx : allocOf w a = some x) (hl : x.live = true)
    (hoe : o + b.cap.val.toNat + (unpack64 d).tail = (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true)
    (hnc : b.len.val.toNat ≤ b.cap.val.toNat)
    (hbig : 2 ^ 17 ≤ b.cap.val.toNat - b.len.val.toNat) (Q : Post IoBuf) :
    wp (IoBufMut.freeze b) Q w =
      Q.ok ⟨b.ptr, b.len, ⟨⟨w.cells.length + 2⟩⟩⟩
        ((refsW w 1 (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩).addCell
          ⟨Cell.enc (refsP w 1), .free⟩) := by
  have hf : Owner.frozen b.owner b.ptr b.len b.cap =
      Owner.frozen ⟨.addr d⟩ (.into a bb s o) b.len b.cap := by
    rw [← hw, ← hp]
  rw [freeze_pos h0, wp_bind, hf, wp_unwinding_of_ok (wp_frozen_big hd hd64 hx hl hoe hv hnc hbig)]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_owner_new]
  simp only [Post.bind_ok, wp_pure, refsW_length]

/-! ## The view checks of the new handle -/

theorem nativeView_none {v : World} {base : Ptr} {l : Layout} {p : Ptr} {n cap : Nat}
    (h : nativeView v base l p n (some cap) = true) : nativeView v base l p n none = true := by
  match base, p with
  | .into a b s 0, .into a' b' s' o =>
    rw [nativeView_into] at h ⊢
    simp only [Bool.and_eq_true] at h ⊢
    obtain ⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, -⟩, h8⟩ := h
    exact ⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, trivial⟩, h8⟩
  | .into _ _ _ (_ + 1), _ => simp [nativeView] at h
  | .addr _, _ => simp [nativeView] at h
  | .into _ _ _ 0, .addr _ => simp [nativeView] at h

/-- The view check of an `IoBufMut` of a record word holds for an `IoBuf` of the same view. -/
theorem repBuf_of_mut_rec {v : World} {p : Ptr} {n cap r bw s o : Nat}
    (h : repMut D v p n cap (.into r bw s o) = true) : repBuf D v p n (.into r bw s o) = true := by
  unfold repMut at h
  unfold repBuf repBufCore
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨⟨-, hprov⟩, h⟩ := h
  rw [Bool.or_eq_true]
  left
  rw [hprov, Bool.true_and]
  cases hr : recordAt D v (.into r bw s o) with
  | none => rw [hr] at h; cases h
  | some q =>
    obtain ⟨r', refs, st⟩ := q
    cases st with
    | external bs => rw [hr] at h; cases h
    | native base l =>
      rw [hr] at h
      simp only [Bool.and_eq_true, beq_iff_eq] at h ⊢
      obtain ⟨hc, hnv⟩ := h
      refine ⟨by rw [hc]; decide, nativeView_none hnv⟩

theorem repBufCore_desc_eq (u : World) (a b s o n m : Nat) :
    repBufCore D u (.into a b s o) n (.addr (m + 1)) =
      (provOk u (.into a b s o) &&
        ((m + 1) % 2 == 1 && decide (m + 1 < 2 ^ 64)
          && heapBlock u a b ⟨(unpack64 (m + 1)).size, (unpack64 (m + 1)).align⟩
          && s == (unpack64 (m + 1)).size
          && o + n + (unpack64 (m + 1)).tail == (unpack64 (m + 1)).size
          && (bytesAt u (.into a b s o) n).isSome)) := rfl

/-- The fields of a descriptor without a tail after the tail `t` is set. -/
theorem unpack_tail {d t : Nat} (ht0 : (unpack64 d).tail = 0) (ht : t < 2 ^ 17) :
    unpack64 (d + t * 128) = ⟨(unpack64 d).size, (unpack64 d).align, t⟩ := by
  have ht0' : d / 2 ^ 7 % 2 ^ 17 = 0 := ht0
  unfold unpack64
  have e1 : (d + t * 128) / 2 ^ 24 = d / 2 ^ 24 := by omega
  have e2 : (d + t * 128) / 2 % 2 ^ 6 = d / 2 % 2 ^ 6 := by omega
  have e3 : (d + t * 128) / 2 ^ 7 % 2 ^ 17 = t := by omega
  rw [e1, e2, e3]

/-- The view check of a descriptor `IoBufMut` holds for an `IoBuf` of the same view whose
descriptor has the spare capacity as its tail. -/
theorem repBuf_of_mut_desc {v : World} {a bb s o n cap d : Nat}
    (h : repMut D v (.into a bb s o) n cap (.addr d) = true) (hd : d % 2 = 1)
    (hfit : cap - n < 2 ^ 17) :
    repBuf D v (.into a bb s o) n (.addr (d + (cap - n) * 128)) = true := by
  obtain ⟨hnc, hprov, hd64, ht0, hhb, hsz, hoe, hby⟩ := repMut_desc h hd
  have ht0' : d / 2 ^ 7 % 2 ^ 17 = 0 := ht0
  have hu := unpack_tail ht0 hfit
  obtain ⟨m, hm⟩ : ∃ m, d + (cap - n) * 128 = m + 1 := ⟨d + (cap - n) * 128 - 1, by omega⟩
  unfold repBuf
  rw [Bool.or_eq_true]
  left
  rw [hm, repBufCore_desc_eq, ← hm, hu]
  simp only [hprov, hhb, hby, Bool.true_and, Bool.and_true, Bool.and_eq_true, beq_iff_eq,
    decide_eq_true_eq]
  exact ⟨⟨⟨by omega, by omega⟩, hsz⟩, by omega⟩

theorem repMut_addr_odd {u : World} {a bb s o n cap m : Nat}
    (h : repMut D u (.into a bb s o) n cap (.addr (m + 1)) = true) : (m + 1) % 2 = 1 := by
  rw [repMut_desc_eq] at h
  simp only [Bool.and_eq_true, beq_iff_eq] at h
  exact h.2.1.1.1.1.1.1

/-! ## The law -/

/-- The postcondition of the law `freeze` of `Std/BufferLaws.lean`. -/
def freezePost (w : World) (b : IoBufMut) (hs : List Handle) : Post IoBuf where
  ok y w' := Bufs w' (.buf y :: hs) ∧ view w' (.buf y) = view w (.mut b)
    ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'

/-- `freeze` of a handle without readable bytes: the law `drop_mut`, then `default_buf`. -/
theorem freeze_zeroLen {w : World} {b : IoBufMut} {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) (h0 : b.len.val.toNat = 0) :
    wp (IoBufMut.freeze b) (freezePost w b hs) w := by
  rw [freeze_zero h0, wp_bind]
  refine wp_mono (drop_mut hb) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro _ w1 ⟨hb1, hk1, hu1⟩
  simp only [Post.bind_ok]
  refine wp_mono (default_buf hb1) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro y w2 ⟨hb2, hv2, hk2, hu2⟩
  exact ⟨hb2, by rw [hv2, view_mut_empty h0], keeps_trans_foot hk1 hk2,
    fun h hh => (hu2 h hh).trans (hu1 h hh)⟩

/-- The post of `freeze` once the new handle is held: a world of more cells in which the task
that held `b` holds the new `IoBuf` over the same view. -/
theorem freeze_done {w w' : World} {b : IoBufMut} {hs : List Handle} {i : Nat}
    {rest over : List (Nat × H)} {y : IoBuf}
    (hb : Bufs w (.mut b :: hs)) (hext : ∃ new, w'.cells = w.cells ++ new)
    (hl : Live D (w', ⟨(i, (Handle.buf y).h) :: (entries i hs ++ rest), over⟩))
    (ho : ∀ h, (i, h) ∉ over) (hp : y.ptr = b.ptr) (hn : y.len = b.len)
    (hcs : Canons hs := by canons) :
    (freezePost w b hs).ok y w' := by
  have hku := keeps_unmoved_ext (forget hb) hext
  have hlt := foot_lt hb
  obtain ⟨new, he⟩ := hext
  have hcl : ∀ c, c < w.cells.length → w'.cells[c]? = w.cells[c]? := fun c hc => by
    rw [he, List.getElem?_append_left hc]
  refine ⟨⟨⟨i, _, hl, fun ⟨h, hh⟩ => ho h hh, rest, List.Perm.refl _⟩, by canons⟩, ?_, hku⟩
  simp only [view]
  rw [viewBytes_congr (h := (Handle.buf y).h) fun a ha => hcl a (hlt a ?_)]
  · simp only [Handle.h, viewBytes, hp, hn]
  · rw [foot_cons_eq]
    apply List.mem_append_left
    show a ∈ footH D w (Handle.mut b).h
    apply viewAlloc_mem_footH
    simpa [Handle.h, viewAlloc_buf, viewAlloc_bufMut, hp] using ha

/-- `freeze` of a handle with readable bytes under a record word. -/
theorem freeze_rec {w : World} {b : IoBufMut} {hs : List Handle} {i : Nat} {g : Ghost}
    (hbg : BufsAt w (.mut b :: hs) i g) (h0 : 0 < b.len.val.toNat) {r bw s o : Nat}
    (hw : b.owner._0 = .into r bw s o) (hcs : Canons hs := by canons) :
    wp (IoBufMut.freeze b) (freezePost w b hs) w := by
  have hb : Bufs w (.mut b :: hs) := ⟨⟨i, g, hbg⟩, by canons⟩
  have hrep : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  have hev : ¬ b.owner._0.address % 2 = 1 := by
    rw [hw] at hrep ⊢
    have : ∃ q, recordAt D (lessOf w g) (.into r bw s o) = some q := by
      unfold repMut at hrep
      cases hr : recordAt D (lessOf w g) (.into r bw s o) with
      | none => rw [hr] at hrep; simp at hrep
      | some q => exact ⟨q, rfl⟩
    obtain ⟨⟨r', rec⟩, hq⟩ := this
    obtain ⟨b', s', x, he, -, -, -, -, -, -, -, -, hev⟩ := recordAt_alloc hq
    simp only [Ptr.into.injEq] at he
    obtain ⟨-, rfl, -, rfl⟩ := he
    simp [Ptr.address, hev]
  obtain ⟨hl, ho, rest, hp⟩ := hbg
  have hl' := live_perm hl hp.symm
  rw [wp_freeze_noDesc h0 hev]
  refine freeze_done (rest := rest) (over := g.over) hb ⟨_, rfl⟩ ?_ (fun h hh => ho ⟨h, hh⟩)
    rfl rfl
  exact live_swap (g := ⟨entries i (Handle.mut b :: hs) ++ rest, g.over⟩) hl' rfl rfl
    (fun _ => rfl) rfl
    (fun v hv => by rw [hw] at hv ⊢; exact repBuf_of_mut_rec hv)

/-- `freeze` of a descriptor handle whose spare capacity fits a tail. -/
theorem freeze_descFit {w : World} {b : IoBufMut} {hs : List Handle} {i : Nat} {g : Ghost}
    (hbg : BufsAt w (.mut b :: hs) i g) (h0 : 0 < b.len.val.toNat) {d a bb s o : Nat}
    (hw : b.owner._0 = .addr d) (hd : d % 2 = 1) (hpp : b.ptr = .into a bb s o)
    (hfit : b.cap.val.toNat - b.len.val.toNat < 2 ^ 17) (hcs : Canons hs := by canons) :
    wp (IoBufMut.freeze b) (freezePost w b hs) w := by
  have hb : Bufs w (.mut b :: hs) := ⟨⟨i, g, hbg⟩, by canons⟩
  have hrep : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  rw [hw, hpp] at hrep
  obtain ⟨hnc, -, hd64, ht0, -, -, -, -⟩ := repMut_desc hrep hd
  obtain ⟨hl, ho, rest, hp⟩ := hbg
  have hl' := live_perm hl hp.symm
  rw [wp_freeze_fit h0 hw hd hd64 ht0 hnc hfit]
  refine freeze_done (rest := rest) (over := g.over) hb ⟨_, rfl⟩ ?_ (fun h hh => ho ⟨h, hh⟩)
    rfl rfl
  refine live_swap (g := ⟨entries i (Handle.mut b :: hs) ++ rest, g.over⟩) hl' rfl
    (by rw [hw]; rfl) (fun _ => by rw [hw]; rfl) ?_ ?_
  · have h1 : (d + (b.cap.val.toNat - b.len.val.toNat) * 128) % 2 = 1 := by omega
    rw [hw]
    simp [isDesc, h1, hd]
  · intro v hv
    rw [hw, hpp] at hv
    rw [hpp]
    exact repBuf_of_mut_desc hv hd hfit

/-- `freeze` of a descriptor handle whose spare capacity does not fit a tail. -/
theorem freeze_descBig {w : World} {b : IoBufMut} {hs : List Handle} {i : Nat} {g : Ghost}
    (hbg : BufsAt w (.mut b :: hs) i g) (h0 : 0 < b.len.val.toNat) {d a bb s o : Nat}
    (hw : b.owner._0 = .addr d) (hd : d % 2 = 1) (hpp : b.ptr = .into a bb s o)
    (hbig : 2 ^ 17 ≤ b.cap.val.toNat - b.len.val.toNat) (hcs : Canons hs := by canons) :
    wp (IoBufMut.freeze b) (freezePost w b hs) w := by
  have hb : Bufs w (.mut b :: hs) := ⟨⟨i, g, hbg⟩, by canons⟩
  have hrep : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  rw [hw, hpp] at hrep
  obtain ⟨hnc, -, hd64, ht0, hhb, -, hoe, -⟩ := repMut_desc hrep hd
  obtain ⟨x, bl, hx, hlv, -, -, -, -, -, hv, -⟩ := heapBlock_spec hhb
  have hx' : allocOf w a = some x := by
    rw [← allocOf_cellsLess D w g.over a]; exact hx
  obtain ⟨hl, ho, rest, hp⟩ := hbg
  have hl' := live_perm hl hp.symm
  rw [wp_freeze_big h0 hw hpp hd hd64 hx' hlv (by omega) hv hnc hbig]
  have hg2 : (⟨entries i (Handle.mut b :: hs) ++ rest, g.over⟩ : Ghost).held =
      (i, H.bufMut (.into a bb s o) b.len.val.toNat b.cap.val.toNat (.addr d)) ::
        (entries i hs ++ rest) := by
    show (i, (Handle.mut b).h) :: (entries i hs ++ rest) = _
    simp only [Handle.h, hw, hpp]
  have hl2 := live_descRec hl' hg2 hd
  have hl3 := live_swap (lk := .free) hl2 rfl rfl (fun _ => rfl) rfl
    (fun v hv => by rw [refsP_into] at hv ⊢; exact repBuf_of_mut_rec hv)
  rw [refsW_length, ← hpp] at hl3
  obtain ⟨new, he⟩ := ext_refsW w 1 (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩
  have hext : ∃ new', ((refsW w 1 (.into a bb s 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩).addCell
      ⟨Cell.enc (refsP w 1), .free⟩).cells = w.cells ++ new' := by
    refine ⟨new ++ [⟨Cell.enc (refsP w 1), .free⟩], ?_⟩
    show (refsW w 1 _ _).cells ++ [_] = _
    rw [show (refsW w 1 (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩).cells =
      w.cells ++ new from he, List.append_assoc]
  exact freeze_done (rest := rest) hb hext hl3
    (fun h hh => ho ⟨h, (List.mem_filter.mp hh).1⟩) rfl rfl

/--
`freeze` of `Std/BufferLaws.lean` over the generated `IoBufMut::freeze`: an `IoBuf` of the
readable bytes, valid with the others, and nothing of theirs changed.
Premise: the handle is valid with `hs`.
Outcomes: ok only. Without readable bytes the handle is dropped and an empty `IoBuf` made. A
record word moves to a new owner cell. A descriptor takes the spare capacity as its tail, or,
from `2 ^ 17` spare bytes, a new record with count 1 takes the block. No panic, UB, crash or
divergence.
-/
theorem freeze {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (IoBufMut.freeze b)
      { ok := fun y w' => Bufs w' (.buf y :: hs) ∧ view w' (.buf y) = view w (.mut b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  show wp _ (freezePost w b hs) w
  by_cases h0 : b.len.val.toNat = 0
  · exact freeze_zeroLen hb h0
  have h0' : 0 < b.len.val.toNat := Nat.pos_of_ne_zero h0
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  cases hw : b.owner._0 with
  | into r bw s o => exact freeze_rec hbg h0' hw
  | addr d =>
    rw [hw] at hrep
    have hd0 : d ≠ 0 := by
      rintro rfl
      simp only [repMut, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hrep
      omega
    obtain ⟨m, rfl⟩ : ∃ m, d = m + 1 := ⟨d - 1, by omega⟩
    cases hpp : b.ptr with
    | addr q =>
      rw [hpp] at hrep
      simp [repMut] at hrep
    | into a bb s o =>
      rw [hpp] at hrep
      have hd := repMut_addr_odd hrep
      by_cases hfit : b.cap.val.toNat - b.len.val.toNat < 2 ^ 17
      · exact freeze_descFit hbg h0' hw hd hpp hfit
      · exact freeze_descBig hbg h0' hw hd hpp (Nat.le_of_not_lt hfit)

/-- The premise `FreezeLaw` of `CopyFromSlice.lean` holds: it is the law `freeze`. -/
theorem freeze_law : FreezeLaw := fun hb => freeze hb

/--
`copy_from_slice` of `Std/BufferLawsOps.lean` over the generated `IoBuf::copy_from_slice`: a
new handle of a copy of `data`, valid with the others, and nothing of theirs changed.
Premises: the handles `hs` are valid together, and `data` has fewer than `2 ^ 63` bytes, as
every Rust slice.
Outcomes: ok only. No panic: `with_capacity` panics only above `isize::MAX` bytes and
`put_slice` only when `data` does not fit, and the capacity is `data.len()`. No UB, no crash,
no divergence.
-/
theorem copy_from_slice {w : World} {hs : List Handle} (data : Array U8) (hb : Bufs w hs)
    (hdata : data.size < 2 ^ 63) :
    wp (IoBuf.copy_from_slice data)
      { ok := fun b w' => Bufs w' (.buf b :: hs) ∧ view w' (.buf b) = some data
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w :=
  copy_from_slice_of freeze_law data hb hdata

/-! ## What every branch of `freeze` reads of the word -/

/-- The owner word of a valid `IoBufMut` with readable bytes: a record word, or a descriptor
over a view with provenance. -/
theorem freeze_word_cases {w : World} {b : IoBufMut} {g : Ghost}
    (hrep : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true)
    (h0 : 0 < b.len.val.toNat) :
    (∃ r bw s o, b.owner._0 = .into r bw s o) ∨
      ∃ d a bb s o, b.owner._0 = .addr d ∧ d % 2 = 1 ∧ b.ptr = .into a bb s o := by
  cases hw : b.owner._0 with
  | into r bw s o => exact .inl ⟨r, bw, s, o, rfl⟩
  | addr d =>
    right
    rw [hw] at hrep
    have hd0 : d ≠ 0 := by
      rintro rfl
      simp only [repMut, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hrep
      omega
    obtain ⟨m, rfl⟩ : ∃ m, d = m + 1 := ⟨d - 1, by omega⟩
    cases hpp : b.ptr with
    | addr q => rw [hpp] at hrep; simp [repMut] at hrep
    | into a bb s o =>
      rw [hpp] at hrep
      exact ⟨m + 1, a, bb, s, o, rfl, repMut_addr_odd hrep, rfl⟩

/-- A record word that a valid `IoBufMut` holds names a record, at an even address. -/
theorem mut_record {v : World} {p : Ptr} {n cap r bw s o : Nat}
    (h : repMut D v p n cap (.into r bw s o) = true) :
    (∃ q, recordAt D v (.into r bw s o) = some q) ∧ ¬ (Ptr.into r bw s o).address % 2 = 1 := by
  have hq : ∃ q, recordAt D v (.into r bw s o) = some q := by
    unfold repMut at h
    cases hr : recordAt D v (.into r bw s o) with
    | none => rw [hr] at h; simp at h
    | some q => exact ⟨q, rfl⟩
  refine ⟨hq, ?_⟩
  obtain ⟨⟨r', rec⟩, hq⟩ := hq
  obtain ⟨b', s', x, he, -, -, -, -, -, -, -, -, hev⟩ := recordAt_alloc hq
  simp only [Ptr.into.injEq] at he
  obtain ⟨-, rfl, -, rfl⟩ := he
  simp [Ptr.address, hev]

/-! ## `freeze_lone` -/

/-- An `IoBuf` whose owner cell holds a record word, of a record that counts 1, is the only
handle of its allocation. -/
theorem lone_of_record {W : World} {y : IoBuf} {word : Ptr} {r : Nat} {rec : RecordV}
    (hcell : cellAs (T := Ptr) W y.owner._0.id = some word)
    (hrec : recordAt D W word = some (r, rec)) (hc : countAt W rec.refs = some 1) : Lone W y := by
  unfold Lone
  rw [hcell]
  cases word with
  | addr d => simp [recordAt] at hrec
  | into _ _ _ _ => exact ⟨r, rec, hrec, hc⟩

/-- An `IoBufMut` with one readable byte whose word names no record. -/
def strayMut : IoBufMut := ⟨.addr 1, 1, 1, ⟨.into 5 8 40 0⟩⟩

/-- `freeze_lone` as `Std/BufferLawsOps.lean` states it, without a premise, is false: the
generated `freeze` of an `IoBufMut` whose word names no record moves that word to the new
`IoBuf`, which then holds no record that counts 1. -/
theorem freeze_lone_false :
    ¬ wp (IoBufMut.freeze strayMut)
      { ok := fun y w' => Lone w' y, panic := True, crash := fun _ => True, div := True }
      World.init := by
  rw [wp_freeze_noDesc (by decide) (by decide)]
  dsimp only
  unfold Lone
  rw [cellAs_addCell]
  simp [strayMut, recordAt, allocOf, Rep.cellAs, World.addCell, World.init]

/--
`freeze_lone` of `Std/BufferLawsOps.lean` with the premise it needs: the `IoBuf` that the
generated `IoBufMut::freeze` returns is the only handle of its allocation.
Premise: the handle is valid with `hs`.
Outcomes: ok only (`freeze`), with the empty word, a descriptor, the record word of `b` whose
count is 1, or a new record with count 1. No panic, UB, crash or divergence.
-/
theorem freeze_lone_of {w : World} {b : IoBufMut} {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (IoBufMut.freeze b)
      { ok := fun y w' => Lone w' y, panic := True, crash := fun _ => True, div := True } w := by
  by_cases h0 : b.len.val.toNat = 0
  · rw [freeze_zero h0, wp_bind]
    refine wp_mono (drop_mut hb) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    intro _ w1 _
    simp only [Post.bind_ok]
    rw [wp_default_buf]
    show Lone _ _
    unfold Lone
    rw [cellAs_addCell]
    exact .inl rfl
  have h0' : 0 < b.len.val.toNat := Nat.pos_of_ne_zero h0
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  rcases freeze_word_cases hrep h0' with ⟨r, bw, s, o, hw⟩ | ⟨d, a, bb, s, o, hw, hd, hpp⟩
  · have hm : H.bufMut b.ptr b.len.val.toNat b.cap.val.toNat (.into r bw s o) ∈ g.handles := by
      rw [← hw]; exact List.mem_map.mpr ⟨_, held_of_bufsAt hbg (List.mem_cons_self ..), rfl⟩
    rw [hw] at hrep
    obtain ⟨⟨⟨r', rec⟩, hq⟩, hev⟩ := mut_record hrep
    have hq' : recordAt D w (.into r bw s o) = some (r', rec) := by
      rw [← hq]; exact (congrFun (recordAt_cellsLess D w g.over) _).symm
    rw [← hw] at hev
    rw [wp_freeze_noDesc h0' hev]
    have hg := grows_addCell w b.owner._0 .free
    refine lone_of_record (cellAs_addCell w b.owner._0 .free)
      (by rw [hg.recordAt, hw]; exact hq') ?_
    rw [hg.count, raw_count_mut hbg.1 hm hq']
    exact (repMut_count hrep hq).1
  · rw [hw, hpp] at hrep
    obtain ⟨hnc, -, hd64, ht0, hhb, -, hoe, -⟩ := repMut_desc hrep hd
    by_cases hfit : b.cap.val.toNat - b.len.val.toNat < 2 ^ 17
    · rw [wp_freeze_fit h0' hw hd hd64 ht0 hnc hfit]
      show Lone _ _
      unfold Lone
      rw [cellAs_addCell]
      exact .inr (by omega)
    · obtain ⟨x, bl, hx, hlv, -, -, -, -, -, hv, -⟩ := heapBlock_spec hhb
      have hx' : allocOf w a = some x := by
        rw [← allocOf_cellsLess D w g.over a]; exact hx
      rw [wp_freeze_big h0' hw hpp hd hd64 hx' hlv (by omega) hv hnc (Nat.le_of_not_lt hfit)]
      have hg := grows_addCell (refsW w 1 (.into a bb s 0)
        ⟨(unpack64 d).size, (unpack64 d).align⟩) (refsP w 1) .free
      have hc : cellAs (T := Ptr) ((refsW w 1 (.into a bb s 0)
          ⟨(unpack64 d).size, (unpack64 d).align⟩).addCell ⟨Cell.enc (refsP w 1), .free⟩)
          (w.cells.length + 2) = some (refsP w 1) := by
        rw [← refsW_length w 1 (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩]
        exact cellAs_addCell _ _ _
      refine lone_of_record hc (by rw [hg.recordAt]; exact recordAt_refsW w 1 _ _) ?_
      rw [hg.count]
      unfold countAt Rep.cellAs
      rw [refsW_count, Option.bind_some, Cell.dec_enc]
      rfl

/-! ## The companions: `freeze_stays` and `freeze_fresh` -/

theorem stays_refsW_cell (fp : List Nat) (w : World) (u : Usize) (base : Ptr) (l : Layout)
    (s : CellSlot) : Stays fp w ((refsW w u base l).addCell s) := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_, ?_⟩
  · simp [refsW, World.addCell, World.draw]
  · simp [refsW, World.addCell, World.draw]
  · intro i hi _
    simp only [refsW, World.addCell, World.draw]
    rw [List.getElem?_append_left (by simp; omega), List.getElem?_append_left (by simp; omega),
      List.getElem?_append_left hi]

/-- The four branches of the generated `freeze` for a valid handle, as one statement about the
world they return: the drop then a new empty `IoBuf`, or a new owner cell after `w`, or a new
record and a new owner cell after `w`. -/
theorem freeze_cases {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs))
    (Q : Post IoBuf) :
    (b.len.val.toNat = 0) ∨
      (∃ word', recordId (some word') = recordId (some b.owner._0) ∧
        wp (IoBufMut.freeze b) Q w =
          Q.ok ⟨b.ptr, b.len, ⟨⟨w.cells.length⟩⟩⟩
            (w.addCell ⟨Cell.enc word', .free⟩)) ∨
      (∃ d a bb s o, b.owner._0 = .addr d ∧ b.ptr = .into a bb s o ∧
        wp (IoBufMut.freeze b) Q w =
          Q.ok ⟨b.ptr, b.len, ⟨⟨w.cells.length + 2⟩⟩⟩
            ((refsW w 1 (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩).addCell
              ⟨Cell.enc (refsP w 1), .free⟩)) := by
  by_cases h0 : b.len.val.toNat = 0
  · exact .inl h0
  right
  have h0' : 0 < b.len.val.toNat := Nat.pos_of_ne_zero h0
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  rcases freeze_word_cases hrep h0' with ⟨r, bw, s, o, hw⟩ | ⟨d, a, bb, s, o, hw, hd, hpp⟩
  · rw [hw] at hrep
    have hev := (mut_record hrep).2
    rw [← hw] at hev
    exact .inl ⟨b.owner._0, rfl, wp_freeze_noDesc h0' hev Q w⟩
  · rw [hw, hpp] at hrep
    obtain ⟨hnc, -, hd64, ht0, hhb, -, hoe, -⟩ := repMut_desc hrep hd
    by_cases hfit : b.cap.val.toNat - b.len.val.toNat < 2 ^ 17
    · exact .inl ⟨_, by rw [hw]; rfl, wp_freeze_fit h0' hw hd hd64 ht0 hnc hfit Q w⟩
    · obtain ⟨x, bl, hx, hlv, -, -, -, -, -, hv, -⟩ := heapBlock_spec hhb
      have hx' : allocOf w a = some x := by
        rw [← allocOf_cellsLess D w g.over a]; exact hx
      exact .inr ⟨d, a, bb, s, o, hw, hpp,
        wp_freeze_big h0' hw hpp hd hd64 hx' hlv (by omega) hv hnc (Nat.le_of_not_lt hfit) Q⟩

/--
`freeze_stays` of `Std/BufferLawsGuar.lean` over the generated `IoBufMut::freeze`: a return
changes no cell that existed outside the footprint of `b`.
Premise: the handle is valid with `hs`.
Outcomes: ok only (`freeze`): the drop of an empty handle frees cells of its footprint, the other
branches make new cells only. The post allows the others.
-/
theorem freeze_stays (b : IoBufMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (IoBufMut.freeze b) (staysPost (foot w [.mut b]) w) w := by
  rcases freeze_cases hb (staysPost (foot w [.mut b]) w) with h0 | ⟨word', -, he⟩ |
    ⟨d, a, bb, s, o, -, -, he⟩
  · rw [freeze_zero h0, wp_bind]
    refine wp_mono (drop_mut_stays b w hb) ?_ (fun _ => trivial) (fun _ _ => trivial)
      (fun _ => trivial)
    intro _ w1 h1
    simp only [Post.bind_ok]
    rw [wp_default_buf]
    exact h1.trans (stays_addCell _ w1 _)
  · rw [he]; exact stays_addCell _ w _
  · rw [he]; exact stays_refsW_cell _ w 1 _ _ _

theorem foot_mut_eq (w : World) (b : IoBufMut) :
    foot w [.mut b] = (allocId b.ptr).toList ++
      (recordId (some b.owner._0)).toList.flatMap (recordFoot D w) := by
  simp only [foot_cons_eq, foot_nil, List.append_nil, footOf]
  rfl

/-- An `IoBuf` over the view of `b` whose owner cell is new and holds a word with the token of
`b`'s word reaches the cells of `b` and new ones. -/
theorem fresh_swap {w w' : World} {b : IoBufMut} {word' : Ptr} {N : Nat}
    (ha : ∀ a, allocOf w' a = allocOf w a) (hN : cellAs (T := Ptr) w' N = some word')
    (hid : recordId (some word') = recordId (some b.owner._0)) (hNf : w.cells.length ≤ N) :
    FootFrom (foot w [.mut b]) w w' [.buf ⟨b.ptr, b.len, ⟨⟨N⟩⟩⟩] := by
  intro x hx
  rw [foot_buf_eq] at hx
  change x ∈ N :: (allocId b.ptr).toList ++
    (recordId (cellAs (T := Ptr) w' N)).toList.flatMap (recordFoot D w') at hx
  rw [hN, hid, recordFoot_congr ha] at hx
  rcases List.mem_cons.mp hx with rfl | hx
  · exact .inr hNf
  · left; rw [foot_mut_eq]; exact hx

theorem recordOf_refsW (w : World) (base : Ptr) (l : Layout) (s : CellSlot) :
    recordOf D ((refsW w 1 base l).addCell s) (w.cells.length + 1) =
      some ⟨⟨w.cells.length⟩, .native base l⟩ := by
  have hg : allocOf ((refsW w 1 base l).addCell s) (w.cells.length + 1) =
      allocOf (refsW w 1 base l) (w.cells.length + 1) := by
    unfold allocOf Rep.cellAs World.addCell
    rw [List.getElem?_append_left (by rw [refsW_length]; omega)]
  unfold recordOf
  rw [hg, allocOf_refsW_rec, Option.bind_some]
  show (if recordTag == recordTag then D.record (Cell.enc (nativeRec _ _ _)) else none) = _
  simp only [beq_self_eq_true, ↓reduceIte, D, Cell.dec_enc, Option.map_some]
  rfl

/--
`freeze_fresh` of `Std/BufferLawsGuar.lean` over the generated `IoBufMut::freeze`: the new
`IoBuf` reaches only cells of `b` and new cells.
Premise: the handle is valid with `hs`.
Outcomes: ok only (`freeze`). The post allows the others.
-/
theorem freeze_fresh (b : IoBufMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (IoBufMut.freeze b) (freshPost (foot w [.mut b]) w fun y => [.buf y]) w := by
  rcases freeze_cases hb (freshPost (foot w [.mut b]) w fun y => [.buf y]) with h0 |
    ⟨word', hid, he⟩ | ⟨d, a, bb, s, o, -, hpp, he⟩
  · rw [freeze_zero h0, wp_bind]
    refine wp_mono (drop_mut_stays b w hb) ?_ (fun _ => trivial) (fun _ _ => trivial)
      (fun _ => trivial)
    intro _ w1 h1
    simp only [Post.bind_ok]
    rw [wp_default_buf]
    intro c hc
    have hr : recordId (cellAs (T := Ptr) (w1.addCell ⟨Cell.enc Ptr.null, .free⟩)
        w1.cells.length) = none := by
      rw [cellAs_addCell]; rfl
    have hf : foot (w1.addCell ⟨Cell.enc Ptr.null, .free⟩)
        [Handle.buf ⟨Ptr.dangling 1, 0, ⟨⟨w1.cells.length⟩⟩⟩] = [w1.cells.length] := by
      simp [foot, footOf, Handle.h, footH, hr, allocId, Ptr.dangling]
    rw [hf, List.mem_singleton] at hc
    exact .inr (hc ▸ h1.2.2.2.2.2.2.2.2.2.1)
  · rw [he]
    exact fresh_swap (grows_addCell w word' .free).alloc (cellAs_addCell w word' .free) hid
      (Nat.le_refl _)
  · rw [he]
    intro x hx
    rw [foot_buf_eq] at hx
    have hc : cellAs (T := Ptr) ((refsW w 1 (.into a bb s 0)
        ⟨(unpack64 d).size, (unpack64 d).align⟩).addCell ⟨Cell.enc (refsP w 1), .free⟩)
        (w.cells.length + 2) = some (refsP w 1) := by
      rw [← refsW_length w 1 (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩]
      exact cellAs_addCell _ _ _
    change x ∈ (w.cells.length + 2) :: (allocId b.ptr).toList ++
      (recordId (cellAs (T := Ptr) _ (w.cells.length + 2))).toList.flatMap (recordFoot D _) at hx
    have hid : recordId (some (refsP w 1)) = some (w.cells.length + 1) := by
      rw [refsP_into]; rfl
    rw [hc, hid] at hx
    have hrf : recordFoot D ((refsW w 1 (.into a bb s 0)
        ⟨(unpack64 d).size, (unpack64 d).align⟩).addCell ⟨Cell.enc (refsP w 1), .free⟩)
        (w.cells.length + 1) = [w.cells.length + 1, w.cells.length, a] := by
      unfold recordFoot recordCells
      rw [recordOf_refsW]
      rfl
    simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
      List.append_nil] at hx
    rw [hrf] at hx
    have ha : allocId b.ptr = some a := by rw [hpp]; rfl
    have hfa : a ∈ foot w [.mut b] := by
      rw [foot_mut_eq, ha]; exact List.mem_append_left _ (List.mem_singleton_self _)
    rw [hpp] at hx
    simp only [allocId, Option.toList_some, List.cons_append, List.nil_append, List.mem_cons,
      List.not_mem_nil, or_false] at hx
    rcases hx with rfl | rfl | rfl | rfl | rfl
    · exact .inr (by omega)
    · exact .inl hfa
    · exact .inr (by omega)
    · exact .inr (Nat.le_refl _)
    · exact .inl hfa

end Commonware.LawProof
