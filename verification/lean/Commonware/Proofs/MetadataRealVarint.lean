import Commonware.Proofs.MetadataRealCodecCalls
import Commonware.Proofs.MetadataWpv

/-!
# The read of a `VecU64` from a slice

`Read for VecU64` (`utils/src/sequence/vec_u64.rs`) reads a length in `8..=8` as a varint
of a `u32` (`codec/src/varint.rs`), then eight bytes.

```text
 r = | b0 | b1 | ... |

 b0 < 128     one byte: the length is b0                         no loop
 b0 >= 128    the loop feeds b0, b1, ... to the decoder, 7 bits each, at most 5 bytes
              a result of the loop is at least 128, so it is never the length 8

 length 8 and eight more bytes    Ok(the value of r[1 .. 9])
 anything else                    Err
```

A read that enters the loop is not equal to a `pure` in `M`, because a loop is cut off at
every finite fuel. The read lemmas are therefore `wp` statements: the read returns in the
world it started in, without a panic and without divergence.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime
open Commonware.Std (beBytes beValue)
open commonware_codec.buf (Copying)
open commonware_codec.varint (Decoder)

/--
A computation that returns in the world it started in, with a value in `P`, can be stepped
over: what follows runs in the same world on such a value.
-/
theorem wp_bind_same {α β : Type} {m : M α} {P : α → Prop} {w : World}
    (h : wp m { ok := fun x w' => w' = w ∧ P x } w) (f : α → M β) (Q : Post β)
    (hk : ∀ x, P x → wp (f x) Q w) : wp (m >>= f) Q w := by
  rw [wp_bind]
  refine wp_mono h ?_ False.elim (fun _ h => h.elim) False.elim
  rintro x w' ⟨rfl, hx⟩
  exact hk x hx

/-- `wp_bind_same` for `wpv`. -/
theorem wpv_bind_same {α β : Type} {V : World → Prop} {m : M α} {P : α → Prop} {w : World}
    (h : wpv V m { ok := fun x w' => w' = w ∧ P x } w) (f : α → M β) (Q : Post β)
    (hk : ∀ x, P x → wpv V (f x) Q w) : wpv V (m >>= f) Q w := by
  rw [wpv_bind]
  refine wpv_mono h ?_ False.elim (fun _ h => h.elim) False.elim (fun _ => id)
  rintro x w' ⟨rfl, hx⟩
  exact hk x hx

/-! ## One byte into the decoder -/

private theorem five {k : Nat} (hk : k ≤ 4) : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 ∨ k = 4 := by
  omega

theorem bits_gt {k : Nat} (hk : k ≤ 4) :
    Usize.gt (⟨(7 * k).toUInt64⟩ : Usize) 0 = decide (0 < k) := by
  rcases five hk with rfl | rfl | rfl | rfl | rfl <;> rfl

/-- The bits of a `u32` that are still free after `7 * k` of them. -/
theorem bits_left {k : Nat} (hk : k ≤ 4) :
    core.num.Usize.checked_sub (commonware_codec.varint.sealed.UPrim.BITS (Self := U32))
      ⟨(7 * k).toUInt64⟩ = pure (some ⟨(32 - 7 * k).toUInt64⟩) := by
  rcases five hk with rfl | rfl | rfl | rfl | rfl <;> rfl

/-- Only the fifth byte has seven or fewer free bits. -/
theorem left_le {k : Nat} (hk : k ≤ 4) :
    Usize.le (⟨(32 - 7 * k).toUInt64⟩ : Usize) 7 = decide (k = 4) := by
  rcases five hk with rfl | rfl | rfl | rfl | rfl <;> rfl

theorem bits_add {k : Nat} (hk : k < 4) :
    Usize.add (⟨(7 * k).toUInt64⟩ : Usize) 7 = pure ⟨(7 * (k + 1)).toUInt64⟩ := by
  have hk' : k ≤ 4 := by omega
  rcases five hk' with rfl | rfl | rfl | rfl | rfl <;> first | rfl | omega

theorem from_u8_eq (b : U8) :
    commonware_codec.varint.sealed.UPrim.from_u8 (Self := U32) b = pure b.toUInt32 := rfl

theorem shl_eq (x : U32) {k : Nat} (hk : k ≤ 4) :
    core.ops.bit.Shl.shl x (⟨(7 * k).toUInt64⟩ : Usize) =
      pure (RInt.ofInt ((x.toNat : Int) * 2 ^ (7 * k)) : U32) := by
  rcases five hk with rfl | rfl | rfl | rfl | rfl <;> rfl

theorem bitor_eq32 (a b : U32) :
    core.ops.bit.BitOrAssign.bitor_assign a b = pure ((), a ||| b) := rfl

/-- The leading zeros of a byte, as `u8::leading_zeros` counts them. -/
def lz8 (b : U8) : U32 := if b.toNat = 0 then 8 else UInt32.ofNat (7 - Nat.log2 b.toNat)

theorem lz8_eq (b : U8) : core.num.U8.leading_zeros b = pure (lz8 b) := rfl

/-- The number of bits of a byte from its highest set bit down. -/
def relBits (b : U8) : Usize :=
  RInt.ofInt (RInt.toInt (8 : Usize) - RInt.toInt (U32.toUsize (lz8 b)))

set_option maxRecDepth 100000 in
theorem rel_ok : ∀ b : U8,
    RInt.InRange Usize (RInt.toInt (8 : Usize) - RInt.toInt (U32.toUsize (lz8 b))) := by
  decide

theorem sub_lz (b : U8) : Usize.sub 8 (U32.toUsize (lz8 b)) = pure (relBits b) := by
  show RInt.check _ = _
  unfold RInt.check
  rw [ite_eq_left (rel_ok b)]
  rfl

set_option maxRecDepth 100000 in
/-- A fifth byte that fits the four free bits is below 16. -/
theorem rel_small : ∀ b : U8,
    Usize.gt (relBits b) ⟨(32 - 7 * 4).toUInt64⟩ = false → b.toNat < 16 := by decide

set_option maxRecDepth 100000 in
/-- The continuation bit is clear exactly on the bytes below 128. -/
theorem and128 : ∀ b : U8, (U8.and b 128 == 0) = decide (b.toNat < 128) := by decide

set_option maxRecDepth 100000 in
theorem and127 : ∀ b : U8, b.toNat < 128 → U8.and b 127 = b := by decide

/-- A nonzero seven-bit group above the first one makes the number at least 128. -/
theorem or_shift_ge (res : U32) (b : U8) {k : Nat} (hk1 : 0 < k) (hk : k ≤ 4) (hb0 : b ≠ 0)
    (hb : b.toNat < 128) (h4 : k = 4 → b.toNat < 16) :
    128 ≤ (res ||| (RInt.ofInt ((b.toUInt32.toNat : Int) * 2 ^ (7 * k)) : U32)).toNat := by
  rw [UInt32.toNat_or]
  refine Nat.le_trans ?_ Nat.right_le_or
  have h1 : 1 ≤ b.toNat := by
    rcases Nat.eq_zero_or_pos b.toNat with h | h
    · exact absurd (UInt8.toNat_inj.mp h) hb0
    · exact h
  have hv : ∀ i : Int, ((RInt.ofInt i : U32).toNat : Int) = i % 2 ^ 32 := fun i =>
    RInt.toInt_ofInt (T := U32) i
  have := hv ((b.toUInt32.toNat : Int) * 2 ^ (7 * k))
  rw [UInt8.toNat_toUInt32] at this ⊢
  rcases five hk with rfl | rfl | rfl | rfl | rfl
  · omega
  all_goals (simp only [Nat.reduceMul, Int.reducePow] at this ⊢; have := h4; omega)

/--
What `Decoder::feed` returned for a byte when `7 * k` bits were read before it: an error,
the number, or a request for the next byte.
-/
def FeedPost (k : Nat) (byte : U8)
    (x : core.result.Result (Option U32) commonware_codec.error.Error × Decoder U32) : Prop :=
  match x.1 with
  | .Err _ => True
  | .Ok (some v) => byte.toNat < 128 ∧ (0 < k → 128 ≤ v.toNat)
  | .Ok none => k < 4 ∧ x.2.bits_read = ⟨(7 * (k + 1)).toUInt64⟩

/--
`Decoder::feed` of a `u32` after at most four bytes never panics. A number ends at a byte
below 128. A number that ends after the first byte is at least 128, because its last byte is
not zero. The fifth byte ends the number or is an error.
-/
theorem feed_spec (dec : Decoder U32) (byte : U8) (k : Nat) (hk : k ≤ 4)
    (hb : dec.bits_read = ⟨(7 * k).toUInt64⟩) :
    ∃ x, Decoder.feed dec byte = pure x ∧ FeedPost k byte x := by
  obtain ⟨res, bits⟩ := dec
  simp only at hb
  subst hb
  unfold Decoder.feed
  simp only [bits_gt hk, bits_left hk, core.option.Option.unwrap, pure_bind, left_le hk,
    from_u8_eq, shl_eq _ hk, bitor_eq32, lz8_eq, sub_lz, and128]
  by_cases hlow : byte.toNat < 128
  · have h127 := and127 byte hlow
    by_cases h0 : byte = 0
    · by_cases hk0 : 0 < k
      · simp only [h0, beq_self_eq_true, hk0, decide_true, ite_true]
        exact ⟨_, rfl, trivial⟩
      · have hk4 : ¬k = 4 := by omega
        simp only [h0, beq_self_eq_true, hk0, decide_false, hk4, ite_true, Bool.false_eq_true,
          ite_false, show (0 : U8).toNat < 128 from by decide, decide_true]
        refine ⟨_, rfl, ?_⟩
        show _ ∧ _
        exact ⟨by decide, fun h => absurd h hk0⟩
    · have hne : (byte == 0) = false := by simpa using h0
      simp only [hne, Bool.false_eq_true, ite_false, hlow, decide_true, ite_true, h127]
      by_cases hk4 : k = 4
      · simp only [hk4, decide_true, ite_true]
        by_cases hrel : Usize.gt (relBits byte) ⟨(32 - 7 * 4).toUInt64⟩ = true
        · simp only [hrel, ite_true]
          exact ⟨_, rfl, trivial⟩
        · have hrel' : Usize.gt (relBits byte) ⟨(32 - 7 * 4).toUInt64⟩ = false := by
            simpa using hrel
          simp only [hrel', Bool.false_eq_true, ite_false]
          refine ⟨_, rfl, ?_⟩
          show _ ∧ _
          exact ⟨hlow, fun _ =>
            or_shift_ge res byte (by omega) (by omega) h0 hlow (fun _ => rel_small byte hrel')⟩
      · simp only [hk4, decide_false, Bool.false_eq_true, ite_false]
        refine ⟨_, rfl, ?_⟩
        show _ ∧ _
        exact ⟨hlow, fun hk0 => or_shift_ge res byte hk0 hk h0 hlow (fun h => absurd h hk4)⟩
  · have hne : (byte == 0) = false := by
      have : byte ≠ 0 := fun h => hlow (by rw [h]; decide)
      simpa using this
    simp only [hne, Bool.false_eq_true, ite_false, hlow, decide_false]
    by_cases hk4 : k = 4
    · have hrel : Usize.gt (relBits byte) ⟨(32 - 7 * 4).toUInt64⟩ = true := by
        cases h : Usize.gt (relBits byte) ⟨(32 - 7 * 4).toUInt64⟩ with
        | true => rfl
        | false => have := rel_small byte h; omega
      simp only [hk4, decide_true, ite_true, hrel]
      exact ⟨_, rfl, trivial⟩
    · have hk3 : k < 4 := by omega
      simp only [hk4, decide_false, Bool.false_eq_true, ite_false, bits_add hk3, pure_bind]
      refine ⟨_, rfl, ?_⟩
      show _ ∧ _
      exact ⟨hk3, rfl⟩

/-! ## The varint reader -/

/-- What `varint::read` of a `u32` returned from the slice `r`. -/
def VarintPost (r : Bytes)
    (x : core.result.Result U32 commonware_codec.error.Error × Copying) : Prop :=
  match r[0]? with
  | none => ∃ e, x.1 = .Err e
  | some b =>
    if b.toNat < 128 then x = (.Ok b.toUInt32, ⟨r.extract 1 r.size⟩)
    else ∀ v, x.1 = .Ok v → 128 ≤ v.toNat

theorem decoder_new : Decoder.new (U := U32) = pure ⟨0, 0⟩ := rfl

/-- The state of the loop of `varint::read`: the reader, the byte in hand, the decoder. -/
abbrev VarintState := Copying × U8 × Decoder U32

/--
The loop of `varint::read` after `k` bytes: the world is the one it started in, and the
first byte it feeds has the continuation bit.
-/
def varintInv (w : World) (s : VarintState) (w' : World) : Prop :=
  w' = w ∧ s.1._0.size < 2 ^ 64 ∧
    ∃ k, k ≤ 4 ∧ s.2.2.bits_read = ⟨(7 * k).toUInt64⟩ ∧ (k = 0 → 128 ≤ s.2.1.toNat)

/--
`varint::read` of a `u32` from a slice returns in the world it started in. A first byte
below 128 is the number. Otherwise the result is an error or a number of at least 128.
-/
theorem varint_read_v {V : World → Prop} (r : Bytes) (hr : r.size < 2 ^ 64) (w : World)
    (hV : V w) :
    wpv V (commonware_codec.varint.read (T := U32) (⟨r⟩ : Copying))
      { ok := fun x w' => w' = w ∧ VarintPost r x } w := by
  unfold commonware_codec.varint.read VarintPost
  simp only [copying_try_get_u8 r hr, pure_bind]
  cases h0 : r[0]? with
  | none =>
    simp only [core.result.Result.map_err, commonware_codec.varint.read.closure_0, pure_bind,
      try_branch_err, residual_keep, wpv_pure]
    exact ⟨⟨by trivial, _, rfl⟩, hV⟩
  | some b =>
    simp only [core.result.Result.map_err, pure_bind, try_branch_ok, and128]
    by_cases hlow : b.toNat < 128
    · have hbits :
          Usize.ge (commonware_codec.varint.sealed.UPrim.BITS (Self := U32)) 7 = true := rfl
      simp only [hlow, decide_true, ite_true, hbits, from_u8_eq, pure_bind, wpv_pure]
      exact ⟨⟨by trivial, by trivial⟩, hV⟩
    · simp only [hlow, decide_false, Bool.false_eq_true, ite_false, decoder_new, pure_bind]
      refine wpv_rustLoop_variant (varintInv w)
        (fun s _ => 35 - s.2.2.bits_read.val.toNat) ?_
        ⟨rfl, by simp only [Array.size_extract]; omega, 0, by omega, rfl, fun _ => by
          show 128 ≤ b.toNat; omega⟩
      rintro ⟨⟨buf⟩, byte, dec⟩ w' ⟨rfl, hsz, k, hk, hbits, hk0⟩
      simp only at hsz hbits hk0
      obtain ⟨⟨res, dec'⟩, hx, hpost⟩ := feed_spec dec byte k hk hbits
      simp only [hx, pure_bind]
      cases res with
      | Err e =>
        simp only [try_branch_err, pure_bind, residual_keep, wpv_pure, Post.loop_ok_inr]
        exact ⟨⟨by trivial, fun v h => nomatch h⟩, hV⟩
      | Ok o =>
        cases o with
        | some v =>
          simp only [try_branch_ok, pure_bind, wpv_pure, Post.loop_ok_inr]
          refine ⟨⟨by trivial, fun v' hv => ?_⟩, hV⟩
          cases hv
          have hp : byte.toNat < 128 ∧ (0 < k → 128 ≤ v.toNat) := hpost
          exact hp.2 (Nat.pos_of_ne_zero fun h => by have := hk0 h; omega)
        | none =>
          have hp : k < 4 ∧ dec'.bits_read = ⟨(7 * (k + 1)).toUInt64⟩ := hpost
          simp only [try_branch_ok, pure_bind, copying_try_get_u8 buf hsz]
          cases h1 : buf[0]? with
          | none =>
            simp only [commonware_codec.varint.read.closure_1, pure_bind, try_branch_err,
              residual_keep, wpv_pure, Post.loop_ok_inr]
            exact ⟨⟨by trivial, fun v h => nomatch h⟩, hV⟩
          | some b' =>
            simp only [pure_bind, try_branch_ok, wpv_pure, Post.loop_ok_inl]
            refine ⟨⟨⟨rfl, ?_, k + 1, by omega, hp.2, fun h => by omega⟩, ?_⟩, hV⟩
            · simp only [Array.size_extract]; omega
            · rw [hp.2, hbits]
              simp only [u64_toNat (show 7 * (k + 1) < 2 ^ 64 by omega),
                u64_toNat (show 7 * k < 2 ^ 64 by omega)]
              omega

theorem varint_read (r : Bytes) (hr : r.size < 2 ^ 64) (w : World) :
    wp (commonware_codec.varint.read (T := U32) (⟨r⟩ : Copying))
      { ok := fun x w' => w' = w ∧ VarintPost r x } w :=
  (varint_read_v (V := fun _ => True) r hr w trivial).wp

/-! ## The length prefix -/

/-- The range `8..=8` as a length configuration. -/
abbrev range8 : commonware_codec.config.RangeCfg Usize := ⟨.Included 8, .Included 8⟩

/-- Only the length 8 is in the range `8..=8`. -/
theorem contains8 (v : Usize) :
    commonware_codec.config.RangeCfg.contains range8 v = pure (decide (v = 8)) := by
  unfold commonware_codec.config.RangeCfg.contains
  simp only [core.cmp.PartialOrd.lt, core.cmp.PartialOrd.gt, pure_bind]
  by_cases h : v = 8
  · subst h
    rfl
  · have hne : RInt.toInt v ≠ RInt.toInt (8 : Usize) := fun he => h (RInt.toInt_inj.mp he)
    by_cases hlt : Usize.lt v 8 = true
    · simp only [hlt, ite_true, h, decide_false]
    · by_cases hgt : Usize.gt v 8 = true
      · simp only [hlt, hgt, ite_true, Bool.false_eq_true, ite_false, h, decide_false]
      · exfalso
        rint_omega

/-- What the read of a length in `8..=8` returned from the slice `r`. -/
def Len8Post (r : Bytes)
    (x : core.result.Result Usize commonware_codec.error.Error × Copying) : Prop :=
  if r[0]? = some 8 then x = (.Ok 8, ⟨r.extract 1 r.size⟩) else ∃ e, x.1 = .Err e

/--
The read of a length in `8..=8` from a slice returns in the world it started in. It is the
length 8 exactly when the first byte is 8, and then one byte is consumed.
-/
theorem read_len8_v {V : World → Prop} (r : Bytes) (hr : r.size < 2 ^ 64) (w : World)
    (hV : V w) :
    wpv V (commonware_codec.codec.Read.read_cfg (Self := Usize) (⟨r⟩ : Copying) range8)
      { ok := fun x w' => w' = w ∧ Len8Post r x } w := by
  show wpv V (commonware_codec.types.primitives.Usize.Read.read_cfg _ _) _ _
  unfold commonware_codec.types.primitives.Usize.Read.read_cfg
  rw [read_ext_eq]
  show wpv V (do let x ← commonware_codec.varint.UInt.Read.read_cfg _ _; _) _ _
  unfold commonware_codec.varint.UInt.Read.read_cfg
  simp only [bind_assoc, wpv_bind]
  refine wpv_mono_v (varint_read_v r hr w hV) ?_ id (fun _ => id) id
  rintro ⟨res, buf⟩ w' ⟨rfl, hpost⟩ -
  simp only [Post.bindV_ok, pure_bind]
  unfold VarintPost at hpost
  unfold Len8Post
  cases res with
  | Err e =>
    simp only [core.result.Result.map, try_branch_err, pure_bind, residual_keep, wpv_pure]
    refine ⟨⟨by trivial, ?_⟩, hV⟩
    by_cases h8 : r[0]? = some 8
    · rw [h8] at hpost
      exact absurd hpost (by simp)
    · rw [ite_eq_right h8]
      exact ⟨_, rfl⟩
  | Ok v =>
    have hinto : core.convert.Into.into (T := U32) (⟨v⟩ : commonware_codec.varint.UInt U32) =
        pure v := rfl
    have htry : core.convert.TryFrom.try_from (Self := Usize) v = pure (.Ok ⟨v.toUInt64⟩) := rfl
    simp only [core.result.Result.map, try_branch_ok, pure_bind, hinto, htry,
      core.result.Result.map_err, contains8]
    have hv8 : (⟨v.toUInt64⟩ : Usize) = 8 ↔ v.toNat = 8 := by
      constructor
      · intro h
        have := congrArg (fun x : Usize => x.val.toNat) h
        simp only [UInt32.toNat_toUInt64] at this
        exact this
      · intro h
        have : v = 8 := UInt32.toNat_inj.mp h
        subst this
        rfl
    by_cases hd : (⟨v.toUInt64⟩ : Usize) = 8
    · simp only [hd, decide_true, ite_true, wpv_pure]
      refine ⟨⟨by trivial, ?_⟩, hV⟩
      have hv := hv8.mp hd
      cases h0 : r[0]? with
      | none =>
        rw [h0] at hpost
        obtain ⟨e, he⟩ := hpost
        exact nomatch he
      | some b =>
        rw [h0] at hpost
        simp only at hpost
        by_cases hlow : b.toNat < 128
        · rw [ite_eq_left hlow] at hpost
          obtain ⟨hvb, hbuf⟩ := Prod.mk.inj hpost
          have hvb' : v = b.toUInt32 := by injection hvb
          have hb8 : b = 8 := by
            apply UInt8.toNat_inj.mp
            rw [hvb', UInt8.toNat_toUInt32] at hv
            exact hv
          subst hb8
          simp only [ite_true, hbuf]
        · rw [ite_eq_right hlow] at hpost
          have := hpost v rfl
          omega
    · simp only [hd, decide_false, Bool.false_eq_true, ite_false, wpv_pure]
      refine ⟨⟨by trivial, ?_⟩, hV⟩
      by_cases h8 : r[0]? = some 8
      · rw [h8] at hpost
        simp only [show (8 : U8).toNat < 128 from by decide, ite_true] at hpost
        obtain ⟨hvb, -⟩ := Prod.mk.inj hpost
        have hvb' : v = (8 : U8).toUInt32 := by injection hvb
        exact absurd (hv8.mpr (by rw [hvb']; rfl)) hd
      · rw [ite_eq_right h8]
        exact ⟨_, rfl⟩

theorem read_len8 (r : Bytes) (hr : r.size < 2 ^ 64) (w : World) :
    wp (commonware_codec.codec.Read.read_cfg (Self := Usize) (⟨r⟩ : Copying) range8)
      { ok := fun x w' => w' = w ∧ Len8Post r x } w :=
  (read_len8_v (V := fun _ => True) r hr w trivial).wp

/-! ## The value -/

/-- The value that the loop of `load` reads from the slice `r`. -/
def valOf (r : Bytes) : V64 := ⟨UInt64.ofNat (beValue (r.extract 1 9))⟩

/-- The length configuration that `Read for VecU64` builds from `8..=8`. -/
theorem range8_into :
    core.convert.Into.into (T := commonware_codec.config.RangeCfg Usize)
      (⟨8, 8, false⟩ : core.ops.range.RangeInclusive Usize) = pure range8 := by
  rfl

/--
The read of a value from a slice returns in the world it started in. It succeeds exactly
when the length byte is 8 and eight bytes follow. The length of a Rust slice fits `usize`,
which is the bound on `r`.
-/
theorem read_value_v {V : World → Prop} (r : Bytes) (hr : r.size < 2 ^ 64) (w : World)
    (hV : V w) :
    wpv V (commonware_codec.codec.Read.read_cfg (Self := V64) (⟨r⟩ : Copying) ())
      { ok := fun x w' => w' = w ∧
          if 9 ≤ r.size ∧ r.getD 0 0 = 8 then x.1 = .Ok (valOf r)
          else ∃ e, x.1 = .Err e } w := by
  show wpv V (commonware_utils.sequence.vec_u64.VecU64.Read.read_cfg _ _) _ _
  unfold commonware_utils.sequence.vec_u64.VecU64.Read.read_cfg
  simp only [core.ops.range.RangeInclusive.new, pure_bind, range8_into, wpv_bind]
  refine wpv_mono_v (read_len8_v r hr w hV) ?_ id (fun _ => id) id
  rintro ⟨res, buf⟩ w' ⟨rfl, hpost⟩ -
  simp only [Post.bindV_ok]
  unfold Len8Post at hpost
  by_cases h8 : r[0]? = some 8
  · rw [ite_eq_left h8] at hpost
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj hpost
    have h1 : 1 ≤ r.size := by
      rcases Nat.lt_or_ge 0 r.size with h | h
      · exact h
      · rw [Array.getElem?_eq_none h] at h8
        exact nomatch h8
    have hg : r.getD 0 0 = 8 := by
      rw [Array.getD_eq_getD_getElem?, h8]
      rfl
    have hsz : (r.extract 1 r.size).size = r.size - 1 := by
      rw [Array.size_extract]; omega
    simp only [try_branch_ok, pure_bind, copying_remaining, hsz]
    rw [show (8 : Usize) = ⟨Nat.toUInt64 8⟩ from rfl,
      usize_lt (show r.size - 1 < 2 ^ 64 by omega) (by decide)]
    by_cases h9 : 9 ≤ r.size
    · have hdst : (Array.replicate 8 (0 : U8)).size ≤ (r.extract 1 r.size).size := by
        rw [hsz, Array.size_replicate]; omega
      simp only [show ¬r.size - 1 < 8 by omega, decide_false, Bool.false_eq_true, ite_false,
        copying_copy _ _ hdst, pure_bind, core.num.U64.from_be_bytes, wpv_pure,
        Array.size_replicate]
      refine ⟨⟨by trivial, ?_⟩, hV⟩
      rw [ite_eq_left ⟨h9, hg⟩]
      show core.result.Result.Ok _ = core.result.Result.Ok (valOf r)
      unfold valOf
      rw [Array.extract_extract]
      have hm : min (1 + 8) r.size = 9 := by omega
      rw [hm]
    · simp only [show r.size - 1 < 8 by omega, decide_true, ite_true, wpv_pure]
      refine ⟨⟨by trivial, ?_⟩, hV⟩
      rw [ite_eq_right (fun h => h9 h.1)]
      exact ⟨_, rfl⟩
  · rw [ite_eq_right h8] at hpost
    obtain ⟨e, he⟩ := hpost
    simp only at he
    subst he
    simp only [try_branch_err, pure_bind, residual_keep, wpv_pure]
    refine ⟨⟨by trivial, ?_⟩, hV⟩
    have hc : ¬(9 ≤ r.size ∧ r.getD 0 0 = 8) := fun h => h8 (by
      have h0 : 0 < r.size := by omega
      have := h.2
      rw [Array.getD_eq_getD_getElem?, Array.getElem?_eq_getElem h0] at this
      rw [Array.getElem?_eq_getElem h0]
      exact congrArg some this)
    rw [ite_eq_right hc]
    exact ⟨_, rfl⟩

theorem read_value (r : Bytes) (hr : r.size < 2 ^ 64) (w : World) :
    wp (commonware_codec.codec.Read.read_cfg (Self := V64) (⟨r⟩ : Copying) ())
      { ok := fun x w' => w' = w ∧
          if 9 ≤ r.size ∧ r.getD 0 0 = 8 then x.1 = .Ok (valOf r)
          else ∃ e, x.1 = .Err e } w :=
  (read_value_v (V := fun _ => True) r hr w trivial).wp

/--
The read of a value is not a `pure` in `M` for every slice. On the one byte `0x80` it
enters the loop of `varint::read`, and with no fuel a loop is cut off.
-/
theorem read_value_not_pure :
    ¬∃ x, commonware_codec.codec.Read.read_cfg (Self := V64) (⟨#[128]⟩ : Copying) () =
      pure x := by
  rintro ⟨x, h⟩
  have h0 := congrArg (fun m => m.tree 0) h
  have hl : (commonware_codec.codec.Read.read_cfg (Self := V64)
      (⟨#[128]⟩ : Copying) ()).tree 0 = Prog.div := by
    show (commonware_utils.sequence.vec_u64.VecU64.Read.read_cfg _ _).tree 0 = _
    unfold commonware_utils.sequence.vec_u64.VecU64.Read.read_cfg
    simp only [core.ops.range.RangeInclusive.new, pure_bind, range8_into]
    rfl
  simp only [hl, M.tree_pure] at h0
  exact nomatch h0

/-! ## Reading back what the codec wrote -/

theorem keyOf_encKey (k : U64) (rest : Bytes) : keyOf (encKey k ++ rest) = k := by
  unfold keyOf
  rw [extract_left _ _ (encKey_size k).symm]
  exact u64_roundtrip k

theorem valOf_encVal (v : V64) (rest : Bytes) : valOf (encVal v ++ rest) = v := by
  unfold valOf encVal
  have h := extract_mid #[8] (beBytes 8 v._0.toNat) rest (i := 1) (j := 9) rfl (by
    rw [beBytes_size]; rfl)
  rw [h, u64_roundtrip]

/-- The generated read of a key returns the key whose encoding is at the front. -/
theorem read_key_enc (k : U64) (rest : Bytes) (hr : (encKey k ++ rest).size < 2 ^ 64) :
    ∃ x, commonware_codec.extensions.ReadExt.read (Self := U64)
        (⟨encKey k ++ rest⟩ : Copying) = pure x ∧ x.1 = .Ok k := by
  obtain ⟨x, hx, h⟩ := read_key _ hr
  rw [ite_eq_left (by rw [Array.size_append, encKey_size]; omega), keyOf_encKey] at h
  exact ⟨x, hx, h⟩

/-- The generated read of a value returns the value whose encoding is at the front. -/
theorem read_value_enc (v : V64) (rest : Bytes) (hr : (encVal v ++ rest).size < 2 ^ 64)
    (w : World) :
    wp (commonware_codec.codec.Read.read_cfg (Self := V64) (⟨encVal v ++ rest⟩ : Copying) ())
      { ok := fun x w' => w' = w ∧ x.1 = .Ok v } w := by
  refine wp_mono (read_value _ hr w) ?_ id (fun _ => id) id
  rintro x w' ⟨rfl, h⟩
  have h8 : (encVal v ++ rest).getD 0 0 = 8 := by
    have h0 : 0 < (encVal v ++ rest).size := by rw [Array.size_append, encVal_size]; omega
    rw [Array.getD_eq_getD_getElem?, Array.getElem?_eq_getElem h0]
    simp [encVal]
  rw [ite_eq_left ⟨by rw [Array.size_append, encVal_size]; omega, h8⟩, valOf_encVal] at h
  exact ⟨rfl, h⟩

end Commonware.Proofs.Metadata.Real
