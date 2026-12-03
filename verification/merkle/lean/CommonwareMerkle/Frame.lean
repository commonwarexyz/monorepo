module

public import CommonwareMerkle.Gen.Funs

/-! # The encoding of keyless operations

Specs of `storage/src/qmdb/operation/frame.rs` and `storage/src/qmdb/spec.rs`, and proofs of the
claims in `storage/src/qmdb/spec/claims.rs`. Checked; nothing here is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.qmdb_spec

/-! ## The encodings as lists -/

/-- The variable encoding of a keyless operation, from the encodings of its parts. -/
def encV (append present : Bool) (v f : List Std.U8) : List Std.U8 :=
  if append then 4#u8 :: v
  else if present then 0#u8 :: 1#u8 :: (v ++ f)
  else 0#u8 :: 0#u8 :: f

/-- The fixed encoding of a keyless operation, for values of `n` bytes. -/
def encF (append present : Bool) (n : Nat) (v f : List Std.U8) : List Std.U8 :=
  if append then 4#u8 :: (v ++ List.replicate 9 0#u8)
  else if present then 0#u8 :: 1#u8 :: (v ++ f)
  else 0#u8 :: 0#u8 :: (List.replicate n 0#u8 ++ f)

/-! ## Collecting bytes -/

@[step] theorem push_all_loop.spec (bytes : alloc.vec.Vec Std.U8) (part : Slice Std.U8)
    (i : Std.Usize) (le : i.val ≤ part.length)
    (room : bytes.length + (part.length - i.val) < Usize.max) :
    push_all_loop bytes part i ⦃ r => r.val = bytes.val ++ part.val.drop i.val ⦄ := by
  unfold push_all_loop
  step*
  · simp_all; scalar_tac
  · rw [r_post, bytes1_post, i3_post, i2_post,
      List.drop_eq_getElem_cons (i := i.val) (by scalar_tac)]
    simp
  · have : part.val.length ≤ i.val := by scalar_tac
    simp [List.drop_of_length_le this]
termination_by part.length - i.val
decreasing_by scalar_decr_tac

@[step] theorem put_u8.spec (s : Bytes) (b : Std.U8) (room : s.bytes.length < Usize.max) :
    Bytes.Insts.Commonware_verification_merkleFrameSink.put_u8 s b ⦃ r =>
      r.bytes.val = s.bytes.val ++ [b] ⦄ := by
  unfold Bytes.Insts.Commonware_verification_merkleFrameSink.put_u8
  step*

@[step] theorem put_zeros_loop.spec (s : Bytes) (count i : Std.Usize) (le : i.val ≤ count.val)
    (room : s.bytes.length + (count.val - i.val) < Usize.max) :
    Bytes.Insts.Commonware_verification_merkleFrameSink.put_zeros_loop s count i ⦃ r =>
      r.bytes.val = s.bytes.val ++ List.replicate (count.val - i.val) 0#u8 ⦄ := by
  unfold Bytes.Insts.Commonware_verification_merkleFrameSink.put_zeros_loop
  step*
  · simp_all; scalar_tac
  · have : count.val - i.val = (count.val - (i.val + 1)) + 1 := by scalar_tac
    rw [r_post, v_post, i1_post, this, List.replicate_succ]
    simp
  · have : count.val - i.val = 0 := by scalar_tac
    simp [this]
termination_by count.val - i.val
decreasing_by scalar_decr_tac

@[step] theorem put_zeros.spec (s : Bytes) (count : Std.Usize)
    (room : s.bytes.length + count.val < Usize.max) :
    Bytes.Insts.Commonware_verification_merkleFrameSink.put_zeros s count ⦃ r =>
      r.bytes.val = s.bytes.val ++ List.replicate count.val 0#u8 ⦄ := by
  unfold Bytes.Insts.Commonware_verification_merkleFrameSink.put_zeros
  simpa using put_zeros_loop.spec s count 0#usize (by simp) (by simpa using room)

@[step] theorem write_to.spec (part : Raw) (s : Bytes)
    (room : s.bytes.length + Slice.length part < Usize.max) :
    Raw.Insts.Commonware_verification_merkleFramePartBytes.write_to part s ⦃ r =>
      r.bytes.val = s.bytes.val ++ part.val ⦄ := by
  unfold Raw.Insts.Commonware_verification_merkleFramePartBytes.write_to push_all
  step*
  simp_all

/-! ## The encodings -/

@[step] theorem fits.spec (v f : Slice Std.U8) :
    fits v f ⦃ r => (r = true ↔ (v.length ≤ Usize.max / 4 ∧ f.length ≤ Usize.max / 4)) ⦄ := by
  unfold fits
  step*
  all_goals simp_all [core.num.Usize.MAX]
  all_goals scalar_tac

@[step] theorem variable.spec (append : Bool) (v : Slice Std.U8) (present : Bool)
    (f : Slice Std.U8) (fv : v.length ≤ Usize.max / 4) (ff : f.length ≤ Usize.max / 4) :
    «variable» append v present f ⦃ r => r.val = encV append present v.val f.val ⦄ := by
  unfold «variable» frame.append_variable frame.commit_variable frame.commit_payload_variable
    frame.metadata
  step*
  all_goals simp_all [encV, frame.APPEND, frame.COMMIT]
  all_goals scalar_tac

@[step] theorem fixed.spec (append : Bool) (v : Slice Std.U8) (present : Bool) (n : Std.Usize)
    (f : Slice Std.U8) (fv : v.length ≤ Usize.max / 4) (ff : f.length ≤ Usize.max / 4)
    (fn : n.val ≤ Usize.max / 4) :
    fixed append v present n f ⦃ r => r.val = encF append present n.val v.val f.val ⦄ := by
  unfold fixed frame.append_fixed frame.commit_fixed frame.commit_payload_fixed
  step*
  all_goals simp_all [encF, frame.APPEND, frame.COMMIT, frame.FIXED_FLOOR_SIZE]
  all_goals scalar_tac

/-! ## Injectivity of the encodings, as lists -/

/-- Two operations are the same: the same variant and the same parts it carries. -/
def SameOp (aa pa ab pb : Bool) (va fa vb fb : List Std.U8) : Prop :=
  if aa || ab then aa = true ∧ ab = true ∧ va = vb
  else pa = pb ∧ (pa = true → va = vb) ∧ fa = fb

theorem encV_inj (aa pa ab pb : Bool) (va fa vb fb : List Std.U8)
    (h : encV aa pa va fa = encV ab pb vb fb) :
    SameOp aa pa ab pb va fa vb fb ∨
      (aa = false ∧ ab = false ∧ pa = true ∧ pb = true ∧ (va <+: vb ∨ vb <+: va)) := by
  cases aa <;> cases ab <;> cases pa <;> cases pb <;> simp [encV] at h
  all_goals first
    | (left; simp [SameOp, h]; done)
    | (right
       simp only [true_and]
       rcases List.append_eq_append_iff.mp h with ⟨t, hb, -⟩ | ⟨t, ha, -⟩
       · exact Or.inl ⟨t, hb.symm⟩
       · exact Or.inr ⟨t, ha.symm⟩)

theorem encF_inj (aa pa ab pb : Bool) (n : Nat) (va fa vb fb : List Std.U8)
    (hva : va.length = n) (hvb : vb.length = n) (hfa : fa.length = 8) (hfb : fb.length = 8)
    (h : encF aa pa n va fa = encF ab pb n vb fb) : SameOp aa pa ab pb va fa vb fb := by
  cases aa <;> cases ab <;> cases pa <;> cases pb <;> simp [encF] at h <;> simp [SameOp]
  all_goals first
    | exact h
    | exact List.append_inj h (by rw [hva, hvb])

/-! ## Comparing bytes -/

theorem bytes_eq_loop.spec (a b : Slice Std.U8) (i : Std.Usize) (len : a.length = b.length)
    (le : i.val ≤ a.length) (prefix_eq : a.val.take i.val = b.val.take i.val) :
    bytes_eq_loop a b i ⦃ r => (r = true ↔ a = b) ⦄ := by
  unfold bytes_eq_loop
  step*
  · have same : i2 = i3 := UScalar.eq_of_val_eq (by simpa using ‹¬(i2 != i3) = true›)
    have lt : i.val < a.val.length := by scalar_tac
    have ltb : i.val < b.val.length := by scalar_tac
    rw [i4_post, List.take_add_one, List.take_add_one, prefix_eq]
    simp [List.getElem?_eq_getElem lt, List.getElem?_eq_getElem ltb, ← i2_post, ← i3_post,
      same]
  · have done : a.length ≤ i.val := by scalar_tac
    have done' : b.val.length ≤ i.val := by scalar_tac
    rw [List.take_of_length_le done, List.take_of_length_le done'] at prefix_eq
    simp only [true_iff]
    exact Slice.ext a b prefix_eq
termination_by a.length - i.val
decreasing_by scalar_decr_tac

/-- `bytes_eq` decides equality. -/
@[step] theorem bytes_eq.spec (a b : Slice Std.U8) :
    bytes_eq a b ⦃ r => (r = true ↔ a = b) ⦄ := by
  unfold bytes_eq
  simp only []
  split
  · rename_i differ
    simp only [Std.WP.spec_ok, Bool.false_eq_true, false_iff]
    rintro rfl
    simp at differ
  · rename_i same
    exact bytes_eq_loop.spec a b 0#usize (by have := UScalar.eq_of_val_eq (by simpa using same : a.len.val = b.len.val); simpa using congrArg UScalar.val this) (by simp) (by simp)

theorem is_prefix_loop.spec (a b : Slice Std.U8) (i : Std.Usize) (len : a.length ≤ b.length)
    (le : i.val ≤ a.length) (prefix_eq : a.val.take i.val = b.val.take i.val) :
    is_prefix_loop a b i ⦃ r => (r = true ↔ a.val <+: b.val) ⦄ := by
  unfold is_prefix_loop
  step*
  · simp only [Bool.false_eq_true, false_iff]
    intro hp
    have lt : i.val < a.val.length := by scalar_tac
    have := hp.getElem lt
    have differ : ¬i2 = i3 := by simpa using ‹(i2 != i3) = true›
    exact differ (by rw [i2_post, i3_post, this])
  · have same : i2 = i3 := UScalar.eq_of_val_eq (by simpa using ‹¬(i2 != i3) = true›)
    have lt : i.val < a.val.length := by scalar_tac
    have ltb : i.val < b.val.length := by scalar_tac
    rw [i4_post, List.take_add_one, List.take_add_one, prefix_eq]
    simp [List.getElem?_eq_getElem lt, List.getElem?_eq_getElem ltb, ← i2_post, ← i3_post,
      same]
  · have done : a.length ≤ i.val := by scalar_tac
    rw [List.take_of_length_le done] at prefix_eq
    simp only [true_iff]
    rw [List.prefix_iff_eq_take, prefix_eq]
    congr 1
    scalar_tac
termination_by a.length - i.val
decreasing_by scalar_decr_tac

/-- `is_prefix` decides whether one list is a prefix of the other. -/
@[step] theorem is_prefix.spec (a b : Slice Std.U8) :
    is_prefix a b ⦃ r => (r = true ↔ a.val <+: b.val) ⦄ := by
  unfold is_prefix
  simp only []
  split
  · simp only [Std.WP.spec_ok, Bool.false_eq_true, false_iff]
    intro hp
    have := hp.length_le
    scalar_tac
  · exact is_prefix_loop.spec a b 0#usize (by scalar_tac) (by simp) (by simp)

theorem slice_eq_iff (a b : Slice Std.U8) : a = b ↔ a.val = b.val :=
  ⟨fun h => h ▸ rfl, Slice.ext a b⟩

/-- `same_operation` decides `SameOp`. -/
@[step] theorem same_operation.spec (aa : Bool) (va : Slice Std.U8) (pa : Bool)
    (fa : Slice Std.U8) (ab : Bool) (vb : Slice Std.U8) (pb : Bool) (fb : Slice Std.U8) :
    same_operation aa va pa fa ab vb pb fb ⦃ r =>
      (r = true ↔ SameOp aa pa ab pb va.val fa.val vb.val fb.val) ⦄ := by
  unfold same_operation
  cases aa <;> cases ab <;> cases pa <;> cases pb <;> simp only [if_true, if_false,
    Bool.false_eq_true, Bool.true_eq_false, ↓reduceIte] <;> (try step*) <;>
    simp_all [SameOp, slice_eq_iff]

/-- `prefix_conflict` decides whether two commits carry metadata of which one is a prefix of
the other. -/
@[step] theorem prefix_conflict.spec (aa : Bool) (va : Slice Std.U8) (pa ab : Bool)
    (vb : Slice Std.U8) (pb : Bool) :
    prefix_conflict aa va pa ab vb pb ⦃ r =>
      (r = true ↔ (aa = false ∧ ab = false ∧ pa = true ∧ pb = true ∧
        (va.val <+: vb.val ∨ vb.val <+: va.val))) ⦄ := by
  unfold prefix_conflict
  cases aa <;> cases ab <;> cases pa <;> cases pb <;> simp only [if_true, if_false,
    Bool.false_eq_true, Bool.true_eq_false, Bool.not_true, Bool.not_false, Bool.and_false,
    Bool.false_and, Bool.and_true, Bool.true_and, ↓reduceIte] <;> (try step*) <;> simp_all

/-! ## The claims -/

theorem tags_differ_true : claims.tags_differ ⦃ r => r = true ⦄ := by
  unfold claims.tags_differ
  simp [frame.COMMIT, frame.UPDATE, frame.DELETE, frame.SET, frame.APPEND]

theorem variable_injective_true (aa : Bool) (va : Slice Std.U8) (pa : Bool) (fa : Slice Std.U8)
    (ab : Bool) (vb : Slice Std.U8) (pb : Bool) (fb : Slice Std.U8) :
    claims.variable_injective aa va pa fa ab vb pb fb ⦃ r => r = true ⦄ := by
  unfold claims.variable_injective
  step*
  all_goals
    have h : encV aa pa va.val fa.val = encV ab pb vb.val fb.val := by
      have := congrArg Slice.val (b4_post.mp (by assumption))
      simpa [alloc.vec.Vec.deref, a_post, b3_post] using this
    rcases encV_inj aa pa ab pb _ _ _ _ h with same | ⟨ha, hb, hpa, hpb, pre⟩
  all_goals simp_all

theorem fixed_injective_true (n : Std.Usize) (aa : Bool) (va : Slice Std.U8) (pa : Bool)
    (fa : Slice Std.U8) (ab : Bool) (vb : Slice Std.U8) (pb : Bool) (fb : Slice Std.U8) :
    claims.fixed_injective n aa va pa fa ab vb pb fb ⦃ r => r = true ⦄ := by
  unfold claims.fixed_injective
  step*
  by_cases hb4 : b4 = true
  · exfalso
    have h : encF aa pa n.val va.val fa.val = encF ab pb n.val vb.val fb.val := by
      have := congrArg Slice.val (b4_post.mp hb4)
      simpa [alloc.vec.Vec.deref, a_post, b3_post] using this
    have := encF_inj aa pa ab pb n.val _ _ _ _ (by scalar_tac) (by scalar_tac) (by scalar_tac)
      (by scalar_tac) h
    exact ‹¬b2 = true› (b2_post.mpr this)
  · simp_all

end commonware_verification_merkle.qmdb_spec
