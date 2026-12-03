module

public import CommonwareMerkle.Root

/-! # The Rust claims hold

Proves that `completeness`, `binding` and `root_binding` of
`storage/src/merkle/spec/claims.rs` return `true` for a lawful `Nodes`; `Holds.lean` states
them as `#check_claims` requires.
Checked; nothing here is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract claims

variable {N D : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

theorem completeness_true (law : Lawful H A nodes) (p : Std.U64) (height : Std.U32)
    (start : Std.U64) (elements : Slice (alloc.vec.Vec Std.U8)) (index : Std.U64) :
    completeness H A nodes p height start elements index ⦃ r => r = true ⦄ := by
  unfold completeness
  simp only [same_eq law]
  step*
  all_goals
    obtain ⟨hh, fits⟩ := b_post.mp ‹_›
    have hl := cast_len_u64 elements
    have hidx : index.val < 2 ^ height.val := by
      rw [← i_post]; exact Nat.lt_of_not_le ‹¬index ≥ i›
    have hloc : start.val + index.val < elements.length := by omega
  · have := slice_length_le_u64 elements; scalar_tac
  · rw [i2_post, cast_usize_val elements i1 (by scalar_tac)]; scalar_tac
  all_goals
    have hi2 : i2.val = start.val + index.val := by
      rw [i2_post, cast_usize_val elements i1 (by scalar_tac)]; scalar_tac
    have hv : v.deref = elemAt elements.val (start.val + index.val) := by
      rw [v_post]; simp [elemAt, hi2, List.getD_eq_getElem?_getD, hloc]
    have hp : path.deref.val = pathN law elements.val p height.val start.val index.val := by
      simp [alloc.vec.Vec.deref, path_post]
    have honest := reconN_honest law elements.val height.val p start.val index.val [] [] hidx
    simp only [List.nil_append, List.append_nil, List.length_nil, Nat.zero_add] at honest
    have hplen : path.deref.length = height.val := by
      simp [hp, pathN_length]
    have accept := (r_post peak).mpr ⟨hh, by scalar_tac, by scalar_tac, by
      rw [show i1.val - start.val = index.val by scalar_tac, hv, hp, hplen]
      simpa [peak_post] using honest⟩
  · have : digest = peak := by
      rename_i hr
      rw [hr] at accept; simpa using accept
    simp [this]
  · rename_i hr
    rw [hr] at accept; simp at accept

theorem binding_true (law : Lawful H A nodes) (p : Std.U64) (height : Std.U32)
    (start location : Std.U64) (a : Slice Std.U8) (pa : Slice D) (b : Slice Std.U8)
    (pb : Slice D) :
    binding H A nodes p height start location a pa b pb ⦃ r => r = true ⦄ := by
  unfold binding
  step*

theorem root_binding_true (law : Lawful H A nodes) (location : Std.U64) (a : Slice Std.U8)
    (na : Std.U64) (ia : Std.Usize) (da : Slice D) (b : Slice Std.U8) (nb : Std.U64)
    (ib : Std.Usize) (db : Slice D) :
    root_binding H A nodes location a na ia da b nb ib db ⦃ r => r = true ⦄ := by
  unfold root_binding
  step*

/-- `root_digest` accepts only a location below the leaf count. -/
theorem root_digest_inside {n : Std.U64} {i : Std.Usize} {location : Std.U64}
    {e : Slice Std.U8} {digests : Slice D} {root : D}
    (h : element.root_digest H nodes n i location e digests = ok (.Ok root)) :
    location.val < n.val := by
  unfold element.root_digest at h
  split at h
  · simp at h
  · scalar_tac

theorem in_range_true (law : Lawful H A nodes) (leaves : Std.U64) (inactive : Std.Usize)
    (location : Std.U64) (e : Slice Std.U8) (digests : Slice D) :
    in_range H nodes leaves inactive location e digests ⦃ r => r = true ⦄ := by
  unfold in_range
  simp only []
  split
  · simp
  · rename_i room
    have room : digests.length < Usize.max := by
      have := digests.property
      have : digests.len.val ≠ Usize.max := fun h => room (UScalar.eq_of_val_eq (by simpa using h))
      simp only [Slice.length]; scalar_tac
    obtain ⟨r, hr, _⟩ := spec_exists (root_digest.spec law leaves inactive location e digests room)
    rw [hr]
    cases r with
    | Ok root => simpa using root_digest_inside hr
    | Err _ => simp

theorem size_binding_true (law : Lawful H A nodes) (location : Std.U64) (a : Slice Std.U8)
    (na : Std.U64) (ia : Std.Usize) (da : Slice D) (b : Slice Std.U8) (nb : Std.U64)
    (ib : Std.Usize) (db : Slice D) :
    size_binding H A nodes location a na ia da b nb ib db ⦃ r => r = true ⦄ := by
  unfold size_binding
  step*

theorem ok_true {m : Result Bool} (h : m ⦃ r => r = true ⦄) : m = ok true := by
  cases m <;> simp_all

end commonware_verification_merkle.spec
