module

public import CommonwareMerkle.RangeExtract

/-! # `range_binding` returns `true` -/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

include law ae in
/-- A root `range_root` returns, without collection, commits a fold of the peak list that
`range_list` returns for the same proof. -/
@[step] theorem range_root_listed (n : Std.U64) (i : Std.Usize) (s count : Std.U64)
    (els : Slice E) (digests : Slice D) :
    range.range_root H AE nodes n i s count els digests false (alloc.vec.Vec.new (Std.U64 × D))
      ⦃ r => r.2 = alloc.vec.Vec.new (Std.U64 × D) ∧ ∀ ra, r.1 = .Ok ra → ∃ L u f,
        range.range_list H AE nodes n i s count els digests false
          (alloc.vec.Vec.new (Std.U64 × D)) = ok (.Ok L, u) ∧
        foldPeaksN law L.list.val L.to_fold.val = some f ∧ ra = commitF law n i f ⦄ := by
  obtain ⟨x, hx, hxp⟩ := spec_exists (range_list.spec law ae n i s count els digests
    (alloc.vec.Vec.new (Std.U64 × D)))
  unfold range.range_root
  rw [hx]
  simp only [bind_tc_ok, Std.bind_tc_eq, Std.bind_ok]
  rcases x with ⟨r, c⟩
  simp only at hxp
  obtain ⟨rfl, -⟩ := hxp
  cases r with
  | Err e => step*
  | Ok L =>
    step*
    all_goals try simp
    exact ⟨folded, by rw [← ‹o = some folded›, o_post, deref_val], t_post⟩

set_option maxHeartbeats 4000000 in
include law ae in
theorem range_binding_true (location na : Std.U64) (ia : Std.Usize) (sa : Std.U64)
    (ea : Slice E) (da : Slice D) (nb : Std.U64) (ib : Std.Usize) (sb : Std.U64)
    (eb : Slice E) (db : Slice D) :
    claims.range_binding H AE A nodes location na ia sa ea da nb ib sb eb db ⦃ r => r = true ⦄ := by
  unfold claims.range_binding
  step*
  all_goals try (have := cast_len_u64 ea; have := cast_usize_val ea i4 (by scalar_tac); scalar_tac)
  all_goals try (have := cast_len_u64 eb; have := cast_usize_val eb i7 (by scalar_tac); scalar_tac)
  all_goals try (rw [‹unused = _›]; step*)
  obtain ⟨La, ua, fa, hla, hfa, rfl⟩ := r_post ra ‹_›
  obtain ⟨Lb, ub, fb, hlb, hfb, rfl⟩ := r1_post rb ‹_›
  subst i13_post i15_post
  have hca := cast_len_u64 ea
  have hcb := cast_len_u64 eb
  have ina : sa.val ≤ location.val ∧ location.val - sa.val < ea.length := by scalar_tac
  have inb : sb.val ≤ location.val ∧ location.val - sb.val < eb.length := by scalar_tac
  have h10 : i10.val = location.val - sa.val := by
    rw [i10_post, cast_usize_val ea i4 (by scalar_tac)]; scalar_tac
  have h11 : i11.val = location.val - sb.val := by
    rw [i11_post, cast_usize_val eb i7 (by scalar_tac)]; scalar_tac
  have ea_eq : a = elemF ae (ea.val[location.val - sa.val]'ina.2) := by
    rw [a_post, t_post]; congr 1; simp [h10]
  have eb_eq : b = elemF ae (eb.val[location.val - sb.val]'inb.2) := by
    rw [b_post, t1_post]; congr 1; simp [h11]
  have differ : elemF ae (ea.val[location.val - sa.val]'ina.2) ≠
      elemF ae (eb.val[location.val - sb.val]'inb.2) := by
    rw [← ea_eq, ← eb_eq]; exact fun h => ‹¬b1 = true› (b1_post.mpr h)
  step with extract_range.spec law ae location na nb sa sb ia ib ea eb da db La Lb ua ub fa fb
    hla hlb hfa hfb (b2_post.mp ‹_›) ina inb differ
  rw [← ea_eq, ← eb_eq] at *
  step*

end commonware_verification_merkle.spec
