module

public import CommonwareMerkle.MultiExtract

/-! # `multi_binding` returns `true` -/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

set_option maxHeartbeats 4000000 in
theorem multi_binding_true (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
    (ae : ∀ e, ∃ s, AE.as_ref e = ok s) (location na : Std.U64) (ia : Std.Usize)
    (la : Slice Std.U64) (ea : Slice E) (pa : Slice Std.U64) (da : Slice D) (nb : Std.U64)
    (ib : Std.Usize) (lb : Slice Std.U64) (eb : Slice E) (pb : Slice Std.U64) (db : Slice D) :
    claims.multi_binding H AE A nodes location na ia la ea pa da nb ib lb eb pb db ⦃ r =>
      r = true ⦄ := by
  unfold claims.multi_binding
  step*
  -- The roots fold and commit the listed peaks.
  rw [‹o2 = some ra›] at o2_post
  rw [‹o3 = some rb›] at o3_post
  obtain ⟨LA, hLA, hra⟩ := Option.bind_eq_some_iff.mp o2_post.symm
  obtain ⟨fa, hfa, rfl⟩ := Option.map_eq_some_iff.mp hra
  obtain ⟨LB, hLB, hrb⟩ := Option.bind_eq_some_iff.mp o3_post.symm
  obtain ⟨fb, hfb, rfl⟩ := Option.map_eq_some_iff.mp hrb
  -- The location's index in each proof.
  rw [‹o = some index›] at o_post
  rw [‹o1 = some index1›] at o1_post
  obtain ⟨_, _, hka1, hka2⟩ := findN_some _ _ _ _ _ o_post.symm
  obtain ⟨_, _, hkb1, hkb2⟩ := findN_some _ _ _ _ _ o1_post.symm
  have ea_eq : a = elemF ae (ea.val[index.val]'(by scalar_tac)) := by rw [a_post, t_post]
  have eb_eq : b = elemF ae (eb.val[index1.val]'(by scalar_tac)) := by rw [b_post, t1_post]
  step with extract_multi.spec law ae location na nb ia ib _ _ LA LB fa fb hLA hLB hfa hfb
    (b2_post.mp ‹_›) index.val index1.val ⟨hka1, hka2⟩ ⟨hkb1, hkb2⟩
    (fun h1 h2 => by rw [← ea_eq, ← eb_eq]; exact fun h => ‹¬b1 = true› (b1_post.mpr h))
  obtain ⟨c, hc, coll⟩ := o4_post (by scalar_tac) (by scalar_tac)
  rw [hc]
  simp only
  rw [← ea_eq, ← eb_eq] at coll
  step*

end commonware_verification_merkle.spec
