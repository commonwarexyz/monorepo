module

public import CommonwareMerkle.Root
public import CommonwareMerkle.Frame

/-! # What a proof of a keyless operation binds

Proofs of `value_binding` and `commit_binding` in `storage/src/qmdb/spec/claims.rs`, from root
binding (`Root.lean`) and the injectivity of the encoding (`Frame.lean`). Checked; nothing here
is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.qmdb_spec

open spec spec.extract

variable {N D : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

theorem value_binding_true (law : Lawful H A nodes) (location : Std.U64) (aa : Bool)
    (va : Slice Std.U8) (pa : Bool) (fa : Slice Std.U8) (na : Std.U64) (ia : Std.Usize)
    (da : Slice D) (ab : Bool) (vb : Slice Std.U8) (pb : Bool) (fb : Slice Std.U8)
    (nb : Std.U64) (ib : Std.Usize) (db : Slice D) :
    claims.value_binding H A nodes location aa va pa fa na ia da ab vb pb fb nb ib db ⦃ r =>
      r = true ⦄ := by
  unfold claims.value_binding
  step*
  have h : encV aa pa va.val fa.val = encV ab pb vb.val fb.val := by
    have := congrArg Slice.val (b5_post.mp ‹b5 = true›)
    simpa [alloc.vec.Vec.deref, a_post, b3_post] using this
  rcases encV_inj aa pa ab pb _ _ _ _ h with same | conflict
  · exact absurd (b2_post.mpr same) ‹¬b2 = true›
  · exact r_post.mpr conflict

theorem commit_binding_true (law : Lawful H A nodes) (la : Std.U64) (ma : Slice Std.U8)
    (pa : Bool) (fa : Slice Std.U8) (na : Std.U64) (ia : Std.Usize) (da : Slice D)
    (lb : Std.U64) (mb : Slice Std.U8) (pb : Bool) (fb : Slice Std.U8) (nb : Std.U64)
    (ib : Std.Usize) (db : Slice D) :
    claims.commit_binding H A nodes la ma pa fa na ia da lb mb pb fb nb ib db ⦃ r =>
      r = true ⦄ := by
  unfold claims.commit_binding
  by_cases sizes : na = nb ∧ ia = ib
  · obtain ⟨rfl, rfl⟩ := sizes
    step*
    -- Equal encodings of different commits: the metadata encodings conflict.
    all_goals first
      | (have h : encV false pa ma.val fa.val = encV false pb mb.val fb.val := by
           have := congrArg Slice.val (b5_post.mp ‹b5 = true›)
           simpa [alloc.vec.Vec.deref, a_post, b3_post] using this
         rcases encV_inj false pa false pb _ _ _ _ h with same | conflict
         · exact absurd (b2_post.mpr same) ‹¬b2 = true›
         · exact r_post.mpr (by simpa using conflict)
         done)
      | skip
    -- Both commits are at the last location, so at the same one: root binding applies.
    all_goals
      have hl : lb = la := by
        have e1 : la.val = i.val := by simpa using ‹¬(la != i) = true›
        have e2 : lb.val = i1.val := by simpa using ‹¬(lb != i1) = true›
        apply UScalar.eq_of_val_eq
        scalar_tac
      subst hl
      have differ : a.deref ≠ b3.deref := fun h => ‹¬b5 = true› (b5_post.mpr h)
      obtain ⟨c, hc, coll⟩ := o_post (Or.inl differ) ra rb (r_post ra ‹_›) (r1_post rb ‹_›)
        (b4_post.mp ‹_›)
      simp_all
  · step*
    -- Different sizes: the commitments collide, whatever the locations.
    all_goals try subst ‹na = nb›
    all_goals
      obtain ⟨c, hc, coll⟩ := o_post
        (by by_contra h; simp only [not_or, not_not] at h; exact sizes (by simpa using h))
        ra rb (r_post ra ‹_›) (r1_post rb ‹_›) (b4_post.mp ‹_›)
      simp_all

end commonware_verification_merkle.qmdb_spec
