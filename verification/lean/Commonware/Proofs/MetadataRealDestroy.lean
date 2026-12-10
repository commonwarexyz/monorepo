import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.MetadataRealDestroyRun

/-!
# `destroy` of a store without a started sync

`destroy_idle`: on a live idle handle the extracted `Metadata::destroy` (storage.rs:595-619,
734-741) leaves every crash state with the empty store when it returns Ok, and with the old
entries or the empty store when it fails or the process dies part way.

```text
 step                          crash states during and after the step
 drop(blobs): two closes       the entries at the cursor
 remove the older copy         the entries at the cursor
 remove the copy at cursor     the entries at the cursor, or none
 remove the partition          none
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Wrapper)

/-! ## Steps of the generated code -/

private theorem branch_ok {T E : Type} (v : T) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Ok v) =
      pure (.Continue v) := rfl

private theorem branch_err {T E : Type} (e : E) :
    core.ops.try_trait.Try.branch (Self := core.result.Result T E) (.Err e) =
      pure (.Break (.Err e)) := rfl

theorem array_into_iter {T : Type} (a : Array T) :
    core.iter.traits.collect.IntoIterator.into_iter (Self := Array T) a =
      pure (⟨a.toList⟩ : Commonware.Std.ArrayIter T) := rfl

theorem array_iter_next {T : Type} {N : Usize} (it : core.array.iter.IntoIter T N) :
    core.iter.traits.iterator.Iterator.next (Self := core.array.iter.IntoIter T N) it =
      pure (it.rest.head?, ⟨it.rest.tail⟩) := rfl

private theorem from_residual_err {T : Type} (e : commonware_runtime.Error) :
    core.ops.try_trait.FromResidual.from_residual (Self := core.result.Result T MError)
      (R := core.result.Result Empty commonware_runtime.Error) (.Err e) =
      pure (.Err (.Runtime e)) := rfl

theorem string_deref (x : alloc.string.String) :
    core.ops.deref.Deref.deref (Self := alloc.string.String) x = pure x := rfl

/-- `BLOB_NAMES[i]` (storage.rs:15) is the name of copy `i`. -/
theorem blob_name {i : Nat} (hi : i < 2) :
    core.slice.index_usize (#[#[108, 101, 102, 116], #[114, 105, 103, 104, 116]] :
      Array (Array U8)) ⟨i.toUInt64⟩ = pure (nameOf i) := by
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;> rfl

theorem index_lt_two {i : Nat} (hi : i < 2) : Usize.lt ⟨i.toUInt64⟩ 2 = true := by
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;> rfl

/-- The cursor of a valid handle, and `1 - cursor` (storage.rs:605), as copy indices. -/
theorem cursor_facts {s : InnerS} {cb : Copies} (hv : ValidAt s cb) :
    s.state.cursor = ⟨(cur s).toUInt64⟩ ∧
      Usize.sub 1 ⟨(cur s).toUInt64⟩ = pure ⟨(tgt s).toUInt64⟩ := by
  rcases cursor_cases s hv.cursor with hc | hc <;> simp [cur, tgt, hc] <;> rfl

/-! ## The theorem -/

/-- `Metadata::destroy` only builds its future. -/
theorem destroy_call (s : Store) :
    commonware_storage.metadata.storage.Metadata.destroy s =
      pure (commonware_storage.metadata.storage.Metadata.destroy.closure_0 s) := rfl

/--
`destroy` on a live handle without a started sync. Ok: every crash state shows the empty
store. Error or a crash part way: every crash state shows the entries some crash state
showed before, or the empty store. It never panics and always ends.
-/
theorem destroy_idle (s : Store) (w : World) (hl : LiveIdle s w) :
    wp (commonware_storage.metadata.storage.Metadata.destroy.closure_0 s)
      (destroyPostReal s w) w := by
  have hv := hl.valid
  have hcl := hv.cursor
  have htl : tgt s._0 < 2 := by unfold tgt; omega
  obtain ⟨b0, b1, hb⟩ := blobs_two s._0 hv
  obtain ⟨hcur, hsub⟩ := cursor_facts hv

  -- No started sync: `wait_for_pending` returns Ok. Then the two closes.
  simp only [commonware_storage.metadata.storage.Metadata.destroy.closure_0,
    commonware_storage.metadata.storage.Inner.destroy,
    commonware_storage.metadata.storage.Inner.destroy.closure_0,
    commonware_storage.metadata.storage.Inner.wait_for_pending,
    commonware_storage.metadata.storage.Inner.wait_for_pending.closure_0, hl.quiet,
    M.onDrops_pure_bind]
  wp_step
  simp only [branch_ok, wp_pure, wp_bind, Post.bind_ok, drop_glue_blobs_wraps]
  refine wp_dropWraps_live hl hb (fun w2 hw2 => ?_)

  -- First iteration: remove the older copy.
  simp only [hcur, hsub, array_into_iter, pure_bind]
  rw [wp_rustLoop_unfold]
  simp only [array_iter_next, List.head?_cons, List.tail_cons, wp_bind, pure_bind, bind_assoc,
    string_deref, commonware_storage.metadata.storage.BLOB_NAMES, wp_massert, index_lt_two htl,
    blob_name htl, wp_await, true_implies, Bool.true_eq_false, false_implies, and_true,
    Post.bind_ok, wp_withDrops]
  obtain ⟨rc, ra, rk⟩ := remove_tgt hv hw2
  refine wp_removeFut_of hw2.idle hw2.fresh _ _ _ ?_ ?_
  · exact oldOrNew_of hl fun d' hd' => .inl (rc d' hd')
  intro r hr
  cases r with
  | Err e =>
    simp only [Post.bind_ok, resOf_err, branch_err, wp_bind, wp_pure, from_residual_err,
      core.mem.drop_glue_if, Bool.false_eq_true, ite_false, drop_glue_context,
      drop_glue_map, wp_map, Post.withOk_ok, pure_bind]
    exact oldOrNew_of hl fun d' hd' => .inl (ra d' hd')
  | Ok v =>

  -- Second iteration: remove the copy at the cursor.
  simp only [Post.bind_ok, resOf_ok, branch_ok, wp_bind, wp_pure]
  have hw3 := rk v hr
  rw [wp_rustLoop_unfold]
  simp only [List.head?_cons, List.tail_cons, wp_bind, Post.bind_ok, pure_bind, bind_assoc,
    wp_massert, index_lt_two hcl, blob_name hcl, wp_await, true_implies, Bool.true_eq_false,
    false_implies, and_true, wp_withDrops]
  obtain ⟨rc2, ra2, rk2⟩ := remove_cur hv hw3
  refine wp_removeFut_of hw3.idle hw3.fresh _ _ _ ?_ ?_
  · exact oldOrNew_of hl rc2
  intro r2 hr2
  cases r2 with
  | Err e =>
    simp only [Post.bind_ok, resOf_err, branch_err, wp_bind, wp_pure, from_residual_err,
      core.mem.drop_glue_if, Bool.false_eq_true, ite_false, drop_glue_context,
      drop_glue_map, wp_map, Post.withOk_ok, pure_bind]
    exact oldOrNew_of hl ra2
  | Ok v2 =>

  -- The loop ends: remove the partition. PartitionMissing counts as Ok.
  simp only [Post.bind_ok, resOf_ok, branch_ok, wp_bind, wp_pure]
  have hw4 := rk2 v2 hr2
  rw [wp_rustLoop_unfold]
  simp only [List.head?_nil, wp_bind, bind_assoc, wp_await, wp_withDrops]
  obtain ⟨pc, pa⟩ := remove_part hw4
  refine wp_removeFut_of hw4.idle hw4.fresh _ _ _ ?_ ?_
  · exact oldOrNew_of hl fun d' hd' => .inr (pc d' hd')
  intro r3 _
  cases r3 with
  | Ok v3 =>
    simp only [Post.bind_ok, resOf_ok, wp_bind, wp_map, drop_glue_context, drop_glue_map,
      pure_bind, wp_pure, Post.withOk_ok]
    exact pa
  | Err e3 =>
    simp only [Post.bind_ok, resOf_err, wp_bind]
    split
    · simp only [drop_glue_context, drop_glue_map, pure_bind, wp_pure, Post.bind_ok, map_pure]
      exact pa
    · simp only [drop_glue_context, drop_glue_map, pure_bind, wp_pure, core.mem.drop_glue_if,
        Bool.false_eq_true, ite_false, Post.bind_ok, map_pure]
      exact oldOrNew_of hl fun d' hd' => .inr (pa d' hd')

end Commonware.Proofs.Metadata.Real
