import Commonware.Proofs.MetadataRealDestroyClause
import Commonware.Proofs.MetadataRealSyncHealthy

/-!
# `destroy` on a healthy run

`destroy_wph`: on a live idle handle whose partition name the storage accepts, the generated
`Metadata::destroy` (storage.rs:595-619, 734-741) returns Ok on every healthy run. Nothing fails
there: no request gets an injected failure and the process does not die.

```text
 step                          on a healthy run
 wait_for_pending              no started sync: Ok at once
 drop(blobs): two closes       never fails (wph_dropWraps)
 remove the older copy         the name is linked: Ok (wph_removeFut_some)
 remove the copy at cursor     the name is linked: Ok
 remove the partition          Ok, or PartitionMissing, which destroy takes as Ok
                               (wph_removeFut_none)
```
-/

namespace Commonware.Proofs.Metadata.Real.Healthy

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Healthy

/-- A lookup of the name of copy `i` finds its file. -/
theorem lookup_of_named {d : Disk} {part : String} {i id : Nat} {f : File}
    (h : Named d part i id f) : d.lookup ⟨part, nameOf i⟩ = some id := by
  have hlt : id < d.files.length := (List.getElem?_eq_some_iff.mp h.file).1
  have hget : d.files[id] = f := (List.getElem?_eq_some_iff.mp h.file).2
  unfold Disk.lookup
  rw [List.findIdx?_eq_some_iff_getElem]
  refine ⟨hlt, by simp [hget, h.name], ?_⟩
  intro j hj
  have hj' : j < d.files.length := Nat.lt_trans hj hlt
  have := (h.alone j d.files[j] (Nat.ne_of_lt hj) (List.getElem?_eq_getElem hj')).1
  simpa using this

/-- `Storage::remove` of a linked name, awaited, on a healthy run: Ok, with the completion that
replied it. Premises: nothing in flight, the world fresh, a valid partition name, the name
linked. -/
theorem wph_removeFut_some {w : World} (hi : w.pending = []) (hf : w.Fresh) (st : Storage)
    {p : String} {nm : Bytes} {id : Nat} (hvp : validPartition p = true)
    (hnf : namesFit p (some nm) = true) (hl : w.disk.lookup ⟨p, nm⟩ = some id)
    {Q : Post (RRes Unit)}
    (hok : (w.completion (.remove p (some nm))).1 = .unit (.Ok ()) →
      Q.ok (.Ok ()) (w.after (.remove p (some nm)))) :
    wph (removeFut st p (some nm)) Q w := by
  intro hH
  have h0 : w.tape w.pos = 0 := tape_zero_req hi (.remove p (some nm)) rfl hH.left
  rw [wp_removeFut hi hf]
  simp only [h0, Nat.zero_ne_one, ite_false]
  intro r hres
  have hc : (w.completion (.remove p (some nm))).1 = .unit (.Ok ()) := by
    rw [completion_remove, h0]
    simp [Disk.completeRemove, World.fateOf, hvp, hnf, hl]
  rw [hc] at hres
  cases hres
  exact hok hc

/-- `Storage::remove` of a partition, awaited, on a healthy run: Ok, or `PartitionMissing` when
the partition is gone. Premises: nothing in flight, the world fresh, a valid partition name. -/
theorem wph_removeFut_none {w : World} (hi : w.pending = []) (hf : w.Fresh) (st : Storage)
    {p : String} (hvp : validPartition p = true) (hnf : namesFit p none = true)
    {Q : Post (RRes Unit)}
    (hok : ∀ r, (r = .Ok () ∨ r = .Err .partitionMissing) →
      Q.ok (resOf id r) (w.after (.remove p none))) :
    wph (removeFut st p none) Q w := by
  intro hH
  have h0 : w.tape w.pos = 0 := tape_zero_req hi (.remove p none) rfl hH.left
  rw [wp_removeFut hi hf]
  simp only [h0, Nat.zero_ne_one, ite_false]
  intro r hres
  refine hok r ?_
  rw [completion_remove, h0] at hres
  by_cases hp : w.disk.hasPartition p = true
  · simp [Disk.completeRemove, World.fateOf, hvp, hnf, hp] at hres
    exact .inl hres.symm
  · simp [Disk.completeRemove, World.fateOf, hvp, hnf, hp] at hres
    exact .inr hres.symm

/-- One iteration of a loop on healthy runs: the body, then the rest of the loop. -/
theorem wph_rustLoop_unfold {S R : Type} {body : S → M (S ⊕ R)} {init : S} {Q : Post R}
    {w : World}
    (h : wph (do
      match ← body init with
      | .inl s => rustLoop body s
      | .inr r => pure r : M R) Q w) : wph (rustLoop body init) Q w := fun hH => by
  rw [wp_rustLoop_unfold]
  exact h (healthy_unfold hH)

/-- The drop of the two copies on a live idle world, then `k`: a healthy run of `k` from a world
where both copies are closed and in place. -/
theorem wph_dropWraps {α : Type} {s : Store} {w : World} (hl : LiveIdle s w) {b0 b1 : Wrap}
    (hb : s._0.state.blobs = #[b0, b1]) {k : Unit → M α} {Q : Post α}
    (hk : ∀ w', Closed s w w' → wph (k ()) Q w') :
    wph (dropWraps s._0.state.blobs.toList >>= k) Q w := by
  let P : Post Unit := ⟨fun _ w' => Closed s w w', False, fun _ => False, False⟩
  refine wph_seq (wp_dropWraps_live hl hb (Q := P) (k := pure) fun w' h => ?_)
    (fun _ w' h => hk w' ?_) (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  · rw [wp_pure]
    exact h
  · simp only [Post.bind_ok, wp_pure] at h
    exact h

/--
`Metadata::destroy` on a live handle without a started sync returns Ok on every healthy run.

Premises: `LiveIdle s w`, a partition name the storage accepts.
- Ok: always, on a healthy run.
- Err, crash: never on a healthy run. Panic and divergence: allowed here (`destroy_idle`
  excludes both on every run).
-/
theorem destroy_wph (s : Store) (w : World) (hl : LiveIdle s w)
    (hvp : validPartition s._0.partition = true) (hp : s._0.partition.utf8ByteSize ≤ 255) :
    wph (commonware_storage.metadata.storage.Metadata.destroy.closure_0 s) okRes w := by
  have hv := hl.valid
  have hcl := hv.cursor
  have htl : tgt s._0 < 2 := by unfold tgt; omega
  obtain ⟨b0, b1, hb⟩ := blobs_two s._0 hv
  obtain ⟨hcur, hsub⟩ := cursor_facts hv

  -- No started sync: wait_for_pending returns Ok. Then the two closes.
  simp only [commonware_storage.metadata.storage.Metadata.destroy.closure_0,
    commonware_storage.metadata.storage.Inner.destroy,
    commonware_storage.metadata.storage.Inner.destroy.closure_0,
    commonware_storage.metadata.storage.Inner.wait_for_pending,
    commonware_storage.metadata.storage.Inner.wait_for_pending.closure_0, hl.quiet,
    M.onDrops_bind, wph_onDrops_iff, Future.await, bind_assoc, pure_bind, branch_ok,
    drop_glue_blobs_wraps]
  refine wph_dropWraps hl hb fun w2 hw2 => ?_

  -- First iteration: remove the older copy.
  simp only [hcur, hsub, array_into_iter, pure_bind]
  refine wph_bind (wph_rustLoop_unfold ?_)
  simp only [array_iter_next, List.head?_cons, List.tail_cons, bind_assoc, pure_bind,
    string_deref, commonware_storage.metadata.storage.BLOB_NAMES, index_lt_two htl,
    blob_name htl, massert_true, storage_remove, wph_withDrops_bind]
  obtain ⟨-, -, rk⟩ := remove_tgt hv hw2
  obtain ⟨ft, hnt, -, -⟩ := hw2.copies _ htl
  refine wph_bind (wph_removeFut_some hw2.idle hw2.fresh _ hvp (namesFit_nameOf hp _)
    (lookup_of_named hnt)
    fun hc => ?_)
  have hw3 := rk () hc
  show wph _ _ _
  simp only [branch_ok, pure_bind]

  -- Second iteration: remove the copy at the cursor.
  apply wph_rustLoop_unfold
  simp only [List.head?_cons, List.tail_cons, bind_assoc, pure_bind,
    index_lt_two hcl, blob_name hcl, massert_true, wph_withDrops_bind]
  obtain ⟨-, -, rk2⟩ := remove_cur hv hw3
  obtain ⟨fc, hnc, -, -⟩ := hw3.cur
  refine wph_bind (wph_removeFut_some hw3.idle hw3.fresh _ hvp (namesFit_nameOf hp _)
    (lookup_of_named hnc)
    fun hc2 => ?_)
  have hw4 := rk2 () hc2
  show wph _ _ _
  simp only [branch_ok, pure_bind]

  -- The loop ends: remove the partition. PartitionMissing counts as Ok.
  apply wph_rustLoop_unfold
  simp only [List.head?_nil, bind_assoc, wph_withDrops_bind]
  refine wph_bind (wph_removeFut_none hw4.idle hw4.fresh _ hvp (namesFit_none hp)
    fun r hr => ?_)
  show wph _ _ _
  rcases hr with rfl | rfl
  · simp only [resOf, drop_glue_context, drop_glue_map, pure_bind]
    exact wph_pure (wph_pure ⟨(), rfl⟩)
  · simp only [resOf, drop_glue_context, drop_glue_map, pure_bind, ofModel]
    exact wph_pure (wph_pure ⟨(), rfl⟩)

end Commonware.Proofs.Metadata.Real.Healthy

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real

/-- `Metadata::destroy` from a handle of view `a` whose partition name the storage accepts: Ok on a
healthy run. The clause `destroy_ok` of `Spec` at the generated store. -/
theorem destroy_ok_clause (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRep a s w)
    (hv : validPartition a.cfg.partition = true) (hp : a.cfg.partition.utf8ByteSize ≤ 255) :
    wp (call ((realOps Storage U64 V64 Unit).destroy s))
      (okPost (M.Healthy (call ((realOps Storage U64 V64 Unit).destroy s)) w)) w := by
  refine okPost_of_wph (destroy_clause a s w h) id ?_
  show wph (commonware_storage.metadata.storage.Metadata.destroy.closure_0 s) _ w
  exact Commonware.Proofs.Metadata.Real.Healthy.destroy_wph s w h.1 (by rw [h.2.2.1]; exact hv)
    (by rw [h.2.2.1]; exact hp)

end Commonware.Proofs.Interface.Metadata.Real
