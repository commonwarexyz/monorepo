import Commonware.Proofs.MetadataRealDestroyCopy
import Commonware.Proofs.MetadataRealPure
import Commonware.Glue.Transport

/-!
# The steps of `destroy` on the world

What each step of `Metadata::destroy` (storage.rs:595-619) does to the disk of a live idle
handle, and what every crash state shows during and after it:

```text
 wait_for_pending   no started sync: Ok at once
 drop(blobs)        close the blob of copy 0, then of copy 1
 remove o           o = 1 - cursor, the older copy     crash states: the entries at the cursor
 remove c           c = cursor                         the entries at the cursor, or none
 remove partition   PartitionMissing counts as Ok      no entry
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Wrapper)

/-! ## One request on an idle world -/

variable {w : World}

/-- A close on an idle world: the lease is released at once, no crash point. -/
theorem wp_close_of (hi : w.pending = []) (hf : w.Fresh) (b : Blob) {Q : Post Unit}
    (hok : Q.ok () (w.closed b.id)) : wp b.close Q w := by
  rw [wp_close hi hf]
  exact hok

/-- A remove on an idle world, by its outcomes. -/
theorem wp_removeFut_of (hi : w.pending = []) (hf : w.Fresh) (st : Storage) (p : String)
    (nm : Option (Array U8)) {Q : Post (RRes Unit)} (hc : Q.crash (w.cutAt (.remove p nm)))
    (hok : ∀ r, (w.completion (.remove p nm)).1 = .unit r →
      Q.ok (resOf id r) (w.after (.remove p nm))) :
    wp (removeFut st p nm) Q w := by
  rw [wp_removeFut hi hf]
  split
  · exact hc
  · exact hok

theorem completion_remove (w : World) (p : String) (nm : Option Bytes) :
    w.completion (.remove p nm) = w.disk.completeRemove p nm (World.fateOf (w.tape w.pos))
      (fun j => w.tape (w.pos + 1 + j)) := rfl

/-! ## Crash states of the original world -/

/--
A world whose crash states all show the entries at the cursor or none meets the post of
`destroy` for an error or a crash.
-/
theorem oldOrNew_of {s : Store} {w' : World} (hl : LiveIdle s w)
    (h : ∀ d', crashStates w' d' → durableOf s._0.partition d' = curEntries w s._0 ∨
      durableOf s._0.partition d' = noEntries) :
    OldOrNew (durableOf s._0.partition) w w' noEntries := by
  obtain ⟨d, hd⟩ := hl.crashState
  intro d' hd'
  rcases h d' hd' with h1 | h1
  · exact .inl ⟨d, hd, h1.trans (hl.durable hd).symm⟩
  · exact .inr h1

/-! ## The closes -/

/-- The world `w'` after both closes from `w`: idle, both copies in place with the bytes their
buffers show in `w`. -/
structure Closed (s : Store) (w w' : World) : Prop where
  idle : w'.pending = []
  fresh : w'.Fresh
  copies : ∀ i, i < 2 →
    InPlace w'.disk s._0.partition i (copy s._0 i).blob.id (copiesOf w s._0 i)

/-- With both copies in place every crash state shows the entries at the cursor. -/
theorem durable_both {s : InnerS} {w : World} (hv : Valid w s) {d d2 : Disk} {part : String}
    (h : ∀ i, i < 2 → InPlace d part i (copy s i).blob.id (copiesOf w s i))
    (h2 : d.crashed d2) : durableOf part d2 = curEntries w s :=
  durable_kept hv (h _ hv.cursor) (.named (h _ (by unfold tgt; omega))) h2

theorem Closed.durable {s : Store} {w0 w' : World} (hc : Closed s w0 w') (hv : Valid w0 s._0)
    {d' : Disk}
    (hd : crashStates w' d') : durableOf s._0.partition d' = curEntries w0 s._0 := by
  rw [crashStates_idle hc.idle] at hd
  exact durable_both hv hc.copies hd

private theorem two_cases {P : Nat → Prop} (h0 : P 0) (h1 : P 1) : ∀ i, i < 2 → P i := by
  intro i hi
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl
  · exact h0
  · exact h1

private theorem copy_of_blobs {s : InnerS} {b0 b1 : Wrap} (hb : s.state.blobs = #[b0, b1]) :
    copy s 0 = b0 ∧ copy s 1 = b1 := by
  simp [copy, hb]

/-- Buffer code keeps the tickets fresh. -/
private theorem fresh_of_stays {fp : List Nat} {v v' : World} (hf : v.Fresh)
    (h : Buf.Stays fp v v') : v'.Fresh :=
  ⟨by rw [h.2.2.1, h.2.2.2.1]; exact hf.done, by rw [h.2.1, h.2.2.2.1]; exact hf.pending⟩

/--
The drop of the two copies on a live idle world: each close releases a lease and changes no
crash state, and each release of a buffer changes cells only. It never panics, crashes or
diverges.
-/
theorem wp_dropWraps_live {α : Type} {s : Store} (hl : LiveIdle s w) {b0 b1 : Wrap}
    (hb : s._0.state.blobs = #[b0, b1]) {Q : Post α} {k : Unit → M α}
    (hk : ∀ w', Closed s w w' → wp (k ()) Q w') :
    wp (dropWraps s._0.state.blobs.toList) (Q.bind k) w := by
  obtain ⟨hc0, hc1⟩ := copy_of_blobs hb
  obtain ⟨f0, n0, p0, v0, l0⟩ := hl.named 0 (by decide)
  obtain ⟨f1, n1, p1, v1, l1⟩ := hl.named 1 (by decide)
  have hne := hl.blob_ne
  have hbs : Buf.Bufs w [.mut b0.data, .mut b1.data] := by
    have h := hl.shows.bufs
    simp only [bufsOf, hc0, hc1, List.append_nil] at h
    exact h
  rw [hc0] at n0 hne
  rw [hc1] at n1 hne
  rw [wp_def, result_dropWraps _ (hs := []) (by rw [List.append_nil, hb]; exact hbs), ← wp_def,
    hb]
  simp only [Commonware.Std.dropAll, wp_bind]
  refine wp_drop_wrap b0 hl.idle hl.fresh hbs _ ?_
  intro u1 hst1 hb1 _ _
  simp only [Post.bind_ok, wp_bind]
  have hd1 := closed_disk_held n0.file l0
  have hi1 : u1.pending = [] := by rw [hst1.2.1]; exact hl.idle
  have hf1 : u1.Fresh := fresh_of_stays (hl.fresh.closed _) hst1
  have m0 : Named u1.disk s._0.partition 0 b0.blob.id { f0 with lease := .released } := by
    rw [hst1.1, hd1]
    exact n0.setFile rfl n0.link n0.tentative
  have m1 : Named u1.disk s._0.partition 1 b1.blob.id f1 := by
    rw [hst1.1, hd1]
    exact n1.other_setFile hne n0.file rfl rfl
  refine wp_drop_wrap b1 hi1 hf1 hb1 _ ?_
  intro u2 hst2 _ _ _
  simp only [Post.bind_ok, wp_pure]
  have hd2 := closed_disk_held m1.file l1
  refine hk _ ⟨by rw [hst2.2.1]; exact hi1, fresh_of_stays (hf1.closed _) hst2, two_cases ?_ ?_⟩
  · rw [hc0, hst2.1, hd2]
    exact ⟨_, m0.other_setFile hne.symm m1.file rfl rfl, p0, v0⟩
  · rw [hc1, hst2.1, hd2]
    exact ⟨_, m1.setFile rfl m1.link m1.tentative, p1, v1⟩

/-! ## The removes -/

/-- The world `w'` after the older copy is removed: the copy at the cursor in place with the
bytes its buffer shows in `w`, the other name free. -/
structure HalfGone (s : Store) (w w' : World) : Prop where
  idle : w'.pending = []
  fresh : w'.Fresh
  cur : InPlace w'.disk s._0.partition (cur s._0) (copy s._0 (cur s._0)).blob.id
    (copiesOf w s._0 (cur s._0))
  tgt : NameGone w'.disk s._0.partition (tgt s._0)

/-- The world after both copies are removed. -/
structure AllGone (s : Store) (w' : World) : Prop where
  idle : w'.pending = []
  fresh : w'.Fresh
  gone : ∀ i, i < 2 → NameGone w'.disk s._0.partition i

/--
The remove of the older copy. Whatever it replies, and at a crash while it is in flight, every
crash state shows the entries at the cursor. After Ok the other name is free.
-/
theorem remove_tgt {s : Store} {w0 : World} (hv : Valid w0 s._0) (hc : Closed s w0 w) :
    let req := Request.remove s._0.partition (some (nameOf (tgt s._0)))
    (∀ d', crashStates (w.cutAt req) d' → durableOf s._0.partition d' = curEntries w0 s._0) ∧
    (∀ d', crashStates (w.after req) d' → durableOf s._0.partition d' = curEntries w0 s._0) ∧
    (∀ v, (w.completion req).1 = .unit (.Ok v) → HalfGone s w0 (w.after req)) := by
  intro req
  have hcl := hv.cursor
  have htl : tgt s._0 < 2 := by unfold tgt; omega
  have hne : cur s._0 ≠ tgt s._0 := by unfold tgt; omega
  have kc := hc.copies _ hcl
  have kt := hc.copies _ htl
  refine ⟨fun d' hd' => ?_, fun d' hd' => ?_, fun v hv' => ?_⟩
  · obtain ⟨choice, hd⟩ := (crashStates_cutAt hc.idle req d').mp hd'
    exact durable_kept hv (kc.interrupt_other hcl htl hne _ choice) (kt.interrupt_self choice) hd
  · rw [crashStates_after hc.idle, completion_remove] at hd'
    exact durable_kept hv (kc.completeRemove_other hcl htl hne _ _ _)
      (kt.completeRemove_self _ _).1 hd'
  · rw [completion_remove] at hv'
    refine ⟨hc.idle, hc.fresh.after _, ?_, ?_⟩
    · rw [World.after_disk, completion_remove]
      exact kc.completeRemove_other hcl htl hne _ _ _
    · rw [World.after_disk, completion_remove]
      exact (kt.completeRemove_self _ _).2 (by rw [hv'])

/--
The remove of the copy at the cursor. Whatever it replies, and at a crash while it is in
flight, every crash state shows the entries at the cursor or none. After Ok both names are
free.
-/
theorem remove_cur {s : Store} {w0 : World} (hv : Valid w0 s._0) (hh : HalfGone s w0 w) :
    let req := Request.remove s._0.partition (some (nameOf (cur s._0)))
    (∀ d', crashStates (w.cutAt req) d' →
      durableOf s._0.partition d' = curEntries w0 s._0 ∨ durableOf s._0.partition d' = noEntries) ∧
    (∀ d', crashStates (w.after req) d' →
      durableOf s._0.partition d' = curEntries w0 s._0 ∨ durableOf s._0.partition d' = noEntries) ∧
    (∀ v, (w.completion req).1 = .unit (.Ok v) → AllGone s (w.after req)) := by
  intro req
  refine ⟨fun d' hd' => ?_, fun d' hd' => ?_, fun v hv' => ?_⟩
  · obtain ⟨choice, hd⟩ := (crashStates_cutAt hh.idle req d').mp hd'
    exact durable_half hv (hh.cur.interrupt_self choice) (hh.tgt.interrupt _ _ choice) hd
  · rw [crashStates_after hh.idle, completion_remove] at hd'
    exact durable_half hv (hh.cur.completeRemove_self _ _).1 (hh.tgt.completeRemove _ _ _ _) hd'
  · rw [completion_remove] at hv'
    refine ⟨hh.idle, hh.fresh.after _, ?_⟩
    have hg := (hh.cur.completeRemove_self _ _).2 (by rw [hv'])
    have ht := hh.tgt.completeRemove s._0.partition (some (nameOf (cur s._0)))
      (World.fateOf (w.tape w.pos)) (fun j => w.tape (w.pos + 1 + j))
    rw [World.after_disk, completion_remove]
    intro i hi
    by_cases hic : i = cur s._0
    · rw [hic]
      exact hg
    · have hcl := hv.cursor
      rw [show i = tgt s._0 by unfold tgt; omega]
      exact ht

/-- The remove of the partition: with both names free every crash state shows no entry. -/
theorem remove_part {s : Store} (ha : AllGone s w) :
    let req := Request.remove s._0.partition none
    (∀ d', crashStates (w.cutAt req) d' → durableOf s._0.partition d' = noEntries) ∧
    (∀ d', crashStates (w.after req) d' → durableOf s._0.partition d' = noEntries) := by
  intro req
  have g0 := ha.gone 0 (by decide)
  have g1 := ha.gone 1 (by decide)
  refine ⟨fun d' hd' => ?_, fun d' hd' => ?_⟩
  · obtain ⟨choice, hd⟩ := (crashStates_cutAt ha.idle req d').mp hd'
    exact durable_gone (g0.interrupt _ _ choice) (g1.interrupt _ _ choice) hd
  · rw [crashStates_after ha.idle, completion_remove] at hd'
    exact durable_gone (g0.completeRemove _ _ _ _) (g1.completeRemove _ _ _ _) hd'

end Commonware.Proofs.Metadata.Real
