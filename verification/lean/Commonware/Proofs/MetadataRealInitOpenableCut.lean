import Commonware.Proofs.MetadataRealInitOpenable
import Commonware.Proofs.MetadataRealCrashSteps
import Commonware.Proofs.MetadataRealCollision

/-!
# `init` after a commit that was cut

```text
 world v     part way through the commit of a handle that was live in w: every crash state
             is a crash of the disk of w with an allowed log on the target blob

 copy at the cursor   shows the bytes the handle kept
 target copy          shows a torn image of the commit: old bytes, new bytes, bytes that
                      fail the checksum test, or a colliding torn image (CollisionOn),
                      never longer than both
```

So such a world is openable when it is at rest (`openable_cut_or`: a second `init` in the
same run after a failed commit), and so is a new run on one of its crash states
(`openable_reboot_cut_or`), unless a crash state shows a colliding torn image whose version
is `u64::MAX`. Both need room for the version the commit was writing.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue

/-- A torn image of a commit is no longer than the longer of the old and the new copy. -/
theorem commitLog_size_le {old new c : Bytes} (h : crashContents old (commitLog old new) c) :
    c.size ≤ max old.size new.size := by
  obtain ⟨cuts, rfl⟩ := h
  unfold commitLog
  have hw := writeMasked_size_le old 0 new (cuts 0).keep (cuts 0).tail
  split
  · simp only [crashLog_cons, crashLog_nil, Mutation.crash, size_applyResize]
    split
    · omega
    · have := (resizeReach_bounds (writeMasked old 0 new (cuts 0).keep (cuts 0).tail).size
        new.size (cuts (0 + 1)).tail).2
      omega
  · simp only [crashLog_cons, crashLog_nil, Mutation.crash]
    omega

variable {s : Store} {w v : World}

/--
Part way through a commit every crash state shows two copies that are shorter than 2^63
bytes. Each has a version below `u64::MAX`, or the crash state shows a colliding torn image
of the commit (`CollisionOn`), given room for the version the commit writes. No premise about
the checksum.
-/
theorem crashOf_bytes_or (hl : LiveIdle s w) (h : CrashOf s w v (Allowed w s._0))
    (hroom : s._0.state.next_version.toNat + 1 < 2 ^ 64)
    (hnew : (newBytes s._0).size < 2 ^ 63) {d : Disk} (hd : crashStates v d) {i : Nat}
    (hi : i < 2) :
    (copyBytes d s._0.partition i).size < 2 ^ 63 ∧
      ((copyOf (copyBytes d s._0.partition i)).1.toNat + 1 < 2 ^ 64 ∨ CollisionOn w s._0 d) := by
  obtain ⟨l, ha, hc⟩ := h d hd
  have hm := hl.mid ha
  have hv := hl.valid
  have hct : i = cur s._0 ∨ i = tgt s._0 := by
    rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h0, h1⟩ <;> omega
  rcases hct with rfl | rfl
  · obtain ⟨f, hN, hp, hb⟩ := hm.kept
    rw [hN.crashed_pinned hp hc, hb]
    exact ⟨hv.size _ hi, .inl (by rw [hv.ver _ hi]; exact hv.version_room hi)⟩
  · obtain ⟨f, hN, hin⟩ := hm.torn
    obtain ⟨c, hcc, hb⟩ := hN.crashed hc
    have hc' := hin c hcc
    have hold : (oldBytes w s._0).size < 2 ^ 63 := by
      exact hv.size _ hi
    have hsz := commitLog_size_le hc'
    refine ⟨by rw [hb]; omega, ?_⟩
    by_cases hver : Verifies c
    · by_cases ho : c = oldBytes w s._0
      · subst ho
        rw [hb, oldBytes]
        exact .inl (by rw [hv.ver _ hi]; exact hv.version_room hi)
      · by_cases hn : c = newBytes s._0
        · subst hn
          rw [hb]
          exact .inl (by rw [hv.copyOf_new]; exact hroom)
        · by_cases hw : TakesReopen (tgt s._0) (copyBytes d s._0.partition (tgt s._0))
              (copyBytes d s._0.partition (1 - tgt s._0))
          · exact .inr (hm.collisionOn_of hv hc (by rw [hb]; exact ⟨hc', hver, ho, hn⟩) hw)
          · obtain ⟨-, -, hle⟩ := pick_of_not_takes (tgt_lt_two _) hw
            obtain ⟨f, hK, hp, hk⟩ := hm.kept
            rw [hv.other_eq_cur, hK.crashed_pinned hp hc, hk, hv.ver _ hv.cursor] at hle
            have := hv.version_room hv.cursor
            have := UInt64.le_iff_toNat_le.mp hle
            exact .inl (by omega)
    · rw [hb, copyOf_torn hver]
      exact .inl (by decide)

/--
A world at rest part way through a commit is openable, or one of its crash states shows a
colliding torn image of the commit. This covers a second `init` in the same run after the
commit failed and the handle was dropped. No premise about the checksum.
-/
theorem openable_cut_or (hl : LiveIdle s w) (h : CrashOf s w v (Allowed w s._0))
    (hroom : s._0.state.next_version.toNat + 1 < 2 ^ 64)
    (hnew : (newBytes s._0).size < 2 ^ 63) (hi : v.pending = []) (hf : v.Fresh)
    (hwf : v.disk.WellFormed) :
    Openable s._0.partition v ∨ ∃ d, crashStates v d ∧ CollisionOn w s._0 d := by
  by_cases hx : ∃ d, crashStates v d ∧ CollisionOn w s._0 d
  · exact .inr hx
  · have hn : ∀ d, crashStates v d → ¬CollisionOn w s._0 d := fun d hd hc => hx ⟨d, hd, hc⟩
    exact .inl
      { idle := hi
        fresh := hf
        wf := hwf
        fits := fun _ hd _ hi2 =>
          Nat.lt_trans (crashOf_bytes_or hl h hroom hnew hd hi2).1 (by decide)
        room := fun _ hd _ hi2 =>
          (crashOf_bytes_or hl h hroom hnew hd hi2).2.resolve_right (hn _ hd) }

/-- A new run on a crash state of a world part way through a commit is openable, or that
crash state shows a colliding torn image of the commit. No premise about the checksum. -/
theorem openable_reboot_cut_or (hl : LiveIdle s w) (h : CrashOf s w v (Allowed w s._0))
    (hroom : s._0.state.next_version.toNat + 1 < 2 ^ 64)
    (hnew : (newBytes s._0).size < 2 ^ 63) (hwf : v.disk.WellFormed) {d : Disk}
    (hd : crashStates v d) (tape : Nat → Nat) :
    Openable s._0.partition (reboot d tape) ∨ CollisionOn w s._0 d := by
  by_cases hx : CollisionOn w s._0 d
  · exact .inr hx
  · exact .inl (openable_reboot hwf hd tape
      (fun _ hi2 => Nat.lt_trans (crashOf_bytes_or hl h hroom hnew hd hi2).1 (by decide))
      (fun _ hi2 => (crashOf_bytes_or hl h hroom hnew hd hi2).2.resolve_right hx))

end Commonware.Proofs.Metadata.Real
