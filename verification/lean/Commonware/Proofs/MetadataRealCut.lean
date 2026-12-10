import Commonware.Proofs.MetadataRealStoreOpen
import Commonware.Proofs.MetadataRealSafeAlways

/-!
# Resets cut short, across reboots

`init` resets a copy that fails validation: `resize(0)`, then `sync` (storage.rs,
`normalize`). A crash can stop the reset at any length, and the next run can stop it again.
`CutC part d d'` says that disk `d'` shows the copies of `d` after such resets:

```text
 copy j of d              copy j of d'
 passes validation        the same bytes
 fails validation         the same bytes, or a prefix of them of any length
```

Every crash state of every world `init` passes through is a cut of a crash state of the world
before (`init_cut_v`), and a cut of a cut is a cut. The copies of a live idle handle pass
validation, so a cut keeps them (`LiveIdle.cut_copy`). Part way through a commit only the
target copy can fail validation. A prefix of a torn image of the commit in its place reopens
as this table says (`crashOf_cut_or`):

```text
 target copy of the cut        a reopen loads                  why
 fails the checksum            the copy at the cursor          it counts as version 0
 the old copy                  the copy at the cursor          its version is lower
 the new copy                  the staged entries              the next version
 verifies, decodes, loses      the copy at the cursor          pick_of_not_takes
 verifies, otherwise           no claim: CutTornAt             a checksum collision
```

A cut can reach the new copy: a shrinking commit writes the new copy over the old one, then
shrinks the blob. A crash between the two can leave the new copy followed by the tail of the
old one. When that image fails the checksum, `init` resets it, and a reset stopped at the
length of the new copy leaves the new copy (`shrink_reset_moves`). A reset stopped inside the
new copy leaves a prefix of it, which verifies only when its last four bytes are the CRC-32C
of the bytes before them (`CutTornAt` covers that case, and `cut_inside_new_run` runs one).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

variable {part : String} {w0 w : World} {i j : Nat} {b bj : Blob} {bytes bytesj : Bytes}

/-! ## Cuts -/

/-- Disk `d'` shows the copies of the store in partition `part` on `d` after resets of the
copies that fail validation, each possibly stopped by a crash at any length. -/
def CutC (part : String) (d d' : Disk) : Prop :=
  ∀ j, j < 2 → copyBytes d' part j = copyBytes d part j ∨
    (image (copyBytes d part j) = .invalid ∧ ∃ m, m ≤ (copyBytes d part j).size ∧
      copyBytes d' part j = (copyBytes d part j).extract 0 m)

theorem CutC.refl (part : String) (d : Disk) : CutC part d d := fun _ _ => .inl rfl

theorem CutC.trans {d1 d2 d3 : Disk} (h1 : CutC part d1 d2) (h2 : CutC part d2 d3) :
    CutC part d1 d3 := by
  intro j hj
  rcases h1 j hj with e1 | ⟨hi1, m1, hm1, e1⟩ <;> rcases h2 j hj with e2 | ⟨hi2, m2, hm2, e2⟩
  · exact .inl (e2.trans e1)
  · rw [e1] at hi2 hm2 e2
    exact .inr ⟨hi2, m2, hm2, e2⟩
  · exact .inr ⟨hi1, m1, hm1, e2.trans e1⟩
  · refine .inr ⟨hi1, min m1 m2, Nat.le_trans (Nat.min_le_left _ _) hm1, ?_⟩
    rw [e2, e1, Array.extract_extract]
    simp [Nat.min_comm]

/-- A disk with the bytes of `d` is a cut of `d`. -/
theorem CutC.of_bytes {d d' : Disk} (he : bytesAt d' = bytesAt d) : CutC part d d' :=
  fun _ _ => .inl (by rw [copyBytes_eq_bytesAt, copyBytes_eq_bytesAt, he])

/-- A disk with the two copies of a disk that reopens reopens. -/
theorem opens_of_two {d d' : Disk} (h : Opens part d)
    (hc : ∀ i, i < 2 → copyBytes d' part i = copyBytes d part i) : Opens part d' :=
  ⟨by rw [hc 0 (by decide), hc 1 (by decide)]; exact h.1,
    h.2.of_le fun i hi => ⟨by rw [hc i hi], Nat.le_of_eq (by rw [hc i hi])⟩⟩

/-- Disks with the same two copies load the same entries. -/
theorem durableOf_of_two {d d' : Disk}
    (hc : ∀ i, i < 2 → copyBytes d' part i = copyBytes d part i) :
    durableOf part d' = durableOf part d := by
  unfold durableOf
  rw [hc 0 (by decide), hc 1 (by decide)]

/-! ## The cuts `init` leaves -/

/-- Disk `d'` is a cut of a crash state of `w0`. -/
def CutOf (part : String) (w0 : World) (d' : Disk) : Prop :=
  ∃ d, crashStates w0 d ∧ CutC part d d'

/-- A crash that stops the reset of copy `i`, which fails validation, leaves a cut of a crash
state of `w0`. -/
theorem cutOf_cut_resize (hr : Ready w) (hO : Old bytesAt w0 w)
    (hi : Held w.disk part i b bytes) (hj : Held w.disk part j bj bytesj) (hi2 : i < 2)
    (hj2 : j < 2) (hij : i ≠ j) (himg : image bytes = .invalid) :
    CrashSafe (CutOf part w0) (w.cutAt (.resize b.id 0)) := by
  intro d' hd'
  rcases cut_resize_cases hr hi hj hi2 hj2 hij hd' with hd | ⟨m, hm, hci, hcj⟩
  · obtain ⟨d0, hd0, he⟩ := hO d' hd
    exact ⟨d0, hd0, CutC.of_bytes he⟩
  · obtain ⟨d1, hd1⟩ := crashed_exists w.disk
    obtain ⟨d0, hd0, he⟩ := hO d1 ((crashStates_idle hr.idle _).mpr hd1)
    have hi0 : copyBytes d0 part i = bytes := by
      rw [copyBytes_eq_bytesAt, ← he]; exact hi.crashed hd1
    have hj0 : copyBytes d0 part j = bytesj := by
      rw [copyBytes_eq_bytesAt, ← he]; exact hj.crashed hd1
    refine ⟨d0, hd0, fun k hk => ?_⟩
    rcases (by omega : k = i ∨ k = j) with rfl | rfl
    · exact .inr ⟨by rw [hi0]; exact himg, m, by rw [hi0]; exact hm, by rw [hci, hi0]⟩
    · exact .inl (by rw [hcj, hj0])

/-- `CutOf` meets `InitSteps`: reads, closes, syncs and buffer calls add no crash state, an
open shows bytes of a crash state before, and a stopped reset is a cut. -/
theorem InitSteps.cut : InitSteps (SafeAt (CutOf part w0)) part w0 :=
  InitSteps.safeAt (fun _ _ hO d' hd' =>
      let ⟨d0, hd0, he⟩ := hO d' hd'
      ⟨d0, hd0, CutC.of_bytes he⟩)
    fun _ _ _ _ _ _ _ hr hO hi hj hi2 hj2 hij himg =>
      cutOf_cut_resize hr hO hi hj hi2 hj2 hij himg

/--
Every crash state of every world `init` passes through is a cut of a crash state of the world
before: `init` writes nothing but the resets of the copies that fail validation.

Premises: `Openable` for the partition of `cfg` (an idle, fresh, well formed world whose
copies are short enough to read).
- Ok, Err: as `initPostSafe`.
- panic: none.
- crash: in every world the run passes through, every crash state is a cut (`CutOf`).
- divergence: none.
-/
theorem init_cut_v (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : Openable cfg.partition w) :
    wpv (SafeAt (CutOf cfg.partition w))
      (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) (initPostSafe cfg w) w :=
  init_v ctx cfg w ho InitSteps.cut
    ⟨Tame.of_pending_nil ho.wf ho.idle, fun d hd => ⟨d, hd, CutC.refl _ _⟩⟩

/-! ## The cuts of an idle store and of a commit -/

/-- A cut keeps the copies of a crash state of a live idle handle: both load. -/
theorem LiveIdle.cut_copy {s : Store} (hl : LiveIdle s w) {d d' : Disk} (hd : crashStates w d)
    (hc : CutC s._0.partition d d') {j : Nat} (hj : j < 2) :
    copyBytes d' s._0.partition j = copyBytes d s._0.partition j := by
  rcases hc j hj with e | ⟨himg, -⟩
  · exact e
  · obtain ⟨v, raw, hv⟩ := hl.valid.loads j hj
    rw [hl.copyBytes_crash hd hj, hv] at himg
    cases himg

/-- Disk `d` shows on the target blob of the next commit of `s` a prefix of a torn image of
that commit, read from the copies `cb`. The prefix passes the checksum test and is neither the
old copy nor the new one, the other blob shows the copy at the cursor, and the prefix decides
the reopen (`TakesReopen`). A whole torn image is such a prefix. -/
def CutTornAt (s : InnerS) (cb : Copies) (d : Disk) : Prop :=
  (∃ t, crashContents (cb (tgt s)) (commitLog (cb (tgt s)) (newBytes s)) t ∧
    ∃ m, m ≤ t.size ∧ copyBytes d s.partition (tgt s) = t.extract 0 m) ∧
  Verifies (copyBytes d s.partition (tgt s)) ∧
  copyBytes d s.partition (tgt s) ≠ cb (tgt s) ∧ copyBytes d s.partition (tgt s) ≠ newBytes s ∧
  copyBytes d s.partition (1 - tgt s) = cb (1 - tgt s) ∧
  TakesReopen (tgt s) (copyBytes d s.partition (tgt s)) (copyBytes d s.partition (1 - tgt s))

/-- Disk `d` shows a prefix of a torn image of the next commit of `x` from world `w` whose
CRC-32C verifies and that decides the reopen (`CutTornAt`, read from the bytes the buffers of
the copies show in `w`). -/
noncomputable abbrev tornCutAt (x : Store) (w : World) (d : Disk) : Prop :=
  CutTornAt x._0 (copiesOf w x._0) d

/--
Every cut of a crash state part way through a commit reopens to the entries of the copy at
the cursor or to the staged entries, or shows a prefix of a torn image of the commit whose
CRC-32C verifies and that decides the reopen. The table of the module doc, case by case.
-/
theorem crashOf_cut_or {s : Store} {v : World} (hl : LiveIdle s w)
    (h : CrashOf s w v (Allowed w s._0)) (hr : 0 < (absOf s).headroom) (hs : Small s._0)
    {d d' : Disk} (hd : crashStates v d) (hcut : CutC s._0.partition d d') :
    (Opens s._0.partition d' ∧ durableOf s._0.partition d' = curEntries w s._0) ∨
      (Opens s._0.partition d' ∧ durableOf s._0.partition d' = stagedOf s._0) ∨
      tornCutAt s w d' := by
  obtain ⟨l, ha, hc⟩ := h d hd
  have hm := hl.mid ha
  have hv := hl.valid
  obtain ⟨f, hN, hp, hb⟩ := hm.kept
  obtain ⟨ft, hNt, hin⟩ := hm.torn
  obtain ⟨c, hcc, hbt⟩ := hNt.crashed hc
  have hcon := hin c hcc

  -- The copy at the cursor loads, so the cut keeps it. The target copy of the cut is a prefix
  -- of the torn image `c`.
  have hkd' : copyBytes d' s._0.partition (cur s._0) = copiesOf w s._0 (cur s._0) := by
    have hkd : copyBytes d s._0.partition (cur s._0) = copiesOf w s._0 (cur s._0) := by
      rw [hN.crashed_pinned hp hc, hb]
    rcases hcut _ hv.cursor with e | ⟨himg, -⟩
    · rw [e, hkd]
    · obtain ⟨x, raw, hx⟩ := hv.loads _ hv.cursor
      rw [hkd, hx] at himg
      cases himg
  obtain ⟨m, hm', htd'⟩ : ∃ m, m ≤ c.size ∧
      copyBytes d' s._0.partition (tgt s._0) = c.extract 0 m := by
    rcases hcut _ (tgt_lt_two _) with e | ⟨-, m, hm', e⟩
    · exact ⟨c.size, Nat.le_refl _, by rw [e, hbt]; simp⟩
    · rw [hbt] at hm' e
      exact ⟨m, hm', e⟩
  have hother : copyBytes d' s._0.partition (1 - tgt s._0) = copiesOf w s._0 (cur s._0) := by
    rw [hv.other_eq_cur, hkd']

  -- A cut reopens when its target copy does not corrupt and has a version below u64::MAX.
  have hPsz : (copyBytes d' s._0.partition (tgt s._0)).size < 2 ^ 63 := by
    have h1 := commitLog_size_le hcon
    have h2 : (oldBytes w s._0).size < 2 ^ 63 := hv.size _ (tgt_lt_two _)
    have h3 : (newBytes s._0).size < 2 ^ 63 := by
      rw [newBytes_size]
      unfold Small at hs
      omega
    rw [htd', Array.size_extract]
    omega
  have hnext := s._0.state.next_version.toNat_lt
  have hcurv := hv.version_lt_next hv.cursor
  have hopen : image (copyBytes d' s._0.partition (tgt s._0)) ≠ .corrupt →
      (copyOf (copyBytes d' s._0.partition (tgt s._0))).1.toNat + 1 < 2 ^ 64 →
      Opens s._0.partition d' := by
    intro hnc hver
    refine ⟨?_, fun i hi => ?_⟩
    · have hk : Loads (copyBytes d' s._0.partition (cur s._0)) := by
        rw [hkd']
        exact hv.loads _ hv.cursor
      rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h0, h1⟩
      · rw [h0] at hk
        rw [h1] at hnc
        exact reopenOf_ne_corrupt (.inl ⟨hk, hnc⟩)
      · rw [h0] at hk
        rw [h1] at hnc
        exact reopenOf_ne_corrupt (.inr ⟨hk, hnc⟩)
    · have hct : i = cur s._0 ∨ i = tgt s._0 := by
        rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h0, h1⟩ <;> omega
      rcases hct with rfl | rfl
      · rw [hkd', hv.ver _ hi]
        exact ⟨hv.size _ hi, by omega⟩
      · exact ⟨hPsz, hver⟩

  -- The cases of the table.
  by_cases hver : Verifies (copyBytes d' s._0.partition (tgt s._0))
  · by_cases ho : copyBytes d' s._0.partition (tgt s._0) = oldBytes w s._0
    · refine .inl ⟨hopen (by rw [ho]; exact (hv.loads _ (tgt_lt_two _)).ne_corrupt) ?_, ?_⟩
      · rw [ho, oldBytes, hv.ver _ (tgt_lt_two _)]
        have := hv.version_lt_next (tgt_lt_two s._0)
        omega
      · unfold durableOf curEntries
        rw [hv.pick_old hkd' ho]
        rfl
    · by_cases hn : copyBytes d' s._0.partition (tgt s._0) = newBytes s._0
      · refine .inr (.inl ⟨hopen ?_ ?_, ?_⟩)
        · rw [hn]
          exact (show Loads (encCopy _ _) from ⟨_, _, image_encCopy _ _⟩).ne_corrupt
        · rw [hn, hv.copyOf_new]
          show s._0.state.next_version.toNat + 1 < 2 ^ 64
          simp only [absOf] at hr
          omega
        · unfold durableOf
          rw [hv.pick_new hkd' hn]
          rfl
      · by_cases hw : TakesReopen (tgt s._0) (copyBytes d' s._0.partition (tgt s._0))
            (copyBytes d' s._0.partition (1 - tgt s._0))
        · exact .inr (.inr ⟨⟨c, hcon, m, hm', htd'⟩, hver, ho, hn,
            by rw [hother, hv.other_eq_cur], hw⟩)
        · obtain ⟨hpick, hnc, hle⟩ := pick_of_not_takes (tgt_lt_two _) hw
          refine .inl ⟨hopen hnc ?_, ?_⟩
          · rw [hother, hv.ver _ hv.cursor] at hle
            have := UInt64.le_iff_toNat_le.mp hle
            omega
          · unfold durableOf curEntries
            rw [hpick, hother]
            rfl
  · refine .inl ⟨hopen (image_ne_corrupt hver) ?_, ?_⟩
    · rw [copyOf_torn hver]
      show (0 : U64).toNat + 1 < 2 ^ 64
      decide
    · unfold durableOf curEntries
      rw [hv.pick_zero hkd' (copyOf_torn hver)]
      rfl

/-- Every cut of crash state `d` reopens to the entries of the copy at the cursor or to the
staged entries of `s`, or shows a prefix of a torn image of the next commit of `s` from world
`w` that decides the reopen. -/
def CutSafe (s : Store) (w : World) (d : Disk) : Prop :=
  ∀ d', CutC s._0.partition d d' →
    (Opens s._0.partition d' ∧ durableOf s._0.partition d' = curEntries w s._0) ∨
    (Opens s._0.partition d' ∧ durableOf s._0.partition d' = stagedOf s._0) ∨ tornCutAt s w d'

/--
`Metadata::sync` from an idle handle: every cut of every crash state of every world it passes
through reopens to the entries of the copy at the cursor or to the staged entries, or shows a
prefix of a torn image of this commit whose CRC-32C verifies and that decides the reopen.

Premises: a live idle handle, room for one more version, at most 240 entries (`Small`, a limit
of the proofs), a tame start world.
- crash: in every world the run passes through, also when it never returns, every cut of every
  crash state is as above (`CutSafe`). Ok, Err, panic and divergence: no claim here
  (`sync_safe_v` states them).
-/
theorem sync_cut_always
    (s : Store) (w : World) (hl : LiveIdle s w)
    (hr : 0 < (absOf s).headroom) (hs : Small s._0) (ht : Tame w) :
    (Metadata.sync.closure_0 s).Always (SafeAt (CutSafe s w)) w :=
  (sync_idle_v (J := CutSafe s w) s w hl hr hs (syncEnds_u hl) ht fun _ _ h _ hd _ hc =>
    crashOf_cut_or hl h hr hs hd hc).always

end Commonware.Proofs.Metadata.Real
