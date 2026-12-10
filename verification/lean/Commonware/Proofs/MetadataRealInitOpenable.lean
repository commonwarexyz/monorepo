import Commonware.Proofs.MetadataRealInitOpen

/-!
# Worlds in which `init` may be called

```text
 never created     no blob is linked, or can be linked by a crash, under the two names
                   every crash state shows two empty copies            openable_never
 after a reboot    the new run starts on a crash state d of the old run: every crash
                   state of the new world shows the bytes d shows      openable_reboot
 after a live      d shows the bytes the handle kept: short enough, and the versions
 handle            are below the next version of the handle            openable_reboot_live
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue

variable {w : World} {part : String}

/-- A world all of whose crash states show two empty copies is openable. -/
theorem openable_of_empty (hi : w.pending = []) (hf : w.Fresh) (hwf : w.disk.WellFormed)
    (h : ∀ d, crashStates w d → ∀ i, i < 2 → copyBytes d part i = #[]) :
    Openable part w where
  idle := hi
  fresh := hf
  wf := hwf
  fits d hd i hi2 := by rw [h d hd i hi2]; simp
  room d hd i hi2 := by rw [h d hd i hi2, copyOf_empty]; decide

/-- A name that no file has and no unsettled entry is for shows no bytes after a crash. -/
theorem crash_bytes_absent {d d2 : Disk} {key : BlobName}
    (h : ∀ (j : Nat) (f : File), d.files[j]? = some f →
      f.name ≠ some key ∧ f.link ≠ .unsettled key)
    (hc : d.crashed d2) : bytesAt d2 key = #[] := by
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := hc
  unfold bytesAt
  cases hfind : (d.crash cuts pick bare parts).find key with
  | none => rfl
  | some x =>
    exfalso
    obtain ⟨id, g⟩ := x
    obtain ⟨hfile, hname, -⟩ := Disk.find_some hfind
    rw [Disk.crash_getElem?] at hfile
    cases hd : d.files[id]? with
    | none => simp [hd] at hfile
    | some f =>
      simp only [hd, Option.map_some, Option.some.injEq] at hfile
      subst hfile
      obtain ⟨h1, h2⟩ := h id f hd
      rw [File.crash_name, resolve_name] at hname
      cases hl : f.link with
      | settled => rw [hl] at hname; exact h1 hname
      | unsettled n =>
        rw [hl] at hname
        simp only at hname
        split at hname
        · cases hname; exact h2 hl
        · cases hname

/-- A store that was never created is openable: no blob is linked under its two names and
no unsettled entry is for one of them. -/
theorem openable_never (hi : w.pending = []) (hf : w.Fresh) (hwf : w.disk.WellFormed)
    (h : ∀ i, i < 2 → ∀ (j : Nat) (f : File), w.disk.files[j]? = some f →
      f.name ≠ some ⟨part, nameOf i⟩ ∧ f.link ≠ .unsettled ⟨part, nameOf i⟩) :
    Openable part w :=
  openable_of_empty hi hf hwf fun d hd i hi2 =>
    crash_bytes_absent (h i hi2) ((crashStates_idle hi d).mp hd)

/-! ## After a reboot -/

/-- The shape of a file of a crash state: its entry is settled, nothing is logged, and an
unlinked object has no bytes. -/
def Settled (g : File) : Prop :=
  g.link = .settled ∧ g.log = [] ∧ g.tentative = false ∧ (g.name = none → g.durable = #[])

theorem crash_isSettled (cuts : Nat → Cut) (f : File) : Settled (f.crash cuts) := by
  unfold File.crash
  split
  · exact ⟨rfl, rfl, rfl, fun h => nomatch h⟩
  · exact ⟨rfl, rfl, rfl, fun _ => rfl⟩

/-- A file of a crash state shows the same name and bytes after a reboot and a crash. -/
theorem crashOne_settled {claimed : BlobName → Bool} {cuts : Nat → Nat → Cut}
    {pick : BlobName → Nat} {bare : BlobName → Bool} {g : File} (hg : Settled g) (i : Nat) :
    fileView (crashOne claimed cuts pick bare i { g with lease := .absent }) = fileView g := by
  obtain ⟨hl, hlog, ht, hn⟩ := hg
  cases hname : g.name with
  | none =>
    simp [crashOne, File.resolve, hl, ht, File.crash, hname, fileView, File.visible, hlog,
      applyLog, File.tombstone, hn hname]
  | some n =>
    simp [crashOne, File.resolve, hl, ht, File.crash, hname, fileView, File.visible, hlog,
      applyLog]

/-- A new run on a crash state, then a crash: the bytes under every name are those of the
crash state the run started on. -/
theorem crash_reboot_bytes (x : Disk) (c c' : Nat → Nat → Cut) (p p' : BlobName → Nat)
    (b b' : BlobName → Bool) (ps ps' : List String) :
    bytesAt ((x.crash c p b ps).reboot.crash c' p' b' ps') = bytesAt (x.crash c p b ps) := by
  apply bytesAt_congr
  rw [crash_files]
  apply List.ext_getElem?
  intro j
  simp only [List.getElem?_map, List.getElem?_mapIdx, Disk.reboot, Disk.mapFiles]
  cases hd : (x.crash c p b ps).files[j]? with
  | none => rfl
  | some g =>
    have hg : Settled g := by
      rw [Disk.crash_getElem?] at hd
      cases hx : x.files[j]? with
      | none => simp [hx] at hd
      | some f =>
        simp only [hx, Option.map_some, Option.some.injEq] at hd
        rw [← hd]
        exact crash_isSettled _ _
    simp only [Option.map_some]
    exact congrArg some (crashOne_settled hg j)

/--
A new run that starts on a crash state `d` of an old run is openable when the two copies `d`
shows are shorter than 2^64 bytes and have versions below `u64::MAX`.
-/
theorem openable_reboot {w0 : World} {d : Disk} (hwf : w0.disk.WellFormed)
    (hc : crashStates w0 d) (tape : Nat → Nat)
    (hfit : ∀ i, i < 2 → (copyBytes d part i).size < 2 ^ 64)
    (hroom : ∀ i, i < 2 → (copyOf (copyBytes d part i)).1.toNat + 1 < 2 ^ 64) :
    Openable part (reboot d tape) := by
  have hb : ∀ d2, crashStates (reboot d tape) d2 → bytesAt d2 = bytesAt d := by
    intro d2 hd2
    have h2 : d.reboot.crashed d2 := (crashStates_idle rfl d2).mp hd2
    obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := hc
    obtain ⟨c', p', b', ps', rfl⟩ := h2
    exact crash_reboot_bytes _ _ _ _ _ _ _ _ _
  exact ⟨rfl, World.fresh_reboot d tape, (hwf.crashStates hc).reboot,
    fun d2 hd2 i hi => by rw [copyBytes_eq_bytesAt, hb d2 hd2]; exact hfit i hi,
    fun d2 hd2 i hi => by rw [copyBytes_eq_bytesAt, hb d2 hd2]; exact hroom i hi⟩

/-- The versions of the copies of a valid handle are below `u64::MAX`. -/
theorem ValidAt.version_room {s : InnerS} {cb : Copies} (hv : ValidAt s cb) {i : Nat} (hi : i < 2) :
    (copy s i).version.toNat + 1 < 2 ^ 64 := by
  have hn := hv.next
  have hlt := s.state.next_version.toNat_lt
  have hw := hv.wins
  have hc2 := hv.cursor
  by_cases hz : cur s = 0
  · rw [hz] at hn hw
    simp only [ite_true] at hw
    have hle := UInt64.le_iff_toNat_le.mp hw
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;> omega
  · have h1 : cur s = 1 := by omega
    rw [h1] at hn hw
    simp only [Nat.succ_ne_zero, ite_false] at hw
    have hlt' := UInt64.lt_iff_toNat_lt.mp hw
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;> omega

/--
A new run that starts on a crash state of a world in which a store handle was live is
openable for the partition of that store. The crash state shows the bytes the handle kept.
-/
theorem openable_reboot_live {s : Store} {w0 : World} (hl : LiveIdle s w0)
    (hwf : w0.disk.WellFormed) {d : Disk} (hc : crashStates w0 d) (tape : Nat → Nat) :
    Openable s._0.partition (reboot d tape) := by
  have hbytes : ∀ i, i < 2 → copyBytes d s._0.partition i = copiesOf w0 s._0 i := by
    intro i hi
    obtain ⟨f, hN, hp, hv, -⟩ := hl.named i hi
    rw [hN.crashed_pinned hp ((crashStates_idle hl.idle d).mp hc), hv]
  have hv := hl.valid
  refine openable_reboot hwf hc tape (fun i hi => ?_) (fun i hi => ?_)
  · rw [hbytes i hi]; exact Nat.lt_trans (hv.size i hi) (by decide)
  · rw [hbytes i hi, hv.ver i hi]; exact hv.version_room hi

end Commonware.Proofs.Metadata.Real
