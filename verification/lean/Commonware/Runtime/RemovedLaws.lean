import Commonware.Runtime.FrameLaws
import Commonware.Runtime.StorageLaws
import Commonware.Runtime.Visited

/-!
# Nothing written to a removed blob becomes durable

Contract of `Storage::remove`, Write-after-remove: "A handle opened before the removal still
takes mutations." and "Nothing written to a removed blob can become durable."

A remove that returned Ok leaves the object behind each removed name with no name and a
settled directory entry, so no crash links it again. No later request gives it a name or an
unsettled entry, and a crash turns such an object into the empty `File.tombstone`. Writes,
resizes and syncs through the old handles change the object's bytes and log only.

```text
 step                                   object i                law
 Ok remove of its name                  no name, entry settled  complete_remove_ok_gone
 Ok remove of its partition             no name, entry settled  complete_remove_partition_ok_gone
 any completion, any interruption       stays so                Disk.complete_keeps_gone
                                                                Disk.interrupt_keeps_gone
 crash, any requests in flight          File.tombstone          Disk.crashStates_gone
 every world a computation visits       every crash state too   M.always_gone
```
-/

namespace Commonware.Runtime

open Commonware

/-! ## The remove -/

/--
An Ok remove of a name leaves the object linked under it with no name and a settled entry,
and with the bytes it had. Pure: no outcomes.
-/
theorem complete_remove_ok_gone {d d' : Disk} {p : String} {nm : Bytes} {mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat}
    (h : d.complete (.remove p (some nm)) mark fate inflight choice = (.unit (.Ok ()), d', used))
    {id : Nat} {f : File} (hf : d.files[id]? = some f) (hn : f.name = some ⟨p, nm⟩) :
    ∃ g, d'.files[id]? = some g ∧ g.name = none ∧ g.link = .settled ∧
      g.visible = f.visible := by
  obtain ⟨-, -, -, rfl⟩ := complete_remove_ok_eq h
  refine ⟨f.remove (removeTarget p (some nm)), ?_, ?_⟩
  · rw [Disk.storage_addPart_files]
    simp [Disk.mapFiles, hf]
  · simp [File.remove, hn, removeTarget, File.visible]

/--
An Ok remove of a partition leaves every object linked in it with no name and a settled
entry, and with the bytes it had. Pure: no outcomes.
-/
theorem complete_remove_partition_ok_gone {d d' : Disk} {p : String} {mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat}
    (h : d.complete (.remove p none) mark fate inflight choice = (.unit (.Ok ()), d', used))
    {id : Nat} {f : File} {n : BlobName} (hf : d.files[id]? = some f) (hn : f.name = some n)
    (hp : n.partition = p) :
    ∃ g, d'.files[id]? = some g ∧ g.name = none ∧ g.link = .settled ∧
      g.visible = f.visible := by
  obtain ⟨-, -, -, rfl⟩ := complete_remove_partition_ok_eq h
  refine ⟨f.remove (removeTarget p none), ?_, ?_⟩
  · simp [Disk.dropPart, Disk.mapFiles, hf]
  · simp [File.remove, hn, removeTarget, hp, File.visible]

/-! ## Later requests and crashes -/

/--
Every interruption keeps an object with no name and a settled entry so, as every completion
does (`Disk.complete_keeps_gone`). Pure: no outcomes.
-/
theorem Disk.interrupt_keeps_gone {d : Disk} {i : Nat} {f : File} (hf : d.files[i]? = some f)
    (hn : f.name = none) (hl : f.link = .settled) (req : Request) (choice : Nat → Nat) :
    ∃ g, (d.interrupt req choice).files[i]? = some g ∧ g.name = none ∧ g.link = .settled := by
  obtain ⟨g, hg, hs⟩ := (d.interrupt_evolves req choice 0 []).forward hf
  refine ⟨g, hg, ?_, ?_⟩
  · rcases hs.name with h | ⟨h, -⟩
    · rw [h, hn]
    · exact h
  · rcases hs.link with h | h | ⟨n, h1, -⟩
    · rw [h, hl]
    · exact h
    · rw [hn] at h1
      cases h1

/-- Interrupting a list of requests keeps such an object so. Pure: no outcomes. -/
theorem Disk.interruptAll_keeps_gone (reqs : List Request) (choices : Nat → Nat → Nat)
    {d : Disk} {i : Nat} {f : File} (hf : d.files[i]? = some f) (hn : f.name = none)
    (hl : f.link = .settled) :
    ∃ g, (Disk.interruptAll reqs choices d).files[i]? = some g ∧ g.name = none ∧
      g.link = .settled := by
  induction reqs generalizing d f choices with
  | nil => exact ⟨f, hf, hn, hl⟩
  | cons r rest ih =>
    obtain ⟨g, hg, hgn, hgl⟩ := Disk.interrupt_keeps_gone hf hn hl r (choices 0)
    exact ih (fun k => choices (k + 1)) hg hgn hgl

/-- A crash turns an object with no name and a settled entry into the empty tombstone. -/
theorem Disk.crash_gone {d : Disk} {i : Nat} {f : File} (hf : d.files[i]? = some f)
    (hn : f.name = none) (hl : f.link = .settled) (cuts : Nat → Nat → Cut)
    (pick : BlobName → Nat) (bare : BlobName → Bool) (parts : List String) :
    (d.crash cuts pick bare parts).files[i]? = some File.tombstone := by
  rw [Disk.crash_getElem?_crashFile, hf]
  simp [Disk.crashFile, Disk.crashName, hl, hn]

/--
Every crash state, with any requests in flight, holds an object with no name and a settled
entry as the empty tombstone: no name, no version, no bytes. Pure: no outcomes.
-/
theorem Disk.crashStates_gone {d : Disk} {i : Nat} {f : File} (hf : d.files[i]? = some f)
    (hn : f.name = none) (hl : f.link = .settled) {inflight : List (Request × Nat)} {d' : Disk}
    (h : d.crashStates inflight d') : d'.files[i]? = some File.tombstone := by
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := h
  obtain ⟨g, hg, hgn, hgl⟩ := Disk.interruptAll_keeps_gone order choices hf hn hl
  exact Disk.crash_gone hg hgn hgl cuts pick bare parts

/-! ## Every world a run passes through -/

/-- Completing a pending request keeps object `i` with no name and a settled entry. -/
theorem World.completeAt_keeps_gone {w : World} {i : Nat}
    (h : ∃ f, w.disk.files[i]? = some f ∧ f.name = none ∧ f.link = .settled) (j : Nat)
    (fate : Option Nat) :
    ∃ f, (w.completeAt j fate).disk.files[i]? = some f ∧ f.name = none ∧
      f.link = .settled := by
  cases hp : w.pending[j]? with
  | none =>
    have hw : w.completeAt j fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some q =>
    obtain ⟨hd, -⟩ := World.completeAt_disk w j fate q hp
    obtain ⟨f, hf, hn, hl⟩ := h
    rw [hd]
    exact Disk.complete_keeps_gone hf hn hl _ _ _ _ _

/-- A world with the same disk keeps object `i` so. -/
private theorem gone_congr {i : Nat} (w w' : World) (hd : w'.disk = w.disk)
    (_hp : w'.pending = w.pending)
    (h : ∃ f, w.disk.files[i]? = some f ∧ f.name = none ∧ f.link = .settled) :
    ∃ f, w'.disk.files[i]? = some f ∧ f.name = none ∧ f.link = .settled := by
  rw [hd]
  exact h

/-- Every effect that returns, an issue included, keeps object `i` so. -/
theorem World.exec_next_keeps_gone {w w' : World} {e : Eff} {x : e.Resp} {i : Nat}
    (hx : w.exec e = .next x w')
    (h : ∃ f, w.disk.files[i]? = some f ∧ f.name = none ∧ f.link = .settled) :
    ∃ f, w'.disk.files[i]? = some f ∧ f.name = none ∧ f.link = .settled := by
  have hstep := fun (w : World) j fate h => World.completeAt_keeps_gone (w := w) (i := i) h j fate
  rcases eff_issue_or e with ⟨r, rfl⟩ | he
  · cases hi : r.instant
    · obtain ⟨-, hd, -⟩ := exec_issue_inv hx hi
      rw [hd]
      exact background_preserves _ gone_congr hstep _ _ w h
    · obtain ⟨-, rfl⟩ := exec_issue_instant_inv hx hi
      exact hstep (w.issuedAt r) _ _ (background_preserves _ gone_congr hstep _ _ w h)
  · exact exec_preserves_next _ gone_congr hstep he hx h

/-- A process that dies at an effect leaves object `i` so in the world at the cut. -/
theorem World.exec_crash_keeps_gone {w w' : World} {e : Eff} {i : Nat}
    (hx : w.exec e = .crash w')
    (h : ∃ f, w.disk.files[i]? = some f ∧ f.name = none ∧ f.link = .settled) :
    ∃ f, w'.disk.files[i]? = some f ∧ f.name = none ∧ f.link = .settled := by
  have hstep := fun (w : World) j fate h => World.completeAt_keeps_gone (w := w) (i := i) h j fate
  rcases eff_issue_or e with ⟨r, rfl⟩ | he
  · exact absurd hx (exec_issue_ne_crash w w' r)
  · exact exec_preserves_crash _ gone_congr hstep he hx h

/-! ## A reply the paragraph allows -/

/--
An empty SYNC write on a removed blob may reply `blobMissing`, at an offset a blob can have.
Storage::remove: "[Blob::write_at] with [WriteOptions::SYNC] either succeed[s] or return[s]
[Error::BlobMissing]", an empty write too. It changes nothing. Premises: a handle of a removed
blob, a physical start of at most `fileMax` (past it the reply is `offsetOverflow`,
`Disk.empty_write_far_offsetOverflow`). Pure: no outcomes.
-/
theorem empty_sync_write_removed_blobMissing {d : Disk} {id off : Nat} {f : File}
    (hget : d.handle? id = some f) (hrem : f.name = none) (hr : off + dataOffset ≤ fileMax) :
    d.completeWrite id off #[] true none (fun _ => 1) = (.unit (.Err .blobMissing), d, 1) := by
  have h : ¬fileMax < off + dataOffset := by omega
  simp [Disk.completeWrite, hget, hrem, h]

end Commonware.Runtime

namespace Commonware

open Commonware.Runtime

/-- Every world a run passes through keeps object `i` with no name and a settled entry. -/
theorem Prog.visits_keeps_gone {α : Type} {p : Prog α} {w w₂ : World} {i : Nat}
    (h : ∃ f, w.disk.files[i]? = some f ∧ f.name = none ∧ f.link = .settled)
    (hv : p.Visits w w₂) :
    ∃ f, w₂.disk.files[i]? = some f ∧ f.name = none ∧ f.link = .settled := by
  induction hv with
  | here => exact h
  | next hx _ ih => exact ih (World.exec_next_keeps_gone hx h)
  | crash hx => exact World.exec_crash_keeps_gone hx h
  | mark _ ih => exact ih h

end Commonware

namespace M

open Commonware Commonware.Runtime

/--
Nothing written to a removed blob becomes durable. Let object `i` of the world's disk have no
name and a settled directory entry, as an Ok remove of its name or partition leaves it
(`complete_remove_ok_gone`, `complete_remove_partition_ok_gone`). Then in every world that a
run of any computation passes through, with every fuel, every background completion, fate and
oracle answer, every crash state holds object `i` as `File.tombstone`: no name, no version,
no bytes. Writes with or without SYNC, resizes and syncs through its handles included.

Premises: object `i` exists, has no name and a settled entry in the start world. Outcomes: the
statement is about every visited world, so it covers an Ok or Err return, a panic, a crash at
any cut and a run that diverges.
-/
theorem always_gone {α : Type} (m : M α) {w : World} {i : Nat} {f : File}
    (hf : w.disk.files[i]? = some f) (hn : f.name = none) (hl : f.link = .settled) :
    m.Always (fun w' => ∀ d, crashStates w' d → d.files[i]? = some File.tombstone) w := by
  intro w' ⟨_, hv⟩ d hc
  obtain ⟨g, hg, hgn, hgl⟩ := Prog.visits_keeps_gone ⟨f, hf, hn, hl⟩ hv
  exact Disk.crashStates_gone hg hgn hgl hc

end M
