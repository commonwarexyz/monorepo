import Commonware.Runtime.WorldCrashLaws
import Commonware.Runtime.SyncHandleLaws

/-!
# Code that leaves nothing on the disk, with requests in flight

Destructors close blobs and release memory. Such code issues only requests that leave nothing
on the disk: reads, syncs, scans and closes. In a tame world (`WorldCrashLaws`) every step
of it only removes crash states, whatever requests of other code are in flight and however
they complete in the background. So it keeps every crash invariant, in the world it returns
in and at every crash.

```text
 effect                           crash states after it         tame after it
 cell, draw, emit, yield          within those before           yes
 wait, poll                       within those before           yes
 issue of a read, sync, scan,     within those before           yes
   or close
```

`Shrinks w0 w`: `w` is tame and each of its crash states is one of `w0`. `wpd_shrinks` carries
it through any such code where the code has a meaning. `wp_close_tame` is the total form for
`Blob::close`: it returns or the process dies inside it, it never panics and never hangs.
-/

namespace Commonware.Runtime

open Commonware

/-- The effects of code that issues only reads, syncs, scans and closes. -/
def LeavesNothing : Eff → Prop
  | .issue r => r.leavesNothing = true
  | _ => True

/-- `w` is tame and every crash state of `w` is a crash state of `w0`. -/
def Shrinks (w0 w : World) : Prop := Tame w ∧ ∀ d, crashStates w d → crashStates w0 d

theorem Shrinks.refl {w : World} (h : Tame w) : Shrinks w w := ⟨h, fun _ hd => hd⟩

theorem Shrinks.trans {w₁ w₂ w₃ : World} (h₁ : Shrinks w₁ w₂) (h₂ : Shrinks w₂ w₃) :
    Shrinks w₁ w₃ :=
  ⟨h₂.1, fun d hd => h₁.2 d (h₂.2 d hd)⟩

/-- A crash invariant of the start holds wherever the crash states only shrank. -/
theorem Shrinks.crashSafe {I : Disk → Prop} {w₀ w : World} (h : Shrinks w₀ w)
    (hs : CrashSafe I w₀) : CrashSafe I w :=
  fun d hd => hs d (h.2 d hd)

/-- Every effect that leaves nothing keeps `Shrinks w0`, when it returns and when the process
dies at it. -/
theorem shrinks_stable (w₀ : World) : World.Stable LeavesNothing (Shrinks w₀) := by
  constructor
  · intro e he w r w' hw hx
    by_cases hi : ∃ q, e = .issue q
    · obtain ⟨q, rfl⟩ := hi
      have hq : q.leavesNothing = true := he
      exact CrashSafe.exec_issue_leavesNothing (I := fun d => crashStates w₀ d) hw.2 hw.1 hq hx
    · have he' : ∀ q, e ≠ .issue q := fun q h => hi ⟨q, h⟩
      exact ⟨hw.1.exec_next he' hx, fun d hc => hw.2 d (crashStates_exec_next hw.1 he' hx hc)⟩
  · intro e _ w w' hw hx
    by_cases hi : ∃ q, e = .issue q
    · obtain ⟨q, rfl⟩ := hi
      exact absurd hx (exec_issue_ne_crash w w' q)
    · have he' : ∀ q, e ≠ .issue q := fun q h => hi ⟨q, h⟩
      exact ⟨hw.1.exec_crash he' hx, fun d hc => hw.2 d (crashStates_exec_crash hw.1 he' hx hc)⟩

/--
Code that issues only reads, syncs, scans and closes, from a tame world: wherever it stops the
world is tame and has no crash state the start did not have. Requests in flight at the start
may complete in the background in any order and with any fate. Where the code has a meaning
(`wpd`): panic and divergence are left to a total fact of the same code.
-/
theorem wpd_shrinks {α : Type} {m : M α} (hm : m.Within LeavesNothing) {w : World}
    (h : Tame w) :
    wpd m { ok := fun _ w' => Shrinks w w', panic := True, crash := fun w' => Shrinks w w',
            div := True } w :=
  wpd_within (shrinks_stable w) hm (Shrinks.refl h)

/--
`Blob::close` (the drop of the last handle of an open) in a tame world, whatever is in flight.
It returns, or the process dies inside it. Wherever it stops the world is tame and has no
crash state the start did not have. Panic: never. Divergence: never.
-/
theorem wp_close_tame (b : Blob) {w : World} (h : Tame w) :
    wp (Blob.close b) { ok := fun _ w' => Shrinks w w', crash := fun w' => Shrinks w w' } w := by
  have hS := shrinks_stable w
  unfold Blob.close
  rw [wp_bind]
  unfold M.issue
  rw [wp_op]
  cases hx : w.exec (.issue (.close b.id)) with
  | next t w₁ =>
    have h₁ : Shrinks w w₁ :=
      hS.next _ (show LeavesNothing (.issue (.close b.id)) from rfl) w t w₁ (Shrinks.refl h) hx
    dsimp only
    rw [Post.bind_ok]
    -- A close that issues its request and returns, or one that also waits for it.
    first
    | (rw [wp_pure]; exact h₁)
    | (rw [wp_bind]
       unfold M.wait
       rw [wp_op]
       have hw : LeavesNothing (.wait t) := trivial
       cases hy : w₁.exec (.wait t) with
       | next r w₂ =>
         dsimp only
         rw [Post.bind_ok, wp_pure]
         exact hS.next _ hw w₁ r w₂ h₁ hy
       | crash w₂ => exact hS.crash _ hw w₁ w₂ h₁ hy
       | hang => exact absurd hy (World.exec_wait_ne_hang (World.issued_of_exec_issue hx)))
  | crash w₁ => exact absurd hx (exec_issue_ne_crash _ _ _)
  | hang => simp [World.exec] at hx

end Commonware.Runtime
