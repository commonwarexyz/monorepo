import Commonware.Core.PollMarks

/-!
# Kernel-checked tests: one poll through an unwind

`M.pollOnce_unwinding` (Core/PollMarks.lean) says that a poll under cleanups is the poll under
them, without marks, with a stopped rest under them. Its premise is that no cleanup stops a
poll. Each test below is a program that shows why the premise or the erasure is there, or a
case the law covers.

```text
 program                                  what one poll does
 a panic under a cleanup that awaits      starts the await of the cleanup: the law fails
 a panic under a cleanup that runs code   runs it without the unwind mark: no law without erase
 a panic under a cleanup that panics      aborts
 cleanups under cleanups                  the law for the joined list
```
-/

namespace Commonware.Core.PollUnwindTests

open Commonware

/-- The effect at the root of a tree, if it starts with one. -/
def rootEff {α : Type} : Prog α → Option Eff
  | .op e _ => some e
  | _ => none

/-- A cleanup that awaits ticket 0. No drop on an unwind edge does this. -/
def awaiting : M Unit := M.wait 0 >>= fun _ => pure ()

/-- A cleanup that takes one scheduling draw: it runs code and never stops a poll. -/
def drawing : M Unit := M.lift (.op .draw fun _ => .ret ())

theorem drawing_runs : ∀ c ∈ [drawing], c.Within Eff.PollRuns := by
  intro c hc
  rw [List.mem_singleton] at hc
  subst hc
  exact fun _ => .op .draw _ ⟨fun _ h => (nomatch h), fun _ => ⟨fun h => (nomatch h),
    fun h => (nomatch h)⟩, fun h => (nomatch h), fun h => (nomatch h)⟩ fun _ => .ret ()

/-- The law fails for a cleanup that awaits. The poll of a panic under it starts the await of
the cleanup with a scheduling draw, and a draw that is not 0 stops the poll inside the unwind.
The unwind of the law's right side runs the await to its end. -/
theorem awaiting_breaks_law :
    M.pollOnce (M.unwinding [awaiting] (M.panic : M Unit)) ≠
      (M.unwinding [awaiting] (M.pollOnce (M.panic : M Unit)) >>= fun x =>
        pure (x.1, M.mapRest (M.unwinding [awaiting]) x)).erase := by
  intro h
  have hl : rootEff ((M.pollOnce (M.unwinding [awaiting] (M.panic : M Unit))).tree 0) =
      some .draw := by
    show rootEff ((Prog.pollGo ((Prog.panic : Prog Unit).onPanic
      (Prog.unwindThen (M.stackAt [awaiting] 0))) []).bind _) = _
    simp [rootEff, Prog.pollGo, Prog.onPanic, M.stackAt, Prog.unwindThen, awaiting,
      Prog.toCleanup, M.wait, M.lift, Cleanup.unwindStep]
  have hr : rootEff ((M.unwinding [awaiting] (M.pollOnce (M.panic : M Unit)) >>= fun x =>
      pure (x.1, M.mapRest (M.unwinding [awaiting]) x)).erase.tree 0) = some (.wait 0) := by
    show rootEff ((((Prog.panic : Prog (Option Unit × M Unit)).onPanic
      (Prog.unwindThen (M.stackAt [awaiting] 0))).bind _).erase) = _
    simp [rootEff, Prog.erase, Prog.onPanic, M.stackAt, Prog.unwindThen, awaiting,
      Prog.toCleanup, M.wait, M.lift, Cleanup.unwindStep]
  have h0 := congrArg (fun m => rootEff (m.tree 0)) h
  exact absurd (hl.symm.trans (h0.trans hr)) (by decide)

/-- Without the erasure the law fails for every cleanup that runs code: a poll runs the
cleanup without the mark that starts the unwind (`Mark.unwind`). -/
theorem law_needs_erase :
    M.pollOnce (M.unwinding [drawing] (M.panic : M Unit)) ≠
      (M.unwinding [drawing] (M.pollOnce (M.panic : M Unit)) >>= fun x =>
        pure (x.1, M.mapRest (M.unwinding [drawing]) x)) := by
  intro h
  have h0 := congrArg (fun m => m.tree 0) h
  change Prog.op .draw _ = Prog.mark .unwind _ at h0
  cases h0

/-- With the erasure the law holds for that cleanup. -/
theorem drawing_law :
    M.pollOnce (M.unwinding [drawing] (M.panic : M Unit)) =
      (M.unwinding [drawing] (M.pollOnce (M.panic : M Unit)) >>= fun x =>
        pure (x.1, M.mapRest (M.unwinding [drawing]) x)).erase :=
  M.pollOnce_unwinding drawing_runs _

/-- A cleanup that panics while a panic unwinds aborts the poll (`Prog.unwindAll`). -/
theorem panicking_cleanup_aborts :
    M.pollOnce (M.unwinding [(M.panic : M Unit)] (M.panic : M Unit)) = M.lift .abort :=
  M.ext fun _ => rfl

/-- Cleanups under cleanups: the law for the joined list, the inner ones first. -/
theorem nested_law {α : Type} {cs ds : List (M Unit)}
    (hc : ∀ c ∈ ds ++ cs, c.Within Eff.PollRuns) (m : M α) :
    M.pollOnce (M.unwinding cs (M.unwinding ds m)) =
      (M.unwinding (ds ++ cs) (M.pollOnce m) >>= fun x =>
        pure (x.1, M.mapRest (M.unwinding (ds ++ cs)) x)).erase := by
  rw [← M.unwinding_append]
  exact M.pollOnce_unwinding hc m

end Commonware.Core.PollUnwindTests
