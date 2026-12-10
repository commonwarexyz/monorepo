import Commonware.Runtime.CrashRun
import Commonware.Runtime.ClosureCounterexamples

/-!
# The gap between a crash clause at the outcome and crash safety of every visited world

```text
 issueThenDiverge r:    w0 --issue r--> w1 --never returns-->            outcome: div
                        ^               ^
 crash states           blob p is []    blob p is [] or [1]              r = write(0, [1])

 wp with div := True    accepted for EVERY crash clause, also `fun _ => False`
 Always (SafeAt I)      refuted for I = "no blob holds a byte": w1 is passed through
```

The outcome of the run is `div`, so a postcondition that accepts divergence checks nothing,
and `w1` is in no outcome. The process can die in `w1`. `M.Always` sees `w1`. The same happens
when the code after the issue loops, waits for a lock that is never released, or panics under
a postcondition with `panic := True`.
-/

namespace Commonware.Runtime.Gap

open Commonware

/-- Issue a request and never return. -/
def issueThenDiverge (r : Request) : M Unit := do
  let _ ← M.issue r
  M.div

/-- The outcome is `div` in every world, so `wp` only asks for the `div` clause. -/
theorem wp_issueThenDiverge (r : Request) (Q : Post Unit) (w : World) :
    wp (issueThenDiverge r) Q w = Q.div := by
  unfold issueThenDiverge
  rw [wp_bind]
  show wp (M.lift (.op (.issue r) .ret)) _ w = _
  rw [wp_op, exec_issue_eq]
  simp only [Post.bind_ok, wp_div]

/-- The partial crash statement holds for every request, invariant and world. -/
theorem meets_crashSafePost (I : Disk → Prop) (ok : Unit → World → Prop) (r : Request)
    (w : World) : wp (issueThenDiverge r) (crashSafePost I ok) w := by
  rw [wp_issueThenDiverge]
  trivial

/-- It even holds with a crash clause and a return clause that nothing satisfies. -/
theorem meets_false_crash_clause (r : Request) (w : World) :
    wp (issueThenDiverge r) { ok := fun _ _ => False, crash := fun _ => False, div := True } w := by
  rw [wp_issueThenDiverge]
  trivial

/-- No blob holds a byte. -/
def NoByte (d : Disk) : Prop := ∀ (i : Nat) (g : File), d.files[i]? = some g → g.durable = #[]

/-- A fresh run that has opened one empty blob. Nothing is pending. -/
def w0 : World := { World.init with disk := Disk.oneBlob }

/-- The write of one byte to that blob. -/
def oneByte : Request := .write 0 0 #[1] false

theorem oneBlob_wellFormed : Disk.oneBlob.WellFormed := by
  rw [← Disk.oneBlob_eq]
  exact Disk.WellFormed.empty.complete _ _ _ _ _

/-- Before the write every crash leaves the blob empty. -/
theorem start_safe : SafeAt NoByte w0 := by
  refine ⟨Tame.of_pending_nil oneBlob_wellFormed rfl, fun d hc i g hg => ?_⟩
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := (Disk.crashStates_nil _ _).mp hc
  rw [Disk.crash_getElem?_crashFile, Option.map_eq_some_iff] at hg
  obtain ⟨f, hf, rfl⟩ := hg
  have hf' : f = File.fresh ⟨"p", #[0]⟩ (some 0) .settled false .held := by
    cases i with
    | zero => simpa [w0, Disk.oneBlob] using hf.symm
    | succ j => simp [w0, Disk.oneBlob] at hf
  subst hf'
  exact Disk.crashFile_durable_blank _ _ _ _ _ rfl rfl

/-- With the write in flight a crash can leave the byte on disk. -/
theorem byte_can_land : ∃ d, Disk.oneBlob.crashStates [(oneByte, Disk.oneBlob.mark oneByte)] d ∧
    ¬NoByte d := by
  refine ⟨(Disk.oneBlob.logMuts 0 [.write 0 #[1] false]).crash (fun _ _ => Cut.all) (fun _ => 0)
    (fun _ => false) [], ?_, fun hn => ?_⟩
  · refine (Disk.crashStates_singleton _ _ _ _).mpr
      ⟨fun _ => 0, fun _ _ => Cut.all, fun _ => 0, fun _ => false, [], ?_⟩
    simp [oneByte, Disk.interrupt, Disk.handle?, Disk.oneBlob, File.fresh, fileMax, dataOffset]
  · have hfile : ((Disk.oneBlob.logMuts 0 [.write 0 #[1] false]).crash (fun _ _ => Cut.all)
        (fun _ => 0) (fun _ => false) []).files[0]? = some
          { name := some ⟨"p", #[0]⟩, version := some 0, durable := applyWrite #[] 0 #[1],
            log := [], base := 0, link := .settled, tentative := false, lease := .absent } := by
      rw [Disk.crash_getElem?_crashFile]
      simp [Disk.logMuts, Disk.oneBlob, Disk.setFile, File.fresh, Disk.crashFile, Disk.crashName,
        crashLog_cons, Mutation.crash, Cut.all, applyWrite]
    have hd := congrArg Array.size (hn 0 _ hfile)
    simp [writeEnd] at hd

/-- The world right after the issue is passed through and is not crash safe. -/
theorem not_always : ¬(issueThenDiverge oneByte).Always (SafeAt NoByte) w0 := by
  intro h
  obtain ⟨w1, hx, hd, hp⟩ := exec_issue_of_pending_nil (w := w0) rfl oneByte
  have hv : (issueThenDiverge oneByte).Visits w0 w1 :=
    ⟨0, Prog.visits_bind.mpr (.inl (.next hx (.here _ _)))⟩
  obtain ⟨d, hc, hn⟩ := byte_can_land
  exact hn ((h w1 hv).2 d ((crashStates_issue_of_pending_nil rfl hx d).mpr hc))

/--
The gap. One computation, one invariant and one world: the start is safe, the partial crash
statement holds, and the statement over every visited world is false.
-/
theorem gap : ∃ (m : M Unit) (I : Disk → Prop) (w : World),
    SafeAt I w ∧ wp m (crashSafePost I fun _ _ => True) w ∧
      ¬wpv (SafeAt I) m (crashSafePost I fun _ _ => True) w :=
  ⟨issueThenDiverge oneByte, NoByte, w0, start_safe, meets_crashSafePost _ _ _ _,
    fun h => not_always h.always⟩

end Commonware.Runtime.Gap
