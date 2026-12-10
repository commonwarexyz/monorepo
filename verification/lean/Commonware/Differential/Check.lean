import Commonware.Runtime.Storage

/-!
# Recognising crash states

The replay sees the bytes a runtime left after a crash and must decide whether the model allows
them: `crashContents durable log observed`. That is an existential over cuts, so the checker
guesses cuts from the observation and then evaluates `crashLog`. Soundness holds by
construction: a true answer comes with the cuts that produce the observation.

```text
 log entry            guessed cut
 write, SYNC          (ignored, the model applies it in full)
 write, unsynced      byte i lands iff the observed byte at off + i exists and equals it
                      tail = observed length
 resize               not applied, applied, or stopped at the observed length when that length
                      lies between the length before it and its target: every choice is tried
                      when there are few resizes
```

Completeness is not proved. The known gap: with more than `maxResizes` resizes in one log the
checker tries only "none applied" and "all applied", so it rejects a crash state that needs any
other mix. A rejection is reported as "not recognised" and needs a manual look.
-/

namespace Commonware.Differential

open Commonware.Runtime

/-- Resize choices tried exhaustively up to this many resizes in one log. -/
def maxResizes : Nat := 6

/-- Number of resizes in a log. -/
def resizeCount (log : List Mutation) : Nat :=
  log.foldl (fun n m => match m with | .resize _ => n + 1 | _ => n) 0

/-- Resize choices to try, cheapest guesses first: none applied, all applied, then the rest. A
choice gives each resize, by its number in the log, 0 (not applied), 1 (applied) or 2 (stopped at
the observed length). -/
def resizeChoices (r : Nat) : List (Nat → Nat) :=
  let digit (m k : Nat) : Nat := m / 3 ^ k % 3
  let rest := if r ≤ maxResizes then
      ((List.range (3 ^ r)).filter fun m => (List.range r).any (digit m · = 2) ∨
        ((List.range r).any (digit m · = 0) ∧ (List.range r).any (digit m · = 1))).map digit
    else []
  [fun _ => 0, fun _ => 1] ++ rest

/-- The cut guessed for an unsynced write from the observed bytes. -/
def writeCut (obs : Bytes) (off : Nat) (bytes : Bytes) : Cut :=
  ⟨fun i => decide (off + i < obs.size) && decide (obs.getD (off + i) 0 = bytes.getD i 0),
    obs.size⟩

/-- The cut that stops a resize from length `cur` to `len` at the observed length `s`, when `s`
lies on its way, and otherwise leaves it unapplied. -/
def reachCut (cur len s : Nat) : Cut :=
  if cur ≤ len ∧ cur ≤ s ∧ s ≤ len then ⟨fun _ => false, s - cur⟩
  else if len ≤ cur ∧ len ≤ s ∧ s ≤ cur then ⟨fun _ => false, cur - s⟩
  else Cut.none

/-- Guessed cuts for a log, oldest first, with the bytes the cuts so far leave. The `k`-th resize
takes the choice `ch k` (`resizeChoices`). -/
def guessCuts (obs : Bytes) (ch : Nat → Nat) : Nat → Bytes → List Mutation → List Cut
  | _, _, [] => []
  | k, c, .write off bytes sync :: rest =>
    let cut := writeCut obs off bytes
    cut :: guessCuts obs ch k ((Mutation.write off bytes sync).crash cut c) rest
  | k, c, .resize len :: rest =>
    let cut := match ch k with
      | 0 => Cut.none
      | 1 => Cut.all
      | _ => reachCut c.size len obs.size
    cut :: guessCuts obs ch (k + 1) ((Mutation.resize len).crash cut c) rest

/-- Cuts by log position. Positions past the list cut nothing, which no log reaches. -/
def cutsOf (cs : List Cut) : Nat → Cut := fun i => cs.getD i Cut.none

/-- The cuts that the checker tries for one observation of a file with `durable` bytes. -/
def candidateCuts (durable : Bytes) (log : List Mutation) (obs : Bytes) : List (Nat → Cut) :=
  (resizeChoices (resizeCount log)).map fun ch => cutsOf (guessCuts obs ch 0 durable log)

/-- Decidable, sound and incomplete test of `crashContents durable log obs`. -/
def crashCheck (durable : Bytes) (log : List Mutation) (obs : Bytes) : Bool :=
  (candidateCuts durable log obs).any fun cuts => decide (obs = crashLog cuts durable log)

/-- The checker is sound: a true answer means the model allows the observation. -/
theorem crashCheck_sound (durable : Bytes) (log : List Mutation) (obs : Bytes)
    (h : crashCheck durable log obs = true) : crashContents durable log obs := by
  unfold crashCheck at h
  obtain ⟨cuts, -, hc⟩ := List.any_eq_true.mp h
  exact ⟨cuts, of_decide_eq_true hc⟩

/-! ## Whole disks

The replay only accepts a disk whose directory entries are all settled. Unsettled entries come
from failed opens and removes that took a step, and the deterministic runtime fails those before
any effect, so the replay never creates one. With every entry settled the crash choices `pick`
and `bare` do not matter, and each file is cut on its own.
-/

/--
One file after a crash, when the model allows what the runtime holds under its name. A linked
file must still exist. A removed file becomes a tombstone. An unsettled entry is not handled.
-/
def fileAfterCrash (f : File) (obs : Option Bytes) : Option File :=
  if f.link ≠ .settled then none
  else
    match f.name, obs with
    | some n, some c =>
      if crashCheck f.durable f.log c then
        some { name := some n, version := f.version, durable := c, log := [], base := 0,
               link := .settled, tentative := false, lease := .absent }
      else none
    | some _, none => none
    | none, _ => some File.tombstone

theorem fileAfterCrash_sound (f : File) (obs : Option Bytes) (g : File)
    (h : fileAfterCrash f obs = some g) : f.link = .settled ∧ ∃ cuts, g = f.crash cuts := by
  unfold fileAfterCrash at h
  by_cases hl : f.link = .settled
  · refine ⟨hl, ?_⟩
    simp only [hl, ne_eq, not_true_eq_false, ↓reduceIte] at h
    cases hf : f.name with
    | none =>
      simp only [hf] at h
      cases h
      exact ⟨fun _ => Cut.all, by simp [File.crash, hf]⟩
    | some n =>
      cases obs with
      | none => simp [hf] at h
      | some c =>
        simp only [hf] at h
        split at h
        · rename_i hc
          obtain ⟨cuts, hcuts⟩ := crashCheck_sound _ _ _ hc
          cases h
          exact ⟨cuts, by simp [File.crash, hf, hcuts]⟩
        · cases h
  · simp [hl] at h

/-- Every file after a crash. `obs` gives what the runtime holds under each name. -/
def filesAfterCrash (obs : BlobName → Option Bytes) : List File → Option (List File)
  | [] => some []
  | f :: rest => do
    let g ← fileAfterCrash f (f.name.bind obs)
    let gs ← filesAfterCrash obs rest
    pure (g :: gs)

theorem filesAfterCrash_sound (obs : BlobName → Option Bytes) (files gs : List File)
    (h : filesAfterCrash obs files = some gs) :
    (∀ f ∈ files, f.link = .settled) ∧ ∃ cuts : Nat → Nat → Cut,
      gs = files.mapIdx fun i f => f.crash (cuts i) := by
  induction files generalizing gs with
  | nil =>
    cases h
    exact ⟨by simp, fun _ _ => Cut.all, rfl⟩
  | cons f rest ih =>
    simp only [filesAfterCrash, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨g, hg, gs', hgs, he⟩ := h
    cases he
    obtain ⟨hl, cut, rfl⟩ := fileAfterCrash_sound _ _ _ hg
    obtain ⟨hls, cuts, rfl⟩ := ih gs' hgs
    refine ⟨?_, fun i => if i = 0 then cut else cuts (i - 1), ?_⟩
    · intro x hx
      rcases List.mem_cons.mp hx with rfl | hx
      · exact hl
      · exact hls x hx
    · simp [List.mapIdx_cons]


/-- The disk after a crash, when the model allows what the runtime holds. `parts` are the
partitions the runtime holds. -/
def diskAfterCrash (obs : BlobName → Option Bytes) (parts : List String) (d : Disk) :
    Option Disk :=
  (filesAfterCrash obs d.files).map fun files => ⟨files, parts⟩

/-- A disk the checker accepts is one of the crash states of the model. -/
theorem diskAfterCrash_sound (obs : BlobName → Option Bytes) (parts : List String) (d d' : Disk)
    (h : diskAfterCrash obs parts d = some d') : d.crashed d' := by
  unfold diskAfterCrash at h
  obtain ⟨gs, hgs, rfl⟩ := Option.map_eq_some_iff.mp h
  obtain ⟨hl, cuts, rfl⟩ := filesAfterCrash_sound obs d.files gs hgs
  refine ⟨cuts, fun _ => 0, fun _ => false, parts, ?_⟩
  simp only [Disk.crash, Disk.mk.injEq, and_true]
  apply List.mapIdx_eq_mapIdx_iff.mpr
  intro i hi
  have hs := hl _ (List.getElem_mem hi)
  simp only [File.resolve, hs]
  split <;> simp_all

/-- Interrupting a sync issues nothing. -/
theorem interruptAll_syncs (reqs : List Request) (choices : Nat → Nat → Nat) (d : Disk)
    (h : ∀ r ∈ reqs, ∃ id, r = .sync id) : Disk.interruptAll reqs choices d = d := by
  induction reqs generalizing choices with
  | nil => rfl
  | cons r rest ih =>
    obtain ⟨id, rfl⟩ := h r (List.mem_cons_self ..)
    exact ih _ fun r' hr' => h r' (List.mem_cons_of_mem _ hr')

/--
A disk the checker accepts is a crash state of the model with the given requests in flight,
when they are all syncs. The replay keeps only started syncs in flight across operations.
-/
theorem diskAfterCrash_sound_inflight (obs : BlobName → Option Bytes) (parts : List String)
    (d d' : Disk) (inflight : List (Request × Nat))
    (hs : ∀ p ∈ inflight, ∃ id, p.1 = .sync id) (h : diskAfterCrash obs parts d = some d') :
    d.crashStates inflight d' := by
  obtain ⟨cuts, pick, bare, parts', rfl⟩ := diskAfterCrash_sound obs parts d d' h
  refine ⟨inflight.map (·.1), fun _ _ => 0, cuts, pick, bare, parts', List.Perm.refl _, ?_⟩
  rw [interruptAll_syncs]
  intro r hr
  obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hr
  exact hs p hp

/--
A disk the checker accepts after the requests in flight took effect, with any choices, is a crash
state of the model with those requests in flight. The async harness checks the disk after a
crash inside a call this way (`crashDisk` of Async.lean).
-/
theorem diskAfterCrash_sound_interrupted (obs : BlobName → Option Bytes) (parts : List String)
    (d d' : Disk) (inflight : List (Request × Nat)) (choices : Nat → Nat → Nat)
    (h : diskAfterCrash obs parts (Disk.interruptAll (inflight.map (·.1)) choices d) = some d') :
    d.crashStates inflight d' := by
  obtain ⟨cuts, pick, bare, parts', rfl⟩ := diskAfterCrash_sound obs parts _ d' h
  exact ⟨inflight.map (·.1), choices, cuts, pick, bare, parts', List.Perm.refl _, rfl⟩

end Commonware.Differential
