import Commonware.Runtime.DiskLemmas

/-!
# Crash cuts

Contract of `Blob`, section Durability: "After a crash, a write not covered by a completed
`Blob::sync` may be torn: any subset of its bytes may be durable. Bytes outside the written
range remain unchanged."

```text
 durable --[ cut 0 on log[0] ]--[ cut 1 on log[1] ]-- ... --> durable after the crash

 write, unsynced     any subset of its bytes lands (Cut.keep), the blob may also end anywhere
                     between its last landed byte and the end of the write (Cut.tail)
 write, SYNC option  all of its bytes land
 resize              the length stops anywhere between the old length and the target
                     (Cut.keep 0 applies it in full, otherwise Cut.tail counts the steps)
```

The log is replayed oldest first, so a later mutation overwrites an earlier one where both
landed. A crash state is the result for some choice of cuts. Theorems about recovery quantify
over all of them.
-/

namespace Commonware.Runtime

/-- How much of one logged mutation survives a crash. -/
structure Cut where
  /-- For a write: whether byte `i` of the payload lands. For a resize: `keep 0` applies it. -/
  keep : Nat → Bool
  /--
  For a write that extends the blob: a lower bound on the new length, capped at the end. For a
  resize without `keep 0`: how far the length moved from the old length toward the target.
  -/
  tail : Nat

/-- The whole mutation survives. -/
def Cut.all : Cut := ⟨fun _ => true, 0⟩

/-- Nothing of the mutation survives. -/
def Cut.none : Cut := ⟨fun _ => false, 0⟩

/-- A cut read from two oracle answers: bit `i` of `mask` keeps byte `i`. -/
def Cut.ofNat (mask tail : Nat) : Cut := ⟨fun i => mask.testBit i, tail⟩

/-- Whether every crash keeps the whole mutation. Only writes with the SYNC option do. -/
def Mutation.pinned : Mutation → Bool
  | .write _ _ synced => synced
  | .resize _ => false

/-- The length `steps` away from `cur` on the way to `len`, never past `len`. -/
def resizeReach (cur len steps : Nat) : Nat :=
  if cur ≤ len then min len (cur + steps) else max len (cur - steps)

/--
Durable contents after a crash that cut one logged mutation.

Contract of `WriteOptions::SYNC`: "Durably persist the submitted bytes before returning."
Contract of `Blob::sync`: "Make every write and resize that completed before this call
durable." A resize that no sync covers is therefore not known to be durable. The contract
does not say that a resize is atomic across a crash, so the length may stop at any value
between the old length and the target.
-/
def Mutation.crash (cut : Cut) (c : Bytes) : Mutation → Bytes
  | .write off bytes true => applyWrite c off bytes
  | .write off bytes false => writeMasked c off bytes cut.keep cut.tail
  | .resize len =>
    applyResize c (if cut.keep 0 then len else resizeReach c.size len cut.tail)

@[simp] theorem resizeReach_zero (cur len : Nat) : resizeReach cur len 0 = cur := by
  unfold resizeReach; split <;> omega

/-- The reached length is between the old length and the target. -/
theorem resizeReach_bounds (cur len steps : Nat) :
    min cur len ≤ resizeReach cur len steps ∧ resizeReach cur len steps ≤ max cur len := by
  unfold resizeReach; split <;> omega

/-- A resize to the current length changes nothing. -/
theorem applyResize_self (c : Bytes) : applyResize c c.size = c := by
  apply Bytes.ext_getD
  · simp
  · intro i
    rw [getD_applyResize]
    by_cases h : i < c.size
    · simp [h]
    · simp [h, Bytes.getD_of_le (a := c) (i := i) (by omega)]

/-- Durable contents after a crash. `cuts i` cuts `log[i]`. -/
def crashLog (cuts : Nat → Cut) (c : Bytes) : List Mutation → Bytes
  | [] => c
  | m :: rest => crashLog (fun i => cuts (i + 1)) (m.crash (cuts 0) c) rest

/-- The contents a blob can have after a crash. -/
def crashContents (c : Bytes) (log : List Mutation) (c' : Bytes) : Prop :=
  ∃ cuts, c' = crashLog cuts c log

@[simp] theorem crashLog_nil (cuts : Nat → Cut) (c : Bytes) : crashLog cuts c [] = c := rfl

theorem crashLog_cons (cuts : Nat → Cut) (c : Bytes) (m : Mutation) (rest : List Mutation) :
    crashLog cuts c (m :: rest) = crashLog (fun i => cuts (i + 1)) (m.crash (cuts 0) c) rest :=
  rfl

theorem crashLog_append (cuts : Nat → Cut) (c : Bytes) (l₁ l₂ : List Mutation) :
    crashLog cuts c (l₁ ++ l₂) =
      crashLog (fun i => cuts (i + l₁.length)) (crashLog cuts c l₁) l₂ := by
  induction l₁ generalizing cuts c with
  | nil => rfl
  | cons m rest ih =>
    simp only [List.cons_append, crashLog_cons, ih, List.length_cons]
    rfl

theorem Mutation.crash_all (c : Bytes) (m : Mutation) : m.crash Cut.all c = m.apply c := by
  cases m with
  | write off bytes synced => cases synced <;> rfl
  | resize len => rfl

theorem Mutation.crash_none (c : Bytes) (m : Mutation) (h : m.pinned = false) :
    m.crash Cut.none c = c := by
  cases m with
  | write off bytes synced =>
    cases synced
    · exact writeMasked_none c off bytes
    · simp [Mutation.pinned] at h
  | resize len => simp [Mutation.crash, Cut.none, applyResize_self]

/-- The crash that loses nothing: every logged mutation applied in full. -/
theorem crashLog_all (c : Bytes) (log : List Mutation) :
    crashLog (fun _ => Cut.all) c log = applyLog c log := by
  induction log generalizing c with
  | nil => rfl
  | cons m rest ih => rw [crashLog_cons, Mutation.crash_all, ih]; rfl

/-- The crash that loses everything no sync covered. -/
theorem crashLog_none (c : Bytes) (log : List Mutation) (h : ∀ m ∈ log, m.pinned = false) :
    crashLog (fun _ => Cut.none) c log = c := by
  induction log generalizing c with
  | nil => rfl
  | cons m rest ih =>
    rw [crashLog_cons, Mutation.crash_none c m (h m (List.mem_cons_self ..))]
    exact ih c (fun m' hm' => h m' (List.mem_cons_of_mem _ hm'))

/-- What every read sees is one of the crash states. -/
theorem applyLog_mem_crashContents (c : Bytes) (log : List Mutation) :
    crashContents c log (applyLog c log) := ⟨fun _ => Cut.all, (crashLog_all c log).symm⟩

/-- With nothing pinned by a SYNC write, the old durable contents are one of the crash states. -/
theorem durable_mem_crashContents (c : Bytes) (log : List Mutation)
    (h : ∀ m ∈ log, m.pinned = false) : crashContents c log c :=
  ⟨fun _ => Cut.none, (crashLog_none c log h).symm⟩

end Commonware.Runtime
