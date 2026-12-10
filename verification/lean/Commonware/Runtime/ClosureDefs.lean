import Commonware.Runtime.StorageCrashLaws
import Commonware.Runtime.CrashStateLaws
import Commonware.Runtime.FileLaws

/-!
# Vocabulary of the closure laws

```text
 namesDistinct     at most one object is linked under each name in this run
 settledDistinct   the same for the names this run holds durably
 unfinishedEmpty   a name without a committed version has no bytes and no handle
 WellFormed        the three shapes every reachable disk has (with linksAgree)
 crashWithin       every crash content of one log is a crash content of another
 StaysWithin       the completion of a request does nothing the request could not do in flight
```

The laws are in `CrashContentLaws`, `NamesLaws`, `ClosureLaws` and `WorldCrashLaws`.
-/

namespace Commonware.Runtime

/-- The names this run durably holds are distinct. The hypothesis of `crash_names_unique`. -/
def Disk.settledDistinct (d : Disk) : Prop :=
  ∀ (i j : Nat) (f g : File) (n : BlobName), d.files[i]? = some f → d.files[j]? = some g →
    f.link = .settled → g.link = .settled → f.name = some n → g.name = some n → i = j

/-- At most one object is linked under each name in this run. -/
def Disk.namesDistinct (d : Disk) : Prop :=
  ∀ (i j : Nat) (f g : File) (n : BlobName), d.files[i]? = some f → d.files[j]? = some g →
    f.name = some n → g.name = some n → i = j

/-- A name without a committed version has no bytes, no pending mutation and no handle. -/
def Disk.unfinishedEmpty (d : Disk) : Prop :=
  ∀ (i : Nat) (f : File), d.files[i]? = some f → f.version = none →
    f.durable = #[] ∧ f.log = [] ∧ f.lease = .absent

/--
The shape of every disk a run can reach: the empty disk has it, every completion, every
interrupted request, every crash and every reboot keeps it (`NamesLaws`).
-/
structure Disk.WellFormed (d : Disk) : Prop where
  names : d.namesDistinct
  links : d.linksAgree
  unfinished : d.unfinishedEmpty

/-- Distinct linked names are distinct durable names. -/
theorem Disk.namesDistinct.settled {d : Disk} (h : d.namesDistinct) : d.settledDistinct :=
  fun i j f g n hf hg _ _ hfn hgn => h i j f g n hf hg hfn hgn

/-- Every crash content of the first log is a crash content of the second. -/
def crashWithin (c₁ : Bytes) (l₁ : List Mutation) (c₂ : Bytes) (l₂ : List Mutation) : Prop :=
  ∀ c, crashContents c₁ l₁ c → crashContents c₂ l₂ c

/-- The blob a request appends a mutation to: the handle of a write or a resize. -/
def Request.logs? : Request → Option Nat
  | .write id _ _ _ | .resize id _ => some id
  | _ => none

/-- The index of the blob an Ok open of this name returns: the linked blob or a new object. -/
def Disk.openIndex (d : Disk) (key : BlobName) : Nat :=
  match d.find key with
  | some (id, _) => id
  | none => d.files.length

/--
The completion of `req` does nothing that the request could not have done while in flight
next to the requests `rest`. The closure law assumes it. It excludes one completion.

```text
 open, no failure       a write or resize of `rest` names the blob this open returns, and
                        no handle to that blob existed before
```

The law is false for it (`ClosureCounterexamples`). The oracle answers do not matter.
-/
def Disk.StaysWithin (req : Request) (fate : Option Nat) (_choice : Nat → Nat)
    (rest : List Request) (d : Disk) : Prop :=
  match req, fate with
  | .open p n _ _, none =>
    (d.handle? (d.openIndex ⟨p, n⟩)).isSome ∨ ∀ r ∈ rest, r.logs? ≠ some (d.openIndex ⟨p, n⟩)
  | _, _ => True

end Commonware.Runtime
