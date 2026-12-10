import Commonware.Proofs.ReadSites

/-!
# The read cones check declarations outside the proofs

`#check_read_cones` (Proofs/ReadSites.lean) takes as a root every declaration of a module that
Lean numbers after the model's read and that imports generated code, whatever the module's
name (`isReadRoot`). This module is such a module outside the proofs. Its theorem computes a
read's reply with a write of the blob in flight by `rfl`, without a law of `quietReads`. The
command at the end fails unless the check takes the theorem as a root and its cone fails the
check. No module imports this one, so the check at the end of Headlines.lean does not see it.
-/

namespace Commonware.ReadRootTest

open Lean Commonware.Runtime Commonware.Proofs.ReadSites

/-- A reply of the model's read, taken by unfolding it. -/
theorem outsideUnfolds :
    (Mutant.disk.complete (.read 0 0 2) 0 none [.write 0 0 #[9, 9] false] (fun _ => 0)).1 =
      .bytes (.Ok #[1, 2]) := rfl

run_cmd do
  let env ← getEnv
  let n := `Commonware.ReadRootTest.outsideUnfolds
  unless isReadRoot env (importsGenerated env) n do
    throwError "#check_read_cones does not take {n} as a root"
  let cone := readCone env #[n]
  if (readOffenders env cone).isEmpty && (← readUnfolders env cone).isEmpty then
    throwError "the cone of {n} passes #check_read_cones"

end Commonware.ReadRootTest
