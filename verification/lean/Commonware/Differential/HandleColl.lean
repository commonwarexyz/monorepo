import Commonware.Differential.StdColl
import Commonware.Std.HandleDrop

/-!
# The `Handle` model against `commonware_runtime::Handle`

The Rust driver (`commonware-differential std`) also writes `handle.txt`: one operation on a
`Handle` of `Noisy` per line, `handle nh,k,x = <value>;<log>` (`handle_case` of
`src/stdcoll.rs`). This file replays each through the model of `Std/Handle.lean` and renders
the result the same way. It is a harness of its own: the model of `Handle` imports the
generated runtime types, which the std replay leaves out.
-/

namespace Commonware.Differential.HandleColl

open Commonware Commonware.Differential.StdColl

/-- `handle_case` of `src/stdcoll.rs`: `Handle::ready(Ok(Noisy(x)))` dropped unread (k=0),
awaited and its value dropped (1), polled once and then dropped (2), or
`Handle::ready(Err(Closed))` awaited (3). A ready handle owns its result until an await or a
ready poll takes it out. Case 4 is `pollTwice`. -/
def handleCase (k : Nat) (x : U64) : M String := do
  match k with
  | 0 =>
    let h ← commonware_runtime.utils.handle.Handle.ready (T := Noisy) (.Ok ⟨x⟩)
    commonware_runtime.utils.handle.Handle.drop h
    pure "x"
  | 1 =>
    let h ← commonware_runtime.utils.handle.Handle.ready (T := Noisy) (.Ok ⟨x⟩)
    match ← commonware_runtime.utils.handle.Handle.await h with
    | .Ok v =>
      core.mem.drop_glue v
      pure s!"v{v.v}"
    | .Err _ => pure "e"
  | 2 =>
    let h ← commonware_runtime.utils.handle.Handle.ready (T := Noisy) (.Ok ⟨x⟩)
    let (r, h') ← commonware_runtime.utils.handle.Handle.poll_once h
    let s ← match r with
      | some (.Ok v) => do
        core.mem.drop_glue v
        pure s!"v{v.v}"
      | some (.Err _) => pure "e"
      | none => pure "p"
    commonware_runtime.utils.handle.Handle.drop h'
    pure s
  | _ =>
    let h ← commonware_runtime.utils.handle.Handle.ready (T := Noisy) (.Err .Closed)
    match ← commonware_runtime.utils.handle.Handle.await h with
    | .Ok v =>
      core.mem.drop_glue v
      pure "v"
    | .Err _ => pure "e"

/-- `handle_case` 4 of `src/stdcoll.rs`: the poll of case 2, then a second poll of the handle
it left, which panics in Rust: the first poll emptied the receiver. The second poll runs from a
world of its own, because a run that panics keeps no log. The handle is a value, so the second
run starts from the handle the first one left. -/
def pollTwice (x : U64) : Except String String := do
  let ((first, h'), events) ← evLog (do
    let h ← commonware_runtime.utils.handle.Handle.ready (T := Noisy) (.Ok ⟨x⟩)
    let (r, h') ← commonware_runtime.utils.handle.Handle.poll_once h
    let s ← match r with
      | some (.Ok v) => do
        core.mem.drop_glue v
        pure s!"v{v.v}"
      | some (.Err _) => pure "e"
      | none => pure "p"
    pure (s, h'))
  let second := match evLog (commonware_runtime.utils.handle.Handle.poll_once h') with
    | .ok ((some _, _), _) => "again"
    | .ok ((none, _), _) => "p"
    | .error e => e
  pure s!"{first}/{second};{events}"

/-- The result of one operation, its value, `;` and its log, or the failure. -/
def replayOp (op : String) : Except String String := do
  match op.splitOn "," with
  | ["nh", k, x] =>
    let k := (← num k).toNat
    let x ← num x
    if k = 4 then pollTwice x
    else
      let (value, events) ← evLog (handleCase k x)
      pure s!"{value};{events}"
  | _ => .error s!"unknown op {op}"

end Commonware.Differential.HandleColl
