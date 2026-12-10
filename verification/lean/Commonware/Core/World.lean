import Commonware.Runtime.Request
import Commonware.Core.Val
import Commonware.Core.Weak

/-!
# World

The state an interpreter threads through a computation.

```text
 disk      every blob object                         (Commonware.Runtime.Disk)
 pending   requests issued and not completed, oldest first
 done      replies of completed requests, kept for every later poll and await
 next      the next ticket
 tape,pos  the oracle: an infinite stream of answers and the read position
 trace     issue and completion events, oldest first
 cells     the cell store: process memory behind locks and atomics   (Core/Val.lean)
 weak      atomics with weak orderings: messages, views, events      (Core/Weak.lean)
 views     what each task has seen, by the path of the task          (Core/Weak.lean)
```

The cells, the weak memory and the views are volatile. `World.init` and `Runtime.reboot` start
without any, and no crash state mentions them. Only weak effects read or write `weak` and
`views` (Core/WeakWorld.lean).

The thread's local storage is part of the trace: the first access of a `thread_local!` static
stores its value as the event `tls` (Std/ThreadLocal.lean), and `World.local?` reads the last
such event of the static. So it is volatile like the cells, and every statement that says the
trace stays as it was says that no thread local was stored.
-/

namespace Commonware

/-- A request that was issued and has not completed. `mark` is `Disk.mark` at the issue. -/
structure Pending where
  ticket : Nat
  req : Runtime.Request
  mark : Nat
  deriving DecidableEq, Repr, Inhabited

/-- An entry of the trace. -/
inductive Event where
  /-- A request was issued under this ticket. -/
  | issued (ticket : Nat) (req : Runtime.Request)
  /-- The request of this ticket completed. `ok` is false when its reply is an error. -/
  | done (ticket : Nat) (req : Runtime.Request) (ok : Bool)
  /-- An event of a hand-written model. -/
  | note (tag : String) (args : List Nat)
  /-- The value stored at the thread-local static of this Rust path, at its first access. -/
  | tls (key : String) (value : Val)
  deriving DecidableEq, Repr, Inhabited

end Commonware

/--
The world of a computation.

The oracle is the infinite stream `tape`. Answer number `pos` is the next one. Every
nondeterministic choice of the runtime consumes answers, so quantifying over all tapes covers
every schedule, every injected failure and every crash point of the model, including failures
that never stop.
-/
structure World where
  disk : Commonware.Runtime.Disk
  pending : List Commonware.Pending
  done : List (Nat × Commonware.Runtime.Reply)
  next : Nat
  tape : Nat → Nat
  pos : Nat
  trace : List Commonware.Event
  cells : List Commonware.CellSlot
  weak : Commonware.Weak.Mem Commonware.Val := Commonware.Weak.Mem.empty
  views : Commonware.Weak.Views := []

namespace World

/-- A world with an empty disk and no cell. The oracle answers `choices`, then 0 forever. -/
def init (choices : List Nat := []) : World :=
  { disk := .empty, pending := [], done := [], next := 0,
    tape := fun i => choices.getD i 0, pos := 0, trace := [], cells := [] }

/-- The next oracle answer and the world with the oracle advanced. -/
def draw (w : World) : Nat × World := (w.tape w.pos, { w with pos := w.pos + 1 })

/-- Answer `i` after the current position, without consuming it. -/
def peek (w : World) (i : Nat) : Nat := w.tape (w.pos + i)

/-- Skip `n` oracle answers. -/
def skip (w : World) (n : Nat) : World := { w with pos := w.pos + n }

/-- Append one event to the trace. -/
def emit (w : World) (e : Commonware.Event) : World := { w with trace := w.trace ++ [e] }

/-- The value stored at a thread-local static: that of its last `tls` event, if any. -/
def local? (w : World) (key : String) : Option Commonware.Val :=
  w.trace.reverse.findSome? fun
    | .tls k v => if k = key then some v else none
    | _ => none

/-- Store `v` at a thread-local static, when it is a value: one `tls` event. -/
def putLocal (w : World) (key : String) : Option Commonware.Val → World
  | none => w
  | some v => w.emit (.tls key v)

/-- The reply of a completed ticket. -/
def reply? (w : World) (t : Nat) : Option Commonware.Runtime.Reply :=
  (w.done.find? fun x => x.1 == t).map (·.2)

instance : Inhabited World := ⟨init⟩

instance : Repr World where
  reprPrec w _ :=
    "{ disk := " ++ repr w.disk ++ ", pending := " ++ repr w.pending ++ ", done := " ++
      repr w.done ++ ", pos := " ++ repr w.pos ++ ", cells := " ++ repr w.cells ++ " }"

end World
