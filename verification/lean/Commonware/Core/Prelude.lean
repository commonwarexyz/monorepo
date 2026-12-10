import Commonware.Core.World
import Commonware.Core.Prog
import Commonware.Core.Monad
import Commonware.Core.Loop
import Commonware.Core.Conc
import Commonware.Core.Scalars
import Commonware.Core.Ops
import Commonware.Core.Result
import Commonware.Core.Fix

/-!
# Prelude of extracted code

Importing this module gives every name of DESIGN.md section 4.

```text
 World.lean    World, World.init, Commonware.Event
 Prog.lean     Commonware.Prog, Commonware.Eff: programs as trees of effects, scope marks
 Monad.lean    M, M.panic, M.unreachable, massert, Future, Future.await,
               M.draw, M.emit, M.issue, M.wait, M.poll
 Loop.lean     rustLoop
 Conc.lean     Future.poll, Future.ofPoll, Future.join, Future.select (in-task, poll by
               poll), M.both, M.join, M.select, M.joinAll, M.joinUntil (tasks interleaved),
               M.onDrop, M.withDrop, M.cancel (what a dropped future runs)
 Scalars.lean  U8..U64, Usize, I8..I64, Isize, Commonware.RInt
 Ops.lean      T.add, T.sub, T.mul, T.div, T.rem, comparisons, casts
 Result.lean   core.result.Result, Commonware.Erased
 Fix.lean      M.fix, M.FMono, fmono_step: functions that reach themselves
```

The interpreter (`Exec.lean`, `Run.lean`) and the proof layer are separate imports.
-/
