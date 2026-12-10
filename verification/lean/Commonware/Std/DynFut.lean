import Commonware.Core.DynFut
import Commonware.Std.CoreData

/-!
# The destructor of a stored future

A stored future (Core/DynFut.lean) is dropped where its program stands: `M.cancel` runs the
cleanups that the program owes there. One never polled owes the drops of its captures, which a
generated async body pushes before its first node, so its drop runs those. One that finished
owes nothing. This is the drop of the box in Rust: the drop of the coroutine in the state it is
in (rustc's drop shim of the coroutine).
-/

namespace Commonware

/-- The drop of a `Pin<Box<dyn Future<Output = T>>>` that is a stored future: its program,
cancelled where it stands. -/
instance DynFut.instDestruct {T : Type} [DynTable T] : core.marker.Destruct (DynFut T) :=
  ⟨DynFut.drop⟩

end Commonware
