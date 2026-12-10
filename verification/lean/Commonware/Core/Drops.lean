import Commonware.Core.Conc

/-!
# Cleanups as one stack entry per destructor

A future dropped at a suspension point drops what it holds there, one value after the other
(rustc's drop shim of the coroutine: each drop has an unwind edge to the drops after it). When
one destructor panics, the ones after it still run, and a second panic aborts. `Prog.runAll`
does exactly that across stack entries. So generated code pushes a drop path as one entry per
destructor.

```text
 M.withDrops [d1, d2, d3] m      pushes d3, then d2, then d1, then runs m
 a drop while m waits            d1, d2, d3        d1 panics: d2 and d3 still run, then panic
 M.withDrop (d1 *> d2 *> d3) m   one entry         d1 panics: d2 and d3 are skipped
```

A future that holds a value its awaiting body lent it by &mut takes the drops of that body as
`lent : List (X → M Unit)`: one function per destructor, applied at each suspension to the value
the future holds there, each its own entry. The number of entries never depends on the value,
so a body that reaches the lent value through a write-back that runs code replays it inside each
entry (`Prog.no_joined_entry` in `Core/DropList.lean` shows why one joined entry cannot).

The laws are in `Core/DropList.lean`.
-/

namespace M

variable {α : Type}

/--
`m`, owing the cleanups `cs` while it runs, each its own stack entry. A drop of the future
while `m` waits runs the head of `cs` first.
-/
def withDrops : List (M Unit) → M α → M α
  | [], m => m
  | c :: cs, m => withDrops cs (M.withDrop c m)

/-- The future `m`, owing the cleanups `cs` until its first poll, each its own entry. -/
def onDrops (cs : List (M Unit)) (m : M α) : M α :=
  withDrops cs (M.mark .here) >>= fun _ => m

@[simp] theorem withDrops_nil (m : M α) : withDrops [] m = m := rfl

@[simp] theorem withDrops_cons (c : M Unit) (cs : List (M Unit)) (m : M α) :
    withDrops (c :: cs) m = withDrops cs (M.withDrop c m) := rfl

end M
