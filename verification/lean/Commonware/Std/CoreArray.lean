import Commonware.Std.FnState

/-!
# `core::array::from_fn`

`core::array::from_fn`: "Creates an array of type `[T; N]` where each element `T` is the
returned value from `cb` using that element's index." and "The array is generated in
ascending index order, starting from the front and going towards the back."

A callable with state is an `FnSt` (Std/FnState.lean). `from_fn'lend` calls it at
`0, 1, .., N - 1` in that order, threads its state through the calls, drops it after the last
call and returns it, from which the caller reads a borrowed place back.

```text
 Rust   core::array::from_fn(|_| buf.get_u64())      buf : &mut impl Buf
 Lean   let (a, c) ← core.array.from_fn'lend (T := U64) (N := N) c
        let buf ← Lends.lends c
```

A panic of the closure unwinds through `try_from_fn_erased` (core/src/array/mod.rs 915-930):
its `Guard` drops the elements made so far as a slice, each its own stack entry, then the
generator drops, which drops the callable. The model drops the callable there, as the call left
it: the call gets that drop as its lent (Std/FnState.lean). It does not drop the elements made
so far: the extractor binds no destructor at a call of a `'lend` model, so the model has none
for `T`. That is exact where `T`'s drop runs no code (the integers of the generated callers,
codec `read_array`).
-/

namespace Commonware.Std.ArrayFromFn

open Commonware.Std

/-- The calls at indices `i, i + 1, ..`, `n` of them, after the elements `made`: all the
results in index order, and the callable after the last call. A panic of a call drops the
callable (see the module doc for the elements made so far). -/
def callsFrom {S T : Type} (f : FnSt S (S → Usize → M (T × S))) (i : Nat) (made : List T) :
    Nat → M (List T × FnSt S (S → Usize → M (T × S)))
  | 0 => pure (made, f)
  | n + 1 => do
    let (x, f) ← FnSt.run f ⟨i.toUInt64⟩ (lent := [fun f => f.dropNow])
    callsFrom f (i + 1) (made ++ [x]) n

end Commonware.Std.ArrayFromFn

/-- `core::array::from_fn` with a callable that has state: the callable at every index from `0`
to `N - 1` in ascending order, its state threaded through the calls, then its drop
(`try_from_fn_erased` drops the generator after the last call). A panic of a call drops the
callable (`callsFrom`). -/
def core.array.from_fn'lend {T : Type} {N : Usize} {S : Type}
    (f : Commonware.Std.FnSt S (S → Usize → M (T × S))) :
    M (Array T × Commonware.Std.FnSt S (S → Usize → M (T × S))) := do
  let (xs, f) ← Commonware.Std.ArrayFromFn.callsFrom f 0 [] N.val.toNat
  f.dropNow
  pure (xs.toArray, f)

theorem core.array.from_fn'lend_eq {T : Type} {N : Usize} {S : Type}
    (f : Commonware.Std.FnSt S (S → Usize → M (T × S))) :
    core.array.from_fn'lend (T := T) (N := N) f = (do
      let (xs, f) ← Commonware.Std.ArrayFromFn.callsFrom f 0 [] N.val.toNat
      f.dropNow
      pure (xs.toArray, f)) := rfl
