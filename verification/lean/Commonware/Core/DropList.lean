import Commonware.Core.BothLaws
import Commonware.Core.Drops
import Commonware.Core.Footprint
import Commonware.Core.Until

/-!
# Laws of cleanup lists

`M.withDrops` and `M.onDrops` (`Core/Drops.lean`) push a drop path as one stack entry per
destructor. A run that is not dropped passes the marks without running a cleanup, so every
`wp` fact about `m` holds of `M.withDrops cs m` (`erase_withDrops`, `wp_withDrops`). A
footprint judgment checks each cleanup (`within_withDrops`, `until_withDrops`).
-/

namespace M

variable {α β : Type}

/-- The scope of an await with a list of cleanups is only marks. -/
@[simp] theorem erase_withDrops (cs : List (M Unit)) (m : M α) :
    (withDrops cs m).erase = m.erase := by
  induction cs generalizing m with
  | nil => rfl
  | cons c cs ih => rw [withDrops_cons, ih, Commonware.M.erase_withDrop]

/-- The marks of an unstarted body are only marks. -/
@[simp] theorem erase_onDrops (cs : List (M Unit)) (m : M α) :
    (onDrops cs m).erase = m.erase := by
  unfold onDrops
  rw [M.erase_bind, erase_withDrops]
  exact M.ext fun _ => rfl

end M

namespace Commonware

variable {α β : Type}

/-- The cleanups an await owes run only when its future is dropped, never in a run. -/
@[simp, wp_simps] theorem wp_withDrops (cs : List (M Unit)) (m : M α) (Q : Post α)
    (w : World) : wp (M.withDrops cs m) Q w = wp m Q w := by
  rw [← wp_erase, M.erase_withDrops, wp_erase]

/-- What an unstarted body owns runs only when it is dropped, never in a run. -/
@[simp, wp_simps] theorem wp_onDrops (cs : List (M Unit)) (m : M α) (Q : Post α)
    (w : World) : wp (M.onDrops cs m) Q w = wp m Q w := by
  rw [← wp_erase, M.erase_onDrops, wp_erase]

/-- The scope of an await followed by more code. -/
@[simp, wp_simps] theorem wp_withDrops_bind (cs : List (M Unit)) (m : M α) (f : α → M β)
    (Q : Post β) (w : World) : wp (M.withDrops cs m >>= f) Q w = wp (m >>= f) Q w := by
  simp only [wp_bind, wp_withDrops]

end Commonware

namespace M

open Commonware

variable {α : Type} {A B : Eff → Prop}

/-- A drop inside the scope runs each cleanup, so each is in the footprint. -/
theorem within_withDrops {cs : List (M Unit)} {m : M α} (hc : ∀ c ∈ cs, c.Within A)
    (hm : m.Within A) : (M.withDrops cs m).Within A := by
  induction cs generalizing m with
  | nil => exact hm
  | cons c cs ih =>
    exact ih (fun d hd => hc d (List.mem_cons_of_mem c hd))
      (within_withDrop (hc c List.mem_cons_self) hm)

/-- The same for `Until`: each cleanup must be within the footprint. -/
theorem until_withDrops {P : α → Prop} {cs : List (M Unit)} {m : M α}
    (hc : ∀ c ∈ cs, c.Within A) (hm : m.Until A B P) : (M.withDrops cs m).Until A B P := by
  induction cs generalizing m with
  | nil => exact hm
  | cons c cs ih =>
    refine ih (fun d hd => hc d (List.mem_cons_of_mem c hd)) ?_
    exact fun n => .mark _ _ ((hc c List.mem_cons_self) n).toCleanup
      ((hm n).bind fun a ha => .mark _ _ trivial (.ret a ha))

end M

namespace Commonware

/-! ## What a drop runs, kernel-checked

Three destructors that log 1, 2 and 3. A drop of the future while it waits runs them in list
order. When the first panics, the second and third still run and the drop ends in a panic: the
order rustc's drop shim keeps. One entry that joins them with `*>` skips the rest.
-/

/-- A destructor that logs its number. -/
def dropLog (i : Nat) : M Unit := M.emit (.note "drop" [i])

/-- A destructor that panics. -/
def dropBoom : M Unit := M.panic

example (n : Nat) :
    (M.cancel (M.withDrops [dropLog 1, dropLog 2, dropLog 3] M.yield)).tree n =
      .op (.emit (.note "drop" [1])) fun _ => .op (.emit (.note "drop" [2])) fun _ =>
        .op (.emit (.note "drop" [3])) fun _ => .ret () := rfl

example (n : Nat) :
    (M.cancel (M.withDrops [dropBoom, dropLog 2, dropLog 3] M.yield)).tree n =
      .mark .unwind (.op (.emit (.note "drop" [2])) fun _ =>
        .mark .unwind (.op (.emit (.note "drop" [3])) fun _ => .panic)) := rfl

example (n : Nat) :
    (M.cancel (M.withDrop (dropBoom *> dropLog 2 *> dropLog 3) M.yield)).tree n = .panic := rfl

/-- A second panic while the drop unwinds aborts the process, as in Rust. -/
example (n : Nat) :
    (M.cancel (M.withDrops [dropBoom, dropLog 2, dropBoom] M.yield)).tree n =
      .mark .unwind (.op (.emit (.note "drop" [2])) fun _ => .mark .unwind .abort) := rfl

/-- An unpolled future drops what it owes, in list order. -/
example (n : Nat) :
    (M.cancel (M.onDrops [dropLog 1, dropLog 2] (M.yield : M Unit))).tree n =
      .op (.emit (.note "drop" [1])) fun _ => .op (.emit (.note "drop" [2])) fun _ =>
        .ret () := rfl

end Commonware


namespace Commonware.Prog

/-! ## What Rust does at a panic in a destructor while a panic unwinds

std lets a second panic start and unwind while a first one unwinds: `panic_count::increase`
asks for an abort only when the panic hook itself panics or `panic::always_abort` was called
(library/std/src/panicking.rs, `increase` and `panic_with_hook`). The abort comes from the call
site. rustc builds every drop of an unwind path, and every later part of a drop ladder that runs
after a part panicked, with `UnwindAction::Terminate(InCleanup)` (rustc_mir_build
builder/scope.rs, the drops of a drop tree; rustc_mir_transform elaborate_drop.rs, `Unwind`
"Already in an unwind path, any panic will cause an abort", and the unwind ladder of
`drop_ladder`; elaborate_drops.rs, a drop in a cleanup block). When an unwind leaves such a call,
codegen calls `core::panicking::panic_in_cleanup`, which aborts with "panic in a destructor
during cleanup". So the process aborts when a panic LEAVES a drop called from a cleanup block,
not at the second panic: inside that call the value's drop glue is a function with unwind paths
of its own, and its later parts still drop first.

```text
 Rust                                              Core
 one drop called from a cleanup block              one stack entry (Prog.unwindAll)
 the parts of one value (drop glue: a struct,      one entry, (runAll parts).toCleanup
   a tuple, a slice, a select!'s branch tuple)       (M.dropParts)
 the cleanup chain of one function or one          the entries of one list (M.withDrops,
   suspension point                                  M.onDrops, M.unwinding)

 rustc nightly-2026-11-12, Core/UnwindTests.lean:
 a tuple (b1, b2, n3) dropped                      1 2 abort         three entries
 a tuple (b1, (b2, n3)) dropped                    1 2 3 abort       (b2, n3) is one entry
 x panics, then the pair (b1, n2) drops            x 1 2 abort       the pair is one entry
```

A panic in an entry that runs while the stack unwinds aborts once that entry is left, after the
entry ran its own rest (`joined_entry_unwinds_further`). Two entries of one chain abort at the
second panic. Neither single entry nor list fits both shapes (`no_joined_entry`): the grouping
of drops into entries must be rustc's call structure.
-/

/-! ## Why a lent list is one function per destructor

A body that lends a value by &mut hands its own drops to the future it awaits as `lent`, one
stack entry per destructor. Those drops are the chain of the lender's suspension point: each is
its own call in Rust, and a panic that leaves one of them while an unwind runs aborts at once.
When the lender reaches the value through a write-back that runs code, the entries need that
code first. Running the write-back and then the whole list as ONE entry is exact for a drop that
starts normally (`runAll_joined`) and wrong while a panic unwinds: one entry is one call, a
nested value that still runs the rest of its list after a panic and only then aborts
(`joined_entry_unwinds_further`). That is right for a value with parts of its own (a dropped
future, a struct, the tuple of a select) and wrong for the lender's chain. No single entry is
right in both cases (`no_joined_entry`). So generated code types `lent` as
`List (X → M Unit)`, and each entry replays the write-back itself.

These laws compare trees without their marks (`Prog.erase`): a cleanup keeps no mark, so the
entries of a joined list carry no `Mark.unwind` of their own. That matters only inside std's
panic hook (`Std.Fmt.hookTree`).
-/

/-- A destructor that logs its number, as a cleanup. -/
def dropNote (i : Nat) : Cleanup := .op (.emit (.note "drop" [i])) fun _ => .done

/-- A cleanup built from `c.andThen x y` continues with `k` and `kp` as `x` and `y` do. -/
theorem toCleanup_andThen_andThen (c : Cleanup) (x y k kp : Prog Unit) :
    ((c.andThen x y).toCleanup).andThen k kp =
      c.andThen (x.toCleanup.andThen k kp) (y.toCleanup.andThen k kp) := by
  induction c with
  | op e f ih => simp only [Cleanup.andThen, toCleanup, ih]
  | _ => rfl

/-- A cleanup run without the marks of what follows it: the marks of the rests dropped. -/
theorem erase_andThen (c : Cleanup) (k kp : Prog Unit) :
    (c.andThen k kp).erase = c.andThen k.erase kp.erase := by
  induction c with
  | op e f ih => simp only [Cleanup.andThen, erase, ih]
  | _ => rfl

/-- An entry of an unwind without its marks is the cleanup run before its unmarked rests. -/
theorem erase_unwindStep (c : Cleanup) (k kp : Prog Unit) :
    (c.unwindStep k kp).erase = c.andThen k.erase kp.erase := by
  cases c with
  | done => rfl
  | div => rfl
  | _ => exact erase_andThen _ k kp

/-- An entry of an unwind as a cleanup: the cleanup run before its rests, without marks. -/
theorem toCleanup_unwindStep (c : Cleanup) (k kp : Prog Unit) :
    (c.unwindStep k kp).toCleanup = (c.andThen k kp).toCleanup := by
  cases c <;> rfl

/-- The rest of a list unwound as one entry, then the stack `s`: the entries one by one, up to
the marks where an unwind starts, which a cleanup does not keep. -/
theorem unwindAll_joined (cs s : List Cleanup) :
    ((unwindAll cs).toCleanup).andThen (runAll s).erase (unwindAll s).erase =
      (unwindAll (cs ++ s)).erase := by
  induction cs with
  | nil => rfl
  | cons c cs ih =>
    simp only [unwindAll, toCleanup_unwindStep, toCleanup_andThen_andThen, List.cons_append,
      erase_unwindStep, ih]
    rfl

/-- A list of cleanups run as one stack entry, in a drop that starts normally, runs as the
entries one by one would, up to the marks where an unwind starts. -/
theorem runAll_joined (cs s : List Cleanup) :
    (runAll ((runAll cs).toCleanup :: s)).erase = (runAll (cs ++ s)).erase := by
  show (((runAll cs).toCleanup).andThen (runAll s) (unwindAll s)).erase =
    (runAll (cs ++ s)).erase
  rw [erase_andThen]
  induction cs with
  | nil => rfl
  | cons c cs ih =>
    simp only [runAll, toCleanup_andThen_andThen, ih, unwindAll_joined, List.cons_append,
      erase_andThen]

/-- While a panic unwinds, one entry that drops two parts differs from two entries. The one
entry is Rust's drop glue of a value with two parts, called from a cleanup block: after the
first part panics, the second part still drops, and the abort comes when the unwind leaves the
glue (Rust log x 1 2 abort, `UnwindTests.unwind_drops_pair`). The two entries are two drops of
one cleanup chain: the second panic aborts at once. -/
theorem joined_entry_unwinds_further :
    unwindAll [(runAll [.panic, dropNote 2]).toCleanup] =
        .mark .unwind (.op (.emit (.note "drop" [2])) (fun _ => .abort)) ∧
      unwindAll [.panic, dropNote 2] = .mark .unwind .abort :=
  ⟨rfl, rfl⟩

/-- No single stack entry runs the cleanups `[panic, log 2]` as two entries do, both in a
drop that starts normally and in one that runs while a panic unwinds. So a chain of separate
drop calls stays a list of entries, and the parts of one value are one entry. -/
theorem no_joined_entry :
    ¬ ∃ c : Cleanup, (runAll [c]).erase = (runAll [.panic, dropNote 2]).erase ∧
      (unwindAll [c]).erase = (unwindAll [.panic, dropNote 2]).erase := by
  rintro ⟨c, h1, h2⟩
  cases c <;> simp [runAll, unwindAll, Cleanup.andThen, Cleanup.unwindStep, dropNote, erase]
    at h1 h2

end Commonware.Prog


/-! ## The drop of a value with parts

`M.dropParts cs` drops the parts of one value, one stack entry each. A part that does not
panic runs as the first step of a sequence (`wp_dropParts_cons`), so a proof over drops that do
not panic reads the drop of a value with parts as the drops of its parts in order. A footprint
judgment checks each part (`within_dropParts`).
-/

namespace Commonware.Prog

/-- A cleanup made from `p` that does not panic from `w` runs as `p`, then `k`. -/
theorem run_toCleanup_andThen (p k kp : Prog Unit) (w : World) (h : p.run w ≠ .panic) :
    (p.toCleanup.andThen k kp).run w = (p.bind fun _ => k).run w := by
  induction p generalizing w with
  | panic => exact absurd rfl h
  | op e f ih =>
    rw [toCleanup, Cleanup.andThen, bind_op, run_op, run_op]
    rw [run_op] at h
    split
    · next r w' heq => rw [heq] at h; exact ih r w' h
    · rfl
    · rfl
  | mark m p ih => exact ih w h
  | _ => rfl

/-- Erasing the marks of a tree twice is erasing them once. -/
theorem erase_erase {α : Type} (p : Prog α) : p.erase.erase = p.erase := by
  induction p with
  | op e k ih => simp only [erase, ih]
  | mark m p ih => exact ih
  | _ => rfl

end Commonware.Prog

namespace M

open Commonware

variable {A : Eff → Prop}

/-- Erasing the marks of a computation twice is erasing them once. -/
theorem erase_erase {α : Type} (m : M α) : m.erase.erase = m.erase :=
  M.ext fun n => Prog.erase_erase (m.tree n)

/-- Marks have no effect: a computation without them has the same outcome. -/
@[simp] theorem result_erase {α : Type} (m : M α) (w : World) : m.erase.result w = m.result w := by
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    have he : m.erase.run n w = m.run n w := Prog.run_erase _ _
    rw [M.result_eq_run m.erase w n (he ▸ hn), M.result_eq_run m w n hn, he]
  · have hd : ∀ n, m.run n w = .div := fun n =>
      Classical.byContradiction fun hc => hex ⟨n, hc⟩
    have he : ∀ n, m.erase.run n w = .div := fun n =>
      (Prog.run_erase (m.tree n) w).trans (hd n)
    rw [M.result_eq_div _ w he, M.result_eq_div m w hd]

@[simp] theorem dropParts_nil : dropParts [] = pure () := M.ext fun _ => rfl

/-- A part that runs no code is no stack entry. -/
@[simp] theorem dropParts_pure_cons (cs : List (M Unit)) :
    dropParts ((pure () : M Unit) :: cs) = dropParts cs := M.ext fun _ => rfl

/-- A part that runs no code after the first is no stack entry either. -/
@[simp] theorem dropParts_cons_pure (c : M Unit) (cs : List (M Unit)) :
    dropParts (c :: (pure () : M Unit) :: cs) = dropParts (c :: cs) := M.ext fun _ => rfl

/-- The drop of a value of one part is that part, without its marks. -/
@[simp] theorem dropParts_single (c : M Unit) : dropParts [c] = c.erase := M.ext fun n => by
  show Prog.runAll [(c.tree n).toCleanup] = (c.tree n).erase
  induction c.tree n with
  | ret a => rfl
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k ih =>
    show Cleanup.andThen (.op e fun r => (k r).toCleanup) (.ret ()) .panic = _
    simp only [Cleanup.andThen, Prog.erase]
    congr 1
    funext r
    exact ih r
  | mark m p ih => exact ih

/-- A drop of parts whose first part does not panic runs that part, then the rest. -/
theorem result_dropParts_cons (c : M Unit) (cs : List (M Unit)) (w : World)
    (h : c.result w ≠ .panic) :
    (dropParts (c :: cs)).result w = (c >>= fun _ => dropParts cs).result w := by
  refine result_congr fun n => ?_
  have hn : (c.tree n).run w ≠ .panic := by
    show c.run n w ≠ .panic
    rcases run_eq_result_or_div c w n with h' | h'
    · rw [h']
      intro hc
      cases hc
    · rw [h']
      exact h
  exact Prog.run_toCleanup_andThen (c.tree n) (Prog.runAll (stackAt cs n))
    (Prog.unwindAll (stackAt cs n)) w hn

/-- The drop of a value whose first part does not panic: that part, then the other parts.
Premise: the first part ends normally in a world where the drop of the rest meets `Q`, or
crashes or diverges as `Q` allows. It never panics. -/
theorem wp_dropParts_cons {c : M Unit} {cs : List (M Unit)} {Q : Post Unit} {w : World}
    (h : wp c
      { ok := fun _ w' => wp (dropParts cs) Q w', panic := False, crash := Q.crash,
        div := Q.div } w) :
    wp (dropParts (c :: cs)) Q w := by
  have hne : c.result w ≠ .panic := fun e => by
    rw [wp_def, e] at h
    exact h
  rw [wp_def, result_dropParts_cons c cs w hne, ← wp_def, wp_bind]
  exact wp_mono h (fun _ _ hq => hq) (fun hp => hp.elim) (fun _ hq => hq) id

/-- The drop of a value of two parts whose first part does not panic from `w`: that part, then
the second, as a sequence. -/
theorem wp_dropParts_two {a b : M Unit} {Q : Post Unit} {w : World} (h : a.result w ≠ .panic) :
    wp (dropParts [a, b]) Q w = wp (a >>= fun _ => b) Q w := by
  have hb : Q.bind (fun (_ : Unit) => b.erase) = Q.bind (fun (_ : Unit) => b) := by
    simp only [Post.bind, wp_erase]
  rw [wp_def, result_dropParts_cons a [b] w h, ← wp_def, dropParts_single, wp_bind, wp_bind, hb]

/-- A drop of a value runs the drop of each part, so each is in the footprint. -/
theorem within_dropParts {cs : List (M Unit)} (hc : ∀ c ∈ cs, c.Within A) :
    (dropParts cs).Within A := fun n => by
  refine Prog.Within.runAll fun c hmem => ?_
  obtain ⟨d, hd, rfl⟩ := List.mem_map.mp hmem
  exact ((hc d hd) n).toCleanup

end M
