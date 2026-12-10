import Commonware.Core.AtomicLaws
import Commonware.Core.RawPtr

/-!
# Reference counts

The two halves of every reference count of the standard library and of `bytes`: one
step that adds a reference, and one step that removes one and says whether it was the last.

```text
 Count.retain c    fetch_add 1     old 0: ub (the count was freed)
                                   old > isize::MAX: abort
                                   otherwise: ()
 Count.release c   fetch_sub 1     old 0: ub
                                   otherwise: true exactly when old was 1
```

Rust: `Arc::clone` and `Arc::drop` (alloc `sync.rs`), `shallow_clone_arc` and
`release_shared` of `bytes` 1.12.1. Each is one atomic step, so no other task runs between
the read of the old count and the write of the new one. The memory ordering plays no part:
every effect of Core is sequentially consistent.

The laws here are of one task alone, from a known count (`wp_*_of_holds`). Std/CountRG.lean has
the laws while other tasks run.
-/

namespace Commonware.Std.Count

open Commonware Commonware.Sync
open Commonware.Raw (isizeMax)

/-- `Arc::clone`, `Bytes::clone`: one `fetch_add`. An old count of 0 is a freed allocation,
and one above `isize::MAX` aborts the process. -/
def retain (c : Atomic Usize) : M Unit := do
  let old ← c.fetch_add ⟨1⟩
  if old.val.toNat = 0 then M.ub
  else if old.val.toNat > isizeMax then M.abort
  else pure ()

/-- `Arc::drop`, `Bytes::drop`: one `fetch_sub`. True when the count went from 1 to 0: the
caller then releases what the count kept. An old count of 0 is a freed allocation. -/
def release (c : Atomic Usize) : M Bool := do
  let old ← c.fetch_sub ⟨1⟩
  if old.val.toNat = 0 then M.ub
  else pure (old.val.toNat = 1)

/-- The count after a retain from `n`. -/
def up (n : Usize) : Usize := Atomic.wrapAdd n ⟨1⟩

/-- The count after a release from `n`. -/
def down (n : Usize) : Usize := Atomic.wrapSub n ⟨1⟩

theorem toInt_usize (n : Usize) : RInt.toInt n = (n.val.toNat : Int) := rfl

theorem up_toNat {n : Usize} (h : n.val.toNat ≤ isizeMax) :
    (up n).val.toNat = n.val.toNat + 1 := by
  have h1 : RInt.toInt (⟨1⟩ : Usize) = 1 := rfl
  have hr : RInt.InRange Usize (RInt.toInt n + RInt.toInt (⟨1⟩ : Usize)) := by
    rw [h1, toInt_usize]
    simp only [isizeMax] at h
    exact ⟨by show (0 : Int) ≤ _; omega, by show _ ≤ (2 ^ 64 - 1 : Int); omega⟩
  have := Atomic.toInt_wrapAdd n ⟨1⟩ hr
  simp only [up]
  generalize Atomic.wrapAdd n ⟨1⟩ = v at this ⊢
  rw [h1, toInt_usize, toInt_usize] at this
  omega

theorem down_toNat {n : Usize} (h : 0 < n.val.toNat) :
    (down n).val.toNat = n.val.toNat - 1 := by
  have h1 : RInt.toInt (⟨1⟩ : Usize) = 1 := rfl
  have hr : RInt.InRange Usize (RInt.toInt n + -RInt.toInt (⟨1⟩ : Usize)) := by
    rw [h1, toInt_usize]
    have := n.val.toNat_lt
    exact ⟨by show (0 : Int) ≤ _; omega, by show _ ≤ (2 ^ 64 - 1 : Int); omega⟩
  have := RInt.toInt_ofInt_of_inRange (T := Usize) hr
  simp only [down, Atomic.wrapSub]
  generalize (RInt.ofInt (RInt.toInt n + -RInt.toInt (⟨1⟩ : Usize)) : Usize) = v at this ⊢
  rw [h1, toInt_usize, toInt_usize] at this
  omega

/-! ## One task alone -/

variable {w : World} {c : Atomic Usize} {n : Usize} {l : LockState}

/-- `retain` on a known count: ub at 0, abort above `isize::MAX`, else one more. -/
theorem wp_retain_of_holds (h : w.Holds c.id n l) (Q : Post Unit) :
    wp (retain c) Q w =
      if n.val.toNat = 0 then False
      else if n.val.toNat > isizeMax then Q.crash (w.setCell c.id ⟨Cell.enc (up n), l⟩)
      else Q.ok () (w.setCell c.id ⟨Cell.enc (up n), l⟩) := by
  unfold retain
  rw [wp_bind, Atomic.wp_fetch_add_of_holds h]
  by_cases h0 : n.val.toNat = 0 <;> by_cases h1 : n.val.toNat > isizeMax <;>
    simp [h0, h1, up]

/-- `release` on a known count: ub at 0, else one less, and true exactly from 1. -/
theorem wp_release_of_holds (h : w.Holds c.id n l) (Q : Post Bool) :
    wp (release c) Q w =
      if n.val.toNat = 0 then False
      else Q.ok (decide (n.val.toNat = 1)) (w.setCell c.id ⟨Cell.enc (down n), l⟩) := by
  unfold release
  rw [wp_bind, Atomic.wp_fetch_sub_of_holds h]
  by_cases h0 : n.val.toNat = 0 <;> simp [h0, down]

end Commonware.Std.Count
