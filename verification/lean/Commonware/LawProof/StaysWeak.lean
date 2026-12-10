import Commonware.LawProof.WeakViews
import Commonware.LawProof.CloneLawAlways
import Commonware.LawProof.DropBuf

/-!
# The weak memory and the thread views across a buffer call

`Stays` (`Vocab.lean`, as `Std/BufferLaws.lean`) says that the weak memory and the thread views are
unchanged. Buffer code never changes them: its effects are cell operations and draws, and only a
weak effect writes them (`always_sameWeak`). So every `Stays` fact about a buffer call holds with
those two clauses, and a `wp` fact about a call whose `X_within` holds also keeps both in the world
of every return and crash:

```text
 from          and              gives                    by
 wp m Q w      m.Within BufEff  wp m (weakPost Q w) w    wp_sameWeak
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- `Q` with the weak memory and the views of `w` on every return and every crash. -/
def weakPost {α : Type} (Q : Post α) (w : World) : Post α where
  ok a w' := Q.ok a w' ∧ SameWeak w w'
  panic := Q.panic
  crash w' := Q.crash w' ∧ SameWeak w w'
  div := Q.div

/-- A `wp` fact about a call with buffer effects only also keeps the weak memory and the views
in the world of a return or a crash. -/
theorem wp_sameWeak {α : Type} {m : M α} {Q : Post α} {w : World} (hm : m.Within BufEff)
    (h : wp m Q w) : wp m (weakPost Q w) w := by
  have ha := always_sameWeak (w := w) hm
  unfold wp at h ⊢
  cases hr : m.result w with
  | ok a w' => rw [hr] at h; exact ⟨h, ha.result_ok hr⟩
  | panic => rw [hr] at h; exact h
  | ub => rw [hr] at h; exact h.elim
  | crash w' => rw [hr] at h; exact ⟨h, ha.result_crash hr⟩
  | div => rw [hr] at h; exact h

end Commonware.LawProof
