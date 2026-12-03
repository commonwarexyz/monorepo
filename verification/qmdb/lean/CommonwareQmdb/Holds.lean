import CommonwareMerkle.Check
import CommonwareQmdb.Walk
import CommonwareQmdb.Index

/-! # The theorems that `#check_claims` requires

`<claim>.holds` for each claim of `spec::claims`, from the proofs in `Walk.lean` and `Index.lean`. Checked;
nothing here is trusted. Like `Check.lean`, which it imports, this file is not a module.
-/

open Aeneas Aeneas.Std Result

namespace commonware_verification_qmdb.spec

/-- A program that satisfies a postcondition `r = true` returns `ok true`. -/
theorem ok_true {m : Result Bool} (h : m ⦃ r => r = true ⦄) : m = ok true := by
  cases m <;> simp_all

namespace claims

theorem floor_walk.holds : claim% floor_walk := by
  intro floor tip entries skips active stops
  exact ok_true (floor_walk_true floor tip entries skips active stops)

end claims
end commonware_verification_qmdb.spec

namespace commonware_verification_qmdb.index_spec.claims

theorem chain_visits.holds : claim% chain_visits := by
  intro head chain
  exact ok_true (chain_visits_true head chain)

theorem translated_get.holds : claim% translated_get := by
  intro head chain keys key
  exact ok_true (translated_get_true head chain keys key)

theorem held_after.holds : claim% held_after := by
  intro head chain keys key new
  exact ok_true (held_after_true head chain keys key new)

end commonware_verification_qmdb.index_spec.claims
