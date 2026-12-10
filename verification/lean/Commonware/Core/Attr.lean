import Commonware.Core.SorryGuard
import Lean

/-!
# Simp sets of the proof layer

- `wp_simps`: rules that push `wp` through one construct of extracted code.
- `rint_simps`: rules that turn integer facts into linear arithmetic over `RInt.toInt`.
-/

/-- Rules that push `Commonware.wp` through one construct of extracted code. -/
register_simp_attr wp_simps

/-- Rules that turn Rust integer facts into linear arithmetic over `RInt.toInt`. -/
register_simp_attr rint_simps
