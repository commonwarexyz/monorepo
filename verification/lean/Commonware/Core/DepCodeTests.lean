import Commonware.Core.DepCode
import Commonware.Differential.Async

/-!
# Tests of the check of dependency code without a model

The check of `Core/DepCode.lean` on the generated library, so that it reads something:

```text
 case                                          expected
 the stub of Index for Vec (commonware_utils)  its method is an item of depItems
 the cone of Differential/Async.lean           reaches the generated Writer::append_full_pages and
                                                 the model of FlatMap it runs, and no item
```
-/

namespace Commonware.DepCodeTests

open Lean Elab Command Commonware.TrustReport Commonware.BundleGuard

/-- Fails unless the checks of the module doc hold. -/
elab "#check_dep_code_tests" : command => do
  let env ← getEnv
  let stub := `commonware_utils.«alloc::vec::{impl#15}»
  let some ci := env.find? stub | throwError "{stub} is missing"
  let items := depItems env stub ci (tagsOf ci)
  unless items == #["\"<std::vec::Vec<T, A> as std::ops::Index<I>>::index\""] do
    throwError "depItems of {stub}: {items}"
  let roots := (env.constants.toList.filter fun (c, _) =>
    moduleOf env c == `Commonware.Differential.Async).map (·.1)
  let opens := fun c => (`Commonware).isPrefixOf (moduleOf env c)
  let cone := closure env false opens roots.toArray
  for c in [`commonware_runtime.utils.buffer.paged.writer.Writer.append_full_pages,
      `core.iter.adapters.flatten.instIteratorFlatMap] do
    unless cone.contains c do
      throwError "the cone of Differential/Async.lean does not reach {c}"
  let dep := depCode env cone
  unless dep.isEmpty do
    throwError "the cone of Differential/Async.lean reaches dependency code without a model: {dep}"

#check_dep_code_tests

end Commonware.DepCodeTests
