module

public import Aeneas

/-! The Aeneas build that extracts this crate names its result monad `RustM`. This makes it the
Aeneas library's `Result`. -/

@[expose] public section

namespace Aeneas.Std
abbrev RustM := Result
namespace RustM
export Aeneas.Std.Result (ok fail)
end RustM
end Aeneas.Std
