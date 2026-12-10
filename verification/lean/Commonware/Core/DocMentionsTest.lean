import Commonware.Core.DocMentions

/-!
# Tests of the check of the names that the pages mention

`missing` reports a stale mention of each kind, and nothing on a page whose mentions all exist.
-/

namespace Commonware.DocMentions

open Lean Elab Command

run_cmd do
  let t ← loadTree
  let stale := "A page that names Core/NoSuchFile.lean, the key `no_such_key` of targets.toml, " ++
    "the declaration Commonware.NoSuch.decl and DESIGN.md section 99.\n"
  let found := (missing t stale).map (·.2)
  unless found.size == 4 do
    throwError "doc mentions: a page with four stale mentions gave {found}"
  let fine := "A page that names Core/DeclWalk.lean, the key `quiet_drop` of targets.toml, " ++
    "the declaration Commonware.DeclWalk.refsAll and DESIGN.md section 4.4.\n"
  let found := (missing t fine).map (·.2)
  unless found.isEmpty do
    throwError "doc mentions: a page whose mentions exist gave {found}"

end Commonware.DocMentions
