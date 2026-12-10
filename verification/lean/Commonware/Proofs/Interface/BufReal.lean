import Commonware.Proofs.BufRealClauses

/-!
# The generated buffer types meet their interface

`realSpec` is the instance of `Buf.Spec` (`Interface/BufClauses.lean`) at the generated
`IoBuf` and `IoBufs` (`realOps`). Its clauses come from `BufRealClauses.lean`, each from a law
of `Std/BufferLaws.lean`. Its choice: `Own` says that the held buffers are valid together and
that each shows its bytes, fewer than `2 ^ 63`.
-/

namespace Commonware.Proofs.Interface.Buf.Real

/-- The generated `IoBuf` and `IoBufs` meet the interface of `Interface/BufClauses.lean`,
in every world. -/
noncomputable def realSpec : Spec realOps where
  Own := RealOwn
  own_shows := own_shows_clause
  own_perm := own_perm_clause
  own_nil := own_nil_clause
  copy_spec := copy_clause
  len_spec := len_clause
  slice_spec := slice_clause
  dropBuf_spec := dropBuf_clause
  empty_spec := empty_clause
  fromBuf_spec := fromBuf_clause
  append_spec := append_clause
  bufsLen_spec := bufsLen_clause
  dropBufs_spec := dropBufs_clause

end Commonware.Proofs.Interface.Buf.Real
