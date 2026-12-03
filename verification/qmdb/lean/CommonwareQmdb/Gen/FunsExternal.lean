-- Handwritten, not generated: the standard library functions that the extracted code calls and the
-- Aeneas library does not model. Trusted, like the library's own models; each follows the Rust
-- documentation of the function.
module
public import Aeneas
public import CommonwareQmdb.Gen.Types
public import CommonwareMerkle.Prelude
@[expose] public section
open Aeneas Aeneas.Std RustM ControlFlow Error
open commonware_verification_qmdb

/-- [alloc::vec::Vec::remove]: removes and returns the element at `index`, shifting the later
elements down; panics if `index` is at least the length. -/
@[rust_fun "alloc::vec::{alloc::vec::Vec<@T>}::remove"]
def alloc.vec.Vec.remove {T : Type _} (_A : Type _) (v : alloc.vec.Vec T) (index : Std.Usize) :
    RustM (T × alloc.vec.Vec T) :=
  if h : index.val < v.val.length then
    ok (v.val[index.val], .from (v.val.eraseIdx index.val)
      (by simp only [List.length_eraseIdx, h, ite_true]; scalar_tac))
  else
    fail .panic

/-- [alloc::vec::Vec::pop]: removes and returns the last element, or `None` if the vector is
empty. -/
@[rust_fun "alloc::vec::{alloc::vec::Vec<@T>}::pop"]
def alloc.vec.Vec.pop {T : Type _} (_A : Type _) (v : alloc.vec.Vec T) :
    RustM (Option T × alloc.vec.Vec T) :=
  match h : v.val.getLast? with
  | none => ok (none, v)
  | some last => ok (some last, .from v.val.dropLast
      (by simp only [List.length_dropLast]; scalar_tac))
