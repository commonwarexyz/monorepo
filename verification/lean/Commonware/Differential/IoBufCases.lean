import Commonware.Differential.Pure

/-!
# Thirteen programs over the generated buffer types

The Lean side of `differential/src/pure/iob.rs`. Each program makes the calls of its Rust
program in the same order, each a generated function of `runtime/src/iobuf`, and drops each
handle where the Rust program drops it, with the generated destructor. Bytes are read back from
memory (`ioBufBytes`), so a byte that is dead or never written is undefined behaviour, which no
Rust result matches. `k` is `(a + b) mod (len + 2)`, as in the Rust program.
-/

namespace Commonware.Differential.Pure

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- A `usize` argument from a number. -/
def usz (n : Nat) : Usize := ⟨n.toUInt64⟩

/-- `unique <bytes>` when the generated `try_into_mut` gives the buffer, else `shared <bytes>`.
The handle is dropped either way. -/
def tryMut (b : IoBuf) : M (List String) := do
  match ← IoBuf.try_into_mut b with
  | .Ok m => do
    let t ← ioBufMutBytes m
    core.mem.drop_glue m
    pure ["unique", hexOf t]
  | .Err b => do
    let t ← ioBufBytes b
    core.mem.drop_glue b
    pure ["shared", hexOf t]

/-- Three chunks of `data`, cut at `a` and `b`. -/
def three (data : Array U8) (a b : Nat) : M IoBufs := do
  let n := data.size
  let i := min (min a n) (min b n)
  let j := max (min a n) (min b n)
  let bufs ← IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from»
    (← IoBuf.copy_from_slice (data.extract 0 i))
  let (_, bufs) ← IoBufs.append bufs (← IoBuf.copy_from_slice (data.extract i j))
  let (_, bufs) ← IoBufs.append bufs (← IoBuf.copy_from_slice (data.extract j n))
  pure bufs

/-- Drop the handles of `held` at the positions the bits of `bits` give until one is left,
as the loop of program 7 does. -/
def dropDown (held : Array IoBuf) (bits : Nat) : Nat → M (Array IoBuf)
  | 0 => pure held
  | fuel + 1 => do
    if held.size ≤ 1 then return held
    let i := bits % held.size
    match held[i]? with
    | some h => core.mem.drop_glue h
    | none => pure ()
    dropDown (held.eraseIdx! i) (bits / 2) fuel

/-- The tokens of program `p` after `ok`. -/
def iobProgram (p : Nat) (data : Array U8) (a b : Nat) : M (List String) := do
  let k := (a + b) % (data.size + 2)
  match p with
  | 0 => do
    let x ← IoBuf.copy_from_slice data
    let (y, x) ← IoBuf.split_to x (usz a)
    let t := [hexOf (← ioBufBytes y), hexOf (← ioBufBytes x)]
    core.mem.drop_glue y
    core.mem.drop_glue x
    pure t
  | 1 => do
    let x ← IoBuf.copy_from_slice data
    let c ← IoBuf.Clone.clone x
    let (y, c) ← IoBuf.split_to c (usz a)
    core.mem.drop_glue x
    let head := hexOf (← ioBufBytes y)
    let u ← tryMut c
    core.mem.drop_glue y
    pure (head :: u)
  | 2 => do
    let bufs ← three data a b
    let count ← IoBufs.chunk_count bufs
    let (got, bufs) ← IoBufs.Buf.copy_to_bytes bufs (usz k)
    let t := [toString count.val, hexOf (← rawBytesBytes got), hexOf (← bufsBytes bufs)]
    core.mem.drop_glue got
    core.mem.drop_glue bufs
    pure t
  | 3 => do
    let bufs ← three data a b
    let (_, bufs) ← IoBufs.Buf.advance bufs (usz k)
    let t := [toString (← IoBufs.len bufs).val, hexOf (← bufsBytes bufs)]
    core.mem.drop_glue bufs
    pure t
  | 4 => do
    let r ← IoBufs.coalesce (← three data a b)
    let t := [hexOf (← ioBufBytes r)]
    core.mem.drop_glue r
    pure t
  | 5 => do
    let x ← IoBuf.copy_from_slice data
    let c ← if b % 2 = 0 then some <$> IoBuf.Clone.clone x else pure none
    let m ← IoBufMut.From_commonware_runtime_iobuf_buf_IoBuf.«from» x
    match c with
    | some c => core.mem.drop_glue c
    | none => pure ()
    let t := [hexOf (← ioBufMutBytes m), toString m.len.val, toString (← IoBufMut.capacity m).val]
    core.mem.drop_glue m
    pure t
  | 6 => do
    let x ← IoBuf.copy_from_slice data
    let c ← IoBuf.Clone.clone x
    let first ← match ← IoBuf.try_into_mut x with
      | .Ok m => do
        let t ← ioBufMutBytes m
        core.mem.drop_glue m
        pure ["unique", hexOf t]
      | .Err x => do
        core.mem.drop_glue x
        pure ["shared"]
    pure (first ++ (← tryMut c))
  | 7 => do
    let m ← IoBufMut.with_capacity (usz (data.size + a % 4))
    let (_, m) ← IoBufMut.BufMut.put_slice m data
    let f ← IoBufMut.freeze m
    let mut held : Array IoBuf := #[]
    for _ in [0:b % 4] do
      held := held.push (← IoBuf.Clone.clone f)
    let rest ← dropDown (held.push f) a 4
    match rest[0]? with
    | some h => tryMut h
    | none => pure ["none"]
  | 8 => do
    let x ← IoBuf.copy_from_slice data
    let c ← IoBuf.Clone.clone x
    let bytes ← commonware_runtime.iobuf.buf.Bytes.From_commonware_runtime_iobuf_buf_IoBuf.«from» x
    let seen := hexOf (← rawBytesBytes bytes)
    core.mem.drop_glue bytes
    pure (seen :: (← tryMut c))
  | 9 => do
    let n := data.size
    let mut bufs ← IoBufs.Default.default
    for i in [0:4] do
      let part := if (a >>> i) % 2 = 1 then data.extract (i * n / 4) ((i + 1) * n / 4) else #[]
      let (_, bs) ← IoBufs.append bufs (← IoBuf.copy_from_slice part)
      bufs := bs
    let t := [toString (← IoBufs.chunk_count bufs).val, toString (← IoBufs.len bufs).val,
      hexOf (← bufsBytes bufs)]
    core.mem.drop_glue bufs
    pure t
  | 10 => do
    let x ← IoBuf.From_bytes_bytes_Bytes.«from» (← Commonware.RawBytes.Bytes.fromVec data)
    let c ← IoBuf.Clone.clone x
    let seen := hexOf (← ioBufBytes x)
    core.mem.drop_glue x
    pure (seen :: (← tryMut c))
  | 11 => do
    let x ← IoBuf.copy_from_slice data
    let n ← IoBuf.len' x
    let r : core.ops.range.Range Usize := ⟨usz (min a b), usz (max a b)⟩
    let s ← IoBuf.slice x r
    let t := [toString n.val, hexOf (← ioBufBytes s), hexOf (← ioBufBytes x)]
    core.mem.drop_glue s
    core.mem.drop_glue x
    pure t
  | _ => do
    let x ← IoBuf.copy_from_slice data
    let c ← IoBuf.Clone.clone x
    let bufs ← IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from» x
    let n ← IoBufs.len bufs
    core.mem.drop_glue bufs
    pure (toString n.val :: (← tryMut c))

/-- The public functions of the buffer types that program `p` calls, each by the clause of
`Buf.Spec` that states it (`Clauses.lean`, the rows of `Buf.Spec`). A case of the program that
returns ran each of them to its end. -/
def iobCalls : Nat → List String
  | 0 | 1 => ["copy", "dropBuf"]
  | 2 => ["copy", "fromBuf", "append", "dropBufs"]
  | 3 => ["copy", "fromBuf", "append", "bufsLen", "dropBufs"]
  | 4 => ["copy", "fromBuf", "append", "dropBuf"]
  | 5 | 6 | 8 => ["copy"]
  | 7 => []
  | 9 => ["empty", "copy", "append", "bufsLen", "dropBufs"]
  | 10 => ["dropBuf"]
  | 11 => ["copy", "len", "slice", "dropBuf"]
  | _ => ["copy", "fromBuf", "bufsLen", "dropBufs"]

/-- The model's tokens of one case `iob <program> <bytes> <a> <b>`. -/
def iobCase : List String → Except String (List String)
  | [p, d, a, b] => do
    let p ← nat p
    let d ← bytes d
    let a ← nat a
    let b ← nat b
    pure (renderMem (iobProgram p d a b) ("ok" :: ·))
  | args => .error s!"iob: bad arguments {" ".intercalate args}"

/-- `evalCase` with the programs of this file. -/
def evalCaseWith (name : String) (args : List String) : Except String (List String) :=
  if name = "iob" then iobCase args else evalCase name args

end Commonware.Differential.Pure
