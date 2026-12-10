import Commonware.Runtime.Storage

/-!
# Trace lines

The Rust driver in `verification/differential` writes one operation or observation per line.
Tokens are separated by spaces. Byte strings are hex with an `x` prefix. Lines starting with
`#` are comments. See `verification/differential/README.md` for the full format.
-/

namespace Commonware.Differential

open Commonware.Runtime

/-- One trace line: its number in the file and its tokens. -/
structure Line where
  no : Nat
  toks : List String
  deriving Inhabited

/-- The lines of a trace, without comments and blank lines. -/
def parseLines (s : String) : Array Line := Id.run do
  let mut out := #[]
  let mut no := 0
  for l in s.splitOn "\n" do
    no := no + 1
    let toks := (l.splitOn " ").filter (· ≠ "")
    match toks with
    | [] => pure ()
    | t :: _ => if t.startsWith "#" then pure () else out := out.push ⟨no, toks⟩
  return out

/-- The value of one hex digit. -/
def hexDigit (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else none

/-- Bytes from hex digits, two per byte. -/
def bytesOfDigits : List Char → Option (List UInt8)
  | [] => some []
  | hi :: lo :: rest => do
    let h ← hexDigit hi
    let l ← hexDigit lo
    let tail ← bytesOfDigits rest
    pure ((h * 16 + l).toUInt8 :: tail)
  | [_] => none

/-- A byte string token: `x` followed by hex digits. -/
def parseBytes (t : String) : Option Bytes :=
  match t.toList with
  | 'x' :: digits => (bytesOfDigits digits).map List.toArray
  | _ => none

/-- A byte string token, or `none`. -/
def parseOptBytes (t : String) : Option (Option Bytes) :=
  if t = "none" then some none else (parseBytes t).map some

/-- The hex token of a byte string. -/
def hexOf (b : Bytes) : String :=
  let digit (n : Nat) : Char := if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)
  b.foldl (fun s x => (s.push (digit (x.toNat / 16))).push (digit (x.toNat % 16))) "x"

/-- The token of an error, as the driver writes it. -/
def errTok : Error → String
  | .injected _ => "injected"
  | .partitionNameInvalid => "partitioninvalid"
  | .partitionMissing => "partitionmissing"
  | .blobMissing => "blobmissing"
  | .blobInsufficientLength => "insufficient"
  | .offsetOverflow => "overflow"
  | .blobVersionMismatch => "versionmismatch"
  | .blobAlreadyOpen => "alreadyopen"
  | .invalidHandle => "invalidhandle"

/-- The tokens of a result, as the driver writes them. -/
def renderRes {α : Type} (ok : α → List String) : Res α → List String
  | .Ok a => "ok" :: ok a
  | .Err e => ["err", errTok e]

/-- The tokens of a reply. An open reports its length, a read its bytes, a scan its names. -/
def renderReply : Reply → List String
  | .unit r => renderRes (fun _ => []) r
  | .bytes r => renderRes (fun b => [hexOf b]) r
  | .opened r => renderRes (fun (_, size, _) => [toString size]) r
  | .names r => renderRes (fun ns => ns.map hexOf) r

/--
The fate that matches a recorded result. Only an injected runtime fault fails the completion.
Every other result, typed errors included, is the completion proceeding, so the model has to
produce it.
-/
def fateOf : List String → Option Nat
  | ["err", "injected"] => some 0
  | _ => none

end Commonware.Differential

