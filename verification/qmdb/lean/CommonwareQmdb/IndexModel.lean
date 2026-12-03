module

public import CommonwareQmdb.Gen.Funs

/-! # Models of a translated key's chain

Pure Lean descriptions of the chain that `storage/src/index/spec.rs` runs production's cursor and
iterator on, that the proofs in `IndexCursor.lean` and `IndexValues.lean` describe the code with.
Checked; nothing here is trusted.
-/

@[expose] public section

open Aeneas Aeneas.Std Result

set_option linter.dupNamespace false

namespace commonware_verification_qmdb.index_spec

/-- The chain as a list: the inline value, then the overflow values newest first. -/
def orderM (head : Std.U64) (chain : List Std.U64) : List Std.U64 := head :: chain.reverse

/-- The overflow values the model map holds, oldest first. -/
def chainsList (o : Chains) : List Std.U64 :=
  match o.chain with
  | none => []
  | some c => c.val

/-- The key of the location `l`, if `keys` has one. -/
def keyAt (keys : List Std.U64) (l : Std.U64) : Option Std.U64 := keys[l.val]?

/-- Every location of `list` has a key. -/
def Keyed (list : List Std.U64) (keys : List Std.U64) : Prop := ∀ l ∈ list, l.val < keys.length

/-- The first location of `list` whose key is `key`. -/
def firstWithM (list : List Std.U64) (keys : List Std.U64) (key : Std.U64) : Option Std.U64 :=
  list.find? (fun l => keyAt keys l == some key)

/-- `list` with its first location whose key is `key` replaced by `new`, or with `new` appended
if there is none: what an update of `key` to `new` does to the chain. -/
def replaceOrAppend (list : List Std.U64) (keys : List Std.U64) (key new : Std.U64) :
    List Std.U64 :=
  match list.findIdx? (fun l => keyAt keys l == some key) with
  | some i => list.set i new
  | none => list ++ [new]

/-- The locations of `list` have pairwise different keys. -/
def Distinct (list : List Std.U64) (keys : List Std.U64) : Prop :=
  list.Pairwise (fun a b => keyAt keys a ≠ keyAt keys b)

/-- A program that satisfies a postcondition `r = true` returns `ok true`. -/
theorem ok_true {m : Result Bool} (h : m ⦃ r => r = true ⦄) : m = ok true := by
  cases m <;> simp_all

end commonware_verification_qmdb.index_spec
