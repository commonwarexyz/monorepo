import Commonware.Std.Flatten
import Commonware.Std.Formatter
import Commonware.Core.UnwindTests

/-!
# Kernel tests: `FlatMap` and `Step` for the narrow unsigned integers, against Rust

The same programs ran in Rust (nightly-2026-11-12, `-O`, `panic = "unwind"`). Each event logs a
number, and the model gives Rust's log by `rfl`: 50 a call of the outer iterator's `next`, 60 + x
the closure at x, 20 + k a call of inner iterator k's `next`, 10 + k its drop, 90 the outer
iterator's drop, 1000 + v an item v the caller got, 999 a `None`. Inner iterator k yields
100 * k + (items left after it). The caller drops the `FlatMap` while a panic unwinds (its
`lent`). `fused` is the answer `Iter.Fused` leaves open: Rust's outer iterator is a
`FusedIterator` in case 2 only.

```text
 case                               Rust log                                           outcome
 1 outer [1, 2], 5 nexts, drop      50 61 21 21 11 50 62 22 22 22 12 50 90             ok
 2 the same, a fused outer          50 61 21 21 11 50 62 22 22 22 12 50 50 90          ok
 3 the closure panics at 2          50 61 21 21 11 50 62 90                            panic
 4 inner 2's next panics            50 61 21 21 11 50 62 22 90 12                      panic
 5 inner 1's drop panics            50 61 21 21 11 90                                  panic
 6 an empty inner first [0, 1]      50 60 20 10 50 61 21 21 11 50 90                   ok
 7 dropped with a front inner       50 62 22 90 12                                     ok
 8 the outer's next panics at 2     50 61 21 21 11 50 90                               panic
 9 the outer's drop panics          50 62 22 90 12                                     panic
```

Rust's case 9 has an outer iterator with a `Drop` of its own (91) around the one that logs 90.
The size hints of case 9 of the Rust program, its page loop (case 10) and its ranges of `u32`,
`u16` and `u8` follow, with Rust's values.
-/

namespace Commonware.Std.FlattenTests

open Commonware Commonware.UnwindTests core.iter.traits.iterator core.iter.adapters.flatten
open Commonware.Std.Iter

/-- The events `is`, then `p`, in a program of any type. -/
def evsThen {α : Type} : List Nat → Prog α → Prog α
  | [], p => p
  | i :: is, p => .op (.emit (.note "drop" [i])) fun _ => evsThen is p

/-- The outer iterator: the values left, the value whose `next` panics, whether its drop
panics. -/
structure Out where
  items : List Nat
  nextBoom : Option Nat := none
  dropBoom : Bool := false

instance : Iterator Out where
  Item := Nat
  next o lent := do
    logs 50
    match o.items with
    | [] => pure (none, o)
    | x :: rest =>
      if o.nextBoom = some x then unwindingAt lent { o with items := rest } M.panic
      else pure (some x, { o with items := rest })
  size_hint o := Iter.exactHint o.items.length

instance : core.marker.Destruct Out := ⟨fun o => if o.dropBoom then booms 90 else logs 90⟩

/-- Inner iterator `id` with `left` items, whose `next` or drop may panic. -/
structure Inn where
  id : Nat
  left : Nat
  nextBoom : Bool := false
  dropBoom : Bool := false

instance : Iterator Inn where
  Item := Nat
  next i lent := do
    logs (20 + i.id)
    if i.nextBoom then unwindingAt lent i M.panic
    else match i.left with
      | 0 => pure (none, i)
      | k + 1 => pure (some (100 * i.id + k), { i with left := k })
  size_hint i := Iter.exactHint i.left

instance : core.marker.Destruct Inn :=
  ⟨fun i => if i.dropBoom then booms (10 + i.id) else logs (10 + i.id)⟩

/-- The closure of the cases: logs, then inner iterator x with x items. -/
def mk (x : Nat) : M Inn := do logs (60 + x); pure ⟨x, x, false, false⟩

/-- A `FlatMap` over `o` with the closure `f`, as `flat_map` builds it. -/
def fm (o : Out) (f : Nat → M Inn) : FlatMap Out Inn (Nat → M Inn) :=
  ⟨some ⟨o, f⟩, none, none⟩

theorem flat_map_eq (o : Out) (f : Nat → M Inn) : Iterator.flat_map o f = pure (fm o f) := rfl

/-- The `FlatMap` of the cases. -/
abbrev FM := FlatMap Out Inn (Nat → M Inn)

/-- The instance's `next` is the loop at the open answer for the outer iterator. -/
theorem next_eq (s : FM) (lent : List (FM → M Unit)) :
    Iterator.next s lent = rustLoop (flatStep (Fused Out) lent) s := rfl

/-- A `next` at the answer `fused`, the caller dropping the `FlatMap` at a panic, then the item
logged. -/
def nextLog (fused : Bool) (s : FM) : M FM := do
  let (x, s) ← rustLoop (flatStep fused [core.mem.drop_glue]) s
  logs (match x with | some v => 1000 + v | none => 999)
  pure s

/-- `k` nexts, then the drop. -/
def run (fused : Bool) (k : Nat) (s : FM) : M Unit := do
  let s ← (List.range k).foldlM (fun s _ => nextLog fused s) s
  core.mem.drop_glue s

theorem case1_nonfused :
    ((run false 5 (fm ⟨[1, 2], none, false⟩ mk)).tree 20).erase =
      evsThen [50, 61, 21, 1100, 21, 11, 50, 62, 22, 1201, 22, 1200, 22, 12, 50, 90, 999,
        999] (.ret ()) := rfl

theorem case2_fused :
    ((run true 5 (fm ⟨[1, 2], none, false⟩ mk)).tree 20).erase =
      evsThen [50, 61, 21, 1100, 21, 11, 50, 62, 22, 1201, 22, 1200, 22, 12, 50, 999, 50, 999,
        90] (.ret ()) := rfl

theorem case3_closure_panics (b : Bool) :
    ((run b 2 (fm ⟨[1, 2], none, false⟩ fun x =>
      if x = 2 then logs 62 *> M.panic else mk x)).tree 20).erase =
      evsThen [50, 61, 21, 1100, 21, 11, 50, 62, 90] .panic := by
  cases b <;> rfl

theorem case4_inner_next_panics (b : Bool) :
    ((run b 3 (fm ⟨[1, 2], none, false⟩ fun x => do
      logs (60 + x); pure ⟨x, x, x = 2, false⟩)).tree 20).erase =
      evsThen [50, 61, 21, 1100, 21, 11, 50, 62, 22, 90, 12] .panic := by
  cases b <;> rfl

theorem case5_inner_drop_panics (b : Bool) :
    ((run b 2 (fm ⟨[1, 2], none, false⟩ fun x => do
      logs (60 + x); pure ⟨x, x, false, x = 1⟩)).tree 20).erase =
      evsThen [50, 61, 21, 1100, 21, 11, 90] .panic := by
  cases b <;> rfl

theorem case6_empty_inner :
    ((run false 2 (fm ⟨[0, 1], none, false⟩ mk)).tree 20).erase =
      evsThen [50, 60, 20, 10, 50, 61, 21, 1100, 21, 11, 50, 90, 999] (.ret ()) := rfl

theorem case7_drop_mid (b : Bool) :
    ((run b 1 (fm ⟨[2, 3], none, false⟩ mk)).tree 20).erase =
      evsThen [50, 62, 22, 1201, 90, 12] (.ret ()) := by
  cases b <;> rfl

theorem case8_outer_next_panics (b : Bool) :
    ((run b 2 (fm ⟨[1, 2], some 2, false⟩ mk)).tree 20).erase =
      evsThen [50, 61, 21, 1100, 21, 11, 50, 90] .panic := by
  cases b <;> rfl

theorem case9_outer_drop_panics (b : Bool) :
    ((run b 1 (fm ⟨[2], none, true⟩ mk)).tree 20).erase =
      evsThen [50, 62, 22, 1201, 90, 12] .panic := by
  cases b <;> rfl

/-! ## Size hints (Rust case 9) -/

/-- Inner iterator k with `left` items. -/
def inn (k left : Nat) : Inn := ⟨k, left, false, false⟩

theorem hint_fresh :
    ((Iterator.size_hint (fm ⟨[1, 3], none, false⟩ mk)).tree 0).erase = .ret (0, none) := rfl

theorem hint_outer_left :
    ((Iterator.size_hint (⟨some ⟨⟨[3], none, false⟩, mk⟩, some (inn 1 0), none⟩ :
      FlatMap Out Inn (Nat → M Inn))).tree 0).erase = .ret (0, none) := rfl

theorem hint_outer_done :
    ((Iterator.size_hint (⟨some ⟨⟨[], none, false⟩, mk⟩, some (inn 3 2), none⟩ :
      FlatMap Out Inn (Nat → M Inn))).tree 0).erase = .ret (2, some 2) := rfl

theorem hint_fuse_cleared :
    ((Iterator.size_hint (⟨none, some (inn 3 1), none⟩ :
      FlatMap Out Inn (Nat → M Inn))).tree 0).erase = .ret (1, some 1) := rfl

/-! ## The page loop of `Writer::append_full_pages` (Rust case 10) -/

/-- `bufs.iter().flat_map(|c| c.chunks_exact(4))` over buffers of 8 and 4 bytes: four nexts.
The outer iterator ends at the fourth, so both answers of `Fused` give Rust's items. -/
def pages (b : Bool) : M (List (Option (Array U8))) := do
  let it ← core.slice.Slice.iter #[#[0, 1, 2, 3, 4, 5, 6, 7], #[8, 9, 10, 11]]
  let s ← Iterator.flat_map it fun (c : Array U8) => core.slice.Slice.chunks_exact c ⟨4⟩
  let step := fun (acc : List (Option (Array U8)) × _) (_ : Nat) => do
    let (x, s) ← rustLoop (flatStep b []) acc.2
    pure (acc.1 ++ [x], s)
  let (xs, _) ← (List.range 4).foldlM step ([], s)
  pure xs

theorem pages_items (b : Bool) :
    ((pages b).tree 10).erase =
      .ret [some #[0, 1, 2, 3], some #[4, 5, 6, 7], some #[8, 9, 10, 11], none] := by
  cases b <;> rfl

/-! ## `Step` for `u32`, `u16` and `u8` (Rust: u32_ranges) -/

theorem range_u32 :
    ((Iter.drain (⟨0, 3⟩ : core.ops.range.Range U32)).tree 10).erase =
      .ret (([0, 1, 2] : List U32), ⟨3, 3⟩) := rfl

theorem range_u32_top :
    ((Iter.drain (⟨4294967294, 4294967295⟩ : core.ops.range.Range U32)).tree 10).erase =
      .ret (([4294967294] : List U32), ⟨4294967295, 4294967295⟩) := rfl

theorem range_inclusive_u32_top :
    ((Iter.drain (⟨4294967294, 4294967295, false⟩ : core.ops.range.RangeInclusive U32)).tree
      10).erase = .ret (([4294967294, 4294967295] : List U32), ⟨0, 4294967295, true⟩) :=
  rfl

theorem hint_u32 :
    ((Iterator.size_hint (⟨3, 10⟩ : core.ops.range.Range U32)).tree 0).erase =
      .ret (7, some 7) ∧
    ((Iterator.size_hint (⟨10, 3⟩ : core.ops.range.Range U32)).tree 0).erase =
      .ret (0, some 0) ∧
    ((Iterator.size_hint (⟨0, 4294967295, false⟩ : core.ops.range.RangeInclusive U32)).tree
      0).erase = .ret (4294967296, some 4294967296) := ⟨rfl, rfl, rfl⟩

theorem range_inclusive_u16_top :
    ((Iter.drain (⟨65534, 65535, false⟩ : core.ops.range.RangeInclusive U16)).tree 10).erase =
      .ret (([65534, 65535] : List U16), ⟨0, 65535, true⟩) := rfl

theorem step_u8_edges :
    ((core.iter.range.Step.forward_checked (255 : U8) ⟨1⟩).tree 0).erase = .ret none ∧
    ((core.iter.range.Step.forward_checked (250 : U8) ⟨5⟩).tree 0).erase = .ret (some 255) ∧
    ((core.iter.range.Step.forward_checked (0 : U8) ⟨256⟩).tree 0).erase = .ret none ∧
    ((core.iter.range.Step.forward_overflowing (250 : U8) ⟨262⟩).tree 0).erase =
      .ret (0, true) := ⟨rfl, rfl, rfl, rfl⟩

/-! ## `Arguments::from_str`

The template of a static string is one literal piece, so `fmt::write` makes one `write_str` of
it, as Rust's does through `as_str`, also for the empty string. -/

theorem from_str_pure (s : String) :
    core.fmt.Arguments.from_str s =
      pure ⟨(Commonware.Std.Fmt.literalGo (s.toUTF8.size + 1) s.toUTF8.toList).toArray, #[]⟩ :=
  rfl

theorem from_str_one_piece :
    (Commonware.Std.Fmt.steps (Commonware.Std.Fmt.literalGo 3 [97, 98]) 0).map (·.length) =
      some 1 := by decide

theorem from_str_empty_one_piece :
    (Commonware.Std.Fmt.steps (Commonware.Std.Fmt.literalGo 1 []) 0).map (·.length) = some 1 := by
  decide

end Commonware.Std.FlattenTests
