import Commonware.Core.RawUninit
import Commonware.Core.Wp
import Commonware.Core.CellRules

/-!
# The end of the borrow that `UninitSlice::new` makes

`UninitSlice::new(&mut [u8])` lends the slice to a write-only region until the borrow ends
(Core/RawUninit.lean, `UninitSlice.ofMutSlice`). The extractor runs the end where no value
that may hold the region is live any more (extractor/src/views.rs). These laws say what a
proof of the caller needs: the region starts as a fresh live cell that holds the slice, and
the end gives the caller exactly the bytes the region holds then and kills the cell.

```text
 caller            ofMutSlice v            callee writes          end
 buf = v   ----->  cell a: live, v  ---->  cell a: live, ys  ---> buf = ys
                   (new cell, one draw)                           cell a: dead, no bytes
```

Nothing here is an assumption. `endBorrow` names the second component of `ofMutSlice`, which
`ofMutSlice_eq` shows by `rfl`.
-/

namespace Commonware.Raw.UninitSlice

open Commonware

/-- The end of the borrow of a region that `ofMutSlice` made at `p` with length `n`: the
bytes of the region as the new value of the slice, then the cell dies. -/
def endBorrow (p : Ptr) (n : Nat) : M (Array U8) := do
  let w ← fromRawParts p n
  match p with
  | .into a _ _ _ => do
    let x ← load a
    store a { x with live := false, content := .bytes [] }
    pure w
  | .addr _ => M.ub

/-- The allocation that `ofMutSlice v` makes at base `base`. -/
def lentAlloc (v : Array U8) (base : Nat) : Alloc :=
  { base, layout := ⟨v.size, 1⟩, live := true, writable := true, heap := false,
    content := .bytes (v.toList.map some) }

/-- `ofMutSlice` with its end named. -/
theorem ofMutSlice_eq (v : Array U8) :
    ofMutSlice v = (if v.size = 0 then pure (⟨Ptr.dangling 1, 0⟩, pure #[]) else do
      let p ← fresh ⟨v.size, 1⟩ true false (.bytes (v.toList.map some))
      pure (⟨p, v.size⟩, endBorrow p v.size)) := rfl

/--
`UninitSlice::new` of a non-empty slice: a region over a new cell that holds the slice.

Premise: the slice is not empty. Outcomes: ok with the region at offset 0 of cell
`w.draw.2.cells.length` and the end of its borrow, in the world with that cell added (live,
writable, not of the heap, free) and one oracle answer drawn for the base. Never panics,
never reaches UB, never crashes, always returns.
-/
theorem wp_ofMutSlice (v : Array U8) (hv : v.size ≠ 0) (Q : Post (UninitSlice × M (Array U8)))
    (w : World) :
    wp (ofMutSlice v) Q w =
      let base := place ⟨v.size, 1⟩ w.draw.1
      let a := w.draw.2.cells.length
      let p := Ptr.into a base v.size 0
      Q.ok (⟨p, v.size⟩, endBorrow p v.size) (w.draw.2.addCell ⟨Cell.enc (lentAlloc v base), .free⟩) := by
  rw [ofMutSlice_eq]
  simp only [hv, ↓reduceIte, fresh, bind_assoc, wp_bind, Post.bind_ok, wp_draw, wp_newCell, wp_pure]
  rfl

/--
The end of the borrow gives the caller exactly the bytes the region holds.

Premises: cell `a` holds a live byte allocation `x` whose bytes `bs` are all written (`ys`)
and fill the region (offset 0, length `n`, not empty, at most `isize::MAX`). Outcomes: ok with
`ys`, in the world where cell `a` holds `x` dead and without bytes, every other cell as it was.
Never panics, never reaches UB, never crashes, always returns.
-/
theorem wp_endBorrow {Q : Post (Array U8)} {w : World} {a base sz n : Nat} {x : Alloc}
    {l : LockState} {bs : List (Option U8)} {ys : List U8}
    (h : w.Holds a x l) (hlive : x.live = true) (hc : x.content = .bytes bs)
    (hlen : bs.length = n) (hinit : allInit bs = some ys) (hn : n ≤ isizeMax) (hn0 : n ≠ 0) :
    wp (endBorrow (.into a base sz 0) n) Q w =
      Q.ok ys.toArray (w.setCell a ⟨Cell.enc { x with live := false, content := .bytes [] }, l⟩) := by
  have hr : x.region 0 n = some bs := by
    subst hlen
    simp [Alloc.region, hc, hlive]
  have hgt : ¬ n > isizeMax := by omega
  simp only [endBorrow, fromRawParts, readRegion, load, store, hgt, hn0, ↓reduceIte,
    wp_bind, Post.bind_ok, wp_readCell_of_holds h, hr, hinit, wp_pure, wp_swapCell_of_holds h]

/-- A slice that every write left whole: all its bytes are written. -/
theorem allInit_map_some (v : List U8) : allInit (v.map some) = some v := by
  induction v with
  | nil => rfl
  | cons b bs ih => simp [allInit, ih]

/--
A borrow that nothing wrote through gives the slice back unchanged.

Premise: the slice is not empty and at most `isize::MAX` bytes. Outcomes: ok with `v`, in the
world with one new cell that is dead and one oracle answer drawn. Never panics, never reaches
UB, never crashes, always returns.
-/
theorem wp_ofMutSlice_end (v : Array U8) (hv : v.size ≠ 0) (hn : v.size ≤ isizeMax)
    (Q : Post (Array U8)) (w : World) :
    wp (do let (_, back) ← ofMutSlice v; back) Q w =
      let base := place ⟨v.size, 1⟩ w.draw.1
      let a := w.draw.2.cells.length
      let w₁ := w.draw.2.addCell ⟨Cell.enc (lentAlloc v base), .free⟩
      Q.ok v (w₁.setCell a ⟨Cell.enc { lentAlloc v base with live := false, content := .bytes [] },
        .free⟩) := by
  rw [wp_bind, wp_ofMutSlice v hv]
  simp only [Post.bind_ok]
  have hh : (w.draw.2.addCell ⟨Cell.enc (lentAlloc v (place ⟨v.size, 1⟩ w.draw.1)), .free⟩).Holds
      w.draw.2.cells.length (lentAlloc v (place ⟨v.size, 1⟩ w.draw.1)) .free := by
    simp [World.Holds, World.addCell]
  rw [wp_endBorrow hh rfl rfl (by simp) (allInit_map_some v.toList) hn hv]

/--
`&mut s[i..j]` of a region inside a live allocation: the sub-region that starts `i` bytes
further and has `j - i` bytes.

Premises: cell `a` holds a live allocation, the region lies inside it (`o + n <= sz`), and
`i <= j <= n`. Outcomes: ok with the sub-region, the world unchanged. Never panics (the index
panics only out of range), never reaches UB, never crashes, always returns.
-/
theorem wp_index {Q : Post UninitSlice} {w : World} {a base sz o n i j : Nat} {x : Alloc}
    {l : LockState} (h : w.Holds a x l) (hlive : x.live = true) (hin : o + n ≤ sz)
    (hij : i ≤ j) (hjn : j ≤ n) :
    wp (index ⟨.into a base sz o, n⟩ i j) Q w = Q.ok ⟨.into a base sz (o + i), j - i⟩ w := by
  have hle : o + i ≤ sz := by omega
  by_cases hi0 : i = 0
  · subst hi0
    simp [index, massert, hij, hjn, add]
  · simp only [index, massert, decide_eq_true hij, decide_eq_true hjn, ↓reduceIte, pure_bind,
      add, hi0, wp_bind, Post.bind_ok, wp_pure, load, wp_readCell_of_holds h, hlive, hle,
      Bool.true_and, decide_true]

/--
`UninitSlice::copy_from_slice(src)` of a non-empty `src` into a region of a live writable byte
allocation: the region holds the bytes of `src`, every other byte and cell is as it was.

Premises: cell `a` holds a live writable byte allocation `x` with stored bytes `bs`, the
region starts at offset `o` and has the length of `src`, `src` is not empty, and the region
fits (`o + src.size <= bs.length`). Outcomes: ok, in the world where cell `a` holds `x` with
bytes `[o, o + src.size)` replaced by `src`. Never panics (the lengths agree), never reaches
UB, never crashes, always returns.
-/
theorem wp_copyFromSlice {Q : Post Unit} {w : World} {a base sz o n : Nat} {x : Alloc}
    {l : LockState} {bs : List (Option U8)} (h : w.Holds a x l) (hlive : x.live = true)
    (hw : x.writable = true) (hc : x.content = .bytes bs) (src : Array U8) (hn : n = src.size)
    (h0 : src.size ≠ 0) (hfit : o + src.size ≤ bs.length) :
    wp (copyFromSlice ⟨.into a base sz o, n⟩ src) Q w =
      Q.ok () (w.setCell a ⟨Cell.enc { x with content := .bytes (bs.take o ++
        src.toList.map some ++ bs.drop (o + src.size)) }, l⟩) := by
  subst hn
  have htk : src.toList.take src.size = src.toList := List.take_of_length_le (by simp)
  have hne : (src.toList.map some).isEmpty = false := by
    cases hs : src.toList with
    | nil => exact absurd (by simpa using congrArg List.length hs) h0
    | cons _ _ => rfl
  have hlen : (src.toList.map some).length = src.size := by simp
  simp only [copyFromSlice, massert, decide_true, ↓reduceIte, pure_bind, copyFromValue,
    Nat.le_refl, htk, writeRegion, hne, Bool.false_eq_true, load, store, wp_bind,
    Post.bind_ok, wp_readCell_of_holds h, hc, hlive, hw, hlen, hfit, Bool.and_self,
    decide_true, wp_swapCell_of_holds h, wp_pure]

end Commonware.Raw.UninitSlice
