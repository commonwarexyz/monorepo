import Commonware.LawProof.Local
import Commonware.Core.RawRepExamples

/-!
# The premises of `live_at` cannot be dropped

`live_at` (`Local.lean`) moves `Live` from a world to one that keeps the cells of a set `F`.
Each test drops one premise: the other premises hold, `Live` holds in the first world and
fails in the second. The worlds come from the raw rows run on `World.init []` with the test
decoders of `Core/RawRepExamples.lean`. In each, task 0 holds an `IoBuf` of a record with one
reference.

```text
 test       premise dropped                   F                     the second world
 footOut    every footprint lies in F         block, count, record  the owner cell holds the
                                              (not the owner cell)  empty word: Rep fails
 cellIn     the cells of F stay               the whole footprint   the count is 2: countsOk
                                                                    fails
```

A token past the limit whose word names no record yet (task 1 holds one whose word names no
cell) is no premise: `Live` rejects it (`void_not_live`), since `overKept` asks every token
past the limit to name a live record. No cell is lost in any test.
The premise that no cell is lost has no such test: every cell that
`Live` reads lies in `F`, so it exists in the second world. `live_at` keeps it because `Keeps` of
the laws carries it.
-/

namespace Commonware.LawProof.FrameHoles

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Raw.RepExamples Commonware.Sync

/-- The test decoders of `Core/RawRepExamples.lean`. -/
abbrev Dt : Decoders := Commonware.Raw.RepExamples.D

/-- The world that `m` leaves. -/
def after {α : Type} (m : M α) : World :=
  match m.run 60 (World.init []) with
  | .ok _ w => w
  | _ => World.init []

/-- The value that `m` returns. -/
def value {α : Type} [Inhabited α] (m : M α) : α :=
  match m.run 60 (World.init []) with
  | .ok a _ => a
  | _ => default

/-- The cell of a pointer with provenance. -/
def cellOf (p : Ptr) : Nat := (allocId p).getD 0

/-- A block, a record over it with one reference and its count cell, and the owner cell of an
`IoBuf` of the record that task 0 holds. -/
def base : M (Atomic Usize × Ptr × Atomic Ptr × Ptr) := do
  let p ← block
  let (k, r) ← recordCount p 1
  let c ← Atomic.new r
  pure (k, r, c, p)

/-- The `IoBuf` of `base`. -/
def heldBuf : H :=
  let (_, _, c, p) := value base
  .buf p 4 c

/-- The ghost of `base`: task 0 holds the `IoBuf`. -/
def ghost : Ghost := ⟨[(0, heldBuf)], []⟩

/-- The footprint of the held `IoBuf`: owner cell, block, record, count. -/
def foot : List Nat :=
  let (k, r, c, p) := value base
  [c.id, cellOf p, cellOf r, k.id]

/-- `foot` without the owner cell. -/
def footNoOwner : List Nat := foot.tail

/-- The owner cell gets the empty word. -/
def ownerEmptied : M Unit := do
  let (_, _, c, _) ← base
  Atomic.store c (.addr 0)

/-- The count goes to 2. -/
def countRaised : M Unit := do
  let (k, _, _, _) ← base
  Atomic.store k (usize 2)

/-- The word of the record that `recordLater` puts on a new cell. -/
def laterWord : Ptr :=
  value (do
    let (k, _, _, p) ← base
    boxIntoRaw tyRecord (RecordV.mk k (.native p ⟨8, 1⟩)) ⟨16, 8⟩)

/-- A new record over the block that counts on the count of the held record. -/
def recordLater : M Unit := do
  let (k, _, _, p) ← base
  let _ ← boxIntoRaw tyRecord (RecordV.mk k (.native p ⟨8, 1⟩)) ⟨16, 8⟩
  pure ()

/-- Task 1 holds, past the limit, a token whose word is that of `recordLater`: in the world of
`base` it names no record. -/
def ghostVoid : Ghost := ⟨[(0, heldBuf)], [(1, .token laterWord)]⟩

/-- The Boolean parts of `Live`: `Inv` with the references past the limit taken back, and
`arcsOk`. -/
def parts (w : World) (g : Ghost) : Bool × Bool :=
  (Inv Dt (cellsLess Dt (cellsOf w) g.over) g.handles, arcsOk Dt (cellsOf w) g)

theorem live_of_parts {w : World} {g : Ghost} (h : parts w g = (true, true))
    (hn : (g.over.map (·.1)).Nodup) (hb : ∀ e ∈ g.over, e.1 < taskBound) : Live Dt (w, g) := by
  unfold parts at h
  simp only [Prod.mk.injEq] at h
  exact ⟨h.1, h.2, hn, hb⟩

theorem not_live_of_parts {w : World} {g : Ghost} (h : (parts w g).1 = false) :
    ¬ Live Dt (w, g) := by
  intro hl
  unfold parts at h
  rw [hl.1] at h
  cases h

theorem not_live_of_arcs {w : World} {g : Ghost} (h : (parts w g).2 = false) :
    ¬ Live Dt (w, g) := by
  intro hl
  unfold parts at h
  rw [hl.2.1] at h
  cases h


theorem base_live : Live Dt (after base, ghost) :=
  live_of_parts (by rfl) (by decide) (by decide)

/-- A token past the limit whose word names no record is not `Live`. -/
theorem void_not_live : ¬ Live Dt (after base, ghostVoid) :=
  not_live_of_arcs (by rfl)

/-- Without "every footprint lies in `F`", `live_at` is false. -/
theorem foot_needed : ¬ ∀ (w w' : World) (g : Ghost) (F : List Nat), Live Dt (w, g) →
    (∀ e ∈ g.held ++ g.over, ∀ r ∈ looksH Dt w e.2, r ∈ F) →
    (∀ c ∈ F, w'.cells[c]? = w.cells[c]?) → w.cells.length ≤ w'.cells.length →
    Live Dt (w', g) := by
  intro h
  have hl := h (after base) (after ownerEmptied) ghost footNoOwner base_live (by decide)
    (by decide) (by decide)
  exact not_live_of_parts (by rfl) hl

/-- The footprint of `ghost` is not inside `footNoOwner`: the test drops exactly that premise. -/
theorem foot_out : ¬ ∀ e ∈ ghost.held ++ ghost.over, ∀ c ∈ footH Dt (after base) e.2,
    c ∈ footNoOwner := by
  decide

/-- Without "the cells of `F` stay", `live_at` is false. -/
theorem cells_needed : ¬ ∀ (w w' : World) (g : Ghost) (F : List Nat), Live Dt (w, g) →
    (∀ e ∈ g.held ++ g.over, ∀ c ∈ footH Dt w e.2, c ∈ F) →
    (∀ e ∈ g.held ++ g.over, ∀ r ∈ looksH Dt w e.2, r ∈ F) →
    w.cells.length ≤ w'.cells.length → Live Dt (w', g) := by
  intro h
  have hl := h (after base) (after countRaised) ghost foot base_live (by decide) (by decide)
    (by decide)
  exact not_live_of_parts (by rfl) hl

end Commonware.LawProof.FrameHoles
