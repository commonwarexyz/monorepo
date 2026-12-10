import Commonware.Core.RawConcRep
import Commonware.Core.RawRepExamples

/-!
# Checking one step of a task, and the steps of the races of owner.rs

`taskStepB` decides `TaskStep` (Core/RawConcRep.lean) on two states: every quantifier of the
relation ranges over a finite list (the cells that exist, the records a handle names), and
`taskStepB_sound` proves that an accepted step is a `TaskStep`, given that the oracle tape stayed
(a function, which no program compares). The checks run the raw rows of Core/RawMem.lean from
`World.init []` to the state before a step and the state after it, as the scenarios of the
loom models of owner.rs pass through them.

```text
 check                         step of task j                                   taskStepB
 lostExchangeDiscard           promote lost (owner.rs:567-571): the loser frees  true
                               its unpublished candidate
 lostExchangeRetain            promote lost (owner.rs:577): the loser takes a    true
                               reference to the winner through the lent handle
 raceFinalOwn                  drop racing the last drop (owner.rs:1010-1013):   true
                               fetch_sub found 1, the dropper owns the record
 raceFinalRelease              the dropper frees the record and its block        true
 raceFinalLeak                 the dropper gives up the record without owning    false
                               or freeing it
 conjuredToken                 a task that names no record takes a token of it   false
 lentPromotion                 a task promotes a lent descriptor to its record   true
 unlentPromotion               the same, the descriptor not lent                 false
 foreignFree                   a task frees the block of another task's handle   false
 overflowOne                   a clone past the limit: the reference is in over  true
 overflowTwo                   a second task past the limit at once              true
 overflowForOther              the reference past the limit given to another     false
                               task
 overflowTwice                 a task with a reference past the limit takes      false
                               another
```
-/

namespace Commonware.Raw.Rep

open Commonware Commonware.Raw Commonware.Sync Commonware.RawBytes

/-- The records a handle may name: by its word, or as the owner of a `from_owner` share. -/
def namedRecords (D : Decoders) (w : World) (h : H) : List Nat :=
  (recordId (wordOf w h)).toList ++ (ownerShares D w [h]).filterMap (fun s => recordId (some s.2))

theorem names_mem {D : Decoders} {w : World} {h : H} {r : Nat} (hn : Names D w h r) :
    r ∈ namedRecords D w h := by
  unfold Names tokens at hn
  unfold namedRecords
  by_cases h1 : 0 < ([h].filter fun h => recordId (wordOf w h) == some r).length
  · obtain ⟨x, hx⟩ := List.exists_mem_of_length_pos h1
    obtain ⟨hx1, hx2⟩ := List.mem_filter.mp hx
    simp only [List.mem_singleton] at hx1
    subst hx1
    simp only [beq_iff_eq] at hx2
    exact List.mem_append_left _ (by simp [hx2])
  · have h2 : 0 < ((ownerShares D w [h]).filter fun s => recordId (some s.2) == some r).length := by
      omega
    obtain ⟨x, hx⟩ := List.exists_mem_of_length_pos h2
    obtain ⟨hx1, hx2⟩ := List.mem_filter.mp hx
    simp only [beq_iff_eq] at hx2
    exact List.mem_append_right _ (List.mem_filterMap.mpr ⟨x, hx1, hx2⟩)

theorem lt_of_allocOf {w : World} {a : Nat} (h : (allocOf w a).isSome = true) :
    a < w.cells.length := by
  unfold allocOf cellAs at h
  by_cases hc : a < w.cells.length
  · exact hc
  · rw [List.getElem?_eq_none (by omega)] at h
    simp at h

theorem lt_of_recordCells {D : Decoders} {w : World} {r c : Nat}
    (h : c ∈ recordCells D w r) : r < w.cells.length := by
  unfold recordCells at h
  cases hr : recordOf D w r with
  | none => simp [hr] at h
  | some rec =>
    unfold recordOf at hr
    cases ha : allocOf w r with
    | none => simp [ha] at hr
    | some x => exact lt_of_allocOf (by simp [ha])

/-- The cell an owned entry owns. -/
def ownOf : H → List Nat
  | .own c => [c]
  | _ => []

/-- `Kept` with every quantifier over a finite list. -/
def KeptFin (D : Decoders) (L : List H) (j : Nat) (s s' : GWorld Ghost) (e : Nat × H) : Prop :=
  (∀ a ∈ (viewAlloc e.2).toList, (cellsOf s'.1).cells[a]? = (cellsOf s.1).cells[a]?) ∧
  (wordOf (cellsOf s'.1) e.2 = wordOf (cellsOf s.1) e.2 ∨
    (e.2 ∈ L ∧ isDesc (wordOf (cellsOf s.1) e.2) = true ∧
      ∃ r ∈ (recordId (wordOf (cellsOf s'.1) e.2)).toList,
        ((j, .own r) ∈ s.2.held ∨ liveAt (cellsOf s.1) r = false) ∧
        ∀ r' ∈ namedRecords D (cellsOf s'.1) e.2, Names D (cellsOf s'.1) e.2 r' → r' = r)) ∧
  (∀ r ∈ (recordId (wordOf (cellsOf s.1) e.2)).toList,
    (cellsOf s'.1).cells[r]? = (cellsOf s.1).cells[r]?) ∧
  (∀ c ∈ ownOf e.2, e.1 ≠ j → (cellsOf s'.1).cells[c]? = (cellsOf s.1).cells[c]?)

/-- What may let task `j` own cell `c` alone, with every quantifier over a finite list. -/
def OwnFin (D : Decoders) (j : Nat) (s : GWorld Ghost) (c : Nat) : Prop :=
  (j, .own c) ∈ s.2.held ∨ liveAt (cellsOf s.1) c = false ∨
    (∀ e ∈ s.2.held, e.1 ≠ j → ¬ Names D (cellsOf s.1) e.2 c) ∧
    (∃ r ∈ List.range (cellsOf s.1).cells.length, c ∈ recordCells D (cellsOf s.1) r ∧
      (∃ e0 ∈ s.2.held, e0.1 = j ∧ Names D (cellsOf s.1) e0.2 r) ∧
      ∀ e ∈ s.2.held, Names D (cellsOf s.1) e.2 r → e.1 = j) ∨
    (∀ e ∈ s.2.held, e.1 ≠ j → ¬ Names D (cellsOf s.1) e.2 c) ∧
      Reached D s (fun e => e.1 = j) c ∧ ¬ Reached D s (fun e => e.1 ≠ j) c

/-- The handles other tasks hold after the step that they did not hold before it. -/
def sentOf (j : Nat) (s s' : GWorld Ghost) : List (Nat × H) :=
  (s'.2.held.filter (fun e => e.1 != j)).drop (s.2.held.filter (fun e => e.1 != j)).length

/-- `TaskStep` with every quantifier over a finite list, and without the tape. -/
def TaskStepFin (D : Decoders) (L : List H) (j : Nat) (s s' : GWorld Ghost) : Prop :=
  Live D s →
    Live D s' ∧
    (cellsOf s.1).cells.length ≤ (cellsOf s'.1).cells.length ∧
    (∀ a ∈ List.range (cellsOf s.1).cells.length, liveAt (cellsOf s.1) a = false →
      (allocOf (cellsOf s.1) a).isSome = true → liveAt (cellsOf s'.1) a = false) ∧
    (∀ e ∈ s.2.over, e ∈ s'.2.over) ∧
    (∀ e ∈ s'.2.over, e ∉ s.2.over → e.1 = j ∧
      ∀ r ∈ namedRecords D (cellsOf s'.1) e.2, Names D (cellsOf s'.1) e.2 r → Reach D L j s r) ∧
    (s'.2.held.filter (fun e => e.1 != j) = s.2.held.filter (fun e => e.1 != j) ++ sentOf j s s' ∧
      ∀ e ∈ sentOf j s s', e.1 ≠ j ∧ (j, e.2) ∈ s.2.held ∧
        ∀ r ∈ namedRecords D (cellsOf s'.1) e.2, Names D (cellsOf s'.1) e.2 r →
          Names D (cellsOf s.1) e.2 r) ∧
    (∀ e ∈ s.2.held, e.2 ∈ L → e ∈ s'.2.held) ∧
    (∀ e ∈ s.2.held, e.1 ≠ j ∨ e.2 ∈ L → KeptFin D L j s s' e) ∧
    (∀ e ∈ s'.2.held, e.1 = j →
      ∀ r ∈ namedRecords D (cellsOf s'.1) e.2, Names D (cellsOf s'.1) e.2 r → Reach D L j s r) ∧
    (∀ e ∈ s'.2.held, e.1 = j → ∀ c ∈ ownOf e.2, OwnFin D j s c) ∧
    (∀ c ∈ List.range (cellsOf s.1).cells.length,
      (cellsOf s'.1).cells[c]? ≠ (cellsOf s.1).cells[c]? → Reached D s (fun _ => True) c →
      Reached D s (fun e => e.1 = j ∨ e.2 ∈ L) c) ∧
    s.1.pos ≤ s'.1.pos ∧
    (∀ a ∈ List.range (cellsOf s.1).cells.length,
      (allocOf (cellsOf s.1) a).any (fun x => x.live && x.heap) = true →
      Reached D s (fun _ => True) a →
      Reached D s' (fun _ => True) a ∨ liveAt (cellsOf s'.1) a = false) ∧
    (∀ e ∈ s'.2.held ++ s'.2.over, ∀ c ∈ (arcOf e.2).toList,
      arcRefs (s.2.held ++ s.2.over) c < arcRefs (s'.2.held ++ s'.2.over) c →
      0 < arcRefs (s.2.held ++ s.2.over) c ∨ (cellsOf s.1).cells.length ≤ c.id) ∧
    ∀ e ∈ s'.2.held, e.1 = j → ∀ c ∈ (weakOf e.2).toList,
      (j, .weak c) ∈ s.2.held ∨
      (∃ e0 ∈ s.2.held, (e0.1 = j ∨ e0.2 ∈ L) ∧ arcCell e0.2 = some c.id) ∨
      (cellsOf s.1).cells.length ≤ c.id

set_option synthInstance.maxSize 4096 in
set_option synthInstance.maxHeartbeats 1000000 in
instance (D : Decoders) (L : List H) (j : Nat) (s s' : GWorld Ghost) :
    Decidable (TaskStepFin D L j s s') := by
  unfold TaskStepFin KeptFin OwnFin Reach Reached Live OverOk Names
  infer_instance

/-- The checker: whether a step of task `j` from `s` to `s'` keeps the promises of buffer code. -/
def taskStepB (D : Decoders) (L : List H) (j : Nat) (s s' : GWorld Ghost) : Bool :=
  decide (TaskStepFin D L j s s')

theorem keptFin_sound {D : Decoders} {L : List H} {j : Nat} {s s' : GWorld Ghost}
    {e : Nat × H} (h : KeptFin D L j s s' e) : Kept D L j s s' e := by
  obtain ⟨h1, h2, h3, h4⟩ := h
  refine ⟨fun a ha => h1 a (by simp [ha]), ?_, fun r hr => h3 r (by simp [hr]),
    fun c hc hj => h4 c (by simp [hc, ownOf]) hj⟩
  rcases h2 with h2 | ⟨hL, hd, r, hr, ho, hall⟩
  · exact .inl h2
  · refine .inr ⟨hL, hd, r, ?_, ho, fun r' hn => hall r' (names_mem hn) hn⟩
    cases hw : recordId (wordOf (cellsOf s'.1) e.2) with
    | none => simp [hw] at hr
    | some r0 => simp only [hw, Option.toList_some, List.mem_singleton] at hr; rw [hr]

theorem any_isSome {x : Option Alloc} {p : Alloc → Bool} (h : x.any p = true) :
    x.isSome = true := by
  cases x <;> simp_all

/-- Soundness of the checker: an accepted step whose oracle tape stayed is a `TaskStep`. -/
theorem taskStepFin_sound {D : Decoders} {L : List H} {j : Nat} {s s' : GWorld Ghost}
    (h : TaskStepFin D L j s s') (ht : s'.1.tape = s.1.tape) : TaskStep D L j s s' := by
  intro hl
  obtain ⟨c1, c2, c3, c4, c5, ⟨c6a, c6b⟩, c7, c8, c9, c10, c11, c13, c14, c15, c16⟩ := h hl
  refine ⟨c1, c2, fun a ha hs => c3 a (List.mem_range.mpr (lt_of_allocOf hs)) ha hs, c4,
    fun e he hne => ?_, ⟨sentOf j s s', c6a, fun e he => ?_⟩, c7,
    fun e he hj => keptFin_sound (c8 e he hj), fun e he hj r hn => c9 e he hj r (names_mem hn) hn,
    fun c hc => ?_, fun c hc => c11 c (List.mem_range.mpr hc), ht, c13,
    fun a ha => c14 a (List.mem_range.mpr (lt_of_allocOf (any_isSome ha))) ha,
    fun c hlt => ?_, fun c hc => c16 _ hc rfl c (by simp [weakOf])⟩
  · obtain ⟨hj, hr⟩ := c5 e he hne
    exact ⟨hj, fun r hn => hr r (names_mem hn) hn⟩
  · obtain ⟨a, b, c⟩ := c6b e he
    exact ⟨a, b, fun r hn => c r (names_mem hn) hn⟩
  · rcases c10 (j, .own c) hc rfl c (by simp [ownOf]) with
      ho | hd | ⟨hn, r, hr, hrc, he0, hall⟩ | hreach
    · exact .inl ho
    · exact .inr (.inl hd)
    · exact .inr (.inr (.inl ⟨hn, r, hrc, he0, hall⟩))
    · exact .inr (.inr (.inr hreach))
  · obtain ⟨x, hx⟩ := List.exists_mem_of_length_pos (Nat.lt_of_le_of_lt (Nat.zero_le _) hlt)
    obtain ⟨hx1, hx2⟩ := List.mem_filter.mp hx
    have hxc : x.2 = .arc c := by simpa using hx2
    exact c15 x hx1 c (by simp [hxc, arcOf]) hlt

/-- Soundness of the checker as a function. -/
theorem taskStepB_sound {D : Decoders} {L : List H} {j : Nat} {s s' : GWorld Ghost}
    (h : taskStepB D L j s s' = true) (ht : s'.1.tape = s.1.tape) : TaskStep D L j s s' :=
  taskStepFin_sound (of_decide_eq_true h) ht

end Commonware.Raw.Rep


namespace Commonware.Raw.ConcChecks

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Raw.RepExamples Commonware.Sync
  Commonware.RawBytes

/-! ## The steps of the races of owner.rs -/

/-- The worlds before and after `step`, which runs from the world that `pre` leaves. -/
def around {α β : Type} (pre : M α) (step : α → M β) : Option (α × World × β × World) :=
  match pre.run 60 (World.init []) with
  | .ok a w =>
    match (step a).run 60 w with
    | .ok b w' => some (a, w, b, w')
    | _ => none
  | _ => none

/-- `taskStepB` of task `j` on that step, with the ghost states before and after it. -/
def checkStep {α β : Type} (pre : M α) (step : α → M β) (j : Nat) (L : α → List H)
    (g : α → Ghost) (g' : α → β → Ghost) : Bool :=
  match around pre step with
  | some (a, w, b, w') => taskStepB D (L a) j (w, g a) (w', g' a b)
  | none => false

/-- A record over the test block with `refs` references, and its count cell. -/
def recordC (p : Ptr) (refs : Nat) : M (Atomic Usize × Ptr) := do
  let c ← Atomic.new (usize refs)
  let r ← boxIntoRaw tyRecord (RecordV.mk c (.native p ⟨8, 1⟩)) ⟨16, 8⟩
  pure (c, r)

/-- The cell id of a pointer's allocation. -/
def idOf (p : Ptr) : Nat := (allocId p).getD 0

/-- A lost promotion (losing_promotion_retains_winner, owner.rs:1978): the winner (task 2)
published `rB`, which counts the lent source `x` (held by task 0) and the winner's view. The
loser (task 1) holds its unpublished candidate `rA`. -/
def lostSetup : M (Ptr × Atomic Usize × Ptr × Ptr × Atomic Ptr × Atomic Ptr) := do
  let p ← block
  let (cB, rB) ← recordC p 2
  let (_, rA) ← recordC p 2
  let cx ← Atomic.new rB
  let cy ← Atomic.new rB
  pure (p, cB, rB, rA, cx, cy)

/-- Task 1 frees its candidate after the failed exchange (owner.rs:567-571). -/
def lostExchangeDiscard : Bool :=
  checkStep lostSetup (fun (_, _, _, rA, _, _) => dealloc rA ⟨16, 8⟩) 1
    (fun (p, _, _, _, cx, _) => [.buf p 4 cx])
    (fun (p, _, _, rA, cx, cy) => ⟨[(0, .buf p 4 cx), (2, .buf p 4 cy), (1, .own (idOf rA))], []⟩)
    (fun (p, _, _, _, cx, cy) _ => ⟨[(0, .buf p 4 cx), (2, .buf p 4 cy)], []⟩)

theorem lostExchangeDiscard_ok : lostExchangeDiscard = true := by rfl

/-- Task 1 then takes a reference to the winner through the lent source (owner.rs:577). -/
def lostExchangeRetain : Bool :=
  checkStep (do let t ← lostSetup; dealloc t.2.2.2.1 ⟨16, 8⟩; pure t)
    (fun (_, cB, _, _, _, _) => cB.fetch_add (usize 1)) 1
    (fun (p, _, _, _, cx, _) => [.buf p 4 cx])
    (fun (p, _, _, _, cx, cy) => ⟨[(0, .buf p 4 cx), (2, .buf p 4 cy)], []⟩)
    (fun (p, _, rB, _, cx, cy) _ =>
      ⟨[(0, .buf p 4 cx), (2, .buf p 4 cy), (1, .token rB)], []⟩)

theorem lostExchangeRetain_ok : lostExchangeRetain = true := by rfl

/-- A record of count `n` over the test block and two views of it: tasks 0 and 1 race their
drops (promoted_concurrent_drops_release_once, owner.rs:2067). -/
def raceSetup (n : Nat) : M (Ptr × Atomic Usize × Ptr × Atomic Ptr × Atomic Ptr) := do
  let p ← block
  let (c, r) ← recordC p n
  let cx ← Atomic.new r
  let cy ← Atomic.new r
  pure (p, c, r, cx, cy)

/-- Task 0 dropped first (count 1). Task 1's `fetch_sub` finds 1 (owner.rs:1010-1013): it
owns the record, its count and its block. With `leak`, it owns nothing. -/
def raceFinal (leak : Bool) : Bool :=
  checkStep (raceSetup 1) (fun (_, c, _, _, _) => c.fetch_sub (usize 1)) 1
    (fun _ => [])
    (fun (p, _, _, _, cy) => ⟨[(1, .buf p 4 cy)], []⟩)
    (fun (p, c, r, _, _) _ =>
      ⟨if leak then [] else [(1, .own (idOf r)), (1, .own c.id), (1, .own (idOf p))], []⟩)

theorem raceFinalOwn_ok : raceFinal false = true := by rfl

theorem raceFinalLeak_rejected : raceFinal true = false := by rfl

/-- Task 1 then frees the block it owns (release_record, owner.rs:1066-1070). -/
def raceFinalRelease : Bool :=
  checkStep (do let t ← raceSetup 1; let _ ← t.2.1.fetch_sub (usize 1); pure t)
    (fun (p, _, _, _, _) => dealloc p ⟨8, 1⟩) 1
    (fun _ => [])
    (fun (p, c, r, _, _) => ⟨[(1, .own (idOf r)), (1, .own c.id), (1, .own (idOf p))], []⟩)
    (fun (_, c, r, _, _) _ => ⟨[(1, .own (idOf r)), (1, .own c.id)], []⟩)

theorem raceFinalRelease_ok : raceFinalRelease = true := by rfl

/-- Task 1 holds nothing of the record of task 0's view and takes a token of it. -/
def conjuredToken : Bool :=
  checkStep (raceSetup 1) (fun (_, c, _, _, _) => c.fetch_add (usize 1)) 1
    (fun _ => [])
    (fun (p, _, _, cx, _) => ⟨[(0, .buf p 4 cx)], []⟩)
    (fun (p, _, r, cx, _) _ => ⟨[(0, .buf p 4 cx), (1, .token r)], []⟩)

theorem conjuredToken_rejected : conjuredToken = false := by rfl

/-- Task 0 holds a descriptor view `x`. Task 1 built a record of it (count 2) and the owner cell
of a new view, and stores the record into the cell of `x` (OwnerCell::promote). Allowed only
when `x` is lent. -/
def promotion (lent : Bool) : Bool :=
  checkStep
    (do
      let p ← block
      let cx ← Atomic.new (descWord 8 0 4)
      let (_, r) ← recordC p 2
      let cn ← Atomic.new r
      pure (p, cx, r, cn))
    (fun (_, cx, r, _) => cx.store r) 1
    (fun (p, cx, _, _) => if lent then [.buf p 4 cx] else [])
    (fun (p, cx, r, _) => ⟨[(0, .buf p 4 cx), (1, .own (idOf r))], []⟩)
    (fun (p, cx, _, cn) _ => ⟨[(0, .buf p 4 cx), (1, .buf p 4 cn)], []⟩)

theorem lentPromotion_ok : promotion true = true := by rfl

theorem unlentPromotion_rejected : promotion false = false := by rfl

/-- Task 1 frees the block of task 0's descriptor view. -/
def foreignFree : Bool :=
  checkStep
    (do
      let p ← block
      let cx ← Atomic.new (descWord 8 0 4)
      pure (p, cx))
    (fun (p, _) => dealloc p ⟨8, 1⟩) 1
    (fun _ => [])
    (fun (p, cx) => ⟨[(0, .buf p 4 cx)], []⟩)
    (fun (p, cx) _ => ⟨[(0, .buf p 4 cx)], []⟩)

theorem foreignFree_rejected : foreignFree = false := by rfl

/-! ## References past the limit

The counts here are small: a count of `MAX_REFCOUNT + 1` needs that many handles, which no
check can build. What the checks show is the counting: `Live` counts the cells without the
references in `over`, one per task, each the stepping task's own. -/

/-- Task 1, which holds a view, raises the count and keeps the reference in `over`, as a clone
does whose `fetch_add` found a count past the limit. `who` is the task the ghost names. -/
def overflowOne (who : Nat) : Bool :=
  checkStep (raceSetup 2) (fun (_, c, _, _, _) => c.fetch_add (usize 1)) 1
    (fun _ => [])
    (fun (p, _, _, cx, cy) => ⟨[(0, .buf p 4 cx), (1, .buf p 4 cy)], []⟩)
    (fun (p, _, r, cx, cy) _ => ⟨[(0, .buf p 4 cx), (1, .buf p 4 cy)], [(who, .token r)]⟩)

theorem overflowOne_ok : overflowOne 1 = true := by rfl

theorem overflowForOther_rejected : overflowOne 0 = false := by rfl

/-- Then task `who` passes its own `fetch_add` before task 1 aborts. A second task past the
limit is accepted, a second reference of task 1 is not. -/
def overflowAgain (who : Nat) : Bool :=
  checkStep (raceSetup 3) (fun (_, c, _, _, _) => c.fetch_add (usize 1)) who
    (fun _ => [])
    (fun (p, _, r, cx, cy) => ⟨[(0, .buf p 4 cx), (1, .buf p 4 cy)], [(1, .token r)]⟩)
    (fun (p, _, r, cx, cy) _ =>
      ⟨[(0, .buf p 4 cx), (1, .buf p 4 cy)], [(1, .token r), (who, .token r)]⟩)

theorem overflowTwo_ok : overflowAgain 0 = true := by rfl

theorem overflowTwice_rejected : overflowAgain 1 = false := by rfl

/-! ## The judgment checks the cleanups of marks

A tree that owes a cleanup that panics, `.mark (.push .panic) (.ret ())`, panics when it is
dropped (`Prog.cancel`). A derivation of it must accept a panic: a postcondition that rules
panics out has none, though a run of the tree returns without a panic.
-/

/-- The drop of a future that owes a cleanup that panics, panics. -/
theorem cancel_owed_panic : (Prog.mark (.push .panic) (.ret ())).cancel [] = .panic := rfl

/-- No derivation of that tree rules out a panic. -/
theorem rg_owed_panic_rejected :
    ¬ Prog.RG (γ := Unit) (fun _ _ => False) (fun _ _ => False)
      { ok := fun _ _ => True, panic := False, crash := fun _ => False, div := False }
      (fun _ => True) (.mark (.push .panic) (.ret ())) := by
  intro h
  cases h with
  | mark _ _ _ hm =>
    cases hm (World.init [], ()) trivial with
    | panic hp _ => exact hp

/-- With a postcondition that accepts a panic and a crash, the same tree is derivable. -/
theorem rg_owed_panic_accepted :
    Prog.RG (γ := Unit) (fun _ _ => False) (fun _ _ => False)
      { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := False }
      (fun _ => True) (.mark (.push .panic) (.ret ())) :=
  .mark _ _ (.ret () (fun _ _ _ h => h.elim) fun _ _ => trivial) fun _ _ =>
    Cleanup.RGOk.panic trivial fun _ => trivial

end Commonware.Raw.ConcChecks

