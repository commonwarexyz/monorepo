import Commonware.Core.RawConc
import Commonware.Core.RawRep

/-!
# Who may touch which handle: the rely and guarantee of buffer code

The judgment of Core/RawConc.lean instantiated for the counting layer of Core/RawRep.lean. The
ghost state names every handle with the task that holds it.

```text
 Ghost.held     (task, handle) for every named handle, token, owned cell, Arc reference and Weak
 Ghost.over     (task, reference) for a reference taken past the limit: the task aborts next
 Live           Inv over the held handles, counted without the references past the limit, and
                every Arc count equal to its references (arcsOk), and every cell that a
                reference past the limit reaches claimed by every entry in a role that shares
                it (overApart: an entry claims each cell of its footprint, footH_claims), and
                each reference past the limit a token of a live record, a Bytes whose view lies
                in what its count keeps, or an Arc reference (overKept)
 TaskStep j     one step of task j: what every task promises the others (below)
 TaskRely T     a step of a task outside the team T
 TaskGuar T     a step of a task of the team T
 BufGuar j      a step of buffer code run by task j: a TaskStep that changes no cell outside
                the buffers and nothing of the world but cells and the oracle position
```

What one step of task j may do, and the Rust it comes from (runtime/src/iobuf):

```text
 clause                                          Rust
 keeps Live                                      every count operation keeps the count equal
                                                 to the references (owner.rs:941-1047)
 cells never disappear, a freed allocation       alloc appends, dealloc only marks dead
 stays freed
 references past the limit stay, a new one is    clone_shared and Bytes::clone abort right
 j's own                                         after such a fetch_add (owner.rs:950-955)
 the other tasks' handles stay theirs, j adds    ownership moves by value only: a send
 only handles it held (a send)
 the view block, record and owned cells of       IoBuf is immutable, a record is written only
 another task's handle or of a lent handle stay  when created or freed (owner.rs:868-1110)
 their words stay, a lent descriptor may become  OwnerCell::promote (owner.rs:546-581) is the
 a record that j allocated                       only write through a shared borrow
 j names a record only if it named it, a lent    clone_shared needs a live reference
 handle named it, j owned it, or it is new       (owner.rs:941-956): no reference from nothing
 j owns a live cell alone only if it owned it,   a release owns the record only after the
 or only j reaches it                            last reference went (owner.rs:991-1047)
 a cell that a handle reaches changes only       no count, word or block is touched without a
 through j's handles or a lent handle            handle that reaches it
 a live heap allocation that a handle reaches    the last reference frees what it keeps
 stays reached or is freed: nothing leaks        (owner.rs:1049-1088, Bytes::drop)
 the oracle tape stays, its position only grows  every effect of the model
 an Arc count gains a reference only while it    Arc::clone needs a reference, Weak::upgrade
 has one, or when its cell is new                answers None at count 0, Arc::new is a new
                                                 allocation (alloc sync.rs)
 j gains a Weak only from an Arc or a Weak of    Arc::downgrade(&a), Weak::clone(&w)
 the same count that it holds or that is lent
```

An `Arc` count counts every reference, the ones past the limit too, and at most
`isize::MAX + 1` held ones. So the count of a task's references survives other tasks' steps
(Std/ArcRG.lean): the rely of Std/CountRG.lean is a fact of this layer.

A lent handle is one that tasks clone through a shared borrow while its holder keeps it, such
as the output of a `Shared` future (cache.rs:53) or the partial page in an `Arc` (sealed.rs:48).
Disjoint teams compose (`par_teams`), so any two pieces of buffer code compose by `RG.both`.

The overflow window. `clone_shared` (owner.rs:941-956) and `Bytes::clone` add one to a count and
abort when the old count was above the limit. Other tasks run between that `fetch_add` and the
abort, and several can pass their own `fetch_add` first. Every assertion of the judgment survives
other tasks' steps, so it covers those states. Such a reference is in `Ghost.over`, and `Live`
counts the cells without it (`cellsLess`): `Inv`, with every count equal to its references and at
most `MAX_REFCOUNT + 1`, holds there too. A task takes at most one such reference, since it
aborts next, and only tasks below `taskBound` take one, so no count passes `2^64`: the
assumption `Arc` makes, that fewer than `isize::MAX` threads run.

The world enters only through its cells (`cellsOf`): what the layer reads is in the cells, and
draws, yields and polls of tickets, which change no cell, are steps of every relation.
-/

namespace Commonware.Raw.Rep

open Commonware Commonware.Raw Commonware.Sync Commonware.RawBytes Commonware.Prog

/-- Ghost state of the counting layer: each named handle with the task that holds it, and each
reference taken past the limit with the task that took it. -/
structure Ghost where
  held : List (Nat × H)
  over : List (Nat × H)

/-- Every named handle. -/
def Ghost.handles (g : Ghost) : List H := g.held.map (·.2)

/-- The world as the counting layer reads it: its cells and nothing else. -/
def cellsOf (w : World) : World := { World.init with cells := w.cells }

/-- Task ids that may take a reference past the limit: fewer than this many tasks run. -/
def taskBound : Nat := 2 ^ 62

/-- The count cell a reference raised: its record's count, or the share count of a `Bytes`. -/
def overCell (D : Decoders) (w : World) : H → Option Nat
  | .token word => (recordAt D w word).map (·.2.refs.id)
  | .bytes b => b.kind.count?.map (·.id)
  | _ => none

/-- Count cell `c` lowered by one. -/
def lowerCount (w : World) (c : Nat) : World :=
  match w.cells[c]?, cellAs (T := Usize) w c with
  | some slot, some u =>
    { w with cells := w.cells.set c { slot with value := Cell.enc (usize (u.val.toNat - 1)) } }
  | _, _ => w

/-- The cells with every reference past the limit taken back. -/
def cellsLess (D : Decoders) (w : World) (over : List (Nat × H)) : World :=
  over.foldl (fun v e => match overCell D w e.2 with
    | some c => lowerCount v c
    | none => v) w

/-- A task holds at most one reference past the limit, and only a task below `taskBound`. -/
def OverOk (s : GWorld Ghost) : Prop :=
  (s.2.over.map (·.1)).Nodup ∧ ∀ e ∈ s.2.over, e.1 < taskBound

/-- The `Arc` reference of a handle: its count cell. -/
def arcOf : H → Option (Atomic Usize)
  | .arc c => some c
  | _ => none

/-- The `Weak` of a handle: its count cell. -/
def weakOf : H → Option (Atomic Usize)
  | .weak c => some c
  | _ => none

/-- The references to `Arc` count cell `c` among task entries. -/
def arcRefs (l : List (Nat × H)) (c : Atomic Usize) : Nat :=
  (l.filter fun e => e.2 == .arc c).length

/-- The view of a `Bytes` lies in the allocation of what its count keeps: the block of a heap
share, the view of the owner of a `from_owner` share (or it has no provenance). A static
`Bytes` holds no count. -/
def viewKept (D : Decoders) (b : Bytes) : Bool :=
  match b.kind with
  | .static => false
  | .heap base _ _ => allocId b.ptr == allocId base
  | .owner tag v _ =>
    (allocId b.ptr).all fun a => (D.owner tag v).any fun o => allocId o.ptr == some a

/-! ## The footprint of an entry -/

/-- The cells of record `r`: the record, its count and its native block. -/
def recordCells (D : Decoders) (w : World) (r : Nat) : List Nat :=
  match recordOf D w r with
  | some rec => r :: rec.refs.id :: match rec.storage with
    | .native base _ => (allocId base).toList
    | .external _ => []
  | none => []

/-- The cells a `Bytes` reaches: its view's allocation, its count, a heap block, or the block
or record cells of its owner's word. -/
def bytesCells (D : Decoders) (w : World) (b : Bytes) : List Nat :=
  (allocId b.ptr).toList ++ match b.kind with
    | .static => []
    | .heap base _ c => c.id :: (allocId base).toList
    | .owner tag v c => c.id :: match D.owner tag v with
      | some o =>
        (allocId o.ptr).toList ++ (recordId (some o.word)).toList.flatMap (recordCells D w)
      | none => []

/-- The cells of record `r` with those of the `Bytes` it keeps. -/
def recordFoot (D : Decoders) (w : World) (r : Nat) : List Nat :=
  recordCells D w r ++ match recordOf D w r with
    | some ⟨_, .external b⟩ => bytesCells D w b
    | _ => []

/-- The cells a handle reaches: its owner cell, its view's allocation, and the record or `Bytes`
cells behind its word. `Rep` reads no other cell, and an operation on the handle changes no
other cell besides new ones. -/
def footH (D : Decoders) (w : World) : H → List Nat
  | .buf p _ c =>
    c.id :: (allocId p).toList ++ (recordId (cellAs w c.id)).toList.flatMap (recordFoot D w)
  | .bufMut p _ _ word =>
    (allocId p).toList ++ (recordId (some word)).toList.flatMap (recordFoot D w)
  | .bytes b => bytesCells D w b
  | .token word => (recordId (some word)).toList.flatMap (recordFoot D w)
  | .own c => c :: recordFoot D w c
  | .arc c => [c.id]
  | .weak c => [c.id]

/-! ## Claims: each cell of a footprint with its role -/

/-- How an entry of the ghost reaches a cell: the role of its claim on the cell. -/
inductive Claim where
  /-- Held alone: an owned cell and what an owned record keeps, the owner cell of an `IoBuf`,
  the block of a descriptor word, and every cell an `IoBufMut` reaches. -/
  | own
  /-- The count of record `r` (`.inl r`) or of the shares of a kind (`.inr k`). -/
  | count (k : Nat ⊕ Kind)
  /-- The heap block that a count keeps: the native block of record `r` (`.inl r`), or the
  block of a heap share or of a descriptor owner of a kind (`.inr k`). -/
  | block (k : Nat ⊕ Kind)
  /-- A record. -/
  | record
  /-- The allocation that a view lies in. -/
  | view
  /-- The count of an `Arc`, which its references and `Weak`s name. -/
  | arc
  deriving DecidableEq, Repr

/--
Which roles two claims on one cell may have: one count, the block of one holder and the views in
it, one record, one `Arc`. A cell held alone shares with no claim.

```text
           own   count k   block k   record   view   arc
 own        -
 count k    -    same k
 block k    -      -       same k
 record     -      -         -        yes
 view       -      -        yes        -      yes
 arc        -      -         -         -       -     yes
```
-/
def Claim.Shares : Claim → Claim → Bool
  | .count k, .count k' => k == k'
  | .block k, .block k' => k == k'
  | .block _, .view => true
  | .view, .block _ => true
  | .view, .view => true
  | .record, .record => true
  | .arc, .arc => true
  | _, _ => false

/-- The claims on the cells of record `r` (`recordCells`): the record, its count, and the
native block that the count keeps. -/
def recordCellClaims (D : Decoders) (w : World) (r : Nat) : List (Nat × Claim) :=
  match recordOf D w r with
  | some rec => (r, .record) :: (rec.refs.id, .count (.inl r)) :: match rec.storage with
    | .native base _ => (allocId base).toList.map (·, .block (.inl r))
    | .external _ => []
  | none => []

/-- The claims on the cells a `Bytes` reaches (`bytesCells`): the allocation of its view, its
count, and what the count keeps: a heap block, or the view of the owner, which is the block of a
descriptor word, and the cells of the record of a record word. -/
def bytesClaims (D : Decoders) (w : World) (b : Bytes) : List (Nat × Claim) :=
  (allocId b.ptr).toList.map (·, .view) ++ match b.kind with
    | .static => []
    | .heap base _ c =>
      (c.id, .count (.inr b.kind)) :: (allocId base).toList.map (·, .block (.inr b.kind))
    | .owner tag v c => (c.id, .count (.inr b.kind)) :: match D.owner tag v with
      | some o =>
        (allocId o.ptr).toList.map
            (·, if isDesc (some o.word) then .block (.inr b.kind) else .view)
          ++ (recordId (some o.word)).toList.flatMap (recordCellClaims D w)
      | none => []

/-- The claims on the cells of record `r` and on those of the `Bytes` it keeps
(`recordFoot`). -/
def recordClaims (D : Decoders) (w : World) (r : Nat) : List (Nat × Claim) :=
  recordCellClaims D w r ++ match recordOf D w r with
    | some ⟨_, .external b⟩ => bytesClaims D w b
    | _ => []

/--
The claims of an entry: each cell of its footprint (`footH`) with the role by which the entry
reaches it (`footH_claims`). What an owned cell or an `IoBufMut` reaches, the owner cell of
an `IoBuf` and the block of a descriptor word are held alone. The rest is reached through a
record or a share, which other entries may reach too.
-/
def claimsH (D : Decoders) (w : World) : H → List (Nat × Claim)
  | .buf p _ c =>
    (c.id, .own) :: (allocId p).toList.map (·, if isDesc (cellAs w c.id) then .own else .view)
      ++ (recordId (cellAs w c.id)).toList.flatMap (recordClaims D w)
  | .bufMut p _ _ word =>
    ((allocId p).toList ++ (recordId (some word)).toList.flatMap (recordFoot D w)).map (·, .own)
  | .bytes b => bytesClaims D w b
  | .token word => (recordId (some word)).toList.flatMap (recordClaims D w)
  | .own c => (c :: recordFoot D w c).map (·, .own)
  | .arc c => [(c.id, .arc)]
  | .weak c => [(c.id, .arc)]

theorem map_fst_pair {α β : Type} (l : List α) (f : α → β) :
    (l.map fun x => (x, f x)).map Prod.fst = l := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp only [List.map_cons, ih]

theorem recordCellClaims_cells (D : Decoders) (w : World) (r : Nat) :
    (recordCellClaims D w r).map Prod.fst = recordCells D w r := by
  unfold recordCellClaims recordCells
  cases recordOf D w r with
  | none => rfl
  | some rec =>
    obtain ⟨refs, st⟩ := rec
    cases st with
    | native base l => simp only [List.map_cons, map_fst_pair]
    | external b => rfl

theorem bytesClaims_cells (D : Decoders) (w : World) (b : Bytes) :
    (bytesClaims D w b).map Prod.fst = bytesCells D w b := by
  unfold bytesClaims bytesCells
  rw [List.map_append, map_fst_pair]
  congr 1
  cases b.kind with
  | static => rfl
  | heap base l c => simp only [List.map_cons, map_fst_pair]
  | owner tag v c =>
    simp only [List.map_cons]
    congr 1
    split
    · simp only [List.map_append, map_fst_pair, List.map_flatMap, recordCellClaims_cells]
    · rfl

theorem recordClaims_cells (D : Decoders) (w : World) (r : Nat) :
    (recordClaims D w r).map Prod.fst = recordFoot D w r := by
  unfold recordClaims recordFoot
  rw [List.map_append, recordCellClaims_cells]
  congr 1
  cases recordOf D w r with
  | none => rfl
  | some rec =>
    obtain ⟨refs, st⟩ := rec
    cases st with
    | native base l => rfl
    | external b => exact bytesClaims_cells D w b

/-- The claims of an entry are its footprint: a cell once for each way the entry reaches it. So
no cell an entry reaches goes unclaimed, whatever its kind or fields. -/
theorem footH_claims (D : Decoders) (w : World) (h : H) :
    (claimsH D w h).map Prod.fst = footH D w h := by
  cases h with
  | buf p n c =>
    simp only [claimsH, footH, List.map_cons, List.map_append, map_fst_pair, List.map_flatMap,
      recordClaims_cells]
  | bufMut p n cap word => simp only [claimsH, footH, map_fst_pair]
  | bytes b => exact bytesClaims_cells D w b
  | token word => simp only [claimsH, footH, List.map_flatMap, recordClaims_cells]
  | own c => simp only [claimsH, footH, map_fst_pair]
  | arc c => rfl
  | weak c => rfl

/-- The claims of the held entries. -/
def heldClaims (D : Decoders) (w : World) (hs : List H) : List (Nat × Claim) :=
  hs.flatMap (claimsH D w)

/-- The claims of the references past the limit. -/
def overClaimsOf (D : Decoders) (w : World) (over : List (Nat × H)) : List (Nat × Claim) :=
  over.flatMap fun e => claimsH D w e.2

/-- Every cell of the footprint of every entry of the ghost, held or past the limit, has a
claim. -/
theorem claims_complete (D : Decoders) (w : World) (g : Ghost) :
    ∀ e ∈ g.held ++ g.over, ∀ c ∈ footH D w e.2,
      ∃ x ∈ heldClaims D w g.handles ++ overClaimsOf D w g.over, x.1 = c := by
  intro e he c hc
  rw [← footH_claims] at hc
  obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hc
  refine ⟨x, ?_, rfl⟩
  rcases List.mem_append.mp he with he | he
  · exact List.mem_append_left _
      (List.mem_flatMap.mpr ⟨e.2, List.mem_map_of_mem (f := (·.2)) he, hx⟩)
  · exact List.mem_append_right _ (List.mem_flatMap.mpr ⟨e, he, hx⟩)

/--
A reference past the limit is what `clone_shared` or `Bytes::clone` took: a token of a live
record, a `Bytes` whose view lies in what its count keeps, or an `Arc` reference. Every cell
it claims exists, and so does the cell of every record that its footprint looks up, the owner
record of a `Bytes` too: new cells do not change what it reaches.
-/
def overKept (D : Decoders) (w : World) (h : H) : Bool :=
  (match h with
    | .token word =>
      match recordAt D w word with
      | some (_, ⟨_, .external b⟩) => (ownerRecord D b).all fun r => decide (r < w.cells.length)
      | some _ => true
      | none => false
    | .bytes b => viewKept D b && (ownerRecord D b).all fun r => decide (r < w.cells.length)
    | .arc _ => true
    | _ => false) &&
    (claimsH D w h).all fun x => decide (x.1 < w.cells.length)

/--
The references past the limit keep apart: each cell that one of them claims is claimed by every
entry of the ghost, held or past the limit, in a role that shares it (`Claim.Shares`). An entry
claims every cell of its footprint (`footH_claims`), so all that a reference past the limit
reaches is checked against all that every entry reaches.

```text
 a reference past the limit     another claim on the same cell      Live
 claims (cell, role)
 (c, count k)                   (c, count k)                        accepts: one count
 (r, record)                    (r, record)                         accepts: one record
 (a, block k) or (a, view)      (a, block k) or (a, view)           accepts: one holder, views
 (c, arc)                       (c, arc)                            accepts: one Arc
 any                            (c, own)                            rejects: held alone
 (a, block k)                   (a, block k'), k' other than k      rejects: two holders
 any                            any other role                      rejects: one cell, one thing
```

No supported run lets a reference past the limit reach a cell held alone. A reference past the
limit keeps its count raised, so nothing it reaches is released or owned, and `try_into_mut`
makes an `IoBufMut` of a shared record only when its count, which counts every reference past
the limit, is 1 (owner.rs, `is_unique`). `Separate` keeps the claims of the held handles apart.
Each reference past the limit is `overKept`.
-/
def overApart (D : Decoders) (w : World) (g : Ghost) : Bool :=
  let over := overClaimsOf D w g.over
  over.all (fun x => (heldClaims D w g.handles ++ over).all fun y => y.1 != x.1 || x.2.Shares y.2)
    && g.over.all fun e => overKept D w e.2

/-- Every `Arc` count that a reference or a `Weak` names equals its references, held and past
the limit, of which at most `isize::MAX + 1` are held, and the references past the limit keep
apart (`overApart`). -/
def arcsOk (D : Decoders) (w : World) (g : Ghost) : Bool :=
  ((g.held ++ g.over).all fun e => match e.2 with
    | .arc c =>
      countAt w c == some (arcRefs (g.held ++ g.over) c) && decide (arcRefs g.held c ≤ isizeMax + 1)
    | .weak c => countAt w c == some (arcRefs (g.held ++ g.over) c)
    | _ => true) &&
    overApart D w g

/-- The counting layer holds: `Inv` over every held handle, counted without the references
past the limit, and `arcsOk`. -/
def Live (D : Decoders) (s : GWorld Ghost) : Prop :=
  Inv D (cellsLess D (cellsOf s.1) s.2.over) s.2.handles = true ∧
    arcsOk D (cellsOf s.1) s.2 = true ∧
    OverOk s

/-- Task `i` took a reference past the limit: its clone aborts next. -/
def OverBy (i : Nat) (s : GWorld Ghost) : Prop := ∃ h, (i, h) ∈ s.2.over

/-- `h` holds a reference to record `r`: by its own word, or as a share of a `Bytes`. -/
def Names (D : Decoders) (w : World) (h : H) (r : Nat) : Prop := 0 < tokens D w [h] r

/-- What a step of task `j` leaves of a handle that another task holds or that is lent: its
view's block, its word up to a promotion, its record, and its owned cell. -/
def Kept (D : Decoders) (L : List H) (j : Nat) (s s' : GWorld Ghost) (e : Nat × H) : Prop :=
  (∀ a, viewAlloc e.2 = some a → (cellsOf s'.1).cells[a]? = (cellsOf s.1).cells[a]?) ∧
  (wordOf (cellsOf s'.1) e.2 = wordOf (cellsOf s.1) e.2 ∨
    (e.2 ∈ L ∧ isDesc (wordOf (cellsOf s.1) e.2) = true ∧
      ∃ r, recordId (wordOf (cellsOf s'.1) e.2) = some r ∧
        ((j, .own r) ∈ s.2.held ∨ liveAt (cellsOf s.1) r = false) ∧
        ∀ r', Names D (cellsOf s'.1) e.2 r' → r' = r)) ∧
  (∀ r, recordId (wordOf (cellsOf s.1) e.2) = some r →
    (cellsOf s'.1).cells[r]? = (cellsOf s.1).cells[r]?) ∧
  (∀ c, e.2 = .own c → e.1 ≠ j → (cellsOf s'.1).cells[c]? = (cellsOf s.1).cells[c]?)

/-- How task `j` may come to name record `r`: a handle of `j` named it, a lent handle named it,
`j` owned it, or it is new. -/
def Reach (D : Decoders) (L : List H) (j : Nat) (s : GWorld Ghost) (r : Nat) : Prop :=
  (∃ e0 ∈ s.2.held, e0.1 = j ∧ Names D (cellsOf s.1) e0.2 r) ∨
    (∃ e0 ∈ s.2.held, e0.2 ∈ L ∧ Names D (cellsOf s.1) e0.2 r) ∨
    (j, .own r) ∈ s.2.held ∨ liveAt (cellsOf s.1) r = false

/-- Some handle or reference reaches cell `c`, through a task's entry that `ok` accepts. -/
def Reached (D : Decoders) (s : GWorld Ghost) (ok : Nat × H → Prop) (c : Nat) : Prop :=
  ∃ e ∈ s.2.held ++ s.2.over, ok e ∧ c ∈ footH D (cellsOf s.1) e.2

/-- One step of task `j`, as every task of buffer code promises the others. See the module
docs for each clause and its Rust. -/
def TaskStep (D : Decoders) (L : List H) (j : Nat) (s s' : GWorld Ghost) : Prop :=
  Live D s →
    Live D s' ∧
    (cellsOf s.1).cells.length ≤ (cellsOf s'.1).cells.length ∧
    (∀ a, liveAt (cellsOf s.1) a = false → (allocOf (cellsOf s.1) a).isSome →
      liveAt (cellsOf s'.1) a = false) ∧
    (∀ e ∈ s.2.over, e ∈ s'.2.over) ∧
    (∀ e ∈ s'.2.over, e ∉ s.2.over →
      e.1 = j ∧ ∀ r, Names D (cellsOf s'.1) e.2 r → Reach D L j s r) ∧
    (∃ sent : List (Nat × H),
      s'.2.held.filter (fun e => e.1 != j) = s.2.held.filter (fun e => e.1 != j) ++ sent ∧
      ∀ e ∈ sent, e.1 ≠ j ∧ (j, e.2) ∈ s.2.held ∧
        ∀ r, Names D (cellsOf s'.1) e.2 r → Names D (cellsOf s.1) e.2 r) ∧
    (∀ e ∈ s.2.held, e.2 ∈ L → e ∈ s'.2.held) ∧
    (∀ e ∈ s.2.held, e.1 ≠ j ∨ e.2 ∈ L → Kept D L j s s' e) ∧
    (∀ e ∈ s'.2.held, e.1 = j → ∀ r, Names D (cellsOf s'.1) e.2 r → Reach D L j s r) ∧
    (∀ c, (j, .own c) ∈ s'.2.held →
      (j, .own c) ∈ s.2.held ∨ liveAt (cellsOf s.1) c = false ∨
      (∀ e ∈ s.2.held, e.1 ≠ j → ¬ Names D (cellsOf s.1) e.2 c) ∧
      (∃ r, c ∈ recordCells D (cellsOf s.1) r ∧
        (∃ e0 ∈ s.2.held, e0.1 = j ∧ Names D (cellsOf s.1) e0.2 r) ∧
        ∀ e ∈ s.2.held, Names D (cellsOf s.1) e.2 r → e.1 = j) ∨
      (∀ e ∈ s.2.held, e.1 ≠ j → ¬ Names D (cellsOf s.1) e.2 c) ∧
        Reached D s (fun e => e.1 = j) c ∧ ¬ Reached D s (fun e => e.1 ≠ j) c) ∧
    (∀ c, c < (cellsOf s.1).cells.length →
      (cellsOf s'.1).cells[c]? ≠ (cellsOf s.1).cells[c]? → Reached D s (fun _ => True) c →
      Reached D s (fun e => e.1 = j ∨ e.2 ∈ L) c) ∧
    s'.1.tape = s.1.tape ∧ s.1.pos ≤ s'.1.pos ∧
    (∀ a, (allocOf (cellsOf s.1) a).any (fun x => x.live && x.heap) = true →
      Reached D s (fun _ => True) a →
      Reached D s' (fun _ => True) a ∨ liveAt (cellsOf s'.1) a = false) ∧
    (∀ c, arcRefs (s.2.held ++ s.2.over) c < arcRefs (s'.2.held ++ s'.2.over) c →
      0 < arcRefs (s.2.held ++ s.2.over) c ∨ (cellsOf s.1).cells.length ≤ c.id) ∧
    ∀ c, (j, .weak c) ∈ s'.2.held →
      (j, .weak c) ∈ s.2.held ∨
      (∃ e ∈ s.2.held, (e.1 = j ∨ e.2 ∈ L) ∧ arcCell e.2 = some c.id) ∨
      (cellsOf s.1).cells.length ≤ c.id

/-- A step of a task of the team `T`. -/
def TaskGuar (D : Decoders) (L : List H) (T : List Nat) : GRel Ghost :=
  fun s s' => ∃ j ∈ T, TaskStep D L j s s'

/-- A step of a task outside the team `T`. -/
def TaskRely (D : Decoders) (L : List H) (T : List Nat) : GRel Ghost :=
  fun s s' => ∃ j, j ∉ T ∧ TaskStep D L j s s'

/-- Nothing of the world but its cells and the oracle position changed: no disk write, request,
reply, ticket or trace event. -/
def Quiet (w w' : World) : Prop :=
  w'.disk = w.disk ∧ w'.pending = w.pending ∧ w'.done = w.done ∧ w'.next = w.next ∧
    w'.tape = w.tape ∧ w'.trace = w.trace ∧ w.pos ≤ w'.pos

/-- A step of buffer code run by task `j`: a `TaskStep`, quiet, and every cell it changes that
existed is one that some handle or reference reaches. -/
def BufGuar (D : Decoders) (L : List H) (j : Nat) : GRel Ghost :=
  fun s s' => TaskStep D L j s s' ∧ Quiet s.1 s'.1 ∧
    ∀ c, c < s.1.cells.length → s'.1.cells[c]? ≠ s.1.cells[c]? → Reached D s (fun _ => True) c


/-! ## Idle steps and composition -/

theorem cellsOf_draw (w : World) : cellsOf w.draw.2 = cellsOf w := rfl

theorem World.completeAt_cells (w : World) (i : Nat) (fate : Option Nat) :
    (w.completeAt i fate).cells = w.cells := by
  unfold World.completeAt
  split <;> rfl

theorem World.background_cells (allow : Pending → Bool) :
    ∀ (n : Nat) (w : World), (w.background allow n).cells = w.cells
  | 0, w => rfl
  | n + 1, w => by
    simp only [World.background, World.draw]
    split
    · rfl
    · by_cases hk : w.tape w.pos = 0
      · simp only [hk, ite_true]
      · simp only [hk, ite_false]
        rw [World.background_cells allow n, World.completeAt_cells]

theorem cellsOf_poll {w w' : World} {t : Nat} {r : Option Runtime.Reply}
    (h : w.exec (.poll t) = .next r w') : cellsOf w' = cellsOf w := by
  simp only [World.exec, Exec.next.injEq] at h
  rw [← h.2]
  simp only [cellsOf, World.background_cells]

theorem World.completeAt_tape (w : World) (i : Nat) (fate : Option Nat) :
    (w.completeAt i fate).tape = w.tape ∧ w.pos ≤ (w.completeAt i fate).pos := by
  unfold World.completeAt
  split <;> simp

theorem World.background_tape (allow : Pending → Bool) (n : Nat) (w : World) :
    (w.background allow n).tape = w.tape ∧ w.pos ≤ (w.background allow n).pos := by
  induction n generalizing w with
  | zero => exact ⟨rfl, Nat.le_refl _⟩
  | succ n ih =>
    simp only [World.background, World.draw]
    split
    · exact ⟨rfl, Nat.le_refl _⟩
    · by_cases hk : w.tape w.pos = 0
      · simp only [hk, ite_true]
        constructor <;> simp
      · simp only [hk, ite_false]
        refine ⟨(ih _).1.trans (World.completeAt_tape _ _ _).1, ?_⟩
        refine Nat.le_trans ?_ (ih _).2
        refine Nat.le_trans ?_ (World.completeAt_tape _ _ _).2
        show w.pos ≤ w.pos + 1 + 1
        omega

theorem tape_poll {w w' : World} {t : Nat} {r : Option Runtime.Reply}
    (h : w.exec (.poll t) = .next r w') : w'.tape = w.tape ∧ w.pos ≤ w'.pos := by
  simp only [World.exec, Exec.next.injEq] at h
  rw [← h.2]
  exact World.background_tape _ _ _

/-- A step that changes no cell and no ghost state is a step of every task. -/
theorem taskStep_same {D : Decoders} {L : List H} {j : Nat} {s s' : GWorld Ghost}
    (hc : cellsOf s'.1 = cellsOf s.1) (hg : s'.2 = s.2) (ht : s'.1.tape = s.1.tape)
    (hp : s.1.pos ≤ s'.1.pos) : TaskStep D L j s s' := by
  obtain ⟨w, g⟩ := s
  obtain ⟨w', g'⟩ := s'
  dsimp only at hc hg ht hp
  subst hg
  unfold TaskStep Kept Live OverOk Reached
  dsimp only
  rw [hc]
  intro hl
  refine ⟨hl, Nat.le_refl _, fun _ h _ => h, fun _ h => h, fun _ h h' => absurd h h',
    ⟨[], by simp, by simp⟩, fun e he _ => he,
    fun e _ _ => ⟨fun _ _ => rfl, .inl rfl, fun _ _ => rfl, fun _ _ _ => rfl⟩,
    fun e he hj r hn => .inl ⟨e, he, hj, hn⟩, fun c hc => .inl hc,
    fun _ _ h => absurd rfl h, ht, hp, fun _ _ h => .inl h, fun _ h => absurd h (Nat.lt_irrefl _),
    fun _ h => .inl h⟩

theorem idle_taskStep (D : Decoders) (L : List H) (j : Nat) :
    Idle (fun s s' => TaskStep D L j s s') :=
  ⟨fun _ => taskStep_same rfl rfl rfl (Nat.le_refl _),
    fun _ _ => taskStep_same (cellsOf_draw _) rfl rfl (Nat.le_succ _),
    fun _ _ _ _ _ h => taskStep_same (cellsOf_poll h) rfl (tape_poll h).1 (tape_poll h).2⟩

/-- A task id outside a list. -/
def freshId (T : List Nat) : Nat := T.foldr max 0 + 1

theorem freshId_not_mem (T : List Nat) : freshId T ∉ T := by
  have : ∀ x ∈ T, x < freshId T := by
    intro x hx
    unfold freshId
    induction T with
    | nil => cases hx
    | cons y ys ih =>
      simp only [List.foldr_cons]
      rcases List.mem_cons.mp hx with rfl | h
      · omega
      · have := ih h
        omega
  exact fun h => Nat.lt_irrefl _ (this _ h)

theorem idle_rely (D : Decoders) (L : List H) (T : List Nat) : Idle (TaskRely D L T) :=
  ⟨fun s => ⟨freshId T, freshId_not_mem T, (idle_taskStep D L _).1 s⟩,
    fun w g => ⟨freshId T, freshId_not_mem T, (idle_taskStep D L _).2.1 w g⟩,
    fun t w g r w' h => ⟨freshId T, freshId_not_mem T, (idle_taskStep D L _).2.2 t w g r w' h⟩⟩

theorem idle_guar (D : Decoders) (L : List H) {T : List Nat} {j : Nat} (hj : j ∈ T) :
    Idle (TaskGuar D L T) :=
  ⟨fun s => ⟨j, hj, (idle_taskStep D L _).1 s⟩,
    fun w g => ⟨j, hj, (idle_taskStep D L _).2.1 w g⟩,
    fun t w g r w' h => ⟨j, hj, (idle_taskStep D L _).2.2 t w g r w' h⟩⟩

/--
Two disjoint teams of buffer code compose under the team of both: a step of one team is a step
of the other's rely. With `RG.both`, `M.join`, `M.select` and `Future.join` this composes
any two facts stated with `TaskRely` and `TaskGuar`.
-/
theorem par_teams (D : Decoders) (L : List H) {T1 T2 : List Nat} {j1 j2 : Nat} (h1 : j1 ∈ T1)
    (h2 : j2 ∈ T2) (hd : ∀ j ∈ T1, j ∉ T2) :
    Par (TaskRely D L (T1 ++ T2)) (TaskGuar D L (T1 ++ T2)) (TaskRely D L T1) (TaskGuar D L T1)
      (TaskRely D L T2) (TaskGuar D L T2) :=
  ⟨fun _ _ ⟨j, hj, h⟩ => ⟨⟨j, hd j hj, h⟩, ⟨j, List.mem_append_left _ hj, h⟩⟩,
    fun _ _ ⟨j, hj, h⟩ => ⟨⟨j, fun h' => hd j h' hj, h⟩, ⟨j, List.mem_append_right _ hj, h⟩⟩,
    fun _ _ ⟨j, hj, h⟩ => ⟨⟨j, fun h' => hj (List.mem_append_left _ h'), h⟩,
      ⟨j, fun h' => hj (List.mem_append_right _ h'), h⟩⟩,
    idle_rely D L T1, idle_rely D L T2, idle_guar D L h1, idle_guar D L h2,
    idle_guar D L (List.mem_append_left _ h1)⟩

/-- A step of buffer code is a step of its task, and so of the team of one. -/
theorem bufGuar_taskGuar {D : Decoders} {L : List H} {j : Nat} {s s' : GWorld Ghost}
    (h : BufGuar D L j s s') : TaskGuar D L [j] s s' :=
  ⟨j, List.mem_singleton_self j, h.1⟩

/-- A scheduling draw is a step of buffer code. -/
theorem bufGuar_draw (D : Decoders) (L : List H) (j : Nat) (w : World) (g : Ghost) :
    BufGuar D L j (w, g) (w.draw.2, g) :=
  ⟨taskStep_same (cellsOf_draw w) rfl rfl (Nat.le_succ _),
    ⟨rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_succ _⟩, fun _ _ h => absurd rfl h⟩


/-! ## What survives the steps of other tasks -/

theorem names_of_recordId {D : Decoders} {w : World} {h : H} {r : Nat}
    (hr : recordId (wordOf w h) = some r) : Names D w h r := by
  unfold Names tokens
  simp [hr]
  omega

theorem liveAt_congr {w w' : World} {r : Nat} (h : w'.cells[r]? = w.cells[r]?) :
    liveAt w' r = liveAt w r := by
  simp only [liveAt, allocOf, cellAs, h]

theorem recordAt_congr {D : Decoders} {w w' : World} {word : Ptr} {r : Nat}
    (hr : recordId (some word) = some r) (h : w'.cells[r]? = w.cells[r]?) :
    recordAt D w' word = recordAt D w word := by
  match word, hr with
  | .into r b s 0, rfl => simp only [recordAt, allocOf, cellAs, h]

/-- A handle whose word and record stay names the same records. -/
theorem names_congr {D : Decoders} {w w' : World} {h : H} (hw : wordOf w' h = wordOf w h)
    (hc : ∀ r, recordId (wordOf w h) = some r → w'.cells[r]? = w.cells[r]?) (r : Nat) :
    Names D w' h r ↔ Names D w h r := by
  have hrec : (wordOf w h).bind (recordAt D w') = (wordOf w h).bind (recordAt D w) := by
    cases hwd : wordOf w h with
    | none => rfl
    | some word =>
      cases hid : recordId (some word) with
      | some r => exact recordAt_congr hid (hc r (hwd ▸ hid))
      | none =>
        match word, hid with
        | .addr _, _ => rfl
        | .into _ _ _ (_ + 1), _ => rfl
  unfold Names tokens ownerShares allBytes innerBytes
  simp only [List.filterMap_cons, List.filterMap_nil, List.filter_cons, List.filter_nil, hw, hrec]

/-- The view bytes of a handle whose view block stays are the same. -/
theorem viewBytes_congr {w w' : World} {h : H}
    (hb : ∀ a, viewAlloc h = some a → w'.cells[a]? = w.cells[a]?) :
    viewBytes w' h = viewBytes w h := by
  have key : ∀ (p : Ptr) (n : Nat), (∀ a, allocId p = some a → w'.cells[a]? = w.cells[a]?) →
      bytesAt w' p n = bytesAt w p n := by
    intro p n hp
    unfold bytesAt
    split
    · rfl
    · match p with
      | .into a _ _ _ => simp only [allocOf, cellAs, hp a rfl]
      | .addr _ => rfl
  match h with
  | .buf p n _ => exact key p n fun a ha => hb a (by cases p <;> simp_all [viewAlloc, allocId])
  | .bufMut p n _ _ => exact key p n fun a ha => hb a (by cases p <;> simp_all [viewAlloc, allocId])
  | .bytes b => exact key b.ptr b.len fun a ha => hb a (by
      obtain ⟨p, n, k⟩ := b
      cases p <;> simp_all [viewAlloc, allocId])
  | .token _ => rfl
  | .own _ => rfl
  | .arc _ => rfl
  | .weak _ => rfl

/-- A handle of a task of `T` stays held by it when another task steps. -/
theorem mem_held_of_step {D : Decoders} {L : List H} {j : Nat} {s s' : GWorld Ghost}
    {e : Nat × H} (hst : TaskStep D L j s s') (hl : Live D s) (he : e ∈ s.2.held)
    (hj : e.1 ≠ j) : e ∈ s'.2.held := by
  obtain ⟨-, -, -, -, -, ⟨sent, hf, -⟩, -⟩ := hst hl
  have h1 : e ∈ s.2.held.filter (fun e => e.1 != j) :=
    List.mem_filter.mpr ⟨he, by simpa using hj⟩
  have h2 : e ∈ s'.2.held.filter (fun e => e.1 != j) := hf ▸ List.mem_append_left _ h1
  exact (List.mem_filter.mp h2).1

/-- The view bytes of a handle of another task stay when a task steps. -/
theorem viewBytes_of_step {D : Decoders} {L : List H} {j : Nat} {s s' : GWorld Ghost}
    {e : Nat × H} (hst : TaskStep D L j s s') (hl : Live D s) (he : e ∈ s.2.held)
    (hj : e.1 ≠ j ∨ e.2 ∈ L) : viewBytes (cellsOf s'.1) e.2 = viewBytes (cellsOf s.1) e.2 := by
  obtain ⟨-, -, -, -, -, -, -, hkept, -⟩ := hst hl
  exact viewBytes_congr (hkept e he hj).1

theorem live_stable (D : Decoders) (L : List H) (T : List Nat) :
    GStable (TaskRely D L T) (Live D) :=
  fun _ _ hl ⟨_, _, hst⟩ => (hst hl).1

/-- `x`, held by task `i`, is the only held handle that names record `r`. -/
def OnlyNamer (D : Decoders) (i : Nat) (x : H) (r : Nat) (s : GWorld Ghost) : Prop :=
  ∀ e ∈ s.2.held, Names D (cellsOf s.1) e.2 r → e = (i, x)

/--
What a count of 1 that `is_unique` reads tells task `i` about its handle `x` of record `r`:
`x` is the only reference, the record is live, and nobody owns it alone.
-/
def SoleRef (D : Decoders) (i : Nat) (x : H) (r : Nat) (s : GWorld Ghost) : Prop :=
  Live D s ∧ (i, x) ∈ s.2.held ∧ OnlyNamer D i x r s ∧ liveAt (cellsOf s.1) r = true ∧
    recordId (wordOf (cellsOf s.1) x) = some r ∧ ∀ k, (k, .own r) ∉ s.2.held


/--
Uniqueness survives other tasks (`is_unique`, owner.rs:1122-1126, and `try_into_mut`). While task
`i` holds `x` and does not lend it, a step of any task outside its team makes no reference to
the record of `x`: it holds none, no lent handle names the record, and it cannot own it. So a
count of 1 stays 1 until `i` acts, whatever the others clone or drop (loom
is_unique_races_final_drop, owner.rs:1807).
-/
theorem soleRef_stable {D : Decoders} {L : List H} {T : List Nat} {i : Nat} {x : H} {r : Nat}
    (hi : i ∈ T) (hx : x ∉ L) : GStable (TaskRely D L T) (SoleRef D i x r) := by
  intro s s' hS ⟨j, hj, hst⟩
  have hij : i ≠ j := fun h => hj (h ▸ hi)
  obtain ⟨hl, hxh, hon, hlive, hrid, hnown⟩ := hS
  obtain ⟨hl', -, -, -, -, ⟨sent, hf, hsent⟩, -, hkept, hconj, hown, -⟩ := hst hl
  obtain ⟨-, hword, hbox, -⟩ := hkept (i, x) hxh (.inl hij)
  have hw : wordOf (cellsOf s'.1) x = wordOf (cellsOf s.1) x := by
    rcases hword with h | ⟨hL, -⟩
    · exact h
    · exact absurd hL hx
  have hbr := hbox r hrid
  have hxn : Names D (cellsOf s.1) x r := names_of_recordId hrid
  refine ⟨hl', mem_held_of_step hst hl hxh hij, ?_, by rw [liveAt_congr hbr]; exact hlive,
    by rw [hw]; exact hrid, ?_⟩
  · intro e he hn
    by_cases hej : e.1 = j
    · rcases hconj e he hej r hn with ⟨e0, he0, hj0, hn0⟩ | ⟨e0, he0, hL0, hn0⟩ | ho | hdead
      · exact absurd ((congrArg Prod.fst (hon e0 he0 hn0)).symm.trans hj0) hij
      · have := hon e0 he0 hn0
        subst this
        exact absurd hL0 hx
      · exact absurd ho (hnown j)
      · rw [hlive] at hdead
        exact absurd hdead (by simp)
    · have hmem : e ∈ s'.2.held.filter (fun e => e.1 != j) :=
        List.mem_filter.mpr ⟨he, by simpa using hej⟩
      rw [hf] at hmem
      rcases List.mem_append.mp hmem with hold | hnew
      · have he0 := (List.mem_filter.mp hold).1
        obtain ⟨-, hword', hbox', -⟩ := hkept e he0 (.inl hej)
        rcases hword' with hsame | ⟨-, -, r', -, ho', honly⟩
        · exact hon e he0 ((names_congr hsame hbox' r).mp hn)
        · have := honly r hn
          subst this
          rcases ho' with ho' | hdead
          · exact absurd ho' (hnown j)
          · rw [hlive] at hdead
            exact absurd hdead (by simp)
      · obtain ⟨-, hjh, hback⟩ := hsent e hnew
        have := hon (j, e.2) hjh (hback r hn)
        exact absurd (congrArg Prod.fst this) hij.symm
  · intro k hk
    by_cases hkj : k = j
    · subst hkj
      rcases hown r hk with ho | hdead | ⟨hnone, -⟩ | ⟨hnone, -⟩
      · exact hnown k ho
      · rw [hlive] at hdead
        exact absurd hdead (by simp)
      · exact hnone (i, x) hxh hij hxn
      · exact hnone (i, x) hxh hij hxn
    · have hmem : (k, H.own r) ∈ s'.2.held.filter (fun e => e.1 != j) :=
        List.mem_filter.mpr ⟨hk, by simpa using hkj⟩
      rw [hf] at hmem
      rcases List.mem_append.mp hmem with hold | hnew
      · exact hnown k (List.mem_filter.mp hold).1
      · obtain ⟨-, hjh, -⟩ := hsent _ hnew
        exact hnown j hjh

end Commonware.Raw.Rep







