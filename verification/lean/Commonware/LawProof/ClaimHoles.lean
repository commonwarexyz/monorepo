import Commonware.Core.RawRepExamples

/-!
# Ghost states with a cell claimed twice

`overApart` (Core/RawConcRep.lean) asks every cell that a reference past the limit claims to be
claimed by every entry of the ghost in a role that shares it. An entry claims every cell of its
footprint (`footH_claims`). Each state below breaks that for one pair of claims, or has a token past
the limit that names no record. No supported run reaches any of them: a reference past the limit
keeps its count raised, so nothing it counts is released or owned, and a count cell counts one
thing. `Inv` and the `Arc` counts accept each state, and only `overApart` rejects it. The last test
shows that the nearest reachable state of the first one passes.

```text
 state      task 0 holds                  past the limit                 the cell claimed twice
 ownArc     the record, its count cell    task 1: an Arc on that count   count cell: own, arc
            and its block, owned          cell
 ownToken   the record and its count      task 1: a token of the record  record: own, record
            cell, owned
 arcToken   nothing                       task 1: a token of a record,   count cell: count of
                                          task 2: an Arc on its count    the record, arc
 ownView    the block, owned              task 1: a heap Bytes whose     block: own, view
                                          view lies in that block
 ownBlock   a block, owned                task 1: a token of a record    block: own, block of
                                          whose storage is that block    the record
 mutBlock   an IoBufMut of a record over  task 1: a heap Bytes whose     block: own, view
            a block                       view lies in that block
 dangling   nothing                       task 1: a token whose word     (none: the token
                                          names no record                names no record)
 arcFree    the record, its count cell    task 1: an Arc on a count cell (none: passes)
            and its block, owned          of its own
```

A share whose `Bytes` are all past the limit is a different hole: `Inv` counts the owner
reference of a share only while a held `Bytes` holds the share, so `Live` accepts such a share
over a record whose count is 1 (`orphanShare`). Then `try_into_mut` takes the record's block in
place and the share keeps a view in it. A witness of `Bufs` leaves such a share out
(`live_backed` in LawProof/IntoMutSpared.lean), and the step from there keeps `Live`.

```text
 state                  task 0 holds              past the limit            Inv, Arc, overApart
 orphanShare            an IoBuf of a record      task 1: a from_owner      true, true, true
                        at count 1                share over its view
 the same, reused       the IoBufMut of that      the same share            true, true, false
                        IoBuf in place
 backed, and reused     the IoBuf, the IoBufMut   none                      true, true, true
```
-/

namespace Commonware.LawProof.ClaimHoles

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Raw.RepExamples Commonware.Sync
  Commonware.RawBytes

/- The examples that make a `Bytes` with `from_owner` hold for every table of owner destructors:
none of them panics in `as_ref`, where the table would run. -/
variable [OwnerDrops]

/-- The `Arc` part of `arcsOk`: every `Arc` count equals its references. -/
def arcPart (w : World) (g : Ghost) : Bool :=
  (g.held ++ g.over).all fun e => match e.2 with
    | .arc c =>
      countAt w c == some (arcRefs (g.held ++ g.over) c) && decide (arcRefs g.held c ≤ isizeMax + 1)
    | .weak c => countAt w c == some (arcRefs (g.held ++ g.over) c)
    | _ => true

theorem arcsOk_parts (w : World) (g : Ghost) : arcsOk D w g = (arcPart w g && overApart D w g) :=
  rfl

/-- `Inv` with the references past the limit taken back, the `Arc` counts and `overApart`, in
the world that `m` leaves. -/
def parts (m : M Ghost) : Bool × Bool × Bool :=
  match m.run 60 (World.init []) with
  | .ok g w =>
    (Inv D (cellsLess D (cellsOf w) g.over) g.handles, arcPart (cellsOf w) g,
      overApart D (cellsOf w) g)
  | _ => (false, false, false)

/-- The cell id of a pointer with provenance. -/
def cellOf (p : Ptr) : Nat := (allocId p).getD 0

/-- Task 0 owns a record, its count cell and its block, as the release path does after the last
reference went. Task 1 holds an `Arc` reference past the limit on that count cell. -/
def ownArc : M Ghost := do
  let p ← block
  let (k, r) ← recordCount p 1
  pure ⟨[(0, .own (cellOf r)), (0, .own k.id), (0, .own (cellOf p))], [(1, .arc k)]⟩

/-- Task 0 owns a record and its count cell. Task 1 holds a token of the record past the
limit. -/
def ownToken : M Ghost := do
  let p ← block
  let (k, r) ← recordCount p 1
  pure ⟨[(0, .own (cellOf r)), (0, .own k.id)], [(1, .token r)]⟩

/-- No task holds a handle. Task 1 holds a token of a record past the limit, task 2 an `Arc`
reference past the limit on the count cell of that record. -/
def arcToken : M Ghost := do
  let p ← block
  let (k, r) ← recordCount p 1
  pure ⟨[], [(1, .token r), (2, .arc k)]⟩

/-- Task 0 owns a block. Task 1 holds a heap `Bytes` past the limit whose view lies in that block,
with a count cell of its own. -/
def ownView : M Ghost := do
  let q ← block
  let k ← Atomic.new (usize 1)
  pure ⟨[(0, .own (cellOf q))], [(1, .bytes ⟨q, 0, .heap q ⟨8, 1⟩ k⟩)]⟩

/-- Task 0 owns a block. Task 1 holds a token past the limit of a record whose storage is that
block. -/
def ownBlock : M Ghost := do
  let p ← block
  let (_, r) ← recordCount p 1
  pure ⟨[(0, .own (cellOf p))], [(1, .token r)]⟩

/-- Task 0 holds an `IoBufMut` of a record over block `p`, which it holds alone. Task 1 holds a heap
`Bytes` past the limit whose view and block are `p`. -/
def mutBlock : M Ghost := do
  let p ← block
  let (_, r) ← recordCount p 1
  let k ← Atomic.new (usize 1)
  pure ⟨[(0, .bufMut p 0 8 r)], [(1, .bytes ⟨p, 0, .heap p ⟨8, 1⟩ k⟩)]⟩

/-- Task 1 holds a token past the limit whose word names no record. -/
def dangling : M Ghost := pure ⟨[], [(1, .token (.addr 0))]⟩

/-- The nearest reachable state to `ownArc`: the `Arc` past the limit counts on a cell of its
own. -/
def arcFree : M Ghost := do
  let p ← block
  let (k, r) ← recordCount p 1
  let a ← Atomic.new (usize 1)
  pure ⟨[(0, .own (cellOf r)), (0, .own k.id), (0, .own (cellOf p))], [(1, .arc a)]⟩

/-- Task 0 holds an `IoBuf` of a record whose count is 1, or with `reuse` the `IoBufMut` that
`try_into_mut` makes of it in place. Unless `backed`, task 1 holds past the limit a `from_owner`
share over the view of that record, a share that no held `Bytes` holds. In a run the reference
of the share's owner keeps the count at 2, and `try_into_mut` copies. -/
def orphanShare (reuse backed : Bool) : M Ghost := do
  let p ← block
  let (_, r) ← recordCount p 1
  let c ← Atomic.new r
  let z ← Bytes.fromOwner (fun (o : OwnerV) => fromRawPartsAt o.ptr o.len) tyOwner
    (OwnerV.mk r p 4)
  pure ⟨[(0, if reuse then .bufMut p 4 8 r else .buf p 4 c)],
    if backed then [] else [(1, .bytes z)]⟩

theorem ownArc_parts : parts ownArc = (true, true, false) := by rfl

theorem ownToken_parts : parts ownToken = (true, true, false) := by rfl

theorem arcToken_parts : parts arcToken = (true, true, false) := by rfl

theorem ownView_parts : parts ownView = (true, true, false) := by rfl

theorem ownBlock_parts : parts ownBlock = (true, true, false) := by rfl

theorem mutBlock_parts : parts mutBlock = (true, true, false) := by rfl

theorem dangling_parts : parts dangling = (true, true, false) := by rfl

theorem arcFree_parts : parts arcFree = (true, true, true) := by rfl

/-- `Live` accepts the share past the limit that no held `Bytes` backs. -/
theorem orphanShare_parts : parts (orphanShare false false) = (true, true, true) := by rfl

/-- The `IoBufMut` made in place holds the block alone, and the share's view lies in it. -/
theorem orphanReuse_parts : parts (orphanShare true false) = (true, true, false) := by rfl

/-- Without the share, the `IoBuf` and the `IoBufMut` made of it in place both pass. -/
theorem backedShare_parts : parts (orphanShare false true) = (true, true, true) := by rfl

theorem backedReuse_parts : parts (orphanShare true true) = (true, true, true) := by rfl

/-- `Live` rejects a state whose `overApart` part is false. -/
theorem not_live_of_parts {m : M Ghost} (h : parts m = (true, true, false)) :
    match m.run 60 (World.init []) with
    | .ok g w => ¬ Live D (w, g)
    | _ => False := by
  unfold parts at h
  cases hr : m.run 60 (World.init []) with
  | ok g w =>
    rw [hr] at h
    intro hl
    have h2 : arcsOk D (cellsOf w) g = true := hl.2.1
    rw [arcsOk_parts] at h2
    have h3 := congrArg (fun x => x.2.2) h
    simp only at h3
    rw [h3, Bool.and_false] at h2
    cases h2
  | _ => rw [hr] at h; simp at h

/-- `Live` rejects the state of `ownArc`. -/
theorem ownArc_not_live :
    match ownArc.run 60 (World.init []) with
    | .ok g w => ¬ Live D (w, g)
    | _ => False :=
  not_live_of_parts ownArc_parts

/-- `Live` rejects a block owned by one task that a token past the limit keeps. -/
theorem ownBlock_not_live :
    match ownBlock.run 60 (World.init []) with
    | .ok g w => ¬ Live D (w, g)
    | _ => False :=
  not_live_of_parts ownBlock_parts

/-- `Live` rejects the block of a held `IoBufMut` in the view of a `Bytes` past the limit. -/
theorem mutBlock_not_live :
    match mutBlock.run 60 (World.init []) with
    | .ok g w => ¬ Live D (w, g)
    | _ => False :=
  not_live_of_parts mutBlock_parts

/-- `Live` rejects a token past the limit that names no record. -/
theorem dangling_not_live :
    match dangling.run 60 (World.init []) with
    | .ok g w => ¬ Live D (w, g)
    | _ => False :=
  not_live_of_parts dangling_parts

/-- `Live` rejects the `IoBufMut` made in place while the share stays past the limit. -/
theorem orphanReuse_not_live :
    match (orphanShare true false).run 60 (World.init []) with
    | .ok g w => ¬ Live D (w, g)
    | _ => False :=
  not_live_of_parts orphanReuse_parts

/-- `Live` accepts the state of `arcFree`. -/
theorem arcFree_live :
    match arcFree.run 60 (World.init []) with
    | .ok g w => Live D (w, g)
    | _ => False := by
  have h : parts arcFree = (true, true, true) := arcFree_parts
  unfold parts at h
  cases hr : arcFree.run 60 (World.init []) with
  | ok g w =>
    rw [hr] at h
    have h1 := congrArg (fun x => x.1) h
    have h2 := congrArg (fun x => x.2.1) h
    have h3 := congrArg (fun x => x.2.2) h
    simp only at h1 h2 h3
    have hg : g.over.map (·.1) = [1] := by
      have : (match arcFree.run 60 (World.init []) with
        | .ok g _ => g.over.map (·.1) | _ => []) = [1] := by rfl
      rw [hr] at this; exact this
    refine ⟨h1, by rw [arcsOk_parts, h2, h3]; rfl, ?_, ?_⟩
    · show (g.over.map (·.1)).Nodup
      rw [hg]; decide
    · intro e he
      have hmem : e.1 ∈ g.over.map (·.1) := List.mem_map_of_mem he
      rw [hg] at hmem
      simp only [List.mem_singleton] at hmem
      rw [hmem]; decide
  | _ => rw [hr] at h; cases h

end Commonware.LawProof.ClaimHoles
