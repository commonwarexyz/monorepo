import Commonware.Core.RawConcRep

/-!
# Checks of the counting layer on worlds that the loom scenarios of `owner.rs` pass through

Each check builds a world with the raw rows (`Core/RawMem.lean`) and evaluates `Inv` or `repH`
of `Core/RawRep.lean` on the handles. The programs are tests of those definitions: they do
what the Rust code does to memory at one point of a scenario, they are not the Rust code.
`true` means the definitions accept a state Rust reaches. `false` means they reject a state
that a defect would reach. The runs start at `World.init []`, whose oracle answers 0, so the
first byte block has base 1 and a record base 8.

```text
 check                    scenario (owner.rs tests)                         Inv
 descView                 frozen IoBufMut: descriptor, tail = cap - len     true
 descWrongLayout          descriptor size 16 over a block of 8              false
 promoted                 promotion: record refs 2, source and new view     true
 promotedLost             the same with one view not named (lost count)     false
 droppedOnce              after one drop of two: refs 1, one view           true
 countMaxPlusOne          refs = MAX_REFCOUNT + 1 (clone_shared allows it)  true
 countMaxPlusTwo          refs = MAX_REFCOUNT + 2                           false
 emptyDefault             IoBuf::default: null word, dangling, len 0        true
 staticSlice              IoBuf::from_static: null word, 'static region     true
 writableUnderEmpty       null word over a heap block                       false
 twoDescriptors           two descriptor holders of one block               false
 ownerShare               Bytes::from_owner over a native record view       true
 ownerShareClones         two clones of that Bytes, both named              true
 ownerShareCloneLost      count 2, one clone named                          false
 externalWithClone        external record, its Bytes cloned and named       true
 externalCloneLost        the same with one more clone not named            false
 sharedCountCell          two records, one count cell                       false (Separate)
 twoRecordsOneBlock       two records, one block                            false (Separate)
 recordAndHeapShare       a record and a heap Bytes over one block          false (Separate)
 twoSharesOneDescriptor   two from_owner shares of one descriptor           false (Separate)
 oneShareOneDescriptor    one such share, cloned, both clones named         true
 sharedOwnerCell          two IoBuf handles, one owner cell                 false (Separate)
 shareCountMaxPlusOne     Bytes share count isize::MAX + 1                  true (repH)
 shareCountMaxPlusTwo     Bytes share count isize::MAX + 2                  false (repH)
 truncatedBlock           heap block holding fewer bytes than its layout    false (repH)
 cloneInFlight            after clone's fetch_add, ghost token held         true
 cloneInFlightNoToken     the same without the token                        false
 lostPromotion 0, 1       lost exchange before discard; after retain        true
 lostPromotion 2          the unpublished candidate named                   false
 raceFinal                count 0 before release, nothing named             true
 raceFinalToken           a token of a record at count 0                    false
 lostPromotionOwned       stage 0, the loser owns its unpublished candidate  true
 lostPromotionOwnedTwice  the candidate owned twice                          false (Separate)
 raceFinalOwned           count 0, the releasing task owns record, count     true
                          and block
 raceFinalOwnedNamed      a record still named by a handle, also owned       false (Separate)
 recordWordSize           a record word whose size is not Record's           false (repH)
 recordOffHeap            a record outside the heap                          false (repH)
 recordOddBase            a record at base 9                                 false (repH)
 overToken                a token past the limit on a record at count 2      true (Live)
 overPoisoned             a Bytes past the limit on that record's count cell false (Live)
 overOwned                an owned cell in the list past the limit           false (Live)
 overFarView              a heap Bytes past the limit, its view elsewhere    false (Live)
```

The sibling checks of `Rep` reject worlds that no run makes: a typed static region of size 0
(`staticTypedZero_rejected`), two unrelated empty views without provenance
(`withinUnrelated_rejected`). `boxIntoRaw` at an invalid layout and `staticSlice` of more than
`isize::MAX` bytes are undefined (`boxIntoRaw_invalid_ub`, `staticSlice_long_ub`), so every
allocation of a run has a valid layout, and `Raw.place` puts it at a positive multiple of its
alignment, ending at or below `usize::MAX`. An owned cell may hold a count (`ownCount_ok`):
the release path owns the count cell of the record it frees.

`wideDescriptor_rejected` and `wideDescriptorMut_rejected` are theorems: no descriptor word of
more than 64 bits passes `Rep`, since Rust reads a word as a `usize`.
-/

namespace Commonware.Raw.RepExamples

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/- The examples that make a `Bytes` with `from_owner` hold for every table of owner destructors:
none of them panics in `as_ref`, where the table would run. -/
variable [OwnerDrops]

/-! The test types are stored as the extractor stores every extracted type
(`Core/CellExample.lean`): constructor index, then the fields in declaration order. -/

instance : Cell StorageV where
  enc
    | .native b l => Val.ctor 0 [Cell.enc b, Cell.enc l]
    | .external b => Val.ctor 1 [Cell.enc b]
  dec v :=
    match v.unctor with
    | some (0, [a0, a1]) => do
      let b ← Cell.dec a0
      let l ← Cell.dec a1
      pure (.native b l)
    | some (1, [a0]) => do
      let b ← Cell.dec a0
      pure (.external b)
    | _ => none
  dec_enc := by cell_dec_enc

instance : Cell RecordV where
  enc
    | ⟨refs, storage⟩ => Val.ctor 0 [Cell.enc refs, Cell.enc storage]
  dec v :=
    match v.unctor with
    | some (0, [a0, a1]) => do
      let refs ← Cell.dec a0
      let storage ← Cell.dec a1
      pure ⟨refs, storage⟩
    | _ => none
  dec_enc := by cell_dec_enc

instance : Cell OwnerV where
  enc
    | ⟨word, ptr, len⟩ => Val.ctor 0 [Cell.enc word, Cell.enc ptr, Cell.enc len]
  dec v :=
    match v.unctor with
    | some (0, [a0, a1, a2]) => do
      let word ← Cell.dec a0
      let ptr ← Cell.dec a1
      let len ← Cell.dec a2
      pure ⟨word, ptr, len⟩
    | _ => none
  dec_enc := by cell_dec_enc

/-- Type tags of the tests. -/
def tyRecord : Nat := 4
def tyOwner : Nat := 5

/-- The decoders of the tests. -/
def D : Decoders :=
  { recordTag := tyRecord, record := Cell.dec,
    owner := fun t v => if t = tyOwner then Cell.dec v else none, recordLayout := ⟨16, 8⟩ }

/-- A descriptor word of `FORMAT_64`: size, log2 of the alignment, tail. -/
def descWord (size log2Align tail : Nat) : Ptr :=
  .addr (size * 2 ^ 24 + tail * 2 ^ 7 + log2Align * 2 + 1)

/-- `Inv` of the handles that `m` returns, in the world it leaves. -/
def check (m : M (List H)) : Bool :=
  match m.run 60 (World.init []) with
  | .ok hs w => Inv D w hs
  | _ => false

/-- `repH` of the one handle that `m` returns. -/
def checkRep (m : M H) : Bool :=
  match m.run 60 (World.init []) with
  | .ok h w => repH D w h
  | _ => false

/-- A block of 8 bytes at alignment 1 whose first 4 bytes are written. -/
def block : M Ptr := do
  let p ← alloc ⟨8, 1⟩ false
  writeBytes p 7 4
  pure p

/-- A record over that block with `refs` references. -/
def record (p : Ptr) (refs : Nat) : M Ptr := do
  let c ← Atomic.new (usize refs)
  boxIntoRaw tyRecord (RecordV.mk c (.native p ⟨8, 1⟩)) ⟨16, 8⟩

def descView : M (List H) := do
  let p ← block
  let c ← Atomic.new (descWord 8 0 4)
  pure [.buf p 4 c]

theorem descView_ok : check descView = true := by rfl

def descWrongLayout : M (List H) := do
  let p ← block
  let c ← Atomic.new (descWord 16 0 12)
  pure [.buf p 4 c]

theorem descWrongLayout_rejected : check descWrongLayout = false := by rfl

def promoted : M (List H) := do
  let p ← block
  let r ← record p 2
  let c₁ ← Atomic.new r
  let c₂ ← Atomic.new r
  pure [.buf p 4 c₁, .buf p 4 c₂]

theorem promoted_ok : check promoted = true := by rfl

def promotedLost : M (List H) := do
  let p ← block
  let r ← record p 2
  let c₁ ← Atomic.new r
  pure [.buf p 4 c₁]

theorem promotedLost_rejected : check promotedLost = false := by rfl

def droppedOnce : M (List H) := do
  let p ← block
  let r ← record p 1
  let c₁ ← Atomic.new r
  pure [.buf p 4 c₁]

theorem droppedOnce_ok : check droppedOnce = true := by rfl

def countAbove (k : Nat) : M H := do
  let p ← block
  let r ← record p (maxRefcount + k)
  let c ← Atomic.new r
  pure (.buf p 4 c)

theorem countMaxPlusOne_ok : checkRep (countAbove 1) = true := by rfl

theorem countMaxPlusTwo_rejected : checkRep (countAbove 2) = false := by rfl

def emptyDefault : M (List H) := do
  let c ← Atomic.new Ptr.null
  pure [.buf (Ptr.dangling 1) 0 c]

theorem emptyDefault_ok : check emptyDefault = true := by rfl

def staticView' : M (List H) := do
  let p ← staticSlice #[1, 2, 3]
  let c ← Atomic.new Ptr.null
  pure [.buf p 3 c]

theorem staticSlice_ok : check staticView' = true := by rfl

def writableUnderEmpty : M (List H) := do
  let p ← block
  let c ← Atomic.new Ptr.null
  pure [.buf p 4 c]

theorem writableUnderEmpty_rejected : check writableUnderEmpty = false := by rfl

def twoDescriptors : M (List H) := do
  let p ← block
  let c₁ ← Atomic.new (descWord 8 0 4)
  let c₂ ← Atomic.new (descWord 8 0 4)
  pure [.buf p 4 c₁, .buf p 4 c₂]

theorem twoDescriptors_rejected : check twoDescriptors = false := by rfl

/-- A `from_owner` share over a native record view with one reference. -/
def ownerShareOf : M Bytes := do
  let p ← block
  let r ← record p 1
  Bytes.fromOwner (fun (o : OwnerV) => fromRawPartsAt o.ptr o.len) tyOwner (OwnerV.mk r p 4)

def ownerShare : M (List H) := do
  let b ← ownerShareOf
  pure [.bytes b]

theorem ownerShare_ok : check ownerShare = true := by rfl

def ownerShareClones : M (List H) := do
  let b ← ownerShareOf
  let b' ← b.clone
  pure [.bytes b, .bytes b']

theorem ownerShareClones_ok : check ownerShareClones = true := by rfl

def ownerShareCloneLost : M (List H) := do
  let b ← ownerShareOf
  let _ ← b.clone
  pure [.bytes b]

theorem ownerShareCloneLost_rejected : check ownerShareCloneLost = false := by rfl


/-- An `IoBuf` over an external record whose `Bytes` has a named clone: the share counts the
clone and the inner `Bytes`. -/
def externalWith (unnamed : Bool) : M (List H) := do
  let b ← Bytes.fromVec #[1, 2, 3]
  let b₂ ← b.clone
  if unnamed then
    let _ ← b.clone
  let c ← Atomic.new (usize 1)
  let r ← boxIntoRaw tyRecord (RecordV.mk c (.external b)) ⟨16, 8⟩
  let cell ← Atomic.new r
  let p ← add b.ptr 1
  pure [.buf p 2 cell, .bytes b₂]

theorem externalWithClone_ok : check (externalWith false) = true := by rfl

theorem externalCloneLost_rejected : check (externalWith true) = false := by rfl

/-! ## Separation: states that each handle's `Rep` and the counts accept, and `Separate` rejects

Each check also shows that the other clauses of `Inv` accept the state, so the rejection is the
separation clause's. -/

/-- The clauses of `Inv` other than `Separate`, and `Separate`, of what `m` returns. -/
def checkSplit (m : M (List H)) : Bool × Bool :=
  match m.run 60 (World.init []) with
  | .ok hs w => (hs.all (repH D w) && countsOk D w hs && sharesOk D w hs && disjoint D w hs,
      Separate D w hs)
  | _ => (false, false)

/-- A record over `p` whose count is the cell `c`. -/
def recordWith (c : Atomic Usize) (p : Ptr) : M Ptr :=
  boxIntoRaw tyRecord (RecordV.mk c (.native p ⟨8, 1⟩)) ⟨16, 8⟩

/-- Two records over two blocks that share one count cell. A clone of one raises the count
that the other's token reads. -/
def sharedCountCell : M (List H) := do
  let pa ← block
  let pb ← block
  let c ← Atomic.new (usize 1)
  let ra ← recordWith c pa
  let rb ← recordWith c pb
  let ca ← Atomic.new ra
  let cb ← Atomic.new rb
  pure [.buf pa 4 ca, .buf pb 4 cb]

theorem sharedCountCell_rejected : checkSplit sharedCountCell = (true, false) := by rfl

/-- Two records with one token each over one block. Dropping one frees the other's view. -/
def twoRecordsOneBlock : M (List H) := do
  let p ← block
  let r₁ ← record p 1
  let r₂ ← record p 1
  let c₁ ← Atomic.new r₁
  let c₂ ← Atomic.new r₂
  pure [.buf p 4 c₁, .buf p 4 c₂]

theorem twoRecordsOneBlock_rejected : checkSplit twoRecordsOneBlock = (true, false) := by rfl

/-- A native record and a heap `Bytes` over one block. -/
def recordAndHeapShare : M (List H) := do
  let p ← block
  let r ← record p 1
  let cell ← Atomic.new r
  let c ← Atomic.new (usize 1)
  pure [.buf p 4 cell, .bytes ⟨p, 4, .heap p ⟨8, 1⟩ c⟩]

theorem recordAndHeapShare_rejected : checkSplit recordAndHeapShare = (true, false) := by rfl

/-- Two `from_owner` shares whose owners hold one descriptor of one block. -/
def twoSharesOneDescriptor : M (List H) := do
  let p ← block
  let asRefAt := fun (o : OwnerV) => fromRawPartsAt o.ptr o.len
  let b₁ ← Bytes.fromOwner asRefAt tyOwner (OwnerV.mk (descWord 8 0 4) p 4)
  let b₂ ← Bytes.fromOwner asRefAt tyOwner (OwnerV.mk (descWord 8 0 4) p 4)
  pure [.bytes b₁, .bytes b₂]

theorem twoSharesOneDescriptor_rejected :
    checkSplit twoSharesOneDescriptor = (true, false) := by rfl

/-- One `from_owner` share over a descriptor view, cloned and named twice: one holder. -/
def oneShareOneDescriptor : M (List H) := do
  let p ← block
  let b ← Bytes.fromOwner (fun (o : OwnerV) => fromRawPartsAt o.ptr o.len) tyOwner
    (OwnerV.mk (descWord 8 0 4) p 4)
  let b' ← b.clone
  pure [.bytes b, .bytes b']

theorem oneShareOneDescriptor_ok : check oneShareOneDescriptor = true := by rfl

/-- Two `IoBuf` handles over two blocks of one layout that share one owner cell. Promoting
one through a clone changes the other's word. -/
def sharedOwnerCell : M (List H) := do
  let pa ← block
  let pb ← block
  let c ← Atomic.new (descWord 8 0 4)
  pure [.buf pa 4 c, .buf pb 4 c]

theorem sharedOwnerCell_rejected : checkSplit sharedOwnerCell = (true, false) := by rfl

set_option linter.unusedSimpArgs false in
/-- A descriptor word of more than 64 bits: Rust reads only its low 64 bits. -/
theorem wideDescriptor_rejected (D : Decoders) (w : World) (p : Ptr) (n d : Nat)
    (h : 2 ^ 64 ≤ d) : repBufCore D w p n (.addr d) = false := by
  have hd : d ≠ 0 := by omega
  have hlt : ¬ d < 2 ^ 64 := by omega
  cases p <;> simp [repBufCore, hd, hlt]

set_option linter.unusedSimpArgs false in
/-- The same for an `IoBufMut` word. -/
theorem wideDescriptorMut_rejected (D : Decoders) (w : World) (p : Ptr) (n cap d : Nat)
    (h : 2 ^ 64 ≤ d) : repMut D w p n cap (.addr d) = false := by
  have hd : d ≠ 0 := by omega
  have hlt : ¬ d < 2 ^ 64 := by omega
  cases p <;> simp [repMut, hd, hlt]

/-- A descriptor view of a block whose stored bytes stop before the end of its layout: no
allocation row makes one, and a write of the spare capacity would be out of bounds. -/
def truncatedBlock : M (List H) := do
  let p ← block
  match p with
  | .into a .. =>
    let x ← load a
    store a { x with content := .bytes ((List.replicate 4 (some 7)) ++ [none]) }
  | .addr _ => pure ()
  let c ← Atomic.new (descWord 8 0 4)
  pure [.buf p 4 c]

theorem truncatedBlock_rejected : check truncatedBlock = false := by rfl

/-! ## States inside a race (the loom models of `owner.rs`)

What `Inv` says between two effects of a racing operation. A reference that an operation
holds before its handle exists is a ghost `token`, and a record that no thread has published
is named by nobody. -/

/-- `clone_shared` (owner.rs:941-956) after its `fetch_add`, before the new handle exists
(clone_races_concurrent_drop, owner.rs:1778). -/
def cloneInFlight (withToken : Bool) : M (List H) := do
  let p ← block
  let r ← record p 2
  let c ← Atomic.new r
  pure (if withToken then [.buf p 4 c, .token r] else [.buf p 4 c])

theorem cloneInFlight_ok : check (cloneInFlight true) = true := by rfl

theorem cloneInFlightNoToken_rejected : check (cloneInFlight false) = false := by rfl

/-- `OwnerCell::promote` (owner.rs:546-581) of a task that lost the exchange
(losing_promotion_retains_winner, owner.rs:1978). Stage 0: after the failed exchange, before
`discard`: the winner's record counts the source and the winner's view, the loser's candidate
over the same block is unpublished. Stage 1: after the loser's `clone_shared` of the winner,
before its handle exists. Stage 2: stage 0 with the candidate named, which `Inv` rejects. -/
def lostPromotion (stage : Nat) : M (List H) := do
  let p ← block
  let rB ← record p (if stage = 1 then 3 else 2)
  let rA ← record p 2
  let cx ← Atomic.new rB
  let cy ← Atomic.new rB
  pure ([.buf p 4 cx, .buf p 4 cy] ++
    (if stage = 1 then [.token rB] else if stage = 2 then [.token rA] else []))

theorem lostPromotionBeforeDiscard_ok : check (lostPromotion 0) = true := by rfl

theorem lostPromotionRetain_ok : check (lostPromotion 1) = true := by rfl

theorem lostPromotionCandidateNamed_rejected : check (lostPromotion 2) = false := by rfl

/-- `drop_shared_race_final` (owner.rs:1030-1047): the last `fetch_sub` left 0 and the release
has not run. Nothing names the record then, and a token of it is rejected
(promoted_concurrent_drops_release_once, owner.rs:2067). -/
def raceFinal (withToken : Bool) : M (List H) := do
  let p ← block
  let r ← record p 0
  pure (if withToken then [.token r] else [])

theorem raceFinal_ok : check (raceFinal false) = true := by rfl

theorem raceFinalToken_rejected : check (raceFinal true) = false := by rfl

/-- `OwnerCell::promote` of a task that lost the exchange, before `discard` (owner.rs:567-571):
the loser owns its unpublished candidate alone. Owning it twice is rejected. -/
def lostPromotionOwned (twice : Bool) : M (List H) := do
  let p ← block
  let rB ← record p 2
  let rA ← record p 2
  let cx ← Atomic.new rB
  let cy ← Atomic.new rB
  let own := (allocId rA).toList.map H.own
  pure ([.buf p 4 cx, .buf p 4 cy] ++ own ++ (if twice then own else []))

theorem lostPromotionOwned_ok : check (lostPromotionOwned false) = true := by rfl

theorem lostPromotionOwnedTwice_rejected :
    checkSplit (lostPromotionOwned true) = (true, false) := by rfl

/-- `drop_shared_race_final` (owner.rs:1030-1047) with the release owned: the last `fetch_sub`
left 0, and the releasing task owns the record, its count and its block. A record that a
handle still names cannot be owned. -/
def raceFinalOwned (named : Bool) : M (List H) := do
  let p ← block
  let c ← Atomic.new (usize (if named then 1 else 0))
  let r ← boxIntoRaw tyRecord (RecordV.mk c (.native p ⟨8, 1⟩)) ⟨16, 8⟩
  let own := (allocId r).toList.map H.own ++ [H.own c.id]
    ++ (if named then [] else (allocId p).toList.map H.own)
  if named then
    let cx ← Atomic.new r
    pure (.buf p 4 cx :: own)
  else pure own

theorem raceFinalOwned_ok : check (raceFinalOwned false) = true := by rfl

theorem raceFinalOwnedNamed_rejected : checkSplit (raceFinalOwned true) = (true, false) := by rfl

/-- A heap `Bytes` whose share count is `isize::MAX + k`. -/
def bytesCountAbove (k : Nat) : M H := do
  let p ← block
  let c ← Atomic.new (usize (isizeMax + k))
  pure (.bytes ⟨p, 4, .heap p ⟨8, 1⟩ c⟩)

/-- `isize::MAX + 1` is reached: the clone that makes it aborts only after its `fetch_add`. -/
theorem shareCountMaxPlusOne_ok : checkRep (bytesCountAbove 1) = true := by rfl

/-- One more is past the abort. -/
theorem shareCountMaxPlusTwo_rejected : checkRep (bytesCountAbove 2) = false := by rfl

/-- The record of `droppedOnce` named by a word whose size is not the record layout's:
`release_record` frees a record with `Layout::new::<Record>()`. -/
def recordWordSize : M (List H) := do
  let p ← block
  match (← record p 1) with
  | .into a b _ o =>
    let c ← Atomic.new (Ptr.into a b 8 o)
    pure [.buf p 4 c]
  | r =>
    let c ← Atomic.new r
    pure [.buf p 4 c]

theorem recordWordSize_rejected : check recordWordSize = false := by rfl

/-- A record in a writable allocation outside the heap: its release would free memory that the
allocator never gave. -/
def recordOffHeap : M (List H) := do
  let p ← block
  let n ← Atomic.new (usize 1)
  let r ← fresh ⟨16, 8⟩ true false
    (.typed tyRecord (some (Cell.enc (RecordV.mk n (.native p ⟨8, 1⟩)))))
  let c ← Atomic.new r
  pure [.buf p 4 c]

theorem recordOffHeap_rejected : check recordOffHeap = false := by rfl

/-- The record of `droppedOnce` moved to base 9: the generated code reads an odd word as a
descriptor. -/
def recordOddBase : M (List H) := do
  let p ← block
  match (← record p 1) with
  | .into a _ s o =>
    let x ← load a
    store a { x with base := 9 }
    let c ← Atomic.new (Ptr.into a 9 s o)
    pure [.buf p 4 c]
  | r =>
    let c ← Atomic.new r
    pure [.buf p 4 c]

theorem recordOddBase_rejected : check recordOddBase = false := by rfl

/-! ## References past the limit (`Live` of Core/RawConcRep.lean)

`Live` lowers each count by the references past the limit that raised it (`cellsLess`). A
`Bytes` entry on the count cell of a record would let the sole `IoBuf` of the record read a raw
count of 2 as 1: its drop would then leave the block alive and reached by nobody. `overApart`
rejects it: the count cell is claimed as the count of the record and as the count of a share.
`Inv` alone accepts it. -/

/-- The record of `p` with `refs` references, and its count cell. -/
def recordCount (p : Ptr) (refs : Nat) : M (Atomic Usize × Ptr) := do
  let c ← Atomic.new (usize refs)
  let r ← boxIntoRaw tyRecord (RecordV.mk c (.native p ⟨8, 1⟩)) ⟨16, 8⟩
  pure (c, r)

/-- One `IoBuf` of a record, held by task 0, and one reference past the limit of task 1. Case 0:
a token of the record at count 2, as `clone_shared` of task 1 takes it when it finds the count
past the limit. Case 1: a heap `Bytes` on the count cell of the record at count 2. Case 2: an
owned cell, the record at count 1. Case 3: a heap `Bytes` with a block and a count cell of its
own whose view lies in the block of the record at count 1. -/
def overState (case : Nat) : M Ghost := do
  let p ← block
  let (k, r) ← recordCount p (if case ≤ 1 then 2 else 1)
  let c ← Atomic.new r
  let k' ← Atomic.new (usize 1)
  let q ← block
  let e : H := match case with
    | 0 => .token r
    | 1 => .bytes ⟨Ptr.null, 0, .heap Ptr.null ⟨0, 0⟩ k⟩
    | 2 => .own k.id
    | _ => .bytes ⟨p, 0, .heap q ⟨8, 1⟩ k'⟩
  pure ⟨[(0, .buf p 4 c)], [(1, e)]⟩

/-- The two Boolean parts of `Live` in the world that `m` leaves: `Inv` of the held handles
with the references past the limit taken back, and `arcsOk`. -/
def checkLive (m : M Ghost) : Bool × Bool :=
  match m.run 60 (World.init []) with
  | .ok g w => (Inv D (cellsLess D (cellsOf w) g.over) g.handles, arcsOk D (cellsOf w) g)
  | _ => (false, false)

theorem overToken_ok : checkLive (overState 0) = (true, true) := by rfl

theorem overPoisoned_rejected : checkLive (overState 1) = (true, false) := by rfl

theorem overOwned_rejected : checkLive (overState 2) = (true, false) := by rfl

theorem overFarView_rejected : checkLive (overState 3) = (true, false) := by rfl

/-! ## Sibling checks of `Rep` -/

/-- A live read-only allocation off the heap at base 16 that holds a typed value, of size 0 and
alignment 0. `staticSlice` makes only byte allocations of a valid layout of positive size. -/
def staticTypedZero : World :=
  let x : Alloc :=
    { base := 16, layout := ⟨0, 0⟩, content := .typed 99 none, live := true, writable := false,
      heap := false }
  { World.init [] with cells := [⟨Cell.enc x, .free⟩] }

theorem staticTypedZero_rejected : staticView staticTypedZero (.into 0 16 0 0) 0 = false := by
  decide +kernel

/-- Two empty views without provenance at different addresses: no `add` makes one from the
other. The same address passes. -/
theorem withinUnrelated_rejected : within (.addr 100) 0 (.addr 1) 0 = false := by decide

theorem withinSame_ok : within (.addr 100) 0 (.addr 100) 0 = true := by decide

/-- `Box::into_raw` at a layout of alignment 0 is undefined: no type has that layout. -/
theorem boxIntoRaw_invalid_ub {Q : Post Ptr} {w : World} :
    ¬ wp (boxIntoRaw (T := U64) 1 0 ⟨8, 0⟩) Q w := by
  unfold boxIntoRaw
  rw [if_neg (by decide)]
  simp only [wp_ub]
  exact id

/-- A slice of more than `isize::MAX` bytes does not exist. -/
theorem staticSlice_long_ub {v : Array U8} (hv : isizeMax < v.size) {Q : Post Ptr} {w : World} :
    ¬ wp (staticSlice v) Q w := by
  unfold staticSlice
  rw [if_neg (by omega)]
  simp only [wp_ub]
  exact id

/-- The count cell of a released record holds one `usize`, no allocation, and the release path
owns it (`raceFinalOwned_ok`). The integer cell 0 is that count cell. -/
theorem ownCount_ok :
    repH D { World.init [] with cells := [⟨Cell.enc (usize 0), .free⟩] } (.own 0) = true := by
  rfl

theorem countCell_enc : Cell.enc (usize 0) = .int 0 := rfl

/-- An owned allocation at base 0 with layout (usize::MAX + 100, 0) passes `repH`: an owned cell
claims no layout. No run makes it: every allocation comes from `Raw.fresh` at a valid layout
(`boxIntoRaw_invalid_ub`, `staticSlice_long_ub`, `alloc`, `adoptVec`). -/
theorem ownBadAlloc_accepted :
    let x : Alloc :=
      { base := 0, layout := ⟨usizeMax + 100, 0⟩, content := .typed 1 none, live := true,
        writable := true, heap := true }
    repH D { World.init [] with cells := [⟨Cell.enc x, .free⟩] } (.own 0) = true := by
  decide +kernel

end Commonware.Raw.RepExamples

