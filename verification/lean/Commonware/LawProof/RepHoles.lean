import Commonware.Core.RawRepExamples

/-!
# Worlds that `Rep` rejects: five unreachable states

Each world below holds a state that no supported run reaches, and `Inv` accepted it until
`Core/RawRep.lean` checked what the section names. Each test proves that `Inv` rejects the
world now, and that the named check is what rejects it. The last test of each section shows
that the nearest reachable world still passes.

```text
 world        what it holds                                 check that rejects it
 wide         a view at address 2^64 without provenance     provOk: address <= usize::MAX
 wideRec      a record at base 2^64                         recordAt: base + size <= MAX
 tokNull      a token over a record whose block is null     repH of a token: storageOk
 tokAlias     a token whose record reaches, through an      repH of a token: storageOk,
              owner's external record, the block that an    the record's Bytes is checked
              IoBufMut holds alone                          by repBytes
 detached     an empty view without provenance inside a     within: both views without
              Bytes at base 1000                            provenance
 unaligned    a block at base 1 and a record at base 2,     heapBlock, recordAt: base is
              both of alignment 8                           a multiple of the alignment
```
-/

namespace Commonware.LawProof.RepHoles

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Raw.RepExamples
  Commonware.Sync Commonware.RawBytes

/-- A world of the given cells, each unlocked. -/
def mkWorld (cs : List Val) : World :=
  { World.init [] with cells := cs.map (fun v => ⟨v, .free⟩) }

/-- A live writable heap allocation of `size` zero bytes at `base`. -/
def byteAlloc (base size align : Nat) : Val :=
  Cell.enc ({
    base := base
    layout := ⟨size, align⟩
    live := true
    writable := true
    heap := true
    content := .bytes (List.replicate size (some 0)) } : Alloc)

/-- A record allocation at `base` holding `rec`. -/
def recAlloc (base : Nat) (rec : RecordV) : Val :=
  Cell.enc ({
    base := base
    layout := D.recordLayout
    live := true
    writable := true
    heap := true
    content := .typed tyRecord (some (Cell.enc rec)) } : Alloc)

/-! ## A view at address 2^64 -/

/-- An address past `usize::MAX` without provenance. -/
def widePtr : Ptr := .addr (2 ^ 64)

theorem wide_provOk : provOk (mkWorld []) widePtr = false := by rfl

theorem wide_bytes : Inv D (mkWorld []) [.bytes ⟨widePtr, 0, .static⟩] = false := by rfl

theorem wide_mut : Inv D (mkWorld []) [.bufMut widePtr 0 0 Ptr.null] = false := by rfl

theorem wide_buf : Inv D (mkWorld [Cell.enc Ptr.null]) [.buf widePtr 0 ⟨0⟩] = false := by rfl

/-- The largest address passes. -/
theorem max_bytes : Inv D (mkWorld []) [.bytes ⟨.addr usizeMax, 0, .static⟩] = true := by rfl

/-! ## A record at base 2^64 -/

/-- An `IoBuf` over a native record at base `rb` whose block is at base 16. -/
def recWorld (rb : Nat) : World :=
  mkWorld [byteAlloc 16 8 1, Cell.enc (usize 1),
    recAlloc rb ⟨⟨1⟩, .native (.into 0 16 8 0) ⟨8, 1⟩⟩, Cell.enc (Ptr.into 2 rb 16 0)]

theorem wideRec_recordAt : recordAt D (recWorld (2 ^ 64)) (.into 2 (2 ^ 64) 16 0) = none := by
  rfl

theorem wideRec_inv : Inv D (recWorld (2 ^ 64)) [.buf (.into 0 16 8 0) 4 ⟨3⟩] = false := by rfl

/-- A record that ends at `usize::MAX - 7` passes. -/
theorem highRec_inv :
    Inv D (recWorld (2 ^ 64 - 24)) [.buf (.into 0 16 8 0) 4 ⟨3⟩] = true := by rfl

/-! ## A token over a record whose storage is not valid -/

/-- A record whose native block is the null pointer, counted once. -/
def tokNull : World :=
  mkWorld [Cell.enc (usize 1), recAlloc 16 ⟨⟨0⟩, .native Ptr.null ⟨0, 0⟩⟩]

theorem tokNull_storage : storageOk D tokNull (.native Ptr.null ⟨0, 0⟩) = false := by rfl

theorem tokNull_inv : Inv D tokNull [.token (.into 1 16 16 0)] = false := by rfl

/-- The same token over a record whose block is a heap block passes. -/
theorem tokBlock_inv :
    Inv D (mkWorld [Cell.enc (usize 1), recAlloc 16 ⟨⟨0⟩, .native (.into 2 32 8 0) ⟨8, 1⟩⟩,
      byteAlloc 32 8 1]) [.token (.into 1 16 16 0)] = true := by rfl

/-- A heap `Bytes` over the block of cell 0. -/
def bInner : Bytes := ⟨.into 0 16 8 0, 4, .heap (.into 0 16 8 0) ⟨8, 1⟩ ⟨1⟩⟩

/-- An owner whose word is the external record of cell 3. -/
def oNested : OwnerV := ⟨.into 3 32 16 0, .addr 1, 0⟩

/-- A `from_owner` share of that owner. -/
def bOuter : Bytes := ⟨.addr 1, 0, .owner tyOwner (Cell.enc oNested) ⟨4⟩⟩

/-- Cell 0 is the block an `IoBufMut` holds alone. The record of cell 6 keeps `bOuter`,
whose owner's record (cell 3) keeps `bInner` over cell 0. -/
def tokAlias : World :=
  mkWorld [byteAlloc 16 8 1, Cell.enc (usize 1), Cell.enc (usize 1),
    recAlloc 32 ⟨⟨2⟩, .external bInner⟩, Cell.enc (usize 1), Cell.enc (usize 1),
    recAlloc 64 ⟨⟨5⟩, .external bOuter⟩]

theorem tokAlias_storage : storageOk D tokAlias (.external bOuter) = false := by rfl

theorem tokAlias_inv :
    Inv D tokAlias [.token (.into 6 64 16 0), .bufMut (.into 0 16 8 0) 4 8 (descWord 8 0 0)]
      = false := by rfl

/-! ## An empty view without provenance inside a view with provenance -/

/-- A heap `Bytes` of 8 bytes at base 1000. -/
def b1000 : Bytes := ⟨.into 0 1000 8 0, 8, .heap (.into 0 1000 8 0) ⟨8, 1⟩ ⟨1⟩⟩

theorem detached_within : within b1000.ptr b1000.len (.addr 1) 0 = false := by rfl

theorem detached_inv :
    Inv D (mkWorld [byteAlloc 1000 8 1, Cell.enc (usize 1), Cell.enc (usize 1),
      recAlloc 32 ⟨⟨2⟩, .external b1000⟩, Cell.enc (Ptr.into 3 32 16 0)])
      [.buf (.addr 1) 0 ⟨4⟩] = false := by rfl

/-- An empty view without provenance inside an empty `Bytes` without provenance passes. -/
theorem detached_empty_within : within (.addr 1) 0 (.addr 1) 0 = true := by rfl

/-! ## A block and a record off their alignment -/

/-- A block of alignment 8 at base `bb` and a record at base `rb`, with an `IoBuf`. -/
def alignWorld (bb rb : Nat) : World :=
  mkWorld [byteAlloc bb 8 8, Cell.enc (usize 1),
    recAlloc rb ⟨⟨1⟩, .native (.into 0 bb 8 0) ⟨8, 8⟩⟩, Cell.enc (Ptr.into 2 rb 16 0)]

theorem unaligned_heapBlock : heapBlock (alignWorld 1 2) 0 1 ⟨8, 8⟩ = false := by rfl

theorem unaligned_recordAt : recordAt D (alignWorld 8 2) (.into 2 2 16 0) = none := by rfl

theorem unaligned_inv : Inv D (alignWorld 1 2) [.buf (.into 0 1 8 0) 4 ⟨3⟩] = false := by rfl

/-- The same world at bases 8 and 16 passes. -/
theorem aligned_inv : Inv D (alignWorld 8 16) [.buf (.into 0 8 8 0) 4 ⟨3⟩] = true := by rfl

end Commonware.LawProof.RepHoles
