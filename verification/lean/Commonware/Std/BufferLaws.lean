import Commonware.Core.Wp
import Commonware.LawProof.Alloc
import Commonware.LawProof.AlwaysCalc
import Commonware.LawProof.AlwaysLaws
import Commonware.LawProof.Append
import Commonware.LawProof.AsMut
import Commonware.LawProof.AsMutLaws
import Commonware.LawProof.Basic
import Commonware.LawProof.Block
import Commonware.LawProof.BlockRec
import Commonware.LawProof.Boxed
import Commonware.LawProof.BufsLen
import Commonware.LawProof.BytesAlways
import Commonware.LawProof.BytesClone
import Commonware.LawProof.BytesDrop
import Commonware.LawProof.BytesDropLive
import Commonware.LawProof.BytesLaws
import Commonware.LawProof.BytesReach
import Commonware.LawProof.Chunks
import Commonware.LawProof.ClaimHoles
import Commonware.LawProof.Clone
import Commonware.LawProof.CloneLaw
import Commonware.LawProof.CloneLawAlways
import Commonware.LawProof.CloneLawDesc
import Commonware.LawProof.CloneLawHole
import Commonware.LawProof.Coalesce
import Commonware.LawProof.CopyFromSlice
import Commonware.LawProof.CountDown
import Commonware.LawProof.CountFrame
import Commonware.LawProof.CountLive
import Commonware.LawProof.CountOdd
import Commonware.LawProof.CountShape
import Commonware.LawProof.CountStep
import Commonware.LawProof.DropBuf
import Commonware.LawProof.DropBufAlways
import Commonware.LawProof.DropBufDesc
import Commonware.LawProof.DropBufLaw
import Commonware.LawProof.DropBufNative
import Commonware.LawProof.DropBufShare
import Commonware.LawProof.DropMut
import Commonware.LawProof.DropMutAlways
import Commonware.LawProof.Drops
import Commonware.LawProof.EmptyShare
import Commonware.LawProof.EmptyView
import Commonware.LawProof.Ext
import Commonware.LawProof.Extend
import Commonware.LawProof.ExternalRelease
import Commonware.LawProof.Foot
import Commonware.LawProof.Format
import Commonware.LawProof.Frame
import Commonware.LawProof.FrameHoles
import Commonware.LawProof.Free
import Commonware.LawProof.FreezeAlways
import Commonware.LawProof.FreezeLaw
import Commonware.LawProof.FromVec
import Commonware.LawProof.Grow
import Commonware.LawProof.IO
import Commonware.LawProof.IntoBytes
import Commonware.LawProof.IntoBytesAlways
import Commonware.LawProof.IntoBytesExternal
import Commonware.LawProof.IntoBytesLaw
import Commonware.LawProof.IntoBytesOwner
import Commonware.LawProof.IntoBytesStatic
import Commonware.LawProof.IntoMut
import Commonware.LawProof.IntoMutSpared
import Commonware.LawProof.Join
import Commonware.LawProof.LiftCalc
import Commonware.LawProof.LiveDown
import Commonware.LawProof.Local
import Commonware.LawProof.Localize
import Commonware.LawProof.MutOver
import Commonware.LawProof.OverKept
import Commonware.LawProof.Perm
import Commonware.LawProof.PollBind
import Commonware.LawProof.Promote
import Commonware.LawProof.PromoteFoot
import Commonware.LawProof.PromoteLive
import Commonware.LawProof.PromoteOwner
import Commonware.LawProof.PutBytes
import Commonware.LawProof.PutSlice
import Commonware.LawProof.ReadPoll
import Commonware.LawProof.Reads
import Commonware.LawProof.RepHoles
import Commonware.LawProof.Rewrite
import Commonware.LawProof.Separation
import Commonware.LawProof.SetLen
import Commonware.LawProof.ShareRelease
import Commonware.LawProof.SliceAlways
import Commonware.LawProof.SliceLaw
import Commonware.LawProof.SliceLawFoot
import Commonware.LawProof.Sole
import Commonware.LawProof.SpareWrite
import Commonware.LawProof.Spared
import Commonware.LawProof.StaysWeak
import Commonware.LawProof.Trade
import Commonware.LawProof.Transfer
import Commonware.LawProof.Trunc
import Commonware.LawProof.Vocab
import Commonware.LawProof.VocabLaws
import Commonware.LawProof.VocabMore
import Commonware.LawProof.VocabRely
import Commonware.LawProof.WeakViews
import Commonware.LawProof.WithinCalc
import Commonware.LawProof.WithinGen
import Commonware.LawProof.WithinLaws
import Commonware.LawProof.Writes

/-!
# What proofs may know of the buffer types

The generated `iobuf` keeps the bytes of a buffer in the heap of the world, and a handle holds
a pointer into it. Proofs about code that holds buffers use the definitions and laws of this
file and nothing else of the buffer types: they never unfold a definition below or a buffer
operation. Each law is a theorem of `LawProof/` about the generated code.

```text
 definition    meaning                              over the generated iobuf
 Bufs w hs     the named handles are valid          some ghost g with Live D (w, g) in which
               together in w                        our task i holds each h of hs: (i, h) in
                                                    g.held
 foot w hs     the cells Bufs and view read         blocks, records, owner and count cells of
                                                    hs
 view w h      the readable bytes of h              Rep.viewBytes w h
 region w b n  the first n bytes of the capacity    bytesAt w b.ptr n
               of b, when all n are written
 Spared hs w w' no cell disappeared, and of the     the cells of footH of hs but the refs
               cells hs reach all but the shared    cells of records and the counts of Bytes
               reference counts are unchanged       shares
 cap b, len b  capacity and readable length         the fields cap, len
 Rely hs       a step of another task               TaskRely D L [i] from a ghost of Bufs w hs
```

Laws are of two kinds. An operation that reads no cell (`len`, `capacity`, `set_len`,
`truncate`) has an equation: proofs keep rewriting with it. An operation that reads or writes
cells (`with_capacity`, `as_ref`, `as_mut` and its write-back, `freeze`, the conversion to
`IoBufs`) has a `wp` law that carries `Bufs`, a frame (`Keeps` of the other handles' cells)
and `Unmoved` (the other handles show the same bytes). The `wp` laws are `M.RGAt` facts with
`TaskRely` and `TaskGuar` of the rely-guarantee layer of `Core/RawConcRep.lean`.

Which reading. `Live` (`Core/RawConcRep.lean`) is `Inv` over every handle of every task, and
`Inv` (`Core/RawRep.lean`) asks each record to count exactly the references of the handles it
is taken over. So `Inv` over our handles alone is false as soon as another task holds a clone,
and `Bufs` is read through `Live`. A world does not fix the ghost state, and a law is a fact
about worlds, so the ghost is existential: `Bufs w hs` says that some ghost makes the counting
layer hold with `hs` ours. With a fixed ghost `frame` would be false: a step that rewrites the
owner cell of another task's clone keeps `foot w hs` and breaks `Live`. With the existential
ghost `Bufs` reads only the cells of `foot w hs`, by localization:

```text
 in a ghost of w with hs ours           in the localized ghost
 our handles hs                         kept
 a handle or reference of another task  a token of that record (H.token), in over when
 that names a record of hs              the reference is past the limit
 a Bytes of another task that shares a  a copy of our Bytes with that count cell
 count cell of hs
 every other handle                     dropped
```

`Inv` of the localized ghost reads only the cells of `foot w hs` (`footH`). So `frame` and
`bufs_nil` hold without a premise (`LawProof/Localize.lean`, `Frame.lean`). `Rely` names the
ghost it steps from, one in which `hs` are ours, so `rely` reads `TaskStep` at that ghost.

`set_len` can expose bytes nobody wrote. A slice over such bytes is undefined behaviour
(`fromRawParts` of `Core/RawMem.lean`). So `setLen_ok` asks that the bytes are written (`region`
is some), and no law describes a buffer whose readable bytes were never written.

Other tasks act between the steps: `Rely hs w w'` is what they may do while we hold `hs`, and
`rely` says that one such step keeps `Bufs` and the bytes of every handle we hold. No law
assumes that we hold the only handle of an allocation: `Bufs` names our handles, and other
tasks may hold more, so a clone or a drop of ours composes with theirs through `Rely`.

`Std/BufferLawsOps.lean` has the laws of the other operations that proofs use.
`Std/BufferLawsGuar.lean` has what a call leaves of the rest of the world (`Stays`), merges of
chunk lists (`Merges`) and the footprint that its cells keep (`foot_keeps`).
-/

namespace Commonware.Buf

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

-- The vocabulary of the laws: the definitions of LawProof/Vocab.lean.
export Commonware.LawProof (BufEff BufRunEff Bufs CellsOut FootFrom Handle Keeps Lone Merges Rely
  Spared Stays Unmoved blen cap cat endOf foot freshPost len region setLen startOf staysPost
  truncTo view Handle.mut Handle.buf Handle.bytes Handle.bufs Handle.muts)

theorem stays_refl (fp : List Nat) (w : World) : Stays fp w w := by
  first
  | exact Commonware.LawProof.stays_refl
  | (apply Commonware.LawProof.stays_refl <;> assumption)
  | (apply Commonware.LawProof.stays_refl; done)

/-! ## Structure -/

/-- A handle may be forgotten: it moves to the handles nobody names. -/
theorem forget {w : World} {h : Handle} {hs : List Handle} (hb : Bufs w (h :: hs)) :
    Bufs w hs := by
  first
  | exact Commonware.LawProof.forget
  | (apply Commonware.LawProof.forget <;> assumption)
  | (apply Commonware.LawProof.forget; done)

/-- The order of the named handles does not matter. -/
theorem perm {w : World} {hs hs' : List Handle} (hb : Bufs w hs) (hp : hs.Perm hs') :
    Bufs w hs' := by
  first
  | exact Commonware.LawProof.perm
  | (apply Commonware.LawProof.perm <;> assumption)
  | (apply Commonware.LawProof.perm; done)

/-- An effect that keeps the cells of `foot` keeps `Bufs` and the bytes of every handle. -/
theorem frame {w w' : World} {hs : List Handle} (hb : Bufs w hs)
    (_hk : Keeps (foot w hs) w w') : Bufs w' hs ∧ Unmoved hs w w' := by
  first
  | exact Commonware.LawProof.frame
  | (apply Commonware.LawProof.frame <;> assumption)
  | (apply Commonware.LawProof.frame; done)

/-- A step of another task keeps `Bufs` and the bytes of every handle we hold. -/
theorem rely {w w' : World} {hs : List Handle} (hb : Bufs w hs) (_hr : Rely hs w w') :
    Bufs w' hs ∧ Unmoved hs w w' := by
  first
  | exact Commonware.LawProof.rely
  | (apply Commonware.LawProof.rely <;> assumption)
  | (apply Commonware.LawProof.rely; done)

/-- No step is a step of another task. -/
theorem rely_refl {w : World} {hs : List Handle} (_hb : Bufs w hs) : Rely hs w w := by
  first
  | exact Commonware.LawProof.rely_refl
  | (apply Commonware.LawProof.rely_refl <;> assumption)
  | (apply Commonware.LawProof.rely_refl; done)

/-- No handle reaches a cell. -/
theorem foot_nil (w : World) : foot w [] = [] := by
  first
  | exact Commonware.LawProof.foot_nil
  | (apply Commonware.LawProof.foot_nil <;> assumption)
  | (apply Commonware.LawProof.foot_nil; done)

/-- In the start world no handle is named and no cell exists. -/
theorem bufs_init (cs : List Nat) : Bufs (World.init cs) [] := by
  first
  | exact Commonware.LawProof.bufs_init
  | (apply Commonware.LawProof.bufs_init <;> assumption)
  | (apply Commonware.LawProof.bufs_init; done)

/-- Naming no handle is valid in every world: the empty ghost names no handle, and `Inv` of no
handle holds. -/
theorem bufs_nil (w : World) : Bufs w [] := by
  first
  | exact Commonware.LawProof.bufs_nil
  | (apply Commonware.LawProof.bufs_nil <;> assumption)
  | (apply Commonware.LawProof.bufs_nil; done)

/-- A valid `IoBufMut` has at most `cap` readable bytes, all written: its view is the
region of its length. -/
theorem mut_view {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    len b ≤ cap b ∧ view w (.mut b) = region w b (len b) ∧ (view w (.mut b)).isSome := by
  first
  | exact Commonware.LawProof.mut_view
  | (apply Commonware.LawProof.mut_view <;> assumption)
  | (apply Commonware.LawProof.mut_view; done)

/-- The readable bytes of a valid `IoBufMut` are `len` bytes. -/
theorem view_size {w : World} {b : IoBufMut} {hs : List Handle} {a : Array U8}
    (hb : Bufs w (.mut b :: hs)) (hv : view w (.mut b) = some a) : a.size = len b := by
  first
  | exact Commonware.LawProof.view_size
  | (apply Commonware.LawProof.view_size <;> assumption)
  | (apply Commonware.LawProof.view_size; done)

/-! ## Operations that read no cell -/

/-- `IoBufMut::capacity`. -/
theorem capacity_eq (b : IoBufMut) : IoBufMut.capacity b = pure ⟨(cap b).toUInt64⟩ := by
  first
  | exact Commonware.LawProof.capacity_eq
  | (apply Commonware.LawProof.capacity_eq <;> assumption)
  | (apply Commonware.LawProof.capacity_eq; done)

/-- `IoBufMut::set_len`: it panics exactly when `n` exceeds the capacity. -/
theorem set_len_eq (b : IoBufMut) (n : Usize) :
    IoBufMut.set_len b n =
      if n.val.toNat ≤ cap b then pure ((), setLen b n.val.toNat) else M.panic := by
  first
  | exact Commonware.LawProof.set_len_eq
  | (apply Commonware.LawProof.set_len_eq <;> assumption)
  | (apply Commonware.LawProof.set_len_eq; done)

/-- The length after `set_len(n)` is `n`. The length is a `usize` field, so `n` is below
`2 ^ 64`: a length of `2 ^ 64` reads back as 0. -/
theorem setLen_len (b : IoBufMut) {n : Nat} (_hn : n < 2 ^ 64) : len (setLen b n) = n := by
  first
  | exact Commonware.LawProof.setLen_len
  | (apply Commonware.LawProof.setLen_len <;> assumption)
  | (apply Commonware.LawProof.setLen_len; done)

theorem setLen_cap (b : IoBufMut) (n : Nat) : cap (setLen b n) = cap b := by
  first
  | exact Commonware.LawProof.setLen_cap
  | (apply Commonware.LawProof.setLen_cap <;> assumption)
  | (apply Commonware.LawProof.setLen_cap; done)

/-- After `set_len(n)` over `n` written bytes the handle is valid, its readable bytes are
those `n`, and its capacity holds the same bytes. -/
theorem setLen_ok {w : World} {b : IoBufMut} {hs : List Handle} {n : Nat}
    (hb : Bufs w (.mut b :: hs)) (hn : n ≤ cap b) (hw : (region w b n).isSome) :
    Bufs w (.mut (setLen b n) :: hs) ∧ view w (.mut (setLen b n)) = region w b n
      ∧ ∀ k, region w (setLen b n) k = region w b k := by
  first
  | exact Commonware.LawProof.setLen_ok
  | (apply Commonware.LawProof.setLen_ok <;> assumption)
  | (apply Commonware.LawProof.setLen_ok; done)

/-- `IoBufMut::truncate`. -/
theorem truncate_eq (b : IoBufMut) (n : Usize) {lent : List (IoBufMut → M Unit)} :
    IoBufMut.truncate b n lent = pure ((), truncTo b n.val.toNat) := by
  first
  | exact Commonware.LawProof.truncate_eq
  | (apply Commonware.LawProof.truncate_eq <;> assumption)
  | (apply Commonware.LawProof.truncate_eq; done)

theorem truncTo_len (b : IoBufMut) (n : Nat) : len (truncTo b n) = min (len b) n := by
  first
  | exact Commonware.LawProof.truncTo_len
  | (apply Commonware.LawProof.truncTo_len <;> assumption)
  | (apply Commonware.LawProof.truncTo_len; done)

theorem truncTo_cap (b : IoBufMut) (n : Nat) : cap (truncTo b n) = cap b := by
  first
  | exact Commonware.LawProof.truncTo_cap
  | (apply Commonware.LawProof.truncTo_cap <;> assumption)
  | (apply Commonware.LawProof.truncTo_cap; done)

/-- After `truncate(n)` the handle is valid, it shows the first readable bytes, and its
capacity holds the same bytes. -/
theorem truncTo_ok {w : World} {b : IoBufMut} {hs : List Handle} (n : Nat)
    (hb : Bufs w (.mut b :: hs)) :
    Bufs w (.mut (truncTo b n) :: hs)
      ∧ view w (.mut (truncTo b n)) = (view w (.mut b)).map (·.extract 0 (min (len b) n))
      ∧ ∀ k, region w (truncTo b n) k = region w b k := by
  first
  | exact Commonware.LawProof.truncTo_ok
  | (apply Commonware.LawProof.truncTo_ok <;> assumption)
  | (apply Commonware.LawProof.truncTo_ok; done)

/-! ## Operations that read or write cells -/

/-- `IoBufMut::with_capacity(n)`: an empty handle of capacity `n`, valid with the others,
nothing else changed. It panics exactly when `n` exceeds `isize::MAX`. -/
theorem with_capacity {w : World} {hs : List Handle} (n : Usize) (hb : Bufs w hs) :
    wp (IoBufMut.with_capacity n)
      { ok := fun b w' => Bufs w' (.mut b :: hs) ∧ len b = 0 ∧ cap b = n.val.toNat
          ∧ n.val.toNat < 2 ^ 63 ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
        panic := ¬ n.val.toNat < 2 ^ 63 } w := by
  first
  | exact Commonware.LawProof.with_capacity
  | (apply Commonware.LawProof.with_capacity <;> assumption)
  | (apply Commonware.LawProof.with_capacity; done)

/-- `AsRef<[u8]>` of `IoBufMut`: the readable bytes, read in place. -/
theorem as_ref {w : World} {b : IoBufMut} {hs : List Handle} (_hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsRef.as_ref (T := Array U8) b)
      { ok := fun a w' => w' = w ∧ view w (.mut b) = some a } w := by
  first
  | exact Commonware.LawProof.as_ref
  | (apply Commonware.LawProof.as_ref <;> assumption)
  | (apply Commonware.LawProof.as_ref; done)

/--
`AsMut<[u8]>` of `IoBufMut`: the readable bytes, and the end of the borrow. Ending it with
bytes of the same length, in any later world where the handle is valid, makes them the
readable bytes, keeps length and capacity, and changes nothing the other handles read.
-/
theorem as_mut {w : World} {b : IoBufMut} {hs : List Handle} (_hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsMut.as_mut (T := Array U8) b)
      { ok := fun r w' => w' = w ∧ view w (.mut b) = some r.1
          ∧ ∀ (w₁ : World) (hs' : List Handle) (v : Array U8), Bufs w₁ (.mut b :: hs') →
            v.size = len b →
            wp (r.2 v)
              { ok := fun b' w₂ => Bufs w₂ (.mut b' :: hs') ∧ view w₂ (.mut b') = some v
                  ∧ len b' = len b ∧ cap b' = cap b
                  ∧ Keeps (foot w₁ hs') w₁ w₂ ∧ Unmoved hs' w₁ w₂ } w₁ } w := by
  first
  | exact Commonware.LawProof.as_mut
  | (apply Commonware.LawProof.as_mut <;> assumption)
  | (apply Commonware.LawProof.as_mut; done)

/-- `IoBufMut::freeze`: an `IoBuf` of the readable bytes, nothing the others read changed. -/
theorem freeze {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (IoBufMut.freeze b)
      { ok := fun y w' => Bufs w' (.buf y :: hs) ∧ view w' (.buf y) = view w (.mut b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.freeze
  | (apply Commonware.LawProof.freeze <;> assumption)
  | (apply Commonware.LawProof.freeze; done)

/-- `From<IoBufMut> for IoBufs`: one chunk of the readable bytes, nothing the others read
changed. -/
theorem into_bufs {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.From.from (Self := IoBufs) b)
      { ok := fun y w' => Bufs w' (.bufs y :: hs) ∧ view w' (.bufs y) = view w (.mut b)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  first
  | exact Commonware.LawProof.into_bufs
  | (apply Commonware.LawProof.into_bufs <;> assumption)
  | (apply Commonware.LawProof.into_bufs; done)

/-! ## Derived: what clients use, from the laws only -/

/-- An effect that changes no cell keeps every cell of a footprint. -/
theorem keeps_of_cells {foot : List Nat} {w w' : World} (h : w'.cells = w.cells) :
    Keeps foot w w' := by
  first
  | exact Commonware.LawProof.keeps_of_cells
  | (apply Commonware.LawProof.keeps_of_cells <;> assumption)
  | (apply Commonware.LawProof.keeps_of_cells; done)

theorem keeps_refl (foot : List Nat) (w : World) : Keeps foot w w := by
  first
  | exact Commonware.LawProof.keeps_refl
  | (apply Commonware.LawProof.keeps_refl <;> assumption)
  | (apply Commonware.LawProof.keeps_refl; done)

/-- A step that keeps every cell the handles reach holds them. -/
theorem spared_of_keeps {hs : List Handle} {w w' : World} (h : Keeps (foot w hs) w w') :
    Spared hs w w' := by
  first
  | exact Commonware.LawProof.spared_of_keeps
  | (apply Commonware.LawProof.spared_of_keeps <;> assumption)
  | (apply Commonware.LawProof.spared_of_keeps; done)

theorem spared_refl (hs : List Handle) (w : World) : Spared hs w w := by
  first
  | exact Commonware.LawProof.spared_refl
  | (apply Commonware.LawProof.spared_refl <;> assumption)
  | (apply Commonware.LawProof.spared_refl; done)

end Commonware.Buf

