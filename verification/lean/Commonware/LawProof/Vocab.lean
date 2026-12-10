import Commonware.Extracted.commonware_runtime.Funs
import Commonware.Core.RawConcRep

/-!
# The buffer law vocabulary over the generated `iobuf`

`Std/BufferLaws.lean` states the buffer laws through a small vocabulary, and its table gives
each word a meaning over the code generated from `runtime/src/iobuf` over raw memory. This file
defines that vocabulary over the generated structures, so that each law is stated and proved,
or refuted, about the generated code. The last column says where a definition is more precise
than that table.

```text
 word          meaning over generated code                   more precise than the table
 Handle        IoBufMut, IoBuf, RawBytes.Bytes, and the      bytes is the raw Bytes
               chunk lists IoBufs, IoBufsMut of bufs.rs
 Handle.parts  the RawRep handles a handle stands for: its   none (the table names no
               fields, or the chunks of a chunk list         parts)
 D             Decoders of the generated Record and          none (the table leaves D open)
               BytesOwner Cell instances and type tags
 Bufs w hs     some task i and ghost g: Live D (w, g),       the parts of hs are a
               i took no reference past the limit, and the   sub-multiset of the held entries
               parts of hs are held by i, and every chunk    of i, and i is not past the
               list of hs has the shape bufs.rs keeps        limit
               (Canon)
 foot w hs     footH of each part                            none
 view w h      viewBytes of each part, laid end to end       none
 region w b n  bytesAt w b.ptr n, when n <= cap b            none
 len, cap      the fields len and cap                        none
 blen          the field len of an IoBuf                     none
 Rely hs       a TaskRely step, with any handles lent,       none
               from a ghost of Bufs w hs
 Spared hs     no cell lost, every cell of foot w hs the     a count is a cell that holds a
               same but for the value of a count             usize in both worlds
 Lone w b      the owner word of b is empty, a descriptor,   none
               or a record whose count is 1
 Stays, CellsOut, FootFrom, staysPost, freshPost             none: as in the law files
```

A chunk list is its chunks. `bufs.rs` keeps an `IoBufs` as a private enum of `IoBuf` chunks
(and an `IoBufsMut` of `IoBufMut` chunks), so a chunk list is no handle of the counting layer
of its own: its parts are the handles of its chunks, in order.

```text
 inner        parts                       Canon of IoBufs          Canon of IoBufsMut
 Single x     [x]                         none                     none
 Pair a       a.toList                    2 chunks, none empty     2 chunks
 Triple a     a.toList                    3 chunks, none empty     3 chunks
 Chunked d    d.items, front first        4 or more, none empty    4 or more
```

`Canon` is the shape the doc of `IoBufsInner` promises and every extracted operation of
`bufs.rs` keeps (`Chunks.lean`). Rust's array types fix the sizes of `Pair` and `Triple`, which
the Lean `Array` does not. A pair of empty chunks is not empty for `IoBufs::is_empty`, so a valid
`IoBufs` has the shape. For an `IoBufsMut` the doc asks only that each chunk of a longer shape
owns storage, which no law reads: its `Canon` is the sizes.

Why a sub-multiset. `Inv` counts handles: two entries for one owner cell, one block or one
record reference break it. So naming a handle twice in `hs` asks for two held entries, and a
law that ends one of them keeps the other.

Why `not OverBy i`. A task that took a reference past the limit aborts at its next step
(`Core/RawConcRep.lean`). The laws describe a task that runs on, as `Base` of
`Core/RawConcTargets.lean` does.

`len` and `cap` take no world: both read fields of the generated structure. The other words
read cells, so they take the world.

Why a count is a cell that holds a `usize`. `Rep` types every cell a footprint reaches: an owner
cell holds a pointer, a block or a record holds an allocation, and the reference count of a
record and the share count of a `Bytes` hold a `usize`. So in a valid world the cells of
`foot w hs` that hold a `usize` are exactly the shared counts that the law files name. Read
this way `Spared` needs no ghost and no list of the count cells, and its laws hold for every
handle. That the handles reach the same cells afterwards (`foot w' hs = foot w hs`) is a
theorem for valid handles (`Spared.foot` in `VocabLaws.lean`): `footH` reads owner cells and
records, never a count.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner commonware_runtime.iobuf.bufs

/-- The type tag of the generated `Record` as the generated code writes it: the term itself. -/
scoped notation "RECORD_TAG" => typeTag "commonware_runtime::iobuf::owner::Record"

/-- The type tag of the generated `Record` in `boxIntoRaw` (`Owner::with_refs`). -/
def recordTag : Nat := RECORD_TAG

/-- The type tag of the generated `BytesOwner` in `Bytes::from_owner` (`Owner::into_bytes`). -/
def ownerTag : Nat := typeTag "commonware_runtime::iobuf::owner::BytesOwner"

/-- The storage of a generated `Record` as the counting layer reads it. -/
def storageV : Storage → StorageV
  | .Native b l => .native b l
  | .External bs => .external bs

/-- How the generated `Record` and `BytesOwner` decode: through their generated `Cell`
instances. The record layout is the `Layout::new::<Record>()` of the generated
`Owner::with_refs` and `Owner::release_record`. -/
def D : Decoders where
  recordTag := recordTag
  recordLayout := ⟨40, 8⟩
  record v := (Cell.dec v : Option Record).map fun r => ⟨r.refs, storageV r.storage⟩
  owner tag v :=
    if tag = ownerTag then
      (Cell.dec v : Option BytesOwner).map fun o => ⟨o.owner._0, o.ptr, o.len.val.toNat⟩
    else none

/-- A buffer handle that a proof names, of the generated types. -/
inductive Handle where
  | mut (b : IoBufMut)
  | buf (b : IoBuf)
  | bytes (b : RawBytes.Bytes)
  | bufs (b : IoBufs)
  | muts (b : IoBufsMut)

/-- The chunks of an `IoBufs`, in order. -/
def chunkBufs (b : IoBufs) : List IoBuf :=
  match b.inner with
  | .Single x => [x]
  | .Pair a => a.toList
  | .Triple a => a.toList
  | .Chunked d => d.items

/-- The chunks of an `IoBufsMut`, in order. -/
def chunkMuts (b : IoBufsMut) : List IoBufMut :=
  match b.inner with
  | .Single x => [x]
  | .Pair a => a.toList
  | .Triple a => a.toList
  | .Chunked d => d.items

/-- The handle of the counting layer that a buffer of one chunk is. A chunk list is none: every
definition reads it through its chunks (`Handle.parts`), never through this value. -/
def Handle.h : Handle → H
  | .mut b => .bufMut b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0
  | .buf b => .buf b.ptr b.len.val.toNat b.owner._0
  | .bytes b => .bytes b
  | .bufs _ => .own 0
  | .muts _ => .own 0

/-- A handle of one buffer, not a chunk list. -/
def Handle.Single : Handle → Prop
  | .bufs _ => False
  | .muts _ => False
  | _ => True

/-- The handles of the counting layer that a handle stands for: its own, or those of the chunks
of a chunk list, in order. -/
def Handle.parts : Handle → List H
  | .bufs b => (chunkBufs b).map fun x => (Handle.buf x).h
  | .muts b => (chunkMuts b).map fun x => (Handle.mut x).h
  | h => [h.h]

theorem Handle.parts_single {x : Handle} (hx : x.Single) : x.parts = [x.h] := by
  cases x <;> first | rfl | exact hx.elim

/-- Every part of a handle is the handle of one buffer. -/
theorem Handle.mem_parts {x : Handle} {e : H} (he : e ∈ x.parts) :
    ∃ y : Handle, y.Single ∧ e = y.h := by
  cases x with
  | bufs b =>
    obtain ⟨y, -, rfl⟩ := List.mem_map.mp he
    exact ⟨.buf y, trivial, rfl⟩
  | muts b =>
    obtain ⟨y, -, rfl⟩ := List.mem_map.mp he
    exact ⟨.mut y, trivial, rfl⟩
  | «mut» b => exact ⟨.mut b, trivial, List.mem_singleton.mp he⟩
  | buf b => exact ⟨.buf b, trivial, List.mem_singleton.mp he⟩
  | bytes b => exact ⟨.bytes b, trivial, List.mem_singleton.mp he⟩

/-- The number of readable bytes of an `IoBuf`. -/
def blen (b : IoBuf) : Nat := b.len.val.toNat

/-- The shape that `bufs.rs` keeps (the module docs). -/
def Handle.Canon : Handle → Prop
  | .bufs b =>
    match b.inner with
    | .Single _ => True
    | .Pair a => a.size = 2 ∧ ∀ x ∈ a.toList, blen x ≠ 0
    | .Triple a => a.size = 3 ∧ ∀ x ∈ a.toList, blen x ≠ 0
    | .Chunked d => 4 ≤ d.items.length ∧ ∀ x ∈ d.items, blen x ≠ 0
  | .muts b =>
    match b.inner with
    | .Single _ => True
    | .Pair a => a.size = 2
    | .Triple a => a.size = 3
    | .Chunked d => 4 ≤ d.items.length
  | _ => True

/-- Every chunk list among `hs` has the shape `bufs.rs` keeps. -/
def Canons (hs : List Handle) : Prop := ∀ h ∈ hs, h.Canon

/-- The cells in `foot` are unchanged and no cell disappeared. -/
def Keeps (foot : List Nat) (w w' : World) : Prop :=
  w.cells.length ≤ w'.cells.length ∧ ∀ i ∈ foot, w'.cells[i]? = w.cells[i]?

/-- The readable bytes of a handle in a world: those of its parts, laid end to end. -/
def view (w : World) : Handle → Option (Array U8)
  | .bufs b => ((chunkBufs b).mapM fun x => viewBytes w (Handle.buf x).h).map
      fun vs => vs.flatten.toArray
  | .muts b => ((chunkMuts b).mapM fun x => viewBytes w (Handle.mut x).h).map
      fun vs => vs.flatten.toArray
  | h => (viewBytes w h.h).map List.toArray

/-- The handles show the same bytes in `w'` as in `w`. -/
def Unmoved (hs : List Handle) (w w' : World) : Prop :=
  ∀ h ∈ hs, view w' h = view w h

/-- The entries task `i` holds for the handles `hs`: one for each part. -/
def entries (i : Nat) (hs : List Handle) : List (Nat × H) :=
  hs.flatMap fun h => h.parts.map (i, ·)

/-- The ghost `g` makes the counting layer hold in `w`, with the parts of `hs` held by task `i`,
which took no reference past the limit. -/
def BufsAt (w : World) (hs : List Handle) (i : Nat) (g : Ghost) : Prop :=
  Live D (w, g) ∧ ¬ OverBy i (w, g) ∧ ∃ rest, (entries i hs ++ rest).Perm g.held

/-- The named handles are valid together in `w`. -/
def Bufs (w : World) (hs : List Handle) : Prop := (∃ i g, BufsAt w hs i g) ∧ Canons hs

/-- The cells that `Bufs` and `view` read of one handle: those of its parts. -/
def footOf (w : World) : Handle → List Nat
  | .bufs b => (chunkBufs b).flatMap fun x => footH D w (Handle.buf x).h
  | .muts b => (chunkMuts b).flatMap fun x => footH D w (Handle.mut x).h
  | h => footH D w h.h

/-- The cells that `Bufs` and `view` read. -/
def foot (w : World) (hs : List Handle) : List Nat := hs.flatMap (footOf w)

/-- The first `n` bytes of the capacity of `b`, when all of them are written. -/
def region (w : World) (b : IoBufMut) (n : Nat) : Option (Array U8) :=
  if n ≤ b.cap.val.toNat then (bytesAt w b.ptr n).map List.toArray else none

/-- The capacity of `b`. -/
def cap (b : IoBufMut) : Nat := b.cap.val.toNat

/-- The number of readable bytes of `b`. -/
def len (b : IoBufMut) : Nat := b.len.val.toNat

/-- `b` after `set_len(n)`. -/
def setLen (b : IoBufMut) (n : Nat) : IoBufMut := { b with len := ⟨n.toUInt64⟩ }

/-- `b` after `truncate(n)`. -/
def truncTo (b : IoBufMut) (n : Nat) : IoBufMut := { b with len := ⟨(min (len b) n).toUInt64⟩ }

/-- A step of another task, for the handles `hs` we hold: a step of a task outside our team
of one, from a ghost in which we hold `hs`, with any handles `L` lent. A lent handle is one
that other tasks clone through a shared borrow while its holder keeps it, such as the output
of a `Shared` future or a page in an `Arc` (`Core/RawConcRep.lean`). -/
def Rely (hs : List Handle) (w w' : World) : Prop :=
  ∃ L i g g', BufsAt w hs i g ∧ TaskRely D L [i] (w, g) (w', g')

/-! ## What a call leaves of the world -/

/-- What an operation leaves of the rest of the world: nothing but cells and the oracle position
changed (the weak memory and the thread views neither), no cell disappeared, and of the cells
that existed only those in `fp` changed. -/
def Stays (fp : List Nat) (w w' : World) : Prop :=
  w'.disk = w.disk ∧ w'.pending = w.pending ∧ w'.done = w.done ∧ w'.next = w.next ∧
    w'.tape = w.tape ∧ w'.trace = w.trace ∧ w'.weak = w.weak ∧ w'.views = w.views ∧
    w.pos ≤ w'.pos ∧ w.cells.length ≤ w'.cells.length ∧
    ∀ c, c < w.cells.length → c ∉ fp → w'.cells[c]? = w.cells[c]?

theorem stays_refl (fp : List Nat) (w : World) : Stays fp w w :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _, Nat.le_refl _, fun _ _ _ => rfl⟩

/-- Cell `c` holds a count, a `usize`, in both worlds, under the same lock state: a count
operation writes the value only. The value may change, also to 0 when the call ends the last
reference; a law that keeps handles valid says so by `Bufs` of the world after, whose `Inv`
counts their references. -/
def CountCell (w w' : World) (c : Nat) : Prop :=
  (cellAs (T := Usize) w c).isSome ∧ (cellAs (T := Usize) w' c).isSome ∧
    (w'.cells[c]?).map (·.lock) = (w.cells[c]?).map (·.lock)

/-- Cell `c` reads the same in `w'` as in `w`, or it holds a count in both. -/
def Same (w w' : World) (c : Nat) : Prop := w'.cells[c]? = w.cells[c]? ∨ CountCell w w' c

/-- What a call leaves of the handles `hs` it does not take: no cell disappeared, and every cell
they reach is the same but for the value of a count (see the module docs). -/
def Spared (hs : List Handle) (w w' : World) : Prop :=
  w.cells.length ≤ w'.cells.length ∧ ∀ c ∈ foot w hs, Same w w' c

/-- `b` is the only handle of its allocation: its owner word is empty, a descriptor, or a record
whose count is 1. -/
def Lone (w : World) (b : IoBuf) : Prop :=
  match cellAs (T := Ptr) w b.owner._0.id with
  | some (.addr d) => d = 0 ∨ d % 2 = 1
  | some word => ∃ r rec, recordAt D w word = some (r, rec) ∧ countAt w rec.refs = some 1
  | none => False

/-- The cell part of `Stays`: no cell of `w` is lost, and those outside `fp` keep their slots. -/
def CellsOut (fp : List Nat) (w w' : World) : Prop :=
  w.cells.length ≤ w'.cells.length ∧
    ∀ c, c < w.cells.length → c ∉ fp → w'.cells[c]? = w.cells[c]?

/-- The cells `hs` reach in `w'` are cells of `fp` or cells that `w` did not have. -/
def FootFrom (fp : List Nat) (w w' : World) (hs : List Handle) : Prop :=
  ∀ c ∈ foot w' hs, c ∈ fp ∨ w.cells.length ≤ c

/-- The guarantee of a call as a postcondition: a normal return left the rest of the world. -/
def staysPost {α : Type} (fp : List Nat) (w : World) : Post α where
  ok _ w' := Stays fp w w'
  panic := True
  crash _ := True
  div := True

/-- What a call that makes the handles `out y` promises of their cells: those of `fp` or new
ones. -/
def freshPost {α : Type} (fp : List Nat) (w : World) (out : α → List Handle) : Post α where
  ok y w' := FootFrom fp w w' (out y)
  panic := True
  crash _ := True
  div := True


/-! ## The definitions read what the table says -/

theorem foot_nil (w : World) : foot w [] = [] := rfl

theorem foot_cons_eq (w : World) (h : Handle) (hs : List Handle) :
    foot w (h :: hs) = footOf w h ++ foot w hs := rfl

/-- The cells of one handle are those of its parts. -/
theorem footOf_eq (w : World) (h : Handle) : footOf w h = h.parts.flatMap (footH D w) := by
  cases h <;> simp [footOf, Handle.parts, List.flatMap_map]

theorem footOf_single (w : World) {h : Handle} (hx : h.Single) : footOf w h = footH D w h.h := by
  cases h <;> first | rfl | exact hx.elim

/-- The cells of a handle of one buffer, first in the cells of a list. -/
theorem foot_cons_single (w : World) {h : Handle} (hs : List Handle) (hx : h.Single) :
    foot w (h :: hs) = footH D w h.h ++ foot w hs := by
  rw [foot_cons_eq, footOf_single w hx]

theorem foot_eq (w : World) (hs : List Handle) :
    foot w hs = (hs.flatMap Handle.parts).flatMap (footH D w) := by
  induction hs with
  | nil => rfl
  | cons h hs ih => rw [foot_cons_eq, ih, footOf_eq, List.flatMap_cons, List.flatMap_append]

/-- The named handles reach the same cells in two worlds where every handle of the counting
layer does. -/
theorem foot_congr {w w' : World} {hs : List Handle} (h : ∀ e, footH D w' e = footH D w e) :
    foot w' hs = foot w hs := by
  rw [foot_eq, foot_eq, funext h]

/-- A cell of the named handles is a cell of one of their parts. -/
theorem mem_foot {w : World} {hs : List Handle} {c : Nat} :
    c ∈ foot w hs ↔ ∃ h ∈ hs, ∃ e ∈ h.parts, c ∈ footH D w e := by
  rw [foot_eq]
  simp only [List.mem_flatMap]
  constructor
  · rintro ⟨e, ⟨h, hh, he⟩, hc⟩; exact ⟨h, hh, e, he, hc⟩
  · rintro ⟨h, hh, e, he, hc⟩; exact ⟨e, ⟨h, hh, he⟩, hc⟩

/-- Two monadic maps agree where their functions agree on the list. -/
theorem mapM_congr {α β : Type} {f g : α → Option β} :
    ∀ {l : List α}, (∀ e ∈ l, f e = g e) → l.mapM f = l.mapM g
  | [], _ => rfl
  | e :: l, h => by
    rw [List.mapM_cons, List.mapM_cons, h e (List.mem_cons_self ..),
      mapM_congr fun x hx => h x (List.mem_cons_of_mem _ hx)]

/-- A monadic map succeeds where its function succeeds on every element. -/
theorem mapM_some {α β : Type} {f : α → Option β} :
    ∀ {l : List α}, (∀ e ∈ l, (f e).isSome) → ∃ vs, l.mapM f = some vs
  | [], _ => ⟨[], rfl⟩
  | e :: l, h => by
    obtain ⟨v, hv⟩ := Option.isSome_iff_exists.mp (h e (List.mem_cons_self ..))
    obtain ⟨vs, hvs⟩ := mapM_some (l := l) fun x hx => h x (List.mem_cons_of_mem _ hx)
    exact ⟨v :: vs, by rw [List.mapM_cons, hv, hvs]; rfl⟩

private theorem mapM_one (f : H → Option (List U8)) (e : H) :
    ([e].mapM f).map (fun vs => vs.flatten.toArray) = (f e).map List.toArray := by
  cases hf : f e <;> simp [List.mapM_cons, hf]

/-- The bytes of one handle are those of its parts, laid end to end. -/
theorem view_eq (w : World) (h : Handle) :
    view w h = (h.parts.mapM (viewBytes w)).map fun vs => vs.flatten.toArray := by
  cases h <;> simp only [view, Handle.parts, List.mapM_map] <;>
    first | rfl | exact (mapM_one _ _).symm

theorem view_single (w : World) {h : Handle} (hx : h.Single) :
    view w h = (viewBytes w h.h).map List.toArray := by
  cases h <;> first | rfl | exact hx.elim

/-- A handle shows the same bytes in two worlds where each of its parts does. -/
theorem view_congr {w w' : World} {h : Handle}
    (he : ∀ e ∈ h.parts, viewBytes w' e = viewBytes w e) : view w' h = view w h := by
  rw [view_eq, view_eq, mapM_congr fun e hm => he e hm]

/-- The named handles show the same bytes in two worlds where each part does. -/
theorem unmoved_of_parts {hs : List Handle} {w w' : World}
    (he : ∀ h ∈ hs, ∀ e ∈ h.parts, viewBytes w' e = viewBytes w e) : Unmoved hs w w' :=
  fun h hh => view_congr (he h hh)

theorem entries_cons (i : Nat) (h : Handle) (hs : List Handle) :
    entries i (h :: hs) = h.parts.map (i, ·) ++ entries i hs := rfl

theorem entries_cons_single (i : Nat) {h : Handle} (hs : List Handle) (hx : h.Single) :
    entries i (h :: hs) = (i, h.h) :: entries i hs := by
  rw [entries_cons, Handle.parts_single hx]; rfl

theorem entries_cons_mut (i : Nat) (b : IoBufMut) (hs : List Handle) :
    entries i (.mut b :: hs) = (i, (Handle.mut b).h) :: entries i hs := rfl

theorem entries_cons_buf (i : Nat) (b : IoBuf) (hs : List Handle) :
    entries i (.buf b :: hs) = (i, (Handle.buf b).h) :: entries i hs := rfl

theorem entries_cons_bytes (i : Nat) (b : RawBytes.Bytes) (hs : List Handle) :
    entries i (.bytes b :: hs) = (i, (Handle.bytes b).h) :: entries i hs := rfl

/-- The handles of the counting layer that the entries of `hs` hold: the parts of `hs`. -/
theorem entries_snd (i : Nat) (hs : List Handle) :
    (entries i hs).map (·.2) = hs.flatMap Handle.parts := by
  induction hs with
  | nil => rfl
  | cons h hs ih =>
    rw [entries_cons, List.map_append, ih, List.flatMap_cons, List.map_map]
    simp [Function.comp_def]

theorem entries_append (i : Nat) (hs ks : List Handle) :
    entries i (hs ++ ks) = entries i hs ++ entries i ks := List.flatMap_append

/-- The parts of a named handle are held by task `i`. -/
theorem mem_entries {i : Nat} {hs : List Handle} {h : Handle} {e : H} (hh : h ∈ hs)
    (he : e ∈ h.parts) : (i, e) ∈ entries i hs :=
  List.mem_flatMap.mpr ⟨h, hh, List.mem_map_of_mem he⟩

/-- The reading of `Bufs` in the table of `Std/BufferLaws.lean`: some ghost makes the counting
layer hold, and one task holds each part of each named handle. -/
theorem bufs_held {w : World} {hs : List Handle} (hb : Bufs w hs) :
    ∃ i g, Live D (w, g) ∧ ∀ h ∈ hs, ∀ e ∈ h.parts, (i, e) ∈ g.held := by
  obtain ⟨⟨i, g, hl, -, rest, hp⟩, -⟩ := hb
  exact ⟨i, g, hl, fun h hh e he => hp.subset (List.mem_append_left _ (mem_entries hh he))⟩

/-- Every entry of the named handles is a part of one of them, held by task `i`. -/
theorem of_mem_entries {i : Nat} {hs : List Handle} {p : Nat × H} (hp : p ∈ entries i hs) :
    p.1 = i ∧ ∃ h ∈ hs, p.2 ∈ h.parts := by
  obtain ⟨h, hh, hm⟩ := List.mem_flatMap.mp hp
  obtain ⟨e, he, rfl⟩ := List.mem_map.mp hm
  exact ⟨rfl, h, hh, he⟩

theorem canons_nil : Canons [] := fun _ h => nomatch h

theorem Canons.tail {h : Handle} {hs : List Handle} (hc : Canons (h :: hs)) : Canons hs :=
  fun x hx => hc x (List.mem_cons_of_mem _ hx)

theorem Canons.head {h : Handle} {hs : List Handle} (hc : Canons (h :: hs)) : h.Canon :=
  hc h (List.mem_cons_self ..)

theorem Canons.cons {h : Handle} {hs : List Handle} (hh : h.Canon) (hc : Canons hs) :
    Canons (h :: hs) := fun x hx => (List.mem_cons.mp hx).elim (· ▸ hh) (hc x)

/-- A handle of one buffer has the shape. -/
theorem Handle.canon_single {h : Handle} (hx : h.Single) : h.Canon := by
  cases h <;> first | trivial | exact hx.elim

/-- A list with a handle of one buffer in place of its head has the shape. -/
theorem Canons.swap {h x : Handle} {hs : List Handle} (hx : h.Single)
    (hc : Canons (x :: hs)) : Canons (h :: hs) :=
  hc.tail.cons (Handle.canon_single hx)

theorem Canons.append {hs ks : List Handle} (h1 : Canons hs) (h2 : Canons ks) :
    Canons (hs ++ ks) := fun x hx => (List.mem_append.mp hx).elim (h1 x) (h2 x)

theorem Canons.mono {hs ks : List Handle} (hc : Canons ks) (h : ∀ x ∈ hs, x ∈ ks) :
    Canons hs := fun x hx => hc x (h x hx)

/-- Proves `Canons l` when `l` is handles of one buffer in front of a list whose shape a hypothesis
gives, or in front of that list with one or two handles dropped. -/
syntax "canons" : tactic
macro_rules
  | `(tactic| canons) => `(tactic| first
      | assumption
      | exact canons_nil
      | exact Canons.tail ‹_›
      | exact Canons.tail (Canons.tail ‹_›)
      | (refine Canons.cons (by trivial) ?_; canons)
      | (refine Canons.cons (Canons.head ‹_›) ?_; canons))

/-- A handle may be forgotten. -/
theorem forget {w : World} {h : Handle} {hs : List Handle} (hb : Bufs w (h :: hs)) :
    Bufs w hs := by
  obtain ⟨⟨i, g, hl, ho, rest, hp⟩, hc⟩ := hb
  refine ⟨⟨i, g, hl, ho, h.parts.map (i, ·) ++ rest, List.Perm.trans ?_ hp⟩, hc.tail⟩
  rw [entries_cons, ← List.append_assoc]
  exact List.perm_append_comm.append_right rest

/-- A part of a valid handle is a valid handle of one buffer. -/
theorem bufs_part {w : World} {h : Handle} {hs : List Handle} (hb : Bufs w (h :: hs)) {e : H}
    (he : e ∈ h.parts) : ∃ y : Handle, y.Single ∧ e = y.h ∧ Bufs w [y] := by
  obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
  obtain ⟨⟨i, g, hl, ho, rest, hp⟩, -⟩ := hb
  have hm : (i, y.h) ∈ entries i (h :: hs) ++ rest :=
    List.mem_append_left _ (mem_entries (List.mem_cons_self ..) he)
  refine ⟨y, hy, rfl, ⟨⟨i, g, hl, ho, (entries i (h :: hs) ++ rest).erase (i, y.h), ?_⟩,
    canons_nil.cons (Handle.canon_single hy)⟩⟩
  rw [entries_cons_single i [] hy]
  exact (List.perm_cons_erase hm).symm.trans hp

/-- The order of the named handles does not matter. -/
theorem perm {w : World} {hs hs' : List Handle} (hb : Bufs w hs) (hp : hs.Perm hs') :
    Bufs w hs' := by
  obtain ⟨⟨i, g, hl, ho, rest, hq⟩, hc⟩ := hb
  exact ⟨⟨i, g, hl, ho, rest, ((hp.flatMap_right _).symm.append_right rest).trans hq⟩,
    hc.mono fun x hx => hp.mem_iff.mpr hx⟩

/-- The first of valid handles is valid alone. -/
theorem bufs_head {w : World} {h : Handle} {hs : List Handle} (hb : Bufs w (h :: hs)) :
    Bufs w [h] := by
  induction hs with
  | nil => exact hb
  | cons x xs ih => exact ih (forget (perm hb (List.Perm.swap x h xs)))

end Commonware.LawProof
