import Commonware.Std.BytesRaw
import Commonware.Core.Wp

/-!
# The counting layer of `iobuf`: representation and tokens

What a proof about the generated `runtime/src/iobuf` (`owner.rs`, `buf.rs`) needs from the
handles, stated over the raw memory of `Core/RawMem.lean`. Nothing here is generated code or
stands in for it. The definitions are checks on worlds. The theorems to prove of the generated
functions are in Core/RawConcTargets.lean, over the rely and guarantee of Core/RawConcRep.lean.

```text
 owner word (one usize)          Rep of an IoBuf view (ptr, len)
 0       empty                   ptr non-null, and len = 0 with a dangling ptr (no provenance) or a
                                 'static region (read-only, not heap, at most isize::MAX bytes)
 odd     descriptor size,        ptr in a live heap block at a base above 0, with layout exactly
         align, tail             (size, align), offset + len + tail = size. Only this handle names
                                 the block
 every   ptr of a view           its allocation exists and ends at or below usize::MAX when it
                                 has provenance, also when len = 0
 even    record pointer          live typed Record: refs in 1 ..= MAX_REFCOUNT + 1,
                                 a writable heap allocation with Record's layout at a
                                 positive even base, the word's size that layout's size,
                                 Native {base, layout}: ptr in that exact heap block, or
                                 External(bytes): ptr..ptr+len inside a live Bytes view
                                 (an empty one without provenance when that view has none)
 IoBufMut: the same with extent cap: tail 0 and offset + cap = size, a record has refs = 1
```

Tokens. Each named IoBuf or IoBufMut handle whose word is a record holds one token of it, so
does each distinct `from_owner` share whose `BytesOwner` word is that record, and so does each
ghost `token` (a reference taken by an operation in flight). `Inv` asks every named record to
count exactly its tokens. So `try_into_mut` seeing a count of 1 knows it holds the only token:
uniqueness is derived, not assumed. A count reaches `MAX_REFCOUNT + 1` without an abort
(`clone_shared` aborts only when the old count is above `MAX_REFCOUNT`), so `Rep` allows it and
a clone from it aborts. A `Bytes` share count is bounded the same way (`shareCountOk`).

Separation (`Separate`). Each heap block has one holder (a descriptor holder, a native record
or a heap share), each count cell counts for one record or one share, each owner cell belongs
to one handle, and a descriptor word fits 64 bits. `Inv` is `Rep` of every handle, the counts,
`disjoint` and `Separate`.

Who may change what while a task holds handles, and what a task promises the others, is
Core/RawConcRep.lean (`TaskRely`, `TaskGuar`, `BufGuar`).

How generated values decode is a parameter (`Decoders`): the record view of a typed
allocation and the fields of a `from_owner` owner, which the generated `Cell` instances of
`Record` and `BytesOwner` give, and `Layout::new::<Record>()`, with which the generated code
allocates and frees every record.
-/

namespace Commonware.Raw.Rep

open Commonware Commonware.Raw Commonware.Sync Commonware.RawBytes

/-- `MAX_REFCOUNT` of `owner.rs`: `isize::MAX`. -/
def maxRefcount : Nat := isizeMax

/-- What a `Record` keeps alive (`owner::Storage`). -/
inductive StorageV where
  | native (base : Ptr) (layout : Layout)
  | external (bytes : Bytes)
  deriving DecidableEq, Repr, Inhabited

/-- A `Record`: its count cell and its storage. -/
structure RecordV where
  refs : Atomic Usize
  storage : StorageV
  deriving DecidableEq, Repr, Inhabited

/-- The fields of a `BytesOwner`: the owner word and the view it owns. -/
structure OwnerV where
  word : Ptr
  ptr : Ptr
  len : Nat
  deriving DecidableEq, Repr, Inhabited

/-- How generated values decode. See the module docs. -/
structure Decoders where
  recordTag : Nat
  record : Val → Option RecordV
  owner : Nat → Val → Option OwnerV
  recordLayout : Layout

/-- The fields of a descriptor word (`owner::Fields`). -/
structure Desc where
  size : Nat
  align : Nat
  tail : Nat
  deriving DecidableEq, Repr

/--
`FORMAT_64.unpack`: "bits 1..7 hold log2 of the alignment, bits 7..24 the tail, and bits
24..64 the size" (`owner.rs` module docs). A target of `Format::unpack` states that the
generated function computes this.
-/
def unpack64 (word : Nat) : Desc :=
  { size := word / 2 ^ 24, align := 2 ^ (word / 2 % 2 ^ 6), tail := word / 2 ^ 7 % 2 ^ 17 }

/-- The typed value of cell `id`. -/
def cellAs {T : Type} [Cell T] (w : World) (id : Nat) : Option T :=
  (w.cells[id]?).bind fun s => Cell.dec s.value

/-- The allocation of cell `a`. -/
def allocOf (w : World) (a : Nat) : Option Alloc := cellAs w a

/-- A pointer with provenance names an allocation that exists and ends at or below
`usize::MAX`. Every pointer of a supported run comes from an allocation, also the pointer of an
empty view, no cell goes away, and `Raw.place` puts every allocation below that end. So the
addresses of a view never wrap: `From<IoBuf> for Bytes` subtracts two of them. A pointer
without provenance is a `usize` address (`ptr::without_provenance_mut`, `NonNull::dangling`):
at most `usize::MAX`, so `addrOf` keeps it and a non-null one never reads as null. -/
def provOk (w : World) : Ptr → Bool
  | .into a _ _ _ => (allocOf w a).any fun x => decide (x.base + x.layout.size ≤ usizeMax)
  | .addr n => decide (n ≤ usizeMax)

/-- A pointer without provenance: the dangling pointer of an empty view that holds nothing
(`NonNull::dangling`). An empty view with an empty owner word has one, or lies in a `'static`
region: the generated code makes every such view by `IoBuf::default`, `Bytes::new` or a
`'static` slice, so no such view lies in a heap block or a record that a release frees. -/
def noProv : Ptr → Bool
  | .addr _ => true
  | .into .. => false

/-- The written bytes `[p, p + n)` of a live byte allocation. Empty for `n = 0`. -/
def bytesAt (w : World) (p : Ptr) (n : Nat) : Option (List U8) :=
  if n = 0 then some []
  else
    match p with
    | .into a _ _ o => (allocOf w a).bind fun x => (x.region o n).bind allInit
    | .addr _ => none

/-- A `'static` region: live, read-only, not of the heap, holding the written view.
`Raw.staticSlice` makes it from a slice of 1 to `isize::MAX` bytes: a valid layout of that size,
one written byte per byte, a positive base that is a multiple of the alignment (`Raw.place`).
An empty slice gives a dangling pointer instead, which has no provenance. -/
def staticView (w : World) (p : Ptr) (n : Nat) : Bool :=
  match p with
  | .into a b s o =>
    match allocOf w a with
    | some x => x.live && !x.writable && !x.heap && x.base == b && x.layout.size == s
        && decide (o + n ≤ s) && (bytesAt w p n).isSome && decide (s ≤ isizeMax)
        && decide (0 < b) && decide (0 < s) && x.layout.valid && b % x.layout.align == 0
        && (match x.content with | .bytes bs => bs.length == s | .typed _ _ => false)
    | none => false
  | .addr _ => false

/-- A live heap block at base `b` made with exactly `l`: what `dealloc(b, l)` needs. It holds
one byte per byte of its layout, as `alloc` made it, so a write up to its end is in bounds. Its
base is a positive multiple of its alignment and it ends at or below `usize::MAX`: `Raw.place`
puts every allocation there. -/
def heapBlock (w : World) (a b : Nat) (l : Layout) : Bool :=
  match allocOf w a with
  | some x => x.live && x.heap && x.writable && x.base == b && x.layout == l
      && decide (0 < l.size) && l.valid
      && (match x.content with | .bytes bs => bs.length == l.size | .typed _ _ => false)
      && decide (0 < b) && b % l.align == 0 && decide (b + l.size ≤ usizeMax)
  | none => false

/--
The record a word points at: a live typed allocation with the record tag, as `Box::new` makes
it in `Owner::with_refs`. A writable heap allocation with Record's layout, which the release
frees with that layout, named by a word of that size. Its base is positive and even: the
generated code reads a null word as empty and an odd one as a descriptor (`Owner::is_empty`,
`Owner::descriptor`), and `Raw.place` puts a record at a positive multiple of its alignment,
ending at or below `usize::MAX`, so the word's address does not wrap to the null word.
-/
def recordAt (D : Decoders) (w : World) (word : Ptr) : Option (Nat × RecordV) :=
  match word with
  | .into r b s 0 =>
    match allocOf w r with
    | some x =>
      if x.live && x.base == b && x.heap && x.writable && x.layout == D.recordLayout
          && s == D.recordLayout.size && decide (0 < b) && b % 2 == 0
          && b % D.recordLayout.align == 0 && decide (b + D.recordLayout.size ≤ usizeMax) then
        match x.content with
        | .typed ty (some v) => if ty == D.recordTag then (D.record v).map ((r, ·)) else none
        | _ => none
      else none
    | none => none
  | _ => none

/-- The value of a count cell. -/
def countAt (w : World) (c : Atomic Usize) : Option Nat :=
  (cellAs (T := Usize) w c.id).map (·.val.toNat)

/-- `ptr..ptr+n` lies in the block of `base` (exactly `l`), with `extent` bytes up to its end
when given (an `IoBufMut`), and its first `n` bytes are written. -/
def nativeView (w : World) (base : Ptr) (l : Layout) (p : Ptr) (n : Nat) (extent : Option Nat) :
    Bool :=
  match base, p with
  | .into a b s 0, .into a' b' s' o =>
    heapBlock w a b l && s == l.size && a' == a && b' == b && s' == s && decide (o + n ≤ s)
      && (match extent with | some e => o + e == s | none => true) && (bytesAt w p n).isSome
  | _, _ => false

/-- `p..p+n` lies inside the view `q..q+m`: in the same allocation, or both without provenance
at one address and `p` empty. `Bytes::slice` makes an empty slice without provenance
(`emptyAt`), which is a `static` `Bytes` and no share. Every view inside another is made from
it by `add`, which keeps provenance, and an empty view without provenance holds only itself:
`add` of 0 returns the same pointer. So a view without provenance holds no view that has one,
and a view with provenance holds none without. -/
def within (q : Ptr) (m : Nat) (p : Ptr) (n : Nat) : Bool :=
  match q, p with
  | .into a b s oq, .into a' b' s' o =>
    a' == a && b' == b && s' == s && decide (oq ≤ o) && decide (o + n ≤ oq + m)
  | _, _ => n == 0 && !p.isNull && noProv p && noProv q && p.address == q.address

/-- A record count a handle may see: from 1 to `MAX_REFCOUNT + 1`. -/
def countOk (c : Nat) : Bool := decide (1 ≤ c) && decide (c ≤ maxRefcount + 1)

/-- Rep of an `IoBuf` view under an empty, descriptor or native record word. -/
def repBufCore (D : Decoders) (w : World) (p : Ptr) (n : Nat) (word : Ptr) : Bool :=
  provOk w p &&
  match word with
  | .addr 0 => !p.isNull && ((n == 0 && noProv p) || staticView w p n)
  | .addr d =>
    let f := unpack64 d
    match p with
    | .into a b s o =>
      d % 2 == 1 && decide (d < 2 ^ 64) && heapBlock w a b ⟨f.size, f.align⟩ && s == f.size
        && o + n + f.tail == f.size && (bytesAt w p n).isSome
    | .addr _ => false
  | .into .. =>
    match recordAt D w word with
    | some (_, ⟨refs, .native base l⟩) =>
      (countAt w refs).any countOk && nativeView w base l p n none
    | _ => false

/-- A share count a `Bytes` may see: from 1 to `isize::MAX + 1`. `bytes` aborts a clone whose
old count is above `isize::MAX`, after its `fetch_add`, so no run goes on past that. -/
def shareCountOk (c : Nat) : Bool := decide (1 ≤ c) && decide (c ≤ isizeMax + 1)

/--
Rep of a `Bytes` view: static (empty with a dangling pointer, or a `'static` region), a heap
buffer with a positive count, or a `from_owner` share with a positive count whose owner is a
`BytesOwner` whose own view (never an external record: `into_bytes` is called only on others)
holds this view.
-/
def repBytes (D : Decoders) (w : World) (b : Bytes) : Bool :=
  provOk w b.ptr &&
  match b.kind with
  | .static => (b.len == 0 && !b.ptr.isNull && noProv b.ptr) || staticView w b.ptr b.len
  | .heap base l c =>
    (countAt w c).any shareCountOk && nativeView w base l b.ptr b.len none
  | .owner tag v c =>
    (countAt w c).any shareCountOk &&
      match D.owner tag v with
      | some o => repBufCore D w o.ptr o.len o.word && within o.ptr o.len b.ptr b.len
          && (bytesAt w b.ptr b.len).isSome
      | none => false

/-- Rep of an `IoBuf` view (`ptr`, `len`) under its owner word. -/
def repBuf (D : Decoders) (w : World) (p : Ptr) (n : Nat) (word : Ptr) : Bool :=
  repBufCore D w p n word ||
    match recordAt D w word with
    | some (_, ⟨refs, .external b⟩) =>
      provOk w p && (countAt w refs).any countOk && within b.ptr b.len p n && repBytes D w b
        && (bytesAt w p n).isSome
    | _ => false

/-- Rep of an `IoBufMut` (`ptr`, `len`, `cap`) under its owner word. -/
def repMut (D : Decoders) (w : World) (p : Ptr) (n cap : Nat) (word : Ptr) : Bool :=
  decide (n ≤ cap) && provOk w p &&
  match word with
  | .addr 0 => !p.isNull && cap == 0 && noProv p
  | .addr d =>
    let f := unpack64 d
    match p with
    | .into a b s o =>
      d % 2 == 1 && decide (d < 2 ^ 64) && f.tail == 0 && heapBlock w a b ⟨f.size, f.align⟩
        && s == f.size && o + cap == f.size && (bytesAt w p n).isSome
    | .addr _ => false
  | .into .. =>
    match recordAt D w word with
    | some (_, ⟨refs, .native base l⟩) =>
      countAt w refs == some 1 && nativeView w base l p n (some cap)
    | _ => false

/--
A handle a proof names. `token` is a reference that an operation in flight holds. `own` is a
cell that one operation holds alone and nobody else can reach: a record or a block it allocated
and has not published, or a record it releases after the last reference went. `arc` is one
strong reference of a counted `Arc` (Std/Arc.lean), named by its count cell. `weak` is a
`Weak` of one: it holds no count and reaches the count cell, as std's weak pointer keeps the
allocation. The buffer checks of this file ignore both: Core/RawConcRep.lean counts them.
-/
inductive H where
  | buf (ptr : Ptr) (len : Nat) (cell : Atomic Ptr)
  | bufMut (ptr : Ptr) (len cap : Nat) (word : Ptr)
  | bytes (b : Bytes)
  | token (word : Ptr)
  | own (cell : Nat)
  | arc (cell : Atomic Usize)
  | weak (cell : Atomic Usize)
  deriving DecidableEq, Repr

/-- The owner word of a handle: in the owner cell of an `IoBuf`. -/
def wordOf (w : World) : H → Option Ptr
  | .buf _ _ c => cellAs w c.id
  | .bufMut _ _ _ word => some word
  | .bytes _ => none
  | .token word => some word
  | .own _ => none
  | .arc _ => none
  | .weak _ => none

/-- The storage of a record that a token names: the native block the record frees with its
layout, or the valid `Bytes` the record keeps. A handle with a view checks the same through
`nativeView` and `repBytes`. -/
def storageOk (D : Decoders) (w : World) : StorageV → Bool
  | .native (.into a b s 0) l => heapBlock w a b l && s == l.size
  | .native _ _ => false
  | .external b => repBytes D w b

/-- The record id of a word. -/
def recordId : Option Ptr → Option Nat
  | some (.into r _ _ 0) => some r
  | _ => none

/-- The record stored at allocation `r`. -/
def recordOf (D : Decoders) (w : World) (r : Nat) : Option RecordV :=
  (allocOf w r).bind fun x => match x.content with
    | .typed ty (some v) => if ty == D.recordTag then D.record v else none
    | _ => none

/-- The record that the owner word of a `from_owner` share names. -/
def ownerRecord (D : Decoders) (b : Bytes) : Option Nat :=
  match b.kind with
  | .owner tag v _ => (D.owner tag v).bind fun o => recordId (some o.word)
  | _ => none

/-- The records whose cells the footprint of record `r` reads: `r`, and the record of the
owner of a `from_owner` share that an external record `r` keeps. -/
def recordLooks (D : Decoders) (w : World) (r : Nat) : List Nat :=
  r :: match recordOf D w r with
    | some ⟨_, .external b⟩ => (ownerRecord D b).toList
    | _ => []

/-- Rep of one handle. An owned cell exists and every allocation it holds is live. It may hold
none: the release path owns the count cell of the record it frees, a cell of its own here and
a field of the record in Rust. What the owner frees it learned from `recordAt` and
`heapBlock` before it owned the cell. Every record whose cells the footprint of an owned cell
reads (`recordLooks`) lies in a cell that exists, so new cells do not change what it reaches.
That record may be gone: the release path owns an external record while it drops the `Bytes`
that the record keeps, and that drop may free the record of the `Bytes`'s owner. -/
def repH (D : Decoders) (w : World) : H → Bool
  | .buf p n c => (cellAs (T := Ptr) w c.id).any (repBuf D w p n)
  | .bufMut p n cap word => repMut D w p n cap word
  | .bytes b => repBytes D w b
  | .token word =>
    match recordAt D w word with
    | some (_, rec) => (countAt w rec.refs).any countOk && storageOk D w rec.storage
    | none => false
  | .own c => decide (c < w.cells.length) && (allocOf w c).all (·.live)
      && (recordLooks D w c).all fun r => decide (r < w.cells.length)
  | .arc _ => true
  | .weak _ => true

/-- Each element once, first occurrence first. -/
def dedup {α : Type} [BEq α] (l : List α) : List α :=
  l.foldl (fun acc x => if acc.contains x then acc else acc ++ [x]) []

/-- The `Bytes` that the external records of named handles keep, once per record. -/
def innerBytes (D : Decoders) (w : World) (hs : List H) : List (Nat × Bytes) :=
  dedup (hs.filterMap fun h =>
    match (wordOf w h).bind (recordAt D w) with
    | some (r, ⟨_, .external b⟩) => some (r, b)
    | _ => none)

/-- Every `Bytes` that holds a count: the named ones and those inside external records. -/
def allBytes (D : Decoders) (w : World) (hs : List H) : List Bytes :=
  hs.filterMap (fun | .bytes b => some b | _ => none) ++ (innerBytes D w hs).map (·.2)

/-- The `from_owner` shares among those `Bytes`, once each: count cell and owner word. -/
def ownerShares (D : Decoders) (w : World) (hs : List H) : List (Nat × Ptr) :=
  dedup ((allBytes D w hs).filterMap fun
    | ⟨_, _, .owner tag v c⟩ => (D.owner tag v).map fun o => (c.id, o.word)
    | _ => none)

/-- The tokens of record `r`. -/
def tokens (D : Decoders) (w : World) (hs : List H) (r : Nat) : Nat :=
  (hs.filter fun h => recordId (wordOf w h) == some r).length
    + ((ownerShares D w hs).filter fun s => recordId (some s.2) == some r).length

/-- Every record a named handle or share holds counts exactly its tokens. -/
def countsOk (D : Decoders) (w : World) (hs : List H) : Bool :=
  let words := hs.filterMap (wordOf w) ++ (ownerShares D w hs).map (·.2)
  words.all fun word =>
    match recordId (some word), recordAt D w word with
    | some r, some (_, rec) => countAt w rec.refs == some (tokens D w hs r)
    | some _, none => false
    | none, _ => true

/-- Every share counts exactly the `Bytes` that hold it: named ones and inner ones. -/
def sharesOk (D : Decoders) (w : World) (hs : List H) : Bool :=
  let bs := allBytes D w hs
  bs.all fun b =>
    match b.kind.count? with
    | some c =>
      countAt w c == some (bs.filter fun b' => b'.kind.count?.map (·.id) == some c.id).length
    | none => true

/-- The data pointer of a handle's view. -/
def viewPtr : H → Option Ptr
  | .buf p _ _ => some p
  | .bufMut p _ _ _ => some p
  | .bytes b => some b.ptr
  | .token _ => none
  | .own _ => none
  | .arc _ => none
  | .weak _ => none

/-- The allocation a handle's view lies in. -/
def viewAlloc : H → Option Nat
  | .buf (.into a _ _ _) _ _ => some a
  | .bufMut (.into a _ _ _) _ _ _ => some a
  | .bytes ⟨.into a _ _ _, _, _⟩ => some a
  | _ => none

/-- The allocation a handle owns alone: a descriptor's block, any `IoBufMut` block, or an owned
cell. -/
def soleAlloc (w : World) (h : H) : Option Nat :=
  match h, wordOf w h with
  | .own c, _ => some c
  | .buf (.into a _ _ _) _ _, some (.addr d) => if d % 2 = 1 then some a else none
  | .bufMut (.into a _ _ _) _ _ _, some (.addr d) => if d % 2 = 1 then some a else none
  | .bufMut (.into a _ _ _) _ _ _, some (.into ..) => some a
  | _, _ => none

/-- The allocation a pointer has provenance of. -/
def allocId : Ptr → Option Nat
  | .into a _ _ _ => some a
  | .addr _ => none

/-- The allocations of the views a handle reaches: its own view, the view of the `Bytes` that its
external record keeps, and the view of the owner of each `from_owner` share among those. -/
def viewAllocs (D : Decoders) (w : World) (h : H) : List Nat :=
  (viewAlloc h).toList ++ (allBytes D w [h]).flatMap fun b =>
    (allocId b.ptr).toList ++ match b.kind with
      | .owner tag v _ => ((D.owner tag v).bind fun o => allocId o.ptr).toList
      | _ => []

/-- No handle reaches a view in a block that another handle owns alone, also an empty view and a
view inside its record or share. -/
def disjoint (D : Decoders) (w : World) (hs : List H) : Bool :=
  (List.range hs.length).all fun i => (List.range hs.length).all fun j =>
    i == j || match hs[i]?, hs[j]? with
      | some hi, some hj =>
        match soleAlloc w hi with
        | some a => !(viewAllocs D w hj).contains a
        | none => true
      | _, _ => true

/-- A descriptor word. -/
def isDesc : Option Ptr → Bool
  | some (.addr d) => d % 2 == 1
  | _ => false

/-- A record word. -/
def isRecord : Option Ptr → Bool
  | some (.into ..) => true
  | _ => false

/-- No element twice. -/
def allDistinct {α : Type} [BEq α] : List α → Bool
  | [] => true
  | x :: xs => !xs.contains x && allDistinct xs

/-- The records that named handles and shares hold, once each. -/
def records (D : Decoders) (w : World) (hs : List H) : List (Nat × RecordV) :=
  dedup ((hs.filterMap (wordOf w) ++ (ownerShares D w hs).map (·.2)).filterMap (recordAt D w))

/-- The `from_owner` shares by count cell, with their owner fields. -/
def ownerViews (D : Decoders) (w : World) (hs : List H) : List (Nat × OwnerV) :=
  dedup ((allBytes D w hs).filterMap fun
    | ⟨_, _, .owner tag v c⟩ => (D.owner tag v).map ((c.id, ·))
    | _ => none)

/-- Who owns a block or a count cell. A descriptor is held by one handle (by its position) or by
one `from_owner` share (by its count cell). A record and a heap share own their storage. -/
inductive Holder where
  | descHandle (i : Nat)
  | descShare (c : Nat)
  | record (r : Nat)
  | share (c : Nat)
  deriving DecidableEq, Repr

/-- Each holder with the heap block it owns. -/
def claims (D : Decoders) (w : World) (hs : List H) : List (Holder × Nat) :=
  ((List.range hs.length).filterMap fun i =>
      match hs[i]? with
      | some h => if isDesc (wordOf w h) then (viewAlloc h).map ((.descHandle i, ·)) else none
      | none => none)
  ++ ((ownerViews D w hs).filterMap fun (c, o) =>
      if isDesc (some o.word) then (allocId o.ptr).map ((.descShare c, ·)) else none)
  ++ ((records D w hs).filterMap fun
      | (r, ⟨_, .native base _⟩) => (allocId base).map ((.record r, ·))
      | _ => none)
  ++ dedup ((allBytes D w hs).filterMap fun
      | ⟨_, _, .heap base _ c⟩ => (allocId base).map ((.share c.id, ·))
      | _ => none)

/-- Each count cell with what it counts: a record, or a share and its kind. -/
def countCells (D : Decoders) (w : World) (hs : List H) : List (Nat × (Nat ⊕ Kind)) :=
  (records D w hs).map (fun (r, rec) => (rec.refs.id, .inl r))
    ++ (allBytes D w hs).filterMap fun b => b.kind.count?.map fun c => (c.id, .inr b.kind)

/-- The owner cells of the named `IoBuf` handles. -/
def ownerCells (hs : List H) : List Nat :=
  hs.filterMap fun | .buf _ _ c => some c.id | _ => none

/-- The count cell of an `Arc` reference or a `Weak`. -/
def arcCell : H → Option Nat
  | .arc c => some c.id
  | .weak c => some c.id
  | _ => none

/-- The count cells of the named `Arc` references and `Weak`s. -/
def arcCells (hs : List H) : List Nat := hs.filterMap arcCell

/--
Separation of what `Rep` reads: no heap block has two holders, a count cell counts for one
record or one share, owner cells belong to one handle each, an `Arc` count cell is no other
count or owner cell, no owner cell or count cell is an allocation, and an owned cell is owned
once and is no block, count, owner cell or record that a handle reaches. `Rep` alone cannot see these: each handle's `Rep` holds in a world where two
unrelated handles share a count cell, an owner cell or a block, and `clone`, `drop` and
`try_into_mut` of one of them then break the other.
-/
def Separate (D : Decoders) (w : World) (hs : List H) : Bool :=
  let blocks := (claims D w hs).map (·.2)
  let counts := countCells D w hs
  let atomics := ownerCells hs ++ dedup (counts.map (·.1)) ++ dedup (arcCells hs)
  let allocs := blocks ++ hs.filterMap viewAlloc ++ (records D w hs).map (·.1)
  let owned := hs.filterMap fun | .own c => some c | _ => none
  allDistinct blocks
    && counts.all (fun k => counts.all fun k' => k.1 != k'.1 || k.2 == k'.2)
    && allDistinct atomics
    && atomics.all (fun c => !allocs.contains c)
    && allDistinct owned
    && owned.all (fun c => !(blocks ++ atomics ++ allocs).contains c)

/-- The invariant of a set of named handles. -/
def Inv (D : Decoders) (w : World) (hs : List H) : Bool :=
  hs.all (repH D w) && countsOk D w hs && sharesOk D w hs && disjoint D w hs && Separate D w hs

/-- The bytes a handle's view shows. -/
def viewBytes (w : World) : H → Option (List U8)
  | .buf p n _ => bytesAt w p n
  | .bufMut p n _ _ => bytesAt w p n
  | .bytes b => bytesAt w b.ptr b.len
  | .token _ => some []
  | .own _ => some []
  | .arc _ => some []
  | .weak _ => some []

/-! ## Handle fields -/

/-- The fields of a generated `IoBuf`: data pointer, readable length, owner cell. -/
structure BufF where
  ptr : Ptr
  len : Nat
  cell : Atomic Ptr

/-- The fields of a generated `IoBufMut`. -/
structure MutF where
  ptr : Ptr
  len : Nat
  cap : Nat
  word : Ptr

/-- The handle of `IoBuf` fields. -/
def BufF.h (x : BufF) : H := .buf x.ptr x.len x.cell

/-- The handle of `IoBufMut` fields. -/
def MutF.h (x : MutF) : H := .bufMut x.ptr x.len x.cap x.word

/-- Whether allocation `a` is live. -/
def liveAt (w : World) (a : Nat) : Bool := (allocOf w a).any (·.live)

end Commonware.Raw.Rep
