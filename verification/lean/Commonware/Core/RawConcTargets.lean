import Commonware.Core.RawConcRep

/-!
# Targets of runtime/src/iobuf, stated for tasks that run together

The theorems to prove of the generated functions of `runtime/src/iobuf/buf.rs` and `owner.rs`.
Each is a `Prop` over the function, so no theorem rests on it. Each is a rely-guarantee fact
(Core/RawConc.lean) of task `i`: it holds whatever the other tasks do (`TaskRely D L [i]`),
and every step of `i` is a step of buffer code that touches only the cells listed
(`BufGuarOf`) or reads only (`ReadOnly`). `M.RGAt.wp` turns each into a `wp` fact of a task
run alone, and `RG.both`, `M.join`, `M.select` and `Future.join` compose them.

```text
 form                     ByTask D L i G Pre (f args) { ok, panic, crash, div }
 Base D i s               Live (every count equals its references) and i holds no
                          reference past the limit
 Holds D i h s            a held entry of i is h, up to a move of its view (advance, set_len)
 Shows s h bs             h shows the bytes bs
```

Every precondition and postcondition below survives other tasks' steps: `Live` by
`live_stable`, `Holds` because no task takes another's handle, `Shows` because no task
writes or frees a block that another task's handle views, the word of a handle that is not
lent because only a promotion through a lent handle changes a word.

What changed against one task, and why (each a race of the loom models of owner.rs):

```text
 one-task clause                      under races                  replaced by
 count <= MAX_REFCOUNT (premise of    another task's clone or      crash only when i took a
 clone, slice, split_to,              drop changes the count       reference past the limit
 copy_to_bytes, into_bytes)           before i's fetch_add         (OverBy i), ok: none taken
 CloneAbort: from MAX_REFCOUNT + 1    another task's drop first    ok asks Live, which bounds the
 the clone crashes                    lets the clone succeed       count: a clone that finds
                                                                   MAX_REFCOUNT + 1 cannot return
 IntoBytesAbort: inner count          the same for the inner       as for CloneAbort
 isize::MAX + 1 crashes               Bytes
 try_into_mut: Ok iff mutable at      a drop racing the check      mutable at start -> Ok (a sole
 start                                makes it unique (Ok though   reference stays sole:
                                      shared at start)             soleRef_stable). Ok -> unique
 Frame, Untouched hs                  other tasks change cells     the guarantee: every step of i
                                                                   changes only the listed cells
                                                                   and keeps Kept of the others
 drop frees exactly when last at      the last holder at start     the allocations of the handle
 start, nothing leaks                 can change                   are freed or still reached by
                                                                   someone, at every state
```

The functions that touch no cell (`advance`, `set_len`, `advance_mut`, `chunk_mut`, `unpack`)
are stated in the same form with `ReadOnly`. Lines cited are `buf.rs` and `owner.rs` at the
extraction commit, with slice-ref.patch, set-len.patch and adopt-vec.patch applied.

```text
 group          targets                                         Rust
 constructors   WithAlignment, WithCapacity, Zeroed, ZeroedOne, buf.rs:717-790, 1089-1130,
                FromSlice, CopyFromSlice, FromVec, FromStatic,  :150-165, :334-341, :702-711
                DefaultBuf, DefaultMut                          owner.rs:723-761
 writes         PutSlice, PutBytes, Put, PutSafe, ChunkMut,     buf.rs:1009-1085, :801-808
                AdvanceMut, SetLen
 reads          AsRef, AsRefMut, AsMut, Advance, AdvanceMutBuf, buf.rs:325-331, :878-892,
                TryCopy, TryCopyMut                             :396-444, :927-983
 sharing        Clone, Slice, SplitTo, TryIntoMut               owner.rs:546-605, 941-956,
                                                                1122-1126
 releases       Drop, DropMut                                   owner.rs:797-864, 991-1088,
                                                                buf.rs:693-700
 conversions    Freeze, FromBytes, IntoBytes, CopyToBytes,      owner.rs:776-786, 837-843,
                CopyToBytesMut                                  buf.rs:453-509, :989-1004
 descriptor     Unpack                                          owner.rs:259-266
```
-/

namespace Commonware.Raw.Rep

open Commonware Commonware.Raw Commonware.Sync Commonware.RawBytes Commonware.Prog

/-! ## The form -/

/-- The cells existing are at least `n0`: the start of a call, for a frame or `FreshIn`. -/
def AtLeast (n0 : Nat) (s : GWorld Ghost) : Prop := n0 ≤ (cellsOf s.1).cells.length

/-- Task `i` runs `m` alone in its team: from some fuel on, every unfolding satisfies the
judgment with the other tasks' steps as rely and `G n0` as guarantee, for the cells `n0` that
existed when the call started. -/
def ByTask {α : Type} (D : Decoders) (L : List H) (i : Nat) (G : Nat → GRel Ghost)
    (P : GWorld Ghost → Prop) (m : M α) (Q : GPost Ghost α) : Prop :=
  ∀ n0, ∃ n₀, m.RGAt n₀ (TaskRely D L [i]) (G n0) (fun s => P s ∧ AtLeast n0 s) Q

/-- A step of buffer code of task `j` that changes, of the first `n0` cells, only cells that
one of the handles `hs` reaches at that step: cells made during the call are free. -/
def BufGuarOf (D : Decoders) (L : List H) (j : Nat) (hs : List H) (n0 : Nat) : GRel Ghost :=
  fun s s' => BufGuar D L j s s' ∧
    ∀ c, c < n0 → s'.1.cells[c]? ≠ s.1.cells[c]? → ∃ h ∈ hs, c ∈ footH D (cellsOf s.1) h

/-- A step that changes nothing: a read of a cell. -/
def ReadOnly (_n0 : Nat) : GRel Ghost := fun s s' => s' = s

/-- Live, and task `i` holds no reference past the limit. -/
def Base (D : Decoders) (i : Nat) (s : GWorld Ghost) : Prop := Live D s ∧ ¬ OverBy i s

/-- The offset of a pointer in its allocation, or its address. -/
def ptrOff : Ptr → Nat
  | .into _ _ _ o => o
  | .addr x => x

/--
`h` is `h0` with its view moved inside the same allocation: the same owner, the same end of
the view for an `IoBuf` and of the capacity for an `IoBufMut`. What `advance`, `set_len` and
`advance_mut` make of a handle without touching a cell.
-/
def Moved : H → H → Prop
  | .buf p n c, .buf p' n' c' =>
    c' = c ∧ allocId p' = allocId p ∧ ptrOff p ≤ ptrOff p' ∧ ptrOff p' + n' = ptrOff p + n
  | .bufMut p _ cap word, .bufMut p' n' cap' word' =>
    word' = word ∧ allocId p' = allocId p ∧ ptrOff p ≤ ptrOff p' ∧
      ptrOff p' + cap' = ptrOff p + cap ∧ n' ≤ cap'
  | h0, h => h = h0

/-- Task `i` holds `h`: one of its held entries is `h` up to a move of its view. -/
def Holds (i : Nat) (h : H) (s : GWorld Ghost) : Prop := ∃ h0, (i, h0) ∈ s.2.held ∧ Moved h0 h

/-- `h` shows the bytes `bs`. -/
def Shows (s : GWorld Ghost) (h : H) (bs : List U8) : Prop := viewBytes (cellsOf s.1) h = some bs

/-- The word of a handle is `wd`. -/
def WordIs (s : GWorld Ghost) (h : H) (wd : Ptr) : Prop := wordOf (cellsOf s.1) h = some wd

/-- A handle's view lies in an allocation made after the first `n0` cells. -/
def FreshIn (n0 : Nat) (h : H) : Prop := ∀ a, viewAlloc h = some a → n0 ≤ a

/-- `p` moved `n` bytes forward, as `add` gives it when it is defined. -/
def offsetBy : Ptr → Nat → Ptr
  | .into a b s o, n => .into a b s (o + n)
  | .addr x, n => .addr (x + n)

/-- `IoBufMut::default`: dangling, empty, no capacity, no owner (buf.rs:702-711). -/
def defaultMut : MutF := ⟨Ptr.dangling 1, 0, 0, Ptr.null⟩

/-- `m` with `k` more readable bytes. -/
def MutF.grow (m : MutF) (k : Nat) : MutF := { m with len := m.len + k }

/-! ## Constructors -/

/-- What a new buffer of capacity `n` at alignment `a` must be: held by `i`, `len` 0 (or `n`
written zeros), capacity `n`, a fresh block at an address that is a multiple of `a`, and the
default handle for `n = 0`. -/
def NewMut (i n a n0 : Nat) (zeroed : Bool) (m : MutF) (s : GWorld Ghost) : Prop :=
  Holds i m.h s ∧ m.cap = n ∧ m.len = (if zeroed then n else 0) ∧ (n = 0 → m = defaultMut) ∧
    (0 < n → m.ptr.address % a = 0 ∧ FreshIn n0 m.h) ∧ Shows s m.h (List.replicate m.len 0)

/--
`IoBufMut::with_alignment(capacity, alignment)` (buf.rs:729-757, owner.rs:723-736): a buffer of
exactly `capacity` bytes at `alignment`, held by the calling task. Premise: `alignment > 0`
(`NonZeroUsize`). Changes no cell that existed. Panics exactly when `capacity > 0` and
`Layout::from_size_align` rejects the pair. No crash, no divergence: allocation failure is not
modelled.
-/
def WithAlignmentRG (D : Decoders) (L : List H) (f : Nat → Nat → M MutF) : Prop :=
  ∀ (i n a n0 : Nat), 0 < a →
    ByTask D L i (BufGuarOf D L i []) (fun s => Base D i s ∧ AtLeast n0 s) (f n a)
      { ok := fun m s => Base D i s ∧ NewMut i n a n0 false m s
        panic := 0 < n ∧ (Layout.mk n a).valid = false }

/-- `IoBufMut::with_capacity(n)`: `with_alignment(n, 1)` (buf.rs:717-719). -/
def WithCapacityRG (D : Decoders) (L : List H) (f : Nat → M MutF) : Prop :=
  ∀ (i n n0 : Nat),
    ByTask D L i (BufGuarOf D L i []) (fun s => Base D i s ∧ AtLeast n0 s) (f n)
      { ok := fun m s => Base D i s ∧ NewMut i n 1 n0 false m s
        panic := 0 < n ∧ (Layout.mk n 1).valid = false }

/-- `IoBufMut::zeroed_with_alignment(len, alignment)` (buf.rs:767-780): `len` zero bytes, all
readable. Panics exactly when `len > 0` and the layout is invalid (`Owner::allocate`'s
`expect`, owner.rs:725-726). -/
def ZeroedRG (D : Decoders) (L : List H) (f : Nat → Nat → M MutF) : Prop :=
  ∀ (i n a n0 : Nat), 0 < a →
    ByTask D L i (BufGuarOf D L i []) (fun s => Base D i s ∧ AtLeast n0 s) (f n a)
      { ok := fun m s => Base D i s ∧ NewMut i n a n0 true m s
        panic := 0 < n ∧ (Layout.mk n a).valid = false }

/-- `IoBufMut::zeroed(len)`: `zeroed_with_alignment(len, 1)` (buf.rs:786-788). -/
def ZeroedOneRG (D : Decoders) (L : List H) (f : Nat → M MutF) : Prop :=
  ∀ (i n n0 : Nat),
    ByTask D L i (BufGuarOf D L i []) (fun s => Base D i s ∧ AtLeast n0 s) (f n)
      { ok := fun m s => Base D i s ∧ NewMut i n 1 n0 true m s
        panic := 0 < n ∧ (Layout.mk n 1).valid = false }

/-- `From<&[u8]> for IoBufMut` (buf.rs:1089-1095): `with_capacity(len)` then `put_slice`: the
bytes, capacity exactly their number. Premise: a slice holds at most `isize::MAX` bytes, as
every Rust slice. Panic, crash, divergence: none. -/
def FromSliceRG (D : Decoders) (L : List H) (f : Array U8 → M MutF) : Prop :=
  ∀ (i : Nat) (v : Array U8) (n0 : Nat), v.size ≤ isizeMax →
    ByTask D L i (BufGuarOf D L i []) (fun s => Base D i s ∧ AtLeast n0 s) (f v)
      { ok := fun m s => Base D i s ∧ Holds i m.h s ∧ m.len = v.size ∧ m.cap = v.size
          ∧ (v.size = 0 → m = defaultMut) ∧ FreshIn n0 m.h ∧ Shows s m.h v.toList }

/-- `IoBuf::copy_from_slice(data)` (buf.rs:150-152): `IoBufMut::from(data).freeze()`. An empty
slice gives `IoBuf::default`. Premise as `FromSliceRG`. Panic, crash, divergence: none. -/
def CopyFromSliceRG (D : Decoders) (L : List H) (f : Array U8 → M BufF) : Prop :=
  ∀ (i : Nat) (v : Array U8) (n0 : Nat), v.size ≤ isizeMax →
    ByTask D L i (BufGuarOf D L i []) (fun s => Base D i s ∧ AtLeast n0 s) (f v)
      { ok := fun y s => Base D i s ∧ Holds i y.h s ∧ y.len = v.size
          ∧ (v.size = 0 → y.ptr = Ptr.dangling 1 ∧ WordIs s y.h Ptr.null) ∧ FreshIn n0 y.h
          ∧ Shows s y.h v.toList }

/--
`From<Vec<u8>> for IoBufMut` with adopt-vec.patch (buf.rs:1116-1130, owner.rs:749-765): the
vector's own allocation, with its bytes readable and its whole capacity writable. A vector
without capacity gives the default handle. The capacity is `Vec::capacity`, an oracle answer.
Premise: every answer the oracle has left keeps `len + answer` within `isize::MAX`, as every
Rust `Vec<u8>` does and the Std row does not yet enforce. Panic, crash, divergence: none.
-/
def FromVecRG (D : Decoders) (L : List H) (f : Array U8 → M MutF) : Prop :=
  ∀ (i : Nat) (v : Array U8) (n0 : Nat),
    ByTask D L i (BufGuarOf D L i [])
      (fun s => Base D i s ∧ AtLeast n0 s ∧ ∀ k, s.1.pos ≤ k → v.size + s.1.tape k ≤ isizeMax)
      (f v)
      { ok := fun m s => Base D i s ∧ Holds i m.h s ∧ m.len = v.size ∧ v.size ≤ m.cap
          ∧ m.cap ≤ isizeMax ∧ (m.cap = 0 → m = defaultMut) ∧ FreshIn n0 m.h
          ∧ Shows s m.h v.toList }

/-- `IoBuf::from_static` and `From<&'static [u8]>` (buf.rs:155-165, 528-543): a view of the
static bytes without owner, `IoBuf::default` when empty. Panic, crash, divergence: none. -/
def FromStaticRG (D : Decoders) (L : List H) (f : Array U8 → M BufF) : Prop :=
  ∀ (i : Nat) (v : Array U8),
    ByTask D L i (BufGuarOf D L i []) (Base D i) (f v)
      { ok := fun y s => Base D i s ∧ Holds i y.h s ∧ y.len = v.size ∧ WordIs s y.h Ptr.null
          ∧ Shows s y.h v.toList }

/-- `IoBuf::default` (buf.rs:334-341): dangling, empty, a new owner cell holding null. Panic,
crash, divergence: none. -/
def DefaultBufRG (D : Decoders) (L : List H) (f : M BufF) : Prop :=
  ∀ (i n0 : Nat),
    ByTask D L i (BufGuarOf D L i []) (fun s => Base D i s ∧ AtLeast n0 s) f
      { ok := fun y s => Base D i s ∧ Holds i y.h s ∧ y.ptr = Ptr.dangling 1 ∧ y.len = 0
          ∧ WordIs s y.h Ptr.null ∧ n0 ≤ y.cell.id }

/-- `IoBufMut::default` (buf.rs:702-711) is the value `defaultMut`, which a task may add to its
held handles in any state where the layer holds. -/
def DefaultMutRG (D : Decoders) (d : MutF) : Prop :=
  d = defaultMut ∧ ∀ (s : GWorld Ghost) (i : Nat), Live D s →
    Live D (s.1, { s.2 with held := (i, d.h) :: s.2.held })



/-! ## Writes -/

/-- Task `i` holds the `IoBufMut` `m`, which shows `bs`. -/
def MutPre (D : Decoders) (i : Nat) (m : MutF) (bs : List U8) (s : GWorld Ghost) : Prop :=
  Base D i s ∧ Holds i m.h s ∧ Shows s m.h bs

/-- What a write of `data` at the end of the readable bytes of `m`, which showed `bs`, leaves:
the handle grown by it, held, showing the bytes appended. -/
def Appended (D : Decoders) (i : Nat) (m : MutF) (bs data : List U8) (m' : MutF)
    (s : GWorld Ghost) : Prop :=
  data.length ≤ m.cap - m.len ∧ m' = m.grow data.length ∧ MutPre D i m' (bs ++ data) s

/-- `BufMut::put_slice` of `IoBufMut` (buf.rs:1032-1043): the bytes of `src` appended. Changes
only cells the handle reaches. Panics exactly when they do not fit. No crash, no divergence. -/
def PutSliceRG (D : Decoders) (L : List H) (f : MutF → Array U8 → M (Unit × MutF)) : Prop :=
  ∀ (i : Nat) (m : MutF) (src : Array U8) (bs : List U8),
    ByTask D L i (BufGuarOf D L i [m.h]) (MutPre D i m bs) (f m src)
      { ok := fun r s => Appended D i m bs src.toList r.2 s
        panic := m.cap - m.len < src.size }

/-- `BufMut::put_bytes(val, cnt)` of `IoBufMut` (buf.rs:1045-1056): `cnt` copies of `val`
appended. Panics exactly when they do not fit. No crash, no divergence. -/
def PutBytesRG (D : Decoders) (L : List H) (f : MutF → U8 → Nat → M (Unit × MutF)) : Prop :=
  ∀ (i : Nat) (m : MutF) (val : U8) (cnt : Nat) (bs : List U8),
    ByTask D L i (BufGuarOf D L i [m.h]) (MutPre D i m bs) (f m val cnt)
      { ok := fun r s => Appended D i m bs (List.replicate cnt val) r.2 s
        panic := m.cap - m.len < cnt }

/-- A `Buf` source that is a value: `remaining` is the number of its bytes, `chunk` a non-empty
prefix of them while some remain, and `advance n` by at most the chunk drops `n` of them, each
without an effect. The `Buf` model of `&[u8]` is one. -/
def PureSrc {T : Type} [bytes.buf.buf_impl.Buf T] (bytesOf : T → List U8) : Prop :=
  ∀ s : T,
    bytes.buf.buf_impl.Buf.remaining s = pure (usize (bytesOf s).length)
    ∧ (bytesOf s).length ≤ isizeMax
    ∧ (0 < (bytesOf s).length → ∃ c : Array U8,
        bytes.buf.buf_impl.Buf.chunk s = pure c ∧ 0 < c.size ∧ c.toList = (bytesOf s).take c.size
          ∧ ∀ n, n ≤ c.size → ∃ s', bytes.buf.buf_impl.Buf.advance s (usize n) = pure ((), s')
              ∧ bytesOf s' = (bytesOf s).drop n)

/-- `BufMut::put` of `IoBufMut` (buf.rs:1058-1085) from a source that keeps `PureSrc`: all its
bytes appended. Panics exactly when they do not fit. No crash, no divergence. -/
def PutRG (D : Decoders) (L : List H) (f : ∀ {T : Type} [bytes.buf.buf_impl.Buf T], MutF → T →
    M (Unit × MutF)) : Prop :=
  ∀ {T : Type} [bytes.buf.buf_impl.Buf T] (bytesOf : T → List U8), PureSrc bytesOf →
    ∀ (i : Nat) (m : MutF) (src : T) (bs : List U8),
      ByTask D L i (BufGuarOf D L i [m.h]) (MutPre D i m bs) (f m src)
        { ok := fun r s => Appended D i m bs (bytesOf src) r.2 s
          panic := m.cap - m.len < (bytesOf src).length }

/-- A `Buf` source whose methods, run by task `i`, only read, whatever they answer: what a safe
`Buf` impl that owns no buffer handle does. -/
def InertSrc (D : Decoders) (L : List H) (T : Type) [bytes.buf.buf_impl.Buf T] (i : Nat) : Prop :=
  ∀ s : T, ByTask D L i ReadOnly (fun _ => True) (bytes.buf.buf_impl.Buf.remaining s)
      { ok := fun _ _ => True, panic := True, div := True }
    ∧ ByTask D L i ReadOnly (fun _ => True) (bytes.buf.buf_impl.Buf.chunk s)
      { ok := fun _ _ => True, panic := True, div := True }
    ∧ ∀ n, ByTask D L i ReadOnly (fun _ => True) (bytes.buf.buf_impl.Buf.advance s n)
      { ok := fun _ _ => True, panic := True, div := True }

/--
`BufMut::put` of `IoBufMut` from any source that only reads, also one whose `remaining` lies
(`Buf` is a safe trait): every copy is bounded by the handle's own capacity, so the handle
stays held with its pointer, capacity and owner, only grows, keeps its first bytes, and only
cells it reaches change. A panic and divergence (a source that never runs out) are allowed. No
crash.
-/
def PutSafeRG (D : Decoders) (L : List H) (f : ∀ {T : Type} [bytes.buf.buf_impl.Buf T],
    MutF → T → M (Unit × MutF)) : Prop :=
  ∀ {T : Type} [bytes.buf.buf_impl.Buf T] (i : Nat), InertSrc D L T i →
    ∀ (m : MutF) (src : T) (bs : List U8),
      ByTask D L i (BufGuarOf D L i [m.h]) (MutPre D i m bs) (f m src)
        { ok := fun r s => Base D i s ∧ Holds i r.2.h s ∧ r.2.ptr = m.ptr ∧ r.2.cap = m.cap
            ∧ r.2.word = m.word ∧ m.len ≤ r.2.len
            ∧ ∃ bs', Shows s r.2.h bs' ∧ bs'.take m.len = bs
          panic := True
          div := True }

/-- `BufMut::chunk_mut` of `IoBufMut` (buf.rs:1022-1030): the write-only region from the end of
the readable bytes to the end of the capacity. Reads only. Panic, crash, divergence: none. -/
def ChunkMutRG (D : Decoders) (L : List H) (f : MutF → M (UninitSlice × MutF)) : Prop :=
  ∀ (i : Nat) (m : MutF) (bs : List U8),
    ByTask D L i ReadOnly (MutPre D i m bs) (f m)
      { ok := fun r s => MutPre D i m bs s ∧ r.2 = m ∧ r.1.ptr = offsetBy m.ptr m.len
          ∧ r.1.len = m.cap - m.len }

/--
`BufMut::advance_mut(cnt)` of `IoBufMut` (buf.rs:1013-1021). Premise, the documented contract
of this unsafe method: when `cnt` fits, the next `cnt` bytes of `chunk_mut` are written, here
`more`. Then they become readable. Reads only. Panics exactly when `cnt` does not fit. No
crash, no divergence.
-/
def AdvanceMutRG (D : Decoders) (L : List H) (f : MutF → Nat → M (Unit × MutF)) : Prop :=
  ∀ (i : Nat) (m : MutF) (cnt : Nat) (bs more : List U8),
    ByTask D L i ReadOnly
      (fun s => MutPre D i m bs s ∧
        (cnt ≤ m.cap - m.len → bytesAt (cellsOf s.1) (offsetBy m.ptr m.len) cnt = some more))
      (f m cnt)
      { ok := fun r s => cnt ≤ m.cap - m.len ∧ r.2 = m.grow cnt ∧ MutPre D i r.2 (bs ++ more) s
        panic := m.cap - m.len < cnt }

/--
`IoBufMut::set_len(len)` (buf.rs:801-808). Premise, its contract with set-len.patch: when `len`
fits, bytes `[0, len)` are written before the call, here `bs'`. Reads only. Panics exactly when
`len` exceeds the capacity. No crash, no divergence.
-/
def SetLenRG (D : Decoders) (L : List H) (f : MutF → Nat → M (Unit × MutF)) : Prop :=
  ∀ (i : Nat) (m : MutF) (n : Nat) (bs bs' : List U8),
    ByTask D L i ReadOnly
      (fun s => MutPre D i m bs s ∧ (n ≤ m.cap → bytesAt (cellsOf s.1) m.ptr n = some bs'))
      (f m n)
      { ok := fun r s => n ≤ m.cap ∧ r.2 = { m with len := n } ∧ MutPre D i r.2 bs' s
        panic := m.cap < n }


/-! ## Reads -/

/-- Task `i` may read through `h`: it holds it, or `h` is lent and its holder keeps it. -/
def Reads (L : List H) (i : Nat) (h : H) (s : GWorld Ghost) : Prop :=
  Holds i h s ∨ (h ∈ L ∧ ∃ k, (k, h) ∈ s.2.held)

/-- `AsRef<[u8]>` and `Buf::chunk` of `IoBuf` (buf.rs:325-331, 402-405): the readable bytes,
read in place, also through a lent handle. Reads only. Panic, crash, divergence: none. -/
def AsRefRG (D : Decoders) (L : List H) (f : BufF → M (Array U8)) : Prop :=
  ∀ (i : Nat) (x : BufF) (bs : List U8),
    ByTask D L i ReadOnly (fun s => Base D i s ∧ Reads L i x.h s ∧ Shows s x.h bs) (f x)
      { ok := fun v s => Base D i s ∧ Reads L i x.h s ∧ v.toList = bs }

/-- `AsRef<[u8]>` and `Buf::chunk` of `IoBufMut` (buf.rs:878-883, 933-936). -/
def AsRefMutRG (D : Decoders) (L : List H) (f : MutF → M (Array U8)) : Prop :=
  ∀ (i : Nat) (m : MutF) (bs : List U8),
    ByTask D L i ReadOnly (MutPre D i m bs) (f m)
      { ok := fun v s => MutPre D i m bs s ∧ v.toList = bs }

/--
`AsMut<[u8]>` of `IoBufMut` (buf.rs:886-892): the readable bytes and the end of the borrow.
Ending it with a slice of the same length, in any later state where the task holds the handle,
stores that slice as the readable bytes and changes only cells the handle reaches. Panic,
crash, divergence: none, for the call and for the end.
-/
def AsMutRG (D : Decoders) (L : List H) (f : MutF → M (Array U8 × (Array U8 → M Unit))) : Prop :=
  ∀ (i : Nat) (m : MutF) (bs : List U8),
    ByTask D L i ReadOnly (MutPre D i m bs) (f m)
      { ok := fun r s => MutPre D i m bs s ∧ r.1.toList = bs
          ∧ ∀ (v : Array U8) (bs' : List U8), v.size = m.len →
            ByTask D L i (BufGuarOf D L i [m.h]) (MutPre D i m bs') (r.2 v)
              { ok := fun _ s' => MutPre D i m v.toList s' } }

/-- `Buf::advance(cnt)` of `IoBuf` (buf.rs:407-418): the first `cnt` bytes dropped from the
view, same owner cell. Reads only. Panics exactly when `cnt` exceeds the length. No crash, no
divergence. -/
def AdvanceRG (D : Decoders) (L : List H) (f : BufF → Nat → M (Unit × BufF)) : Prop :=
  ∀ (i : Nat) (x : BufF) (cnt : Nat) (bs : List U8),
    ByTask D L i ReadOnly (fun s => Base D i s ∧ Holds i x.h s ∧ Shows s x.h bs) (f x cnt)
      { ok := fun r s => cnt ≤ x.len
          ∧ r.2 = { x with ptr := offsetBy x.ptr cnt, len := x.len - cnt }
          ∧ Base D i s ∧ Holds i r.2.h s ∧ Shows s r.2.h (bs.drop cnt)
        panic := x.len < cnt }

/-- `Buf::advance(cnt)` of `IoBufMut` (buf.rs:938-951): as for `IoBuf`, and the capacity
shrinks by `cnt`. -/
def AdvanceMutBufRG (D : Decoders) (L : List H) (f : MutF → Nat → M (Unit × MutF)) : Prop :=
  ∀ (i : Nat) (m : MutF) (cnt : Nat) (bs : List U8),
    ByTask D L i ReadOnly (MutPre D i m bs) (f m cnt)
      { ok := fun r s => cnt ≤ m.len
          ∧ r.2 = { m with ptr := offsetBy m.ptr cnt, len := m.len - cnt, cap := m.cap - cnt }
          ∧ MutPre D i r.2 (bs.drop cnt) s
        panic := m.len < cnt }

/-- The answer of `try_copy_to_slice` into `dst` from a view of `len` bytes `bs` that ends as
`v'` with the copy `dst'`: `Ok` with the first `dst.len()` bytes and the view advanced past
them, or `Err` naming both lengths with nothing changed (buf.rs:428-444, 961-983). -/
def Copied (len : Nat) (dst : Array U8) (bs : List U8)
    (r : core.result.Result Unit bytes.TryGetError) (advanced : Prop) (dst' : Array U8)
    (unchanged : Prop) : Prop :=
  match r with
  | .Ok _ => dst.size ≤ len ∧ advanced ∧ bs.take dst.size = dst'.toList
  | .Err e => len < dst.size ∧ e.requested = usize dst.size ∧ e.available = usize len
      ∧ unchanged ∧ dst' = dst

/-- `Buf::try_copy_to_slice(dst)` of `IoBuf`. Reads only. Panic, crash, divergence: none. -/
def TryCopyRG (D : Decoders) (L : List H)
    (f : BufF → Array U8 → M (core.result.Result Unit bytes.TryGetError × BufF × Array U8)) :
    Prop :=
  ∀ (i : Nat) (x : BufF) (dst : Array U8) (bs : List U8),
    ByTask D L i ReadOnly (fun s => Base D i s ∧ Holds i x.h s ∧ Shows s x.h bs) (f x dst)
      { ok := fun r s => Base D i s ∧ Holds i r.2.1.h s
          ∧ Copied x.len dst bs r.1
              (r.2.1 = { x with ptr := offsetBy x.ptr dst.size, len := x.len - dst.size })
              r.2.2 (r.2.1 = x) }

/-- `Buf::try_copy_to_slice(dst)` of `IoBufMut`: as for `IoBuf`, and the capacity shrinks by
the bytes copied. -/
def TryCopyMutRG (D : Decoders) (L : List H)
    (f : MutF → Array U8 → M (core.result.Result Unit bytes.TryGetError × MutF × Array U8)) :
    Prop :=
  ∀ (i : Nat) (m : MutF) (dst : Array U8) (bs : List U8),
    ByTask D L i ReadOnly (MutPre D i m bs) (f m dst)
      { ok := fun r s => Base D i s ∧ Holds i r.2.1.h s
          ∧ Copied m.len dst bs r.1
              (r.2.1 = { m with ptr := offsetBy m.ptr dst.size, len := m.len - dst.size,
                                cap := m.cap - dst.size })
              r.2.2 (r.2.1 = m) }


/-! ## Sharing -/

/-- Task `i` took a reference past the limit, in a state where the layer holds: the only way
the operations below crash, right before their abort. -/
def Overflowed (D : Decoders) (i : Nat) (s : GWorld Ghost) : Prop := Live D s ∧ OverBy i s

/--
`Clone for IoBuf` (owner.rs:546-581, 941-956), also through a lent handle: a new handle of the
same view and bytes, held by the calling task. Covers the clone whose promotion loses the
compare-exchange to another task's promotion (owner.rs:567-579): the loser frees its candidate
and takes a reference to the winner. Changes only cells the source reaches and new ones.
Premise: the task is one of fewer than `taskBound`. Panic, divergence: none. Crash exactly
when its `fetch_add` found a count above `MAX_REFCOUNT`: `Live` bounds every count by
`MAX_REFCOUNT + 1`, so a normal return took no reference past it.
-/
def CloneRG (D : Decoders) (L : List H) (f : BufF → M BufF) : Prop :=
  ∀ (i : Nat) (x : BufF) (bs : List U8), i < taskBound →
    ByTask D L i (BufGuarOf D L i [x.h]) (fun s => Base D i s ∧ Reads L i x.h s ∧ Shows s x.h bs)
      (f x)
      { ok := fun y s => Base D i s ∧ Reads L i x.h s ∧ Holds i y.h s ∧ y.ptr = x.ptr
          ∧ y.len = x.len ∧ Shows s y.h bs
        crash := Overflowed D i }

/--
`IoBuf::slice` with the range resolved to (`first`, `stop`), also through a lent handle: in
range, a handle of bytes `[first, stop)`. Out of range: a panic. Crash as for `CloneRG`. No
divergence.
-/
def SliceRG (D : Decoders) (L : List H) (f : BufF → Nat → Option Nat → M BufF) : Prop :=
  ∀ (i : Nat) (x : BufF) (first : Nat) (stop : Option Nat) (bs : List U8), i < taskBound →
    ByTask D L i (BufGuarOf D L i [x.h]) (fun s => Base D i s ∧ Reads L i x.h s ∧ Shows s x.h bs)
      (f x first stop)
      { ok := fun y s => first ≤ stop.getD x.len ∧ stop.getD x.len ≤ x.len
          ∧ Base D i s ∧ Reads L i x.h s ∧ Holds i y.h s ∧ y.len = stop.getD x.len - first
          ∧ Shows s y.h ((bs.drop first).take y.len)
        panic := ¬ (first ≤ stop.getD x.len ∧ stop.getD x.len ≤ x.len)
        crash := Overflowed D i }

/-- Task `i` holds the `IoBuf` `x`, not lent, showing `bs`, with word `wd`. -/
def OwnPre (D : Decoders) (L : List H) (i : Nat) (x : BufF) (bs : List U8) (wd : Ptr)
    (s : GWorld Ghost) : Prop :=
  Base D i s ∧ Holds i x.h s ∧ x.h ∉ L ∧ Shows s x.h bs ∧ WordIs s x.h wd

/-- `IoBuf::split_to(at)` (`&mut self`): the prefix `[0, at)` and the rest `[at, len)`, both
held, the bytes split exactly. `at > len`: a panic. Crash as for `CloneRG`. No divergence. -/
def SplitToRG (D : Decoders) (L : List H) (f : BufF → Nat → M (BufF × BufF)) : Prop :=
  ∀ (i : Nat) (x : BufF) (at_ : Nat) (bs : List U8) (wd : Ptr), i < taskBound →
    ByTask D L i (BufGuarOf D L i [x.h]) (OwnPre D L i x bs wd) (f x at_)
      { ok := fun r s => at_ ≤ x.len ∧ Base D i s ∧ Holds i r.1.h s ∧ Holds i r.2.h s
          ∧ r.1.len = at_ ∧ r.2.len = x.len - at_
          ∧ ∃ b1 b2, Shows s r.1.h b1 ∧ Shows s r.2.h b2 ∧ b1 ++ b2 = bs
        panic := x.len < at_
        crash := Overflowed D i }

/-- `x` can become mutable now and stays so until its task acts: a descriptor, an empty view
without owner, or a native record of which the held entry is the only reference
(`soleRef_stable`). -/
def MutableNow (D : Decoders) (L : List H) (i : Nat) (x : BufF) (wd : Ptr)
    (s : GWorld Ghost) : Prop :=
  isDesc (some wd) = true ∨ (wd = Ptr.null ∧ x.len = 0) ∨
    ∃ r h0 base l c, recordId (some wd) = some r ∧ (i, h0) ∈ s.2.held ∧ Moved h0 x.h ∧ h0 ∉ L
      ∧ recordOf D (cellsOf s.1) r = some ⟨c, .native base l⟩ ∧ SoleRef D i h0 r s

/-- The bytes from a pointer to the end of its block. -/
def toEnd : Ptr → Nat
  | .into _ _ s o => s - o
  | .addr _ => 0

/--
`IoBuf::try_into_mut` (buf.rs, owner.rs:1122-1126): `Ok` gives an `IoBufMut` of the same bytes
with the capacity up to the end of the block, held by the task and unique (`Live` asks a
record of an `IoBufMut` to count 1). `Err` returns the handle unchanged, and only for a record.
A handle that is mutable at the start (`u`) gives `Ok`: no other task can make a reference to
it. A handle that is shared at the start may give `Ok` when the other holders drop first.
Panic, crash, divergence: none.
-/
def TryIntoMutRG (D : Decoders) (L : List H)
    (f : BufF → M (core.result.Result MutF BufF)) : Prop :=
  ∀ (i : Nat) (x : BufF) (bs : List U8) (wd : Ptr) (u : Bool),
    ByTask D L i (BufGuarOf D L i [x.h])
      (fun s => OwnPre D L i x bs wd s ∧ (u = true → MutableNow D L i x wd s)) (f x)
      { ok := fun r s => Base D i s ∧ match r with
          | .Ok m => Holds i m.h s ∧ m.len = x.len
              ∧ m.cap = (if wd = Ptr.null then 0 else toEnd x.ptr)
              ∧ (x.len = 0 ∨ m.ptr = x.ptr) ∧ Shows s m.h bs
          | .Err y => u = false ∧ isRecord (some wd) = true ∧ y.ptr = x.ptr ∧ y.len = x.len
              ∧ y.cell = x.cell ∧ Holds i y.h s }

/-! ## Releases -/

/--
`Drop for IoBuf` (buf.rs, owner.rs:797-827, 991-1088): a descriptor's block is freed. The
record of the handle is freed or someone still holds or owns a reference to it: when the drop
races the last other drop (owner.rs:1003-1013), the drop whose `fetch_sub` found 1 owns and
frees the record. Changes only cells the handle reaches. Panic, crash, divergence: none.
-/
def DropRG (D : Decoders) (L : List H) (f : BufF → M Unit) : Prop :=
  ∀ (i : Nat) (x : BufF) (bs : List U8) (wd : Ptr),
    ByTask D L i (BufGuarOf D L i [x.h]) (OwnPre D L i x bs wd) (f x)
      { ok := fun _ s => Base D i s
          ∧ (isDesc (some wd) = true → ∀ a, viewAlloc x.h = some a →
              liveAt (cellsOf s.1) a = false)
          ∧ ∀ r, recordId (some wd) = some r →
              liveAt (cellsOf s.1) r = false ∨ Reached D s (fun _ => True) r }

/-- `Drop for IoBufMut` (buf.rs:693-700, owner.rs:857-864, 1049-1088): the handle owns its block
alone, so the block and its record (if any) are freed. Changes only cells the handle reaches.
Panic, crash, divergence: none. -/
def DropMutRG (D : Decoders) (L : List H) (f : MutF → M Unit) : Prop :=
  ∀ (i : Nat) (m : MutF) (bs : List U8),
    ByTask D L i (BufGuarOf D L i [m.h]) (MutPre D i m bs) (f m)
      { ok := fun _ s => Base D i s
          ∧ ∀ a ∈ (viewAlloc m.h).toList ++ (recordId (some m.word)).toList,
              liveAt (cellsOf s.1) a = false }


/-! ## Conversions -/

/-- `IoBufMut::freeze` (owner.rs:776-786): an `IoBuf` of the readable bytes that holds what the
mutable handle held. An empty buffer releases its block and gives an empty handle. Changes only
cells the handle reaches. Panic, crash, divergence: none. -/
def FreezeRG (D : Decoders) (L : List H) (f : MutF → M BufF) : Prop :=
  ∀ (i : Nat) (m : MutF) (bs : List U8),
    ByTask D L i (BufGuarOf D L i [m.h]) (MutPre D i m bs) (f m)
      { ok := fun y s => Base D i s ∧ Holds i y.h s ∧ y.len = m.len ∧ Shows s y.h bs }

/-- `From<Bytes> for IoBuf` (buf.rs:497-509): the `Bytes` moves into a new external record that
the view holds, with the same bytes. An empty `Bytes` gives `IoBuf::default` and is dropped.
Changes only cells the `Bytes` reaches. Panic, crash, divergence: none. -/
def FromBytesRG (D : Decoders) (L : List H) (f : Bytes → M BufF) : Prop :=
  ∀ (i : Nat) (b : Bytes) (bs : List U8),
    ByTask D L i (BufGuarOf D L i [.bytes b])
      (fun s => Base D i s ∧ Holds i (.bytes b) s ∧ Shows s (.bytes b) bs) (f b)
      { ok := fun y s => Base D i s ∧ Holds i y.h s ∧ y.len = b.len ∧ Shows s y.h bs }

/--
`From<IoBuf> for Bytes` (owner.rs:837-843): a `Bytes` with the same bytes, held by the task. A
null word gives a static `Bytes`, a descriptor a `from_owner` share that holds the word, an
external record a slice of its inner `Bytes`. The view's reference moves into the `Bytes` or
is given up: no reference is lost (`Live` and the no-leak clause of the guarantee). Changes only
cells the handle reaches. Panic, divergence: none. Crash exactly when the clone of the inner
`Bytes` found a count above `isize::MAX` (`Overflowed`).
-/
def IntoBytesRG (D : Decoders) (L : List H) (f : BufF → M Bytes) : Prop :=
  ∀ (i : Nat) (x : BufF) (bs : List U8) (wd : Ptr), i < taskBound →
    ByTask D L i (BufGuarOf D L i [x.h]) (OwnPre D L i x bs wd) (f x)
      { ok := fun b s => Base D i s ∧ Holds i (.bytes b) s ∧ b.len = x.len
          ∧ Shows s (.bytes b) bs
          ∧ (wd = Ptr.null → b.kind = .static)
          ∧ (isDesc (some wd) = true → ∃ tag v c, b.kind = .owner tag v c
              ∧ (D.owner tag v).map (·.word) = some wd)
        crash := Overflowed D i }

/--
`Buf::copy_to_bytes(n)` of `IoBuf` (buf.rs:446-477 with slice-ref.patch, `&mut self`): the
first `n` bytes as a `Bytes` and the rest in the handle, both held, the bytes split exactly.
Panics exactly when `n` exceeds the length. Crash as for `CloneRG` (a partial split clones the
record, an external view slices its inner `Bytes`). No divergence.
-/
def CopyToBytesRG (D : Decoders) (L : List H) (f : BufF → Nat → M (Bytes × BufF)) : Prop :=
  ∀ (i : Nat) (x : BufF) (n : Nat) (bs : List U8) (wd : Ptr), i < taskBound →
    ByTask D L i (BufGuarOf D L i [x.h]) (OwnPre D L i x bs wd) (f x n)
      { ok := fun r s => n ≤ x.len ∧ r.1.len = n ∧ r.2.len = x.len - n ∧ Base D i s
          ∧ Holds i (.bytes r.1) s ∧ Holds i r.2.h s
          ∧ ∃ b1 b2, Shows s (.bytes r.1) b1 ∧ Shows s r.2.h b2 ∧ b1 ++ b2 = bs
        panic := x.len < n
        crash := Overflowed D i }

/--
`Buf::copy_to_bytes(n)` of `IoBufMut` (buf.rs:984-1004): all readable bytes move into the
`Bytes` without a copy and leave the handle empty with no capacity. Fewer are copied into a
new `Bytes` and the handle advances past them. Panics exactly when `n` exceeds the length.
No crash, no divergence.
-/
def CopyToBytesMutRG (D : Decoders) (L : List H) (f : MutF → Nat → M (Bytes × MutF)) : Prop :=
  ∀ (i : Nat) (m : MutF) (n : Nat) (bs : List U8),
    ByTask D L i (BufGuarOf D L i [m.h]) (MutPre D i m bs) (f m n)
      { ok := fun r s => n ≤ m.len ∧ r.1.len = n ∧ r.2.len = m.len - n
          ∧ r.2.cap = (if 0 < n ∧ n = m.len then 0 else m.cap - n) ∧ Base D i s
          ∧ Holds i (.bytes r.1) s ∧ Holds i r.2.h s
          ∧ ∃ b1 b2, Shows s (.bytes r.1) b1 ∧ Shows s r.2.h b2 ∧ b1 ++ b2 = bs
        panic := m.len < n }

/-! ## Descriptor words -/

/-- `Format::unpack` at `FORMAT_64` (owner.rs:258-266) computes `unpack64` on every 64-bit word,
reading nothing. `Rep` reads descriptors through `unpack64`, so this links it to the code. -/
def UnpackRG (D : Decoders) (L : List H) (f : Nat → M Desc) : Prop :=
  ∀ (i d : Nat), d < 2 ^ 64 →
    ByTask D L i ReadOnly (fun _ => True) (f d) { ok := fun r _ => r = unpack64 d }

end Commonware.Raw.Rep


