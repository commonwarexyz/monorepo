import Commonware.Differential.Trace
import Commonware.Extracted.commonware_runtime.Funs
import Commonware.Extracted.commonware_storage.Funs

/-!
# Extracted functions against the production Rust

The Rust driver (`commonware-differential pure`) runs production functions on random and edge
inputs and writes one line per case: `<function> <arguments> = <result>`. This file runs the
extracted Lean definition on the same arguments and renders its outcome the same way. A Rust
panic must be `Outcome.panic` and the reverse.
-/

namespace Commonware.Differential.Pure

open Commonware

/-- Fuel for one call. The functions under test have no loops that need more. -/
def fuel : Nat := 64

/-- The tokens of an outcome, rendering a value with `ok`. -/
def outcome {α : Type} (ok : α → List String) : Outcome α → List String
  | .ok a _ => ok a
  | .panic => ["panic"]
  | .ub => ["ub"]
  | .crash _ => ["crash"]
  | .div => ["div"]

/-- The parts of a world that differ from a fresh world. -/
def changed (w : World) : List String :=
  let same := [("disk", w.disk == .empty), ("pending", w.pending.isEmpty),
    ("done", w.done.isEmpty), ("next", w.next == 0), ("pos", w.pos == 0),
    ("trace", w.trace.isEmpty), ("cells", w.cells.isEmpty),
    ("weak", w.weak.locs.isEmpty && w.weak.plains.isEmpty && w.weak.next == 0),
    ("views", w.views.isEmpty)]
  same.filterMap fun (part, ok) => if ok then none else some part

/--
The tokens of the outcome of a call that started on a fresh world and must leave it as it
found it: no request, no cell, no trace event, no oracle answer drawn. A changed world
renders as `world` and the parts that changed, which no Rust result matches.
-/
def pureOutcome {α : Type} (ok : α → List String) : Outcome α → List String
  | .ok a w => match changed w with
    | [] => ok a
    | parts => "world" :: parts
  | o => outcome ok o

/-- Fuel for a call that loops once per chunk or byte of a small input. -/
def loopFuel : Nat := 4096

/-- Run a computation on a fresh world. -/
def run {α : Type} (m : M α) : Outcome α := m.run fuel (World.init [])

/-- Render the result of a computation that must leave the world unchanged. -/
def render {α : Type} (m : M α) (ok : α → List String) : List String := pureOutcome ok (run m)

/-!
Buffer code runs over raw memory (Core/RawMem.lean): each allocation is a cell of the world,
and its address is an oracle answer. A call that makes, writes or frees a buffer may change
those two parts of the world and no other. The bytes of a buffer are read back from memory as
`slice::from_raw_parts` reads them, so a byte that is dead, out of bounds or never written is
`ub`, which no Rust result matches.
-/

/-- The parts of a world outside memory (the cells and the oracle position) that differ from a
fresh world. -/
def changedOutsideMemory (w : World) : List String :=
  (changed w).filter fun part => part != "cells" && part != "pos"

/-- The tokens of the outcome of a call that may change memory only. -/
def memOutcome {α : Type} (ok : α → List String) : Outcome α → List String
  | .ok a w => match changedOutsideMemory w with
    | [] => ok a
    | parts => "world" :: parts
  | o => outcome ok o

/-- Render the result of a computation that may change memory only. It reads what it renders
from memory itself. -/
def renderMem {α : Type} (m : M α) (ok : α → List String) : List String :=
  memOutcome ok (m.run loopFuel (World.init []))

/-- The readable bytes `[p, p + n)` of memory. -/
def readBytes (p : Commonware.Raw.Ptr) (n : Nat) : M (Array U8) := Commonware.Raw.fromRawParts p n

/-- The bytes of an `IoBuf`. -/
def ioBufBytes (b : commonware_runtime.iobuf.buf.IoBuf) : M (Array U8) :=
  readBytes b.ptr b.len.val.toNat

/-- The readable bytes of an `IoBufMut`. -/
def ioBufMutBytes (b : commonware_runtime.iobuf.buf.IoBufMut) : M (Array U8) :=
  readBytes b.ptr b.len.val.toNat

/-- The chunks of an `IoBufs`, in order. -/
def bufsChunks (b : commonware_runtime.iobuf.bufs.IoBufs) :
    List commonware_runtime.iobuf.buf.IoBuf :=
  match b.inner with
  | .Single c => [c]
  | .Pair cs => cs.toList
  | .Triple cs => cs.toList
  | .Chunked d => d.items

/-- The bytes of an `IoBufs`, chunk after chunk, as `bytes_of` of `src/pure/tip.rs`. -/
def bufsBytes (b : commonware_runtime.iobuf.bufs.IoBufs) : M (Array U8) :=
  (bufsChunks b).foldlM (fun acc c => do pure (acc ++ (← ioBufBytes c))) #[]

/-- The bytes of a `Bytes`. -/
def rawBytesBytes (b : Commonware.RawBytes.Bytes) : M (Array U8) := readBytes b.ptr b.len

/-- A natural number argument. -/
def nat (t : String) : Except String Nat :=
  match t.toNat? with
  | some n => .ok n
  | none => .error s!"bad number {t}"

/-- A byte string argument. -/
def bytes (t : String) : Except String (Array U8) :=
  match parseBytes t with
  | some b => .ok b
  | none => .error s!"bad bytes {t}"

/-- An optional `u64` argument: a number or `-`. -/
def optU64 (t : String) : Except String (Option U64) :=
  if t = "-" then .ok none else do pure (some (← nat t).toUInt64)

/-!
The tokens of an error, as `src/pure/errors.rs` writes them: the lowercase variant name, then
each payload field that is data, a string as the hex of its UTF-8 bytes. An I/O error and a
range of blob layouts or versions are compared by variant only. Every match is exhaustive.
-/

/-- A string payload. -/
def str (s : String) : String := hexOf s.toUTF8.data

/-- A runtime error. -/
def runtimeErr : commonware_runtime.Error → List String
  | .Exited => ["exited"]
  | .Closed => ["closed"]
  | .Aborted => ["aborted"]
  | .Timeout => ["timeout"]
  | .BindFailed => ["bindfailed"]
  | .ConnectionFailed => ["connectionfailed"]
  | .WriteFailed => ["writefailed"]
  | .ReadFailed => ["readfailed"]
  | .SendFailed => ["sendfailed"]
  | .RecvFailed => ["recvfailed"]
  | .ResolveFailed a => ["resolvefailed", str a]
  | .PartitionNameInvalid a => ["partitionnameinvalid", str a]
  | .PartitionCreationFailed a => ["partitioncreationfailed", str a]
  | .PartitionMissing a => ["partitionmissing", str a]
  | .PartitionCorrupt a => ["partitioncorrupt", str a]
  | .BlobAlreadyOpen p n => ["bloballreadyopen", str p, str n]
  | .BlobOpenFailed p n _ => ["blobopenfailed", str p, str n]
  | .BlobMissing p n => ["blobmissing", str p, str n]
  | .BlobResizeFailed p n _ => ["blobresizefailed", str p, str n]
  | .BlobSyncFailed p n _ => ["blobsyncfailed", str p, str n]
  | .BlobInsufficientLength => ["blobinsufficientlength"]
  | .BlobCorrupt p n m => ["blobcorrupt", str p, str n, str m]
  | .BlobLayoutMismatch _ _ => ["bloblayoutmismatch"]
  | .BlobVersionMismatch _ _ => ["blobversionmismatch"]
  | .InvalidChecksum => ["invalidchecksum"]
  | .OffsetOverflow => ["offsetoverflow"]
  | .Io _ => ["io"]

/-- A codec error. -/
def codecErr : commonware_codec.error.Error → List String
  | .EndOfBuffer => ["endofbuffer"]
  | .ExtraData n => ["extradata", toString n.val]
  | .InvalidVarint n => ["invalidvarint", toString n.val]
  | .InvalidUsize => ["invalidusize"]
  | .InvalidBool => ["invalidbool"]
  | .InvalidEnum n => ["invalidenum", toString n]
  | .InvalidLength n => ["invalidlength", toString n.val]
  | .Invalid a b => ["invalid", str a, str b]
  | .Wrapped a _ => ["wrapped", str a]

/-- A metadata error. -/
def metadataErr : commonware_storage.metadata.Error → List String
  | .Runtime e => "runtime" :: runtimeErr e
  | .Corruption m => ["corruption", str m]

/-- A journal error. -/
def journalErr : commonware_storage.journal.Error → List String
  | .Runtime e => "runtime" :: runtimeErr e
  | .Codec e => "codec" :: codecErr e
  | .Metadata e => "metadata" :: metadataErr e
  | .InvalidBlobName a => ["invalidblobname", str a]
  | .InvalidBlobSize a b => ["invalidblobsize", toString a, toString b]
  | .ItemTooLarge n => ["itemtoolarge", toString n.val]
  | .AlreadyPrunedToSection n => ["alreadyprunedtosection", toString n]
  | .SectionOutOfRange n => ["sectionoutofrange", toString n]
  | .OffsetOverflow => ["offsetoverflow"]
  | .ReplayInterrupted => ["replayinterrupted"]
  | .ReplayFailed => ["replayfailed"]
  | .SizeOverflow => ["sizeoverflow"]
  | .ItemOutOfRange n => ["itemoutofrange", toString n]
  | .ItemPruned n => ["itempruned", toString n]
  | .CompressionFailed => ["compressionfailed"]
  | .DecompressionFailed => ["decompressionfailed"]
  | .ValueTooLarge => ["valuetoolarge"]
  | .Corruption m => ["corruption", str m]
  | .OffsetDataMismatch s o e a =>
    ["offsetdatamismatch", toString s, toString o, toString e.val, toString a.val]
  | .InvalidConfiguration a => ["invalidconfiguration", str a]
  | .ChecksumMismatch a b => ["checksummismatch", toString a, toString b]
  | .EmptyAppend => ["emptyappend"]

/-- The tokens of a journal result holding a `u64`. -/
def journalU64 : core.result.Result U64 commonware_storage.journal.Error → List String
  | .Ok v => ["ok", toString v]
  | .Err e => "err" :: journalErr e

abbrev Slot := commonware_runtime.utils.buffer.paged.Slot
abbrev Record := commonware_runtime.utils.buffer.paged.Checksum
abbrev Active := commonware_runtime.utils.buffer.paged.ActiveChecksum

/-- The slot with index 0 or 1. -/
def slotOf (i : Nat) : Slot := if i = 0 then .First else .Second

/-- The index of a slot. -/
def slotIndex : Slot → Nat
  | .First => 0
  | .Second => 1

/-- A CRC record from four argument tokens. -/
def record (a b c d : String) : Except String Record := do
  pure ⟨(← nat a).toUInt16, (← nat b).toUInt32, (← nat c).toUInt16, (← nat d).toUInt32⟩

/-- The tokens of an optional active checksum. -/
def active : Option Active → List String
  | none => ["none"]
  | some a => ["some", toString (slotIndex a.slot), toString a.len, toString a.crc]

/-! ## The tip buffer of the paged writer

A `tip` case is one script on one `tip::Buffer` (`src/pure/tip.rs` lists the operations).
The generated `Buffer::from` makes the buffer on a fresh world. Each operation runs the
generated method on the buffer and the world the operation before it left, and may change
memory only. A buffer the operation returns is dropped after its tokens are read, where the
Rust side drops it. After each operation the state of the buffer is compared: the bytes of its
prefix and of its tail read back from memory, the tail's capacity, its length, offset and flush
threshold. A panic ends the script.

```text
 World.init --from--> (w1, b1) --op 1--> (w2, b2) --op 2--> ...
                          |                   |
                        state           tokens, state
```
-/

section TipBuffer

open commonware_runtime.utils.buffer.paged

/-- The buffer a tip script runs on. -/
abbrev Tip := tip.Buffer

/-- A `usize` argument. -/
def usize (t : String) : Except String Usize := do pure ⟨(← nat t).toUInt64⟩

/-- The state tokens of a buffer, its bytes read from memory. -/
def tipState (b : Tip) : M (List String) := do
  pure ["st", hexOf (← bufsBytes b.«prefix»), hexOf (← ioBufMutBytes b.tail),
    toString b.tail.cap.val, toString b.len.val, toString b.offset, toString b.capacity.val]

/-- Run one operation on the world `w`: its tokens and the state of the buffer after it, with
the world and buffer the next operation starts from, or none after a panic. -/
def tipStep (w : World) (m : M (List String × Tip)) : List String × Option (World × Tip) :=
  match (do let (t, b) ← m; pure (t ++ (← tipState b), b)).run loopFuel w with
  | .ok (t, b) w' => match changedOutsideMemory w' with
    | [] => (t, some (w', b))
    | parts => ("world" :: parts, none)
  | o => (outcome (fun _ => []) o, none)

/-- Drop a buffer with its generated destructor. -/
def dropIoBufMut (b : commonware_runtime.iobuf.buf.IoBufMut) : M Unit := core.mem.drop_glue b

/-- Drop the chunks of an `IoBufs` with the generated destructor of `IoBuf`. -/
def dropBufs (b : commonware_runtime.iobuf.bufs.IoBufs) : M Unit := core.mem.drop_glue b

/-- Run one operation of a script on the buffer `b` in the world `w`. -/
def tipOp (w : World) (b : Tip) :
    List String → Except String (List String × Option (World × Tip))
  | ["ap", d] => do
    let d ← bytes d
    pure <| tipStep w do
      let (r, b) ← tip.Buffer.append b d
      pure (["ok", toString r], b)
  | ["ta", d] => do
    let d ← bytes d
    pure <| tipStep w do
      match ← tip.Buffer.try_append b d with
      | (some o, b) => pure (["ok", "some", toString o], b)
      | (none, b) => pure (["ok", "none"], b)
  | ["av", v] => do
    let v ← nat v
    pure <| tipStep w do
      match ← tip.Buffer.try_append_value (T := U64) b (UInt64.ofNat v) with
      | (some o, b) => pure (["ok", "some", toString o], b)
      | (none, b) => pure (["ok", "none"], b)
  | ["dr"] =>
    pure <| tipStep w do
      let (r, b) ← tip.Buffer.drain_full_pages b
      let t := ["ok", hexOf (← bufsBytes r)]
      dropBufs r
      pure (t, b)
  | ["rp", o, d] => do
    let o := (← nat o).toUInt64
    let d ← bytes d
    pure <| tipStep w do
      let (_, b) ← tip.Buffer.replace b o d
      pure (["ok"], b)
  | ["pa"] => pure <| tipStep w do pure (["ok", hexOf (← tip.Buffer.«partial» b)], b)
  | ["sz"] => pure <| tipStep w do pure (["ok", toString (← tip.Buffer.size b)], b)
  | ["ln"] => pure <| tipStep w do pure (["ok", toString (← tip.Buffer.len' b).val], b)
  | ["em"] => pure <| tipStep w do pure (["ok", toString (← tip.Buffer.is_empty b)], b)
  | ["sp"] => pure <| tipStep w do pure (["ok", toString (← tip.Buffer.tail_spare b).val], b)
  | ["pt"] =>
    pure <| tipStep w do
      let (p, t) ← tip.Buffer.parts b
      pure (["ok", hexOf (← bufsBytes p), hexOf t], b)
  | ["gr", n] => do
    let n ← usize n
    pure <| tipStep w do
      let r ← tip.Buffer.allocate_growth b n (← tip.Buffer.tail_spare b)
      let t := ["ok", toString r.cap.val, toString r.len.val]
      dropIoBufMut r
      pure (t, b)
  | ["pg", n] => do
    let n ← usize n
    pure <| tipStep w do
      let r ← tip.Buffer.allocate_page b.page_size n
      let t := ["ok", toString r.cap.val, toString r.len.val]
      dropIoBufMut r
      pure (t, b)
  | ["rt", n] => do
    let n ← usize n
    pure <| tipStep w do
      let next ← commonware_runtime.iobuf.buf.IoBufMut.with_capacity n
      let (_, b) ← tip.Buffer.retire_tail b next
      pure (["ok"], b)
  | op => .error s!"unknown tip operation {" ".intercalate op}"

/-- The tokens of a tip script: `from`, then each operation, separated by `;`. -/
def tipScript (args : List String) : Except String (List String) := do
  match args.splitOn ";" with
  | [off, seed, cap, page] :: ops => do
    let off := (← nat off).toUInt64
    let seed ← bytes seed
    let cap ← usize cap
    let page ← usize page
    let (t, first) := tipStep (World.init []) do
      pure ([], ← tip.Buffer.«from» off seed cap page)
    let mut out := t
    let mut cur := first
    for op in ops do
      let some (w, b) := cur | break
      let (t, next) ← tipOp w b op
      out := out ++ [";"] ++ t
      cur := next
    pure out
  | _ => .error "bad tip script"

end TipBuffer

/-! ## Conversions, clones and errors

The arguments of `src/pure/conv.rs`: strings as the hex of their UTF-8 bytes, a runtime error by its
index in declaration order.
-/
/-- A string argument: the hex of its UTF-8 bytes. -/
def text (t : String) : Except String String := do
  match String.fromUTF8? (ByteArray.mk (← bytes t)) with
  | some s => pure s
  | none => .error s!"not UTF-8: {t}"

/-- The blob layout with the given index modulo 2. -/
def layoutOf (x : Nat) : commonware_runtime.BlobLayout := if x % 2 = 0 then .V0 else .V1

/-- The index of a blob layout. -/
def layoutIndex : commonware_runtime.BlobLayout → Nat
  | .V0 => 0
  | .V1 => 1

/-- The runtime error with index `k` in declaration order, as `src/pure/conv.rs` builds it. An
I/O error is the model's one value with id 0. -/
def runtimeErrorOf (k : Nat) (a b c : String) (x y z : Nat) : commonware_runtime.Error :=
  let io : core.io.error.Error := ⟨0⟩
  match k with
  | 0 => .Exited
  | 1 => .Closed
  | 2 => .Aborted
  | 3 => .Timeout
  | 4 => .BindFailed
  | 5 => .ConnectionFailed
  | 6 => .WriteFailed
  | 7 => .ReadFailed
  | 8 => .SendFailed
  | 9 => .RecvFailed
  | 10 => .ResolveFailed a
  | 11 => .PartitionNameInvalid a
  | 12 => .PartitionCreationFailed a
  | 13 => .PartitionMissing a
  | 14 => .PartitionCorrupt a
  | 15 => .BlobAlreadyOpen a b
  | 16 => .BlobOpenFailed a b io
  | 17 => .BlobMissing a b
  | 18 => .BlobResizeFailed a b io
  | 19 => .BlobSyncFailed a b io
  | 20 => .BlobInsufficientLength
  | 21 => .BlobCorrupt a b c
  | 22 => .BlobLayoutMismatch ⟨layoutOf x, layoutOf y, false⟩ (layoutOf z)
  | 23 => .BlobVersionMismatch ⟨⟨x.toUInt16⟩, ⟨y.toUInt16⟩, false⟩ ⟨z.toUInt16⟩
  | 24 => .InvalidChecksum
  | 25 => .OffsetOverflow
  | _ => .Io io

/-- The payload of a layout or version mismatch, which `runtimeErr` leaves out. -/
def ranges : commonware_runtime.Error → List String
  | .BlobLayoutMismatch r f =>
    [toString (layoutIndex r.start), toString (layoutIndex r.«end»), toString (layoutIndex f)]
  | .BlobVersionMismatch r f => [toString r.start._0, toString r.«end»._0, toString f._0]
  | _ => []

open commonware_runtime.utils.buffer.paged in
open commonware_storage.journal.contiguous in
/-- The extracted function's result on one case, as tokens. -/
def evalCase (name : String) (args : List String) : Except String (List String) :=
  match name, args with
  | "page_size", [x] => do
    pure (render (page_size (← nat x).toUInt32) fun v => ["ok", toString v.val])
  | "physical_page", [a, b] => do
    pure <| render (physical_page (← nat a).toUInt64 (← nat b).toUInt64) fun
      | .Ok (s, l) => ["ok", toString s, toString l.val]
      | .Err e => "err" :: runtimeErr e
  | "slot_offset", [i] => do
    pure (render (Slot.offset (slotOf (← nat i))) fun v => ["ok", toString v.val])
  | "slot_other", [i] => do
    pure (render (Slot.other (slotOf (← nat i))) fun s => ["ok", toString (slotIndex s)])
  | "active_new", [i, len, crc] => do
    let m := ActiveChecksum.new (slotOf (← nat i)) (← nat len).toUInt16 (← nat crc).toUInt32
    pure (render m fun a => active (some a))
  | "record_new", [len, crc] => do
    pure <| render (Checksum.new (← nat len).toUInt16 (← nat crc).toUInt32) fun c =>
      ["ok", toString c.len1, toString c.crc1, toString c.len2, toString c.crc2]
  | "authoritative", [a, b, c, d] => do
    pure (render (Checksum.authoritative (← record a b c d)) fun s => ["ok", toString (slotIndex s)])
  | "get_slot", [a, b, c, d, i] => do
    pure <| render (Checksum.get_slot (← record a b c d) (slotOf (← nat i))) fun (l, c) =>
      ["ok", toString l, toString c]
  | "to_bytes", [a, b, c, d] => do
    pure (render (Checksum.to_bytes (← record a b c d)) fun v => ["ok", hexOf v])
  | "slot_bytes", [len, crc] => do
    pure <| render (Checksum.slot_bytes (← nat len).toUInt16 (← nat crc).toUInt32) fun v =>
      ["ok", hexOf v]
  | "slot_len_bytes", [len] => do
    pure (render (Checksum.slot_len_bytes (← nat len).toUInt16) fun v => ["ok", hexOf v])
  | "write", [a, b, c, d, n] => do
    let buf := core.slice.MutSlice.new (Array.replicate (← nat n) (0 : U8))
    pure (render (Checksum.Write.write (← record a b c d) buf) fun (_, s) => ["ok", hexOf s.backing])
  | "read", [b] => do
    pure <| render (Checksum.Read.read_cfg (commonware_codec.buf.Copying.mk (← bytes b)) ()) fun
      | (.Ok c, rest) => ["ok", toString c.len1, toString c.crc1, toString c.len2,
          toString c.crc2, toString rest._0.size]
      | (.Err e, _) => ["err"] ++ codecErr e
  | "cursor_copy_into", [cs, pos, off, len] => do
    let chunks ← if cs = "-" then pure [] else (cs.splitOn ",").mapM bytes
    let c : view.Cursor (Commonware.Std.ArrayIter (Array U8)) :=
      ⟨⟨chunks⟩, #[], ⟨(← nat pos).toUInt64⟩⟩
    let dst := Array.replicate (← nat len) (0xee : U8)
    let off : Usize := ⟨(← nat off).toUInt64⟩
    let m := do
      let (s, done) ← Commonware.Raw.UninitSlice.ofMutSlice dst
      let (_, c) ← view.Cursor.copy_into c off s
      pure (c, ← done)
    pure (renderMem m fun (c, d) => ["ok", hexOf d, toString c.position.val.toNat])
  | "copy_tail_overlap", [to, tail, off, len] => do
    let cache : cache.CacheRef := ⟨⟨1, by decide⟩, ⟨0⟩, ⟨0⟩⟩
    let v : view.View Unit := ⟨⟨(), ⟨0⟩⟩, cache, 0, 0, (← nat to).toUInt64, .Sealed (← bytes tail)⟩
    let buf := Array.replicate (← nat len) (0xee : U8)
    let off := (← nat off).toUInt64
    let m := do
      let (s, done) ← Commonware.Raw.UninitSlice.ofMutSlice buf
      let p ← view.View.copy_tail_overlap v s off
      pure (p, ← done)
    pure (renderMem m fun (p, b) => ["ok", toString p.val.toNat, hexOf b])
  | "crc", [b] => do
    pure (render (commonware_cryptography.crc32.Crc32.checksum (← bytes b)) fun v => ["ok", toString v])
  | "validate_page", [b] => do
    pure (render (Checksum.validate_page (← bytes b)) active)
  | "validate_slot", [a, b, c, d, i, start, buf] => do
    let m := Checksum.validate_slot (← record a b c d) (slotOf (← nat i)) (← bytes buf)
      ⟨(← nat start).toUInt64⟩
    pure (render m active)
  | "other_slot_is_inert", [buf, i, len, crc] => do
    let a : Active := ⟨slotOf (← nat i), (← nat len).toUInt16, (← nat crc).toUInt32⟩
    pure (render (Checksum.other_slot_is_inert (← bytes buf) a) fun v => ["ok", toString v])
  | "position_to_blob", [a, b] => do
    pure (render (position_to_blob (← nat a).toUInt64 (← nat b).toUInt64) fun v => ["ok", toString v])
  | "blob_first_position", [a, b] => do
    pure (render (blob_first_position (← nat a).toUInt64 (← nat b).toUInt64) journalU64)
  | "first_in_blob", [a, b, n] => do
    pure <| render (fixed.first_in_blob (← nat a).toUInt64 (← nat b).toUInt64 (← nat n).toUInt64)
      journalU64
  | "items_to_bytes_u16", [a] => do
    pure (render (fixed.Inner.items_to_bytes (E := Unit) (A := U16) (← nat a).toUInt64) journalU64)
  | "items_to_bytes_u32", [a] => do
    pure (render (fixed.Inner.items_to_bytes (E := Unit) (A := U32) (← nat a).toUInt64) journalU64)
  | "recover_pruning_boundary", [h, o, n] => do
    let m := fixed.Inner.recover_pruning_boundary (E := Unit) (A := U16) (← optU64 h) (← optU64 o)
      (← nat n).toUInt64
    pure (render m journalU64)
  | "chunk_size", ["u16"] =>
    pure (render (fixed.Inner.CHUNK_SIZE_U64 (E := Unit) (A := U16)) fun v => ["ok", toString v])
  | "chunk_size", ["u32"] =>
    pure (render (fixed.Inner.CHUNK_SIZE_U64 (E := Unit) (A := U32)) fun v => ["ok", toString v])
  | "usize_write", [v, n] => do
    let buf := core.slice.MutSlice.new (Array.replicate (← nat n) (0 : U8))
    let m := commonware_codec.types.primitives.Usize.Write.write ⟨(← nat v).toUInt64⟩ buf
    pure (render m fun (_, s) => ["ok", hexOf s.backing])
  | "usize_size", [v] => do
    let m := commonware_codec.types.primitives.Usize.EncodeSize.encode_size ⟨(← nat v).toUInt64⟩
    pure (render m fun n => ["ok", toString n.val])
  | "usize_read", [b, lo, hi] => do
    let cfg : commonware_codec.config.RangeCfg Usize :=
      ⟨.Included ⟨(← nat lo).toUInt64⟩, .Included ⟨(← nat hi).toUInt64⟩⟩
    let m := commonware_codec.types.primitives.Usize.Read.read_cfg
      (commonware_codec.buf.Copying.mk (← bytes b)) cfg
    pure <| render m fun
      | (.Ok v, rest) => ["ok", toString v.val, toString rest._0.size]
      | (.Err e, _) => "err" :: codecErr e
  | "u64_write", [v, n] => do
    let buf := core.slice.MutSlice.new (Array.replicate (← nat n) (0 : U8))
    let m := commonware_codec.types.primitives.U64.Write.write (← nat v).toUInt64 buf
    pure (render m fun (_, s) => ["ok", hexOf s.backing])
  | "u64_read", [b] => do
    let m := commonware_codec.types.primitives.U64.Read.read_cfg
      (commonware_codec.buf.Copying.mk (← bytes b)) ()
    pure <| render m fun
      | (.Ok v, rest) => ["ok", toString v, toString rest._0.size]
      | (.Err e, _) => "err" :: codecErr e
  | "vec_u64_write", [v, n] => do
    let buf := core.slice.MutSlice.new (Array.replicate (← nat n) (0 : U8))
    let m := commonware_utils.sequence.vec_u64.VecU64.Write.write ⟨(← nat v).toUInt64⟩ buf
    pure (render m fun (_, s) => ["ok", hexOf s.backing])
  | "vec_u64_size", [v] => do
    let m := commonware_utils.sequence.vec_u64.VecU64.EncodeSize.encode_size ⟨(← nat v).toUInt64⟩
    pure (render m fun n => ["ok", toString n.val])
  | "vec_u64_read", [b] => do
    let m := commonware_utils.sequence.vec_u64.VecU64.Read.read_cfg
      (commonware_codec.buf.Copying.mk (← bytes b)) ()
    pure <| render m fun
      | (.Ok v, rest) => ["ok", toString v._0, toString rest._0.size]
      | (.Err e, _) => "err" :: codecErr e
  | "vec_u64_read_vec", [b, len] => do
    let m := commonware_codec.codec.Read.read_vec (Self := commonware_utils.sequence.vec_u64.VecU64)
      (self := commonware_utils.«commonware_utils::sequence::vec_u64::{impl#6}»)
      (commonware_codec.buf.Copying.mk (← bytes b)) ⟨(← nat len).toUInt64⟩ ()
    pure <| render m fun
      | (.Ok v, rest) =>
        ["ok", "[" ++ ",".intercalate (v.toList.map fun x => toString x._0) ++ "]",
          toString rest._0.size]
      | (.Err e, _) => "err" :: codecErr e
  | "vec_u64_read_array", [b, n] => do
    let m := commonware_codec.codec.Read.read_array (Self := commonware_utils.sequence.vec_u64.VecU64)
      (self := commonware_utils.«commonware_utils::sequence::vec_u64::{impl#6}»)
      (N := ⟨(← nat n).toUInt64⟩) (commonware_codec.buf.Copying.mk (← bytes b)) ()
    pure <| render m fun
      | (.Ok v, rest) =>
        ["ok", "[" ++ ",".intercalate (v.toList.map fun x => toString x._0) ++ "]",
          toString rest._0.size]
      | (.Err e, _) => "err" :: codecErr e
  | "bytes_read", [b, lo, hi] => do
    let cfg : commonware_codec.config.RangeCfg Usize :=
      ⟨.Included ⟨(← nat lo).toUInt64⟩, .Included ⟨(← nat hi).toUInt64⟩⟩
    let m := commonware_codec.types.bytes.Bytes.Read.read_cfg
      (commonware_codec.buf.Copying.mk (← bytes b)) cfg
    let m := do
      match ← m with
      | (.Ok v, rest) => pure ["ok", hexOf (← rawBytesBytes v), toString rest._0.size]
      | (.Err e, _) => pure ("err" :: codecErr e)
    pure (renderMem m id)
  | "vec_u64_write_slice", [vs, n] => do
    let parts := if vs == "-" then [] else vs.splitOn ","
    let mut values : Array commonware_utils.sequence.vec_u64.VecU64 := #[]
    for p in parts do
      values := values.push ⟨(← nat p).toUInt64⟩
    let buf := core.slice.MutSlice.new (Array.replicate (← nat n) (0 : U8))
    let m := commonware_codec.codec.Write.write_slice
      (Self := commonware_utils.sequence.vec_u64.VecU64)
      (self := commonware_utils.«commonware_utils::sequence::vec_u64::{impl#4}») values buf
    pure (render m fun (_, s) => ["ok", hexOf s.backing])
  | "hex", [b] => do
    pure (render (commonware_formatting.hex (← bytes b)) fun s => ["ok", str s])
  | "adjusted_capacity", [cap, page] => do
    let m := writer.adjusted_capacity ⟨(← nat cap).toUInt64⟩ (← nat page).toUInt64
    pure (render m fun v => ["ok", toString v.val])
  | "too_big_for_buffer", [len, cap, add, page] => do
    let usize (t : String) : Except String Usize := do pure ⟨(← nat t).toUInt64⟩
    let m := writer.too_big_for_buffer (← usize len) (← usize cap) (← usize add) (← usize page)
    pure (render m fun v => ["ok", toString v])
  | "write_options", [a, b] => do
    let x : commonware_runtime.WriteOptions := ⟨(← nat a).toUInt8⟩
    let y : commonware_runtime.WriteOptions := ⟨(← nat b).toUInt8⟩
    let m : M (Bool × commonware_runtime.WriteOptions × commonware_runtime.WriteOptions) := do
      let c ← commonware_runtime.WriteOptions.contains x y
      let w ← commonware_runtime.WriteOptions.without x y
      let o ← commonware_runtime.WriteOptions.BitOr_commonware_runtime_WriteOptions.bitor x y
      pure (c, w, o)
    pure (render m fun (c, w, o) => ["ok", toString c, toString w._0, toString o._0])
  | "vec_u64_from", [v] => do
    let v := (← nat v).toUInt64
    let m : M U64 := do
      let x ← commonware_utils.sequence.vec_u64.VecU64.From_U64.«from» v
      commonware_utils.sequence.vec_u64.U64.From_commonware_utils_sequence_vec_u64_VecU64.«from» x
    pure (render m fun r => ["ok", toString r])
  | "widen", [v] => do
    let v := (← nat v).toUInt16
    if h : v ≠ 0 then
      let m : M (U64 × Usize) := do
        let a ← commonware_utils.NonZero_U16.Widen_U64.widen ⟨v, h⟩
        let b ← commonware_utils.NonZero_U16.Widen_Usize.widen ⟨v, h⟩
        pure (a, b)
      pure (render m fun (a, b) => ["ok", toString a, toString b.val])
    else .error "widen of zero"
  | "read_options_default", [] =>
    pure (render commonware_runtime.ReadOptions.Default.default fun r => ["ok", toString r._0])
  | "runtime_error", [k, a, b, c, x, y, z] => do
    let e :=
      runtimeErrorOf (← nat k) (← text a) (← text b) (← text c) (← nat x) (← nat y) (← nat z)
    let m := do
      let c ← commonware_runtime.Error.Clone.clone e
      let j ← commonware_storage.journal.Error.From_commonware_runtime_Error.«from» e
      pure (c, j)
    pure (render m fun (c, j) => ["ok"] ++ runtimeErr c ++ ranges c ++ [";"] ++ journalErr j)
  | "clones", [x, y] => do
    let x := layoutOf (← nat x)
    let y : commonware_runtime.BlobVersion := ⟨(← nat y).toUInt16⟩
    let m := do
      let l ← commonware_runtime.BlobLayout.Clone.clone x
      let v ← commonware_runtime.BlobVersion.Clone.clone y
      pure (l, v)
    pure (render m fun (l, v) => ["ok", toString (layoutIndex l), toString v._0])
  | "validate_physical_page", [b] => do
    let b ← bytes b
    let m := do
      let page ← commonware_runtime.iobuf.buf.IoBufMut.From_RefSlice.«from» b
      match ← validate_physical_page page with
      | .Ok (buf, a) => pure (["ok", hexOf (← ioBufBytes buf)] ++ (active (some a)).drop 1)
      | .Err e => pure ("err" :: runtimeErr e)
    pure (renderMem m id)
  | "tip", args => tipScript args
  | _, _ => .error s!"unknown case {name} with {args.length} arguments"

end Commonware.Differential.Pure


/-! ## Durability barrier scripts

Each completion of a script is a sync ticket of the runtime model, awaited through `awaitUnit`.
The model is driven along the one run that the Rust side takes. A script runs outside any task,
so a single poll of a resolved oneshot is ready and nothing dies:

```text
 effect             oracle answers
 draw               0: the scheduling draw of a polled wait or lock, not pending
 yield, sleep       0: not a crash, the task goes on
 issue, poll, wait  the background completes the resolved tickets in order: position among
                    the pending requests + 1, then the fate (0 completes, 1 fails with an
                    injected error), then 0 stops
```

The answers are collected effect by effect, then each step runs once through `M.run` on their
concatenation, so the replayed run is a run of the model itself.
-/

namespace Commonware.Differential.Pure

open Commonware commonware_storage.journal.durability

/-- Replay state of one script. `tickets` maps a completion id to its ticket. `ready` holds
the tickets the script resolved that have not completed in the world yet. -/
structure Script where
  w : World
  barrier : Barrier
  blob : Commonware.Runtime.Blob
  tickets : Array Nat
  ready : List (Nat × Bool)

/-- Tape answers that complete the ready tickets, in order, at the next background draw. -/
def readyAnswers (pending : List Nat) : List (Nat × Bool) → List Nat
  | [] => []
  | (t, ok) :: rest =>
    match pending.idxOf? t with
    | some i => [i + 1, if ok then 0 else 1] ++ readyAnswers (pending.erase t) rest
    | none => readyAnswers pending rest

/-- The oracle answers of one run of `p` from `w`, effect by effect, as in the table above. -/
def tapeOf {α : Type} : Prog α → World → List (Nat × Bool) → List Nat
  | .op e k, w, ready =>
    let answers := match e with
      | .draw | .yield | .task _ => []
      | _ => readyAnswers (w.pending.map fun p : Commonware.Pending => p.ticket) ready
    match ({ w with tape := fun i => answers.getD i 0, pos := 0 } : World).exec e with
    | .next r w' =>
      let live := w'.pending.map fun p : Commonware.Pending => p.ticket
      (List.range w'.pos).map (answers.getD · 0) ++
        tapeOf (k r) w' (ready.filter fun (t, _) => live.contains t)
    | _ => []
  | .mark _ p, w, ready => tapeOf p w ready
  | _, _, _ => []

/-- Run one step of the script on the world along the run of the Rust side. -/
def Script.step {α : Type} (sc : Script) (m : M α) : Except String (α × Script) :=
  let answers := tapeOf (m.tree fuel) sc.w sc.ready
  let w := { sc.w with tape := fun i => answers.getD i 0, pos := 0 }
  match m.run fuel w with
  | .ok a w' =>
    let live := w'.pending.map (·.ticket)
    .ok (a, { sc with w := w', ready := sc.ready.filter fun (t, _) => live.contains t })
  | .panic => .error "panic"
  | .ub => .error "ub"
  | .crash _ => .error "crash"
  | .div => .error "div"

/-- The completion that a sync ticket stands for, with the error type the extracted code uses. -/
def completion (t : Nat) : futures_util.future.future.shared.Shared
    (Future (core.result.Result Unit commonware_runtime.Error)) :=
  ⟨do
    match ← Commonware.Runtime.awaitUnit t with
    | .Ok () => pure (.Ok ())
    | .Err _ => pure (.Err .Closed)⟩

/-- A world with one open blob to issue syncs on. -/
def scriptWorld : Except String (World × Commonware.Runtime.Blob) :=
  match (Commonware.Runtime.Storage.open ⟨⟩ "p" #[0]).run fuel (World.init []) with
  | .ok (.Ok (b, _)) w => .ok (w, b)
  | _ => .error "could not open the script blob"

/-- Replay one operation of a script and return its tokens as the model produces them. -/
def scriptOp (sc : Script) : List String → Except String (List String × Script)
  | ["rec", b, id] => do
    let (t, sc) ← sc.step (Commonware.Runtime.Blob.startSyncTicket sc.blob)
    let sc := { sc with tickets := sc.tickets.push t }
    if (← nat id) ≠ sc.tickets.size - 1 then .error "completion ids out of order"
    let ((_, br), sc) ← sc.step (Barrier.record sc.barrier (← nat b).toUInt64 (completion t))
    pure (["rec", b, id], { sc with barrier := br })
  | ["res", id, r] => do
    match sc.tickets[← nat id]? with
    | some t => pure (["res", id, r], { sc with ready := sc.ready ++ [(t, r == "ok")] })
    | none => .error s!"unknown completion {id}"
  | ["bnd", _] => do
    let ((v, br), sc) ← sc.step (Barrier.boundary' sc.barrier)
    pure (["bnd", toString v], { sc with barrier := br })
  | ["mark", b] => do
    let ((_, br), sc) ← sc.step (Barrier.mark_durable sc.barrier (← nat b).toUInt64)
    pure (["mark", b], { sc with barrier := br })
  | ["set", _] => do
    let (v, sc) ← sc.step (Barrier.settled sc.barrier)
    pure (["set", toString v], sc)
  | op => .error s!"unknown script operation {" ".intercalate op}"

/-- Replay a whole script line and return the line the model produces. -/
def scriptLine (toks : List String) : Except String (List String) := do
  match toks.splitOn ";" with
  | ["barrier", b0] :: ops => do
    let (w, blob) ← scriptWorld
    let br ← match (Barrier.new (← nat b0).toUInt64).run fuel w with
      | .ok br _ => pure br
      | _ => .error "Barrier.new failed"
    let mut sc : Script := ⟨w, br, blob, #[], []⟩
    let mut out := ["barrier", b0]
    for op in ops do
      let (t, sc') ← scriptOp sc op
      sc := sc'
      out := out ++ [";"] ++ t
    pure out
  | _ => .error "bad script"

end Commonware.Differential.Pure

