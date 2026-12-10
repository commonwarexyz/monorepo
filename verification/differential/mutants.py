#!/usr/bin/env python3
"""Mutation check of the differential harnesses.

Each mutant is one mechanical edit of one definition of the Lean that a harness runs: the
generated code for the harnesses of extracted functions, the hand models for the trace replay,
the std collections and the runtime Handle. The edited module and every module between it and the harness's
main module are joined into one Lean file, which runs on the inputs that run.sh wrote. A
mutant is caught when that run finishes the harness's report and the report counts a case,
sequence or check whose two sides differ (REPORTS). A run that fails otherwise (an error, an
exception, a main the edit cut off) is broken: it saw no difference, and it fails the check as a
pass does. Before its mutants, each joined file runs unedited and must pass, so a catch is the
edit's doing.

  mutants.py [-j jobs] [--no-cache] <work dir> [harness or definition...]
  mutants.py [-j jobs] <work dir> --broken
  mutants.py --check

--broken runs, per harness, a joined file whose edited module ends in #exit, which cuts off the
harness's main, and fails unless each run is classified broken.

A name selects the mutants of that harness, or the mutants of the definition it names (the
third field of a row of MUTANTS). --check runs no Lean: it fails when the text of a mutant is
missing from its definition or occurs in it more than once (replace_once), when
Differential/Clauses.lean names a mutant that no row of MUTANTS is, when the classification of a
run goes wrong on an output of each kind, or when the key of the verdict cache misses an edit of
something a verdict depends on (key_selftest).

The work dir holds cases/ (commonware-differential pure), forward.txt, traces/, std.txt,
handle.txt, join.txt and async.txt.

A run's verdict depends only on its joined file, the oleans the file imports, its inputs, the
Lean toolchain and the code of this script outside MUTANTS and CHECK_ONLY (judge_code). key_of
hashes these, naming each imported olean by the text of its module and of every module of the
tree below it. That text stands for the olean only while lake would build nothing for it, so a
check whose imported modules fail "lake build --no-build" reads and writes no cache. An edit of
the code outside MUTANTS and CHECK_ONLY judges every run again. The cache keeps the verdicts
that pass (an unedited file passes, a mutant is caught), one file per key in MUTANTS_CACHE
(default ~/.cache/commonware-differential/mutants). A run whose key holds the verdict it needs
does not run, and its line ends in "cached <key prefix>". A failing verdict is judged again at
every check. A missing or unwritable cache only costs time. --no-cache (or MUTANTS_NO_CACHE=1)
judges every run and fails when a verdict differs from the one the cache holds for its key.

The runs to judge start largest joined file first, jobs at a time (default MUTANTS_JOBS, else
3). A run starts once the memory available covers what it grows to (grows_to), what the runs in
flight may still take, and 2 GB more. Each verdict is printed and kept as soon as it is known,
so a stopped check loses only the runs in flight and the next check goes on from there. Prints
one line per run and the score per harness. Exits 1 when a mutant survives, does not compile or
is broken, when an unedited joined file fails, when the check is stopped, or when a verdict
disagrees with the cache.
"""

import ast
import hashlib
import json
import os
import platform
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
LEAN = HERE.parent / "lean"

# Harness: its main module and the inputs of one run, given the work dir and the mutant.
HARNESSES = {
    "pure": ("Commonware.Differential.PureMain", lambda w, m: [w / "cases" / f"{f}.txt" for f in m[5]]),
    "barrier": ("Commonware.Differential.PureMain", lambda w, m: [w / "cases" / "barrier.txt"]),
    "forward": ("Commonware.Differential.Forward", lambda w, m: [w / "forward.txt"]),
    "trace": ("Commonware.Differential.Main",
              lambda w, m: [w / "traces" / "main", w / "traces" / "edges", HERE / "regressions"]),
    "std": ("Commonware.Differential.StdCollMain", lambda w, m: [w / "std.txt"]),
    "handle": ("Commonware.Differential.HandleCollMain", lambda w, m: [w / "handle.txt"]),
    "join": ("Commonware.Differential.JoinCollMain", lambda w, m: [w / "join.txt"]),
    "async": ("Commonware.Differential.PureMain", lambda w, m: ["async", w / "async.txt"]),
    # The buffer programs alone: their main module imports no proof, so a mutant of the
    # generated buffer code that a buffer law unfolds still builds.
    "iob": ("Commonware.Differential.IoBufMain", lambda w, m: [w / "cases" / "iob.txt"]),
}

RT = "Commonware/Extracted/commonware_runtime/Funs.lean"
RT_TYPES = "Commonware/Extracted/commonware_runtime/Types.lean"
CODEC = "Commonware/Extracted/commonware_codec/Funs.lean"
BLOB = "Commonware/Runtime/CompleteBlob.lean"
FILEOPS = "Commonware/Runtime/FileOps.lean"
CHECK = "Commonware/Differential/Check.lean"
COLL = "Commonware/Std/Collections.lean"
DEQUE = "Commonware/Std/Deque.lean"
ITER = "Commonware/Std/Iter.lean"
NUM = "Commonware/Std/CoreNum.lean"
FMT = "Commonware/Std/Format.lean"
SLICE = "Commonware/Std/SliceIndex.lean"
PINNED = "Commonware/Std/IterPinned.lean"
FORMATTER = "Commonware/Std/Formatter.lean"
ADAPTERS = "Commonware/Std/Adapters.lean"
BYTES = "Commonware/Std/Bytes.lean"
BYTESREP = "Commonware/Std/BytesRep.lean"
BYTESRAW = "Commonware/Std/BytesRaw.lean"
BYTESMUT = "Commonware/Std/BytesMutRaw.lean"
HEX = "Commonware/Std/Hex.lean"
SETS = "Commonware/Std/Sets.lean"
COREARRAY = "Commonware/Std/CoreArray.lean"
WRITEBACK = "Commonware/Std/WriteBack.lean"
COREINST = "Commonware/Std/CoreInst.lean"
ARC = "Commonware/Std/Arc.lean"
SYNC = "Commonware/Std/Sync.lean"
HTOPS = "Commonware/Std/HashTableOps.lean"
ALLOC = "Commonware/Std/Alloc.lean"
HTABLE = "Commonware/Std/HashTable.lean"
VECCLONE = "Commonware/Std/VecClone.lean"
ASYNCDEPS = "Commonware/Std/AsyncDeps.lean"
COREDATA = "Commonware/Std/CoreData.lean"
COREOPS = "Commonware/Std/CoreOps.lean"
CORETRAITS = "Commonware/Std/CoreTraits.lean"
FUTURES = "Commonware/Std/Futures.lean"
TRYJOINALL = "Commonware/Std/TryJoinAll.lean"
HANDLE = "Commonware/Std/Handle.lean"
RTITEMS = "Commonware/Std/RuntimeItems.lean"
ST = "Commonware/Extracted/commonware_storage/Funs.lean"
SUP = "Commonware/Runtime/Supervisor.lean"
UTIL = "Commonware/Extracted/commonware_utils/Funs.lean"
TJA = "commonware_utils.futures.try_join_all."
PAGED = "commonware_runtime.utils.buffer.paged."
FIXED = "commonware_storage.journal.contiguous."
BARRIER = "commonware_storage.journal.durability.Barrier."
META = "commonware_storage.metadata.storage.Inner."
PUB = "commonware_storage.metadata.storage.Metadata."
JOURNAL = "commonware_storage.journal.contiguous.fixed.Journal."
# Errors of a call that completed.
META_ERR = "(core.result.Result.Err (commonware_storage.metadata.Error.Runtime commonware_runtime.Error.Closed))"
JOURNAL_ERR = "(core.result.Result.Err (commonware_storage.journal.Error.InvalidBlobSize 0 0))"
MAP = "(alloc.collections.btree.map.BTreeMap K V alloc.alloc.Global)"
RES = "(Future (core.result.Result Unit commonware_runtime.Error))"

# (harness, file, definition, old text, new text, inputs of a pure mutant, what it breaks)
MUTANTS = [
    ("iob", RT, "commonware_runtime.iobuf.buf.IoBuf.split_to", "      pure (ret, self)",
     "      pure (self, ret)", ["iob"], "split_to returns the two halves swapped"),
    ("iob", RT, "commonware_runtime.iobuf.owner.Owner.drop_unless_unique",
     "fetch_sub r2 (1 : Usize) t16", "fetch_sub r2 (0 : Usize) t16", ["iob"],
     "a release of a shared buffer leaves the count as it was"),
    # The clauses of Buf.Spec (the rows of Differential/Clauses.lean that the buffer programs
    # drive), each broken in the function it states.
    ("iob", RT, "commonware_runtime.iobuf.buf.IoBuf.copy_from_slice",
     "let t3 : (Array U8) := data", "let t3 : (Array U8) := data.pop", ["iob"],
     "copy_from_slice drops the last byte"),
    ("iob", RT, "commonware_runtime.iobuf.buf.IoBuf.len'", "let ret : Usize := self.len",
     "let ret : Usize := ⟨self.len.val + 1⟩", ["iob"], "len reports one byte more"),
    ("iob", RT, "commonware_runtime.iobuf.buf.IoBuf.slice",
     "Commonware.Raw.add t16 t17.val.toNat", "Commonware.Raw.add t16 (t17.val.toNat + 1)",
     ["iob"], "a slice starts one byte later"),
    ("iob", RT, "commonware_runtime.iobuf.bufs.IoBufs.Default.default",
     "(commonware_runtime.iobuf.bufs.IoBufsInner.Single t2)",
     "(commonware_runtime.iobuf.bufs.IoBufsInner.Single { t2 with len := (1 : Usize) })",
     ["iob"], "Default of IoBufs claims a byte"),
    ("iob", RT,
     "commonware_runtime.iobuf.bufs.IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from»",
     "let t3 : commonware_runtime.iobuf.buf.IoBuf := buf",
     "let t3 : commonware_runtime.iobuf.buf.IoBuf := { buf with len := (0 : Usize) }", ["iob"],
     "From<IoBuf> for IoBufs keeps none of the bytes of the buffer"),
    ("iob", RT, "commonware_runtime.iobuf.bufs.IoBufs.append", "  if t4 then", "  if true then",
     ["iob"], "append drops every buffer it is given"),
    ("iob", RT, "commonware_runtime.iobuf.bufs.IoBufs.len", "  pure ret", "  pure ⟨ret.val + 1⟩",
     ["iob"], "IoBufs::len reports one byte more"),
    ("iob", RT_TYPES, "instance commonware_runtime.iobuf.bufs.IoBufsInner.instDestruct",
     "| .Single a0 => do core.mem.drop_glue a0", "| .Single a0 => do pure ()", ["iob"],
     "the drop of a list of one buffer keeps the buffer"),
    ("pure", RT, PAGED + "page_size", "if t3 then", "if true then", ["page_size"],
     "power of two check dropped"),
    ("pure", RT, PAGED + "page_size", ":= do\n", ":= do\n  let _ ← M.draw\n",
     ["page_size"], "draws an oracle answer"),
    ("pure", RT, PAGED + "physical_page", "(Option U64) ← core.num.U64.checked_mul t18 t19",
     "(Option U64) := some (t18 * t19)", ["physical_page"], "overflow check dropped"),
    ("pure", RT, PAGED + "physical_page",
     "let t8 : commonware_runtime.Error := commonware_runtime.Error.OffsetOverflow",
     "let t8 : commonware_runtime.Error := commonware_runtime.Error.InvalidChecksum",
     ["physical_page"], "error variant"),
    ("pure", RT, PAGED + "Checksum.authoritative", "(U16.ge t3 t4)", "(U16.gt t3 t4)",
     ["authoritative"], "tie goes to the other slot"),
    ("pure", RT, PAGED + "Checksum.validate_slot", "if t17 then", "if !t17 then",
     ["validate_slot", "validate_page"], "branch swapped"),
    ("pure", RT, PAGED + "Checksum.validate_page", "U64.sub t141 (12 : U64)",
     "U64.sub t141 (11 : U64)", ["validate_page"], "record size off by one"),
    ("pure", RT, PAGED + "view.Cursor.copy_into", "core.cmp.Ord.min (Self := Usize)) t57 t59",
     "core.cmp.Ord.max (Self := Usize)) t57 t59", ["cursor_copy_into"], "min made max"),
    ("pure", RT, PAGED + "view.View.copy_tail_overlap",
     "Commonware.Raw.UninitSlice.index t23 t24.start.val.toNat t23.len",
     "Commonware.Raw.UninitSlice.index t23 0 t23.len", ["copy_tail_overlap"],
     "tail written over the prefix"),
    ("pure", ST, FIXED + "position_to_blob", "(t4 == (0 : U64))", "(t4 == (1 : U64))",
     ["position_to_blob"], "guard on the wrong value"),
    ("pure", ST, FIXED + "blob_first_position", "(Option U64) ← core.num.U64.checked_mul t4 t5",
     "(Option U64) := some (t4 * t5)", ["blob_first_position", "first_in_blob"],
     "overflow check dropped"),
    ("pure", ST, FIXED + "fixed.Inner.items_to_bytes", "Error.OffsetOverflow",
     "Error.SizeOverflow", ["items_to_bytes_u16", "items_to_bytes_u32"], "error variant"),
    ("pure", ST, FIXED + "fixed.Inner.recover_pruning_boundary", "if t39 then", "if !t39 then",
     ["recover_pruning_boundary"], "branch swapped"),
    ("pure", ST, FIXED + "fixed.Inner.recover_pruning_boundary",
     "(commonware_storage.journal.Error.Corruption t189)",
     "(commonware_storage.journal.Error.InvalidConfiguration t189)",
     ["recover_pruning_boundary"], "error variant"),
    ("pure", ST, FIXED + "fixed.first_in_blob", "core.cmp.Ord.max (Self := U64)) t15 t16",
     "core.cmp.Ord.min (Self := U64)) t15 t16", ["first_in_blob"], "max made min"),
    ("pure", RT, PAGED + "writer.too_big_for_buffer", "(Usize.ge t18 t19)", "(Usize.gt t18 t19)",
     ["too_big_for_buffer"], "bound off by one"),
    ("pure", RT, PAGED + "writer.adjusted_capacity", "Usize.mul t9 (2 : Usize)",
     "Usize.mul t9 (1 : Usize)", ["adjusted_capacity"], "floor of one page"),
    ("pure", CODEC, "commonware_codec.varint.Decoder.feed", "(U8.and t33 (127 : U8))",
     "(U8.and t33 (255 : U8))", ["usize_read"], "continuation bit kept in the value"),
    ("pure", CODEC, "commonware_codec.types.primitives.Usize.Read.read_cfg",
     "(commonware_codec.error.Error.InvalidLength t31)",
     "(commonware_codec.error.Error.ExtraData t31)", ["usize_read"], "error variant"),
    ("pure", CODEC, "commonware_codec.config.RangeCfg.contains",
     "core.cmp.PartialOrd.gt (Self := T) (Rhs := T) t30 t31",
     "core.cmp.PartialOrd.ge (Self := T) (Rhs := T) t30 t31", ["usize_read"],
     "inclusive range end off by one"),
    ("pure", CODEC, "commonware_codec.buf.Buf.take_owned.default",
     "Buf.copy_to_bytes (Self := Self) self t5", "Buf.copy_to_bytes (Self := Self) self (0 : Usize)",
     ["bytes_read"], "take_owned takes no bytes"),
    ("pure", CODEC, "commonware_codec.codec.Read.read_array.default",
     "(core.array.try_from_vec N t5)", "(core.array.try_from_vec (0 : Usize) t5)",
     ["vec_u64_read_array"], "the array conversion checks the wrong length"),
    ("pure", RT, PAGED + "tip.Buffer.append", "(Usize.le t14 t16)", "(Usize.lt t14 t16)", ["tip"],
     "a write that fills the tail exactly grows it"),
    ("pure", RT, PAGED + "tip.Buffer.allocate_growth", "core.cmp.Ord.max (Self := Usize)) t37 t38",
     "core.cmp.Ord.min (Self := Usize)) t37 t38", ["tip"], "growth below what the write needs"),
    ("pure", RT, PAGED + "tip.Buffer.try_append", "(Usize.gt t16 t17)", "(Usize.ge t16 t17)",
     ["tip"], "flush threshold off by one"),
    # The main path: the cleanup of an unwinding restores the prefix too, but no case panics.
    ("pure", RT, PAGED + "tip.Buffer.retire_tail",
     "Buffer := { self with «prefix» := t20 }\n    let ret : Unit := ()",
     "Buffer := self\n    let ret : Unit := ()", ["tip"], "retired tail lost from the prefix"),
    ("pure", RT, PAGED + "validate_physical_page", "Error := commonware_runtime.Error.InvalidChecksum",
     "Error := commonware_runtime.Error.OffsetOverflow", ["validate_physical_page"], "error variant"),
    ("pure", RT, "commonware_runtime.Error.Clone.clone",
     "Error := commonware_runtime.Error.Timeout", "Error := commonware_runtime.Error.Aborted",
     ["runtime_error"], "clone of one variant gives another"),
    ("pure", ST, "commonware_storage.journal.Error.From_commonware_runtime_Error.«from»",
     "(commonware_storage.journal.Error.Runtime t2)", "commonware_storage.journal.Error.OffsetOverflow",
     ["runtime_error"], "conversion to another variant"),
    ("pure", UTIL, "commonware_utils.sequence.vec_u64.VecU64.From_U64.«from»",
     "(commonware_utils.sequence.vec_u64.VecU64.mk t2)",
     "(commonware_utils.sequence.vec_u64.VecU64.mk (t2 + 1))", ["vec_u64_from"], "value changed"),
    ("pure", RT, "commonware_runtime.ReadOptions.Default.default",
     "(commonware_runtime.ReadOptions.mk t1)", "(commonware_runtime.ReadOptions.mk (t1 + 1))",
     ["read_options_default"], "an option set by default"),
    ("barrier", ST, BARRIER + "mark_durable", "(U64.le t13 t14)", "(U64.lt t13 t14)", [],
     "bound off by one"),
    ("barrier", ST, BARRIER + "mark_durable", "if t6 then", "if !t6 then", [], "branch swapped"),
    ("barrier", ST, BARRIER + "record", ":= (some t7)", ":= none", [],
     "completion dropped"),
    ("forward", RT, PAGED + "read.ReplayBuf.Buf.try_copy_to_slice", "(Usize.gt t5 t7)",
     "(Usize.ge t5 t7)", [], "bound off by one"),
    ("forward", RT, PAGED + "read.ReplayBuf.Buf.try_copy_to_slice", "if t16 then",
     "if !t16 then", [], "branch swapped"),
    ("forward", RT, PAGED + "read.ReplayBuf.page_len", "Usize.add t6 (1 : Usize)",
     "Usize.add t6 (2 : Usize)", [], "page count off by one"),
    ("forward", RT, PAGED + "read.ReplayBuf.push", "let skip : Usize := self.offset_in_page",
     "let skip : Usize := (0 : Usize)", [], "the offset into the first buffer counted"),
    ("forward", RT, PAGED + "read.ReplayBuf.clear",
     "{ self with offset_in_page := (0 : Usize) }", "self", [], "offset kept by a clear"),
    ("async", ST, FIXED + "checkpoint.Checkpoint.lower_watermark.closure_0", "(U64.gt t3 t4)", "(U64.ge t3 t4)", [],
     "a watermark lowered to its own value"),
    ("async", ST, FIXED + "checkpoint.Checkpoint.start_watermark_sync.closure_0", "(U64.ge t14 t15)", "(U64.gt t14 t15)", [],
     "a watermark sync at the current watermark writes again"),
    ("async", ST, FIXED + "checkpoint.Checkpoint.persist.closure_0", "  if t8 then", "  if !t8 then", [],
     "a mid-blob boundary taken for a blob-aligned one"),
    ("async", ST, FIXED + "checkpoint.Checkpoint.finish_clear.closure_0", "let t10 : U64 := (2 : U64)",
     "let t10 : U64 := (3 : U64)", [], "the watermark removed where the clear target is"),
    ("async", ST, META + "clear", "Inner E K V) := { self with map := t9 }", "Inner E K V) := self",
     [], "entries kept by a clear"),
    ("async", ST, META + "remove", "{ self with state := { self.state with key_order_changed := t9 } }",
     "self", [], "a removal not marked as a change of the key order"),
    ("async", ST, META + "get_mut", "{ e3 with modified := t32 }", "e3", [],
     "a value changed through get_mut not marked modified"),
    ("async", ST, META + "destroy.closure_0", "commonware_runtime.Storage.remove (Self := E) t54 t55 t59",
     "commonware_runtime.Storage.remove (Self := E) t54 t55 none", [],
     "the whole partition removed for one copy"),
    ("async", SUP, "Storage.child", "if n = 0 then M.panic else pure s",
     "if n = 0 then pure s else pure s", [], "a root context accepts the reserved prefix"),
    ("async", SUP, "labelOk", "c.isAlpha && cs.all", "(c.isAlpha || c == '_') && cs.all", [],
     "a label that starts with _ accepted"),
    ("async", ST, META + "init.closure_0", "(U64.gt t203 t204)", "(U64.ge t203 t204)", [],
     "version tie goes to the right copy"),
    ("async", ST, META + "init.closure_0", f"let t205 : {MAP} := right_map",
     f"let t205 : {MAP} := left_map", [], "entries of the older copy kept"),
    ("async", ST, META + "init.closure_0", "let cursor : Usize := (1 : Usize)",
     "let cursor : Usize := (0 : Usize)", [], "cursor left on the older copy"),
    ("async", ST, META + "init.closure_0", "let t133 : Bool := true", "let t133 : Bool := false",
     [], "two invalid copies accepted"),
    ("async", ST, META + "init.closure_0", "(Option U64) ← core.num.U64.checked_add t209 (1 : U64)",
     "(Option U64) := some (t209 + 1)", [], "version overflow check dropped"),
    ("async", ST, META + "load.closure_0", "let t211 : Bool := (t212 != t213)",
     "let t211 : Bool := false", [], "checksum check dropped"),
    ("async", ST, META + "normalize.closure_0",
     f"let t41 : {RES} ← commonware_runtime.Blob.sync (Self := (commonware_runtime.Storage.Blob E)) t42",
     f"let t41 : {RES} := pure (core.result.Result.Ok ())", [], "reset of an invalid copy not synced"),
    ("async", ST, META + "write_next_version.closure_0",
     "let c67 ← commonware_runtime.WriteOptions.SYNC",
     "let c67 ← commonware_runtime.WriteOptions.DONT_CACHE", [], "rewrite without SYNC"),
    ("async", ST, META + "write_next_version.closure_0",
     "let c30 ← commonware_runtime.WriteOptions.SYNC",
     "let c30 ← commonware_runtime.WriteOptions.DONT_CACHE", [], "overwrite without SYNC"),
    ("async", ST, "commonware_storage.journal.contiguous.checkpoint.Checkpoint.«open».closure_0",
     "#[192, 9, 45, 109,", "#[192, 9, 95, 109,", [], "partition name"),
    ("async", RT, PAGED + "writer.Writer_Append.read_last_valid_page.closure_0",
     "let t68 : Bool := (t69 != t70)", "let t68 : Bool := (t69 == t70)", [],
     "a full last page taken for a partial one"),
    ("async", RT, PAGED + "writer.Writer_Append.read_last_valid_page.closure_0",
     "let invalid_data_found : Bool := (t18 != (0 : U64))",
     "let invalid_data_found : Bool := (t18 == (0 : U64))", [],
     "a torn physical page at the end of the blob kept"),
    ("async", RT, PAGED + "writer.Writer_Recovering.«open».closure_0", "if x3.2.2 then",
     "if !x3.2.2 then", [], "the checksum slot of a torn write not zeroed"),
    ("async", RT, PAGED + "writer.Writer_Recovering.truncate.closure_0",
     "let t6 : Bool := (U64.lt t7 t8)", "let t6 : Bool := (U64.le t7 t8)", [],
     "a truncate to the current size shrinks"),
    ("async", RT, PAGED + "writer.Writer_Recovering.shrink.closure_0",
     "let t119 : Bool := (t120 != t121)", "let t119 : Bool := (t120 == t121)", [],
     "a shrink resizes where the physical size stays"),
    ("async", RT, PAGED + "writer.Writer.partial_page_dirty",
     "let t4 : Bool := (t5 != (0 : Usize))", "let t4 : Bool := (t5 == (0 : Usize))", [],
     "a clean partial page written again"),
    ("async", RT, PAGED + "writer.Writer.needs_sync", "if t2 then", "if !t2 then", [],
     "needs_sync negated"),
    ("async", RT, PAGED + "view.View.checked_end", "let t20 : Bool := (U64.gt t21 t22)",
     "let t20 : Bool := (U64.ge t21 t22)", [], "a read that ends at the size refused"),
    ("async", ST, META + "upsert", "let v2 ← t24 value_9_", "let v2 ← t24 x1", [],
     "the value an upsert made for a stored key lost"),
    ("async", ST, META + "upsert", "let (t10, t28) ← Commonware.Std.Callable.call t11 value_9_",
     "let (t10, t28) ← Commonware.Std.Callable.call t11 (← core.default.Default.default (Self := V))",
     [],
     "an upsert of a stored key starts from the default"),
    ("async", ST, FIXED + "fixed.Inner.recover_by_walking_lengths",
     "let t68 : Bool := (t69 == t70)", "let t68 : Bool := (t69 != t70)", [],
     "a short blob other than the newest taken for the end of the journal"),
    ("async", ST, FIXED + "fixed.Inner.recover_bounds", "let t23 : Bool := (U64.gt t24 t25)",
     "let t23 : Bool := (U64.ge t24 t25)", [], "a watermark at the recovered size taken for corruption"),
    ("async", ST, FIXED + "blobs.Writable.recover.closure_0", "let t86 : Bool := (t87 == t88)",
     "let t86 : Bool := (t87 != t88)", [], "the tail blob sealed and an older blob kept as the tail"),
    ("async", ST, "commonware_storage.metadata.Error.From_commonware_runtime_Error.«from»",
     "(commonware_storage.metadata.Error.Runtime t2)",
     "(commonware_storage.metadata.Error.Corruption \"\")", [],
     "a failed request of the store reported as corruption"),
    ("async", ST, META + "retain'lend", "{ self with map := t21 }", "self", [],
     "retain keeps every entry"),
    ("async", RT, PAGED + "writer.Writer.try_append", "{ self with buffer := t5 }", "self", [],
     "try_append loses the bytes it accepted"),
    ("async", RT, PAGED + "writer.Writer.wait_for_sync.closure_0",
     "let result : (core.result.Result Unit commonware_runtime.Error) := t32",
     "let result : (core.result.Result Unit commonware_runtime.Error) := "
     "core.result.Result.Err commonware_runtime.Error.Closed", [],
     "wait_for_sync fails after the sync completed"),
    ("async", RT, PAGED + "writer.Writer.read_into.closure_0", "let offset_5_ : U64 := offset_30_",
     "let offset_5_ : U64 := offset_30_ + 1", [], "read_into reads one byte later"),
    ("async", RT, PAGED + "writer.Writer.recoverable_prefix_len_at_most.closure_0",
     "(core.result.Result.Ok t199)", "(core.result.Result.Ok (t199 + 1))", [],
     "the scan reports one byte more"),
    ("async", ST, FIXED + "fixed.Inner.append.closure_0", "let t85 : U64 := position",
     "let t85 : U64 := position + 1", [], "append reports the next position"),
    ("async", ST, FIXED + "fixed.Inner.prune.closure_0", "let new_boundary : U64 := x2.2",
     "let new_boundary : U64 := x2.1", [], "prune reports the blob index as its boundary"),
    ("async", ST, FIXED + "fixed.Inner.init_at_size.closure_0", "let t82 : U64 := size_5_",
     "let t82 : U64 := size_5_ + 1", [], "init_at_size clears to the size after the one asked"),
    ("async", ST, FIXED + "fixed.Inner.snapshot.closure_0",
     "let t36 : (core.ops.range.Range U64) := self_3_.bounds",
     "let t36 : (core.ops.range.Range U64) := { self_3_.bounds with start := self_3_.bounds.«end» }",
     [], "a snapshot starts at the end of the journal"),
    ("async", RT, PAGED + "writer.Writer_Append.try_snapshot",
     "let ret : (Option (commonware_runtime.utils.buffer.paged.sealed.Sealed B)) := (some t6)",
     "let ret : (Option (commonware_runtime.utils.buffer.paged.sealed.Sealed B)) := none", [],
     "try_snapshot returns no handle"),
    ("async", RT, PAGED + "writer.Writer_Append.sealed_handle",
     "    if t32 then",
     "    if !t32 then",
     [], "a sealed handle keeps no partial page where the tip holds one"),
    ("async", RT, PAGED + "writer.Writer_Append.seal.closure_0",
     "(Phase := commonware_runtime.utils.buffer.paged.writer.Append) self_3_ true false",
     "(Phase := commonware_runtime.utils.buffer.paged.writer.Append) self_3_ false false", [],
     "seal leaves the partial page unwritten"),
    ("async", RT, PAGED + "sealed.Sealed.size", "let ret : U64 := t2.size",
     "let ret : U64 := t2.size + 1", [], "a sealed handle reports one byte more"),
    ("async", RT, PAGED + "sealed.Sealed.partial_offset", "let ret : U64 := t12",
     "let ret : U64 := t12 + 1", [], "the partial page of a sealed handle starts one byte later"),
    ("async", RT, PAGED + "sealed.Sealed.read_into.closure_0", "let t12 : U64 := offset_5_",
     "let t12 : U64 := offset_5_ + 1", [], "Sealed::read_into reads one byte later"),
    ("async", RT, PAGED + "sealed.Sealed.try_read_sync_into", "let t8 : U64 := offset",
     "let t8 : U64 := offset + 1", [], "Sealed::try_read_sync_into reads one byte later"),
    ("async", RT, PAGED + "sealed.Sealed.read_at.closure_0", "let t11 : U64 := offset_4_",
     "let t11 : U64 := offset_4_ + 1", [], "Sealed::read_at reads one byte later"),
    ("async", RT, PAGED + "view.View.checked_end", "let t18 : Bool := (t19 != (0 : Usize))",
     "let t18 : Bool := false", [], "checked_end accepts a range past the view"),
    ("async", RT, PAGED + "view.View.checked_end", "    else\n      bb16 «end»",
     "    else\n      bb20 (core.result.Result.Err commonware_runtime.Error.BlobInsufficientLength)",
     [], "checked_end refuses a read of no byte"),
    ("async", RT, PAGED + "writer.Writer.read_at.closure_0", "let t11 : U64 := offset_4_",
     "let t11 : U64 := offset_4_ + 1", [], "Writer::read_at reads one byte later"),
    # Clauses that no row above violates (the mutant column of Differential/Clauses.lean).
    ("async", ST, META + "normalize.closure_0",
     f"let t15 : {RES} ← commonware_runtime.Blob.resize (Self := (commonware_runtime.Storage.Blob E)) t16 (0 : U64)",
     f"let t15 : {RES} := pure (core.result.Result.Ok ())", [],
     "an open keeps the bytes of an invalid copy"),
    ("async", RT, PAGED + "writer.Writer_Append.seal.closure_0", "(core.result.Result.Ok t75)",
     "(core.result.Result.Err commonware_runtime.Error.Closed)", [],
     "a seal that completed reported as an error"),
    ("async", RT, PAGED + "writer.Writer.sync.closure_0", "(core.result.Result.Ok t61)",
     "(core.result.Result.Err commonware_runtime.Error.Closed)", [],
     "a paged sync that completed reported as an error"),
    ("async", RT, PAGED + "writer.Writer_Recovering.«open».closure_0",
     "(core.result.Result.Ok t441)", "(core.result.Result.Err commonware_runtime.Error.Closed)",
     [], "an open that completed reported as an error"),
    ("async", RT, PAGED + "writer.Writer.recoverable_prefix_len.closure_0",
     "let ret : (core.result.Result U64 commonware_runtime.Error) := result",
     "let ret : (core.result.Result U64 commonware_runtime.Error) := "
     "(core.result.Result.Err commonware_runtime.Error.Closed)", [],
     "a scan that completed reported as an error"),
    # The shrinking branch only: the writer the shrink returned goes to the error in place of the
    # sync after it. The branch that keeps the size is the line indented by four.
    ("async", RT, PAGED + "writer.Writer_Recovering.truncate.closure_0", "      bb32 self_3_\n",
     "      bb55 (core.result.Result.Err commonware_runtime.Error.Closed)\n", [],
     "a truncate that shrank reported as an error"),
    ("async", ST, PUB + "destroy.closure_0",
     "let ret : (core.result.Result Unit commonware_storage.metadata.Error) := result",
     "let ret : (core.result.Result Unit commonware_storage.metadata.Error) := " + META_ERR, [],
     "a destroy that completed reported as an error"),
    ("async", ST, META + "load.closure_0",
     "(commonware_storage.metadata.storage.Loaded.Valid t12 t13)",
     "(commonware_storage.metadata.storage.Loaded.Invalid t14)", [],
     "an empty copy taken for an invalid one"),
    ("async", ST, META + "init.closure_0",
     "← commonware_runtime.Storage.«open» (Self := E) t12 t13 t17",
     "← (do let f ← commonware_runtime.Storage.open_versioned (Self := E) t12 t13 t17 "
     "⟨⟨1⟩, ⟨1⟩, false⟩; pure (do let r ← f; pure (match r with "
     "| .Ok (b, n, _) => core.result.Result.Ok (b, n) | .Err e => .Err e)))", [],
     "init opens the left copy at version 1"),
    ("async", RT, PAGED + "writer.Writer_Recovering.«open».closure_0",
     "let t188 : U64 := new_blob_size", "let t188 : U64 := new_blob_size + 131072", [],
     "a recovery that trims grows the blob by 128 KiB"),
    ("async", RT, PAGED + "writer.Writer.flush_internal.closure_0",
     "let t159 : U64 := write_at_offset", "let t159 : U64 := write_at_offset + 131072", [],
     "a flush writes its pages 128 KiB further"),
    ("async", RT, PAGED + "writer.Writer_Append.try_snapshot",
     "let ret : (Option (commonware_runtime.utils.buffer.paged.sealed.Sealed B)) := (some t6)",
     "let ret : (Option (commonware_runtime.utils.buffer.paged.sealed.Sealed B)) ← M.panic", [],
     "try_snapshot panics where it takes a handle"),
    ("async", RT, PAGED + "writer.Writer_Append.snapshot.closure_0",
     ":= (core.result.Result.Ok t33)", "← M.panic", [],
     "snapshot panics where it takes a handle"),
    ("async", ST, FIXED + "fixed.Inner.recover_pruning_boundary",
     "let blob_boundary : U64 := (0 : U64)", "let blob_boundary : U64 := (1 : U64)", [],
     "a journal with no blob starts at 1"),
    # Reached only by the page-filling cases: the flush of full pages (Writer::append_full_pages)
    # checksums each page of each chunk through Iterator::flat_map.
    ("async", RT, PAGED + "writer.Writer.append_full_pages.closure_1",
     "core.slice.Slice.chunks_exact (T := U8) t3 t6",
     "core.slice.Slice.chunks_exact (T := U8) (t3.extract 1 t3.size) t6", [],
     "the checksums of a full-page flush skip the first byte of each chunk"),
    ("async", ST, META + "get", "  pure ret", "  pure none", [], "get finds no value"),
    ("async", ST, META + "put",
     "let self : (commonware_storage.metadata.storage.Inner E K V) := { self with map := t34 }",
     "let self : (commonware_storage.metadata.storage.Inner E K V) := self", [],
     "put keeps the old map"),
    ("async", ST, META + "load.closure_0", "let t211 : Bool := (t212 != t213)",
     "let t211 : Bool := true", [], "every copy fails its checksum"),
    ("async", ST, PUB + "sync.closure_0", "(core.result.Result.Ok t30)", META_ERR, [],
     "a commit that completed reported as an error"),
    ("async", ST, PUB + "put_sync.closure_0", "(core.result.Result.Ok t36)", META_ERR, [],
     "a commit that completed reported as an error"),
    ("async", ST, PUB + "upsert_sync.closure_0", "(core.result.Result.Ok t36)", META_ERR, [],
     "a commit that completed reported as an error"),
    ("async", RT, PAGED + "writer.Writer.append.closure_0",
     "Writer B Phase) := { self_3_ with buffer := t75 }", "Writer B Phase) := self_3_", [],
     "append keeps none of its bytes"),
    ("async", RT, PAGED + "writer.Writer.size", "  pure ret", "  pure (ret + 1)", [],
     "size reports one byte more"),
    ("async", RT, PAGED + "writer.Writer_Append.From_commonware_runtime_utils_buffer_paged_writer_Writer.«from»",
     "let t4 : U64 := recovery.current_page", "let t4 : U64 := recovery.current_page + 1", [],
     "into moves the writer one page on"),
    ("async", RT, PAGED + "writer.Writer.sync.closure_0", "self_3_ true true (lent := lent_t9)",
     "self_3_ false true (lent := lent_t9)", [], "sync leaves the partial page unwritten"),
    ("async", RT, PAGED + "writer.Writer.start_sync.closure_0",
     "self_3_ true false (lent := lent_t8)", "self_3_ false false (lent := lent_t8)", [],
     "start_sync leaves the partial page unwritten"),
    ("async", RT, PAGED + "writer.Writer.start_sync.closure_0",
     "let t52 : (commonware_runtime.utils.handle.Handle Unit) := handle",
     "let t52 : (commonware_runtime.utils.handle.Handle Unit) := "
     "commonware_runtime.utils.handle.Handle.spent", [],
     "start_sync returns a spent handle"),
    ("async", RT, PAGED + "writer.Writer_Append.seal.closure_0",
     "let t79 : (commonware_runtime.utils.handle.Handle Unit) := handle",
     "let t79 : (commonware_runtime.utils.handle.Handle Unit) := "
     "commonware_runtime.utils.handle.Handle.spent", [],
     "seal returns a spent handle"),
    ("async", RT, PAGED + "writer.Writer.start_sync.closure_0",
     "let t52 : (commonware_runtime.utils.handle.Handle Unit) := handle",
     "let t52 : (commonware_runtime.utils.handle.Handle Unit) := "
     "⟨commonware_runtime.utils.handle.Handle.readyFut "
     "(core.result.Result.Err commonware_runtime.Error.Closed)⟩", [],
     "start_sync returns a handle that fails"),
    ("async", RT, PAGED + "writer.Writer_Append.seal.closure_0",
     "let t79 : (commonware_runtime.utils.handle.Handle Unit) := handle",
     "let t79 : (commonware_runtime.utils.handle.Handle Unit) := "
     "⟨commonware_runtime.utils.handle.Handle.readyFut "
     "(core.result.Result.Err commonware_runtime.Error.Closed)⟩", [],
     "seal returns a handle that fails"),
    ("async", ST, FIXED + "fixed.Inner.size", "let ret : U64 := self.bounds.«end»",
     "let ret : U64 := self.bounds.«end» + 1", [], "size reports one more item"),
    ("async", ST, JOURNAL + "sync.closure_0", "{ self_3_ with _0 := t4 }", "self_3_", [],
     "the synced journal keeps its state from before the sync"),
    ("async", ST, JOURNAL + "sync.closure_0", "(core.result.Result.Ok t30)", JOURNAL_ERR, [],
     "a sync that completed reported as an error"),
    ("async", ST, JOURNAL + "commit.closure_0", "{ self_3_ with _0 := t4 }", "self_3_", [],
     "the committed journal keeps its state from before the commit"),
    ("async", ST, JOURNAL + "commit.closure_0", "(core.result.Result.Ok t30)", JOURNAL_ERR, [],
     "a commit that completed reported as an error"),
    ("async", ST, JOURNAL + "append.closure_0", "(core.result.Result.Ok t35)", JOURNAL_ERR, [],
     "an append that completed reported as an error"),
    # The growing branch of reachCut has no mutant: no case reaches it (search/mod.rs, chains).
    ("async", CHECK, "reachCut", "⟨fun _ => false, cur - s⟩", "⟨fun _ => false, cur - s + 1⟩", [],
     "a shrink a crash stopped part way taken one byte shorter"),
    ("trace", BLOB, "Disk.completeRead", "if offset + len ≤ view.size then",
     "if offset + len < view.size then", [], "bound off by one"),
    ("trace", BLOB, "Disk.completeRead", "else (.bytes (.Err .blobInsufficientLength), d, used)",
     "else (.bytes (.Err .offsetOverflow), d, used)", [], "error variant"),
    ("trace", BLOB, "Disk.completeWrite", "if fileMax < offset + dataOffset + bytes.size then",
     "if fileMax < offset + bytes.size then", [], "overflow bound misses the header"),
    ("trace", BLOB, "Disk.completeWrite", "[.write offset bytes sync], 0)",
     "[.write offset bytes true], 0)", [], "every write durable at once"),
    ("trace", BLOB, "Disk.completeWrite",
     "if fileMax < offset + dataOffset then (.unit (.Err .offsetOverflow), d, 0)",
     "if fileMax < offset + dataOffset then (.unit (.Ok ()), d, 0)", [],
     "an empty write past the largest offset succeeds"),
    # The pending windows of the traces (src/driver.rs pending_window) and the reopens that keep
    # the unsynced mutations of a dropped open.
    ("trace", BLOB, "readView", "  if ms.isEmpty then (f.visible, 0)",
     "  if true then (f.visible, 0)", [], "a read never sees a mutation in flight"),
    ("trace", BLOB, "readView", "(permute (choice 0) ms)", "ms", [],
     "a read sees the mutations in flight in issue order only"),
    ("trace", FILEOPS, "File.reopen", "    durable := crashLog cuts f.durable f.log",
     "    durable := crashLog (fun _ => Cut.none) f.durable f.log", [],
     "a reopen discards every unsynced mutation"),
    ("std", COLL, "insertEntry", "| .lt => (none, (k, v) :: (k', v') :: t)",
     "| .lt => (none, (k', v') :: (k, v) :: t)", [], "map order"),
    ("std", COLL, "insertEntry", "| .eq => (some v', (k', v) :: t)",
     "| .eq => (some v', (k', v') :: t)", [], "insert keeps the old value"),
    ("std", COLL, "alloc.collections.btree.map.BTreeMap.last_key_value", "getLast?", "head?", [],
     "wrong end"),
    ("std", COLL, "withinEnd", "| .Included e => compare k e != .gt",
     "| .Included e => compare k e == .lt", [], "inclusive range end off by one"),
    ("std", COLL, "alloc.vec.Vec.pop", "(Array.back? self, Array.pop self)",
     "(Array.back? self, self)", [], "pop keeps the length"),
    ("std", NUM, "core.num.Usize.saturating_add", "(2 ^ 64 - 1)", "(2 ^ 64)", [],
     "wraps instead of saturating"),
    ("std", WRITEBACK, "alloc.vec.Vec_Global.with_capacity", "else M.panic", "else pure #[]", [],
     "a capacity past isize::MAX bytes does not panic"),
    ("std", HTABLE, "at instance _root_.instDestructHashTable {T A : Type} [core.marker.Destruct T] :",
     "drop_glue t := Commonware.Std.dropAll (Commonware.Std.HashTable.Bucket.values t.buckets.toList)",
     "drop_glue t := Commonware.Std.dropAll (Commonware.Std.HashTable.Bucket.values t.buckets.toList).reverse",
     [], "the drop of a table starts at the last bucket"),
    ("std", HTOPS, "at def withCapacity {T A : Type} [Commonware.Std.MemSize T] (g : Group)",
     "    | none => M.panic",
     "    | none => pure newTable", [], "a table whose bucket count overflows does not panic"),
    ("std", DEQUE, "VecDeque_Global.with_capacity", "pure ⟨[]⟩", "M.panic", [],
     "panics at any capacity"),
    ("std", DEQUE, "VecDeque.front_mut", "fun v => pure ⟨v :: rest⟩", "fun _ => pure ⟨x :: rest⟩",
     [], "write through the front lost"),
    ("std", DEQUE, "instance instIteratorVecDequeIntoIter", "it.items.head?",
     "it.items.getLast?", [], "back element first"),
    ("std", DEQUE, "alloc.collections.vec_deque.VecDeque.iter", "pure ⟨self.items⟩",
     "pure ⟨self.items.reverse⟩", [], "iter back to front"),
    ("std", DEQUE, "Commonware.Std.dequeAt", "q.items[i.val.toNat]?", "q.items[i.val.toNat + 1]?",
     [], "index off by one"),
    ("std", ITER, "foldStep", "pure (.inl (← f s.1 a, it))", "pure (.inl (s.1, it))", [],
     "operation skipped"),
    ("std", FMT, "decimal", "Nat.repr n", "Nat.repr (n / 10)", [], "last digit lost"),
    ("std", RTITEMS, "crc32cTable", "0x82F63B78", "0xEDB88320", [],
     "CRC-32 polynomial instead of CRC-32C"),
    ("std", RTITEMS, "crc32cImpl", "bytes.foldl step (0xFFFFFFFF : UInt32) ^^^ 0xFFFFFFFF",
     "bytes.foldl step (0xFFFFFFFF : UInt32)", [], "final xor lost"),
    ("std", CORETRAITS, "core.array.try_from_slice", "if s.size = n.val.toNat then",
     "if s.size ≤ n.val.toNat then", [], "a shorter slice converts"),
    ("std", SYNC, "core.sync.atomic.Ordering.toSync", "| .Release => .Release",
     "| .Release => .Relaxed", [], "a release ordering read as relaxed: a release load accepted"),
    ("std", SYNC, "core.sync.atomic.Ordering.toSync", "| .Acquire => .Acquire",
     "| .Acquire => .Relaxed", [], "an acquire ordering read as relaxed: an acquire store accepted"),
    ("std", SYNC, "compare_exchange", "Commonware.Sync.Atomic.compare_exchange_ord a current new success.toSync failure.toSync",
     "Commonware.Sync.Atomic.compare_exchange_ord a current new success.toSync .SeqCst", [],
     "a release failure ordering accepted"),
    ("std", SLICE, "atMut", "pure (a.setIfInBounds i.val.toNat v)", "pure a", [],
     "write through get_mut lost"),
    ("std", SLICE, "window", "pure (if ok then some", "pure (if true then some", [],
     "range bounds not checked"),
    ("std", SLICE, "windowMut", "Commonware.Std.spliceBack a first stop", "fun _ => pure a", [],
     "write through a sub-slice lost"),
    ("std", PINNED, "instance instIntoIteratorPinnedVecDeque", "into_iter q := pure ⟨q.items⟩",
     "into_iter q := pure ⟨q.items.reverse⟩", [], "deque back to front under the bound"),
    ("std", PINNED, "instance instIntoIteratorPinnedArray", "into_iter a := pure ⟨a.toList⟩",
     "into_iter a := pure ⟨a.toList.drop 1⟩", [], "first element lost under the bound"),
    ("std", FORMATTER, "write_str", "pure (r, { self with state := s })", "pure (r, self)", [],
     "written string lost"),
    ("std", FORMATTER, "write_str", "pure (r, { self with state := s })",
     "pure (.Ok (), { self with state := s })", [], "the writer's Err ignored"),
    ("std", FORMATTER, "core.fmt.Formatter.write_fmt", "Commonware.Std.Fmt.writeFmt self args",
     "Commonware.Std.Fmt.writeFmt (core.fmt.Formatter.ofString \"\") args", [],
     "earlier output lost"),
    ("std", FORMATTER, "runSteps", "| .Err e => pure (.Err e, f)", "| .Err _ => runSteps args rest f",
     [], "writes go on after an Err"),
    ("std", FORMATTER, "runSteps", "| .lit t => f.write_str t", "| .lit _ => pure (.Ok (), f)", [],
     "a literal piece not written"),
    ("std", FORMATTER, "runSteps", "let (r, g) ← a.fmt f.withDefaults", "let (r, g) ← pure (.Ok (), f)",
     [], "an argument not formatted"),
    ("std", FORMATTER, "alloc.fmt.format", "| .Err _ => M.panic", "| .Err _ => pure f.stringOut", [],
     "format! returns the text after an Err"),
    ("std", FORMATTER, "instance alloc.string.instToStringOfDisplay", "| .Err _ => M.panic",
     "| .Err _ => pure f.stringOut", [], "to_string returns the text after an Err"),
    ("std", FORMATTER, "ofWriter", "pure (r, Cell.enc w)", "pure (r, v)", [],
     "the writer's new value lost"),
    ("std", BYTES, "bufChunksVectored", "pure (⟨1⟩, dst.set! 0 ⟨c⟩)", "pure (⟨0⟩, dst)", [],
     "the first chunk not handed out"),
    ("std", BYTES, "bufCopyToBytes", "acc ++ c.extract 0 n", "acc ++ c.extract 1 n", [],
     "first byte of each chunk lost"),
    ("std", HEX, "const_hex.encode", "core.mem.drop_glue data\n", "pure ()\n", [],
     "encode keeps the data it took"),
    ("std", FORMATTER, "instance core.fmt.instDebugOption", '| none => f.write_str "None"',
     '| none => f.write_str "none"', [], "Debug of None writes none"),
    ("std", FORMATTER, "tupleField", 'b.fmt.write_str (if b.fields = 0 then "(" else ", ")',
     'b.fmt.write_str (if b.fields = 0 then "(" else ",")', [],
     "tuple fields are separated without a space"),
    ("std", FORMATTER, "structField", 'else " { ")) fun f =>', 'else "{ ")) fun f =>', [],
     "a struct opens its fields without the space before {"),
    ("std", FORMATTER, "structFinish", '(if b.fmt.alt then "}" else " }")',
     '(if b.fmt.alt then "}" else "}")', [], "a struct closes without the space before }"),
    ("std", FORMATTER, "listEntry", 'thenOk (b.fmt.write_str ", ") (callFmt v)',
     'thenOk (b.fmt.write_str ",") (callFmt v)', [], "list entries are separated without a space"),
    ("std", FORMATTER, "prettyField", r'fun w => w.write_str ",\n"', r'fun w => w.write_str "\n"',
     [], "a field in the # form ends without its comma"),
    ("std", FORMATTER, "padPieces", 'if nl then write v "    "', 'if nl then write v "  "', [],
     "the pad adapter indents by two spaces"),
    ("std", FORMATTER, "padded", ".pair f.state (Cell.enc true)", ".pair f.state (Cell.enc false)",
     [], "a pad adapter starts in the middle of a line"),
    ("std", FORMATTER, "escapeDebug", r'''else if c = '\n' then some "\\n"''',
     r'''else if c = '\n' then none''', [], "a newline in a str is written as itself"),
    ("std", FORMATTER, "debugStrGo",
     "| some e =>\n      thenOk (f.write_str (String.ofList run.reverse)) fun f =>",
     "| some e =>\n      thenOk (if run.isEmpty then pure (.Ok (), f)\n        "
     "else f.write_str (String.ofList run.reverse)) fun f =>", [],
     "the empty run before an escape is not written"),
    ("std", BYTES, "bytes.buf.buf_impl.Buf.get_u8", "if have_.val.toNat < 1 then M.panic",
     "if have_.val.toNat < 1 then bytes.buf.buf_impl.Buf.remaining self *> M.panic", [],
     "get_u8 asks remaining again before its panic"),
    ("std", BYTES, "putSliceDefault", "let _ ← remaining_mut self", "let _ ← pure room", [],
     "put_slice's panic message does not ask remaining_mut"),
    ("std", BYTES, "putDefault", "let _ ← bytes.buf.buf_impl.Buf.remaining src",
     "let _ ← pure need", [], "put's panic message does not ask the source's remaining"),
    ("std", BYTES, "mutSlicePut", "let cnt := min chunk.size (self.backing.size - self.start)",
     "let cnt := chunk.size", [], "put into &mut [u8] writes the whole chunk past the room"),
    ("std", BYTES, "mutSlicePut", "let _ ← bytes.buf.buf_impl.Buf.remaining src",
     "let _ ← pure need", [], "put into &mut [u8] does not ask remaining for its panic message"),
    ("std", BYTESREP, "fromVecCap", "if v.size = 0 ∧ cap = 0 then pure new",
     "if v.size = 0 then pure new", [], "an empty vector with spare capacity becomes Bytes::new"),
    ("std", BYTESRAW, "fromVec", "fromVecCap v (Commonware.Std.vecCapacity v.size 1 d)",
     "fromVecCap v v.size", [], "From<Vec<u8>> takes the length for the capacity"),
    ("std", BYTESMUT, "reserved", "max (max (2 * (b.cap + off)) (off + len + additional)) 8 - off",
     "max (2 * (b.cap + off)) (off + len + additional) - off", [],
     "a BytesMut grows without the minimum of 8 bytes"),
    ("std", BYTESRAW, "clone", "Commonware.Std.Count.retain c", "pure ()", [],
     "a clone of a counted Bytes does not count"),
    ("std", BYTESRAW, "drop", "if ← Commonware.Std.Count.release c then drops tag v else pure ()",
     "drops tag v", [], "every drop of an owner view runs the owner's destructor"),
    ("std", BYTES, "at class bytes.buf.buf_impl.Buf", "fromVecCap b.data len.val.toNat",
     "fromVecCap b.data b.data.size", [],
     "copy_to_bytes freezes a vector of its length, not of the capacity it reserved"),
    ("std", FORMATTER, "unwrapFailed",
     "let _ ← inHook (core.fmt.Debug.fmt error (core.fmt.Formatter.ofString (msg ++ \": \")))",
     "let _ ← (pure () : M Unit)", [], "unwrap panics without the Debug of the value"),
    ("std", FORMATTER, "unwrapFailed", "M.unwinding [core.mem.drop_glue error] M.panic", "M.panic",
     [], "unwrap panics without dropping the value it owns"),
    ("std", FORMATTER, "instance core.fmt.instDebugTryFromIntError",
     "(core.fmt.Debug.Dyn.ofRef e.kind)", "(core.fmt.Debug.Dyn.ofRef ())", [],
     "Debug of TryFromIntError writes () in place of its kind"),
    ("std", FORMATTER, "Commonware.Std.Fmt.kindName", "| .NegOverflow => \"NegOverflow\"",
     "| .NegOverflow => \"PosOverflow\"", [], "Debug of IntErrorKind names NegOverflow wrong"),
    ("std", FORMATTER, "instance core.fmt.instDebugTryFromSliceError",
     "(core.fmt.Debug.Dyn.ofRef ())", "(core.fmt.Debug.Dyn.ofRef \"\")", [],
     "Debug of TryFromSliceError writes its field as a str"),
    ("std", COREOPS, "at core.convert.TryFrom U32 Usize where", ".Err ⟨.PosOverflow⟩",
     ".Err ⟨.NegOverflow⟩", [], "u32::try_from of a usize past u32::MAX says NegOverflow"),
    ("std", FORMATTER, "runSteps", "let (r, g) ← a.fmt f.withDefaults", "let (r, g) ← a.fmt f", [],
     "an argument of fmt::write sees the options of the formatter it was called through"),
    ("std", FORMATTER, "Commonware.Std.Fmt.padIntegral", "if f.alt then do", "if false then do", [],
     "pad_integral under # writes no empty prefix"),
    ("std", ITER, "core.iter.traits.iterator.Iterator.fold", "core.mem.drop_glue it", "pure ()", [],
     "fold keeps the iterator it ends with"),
    ("std", FORMATTER, "instance core.fmt.instDisplayU64",
     "Commonware.Std.Fmt.padIntegral f (Commonware.Std.Fmt.Display.text x)",
     'Commonware.Std.Fmt.padIntegral f ""', [], "fmt of an integer writes nothing"),
    ("std", FORMATTER, "instance thiserror.display.instAsDisplayRef", "as_display x := pure x",
     "as_display _ := M.panic", [], "a field that thiserror formats panics"),
    ("std", FORMATTER, "textOf", "| .ret (.Ok (), f) => f.stringOut",
     "| .ret (.Ok (), f) => f.stringOut.push '!'", [], "text of an extracted Display impl changed"),
    ("std", ADAPTERS, "filterStep", "if ← unwindingAt lent it (p a) then", "if true then", [],
     "filter yields what it rejects"),
    ("std", DEQUE, "instance instExtendVecDeque", "pure ⟨q.items ++ xs⟩", "pure ⟨xs ++ q.items⟩", [],
     "extend puts the items in front"),
    ("std", ITER, "instance instIteratorOptionIntoIter", "next it _ := pure (it.inner, ⟨none⟩)",
     "next it _ := pure (it.inner, it)", [], "the value of an Option comes back forever"),
    ("std", BYTES, "core.io.io_slice.IoSlice.new", "pure ⟨buf⟩", "pure ⟨buf.pop⟩", [],
     "IoSlice loses the last byte"),
    # Drops and clones, seen through the Noisy elements of the n operations.
    ("std", DEQUE, "at+ instance instDestructVecDequeIter",
     "{T : Type} :\n    core.marker.Destruct (alloc.collections.vec_deque.iter.Iter T) :=\n"
     "  ⟨fun _ => pure ()⟩\n\n"
     "instance {T : Type} : Commonware.Std.QuietDrop (alloc.collections.vec_deque.iter.Iter T) :=\n"
     "  ⟨fun _ => rfl⟩",
     "{T : Type} [core.marker.Destruct T] :\n"
     "    core.marker.Destruct (alloc.collections.vec_deque.iter.Iter T) :=\n"
     "  ⟨fun it => Commonware.Std.dropAll it.items⟩", [],
     "a deque iter drops the elements it borrows"),
    ("std", ADAPTERS, "at+ instance instDestructSliceIter",
     "{T : Type} : core.marker.Destruct (core.slice.iter.Iter T) :=\n  ⟨fun _ => pure ()⟩\n\n"
     "instance {T : Type} : Commonware.Std.QuietDrop (core.slice.iter.Iter T) := ⟨fun _ => rfl⟩",
     "{T : Type} [core.marker.Destruct T] : core.marker.Destruct (core.slice.iter.Iter T) :=\n"
     "  ⟨fun it => Commonware.Std.dropAll it.rest⟩", [],
     "a slice iter drops the elements it borrows"),
    ("std", ITER, "at+ instance instDestructOptionIter",
     "{A : Type} : core.marker.Destruct (core.option.Iter A) :=\n  ⟨fun _ => pure ()⟩\n\n"
     "instance {A : Type} : Commonware.Std.QuietDrop (core.option.Iter A) := ⟨fun _ => rfl⟩",
     "{A : Type} [core.marker.Destruct A] : core.marker.Destruct (core.option.Iter A) :=\n"
     "  ⟨fun it => match it.inner with\n    | some a => core.mem.drop_glue a\n    | none => pure ()⟩",
     [], "the iter of an &Option drops the value it borrows"),
    ("std", SETS, "at+ instance instDestructBTreeMapIter",
     "{K V : Type} :\n    core.marker.Destruct (alloc.collections.btree.map.Iter K V) :=\n"
     "  ⟨fun _ => pure ()⟩\n\n"
     "instance {K V : Type} : Commonware.Std.QuietDrop (alloc.collections.btree.map.Iter K V) :=\n"
     "  ⟨fun _ => rfl⟩",
     "{K V : Type} [core.marker.Destruct K] [core.marker.Destruct V] :\n"
     "    core.marker.Destruct (alloc.collections.btree.map.Iter K V) :=\n"
     "  ⟨fun it => Commonware.Std.dropAll it.rest⟩", [],
     "the iter of an &BTreeMap drops the entries it borrows"),
    ("std", WRITEBACK, "cloneAll",
     "    let y ← M.unwinding [M.dropParts (made.map core.mem.drop_glue)] (core.clone.Clone.clone x)\n",
     "    let y := x\n", [], "to_vec does not clone the elements"),
    ("std", ADAPTERS, "filterCheck",
     "    Commonware.Std.ItemDrop.drop_item (I := I) a\n    pure false", "    pure false", [],
     "filter does not drop a rejected item it owns"),
    ("std", DEQUE,
     "at instance {T : Type} : Commonware.Std.ItemDrop (alloc.collections.vec_deque.iter.Iter T)",
     "{T : Type} : Commonware.Std.ItemDrop (alloc.collections.vec_deque.iter.Iter T) :=\n"
     "  ⟨fun _ => pure ()⟩",
     "{T : Type} [core.marker.Destruct T] :\n"
     "    Commonware.Std.ItemDrop (alloc.collections.vec_deque.iter.Iter T) :=\n"
     "  ⟨fun (x : T) => core.mem.drop_glue x⟩", [],
     "filter over a deque iter drops a rejected element it borrows"),
    ("std", ADAPTERS, "at core.iter.traits.iterator.Iterator (core.iter.adapters.chain.Chain A B) where",
     "      | none => do\n        Commonware.Std.Iter.unwindingAt lent ⟨none, self.b⟩ "
     "(core.mem.drop_glue a)\n        second self.b",
     "      | none => second self.b", [], "chain keeps its first iterator after it ended"),
    ("std", ADAPTERS, "Iter.forEachStep", "  | none => do\n    core.mem.drop_glue it\n    pure (.inr st.1)",
     "  | none => pure (.inr st.1)", [], "extend does not drop its exhausted iterator"),
    ("std", ADAPTERS, "extendOne", "    core.marker.Destruct.drop_glue o\n    pure es'", "    pure es'",
     [], "map extend does not drop the value it replaces"),
    ("std", COREARRAY, "callsFrom", "    callsFrom f (i + 1) (made ++ [x]) n\n",
     "    callsFrom f (i + 1) (x :: made) n\n", [], "from_fn keeps the elements in reverse order"),
    ("std", COREINST, "at core.clone.Clone (Option T) where",
     "    | some x => do pure (some (← core.clone.Clone.clone x))", "    | some x => pure (some x)",
     [], "clone of an Option does not clone its value"),
    # The counted Arc and Weak (nw) and the locks (ml, rw).
    ("std", ARC, "upgradeTurn", "if n.val.toNat = 0 then pure (.inr none)",
     "if n.val.toNat = 0 then pure (.inr (some ⟨x, c⟩))", [], "upgrade succeeds at count 0"),
    ("std", ARC, "drop", "if ← Count.release a.strong then core.mem.drop_glue a.val else pure ()",
     "core.mem.drop_glue a.val", [], "every Arc drop drops the content"),
    ("std", ARC, "clone", "  Count.retain a.strong\n", "", [], "clone does not count"),
    ("std", ARC, "Weak.upgrade", "| some (x, c) => rustLoop (upgradeTurn x c) ()",
     "| some (x, c) => do if (← M.draw) ≠ 0 then pure none else rustLoop (upgradeTurn x c) ()",
     [], "an oracle answer other than 0 makes upgrade answer none"),
    ("std", SYNC, "at core.ops.deref.DerefMut (lock_api.mutex.MutexGuard R T) where",
     "fun v => pure (Commonware.Sync.MutexGuard.set g v)", "fun _ => pure g", [],
     "a write through a mutex guard lost"),
    ("std", SYNC, "lock_api.mutex.Mutex.try_lock", "Commonware.Sync.Mutex.try_lock m",
     "(Commonware.Sync.Mutex.lock m >>= fun g => pure (some g))", [], "try_lock waits for the lock"),
    ("std", SYNC, "lock_api.rwlock.RwLock.try_write", "Commonware.Sync.RwLock.try_write l",
     "(Commonware.Sync.RwLock.try_read l >>= fun r => pure (r.map fun g =>"
     " (⟨g.lock, g.value⟩ : Commonware.Sync.WriteGuard T)))", [],
     "try_write shares the lock with readers"),
    ("std", COREDATA, "core.option.Option.ok_or", "| some x => do core.mem.drop_glue err; pure (.Ok x)",
     "| some x => pure (.Ok x)", [], "ok_or keeps the error it does not use"),
    ("std", COREDATA, "core.option.Option.map_or", "core.mem.drop_glue default\n", "pure ()\n", [],
     "map_or keeps the default it does not return"),
    ("std", COREOPS, "core.result.Result.ok", "| .Err e => do core.mem.drop_glue e; pure none",
     "| .Err _ => pure none", [], "ok keeps the error"),
    ("std", COREOPS, "core.option.Option.filter", "M.unwinding [core.mem.drop_glue x] (predicate x)",
     "predicate x", [], "a panic of the predicate keeps the value"),
    ("std", CORETRAITS,
     "at core.ops.try_trait.FromResidual (core.result.Result T F) (core.result.Result Empty E) where",
     "| .Err e => do pure (.Err (← core.convert.From.from e))",
     "| .Err e => (core.convert.From.from e : M F) >>= fun _ => do\n      pure (.Err (← core.convert.From.from e))",
     [], "? converts the error twice"),
    ("std", COREDATA, "core.num.nonzero.NonZero.new", "if h : n = 0 then none else some ⟨n, h⟩",
     "if _h : n = 0 then none else none", [],
     "NonZero::new refuses every value"),
    ("std", CORETRAITS, "core.array.try_from_vec", "if v.size = n.val.toNat then .Ok v else .Err v",
     "if v.size ≤ n.val.toNat then .Ok v else .Err v", [],
     "try_from of a vector accepts a shorter one"),
    ("std", COREOPS, "at core.convert.TryFrom U32 Usize where", "x.val.toNat < 2 ^ 32",
     "x.val.toNat ≤ 2 ^ 32", [], "u32::try_from accepts 2^32"),
    ("std", NUM, "core.slice.Slice.split_at", "if mid.val.toNat ≤ self.size then",
     "if mid.val.toNat < self.size then", [], "split_at panics at the end"),
    ("std", NUM, "core.slice.Slice.copy_from_slice",
     "if self.size = src.size then pure ((), src) else M.panic", "pure ((), src)", [],
     "copy_from_slice takes a slice of another length"),
    ("std", NUM, "core.slice.Slice.first", "pure self[0]?", "pure self.back?", [],
     "first returns the last element"),
    ("std", FUTURES, "pollNextGo", "pollNextGo pollF dropF fuel (f' :: items.eraseIdx idx)",
     "pollNextGo pollF dropF fuel (items.eraseIdx idx ++ [f'])", [],
     "a pending future is linked at the tail"),
    ("std", FUTURES, "pollNextGo", "M.catchPanic (dropF f')",
     "M.catchPanic (pure ())", [], "a ready future is not dropped"),
    ("std", FUTURES, "siftUp", "if a[pos].index < a[parent].index then",
     "if a[parent].index < a[pos].index then", [], "the heap of outputs keeps the highest index on top"),
    ("std", FUTURES, "siftDown", "if a[child + 1].index ≤ a[child].index then",
     "if a[child].index ≤ a[child + 1].index then", [],
     "the hole of a pop moves to the child with the higher index"),
    ("std", FUTURES, "pollNextWith",
     "else pure (.inl { s with queued := Commonware.Std.Heap.pushSift s.queued out })",
     "else pure (.inr (.Ready (some out.data), s))", [], "FuturesOrdered returns outputs out of order"),
    ("std", TRYJOINALL, "pollElems", "M.dropParts ((acc.reverse ++ rest).map", "M.dropParts (rest.map", [],
     "collected values leak on Err"),
    ("std", TRYJOINALL, "pollElems", "M.dropParts ((acc.reverse ++ rest).map", "M.dropParts (acc.reverse.map", [],
     "the futures after the failed one leak on Err"),
    ("std", TRYJOINALL, "try_join_all", "n.val.toNat ≤ 30", "n.val.toNat ≤ 31", [],
     "the small collector takes an upper bound of 31"),
    ("std", TRYJOINALL, "TryJoinAll.poll", "pure (.inr (.Ready (.Err e), st, s.2))",
     "pure (.inr (.Ready (.Err e), st, #[]))", [], "the big collector loses its values on Err"),
    # The size hint of an iterator that knows its length, broken in one model. A proof of
    # ExactSize.lean unfolds the shared Iter.exactHint, so a mutant there does not build.
    ("std", DEQUE, "instance instIteratorVecDequeIntoIter",
     "size_hint it := Commonware.Std.Iter.exactHint it.items.length",
     "size_hint it := pure (Commonware.Std.Iter.usz it.items.length, none)", [],
     "vec_deque::IntoIter, of known length, has no upper bound"),
    ("std", ITER, "at core.iter.traits.iterator.Iterator (core.iter.adapters.take.Take I) where",
     "if lo.val ≤ t.n.val then lo else t.n", "lo", [], "take does not cap the lower bound"),
    ("std", ITER, "at instance _root_.instStepU64 : core.iter.range.Step U64 where", "some ⟨«end» - start⟩", "none", [],
     "a u64 range has no upper bound"),
    ("std", ITER, "at core.iter.traits.iterator.Iterator (core.ops.range.RangeInclusive A) where",
     "if lo.val.toNat + 1 < 2 ^ 64 then lo + 1 else lo", "lo", [],
     "an inclusive range does not count its end"),
    ("std", ADAPTERS, "instance instIteratorFilter", "    pure (0, hi)", "    pure (0, none)", [],
     "filter drops the upper bound"),
    ("std", ADAPTERS, "at core.iter.traits.iterator.Iterator (core.iter.adapters.chain.Chain A B) where",
     "| none => core.iter.traits.iterator.Iterator.size_hint self.b", "| none => pure (0, none)", [],
     "a chain past its first iterator has no hint"),
    ("std", ADAPTERS, "instance core.iter.adapters.enumerate.instIteratorEnumerate",
     "⟨iter, e.count + 1⟩", "⟨iter, e.count⟩", [], "enumerate does not count"),
    ("std", FUTURES, "clear", "Commonware.Std.dropAll self.items\n",
     "Commonware.Std.dropAll self.items.reverse\n", [], "clear drops from the tail"),
    ("std", FUTURES, "push", "pure ⟨f :: self.items⟩", "pure ⟨self.items ++ [f]⟩", [],
     "push links at the tail"),
    ("std", ASYNCDEPS, "Sender.send", "if s.receiverAlive then", "if true then", [],
     "send accepted after the receiver dropped"),
    ("std", ASYNCDEPS, "at core.marker.Destruct (Receiver T) where",
     "| some v => core.marker.Destruct.drop_glue v", "| some _ => pure ()", [],
     "a dropped receiver keeps the value sent"),
    ("std", ASYNCDEPS, "Once.call_once", "    Sync.unlockCell self.id true\n    core.mem.drop_glue f\n",
     "    Sync.unlockCell self.id true\n", [], "a done call_once keeps its closure"),
    ("std", ITER, "at Iterator (core.ops.range.RangeInclusive A) where",
     "pure (some r.start, { r with start := n, exhausted := o })",
     "pure (some r.start, if compare n r.«end» == .gt then { r with exhausted := true }\n"
     "        else { r with start := n, exhausted := o })", [],
     "next stops at the end of a range instead of stepping past it"),
    ("std", ITER, "at instance _root_.instStepU64 : core.iter.range.Step U64 where",
     "decide (2 ^ 64 ≤ start.toNat + count.val.toNat)", "false", [],
     "the step from u64::MAX does not say it wrapped"),
    ("std", COREOPS, "at core.ops.range.instRangeBoundsRangeInclusive",
     "then .Excluded r.start", "then .Excluded r.end", [],
     "an exhausted range excludes its end, not its start"),
    ("handle", HANDLE, "ready", "pure ⟨readyFut result⟩", "pure ⟨pure result⟩", [],
     "a ready handle dropped unread keeps its result"),
    ("join", UTIL, TJA + "Unordered.Future.poll", "core.mem.drop_glue)) self.values",
     "(fun _ => pure ()))) self.values", [],
     "collected values leak on Err (Unordered)"),
    ("join", TRYJOINALL, "pollElems", "M.dropParts ((acc.reverse ++ rest).map", "M.dropParts (rest.map", [],
     "collected values leak on Err (upstream's small collector)"),
    ("join", UTIL, TJA + "try_join_all.closure_0", "(30 : Usize)", "(31 : Usize)", [],
     "a batch of 31 goes to upstream's small collector"),
    ("handle", HANDLE, "readyFut", "    pure result)", "    core.mem.drop_glue result\n    pure result)",
     [], "an awaited result is dropped by the handle too"),
    ("handle", HANDLE, "pollFut", "  | some x => pure (some x, spent)", "  | some x => pure (some x, ⟨pure x⟩)",
     [], "a handle that returned its result returns it again at the next poll"),
    ("std", HTOPS, "Group.matchTag", "grp.getD i 0 == tag", "grp.getD i 0 < 0x80", [],
     "the tag match of SSE2 and NEON reports every full byte"),
    ("std", HTOPS, "removeWith", "then (.deleted, left)", "then (.empty, left + 1)", [],
     "erase always leaves EMPTY, so a later probe stops short"),
    ("std", HTOPS, "reserveOne", "resizeGo w hasher (Bucket.values t.buckets.toList)",
     "resizeGo w hasher (Bucket.values t.buckets.toList).reverse", [],
     "a resize moves the elements in reverse order"),
    ("std", HTOPS, "insertWith", "if old = 0xFF then", "if false then", [],
     "filling an EMPTY bucket keeps its growth"),
    ("std", HTOPS, "reserveOne", "else if items + 1 ≤ full / 2 then do", "else if false then do", [],
     "a table at most half full grows instead of rehashing in place"),
    ("std", HTOPS, "placeGo", "let hash ← M.unwinding (r.pending.map core.mem.drop_glue) (hasher x)",
     "let hash ← hasher x", [], "a hasher panic in a rehash in place leaks the pending elements"),
    ("std", DEQUE, "at+ instance _root_.instDestructVecDeque {T A : Type}",
     "dropSlice q.items\n\ninstance {T A : Type} [core.marker.Destruct T] [Commonware.Std.QuietDrop T] :\n"
     "    Commonware.Std.QuietDrop (alloc.collections.vec_deque.VecDeque T A) :=\n"
     "  ⟨fun q => Commonware.Std.dropSlice_quiet q.items⟩",
     "dropAll q.items\n\ninstance {T A : Type} [core.marker.Destruct T] [Commonware.Std.QuietDrop T] :\n"
     "    Commonware.Std.QuietDrop (alloc.collections.vec_deque.VecDeque T A) :=\n"
     "  ⟨fun q => Commonware.Std.dropAll_quiet q.items⟩",
     [], "a VecDeque stops dropping at an element whose drop panics"),
    ("std", ALLOC, "at+ instance _root_.instDestructBTreeMap {K : Type}",
     "dropSlice m.entries\n\ninstance {K V A : Type} [core.marker.Destruct K] [core.marker.Destruct V]\n"
     "    [Commonware.Std.QuietDrop K] [Commonware.Std.QuietDrop V] :\n"
     "    Commonware.Std.QuietDrop (alloc.collections.btree.map.BTreeMap K V A) :=\n"
     "  ⟨fun m => Commonware.Std.dropSlice_quiet m.entries⟩",
     "dropAll m.entries\n\ninstance {K V A : Type} [core.marker.Destruct K] [core.marker.Destruct V]\n"
     "    [Commonware.Std.QuietDrop K] [Commonware.Std.QuietDrop V] :\n"
     "    Commonware.Std.QuietDrop (alloc.collections.btree.map.BTreeMap K V A) :=\n"
     "  ⟨fun m => Commonware.Std.dropAll_quiet m.entries⟩",
     [], "a BTreeMap stops dropping at an entry whose drop panics"),
    ("std", COLL, "at+ instance _root_.instDestructIntoIter {T A : Type}",
     "dropSlice it.rest\n\ninstance {T A : Type} [core.marker.Destruct T] [Commonware.Std.QuietDrop T] :\n"
     "    Commonware.Std.QuietDrop (alloc.vec.into_iter.IntoIter T A) :=\n"
     "  ⟨fun it => Commonware.Std.dropSlice_quiet it.rest⟩",
     "dropAll it.rest\n\ninstance {T A : Type} [core.marker.Destruct T] [Commonware.Std.QuietDrop T] :\n"
     "    Commonware.Std.QuietDrop (alloc.vec.into_iter.IntoIter T A) :=\n"
     "  ⟨fun it => Commonware.Std.dropAll_quiet it.rest⟩",
     [], "a vec::IntoIter stops dropping at an element whose drop panics"),
    ("std", COREDATA, "at+ instance _root_.instDestructProd {A : Type} {B : Type}",
     "drop_glue x := M.dropParts [core.mem.drop_glue x.1, core.mem.drop_glue x.2]\n\n"
     "instance {A B : Type} [core.marker.Destruct A] [core.marker.Destruct B] [QuietDrop A]\n"
     "    [QuietDrop B] : QuietDrop (A × B) where\n"
     "  drop_eq x := dropParts_two_pure (QuietDrop.drop_eq x.1) (QuietDrop.drop_eq x.2)",
     "drop_glue x := core.mem.drop_glue x.1 >>= fun _ => core.mem.drop_glue x.2\n\n"
     "instance {A B : Type} [core.marker.Destruct A] [core.marker.Destruct B] [QuietDrop A]\n"
     "    [QuietDrop B] : QuietDrop (A × B) where\n"
     "  drop_eq x := by\n"
     "    show (core.mem.drop_glue x.1 >>= fun _ => core.mem.drop_glue x.2) = pure ()\n"
     "    simp", [],
     "a pair stops at a panic of its first part"),
    ("std", SLICE, "at instance instSliceIndexRangeToInclusive {T : Type} :",
     "get r a := window a (r.end.val.toNat < a.size) 0 (r.end.val.toNat + 1)",
     "get r a := window a ((r.end.val.toNat + 1) % 2 ^ 64 ≤ a.size) 0 ((r.end.val.toNat + 1) % 2 ^ 64)",
     [], "..=usize::MAX wraps to ..0"),
    ("std", SETS, "at+ instance _root_.instDestructHashMap {K : Type} {V : Type} {S : Type} {A : Type}",
     "dropAll m.entries\n\ninstance {K V S A : Type} [core.marker.Destruct K] [core.marker.Destruct V]\n"
     "    [Commonware.Std.QuietDrop K] [Commonware.Std.QuietDrop V] :\n"
     "    Commonware.Std.QuietDrop (std.collections.hash.map.HashMap K V S A) :=\n"
     "  ⟨fun m => Commonware.Std.dropAll_quiet m.entries⟩",
     "dropAll m.entries.tail\n\ninstance {K V S A : Type} [core.marker.Destruct K] [core.marker.Destruct V]\n"
     "    [Commonware.Std.QuietDrop K] [Commonware.Std.QuietDrop V] :\n"
     "    Commonware.Std.QuietDrop (std.collections.hash.map.HashMap K V S A) :=\n"
     "  ⟨fun m => Commonware.Std.dropAll_quiet m.entries.tail⟩",
     [], "the drop of a map skips an entry"),
    ("std", VECCLONE, "cloneN", "[core.mem.drop_glue elem, M.dropParts (made.map core.mem.drop_glue)]",
     "[M.dropParts (made.map core.mem.drop_glue), core.mem.drop_glue elem]", [],
     "a clone panic of vec![x; n] drops the clones made before x"),
    ("std", VECCLONE, "alloc.vec.from_elem_global", "pure (made ++ [elem]).toArray",
     "pure (elem :: made).toArray", [], "vec![x; n] puts x first"),
    ("std", NUM, "core.num.Usize.next_power_of_two", "self.val.toNat ≤ 2 ^ 63", "self.val.toNat < 2 ^ 63",
     [], "2^63 counts as an overflow"),
    ("std", NUM, "core.num.Usize.saturating_mul", "< 2 ^ 64", "≤ 2 ^ 64", [],
     "a product of exactly 2^64 wraps to 0"),
]


def path_of(module):
    return LEAN / (module.replace(".", "/") + ".lean")


IMPORT = re.compile(r"^(?:public |meta )*import (\S+)", re.M)
# The guard of a generated file (Core/ExtractedGuard.lean) hides instances for the rest of the
# file it runs in. A joined file holds the modules after it too, so a generated module is
# joined without it. The build of the tree checks the guard on the generated files.
GUARD = re.compile(r"^(?:extracted_no_search\b.*|extracted_end|attribute \[-instance\] .*)$", re.M)

# Texts that key_selftest puts in place of the files of some modules.
OVERLAY = {}


def read(module, texts={}):
    """The text of a module of the tree. A check reads each file once, so a run joins the text
    that its key hashed."""
    if module in OVERLAY:
        return OVERLAY[module]
    if module not in texts:
        texts[module] = path_of(module).read_text()
    return texts[module]


def imports(module, cache={}):
    """The imports of a module of the tree, or none for a module outside it."""
    if module not in cache:
        cache[module] = IMPORT.findall(read(module)) if path_of(module).exists() else []
    return cache[module]


def closure(module, seen=None):
    """The modules of the tree that the module imports, directly or not, in dependency order."""
    order, seen = [], set() if seen is None else seen
    for m in imports(module):
        if m not in seen and path_of(m).exists():
            seen.add(m)
            order += closure(m, seen) + [m]
    return order


def below(module, cache={}):
    """The module, when it is in the tree, and every module of the tree it imports, directly or
    not: the modules whose oleans an import of it loads."""
    if module not in cache:
        found = {module} if path_of(module).exists() else set()
        for i in imports(module):
            found |= below(i)
        cache[module] = frozenset(found)
    return cache[module]


def module_of(file):
    return file[: -len(".lean")].replace("/", ".")


def joined(main, target, edit):
    """One Lean file: the modules from the edited one up to main, each in its own section."""
    order = closure(main) + [main]
    inline = [m for m in order if target in below(m)]
    if target not in inline:
        raise SystemExit(f"{target} is not imported by {main}")
    outside = []
    for m in inline:
        for i in imports(m):
            if i not in inline and i not in outside:
                outside.append(i)
    parts = [f"import {i}" for i in outside]
    for m in inline:
        text = read(m)
        if re.search(r"^module\b", text, re.M):
            raise SystemExit(f"{m} uses the module system and cannot be joined")
        if m == target:
            text = edit(text)
        if m.startswith("Commonware.Extracted."):
            text = GUARD.sub("", text)
        parts += [f"section -- {m}", IMPORT.sub("", text), f"end -- {m}"]
    return "\n".join(parts) + "\n"


def replace_once(block, old, new, what):
    """The block with its one occurrence of old replaced, or None when old is missing. An old
    text that occurs more than once is refused: a regeneration can move the first occurrence
    into code that no case reaches, such as the cleanup of an unwinding."""
    count = block.count(old)
    if count > 1:
        raise SystemExit(f"{what}: '{old}' occurs {count} times")
    return block.replace(old, new) if count else None


def edit_block(text, kind, name, old, new):
    """Replace the one occurrence of old inside the declaration of that kind and name, or None
    when the declaration or old is missing (replace_once)."""
    lines = text.split("\n")
    head = re.compile(r"^(?:private |partial |noncomputable |@\[[^\]]*\] )*" + kind + " "
                      + re.escape(name) + r"(?=\s)")
    starts = [i for i, l in enumerate(lines) if head.match(l)]
    if len(starts) > 1:
        raise SystemExit(f"{kind} {name}: found {len(starts)} times")
    if not starts:
        return None
    s = starts[0]
    e = s + 1
    while e < len(lines) and (lines[e] == "" or lines[e][0] in " \t"):
        e += 1
    block = replace_once("\n".join(lines[s:e]) + "\n", old, new, f"{kind} {name}")
    if block is None:
        return None
    return "\n".join(lines[:s] + block[:-1].split("\n") + lines[e:])


def edit_at(text, where, old, new, span):
    """Replace the one occurrence of old inside the one declaration whose text contains where,
    taken together with the span - 1 declarations after it, or None when where or old is
    missing (replace_once). A declaration starts at a line that is not indented and runs over
    the indented and empty lines below it, as in edit_block."""
    lines = text.split("\n")
    starts = [i for i, l in enumerate(lines) if l != "" and l[0] not in " \t"] + [len(lines)]
    blocks = list(zip(starts, starts[1:]))
    hits = [k for k, (s, e) in enumerate(blocks) if where in "\n".join(lines[s:e])]
    if len(hits) > 1:
        raise SystemExit(f"at {where}: found {len(hits)} times")
    if not hits or hits[0] + span > len(blocks):
        return None
    s, e = blocks[hits[0]][0], blocks[hits[0] + span - 1][1]
    block = replace_once("\n".join(lines[s:e]) + "\n", old, new, f"at {where}")
    if block is None:
        return None
    return "\n".join(lines[:s] + block[:-1].split("\n") + lines[e:])


def edit_def(text, name, old, new):
    """Replace the first occurrence of old inside the definition name, which must exist, or
    inside the named instance when name is "instance <name>". The equation lemmas name_eq and
    name_eq_drop of a definition restate its body by rfl, so they take the same edit. A declaration without a
    name, such as an instance, is "at <text>": the one whose text contains <text>. "at+ <text>"
    takes the declaration after it too, for an edit that must change both, such as an instance
    and a lemma about it."""
    if name.startswith("at ") or name.startswith("at+ "):
        span, where = (2, name[4:]) if name.startswith("at+ ") else (1, name[3:])
        edited = edit_at(text, where, old, new, span)
        if edited is None:
            raise SystemExit(f"{name}: missing, or no '{old}' in it")
        return edited
    kind, name = name.split(" ", 1) if name.startswith("instance ") else ("def", name)
    edited = edit_block(text, kind, name, old, new)
    if edited is None:
        raise SystemExit(f"{kind} {name}: missing, or no '{old}' in it")
    edited = edit_block(edited, "theorem", name + "_eq", old, new) or edited
    return edit_block(edited, "theorem", name + "_eq_drop", old, new) or edited


def label_of(name):
    """The short name of a mutant's definition, as the lines of a run print it."""
    parts = name.split(".")
    label = ".".join(parts[-2:]) if parts[-1].startswith("closure_") else parts[-1]
    if name.startswith("at"):
        words = name.split(" ")[1:]
        named = len(words) > 1 and words[0] == "instance" and not words[1].startswith("{")
        label = " ".join(words[:2]) if named else "instance"
    return label


def check():
    """Every mutant's text is in its definition, every mutant that the clause table names is a
    row of MUTANTS, as `<label>: <what it breaks>`, and the classification and the key of the
    verdict cache pass their self-tests. Runs no Lean."""
    bad = []
    texts = {}
    for m in MUTANTS:
        harness, file, name, old, new, what = m[0], m[1], m[2], m[3], m[4], m[-1]
        try:
            text = texts.setdefault(file, (LEAN / file).read_text())
            edit_def(text, name, old, new)
        except (OSError, SystemExit) as e:
            bad.append(f"  {harness}: {label_of(name)}: {what}: {e}")
    bad += classify_selftest() + key_selftest() + edit_selftest()
    rows = {f"{label_of(m[2])}: {m[-1]}" for m in MUTANTS}
    clauses = (LEAN / "Commonware/Differential/Clauses.lean").read_text()
    for named in re.findall(r'mutant := "([^"]*)"', clauses):
        if not named.startswith("none: ") and named not in rows:
            bad.append(f"  Clauses.lean names a mutant that MUTANTS does not hold: {named}")
    print("\n".join(bad + [f"mutants: {len(MUTANTS)}, problems: {len(bad)}"]))
    return 1 if bad else 0


# The line each harness's main prints once it has checked every input, and in its last group
# the number of cases, sequences or checks whose two sides differed.
REPORTS = {
    "pure": r"^cases \d+ mismatches (\d+)$",
    "barrier": r"^cases \d+ mismatches (\d+)$",
    "async": r"^async cases \d+ mismatches (\d+)$",
    "iob": r"^iob cases \d+ mismatches (\d+)$",
    "forward": r"^  forward: \d+ cases, (\d+) mismatches$",
    "trace": r"^traces \d+ operations \d+ checks \d+ failures (\d+)$",
    "std": r"^sequences \d+ mismatches (\d+)$",
    "handle": r"^operations \d+ mismatches (\d+)$",
    "join": r"^operations \d+ mismatches (\d+)$",
}


def classify(harness, src, returncode, out):
    """passes, caught, does not compile, or broken. Caught means a difference the inputs showed:
    the harness finished its report and counted at least one. A run that fails otherwise (an
    error, an exception, a main the edit cut off) saw no difference: broken."""
    if re.search(re.escape(str(src)) + r":\d+:\d+: error", out):
        return "does not compile"
    if returncode == 0:
        return "passes"
    seen = re.findall(REPORTS[harness], out, re.M)
    return "caught" if seen and int(seen[-1]) > 0 else "broken"


def digest(*parts):
    """The sha256 of a sequence of parts, each framed by its length."""
    h = hashlib.sha256()
    for part in parts:
        data = part if isinstance(part, bytes) else str(part).encode()
        h.update(len(data).to_bytes(8, "big") + data)
    return h.hexdigest()


# The functions that only --check runs. No verdict depends on their code.
CHECK_ONLY = {"check", "classify_selftest", "key_selftest", "edit_selftest"}


def judge_code(text):
    """This script without the rows of MUTANTS and the functions of CHECK_ONLY: the code that
    joins, runs and judges a run."""
    cut = [n for n in ast.parse(text).body
           if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "MUTANTS"
                                                for t in n.targets)
           or isinstance(n, ast.FunctionDef) and n.name in CHECK_ONLY]
    lines = text.split("\n")
    for n in sorted(cut, key=lambda n: -n.lineno):
        del lines[n.lineno - 1:n.end_lineno]
    return "\n".join(lines)


def judge_digest(lean):
    """The part of every key that no run chooses: the Lean toolchain, the lake configuration,
    Python and the code of this script."""
    version = subprocess.run([lean, "--version"], cwd=LEAN, check=True, capture_output=True,
                             text=True).stdout
    config = [f"{f}: {(LEAN / f).read_text() if (LEAN / f).exists() else '(none)'}"
              for f in ("lean-toolchain", "lakefile.toml", "lake-manifest.json")]
    return digest(judge_code(Path(__file__).read_text()), version, platform.python_version(),
                  *config)


def source_digest(module, cache={}):
    """The hash of the text of a module of the tree."""
    if module in OVERLAY:
        return digest(OVERLAY[module])
    if module not in cache:
        cache[module] = digest(read(module))
    return cache[module]


def input_digest(arg, work):
    """One argument of a run by name and content: a file, a directory and every file below it,
    or a literal. A path is named relative to the work dir or to this directory, so the work
    dirs of two checks give one key. A link below a directory makes a key no check repeats."""
    if not isinstance(arg, Path):
        return f"literal {arg}"
    name = str(arg)
    for root, shown in ((work, "work"), (HERE, "differential")):
        if arg.is_relative_to(root):
            name = f"{shown}/{arg.relative_to(root)}"
            break
    if arg.is_file():
        return f"file {name} {digest(arg.read_bytes())}"
    if arg.is_dir():
        below_arg = sorted(arg.rglob("*"))
        if any(p.is_symlink() for p in below_arg):
            return f"dir {name} with a link {os.urandom(16).hex()}"
        return f"dir {name} " + digest(*[
            f"{p.relative_to(arg)} {digest(p.read_bytes()) if p.is_file() else 'dir'}"
            for p in below_arg])
    return f"missing {name}"


def key_of(harness, text, inputs, work, judge):
    """The key of a run: the hash of all that its verdict depends on. That is judge
    (judge_digest), the harness whose report is read, the joined text, the text of every module
    whose olean the imports of the joined text load (lake_fresh ties each olean to its text),
    and the inputs (input_digest)."""
    loaded = sorted(set().union(*[below(i) for i in IMPORT.findall(text)]))
    return digest("mutants.py verdict 1", judge, harness, text,
                  len(loaded), *[f"{m} {source_digest(m)}" for m in loaded],
                  len(inputs), *[input_digest(i, work) for i in inputs])


def lake_fresh(lake, modules):
    """Whether lake would build nothing for the oleans of these modules of the tree, so each is
    built from the current text of its module and of every module below it. Also the end of
    lake's output."""
    if not modules:
        return True, ""
    p = subprocess.run(lake + ["build", "--no-build"] + [f"{m}:olean" for m in sorted(modules)],
                       cwd=LEAN, capture_output=True, text=True)
    return p.returncode == 0, (p.stdout + p.stderr)[-1000:]


CACHE = Path(os.environ.get("MUTANTS_CACHE")
             or Path.home() / ".cache" / "commonware-differential" / "mutants")


def held(key):
    """The verdict the cache holds for a key, or None."""
    try:
        entry = json.loads((CACHE / key[:2] / key).read_text())
    except (OSError, ValueError):
        return None
    return entry if isinstance(entry, dict) else None


def keep(key, entry):
    """Store a verdict under its key, or drop the key's entry when entry is None. False when
    the cache cannot be written."""
    path = CACHE / key[:2] / key
    try:
        if entry is None:
            path.unlink(missing_ok=True)
            return True
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{key}.{os.getpid()}")
        tmp.write_text(json.dumps(entry, sort_keys=True) + "\n")
        os.replace(tmp, path)
        return True
    except OSError:
        return False


START = threading.Lock()
IN_FLIGHT = {}
STOP = threading.Event()
SAY = threading.Lock()


def say(line):
    """Print one line at once, whatever thread prints it."""
    with SAY:
        print(line, flush=True)


def proc_bytes(field, path="/proc/meminfo"):
    """A field of a /proc file, in bytes, or None where it cannot be read."""
    try:
        with open(path) as f:
            for line in f:
                if line.startswith(field + ":"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def grows_to(text):
    """The memory a run of a joined file grows to: about 2 GB for the oleans it imports and
    1.2 GB per MB of the text it elaborates."""
    return (2 + 1.2 * len(text) / 2**20) * 2**30


def wait_for_memory(peak):
    """Wait until the memory available covers a new run that grows to peak, what the runs in
    flight may still take, and 2 GB for the rest of the machine. Without /proc/meminfo, no
    wait."""
    told = False
    while not STOP.is_set():
        free = proc_bytes("MemAvailable")
        ahead = sum(max(0.0, top - (proc_bytes("VmRSS", f"/proc/{pid}/status") or top))
                    for pid, (_, top) in list(IN_FLIGHT.items()))
        need = peak + ahead + 2 * 2**30
        if free is None or free >= need:
            return
        if not told:
            say(f"  waiting for memory: {free / 2**30:.1f} GB available, {need / 2**30:.1f} needed")
            told = True
        time.sleep(5)


def run(src, file_text, inputs, env, harness):
    """Run one joined file under its harness: its verdict (classify, or stopped for a run that
    the check ended), its output, its seconds, and its exit code (negative for a signal, None
    for a run that never started). Runs start one at a time, each once the memory is there."""
    src.write_text(file_text)
    with START:
        wait_for_memory(grows_to(file_text))
        if STOP.is_set():
            return "stopped", "", 0.0, None
        begin = time.monotonic()
        p = subprocess.Popen([env["LEAN"], "--run", str(src)] + [str(i) for i in inputs],
                             cwd=LEAN, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True)
        IN_FLIGHT[p.pid] = (p, grows_to(file_text))
        if STOP.is_set():
            p.terminate()
    try:
        stdout, stderr = p.communicate()
    finally:
        IN_FLIGHT.pop(p.pid, None)
    out, seconds = stdout + stderr, time.monotonic() - begin
    if p.returncode < 0 and STOP.is_set():
        return "stopped", out, seconds, p.returncode
    return classify(harness, src, p.returncode, out), out, seconds, p.returncode


def stop(signum, frame):
    """End the check on a signal: no run starts and the runs in flight end. The verdicts kept
    so far stay in the cache."""
    STOP.set()
    for p, _ in list(IN_FLIGHT.values()):
        p.terminate()


def mismatches(harness, out):
    """The count of differences in the harness's report, or None when the run printed none."""
    seen = re.findall(REPORTS[harness], out, re.M)
    return int(seen[-1]) if seen else None


def classify_selftest():
    """The classification on one output of each kind per harness: a finished report that counts
    a difference is caught, one that counts none or no report at all is broken, an error located
    in the joined file does not compile, a run that exits 0 passes."""
    bad = []
    src = "/w/Mutant-0.lean"
    shapes = {
        "pure": "cases 9 mismatches {}", "barrier": "cases 9 mismatches {}",
        "async": "async cases 9 mismatches {}", "iob": "iob cases 9 mismatches {}",
        "forward": "  forward: 9 cases, {} mismatches",
        "trace": "traces 9 operations 9 checks 9 failures {}",
        "std": "sequences 9 mismatches {}", "handle": "operations 9 mismatches {}",
        "join": "operations 9 mismatches {}",
    }
    for harness, shape in shapes.items():
        runs = [
            (1, "  x: 9 cases, 2 mismatches\n" + shape.format(2), "caught"),
            (1, shape.format(0), "broken"),
            (1, "uncaught exception: unknown declaration 'main'", "broken"),
            (1, "  x: 9 cases, 2 mismatches", "broken"),
            (1, src + ":3:4: error: unknown identifier", "does not compile"),
            (0, shape.format(0), "passes"),
        ]
        for rc, out, want in runs:
            got = classify(harness, src, rc, out)
            if got != want:
                bad.append(f"  classify {harness}: {out!r} gave {got}, not {want}")
    return bad


def key_selftest():
    """The key of the first mutant of each harness whose edit applies, against an edit of each
    thing its verdict depends on. An edit of a module the joined file imports, of a module below
    one, of a module joined into the file, of an input file, of the mutation and of the code of
    this script each change the key, and so does a file added to an input directory. An edit of
    a module that no harness loads keeps it, and so do the same inputs in another work dir, a
    row added to MUTANTS and an edit of the code that only --check runs. A link below an input
    directory makes a key that no check repeats."""
    bad = []
    code = Path(__file__).read_text()
    row = '    ("std", COLL, "x", "y", "z", [], "a row added"),\n'
    if judge_code(code.replace("\nMUTANTS = [\n", "\nMUTANTS = [\n" + row, 1)) != judge_code(code):
        bad.append("  key: a row added to MUTANTS changes the key of every run")
    if judge_code(code.replace("def classify(", "def classify_(", 1)) == judge_code(code):
        bad.append("  key: an edit of the code that judges keeps the key")
    if judge_code(code.replace("problems: {len(bad)}", "problems {len(bad)}", 1)) != judge_code(code):
        bad.append("  key: an edit of the code that only --check runs changes the key of every run")
    tree = {module_of(str(p.relative_to(LEAN))) for p in (LEAN / "Commonware").rglob("*.lean")}
    unloaded = sorted(tree - set().union(*[below(h[0]) for h in HARNESSES.values()]))
    firsts = {}
    for m in MUTANTS:
        try:
            if m[0] not in firsts and edit_def((LEAN / m[1]).read_text(), *m[2:5]):
                firsts[m[0]] = m
        except SystemExit:
            pass
    with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as other:
        for harness, m in firsts.items():
            main, target = HARNESSES[harness][0], module_of(m[1])
            works = [Path(one) / harness, Path(other) / harness]
            files = []
            for work in works:
                for i in HARNESSES[harness][1](work, m):
                    if isinstance(i, Path) and i.is_relative_to(work):
                        f = i if i.suffix else i / "case.txt"
                        f.parent.mkdir(parents=True, exist_ok=True)
                        f.write_text("case\n")
                        files.append(f)

            def key(new=m[4], work=works[0]):
                text = joined(main, target, lambda t: edit_def(t, m[2], m[3], new))
                return key_of(harness, text, HARNESSES[harness][1](work, m), work, "judge")

            k0 = key()
            text = joined(main, target, lambda t: edit_def(t, m[2], m[3], m[4]))
            direct = sorted({i for i in IMPORT.findall(text) if path_of(i).exists()})
            deep = sorted(set().union(*[below(i) for i in direct]) - set(direct))
            inline = [x for x in closure(main) + [main] if x != target and target in below(x)]
            for what, mods, moves in (("a module the joined file imports", direct, True),
                                      ("a module below one", deep, True),
                                      ("a module joined into the file", inline, True),
                                      ("the edited module", [target], True),
                                      ("a module no harness loads", unloaded, False)):
                if not mods:
                    bad.append(f"  key {harness}: no {what} to edit")
                    continue
                OVERLAY[mods[0]] = read(mods[0]) + "\n-- an edit\n"
                if (key() != k0) != moves:
                    bad.append(f"  key {harness}: an edit of {what} ({mods[0]}) "
                               + ("keeps" if moves else "changes") + " the key")
                del OVERLAY[mods[0]]
            if not files:
                bad.append(f"  key {harness}: no input file to edit")
            else:
                files[0].write_text("case 2\n")
                if key() == k0:
                    bad.append(f"  key {harness}: an edit of the input {files[0].name} keeps it")
                files[0].write_text("case\n")
            folders = [f.parent for f in files
                       if f.name == "case.txt" and f.is_relative_to(works[0])]
            if folders:
                (folders[0] / "z.txt").write_text("case\n")
                if key() == k0:
                    bad.append(f"  key {harness}: a file added to {folders[0].name} keeps it")
                (folders[0] / "z.txt").unlink()
                (folders[0] / "link.txt").symlink_to(files[0])
                if key() == key():
                    bad.append(f"  key {harness}: a link below {folders[0].name} repeats a key")
                (folders[0] / "link.txt").unlink()
            if key(m[4] + " ") == k0:
                bad.append(f"  key {harness}: an edit of the mutation keeps the key")
            if key(work=works[1]) != k0:
                bad.append(f"  key {harness}: the same inputs in another work dir change the key")
            if key() != k0:
                bad.append(f"  key {harness}: no edit changes the key")
    return bad


def edit_selftest():
    """An edit refuses an old text that occurs twice in its declaration, so a row never edits
    an occurrence that the cases may not reach."""
    text = "def f (x : Nat) : Nat :=\n  let a := x\n  let a := x\n  a\n"
    try:
        edit_def(text, "f", "let a := x", "let a := 0")
    except SystemExit:
        return []
    return ["  edit: an old text that occurs twice in its declaration was replaced"]


def broken(work, jobs, env):
    """Per harness, one run whose edited module ends in #exit, which cuts off the harness's main:
    no input runs, so the run must be broken, never caught."""
    firsts = {}
    for m in MUTANTS:
        firsts.setdefault(m[0], m)
    def one(m):
        text = joined(HARNESSES[m[0]][0], module_of(m[1]), lambda t: t + "\n#exit\n")
        return run(work / f"Broken-{m[0]}.lean", text, HARNESSES[m[0]][1](work, m), env, m[0])
    with ThreadPoolExecutor(jobs) as pool:
        results = list(pool.map(one, firsts.values()))
    failed = False
    for harness, (status, out, _, _) in zip(firsts, results):
        print(f"  {harness}: a run cut before its main: {status}")
        if status != "broken":
            failed = True
            print("    " + out[-800:].replace("\n", "\n    "))
    return 1 if failed else 0


class Run:
    """One run of the check: a joined file, unedited (row None) or edited by a row of MUTANTS,
    on its inputs. key, size and text_digest are set before any run starts."""

    def __init__(self, name, harness, file, row, inputs):
        self.name, self.harness, self.file, self.row, self.inputs = name, harness, file, row, inputs

    def text(self):
        if self.row is None:
            return joined(HARNESSES[self.harness][0], module_of(self.file), lambda t: t)
        name, old, new = self.row[2:5]
        return joined(HARNESSES[self.harness][0], module_of(self.file),
                      lambda t: edit_def(t, name, old, new))

    def line(self, verdict):
        if self.row is None:
            return f"  {self.harness}: unedited {self.file}: {verdict}"
        return f"  {self.harness}: {verdict}: {label_of(self.row[2])}: {self.row[-1]}"


def judge(runs, want, jobs, env, work, use):
    """Each run with its verdict, as soon as it is known: (run, verdict, mismatches, output,
    seconds, exited, note). With use, a run whose key holds the verdict want takes it from the
    cache, with seconds None. The other runs run, largest joined file first, jobs at a time. The
    note of a run that a signal ended, such as the kernel's when memory runs out, names it."""
    todo = []
    for r in runs:
        entry = held(r.key) if use else None
        if entry is not None and entry.get("verdict") == want:
            yield r, want, entry.get("mismatches"), "", None, True, f"cached {r.key[:12]}"
        else:
            todo.append(r)
    todo.sort(key=lambda r: -r.size)

    def one(r):
        if STOP.is_set():
            return "stopped", "", 0.0, None
        text = r.text()
        assert digest(text) == r.text_digest, f"{r.name}: the joined text changed in the check"
        return run(work / f"{r.name}.lean", text, r.inputs, env, r.harness)

    with ThreadPoolExecutor(jobs) as pool:
        futures = {pool.submit(one, r): r for r in todo}
        for done, f in enumerate(as_completed(futures), 1):
            r = futures[f]
            verdict, out, seconds, code = f.result()
            exited = code is not None and code >= 0
            killed = "" if exited or verdict == "stopped" else f", ended by signal {-code}"
            yield (r, verdict, mismatches(r.harness, out), out, seconds, exited,
                   f"{seconds:.0f} s{killed}, {done} of {len(todo)} judged")


def main():
    args = sys.argv[1:]
    if args == ["--check"]:
        return check()
    jobs, use = int(os.environ.get("MUTANTS_JOBS") or 3), not os.environ.get("MUTANTS_NO_CACHE")
    while args[:1] in (["-j"], ["--no-cache"]):
        if args[0] == "-j":
            jobs, args = int(args[1]), args[2:]
        else:
            use, args = False, args[1:]
    work = Path(args[0]).resolve()
    only = set(args[1:])
    lake = os.environ.get("LAKE", "lake").split()
    # The lean and the search path that lake would use. Lean then runs without lake.
    found = subprocess.run(lake + ["env", "sh", "-c", 'printf "%s\n%s" "$LEAN_PATH" "$(command -v lean)"'],
                           cwd=LEAN, check=True, capture_output=True, text=True).stdout
    path, lean = found.strip().split("\n")
    env = dict(os.environ, LEAN_PATH=path, LEAN=lean)
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, stop)
    if only == {"--broken"}:
        return broken(work, jobs, env)
    chosen = [m for m in MUTANTS if not only or m[0] in only or m[2] in only]

    # Each joined file runs unedited first, on every input its mutants read.
    bases = {}
    for m in chosen:
        inputs = bases.setdefault((m[0], m[1]), [])
        inputs += [i for i in HARNESSES[m[0]][1](work, m) if i not in inputs]
    unedited = [Run(f"Base-{k}", h, f, None, i) for k, ((h, f), i) in enumerate(bases.items())]
    mutants = [Run(f"Mutant-{k}", m[0], m[1], m, HARNESSES[m[0]][1](work, m))
               for k, m in enumerate(chosen)]
    judge_part = judge_digest(lean)
    for r in unedited + mutants:
        text = r.text()
        r.size, r.text_digest = len(text), digest(text)
        r.key = key_of(r.harness, text, r.inputs, work, judge_part)
        r.imports = {i for i in IMPORT.findall(text) if path_of(i).exists()}

    # A key names each imported olean by the text of its module, which holds only for oleans
    # that lake would not build again.
    fresh, why = lake_fresh(lake, set().union(*[r.imports for r in unedited + mutants]))
    cache = ("on" if use else "audit (--no-cache)") if fresh else "off"
    say(f"mutants {len(mutants)}, unedited files {len(unedited)}, jobs {jobs}, cache {CACHE}: "
        + cache)
    if not fresh:
        say("  lake would build some imported modules first:\n    " + why.replace("\n", "\n    "))
    writes, disagree, stopped = fresh, 0, False
    count = {}

    def settle(r, verdict, n, seconds, exited, want):
        """Count a verdict, and keep a judged one under its key when it is the verdict the run
        needs and the run exited by itself. In an audit, a verdict that differs from the one the
        cache holds for its key is a disagreement: the key missed something."""
        nonlocal writes, disagree
        kind = ("unedited files" if r.row is None else "mutants",
                "cached" if seconds is None else "judged")
        count[kind] = count.get(kind, 0) + 1
        if seconds is None or not writes or not exited:
            return
        entry, kept = held(r.key), None
        was = None if entry is None else (entry.get("verdict"), entry.get("mismatches"))
        if not use and was is not None and was != (verdict, n):
            disagree += 1
            say(f"  cache disagrees: {r.key[:12]} holds {was[0]} with {was[1]} mismatches, "
                f"the run gave {verdict} with {n}")
        elif verdict != want:
            return
        if verdict == want:
            kept = {"verdict": verdict, "mismatches": n, "line": r.line(verdict),
                    "seconds": round(seconds),
                    "judged": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        if not keep(r.key, kept):
            writes = False
            say(f"  cache not written: {CACHE}: the check goes on without it")

    failed = False
    for r, verdict, n, out, seconds, exited, note in judge(unedited, "passes", jobs, env, work,
                                                          use and fresh):
        if verdict == "stopped":
            stopped = True
            continue
        say(f"{r.line(verdict)} ({note})")
        settle(r, verdict, n, seconds, exited, "passes")
        if verdict != "passes":
            failed = True
            say("    " + out[-2000:].replace("\n", "\n    "))
    if failed or stopped:
        say("stopped: the next check goes on from the verdicts kept" if stopped else
            "an unedited joined file fails: no mutant runs")
        return 1

    score = {m[0]: (0, 0) for m in chosen}
    for r, verdict, n, out, seconds, exited, note in judge(mutants, "caught", jobs, env, work,
                                                          use and fresh):
        if verdict == "stopped":
            stopped = True
            continue
        caught, total = score[r.harness]
        score[r.harness] = (caught + (verdict == "caught"), total + 1)
        shown = "no report" if n is None else f"{n} mismatches"
        say(f"{r.line(verdict)} ({shown}, {note})")
        settle(r, verdict, n, seconds, exited, "caught")
        if verdict != "caught":
            failed = True
            say("    " + out[-1500:].replace("\n", "\n    "))
    totals = (("mutants", len(mutants)), ("unedited files", len(unedited)))
    say("; ".join(f"{kind} {total}: judged {count.get((kind, 'judged'), 0)}, "
                  f"cached {count.get((kind, 'cached'), 0)}" for kind, total in totals))
    if stopped:
        say("stopped: the next check goes on from the verdicts kept")
        return 1
    say("mutation score: " + ", ".join(f"{h} {c}/{t}" for h, (c, t) in score.items()))
    return 1 if failed or disagree else 0


if __name__ == "__main__":
    sys.exit(main())
