# Hypothesis bundles

Printed by #check_bundles in Commonware.Proofs.BundleRegistry.
The rule is in Commonware/Core/BundleGuard.lean.
44 bundles. 0 items fail, 44 are pending, 86 pass by an exception. 301 unmarked candidates.

## Commonware.Glue.DropsAs
class, Commonware/Glue/Drop.lean:152, use sites: 4
assumes, no body:
  core.marker.Destruct.drop_glue at Commonware.Std.instDestructUnknown (trait method, uninterpreted at this instance)
      field eq; use sites: 4, field eq, first Commonware.Glue.drop_glue_eq

## Commonware.LawProof.OwnerDropsRun
class, Commonware/LawProof/WithinCalc.lean:103, use sites: 280
assumes, no body:
  Commonware.RawBytes.OwnerDrops.dropOwner (trait method, the instance is a variable)
      field run; use sites: 1, field run, first Commonware.LawProof.ownerDropsOver_run
  Commonware.RawBytes.OwnerDrops.dropOwner at Commonware.RawBytes.callerOwners (trait method, uninterpreted at this instance)
      use sites: 279, field run, first Commonware.Buf.append_within

## Commonware.Proofs.FixedJournal.ClearLaws
structure, Commonware/Proofs/FixedJournalEnv.lean:331, use sites: 12
assumes, no body:
  Commonware.Std.Opaque.pick.«Blob::read_at_buf is not modelled» (opaque constant or axiom)
      use sites: 12, field writer_open_spec, first Commonware.Proofs.FixedJournal.ClearLaws.blob_cache
  Commonware.Std.Opaque.pick.«Blob::read_many» (opaque constant or axiom)
      use sites: 12, field writer_open_spec, first Commonware.Proofs.FixedJournal.ClearLaws.blob_cache
  core.convert.Into.into (trait method, the instance is a variable)
      use sites: 12, field writer_open_spec, first Commonware.Proofs.FixedJournal.ClearLaws.blob_cache
exceptions:
  Commonware.Buf.ioBytes: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      use sites: 12, field writer_open_spec, first Commonware.Proofs.FixedJournal.ClearLaws.blob_cache
  Commonware.Buf.readOut: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      use sites: 12, field writer_open_spec, first Commonware.Proofs.FixedJournal.ClearLaws.blob_cache
pending:
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open: 2026-11-29, journal. writer_open_spec is about the generated Writer::open
      use sites: 12, field writer_open_spec, first Commonware.Proofs.FixedJournal.ClearLaws.blob_cache
  core.clone.Clone.clone at commonware_runtime.«commonware_runtime::utils::buffer::paged::cache::{impl#13}»: 2026-11-29, journal. generated from cache.rs now: the fields clone_pure, drop_cache
      use sites: 12, field clone_pure, first Commonware.Proofs.FixedJournal.ClearLaws.blob_cache
  core.marker.Destruct.drop_glue at commonware_runtime.utils.buffer.paged.cache.CacheRef.instDestruct: 2026-11-29, journal. generated from cache.rs now: the fields clone_pure, drop_cache
      use sites: 12, field drop_cache, first Commonware.Proofs.FixedJournal.ClearLaws.blob_cache
  core.option.Option.unwrap_or: 2026-11-29, journal. Std defines these now: unwrap_or_eq
      use sites: 12, field unwrap_or_eq, first Commonware.Proofs.FixedJournal.ClearLaws.blob_cache

## Commonware.Proofs.FixedJournal.CommitRest
definition, Commonware/Proofs/FixedJournalEnv.lean:193, use sites: 4
assumes, no body:
  Commonware.Std.Opaque.pick.«Blob::read_at_buf is not modelled» (opaque constant or axiom)
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
  Commonware.Std.Opaque.pick.«Blob::read_many» (opaque constant or axiom)
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
  core.convert.Into.into (trait method, the instance is a variable)
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
exceptions:
  Commonware.Buf.ioBytes: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
  Commonware.Buf.readOut: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
  Commonware.RawBytes.Kind.count?: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
  Commonware.RawBytes.instDecidableEqBytes: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
  Commonware.RawBytes.instDecidableEqKind: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
  Commonware.Std.Collections.find: pure functions on the entry list of a map or set value: they say what the value holds
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
  Commonware.Std.Collections.insertEntry: pure functions on the entry list of a map or set value: they say what the value holds
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
  Commonware.Std.beBytes: pure functions on bytes: the number that big-endian bytes denote, and back
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
  Commonware.Std.beValue: pure functions on bytes: the number that big-endian bytes denote, and back
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
  Commonware.Std.crc32: pure function on bytes: the CRC-32C checksum of a byte string
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest
pending:
  commonware_storage.metadata.storage.Metadata.sync.closure_0: 2026-11-29, journal. taken at the real contract: prove it there
      use sites: 4, field body, first Commonware.Proofs.FixedJournal.commit_rest

## Commonware.Proofs.FixedJournal.Guards
structure, Commonware/Proofs/FixedJournalRepairEnv.lean:64, use sites: 13

## Commonware.Proofs.FixedJournal.R3W.PagedLocal
definition, Commonware/Proofs/FixedJournalR3WriterSync.lean:45, use sites: 2
assumes, no body:
  Commonware.Std.Opaque.pick.«Blob::read_at_buf is not modelled» (opaque constant or axiom)
      field body; use sites: 2, field body, first Commonware.Proofs.FixedJournal.R3W.sync_tracked
  Commonware.Std.Opaque.pick.«Blob::read_many» (opaque constant or axiom)
      field body; use sites: 2, field body, first Commonware.Proofs.FixedJournal.R3W.sync_tracked
  core.convert.Into.into (trait method, the instance is a variable)
      field body; use sites: 2, field body, first Commonware.Proofs.FixedJournal.R3W.sync_tracked
exceptions:
  Commonware.Buf.ioBytes: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      field body; use sites: 2, field body, first Commonware.Proofs.FixedJournal.R3W.sync_tracked
  Commonware.Buf.readOut: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      field body; use sites: 2, field body, first Commonware.Proofs.FixedJournal.R3W.sync_tracked
  Commonware.RawBytes.Kind.count?: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      field body; use sites: 2, field body, first Commonware.Proofs.FixedJournal.R3W.sync_tracked
  Commonware.RawBytes.instDecidableEqBytes: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      field body; use sites: 2, field body, first Commonware.Proofs.FixedJournal.R3W.sync_tracked
  Commonware.RawBytes.instDecidableEqKind: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      field body; use sites: 2, field body, first Commonware.Proofs.FixedJournal.R3W.sync_tracked
pending:
  commonware_runtime.utils.buffer.paged.writer.Writer.sync.closure_0: 2026-11-30, paged. footprint theorems for sync, truncate and open, with nothing pending after an error return
      field body; use sites: 2, field body, first Commonware.Proofs.FixedJournal.R3W.sync_tracked
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open.closure_0: 2026-11-30, paged. footprint theorems for sync, truncate and open, with nothing pending after an error return
      field body; use sites: 2, field body, first Commonware.Proofs.FixedJournal.R3W.sync_tracked
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate.closure_0: 2026-11-30, paged. footprint theorems for sync, truncate and open, with nothing pending after an error return
      field body; use sites: 2, field body, first Commonware.Proofs.FixedJournal.R3W.sync_tracked

## Commonware.Proofs.FixedJournal.RealOps.ClearOpen
structure, Commonware/Proofs/FixedJournalLawsRealOpsSum.lean:41, use sites: 2
assumes, no body:
  Commonware.Std.Opaque.pick.«Blob::read_at_buf is not modelled» (opaque constant or axiom)
      field writer_open_spec; use sites: 2, field writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.clearLaws_h
  Commonware.Std.Opaque.pick.«Blob::read_many» (opaque constant or axiom)
      field writer_open_spec; use sites: 2, field writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.clearLaws_h
  core.convert.Into.into (trait method, the instance is a variable)
      field writer_open_spec; use sites: 2, field writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.clearLaws_h
exceptions:
  Commonware.Buf.ioBytes: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      field writer_open_spec; use sites: 2, field writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.clearLaws_h
  Commonware.Buf.readOut: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      field writer_open_spec; use sites: 2, field writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.clearLaws_h
pending:
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open: 2026-11-29, journal. the field of ClearLaws about the generated Writer::open, not proved
      field writer_open_spec; use sites: 2, field writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.clearLaws_h
  core.clone.Clone.clone at commonware_runtime.«commonware_runtime::utils::buffer::paged::cache::{impl#13}»: 2026-11-29, journal. generated from cache.rs now: the fields clone_pure, drop_cache
      field clone_pure; use sites: 2, field clone_pure, first Commonware.Proofs.FixedJournal.RealOps.clearLaws_h
  core.marker.Destruct.drop_glue at commonware_runtime.utils.buffer.paged.cache.CacheRef.instDestruct: 2026-11-29, journal. generated from cache.rs now: the fields clone_pure, drop_cache
      field drop_cache; use sites: 2, field drop_cache, first Commonware.Proofs.FixedJournal.RealOps.clearLaws_h
  core.option.Option.unwrap_or: 2026-11-29, journal. Std defines these now: unwrap_or_eq
      field unwrap_or_eq; use sites: 2, field unwrap_or_eq, first Commonware.Proofs.FixedJournal.RealOps.clearLaws_h

## Commonware.Proofs.FixedJournal.RealOps.RepairOpen
structure, Commonware/Proofs/FixedJournalLawsRealOpsSum.lean:102, use sites: 2
assumes, no body:
  Commonware.Std.Opaque.pick.«Blob::read_at_buf is not modelled» (opaque constant or axiom)
      field sync_spec, truncate_spec, writer_open_spec; use sites: 2, field sync_spec, truncate_spec, writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.repairLaws_h
  Commonware.Std.Opaque.pick.«Blob::read_many» (opaque constant or axiom)
      field sync_spec, truncate_spec, writer_open_spec; use sites: 2, field sync_spec, truncate_spec, writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.repairLaws_h
  core.convert.Into.into (trait method, the instance is a variable)
      field sync_spec, truncate_spec, writer_open_spec; use sites: 2, field sync_spec, truncate_spec, writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.repairLaws_h
exceptions:
  Commonware.Buf.ioBytes: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      field sync_spec, truncate_spec, writer_open_spec; use sites: 2, field sync_spec, truncate_spec, writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.repairLaws_h
  Commonware.Buf.readOut: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      field sync_spec, truncate_spec, writer_open_spec; use sites: 2, field sync_spec, truncate_spec, writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.repairLaws_h
pending:
  commonware_runtime.utils.buffer.paged.writer.Writer.sync: 2026-11-29, journal. the fields of RepairLaws about the generated paged writer, not proved
      field sync_spec; use sites: 2, field sync_spec, first Commonware.Proofs.FixedJournal.RealOps.repairLaws_h
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open: 2026-11-29, journal. the fields of RepairLaws about the generated paged writer, not proved
      field writer_open_spec; use sites: 2, field writer_open_spec, first Commonware.Proofs.FixedJournal.RealOps.repairLaws_h
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate: 2026-11-29, journal. the fields of RepairLaws about the generated paged writer, not proved
      field truncate_spec; use sites: 2, field truncate_spec, first Commonware.Proofs.FixedJournal.RealOps.repairLaws_h
  core.bool.Bool.then_some: 2026-11-29, journal. Std defines these now: then_some_eq
      field then_some_eq; use sites: 2, field then_some_eq, first Commonware.Proofs.FixedJournal.RealOps.repairLaws_h

## Commonware.Proofs.FixedJournal.Recover.Guards
structure, Commonware/Proofs/FixedJournalRecoverEnv.lean:168, use sites: 4

## Commonware.Proofs.FixedJournal.Recover.OpenLaws
structure, Commonware/Proofs/FixedJournalRecoverEnv.lean:289, use sites: 2
assumes, no body:
  commonware_runtime.Storage.open (trait method, the instance is a variable)
      use sites: 2, field open_blob_spec, first Commonware.Proofs.FixedJournal.Recover.drop_if_then
  commonware_runtime.Storage.scan (trait method, the instance is a variable)
      use sites: 2, field scan_spec, first Commonware.Proofs.FixedJournal.Recover.drop_if_then
  core.marker.Destruct.drop_glue (trait method, the instance is a variable)
      use sites: 2, field drop_spec, first Commonware.Proofs.FixedJournal.Recover.drop_if_then
exceptions:
  Commonware.Std.beBytes: pure functions on bytes: the number that big-endian bytes denote, and back
      field open_blob_spec; use sites: 2, field open_blob_spec, first Commonware.Proofs.FixedJournal.Recover.drop_if_then
  Commonware.Std.beValue: pure functions on bytes: the number that big-endian bytes denote, and back
      field open_blob_spec; use sites: 2, field open_blob_spec, first Commonware.Proofs.FixedJournal.Recover.drop_if_then
pending:
  commonware_runtime.utils.buffer.paged.writer.Writer.recoverable_prefix_len_at_most: 2026-11-29, journal. laws about the generated paged writer and a std model with a body
      use sites: 2, field scan_prefix_spec, first Commonware.Proofs.FixedJournal.Recover.drop_if_then
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open: 2026-11-29, journal. laws about the generated paged writer and a std model with a body
      use sites: 2, field writer_open_spec, first Commonware.Proofs.FixedJournal.Recover.drop_if_then
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate: 2026-11-29, journal. laws about the generated paged writer and a std model with a body
      use sites: 2, field truncate_spec, first Commonware.Proofs.FixedJournal.Recover.drop_if_then

## Commonware.Proofs.FixedJournal.RepairLaws
structure, Commonware/Proofs/FixedJournalRepairEnv.lean:93, use sites: 2
assumes, no body:
  Commonware.Std.Opaque.pick.«Blob::read_at_buf is not modelled» (opaque constant or axiom)
      use sites: 2, field sync_spec, truncate_spec, writer_open_spec, first Commonware.Proofs.FixedJournal.open_recovery_keep
  Commonware.Std.Opaque.pick.«Blob::read_many» (opaque constant or axiom)
      use sites: 2, field sync_spec, truncate_spec, writer_open_spec, first Commonware.Proofs.FixedJournal.open_recovery_keep
  core.convert.Into.into (trait method, the instance is a variable)
      use sites: 2, field sync_spec, truncate_spec, writer_open_spec, first Commonware.Proofs.FixedJournal.open_recovery_keep
exceptions:
  Commonware.Buf.ioBytes: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      use sites: 2, field sync_spec, truncate_spec, writer_open_spec, first Commonware.Proofs.FixedJournal.open_recovery_keep
  Commonware.Buf.readOut: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      use sites: 2, field sync_spec, truncate_spec, writer_open_spec, first Commonware.Proofs.FixedJournal.open_recovery_keep
  Commonware.Std.beBytes: pure functions on bytes: the number that big-endian bytes denote, and back
      field open_blob_spec, remove_blob_spec; use sites: 2, field open_blob_spec, remove_blob_spec, first Commonware.Proofs.FixedJournal.open_recovery_keep
pending:
  commonware_runtime.utils.buffer.paged.writer.Writer.size: 2026-11-29, journal. laws about the generated paged writer: prove them from its proofs
      use sites: 2, field size_pure, first Commonware.Proofs.FixedJournal.open_recovery_keep
  commonware_runtime.utils.buffer.paged.writer.Writer.sync: 2026-11-29, journal. laws about the generated paged writer: prove them from its proofs
      use sites: 2, field sync_spec, first Commonware.Proofs.FixedJournal.open_recovery_keep
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.open: 2026-11-29, journal. laws about the generated paged writer: prove them from its proofs
      use sites: 2, field writer_open_spec, first Commonware.Proofs.FixedJournal.open_recovery_keep
  commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate: 2026-11-29, journal. laws about the generated paged writer: prove them from its proofs
      use sites: 2, field truncate_spec, first Commonware.Proofs.FixedJournal.open_recovery_keep
  core.bool.Bool.then_some: 2026-11-29, journal. Std defines these now: then_some_eq
      use sites: 2, field then_some_eq, first Commonware.Proofs.FixedJournal.open_recovery_keep
  core.marker.Destruct.drop_glue at Commonware.Std.instDestructArc: 2026-12-02, journal. drop_blob_spec is the drop of the counted Arc of a blob handle: drop_blob_spec_h proves it at
    the model storage
      use sites: 2, field drop_blob_spec, first Commonware.Proofs.FixedJournal.open_recovery_keep

## Commonware.Proofs.FixedJournal.SyncFrame
definition, Commonware/Proofs/FixedJournalEnv.lean:171, use sites: 3
assumes, no body:
  Commonware.Std.Opaque.pick.«Blob::read_at_buf is not modelled» (opaque constant or axiom)
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
  Commonware.Std.Opaque.pick.«Blob::read_many» (opaque constant or axiom)
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
  core.convert.Into.into (trait method, the instance is a variable)
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
exceptions:
  Commonware.Buf.ioBytes: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
  Commonware.Buf.readOut: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
  Commonware.RawBytes.Kind.count?: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
  Commonware.RawBytes.instDecidableEqBytes: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
  Commonware.RawBytes.instDecidableEqKind: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
  Commonware.Std.Collections.find: pure functions on the entry list of a map or set value: they say what the value holds
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
  Commonware.Std.Collections.insertEntry: pure functions on the entry list of a map or set value: they say what the value holds
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
  Commonware.Std.beBytes: pure functions on bytes: the number that big-endian bytes denote, and back
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
  Commonware.Std.beValue: pure functions on bytes: the number that big-endian bytes denote, and back
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
  Commonware.Std.crc32: pure function on bytes: the CRC-32C checksum of a byte string
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame
pending:
  commonware_storage.metadata.storage.Metadata.sync.closure_0: 2026-11-29, journal. taken at the real contract: syncFrame_la proves it there
      use sites: 3, field body, first Commonware.Proofs.FixedJournal.commit_frame

## Commonware.Proofs.FixedRecovery.IterModel
structure, Commonware/Proofs/FixedRecoveryWalk.lean:48, use sites: 5
pending:
  core.iter.traits.collect.IntoIterator.into_iter at core.iter.instIntoIteratorIter: 2026-11-29, journal. taken at the Std models as a field of WalkHyps: iter_model proves it
      use sites: 5, field into_eq, first Commonware.Proofs.FixedRecovery.WalkHyps
  core.iter.traits.iterator.Iterator.next at instIteratorRangeInclusiveOfOrdOfStep: 2026-11-29, journal. taken at the Std models as a field of WalkHyps: iter_model proves it
      use sites: 5, field next_eq, first Commonware.Proofs.FixedRecovery.WalkHyps
  core.ops.range.RangeInclusive.new: 2026-11-29, journal. taken at the Std models as a field of WalkHyps: iter_model proves it
      use sites: 5, field new_eq, first Commonware.Proofs.FixedRecovery.WalkHyps
  core.option.Option_RefT.copied: 2026-11-29, journal. taken at the Std models as a field of WalkHyps: iter_model proves it
      use sites: 5, field copied_eq, first Commonware.Proofs.FixedRecovery.WalkHyps

## Commonware.Proofs.FixedRecovery.KeysModel
definition, Commonware/Proofs/FixedRecoveryWalk.lean:64, use sites: 5
pending:
  alloc.collections.btree.map.BTreeMap.keys: 2026-11-29, journal. taken at the Std models as a field of WalkHyps: keys_model proves it
      use sites: 5, field body, first Commonware.Proofs.FixedRecovery.WalkHyps
  core.iter.traits.double_ended.DoubleEndedIterator.next_back at instDoubleEndedIteratorKeys: 2026-11-29, journal. taken at the Std models as a field of WalkHyps: keys_model proves it
      use sites: 5, field body, first Commonware.Proofs.FixedRecovery.WalkHyps
  core.iter.traits.iterator.Iterator.next at instIteratorKeys: 2026-11-29, journal. taken at the Std models as a field of WalkHyps: keys_model proves it
      use sites: 5, field body, first Commonware.Proofs.FixedRecovery.WalkHyps

## Commonware.Proofs.FixedRecovery.SizeModel
definition, Commonware/Proofs/FixedRecoveryFill.lean:160, use sites: 10
pending:
  commonware_runtime.utils.buffer.paged.writer.Writer.size: 2026-11-29, journal. Writer::size is generated now: prove the size model
      use sites: 10, field body, first Commonware.Proofs.FixedRecovery.SizedIn.of_model

## Commonware.Proofs.FixedRecovery.SizedIn
definition, Commonware/Proofs/FixedRecoveryFill.lean:184, use sites: 9
exceptions:
  Commonware.Std.BTreeMapModel.lookup: pure functions on the entry list of a map or set value: they say what the value holds
      field body; use sites: 9, field body, first Commonware.Proofs.FixedJournal.open_selection_corruption
pending:
  commonware_runtime.utils.buffer.paged.writer.Writer.size: 2026-11-29, journal. Writer::size is generated now: prove the size model
      field body; use sites: 9, field body, first Commonware.Proofs.FixedJournal.open_selection_corruption

## Commonware.Proofs.FixedRecovery.StrModel
definition, Commonware/Proofs/FixedRecoveryBounds.lean:43, use sites: 0

## Commonware.Proofs.FixedRecovery.WalkHyps
structure, Commonware/Proofs/FixedRecoveryWalk.lean:159, use sites: 2
assumes, no body:
  commonware_codec.codec.FixedSize.SIZE (trait method, the instance is a variable)
      field item; use sites: 2, field item, first Commonware.Proofs.FixedRecovery.WalkHyps.on

## Commonware.Proofs.FixedRecovery.WalkHypsOn
structure, Commonware/Proofs/FixedRecoveryWalk.lean:181, use sites: 1
assumes, no body:
  commonware_codec.codec.FixedSize.SIZE (trait method, the instance is a variable)
      field item; use sites: 1, field item, first Commonware.Proofs.FixedRecovery.recover_by_walking_lengths_of_models_on

## Commonware.Proofs.FixedRecovery.WriterSize
definition, Commonware/Proofs/FixedRecoveryWalk.lean:386, use sites: 4

## Commonware.Proofs.Interface.Buf.Spec
structure, Commonware/Proofs/Interface/BufClauses.lean:81, use sites: 7
exceptions:
  commonware_runtime.iobuf.buf.IoBuf.AsRef_Slice.as_ref: the public functions of the buffer types by which a clause names the bytes of a held buffer
    (Held.Shows: Buf.HoldsBuf, Buf.Holds, Interface/BufSpec.lean): what a caller observes
      field own_shows; use sites: 7, field own_shows, first Commonware.Proofs.Interface.Buf.Real.appendDropsSecond_no_spec
  commonware_runtime.iobuf.bufs.IoBufs.coalesce: the public functions of the buffer types by which a clause names the bytes of a held buffer
    (Held.Shows: Buf.HoldsBuf, Buf.Holds, Interface/BufSpec.lean): what a caller observes
      field own_shows; use sites: 7, field own_shows, first Commonware.Proofs.Interface.Buf.Real.appendDropsSecond_no_spec

## Commonware.Proofs.Interface.Journal.Appends
structure, Commonware/Proofs/Interface/JournalSpec.lean:657, use sites: 71

## Commonware.Proofs.Interface.Journal.Fresh
structure, Commonware/Proofs/Interface/JournalSpec.lean:707, use sites: 69

## Commonware.Proofs.Interface.Journal.Live
structure, Commonware/Proofs/Interface/JournalSpec.lean:626, use sites: 85
exceptions:
  Commonware.Std.beValue: the check of a reopen that the documented formats name: the last four bytes of a checkpoint
    copy, big-endian, are the CRC-32C of the bytes before them (metadata/mod.rs, Format), and a
    slot of the CRC record of a page holds a length and the CRC-32C of that many leading bytes
    of the page (paged/mod.rs)
      field torn_pin; use sites: 85, field torn_pin, first Commonware.Proofs.Interface.Journal.Appends
  Commonware.Std.crc32: the check of a reopen that the documented formats name: the last four bytes of a checkpoint
    copy, big-endian, are the CRC-32C of the bytes before them (metadata/mod.rs, Format), and a
    slot of the CRC record of a page holds a length and the CRC-32C of that many leading bytes
    of the page (paged/mod.rs)
      field torn_pin; use sites: 85, field torn_pin, first Commonware.Proofs.Interface.Journal.Appends

## Commonware.Proofs.Interface.Journal.Reads
structure, Commonware/Proofs/Interface/JournalSpec.lean:1505, use sites: 14

## Commonware.Proofs.Interface.Journal.Spec
structure, Commonware/Proofs/Interface/JournalSpec.lean:759, use sites: 36
exceptions:
  Commonware.Std.beValue: the check of a reopen that the documented formats name: the last four bytes of a checkpoint
    copy, big-endian, are the CRC-32C of the bytes before them (metadata/mod.rs, Format), and a
    slot of the CRC record of a page holds a length and the CRC-32C of that many leading bytes
    of the page (paged/mod.rs)
      field open_torn_pin; use sites: 36, field open_torn_pin, first Commonware.Proofs.Interface.Journal.Mutants.lax_open_refused
  Commonware.Std.crc32: the check of a reopen that the documented formats name: the last four bytes of a checkpoint
    copy, big-endian, are the CRC-32C of the bytes before them (metadata/mod.rs, Format), and a
    slot of the CRC record of a page holds a length and the CRC-32C of that many leading bytes
    of the page (paged/mod.rs)
      field open_torn_pin; use sites: 36, field open_torn_pin, first Commonware.Proofs.Interface.Journal.Mutants.lax_open_refused

## Commonware.Proofs.Interface.Metadata.Created
structure, Commonware/Proofs/Interface/MetadataSpec.lean:1225, use sites: 38

## Commonware.Proofs.Interface.Metadata.Pinned
structure, Commonware/Proofs/Interface/MetadataSpec.lean:1321, use sites: 6
exceptions:
  Commonware.Std.beValue: the check of a reopen that the documented format names (metadata/mod.rs, Format), by which
    the bound of each commit names a copy that passes it (CopyTornIn)
      field put_sync_pin, start_sync_pin, sync_pin, upsert_sync_pin; use sites: 6, field put_sync_pin, start_sync_pin, sync_pin, upsert_sync_pin, first Commonware.Proofs.Interface.Metadata.Pinned.pinV_of_rep
  Commonware.Std.crc32: the check of a reopen that the documented format names (metadata/mod.rs, Format), by which
    the bound of each commit names a copy that passes it (CopyTornIn)
      field put_sync_pin, start_sync_pin, sync_pin, upsert_sync_pin; use sites: 6, field put_sync_pin, start_sync_pin, sync_pin, upsert_sync_pin, first Commonware.Proofs.Interface.Metadata.Pinned.pinV_of_rep

## Commonware.Proofs.Interface.Metadata.Safety
structure, Commonware/Proofs/Interface/MetadataSpec.lean:514, use sites: 63
exceptions:
  Commonware.Std.beValue: the check of a reopen that the documented format names (metadata/mod.rs, Format): the last
    four bytes of a copy, big-endian, are the CRC-32C of the bytes before them
      field torn_crc; use sites: 63, field torn_crc, first Commonware.Proofs.Interface.Metadata.Created
  Commonware.Std.crc32: the check of a reopen that the documented format names (metadata/mod.rs, Format): the last
    four bytes of a copy, big-endian, are the CRC-32C of the bytes before them
      field torn_crc; use sites: 63, field torn_crc, first Commonware.Proofs.Interface.Metadata.Created
  commonware_runtime.utils.handle.Handle.await: the await of the runtime's Handle (impl Future for Handle<T>), by which a clause names what a
    caller observes of the handle that start_sync returns
      field await_spec, sync_started_spec; use sites: 63, field await_spec, sync_started_spec, first Commonware.Proofs.Interface.Metadata.Created

## Commonware.Proofs.Interface.Metadata.Spec
structure, Commonware/Proofs/Interface/MetadataSpec.lean:1252, use sites: 21
exceptions:
  commonware_runtime.utils.handle.Handle.await: the await of the runtime's Handle (impl Future for Handle<T>), by which start_sync_ok names
    what a caller does with the handle that start_sync returns (startAwait)
      field start_sync_ok; use sites: 21, field start_sync_ok, first Commonware.Proofs.Interface.Metadata.Real.destroyErr_no_spec

## Commonware.Proofs.Interface.Paged.Spec
structure, Commonware/Proofs/Interface/PagedSpec.lean:642, use sites: 154
exceptions:
  commonware_runtime.iobuf.buf.IoBuf.AsRef_Slice.as_ref: the public functions of the buffer types by which a clause names the bytes of a buffer list a
    read returns (Buf.Holds, Interface/BufSpec.lean): what a caller of the list observes
      field readAt_spec, readRange_healthy, readRange_spec, readTail_healthy, readTail_spec, sealedReadAt_spec; use sites: 154, field readAt_spec, readRange_healthy, readRange_spec, readTail_healthy, readTail_spec, sealedReadAt_spec, first Commonware.Proofs.Interface.Paged.Real.CrashThenReboot
  commonware_runtime.iobuf.buf.IoBufMut.AsRef_Slice.as_ref: the public functions of the buffer type by which a clause of read_up_to makes the buffer the
    read fills (IoBufMut::with_capacity) and names the bytes it returns (Buf.HoldsMut,
    Interface/BufSpec.lean): what a caller of the buffer observes
      field readUpTo_spec, sealedReadUpTo_spec; use sites: 154, field readUpTo_spec, sealedReadUpTo_spec, first Commonware.Proofs.Interface.Paged.Real.CrashThenReboot
  commonware_runtime.iobuf.buf.IoBufMut.with_capacity: the public functions of the buffer type by which a clause of read_up_to makes the buffer the
    read fills (IoBufMut::with_capacity) and names the bytes it returns (Buf.HoldsMut,
    Interface/BufSpec.lean): what a caller of the buffer observes
      field readUpToSmall_spec, readUpTo_spec, sealedReadUpToSmall_spec, sealedReadUpTo_spec; use sites: 154, field readUpToSmall_spec, readUpTo_spec, sealedReadUpToSmall_spec, sealedReadUpTo_spec, first Commonware.Proofs.Interface.Paged.Real.CrashThenReboot
  commonware_runtime.iobuf.bufs.IoBufs.coalesce: the public functions of the buffer types by which a clause names the bytes of a buffer list a
    read returns (Buf.Holds, Interface/BufSpec.lean): what a caller of the list observes
      field readAt_spec, readRange_healthy, readRange_spec, readTail_healthy, readTail_spec, sealedReadAt_spec; use sites: 154, field readAt_spec, readRange_healthy, readRange_spec, readTail_healthy, readTail_spec, sealedReadAt_spec, first Commonware.Proofs.Interface.Paged.Real.CrashThenReboot
  commonware_runtime.utils.handle.Handle.await: the await of the runtime's Handle (impl Future for Handle<T>), by which startSyncAwait_spec
    and sealAwait_spec name what a caller does with the handle that start_sync or seal returns
    (startAwait, sealAwait)
      field sealAwait_healthy, sealAwait_spec, startSyncAwait_healthy, startSyncAwait_spec; use sites: 154, field sealAwait_healthy, sealAwait_spec, startSyncAwait_healthy, startSyncAwait_spec, first Commonware.Proofs.Interface.Paged.Real.CrashThenReboot

## Commonware.Proofs.Metadata.Contract
structure, Commonware/Proofs/MetadataContract.lean:592, use sites: 130
assumes, no body:
  Commonware.Std.Opaque.pick.«Blob::read_at_buf is not modelled» (opaque constant or axiom)
      use sites: 2, field init_eq, start_sync_eq, sync_eq, first Commonware.Proofs.FixedJournal.R3Reboot.RebootableW
  Commonware.Std.Opaque.pick.«Blob::read_many» (opaque constant or axiom)
      use sites: 2, field init_eq, start_sync_eq, sync_eq, first Commonware.Proofs.FixedJournal.R3Reboot.RebootableW
  core.convert.Into.into (trait method, the instance is a variable)
      use sites: 2, field init_eq, start_sync_eq, sync_eq, first Commonware.Proofs.FixedJournal.R3Reboot.RebootableW
exceptions:
  Commonware.Buf.ioBytes: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      use sites: 2, field init_eq, start_sync_eq, sync_eq, first Commonware.Proofs.FixedJournal.R3Reboot.RebootableW
  Commonware.Buf.readOut: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      use sites: 2, field init_eq, start_sync_eq, sync_eq, first Commonware.Proofs.FixedJournal.R3Reboot.RebootableW
  Commonware.RawBytes.Kind.count?: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      field destroy_bufs, init_bufs, start_bufs, sync_bufs, wait_bufs; use sites: 130, field destroy_bufs, init_bufs, start_bufs, sync_bufs, wait_bufs, first Commonware.Proofs.Checkpoint.Staged
  Commonware.RawBytes.instDecidableEqBytes: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      field destroy_bufs, init_bufs, start_bufs, sync_bufs, wait_bufs; use sites: 130, field destroy_bufs, init_bufs, start_bufs, sync_bufs, wait_bufs, first Commonware.Proofs.Checkpoint.Staged
  Commonware.RawBytes.instDecidableEqKind: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      field destroy_bufs, init_bufs, start_bufs, sync_bufs, wait_bufs; use sites: 130, field destroy_bufs, init_bufs, start_bufs, sync_bufs, wait_bufs, first Commonware.Proofs.Checkpoint.Staged
  Commonware.Std.beValue: pure functions on bytes: the number that big-endian bytes denote, and back
      field start_sync_pin, sync_pin; use sites: 130, field start_sync_pin, sync_pin, first Commonware.Proofs.Checkpoint.Staged
  Commonware.Std.crc32: pure function on bytes: the CRC-32C checksum of a byte string
      field start_sync_pin, sync_pin; use sites: 130, field start_sync_pin, sync_pin, first Commonware.Proofs.Checkpoint.Staged
pending:
  commonware_storage.metadata.storage.Metadata.destroy: 2026-11-29, metadata. theorems take C : Contract (realOps ..): storeContract proves it at the model
      use sites: 112, field destroy_eq, first Commonware.Proofs.Checkpoint.Staged
  commonware_storage.metadata.storage.Metadata.get: 2026-11-29, metadata. theorems take C : Contract (realOps ..): storeContract proves it at the model
      use sites: 112, field get_eq, first Commonware.Proofs.Checkpoint.Staged
  commonware_storage.metadata.storage.Metadata.init: 2026-11-29, metadata. theorems take C : Contract (realOps ..): storeContract proves it at the model
      use sites: 112, field init_eq, first Commonware.Proofs.Checkpoint.Staged
  commonware_storage.metadata.storage.Metadata.put: 2026-11-29, metadata. theorems take C : Contract (realOps ..): storeContract proves it at the model
      use sites: 112, field put_eq, first Commonware.Proofs.Checkpoint.Staged
  commonware_storage.metadata.storage.Metadata.remove: 2026-11-29, metadata. theorems take C : Contract (realOps ..): storeContract proves it at the model
      use sites: 112, field remove_eq, first Commonware.Proofs.Checkpoint.Staged
  commonware_storage.metadata.storage.Metadata.start_sync: 2026-11-29, metadata. theorems take C : Contract (realOps ..): storeContract proves it at the model
      use sites: 112, field start_sync_eq, first Commonware.Proofs.Checkpoint.Staged
  commonware_storage.metadata.storage.Metadata.sync: 2026-11-29, metadata. theorems take C : Contract (realOps ..): storeContract proves it at the model
      use sites: 112, field sync_eq, first Commonware.Proofs.Checkpoint.Staged
  commonware_storage.metadata.storage.Metadata.wait_for_sync: 2026-11-29, metadata. theorems take C : Contract (realOps ..): storeContract proves it at the model
      use sites: 112, field wait_eq, first Commonware.Proofs.Checkpoint.Staged

## Commonware.Proofs.Metadata.OpenRoom
definition, Commonware/Proofs/MetadataFrame.lean:56, use sites: 0

## Commonware.Proofs.Metadata.Real.CrcOk
definition, Commonware/Proofs/MetadataRealCollision.lean:128, use sites: 1
exceptions:
  Commonware.Std.beBytes: pure functions on bytes: the number that big-endian bytes denote, and back
      field body; use sites: 1, field body, first Commonware.Proofs.Metadata.Real.CrcOk.not_collisionOn
  Commonware.Std.beValue: pure functions on bytes: the number that big-endian bytes denote, and back
      field body; use sites: 1, field body, first Commonware.Proofs.Metadata.Real.CrcOk.not_collisionOn
  Commonware.Std.crc32: the CRC proviso: no torn image of the next commit passes the CRC-32C check. A premise on disk
    contents, not a fact about code, and false for large commits (not_crcOk_of_affine)
      field body; use sites: 1, field body, first Commonware.Proofs.Metadata.Real.CrcOk.not_collisionOn

## Commonware.Proofs.Metadata.Real.ResetHarmless
definition, Commonware/Proofs/MetadataRealInitNorm.lean:115, use sites: 427
exceptions:
  Commonware.Std.Collections.insertEntry: pure functions on the entry list of a map or set value: they say what the value holds
      field body; use sites: 427, field body, first Commonware.Proofs.FixedJournal.HomeKept.live
  Commonware.Std.Collections.lookup: pure functions on the entry list of a map or set value: they say what the value holds
      field body; use sites: 427, field body, first Commonware.Proofs.FixedJournal.HomeKept.live
  Commonware.Std.beValue: pure functions on bytes: the number that big-endian bytes denote, and back
      field body; use sites: 427, field body, first Commonware.Proofs.FixedJournal.HomeKept.live
  Commonware.Std.crc32: pure function on bytes: the CRC-32C checksum of a byte string
      field body; use sites: 427, field body, first Commonware.Proofs.FixedJournal.HomeKept.live

## Commonware.Proofs.Metadata.Real.ResetSafe
definition, Commonware/Proofs/MetadataRealInv.lean:544, use sites: 2
exceptions:
  Commonware.Std.beValue: pure functions on bytes: the number that big-endian bytes denote, and back
      field body; use sites: 2, field body, first Commonware.Proofs.Metadata.Real.ResetSafe.harmless
  Commonware.Std.crc32: pure function on bytes: the CRC-32C checksum of a byte string
      field body; use sites: 2, field body, first Commonware.Proofs.Metadata.Real.ResetSafe.harmless

## Commonware.Proofs.Metadata.Real.TornFree
definition, Commonware/Proofs/MetadataRealInv.lean:536, use sites: 0
exceptions:
  Commonware.Std.beValue: pure functions on bytes: the number that big-endian bytes denote, and back
      field body
  Commonware.Std.crc32: pure function on bytes: the CRC-32C checksum of a byte string
      field body

## Commonware.Proofs.Metadata.SyncFrame
definition, Commonware/Proofs/MetadataFrame.lean:38, use sites: 1

## Commonware.Proofs.PagedAlways.BlobDropAlways
definition, Commonware/Proofs/PagedWriterAlways.lean:85, use sites: 25
assumes, no body:
  core.marker.Destruct.drop_glue (trait method, the instance is a variable)
      field body; use sites: 25, field body, first Commonware.Proofs.PagedAlways.arc_drop_always

## Commonware.Proofs.PagedInv.BlobDropSafe
definition, Commonware/Proofs/PagedWriterInv.lean:590, use sites: 51
assumes, no body:
  core.marker.Destruct.drop_glue (trait method, the instance is a variable)
      field body; use sites: 51, field body, first Commonware.Proofs.PagedAlways.drop_writer_always_bufs

## Commonware.Proofs.PagedInv.SyncSpec
definition, Commonware/Proofs/PagedWriterInv.lean:888, use sites: 1
assumes, no body:
  Commonware.Std.Opaque.pick.«Blob::read_at_buf is not modelled» (opaque constant or axiom)
      field body; use sites: 1, field body, first Commonware.Proofs.FixedJournal.LawsW.sync_backed_of_spec
  Commonware.Std.Opaque.pick.«Blob::read_many» (opaque constant or axiom)
      field body; use sites: 1, field body, first Commonware.Proofs.FixedJournal.LawsW.sync_backed_of_spec
  core.convert.Into.into (trait method, the instance is a variable)
      field body; use sites: 1, field body, first Commonware.Proofs.FixedJournal.LawsW.sync_backed_of_spec
exceptions:
  Commonware.Buf.ioBytes: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      field body; use sites: 1, field body, first Commonware.Proofs.FixedJournal.LawsW.sync_backed_of_spec
  Commonware.Buf.readOut: the runtime model of storage I/O over the generated buffers (Std/BufferIO.lean): the buffer a
    read hands back and the bytes a write sends. A premise names what a read or a write moves
      field body; use sites: 1, field body, first Commonware.Proofs.FixedJournal.LawsW.sync_backed_of_spec
  Commonware.RawBytes.Kind.count?: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      field body; use sites: 1, field body, first Commonware.Proofs.FixedJournal.LawsW.sync_backed_of_spec
  Commonware.RawBytes.instDecidableEqBytes: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      field body; use sites: 1, field body, first Commonware.Proofs.FixedJournal.LawsW.sync_backed_of_spec
  Commonware.RawBytes.instDecidableEqKind: the representation of a Bytes over raw memory (Std/BytesRep.lean, Std/BytesRaw.lean) that the
    law vocabulary reads (LawProof/Vocab.lean): the bytes a Bytes handle shows, its count
      field body; use sites: 1, field body, first Commonware.Proofs.FixedJournal.LawsW.sync_backed_of_spec
  Commonware.Std.beValue: pure functions on bytes: the number that big-endian bytes denote, and back
      field body; use sites: 1, field body, first Commonware.Proofs.FixedJournal.LawsW.sync_backed_of_spec
  Commonware.Std.crc32: pure function on bytes: the CRC-32C checksum of a byte string
      field body; use sites: 1, field body, first Commonware.Proofs.FixedJournal.LawsW.sync_backed_of_spec
pending:
  commonware_runtime.utils.buffer.paged.writer.Writer.sync.closure_0: 2026-11-29, paged. the contract of the generated Writer::sync is a hypothesis: prove it for every Pre used
      field body; use sites: 1, field body, first Commonware.Proofs.FixedJournal.LawsW.sync_backed_of_spec

## Commonware.Proofs.PagedShrink.FullBelow
definition, Commonware/Proofs/PagedWriterPathShrinkRun.lean:69, use sites: 84
exceptions:
  Commonware.Std.Collections.lookup: pure functions on the entry list of a map or set value: they say what the value holds
      use sites: 1, field body, first Commonware.Proofs.FixedJournal.R3Open.readyM_of_opened
  Commonware.Std.beBytes: pure functions on bytes: the number that big-endian bytes denote, and back
      use sites: 1, field body, first Commonware.Proofs.PagedScan.open_scan_truncate
  Commonware.Std.beValue: pure functions on bytes: the number that big-endian bytes denote, and back
      field body; use sites: 84, field body, first Commonware.Proofs.FixedJournal.R3MainAlways.readyM_withTape
  Commonware.Std.crc32: pure function on bytes: the CRC-32C checksum of a byte string
      field body; use sites: 84, field body, first Commonware.Proofs.FixedJournal.R3MainAlways.readyM_withTape

## Commonware.Proofs.PagedShrink.LastCovers
definition, Commonware/Proofs/PagedWriterPathShrinkRun.lean:75, use sites: 79
exceptions:
  Commonware.Std.Collections.lookup: pure functions on the entry list of a map or set value: they say what the value holds
      use sites: 1, field body, first Commonware.Proofs.FixedJournal.R3Open.readyM_of_opened
  Commonware.Std.beValue: pure functions on bytes: the number that big-endian bytes denote, and back
      field body; use sites: 79, field body, first Commonware.Proofs.FixedJournal.R3MainAlways.readyM_withTape
  Commonware.Std.crc32: pure function on bytes: the CRC-32C checksum of a byte string
      field body; use sites: 79, field body, first Commonware.Proofs.FixedJournal.R3MainAlways.readyM_withTape

## Commonware.Std.QuietDrop
class, Commonware/Std/CoreData.lean:396, use sites: 43
assumes, no body:
  core.marker.Destruct.drop_glue (trait method, the instance is a variable)
      field drop_eq; use sites: 43, field drop_eq, first Commonware.Proofs.PagedFootOps.within_drop_page_triple

# Unmarked candidates

Not marked, in a hypothesis of a theorem, and mentions guarded code:
  Commonware.Glue.IsReadsHandle (Commonware/Glue/ReadManyLaws.lean:631): 0 without a body, 1 with a body
  Commonware.Glue.ReadsOut (Commonware/Glue/ReadManyLaws.lean:62): 0 without a body, 3 with a body
  Commonware.LawProof.Bufs (Commonware/LawProof/Vocab.lean:221): 0 without a body, 3 with a body
  Commonware.LawProof.BufsAt (Commonware/LawProof/Vocab.lean:217): 0 without a body, 3 with a body
  Commonware.LawProof.BytesSame (Commonware/LawProof/BytesDrop.lean:46): 0 without a body, 1 with a body
  Commonware.LawProof.DropBufDesc (Commonware/LawProof/DropBufLaw.lean:210): 0 without a body, 4 with a body
  Commonware.LawProof.DropBufExternalOne (Commonware/LawProof/DropBufLaw.lean:227): 0 without a body, 4 with a body
  Commonware.LawProof.DropBufNativeOne (Commonware/LawProof/DropBufLaw.lean:218): 0 without a body, 4 with a body
  Commonware.LawProof.FootCell (Commonware/LawProof/Sole.lean:344): 0 without a body, 2 with a body
  Commonware.LawProof.FreezeLaw (Commonware/LawProof/CopyFromSlice.lean:27): 0 without a body, 4 with a body
  Commonware.LawProof.LiveShareDown (Commonware/LawProof/DropBufLaw.lean:87): 0 without a body, 3 with a body
  Commonware.LawProof.Reaches (Commonware/LawProof/BytesDrop.lean:1356): 0 without a body, 2 with a body
  Commonware.LawProof.Rely (Commonware/LawProof/Vocab.lean:252): 0 without a body, 3 with a body
  Commonware.LawProof.ShareNativeLast (Commonware/LawProof/BytesDropLive.lean:344): 0 without a body, 4 with a body
  Commonware.Proofs.FixedJournal.DropW (Commonware/Proofs/FixedJournalLawsDrop.lean:385): 0 without a body, 3 with a body
  Commonware.Proofs.FixedJournal.LawsW.Backed (Commonware/Proofs/FixedJournalLawsWriterBacked.lean:70): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.LawsW.BlobBacked (Commonware/Proofs/FixedJournalLawsWriterBacked.lean:32): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.LawsW.ForeignKept (Commonware/Proofs/FixedJournalLawsWriterStore.lean:35): 0 without a body, 8 with a body
  Commonware.Proofs.FixedJournal.R3Always.StopD (Commonware/Proofs/FixedJournalR3LiveAlways.lean:189): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.R3Always.SyncD (Commonware/Proofs/FixedJournalR3LiveAlways.lean:550): 0 without a body, 8 with a body
  Commonware.Proofs.FixedJournal.R3Live.CommitPre (Commonware/Proofs/FixedJournalR3Live.lean:69): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.R3Live.WmOrder (Commonware/Proofs/FixedJournalR3Live.lean:85): 0 without a body, 4 with a body
  Commonware.Proofs.FixedJournal.R3Open.CI (Commonware/Proofs/FixedJournalR3OpenWalk.lean:206): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Open.ClearD (Commonware/Proofs/FixedJournalR3OpenClear.lean:215): 0 without a body, 8 with a body
  Commonware.Proofs.FixedJournal.R3Open.ClearReadyM (Commonware/Proofs/FixedJournalR3OpenClear.lean:243): 1 without a body, 10 with a body
  Commonware.Proofs.FixedJournal.R3Open.ClearedM (Commonware/Proofs/FixedJournalR3OpenClear.lean:277): 0 without a body, 10 with a body
  Commonware.Proofs.FixedJournal.R3Open.OpenBytes (Commonware/Proofs/FixedJournalR3OpenBytes.lean:92): 1 without a body, 3 with a body
  Commonware.Proofs.FixedJournal.R3Open.OpenReadyJ (Commonware/Proofs/FixedJournalR3OpenLaw.lean:42): 1 without a body, 10 with a body
  Commonware.Proofs.FixedJournal.R3Open.OpenReadyM (Commonware/Proofs/FixedJournalR3OpenWalk.lean:230): 1 without a body, 10 with a body
  Commonware.Proofs.FixedJournal.R3Open.OpenedM (Commonware/Proofs/FixedJournalR3OpenWalk.lean:286): 1 without a body, 13 with a body
  Commonware.Proofs.FixedJournal.R3Open.WrO (Commonware/Proofs/FixedJournalR3OpenWalk.lean:74): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.CommitOrder (Commonware/Proofs/FixedJournalR3Pub.lean:374): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.CpOpened (Commonware/Proofs/FixedJournalR3PubInit.lean:288): 0 without a body, 9 with a body
  Commonware.Proofs.FixedJournal.R3Pub.EndReady (Commonware/Proofs/FixedJournalR3RecoverWalk.lean:246): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.EntryOk (Commonware/Proofs/FixedJournalR3PubJoinPoll.lean:766): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.InitD (Commonware/Proofs/FixedJournalR3PubModel.lean:355): 5 without a body, 16 with a body
  Commonware.Proofs.FixedJournal.R3Pub.InitTorn (Commonware/Proofs/FixedJournalR3PubInit.lean:467): 5 without a body, 15 with a body
  Commonware.Proofs.FixedJournal.R3Pub.InvD (Commonware/Proofs/FixedJournalR3PubInit.lean:55): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.InvDOr (Commonware/Proofs/FixedJournalR3PubInit.lean:100): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.IterOk (Commonware/Proofs/FixedJournalR3PubPending.lean:267): 3 without a body, 4 with a body
  Commonware.Proofs.FixedJournal.R3Pub.JSafeOr (Commonware/Proofs/FixedJournalR3PubInit.lean:116): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.JoinOut (Commonware/Proofs/FixedJournalR3PubPendingJoin.lean:85): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.R3Pub.LoopStart (Commonware/Proofs/FixedJournalR3RecoverLoop.lean:337): 0 without a body, 3 with a body
  Commonware.Proofs.FixedJournal.R3Pub.LoopW (Commonware/Proofs/FixedJournalR3RecoverLoop.lean:302): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.NamesKept (Commonware/Proofs/FixedJournalR3PubPending.lean:359): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.R3Pub.OpenTorn (Commonware/Proofs/FixedJournalR3PubInit.lean:328): 0 without a body, 7 with a body
  Commonware.Proofs.FixedJournal.R3Pub.Opened (Commonware/Proofs/FixedJournalR3PubInit.lean:306): 0 without a body, 9 with a body
  Commonware.Proofs.FixedJournal.R3Pub.Pend (Commonware/Proofs/FixedJournalR3Pub.lean:489): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.PendApart (Commonware/Proofs/FixedJournalR3Pub.lean:544): 0 without a body, 3 with a body
  Commonware.Proofs.FixedJournal.R3Pub.PubKept (Commonware/Proofs/FixedJournalR3PubPublish.lean:257): 3 without a body, 15 with a body
  Commonware.Proofs.FixedJournal.R3Pub.PubReady (Commonware/Proofs/FixedJournalR3PubPublish.lean:183): 0 without a body, 11 with a body
  Commonware.Proofs.FixedJournal.R3Pub.RecSyncReady (Commonware/Proofs/FixedJournalR3PubSync.lean:298): 0 without a body, 11 with a body
  Commonware.Proofs.FixedJournal.R3Pub.RecoverLaw (Commonware/Proofs/FixedJournalR3PubRecover.lean:104): 3 without a body, 13 with a body
  Commonware.Proofs.FixedJournal.R3Pub.Recovered (Commonware/Proofs/FixedJournalR3PubInit.lean:432): 0 without a body, 10 with a body
  Commonware.Proofs.FixedJournal.R3Pub.RepTorn (Commonware/Proofs/FixedJournalR3PubPublish.lean:123): 0 without a body, 7 with a body
  Commonware.Proofs.FixedJournal.R3Pub.RepairDone (Commonware/Proofs/FixedJournalR3PubPublish.lean:94): 0 without a body, 9 with a body
  Commonware.Proofs.FixedJournal.R3Pub.Safe (Commonware/Proofs/FixedJournalR3Pub.lean:101): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.SafeOr (Commonware/Proofs/FixedJournalR3Pub.lean:200): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.SealHandle (Commonware/Proofs/FixedJournalR3RecoverJoin.lean:39): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.R3Pub.Start (Commonware/Proofs/FixedJournalR3PubInit.lean:64): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Pub.StopP (Commonware/Proofs/FixedJournalR3RecoverWalk.lean:123): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.R3Pub.StopView (Commonware/Proofs/FixedJournalR3PubInit.lean:96): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.R3Pub.SyncClaim (Commonware/Proofs/FixedJournalR3PubJoinPoll.lean:669): 3 without a body, 7 with a body
  Commonware.Proofs.FixedJournal.R3Pub.Tailed (Commonware/Proofs/FixedJournalR3Pub.lean:607): 0 without a body, 6 with a body
  Commonware.Proofs.FixedJournal.R3Pub.TextArg (Commonware/Proofs/FixedJournalR3RecoverWalk.lean:69): 0 without a body, 1 with a body
  Commonware.Proofs.FixedJournal.R3Pub.TicketOf (Commonware/Proofs/FixedJournalR3RecoverJoin.lean:45): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.R3Pub.TornView (Commonware/Proofs/FixedJournalR3Pub.lean:189): 0 without a body, 4 with a body
  Commonware.Proofs.FixedJournal.R3Pub.WrOf (Commonware/Proofs/FixedJournalR3Pub.lean:471): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3R.CellsW (Commonware/Proofs/FixedJournalR3RepairSteps.lean:1444): 0 without a body, 3 with a body
  Commonware.Proofs.FixedJournal.R3R.DurP (Commonware/Proofs/FixedJournalR3Repair.lean:62): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3R.Geo (Commonware/Proofs/FixedJournalR3Repair.lean:94): 0 without a body, 1 with a body
  Commonware.Proofs.FixedJournal.R3R.RInv (Commonware/Proofs/FixedJournalR3Repair.lean:116): 0 without a body, 10 with a body
  Commonware.Proofs.FixedJournal.R3R.ReadyM (Commonware/Proofs/FixedJournalR3RepairModel.lean:35): 1 without a body, 11 with a body
  Commonware.Proofs.FixedJournal.R3R.RepairReadyM (Commonware/Proofs/FixedJournalR3Repair.lean:276): 1 without a body, 11 with a body
  Commonware.Proofs.FixedJournal.R3R.WApart (Commonware/Proofs/FixedJournalR3RepairSteps.lean:1165): 0 without a body, 3 with a body
  Commonware.Proofs.FixedJournal.R3R.WFresh (Commonware/Proofs/FixedJournalR3RepairSteps.lean:1376): 0 without a body, 3 with a body
  Commonware.Proofs.FixedJournal.R3R.Weak (Commonware/Proofs/FixedJournalR3RepairSteps.lean:83): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3R.WeakP (Commonware/Proofs/FixedJournalR3Repair.lean:67): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3R.WeakT (Commonware/Proofs/FixedJournalR3RepairSteps.lean:105): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3R.WrT (Commonware/Proofs/FixedJournalR3RepairSteps.lean:61): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3R.Writers (Commonware/Proofs/FixedJournalR3RepairSteps.lean:65): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3R.repairTorn (Commonware/Proofs/FixedJournalR3Repair.lean:316): 0 without a body, 7 with a body
  Commonware.Proofs.FixedJournal.R3Reboot.BackedFrom (Commonware/Proofs/FixedJournalR3Reboot.lean:127): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.R3Reboot.BlobsGive (Commonware/Proofs/FixedJournalR3RebootCommit.lean:55): 0 without a body, 4 with a body
  Commonware.Proofs.FixedJournal.R3Reboot.JBacked (Commonware/Proofs/FixedJournalR3Reboot.lean:152): 0 without a body, 4 with a body
  Commonware.Proofs.FixedJournal.R3Reboot.JBackedAt (Commonware/Proofs/FixedJournalR3RebootCommit.lean:27): 0 without a body, 2 with a body
  Commonware.Proofs.FixedJournal.R3Reboot.RebootWith (Commonware/Proofs/FixedJournalR3Reboot.lean:116): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3Reboot.StoreD (Commonware/Proofs/FixedJournalR3Reboot.lean:99): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3W.AttachedG (Commonware/Proofs/FixedJournalR3Writer.lean:47): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.R3W.TrackedG (Commonware/Proofs/FixedJournalR3Writer.lean:58): 0 without a body, 5 with a body
  Commonware.Proofs.FixedJournal.Scope.ScopeD (Commonware/Proofs/FixedJournalCheckpointScope.lean:454): 0 without a body, 4 with a body
  Commonware.Proofs.Glue.Laws.PageOutcome (Commonware/Proofs/Glue/PagedRead.lean:225): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Buf.Holds (Commonware/Proofs/Interface/BufSpec.lean:45): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Buf.HoldsBuf (Commonware/Proofs/Interface/BufSpec.lean:36): 0 without a body, 1 with a body
  Commonware.Proofs.Interface.Buf.HoldsMut (Commonware/Proofs/Interface/BufSpec.lean:40): 0 without a body, 1 with a body
  Commonware.Proofs.Interface.Buf.HoldsMuts (Commonware/Proofs/Interface/BufSpec.lean:50): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Buf.Real.RealOwn (Commonware/Proofs/BufRealClauses.lean:44): 0 without a body, 3 with a body
  Commonware.Proofs.Interface.Journal.CrcOf (Commonware/Proofs/Interface/JournalSpec.lean:304): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.CrcPasses (Commonware/Proofs/Interface/JournalSpec.lean:298): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.Live.ScriptCrash (Commonware/Proofs/Interface/JournalSpec.lean:824): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.PageTorn (Commonware/Proofs/Interface/JournalSpec.lean:375): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.Real.BigSlot (Commonware/Proofs/JournalRealPinPage.lean:304): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.Real.CfgFits (Commonware/Proofs/JournalRealScopeRest.lean:65): 1 without a body, 0 with a body
  Commonware.Proofs.Interface.Journal.Real.CopyPin (Commonware/Proofs/FixedJournalCopyPin.lean:107): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.Real.ImgOk (Commonware/Proofs/JournalRealPinPage.lean:125): 0 without a body, 1 with a body
  Commonware.Proofs.Interface.Journal.Real.InE (Commonware/Proofs/JournalRealInitO3.lean:63): 0 without a body, 5 with a body
  Commonware.Proofs.Interface.Journal.Real.KeepsR (Commonware/Proofs/JournalRealClauses.lean:130): 1 without a body, 6 with a body
  Commonware.Proofs.Interface.Journal.Real.KeepsS (Commonware/Proofs/JournalRealScope.lean:126): 1 without a body, 6 with a body
  Commonware.Proofs.Interface.Journal.Real.MetaE (Commonware/Proofs/JournalRealInitO3.lean:56): 0 without a body, 4 with a body
  Commonware.Proofs.Interface.Journal.Real.NamesE (Commonware/Proofs/JournalRealInitO3.lean:47): 0 without a body, 1 with a body
  Commonware.Proofs.Interface.Journal.Real.NamesS (Commonware/Proofs/JournalRealScopeRest.lean:41): 0 without a body, 1 with a body
  Commonware.Proofs.Interface.Journal.Real.NextRunS (Commonware/Proofs/JournalRealInitScope.lean:44): 1 without a body, 0 with a body
  Commonware.Proofs.Interface.Journal.Real.PageGood (Commonware/Proofs/JournalRealRest.lean:46): 0 without a body, 1 with a body
  Commonware.Proofs.Interface.Journal.Real.PinJ (Commonware/Proofs/JournalRealPinPage.lean:311): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.Real.RealOpenTorn (Commonware/Proofs/JournalRealCrc.lean:176): 5 without a body, 15 with a body
  Commonware.Proofs.Interface.Journal.Real.RealOpenTornP (Commonware/Proofs/JournalRealOpenPin.lean:117): 5 without a body, 15 with a body
  Commonware.Proofs.Interface.Journal.Real.RealRep (Commonware/Proofs/JournalRealClauses.lean:579): 1 without a body, 11 with a body
  Commonware.Proofs.Interface.Journal.Real.RealRepS (Commonware/Proofs/JournalRealScopeRest.lean:162): 1 without a body, 11 with a body
  Commonware.Proofs.Interface.Journal.Real.RealTornP (Commonware/Proofs/JournalRealPinClauses.lean:143): 0 without a body, 7 with a body
  Commonware.Proofs.Interface.Journal.Real.RealTornS (Commonware/Proofs/JournalRealPinClauses.lean:155): 0 without a body, 7 with a body
  Commonware.Proofs.Interface.Journal.Real.RecJ (Commonware/Proofs/JournalRealRest.lean:143): 0 without a body, 1 with a body
  Commonware.Proofs.Interface.Journal.Real.RecordLe (Commonware/Proofs/JournalRealRest.lean:37): 0 without a body, 1 with a body
  Commonware.Proofs.Interface.Journal.Real.RepI (Commonware/Proofs/JournalRealClauses.lean:148): 1 without a body, 11 with a body
  Commonware.Proofs.Interface.Journal.Real.RepS (Commonware/Proofs/JournalRealScopeRest.lean:73): 1 without a body, 5 with a body
  Commonware.Proofs.Interface.Journal.Real.RoomS (Commonware/Proofs/JournalRealScopeRest.lean:53): 0 without a body, 1 with a body
  Commonware.Proofs.Interface.Journal.Real.ScopeJ (Commonware/Proofs/JournalRealScope.lean:105): 1 without a body, 5 with a body
  Commonware.Proofs.Interface.Journal.Real.TailLog (Commonware/Proofs/JournalRealPinPage.lean:135): 0 without a body, 1 with a body
  Commonware.Proofs.Interface.Journal.Real.TailW (Commonware/Proofs/JournalRealPinPage.lean:294): 0 without a body, 1 with a body
  Commonware.Proofs.Interface.Journal.Real.TornJX (Commonware/Proofs/JournalRealTorn.lean:89): 1 without a body, 3 with a body
  Commonware.Proofs.Interface.Journal.Real.TornPage (Commonware/Proofs/JournalRealUpper.lean:103): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.Real.TornR (Commonware/Proofs/JournalRealClauses.lean:143): 0 without a body, 7 with a body
  Commonware.Proofs.Interface.Journal.Real.UpJ (Commonware/Proofs/JournalRealUpper.lean:204): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.Real.UpPage (Commonware/Proofs/JournalRealUpper.lean:64): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.Real.UpperAt (Commonware/Proofs/JournalRealUpper.lean:362): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.Real.Vroom6 (Commonware/Proofs/JournalRealInitO3.lean:420): 0 without a body, 3 with a body
  Commonware.Proofs.Interface.Journal.Real.VroomD (Commonware/Proofs/JournalRealScopeWalk.lean:135): 0 without a body, 3 with a body
  Commonware.Proofs.Interface.Journal.Real.WmS (Commonware/Proofs/JournalRealScopeRest.lean:47): 0 without a body, 4 with a body
  Commonware.Proofs.Interface.Journal.TornPasses (Commonware/Proofs/Interface/JournalSpec.lean:384): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.TornPin (Commonware/Proofs/Interface/JournalSpec.lean:391): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Journal.TornPinV (Commonware/Proofs/Interface/JournalSpec.lean:397): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Metadata.CopyTornIn (Commonware/Proofs/MetadataContract.lean:115): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Metadata.CrcEnds (Commonware/Proofs/MetadataContract.lean:100): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Metadata.PinV (Commonware/Proofs/Interface/MetadataSpec.lean:341): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Metadata.Real.CrcFor (Commonware/Proofs/Interface/MetadataMutants.lean:1149): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Metadata.Real.RealRep (Commonware/Proofs/MetadataRealClauses.lean:51): 0 without a body, 10 with a body
  Commonware.Proofs.Interface.Metadata.Real.RealRepD (Commonware/Proofs/MetadataRealDone.lean:48): 0 without a body, 10 with a body
  Commonware.Proofs.Interface.Metadata.Real.RealStarted (Commonware/Proofs/MetadataRealStarted.lean:36): 0 without a body, 11 with a body
  Commonware.Proofs.Interface.Metadata.Real.cutC (Commonware/Proofs/MetadataRealClauses.lean:46): 0 without a body, 2 with a body
  Commonware.Proofs.Interface.Metadata.Real.opensC (Commonware/Proofs/MetadataRealClauses.lean:31): 0 without a body, 4 with a body
  Commonware.Proofs.Interface.Paged.Real.RealBoth (Commonware/Proofs/PagedSnapshot.lean:890): 0 without a body, 5 with a body
  Commonware.Proofs.Interface.Paged.Real.RealOpened (Commonware/Proofs/PagedRealClauses.lean:116): 0 without a body, 6 with a body
  Commonware.Proofs.Interface.Paged.Real.RealOpenedS (Commonware/Proofs/PagedRealHealthy.lean:102): 0 without a body, 6 with a body
  Commonware.Proofs.Interface.Paged.Real.RealRRep (Commonware/Proofs/PagedReplayReal.lean:45): 0 without a body, 7 with a body
  Commonware.Proofs.Interface.Paged.Real.RealRep (Commonware/Proofs/PagedRealClauses.lean:111): 0 without a body, 5 with a body
  Commonware.Proofs.Interface.Paged.Real.RealSRep (Commonware/Proofs/PagedSnapshot.lean:884): 0 without a body, 5 with a body
  Commonware.Proofs.Interface.Paged.Real.RealStarted (Commonware/Proofs/PagedRealClauses.lean:1056): 0 without a body, 5 with a body
  Commonware.Proofs.Interface.Paged.Real.RealTrimmed (Commonware/Proofs/PagedRealClauses.lean:121): 0 without a body, 5 with a body
  Commonware.Proofs.Interface.Paged.Real.RealTrimmedC (Commonware/Proofs/PagedRealHealthy.lean:113): 0 without a body, 5 with a body
  Commonware.Proofs.Interface.Paged.Real.RealUnfailed (Commonware/Proofs/PagedRealHealthy.lean:108): 0 without a body, 6 with a body
  Commonware.Proofs.Journal.Model.Apart (Commonware/Proofs/Glue/JournalModel.lean:424): 0 without a body, 3 with a body
  Commonware.Proofs.Journal.Model.Backed (Commonware/Proofs/Glue/JournalModel.lean:53): 0 without a body, 2 with a body
  Commonware.Proofs.Journal.Model.HistoryHeld (Commonware/Proofs/Glue/JournalModelDrop.lean:437): 0 without a body, 3 with a body
  Commonware.Proofs.Journal.Model.Holds (Commonware/Proofs/Glue/JournalModel.lean:412): 0 without a body, 5 with a body
  Commonware.Proofs.Journal.Model.SealedHeld (Commonware/Proofs/Glue/JournalModelDrop.lean:265): 0 without a body, 3 with a body
  Commonware.Proofs.Journal.Model.Stopped (Commonware/Proofs/Glue/JournalModel.lean:553): 0 without a body, 2 with a body
  Commonware.Proofs.Journal.Model.SyncCrc (Commonware/Proofs/Glue/JournalModelSync.lean:122): 0 without a body, 7 with a body
  Commonware.Proofs.Journal.Model.SyncDone (Commonware/Proofs/Glue/JournalModelSync.lean:168): 0 without a body, 10 with a body
  Commonware.Proofs.Journal.Model.SyncOf (Commonware/Proofs/Glue/JournalModel.lean:476): 0 without a body, 6 with a body
  Commonware.Proofs.Journal.Model.SyncOrder (Commonware/Proofs/Glue/JournalModelSync.lean:142): 0 without a body, 5 with a body
  Commonware.Proofs.Journal.Model.SyncReady (Commonware/Proofs/Glue/JournalModelSync.lean:100): 0 without a body, 9 with a body
  Commonware.Proofs.Journal.Model.TailAt (Commonware/Proofs/Glue/JournalModel.lean:243): 0 without a body, 5 with a body
  Commonware.Proofs.Journal.Model.TailOk (Commonware/Proofs/FixedJournalTailOk.lean:36): 0 without a body, 1 with a body
  Commonware.Proofs.Journal.Model.TicketState (Commonware/Proofs/Glue/JournalModel.lean:153): 0 without a body, 1 with a body
  Commonware.Proofs.Journal.Model.WritableHeld (Commonware/Proofs/Glue/JournalModelDrop.lean:460): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.Allowed (Commonware/Proofs/MetadataRealCrash.lean:36): 0 without a body, 2 with a body
  Commonware.Proofs.Metadata.Real.Aside (Commonware/Proofs/MetadataRealInv.lean:706): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.BufShows (Commonware/Proofs/MetadataRealInv.lean:143): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.BusyAt (Commonware/Proofs/MetadataRealBusy.lean:262): 0 without a body, 8 with a body
  Commonware.Proofs.Metadata.Real.CellsAt (Commonware/Proofs/MetadataRealInv.lean:803): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.Collides (Commonware/Proofs/MetadataRealCollision.lean:51): 0 without a body, 2 with a body
  Commonware.Proofs.Metadata.Real.CollisionAt (Commonware/Proofs/MetadataRealCopies.lean:51): 0 without a body, 4 with a body
  Commonware.Proofs.Metadata.Real.CollisionOn (Commonware/Proofs/MetadataRealCollision.lean:114): 0 without a body, 4 with a body
  Commonware.Proofs.Metadata.Real.CommitLog (Commonware/Proofs/MetadataRealCommitWorlds.lean:186): 0 without a body, 2 with a body
  Commonware.Proofs.Metadata.Real.CommitReq (Commonware/Proofs/MetadataRealCommitWorlds.lean:198): 0 without a body, 2 with a body
  Commonware.Proofs.Metadata.Real.CommitW (Commonware/Proofs/MetadataRealCommitWorlds.lean:205): 0 without a body, 2 with a body
  Commonware.Proofs.Metadata.Real.CommitsV (Commonware/Proofs/MetadataRealCommitWorlds.lean:707): 0 without a body, 8 with a body
  Commonware.Proofs.Metadata.Real.Committed (Commonware/Proofs/MetadataRealInv.lean:658): 0 without a body, 8 with a body
  Commonware.Proofs.Metadata.Real.CopiesR (Commonware/Proofs/MetadataRealStoreR.lean:43): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.CutC (Commonware/Proofs/MetadataRealCut.lean:52): 0 without a body, 2 with a body
  Commonware.Proofs.Metadata.Real.CutSafe (Commonware/Proofs/MetadataRealCut.lean:288): 0 without a body, 6 with a body
  Commonware.Proofs.Metadata.Real.FailedAt (Commonware/Proofs/MetadataRealBusy.lean:268): 0 without a body, 8 with a body
  Commonware.Proofs.Metadata.Real.Final (Commonware/Proofs/MetadataRealInitLive.lean:25): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.FrameOk (Commonware/Proofs/MetadataRealFrameBufs.lean:58): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.InitBufs (Commonware/Proofs/MetadataRealInitHeld.lean:291): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.InitRoom (Commonware/Proofs/MetadataRealInv.lean:322): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.InitRule (Commonware/Proofs/MetadataRealContract.lean:132): 3 without a body, 12 with a body
  Commonware.Proofs.Metadata.Real.InitSteps (Commonware/Proofs/MetadataRealInitHeld.lean:237): 0 without a body, 2 with a body
  Commonware.Proofs.Metadata.Real.LensAt (Commonware/Proofs/MetadataRealWriteReBytes.lean:115): 0 without a body, 1 with a body
  Commonware.Proofs.Metadata.Real.Live (Commonware/Proofs/MetadataRealBusy.lean:282): 0 without a body, 8 with a body
  Commonware.Proofs.Metadata.Real.LiveFailed (Commonware/Proofs/MetadataRealBusy.lean:279): 0 without a body, 8 with a body
  Commonware.Proofs.Metadata.Real.LiveIdle (Commonware/Proofs/MetadataRealInv.lean:514): 0 without a body, 8 with a body
  Commonware.Proofs.Metadata.Real.LiveL (Commonware/Proofs/MetadataRealSafe.lean:99): 0 without a body, 8 with a body
  Commonware.Proofs.Metadata.Real.LoadedAs (Commonware/Proofs/MetadataRealInitLoad.lean:33): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.Loads (Commonware/Proofs/MetadataRealInv.lean:201): 0 without a body, 2 with a body
  Commonware.Proofs.Metadata.Real.MidCommit (Commonware/Proofs/MetadataRealCrash.lean:137): 0 without a body, 2 with a body
  Commonware.Proofs.Metadata.Real.OldOrStop (Commonware/Proofs/MetadataRealInitNorm.lean:179): 0 without a body, 4 with a body
  Commonware.Proofs.Metadata.Real.Openable (Commonware/Proofs/MetadataRealInit.lean:41): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.Opens (Commonware/Proofs/MetadataRealInv.lean:329): 0 without a body, 4 with a body
  Commonware.Proofs.Metadata.Real.Patching (Commonware/Proofs/MetadataRealWriteLoop.lean:33): 0 without a body, 4 with a body
  Commonware.Proofs.Metadata.Real.Picked (Commonware/Proofs/MetadataRealInitLive.lean:84): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.PinAt (Commonware/Proofs/MetadataRealPin.lean:599): 0 without a body, 4 with a body
  Commonware.Proofs.Metadata.Real.PinCutAt (Commonware/Proofs/MetadataRealPinV.lean:44): 0 without a body, 4 with a body
  Commonware.Proofs.Metadata.Real.PrefixSafe (Commonware/Proofs/MetadataRealInitNorm.lean:93): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.RoomFor (Commonware/Proofs/MetadataRealStore.lean:112): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.Shows (Commonware/Proofs/MetadataRealSyncPost.lean:99): 0 without a body, 5 with a body
  Commonware.Proofs.Metadata.Real.Started (Commonware/Proofs/MetadataRealBusy.lean:250): 0 without a body, 8 with a body
  Commonware.Proofs.Metadata.Real.StopBad (Commonware/Proofs/MetadataRealInitNorm.lean:174): 0 without a body, 2 with a body
  Commonware.Proofs.Metadata.Real.StoreR (Commonware/Proofs/MetadataRealStoreR.lean:53): 0 without a body, 4 with a body
  Commonware.Proofs.Metadata.Real.SyncEnds (Commonware/Proofs/MetadataRealSyncPost.lean:169): 0 without a body, 8 with a body
  Commonware.Proofs.Metadata.Real.TakesReopen (Commonware/Proofs/MetadataRealCollision.lean:88): 0 without a body, 3 with a body
  Commonware.Proofs.Metadata.Real.Valid (Commonware/Proofs/MetadataRealInv.lean:250): 0 without a body, 5 with a body
  Commonware.Proofs.Metadata.Real.ValidAt (Commonware/Proofs/MetadataRealInv.lean:232): 0 without a body, 5 with a body
  Commonware.Proofs.Metadata.Real.Verifies (Commonware/Proofs/MetadataRealCodec.lean:57): 0 without a body, 2 with a body
  Commonware.Proofs.Metadata.Real.VerifiesWith (Commonware/Proofs/MetadataRealExamplesCrc.lean:28): 0 without a body, 1 with a body
  Commonware.Proofs.Metadata.Real.WriteRule (Commonware/Proofs/MetadataRealInv.lean:849): 3 without a body, 12 with a body
  Commonware.Proofs.Metadata.Real.WriteRuleQuiet (Commonware/Proofs/MetadataRealSync.lean:359): 3 without a body, 12 with a body
  Commonware.Proofs.Metadata.Real.opensRI (Commonware/Proofs/MetadataRealSyncAlways.lean:434): 0 without a body, 5 with a body
  Commonware.Proofs.Metadata.Real.safeI (Commonware/Proofs/MetadataRealSafeAlways.lean:27): 0 without a body, 5 with a body
  Commonware.Proofs.Metadata.Real.tornAt (Commonware/Proofs/MetadataRealCopies.lean:107): 0 without a body, 4 with a body
  Commonware.Proofs.Metadata.Real.tornCutAt (Commonware/Proofs/MetadataRealCut.lean:169): 0 without a body, 4 with a body
  Commonware.Proofs.Paged.Published (Commonware/Proofs/PagedWriterShrink.lean:390): 0 without a body, 1 with a body
  Commonware.Proofs.Paged.Retired (Commonware/Proofs/PagedWriterShrink.lean:401): 0 without a body, 1 with a body
  Commonware.Proofs.Paged.Shrinking (Commonware/Proofs/PagedWriterShrink.lean:396): 0 without a body, 1 with a body
  Commonware.Proofs.Paged.SlotVerifies (Commonware/Proofs/PagedValidate.lean:45): 0 without a body, 2 with a body
  Commonware.Proofs.PagedClient.Live (Commonware/Proofs/PagedWriterClient.lean:79): 0 without a body, 5 with a body
  Commonware.Proofs.PagedClient.Recoverable (Commonware/Proofs/PagedWriterClient.lean:70): 0 without a body, 2 with a body
  Commonware.Proofs.PagedClient.Reopened (Commonware/Proofs/PagedWriterClientRecover.lean:56): 0 without a body, 6 with a body
  Commonware.Proofs.PagedInv.AllFull (Commonware/Proofs/PagedWriterInv.lean:180): 0 without a body, 2 with a body
  Commonware.Proofs.PagedInv.FullPage (Commonware/Proofs/PagedWriterInv.lean:93): 0 without a body, 2 with a body
  Commonware.Proofs.PagedInv.Inv (Commonware/Proofs/PagedWriterInv.lean:199): 0 without a body, 5 with a body
  Commonware.Proofs.PagedInv.Ready (Commonware/Proofs/PagedWriterPathFlushSpec.lean:208): 0 without a body, 5 with a body
  Commonware.Proofs.PagedInv.Shape (Commonware/Proofs/PagedWriterInv.lean:140): 0 without a body, 3 with a body
  Commonware.Proofs.PagedInv.Vis (Commonware/Proofs/PagedWriterInv.lean:163): 0 without a body, 2 with a body
  Commonware.Proofs.PagedJournal.DurableLen (Commonware/Proofs/PagedWriterJournal.lean:813): 0 without a body, 5 with a body
  Commonware.Proofs.PagedJournal.GhostOk (Commonware/Proofs/PagedWriterJournal.lean:474): 0 without a body, 2 with a body
  Commonware.Proofs.PagedJournal.PrefixHeld (Commonware/Proofs/PagedWriterJournal.lean:43): 0 without a body, 2 with a body
  Commonware.Proofs.PagedJournal.ValidPrefix (Commonware/Proofs/PagedWriterJournal.lean:36): 0 without a body, 2 with a body
  Commonware.Proofs.PagedOpen.OpenSafe (Commonware/Proofs/PagedWriterOpenPages.lean:63): 0 without a body, 3 with a body
  Commonware.Proofs.PagedOpen.Opened (Commonware/Proofs/PagedWriterOpen.lean:700): 0 without a body, 6 with a body
  Commonware.Proofs.PagedOpen.PrefixFull (Commonware/Proofs/PagedWriterOpenPages.lean:70): 0 without a body, 2 with a body
  Commonware.Proofs.PagedOpen.ScanIn (Commonware/Proofs/PagedWriterOpenScan.lean:95): 0 without a body, 5 with a body
  Commonware.Proofs.PagedOpen.ScanKept (Commonware/Proofs/PagedWriterOpenScan.lean:176): 0 without a body, 3 with a body
  Commonware.Proofs.PagedOpen.TailCut (Commonware/Proofs/PagedWriterOpenPages.lean:55): 0 without a body, 2 with a body
  Commonware.Proofs.PagedRead.BatchOk (Commonware/Proofs/PagedReadWorld.lean:144): 0 without a body, 1 with a body
  Commonware.Proofs.PagedRead.Env (Commonware/Proofs/PagedReadWorld.lean:150): 0 without a body, 1 with a body
  Commonware.Proofs.PagedRead.FillError (Commonware/Proofs/PagedReadFill.lean:37): 0 without a body, 2 with a body
  Commonware.Proofs.PagedRead.PageFull (Commonware/Proofs/PagedReadReplay.lean:215): 0 without a body, 2 with a body
  Commonware.Proofs.PagedRead.ReadBatchResult (Commonware/Proofs/PagedReadBatch.lean:142): 0 without a body, 3 with a body
  Commonware.Proofs.PagedRead.ReplayAt (Commonware/Proofs/PagedReadReplay.lean:254): 0 without a body, 2 with a body
  Commonware.Proofs.PagedScan.Quiet (Commonware/Proofs/PagedWriterScanLoop.lean:143): 0 without a body, 3 with a body
  Commonware.Proofs.PagedScan.keptBelow (Commonware/Proofs/PagedWriterScanJournal.lean:298): 0 without a body, 2 with a body
  Commonware.Proofs.PagedSeal.CountOver (Commonware/Proofs/PagedSealSpec.lean:156): 0 without a body, 1 with a body
  Commonware.Proofs.PagedSeal.Quiet (Commonware/Proofs/PagedSealSpec.lean:522): 0 without a body, 3 with a body
  Commonware.Proofs.PagedSeal.SealIO (Commonware/Proofs/PagedSealSpec.lean:538): 0 without a body, 2 with a body
  Commonware.Proofs.PagedSealed.Backed (Commonware/Proofs/PagedSealedReplay.lean:629): 0 without a body, 2 with a body
  Commonware.Proofs.PagedSealed.BlobHolds (Commonware/Proofs/PagedSealedBacked.lean:119): 0 without a body, 2 with a body
  Commonware.Proofs.PagedSealed.QueueRead (Commonware/Proofs/PagedSealedAlways.lean:40): 0 without a body, 1 with a body
  Commonware.Proofs.PagedSealed.Ready (Commonware/Proofs/PagedSealedReplay.lean:514): 0 without a body, 3 with a body
  Commonware.Proofs.PagedSealed.ReplayReady (Commonware/Proofs/PagedSealedBacked.lean:198): 0 without a body, 3 with a body
  Commonware.Proofs.PagedSession.Keeps (Commonware/Proofs/PagedWriterSessionBytes.lean:175): 0 without a body, 2 with a body
  Commonware.Proofs.PagedShrink.HoldsPrefix (Commonware/Proofs/PagedWriterPathShrink.lean:692): 0 without a body, 2 with a body
  Commonware.Proofs.PagedShrink.KeepsPrefix (Commonware/Proofs/PagedWriterPathShrinkTail.lean:492): 0 without a body, 2 with a body
  Commonware.Proofs.PagedShrink.ShrinkStep (Commonware/Proofs/PagedWriterPathShrink.lean:437): 0 without a body, 2 with a body
  Commonware.Proofs.PagedShrink.ShrunkTo (Commonware/Proofs/PagedWriterPathShrinkRun.lean:205): 0 without a body, 5 with a body
  Commonware.Proofs.PagedShrink.Staged (Commonware/Proofs/PagedWriterPathShrink.lean:345): 0 without a body, 1 with a body
  Commonware.Proofs.PagedShrink.Staging (Commonware/Proofs/PagedWriterPathShrink.lean:421): 0 without a body, 1 with a body
  Commonware.Proofs.PagedShrink.Trunc (Commonware/Proofs/PagedWriterPathShrinkTail.lean:789): 0 without a body, 2 with a body
  Commonware.Proofs.PagedShrink.TruncCut (Commonware/Proofs/PagedWriterPathShrinkRun.lean:502): 0 without a body, 2 with a body
  Commonware.Proofs.PagedShrink.TruncHeld (Commonware/Proofs/PagedWriterPathShrinkRun.lean:89): 0 without a body, 2 with a body
  Commonware.Proofs.PagedSnapshot.SealedOf (Commonware/Proofs/PagedSnapshot.lean:44): 0 without a body, 5 with a body
  Commonware.Proofs.PagedSync.HandleOf (Commonware/Proofs/PagedWriterSyncRules.lean:561): 0 without a body, 1 with a body
  Commonware.Proofs.PagedSync.NoFailSt (Commonware/Proofs/PagedWriterHealthy.lean:432): 0 without a body, 1 with a body
  Commonware.Proofs.PagedTip.Laws.DrainedAt (Commonware/Proofs/PagedTipLawsDrain.lean:59): 0 without a body, 3 with a body
  Commonware.Proofs.PagedTip.Laws.Inv (Commonware/Proofs/PagedTipLaws.lean:121): 0 without a body, 3 with a body
  Commonware.Proofs.PagedView.Laws.TailInv (Commonware/Proofs/PagedViewLaws.lean:72): 0 without a body, 3 with a body
  Commonware.Proofs.PagedView.Laws.ViewInv (Commonware/Proofs/PagedViewLaws.lean:103): 0 without a body, 3 with a body
  Commonware.Proofs.TryJoinAll.DropsKeep (Commonware/Proofs/UtilsTryJoinAllRule.lean:84): 1 without a body, 0 with a body
  Commonware.Proofs.TryJoinAll.ElemOut (Commonware/Proofs/UtilsTryJoinAllHandles.lean:819): 0 without a body, 1 with a body
  Commonware.Proofs.TryJoinAll.ElemRest (Commonware/Proofs/UtilsTryJoinAllHandles.lean:814): 0 without a body, 4 with a body
  Commonware.Proofs.TryJoinAll.HInv (Commonware/Proofs/UtilsTryJoinAllHandles.lean:979): 0 without a body, 4 with a body
  Commonware.Proofs.TryJoinAll.HSlot (Commonware/Proofs/UtilsTryJoinAllHandles.lean:965): 0 without a body, 4 with a body
  Commonware.Proofs.TryJoinAll.JStateT (Commonware/Proofs/UtilsTryJoinAllAlways.lean:550): 0 without a body, 1 with a body
  Commonware.Proofs.TryJoinAll.JoinAbs (Commonware/Proofs/UtilsTryJoinAllRule.lean:1082): 0 without a body, 1 with a body
  Commonware.Proofs.TryJoinAll.JoinH (Commonware/Proofs/UtilsTryJoinAllHandles.lean:799): 0 without a body, 1 with a body
  Commonware.Proofs.TryJoinAll.ReadyRest (Commonware/Proofs/UtilsTryJoinAllHandles.lean:700): 0 without a body, 4 with a body
  Commonware.Proofs.TryJoinAll.SyncRest (Commonware/Proofs/UtilsTryJoinAllHandles.lean:532): 0 without a body, 2 with a body
  Commonware.Proofs.TryJoinAll.Yields (Commonware/Proofs/UtilsTryJoinAllRule.lean:387): 1 without a body, 0 with a body
  Commonware.Raw.Rep.Live (Commonware/Core/RawConcRep.lean:421): 0 without a body, 3 with a body
  Commonware.Raw.Rep.Names (Commonware/Core/RawConcRep.lean:430): 0 without a body, 1 with a body
  Commonware.Raw.Rep.SoleRef (Commonware/Core/RawConcRep.lean:742): 0 without a body, 3 with a body
  Commonware.Raw.Rep.TaskStep (Commonware/Core/RawConcRep.lean:458): 0 without a body, 3 with a body

# Looked through

  core.mem.drop_glue: the drop of a value: it calls the destructor of the type, Destruct.drop_glue
  instIntoOfFrom: Into from From: into calls From.from

# End of the report
