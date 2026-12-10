import Commonware.Proofs.JournalRealInitScope
import Commonware.Proofs.JournalRealPinClauses

/-!
# The generated fixed journal meets the clauses of its interface

`realLive` is the instance of `Live` (`Interface/JournalSpec.lean`) at the generated
`Journal<Storage, A>` on the model storage, with the generated checkpoint store and blob set,
and `realAppends` the instance of `Appends` at `Journal<Storage, u64>`. Their fields are
definitions over the generated journal and their clauses are theorems, both in
`Proofs/JournalRealClauses.lean`, from the `FixedJournal*` and `Glue/JournalModel*` files:

```text
 field     here                                            from
 Rep       RepI of the boxed state: SyncReady (world at     Glue/JournalModelSync,
           rest, store usable with room, the items in one   FixedJournalCheckpointScope,
           tail blob, synced known durable), every crash    FixedJournalTailOk,
           state reopens the store with a watermark of at   JournalRealRest
           most synced, loads the watermark only, has
           copies of at most 29 bytes and holds a record
           of the tail page that claims at most the
           buffered bytes, size = bounds.end short of the
           end of the tail blob, start = bounds.start at a
           multiple of the items per blob, room below the
           store's headroom, no failed sync stored in the
           tail, no started sync held by the checkpoint
           store
 Keeps     KeepsR: the items p .. k in CRC-valid pages of   LawsW.Backed, Opens and load
           their blob, the checkpoint store reopens to     of the interface of Metadata,
           the watermark only, at most a backed position,  Scope.CopiesLe
           and its copies have at most 29 bytes
 Torn      RealTornP: TornR, Torn of the interface of     R3Pub.TornView, tornR_of_view,
           Metadata at the checkpoint store that persist  sync_pinR
           inside Inner::sync stages, with a copy of
           {p}-metadata torn at the world of the crash
           (CopyTornIn). Commit needs no exception with
           KeepsR (commit_clause)
 torn_pin  that copy: it ends in the CRC-32C of the       torn_pin_clause
           bytes before it and no whole crash of the
           world leaves it
 sync      Inner::sync awaited                             R3Main.sync_model, SyncDone.ready
 commit    Inner::commit awaited                           R3Live.commit_model, commit_always
 size,     reads of bounds.end and bounds.start            the generated Inner::size,
 pruning                                                   Inner::pruning_boundary
 Fits      AppendFits: no rollover to a new blob, the       JournalRealClauses
           item fits the page the blob's items end in
 append    Inner::append awaited: its fast path,           FixedJournalAppend,
           Writable::try_append_value into the tip of      PagedTipLawsValue
           the tail writer, no I/O

 realAppends (u64 items) bounds the items from above and keeps the scope of a reopen:
 Rep       RealRepS: RepI as above, and RepS: every        JournalRealScopeRest,
           crash state has no blob in {p}, at most the     JournalRealScopeWalk
           tail blob in {p}-blobs, a watermark in the
           store, a page of room in the tail blob, and
           the store has room for four commits beyond
           the syncs of the view
 Keeps     KeepsS: KeepsR, no position at or above the     RepS.keptS, sync_clauseS,
           bound backed in the blobs, and the scope of     commit_clauseS, append_clauseS
           the recovery theorems (ScopeJ)
 Torn      RealTornS: RealTornP, or a whole torn tail     JournalRealTorn: TornJ,
           page whose slot verifies by coincidence         TornJX; JournalRealPinClauses:
           (TornJ), with that slot torn at the world of    backed_le_or_big, sync_pinJ,
           the crash (TailPageTorn)                        commit_pinJ
 torn_pin  RealTornP as above. The tail page: a page of    torn_pin_clauseS
           a section blob of {p}-blobs whose CRC slot
           verifies, torn at the world of the crash
```

`Live` and `Appends` state safety only, and alone they say nothing: every set of operations
meets them with a `Rep` that no handle meets (`Live.vacuous`, `Appends.vacuous`). `realFresh`
is the instance of `Fresh` at the generated journal of `u64` items: `Journal::init` in a new run
on an empty storage returns, on every healthy run, a handle that meets `RealRepS`
(`init_empty_clauseS`, `JournalRealInitScope.lean`: Ok on a healthy run by `init_empty_wph`,
and on every run an Ok result stands for the view of no item and keeps every crash state in the
scope of a reopen). So the handles of `RealRepS` include the one that `init` returns
(`Fresh.fresh_handle`). With it the generated code meets `append_ok` (`append_ok_real`, on
every run, the fast path issues no request), `commit_ok` (`commit_ok_clause`,
`JournalRealHealthy.lean`), `sync_ok` (`sync_ok_clause`), `rep_tape` (`rep_tape_clauseS`), and
with the new run `NextRunS` `nextRun_tape` and `fresh_run` (`nextRunS_tape`,
`fresh_run_clauseS`). `NextRunS` is `NextRunR` (`FixedJournalNewRun.lean`: a reboot with the
memory the caller built, whose weak memory holds the counter of the page cache, for a
configuration that `Journal::init` accepts, `CfgOk`) for a configuration whose blobs fit the
file limit with two pages to spare (`CfgFits`), a bound that `Journal::init` does not check. Of
the two clauses that `Spec` adds, `nextRun_rep` holds at the generated journal
(`nextRun_rep_clauseS`: a handle carries `CfgOk` and `CfgFits` of its configuration, and a
caller's memory can hold the counter of its page cache). Not yet: `init_spec`, the open of a disk
that a crash left. `Fresh` does not pin `Keeps`, so the statements below, which name the
instance only as some instance of `Fresh`, say nothing of the bytes a crash leaves: an instance
may take `Keeps` true of every disk and `Torn` false. They say that the world stays tame, that
no call panics or diverges, and on a healthy run that every call returns Ok with the handle of
its view. A journal whose `sync` and `commit` return Ok and write nothing meets them too
(`JournalTornScope.noop_fresh`): only `Spec.init_spec`, not proved here, ties `Keeps` to what
a reopen shows. The instance they are proved with keeps the items in CRC-valid pages, backs no
position past the size of the view and keeps every crash state in the scope of a reopen, but for
a checksum coincidence on a unit torn in the world of the crash (`realAppends`, `KeepsS`,
`RealTornS`).

The values of the items: `Rep` and `Keeps` here read none (`RealRep` holds for every value of
the items of the view, `KeepsR` for every value of the kept ones), so the clauses of `Live` and
`Appends` say nothing about which item the generated journal stores. Only the clause of `read`
(`Reads`) observes them, and the generated journal has no instance of `Reads`: `Journal::read`
is not generated yet. Its path `Contiguous::read` of `Journal` (fixed.rs), `Reader::read`,
`Reader::try_read_sync`, `Reader::read_miss`, `Reader::locate` and `Blobs::get` (blobs.rs) is
not among the extraction targets. The reads of the page cache it ends in
(`CacheRef::read_cached`, `CacheRef::read_after_miss`) are generated.

The layout `geomOf cfg` puts the blobs in `{partition}-blobs`: a journal whose legacy partition
holds its blobs is not covered. `Rep` carries the scope of the internal theorems: every item
in one tail blob from a blob-aligned start, less than one page buffered, no sync of a sealed
blob pending, a checkpoint that holds the watermark only (no `init_at_size`, no clear).
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedRecovery (toInt_eq_toNat)
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3Pub (JCfg InvD homeOf TornView dur)
open Commonware.Proofs.Journal.Model (Rest Backed Holds SyncReady SyncDone syncEntries
  holds_backed)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.metadata (Config)

variable {A : Type} [commonware_codec.codec.FixedSize A]

open commonware_storage.journal.contiguous.fixed (Journal)

variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]

section commit

variable [PagedInv.PathEnv]

/-! ## The instance -/

/--
The generated `Journal<Storage, A>` on the model storage meets the clauses of `Live`
(`Interface/JournalSpec.lean`), for every world and every oracle.

Its choices: `Rep` is `RepI` of the boxed state (the journal is ready for a sync: one tail
blob from a blob-aligned start in `{partition}-blobs`, less than one page buffered, no sync of
a sealed blob pending, the checkpoint store usable with room and holding the watermark only,
and in every crash state the record of the tail page claims at most the buffered bytes),
`Keeps` is `KeepsR` (the items in CRC-valid pages of their blob, the checkpoint store reopens
to the watermark only and claims no unbacked item, in the words of the interface of
`Metadata`, and its copies have at most 29 bytes), `Torn` is `RealTornP`: `Torn` of the
interface of `Metadata` at the checkpoint store that the persist inside `Inner::sync` stages,
with a copy of the checkpoint that ends in the CRC-32C of the bytes before it and is torn at the
world of the crash (`sync_clauseP`, `torn_pin_clause`). A handle that
`Journal::init` returns meets `Rep` when its items lie in one blob and its checkpoint holds
the watermark only (`rep_of_init`).
-/
noncomputable def realLive
    : Live (realOps (A := A)) where
  Rep := RealRep
  Keeps := KeepsR (A := A)
  Torn := RealTornP
  rep_safe _ _ _ h := RepI.kept h
  torn_pin := torn_pin_clause
  size_spec := size_clause
  pruning_spec := pruning_clause
  sync_spec := sync_clauseP
  commit_spec a s w h := commit_clause a s w h

end commit

/-! ## Appends of `u64` items -/

/--
The generated `Journal<Storage, u64>` on the model storage meets the clauses of `Appends`
(`Interface/JournalSpec.lean`): the clauses of `Live` and the clause of `append`, for every
world and every oracle, with crash states bounded from above and in the scope of a reopen.

Its choices: `Rep` is `RealRepS`: `RepI` as `realLive`, and `RepS`, which keeps every crash
state in the scope of a reopen (`JournalRealScopeRest.lean`). `Keeps` is `KeepsS`: `KeepsR`, no
position at or above the bound backed in the blobs a reopen reads, and the scope of the recovery
theorems (`ScopeJ`, `JournalRealScope.lean`). `Torn` is `RealTornS`: `RealTornP` of `realLive`,
or a whole torn page of the tail blob whose slot verifies (`TornJ`), which the rewrite of that
page by `sync` and `commit` can leave, with that slot torn at the world of the crash. Both are
units torn at the world of the crash (`torn_pin_clauseS`).
`Fits` is `AppendFits`, the fast path of the append in the user's terms: the size after the
append fits `u64`, the item lands in the blob that holds the pruning boundary without filling
it, and its eight bytes fit the page the items of that blob end in.
The flush threshold of the tail writer holds that page: every writer has at least two pages
(`RepI.capOk`).
-/
noncomputable def realAppends [LawProof.OwnerDropsRun RawBytes.callerOwners]
    : Appends (realOps (A := U64)) where
  Rep := RealRepS
  Keeps := KeepsS (A := U64)
  Torn := RealTornS
  rep_safe _ _ _ h := RepS.keptS h.1 h.2 (by decide)
  torn_pin := torn_pin_clauseS
  size_spec a s w h := size_clause a s w h.1
  pruning_spec a s w h := pruning_clause a s w h.1
  sync_spec := sync_clauseSP (by decide)
  commit_spec := commit_clauseSP (by decide)
  Fits := AppendFits
  append_spec := append_clauseS

/--
The generated `Journal<Storage, u64>` started from an empty storage meets `Fresh`: `realAppends`,
`Journal::init` in a new run on a storage with no blob returns on a healthy run a handle of a
journal of no item in the scope of a reopen (`init_empty_clauseS`), and on a healthy run
`sync`, `commit` and `append` return Ok (`sync_ok_clause`, `commit_ok_clause`,
`append_ok_real`). Its new run is `NextRunS`: `NextRunR` for a configuration whose blobs fit
the file limit (`CfgFits`).
-/
noncomputable def realFresh [LawProof.OwnerDropsRun RawBytes.callerOwners]
    : Fresh (realOps (A := U64)) where
  toAppends := realAppends
  NextRun := NextRunS (A := U64)
  rep_tape := rep_tape_clauseS
  nextRun_tape := nextRunS_tape
  fresh_run := fresh_run_clauseS
  init_empty ctx cfg w h := init_empty_clauseS (A := U64) (by decide) ctx cfg w h
  sync_ok a s w h := sync_ok_clause a s w h.1
  commit_ok a s w h := commit_ok_clause a s w h.1
  append_ok a s w x h := append_ok_real a s w x h.1

/-! ## The statement at the generated journal -/

/--
A script of `sync`, `commit`, `size` and `pruning_boundary` on the generated journal of `u64`
items, run from a handle.

The generated journal has an instance `sp` of `Fresh` at its public functions: its handles
stand for views, the one that `Journal::init` returns on a storage with no blob among them
(`Fresh.fresh_handle`, `init_runs_real`). Premises: the handle stands for view `a`
(`sp.Rep a s w`), and the script appends nothing and has a sync left at each sync (`LiveOk`).
- Ok: the handle stands for the view at the end of the script.
- Err (a call failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- crash: in every world the run passes through, every crash state is one of a point of the
  script: it meets `Keeps` of the items of that point, in the terms of the instance, or holds a
  torn image of a sync or commit from it with a unit that a reopen checks torn in that world
  (`TornOf`, `TornPinV`: a copy of `{p}-metadata` that ends in the CRC-32C of the bytes before
  it, or a CRC slot of a page of the blob of a section of the view that verifies, with bytes
  that no crash of that world leaves when each pending write and resize lands entirely or not
  at all). `Fresh` does not pin `Keeps`, so this says nothing more of the bytes a crash leaves.
-/
theorem live_script_real [LawProof.OwnerDropsRun RawBytes.callerOwners]
    : ∃ sp : Fresh (realOps (A := U64)),
    ∀ {a : View U64 JCfg} {s : Journal Storage U64} {w : World}, sp.Rep a s w →
      ∀ p : List (Call U64), ScriptOk LiveOk a p →
        wpv (sp.ScriptCrash a p) (Live.runScript (realOps (A := U64)) p s)
          (sp.scriptPost a p) w :=
  ⟨realFresh, fun h p hp => realFresh.toAppends.toLive.script h p hp⟩

/--
A script of `append`, `sync`, `commit`, `size` and `pruning_boundary` on the generated journal
of `u64` items, run from a handle.

The generated journal has an instance `sp` of `Fresh` at its public functions, as for
`live_script_real`. Premises: the handle stands for view `a` (`sp.Rep a s w`), every append of
the script starts from a view that `sp.Fits` (at least every view of at most one item from
position 0 of the configuration of `fresh_run`), and every sync has a sync left (`SpecOk`).
- Ok: the handle stands for the view at the end of the script: `append` returned the positions
  `size`, `size + 1`, ...
- Err (a call failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- crash: as `live_script_real`, in the terms of the instance.
-/
theorem append_script_real [LawProof.OwnerDropsRun RawBytes.callerOwners]
    : ∃ sp : Fresh (realOps (A := U64)),
    ∀ {a : View U64 JCfg} {s : Journal Storage U64} {w : World}, sp.Rep a s w →
      ∀ p : List (Call U64), ScriptOk (SpecOk sp.Fits) a p →
        wpv (sp.ScriptCrash a p) (Live.runScript (realOps (A := U64)) p s)
          (sp.scriptPost a p) w :=
  ⟨realFresh, fun h p hp => realFresh.toAppends.script h p hp⟩

/--
The same script on a healthy machine: no call returns an error.

The generated journal has an instance `sp` of `Fresh` at its public functions, as for
`live_script_real`. Premises: those of `append_script_real`, and a healthy run (`wph`).
- Ok: the handle stands for the view at the end of the script.
- Err, panic, crash, divergence: never.
-/
theorem script_healthy_real [LawProof.OwnerDropsRun RawBytes.callerOwners]
    : ∃ sp : Fresh (realOps (A := U64)),
    ∀ {a : View U64 JCfg} {s : Journal Storage U64} {w : World}, sp.Rep a s w →
      ∀ p : List (Call U64), ScriptOk (SpecOk sp.Fits) a p →
        wph (Live.runScript (realOps (A := U64)) p s)
          (okWith fun s' w' => sp.Rep (a.final p) s' w') w :=
  ⟨realFresh, fun h p hp => realFresh.script_healthy h p hp⟩

/--
The premises of the statements above hold at a real run: `Journal::init` in a new run on an
empty storage, on an oracle `τ`, returns Ok with a handle `s` that stands for a view `a` of no
item with a sync left, from which the script `append x`, `sync` is in scope.

The generated journal has an instance `sp` of `Fresh` at its public functions, as for
`live_script_real`. Premises: none.
-/
theorem init_runs_real [LawProof.OwnerDropsRun RawBytes.callerOwners]
    : ∃ sp : Fresh (realOps (A := U64)),
    ∃ (ctx : Storage) (cfg : JCfg) (w : World) (τ : Nat → Nat) (s : Journal Storage U64)
      (w' : World) (a : View U64 JCfg),
      sp.NextRun cfg .empty w ∧
      (call ((realOps (A := U64)).init ctx cfg)).result (w.withTape τ) = .ok (.Ok s) w' ∧
      sp.Rep a s w' ∧ a.size = 0 ∧ a.start = 0 ∧ 0 < a.room ∧
      ∀ x : U64, ScriptOk (SpecOk sp.Fits) a [.append x, .sync] :=
  ⟨realFresh, realFresh.init_runs⟩


end Commonware.Proofs.Interface.Journal.Real
