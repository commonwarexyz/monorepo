import Commonware.Proofs.JournalFields
import Commonware.Proofs.Interface.JournalSpec
import Commonware.Proofs.Interface.MetadataReal
import Commonware.Proofs.FixedJournalR3Main
import Commonware.Proofs.FixedJournalAppend
import Commonware.Proofs.FixedJournalCheckpointScope
import Commonware.Proofs.FixedJournalComplete
import Commonware.Proofs.FixedJournalTailOk
import Commonware.Proofs.FixedJournalR3MainAlways
import Commonware.Proofs.JournalRealRest

/-!
# The clauses of the fixed journal interface at the generated journal

The fields and clauses that `realLive` (`Interface/JournalReal.lean`) is built from: definitions
over the generated `Journal<Storage, A>` on the model storage, with the generated checkpoint store
and blob set, and the theorems that they meet the clauses of `Live`
(`Interface/JournalSpec.lean`). They name the boxed state, its fields and internal functions,
so they live outside `Proofs/Interface`: a refactor of the journal changes them, not a statement.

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
 Torn      TornR: Torn of the interface of Metadata at     R3Pub.TornView, tornR_of_view
           the checkpoint store that persist inside
           Inner::sync stages. Its left or right blob    tornR_crc
           ends in the CRC-32C of the bytes before it.
           The instance pins it at the world of the      JournalRealPinClauses
           crash (RealTornP)
 sync      Inner::sync awaited                             R3Main.sync_model, SyncDone.ready
 commit    Inner::commit awaited                           R3Live.commit_model, commit_always
 size,     reads of bounds.end and bounds.start            the generated Inner::size,
 pruning                                                   Inner::pruning_boundary
```

The layout `geomOf cfg` puts the blobs in `{partition}-blobs`: a journal whose legacy partition
holds its blobs is not covered. `RepI` carries the scope of the internal theorems: every item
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
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open Commonware.Proofs.Interface.Metadata.Real (realSpec)

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-! ## The fields -/

/-- The layout of the blobs of a journal with configuration `cfg`: the page size of its page cache,
the size of an item, the items per blob, the partition `{partition}-blobs` and the eight byte
name of each blob. -/
noncomputable def geomOf (cfg : JCfg) : Geom where
  ps := (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat
  item := (FixedRecovery.chunk A).toNat
  perBlob := cfg.items_per_blob.val.toNat
  part := FixedJournal.blobsName cfg.partition
  key b := FixedJournal.Recover.blobKey b.toUInt64

/-- The oldest blob of a journal with configuration `cfg` and pruning boundary `p`. -/
def loOf (cfg : JCfg) (p : Nat) : Nat := p / cfg.items_per_blob.val.toNat

/-- The items per blob of a configuration are not zero. -/
theorem ipb_pos (cfg : JCfg) : 0 < cfg.items_per_blob.val.toNat := by
  have h0 : RInt.toInt cfg.items_per_blob.val ≠ 0 := by
    intro h0
    apply cfg.items_per_blob.ne
    apply FixedRecovery.u64_ext
    rw [h0]
    rfl
  rw [FixedRecovery.toInt_eq_toNat] at h0
  omega

/-- The page size of the page cache of a configuration. -/
noncomputable def psOfCfg (cfg : JCfg) : Nat :=
  (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat

/--
The configurations that `Journal::init` accepts.
- The partition name is valid: "Partition names must be non-empty and contain only ASCII
  alphanumeric characters, dashes (`-`), or underscores (`_`)" (`Storage`, runtime lib.rs).
  The journal opens `{partition}`, `{partition}-blobs` and `{partition}-metadata`.
- The partition name has at most 246 bytes: "A partition name can have at most 255 bytes"
  (`Storage`), and `{partition}-metadata` has nine bytes more. `Journal::init` opens it first
  (`Checkpoint::open`), so a longer name makes it return the error of `Storage`.
- The write buffer rounded up to a whole number of pages fits `usize`. The paged writer rounds
  it up with `next_multiple_of` (`adjusted_capacity`, writer.rs), which panics where that
  overflows, as the production code does with the overflow checks of every profile of the
  workspace. The docs of the configuration do not state this bound.
-/
def CfgOk (cfg : JCfg) : Prop :=
  validPartition cfg.partition = true ∧ cfg.partition.utf8ByteSize ≤ 246 ∧
    PagedTip.nextMul (PagedTip.un cfg.write_buffer.val) (psOfCfg cfg) < 2 ^ 64

/-- Disk `d` keeps the items `p .. k` of a journal with configuration `cfg`: each lies in a
page of its blob that passes the CRC check, and the checkpoint store reopens (`Opens` of the
interface of `Metadata`) to entries (`load`) that hold the watermark only, at most a backed
position. Each copy of the store has at most 29 bytes, the length of a copy of the watermark
alone: so a stopped reset of the store keeps these items but for a CRC-32C collision
(`cut_keeps_or_collision`). It does not read the values of the items (`_v`): no read of the
journal is generated, so no clause observes them (`Reads`). Nor does it bound the items from
above (`_m`): no clause of `Live` or `Fresh` reads that bound, only `Spec.init_spec` does. -/
def KeepsR
    (cfg : JCfg) (_v : Nat → A) (p k _m : Nat) (d : Disk) : Prop :=
  ∃ x : U64, x.toNat = k ∧ Backed (geomOf (A := A) cfg) (loOf cfg p) d x ∧
    realSpec.Opens (homeOf cfg.partition) d ∧
    (∃ b : U64, Commonware.Proofs.Journal.WmLe (realSpec.load (homeOf cfg.partition) d) b ∧
      Backed (geomOf (A := A) cfg) (loOf cfg p) d b) ∧
    Scope.WmOnly (realSpec.load (homeOf cfg.partition) d) ∧
    Scope.CopiesLe (homeOf cfg.partition).partition 29 d

/-- Disk `d` holds a torn image of the commit that `Inner::sync` on `j` makes from world `w`,
whose checksum verifies and that a reopen takes: `tornAt` of the checkpoint store that `persist`
stages (the boundary hint and `bounds.end` as watermark), the `Torn` of the interface of
`Metadata` at the generated store. -/
def TornR
    (j : Inner Storage A) (w : World) (d : Disk) : Prop :=
  tornAt (R3Always.syncStore j) w d

/-- The boxed state `j` of a journal handle in world `w` stands for view `a`. -/
structure RepI
    (a : View A JCfg) (j : Inner Storage A) (w : World) : Prop where
  /-- The journal is ready for a sync with `synced` known durable, and every crash state
  shows a watermark of at most `synced`. -/
  ready : ∃ k : U64, k.toNat = a.synced ∧
    SyncReady (geomOf (A := A) a.cfg) (loOf a.cfg a.start) (homeOf a.cfg.partition) j k w ∧
    CrashSafe (fun d =>
      Commonware.Proofs.Journal.WmLe ((storeContract 0).durable (homeOf a.cfg.partition) d) k) w
  /-- Every crash state reopens the checkpoint store. -/
  opens : CrashSafe (Opens (homeOf a.cfg.partition).partition) w
  size : j.bounds.«end».toNat = a.size
  start : j.bounds.start.toNat = a.start
  le : a.synced ≤ a.size
  /-- The store has room for the syncs of the view and one more commit. -/
  room : a.room < ((storeContract 0).abs j.checkpoint.metadata).headroom
  /-- The tail blob starts at or below the end: the items below `size` start in it. -/
  lo_le : loOf a.cfg a.start * a.cfg.items_per_blob.val.toNat ≤ a.size
  /-- The items per blob are those of the configuration. -/
  per_blob : j.perBlob.toNat = a.cfg.items_per_blob.val.toNat
  /-- Every crash state is in the scope of the interface: its checkpoint loads the watermark
  only and its copies have at most 29 bytes. -/
  scope : CrashSafe (Scope.ScopeD (homeOf a.cfg.partition).partition) w
  /-- The checkpoint stages the watermark only. -/
  wm_only : Scope.WmOnly ((storeContract 0).abs j.checkpoint.metadata).staged
  /-- The pruning boundary is a multiple of the items per blob. -/
  aligned : isMultiple j.bounds.start j.perBlob = true
  /-- The tail holds no failed sync: the next wait for its sync state does not return a failure
  stored by an earlier call. -/
  tail_ok : Commonware.Proofs.Journal.Model.TailOk j.blobs.tail.sync_state w
  /-- The checkpoint store holds no started sync: its next sync starts from rest, so no failure
  of an earlier one is stored in it. -/
  cp_quiet : (storeContract 0).inflight j.checkpoint.metadata w = none
  /-- `Journal::init` accepts the configuration: a new run with it exists on every disk. -/
  cfg_ok : CfgOk a.cfg
  /-- In every crash state the page that the buffered bytes of the tail belong to is whole or
  past the end of the blob, and its record claims at most those bytes (`RecJ`). What a crash
  inside the next sync or commit backs is bounded from above by it (`JournalRealUpper.lean`).
  -/
  tip_le : CrashSafe (RecJ (geomOf (A := A) a.cfg) (loOf a.cfg a.start) j.blobs) w
  /-- The items end inside blob `lo`, short of its end: no item lies in a later blob. -/
  end_lt : a.size < (loOf a.cfg a.start + 1) * a.cfg.items_per_blob.val.toNat

/-! ## Facts the clauses use -/

/-- A handle's world is tame and every crash state keeps the items of the view. -/
theorem RepI.kept
    {a : View A JCfg} {j : Inner Storage A} {w : World} (h : RepI a j w) :
    SafeAt (KeptBy (KeepsR (A := A)) a) w := by
  obtain ⟨⟨k, hk, hr, hwm⟩, hop, -, -, -, -, -, -, hsc, -, -, -, -⟩ := h
  refine ⟨R3Always.tame_of_rest hr.rest, fun d hd => ?_⟩
  have hb := holds_backed hr.holds d hd
  exact ⟨k, hk, hb, hop d hd, ⟨k, hwm d hd, hb⟩, (hsc d hd).1, (hsc d hd).2⟩

/-- Whether a store holds a started sync is a fact of the handle: it reads no world. -/
theorem quiet_world
    {s : Commonware.Proofs.Metadata.Real.Store} {w w' : World}
    (h : (storeContract 0).inflight s w = none) : (storeContract 0).inflight s w' = none := by
  revert h
  show inflightIn s w = none → inflightIn s w' = none
  simp only [inflightIn, inflightAt, ite_eq_right_iff, reduceCtorEq, imp_false]
  exact id

/-- The boxed state stands for its view whatever the oracle answers from now on: `RepI` reads
no answer of the oracle. -/
theorem RepI.withTape
    {a : View A JCfg} {j : Inner Storage A} {w : World} (h : RepI a j w)
    (τ : Nat → Nat) : RepI a j (w.withTape τ) := by
  obtain ⟨⟨k, hk, hr, hwm⟩, hop, hsize, hstart, hle, hroom, hlo, hpb, hsc, hwo, hali, htok,
    hq, hcfg, hrec, hend⟩ := h
  have hc : ∀ {P : Disk → Prop}, CrashSafe P w → CrashSafe P (w.withTape τ) :=
    fun hP d hd => hP d ((crashStates_congr rfl rfl d).mp hd)
  exact ⟨⟨k, hk, R3MainAlways.syncReady_withTape τ hr, hc hwm⟩, hc hop, hsize, hstart, hle,
    hroom, hlo, hpb, hc hsc, hwo, hali, htok.withTape τ, quiet_world hq, hcfg, hc hrec, hend⟩

theorem toInt_le {x y : U64} (h : x.toNat ≤ y.toNat) : RInt.toInt x ≤ RInt.toInt y := by
  rw [toInt_eq_toNat, toInt_eq_toNat]
  exact Int.ofNat_le.mpr h

/-! ## The checkpoint in the words of the interface of `Metadata` -/

/-- `KeepsR` gives the checkpoint invariant of the journal proofs, `InvD` at the store
contract. -/
theorem KeepsR.invD
    {cfg : JCfg} {v : Nat → A} {p k m : Nat} {d : Disk}
    (h : KeepsR (A := A) cfg v p k m d) :
    ∃ x : U64, x.toNat = k ∧ Backed (geomOf (A := A) cfg) (loOf cfg p) d x ∧
      InvD 0 (geomOf (A := A) cfg) (loOf cfg p) (homeOf cfg.partition) d :=
  let ⟨x, hx, hb, ho, hw, _, _⟩ := h
  ⟨x, hx, hb, ho, .inl hw⟩

/--
A cut that the checkpoint store reopens keeps the items that the disk kept: the cut loads what
the disk loads or no entry (`Scope.durable_cut`: every copy has at most 29 bytes), and with no
entry the watermark claims nothing.

Premises: `KeepsR cfg p k d`, `d'` is a cut of `d` (`CutC`) whose blobs back every position that
the blobs of `d` back, and the store reopens on `d'`.
-/
theorem keeps_cut
    {cfg : JCfg} {v : Nat → A} {p k m : Nat} {d d' : Disk}
    (h : KeepsR (A := A) cfg v p k m d)
    (hc : CutC (homeOf cfg.partition).partition d d')
    (hb : ∀ x, Backed (geomOf (A := A) cfg) (loOf cfg p) d x →
      Backed (geomOf (A := A) cfg) (loOf cfg p) d' x)
    (ho' : realSpec.Opens (homeOf cfg.partition) d') : KeepsR (A := A) cfg v p k m d' := by
  obtain ⟨x, hx, hbx, ho, ⟨b, hw, hbb⟩, hwo, hcl⟩ := h
  have hsc := Scope.ScopeD.cut ⟨hwo, hcl⟩ ho hc ho'
  refine ⟨x, hx, hb x hbx, ho', ?_, hsc.1, hsc.2⟩
  rcases Scope.durable_cut ho hc hcl ho' with he | he
  · have hl : realSpec.load (homeOf cfg.partition) d' = realSpec.load (homeOf cfg.partition) d :=
      he
    rw [hl]
    exact ⟨b, hw, hb b hbb⟩
  · have hl : realSpec.load (homeOf cfg.partition) d' = fun _ => none := he
    refine ⟨x, fun n hn => ?_, hb x hbx⟩
    rw [hl] at hn
    cases hn

/--
A stopped reset of the checkpoint store loses no item that a disk kept: every cut of a disk that
keeps the items `p .. k` keeps them, or the store does not reopen after the cut, and then a
nonempty proper prefix of a copy passes the CRC-32C check, a checksum collision. This serves
`Journal::init` on a disk that an open stopped part way ("Recovery scans the two newest blobs,
skipping blobs and pages the checkpoint watermark already acknowledges"), and so
`Journal::sync` and `Journal::commit` ("guaranteeing the current state will survive a crash")
across such an open.

Premises: `KeepsR cfg p k d`, and `d'` is a cut of `d` (`CutC`) whose blobs back every position
that the blobs of `d` back.
-/
theorem cut_keeps_or_collision
    {cfg : JCfg} {v : Nat → A} {p k m : Nat} {d d' : Disk}
    (h : KeepsR (A := A) cfg v p k m d) (hc : CutC (homeOf cfg.partition).partition d d')
    (hb : ∀ x, Backed (geomOf (A := A) cfg) (loOf cfg p) d x →
      Backed (geomOf (A := A) cfg) (loOf cfg p) d' x) :
    KeepsR (A := A) cfg v p k m d' ∨ (¬realSpec.Opens (homeOf cfg.partition) d' ∧
      ∃ i, i < 2 ∧ copyBytes d' (homeOf cfg.partition).partition i ≠
        copyBytes d (homeOf cfg.partition).partition i ∧
        Verifies (copyBytes d' (homeOf cfg.partition).partition i)) := by
  by_cases ho' : realSpec.Opens (homeOf cfg.partition) d'
  · exact .inl (keeps_cut h hc hb ho')
  · right
    refine ⟨ho', ?_⟩
    by_cases hv : ∃ i, i < 2 ∧ copyBytes d' (homeOf cfg.partition).partition i ≠
        copyBytes d (homeOf cfg.partition).partition i ∧
        Verifies (copyBytes d' (homeOf cfg.partition).partition i)
    · exact hv
    · exfalso
      obtain ⟨_, _, _, ho, _⟩ := h
      exact ho' (Scope.opens_cut ho hc fun i hi hne hver => hv ⟨i, hi, hne, hver⟩).1

omit [commonware_codec.codec.FixedSize A] in
/-- The torn image of the commit of the store that `persist` stages, which the journal proofs
name over the copies (`TornView`), is a `TornR`. -/
theorem tornR_of_view
    {G : Geom} {lo : Nat} {home : Config Unit} {j : Inner Storage A}
    {k : U64} {w : World} {d : Disk} (hr : SyncReady G lo home j k w)
    (ht : TornView (R3Always.syncStore j) w (copiesView home.partition d)) : TornR j w d :=
  (R3Pub.tornView_iff (n := 0) (R3Pub.home_staged (staged_persistS (storeContract 0)
    j.checkpoint j.perBlob j.bounds.start j.bounds.«end»)
    ((storeContract 0).valid_of_live _ _ hr.live) hr.home)).mp ht

omit [commonware_codec.codec.FixedSize A] in
/-- A `TornR` passes the check of a reopen: the left or right blob of the checkpoint ends in the
CRC-32C of the bytes before it (`torn_crc` of the interface of `Metadata`). -/
theorem tornR_crc
    {G : Geom} {lo : Nat} {home : Config Unit} {j : Inner Storage A}
    {k : U64} {w : World} {d : Disk} (hr : SyncReady G lo home j k w) (ht : TornR j w d) :
    ∃ n ∈ Interface.Metadata.blobNames,
      Interface.Metadata.CrcEnds (Interface.Metadata.blobBytes d home.partition n) := by
  have hv := ((tornAt_iff _ w d).mp ht).1.verifies
  unfold R3Always.syncStore at hv
  rw [R3Pub.home_staged (staged_persistS (storeContract 0) j.checkpoint j.perBlob j.bounds.start
    j.bounds.«end») ((storeContract 0).valid_of_live _ _ hr.live) hr.home] at hv
  exact ⟨_, Interface.Metadata.Real.nameOf_mem_blobNames (tgt_lt_two _), hv⟩

/-! ## The clauses at the boxed state -/

/-- What an awaited `Inner::commit` from the boxed state of a handle of view `a` leaves: the
post of `commit_spec` over the boxed state. -/
def commitPostI
    (a : View A JCfg) : Post (core.result.Result (Inner Storage A) JError) where
  ok r w' :=
    match r with
    | .Ok j' => RepI a.committed j' w'
    | .Err _ => SafeAt (KeptBy (KeepsR (A := A)) a) w'
  crash w' := SafeAt (KeptBy (KeepsR (A := A)) a) w'

/-- What an awaited `Inner::sync` from the boxed state of a handle of view `a` leaves: the post
of `sync_spec` over the boxed state. -/
def syncPostI
    (a : View A JCfg) (j : Inner Storage A) (w : World) :
    Post (core.result.Result (Inner Storage A) JError) where
  ok r w' :=
    match r with
    | .Ok j' => RepI a.persisted j' w'
    | .Err _ => SafeAt (SyncCrash (KeepsR (A := A)) a (TornR j w)) w'
  crash w' := SafeAt (SyncCrash (KeepsR (A := A)) a (TornR j w)) w'

section commit

variable [PagedInv.PathEnv]

/--
`Inner::commit` from the boxed state of a handle of view `a` keeps the items of `a` in every
crash state of every world it passes through, and on Ok hands back the boxed state of a
handle of the committed view.

Premises: `RepI a j w`.
- Ok j': `RepI a.committed j' w'`: synced = size, the store and the bounds unchanged.
- Err: every crash state keeps the items of `a`.
- panic, divergence: never.
- crash: every crash state keeps the items of `a`, in every world the run passes through.
-/
theorem commit_inner
    (a : View A JCfg) (j : Inner Storage A) (w : World) (h : RepI a j w) :
    wpv (SafeAt (KeptBy (KeepsR (A := A)) a)) (Inner.commit.closure_0 j) (commitPostI a) w := by
  obtain ⟨⟨k, hk, hr, hwm⟩, hop, hsize, hstart, hle, hroom, hlo, hpb, hsc, hwo, hali, -, hq,
    hcfg, -, hend⟩ := h
  have hle' : RInt.toInt k ≤ RInt.toInt j.bounds.«end» := toInt_le (by omega)
  have hV : ∀ v, SafeAt (R3Always.StopD (geomOf (A := A) a.cfg) (loOf a.cfg a.start)
      (homeOf a.cfg.partition) k w) v → SafeAt (KeptBy (KeepsR (A := A)) a) v := by
    rintro v ⟨ht, hc⟩
    refine ⟨ht, fun d hd => ?_⟩
    obtain ⟨⟨d₀, hd₀, he⟩, hb⟩ := hc d hd
    have ho : Opens (homeOf a.cfg.partition).partition d := (opens_copies he).mpr (hop d₀ hd₀)
    have hw : Commonware.Proofs.Journal.WmLe
        ((storeContract 0).durable (homeOf a.cfg.partition) d) k := by
      have hdur : (storeContract 0).durable (homeOf a.cfg.partition) d =
          (storeContract 0).durable (homeOf a.cfg.partition) d₀ := durableOf_copies he
      rw [hdur]
      exact hwm d₀ hd₀
    have hs := Scope.ScopeD.of_view he (hsc d₀ hd₀)
    exact ⟨k, hk, hb, ho, ⟨k, hw, hb⟩, hs.1, hs.2⟩
  have hal := (R3Always.commit_always j k hr.rest hr.part hr.holds hr.apart
    hr.live.1.valid.two).mono hV
  have hm := R3Live.commit_model j k hr.rest hr.part hr.holds hr.apart hr.live.1.valid.two
  have ht := R3Live.commit_tailOk j k hr.rest hr.part hr.holds hr.apart hr.live.1.valid.two
  have hrc := commit_rec j k hr.rest hr.part hr.holds hr.apart hr.live.1.valid.two
  have hw := Commonware.Proofs.Interface.wpv_withV (V := SafeAt (KeptBy (KeepsR (A := A)) a))
    ⟨hm, hal⟩
  refine ⟨wp_mono (Journal.wp_and (Journal.wp_and hw.1 ht) hrc) ?_ (fun h => h.1.1)
    (fun _ h => h.1.1.2) (fun h => h.1.1), hal⟩
  intro r w' ⟨⟨⟨hpost, hv⟩, htok⟩, hrc'⟩
  cases r with
  | Err e => exact hv
  | Ok j' =>
    obtain ⟨hk', hold, hok⟩ := hpost
    obtain ⟨-, -, -, -, -, hcp, hbd, hipb, -, -⟩ := hok j' rfl
    have hready := R3Live.commit_ready hr ⟨hk', hold, hok⟩
    have hwm' := R3Live.commit_wm hwm hle' ⟨hk', hold, hok⟩
    have hsafe := R3Live.commitPost_safe hwm hop hk' hold
    refine ⟨⟨j.bounds.«end», hsize, hready, hwm'⟩, hsafe.2, ?_, ?_, Nat.le_refl _, ?_, hlo,
      by unfold Inner.perBlob; rw [hipb]; exact hpb, Scope.ScopeD.old hold hsc,
      by rw [hcp]; exact hwo, ?_, htok j' rfl, by rw [hcp]; exact quiet_world hq, hcfg,
      hrc' j' rfl, hend⟩
    · rw [hbd]; exact hsize
    · rw [hbd]; exact hstart
    · show a.room < ((storeContract 0).abs j'.checkpoint.metadata).headroom
      rw [hcp]
      exact hroom
    · show isMultiple j'.bounds.start j'.items_per_blob.val = true
      rw [hbd, hipb]
      exact hali

end commit

/--
`Inner::sync` from the boxed state of a handle of view `a`, with a sync left, keeps the items of
`a` in every crash state of every world it passes through, up to a torn image of its commit
whose checksum verifies, and on Ok hands back the boxed state of a handle of the persisted
view.

Premises: `RepI a j w` and `0 < a.room`.
- Ok j': `RepI a.persisted j' w'`: synced = size, one sync less left.
- Err: every crash state keeps the items of `a` or holds that torn image.
- panic, divergence: never.
- crash: the same as Err, in every world the run passes through.
-/
theorem sync_inner
    (a : View A JCfg) (j : Inner Storage A) (w : World) (h : RepI a j w)
    (hroom0 : 0 < a.room) :
    wpv (SafeAt (SyncCrash (KeepsR (A := A)) a (TornR j w))) (Inner.sync.closure_0 j)
      (syncPostI a j w) w := by
  obtain ⟨⟨k, hk, hr, hwm⟩, hop, hsize, hstart, hle, hroom, hlo, hpb, hsc, hwo, hali, -, -,
    hcfg, -, hend⟩ := h
  have hV : ∀ v, SafeAt (R3Always.SyncD (geomOf (A := A) a.cfg) (loOf a.cfg a.start)
      (homeOf a.cfg.partition) j k w) v →
      SafeAt (Scope.CopiesLe (homeOf a.cfg.partition).partition 29) v →
      SafeAt (SyncCrash (KeepsR (A := A)) a (TornR j w)) v := by
    rintro v ⟨ht, hc⟩ ⟨-, hcl⟩
    refine ⟨ht, fun d hd => ?_⟩
    by_cases htv : TornView (R3Always.syncStore j) w
        (copiesView (homeOf a.cfg.partition).partition d)
    · exact .inr (tornR_of_view hr htv)
    · left
      have hs := hc d hd
      obtain ⟨hb, hi⟩ := R3Main.syncD_jCrash hwm hs
      -- The entries of the crash state: those of a crash state of the start or those the
      -- commit writes, both the watermark only.
      have hw : Scope.WmOnly (dur 0 (homeOf a.cfg.partition) d) := by
        obtain ⟨-, ho, -⟩ := hs
        rcases ho with ⟨d₀, hd₀, he⟩ | ⟨-, he | ht'⟩
        · rw [he]
          exact (hsc d₀ hd₀).1
        · rw [he]
          exact Scope.wmOnly_syncEntries hwo hali
        · exact absurd ht' htv
      obtain ⟨ho, hb' | ⟨t, hct, -⟩⟩ := hi.resolve_right htv
      · exact ⟨k, hk, hb, ho, hb', hw, hcl d hd⟩
      · exfalso
        unfold clearOf u64Of at hct
        rw [hw 2 (by decide)] at hct
        cases hct
  have hm := R3Main.sync_model j k hr hop
  have hcop := Scope.sync_copiesLe_inner j k hr hwo hali fun d hd => (hsc d hd).2
  have hm' : wpv (fun v => SafeAt (R3Always.SyncD (geomOf (A := A) a.cfg) (loOf a.cfg a.start)
      (homeOf a.cfg.partition) j k w) v ∧
      SafeAt (Scope.CopiesLe (homeOf a.cfg.partition).partition 29) v)
      (Inner.sync.closure_0 j) _ w := ⟨hm.1, hm.2.and hcop⟩
  have hal' := hm'.2.mono fun v hv => hV v hv.1 hv.2
  have hw := Commonware.Proofs.Interface.wpv_withV hm'
  have ht := R3Main.sync_tailOk j k hr
  have hrc := sync_rec j k hr
  refine ⟨wp_mono (Journal.wp_and (Journal.wp_and hw.1 ht) hrc) ?_ (fun h => h.1.1)
    (fun _ h => hV _ h.1.1.2.1 h.1.1.2.2) (fun h => h.1.1), hal'⟩
  intro r w' ⟨⟨⟨hpost, hv⟩, htok⟩, hrc'⟩
  cases r with
  | Err e => exact hV w' hv.1 hv.2
  | Ok j' =>
    have hd := hpost.2 j' rfl
    obtain ⟨hr', hwm'⟩ := hd.ready hr.part hr.keys (by omega)
    have hws := Scope.wmOnly_syncEntries hwo hali
    refine ⟨⟨j.bounds.«end», hsize, hr', hwm'⟩, hd.opens, ?_, ?_, Nat.le_refl _, ?_, hlo,
      by unfold Inner.perBlob; rw [hd.ipb]; exact hpb, fun d hd' => ⟨?_, hv.2.2 d hd'⟩,
      by rw [hd.staged]; exact hws, ?_, ?_, hd.quiet, hcfg, hrc' j' rfl, hend⟩
    · rw [hd.bounds]; exact hsize
    · rw [hd.bounds]; exact hstart
    · have := hd.room
      show a.room - 1 < ((storeContract 0).abs j'.checkpoint.metadata).headroom
      omega
    · show Scope.WmOnly ((storeContract 0).durable (homeOf a.cfg.partition) d)
      rw [hd.durable d hd']
      exact hws
    · show isMultiple j'.bounds.start j'.items_per_blob.val = true
      rw [hd.bounds, hd.ipb]
      exact hali
    · exact htok j' rfl

/-! ## The public functions -/

open commonware_storage.journal.contiguous.fixed (Journal)

variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]

/-- The public functions of the generated `Journal<Storage, A>` that the interface names. -/
noncomputable def realOps : Ops (Journal Storage A) A Storage JCfg where
  init := Journal.init
  append := Journal.append
  sync := Journal.sync
  commit := Journal.commit
  size := Journal.size
  pruningBoundary := Journal.pruning_boundary
  partition cfg := cfg.partition
  pageSize cfg := commonware_runtime.utils.buffer.paged.cache.CacheRef.page_size' cfg.page_cache
  itemsPerBlob cfg := cfg.items_per_blob

/-- The result of an awaited call on a handle, from the result of the call on its boxed state:
Ok puts the returned state back in the handle, an error is passed on. -/
def rewrap (s : Journal Storage A) :
    core.result.Result (Inner Storage A) JError → core.result.Result (Journal Storage A) JError
  | .Ok j => .Ok { s with _0 := j }
  | .Err e => .Err e

/-- `Journal::size` reads the end of the bounds of the boxed state. -/
theorem size_eq (s : Journal Storage A) : Journal.size s = pure s._0.bounds.«end» := by
  simp [Journal.size, Inner.size]

/-- `Journal::pruning_boundary` reads the start of the bounds of the boxed state. -/
theorem pruning_eq (s : Journal Storage A) :
    Journal.pruning_boundary s = pure s._0.bounds.start := by
  simp [Journal.pruning_boundary, Inner.pruning_boundary]

/-- `Journal::sync` awaits `Inner::sync` of the boxed state and puts the result back. A drop
of its future before the first poll drops the handle. -/
theorem sync_body (s : Journal Storage A) :
    Journal.sync.closure_0 s = M.onDrop
      ((letI : core.marker.Destruct (Journal Storage A) := Journal.instDestruct;
        core.mem.drop_glue) s)
      (Inner.sync.closure_0 s._0 >>= fun r => pure (rewrap s r)) := by
  unfold Journal.sync.closure_0
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, Journal.Model.sync_call, pure_bind,
    Future.await]
  congr 2
  funext r
  cases r <;> simp [rewrap, core.ops.try_trait.Try.branch,
    core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]

/-- `Journal::commit` awaits `Inner::commit` of the boxed state and puts the result back. -/
theorem commit_body (s : Journal Storage A) :
    Journal.commit.closure_0 s = M.onDrop
      ((letI : core.marker.Destruct (Journal Storage A) := Journal.instDestruct;
        core.mem.drop_glue) s)
      (Inner.commit.closure_0 s._0 >>= fun r => pure (rewrap s r)) := by
  unfold Journal.commit.closure_0
  simp only [M.onDrops_singleton, M.onDrop_pure_bind, R3Live.commit_call, pure_bind,
    Future.await]
  congr 2
  funext r
  cases r <;> simp [rewrap, core.ops.try_trait.Try.branch,
    core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]

/-- An awaited call whose boxed result meets the post of a clause over the boxed state meets
the post of the clause over the handle. -/
theorem wpv_rewrap {V : World → Prop} {m : M (core.result.Result (Inner Storage A) JError)}
    {Q : Post (core.result.Result (Inner Storage A) JError)}
    {Q' : Post (core.result.Result (Journal Storage A) JError)} {s : Journal Storage A}
    {w : World} (h : wpv V m Q w)
    (hok : ∀ r w', Q.ok r w' → V w' → Q'.ok (rewrap s r) w')
    (hcrash : ∀ w', Q.crash w' → Q'.crash w') (hpanic : Q.panic → Q'.panic)
    (hdiv : Q.div → Q'.div) :
    wpv V (m >>= fun r => pure (rewrap s r)) Q' w := by
  have hw := Commonware.Proofs.Interface.wpv_withV h
  refine wpv_bind_of hw ?_ hpanic (fun w' h => hcrash w' h.1) hdiv
  intro r w' ⟨hq, hv⟩
  rw [wpv_pure]
  exact ⟨hok r w' hq hv, hv⟩

/-! ## The clauses at the generated functions -/

/-- The representation at the handle: the boxed state stands for the view. -/
def RealRep
    (a : View A JCfg) (s : Journal Storage A) (w : World) : Prop := RepI a s._0 w

/-- The exception of a sync at the handle. -/
def RealTorn
    (s : Journal Storage A) (w : World) (d : Disk) : Prop := TornR s._0 w d

/-- The clause `rep_tape`: a handle stands for its view whatever the oracle answers from now
on. -/
theorem rep_tape_clause
    (a : View A JCfg) (s : Journal Storage A) (w : World) (τ : Nat → Nat)
    (h : RealRep a s w) : RealRep a s (w.withTape τ) :=
  RepI.withTape h τ

theorem size_clause
    (a : View A JCfg) (s : Journal Storage A) (w : World) (h : RealRep a s w) :
    ∃ x : U64, (realOps (A := A)).size s = pure x ∧ x.toNat = a.size :=
  ⟨s._0.bounds.«end», size_eq s, h.size⟩

theorem pruning_clause
    (a : View A JCfg) (s : Journal Storage A) (w : World)
    (h : RealRep a s w) :
    ∃ x : U64, (realOps (A := A)).pruningBoundary s = pure x ∧ x.toNat = a.start :=
  ⟨s._0.bounds.start, pruning_eq s, h.start⟩

theorem sync_clause
    (a : View A JCfg) (s : Journal Storage A) (w : World) (h : RealRep a s w)
    (hr : 0 < a.room) :
    wpv (SafeAt (SyncCrash (KeepsR (A := A)) a (RealTorn s w))) (call ((realOps (A := A)).sync s))
      (syncPost RealRep (KeepsR (A := A)) a fun _ => RealTorn s w) w := by
  have hw : wpv (SafeAt (SyncCrash (KeepsR (A := A)) a (TornR s._0 w)))
      (Inner.sync.closure_0 s._0 >>= fun r => pure (rewrap s r))
      (syncPost RealRep (KeepsR (A := A)) a fun _ => RealTorn s w) w := by
    refine wpv_rewrap (Q := syncPostI a s._0 w) (sync_inner a s._0 w h hr) ?_
      (fun _ h => h) id id
    intro r w' hq _
    cases r with
    | Ok j' => exact hq
    | Err e => exact hq
  have hc : call ((realOps (A := A)).sync s) = Journal.sync.closure_0 s := by
    simp only [call, realOps, Journal.sync, pure_bind]
  have he : (Journal.sync.closure_0 s).erase =
      (Inner.sync.closure_0 s._0 >>= fun r => pure (rewrap s r)).erase := by
    rw [sync_body, M.erase_onDrop]
  rw [hc]
  exact (wpv_congr_erase he _ _ _).mpr hw

section commit

variable [PagedInv.PathEnv]

/-- The clause `commit_spec`, for every exception `T`: every crash state of every world
`Journal::commit` passes through keeps the items of the view (`commit_inner`), so the exception
of its writes is not needed with `KeepsR`, which bounds the items of a disk from below only. -/
theorem commit_clause {T : World → Disk → Prop}
    (a : View A JCfg) (s : Journal Storage A) (w : World) (h : RealRep a s w) :
    wpv (fun v => SafeAt (SyncCrash (KeepsR (A := A)) a (T v)) v)
      (call ((realOps (A := A)).commit s))
      (commitPost RealRep (KeepsR (A := A)) a T) w := by
  have hk : ∀ w', SafeAt (KeptBy (KeepsR (A := A)) a) w' →
      SafeAt (SyncCrash (KeepsR (A := A)) a (T w')) w' :=
    fun _ hw => ⟨hw.1, fun d hd => .inl (hw.2 d hd)⟩
  have hw : wpv (SafeAt (KeptBy (KeepsR (A := A)) a))
      (Inner.commit.closure_0 s._0 >>= fun r => pure (rewrap s r))
      (commitPost RealRep (KeepsR (A := A)) a T) w := by
    refine wpv_rewrap (Q := commitPostI a) (commit_inner a s._0 w h) ?_ (fun _ h => hk _ h) id
      id
    intro r w' hq _
    cases r with
    | Ok j' => exact hq
    | Err e => exact hk _ hq
  have hc : call ((realOps (A := A)).commit s) = Journal.commit.closure_0 s := by
    simp only [call, realOps, Journal.commit, pure_bind]
  have he : (Journal.commit.closure_0 s).erase =
      (Inner.commit.closure_0 s._0 >>= fun r => pure (rewrap s r)).erase := by
    rw [commit_body, M.erase_onDrop]
  rw [hc]
  exact wpv_mono ((wpv_congr_erase he _ _ _).mpr hw) (fun _ _ h => h) id (fun _ h => h) id hk

end commit

/-! ## `Journal::init` reaches the representation -/

section init

open Commonware.Proofs.FixedRecovery (blobOf toInt_blobOf)
open Commonware.Proofs.FixedJournal.R3Pub (Recovered)

/--
A journal that recovery returns stands for the view at its bounds with every item synced,
when its items lie in one blob, whatever the values `v` of its items. Its view has one sync
fewer left than its store has commits.

Premises: `Recovered` at the layout of `cfg`, room for three commits at the open (`n`: recovery
uses at most two), the end and the start of the bounds in the same blob (`hblob`), a checkpoint
that stages the watermark only with copies of at most 29 bytes in every crash state, a pruning
boundary at a multiple of the items per blob, a tail that holds no failed sync, a checkpoint
store that holds no started sync, and a configuration that `Journal::init` accepts.
-/
theorem repI_of_recovered
    {n lo : Nat} {cfg : JCfg} {e0 : CpEntries} {j : Inner Storage A}
    {w : World} (v : Nat → A) (hn : 3 ≤ n)
    (h : Recovered n (geomOf (A := A) cfg) lo (homeOf cfg.partition) e0 j w)
    (hblob : j.bounds.«end».toNat / cfg.items_per_blob.val.toNat =
      j.bounds.start.toNat / cfg.items_per_blob.val.toNat)
    (hwo : Scope.WmOnly ((storeContract 0).abs j.checkpoint.metadata).staged)
    (hcop : CrashSafe (Scope.CopiesLe (homeOf cfg.partition).partition 29) w)
    (hal : isMultiple j.bounds.start j.perBlob = true)
    (htok : Commonware.Proofs.Journal.Model.TailOk j.blobs.tail.sync_state w)
    (hq : (storeContract 0).inflight j.checkpoint.metadata w = none) (hcfg : CfgOk cfg)
    (hrec : CrashSafe (RecJ (geomOf (A := A) cfg) (loOf cfg j.bounds.start.toNat) j.blobs) w) :
    RepI (A := A) ⟨cfg, j.bounds.«end».toNat, j.bounds.start.toNat, j.bounds.«end».toNat,
      ((storeContract 0).abs j.checkpoint.metadata).headroom - 1, v⟩ j w := by
  have hroom : 0 < ((storeContract 0).abs j.checkpoint.metadata).headroom := by
    have h1 : n ≤ ((storeContract 0).abs j.checkpoint.metadata).headroom + 2 := h.room
    omega
  have hlo : (blobOf j.bounds.«end» j.perBlob).toNat =
      loOf cfg j.bounds.start.toNat := by
    have h1 := toInt_blobOf j.bounds.«end» j.perBlob
    simp only [toInt_eq_toNat] at h1
    have h3 : (blobOf j.bounds.«end» j.perBlob).toNat =
        j.bounds.«end».toNat / j.perBlob.toNat := by exact_mod_cast h1
    have h4 : j.perBlob.toNat = cfg.items_per_blob.val.toNat := h.per_blob
    rw [h3, h4]
    exact hblob
  refine ⟨⟨j.bounds.«end», rfl, ⟨h.rest, (R3Open.partNames_holds cfg.partition).1, h.live,
    h.home_eq, hroom, h.keys, ?_, h.apart⟩, ?_⟩, h.opens, rfl, rfl, Nat.le_refl _, ?_, ?_,
    h.per_blob, ?_, hwo, hal, htok, hq, hcfg, hrec, ?_⟩
  · rw [← hlo]
    exact h.holds
  · intro d hd x hx
    have he : (storeContract 0).durable (homeOf cfg.partition) d =
        ((storeContract 0).abs j.checkpoint.metadata).staged := h.settled d hd
    obtain ⟨m, hm, -, hle⟩ := h.wm
    rw [he] at hx
    have hm' : wmOf ((storeContract 0).abs j.checkpoint.metadata).staged = some m := hm
    rw [hm'] at hx
    cases hx
    exact hle
  · show ((storeContract 0).abs j.checkpoint.metadata).headroom - 1 <
      ((storeContract 0).abs j.checkpoint.metadata).headroom
    omega
  · show j.bounds.start.toNat / cfg.items_per_blob.val.toNat * cfg.items_per_blob.val.toNat ≤
      j.bounds.«end».toNat
    rw [← hblob]
    exact Nat.div_mul_le_self _ _
  · intro d hd
    have he : (storeContract 0).durable (homeOf cfg.partition) d =
        ((storeContract 0).abs j.checkpoint.metadata).staged := h.settled d hd
    refine ⟨?_, hcop d hd⟩
    show Scope.WmOnly ((storeContract 0).durable (homeOf cfg.partition) d)
    rw [he]
    exact hwo
  · show j.bounds.«end».toNat < (j.bounds.start.toNat / cfg.items_per_blob.val.toNat + 1) *
      cfg.items_per_blob.val.toNat
    rw [← hblob, Nat.succ_mul]
    exact Nat.lt_div_mul_add (ipb_pos cfg)

/-- The result of an awaited `Inner::init`, boxed into a handle. -/
def boxed : core.result.Result (Inner Storage A) JError →
    core.result.Result (Journal Storage A) JError
  | .Ok j => .Ok ⟨j⟩
  | .Err e => .Err e

/-- `Journal::init` awaits `Inner::init` and boxes the journal it returns. Its drops before the
first poll are the context and the configuration. -/
theorem init_body (ctx : Storage) (cfg : JCfg) :
    (Journal.init.closure_0 (A := A) ctx cfg).erase =
      (Inner.init.closure_0 (A := A) ctx cfg >>= fun r => pure (boxed r)).erase := by
  have hcall : Inner.init (A := A) ctx cfg = pure (Inner.init.closure_0 ctx cfg) := rfl
  unfold Journal.init.closure_0
  simp only [M.onDrops_pure_bind, M.erase_onDrops, hcall, pure_bind, Future.await,
    alloc.boxed.Box_Global.new]
  congr 1
  refine congrArg _ (funext fun r => ?_)
  cases r <;> simp [boxed, core.ops.try_trait.Try.branch,
    core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]

end init

/-! ## The handle that `Journal::init` returns -/

section initHandle

open Commonware.Proofs.FixedJournal.R3Pub (InitTorn floorOf)
open Commonware.Proofs.FixedJournal.R3Reboot (RebootWith rebootCells)

/-- The boxed state of the result of a call on a handle. -/
def unboxed : core.result.Result (Journal Storage A) JError →
    core.result.Result (Inner Storage A) JError
  | .Ok s => .Ok s._0
  | .Err e => .Err e

/-- The post of `Inner::init`, read through the handle that `Journal::init` returns. -/
def initPostJ
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (ctx : Storage) (cfg : JCfg)
    (p : U64) (w : World) : Post (core.result.Result (Journal Storage A) JError) where
  ok r w' := (R3Pub.initPost (A := A) n G lo home ctx cfg p w).ok (unboxed r) w'
  crash w' := (R3Pub.initPost (A := A) n G lo home ctx cfg p w).crash w'
  div := True

/-- `Journal::init` passes through the worlds of `Inner::init` and boxes the journal it returns: a
fact of `Inner::init` about every visited world and its post of recovery is the same fact of
`Journal::init`, read through the handle. -/
theorem init_box {V : World → Prop} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}
    {ctx : Storage} {cfg : JCfg} {p : U64} {w : World}
    (hj : wpv V (Inner.init.closure_0 (A := A) ctx cfg)
      (R3Pub.initPost n G lo home ctx cfg p w) w) :
    wpv V (call ((realOps (A := A)).init ctx cfg)) (initPostJ n G lo home ctx cfg p w) w := by
  have hc : call ((realOps (A := A)).init ctx cfg) = Journal.init.closure_0 ctx cfg := by
    simp only [call, realOps, Journal.init, pure_bind]
  rw [hc, wpv_congr_erase (init_body ctx cfg)]
  have hw := Commonware.Proofs.Interface.wpv_withV hj
  refine wpv_bind_of hw ?_ id (fun _ h => h.1) id
  intro r w' ⟨hq, hv⟩
  rw [wpv_pure]
  exact ⟨by cases r <;> exact hq, hv⟩

variable [PagedInv.PathEnv]

/--
`Journal::init` on the reboot of a crash state recovers the journal as `Inner::init` does
(`R3Main.journal_recovery_always`) and boxes it into a handle.

Premises: those of `journal_recovery_always`.
Outcomes. Ok s: the post of recovery for the boxed state of `s`. Err: the post of recovery.
Panic: never. Crash: as Err, and in every world the run passes through every crash state meets
the journal crash predicate above the floor. Divergence: allowed, where `Writable::recover`
diverges.
-/
theorem init_handle [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (cfg : JCfg) (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    {n : Nat} {G : Geom} {lo : Nat} (hn : 2 ≤ n) (ctx : Storage) {w₀ : World} {d : Disk}
    (hd : crashStates w₀ d)
    (hreb : RebootWith (Backed G lo) n (homeOf cfg.partition).partition d) (tape : Nat → Nat)
    (cs : R3Reboot.CallerMem)
    (hbytes : R3Open.OpenBytes (A := A) n G lo (homeOf cfg.partition) cfg
      (durableOf (homeOf cfg.partition).partition d) (rebootCells d tape cs)) :
    wpv (CrashSafe (R3Main.JCrashAbove n G lo (homeOf cfg.partition)
        (InitTorn (A := A) n (homeOf cfg.partition) ctx cfg (rebootCells d tape cs))
        (floorOf (durableOf (homeOf cfg.partition).partition d))))
      (call ((realOps (A := A)).init ctx cfg))
      (initPostJ n G lo (homeOf cfg.partition) ctx cfg
        (floorOf (durableOf (homeOf cfg.partition).partition d)) (rebootCells d tape cs))
      (rebootCells d tape cs) :=
  init_box (R3Main.journal_recovery_always (A := A) cfg hA hn ctx hd hreb tape cs hbytes)

/--
`Journal::init` on the reboot of a crash state keeps every position `K` that the crash state
backs backed in every crash state of every world it passes through, and returns, if Ok, a
handle whose journal ends at or above `K` (`R3Pub.journal_complete`): "Recovery scans the two
newest blobs, skipping blobs and pages the checkpoint watermark already acknowledges, and
truncates each to the whole items backed by valid pages".

Premises: those of `R3Pub.journal_complete`.
Outcomes. Ok s: `K <= end` of the boxed state. Crash: every crash state backs `K`, in every
world the run passes through. Err, panic, divergence: not judged here (`init_handle` judges
them).
-/
theorem init_handle_complete [LawProof.OwnerDropsRun RawBytes.callerOwners] (cfg : JCfg)
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) {n : Nat} {G : Geom} {lo : Nat}
    (hn : 2 ≤ n) (ctx : Storage) {w₀ : World} {d : Disk} (hd : crashStates w₀ d)
    (hreb : RebootWith (Backed G lo) n (homeOf cfg.partition).partition d) (tape : Nat → Nat)
    (cs : R3Reboot.CallerMem)
    (hbytes : R3Open.OpenBytes (A := A) n G lo (homeOf cfg.partition) cfg
      (durableOf (homeOf cfg.partition).partition d) (rebootCells d tape cs))
    {K : U64} (hK : lo * G.perBlob < K.toNat)
    (hwm : ((wmOf (durableOf (homeOf cfg.partition).partition d)).getD 0).toNat ≤ K.toNat)
    (hbk : Backed G lo d K)
    (hpres : ∀ k : U64, 0 < R3Open.bk G lo K k →
      ∃ j f, R3W.Linked (rebootCells d tape cs).disk j f (R3R.nmOf G k))
    (hlo : ∀ k j f, R3W.Linked (rebootCells d tape cs).disk j f (R3R.nmOf G k) → lo ≤ k.toNat)
    (hh : hintOf (durableOf (homeOf cfg.partition).partition d) = none)
    (hcl : clearOf (durableOf (homeOf cfg.partition).partition d) = none) :
    wpv (CrashSafe fun d2 => Backed G lo d2 K) (call ((realOps (A := A)).init ctx cfg))
      { ok := fun res _ => ∀ s, res = .Ok s → K.toNat ≤ s._0.bounds.«end».toNat
        panic := True, crash := fun _ => True, div := True } (rebootCells d tape cs) := by
  have hj := R3Pub.journal_complete (A := A) cfg hA hn ctx hd hreb tape cs hbytes hK hwm hbk
    hpres hlo hh hcl
  have hc : call ((realOps (A := A)).init ctx cfg) = Journal.init.closure_0 ctx cfg := by
    simp only [call, realOps, Journal.init, pure_bind]
  rw [hc, wpv_congr_erase (init_body ctx cfg)]
  have hw := Commonware.Proofs.Interface.wpv_withV hj
  refine wpv_bind_of hw ?_ id (fun _ h => h.1) id
  intro r w' ⟨hq, hv⟩
  rw [wpv_pure]
  refine ⟨fun s hs => ?_, hv⟩
  cases r with
  | Ok j =>
    simp only [boxed, core.result.Result.Ok.injEq] at hs
    rw [← hs]
    exact hq j rfl
  | Err e => simp [boxed] at hs

/--
A handle that `Journal::init` returns Ok, whose items lie in one blob, stands for the view at its
bounds with every item synced: `realLive.Rep`, with any values `v` of the items. Its size is at
least the watermark that the crash state it recovered from shows.

Premises: the Ok post of `init_handle` at the layout of `cfg`, room for three commits at the
open (`n`), the end and the start of the bounds in the same blob (`hblob`), a checkpoint that
stages the watermark only with copies of at most 29 bytes in every crash state, a pruning
boundary at a multiple of the items per blob, a tail that holds no failed sync, a checkpoint
store that holds no started sync, and a configuration that `Journal::init` accepts.
-/
theorem rep_of_init
    {n lo : Nat} {cfg : JCfg} {ctx : Storage} {p : U64} {w w' : World}
    {s : Journal Storage A} (v : Nat → A) (hn : 3 ≤ n)
    (h : (initPostJ n (geomOf (A := A) cfg) lo (homeOf cfg.partition) ctx cfg p w).ok
      (.Ok s) w')
    (hblob : s._0.bounds.«end».toNat / cfg.items_per_blob.val.toNat =
      s._0.bounds.start.toNat / cfg.items_per_blob.val.toNat)
    (hwo : Scope.WmOnly ((storeContract 0).abs s._0.checkpoint.metadata).staged)
    (hcop : CrashSafe (Scope.CopiesLe (homeOf cfg.partition).partition 29) w')
    (hal : isMultiple s._0.bounds.start s._0.perBlob = true)
    (htok : Commonware.Proofs.Journal.Model.TailOk s._0.blobs.tail.sync_state w')
    (hq : (storeContract 0).inflight s._0.checkpoint.metadata w' = none) (hcfg : CfgOk cfg)
    (hrec : CrashSafe (RecJ (geomOf (A := A) cfg) (loOf cfg s._0.bounds.start.toNat) s._0.blobs)
      w') :
    ∃ a : View A JCfg, a.cfg = cfg ∧ a.synced = a.size ∧ a.items = v ∧ RealRep a s w' ∧
      ∃ d, crashStates w d ∧ ∀ x : U64,
        wmOf (R3Pub.dur n (homeOf cfg.partition) d) = some x → x.toNat ≤ a.synced := by
  obtain ⟨-, hok⟩ := h
  obtain ⟨-, d, hd, hrec'⟩ := hok s._0 rfl
  refine ⟨_, rfl, rfl, rfl, repI_of_recovered v hn hrec' hblob hwo hcop hal htok hq hcfg hrec, d,
    hd, fun x hx => ?_⟩
  have h1 := hrec'.above x hx
  rw [toInt_eq_toNat, toInt_eq_toNat] at h1
  exact_mod_cast h1

end initHandle

/-! ## `Journal::append` of a `u64`: the fast path -/

section append

open Commonware.Proofs.PagedInv (psOf cpOf)
open Commonware.Proofs.Journal.Model (TipStep)

/-- The flush threshold of the tail writer holds a page. -/
def CapOk (j : Inner Storage U64) : Prop :=
  psOf j.blobs.tail ≤ PagedTip.un j.blobs.tail.buffer.capacity

/-- The tail writer of the boxed state of a handle has a flush threshold of at least a page:
the invariant of its tip buffer says so (`Writer::new` gives every writer at least two pages,
`adjusted_capacity`). -/
theorem RepI.capOk
    {a : View U64 JCfg} {j : Inner Storage U64} {w : World} (h : RepI a j w) :
    CapOk j := by
  obtain ⟨k, -, hr, -⟩ := h.ready
  obtain ⟨-, -, -, -, -, -, g, t, -⟩ := hr.holds
  have h1 := t.inv.shape.tip.cap_page
  have h2 := t.inv.shape.tip_ps
  unfold CapOk
  omega

/--
An append of a `u64` from view `a` stays in the scope of the fast path, in the user's terms:
the size after it fits `u64`, the item lands in the blob that holds the pruning boundary without
filling it (no rollover to a new blob), and its eight bytes fit the page the items of that blob
end in (the bytes of the items after the last full page, plus eight, stay below the page size).
-/
def AppendFits (a : View U64 JCfg) : Prop :=
  a.size + 1 < 2 ^ 64 ∧
    a.size + 1 < (loOf a.cfg a.start + 1) * a.cfg.items_per_blob.val.toNat ∧
    ((a.size - loOf a.cfg a.start * a.cfg.items_per_blob.val.toNat) * 8) % psOfCfg a.cfg + 8 <
      psOfCfg a.cfg

/-- What an awaited `Inner::append` of item `x` from the boxed state `j` of a handle of view
`a` on the fast path leaves: Ok with the position `a.size` and the boxed state of a handle with
one more item and the checkpoint of `j`. No error, no crash. -/
def appendPostI (a : View U64 JCfg)
    (j : Inner Storage U64) (x : U64) :
    Post (core.result.Result (Inner Storage U64 × U64) JError) where
  ok r w' :=
    match r with
    | .Ok (j', pos) => pos.toNat = a.size ∧ RepI (a.step (.append x)) j' w' ∧
        j'.checkpoint = j.checkpoint
    | .Err _ => False

/--
`Inner::append` of a `u64` on the fast path: the item lands in the tip of the tail writer, the
journal stays ready for a sync with one more item, and the disk is untouched.

Premises: `RepI a j w`, the append is in scope (`AppendFits`), and a crash invariant `I` that
holds in `w`.
- Ok (j', pos): `pos = a.size`, `RepI (a.step (append x)) j' w'`, the checkpoint of `j`.
- Err, panic, crash, divergence: never. The run issues no request.
- In every world the run passes through, every crash state meets `I`: it is a crash state of
  `w` (for `I` the items of `a`, `RepI.kept`).
-/
theorem append_inner [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (a : View U64 JCfg) (j : Inner Storage U64) (w : World) (x : U64)
    (h : RepI a j w) (hf : AppendFits a) {I : Disk → Prop} (hsafe : SafeAt I w) :
    wpv (SafeAt I) (Inner.append.closure_0 j x) (appendPostI a j x) w := by
  have hc : CapOk j := h.capOk
  obtain ⟨⟨k, hk, hr, hwm⟩, hop, hsize, hstart, hle, hroom, hlo, hpbj, hsc, hwo, hali,
    htok, hq, hcfg, hrec, -⟩ := h
  obtain ⟨hpred, hfitW, hsm, hhist, hout, hta, g, t, hkn⟩ := hr.holds
  obtain ⟨hf1, hf2, hf3⟩ := hf
  -- The layout and the buffered bytes of the tail.
  have hitem : (geomOf (A := U64) a.cfg).item = 8 := rfl
  have hpsG : (geomOf (A := U64) a.cfg).ps = psOfCfg a.cfg := rfl
  have hpb : (geomOf (A := U64) a.cfg).perBlob = a.cfg.items_per_blob.val.toNat := rfl
  have hps := t.ps
  have hsz := t.size
  have hnle := t.n_le
  have hshape := t.inv.shape
  rw [hsize] at hnle
  rw [hpb] at hnle
  have hbb : (geomOf (A := U64) a.cfg).bytesBelow (loOf a.cfg a.start) a.size =
      (a.size - loOf a.cfg a.start * a.cfg.items_per_blob.val.toNat) * 8 := by
    unfold LawsW.Geom.bytesBelow
    rw [hpb, hitem, Nat.min_eq_right (by
      have h1 : (loOf a.cfg a.start + 1) * a.cfg.items_per_blob.val.toNat =
        loOf a.cfg a.start * a.cfg.items_per_blob.val.toNat + a.cfg.items_per_blob.val.toNat :=
        Nat.succ_mul _ _
      omega)]
  rw [hsize, hbb] at hsz
  have hlen : PagedTip.un j.blobs.tail.buffer.len =
      ((a.size - loOf a.cfg a.start * a.cfg.items_per_blob.val.toNat) * 8) % psOfCfg a.cfg := by
    rw [← hsz, ← hpsG, ← hps, PagedInv.sizeOf, Nat.mul_comm, Nat.mul_add_mod,
      Nat.mod_eq_of_lt hsm]
  have hpage : PagedTip.un j.blobs.tail.buffer.len + 8 < psOf j.blobs.tail := by
    rw [hlen, hps, hpsG]; exact hf3
  have hn1 : j.bounds.«end».toNat + 1 < 2 ^ 64 := by rw [hsize]; exact hf1
  unfold Inner.append.closure_0
  rw [M.onDrops_pure_bind, wpv_onDrops]
  have h1 : UInt64.toNat j.bounds.«end» + UInt64.toNat 1 < 2 ^ 64 := hn1
  have hdrop : (letI : core.marker.Destruct JError := commonware_storage.journal.Error.instDestruct
      core.mem.drop_glue commonware_storage.journal.Error.SizeOverflow) = pure () := rfl
  simp only [core.num.U64.checked_add_eq, h1, ite_true, pure_bind, core.option.Option.ok_or,
    core.ops.try_trait.Try.branch, hdrop]
  -- The write into the tip of the tail: buffer effects only, the writer lemma.
  have h64 : PagedInv.sizeOf j.blobs.tail < 2 ^ 64 := by
    have hF := hfitW
    unfold PagedInv.Fits at hF
    rw [Nat.div_eq_of_lt hsm] at hF
    have h2 : (cpOf j.blobs.tail + 1) * psOf j.blobs.tail ≤
        (cpOf j.blobs.tail + 0 + 1) * (psOf j.blobs.tail + 12) :=
      Nat.mul_le_mul (by omega) (by omega)
    have h3 : (cpOf j.blobs.tail + 1) * psOf j.blobs.tail =
        cpOf j.blobs.tail * psOf j.blobs.tail + psOf j.blobs.tail := Nat.succ_mul _ _
    have h4 : Runtime.fileMax < 2 ^ 63 := by decide
    unfold PagedInv.sizeOf
    omega
  have hbS : Buf.Bufs w (.bufs j.blobs.tail.buffer.«prefix» :: .mut j.blobs.tail.buffer.tail ::
      (storeContract 0).handles j.checkpoint.metadata) :=
    Buf.perm hr.apart.bufs List.perm_append_comm
  have hfitC :
      PagedTip.un j.blobs.tail.buffer.len + 8 ≤ PagedTip.un j.blobs.tail.buffer.capacity := by
    unfold CapOk at hc
    omega
  have hW := Journal.Model.try_append_value_u64_writer j.blobs.tail w g t.inv hbS x hfitC h64
    (Nat.le_of_lt hpage)
  have hNI : (commonware_runtime.utils.buffer.paged.writer.Writer.try_append_value (T := U64)
      j.blobs.tail x).NoIssue := by
    apply Buf.noIssue_of_within
    have := Journal.Model.within_tip_try_append_value_u64
    unfold commonware_runtime.utils.buffer.paged.writer.Writer.try_append_value
    within_walk
  unfold commonware_storage.journal.contiguous.blobs.Writable.try_append_value
  simp only [bind_assoc]
  refine wpv_bind_of (hNI.wpv hsafe
    (wp_and_stable (Journal.Model.replies_stable w) (fun _ _ h => h) hW)) ?_ (fun h => h.elim)
    (fun _ h => h.1.elim) (fun h => h.elim)
  rintro r w' ⟨⟨b', rfl, hinv', hsz', hlen', -, hbufs', hu', hS', hF'⟩, hrep'⟩
  -- The new size is no multiple of the items per blob: no rollover.
  have hipb : 0 < a.cfg.items_per_blob.val.toNat := by
    rcases Nat.eq_zero_or_pos a.cfg.items_per_blob.val.toNat with h0 | h0
    · rw [h0, Nat.mul_zero] at hf2; omega
    · exact h0
  have hne0 : (j.perBlob == 0) = false := by
    rw [beq_eq_false_iff_ne]
    intro h0
    rw [h0] at hpbj
    simp at hpbj
    omega
  have hmodne : ((j.bounds.«end» + 1) % j.perBlob == 0) = false := by
    rw [beq_eq_false_iff_ne]
    intro h0
    have h1 := congrArg UInt64.toNat h0
    rw [UInt64.toNat_mod, UInt64.toNat_add, hpbj, hsize] at h1
    simp only [UInt64.toNat_one, UInt64.toNat_zero] at h1
    rw [Nat.mod_eq_of_lt hf1] at h1
    obtain ⟨q, hq⟩ := Nat.dvd_of_mod_eq_zero h1
    have h2 : a.cfg.items_per_blob.val.toNat * loOf a.cfg a.start <
        a.cfg.items_per_blob.val.toNat * q := by
      rw [Nat.mul_comm]; omega
    have h3 : a.cfg.items_per_blob.val.toNat * q <
        a.cfg.items_per_blob.val.toNat * (loOf a.cfg a.start + 1) := by
      rw [Nat.mul_comm _ (loOf a.cfg a.start + 1)]; omega
    have h4 := Nat.lt_of_mul_lt_mul_left h2
    have h5 := Nat.lt_of_mul_lt_mul_left h3
    omega
  simp only [pure_bind, core.option.Option.is_none, Option.isNone_some, Bool.false_eq_true,
    ite_false, Inner.advance_tail, Future.await]
  unfold Inner.advance_tail.closure_0
  simp only [M.onDrops_bind, wpv_onDrops, core.num.nonzero.NonZero.get,
    pure_bind, core.num.U64.is_multiple_of_eq, hne0, hmodne, Bool.false_eq_true, ite_false,
    core.ops.try_trait.Try.branch, Inner.finish_append]
  have hend1 : (j.bounds.«end» + 1).toNat = j.bounds.«end».toNat + 1 := by
    rw [UInt64.toNat_add]
    simp only [UInt64.toNat_one]
    exact Nat.mod_eq_of_lt hn1
  rw [PagedRead.u64_sub_eq (by rw [hend1]; simp)]
  simp only [pure_bind, wpv_pure]
  -- The step of the tip, and what it keeps.
  have hTS : TipStep j.blobs { j.blobs with tail := { j.blobs.tail with buffer := b' } } w w' :=
    ⟨hS', hF', rfl, rfl, rfl⟩
  have hsafe' : SafeAt I w' := SafeAt.congr hTS.disk_eq hTS.pending_eq hsafe
  have hsm' : PagedInv.SmallTip { j.blobs.tail with buffer := b' } := by
    unfold PagedInv.SmallTip
    rw [hlen']
    exact hpage
  have hfit' : PagedInv.Fits { j.blobs.tail with buffer := b' } := by
    have hF := hfitW
    unfold PagedInv.Fits at hF ⊢
    rw [Nat.div_eq_of_lt hsm] at hF
    show (cpOf j.blobs.tail + PagedTip.un b'.len / psOf j.blobs.tail + 1) *
      (psOf j.blobs.tail + 12) + dataOffset ≤ fileMax
    rw [Nat.div_eq_of_lt (by rw [hlen']; exact hpage)]
    exact hF
  have t' : Journal.Model.TailAt (geomOf (A := U64) a.cfg) (loOf a.cfg a.start)
      { j.blobs.tail with buffer := b' } g (j.bounds.«end» + 1) w' :=
    Journal.Model.TailAt.of_buffer t hinv' (by rw [hsz', hitem]) (by rw [hpb, hsize]; exact hlo)
      (by rw [hpb, hsize]; omega) hend1
  have hkn' := Journal.Model.Knows.of_buffer (b' := b') hkn hTS.pending_eq
  have hholds : Holds (geomOf (A := U64) a.cfg) (loOf a.cfg a.start)
      { j.blobs with tail := { j.blobs.tail with buffer := b' } } (j.bounds.«end» + 1) k w' :=
    ⟨hpred, hfit', hsm', (hTS.history hhist hta).1, hout, hTS.tipApart hhist hta, g, t', hkn'⟩
  have hbufs₂ : Buf.Bufs w' ((storeContract 0).handles j.checkpoint.metadata ++
      PagedInv.handles { j.blobs.tail with buffer := b' }) :=
    Buf.perm (hs := [.bufs b'.«prefix», .mut b'.tail] ++ _) hbufs' List.perm_append_comm
  refine ⟨⟨?_, ?_, rfl⟩, hsafe'⟩
  · show (((j.bounds.«end» + 1).toNat - (1 : U64).toNat).toUInt64).toNat = a.size
    rw [hend1, show (1 : U64).toNat = 1 from rfl, Nat.add_sub_cancel, ← hsize]
    simp
  · have hready := Journal.Model.SyncReady.tip_step (j' := { j with
      blobs := { j.blobs with tail := { j.blobs.tail with buffer := b' } },
      bounds := { j.bounds with «end» := j.bounds.«end» + 1 } }) hr hTS rfl hholds hbufs₂
    refine ⟨⟨k, hk, hready, hTS.crashSafe hwm⟩, hTS.crashSafe hop, ?_, hstart, ?_, hroom, ?_,
      hpbj, hTS.crashSafe hsc, hwo, hali, htok.later hrep', quiet_world hq, hcfg, ?_, hf2⟩
    · show (j.bounds.«end» + 1).toNat = a.size + 1
      rw [hend1, hsize]
    · show a.synced ≤ a.size + 1
      omega
    · show loOf a.cfg a.start * a.cfg.items_per_blob.val.toNat ≤ a.size + 1
      omega
    · -- The record of the tip page: the disk is untouched and the buffered bytes grew.
      exact hTS.crashSafe fun d hd =>
        PagedSync.FileIn.mono (fun c hc => ⟨hc.1, RecordLe.mono hc.2 (by rw [hlen']; omega)⟩)
          (hrec d hd)

/-- The result of an awaited append on a handle, from the result of the append on its boxed
state: Ok puts the returned state back in the handle and keeps the position. -/
def rewrapAppend (s : Journal Storage U64) :
    core.result.Result (Inner Storage U64 × U64) JError →
      core.result.Result (Journal Storage U64 × U64) JError
  | .Ok (j, pos) => .Ok ({ s with _0 := j }, pos)
  | .Err e => .Err e

/-- Calling `Inner::append` runs nothing. -/
theorem append_call (j : Inner Storage U64) (x : U64) :
    Inner.append j x = pure (Inner.append.closure_0 j x) := rfl

/-- `Journal::append` awaits `Inner::append` of the boxed state and puts the result back. A
drop of its future before the first poll drops the handle. -/
theorem append_body (s : Journal Storage U64) (x : U64) :
    (Journal.append.closure_0 s x).erase =
      (Inner.append.closure_0 s._0 x >>= fun r => pure (rewrapAppend s r)).erase := by
  unfold Journal.append.closure_0
  simp only [M.onDrops_pure_bind, M.erase_onDrops, append_call, pure_bind, Future.await]
  congr 1
  refine congrArg _ (funext fun r => ?_)
  rcases r with ⟨j, pos⟩ | e <;> simp [rewrapAppend, core.ops.try_trait.Try.branch,
    core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]

/--
`Journal::append` of a `u64` on the generated journal, on the fast path: "Append a new item to
the journal, returning its position."

Premises: the handle stands for view `a` (`RealRep`), and the append is in scope (`AppendFits`: no
rollover, the item fits the tip page, the size after fits `u64`).
- Ok (s', pos): `pos = a.size` and `s'` stands for the view with one more item (`RealRep`).
- Err: never.
- panic, divergence: never.
- crash: every crash state keeps the items of `a` (`KeepsR` reads neither the values nor the
  upper bound, so it keeps the view with `x` appended), in every world the run passes through.
-/
theorem append_clause [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (a : View U64 JCfg) (s : Journal Storage U64) (w : World) (x : U64)
    (h : RealRep a s w) (hf : AppendFits a) :
    wpv (SafeAt (KeptBy (KeepsR (A := U64)) (a.step (.append x))))
      (call ((realOps (A := U64)).append s x)) (appendPost RealRep (KeepsR (A := U64)) a x) w := by
  have hw : wpv (SafeAt (KeptBy (KeepsR (A := U64)) (a.step (.append x))))
      (Inner.append.closure_0 s._0 x >>= fun r => pure (rewrapAppend s r))
      (appendPost RealRep (KeepsR (A := U64)) a x) w := by
    have hi := append_inner a s._0 w x h hf h.kept
    refine wpv_bind_of (wpv_mono hi (fun _ _ h => h) id (fun _ h => h) id
      (V' := SafeAt (KeptBy (KeepsR (A := U64)) (a.step (.append x)))) fun _ h => h) ?_ id
      (fun _ h => h.elim) id
    intro r w' hq
    rw [wpv_pure]
    rcases r with ⟨j', pos⟩ | e
    · exact ⟨⟨hq.1, hq.2.1⟩, (RepI.kept (a := a.step (.append x)) hq.2.1 :)⟩
    · exact hq.elim
  have hc : call ((realOps (A := U64)).append s x) = Journal.append.closure_0 s x := by
    simp only [call, realOps, Journal.append, pure_bind]
  rw [hc]
  exact (wpv_congr_erase (append_body s x) _ _ _).mpr hw

/--
`Journal::append` of a `u64` on the generated journal, on the fast path, never returns an
error: the liveness clause of `append` (`Spec.append_ok`), on every run.

Premises: those of `append_clause`.
- Ok: on every run. Err, crash, panic, divergence: never. The run issues no request.
-/
theorem append_ok_real [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (a : View U64 JCfg) (s : Journal Storage U64) (w : World) (x : U64)
    (h : RealRep a s w) (hf : AppendFits a) :
    wp (call ((realOps (A := U64)).append s x))
      (okPost (M.Healthy (call ((realOps (A := U64)).append s x)) w)) w := by
  have hi := (append_inner a s._0 w x h hf h.kept).1
  have hw : ∀ H : Prop, wp (Inner.append.closure_0 s._0 x >>= fun r => pure (rewrapAppend s r))
      (okPost H) w := fun H => by
    rw [wp_bind]
    refine wp_mono hi ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    intro r w' hq
    rw [Post.bind_ok, wp_pure]
    rcases r with ⟨j', pos⟩ | e
    · exact fun _ => ⟨_, rfl⟩
    · exact hq.elim
  have hc : call ((realOps (A := U64)).append s x) = Journal.append.closure_0 s x := by
    simp only [call, realOps, Journal.append, pure_bind]
  rw [hc]
  exact (wp_congr_erase (append_body s x) _ _).mpr (hw _)

end append

end Commonware.Proofs.Interface.Journal.Real
