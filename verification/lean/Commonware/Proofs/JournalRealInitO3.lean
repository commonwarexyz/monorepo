import Commonware.Proofs.JournalRealInitScope
import Commonware.Proofs.JournalRealCrc

/-!
# Crashes inside the first `Journal::init` on an empty storage stay in the scope of a reopen

`Spec.init_spec` of the journal interface opens every disk that a crash left in `KeepsS`
(`JournalRealScope.lean`). The journal makes its first disks in `Journal::init` on a storage
with no blob. A crash can stop that init anywhere. This file shows that every crash state of
every world the init passes through is in `KeepsS` with no item, or holds a torn image of a
commit of the checkpoint that this init makes whose checksum verifies (`RealOpenTorn`).

```text
 step of the init       what a crash state shows                 why it stays in scope
 Checkpoint::open       the two copies of {p}-metadata opened,    an open writes nothing
                        both empty                                (InitSteps.safeAt)
 Recovery::open         the same: two scans                       a scan writes nothing
 repair_to: persist     one copy cut part way through the        the old copy, the new copy of
                        commit of the watermark 0                 29 bytes, or a torn image
 Writable::recover      blob 0 of {p}-blobs opened, no byte       the open adds blob 0 only
```

The walk follows the run step by step (`M.always_bind`) with the Ok results of the walk of
`JournalRealInitEmptyOk.lean`. Only an issued request can add a crash state, so the walk owes
a fact at the requests only: the opens, and the commit of the checkpoint.
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal
open Commonware.Proofs.FixedJournal.LawsW (Geom Backed)
open Commonware.Proofs.FixedJournal.R3Pub (JCfg homeOf InitTorn)
open Commonware.Proofs.FixedJournal.Scope (WmOnly CopiesLe)
open Commonware.Std.Collections (lookup)

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-! ## What a crash inside the first init shows -/

/-- The name of blob 0 of the journal. -/
abbrev key0 : Bytes := Commonware.Std.beBytes 8 (0 : U64).toNat

/-- The names a crash state inside the first init shows: no blob in `{p}`, and blob 0 at most
in `{p}-blobs`. -/
def NamesE (cfg : JCfg) (d : Disk) : Prop :=
  d.names cfg.partition = [] ∧ ∀ x ∈ d.names (cfg.partition ++ "-blobs"), x = key0

/-- The entries a reopen loads from the copies `c`: those of the copy of the higher version. -/
def pickE (c : Bytes × Bytes) : CpEntries := fun k => lookup k (pick (copyOf c.1) (copyOf c.2))

/-- The copies of the checkpoint store that the first init leaves, but for a torn image: each
of at most 29 bytes with a version at least seven below 2^64, and a reopen loads the watermark
only, at most 0. -/
def MetaE (c : Bytes × Bytes) : Prop :=
  c.1.size ≤ 29 ∧ c.2.size ≤ 29 ∧
    (copyOf c.1).1.toNat + 1 + 6 < 2 ^ 64 ∧ (copyOf c.2).1.toNat + 1 + 6 < 2 ^ 64 ∧
    WmOnly (pickE c) ∧ ∀ x : U64, wmOf (pickE c) = some x → x.toNat = 0

/-- A crash state inside the first init, with `T` the exception of the copies: the names of
`NamesE`, blob 0 of no byte, and copies of `MetaE` or of `T`. -/
def InE (cfg : JCfg) (T : Bytes × Bytes → Prop) (d : Disk) : Prop :=
  NamesE cfg d ∧ bytesAt d ⟨cfg.partition ++ "-blobs", key0⟩ = #[] ∧
    (MetaE (copiesView (homeOf cfg.partition).partition d) ∨
      T (copiesView (homeOf cfg.partition).partition d))

/-- Two empty copies meet `MetaE`: version 0, no entry. -/
theorem metaE_empty : MetaE (#[], #[]) := by
  have h0 : copyOf (#[] : Bytes) = (0, []) := Scope.copyOf_empty rfl
  refine ⟨by decide, by decide, ?_, ?_, fun k _ => ?_, fun x hx => ?_⟩
  · rw [h0]; decide
  · rw [h0]; decide
  · simp [pickE, h0, pick, lookup]
  · simp [pickE, h0, pick, lookup, wmOf, u64Of] at hx

/-- Whether `{p}` holds no blob and `{p}-blobs` blob 0 at most reads the names only. -/
theorem namesE_local_blobs (cfg : JCfg) :
    Disk.LocalTo (cfg.partition ++ "-blobs")
      (fun d => ∀ x ∈ d.names (cfg.partition ++ "-blobs"), x = key0) :=
  fun d d' hs h x hx => h x (by rw [hs.names]; exact hx)

/-! ## A crash state of `InE` that reopens is in the scope -/

/--
A crash state inside the first init whose copies meet `MetaE` and whose store reopens keeps no
item and is in the scope of a reopen with no item (`KeepsS` with `p = k = m = 0`).

Premises: `d` is a well formed crash state, the names of `NamesE`, blob 0 of no byte, copies of
`MetaE`, the store reopens, items of nonzero size.
-/
theorem keepsS_of_metaE
    (hit : 0 < (FixedRecovery.chunk A).toNat) {cfg : JCfg} {v : Nat → A} {w₀ : World} {d : Disk}
    (hd : crashStates w₀ d) (hwf : d.WellFormed) (hn : NamesE cfg d)
    (hb : bytesAt d ⟨cfg.partition ++ "-blobs", key0⟩ = #[])
    (hm : MetaE (copiesView (homeOf cfg.partition).partition d))
    (ho : Opens (homeOf cfg.partition).partition d) : KeepsS (A := A) cfg v 0 0 0 d := by
  have hlo : loOf cfg 0 = 0 := by simp [loOf]
  obtain ⟨hs1, hs2, hv1, hv2, hwo, hwm⟩ := hm
  have hwm0 : wmAt cfg d = 0 := by
    unfold wmAt
    cases hx : wmOf (durableOf (homeOf cfg.partition).partition d) with
    | none => rfl
    | some x => exact hwm x hx
  -- No position above 0 is backed: blob 0 holds no byte.
  have hup : ∀ x : U64, Backed (geomOf (A := A) cfg) 0 d x → x.toNat ≤ 0 := by
    intro x hx
    rcases Nat.eq_zero_or_pos x.toNat with hz0 | hpos
    · exact Nat.le_of_eq hz0
    exfalso
    obtain ⟨j, g, hg, hgn, hvp⟩ := hx 0 (Nat.le_refl _) (by simp; omega)
    have h1 := PagedClient.bytesAt_of_file hwf.names hg hgn
    have hlg := (crashStates_clean hd hg).1
    have hz : g.durable = #[] := by
      have h3 := h1.symm.trans hb
      simpa [File.visible, hlg, applyLog] using h3
    rw [hz] at hvp
    have hpb := ipb_pos cfg
    refine R3Reboot.not_validPrefix_empty ?_ hvp
    show 0 < min _ (x.toNat - 0 * _) * _
    have hmin : 0 < min cfg.items_per_blob.val.toNat (x.toNat - 0 * cfg.items_per_blob.val.toNat) :=
      by simp only [Nat.zero_mul, Nat.sub_zero]; omega
    exact Nat.mul_pos hmin hit
  refine ⟨⟨0, rfl, fun b _ hb' => absurd hb' (by simp), ho,
    ⟨0, fun n hn => ?_, fun b _ hb' => absurd hb' (by simp)⟩, hwo, fun i hi => ?_⟩, ?_⟩
  · have h0 := hwm n hn
    rw [FixedRecovery.toInt_eq_toNat, FixedRecovery.toInt_eq_toNat, h0]
    exact Int.le_refl _
  · rcases (show i = 0 ∨ i = 1 by omega) with rfl | rfl
    · exact hs1
    · exact hs2
  refine
    { wf := hwf
      legacy := hn.1
      only := by rw [hlo]; exact nil_or_single (FixedJournal.R3Open.names_nodup hwf.names _) hn.2
      lo_lt := by rw [hlo]; decide
      room := fun i f hf hfn => ?_
      vroom := fun i hi => ?_
      wm_room := .inr fun i hi => ?_
      wm_lo := .inl hwm0
      wm_lt := by rw [hwm0, hlo]; simpa using ipb_pos cfg
      upper := fun x hx => by rw [hlo] at hx; exact hup x hx
      m_lt := by rw [hlo]; simpa using ipb_pos cfg }
  · rw [hlo] at hfn
    have h1 := PagedClient.bytesAt_of_file hwf.names hf hfn
    have hlf := (crashStates_clean hd hf).1
    have hz : f.durable = #[] := by
      have h3 := h1.symm.trans hb
      simpa [File.visible, hlf, applyLog] using h3
    have hps : psOfCfg cfg < 2 ^ 16 :=
      (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat_lt
    rw [hz]
    unfold fileMax dataOffset
    simp only [Array.size_empty]
    omega
  · rcases (show i = 0 ∨ i = 1 by omega) with rfl | rfl
    · show (copyOf (copiesView (homeOf cfg.partition).partition d).1).1.toNat + 1 + 4 < 2 ^ 64
      omega
    · show (copyOf (copiesView (homeOf cfg.partition).partition d).2).1.toNat + 1 + 4 < 2 ^ 64
      omega
  · rcases (show i = 0 ∨ i = 1 by omega) with rfl | rfl
    · exact hv1
    · exact hv2

/-! ## The open of blob 0 by `Writable::recover` -/

section recover

open Commonware.Proofs.Journal Commonware.Proofs.Journal.OkInit Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal.RealOps Commonware.Proofs.FixedJournal.R3Open
open Commonware.Std.Collections Commonware.Std.CollectionsLaws Commonware.Std.BTreeMapModel
open Commonware.Proofs.FixedJournal.R3Always (Calm calm_of_noIssue)
open Commonware.Proofs.PagedOpen Commonware.Proofs.PagedAlways
open Commonware.Proofs.PagedTip (un uz nextMul)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_storage.journal.contiguous.blobs (Partition Writable)

/-- A loop passes through the worlds of its first iteration and the rest of the loop. -/
theorem always_rustLoop_once {S R : Type} {body : S → M (S ⊕ R)} {init : S}
    {V : World → Prop} {w : World}
    (h : (do
      match ← body init with
      | .inl s => rustLoop body s
      | .inr r => pure r : M R).Always V w) : (rustLoop body init).Always V w :=
  fun w' hv => h w' ((M.visits_rustLoop_unfold _ _ _ _).mp hv)

/-- The drops of a cancellation before a step add no world to the run. -/
theorem always_withDrops_bind {α β : Type} (cs : List (M Unit)) (m : M α) (k : α → M β)
    {V : World → Prop} {w : World} :
    (M.withDrops cs m >>= k).Always V w ↔ (m >>= k).Always V w :=
  M.always_congr_erase (by simp only [M.erase_bind, M.erase_withDrops]) V w

/-- The open of a paged writer over a blob of no byte issues no request: the scan of its last
page reads nothing, and `finish` issues nothing. -/
theorem openM_zero_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [core.marker.Destruct Blob] (a : Std.Arc Blob) (cap : Usize)
    (cr : cache.CacheRef) {w : World}
    (hcap : nextMul (un cap) (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    {I : Disk → Prop} (hs : SafeAt I w) : (openM a 0 cap cr).Always (SafeAt I) w := by
  have hlt := (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat_lt
  have hne := (PagedBuild.WriterEnv.pageSizeOf cr).ne
  have hpsN : (UInt16.toUInt64 (PagedBuild.WriterEnv.pageSizeOf cr).val).toNat =
      (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat := by simp
  have hpos : 0 < (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat := by
    rcases Nat.eq_zero_or_pos (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat with h | h
    · exact absurd (UInt16.toNat_inj.mp (by simpa using h)) hne
    · exact h
  have hps : (UInt16.toUInt64 (PagedBuild.WriterEnv.pageSizeOf cr).val).toNat + 12 < 2 ^ 64 := by
    rw [hpsN]; omega
  have hadj : adjCap (un cap) (UInt16.toUInt64 (PagedBuild.WriterEnv.pageSizeOf cr).val).toNat
      < 2 ^ 64 := by
    unfold adjCap; rw [hpsN]; omega
  unfold openM
  rw [M.always_withDrop_bind]
  refine M.always_bind.mpr ⟨read_last_valid_page_always a.val 0 _ hs, fun r w1 hr => ?_⟩
  obtain ⟨rfl, rfl⟩ := rlvp_zero_ok a.val _ hps w r w1 hr
  simp only [Bool.false_eq_true, ↓reduceIte, pure_bind, openTail]
  rw [adjusted_capacity_eq cap _ (by rw [hpsN]; omega) (by rw [hpsN]; omega)
    (by rw [hpsN]; exact hcap), pure_bind]
  exact (finish_noIssue _ _ _ _ _ _ _).always hs

/-- `Writer::new` over a blob of no byte issues no request. -/
theorem new_zero_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [core.marker.Destruct Blob] (b : Blob) (cap : Usize)
    (cr : cache.CacheRef) {w : World}
    (hcap : nextMul (un cap) (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    {I : Disk → Prop} (hs : SafeAt I w) :
    (Writer_Append.new.closure_0 b 0 cap cr).Always (SafeAt I) w := by
  rw [PagedOpen.new_eq, M.always_onDrop]
  have hm : (M.onDrop (core.mem.drop_glue b) (do
      let a ← Std.Arc.new b
      openM a 0 cap cr)).Always (SafeAt I) w := by
    rw [M.always_onDrop]
    refine M.always_bind.mpr ⟨(arc_new_noIssue b).always hs, fun r w1 hr => ?_⟩
    exact openM_zero_always r cap cr hcap (((arc_new_noIssue b).always hs).result_ok hr)
  refine M.always_bind.mpr ⟨hm, fun r w1 hr => ?_⟩
  cases r <;> exact M.always_pure.mpr (hm.result_ok hr)

/-- The error exit of a `?` returns the error: the run passes through no other world. -/
macro "always_err" h:term : tactic =>
  `(tactic| ((try simp only [FixedRecovery.branch_err, FixedRecovery.from_residual_err, pure_bind,
    bind_pure, bind_assoc]); exact M.always_pure.mpr $h))

/-- An exit that drops the parts of a recovery or a journal keeps every crash invariant: the
drops close blob handles and release buffers only (`R3Always.Calm`). -/
macro "calm_exit" : tactic =>
  `(tactic| repeat (first
    | exact R3Always.calm_pure _
    | exact R3Always.calm_ctx _
    | exact R3Pub.calm_pending _
    | exact R3Always.calm_checkpoint _
    | exact R3Always.calm_writable _
    | exact R3Always.calm_drop_if (R3Always.calm_checkpoint _) _
    | exact R3Always.calm_drop_if (R3Always.calm_writable _) _
    | exact R3Always.calm_dropParts_pair (R3Always.calm_ctx _) (R3Always.calm_cache _)
    | (rw [PagedInv.PathEnv.drop_cache]; exact R3Always.calm_pure _)
    | refine R3Always.Calm.bind ?_ fun _ => ?_))

/-- `Partition::open` (blobs.rs) of blob 0 when its name is free keeps a crash invariant that
holds where it starts and where the open of blob 0 is cut: the open is its only request, and
`Writer::new` over a blob of no byte issues none. -/
theorem partition_open_zero_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [core.marker.Destruct Blob] (part : Partition Storage) {w : World} (hr : Ready w)
    (hv : validPartition part.name = true) (hfree : w.disk.find ⟨part.name, key0⟩ = none)
    (hcap : nextMul (un part.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat < 2 ^ 64)
    {I : Disk → Prop} (hs : SafeAt I w) (hcut : SafeAt I (w.cutAt (.open part.name key0 0 0))) :
    (Partition.«open».closure_0 part 0).Always (SafeAt I) w := by
  have hopen : wp (openFut part.context part.name key0)
      { ok := fun r w' => (∀ y, r = .Ok y → y = (⟨w.disk.files.length⟩, 0)) ∧
          w' = w.after (.open part.name key0 0 0)
        crash := fun _ => True } w := by
    rw [wp_openFut hr.idle hr.fresh]
    split
    · trivial
    · intro r hr'
      refine ⟨fun y hy => ?_, rfl⟩
      unfold World.completion at hr'
      cases hfa : World.fateOf (w.tape w.pos) with
      | none =>
        cases hn : namesFit part.name (some key0) with
        | false =>
          simp only [hfa, Disk.complete, Disk.completeOpen, hn, Bool.not_false, Bool.or_true,
            ↓reduceIte, Reply.opened.injEq] at hr'
          subst hr'
          simp [resOf, openResult] at hy
        | true =>
          rw [hfa, Metadata.Real.Healthy.complete_open_free hv hn hfree] at hr'
          simp only [Reply.opened.injEq] at hr'
          subst hr'
          simp [resOf, openResult] at hy
          exact hy.symm
      | some c =>
        simp only [hfa, Disk.complete, Disk.completeOpen, Reply.opened.injEq] at hr'
        subst hr'
        simp [resOf, openResult] at hy
  have hA : (openFut part.context part.name key0).Always (SafeAt I) w :=
    always_openFut_idle hr.idle hs hcut
  unfold Partition.«open».closure_0
  simp only [M.onDrops_pure_bind, M.always_onDrops, pure_bind,
    Future.await, core.ops.deref.Deref.deref, core.num.U64.to_be_bytes, storage_open]
  refine M.always_bind.mpr ⟨hA, fun r w1 hr1 => ?_⟩
  have hs1 := hA.result_ok hr1
  obtain ⟨hy, -⟩ := wp_ok_of_result hopen hr1
  cases r with
  | Err e => always_err hs1
  | Ok y =>
  obtain rfl := hy y rfl
  simp only [core.ops.try_trait.Try.branch, pure_bind, core.num.nonzero.NonZero.get]
  have hcache : core.clone.Clone.clone part.page_cache = pure part.page_cache := rfl
  simp only [hcache, pure_bind, Writer_Append.new]
  have hN := new_zero_always (⟨w.disk.files.length⟩ : Blob) part.write_buffer.val part.page_cache
    hcap hs1
  refine M.always_bind.mpr ⟨hN, fun r w2 hr2 => ?_⟩
  cases r with
  | Err e => always_err (hN.result_ok hr2)
  | Ok s => exact M.always_pure.mpr (hN.result_ok hr2)

/-- `Writable::recover` (blobs.rs) with no pending blob and tail 0 keeps a crash invariant that
holds where it starts and where the open of blob 0 is cut: the join of no sync handle reads no
ticket, and the open of blob 0 is its only request. -/
theorem recover_empty_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [core.marker.Destruct Blob] (part : Partition Storage) {w : World} (hr : Ready w)
    (hv : validPartition part.name = true) (hfree : w.disk.find ⟨part.name, key0⟩ = none)
    (hcap : nextMul (un part.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat < 2 ^ 64)
    {I : Disk → Prop} (hs : SafeAt I w) (hcut : SafeAt I (w.cutAt (.open part.name key0 0 0))) :
    (Writable.recover.closure_0 part ⟨[]⟩ 0).Always (SafeAt I) w := by
  have hJ : (R3Pub.joinHandles #[]).Always (SafeAt I) w :=
    R3Pub.recover_join_always #[] (SafeAt I) (R3Pub.safeAt_ticketRead_stable I) w hs (by decide)
      (fun _ h => nomatch h)
  have hJ2 := M.always_bind.mp (show (R3Pub.joinFut #[] >>= Future.await).Always (SafeAt I) w
    from hJ)
  unfold Writable.recover.closure_0
  simp only [M.onDrops_pure_bind, M.always_onDrops, pure_bind,
    keys_eq, Commonware.Std.BTreeMapModel.keyList, List.map_nil,
    core.iter.traits.double_ended.DoubleEndedIterator.next_back,
    core.iter.traits.iterator.Iterator.next, List.head?, List.getLast?, option_copied_eq,
    alloc.collections.btree.map.BTreeMap.len, alloc.vec.Vec_Global.with_capacity,
    core.iter.traits.collect.IntoIterator.into_iter, List.length_nil]
  simp
  refine always_rustLoop_once ?_
  have hiter : core.mem.drop_glue ({ rest := [].tail } : alloc.collections.btree.map.IntoIter U64
      (Writer (commonware_runtime.Storage.Blob Storage) Recovering) alloc.alloc.Global) =
      (pure () : M Unit) := rfl
  simp only [pure_bind, hiter, bind_assoc]
  refine M.always_bind.mpr ⟨hJ2.1, fun fj w1 hf => ?_⟩
  have hf' : fj = Commonware.Proofs.TryJoinAll.joinNil _ _ ∧ w1 = w :=
    wp_ok_of_result
      (Q := { ok := fun r w' => r = Commonware.Proofs.TryJoinAll.joinNil _ _ ∧ w' = w })
      (by rw [Commonware.Proofs.TryJoinAll.wp_try_join_all_nil]; exact ⟨rfl, rfl⟩) hf
  obtain ⟨rfl, rfl⟩ := hf'
  have hA2 := hJ2.2 _ _ hf
  simp only [M.always_withDrop_bind]
  refine M.always_bind.mpr ⟨hA2, fun r w2 hr2 => ?_⟩
  have hr2' : r = .Ok #[] ∧ w2 = w1 :=
    wp_ok_of_result (Q := { ok := fun r w' => r = .Ok #[] ∧ w' = w1 })
      (by simp only [Future.await]; rw [Commonware.Proofs.TryJoinAll.wp_joinNil]; exact ⟨rfl, rfl⟩)
      hr2
  obtain ⟨rfl, rfl⟩ := hr2'
  simp only [core.ops.try_trait.Try.branch, pure_bind, Partition.«open»,
    M.always_withDrop_bind, map_bind, bind_assoc]
  have hP := partition_open_zero_always part hr hv hfree hcap hs hcut
  refine M.always_bind.mpr ⟨hP, fun r w3 hr3 => ?_⟩
  have hs3 := hP.result_ok hr3
  cases r with
  | Err e => always_err hs3
  | Ok s =>
  simp [alloc.vec.Vec.len, core.num.U64.checked_sub, core.option.Option.filter,
    core.option.Option.ok_or_else, core.slice.raw_len, Writable.recover.closure_0.closure_0,
    alloc.vec.Vec.is_empty]
  have hadd01 : RInt.add ({ val := 0 } : Usize) (1 : Usize) = pure (1 : Usize) := by
    unfold RInt.add RInt.check
    have hr : RInt.InRange Usize (RInt.toInt ({ val := 0 } : Usize) + RInt.toInt (1 : Usize)) := by
      decide
    simp only [hr, ↓reduceIte]; rfl
  have hmet : commonware_storage.journal.contiguous.blobs.Metrics.new part.context =
      pure ⟨Commonware.Erased.mk, Commonware.Erased.mk, Commonware.Erased.mk⟩ := rfl
  simp only [hmet, pure_bind]
  show M.Always (_ <$> RInt.add ({ val := 0 } : Usize) (1 : Usize)) _ _
  rw [hadd01]
  simp only [map_pure]
  exact M.always_pure.mpr hs3

end recover

/-! ## The commit of the watermark 0 by `repair_to` -/

section repair

open Commonware.Proofs.Journal Commonware.Proofs.Journal.OkInit Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3Pub (TornView)
open commonware_storage.journal.contiguous.fixed (Recovery)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)
open Commonware.Proofs.FixedJournal.Scope (wmOnly_persisted copiesLe_persist_always)
open Commonware.Proofs.Journal.HealthyInit
open Commonware.Std.Collections Commonware.Std.CollectionsLaws Commonware.Std.BTreeMapModel

/-- `any` with a pure predicate over an iterator whose `next` is pure issues no request. -/
theorem noIssue_any {I : Type} [core.iter.traits.iterator.Iterator I]
    {items : I → List (core.iter.traits.iterator.Iterator.Item I)}
    (h : Commonware.Std.IterLaws.PureNext items)
    (p : core.iter.traits.iterator.Iterator.Item I → Bool)
    (f : core.iter.traits.iterator.Iterator.Item I → M Bool) (hf : ∀ x, f x = pure (p x))
    (it : I) : (core.iter.traits.iterator.Iterator.any it f).NoIssue := by
  unfold core.iter.traits.iterator.Iterator.any
  refine M.noIssue_rustLoop (fun cur => ?_) _
  obtain ⟨it', hn, -⟩ := h cur
  simp only [Commonware.Std.Iter.anyStep, hn, pure_bind]
  rcases (items cur).head? with _ | a
  · exact M.noIssue_pure _
  · simp only [hf, pure_bind]
    split <;> exact M.noIssue_pure _

/-- Each copy of the store in partition `part` has a version at least seven below 2^64. -/
def Vroom6 (part : String) (d : Disk) : Prop :=
  ∀ i, i < 2 → (copyOf (copyBytes d part i)).1.toNat + 1 + 6 < 2 ^ 64

/-- `Metadata::sync` of a store with room for seven commits keeps every copy's version seven
below 2^64 in every crash state of every world it passes through, but for a colliding torn image
of its commit (`crashOf_copy_or`, as `sync_vroom_always`). -/
theorem sync_vroom6_always
    (s : Store) (w : World) (hl : Metadata.Real.Live s w) (hroom : 7 ≤ (absOf s).headroom)
    (hs : Small s._0) (ht : Tame w) (hst : CrashSafe (Vroom6 s._0.partition) w) :
    (Metadata.sync.closure_0 s).Always
      (SafeAt fun d => Vroom6 s._0.partition d ∨ CollisionOn w s._0 d) w := by
  refine sync_live_always s w hl (by omega) hs ht (fun d hd => .inl (hst d hd)) ?_
  rintro s1 w1 hs1 hi - hcol v - hc d hd
  have hp : s1._0.partition = s._0.partition := by rcases hs1 with rfl | rfl <;> rfl
  have hnx : s1._0.state.next_version = s._0.state.next_version := by
    rcases hs1 with rfl | rfl <;> rfl
  have hn : newBytes s1._0 = newBytes s._0 := by rcases hs1 with rfl | rfl <;> rfl
  have hnext : s1._0.state.next_version.toNat + 1 + 6 < 2 ^ 64 := by
    rw [hnx]
    have := s._0.state.next_version.toNat_lt
    simp only [absOf] at hroom
    omega
  have hnew : (newBytes s1._0).size < 2 ^ 63 := by
    rw [hn, newBytes_size]
    unfold Small at hs
    omega
  by_cases hx : CollisionOn w s._0 d
  · exact .inr hx
  · left
    intro i hi'
    have h' := (crashOf_copy_or hi hc hnext hnew hd hi').2
    rw [hp] at h'
    exact h'.resolve_right fun h => hx ((hcol d).mp h)

/-- `Checkpoint::persist` keeps every copy's version seven below 2^64 in every crash state of
every world it passes through, but for a colliding torn image of its commit
(`sync_vroom6_always` at the store that `persist` stages). -/
theorem vroom6_persist_always
    {home : Config Unit} (cp : Checkpoint Storage) (ipb b wm : U64)
    {w : World} (hlive : (storeContract 0).Live cp.metadata w)
    (hroom : 7 ≤ ((storeContract 0).abs cp.metadata).headroom)
    (hfit : (storeContract 0).Fits (persistS (storeContract 0) cp ipb b wm).metadata)
    (hhome : ((storeContract 0).abs cp.metadata).home = home) (ht : Tame w)
    (hst : CrashSafe (Vroom6 home.partition) w) :
    (Checkpoint.persist.closure_0 cp ipb b wm).Always (SafeAt fun d => Vroom6 home.partition d ∨
      TornView (persistS (storeContract 0) cp ipb b wm).metadata w
        (copiesView home.partition d)) w := by
  have hv := (storeContract 0).valid_of_live _ _ hlive
  have hs := staged_persistS (storeContract 0) cp ipb b wm
  have habs := hs.1 hv
  have hl' := hs.2.1 w hlive
  have hpart : (persistS (storeContract 0) cp ipb b wm).metadata._0.partition =
      home.partition := by
    have h1 : ((storeContract 0).abs (persistS (storeContract 0) cp ipb b wm).metadata).home =
        home := by rw [habs]; exact hhome
    exact congrArg (fun c : Config Unit => c.partition) h1
  have hroom' : 7 ≤ (absOf (persistS (storeContract 0) cp ipb b wm).metadata).headroom := by
    have h1 : ((storeContract 0).abs (persistS (storeContract 0) cp ipb b wm).metadata).headroom =
        ((storeContract 0).abs cp.metadata).headroom := by rw [habs]
    exact h1 ▸ hroom
  have h := sync_vroom6_always _ w hl'.1 hroom' hfit ht (by rw [hpart]; exact hst)
  have h' := h.mono (V' := SafeAt fun d => Vroom6 home.partition d ∨
      TornView (persistS (storeContract 0) cp ipb b wm).metadata w (copiesView home.partition d))
    fun v hv => ⟨hv.1, fun d hd => by
      rcases hv.2 d hd with h1 | h1
      · rw [hpart] at h1
        exact .inl h1
      · exact .inr (tornView_of_collision hpart h1)⟩
  rw [M.always_congr_erase (Proofs.Checkpoint.persist_erase (storeContract 0) cp ipb b wm hv),
    M.always_congr_erase (Proofs.Checkpoint.sync_closure_erase (storeContract 0) _)]
  exact M.always_bind.mpr ⟨h', fun r w1 hr => M.always_pure.mpr (h'.result_ok hr)⟩


/-- The commit of the watermark 0 on the store that the first init opened keeps every crash
state of every world it passes through inside the first init: `persist` touches the store
only, so the names and blob 0 stay, its copies stay at most 29 bytes, and a crash state shows
the old entries, the watermark 0, or a torn image of the commit (`persist_always`,
`vroom6_persist_always`, `copiesLe_persist_always`).

Premises: a live store of `{p}-metadata` with room for seven commits that stages no entry, a
tame world whose crash states meet `InE` with copies of `MetaE`.
-/
theorem persist_empty_always (cfg : JCfg)
    (cp : Checkpoint Storage) (ipb : U64) {w : World}
    (hlive : (storeContract 0).Live cp.metadata w)
    (hhome : ((storeContract 0).abs cp.metadata).home = homeOf cfg.partition)
    (hroom : 7 ≤ ((storeContract 0).abs cp.metadata).headroom)
    (hst : ((storeContract 0).abs cp.metadata).staged = noEntries) (ht : Tame w)
    (hs : CrashSafe (fun d => NamesE cfg d ∧ bytesAt d ⟨cfg.partition ++ "-blobs", key0⟩ = #[] ∧
      MetaE (copiesView (homeOf cfg.partition).partition d)) w) :
    (Checkpoint.persist.closure_0 cp ipb 0 0).Always
      (SafeAt (InE cfg (TornView (persistS (storeContract 0) cp ipb 0 0).metadata w))) w := by
  have hne := R3Open.partNames_holds cfg.partition
  have hk : CpKeys ((storeContract 0).abs cp.metadata).staged := by
    rw [hst]; exact cpKeys_noEntries
  have hw : WmOnly ((storeContract 0).abs cp.metadata).staged := by rw [hst]; intro k _; rfl
  have hfit := FixedJournal.Real.fits_persist_la hlive hk ipb 0 0
  have hr0 : 0 < ((storeContract 0).abs cp.metadata).headroom := by omega
  have hIloc : Disk.LocalTo (geomOf (A := U64) cfg).part (fun d =>
      bytesAt d ⟨cfg.partition ++ "-blobs", key0⟩ = #[] ∧
        ∀ x ∈ d.names (cfg.partition ++ "-blobs"), x = key0) :=
    fun d d' hsd h => ⟨bytesAt_local _ _ d d' hsd h.1, namesE_local_blobs cfg d d' hsd h.2⟩
  have hA := R3Always.persist_always (G := geomOf (A := U64) cfg) hne.1 cp ipb 0 0 hlive hhome hr0
    hk ht hIloc (fun d hd => ⟨(hs d hd).2.1, (hs d hd).1.2⟩)
  have hB := persist_keeps cp ipb 0 0 hlive hr0 hk (q := cfg.partition)
    (by rw [hhome]; exact hne.2) (names_nil_local _) ht (fun d hd => (hs d hd).1.1)
  have hC := copiesLe_persist_always cp ipb 0 0 hlive hr0 hfit hhome ht (B := 29)
    (Nat.le_of_eq (newBytes_persist_zero cp ipb hlive hw)) fun d hd i hi => by
      obtain ⟨h1, h2, -⟩ := (hs d hd).2.2
      rcases (show i = 0 ∨ i = 1 by omega) with rfl | rfl
      · exact h1
      · exact h2
  have hD := vroom6_persist_always cp ipb 0 0 hlive hroom hfit hhome ht fun d hd i hi => by
    obtain ⟨-, -, h1, h2, -⟩ := (hs d hd).2.2
    rcases (show i = 0 ∨ i = 1 by omega) with rfl | rfl
    · exact h1
    · exact h2
  refine (((hA.and hB).and hC).and hD).mono fun v hv => ⟨hv.1.1.1.1, fun d hd => ?_⟩
  obtain ⟨⟨⟨hA', hB'⟩, hC'⟩, hD'⟩ := hv
  obtain ⟨⟨hb0, hnb⟩, hdur⟩ := hA'.2 d hd
  refine ⟨⟨hB'.2 d hd, hnb⟩, hb0, ?_⟩
  rcases hD'.2 d hd with hv6 | ht6
  · have hsz := hC'.2 d hd
    rcases hdur with ⟨d₀, hd₀, he⟩ | hp | ht'
    · obtain ⟨-, -, -, -, hwo, hwm⟩ := (hs d₀ hd₀).2.2
      have he' : pickE (copiesView (homeOf cfg.partition).partition d) =
          pickE (copiesView (homeOf cfg.partition).partition d₀) := he
      exact .inl ⟨hsz 0 (by decide), hsz 1 (by decide), hv6 0 (by decide), hv6 1 (by decide),
        he' ▸ hwo, he' ▸ hwm⟩
    · have hp' : pickE (copiesView (homeOf cfg.partition).partition d) =
          persisted ((storeContract 0).abs cp.metadata).staged ipb 0 0 := hp
      refine .inl ⟨hsz 0 (by decide), hsz 1 (by decide), hv6 0 (by decide), hv6 1 (by decide),
        ?_, fun x hx => ?_⟩
      · rw [hp']
        exact wmOnly_persisted hw (Journal.HealthyInit.isMultiple_zero _) _
      · rw [hp', hst] at hx
        simp [persisted, wmOf, u64Of_setKey_same] at hx
        rw [← hx]
        rfl
    · exact .inr ht'
  · exact .inr ht6

/-- `Recovery::repair_to` without a size bound on a recovery of no blob passes through the worlds
of its one commit, `persist(ipb, 0, 0)`, and of no other request: it removes no blob and
repairs no tail (`repair_ok_empty`).

Premises: those of `repair_ok_empty`, and the fact `SafeAt I` in every world of the commit.
-/
theorem repair_empty_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {A : Type} [commonware_codec.codec.FixedSize A]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (r : Recovery Storage A) {w : World}
    (hb : r.bounds = ⟨0, 0⟩) (hp : r.pending = ⟨[]⟩) (hd : r.discarded = #[])
    (hwm : r.watermark = 0) (hipb : RInt.toInt r.cfg.items_per_blob.val ≠ 0)
    (hv : (storeContract 0).Valid r.checkpoint.metadata)
    (hw0 : wmOf ((storeContract 0).abs r.checkpoint.metadata).staged = none) {I : Disk → Prop}
    (hP : (Checkpoint.persist.closure_0 r.checkpoint r.cfg.items_per_blob.val 0 0).Always
      (SafeAt I) w) :
    (Recovery.repair_to.closure_0 r 18446744073709551615).Always (SafeAt I) w := by
  unfold Recovery.repair_to.closure_0
  extract_lets bb302 bb300 ttrue self3 msz t6 t7 t11 t16 bb265 bb257 bb200 bb136 bb129 bb72 bb64
    tfalse tg1 tg2 bb34 t43 jp jp2
  simp only [M.onDrops_pure_bind, M.always_onDrops]
  simp only [self3, ttrue, msz, t6, t7, t11, t16, t43, ord_min_eq, pure_bind, hb]
  have hlt : U64.lt (0 : U64) 0 = false := by decide
  simp only [umin_zero, hwm, hlt, Bool.false_eq_true, core.num.nonzero.NonZero.get,
    pure_bind, position_to_blob_eq _ _ hipb, blobOf_zero, first_in_blob_eq, firstIn_zero,
    FixedRecovery.branch_ok, sub_zero_zero, items_to_bytes_eq hA, firstPos_zero,
    is_multiple_eq, isMultiple_zero, core.bool.Bool.then_some_eq,
    watermark_eq (storeContract 0) _ hv, hw0, optNe_eq, ne_eq, reduceCtorEq, not_false_eq_true,
    decide_true, ↓reduceIte]
  simp only [bb34, tfalse, ttrue, persist_call, pure_bind, always_withDrops_bind, Future.await]
  refine M.always_bind.mpr ⟨hP, fun res w₃ h3 => ?_⟩
  have hs3 := hP.result_ok h3
  cases res with
  | Err e =>
    simp only [bb302, bb300, FixedRecovery.branch_err, FixedRecovery.from_residual_err, pure_bind]
    refine (?_ : R3Always.Calm _) I w₃ hs3
    calm_exit
  | Ok cp' =>
  simp only [FixedRecovery.branch_ok, pure_bind]
  simp only [bb64, beq_self_eq_true, ↓reduceIte, hd, alloc.vec.Vec.is_empty, Array.size_empty,
    pure_bind, hp, keys_eq]
  refine M.always_bind.mpr ⟨(noIssue_any pureNext_keys (fun b => U64.gt b 0) _ (fun _ => rfl)
    _).always hs3, fun rr w₄ hr4 => ?_⟩
  have h4 := wp_ok_of_result (Commonware.Std.IterLaws.wp_any pureNext_keys (fun b => U64.gt b 0) _
    (fun _ => rfl) _ (Q := { ok := fun r w' => w' = w₃ ∧ ∃ it', r = (false, it') })
    fun it' => ⟨rfl, it', by simp [keyList]⟩) hr4
  obtain ⟨rfl, it', rfl⟩ := h4
  simp only [Bool.false_eq_true, ↓reduceIte, bb136]
  refine always_rustLoop_once ?_
  simp only [pop_eq, Array.back?_empty, Array.pop_empty, pure_bind, bind_assoc, bind_pure]
  refine always_rustLoop_once ?_
  simp only [(last_key_value_eq _).1, List.getLast?_nil, pure_bind, bb200,
    alloc.collections.btree.map.BTreeMap.remove_eq, removeEntry, bb265, bb302]
  exact M.always_pure.mpr hs3

/-- The cut world of the open of blob 0 in `{p}-blobs` from a world at rest inside the first
init is inside it: the cut adds blob 0 of no byte at most, and keeps every copy of the store. -/
theorem inE_cut_open {cfg : JCfg} {T : Bytes × Bytes → Prop} {w : World} (hr : Ready w)
    (hs : CrashSafe (InE cfg T) w) :
    SafeAt (InE cfg T) (w.cutAt (.open (cfg.partition ++ "-blobs") key0 0 0)) := by
  have ht : Tame w := Tame.of_pending_nil hr.wf hr.idle
  refine safeAt_cutAt ⟨ht, hs⟩ ⟨fun _ h => nomatch h⟩ fun d' hd' => ?_
  obtain ⟨d₁, hd₁, he⟩ := Metadata.Real.old_bytes_cut_open hr (cfg.partition ++ "-blobs") key0 0 0
    d' hd'
  obtain ⟨choice, cuts, pick, bare, parts, rfl⟩ := (crashStates_cutAt hr.idle _ _).mp hd'
  have hd₀ : crashStates w (w.disk.crash cuts pick bare parts) :=
    (crashStates_idle hr.idle _).mpr ⟨cuts, pick, bare, parts, rfl⟩
  obtain ⟨⟨hn1, hn2⟩, -, -⟩ := hs _ hd₀
  obtain ⟨-, hb₁, hm₁⟩ := hs d₁ hd₁
  have hnm : ∀ q, (Disk.crash cuts pick bare parts
      (Disk.interrupt (.open (cfg.partition ++ "-blobs") key0 0 0) choice w.disk)).names q =
        (w.disk.crash cuts pick bare parts).names q ∨
      (q = cfg.partition ++ "-blobs" ∧ (Disk.crash cuts pick bare parts
        (Disk.interrupt (.open (cfg.partition ++ "-blobs") key0 0 0) choice w.disk)).names q =
        (w.disk.crash cuts pick bare parts).names q ++ [key0]) :=
    failOpen_crash_names w.disk (cfg.partition ++ "-blobs") key0 0 0 choice cuts pick bare parts
  have hcv : copiesView (homeOf cfg.partition).partition
      (Disk.crash cuts pick bare parts
        (Disk.interrupt (.open (cfg.partition ++ "-blobs") key0 0 0) choice w.disk)) =
      copiesView (homeOf cfg.partition).partition d₁ :=
    Prod.ext (congrFun he _) (congrFun he _)
  refine ⟨⟨?_, fun x hx => ?_⟩, (congrFun he _).trans hb₁, by rw [hcv]; exact hm₁⟩
  · rcases hnm cfg.partition with h | ⟨h, -⟩
    · rw [h]; exact hn1
    · exact absurd h (ne_append_self (by decide))
  · rcases hnm (cfg.partition ++ "-blobs") with h | ⟨-, h⟩
    · rw [h] at hx; exact hn2 x hx
    · rw [h] at hx
      rcases List.mem_append.mp hx with hx | hx
      · exact hn2 x hx
      · exact List.mem_singleton.mp hx

/-- `Recovery::publish` without a size bound of a recovery of no blob passes through no world
outside the first init: `repair_to` commits the watermark 0 (`persist_empty_always`), with
the exception `T` for its torn image, `Writable::recover` opens blob 0 of no byte
(`recover_empty_always`, `inE_cut_open`), and the rest issues no request.

Premises: those of `publish_ok_empty` with a store that stages no entry and has room for seven
commits, a torn image of the commit that `T` names, and the crash states of the start in
`InE` with copies of `MetaE`.
-/
theorem publish_empty_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {A : Type} [commonware_codec.codec.FixedSize A]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) (cfg : JCfg)
    (r : Recovery Storage A) {w : World}
    (hb : r.bounds = ⟨0, 0⟩) (hp : r.pending = ⟨[]⟩) (hd : r.discarded = #[])
    (hwm : r.watermark = 0) (hub : r.bounded = false)
    (hipb : RInt.toInt r.cfg.items_per_blob.val ≠ 0)
    (hl : (storeContract 0).Live r.checkpoint.metadata w)
    (hroom : 7 ≤ ((storeContract 0).abs r.checkpoint.metadata).headroom)
    (hst : ((storeContract 0).abs r.checkpoint.metadata).staged = noEntries)
    (hhome : ((storeContract 0).abs r.checkpoint.metadata).home = homeOf cfg.partition)
    (hpn : r.partition.name = cfg.partition ++ "-blobs")
    (hvb : validPartition r.partition.name = true)
    (hfree : w.disk.find ⟨r.partition.name, key0⟩ = none)
    (hcap : PagedTip.nextMul (PagedTip.un r.partition.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf r.partition.page_cache).val.toNat < 2 ^ 64)
    {x : U64} (hid : w.WeakCounter (PagedOpen.OpenEnv.counter r.partition.page_cache).id x)
    (hready : Ready w) {T : Bytes × Bytes → Prop}
    (hT : ∀ c, TornView (persistS (storeContract 0) r.checkpoint r.cfg.items_per_blob.val 0
      0).metadata w c → T c)
    (hs : CrashSafe (fun d => NamesE cfg d ∧ bytesAt d ⟨cfg.partition ++ "-blobs", key0⟩ = #[] ∧
      MetaE (copiesView (homeOf cfg.partition).partition d)) w) :
    (Recovery.publish.closure_0 r 18446744073709551615).Always (SafeAt (InE cfg T)) w := by
  have hv : (storeContract 0).Valid r.checkpoint.metadata := (storeContract 0).valid_of_live _ _ hl
  have ht : Tame w := ⟨hready.wf, fun p hp => by rw [hready.idle] at hp; cases hp⟩
  have hk : CpKeys ((storeContract 0).abs r.checkpoint.metadata).staged := by
    rw [hst]; exact cpKeys_noEntries
  have hw : WmOnly ((storeContract 0).abs r.checkpoint.metadata).staged := by
    rw [hst]; intro k _; rfl
  have hw0 : wmOf ((storeContract 0).abs r.checkpoint.metadata).staged = none := by
    rw [hst]; rfl
  have hr0 : 0 < ((storeContract 0).abs r.checkpoint.metadata).headroom := by omega
  have hhome' : r.partition.name ≠
      ((storeContract 0).abs r.checkpoint.metadata).home.partition := by
    rw [hhome, hpn]; exact (R3Open.partNames_holds cfg.partition).1
  have hc : CrashSafe (CopiesLe ((storeContract 0).abs r.checkpoint.metadata).home.partition 29)
      w := fun d hd i hi => by
    obtain ⟨-, -, h1, h2, -⟩ := hs d hd
    rw [hhome]
    rcases (show i = 0 ∨ i = 1 by omega) with rfl | rfl
    · exact h1
    · exact h2
  have hQ := persist_ok_facts r.checkpoint r.cfg.items_per_blob.val hl hr0 hk hw hhome' ht hc hid
    hready.idle
  have hP := persist_empty_always cfg r.checkpoint r.cfg.items_per_blob.val hl hhome hroom hst ht hs
  have hP' : (Checkpoint.persist.closure_0 r.checkpoint r.cfg.items_per_blob.val 0 0).Always
      (SafeAt (InE cfg T)) w :=
    hP.mono fun v hv => ⟨hv.1, fun d hd =>
      ⟨(hv.2 d hd).1, (hv.2 d hd).2.1, (hv.2 d hd).2.2.imp_right (hT _)⟩⟩
  have hR := repair_empty_always hA r hb hp hd hwm hipb hv hw0 hP'
  have hRok := repair_ok_empty hA r hb hp hd hwm hipb hv hw0 hQ
  unfold Recovery.publish.closure_0
  dsimp only
  simp only [M.onDrops_pure_bind, M.always_onDrops, R3Pub.repair_to_call, pure_bind,
    always_withDrops_bind, Future.await]
  refine M.always_bind.mpr ⟨hR, fun res w₃ h3 => ?_⟩
  have hs3 := hR.result_ok h3
  cases res with
  | Err e =>
    simp only [FixedRecovery.branch_err, FixedRecovery.from_residual_err, pure_bind]
    refine (?_ : R3Always.Calm _) _ _ hs3
    calm_exit
  | Ok r' =>
  obtain ⟨hcfg, hpart, hbdd, hpend, hbnds, ⟨hl₃, hq₃, hst₃, -, hfind₃, hid₃, hC₃, -⟩⟩ :=
    hRok _ _ h3 r' rfl
  have hipb' : RInt.toInt r'.cfg.items_per_blob.val ≠ 0 := by rw [hcfg]; exact hipb
  have hready₃ : Ready w₃ := by
    have hidle₃ := liveIdle_of_quiet hl₃ hq₃
    exact ⟨hidle₃.idle, hidle₃.fresh, hC₃.1.disk⟩
  simp only [core.ops.try_trait.Try.branch, pure_bind, core.num.nonzero.NonZero.get, hbnds,
    position_to_blob_eq _ _ hipb', blobOf_zero, hpend, R3Pub.recover_call,
    always_withDrops_bind]
  have hcut : SafeAt (InE cfg T) (w₃.cutAt (.open r'.partition.name key0 0 0)) := by
    rw [hpart, hpn]; exact inE_cut_open hready₃ hs3.2
  have hW := recover_empty_always r'.partition hready₃ (by rw [hpart]; exact hvb)
    (by rw [hpart, hfind₃]; exact hfree) (by rw [hpart]; exact hcap) hs3 hcut
  refine M.always_bind.mpr ⟨hW, fun res w₄ h4 => ?_⟩
  have hs4 := hW.result_ok h4
  cases res with
  | Err e =>
    simp only [FixedRecovery.from_residual_err, pure_bind]
    refine (?_ : R3Always.Calm _) _ _ hs4
    calm_exit
  | Ok blobs =>
  have hnb : ¬ r'.bounded = true := by rw [hbdd, hub]; decide
  have hcfgd : core.mem.drop_glue r'.cfg = pure () :=
    PagedInv.PathEnv.drop_cache r'.cfg.page_cache
  have hwm₃ : wmOf ((storeContract 0).abs r'.checkpoint.metadata).staged = some 0 := by
    rw [hst₃]
    simp [persisted, wmOf, u64Of_setKey_same]
  simp only [pure_bind]
  rw [ite_eq_right_of_eq_false _ _ (eq_false hnb)]
  rw [R3Pub.from_blobs_eq (n := 0) blobs r'.checkpoint _ _
    ((storeContract 0).valid_of_live _ _ hl₃) hwm₃]
  simp only [pure_bind, hcfgd]
  exact M.always_pure.mpr hs4

end repair

/-! ## `Checkpoint::open` of the first init -/

section cpopen

open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata.storage (Metadata)
open Commonware.Proofs.FixedJournal.R3Reboot (rebootCells)
open Commonware.Proofs.Journal.HealthyInit (crash_empty_self)

/-- `Checkpoint::open` in a new run on an empty storage passes through no world outside the
first init: `Metadata::init` opens the two copies of `{p}-metadata`, which are empty, so it
resets none and writes nothing (`InitSteps.safeAt`), and it leaves every other partition alone
(`init_frame`). -/
theorem checkpoint_open_empty_always
    (cfg : JCfg) (ctx : Storage) (tape : Nat → Nat) (cs : R3Reboot.CallerMem) :
    (Checkpoint.«open».closure_0 ctx cfg.partition).Always
      (SafeAt fun d => NamesE cfg d ∧ bytesAt d ⟨cfg.partition ++ "-blobs", key0⟩ = #[] ∧
        MetaE (copiesView (homeOf cfg.partition).partition d))
      (rebootCells Disk.empty tape cs) := by
  have hwf : Disk.empty.WellFormed := Disk.WellFormed.empty
  have ho : (storeContract 2).Openable (homeOf cfg.partition) (rebootCells Disk.empty tape cs) :=
    R3Reboot.reboot_openable (crash_empty_self tape) (storeD_nil hwf rfl _) tape cs
  have hfiles : ∀ d, crashStates (rebootCells Disk.empty tape cs) d → d.files = [] :=
    fun d hd => Interface.Metadata.Real.files_of_reboot_empty (τ := tape)
      ((crashStates_congr rfl rfl d).mp hd)
  have hnil : ∀ d, crashStates (rebootCells Disk.empty tape cs) d → ∀ k, bytesAt d k = #[] :=
    fun d hd k => by simp [bytesAt, Disk.find, Disk.lookup, hfiles d hd]
  have hne := R3Open.partNames_holds cfg.partition
  have ht0 : Tame (rebootCells Disk.empty tape cs) :=
    R3Always.tame_of_rest (R3Main.rest_reboot (home := homeOf cfg.partition) hwf tape cs)
  -- The bytes of blob 0 and the copies: `init` writes nothing on empty copies.
  have hB : (Metadata.init.closure_0 (K := U64) (V := V64) ctx (homeOf cfg.partition)).Always
      (SafeAt fun d => bytesAt d ⟨cfg.partition ++ "-blobs", key0⟩ = #[] ∧
        MetaE (copiesView (homeOf cfg.partition).partition d))
      (rebootCells Disk.empty tape cs) := by
    refine (init_v ctx (homeOf cfg.partition) _ ho.1 (InitSteps.safeAt ?_ ?_)
      ⟨ht0, fun d hd => ?_⟩).always
    · intro w' _ hO d' hd'
      obtain ⟨d₀, hd₀, he⟩ := hO d' hd'
      have hz := hnil d₀ hd₀
      have hcv : copiesView (homeOf cfg.partition).partition d' = (#[], #[]) :=
        Prod.ext ((congrFun he _).trans (hz _)) ((congrFun he _).trans (hz _))
      exact ⟨(congrFun he _).trans (hz _), by rw [hcv]; exact metaE_empty⟩
    · intro i j b bj bytes bytesj w' hr hO hi _ _ _ _ himg
      exfalso
      obtain ⟨d2, hc⟩ := crashed_exists w'.disk
      have h1 := hi.crashed hc
      obtain ⟨d₀, hd₀, he⟩ := hO d2 ((crashStates_idle hr.idle _).mpr hc)
      have hz : bytes = #[] := by
        rw [← h1, congrFun he]
        exact hnil d₀ hd₀ _
      rw [hz] at himg
      simp [image] at himg
    · have hcv : copiesView (homeOf cfg.partition).partition d = (#[], #[]) :=
        Prod.ext (hnil d hd _) (hnil d hd _)
      exact ⟨hnil d hd _, by rw [hcv]; exact metaE_empty⟩
  -- The names: every other partition is framed by the disk before, which holds no object.
  have h0 := InitFramed.start (part := (homeOf cfg.partition).partition) ho.1
  have hF := (init_frame ctx (homeOf cfg.partition) _ ho.1).always
  have hN0 : ∀ q, CrashSafe (fun d => d.names q = []) (rebootCells Disk.empty tape cs) :=
    fun q d hd => by simp [Disk.names, hfiles d hd]
  have hA' : ((storeContract 2).initF ctx (homeOf cfg.partition)).Always
      (SafeAt fun d => NamesE cfg d ∧ bytesAt d ⟨cfg.partition ++ "-blobs", key0⟩ = #[] ∧
        MetaE (copiesView (homeOf cfg.partition).partition d))
      (rebootCells Disk.empty tape cs) :=
    (hB.and hF).mono fun v hv => ⟨hv.1.1, fun d hd =>
      ⟨⟨Framed.crashSafe (h0.1 _ hne.2) (hv.2.1 _ hne.2) (names_nil_local _) (hN0 _) d hd,
        fun x hx => by
          have hn := Framed.crashSafe (h0.1 _ hne.1) (hv.2.1 _ hne.1) (names_nil_local _)
            (hN0 _) d hd
          have hn' : d.names (cfg.partition ++ "-blobs") = [] := hn
          rw [hn'] at hx
          cases hx⟩,
        hv.1.2 d hd⟩⟩
  unfold Checkpoint.«open».closure_0
  simp only [M.onDrops_pure_bind, M.always_onDrops, Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new, Commonware.Std.Fmt.format_metadata, core.hint.must_use,
    minit_eq (storeContract 2), pure_bind, Future.await]
  refine M.always_bind.mpr ⟨hA', fun r w' hr => ?_⟩
  cases r with
  | Ok m => exact M.always_pure.mpr (hA'.result_ok hr)
  | Err e => exact M.always_pure.mpr (hA'.result_ok hr)

end cpopen

/-! ## `Recovery::open` of the first init -/

section recovery

open Commonware.Proofs.Journal Commonware.Proofs.Journal.OkInit Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal.RealOps Commonware.Proofs.FixedJournal.R3Open
open Commonware.Proofs.Journal.HealthyInit
open Commonware.Std.Collections Commonware.Std.CollectionsLaws Commonware.Std.BTreeMapModel
open Commonware.Std.IterLaws (rev_eq take_eq wp_collect_vec pureNext_copied pureNext_take
  pureNext_rev PureNext)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

/-- `collect` over an iterator whose `next` is pure issues no request. -/
theorem noIssue_collect {I : Type} [core.iter.traits.iterator.Iterator I]
    {items : I → List (core.iter.traits.iterator.Iterator.Item I)} (h : PureNext items) (it : I) :
    (core.iter.traits.iterator.Iterator.collect (Self := I)
      (B := alloc.vec.Vec (core.iter.traits.iterator.Iterator.Item I) alloc.alloc.Global)
      it).NoIssue := by
  unfold core.iter.traits.iterator.Iterator.collect
  refine M.NoIssue.bind ?_ fun _ => M.noIssue_pure _
  unfold Commonware.Std.Iter.drain
  refine M.noIssue_rustLoop (fun s => ?_) _
  obtain ⟨it', hn, -⟩ := h s.2
  simp only [Commonware.Std.Iter.drainStep, hn, pure_bind]
  rcases (items s.2).head? with _ | a <;> exact M.noIssue_pure _

/-- `Partition::scan_names` of a partition that does not exist passes through the worlds of its
scan only. -/
theorem scan_names_missing_always {w : World} (hi : w.pending = []) (hf : w.Fresh) (ctx : Storage)
    {p : String} (hv : validPartition p = true) (hm : w.disk.hasPartition p = false)
    {I : Disk → Prop} (hs : SafeAt I w) :
    (Partition.scan_names.closure_0 ctx p).Always (SafeAt I) w := by
  have hsc := scanFut_missing_wp hi hf ctx hv hm
  have hA := always_scanFut ctx p hs
  unfold Partition.scan_names.closure_0
  simp only [M.onDrops_pure_bind, M.always_onDrops, pure_bind]
  simp only [← bind_assoc]
  rw [show (commonware_runtime.Storage.scan ctx p >>= Future.await) = scanFut ctx p by
    simp [storage_scan]]
  refine M.always_bind.mpr ⟨hA, fun r w1 hr => ?_⟩
  have hs1 := hA.result_ok hr
  obtain ⟨hr' | ⟨c, hr'⟩, -⟩ := wp_ok_of_result hsc hr <;> subst hr'
  · simp [resOf, ofModel, alloc.vec.Vec_Global.new]
    exact M.always_pure.mpr hs1
  · simp only [resOf, ofModel]
    split
    · simp only [alloc.vec.Vec_Global.new]
      exact M.always_pure.mpr hs1
    · exact M.always_pure.mpr hs1

/-- `Partition::select` when neither `p` nor `{p}-blobs` exists passes through the worlds of
its two scans only. -/
theorem select_missing_always {w : World} (hi : w.pending = []) (hf : w.Fresh) (ctx : Storage)
    {p : String} (hv : validPartition p = true) (hv' : validPartition (p ++ "-blobs") = true)
    (hm : w.disk.hasPartition p = false) (hm' : w.disk.hasPartition (p ++ "-blobs") = false)
    {I : Disk → Prop} (hs : SafeAt I w) :
    (Partition.select.closure_0 ctx p).Always (SafeAt I) w := by
  unfold Partition.select.closure_0
  simp only [M.onDrops_pure_bind, M.always_onDrops, Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new, Commonware.Std.Fmt.format_blobs, core.hint.must_use, pure_bind,
    Partition.scan_names, Future.await]
  have hA := scan_names_missing_always hi hf ctx hv hm hs
  refine M.always_bind.mpr ⟨hA, fun r w1 hr => ?_⟩
  have hs1 := hA.result_ok hr
  have hr' := scan_names_ok_missing hi hf ctx hv hm r w1 hr
  cases r with
  | Err e => always_err hs1
  | Ok x =>
    obtain ⟨rfl, rfl⟩ := hr' x rfl
    simp only [FixedRecovery.branch_ok, pure_bind, core.ops.deref.Deref.deref]
    have hi1 : (w.after (.scan p)).pending = [] := by rw [World.after_pending]; exact hi
    have hf1 : (w.after (.scan p)).Fresh := hf.after _
    have hm1 : (w.after (.scan p)).disk.hasPartition (p ++ "-blobs") = false := by
      rw [after_scan_disk]; exact hm'
    have hB := scan_names_missing_always hi1 hf1 ctx hv' hm1 hs1
    refine M.always_bind.mpr ⟨hB, fun r w2 hr2 => ?_⟩
    have hs2 := hB.result_ok hr2
    have hr2' := scan_names_ok_missing hi1 hf1 ctx hv' hm1 r w2 hr2
    cases r with
    | Err e => always_err hs2
    | Ok y =>
      obtain ⟨rfl, rfl⟩ := hr2' y rfl
      simp only [FixedRecovery.branch_ok, pure_bind, alloc.vec.Vec.is_empty,
        Array.size_empty, beq_self_eq_true, ↓reduceIte]
      exact M.always_pure.mpr hs2

/-- `Partition::indices` of no name passes through its start only. -/
theorem indices_nil_always {w : World} {I : Disk → Prop} (hs : SafeAt I w) :
    (Partition.indices (E := Storage) #[]).Always (SafeAt I) w := by
  obtain ⟨n, hn, hnv⟩ := Commonware.Std.CollectionsLaws.vec_len_eq (A := alloc.alloc.Global)
    (#[] : Recover.Names) (by decide)
  have hcap : alloc.vec.Vec_Global.with_capacity (T := U64) n = pure #[] :=
    alloc.vec.Vec_Global.with_capacity_u64 n (by rw [hnv]; decide)
  unfold Partition.indices
  simp only [hn, pure_bind, hcap, Commonware.Std.CollectionsLaws.vec_into_iter]
  refine always_rustLoop_once ?_
  have hderef : ∀ v : Recover.Idx, core.ops.deref.DerefMut.deref_mut v =
      pure (v, fun a => (pure a : M Recover.Idx)) := fun v => alloc.vec.Vec.deref_mut_eq v
  simp only [core.iter.traits.iterator.Iterator.next, List.head?, pure_bind, hderef,
    core.slice.Slice.sort_unstable_eq]
  exact M.always_pure.mpr hs

/-- `recover_bounds` of no pending blob issues no request. -/
theorem recover_bounds_empty_always {A : Type} [commonware_codec.codec.FixedSize A]
    (n : U64) (hipb : RInt.toInt n ≠ 0) {w : World} {I : Disk → Prop} (hs : SafeAt I w) :
    (Inner.recover_bounds (E := Storage) (A := A) ⟨[]⟩ n 0 none).Always (SafeAt I) w := by
  unfold Inner.recover_bounds Inner.recover_by_walking_lengths
  simp [keys_eq, keyList, core.iter.traits.iterator.Iterator.next, List.head?, option_copied_eq,
    core.iter.traits.double_ended.DoubleEndedIterator.next_back, FixedRecovery.branch_ok,
    position_to_blob_eq _ _ hipb, blobOf_zero, first_in_blob_eq, firstIn_zero]
  exact hs

/-- A loop and the step after it pass through the worlds of the first iteration and the rest. -/
theorem always_rustLoop_once_bind {S R β : Type} {body : S → M (S ⊕ R)} {init : S}
    {g : R → M β} {V : World → Prop} {w : World}
    (h : ((do
      match ← body init with
      | .inl s => rustLoop body s
      | .inr r => pure r : M R) >>= g).Always V w) : (rustLoop body init >>= g).Always V w := by
  rw [M.always_bind] at h ⊢
  exact ⟨always_rustLoop_once h.1, fun a w1 hr =>
    h.2 a w1 ((rustLoop_unfold body init w).symm.trans hr)⟩

/-- `Recovery::open` without a size bound in a world where neither the legacy partition nor
`{p}-blobs` exists, with a checkpoint that stages nothing, passes through the worlds of its two
scans only: it opens no blob and commits no copy.

Premises: those of `recovery_open_ok_empty`, and `SafeAt I` at the start.
-/
theorem recovery_open_empty_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {A : Type} [commonware_codec.codec.FixedSize A]
    (n : Nat) (ctx : Storage) (cfg : commonware_storage.journal.contiguous.fixed.Config)
    (cp : Checkpoint Storage) {w : World} (hv : (storeContract n).Valid cp.metadata)
    (hc : clearOf ((storeContract n).abs cp.metadata).staged = none)
    (hh : hintOf ((storeContract n).abs cp.metadata).staged = none)
    (hw : wmOf ((storeContract n).abs cp.metadata).staged = none)
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hi : w.pending = []) (hf : w.Fresh)
    (hvp : validPartition cfg.partition = true)
    (hvb : validPartition (cfg.partition ++ "-blobs") = true)
    (hm : w.disk.hasPartition cfg.partition = false)
    (hm' : w.disk.hasPartition (cfg.partition ++ "-blobs") = false)
    {I : Disk → Prop} (hs : SafeAt I w) :
    (Recovery.«open».closure_0 (A := A) ctx cfg cp none).Always (SafeAt I) w := by
  have hu : ∀ (o : Option U64) (d : U64), core.option.Option.unwrap_or o d = pure (o.getD d) :=
    fun o d => core.option.Option.unwrap_or_eq o d
  have hfirst : ∀ a : Array U64, core.slice.Slice.first a = pure a[0]? :=
    fun a => core.slice.Slice.first_eq a
  have hipb : RInt.toInt cfg.items_per_blob.val ≠ 0 := by
    intro h0
    apply cfg.items_per_blob.ne
    apply u64_ext
    rw [h0]
    rfl
  unfold Recovery.«open».closure_0
  extract_lets bb535 bb531 c3 ttrue c4 c5 ms t8 t11 t136 tfalse t137 bb526 jp3 t169 t177 t182
    t181 bb518 t207 t208 bb511 jp8 phantom smsg smsg2 l21 l20 l19 l18 l17 l16 l15 l14 l13 l12
    l11 l10 l9 l8 l7 tmpl tmpl2 bb326 bb281 bb256 zero bb187 jp43
  simp only [hu, t8, ms, clear_target_eq (storeContract n) _ hv, t11, c5, hc, pure_bind]
  simp only [M.onDrops_pure_bind, M.always_onDrops, always_withDrops_bind,
    core.num.nonzero.NonZero.get, t169,
    c4, t181, t182, t177, c3, core.ops.deref.Deref.deref, Partition.select, pure_bind,
    Future.await]
  have hS := select_missing_always hi hf ctx hvp hvb hm hm' hs
  refine M.always_bind.mpr ⟨hS, fun r w1 hr => ?_⟩
  have hs1 := hS.result_ok hr
  have hr' := select_ok_missing hi hf ctx hvp hvb hm hm' r w1 hr
  cases r with
  | Err e =>
    simp only [jp43, bb531, bb535, FixedRecovery.branch_err, FixedRecovery.from_residual_err,
      pure_bind]
    refine (?_ : R3Always.Calm _) _ _ hs1
    calm_exit
  | Ok sel =>
  obtain ⟨rfl, rfl⟩ := hr' sel rfl
  obtain ⟨ctx', hctx'⟩ : ∃ ctx', commonware_runtime.Supervisor.child ctx "blobs" = pure ctx' :=
    ⟨ctx, R3Pub.child_blobs ctx⟩
  have hcache' : core.clone.Clone.clone cfg.page_cache = pure cfg.page_cache := rfl
  simp only [FixedRecovery.branch_ok, pure_bind, hctx', t207, c4, hcache',
    Partition.new, t208]
  refine M.always_bind.mpr ⟨indices_nil_always hs1, fun r w2 hr2 => ?_⟩
  obtain ⟨rfl, rfl⟩ := indices_nil_ok r w2 hr2
  simp only [FixedRecovery.branch_ok, pure_bind,
    boundary_hint_eq (storeContract n) _ hv, hh, hfirst, option_copied_eq]
  have hrpb : Inner.recover_pruning_boundary (E := Storage) (A := A) none #[][0]?
      cfg.items_per_blob.val = pure (.Ok 0) := by
    unfold Inner.recover_pruning_boundary
    simp
  simp only [hrpb, pure_bind, FixedRecovery.branch_ok]
  have hnlt : ¬ ((none : Option U64).getD 18446744073709551615).lt 0 = true := by decide
  simp only [hnlt, Bool.false_eq_true, ↓reduceIte, Commonware.Std.CollectionsLaws.new_eq,
    alloc.vec.Vec_Global.new, vec_into_iter, pure_bind]
  refine always_rustLoop_once ?_
  simp only [core.iter.traits.iterator.Iterator.next, List.head?, pure_bind,
    watermark_eq (storeContract n) _ hv, hw, ord_min_eq,
    position_to_blob_eq _ _ hipb, keys_eq, rev_eq, take_eq,
    Commonware.Std.IterLaws.copied_eq, bind_assoc]
  refine M.always_bind.mpr ⟨(noIssue_collect
    (pureNext_copied (pureNext_take (pureNext_rev pureNextBack_keys))) _).always hs1,
    fun r w2' hr2' => ?_⟩
  have hc2 := wp_ok_of_result (wp_collect_vec
    (pureNext_copied (pureNext_take (pureNext_rev pureNextBack_keys))) _
    (Q := { ok := fun r w' => r = _ ∧ w' = _ }) ⟨rfl, rfl⟩) hr2'
  obtain ⟨rfl, rfl⟩ := hc2
  simp only [keyList, List.map_nil, List.reverse_nil, List.take_nil]
  refine always_rustLoop_once_bind ?_
  simp only [pure_bind, watermark_eq (storeContract n) _ hv, hw]
  have hsz0 : SizedIn (E := Storage) ⟨[]⟩ (fun _ => 0) :=
    fun b wr hl => by simp [Commonware.Std.BTreeMapModel.lookup] at hl
  simp only [core.option.Option.map, pure_bind, bind_assoc]
  have hB := recover_bounds_empty_always (A := A) cfg.items_per_blob.val hipb hs1
  refine M.always_bind.mpr ⟨hB, fun rb w3 hr3 => ?_⟩
  have hs3 := hB.result_ok hr3
  obtain ⟨-, hb⟩ := wp_ok_of_result (recover_bounds_spec_on hA { entries := [] } hsz0
    cfg.items_per_blob.val 0 hipb none _) hr3
  simp [BoundsSpec, WalkSpec, oldestOf, newestOf] at hb
  obtain ⟨rw, hrw, hbo⟩ := hb
  simp [Commonware.Std.BTreeMapModel.first, Commonware.Std.BTreeMapModel.last] at hrw
  subst hrw
  simp only [BoundsOf, Bool.false_eq_true, ↓reduceIte] at hbo
  obtain ⟨wm, rfl, -⟩ := hbo
  simp only [FixedRecovery.branch_ok, pure_bind, core.option.Option.is_some, Option.isSome_none,
    bb535, jp8]
  exact M.always_pure.mpr hs3

end recovery

/-! ## `Journal::init` on an empty storage, in every world it passes through -/

section init

open Commonware.Proofs.Journal Commonware.Proofs.Journal.OkInit Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal.RealOps Commonware.Proofs.FixedJournal.R3Open
open Commonware.Proofs.Journal.HealthyInit
open Commonware.Proofs.FixedJournal.R3Reboot (rebootCells)
open Commonware.Proofs.FixedJournal.R3Pub (TornView)
open commonware_storage.journal.contiguous.fixed (Inner Recovery Journal)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

variable {A : Type} [commonware_codec.codec.FixedSize A]

/--
`Inner::init` in a new run on an empty storage passes through no world outside the first init:
every crash state of every world it passes through has no blob in `{p}`, blob 0 of no byte at
most in `{p}-blobs`, and copies of the checkpoint store of `MetaE`, or a torn image that
verifies of the commit of `repair_to` of this run (`InitTorn`).

Premises: those of `inner_init_ok_empty`.
-/
theorem inner_init_empty_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (ctx : Storage) (cfg : JCfg) (tape : Nat → Nat) (cs : R3Reboot.CallerMem)
    (hv : validPartition cfg.partition = true)
    (hcap : PagedTip.nextMul (PagedTip.un cfg.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat < 2 ^ 64) {x : U64}
    (hid : (rebootCells Disk.empty tape cs).WeakCounter
      (PagedOpen.OpenEnv.counter cfg.page_cache).id x) :
    (Inner.init.closure_0 (A := A) ctx cfg).Always
      (SafeAt (InE cfg (InitTorn (A := A) 4 (homeOf cfg.partition) ctx cfg
        (rebootCells Disk.empty tape cs)))) (rebootCells Disk.empty tape cs) := by
  obtain ⟨ctx', hc⟩ : ∃ ctx', commonware_runtime.Supervisor.child ctx "meta" = pure ctx' :=
    ⟨ctx, R3Pub.child_meta ctx⟩
  have hipb : RInt.toInt cfg.items_per_blob.val ≠ 0 := by
    intro h0
    apply cfg.items_per_blob.ne
    apply u64_ext
    rw [h0]
    rfl
  have hne := R3Open.partNames_holds cfg.partition
  have hwf : Disk.empty.WellFormed := Disk.WellFormed.empty
  have ho8 : (storeContract 8).Openable (homeOf cfg.partition) (rebootCells Disk.empty tape cs) :=
    R3Reboot.reboot_openable (crash_empty_self tape) (storeD_nil_room hwf rfl _ (by decide)) tape cs
  have hall := R3Pub.checkpoint_open_all (n := 8) (lo := 0) (G := geomOf (A := A) cfg) hne.1 ctx' _
    ho8 (R3Main.rest_reboot hwf tape cs)
  have hok1 := checkpoint_open_ok_facts (G := geomOf (A := A) cfg) ctx' cfg.partition tape cs hne.1
  have hS1 := checkpoint_open_empty_always cfg ctx' tape cs
  unfold Inner.init.closure_0
  dsimp only
  simp only [M.onDrops_pure_bind, M.always_onDrops, always_withDrops_bind, hc,
    core.ops.deref.Deref.deref, pure_bind, open_call, Future.await]
  refine M.always_bind.mpr ⟨hS1.mono fun v hv => ⟨hv.1, fun d hd =>
    ⟨(hv.2 d hd).1, (hv.2 d hd).2.1, .inl (hv.2 d hd).2.2⟩⟩, fun res w₁ h1 => ?_⟩
  have hs1 := hS1.result_ok h1
  cases res with
  | Err e =>
    simp only [FixedRecovery.branch_err, FixedRecovery.from_residual_err, pure_bind]
    refine (?_ : R3Always.Calm _) _ _ ⟨hs1.1, fun d hd =>
      ⟨(hs1.2 d hd).1, (hs1.2 d hd).2.1, .inl (hs1.2 d hd).2.2⟩⟩
    calm_exit
  | Ok cp =>
  obtain ⟨hl₁, hq₁, hst₁, hhome₁, -, hpart₁, hweak₁, hviews₁, hready₁, -, -, -⟩ :=
    hok1 _ _ h1 cp rfl
  obtain ⟨⟨⟨⟨hopened, hrm⟩, -⟩, -⟩, -⟩ := wp_ok_of_result hall h1
  obtain ⟨hlive8, hhome8, hidle8, hset8, -⟩ := hopened
  have hroom8 : 8 ≤ ((storeContract 0).abs cp.metadata).headroom := hrm cp rfl
  have hcp4 : R3Pub.CpOpened 4 (homeOf cfg.partition) cp w₁ :=
    ⟨hlive8, hhome8, hidle8, hset8, Nat.le_trans (by decide : 2 ≤ 8) hroom8⟩
  simp only [core.ops.try_trait.Try.branch, pure_bind, R3Pub.recovery_open_call,
    always_withDrops_bind]
  have hv₁ : (storeContract 0).Valid cp.metadata := (storeContract 0).valid_of_live _ _ hl₁
  have hS2 := recovery_open_empty_always (A := A) 0 ctx cfg cp hv₁ (by rw [hst₁]; rfl)
    (by rw [hst₁]; rfl) (by rw [hst₁]; rfl) hA hready₁.idle hready₁.fresh hv
    (validPartition_blobs hv)
    (hpart₁ cfg.partition hne.2 key0).2 (hpart₁ (cfg.partition ++ "-blobs") hne.1 key0).2
    (I := InE cfg (InitTorn (A := A) 4 (homeOf cfg.partition) ctx cfg
      (rebootCells Disk.empty tape cs)))
    ⟨hs1.1, fun d hd => ⟨(hs1.2 d hd).1, (hs1.2 d hd).2.1, .inl (hs1.2 d hd).2.2⟩⟩
  refine M.always_bind.mpr ⟨hS2, fun res w₂ h2 => ?_⟩
  have hs2 := hS2.result_ok h2
  cases res with
  | Err e =>
    simp only [FixedRecovery.from_residual_err, pure_bind]
    refine (?_ : R3Always.Calm _) _ _ hs2
    calm_exit
  | Ok r =>
  obtain ⟨hcfg, hcp, hpend, hdisc, hbnds, hwm, hbdd, hpn, hpc, hpw, rfl⟩ :=
    recovery_open_ok_empty 0 ctx cfg cp hv₁ (by rw [hst₁]; rfl) (by rw [hst₁]; rfl)
      (by rw [hst₁]; rfl) hA hready₁.idle hready₁.fresh hv (validPartition_blobs hv)
      (hpart₁ cfg.partition hne.2 key0).2 (hpart₁ (cfg.partition ++ "-blobs") hne.1 key0).2
      _ _ h2 r rfl
  simp only [pure_bind, R3Pub.publish_call, always_withDrops_bind]
  -- The world after the two scans of `Recovery::open`: the crash states of the first.
  have hd₂ : ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))).disk =
      w₁.disk := by rw [after_scan_disk, after_scan_disk]
  have hidle₁ := liveIdle_of_quiet hl₁ hq₁
  have hidle₂ : LiveIdle cp.metadata
      ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) :=
    hidle₁.congr hd₂ hidle₁.idle ((hidle₁.fresh.after _).after _) rfl
  have hl₂ : (storeContract 0).Live cp.metadata
      ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) :=
    (storeContract_live_iff 0 _ _).mpr
      ⟨.inl hidle₂, by rw [hd₂]; exact ((storeContract_live_iff 0 _ _).mp hl₁).2⟩
  have hready₂ : Ready
      ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) :=
    (hready₁.after _).after _
  have hs₂ : CrashSafe (fun d => NamesE cfg d ∧
      bytesAt d ⟨cfg.partition ++ "-blobs", key0⟩ = #[] ∧
      MetaE (copiesView (homeOf cfg.partition).partition d))
      ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) :=
    Glue.CrashSafe.after (Glue.CrashSafe.after hs1.2 hready₁.idle (Glue.completion_scan_disk _ _))
      (by rw [World.after_pending]; exact hready₁.idle) (Glue.completion_scan_disk _ _)
  have hst4 : ((storeContract 4).abs cp.metadata).staged = noEntries := hst₁
  have hop4 : R3Pub.Opened 4 (fun _ _ _ => True) cp r
      ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) :=
    { ready := trivial
      per_blob := by rw [hcfg]; exact hipb
      unbounded := hbdd
      no_clear := by rw [hcp, hst4]; rfl
      above := fun y hy => by rw [hst4] at hy; cases hy
      cleared := fun t ht => by rw [hst4] at ht; cases ht
      same := fun _ => hcp
      live := by rw [hcp]; exact hl₂
      room := by rw [hcp]; exact Nat.le_succ _
      keys := fun h => by rw [hcp]; exact h }
  have hT : ∀ c, TornView (persistS (storeContract 0) r.checkpoint r.cfg.items_per_blob.val 0
      0).metadata ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) c →
      InitTorn (A := A) 4 (homeOf cfg.partition) ctx cfg (rebootCells Disk.empty tape cs) c := by
    intro c ht
    refine .inr (.inr ⟨ctx', cp, w₁, r, _, hc, h1, h2, hcp4, hop4, ?_⟩)
    have hw0 : repairWm r (18446744073709551615 : U64) = 0 := by
      unfold repairWm
      rw [hwm]
      exact umin_zero _
    show TornView (persistS (storeContract 4) r.checkpoint r.cfg.items_per_blob.val r.bounds.start
      (repairWm r (18446744073709551615 : U64))).metadata _ c
    rw [hw0, hbnds]
    exact ht
  have hP := publish_empty_always hA cfg r hbnds hpend hdisc hwm hbdd (by rw [hcfg]; exact hipb)
    (by rw [hcp]; exact hl₂) (by rw [hcp]; omega) (by rw [hcp]; exact hst₁)
    (by rw [hcp]; exact hhome₁) hpn (by rw [hpn]; exact validPartition_blobs hv)
    (by rw [hpn, hd₂]; exact (hpart₁ _ hne.1 _).1) (by rw [hpw, hpc]; exact hcap) (x := x)
    (by rw [hpc]; exact hid.congr hweak₁ hviews₁) hready₂ hT hs₂
  refine M.always_bind.mpr ⟨hP, fun res w₃ h3 => ?_⟩
  exact M.always_pure.mpr (hP.result_ok h3)

variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]

/-- `Journal::init` in a new run on an empty storage passes through no world outside the first
init (`inner_init_empty_always`): it awaits `Inner::init` and boxes the journal. -/
theorem init_empty_always [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (ctx : Storage) (cfg : JCfg) (tape : Nat → Nat) (cs : R3Reboot.CallerMem)
    (hv : validPartition cfg.partition = true)
    (hcap : PagedTip.nextMul (PagedTip.un cfg.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat < 2 ^ 64) {x : U64}
    (hid : (rebootCells Disk.empty tape cs).WeakCounter
      (PagedOpen.OpenEnv.counter cfg.page_cache).id x) :
    (call ((realOps (A := A)).init ctx cfg)).Always
      (SafeAt (InE cfg (InitTorn (A := A) 4 (homeOf cfg.partition) ctx cfg
        (rebootCells Disk.empty tape cs)))) (rebootCells Disk.empty tape cs) := by
  have hc : call ((realOps (A := A)).init ctx cfg) = Journal.init.closure_0 ctx cfg := by
    simp only [call, realOps, Journal.init, pure_bind]
  rw [hc, M.always_congr_erase (init_body ctx cfg)]
  have h := inner_init_empty_always (A := A) hA ctx cfg tape cs hv hcap hid
  exact M.always_bind.mpr ⟨h, fun r w' hr => M.always_pure.mpr (h.result_ok hr)⟩

/--
Every disk that a crash inside the first `Journal::init` on an empty storage leaves is in the
scope of a reopen with no item, but for a checksum coincidence: in every world the init passes
through, every crash state is `KeepsS` with `p = k = m = 0` (no item kept, none backed), or
its checkpoint copies are a torn image of a commit of this open whose checksum verifies
(`RealOpenTorn`).

Premises: a new run on the empty storage (`NextRunS`), items of nonzero size.
- Ok, Err, panic, crash, divergence: the clause holds in every world the run passes through,
  so at each outcome and at every prefix of a run that never returns.
- The exception: `RealOpenTorn`, a torn image of the commit of the watermark 0 that
  `repair_to` makes, whose last four bytes happen to be the CRC-32C of the bytes before them.
-/
theorem init_empty_scope [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hit : 0 < (FixedRecovery.chunk A).toNat)
    (ctx : Storage) (cfg : JCfg) (w : World) (hn : NextRunS (A := A) cfg .empty w)
    (v : Nat → A) :
    (call ((realOps (A := A)).init ctx cfg)).Always
      (SafeAt (OpenCrash (KeepsS (A := A)) cfg v 0 0 0 (RealOpenTorn (A := A) cfg w))) w := by
  obtain ⟨hn', -⟩ := hn
  have hK := (init_keepsS hA ctx (crash_empty_self (fun _ => 0)) (keepsS_empty cfg v) hn').2
  obtain ⟨⟨tape, cs, rfl⟩, ⟨x, hx⟩, hcfg⟩ := hn'
  have hE := init_empty_always (A := A) hA ctx cfg tape cs hcfg.1 hcfg.2.2 hx
  refine (hE.and hK).mono fun v' hv' => ⟨hv'.1.1, fun d hd => ?_⟩
  obtain ⟨hnm, hb, hm⟩ := hv'.1.2 d hd
  rcases (hv'.2 d hd).2 with hinv | htorn
  · rcases hm with hm | ht
    · exact .inl (keepsS_of_metaE hit hd (hv'.1.1.disk.crashStates hd) hnm hb hm hinv.1)
    · exact .inr ⟨ctx, ht⟩
  · exact .inr ⟨ctx, htorn⟩

end init

end Commonware.Proofs.Interface.Journal.Real
