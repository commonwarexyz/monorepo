import Commonware.Proofs.FixedJournalR3OpenWalk
import Commonware.Proofs.HealthyRules
import Commonware.Proofs.MetadataRealHealthy
import Commonware.Proofs.PagedWriterHealthy

/-!
# Healthy runs of the steps of `Journal::init` on an empty storage

The clause `init_empty` of the journal interface (`Spec`, `Interface/JournalSpec.lean`) says
that `Journal::init` on a storage with no blob returns Ok on a healthy run (`M.Healthy`,
`Runtime/Healthy.lean`). On such a storage every loop of the init path runs over an empty
collection, and the requests are the opens and scans below and the sync of the checkpoint
store. These steps return Ok on every healthy run:

```text
 lemma                     program                        on a healthy run
 select_wph_missing        Partition::select              Ok ({p}-blobs, no name): both
                                                          scans find no partition
 recovery_open_wph_empty   Recovery::open, no bound       Ok: no blob, bounds 0..0,
                                                          watermark 0
 partition_open_zero_wph   Partition::open(0)             Ok: a new blob, Writer::new at 0
 recover_empty_wph         Writable::recover, no pending  Ok: the tail is blob 0
```

Each request is awaited with nothing else in flight, so a healthy run reads the oracle answer 0
there: no injected failure and no death (`tape_zero_scan`, `Healthy.tape_zero_open` of
`Metadata`). A loop is crossed one iteration at a time (`wph_rustLoop_once`): over an empty
collection the first iteration exits.

The configuration the code accepts. A partition name that `validPartition` refuses makes the
scans return an error on a healthy run. A write buffer that does not fit `usize` once rounded up
to a multiple of the page size makes `Writer::new` panic (`adjusted_capacity`, writer.rs), so
every open of the tail blob panics. Both are premises here.
-/

namespace Commonware.Proofs.Journal.HealthyInit

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3Open
open Commonware.Std.Collections Commonware.Std.CollectionsLaws Commonware.Std.BTreeMapModel
open Commonware.Std.IterLaws (rev_eq take_eq wp_collect_vec pureNext_copied pureNext_take
  pureNext_rev)
open Commonware.Proofs.PagedOpen
open Commonware.Proofs.PagedTip (un uz un_uz nextMul)
open Commonware.Proofs.PagedRead (u64_add_eq u64_beq_eq u64_rem_eq u64_sub_eq)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

/-! ## Partition names -/

/-- A valid partition name followed by a valid suffix is valid: the partitions `{p}-blobs` and
`{p}-metadata` of the journal are valid when `p` is. -/
theorem validPartition_append {p s : String} (hp : validPartition p = true)
    (hs : validPartition s = true) : validPartition (p ++ s) = true := by
  unfold validPartition at hp hs ⊢
  rw [Bool.and_eq_true] at hp hs ⊢
  obtain ⟨hp1, hp2⟩ := hp
  obtain ⟨-, hs2⟩ := hs
  refine ⟨?_, ?_⟩
  · have h1 : p.isEmpty = false := by simpa using hp1
    have h2 : (p ++ s).isEmpty = false := by
      rw [String.isEmpty_eq_false_iff] at h1 ⊢
      exact fun h => h1 (String.append_eq_empty_iff.mp h).1
    rw [h2]
    rfl
  · rw [String.all_bool_eq] at hp2 hs2 ⊢
    rw [String.toList_append, List.all_append, hp2, hs2]
    rfl

/-- The blob partition of a valid prefix is valid. -/
theorem validPartition_blobs {p : String} (hp : validPartition p = true) :
    validPartition (p ++ "-blobs") = true :=
  validPartition_append hp (by simp [validPartition])

/-- The partition of the checkpoint store of a valid prefix is valid. -/
theorem validPartition_metadata {p : String} (hp : validPartition p = true) :
    validPartition (p ++ "-metadata") = true :=
  validPartition_append hp (by simp [validPartition])

/-- The blob partition `{p}-blobs` has the bytes of `p` and six more. -/
theorem size_blobs (p : String) : (p ++ "-blobs").utf8ByteSize = p.utf8ByteSize + 6 := by
  rw [String.utf8ByteSize_append]
  have h : "-blobs".utf8ByteSize = 6 := by decide
  rw [h]

/-- The partition `{p}-metadata` of the checkpoint store has the bytes of `p` and nine more. -/
theorem size_metadata (p : String) : (p ++ "-metadata").utf8ByteSize = p.utf8ByteSize + 9 := by
  rw [String.utf8ByteSize_append]
  have h : "-metadata".utf8ByteSize = 9 := by decide
  rw [h]

/-- The name of a blob of the journal, the 8 big-endian bytes of its index, in a partition of at
most 255 bytes: within the limits of `Storage`. -/
theorem namesFit_blob {p : String} (hp : p.utf8ByteSize ≤ 255) (i : Nat) :
    namesFit p (some (Commonware.Std.beBytes 8 i)) = true :=
  namesFit_some hp (by simp) (by simp)

/-! ## Requests -/

/-- On a healthy run a scan issued in an idle world is awaited with the oracle answer 0. -/
theorem tape_zero_scan {w : World} (hi : w.pending = []) (s : Storage) (p : String)
    (hH : (scanFut s p).Healthy w) : w.tape w.pos = 0 := by
  unfold scanFut at hH
  have h1 : (s.scan p).Healthy w := hH.left
  have h3 : (M.issue (.scan p) >>= fun t => awaitNames t).Healthy w := by
    unfold Storage.scan at h1
    simpa using h1
  have h4 := M.Healthy.right h3 (M.result_op_ok.mpr (World.exec_issue_idle hi _ rfl))
  unfold awaitNames awaitReply at h4
  exact (World.execOk_wait_single (w := { w with
      pending := [⟨w.next, .scan p, w.disk.mark (.scan p)⟩]
      next := w.next + 1
      trace := w.trace ++ [.issued w.next (.scan p)] }) rfl).mp
    (M.Healthy.op_bind h4.left)

/-- A scan, awaited, on a healthy run: the reply of the storage without injected failure. -/
theorem wph_scanFut {w : World} (hi : w.pending = []) (hf : w.Fresh) (s : Storage) (p : String)
    (Q : Post (RRes (Array (Array U8))))
    (hok : ∀ r, (w.disk.completeScan p none fun j => w.tape (w.pos + 1 + j)).1 = .names r →
      Q.ok (resOf List.toArray r) (w.after (.scan p))) :
    wph (scanFut s p) Q w := by
  intro hH
  have h0 := tape_zero_scan hi s p hH
  rw [wp_scanFut hi hf]
  simp only [h0, Nat.zero_ne_one, ↓reduceIte]
  intro r hr
  apply hok
  simpa [World.completion, Disk.complete, h0, World.fateOf] using hr

/-- A scan of a valid partition of at most 255 bytes that does not exist, on a healthy run:
`PartitionMissing`, in the world after the scan. -/
theorem wph_scanFut_missing {w : World} (hi : w.pending = []) (hf : w.Fresh) (s : Storage)
    {p : String} (hv : validPartition p = true) (hn : namesFit p none = true)
    (hm : w.disk.hasPartition p = false) :
    wph (scanFut s p)
      { ok := fun r w' => r = resOf List.toArray (.Err .partitionMissing) ∧
          w' = w.after (.scan p) } w :=
  wph_scanFut hi hf s p _ fun r hr => by
    simp [Disk.completeScan, hv, hn, hm] at hr
    exact ⟨by rw [hr], rfl⟩

/-- A scan leaves the disk as it was. -/
theorem after_scan_disk (w : World) (p : String) : (w.after (.scan p)).disk = w.disk := by
  simp only [World.after, World.completion, Disk.complete, Disk.completeScan]
  split <;> (try split) <;> (try split) <;> rfl

/-- An open of a free name in a valid partition, both within the limits of `Storage`, awaited,
on a healthy run: Ok with a new blob of no byte, in the world after the open. -/
theorem wph_openFut_free {w : World} (hi : w.pending = []) (hf : w.Fresh) (s : Storage)
    {p : String} {nm : Bytes} (hv : validPartition p = true) (hn : namesFit p (some nm) = true)
    (hfree : w.disk.find ⟨p, nm⟩ = none) :
    wph (openFut s p nm)
      { ok := fun r w' => r = .Ok (⟨w.disk.files.length⟩, 0) ∧
          w' = w.after (.open p nm 0 0) } w := by
  intro hH
  have h0 := Metadata.Real.Healthy.tape_zero_open hi s p nm hH
  rw [wp_openFut hi hf]
  simp only [h0, Nat.zero_ne_one, ↓reduceIte]
  intro r hr
  have hc : w.disk.complete (.open p nm 0 0) (w.disk.mark (.open p nm 0 0))
      (World.fateOf (w.tape w.pos)) [] (fun j => w.tape (w.pos + 1 + j)) =
      (.opened r, (w.completion (.open p nm 0 0)).2.1, (w.completion (.open p nm 0 0)).2.2) := by
    rw [← hr]; rfl
  rw [h0, show World.fateOf 0 = none from rfl,
    Metadata.Real.Healthy.complete_open_free hv hn hfree] at hc
  simp only [Prod.mk.injEq, Reply.opened.injEq] at hc
  obtain ⟨rfl, -, -⟩ := hc
  constructor <;> first | rfl | trivial | simp [resOf, openResult]

/-! ## `Partition::select` -/

/-- `Partition::scan_names` of a valid partition of at most 255 bytes that does not exist, on a
healthy run: Ok with no name, in the world after the scan. -/
theorem scan_names_wph_missing {w : World} (hi : w.pending = []) (hf : w.Fresh) (ctx : Storage)
    {p : String} (hv : validPartition p = true) (hn : namesFit p none = true)
    (hm : w.disk.hasPartition p = false) :
    wph (Partition.scan_names.closure_0 ctx p)
      { ok := fun r w' => r = .Ok #[] ∧ w' = w.after (.scan p) } w := by
  have hs := wph_scanFut_missing hi hf ctx hv hn hm
  unfold Partition.scan_names.closure_0
  simp only [M.onDrops_pure_bind, wph_onDrops, pure_bind]
  simp only [← bind_assoc]
  rw [show (commonware_runtime.Storage.scan ctx p >>= Future.await) = scanFut ctx p by
    simp [storage_scan]]
  refine wph_bind (wph_mono hs ?_ id (fun _ h => h) id)
  rintro r w' ⟨rfl, rfl⟩
  simp [Post.bindH, resOf, ofModel, alloc.vec.Vec_Global.new]
  exact wph_pure ⟨rfl, rfl⟩

/--
`Partition::select` (blobs.rs) on a healthy run, when neither the legacy partition `p` nor
`{p}-blobs` exists: Ok with `{p}-blobs` and no name, in the world after the two scans.

Premises: nothing in flight, a fresh world, both names valid, `{p}-blobs` of at most 255 bytes,
both partitions missing.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem select_wph_missing {w : World} (hi : w.pending = []) (hf : w.Fresh) (ctx : Storage)
    {p : String} (hv : validPartition p = true) (hv' : validPartition (p ++ "-blobs") = true)
    (hn : (p ++ "-blobs").utf8ByteSize ≤ 255)
    (hm : w.disk.hasPartition p = false) (hm' : w.disk.hasPartition (p ++ "-blobs") = false) :
    wph (Partition.select.closure_0 ctx p)
      { ok := fun r w' => r = .Ok (p ++ "-blobs", #[]) ∧
          w' = (w.after (.scan p)).after (.scan (p ++ "-blobs")) } w := by
  unfold Partition.select.closure_0
  simp only [M.onDrops_pure_bind, wph_onDrops, Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new, Commonware.Std.Fmt.format_blobs, core.hint.must_use, pure_bind,
    Partition.scan_names, Future.await]
  have hn1 : namesFit p none = true := namesFit_none (by rw [size_blobs] at hn; omega)
  refine wph_bind (wph_mono (scan_names_wph_missing hi hf ctx hv hn1 hm) ?_ id (fun _ h => h) id)
  rintro r w1 ⟨rfl, rfl⟩
  simp only [Post.bindH, FixedRecovery.branch_ok, pure_bind, core.ops.deref.Deref.deref]
  have hi1 : (w.after (.scan p)).pending = [] := by rw [World.after_pending]; exact hi
  have hf1 : (w.after (.scan p)).Fresh := hf.after _
  have hm1 : (w.after (.scan p)).disk.hasPartition (p ++ "-blobs") = false := by
    rw [after_scan_disk]; exact hm'
  refine wph_bind (wph_mono (scan_names_wph_missing hi1 hf1 ctx hv' (namesFit_none hn) hm1) ?_ id
    (fun _ h => h) id)
  rintro r w2 ⟨rfl, rfl⟩
  simp only [Post.bindH, FixedRecovery.branch_ok, pure_bind, alloc.vec.Vec.is_empty,
    Array.size_empty, beq_self_eq_true, ↓reduceIte]
  exact wph_pure ⟨rfl, rfl⟩

/-! ## Loops -/

/-- A loop on a healthy run: its first iteration, then the rest. -/
theorem wph_rustLoop_once {S R : Type} {body : S → M (S ⊕ R)} {init : S} {Q : Post R}
    {w : World}
    (h : wph (do
      match ← body init with
      | .inl s => rustLoop body s
      | .inr r => pure r : M R) Q w) : wph (rustLoop body init) Q w := fun hH => by
  rw [wp_rustLoop_unfold]
  exact h (Commonware.Proofs.Healthy.healthy_unfold hH)

/-! ## `Recovery::open` -/

/-- `Partition::indices` of no name: Ok with no index, in the same world. -/
theorem indices_nil_wph {w : World} :
    wph (Partition.indices (E := Storage) #[]) { ok := fun r w' => r = .Ok #[] ∧ w' = w } w := by
  obtain ⟨n, hn, hnv⟩ := Commonware.Std.CollectionsLaws.vec_len_eq (A := alloc.alloc.Global)
    (#[] : Recover.Names) (by decide)
  have hcap : alloc.vec.Vec_Global.with_capacity (T := U64) n = pure #[] :=
    alloc.vec.Vec_Global.with_capacity_u64 n (by rw [hnv]; decide)
  unfold Partition.indices
  simp only [hn, pure_bind, hcap, Commonware.Std.CollectionsLaws.vec_into_iter]
  refine wph_rustLoop_once ?_
  have hderef : ∀ v : Recover.Idx, core.ops.deref.DerefMut.deref_mut v =
      pure (v, fun a => (pure a : M Recover.Idx)) := fun v => alloc.vec.Vec.deref_mut_eq v
  simp only [core.iter.traits.iterator.Iterator.next, List.head?, pure_bind, hderef,
    core.slice.Slice.sort_unstable_eq]
  exact wph_pure ⟨by simp, rfl⟩

section recovery

variable {A : Type} [commonware_codec.codec.FixedSize A]

/--
`Recovery::open` (fixed.rs) without a size bound on a healthy run, when the checkpoint stages
nothing (no clear target, no boundary hint, no watermark) and neither the legacy partition nor
`{p}-blobs` exists: Ok with the configuration and the checkpoint it was given, no pending and no
discarded blob, bounds `0..0`, watermark 0, unbounded, and the partition `{p}-blobs` with the
page cache and write buffer of the configuration, in the world after the two scans.

Premises: a valid store, nothing staged, items of nonzero size, nothing in flight, a fresh
world, both partition names valid, `{p}-blobs` of at most 255 bytes, both partitions missing.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem recovery_open_wph_empty
    (n : Nat) (ctx : Storage)
    (cfg : commonware_storage.journal.contiguous.fixed.Config)
    (cp : Checkpoint Storage) {w : World} (hv : (storeContract n).Valid cp.metadata)
    (hc : clearOf ((storeContract n).abs cp.metadata).staged = none)
    (hh : hintOf ((storeContract n).abs cp.metadata).staged = none)
    (hw : wmOf ((storeContract n).abs cp.metadata).staged = none)
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hi : w.pending = []) (hf : w.Fresh)
    (hvp : validPartition cfg.partition = true)
    (hvb : validPartition (cfg.partition ++ "-blobs") = true)
    (hnb : (cfg.partition ++ "-blobs").utf8ByteSize ≤ 255)
    (hm : w.disk.hasPartition cfg.partition = false)
    (hm' : w.disk.hasPartition (cfg.partition ++ "-blobs") = false) :
    wph (Recovery.«open».closure_0 (A := A) ctx cfg cp none)
      { ok := fun r w' => ∃ x, r = .Ok x ∧ x.cfg = cfg ∧ x.checkpoint = cp ∧
          x.pending = ⟨[]⟩ ∧ x.discarded = #[] ∧ x.bounds = ⟨0, 0⟩ ∧ x.watermark = 0 ∧
          x.bounded = false ∧ x.partition.name = cfg.partition ++ "-blobs" ∧
          x.partition.page_cache = cfg.page_cache ∧ x.partition.write_buffer = cfg.write_buffer ∧
          w' = (w.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs")) } w := by
  have hu : ∀ (o : Option U64) (d : U64), core.option.Option.unwrap_or o d = pure (o.getD d) :=
    fun o d => core.option.Option.unwrap_or_eq o d
  have hfirst : ∀ a : Array U64, core.slice.Slice.first a = pure a[0]? :=
    fun a => core.slice.Slice.first_eq a
  unfold Recovery.«open».closure_0
  extract_lets bb535 bb531 c3 ttrue c4 c5 ms t8 t11 t136 tfalse t137 bb526 jp3 t169 t177 t182
    t181 bb518 t207 t208 bb511 jp8 phantom smsg smsg2 l21 l20 l19 l18 l17 l16 l15 l14 l13 l12
    l11 l10 l9 l8 l7 tmpl tmpl2 bb326 bb281 bb256 zero bb187 jp43
  simp only [hu, t8, ms, clear_target_eq (storeContract n) _ hv, t11, c5, hc, pure_bind]
  simp only [M.onDrops_pure_bind, wph_onDrops, Metadata.Real.Healthy.wph_withDrops_bind,
    core.num.nonzero.NonZero.get, t169,
    c4, t181, t182, t177, c3, core.ops.deref.Deref.deref, Partition.select, pure_bind,
    Future.await]
  refine wph_bind (wph_mono (select_wph_missing hi hf ctx hvp hvb hnb hm hm') ?_ id
    (fun _ h => h) id)
  rintro r w1 ⟨rfl, rfl⟩
  obtain ⟨ctx', hctx'⟩ : ∃ ctx', commonware_runtime.Supervisor.child ctx "blobs" = pure ctx' :=
    ⟨ctx, R3Pub.child_blobs ctx⟩
  have hcache' : core.clone.Clone.clone cfg.page_cache = pure cfg.page_cache := rfl
  simp only [Post.bindH, FixedRecovery.branch_ok, pure_bind, hctx', t207, c4, hcache',
    Partition.new, t208]
  refine wph_bind (wph_mono indices_nil_wph ?_ id (fun _ h => h) id)
  rintro r w2 ⟨rfl, hw2⟩
  simp only [Post.bindH, FixedRecovery.branch_ok, pure_bind,
    boundary_hint_eq (storeContract n) _ hv, hh, hfirst, option_copied_eq]
  have hrpb : Inner.recover_pruning_boundary (E := Storage) (A := A) none #[][0]?
      cfg.items_per_blob.val = pure (.Ok 0) := by
    unfold Inner.recover_pruning_boundary
    simp
  simp only [hrpb, pure_bind, FixedRecovery.branch_ok]
  have hnlt : ¬ ((none : Option U64).getD 18446744073709551615).lt 0 = true := by decide
  have hipb : RInt.toInt cfg.items_per_blob.val ≠ 0 := by
    intro h0
    apply cfg.items_per_blob.ne
    apply u64_ext
    rw [h0]
    rfl
  simp only [hnlt, Bool.false_eq_true, ↓reduceIte, Commonware.Std.CollectionsLaws.new_eq,
    alloc.vec.Vec_Global.new,
    vec_into_iter, pure_bind]
  refine wph_rustLoop_once ?_
  simp only [core.iter.traits.iterator.Iterator.next, List.head?, pure_bind,
    watermark_eq (storeContract n) _ hv, hw, ord_min_eq,
    position_to_blob_eq _ _ hipb, keys_eq, rev_eq, take_eq,
    Commonware.Std.IterLaws.copied_eq]
  refine wph_bind (wph_bind (wph_of_wp (wp_collect_vec
    (pureNext_copied (pureNext_take (pureNext_rev pureNextBack_keys))) _ ?_)))
  simp only [Post.bindH, keyList, List.map_nil, List.reverse_nil, List.take_nil]
  refine wph_bind (wph_rustLoop_once ?_)
  simp only [pure_bind, watermark_eq (storeContract n) _ hv, hw]
  have hsz0 : SizedIn (E := Storage) ⟨[]⟩ (fun _ => 0) :=
    fun b wr hl => by simp [Commonware.Std.BTreeMapModel.lookup] at hl
  simp only [core.option.Option.map, pure_bind]
  refine wph_bind (Commonware.Proofs.Healthy.wph_seq
    (recover_bounds_spec_on hA { entries := [] } hsz0 cfg.items_per_blob.val 0 hipb none w2) ?_ id
    (fun _ h => h) id)
  rintro rb w3 ⟨rfl, hb⟩
  simp [BoundsSpec, WalkSpec, oldestOf, newestOf] at hb
  obtain ⟨rw, hrw, hbo⟩ := hb
  simp [Commonware.Std.BTreeMapModel.first, Commonware.Std.BTreeMapModel.last] at hrw
  subst hrw
  simp only [BoundsOf, Bool.false_eq_true, ↓reduceIte] at hbo
  obtain ⟨wm, rfl, hwm⟩ := hbo
  have hwm0 : umin wm (none.getD 18446744073709551615) = (0 : U64) := by
    apply u64_ext
    rw [toInt_umin, hwm]
    simp
    omega
  have he0 : umin (0 : U64) (none.getD 18446744073709551615) = (0 : U64) := by
    apply u64_ext
    rw [toInt_umin]
    simp
    omega
  simp only [FixedRecovery.branch_ok, pure_bind, core.option.Option.is_some, Option.isSome_none,
    bb535, jp8]
  repeat (refine wph_pure ?_; simp only [Post.bindH])
  exact ⟨_, rfl, rfl, rfl, rfl, rfl, by rw [he0], hwm0, rfl, rfl, rfl, rfl, hw2⟩


end recovery

/-! ## The tail writer of an empty blob -/

/-- `read_last_valid_page` (writer.rs) of a blob of no byte: Ok with no page, no request. -/
theorem rlvp_zero_wph (b : Blob) (ps : U64) (hps : ps.toNat + 12 < 2 ^ 64) (w : World) :
    wph (Writer_Append.read_last_valid_page.closure_0 b 0 ps)
      { ok := fun r w' => r = core.result.Result.Ok (none, 0, false) ∧ w' = w } w := by
  have hpps : (ps.toNat + 12).toUInt64.toNat = ps.toNat + 12 := toNat_toUInt64 hps
  have h12 : (12 : U64).toNat = 12 := rfl
  have hne : ((ps.toNat + 12).toUInt64 == (0 : U64)) = false := by
    rw [u64_beq_eq, hpps]; simp
  have hmod : ((0 : U64).toNat % (ps.toNat + 12)).toUInt64.toNat =
      (0 : U64).toNat % (ps.toNat + 12) :=
    toNat_toUInt64 (Nat.lt_of_le_of_lt (Nat.mod_le _ _) (0 : U64).toNat_lt)
  unfold Writer_Append.read_last_valid_page.closure_0
  simp only [pure_bind, u64_add_eq (x := ps) (y := 12) (by rw [h12]; exact hps), h12, hne,
    Bool.not_false, massert, ite_true, u64_rem_eq (x := 0) (y := (ps.toNat + 12).toUInt64)
      (by rw [hpps]; omega), hpps,
    u64_sub_eq (x := 0) (y := ((0 : U64).toNat % (ps.toNat + 12)).toUInt64)
      (by rw [hmod]; exact Nat.mod_le _ _), hmod]
  refine wph_rustLoop_once ?_
  have hz : ((UInt64.toNat 0 - UInt64.toNat 0 % (UInt64.toNat ps + 12)).toUInt64 != 0) = false := by
    simp
  simp only [hz, Bool.false_eq_true, ↓reduceIte, pure_bind]
  exact wph_pure ⟨by simp, rfl⟩

/-- The open of a paged writer (`Recovery::open`, writer.rs) over a blob of no byte, on a
healthy run: Ok. It reads nothing, trims nothing and zeroes nothing.

Premises: the write buffer rounded up to the page size fits `usize` (else
`adjusted_capacity` panics), and the weak memory holds the id counter of the page cache.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there. -/
theorem openM_zero_wph [core.marker.Destruct Blob] (a : Std.Arc Blob) (cap : Usize)
    (cr : cache.CacheRef) {w : World}
    (hcap : nextMul (un cap) (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wph (openM a 0 cap cr) { ok := fun r _ => ∃ s, r = core.result.Result.Ok s } w := by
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
  have hkp0 : keptPages (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat #[] = 0 := by
    have := lastValid_le (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat #[] 0
    simp [keptPages]
    omega
  have hkp :
      keptPages (UInt16.toUInt64 (PagedBuild.WriterEnv.pageSizeOf cr).val).toNat #[] = 0 := by
    rw [hpsN]; exact hkp0
  have hadj : adjCap (un cap) (UInt16.toUInt64 (PagedBuild.WriterEnv.pageSizeOf cr).val).toNat
      < 2 ^ 64 := by
    unfold adjCap; rw [hpsN]; omega
  unfold openM
  rw [Metadata.Real.Healthy.wph_withDrop_bind]
  refine wph_bind (wph_mono (rlvp_zero_wph a.val _ hps w) ?_ id (fun _ h => h) id)
  rintro r w1 ⟨rfl, rfl⟩
  simp only [Post.bindH, Bool.false_eq_true, ↓reduceIte, pure_bind, openTail]
  rw [adjusted_capacity_eq cap _ (by rw [hpsN]; omega) (by rw [hpsN]; omega)
    (by rw [hpsN]; exact hcap), pure_bind]
  have hf := finish_spec a cr (UInt16.toUInt64 (PagedBuild.WriterEnv.pageSizeOf cr).val) #[]
    (uz (adjCap (un cap) (UInt16.toUInt64 (PagedBuild.WriterEnv.pageSizeOf cr).val).toNat))
    .Dirty (by rw [hpsN]; exact hpos) (by rw [hpsN]; exact hlt) (by simp)
    (by rw [un_uz _ hadj]; exact adjCap_mod _ _ (by rw [hpsN]; exact hpos))
    (by rw [un_uz _ hadj]; unfold adjCap; omega) hid (part := none)
    (by simp [partScan, hkp0, PartIn]) (hs := [])
    (by simp only [partHandles, List.nil_append]; exact LawProof.bufs_nil w1)
  rw [hkp] at hf
  refine wph_of_wp (wp_mono hf ?_ id (fun _ h => h.elim) id)
  rintro r w2 ⟨buf, rfl, -⟩
  exact ⟨_, rfl⟩

/-- The cleanup an unstarted body owes, before a continuation: it changes no healthy run. -/
theorem wph_onDrop_bind {α β : Type} (c : M Unit) (m : M α) (k : α → M β) (Q : Post β)
    (w : World) : wph (M.onDrop c m >>= k) Q w ↔ wph (m >>= k) Q w :=
  Metadata.Real.Healthy.wph_erase (by simp only [M.erase_bind, M.erase_onDrop]) Q w

/-- `Writer::new` (writer.rs) over a blob of no byte, on a healthy run: Ok. Premises: those of
`openM_zero_wph`. -/
theorem new_zero_wph [core.marker.Destruct Blob] (b : Blob) (cap : Usize) (cr : cache.CacheRef)
    {w : World} (hcap : nextMul (un cap) (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    {x : U64} (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wph (Writer_Append.new.closure_0 b 0 cap cr)
      { ok := fun r _ => ∃ s, r = core.result.Result.Ok s } w := by
  let a : Std.Arc Blob := ⟨b, ⟨w.cells.length⟩⟩
  let w1 := w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩
  have hid' : w1.WeakCounter (OpenEnv.counter cr).id x := hid.congr rfl rfl
  have hm := openM_zero_wph a cap cr hcap hid'
  rw [PagedOpen.new_eq, Commonware.wph_onDrop, wph_onDrop_bind, bind_assoc]
  refine wph_bind (wph_of_wp ?_)
  rw [Std.Arc.wp_new]
  simp only [Post.bindH]
  refine wph_bind (wph_mono hm ?_ id (fun _ h => h) id)
  rintro r w2 ⟨s, rfl⟩
  exact wph_pure ⟨_, rfl⟩

/--
`Partition::open` (blobs.rs) of blob 0 when its name is free, on a healthy run: Ok, the open
of a new blob of no byte and `Writer::new` over it.

Premises: nothing in flight, a fresh world, a valid partition name of at most 255 bytes, a free
name, the write buffer rounded up to the page size fits `usize`, the weak memory holds the id
counter of the page cache.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem partition_open_zero_wph [core.marker.Destruct Blob] (part : Partition Storage) {w : World}
    (hi : w.pending = []) (hf : w.Fresh) (hv : validPartition part.name = true)
    (hn : part.name.utf8ByteSize ≤ 255)
    (hfree : w.disk.find ⟨part.name, Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = none)
    (hcap : nextMul (un part.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat < 2 ^ 64)
    {x : U64} (hid : w.WeakCounter (OpenEnv.counter part.page_cache).id x) :
    wph (Partition.«open».closure_0 part 0)
      { ok := fun r _ => ∃ s, r = core.result.Result.Ok s } w := by
  unfold Partition.«open».closure_0
  simp only [M.onDrops_pure_bind, wph_onDrops, pure_bind,
    Future.await, core.ops.deref.Deref.deref, core.num.U64.to_be_bytes, storage_open]
  refine wph_bind (wph_mono (wph_openFut_free hi hf part.context hv (namesFit_blob hn _) hfree)
    ?_ id (fun _ h => h) id)
  rintro r w1 ⟨rfl, rfl⟩
  simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind,
    core.num.nonzero.NonZero.get]
  have hcache : core.clone.Clone.clone part.page_cache = pure part.page_cache := rfl
  have hid1 : (w.after (.open part.name (Commonware.Std.beBytes 8 (0 : U64).toNat) 0 0)).WeakCounter
      (OpenEnv.counter part.page_cache).id x := hid.congr rfl rfl
  simp only [hcache, pure_bind, Writer_Append.new]
  refine wph_bind (wph_mono (new_zero_wph _ part.write_buffer.val part.page_cache hcap hid1) ?_ id
    (fun _ h => h) id)
  rintro r w2 ⟨s, rfl⟩
  exact wph_pure ⟨_, rfl⟩

/--
`Writable::recover` (blobs.rs) with no pending blob and tail 0, on a healthy run: Ok. The loop
over the pending blobs exits at once, the join of no sync returns Ok, the tail is
`Partition::open(0)`, and the oldest index is 0.

Premises: those of `partition_open_zero_wph`.
- Ok: always on a healthy run. Err, panic, crash, divergence: never there.
-/
theorem recover_empty_wph [core.marker.Destruct Blob] (part : Partition Storage) {w : World}
    (hi : w.pending = []) (hf : w.Fresh) (hv : validPartition part.name = true)
    (hn : part.name.utf8ByteSize ≤ 255)
    (hfree : w.disk.find ⟨part.name, Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = none)
    (hcap : nextMul (un part.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat < 2 ^ 64)
    {x : U64} (hid : w.WeakCounter (OpenEnv.counter part.page_cache).id x) :
    wph (Writable.recover.closure_0 part ⟨[]⟩ 0)
      { ok := fun r _ => ∃ s, r = core.result.Result.Ok s } w := by
  unfold Writable.recover.closure_0
  simp only [M.onDrops_pure_bind, wph_onDrops, pure_bind,
    keys_eq, Commonware.Std.BTreeMapModel.keyList, List.map_nil,
    core.iter.traits.double_ended.DoubleEndedIterator.next_back,
    core.iter.traits.iterator.Iterator.next, List.head?, List.getLast?, option_copied_eq,
    alloc.collections.btree.map.BTreeMap.len, alloc.vec.Vec_Global.with_capacity,
    core.iter.traits.collect.IntoIterator.into_iter, List.length_nil]
  simp
  refine wph_rustLoop_once ?_
  have hiter : core.mem.drop_glue ({ rest := [].tail } : alloc.collections.btree.map.IntoIter U64
      (Writer (commonware_runtime.Storage.Blob Storage) Recovering) alloc.alloc.Global) =
      (pure () : M Unit) := rfl
  simp only [pure_bind, hiter, bind_assoc]
  refine wph_bind (wph_of_wp ?_)
  rw [Commonware.Proofs.TryJoinAll.wp_try_join_all_nil]
  simp only [Post.bindH, Metadata.Real.Healthy.wph_withDrop_bind, Future.await]
  refine wph_bind (wph_of_wp ?_)
  rw [Commonware.Proofs.TryJoinAll.wp_joinNil]
  simp only [Post.bindH, core.ops.try_trait.Try.branch, pure_bind, Partition.«open»,
    Metadata.Real.Healthy.wph_withDrop_bind, map_bind, bind_assoc]
  refine wph_bind (wph_mono (partition_open_zero_wph part hi hf hv hn hfree hcap hid) ?_ id
    (fun _ h => h) id)
  rintro r w2 ⟨s, rfl⟩
  simp [Post.bindH, alloc.vec.Vec.len, core.num.U64.checked_sub, core.option.Option.filter,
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
  show wph (_ <$> RInt.add ({ val := 0 } : Usize) (1 : Usize)) _ _
  rw [hadd01]
  exact wph_pure ⟨_, rfl⟩

end Commonware.Proofs.Journal.HealthyInit
