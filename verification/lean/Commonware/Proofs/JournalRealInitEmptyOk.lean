import Commonware.Proofs.JournalRealInitNames

/-!
# `Journal::init` on an empty storage: what an Ok result holds, on every run

The safety half of the clause `init_empty` of the journal interface (`Spec`,
`Interface/JournalSpec.lean`): on every run, healthy or not, an Ok result of `Journal::init` in
a new run on a storage with no blob stands for the view of a journal of no item, with a sync
left (`RealRep`). Its liveness half, Ok on every healthy run, is `init_empty_wph`
(`JournalRealInitEmpty.lean`). Both make `init_empty_clause`.

A run that returns Ok follows one path: every request on it got the reply of a storage without
injected failure, since an injected failure is an error that the code passes on. So the walk
here follows the Ok results only (`wpok`), step by step as the healthy walk does, and carries
what `rep_of_init` asks of the handle beyond what recovery states (`Recovered`):

```text
 fact of the returned journal j in world w'     from
 bounds 0..0                                     Recovery::open finds no blob, repair_to
                                                 and publish keep the bounds
 the checkpoint stages the watermark 0 only      repair_to persists boundary 0, watermark 0
 the checkpoint store holds no started sync      persist_facts
 every copy of the store has at most 29 bytes    Checkpoint::open of no blob leaves two empty
 in every crash state of w'                      copies, the persist writes 29 bytes, the
                                                 open of blob 0 keeps the copies
 the tail writer holds no failed sync            Writer::new of an empty blob is Dirty
```
-/

namespace Commonware.Proofs.Journal.OkInit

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
open Commonware.Proofs.Journal.HealthyInit
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open Commonware.Proofs.FixedJournal.R3Reboot (rebootCells)

variable {α β : Type}

/-! ## Ok results -/

/-- `P` holds of the value and the world of every Ok result of `m` from `w`. It says nothing
of a run that panics, dies, runs forever or reaches undefined behaviour. -/
def wpok (m : M α) (P : α → World → Prop) (w : World) : Prop :=
  ∀ a w', m.result w = .ok a w' → P a w'

theorem wpok_pure {a : α} {P : α → World → Prop} {w : World} (h : P a w) :
    wpok (pure a) P w := by
  intro a' w' hr
  simp only [M.result_pure, Outcome.ok.injEq] at hr
  obtain ⟨rfl, rfl⟩ := hr
  exact h

theorem wpok_bind {m : M α} {k : α → M β} {P : β → World → Prop} {w : World}
    (h : wpok m (fun a w' => wpok (k a) P w') w) : wpok (m >>= k) P w := by
  intro b w'' hr
  rw [M.result_bind] at hr
  cases hm : m.result w with
  | ok a w' => simp only [hm] at hr; exact h a w' hm b w'' hr
  | panic => simp [hm] at hr
  | ub => simp [hm] at hr
  | crash v => simp [hm] at hr
  | div => simp [hm] at hr

theorem wpok_mono {m : M α} {P P' : α → World → Prop} {w : World} (h : wpok m P w)
    (hP : ∀ a w', P a w' → P' a w') : wpok m P' w :=
  fun a w' hr => hP a w' (h a w' hr)

theorem wpok_and {m : M α} {P P' : α → World → Prop} {w : World} (h : wpok m P w)
    (h' : wpok m P' w) : wpok m (fun a w' => P a w' ∧ P' a w') w :=
  fun a w' hr => ⟨h a w' hr, h' a w' hr⟩

theorem wpok_of_wp {m : M α} {Q : Post α} {P : α → World → Prop} {w : World} (h : wp m Q w)
    (hQ : ∀ a w', Q.ok a w' → P a w') : wpok m P w :=
  fun a w' hr => hQ a w' (wp_ok_of_result h hr)

/-- The world an Ok result returns in is a world of the run. -/
theorem wpok_always {m : M α} {V : World → Prop} {w : World} (h : m.Always V w) :
    wpok m (fun _ w' => V w') w :=
  fun _ _ hr => h.result_ok hr

theorem wpok_congr_erase {m m' : M α} (he : m.erase = m'.erase) (P : α → World → Prop)
    (w : World) : wpok m P w ↔ wpok m' P w := by
  have hr : m.result w = m'.result w := by rw [← M.result_erase m w, he, M.result_erase]
  simp only [wpok, hr]

@[simp] theorem wpok_onDrops (cs : List (M Unit)) (m : M α) (P : α → World → Prop) (w : World) :
    wpok (M.onDrops cs m) P w ↔ wpok m P w :=
  wpok_congr_erase (by rw [M.erase_onDrops]) P w

theorem wpok_onDrop (c : M Unit) (m : M α) (P : α → World → Prop) (w : World) :
    wpok (M.onDrop c m) P w ↔ wpok m P w :=
  wpok_congr_erase (by rw [M.erase_onDrop]) P w

theorem wpok_withDrops_bind (cs : List (M Unit)) (m : M α) (k : α → M β)
    (P : β → World → Prop) (w : World) :
    wpok (M.withDrops cs m >>= k) P w ↔ wpok (m >>= k) P w :=
  wpok_congr_erase (by simp only [M.erase_bind, M.erase_withDrops]) P w

theorem wpok_withDrop_bind (c : M Unit) (m : M α) (k : α → M β) (P : β → World → Prop)
    (w : World) : wpok (M.withDrop c m >>= k) P w ↔ wpok (m >>= k) P w :=
  wpok_congr_erase (by simp only [M.erase_bind, M.erase_withDrop]) P w

theorem wpok_onDrop_bind (c : M Unit) (m : M α) (k : α → M β) (P : β → World → Prop)
    (w : World) : wpok (M.onDrop c m >>= k) P w ↔ wpok (m >>= k) P w :=
  wpok_congr_erase (by simp only [M.erase_bind, M.erase_onDrop]) P w

/-- A loop: its first iteration, then the rest. -/
theorem wpok_rustLoop_once {S R : Type} {body : S → M (S ⊕ R)} {init : S}
    {P : R → World → Prop} {w : World}
    (h : wpok (do
      match ← body init with
      | .inl s => rustLoop body s
      | .inr r => pure r : M R) P w) : wpok (rustLoop body init) P w := by
  intro a w' hr
  rw [rustLoop_unfold] at hr
  exact h a w' hr

/-! ## Requests on an empty storage -/

/-- A scan of a valid partition that does not exist, awaited, on every run: an Ok result is an
error, the `PartitionMissing` of the storage or an injected failure (also the `Error::Io` of a
name over 255 bytes), in the world after the scan. -/
theorem scanFut_missing_wp {w : World} (hi : w.pending = []) (hf : w.Fresh) (s : Storage)
    {p : String} (hv : validPartition p = true) (hm : w.disk.hasPartition p = false) :
    wp (scanFut s p)
      { ok := fun r w' => (r = resOf List.toArray (.Err .partitionMissing) ∨
          ∃ c, r = resOf List.toArray (.Err (.injected c))) ∧ w' = w.after (.scan p)
        crash := fun _ => True } w := by
  rw [wp_scanFut hi hf]
  split
  · trivial
  · intro r hr
    refine ⟨?_, rfl⟩
    unfold World.completion at hr
    cases hfa : World.fateOf (w.tape w.pos) with
    | none =>
      cases hn : namesFit p none with
      | false =>
        simp only [hfa, Disk.complete, Disk.completeScan, hv, hn, Bool.not_true, Bool.not_false,
          Bool.or_true, ↓reduceIte, Reply.names.injEq, nameError] at hr
        exact .inr ⟨_, by rw [← hr]⟩
      | true =>
        simp only [hfa, Disk.complete, Disk.completeScan, hv, hn, hm, Bool.not_true,
          Bool.not_false, Bool.or_false, Bool.false_eq_true, ↓reduceIte, Reply.names.injEq] at hr
        exact .inl (by rw [← hr])
    | some c =>
      simp only [hfa, Disk.complete, Disk.completeScan, Reply.names.injEq] at hr
      exact .inr ⟨c, by rw [← hr]⟩

/-- `Partition::scan_names` of a valid partition that does not exist, on every run: an Ok result
holds no name, in the world after the scan. -/
theorem scan_names_ok_missing {w : World} (hi : w.pending = []) (hf : w.Fresh) (ctx : Storage)
    {p : String} (hv : validPartition p = true) (hm : w.disk.hasPartition p = false) :
    wpok (Partition.scan_names.closure_0 ctx p)
      (fun r w' => ∀ x, r = .Ok x → x = #[] ∧ w' = w.after (.scan p)) w := by
  have hs := scanFut_missing_wp hi hf ctx hv hm
  unfold Partition.scan_names.closure_0
  simp only [M.onDrops_pure_bind, wpok_onDrops, pure_bind]
  simp only [← bind_assoc]
  rw [show (commonware_runtime.Storage.scan ctx p >>= Future.await) = scanFut ctx p by
    simp [storage_scan]]
  refine wpok_bind (wpok_of_wp hs ?_)
  rintro r w' ⟨hr | ⟨c, hr⟩, rfl⟩ <;> subst hr
  · simp [resOf, ofModel, alloc.vec.Vec_Global.new]
    exact wpok_pure fun x hx => by cases hx; exact ⟨rfl, rfl⟩
  · simp only [resOf, ofModel]
    split
    · simp only [alloc.vec.Vec_Global.new]
      exact wpok_pure fun x hx => by cases hx; exact ⟨rfl, rfl⟩
    · exact wpok_pure fun x hx => by cases hx

/-- An error result owes no Ok post. -/
theorem wpok_err {T E : Type} {e : E} {Q : T → World → Prop} {w : World} :
    wpok (pure (core.result.Result.Err e)) (fun r w' => ∀ x, r = .Ok x → Q x w') w :=
  wpok_pure fun _ h => nomatch h

/-- A first step that returns `v` and leaves the world as it was, then the rest. -/
theorem wpok_bind_eq {m : M α} {k : α → M β} {P : β → World → Prop} {w : World} {v : α}
    (h : wp m { ok := fun r w' => r = v ∧ w' = w } w) (hk : wpok (k v) P w) :
    wpok (m >>= k) P w :=
  wpok_bind (wpok_of_wp h fun _ _ ⟨hr, hw⟩ => hr ▸ hw ▸ hk)

/-- Whatever the first step returns, the rest meets `P`. -/
theorem wpok_bind_any {m : M α} {k : α → M β} {P : β → World → Prop} {w : World}
    (h : ∀ a w', wpok (k a) P w') : wpok (m >>= k) P w :=
  wpok_bind fun a w' _ => h a w'

/-- The error exit of a `?`: the drops of the locals, then the error, so no Ok post is owed. -/
macro "ok_err" : tactic =>
  `(tactic| ((try simp only [FixedRecovery.branch_err, FixedRecovery.from_residual_err, pure_bind,
    bind_pure, bind_assoc]); repeat (first | exact wpok_err | refine wpok_bind_any fun _ _ => ?_)))

/-- `Partition::select` (blobs.rs) on every run, when neither the legacy partition `p` nor
`{p}-blobs` exists: an Ok result is `{p}-blobs` with no name, in the world after the two
scans. -/
theorem select_ok_missing {w : World} (hi : w.pending = []) (hf : w.Fresh) (ctx : Storage)
    {p : String} (hv : validPartition p = true) (hv' : validPartition (p ++ "-blobs") = true)
    (hm : w.disk.hasPartition p = false) (hm' : w.disk.hasPartition (p ++ "-blobs") = false) :
    wpok (Partition.select.closure_0 ctx p)
      (fun r w' => ∀ x, r = .Ok x → x = (p ++ "-blobs", #[]) ∧
        w' = (w.after (.scan p)).after (.scan (p ++ "-blobs"))) w := by
  unfold Partition.select.closure_0
  simp only [M.onDrops_pure_bind, wpok_onDrops, Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new, Commonware.Std.Fmt.format_blobs, core.hint.must_use, pure_bind,
    Partition.scan_names, Future.await]
  refine wpok_bind (wpok_mono (scan_names_ok_missing hi hf ctx hv hm) ?_)
  intro r w1 hr
  cases r with
  | Err e => ok_err
  | Ok x =>
    obtain ⟨rfl, rfl⟩ := hr x rfl
    simp only [FixedRecovery.branch_ok, pure_bind, core.ops.deref.Deref.deref]
    have hi1 : (w.after (.scan p)).pending = [] := by rw [World.after_pending]; exact hi
    have hf1 : (w.after (.scan p)).Fresh := hf.after _
    have hm1 : (w.after (.scan p)).disk.hasPartition (p ++ "-blobs") = false := by
      rw [after_scan_disk]; exact hm'
    refine wpok_bind (wpok_mono (scan_names_ok_missing hi1 hf1 ctx hv' hm1) ?_)
    intro r w2 hr2
    cases r with
    | Err e => ok_err
    | Ok y =>
      obtain ⟨rfl, rfl⟩ := hr2 y rfl
      simp only [FixedRecovery.branch_ok, pure_bind, alloc.vec.Vec.is_empty,
        Array.size_empty, beq_self_eq_true, ↓reduceIte]
      exact wpok_pure fun z hz => by cases hz; exact ⟨rfl, rfl⟩

/-! ## `Recovery::open` with no blob -/

/-- `Partition::indices` of no name: Ok with no index, in the same world. -/
theorem indices_nil_ok {w : World} :
    wpok (Partition.indices (E := Storage) #[]) (fun r w' => r = .Ok #[] ∧ w' = w) w := by
  obtain ⟨n, hn, hnv⟩ := Commonware.Std.CollectionsLaws.vec_len_eq (A := alloc.alloc.Global)
    (#[] : Recover.Names) (by decide)
  have hcap : alloc.vec.Vec_Global.with_capacity (T := U64) n = pure #[] :=
    alloc.vec.Vec_Global.with_capacity_u64 n (by rw [hnv]; decide)
  unfold Partition.indices
  simp only [hn, pure_bind, hcap, Commonware.Std.CollectionsLaws.vec_into_iter]
  refine wpok_rustLoop_once ?_
  have hderef : ∀ v : Recover.Idx, core.ops.deref.DerefMut.deref_mut v =
      pure (v, fun a => (pure a : M Recover.Idx)) := fun v => alloc.vec.Vec.deref_mut_eq v
  simp only [core.iter.traits.iterator.Iterator.next, List.head?, pure_bind, hderef,
    core.slice.Slice.sort_unstable_eq]
  exact wpok_pure ⟨by simp, rfl⟩

section recovery

variable {A : Type} [commonware_codec.codec.FixedSize A]

/--
`Recovery::open` (fixed.rs) without a size bound on every run, when the checkpoint stages
nothing and neither the legacy partition nor `{p}-blobs` exists: an Ok result has the
configuration and the checkpoint it was given, no pending and no discarded blob, bounds `0..0`,
watermark 0, no bound, and the partition `{p}-blobs` with the page cache and write buffer of the
configuration, in the world after the two scans.

Premises: those of `recovery_open_wph_empty`.
-/
theorem recovery_open_ok_empty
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
    (hm : w.disk.hasPartition cfg.partition = false)
    (hm' : w.disk.hasPartition (cfg.partition ++ "-blobs") = false) :
    wpok (Recovery.«open».closure_0 (A := A) ctx cfg cp none)
      (fun r w' => ∀ x, r = .Ok x → x.cfg = cfg ∧ x.checkpoint = cp ∧
          x.pending = ⟨[]⟩ ∧ x.discarded = #[] ∧ x.bounds = ⟨0, 0⟩ ∧ x.watermark = 0 ∧
          x.bounded = false ∧ x.partition.name = cfg.partition ++ "-blobs" ∧
          x.partition.page_cache = cfg.page_cache ∧ x.partition.write_buffer = cfg.write_buffer ∧
          w' = (w.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) w := by
  have hu : ∀ (o : Option U64) (d : U64), core.option.Option.unwrap_or o d = pure (o.getD d) :=
    fun o d => core.option.Option.unwrap_or_eq o d
  have hfirst : ∀ a : Array U64, core.slice.Slice.first a = pure a[0]? :=
    fun a => core.slice.Slice.first_eq a
  unfold Recovery.«open».closure_0
  extract_lets bb535 bb531 c3 ttrue c4 c5 ms t8 t11 t136 tfalse t137 bb526 jp3 t169 t177 t182
    t181 bb518 t207 t208 bb511 jp8 phantom smsg smsg2 l21 l20 l19 l18 l17 l16 l15 l14 l13 l12
    l11 l10 l9 l8 l7 tmpl tmpl2 bb326 bb281 bb256 zero bb187 jp43
  simp only [hu, t8, ms, clear_target_eq (storeContract n) _ hv, t11, c5, hc, pure_bind]
  simp only [M.onDrops_pure_bind, wpok_onDrops, wpok_withDrops_bind,
    core.num.nonzero.NonZero.get, t169,
    c4, t181, t182, t177, c3, core.ops.deref.Deref.deref, Partition.select, pure_bind,
    Future.await]
  refine wpok_bind (wpok_mono (select_ok_missing hi hf ctx hvp hvb hm hm') ?_)
  intro r w1 hr
  cases r with
  | Err e => simp only [jp43, bb531, bb535]; ok_err
  | Ok sel =>
  obtain ⟨rfl, rfl⟩ := hr sel rfl
  obtain ⟨ctx', hctx'⟩ : ∃ ctx', commonware_runtime.Supervisor.child ctx "blobs" = pure ctx' :=
    ⟨ctx, R3Pub.child_blobs ctx⟩
  have hcache' : core.clone.Clone.clone cfg.page_cache = pure cfg.page_cache := rfl
  simp only [FixedRecovery.branch_ok, pure_bind, hctx', t207, c4, hcache',
    Partition.new, t208]
  refine wpok_bind (wpok_mono indices_nil_ok ?_)
  rintro r w2 ⟨rfl, hw2⟩
  simp only [FixedRecovery.branch_ok, pure_bind,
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
  refine wpok_rustLoop_once ?_
  simp only [core.iter.traits.iterator.Iterator.next, List.head?, pure_bind,
    watermark_eq (storeContract n) _ hv, hw, ord_min_eq,
    position_to_blob_eq _ _ hipb, keys_eq, rev_eq, take_eq,
    Commonware.Std.IterLaws.copied_eq]
  refine wpok_bind (wpok_bind (wpok_of_wp (wp_collect_vec
    (pureNext_copied (pureNext_take (pureNext_rev pureNextBack_keys))) _
    (Q := { ok := fun r w' => r = _ ∧ w' = _ }) ⟨rfl, rfl⟩) ?_))
  rintro r w2' ⟨rfl, hw2'⟩
  simp only [keyList, List.map_nil, List.reverse_nil, List.take_nil]
  refine wpok_bind (wpok_rustLoop_once ?_)
  simp only [pure_bind, watermark_eq (storeContract n) _ hv, hw]
  have hsz0 : SizedIn (E := Storage) ⟨[]⟩ (fun _ => 0) :=
    fun b wr hl => by simp [Commonware.Std.BTreeMapModel.lookup] at hl
  simp only [core.option.Option.map, pure_bind]
  refine wpok_bind (wpok_bind (wpok_of_wp
    (recover_bounds_spec_on hA { entries := [] } hsz0 cfg.items_per_blob.val 0 hipb none _) ?_))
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
  repeat (refine wpok_pure ?_)
  intro x hx
  cases hx
  exact ⟨rfl, rfl, rfl, rfl, by rw [he0], hwm0, rfl, rfl, rfl, rfl,
    by first | exact hw2'.trans hw2 | (subst_vars; rfl) | simp_all⟩

end recovery

/-! ## The tail writer of an empty blob -/

/-- `read_last_valid_page` (writer.rs) of a blob of no byte: Ok with no page, no request. -/
theorem rlvp_zero_ok (b : Blob) (ps : U64) (hps : ps.toNat + 12 < 2 ^ 64) (w : World) :
    wpok (Writer_Append.read_last_valid_page.closure_0 b 0 ps)
      (fun r w' => r = core.result.Result.Ok (none, 0, false) ∧ w' = w) w := by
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
  refine wpok_rustLoop_once ?_
  have hz : ((UInt64.toNat 0 - UInt64.toNat 0 % (UInt64.toNat ps + 12)).toUInt64 != 0) =
      false := by
    simp
  simp only [hz, Bool.false_eq_true, ↓reduceIte, pure_bind]
  exact wpok_pure ⟨by simp, rfl⟩

/-- The open of a paged writer (writer.rs) over a blob of no byte, on every run: an Ok result is
a writer whose sync state is `Dirty`, with the disk and the requests in flight as before.
Premises: those of `openM_zero_wph`. -/
theorem openM_zero_ok [core.marker.Destruct Blob] (a : Std.Arc Blob) (cap : Usize)
    (cr : cache.CacheRef) {w : World}
    (hcap : nextMul (un cap) (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64) {x : U64}
    (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wpok (openM a 0 cap cr) (fun r w' => ∀ s, r = core.result.Result.Ok s →
      s.sync_state = .Dirty ∧ w'.disk = w.disk ∧ w'.pending = w.pending) w := by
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
  rw [wpok_withDrop_bind]
  refine wpok_bind (wpok_mono (rlvp_zero_ok a.val _ hps w) ?_)
  rintro r w1 ⟨rfl, rfl⟩
  simp only [Bool.false_eq_true, ↓reduceIte, pure_bind, openTail]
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
  refine wpok_of_wp hf ?_
  rintro r w2 ⟨buf, rfl, -, -, -, -, -, hrest, -⟩ s hs
  cases hs
  exact ⟨rfl, hrest.1, hrest.2.1⟩

/-- `Writer::new` (writer.rs) over a blob of no byte, on every run: an Ok result is a writer
whose sync state is `Dirty`, with the disk and the requests in flight as before. -/
theorem new_zero_ok [core.marker.Destruct Blob] (b : Blob) (cap : Usize) (cr : cache.CacheRef)
    {w : World} (hcap : nextMul (un cap) (PagedBuild.WriterEnv.pageSizeOf cr).val.toNat < 2 ^ 64)
    {x : U64} (hid : w.WeakCounter (OpenEnv.counter cr).id x) :
    wpok (Writer_Append.new.closure_0 b 0 cap cr) (fun r w' => ∀ s, r = core.result.Result.Ok s →
      s.sync_state = .Dirty ∧ w'.disk = w.disk ∧ w'.pending = w.pending) w := by
  let a : Std.Arc Blob := ⟨b, ⟨w.cells.length⟩⟩
  let w1 := w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩
  have hid' : w1.WeakCounter (OpenEnv.counter cr).id x := hid.congr rfl rfl
  have hm := openM_zero_ok a cap cr hcap hid'
  rw [PagedOpen.new_eq, wpok_onDrop, wpok_onDrop_bind, bind_assoc]
  refine wpok_bind (wpok_of_wp (Q := { ok := fun r w' => r = a ∧ w' = w1 }) ?_ ?_)
  · rw [Std.Arc.wp_new]
    exact ⟨rfl, rfl⟩
  rintro r w' ⟨rfl, rfl⟩
  refine wpok_bind (wpok_mono hm ?_)
  intro r w2 h2
  cases r with
  | Err e => exact wpok_pure fun _ h => nomatch h
  | Ok s =>
    obtain ⟨h1, hd, hp⟩ := h2 s rfl
    exact wpok_pure fun s' hs' => by cases hs'; exact ⟨h1, hd, hp⟩

/-- `Partition::open` (blobs.rs) of blob 0 when its name is free, on every run: an Ok result is
a writer whose sync state is `Dirty`, and every crash state of the world it returns in shows
the bytes of a crash state of the world before, and its names but for blob 0. -/
theorem partition_open_zero_ok [core.marker.Destruct Blob] (part : Partition Storage)
    {w : World} (hr : Ready w) (hv : validPartition part.name = true)
    (hfree : w.disk.find ⟨part.name, Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = none)
    (hcap : nextMul (un part.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat < 2 ^ 64)
    {x : U64} (hid : w.WeakCounter (OpenEnv.counter part.page_cache).id x) :
    wpok (Partition.«open».closure_0 part 0)
      (fun r w' => ∀ s, r = core.result.Result.Ok s → s.sync_state = .Dirty ∧
        Old bytesAt w w' ∧
        Interface.Journal.Real.NamesOld part.name (Commonware.Std.beBytes 8 (0 : U64).toNat) w w')
      w := by
  have hopen : wp (openFut part.context part.name (Commonware.Std.beBytes 8 (0 : U64).toNat))
      { ok := fun r w' => (∀ y, r = .Ok y → y = (⟨w.disk.files.length⟩, 0)) ∧
          w' = w.after (.open part.name (Commonware.Std.beBytes 8 (0 : U64).toNat) 0 0)
        crash := fun _ => True } w := by
    rw [wp_openFut hr.idle hr.fresh]
    split
    · trivial
    · intro r hr'
      refine ⟨fun y hy => ?_, rfl⟩
      unfold World.completion at hr'
      cases hfa : World.fateOf (w.tape w.pos) with
      | none =>
        cases hn : namesFit part.name (some (Commonware.Std.beBytes 8 (0 : U64).toNat)) with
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
  unfold Partition.«open».closure_0
  simp only [M.onDrops_pure_bind, wpok_onDrops, pure_bind,
    Future.await, core.ops.deref.Deref.deref, core.num.U64.to_be_bytes, storage_open]
  refine wpok_bind (wpok_of_wp hopen ?_)
  rintro r w1 ⟨hr1, rfl⟩
  cases r with
  | Err e => ok_err
  | Ok y =>
  obtain rfl := hr1 y rfl
  simp only [core.ops.try_trait.Try.branch, pure_bind, core.num.nonzero.NonZero.get]
  have hcache : core.clone.Clone.clone part.page_cache = pure part.page_cache := rfl
  have hid1 : (w.after (.open part.name (Commonware.Std.beBytes 8 (0 : U64).toNat) 0 0)).WeakCounter
      (OpenEnv.counter part.page_cache).id x := hid.congr rfl rfl
  simp only [hcache, pure_bind, Writer_Append.new]
  refine wpok_bind (wpok_mono (new_zero_ok _ part.write_buffer.val part.page_cache hcap hid1) ?_)
  intro r w2 h2
  cases r with
  | Err e => ok_err
  | Ok s =>
    obtain ⟨h1, hd, hp⟩ := h2 s rfl
    have hold : Old bytesAt w w2 :=
      Old.trans (old_bytes_open hr _ _ 0 0) fun d' hd' =>
        ⟨d', (crashStates_congr hd hp d').mp hd', rfl⟩
    have hnm := (Interface.Journal.Real.open_names hr part.name
      (Commonware.Std.beBytes 8 (0 : U64).toNat) 0 0).congr hd hp
    exact wpok_pure fun s' hs' => by cases hs'; exact ⟨h1, hold, hnm⟩

/-- `Writable::recover` (blobs.rs) with no pending blob and tail 0, on every run: an Ok result
holds a tail writer whose sync state is `Dirty`, and every crash state of the world it returns
in shows the bytes of a crash state of the world before, and its names but for blob 0.
Premises: those of `partition_open_zero_ok`. -/
theorem recover_empty_ok [core.marker.Destruct Blob] (part : Partition Storage) {w : World}
    (hr : Ready w) (hv : validPartition part.name = true)
    (hfree : w.disk.find ⟨part.name, Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = none)
    (hcap : nextMul (un part.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat < 2 ^ 64)
    {x : U64} (hid : w.WeakCounter (OpenEnv.counter part.page_cache).id x) :
    wpok (Writable.recover.closure_0 part ⟨[]⟩ 0)
      (fun r w' => ∀ blobs, r = core.result.Result.Ok blobs →
        blobs.tail.sync_state = .Dirty ∧ Old bytesAt w w' ∧
        Interface.Journal.Real.NamesOld part.name (Commonware.Std.beBytes 8 (0 : U64).toNat) w w')
      w := by
  unfold Writable.recover.closure_0
  simp only [M.onDrops_pure_bind, wpok_onDrops, pure_bind,
    keys_eq, Commonware.Std.BTreeMapModel.keyList, List.map_nil,
    core.iter.traits.double_ended.DoubleEndedIterator.next_back,
    core.iter.traits.iterator.Iterator.next, List.head?, List.getLast?, option_copied_eq,
    alloc.collections.btree.map.BTreeMap.len, alloc.vec.Vec_Global.with_capacity,
    core.iter.traits.collect.IntoIterator.into_iter, List.length_nil]
  simp
  refine wpok_rustLoop_once ?_
  have hiter : core.mem.drop_glue ({ rest := [].tail } : alloc.collections.btree.map.IntoIter U64
      (Writer (commonware_runtime.Storage.Blob Storage) Recovering) alloc.alloc.Global) =
      (pure () : M Unit) := rfl
  simp only [pure_bind, hiter, bind_assoc]
  refine wpok_bind_eq (v := Commonware.Proofs.TryJoinAll.joinNil _ _) ?_ ?_
  · rw [Commonware.Proofs.TryJoinAll.wp_try_join_all_nil]
    exact ⟨rfl, rfl⟩
  simp only [wpok_withDrop_bind, Future.await]
  refine wpok_bind_eq (v := .Ok #[]) ?_ ?_
  · rw [Commonware.Proofs.TryJoinAll.wp_joinNil]
    exact ⟨rfl, rfl⟩
  simp only [core.ops.try_trait.Try.branch, pure_bind, Partition.«open»,
    wpok_withDrop_bind, map_bind, bind_assoc]
  refine wpok_bind (wpok_mono (partition_open_zero_ok part hr hv hfree hcap hid) ?_)
  intro r w2 h2
  cases r with
  | Err e => ok_err
  | Ok s =>
  obtain ⟨h1, hold, hnm⟩ := h2 s rfl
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
  show wpok (_ <$> RInt.add ({ val := 0 } : Usize) (1 : Usize)) _ _
  rw [hadd01]
  simp only [map_pure]
  exact wpok_pure fun b hb => by cases hb; exact ⟨h1, hold, hnm⟩

/-! ## `Checkpoint::persist` and `Recovery::repair_to` with no blob -/

open Commonware.Proofs.FixedJournal.Scope (WmOnly CopiesLe newBytes_wmOnly wmOnly_persisted
  copiesLe_persist_always copiesLe_of_view)

/-- The commit of `persist(ipb, 0, 0)` on a store that stages the watermark at most writes 29
bytes: boundary 0 is a multiple of every number of items per blob, so no hint is staged. -/
theorem newBytes_persist_zero
    (cp : Checkpoint Storage) (ipb : U64) {w : World}
    (hl : (storeContract 0).Live cp.metadata w)
    (hw : WmOnly ((storeContract 0).abs cp.metadata).staged) :
    (newBytes (persistS (storeContract 0) cp ipb 0 0).metadata._0).size = 29 := by
  have hv : (storeContract 0).Valid cp.metadata := (storeContract 0).valid_of_live _ _ hl
  have hst := staged_persistS (storeContract 0) cp ipb 0 0
  have he : stagedOf (persistS (storeContract 0) cp ipb 0 0).metadata._0 =
      persisted ((storeContract 0).abs cp.metadata).staged ipb 0 0 :=
    congrArg Commonware.Proofs.Metadata.State.staged (hst.1 hv)
  have hl' : Live (persistS (storeContract 0) cp ipb 0 0).metadata w := (hst.2.1 w hl).1
  refine newBytes_wmOnly hl'.valid ?_ ?_
  · rw [he]
    exact wmOnly_persisted hw (isMultiple_zero ipb) _
  · rw [he]
    simp [persisted]

/-- What a disk shows under a name of partition `q` is a fact of that partition. -/
theorem bytesAt_local (q : String) (nm : Bytes) :
    Disk.LocalTo q (fun d => bytesAt d ⟨q, nm⟩ = #[]) :=
  Disk.localTo_of_find fun d d' h hb => by
    unfold bytesAt at hb ⊢
    rw [← h ⟨q, nm⟩ rfl]
    exact hb

/-- In a world with no request in flight, every crash of its disk is a crash state. -/
theorem crashStates_of_crashed {w : World} (hi : w.pending = []) {c : Disk}
    (hc : w.disk.crashed c) : crashStates w c := by
  unfold crashStates inflight
  rw [hi]
  exact (Disk.crashStates_nil _ _).mpr hc

/--
What `persist(ipb, 0, 0)` leaves on every run that returns a checkpoint: a live store with no
started sync that stages the watermark 0 only, every name of another partition `q` resolving as
before, the weak counter `id` as before, and copies of at most 29 bytes in every crash state.

Premises: a live store with room for a commit that stages the watermark at most, under the keys
of the checkpoint, a tame world whose crash states have copies of at most 29 bytes.
-/
theorem persist_ok_facts
    (cp : Checkpoint Storage) (ipb : U64) {w : World} {q : String}
    (hl : (storeContract 0).Live cp.metadata w)
    (hr : 0 < ((storeContract 0).abs cp.metadata).headroom)
    (hk : CpKeys ((storeContract 0).abs cp.metadata).staged)
    (hw : WmOnly ((storeContract 0).abs cp.metadata).staged)
    (hq : q ≠ ((storeContract 0).abs cp.metadata).home.partition) (ht : Tame w)
    (hc : CrashSafe (CopiesLe ((storeContract 0).abs cp.metadata).home.partition 29) w)
    {id : Nat} {x : U64} (hid : w.WeakCounter id x) (hi : w.pending = []) :
    wpok (Checkpoint.persist.closure_0 cp ipb 0 0)
      (fun res w' => ∀ cp', res = .Ok cp' →
        (storeContract 0).Live cp'.metadata w' ∧
        (storeContract 0).inflight cp'.metadata w' = none ∧
        ((storeContract 0).abs cp'.metadata).staged =
          persisted ((storeContract 0).abs cp.metadata).staged ipb 0 0 ∧
        ((storeContract 0).abs cp'.metadata).home = ((storeContract 0).abs cp.metadata).home ∧
        (∀ nm : Bytes, w'.disk.find ⟨q, nm⟩ = w.disk.find ⟨q, nm⟩) ∧ w'.WeakCounter id x ∧
        SafeAt (CopiesLe ((storeContract 0).abs cp.metadata).home.partition 29) w' ∧
        ∀ nm : Bytes, CrashSafe (fun d => bytesAt d ⟨q, nm⟩ = #[]) w →
          CrashSafe (fun d => bytesAt d ⟨q, nm⟩ = #[]) w') w := by
  have hfit := FixedJournal.Real.fits_persist_la hl hk ipb 0 0
  have hall := wp_and (wp_and (persist_safe (storeContract 0) cp ipb 0 0 hl hr hfit)
    (R3R.persist_files (n := 0) hq cp ipb 0 0 hl rfl hr hfit))
    (R3R.persist_weakCounter (n := 0) cp ipb 0 0 hl hr hfit hid)
  have hcl := copiesLe_persist_always cp ipb 0 0 hl hr hfit rfl ht (B := 29)
    (Nat.le_of_eq (newBytes_persist_zero cp ipb hl hw)) hc
  refine wpok_mono (wpok_and (wpok_of_wp hall fun _ _ h => h) (wpok_always hcl)) ?_
  rintro res w' ⟨⟨⟨hs, hF⟩, hW⟩, hC⟩ cp' rfl
  obtain ⟨hl', hst', hho, hq', -, -⟩ := hs
  exact ⟨hl', hq', hst', hho, fun nm => hF.find rfl, hW, hC, fun nm hI =>
    (hF.crashSafe_iff (bytesAt_local q nm)).mpr fun c hc => hI c (crashStates_of_crashed hi hc)⟩

section repair

variable {A : Type} [commonware_codec.codec.FixedSize A]

/--
`Recovery::repair_to` (fixed.rs) without a size bound on a recovery of no blob, on every run: an
Ok result keeps the configuration, the partition, the bound flag, no pending writer and the
bounds `0..0`, and its checkpoint is one that `persist(ipb, 0, 0)` returned: every fact `Q`
that the persist leaves of its Ok result holds of it.

Premises: bounds `0..0`, no pending writer, no discarded blob, watermark 0, items per blob that
are not zero, items of nonzero size, a valid store with no staged watermark, and the fact `Q`.
-/
theorem repair_ok_empty
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (r : Recovery Storage A) {w : World}
    (hb : r.bounds = ⟨0, 0⟩) (hp : r.pending = ⟨[]⟩) (hd : r.discarded = #[])
    (hwm : r.watermark = 0) (hipb : RInt.toInt r.cfg.items_per_blob.val ≠ 0)
    (hv : (storeContract 0).Valid r.checkpoint.metadata)
    (hw0 : wmOf ((storeContract 0).abs r.checkpoint.metadata).staged = none)
    {Q : Checkpoint Storage → World → Prop}
    (hQ : wpok (Checkpoint.persist.closure_0 r.checkpoint r.cfg.items_per_blob.val 0 0)
      (fun res w' => ∀ cp', res = .Ok cp' → Q cp' w') w) :
    wpok (Recovery.repair_to.closure_0 r 18446744073709551615)
      (fun res w' => ∀ r', res = .Ok r' → r'.cfg = r.cfg ∧ r'.partition = r.partition ∧
          r'.bounded = r.bounded ∧ r'.pending = ⟨[]⟩ ∧ r'.bounds = ⟨0, 0⟩ ∧
          Q r'.checkpoint w') w := by
  unfold Recovery.repair_to.closure_0
  extract_lets bb302 bb300 ttrue self3 msz t6 t7 t11 t16 bb265 bb257 bb200 bb136 bb129 bb72 bb64
    tfalse tg1 tg2 bb34 t43 jp jp2
  simp only [M.onDrops_pure_bind, wpok_onDrops]
  simp only [self3, ttrue, msz, t6, t7, t11, t16, t43, ord_min_eq, pure_bind, hb]
  have hlt : U64.lt (0 : U64) 0 = false := by decide
  simp only [umin_zero, hwm, hlt, Bool.false_eq_true, core.num.nonzero.NonZero.get,
    pure_bind, position_to_blob_eq _ _ hipb, blobOf_zero, first_in_blob_eq, firstIn_zero,
    FixedRecovery.branch_ok, sub_zero_zero, items_to_bytes_eq hA, firstPos_zero,
    is_multiple_eq, isMultiple_zero, core.bool.Bool.then_some_eq,
    watermark_eq (storeContract 0) _ hv, hw0, optNe_eq, ne_eq, reduceCtorEq, not_false_eq_true,
    decide_true, ↓reduceIte]
  simp only [bb34, tfalse, ttrue, persist_call, pure_bind, wpok_withDrops_bind, Future.await]
  refine wpok_bind (wpok_mono hQ ?_)
  intro res w₃ hQ₃
  cases res with
  | Err e => simp only [bb302, bb300]; ok_err
  | Ok cp' =>
  simp only [FixedRecovery.branch_ok, pure_bind]
  simp only [bb64, beq_self_eq_true, ↓reduceIte, hd, alloc.vec.Vec.is_empty, Array.size_empty,
    pure_bind, hp, keys_eq]
  refine wpok_bind (wpok_of_wp (Commonware.Std.IterLaws.wp_any pureNext_keys
    (fun b => U64.gt b 0) _ (fun _ => rfl) _
    (Q := { ok := fun r w' => w' = w₃ ∧ ∃ it', r = (false, it') }) fun it' => ⟨rfl, it', ?_⟩) ?_)
  · simp [keyList]
  rintro r w₄ ⟨rfl, it', rfl⟩
  simp only [Bool.false_eq_true, ↓reduceIte, bb136]
  refine wpok_rustLoop_once ?_
  simp only [pop_eq, Array.back?_empty, Array.pop_empty, pure_bind, bind_assoc, bind_pure]
  refine wpok_rustLoop_once ?_
  simp only [(last_key_value_eq _).1, List.getLast?_nil, pure_bind, bb200,
    alloc.collections.btree.map.BTreeMap.remove_eq, removeEntry, bb265, bb302]
  exact wpok_pure fun r' hr' => by cases hr'; exact ⟨rfl, rfl, rfl, rfl, rfl, hQ₃ cp' rfl⟩

/-- Copies of at most `B` bytes in every crash state survive a step whose crash states show the
bytes of crash states before it. -/
theorem copiesLe_old {part : String} {B : Nat} {w w' : World} (ho : Old bytesAt w w')
    (h : CrashSafe (CopiesLe part B) w) : CrashSafe (CopiesLe part B) w' := by
  intro d' hd'
  obtain ⟨d, hd, he⟩ := ho d' hd'
  refine copiesLe_of_view (d₀ := d) ?_ (h d hd)
  show (bytesAt d' ⟨part, nameOf 0⟩, bytesAt d' ⟨part, nameOf 1⟩) =
    (bytesAt d ⟨part, nameOf 0⟩, bytesAt d ⟨part, nameOf 1⟩)
  rw [he]

/-- Two facts of every Ok value of `m` hold together. -/
theorem wpok_ok_and {T E : Type} {m : M (core.result.Result T E)} {P P' : T → World → Prop}
    {w : World} (h : wpok m (fun r w' => ∀ t, r = .Ok t → P t w') w)
    (h' : wpok m (fun r w' => ∀ t, r = .Ok t → P' t w') w) :
    wpok m (fun r w' => ∀ t, r = .Ok t → P t w' ∧ P' t w') w :=
  wpok_mono (wpok_and h h') fun _ _ hh t ht => ⟨hh.1 t ht, hh.2 t ht⟩

/--
`Recovery::publish` (fixed.rs) without a size bound of a recovery of no blob, on every run: an
Ok result is a journal of bounds `0..0` whose tail writer is `Dirty`, whose checkpoint holds no
started sync and stages the watermark only, in a world whose crash states have checkpoint
copies of at most 29 bytes.

Premises: those of `publish_wph_empty`, a store that stages the watermark at most, a world
ready for a request whose crash states have copies of at most 29 bytes and no blob outside the
partition of the store. An Ok result leaves crash states with blob 0 alone in the blob partition
and no blob in any other partition but the store's.
-/
theorem publish_ok_empty
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (r : Recovery Storage A) {w : World}
    (hb : r.bounds = ⟨0, 0⟩) (hp : r.pending = ⟨[]⟩) (hd : r.discarded = #[])
    (hwm : r.watermark = 0) (hub : r.bounded = false)
    (hipb : RInt.toInt r.cfg.items_per_blob.val ≠ 0)
    (hl : (storeContract 0).Live r.checkpoint.metadata w)
    (hr : 0 < ((storeContract 0).abs r.checkpoint.metadata).headroom)
    (hk : CpKeys ((storeContract 0).abs r.checkpoint.metadata).staged)
    (hw : WmOnly ((storeContract 0).abs r.checkpoint.metadata).staged)
    (hw0 : wmOf ((storeContract 0).abs r.checkpoint.metadata).staged = none)
    (hhome : r.partition.name ≠ ((storeContract 0).abs r.checkpoint.metadata).home.partition)
    (hvb : validPartition r.partition.name = true)
    (hfree : w.disk.find ⟨r.partition.name, Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = none)
    (hcap : PagedTip.nextMul (PagedTip.un r.partition.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf r.partition.page_cache).val.toNat < 2 ^ 64)
    {x : U64} (hid : w.WeakCounter (PagedOpen.OpenEnv.counter r.partition.page_cache).id x)
    (hready : Ready w)
    (hc : CrashSafe (CopiesLe ((storeContract 0).abs r.checkpoint.metadata).home.partition 29) w)
    (hbz : CrashSafe (fun d =>
      bytesAt d ⟨r.partition.name, Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = #[]) w)
    (hnm : ∀ q, q ≠ ((storeContract 0).abs r.checkpoint.metadata).home.partition →
      CrashSafe (fun d => d.names q = []) w) :
    wpok (Recovery.publish.closure_0 r 18446744073709551615)
      (fun res w' => ∀ j, res = .Ok j → j.bounds = ⟨0, 0⟩ ∧ j.blobs.tail.sync_state = .Dirty ∧
        (storeContract 0).inflight j.checkpoint.metadata w' = none ∧
        WmOnly ((storeContract 0).abs j.checkpoint.metadata).staged ∧
        CrashSafe (CopiesLe ((storeContract 0).abs r.checkpoint.metadata).home.partition 29) w' ∧
        CrashSafe (fun d =>
          bytesAt d ⟨r.partition.name, Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = #[]) w' ∧
        (∀ q, q ≠ ((storeContract 0).abs r.checkpoint.metadata).home.partition →
          q ≠ r.partition.name → CrashSafe (fun d => d.names q = []) w') ∧
        CrashSafe (fun d => ∀ x ∈ d.names r.partition.name,
          x = Commonware.Std.beBytes 8 (0 : U64).toNat) w')
      w := by
  have hv : (storeContract 0).Valid r.checkpoint.metadata := (storeContract 0).valid_of_live _ _ hl
  have ht : Tame w := ⟨hready.wf, fun p hp => by rw [hready.idle] at hp; cases hp⟩
  have hQ := persist_ok_facts r.checkpoint r.cfg.items_per_blob.val hl hr hk hw hhome ht hc hid
    hready.idle
  have hL : wpok (Checkpoint.persist.closure_0 r.checkpoint r.cfg.items_per_blob.val 0 0) _ w :=
    Interface.Journal.Real.persist_local r.checkpoint r.cfg.items_per_blob.val hl hr hk
      hready.idle
  unfold Recovery.publish.closure_0
  dsimp only
  simp only [M.onDrops_pure_bind, wpok_onDrops, R3Pub.repair_to_call, pure_bind,
    wpok_withDrops_bind, Future.await]
  refine wpok_bind (wpok_mono (repair_ok_empty hA r hb hp hd hwm hipb hv hw0
    (wpok_ok_and hQ hL)) ?_)
  intro res w₃ h3
  cases res with
  | Err e => ok_err
  | Ok r' =>
  obtain ⟨hcfg, hpart, hbdd, hpend, hbnds, ⟨hl₃, hq₃, hst₃, -, hfind₃, hid₃, hC₃, hI₃⟩, hL₃⟩ :=
    h3 r' rfl
  have hipb' : RInt.toInt r'.cfg.items_per_blob.val ≠ 0 := by rw [hcfg]; exact hipb
  have hready₃ : Ready w₃ := by
    have hidle₃ := liveIdle_of_quiet hl₃ hq₃
    exact ⟨hidle₃.idle, hidle₃.fresh, hC₃.1.disk⟩
  simp only [core.ops.try_trait.Try.branch, pure_bind, core.num.nonzero.NonZero.get, hbnds,
    position_to_blob_eq _ _ hipb', blobOf_zero, hpend, R3Pub.recover_call,
    wpok_withDrops_bind]
  refine wpok_bind (wpok_mono (recover_empty_ok r'.partition hready₃
    (by rw [hpart]; exact hvb) (by rw [hpart, hfind₃]; exact hfree) (by rw [hpart]; exact hcap)
    (x := x) (by rw [hpart]; exact hid₃)) ?_)
  intro res w₄ h4
  cases res with
  | Err e => ok_err
  | Ok blobs =>
  obtain ⟨hdirty, hold, hnm₄⟩ := h4 blobs rfl
  rw [hpart] at hnm₄
  have hnb : ¬ r'.bounded = true := by rw [hbdd, hub]; decide
  have hcfgd : core.mem.drop_glue r'.cfg = pure () := PagedInv.PathEnv.drop_cache r'.cfg.page_cache
  have hwm₃ : wmOf ((storeContract 0).abs r'.checkpoint.metadata).staged = some 0 := by
    rw [hst₃]
    simp [persisted, wmOf, u64Of_setKey_same]
  simp only [pure_bind]
  rw [ite_eq_right_of_eq_false _ _ (eq_false hnb)]
  rw [R3Pub.from_blobs_eq (n := 0) blobs r'.checkpoint _ _
    ((storeContract 0).valid_of_live _ _ hl₃) hwm₃]
  simp only [pure_bind, hcfgd]
  refine wpok_pure fun j hj => ?_
  cases hj
  refine ⟨rfl, hdirty, Interface.Journal.Real.quiet_world hq₃, ?_, copiesLe_old hold hC₃.2, ?_,
    ?_, ?_⟩
  · show WmOnly ((storeContract 0).abs r'.checkpoint.metadata).staged
    rw [hst₃]
    exact wmOnly_persisted hw (isMultiple_zero _) _
  · -- Blob 0 is new: every crash state shows what one before its open showed, no byte.
    intro d hd
    obtain ⟨d₃, hd₃, he⟩ := hold d hd
    rw [he]
    exact hI₃ _ hbz d₃ hd₃
  · -- Every other partition but the store's holds no blob, before the open of blob 0 and after.
    intro q hq hq' d hd
    obtain ⟨d₃, hd₃, he⟩ := hnm₄ d hd
    have h₃ : d₃.names q = [] :=
      hL₃ q hq _ (Interface.Journal.Real.names_nil_local q) (hnm q hq) d₃ hd₃
    rcases he q with h | ⟨h, -⟩
    · rw [h]; exact h₃
    · exact absurd h hq'
  · -- The blob partition holds blob 0 at most.
    intro d hd x hx
    obtain ⟨d₃, hd₃, he⟩ := hnm₄ d hd
    have h₃ : d₃.names r.partition.name = [] :=
      hL₃ _ hhome _ (Interface.Journal.Real.names_nil_local _) (hnm _ hhome) d₃ hd₃
    rcases he r.partition.name with h | ⟨-, h⟩
    · rw [h, h₃] at hx; cases hx
    · rw [h, h₃] at hx; simpa using hx

end repair

/-! ## `Inner::init` on an empty storage -/

/--
`Checkpoint::open` (checkpoint.rs) in a new run on an empty storage, on every run: an Ok result is
a live store with no started sync that stages no entry, has room for two commits and the
configuration `{p}-metadata`, in a world ready for a request in which every other partition is
still missing, every crash state has copies of no byte and no blob in another partition, and
the weak memory and the views are the caller's.
-/
theorem checkpoint_open_ok_facts
    {G : LawsW.Geom} (ctx : Storage) (p : String)
    (tape : Nat → Nat) (cs : R3Reboot.CallerMem)
    (hpart : G.part ≠ (R3Pub.homeOf p).partition) :
    wpok (Checkpoint.«open».closure_0 ctx p)
      (fun r w' => ∀ cp, r = .Ok cp → (storeContract 0).Live cp.metadata w' ∧
          (storeContract 0).inflight cp.metadata w' = none ∧
          ((storeContract 0).abs cp.metadata).staged = noEntries ∧
          ((storeContract 0).abs cp.metadata).home = R3Pub.homeOf p ∧
          2 ≤ ((storeContract 0).abs cp.metadata).headroom ∧
          (∀ q, q ≠ (R3Pub.homeOf p).partition → ∀ nm : Bytes,
            w'.disk.find ⟨q, nm⟩ = none ∧ w'.disk.hasPartition q = false) ∧
          w'.weak = cs.weak ∧ w'.views = cs.views ∧ Ready w' ∧
          CrashSafe (CopiesLe (R3Pub.homeOf p).partition 29) w' ∧
          (∀ q, q ≠ (R3Pub.homeOf p).partition → ∀ nm : Bytes,
            CrashSafe (fun d => bytesAt d ⟨q, nm⟩ = #[]) w') ∧
          ∀ q, q ≠ (R3Pub.homeOf p).partition → CrashSafe (fun d => d.names q = []) w')
      (rebootCells Disk.empty tape cs) := by
  have hwf : Disk.empty.WellFormed := Disk.WellFormed.empty
  have ho : (storeContract 2).Openable (R3Pub.homeOf p) (rebootCells Disk.empty tape cs) :=
    R3Reboot.reboot_openable (crash_empty_self tape)
      (Interface.Journal.Real.storeD_nil hwf rfl _) tape cs
  have hrest : Journal.Model.Rest (R3Pub.homeOf p) (rebootCells Disk.empty tape cs) :=
    R3Main.rest_reboot hwf tape cs
  have hall := R3Pub.checkpoint_open_all (n := 2) (lo := 0) hpart ctx _ ho hrest
  refine wpok_of_wp hall ?_
  rintro res w' ⟨⟨⟨⟨hopened, hrm⟩, -, hfr, -, hweak, hviews⟩, hrest'⟩, hcop⟩ cp rfl
  obtain ⟨hlive, hhome, hidle, -, d₀, hd₀, hstaged⟩ := hopened
  have hf : d₀.files = [] := Interface.Metadata.Real.files_of_reboot_empty (τ := tape) hd₀
  have hr' := hrest' cp rfl
  have hli : LiveIdle cp.metadata w' := liveIdle_of_quiet hlive hidle
  have hpp : cp.metadata._0.partition = (R3Pub.homeOf p).partition :=
    congrArg (fun c : commonware_storage.metadata.Config Unit => c.partition) hhome
  obtain ⟨d₁, hd₁, hc₁⟩ := hcop.2 cp rfl
  have hf₁ : d₁.files = [] :=
    Interface.Metadata.Real.files_of_reboot_empty (τ := tape)
      ((crashStates_congr rfl rfl d₁).mp hd₁)
  have hcp0 : ∀ i, i < 2 → copiesOf w' cp.metadata._0 i = #[] := fun i hi => by
    rcases hc₁ i hi with h | ⟨-, h⟩
    · rw [h, Interface.Metadata.Real.copyBytes_of_nil hf₁]
    · exact h
  refine ⟨hlive, hidle, ?_, hhome, hrm cp rfl, fun q hq nm => ?_, hweak, hviews,
    ⟨hr'.rest.idle, hr'.rest.fresh, hr'.wf⟩, fun d hd i hi => ?_, fun q hq nm => ?_,
    fun q hq => ?_⟩
  · show ((storeContract 2).abs cp.metadata).staged = noEntries
    rw [hstaged]
    exact Interface.Metadata.Real.durableOf_of_nil hf
  · have hF := hfr q hq
    rw [hF.find rfl, hF.hasPartition]
    simp [rebootCells, reboot, Disk.reboot, Disk.mapFiles, Disk.empty, Disk.find, Disk.lookup,
      Disk.hasPartition, Disk.names]
  · rw [← hpp, LiveIdle.copyBytes_crash hli hd hi, hcp0 i hi]
    decide
  · -- The reboot of the empty storage holds no object, and neither does a crash of it.
    refine ((hfr q hq).crashSafe_iff (bytesAt_local q nm)).mpr fun c hc => ?_
    obtain ⟨cuts, pick, bare, parts, rfl⟩ := hc
    simp [bytesAt, Disk.find, Disk.lookup, Disk.crash, rebootCells, reboot, Disk.reboot,
      Disk.mapFiles, Disk.empty]
  · refine ((hfr q hq).crashSafe_iff (Interface.Journal.Real.names_nil_local q)).mpr
      fun c hc => ?_
    obtain ⟨cuts, pick, bare, parts, rfl⟩ := hc
    simp [Disk.names, Disk.crash, rebootCells, reboot, Disk.reboot, Disk.mapFiles, Disk.empty]

section init

variable {A : Type} [commonware_codec.codec.FixedSize A]

/--
`Inner::init` (fixed.rs) in a new run on an empty storage, on every run: an Ok result is a
journal of bounds `0..0` whose tail writer is `Dirty`, whose checkpoint holds no started sync
and stages the watermark only, in a world whose crash states have checkpoint copies of at most
29 bytes, blob 0 of no byte, at most blob 0 in `{p}-blobs` and no blob in `{p}`.

Premises: those of `inner_init_wph_empty`.
-/
theorem inner_init_ok_empty
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (ctx : Storage) (cfg : commonware_storage.journal.contiguous.fixed.Config)
    (tape : Nat → Nat) (cs : R3Reboot.CallerMem) (hv : validPartition cfg.partition = true)
    (hcap : PagedTip.nextMul (PagedTip.un cfg.write_buffer.val)
      (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat < 2 ^ 64) {x : U64}
    (hid : (rebootCells Disk.empty tape cs).WeakCounter
      (PagedOpen.OpenEnv.counter cfg.page_cache).id x) :
    wpok (Inner.init.closure_0 (A := A) ctx cfg)
      (fun r w' => ∀ j, r = .Ok j → j.bounds = ⟨0, 0⟩ ∧ j.blobs.tail.sync_state = .Dirty ∧
        (storeContract 0).inflight j.checkpoint.metadata w' = none ∧
        WmOnly ((storeContract 0).abs j.checkpoint.metadata).staged ∧
        CrashSafe (CopiesLe (R3Pub.homeOf cfg.partition).partition 29) w' ∧
        CrashSafe (fun d => bytesAt d
          ⟨cfg.partition ++ "-blobs", Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = #[]) w' ∧
        CrashSafe (fun d => d.names cfg.partition = [] ∧ ∀ x ∈ d.names (cfg.partition ++ "-blobs"),
          x = Commonware.Std.beBytes 8 (0 : U64).toNat) w')
      (rebootCells Disk.empty tape cs) := by
  obtain ⟨ctx', hc⟩ : ∃ ctx', commonware_runtime.Supervisor.child ctx "meta" = pure ctx' :=
    ⟨ctx, R3Pub.child_meta ctx⟩
  have hipb : RInt.toInt cfg.items_per_blob.val ≠ 0 := by
    intro h0
    apply cfg.items_per_blob.ne
    apply u64_ext
    rw [h0]
    rfl
  have hne := R3Open.partNames_holds cfg.partition
  unfold Inner.init.closure_0
  dsimp only
  simp only [M.onDrops_pure_bind, wpok_onDrops, wpok_withDrops_bind, hc,
    core.ops.deref.Deref.deref, pure_bind, open_call, Future.await]
  refine wpok_bind (wpok_mono (checkpoint_open_ok_facts
    (G := Interface.Journal.Real.geomOf (A := A) cfg) ctx' cfg.partition tape cs hne.1) ?_)
  intro res w₁ h1
  cases res with
  | Err e => ok_err
  | Ok cp =>
  obtain ⟨hl₁, hq₁, hst₁, hhome₁, hroom₁, hpart₁, hweak₁, hviews₁, hready₁, hcop₁, hb₁, hn₁⟩ :=
    h1 cp rfl
  simp only [core.ops.try_trait.Try.branch, pure_bind, R3Pub.recovery_open_call,
    wpok_withDrops_bind]
  have hv₁ : (storeContract 0).Valid cp.metadata := (storeContract 0).valid_of_live _ _ hl₁
  refine wpok_bind (wpok_mono (recovery_open_ok_empty 0 ctx cfg cp hv₁ (by rw [hst₁]; rfl)
    (by rw [hst₁]; rfl) (by rw [hst₁]; rfl) hA hready₁.idle hready₁.fresh hv
    (validPartition_blobs hv)
    (hpart₁ cfg.partition hne.2 (Commonware.Std.beBytes 8 (0 : U64).toNat)).2
    (hpart₁ (cfg.partition ++ "-blobs") hne.1 (Commonware.Std.beBytes 8 (0 : U64).toNat)).2) ?_)
  intro res w₂ h2
  cases res with
  | Err e => ok_err
  | Ok r =>
  obtain ⟨hcfg, hcp, hpend, hdisc, hbnds, hwm, hbdd, hpn, hpc, hpw, rfl⟩ := h2 r rfl
  simp only [pure_bind, R3Pub.publish_call, wpok_withDrops_bind]
  -- The world after the two scans of `Recovery::open`.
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
  have hcop₂ : CrashSafe (CopiesLe (R3Pub.homeOf cfg.partition).partition 29)
      ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) :=
    Glue.CrashSafe.after (Glue.CrashSafe.after hcop₁ hready₁.idle (Glue.completion_scan_disk _ _))
      (by rw [World.after_pending]; exact hready₁.idle) (Glue.completion_scan_disk _ _)
  have hb₂ : CrashSafe (fun d => bytesAt d ⟨cfg.partition ++ "-blobs",
      Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = #[])
      ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) :=
    Glue.CrashSafe.after (Glue.CrashSafe.after (hb₁ _ hne.1 _) hready₁.idle
      (Glue.completion_scan_disk _ _)) (by rw [World.after_pending]; exact hready₁.idle)
      (Glue.completion_scan_disk _ _)
  have hn₂ : ∀ q, q ≠ (R3Pub.homeOf cfg.partition).partition → CrashSafe (fun d => d.names q = [])
      ((w₁.after (.scan cfg.partition)).after (.scan (cfg.partition ++ "-blobs"))) :=
    fun q hq => Glue.CrashSafe.after (Glue.CrashSafe.after (hn₁ q hq) hready₁.idle
      (Glue.completion_scan_disk _ _)) (by rw [World.after_pending]; exact hready₁.idle)
      (Glue.completion_scan_disk _ _)
  refine wpok_bind (wpok_mono (publish_ok_empty hA r hbnds hpend hdisc hwm hbdd
    (by rw [hcfg]; exact hipb) (by rw [hcp]; exact hl₂) (by rw [hcp]; omega)
    (by rw [hcp, hst₁]; exact cpKeys_noEntries) (by rw [hcp, hst₁]; intro k _; rfl)
    (by rw [hcp, hst₁]; rfl) (by rw [hcp, hhome₁, hpn]; exact hne.1)
    (by rw [hpn]; exact validPartition_blobs hv)
    (by rw [hpn, hd₂]; exact (hpart₁ _ hne.1 _).1)
    (by rw [hpw, hpc]; exact hcap) (x := x)
    (by rw [hpc]; exact hid.congr hweak₁ hviews₁) hready₂ (by rw [hcp, hhome₁]; exact hcop₂)
    (by rw [hpn]; exact hb₂) (by rw [hcp, hhome₁]; exact hn₂)) ?_)
  intro res w₃ h3
  cases res with
  | Err e => ok_err
  | Ok j =>
  obtain ⟨hb₃, hd₃, hq₃, hw₃, hc₃, he₃, hn₃, hz₃⟩ := h3 j rfl
  rw [hcp, hhome₁] at hc₃ hn₃
  rw [hpn] at he₃ hn₃ hz₃
  have hpb : cfg.partition ≠ cfg.partition ++ "-blobs" := fun h => by
    have h' := congrArg String.length h
    simp [String.length_append] at h'
  exact wpok_pure fun j' hj' => by
    cases hj'
    exact ⟨hb₃, hd₃, hq₃, hw₃, hc₃, he₃, fun d hd => ⟨hn₃ _ hne.2 hpb d hd, hz₃ d hd⟩⟩

end init

end Commonware.Proofs.Journal.OkInit

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3Pub (JCfg)
open Commonware.Proofs.FixedJournal.R3Reboot (rebootCells)
open Commonware.Proofs.FixedJournal.Scope (WmOnly CopiesLe)
open Commonware.Proofs.Metadata.Real (storeContract)
open Commonware.Proofs.FixedRecovery (u64_ext)
open Commonware.Proofs.Journal.OkInit
open commonware_storage.journal.contiguous.fixed (Journal)

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-- A disk with no file meets the store part of the reboot predicate with room for `n` commits,
for every `n` below `2^64 - 1`. -/
theorem storeD_nil_room {d : Disk} (hwf : d.WellFormed) (hf : d.files = []) (part : String)
    {n : Nat} (hn : n + 1 < 2 ^ 64) : R3Reboot.StoreD n part d := by
  refine ⟨hwf, fun i _ => ?_, fun i _ => ?_, ?_,
    Commonware.Proofs.Interface.Metadata.Real.opens_of_nil hf⟩
  · rw [Commonware.Proofs.Interface.Metadata.Real.copyBytes_of_nil hf]
    decide
  · rw [Commonware.Proofs.Interface.Metadata.Real.copyBytes_of_nil hf, Scope.copyOf_empty rfl]
    have h0 : UInt64.toNat 0 = 0 := rfl
    simp only [h0]
    omega
  · rw [Commonware.Proofs.Interface.Metadata.Real.durableOf_of_nil hf]
    exact fun _ h => absurd rfl h

/--
The premises of `init_handle` hold of a new run on an empty storage, for every configuration
that `Journal::init` accepts (`CfgOk`), every caller's memory that holds the id counter of its
page cache, and room for four commits: the reboot predicate (`RebootWith`) and `OpenBytes` at the
layout of the configuration.
-/
theorem newRun_empty_cfg (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    {cfg : JCfg} (hc : CfgOk cfg) (tape : Nat → Nat) (cs : R3Reboot.CallerMem) {x : U64}
    (hid : (rebootCells Disk.empty tape cs).WeakCounter
      (PagedOpen.OpenEnv.counter cfg.page_cache).id x) :
    R3Reboot.RebootWith (LawsW.Backed (geomOf (A := A) cfg) 0) 4
        (R3Pub.homeOf cfg.partition).partition Disk.empty ∧
      R3Open.OpenBytes (A := A) 4 (geomOf (A := A) cfg) 0 (R3Pub.homeOf cfg.partition) cfg
        (Commonware.Proofs.Metadata.Real.durableOf (R3Pub.homeOf cfg.partition).partition
          Disk.empty)
        (rebootCells Disk.empty tape cs) := by
  have hf : Disk.empty.files = [] := rfl
  have he : Commonware.Proofs.Metadata.Real.durableOf (R3Pub.homeOf cfg.partition).partition
      Disk.empty = fun _ => none := Commonware.Proofs.Interface.Metadata.Real.durableOf_of_nil hf
  have hwf : Disk.empty.WellFormed := Disk.WellFormed.empty
  have hrf : (rebootCells Disk.empty tape cs).disk.files = [] := by
    simp [rebootCells, reboot, Disk.reboot, Disk.mapFiles, Disk.empty]
  have hipb : 0 < cfg.items_per_blob.val.toNat := by
    have h0 : RInt.toInt cfg.items_per_blob.val ≠ 0 := by
      intro h0
      apply cfg.items_per_blob.ne
      apply u64_ext
      rw [h0]
      rfl
    rw [FixedRecovery.toInt_eq_toNat] at h0
    omega
  have hps := (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat_lt
  refine ⟨⟨storeD_nil_room hwf hf _ (by decide), ?_, .inl ⟨0, ?_, ?_⟩⟩, ?_⟩
  · rw [he]
    intro t ht
    simp [Checkpoint.clearOf, Checkpoint.u64Of] at ht
  · rw [he]
    intro x hx
    simp [Checkpoint.wmOf, Checkpoint.u64Of] at hx
  · intro b _ hb
    simp at hb
  · rw [he]
    exact
      { part := rfl
        key := fun x => by simp [geomOf]; rfl
        per_blob := rfl
        per_blob_pos := hipb
        item := rfl
        item_pos := hA
        page := rfl
        page_pos := (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).ne
        cap := hc.2.2
        legacy_empty := by simp [Disk.names, hrf]
        names := by simp [Disk.names, hrf]
        clean := fun j f nm h => by simp [hrf] at h
        room := fun k => ⟨by unfold geomOf fileMax dataOffset; simp only; omega,
          fun j f h => by simp [hrf] at h⟩
        present := fun k hk => by simp [Checkpoint.wmOf, Checkpoint.u64Of, R3Open.bk] at hk
        pf := fun k _ j f hl => by have := hl.file; simp [hrf] at this
        cnt := ⟨x, hid⟩
        keys := fun _ h => absurd rfl h
        clear_wm := fun t ht => by simp [Checkpoint.clearOf, Checkpoint.u64Of] at ht
        lo_wm := .inl (by simp [Checkpoint.wmOf, Checkpoint.u64Of])
        hint_al := fun h hh => by simp [Checkpoint.hintOf, Checkpoint.u64Of] at hh
        clear_al := fun t ht => by simp [Checkpoint.clearOf, Checkpoint.u64Of] at ht
        lo_linked := fun k j f hl => by have := hl.file; simp [hrf] at this }

variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]

/-- `Journal::init` in a new run on an empty storage, on every run: the boxed state of an Ok
result has bounds `0..0`, a `Dirty` tail writer, a checkpoint that holds no started sync and
stages the watermark only, in a world whose crash states have checkpoint copies of at most 29
bytes, blob 0 of no byte, at most blob 0 in `{p}-blobs` and no blob in `{p}`. Premises: those
of `init_empty_wph`. -/
theorem init_ok_empty
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (ctx : Storage) (cfg : JCfg) (tape : Nat → Nat) (cs : R3Reboot.CallerMem)
    (hv : validPartition cfg.partition = true)
    (hcap : PagedTip.nextMul (PagedTip.un cfg.write_buffer.val) (psOfCfg cfg) < 2 ^ 64)
    {x : U64} (hid : (rebootCells Disk.empty tape cs).WeakCounter
      (PagedOpen.OpenEnv.counter cfg.page_cache).id x) :
    wpok (call ((realOps (A := A)).init ctx cfg))
      (fun r w' => ∀ s, r = .Ok s → s._0.bounds = ⟨0, 0⟩ ∧
        s._0.blobs.tail.sync_state = .Dirty ∧
        (storeContract 0).inflight s._0.checkpoint.metadata w' = none ∧
        WmOnly ((storeContract 0).abs s._0.checkpoint.metadata).staged ∧
        CrashSafe (CopiesLe (R3Pub.homeOf cfg.partition).partition 29) w' ∧
        CrashSafe (fun d => Commonware.Proofs.Metadata.Real.bytesAt d
          ⟨cfg.partition ++ "-blobs", Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = #[]) w' ∧
        CrashSafe (fun d => d.names cfg.partition = [] ∧ ∀ x ∈ d.names (cfg.partition ++ "-blobs"),
          x = Commonware.Std.beBytes 8 (0 : U64).toNat) w')
      (rebootCells Disk.empty tape cs) := by
  have hc : call ((realOps (A := A)).init ctx cfg) = Journal.init.closure_0 ctx cfg := by
    simp only [call, realOps, Journal.init, pure_bind]
  rw [hc, wpok_congr_erase (init_body ctx cfg)]
  refine wpok_bind (wpok_mono (inner_init_ok_empty hA ctx cfg tape cs hv hcap hid) ?_)
  intro r w' h
  cases r with
  | Err e => exact wpok_pure fun _ hs => nomatch hs
  | Ok j => exact wpok_pure fun s hs => by cases hs; exact h j rfl

section clause

variable [Inhabited A]

/--
The clause `init_empty` of `Spec` at `realOps`: `Journal::init` in a new run on a storage with no
blob returns, on every healthy run, a handle that stands for a journal of no item with a sync
left, whatever the values of its items.

Premises: a new run on an empty storage (`NextRunR`: the caller's memory holds the counter of the
page cache and `Journal::init` accepts the configuration), items of nonzero size.
- Ok: on every run, a handle that stands for the view of no item, synced 0, start 0, a sync left
  (`RealRep`).
- Err, crash, divergence: only on a run that is not healthy.
- panic: never.
-/
theorem init_empty_clause [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (ctx : Storage) (cfg : JCfg) (w : World) (h : NextRunR cfg .empty w) :
    wp (call ((realOps (A := A)).init ctx cfg))
      (initEmptyPost RealRep cfg (M.Healthy (call ((realOps (A := A)).init ctx cfg)) w)) w := by
  have hl := init_empty_wph (A := A) hA ctx cfg w h
  obtain ⟨⟨tape, cs, rfl⟩, ⟨x, hx⟩, hc⟩ := h
  have hok := init_ok_empty (A := A) hA ctx cfg tape cs hc.1 hc.2.2 hx
  obtain ⟨hreb, hbytes⟩ := newRun_empty_cfg (A := A) hA hc tape cs hx
  have hj := (init_handle (A := A) cfg hA (n := 4) (by omega) ctx
    (Journal.HealthyInit.crash_empty_self tape) hreb tape cs hbytes).1
  have hnot : ∀ o, (call ((realOps (A := A)).init ctx cfg)).result
      (rebootCells Disk.empty tape cs) = o → (∀ s w', o ≠ .ok (.Ok s) w') →
      ¬ M.Healthy (call ((realOps (A := A)).init ctx cfg)) (rebootCells Disk.empty tape cs) :=
    fun o hm hn hH => by
      have h1 := hl hH
      unfold wp at h1
      rw [hm] at h1
      cases o with
      | ok r w' =>
        obtain ⟨s, rfl⟩ := h1
        exact hn s w' rfl
      | panic => exact h1
      | ub => exact h1
      | crash w' => exact h1
      | div => exact h1
  unfold wp at hj ⊢
  cases hm : (call ((realOps (A := A)).init ctx cfg)).result (rebootCells Disk.empty tape cs) with
  | ok r w' =>
    rw [hm] at hj
    cases r with
    | Ok s =>
      obtain ⟨hb, hd, hq, hw, hcop, hemp, -⟩ := hok _ _ hm s rfl
      obtain ⟨-, hok'⟩ := hj
      obtain ⟨-, d, -, hrec⟩ := hok' s._0 rfl
      have hroom : 2 ≤ ((storeContract 4).abs s._0.checkpoint.metadata).headroom := by
        have := hrec.room
        omega
      -- The tail is blob 0, new and empty in every crash state.
      have htip : CrashSafe (RecJ (geomOf (A := A) cfg) (loOf cfg s._0.bounds.start.toNat)
          s._0.blobs) w' := by
        obtain ⟨-, -, -, -, -, -, g, t, -⟩ := hrec.holds
        have hlo : (FixedRecovery.blobOf s._0.bounds.«end» s._0.perBlob).toNat =
            loOf cfg s._0.bounds.start.toNat := by
          rw [hb]
          simp [Journal.HealthyInit.blobOf_zero, loOf]
        rw [hlo] at t
        refine recJ_of_empty t ?_
        have h0 : loOf cfg s._0.bounds.start.toNat = 0 := by rw [hb]; simp [loOf]
        rw [h0]
        exact hemp
      have hrep := repI_of_recovered (fun _ => default) (by omega) hrec
        (by rw [hb]) hw hcop (by rw [hb]; exact Journal.HealthyInit.isMultiple_zero _)
        (by rw [hd]; exact Journal.Model.tailOk_of_ne (fun c h => by cases h) w') hq hc htip
      refine ⟨_, rfl, ?_, ?_, ?_, ?_, hrep⟩
      · show s._0.bounds.«end».toNat = 0
        rw [hb]; rfl
      · show s._0.bounds.«end».toNat = 0
        rw [hb]; rfl
      · show s._0.bounds.start.toNat = 0
        rw [hb]; rfl
      · show 0 < ((storeContract 0).abs s._0.checkpoint.metadata).headroom - 1
        have h2 : 2 ≤ ((storeContract 0).abs s._0.checkpoint.metadata).headroom := hroom
        omega
    | Err e =>
      exact hnot _ hm fun s w'' he => by simp at he
  | panic => rw [hm] at hj; exact hj
  | ub => rw [hm] at hj; exact hj
  | crash w' => exact hnot _ hm fun _ _ he => by simp at he
  | div => exact hnot _ hm fun _ _ he => by simp at he

end clause

end Commonware.Proofs.Interface.Journal.Real
