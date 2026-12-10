import Commonware.Proofs.FixedJournalR3PubInit
import Commonware.Proofs.FixedJournalR3PubRecover
import Commonware.Proofs.PagedWriterLocal
import Commonware.Proofs.MetadataRealStoreOpen
import Commonware.Proofs.FixedJournalR3RepairAlways
import Commonware.Proofs.MetadataWpv

/-!
# `Recovery::publish` and `Inner::init` at the model storage

The walks of `Recovery::publish` and `Inner::init` with `Recovery::repair_to` taken from its
generated walk (`R3R.repairLaw_model`, for the precondition `R3R.ReadyM`) and the footprints
of the paged writer proved (`PagedLocal.pagedLocal`). The other parts are as in
`FixedJournalR3PubPublish.lean` and `FixedJournalR3PubInit.lean`:

```text
 repair_to               proved: R3R.repairLaw_model with PagedLocal.pagedLocal. It hands
                         on the counts of the writers (RepairDone) and keeps R3R.OpenTail.
                         Every visited world: R3MainAlways.repairLaw_model_always
 Writable::recover       with the error exit of publish: R3Pub.recoverThen_wpv, every
                         visited world included (RecoverLaw is its wp part)
 Recovery::open          proved: R3Open.openLaw_model. It returns R3R.OpenTail. Every
                         visited world: the runs of every oracle tape (R3Pub.always_of_tapes)
 context.child("meta")   the runtime model: the handle itself (R3Pub.child_meta)
 Metadata::init frame    proved: Metadata.Real.initFrame_store
 partition names         proved: R3Open.partNames_holds (format! of {p}-blobs, {p}-metadata)
```

Both statements are `wpv`: a predicate holds in each crash state of every world a run passes
through, also a run that never returns (`PubD` for `publish`, the journal invariant above the floor
for `init`). The two calls that return or die at a step, `repair_to` and `Recovery::open`, owe it
by the runs of every oracle tape. `Writable::recover` owes it by its walk (`recoverThen_wpv`).
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked)
open Commonware.Proofs.Journal.Model (Rest Backed Holds)
open Commonware.Proofs.PagedInv (PathEnv)
open Commonware.Proofs.Durability
open Commonware.Proofs.FixedJournal.R3R (ReadyM repairLaw_model)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.journal.durability (Barrier)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-- Two computations that start with the same step: a `wpv` fact about the first gives one about
the second when the continuations compare after every step (`wp_bind_mono`). -/
theorem wpv_bind_mono {α β γ : Type} {V V' : World → Prop} {m : M α} {k : α → M β}
    {k' : α → M γ} {QS : Post β} {Q : Post γ} {w : World} (h : wpv V (m >>= k) QS w)
    (hk : ∀ a w₁, wpv V (k a) QS w₁ → wpv V' (k' a) Q w₁) (hp : QS.panic → Q.panic)
    (hc : ∀ w', QS.crash w' → Q.crash w') (hd : QS.div → Q.div) (hV : ∀ w', V w' → V' w') :
    wpv V' (m >>= k') Q w := by
  rw [wpv_bind] at h ⊢
  exact wpv_mono h hk hp hc hd hV

/-- One crash state `d` of a world `v` that `publish` passes through: it backs some position at
least its durable watermark and reopens the store, or its copies show a torn image of a commit
of this call (`PubTorn`) and `X v d` holds, and it backs the retained size and every position
up to it that every crash state of the world `w` of the call backed. The form of `PubKept` for
one crash state. `X` pins the exception at the world of the crash: `True` leaves it free. -/
def PubD
    [commonware_codec.codec.FixedSize A] (X : World → Disk → Prop) (n : Nat) (G : Geom)
    (lo : Nat) (home : Config Unit) (r : Recovery Storage A) (max_size : U64) (w v : World)
    (d : Disk) : Prop :=
  (∃ b : U64, Backed G lo d b ∧
    ((Opens home.partition d ∧ WmLe (dur n home d) b) ∨
      PubTorn n G lo home r max_size w (copiesView home.partition d) ∧ X v d)) ∧
  Backed G lo d (repairSize r max_size) ∧
  ∀ k : U64, RInt.toInt k ≤ RInt.toInt (repairSize r max_size) →
    CrashSafe (fun d' => Backed G lo d' k) w → Backed G lo d k

section model

variable [PathEnv] [commonware_codec.codec.FixedSize A]

omit [PathEnv] in
/-- After the repair returned in a world, a later world whose crash states show the copies of
crash states of that world and back the retained size meets `PubD` in every crash state: the
staged watermark of the repair bounds the durable one, and the store reopens as there. -/
theorem RepairDone.pubD {X : World → Disk → Prop}
    {r r' : Recovery Storage A} {max_size : U64} {w w₁ v : World}
    (hd : RepairDone n G lo home r max_size r' w₁) (hop : CrashSafe (Opens home.partition) w₁)
    (hv : StopP home G lo (repairSize r max_size) w₁ v) :
    CrashSafe (PubD X n G lo home r max_size w v) v := by
  have hle : RInt.toInt (repairWm r max_size) ≤ RInt.toInt (repairSize r max_size) := by
    unfold repairWm
    rw [toInt_umin]
    exact Int.min_le_right _ _
  intro d hdv
  obtain ⟨d₁, hd₁, hc⟩ := hv.1 d hdv
  have hbk : Backed G lo d (repairSize r max_size) := hv.2 d hdv
  have hdur : dur n home d = dur n home d₁ := durableOf_copies hc
  refine ⟨⟨repairWm r max_size, hbk.mono (by simpa [toInt_eq_toNat] using hle),
    .inl ⟨(opens_copies hc).mpr (hop d₁ hd₁), ?_⟩⟩, hbk,
    fun k hk _ => hbk.mono (by simpa [toInt_eq_toNat] using hk)⟩
  rw [hdur, hd.settled d₁ hd₁]
  intro x hx
  rw [hd.wm] at hx
  cases hx
  exact Int.le_refl _

/--
`Recovery::publish` selects a retained prefix and returns a live journal whose checkpoint
never claims more than the bytes on disk hold, and in every world its run passes through every
crash state meets `PubD`.

Premises: `PubReady` for the precondition `R3R.ReadyM` of `repair_to`, an unbounded recovery
(`r.bounded = false`, as `Recovery::open` without a size bound returns), a checkpoint that is
a safe under-estimate (`Safe`), what an open of the tail blob needs (`R3R.OpenTail`: the id
counter of the page cache, the sizes, room in the tail blob when no writer holds it), items of
nonzero size, and the class `PathEnv` (no field). `Writable::recover` with the error exit of
`publish` is the generated walk `recoverThen_wpv`. `repair_to` is the
generated walk `R3R.repairLaw_model`, with the paged writer footprints `PagedLocal.pagedLocal`:
it hands `RecoverLaw` the counts of the writers (`RepairDone`) and keeps `OpenTail`. No
checksum proviso.
Restriction: a bounded recovery (`r.bounded = true`) is not covered. It commits the checkpoint
after `Writable::recover`, a step this walk does not take.
Outcomes. Ok j: `PubKept` and `Published`: the world is at rest, every crash state has
CRC-valid pages for every item below the retained size, the tail writer holds the items of
the tail blob, and the barrier starts at the staged watermark. Err: `PubKept`: the checkpoint
is a safe under-estimate in every crash state except one that shows a torn image that verifies
of the commit of `repair_to` or of the `persist` of a bounded open (`PubTorn`). Panic:
excluded, so the watermark that `Inner::from_blobs` expects exists. Crash: `PubKept` in the
world of the crash. Div: allowed, where `Writable::recover` diverges (`RecoverLaw` is partial).
Every visited world, also before a divergence: `PubD` in each crash state, with `X` at the
exception: `hX` gives it inside `repair_to`, the only step that commits, and after it every
crash state reopens the store.
-/
theorem publish_specX [LawProof.OwnerDropsRun RawBytes.callerOwners] (X : World → Disk → Prop)
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (r : Recovery Storage A) (max_size : U64) {w : World}
    (hr : PubReady n G lo home (ReadyM n G lo home) r max_size w) (hub : r.bounded = false)
    (hs : Safe n G lo home w) (hall : R3R.OpenTail G r.partition r.pending
      (blobOf (repairSize r max_size) r.cfg.items_per_blob.val) w)
    (hX : (Recovery.repair_to.closure_0 r max_size).Always (fun u => ∀ d, crashStates u d →
      RepTorn n r max_size w (copiesView home.partition d) → X u d) w) :
    wpv (fun v => CrashSafe (PubD X n G lo home r max_size w v) v)
      (Recovery.publish.closure_0 r max_size) (pubPost n G lo home r max_size w) w := by
  have hArep : (Recovery.repair_to.closure_0 r max_size).Always
      (fun v => CrashSafe (PubD X n G lo home r max_size w v) v) w :=
    ((R3MainAlways.repairLaw_model_always (A := A) (n := n) (G := G) (lo := lo) (home := home) hA
      r max_size hr.ready hs).2.and hX).mono fun _ ⟨h, hx⟩ d hd =>
        let h' := h d hd
        ⟨let ⟨b, hb, hb'⟩ := h'.1; ⟨b, hb, hb'.imp_right fun ht => ⟨Or.inl ht, hx d hd ht⟩⟩,
          h'.2.1, h'.2.2⟩
  unfold Recovery.publish.closure_0
  dsimp only
  simp only [wpv_withDrops, M.onDrops_pure_bind, wpv_onDrops, M.onDrop_pure_bind, wpv_onDrop,
    repair_to_call,
    pure_bind, wpv_bind, wpv_await]
  refine wpv_mono ⟨wp_result (repairLaw_model (A := A) (n := n) (G := G) (lo := lo)
    (home := home) hA r max_size w hr.ready hs), hArep⟩ ?_ False.elim ?_ False.elim (fun _ h => h)
  · rintro res w₁ ⟨⟨hk₁, hdone⟩, hres₁⟩
    have hV₁ : CrashSafe (PubD X n G lo home r max_size w w₁) w₁ := hArep.result_ok hres₁
    cases res with
    | Err e =>
      simp only [Post.bindV_ok, core.ops.try_trait.Try.branch, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        core.mem.drop_glue_if, Bool.false_eq_true, ite_false, wpv_pure]
      exact ⟨⟨⟨hk₁.1.mono fun _ h => .inl h, hk₁.2⟩, fun j hj => by cases hj⟩, hV₁⟩
    | Ok r' =>
      have hd := (hdone r' rfl).2.1
      have hop₁ : CrashSafe (Opens home.partition) w₁ := (hdone r' rfl).1.2
      have hle₀ : RInt.toInt (repairWm r max_size) ≤ RInt.toInt (repairSize r max_size) := by
        unfold repairWm
        rw [toInt_umin]
        exact Int.min_le_right _ _
      have hipb : RInt.toInt r'.cfg.items_per_blob.val ≠ 0 := by
        rw [hd.cfg_eq]
        exact hr.per_blob
      have hend : r'.bounds.«end» = repairSize r max_size := by rw [hd.bounds]
      have hstart : r'.bounds.start = r.bounds.start := by rw [hd.bounds]
      have htl : blobOf r'.bounds.«end» r'.cfg.items_per_blob.val =
          blobOf (repairSize r max_size) r.cfg.items_per_blob.val := by rw [hend, hd.cfg_eq]
      have htail : Tailed G lo r'.partition r'.pending
          (blobOf r'.bounds.«end» r'.cfg.items_per_blob.val) (repairSize r max_size) w₁ := by
        rw [htl]
        exact hd.tailed
      have hlaw := recoverThen_wpv r'.partition r'.pending _ _ r'.context r'.cfg r'.checkpoint w₁
        hd.rest hr.part htail (by rw [htl]; exact hd.exact) hd.live hd.home_eq hd.counts
        hd.store_out (by rw [htl]; exact (hdone r' rfl).2.2 hall) (let ⟨_, h⟩ := hr.ready; h.key)
        hd.sorted
      unfold recoverThen at hlaw
      rw [wpv_bind] at hlaw
      have hcr : ∀ w', (recoverApartPost n G lo home r'.checkpoint (blobOf r'.bounds.«end»
          r'.cfg.items_per_blob.val) (repairSize r max_size) w₁).crash w' →
          PubKept n G lo home r max_size w w' := fun _ h => hd.kept hop₁ h.1 h.2
      have hV : ∀ v, StopP home G lo (repairSize r max_size) w₁ v →
          CrashSafe (PubD X n G lo home r max_size w v) v := fun _ hv => hd.pubD hop₁ hv
      simp only [wpv_withDrops, Post.bindV_ok, core.ops.try_trait.Try.branch, pure_bind,
        core.num.nonzero.NonZero.get, position_to_blob_eq _ _ hipb, recover_call, wpv_bind,
        wpv_withDrop, wpv_await]
      refine wpv_mono hlaw ?_ False.elim hcr (fun _ => trivial) hV
      intro res₂ w₂ h₂
      cases res₂ with
      | Err e =>
        simp only [Post.bindV_ok] at h₂
        simp only [Post.bindV_ok, pure_bind, core.ops.try_trait.FromResidual.from_residual,
          core.convert.From.from, core.mem.drop_glue_if, ite_true, Bool.false_eq_true,
          ite_false]
        refine wpv_bind_mono h₂ ?_ False.elim hcr (fun _ => trivial) hV
        intro _ w₃ h₃
        refine wpv_bind_mono h₃ ?_ False.elim hcr (fun _ => trivial) hV
        intro _ w₄ h₄
        refine wpv_bind_mono h₄ ?_ False.elim hcr (fun _ => trivial) hV
        intro _ w₅ h₅
        rw [wpv_pure] at h₅ ⊢
        exact ⟨⟨hd.kept hop₁ h₅.1.1.1 h₅.1.1.2.1, fun j hj => by cases hj⟩, hV _ h₅.2⟩
      | Ok blobs =>
        simp only [Post.bindV_ok, wpv_pure] at h₂
        obtain ⟨⟨⟨hold₂, hbk₂, hok⟩, hap₂⟩, hst₂⟩ := h₂
        obtain ⟨hlive₂, hrest₂, hholds⟩ := hok blobs rfl
        rw [htl] at hholds
        have hset₂ : CrashSafe (fun d => dur n home d =
            ((storeContract n).abs r'.checkpoint.metadata).staged) w₂ :=
          Old.crashSafe (P := fun e => e = ((storeContract n).abs r'.checkpoint.metadata).staged)
            hold₂.copies_durable hd.settled
        have hop₂ : CrashSafe (Opens home.partition) w₂ := hold₂.copies_opens hop₁
        have hk₂ : PubKept n G lo home r max_size w w₂ := hd.kept hop₁ hold₂ hbk₂
        have hcfg : core.mem.drop_glue r'.cfg = pure () :=
          PathEnv.drop_cache r'.cfg.page_cache
        have hfin : ∀ (cp₂ : Checkpoint Storage) (w₃ : World) (m : U64),
            PubKept n G lo home r max_size w w₃ → Rest home w₃ →
            (storeContract n).Live cp₂.metadata w₃ →
            ((storeContract n).abs cp₂.metadata).home = home →
            CrashSafe (fun d => dur n home d = ((storeContract n).abs cp₂.metadata).staged) w₃ →
            Holds G (blobOf (repairSize r max_size) r.cfg.items_per_blob.val).toNat blobs
              (repairSize r max_size) (repairSize r max_size) w₃ →
            CrashSafe (fun d => Backed G lo d (repairSize r max_size)) w₃ →
            wmOf ((storeContract n).abs cp₂.metadata).staged = some m →
            RInt.toInt m ≤ RInt.toInt (repairSize r max_size) →
            (r.bounded = true → m = repairSize r max_size) →
            (r.bounded = false → m = repairWm r max_size) →
            clearOf ((storeContract n).abs cp₂.metadata).staged =
              clearOf ((storeContract n).abs r.checkpoint.metadata).staged →
            CrashSafe (Opens home.partition) w₃ →
            ((storeContract n).abs r.checkpoint.metadata).headroom ≤
              ((storeContract n).abs cp₂.metadata).headroom + 1 →
            (CpKeys ((storeContract n).abs r.checkpoint.metadata).staged →
              CpKeys ((storeContract n).abs cp₂.metadata).staged) →
            Model.Apart cp₂.metadata blobs w₃ →
            CrashSafe (PubD X n G lo home r max_size w w₃) w₃ →
            wpv (fun v => CrashSafe (PubD X n G lo home r max_size w v) v) (do
              let t109 ← Inner.from_blobs (A := A) blobs cp₂
                ⟨r'.bounds.start, r'.bounds.«end»⟩ r'.cfg.items_per_blob Commonware.Erased.mk
              let _ ← core.mem.drop_glue r'.cfg
              pure (core.result.Result.Ok t109)) (pubPost n G lo home r max_size w) w₃ := by
          intro cp₂ w₃ m hk hrs hl hh hse hho hbk hwm hle hb1 hb2 hcl hop₃ hroom₃ hkeys₃ hap₃
            hv₃
          rw [from_blobs_eq (n := n) blobs cp₂ _ _ ((storeContract n).valid_of_live _ _ hl) hwm]
          simp only [pure_bind, hcfg, wpv_pure]
          refine ⟨⟨hk, fun j hj => ?_⟩, hv₃⟩
          cases hj
          exact ⟨hrs, by simp only [builtJournal, hstart, hend],
            by simp only [builtJournal, hd.cfg_eq], hl, hh, hse, hho, hbk,
            ⟨m, hwm, rfl, hle, hb1, hb2⟩, hcl, hop₃, hroom₃, hkeys₃, hap₃⟩
        have hplain : ∀ (_ : r.bounded = true → repairWm r max_size = repairSize r max_size),
            wpv (fun v => CrashSafe (PubD X n G lo home r max_size w v) v) (do
              let t109 ← Inner.from_blobs (A := A) blobs r'.checkpoint
                ⟨r'.bounds.start, r'.bounds.«end»⟩ r'.cfg.items_per_blob Commonware.Erased.mk
              let _ ← core.mem.drop_glue r'.cfg
              pure (core.result.Result.Ok t109)) (pubPost n G lo home r max_size w) w₂ :=
          fun hb1 => hfin r'.checkpoint w₂ _ hk₂ hrest₂ hlive₂ hd.home_eq hset₂ hholds hbk₂
            hd.wm hle₀ hb1 (fun _ => rfl) hd.clear_eq hop₂ hd.room hd.keys (hap₂ blobs rfl)
            (hV _ hst₂)
        simp only [Post.bindV_ok, pure_bind]
        have hb : ¬ r'.bounded = true := by rw [hd.bounded, hub]; decide
        rw [ite_eq_right_of_eq_false _ _ (eq_false hb)]
        exact hplain fun h => by rw [hub] at h; cases h
  · intro w₁ h₁
    exact ⟨h₁.1.mono fun _ h => .inl h, h₁.2⟩


/-- `publish_specX` with the exception free. Premises and outcomes: those of `publish_specX`. -/
theorem publish_spec [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (r : Recovery Storage A) (max_size : U64) {w : World}
    (hr : PubReady n G lo home (ReadyM n G lo home) r max_size w) (hub : r.bounded = false)
    (hs : Safe n G lo home w) (hall : R3R.OpenTail G r.partition r.pending
      (blobOf (repairSize r max_size) r.cfg.items_per_blob.val) w) :
    wpv (fun v => CrashSafe (PubD (fun _ _ => True) n G lo home r max_size w v) v)
      (Recovery.publish.closure_0 r max_size) (pubPost n G lo home r max_size w) w :=
  publish_specX _ hA r max_size hr hub hs hall (fun _ _ _ _ _ => trivial)

/--
Wherever `publish` stops the checkpoint never claims more than the bytes on disk hold, except
in a crash state that shows a torn image of its own commit whose checksum verifies.

Premises: those of `publish_spec`.
Outcomes. Ok or Err: `PubKept`. Panic: excluded. Crash: the same in the world of the crash.
Div: allowed, where `Writable::recover` diverges (`RecoverLaw` is partial).
-/
theorem publish_order [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (r : Recovery Storage A) (max_size : U64)
    {w : World} (hr : PubReady n G lo home (ReadyM n G lo home) r max_size w)
    (hub : r.bounded = false) (hs : Safe n G lo home w)
    (hall : R3R.OpenTail G r.partition r.pending
      (blobOf (repairSize r max_size) r.cfg.items_per_blob.val) w) :
    wp (Recovery.publish.closure_0 r max_size)
      { orderPost (α := core.result.Result (Inner Storage A) JError)
          (fun w' => PubKept n G lo home r max_size w w') with div := True } w :=
  wp_mono (publish_spec hA r max_size hr hub hs hall).1 (fun _ _ h => h.1) id (fun _ h => h) id


end model

section init

variable [PathEnv] [commonware_codec.codec.FixedSize A]

omit [PathEnv] [commonware_codec.codec.FixedSize A] in
/-- `Checkpoint::open` returns a checkpoint whose buffers are valid. Premise: the store opens
(`Openable`). The other outcomes are those of `checkpoint_open_all`. -/
theorem checkpoint_open_bufs
    (ctx : Storage) (p : String) (w : World)
    (ho : (storeContract n).Openable (homeOf p) w) :
    wp (Checkpoint.«open».closure_0 ctx p)
      { ok := fun r w' => ∀ cp, r = .Ok cp → Buf.Bufs w' ((storeContract n).handles cp.metadata)
        panic := True, crash := fun _ => True, div := True } w := by
  unfold Checkpoint.«open».closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, M.onDrop_pure_bind, wp_onDrop,
    Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new, Commonware.Std.Fmt.format_metadata,
    core.hint.must_use, minit_eq (storeContract n), pure_bind, Future.await, wp_bind]
  refine wp_mono ((storeContract n).init_bufs ctx (homeOf p) w [] ho (Buf.bufs_nil w)) ?_ id
    (fun _ _ => trivial) id
  rintro r w' hb
  cases r with
  | Ok m =>
    show wp (pure (core.result.Result.Ok (⟨m⟩ : Checkpoint Storage))) _ w'
    rw [wp_pure]
    intro cp hcp
    cases hcp
    have h := hb.1
    simp only [resOwn, List.append_nil] at h
    exact h
  | Err e =>
    show wp (pure (core.result.Result.Err (commonware_storage.journal.Error.Metadata e))) _ w'
    rw [wp_pure]
    intro cp hcp
    cases hcp

/-- One crash state `d` of a world `u` that `Inner::init` passes through: it backs the floor `p`
and meets the journal invariant, or its copies show an exception of this run (`InitTorn`) and
`X u d` holds. `X` pins the exception at the world of the crash: `True` leaves it free. -/
def InitD (X : World → Disk → Prop) (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (ctx : Storage) (cfg : JCfg) (w : World) (p : U64) (u : World) (d : Disk) : Prop :=
  Backed G lo d p ∧ (InvD n G lo home d ∨
    InitTorn (A := A) n home ctx cfg w (copiesView home.partition d) ∧ X u d)

/--
Recovery of the fixed journal: `Inner::init` may crash anywhere and be retried, and on Ok
the journal holds a durable prefix at or above the watermark of the disk. In every world `u`
its run passes through, also a run that never returns, every crash state backs the floor of `e`
and meets the journal invariant, or shows an exception of this run (`InitTorn`) on which
`X u` holds (`InitD`).

Premises. The world is at rest, admits an open of the checkpoint store with room for two
commits (`2 <= n`), and meets `Start`. No reset proviso. Items have a nonzero size. Every
crash state shows the checkpoint entries `e`, and the world meets `R3Open.OpenBytes` for
them: what `Recovery::open` needs of
the bytes of the blobs and of the weak counter the caller created, with the restrictions of the
blob-aligned start. The class `PathEnv` (no field). `Recovery::open` is the generated walk
`R3Open.openLaw_model` and `repair_to` the generated walk `R3R.repairLaw_model`. No checksum
proviso.
No assumed statement about other code: `Supervisor::child` is the runtime model (`child_meta`).
`Writable::recover` is walked on the generated code (`recoverThen_wpv`). What it takes of the
world is proved: `Recovery::open` and `repair_to` hand on what an open of the tail blob needs
(`R3R.OpenTail`, with the id counter of the page cache) and the counts of the writers
(`R3Open.OpenedM`, `R3Open.ClearedM`, `R3R.repair_spec`). The partition names are
distinct by the `format!` texts (`R3Open.partNames_holds`). `X` holds of the exception of each
call that commits, in every world of that call: a stopped reset in `Checkpoint::open` (`hX1`),
the `finish_clear` commit in `Recovery::open` (`hX2`), the commit of `repair_to` (`hX3`).
Outcomes. Ok j: `JSafeOr` up to `InitTorn` (as Err), the checkpoint is a safe
under-estimate of the bytes on disk, and `Recovered`: the end is at or above the loaded
watermark, every crash state has CRC-valid pages for every item below the end, the tail writer
holds the items of the tail blob, an interrupted clear is complete. Err: every crash state
backs the floor of `e` (`floorOf`: its watermark, zero when it records a clear) and one
position `b`, and meets `InvD` at `b`, or shows a stopped reset of a copy of the
store (when `Checkpoint::open` fails) or a torn image that verifies of the `finish_clear`
commit of `Recovery::open` or of the commit of `repair_to`, each on the checkpoint and the
recovery that this run's own calls return (`InitTorn`): an exempt crash state still backs
`b` (`JSafeOr`). Panic: excluded. Crash: the same in the world of the crash. Div:
allowed, where `Writable::recover` diverges (`RecoverLaw` is partial). Every visited world, also
before a divergence: every crash state meets `InitD X` above `floorOf e`. `Checkpoint::open`
owes it by its `wpv` facts, `Recovery::open` by the runs of every oracle tape, `publish` by
`publish_spec` (`PubD` in each crash state), each with its pin.
Restriction: `LawsW.Backed` counts the bytes of a blob from its first item, so the premises
about the writers can hold only for a journal whose start is blob aligned.
-/
theorem init_specX [LawProof.OwnerDropsRun RawBytes.callerOwners] (X : World → Disk → Prop)
    (cfg : JCfg) (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hn : 2 ≤ n) (ctx : Storage) {w : World}
    (ho : (storeContract n).Openable (homeOf cfg.partition) w)
    (hr : Rest (homeOf cfg.partition) w) (hst : Start n G lo (homeOf cfg.partition) w)
    {e : CpEntries} (hbytes : R3Open.OpenBytes (A := A) n G lo (homeOf cfg.partition) cfg e w)
    (he : CrashSafe (fun d => dur n (homeOf cfg.partition) d = e) w)
    (hX1 : (Checkpoint.«open».closure_0 ctx cfg.partition).Always (fun u => ∀ d,
      crashStates u d → StopView (homeOf cfg.partition).partition w
        (copiesView (homeOf cfg.partition).partition d) → X u d) w)
    (hX2 : ∀ (cp : Checkpoint Storage) (w₁ : World),
      ((storeContract n).abs cp.metadata).staged = e →
      (Recovery.«open».closure_0 (A := A) ctx cfg cp none).Always (fun u => ∀ d,
        crashStates u d → OpenTorn n cfg cp w₁ (copiesView (homeOf cfg.partition).partition d) →
          X u d) w₁)
    (hX3 : ∀ (r : Recovery Storage A) (w₂ : World),
      ReadyM n G lo (homeOf cfg.partition) r (18446744073709551615 : U64) w₂ →
      Safe n G lo (homeOf cfg.partition) w₂ →
      (Recovery.repair_to.closure_0 r (18446744073709551615 : U64)).Always (fun u => ∀ d,
        crashStates u d → RepTorn n r (18446744073709551615 : U64) w₂
          (copiesView (homeOf cfg.partition).partition d) → X u d) w₂) :
    wpv (fun u => CrashSafe (InitD (A := A) X n G lo (homeOf cfg.partition) ctx cfg w
        (floorOf e) u) u)
      (Inner.init.closure_0 (A := A) ctx cfg)
      (initPost n G lo (homeOf cfg.partition) ctx cfg (floorOf e) w) w := by
  have hpart : G.part ≠ (homeOf cfg.partition).partition := R3Open.blobs_ne_home hbytes.part
  have hp0 := hst.backed_floor he
  have hopen := R3Open.openLaw_model (A := A) (n := n) (G := G) (lo := lo)
    (home := homeOf cfg.partition)
  have hc : commonware_runtime.Supervisor.child ctx "meta" = pure ctx := child_meta ctx
  have hctx : core.mem.drop_glue ctx = pure () := rfl
  have hcfg : core.mem.drop_glue cfg = pure () := PathEnv.drop_cache cfg.page_cache
  -- `Checkpoint::open` in every visited world, by its `wpv` facts and the pin `hX1`.
  have hAcp : (Checkpoint.«open».closure_0 ctx cfg.partition).Always
      (fun u => CrashSafe (InitD (A := A) X n G lo (homeOf cfg.partition) ctx cfg w (floorOf e) u)
        u) w := by
    have hS := (init_safe_v ctx (homeOf cfg.partition) w ho.1).always
    have hF := (initFrame_store_always n G lo (homeOf cfg.partition) hpart ctx w ho).always
    have hO := (init_opens_v ctx (homeOf cfg.partition) w ho.1 hst.opens).always
    have hA' : ((storeContract n).initF ctx (homeOf cfg.partition)).Always
        (CrashSafe fun d => Backed G lo d (floorOf e) ∧ InvDOr n G lo (homeOf cfg.partition)
          (StopView (homeOf cfg.partition).partition w) d) w :=
      ((hS.and hF).and hO).mono fun _ h d hd =>
        let hj := hst.stop h.1.1.crashSafe h.1.2.1 h.2.2 hp0
        ⟨hj.2 d hd, hj.invDOr d hd⟩
    have hA0 : (Checkpoint.«open».closure_0 ctx cfg.partition).Always
        (CrashSafe fun d => Backed G lo d (floorOf e) ∧ InvDOr n G lo (homeOf cfg.partition)
          (StopView (homeOf cfg.partition).partition w) d) w := by
      unfold Checkpoint.«open».closure_0
      simp only [M.onDrops_pure_bind, M.always_onDrops, M.onDrop_pure_bind, M.always_onDrop,
        Commonware.Std.Fmt.new_display_str,
        core.fmt.Arguments.new, Commonware.Std.Fmt.format_metadata, core.hint.must_use,
        minit_eq (storeContract n), pure_bind, Future.await]
      refine M.always_bind.mpr ⟨hA', fun r w' hr => ?_⟩
      cases r with
      | Ok m => exact M.always_pure.mpr (hA'.result_ok hr)
      | Err e => exact M.always_pure.mpr (hA'.result_ok hr)
    exact (hA0.and hX1).mono fun _ ⟨h0, hx⟩ d hd =>
      ⟨(h0 d hd).1, (h0 d hd).2.imp_right fun ht => ⟨.inl ht, hx d hd ht⟩⟩
  unfold Inner.init.closure_0
  dsimp only
  simp only [M.onDrops_pure_bind, wpv_onDrops, wpv_withDrops, M.onDrop_pure_bind, wpv_onDrop,
    wpv_withDrop, hc, core.ops.deref.Deref.deref,
    pure_bind, open_call, wpv_bind, wpv_await]
  refine wpv_mono ⟨wp_result (wp_and (wp_and (checkpoint_open_all (lo := lo) hpart ctx w ho
    hr) (Metadata.Real.opens_open cfg.partition ctx w ho.1 hst.opens))
    (checkpoint_open_bufs ctx cfg.partition w ho)), hAcp⟩ ?_
    (fun h => h.1.1.1.1.1.1.elim) ?_
    (fun h => h.1.1.1.1.1.1.elim) (fun _ h => h)
  · rintro res w₁ ⟨⟨⟨⟨⟨⟨⟨hopened, hrm⟩, hf, hfr, hcells⟩, hk⟩, hstop⟩, hop₁⟩, hbufs₁⟩, hres₁⟩
    have hV₁ := hAcp.result_ok hres₁
    cases res with
    | Err e =>
      have hold := hstop.1 e rfl
      simp only [Post.bindV_ok, core.ops.try_trait.Try.branch, pure_bind,
        core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
        core.mem.drop_glue_if, ite_true, hcfg, hctx, wpv_pure]
      exact ⟨⟨(hst.stop hold hf hop₁ hp0).mono fun _ h => .inl h, fun j hj => by cases hj⟩, hV₁⟩
    | Ok cp =>
      obtain ⟨hlive, hhome, hidle, hset, d₀, hd₀, hstaged⟩ := hopened
      have hold : Old (dur n (homeOf cfg.partition)) w w₁ :=
        fun d' hd' => ⟨d₀, hd₀, (hset d' hd').trans hstaged⟩
      have hst₁ : Start n G lo (homeOf cfg.partition) w₁ := hst.step hold hf hop₁
      have hcp : CpOpened n (homeOf cfg.partition) cp w₁ :=
        ⟨hlive, hhome, hidle, hset, Nat.le_trans hn (hrm cp rfl)⟩
      have hst0 : ((storeContract n).abs cp.metadata).staged = e := hstaged.trans (he d₀ hd₀)
      have hopn : ∀ w₂, JSafeOr n G lo (homeOf cfg.partition) (OpenTorn n cfg cp w₁)
          (floorOf ((storeContract n).abs cp.metadata).staged) w₂ →
          JSafeOr n G lo (homeOf cfg.partition)
            (InitTorn (A := A) n (homeOf cfg.partition) ctx cfg w) (floorOf e) w₂ :=
        fun _ h => by
          rw [hst0] at h
          exact h.mono fun _ ht => .inr (.inl ⟨ctx, cp, w₁, hc, hres₁, hcp, ht⟩)
      simp only [wpv_withDrops_bind, wpv_withDrops, Post.bindV_ok, core.ops.try_trait.Try.branch,
        pure_bind, recovery_open_call,
        wpv_bind, wpv_await]
      have hJ := R3Open.openReadyJ_of_bytes hbytes ctx hcp hst0 hst₁ (hk cp rfl) hfr hcells.2
        (hbufs₁ cp rfl) hpart (R3Open.partNames_holds cfg.partition).2
      -- `Recovery::open` in every visited world, by the runs of every oracle tape and the
      -- pin `hX2`.
      have hAro0 : (Recovery.«open».closure_0 (A := A) ctx cfg cp none).Always
          (CrashSafe fun d => Backed G lo d (floorOf e) ∧ InvDOr n G lo (homeOf cfg.partition)
            (OpenTorn n cfg cp w₁) d) w₁ := by
        refine always_of_tapes (R := fun _ v => JSafeOr n G lo (homeOf cfg.partition)
          (OpenTorn n cfg cp w₁) (floorOf ((storeContract n).abs cp.metadata).staged) v)
          (fun τ => ?_) (fun _ v h d hd => by
            rw [hst0] at h
            exact ⟨h.2 d hd, h.invDOr d hd⟩) (hk cp rfl).wf
        have hrτ : Rest (homeOf cfg.partition) (w₁.withTape τ) :=
          ⟨⟨(hk cp rfl).rest.idle, ⟨(hk cp rfl).rest.fresh.done, (hk cp rfl).rest.fresh.pending⟩,
            (hk cp rfl).rest.links⟩, (hk cp rfl).wf, (hk cp rfl).out⟩
        have hJτ := R3Open.openReadyJ_of_bytes hbytes ctx
          (R3MainAlways.cpOpened_withTape τ hcp (hk cp rfl).rest.fresh) hst0 hst₁ hrτ
          (fun q hq => Framed.congr (w := w₁) rfl rfl (hfr q hq)) hcells.2
          (Buf.frame (w' := w₁.withTape τ) (hbufs₁ cp rfl) (Buf.keeps_of_cells rfl)).1 hpart
          (R3Open.partNames_holds cfg.partition).2
        have hT : ∀ c, OpenTorn n cfg cp (w₁.withTape τ) c → OpenTorn n cfg cp w₁ c :=
          fun c h => (R3MainAlways.openTorn_withTape τ hlive c).mp h
        exact wp_mono (hopen ctx cfg cp (w₁.withTape τ) hJτ hst₁)
          (fun _ v h => h.1.mono hT) id (fun v h => h.mono hT) id
      have hAro : (Recovery.«open».closure_0 (A := A) ctx cfg cp none).Always
          (fun u => CrashSafe (InitD (A := A) X n G lo (homeOf cfg.partition) ctx cfg w
            (floorOf e) u) u) w₁ :=
        (hAro0.and (hX2 cp w₁ hst0)).mono fun _ ⟨h0, hx⟩ d hd =>
          ⟨(h0 d hd).1, (h0 d hd).2.imp_right fun ht =>
            ⟨.inr (.inl ⟨ctx, cp, w₁, hc, hres₁, hcp, ht⟩), hx d hd ht⟩⟩
      refine wpv_mono ⟨wp_result (hopen ctx cfg cp w₁ hJ hst₁), hAro⟩ ?_ False.elim ?_ False.elim
        (fun _ h => h)
      · rintro res₂ w₂ ⟨⟨hinv₂, hok₂⟩, hres₂⟩
        have hV₂ := hAro.result_ok hres₂
        cases res₂ with
        | Err e =>
          simp only [Post.bindV_ok, pure_bind, core.ops.try_trait.FromResidual.from_residual,
            core.convert.From.from, core.mem.drop_glue_if, Bool.false_eq_true, ite_false,
            wpv_pure]
          exact ⟨⟨hopn w₂ hinv₂, fun j hj => by cases hj⟩, hV₂⟩
        | Ok r =>
          obtain ⟨hs₂, hop, hot₂⟩ := hok₂ r rfl
          have hnb : ¬ r.bounded = true := by rw [hop.unbounded]; decide
          have hready : PubReady n G lo (homeOf cfg.partition)
              (ReadyM n G lo (homeOf cfg.partition)) r
              (18446744073709551615 : U64) w₂ :=
            ⟨hop.ready, hpart, hop.per_blob, fun h => absurd h hnb, fun h => absurd h hnb⟩
          have hopT : Opened n (fun _ _ _ => True) cp r w₂ :=
            { hop with ready := trivial }
          have hT : ∀ x, PubTorn n G lo (homeOf cfg.partition) r (18446744073709551615 : U64)
              w₂ x → InitTorn (A := A) n (homeOf cfg.partition) ctx cfg w x := by
            rintro x (h | ⟨hb, -⟩)
            · exact .inr (.inr ⟨ctx, cp, w₁, r, w₂, hc, hres₁, hres₂, hcp, hopT, h⟩)
            · exact absurd hb hnb
          have hp₂ : CrashSafe (fun d => Backed G lo d (floorOf e)) w₂ := by
            have h := hinv₂.2
            rwa [hst0] at h
          have hle : RInt.toInt (floorOf e) ≤
              RInt.toInt (repairSize r (18446744073709551615 : U64)) := by
            rw [repairSize_max r]
            exact floorOf_le fun x hx => hop.above x (by rw [hst0]; exact hx)
          have hkinv : ∀ w₃, PubKept n G lo (homeOf cfg.partition) r
              (18446744073709551615 : U64) w₂ w₃ →
              JSafeOr n G lo (homeOf cfg.partition)
                (InitTorn (A := A) n (homeOf cfg.partition) ctx cfg w) (floorOf e) w₃ :=
            fun w₃ hk => (hk.1.jSafeOr.mono hT).floor (hk.2 _ hle hp₂)
          -- `PubD` in a crash state gives the floor and the journal invariant up to `InitTorn`.
          have hVp : ∀ v, CrashSafe (PubD X n G lo (homeOf cfg.partition) r
              (18446744073709551615 : U64) w₂ v) v → CrashSafe (InitD (A := A) X n G lo
                (homeOf cfg.partition) ctx cfg w (floorOf e) v) v := by
            intro v hv d hd
            obtain ⟨⟨b, hbk, hor⟩, -, hbelow⟩ := hv d hd
            refine ⟨hbelow _ hle hp₂, ?_⟩
            rcases hor with ⟨ho', hwm⟩ | ⟨hT', hx⟩
            · exact .inl ⟨ho', .inl ⟨b, hwm, hbk⟩⟩
            · exact .inr ⟨hT _ hT', hx⟩
          have hpub := publish_specX X hA r _ hready hop.unbounded hs₂ hot₂
            (hX3 r w₂ hready.ready hs₂)
          simp only [Post.bindV_ok, pure_bind, publish_call, wpv_bind, wpv_withDrops_bind,
            wpv_withDrops, wpv_await]
          refine wpv_mono (Metadata.Real.wpv_mono_v hpub (Q' := { pubPost n G lo
              (homeOf cfg.partition) r (18446744073709551615 : U64) w₂ with
                ok := fun res w' => (pubPost n G lo (homeOf cfg.partition) r
                  (18446744073709551615 : U64) w₂).ok res w' ∧
                  CrashSafe (PubD X n G lo (homeOf cfg.partition) r
                    (18446744073709551615 : U64) w₂ w') w' })
              (fun _ _ h hv => ⟨h, hv⟩) id (fun _ h => h) id) ?_ False.elim
            ?_ (fun _ => trivial) hVp
          · rintro res₃ w₃ ⟨⟨hk₃, hpub⟩, hv₃⟩
            simp only [Post.bindV_ok, wpv_pure]
            refine ⟨⟨hkinv w₃ hk₃, fun j hj => ⟨?_, d₀, hd₀, ?_⟩⟩, hVp w₃ hv₃⟩
            · have hp := hpub j hj
              obtain ⟨m, hm, -, hle, -, -⟩ := hp.wm
              refine ⟨⟨repairSize r (18446744073709551615 : U64), fun d hd x hx => ?_, hp.backed⟩,
                hp.opens⟩
              rw [hp.settled d hd, hm] at hx
              cases hx
              exact hle
            have hp := hpub j hj
            have hend : j.bounds.«end» = r.bounds.«end» := by
              rw [hp.bounds]
              exact repairSize_max r
            obtain ⟨m, hm, hbar, hle, -, -⟩ := hp.wm
            refine ⟨hp.rest, hp.live, hp.home_eq, hp.settled, ?_, ?_, ⟨m, hm, hbar, ?_⟩, ?_,
              ?_, ?_, ?_, hp.keys (hop.keys (by rw [hst0]; exact hbytes.keys)), hp.apart,
              hp.opens, ?_⟩
            · rw [hend, hp.per_blob, ← repairSize_max r]
              exact hp.holds
            · rw [hend, ← repairSize_max r]
              exact hp.backed
            · rw [hend, ← repairSize_max r]
              exact hle
            · rw [hp.clear_eq]
              exact hop.no_clear
            · intro x hx
              rw [hend]
              exact hop.above x (by rw [hstaged]; exact hx)
            · intro t ht
              have hb := hop.cleared t (by rw [hstaged]; exact ht)
              rw [hp.bounds, repairSize_max r, hb]
            · have h1 := hrm cp rfl
              have h2 := hop.room
              have h3 := hp.room
              omega
            · obtain ⟨_, hR⟩ := hop.ready
              rw [hp.per_blob]
              exact hR.per_blob.symm
          · intro w₃ hk₃
            exact hkinv w₃ hk₃
      · intro w₂ hinv₂
        exact hopn w₂ hinv₂
  · rintro w₁ ⟨⟨⟨⟨⟨⟨hcr, -⟩, hf, -⟩, -⟩, hstop⟩, hop₁⟩, -⟩
    exact (hst.stop hstop hf hop₁ hp0).mono fun _ h => .inl h

/--
`init_specX` with the exception free: in every world the run passes through, every crash state
backs the floor of `e` and meets the journal invariant up to `InitTorn`.

Premises and outcomes: those of `init_specX`, with no pin.
-/
theorem init_spec [LawProof.OwnerDropsRun RawBytes.callerOwners] (cfg : JCfg)
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hn : 2 ≤ n) (ctx : Storage) {w : World}
    (ho : (storeContract n).Openable (homeOf cfg.partition) w)
    (hr : Rest (homeOf cfg.partition) w) (hst : Start n G lo (homeOf cfg.partition) w)
    {e : CpEntries} (hbytes : R3Open.OpenBytes (A := A) n G lo (homeOf cfg.partition) cfg e w)
    (he : CrashSafe (fun d => dur n (homeOf cfg.partition) d = e) w) :
    wpv (CrashSafe fun d => Backed G lo d (floorOf e) ∧ InvDOr n G lo (homeOf cfg.partition)
        (InitTorn (A := A) n (homeOf cfg.partition) ctx cfg w) d)
      (Inner.init.closure_0 (A := A) ctx cfg)
      (initPost n G lo (homeOf cfg.partition) ctx cfg (floorOf e) w) w :=
  wpv_mono (init_specX (fun _ _ => True) cfg hA hn ctx ho hr hst hbytes he
      (fun _ _ _ _ _ => trivial) (fun _ _ _ _ _ _ _ _ => trivial)
      (fun _ _ _ _ _ _ _ _ _ => trivial))
    (fun _ _ h => h) id (fun _ h => h) id
    (fun _ h d hd => ⟨(h d hd).1, (h d hd).2.imp_right fun ht => ht.1⟩)

end init

end Commonware.Proofs.FixedJournal.R3Pub
