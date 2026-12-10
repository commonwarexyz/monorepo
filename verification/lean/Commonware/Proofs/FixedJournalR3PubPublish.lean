import Commonware.Proofs.JournalFields
import Commonware.Proofs.FixedJournalR3PubSync
import Commonware.Proofs.FixedJournalR3RepairAnchor

/-!
# `Recovery::publish` at the model storage

`Recovery::publish` of `storage/src/journal/contiguous/fixed.rs` on its generated body, at
the model storage `Storage` with the checkpoint store of `storeContract n`:

```text
 repair_to               RepairLaw: the statement of its owner, one named premise
 Writable::recover       RecoverLaw (proved: recoverLaw_of_debug), with the error exit of
                         publish
 checkpoint.persist      bounded open only: the selected end becomes the watermark
 Inner::from_blobs       an equation: the barrier starts at the staged watermark
```

Wherever `publish` stops the checkpoint is a safe under-estimate of the bytes on disk, except
in a crash state that shows a torn image that verifies of the commit of `repair_to` or of its
own `persist`, and no backing below the retained size is lost (`publish_order`). On Ok the journal meets
`Published` (`publish_spec`). `RepairLaw` is the statement of `repair_to` that `publish`
uses. `R3R.repairLaw_model` proves it at the model storage, and
`FixedJournalR3Main.lean` composes the two.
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
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.journal.durability (Barrier)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-- The journal `Inner::from_blobs` builds when the checkpoint stages watermark `m`. -/
def builtJournal (blobs : Writable Storage) (cp : Checkpoint Storage)
    (bounds : core.ops.range.Range U64) (ipb : core.num.nonzero.NonZero U64) (m : U64) :
    Inner Storage A :=
  Inner.make blobs cp bounds ipb.val ipb.ne ⟨m, none⟩

/--
`Inner::from_blobs` on its generated body, for a checkpoint that stages a watermark: it has
no effect, does not panic, and the barrier starts at that watermark with nothing pending.
-/
theorem from_blobs_eq
    (blobs : Writable Storage) (cp : Checkpoint Storage)
    (bounds : core.ops.range.Range U64) (ipb : core.num.nonzero.NonZero U64) {m : U64}
    (hv : (storeContract n).Valid cp.metadata)
    (hwm : wmOf ((storeContract n).abs cp.metadata).staged = some m) :
    Inner.from_blobs (A := A) blobs cp bounds ipb Commonware.Erased.mk =
      pure (builtJournal blobs cp bounds ipb m) := by
  unfold Inner.from_blobs builtJournal
  simp only [watermark_eq (storeContract n) _ hv, hwm, pure_bind, core.option.Option.expect,
    new_eq, alloc.rcs.arc.Arc_Global.new_eq]
  -- The items per blob come from `ipb`, as it is or through `NonZero::get`.
  try simp only [core.num.nonzero.NonZero.get, pure_bind]

/--
What `Writable::recover` needs of the map of writers `p` for the tail blob `tail` of a repair
to `size`. The writer of the tail holds exactly the bytes of the items below `size`, or the
tail has no writer and holds none of those items (`R3R.TailSz`). The map has fewer than
`2^57` entries, so `Vec::with_capacity(pending.len())` of 40-byte `Handle<()>` values stays
within `isize::MAX` bytes.
-/
structure TailExact (G : Geom) (p : FixedRecovery.Pending Storage) (tail size : U64) : Prop where
  size : R3R.TailSz G tail size p.entries
  len : p.entries.length < 2 ^ 57

section pub

variable [PathEnv] [commonware_codec.codec.FixedSize A]

/--
What `publish` needs of the recovery `r'` that `repair_to r max_size` returns in world `w'`.
The world is at rest. The bounds end at the retained size. The checkpoint is usable, stages
a watermark, namely the recovered one capped at the retained size, and every crash state
shows what it stages. The clear target is untouched. The writers are ready for
`Writable::recover` and every crash state backs the retained size (`Tailed`), the tail writer
holds exactly the bytes of the tail blob below the retained size (`TailExact`). The writers can
drop one after another (`R3R.WApart`), and their count cells and the cells their handles
reach are no cells of the buffers of the checkpoint store (`R3R.CountsOut`). The keys of the
map ascend, as the keys of a `BTreeMap` do.
-/
structure RepairDone
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (r : Recovery Storage A) (max_size : U64) (r' : Recovery Storage A) (w' : World) : Prop where
  rest : Rest home w'
  bounds : r'.bounds = ⟨r.bounds.start, repairSize r max_size⟩
  cfg_eq : r'.cfg = r.cfg
  bounded : r'.bounded = r.bounded
  live : (storeContract n).Live r'.checkpoint.metadata w'
  home_eq : ((storeContract n).abs r'.checkpoint.metadata).home = home
  room : ((storeContract n).abs r.checkpoint.metadata).headroom ≤
    ((storeContract n).abs r'.checkpoint.metadata).headroom + 1
  wm : wmOf ((storeContract n).abs r'.checkpoint.metadata).staged = some (repairWm r max_size)
  clear_eq : clearOf ((storeContract n).abs r'.checkpoint.metadata).staged =
    clearOf ((storeContract n).abs r.checkpoint.metadata).staged
  settled : CrashSafe
    (fun d => dur n home d = ((storeContract n).abs r'.checkpoint.metadata).staged) w'
  tailed : Tailed G lo r'.partition r'.pending
    (blobOf (repairSize r max_size) r.cfg.items_per_blob.val) (repairSize r max_size) w'
  exact : TailExact G r'.pending (blobOf (repairSize r max_size) r.cfg.items_per_blob.val)
    (repairSize r max_size)
  counts : R3R.WApart r'.pending.entries w'
  store_out : R3R.CountsOut n r'.checkpoint r'.pending.entries w'
  sorted : (r'.pending.entries.map Prod.fst).Pairwise (· < ·)
  keys : CpKeys ((storeContract n).abs r.checkpoint.metadata).staged →
    CpKeys ((storeContract n).abs r'.checkpoint.metadata).staged

/-- The copies of a torn image that verifies of the commit of `repair_to` on `r`: `persist`
of the start and the repair watermark on the checkpoint of `r`, over the copies it keeps in
`w`, the world of the call. -/
def RepTorn
    (n : Nat) (r : Recovery Storage A) (max_size : U64) (w : World)
    (c : Bytes × Bytes) : Prop :=
  TornView (persistS (storeContract n) r.checkpoint r.cfg.items_per_blob.val
    r.bounds.start (repairWm r max_size)).metadata w c

/--
The statement of `Recovery::repair_to` that `publish` uses, for the precondition `Ready`.
Wherever the call stops the checkpoint is a safe under-estimate, except in a crash state that
shows a torn image of its commit that verifies (`RepTorn`), every crash state, exempt or not,
backs the retained size (the floor), and no backing below the retained size was lost. On Ok
the checkpoint is a safe under-estimate, the returned recovery meets `RepairDone`, and when the
open of the tail blob had what it needs at the start (`R3R.OpenTail`), it still has. Proved at
the model storage by `R3R.repairLaw_model` for `Ready := R3R.ReadyM`.
-/
def RepairLaw
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (Ready : Recovery Storage A → U64 → World → Prop) : Prop :=
  ∀ (r : Recovery Storage A) (max_size : U64) (w : World), Ready r max_size w →
    Safe n G lo home w →
    wp (Recovery.repair_to.closure_0 r max_size)
      { ok := fun res w' => (SafeOr n G lo home (RepTorn n r max_size w)
            (repairSize r max_size) w' ∧
            BackedKeptBelow (Backed G lo) (repairSize r max_size) w w') ∧
          ∀ r', res = .Ok r' → Safe n G lo home w' ∧ RepairDone n G lo home r max_size r' w' ∧
            (R3R.OpenTail G r.partition r.pending
                (blobOf (repairSize r max_size) r.cfg.items_per_blob.val) w →
              R3R.OpenTail G r'.partition r'.pending
                (blobOf (repairSize r max_size) r.cfg.items_per_blob.val) w')
        crash := fun w' =>
          SafeOr n G lo home (RepTorn n r max_size w) (repairSize r max_size) w' ∧
          BackedKeptBelow (Backed G lo) (repairSize r max_size) w w' } w

omit [PathEnv] [commonware_codec.codec.FixedSize A] in
/-- `Checkpoint::persist` keeps what a blob set of another partition holds, from a world at
rest: the commit writes the two blobs of the store only, and changes no cell of the blob set
when the store and the blob set are apart (`Model.Apart`). The checkpoint an Ok returns is
apart from the blob set. -/
theorem persist_holds
    (hpart : G.part ≠ home.partition) (cp : Checkpoint Storage)
    (ipb b wm : U64) {w : World} (hlive : (storeContract n).Live cp.metadata w)
    (hhome : ((storeContract n).abs cp.metadata).home = home)
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b wm).metadata)
    (hr : Rest home w) {tl : Nat} {blobs : Writable Storage} {e k : U64}
    (hh : Holds G tl blobs e k w) (hap : Model.Apart cp.metadata blobs w) :
    wp (Checkpoint.persist.closure_0 cp ipb b wm)
      { ok := fun r w' => Holds G tl blobs e k w' ∧
          ∀ c, r = .Ok c → Model.Apart c.metadata blobs w'
        panic := True, crash := fun _ => True, div := True } w := by
  rw [persist_eq (storeContract n) _ _ _ _ ((storeContract n).valid_of_live _ _ hlive)]
  exact Model.commit_holds_cp hpart (staged_persistS (storeContract n) cp ipb b wm)
    hlive hhome hroom hfit hr hh (hap.congr (Model.handles_persistS (n := n) cp ipb b wm))

/--
What a caller of `publish` must hold. `Ready` is the precondition of `repair_to`. The blob
partition is not the partition of the store. `items_per_blob` is not zero. For a bounded
open the checkpoint has room for the commit of `repair_to` and one more, and the entries of
the second commit fit one page of the store (`Fits`).
-/
structure PubReady
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (Ready : Recovery Storage A → U64 → World → Prop) (r : Recovery Storage A)
    (max_size : U64) (w : World) : Prop where
  ready : Ready r max_size w
  part : G.part ≠ home.partition
  per_blob : RInt.toInt r.cfg.items_per_blob.val ≠ 0
  room : r.bounded = true → 2 ≤ ((storeContract n).abs r.checkpoint.metadata).headroom
  fits : r.bounded = true → ∀ r' w', RepairDone n G lo home r max_size r' w' →
    (storeContract n).Fits (persistS (storeContract n) r'.checkpoint
      r.cfg.items_per_blob.val r.bounds.start (repairSize r max_size)).metadata

/--
The journal `j` that `publish` returns in world `w'`. The world is at rest. The bounds end
at the retained size, the tail writer holds every item of the tail blob below it (`Holds`),
and every crash state has CRC-valid pages for every item below it (`backed`). The checkpoint
is usable and every crash state shows what it stages. The staged watermark `m` is where the
barrier starts and is at most the retained size. A bounded open has `m` equal to the
retained size. The clear target is untouched. Every crash state reopens the store. The
publish used at most one commit of the room of the store, keeps the staged keys to 1, 2 and 3
when the recovery's do, and the store is apart from the blob set.
-/
structure Published
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (r : Recovery Storage A) (max_size : U64) (j : Inner Storage A) (w' : World) : Prop where
  rest : Rest home w'
  bounds : j.bounds = ⟨r.bounds.start, repairSize r max_size⟩
  per_blob : j.perBlob = r.cfg.items_per_blob.val
  live : (storeContract n).Live j.checkpoint.metadata w'
  home_eq : ((storeContract n).abs j.checkpoint.metadata).home = home
  settled : CrashSafe
    (fun d => dur n home d = ((storeContract n).abs j.checkpoint.metadata).staged) w'
  holds : Holds G (blobOf (repairSize r max_size) r.cfg.items_per_blob.val).toNat j.blobs
    (repairSize r max_size) (repairSize r max_size) w'
  backed : CrashSafe (fun d => Backed G lo d (repairSize r max_size)) w'
  wm : ∃ m : U64, wmOf ((storeContract n).abs j.checkpoint.metadata).staged = some m ∧
    j.barrier = ⟨m, none⟩ ∧ RInt.toInt m ≤ RInt.toInt (repairSize r max_size) ∧
    (r.bounded = true → m = repairSize r max_size) ∧
    (r.bounded = false → m = repairWm r max_size)
  clear_eq : clearOf ((storeContract n).abs j.checkpoint.metadata).staged =
    clearOf ((storeContract n).abs r.checkpoint.metadata).staged
  opens : CrashSafe (Opens home.partition) w'
  room : ((storeContract n).abs r.checkpoint.metadata).headroom ≤
    ((storeContract n).abs j.checkpoint.metadata).headroom + 1
  keys : CpKeys ((storeContract n).abs r.checkpoint.metadata).staged →
    CpKeys ((storeContract n).abs j.checkpoint.metadata).staged
  apart : Model.Apart j.checkpoint.metadata j.blobs w'

omit [PathEnv] in
theorem repair_to_call (r : Recovery Storage A) (max_size : U64) :
    Recovery.repair_to r max_size = pure (Recovery.repair_to.closure_0 r max_size) := rfl

omit [PathEnv] [commonware_codec.codec.FixedSize A] in
theorem recover_call (part : Partition Storage) (p : FixedRecovery.Pending Storage)
    (tail : U64) :
    Writable.recover part p tail = pure (Writable.recover.closure_0 part p tail) := rfl

/-- The copies of a torn image that verifies of a commit of `publish`: the commit of `repair_to`
(`RepTorn`, over the copies of the world `w` of the call), or the `persist` of a bounded open,
on the recovery `r'` that `repair_to` of this call returned in `w₁` (its result from `w`),
over the copies of `w₁`. -/
def PubTorn
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (r : Recovery Storage A)
    (max_size : U64) (w : World) (c : Bytes × Bytes) : Prop :=
  RepTorn n r max_size w c ∨
    r.bounded = true ∧ ∃ r' w₁,
      (Recovery.repair_to.closure_0 r max_size).result w = .ok (.Ok r') w₁ ∧
      RepairDone n G lo home r max_size r' w₁ ∧
      TornView (persistS (storeContract n) r'.checkpoint r.cfg.items_per_blob.val
        r.bounds.start (repairSize r max_size)).metadata w₁ c

/-- What `publish` keeps wherever it stops: the checkpoint is a safe under-estimate of the
bytes on disk except at a torn image of one of its commits that verifies (`PubTorn`), and no
backing below the retained size was lost: every crash state backs the retained size. -/
def PubKept
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (r : Recovery Storage A)
    (max_size : U64) (w w' : World) : Prop :=
  SafeOr n G lo home (PubTorn n G lo home r max_size w) (repairSize r max_size) w' ∧
    BackedKeptBelow (Backed G lo) (repairSize r max_size) w w'

omit [PathEnv] in
/-- A step that writes nothing keeps `PubKept`. -/
theorem PubKept.step
    {r : Recovery Storage A} {max_size : U64} {w w₂ w₃ : World}
    (h : PubKept n G lo home r max_size w w₂)
    (hs : QuietStep home (Backed G lo) w₂ w₃) :
    PubKept n G lo home r max_size w w₃ :=
  ⟨h.1.step hs, fun m hm hb => hs.2 m (h.2 m hm hb)⟩

omit [PathEnv] in
/-- After the repair returned in `w₁`, whose crash states reopen the store: old checkpoint
copies of `w₁` and the backing of the retained size give `PubKept`, with the staged
watermark of the repair as the bound. -/
theorem RepairDone.kept
    {r r' : Recovery Storage A} {max_size : U64} {w w₁ w' : World}
    (hd : RepairDone n G lo home r max_size r' w₁) (hop : CrashSafe (Opens home.partition) w₁)
    (hold : Old (copiesView home.partition) w₁ w')
    (hbk : CrashSafe (fun d => Backed G lo d (repairSize r max_size)) w') :
    PubKept n G lo home r max_size w w' := by
  have hle : RInt.toInt (repairWm r max_size) ≤ RInt.toInt (repairSize r max_size) := by
    unfold repairWm
    rw [toInt_umin]
    exact Int.min_le_right _ _
  refine ⟨Safe.or ⟨⟨repairWm r max_size, ?_, backed_mono hbk hle⟩, hold.copies_opens hop⟩ _
    hbk, backedKeptBelow_of hbk⟩
  refine Old.crashSafe (P := fun e => WmLe e (repairWm r max_size)) hold.copies_durable
    fun d hc => ?_
  show WmLe (dur n home d) (repairWm r max_size)
  rw [hd.settled d hc]
  intro x hx
  rw [hd.wm] at hx
  cases hx
  exact Int.le_refl _

/-- The postcondition of `publish`: `PubKept` wherever it stops, and `Published` on Ok. It
may diverge where `Writable::recover` may (`recoverApartPost`). -/
def pubPost
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (r : Recovery Storage A)
    (max_size : U64) (w : World) : Post (core.result.Result (Inner Storage A) JError) where
  ok res w' := PubKept n G lo home r max_size w w' ∧
    ∀ j, res = .Ok j → Published n G lo home r max_size j w'
  crash w' := PubKept n G lo home r max_size w w'
  div := True

omit [PathEnv] in
theorem publish_call (r : Recovery Storage A) (max_size : U64) :
    Recovery.publish r max_size = pure (Recovery.publish.closure_0 r max_size) := rfl

end pub

end Commonware.Proofs.FixedJournal.R3Pub
