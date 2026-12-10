import Commonware.Proofs.Glue.JournalModelSync
import Commonware.Proofs.MetadataRealStore
import Commonware.Proofs.FixedRecoveryFill
import Commonware.Proofs.FixedJournalRepairEnv
import Commonware.Runtime.BusyFrameLaws

/-!
# Publication of a recovered fixed journal at the model storage: vocabulary

`Recovery::sync`, `Recovery::publish` and `Inner::init` of
`storage/src/journal/contiguous/fixed.rs` are proved on their generated bodies at the model
storage `Storage`, with the checkpoint store of `storeContract n` and the backing in bytes
`LawsW.Backed G lo`. This file holds what the three walks share.

```text
 Safe, CommitOrder        the invariant of checkpoint.rs and ordering claim (a), with algebra
 WrOf                     a recovering writer is the writer of blob b and made D bytes durable
 Pend, Tailed             the recovered writers before a sync and after a repair
 recoverThen, recoverPost Writable::recover with the error exit of publish, and what it leaves
```

Every law has two relations: one for a return, which hands back a world at rest in which the
store handles opened with `home` stay usable, and one for a crash, which speaks about crash
states only. The first half of `Recovery::sync_pending` is proved from the law of
`try_join_all` on the sync futures (`pendingSyncs_of_join`, FixedJournalR3PubPending.lean).
The law of `Writable::recover` is `RecoverLaw` (`FixedJournalR3PubRecover.lean`, proved by
`recoverLaw_of_debug`): its premises name facts of the repair walk.

Restriction: `LawsW.Backed` counts the bytes of a blob from its first item. `Pend` and
`Tailed` ask a writer to hold those bytes, so they can hold only for a journal whose start
is blob aligned (`backed_midblob` in `FixedJournalR3Reboot.lean`).
-/

namespace Commonware.Proofs.Journal

section vocabulary

open Commonware Commonware.Runtime
open commonware_storage.journal.contiguous.fixed (Recovery)

variable {E A : Type} [commonware_runtime.Storage E]

/-- The postcondition "the relation holds wherever the call stops, and it does stop". -/
def orderPost {α : Type} (R : World → Prop) : Post α where
  ok _ w' := R w'
  crash w' := R w'

/-- Backing below `size` that every crash state of `w` has, every crash state of `w'` has. -/
def BackedKeptBelow (Backed : Disk → U64 → Prop) (size : U64) (w w' : World) : Prop :=
  ∀ n, RInt.toInt n ≤ RInt.toInt size → CrashSafe (fun d => Backed d n) w →
    CrashSafe (fun d => Backed d n) w'

/-- The retained size of a repair: the recovered end capped at `max_size`. -/
def repairSize (r : Recovery E A) (max_size : U64) : U64 :=
  if RInt.toInt r.bounds.end ≤ RInt.toInt max_size then r.bounds.end else max_size

/-- The watermark a repair persists: the recovered watermark capped at the retained size. -/
def repairWm (r : Recovery E A) (max_size : U64) : U64 :=
  FixedRecovery.umin r.watermark (repairSize r max_size)

end vocabulary

end Commonware.Proofs.Journal

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked)
open Commonware.Proofs.Journal.Model (Rest Backed Holds)
open Commonware.Proofs.PagedInv (PathEnv)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

/-- The configuration of a fixed journal. -/
abbrev JCfg := commonware_storage.journal.contiguous.fixed.Config

/-- `commonware_runtime::Error`. -/
abbrev RErr := commonware_runtime.Error

/-- The durable checkpoint entries of disk `d` under `home`, at `storeContract n`. -/
noncomputable abbrev dur
    (n : Nat) (home : Config Unit) : Disk → CpEntries :=
  (storeContract n).durable home

variable {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-! ## The checkpoint is a safe under-estimate -/

/--
The checkpoint is a safe under-estimate of the blobs in every crash state: some position is
at least every durable watermark and every crash state holds CRC-valid pages for every item
below it. `checkpoint.rs`: "recovery may find more durable data than the checkpoint claims,
never less." And every crash state reopens the checkpoint store: `Metadata::init` does not
return `Error::Corruption` (`Opens`), so the durable watermark is what a reopen loads.
-/
def Safe
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (w : World) : Prop :=
  (∃ b : U64, CrashSafe (fun d => WmLe (dur n home d) b) w ∧
    CrashSafe (fun d => Backed G lo d b) w) ∧ CrashSafe (Opens home.partition) w

/-- Backing in every crash state gives backing below every smaller position. -/
theorem backed_mono {m k : U64} {w : World} (h : CrashSafe (fun d => Backed G lo d k) w)
    (hmk : RInt.toInt m ≤ RInt.toInt k) : CrashSafe (fun d => Backed G lo d m) w :=
  fun d hd => (h d hd).mono (by simpa [toInt_eq_toNat] using hmk)

/-- Backing below `k` in every crash state of `w'` keeps all backing below `k`. -/
theorem backedKeptBelow_of {k : U64} {w w' : World}
    (h : CrashSafe (fun d => Backed G lo d k) w') : BackedKeptBelow (Backed G lo) k w w' :=
  fun _ hm _ => backed_mono h hm

/-- A quiet step keeps the checkpoint a safe under-estimate. -/
theorem Safe.step
    {w w' : World} (hs : Safe n G lo home w)
    (h : QuietStep home (Backed G lo) w w') : Safe n G lo home w' := by
  obtain ⟨⟨b, hwm, hbk⟩, hop⟩ := hs
  exact ⟨⟨b, Old.crashSafe (P := fun e => WmLe e b) (h.old (N := n)) hwm, h.2 b hbk⟩,
    h.1.copies_opens hop⟩

/--
A commit keeps the checkpoint a safe under-estimate when the watermark it writes is backed
by every crash state before it starts, it loses no backing and every crash state after it
reopens the store.
-/
theorem Safe.commit
    {w w' : World} {new : CpEntries} {e : U64} (hs : Safe n G lo home w)
    (hback : CrashSafe (fun d => Backed G lo d e) w) (hc : OldOrNew (dur n home) w w' new)
    (hnew : wmOf new = some e) (hf : BackedKept (Backed G lo) w w')
    (hop : CrashSafe (Opens home.partition) w') : Safe n G lo home w' := by
  refine ⟨?_, hop⟩
  obtain ⟨⟨b, hwm, hbk⟩, -⟩ := hs
  by_cases hle : RInt.toInt b ≤ RInt.toInt e
  · refine ⟨e, ?_, hf e hback⟩
    refine OldOrNew.crashSafe (P := fun x => WmLe x e) hc (fun d hd => (hwm d hd).mono hle) ?_
    intro x hx
    rw [hnew] at hx
    cases hx
    exact Int.le_refl _
  · refine ⟨b, ?_, hf b hbk⟩
    refine OldOrNew.crashSafe (P := fun x => WmLe x b) hc hwm ?_
    intro x hx
    rw [hnew] at hx
    cases hx
    omega

/-! ## The torn image of a commit

The real store meets old-or-new for a commit only up to a checksum collision: a crash can
leave on the target blob a torn image of the commit whose checksum verifies
(`(storeContract n).Torn s w d`). A reopen of such a disk can fail with
`Error::Corruption` (the image does not decode), load the old entries (the image has a lower
version than the copy at the cursor), or load entries that are neither old nor new, with any
watermark (the image wins). The statements below keep this case in their conclusions. `T` is
a predicate on the two checkpoint copies of a crash state: the crash states whose copies
satisfy it are exempt from the claim. Each commit adds its own exception, named by the handle
of the commit and the world whose copies it replaces, which is the world of the call that
contains the commit.

```text
 TornView s w c   the copies c of a crash state: the target copy of the next commit of the
                  store handle s is a torn image of it that verifies, is neither copy and is
                  chosen at reopen, the other copy is the one s keeps in w (the commit does
                  not write it)
 SafeOr T p       Safe, except at crash states whose copies satisfy T: those need not
                  reopen and their watermark is not bounded. Backing is not exempt: every
                  crash state backs the position of Safe and the floor p
```

A crash state is exempt by its own copies, never by the entries a reopen loads. So a crash
state that `TornView s w` exempts differs from an old crash state of the commit in the target
copy only: the copy at the cursor is the one the handle keeps. Under `SafeOr`, and under
`R3Pub.JSafeOr` of recovery, the blobs of an exempt crash state back the same position as
in every other crash state (`JSafeOr.backed_wm`) and the floor named from the world before
the step. The per-disk `JCrash` claims nothing of an exempt crash state, its blobs included:
`R3Main.JCrashAbove` adds the floor. A disk whose copies both fail validation is never
exempt (`tornView_short`).
-/

/-- The copies `c` (copy 0, copy 1) show the exception of the next commit of the store handle
`s`, over the copies `s` keeps in `w`: the target copy is a torn image of the commit that
passes the checksum test and is neither the old nor the new copy, the other copy is the one
`s` keeps, and the torn image decides a reopen: it does not decode, or it wins the version
race (`TakesReopen`). At the copies of a crash disk it is the exception of the store contract
at that disk (`tornView_iff`). -/
def TornView (s : Store) (w : World) (c : Bytes × Bytes) : Prop :=
  Collides (oldBytes w s._0) (newBytes s._0) (copyIn c (tgt s._0)) ∧
    copyIn c (1 - tgt s._0) = copiesOf w s._0 (1 - tgt s._0) ∧
    TakesReopen (tgt s._0) (copyIn c (tgt s._0)) (copyIn c (1 - tgt s._0))

/-- `Safe` up to the copies `T`, above the floor `p`: some position is at least the durable
watermark of every crash state whose copies do not satisfy `T`, every crash state backs it,
every crash state whose copies do not satisfy `T` reopens the store, and every crash state,
exempt or not, backs `p`. Each statement names `p` from the world before its step: a
position that every crash state backed there. So an exempt crash state loses what its
checkpoint copies show, never the items below `p`. -/
def SafeOr
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (T : Bytes × Bytes → Prop)
    (p : U64) (w : World) : Prop :=
  (∃ b : U64, CrashSafe (fun d => WmLe (dur n home d) b ∨ T (copiesView home.partition d)) w ∧
    CrashSafe (fun d => Backed G lo d b) w) ∧
    CrashSafe (fun d => Opens home.partition d ∨ T (copiesView home.partition d)) w ∧
    CrashSafe (fun d => Backed G lo d p) w

/-- Every disk backs position zero: no item lies below it. -/
theorem backed_zero (d : Disk) : Backed G lo d 0 :=
  fun _ _ hlt => absurd hlt (by simp)

theorem Safe.or
    {w : World} {p : U64} (h : Safe n G lo home w) (T : Bytes × Bytes → Prop)
    (hp : CrashSafe (fun d => Backed G lo d p) w) : SafeOr n G lo home T p w :=
  let ⟨⟨b, hwm, hbk⟩, hop⟩ := h
  ⟨⟨b, fun d hd => .inl (hwm d hd), hbk⟩, fun d hd => .inl (hop d hd), hp⟩

theorem SafeOr.mono
    {T T' : Bytes × Bytes → Prop} {p : U64} {w : World}
    (h : SafeOr n G lo home T p w) (hT : ∀ e, T e → T' e) : SafeOr n G lo home T' p w :=
  let ⟨⟨b, hwm, hbk⟩, hop, hp⟩ := h
  ⟨⟨b, fun d hd => (hwm d hd).imp_right (hT _), hbk⟩, fun d hd => (hop d hd).imp_right (hT _),
    hp⟩

/-- Any other floor that every crash state backs serves as well. -/
theorem SafeOr.floor
    {T : Bytes × Bytes → Prop} {p q : U64} {w : World}
    (h : SafeOr n G lo home T p w) (hq : CrashSafe (fun d => Backed G lo d q) w) :
    SafeOr n G lo home T q w :=
  ⟨h.1, h.2.1, hq⟩

/-- Without an exempt view `SafeOr` is `Safe`. -/
theorem SafeOr.safe
    {p : U64} {w : World} (h : SafeOr n G lo home (fun _ => False) p w) :
    Safe n G lo home w :=
  let ⟨⟨b, hwm, hbk⟩, hop, _⟩ := h
  ⟨⟨b, fun d hd => (hwm d hd).elim id False.elim, hbk⟩, fun d hd => (hop d hd).elim id False.elim⟩

/-- A quiet step keeps `SafeOr`. -/
theorem SafeOr.step
    {T : Bytes × Bytes → Prop} {p : U64} {w w' : World}
    (hs : SafeOr n G lo home T p w) (h : QuietStep home (Backed G lo) w w') :
    SafeOr n G lo home T p w' := by
  obtain ⟨⟨b, hwm, hbk⟩, hop, hp⟩ := hs
  exact ⟨⟨b, h.1.copies_or (P := fun e => WmLe e b) hwm, h.2 b hbk⟩,
    h.1.copies_opensOr hop, h.2 p hp⟩

/-- A commit from a world where the checkpoint is a safe under-estimate keeps it one up to the
commit's own exception, when the watermark it writes is backed by every crash state before it
starts, it loses no backing, and every crash state after it reopens the store or shows the
exception. The floor is any position every crash state backs before the commit. -/
theorem Safe.commitOr
    {T' : Bytes × Bytes → Prop} {w w' : World} {new : CpEntries} {e p : U64}
    (hs : Safe n G lo home w) (hback : CrashSafe (fun d => Backed G lo d e) w)
    (hc : OldOrNewOr (dur n home) w w' new fun d => T' (copiesView home.partition d))
    (hnew : wmOf new = some e) (hf : BackedKept (Backed G lo) w w')
    (hop : CrashSafe (fun d => Opens home.partition d ∨ T' (copiesView home.partition d)) w')
    (hp : CrashSafe (fun d => Backed G lo d p) w) :
    SafeOr n G lo home T' p w' := by
  refine ⟨?_, hop, hf p hp⟩
  obtain ⟨⟨b, hwm, hbk⟩, -⟩ := hs
  have hgo : ∀ c : U64, CrashSafe (fun d => WmLe (dur n home d) c) w → WmLe new c →
      CrashSafe (fun d => WmLe (dur n home d) c ∨ T' (copiesView home.partition d)) w' :=
    fun c hc' hn => hc.crashSafe (P := fun x => WmLe x c) hc' hn
  by_cases hle : RInt.toInt b ≤ RInt.toInt e
  · refine ⟨e, hgo e (fun d hd => (hwm d hd).mono hle) ?_, hf e hback⟩
    intro x hx
    rw [hnew] at hx
    cases hx
    exact Int.le_refl _
  · refine ⟨b, hgo b hwm ?_, hf b hbk⟩
    intro x hx
    rw [hnew] at hx
    cases hx
    omega

/-- At the copies of a disk of the store's partition, `TornView s w` is the exception of the
store contract for the next commit of `s` at that disk. -/
theorem tornView_iff
    {s : Store} {w : World} {part : String} {d : Disk}
    (hp : s._0.partition = part) :
    TornView s w (copiesView part d) ↔ (storeContract n).Torn s w d := by
  have ht := tgt_lt_two s._0
  rw [storeContract_torn]
  show _ ↔ CollisionAt s._0 (copiesOf w s._0) d
  unfold TornView CollisionAt
  rw [copyIn_copiesView ht, copyIn_copiesView (by omega), hp]

/-- The handle of a commit staged on a checkpoint of the store in `home` is in `home`. -/
theorem home_staged
    {cp cp' : Checkpoint Storage} {e : CpEntries}
    (h : Staged (storeContract n) cp cp' e) (hv : (storeContract n).Valid cp.metadata)
    (hh : ((storeContract n).abs cp.metadata).home = home) :
    cp'.metadata._0.partition = home.partition := by
  have he := congrArg State.home (h.1 hv)
  rw [hh] at he
  rw [← he]
  rfl

/-- A crash state that shows the exception of the commit of handle `s` has copies of
`TornView s w`. -/
theorem tornView_of
    {s : Store} {w : World} {d : Disk} (h : (storeContract n).Torn s w d)
    (hp : s._0.partition = home.partition) : TornView s w (copiesView home.partition d) :=
  (tornView_iff hp).mpr h

/-- The exception of a commit read in two worlds: the same when the steps between them kept the
cells the valid buffers of the copies of `s` read (`storeTorn_frame`). -/
theorem tornView_frame
    {s : Store} {w w' : World} (hb : Buf.Bufs w (bufsOf s._0 ++ []))
    (hk : Buf.Keeps (Buf.foot w (bufsOf s._0 ++ [])) w w') {c : Bytes × Bytes} :
    TornView s w' c ↔ TornView s w c := by
  have hc : copiesView s._0.partition (diskWith2 s._0.partition c.1 c.2) = c := by
    obtain ⟨h0, h1⟩ := copyBytes_diskWith2 s._0.partition c.1 c.2
    simp only [copiesView, h0, h1]
  rw [← hc, tornView_iff (n := 0) rfl, tornView_iff (n := 0) rfl]
  exact storeTorn_frame 0 hb hk _

/-- A crash state that reopens the store or holds the torn image of the commit of `s`, named by
the world `v` of the commit, reopens it or has copies of `TornView s w`, when the steps from
`w` to `v` kept the cells the valid buffers of the copies of `s` read (`tornView_frame`). -/
theorem opensOr_tornView
    {s : Store} {v w : World} {d : Disk}
    (h : Opens home.partition d ∨ (storeContract n).Torn s v d)
    (hp : s._0.partition = home.partition) (hb : Buf.Bufs w (bufsOf s._0 ++ []))
    (hk : Buf.Keeps (Buf.foot w (bufsOf s._0 ++ [])) w v) :
    Opens home.partition d ∨ TornView s w (copiesView home.partition d) :=
  h.imp_right fun ht => (tornView_frame hb hk).mp (tornView_of ht hp)

/-- `opensOr_tornView` for a commit named by the world it starts in. -/
theorem opensOr_tornView_self
    {s : Store} {w : World} {d : Disk}
    (h : Opens home.partition d ∨ (storeContract n).Torn s w d)
    (hp : s._0.partition = home.partition) :
    Opens home.partition d ∨ TornView s w (copiesView home.partition d) :=
  h.imp_right fun ht => tornView_of ht hp

/-- Old views, then a step that is old, new or exempt. -/
theorem oldOrNewOr_of_old_then {X : Type} {view : Disk → X} {B : Disk → Prop}
    {w₁ w₂ w₃ : World} {new : X} (h₁ : Old view w₁ w₂)
    (h₂ : OldOrNewOr view w₂ w₃ new B) :
    OldOrNewOr view w₁ w₃ new B := by
  intro d₃ hd₃
  rcases h₂ d₃ hd₃ with ⟨d₂, hd₂, he⟩ | hn | hb
  · obtain ⟨d₁, hd₁, he'⟩ := h₁ d₂ hd₂
    exact .inl ⟨d₁, hd₁, he.trans he'⟩
  · exact .inr (.inl hn)
  · exact .inr (.inr hb)

/-- A step that is old, new or exempt by its copies, then old copies. -/
theorem oldOrNewOr_then_copies
    {T : Bytes × Bytes → Prop} {w₁ w₂ w₃ : World} {new : CpEntries}
    (h₁ : OldOrNewOr (dur n home) w₁ w₂ new fun d => T (copiesView home.partition d))
    (h₂ : Old (copiesView home.partition) w₂ w₃) :
    OldOrNewOr (dur n home) w₁ w₃ new fun d => T (copiesView home.partition d) := by
  intro d₃ hd₃
  obtain ⟨d₂, hd₂, he⟩ := h₂ d₃ hd₃
  have hv : dur n home d₃ = dur n home d₂ := durableOf_copies he
  rcases h₁ d₂ hd₂ with ⟨d₁, hd₁, he'⟩ | hn | hb
  · exact .inl ⟨d₁, hd₁, hv.trans he'⟩
  · exact .inr (.inl (hv.trans hn))
  · exact .inr (.inr (show T (copiesView home.partition d₃) by rw [he]; exact hb))

/-! ## Ordering claim (a) -/

/--
Ordering claim (a) for a commit that writes the entries `new` with watermark `e`, between
the world `w` of the call and a world `w'` it stops in, up to the copies `T`. Every crash
state backs `k`, the position the writers knew durable. Every crash state shows old
checkpoint entries, `new`, or copies of `T`. A crash state can show entries that are not
old only if every crash state backs `e`: the watermark is persisted only after the blob sync
it describes completed. Every crash state reopens the store or shows copies of `T`.
-/
def CommitOrder
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (new : CpEntries)
    (e k : U64) (T : Bytes × Bytes → Prop) (w w' : World) : Prop :=
  CrashSafe (fun d => Backed G lo d k) w' ∧
    OldOrNewOr (dur n home) w w' new (fun d => T (copiesView home.partition d)) ∧
    (Old (dur n home) w w' ∨ CrashSafe (fun d => Backed G lo d e) w') ∧
    CrashSafe (fun d => Opens home.partition d ∨ T (copiesView home.partition d)) w'

/-- Before the commit: the backing of `k` and old checkpoint copies, from a world whose crash
states reopen the store. -/
theorem CommitOrder.of_old
    {new : CpEntries} {e k : U64} {T : Bytes × Bytes → Prop} {w w' : World}
    (hop : CrashSafe (Opens home.partition) w)
    (hk : CrashSafe (fun d => Backed G lo d k) w') (ho : Old (copiesView home.partition) w w') :
    CommitOrder n G lo home new e k T w w' :=
  ⟨hk, (ho.copies_durable.oldOrNew _).orBad _, Or.inl ho.copies_durable,
    fun d hd => .inl (ho.copies_opens hop d hd)⟩

/-- The ordering claim survives a later step that writes nothing. -/
theorem CommitOrder.step
    {new : CpEntries} {e k : U64} {T : Bytes × Bytes → Prop} {w w₂ w₃ : World}
    (h : CommitOrder n G lo home new e k T w w₂)
    (hs : QuietStep home (Backed G lo) w₂ w₃) :
    CommitOrder n G lo home new e k T w w₃ := by
  refine ⟨hs.2 _ h.1, oldOrNewOr_then_copies h.2.1 hs.1, ?_,
    hs.1.copies_opensOr h.2.2.2⟩
  rcases h.2.2.1 with hold | hback
  · exact Or.inl (Journal.Old.trans hold (hs.old (N := n)))
  · exact Or.inr (hs.2 _ hback)

/-- The ordering claim at and after the commit: the blob sync completed before it began, and
every crash state after it reopens the store or shows copies of `T`. -/
theorem CommitOrder.of_commit
    {new : CpEntries} {e k : U64} {T : Bytes × Bytes → Prop}
    {w w₂ w₃ : World} (hold : Old (copiesView home.partition) w w₂)
    (hk : CrashSafe (fun d => Backed G lo d k) w₂)
    (hback : CrashSafe (fun d => Backed G lo d e) w₂)
    (hcommit : OldOrNewOr (dur n home) w₂ w₃ new (fun d => T (copiesView home.partition d)))
    (hframe : BackedKept (Backed G lo) w₂ w₃)
    (hop : CrashSafe (fun d => Opens home.partition d ∨ T (copiesView home.partition d)) w₃) :
    CommitOrder n G lo home new e k T w w₃ :=
  ⟨hframe _ hk, oldOrNewOr_of_old_then hold.copies_durable hcommit, Or.inr (hframe _ hback),
    hop⟩

/-- The ordering claim loses no backing below `k`. -/
theorem CommitOrder.keptBelow
    {new : CpEntries} {e k : U64} {T : Bytes × Bytes → Prop}
    {w w' : World} (h : CommitOrder n G lo home new e k T w w') :
    BackedKeptBelow (Backed G lo) k w w' :=
  backedKeptBelow_of h.1

/-- The ordering claim keeps the checkpoint a safe under-estimate up to the copies `T`, when
the durable watermark was at most the position `k` that the writers knew durable. The floor
is `k`. -/
theorem CommitOrder.safe
    {new : CpEntries} {e k : U64} {T : Bytes × Bytes → Prop} {w w' : World}
    (hwm : CrashSafe (fun d => WmLe (dur n home d) k) w) (hnew : wmOf new = some e)
    (h : CommitOrder n G lo home new e k T w w') : SafeOr n G lo home T k w' := by
  have hor : ∀ {b : U64}, CrashSafe (fun d => WmLe (dur n home d) b) w → WmLe new b →
      CrashSafe (fun d => WmLe (dur n home d) b ∨ T (copiesView home.partition d)) w' := by
    intro b hb hn d hd
    rcases h.2.1.crashSafe (P := fun x => WmLe x b) hb hn d hd with h1 | h1
    · exact .inl h1
    · exact .inr h1
  refine ⟨?_, h.2.2.2, h.1⟩
  rcases h.2.2.1 with hold | hback
  · exact ⟨k, fun d hd => .inl (Old.crashSafe (P := fun x => WmLe x k) hold hwm d hd), h.1⟩
  · by_cases hle : RInt.toInt k ≤ RInt.toInt e
    · refine ⟨e, hor (fun d hd => (hwm d hd).mono hle) ?_, hback⟩
      intro x hx
      rw [hnew] at hx
      cases hx
      exact Int.le_refl _
    · refine ⟨k, hor hwm ?_, h.1⟩
      intro x hx
      rw [hnew] at hx
      cases hx
      omega

/-- A conditional drop of a value whose drop runs nothing runs nothing. -/
theorem drop_glue_if_pure {T : Type} [core.marker.Destruct T] {x : T}
    (h : core.mem.drop_glue x = pure ()) (f : Bool) : core.mem.drop_glue_if f x = pure () := by
  cases f <;> simp [core.mem.drop_glue_if, h]

/-! ## The recovered writers -/

section writers

variable [PathEnv]

/--
In world `w` the recovering writer `wr` is the writer of blob `b` of the journal and made
`D` logical bytes durable. It meets the invariant of the paged writer for a blob linked under
the name of `b`, its pages below the current page are valid full pages, its page size is the
one of the layout, its sizes fit and less than one page is buffered (`PagedInv.Fits` and
`PagedInv.SmallTip`, the limits of the writer proofs).
-/
def WrOf (G : Geom) (b : Nat) (wr : Wr Storage) (D : Nat) (w : World) : Prop :=
  PagedJournal.DurableLen wr w ⟨G.part, G.key b⟩ D ∧ PagedInv.psOf wr = G.ps ∧
    PagedInv.Fits wr ∧ PagedInv.SmallTip wr

/--
The recovering writer `wr` can be sealed without a flush: its sync state is `Clean` or
`Dirty`, so no completion is stored, and every buffered byte reached the blob (`Flushed`).
`Writer::seal` of such a writer issues at most one sync (`PagedSeal.wp_seal_quiet`).
-/
def Sealable (wr : Wr Storage) : Prop :=
  (wr.sync_state = .Clean ∨ wr.sync_state = .Dirty) ∧ PagedInv.Flushed wr

/--
`Pend G lo p k e w`: the recovered writers `p` hold every item below `e`, flushed or
buffered, and every crash state backs every item below `k`. Each writer of the map is the
writer of its blob. A retained blob that holds an item below `e` has a writer that holds
those bytes, or every crash state backs them already.
-/
structure Pend (G : Geom) (lo : Nat) (p : FixedRecovery.Pending Storage) (k e : U64)
    (w : World) : Prop where
  known : CrashSafe (fun d => Backed G lo d k) w
  writers : ∀ x ∈ p.entries, ∃ D, WrOf G x.1.toNat x.2 D w
  holds : ∀ b, lo ≤ b → b * G.perBlob < e.toNat →
    (∃ x ∈ p.entries, x.1.toNat = b ∧ G.bytesBelow b e.toNat ≤ PagedInv.sizeOf x.2) ∨
      CrashSafe (BlobBacked G.ps ⟨G.part, G.key b⟩ (G.bytesBelow b e.toNat)) w

/-- The writers a sync of the recovered blobs returns, with their blob index. -/
abbrev Synced : Type := alloc.vec.Vec (U64 × Wr Storage) alloc.alloc.Global

/--
The first half of the generated `sync_pending`, as one computation: the iterator pipeline
over `extract_if`, the write-backs of the borrowed map, `try_join_all` of the sync futures
and its await. It returns the joined result and what is left of the map. The generated body
starts with it (`sync_pending_spec`).
-/
def pendingSyncs (A : Type) (pending : FixedRecovery.Pending Storage) :
    M (core.result.Result Synced RErr × FixedRecovery.Pending Storage) := do
  let t6 ← alloc.collections.btree.map.BTreeMap.extract_if (R := core.ops.range.RangeFull)
    pending core.ops.range.RangeFull.mk
    (Recovery.sync_pending.closure_0.closure_0 (E := Storage) (A := A))
  let _v1 : FixedRecovery.Pending Storage ← Commonware.Std.Lends.lends t6
  let t5 ← core.iter.traits.iterator.Iterator.map t6
    (Recovery.sync_pending.closure_0.closure_1 (E := Storage) (A := A))
  let _v2 : FixedRecovery.Pending Storage ← Commonware.Std.Lends.lends t5
  let (futures, t43) ← core.iter.traits.iterator.Iterator.collect'lend
    (B := alloc.vec.Vec (Future (core.result.Result (U64 × Wr Storage) RErr)) alloc.alloc.Global)
    t5
  let v3 : FixedRecovery.Pending Storage ← Commonware.Std.Lends.lends t43
  let joined ← commonware_utils.futures.try_join_all.try_join_all (T := U64 × Wr Storage)
    (E := RErr) futures
  let res ← Future.await joined
  pure (res, v3)

/-- The count cells of the `Arc`s of the blob handles of the writers of a map. -/
def countCells (p : FixedRecovery.Pending Storage) : List Nat :=
  p.entries.map (·.2.blob.strong.id)

/-- The writers a result of the first half of `sync_pending` holds: the joined writers after
Ok, none after an error. -/
def syncedWriters : core.result.Result Synced RErr → List (Wr Storage)
  | .Ok v => v.toList.map (·.2)
  | .Err _ => []

/-- The handle ids of the blobs of the writers of the entries `l`. -/
def handleIds (l : List (U64 × Wr Storage)) (i : Nat) : Prop := ∃ x ∈ l, x.2.blob.val.id = i

/--
The recovered writers of the map `p` are apart in the world `w`: they hold their counts
(`HeldW`), their tips are valid, no count cell of a writer is a cell of the tip buffer of a
writer of the map, two writers' tips reach no common cell, and the keys and the blob handles of
the entries are distinct. A `BTreeMap` has distinct keys and recovery opens each blob once,
but the model of the map is a list of entries, so the caller states both.
-/
structure PendApart (p : FixedRecovery.Pending Storage) (w : World) : Prop where
  held : HeldW (p.entries.map (·.2)) w
  out : ∀ x ∈ p.entries, ∀ y ∈ p.entries,
    x.2.blob.strong.id ∉ Buf.foot w (PagedInv.handles y.2)
  keys : (p.entries.map (·.1)).Nodup
  ids : (p.entries.map (·.2.blob.val.id)).Nodup
  bufs : ∀ x ∈ p.entries, Buf.Bufs w (PagedInv.handles x.2)
  disj : ∀ x ∈ p.entries, ∀ y ∈ p.entries, x.2.blob.strong.id ≠ y.2.blob.strong.id →
    ∀ c ∈ Buf.foot w (PagedInv.handles x.2), c ∉ Buf.foot w (PagedInv.handles y.2)

/-- Writers of a map that are apart can drop one after another. -/
theorem PendApart.dropW {p : FixedRecovery.Pending Storage} {w : World} (h : PendApart p w) :
    DropW (p.entries.map (·.2)) w := by
  refine ⟨h.held, fun x hx => ?_, fun x hx y hy => ?_, fun x hx y hy => ?_⟩
  · obtain ⟨x', hx', rfl⟩ := List.mem_map.mp hx
    exact h.bufs x' hx'
  · obtain ⟨x', hx', rfl⟩ := List.mem_map.mp hx
    obtain ⟨y', hy', rfl⟩ := List.mem_map.mp hy
    exact h.out x' hx' y' hy'
  · obtain ⟨x', hx', rfl⟩ := List.mem_map.mp hx
    obtain ⟨y', hy', rfl⟩ := List.mem_map.mp hy
    exact h.disj x' hx' y' hy'

/--
What the first half of `sync_pending` leaves of the map `p`, between the world `w` of the
call and a world it stops in. Wherever it stops every crash state backs `k` and shows old
checkpoint copies. A return with Ok is in a world at rest in which the store handles opened
with `home` stay usable, every crash state backs `e`, and the joined writers have keys that
are fresh in the map that is left (`Fresh`): `extract_if` took each of them out, so putting
them back replaces no writer. A return with an error is in a world where a request of a sync
that `try_join_all` dropped may still be in flight: every pending request is a read, write,
sync or close through a blob handle of a writer of `p`, on an object outside the partition of
the store, and the disk is well formed. On every
return the writers left in the map and the joined ones can drop one after another (`DropW`),
and their drops change only cells the drops of the writers of `p` change in `w` (their count
cells and the cells of their tips). Of the cells of `w` only those cells changed.
-/
def syncAllPost (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (p : FixedRecovery.Pending Storage) (k e : U64) (w : World) :
    Post (core.result.Result Synced RErr × FixedRecovery.Pending Storage) where
  ok x w' := Old (copiesView home.partition) w w' ∧ CrashSafe (fun d => Backed G lo d k) w' ∧
    (match x.1 with
      | .Ok v => HomeKept n home w w' ∧ Rest home w' ∧
          CrashSafe (fun d => Backed G lo d e) w' ∧
          Commonware.Std.Collections.Fresh x.2.entries v.toList
      | .Err _ => (∀ q ∈ w'.pending,
            q.req.Inside fun i => handleIds p.entries i ∧ NotIn home.partition w'.disk i) ∧
          w'.disk.WellFormed) ∧
    DropW (x.2.entries.map (·.2) ++ syncedWriters x.1) w' ∧
    (∀ c ∈ dropCells (x.2.entries.map (·.2) ++ syncedWriters x.1) w',
      c ∈ dropCells (p.entries.map (·.2)) w) ∧
    Buf.CellsOut (dropCells (p.entries.map (·.2)) w) w w'
  crash w' := Old (copiesView home.partition) w w' ∧ CrashSafe (fun d => Backed G lo d k) w'

/--
`Tailed G lo part p tail size w`: after a repair to `size` the writers `p` of the partition
handle `part` hold every item below `size` and made them durable (fixed.rs `repair_to`: "A
truncated tail is made durable by truncation. An appended tail needs an explicit barrier
before publication can raise the watermark"). `tail` is the blob that holds position `size`.
Every retained blob with an item below `size` has a writer in the map, and every writer of
the map is durable up to its whole size and can be sealed without a flush (`Sealable`). The
handle opens blobs of the blob partition under the keys of the layout, with its page size.
-/
structure Tailed (G : Geom) (lo : Nat) (part : Partition Storage)
    (p : FixedRecovery.Pending Storage) (tail size : U64) (w : World) : Prop where
  backed : CrashSafe (fun d => Backed G lo d size) w
  name : part.name = G.part
  page : (Commonware.Proofs.PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat = G.ps
  key : G.key tail.toNat = blobKey tail
  per_blob : 0 < G.perBlob
  tail_eq : tail.toNat = size.toNat / G.perBlob
  writers : ∀ x ∈ p.entries, WrOf G x.1.toNat x.2 (PagedInv.sizeOf x.2) w
  sealable : ∀ x ∈ p.entries, Sealable x.2
  holds : ∀ b, lo ≤ b → b * G.perBlob < size.toNat →
    ∃ x ∈ p.entries, x.1.toNat = b ∧ G.bytesBelow b size.toNat ≤ PagedInv.sizeOf x.2

/--
`Writable::recover` followed by the error exit of its caller `publish`: on an error the
fields of the recovery that `publish` still owns drop (the context, the configuration and
the checkpoint) and the error is returned.
-/
def recoverThen (part : Partition Storage) (p : FixedRecovery.Pending Storage) (tail : U64)
    (ctx : Storage) (cfg : JCfg) (cp : Checkpoint Storage) :
    M (core.result.Result (Writable Storage) JError) := do
  let res ← Writable.recover.closure_0 part p tail
  match res with
  | .Ok _ => pure res
  | .Err _ => do
    core.mem.drop_glue ctx
    core.mem.drop_glue cfg
    core.mem.drop_glue cp
    pure res

/--
What `recoverThen` leaves, between the world `w` of the call and a world it stops in.
Wherever it stops every crash state backs `size` and shows old checkpoint copies. A return
with Ok is in a world at rest in which the checkpoint store `cp` is live, and the returned
blob set holds every item below `size` in its tail and knows them durable (`Holds` of
`Proofs/Glue/JournalModel.lean`, for the tail blob `tail`).
-/
def recoverPost
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (cp : Checkpoint Storage)
    (tail size : U64) (w : World) : Post (core.result.Result (Writable Storage) JError) where
  ok res w' := Old (copiesView home.partition) w w' ∧ CrashSafe (fun d => Backed G lo d size) w' ∧
    ∀ blobs, res = .Ok blobs → (storeContract n).Live cp.metadata w' ∧ Rest home w' ∧
      Holds G tail.toNat blobs size size w'
  crash w' := Old (copiesView home.partition) w w' ∧ CrashSafe (fun d => Backed G lo d size) w'

end writers

end Commonware.Proofs.FixedJournal.R3Pub
