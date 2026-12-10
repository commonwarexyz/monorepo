import Commonware.Proofs.JournalFields
import Commonware.Proofs.FixedJournalR3PubPublish
import Commonware.Proofs.MetadataRealInitFrame
import Commonware.Std.FormatAlloc
import Commonware.Glue.Supervisor

/-!
# `Inner::init` at the model storage

`Inner::init` of `storage/src/journal/contiguous/fixed.rs` on its generated body, at the
model storage `Storage` with the checkpoint store of `storeContract n`:

```text
 context.child("meta")     the runtime model: the handle itself (child_meta)
 Checkpoint::open          the store contract: open, room for two commits, world at rest
 Recovery::open            OpenLaw: proved by the walks R3Open.openLaw_model
 Recovery::publish         publish_spec, unbounded
```

Recovery may crash and be retried: wherever `init` stops every crash state keeps the journal
invariant `InvD` on its bytes, or shows what a reset of a copy of the checkpoint store that
stopped part way loads (`init_spec`). `Metadata::init` truncates a copy that fails
validation. A crash during that truncation can leave a proper prefix of the copy that passes
validation (`MetadataRealInitMain.init_safe`), and a reopen may then load other entries.
-/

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

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit}

/-- The configuration of the checkpoint store of a journal with partition prefix `p`: the
partition `{p}-metadata` (checkpoint.rs `Checkpoint::open`). The generated `format!` builds
this text (`Commonware.Std.Fmt.format_metadata`). -/
def homeOf (p : String) : Config Unit :=
  ⟨p ++ "-metadata", ()⟩

/-! ## The invariant on disks -/

/-- The journal invariant on the bytes of disk `d`: the checkpoint store reopens (`Opens`:
`Metadata::init` does not return `Error::Corruption`), and some position is at least the
durable watermark and every item below it lies in CRC-valid pages, or the checkpoint records
a clear in progress with a watermark lowered to its target. -/
def InvD
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (d : Disk) : Prop :=
  Opens home.partition d ∧
    ((∃ b : U64, WmLe (dur n home d) b ∧ Backed G lo d b) ∨
      ∃ t : U64, clearOf (dur n home d) = some t ∧ WmLe (dur n home d) t)

/-- What recovery starts from: the checkpoint is a safe under-estimate in every crash state
(`Safe`, which says that every crash state reopens the store), or every crash state reopens
the store and shows the same staged clear. -/
def Start
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (w : World) : Prop :=
  Safe n G lo home w ∨
    (∃ t : U64, CrashSafe (fun d => clearOf (dur n home d) = some t ∧ WmLe (dur n home d) t) w)
      ∧ CrashSafe (Opens home.partition) w

theorem Safe.invD
    {w : World} (h : Safe n G lo home w) : CrashSafe (InvD n G lo home) w := by
  obtain ⟨⟨b, hwm, hbk⟩, hop⟩ := h
  exact fun d hd => ⟨hop d hd, Or.inl ⟨b, hwm d hd, hbk d hd⟩⟩

/-- Every crash state of a world that meets `Start` reopens the store. -/
theorem Start.opens
    {w : World} (h : Start n G lo home w) :
    CrashSafe (Opens home.partition) w := by
  rcases h with hs | ⟨-, hop⟩
  · exact hs.2
  · exact hop

/-- A step that shows old checkpoint entries, loses no backing and ends in a world whose crash
states reopen the store keeps `Start`. -/
theorem Start.step
    {w w' : World} (h : Start n G lo home w) (ho : Old (dur n home) w w')
    (hb : BackedKept (Backed G lo) w w') (hop : CrashSafe (Opens home.partition) w') :
    Start n G lo home w' := by
  rcases h with ⟨⟨b, hwm, hbk⟩, -⟩ | ⟨⟨t, ht⟩, -⟩
  · exact Or.inl ⟨⟨b, Old.crashSafe (P := fun e => WmLe e b) ho hwm, hb b hbk⟩, hop⟩
  · exact Or.inr ⟨⟨t, Old.crashSafe (P := fun e => clearOf e = some t ∧ WmLe e t) ho ht⟩, hop⟩

/-- The copies `c` of the store in partition `part` are those of a stopped reset: a crash state
of `w` whose copy failed validation, with that copy cut to a proper prefix that passes
validation and the other copy unchanged (`ResetStop`). -/
def StopView (part : String) (w : World) (c : Bytes × Bytes) : Prop :=
  ∃ d d', crashStates w d ∧ ResetStop part d d' ∧ copiesView part d' = c

/-- The journal invariant on disk `d`, or the checkpoint copies of `d` satisfy `T`. -/
def InvDOr
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (T : Bytes × Bytes → Prop)
    (d : Disk) : Prop :=
  InvD n G lo home d ∨ T (copiesView home.partition d)

theorem InvDOr.mono
    {T T' : Bytes × Bytes → Prop} {d : Disk} (h : InvDOr n G lo home T d)
    (hT : ∀ e, T e → T' e) : InvDOr n G lo home T' d :=
  h.imp_right (hT _)

/-- The journal invariant in every crash state of `w` up to the copies `T`, above the floor
`p`, with the backing outside the exception: some position `b` has every item below it in
CRC-valid pages of the blobs of every crash state, exempt or not, every crash state reopens
the store with a durable watermark at most `b` or a recorded clear that bounds the
watermark, or its two checkpoint copies satisfy `T`, and every crash state, exempt or not,
backs `p`. Each statement names `p` from the world before its step, as for `SafeOr`. -/
def JSafeOr
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (T : Bytes × Bytes → Prop)
    (p : U64) (w : World) : Prop :=
  (∃ b : U64, CrashSafe (fun d => Backed G lo d b ∧
    ((Opens home.partition d ∧ (WmLe (dur n home d) b ∨
      ∃ t : U64, clearOf (dur n home d) = some t ∧ WmLe (dur n home d) t)) ∨
      T (copiesView home.partition d))) w) ∧
    CrashSafe (fun d => Backed G lo d p) w

/-- `JSafeOr` gives the journal invariant in every crash state up to the same copies. -/
theorem JSafeOr.invDOr
    {T : Bytes × Bytes → Prop} {p : U64} {w : World}
    (h : JSafeOr n G lo home T p w) : CrashSafe (InvDOr n G lo home T) w := by
  obtain ⟨⟨b, hb⟩, -⟩ := h
  intro d hd
  obtain ⟨hbk, ⟨ho, hwm | hcl⟩ | hT⟩ := hb d hd
  · exact .inl ⟨ho, .inl ⟨b, hwm, hbk⟩⟩
  · exact .inl ⟨ho, .inr hcl⟩
  · exact .inr hT

theorem JSafeOr.mono
    {T T' : Bytes × Bytes → Prop} {p : U64} {w : World}
    (h : JSafeOr n G lo home T p w) (hT : ∀ e, T e → T' e) : JSafeOr n G lo home T' p w :=
  let ⟨⟨b, hb⟩, hp⟩ := h
  ⟨⟨b, fun d hd => (hb d hd).imp_right (Or.imp_right (hT _))⟩, hp⟩

/-- Any other floor that every crash state backs serves as well. -/
theorem JSafeOr.floor
    {T : Bytes × Bytes → Prop} {p q : U64} {w : World}
    (h : JSafeOr n G lo home T p w) (hq : CrashSafe (fun d => Backed G lo d q) w) :
    JSafeOr n G lo home T q w :=
  ⟨h.1, hq⟩

/-- `SafeOr` gives `JSafeOr` up to the same copies, at the same position and floor. -/
theorem SafeOr.jSafeOr
    {T : Bytes × Bytes → Prop} {p : U64} {w : World}
    (h : SafeOr n G lo home T p w) : JSafeOr n G lo home T p w := by
  obtain ⟨⟨b, hwm, hbk⟩, hop, hp⟩ := h
  refine ⟨⟨b, fun d hd => ⟨hbk d hd, ?_⟩⟩, hp⟩
  rcases hop d hd with ho | ho
  · rcases hwm d hd with h1 | h1
    · exact .inl ⟨ho, .inl h1⟩
    · exact .inr h1
  · exact .inr ho

/-- `Safe` gives `JSafeOr` up to any copies, above any floor that every crash state backs. -/
theorem Safe.jSafeOr
    {p : U64} {w : World} (h : Safe n G lo home w) (T : Bytes × Bytes → Prop)
    (hp : CrashSafe (fun d => Backed G lo d p) w) : JSafeOr n G lo home T p w :=
  (h.or T hp).jSafeOr

/--
Under `JSafeOr` an exempt crash state keeps the blobs: every crash state, exempt or not, has
every item below the durable watermark of any crash state that is not exempt and records no
clear in CRC-valid pages of its blobs.

Premises: `JSafeOr T w`, two crash states `d` and `d'` of `w`, the copies of `d'` do not
satisfy `T`, `d'` records no clear and has durable watermark `x`. A statement about values,
no outcomes.
-/
theorem JSafeOr.backed_wm
    {T : Bytes × Bytes → Prop} {p : U64} {w : World}
    (h : JSafeOr n G lo home T p w) {d d' : Disk} (hd : crashStates w d) (hd' : crashStates w d')
    (hT : ¬T (copiesView home.partition d')) (hc : clearOf (dur n home d') = none) {x : U64}
    (hx : wmOf (dur n home d') = some x) : Backed G lo d x := by
  obtain ⟨⟨b, hb⟩, -⟩ := h
  have hxb : RInt.toInt x ≤ RInt.toInt b := by
    obtain ⟨-, ⟨-, hwm | ⟨t, ht, -⟩⟩ | hT'⟩ := hb d' hd'
    · exact hwm x hx
    · rw [hc] at ht
      cases ht
    · exact absurd hT' hT
  exact (hb d hd).1.mono (by simpa [toInt_eq_toNat] using hxb)

/-- A disk that meets no journal invariant up to `T` is a crash state of no world that meets
`JSafeOr` up to `T`. -/
theorem not_jSafeOr
    {T : Bytes × Bytes → Prop} {p : U64} {d : Disk}
    (h : ¬InvDOr n G lo home T d) {w : World} (hd : crashStates w d) :
    ¬JSafeOr n G lo home T p w :=
  fun hj => h (hj.invDOr d hd)

/-- After a step that shows old entries or a stopped reset, loses no backing and leaves every
crash state reopening the store or a stopped reset, a world that met `Start` meets the journal
invariant in every crash state up to the stopped resets, and every crash state backs one
position and the floor `p` that every crash state of `w` backed. -/
theorem Start.stop
    {w w' : World} {p : U64} (h : Start n G lo home w)
    (ho : OldOrStop home.partition w w') (hb : BackedKept (Backed G lo) w w')
    (hop : CrashSafe (fun d => Opens home.partition d ∨ StopBad home.partition w d) w')
    (hp : CrashSafe (fun d => Backed G lo d p) w) :
    JSafeOr n G lo home (StopView home.partition w) p w' := by
  have hrow : ∀ b : U64, CrashSafe (fun d => Backed G lo d b) w' →
      (∀ d, crashStates w d → WmLe (dur n home d) b ∨
        ∃ t : U64, clearOf (dur n home d) = some t ∧ WmLe (dur n home d) t) →
      JSafeOr n G lo home (StopView home.partition w) p w' := by
    intro b hbk hwm
    refine ⟨⟨b, fun d' hd' => ⟨hbk d' hd', ?_⟩⟩, hb p hp⟩
    rcases hop d' hd' with hO | ⟨d, hd, hs⟩
    · obtain ⟨d, hd, hv | hs⟩ := ho d' hd'
      · have hv' : dur n home d' = dur n home d := hv
        exact .inl ⟨hO, by rw [hv']; exact hwm d hd⟩
      · exact .inr ⟨d, d', hd, hs, rfl⟩
    · exact .inr ⟨d, d', hd, hs, rfl⟩
  rcases h with ⟨⟨b, hwm, hbk⟩, -⟩ | ⟨⟨t, ht⟩, -⟩
  · exact hrow b (hb b hbk) fun d hd => .inl (hwm d hd)
  · refine hrow 0 (fun _ _ k _ hlt => absurd hlt (by simp)) fun d hd => .inr ⟨t, ht d hd⟩

/-- The position that the checkpoint entries `e` hold durable: their watermark, or zero when
they record a clear (the clear drops every item below its target) or no watermark. -/
def floorOf (e : CpEntries) : U64 :=
  if (clearOf e).isSome then 0 else (wmOf e).getD 0

theorem floorOf_clear {e : CpEntries} {t : U64} (h : clearOf e = some t) : floorOf e = 0 := by
  simp [floorOf, h]

theorem floorOf_noClear {e : CpEntries} (h : clearOf e = none) :
    floorOf e = (wmOf e).getD 0 := by
  simp [floorOf, h]

/-- The floor is at most every bound of the watermark. -/
theorem floorOf_le {e : CpEntries} {k : U64} (h : WmLe e k) :
    RInt.toInt (floorOf e) ≤ RInt.toInt k := by
  unfold floorOf
  split
  · simpa using toInt_nonneg k
  · cases hw : wmOf e with
    | none => simpa using toInt_nonneg k
    | some x => simpa using h x hw

/-- Every crash state of a world that meets `Start` and shows the entries `e` backs their
floor. -/
theorem Start.backed_floor
    {w : World} {e : CpEntries} (h : Start n G lo home w)
    (he : CrashSafe (fun d => dur n home d = e) w) :
    CrashSafe (fun d => Backed G lo d (floorOf e)) w := by
  intro d hd
  rcases h with ⟨⟨b, hwm, hbk⟩, -⟩ | ⟨⟨t, ht⟩, -⟩
  · have hle := floorOf_le (k := b) (fun x hx => hwm d hd x (by rw [he d hd]; exact hx))
    exact (hbk d hd).mono (by simpa [toInt_eq_toNat] using hle)
  · have hc : (clearOf e).isSome := by rw [← he d hd, (ht d hd).1]; rfl
    simp only [floorOf, hc, if_true]
    exact fun _ _ hlt => absurd hlt (by simp)

/-- A world that meets `Start` meets the journal invariant in every crash state. -/
theorem Start.invD
    {w : World} (h : Start n G lo home w) : CrashSafe (InvD n G lo home) w := by
  rcases h with hs | ⟨⟨t, ht⟩, hop⟩
  · exact hs.invD
  · exact fun d hd => ⟨hop d hd, Or.inr ⟨t, ht d hd⟩⟩

/-! ## `Supervisor::child` at the model storage -/

/-- `context.child("meta")` of `Inner::init` at the model storage is the handle itself, with no
effect: the runtime accepts the label and it has no reserved prefix (`Runtime.Storage.child`).
A fact about the runtime model: no panic, crash or divergence. -/
theorem child_meta (ctx : Storage) : commonware_runtime.Supervisor.child ctx "meta" = pure ctx :=
  Storage.child_ok ctx (by decide) (by decide)

/-- `context.child("blobs")` of `Recovery::open` at the model storage is the handle itself,
with no effect, as for `child_meta`. -/
theorem child_blobs (ctx : Storage) :
    commonware_runtime.Supervisor.child ctx "blobs" = pure ctx :=
  Storage.child_ok ctx (by decide) (by decide)

section init

variable [PathEnv] [commonware_codec.codec.FixedSize A]

/-- What `Checkpoint::open` hands to `Recovery::open`: a usable checkpoint stored under
`home` with nothing in flight, room for two commits, and staged entries that every crash
state shows. -/
structure CpOpened
    (n : Nat) (home : Config Unit) (cp : Checkpoint Storage) (w : World) :
    Prop where
  live : (storeContract n).Live cp.metadata w
  home_eq : ((storeContract n).abs cp.metadata).home = home
  idle : (storeContract n).inflight cp.metadata w = none
  settled : CrashSafe (fun d => dur n home d = ((storeContract n).abs cp.metadata).staged) w
  room : 2 ≤ ((storeContract n).abs cp.metadata).headroom

/--
What `Inner::init` needs of the recovery `r` that `Recovery::open` returns for checkpoint
`cp`. It is ready for an unbounded `publish`. Its end is at or above the watermark the
checkpoint held. If the checkpoint held a clear target, the clear is complete: the bounds are
empty at the target. No clear target is staged any more. If the checkpoint held none, the
recovery holds the checkpoint handle it was given: the open commits nothing. The checkpoint
of the recovery is usable, the open used at most one commit of its room, and its staged
entries keep to the keys 1, 2 and 3 when the loaded ones do.
-/
structure Opened
    (n : Nat) (Ready : Recovery Storage A → U64 → World → Prop)
    (cp : Checkpoint Storage) (r : Recovery Storage A) (w' : World) : Prop where
  ready : Ready r (18446744073709551615 : U64) w'
  per_blob : RInt.toInt r.cfg.items_per_blob.val ≠ 0
  unbounded : r.bounded = false
  no_clear : clearOf ((storeContract n).abs r.checkpoint.metadata).staged = none
  above : ∀ x, wmOf ((storeContract n).abs cp.metadata).staged = some x →
    RInt.toInt x ≤ RInt.toInt r.bounds.«end»
  cleared : ∀ t, clearOf ((storeContract n).abs cp.metadata).staged = some t →
    r.bounds = ⟨t, t⟩
  same : clearOf ((storeContract n).abs cp.metadata).staged = none → r.checkpoint = cp
  live : (storeContract n).Live r.checkpoint.metadata w'
  room : ((storeContract n).abs cp.metadata).headroom ≤
    ((storeContract n).abs r.checkpoint.metadata).headroom + 1
  keys : CpKeys ((storeContract n).abs cp.metadata).staged →
    CpKeys ((storeContract n).abs r.checkpoint.metadata).staged

/-- The copies of a torn image that verifies of the one commit `Recovery::open` makes itself,
with the other copy kept (`TornView`):
`Checkpoint::finish_clear` of the clear target `t` that `cp` stages, with `items_per_blob` of
`cfg` (fixed.rs `complete_clear`), over the copies `cp` keeps in `w`, the world of the call. -/
def OpenTorn
    (n : Nat) (cfg : JCfg) (cp : Checkpoint Storage) (w : World)
    (c : Bytes × Bytes) : Prop :=
  ∃ t, clearOf ((storeContract n).abs cp.metadata).staged = some t ∧
    TornView (finishS (storeContract n) cp cfg.items_per_blob.val t).metadata w c

/--
The statement of `Recovery::open` without a size bound that `Inner::init` uses, for the
precondition `OpenReady`. Wherever the call stops every crash state meets `InvD` or shows a
torn image of its `finish_clear` commit that verifies (`OpenTorn`), and every crash state,
exempt or not, backs one position at or above every watermark it bounds and the floor of the
entries `cp` stages (`JSafeOr`). On Ok the checkpoint is a safe under-estimate in every crash
state, the recovery meets `Opened`, and the open of the tail blob of an unbounded repair has
what it needs (`R3R.OpenTail`). Proved at the model storage for `R3Open.OpenReadyJ`
(`R3Open.openLaw_model`).
-/
def OpenLaw
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (Ready : Recovery Storage A → U64 → World → Prop)
    (OpenReady : Storage → JCfg → Checkpoint Storage → World → Prop) : Prop :=
  ∀ (ctx : Storage) (cfg : JCfg) (cp : Checkpoint Storage) (w : World),
    OpenReady ctx cfg cp w → Start n G lo home w →
    wp (Recovery.«open».closure_0 (A := A) ctx cfg cp none)
      { ok := fun res w' => JSafeOr n G lo home (OpenTorn n cfg cp w)
            (floorOf ((storeContract n).abs cp.metadata).staged) w' ∧
          ∀ r, res = .Ok r → Safe n G lo home w' ∧ Opened n Ready cp r w' ∧
            R3R.OpenTail G r.partition r.pending
              (blobOf (repairSize r (18446744073709551615 : U64)) r.cfg.items_per_blob.val) w'
        crash := fun w' => JSafeOr n G lo home (OpenTorn n cfg cp w)
          (floorOf ((storeContract n).abs cp.metadata).staged) w' } w

omit [PathEnv] [commonware_codec.codec.FixedSize A] in
/-- `Checkpoint::open` at the model storage: the post of the store contract, room for `n`
commits, the frame of `Metadata::init` (`initFrame_store`: no backing of the blobs lost,
every other partition, every cell, the weak memory and the views kept) and a world at rest
when it returns a checkpoint,
whose buffers show the copies of one crash state of `w` (none for a copy that failed
validation), and on an error or a crash old entries or a stopped reset in every crash state
(`init_safe`). The blob partition is not the partition of the store. -/
theorem checkpoint_open_all
    {p : String} (hpart : G.part ≠ (homeOf p).partition)
    (ctx : Storage) (w : World) (ho : (storeContract n).Openable (homeOf p) w)
    (hr : Rest (homeOf p) w) :
    wp (Checkpoint.«open».closure_0 ctx p)
      (Post.and (Post.and (Post.and (Post.and (openedPost (storeContract n) (homeOf p) w)
        { ok := fun r _ => ∀ cp, r = .Ok cp → n ≤ ((storeContract n).abs cp.metadata).headroom
          panic := True, crash := fun _ => True, div := True })
        (Post.and (framePost _ (Backed G lo) w)
          { ok := fun _ w' => (∀ q, q ≠ (homeOf p).partition →
              Framed q (w.disk.partIdx q) w.disk w') ∧
              (∀ (i : Nat) (x : CellSlot), w.cells[i]? = some x → w'.cells[i]? = some x) ∧
              w'.weak = w.weak ∧ w'.views = w.views
            panic := True, crash := fun _ => True, div := True }))
        { ok := fun r w' => ∀ cp, r = .Ok cp → Rest (homeOf p) w'
          panic := True, crash := fun _ => True, div := True })
        { ok := fun r w' => (∀ e, r = .Err e → OldOrStop (homeOf p).partition w w') ∧
            ∀ cp, r = .Ok cp → ∃ d, crashStates w d ∧ ∀ i, i < 2 →
              copiesOf w' cp.metadata._0 i = copyBytes d (homeOf p).partition i ∨
              (image (copyBytes d (homeOf p).partition i) = .invalid ∧
                copiesOf w' cp.metadata._0 i = #[])
          panic := True, crash := fun w' => OldOrStop (homeOf p).partition w w'
          div := True }) w := by
  have hK : wp ((storeContract n).initF ctx (homeOf p))
      { ok := fun r w' => ∀ s, r = .Ok s → Rest (homeOf p) w'
        panic := True, crash := fun _ => True, div := True } w :=
    open_ok_rest ctx (homeOf p) w ho.1 hr
  unfold Checkpoint.«open».closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, M.onDrop_pure_bind, wp_onDrop,
    Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new,
    Commonware.Std.Fmt.format_metadata, core.hint.must_use, minit_eq (storeContract n), pure_bind,
    Future.await, wp_bind]
  refine wp_mono (wp_and (wp_and (wp_and (wp_and ((storeContract n).init_spec ctx (homeOf p) w ho)
    (storeContract_openRoom n ctx (homeOf p) w ho))
    (initFrame_store n G lo (homeOf p) hpart ctx w ho)) hK)
    (init_safe ctx (homeOf p) w ho.1)) ?_
    (fun h => h.1.1.1.1.elim) ?_ (fun h => h.1.1.1.1.elim)
  · rintro r w' ⟨⟨⟨⟨hr', hrm⟩, hf⟩, hk⟩, hsafe⟩
    cases r with
    | Ok m =>
      show wp (pure (core.result.Result.Ok (⟨m⟩ : Checkpoint Storage))) _ w'
      rw [wp_pure]
      obtain ⟨d, hd, -, -, -, hkept⟩ := hsafe.2.2.2
      exact ⟨⟨⟨⟨hr', fun cp hcp => by cases hcp; exact hrm m rfl⟩, hf⟩, fun _ _ => hk m rfl⟩,
        fun e he => (by cases he), fun cp hcp => by cases hcp; exact ⟨d, hd, hkept⟩⟩
    | Err e =>
      show wp (pure (core.result.Result.Err (commonware_storage.journal.Error.Metadata e))) _ w'
      rw [wp_pure]
      exact ⟨⟨⟨⟨hr', fun cp hcp => by cases hcp⟩, hf⟩, fun cp hcp => by cases hcp⟩,
        fun _ _ => hsafe.2, fun cp hcp => by cases hcp⟩
  · rintro w' ⟨⟨⟨⟨hcr, -⟩, hf⟩, -⟩, hsafe⟩
    exact ⟨⟨⟨⟨hcr, trivial⟩, hf⟩, trivial⟩, hsafe⟩

/--
The journal `j` that recovery returns in world `w'`, for the checkpoint entries `e0` it
loaded. The world is at rest. The tail writer holds the items of the tail blob below
`bounds.end` and every crash state has CRC-valid pages for every item below `bounds.end`.
The end is at or above the loaded watermark. If the entries held a clear target the clear is
complete: the bounds are empty at the target, and no clear target is staged. The checkpoint
is usable, every crash state shows what it stages and reopens it, and the staged watermark is
where the barrier starts and is at most the end. The store has room for `n` commits less the
two recovery may use, its staged entries use the keys 1, 2 and 3, and it is apart from the
blob set. The journal has the items per blob of the layout.
-/
structure Recovered
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (e0 : CpEntries)
    (j : Inner Storage A) (w' : World) : Prop where
  rest : Rest home w'
  live : (storeContract n).Live j.checkpoint.metadata w'
  home_eq : ((storeContract n).abs j.checkpoint.metadata).home = home
  settled : CrashSafe
    (fun d => dur n home d = ((storeContract n).abs j.checkpoint.metadata).staged) w'
  holds : Holds G (blobOf j.bounds.«end» j.perBlob).toNat j.blobs j.bounds.«end»
    j.bounds.«end» w'
  backed : CrashSafe (fun d => Backed G lo d j.bounds.«end») w'
  wm : ∃ m : U64, wmOf ((storeContract n).abs j.checkpoint.metadata).staged = some m ∧
    j.barrier = ⟨m, none⟩ ∧ RInt.toInt m ≤ RInt.toInt j.bounds.«end»
  no_clear : clearOf ((storeContract n).abs j.checkpoint.metadata).staged = none
  above : ∀ x, wmOf e0 = some x → RInt.toInt x ≤ RInt.toInt j.bounds.«end»
  cleared : ∀ t, clearOf e0 = some t → j.bounds = ⟨t, t⟩
  room : n ≤ ((storeContract n).abs j.checkpoint.metadata).headroom + 2
  keys : CpKeys ((storeContract n).abs j.checkpoint.metadata).staged
  apart : Model.Apart j.checkpoint.metadata j.blobs w'
  opens : CrashSafe (Opens home.partition) w'
  per_blob : j.perBlob.toNat = G.perBlob

/-- The exceptions of the run of `Inner::init` with context `ctx` from world `w`, on the
copies of a crash state. Each is a commit of this run:

```text
 StopView  a stopped reset of a copy of the store, from a crash state of w
 OpenTorn  a torn image that verifies of the finish_clear commit of Recovery::open, on the
           checkpoint cp that Checkpoint::open of this run returns in w1
 RepTorn   a torn image that verifies of the commit of repair_to, on the recovery r that
           Recovery::open of this run returns for cp in w2
```

`cp`, `w1`, `r` and `w2` are the results of the two calls (`M.result`, a function of the
world of the call), and they also meet `CpOpened` and `Opened`. -/
def InitTorn
    (n : Nat) (home : Config Unit) (ctx : Storage) (cfg : JCfg) (w : World)
    (c : Bytes × Bytes) : Prop :=
  StopView home.partition w c ∨
    (∃ ctx' cp w₁, commonware_runtime.Supervisor.child ctx "meta" = pure ctx' ∧
      (Checkpoint.«open».closure_0 ctx' cfg.partition).result w = .ok (.Ok cp) w₁ ∧
      CpOpened n home cp w₁ ∧ OpenTorn n cfg cp w₁ c) ∨
    ∃ ctx' cp w₁, ∃ (r : Recovery Storage A) (w₂ : World),
      commonware_runtime.Supervisor.child ctx "meta" = pure ctx' ∧
      (Checkpoint.«open».closure_0 ctx' cfg.partition).result w = .ok (.Ok cp) w₁ ∧
      (Recovery.«open».closure_0 (A := A) ctx cfg cp none).result w₁ = .ok (.Ok r) w₂ ∧
      CpOpened n home cp w₁ ∧ Opened n (fun _ _ _ => True) cp r w₂ ∧
        RepTorn n r (18446744073709551615 : U64) w₂ c

/-- The postcondition of recovery with context `ctx` from world `w`: the journal invariant in
every crash state wherever it stops, except a crash state whose copies satisfy `InitTorn`,
and the blobs of every crash state, exempt or not, back one position and the floor `p`
(`JSafeOr`). On Ok the checkpoint is a safe under-estimate and the journal meets
`Recovered` for the entries of one crash state of the starting world. It may diverge where
`Writable::recover` may (`recoverApartPost`). -/
def initPost
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (ctx : Storage) (cfg : JCfg)
    (p : U64) (w : World) : Post (core.result.Result (Inner Storage A) JError) where
  ok res w' := JSafeOr n G lo home (InitTorn (A := A) n home ctx cfg w) p w' ∧
    ∀ j, res = .Ok j → Safe n G lo home w' ∧
      ∃ d, crashStates w d ∧ Recovered n G lo home (dur n home d) j w'
  crash w' := JSafeOr n G lo home (InitTorn (A := A) n home ctx cfg w) p w'
  div := True

omit [PathEnv] in
theorem recovery_open_call (ctx : Storage) (cfg : JCfg) (cp : Checkpoint Storage)
    (m : Option U64) :
    Recovery.«open» (A := A) ctx cfg cp m = pure (Recovery.«open».closure_0 ctx cfg cp m) := rfl

omit [PathEnv] [commonware_codec.codec.FixedSize A] in
/-- An unbounded repair retains the whole recovered prefix. -/
theorem repairSize_max (r : Recovery Storage A) :
    repairSize r (18446744073709551615 : U64) = r.bounds.«end» := by
  unfold repairSize
  have h : RInt.toInt r.bounds.«end» ≤ RInt.toInt (18446744073709551615 : U64) := by rint_omega
  rw [ite_eq_left_of_eq_true _ _ (eq_true h)]

end init

end Commonware.Proofs.FixedJournal.R3Pub
