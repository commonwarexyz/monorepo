import Commonware.Proofs.JournalRealPinReset
import Commonware.Proofs.JournalRealScope
import Commonware.Proofs.JournalRealCrc

/-!
# The exception of the open of the fixed journal, pinned at the world of the crash

`Journal::init` commits the checkpoint store in up to three places, and a crash inside a commit
can leave a copy that verifies by coincidence. Each such copy is pinned at the world of the crash
by the walk of its own call: in every world `u` the open passes through, a crash state that shows
the exception holds a copy of `{p}-metadata` that verifies and is torn at `u` (`CopyTornIn`).

```text
 call               commit                         pin                        disk in scope
 Checkpoint::open   reset of a copy that fails     checkpoint_open_stopPin    any
                    validation (resize 0, sync)
 Recovery::open     finish_clear of a staged       not needed: it stages      never: the
                    clear                          no clear                   watermark only
 repair_to          persist of the watermark       R3R.repairPin_model        a store with
                                                                              no watermark
```

`R3Pub.init_specX` carries a pin through `Inner::init`. `journal_recovery_pin` takes the pin
`CopyTornIn` on the reboot of a crash state whose checkpoint stages no clear, `init_keepsS_pin`
boxes it into `Journal::init` on a disk in scope, and `RealOpenTornP` is the exception of the
open with that pin, which `open_torn_pin_clause` turns into the clause `Spec.open_torn_pin`.
-/

namespace Commonware.Proofs.FixedJournal.R3Main

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3Pub
open Commonware.Proofs.FixedJournal.R3Reboot (RebootWith viewStable_backed reboot_openable
  start_of_reboot rebootCells)
open Commonware.Proofs.Journal.Model (Backed)
open Commonware.Proofs.PagedInv (PathEnv)
open commonware_storage.journal.contiguous.fixed (Inner)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat}

variable [PathEnv] [commonware_codec.codec.FixedSize A]

/--
`Inner::init` on the reboot of a crash state whose checkpoint stages no clear keeps the
exception of the open pinned at the world of the crash: in every world `u` it passes through,
every crash state backs the floor and meets the journal invariant, or shows an exception of this
run (`InitTorn`) and holds a copy of `{p}-metadata` that verifies and is torn at `u`.

Premises: those of `journal_recovery_always`, and no clear in the entries that `d` holds
durable. Outcomes: those of `journal_recovery_always` (Ok and Err: the post of recovery, panic:
never, crash: as Err, divergence: allowed where `Writable::recover` diverges). The pin covers
every visited world of every outcome.
-/
theorem journal_recovery_pin [LawProof.OwnerDropsRun RawBytes.callerOwners] (cfg : JCfg)
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hn : 2 ≤ n) (ctx : Storage) {w₀ : World}
    {d : Disk} (hd : crashStates w₀ d)
    (hreb : RebootWith (Backed G lo) n (homeOf cfg.partition).partition d) (tape : Nat → Nat)
    (cs : R3Reboot.CallerMem)
    (hbytes : R3Open.OpenBytes (A := A) n G lo (homeOf cfg.partition) cfg
      (durableOf (homeOf cfg.partition).partition d) (rebootCells d tape cs))
    (hcl : clearOf (durableOf (homeOf cfg.partition).partition d) = none) :
    wpv (fun u => CrashSafe (InitD (A := A)
        (Interface.Metadata.CopyTornIn (homeOf cfg.partition).partition) n G lo
        (homeOf cfg.partition) ctx cfg (rebootCells d tape cs)
        (floorOf (durableOf (homeOf cfg.partition).partition d)) u) u)
      (Inner.init.closure_0 (A := A) ctx cfg)
      (initPost n G lo (homeOf cfg.partition) ctx cfg
        (floorOf (durableOf (homeOf cfg.partition).partition d)) (rebootCells d tape cs))
      (rebootCells d tape cs) := by
  have he : CrashSafe (fun d2 => dur n (homeOf cfg.partition) d2 =
      durableOf (homeOf cfg.partition).partition d) (rebootCells d tape cs) := fun d2 hd2 => by
    show (storeContract n).durable _ d2 = _
    rw [R3Reboot.durable_store, (R3Reboot.sameView_reboot (tape := tape) hd hd2).durable]
  exact init_specX _ cfg hA hn ctx
    (reboot_openable hd hreb.1 tape cs)
    (rest_reboot hreb.1.wf tape cs) (start_of_reboot (viewStable_backed G lo) hd hreb tape cs)
    (openBytes_withTape hbytes tape) he
    (Interface.Journal.Real.checkpoint_open_stopPin_reboot hd hreb.1 tape cs ctx)
    (fun _ _ hst _ _ _ _ h => by
      obtain ⟨_, ht, _⟩ := h
      rw [hst, hcl] at ht
      cases ht)
    (fun r _ hr hs => R3R.repairPin_model hA r _ hr hs)

end Commonware.Proofs.FixedJournal.R3Main

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Backed)
open Commonware.Proofs.FixedJournal.R3Pub (JCfg InitD InvD homeOf floorOf)

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-- A disk in scope stages no clear: its checkpoint holds the watermark only. -/
theorem keepsS_noClear {cfg : JCfg} {v : Nat → A} {p k m : Nat} {d : Disk}
    (hk : KeepsS (A := A) cfg v p k m d) :
    clearOf (durableOf (homeOf cfg.partition).partition d) = none := by
  obtain ⟨⟨-, -, -, -, -, hwo, -⟩, -⟩ := hk
  have hwo' : Scope.WmOnly (durableOf (homeOf cfg.partition).partition d) := hwo
  exact (wmOnly_facts hwo').1

/-- The exception of the open of the generated journal with configuration `cfg` from world `w`,
in a crash at world `u`: `RealOpenTorn` (a stopped reset of a copy of the checkpoint, or a torn
image of a commit of this open), with a copy of the checkpoint in `{p}-metadata` that verifies
and is torn at `u` (`CopyTornIn`). Its least members: a crash inside the reset of a copy that
fails validation, the resize to zero stopped at a length m with 0 < m < size, the first m bytes
ending in the CRC-32C of the bytes before them; and a crash inside the SYNC write of the 29-byte
copy of the watermark that `repair_to` commits on a store with no watermark, part of the new
bytes landed, the last four the CRC-32C of the 25 before them. -/
def RealOpenTornP (cfg : JCfg) (w u : World) (d : Disk) : Prop :=
  RealOpenTorn (A := A) cfg w d ∧
    Interface.Metadata.CopyTornIn (homeOf cfg.partition).partition u d

/-- A crash state of the open that meets `InitD` with the pin `CopyTornIn` meets the journal
invariant or shows the exception `RealOpenTornP`. -/
theorem initD_openTorn {ctx : Storage} {cfg : JCfg} {w u : World} {p : U64} {lo : Nat}
    {d : Disk}
    (h : InitD (A := A) (Interface.Metadata.CopyTornIn (homeOf cfg.partition).partition) 4
      (geomOf (A := A) cfg) lo (homeOf cfg.partition) ctx cfg w p u d) :
    Backed (geomOf (A := A) cfg) lo d p ∧
      (InvD 4 (geomOf (A := A) cfg) lo (homeOf cfg.partition) d ∨
        RealOpenTornP (A := A) cfg w u d) :=
  ⟨h.1, h.2.imp_right fun ⟨ht, hx⟩ => ⟨⟨ctx, ht⟩, hx⟩⟩

variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]

/-- The clause `open_torn_pin` at the generated journal: the exception of the open holds a copy of
the checkpoint torn at the world of the crash (`TornPasses`, its first disjunct). -/
theorem open_torn_pin_clause (cfg : JCfg) (w u : World) (d : Disk)
    (h : RealOpenTornP (A := A) cfg w u d) : TornPin (realOps (A := A)) cfg u d :=
  ⟨_, rfl, .inl h.2⟩

variable [PagedInv.PathEnv]

/--
`Journal::init` in a new run on a disk in scope recovers the journal with the exception of the
open pinned at the world of the crash: in every world `u` it passes through, every crash state
backs the floor of the checkpoint and meets the journal invariant, or shows the exception of the
open with a copy of `{p}-metadata` that verifies and is torn at `u` (`RealOpenTornP`).

Premises: `d` is a crash state, `KeepsS` of it, `w` is a new run on it (`NextRunR`), items of
nonzero size. They hold at once on the reboot of an empty storage (`init_keepsS_premises`).
- Ok: the post of recovery for the boxed state (`initPostJ`). Err: the post of recovery.
- panic: never. crash: as Err. divergence: allowed, where `Writable::recover` diverges.
- every visited world, also of a run that diverges: the pinned exception above.
An open whose commit wrote a verifying mix of the old and the new copy in one write would fail
it: the crash that lands that write whole shows the mix, so the copy is not torn (`TornAt`).
-/
theorem init_keepsS_pin [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (ctx : Storage) {cfg : JCfg} {v : Nat → A} {p k m : Nat} {w₀ : World} {d : Disk}
    (hd : crashStates w₀ d) (hk : KeepsS (A := A) cfg v p k m d) {w : World}
    (hn : NextRunR cfg d w) :
    wpv (fun u => CrashSafe (fun d' => Backed (geomOf (A := A) cfg) (loOf cfg p) d'
        (floorOf (durableOf (homeOf cfg.partition).partition d)) ∧
        (InvD 4 (geomOf (A := A) cfg) (loOf cfg p) (homeOf cfg.partition) d' ∨
          RealOpenTornP (A := A) cfg w u d')) u)
      (call ((realOps (A := A)).init ctx cfg))
      (initPostJ 4 (geomOf (A := A) cfg) (loOf cfg p) (homeOf cfg.partition) ctx cfg
        (floorOf (durableOf (homeOf cfg.partition).partition d)) w) w := by
  obtain ⟨tape, cs, rfl, hreb, hbytes⟩ := reopen_premises hA hd hk hn
  exact wpv_mono (init_box (R3Main.journal_recovery_pin cfg hA (by omega) ctx hd hreb tape cs
    hbytes (keepsS_noClear hk))) (fun _ _ h => h) id (fun _ h => h) id
    (fun _ h d' hd' => initD_openTorn (h d' hd'))

end Commonware.Proofs.Interface.Journal.Real
