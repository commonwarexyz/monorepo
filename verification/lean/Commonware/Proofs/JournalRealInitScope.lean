import Commonware.Proofs.JournalRealScopeWalk

/-!
# `Journal::init` on an empty storage leaves its journal in the scope of a reopen

`RepS` (`JournalRealScopeRest.lean`) keeps every crash state of the world of a handle in the
scope of a reopen. The handle that `Journal::init` returns in a new run on a storage with no
blob meets it, with the configuration bound `CfgFits` that the new run of the interface carries
(`NextRunS`):

```text
 field    of the handle init returns on an empty storage    from
 names    no blob in {p}, at most blob 0 in {p}-blobs        the names walk of Inner::init
                                                            (init_ok_empty, open_names,
                                                            persist_local)
 wm       the store holds the watermark 0                    Recovered.wm, Recovered.settled
 room     blob 0 holds no byte                               init_ok_empty
 margin   room for four commits beyond the syncs of the     Recovered at seven commits: the
          view                                              view keeps headroom - 4 syncs
 fits     a whole blob and two pages fit the file limit     NextRunS
```

With it the generated journal of `u64` items meets `Fresh` at `KeepsS` (`realFresh`,
`Interface/JournalReal.lean`).
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3Pub (JCfg homeOf)
open Commonware.Proofs.FixedJournal.R3Reboot (rebootCells)
open Commonware.Proofs.Journal.OkInit
open commonware_storage.journal.contiguous.fixed (Inner Journal)

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-! ## The new run with the configuration bound -/

/-- A new run on disk `d` (`NextRunR`) for a configuration whose blobs fit the file limit with
two pages to spare (`CfgFits`). `Journal::init` does not check that bound: it is a premise of
the scope, stated on the configuration. -/
def NextRunS (cfg : JCfg) (d : Disk) (w : World) : Prop :=
  NextRunR cfg d w ∧ CfgFits (A := A) cfg

/-- The clause `nextRun_tape`: a new run reads no answer of the oracle. -/
theorem nextRunS_tape (cfg : JCfg) (d : Disk) (w : World) (τ : Nat → Nat)
    (h : NextRunS (A := A) cfg d w) : NextRunS (A := A) cfg d (w.withTape τ) :=
  ⟨nextRunR_tape cfg d w τ h.1, h.2⟩

/-- `freshCfg` fits: three items of eight bytes per blob, pages of 64 bytes. -/
theorem cfgFits_fresh : CfgFits (A := U64) freshCfg := by
  have hps : psOfCfg freshCfg = 64 := rfl
  have hipb : freshCfg.items_per_blob.val.toNat = 3 := rfl
  have hch : (FixedRecovery.chunk U64).toNat = 8 := by decide
  unfold CfgFits
  rw [hps, hipb, hch]
  unfold dataOffset fileMax
  decide

/-- The clause `fresh_run` at `NextRunS`: `freshCfg` fits, and a journal of at most one item
from position 0 takes an append on the fast path. -/
theorem fresh_run_clauseS : ∃ (_ctx : Storage) (cfg : JCfg) (w : World),
    NextRunS (A := U64) cfg .empty w ∧
      ∀ a : View U64 JCfg, a.cfg = cfg → a.start = 0 → a.size ≤ 1 → AppendFits a := by
  refine ⟨⟨⟩, freshCfg, freshWorld, ⟨fresh_nextRun, cfgFits_fresh⟩, fun a hc hs hz => ?_⟩
  have hps : psOfCfg a.cfg = 64 := by rw [hc]; rfl
  have hipb : a.cfg.items_per_blob.val.toNat = 3 := by rw [hc]; rfl
  have hlo : loOf a.cfg a.start = 0 := by
    unfold loOf
    rw [hs, Nat.zero_div]
  refine ⟨by omega, ?_, ?_⟩
  · rw [hlo, hipb]
    omega
  · rw [hps, hlo, hipb]
    have h01 : a.size = 0 ∨ a.size = 1 := by omega
    rcases h01 with h | h <;> rw [h] <;> decide

/-- The clause `nextRun_rep` at `RealRepS`: a handle carries the bound of its configuration. -/
theorem nextRun_rep_clauseS (a : View A JCfg)
    (s : Journal Storage A) (w : World) (h : RealRepS a s w) (d : Disk) :
    ∃ w', NextRunS (A := A) a.cfg d w' :=
  let ⟨w', hw'⟩ := nextRun_rep_clause a s w h.1 d
  ⟨w', hw', h.2.fits⟩

/-! ## The handle of an empty storage -/

/-- Fewer syncs left keep the boxed state standing for the view. -/
theorem RepI.withRoom
    {a : View A JCfg} {j : Inner Storage A} {w : World} (h : RepI a j w) {r : Nat}
    (hr : r ≤ a.room) : RepI { a with room := r } j w :=
  { h with room := Nat.lt_of_le_of_lt hr h.room }

/-- A list of distinct names that are all `k` is empty or `[k]`. -/
theorem nil_or_single {L : List Bytes} {k : Bytes} (hn : L.Nodup) (h : ∀ x ∈ L, x = k) :
    L = [] ∨ L = [k] := by
  rcases L with _ | ⟨x, _ | ⟨y, t⟩⟩
  · exact .inl rfl
  · exact .inr (by rw [h x (by simp)])
  · exfalso
    have hx := h x (by simp)
    have hy := h y (by simp)
    have hxy : x ≠ y := fun e => (List.nodup_cons.mp hn).1 (by rw [e]; simp)
    exact hxy (hx.trans hy.symm)

/-- The premises of `init_handle` at seven commits hold of a new run on an empty storage: its
store has no copy, and `OpenBytes` does not read the number of commits. -/
theorem newRun_empty_cfg7 (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    {cfg : JCfg} (hc : CfgOk cfg) (tape : Nat → Nat) (cs : R3Reboot.CallerMem) {x : U64}
    (hid : (rebootCells Disk.empty tape cs).WeakCounter
      (PagedOpen.OpenEnv.counter cfg.page_cache).id x) :
    R3Reboot.RebootWith (LawsW.Backed (geomOf (A := A) cfg) 0) 7
        (homeOf cfg.partition).partition Disk.empty ∧
      R3Open.OpenBytes (A := A) 7 (geomOf (A := A) cfg) 0 (homeOf cfg.partition) cfg
        (durableOf (homeOf cfg.partition).partition Disk.empty)
        (rebootCells Disk.empty tape cs) := by
  obtain ⟨hreb, hbytes⟩ := newRun_empty_cfg (A := A) hA hc tape cs hid
  exact ⟨⟨storeD_nil_room Disk.WellFormed.empty rfl _ (by decide), hreb.2⟩, { hbytes with }⟩

variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A] [Inhabited A]

/--
The clause `init_empty` at `RealRepS`: `Journal::init` in a new run on a storage with no blob
returns, on every healthy run, a handle that stands for a journal of no item with a sync left
and keeps every crash state in the scope of a reopen.

Premises: a new run on an empty storage for a configuration that fits (`NextRunS`), items of
nonzero size.
- Ok: on every run, a handle that stands for the view of no item, synced 0, start 0, a sync
  left, with the scope (`RealRepS`).
- Err, crash, divergence: only on a run that is not healthy.
- panic: never.
-/
theorem init_empty_clauseS [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (ctx : Storage) (cfg : JCfg) (w : World) (h : NextRunS (A := A) cfg .empty w) :
    wp (call ((realOps (A := A)).init ctx cfg))
      (initEmptyPost RealRepS cfg (M.Healthy (call ((realOps (A := A)).init ctx cfg)) w)) w := by
  obtain ⟨hn, hfits⟩ := h
  have hl := init_empty_wph (A := A) hA ctx cfg w hn
  obtain ⟨⟨tape, cs, rfl⟩, ⟨x, hx⟩, hc⟩ := hn
  have hok := init_ok_empty (A := A) hA ctx cfg tape cs hc.1 hc.2.2 hx
  obtain ⟨hreb, hbytes⟩ := newRun_empty_cfg7 (A := A) hA hc tape cs hx
  have hj := (init_handle (A := A) cfg hA (n := 7) (by omega) ctx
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
      obtain ⟨hb, hd, hq, hw, hcop, hemp, hnames⟩ := hok _ _ hm s rfl
      obtain ⟨-, hok'⟩ := hj
      obtain ⟨-, d, -, hrec⟩ := hok' s._0 rfl
      have hroom7 : 5 ≤ ((storeContract 7).abs s._0.checkpoint.metadata).headroom := by
        have := hrec.room
        omega
      have hroom : 5 ≤ ((storeContract 0).abs s._0.checkpoint.metadata).headroom := hroom7
      have hlo : loOf cfg s._0.bounds.start.toNat = 0 := by rw [hb]; simp [loOf]
      -- The tail is blob 0, new and empty in every crash state.
      have htip : CrashSafe (RecJ (geomOf (A := A) cfg) (loOf cfg s._0.bounds.start.toNat)
          s._0.blobs) w' := by
        obtain ⟨-, -, -, -, -, -, g, t, -⟩ := hrec.holds
        have hlo' : (FixedRecovery.blobOf s._0.bounds.«end» s._0.perBlob).toNat =
            loOf cfg s._0.bounds.start.toNat := by
          rw [hb]
          simp [Journal.HealthyInit.blobOf_zero, loOf]
        rw [hlo'] at t
        refine recJ_of_empty t ?_
        rw [hlo]
        exact hemp
      have hrep := repI_of_recovered (fun _ => default) (by omega) hrec
        (by rw [hb]) hw hcop (by rw [hb]; exact Journal.HealthyInit.isMultiple_zero _)
        (by rw [hd]; exact Journal.Model.tailOk_of_ne (fun c h => by cases h) w') hq hc htip
      have hrep4 := hrep.withRoom
        (r := ((storeContract 0).abs s._0.checkpoint.metadata).headroom - 4)
        (Nat.sub_le_sub_left (show 1 ≤ 4 by decide) _)
      have hwf : ∀ e, crashStates w' e → e.WellFormed :=
        fun e he => (RepI.kept hrep).1.disk.crashStates he
      refine ⟨_, rfl, ?_, ?_, ?_, ?_, hrep4, ?_⟩
      · show s._0.bounds.«end».toNat = 0
        rw [hb]; rfl
      · show s._0.bounds.«end».toNat = 0
        rw [hb]; rfl
      · show s._0.bounds.start.toNat = 0
        rw [hb]; rfl
      · show 0 < ((storeContract 0).abs s._0.checkpoint.metadata).headroom - 4
        omega
      refine
        { names := fun e he => ?_
          wm := fun e he => ?_
          room := fun e he => ?_
          margin := by
            show ((storeContract 0).abs s._0.checkpoint.metadata).headroom - 4 + 4 ≤
              ((storeContract 0).abs s._0.checkpoint.metadata).headroom
            omega
          fits := hfits }
      · -- No blob in {p}, at most blob 0 in {p}-blobs: the names walk of the empty init.
        show NamesS (A := A) cfg (loOf cfg s._0.bounds.start.toNat) e
        rw [hlo]
        obtain ⟨h1, h2⟩ := hnames e he
        exact ⟨h1, nil_or_single (FixedJournal.R3Open.names_nodup (hwf e he).names _) h2⟩
      · -- The store holds the watermark that recovery staged.
        show WmS cfg (loOf cfg s._0.bounds.start.toNat) e
        rw [hlo]
        obtain ⟨m, hm, -, -⟩ := hrec.wm
        have hm' : wmOf ((storeContract 0).abs s._0.checkpoint.metadata).staged = some m := hm
        have he' : (storeContract 0).durable (homeOf cfg.partition) e =
            ((storeContract 0).abs s._0.checkpoint.metadata).staged := hrec.settled e he
        refine ⟨m, ?_, .inr (by simp)⟩
        show wmOf ((storeContract 0).durable (homeOf cfg.partition) e) = some m
        rw [he', hm']
      · -- Blob 0 holds no byte.
        show RoomS (A := A) cfg (loOf cfg s._0.bounds.start.toNat) e
        rw [hlo]
        intro i f hf hfn
        have h1 := PagedClient.bytesAt_of_file (hwf e he).names hf hfn
        have h0 : Commonware.Proofs.Metadata.Real.bytesAt e
            ⟨cfg.partition ++ "-blobs", Commonware.Std.beBytes 8 (0 : U64).toNat⟩ = #[] := hemp e he
        have hlf := (crashStates_clean he hf).1
        have hz : f.durable = #[] := by
          have h3 := h1.symm.trans h0
          simpa [File.visible, hlf, applyLog] using h3
        have hps : psOfCfg cfg < 2 ^ 16 :=
          (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat_lt
        rw [hz]
        unfold fileMax dataOffset
        simp only [Array.size_empty]
        omega
    | Err e =>
      exact hnot _ hm fun s w'' he => by simp at he
  | panic => rw [hm] at hj; exact hj
  | ub => rw [hm] at hj; exact hj
  | crash w' => exact hnot _ hm fun _ _ he => by simp at he
  | div => exact hnot _ hm fun _ _ he => by simp at he

end Commonware.Proofs.Interface.Journal.Real
