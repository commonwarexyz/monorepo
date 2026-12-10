import Commonware.Proofs.Interface.MetadataSpec
import Commonware.Proofs.MetadataRealMain
import Commonware.Proofs.MetadataRealSafeAlways
import Commonware.Proofs.MetadataRealStoreOpen
import Commonware.Proofs.MetadataRealInitOpenable
import Commonware.Proofs.MetadataRealWait
import Commonware.Proofs.MetadataRealCodecLaws2
import Commonware.Proofs.MetadataRealPubOps
import Commonware.Proofs.MetadataRealCut


/-!
# The generated Metadata meets its interface: the fields and clauses of the instance

The definitions and lemmas behind `realSpec` (Interface/MetadataReal.lean): the handle relation
`RealRep`, the disk side, and one clause per pub method at the generated functions. They look
inside the handle, so they are lemmas of the instance, not interface statements.
-/

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

/-! ## The fields -/

/-- A reopen with this configuration returns a handle. -/
def opensC (cfg : Config Unit) (d : Disk) : Prop := Opens cfg.partition d

/-- The version of copy `i` of the store in partition `part` on disk `d`. -/
def verAt (part : String) (d : Disk) (i : Nat) : Nat := (copyOf (copyBytes d part i)).1.toNat

/-- Commits left after a reopen of `d`: the counter starts one above the copy it loads. -/
def roomAt (cfg : Config Unit) (d : Disk) : Nat :=
  2 ^ 64 - 2 - max (verAt cfg.partition d 0) (verAt cfg.partition d 1)

/-- The entries fit one blob page: at most 240 keys. -/
def Fits240 (m : Entries U64 V64) : Prop :=
  ∃ ks : List U64, ks.length ≤ 240 ∧ ∀ k, m k ≠ none → k ∈ ks

/-- Disk `d'` shows the copies of `d` after resets of the copies that fail validation, each
stopped by a crash at any length (`CutC`). -/
def cutC (cfg : Config Unit) (d d' : Disk) : Prop := CutC cfg.partition d d'

/-- The handle `s` in world `w` stands for view `a`: it is live with nothing in flight, it stages
`a.map` in the partition of `a.cfg`, it has room for `a.room` commits, and every crash state
reopens to `a.synced`. -/
def RealRep (a : View U64 V64 Unit) (s : Store) (w : World) : Prop :=
  LiveIdle s w ∧ stagedOf s._0 = a.map ∧ s._0.partition = a.cfg.partition ∧
    a.room ≤ (absOf s).headroom ∧ SafeAt (Reopens opensC durableAt a.cfg a.synced) w

/-! ## Facts the clauses use -/

/-- The durable entries of a configuration depend on its partition only. -/
theorem durableAt_part {c c' : Config Unit} (h : c.partition = c'.partition) (d : Disk) :
    durableAt c d = durableAt c' d := by
  simp only [durableAt, h]

/-- Entries that fit one page, staged by a well formed handle: at most 240 entries. -/
theorem small_of_fits {s : Store} {cb : Copies} (hv : ValidAt s._0 cb)
    (hf : Fits240 (stagedOf s._0)) : Small s._0 := by
  obtain ⟨ks, hlen, hks⟩ := hf
  have hnd : (s._0.map.entries.map Prod.fst).Nodup :=
    hv.sorted.imp fun h => Nat.ne_of_lt h ∘ fun e => by rw [e]
  have hsub : s._0.map.entries.map Prod.fst ⊆ ks := by
    intro k hk
    obtain ⟨⟨k', v⟩, hm, rfl⟩ := List.mem_map.mp hk
    apply hks
    show Std.Collections.lookup k' s._0.map.entries ≠ none
    rw [Std.CollectionsLaws.lookup_u64, lookup_of_mem hv.sorted hm]
    exact Option.some_ne_none v
  have := List.Nodup.length_le_of_subset hnd hsub
  simp only [List.length_map] at this
  exact Nat.le_trans this hlen

/-- A crash state of a new run on a crash state `d` shows the bytes of `d`. -/
theorem bytesAt_reboot {w0 : World} {d : Disk} (hc : crashStates w0 d) (tape : Nat → Nat)
    {d2 : Disk} (hd2 : crashStates (reboot d tape) d2) : bytesAt d2 = bytesAt d := by
  have h2 : d.reboot.crashed d2 := (crashStates_idle rfl d2).mp hd2
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := hc
  obtain ⟨c', p', b', ps', rfl⟩ := h2
  exact crash_reboot_bytes _ _ _ _ _ _ _ _ _

/-- The view of a handle after a sync that returned Ok. -/
theorem rep_sync {a : View U64 V64 Unit} {s s' : Store} {w' : World} (ha : RealRep a s w)
    (hl : Live s' w') (hst : (absOf s').staged = (absOf s).staged)
    (hh : (absOf s').home = (absOf s).home) (hin : inflightIn s' w' = none)
    (hr : (absOf s).headroom ≤ (absOf s').headroom + 1)
    (hc : CrashSafe (fun d => durableAt (absOf s).home d = (absOf s).staged) w')
    (ht : Tame w') : RealRep (a.step .sync) s' w' := by
  obtain ⟨-, hm, hp, hroom, -⟩ := ha
  have hq : s'._0.state.pending = none := by
    simp only [inflightIn, inflightAt] at hin
    cases hpe : s'._0.state.pending with
    | none => rfl
    | some x => simp [hpe] at hin
  have hi := hl.idle_of_none hq
  have hp' : s'._0.partition = s._0.partition := by
    have := congrArg (fun c : Config Unit => c.partition) hh
    simpa [absOf] using this
  refine ⟨hi, ?_, ?_, ?_, ht, fun d hd => ⟨?_, ?_⟩⟩
  · show stagedOf s'._0 = a.map
    have : (absOf s').staged = stagedOf s'._0 := rfl
    rw [← this, hst]
    exact hm
  · show s'._0.partition = a.cfg.partition
    rw [hp', hp]
  · show a.room - 1 ≤ (absOf s').headroom
    omega
  · show Opens a.cfg.partition d
    rw [← hp, ← hp']
    exact hi.opens d hd
  · show durableAt a.cfg d = a.map
    have h1 := hc d hd
    have h2 : durableAt (absOf s).home d = durableAt a.cfg d :=
      durableAt_part (by simp [absOf, hp]) d
    rw [← h2, h1]
    exact hm


/-- A handle's world is tame and every cut of every crash state of it reopens to the synced
entries: the copies of a live idle handle pass validation, so a cut keeps them. -/
theorem rep_clause (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRep a s w) :
    SafeAt (Settled cutC a.cfg (Reopens opensC durableAt a.cfg a.synced)) w := by
  obtain ⟨hi, -, hp, -, ht, hc⟩ := h
  refine ⟨ht, fun d hd d' hd' => ?_⟩
  have he : ∀ j, j < 2 → copyBytes d' s._0.partition j = copyBytes d s._0.partition j :=
    fun j hj => hi.cut_copy hd (by rw [hp]; exact hd') hj
  rw [hp] at he
  exact ⟨opens_of_two (hc d hd).1 he, by rw [← (hc d hd).2]; exact durableOf_of_two he⟩

/-! ## The clauses at the generated functions -/

/-- `init` on an idle world whose crash states all reopen. -/
theorem init_clause (ctx : Storage) (cfg : Config Unit) (w : World) (hi : w.pending = [])
    (hf : w.Fresh) (hwf : w.disk.WellFormed) (hs : CrashSafe (opensC cfg) w) :
    wpv (SafeAt (InitCrash cutC cfg w))
      (call ((realOps Storage U64 V64 Unit).init ctx cfg))
      (initPost RealRep durableAt cutC roomAt cfg w) w := by
  have ho : Openable cfg.partition w :=
    ⟨hi, hf, hwf, fun d hd i hi2 => Nat.lt_trans ((hs d hd).2 i hi2).1 (by decide),
      fun d hd i hi2 => ((hs d hd).2 i hi2).2⟩
  have h := init_cut_v ctx cfg w ho
  show wpv _ (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) _ w
  refine wpv_mono (wpv_withV h) ?_ id (fun v hv => hv.2) id (fun v hv => hv)
  intro r w' ⟨hr, hv⟩
  cases r with
  | Err e => exact hv
  | Ok s =>
    obtain ⟨hl, hp, hc, d, hd, he, ⟨i, hi2, hn⟩, -⟩ := hr
    refine ⟨d, hd, hl, he, hp, ?_, hv.1, fun d'' hd'' => ⟨?_, ?_⟩⟩
    · show roomAt cfg d ≤ 2 ^ 64 - 1 - s._0.state.next_version.toNat
      unfold roomAt verAt
      rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;> omega
    · show Opens cfg.partition d''
      rw [← hp]
      exact hl.opens d'' hd''
    · show durableOf cfg.partition d'' = durableOf cfg.partition d
      rw [hc d'' hd'', he]

/-- `get` reads the staged entry. -/
theorem get_clause (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (h : RealRep a s w) : (realOps Storage U64 V64 Unit).get s k = pure (a.map k) := by
  show Metadata.get s k = pure (a.map k)
  rw [get_eq, h.2.1]

theorem putS_partition (s : Store) (k : U64) (v : V64) :
    (putS s k v)._0.partition = s._0.partition := by
  unfold putS; dsimp only; split <;> rfl

theorem removeS_partition (s : Store) (k : U64) :
    (removeS s k)._0.partition = s._0.partition := by
  unfold removeS; dsimp only; split <;> rfl

/-- `put` stages the value and returns the previous entry. -/
theorem put_clause (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64) (v : V64)
    (h : RealRep a s w) :
    ∃ s', (realOps Storage U64 V64 Unit).put s k v = pure (a.map k, s') ∧
      RealRep (a.step (.put k v)) s' w := by
  obtain ⟨hl, hm, hp, hr, hs⟩ := h
  refine ⟨putS s k v, ?_, liveIdle_putS s k v w hl, ?_, ?_, ?_, hs⟩
  · show Metadata.put s k v = _
    rw [put_eq s k v hl.valid, hm]
  · show stagedOf (putS s k v)._0 = setKey a.map k (some v)
    rw [stagedOf_putS s k v hl.valid, hm]
  · show (putS s k v)._0.partition = a.cfg.partition
    rw [putS_partition, hp]
  · show a.room ≤ (absOf (putS s k v)).headroom
    rw [absOf_putS s k v hl.valid]
    exact hr

/-- `remove` unstages the key and returns the previous entry. -/
theorem remove_clause (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (h : RealRep a s w) :
    ∃ s', (realOps Storage U64 V64 Unit).remove s k = pure (a.map k, s') ∧
      RealRep (a.step (.remove k)) s' w := by
  obtain ⟨hl, hm, hp, hr, hs⟩ := h
  refine ⟨removeS s k, ?_, liveIdle_removeS s k w hl, ?_, ?_, ?_, hs⟩
  · show Metadata.remove s k = _
    rw [remove_eq s k, hm]
  · show stagedOf (removeS s k)._0 = setKey a.map k none
    rw [stagedOf_removeS s k hl.valid, hm]
  · show (removeS s k)._0.partition = a.cfg.partition
    rw [removeS_partition, hp]
  · show a.room ≤ (absOf (removeS s k)).headroom
    rw [absOf_removeS s k hl.valid]
    exact hr

/-- `sync` from a handle of view `a` whose entries fit one page and with room. -/
theorem sync_clause
    (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRep a s w)
    (hf : Fits240 a.map) (hr : 0 < a.room) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC a (tornAt s w) (tornCutAt s w)))
      (call ((realOps Storage U64 V64 Unit).sync s))
      (syncPost RealRep opensC durableAt cutC a (tornAt s w) (tornCutAt s w)) w := by
  have ha := h
  obtain ⟨hi, hm, hp, hroom, ht, hc⟩ := h
  have hsmall : Small s._0 := small_of_fits hi.valid (hm ▸ hf)
  have hopen : CrashSafe (Opens s._0.partition) w := fun d hd => by
    rw [hp]; exact (hc d hd).1
  have hh : 0 < (absOf s).headroom := by omega
  have h1 := ((sync_safe_v (.inl hi) hh hsmall ht).2 hopen).1
  have h0 : wpv (SafeAt fun d => (safeI s w d ∧ opensRI w s d) ∧ CutSafe s w d)
      (Metadata.sync.closure_0 s) _ w :=
    ⟨h1.1, (h1.2.and (sync_cut_always s w hi hh hsmall ht)).mono fun _ h =>
      ⟨h.1.1, fun d hd => ⟨h.1.2 d hd, h.2.2 d hd⟩⟩⟩
  have hpart : (absOf s).home.partition = a.cfg.partition := by simp [absOf, hp]

  -- The copy at the cursor holds the synced entries, the handle stages the entries of the view.
  have hsyn : curEntries w s._0 = a.synced := by
    obtain ⟨d0, hd0⟩ := hi.crashState
    have h2 := (hc d0 hd0).2
    rw [← h2]
    show curEntries w s._0 = durableOf a.cfg.partition d0
    rw [← hp, hi.durable hd0]
    rfl
  have hcut : ∀ d, CutSafe s w d →
      Settled cutC a.cfg (SyncCrash opensC durableAt a (tornCutAt s w)) d := by
    intro d hcs d' hd'
    rcases hcs d' (by rw [hp]; exact hd') with ⟨ho, he⟩ | ⟨ho, he⟩ | ht'
    · refine .inl ⟨by show Opens a.cfg.partition d'; rw [← hp]; exact ho, ?_⟩
      show durableOf a.cfg.partition d' = a.synced
      rw [← hp, he, hsyn]
    · refine .inr (.inl ⟨by show Opens a.cfg.partition d'; rw [← hp]; exact ho, ?_⟩)
      show durableOf a.cfg.partition d' = a.map
      rw [← hp, he, hm]
    · exact .inr (.inr ht')
  have hV : ∀ v, SafeAt (fun d => (safeI s w d ∧ opensRI w s d) ∧ CutSafe s w d) v →
      SafeAt (CommitCrash opensC durableAt cutC a (tornAt s w) (tornCutAt s w)) v := by
    intro v ⟨htv, hcv⟩
    refine ⟨htv, fun d hd => ⟨?_, hcut d (hcv d hd).2⟩⟩
    obtain ⟨⟨hsafe, hor⟩, -⟩ := hcv d hd
    rcases hor with hod | hcol
    · have hdur := durableAt_part hpart d
      have hod' : opensC a.cfg d := by
        show Opens a.cfg.partition d
        rw [← hp]
        exact hod
      rcases hsafe with ⟨d0, hd0, he⟩ | he | ht'
      · refine .inl ⟨hod', ?_⟩
        rw [← hdur, he, durableAt_part hpart d0]
        exact (hc d0 hd0).2
      · refine .inr (.inl ⟨hod', ?_⟩)
        rw [← hdur, he]
        exact hm
      · exact .inr (.inr ht')
    · exact .inr (.inr ((tornAt_iff s w d).mpr hcol))
  show wpv _ (Metadata.sync.closure_0 s) _ w
  refine wpv_mono (wpv_withV h0) ?_ id (fun v hv => hV v hv.2) id hV
  intro r w' ⟨hr', hv⟩
  cases r with
  | Ok s' =>
    obtain ⟨hl', hst, hho, hin, hhr, hcs⟩ := hr'
    exact rep_sync ha hl' hst hho hin hhr hcs hv.1
  | Err e => exact ⟨hV w' hv, hr'.2⟩

/-- The names of the two copies are the two blob names of the interface. -/
theorem nameOf_mem_blobNames {i : Nat} (hi : i < 2) : nameOf i ∈ blobNames := by
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;> simp [nameOf, blobNames]

/-- A torn image of a commit passes the check of a reopen: the target copy ends in the CRC-32C
of the bytes before it. -/
theorem torn_clause (a : View U64 V64 Unit) (s : Store) (w : World) (d : Disk)
    (h : RealRep a s w) (ht : tornAt s w d) :
    ∃ n ∈ blobNames, CrcEnds (blobBytes d a.cfg.partition n) := by
  have hv := ((tornAt_iff s w d).mp ht).1.verifies
  rw [h.2.2.1] at hv
  exact ⟨_, nameOf_mem_blobNames (tgt_lt_two _), hv⟩

/-- A new run on a crash state of a tame world. -/
theorem reboot_clause (cfg : Config Unit) (w : World) (d : Disk) (tape : Nat → Nat)
    (ht : Tame w) (hd : crashStates w d) (ho : opensC cfg d) :
    (reboot d tape).disk.WellFormed ∧
      ∀ d', crashStates (reboot d tape) d' →
        opensC cfg d' ∧ durableAt cfg d' = durableAt cfg d ∧ roomAt cfg d' = roomAt cfg d ∧
          cutC cfg d d' := by
  refine ⟨(ht.disk.crashStates hd).reboot, fun d' hd' => ?_⟩
  have hb := bytesAt_reboot hd tape hd'
  refine ⟨opens_of_bytes ho hb, durableOf_congr hb, ?_, CutC.of_bytes hb⟩
  unfold roomAt verAt
  simp only [copyBytes_eq_bytesAt, hb]


/-! ## The anchor at the generated store -/

/-- The handle relation reads no answer of the oracle. -/
theorem rep_tape_clause (a : View U64 V64 Unit) (s : Store) (w : World) (τ : Nat → Nat)
    (h : RealRep a s w) : RealRep a s (w.withTape τ) := by
  obtain ⟨hl, hm, hp, hr, ht, hc⟩ := h
  have hf : (w.withTape τ).Fresh := ⟨hl.fresh.done, hl.fresh.pending⟩
  refine ⟨hl.congr rfl hl.idle hf rfl, hm, hp, hr, Tame.congr (w := w) rfl rfl ht,
    fun d hd => hc d ?_⟩
  exact (crashStates_congr rfl rfl d).mp hd

/-- A disk with no blob shows the empty copy under every name. -/
theorem copyBytes_of_nil {d : Disk} (h : d.files = []) (part : String) (i : Nat) :
    copyBytes d part i = #[] := by
  simp [copyBytes, Disk.find, Disk.lookup, h]

/-- A crash state of a new run on a storage with no blob holds no blob. -/
theorem files_of_reboot_empty {τ : Nat → Nat} {d : Disk} (h : crashStates (reboot .empty τ) d) :
    d.files = [] := by
  unfold crashStates Disk.crashStates at h
  obtain ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩ := h
  simp only [inflight, reboot, List.map_nil, List.perm_nil] at hp
  subst hp
  simp [Disk.interruptAll, Disk.crash, Disk.empty]
  all_goals rfl

/-- A disk with no blob reopens. -/
theorem opens_of_nil {part : String} {d : Disk} (h : d.files = []) : Opens part d := by
  refine ⟨?_, fun i _ => ?_⟩
  · rw [copyBytes_of_nil h, copyBytes_of_nil h]
    simp [reopenOf, image_empty]
  · rw [copyBytes_of_nil h, copyOf_empty]
    decide

/-- A disk with no blob loads no entry. -/
theorem durableOf_of_nil {part : String} {d : Disk} (h : d.files = []) :
    durableOf part d = fun _ => none := by
  funext k
  simp [durableOf, copyBytes_of_nil h, copyOf, image, pick, insertAll, Std.Collections.lookup]

/-- A reopen of a disk with no blob has room for 2^64 - 2 commits. -/
theorem roomAt_of_nil {cfg : Config Unit} {d : Disk} (h : d.files = []) :
    roomAt cfg d = 2 ^ 64 - 2 := by
  simp [roomAt, verAt, copyBytes_of_nil h, copyOf_empty]

/-- `Metadata::init` in a new run on a storage with no blob: the handle of an Ok return stands
for the view of no entry, staged or synced, with room for 2^64 - 2 commits. -/
theorem init_empty_rep (ctx : Storage) (cfg : Config Unit) (τ : Nat → Nat) {s : Store}
    {w : World}
    (h : (call ((realOps Storage U64 V64 Unit).init ctx cfg)).result (reboot .empty τ) =
      .ok (.Ok s) w) :
    RealRep ⟨cfg, fun _ => none, fun _ => none, 2 ^ 64 - 2⟩ s w := by
  have hc := (init_clause ctx cfg (reboot .empty τ) rfl (World.fresh_reboot .empty τ)
    (by exact Disk.WellFormed.empty) fun d hd => opens_of_nil (files_of_reboot_empty hd)).1
  obtain ⟨d, hd, hr⟩ := wp_ok_of_result hc h
  have hf := files_of_reboot_empty hd
  have h1 : durableAt cfg d = fun _ => none := durableOf_of_nil hf
  rw [h1, roomAt_of_nil hf] at hr
  exact hr

/-! ## The remaining pub methods -/

/-- A commit whose exceptions are weaker keeps its clause. -/
theorem wpv_sync_torn {a : View U64 V64 Unit} {T T' U U' : Disk → Prop} (hT : ∀ d, T d → U d)
    (hT' : ∀ d, T' d → U' d) {m : M (core.result.Result Store MError)} {w : World}
    (h : wpv (SafeAt (CommitCrash opensC durableAt cutC a T T')) m
      (syncPost RealRep opensC durableAt cutC a T T') w) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC a U U')) m
      (syncPost RealRep opensC durableAt cutC a U U') w := by
  have hV : ∀ v, SafeAt (CommitCrash opensC durableAt cutC a T T') v →
      SafeAt (CommitCrash opensC durableAt cutC a U U') v := fun v ⟨ht, hc⟩ =>
    ⟨ht, fun d hd => ⟨(hc d hd).1.imp_right (Or.imp_right (hT d)),
      fun d' hd' => ((hc d hd).2 d' hd').imp_right (Or.imp_right (hT' d'))⟩⟩
  refine wpv_mono h ?_ id (fun v hv => hV v hv) id hV
  intro r w' hr
  cases r with
  | Ok s' => exact hr
  | Err e => exact ⟨hV w' hr.1, hr.2⟩

/-- `put` leaves `putS`, which stands for the view after the put. -/
theorem rep_putS (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64) (v : V64)
    (h : RealRep a s w) : RealRep (a.step (.put k v)) (putS s k v) w := by
  obtain ⟨hl, hm, hp, hr, hs⟩ := h
  refine ⟨liveIdle_putS s k v w hl, ?_, ?_, ?_, hs⟩
  · show stagedOf (putS s k v)._0 = setKey a.map k (some v)
    rw [stagedOf_putS s k v hl.valid, hm]
  · show (putS s k v)._0.partition = a.cfg.partition
    rw [putS_partition, hp]
  · show a.room ≤ (absOf (putS s k v)).headroom
    rw [absOf_putS s k v hl.valid]
    exact hr

/-- `clear` empties the staged entries. -/
theorem clear_clause (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRep a s w) :
    ∃ s', (realOps Storage U64 V64 Unit).clear s = pure ((), s') ∧
      RealRep (a.step .clear) s' w := by
  obtain ⟨hl, hm, hp, hr, hs⟩ := h
  refine ⟨clearedS s, storeClear_eq s, liveIdle_clearS s w hl, stagedOf_clearS s, hp, ?_, hs⟩
  show a.room ≤ (absOf (clearedS s)).headroom
  rw [absOf_clearS]
  exact hr

/-- `get_mut` returns the entry. The handle stands for the same view, and a write through the
reference stores the value as `put` does. -/
theorem get_mut_clause (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (h : RealRep a s w) :
    ∃ wb s', (realOps Storage U64 V64 Unit).get_mut s k = pure (a.map k, wb, s') ∧
      RealRep a s' w ∧ ∀ x v, a.map k = some x → ∃ s'', wb v = pure s'' ∧
        RealRep (a.step (.put k v)) s'' w := by
  have hm : stagedOf s._0 = a.map := h.2.1
  refine ⟨fun v => pure (getMutWb s k v), getMutS s k, ?_, ?_, ?_⟩
  · show commonware_storage.metadata.storage.Metadata.get_mut s k = _
    rw [getMut_eq s k h.1.valid, hm]
  · unfold getMutS
    cases hk : stagedOf s._0 k with
    | none => exact h
    | some v0 =>
      have hr := rep_putS a s w k v0 h
      have ha : a.step (.put k v0) = a := by
        have hk' : a.map k = some v0 := by rw [← hm]; exact hk
        have hset : setKey a.map k (some v0) = a.map := by
          funext q
          by_cases hq : q = k
          · subst hq; simp [setKey, hk']
          · simp [setKey, hq]
        show { a with map := setKey a.map k (some v0) } = a
        rw [hset]
      rw [ha] at hr
      exact hr
  · intro x v hx
    refine ⟨getMutWb s k v, rfl, ?_⟩
    have hk : stagedOf s._0 k = some x := by rw [hm]; exact hx
    unfold getMutWb
    rw [hk]
    exact rep_putS a s w k v h

/-- `upsert` with a closure that maps the value it is given by `g`: put of `g` of the stored value,
or of the default zero. -/
theorem upsert_clause (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64) (g : V64 → V64)
    (d : M Unit)
    (h : RealRep a s w) :
    ∃ s', (realOps Storage U64 V64 Unit).upsert s k ⟨fun x => pure ((), g x), d⟩ =
      pure ((), s') ∧
      RealRep (a.step (.put k (g ((a.map k).getD ⟨0⟩)))) s' w := by
  have hm : stagedOf s._0 = a.map := h.2.1
  refine ⟨_, upsert_eq s k g d h.1.valid, ?_⟩
  rw [hm]
  exact rep_putS a s w k _ h

/-- `put_sync` commits the entries after the put. -/
theorem put_sync_clause
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64) (v : V64)
    (h : RealRep a s w) (hf : Fits240 (setKey a.map k (some v))) (hr : 0 < a.room) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC (a.step (.put k v))
        (TornAfter RealRep tornAt (a.step (.put k v)))
        (TornAfter RealRep tornCutAt (a.step (.put k v)))))
      (call ((realOps Storage U64 V64 Unit).put_sync s k v))
      (syncPost RealRep opensC durableAt cutC (a.step (.put k v))
        (TornAfter RealRep tornAt (a.step (.put k v)))
        (TornAfter RealRep tornCutAt (a.step (.put k v)))) w := by
  have h1 := rep_putS a s w k v h
  have hs := sync_clause (a.step (.put k v)) (putS s k v) w h1 hf hr
  show wpv _ (commonware_storage.metadata.storage.Metadata.put_sync.closure_0 s k v) _ w
  rw [put_sync_wpv s k v h.1.valid]
  exact wpv_sync_torn (fun d hd => ⟨putS s k v, w, h1, hd⟩) (fun d hd => ⟨putS s k v, w, h1, hd⟩)
    hs

/-- `upsert_sync` commits the entries after the upsert. -/
theorem upsert_sync_clause
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (g : V64 → V64) (d : M Unit) (h : RealRep a s w)
    (hf : Fits240 (setKey a.map k (some (g ((a.map k).getD ⟨0⟩))))) (hr : 0 < a.room) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC (a.step (.put k (g ((a.map k).getD ⟨0⟩))))
        (TornAfter RealRep tornAt (a.step (.put k (g ((a.map k).getD ⟨0⟩)))))
        (TornAfter RealRep tornCutAt (a.step (.put k (g ((a.map k).getD ⟨0⟩)))))))
      (call ((realOps Storage U64 V64 Unit).upsert_sync s k ⟨fun x => pure ((), g x), d⟩))
      (syncPost RealRep opensC durableAt cutC (a.step (.put k (g ((a.map k).getD ⟨0⟩))))
        (TornAfter RealRep tornAt (a.step (.put k (g ((a.map k).getD ⟨0⟩)))))
        (TornAfter RealRep tornCutAt (a.step (.put k (g ((a.map k).getD ⟨0⟩)))))) w := by
  have hm : stagedOf s._0 = a.map := h.2.1
  have h1 := rep_putS a s w k (g ((a.map k).getD ⟨0⟩)) h
  have hs := sync_clause _ _ w h1 hf hr
  show wpv _ (commonware_storage.metadata.storage.Metadata.upsert_sync.closure_0 s k _) _ w
  rw [upsert_sync_wpv s k g d h.1.valid, hm]
  exact wpv_sync_torn (fun d hd => ⟨_, w, h1, hd⟩) (fun d hd => ⟨_, w, h1, hd⟩) hs

/-- `keys` holds every staged key once. -/
theorem keys_clause (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRep a s w) :
    ∃ l, (realOps Storage U64 V64 Unit).keys s = pure ⟨l⟩ ∧ l.Nodup ∧
      ∀ k, k ∈ l ↔ a.map k ≠ none := by
  have hv := h.1.valid
  refine ⟨s._0.map.entries.map Prod.fst, storeKeys_eq s,
    hv.sorted.imp fun h => Nat.ne_of_lt h ∘ fun e => by rw [e], fun k => ?_⟩
  rw [← h.2.1]
  show _ ↔ Std.Collections.lookup k s._0.map.entries ≠ none
  rw [Std.CollectionsLaws.lookup_u64]
  constructor
  · intro hk
    obtain ⟨⟨k', v⟩, hmem, rfl⟩ := List.mem_map.mp hk
    rw [lookup_of_mem hv.sorted hmem]
    exact Option.some_ne_none v
  · intro hk
    exact Classical.byContradiction fun hn => hk (Std.CollectionsLaws.lookup_none_of_not_mem hn)

/-! ## No leftover of an interrupted commit -/

/-- A copy that loads holds no byte, or ends in the CRC-32C of the bytes before it. -/
theorem empty_or_verifies_of_loads {b : Bytes} (h : Loads b) : b = #[] ∨ Verifies b := by
  obtain ⟨ver, raw, hi⟩ := h
  by_cases h0 : b.size = 0
  · exact .inl (Array.eq_empty_of_size_eq_zero h0)
  · by_cases hv : Verifies b
    · exact .inr hv
    · unfold image at hi
      simp only [h0, hv, ite_false, reduceCtorEq] at hi

/--
No leftover of an interrupted commit survives an open: every handle that a run reaches shows,
in every crash state of its world, on both blobs of its partition the bytes it keeps, and those
bytes load. `Metadata::init` truncates a copy that fails validation to zero and syncs before it
returns, and a commit writes whole copies, so the target of the next commit holds a whole copy
or no byte.

Premises: `RealRep a s w`.
- For every crash state `d` of `w` and each copy `i`: the blob of copy `i` in `d` shows the
  bytes the handle keeps of it, and they load.
-/
theorem no_resurrect {a : View U64 V64 Unit} {s : Store} {w : World} (h : RealRep a s w) :
    ∀ d, crashStates w d → ∀ i, i < 2 →
      copyBytes d a.cfg.partition i = copiesOf w s._0 i ∧ Loads (copiesOf w s._0 i) := by
  obtain ⟨hl, -, hp, -⟩ := h
  intro d hd i hi
  rw [← hp]
  exact ⟨hl.copyBytes_crash hd hi, hl.valid.loads i hi⟩

end Commonware.Proofs.Interface.Metadata.Real
