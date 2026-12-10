import Commonware.Proofs.JournalRealScope
import Commonware.Proofs.JournalRealNames

/-!
# The scope of a reopen, at rest

`KeepsS` (`JournalRealScope.lean`) is a disk that a reopen of the fixed journal covers: the kept
items (`KeepsR`) and the scope of the recovery theorems (`ScopeJ`). Every crash state of the
world of a handle meets it when the boxed state meets `RepS` beside `RepI` (`RepS.keptS`):

```text
 field    of every crash state, or of the handle          ScopeJ field it gives
 names    no blob in {p}, at most blob lo in {p}-blobs   legacy, only
 wm       the store holds a watermark that is 0 or at    wm_room, wm_lo
          least the first position of blob lo
 room     blob lo leaves a page below the file limit     room
 margin   the store has room for four commits beyond     vroom (every copy is older than the
          the syncs of the view                          next version of the store)
 fits     a whole blob and two pages fit the file limit  room, after a write of the tail page
```

`wf`, `lo_lt`, `wm_lt` and `upper` follow from `RepI`: a tame world, a start below 2^64, a
watermark at most a backed position, and no backed position past the size (`RepI.upper`).
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal
open Commonware.Proofs.FixedJournal.LawsW (Geom Backed)
open Commonware.Proofs.FixedJournal.R3Pub (JCfg homeOf)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.metadata (Config)

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-! ## The facts of a disk -/

/-- No blob in the legacy partition `{p}`, and at most blob `lo` in `{p}-blobs`. -/
def NamesS (cfg : JCfg) (lo : Nat) (d : Disk) : Prop :=
  d.names cfg.partition = [] ∧
    (d.names (blobsName cfg.partition) = [] ∨
      d.names (blobsName cfg.partition) = [(geomOf (A := A) cfg).key lo])

/-- The checkpoint store holds a watermark, 0 or at least the first position of blob `lo`. -/
def WmS (cfg : JCfg) (lo : Nat) (d : Disk) : Prop :=
  ∃ x : U64, wmOf (durableOf (homeOf cfg.partition).partition d) = some x ∧
    (x.toNat = 0 ∨ lo * cfg.items_per_blob.val.toNat ≤ x.toNat)

/-- Every object under the name of blob `lo` leaves room for one more page below the largest
file size of the storage. -/
def RoomS (cfg : JCfg) (lo : Nat) (d : Disk) : Prop :=
  ∀ (j : Nat) (f : File), d.files[j]? = some f →
    f.name = some ⟨blobsName cfg.partition, (geomOf (A := A) cfg).key lo⟩ →
    f.durable.size + (psOfCfg cfg + 12) + dataOffset ≤ fileMax

/--
A whole blob of configuration `cfg` and two more physical pages fit the largest file size of the
storage above the data offset. So the page that the items of a blob end in, and one page more,
stay inside the file limit (2^63 - 1 bytes). `Journal::init` does not check it, and the
documentation of the configuration does not state it: a configuration whose blobs reach the
file limit is out of the scope of the reopen.
-/
def CfgFits (cfg : JCfg) : Prop :=
  (cfg.items_per_blob.val.toNat * (FixedRecovery.chunk A).toNat / psOfCfg cfg + 2) *
    (psOfCfg cfg + 12) + dataOffset ≤ fileMax

/-! ## The facts of a handle -/

/-- The boxed state `j` of a journal handle in world `w` of view `a` keeps every crash state in
the scope of a reopen (the table of the module). -/
structure RepS
    (a : View A JCfg) (j : Inner Storage A) (w : World) : Prop where
  /-- No blob in `{p}`, at most blob `lo` in `{p}-blobs`. -/
  names : CrashSafe (NamesS (A := A) a.cfg (loOf a.cfg a.start)) w
  /-- The store holds a watermark, 0 or in blob `lo` or above. -/
  wm : CrashSafe (WmS a.cfg (loOf a.cfg a.start)) w
  /-- Blob `lo` leaves room for a page. -/
  room : CrashSafe (RoomS (A := A) a.cfg (loOf a.cfg a.start)) w
  /-- The store has room for the syncs of the view and four more commits. -/
  margin : a.room + 4 ≤ ((storeContract 0).abs j.checkpoint.metadata).headroom
  /-- A whole blob and two pages fit the file limit. -/
  fits : CfgFits (A := A) a.cfg

/-- Every copy of the store of a handle with room for four commits has a version at least six
below 2^64: the copies of a live idle store are older than its next version. -/
theorem vroom_rest
    {a : View A JCfg} {j : Inner Storage A} {w : World} (h : RepI a j w) (hs : RepS a j w) :
    CrashSafe (fun d => ∀ i, i < 2 →
      (copyOf (copyBytes d (homeOf a.cfg.partition).partition i)).1.toNat + 1 + 4 < 2 ^ 64)
      w := by
  obtain ⟨k, -, hr, -⟩ := h.ready
  have hli : LiveIdle j.checkpoint.metadata w :=
    Journal.HealthyInit.liveIdle_of_quiet hr.live h.cp_quiet
  have hpart : j.checkpoint.metadata._0.partition = (homeOf a.cfg.partition).partition :=
    congrArg (fun c : Config Unit => c.partition) hr.home
  have hm : 4 ≤ (absOf j.checkpoint.metadata).headroom := by
    have := hs.margin
    show 4 ≤ ((storeContract 0).abs j.checkpoint.metadata).headroom
    omega
  intro d hd i hi
  have hc := (hli.copiesR hm d hd i hi).2
  rw [hpart] at hc
  exact hc

/-- The watermark a crash state shows lies at or below the bound `m` of the backed positions, so
below the end of blob `lo` when `m` is. -/
theorem wmAt_lt
    {cfg : JCfg} {v : Nat → A} {p k m : Nat} {d : Disk}
    (hk : KeepsR (A := A) cfg v p k m d)
    (hup : ∀ x : U64, Backed (geomOf (A := A) cfg) (loOf cfg p) d x → x.toNat ≤ m)
    (hm : m < (loOf cfg p + 1) * cfg.items_per_blob.val.toNat) :
    wmAt cfg d < (loOf cfg p + 1) * cfg.items_per_blob.val.toNat := by
  obtain ⟨-, -, -, -, ⟨b, hw, hbb⟩, -, -⟩ := hk
  have hw' : Commonware.Proofs.Journal.WmLe (durableOf (homeOf cfg.partition).partition d) b := hw
  have h1 := wm_le hw'
  have h2 := hup b hbb
  unfold wmAt
  omega

/--
At rest every crash state of the world of a handle is in the scope of a reopen: it keeps the
items of the view and backs no position past its size (`RepI.keptU`), and meets `ScopeJ` at the
oldest blob of the view.

Premises: `RepI a j w`, `RepS a j w`, items of nonzero size.
-/
theorem RepS.keptS
    {a : View A JCfg} {j : Inner Storage A} {w : World} (h : RepI a j w) (hs : RepS a j w)
    (hit : 0 < (FixedRecovery.chunk A).toNat) : SafeAt (KeptBy (KeepsS (A := A)) a) w := by
  obtain ⟨ht, hc⟩ := RepI.keptU h hit
  have hv := vroom_rest h hs
  refine ⟨ht, fun d hd => ?_⟩
  obtain ⟨hk, hup⟩ := hc d hd
  obtain ⟨hn1, hn2⟩ := hs.names d hd
  obtain ⟨x, hx, hxl⟩ := hs.wm d hd
  have hwm : wmAt a.cfg d = x.toNat := by
    unfold wmAt
    rw [hx]
    rfl
  have hst : a.start < 2 ^ 64 := by
    rw [← h.start]
    exact UInt64.toNat_lt _
  refine ⟨hk,
    { wf := ht.disk.crashStates hd
      legacy := hn1
      only := hn2
      lo_lt := by unfold loOf; exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hst
      room := hs.room d hd
      vroom := hv d hd
      wm_room := .inl ⟨x, hx⟩
      wm_lo := by rw [hwm]; exact hxl
      wm_lt := wmAt_lt hk hup h.end_lt
      upper := hup
      m_lt := h.end_lt }⟩

/-! ## The representation with the scope, and `append` -/

/-- The boxed state of a handle stands for its view (`RepI`) and keeps every crash state in the
scope of a reopen (`RepS`). -/
def RealRepS
    (a : View A JCfg) (s : commonware_storage.journal.contiguous.fixed.Journal Storage A)
    (w : World) : Prop :=
  RepI a s._0 w ∧ RepS a s._0 w

/-- The crash facts of `RepS` at the oldest blob of view `a`. -/
def ScopeR (a : View A JCfg) (d : Disk) : Prop :=
  NamesS (A := A) a.cfg (loOf a.cfg a.start) d ∧ WmS a.cfg (loOf a.cfg a.start) d ∧
    RoomS (A := A) a.cfg (loOf a.cfg a.start) d

/-- A larger bound of the items below the end of blob `lo` keeps the scope. -/
theorem ScopeJ.mono {cfg : JCfg} {lo m m' : Nat} {d : Disk} (h : ScopeJ (A := A) cfg lo m d)
    (hm : m ≤ m') (hm' : m' < (lo + 1) * cfg.items_per_blob.val.toNat) :
    ScopeJ (A := A) cfg lo m' d :=
  { h with upper := fun x hx => Nat.le_trans (h.upper x hx) hm, m_lt := hm' }

open commonware_storage.journal.contiguous.fixed (Journal) in
/--
The clause `append_spec` at `KeepsS`, for `u64` items on the fast path: the append issues no
request, so every crash state of every world it passes through is one of the start, in the scope
of a reopen with the bound one higher, and the handle it returns keeps the store of the start.

Premises: the handle stands for view `a` with the scope (`RealRepS`), and the append is in
scope (`AppendFits`).
- Ok (s', pos): `pos = a.size` and `s'` stands for the view with one more item, with the scope.
- Err, panic, divergence: never.
- crash: every crash state keeps the items of `a`, backs no position past `a.size + 1` and is in
  the scope of a reopen.
-/
theorem append_clauseS [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (a : View U64 JCfg) (s : Journal Storage U64) (w : World) (x : U64)
    (h : RealRepS a s w) (hf : AppendFits a) :
    wpv (SafeAt (KeptBy (KeepsS (A := U64)) (a.step (.append x))))
      (call ((realOps (A := U64)).append s x)) (appendPost RealRepS (KeepsS (A := U64)) a x)
      w := by
  have hit : 0 < (FixedRecovery.chunk U64).toNat := by decide
  obtain ⟨hI, hS⟩ := h
  have h0 : SafeAt (fun d => KeptBy (KeepsS (A := U64)) (a.step (.append x)) d ∧
      ScopeR (A := U64) a d) w := by
    obtain ⟨ht, hc⟩ := RepS.keptS hI hS hit
    refine ⟨ht, fun d hd => ⟨?_, hS.names d hd, hS.wm d hd, hS.room d hd⟩⟩
    obtain ⟨hk, hsc⟩ := hc d hd
    exact ⟨hk, hsc.mono (Nat.le_succ _) hf.2.1⟩
  have hi := append_inner a s._0 w x hI hf h0
  have hw : wpv (SafeAt (KeptBy (KeepsS (A := U64)) (a.step (.append x))))
      (Inner.append.closure_0 s._0 x >>= fun r => pure (rewrapAppend s r))
      (appendPost RealRepS (KeepsS (A := U64)) a x) w := by
    refine wpv_bind_of (wpv_mono (Commonware.Proofs.Interface.wpv_withV hi) (fun _ _ h => h) id
      (fun _ h => h) id (V' := SafeAt (KeptBy (KeepsS (A := U64)) (a.step (.append x))))
      fun _ hv => ⟨hv.1, fun d hd => (hv.2 d hd).1⟩) ?_ id (fun _ h => h.1.elim) id
    intro r w' ⟨hq, hv⟩
    rw [wpv_pure]
    rcases r with ⟨j', pos⟩ | e
    · refine ⟨⟨hq.1, hq.2.1, ?_⟩, ⟨hv.1, fun d hd => (hv.2 d hd).1⟩⟩
      exact { names := fun d hd => (hv.2 d hd).2.1
              wm := fun d hd => (hv.2 d hd).2.2.1
              room := fun d hd => (hv.2 d hd).2.2.2
              margin := by rw [hq.2.2]; exact hS.margin
              fits := hS.fits }
    · exact hq.elim
  have hc : call ((realOps (A := U64)).append s x) = Journal.append.closure_0 s x := by
    simp only [call, realOps, Journal.append, pure_bind]
  rw [hc]
  exact (wpv_congr_erase (append_body s x) _ _ _).mpr hw

end Commonware.Proofs.Interface.Journal.Real
