import Commonware.Proofs.JournalRealInitEmptyOk

/-!
# The disks a reopen of the fixed journal covers

`Spec.init_spec` of the journal interface opens a disk that a crash left and that keeps the
items `p .. k` and holds none at or above `m`. The recovery theorems at the generated code
(`R3Main.journal_recovery_always`, `R3Pub.journal_complete`, through `init_handle` and
`init_handle_complete`) take more of that disk than the kept items (`KeepsR`): the facts below,
`ScopeJ`, each stated over the disk in the layout of the configuration and its oldest blob
`lo`. `KeepsS` is `KeepsR` with them.

```text
 field    what the disk holds                          what recovery takes of it
 wf       a well-formed disk                           the reopen of the store (StoreD.wf)
 legacy   no blob in the partition {p}                 OpenBytes.legacy_empty
 only     no blob in {p}-blobs but blob lo             OpenBytes.names, lo_linked, pf
 room     blob lo leaves room for one more page        OpenBytes.room: the open of the tail
          below the largest file size                  writer can write a page
 vroom    the version of each copy of the store        StoreD.room at four commits: the open
          leaves room for four commits                 commits at most twice and leaves the
                                                       reopened journal a sync
 wm_room  the store holds a watermark, or each copy    the open of a disk with no watermark
          leaves room for six commits                  commits it, and the store it returns
                                                       keeps room for four
 wm_lo    the watermark is 0 or in blob lo or above    OpenBytes.lo_wm
 wm_lt    the watermark lies below the end of blob lo  no blob below it to trust (OpenBytes.pf)
 upper    no position above m is backed                the reopen shows no item at or above m
 m_lt     m lies below the end of blob lo              the reopen ends in blob lo: its tail
                                                       blob is lo, and it opens no later blob
```

What the scope leaves out, each with its least member:
- a store with no watermark whose copies leave no room for six commits: no watermark entry and
  a copy that verifies with version 2^64 - 7. No code writes it. The journal puts the
  watermark in the store before every sync of the checkpoint but a clear (`persist`,
  `start_watermark_sync`, checkpoint.rs), and an open resets a copy that does not verify to
  an empty one (`normalize`, storage.rs). A store of the format with no watermark, which
  `recover_bounds` still opens ("Legacy journals have no watermark"), spends one version per
  commit. The journal leaves no watermark only in a crash inside its first `Journal::init` on
  a storage with no blob, before the first copy of the checkpoint is durable: no entry, no
  item and copies of version 0, which the scope holds.
- a copy at version 2^64 - 5: only the last four commits of the version counter write it,
  past the syncs the room of a view counts.
- a blob in the legacy partition `{p}` (`Partition::select`, blobs.rs).
- a second blob in `{p}-blobs`: an append that fills blob `lo`, out of the scope of
  `AppendFits`.
- a bound `m` at or past the end of blob `lo` (`m_lt`). Without it the scope holds a disk whose
  reopen leaves it: blob `lo` full of items in pages that pass the check, and no later blob.
  Recovery ends there, so `publish` makes blob `lo + 1` the tail and `Writable::recover`
  opens it (blobs.rs): a crash after that open shows two blobs. Its least member: blob 0 of one
  item of a journal with one item per blob, and no checkpoint copy. The journal writes such a
  disk in an append that fills blob `lo` (out of the scope of `AppendFits`): a crash inside
  its rollover (`seal_tail`) before the open of the next blob reaches the disk.

`reopen_premises` derives `RebootWith` and `OpenBytes` from `KeepsS` and a new run
(`NextRunR`), and `reopen_complete_premises` the premises of `journal_complete` at the largest
backed position the checkpoint vouches for. So the recovery theorems speak of every disk that
`KeepsS` admits, not only of an empty storage (`recovery_premises_witness`).
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal
open Commonware.Proofs.FixedJournal.LawsW (Geom Backed BlobBacked NamedHas)
open Commonware.Proofs.FixedJournal.R3Pub (JCfg homeOf)
open Commonware.Proofs.FixedJournal.R3Reboot (rebootCells CallerMem RebootWith StoreD)

/-! ## A crash leaves every object settled -/


/-- The reboot of a disk lists the names it lists. -/
theorem names_reboot (d : Disk) (part : String) : d.reboot.names part = d.names part := by
  simp only [Disk.reboot, Disk.mapFiles, Disk.names, List.filterMap_map]
  rfl

/-- The object at an index of the reboot of a disk: the object of the disk, with no lease. -/
theorem files_reboot (d : Disk) (j : Nat) :
    d.reboot.files[j]? = d.files[j]?.map fun f => { f with lease := .absent } := by
  simp [Disk.reboot, Disk.mapFiles]

/-- A linked object of a disk lists its name in its partition. -/
theorem mem_names {d : Disk} {j : Nat} {f : File} {nm : BlobName} (hf : d.files[j]? = some f)
    (hn : f.name = some nm) : nm.name ∈ d.names nm.partition := by
  unfold Disk.names
  rw [List.mem_filterMap]
  refine ⟨f, List.mem_of_getElem? hf, ?_⟩
  rw [hn]
  simp


/-! ## The scope -/

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-- The watermark that the checkpoint store of a journal with configuration `cfg` reopens to
on disk `d`, 0 where it holds none. -/
noncomputable def wmAt (cfg : JCfg) (d : Disk) : Nat :=
  ((wmOf (durableOf (homeOf cfg.partition).partition d)).getD 0).toNat

/-- Disk `d` is in the scope of a reopen of a journal with configuration `cfg` whose oldest
blob is `lo`, and holds no item above `m` (the table of the module). -/
structure ScopeJ (cfg : JCfg) (lo m : Nat) (d : Disk) : Prop where
  wf : d.WellFormed
  legacy : d.names cfg.partition = []
  only : d.names (blobsName cfg.partition) = [] ∨
    d.names (blobsName cfg.partition) = [(geomOf (A := A) cfg).key lo]
  lo_lt : lo < 2 ^ 64
  room : ∀ (j : Nat) (f : File), d.files[j]? = some f →
    f.name = some ⟨blobsName cfg.partition, (geomOf (A := A) cfg).key lo⟩ →
    f.durable.size + (psOfCfg cfg + 12) + dataOffset ≤ fileMax
  vroom : ∀ i, i < 2 →
    (copyOf (copyBytes d (homeOf cfg.partition).partition i)).1.toNat + 1 + 4 < 2 ^ 64
  wm_room : (∃ x, wmOf (durableOf (homeOf cfg.partition).partition d) = some x) ∨
    ∀ i, i < 2 →
      (copyOf (copyBytes d (homeOf cfg.partition).partition i)).1.toNat + 1 + 6 < 2 ^ 64
  wm_lo : wmAt cfg d = 0 ∨ lo * cfg.items_per_blob.val.toNat ≤ wmAt cfg d
  wm_lt : wmAt cfg d < (lo + 1) * cfg.items_per_blob.val.toNat
  upper : ∀ x : U64, Backed (geomOf (A := A) cfg) lo d x → x.toNat ≤ m
  m_lt : m < (lo + 1) * cfg.items_per_blob.val.toNat

/-- Disk `d` keeps the items `p .. k` of a journal with configuration `cfg` (`KeepsR`) and is
in the scope of a reopen with no item at or above `m` (`ScopeJ`). -/
def KeepsS
    (cfg : JCfg) (v : Nat → A) (p k m : Nat) (d : Disk) : Prop :=
  KeepsR (A := A) cfg v p k m d ∧ ScopeJ (A := A) cfg (loOf cfg p) m d

/-- Entries that hold the watermark only stage no clear and no boundary hint, and only keys of
a checkpoint. -/
theorem wmOnly_facts {e : CpEntries} (h : Scope.WmOnly e) :
    clearOf e = none ∧ hintOf e = none ∧ CpKeys e := by
  refine ⟨?_, ?_, fun k hk => ?_⟩
  · simp [clearOf, u64Of, h 2 (by decide)]
  · simp [hintOf, u64Of, h 1 (by decide)]
  · by_cases h3 : k = 3
    · exact .inr (.inr h3)
    · exact absurd (h k h3) hk

/-- A linked object of the reboot of a disk in scope whose name is that of blob `k` of the blob
partition is blob `lo`. -/
theorem ScopeJ.linked_lo {cfg : JCfg} {lo m : Nat} {d : Disk} (h : ScopeJ (A := A) cfg lo m d)
    {j : Nat} {f : File} {k : U64} (hf : d.reboot.files[j]? = some f)
    (hn : f.name = some (R3R.nmOf (geomOf (A := A) cfg) k)) : k.toNat = lo := by
  rw [files_reboot] at hf
  cases hg : d.files[j]? with
  | none => rw [hg] at hf; cases hf
  | some g =>
    rw [hg, Option.map_some, Option.some.injEq] at hf
    subst hf
    have hm := mem_names hg hn
    have hpart : (R3R.nmOf (geomOf (A := A) cfg) k).partition = blobsName cfg.partition := rfl
    rw [hpart] at hm
    rcases h.only with h0 | h1
    · rw [h0] at hm
      cases hm
    · rw [h1, List.mem_singleton] at hm
      have hk : Recover.blobKey k.toNat.toUInt64 = Recover.blobKey lo.toUInt64 := hm
      have h2 := congrArg UInt64.toNat (R3R.blobKey_inj hk)
      have h3 := k.toNat_lt
      have h4 := h.lo_lt
      simp only [Nat.toUInt64_eq, UInt64.toNat_ofNat'] at h2
      omega

/-- An object of the reboot of a crash state is an object of the crash state with no lease, and
it is settled, committed and has no pending mutation. -/
theorem reboot_file {w₀ : World} {d : Disk} (hd : crashStates w₀ d) {j : Nat} {f : File}
    (hf : d.reboot.files[j]? = some f) :
    ∃ g, d.files[j]? = some g ∧ f = { g with lease := .absent } ∧ g.log = [] ∧
      g.link = .settled ∧ g.tentative = false := by
  rw [files_reboot] at hf
  cases hg : d.files[j]? with
  | none => rw [hg] at hf; cases hf
  | some g =>
    rw [hg, Option.map_some, Option.some.injEq] at hf
    exact ⟨g, rfl, hf.symm, crashStates_clean hd hg⟩

/-- An object that a crash state holds under a name is linked under that name on its reboot. -/
theorem linked_of_named {w₀ : World} {d : Disk} (hd : crashStates w₀ d) {nm : BlobName}
    {P : Bytes → Prop} (h : NamedHas nm P d) : ∃ j f, R3W.Linked d.reboot j f nm := by
  obtain ⟨j, g, hg, hn, -⟩ := h
  obtain ⟨-, hs, ht⟩ := crashStates_clean hd hg
  refine ⟨j, { g with lease := .absent }, ⟨?_, hn, hs, ht⟩⟩
  rw [files_reboot, hg]
  rfl

/-- A blob that the backing of position `b` covers is linked on the reboot of a crash state. -/
theorem linked_of_backed {w₀ : World} {d : Disk} (hd : crashStates w₀ d) {G : Geom} {lo : Nat}
    {b k : U64} (hb : Backed G lo d b) (h1 : lo ≤ k.toNat) (h2 : k.toNat * G.perBlob < b.toNat) :
    ∃ j f, R3W.Linked d.reboot j f (R3R.nmOf G k) :=
  linked_of_named hd (hb k.toNat h1 h2)

/-- The blobs that the walk of the open counts at position `K` (`R3Open.bk`) are linked on the
reboot of a crash state that backs `K`. -/
theorem linked_of_bk {w₀ : World} {d : Disk} (hd : crashStates w₀ d) {G : Geom} {lo : Nat}
    {K b k : U64} (hb : Backed G lo d b) (hKb : K.toNat ≤ b.toNat)
    (hk : 0 < R3Open.bk G lo K k) : ∃ j f, R3W.Linked d.reboot j f (R3R.nmOf G k) := by
  unfold R3Open.bk at hk
  split at hk
  · rename_i h
    exact linked_of_backed hd hb h.1 (by omega)
  · omega

/-- The watermark that entries hold lies at or below a position `b` they are under. -/
theorem wm_le {e : CpEntries} {b : U64} (h : Commonware.Proofs.Journal.WmLe e b) :
    ((wmOf e).getD 0).toNat ≤ b.toNat := by
  cases hw : wmOf e with
  | none => simp
  | some n =>
    have h1 := h n hw
    rw [FixedRecovery.toInt_eq_toNat, FixedRecovery.toInt_eq_toNat] at h1
    simp only [Option.getD_some]
    omega

/--
The premises of the recovery theorems (`init_handle`) hold of every new run on a disk in scope:
the reboot predicate (`RebootWith`) and `OpenBytes` at the layout of the configuration, with
room for four commits.

Premises: `d` is a crash state, `KeepsS` of it, and `w` is a new run on it (`NextRunR`).
-/
theorem reopen_premises
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    {cfg : JCfg} {v : Nat → A} {p k m : Nat} {w₀ : World} {d : Disk} (hd : crashStates w₀ d)
    (hk : KeepsS (A := A) cfg v p k m d) {w : World} (hn : NextRunR cfg d w) :
    ∃ tape cs, w = rebootCells d tape cs ∧
      RebootWith (Backed (geomOf (A := A) cfg) (loOf cfg p)) 4
        (homeOf cfg.partition).partition d ∧
      R3Open.OpenBytes (A := A) 4 (geomOf (A := A) cfg) (loOf cfg p) (homeOf cfg.partition) cfg
        (durableOf (homeOf cfg.partition).partition d) (rebootCells d tape cs) := by
  obtain ⟨⟨tape, cs, rfl⟩, ⟨x, hx⟩, hc⟩ := hn
  obtain ⟨⟨y, -, -, ho, ⟨b, hw, hbb⟩, hwo, hcl⟩, hs⟩ := hk
  have hwo' : Scope.WmOnly (durableOf (homeOf cfg.partition).partition d) := hwo
  have hw' : Commonware.Proofs.Journal.WmLe (durableOf (homeOf cfg.partition).partition d) b := hw
  obtain ⟨hclr, hhint, hkeys⟩ := wmOnly_facts hwo'
  have hps := (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat_lt
  have hwb := wm_le hw'
  refine ⟨tape, cs, rfl, ⟨⟨hs.wf, fun i hi => ?_, hs.vroom, hkeys, ho⟩, fun t ht => ?_,
    .inl ⟨b, hw', hbb⟩⟩, ?_⟩
  · have := hcl i hi
    omega
  · rw [hclr] at ht
    cases ht
  refine
    { part := rfl
      key := fun x => by simp [geomOf]; rfl
      per_blob := rfl
      per_blob_pos := ipb_pos cfg
      item := rfl
      item_pos := hA
      page := rfl
      page_pos := (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).ne
      cap := hc.2.2
      legacy_empty := ?_
      names := ?_
      clean := fun j f nm hf _ _ => ?_
      room := fun k' => ⟨by unfold geomOf fileMax dataOffset; simp only; omega,
        fun j f hf hn c hcut => ?_⟩
      present := fun k' hk' => linked_of_bk hd hbb hwb hk'
      pf := fun k' hold j f hl c _ => ?_
      cnt := ⟨x, hx⟩
      keys := hkeys
      clear_wm := fun t ht => by rw [hclr] at ht; cases ht
      lo_wm := hs.wm_lo
      hint_al := fun h hh => by rw [hhint] at hh; cases hh
      clear_al := fun t ht => by rw [hclr] at ht; cases ht
      lo_linked := fun k' j f hl =>
        ⟨k', Nat.le_of_eq (hs.linked_lo hl.file hl.name), j, f, hl⟩ }
  · show d.reboot.names cfg.partition = []
    rw [names_reboot]
    exact hs.legacy
  · show (d.reboot.names (blobsName cfg.partition)).length < 2 ^ 56
    rw [names_reboot]
    rcases hs.only with h0 | h1
    · rw [h0]; simp
    · rw [h1]; simp
  · obtain ⟨g, -, rfl, -, hl, ht⟩ := reboot_file hd hf
    exact ⟨hl, ht⟩
  · have hlo := hs.linked_lo hf hn
    obtain ⟨g, hg, rfl, hlog, -, -⟩ := reboot_file hd hf
    have hc' : c = g.durable := (crashContents_nil _ _).mp (by simpa [hlog] using hcut)
    rw [hc']
    refine hs.room j g hg ?_
    have hn' : g.name = some (R3R.nmOf (geomOf (A := A) cfg) k') := hn
    rw [hn']
    simp only [R3R.nmOf, hlo]
    rfl
  · have hlo := hs.linked_lo hl.file hl.name
    exfalso
    rcases hold with h1 | ⟨a, b', hka, hab, -, j', f', hl'⟩
    · have hb1 := FixedRecovery.toInt_blobOf
        ((wmOf (durableOf (homeOf cfg.partition).partition d)).getD 0) cfg.items_per_blob.val
      simp only [FixedRecovery.toInt_eq_toNat] at hb1
      have hb2 : (FixedRecovery.blobOf ((wmOf (durableOf (homeOf cfg.partition).partition d)).getD
          0) cfg.items_per_blob.val).toNat =
          ((wmOf (durableOf (homeOf cfg.partition).partition d)).getD 0).toNat /
            cfg.items_per_blob.val.toNat := by exact_mod_cast hb1
      have hlt := hs.wm_lt
      unfold wmAt at hlt
      have hdiv : ((wmOf (durableOf (homeOf cfg.partition).partition d)).getD 0).toNat /
          cfg.items_per_blob.val.toNat ≤ loOf cfg p :=
        Nat.le_of_lt_succ ((Nat.div_lt_iff_lt_mul (ipb_pos cfg)).mpr hlt)
      have h1' : k'.toNat < _ := h1
      rw [hb2] at h1'
      omega
    · have hb' := hs.linked_lo hl'.file hl'.name
      have h5 : k'.toNat < a.toNat := hka
      have h6 : a.toNat < b'.toNat := hab
      omega

/--
The premises of `journal_complete` (`init_handle_complete`) hold of every new run on a disk in
scope at a position `K` at least the kept `k`: the larger of `k` and a backed position that
the watermark lies under. So every crash state of the open backs `K`, and an Ok open ends at
or above `K` when `K` lies above the first position of blob `lo`.

Premises: `d` is a crash state and `KeepsS` of it.
-/
theorem reopen_complete_premises
    {cfg : JCfg} {v : Nat → A} {p k m : Nat} {w₀ : World}
    {d : Disk} (hd : crashStates w₀ d) (hk : KeepsS (A := A) cfg v p k m d) (tape : Nat → Nat)
    (cs : CallerMem) :
    ∃ K : U64, k ≤ K.toNat ∧
      ((wmOf (durableOf (homeOf cfg.partition).partition d)).getD 0).toNat ≤ K.toNat ∧
      Backed (geomOf (A := A) cfg) (loOf cfg p) d K ∧
      (∀ k' : U64, 0 < R3Open.bk (geomOf (A := A) cfg) (loOf cfg p) K k' →
        ∃ j f, R3W.Linked (rebootCells d tape cs).disk j f (R3R.nmOf (geomOf (A := A) cfg) k')) ∧
      (∀ k' j f, R3W.Linked (rebootCells d tape cs).disk j f
        (R3R.nmOf (geomOf (A := A) cfg) k') → loOf cfg p ≤ k'.toNat) ∧
      hintOf (durableOf (homeOf cfg.partition).partition d) = none ∧
      clearOf (durableOf (homeOf cfg.partition).partition d) = none := by
  obtain ⟨⟨y, hy, hby, -, ⟨b, hw, hbb⟩, hwo, -⟩, hs⟩ := hk
  have hwo' : Scope.WmOnly (durableOf (homeOf cfg.partition).partition d) := hwo
  have hw' : Commonware.Proofs.Journal.WmLe (durableOf (homeOf cfg.partition).partition d) b := hw
  obtain ⟨hclr, hhint, -⟩ := wmOnly_facts hwo'
  have hwb := wm_le hw'
  by_cases hyb : y.toNat ≤ b.toNat
  · refine ⟨b, by omega, hwb, hbb, fun k' hk' => linked_of_bk hd hbb (Nat.le_refl _) hk',
      fun k' j f hl => Nat.le_of_eq (hs.linked_lo hl.file hl.name).symm, hhint, hclr⟩
  · refine ⟨y, by omega, by omega, hby, fun k' hk' => linked_of_bk hd hby (Nat.le_refl _) hk',
      fun k' j f hl => Nat.le_of_eq (hs.linked_lo hl.file hl.name).symm, hhint, hclr⟩

/-- The empty storage is in scope: it keeps no item and backs no position, whatever the
configuration. -/
theorem keepsS_empty
    (cfg : JCfg) (v : Nat → A) : KeepsS (A := A) cfg v 0 0 0 Disk.empty := by
  have hf : Disk.empty.files = [] := rfl
  have he : durableOf (homeOf cfg.partition).partition Disk.empty = fun _ => none :=
    Commonware.Proofs.Interface.Metadata.Real.durableOf_of_nil hf
  have hnames : ∀ q, Disk.empty.names q = [] := fun q => by simp [Disk.names, hf]
  have hlo : loOf cfg 0 = 0 := by simp [loOf]
  have hwm : wmAt cfg Disk.empty = 0 := by
    unfold wmAt
    rw [he]
    simp [wmOf, u64Of]
  have hbk : ∀ x : U64, Backed (geomOf (A := A) cfg) 0 Disk.empty x → x.toNat = 0 := by
    intro x hx
    cases Nat.eq_zero_or_pos x.toNat with
    | inl h => exact h
    | inr h =>
      obtain ⟨j, g, hg, -, -⟩ := hx 0 (Nat.le_refl _) (by omega)
      simp [hf] at hg
  refine ⟨⟨0, rfl, fun b _ hb => absurd hb (by simp), ?_, ⟨0, fun n hn => ?_,
    fun b _ hb => absurd hb (by simp)⟩, fun k _ => ?_, fun i _ => ?_⟩, ?_⟩
  · exact Commonware.Proofs.Interface.Metadata.Real.opens_of_nil hf
  · have hl : wmOf (durableOf (homeOf cfg.partition).partition Disk.empty) = some n := hn
    rw [he] at hl
    simp [wmOf, u64Of] at hl
  · show durableOf (homeOf cfg.partition).partition Disk.empty k = none
    rw [he]
  · rw [Commonware.Proofs.Interface.Metadata.Real.copyBytes_of_nil hf]
    decide
  refine
    { wf := Disk.WellFormed.empty
      legacy := hnames _
      only := .inl (hnames _)
      lo_lt := by rw [hlo]; decide
      room := fun j f hj _ => by simp [hf] at hj
      vroom := fun i _ => by
        rw [Commonware.Proofs.Interface.Metadata.Real.copyBytes_of_nil hf, Scope.copyOf_empty rfl]
        decide
      wm_room := .inr fun i _ => by
        rw [Commonware.Proofs.Interface.Metadata.Real.copyBytes_of_nil hf, Scope.copyOf_empty rfl]
        decide
      wm_lo := .inl hwm
      wm_lt := by rw [hwm, hlo]; simpa using ipb_pos cfg
      upper := fun x hx => by rw [hlo] at hx; exact Nat.le_of_eq (hbk x hx)
      m_lt := by rw [hlo]; simpa using ipb_pos cfg }

/-- The premises of `init_keepsS` hold at once at a real run: a crash state of the reboot of an
empty storage, `KeepsS` of it with no item, and the new run on it with `freshCfg` and the
memory that holds the counter of its page cache (`fresh_nextRun`). -/
theorem init_keepsS_premises
    : ∃ (w₀ : World) (d : Disk) (w : World), crashStates w₀ d ∧
    KeepsS (A := U64) freshCfg (fun _ => 0) 0 0 0 d ∧ NextRunR freshCfg d w :=
  ⟨_, _, _, Journal.HealthyInit.crash_empty_self (fun _ => 0), keepsS_empty _ _, fresh_nextRun⟩

/-! ## `Journal::init` on a disk in scope -/

section init

open Commonware.Proofs.FixedJournal.R3Pub (InitTorn floorOf)

variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]
  [PagedInv.PathEnv]

/--
`Journal::init` in a new run on a disk in scope recovers the journal (`init_handle`): in every
world it passes through, every crash state meets the crash predicate of recovery above the floor
of the checkpoint (`JCrashAbove`) or holds a torn image of a commit of this open that verifies
(`InitTorn`), and an Ok handle meets the post of recovery.

Premises: `d` is a crash state, `KeepsS` of it, `w` is a new run on it (`NextRunR`), items of
nonzero size.
- Ok: the post of recovery for the boxed state (`initPostJ`). Err: the post of recovery.
- panic: never. crash: as Err. divergence: not judged here.
-/
theorem init_keepsS [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (ctx : Storage) {cfg : JCfg} {v : Nat → A} {p k m : Nat} {w₀ : World} {d : Disk}
    (hd : crashStates w₀ d) (hk : KeepsS (A := A) cfg v p k m d) {w : World}
    (hn : NextRunR cfg d w) :
    wpv (CrashSafe (R3Main.JCrashAbove 4 (geomOf (A := A) cfg) (loOf cfg p)
        (homeOf cfg.partition) (InitTorn (A := A) 4 (homeOf cfg.partition) ctx cfg w)
        (floorOf (durableOf (homeOf cfg.partition).partition d))))
      (call ((realOps (A := A)).init ctx cfg))
      (initPostJ 4 (geomOf (A := A) cfg) (loOf cfg p) (homeOf cfg.partition) ctx cfg
        (floorOf (durableOf (homeOf cfg.partition).partition d)) w) w := by
  obtain ⟨tape, cs, rfl, hreb, hbytes⟩ := reopen_premises hA hd hk hn
  exact init_handle cfg hA (by omega) ctx hd hreb tape cs hbytes

/--
`Journal::init` in a new run on a disk in scope keeps the kept items backed and returns them: in
every world it passes through, every crash state backs a position at least `k`, and an Ok
handle reports a size of at least `k` (`init_handle_complete`).

Premises: `d` is a crash state, `KeepsS` of it with the kept items `p .. k` above the first
position of blob `lo`, `w` is a new run on it (`NextRunR`), items of nonzero size.
- Ok s: `Journal::size` of `s` is at least `k`.
- crash: in every world the run passes through, every crash state backs a position at least `k`.
- Err, panic, divergence: not judged here (`init_keepsS` judges them).
-/
theorem init_keepsS_complete [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (ctx : Storage) {cfg : JCfg} {v : Nat → A} {p k m : Nat} {w₀ : World} {d : Disk}
    (hd : crashStates w₀ d) (hk : KeepsS (A := A) cfg v p k m d) {w : World}
    (hn : NextRunR cfg d w) (hlt : loOf cfg p * cfg.items_per_blob.val.toNat < k) :
    wpv (CrashSafe fun d2 => ∃ K : U64, k ≤ K.toNat ∧
        Backed (geomOf (A := A) cfg) (loOf cfg p) d2 K)
      (call ((realOps (A := A)).init ctx cfg))
      { ok := fun res _ => ∀ s n, res = .Ok s → (realOps (A := A)).size s = pure n →
          k ≤ n.toNat
        panic := True, crash := fun _ => True, div := True } w := by
  obtain ⟨tape, cs, rfl, hreb, hbytes⟩ := reopen_premises hA hd hk hn
  obtain ⟨K, hkK, hwm, hbk, hpres, hlo, hh, hcl⟩ := reopen_complete_premises hd hk tape cs
  have hj := init_handle_complete cfg hA (n := 4) (by omega) ctx hd hreb tape cs hbytes
    (K := K) (by show loOf cfg p * cfg.items_per_blob.val.toNat < K.toNat; omega) hwm hbk hpres
    hlo hh hcl
  refine wpv_mono hj (fun r _ h s n hs hn' => ?_) id (fun _ h => h) id
    (fun _ h d2 hd2 => ⟨K, hkK, h d2 hd2⟩)
  have he := congrArg (fun m => M.result m (default : World)) (hn'.symm.trans (size_eq s))
  simp only [M.result_pure, Outcome.ok.injEq, and_true] at he
  rw [he]
  exact Nat.le_trans hkK (h s hs)

end init

end Commonware.Proofs.Interface.Journal.Real
