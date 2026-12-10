import Commonware.Proofs.FixedJournalLawsWriterBacked
import Commonware.Proofs.MetadataRealStore
import Commonware.Proofs.MetadataRealInitOpenable
import Commonware.Proofs.CheckpointKeys
import Commonware.Proofs.Glue.JournalEnv

/-!
# The disks a fixed journal can reboot from

`Reboot` is a predicate on disks: what every crash state of every world the journal can
leave shows, and what the next recovery needs. It has a store part about the two copies of
the checkpoint store and a journal part about the checkpoint entries and the blobs.

```text
 store part  StoreD n part d     the copies are shorter than 2^64 bytes, have room for n
                                 commits, are well formed, use only the keys 1, 2 and 3
 journal     ClearWm e           a recorded clear target bounds the watermark
             SafeW Bk e d        some position p is at least the watermark and Bk d p:
                                 the bytes of the items below p lie in pages that validate
             or a staged clear   a clear target is recorded
```

The backing `Bk` is a parameter. `LawsW.Backed G lo` counts the items of a blob from the
first position of the blob. The journal stores the first item of a mid-blob start at offset
0 (`first_in_blob`, fixed.rs). `BackedFrom G s` counts from the start `s`, and is
`LawsW.Backed G lo` when `s = lo * perBlob`.
-/

namespace Commonware.Proofs.FixedJournal.R3Reboot

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal.LawsW Commonware.Proofs.PagedJournal
open commonware_storage.metadata (Config)

/-! ## A recorded clear target bounds the watermark -/

/-- When the entries record a clear target, the watermark is at most the target. -/
def ClearWm (e : CpEntries) : Prop := ∀ t, clearOf e = some t → Journal.WmLe e t

/-- `stage_clear` lowers the watermark to its target and records the target. -/
theorem clearWm_clearStaged (e : CpEntries) (t : U64) : ClearWm (clearStaged e t) := by
  intro t' ht' x hx
  rw [clearOf_clearStaged] at ht'
  cases ht'
  obtain ⟨_, _, _, h⟩ := wmOf_clearStaged_le hx
  exact h

/-- `finish_clear` drops the clear target. -/
theorem clearWm_clearFinished (e : CpEntries) (ipb t : U64) :
    ClearWm (clearFinished e ipb t) := by
  intro t' ht'
  rw [clearOf_clearFinished] at ht'
  cases ht'

/-- `persist` keeps the bound when the watermark it writes is at most a recorded target. -/
theorem clearWm_persisted {e : CpEntries} (ipb b : U64) {wm : U64}
    (h : ∀ t, clearOf e = some t → RInt.toInt wm ≤ RInt.toInt t) :
    ClearWm (persisted e ipb b wm) := by
  intro t ht x hx
  have hc : clearOf (persisted e ipb b wm) = clearOf e := by
    unfold clearOf u64Of
    rw [persisted_other e ipb b wm (by decide) (by decide)]
  rw [wmOf_persisted] at hx
  cases hx
  exact h t (hc ▸ ht)

/-- The raise of `start_watermark_sync` keeps the bound under the same condition. -/
theorem clearWm_raised {e : CpEntries} {wm : U64}
    (h : ∀ t, clearOf e = some t → RInt.toInt wm ≤ RInt.toInt t) :
    ClearWm (raised e wm) := by
  intro t ht x hx
  have hc : clearOf (raised e wm) = clearOf e := by
    unfold clearOf u64Of
    rw [raised_other e wm (by decide)]
  rw [wmOf_raised] at hx
  cases hx
  exact h t (hc ▸ ht)

/-- `lower_watermark` keeps the bound. -/
theorem clearWm_lowered {e : CpEntries} (h : ClearWm e) (limit : U64) :
    ClearWm (lowered e limit) := by
  intro t ht x hx
  have hc : clearOf (lowered e limit) = clearOf e := by
    unfold clearOf u64Of
    rw [lowered_other e limit (by decide)]
  obtain ⟨cur, hcur, hle, -⟩ := wmOf_lowered_le hx
  exact Int.le_trans hle (h t (hc ▸ ht) cur hcur)

/-! ## The predicate -/

/-- The checkpoint store in partition `part` on disk `d` reopens, for an open that asks for
room for `n` commits: the disk is well formed, each copy is shorter than 2^64 bytes and has a
version at least `n + 2` below 2^64, the entries a reopen loads use only the keys 1, 2 and 3,
and the reopen does not return `Error::Corruption` (`Opens`), so `durableOf` is what it
returns. A copy that fails validation may have a proper prefix that passes it: `init`
truncates such a copy, and a crash in the truncation is a case of the conclusion of
`init_spec`, not excluded here. -/
structure StoreD (n : Nat) (part : String) (d : Disk) : Prop where
  wf : d.WellFormed
  fits : ∀ i, i < 2 → (copyBytes d part i).size < 2 ^ 64
  room : ∀ i, i < 2 → (copyOf (copyBytes d part i)).1.toNat + 1 + n < 2 ^ 64
  keys : CpKeys (durableOf part d)
  opens : Opens part d

/-- Some position `p` at least the watermark of `e` is backed on `d`. -/
def SafeW (Bk : Disk → U64 → Prop) (e : CpEntries) (d : Disk) : Prop :=
  ∃ p : U64, Journal.WmLe e p ∧ Bk d p

/-- The journal part for the checkpoint entries `e` of disk `d`: a recorded clear target
bounds the watermark, and the checkpoint is a safe under-estimate or records a clear. -/
def JournalD (Bk : Disk → U64 → Prop) (e : CpEntries) (d : Disk) : Prop :=
  ClearWm e ∧ (SafeW Bk e d ∨ ∃ t, clearOf e = some t)

/-- `Reboot` with the backing `Bk` as a parameter, for the store in partition `part`. -/
def RebootWith (Bk : Disk → U64 → Prop) (n : Nat) (part : String) (d : Disk) : Prop :=
  StoreD n part d ∧ JournalD Bk (durableOf part d) d

/-! ## Backing counted from the start of the journal -/

/-- The logical bytes of blob `b` that hold the items from `s` to `n`. -/
def bytesFrom (G : Geom) (s b n : Nat) : Nat :=
  (min n ((b + 1) * G.perBlob) - max s (b * G.perBlob)) * G.item

/-- On disk `d` every blob that holds an item from `s` to `n` backs the bytes of those
items, counted from the first item it holds. -/
def BackedFrom (G : Geom) (s : Nat) (d : Disk) (n : U64) : Prop :=
  ∀ b, s / G.perBlob ≤ b → max s (b * G.perBlob) < n.toNat →
    BlobBacked G.ps ⟨G.part, G.key b⟩ (bytesFrom G s b n.toNat) d

/-- A blob named for index `b` is linked on `d`. -/
def Present (G : Geom) (b : Nat) (d : Disk) : Prop :=
  NamedHas ⟨G.part, G.key b⟩ (fun _ => True) d

/-- The first position recovery assigns when blob `lo` is the oldest blob
(`recover_pruning_boundary`, fixed.rs): a mid-blob hint in blob `lo`, else the first
position of blob `lo`. -/
def startOf (G : Geom) (e : CpEntries) (lo : Nat) : Nat :=
  match hintOf e with
  | some h => if h.toNat % G.perBlob ≠ 0 ∧ h.toNat / G.perBlob = lo then h.toNat
    else lo * G.perBlob
  | none => lo * G.perBlob

/-- Blob `lo` bounds the blobs on `d` from below and a mid-blob hint is not ahead of it. -/
structure Oldest (G : Geom) (e : CpEntries) (lo : Nat) (d : Disk) : Prop where
  below : ∀ b, b < lo → ¬Present G b d
  hint : ∀ h : U64, hintOf e = some h → h.toNat % G.perBlob ≠ 0 → h.toNat / G.perBlob ≤ lo

/-- The backing of the journal with layout `G` whose checkpoint store is in partition
`part`: for some oldest blob `lo`, linked when `p` is not zero, the items from the start
that recovery assigns up to `p` lie in pages that validate. -/
def JBacked (G : Geom) (part : String) (d : Disk) (p : U64) : Prop :=
  ∃ lo, Oldest G (durableOf part d) lo d ∧ (0 < p.toNat → Present G lo d) ∧
    BackedFrom G (startOf G (durableOf part d) lo) d p

/--
The disks a fixed journal with layout `G` and checkpoint partition `part` can reboot from,
for a recovery that asks for room for `n` commits. What a disk that meets it shows:

- the checkpoint store reopens: each copy is shorter than 2^64 bytes, leaves room for `n`
  commits, and the loaded entries use only the keys 1, 2 and 3
- a recorded clear target is at least the recorded watermark
- either a clear target is recorded, or some position `p` at least the watermark has the
  bytes of every item from the start recovery assigns up to `p` in pages of the blobs that
  pass the CRC check, at the offsets the journal reads them from (`first_in_blob`)
-/
def Reboot (n : Nat) (part : String) (G : Geom) (d : Disk) : Prop :=
  RebootWith (JBacked G part) n part d


/-! ## Aligned starts, and the mid-blob start that `LawsW.Backed` misreads -/

theorem toInt_u64 (x : U64) : RInt.toInt x = (x.toNat : Int) := rfl

/-- From a start at the first position of blob `lo` the bytes of blob `b` are those of
`LawsW`. -/
theorem bytesFrom_aligned (G : Geom) {lo b : Nat} (hb : lo ≤ b) (n : Nat) :
    bytesFrom G (lo * G.perBlob) b n = G.bytesBelow b n := by
  unfold bytesFrom Geom.bytesBelow
  have h1 : lo * G.perBlob ≤ b * G.perBlob := Nat.mul_le_mul_right _ hb
  rw [Nat.succ_mul, Nat.max_eq_right h1]
  congr 1
  omega

/-- Backing counted from an aligned start is `LawsW.Backed`. -/
theorem backedFrom_aligned (G : Geom) (hp : 0 < G.perBlob) (lo : Nat) (d : Disk) (n : U64) :
    BackedFrom G (lo * G.perBlob) d n ↔ Backed G lo d n := by
  have hdiv : lo * G.perBlob / G.perBlob = lo := Nat.mul_div_cancel lo hp
  constructor
  · intro h b hb hlt
    have h1 : lo * G.perBlob ≤ b * G.perBlob := Nat.mul_le_mul_right _ hb
    have h2 := h b (by rw [hdiv]; exact hb) (by rw [Nat.max_eq_right h1]; exact hlt)
    rwa [bytesFrom_aligned G hb] at h2
  · intro h b hb hlt
    rw [hdiv] at hb
    have h1 : lo * G.perBlob ≤ b * G.perBlob := Nat.mul_le_mul_right _ hb
    rw [bytesFrom_aligned G hb]
    exact h b hb (by rw [Nat.max_eq_right h1] at hlt; exact hlt)

/-- No positive length of logical bytes lies in pages of an empty file. -/
theorem not_validPrefix_empty {ps L : Nat} (hL : 0 < L) : ¬ValidPrefix ps #[] L := by
  rintro ⟨h1, h2⟩
  by_cases hq : 0 < L / ps
  · have := (h1 0 hq).1
    simp at this
  · have hq0 : L / ps = 0 := Nat.eq_zero_of_not_pos hq
    have hmod : L % ps ≠ 0 := by
      intro hm
      have := Nat.div_add_mod L ps
      rw [hq0, hm] at this
      omega
    have := (h2 hmod).1
    simp at this

/-- `finish_clear` to a mid-blob target `t` writes the watermark `t`. When blob
`t / perBlob` is empty, as the fresh tail that `Writable::clear` opens, no position at
least the watermark is `LawsW.Backed` from that blob, while counting from the start `t` the
disk backs `t`. So `LawsW.Backed G lo` is no backing for a journal with a mid-blob start. -/
theorem backed_midblob (G : Geom) (hp : 0 < G.perBlob) (hi : 0 < G.item) {d : Disk}
    (e : CpEntries) (ipb : U64) {t : U64} (hmid : t.toNat % G.perBlob ≠ 0)
    (hempty : ∀ (id : Nat) (g : File), d.files[id]? = some g →
      g.name = some ⟨G.part, G.key (t.toNat / G.perBlob)⟩ → g.durable = #[]) :
    ¬SafeW (Backed G (t.toNat / G.perBlob)) (clearFinished e ipb t) d ∧
      BackedFrom G t.toNat d t := by
  refine ⟨?_, fun b _ hlt => absurd hlt (by omega)⟩
  rintro ⟨p, hwm, hb⟩
  have htp := hwm t (wmOf_clearFinished e ipb t)
  rw [toInt_u64, toInt_u64] at htp
  have hlo : t.toNat / G.perBlob * G.perBlob < t.toNat := by
    have := Nat.div_add_mod t.toNat G.perBlob
    rw [Nat.mul_comm] at this
    omega
  obtain ⟨id, g, hg, hn, hv⟩ := hb _ (Nat.le_refl _) (by omega)
  rw [hempty id g hg hn] at hv
  refine not_validPrefix_empty ?_ hv
  unfold Geom.bytesBelow
  exact Nat.mul_pos (by omega) hi


/-! ## A reboot keeps what the predicate reads -/

/-- A settled file shows its durable bytes. -/
theorem settled_visible {g : File} (h : Settled g) : g.visible = g.durable := by
  unfold File.visible
  rw [h.2.1]
  rfl

/-- Every file of a crash of a disk is settled. -/
theorem crash_settled (x : Disk) (c : Nat → Nat → Cut) (p : BlobName → Nat)
    (b : BlobName → Bool) (ps : List String) {j : Nat} {g : File}
    (hd : (x.crash c p b ps).files[j]? = some g) : Settled g := by
  rw [Disk.crash_getElem?] at hd
  cases hx : x.files[j]? with
  | none => simp [hx] at hd
  | some f =>
    simp only [hx, Option.map_some, Option.some.injEq] at hd
    rw [← hd]
    exact crash_isSettled _ _

/-- A new run on a crash state, then a crash: every file shows its name and bytes. -/
theorem crash_reboot_views (x : Disk) (c c' : Nat → Nat → Cut) (p p' : BlobName → Nat)
    (b b' : BlobName → Bool) (ps ps' : List String) :
    ((x.crash c p b ps).reboot.crash c' p' b' ps').files.map fileView =
      (x.crash c p b ps).files.map fileView := by
  rw [crash_files]
  apply List.ext_getElem?
  intro j
  simp only [List.getElem?_map, List.getElem?_mapIdx, Disk.reboot, Disk.mapFiles]
  cases hd : (x.crash c p b ps).files[j]? with
  | none => rfl
  | some g =>
    simp only [Option.map_some]
    exact congrArg some (crashOne_settled (crash_settled x c p b ps hd) j)

/-- Two disks show the same files when their files have the same names and bytes and are
settled. -/
structure SameView (d d' : Disk) : Prop where
  views : d'.files.map fileView = d.files.map fileView
  settled : ∀ (j : Nat) (g : File), d.files[j]? = some g → Settled g
  settled' : ∀ (j : Nat) (g : File), d'.files[j]? = some g → Settled g

theorem SameView.symm {d d' : Disk} (h : SameView d d') : SameView d' d :=
  ⟨h.views.symm, h.settled', h.settled⟩

theorem SameView.bytes {d d' : Disk} (h : SameView d d') : bytesAt d' = bytesAt d :=
  bytesAt_congr h.views

theorem SameView.namedHas {d d' : Disk} (h : SameView d d') {nm : BlobName}
    {P : Bytes → Prop} (hd : NamedHas nm P d) : NamedHas nm P d' := by
  obtain ⟨id, g, hg, hn, hP⟩ := hd
  have hm : (d'.files.map fileView)[id]? = some (fileView g) := by
    rw [h.views, List.getElem?_map, hg]
    rfl
  rw [List.getElem?_map] at hm
  cases hg' : d'.files[id]? with
  | none => rw [hg'] at hm; cases hm
  | some g' =>
    rw [hg'] at hm
    have he : fileView g' = fileView g := Option.some.inj hm
    have hname : g'.name = g.name := congrArg Prod.fst he
    have hvis : g'.visible = g.visible := congrArg Prod.snd he
    refine ⟨id, g', hg', hname.trans hn, ?_⟩
    rw [← settled_visible (h.settled' id g' hg'), hvis, settled_visible (h.settled id g hg)]
    exact hP

/-- A crash state of the reboot of a crash state shows the files of the crash state. -/
theorem sameView_reboot {w₀ : World} {d d' : Disk} {tape : Nat → Nat}
    (hd : crashStates w₀ d) (hd' : crashStates (reboot d tape) d') : SameView d d' := by
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := hd
  obtain ⟨c', p', b', ps', rfl⟩ := (crashStates_idle (w := reboot _ tape) rfl _).mp hd'
  exact ⟨crash_reboot_views _ _ _ _ _ _ _ _ _, fun _ _ h => crash_settled _ _ _ _ _ h,
    fun _ _ h => crash_settled _ _ _ _ _ h⟩


/-! ## Every part of the predicate depends on the files a disk shows -/

theorem SameView.durable {d d' : Disk} (h : SameView d d') (part : String) :
    durableOf part d' = durableOf part d :=
  durableOf_congr h.bytes

theorem SameView.copyBytes {d d' : Disk} (h : SameView d d') (part : String) (i : Nat) :
    copyBytes d' part i = copyBytes d part i := by
  rw [copyBytes_eq_bytesAt, copyBytes_eq_bytesAt, h.bytes]

theorem SameView.backed {d d' : Disk} (h : SameView d d') {G : Geom} {lo : Nat} {n : U64}
    (hb : Backed G lo d n) : Backed G lo d' n :=
  fun b h1 h2 => h.namedHas (hb b h1 h2)

theorem SameView.backedFrom {d d' : Disk} (h : SameView d d') {G : Geom} {s : Nat} {n : U64}
    (hb : BackedFrom G s d n) : BackedFrom G s d' n :=
  fun b h1 h2 => h.namedHas (hb b h1 h2)

theorem SameView.jBacked {d d' : Disk} (h : SameView d d') {G : Geom} {part : String}
    {p : U64} (hb : JBacked G part d p) : JBacked G part d' p := by
  obtain ⟨lo, ho, hp, hf⟩ := hb
  rw [← h.durable part] at ho hf
  exact ⟨lo, ⟨fun b hb hpr => ho.below b hb (h.symm.namedHas hpr), ho.hint⟩,
    fun hp0 => h.namedHas (hp hp0), h.backedFrom hf⟩

/-- A backing predicate that every disk with the same view keeps. -/
def ViewStable (Bk : Disk → U64 → Prop) : Prop :=
  ∀ d d' n, SameView d d' → Bk d n → Bk d' n

theorem viewStable_backed (G : Geom) (lo : Nat) : ViewStable (Backed G lo) :=
  fun _ _ _ h hb => h.backed hb

theorem viewStable_jBacked (G : Geom) (part : String) : ViewStable (JBacked G part) :=
  fun _ _ _ h hb => h.jBacked hb

theorem SameView.storeD {d d' : Disk} (h : SameView d d') {n : Nat} {part : String}
    (hs : StoreD n part d) (hwf : d'.WellFormed) : StoreD n part d' where
  wf := hwf
  fits i hi := by rw [h.copyBytes]; exact hs.fits i hi
  room i hi := by rw [h.copyBytes]; exact hs.room i hi
  keys := by rw [h.durable]; exact hs.keys
  opens := hs.opens.of_bytes (h.copyBytes part)

theorem SameView.rebootWith {d d' : Disk} (h : SameView d d') {Bk : Disk → U64 → Prop}
    (hB : ViewStable Bk) {n : Nat} {part : String} (hr : RebootWith Bk n part d)
    (hwf : d'.WellFormed) : RebootWith Bk n part d' := by
  obtain ⟨hs, hc, hj⟩ := hr
  refine ⟨h.storeD hs hwf, ?_⟩
  rw [h.durable]
  refine ⟨hc, ?_⟩
  rcases hj with ⟨p, hwm, hb⟩ | ht
  · exact Or.inl ⟨p, hwm, hB d d' p h hb⟩
  · exact Or.inr ht

/-- A crash state of the reboot of a crash state of a world meets `RebootWith` when the crash
state does: recovery that crashes before it writes leaves a disk the next recovery can start
from. -/
theorem rebootWith_reboot {Bk : Disk → U64 → Prop} (hB : ViewStable Bk) {n : Nat}
    {part : String} {w₀ : World} {d d' : Disk} {tape : Nat → Nat} (hd : crashStates w₀ d)
    (hr : RebootWith Bk n part d) (hd' : crashStates (reboot d tape) d') :
    RebootWith Bk n part d' :=
  (sameView_reboot hd hd').rebootWith hB hr (hr.1.wf.reboot.crashStates hd')

/-- `Rebootable` for a backing predicate, with no blob set: a crash state of the reboot of
a crash state shows its checkpoint entries and backs what it backs. -/
def RebootableW (C : Contract (realOps Storage U64 V64 Unit)) (home : Config Unit)
    (Bk : Disk → U64 → Prop) : Prop :=
  ∀ (w₀ : World) (d : Disk) (tape : Nat → Nat) (d' : Disk), crashStates w₀ d →
    crashStates (reboot d tape) d' → C.durable home d' = C.durable home d ∧ ∀ n, Bk d n → Bk d' n

/-- `RebootableW` holds at `storeContract n` for every backing that the view of a disk
determines, so for `LawsW.Backed G lo` and for `JBacked G part`. -/
theorem rebootableW
    (n : Nat) (home : Config Unit) {Bk : Disk → U64 → Prop}
    (hB : ViewStable Bk) : RebootableW (storeContract n) home Bk := by
  intro w₀ d tape d' hd hd'
  have h := sameView_reboot hd hd'
  exact ⟨h.durable home.partition, fun m hb => hB d d' m h hb⟩

theorem rebootableW_backed
    (n : Nat) (home : Config Unit) (G : Geom) (lo : Nat) :
    RebootableW (storeContract n) home (Backed G lo) :=
  rebootableW n home (viewStable_backed G lo)

