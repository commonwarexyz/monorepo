import Commonware.Proofs.FixedRecoveryWalk
import Commonware.Proofs.FixedJournalR3OpenWalk
import Commonware.Proofs.FixedJournalR3Main

/-!
# The walk of the blob lengths counts every backed item

Recovery computes the size of the journal by walking the item counts of the retained blobs
(`WalkSpec`, fixed.rs `recover_bounds`). When the pruning boundary starts a blob and each
retained blob holds at least the items below a position `K` that fall in it, a walk that returns
`Ok` returns a size of at least `K`. This is the arithmetic half of the completeness of
recovery. It serves `Journal::init`, whose reopen after a `commit` must hold every committed item
(`Mutable::commit`: "guaranteeing the current state will survive a crash").

```text
 blob      o      o + 1   ...   k = o + j          nw
 items     n      n       ...   len k < n          (not counted)
 size      pb + j * n + len k, at least K when blob k holds its items below K
```
-/

namespace Commonware.Proofs.FixedRecovery

/-- A blob at or above a blob-aligned pruning boundary has the capacity of a whole blob. -/
theorem capInt_aligned {pb n o : Int} {i : Nat} (hpb : pb = o * n) (hn : 0 ≤ n) :
    capInt pb (o + i) n = n := by
  unfold capInt
  have h1 : (o + i) * n = o * n + i * n := Int.add_mul _ _ _
  have h2 : 0 ≤ (i : Int) * n := Int.mul_nonneg (Int.natCast_nonneg i) hn
  omega

/-- The counted full blobs of a walk from a blob-aligned pruning boundary hold `n` items each. -/
theorem itemsIn_full {len : Int → Int} {pb n o : Int} {j : Nat} (hpb : pb = o * n)
    (hn : 0 ≤ n) (hf : FullPrefix len pb n o j) : itemsIn len o j = j * n := by
  induction j with
  | zero => simp [itemsIn]
  | succ i ih =>
    have hf' : FullPrefix len pb n o i := fun x hx => hf x (by omega)
    have hc := (hf i (by omega)).2
    rw [capInt_aligned hpb hn] at hc
    show itemsIn len o i + len (o + i) = ((i + 1 : Nat) : Int) * n
    rw [ih hf', hc, Int.natCast_succ, Int.add_mul, Int.one_mul]

/--
A walk of the lengths that returns `Ok` counts every item below `K`.

Premises: `n` items per blob, the pruning boundary `pb` starts blob `o`, the lengths are not
negative, every retained blob `b` (from `o` to `nw`) whose first position is below `K` holds at
least its items below `K`, and `K` ends at or before the end of blob `nw`.
Outcome: the size is at least `K`. A statement about values.
-/
theorem walkRange_ge {len : Int → Int} {pb n o nw K : Int} {size : U64} {gap : Bool}
    (hn : 0 < n) (hpb : pb = o * n) (hnn : ∀ b, 0 ≤ len b)
    (hlen : ∀ b, o ≤ b → b ≤ nw → b * n < K → min n (K - b * n) ≤ len b)
    (hK : K ≤ (nw + 1) * n)
    (h : WalkRange len pb n o nw (.Ok (size, gap))) : K ≤ RInt.toInt size := by
  obtain ⟨j, hfull, -, hcase⟩ := h
  have hsum := itemsIn_full hpb (Int.le_of_lt hn) hfull
  have hjn : (o + j) * n = o * n + j * n := Int.add_mul _ _ _
  rcases hcase with ⟨hlt, -, s, hs, hsz⟩ | ⟨hle, hstop⟩
  · simp only [core.result.Result.Ok.injEq, Prod.mk.injEq] at hs
    obtain ⟨rfl, -⟩ := hs
    rw [hsz, hsum]
    have hm : (nw + 1) * n ≤ (o + j) * n :=
      Int.mul_le_mul_of_nonneg_right (by omega) (Int.le_of_lt hn)
    omega
  · rcases hstop with ⟨-, hr⟩ | ⟨-, hr⟩
    · cases hr
    · rcases hr with ⟨_, _, hr⟩ | ⟨hlt, _, s, hs, hsz⟩ | ⟨_, _, hr⟩
      · cases hr
      · simp only [core.result.Result.Ok.injEq, Prod.mk.injEq] at hs
        obtain ⟨rfl, -⟩ := hs
        rw [hsz, hsum]
        rw [capInt_aligned hpb (Int.le_of_lt hn)] at hlt
        have h0 := hnn (o + j)
        by_cases hk : (o + j) * n < K
        · have hl := hlen (o + j) (by omega) hle hk
          omega
        · omega
      · cases hr

end Commonware.Proofs.FixedRecovery

/-! ## The walk of `Recovery::open` returns every tracked item -/

namespace Commonware.Proofs.FixedJournal.R3Open

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3W (TrackedG AttachedG Linked)
open Commonware.Proofs.Checkpoint (hintOf)
open Commonware.Proofs.FixedJournal.R3R (nmOf)
open commonware_storage.journal.contiguous.fixed (Recovery)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit} {H : Nat → Prop}

/-- The size of a writer that meets the attached invariant fits a `u64`. -/
theorem sizeOf_lt_of_attached {ps : Nat} {nm : Commonware.Runtime.BlobName} {wr : Wr Storage}
    {g : PagedInv.Ghost} {w : World} (h : AttachedG ps nm wr g w) :
    PagedInv.sizeOf wr < 2 ^ 64 := by
  obtain ⟨v, -, hv⟩ := Commonware.Proofs.PagedShrink.size_eq_sizeOf h.inv.shape h.small h.fits
  rw [← hv]
  exact v.toNat_lt

/-- Every key of an ascending list is at most its last key. -/
theorem le_getLast_of_sorted : ∀ {l : List U64}, l.Pairwise (· < ·) → ∀ {k z : U64}, k ∈ l →
    l.getLast? = some z → k.toNat ≤ z.toNat
  | [], _, _, _, hk, _ => absurd hk List.not_mem_nil
  | [a], _, k, z, hk, hz => by
    simp only [List.getLast?_singleton, Option.some.injEq] at hz
    simp only [List.mem_singleton] at hk
    subst hk; subst hz; exact Nat.le_refl _
  | a :: b :: t, hs, k, z, hk, hz => by
    have hs' := List.pairwise_cons.mp hs
    have hz' : (b :: t).getLast? = some z := by
      rw [List.getLast?_cons_cons] at hz; exact hz
    rcases List.mem_cons.mp hk with rfl | hk
    · have hzm : z ∈ b :: t := List.mem_of_getLast? hz'
      have := hs'.1 z hzm
      exact Nat.le_of_lt this
    · exact le_getLast_of_sorted hs'.2 hk hz'

/-- A retained blob whose writer is tracked to the bytes backed below `K` holds at least its
items below `K`: the walk counts them. -/
theorem lenOf_ge [commonware_codec.codec.FixedSize A] {pending : FixedRecovery.Pending Storage}
    {K : U64} (hs : (pending.entries.map Prod.fst).Pairwise (· < ·)) {x : U64 × Wr Storage}
    (hx : x ∈ pending.entries) {V C : Prop} {w : World} (hw : WrO G H lo K V C w x.2 x.1)
    (hitem : G.item = (chunk A).toNat) (hi : 0 < G.item) (hlo : lo ≤ x.1.toNat)
    (hlt : x.1.toNat * G.perBlob < K.toNat) :
    ((min G.perBlob (K.toNat - x.1.toNat * G.perBlob) : Nat) : Int) ≤
      lenOf A pending szM (RInt.toInt x.1) := by
  obtain ⟨-, g, ht, hsl, -, -⟩ := hw
  have hd := ht.dur
  have hbk : bk G lo K x.1 = min G.perBlob (K.toNat - x.1.toNat * G.perBlob) * G.item := by
    unfold bk
    simp only [hlo, hlt, and_self, ↓reduceIte]
    rfl
  have h64 := sizeOf_lt_of_attached ht.att
  have hsz : min G.perBlob (K.toNat - x.1.toNat * G.perBlob) * G.item ≤ PagedInv.sizeOf x.2 := by
    rw [← hbk, ← hsl]
    exact Nat.le_trans hd (Nat.min_le_right _ _)
  have hlook : Commonware.Std.BTreeMapModel.lookup pending x.1 = some x.2 :=
    lookup_of_mem_sorted hs hx
  have hof : (RInt.ofInt (RInt.toInt x.1) : U64) = x.1 := RInt.ofInt_toInt x.1
  unfold lenOf itemsOnDisk
  rw [hof, hlook]
  show _ ≤ RInt.toInt (blobOf (szM x.2) (chunk A))
  rw [toInt_blobOf, toInt_eq_toNat, toInt_eq_toNat]
  have hszm : (szM x.2).toNat = PagedInv.sizeOf x.2 := by
    unfold szM
    exact Nat.mod_eq_of_lt h64
  rw [hszm, ← hitem]
  apply Int.le_ediv_of_mul_le (by exact_mod_cast hi)
  exact_mod_cast hsz

/--
The walk of `Recovery::open` counts every item below the tracked position `K`: the recovered
end is at least `K`.

Premises: `OpenedM` at `K` (every retained writer is tracked to the bytes backed below `K`),
the layout of the configuration, an item below `K` in blob `lo` or later, every blob from `lo`
that holds an item below `K` retained (`hcov`), every retained blob at or above `lo`, and the
pruning boundary at the first position of the oldest retained blob (`hstart`).
Outcome: `K <= end`. A statement about values.
-/
theorem OpenedM.end_ge
    [commonware_codec.codec.FixedSize A] {PF : U64 → Prop} {K : U64}
    {d0 : Disk} {cfg : commonware_storage.journal.contiguous.fixed.Config}
    {cp : Checkpoint Storage} {r : Recovery Storage A} {w : World}
    (ho : OpenedM n G lo home H PF K d0 cfg cp r w)
    (hpb : G.perBlob = cfg.items_per_blob.val.toNat) (hitem : G.item = (chunk A).toNat)
    (hp : 0 < G.perBlob) (hi : 0 < G.item) (hK : lo * G.perBlob < K.toNat)
    (hcov : ∀ b : U64, lo ≤ b.toNat → b.toNat * G.perBlob < K.toNat →
      ∃ x ∈ r.pending.entries, x.1 = b)
    (hkeys : ∀ x ∈ r.pending.entries, lo ≤ x.1.toNat)
    (hstart : ∀ o, oldestOf r.pending = some o → r.bounds.start.toNat = o.toNat * G.perBlob) :
    K.toNat ≤ r.bounds.«end».toNat := by
  obtain ⟨gap, hwalk⟩ := ho.walk
  have hs := ho.sorted
  have hK64 := K.toNat_lt
  -- Blob lo and the blob of the last item below K are retained.
  have hlo64 : lo < 2 ^ 64 := by
    have : lo ≤ lo * G.perBlob := Nat.le_mul_of_pos_right _ hp
    omega
  have hloU : (UInt64.ofNat lo).toNat = lo := by simp [Nat.mod_eq_of_lt hlo64]
  obtain ⟨x0, hx0, hx0k⟩ := hcov (UInt64.ofNat lo) (by rw [hloU]; exact Nat.le_refl _)
    (by rw [hloU]; exact hK)
  have hb64 : (K.toNat - 1) / G.perBlob < 2 ^ 64 := by
    have := Nat.div_le_self (K.toNat - 1) G.perBlob
    omega
  have hbU : (UInt64.ofNat ((K.toNat - 1) / G.perBlob)).toNat = (K.toNat - 1) / G.perBlob := by
    simp [Nat.mod_eq_of_lt hb64]
  have hlo_b : lo ≤ (K.toNat - 1) / G.perBlob := (Nat.le_div_iff_mul_le hp).mpr (by omega)
  have hb_lt : (K.toNat - 1) / G.perBlob * G.perBlob < K.toNat := by
    have := Nat.div_mul_le_self (K.toNat - 1) G.perBlob
    omega
  obtain ⟨x1, hx1, hx1k⟩ := hcov (UInt64.ofNat ((K.toNat - 1) / G.perBlob))
    (by rw [hbU]; exact hlo_b) (by rw [hbU]; exact hb_lt)
  -- The oldest and the newest retained blob.
  obtain ⟨e, es, hes⟩ : ∃ e es, r.pending.entries = e :: es := by
    cases h : r.pending.entries with
    | nil => rw [h] at hx0; exact absurd hx0 List.not_mem_nil
    | cons e es => exact ⟨e, es, rfl⟩
  have hfirst : oldestOf r.pending = some e.1 := by
    show (Commonware.Std.BTreeMapModel.keyList r.pending).head? = some e.1
    simp [Commonware.Std.BTreeMapModel.keyList, hes]
  obtain ⟨nw, hlast⟩ : ∃ nw, newestOf r.pending = some nw := by
    show ∃ nw, (Commonware.Std.BTreeMapModel.keyList r.pending).getLast? = some nw
    simp only [Commonware.Std.BTreeMapModel.keyList, hes, List.map_cons]
    cases h : (e.1 :: es.map Prod.fst).getLast? with
    | none => simp at h
    | some z => exact ⟨z, rfl⟩
  have hkeymem : ∀ x ∈ r.pending.entries, x.1 ∈ r.pending.entries.map Prod.fst :=
    fun x hx => List.mem_map_of_mem hx
  have hnw1 : x1.1.toNat ≤ nw.toNat := le_getLast_of_sorted hs (hkeymem x1 hx1) hlast
  have he0 : e.1.toNat ≤ x0.1.toNat := by
    rw [hes] at hs hx0
    rcases List.mem_cons.mp hx0 with rfl | h
    · exact Nat.le_refl _
    · have hs' := List.pairwise_cons.mp hs
      exact Nat.le_of_lt (hs'.1 x0.1 (List.mem_map_of_mem h))
  have hlo_e : lo ≤ e.1.toNat := hkeys e (by rw [hes]; exact List.mem_cons_self)
  have he : e.1.toNat = lo := by rw [hx0k, hloU] at he0; omega
  have hst := hstart e.1 hfirst
  -- The walk of the lengths.
  rw [hfirst, hlast] at hwalk
  have hipb : RInt.toInt cfg.items_per_blob.val = (G.perBlob : Int) := by
    rw [toInt_eq_toNat, hpb]
  have hNat : K.toNat ≤ (nw.toNat + 1) * G.perBlob := by
    rw [hx1k, hbU] at hnw1
    have hdm := Nat.div_add_mod (K.toNat - 1) G.perBlob
    have hml := Nat.mod_lt (K.toNat - 1) hp
    rw [Nat.mul_comm] at hdm
    have h2 : ((K.toNat - 1) / G.perBlob + 1) * G.perBlob ≤ (nw.toNat + 1) * G.perBlob :=
      Nat.mul_le_mul_right _ (by omega)
    rw [Nat.add_mul, Nat.one_mul] at h2
    omega
  have hge := walkRange_ge (len := lenOf A r.pending szM) (K := (K.toNat : Int))
    (by rw [hipb]; exact_mod_cast hp)
    (by rw [toInt_eq_toNat, toInt_eq_toNat, hipb, hst]; norm_cast)
    (fun b => by unfold lenOf; exact toInt_nonneg _)
    (fun b hb1 hb2 hb3 => ?_)
    (by rw [toInt_eq_toNat, hipb]; exact_mod_cast hNat)
    hwalk
  · rw [toInt_eq_toNat] at hge
    exact_mod_cast hge
  -- Each retained blob holds its items below K.
  rw [hipb] at hb3 ⊢
  rw [toInt_eq_toNat] at hb1 hb2
  have hb0 : 0 ≤ b := by have := Int.natCast_nonneg e.1.toNat; omega
  obtain ⟨bN, rfl⟩ : ∃ bN : Nat, b = (bN : Int) := ⟨b.toNat, (Int.toNat_of_nonneg hb0).symm⟩
  have hbN64 : bN < 2 ^ 64 := by have := nw.toNat_lt; omega
  have hbNU : (UInt64.ofNat bN).toNat = bN := by simp [Nat.mod_eq_of_lt hbN64]
  have hloN : lo ≤ bN := by omega
  have hmul : ((bN * G.perBlob : Nat) : Int) = (bN : Int) * (G.perBlob : Int) := by norm_cast
  have hltN : bN * G.perBlob < K.toNat := by omega
  obtain ⟨x, hx, hxk⟩ := hcov (UInt64.ofNat bN) (by rw [hbNU]; exact hloN)
    (by rw [hbNU]; exact hltN)
  have hlx : lo ≤ x.1.toNat := by rw [hxk, hbNU]; exact hloN
  have hltx : x.1.toNat * G.perBlob < K.toNat := by rw [hxk, hbNU]; exact hltN
  have hge2 := lenOf_ge (A := A) hs hx (ho.writers x hx) hitem hi hlx hltx
  rw [hxk, toInt_eq_toNat, hbNU] at hge2
  have hm1 := Nat.min_le_left G.perBlob (K.toNat - bN * G.perBlob)
  have hm2 := Nat.min_le_right G.perBlob (K.toNat - bN * G.perBlob)
  have hm3 : min G.perBlob (K.toNat - bN * G.perBlob) = G.perBlob ∨
      min G.perBlob (K.toNat - bN * G.perBlob) = K.toNat - bN * G.perBlob := by omega
  generalize min G.perBlob (K.toNat - bN * G.perBlob) = m at hge2 hm1 hm2 hm3
  omega

/-- With no boundary hint the pruning boundary that `Recovery::open` picks is the first position
of the oldest retained blob. A statement about values. -/
theorem OpenedM.start_eq
    [commonware_codec.codec.FixedSize A] {PF : U64 → Prop} {K : U64}
    {d0 : Disk} {cfg : commonware_storage.journal.contiguous.fixed.Config}
    {cp : Checkpoint Storage} {r : Recovery Storage A} {w : World}
    (ho : OpenedM n G lo home H PF K d0 cfg cp r w)
    (hpb : G.perBlob = cfg.items_per_blob.val.toNat) (hh : hintOf (st0 n cp) = none) :
    ∀ o, oldestOf r.pending = some o → r.bounds.start.toNat = o.toNat * G.perBlob := by
  intro o hof
  have hb := ho.boundary
  rw [hh, hof] at hb
  simp only [BoundarySpec] at hb
  split at hb
  · cases hb
  · obtain ⟨bb, hbb, he⟩ := hb
    cases he
    rw [toInt_eq_toNat, toInt_eq_toNat, toInt_eq_toNat] at hbb
    rw [hpb]
    exact_mod_cast hbb

/--
The walk of `Recovery::open` at `K` recovers every item below `K`: the end of the bounds is at
least `K`. A statement about values.

Premises: `OpenReadyM` at `K` in the world the walk starts from (every crash state backs `K`,
and every blob from `lo` that holds an item below `K` is linked), `OpenedM` at `K` of its
result, an item below `K` in blob `lo` or later, no linked blob below `lo`, and no boundary
hint in the entries the checkpoint stages.
-/
theorem OpenedM.complete_ge
    [commonware_codec.codec.FixedSize A] {PF : U64 → Prop} {K : U64}
    {cfg : commonware_storage.journal.contiguous.fixed.Config} {cp : Checkpoint Storage}
    {r : Recovery Storage A} {w w' : World}
    (hr : OpenReadyM (A := A) n G lo home H PF K cfg cp w)
    (ho : OpenedM n G lo home H PF K w.disk cfg cp r w') (hK : lo * G.perBlob < K.toNat)
    (hlo : ∀ k j f, Linked w.disk j f (nmOf G k) → lo ≤ k.toNat)
    (hh : hintOf (st0 n cp) = none) : K.toNat ≤ r.bounds.«end».toNat := by
  have hi : 0 < G.item := by
    rw [hr.item]
    have h0 := FixedRecovery.chunk_ne_zero (A := A) hr.item_pos
    rw [toInt_eq_toNat] at h0
    omega
  -- Every blob from lo with an item below K is linked, so the walk retains it.
  have hcov : ∀ b : U64, lo ≤ b.toNat → b.toNat * G.perBlob < K.toNat →
      ∃ x ∈ r.pending.entries, x.1 = b := by
    intro b hb hlt
    have hpos : 0 < bk G lo K b := by
      unfold bk
      split
      · unfold LawsW.Geom.bytesBelow
        have hp := hr.per_blob_pos
        have h1 : b.toNat * G.perBlob < (b.toNat + 1) * G.perBlob := by
          rw [Nat.succ_mul]; omega
        exact Nat.mul_pos (by omega) hi
      · rename_i h
        exact absurd ⟨hb, hlt⟩ h
    obtain ⟨j, f, hl⟩ := hr.present b hpos
    exact ho.complete b j f hl
  exact ho.end_ge hr.per_blob hr.item hr.per_blob_pos hi hK hcov
    (fun x hx => let ⟨j, f, hl⟩ := ho.listed x hx; hlo x.1 j f hl)
    (ho.start_eq hr.per_blob hh)

/--
`Recovery::open` without a size bound recovers every item below a position `K` that every
crash state of its start backs: on Ok the end of the bounds is at least `K`. This serves
`Journal::init`: "Recovery scans the two newest blobs, skipping blobs and pages the checkpoint
watermark already acknowledges, and truncates each to the whole items backed by valid pages",
so a reopen after a `commit` holds every committed item.

Premises: those of `OpenedM.complete_ge` but the result.
Outcomes. Ok r: `K <= r.bounds.end`. Err, panic, crash, divergence: not judged here
(`open_walk` judges them).
-/
theorem open_complete [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [commonware_codec.codec.FixedSize A] {PF : U64 → Prop} {K : U64}
    (ctx : Storage) (cfg : commonware_storage.journal.contiguous.fixed.Config)
    (cp : Checkpoint Storage) {w : World} (hr : OpenReadyM (A := A) n G lo home H PF K cfg cp w)
    (hK : lo * G.perBlob < K.toNat)
    (hlo : ∀ k j f, Linked w.disk j f (nmOf G k) → lo ≤ k.toNat)
    (hh : hintOf (st0 n cp) = none) :
    wp (Recovery.«open».closure_0 (A := A) ctx cfg cp none)
      { ok := fun res _ => ∀ r, res = .Ok r → K.toNat ≤ r.bounds.«end».toNat
        crash := fun _ => True } w :=
  wp_mono (open_walk ctx cfg cp hr)
    (fun _ _ ⟨_, _, hop⟩ r hres => (hop r hres).complete_ge hr hK hlo hh) id
    (fun _ _ => trivial) id

end Commonware.Proofs.FixedJournal.R3Open

/-! ## `Inner::init` recovers every backed item -/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model (Rest Backed)
open Commonware.Proofs.PagedInv (PathEnv)
open Commonware.Proofs.FixedJournal.R3R (ReadyM nmOf)
open Commonware.Proofs.FixedJournal.R3W (Linked)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat}

/--
`Inner::init` loses no item that every crash state of its start backs: in every world the run
passes through every crash state still backs every such position `K`, and on Ok the end of the
bounds of the journal is at least `K`. This serves `Journal::init`: "Recovery scans the two
newest blobs, skipping blobs and pages the checkpoint watermark already acknowledges, and
truncates each to the whole items backed by valid pages", so a reopen after a returned
`commit` holds every committed item, also those above the watermark, and so does a crash in
the reopen.

Premises: those of `init_spec`, and of `K`: an item below it in blob `lo` or later, at or above
the loaded watermark, backed in every crash state of the start, every blob from `lo` that holds
an item below it linked, no linked blob below `lo`, and loaded entries with no boundary hint
and no clear target (the checkpoint holds the watermark only).
Outcomes. Ok j: `K <= j.bounds.end`. Crash: every crash state backs `K`, in every world the run
passes through, also before a divergence. Err, panic, divergence: not judged here (`init_spec`
judges them).
-/
theorem init_complete [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [PathEnv] [commonware_codec.codec.FixedSize A] (cfg : JCfg)
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hn : 2 ≤ n) (ctx : Storage) {w : World}
    (ho : (storeContract n).Openable (homeOf cfg.partition) w)
    (hr : Rest (homeOf cfg.partition) w) (hst : Start n G lo (homeOf cfg.partition) w)
    {e : CpEntries} (hbytes : R3Open.OpenBytes (A := A) n G lo (homeOf cfg.partition) cfg e w)
    (he : CrashSafe (fun d => dur n (homeOf cfg.partition) d = e) w)
    {K : U64} (hK : lo * G.perBlob < K.toNat) (hwm : ((wmOf e).getD 0).toNat ≤ K.toNat)
    (hbk : CrashSafe (fun d => Backed G lo d K) w)
    (hpres : ∀ k : U64, 0 < R3Open.bk G lo K k → ∃ j f, Linked w.disk j f (nmOf G k))
    (hlo : ∀ k j f, Linked w.disk j f (nmOf G k) → lo ≤ k.toNat)
    (hh : hintOf e = none) (hcl : clearOf e = none) :
    wpv (CrashSafe fun d => Backed G lo d K) (Inner.init.closure_0 (A := A) ctx cfg)
      { ok := fun res _ => ∀ j, res = .Ok j → K.toNat ≤ j.bounds.«end».toNat
        panic := True, crash := fun _ => True, div := True } w := by
  have hpart : G.part ≠ (homeOf cfg.partition).partition := R3Open.blobs_ne_home hbytes.part
  have hopen := R3Open.openLaw_model (A := A) (n := n) (G := G) (lo := lo)
    (home := homeOf cfg.partition)
  obtain ⟨ctx', hc⟩ : ∃ ctx', commonware_runtime.Supervisor.child ctx "meta" = pure ctx' :=
    ⟨ctx, child_meta ctx⟩
  have hctx : core.mem.drop_glue ctx = pure () := rfl
  have hcfg : core.mem.drop_glue cfg = pure () := PathEnv.drop_cache cfg.page_cache
  -- `Checkpoint::open` loses no backing of the blobs (its frame) in every visited world.
  have hAcp : (Checkpoint.«open».closure_0 ctx' cfg.partition).Always
      (CrashSafe fun d => Backed G lo d K) w := by
    have hF := (initFrame_store_always n G lo (homeOf cfg.partition) hpart ctx' w ho).always
    have hA' : ((storeContract n).initF ctx' (homeOf cfg.partition)).Always
        (CrashSafe fun d => Backed G lo d K) w := hF.mono fun _ h => h.1 K hbk
    unfold Checkpoint.«open».closure_0
    simp only [M.onDrops_pure_bind, M.always_onDrops, Commonware.Std.Fmt.new_display_str,
      core.fmt.Arguments.new, Commonware.Std.Fmt.format_metadata, core.hint.must_use,
      minit_eq (storeContract n), pure_bind, Future.await]
    refine M.always_bind.mpr ⟨hA', fun r w' hr => ?_⟩
    cases r with
    | Ok m => exact M.always_pure.mpr (hA'.result_ok hr)
    | Err e => exact M.always_pure.mpr (hA'.result_ok hr)
  unfold Inner.init.closure_0
  dsimp only
  simp only [M.onDrops_pure_bind, wpv_onDrops, wpv_withDrops, hc, core.ops.deref.Deref.deref,
    pure_bind, open_call, wpv_bind, wpv_await]
  refine wpv_mono ⟨wp_result (wp_and (wp_and (checkpoint_open_all (lo := lo) hpart ctx' w ho
    hr) (Metadata.Real.opens_open cfg.partition ctx' w ho.1 hst.opens))
    (checkpoint_open_bufs ctx' cfg.partition w ho)), hAcp⟩ ?_ (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial) (fun _ h => h)
  rintro res w₁ ⟨⟨⟨⟨⟨⟨⟨hopened, hrm⟩, hf, hfr, hcells⟩, hk⟩, -⟩, hop₁⟩, hbufs₁⟩, hres₁⟩
  have hV₁ := hAcp.result_ok hres₁
  cases res with
  | Err e =>
    simp only [Post.bindV_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
      core.mem.drop_glue_if, ite_true, hcfg, hctx, wpv_pure]
    exact ⟨(fun j hj => by cases hj), hV₁⟩
  | Ok cp =>
    obtain ⟨hlive, hhome, hidle, hset, d₀, hd₀, hstaged⟩ := hopened
    have hold : Old (dur n (homeOf cfg.partition)) w w₁ :=
      fun d' hd' => ⟨d₀, hd₀, (hset d' hd').trans hstaged⟩
    have hst₁ : Start n G lo (homeOf cfg.partition) w₁ := hst.step hold hf hop₁
    have hcp : CpOpened n (homeOf cfg.partition) cp w₁ :=
      ⟨hlive, hhome, hidle, hset, Nat.le_trans hn (hrm cp rfl)⟩
    have hst0 : ((storeContract n).abs cp.metadata).staged = e := hstaged.trans (he d₀ hd₀)
    have hse : R3Open.st0 n cp = e := hst0
    simp only [wpv_withDrops, Post.bindV_ok, core.ops.try_trait.Try.branch, pure_bind,
      recovery_open_call, wpv_bind, wpv_await]
    -- The open at `K`: backing and presence at `K` carried across `Checkpoint::open`.
    have hsG : w.disk.SameOn G.part w₁.disk := (hfr _ hpart).sameOn
    have hwm0 : R3Open.wm0 n cp = (wmOf e).getD 0 := by
      unfold R3Open.wm0
      rw [hse]
    have hlo₁ : ∀ k j f, Linked w₁.disk j f (nmOf G k) → lo ≤ k.toNat :=
      fun k j f hl => hlo k j f (R3Open.linked_sameOn hsG.symm hl)
    have hh₁ : hintOf (R3Open.st0 n cp) = none := by rw [hse]; exact hh
    have hatK : ∀ {H : Nat → Prop} {v : World} (_ : v.disk = w₁.disk)
        (_ : CrashSafe (fun d => Backed G lo d K) v)
        (_ : R3Open.OpenReadyM (A := A) n G lo (homeOf cfg.partition) H
          (R3Open.OldBlob G v.disk (R3Open.wmBlob n cfg cp)) (R3Open.wm0 n cp) cfg cp v),
        R3Open.OpenReadyM (A := A) n G lo (homeOf cfg.partition) H
          (R3Open.OldBlob G v.disk (R3Open.wmBlob n cfg cp)) K cfg cp v :=
      fun hvd hvb hoM =>
        { hoM with
          wm_le := by rw [hwm0]; exact hwm
          backed := hvb
          present := fun k hk' =>
            let ⟨j, f, hl⟩ := hpres k hk'
            ⟨j, f, by rw [hvd]; exact R3Open.linked_sameOn hsG hl⟩ }
    have hnoclear : ∀ {H : Nat → Prop} {t : U64} {v : World},
        ¬ R3Open.ClearReadyM (A := A) n G lo (homeOf cfg.partition) H cfg cp t v := by
      intro H t v hcr
      have h1 := hcr.clear
      rw [hse, hcl] at h1
      cases h1
    have hJ := R3Open.openReadyJ_of_bytes hbytes ctx hcp hst0 hst₁ (hk cp rfl) hfr hcells.2
      (hbufs₁ cp rfl) hpart (R3Open.partNames_holds cfg.partition).2
    rcases hJ with ⟨H, hoM, hal, hlk, hroom, hkeys⟩ | ⟨H, t, hcr⟩
    rotate_left
    · exact absurd hcr hnoclear
    have hoK := hatK rfl (hf K hbk) hoM
    -- `Recovery::open` keeps the backing of `K`: the walk at `K` on every oracle tape.
    have hAro : (Recovery.«open».closure_0 (A := A) ctx cfg cp none).Always
        (CrashSafe fun d => Backed G lo d K) w₁ := by
      refine always_of_tapes
        (R := fun _ v => R3Open.CI n G lo (homeOf cfg.partition) K cp v)
        (fun τ => ?_) (fun _ v h => h.2) (hk cp rfl).wf
      have hrτ : Rest (homeOf cfg.partition) (w₁.withTape τ) :=
        ⟨⟨(hk cp rfl).rest.idle, ⟨(hk cp rfl).rest.fresh.done, (hk cp rfl).rest.fresh.pending⟩,
          (hk cp rfl).rest.links⟩, (hk cp rfl).wf, (hk cp rfl).out⟩
      have hJτ := R3Open.openReadyJ_of_bytes hbytes ctx
        (R3MainAlways.cpOpened_withTape τ hcp (hk cp rfl).rest.fresh) hst0 hst₁ hrτ
        (fun q hq => Framed.congr (w := w₁) rfl rfl (hfr q hq)) hcells.2
        (Buf.frame (w' := w₁.withTape τ) (hbufs₁ cp rfl) (Buf.keeps_of_cells rfl)).1 hpart
        (R3Open.partNames_holds cfg.partition).2
      rcases hJτ with ⟨Hτ, hoMτ, -⟩ | ⟨Hτ, t, hcr⟩
      · exact wp_mono (R3Open.open_walk ctx cfg cp (hatK rfl (hf K hbk) hoMτ))
          (fun _ _ h => h.2.1) id (fun _ h => h) id
      · exact absurd hcr hnoclear
    refine wpv_mono ⟨wp_result (wp_and (hopen ctx cfg cp w₁ (.inl ⟨H, hoM, hal, hlk, hroom, hkeys⟩)
      hst₁) (R3Open.open_walk ctx cfg cp hoK)), hAro⟩ ?_ (fun _ => trivial) (fun _ _ => trivial)
      (fun _ => trivial) (fun _ h => h)
    rintro res₂ w₂ ⟨⟨⟨-, hok₂⟩, -, hci₂, hop₂⟩, hres₂⟩
    have hV₂ := hAro.result_ok hres₂
    cases res₂ with
    | Err e =>
      simp only [Post.bindV_ok, pure_bind, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from, core.mem.drop_glue_if, Bool.false_eq_true, ite_false, wpv_pure]
      exact ⟨(fun j hj => by cases hj), hV₂⟩
    | Ok r =>
      obtain ⟨hs₂, hop, hot₂⟩ := hok₂ r rfl
      have hK₂ := (hop₂ r rfl).complete_ge hoK hK hlo₁ hh₁
      have hnb : ¬ r.bounded = true := by rw [hop.unbounded]; decide
      have hready : PubReady n G lo (homeOf cfg.partition)
          (ReadyM n G lo (homeOf cfg.partition)) r (18446744073709551615 : U64) w₂ :=
        ⟨hop.ready, hpart, hop.per_blob, fun h => absurd h hnb, fun h => absurd h hnb⟩
      have hle : RInt.toInt K ≤ RInt.toInt (repairSize r (18446744073709551615 : U64)) := by
        rw [repairSize_max r, toInt_eq_toNat, toInt_eq_toNat]
        exact_mod_cast hK₂
      simp only [Post.bindV_ok, pure_bind, publish_call, wpv_bind, wpv_withDrops, wpv_await]
      refine wpv_mono (publish_spec hA r _ hready hop.unbounded hs₂ hot₂) ?_ (fun _ => trivial)
        (fun _ _ => trivial) (fun _ => trivial)
        (fun v hv d hd => (hv d hd).2.2 K hle hci₂.2)
      rintro res₃ w₃ ⟨hk₃, hpub⟩
      simp only [Post.bindV_ok, wpv_pure]
      refine ⟨fun j hj => ?_, hk₃.2 K hle hci₂.2⟩
      have hp := hpub j hj
      rw [hp.bounds]
      show K.toNat ≤ (repairSize r (18446744073709551615 : U64)).toNat
      rw [repairSize_max r]
      exact hK₂

open Commonware.Proofs.FixedJournal.R3Reboot (RebootWith rebootCells)

/--
`init_complete` on the reboot of a crash state `d`, as `R3Main.journal_recovery_always` takes
it: `Inner::init` in a new run on `d` keeps every position `K` that `d` backs backed in every
crash state of every world it passes through, and returns, if Ok, a journal whose end is at
least `K`.

Premises: those of `journal_recovery_always`, and of `K`: an item below it in blob `lo` or
later, at or above the watermark that `d` loads, backed on `d`, every blob from `lo` that
holds an item below it linked, no linked blob below `lo`, and entries on `d` with no
boundary hint and no clear target.
Outcomes. Ok j: `K <= j.bounds.end`. Crash: every crash state backs `K`, in every world the run
passes through. Err, panic, divergence: not judged here.
-/
theorem journal_complete [LawProof.OwnerDropsRun RawBytes.callerOwners]
    [PathEnv] [commonware_codec.codec.FixedSize A] (cfg : JCfg)
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hn : 2 ≤ n) (ctx : Storage) {w₀ : World} {d : Disk} (hd : crashStates w₀ d)
    (hreb : RebootWith (Backed G lo) n (homeOf cfg.partition).partition d) (tape : Nat → Nat)
    (cs : R3Reboot.CallerMem)
    (hbytes : R3Open.OpenBytes (A := A) n G lo (homeOf cfg.partition) cfg
      (durableOf (homeOf cfg.partition).partition d) (rebootCells d tape cs))
    {K : U64} (hK : lo * G.perBlob < K.toNat)
    (hwm : ((wmOf (durableOf (homeOf cfg.partition).partition d)).getD 0).toNat ≤ K.toNat)
    (hbk : Backed G lo d K)
    (hpres : ∀ k : U64, 0 < R3Open.bk G lo K k →
      ∃ j f, Linked (rebootCells d tape cs).disk j f (nmOf G k))
    (hlo : ∀ k j f, Linked (rebootCells d tape cs).disk j f (nmOf G k) → lo ≤ k.toNat)
    (hh : hintOf (durableOf (homeOf cfg.partition).partition d) = none)
    (hcl : clearOf (durableOf (homeOf cfg.partition).partition d) = none) :
    wpv (CrashSafe fun d2 => Backed G lo d2 K) (Inner.init.closure_0 (A := A) ctx cfg)
      { ok := fun res _ => ∀ j, res = .Ok j → K.toNat ≤ j.bounds.«end».toNat
        panic := True, crash := fun _ => True, div := True } (rebootCells d tape cs) := by
  have he : CrashSafe (fun d2 => dur n (homeOf cfg.partition) d2 =
      durableOf (homeOf cfg.partition).partition d) (rebootCells d tape cs) := fun d2 hd2 => by
    show (storeContract n).durable _ d2 = _
    rw [R3Reboot.durable_store, (R3Reboot.sameView_reboot (tape := tape) hd hd2).durable]
  exact init_complete cfg hA hn ctx (R3Reboot.reboot_openable hd hreb.1 tape cs)
    (R3Main.rest_reboot hreb.1.wf tape cs)
    (R3Reboot.start_of_reboot (R3Reboot.viewStable_backed G lo) hd hreb tape cs)
    (R3Main.openBytes_withTape hbytes tape) he hK hwm
    (fun d2 hd2 => (R3Reboot.sameView_reboot (tape := tape) hd hd2).backed hbk) hpres hlo hh hcl

end Commonware.Proofs.FixedJournal.R3Pub
