import Commonware.Proofs.FixedJournalR3OpenWalk
import Commonware.Proofs.FixedJournalR3RepairModel

/-!
# `Recovery::open` at the model storage: what the walk hands to `repair_to`

`R3Open.open_walk` ends in `OpenedM`. `readyM_of_opened` turns it into `R3R.RepairReadyM`,
the precondition of the walk of `repair_to`, for an unbounded repair. The pieces:

```text
 RepairReadyM         from
 writers, all pages   WrO of each writer, with every page valid: a suspect at or above the
 valid                blob of the watermark is scanned, every other blob is OldBlob on disk
 cover                WalkSpec: the walk counts whole blobs from the oldest key up to the end
 aligned              BoundarySpec with no mid-blob boundary: the start is the oldest key's
 anchor               never needed: with nothing retained the tail is the oldest key
```

`OldBlob` names the blobs the open trusts without a scan: those below the blob of the
watermark and those with two newer blobs on disk. The precondition of the open asks that each
of them holds only crash contents whose pages below the last valid page are valid full pages.
-/

namespace Commonware.Proofs.FixedJournal.R3Open

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.R3W Commonware.Proofs.FixedJournal.R3R
open Commonware.Std.BTreeMapModel
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked Backed)
open Commonware.Proofs.PagedInv (AllFull syncedLen)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {A : Type} {n : Nat} {G : Geom} {lo : Nat} {home : Config Unit} {H : Nat → Prop}

/-! ## Whole blobs of the walk of `recover_bounds` -/

/-- A full prefix from the first position of blob `o` holds `j` whole blobs. -/
theorem itemsIn_full {len : Int → Int} {n o : Int} (hn : 0 ≤ n) {j : Nat}
    (hpre : FullPrefix len (o * n) n o j) : itemsIn len o j = j * n := by
  induction j with
  | zero => simp [itemsIn]
  | succ j ih =>
    have h1 := ih (fun i hi => hpre i (by omega))
    have h2 := (hpre j (by omega)).2
    have hjn : 0 ≤ (j : Int) * n := Int.mul_nonneg (Int.natCast_nonneg j) hn
    have hle : o * n ≤ (o + j) * n := by rw [Int.add_mul]; omega
    rw [capInt_full _ _ _ hn hle] at h2
    simp only [itemsIn, h1, h2]
    push_cast
    rw [Int.add_mul, Int.one_mul]

/-- A walk from the first position of blob `o` that returns `size`: every blob from `o`
that holds a position below `size` has items on disk, at least those below `size`. -/
theorem walk_blob {len : Int → Int} {n o nw : Int} {size : U64} {gap : Bool} (hn : 0 < n)
    (hw : WalkRange len (o * n) n o nw (.Ok (size, gap))) {b : Int} (hb : o ≤ b)
    (hbs : b * n < RInt.toInt size) : 0 < len b ∧ min n (RInt.toInt size - b * n) ≤ len b := by
  obtain ⟨j, hpre, h⟩ := walk_ok hw
  have hit := itemsIn_full (Int.le_of_lt hn) hpre
  have hjn : 0 ≤ (j : Int) * n := Int.mul_nonneg (Int.natCast_nonneg j) (Int.le_of_lt hn)
  by_cases hbj : b < o + j
  · obtain ⟨i, rfl⟩ : ∃ i : Nat, b = o + i := ⟨(b - o).toNat, by omega⟩
    have hfull := (hpre i (by omega)).2
    have hin : 0 ≤ (i : Int) * n := Int.mul_nonneg (Int.natCast_nonneg i) (Int.le_of_lt hn)
    have hle : o * n ≤ (o + i) * n := by rw [Int.add_mul]; omega
    rw [capInt_full _ _ _ (Int.le_of_lt hn) hle] at hfull
    rw [hfull]
    exact ⟨hn, Int.min_le_left _ _⟩
  · have hbn : (o + j) * n ≤ b * n := Int.mul_le_mul_of_nonneg_right (by omega) (Int.le_of_lt hn)
    rcases h with ⟨-, -, -, hs⟩ | ⟨-, h2, hs, -⟩
    · rw [hs, hit] at hbs
      rw [Int.add_mul] at hbn
      omega
    · have hcap := (capInt_range (o * n) (o + j) n (Int.le_of_lt hn)).2
      rw [hs, hit] at hbs
      have hlt : b * n < (o + j + 1) * n := by
        rw [Int.add_mul (o + j), Int.one_mul, Int.add_mul]
        rw [Int.add_mul] at hbn
        omega
      have hb' : b = o + j := by
        have := Int.lt_of_mul_lt_mul_right hlt (Int.le_of_lt hn)
        omega
      subst hb'
      have e1 : (o + ↑j) * n = o * n + ↑j * n := Int.add_mul _ _ _
      rw [hs, hit, e1]
      refine ⟨by omega, ?_⟩
      rw [show o * n + ↑j * n + len (o + ↑j) - (o * n + ↑j * n) = len (o + ↑j) by omega]
      exact Int.min_le_right _ _

/-- A walk of the map `pend` from the first position of its oldest blob `o` that returns `e`:
every blob from `o` that holds a position below `e` has a writer whose bytes hold the items
of that blob below `e`. -/
theorem walk_covers [commonware_codec.codec.FixedSize A] {pend : FixedRecovery.Pending Storage}
    {o nw ipb e : U64} {gap : Bool} (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hpb : G.perBlob = ipb.toNat) (hpos : 0 < G.perBlob) (hitem : G.item = (chunk A).toNat)
    (hw : WalkRange (lenOf A pend szM) (RInt.toInt o * RInt.toInt ipb) (RInt.toInt ipb)
      (RInt.toInt o) (RInt.toInt nw) (.Ok (e, gap)))
    {b : Nat} (hb : o.toNat ≤ b) (hbs : b * G.perBlob < e.toNat) :
    ∃ x ∈ pend.entries, x.1.toNat = b ∧ G.bytesBelow b e.toNat ≤ PagedInv.sizeOf x.2 := by
  have hn : 0 < RInt.toInt ipb := by rw [toInt_eq_toNat]; omega
  have he := e.toNat_lt
  have hb64 : b < 2 ^ 64 := by
    have : b ≤ b * G.perBlob := Nat.le_mul_of_pos_right b hpos
    omega
  obtain ⟨hpos', hmin⟩ := walk_blob (b := (b : Int)) hn hw
    (by rw [toInt_eq_toNat]; exact_mod_cast hb)
    (by rw [toInt_eq_toNat, toInt_eq_toNat, ← hpb]; exact_mod_cast hbs)
  have hb64' : (b : Int) < 2 ^ 64 := by exact_mod_cast hb64
  have hbv : RInt.toInt (RInt.ofInt (b : Int) : U64) = b :=
    toInt_ofInt_u64 (by omega) (by omega)
  unfold lenOf itemsOnDisk at hpos' hmin
  cases hl : lookup pend (RInt.ofInt (b : Int) : U64) with
  | none =>
    rw [hl] at hpos'
    exact absurd hpos' (by show ¬ (0 < RInt.toInt (0 : U64)); decide)
  | some wr =>
    rw [hl, toInt_blobOf] at hmin
    have hx : ((RInt.ofInt (b : Int) : U64), wr) ∈ pend.entries := lookup_mem hl
    refine ⟨_, hx, ?_, ?_⟩
    · have := hbv
      rw [toInt_eq_toNat] at this
      exact_mod_cast this
    · have hc : 0 < RInt.toInt (chunk A) := by
        have h1 := chunk_ne_zero hA
        have h2 := toInt_nonneg (chunk A)
        omega
      have hsz : RInt.toInt (szM wr) ≤ (PagedInv.sizeOf wr : Int) := by
        rw [toInt_eq_toNat]
        unfold szM
        have : (PagedInv.sizeOf wr).toUInt64.toNat ≤ PagedInv.sizeOf wr := by
          simp only [Nat.toUInt64_eq]
          exact Nat.mod_le _ _
        exact_mod_cast this
      have hdiv : RInt.toInt (szM wr) / RInt.toInt (chunk A) * RInt.toInt (chunk A) ≤
          RInt.toInt (szM wr) := Int.ediv_mul_le _ (by omega)
      unfold Geom.bytesBelow
      generalize hP : b * G.perBlob = P at hbs ⊢
      have hP' : (b : Int) * (G.perBlob : Int) = (P : Int) := by rw [← hP]; push_cast; rfl
      rw [toInt_eq_toNat ipb, toInt_eq_toNat e, ← hpb, hP'] at hmin
      generalize hm : min G.perBlob (e.toNat - P) = m
      have hm' : (m : Int) = min (G.perBlob : Int) ((e.toNat : Int) - P) := by
        rw [← hm]
        omega
      rw [← hm'] at hmin
      have hmul := Int.mul_le_mul_of_nonneg_right hmin (Int.le_of_lt hc)
      rw [hitem]
      have hct : RInt.toInt (chunk A) = ((chunk A).toNat : Int) := toInt_eq_toNat _
      rw [hct] at hmul hdiv
      have : ((m * (chunk A).toNat : Nat) : Int) ≤ (PagedInv.sizeOf wr : Int) := by
        rw [Int.natCast_mul]
        omega
      exact_mod_cast this

/-- In an ascending list, an element that is not one of the two last ones has two larger
elements in the list. -/
theorem two_above {l : List U64} (hs : l.Pairwise (· < ·)) {k : U64} (hk : k ∈ l)
    (hn : k ∉ l.reverse.take 2) : ∃ a ∈ l, ∃ b ∈ l, k < a ∧ a < b := by
  have hr : l.reverse.Pairwise (fun a b => b < a) := List.pairwise_reverse.mpr hs
  have hk' : k ∈ l.reverse := List.mem_reverse.mpr hk
  have hmem : ∀ x, x ∈ l.reverse → x ∈ l := fun x h => List.mem_reverse.mp h
  generalize l.reverse = r at hr hk' hn hmem
  match r, hr, hk', hn, hmem with
  | [], _, h, _, _ => exact absurd h List.not_mem_nil
  | [r0], _, h, hn', _ => exact absurd h (by simpa using hn')
  | r0 :: r1 :: rest, hr', h, hn', hm =>
    simp only [List.take_succ_cons, List.take_zero, List.mem_cons, List.not_mem_nil,
      or_false, not_or] at hn'
    have hk2 : k ∈ rest := by
      rcases List.mem_cons.mp h with e | h
      · exact absurd e hn'.1
      · rcases List.mem_cons.mp h with e | h
        · exact absurd e hn'.2
        · exact h
    have h01 : r1 < r0 := List.rel_of_pairwise_cons hr' List.mem_cons_self
    have h1k : k < r1 := List.rel_of_pairwise_cons hr'.of_cons hk2
    exact ⟨r1, hm _ (List.mem_cons_of_mem _ List.mem_cons_self), r0, hm _ List.mem_cons_self,
      h1k, h01⟩

/-- With no mid-blob boundary recorded, the start `recover_pruning_boundary` picks is the first
position of the oldest blob, or zero without blobs. -/
theorem start_of_boundary {hint oldest : Option U64} {ipb start : U64}
    (hal : ∀ h, hint = some h → RInt.toInt h % RInt.toInt ipb = 0)
    (hb : BoundarySpec hint oldest ipb (.Ok start)) :
    RInt.toInt start = (oldest.map fun o => RInt.toInt o * RInt.toInt ipb).getD 0 := by
  cases oldest with
  | none =>
    simp only [BoundarySpec] at hb
    simp only [Option.map_none, Option.getD_none]
    cases hh : hint with
    | none =>
      rw [hh] at hb
      cases hb
      rfl
    | some h =>
      rw [hh] at hb
      simp only at hb
      rw [if_pos (hal h hh)] at hb
      cases hb
      rfl
  | some o =>
    simp only [BoundarySpec] at hb
    simp only [Option.map_some, Option.getD_some]
    split at hb
    · cases hb
    · obtain ⟨bb, hbb, hm⟩ := hb
      cases hh : hint with
      | none =>
        rw [hh] at hm
        cases hm
        exact hbb
      | some h =>
        rw [hh] at hm
        simp only at hm
        rw [if_pos (hal h hh)] at hm
        cases hm
        exact hbb

/-! ## From the open walk to the precondition of `repair_to` -/

/-- The blob of the watermark that checkpoint `cp` stages, for the layout of `cfg`. -/
noncomputable abbrev wmBlob
    (n : Nat) (cfg : commonware_storage.journal.contiguous.fixed.Config)
    (cp : Checkpoint Storage) : Nat :=
  (blobOf (wm0 n cp) cfg.items_per_blob.val).toNat

/-- Blob `k` is one whose pages the open trusts without a scan, for the disk `d` the open
starts from and the blob `wmb` of the watermark: it is below `wmb`, or `d` links two newer
blobs. -/
def OldBlob (G : Geom) (d : Disk) (wmb : Nat) (k : U64) : Prop :=
  k.toNat < wmb ∨ ∃ a b : U64, k < a ∧ a < b ∧ (∃ j f, Linked d j f (nmOf G a)) ∧
    ∃ j f, Linked d j f (nmOf G b)

section bridge

variable [commonware_codec.codec.FixedSize A] {PF : U64 → Prop}
  {cfg : commonware_storage.journal.contiguous.fixed.Config} {cp : Checkpoint Storage}
  {w w' : World} {r : Recovery Storage A}

/--
The recovery that the open walk returns is ready for an unbounded `repair_to`
(`RepairReadyM`).

Premises, besides what the walk needed (`OpenReadyM`) and gave (`OpenedM`, at rest, `CI`,
the writers apart and outside the store's buffers): every blob the open trusts without a
scan is in `PF` (`OldBlob`), the checkpoint records no mid-blob boundary, some blob at or
below `lo` is linked whenever any blob is, the store has room for a commit, and the staged
entries use the keys 1, 2 and 3. A statement about values, no outcomes.
-/
theorem readyM_of_opened
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    (hr : OpenReadyM (A := A) n G lo home H PF (wm0 n cp) cfg cp w)
    (hpf : ∀ k, OldBlob G w.disk (wmBlob n cfg cp) k → PF k)
    (hal : ∀ h : U64, hintOf (st0 n cp) = some h → h.toNat % G.perBlob = 0)
    (hlo : ∀ k j f, Linked w.disk j f (nmOf G k) →
      ∃ k' : U64, k'.toNat ≤ lo ∧ ∃ j' f', Linked w.disk j' f' (nmOf G k'))
    (hroom : 0 < ((storeContract n).abs cp.metadata).headroom) (hkeys : CpKeys (st0 n cp))
    (hrest : RestH H (Bo home) home w') (hci : CI n G lo home (wm0 n cp) cp w')
    (ho : OpenedM n G lo home H PF (wm0 n cp) w.disk cfg cp r w') :
    RepairReadyM n G lo home H r 18446744073709551615 w' := by
  have hcfg := ho.cfg_eq
  have hck := ho.checkpoint
  have hpos := hr.per_blob_pos
  have hpbG : G.perBlob = cfg.items_per_blob.val.toNat := hr.per_blob
  have hn : 0 < RInt.toInt cfg.items_per_blob.val := by rw [toInt_eq_toNat]; omega
  have hret : retained r 18446744073709551615 = r.bounds.«end» := by
    unfold retained
    exact umin_max _
  have htail : (repairTail r 18446744073709551615).toNat = r.bounds.«end».toNat / G.perBlob := by
    unfold repairTail
    rw [hret, hcfg]
    have h := toInt_blobOf r.bounds.«end» cfg.items_per_blob.val
    simp only [toInt_eq_toNat] at h
    rw [hpbG]
    exact_mod_cast h
  have hstart := start_of_boundary (fun h hh => by
    have := hal h hh
    rw [toInt_eq_toNat, toInt_eq_toNat, ← hpbG]
    exact_mod_cast this) ho.boundary
  have hle := ho.start_le
  rw [toInt_eq_toNat, toInt_eq_toNat] at hle
  have hle' : r.bounds.start.toNat ≤ r.bounds.«end».toNat := by exact_mod_cast hle
  obtain ⟨gap, hwalk⟩ := ho.walk
  -- The keys of the map: every one is linked on the start disk and the oldest is below lo.
  have hkey_linked : ∀ a ∈ keyList r.pending, ∃ j f, Linked w.disk j f (nmOf G a) := by
    intro a ha
    obtain ⟨y, hy, rfl⟩ := List.mem_map.mp ha
    exact ho.listed y hy
  have hoc : ∀ o, oldestOf r.pending = some o →
      r.bounds.start.toNat = o.toNat * G.perBlob ∧ o.toNat ≤ lo ∧
      ∀ b : Nat, o.toNat ≤ b → b * G.perBlob < r.bounds.«end».toNat →
        ∃ x ∈ r.pending.entries, x.1.toNat = b ∧
          G.bytesBelow b r.bounds.«end».toNat ≤ PagedInv.sizeOf x.2 := by
    intro o hoo
    have hs : RInt.toInt r.bounds.start = RInt.toInt o * RInt.toInt cfg.items_per_blob.val := by
      rw [hstart, hoo]
      rfl
    have hs' : r.bounds.start.toNat = o.toNat * G.perBlob := by
      rw [toInt_eq_toNat, toInt_eq_toNat, toInt_eq_toNat, ← hpbG] at hs
      exact_mod_cast hs
    obtain ⟨nw, hnw⟩ : ∃ nw, newestOf r.pending = some nw := by
      have := (oldest_isSome_iff_newest r.pending).mp (by rw [hoo]; rfl)
      exact Option.isSome_iff_exists.mp this
    have hmo : o ∈ keyList r.pending := by
      unfold oldestOf first at hoo
      exact List.mem_of_mem_head? hoo
    refine ⟨hs', ?_, fun b hb hbs => ?_⟩
    · obtain ⟨j, f, hl⟩ := hkey_linked o hmo
      obtain ⟨k', hk', j', f', hl'⟩ := hlo o j f hl
      obtain ⟨y, hy, rfl⟩ := ho.complete k' j' f' hl'
      have := first_le ho.sorted hoo (List.mem_map_of_mem hy)
      have h2 := (le_iff_toInt _ _).mp this
      rw [toInt_eq_toNat, toInt_eq_toNat] at h2
      omega
    · rw [hoo, hnw] at hwalk
      unfold WalkSpec at hwalk
      rw [hs, ← hcfg] at hwalk
      exact walk_covers hA (by rw [hcfg]; exact hpbG) hpos hr.item hwalk hb hbs
  have hnone : oldestOf r.pending = none → r.pending.entries = [] ∧ r.bounds.«end».toNat = 0 := by
    intro hoo
    have hs : r.bounds.start.toNat = 0 := by
      have := hstart
      rw [hoo] at this
      simp only [Option.map_none, Option.getD_none, toInt_eq_toNat] at this
      exact_mod_cast this
    have hemp : r.pending.entries = [] := by
      unfold oldestOf first keyList at hoo
      exact List.map_eq_nil_iff.mp (List.head?_eq_none_iff.mp hoo)
    refine ⟨hemp, ?_⟩
    rw [hoo] at hwalk
    unfold WalkSpec at hwalk
    simp only [core.result.Result.Ok.injEq, Prod.mk.injEq] at hwalk
    rw [hwalk.1]
    exact hs
  -- Every writer has all its pages valid.
  have hC : ∀ x ∈ r.pending.entries, PF x.1 ∨ (x.1 ∈ susOf r.pending ∧
      (blobOf (wm0 n cp) cfg.items_per_blob.val).toNat ≤ x.1.toNat) := by
    intro x hx
    by_cases hw : (blobOf (wm0 n cp) cfg.items_per_blob.val).toNat ≤ x.1.toNat
    · by_cases hs : x.1 ∈ susOf r.pending
      · exact .inr ⟨hs, hw⟩
      · obtain ⟨a, ha, b, hb, hxa, hab⟩ :=
          two_above ho.sorted (List.mem_map_of_mem hx) (by unfold susOf at hs; exact hs)
        exact .inl (hpf _ (.inr ⟨a, b, hxa, hab, hkey_linked a ha, hkey_linked b hb⟩))
    · exact .inl (hpf _ (.inl (Nat.lt_of_not_le hw)))
  have hsome : ∀ x ∈ r.pending.entries, ∃ o, oldestOf r.pending = some o := by
    intro x hx
    cases hk : keyList r.pending with
    | nil =>
      unfold keyList at hk
      rw [List.map_eq_nil_iff] at hk
      rw [hk] at hx
      exact absurd hx List.not_mem_nil
    | cons a t => exact ⟨a, by unfold oldestOf first; rw [hk]; rfl⟩
  have hoTo : ∀ o x, oldestOf r.pending = some o → x ∈ r.pending.entries →
      o.toNat ≤ x.1.toNat := by
    intro o x hoo hx
    have h := (le_iff_toInt _ _).mp (first_le ho.sorted hoo (List.mem_map_of_mem hx))
    rw [toInt_eq_toNat, toInt_eq_toNat] at h
    exact_mod_cast h
  -- What the walk of `repair_to` needs of each writer: at most its size.
  have hneed : ∀ x ∈ r.pending.entries,
      need (repairTail r 18446744073709551615)
        (G.bytesBelow (repairTail r 18446744073709551615).toNat
          (retained r 18446744073709551615).toNat) x.1 x.2 ≤ PagedInv.sizeOf x.2 := by
    intro x hx
    unfold need
    split
    · exact Nat.le_refl _
    · split
      · rename_i he
        rw [hret]
        by_cases hlt : (repairTail r 18446744073709551615).toNat * G.perBlob <
            r.bounds.«end».toNat
        · obtain ⟨o, hoo⟩ := hsome x hx
          obtain ⟨-, -, hcov⟩ := hoc o hoo
          have hox := hoTo o x hoo hx
          rw [he] at hox
          obtain ⟨y, hy, hyb, hyc⟩ := hcov _ hox hlt
          have hk : y.1 = x.1 := by
            rw [he]
            exact UInt64.toNat_inj.mp hyb
          have h1 := lookup_of_mem_sorted ho.sorted hy
          have h2 := lookup_of_mem_sorted ho.sorted hx
          rw [hk, h2] at h1
          have hyx : y = x := Prod.ext hk (Option.some.inj h1).symm
          rw [← hyx]
          exact hyc
        · unfold Geom.bytesBelow
          rw [show r.bounds.«end».toNat - (repairTail r 18446744073709551615).toNat * G.perBlob
            = 0 by omega]
          simp
      · exact Nat.zero_le _
  refine {
    live := by rw [hck]; exact ho.live
    home_eq := by rw [hck]; exact hr.home_eq
    room := by rw [hck]; exact hroom
    settled := by rw [hck]; exact fun d hd => (hci.1 d hd).1
    fits := by rw [hck]; exact FixedJournal.Real.fits_persist_la ho.live hkeys _ _ _
    rest := ⟨hrest.rest, hrest.wf, hrest.homeIn, fun i hi => ?_⟩
    hpart := hr.hpart
    part := ho.partition
    key := hr.key
    per_blob := by rw [hcfg]; exact hpbG
    per_blob_pos := hpos
    item := hr.item
    page := by rw [ho.cache]; exact hr.page
    aligned := ?_
    sorted := ho.sorted
    writers := fun x hx => ?_
    cover := ?_
    disc := fun b hb => absurd hb (by rw [ho.discarded]; simp)
    apart := fun b hb => absurd hb (by rw [ho.discarded]; simp)
    anchor := ?_
    counts := ho.counts
    store_bufs := by rw [hck]; exact ho.store_bufs
    store_apart := by rw [hck]; exact ho.store_apart
    cover_start := ?_
    len := ?_ }
  · obtain ⟨f, hf, hP⟩ := hrest.outOf i hi
    refine ⟨f, hf, fun P hp => hP P ?_⟩
    subst hp
    exact hr.hpart
  · rw [htail]
    cases hoo : oldestOf r.pending with
    | none =>
      have := (hnone hoo).2
      omega
    | some o =>
      obtain ⟨hs, -, -⟩ := hoc o hoo
      rw [hs]
      have h1 : o.toNat ≤ r.bounds.«end».toNat / G.perBlob :=
        (Nat.le_div_iff_mul_le hpos).mpr (by omega)
      exact Nat.mul_le_mul_right _ h1
  · obtain ⟨hid, g, ht, hs, -, hcf⟩ := ho.writers x hx
    exact ⟨hid, g, ht.att.tracked (hcf (hC x hx)) _
      (by rw [hs]; exact Nat.le_min.mpr ⟨Nat.le_refl _, hneed x hx⟩)⟩
  · rw [hret]
    intro b hb hbs
    cases hoo : oldestOf r.pending with
    | none =>
      have := (hnone hoo).2
      omega
    | some o =>
      obtain ⟨-, hol, hcov⟩ := hoc o hoo
      exact hcov b (by omega) hbs
  · intro hst hvac habove
    exfalso
    rcases habove with hd | ⟨x, hx, -⟩
    · exact hd ho.discarded
    · obtain ⟨o, hoo⟩ := hsome x hx
      obtain ⟨hs, -, -⟩ := hoc o hoo
      rw [hret] at hst
      have hto : (repairTail r 18446744073709551615).toNat = o.toNat := by
        rw [htail, hst, hs, Nat.mul_div_cancel _ hpos]
      have hmo : o ∈ keyList r.pending := by
        unfold oldestOf first at hoo
        exact List.mem_of_mem_head? hoo
      obtain ⟨y, hy, hyo⟩ := List.mem_map.mp hmo
      exact hvac y hy (by rw [hyo]; exact (UInt64.toNat_inj.mp hto).symm)
  · -- The cover from the blob of the start: it is the oldest key.
    rw [hret]
    intro b hb hbs
    cases hoo : oldestOf r.pending with
    | none =>
      have := (hnone hoo).2
      omega
    | some o =>
      obtain ⟨hs, -, hcov⟩ := hoc o hoo
      rw [hs, Nat.mul_div_cancel _ hpos] at hb
      exact hcov b hb hbs
  · -- The keys name distinct blobs that the disk links, fewer than `2^56`.
    have hsub : (r.pending.entries.map fun x => blobKey x.1) ⊆ w.disk.names G.part := by
      intro nm hnm
      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hnm
      obtain ⟨j, f, hl⟩ := ho.listed x hx
      have hn : f.name = some ⟨G.part, blobKey x.1⟩ := by rw [hl.name, nmOf, hr.key]
      exact name_mem_names hl.file hn
    have hnd : (r.pending.entries.map fun x => blobKey x.1).Nodup := by
      refine List.pairwise_map.mpr ((List.pairwise_map.mp ho.sorted).imp fun hlt he => ?_)
      rw [R3R.blobKey_inj he] at hlt
      exact UInt64.lt_irrefl _ hlt
    have h1 := hnd.length_le_of_subset hsub
    rw [List.length_map] at h1
    have h2 := hr.names
    omega

end bridge

end Commonware.Proofs.FixedJournal.R3Open
