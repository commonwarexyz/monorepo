import Commonware.Proofs.FixedJournalRecoverEnv
import Commonware.Proofs.MetadataRealStore

/-!
# Values and loop states of the walk of `Recovery::open`

What the walk of the recovery path of `Recovery::open` (fixed.rs 432-594) computes from the
checkpoint and the blob sizes, the closure of `Option::map` it calls, a fact about the keys of a map
after a reinsert, and the states of its two loops. The walk is `R3Open.open_walk`.
-/

namespace Commonware.Proofs.FixedJournal.Recover

open Commonware Commonware.Runtime Commonware.Proofs.Metadata Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Std.Collections Commonware.Std.CollectionsLaws Commonware.Std.BTreeMapModel
open Commonware.Std.IterLaws (rev_eq take_eq wp_collect_vec pureNext_copied pureNext_take
  pureNext_rev)
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open Commonware.Proofs.Metadata.Real (storeContract)
open scoped Commonware.Proofs.Metadata.Real


/-! ## Values the walk computes -/

/-- The cap of an open: `max_size.unwrap_or(u64::MAX)`. -/
def ceilingOf (max_size : Option U64) : U64 := max_size.getD 18446744073709551615

/-- Where the hole scan starts: `checkpoint.watermark().unwrap_or(0).min(ceiling)`. -/
def floorOf (wm : Option U64) (ceiling : U64) : U64 := umin (wm.getD 0) ceiling

section values

variable (A : Type) [commonware_codec.codec.FixedSize A]

/-- The whole items in `r` bytes: `r / CHUNK_SIZE`. -/
def itemsOf (r : U64) : U64 := blobOf r (chunk A)

/-- The item aligned prefix of `r` bytes: `(r / CHUNK_SIZE) * CHUNK_SIZE`. -/
def validOf (r : U64) : U64 := RInt.ofInt (RInt.toInt (itemsOf A r) * RInt.toInt (chunk A))

variable {A}

/-- The aligned prefix never overflows, so `items_to_bytes` of the whole items is Ok. It is
at most the byte count it was taken from. -/
theorem validOf_spec (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) (r : U64) :
    firstPos (itemsOf A r) (chunk A) = .Ok (validOf A r) ∧
      RInt.toInt (validOf A r) = RInt.toInt (itemsOf A r) * RInt.toInt (chunk A) ∧
      RInt.toInt (validOf A r) ≤ RInt.toInt r := by
  have hc := chunk_ne_zero hA
  have hc0 := toInt_nonneg (chunk A)
  have hr0 := toInt_nonneg r
  have hrm := toInt_le_max r
  have hi : RInt.toInt (itemsOf A r) = RInt.toInt r / RInt.toInt (chunk A) := toInt_blobOf _ _
  have hle : RInt.toInt r / RInt.toInt (chunk A) * RInt.toInt (chunk A) ≤ RInt.toInt r :=
    Int.ediv_mul_le _ hc
  have hfit : RInt.toInt (itemsOf A r) * RInt.toInt (chunk A) ≤ U64MAX := by rw [hi]; omega
  have hnn : 0 ≤ RInt.toInt (itemsOf A r) * RInt.toInt (chunk A) :=
    Int.mul_nonneg (toInt_nonneg _) hc0
  have hv : RInt.toInt (validOf A r) = RInt.toInt (itemsOf A r) * RInt.toInt (chunk A) :=
    toInt_ofInt_u64 hnn hfit
  refine ⟨by simp [firstPos, hfit, validOf], hv, ?_⟩
  rw [hv, hi]
  exact hle

/-- `recoverable / CHUNK_SIZE_U64` as extracted: an assert that the divisor is not zero, then
a checked division. -/
theorem u64_div_eq (a c : U64) (hc : RInt.toInt c ≠ 0) : U64.div a c = pure (blobOf a c) := by
  have ha := toInt_nonneg a
  have hc0 := toInt_nonneg c
  unfold blobOf
  simp only [U64.div, RInt.div, hc, ite_false, Int.tdiv_eq_ediv_of_nonneg ha]
  exact check_eq_pure (Int.ediv_nonneg ha hc0)
    (Int.le_trans (Int.ediv_le_self _ ha) (toInt_le_max a))

end values

/-- The closure `|watermark| watermark.min(ceiling)` under `Option::map`. -/
theorem opt_map_min {E A : Type} (wm : Option U64) (ceiling : U64) :
    core.option.Option.map wm (Recovery.«open».closure_0.closure_0 (E := E) (A := A) ceiling) =
      pure (wm.map fun x => umin x ceiling) := by
  cases wm with
  | none => rfl
  | some x =>
    simp only [core.option.Option.map, Recovery.«open».closure_0.closure_0, ord_min_eq,
      pure_bind, Option.map_some]

/-! ## Maps with ascending keys -/

/-- Two strictly ascending lists with the same members are equal. -/
theorem sorted_ext : ∀ {l₁ l₂ : List U64}, l₁.Pairwise (· < ·) → l₂.Pairwise (· < ·) →
    (∀ x, x ∈ l₁ ↔ x ∈ l₂) → l₁ = l₂
  | [], [], _, _, _ => rfl
  | [], b :: u, _, _, h => absurd ((h b).mpr List.mem_cons_self) (by simp)
  | a :: t, [], _, _, h => absurd ((h a).mp List.mem_cons_self) (by simp)
  | a :: t, b :: u, h₁, h₂, h => by
    have h₁' := List.pairwise_cons.mp h₁
    have h₂' := List.pairwise_cons.mp h₂
    have hab : a = b := by
      rcases List.mem_cons.mp ((h a).mp List.mem_cons_self) with e | ha
      · exact e
      · rcases List.mem_cons.mp ((h b).mpr List.mem_cons_self) with e | hb
        · exact e.symm
        · have h1 := (lt_iff_toInt b a).mp (h₂'.1 a ha)
          have h2 := (lt_iff_toInt a b).mp (h₁'.1 b hb)
          omega
    subst hab
    congr 1
    refine sorted_ext h₁'.2 h₂'.2 fun x => ⟨fun hx => ?_, fun hx => ?_⟩
    · rcases List.mem_cons.mp ((h x).mp (List.mem_cons_of_mem _ hx)) with e | hx'
      · have := (lt_iff_toInt a x).mp (h₁'.1 x hx)
        rw [e] at this
        omega
      · exact hx'
    · rcases List.mem_cons.mp ((h x).mpr (List.mem_cons_of_mem _ hx)) with e | hx'
      · have := (lt_iff_toInt a x).mp (h₂'.1 x hx)
        rw [e] at this
        omega
      · exact hx'

section maps

variable {V : Type}

/-- Removing a stored key and inserting it again keeps the keys of a well formed map. -/
theorem keys_reinsert {l : List (U64 × V)} (h : (l.map Prod.fst).Pairwise (· < ·)) (b : U64)
    (v : V) (hb : b ∈ l.map Prod.fst) :
    (insertEntry b v (removeEntry b l).2).2.map Prod.fst = l.map Prod.fst := by
  have hrm := sorted_remove b h
  refine sorted_ext (sorted_insert b v hrm) h fun x => ?_
  have hins := keyList_insert (A := alloc.alloc.Global)
    (⟨(removeEntry b l).2⟩ : alloc.collections.btree.map.BTreeMap U64 V alloc.alloc.Global) b v x
  have hl := lookup_remove b x h
  have h1 := lookup_isSome_iff
    (⟨(removeEntry b l).2⟩ : alloc.collections.btree.map.BTreeMap U64 V alloc.alloc.Global) x
  have h2 := lookup_isSome_iff
    (⟨l⟩ : alloc.collections.btree.map.BTreeMap U64 V alloc.alloc.Global) x
  simp only [keyList, Commonware.Std.BTreeMapModel.lookup] at hins h1 h2
  rw [hins]
  constructor
  · rintro (e | hx)
    · exact e ▸ hb
    · have := h1.mpr hx
      rw [hl] at this
      split at this
      · cases this
      · exact h2.mp this
  · intro hx
    by_cases e : x = b
    · exact .inl e
    · refine .inr (h1.mp ?_)
      rw [hl]
      simp only [e, ↓reduceIte]
      exact h2.mpr hx

end maps

/-- The state of the loop that opens the blobs (fixed.rs:476-484). -/
abbrev S1 (E : Type) [commonware_runtime.Storage E] : Type :=
  E × JConfig × Checkpoint E × Option U64 × U64 × U64 × Partition E × U64 ×
    FixedRecovery.Pending E × Idx × alloc.vec.into_iter.IntoIter U64 alloc.alloc.Global ×
    Bool × Bool × Bool

/-- The state of the loop over the two newest blobs (fixed.rs:499-568). -/
abbrev S2 (E : Type) [commonware_runtime.Storage E] : Type :=
  E × JConfig × Checkpoint E × Option U64 × U64 × U64 × Partition E × U64 ×
    FixedRecovery.Pending E × Idx × U64 × U64 ×
    alloc.vec.into_iter.IntoIter U64 alloc.alloc.Global × Bool × Bool × Bool


end Commonware.Proofs.FixedJournal.Recover
