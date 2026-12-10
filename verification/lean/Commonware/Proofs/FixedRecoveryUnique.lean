import Commonware.Proofs.FixedRecoveryBounds

/-!
# The walk has one result

`WalkRange` names a stop blob `o + j`. This file shows that the stop blob is unique, so the
result of the walk is determined by the blobs, and each kind of result is returned exactly
on its cause.

```text
 stop at j:  blobs o .. o+j-1 are full and their sum fits, and
             either o+j is past the newest blob, or blob o+j is not (full with a sum that fits)
```
-/

namespace Commonware.Proofs.FixedRecovery

open Commonware
open commonware_storage.journal.contiguous.fixed

variable {len : Int → Int} {pb n o nw : Int}

/-- The items of a full prefix grow with its length. -/
theorem itemsIn_mono_of_prefix (hn : 0 ≤ n) {j : Nat} (hpre : FullPrefix len pb n o j) :
    ∀ i : Nat, i ≤ j → itemsIn len o i ≤ itemsIn len o j := by
  induction j with
  | zero => intro i hi; have : i = 0 := by omega
            subst this; exact Int.le_refl _
  | succ j ih =>
    intro i hi
    by_cases h : i = j + 1
    · subst h; exact Int.le_refl _
    · have a := ih (fun k hk => hpre k (by omega)) i (by omega)
      have b := (capInt_range pb (o + j) n hn).1
      rw [← (hpre j (by omega)).2] at b
      simp only [itemsIn]; omega

/-- The walk stops after `j` blobs. -/
def Stops (len : Int → Int) (pb n o nw : Int) (j : Nat) : Prop :=
  FullPrefix len pb n o j ∧ pb + itemsIn len o j ≤ U64MAX ∧
    ((nw < o + j ∧ (j : Int) = max (nw + 1 - o) 0) ∨
      (o + j ≤ nw ∧ ¬ ((o + j) * n ≤ U64MAX ∧ len (o + j) = capInt pb (o + j) n ∧
        pb + itemsIn len o j + len (o + j) ≤ U64MAX)))

theorem stops_not_lt (hn : 0 ≤ n) {j j' : Nat} (h : Stops len pb n o nw j)
    (h' : Stops len pb n o nw j') : ¬ j < j' := by
  intro hlt
  obtain ⟨_, _, hs⟩ := h
  obtain ⟨hpre', hsum', hs'⟩ := h'
  obtain ⟨hf, hfull⟩ := hpre' j hlt
  have hm := itemsIn_mono_of_prefix hn hpre' (j + 1) (by omega)
  simp only [itemsIn] at hm
  rcases hs with ⟨a, b⟩ | ⟨a, hnot⟩
  · rcases hs' with ⟨a', b'⟩ | ⟨a', _⟩ <;> omega
  · exact hnot ⟨hf, hfull, by omega⟩

/-- The stop blob is unique. -/
theorem stops_unique (hn : 0 ≤ n) {j j' : Nat} (h : Stops len pb n o nw j)
    (h' : Stops len pb n o nw j') : j = j' := by
  have := stops_not_lt hn h h'
  have := stops_not_lt hn h' h
  omega

theorem stops_of_walk {j : Nat} {r : core.result.Result (U64 × Bool) JErr}
    (hpre : FullPrefix len pb n o j) (hsum : pb + itemsIn len o j ≤ U64MAX)
    (hc : (nw < o + j ∧ (j : Int) = max (nw + 1 - o) 0 ∧
        ∃ size, r = .Ok (size, false) ∧ RInt.toInt size = pb + itemsIn len o j) ∨
      (o + j ≤ nw ∧ StopAt len pb n nw (o + j) (pb + itemsIn len o j) r)) :
    Stops len pb n o nw j := by
  refine ⟨hpre, hsum, ?_⟩
  rcases hc with ⟨a, b, _⟩ | ⟨a, st⟩
  · exact .inl ⟨a, b⟩
  · refine .inr ⟨a, ?_⟩
    rintro ⟨f1, f2, f3⟩
    rcases st with ⟨x, _⟩ | ⟨_, ⟨x, _⟩ | ⟨x, _⟩ | ⟨_, x, _⟩⟩ <;> omega

/-- Two results of the walk over the same blobs are equal, up to the text of a `Corruption`
error. -/
theorem walk_unique (hn : 0 ≤ n) {r r' : core.result.Result (U64 × Bool) JErr}
    (h : WalkRange len pb n o nw r) (h' : WalkRange len pb n o nw r') :
    r = r' ∨ ((∃ m, r = .Err (.Corruption m)) ∧ ∃ m, r' = .Err (.Corruption m)) := by
  obtain ⟨j, hpre, hsum, hc⟩ := h
  obtain ⟨j', hpre', hsum', hc'⟩ := h'
  have e := stops_unique hn (stops_of_walk hpre hsum hc) (stops_of_walk hpre' hsum' hc')
  subst e
  rcases hc with ⟨a, b, s, hr, hv⟩ | ⟨a, st⟩ <;>
    rcases hc' with ⟨a', b', s', hr', hv'⟩ | ⟨a', st'⟩
  · left; rw [hr, hr', u64_ext (hv.trans hv'.symm)]
  · omega
  · omega
  · rcases st with ⟨x, hr⟩ | ⟨x, ⟨y, m, hr⟩ | ⟨y, z, s, hr, hv⟩ | ⟨y, z, hr⟩⟩ <;>
      rcases st' with ⟨x', hr'⟩ | ⟨x', ⟨y', m', hr'⟩ | ⟨y', z', s', hr', hv'⟩ | ⟨y', z', hr'⟩⟩ <;>
      first
        | omega
        | (left; rw [hr, hr']; done)
        | (left; rw [hr, hr', u64_ext (hv.trans hv'.symm)]; done)
        | exact .inr ⟨⟨_, hr⟩, ⟨_, hr'⟩⟩

/-! ## Each result exactly on its cause -/

/-- The walk returns `Corruption` exactly when the first blob after the full prefix is
overfull. -/
theorem walk_corruption_iff (hn : 0 ≤ n) {r : core.result.Result (U64 × Bool) JErr}
    (h : WalkRange len pb n o nw r) :
    (∃ m, r = .Err (.Corruption m)) ↔
      ∃ j : Nat, FullPrefix len pb n o j ∧ pb + itemsIn len o j ≤ U64MAX ∧ o + j ≤ nw ∧
        (o + j) * n ≤ U64MAX ∧ capInt pb (o + j) n < len (o + j) := by
  constructor
  · rintro ⟨m, rfl⟩
    obtain ⟨j, hpre, hsum, ⟨_, _, s, hr, _⟩ | ⟨a, st⟩⟩ := h
    · cases hr
    · rcases st with ⟨_, hr⟩ | ⟨x, ⟨y, _⟩ | ⟨_, _, s, hr, _⟩ | ⟨_, _, hr⟩⟩
      · cases hr
      · exact ⟨j, hpre, hsum, a, x, y⟩
      · cases hr
      · cases hr
  · rintro ⟨j, hpre, hsum, a, x, y⟩
    have h' : WalkRange len pb n o nw (.Err (.Corruption "")) :=
      ⟨j, hpre, hsum, .inr ⟨a, .inr ⟨x, .inl ⟨y, _, rfl⟩⟩⟩⟩
    rcases walk_unique hn h h' with e | ⟨e, _⟩
    · exact ⟨_, e⟩
    · exact e

/-- The walk returns `OffsetOverflow` exactly when the first blob after the full prefix has a
first position that does not fit in `u64`, or is not overfull and takes the size past `u64`. -/
theorem walk_overflow_iff (hn : 0 ≤ n) {r : core.result.Result (U64 × Bool) JErr}
    (h : WalkRange len pb n o nw r) :
    r = .Err .OffsetOverflow ↔
      ∃ j : Nat, FullPrefix len pb n o j ∧ pb + itemsIn len o j ≤ U64MAX ∧ o + j ≤ nw ∧
        (U64MAX < (o + j) * n ∨
          ((o + j) * n ≤ U64MAX ∧ len (o + j) ≤ capInt pb (o + j) n ∧
            U64MAX < pb + itemsIn len o j + len (o + j))) := by
  constructor
  · rintro rfl
    obtain ⟨j, hpre, hsum, ⟨_, _, s, hr, _⟩ | ⟨a, st⟩⟩ := h
    · cases hr
    · rcases st with ⟨x, _⟩ | ⟨x, ⟨_, _, hr⟩ | ⟨_, _, s, hr, _⟩ | ⟨y, z, _⟩⟩
      · exact ⟨j, hpre, hsum, a, .inl x⟩
      · cases hr
      · cases hr
      · exact ⟨j, hpre, hsum, a, .inr ⟨x, y, z⟩⟩
  · rintro ⟨j, hpre, hsum, a, c⟩
    have h' : WalkRange len pb n o nw (.Err .OffsetOverflow) := by
      refine ⟨j, hpre, hsum, .inr ⟨a, ?_⟩⟩
      rcases c with x | ⟨x, y, z⟩
      · exact .inl ⟨x, rfl⟩
      · exact .inr ⟨x, .inr (.inr ⟨y, z, rfl⟩)⟩
    rcases walk_unique hn h h' with e | ⟨_, _, e⟩
    · exact e
    · cases e

/-- The walk returns `Ok` exactly when the full prefix covers every blob, or the first blob
after it is short and the size fits in `u64`. -/
theorem walk_ok_iff (hn : 0 ≤ n) (hpb : 0 ≤ pb) (hlen : ∀ i, 0 ≤ len i)
    {r : core.result.Result (U64 × Bool) JErr} (h : WalkRange len pb n o nw r) :
    (∃ size gap, r = .Ok (size, gap)) ↔
      ∃ j : Nat, FullPrefix len pb n o j ∧ pb + itemsIn len o j ≤ U64MAX ∧
        ((nw < o + j ∧ (j : Int) = max (nw + 1 - o) 0) ∨
          (o + j ≤ nw ∧ (o + j) * n ≤ U64MAX ∧ len (o + j) < capInt pb (o + j) n ∧
            pb + itemsIn len o j + len (o + j) ≤ U64MAX)) := by
  constructor
  · rintro ⟨size, gap, rfl⟩
    obtain ⟨j, hpre, hsum, ⟨a, b, _⟩ | ⟨a, st⟩⟩ := h
    · exact ⟨j, hpre, hsum, .inl ⟨a, b⟩⟩
    · rcases st with ⟨_, hr⟩ | ⟨x, ⟨_, _, hr⟩ | ⟨y, z, _⟩ | ⟨_, _, hr⟩⟩
      · cases hr
      · cases hr
      · exact ⟨j, hpre, hsum, .inr ⟨a, x, y, z⟩⟩
      · cases hr
  · rintro ⟨j, hpre, hsum, c⟩
    have h0 := itemsIn_nonneg hlen o j
    have hk := hlen (o + j)
    have h' : ∃ size gap, WalkRange len pb n o nw (.Ok (size, gap)) := by
      rcases c with ⟨a, b⟩ | ⟨a, x, y, z⟩
      · exact ⟨RInt.ofInt (pb + itemsIn len o j), false, j, hpre, hsum,
          .inl ⟨a, b, _, rfl, toInt_ofInt_u64 (by omega) hsum⟩⟩
      · exact ⟨RInt.ofInt (pb + itemsIn len o j + len (o + j)), _, j, hpre, hsum,
          .inr ⟨a, .inr ⟨x, .inr (.inl ⟨y, z, _, rfl, toInt_ofInt_u64 (by omega) z⟩)⟩⟩⟩
    obtain ⟨size, gap, h'⟩ := h'
    rcases walk_unique hn h h' with e | ⟨_, _, e⟩
    · exact ⟨_, _, e⟩
    · cases e

end Commonware.Proofs.FixedRecovery
