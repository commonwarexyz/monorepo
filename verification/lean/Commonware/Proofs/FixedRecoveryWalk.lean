import Commonware.Proofs.FixedRecoveryFill
import Commonware.Proofs.FixedRecoveryBoundary

/-!
# `Inner::recover_by_walking_lengths`

Recovery walks the blobs from the oldest to the newest and adds up the items they hold.

```text
 blob        o      o+1    ...   o+j-1    o+j      ...   nw
 fill        Full   Full   ...   Full     Short          (not read)
 size   pb + len(o) + len(o+1) + ... + len(o+j-1) + len(o+j)

 every blob Full          Ok (size, false)
 first non Full is Short  Ok (size, gap)       gap = (o+j is not the newest blob)
 first non Full Overfull  Corruption
 o+j times n or the sum does not fit u64   OffsetOverflow
```

The oldest and newest blob are the first and last key of the map (`oldestOf`, `newestOf`).
On a well formed map, one whose entries are in ascending key order, they are the smallest and
the largest key (`walk_range_covers`). `BTreeMap::new`, `insert` and `remove` keep a map well
formed (`CollectionsLaws.insert_spec`, `remove_spec`).

The walk is proved once over what it needs from the iterators (`IterModel`, `KeysModel`) and
then for the Std models, which meet both (`iter_model`, `CollectionsLaws.keys_model`).
-/

namespace Commonware.Proofs.FixedRecovery

open Commonware
open commonware_storage.journal.contiguous
open commonware_storage.journal.contiguous.fixed

/-! ## Iterator assumptions -/

/-- One step of `RangeInclusive<u64>` as an iterator, as `core` defines it: the item `start`,
and `start` one further, where only the step from `u64::MAX` wraps to 0 and sets
`exhausted`. -/
def rangeNext (r : core.ops.range.RangeInclusive U64) :
    Option U64 × core.ops.range.RangeInclusive U64 :=
  if r.exhausted = true ∨ RInt.toInt r.end < RInt.toInt r.start then (none, r)
  else if RInt.toInt r.start < U64MAX then
    (some r.start, { r with start := RInt.ofInt (RInt.toInt r.start + 1) })
  else (some r.start, { r with start := RInt.ofInt 0, exhausted := true })

/-- The assumptions on `Option<&u64>::copied` and on `RangeInclusive<u64>`. -/
structure IterModel (copied : Option U64 → M (Option U64))
    (rnew : U64 → U64 → M (core.ops.range.RangeInclusive U64))
    (rinto : core.ops.range.RangeInclusive U64 → M (core.ops.range.RangeInclusive U64))
    (rnext : core.ops.range.RangeInclusive U64 →
      M (Option U64 × core.ops.range.RangeInclusive U64)) : Prop where
  copied_eq : ∀ o, copied o = pure o
  new_eq : ∀ a b, rnew a b = pure ⟨a, b, false⟩
  into_eq : ∀ r, rinto r = pure r
  next_eq : ∀ r, rnext r = pure (rangeNext r)

/-- `IterModel` can be met. -/
example : IterModel pure (fun a b => pure ⟨a, b, false⟩) pure (fun r => pure (rangeNext r)) :=
  ⟨fun _ => rfl, fun _ _ => rfl, fun _ => rfl, fun _ => rfl⟩

/-- The assumption on the keys of the map: `keys().next()` returns `oldest`,
`keys().next_back()` returns `newest`, and neither has an effect. -/
def KeysModel {KS : Type} (keys : M KS) (next next_back : KS → M (Option U64 × KS))
    (oldest newest : Option U64) : Prop :=
  ∃ ks, keys = pure ks ∧ (∃ r, next ks = pure (oldest, r)) ∧
    ∃ r, next_back ks = pure (newest, r)

/-- `KeysModel` can be met: a sorted list of keys with its head and its last element. -/
example (l : List U64) :
    KeysModel (pure l) (fun l => pure (l.head?, l.tail)) (fun l => pure (l.getLast?, l.dropLast))
      l.head? l.getLast? :=
  ⟨l, rfl, ⟨_, rfl⟩, ⟨_, rfl⟩⟩

/-- The two ways a step of the range ends: no item, or the item `start` and a later range. -/
theorem rangeNext_cases (r : core.ops.range.RangeInclusive U64) :
    (rangeNext r = (none, r) ∧ (r.exhausted = true ∨ RInt.toInt r.end < RInt.toInt r.start)) ∨
      ∃ r', rangeNext r = (some r.start, r') ∧ r.exhausted = false ∧
        RInt.toInt r.start ≤ RInt.toInt r.end ∧ r'.end = r.end ∧
        ((RInt.toInt r.start < U64MAX ∧ r'.exhausted = false ∧
            RInt.toInt r'.start = RInt.toInt r.start + 1) ∨
          (RInt.toInt r.start = U64MAX ∧ r'.exhausted = true)) := by
  unfold rangeNext
  by_cases h1 : r.exhausted = true ∨ RInt.toInt r.end < RInt.toInt r.start
  · exact .inl ⟨by simp only [h1, ite_true], h1⟩
  · have hex : r.exhausted = false := by
      cases h : r.exhausted
      · rfl
      · exact absurd (.inl h) h1
    have hle : RInt.toInt r.start ≤ RInt.toInt r.end := by
      have : ¬ RInt.toInt r.end < RInt.toInt r.start := fun h => h1 (.inr h)
      omega
    by_cases h2 : RInt.toInt r.start < U64MAX
    · refine .inr ⟨{ r with start := RInt.ofInt (RInt.toInt r.start + 1) },
        by simp only [h1, h2, ite_true, ite_false], hex, hle, rfl, .inl ⟨h2, hex, ?_⟩⟩
      have := toInt_nonneg r.start
      exact toInt_ofInt_u64 (by omega) (by omega)
    · have hmax := toInt_le_max r.start
      exact .inr ⟨{ r with start := RInt.ofInt 0, exhausted := true },
        by simp only [h1, h2, ite_false], hex, hle, rfl, .inr ⟨by omega, rfl⟩⟩

/-! ## Specification -/

/-- The items in the `j` blobs from blob `o` on. -/
def itemsIn (len : Int → Int) (o : Int) : Nat → Int
  | 0 => 0
  | j + 1 => itemsIn len o j + len (o + j)

/-- Each of the `j` blobs from `o` on has a first position that fits in `u64` and holds
exactly its capacity. -/
def FullPrefix (len : Int → Int) (pb n o : Int) (j : Nat) : Prop :=
  ∀ i : Nat, i < j → (o + i) * n ≤ U64MAX ∧ len (o + i) = capInt pb (o + i) n

/-- The result of the walk when blob `o + j` is the first blob that is not counted as full.
`acc` is the size before that blob. -/
def StopAt (len : Int → Int) (pb n nw k acc : Int)
    (r : core.result.Result (U64 × Bool) JErr) : Prop :=
  (U64MAX < k * n ∧ r = .Err .OffsetOverflow) ∨
    (k * n ≤ U64MAX ∧
      ((capInt pb k n < len k ∧ ∃ msg, r = .Err (.Corruption msg)) ∨
        (len k < capInt pb k n ∧ acc + len k ≤ U64MAX ∧
          ∃ size, r = .Ok (size, decide (k ≠ nw)) ∧ RInt.toInt size = acc + len k) ∨
        (len k ≤ capInt pb k n ∧ U64MAX < acc + len k ∧ r = .Err .OffsetOverflow)))

/-- The result of the walk over the blobs `o ..= nw`. -/
def WalkRange (len : Int → Int) (pb n o nw : Int)
    (r : core.result.Result (U64 × Bool) JErr) : Prop :=
  ∃ j : Nat, FullPrefix len pb n o j ∧ pb + itemsIn len o j ≤ U64MAX ∧
    ((nw < o + j ∧ (j : Int) = max (nw + 1 - o) 0 ∧
        ∃ size, r = .Ok (size, false) ∧ RInt.toInt size = pb + itemsIn len o j) ∨
      (o + j ≤ nw ∧ StopAt len pb n nw (o + j) (pb + itemsIn len o j) r))

/-- The result of the walk for the oldest and newest keys of the map. Without blobs the size
is the pruning boundary. -/
def WalkSpec (len : Int → Int) (pb n : U64) (oldest newest : Option U64)
    (r : core.result.Result (U64 × Bool) JErr) : Prop :=
  match oldest, newest with
  | some o, some nw =>
    WalkRange len (RInt.toInt pb) (RInt.toInt n) (RInt.toInt o) (RInt.toInt nw) r
  | _, _ => r = .Ok (pb, false)

/-! ## The extracted function -/

section walk

variable {E A : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [commonware_codec.codec.FixedSize A]

/-- The items blob `i` holds on disk, with the blob index and the count as integers. -/
def lenOf (A : Type) [commonware_codec.codec.FixedSize A] (pending : Pending E)
    (sz : Wr E → U64) (i : Int) : Int :=
  RInt.toInt (itemsOnDisk A pending sz (RInt.ofInt i))

/--
What the proof of the walk uses: a nonzero item size, as Rust checks at compile time, the
size call of the paged writer, and the behaviour of the iterators.
-/
structure WalkHyps (A : Type) [commonware_codec.codec.FixedSize A] (pending : Pending E)
    (sz : Wr E → U64) (oldest newest : Option U64) : Prop where
  item : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0
  size : SizeModel (commonware_runtime.utils.buffer.paged.writer.Writer.size
    (B := commonware_runtime.Storage.Blob E)
    (Phase := commonware_runtime.utils.buffer.paged.writer.Recovering)) sz
  iter : IterModel (core.option.Option_RefT.copied (T := U64))
    (core.ops.range.RangeInclusive.new (Idx := U64))
    (core.iter.traits.collect.IntoIterator.into_iter (Self := core.ops.range.RangeInclusive U64))
    (core.iter.traits.iterator.Iterator.next (Self := core.ops.range.RangeInclusive U64))
  keys : KeysModel
    (alloc.collections.btree.map.BTreeMap.keys (K := U64) (V := Wr E) (A := alloc.alloc.Global)
      pending)
    (core.iter.traits.iterator.Iterator.next (Self := alloc.collections.btree.map.Keys U64 (Wr E)))
    (core.iter.traits.double_ended.DoubleEndedIterator.next_back
      (Self := alloc.collections.btree.map.Keys U64 (Wr E)))
    oldest newest

/--
`WalkHyps` with the size law for the writers stored in the map only (`SizedIn`). The
extracted `Writer::size` checks an addition, so the law for every writer value is false.
-/
structure WalkHypsOn (A : Type) [commonware_codec.codec.FixedSize A] (pending : Pending E)
    (sz : Wr E → U64) (oldest newest : Option U64) : Prop where
  item : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0
  size : SizedIn pending sz
  iter : IterModel (core.option.Option_RefT.copied (T := U64))
    (core.ops.range.RangeInclusive.new (Idx := U64))
    (core.iter.traits.collect.IntoIterator.into_iter (Self := core.ops.range.RangeInclusive U64))
    (core.iter.traits.iterator.Iterator.next (Self := core.ops.range.RangeInclusive U64))
  keys : KeysModel
    (alloc.collections.btree.map.BTreeMap.keys (K := U64) (V := Wr E) (A := alloc.alloc.Global)
      pending)
    (core.iter.traits.iterator.Iterator.next (Self := alloc.collections.btree.map.Keys U64 (Wr E)))
    (core.iter.traits.double_ended.DoubleEndedIterator.next_back
      (Self := alloc.collections.btree.map.Keys U64 (Wr E)))
    oldest newest

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- The hypotheses with the size law for every writer give those for the stored writers. -/
theorem WalkHyps.on {pending : Pending E} {sz : Wr E → U64} {oldest newest : Option U64}
    (h : WalkHyps A pending sz oldest newest) : WalkHypsOn A pending sz oldest newest :=
  ⟨h.item, SizedIn.of_model h.size pending, h.iter, h.keys⟩

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- The walk over any iterators that meet `WalkHypsOn`. -/
theorem recover_by_walking_lengths_of_models_on {pending : Pending E} {sz : Wr E → U64}
    {oldest newest : Option U64} (h : WalkHypsOn A pending sz oldest newest) (n pb : U64)
    (w : World) :
    wp (Inner.recover_by_walking_lengths (E := E) (A := A) pending n pb)
      { ok := fun r w' => w' = w ∧ WalkSpec (lenOf A pending sz) pb n oldest newest r } w := by
  obtain ⟨hA, hsz, him, ks, hk, ⟨k1, hfirst⟩, ⟨k2, hlast⟩⟩ := h
  unfold Inner.recover_by_walking_lengths WalkSpec
  simp only [hk, hfirst, hlast, pure_bind, him.copied_eq]
  cases oldest with
  | none => simp only [wp_pure, and_self]
  | some o =>
    cases newest with
    | none => simp only [wp_pure, and_self]
    | some nw =>
      simp only [him.new_eq, him.into_eq, pure_bind]
      refine wp_rustLoop_variant
        (fun s w' => w' = w ∧ s.1 = pending ∧ s.2.1 = n ∧ s.2.2.1 = pb ∧ s.2.2.2.1 = nw ∧
          s.2.2.2.2.2.end = nw ∧
          ∃ j : Nat, (j : Int) ≤ max (RInt.toInt nw + 1 - RInt.toInt o) 0 ∧
            FullPrefix (lenOf A pending sz) (RInt.toInt pb) (RInt.toInt n) (RInt.toInt o) j ∧
            RInt.toInt s.2.2.2.2.1 =
              RInt.toInt pb + itemsIn (lenOf A pending sz) (RInt.toInt o) j ∧
            ((s.2.2.2.2.2.exhausted = false ∧ RInt.toInt s.2.2.2.2.2.start = RInt.toInt o + j) ∨
              (s.2.2.2.2.2.exhausted = true ∧ RInt.toInt o + j = RInt.toInt nw + 1)))
        (fun s _ => if s.2.2.2.2.2.exhausted = true then 0
          else (RInt.toInt nw + 2 - RInt.toInt s.2.2.2.2.2.start).toNat) ?_ ?_
      · rintro ⟨p', n', pb', nw', size, it⟩ w' ⟨rfl, rfl, rfl, rfl, rfl, hend, j, hjN, hpre, hsize, hit⟩
        simp only at hend hsize hit hjN hpre
        have hmax := toInt_le_max size
        simp only [him.next_eq, pure_bind]
        rcases rangeNext_cases it with ⟨hrn, hstop⟩ | ⟨it', hrn, hex, hle, hend', hadv⟩
        · simp only [hrn, wp_pure, Post.loop_ok_inr]
          refine ⟨by trivial, j, hpre, by omega, .inl ⟨?_, ?_, size, rfl, hsize⟩⟩
          · rw [hend] at hstop; rcases hit with ⟨h1, h2⟩ | ⟨h1, h2⟩
            · rcases hstop with h3 | h3
              · rw [h1] at h3; cases h3
              · omega
            · omega
          · rw [hend] at hstop; rcases hit with ⟨h1, h2⟩ | ⟨h1, h2⟩
            · rcases hstop with h3 | h3
              · rw [h1] at h3; cases h3
              · omega
            · omega
        · have hstart : RInt.toInt it.start = RInt.toInt o + j := by
            rcases hit with ⟨_, h⟩ | ⟨h, _⟩
            · exact h
            · rw [hex] at h; cases h
          have hlen : RInt.toInt (itemsOnDisk A p' sz it.start) =
              lenOf A p' sz (RInt.toInt o + j) := by
            unfold lenOf; rw [← hstart, RInt.ofInt_toInt]
          have hleN : RInt.toInt o + j ≤ RInt.toInt nw' := by rw [← hend, ← hstart]; exact hle
          simp only [hrn, classify_fill_eq_on hA _ hsz, pure_bind]
          rcases classify_cases (itemsOnDisk A p' sz it.start) pb' it.start n' with
            ⟨hov, hcl⟩ | ⟨hfit, cap, hcap, ⟨hlt, hcl⟩ | ⟨heq, hcl⟩ | ⟨hgt, hcl⟩⟩
          · rw [hstart] at hov
            simp only [hcl, branch_err, from_residual_err, pure_bind, wp_pure, Post.loop_ok_inr]
            exact ⟨by trivial, j, hpre, by omega, .inr ⟨by omega, .inl ⟨hov, rfl⟩⟩⟩
          all_goals
            rw [hstart] at hfit hcap
            have hL := toInt_nonneg (itemsOnDisk A p' sz it.start)
            have hS := toInt_nonneg size
          · rw [hlen, hcap] at hlt
            simp only [hcl, branch_ok, pure_bind, checked_add_eq, core.option.Option.ok_or_eq]
            by_cases hfits : RInt.toInt size + RInt.toInt (itemsOnDisk A p' sz it.start) ≤ U64MAX
            · have hv : RInt.toInt (RInt.ofInt (RInt.toInt size +
                  RInt.toInt (itemsOnDisk A p' sz it.start)) : U64) = _ :=
                (toInt_ofInt_u64 (by omega) hfits).trans (by rw [hlen, hsize])
              by_cases hnew : (it.start == nw') = true
              all_goals
                simp only [hnew, hfits, ite_true, ite_false, Bool.false_eq_true, branch_ok,
                  pure_bind, wp_pure, Post.loop_ok_inr]
                refine ⟨by trivial, j, hpre, by omega, .inr ⟨by omega, .inr ⟨hfit, .inr (.inl
                  ⟨hlt, by omega, RInt.ofInt (RInt.toInt size +
                    RInt.toInt (itemsOnDisk A p' sz it.start)), ?_, hv⟩)⟩⟩⟩
                simp only [core.result.Result.Ok.injEq, Prod.mk.injEq, true_and]
                rw [beq_iff_toInt] at hnew
              · exact (decide_eq_false (by omega)).symm
              · exact (decide_eq_true (by omega)).symm
            · by_cases hnew : (it.start == nw') = true
              all_goals
                simp only [hnew, hfits, ite_true, ite_false, Bool.false_eq_true, branch_err,
                  from_residual_err, pure_bind, wp_pure, Post.loop_ok_inr]
                exact ⟨by trivial, j, hpre, by omega, .inr ⟨by omega, .inr ⟨hfit, .inr (.inr
                  ⟨by omega, by omega, rfl⟩)⟩⟩⟩
          · rw [hlen, hcap] at heq
            simp only [hcl, branch_ok, pure_bind, checked_add_eq, core.option.Option.ok_or_eq]
            by_cases hfits : RInt.toInt size + RInt.toInt (itemsOnDisk A p' sz it.start) ≤ U64MAX
            · have hv : RInt.toInt (RInt.ofInt (RInt.toInt size +
                  RInt.toInt (itemsOnDisk A p' sz it.start)) : U64) = _ :=
                (toInt_ofInt_u64 (by omega) hfits).trans (by rw [hlen, hsize])
              simp only [hfits, ite_true, branch_ok, pure_bind, wp_pure, Post.loop_ok_inl]
              refine ⟨⟨by trivial, by trivial, by trivial, by trivial, by trivial,
                by rw [hend', hend], j + 1, by omega, ?_,
                by rw [hv]; simp only [itemsIn]; omega, ?_⟩, ?_⟩
              · intro i hi
                by_cases hij : i < j
                · exact hpre i hij
                · have : i = j := by omega
                  subst this
                  exact ⟨hfit, heq⟩
              · rcases hadv with ⟨_, h2, h3⟩ | ⟨h1, h2⟩
                · exact .inl ⟨h2, by rw [h3, hstart]; omega⟩
                · have := toInt_le_max nw'
                  exact .inr ⟨h2, by omega⟩
              · rcases hadv with ⟨_, h2, h3⟩ | ⟨_, h2⟩
                · simp only [h2, hex, Bool.false_eq_true, ite_false]
                  omega
                · simp only [h2, hex, Bool.false_eq_true, ite_true, ite_false]
                  omega
            · simp only [hfits, ite_false, branch_err, from_residual_err, pure_bind, wp_pure,
                Post.loop_ok_inr]
              exact ⟨by trivial, j, hpre, by omega, .inr ⟨by omega, .inr ⟨hfit, .inr (.inr
                ⟨by omega, by omega, rfl⟩)⟩⟩⟩
          · rw [hlen, hcap] at hgt
            simp (disch := decide) only [hcl, branch_ok, pure_bind, fmt_simps.1, fmt_simps.2.1,
              fmt_simps.2.2.1,
              fmt_simps.2.2.2, wp_pure, Post.loop_ok_inr]
            exact ⟨by trivial, j, hpre, by omega, .inr ⟨by omega, .inr ⟨hfit, .inl ⟨hgt, _, rfl⟩⟩⟩⟩
      · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, 0, by omega, fun i hi => absurd hi (Nat.not_lt_zero i),
          by simp [itemsIn], .inl ⟨rfl, by simp⟩⟩

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- The walk over any iterators that meet `WalkHyps`. -/
theorem recover_by_walking_lengths_of_models {pending : Pending E} {sz : Wr E → U64}
    {oldest newest : Option U64} (h : WalkHyps A pending sz oldest newest) (n pb : U64)
    (w : World) :
    wp (Inner.recover_by_walking_lengths (E := E) (A := A) pending n pb)
      { ok := fun r w' => w' = w ∧ WalkSpec (lenOf A pending sz) pb n oldest newest r } w :=
  recover_by_walking_lengths_of_models_on h.on n pb w

/-! ## The walk over the Std models -/

/-- The Std step of a `u64` range is `rangeNext`. -/
theorem rangeStep_eq (r : core.ops.range.RangeInclusive U64) :
    Commonware.Std.IterLaws.rangeStep r = rangeNext r := by
  have one : RInt.toInt (1 : U64) = 1 := by decide
  unfold Commonware.Std.IterLaws.rangeStep rangeNext
  simp only [lt_iff_toInt]
  by_cases h1 : r.exhausted = true ∨ RInt.toInt r.end < RInt.toInt r.start
  · simp only [h1, ite_true]
  · have hex : r.exhausted = false := by
      cases h : r.exhausted
      · rfl
      · exact absurd (.inl h) h1
    obtain ⟨s, e, x⟩ := r
    simp only at hex h1 ⊢
    subst hex
    have hn : RInt.toInt s = (s.toNat : Int) := rfl
    by_cases h2 : RInt.toInt s < U64MAX
    · have h := add_fits (a := s) (b := 1) (by omega)
      rw [one] at h
      have hd : decide (2 ^ 64 ≤ s.toNat + 1) = false := decide_eq_false (by omega)
      simp only [h1, h2, ite_true, ite_false, h, hd]
    · have hs : s.toNat = 2 ^ 64 - 1 := by have := s.toNat_lt; omega
      have hd : decide (2 ^ 64 ≤ s.toNat + 1) = true := decide_eq_true (by omega)
      have hw : s + 1 = RInt.ofInt 0 := by
        apply u64_ext
        rw [toInt_ofInt_u64 (by omega) (by omega)]
        show ((s + 1).toNat : Int) = 0
        rw [UInt64.toNat_add, hs]
        rfl
      simp only [h1, h2, ite_false, hw, hd]

/-- The Std models of `Option::copied` and `RangeInclusive<u64>` meet `IterModel`. -/
theorem iter_model :
    IterModel (core.option.Option_RefT.copied (T := U64))
      (core.ops.range.RangeInclusive.new (Idx := U64))
      (core.iter.traits.collect.IntoIterator.into_iter
        (Self := core.ops.range.RangeInclusive U64))
      (core.iter.traits.iterator.Iterator.next (Self := core.ops.range.RangeInclusive U64)) :=
  ⟨Commonware.Std.CollectionsLaws.option_copied_eq, Commonware.Std.IterLaws.range_new,
    Commonware.Std.IterLaws.range_into_iter,
    fun r => by rw [Commonware.Std.IterLaws.range_next, rangeStep_eq]⟩

/-- The oldest blob of the map: its first key. -/
abbrev oldestOf (pending : Pending E) : Option U64 := Commonware.Std.BTreeMapModel.first pending

/-- The newest blob of the map: its last key. -/
abbrev newestOf (pending : Pending E) : Option U64 := Commonware.Std.BTreeMapModel.last pending

/-- `SizeModel` for the paged writer of a journal blob. -/
abbrev WriterSize (sz : Wr E → U64) : Prop :=
  SizeModel (commonware_runtime.utils.buffer.paged.writer.Writer.size
    (B := commonware_runtime.Storage.Blob E)
    (Phase := commonware_runtime.utils.buffer.paged.writer.Recovering)) sz

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
theorem walkHyps (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) {sz : Wr E → U64}
    (hsz : WriterSize sz) (pending : Pending E) :
    WalkHyps A pending sz (oldestOf pending) (newestOf pending) :=
  ⟨hA, hsz, iter_model, Commonware.Std.CollectionsLaws.keys_model pending⟩

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
theorem walkHypsOn (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) {sz : Wr E → U64}
    (pending : Pending E) (hsz : SizedIn pending sz) :
    WalkHypsOn A pending sz (oldestOf pending) (newestOf pending) :=
  ⟨hA, hsz, iter_model, Commonware.Std.CollectionsLaws.keys_model pending⟩

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- `recover_by_walking_lengths_spec` for a map whose stored writers meet the size law
(`SizedIn`). The size law is a premise: no theorem gives it of the generated `Writer::size`
yet. -/
theorem recover_by_walking_lengths_spec_on
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) {sz : Wr E → U64}
    (pending : Pending E) (hsz : SizedIn pending sz) (n pb : U64) (w : World) :
    wp (Inner.recover_by_walking_lengths (E := E) (A := A) pending n pb)
      { ok := fun r w' => w' = w ∧
          WalkSpec (lenOf A pending sz) pb n (oldestOf pending) (newestOf pending) r } w :=
  recover_by_walking_lengths_of_models_on (walkHypsOn hA pending hsz) n pb w

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- `recover_by_walking_lengths` returns, changes nothing and does not panic, for every map
and all `u64` inputs. Its result is the one `WalkSpec` describes for the first and last key of
the map: the pruning boundary plus the items of the longest run of full blobs from the oldest
blob on, plus the items of the next blob when that blob is short. -/
theorem recover_by_walking_lengths_spec
    (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) {sz : Wr E → U64}
    (hsz : WriterSize sz) (pending : Pending E) (n pb : U64) (w : World) :
    wp (Inner.recover_by_walking_lengths (E := E) (A := A) pending n pb)
      { ok := fun r w' => w' = w ∧
          WalkSpec (lenOf A pending sz) pb n (oldestOf pending) (newestOf pending) r } w :=
  recover_by_walking_lengths_of_models (walkHyps hA hsz pending) n pb w

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- On a well formed map every blob that has an entry lies in the walked range
`oldest ..= newest`. So the walk reads every blob of the map. -/
theorem walk_range_covers {pending : Pending E} (hwf : Commonware.Std.BTreeMapModel.WF pending)
    {o nw : U64} (ho : oldestOf pending = some o) (hnw : newestOf pending = some nw) {b : U64}
    (hb : (Commonware.Std.BTreeMapModel.lookup pending b).isSome) :
    RInt.toInt o ≤ RInt.toInt b ∧ RInt.toInt b ≤ RInt.toInt nw := by
  have hk := (Commonware.Std.BTreeMapModel.lookup_isSome_iff pending b).mp hb
  exact ⟨(le_iff_toInt o b).mp (Commonware.Std.BTreeMapModel.first_le hwf ho hk),
    (le_iff_toInt b nw).mp (Commonware.Std.BTreeMapModel.le_last hwf hnw hk)⟩

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- The map has an oldest blob exactly when it has a newest blob. Otherwise it is empty and
the walk returns the pruning boundary. -/
theorem oldest_isSome_iff_newest (pending : Pending E) :
    (oldestOf pending).isSome ↔ (newestOf pending).isSome :=
  Commonware.Std.BTreeMapModel.first_isSome_iff_last pending

end walk

end Commonware.Proofs.FixedRecovery
