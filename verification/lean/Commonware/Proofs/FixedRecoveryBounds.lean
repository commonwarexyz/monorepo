import Commonware.Proofs.FixedRecoveryWalk

/-!
# `Inner::recover_bounds`

`recover_bounds` turns the walked size into the recovered bounds of the journal.

```text
 walk result      watermark hint     result
 Err e            any                Err e
 Ok (size, _)     some wm, wm > size Corruption
 Ok (size, _)     some wm, wm <= size Ok { size, recovery_watermark: wm }
 Ok (size, true)  none               Corruption          legacy journal with a gap
 Ok (size, false) none               Ok { size, recovery_watermark: max(pb, (size / n) * n) }
```

## Not covered

- The byte size of a blob is whatever the paged writer reports (`SizeModel`). Nothing here
  says that the bytes are valid pages or that they are durable.
- The map is any value of the map type. That the oldest and newest key are its smallest and
  largest key holds for a well formed map (`walk_range_covers`).
- The text of a `Corruption` error is not specified.
- An item type of size zero and a zero `items_per_blob` are excluded by hypothesis. Rust
  rejects the first at compile time and the second by the `NonZeroU64` type.
- The callers (`Recovery::open`, the repair of the tail, the checkpoint) are not covered.
-/

namespace Commonware.Proofs.FixedRecovery

open Commonware
open commonware_storage.journal.contiguous
open commonware_storage.journal.contiguous.fixed

section bounds

variable {E A : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [commonware_codec.codec.FixedSize A]

/-- What the proof uses of `String::from(&str)`: it returns some string and does nothing
else. -/
def StrModel (into : String → M alloc.string.String) : Prop := ∀ s, ∃ t, into s = pure t

/-- `StrModel` can be met. -/
example : StrModel pure := fun s => ⟨s, rfl⟩

/-- The Std model of `String::from(&str)` meets `StrModel`. -/
theorem str_model :
    StrModel (core.convert.Into.into (Self := String) (T := alloc.string.String)) :=
  fun s => ⟨s, rfl⟩

/-- What `recover_bounds` returns, given the result `rw` of the walk. -/
def BoundsOf (pb n : U64) (hint : Option U64)
    (rw : core.result.Result (U64 × Bool) JErr)
    (r : core.result.Result RecoveredBounds JErr) : Prop :=
  match rw with
  | .Err e => r = .Err e
  | .Ok (size, gap) =>
    match hint with
    | some wm =>
      if RInt.toInt size < RInt.toInt wm then ∃ msg, r = .Err (.Corruption msg)
      else r = .Ok ⟨size, wm⟩
    | none =>
      if gap = true then ∃ msg, r = .Err (.Corruption msg)
      else ∃ wm, r = .Ok ⟨size, wm⟩ ∧
        RInt.toInt wm = max (RInt.toInt pb) (RInt.toInt size / RInt.toInt n * RInt.toInt n)

/-- What `recover_bounds` returns: `BoundsOf` some result of the walk. -/
def BoundsSpec (len : Int → Int) (pb n : U64) (oldest newest hint : Option U64)
    (r : core.result.Result RecoveredBounds JErr) : Prop :=
  ∃ rw, WalkSpec len pb n oldest newest rw ∧ BoundsOf pb n hint rw r

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- `recover_bounds` returns, changes nothing and does not panic, for every map whose stored
writers meet the size law (`SizedIn`), every watermark hint and all `u64` inputs with a nonzero
`items_per_blob`. Its result is the one `BoundsSpec` describes. -/
theorem recover_bounds_spec_on (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    {sz : Wr E → U64} (pending : Pending E) (hsz : SizedIn pending sz) (n pb : U64)
    (hn : RInt.toInt n ≠ 0) (hint : Option U64) (w : World) :
    wp (Inner.recover_bounds (E := E) (A := A) pending n pb hint)
      { ok := fun r w' =>
          w' = w ∧ BoundsSpec (lenOf A pending sz) pb n (oldestOf pending) (newestOf pending)
            hint r } w := by
  unfold Inner.recover_bounds BoundsSpec
  rw [wp_bind]
  refine wp_mono (recover_by_walking_lengths_spec_on hA pending hsz n pb w) ?_ id (fun _ => id) id
  rintro rw w' ⟨rfl, hw⟩
  simp only [Post.bind_ok]
  cases rw with
  | Err e =>
    simp only [branch_err, from_residual_err, pure_bind, wp_pure]
    exact ⟨by trivial, _, hw, rfl⟩
  | Ok v =>
    obtain ⟨size, gap⟩ := v
    simp only [branch_ok, pure_bind]
    cases hint with
    | none =>
      cases gap with
      | true =>
        obtain ⟨t, ht⟩ := str_model "legacy journal has a short non-tail blob"
        simp only [ite_true, ht, pure_bind, wp_pure]
        exact ⟨by trivial, _, hw, _, rfl⟩
      | false =>
        obtain ⟨wm, h1, h2, _⟩ := firstIn_blobOf pb size n hn
        simp only [Bool.false_eq_true, ite_false, position_to_blob_eq size n hn,
          first_in_blob_eq, h1, branch_ok, pure_bind, wp_pure]
        refine ⟨by trivial, _, hw, wm, rfl, ?_⟩
        rw [h2, toInt_blobOf]
    | some wm =>
      by_cases hgt : RInt.toInt size < RInt.toInt wm
      · have hb : wm.gt size = true := by rw [RInt.gt_iff]; exact hgt
        simp (disch := decide) only [hb, ite_true, pure_bind, fmt_simps.1, fmt_simps.2.1,
          fmt_simps.2.2.1,
          fmt_simps.2.2.2, wp_pure]
        refine ⟨by trivial, _, hw, ?_⟩
        simp only [BoundsOf, hgt, ite_true]
        exact ⟨_, rfl⟩
      · have hb : ¬ wm.gt size = true := by rw [RInt.gt_iff]; exact hgt
        simp only [hb, ite_false, Bool.false_eq_true, wp_pure]
        refine ⟨by trivial, _, hw, ?_⟩
        simp only [BoundsOf, hgt, ite_false]

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- `recover_bounds_spec_on` under the size law for every writer. -/
theorem recover_bounds_spec (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    {sz : Wr E → U64} (hsz : WriterSize sz) (pending : Pending E) (n pb : U64)
    (hn : RInt.toInt n ≠ 0) (hint : Option U64) (w : World) :
    wp (Inner.recover_bounds (E := E) (A := A) pending n pb hint)
      { ok := fun r w' =>
          w' = w ∧ BoundsSpec (lenOf A pending sz) pb n (oldestOf pending) (newestOf pending)
            hint r } w :=
  recover_bounds_spec_on hA pending (SizedIn.of_model hsz pending) n pb hn hint w

end bounds

/-! ## What a successful walk returns -/

theorem itemsIn_nonneg {len : Int → Int} (hlen : ∀ i, 0 ≤ len i) (o : Int) (j : Nat) :
    0 ≤ itemsIn len o j := by
  induction j with
  | zero => simp [itemsIn]
  | succ j ih => have := hlen (o + j); simp only [itemsIn]; omega

/-- The shape of a successful walk over the blobs `o ..= nw`. The first `j` blobs are full.
Either they are all the blobs, or blob `o + j` is short and is the last blob that counts. The
flag is set exactly when that short blob is not the newest one. -/
theorem walk_ok {len : Int → Int} {pb n o nw : Int} {size : U64} {gap : Bool}
    (h : WalkRange len pb n o nw (.Ok (size, gap))) :
    ∃ j : Nat, FullPrefix len pb n o j ∧
      ((nw < o + j ∧ (j : Int) = max (nw + 1 - o) 0 ∧ gap = false ∧
          RInt.toInt size = pb + itemsIn len o j) ∨
        (o + j ≤ nw ∧ len (o + j) < capInt pb (o + j) n ∧
          RInt.toInt size = pb + itemsIn len o j + len (o + j) ∧
          gap = decide (o + j ≠ nw))) := by
  obtain ⟨j, hpre, _, ⟨h1, h2, s, hr, hs⟩ | ⟨h1, hstop⟩⟩ := h
  · cases hr
    exact ⟨j, hpre, .inl ⟨h1, h2, rfl, hs⟩⟩
  · rcases hstop with ⟨_, hr⟩ | ⟨_, ⟨_, _, hr⟩ | ⟨h2, _, s, hr, hs⟩ | ⟨_, _, hr⟩⟩
    · cases hr
    · cases hr
    · cases hr
      exact ⟨j, hpre, .inr ⟨h1, h2, hs, rfl⟩⟩
    · cases hr

/-- The items of a full prefix are not negative. -/
theorem itemsIn_nonneg_of_prefix {len : Int → Int} {pb n o : Int} (hn : 0 ≤ n) {j : Nat}
    (hpre : FullPrefix len pb n o j) : 0 ≤ itemsIn len o j := by
  induction j with
  | zero => simp [itemsIn]
  | succ j ih =>
    have a := ih (fun i hi => hpre i (by omega))
    have b := (capInt_range pb (o + j) n hn).1
    rw [← (hpre j (by omega)).2] at b
    simp only [itemsIn]; omega

/-- A full prefix that starts at the blob of the pruning boundary ends on a blob boundary:
after `j >= 1` full blobs the size is `(o + j) * n`, the first position of blob `o + j`. -/
theorem full_prefix_end {len : Int → Int} {pb n o : Int} (hn : 0 ≤ n) (h1 : o * n ≤ pb)
    (h2 : pb ≤ (o + 1) * n) (j : Nat) (hpre : FullPrefix len pb n o (j + 1)) :
    pb + itemsIn len o (j + 1) = (o + (j + 1 : Nat)) * n := by
  induction j with
  | zero =>
    have := (hpre 0 (by omega)).2
    simp only [itemsIn, Int.natCast_zero, Int.add_zero] at this ⊢
    rw [this, capInt_mid pb o n h1 h2]
    simp only [Int.zero_add, Nat.zero_add, Int.natCast_one]; omega
  | succ j ih =>
    have ih' := ih (fun i hi => hpre i (by omega))
    have hfull := (hpre (j + 1) (by omega)).2
    have hnn := itemsIn_nonneg_of_prefix hn (fun i hi => hpre i (by omega) : FullPrefix len pb n o (j + 1))
    rw [capInt_full pb _ n hn (by rw [← ih']; omega)] at hfull
    simp only [itemsIn] at ih' ⊢
    rw [hfull]
    have e : (o + ((j + 1 + 1 : Nat) : Int)) * n = (o + ((j + 1 : Nat) : Int)) * n + n := by
      rw [show ((j + 1 + 1 : Nat) : Int) = ((j + 1 : Nat) : Int) + 1 by omega, ← Int.add_assoc,
        Int.add_mul, Int.one_mul]
    rw [e]; omega

/-- A recovered size is at or above the pruning boundary. -/
theorem walk_size_ge_boundary {len : Int → Int} (hlen : ∀ i, 0 ≤ len i) {pb n : U64}
    {oldest newest : Option U64} {size : U64} {gap : Bool}
    (h : WalkSpec len pb n oldest newest (.Ok (size, gap))) :
    RInt.toInt pb ≤ RInt.toInt size := by
  unfold WalkSpec at h
  cases oldest with
  | none => simp only at h; cases h; exact Int.le_refl _
  | some o =>
    cases newest with
    | none => simp only at h; cases h; exact Int.le_refl _
    | some nw =>
      obtain ⟨j, _, h | h⟩ := walk_ok h
      · have := itemsIn_nonneg hlen (RInt.toInt o) j; omega
      · have := itemsIn_nonneg hlen (RInt.toInt o) j
        have := hlen (RInt.toInt o + j); omega

/-! ## What `recover_bounds` promises on success -/

/-- On success the recovery watermark is at most the recovered size, a persisted watermark is
returned unchanged, and the size is the size of a successful walk. So a persisted watermark
above the recovered size never yields `Ok`. -/
theorem bounds_ok {len : Int → Int} (hlen : ∀ i, 0 ≤ len i) {pb n : U64}
    (hn : RInt.toInt n ≠ 0) {oldest newest hint : Option U64} {b : RecoveredBounds}
    (h : BoundsSpec len pb n oldest newest hint (.Ok b)) :
    RInt.toInt b.recovery_watermark ≤ RInt.toInt b.size ∧
      (∀ wm, hint = some wm → b.recovery_watermark = wm) ∧
      ∃ gap, WalkSpec len pb n oldest newest (.Ok (b.size, gap)) := by
  obtain ⟨rw, hw, hb⟩ := h
  unfold BoundsOf at hb
  cases rw with
  | Err e => cases hb
  | Ok v =>
    obtain ⟨size, gap⟩ := v
    cases hint with
    | some wm =>
      simp only at hb
      split at hb
      · obtain ⟨_, hb⟩ := hb; cases hb
      · cases hb
        exact ⟨by simp only; omega, (fun _ e => by cases e; rfl), gap, hw⟩
    | none =>
      simp only at hb
      split at hb
      · obtain ⟨_, hb⟩ := hb; cases hb
      · obtain ⟨wm, hb, hwm⟩ := hb
        cases hb
        have hge := walk_size_ge_boundary hlen hw
        have hdiv := Int.ediv_mul_le (RInt.toInt size) hn
        exact ⟨by simp only; omega, (fun _ e => by cases e), gap, hw⟩

/-- A persisted watermark above the size of the walk is reported as `Corruption`. -/
theorem bounds_corruption_of_watermark_above {pb n wm size : U64} {gap : Bool}
    {r : core.result.Result RecoveredBounds JErr}
    (h : BoundsOf pb n (some wm) (.Ok (size, gap)) r)
    (hgt : RInt.toInt size < RInt.toInt wm) : ∃ msg, r = .Err (.Corruption msg) := by
  simpa only [BoundsOf, hgt, ite_true] using h

section sound

variable {E A : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [commonware_codec.codec.FixedSize A]

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
theorem lenOf_nonneg (pending : Pending E) (sz : Wr E → U64) (i : Int) :
    0 ≤ lenOf A pending sz i := toInt_nonneg _

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- `recover_bounds` returns without a panic and without an effect. When it returns `Ok`, the
recovery watermark is at most the recovered size, a persisted watermark is returned unchanged
and is therefore at most the size, and the size is that of a successful walk of the blobs. -/
theorem recover_bounds_sound (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0) {sz : Wr E → U64}
    (hsz : WriterSize sz) (pending : Pending E) (n pb : U64) (hn : RInt.toInt n ≠ 0) (hint : Option U64) (w : World) :
    wp (Inner.recover_bounds (E := E) (A := A) pending n pb hint)
      { ok := fun r w' => w' = w ∧ ∀ b, r = .Ok b →
          RInt.toInt b.recovery_watermark ≤ RInt.toInt b.size ∧
          (∀ wm, hint = some wm → b.recovery_watermark = wm) ∧
          ∃ gap, WalkSpec (lenOf A pending sz) pb n (oldestOf pending) (newestOf pending)
            (.Ok (b.size, gap)) } w := by
  refine wp_mono (recover_bounds_spec hA hsz pending n pb hn hint w) ?_ id (fun _ => id) id
  rintro r w' ⟨rfl, hr⟩
  exact ⟨rfl, fun b e => bounds_ok (lenOf_nonneg pending sz) hn (e ▸ hr)⟩

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- `recover_bounds_sound` for a map whose stored writers meet the size law (`SizedIn`). The
size law is a premise: no theorem gives it of the generated `Writer::size` yet. -/
theorem recover_bounds_sound_on (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    {sz : Wr E → U64} (pending : Pending E) (hsz : SizedIn pending sz) (n pb : U64)
    (hn : RInt.toInt n ≠ 0) (hint : Option U64) (w : World) :
    wp (Inner.recover_bounds (E := E) (A := A) pending n pb hint)
      { ok := fun r w' => w' = w ∧ ∀ b, r = .Ok b →
          RInt.toInt b.recovery_watermark ≤ RInt.toInt b.size ∧
          (∀ wm, hint = some wm → b.recovery_watermark = wm) ∧
          ∃ gap, WalkSpec (lenOf A pending sz) pb n (oldestOf pending) (newestOf pending)
            (.Ok (b.size, gap)) } w := by
  refine wp_mono (recover_bounds_spec_on hA pending hsz n pb hn hint w) ?_ id (fun _ => id) id
  rintro r w' ⟨rfl, hr⟩
  exact ⟨rfl, fun b e => bounds_ok (lenOf_nonneg pending sz) hn (e ▸ hr)⟩

end sound

/-! ## The hypotheses can be met

The theorems about the extracted functions assume a nonzero item size, a nonzero
`items_per_blob` and a size law. The first two are plain facts about values. `WriterSize` is
`SizeModel` at the size call of the paged writer for every writer value. The extracted
`Writer::size` adds two fields and panics on overflow, so `WriterSize` is false of it and the
theorems that take it say nothing about the real writer. The theorems named `_on` take
`SizedIn` instead: the law for the writers stored in the map. It holds when the buffer end
of each stored writer fits a `u64` (`FixedJournalRecoverSize.lean`). `SizeModel` is a
predicate over functions and has an instance next to its definition.
-/

example : RInt.toInt (1 : U64) ≠ 0 := by decide

example : ∃ inst : commonware_codec.codec.FixedSize Unit, inst.SIZE ≠ 0 := ⟨⟨8⟩, by decide⟩

end Commonware.Proofs.FixedRecovery
