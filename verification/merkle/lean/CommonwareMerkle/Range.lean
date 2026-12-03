module

public import CommonwareMerkle.Root

/-! # Range proofs bind every location they open

Specs of `storage/src/merkle/proof/range.rs` and of the range collision search in
`storage/src/merkle/spec/extract.rs`, and the proof of `range_binding`. Checked; nothing here is
trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

/-! ## Constants -/

theorem u64_rmax : U64.rMax = U64.max := by
  have := UScalar.rMax_eq_max .U64
  simpa [UScalar.rMax, UScalar.max] using this

theorem u64_max_val : (core.num.U64.MAX).val = U64.max := by
  simp only [core.num.U64.MAX, UScalar.ofNat]
  rw [UScalar.ofNatCore_val_eq]
  have := UScalar.rMax_eq_max .U64
  simpa [UScalar.rMax, UScalar.max] using this

theorem usize_max_val : (core.num.Usize.MAX).val = Usize.max := by
  simp only [core.num.Usize.MAX]
  rw [UScalar.ofNatCore_val_eq]

theorem deref_val {α : Type _} (v : alloc.vec.Vec α) : v.deref.val = v.val := by
  simp [alloc.vec.Vec.deref]

theorem len_val {α : Type _} (v : alloc.vec.Vec α) : v.len.val = v.val.length := by
  simp

theorem vec_length {α : Type _} (v : alloc.vec.Vec α) : v.length = v.val.length := rfl

/-! ## Peaks -/

/-- `peaks` as a pure function. -/
noncomputable def peaksF (law : Lawful H A nodes) (n : Std.U64) :
    Option (alloc.vec.Vec element.Peak) :=
  Classical.choose (law.peaks_ok n)

@[step] theorem peaks.spec (law : Lawful H A nodes) (n : Std.U64) :
    H.peaks nodes n ⦃ o => o = peaksF law n ⦄ := by
  rw [Classical.choose_spec (law.peaks_ok n)]; simp [peaksF]

/-- The peaks cover the locations from `x` to `n` in order, each starting where the one before it
ends, with heights below 64 and no location past `u64::MAX`. -/
def ValidFrom : List element.Peak → Nat → Nat → Prop
  | [], x, n => x = n
  | p :: ps, x, n => p.start.val = x ∧ p.height.val < 64 ∧ x + 2 ^ p.height.val ≤ U64.max ∧
      ValidFrom ps (x + 2 ^ p.height.val) n

/-- `valid_peaks` decides `ValidFrom` for the peaks from `k` on. -/
@[step] theorem valid_peaks.spec (peaks : Slice element.Peak) (k : Std.Usize) (x n : Std.U64) :
    range.valid_peaks peaks k x n ⦃ b =>
      (b = true ↔ ValidFrom (peaks.val.drop k.val) x.val n.val) ⦄ := by
  unfold range.valid_peaks
  step*
  all_goals first
    | (scalar_tac; done)
    | ((try simp only [u64_max_val, u64_rmax] at *); scalar_tac; done)
    | skip
  · rw [List.drop_of_length_le (by scalar_tac)]
    simp only [ValidFrom, decide_eq_true_eq]
    exact ⟨fun h => by rw [h], fun h => UScalar.eq_of_val_eq h⟩
  all_goals
    have lt : k.val < peaks.val.length := by scalar_tac
    rw [List.drop_eq_getElem_cons lt]
    simp only [ValidFrom, ← peak_post]
  · simp only [Bool.false_eq_true, false_iff, not_and]
    intro hs
    exact absurd (UScalar.eq_of_val_eq hs) (by simpa using ‹(peak.start != x) = true›)
  · simp only [Bool.false_eq_true, false_iff, not_and]
    intro _ hh
    scalar_tac
  · simp only [Bool.false_eq_true, false_iff, not_and]
    intro _ _ hx
    exfalso
    simp only [u64_rmax] at *
    scalar_tac
  · rw [b_post, i2_post, i3_post, width_post]
    have hs : peak.start.val = x.val := by
      have := UScalar.eq_of_val_eq (by simpa using ‹¬(peak.start != x) = true› : peak.start.val = x.val)
      rw [this]
    constructor
    · intro h; exact ⟨hs, by scalar_tac, by scalar_tac, h⟩
    · intro h; exact h.2.2.2
termination_by peaks.length - k.val
decreasing_by all_goals scalar_decr_tac

/-! ## Rebuilding a subtree -/

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

/-- The bytes of an element, as `as_ref` returns them. -/
noncomputable def elemF (e : E) : Slice Std.U8 := Classical.choose (ae e)

omit law in
@[step] theorem elem.spec (e : E) : AE.as_ref e ⦃ s => s = elemF ae e ⦄ := by
  rw [Classical.choose_spec (ae e)]; simp [elemF]

/-- `rebuild` as a pure function, without collection: the digest of the subtree at `p` with
`2 ^ n` leaves from location `f`, for the range `[s, e)` with elements `els` indexed by location
and siblings `sibs` from `c` on, and the index of the first unread sibling. -/
noncomputable def rebuildN (s e : Nat) (els : List E) (sibs : List D) (p : Std.U64) (n f c : Nat) :
    Option (D × Nat) :=
  if 64 ≤ n then none
  else if e ≤ f ∨ (f < s ∧ 2 ^ n ≤ s - f) then
    if h : c < sibs.length then some (sibs[c], c + 1) else none
  else if n = 0 then
    if h : f - s < els.length then some (leafF law p (elemF ae els[f - s]), c) else none
  else if U64.max - f < 2 ^ (n - 1) then none
  else match rebuildN s e els sibs (childrenN law p n).1 (n - 1) f c with
    | none => none
    | some (l, c1) =>
      match rebuildN s e els sibs (childrenN law p n).2 (n - 1) (f + 2 ^ (n - 1)) c1 with
      | none => none
      | some (r, c2) => some (nodeF law p l r, c2)
termination_by n
decreasing_by all_goals omega

/-- The digest and cursor of a result of `rebuild`, or `none` for an error. -/
def okOf : core.result.Result (D × Std.Usize) element.Error → Option (D × Nat)
  | .Ok (d, c) => some (d, c.val)
  | .Err _ => none

set_option maxHeartbeats 4000000 in
include law ae in
/-- `rebuild` computes `rebuildN` and, without collection, leaves `collected` alone. -/
@[step] theorem rebuild.spec (p : Std.U64) (height : Std.U32) (first : Std.U64)
    (inputs : range.Inputs E D) (cursor : Std.Usize) (collected : alloc.vec.Vec (Std.U64 × D)) :
    range.rebuild H AE nodes p height first inputs cursor false collected ⦃ r =>
      r.2 = collected ∧ okOf r.1 = rebuildN law ae inputs.start.val inputs.end.val
        inputs.elements.val inputs.siblings.val p height.val first.val cursor.val ⦄ := by
  unfold range.rebuild
  step*
  all_goals first
    | ((try simp only [u64_max_val, u64_rmax] at *); scalar_tac; done)
    | skip
  all_goals try rcases result with ⟨l, c1⟩
  all_goals try step*
  all_goals try rcases result1 with ⟨r, c2⟩
  all_goals try simp only at *
  all_goals try step*
  all_goals first
    | ((try simp only [u64_max_val, u64_rmax] at *); scalar_tac; done)
    | skip
  -- The posts of the two recursive calls, and the children, in the model's terms.
  all_goals try subst ‹_ = core.result.Result.Ok (l, c1)›
  all_goals try subst ‹_ = core.result.Result.Ok (r, c2)›
  all_goals try subst ‹_ = core.result.Result.Err _›
  all_goals try subst ‹_ = core.result.Result.Err _›
  all_goals try simp only [okOf] at r_post
  all_goals try simp only [okOf] at r1_post
  all_goals try refine ⟨by simp_all, ?_⟩
  all_goals
    have hl := cast_len_u64 inputs.elements
    try simp only [okOf]
    try rw [rebuildN]
    try split_ifs
  all_goals first
    | (exfalso; (try simp only [u64_max_val, u64_rmax] at *); scalar_tac; done)
    | rfl
    | skip
  -- A sibling digest.
  all_goals first
    | (simp [t_post, i1_post]; done)
    | skip
  -- A leaf: the element at its location.
  all_goals first
    | (rw [i4_post, cast_usize_val inputs.elements index (by scalar_tac)]; scalar_tac)
    | (have hv := cast_usize_val inputs.elements index (by scalar_tac)
       simp [digest_post, s_post, t_post, i4_post, hv, index_post]; done)
    | skip
  -- A node: the two recursive calls in the model's terms.
  all_goals
    have hh : height.val - 1 = i2.val := by scalar_tac
    have hc : childrenN law p height.val = (left, right) := by rw [childrenN_eq, left_post]
    rw [hc, hh]
    simp only
    rw [← r_post]
  all_goals try simp only
  all_goals
    have hm : first.val + 2 ^ i2.val = i4.val := by rw [i4_post, half_post]
    rw [hm, ← r1_post]
    try simp [t_post]
termination_by height.val
decreasing_by all_goals scalar_decr_tac

/-! ## Rebuilding the overlapping peaks -/

/-- `rebuild_peaks` as a pure function: the digests of `peaks[k..last]` rebuilt in order from
the sibling at `c` on, and the index of the first unread sibling. -/
noncomputable def rebuildPeaksN (s e : Nat) (els : List E) (sibs : List D)
    (peaks : List element.Peak) (k last c : Nat) : Option (List D × Nat) :=
  if h : k ≥ last ∨ k ≥ peaks.length then some ([], c)
  else match rebuildN law ae s e els sibs peaks[k].position peaks[k].height.val peaks[k].start.val
      c with
    | none => none
    | some (d, c1) =>
      match rebuildPeaksN s e els sibs peaks (k + 1) last c1 with
      | none => none
      | some (ds, c2) => some (d :: ds, c2)
termination_by peaks.length - k
decreasing_by omega

/-- `rebuildPeaksN` returns a digest for each peak from `k` before `last`, at most. -/
theorem rebuildPeaksN_length (s e : Nat) (els : List E) (sibs : List D)
    (peaks : List element.Peak) (last : Nat) :
    ∀ m k c ds c', peaks.length - k = m →
      rebuildPeaksN law ae s e els sibs peaks k last c = some (ds, c') → ds.length ≤ last - k := by
  intro m
  induction m with
  | zero =>
    intro k c ds c' hm h
    rw [rebuildPeaksN, dif_pos (Or.inr (by omega))] at h
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    rw [← h.1]; simp
  | succ m ih =>
    intro k c ds c' hm h
    rw [rebuildPeaksN] at h
    split at h
    · simp only [Option.some.injEq, Prod.mk.injEq] at h; rw [← h.1]; simp
    · split at h
      · simp at h
      · split at h
        · simp at h
        · rename_i ds2 c2 hrec
          simp only [Option.some.injEq, Prod.mk.injEq] at h
          rw [← h.1]
          have := ih (k + 1) _ ds2 c2 (by omega) hrec
          simp only [List.length_cons]
          omega

/-- The sibling index and appended digests of a result of `rebuild_peaks`, or `none` for an
error. -/
def cursorOf : core.result.Result Std.Usize element.Error → Option Nat
  | .Ok c => some c.val
  | .Err _ => none

set_option maxHeartbeats 1000000 in
include law ae in
/-- `rebuild_peaks` computes `rebuildPeaksN` and appends its digests to `list`. -/
@[step] theorem rebuild_peaks.spec (peaks : Slice element.Peak) (k last : Std.Usize)
    (inputs : range.Inputs E D) (cursor : Std.Usize) (collected : alloc.vec.Vec (Std.U64 × D))
    (list : alloc.vec.Vec D) (room : list.length + (peaks.length - k.val) < Usize.max) :
    range.rebuild_peaks H AE nodes peaks k last inputs cursor false collected list ⦃ r =>
      r.2.1 = collected ∧
      match r.1 with
      | .Ok c => ∃ ds, rebuildPeaksN law ae inputs.start.val inputs.end.val inputs.elements.val
          inputs.siblings.val peaks.val k.val last.val cursor.val = some (ds, c.val) ∧
          r.2.2.val = list.val ++ ds
      | .Err _ => rebuildPeaksN law ae inputs.start.val inputs.end.val inputs.elements.val
          inputs.siblings.val peaks.val k.val last.val cursor.val = none ⦄ := by
  unfold range.rebuild_peaks
  step*
  · exact ⟨[], by rw [rebuildPeaksN, dif_pos (Or.inl (by scalar_tac))], by simp⟩
  · exact ⟨[], by rw [rebuildPeaksN, dif_pos (Or.inr (by scalar_tac))], by simp⟩
  · rcases result with ⟨d, c1⟩
    simp only [okOf, ‹r = core.result.Result.Ok (d, c1)›] at r_post
    have hk : k.val < peaks.val.length := by scalar_tac
    have hp : peaks.val[k.val] = peak := by rw [peak_post]
    have hd := r_post
    have hc1 := collected1_post
    step*
    all_goals first
      | (simp only [Slice.length] at *; scalar_tac; done)
      | skip
    have hrec := r_post
    refine ⟨by simp_all, ?_⟩
    have hstep : rebuildPeaksN law ae inputs.start.val inputs.end.val inputs.elements.val
        inputs.siblings.val peaks.val k.val last.val cursor.val =
        match rebuildPeaksN law ae inputs.start.val inputs.end.val inputs.elements.val
          inputs.siblings.val peaks.val i1.val last.val c1.val with
        | none => none
        | some (ds, c2) => some (d :: ds, c2) := by
      rw [rebuildPeaksN, dif_neg (by scalar_tac)]
      simp only [hp, ← hd]
      rw [show k.val + 1 = i1.val by scalar_tac]
    rw [hstep]
    cases h : r.1 with
    | Ok c =>
      simp only [h] at hrec ⊢
      obtain ⟨ds, hds, hl⟩ := hrec
      refine ⟨d :: ds, by rw [hds], ?_⟩
      rw [hl, list1_post]; simp
    | Err e =>
      simp only [h] at hrec ⊢
      rw [hrec]
  · refine ⟨by simp_all, ?_⟩
    have hk : k.val < peaks.val.length := by scalar_tac
    have hp : peaks.val[k.val] = peak := by rw [peak_post]
    rw [rebuildPeaksN, dif_neg (by scalar_tac)]
    simp only [okOf, ‹r = core.result.Result.Err error›] at r_post
    simp only [hp, ← r_post]
termination_by peaks.length - k.val
decreasing_by all_goals scalar_decr_tac

/-! ## The layout of a range proof -/

/-- The peak's leaves all lie before location `s`. -/
def EndsBefore (p : element.Peak) (s : Nat) : Prop :=
  p.height.val < 64 ∧ p.start.val ≤ s ∧ 2 ^ p.height.val ≤ s - p.start.val

omit law ae in
@[step] theorem ends_before.spec (p : element.Peak) (s : Std.U64) :
    range.ends_before p s ⦃ b => (b = true ↔ EndsBefore p s.val) ⦄ := by
  unfold range.ends_before
  step*
  all_goals simp_all [EndsBefore]
  all_goals scalar_tac

omit law ae in
/-- The first loop of `range_layout` stops at the first peak from `i` on that does not end
before `s`. -/
@[step] theorem range_layout_loop0.spec (peaks : Slice element.Peak) (s : Std.U64)
    (i : Std.Usize) (le : i.val ≤ peaks.length) :
    range.range_layout_loop0 peaks s i ⦃ r => i.val ≤ r.val ∧ r.val ≤ peaks.length ∧
      (∀ j (h : j < peaks.length), i.val ≤ j → j < r.val → EndsBefore peaks.val[j] s.val) ∧
      (∀ h : r.val < peaks.length, ¬EndsBefore peaks.val[r.val] s.val) ⦄ := by
  unfold range.range_layout_loop0
  step*
  · refine ⟨by scalar_tac, r_post1, fun j h hi hj => ?_, r_post3⟩
    by_cases hji : j = i.val
    · subst hji; rw [← p_post]; exact b_post.mp ‹_›
    · exact r_post2 j h (by scalar_tac) hj
  · refine ⟨le_refl _, le, fun j _ h1 h2 => absurd h2 (by omega), fun _ => ?_⟩
    rw [← p_post]; exact fun h => ‹¬b = true› (b_post.mpr h)
  · exact ⟨le_refl _, le, fun j _ h1 h2 => absurd h2 (by omega),
      fun h => absurd h (by scalar_tac)⟩
termination_by peaks.length - i.val
decreasing_by all_goals scalar_decr_tac

omit law ae in
/-- The second loop of `range_layout` stops at the first peak from `i` on that starts at or
after `e`. -/
@[step] theorem range_layout_loop1.spec (peaks : Slice element.Peak) (e : Std.U64)
    (i : Std.Usize) (le : i.val ≤ peaks.length) :
    range.range_layout_loop1 peaks e i ⦃ r => i.val ≤ r.val ∧ r.val ≤ peaks.length ∧
      (∀ j (h : j < peaks.length), i.val ≤ j → j < r.val → peaks.val[j].start.val < e.val) ∧
      (∀ h : r.val < peaks.length, e.val ≤ peaks.val[r.val].start.val) ⦄ := by
  unfold range.range_layout_loop1
  step*
  · refine ⟨by scalar_tac, r_post1, fun j h hi hj => ?_, r_post3⟩
    by_cases hji : j = i.val
    · subst hji; rw [← p_post]; scalar_tac
    · exact r_post2 j h (by scalar_tac) hj
  · refine ⟨le_refl _, le, fun j _ h1 h2 => absurd h2 (by omega), fun _ => ?_⟩
    rw [← p_post]; scalar_tac
  · exact ⟨le_refl _, le, fun j _ h1 h2 => absurd h2 (by omega),
      fun h => absurd h (by scalar_tac)⟩
termination_by peaks.length - i.val
decreasing_by all_goals scalar_decr_tac

omit law ae in
/-- `range_layout` returns the overlapping peaks `[first, last)` of the range `[s, e)` and how
the proof folds and lists the others. -/
@[step] theorem range_layout.spec (peaks : Slice element.Peak) (inactive : Std.Usize)
    (backward : Bool) (s e : Std.U64) :
    range.range_layout peaks inactive backward s e ⦃ o => ∀ l, o = some l →
      l.first.val < l.last.val ∧ l.last.val ≤ peaks.length ∧ inactive.val ≤ peaks.length ∧
      (∀ j (h : j < peaks.length), j < l.first.val → EndsBefore peaks.val[j] s.val) ∧
      (∀ h : l.first.val < peaks.length, ¬EndsBefore peaks.val[l.first.val] s.val) ∧
      (∀ j (h : j < peaks.length), l.first.val ≤ j → j < l.last.val →
        peaks.val[j].start.val < e.val) ∧
      (∀ h : l.last.val < peaks.length, e.val ≤ peaks.val[l.last.val].start.val) ∧
      l.folded.val = (if backward then min inactive.val l.first.val else l.first.val) ∧
      l.listed_after.val = (if backward then min (inactive.val - l.last.val)
        (peaks.length - l.last.val) else peaks.length - l.last.val) ⦄ := by
  unfold range.range_layout
  step*
  all_goals try (split <;> step*)
  all_goals try (split <;> step*)
  all_goals try (split <;> step*)
  all_goals
    intro l hl
    try simp only [Option.some.injEq] at hl
    try subst hl
  all_goals first
    | (simp at *; done)
    | skip
  all_goals
    refine ⟨by scalar_tac, by scalar_tac, by scalar_tac,
      fun j h hj => first_post2 j h (by omega) hj, first_post3, last_post2, last_post3, ?_, ?_⟩
  all_goals first
    | (simp only [‹backward = true›, ↓reduceIte]; scalar_tac)
    | (simp only [show backward = false by simpa using ‹¬backward = true›, ↓reduceIte,
        Bool.false_eq_true]; try scalar_tac)

omit law ae in
/-- `sibling_count` returns. -/
@[step] theorem sibling_count.spec (height : Std.U32) (first s e : Std.U64) :
    range.sibling_count height first s e ⦃ _ => True ⦄ := by
  unfold range.sibling_count
  step*
  all_goals first
    | ((try simp only [u64_max_val, u64_rmax, usize_max_val] at *); scalar_tac; done)
    | skip
termination_by height.val
decreasing_by all_goals scalar_decr_tac

omit law ae in
/-- `total_siblings` returns. -/
@[step] theorem total_siblings.spec (peaks : Slice element.Peak) (k last : Std.Usize)
    (s e : Std.U64) :
    range.total_siblings peaks k last s e ⦃ _ => True ⦄ := by
  unfold range.total_siblings
  step*
  all_goals first
    | ((try simp only [u64_max_val, u64_rmax, usize_max_val] at *); scalar_tac; done)
    | skip
termination_by peaks.length - k.val
decreasing_by all_goals scalar_decr_tac

/-! ## The peak list of a range proof -/

omit law ae in
/-- The first copying loop of `range_list` appends `digests[i..m]` to `list`, where `m` is the
number of leading entries. -/
@[step] theorem range_list_loop0.spec (digests : Slice D) (collected : alloc.vec.Vec (Std.U64 × D))
    (peaks : alloc.vec.Vec element.Peak) (folded leading listed : Std.Usize)
    (list : alloc.vec.Vec D) (i : Std.Usize) (le : i.val ≤ leading.val + listed.val)
    (fits : leading.val + listed.val ≤ digests.length)
    (room : list.length + (leading.val + listed.val - i.val) < Usize.max) :
    range.range_list_loop0 digests false collected peaks folded leading listed list i ⦃ r =>
      r.1 = collected ∧
      r.2.val = list.val ++ (digests.val.drop i.val).take (leading.val + listed.val - i.val) ⦄ := by
  unfold range.range_list_loop0
  step*
  all_goals first
    | ((try simp only [usize_max_val] at *); scalar_tac; done)
    | skip
  · refine ⟨collected_post, ?_⟩
    have hi : i.val < digests.val.length := by scalar_tac
    have hm : leading.val + listed.val - i.val = (leading.val + listed.val - i3.val) + 1 := by
      scalar_tac
    rw [r_post, list1_post, t_post, hm, List.drop_eq_getElem_cons (i := i.val) hi,
      List.take_succ_cons, i3_post]
    simp
  · have : leading.val + listed.val - i.val = 0 := by scalar_tac
    simp [this]
termination_by leading.val + listed.val - i.val
decreasing_by all_goals scalar_decr_tac

omit law ae in
/-- The second copying loop of `range_list` appends `digests[m + j..m + a]` to `list`, where `m`
is the number of leading entries and `a` the number of peaks listed after the range. -/
@[step] theorem range_list_loop1.spec (digests : Slice D) (collected : alloc.vec.Vec (Std.U64 × D))
    (peaks : alloc.vec.Vec element.Peak) (last after leading listed : Std.Usize)
    (list : alloc.vec.Vec D) (j : Std.Usize) (le : j.val ≤ after.val)
    (fits : leading.val + listed.val + after.val ≤ digests.length)
    (room : list.length + (after.val - j.val) < Usize.max) :
    range.range_list_loop1 digests false collected peaks last after leading listed list j ⦃ r =>
      r.1 = collected ∧ r.2.val = list.val ++
        ((digests.val.drop (leading.val + listed.val)).drop j.val).take (after.val - j.val) ⦄ := by
  unfold range.range_list_loop1
  step*
  all_goals first
    | ((try simp only [usize_max_val] at *); scalar_tac; done)
    | skip
  · refine ⟨collected_post, ?_⟩
    have hlen : j.val < (List.drop (leading.val + listed.val) digests.val).length := by
      simp only [List.length_drop]; scalar_tac
    have hm : after.val - j.val = (after.val - j1.val) + 1 := by scalar_tac
    rw [r_post, list1_post, hm, List.drop_eq_getElem_cons hlen, List.take_succ_cons]
    simp only [List.drop_drop, List.getElem_drop, List.append_assoc, List.singleton_append,
      digest_post]
    have e1 : i3.val = leading.val + listed.val + j.val := by scalar_tac
    have e2 : leading.val + listed.val + j1.val = leading.val + listed.val + (j.val + 1) := by
      scalar_tac
    simp only [e1, e2]
  · have : after.val - j.val = 0 := by scalar_tac
    simp [this]
termination_by after.val - j.val
decreasing_by all_goals scalar_decr_tac

/-- The entries of the peak list to fold oldest first when the leading accumulator stands for `f`
peaks and the proof commits `i` peaks as inactive. -/
def foldCountN (f i : Nat) : Nat := if f = 0 then i else if f < i then i - f + 1 else 1

/-- The number of leading accumulators: one if it stands for any peaks. -/
def leadN (f : Nat) : Nat := if 0 < f then 1 else 0

/-- The number of trailing accumulators: one if it stands for any peaks. -/
def trailN (t len : Nat) : Nat := if t < len then 1 else 0

/-- What a successful `range_list` returns as `L`, for the `count` elements `els` from location
`s` in a structure with `n` leaves and `i` committed inactive peaks, from the proof's
`digests`: the structure's peaks, the overlapping peaks `[L.first, last)`, and the peak list as
the proof's leading digests, the rebuilt peaks `ds`, the digests listed after the range and the
trailing accumulator. -/
def Listing (n : Std.U64) (i : Std.Usize) (s count : Std.U64) (els : Slice E) (digests : Slice D)
    (L : range.Listed D) : Prop :=
  ∃ (peaks : alloc.vec.Vec element.Peak) (last : Nat) (ds : List D),
    peaksF law n = some peaks ∧ peaks.length ≤ 64 ∧ ValidFrom peaks.val 0 n.val ∧
    0 < count.val ∧ s.val + count.val ≤ n.val ∧ els.length ≤ count.val ∧
    i.val ≤ peaks.length ∧ L.first.val < last ∧ last ≤ peaks.length ∧
    (∀ j (h : j < peaks.length), j < L.first.val → EndsBefore peaks.val[j] s.val) ∧
    (∀ h : L.first.val < peaks.length, ¬EndsBefore peaks.val[L.first.val] s.val) ∧
    (∀ j (h : j < peaks.length), L.first.val ≤ j → j < last →
      peaks.val[j].start.val < s.val + count.val) ∧
    (∀ h : last < peaks.length, s.val + count.val ≤ peaks.val[last].start.val) ∧
    L.folded.val = (if backwardF law then min i.val L.first.val else L.first.val) ∧
    L.tail.val = last + (if backwardF law then min (i.val - last) (peaks.length - last)
      else peaks.length - last) ∧
    L.to_fold.val = foldCountN L.folded.val i.val ∧
    L.head.val = leadN L.folded.val + (L.first.val - L.folded.val) + (L.tail.val - last) +
      trailN L.tail.val peaks.length ∧
    L.head.val ≤ digests.length ∧
    rebuildPeaksN law ae s.val (s.val + count.val) els.val (digests.val.drop L.head.val)
      peaks.val L.first.val last 0 = some (ds, digests.length - L.head.val) ∧
    L.list.val = digests.val.take (leadN L.folded.val + (L.first.val - L.folded.val)) ++ ds ++
      ((digests.val.drop (leadN L.folded.val + (L.first.val - L.folded.val))).take
        (L.tail.val - last)) ++
      (digests.val.drop (L.head.val - 1)).take (trailN L.tail.val peaks.length)

set_option maxHeartbeats 4000000 in
include law ae in
/-- `range_list`, without collection, returns only a `Listing`. -/
@[step] theorem range_list.spec (n : Std.U64) (i : Std.Usize) (s count : Std.U64)
    (els : Slice E) (digests : Slice D) (collected : alloc.vec.Vec (Std.U64 × D)) :
    range.range_list H AE nodes n i s count els digests false collected ⦃ r =>
      r.2 = collected ∧ ∀ L, r.1 = .Ok L → Listing law ae n i s count els digests L ⦄ := by
  unfold range.range_list
  step*
  all_goals try (have hlay := o1_post _ (by assumption))
  all_goals try (obtain ⟨hl1, hl2, hl3, hl4, hl5, hl6, hl7, hl8, hl9⟩ := hlay)
  all_goals try (split <;> step*)
  all_goals try (split <;> step*)
  all_goals try (split <;> step*)
  all_goals try (split <;> step*)
  all_goals try (split <;> step*)
  all_goals try simp only [‹r = core.result.Result.Ok _›] at r_post
  all_goals try (obtain ⟨ds, hds, hds1⟩ := r_post)
  all_goals try (have hdsl := rebuildPeaksN_length law ae _ _ _ _ _ _ _ _ _ _ _ rfl hds)
  all_goals try (have hlist := congrArg List.length ‹list.val = _›)
  all_goals try (have hlist1 := congrArg List.length ‹list1.val = _›)
  all_goals try (have hlist2 := congrArg List.length ‹list2.val = _›)
  all_goals try simp only [deref_val, len_val, vec_length, Slice.length, List.length_append,
    List.length_take, List.length_drop, List.length_nil, List.drop_zero,
    List.length_cons] at *
  all_goals try simp at hlist
  all_goals try simp at hlist1
  all_goals try simp at hlist2
  all_goals try (have h64 : peaks.val.length ≤ 64 := (by scalar_tac))
  all_goals first
    | ((try simp only [usize_max_val, u64_max_val, u64_rmax] at *); scalar_tac; done)
    | (cases b1 <;> simp only [↓reduceIte, Bool.false_eq_true] at hl8 hl9 <;>
        (try simp only [usize_max_val, u64_max_val, u64_rmax] at *) <;> scalar_tac; done)
    | skip
  all_goals
    refine ⟨by simp_all, fun L hL => ?_⟩
    simp only [core.result.Result.Ok.injEq] at hL
    subst hL
    have hv := b_post.mp ‹_›
    have hel := cast_len_u64 els
    have hres : result.val = s3.val.length := by
      have := ‹¬(result != s3.len) = true›; simp only [bne_iff_ne, ne_eq, not_not] at this
      rw [this]; simp
    simp only [b1_post] at hl8 hl9
    refine ⟨peaks, layout.last.val, ds, by rw [← o_post]; assumption, h64, by simpa using hv,
      by scalar_tac, by scalar_tac, by scalar_tac, hl3, hl1, hl2, hl4, hl5,
      fun j h a b => by have := hl6 j h a b; scalar_tac,
      fun h => by have := hl7 h; scalar_tac, hl8,
      by simp only; rw [i13_post, hl9],
      by simp only [foldCountN]; split_ifs <;> scalar_tac,
      by simp only [leadN, trailN]; split_ifs <;> scalar_tac,
      by scalar_tac,
      by
        simp only
        have he : «end».val = s.val + count.val := by scalar_tac
        rw [s3_post, he] at hds
        rw [hds, hres, s3_post, List.length_drop],
      ?_⟩
  all_goals
    simp only
    try rw [‹list3.val = _›]
    rw [collected3_post1, hds1, collected1_post1]
    simp only [leadN, trailN, listed_before_post, i13_post, Nat.add_sub_cancel_left,
      List.append_assoc, Nat.sub_zero]
    simp
    split_ifs
  all_goals first
    | (exfalso; scalar_tac)
    | skip
  all_goals try simp only [List.take_zero, List.append_nil, Nat.zero_add]
  all_goals first
    | rfl
    | (simp
       subst_vars
       have hi : head.val - 1 < digests.val.length := by scalar_tac
       rw [List.drop_eq_getElem_cons hi]
       show [_] = [_]
       congr 2
       try scalar_tac)

/-! ## Re-cutting a peak list -/

include law in
/-- The first loop of `recut` folds the entries from `j` up to `cut - off` into `acc`. -/
@[step] theorem recut_loop0.spec (l : alloc.vec.Vec D) (cut off : Std.Usize) (acc : D)
    (j : Std.Usize) (le : off.val ≤ cut.val) (fits : cut.val - off.val ≤ l.length) :
    recut_loop0 H nodes l cut off acc j ⦃ a =>
      some a = foldFromN law l.val acc j.val (cut.val - off.val) ⦄ := by
  unfold recut_loop0
  step*
  · have lt : j.val < l.val.length := by scalar_tac
    rw [‹some _ = _›]
    conv_rhs => rw [foldFromN, if_neg (by scalar_tac), dif_pos lt]
    rw [j1_post, acc1_post, t_post]
  · rw [foldFromN, if_pos (by scalar_tac)]
termination_by cut.val - off.val - j.val
decreasing_by all_goals scalar_decr_tac

/-- The second loop of `recut` copies the entries from `i` up to `tail - off`. -/
@[step] theorem recut_loop1.spec (l out : alloc.vec.Vec D) (tail off i : Std.Usize)
    (le : off.val ≤ tail.val) (fits : tail.val - off.val ≤ l.length)
    (room : out.length + (tail.val - off.val - i.val) < Usize.max) :
    recut_loop1 l tail off out i ⦃ o =>
      o.val = out.val ++ (l.val.drop i.val).take (tail.val - off.val - i.val) ⦄ := by
  unfold recut_loop1
  step*
  all_goals first
    | ((try simp only [vec_length] at *); scalar_tac; done)
    | skip
  · have hi : i.val < l.val.length := by scalar_tac
    have hm : tail.val - off.val - i.val = (tail.val - off.val - i2.val) + 1 := by scalar_tac
    rw [‹o.val = _›, out1_post, t_post, hm, List.drop_eq_getElem_cons hi, List.take_succ_cons,
      i2_post]
    simp
  · have : tail.val - off.val - i.val = 0 := by scalar_tac
    simp [this]
termination_by tail.val - off.val - i.val
decreasing_by all_goals scalar_decr_tac

/-- The third loop of `recut` is the second for a cut of zero. -/
@[step] theorem recut_loop2.spec (l out : alloc.vec.Vec D) (tail off i : Std.Usize)
    (le : off.val ≤ tail.val) (fits : tail.val - off.val ≤ l.length)
    (room : out.length + (tail.val - off.val - i.val) < Usize.max) :
    recut_loop2 l tail off out i ⦃ o =>
      o.val = out.val ++ (l.val.drop i.val).take (tail.val - off.val - i.val) ⦄ := by
  unfold recut_loop2
  step*
  all_goals first
    | ((try simp only [vec_length] at *); scalar_tac; done)
    | skip
  · have hi : i.val < l.val.length := by scalar_tac
    have hm : tail.val - off.val - i.val = (tail.val - off.val - i2.val) + 1 := by scalar_tac
    rw [‹o.val = _›, out1_post, t_post, hm, List.drop_eq_getElem_cons hi, List.take_succ_cons,
      i2_post]
    simp
  · have : tail.val - off.val - i.val = 0 := by scalar_tac
    simp [this]
termination_by tail.val - off.val - i.val
decreasing_by all_goals scalar_decr_tac

include law in
/-- `bag_tail` bags as `bagBackN` does. -/
@[step] theorem bag_tail.spec (l : Slice D) (i : Std.Usize) (inside : i.val < l.length) :
    bag_tail H nodes l i ⦃ d => d = bagBackN law l.val i.val inside ⦄ := by
  unfold bag_tail
  step*
  · rw [bagBackN, dif_neg (by scalar_tac), d_post]
  · rw [bagBackN, dif_pos (by scalar_tac), d_post, t_post, rest_post]
    simp [i1_post]
termination_by l.length - i.val
decreasing_by all_goals scalar_decr_tac

omit law ae in
@[step] theorem fold_count.spec (cut inactive : Std.Usize) :
    fold_count cut inactive ⦃ r => r.val = foldCountN cut.val inactive.val ⦄ := by
  unfold fold_count
  step*
  all_goals simp only [foldCountN]
  all_goals split_ifs <;> scalar_tac

/-- The index in a peak list of the peak at index `g` among the structure's peaks, minus `g`:
the leading accumulator stands for the first `f` peaks. -/
def offN (f : Nat) : Nat := if 0 < f then f - 1 else 0

/-- What `recut` returns for the peak list `l` whose leading accumulator stands for `f` peaks:
the entries for the peaks before `c` folded into one accumulator if `c` is positive, the entries
for the peaks from `c` up to `τ`, and the entries from `τ` on bagged into one. -/
noncomputable def recutN (l : List D) (f c τ : Nat) (acc : D) : List D :=
  (if 0 < c then [acc] else []) ++
    (l.drop (if 0 < c then c - offN f else 0)).take (τ - offN f - (if 0 < c then c - offN f else 0)) ++
    (if h : τ - offN f < l.length then [bagBackN law l (τ - offN f) h] else [])

set_option maxHeartbeats 2000000 in
include law in
theorem recut_pos (L : range.Listed D) (c τ : Std.Usize) (pos : 0 < c.val)
    (hf : L.folded.val ≤ c.val) (hc : c.val ≤ τ.val) (ne : L.list.val ≠ [])
    (fits : τ.val - offN L.folded.val ≤ L.list.length) (small : L.list.length ≤ 128) :
    recut H nodes L c τ ⦃ o => ∃ out acc, o = some out ∧
      some acc = foldFromN law L.list.val (L.list.val[0]'(by
        have := List.length_pos_of_ne_nil ne; omega)) 1 (c.val - offN L.folded.val) ∧
      out.val = recutN law L.list.val L.folded.val c.val τ.val acc ⦄ := by
  unfold recut
  have hlen := List.length_pos_of_ne_nil ne
  split
  all_goals step*
  all_goals try (split <;> step*)
  all_goals try (split <;> step*)
  all_goals try (have hout := congrArg List.length ‹out.val = _›)
  all_goals try (have hout1 := congrArg List.length ‹out1.val = _›)
  all_goals try simp only [deref_val, Slice.length, vec_length, len_val, List.length_append,
    List.length_take, List.length_drop, List.length_cons, List.length_nil] at *
  all_goals try simp at hout
  all_goals try simp at hout1
  all_goals first
    | ((try simp only [offN] at *); scalar_tac; done)
    | (exfalso; (try simp only [offN] at *); split_ifs at * <;> scalar_tac; done)
    | skip
  all_goals
    refine ⟨_, acc1, rfl, ?_, ?_⟩
  all_goals simp only [recutN, offN, if_pos pos] at *
  all_goals split_ifs at * <;> simp_all
  all_goals scalar_tac

set_option maxHeartbeats 2000000 in
include law in
theorem recut_zero (L : range.Listed D) (c τ : Std.Usize) (zero : c.val = 0)
    (hf : L.folded.val ≤ c.val) (hc : c.val ≤ τ.val) (ne : L.list.val ≠ [])
    (fits : τ.val - offN L.folded.val ≤ L.list.length) (small : L.list.length ≤ 128) (a : D) :
    recut H nodes L c τ ⦃ o => ∃ out, o = some out ∧
      out.val = recutN law L.list.val L.folded.val c.val τ.val a ⦄ := by
  unfold recut
  have hlen := List.length_pos_of_ne_nil ne
  split
  all_goals step*
  all_goals try (split <;> step*)
  all_goals try (split <;> step*)
  all_goals try (have hout := congrArg List.length ‹out.val = _›)
  all_goals try (have hout1 := congrArg List.length ‹out1.val = _›)
  all_goals try simp only [deref_val, Slice.length, vec_length, len_val, List.length_append,
    List.length_take, List.length_drop, List.length_cons, List.length_nil] at *
  all_goals try simp at hout
  all_goals try simp at hout1
  all_goals first
    | ((try simp only [offN] at *); scalar_tac; done)
    | (exfalso; (try simp only [offN] at *); split_ifs at * <;> scalar_tac; done)
    | skip
  all_goals
    refine ⟨_, rfl, ?_⟩
  all_goals simp only [recutN, offN, zero] at *
  all_goals split_ifs at * <;> simp_all
  all_goals scalar_tac

/-! ## Folding is unchanged by re-cutting -/

/-- F1: `foldFromN` reads only the entries it folds, so two lists that agree on them up to a
shift `d` fold alike. -/
theorem foldFromN_shift (l l' : List D) (d : Nat) :
    ∀ m i e acc, e - i = m → (∀ k, i ≤ k → k < e → l[k]? = l'[k + d]?) →
      foldFromN law l acc i e = foldFromN law l' acc (i + d) (e + d) := by
  intro m
  induction m with
  | zero =>
    intro i e acc hm _
    rw [foldFromN, if_pos (by omega), foldFromN, if_pos (by omega)]
  | succ m ih =>
    intro i e acc hm agree
    have hk := agree i (le_refl _) (by omega)
    rw [foldFromN, if_neg (by omega), foldFromN, if_neg (by omega)]
    by_cases hi : i < l.length
    · have hi' : i + d < l'.length := by
        by_contra h
        rw [List.getElem?_eq_getElem hi, List.getElem?_eq_none (by omega)] at hk
        cases hk
      rw [dif_pos hi, dif_pos hi']
      have : l[i] = l'[i + d] := by
        rw [List.getElem?_eq_getElem hi, List.getElem?_eq_getElem hi'] at hk
        exact Option.some.inj hk
      rw [this, show i + d + 1 = (i + 1) + d by omega]
      exact ih (i + 1) e _ (by omega) (fun k h1 h2 => agree k (by omega) h2)
    · have hi' : ¬i + d < l'.length := by
        intro h
        rw [List.getElem?_eq_none (by omega), List.getElem?_eq_getElem h] at hk
        cases hk
      rw [dif_neg hi, dif_neg hi']

/-- F2: a fold splits at any index between its ends. -/
theorem foldFromN_split (l : List D) :
    ∀ m i k e acc, k - i = m → i ≤ k → k ≤ e →
      foldFromN law l acc i e = match foldFromN law l acc i k with
        | none => none
        | some a => foldFromN law l a k e := by
  intro m
  induction m with
  | zero =>
    intro i k e acc hm h1 h2
    have : k = i := by omega
    subst this
    rw [show foldFromN law l acc k k = some acc by rw [foldFromN, if_pos (le_refl _)]]
  | succ m ih =>
    intro i k e acc hm h1 h2
    rw [foldFromN, if_neg (by omega), foldFromN, if_neg (by omega)]
    by_cases hi : i < l.length
    · rw [dif_pos hi, dif_pos hi]
      exact ih (i + 1) k e _ (by omega) (by omega) h2
    · rw [dif_neg hi, dif_neg hi]

/-- F3: a bag is unchanged when the list's tail is replaced by the bag of that tail, up to a
shift `d`. -/
theorem bagBackN_shift (l l' : List D) (d : Nat) (hlen : l.length - 1 + d < l'.length) :
    ∀ m i (hi : i < l.length) (hi' : i + d < l'.length), l.length - i = m →
      (∀ k (hk : k + 1 < l.length) (hk' : k + d < l'.length), i ≤ k → l[k] = l'[k + d]) →
      l[l.length - 1]'(by omega) = bagBackN law l' (l.length - 1 + d) hlen →
      bagBackN law l i hi = bagBackN law l' (i + d) hi' := by
  intro m
  induction m with
  | zero => intro i hi hi' hm; omega
  | succ m ih =>
    intro i hi hi' hm agree last
    by_cases hn : i + 1 < l.length
    · rw [bagBackN, dif_pos hn]
      have hn' : i + d + 1 < l'.length := by omega
      conv_rhs => rw [bagBackN, dif_pos hn']
      rw [agree i hn (by omega) (le_refl _)]
      congr 1
      have := ih (i + 1) hn (by omega) (by omega) (fun k a b c => agree k a b (by omega)) last
      rw [this]
      congr 1
      omega
    · have hlast : i = l.length - 1 := by omega
      subst hlast
      rw [bagBackN, dif_neg hn]
      exact last

omit law ae in
theorem offN_le (f : Nat) : offN f ≤ f := by simp only [offN]; split_ifs <;> omega

/-- The length of `recutN`. -/
theorem recutN_length (l : List D) (f c τ : Nat) (acc : D) (hfc : f ≤ c) (hcτ : c ≤ τ)
    (hτ : τ - offN f ≤ l.length) :
    (recutN law l f c τ acc).length = (if 0 < c then 1 else 0) +
      (τ - offN f - (if 0 < c then c - offN f else 0)) +
      (if τ - offN f < l.length then 1 else 0) := by
  have := offN_le f
  simp only [recutN]
  split_ifs <;> simp <;> omega

/-- The entries of `recutN` between the accumulators are the list's, shifted. -/
theorem recutN_get (l : List D) (f c τ : Nat) (acc : D) (hfc : f ≤ c) (hcτ : c ≤ τ)
    (hτ : τ - offN f ≤ l.length) (k : Nat)
    (lo : (if 0 < c then 1 else 0) ≤ k)
    (hi : k < (if 0 < c then 1 else 0) + (τ - offN f - (if 0 < c then c - offN f else 0))) :
    (recutN law l f c τ acc)[k]? =
      l[k - (if 0 < c then 1 else 0) + (if 0 < c then c - offN f else 0)]? := by
  have := offN_le f
  simp only [recutN]
  split_ifs at * <;> simp [List.getElem?_append, List.getElem?_take, List.getElem?_drop]
  all_goals first
    | omega
    | (rw [if_pos ⟨by omega, by omega⟩, if_pos (by omega)])
    | (obtain ⟨k', rfl⟩ : ∃ k', k = k' + 1 := ⟨k - 1, by omega⟩
       simp only [List.getElem?_cons_succ, List.getElem?_append, List.getElem?_take,
         List.getElem?_drop, List.length_take, List.length_drop]
       split_ifs <;> first | (exfalso; omega) | omega | (congr 1 <;> omega))

omit law ae in
/-- The entries folded oldest first, for `f ≤ I`. -/
theorem count_eq (f I : Nat) (h : f ≤ I) :
    (if foldCountN f I = 0 then 1 else foldCountN f I) = max I 1 - offN f := by
  unfold foldCountN offN
  by_cases hf : f = 0
  · subst hf
    simp only [↓reduceIte, Nat.lt_irrefl, Nat.sub_zero]
    rcases Nat.eq_zero_or_pos I with hI | hI
    · subst hI; simp
    · rw [if_neg (by omega), Nat.max_eq_left hI]
  · have hfp : 0 < f := Nat.pos_of_ne_zero hf
    simp only [hf, ↓reduceIte, hfp]
    by_cases hfI : f < I
    · simp only [hfI, ↓reduceIte]
      rw [if_neg (by omega), Nat.max_eq_left (by omega)]
      omega
    · simp only [hfI, ↓reduceIte]
      have : f = I := by omega
      subst this
      rw [if_neg (by omega), Nat.max_eq_left hfp]
      omega

omit law ae in
/-- The shift between a list and its re-cut, in terms of the entries folded oldest first. -/
theorem shift_eq (f c I : Nat) (hfc : f ≤ c) (hcI : c ≤ I) :
    max I 1 - offN c + (if 0 < c then c - offN f - 1 else 0) = max I 1 - offN f := by
  unfold offN
  by_cases hc : 0 < c
  · rw [Nat.max_eq_left (by omega)]
    simp only [hc, ↓reduceIte]
    split_ifs <;> omega
  · have : c = 0 := by omega
    subst this
    have : f = 0 := by omega
    subst this
    simp

theorem bagBackN_congr (l : List D) (i j : Nat) (e : i = j) (hi : i < l.length)
    (hj : j < l.length) : bagBackN law l i hi = bagBackN law l j hj := by
  subst e; rfl

/-- Re-cutting a peak list that folds to `fa` gives a list that folds to `fa`, when the cut stays
in the part folded oldest first and the trailing cut in the bagged part. -/
theorem recut_fold (l : List D) (f c τ I : Nat) (acc fa : D)
    (ne : l ≠ []) (hfc : f ≤ c) (hcτ : c < τ) (hτ : τ - offN f ≤ l.length)
    (hacc : ∀ h : 0 < l.length, 0 < c → some acc = foldFromN law l l[0] 1 (c - offN f))
    (bw : backwardF law = true → c ≤ I ∧ (τ - offN f = l.length ∨ max I 1 ≤ τ))
    (fw : backwardF law = false → τ - offN f = l.length)
    (h : foldPeaksN law l (foldCountN f I) = some fa) :
    foldPeaksN law (recutN law l f c τ acc) (foldCountN c I) = some fa := by
  have ho := offN_le f
  have hlen := recutN_length law l f c τ acc hfc hcτ.le hτ
  have hget := recutN_get law l f c τ acc hfc hcτ.le hτ
  have lpos : 0 < l.length := List.length_pos_iff.mpr ne
  -- The shift from the re-cut list's indices to the list's.
  have hoc : offN c = if 0 < c then c - 1 else 0 := rfl
  have hof : offN f = if 0 < f then f - 1 else 0 := rfl
  have hd0 : c = 0 → f = 0 := fun h => by omega
  generalize hout : recutN law l f c τ acc = out at hlen hget ⊢
  have outpos : 0 < out.length := by rw [hlen]; split_ifs <;> omega
  have out0 : out[0]'outpos = if 0 < c then acc else l[0] := by
    by_cases hc : 0 < c
    · have := congrArg (fun x => x[0]?) hout
      simp only [recutN, if_pos hc] at this
      rw [List.getElem?_eq_getElem outpos] at this
      rw [if_pos hc]
      simpa using this.symm
    · have hc0 : c = 0 := by omega
      have hof0 : offN f = 0 := by simp [offN, hd0 hc0]
      have := hget 0 (by simp [hc]) (by simp [hc, hof0]; omega)
      simp only [hc, ↓reduceIte, hof0, Nat.sub_zero, Nat.zero_add, Nat.add_zero] at this
      rw [if_neg hc]
      rw [List.getElem?_eq_getElem outpos, List.getElem?_eq_getElem lpos] at this
      exact Option.some.inj this
  have hoclt : 0 < c → offN f < c := fun hc => by simp only [offN]; split_ifs <;> omega
  -- E1: folds oldest first agree.
  have E1 : ∀ e, 1 ≤ e → e ≤ (if 0 < c then 1 else 0) +
      (τ - offN f - (if 0 < c then c - offN f else 0)) →
      foldFromN law out (out[0]'outpos) 1 e =
        foldFromN law l l[0] 1 (e + (if 0 < c then c - offN f - 1 else 0)) := by
    intro e h1 h2
    by_cases hc : 0 < c
    · have hlt := hoclt hc
      simp only [hc, ↓reduceIte] at h2 ⊢
      have sh := foldFromN_shift law out l (c - offN f - 1) (e - 1) 1 e (out[0]'outpos)
        (by omega) (fun k hk1 hk2 => by
          rw [hget k (by simp [hc]; omega) (by simp [hc]; omega)]
          simp only [hc, ↓reduceIte]
          congr 1
          omega)
      rw [sh, out0, if_pos hc]
      have sp := foldFromN_split law l (c - offN f - 1) 1 (c - offN f)
        (e + (c - offN f - 1)) l[0] (by omega) (by omega) (by omega)
      rw [sp, ← hacc lpos hc]
      congr 1
      omega
    · have hc0 : c = 0 := by omega
      have hof0 : offN f = 0 := by simp [offN, hd0 hc0]
      simp only [hc, ↓reduceIte, hof0, Nat.sub_zero, Nat.zero_add, Nat.add_zero] at h2 ⊢
      have sh := foldFromN_shift law out l 0 (e - 1) 1 e (out[0]'outpos)
        (by omega) (fun k hk1 hk2 => by
          rw [hget k (by simp [hc]) (by simp [hc, hof0]; omega)]
          simp [hc, hof0])
      rw [sh, out0, if_neg hc]
      simp
  -- The shift, the start of the middle entries, and their end.
  generalize hdd : (if 0 < c then c - offN f - 1 else 0) = dd at E1
  generalize hs0 : (if 0 < c then 1 else 0) = s0 at E1 hlen hget
  generalize hs : (if 0 < c then c - offN f else 0) = s at E1 hlen hget
  generalize hb : (if τ - offN f < l.length then 1 else 0) = b at hlen
  have hds : s0 + dd = s := by
    rw [← hs0, ← hdd, ← hs]; split_ifs with hc
    · have := hoclt hc; omega
    · rfl
  have hsτ : s ≤ τ - offN f := by
    rw [← hs]; split_ifs with hc
    · have := hoclt hc; omega
    · omega
  have hout_end : out.length + dd = τ - offN f + b := by omega
  -- E2: bags agree.
  have E2 : ∀ i (hi : i < out.length) (hi' : i + dd < l.length), s0 ≤ i →
      bagBackN law out i hi = bagBackN law l (i + dd) hi' := by
    intro i hi hi' hsi
    have hl1 : out.length - 1 + dd < l.length := by
      rw [← hb] at hout_end; split_ifs at hout_end <;> omega
    refine bagBackN_shift law out l dd hl1 (out.length - i) i hi hi' rfl ?_ ?_
    · intro k hk hk' hik
      have := hget k (by omega) (by rw [← hb] at hout_end; split_ifs at hout_end <;> omega)
      rw [show k - s0 + s = k + dd by omega, List.getElem?_eq_getElem (l := out) (by omega),
        List.getElem?_eq_getElem hk'] at this
      exact Option.some.inj this
    · have := congrArg (fun x => x[out.length - 1]?) hout
      simp only [recutN] at this
      rw [List.getElem?_eq_getElem (l := out) (by omega)] at this
      by_cases hbag : τ - offN f < l.length
      · have hb1 : b = 1 := by rw [← hb, if_pos hbag]
        rw [bagBackN_congr law l _ (τ - offN f) (by omega) hl1 hbag]
        have hx : out = (if 0 < c then [acc] else []) ++
            List.take (τ - offN f - (if 0 < c then c - offN f else 0))
              (List.drop (if 0 < c then c - offN f else 0) l) ++
            [bagBackN law l (τ - offN f) hbag] := by
          rw [← hout]; simp only [recutN, dif_pos hbag]
        subst hx
        simp
      · have hb0 : b = 0 := by rw [← hb, if_neg hbag]
        have := hget (out.length - 1) (by omega) (by omega)
        rw [List.getElem?_eq_getElem (l := out) (by omega),
          List.getElem?_eq_getElem (l := l) (by omega)] at this
        rw [Option.some.inj this, bagBackN, dif_neg (by omega)]
        congr 1
        omega
  -- Both folds, by bagging.
  have outne : out ≠ [] := List.ne_nil_of_length_pos outpos
  have hmid : out.length = s0 + (τ - offN f - s) + b := by omega
  unfold foldPeaksN at h ⊢
  rw [dif_neg ne] at h
  rw [dif_neg outne]
  simp only at h ⊢
  cases hbw : backwardF law
  · have hτl := fw hbw
    have hb0 : b = 0 := by rw [← hb, if_neg (by omega)]
    simp only [hbw, Bool.false_eq_true, ↓reduceIte] at h ⊢
    by_cases hpre : (if foldCountN f I = 0 then 1 else foldCountN f I) > l.length
    · rw [if_pos hpre] at h; cases h
    · rw [if_neg hpre] at h
      have hcount : ¬(if foldCountN c I = 0 then 1 else foldCountN c I) > out.length := by
        rw [← hs0, ← hs] at hmid
        simp only [foldCountN, offN] at *
        split_ifs at * <;> omega
      rw [if_neg hcount, E1 out.length (by omega) (by omega)]
      rw [show out.length + dd = l.length by omega]
      exact h
  · obtain ⟨hcI, hτb⟩ := bw hbw
    simp only [hbw, ↓reduceIte] at h ⊢
    have hpre := count_eq f I (by omega)
    have hpre' := count_eq c I hcI
    have hshift : max I 1 - offN c + dd = max I 1 - offN f := by
      rw [← hdd]; exact shift_eq f c I hfc hcI
    rw [hpre] at h
    rw [hpre']
    split at h
    · cases h
    · rename_i hle
      have hτle : max I 1 - offN f ≤ τ - offN f := by
        rcases hτb with e | e <;> omega
      have hge : 1 ≤ max I 1 - offN c := by simp only [offN, Nat.max_def]; split_ifs <;> omega
      rw [if_neg (by omega), E1 _ hge (by omega), hshift]
      cases hf : foldFromN law l l[0] 1 (max I 1 - offN f) with
      | none => rw [hf] at h; cases h
      | some a =>
        rw [hf] at h
        simp only at h ⊢
        by_cases hlt : max I 1 - offN f < l.length
        · rw [dif_pos hlt] at h
          have hlt' : max I 1 - offN c < out.length := by
            rw [← hb] at hmid; split_ifs at hmid <;> omega
          rw [dif_pos hlt', E2 _ hlt' (by omega) (by
            rw [← hs0]; split_ifs <;> omega)]
          rw [bagBackN_congr law l _ (max I 1 - offN f) hshift _ hlt]
          exact h
        · rw [dif_neg hlt] at h
          have hlt' : ¬max I 1 - offN c < out.length := by
            rw [← hb] at hmid; split_ifs at hmid <;> omega
          rw [dif_neg hlt']
          exact h

/-- A subtree that holds a location the proof opens is rebuilt from its children or its leaf. -/
theorem rebuildN_cover (s e : Nat) (els : List E) (sibs : List D) (p : Std.U64) (n f c loc : Nat)
    (hn : n < 64) (hs : s ≤ loc) (he : loc < e) (hf : f ≤ loc) (hl : loc < f + 2 ^ n) :
    rebuildN law ae s e els sibs p n f c =
      if n = 0 then
        (if h : f - s < els.length then some (leafF law p (elemF ae els[f - s]), c) else none)
      else if U64.max - f < 2 ^ (n - 1) then none
      else match rebuildN law ae s e els sibs (childrenN law p n).1 (n - 1) f c with
        | none => none
        | some (l, c1) =>
          match rebuildN law ae s e els sibs (childrenN law p n).2 (n - 1) (f + 2 ^ (n - 1)) c1 with
          | none => none
          | some (r, c2) => some (nodeF law p l r, c2) := by
  rw [rebuildN, if_neg (by omega), if_neg (by omega)]

end commonware_verification_merkle.spec
