module

public import CommonwareMerkle.MultiBase

/-! # Rebuilding the peaks of a multi-proof

Pure models of `rebuild_multi`, `child`, `multi_peaks`, `multi_list` and `multi_root` in
`storage/src/merkle/proof/multi.rs`, and the specs that the extracted functions compute them.
Checked; nothing here is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

/-- What `child` returns for a subtree at `p`: the proof's digest if no element is selected,
otherwise the rebuilt digest, which must also be the proof's if the sibling is selected. -/
noncomputable def pickN (inputs : multi.Multi E D) (p : Std.U64) (empty : Bool)
    (rebuilt : Option D) (sib : Bool) : Option D :=
  if empty then witnessN inputs p.val
  else match rebuilt with
    | none => none
    | some d =>
      if sib then
        match witnessN inputs p.val with
        | some w => if viewF law w = viewF law d then some d else none
        | none => none
      else some d

/-- `rebuild_multi` as a pure function. -/
noncomputable def rebuildMN (inputs : multi.Multi E D) (p : Std.U64) (n f lo hi : Nat) :
    Option D :=
  if h : 64 ≤ n ∨ hi ≤ lo ∨ inputs.elements.length < hi then none
  else if n = 0 then
    (if hi - lo ≠ 1 then none
      else some (leafF law p (elemF ae (inputs.elements.val[lo]'(by
        simp only [Slice.length] at h; omega)))))
  else if U64.max - f < 2 ^ (n - 1) then none
  else
    match pickN law inputs (childrenN law p n).1
        (decide (splitN inputs.locations.val lo hi (f + 2 ^ (n - 1)) ≤ lo))
        (rebuildMN inputs (childrenN law p n).1 (n - 1) f lo
          (splitN inputs.locations.val lo hi (f + 2 ^ (n - 1))))
        (decide (splitN inputs.locations.val lo hi (f + 2 ^ (n - 1)) < hi)) with
    | none => none
    | some l =>
      match pickN law inputs (childrenN law p n).2
          (decide (hi ≤ splitN inputs.locations.val lo hi (f + 2 ^ (n - 1))))
          (rebuildMN inputs (childrenN law p n).2 (n - 1) (f + 2 ^ (n - 1))
            (splitN inputs.locations.val lo hi (f + 2 ^ (n - 1))) hi)
          (decide (lo < splitN inputs.locations.val lo hi (f + 2 ^ (n - 1)))) with
      | none => none
      | some r => some (nodeF law p l r)
termination_by n
decreasing_by all_goals omega

/-- `child` as a pure function. -/
noncomputable def childMN (inputs : multi.Multi E D) (p : Std.U64) (n f lo hi : Nat)
    (sib : Bool) : Option D :=
  pickN law inputs p (decide (hi ≤ lo)) (rebuildMN law ae inputs p n f lo hi) sib

set_option maxHeartbeats 4000000 in
include law ae in
/-- `rebuild_multi` and `child` compute `rebuildMN` and `childMN`. -/
theorem multi_specs (n : Nat) :
    (∀ (p : Std.U64) (height : Std.U32) (first : Std.U64) (inputs : multi.Multi E D)
        (lo hi : Std.Usize), height.val = n →
      multi.rebuild_multi H AE A nodes p height first inputs lo hi ⦃ o =>
        o = rebuildMN law ae inputs p n first.val lo.val hi.val ⦄) ∧
    (∀ (p : Std.U64) (height : Std.U32) (first : Std.U64) (inputs : multi.Multi E D)
        (lo hi : Std.Usize) (sib : Bool), height.val = n →
      multi.child H AE A nodes p height first inputs lo hi sib ⦃ o =>
        o = childMN law ae inputs p n first.val lo.val hi.val sib ⦄) := by
  induction n using Nat.strong_induction_on with
  | _ n ih =>
  have hr : ∀ (p : Std.U64) (height : Std.U32) (first : Std.U64) (inputs : multi.Multi E D)
      (lo hi : Std.Usize), height.val = n →
      multi.rebuild_multi H AE A nodes p height first inputs lo hi ⦃ o =>
        o = rebuildMN law ae inputs p n first.val lo.val hi.val ⦄ := by
    intro p height first inputs lo hi hn
    subst hn
    unfold multi.rebuild_multi
    step*
    all_goals first
      | ((try simp only [u64_max_val, u64_rmax] at *); scalar_tac; done)
      | skip
    · rw [rebuildMN, dif_pos (by scalar_tac)]
    · rw [rebuildMN, dif_pos (by scalar_tac)]
    · rw [rebuildMN, dif_pos (by simp only [Slice.length]; scalar_tac)]
    · rw [rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac), if_pos (by simp),
        if_pos (by scalar_tac)]
    · rw [rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac), if_pos (by simp),
        if_neg (by scalar_tac)]
      rw [t1_post, s_post, t_post]
    · rw [rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac), if_neg (by scalar_tac),
        if_pos (by rw [← i1_post, ← half_post]; simp only [u64_max_val, u64_rmax] at *; scalar_tac)]
    have hlt : i1.val < height.val := by scalar_tac
    step with (ih i1.val hlt).2 left i1 first inputs lo mid (decide (mid < hi)) rfl
    have hh : height.val - 1 = i1.val := by scalar_tac
    have hc : childrenN law p height.val = (left, right) := by rw [childrenN_eq, left_post]
    have hm : splitN inputs.locations.val lo.val hi.val (first.val + 2 ^ (height.val - 1)) =
        mid.val := by rw [mid_post, i3_post, half_post, hh]
    have hR : rebuildMN law ae inputs p height.val first.val lo.val hi.val =
        match childMN law ae inputs left i1.val first.val lo.val mid.val (decide (mid < hi)) with
        | none => none
        | some l =>
          match childMN law ae inputs right i1.val i3.val mid.val hi.val (decide (lo < mid)) with
          | none => none
          | some r => some (nodeF law p l r) := by
      rw [rebuildMN, dif_neg (by simp only [Slice.length]; scalar_tac), if_neg (by scalar_tac),
        if_neg (by rw [hh, ← half_post]; simp only [u64_max_val, u64_rmax] at *; scalar_tac)]
      simp only [hc, hm, hh, childMN]
      have e3 : first.val + 2 ^ i1.val = i3.val := by rw [i3_post, half_post]
      rw [e3, ← mid_post]
      rfl
    rw [hR, ← o_post]
    cases o with
    | none => simp
    | some l =>
      simp only
      step with (ih i1.val hlt).2 right i1 i3 inputs mid hi (decide (lo < mid)) rfl
      rw [← o1_post]
      cases o1 with
      | none => simp
      | some r => step*
  refine ⟨hr, ?_⟩
  intro p height first inputs lo hi sib hn
  unfold multi.child
  split
  · step*
    simp only [childMN, pickN, decide_eq_true (show hi.val ≤ lo.val by scalar_tac), if_true]
    assumption
  · step with hr p height first inputs lo hi hn
    have he : decide (hi.val ≤ lo.val) = false := by simp; scalar_tac
    simp only [childMN, pickN, he, Bool.false_eq_true, if_false, ← o_post]
    cases o with
    | none => simp
    | some d =>
      simp only
      cases sib with
      | false => simp
      | true =>
        simp only [if_true]
        step*
        all_goals simp_all

include law ae in
@[step] theorem rebuild_multi.spec (p : Std.U64) (height : Std.U32) (first : Std.U64)
    (inputs : multi.Multi E D) (lo hi : Std.Usize) :
    multi.rebuild_multi H AE A nodes p height first inputs lo hi ⦃ o =>
      o = rebuildMN law ae inputs p height.val first.val lo.val hi.val ⦄ :=
  (multi_specs law ae height.val).1 p height first inputs lo hi rfl

include law ae in
@[step] theorem child.spec (p : Std.U64) (height : Std.U32) (first : Std.U64)
    (inputs : multi.Multi E D) (lo hi : Std.Usize) (sib : Bool) :
    multi.child H AE A nodes p height first inputs lo hi sib ⦃ o =>
      o = childMN law ae inputs p height.val first.val lo.val hi.val sib ⦄ :=
  (multi_specs law ae height.val).2 p height first inputs lo hi sib rfl

/-- `multi_peaks` as a pure function: the digests of `peaks[k..]`, the selected elements from
`lo` on going to the peaks that hold them. -/
noncomputable def multiPeaksN (inputs : multi.Multi E D) (peaks : List element.Peak)
    (k lo : Nat) : Option (List D) :=
  if h : peaks.length ≤ k then (if lo = inputs.locations.length then some [] else none)
  else
    match childMN law ae inputs peaks[k].position peaks[k].height.val peaks[k].start.val lo
        (splitN inputs.locations.val lo inputs.locations.length
          (peaks[k].start.val + 2 ^ peaks[k].height.val))
        (decide (splitN inputs.locations.val lo inputs.locations.length
          (peaks[k].start.val + 2 ^ peaks[k].height.val) - lo ≠ inputs.locations.length)) with
    | none => none
    | some d =>
      match multiPeaksN inputs peaks (k + 1)
          (splitN inputs.locations.val lo inputs.locations.length
            (peaks[k].start.val + 2 ^ peaks[k].height.val)) with
      | none => none
      | some ds => some (d :: ds)
termination_by peaks.length - k
decreasing_by omega

omit law ae in
/-- `splitN` stays within `lo` and `hi`, on any list. -/
theorem multiPeaks_splitN_bounds (l : List Std.U64) (lo hi b : Nat) (le : lo ≤ hi) :
    lo ≤ splitN l lo hi b ∧ splitN l lo hi b ≤ hi := by
  induction hn : hi - lo using Nat.strong_induction_on generalizing lo hi with
  | _ n ih =>
    rw [splitN]
    split_ifs with h1 h2
    · have := ih (hi - (lo + (hi - lo) / 2 + 1)) (by omega) (lo + (hi - lo) / 2 + 1) hi (by omega) rfl
      omega
    · have := ih ((lo + (hi - lo) / 2) - lo) (by omega) lo (lo + (hi - lo) / 2) (by omega) rfl
      omega
    · omega

omit law ae in
/-- The head of a valid list of peaks. -/
theorem validFrom_head (peaks : List element.Peak) (k x n : Nat) (hk : k < peaks.length)
    (v : ValidFrom (peaks.drop k) x n) :
    peaks[k].start.val = x ∧ peaks[k].height.val < 64 ∧ x + 2 ^ peaks[k].height.val ≤ U64.max ∧
      ValidFrom (peaks.drop (k + 1)) (x + 2 ^ peaks[k].height.val) n := by
  rw [List.drop_eq_getElem_cons hk] at v
  simpa only [ValidFrom] using v

include law ae in
theorem multiPeaksN_nil (inputs : multi.Multi E D) (peaks : List element.Peak) (k lo : Nat)
    (h : peaks.length ≤ k) :
    multiPeaksN law ae inputs peaks k lo =
      if lo = inputs.locations.length then some [] else none := by
  rw [multiPeaksN, dif_pos h]

include law ae in
theorem multiPeaksN_succ (inputs : multi.Multi E D) (peaks : List element.Peak) (k lo : Nat)
    (hk : k < peaks.length) (peak : element.Peak) (hp : peaks[k] = peak) (hi : Nat)
    (hhi : hi = splitN inputs.locations.val lo inputs.locations.length
      (peak.start.val + 2 ^ peak.height.val))
    (b : Bool) (hb : b = true ↔ hi - lo ≠ inputs.locations.length) :
    multiPeaksN law ae inputs peaks k lo =
      match childMN law ae inputs peak.position peak.height.val peak.start.val lo hi b with
      | none => none
      | some d =>
        match multiPeaksN law ae inputs peaks (k + 1) hi with
        | none => none
        | some ds => some (d :: ds) := by
  have hb' : b = decide (hi - lo ≠ inputs.locations.length) := by
    rw [Bool.eq_iff_iff, decide_eq_true_eq]; exact hb
  subst hp hhi hb'
  rw [multiPeaksN, dif_neg (by omega)]

include law ae in
/-- `multi_peaks` over valid peaks computes `multiPeaksN` and appends its digests. -/
@[step] theorem multi_peaks.spec (peaks : Slice element.Peak) (k : Std.Usize)
    (inputs : multi.Multi E D) (lo : Std.Usize) (list : alloc.vec.Vec D) (x n : Nat)
    (valid : ValidFrom (peaks.val.drop k.val) x n) (small : peaks.length ≤ 64)
    (room : list.length + (peaks.length - k.val) ≤ 64)
    (hlo : lo.val ≤ inputs.locations.length) :
    multi.multi_peaks H AE A nodes peaks k inputs lo list ⦃ r =>
      match multiPeaksN law ae inputs peaks.val k.val lo.val with
      | some ds => r.1 = true ∧ r.2.val = list.val ++ ds
      | none => r.1 = false ⦄ := by
  unfold multi.multi_peaks
  step*
  · exact x + 2 ^ peak.height.val
  · exact n
  · -- no peaks left
    rw [multiPeaksN_nil law ae inputs peaks.val k.val lo.val (by scalar_tac)]
    have e : (lo = inputs.locations.len) ↔ lo.val = inputs.locations.length := by
      constructor
      · intro h; rw [h]; simp
      · intro h; exact UScalar.eq_of_val_eq (by simpa using h)
    split_ifs with h
    · simp [e.mpr h]
    · simp [e, h]
  · -- bound
    have hk : k.val < peaks.val.length := by scalar_tac
    have hv := validFrom_head peaks.val k.val x n hk valid
    rw [peak_post]; exact hv.2.1
  · -- hmax
    have hk : k.val < peaks.val.length := by scalar_tac
    have hv := validFrom_head peaks.val k.val x n hk valid
    rw [i1_post, peak_post]; omega
  · -- lo <= hi
    have := (multiPeaks_splitN_bounds inputs.locations.val lo.val inputs.locations.length
      «end».val (by simpa using hlo)).1
    scalar_tac
  · -- the peak has no digest
    have hk : k.val < peaks.val.length := by scalar_tac
    have hb : (i2 != inputs.locations.len) = true ↔ hi.val - lo.val ≠ inputs.locations.length := by
      simp only [bne_iff_ne, ne_eq]
      constructor
      · intro h h2; apply h; apply UScalar.eq_of_val_eq; scalar_tac
      · intro h h2; apply h; have := congrArg UScalar.val h2; rw [Slice.len_val] at this; omega
    have hstep := multiPeaksN_succ law ae inputs peaks.val k.val lo.val hk peak peak_post.symm
      hi.val (by rw [hi_post, end_post, i1_post, Slice.len_val]) (i2 != inputs.locations.len) hb
    rw [hstep, ← o_post, ‹o = none›]
    simp
  · -- valid
    have hk : k.val < peaks.val.length := by scalar_tac
    have hv := validFrom_head peaks.val k.val x n hk valid
    rw [i3_post, peak_post]; exact hv.2.2.2
  · -- room
    have hk : k.val < peaks.val.length := by scalar_tac
    have : list1.length = list.length + 1 := by rw [vec_length, vec_length, list1_post]; simp
    scalar_tac
  · -- hi <= count
    have := (multiPeaks_splitN_bounds inputs.locations.val lo.val inputs.locations.length
      «end».val (by simpa using hlo)).2
    scalar_tac
  · have hk : k.val < peaks.val.length := by scalar_tac
    have hb : (i2 != inputs.locations.len) = true ↔ hi.val - lo.val ≠ inputs.locations.length := by
      simp only [bne_iff_ne, ne_eq]
      constructor
      · intro h h2; apply h; apply UScalar.eq_of_val_eq; scalar_tac
      · intro h h2; apply h; have := congrArg UScalar.val h2; rw [Slice.len_val] at this; omega
    have hstep := multiPeaksN_succ law ae inputs peaks.val k.val lo.val hk peak peak_post.symm
      hi.val (by rw [hi_post, end_post, i1_post, Slice.len_val]) (i2 != inputs.locations.len) hb
    rw [hstep, ← o_post, ‹o = some digest›]
    simp only
    rw [← i3_post]
    cases hm : multiPeaksN law ae inputs peaks.val i3.val hi.val with
    | none => simp only [hm] at r_post ⊢; exact r_post
    | some ds =>
      simp only [hm] at r_post ⊢
      refine ⟨r_post.1, ?_⟩
      rw [r_post.2, list1_post]
      simp
termination_by peaks.length - k.val
decreasing_by all_goals scalar_decr_tac

open Classical in
/-- `multi_list` as a pure function. -/
noncomputable def multiListN (leaves : Std.U64) (inputs : multi.Multi E D) : Option (List D) :=
  if inputs.locations.length = 0 ∨ inputs.locations.length ≠ inputs.elements.length ∨
      inputs.positions.length ≠ inputs.digests.length ∨ ¬AscFrom inputs.locations.val 0 ∨
      ¬AscFrom inputs.positions.val 0 then none
  else match peaksF law leaves with
    | none => none
    | some peaks =>
      if peaks.length ≤ 64 ∧ ValidFrom peaks.val 0 leaves.val then
        multiPeaksN law ae inputs peaks.val 0 0
      else none

theorem slice_len_zero {α : Type _} (s : Slice α) : s.len = 0#usize ↔ s.length = 0 := by
  constructor
  · intro h
    have := congrArg UScalar.val h
    rw [Slice.len_val] at this
    simpa using this
  · intro h
    apply UScalar.eq_of_val_eq
    rw [Slice.len_val, h]
    rfl

theorem slice_len_bne {α β : Type _} (s : Slice α) (t : Slice β) :
    (s.len != t.len) = true ↔ s.length ≠ t.length := by
  simp only [bne_iff_ne, ne_eq]
  constructor
  · intro h h2
    apply h
    apply UScalar.eq_of_val_eq
    rw [Slice.len_val, Slice.len_val, h2]
  · intro h h2
    apply h
    have := congrArg UScalar.val h2
    rw [Slice.len_val, Slice.len_val] at this
    exact this

open Classical in
include law ae in
theorem multiListN_eq (leaves : Std.U64) (inputs : multi.Multi E D)
    (h0 : inputs.locations.length ≠ 0) (h1 : inputs.locations.length = inputs.elements.length)
    (h2 : inputs.positions.length = inputs.digests.length)
    (h3 : AscFrom inputs.locations.val 0) (h4 : AscFrom inputs.positions.val 0) :
    multiListN law ae leaves inputs =
      match peaksF law leaves with
      | none => none
      | some peaks =>
        if peaks.length ≤ 64 ∧ ValidFrom peaks.val 0 leaves.val then
          multiPeaksN law ae inputs peaks.val 0 0
        else none := by
  rw [multiListN, if_neg]
  rintro (h | h | h | h | h)
  · exact h0 h
  · exact h h1
  · exact h h2
  · exact h h3
  · exact h h4

open Classical in
include law ae in
theorem multiListN_eq' (leaves : Std.U64) (inputs : multi.Multi E D) {b b1 : Bool}
    (hz : ¬inputs.locations.len = 0#usize)
    (hne1 : ¬(inputs.locations.len != inputs.elements.len) = true)
    (hne2 : ¬(inputs.positions.len != inputs.digests.len) = true)
    (hb : b = true ↔ AscFrom inputs.locations.val 0)
    (hb1 : b1 = true ↔ AscFrom inputs.positions.val 0) (hbt : b = true) (hb1t : b1 = true) :
    multiListN law ae leaves inputs =
      match peaksF law leaves with
      | none => none
      | some peaks =>
        if peaks.length ≤ 64 ∧ ValidFrom peaks.val 0 leaves.val then
          multiPeaksN law ae inputs peaks.val 0 0
        else none :=
  multiListN_eq law ae leaves inputs (fun h => hz ((slice_len_zero _).mpr h))
    (by by_contra h; exact hne1 ((slice_len_bne _ _).mpr h))
    (by by_contra h; exact hne2 ((slice_len_bne _ _).mpr h)) (hb.mp hbt) (hb1.mp hb1t)

include law ae in
@[step] theorem multi_list.spec (leaves : Std.U64) (inputs : multi.Multi E D) :
    multi.multi_list H AE A nodes leaves inputs ⦃ o =>
      o.map (fun l => l.val) = multiListN law ae leaves inputs ⦄ := by
  unfold multi.multi_list
  step*
  · exact 0
  · exact leaves.val
  · -- no selected locations
    show none = _
    rw [multiListN, if_pos (Or.inl ((slice_len_zero _).mp ‹_›))]
  · -- locations and elements differ in number
    show none = _
    rw [multiListN, if_pos (Or.inr (Or.inl ((slice_len_bne _ _).mp ‹_›)))]
  · -- positions and digests differ in number
    show none = _
    rw [multiListN, if_pos (Or.inr (Or.inr (Or.inl ((slice_len_bne _ _).mp ‹_›))))]
  · -- no peaks
    show none = _
    rw [multiListN_eq' law ae leaves inputs ‹_› ‹_› ‹_› b_post b1_post ‹_› ‹_›, ← o_post,
      ‹o = none›]
    try rfl
  · -- too many peaks
    show none = _
    rw [multiListN_eq' law ae leaves inputs ‹_› ‹_› ‹_› b_post b1_post ‹_› ‹_›, ← o_post,
      ‹o = some peaks›]
    simp only
    rw [if_neg]
    intro h
    have e := len_val peaks
    have := ‹peaks.len > 64#usize›
    have h64 : peaks.val.length ≤ 64 := h.1
    scalar_tac
  · -- valid
    simpa using b2_post.mp ‹b2 = true›
  · -- small
    simp only [Slice.length, deref_val]
    have e := len_val peaks
    have := ‹¬peaks.len > 64#usize›
    scalar_tac
  · -- room
    simp only [vec_length, Slice.length, deref_val]
    simp [alloc.vec.Vec.new]
    have e := len_val peaks
    have := ‹¬peaks.len > 64#usize›
    scalar_tac
  · -- the list
    have h64 : peaks.val.length ≤ 64 := by
      have e := len_val peaks
      have := ‹¬peaks.len > 64#usize›
      scalar_tac
    have hv : ValidFrom peaks.val 0 leaves.val := by
      simpa [deref_val] using b2_post.mp ‹b2 = true›
    rw [multiListN_eq' law ae leaves inputs ‹_› ‹_› ‹_› b_post b1_post ‹_› ‹_›, ← o_post,
      ‹o = some peaks›]
    simp only
    rw [if_pos (show peaks.length ≤ 64 ∧ ValidFrom peaks.val 0 leaves.val from ⟨h64, hv⟩)]
    simp only [deref_val] at b3_post
    cases hm : multiPeaksN law ae inputs peaks.val 0 0 with
    | none =>
      simp only [hm] at b3_post
      simp [b3_post]
    | some ds =>
      simp only [hm] at b3_post
      simp [b3_post.1, b3_post.2, alloc.vec.Vec.new]
  · -- peaks are not valid
    show none = _
    rw [multiListN_eq' law ae leaves inputs ‹_› ‹_› ‹_› b_post b1_post ‹_› ‹_›, ← o_post,
      ‹o = some peaks›]
    simp only
    rw [if_neg]
    intro h
    apply ‹¬b2 = true›
    apply b2_post.mpr
    simpa [deref_val] using h.2
  · -- positions are not ascending
    show none = _
    rw [multiListN, if_pos (Or.inr (Or.inr (Or.inr (Or.inr
      (fun h => ‹¬b1 = true› (b1_post.mpr h))))))]
  · -- locations are not ascending
    show none = _
    rw [multiListN, if_pos (Or.inr (Or.inr (Or.inr (Or.inl
      (fun h => ‹¬b = true› (b_post.mpr h))))))]

include law ae in
@[step] theorem multi_root.spec (leaves : Std.U64) (inactive : Std.Usize)
    (inputs : multi.Multi E D) :
    multi.multi_root H AE A nodes leaves inactive inputs ⦃ o =>
      o = (multiListN law ae leaves inputs).bind (fun l =>
        (foldPeaksN law l inactive.val).map (commitF law leaves inactive)) ⦄ := by
  unfold multi.multi_root
  step*
  · rw [← o_post, ‹o = none›]
    rfl
  · rw [← o_post, ‹o = some list›]
    simp only [Option.map_some, Option.bind_some]
    rw [deref_val] at o1_post
    rw [← o1_post, ‹o1 = none›]
    rfl
  · rw [← o_post, ‹o = some list›]
    simp only [Option.map_some, Option.bind_some]
    rw [deref_val] at o1_post
    rw [← o1_post, ‹o1 = some folded›, t_post]
    rfl

end commonware_verification_merkle.spec
