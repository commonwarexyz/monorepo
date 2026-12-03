module

public import CommonwareMerkle.RangeClaim

/-! # `single_range` returns `true`

A range proof of one element that production's `range_root` accepts gives the same root under
`root_digest` over `Ranged`, whose layout is production's `single_layout`. The range proof's
single overlapping peak is rebuilt from the same siblings as the single-element opening reads, and
its peak list is the single-element peak list. Checked; nothing here is trusted.
-/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

/-- The `Nodes` of `Ranged`. -/
abbrev RangedH (H : element.Nodes N D) : element.Nodes (Ranged N) D :=
  Ranged.Insts.Commonware_verification_merkleElementNodes H

/-! ## `Ranged` is lawful -/

section Lawful

variable (law : Lawful H A nodes)

include law in
/-- `single_layout` returns. -/
theorem single_layout_ok (n : Std.U64) (i : Std.Usize) (l : Std.U64) :
    ∃ o, range.single_layout H nodes n i l = ok o := by
  have key : range.single_layout H nodes n i l ⦃ _ => True ⦄ := by
    unfold range.single_layout
    step*
    obtain ⟨hfl, hle, hin, hb, hne, hmid, hend, hfold, hlist⟩ := o1_post layout ‹_›
    have hlen : peaks.deref.length = peaks.length := by simp [alloc.vec.Vec.deref, Slice.length]
    have h64 : peaks.length ≤ 64 := by scalar_tac
    rw [hlen] at hle hlist
    have hl : peaks.len.val = peaks.length := by simp
    have hf : layout.folded.val ≤ layout.first.val := by
      rw [hfold]; split <;> omega
    have hla : layout.listed_after.val ≤ peaks.length := by
      rw [hlist]; split <;> omega
    clear o1_post hb hne hmid hend b_post o_post
    split
    all_goals step*
    all_goals try (split <;> step*)
    all_goals try (split <;> step*)
    all_goals try (split <;> step*)
  obtain ⟨o, ho, -⟩ := spec_exists key
  exact ⟨o, ho⟩

include law in
/-- `Ranged` over lawful nodes is lawful. -/
theorem rangedLaw : Lawful (RangedH H) A ⟨nodes⟩ where
  children_ok p h := law.children_ok p h
  leaf_ok p e := law.leaf_ok p e
  node_ok p a b := law.node_ok p a b
  layout_ok n i l := single_layout_ok law n i l
  fold_ok a b := law.fold_ok a b
  commit_ok n i f := law.commit_ok n i f
  backward_ok := law.backward_ok
  peaks_ok n := law.peaks_ok n
  as_ref_ok d := law.as_ref_ok d

/-- `Ranged` lays out by `single_layout`. -/
theorem layoutF_ranged (n : Std.U64) (i : Std.Usize) (l : Std.U64) (o : Option element.Layout)
    (h : range.single_layout H nodes n i l = ok o) : layoutF (rangedLaw law) n i l = o := by
  have hc : (RangedH H).layout ⟨nodes⟩ n i l = ok (layoutF (rangedLaw law) n i l) :=
    Classical.choose_spec ((rangedLaw law).layout_ok n i l)
  have e : (RangedH H).layout ⟨nodes⟩ n i l = range.single_layout H nodes n i l := rfl
  rw [e, h] at hc
  simpa using hc.symm

/-- `Ranged` rebuilds an opening as `nodes` do. -/
theorem reconN_ranged : reconN (rangedLaw law) = reconN law := by
  have hleaf : leafF (rangedLaw law) = leafF law := rfl
  have hnode : nodeF (rangedLaw law) = nodeF law := rfl
  have hchildren : childrenN (rangedLaw law) = childrenN law := by
    funext p n
    unfold childrenN
    rfl
  funext e s p n
  induction n generalizing p with
  | zero => funext o c; simp [reconN, hleaf]
  | succ n ih =>
    funext o c
    simp only [reconN, hnode, hchildren, ih]

/-- `Ranged` folds peaks as `nodes` do. -/
theorem foldPeaksN_ranged : foldPeaksN (rangedLaw law) = foldPeaksN law := by
  have hfold : foldF (rangedLaw law) = foldF law := rfl
  have hback : backwardF (rangedLaw law) = backwardF law := rfl
  have hbag : bagBackN (rangedLaw law) = bagBackN law := by
    funext l i h
    fun_induction bagBackN (rangedLaw law) l i h with
    | case1 i h h1 ih =>
      rw [ih, hfold]
      conv_rhs => rw [bagBackN, dite_eq_left_of_eq_true (eq_true h1)]
    | case2 i h h1 =>
      conv_rhs => rw [bagBackN, dite_eq_right_of_eq_false (eq_false h1)]
  have hfrom : foldFromN (rangedLaw law) = foldFromN law := by
    funext l acc i e
    fun_induction foldFromN (rangedLaw law) l acc i e
    · rename_i acc i h
      conv_rhs => rw [foldFromN]
      simp [h]
    · rename_i acc i h h1 ih
      rw [ih, hfold]
      conv_rhs => rw [foldFromN]
      simp [h, h1]
    · rename_i acc i h h1
      conv_rhs => rw [foldFromN]
      simp [h, h1]
  funext l t
  simp only [foldPeaksN, hback, hbag, hfrom, hfold]

/-- `Ranged` commits as `nodes` do. -/
theorem commitF_ranged : commitF (rangedLaw law) = commitF law := rfl

end Lawful

/-! ## `root_digest` accepts every opening its layout reads -/

section Complete

variable (law : Lawful H A nodes)

include law in
/-- `root_digest` returns the committed fold of an opening that its layout reads. -/
theorem root_digest_ok (n : Std.U64) (i : Std.Usize) (location : Std.U64) (e : Slice Std.U8)
    (digests : Slice D) (l : element.Layout) (peak f : D) (inside : location.val < n.val)
    (room : digests.length < Usize.max) (hl : layoutF law n i location = some l)
    (opens : Opens law l location e digests peak)
    (hf : foldPeaksN law (peakListN l digests.val peak) l.to_fold.val = some f) :
    element.root_digest H nodes n i location e digests = ok (.Ok (commitF law n i f)) := by
  have key : element.root_digest H nodes n i location e digests ⦃ r =>
      r = .Ok (commitF law n i f) ⦄ := by
    unfold element.root_digest
    step*
    all_goals
      obtain rfl : layout = l := Option.some.inj (‹o = some layout›.symm.trans (o_post.trans hl))
      subst ‹r = core.result.Result.Ok peaks›
      obtain ⟨peak', opens', hp⟩ := r_post
      obtain rfl := opens_unique law opens opens'
      have hd : (alloc.vec.Vec.deref peaks).val = peakListN layout digests.val peak := by
        simp [alloc.vec.Vec.deref, hp]
      rw [hd, hf] at o1_post
    · rw [‹o1 = none›] at o1_post
      exact absurd o1_post (by simp)
    · rw [‹o1 = some folded›] at o1_post
      obtain rfl := Option.some.inj o1_post
      rw [t_post]
  obtain ⟨r, hr, hp⟩ := spec_exists key
  rw [hr, hp]

end Complete

/-! ## A range of one location -/

section One

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

omit law in
/-- Over valid peaks, exactly one peak overlaps a range of one location: the first that does
not end before it. -/
theorem one_overlap (peaks : List element.Peak) (n s : Nat) (v : ValidFrom peaks 0 n)
    (first last : Nat) (hfl : first < last) (hl : last ≤ peaks.length)
    (hne : ∀ h : first < peaks.length, ¬EndsBefore peaks[first] s)
    (hmid : ∀ j (h : j < peaks.length), first ≤ j → j < last → peaks[j].start.val < s + 1) :
    last = first + 1 ∧
      ∃ h : first < peaks.length, peaks[first].height.val < 64 ∧ peaks[first].start.val ≤ s ∧
        s - peaks[first].start.val < 2 ^ peaks[first].height.val ∧
        peaks[first].start.val + 2 ^ peaks[first].height.val ≤ U64.max := by
  have hmax : ∀ (ps : List element.Peak) (x n : Nat), ValidFrom ps x n →
      ∀ j (h : j < ps.length), ps[j].start.val + 2 ^ ps[j].height.val ≤ U64.max := by
    intro ps
    induction ps with
    | nil => intro x n _ j h; simp at h
    | cons p ps ih =>
      intro x n hv j hj
      simp only [ValidFrom] at hv
      cases j with
      | zero =>
        simp only [List.getElem_cons_zero]
        omega
      | succ j =>
        simp only [List.getElem_cons_succ]
        exact ih _ n hv.2.2.2 j (by simpa using hj)
  have hf : first < peaks.length := by omega
  have hnf := hne hf
  have hmf := hmid first hf (Nat.le_refl _) hfl
  have hg := validFrom_get peaks 0 n v first hf
  have hx := hmax peaks 0 n v first hf
  have hh := hg.2.1
  have hlt : s - peaks[first].start.val < 2 ^ peaks[first].height.val := by
    by_contra hc
    exact hnf ⟨hh, by omega, by omega⟩
  have hl1 : last = first + 1 := by
    by_contra hc
    have hf1 : first + 1 < peaks.length := by omega
    have hm1 := hmid (first + 1) hf1 (by omega) (by omega)
    have hmono := validFrom_mono peaks 0 n v first (first + 1) hf hf1 (by omega)
    omega
  exact ⟨hl1, hf, hh, by omega, hlt, hx⟩

omit law in
/-- A rebuild of an opening never moves the cursor back. -/
theorem reconN_cursor_ge (law : Lawful H A nodes) (e : Slice Std.U8) (s : List D) (n : Nat) :
    ∀ p o c d c', reconN law e s p n o c = some (d, c') → c ≤ c' := by
  induction n with
  | zero =>
    intro p o c d c' h
    simp only [reconN, Option.some.injEq, Prod.mk.injEq] at h
    omega
  | succ n ih =>
    intro p o c d c' h
    simp only [reconN] at h
    split_ifs at h with h1 h2
    · rcases hr : reconN law e s (childrenN law p (n + 1)).1 n o c with _ | ⟨d1, c1⟩
      · rw [hr] at h; simp at h
      · rw [hr] at h
        have := ih _ _ _ _ _ hr
        simp only at h
        split_ifs at h with h3
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        omega
    · rcases hr : reconN law e s (childrenN law p (n + 1)).2 n (o - 2 ^ n) (c + 1) with _ | ⟨d1, c1⟩
      · rw [hr] at h; simp at h
      · rw [hr] at h
        have := ih _ _ _ _ _ hr
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        omega

include law ae in
/-- The range rebuild of a subtree holding the one location `s` reads the siblings that the
single-element opening of `s` reads, from `h` digests on. -/
theorem rebuildN_one (x : E) (l : List D) (h : Nat) (p : Std.U64) (n f c s : Nat)
    (hfs : f ≤ s) (hs : s - f < 2 ^ n) (hn : n < 64) (room : f + 2 ^ n ≤ U64.max) :
    rebuildN law ae s (s + 1) [x] (l.drop h) p n f c =
      (reconN law (elemF ae x) l p n (s - f) (c + h)).map (fun r => (r.1, r.2 - h)) := by
  induction n generalizing p f c with
  | zero =>
    have hf : f = s := by simp at hs; omega
    subst hf
    rw [rebuildN]
    simp [reconN]
  | succ m ih =>
    have hm : m < 64 := by omega
    have hpow : 2 ^ (m + 1) = 2 * 2 ^ m := by rw [Nat.pow_succ]; omega
    have h1 : ¬64 ≤ m + 1 := by omega
    have h2 : ¬(s + 1 ≤ f ∨ (f < s ∧ 2 ^ (m + 1) ≤ s - f)) := by omega
    have h3 : ¬m + 1 = 0 := by omega
    have h4 : ¬U64.max - f < 2 ^ m := by omega
    rw [rebuildN]
    simp only [h1, h2, h3, h4, ↓reduceIte, Nat.add_sub_cancel]
    simp only [reconN]
    by_cases hl : s - f < 2 ^ m
    · simp only [hl, ↓reduceIte]
      rw [ih (childrenN law p (m + 1)).1 f c hfs hl hm (by omega)]
      rcases hr : reconN law (elemF ae x) l (childrenN law p (m + 1)).1 m (s - f) (c + h) with
        _ | ⟨d1, c1⟩
      · simp only [Option.map]
      · have hge := reconN_cursor_ge law _ _ _ _ _ _ _ _ hr
        have hout : rebuildN law ae s (s + 1) [x] (List.drop h l) (childrenN law p (m + 1)).2 m
            (f + 2 ^ m) (c1 - h) =
            if hc : c1 - h < (List.drop h l).length then
              some ((List.drop h l)[c1 - h], c1 - h + 1) else none := by
          rw [rebuildN]
          have e1 : ¬64 ≤ m := by omega
          have e2 : s + 1 ≤ f + 2 ^ m ∨ (f + 2 ^ m < s ∧ 2 ^ m ≤ s - (f + 2 ^ m)) := Or.inl (by omega)
          simp only [e1, e2, ↓reduceIte]
        simp only [Option.map]
        rw [hout]
        by_cases hc : c1 < l.length
        · have hc' : c1 - h < (List.drop h l).length := by simp only [List.length_drop]; omega
          simp only [hc, hc', ↓reduceDIte]
          have hidx : h + (c1 - h) = c1 := by omega
          simp only [Option.map, List.getElem_drop, hidx]
          congr 2
          omega
        · have hc' : ¬c1 - h < (List.drop h l).length := by simp only [List.length_drop]; omega
          simp only [hc, hc', ↓reduceDIte]
    · have hlt : f < s := by omega
      have hout : rebuildN law ae s (s + 1) [x] (List.drop h l) (childrenN law p (m + 1)).1 m f c =
          if hc : c < (List.drop h l).length then some ((List.drop h l)[c], c + 1) else none := by
        rw [rebuildN]
        have e1 : ¬64 ≤ m := by omega
        have e2 : s + 1 ≤ f ∨ (f < s ∧ 2 ^ m ≤ s - f) := Or.inr ⟨hlt, by omega⟩
        simp only [e1, e2, ↓reduceIte]
      simp only [hl, ↓reduceIte]
      rw [hout]
      by_cases hc : c + h < l.length
      · have hc' : c < (List.drop h l).length := by simp only [List.length_drop]; omega
        simp only [hc, hc', ↓reduceDIte]
        have hih := ih (childrenN law p (m + 1)).2 (f + 2 ^ m) (c + 1) (by omega) (by omega) hm
          (by omega)
        rw [show s - (f + 2 ^ m) = s - f - 2 ^ m by omega,
          show c + 1 + h = c + h + 1 by omega] at hih
        rw [hih]
        have hidx : h + c = c + h := by omega
        rcases hr : reconN law (elemF ae x) l (childrenN law p (m + 1)).2 m (s - f - 2 ^ m)
          (c + h + 1) with _ | ⟨d1, c1⟩
        · simp only [Option.map]
        · simp only [Option.map, List.getElem_drop, hidx]
      · have hc' : ¬c < (List.drop h l).length := by simp only [List.length_drop]; omega
        simp only [hc, hc', ↓reduceDIte]
        rfl

include law ae in
/-- `rebuildPeaksN` over one peak rebuilds that peak. -/
theorem rebuildPeaksN_one (s e : Nat) (els : List E) (sibs : List D)
    (peaks : List element.Peak) (k c : Nat) (hk : k < peaks.length) :
    rebuildPeaksN law ae s e els sibs peaks k (k + 1) c =
      (rebuildN law ae s e els sibs peaks[k].position peaks[k].height.val peaks[k].start.val
        c).map (fun r => ([r.1], r.2)) := by
  rw [rebuildPeaksN]
  have hk' : ¬(k ≥ k + 1 ∨ k ≥ peaks.length) := by omega
  simp only [hk', ↓reduceDIte]
  rcases hr : rebuildN law ae s e els sibs peaks[k].position peaks[k].height.val
      peaks[k].start.val c with _ | ⟨d, c1⟩
  · simp only [Option.map]
  · have hend : rebuildPeaksN law ae s e els sibs peaks (k + 1) (k + 1) c1 = some ([], c1) := by
      rw [rebuildPeaksN]
      have hk2 : (k + 1 ≥ k + 1 ∨ k + 1 ≥ peaks.length) := Or.inl (by omega)
      simp only [hk2, ↓reduceDIte]
    simp only [hend, Option.map]

omit law ae in
/-- The peak list of a range proof of one location is the single-element peak list, with the
rebuilt peak between the digests before it and those after it. -/
theorem list_one (digests : List D) (peak : D) (b a t head : Nat)
    (hhead : head = b + a + t) (ht : t ≤ 1) :
    digests.take b ++ [peak] ++ (digests.drop b).take a ++ (digests.drop (head - 1)).take t =
      digests.take b ++ peak :: (digests.drop b).take (a + t) := by
  have ht' : t = 0 ∨ t = 1 := by omega
  rcases ht' with rfl | rfl
  · simp
  · have hh : head - 1 = b + a := by omega
    rw [hh, List.take_add, List.drop_drop]
    simp

set_option maxHeartbeats 4000000 in
include law ae in
/-- A `Listing` of one location: `single_layout` lays the proof out with the overlapping peak
opened, the proof opens it, and the listed peak list is the single-element peak list. -/
theorem listing_one (n : Std.U64) (i : Std.Usize) (s : Std.U64) (els : Slice E)
    (digests : Slice D) (L : range.Listed D) (one : els.length = 1)
    (hL : Listing law ae n i s 1#u64 els digests L) :
    ∃ l peak, range.single_layout H nodes n i s = ok (some l) ∧ l.to_fold = L.to_fold ∧
      Opens law l s (elemF ae (els.val[0]'(by simp [Slice.length] at one; omega))) digests peak ∧
      L.list.val = peakListN l digests.val peak := by
  obtain ⟨pk, lst, ds, hp', h64, hv, hc0, hsn, hel, hi, hfl, hll, heb, hne, hmid, hlast, hfold,
    htail, htf, hhead, hhd, hrb, hlist⟩ := hL
  have hc1 : (1#u64).val = 1 := by simp
  simp only [hc1] at hc0 hsn hel hmid hlast hrb
  obtain ⟨hl1, hov⟩ := one_overlap pk.val n.val s.val hv L.first.val lst hfl hll hne hmid
  obtain ⟨hfp, hh, hst, hsh, hroom⟩ := hov
  have hrl : ∀ (b : Bool) (i1 : Std.U64), b = backwardF law → i1.val = s.val + 1 →
      range.range_layout pk.deref i b s i1 ⦃ o => ∃ l, o = some l ∧ l.first.val = L.first.val ∧
        l.last.val = lst ∧ l.folded.val = L.folded.val ∧
        l.listed_after.val = L.tail.val - lst ⦄ := by
    intro b i1 hb hi1
    unfold range.range_layout
    step*
    all_goals
      simp only [deref_val, Slice.length] at first_post1 first_post2 first_post3
      simp only [deref_val, Slice.length] at last_post1 last_post2 last_post3
      have hf : first.val = L.first.val := by
        by_contra hne'
        rcases Nat.lt_or_gt_of_ne hne' with lt | gt
        · exact first_post3 (by omega) (heb first.val (by omega) lt)
        · exact hne (by omega) (first_post2 L.first.val (by omega) (Nat.zero_le _) gt)
      have hfl2 : L.first.val < last.val := by
        by_contra hle
        have h0 : last.val = L.first.val := by omega
        have := last_post3 (by omega)
        simp only [h0] at this
        omega
      have hla : last.val = lst := by
        have := (one_overlap pk.val n.val s.val hv L.first.val last.val hfl2 last_post1 hne
          (fun j h a b => by have := last_post2 j h (by omega) b; omega)).1
        omega
    · exfalso; have := congrArg UScalar.val ‹first = last›; omega
    · exfalso
      have h2 : pk.deref.len.val = pk.length := by simp [deref_val, Slice.length, vec_length]
      scalar_tac
    all_goals try (split <;> step*)
    all_goals try (split <;> step*)
    all_goals
      have h2 : pk.deref.len.val = pk.length := by simp [deref_val, Slice.length, vec_length]
      try (have hbw : backwardF law = true := by rwa [← hb]
           simp only [hbw, ↓reduceIte] at hfold htail)
      try (have hbw : backwardF law = false := by rw [← hb]; simpa using ‹¬b = true›
           simp only [hbw, ↓reduceIte, Bool.false_eq_true] at hfold htail)
    all_goals refine ⟨_, rfl, ?_, ?_, ?_, ?_⟩
    all_goals dsimp only
    all_goals scalar_tac
  have hlay : range.single_layout H nodes n i s ⦃ o => ∃ l, o = some l ∧
      l.to_fold.val = L.to_fold.val ∧ l.before.val = leadN L.folded.val + (L.first.val - L.folded.val) ∧
      l.after.val = (L.tail.val - lst) + trailN L.tail.val pk.length ∧
      l.position = pk.val[L.first.val].position ∧ l.height = pk.val[L.first.val].height ∧
      l.start = pk.val[L.first.val].start ⦄ := by
    have hn : ¬ s ≥ n := by scalar_tac
    obtain ⟨i1, e4, hi1⟩ : ∃ i1 : Std.U64, s + 1#u64 = ok i1 ∧ i1.val = s.val + 1 := by
      obtain ⟨x, hx, hxp⟩ := spec_exists (UScalar.add_spec (x := s) (y := 1#u64) (by scalar_tac))
      exact ⟨x, hx, by simpa using hxp⟩
    have e1 : H.peaks nodes n = ok (some pk) := by
      obtain ⟨x, hx, hxp⟩ := spec_exists (peaks.spec law n)
      rw [hx, hxp, hp']
    have e2 : range.valid_peaks pk.deref 0#usize 0#u64 n = ok true := by
      obtain ⟨x, hx, hxp⟩ := spec_exists (valid_peaks.spec pk.deref 0#usize 0#u64 n)
      rw [hx, hxp.mpr (by simpa [deref_val] using hv)]
    have e3 : H.backward nodes = ok (backwardF law) := Classical.choose_spec law.backward_ok
    have hlen : ¬ pk.len > 64#usize := by scalar_tac
    obtain ⟨x, e5, l, rfl, hlf, hll', hlfo, hlla⟩ := spec_exists (hrl (backwardF law) i1 rfl hi1)
    unfold range.single_layout
    simp only [hn, ↓reduceIte, e1, e2, e3, e4, e5, hlen, bind_tc_ok, Std.bind_tc_eq, Std.bind_ok]
    have hpl : l.last.val ≤ pk.len.val := by simp [vec_length]; omega
    have hfo : L.folded.val ≤ L.first.val := by rw [hfold]; split_ifs <;> omega
    have htl : L.tail.val ≤ pk.length := by rw [htail]; split_ifs <;> omega
    all_goals try (split <;> step*)
    all_goals try (split <;> step*)
    all_goals try (split <;> step*)
    all_goals try (split <;> step*)
    all_goals refine ⟨_, rfl, ?_, ?_, ?_, ?_, ?_, ?_⟩
    all_goals dsimp only
    all_goals
      simp only [leadN, trailN, foldCountN] at htf ⊢
      split_ifs at htf ⊢ <;> scalar_tac
  obtain ⟨x, hx, l, rfl, htf', hbef, haft, hpos, hhei, hsta⟩ := spec_exists hlay
  subst hl1
  have hlen : els.val.length = 1 := one
  obtain ⟨x0, hx0⟩ := List.length_eq_one_iff.mp hlen
  have hget : els.val[0]'(by simp [Slice.length] at one; omega) = x0 := by simp [hx0]
  rw [hget]
  rw [hx0, rebuildPeaksN_one law ae _ _ _ _ _ _ _ hfp,
    rebuildN_one law ae x0 digests.val L.head.val pk.val[L.first.val].position
      pk.val[L.first.val].height.val pk.val[L.first.val].start.val 0 s.val hst hsh hh hroom] at hrb
  rcases hr : reconN law (elemF ae x0) digests.val pk.val[L.first.val].position
      pk.val[L.first.val].height.val (s.val - pk.val[L.first.val].start.val) (0 + L.head.val)
      with _ | ⟨peak, c'⟩
  · rw [hr] at hrb
    simp at hrb
  · rw [hr] at hrb
    simp only [Option.map, Option.some.injEq, Prod.mk.injEq] at hrb
    obtain ⟨hds, hc⟩ := hrb
    have hge := reconN_cursor_ge law _ _ _ _ _ _ _ _ hr
    have hc' : c' = digests.length := by omega
    have hba : l.before.val + l.after.val = 0 + L.head.val := by rw [hbef, haft]; omega
    have ht : trailN L.tail.val pk.length ≤ 1 := by simp only [trailN]; split_ifs <;> omega
    have key := list_one digests.val peak (leadN L.folded.val + (L.first.val - L.folded.val))
      (L.tail.val - (L.first.val + 1)) (trailN L.tail.val pk.length) L.head.val hhead ht
    refine ⟨l, peak, hx, UScalar.eq_of_val_eq htf', ⟨?_, ?_, ?_, ?_, ?_⟩, ?_⟩
    · rw [hhei]; exact hh
    · rw [hsta]; exact hst
    · rw [hsta, hhei]; exact hsh
    · omega
    · rw [hpos, hhei, hsta, hba, hr, hc']
    · rw [hlist, ← hds, key, peakListN, hbef, haft]

end One

/-! ## The claim -/

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

include law ae in
theorem single_range_true (leaves : Std.U64) (inactive : Std.Usize) (location : Std.U64)
    (elements : Slice E) (digests : Slice D) :
    claims.single_range H AE A nodes leaves inactive location elements digests ⦃ r =>
      r = true ⦄ := by
  unfold claims.single_range
  dsimp only
  split
  · simp
  split
  · simp
  step
  rename_i hlen1 hmax
  cases r with
  | Err e => simp
  | Ok range1 =>
    have hrp := r_post
    step
    step
    obtain ⟨L, u, f, hl, hf, hr1⟩ := hrp range1 rfl
    have hone : elements.length = 1 := by
      have h := not_not.mp (by simpa using hlen1 : ¬(elements.len ≠ 1#usize))
      simpa using congrArg UScalar.val h
    have hroom : digests.length < Usize.max := by
      have h1 := digests.property
      have h2 : digests.len.val ≠ Usize.max := fun h => hmax (UScalar.eq_of_val_eq (by simpa using h))
      simp only [Slice.len_val] at h2
      scalar_tac
    obtain ⟨x, hx, hxp⟩ := spec_exists (range_list.spec law ae leaves inactive location 1#u64
      elements digests (alloc.vec.Vec.new (U64 × D)))
    rw [hl] at hx
    simp only [Result.ok.injEq] at hx
    subst hx
    have hLs := hxp.2 L rfl
    have hin : location.val < leaves.val := by
      obtain ⟨pk, last, ds, hp', h64, hv, hc0, hsn, -⟩ := hLs
      simp at hsn
      omega
    obtain ⟨l, peak, hlay, htf, hopens, hlist⟩ := listing_one law ae leaves inactive location
      elements digests L hone hLs
    subst element1_post
    subst r_post
    have hroot := root_digest_ok (rangedLaw law) leaves inactive location
      (elemF ae (elements.val[0]'(by simp [Slice.length] at hone; omega))) digests l peak f hin
      hroom (layoutF_ranged law leaves inactive location (some l) hlay)
      (by simpa only [Opens, reconN_ranged law] using hopens)
      (by rw [foldPeaksN_ranged law, ← hlist, htf]; exact hf)
    rw [hroot]
    simp only [bind_tc_ok, Std.bind_tc_eq, Std.bind_ok]
    rw [commitF_ranged law, ← hr1, same_eq law]
    simp

end commonware_verification_merkle.spec
