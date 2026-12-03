module

public import CommonwareMerkle.RangeGeo

/-! # Where a peak's digest sits in a peak list

The digests `rebuildPeaksN` returns, and their places in the peak list `range_list` builds and
in the list `recut` makes of it. -/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

/-- `rebuildPeaksN` returns a digest for each peak from `k` before `last`. -/
theorem rebuildPeaksN_length_eq (s e : Nat) (els : List E) (sibs : List D)
    (peaks : List element.Peak) (last : Nat) :
    ∀ m k c ds c', peaks.length - k = m →
      rebuildPeaksN law ae s e els sibs peaks k last c = some (ds, c') →
      ds.length = min last peaks.length - k := by
  intro m
  induction m with
  | zero =>
    intro k c ds c' hm h
    rw [rebuildPeaksN, dif_pos (Or.inr (by omega))] at h
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    rw [← h.1]; simp; omega
  | succ m ih =>
    intro k c ds c' hm h
    rw [rebuildPeaksN] at h
    split at h
    · simp only [Option.some.injEq, Prod.mk.injEq] at h; rw [← h.1]; simp; omega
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

/-- A successful `rebuildPeaksN` from `k` rebuilds the peaks before `j` first, then peak `j`
to its `j - k`-th digest. -/
theorem rebuildPeaksN_split (s e : Nat) (els : List E) (sibs : List D)
    (peaks : List element.Peak) (last j : Nat) (hj : j < last) (hjl : j < peaks.length) :
    ∀ m k c ds c', j - k = m → k ≤ j →
      rebuildPeaksN law ae s e els sibs peaks k last c = some (ds, c') →
      ∃ cj d cj', rebuildPeaksN law ae s e els sibs peaks k j c = some (ds.take (j - k), cj) ∧
        rebuildN law ae s e els sibs peaks[j].position peaks[j].height.val peaks[j].start.val cj =
          some (d, cj') ∧ ds[j - k]? = some d := by
  intro m
  induction m with
  | zero =>
    intro k c ds c' hm hk h
    have hkj : k = j := by omega
    subst hkj
    rw [rebuildPeaksN, dif_neg (by omega)] at h
    split at h
    · simp at h
    · rename_i d c1 hd
      split at h
      · simp at h
      · rename_i ds2 c2 _
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        refine ⟨c, d, c1, ?_, hd, ?_⟩
        · rw [rebuildPeaksN, dif_pos (Or.inl (le_refl _))]; simp
        · rw [← h.1]; simp
  | succ m ih =>
    intro k c ds c' hm hk h
    rw [rebuildPeaksN, dif_neg (by omega)] at h
    split at h
    · simp at h
    · rename_i d c1 hd
      split at h
      · simp at h
      · rename_i ds2 c2 hrec
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨cj, d', cj', h1, h2, h3⟩ := ih (k + 1) c1 ds2 c2 (by omega) (by omega) hrec
        refine ⟨cj, d', cj', ?_, h2, ?_⟩
        · rw [rebuildPeaksN, dif_neg (by omega), hd]
          simp only [h1, ← h.1]
          rw [show j - k = (j - (k + 1)) + 1 by omega, List.take_succ_cons]
        · rw [← h.1, show j - k = (j - (k + 1)) + 1 by omega]
          simpa using h3

omit law ae in
/-- The length of the peak list `range_list` builds. -/
theorem listed_length (digests ds list : List D) (f first last tail len head : Nat)
    (hf : f ≤ first) (hlt : last ≤ tail)
    (hhead : head = leadN f + (first - f) + (tail - last) + trailN tail len)
    (hd : head ≤ digests.length) (hds : ds.length = last - first)
    (hl : list = digests.take (leadN f + (first - f)) ++ ds ++
      ((digests.drop (leadN f + (first - f))).take (tail - last)) ++
      (digests.drop (head - 1)).take (trailN tail len)) :
    list.length = (first - offN f) + (last - first) + (tail - last) + trailN tail len := by
  subst hl
  simp only [List.length_append, List.length_take, List.length_drop, hds]
  simp only [leadN, trailN, offN] at *
  split_ifs at * <;> omega

omit law ae in
/-- The peak list `range_list` builds holds the `k - first`-th rebuilt digest for peak `k`. -/
theorem listed_get (digests ds list : List D) (f first last tail len head k : Nat)
    (hf : f ≤ first) (hlt : last ≤ tail)
    (hhead : head = leadN f + (first - f) + (tail - last) + trailN tail len)
    (hd : head ≤ digests.length) (hds : ds.length = last - first)
    (hk : first ≤ k) (hkl : k < last)
    (hl : list = digests.take (leadN f + (first - f)) ++ ds ++
      ((digests.drop (leadN f + (first - f))).take (tail - last)) ++
      (digests.drop (head - 1)).take (trailN tail len)) :
    list[k - offN f]? = ds[k - first]? := by
  subst hl
  have hlead : leadN f + (first - f) = first - offN f := by
    simp only [leadN, offN]; split_ifs <;> omega
  have htake : (digests.take (leadN f + (first - f))).length = first - offN f := by
    rw [List.length_take, hlead]
    simp only [leadN, trailN, offN] at *
    split_ifs at * <;> omega
  rw [List.append_assoc, List.append_assoc, List.getElem?_append_right (by omega), htake,
    List.getElem?_append_left (by omega)]
  congr 1
  simp only [offN]; split_ifs <;> omega

/-- `recutN` keeps the entry for each peak from `c` before `τ`, after its leading
accumulator. -/
theorem recutN_at (l : List D) (f c τ k : Nat) (acc : D) (hfc : f ≤ c) (hcτ : c ≤ τ)
    (hτ : τ - offN f ≤ l.length) (hk : c ≤ k) (hkτ : k < τ) :
    (recutN law l f c τ acc)[leadN c + (k - c)]? = l[k - offN f]? := by
  have := offN_le f
  rw [recutN_get law l f c τ acc hfc hcτ hτ]
  · congr 1; simp only [leadN, offN] at *; split_ifs at * <;> omega
  · simp only [leadN]; split_ifs <;> omega
  · simp only [leadN, offN] at *; split_ifs at * <;> omega

end commonware_verification_merkle.spec
