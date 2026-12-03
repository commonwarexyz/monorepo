module

public import CommonwareMerkle.RangeList

/-! # One range proof, cut at the peak that holds a location

What a listed range proof gives for the peak that holds a location it opens: where that peak lies
among the overlapping peaks, and its digest in the list `recut` makes. -/

set_option linter.unusedSimpArgs false

@[expose] public section

open Aeneas Aeneas.Std Result

namespace commonware_verification_merkle.spec

open extract

variable {N D E : Type _} {H : element.Nodes N D} {A : core.convert.AsRef D (Slice Std.U8)}
  {nodes : N}

variable (law : Lawful H A nodes) {AE : core.convert.AsRef E (Slice Std.U8)}
  (ae : ∀ e, ∃ s, AE.as_ref e = ok s)

omit law ae in
/-- The peak that holds a location in the range overlaps it. -/
theorem k_bounds (peaks : List element.Peak) (n s cnt first last k loc : Nat)
    (hv : ValidFrom peaks 0 n) (hll : last ≤ peaks.length)
    (heb : ∀ j (h : j < peaks.length), j < first → EndsBefore peaks[j] s)
    (hlast : ∀ h : last < peaks.length, s + cnt ≤ peaks[last].start.val)
    (hloc : s ≤ loc ∧ loc < s + cnt) (hk : k < peaks.length) (hold : HoldsLoc peaks[k] loc) :
    first ≤ k ∧ k < last := by
  constructor
  · by_contra h
    have := heb k hk (by omega)
    simp only [EndsBefore, HoldsLoc] at this hold
    omega
  · by_contra h
    have hl := hlast (by omega)
    obtain ⟨_, h1, h2⟩ := hold
    rcases Nat.eq_or_lt_of_le (Nat.le_of_not_lt h) with e | lt
    · have : peaks[last].start.val = peaks[k].start.val := by simp only [e]
      omega
    · have := validFrom_mono peaks 0 n hv last k (by omega) hk lt
      have := Nat.two_pow_pos peaks[last].height.val
      omega

include law ae in
/-- Where a listed range proof puts the peak that holds a location it opens. -/
theorem listing_geo (n : Std.U64) (i : Std.Usize) (s : Std.U64) (els : Slice E)
    (digests : Slice D) (L : range.Listed D)
    (hL : Listing law ae n i s (UScalar.cast .U64 els.len) els digests L)
    (peaks : alloc.vec.Vec element.Peak) (hp : peaksF law n = some peaks)
    (loc k : Nat) (hloc : s.val ≤ loc ∧ loc - s.val < els.length) (hk : k < peaks.length)
    (hold : HoldsLoc peaks.val[k] loc) :
    L.folded.val ≤ L.first.val ∧ L.first.val ≤ k ∧ k < L.tail.val ∧
      L.tail.val ≤ peaks.length ∧
      (backwardF law = true → L.folded.val ≤ i.val ∧ i.val ≤ L.tail.val) ∧
      (backwardF law = false → L.tail.val = peaks.length) := by
  obtain ⟨pk, last, ds, hp', h64, hv, hc0, hsn, hel, hi, hfl, hll, heb, -, hmid, hlast, hfold,
    htail, htf, hhead, hhd, hrb, hlist⟩ := hL
  rw [hp] at hp'
  have e := Option.some.inj hp'
  subst e
  have hc := cast_len_u64 els
  have kb := k_bounds peaks.val n.val s.val (UScalar.cast .U64 els.len).val L.first.val last k loc
    hv hll heb hlast (by omega) hk hold
  simp only [vec_length] at *
  refine ⟨?_, kb.1, ?_, ?_, ?_, ?_⟩
  · rw [hfold]; split_ifs <;> omega
  · rw [htail]; split_ifs <;> omega
  · rw [htail]; split_ifs <;> omega
  · intro b; rw [hfold, htail, if_pos b, if_pos b]; omega
  · intro b; rw [htail, if_neg (by simp [b])]; omega

set_option maxHeartbeats 4000000 in
include law ae in
/-- `recut` of a listed range proof, cut at `c` and `τ` around the peak `k` that holds a
location it opens, keeps the fold and puts the digest rebuilt for peak `k` after the leading
accumulator, `k - c` entries on. -/
theorem recut_side (n : Std.U64) (i : Std.Usize) (s : Std.U64) (els : Slice E)
    (digests : Slice D) (L : range.Listed D) (f : D)
    (hL : Listing law ae n i s (UScalar.cast .U64 els.len) els digests L)
    (hf : foldPeaksN law L.list.val L.to_fold.val = some f)
    (peaks : alloc.vec.Vec element.Peak) (hp : peaksF law n = some peaks)
    (loc k : Nat) (hloc : s.val ≤ loc ∧ loc - s.val < els.length) (hk : k < peaks.length)
    (hold : HoldsLoc peaks.val[k] loc)
    (c τ : Std.Usize) (hfc : L.folded.val ≤ c.val) (hck : c.val ≤ k) (hkτ : k < τ.val)
    (hτ : τ.val ≤ L.tail.val)
    (bw : backwardF law = true → c.val ≤ i.val ∧ i.val ≤ τ.val)
    (fw : backwardF law = false → τ.val = peaks.length) :
    recut H nodes L c τ ⦃ o => ∃ out, o = some out ∧
      foldPeaksN law out.val (foldCountN c.val i.val) = some f ∧
      out.val.length = leadN c.val + (τ.val - c.val) + (if τ.val < peaks.length then 1 else 0) ∧
      ∃ cj, ∃ dk : List D × D, ∃ ck, rebuildPeaksN law ae s.val (s.val + els.length) els.val
          (digests.val.drop L.head.val) peaks.val L.first.val k 0 = some (dk.1, cj) ∧
        rebuildN law ae s.val (s.val + els.length) els.val (digests.val.drop L.head.val)
          peaks.val[k].position peaks.val[k].height.val peaks.val[k].start.val cj =
          some (dk.2, ck) ∧
        out.val[leadN c.val + (k - c.val)]? = some dk.2 ⦄ := by
  obtain ⟨pk, last, ds, hp', h64, hv, hc0, hsn, hel, hi, hfl, hll, heb, -, hmid, hlast, hfold,
    htail, htf, hhead, hhd, hrb, hlist⟩ := hL
  rw [hp] at hp'
  have e := Option.some.inj hp'
  subst e
  have hc := cast_len_u64 els
  simp only [vec_length] at *
  rw [hc] at hrb
  have kb := k_bounds peaks.val n.val s.val (UScalar.cast .U64 els.len).val L.first.val last k loc
    hv hll heb hlast (by omega) hk hold
  have hfirst : L.folded.val ≤ L.first.val := by rw [hfold]; split_ifs <;> omega
  have hlt : last ≤ L.tail.val := by rw [htail]; split_ifs <;> omega
  have htl : L.tail.val ≤ peaks.val.length := by rw [htail]; split_ifs <;> omega
  have hdl := rebuildPeaksN_length_eq law ae _ _ _ _ _ _ _ _ _ _ _ rfl hrb
  rw [Nat.min_eq_left hll] at hdl
  have hlen := listed_length _ _ _ _ _ _ _ _ _ hfirst hlt hhead hhd hdl hlist
  have ho := offN_le L.folded.val
  have hl2 : L.list.val.length = L.tail.val - offN L.folded.val +
      trailN L.tail.val peaks.val.length := by
    rw [hlen]; simp only [trailN] at *; split_ifs <;> omega
  have ne : L.list.val ≠ [] := by
    intro h; rw [h] at hl2; simp only [List.length_nil] at hl2; omega
  have fits : τ.val - offN L.folded.val ≤ L.list.length := by
    simp only [vec_length]; rw [hl2]; omega
  have small : L.list.length ≤ 128 := by
    simp only [vec_length]; rw [hl2]; simp only [trailN]; split_ifs <;> omega
  have hcτ : c.val ≤ τ.val := by omega
  -- The digest for peak `k`.
  obtain ⟨cj, d, cj', h1, h2, h3⟩ := rebuildPeaksN_split law ae _ _ _ _ _ last k kb.2 hk
    (k - L.first.val) L.first.val 0 ds _ rfl kb.1 hrb
  have hget := listed_get _ _ _ _ _ _ _ _ _ k hfirst hlt hhead hhd hdl kb.1 kb.2 hlist
  rw [h3] at hget
  -- The fold.
  have hfold' : foldPeaksN law L.list.val (foldCountN L.folded.val i.val) = some f := by
    rw [← htf]; exact hf
  have bw' : backwardF law = true → c.val ≤ i.val ∧
      (τ.val - offN L.folded.val = L.list.val.length ∨ max i.val 1 ≤ τ.val) := by
    intro b; have := bw b; exact ⟨this.1, Or.inr (by omega)⟩
  have fw' : backwardF law = false → τ.val - offN L.folded.val = L.list.val.length := by
    intro b
    have := fw b
    have ht : L.tail.val = peaks.val.length := by rw [htail, if_neg (by simp [b])]; omega
    rw [hl2, ht]; simp only [trailN]; split_ifs <;> omega
  have hlenτ : (if τ.val - offN L.folded.val < L.list.val.length then 1 else 0) =
      (if τ.val < peaks.val.length then 1 else 0) := by
    rw [hl2]; simp only [trailN]; split_ifs <;> omega
  have hlenc : (if 0 < c.val then 1 else 0) + (τ.val - offN L.folded.val -
      (if 0 < c.val then c.val - offN L.folded.val else 0)) = leadN c.val + (τ.val - c.val) := by
    simp only [leadN, offN] at *; split_ifs at * <;> omega
  by_cases pos : 0 < c.val
  · apply Std.WP.spec_mono (recut_pos law L c τ pos hfc hcτ ne fits small)
    rintro _ ⟨out, acc, rfl, hacc, hout⟩
    refine ⟨out, rfl, ?_, ?_, cj, (ds.take (k - L.first.val), d), cj', h1, h2, ?_⟩
    · rw [hout]
      exact recut_fold law _ _ _ _ _ _ _ ne hfc (by omega) fits (fun _ _ => hacc) bw' fw' hfold'
    · rw [hout, recutN_length law _ _ _ _ _ hfc hcτ fits, hlenτ, hlenc]
    · rw [hout, recutN_at law _ _ _ _ _ _ hfc hcτ fits hck hkτ, hget]
  · have zero : c.val = 0 := by omega
    apply Std.WP.spec_mono (recut_zero law L c τ zero hfc hcτ ne fits small f)
    rintro _ ⟨out, rfl, hout⟩
    refine ⟨out, rfl, ?_, ?_, cj, (ds.take (k - L.first.val), d), cj', h1, h2, ?_⟩
    · rw [hout]
      exact recut_fold law _ _ _ _ _ _ _ ne hfc (by omega) fits (fun _ h => absurd h pos) bw'
        fw' hfold'
    · rw [hout, recutN_length law _ _ _ _ _ hfc hcτ fits, hlenτ, hlenc]
    · rw [hout, recutN_at law _ _ _ _ _ _ hfc hcτ fits hck hkτ, hget]

end commonware_verification_merkle.spec
