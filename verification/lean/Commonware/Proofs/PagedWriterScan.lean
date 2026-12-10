import Commonware.Proofs.PagedWriterPathShrinkRun

/-!
# The forward scan of the paged writer: what it computes

`Writer::recoverable_prefix_len_at_most` (`runtime/src/utils/buffer/paged/writer.rs`) reads
the pages of the blob from the front and stops at the first page that is not a valid full
page. This file defines the number it returns as a function of the bytes a read sees, and
proves what that number says about those bytes.

```text
 pages            | 0 | ... | start-1 | start | ... | q-1 | q        | ... | total-1 |
                    not read (proven)   valid full pages    first page that is not full
 start = min(proven / ps, current_page, total)
 total = min(current_page + [partial page flushed], ceil(max_size / ps))

 page q invalid            fwdLen = q * ps
 page q valid, len < ps    fwdLen = q * ps + len
 q = total                 fwdLen = total * ps
 result                    scanLen = min(fwdLen, max_size)
```

The loop rule that connects the extracted code to `scanLen` is in
`PagedWriterScanLoop.lean`. The statements for the journal are in
`PagedWriterScanJournal.lean`.
-/

namespace Commonware.Proofs.PagedScan

open Commonware Commonware.Runtime
open commonware_runtime.utils.buffer.paged
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedJournal (ValidPrefix pageResult_len pageAt_size_le div_mod_page)
open Commonware.Proofs.PagedShrink (FullBelow LastCovers)

/-! ## The pure scan -/

/-- The quotient rounded up, as `u64::div_ceil` computes it. -/
def dceil (a b : Nat) : Nat := a / b + if a % b = 0 then 0 else 1

/-- The length the scan reaches from page `i` with `k` pages left to examine. An invalid
page ends it at the page boundary, a valid partial page ends it after the bytes its checksum
covers, a valid full page continues. -/
def fwdLen (ps : Nat) (V : Bytes) : Nat → Nat → Nat
  | 0, i => i * ps
  | k + 1, i =>
    match pageResult (pageAt ps V i) with
    | none => i * ps
    | some a => if a.len.toNat < ps then i * ps + a.len.toNat else fwdLen ps V k (i + 1)

/-- `total_pages`: the pages on the blob, capped at the pages `maxSize` bytes touch. -/
def scanTotal (ps cp : Nat) (part : Bool) (maxSize : Nat) : Nat :=
  min (cp + if part then 1 else 0) (dceil maxSize ps)

/-- `start_page`: the page that holds byte `proven`, clamped to the full pages and to
`total_pages`. -/
def scanStart (ps cp : Nat) (part : Bool) (proven maxSize : Nat) : Nat :=
  min (min (proven / ps) cp) (scanTotal ps cp part maxSize)

/-- What `recoverable_prefix_len_at_most(proven, maxSize)` returns on visible bytes `V` for a
writer with `current_page = cp` whose `partial_page_state` is set exactly when `part`. -/
def scanLen (ps : Nat) (V : Bytes) (cp : Nat) (part : Bool) (proven maxSize : Nat) : Nat :=
  min (fwdLen ps V (scanTotal ps cp part maxSize - scanStart ps cp part proven maxSize)
    (scanStart ps cp part proven maxSize)) maxSize

theorem fwdLen_none {ps : Nat} {V : Bytes} {i : Nat} (k : Nat)
    (h : pageResult (pageAt ps V i) = none) : fwdLen ps V (k + 1) i = i * ps := by
  simp [fwdLen, h]

theorem fwdLen_part {ps : Nat} {V : Bytes} {i : Nat} {a : ActiveChecksum} (k : Nat)
    (h : pageResult (pageAt ps V i) = some a) (hl : a.len.toNat < ps) :
    fwdLen ps V (k + 1) i = i * ps + a.len.toNat := by
  simp [fwdLen, h, hl]

theorem fwdLen_full {ps : Nat} {V : Bytes} {i : Nat} {a : ActiveChecksum} (k : Nat)
    (h : pageResult (pageAt ps V i) = some a) (hl : ¬ a.len.toNat < ps) :
    fwdLen ps V (k + 1) i = fwdLen ps V k (i + 1) := by
  simp [fwdLen, h, hl]

/-- A valid page whose checksum does not cover less than a page is a full page. -/
theorem fullPage_of_not_lt {ps : Nat} {V : Bytes} {i : Nat} {a : ActiveChecksum}
    (h : pageResult (pageAt ps V i) = some a) (hl : ¬ a.len.toNat < ps) :
    FullPage ps (pageAt ps V i) := by
  have h1 := (pageResult_len h).2
  have h2 := pageAt_size_le ps V i
  exact ⟨a, h, by omega⟩

theorem scanStart_le_total (ps cp : Nat) (part : Bool) (proven maxSize : Nat) :
    scanStart ps cp part proven maxSize ≤ scanTotal ps cp part maxSize :=
  Nat.min_le_right _ _

theorem scanStart_le_cp (ps cp : Nat) (part : Bool) (proven maxSize : Nat) :
    scanStart ps cp part proven maxSize ≤ cp :=
  Nat.le_trans (Nat.min_le_left _ _) (Nat.min_le_right _ _)

theorem scanLen_le_max (ps : Nat) (V : Bytes) (cp : Nat) (part : Bool) (proven maxSize : Nat) :
    scanLen ps V cp part proven maxSize ≤ maxSize :=
  Nat.min_le_right _ _


/-! ## Where the scan stops -/

/--
How the scan from page `i` over `k` pages ends. It stops at a page `q`, every page from `i`
up to `q` is a valid full page, and either the pages ran out, or page `q` is invalid, or page
`q` is valid and its checksum covers less than a page.
-/
theorem fwdLen_stop (ps : Nat) (V : Bytes) (k i : Nat) :
    ∃ q, i ≤ q ∧ q ≤ i + k ∧ (∀ j, i ≤ j → j < q → FullPage ps (pageAt ps V j)) ∧
      ((fwdLen ps V k i = q * ps ∧ (q = i + k ∨ pageResult (pageAt ps V q) = none)) ∨
        ∃ a, q < i + k ∧ pageResult (pageAt ps V q) = some a ∧ a.len.toNat < ps ∧
          fwdLen ps V k i = q * ps + a.len.toNat) := by
  induction k generalizing i with
  | zero =>
    exact ⟨i, Nat.le_refl _, Nat.le_refl _, fun j h1 h2 => absurd h2 (by omega),
      Or.inl ⟨rfl, Or.inl rfl⟩⟩
  | succ k ih =>
    cases hp : pageResult (pageAt ps V i) with
    | none =>
      exact ⟨i, Nat.le_refl _, by omega, fun j h1 h2 => absurd h2 (by omega),
        Or.inl ⟨fwdLen_none k hp, Or.inr hp⟩⟩
    | some a =>
      by_cases hl : a.len.toNat < ps
      · exact ⟨i, Nat.le_refl _, by omega, fun j h1 h2 => absurd h2 (by omega),
          Or.inr ⟨a, by omega, hp, hl, fwdLen_part k hp hl⟩⟩
      · obtain ⟨q, h1, h2, h3, h4⟩ := ih (i + 1)
        refine ⟨q, by omega, by omega, fun j hj1 hj2 => ?_, ?_⟩
        · rcases Nat.eq_or_lt_of_le hj1 with rfl | hlt
          · exact fullPage_of_not_lt hp hl
          · exact h3 j hlt hj2
        · rw [fwdLen_full k hp hl]
          rcases h4 with ⟨h5, h6⟩ | ⟨b, h5, h6⟩
          · exact Or.inl ⟨h5, h6.imp (fun h => by omega) id⟩
          · exact Or.inr ⟨b, by omega, h6⟩

/-- The scan never returns less than where it started nor more than the pages it may read. -/
theorem fwdLen_bounds (ps : Nat) (V : Bytes) (k i : Nat) :
    i * ps ≤ fwdLen ps V k i ∧ fwdLen ps V k i ≤ (i + k) * ps := by
  obtain ⟨q, h1, h2, -, h4⟩ := fwdLen_stop ps V k i
  have ha : i * ps ≤ q * ps := Nat.mul_le_mul_right _ h1
  have hb : q * ps ≤ (i + k) * ps := Nat.mul_le_mul_right _ h2
  rcases h4 with ⟨h5, -⟩ | ⟨a, h5, -, h7, h8⟩
  · omega
  · have hc : (q + 1) * ps ≤ (i + k) * ps := Nat.mul_le_mul_right _ h5
    rw [Nat.succ_mul] at hc
    omega

/-- `dceil` rounds up: that many pages hold at least `a` bytes. -/
theorem le_dceil_mul (a : Nat) {b : Nat} (hb : 0 < b) : a ≤ dceil a b * b := by
  have hd := Nat.div_add_mod' a b
  have hm := Nat.mod_lt a hb
  unfold dceil
  split
  · rw [Nat.add_zero]
    omega
  · rw [Nat.add_mul, Nat.one_mul]
    omega

/-- A length inside page `q` or later has quotient at least `q`. -/
theorem le_div_of_mul_le {q ps m : Nat} (hps : 0 < ps) (h : q * ps ≤ m) : q ≤ m / ps :=
  (Nat.le_div_iff_mul_le hps).mpr h


/-! ## The scanned length is a valid prefix -/

/--
The scan from page `i` over `k` pages returns a recoverable length: every page it fills is
a valid full page inside `V`, and a last partial page validates to a checksum that covers
the rest. Hypotheses: the pages below `i` are valid full pages (`hbelow`, they are not read)
and the pages the scan may read lie inside `V` (`hin`).
-/
theorem fwdLen_validPrefix {ps : Nat} {V : Bytes} {k i : Nat} (hps : 0 < ps)
    (hbelow : ∀ j, j < i → FullPage ps (pageAt ps V j))
    (hin : (i + k) * (ps + 12) ≤ V.size) : ValidPrefix ps V (fwdLen ps V k i) := by
  obtain ⟨q, h1, h2, h3, h4⟩ := fwdLen_stop ps V k i
  have hfull : ∀ j, j < q → (j + 1) * (ps + 12) ≤ V.size ∧ FullPage ps (pageAt ps V j) := by
    intro j hj
    have hf : FullPage ps (pageAt ps V j) := by
      rcases Nat.lt_or_ge j i with h | h
      · exact hbelow j h
      · exact h3 j h hj
    exact ⟨Commonware.Proofs.PagedJournal.FullPage.inside hf, hf⟩
  rcases h4 with ⟨h5, -⟩ | ⟨a, h5, h6, h7, h8⟩
  · have hq : q * ps / ps = q := Nat.mul_div_cancel _ hps
    have hm : q * ps % ps = 0 := Nat.mul_mod_left _ _
    rw [h5]
    exact ⟨fun j hj => hfull j (by omega), fun hr => absurd hm hr⟩
  · obtain ⟨hq, hm⟩ := div_mod_page (K := q) hps h7
    rw [h8]
    refine ⟨fun j hj => hfull j (by omega), fun _ => ?_⟩
    rw [hq, hm]
    have hc : (q + 1) * (ps + 12) ≤ (i + k) * (ps + 12) := Nat.mul_le_mul_right _ h5
    exact ⟨by omega, a, h6, Nat.le_refl _⟩

/--
The number `recoverable_prefix_len_at_most` returns is a recoverable length of the visible
bytes: `ValidPrefix` of `scanLen`.

Hypotheses: `hps` (the page size is not zero), `hprov` (the pages below the one that holds
byte `proven` are valid full pages: the code accepts them without reading), `hsz` (the
`current_page` pages and the flushed partial page lie inside `V`, which the writer invariant
gives). With `proven = 0` the premise `hprov` holds for every `V`.
-/
theorem scanLen_validPrefix {ps : Nat} {V : Bytes} {cp : Nat} {part : Bool}
    {proven maxSize : Nat} (hps : 0 < ps) (hprov : FullBelow ps V proven)
    (hsz : (cp + if part then 1 else 0) * (ps + 12) ≤ V.size) :
    ValidPrefix ps V (scanLen ps V cp part proven maxSize) := by
  have hst := scanStart_le_total ps cp part proven maxSize
  have htot : scanTotal ps cp part maxSize ≤ cp + if part then 1 else 0 := Nat.min_le_left _ _
  have hlow : scanStart ps cp part proven maxSize ≤ proven / ps :=
    Nat.le_trans (Nat.min_le_left _ _) (Nat.min_le_left _ _)
  refine (fwdLen_validPrefix hps (fun j hj => hprov j (by omega)) ?_).mono (Nat.min_le_left _ _)
  rw [Nat.add_sub_cancel' hst]
  exact Nat.le_trans (Nat.mul_le_mul_right _ htot) hsz

/-- With `proven = 0` no page is accepted without a read. -/
theorem fullBelow_zero (ps : Nat) (V : Bytes) : FullBelow ps V 0 := by
  intro i hi
  rw [Nat.zero_div] at hi
  exact absurd hi (Nat.not_lt_zero _)

/-- A recoverable length gives the two named premises of `truncate` at that length. -/
theorem premises_of_validPrefix {ps : Nat} {V : Bytes} {n : Nat} (h : ValidPrefix ps V n)
    (cp : Nat) : FullBelow ps V n ∧ LastCovers ps V cp n :=
  ⟨fun i hi => (h.1 i hi).2, fun hr _ => (h.2 hr).2⟩

/--
What the journal needs from an Ok scan: for every length `T` at most the scanned length, the
pages below `T` are valid full pages (`FullBelow`) and a `T` that ends inside a page ends
inside a page that validates far enough (`LastCovers`). These are the premises of
`truncate_keeps_synced_prefix` and of the `AllFull` clause of `truncatePost`.
Hypotheses: as for `scanLen_validPrefix`.
-/
theorem scanLen_premises {ps : Nat} {V : Bytes} {cp : Nat} {part : Bool}
    {proven maxSize : Nat} (hps : 0 < ps) (hprov : FullBelow ps V proven)
    (hsz : (cp + if part then 1 else 0) * (ps + 12) ≤ V.size) {T : Nat}
    (hT : T ≤ scanLen ps V cp part proven maxSize) :
    FullBelow ps V T ∧ LastCovers ps V cp T :=
  premises_of_validPrefix ((scanLen_validPrefix hps hprov hsz).mono hT) cp


/-! ## The scanned length is the longest valid prefix -/

/-- A length past page `q` that is a valid prefix makes page `q` valid, and full when the
length reaches the next page. -/
theorem validPrefix_page {ps : Nat} {V : Bytes} {q m : Nat} (hps : 0 < ps)
    (h : ValidPrefix ps V m) (hm : q * ps < m) :
    (q + 1) * (ps + 12) ≤ V.size ∧ ∃ x, pageResult (pageAt ps V q) = some x ∧
      (m - q * ps ≤ x.len.toNat ∨ x.len.toNat = ps) := by
  have hd := Nat.div_add_mod' m ps
  have hq : q ≤ m / ps := le_div_of_mul_le hps (Nat.le_of_lt hm)
  rcases Nat.eq_or_lt_of_le hq with rfl | hlt
  · obtain ⟨h1, x, hx, hl⟩ := h.2 (by omega)
    exact ⟨h1, x, hx, Or.inl (by omega)⟩
  · obtain ⟨h1, x, hx, hl⟩ := h.1 q hlt
    exact ⟨h1, x, hx, Or.inr hl⟩

/--
No longer length within the limit is recoverable: the scan returns the longest valid prefix
of the visible bytes that is at most `maxSize`. With `scanLen_validPrefix` this is the doc
sentence "Length of the longest contiguous prefix of well-formed pages on the blob".

Hypotheses: `hps`, and `hsz`: the visible bytes are exactly the `current_page` pages and the
flushed partial page (the writer invariant gives it). No premise on `proven`.
-/
theorem scanLen_max {ps : Nat} {V : Bytes} {cp : Nat} {part : Bool} {proven maxSize : Nat}
    (hps : 0 < ps) (hsz : V.size = (cp + if part then 1 else 0) * (ps + 12)) {m : Nat}
    (hlt : scanLen ps V cp part proven maxSize < m) (hm : m ≤ maxSize) :
    ¬ ValidPrefix ps V m := by
  intro hv
  have hst := scanStart_le_total ps cp part proven maxSize
  obtain ⟨q, h1, h2, -, h4⟩ := fwdLen_stop ps V
    (scanTotal ps cp part maxSize - scanStart ps cp part proven maxSize)
    (scanStart ps cp part proven maxSize)
  rw [Nat.add_sub_cancel' hst] at h2 h4
  have hr : fwdLen ps V (scanTotal ps cp part maxSize - scanStart ps cp part proven maxSize)
      (scanStart ps cp part proven maxSize) < m := by
    unfold scanLen at hlt
    omega
  rcases h4 with ⟨h5, h6⟩ | ⟨a, -, h6, h7, h8⟩
  · rw [h5] at hr
    obtain ⟨hin, x, hx, -⟩ := validPrefix_page hps hv hr
    rcases h6 with h6 | h6
    · have hmax := le_dceil_mul maxSize hps
      have hmul : q * (ps + 12) = scanTotal ps cp part maxSize * (ps + 12) := by rw [h6]
      have hcase : scanTotal ps cp part maxSize = (cp + if part then 1 else 0) ∨
          scanTotal ps cp part maxSize = dceil maxSize ps := by
        unfold scanTotal
        omega
      rcases hcase with hc | hc
      · rw [hc] at hmul
        rw [Nat.succ_mul] at hin
        omega
      · rw [h6, hc] at hr
        omega
    · rw [h6] at hx
      cases hx
  · rw [h8] at hr
    obtain ⟨-, x, hx, hl⟩ := validPrefix_page (q := q) hps hv (by omega)
    rw [h6] at hx
    cases hx
    omega

end Commonware.Proofs.PagedScan
