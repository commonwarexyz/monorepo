import Commonware.Proofs.PagedWriterInv

/-!
# Pages of a physical file under one write

Shared lemmas for the proofs of the paged writer path. A write of the writer starts at a
page boundary. These lemmas say what one write, complete or torn, does to a page of the file,
to the crash invariant `Dur` and to the logical bytes of the full pages.

```text
 file      | page 0 | ... | page i | ... | page n | page n+1 ...
 write at n * (ps + 12)                  |<-- bytes -->|
 pages below n   unchanged (pageAt_writeMasked_below)
 page n          a byte-wise mix of the old page and the bytes (pageAt_writeMasked_at)
                 exactly the bytes after a complete write (pageAt_applyWrite_at)
```
-/

namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync

/-! ## One page under one write -/

/-- A write that starts at or after the end of page `i` leaves page `i` as it is, when the
file already holds that page. Torn or complete. -/
theorem pageAt_writeMasked_below (ps : Nat) (c : Bytes) (off : Nat) (bytes : Bytes)
    (keep : Nat → Bool) (tail : Nat) (i : Nat) (hoff : (i + 1) * (ps + 12) ≤ off)
    (hsz : (i + 1) * (ps + 12) ≤ c.size) :
    pageAt ps (writeMasked c off bytes keep tail) i = pageAt ps c i := by
  have hle := size_le_writeMasked c off bytes keep tail
  have hlo : i * (ps + 12) ≤ (i + 1) * (ps + 12) := Nat.mul_le_mul_right _ (Nat.le_succ i)
  unfold pageAt
  apply Array.ext_getElem?
  intro j
  rw [Array.getElem?_extract, Array.getElem?_extract]
  by_cases hj : j < min ((i + 1) * (ps + 12)) c.size - i * (ps + 12)
  · rw [ite_eq_left (by omega), ite_eq_left hj, Bytes.getElem?_eq_getD (by omega),
      Bytes.getElem?_eq_getD (by omega), getD_writeMasked, ite_eq_right]
    intro h
    have := h.1
    omega
  · rw [ite_eq_right (by omega), ite_eq_right hj]

/-- The same for a complete write. -/
theorem pageAt_applyWrite_below (ps : Nat) (c : Bytes) (off : Nat) (bytes : Bytes) (i : Nat)
    (hoff : (i + 1) * (ps + 12) ≤ off) (hsz : (i + 1) * (ps + 12) ≤ c.size) :
    pageAt ps (applyWrite c off bytes) i = pageAt ps c i :=
  pageAt_writeMasked_below ps c off bytes _ 0 i hoff hsz

/-- The page at the offset of a torn write is a byte-wise mix of the old page and the first
page of the written bytes. -/
theorem pageAt_writeMasked_at (ps : Nat) (c : Bytes) (bytes : Bytes) (keep : Nat → Bool)
    (tail : Nat) (i : Nat) (hsz : (i + 1) * (ps + 12) ≤ c.size) :
    Mix (pageAt ps c i) (bytes.extract 0 (ps + 12))
      (pageAt ps (writeMasked c (i * (ps + 12)) bytes keep tail) i) := by
  have he : i * (ps + 12) + (ps + 12) = (i + 1) * (ps + 12) := by rw [Nat.add_mul]; omega
  have h : MixAt (pageAt ps c i) 0 bytes
      (pageAt ps (writeMasked c (i * (ps + 12)) bytes keep tail) i) := by
    have h0 := page_writeMasked c (i * (ps + 12)) (ps + 12) 0 bytes keep tail (by omega)
    rw [he] at h0
    exact h0
  have hs : (pageAt ps c i).size = ps + 12 := pageAt_size ps c i hsz
  refine ⟨h.1, fun j => ?_⟩
  rcases h.2 j with h1 | ⟨_, h2, h3⟩
  · exact Or.inl h1
  · by_cases hj : j < ps + 12
    · refine Or.inr ?_
      rw [h3, Nat.sub_zero, Array.getElem?_extract, ite_eq_left (by omega), Nat.zero_add]
    · refine Or.inl ?_
      rw [Array.getElem?_eq_none (by rw [h.1]; omega), Array.getElem?_eq_none (by omega)]

/-- The size of a file after a complete write of at least one byte. -/
theorem size_applyWrite_pos (c : Bytes) (off : Nat) (bytes : Bytes) (hb : bytes.size ≠ 0) :
    (applyWrite c off bytes).size = max c.size (off + bytes.size) := by
  rw [size_applyWrite, writeEnd, ite_eq_right hb]

/-- The page at the offset of a complete write is the first page of the written bytes. -/
theorem pageAt_applyWrite_at (ps : Nat) (c : Bytes) (bytes : Bytes) (i : Nat)
    (hb : ps + 12 ≤ bytes.size) :
    pageAt ps (applyWrite c (i * (ps + 12)) bytes) i = bytes.extract 0 (ps + 12) := by
  have he : (i + 1) * (ps + 12) = i * (ps + 12) + (ps + 12) := by rw [Nat.add_mul]; omega
  have hs := size_applyWrite_pos c (i * (ps + 12)) bytes (by omega)
  unfold pageAt
  apply Array.ext_getElem?
  intro j
  rw [Array.getElem?_extract, Array.getElem?_extract]
  by_cases hj : j < ps + 12
  · rw [ite_eq_left (by omega), ite_eq_left (by omega), Bytes.getElem?_eq_getD (by omega),
      getD_applyWrite, ite_eq_left ⟨by omega, by omega⟩, Nat.add_sub_cancel_left, Nat.zero_add,
      Bytes.getElem?_eq_getD (by omega)]
  · rw [ite_eq_right (by omega), ite_eq_right (by omega)]

/-- A complete write of exactly one page puts that page at its offset. -/
theorem pageAt_applyWrite_page (ps : Nat) (c : Bytes) (bytes : Bytes) (i : Nat)
    (hb : bytes.size = ps + 12) :
    pageAt ps (applyWrite c (i * (ps + 12)) bytes) i = bytes := by
  rw [pageAt_applyWrite_at ps c bytes i (by omega), ← hb]
  exact Array.extract_eq_self_of_le (Nat.le_refl _)

/-- Pages are read alike from two files that agree on them. -/
theorem pageAt_congr (ps : Nat) (c c' : Bytes) (i : Nat) (hs : (i + 1) * (ps + 12) ≤ c.size)
    (hs' : (i + 1) * (ps + 12) ≤ c'.size)
    (h : ∀ j, i * (ps + 12) ≤ j → j < (i + 1) * (ps + 12) → c.getD j 0 = c'.getD j 0) :
    pageAt ps c i = pageAt ps c' i := by
  have he : (i + 1) * (ps + 12) = i * (ps + 12) + (ps + 12) := by rw [Nat.add_mul]; omega
  unfold pageAt
  apply Array.ext_getElem?
  intro j
  rw [Array.getElem?_extract, Array.getElem?_extract]
  by_cases hj : j < ps + 12
  · rw [ite_eq_left (by omega), ite_eq_left (by omega), Bytes.getElem?_eq_getD (by omega),
      Bytes.getElem?_eq_getD (by omega), h _ (by omega) (by omega)]
  · rw [ite_eq_right (by omega), ite_eq_right (by omega)]

/-! ## The crash invariant under one write -/

/-- `Dur` reads only the number of durable pages, the snapshot and the durable partial page
of a ghost. -/
theorem Dur.congr {ps : Nat} {g g' : Ghost} {c : Bytes} (h : Dur ps g c) (hK : g'.K = g.K)
    (hs : g'.snap = g.snap) (hd : g'.dpage = g.dpage) : Dur ps g' c := by
  unfold Dur at h ⊢
  rw [hK, hs, hd]
  exact h

/--
`Dur` survives a write, torn or complete, that starts at page `n` at or after the durable
pages. A write beyond page `K` touches no durable byte. A write at page `K` must submit, as
its first page, a torn rewrite of the durable partial page that keeps its checksum (`hk`).
With no durable partial page there is nothing to keep.
-/
theorem Dur.writeMasked_page {ps : Nat} {g : Ghost} {c : Bytes} (h : Dur ps g c) (n : Nat)
    (bytes : Bytes) (keep : Nat → Bool) (tail : Nat) (hn : g.K ≤ n)
    (hk : n = g.K → ∀ d0 a, g.dpage = some (d0, a) → Kept d0 a (bytes.extract 0 (ps + 12))) :
    Dur ps g (writeMasked c (n * (ps + 12)) bytes keep tail) := by
  obtain ⟨h1, h2, h3⟩ := h
  have hle := size_le_writeMasked c (n * (ps + 12)) bytes keep tail
  refine ⟨Nat.le_trans h1 hle, fun i hi => ?_, fun d0 a hd => ?_⟩
  · rw [pageAt_writeMasked_below ps c _ bytes keep tail i
      (Nat.mul_le_mul_right _ (by omega))
      (Nat.le_trans (Nat.mul_le_mul_right _ (by omega)) h1)]
    exact h2 i hi
  · obtain ⟨h4, h5⟩ := h3 d0 a hd
    refine ⟨Nat.le_trans h4 hle, ?_⟩
    by_cases hnk : n = g.K
    · subst hnk
      exact TornRewrite.mix h5 (hk rfl d0 a hd) (pageAt_writeMasked_at ps c bytes keep tail _ h4)
    · rw [pageAt_writeMasked_below ps c _ bytes keep tail g.K
        (Nat.mul_le_mul_right _ (by omega)) h4]
      exact h5

/-- `Dur` survives a complete write under the conditions of `Dur.writeMasked_page`. -/
theorem Dur.applyWrite_page {ps : Nat} {g : Ghost} {c : Bytes} (h : Dur ps g c) (n : Nat)
    (bytes : Bytes) (hn : g.K ≤ n)
    (hk : n = g.K → ∀ d0 a, g.dpage = some (d0, a) → Kept d0 a (bytes.extract 0 (ps + 12))) :
    Dur ps g (applyWrite c (n * (ps + 12)) bytes) :=
  h.writeMasked_page n bytes _ 0 hn hk

/-- Every crash content of a file keeps `Dur` across one more write at page `n`, whatever
part of it landed (`Torn`), under the conditions of `Dur.writeMasked_page`. -/
theorem dur_of_torn {f : File} {ps : Nat} {g : Ghost} (hd : ∀ c, Cuts f c → Dur ps g c)
    (n : Nat) (bytes : Bytes) (hn : g.K ≤ n)
    (hk : n = g.K → ∀ d0 a, g.dpage = some (d0, a) → Kept d0 a (bytes.extract 0 (ps + 12)))
    {c : Bytes} (h : Torn f (n * (ps + 12)) bytes c) : Dur ps g c := by
  obtain ⟨c1, keep, tail, h1, rfl⟩ := h
  exact (hd c1 h1).writeMasked_page n bytes keep tail hn hk

/-- A one page write keeps `Kept` when the page it submits is itself kept. -/
theorem kept_extract_page {ps : Nat} {d0 : Bytes} {a : ActiveChecksum} {bytes : Bytes}
    (hb : bytes.size = ps + 12) (h : Kept d0 a bytes) : Kept d0 a (bytes.extract 0 (ps + 12)) := by
  rw [← hb, Array.extract_eq_self_of_le (Nat.le_refl _)]
  exact h

/-! ## The logical bytes of the full pages -/

theorem payload_succ (ps : Nat) (v : Bytes) (n : Nat) :
    payload ps v (n + 1) = payload ps v n ++ (pageAt ps v n).extract 0 ps := by
  simp [payload, List.range_succ, List.foldl_append]

/-- The logical bytes of the first `n` pages depend only on those pages. -/
theorem payload_congr (ps : Nat) (v v' : Bytes) (n : Nat)
    (h : ∀ i, i < n → pageAt ps v i = pageAt ps v' i) : payload ps v n = payload ps v' n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [payload_succ, payload_succ, ih (fun i hi => h i (by omega)), h n (by omega)]

/-- A write at or after page `n` leaves the logical bytes of the first `n` pages. -/
theorem payload_applyWrite (ps : Nat) (v : Bytes) (off : Nat) (bytes : Bytes) (n : Nat)
    (hoff : n * (ps + 12) ≤ off) (hsz : n * (ps + 12) ≤ v.size) :
    payload ps (applyWrite v off bytes) n = payload ps v n :=
  payload_congr ps _ _ n fun i hi =>
    pageAt_applyWrite_below ps v off bytes i
      (Nat.le_trans (Nat.mul_le_mul_right _ (by omega)) hoff)
      (Nat.le_trans (Nat.mul_le_mul_right _ (by omega)) hsz)

/-- The first `n` pages hold `n * ps` logical bytes when the file holds them. -/
theorem payload_size (ps : Nat) (v : Bytes) (n : Nat) (hsz : n * (ps + 12) ≤ v.size) :
    (payload ps v n).size = n * ps := by
  induction n with
  | zero => simp [payload]
  | succ n ih =>
    have hle : n * (ps + 12) ≤ (n + 1) * (ps + 12) := Nat.mul_le_mul_right _ (Nat.le_succ n)
    rw [payload_succ, Array.size_append, ih (by omega), Array.size_extract,
      pageAt_size ps v n hsz, Nat.add_mul]
    omega

end Commonware.Proofs.PagedInv
