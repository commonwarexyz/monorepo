import Commonware.Proofs.PagedReadEnv

/-!
# The logical bytes of buffered pages

`read.rs` keeps what a replay has read as a queue of `BufferState` values and a cursor.
This file says which logical bytes such a queue holds. It has no extracted function, only the
meaning that the theorems about `ReplayBuf` refer to. Each definition takes `img : Img`, the
bytes each `Bytes` handle shows: statements about a world `w` take `Buf.bytesIn w`. The
definitions read `img` only at the buffers of the batches (`*_congr`).

```text
 one BufferState with num_pages = 3, read from storage (pps = ps + 12):

   buffer   | page 0 (ps) | crc | page 1 (ps) | crc | page 2 (last_page_len) | crc |
   offsets  0             pps                 2*pps
   logical  [  page 0    ]      [  page 1    ]      [  page 2  ]           bufList

 the frozen tail is one BufferState with num_pages = 1 and no crc: buffer = the tail bytes.

 cursor (current_page = 1, offset_in_page = k) on the front state:

   streamOf = page 1 without its first k bytes ++ page 2 ++ every later BufferState
```
-/

namespace Commonware.Proofs.PagedRead

open Commonware
open commonware_runtime.utils.buffer.paged

/-- `n` elements of a byte array from index `i`, as a list. -/
def slice (a : Array U8) (i n : Nat) : List U8 := (a.toList.drop i).take n

theorem slice_length {a : Array U8} {i n : Nat} (h : i + n ≤ a.size) :
    (slice a i n).length = n := by
  simp only [slice, List.length_take, List.length_drop, Array.length_toList]
  omega

theorem slice_drop (a : Array U8) (i n k : Nat) :
    (slice a i n).drop k = slice a (i + k) (n - k) := by
  simp only [slice, List.drop_take, List.drop_drop]

theorem toList_extract (a : Array U8) (i j : Nat) :
    (a.extract i j).toList = slice a i (j - i) := by
  simp only [slice, Array.toList_extract, List.extract_eq_take_drop]

@[simp] theorem slice_zero (a : Array U8) (i : Nat) : slice a i 0 = [] := by
  simp [slice]

/-- A slice that covers the whole array is its list. -/
theorem slice_all {a : Array U8} {n : Nat} (h : a.size ≤ n) : slice a 0 n = a.toList := by
  simp only [slice, List.drop_zero]
  exact List.take_of_length_le (by simpa using h)

/-- Two adjacent slices are one slice. -/
theorem slice_append (a : Array U8) (i n m : Nat) :
    slice a i n ++ slice a (i + n) m = slice a i (n + m) := by
  simp only [slice]
  rw [← List.drop_drop, ← List.take_add]

section


/-- The logical length of page `i` of a buffered batch (`ReplayBuf::page_len`). -/
def pageLen (ps : Nat) (b : read.BufferState) (i : Nat) : Nat :=
  if i + 1 = b.num_pages.val.toNat then b.last_page_len.val.toNat else ps

/-- The logical bytes of page `i` of a buffered batch. -/
def pageList (img : Img) (pps ps : Nat) (b : read.BufferState) (i : Nat) : List U8 :=
  slice (img b.buffer) (i * pps) (pageLen ps b i)

/-- The logical bytes of the `k` pages from page `i`. -/
def pagesList (img : Img) (pps ps : Nat) (b : read.BufferState) : Nat → Nat → List U8
  | _, 0 => []
  | i, k + 1 => pageList img pps ps b i ++ pagesList img pps ps b (i + 1) k

/-- The logical bytes of the pages from page `i` to the last one. -/
def tailFrom (img : Img) (pps ps : Nat) (b : read.BufferState) (i : Nat) : List U8 :=
  pagesList img pps ps b i (b.num_pages.val.toNat - i)

/-- All logical bytes of a buffered batch. -/
def bufList (img : Img) (pps ps : Nat) (b : read.BufferState) : List U8 :=
  tailFrom img pps ps b 0

/-- The unread logical bytes of a batch with the cursor at byte `off` of page `cur`. -/
def headList (img : Img) (pps ps : Nat) (b : read.BufferState) (cur off : Nat) : List U8 :=
  if cur < b.num_pages.val.toNat then
    (pageList img pps ps b cur).drop off ++ tailFrom img pps ps b (cur + 1)
  else []

/-- The unread logical bytes of a queue of batches with the cursor in the front one. -/
def streamOf (img : Img) (pps ps : Nat) : List read.BufferState → Nat → Nat → List U8
  | [], _, _ => []
  | b :: rest, cur, off => headList img pps ps b cur off ++ rest.flatMap (bufList img pps ps)

/--
A buffered batch is well formed for page sizes `pps` and `ps`: it has a page, every page
lies inside the buffer, and the buffer is a Rust slice (its length fits a `usize`).
-/
structure BufOk (img : Img) (pps ps : Nat) (b : read.BufferState) : Prop where
  pages : 0 < b.num_pages.val.toNat
  le : ps ≤ pps
  fits : (b.num_pages.val.toNat - 1) * pps + b.last_page_len.val.toNat ≤ (img b.buffer).size
  small : (img b.buffer).size < 2 ^ 64

variable {img : Img} {pps ps : Nat} {b : read.BufferState}

/-- Page `i` of a well formed batch ends inside the buffer. -/
theorem BufOk.page_fits (h : BufOk img pps ps b) {i : Nat} (hi : i < b.num_pages.val.toNat) :
    i * pps + pageLen ps b i ≤ (img b.buffer).size := by
  have hf := h.fits
  unfold pageLen
  split
  · rename_i he
    have : i = b.num_pages.val.toNat - 1 := by omega
    rw [this]
    exact hf
  · rename_i hne
    have h1 : i + 1 ≤ b.num_pages.val.toNat - 1 := by omega
    have h2 := Nat.mul_le_mul_right pps h1
    rw [Nat.succ_mul] at h2
    have := h.le
    omega

theorem BufOk.pageList_length (h : BufOk img pps ps b) {i : Nat} (hi : i < b.num_pages.val.toNat) :
    (pageList img pps ps b i).length = pageLen ps b i :=
  slice_length (h.page_fits hi)

theorem tailFrom_step {i : Nat} (hi : i < b.num_pages.val.toNat) :
    tailFrom img pps ps b i = pageList img pps ps b i ++ tailFrom img pps ps b (i + 1) := by
  unfold tailFrom
  obtain ⟨k, hk⟩ : ∃ k, b.num_pages.val.toNat - i = k + 1 :=
    ⟨b.num_pages.val.toNat - i - 1, by omega⟩
  have hk' : b.num_pages.val.toNat - (i + 1) = k := by omega
  rw [hk, hk', pagesList]

theorem tailFrom_end {i : Nat} (hi : b.num_pages.val.toNat ≤ i) :
    tailFrom img pps ps b i = [] := by
  unfold tailFrom
  have : b.num_pages.val.toNat - i = 0 := by omega
  rw [this, pagesList]

/-- With the cursor at the start of the batch, every byte of it is unread. -/
theorem headList_zero (h : BufOk img pps ps b) :
    headList img pps ps b 0 0 = bufList img pps ps b := by
  unfold headList bufList
  rw [ite_eq_left h.pages, List.drop_zero, ← tailFrom_step h.pages]

/-- The cursor at the start of page `cur` sees the pages from `cur` on. -/
theorem headList_start (cur : Nat) : headList img pps ps b cur 0 = tailFrom img pps ps b cur := by
  unfold headList
  split
  · rename_i hc
    rw [List.drop_zero, ← tailFrom_step hc]
  · rename_i hc
    rw [tailFrom_end (by omega)]

/-- Skipping the rest of the current page puts the cursor at the start of the next page. -/
theorem headList_skip_page (h : BufOk img pps ps b) {cur off : Nat}
    (hc : cur < b.num_pages.val.toNat) :
    (headList img pps ps b cur off).drop (pageLen ps b cur - off) =
      headList img pps ps b (cur + 1) 0 := by
  rw [headList_start]
  unfold headList
  rw [ite_eq_left hc]
  apply List.drop_left'
  rw [List.length_drop, h.pageList_length hc]

/-- Skipping fewer bytes than the current page has left moves the cursor inside the page. -/
theorem headList_skip_within (h : BufOk img pps ps b) {cur off cnt : Nat}
    (hc : cur < b.num_pages.val.toNat) (hcnt : off + cnt ≤ pageLen ps b cur) :
    (headList img pps ps b cur off).drop cnt = headList img pps ps b cur (off + cnt) := by
  have he : ∀ o, headList img pps ps b cur o =
      (pageList img pps ps b cur).drop o ++ tailFrom img pps ps b (cur + 1) := by
    intro o
    unfold headList
    rw [ite_eq_left hc]
  rw [he, he, List.drop_append_of_le_length, List.drop_drop]
  rw [List.length_drop, h.pageList_length hc]
  omega

/-- The unread bytes of the current page, as the slice `chunk` returns. -/
theorem chunk_toList (cur off : Nat) :
    ((img b.buffer).extract (cur * pps + off) (cur * pps + pageLen ps b cur)).toList =
      (pageList img pps ps b cur).drop off := by
  rw [toList_extract, pageList, slice_drop]
  congr 1
  omega

/-- The unread bytes of the current page are a prefix of the unread bytes of the batch. -/
theorem headList_eq_chunk {cur off : Nat} (hc : cur < b.num_pages.val.toNat) :
    headList img pps ps b cur off =
      (pageList img pps ps b cur).drop off ++ tailFrom img pps ps b (cur + 1) := by
  unfold headList
  rw [ite_eq_left hc]

theorem BufOk.headList_length (h : BufOk img pps ps b) {cur off : Nat}
    (hc : cur < b.num_pages.val.toNat) :
    (headList img pps ps b cur off).length =
      pageLen ps b cur - off + (tailFrom img pps ps b (cur + 1)).length := by
  rw [headList_eq_chunk hc, List.length_append, List.length_drop, h.pageList_length hc]


/-! ## The definitions read `img` only at the buffers of the batches -/

section congr

variable {img' : Img}

theorem pageList_congr (he : img' b.buffer = img b.buffer) (i : Nat) :
    pageList img' pps ps b i = pageList img pps ps b i := by
  unfold pageList
  rw [he]

theorem pagesList_congr (he : img' b.buffer = img b.buffer) (i k : Nat) :
    pagesList img' pps ps b i k = pagesList img pps ps b i k := by
  induction k generalizing i with
  | zero => rfl
  | succ k ih => simp only [pagesList, pageList_congr he, ih]

theorem tailFrom_congr (he : img' b.buffer = img b.buffer) (i : Nat) :
    tailFrom img' pps ps b i = tailFrom img pps ps b i := by
  unfold tailFrom
  exact pagesList_congr he _ _

theorem bufList_congr (he : img' b.buffer = img b.buffer) :
    bufList img' pps ps b = bufList img pps ps b :=
  tailFrom_congr he 0

theorem headList_congr (he : img' b.buffer = img b.buffer) (cur off : Nat) :
    headList img' pps ps b cur off = headList img pps ps b cur off := by
  unfold headList
  rw [pageList_congr he, tailFrom_congr he]

theorem streamOf_congr {l : List read.BufferState} (he : ∀ s ∈ l, img' s.buffer = img s.buffer)
    (cur off : Nat) : streamOf img' pps ps l cur off = streamOf img pps ps l cur off := by
  cases l with
  | nil => rfl
  | cons x rest =>
    simp only [streamOf]
    rw [headList_congr (he x (List.mem_cons_self ..))]
    congr 1
    induction rest with
    | nil => rfl
    | cons y ys ih =>
      simp only [List.flatMap_cons]
      rw [bufList_congr (he y (by simp)), ih (fun s hs => he s (by
        rcases List.mem_cons.mp hs with rfl | hm
        · exact List.mem_cons_self ..
        · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hm)))]

theorem BufOk.congr (h : BufOk img pps ps b) (he : img' b.buffer = img b.buffer) :
    BufOk img' pps ps b :=
  ⟨h.pages, h.le, by rw [he]; exact h.fits, by rw [he]; exact h.small⟩

end congr

end

end Commonware.Proofs.PagedRead

