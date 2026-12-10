import Commonware.Proofs.PagedReadNew
import Commonware.Proofs.PagedValidate

/-!
# What a replay holds: the logical bytes of a paged blob

```text
 blob (visible bytes v)   | page 0 | crc | page 1 | crc | ... | page full-1 | crc |
 frozen tail (memory)                                                              | tail |
 content g v              [ page 0 ][ page 1 ] ...            [ page full-1 ]      [ tail ]
 offsets                  0         ps        2*ps            (full-1)*ps   full*ps      total
```

`Geom` is the shape a `PageReader` is built for: the logical page size, the number of stored
full pages and the frozen tail. `content g v` is the byte sequence a replay of that shape yields
from a blob that shows `v`. A page byte the blob does not have counts as 0, so the definition
needs no assumption on `v`. Such a page is never yielded: its read fails.

`ReplayAt g v r pos` is the invariant of a `Replay` whose next unread byte is byte `pos` of the
content: the buffer holds exactly `content[pos, reach)`, where `reach` is how far the reader
got, and every buffered stored page passed validation in full.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedRead

open Commonware Commonware.Proofs.Paged
open commonware_runtime.iobuf.buf (IoBuf)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.read (PageReader Replay ReplayBuf BufferState)

variable {img : Img}

/-- The shape of a replay: logical page size, stored full pages, frozen tail. -/
structure Geom where
  ps : Nat
  full : Nat
  tail : List U8

namespace Geom

variable (g : Geom) (v : Array U8)

/-- The physical page size. -/
def pps : Nat := g.ps + 12

/-- The logical size. -/
def total : Nat := g.full * g.ps + g.tail.length

/-- The logical bytes of stored page `p` as the blob shows them. -/
def page (p : Nat) : List U8 := (List.range g.ps).map fun i => v.getD (p * g.pps + i) 0

/-- The logical bytes of the `k` stored pages from page `p`. -/
def pages (p k : Nat) : List U8 := (List.range' p k).flatMap (g.page v)

/-- The logical bytes of the whole blob. -/
def content : List U8 := g.pages v 0 g.full ++ g.tail

/-- How far into the content a reader is that has taken `bp` pages. -/
def reach (bp : Nat) : Nat := min (bp * g.ps) g.total

/-- The logical length of page `bp`: a stored page, the frozen tail, or nothing. -/
def nextLen (bp : Nat) : Nat :=
  if bp < g.full then g.ps else if bp = g.full then g.tail.length else 0

theorem page_length (p : Nat) : (g.page v p).length = g.ps := by
  simp [page]

theorem pages_length (p k : Nat) : (g.pages v p k).length = k * g.ps := by
  induction k generalizing p with
  | zero => simp [pages]
  | succ k ih =>
    have := ih (p + 1)
    simp only [pages, List.range'_succ, List.flatMap_cons, List.length_append, page_length] at *
    rw [this, Nat.succ_mul]
    omega

theorem pages_succ (p k : Nat) : g.pages v p (k + 1) = g.page v p ++ g.pages v (p + 1) k := by
  simp [pages, List.range'_succ]

theorem pages_append (p k m : Nat) :
    g.pages v p (k + m) = g.pages v p k ++ g.pages v (p + k) m := by
  induction k generalizing p with
  | zero => simp [pages]
  | succ k ih =>
    rw [show k + 1 + m = (k + m) + 1 by omega, pages_succ, ih, pages_succ, List.append_assoc]
    congr 3
    omega

theorem content_length : (g.content v).length = g.total := by
  simp [content, pages_length, total]

/-- The bytes of `m` stored pages from page `bp` are a window of the content. -/
theorem content_window {bp m : Nat} (h : bp + m ≤ g.full) :
    ((g.content v).drop (bp * g.ps)).take (m * g.ps) = g.pages v bp m := by
  obtain ⟨k, hk⟩ : ∃ k, g.full = bp + m + k := ⟨g.full - (bp + m), by omega⟩
  have h1 : g.pages v 0 g.full = g.pages v 0 bp ++ (g.pages v bp m ++ g.pages v (bp + m) k) := by
    rw [hk, pages_append, pages_append]
    simp
  unfold content
  rw [h1, List.append_assoc, List.drop_left' (by rw [pages_length]), List.append_assoc,
    List.take_left' (by rw [pages_length])]

/-- The frozen tail is the content after the stored pages. -/
theorem content_tail : (g.content v).drop (g.full * g.ps) = g.tail := by
  unfold content
  rw [List.drop_left' (by rw [pages_length])]

end Geom

namespace Geom

variable (g : Geom) (v : Array U8)

/-- A stored page that lies inside the blob is a slice of it. -/
theorem page_eq_slice {p : Nat} (h : p * g.pps + g.ps ≤ v.size) :
    g.page v p = slice v (p * g.pps) g.ps := by
  apply List.ext_getElem
  · rw [page_length, slice_length h]
  · intro i h1 h2
    rw [page_length] at h1
    simp only [page, slice, List.getElem_map, List.getElem_range, List.getElem_take,
      List.getElem_drop, Array.getElem_toList]
    rw [Array.getD_eq_getD_getElem?, Array.getElem?_eq_getElem (by omega)]
    rfl

/-- Page `i` of a batch read at page `bp` is stored page `bp + i` of the blob. -/
theorem slice_batch {bp m i : Nat} (hi : i < m) (hin : (bp + m) * g.pps ≤ v.size) :
    slice (v.extract (bp * g.pps) ((bp + m) * g.pps)) (i * g.pps) g.ps = g.page v (bp + i) := by
  have h1 : (bp + i + 1) * g.pps ≤ (bp + m) * g.pps := Nat.mul_le_mul_right _ (by omega)
  have h2 : (bp + i) * g.pps + g.pps = (bp + i + 1) * g.pps := (Nat.succ_mul _ _).symm
  have h3 : (bp + i) * g.pps = bp * g.pps + i * g.pps := Nat.add_mul _ _ _
  have hpps : g.ps ≤ g.pps := Nat.le_add_right _ _
  rw [page_eq_slice g v (by omega)]
  apply List.ext_getElem
  · rw [slice_length (by rw [Array.size_extract]; omega), slice_length (by omega)]
  · intro j hj1 hj2
    rw [slice_length (by rw [Array.size_extract]; omega)] at hj1
    simp only [slice, List.getElem_take, List.getElem_drop, Array.getElem_toList,
      Array.getElem_extract]
    congr 1
    omega

end Geom

section state


/-- A batch read from storage, as `fill` builds it: `m` whole physical pages from page `bp`. -/
theorem batch_state (g : Geom) (v : Array U8) {bp m : Nat} (st : BufferState)
    (hbuf : img st.buffer = v.extract (bp * g.pps) ((bp + m) * g.pps))
    (hn : st.num_pages.val.toNat = m) (hl : st.last_page_len.val.toNat = g.ps) (hm : 0 < m)
    (hin : (bp + m) * g.pps ≤ v.size) (hsmall : m * g.pps < 2 ^ 64) :
    BufOk img g.pps g.ps st ∧ bufList img g.pps g.ps st = g.pages v bp m := by
  have hin' : bp * g.pps + m * g.pps ≤ v.size := by
    rw [← Nat.add_mul]
    exact hin
  have hsize : (img st.buffer).size = m * g.pps := by
    rw [hbuf, Array.size_extract, Nat.add_mul]
    omega
  have hpps : g.ps ≤ g.pps := Nat.le_add_right _ _
  refine ⟨⟨by omega, hpps, ?_, by omega⟩, ?_⟩
  · rw [hn, hl, hsize]
    obtain ⟨k, rfl⟩ : ∃ k, m = k + 1 := ⟨m - 1, by omega⟩
    rw [Nat.add_sub_cancel, Nat.succ_mul]
    omega
  · have hlen : ∀ i, pageLen g.ps st i = g.ps := by
      intro i
      unfold pageLen
      split
      · exact hl
      · rfl
    have key : ∀ k i, i + k = m → pagesList img g.pps g.ps st i k = g.pages v (bp + i) k := by
      intro k
      induction k with
      | zero => intro i _; simp [pagesList, Geom.pages]
      | succ k ih =>
        intro i hik
        rw [pagesList, Geom.pages_succ, ih (i + 1) (by omega)]
        congr 1
        unfold pageList
        rw [hlen, hbuf, Geom.slice_batch g v (by omega) hin]
    unfold bufList tailFrom
    rw [hn, Nat.sub_zero, key m 0 (by omega), Nat.add_zero]

/-- The frozen tail as `fill` hands it out: one page without a checksum record. -/
theorem tail_state (pps ps : Nat) (st : BufferState) (hpps : ps ≤ pps)
    (hn : st.num_pages.val.toNat = 1) (hl : st.last_page_len.val.toNat = (img st.buffer).size)
    (hsmall : (img st.buffer).size < 2 ^ 64) :
    BufOk img pps ps st ∧ bufList img pps ps st = (img st.buffer).toList := by
  refine ⟨⟨by omega, hpps, by rw [hn, hl]; omega, hsmall⟩, ?_⟩
  unfold bufList tailFrom
  rw [hn]
  show pageList img pps ps st 0 ++ pagesList img pps ps st 1 0 = _
  rw [pagesList, List.append_nil]
  unfold pageList pageLen
  rw [hn, ite_eq_left rfl, hl, Nat.zero_mul]
  exact slice_all (Nat.le_refl _)

end state


/-! ## The invariant of a replay -/

theorem take_drop_append {α : Type} (l : List α) (a n k : Nat) :
    (l.drop a).take n ++ (l.drop (a + n)).take k = (l.drop a).take (n + k) := by
  rw [List.take_add, List.drop_drop]

theorem drop_take_drop {α : Type} (l : List α) (a n k : Nat) :
    ((l.drop a).take n).drop k = (l.drop (a + k)).take (n - k) := by
  rw [List.drop_take, List.drop_drop]

/-- Stored page `p` of the blob passes validation and its checksum covers the whole page. -/
def PageFull (g : Geom) (v : Array U8) (p : Nat) : Prop :=
  ∃ c, pageResult (v.extract (p * g.pps) ((p + 1) * g.pps)) = some c ∧ c.len.toNat = g.ps

/-- The number of pages a reader of this shape can take: the stored pages and the tail. -/
def Geom.maxPage (g : Geom) : Nat := g.full + (if g.tail = [] then 0 else 1)

section inv

variable {B : Type}

/-- A reader has the shape `g`. These fields never change after `PageReader::new`, and a replay
of the rest of the blob (`Replay::seek_to`) ends at its end: the logical and physical ends are the
logical and physical sizes. -/
structure ReaderOk (img : Img) (g : Geom) (r : PageReader B) : Prop where
  ps_pos : 0 < g.ps
  ps_lt : g.ps < 2 ^ 16
  ps_eq : r.page_size.val.toNat = g.ps
  pps_eq : r.physical_page_size.val.toNat = g.ps + 12
  pbs_eq : r.physical_blob_size.toNat = g.full * (g.ps + 12)
  lbs_eq : r.logical_blob_size.toNat = g.total
  tail_lt : g.tail.length < g.ps
  partial_eq : match r.partial_page with
    | none => g.tail = []
    | some p => (img p).toList = g.tail ∧ g.tail ≠ []
  batch : 0 < r.batch_pages.val.toNat
  room : g.maxPage * (g.ps + 12) < 2 ^ 64
  lend : r.logical_end = r.logical_blob_size
  pend : r.physical_end = r.physical_blob_size

/--
The invariant of a replay over a blob that shows `v`, with its next unread byte at `pos`.

- `place_empty`: with nothing buffered the position is where the reader stands plus the seek
  offset kept for the next fill, and that offset lies inside the next page.
- `place_full`: otherwise the buffered bytes end where the reader stands.
- `bytes`: the buffer holds exactly the content from `pos` on.
- `valid`: every buffered stored page passed validation in full.
- `done`: an exhausted replay has buffered everything that is left of the blob.
-/
structure ReplayAt (img : Img) (g : Geom) (v : Array U8) (r : Replay B) (pos : Nat) : Prop where
  reader : ReaderOk img g r.reader
  buf : Inv img r.buffer
  buf_pps : r.buffer.physical_page_size = r.reader.physical_page_size
  buf_ps : r.buffer.page_size = r.reader.page_size
  bp_le : r.reader.blob_page.toNat ≤ g.maxPage
  place_empty : items r.buffer.buffers = [] →
    pos = g.reach r.reader.blob_page.toNat + r.buffer.offset_in_page.val.toNat ∧
      r.buffer.offset_in_page.val.toNat ≤ g.nextLen r.reader.blob_page.toNat
  place_full : items r.buffer.buffers ≠ [] →
    pos + r.buffer.remaining.val.toNat = g.reach r.reader.blob_page.toNat
  bytes : stream img r.buffer = ((g.content v).drop pos).take r.buffer.remaining.val.toNat
  valid : ∀ p, pos / g.ps ≤ p → p < r.reader.blob_page.toNat → p < g.full → PageFull g v p
  done : r.exhausted = true → r.buffer.remaining.val.toNat = g.total - pos

/-- A fresh replay is at position 0 with nothing buffered. -/
theorem replayAt_new (g : Geom) (v : Array U8) (rd : PageReader B) (h : ReaderOk img g rd)
    (h0 : rd.blob_page = 0) :
    ReplayAt img g v
      ⟨rd, ⟨rd.physical_page_size, rd.page_size, deque [], 0, 0, 0⟩, false⟩ 0 := by
  refine ⟨h, inv_empty _ _ _, rfl, rfl, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · simp [h0]
  · intro _
    simp [h0, Geom.reach]
  · intro hne
    simp at hne
  · simp
  · intro p _ hp
    simp [h0] at hp
  · intro hx
    cases hx


/-- The pages below `g.full` end inside the content. -/
theorem Geom.reach_of_le (g : Geom) {bp : Nat} (h : bp ≤ g.full) : g.reach bp = bp * g.ps := by
  unfold Geom.reach Geom.total
  have := Nat.mul_le_mul_right g.ps h
  omega

/-- Where a replay of the rest of the blob stops reading (`PageReader::seek_to_page` at the
logical size): the end of the stored pages. -/
theorem physEnd_full {g : Geom} {rd : PageReader B} (h : ReaderOk img g rd) :
    physEnd rd rd.logical_blob_size = rd.physical_blob_size := by
  have hps := h.ps_pos
  have hpsv := h.ps_eq
  have hpps := h.pps_eq
  have hpbs := h.pbs_eq
  have hlbs := h.lbs_eq
  have htl := h.tail_lt
  have hroom := h.room
  have hpbslt := rd.physical_blob_size.toNat_lt
  have hlbslt := rd.logical_blob_size.toNat_lt
  have hdiv : (rd.logical_blob_size / rd.page_size.val).toNat = g.full := by
    rw [UInt64.toNat_div, hlbs, hpsv]
    unfold Geom.total
    rw [Nat.add_comm, Nat.add_mul_div_right _ _ hps, Nat.div_eq_of_lt htl, Nat.zero_add]
  have hmod : (rd.logical_blob_size % rd.page_size.val).toNat = g.tail.length := by
    rw [UInt64.toNat_mod, hlbs, hpsv]
    unfold Geom.total
    rw [Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt htl]
  have hz : (rd.logical_blob_size % rd.page_size.val = 0) ↔ g.tail = [] := by
    constructor
    · intro e
      have := congrArg UInt64.toNat e
      rw [hmod] at this
      exact List.eq_nil_of_length_eq_zero this
    · intro e
      apply u64_ext
      rw [hmod, e]
      rfl
  have hmax : g.maxPage = g.full + (if g.tail = [] then 0 else 1) := rfl
  have hfull : g.full ≤ g.maxPage := by rw [hmax]; omega
  have hpbs_le : g.full * (g.ps + 12) ≤ g.maxPage * (g.ps + 12) := Nat.mul_le_mul_right _ hfull
  -- The page count `div_ceil` returns: the stored pages, plus one for a partial last page.
  have hc : (rd.logical_blob_size / rd.page_size.val +
      (if rd.logical_blob_size % rd.page_size.val = 0 then 0 else 1)).toNat = g.maxPage := by
    rw [hmax]
    by_cases ht : g.tail = []
    · rw [ite_eq_left (hz.mpr ht), ite_eq_left ht, UInt64.add_zero, hdiv]
      rfl
    · have hne : ¬rd.logical_blob_size % rd.page_size.val = 0 := fun e => ht (hz.mp e)
      rw [ite_eq_right hne, ite_eq_right ht]
      have hlt1 : g.full + 1 < 2 ^ 64 := by
        have : g.full + 1 ≤ g.maxPage := by rw [hmax, ite_eq_right ht]; exact Nat.le_refl _
        have hpos : 0 < g.ps + 12 := by omega
        have := Nat.le_mul_of_pos_right g.maxPage hpos
        omega
      rw [UInt64.toNat_add, hdiv]
      exact Nat.mod_eq_of_lt (by simpa using hlt1)
  have hm : (rd.logical_blob_size / rd.page_size.val +
      (if rd.logical_blob_size % rd.page_size.val = 0 then 0 else 1)).toNat *
      rd.physical_page_size.val.toNat < 2 ^ 64 := by rw [hc, hpps]; exact hroom
  apply u64_ext
  unfold physEnd
  simp only
  rw [ite_eq_left hm, toNat_toUInt64 (Nat.lt_of_le_of_lt (Nat.min_le_right _ _) hpbslt),
    UInt64.toNat_mul, Nat.mod_eq_of_lt hm, hc, hpps, hpbs]
  exact Nat.min_eq_right hpbs_le

/-- A seek inside the blob puts the replay at that offset. -/
theorem replayAt_seek {g : Geom} {v : Array U8} {r : Replay B} {pos : Nat}
    (h : ReplayAt img g v r pos) (offset : U64) (ho : offset.toNat ≤ g.total) :
    ReplayAt img g v (sought r offset) offset.toNat := by
  have hr := h.reader
  have hps := hr.ps_pos
  have hlt := offset.toNat_lt
  have hd := Nat.div_add_mod offset.toNat g.ps
  have hm := Nat.mod_lt offset.toNat hps
  have hc : g.ps * (offset.toNat / g.ps) = offset.toNat / g.ps * g.ps := Nat.mul_comm _ _
  have hbp : offset.toNat / g.ps ≤ g.full := by
    have htot : offset.toNat < (g.full + 1) * g.ps := by
      have := hr.tail_lt
      unfold Geom.total at ho
      rw [Nat.succ_mul]
      omega
    exact Nat.le_of_lt_succ ((Nat.div_lt_iff_lt_mul hps).mpr htot)
  have ebp : (offset.toNat / g.ps).toUInt64.toNat = offset.toNat / g.ps :=
    toNat_toUInt64 (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hlt)
  have eoff : (usz (offset.toNat % g.ps)).val.toNat = offset.toNat % g.ps :=
    usz_n (by omega)
  unfold sought
  rw [hr.ps_eq]
  refine ⟨⟨hr.ps_pos, hr.ps_lt, hr.ps_eq, hr.pps_eq, hr.pbs_eq, hr.lbs_eq, hr.tail_lt,
    hr.partial_eq, hr.batch, hr.room, rfl, physEnd_full hr⟩, inv_empty _ _ _, h.buf_pps,
    h.buf_ps, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · show (offset.toNat / g.ps).toUInt64.toNat ≤ g.maxPage
    rw [ebp]
    unfold Geom.maxPage
    omega
  · intro _
    show offset.toNat = g.reach (offset.toNat / g.ps).toUInt64.toNat +
        (usz (offset.toNat % g.ps)).val.toNat ∧
      (usz (offset.toNat % g.ps)).val.toNat ≤ g.nextLen (offset.toNat / g.ps).toUInt64.toNat
    rw [ebp, eoff, g.reach_of_le hbp]
    refine ⟨by omega, ?_⟩
    unfold Geom.nextLen
    split
    · omega
    · rename_i hnl
      have hfull : offset.toNat / g.ps = g.full := by omega
      rw [ite_eq_left hfull]
      unfold Geom.total at ho
      rw [hfull] at hc hd
      omega
  · intro hne
    simp at hne
  · simp
  · intro p hp1 hp2
    have hp2' : p < (offset.toNat / g.ps).toUInt64.toNat := hp2
    rw [ebp] at hp2'
    omega
  · intro hx
    have hle : r.reader.logical_blob_size.toNat ≤ offset.toNat := of_decide_eq_true hx
    rw [hr.lbs_eq] at hle
    show (0 : Usize).val.toNat = g.total - offset.toNat
    simp only [usize_zero_n]
    omega


/-- The buffered bytes of a replay are inside the content. -/
theorem ReplayAt.remaining_eq {g : Geom} {v : Array U8} {r : Replay B} {pos : Nat}
    (h : ReplayAt img g v r pos) :
    r.buffer.remaining.val.toNat = (((g.content v).drop pos).take
      r.buffer.remaining.val.toNat).length := by
  rw [← h.bytes]
  exact h.buf.count

theorem ReplayAt.remaining_le {g : Geom} {v : Array U8} {r : Replay B} {pos : Nat}
    (h : ReplayAt img g v r pos) : r.buffer.remaining.val.toNat ≤ g.total - pos := by
  have := h.remaining_eq
  rw [List.length_take, List.length_drop, Geom.content_length] at this
  omega

/-- The handles a replay holds: the batches it buffers, then the frozen tail of its reader. -/
def replayHandles (r : Replay B) : List Buf.Handle :=
  handlesOf r.buffer ++ (r.reader.partial_page.map Buf.Handle.bytes).toList

/-- Handles that show the same bytes give the replay the same bytes. -/
theorem replay_agree {w w' : World} {hs : List Buf.Handle} {r : Replay B}
    (hu : Buf.Unmoved (replayHandles r ++ hs) w w') :
    (∀ p, r.reader.partial_page = some p → Buf.bytesIn w' p = Buf.bytesIn w p) ∧
    ∀ s ∈ items r.buffer.buffers, Buf.bytesIn w' s.buffer = Buf.bytesIn w s.buffer := by
  refine ⟨fun p hp => Buf.bytesIn_unmoved hu ?_, fun s hm => Buf.bytesIn_unmoved hu ?_⟩
  · simp [replayHandles, hp]
  · simp only [replayHandles, handlesOf, List.mem_append, List.mem_map]
    exact Or.inl (Or.inl ⟨s, hm, rfl⟩)

theorem ReaderOk.congr {img' : Img} {g : Geom} {rd : PageReader B} (h : ReaderOk img g rd)
    (he : ∀ p, rd.partial_page = some p → img' p = img p) : ReaderOk img' g rd := by
  refine ⟨h.ps_pos, h.ps_lt, h.ps_eq, h.pps_eq, h.pbs_eq, h.lbs_eq, h.tail_lt, ?_, h.batch,
    h.room, h.lend, h.pend⟩
  have hp := h.partial_eq
  cases hq : rd.partial_page with
  | none => simp only [hq] at hp ⊢; exact hp
  | some p => simp only [hq] at hp ⊢; rw [he p hq]; exact hp

/-- `ReplayAt` reads `img` only at the frozen tail and the buffered batches. -/
theorem ReplayAt.congr {img' : Img} {g : Geom} {v : Array U8} {r : Replay B} {pos : Nat}
    (h : ReplayAt img g v r pos) (hp : ∀ p, r.reader.partial_page = some p → img' p = img p)
    (he : ∀ s ∈ items r.buffer.buffers, img' s.buffer = img s.buffer) :
    ReplayAt img' g v r pos :=
  ⟨h.reader.congr hp, h.buf.congr he, h.buf_pps, h.buf_ps, h.bp_le, h.place_empty,
    h.place_full, by rw [stream_congr he]; exact h.bytes, h.valid, h.done⟩

/--
`bytes::Buf::advance` on a replay in a world `w`, for a count within what is buffered: the
position moves by exactly that many bytes and the invariant is kept, at the bytes of the world
it returns in. The batches it passes are dropped: the handles that stay are valid with `hs` and
show the same bytes, and the world changes only at cells the replay's handles reached in `w`
(`Stays`: disk, requests, trace and the other cells are as in `w`).

Premises: `ReplayAt` at the bytes of `w`, the replay's handles valid in `w` with any others
`hs`, `cnt` at most what is buffered. Outcomes: ok as stated. Never a panic, a crash or
divergence.
-/
theorem wp_replay_advance {w : World} {hs : List Buf.Handle} {g : Geom} {v : Array U8}
    {r : Replay B} {pos : Nat} (h : ReplayAt (Buf.bytesIn w) g v r pos)
    (hb : Buf.Bufs w (replayHandles r ++ hs)) (cnt : Usize)
    (hc : cnt.val.toNat ≤ r.buffer.remaining.val.toNat) :
    wp (Replay.Buf.advance r cnt)
      { ok := fun x w' => Buf.Bufs w' (replayHandles x.2 ++ hs) ∧
          Buf.Unmoved (replayHandles x.2 ++ hs) w w' ∧
          Buf.Stays (Buf.foot w (replayHandles r)) w w' ∧
          ReplayAt (Buf.bytesIn w') g v x.2 (pos + cnt.val.toNat) ∧
          x.2.buffer.remaining.val.toNat = r.buffer.remaining.val.toNat - cnt.val.toNat ∧
          x.2.reader = r.reader ∧ x.2.exhausted = r.exhausted } w := by
  show wp (ReplayBuf.Buf.advance r.buffer cnt >>= fun x => pure ((), { r with buffer := x.2 }))
    _ w
  rw [wp_bind]
  rw [replayHandles, List.append_assoc] at hb
  refine wp_mono (advance_world r.buffer cnt h.buf hb) ?_ id (fun _ => id) id
  rintro ⟨u, b'⟩ w' ⟨⟨hbw, huw, hstw, -⟩, hinv, hstream, hpps, hps, hE, hStay⟩
  have hstw : Buf.Stays (Buf.foot w (replayHandles r)) w w' := hstw.mono
    (Buf.foot_mono fun x hx => by rw [replayHandles]; exact List.mem_append_left _ hx)
  simp only [Post.bind_ok, wp_pure]
  simp only at hinv hstream hpps hps hE hStay
  have hcount := h.buf.count
  have hrem' : b'.remaining.val.toNat = r.buffer.remaining.val.toNat - cnt.val.toNat := by
    rw [hinv.count, hstream, List.length_drop, ← hcount]
  have hbytes : stream (Buf.bytesIn w) b' = ((g.content v).drop (pos + cnt.val.toNat)).take
      b'.remaining.val.toNat := by
    rw [hstream, h.bytes, drop_take_drop, hrem']
  have hat : ReplayAt (Buf.bytesIn w) g v { r with buffer := b' } (pos + cnt.val.toNat) := by
    refine ⟨h.reader, hinv, hpps.trans h.buf_pps, hps.trans h.buf_ps, h.bp_le, ?_, ?_,
      hbytes, ?_, fun hx => by
        show b'.remaining.val.toNat = g.total - (pos + cnt.val.toNat)
        have := h.done hx
        omega⟩
    · intro he
      show pos + cnt.val.toNat = g.reach r.reader.blob_page.toNat + b'.offset_in_page.val.toNat ∧
        b'.offset_in_page.val.toNat ≤ g.nextLen r.reader.blob_page.toNat
      by_cases hemp : items r.buffer.buffers = []
      · obtain ⟨hpos, hoff⟩ := h.place_empty hemp
        have hs0 : stream (Buf.bytesIn w) r.buffer = [] := by rw [stream_def, hemp]; rfl
        have hr0 : r.buffer.remaining.val.toNat = 0 := by rw [hcount, hs0]; rfl
        rw [(hStay hemp).2]
        exact ⟨by omega, hoff⟩
      · have hfull := h.place_full hemp
        have hs0 : stream (Buf.bytesIn w) b' = [] := by rw [stream_def, he]; rfl
        have hlen : r.buffer.remaining.val.toNat ≤ cnt.val.toNat := by
          have := congrArg List.length hs0
          rw [hstream, List.length_drop, ← hcount] at this
          simp only [List.length_nil] at this
          omega
        rcases hE he with h0 | ⟨hemp', -⟩
        · rw [h0]
          exact ⟨by omega, Nat.zero_le _⟩
        · exact absurd hemp' hemp
    · intro hne
      show pos + cnt.val.toNat + b'.remaining.val.toNat = g.reach r.reader.blob_page.toNat
      have hemp : items r.buffer.buffers ≠ [] := fun he => hne (hStay he).1
      have := h.place_full hemp
      omega
    · intro p hp1 hp2 hp3
      exact h.valid p (Nat.le_trans (Nat.div_le_div_right (Nat.le_add_right _ _)) hp1) hp2 hp3
  have hW : Buf.Bufs w' (replayHandles { r with buffer := b' } ++ hs) ∧
      Buf.Unmoved (replayHandles { r with buffer := b' } ++ hs) w w' := by
    simp only [replayHandles, List.append_assoc]
    exact ⟨hbw, huw⟩
  have he := replay_agree hW.2
  exact ⟨hW.1, hW.2, hstw, hat.congr he.1 he.2, hrem', trivial, trivial⟩

/-- The unread bytes of a batch whose first `off` bytes are skipped. -/
theorem headList_drop {pps ps : Nat} {b : BufferState} (h : BufOk img pps ps b) {off : Nat}
    (ho : off ≤ pageLen ps b 0) :
    headList img pps ps b 0 off = (bufList img pps ps b).drop off := by
  have := headList_skip_within h (cur := 0) (off := 0) (cnt := off) h.pages (by omega)
  rw [headList_zero h, Nat.zero_add] at this
  exact this.symm

/--
A fill that read `m` stored pages from the page the reader stood at, all of them valid in
full: `push` does not overflow and the replay keeps its position with those pages buffered.
-/
theorem replayAt_push_batch {g : Geom} {v : Array U8} {r : Replay B} {pos : Nat}
    (h : ReplayAt img g v r pos) (rd : PageReader B) (st : BufferState) (n : Usize) {m : Nat}
    (hrd : ReaderOk img g rd) (hpps : rd.physical_page_size = r.reader.physical_page_size)
    (hps : rd.page_size = r.reader.page_size)
    (hbp : rd.blob_page.toNat = r.reader.blob_page.toNat + m)
    (hbuf : img st.buffer = v.extract (r.reader.blob_page.toNat * g.pps)
      ((r.reader.blob_page.toNat + m) * g.pps))
    (hn : st.num_pages.val.toNat = m) (hl : st.last_page_len.val.toNat = g.ps) (hm : 0 < m)
    (hin : (r.reader.blob_page.toNat + m) * g.pps ≤ v.size)
    (hfull : r.reader.blob_page.toNat + m ≤ g.full) (hnb : n.val.toNat = m * g.ps)
    (hvalid : ∀ p, r.reader.blob_page.toNat ≤ p → p < r.reader.blob_page.toNat + m →
      PageFull g v p)
    (hex : r.exhausted = false) :
    ReplayBuf.push r.buffer st n = pure ((), pushed r.buffer st n) ∧
      ReplayAt img g v ⟨rd, pushed r.buffer st n, r.exhausted⟩ pos := by
  have hr := h.reader
  have hbpps : r.buffer.physical_page_size.val.toNat = g.pps := by
    rw [h.buf_pps, hr.pps_eq]; rfl
  have hbps : r.buffer.page_size.val.toNat = g.ps := by rw [h.buf_ps, hr.ps_eq]
  have hpbs := r.reader.physical_blob_size.toNat_lt
  have hlbs := r.reader.logical_blob_size.toNat_lt
  have h1 : (r.reader.blob_page.toNat + m) * g.pps ≤ g.full * g.pps :=
    Nat.mul_le_mul_right _ hfull
  have h2 : (r.reader.blob_page.toNat + m) * g.ps ≤ g.full * g.ps := Nat.mul_le_mul_right _ hfull
  have h3 : (r.reader.blob_page.toNat + m) * g.pps =
      r.reader.blob_page.toNat * g.pps + m * g.pps := Nat.add_mul _ _ _
  have h4 : (r.reader.blob_page.toNat + m) * g.ps =
      r.reader.blob_page.toNat * g.ps + m * g.ps := Nat.add_mul _ _ _
  have hpbs' : g.full * g.pps < 2 ^ 64 := by
    have := hr.pbs_eq
    unfold Geom.pps
    omega
  have htot : g.total < 2 ^ 64 := by rw [← hr.lbs_eq]; exact hlbs
  have htot' : g.full * g.ps ≤ g.total := Nat.le_add_right _ _
  obtain ⟨hok, hlist⟩ := batch_state g v st hbuf hn hl hm hin (by omega)
  have hreach := g.reach_of_le (Nat.le_trans (Nat.le_add_right _ m) hfull)
  have hreach' := g.reach_of_le hfull
  have hremle := h.remaining_le
  have hpl : pageLen g.ps st 0 = g.ps := by
    unfold pageLen
    split
    · exact hl
    · rfl
  have hwin := g.content_window v hfull
  have hmps : g.ps ≤ m * g.ps := Nat.le_mul_of_pos_left _ hm
  by_cases hemp : items r.buffer.buffers = []
  · obtain ⟨hpos, hoff⟩ := h.place_empty hemp
    have hnl : g.nextLen r.reader.blob_page.toNat = g.ps := by
      unfold Geom.nextLen
      rw [ite_eq_left (by omega)]
    have hs0 : stream img r.buffer = [] := by rw [stream_def, hemp]; rfl
    have hr0 : r.buffer.remaining.val.toNat = 0 := by rw [h.buf.count, hs0]; rfl
    have hskip : pushSkip r.buffer = r.buffer.offset_in_page.val.toNat := by
      simp [pushSkip, hemp]
    have hfit : r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer) < 2 ^ 64 := by
      rw [hr0, hskip, hnb]; omega
    obtain ⟨hinv, hstr⟩ := push_inv r.buffer st n h.buf (by rw [hbpps, hbps]; exact hok)
      (by rw [hbpps, hbps, hlist, Geom.pages_length, hnb])
      (fun _ => by rw [hbps, hpl]; omega) hfit
    refine ⟨push_eq r.buffer st n hfit, hrd, hinv, h.buf_pps.trans hpps.symm,
      h.buf_ps.trans hps.symm, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · rw [hbp]; unfold Geom.maxPage; omega
    · intro he
      simp [pushed] at he
    · intro _
      show pos + (usz (r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer))).val.toNat
        = g.reach rd.blob_page.toNat
      rw [usz_n hfit, hbp, hreach', hr0, hskip, hnb, hpos, hreach]
      omega
    · show stream img (pushed r.buffer st n) = _
      rw [hstr, hs0, List.nil_append, hemp]
      simp only [List.isEmpty_nil, ite_true]
      show _ = ((g.content v).drop pos).take
        (usz (r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer))).val.toNat
      rw [usz_n hfit, hr0, hskip, hnb, Nat.zero_add, hbpps, hbps,
        headList_drop hok (by rw [hpl]; omega), hlist, ← hwin, drop_take_drop, hpos, hreach]
    · intro p hp1 hp2 hp3
      rw [hbp] at hp2
      have hle : r.reader.blob_page.toNat ≤ pos / g.ps := by
        rw [hpos, hreach]
        exact (Nat.le_div_iff_mul_le hr.ps_pos).mpr (Nat.le_add_right _ _)
      exact hvalid p (Nat.le_trans hle hp1) hp2
    · intro hx
      rw [hex] at hx
      cases hx
  · have hfullp := h.place_full hemp
    have hskip : pushSkip r.buffer = 0 := by
      unfold pushSkip
      cases hb : items r.buffer.buffers with
      | nil => exact absurd hb hemp
      | cons x xs => simp
    have hne : (items r.buffer.buffers).isEmpty = false := by
      cases hb : items r.buffer.buffers with
      | nil => exact absurd hb hemp
      | cons x xs => rfl
    have hfit : r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer) < 2 ^ 64 := by
      rw [hskip, hnb]; omega
    obtain ⟨hinv, hstr⟩ := push_inv r.buffer st n h.buf (by rw [hbpps, hbps]; exact hok)
      (by rw [hbpps, hbps, hlist, Geom.pages_length, hnb]) (fun he => absurd he hemp) hfit
    refine ⟨push_eq r.buffer st n hfit, hrd, hinv, h.buf_pps.trans hpps.symm,
      h.buf_ps.trans hps.symm, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · rw [hbp]; unfold Geom.maxPage; omega
    · intro he
      simp [pushed] at he
    · intro _
      show pos + (usz (r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer))).val.toNat
        = g.reach rd.blob_page.toNat
      rw [usz_n hfit, hbp, hreach', hskip, hnb]
      omega
    · show stream img (pushed r.buffer st n) = _
      rw [hstr, h.bytes, hne]
      simp only [Bool.false_eq_true, ite_false]
      show _ = ((g.content v).drop pos).take
        (usz (r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer))).val.toNat
      rw [usz_n hfit, hskip, hnb, Nat.sub_zero, hbpps, hbps, hlist, ← hwin, ← take_drop_append]
      congr 3
      omega
    · intro p hp1 hp2 hp3
      rw [hbp] at hp2
      by_cases hlt : p < r.reader.blob_page.toNat
      · exact h.valid p hp1 hlt hp3
      · exact hvalid p (by omega) hp2
    · intro hx
      rw [hex] at hx
      cases hx


/--
A fill that handed out the frozen tail: `push` does not overflow and the replay keeps its
position with the tail buffered. The reader then stands past the last page.
-/
theorem replayAt_push_tail {g : Geom} {v : Array U8} {r : Replay B} {pos : Nat}
    (h : ReplayAt img g v r pos) (rd : PageReader B) (st : BufferState) (n : Usize)
    (hrd : ReaderOk img g rd) (hpps : rd.physical_page_size = r.reader.physical_page_size)
    (hps : rd.page_size = r.reader.page_size) (hat : r.reader.blob_page.toNat = g.full)
    (hbp : rd.blob_page.toNat = g.full + 1) (hbuf : (img st.buffer).toList = g.tail)
    (hne : g.tail ≠ []) (hn : st.num_pages.val.toNat = 1)
    (hl : st.last_page_len.val.toNat = g.tail.length) (hnb : n.val.toNat = g.tail.length)
    (hex : r.exhausted = false) :
    ReplayBuf.push r.buffer st n = pure ((), pushed r.buffer st n) ∧
      ReplayAt img g v ⟨rd, pushed r.buffer st n, r.exhausted⟩ pos := by
  have hr := h.reader
  have hbpps : r.buffer.physical_page_size.val.toNat = g.pps := by
    rw [h.buf_pps, hr.pps_eq]; rfl
  have hbps : r.buffer.page_size.val.toNat = g.ps := by rw [h.buf_ps, hr.ps_eq]
  have hlbs := r.reader.logical_blob_size.toNat_lt
  have htot : g.total < 2 ^ 64 := by rw [← hr.lbs_eq]; exact hlbs
  have htl := hr.tail_lt
  have hsize : (img st.buffer).size = g.tail.length := by
    rw [← hbuf, Array.length_toList]
  have htotal : g.total = g.full * g.ps + g.tail.length := rfl
  obtain ⟨hok, hlist⟩ := tail_state g.pps g.ps st (Nat.le_add_right _ _) hn (by rw [hl, hsize])
    (by omega)
  rw [hbuf] at hlist
  have hreach : g.reach r.reader.blob_page.toNat = g.full * g.ps := by
    rw [hat]; exact g.reach_of_le (Nat.le_refl _)
  have hreach' : g.reach (g.full + 1) = g.total := by
    unfold Geom.reach
    rw [Nat.succ_mul]
    omega
  have hremle := h.remaining_le
  have hpl : pageLen g.ps st 0 = g.tail.length := by
    unfold pageLen
    rw [hn, ite_eq_left rfl, hl]
  have htail := g.content_tail v
  have hclen := g.content_length v
  by_cases hemp : items r.buffer.buffers = []
  · obtain ⟨hpos, hoff⟩ := h.place_empty hemp
    have hnl : g.nextLen r.reader.blob_page.toNat = g.tail.length := by
      unfold Geom.nextLen
      rw [hat, ite_eq_right (Nat.lt_irrefl _), ite_eq_left rfl]
    rw [hnl] at hoff
    have hs0 : stream img r.buffer = [] := by rw [stream_def, hemp]; rfl
    have hr0 : r.buffer.remaining.val.toNat = 0 := by rw [h.buf.count, hs0]; rfl
    have hskip : pushSkip r.buffer = r.buffer.offset_in_page.val.toNat := by
      simp [pushSkip, hemp]
    have hfit : r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer) < 2 ^ 64 := by
      rw [hr0, hskip, hnb]; omega
    obtain ⟨hinv, hstr⟩ := push_inv r.buffer st n h.buf (by rw [hbpps, hbps]; exact hok)
      (by rw [hbpps, hbps, hlist, hnb]) (fun _ => by rw [hbps, hpl]; exact hoff) hfit
    refine ⟨push_eq r.buffer st n hfit, hrd, hinv, h.buf_pps.trans hpps.symm,
      h.buf_ps.trans hps.symm, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · rw [hbp]; unfold Geom.maxPage; rw [ite_eq_right hne]; exact Nat.le_refl _
    · intro he
      simp [pushed] at he
    · intro _
      show pos + (usz (r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer))).val.toNat
        = g.reach rd.blob_page.toNat
      rw [usz_n hfit, hbp, hreach', hr0, hskip, hnb, hpos, hreach]
      omega
    · show stream img (pushed r.buffer st n) = _
      rw [hstr, hs0, List.nil_append, hemp]
      simp only [List.isEmpty_nil, ite_true]
      show _ = ((g.content v).drop pos).take
        (usz (r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer))).val.toNat
      rw [usz_n hfit, hr0, hskip, hnb, Nat.zero_add, hbpps, hbps,
        headList_drop hok (by rw [hpl]; exact hoff), hlist, hpos, hreach, ← List.drop_drop, htail]
      exact (List.take_of_length_le (by rw [List.length_drop]; omega)).symm
    · intro p hp1 hp2 hp3
      exact h.valid p hp1 (by rw [hat]; exact hp3) hp3
    · intro hx
      rw [hex] at hx
      cases hx
  · have hfullp := h.place_full hemp
    have hskip : pushSkip r.buffer = 0 := by
      unfold pushSkip
      cases hb : items r.buffer.buffers with
      | nil => exact absurd hb hemp
      | cons x xs => simp
    have hne' : (items r.buffer.buffers).isEmpty = false := by
      cases hb : items r.buffer.buffers with
      | nil => exact absurd hb hemp
      | cons x xs => rfl
    have hfit : r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer) < 2 ^ 64 := by
      rw [hskip, hnb]; omega
    obtain ⟨hinv, hstr⟩ := push_inv r.buffer st n h.buf (by rw [hbpps, hbps]; exact hok)
      (by rw [hbpps, hbps, hlist, hnb]) (fun he => absurd he hemp) hfit
    refine ⟨push_eq r.buffer st n hfit, hrd, hinv, h.buf_pps.trans hpps.symm,
      h.buf_ps.trans hps.symm, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · rw [hbp]; unfold Geom.maxPage; rw [ite_eq_right hne]; exact Nat.le_refl _
    · intro he
      simp [pushed] at he
    · intro _
      show pos + (usz (r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer))).val.toNat
        = g.reach rd.blob_page.toNat
      rw [usz_n hfit, hbp, hreach', hskip, hnb]
      omega
    · show stream img (pushed r.buffer st n) = _
      rw [hstr, h.bytes, hne']
      simp only [Bool.false_eq_true, ite_false]
      show _ = ((g.content v).drop pos).take
        (usz (r.buffer.remaining.val.toNat + (n.val.toNat - pushSkip r.buffer))).val.toNat
      rw [usz_n hfit, hskip, hnb, Nat.sub_zero, hbpps, hbps, hlist]
      have hsplit : g.tail = ((g.content v).drop pos).drop r.buffer.remaining.val.toNat := by
        rw [List.drop_drop, ← htail]
        congr 1
        omega
      rw [List.take_of_length_le (l := (g.content v).drop pos) (i := _ + g.tail.length)
        (by rw [List.length_drop]; omega)]
      conv => lhs; rw [hsplit]
      exact List.take_append_drop _ _
    · intro p hp1 hp2 hp3
      exact h.valid p hp1 (by rw [hat]; exact hp3) hp3
    · intro hx
      rw [hex] at hx
      cases hx


/--
`Replay::seek_to` on a replay that satisfies the invariant: an offset past the size gives
`Err(BlobInsufficientLength)` and changes nothing, the world included. Any other offset gives
`sought r offset`, which is at that offset by `replayAt_seek`. Emptying the buffer drops its
batches: the other handles `hs` stay valid, are spared (`Buf.Spared`) and show the same bytes,
and the world changes only at cells the batches reached in `w`. The read handles of the queued
batches drop without effect and their reads stay pending. It issues no request.

Premises: `ReplayAt` at any bytes `img`, the buffer's handles valid in `w` with `hs`, every
queued batch holding the handle of a started read. Outcomes: ok as stated. Never a panic, a
crash or divergence.
-/
theorem wp_seek {g : Geom} {v : Array U8} {r : Replay B} {pos : Nat} {w : World}
    {hs : List Buf.Handle} (h : ReplayAt img g v r pos) (offset : U64)
    (hb : Buf.Bufs w (handlesOf r.buffer ++ hs))
    (hq : ∀ x ∈ items r.reader.inflight, ∃ t, x.read = Commonware.Glue.readHandle t) :
    wp (Replay.seek_to r offset)
      { ok := fun res w' =>
          if g.total < offset.toNat then res = (.Err .BlobInsufficientLength, r) ∧ w' = w
          else res = (.Ok (), sought r offset) ∧ Buf.Bufs w' hs ∧
            Buf.Spared hs w w' ∧ Buf.Unmoved hs w w' ∧
            Buf.Stays (Buf.foot w (handlesOf r.buffer)) w w' } w := by
  have hps := h.reader.ps_pos
  have hw := wp_seek_to r offset (by rw [h.reader.ps_eq]; omega) hb hq
  rwa [h.reader.lbs_eq] at hw

/-- A replay whose reader has taken every page has buffered everything that is left. -/
theorem ReplayAt.remaining_of_taken {g : Geom} {v : Array U8} {r : Replay B} {pos : Nat}
    (h : ReplayAt img g v r pos) (hd : g.total ≤ r.reader.blob_page.toNat * g.ps) :
    r.buffer.remaining.val.toNat = g.total - pos := by
  have hreach : g.reach r.reader.blob_page.toNat = g.total := by
    unfold Geom.reach
    omega
  by_cases hemp : items r.buffer.buffers = []
  · obtain ⟨hpos, -⟩ := h.place_empty hemp
    have hs0 : stream img r.buffer = [] := by rw [stream_def, hemp]; rfl
    have hr0 : r.buffer.remaining.val.toNat = 0 := by rw [h.buf.count, hs0]; rfl
    omega
  · have := h.place_full hemp
    omega

/-- A fill that found no page left marks the replay exhausted. -/
theorem replayAt_exhaust {g : Geom} {v : Array U8} {r : Replay B} {pos : Nat}
    (h : ReplayAt img g v r pos) (hd : g.total ≤ r.reader.blob_page.toNat * g.ps) :
    ReplayAt img g v { r with exhausted := true } pos :=
  ⟨h.reader, h.buf, h.buf_pps, h.buf_ps, h.bp_le, h.place_empty, h.place_full, h.bytes, h.valid,
    fun _ => h.remaining_of_taken hd⟩

/-- An exhausted replay has buffered everything that is left of the blob. -/
theorem ReplayAt.exhausted_all {g : Geom} {v : Array U8} {r : Replay B} {pos : Nat}
    (h : ReplayAt img g v r pos) (hx : r.exhausted = true) :
    r.buffer.remaining.val.toNat = g.total - pos :=
  h.done hx

/-- `bytes::Buf::remaining` of a replay is the counter of its buffer. -/
theorem replay_remaining_eq (r : Replay B) :
    Replay.Buf.remaining r = pure r.buffer.remaining := rfl

/--
`bytes::Buf::chunk` of a replay in a world `w`: the unread bytes of the current page as the
replay's handles show them in `w`, read in place.

Premises: `ReplayAt` at the bytes of `w`, the replay's handles valid in `w` with any others
`hs`. Outcomes: ok with the world unchanged. Never a panic, a crash or divergence.
-/
theorem wp_replay_chunk {w : World} {hs : List Buf.Handle} {g : Geom} {v : Array U8}
    {r : Replay B} {pos : Nat} (h : ReplayAt (Buf.bytesIn w) g v r pos)
    (hb : Buf.Bufs w (replayHandles r ++ hs)) :
    wp (Replay.Buf.chunk r)
      { ok := fun a w' => w' = w ∧ a = chunkOf (Buf.bytesIn w) r.buffer } w := by
  unfold Replay.Buf.chunk
  show wp (ReplayBuf.Buf.chunk r.buffer >>= fun t => pure t) _ w
  rw [bind_pure]
  rw [replayHandles, List.append_assoc] at hb
  exact wp_chunk r.buffer h.buf.toShape hb

/-- The chunk is a prefix of the content from the position on. -/
theorem replay_chunk_prefix {g : Geom} {v : Array U8} {r : Replay B} {pos : Nat}
    (h : ReplayAt img g v r pos) :
    ∃ rest, ((g.content v).drop pos).take r.buffer.remaining.val.toNat =
      (chunkOf img r.buffer).toList ++ rest := by
  rw [← h.bytes]
  exact chunkOf_prefix r.buffer h.buf.toShape

end inv

end Commonware.Proofs.PagedRead

