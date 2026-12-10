import Commonware.Proofs.PagedReadCursor

/-!
# The replay buffer (`ReplayBuf` of `read.rs`)

"Sync buffering component that implements the `Buf` trait. This accumulates `BufferState`
from multiple fills and provides navigation across pages while skipping CRCs."

The theorems are about the generated definitions. `stream img rb` is the list of unread
logical bytes (`PagedReadCursor.lean`) when each `Bytes` shows `img`, `Inv img rb` the
invariant. In a world `w` the bytes are `Buf.bytesIn w`, and the handles of the batches
(`handlesOf rb`) are valid there.

```text
 new               a pure equation: an empty buffer, Inv, stream = []
 clear             the empty buffer. It drops the batches: the other handles show the same
                   bytes, only cells the batches reached change (wp_clear)
 push state n      appends the logical bytes of the batch. On an empty buffer the first
                   offset_in_page bytes are left out (the seek offset). Panics only if the
                   byte counter overflows a usize
 remaining         the counter. Under Inv it is the length of stream
 chunk             the unread bytes of the current page, read in place: a prefix of stream,
                   never a panic (wp_chunk)
 advance cnt       stream loses its first cnt bytes, Inv is kept, never a panic, also when
                   cnt is more than what is buffered. The batches it passes are dropped, the
                   other handles show the same bytes (wp_advance)
```

Not covered: `copy_to_bytes` and `try_copy_to_slice` are declared without a body in the
generated tree (`extractor/COVERAGE.md`).

The std operations it calls are rewritten with their equations (`PagedReadEnv.lean`). The
`Bytes` operations go through the laws of `Std/BufferLawsBytes.lean`.
-/

namespace Commonware.Proofs.PagedRead

open Commonware
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.read (ReplayBuf BufferState)

variable {img : Img}

theorem page_len_eq (b : BufferState) (i p : Usize) (hi : i.val.toNat + 1 < 2 ^ 64) :
    ReplayBuf.page_len b i p =
      pure (if i.val.toNat + 1 = b.num_pages.val.toNat then b.last_page_len else p) := by
  unfold ReplayBuf.page_len
  simp only [usize_add_eq (x := i) (y := 1) hi, pure_bind, usize_beq_eq]
  have h1 : (1 : Usize).val.toNat = 1 := rfl
  simp only [h1, usz_n hi]
  split <;> simp_all

theorem page_len_n (b : BufferState) (i p : Usize) :
    (if i.val.toNat + 1 = b.num_pages.val.toNat then b.last_page_len else p).val.toNat =
      pageLen p.val.toNat b i.val.toNat := by
  unfold pageLen
  split <;> rfl


/-- The unread logical bytes of a replay buffer. -/
def stream (img : Img) (rb : ReplayBuf) : List U8 :=
  streamOf img rb.physical_page_size.val.toNat rb.page_size.val.toNat (items rb.buffers)
    rb.current_page.val.toNat rb.offset_in_page.val.toNat

/-- Where the cursor of a replay buffer may be. -/
def CursorOk (ps : Nat) (bufs : List BufferState) (cur off : Nat) : Prop :=
  match bufs with
  | [] => cur = 0
  | b :: _ => cur < b.num_pages.val.toNat ∧ off ≤ pageLen ps b cur

/-- Every queued batch is well formed and the cursor is inside the front batch. -/
structure Shape (img : Img) (rb : ReplayBuf) : Prop where
  ok : ∀ b ∈ items rb.buffers,
    BufOk img rb.physical_page_size.val.toNat rb.page_size.val.toNat b
  cursor : CursorOk rb.page_size.val.toNat (items rb.buffers) rb.current_page.val.toNat
    rb.offset_in_page.val.toNat

/-- The invariant of a replay buffer: its shape, and `remaining` counts the unread bytes. -/
structure Inv (img : Img) (rb : ReplayBuf) : Prop extends Shape img rb where
  count : rb.remaining.val.toNat = (stream img rb).length

/-- What `chunk_range` returns: the front batch and the physical range of the unread bytes of
the current page. -/
def chunkRange (rb : ReplayBuf) : Option (BufferState × core.ops.range.Range Usize) :=
  match items rb.buffers with
  | [] => none
  | b :: _ =>
    some (b, ⟨usz (rb.current_page.val.toNat * rb.physical_page_size.val.toNat +
        rb.offset_in_page.val.toNat),
      usz (rb.current_page.val.toNat * rb.physical_page_size.val.toNat +
        pageLen rb.page_size.val.toNat b rb.current_page.val.toNat)⟩)

theorem chunk_range_eq (rb : ReplayBuf) (h : Shape img rb) :
    ReplayBuf.chunk_range rb = pure (chunkRange rb) := by
  unfold ReplayBuf.chunk_range chunkRange
  have hc := h.cursor
  have hok := h.ok
  simp only [dq_front, pure_bind]
  cases hb : items rb.buffers with
  | nil =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual]
  | cons b rest =>
    rw [hb] at hc hok
    simp only [CursorOk] at hc
    have hbok := hok b (by simp)
    simp only [List.head?_cons, core.ops.try_trait.Try.branch, pure_bind]
    have hn := usize_lt b.num_pages
    have hfit := hbok.page_fits hc.1
    have hsmall := hbok.small
    have hmul : rb.current_page.val.toNat * rb.physical_page_size.val.toNat < 2 ^ 64 := by omega
    have hge : ¬ (b.num_pages.val.toNat ≤ rb.current_page.val.toNat) := by omega
    rw [usize_ge_eq, page_len_eq _ _ _ (by omega)]
    simp only [decide_eq_true_eq, hge, ite_false, pure_bind, usize_mul_eq hmul]
    rw [usize_add_eq (by rw [usz_n hmul]; omega),
      usize_add_eq (by rw [usz_n hmul, page_len_n]; omega)]
    simp only [pure_bind, usz_n hmul, page_len_n]

/-- The bytes `chunk` returns: the unread logical bytes of the current page. -/
def chunkOf (img : Img) (rb : ReplayBuf) : Array U8 :=
  match items rb.buffers with
  | [] => #[]
  | b :: _ =>
    (img b.buffer).extract
      (rb.current_page.val.toNat * rb.physical_page_size.val.toNat + rb.offset_in_page.val.toNat)
      (rb.current_page.val.toNat * rb.physical_page_size.val.toNat +
        pageLen rb.page_size.val.toNat b rb.current_page.val.toNat)

/-- The handles a replay buffer holds: the `Bytes` of its batches, front first. -/
def handlesOf (rb : ReplayBuf) : List Buf.Handle := (items rb.buffers).map fun s => .bytes s.buffer

/--
`bytes::Buf::chunk` in a world `w`: the unread bytes of the current page as the front batch
shows them in `w`, read in place.

Premises: the buffer is well shaped at the bytes of `w`, and its handles are valid in `w`
together with any others `hs`. Outcomes: ok with the world unchanged. Never a panic, a crash
or divergence.
-/
theorem wp_chunk {w : World} {hs : List Buf.Handle} (rb : ReplayBuf)
    (h : Shape (Buf.bytesIn w) rb) (hb : Buf.Bufs w (handlesOf rb ++ hs)) :
    wp (ReplayBuf.Buf.chunk rb)
      { ok := fun a w' => w' = w ∧ a = chunkOf (Buf.bytesIn w) rb } w := by
  unfold ReplayBuf.Buf.chunk
  have hq : @Commonware.Std.QuietDrop (Array U8) core.marker.Destruct.none :=
    @Commonware.Std.QuietDrop.mk _ core.marker.Destruct.none fun _ => rfl
  simp only [chunk_range_eq rb h, pure_bind]
  unfold chunkRange chunkOf
  have hc := h.cursor
  have hok := h.ok
  cases hbs : items rb.buffers with
  | nil =>
    simp only [core.option.Option.map_or_eq, pure_bind]
    rw [wp_pure]
    exact ⟨rfl, rfl⟩
  | cons b rest =>
    rw [hbs] at hc hok
    simp only [CursorOk] at hc
    have hbok := hok b (by simp)
    have hfit := hbok.page_fits hc.1
    have hsmall := hbok.small
    have h1 : rb.current_page.val.toNat * rb.physical_page_size.val.toNat +
        rb.offset_in_page.val.toNat < 2 ^ 64 := by omega
    have h2 : rb.current_page.val.toNat * rb.physical_page_size.val.toNat +
        pageLen rb.page_size.val.toNat b rb.current_page.val.toNat < 2 ^ 64 := by omega
    have hb' : Buf.Bufs w (.bytes b.buffer :: ((rest.map fun s => Buf.Handle.bytes s.buffer) ++ hs))
        := by
      unfold handlesOf at hb
      rw [hbs] at hb
      exact hb
    simp only [core.option.Option.map_or_eq, ReplayBuf.Buf.chunk.closure_0, bind_pure]
    rw [wp_bind]
    refine wp_mono (Buf.bytes_as_ref hb') ?_ False.elim (fun _ h => False.elim h) False.elim
    rintro a w' ⟨rfl, hv⟩
    rw [Buf.view_bytesIn hb', Option.some.injEq] at hv
    subst hv
    simp only [Post.bind_ok, core.ops.index.Index.index, usz_n h1, usz_n h2]
    rw [ite_eq_left ⟨by omega, hfit⟩]
    rw [wp_pure]
    exact ⟨rfl, rfl⟩

/-- The chunk is a prefix of the unread bytes. -/
theorem chunkOf_prefix (rb : ReplayBuf) (h : Shape img rb) :
    ∃ rest, stream img rb = (chunkOf img rb).toList ++ rest := by
  unfold stream chunkOf
  have hc := h.cursor
  cases hb : items rb.buffers with
  | nil => exact ⟨[], rfl⟩
  | cons b rest =>
    rw [hb] at hc
    simp only [CursorOk] at hc
    refine ⟨tailFrom img rb.physical_page_size.val.toNat rb.page_size.val.toNat b
      (rb.current_page.val.toNat + 1) ++
      rest.flatMap (bufList img rb.physical_page_size.val.toNat rb.page_size.val.toNat), ?_⟩
    simp only [streamOf, headList_eq_chunk hc.1, chunk_toList, List.append_assoc]

/-- The chunk has the unread bytes of the current page: none when nothing is buffered. -/
theorem chunkOf_size (rb : ReplayBuf) (h : Shape img rb) :
    (chunkOf img rb).size =
      match items rb.buffers with
      | [] => 0
      | b :: _ => pageLen rb.page_size.val.toNat b rb.current_page.val.toNat -
          rb.offset_in_page.val.toNat := by
  unfold chunkOf
  have hc := h.cursor
  have hok := h.ok
  cases hb : items rb.buffers with
  | nil => rfl
  | cons b rest =>
    rw [hb] at hc hok
    simp only [CursorOk] at hc
    have hfit := (hok b (by simp)).page_fits hc.1
    simp only [Array.size_extract]
    omega

/-- `bytes::Buf::remaining` reads the counter. Under the invariant it is the number of
unread bytes. -/
theorem remaining_eq (rb : ReplayBuf) : ReplayBuf.Buf.remaining rb = pure rb.remaining := rfl

/-- `ReplayBuf::new`: an empty buffer for the given page sizes. -/
theorem new_eq (pps ps : Usize) :
    ReplayBuf.new pps ps = pure ⟨pps, ps, deque [], 0, 0, 0⟩ := by
  unfold ReplayBuf.new
  simp only [dq_new, pure_bind]

/-- A buffer without batches and with the cursor at page 0 satisfies the invariant. -/
theorem inv_empty (pps ps off : Usize) : Inv img ⟨pps, ps, deque [], 0, off, 0⟩ := by
  refine ⟨⟨?_, ?_⟩, ?_⟩
  · intro b hb
    simp at hb
  · simp only [items_deque, CursorOk]
    rfl
  · simp only [stream, items_deque, streamOf]
    rfl

@[simp] theorem stream_empty (pps ps cur off rem : Usize) :
    stream img ⟨pps, ps, deque [], cur, off, rem⟩ = [] := by
  simp only [stream, items_deque, streamOf]

/--
`ReplayBuf::clear`: "Clears the buffer and resets the read offset to 0." It returns the empty
buffer with the same page sizes and drops every batch (`wp_clear_batches`): the other handles
`hs` stay valid, are spared (`Buf.Spared`) and show the same bytes, and the world changes only at
cells the batches reached in `w` (disk, requests, trace and every other cell as in `w`).

Premises: the buffer's handles valid in `w` with `hs`. Outcomes: ok as stated. Never a panic,
a crash or divergence.
-/
theorem wp_clear {w : World} {hs : List Buf.Handle} (rb : ReplayBuf)
    (hb : Buf.Bufs w (handlesOf rb ++ hs)) :
    wp (ReplayBuf.clear rb)
      { ok := fun r w' => r.2 = ⟨rb.physical_page_size, rb.page_size, deque [], 0, 0, 0⟩ ∧
          Buf.Bufs w' hs ∧ Buf.Spared hs w w' ∧ Buf.Unmoved hs w w' ∧
          Buf.Stays (Buf.foot w (handlesOf rb)) w w' } w := by
  unfold ReplayBuf.clear
  rw [wp_bind]
  refine wp_mono (wp_clear_batches rb.buffers hb) ?_ id (fun _ => id) id
  rintro ⟨_, d⟩ w' ⟨hd, hb', hk, hu, hst⟩
  simp only at hd
  subst hd
  show wp (pure _) _ w'
  rw [wp_pure]
  exact ⟨rfl, hb', hk, hu, hst⟩


/-- The bytes `push` leaves out: the seek offset when this is the first batch after a seek. -/
def pushSkip (rb : ReplayBuf) : Nat :=
  if (items rb.buffers).isEmpty then rb.offset_in_page.val.toNat else 0

/-- The buffer after `push`. -/
def pushed (rb : ReplayBuf) (state : BufferState) (n : Usize) : ReplayBuf :=
  { rb with
    buffers := deque (items rb.buffers ++ [state])
    remaining := usz (rb.remaining.val.toNat + (n.val.toNat - pushSkip rb)) }

/--
`ReplayBuf::push`: "Adds a buffer from a fill operation." It appends the batch and counts its
logical bytes, without the bytes before the seek offset when the buffer was empty. It panics
only if the count overflows a `usize`.
-/
theorem push_eq (rb : ReplayBuf) (state : BufferState) (n : Usize)
    (hfit : rb.remaining.val.toNat + (n.val.toNat - pushSkip rb) < 2 ^ 64) :
    ReplayBuf.push rb state n = pure ((), pushed rb state n) := by
  unfold ReplayBuf.push pushed
  unfold pushSkip at hfit ⊢
  have hlt : n.val.toNat - (if (items rb.buffers).isEmpty = true then rb.offset_in_page.val.toNat
      else 0) < 2 ^ 64 := by omega
  simp only [dq_is_empty, pure_bind, List.map_nil, List.append_nil, M.unwinding_pure]
  cases he : (items rb.buffers).isEmpty with
  | true =>
    simp only [he, ite_true] at hfit hlt
    simp only [ite_true, dq_push_back, pure_bind, usize_saturating_sub, M.unwinding_pure]
    rw [usize_add_eq (by rw [usz_n hlt]; exact hfit)]
    simp only [pure_bind, usz_n hlt, M.unwinding_pure]
  | false =>
    simp only [he, Bool.false_eq_true, ite_false] at hfit hlt
    simp only [Bool.false_eq_true, ite_false, dq_push_back, pure_bind, usize_saturating_sub,
      M.unwinding_pure]
    have h0 : (0 : Usize).val.toNat = 0 := rfl
    rw [usize_add_eq (by rw [usz_n (by rw [h0]; omega), h0]; exact hfit)]
    simp only [pure_bind, h0, usz_n hlt, M.unwinding_pure]

/--
`push` keeps the invariant and appends the logical bytes of the batch to the unread bytes.
When the buffer was empty the cursor offset is a seek offset: the first `offset_in_page` bytes of
the batch are left out.

Hypotheses: the batch is well formed, `n` is its logical length, and a seek offset lies inside
the first page of the batch.
-/
theorem push_inv (rb : ReplayBuf) (state : BufferState) (n : Usize) (h : Inv img rb)
    (hs : BufOk img rb.physical_page_size.val.toNat rb.page_size.val.toNat state)
    (hn : n.val.toNat =
      (bufList img rb.physical_page_size.val.toNat rb.page_size.val.toNat state).length)
    (hskip : items rb.buffers = [] →
      rb.offset_in_page.val.toNat ≤ pageLen rb.page_size.val.toNat state 0)
    (hfit : rb.remaining.val.toNat + (n.val.toNat - pushSkip rb) < 2 ^ 64) :
    Inv img (pushed rb state n) ∧
      stream img (pushed rb state n) = stream img rb ++
        (if (items rb.buffers).isEmpty then
          headList img rb.physical_page_size.val.toNat rb.page_size.val.toNat state 0
            rb.offset_in_page.val.toNat
        else bufList img rb.physical_page_size.val.toNat rb.page_size.val.toNat state) := by
  have hc := h.cursor
  have hok := h.ok
  have hcount := h.count
  have hstream : stream img (pushed rb state n) = stream img rb ++
      (if (items rb.buffers).isEmpty then
        headList img rb.physical_page_size.val.toNat rb.page_size.val.toNat state 0
          rb.offset_in_page.val.toNat
      else bufList img rb.physical_page_size.val.toNat rb.page_size.val.toNat state) := by
    unfold stream pushed
    simp only [items_deque]
    cases hb : items rb.buffers with
    | nil =>
      rw [hb] at hc
      simp only [CursorOk] at hc
      simp [streamOf, hc]
    | cons b rest => simp [streamOf]
  refine ⟨⟨⟨?_, ?_⟩, ?_⟩, hstream⟩
  · intro b hb
    simp only [pushed, items_deque, List.mem_append, List.mem_singleton] at hb
    rcases hb with hb | rfl
    · exact hok b hb
    · exact hs
  · simp only [pushed, items_deque]
    cases hb : items rb.buffers with
    | nil =>
      rw [hb] at hc
      simp only [CursorOk] at hc
      simp only [List.nil_append, CursorOk, hc]
      exact ⟨hs.pages, hskip hb⟩
    | cons b rest =>
      rw [hb] at hc
      simpa [CursorOk] using hc
  · rw [hstream, List.length_append, ← hcount]
    simp only [pushed]
    rw [usz_n hfit]
    unfold pushSkip
    cases hb : items rb.buffers with
    | nil =>
      simp only [List.isEmpty_nil, ite_true]
      rw [hs.headList_length hs.pages, hn]
      unfold bufList
      rw [tailFrom_step hs.pages, List.length_append, hs.pageList_length hs.pages]
      have := hskip hb
      omega
    | cons b rest =>
      simp only [List.isEmpty_cons, Bool.false_eq_true, ite_false]
      omega


/-! ## `advance` -/

section streams

variable {pps ps : Nat} {b : BufferState} {rest : List BufferState}

/-- Moving the cursor inside the current page drops that many unread bytes. -/
theorem streamOf_skip_within (h : BufOk img pps ps b) {cur off k : Nat}
    (hc : cur < b.num_pages.val.toNat) (hk : off + k ≤ pageLen ps b cur) :
    (streamOf img pps ps (b :: rest) cur off).drop k =
      streamOf img pps ps (b :: rest) cur (off + k) := by
  simp only [streamOf]
  rw [List.drop_append_of_le_length, headList_skip_within h hc hk]
  rw [h.headList_length hc]
  omega

/-- Moving the cursor to the next page drops the rest of the current page. -/
theorem streamOf_skip_page (h : BufOk img pps ps b) {cur off : Nat}
    (hc : cur < b.num_pages.val.toNat) :
    (streamOf img pps ps (b :: rest) cur off).drop (pageLen ps b cur - off) =
      streamOf img pps ps (b :: rest) (cur + 1) 0 := by
  simp only [streamOf]
  rw [List.drop_append_of_le_length, headList_skip_page h hc]
  rw [h.headList_length hc]
  omega

/-- Dropping a front batch whose pages are all read changes nothing. -/
theorem streamOf_pop (hrest : ∀ x ∈ rest, BufOk img pps ps x) {cur off : Nat}
    (hc : b.num_pages.val.toNat ≤ cur) :
    streamOf img pps ps (b :: rest) cur off = streamOf img pps ps rest 0 0 := by
  have hh : headList img pps ps b cur off = [] := by
    unfold headList
    rw [ite_eq_right (by omega)]
  cases rest with
  | nil => simp [streamOf, hh]
  | cons x xs =>
    simp only [streamOf, hh, List.nil_append, List.flatMap_cons]
    rw [headList_zero (hrest x (by simp))]

end streams

/-- What both loops of `advance` keep: the page sizes, the counter set before the loops, well
formed batches, and the bytes still to skip lead to the same unread bytes. A buffer that
became empty has offset 0, and one that was empty from the start keeps its offset. -/
structure AdvState (img : Img) (emp0 : Prop) (off0 : Nat) (pps ps rem : Usize)
    (target : List U8) (rb : ReplayBuf) (c : Usize) : Prop where
  pps_eq : rb.physical_page_size = pps
  ps_eq : rb.page_size = ps
  rem_eq : rb.remaining = rem
  ok : ∀ b ∈ items rb.buffers, BufOk img pps.val.toNat ps.val.toNat b
  drop : (stream img rb).drop c.val.toNat = target
  empty : items rb.buffers = [] →
    rb.offset_in_page.val.toNat = 0 ∨ (emp0 ∧ rb.offset_in_page.val.toNat = off0)
  stay : emp0 → items rb.buffers = [] ∧ rb.offset_in_page.val.toNat = off0

/-- The exit of `advance`: when the unread bytes are the bytes after the skipped ones, the
counter set before the loops is right and the invariant holds. -/
theorem adv_done {rb self : ReplayBuf} {cnt : Usize} (h : Inv img rb)
    (hpps : self.physical_page_size = rb.physical_page_size) (hps : self.page_size = rb.page_size)
    (hrem : self.remaining = usz (rb.remaining.val.toNat - cnt.val.toNat))
    (hok : ∀ b ∈ items self.buffers,
      BufOk img rb.physical_page_size.val.toNat rb.page_size.val.toNat b)
    (hcur : CursorOk rb.page_size.val.toNat (items self.buffers) self.current_page.val.toNat
      self.offset_in_page.val.toNat)
    (hs : stream img self = (stream img rb).drop cnt.val.toNat) : Inv img self := by
  refine ⟨⟨?_, ?_⟩, ?_⟩
  · rw [hpps, hps]; exact hok
  · rw [hps]; exact hcur
  · have hlt := usize_lt rb.remaining
    rw [hs, hrem, usz_n (by omega), List.length_drop, h.count]

theorem stream_def (self : ReplayBuf) :
    stream img self = streamOf img self.physical_page_size.val.toNat self.page_size.val.toNat
      (items self.buffers) self.current_page.val.toNat self.offset_in_page.val.toNat := rfl


/-- Dropping the front batch once the cursor is past its last page keeps the loop facts and
leaves the cursor at the start of the next batch. -/
theorem adv_pop {emp0 : Prop} {off0 : Nat} {pps ps rem : Usize} {target : List U8}
    {self : ReplayBuf} {c : Usize} {buf : BufferState} {rest : List BufferState}
    (hst : AdvState img emp0 off0 pps ps rem target self c)
    (hL : items self.buffers = buf :: rest)
    (hc : buf.num_pages.val.toNat ≤ self.current_page.val.toNat) :
    AdvState img emp0 off0 pps ps rem target
      ⟨self.physical_page_size, self.page_size, deque rest, 0, 0, self.remaining⟩ c ∧
      CursorOk ps.val.toNat rest 0 0 := by
  have hrest : ∀ x ∈ rest, BufOk img pps.val.toNat ps.val.toNat x :=
    fun x hx => hst.ok x (by rw [hL]; exact List.mem_cons_of_mem _ hx)
  refine ⟨⟨hst.pps_eq, hst.ps_eq, hst.rem_eq, ?_, ?_, fun _ => Or.inl rfl,
    fun he => absurd (hL.symm.trans (hst.stay he).1) (by simp)⟩, ?_⟩
  · intro b hb
    rw [items_deque] at hb
    exact hrest b hb
  · rw [← hst.drop, stream_def self, hL, hst.pps_eq, hst.ps_eq, streamOf_pop hrest hc]
    simp only [stream_def, items_deque, usize_zero_n]
  · cases rest with
    | nil => rfl
    | cons x xs => exact ⟨(hrest x (by simp)).pages, Nat.zero_le _⟩


/-- Dropping the front batch of a replay buffer drops its `Bytes`: the other handles stay valid
and show the same bytes, and the world changes only at cells in `fp`, which holds the footprint
of the batches before the drop. -/
theorem wp_drop_front {w w' : World} {hs : List Buf.Handle} {self : ReplayBuf}
    {buf : BufferState} {rest : List BufferState} {α : Type} {k : M α} {Q : Post α}
    {fp : List Nat} (hL : items self.buffers = buf :: rest)
    (hW : Buf.Bufs w' (handlesOf self ++ hs) ∧ Buf.Unmoved (handlesOf self ++ hs) w w' ∧
      Buf.Stays fp w w' ∧ ∀ c ∈ Buf.foot w' (handlesOf self), c ∈ fp)
    (hk : ∀ w2, Buf.Bufs w2 ((rest.map fun s => Buf.Handle.bytes s.buffer) ++ hs) ∧
      Buf.Unmoved ((rest.map fun s => Buf.Handle.bytes s.buffer) ++ hs) w w2 ∧
      Buf.Stays fp w w2 ∧
      (∀ c ∈ Buf.foot w2 (rest.map fun s => Buf.Handle.bytes s.buffer), c ∈ fp) → wp k Q w2) :
    wp (core.mem.drop_glue (some buf) >>= fun _ => k) Q w' := by
  obtain ⟨hb, hu, hst, hfp⟩ := hW
  simp only [handlesOf, hL, List.map_cons, List.cons_append] at hb hu hfp
  rw [wp_bind]
  refine wp_mono (Buf.wp_and (Buf.bytes_drop hb) (Buf.bytes_drop_stays buf.buffer w' hb)) ?_
    (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro _ w2 ⟨⟨hb2, hk2, hu2⟩, hst2⟩
  have hsub : ∀ c ∈ Buf.foot w' (rest.map fun s => Buf.Handle.bytes s.buffer),
      c ∈ Buf.foot w' (.bytes buf.buffer :: rest.map fun s => Buf.Handle.bytes s.buffer) :=
    Buf.foot_mono fun x hx => List.mem_cons_of_mem _ hx
  have hkr : Buf.Spared (rest.map fun s => Buf.Handle.bytes s.buffer) w' w2 :=
    hk2.mono fun x hx => List.mem_append_left _ hx
  refine hk w2 ⟨hb2, fun x hx => (hu2 x hx).trans (hu x (List.mem_cons_of_mem _ hx)),
    hst.trans (hst2.mono fun c hc => hfp c (Buf.foot_mono (by simp) c hc)), fun c hc => ?_⟩
  rw [hkr.foot (bufs_take (Buf.forget hb))] at hc
  exact hfp c (hsub c hc)

/--
The loop of `bytes::Buf::advance` in a world. The unread bytes and the invariant are stated at
the bytes of the start world `w`, the handles that stay are valid and show the same bytes.
`wp_advance` states the result at the bytes of the world it returns in.
-/
theorem advance_world {w : World} {hs : List Buf.Handle} (rb : ReplayBuf) (cnt : Usize)
    (h : Inv (Buf.bytesIn w) rb) (hb : Buf.Bufs w (handlesOf rb ++ hs)) :
    wp (ReplayBuf.Buf.advance rb cnt)
      { ok := fun r w' =>
          (Buf.Bufs w' (handlesOf r.2 ++ hs) ∧ Buf.Unmoved (handlesOf r.2 ++ hs) w w' ∧
            Buf.Stays (Buf.foot w (handlesOf rb)) w w' ∧
            ∀ c ∈ Buf.foot w' (handlesOf r.2), c ∈ Buf.foot w (handlesOf rb)) ∧
          Inv (Buf.bytesIn w) r.2 ∧
          stream (Buf.bytesIn w) r.2 = (stream (Buf.bytesIn w) rb).drop cnt.val.toNat ∧
          r.2.physical_page_size = rb.physical_page_size ∧ r.2.page_size = rb.page_size ∧
          (items r.2.buffers = [] → r.2.offset_in_page.val.toNat = 0 ∨
            (items rb.buffers = [] ∧
              r.2.offset_in_page.val.toNat = rb.offset_in_page.val.toNat)) ∧
          (items rb.buffers = [] → items r.2.buffers = [] ∧
            r.2.offset_in_page.val.toNat = rb.offset_in_page.val.toNat) } w := by
  generalize Buf.bytesIn w = I at h ⊢
  unfold ReplayBuf.Buf.advance
  simp only [usize_saturating_sub, pure_bind]
  refine wp_rustLoop_variant
    (fun s w' => (Buf.Bufs w' (handlesOf s.1 ++ hs) ∧ Buf.Unmoved (handlesOf s.1 ++ hs) w w' ∧
        Buf.Stays (Buf.foot w (handlesOf rb)) w w' ∧
        ∀ c ∈ Buf.foot w' (handlesOf s.1), c ∈ Buf.foot w (handlesOf rb)) ∧
      AdvState I (items rb.buffers = []) rb.offset_in_page.val.toNat rb.physical_page_size
        rb.page_size (usz (rb.remaining.val.toNat - cnt.val.toNat))
        ((stream I rb).drop cnt.val.toNat) s.1 s.2 ∧
      CursorOk rb.page_size.val.toNat (items s.1.buffers) s.1.current_page.val.toNat
        s.1.offset_in_page.val.toNat)
    (fun s _ => 2 * (items s.1.buffers).length + (if 0 < s.2.val.toNat then 1 else 0)) ?_ ?_
  · rintro ⟨self, c⟩ w' ⟨hW, hst, hcur⟩
    simp only at hst hcur
    simp only [usize_gt_eq, dq_front, usize_zero_n]
    by_cases hc0 : 0 < c.val.toNat
    · simp only [hc0, decide_true, ite_true, pure_bind]
      cases hL : items self.buffers with
      | nil =>
        rw [hL] at hcur
        have hs : stream I self = (stream I rb).drop cnt.val.toNat := by
          rw [← hst.drop, stream_def self, hL]
          simp [streamOf]
        simp only [List.head?_nil, wp_pure, Post.loop_ok_inr]
        exact ⟨hW,
          adv_done h hst.pps_eq hst.ps_eq hst.rem_eq hst.ok (by rw [hL]; exact hcur) hs,
          hs, hst.pps_eq, hst.ps_eq, hst.empty, hst.stay⟩
      | cons buf rest =>
        rw [hL] at hcur
        simp only [CursorOk] at hcur
        simp only [List.head?_cons]
        refine wp_rustLoop_variant
          (fun s w'' => w'' = w' ∧ s.2.2 = buf ∧ items s.1.buffers = buf :: rest ∧
            AdvState I (items rb.buffers = []) rb.offset_in_page.val.toNat rb.physical_page_size
        rb.page_size
              (usz (rb.remaining.val.toNat - cnt.val.toNat)) ((stream I rb).drop cnt.val.toNat)
              s.1 s.2.1 ∧
            s.1.current_page.val.toNat ≤ buf.num_pages.val.toNat ∧
            (s.1.current_page.val.toNat < buf.num_pages.val.toNat →
              s.1.offset_in_page.val.toNat ≤
                pageLen rb.page_size.val.toNat buf s.1.current_page.val.toNat))
          (fun s _ => buf.num_pages.val.toNat - s.1.current_page.val.toNat) ?_ ?_
        · rintro ⟨self', c', buf'⟩ w'' ⟨rfl, rfl, hL', hst', hle, hoff⟩
          simp only at hL' hst' hle hoff
          have hW' : ∀ x : ReplayBuf, items x.buffers = items self'.buffers →
              Buf.Bufs w'' (handlesOf x ++ hs) ∧ Buf.Unmoved (handlesOf x ++ hs) w w'' ∧
              Buf.Stays (Buf.foot w (handlesOf rb)) w w'' ∧
              ∀ c ∈ Buf.foot w'' (handlesOf x), c ∈ Buf.foot w (handlesOf rb) := by
            intro x hx
            simp only [handlesOf] at hW ⊢
            rw [hx, hL', ← hL]
            exact hW
          have hbuf : BufOk I rb.physical_page_size.val.toNat rb.page_size.val.toNat buf' :=
            hst'.ok buf' (by rw [hL']; simp)
          have hn := usize_lt buf'.num_pages
          simp only [usize_lt_eq, usize_ge_eq]
          by_cases hc' : 0 < c'.val.toNat
          · simp only [hc', decide_true, ite_true]
            by_cases hlt : self'.current_page.val.toNat < buf'.num_pages.val.toNat
            · have hoff' := hoff hlt
              have hpl := usize_lt (if self'.current_page.val.toNat + 1 = buf'.num_pages.val.toNat
                then buf'.last_page_len else self'.page_size)
              rw [page_len_n, hst'.ps_eq] at hpl
              simp only [hlt, decide_true, ite_true]
              rw [page_len_eq _ _ _ (by omega)]
              simp only [pure_bind]
              rw [usize_sub_eq (by rw [page_len_n, hst'.ps_eq]; exact hoff')]
              simp only [pure_bind, page_len_n, hst'.ps_eq]
              rw [usz_n (by omega)]
              have hav : (usz (pageLen rb.page_size.val.toNat buf' self'.current_page.val.toNat -
                  self'.offset_in_page.val.toNat)).val.toNat =
                  pageLen rb.page_size.val.toNat buf' self'.current_page.val.toNat -
                    self'.offset_in_page.val.toNat := usz_n (by omega)
              by_cases hk : c'.val.toNat < pageLen rb.page_size.val.toNat buf'
                  self'.current_page.val.toNat - self'.offset_in_page.val.toNat
              · simp only [hk, decide_true, ite_true]
                rw [usize_add_eq (by omega)]
                simp only [pure_bind, wp_pure, Post.loop_ok_inr]
                have hadd : (usz (self'.offset_in_page.val.toNat + c'.val.toNat)).val.toNat =
                    self'.offset_in_page.val.toNat + c'.val.toNat := usz_n (by omega)
                have hs : stream I (⟨self'.physical_page_size, rb.page_size, self'.buffers,
                    self'.current_page, usz (self'.offset_in_page.val.toNat + c'.val.toNat),
                    self'.remaining⟩ : ReplayBuf) = (stream I rb).drop cnt.val.toNat := by
                  rw [← hst'.drop, stream_def self', hL', hst'.pps_eq, hst'.ps_eq,
                    streamOf_skip_within hbuf hlt (by omega)]
                  simp only [stream_def, hL', hadd]
                refine ⟨hW' _ rfl, adv_done h hst'.pps_eq rfl hst'.rem_eq hst'.ok ?_ hs, hs,
                  hst'.pps_eq, trivial, fun he => ?_, fun he => ?_⟩
                · simp only [hL', CursorOk, hadd]
                  exact ⟨hlt, by omega⟩
                · exact absurd (hL'.symm.trans he) (by simp)
                · exact absurd (hL'.symm.trans (hst'.stay he).1) (by simp)
              · simp only [hk, decide_false, Bool.false_eq_true, ite_false]
                rw [usize_sub_eq (by rw [hav]; omega), usize_add_eq (by rw [usize_one_n]; omega)]
                simp only [pure_bind, wp_pure, Post.loop_ok_inl, usize_one_n, hav]
                have h1 : (usz (self'.current_page.val.toNat + 1)).val.toNat =
                    self'.current_page.val.toNat + 1 := usz_n (by omega)
                have h2 : (usz (c'.val.toNat - (pageLen rb.page_size.val.toNat buf'
                    self'.current_page.val.toNat - self'.offset_in_page.val.toNat))).val.toNat =
                    c'.val.toNat - (pageLen rb.page_size.val.toNat buf'
                      self'.current_page.val.toNat - self'.offset_in_page.val.toNat) :=
                  usz_n (by have := usize_lt c'; omega)
                refine ⟨⟨trivial, trivial, hL',
                  ⟨hst'.pps_eq, rfl, hst'.rem_eq, hst'.ok, ?_,
                    fun he => absurd (hL'.symm.trans he) (by simp),
                    fun he => absurd (hL'.symm.trans (hst'.stay he).1) (by simp)⟩, ?_, ?_⟩, ?_⟩
                · rw [← hst'.drop, stream_def self', hL', hst'.pps_eq, hst'.ps_eq]
                  simp only [stream_def, hL', h1, h2, usize_zero_n]
                  rw [← streamOf_skip_page hbuf hlt, List.drop_drop]
                  congr 1
                  omega
                · rw [h1]; omega
                · intro _; simp
                · rw [h1]; omega
            · have hge : buf'.num_pages.val.toNat ≤ self'.current_page.val.toNat := by omega
              obtain ⟨hst2, hcur2⟩ := adv_pop hst' hL' hge
              simp only [hlt, decide_false, Bool.false_eq_true, ite_false, hge, decide_true,
                ite_true, dq_pop_front, hL', List.head?_cons, List.tail_cons, pure_bind]
              simp only [bind_assoc, pure_bind]
              refine wp_drop_front hL' (hW' _ rfl) fun w2 hW2 => ?_
              simp only [wp_pure, Post.loop_ok_inr, Post.loop_ok_inl]
              refine ⟨⟨by simpa only [handlesOf, items_deque] using hW2, hst2, ?_⟩, ?_⟩
              · simpa only [items_deque, usize_zero_n] using hcur2
              · simp only [items_deque, List.length_cons]
                split <;> omega
          · simp only [hc', decide_false, Bool.false_eq_true, ite_false]
            by_cases hge : buf'.num_pages.val.toNat ≤ self'.current_page.val.toNat
            · obtain ⟨hst2, hcur2⟩ := adv_pop hst' hL' hge
              simp only [hge, decide_true, ite_true, dq_pop_front, hL', List.head?_cons,
                List.tail_cons, pure_bind]
              simp only [bind_assoc, pure_bind]
              refine wp_drop_front hL' (hW' _ rfl) fun w2 hW2 => ?_
              simp only [wp_pure, Post.loop_ok_inr, Post.loop_ok_inl]
              refine ⟨⟨by simpa only [handlesOf, items_deque] using hW2, hst2, ?_⟩, ?_⟩
              · simpa only [items_deque, usize_zero_n] using hcur2
              · simp only [items_deque, List.length_cons]
                split <;> omega
            · have hlt : self'.current_page.val.toNat < buf'.num_pages.val.toNat := by omega
              simp only [hge, decide_false, Bool.false_eq_true, ite_false, pure_bind, wp_pure,
                Post.loop_ok_inr, Post.loop_ok_inl]
              refine ⟨⟨hW' _ rfl, hst', ?_⟩, ?_⟩
              · rw [hL']; exact ⟨hlt, hoff hlt⟩
              · rw [hL']
                simp only [List.length_cons, hc', ite_false]
                omega
        · exact ⟨rfl, rfl, hL, hst, Nat.le_of_lt hcur.1, fun _ => hcur.2⟩
    · have hs : stream I self = (stream I rb).drop cnt.val.toNat := by
        have hc : c.val.toNat = 0 := by omega
        rw [← hst.drop, hc, List.drop_zero]
      simp only [hc0, decide_false, Bool.false_eq_true, ite_false, wp_pure, Post.loop_ok_inr]
      exact ⟨hW, adv_done h hst.pps_eq hst.ps_eq hst.rem_eq hst.ok hcur hs, hs, hst.pps_eq,
        hst.ps_eq, hst.empty, hst.stay⟩
  · exact ⟨⟨hb, fun _ _ => rfl, Buf.stays_refl _ _, fun _ hc => hc⟩,
      ⟨rfl, rfl, rfl, h.ok, rfl, fun he => Or.inr ⟨he, rfl⟩, fun he => ⟨he, rfl⟩⟩,
      h.cursor⟩

/-! ## The definitions read `img` only at the buffers of the batches -/

theorem stream_congr {img' : Img} {rb : ReplayBuf}
    (he : ∀ s ∈ items rb.buffers, img' s.buffer = img s.buffer) :
    stream img' rb = stream img rb :=
  streamOf_congr he _ _

theorem Inv.congr {img' : Img} {rb : ReplayBuf} (h : Inv img rb)
    (he : ∀ s ∈ items rb.buffers, img' s.buffer = img s.buffer) : Inv img' rb :=
  ⟨⟨fun b hb => (h.ok b hb).congr (he b hb), h.cursor⟩,
    by rw [stream_congr he]; exact h.count⟩

/-- Handles that show the same bytes give every batch of the buffer the same bytes. -/
theorem bytesIn_agree {w w' : World} {hs : List Buf.Handle} {rb : ReplayBuf}
    (hu : Buf.Unmoved (handlesOf rb ++ hs) w w') :
    ∀ s ∈ items rb.buffers, Buf.bytesIn w' s.buffer = Buf.bytesIn w s.buffer :=
  fun s hm => Buf.bytesIn_unmoved hu (List.mem_append_left _ (List.mem_map.mpr ⟨s, hm, rfl⟩))

/--
`bytes::Buf::advance` on a buffer that satisfies the invariant in a world `w`: it skips exactly
`cnt` unread bytes and keeps the invariant, at the bytes of the world it returns in. It drops
the batches it passes: the handles that stay are valid with `hs` and show the same bytes, and
the world changes only at cells the buffer's batches reached in `w` (`Stays`: disk, requests,
trace and the other cells are as in `w`). Skipping more than is buffered leaves nothing unread
(the counter saturates at 0).

Premises: `Inv` at the bytes of `w`, and the buffer's handles valid in `w` with any others
`hs`. Outcomes: ok as stated. Never a panic, a crash or divergence.
-/
theorem wp_advance {w : World} {hs : List Buf.Handle} (rb : ReplayBuf) (cnt : Usize)
    (h : Inv (Buf.bytesIn w) rb) (hb : Buf.Bufs w (handlesOf rb ++ hs)) :
    wp (ReplayBuf.Buf.advance rb cnt)
      { ok := fun r w' => Buf.Bufs w' (handlesOf r.2 ++ hs) ∧
          Buf.Unmoved (handlesOf r.2 ++ hs) w w' ∧
          Buf.Stays (Buf.foot w (handlesOf rb)) w w' ∧ Inv (Buf.bytesIn w') r.2 ∧
          stream (Buf.bytesIn w') r.2 = (stream (Buf.bytesIn w) rb).drop cnt.val.toNat ∧
          r.2.physical_page_size = rb.physical_page_size ∧ r.2.page_size = rb.page_size ∧
          (items r.2.buffers = [] → r.2.offset_in_page.val.toNat = 0 ∨
            (items rb.buffers = [] ∧
              r.2.offset_in_page.val.toNat = rb.offset_in_page.val.toNat)) ∧
          (items rb.buffers = [] → items r.2.buffers = [] ∧
            r.2.offset_in_page.val.toNat = rb.offset_in_page.val.toNat) } w := by
  refine wp_mono (advance_world rb cnt h hb) ?_ id (fun _ => id) id
  rintro r w' ⟨⟨hb', hu, hst, -⟩, hinv, hs', rest⟩
  have he := bytesIn_agree hu
  exact ⟨hb', hu, hst, hinv.congr he, (stream_congr he).trans hs', rest⟩

end Commonware.Proofs.PagedRead
