import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.PagedViewRead
import Commonware.Proofs.PagedTipLawsAppend
import Commonware.Std.UninitView

/-!
# Paged view through the buffer laws: the in-memory tail and the reads it serves

The tail of a `View` (`runtime/src/utils/buffer/paged/view.rs`) and the reads served from it,
stated and proved from the laws of `Std/BufferLaws.lean` and the tip buffer of
`Proofs/PagedTipLaws.lean` only. No buffer definition or buffer operation is unfolded here.

```text
 logical offset   0                       tail_offset                     size
                  | page cache, then blob |  in-memory tail: tailBytes w t |
                                          | Buffered: the writer's tip buffer, read in w
                                          | Sealed:   the copied partial last page
```

The bytes of a buffered tail live in the memory of a world, so `tailBytes`, `lastChunkStart`,
`TailInv` and `ViewInv` take one. `ViewInv.rely` says that what other tasks may do while we
hold the tip's handles keeps the invariant and the bytes. A copy out of a buffered tail
borrows the tail's readable bytes (`AsRef`), so it is a `wp` fact, not an equation: ok with
the world unchanged. A read through `read_into` or `try_read_sync_into` promises less: no
cell that existed changes, and of the rest of the world only the oracle position moves
(`Stays []`). A read may lend the caller's slice to a fresh write-only region
(`UninitSlice::new`) and free it at the end, which adds a cell and draws an oracle answer.
The view keeps its invariant and its bytes across such a step (`ViewInv.stays`). Each fact
states the four outcomes. A crash or a divergence never happens: no read here reaches the
page cache, the blob, I/O or a loop.

`Tail::copy_into` walks the frozen prefix chunks through `Tail::cursor`, which calls the
generated `IoBufs::iter`. No buffer law describes that walk, so a copy is proved for a range
that starts in the last chunk: any range of a sealed tail, and a range at or after the prefix
of a buffered tail.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedView.Laws

open Commonware Commonware.Buf
open Commonware.Proofs.PagedTip (un uz un_lt un_uz un_inj un_raw_len usub ult un_zero ubeq
  toU64_toNat extract_append_back size_toNat)
open Commonware.Proofs.PagedTip.Laws (content prefixBytes tailView Inv parts_spec wp_seq')
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-! ## The tail and its invariant -/

/-- The in-memory tail as one byte sequence in `w`. Byte `i` is the logical byte
`tail_offset + i`. -/
def tailBytes (w : World) : view.Tail → Array U8
  | .Buffered b => content w b
  | .Sealed t => t

/-- Where the last chunk of the tail starts in `w`: after the frozen prefix of a tip
buffer. -/
def lastChunkStart (w : World) : view.Tail → Nat
  | .Buffered b => (prefixBytes w b).size
  | .Sealed _ => 0

/-- The buffer handles a tail holds: the prefix and the tail of a tip buffer. A sealed tail
is a borrowed slice and holds none. -/
def handles : view.Tail → List Handle
  | .Buffered b => [.bufs b.«prefix», .mut b.tail]
  | .Sealed _ => []

/-- What a tail must satisfy in `w`, with `hs` the other handles the caller holds: a tip
buffer satisfies its invariant, and a sealed slice has a `usize` length (true of every Rust
slice). -/
def TailInv (w : World) (hs : List Handle) : view.Tail → Prop
  | .Buffered b => Inv w hs b
  | .Sealed t => t.size < 2 ^ 64

theorem TailInv.size_lt {w : World} {hs : List Handle} {t : view.Tail} (h : TailInv w hs t) :
    (tailBytes w t).size < 2 ^ 64 := by
  cases t with
  | Buffered b =>
    have h' : Inv w hs b := h
    rw [tailBytes, h'.content_size]; exact un_lt _
  | Sealed t => exact h

/-- What other tasks may do while we hold the tail's handles and `hs` keeps the invariant,
the bytes of the tail and where its last chunk starts. -/
theorem TailInv.rely {w w' : World} {hs : List Handle} {t : view.Tail} (h : TailInv w hs t)
    (hr : Rely (handles t ++ hs) w w') :
    TailInv w' hs t ∧ tailBytes w' t = tailBytes w t
      ∧ lastChunkStart w' t = lastChunkStart w t := by
  cases t with
  | Buffered b =>
    have h' : Inv w hs b := h
    obtain ⟨hb', hu⟩ := Buf.rely h'.bufs hr
    have hp := hu (.bufs b.«prefix») (by simp)
    obtain ⟨hi, hc⟩ := h'.of_views hb' hp (hu _ (by simp))
    refine ⟨hi, hc, ?_⟩
    show (prefixBytes w' b).size = (prefixBytes w b).size
    simp only [prefixBytes, hp]
  | Sealed s => exact ⟨h, rfl, rfl⟩

/-- The invariant of a `View` in `w`: its tail is well formed and holds exactly the logical
bytes `[tail_offset, size)`. -/
structure ViewInv {B : Type} (w : World) (hs : List Handle) (v : view.View B) : Prop where
  /-- The tail is well formed. -/
  tail : TailInv w hs v.tail
  /-- The tail ends at the size of the blob. -/
  span : v.tail_offset.toNat + (tailBytes w v.tail).size = v.size.toNat

/-- What other tasks may do while we hold the view's handles and `hs` keeps the invariant,
the bytes of the tail and where its last chunk starts. -/
theorem ViewInv.rely {B : Type} {w w' : World} {hs : List Handle} {v : view.View B}
    (h : ViewInv w hs v) (hr : Rely (handles v.tail ++ hs) w w') :
    ViewInv w' hs v ∧ tailBytes w' v.tail = tailBytes w v.tail
      ∧ lastChunkStart w' v.tail = lastChunkStart w v.tail := by
  obtain ⟨ht, hb, hl⟩ := h.tail.rely hr
  exact ⟨⟨ht, by rw [hb]; exact h.span⟩, hb, hl⟩

/-- A step that changed no cell that existed keeps the invariant of a tail, its bytes and
where its last chunk starts. -/
theorem TailInv.stays {w w' : World} {hs : List Handle} {t : view.Tail} (h : TailInv w hs t)
    (hst : Stays [] w w') :
    TailInv w' hs t ∧ tailBytes w' t = tailBytes w t
      ∧ lastChunkStart w' t = lastChunkStart w t := by
  cases t with
  | Buffered b =>
    have h' : Inv w hs b := h
    have hk := PagedTip.Laws.keeps_of_stays_nil (stays_foot_nil.mpr hst) h'.bufs
    obtain ⟨hi, hc, -⟩ := h'.frame hk
    have hp := (Buf.frame h'.bufs hk).2 (.bufs b.«prefix») (by simp)
    refine ⟨hi, hc, ?_⟩
    show (prefixBytes w' b).size = (prefixBytes w b).size
    simp only [prefixBytes, hp]
  | Sealed s => exact ⟨h, rfl, rfl⟩

/-- A step that changed no cell that existed keeps the invariant of a view, the bytes of its
tail and where its last chunk starts. -/
theorem ViewInv.stays {B : Type} {w w' : World} {hs : List Handle} {v : view.View B}
    (h : ViewInv w hs v) (hst : Stays [] w w') :
    ViewInv w' hs v ∧ tailBytes w' v.tail = tailBytes w v.tail
      ∧ lastChunkStart w' v.tail = lastChunkStart w v.tail := by
  obtain ⟨ht, hb, hl⟩ := h.tail.stays hst
  exact ⟨⟨ht, by rw [hb]; exact h.span⟩, hb, hl⟩

/-- The bytes of the tail a read at `offset` of `n` bytes returns, in `w`. -/
def tailRange {B : Type} (w : World) (v : view.View B) (offset : U64) (n : Nat) :
    Array U8 :=
  (tailBytes w v.tail).extract (offset.toNat - v.tail_offset.toNat)
    (offset.toNat - v.tail_offset.toNat + n)

/-- A range of no bytes is empty. -/
theorem tailRange_zero {B : Type} (w : World) (v : view.View B) (offset : U64) :
    tailRange w v offset 0 = #[] := by
  apply Array.eq_empty_of_size_eq_zero
  simp only [tailRange, Array.size_extract]
  omega

/-- The tail bytes of a range inside the view have the length of the range. -/
theorem tailRange_size {B : Type} {w : World} {hs : List Handle} (v : view.View B)
    (hv : ViewInv w hs v) (offset : U64) (n : Nat)
    (hlo : v.tail_offset.toNat ≤ offset.toNat) (hend : offset.toNat + n ≤ v.size.toNat) :
    (tailRange w v offset n).size = n := by
  have hspan := hv.span
  simp only [tailRange, Array.size_extract]
  omega

/-! ## `Tail::copy_into` -/

/-- The length of a region of fewer than `2 ^ 64` bytes, as a `usize`. -/
theorem un_length (s : Raw.UninitSlice) (h : s.len < 2 ^ 64) :
    un (Raw.UninitSlice.length s) = s.len :=
  un_uz _ h

/-- The shared end of `Tail::copy_into`: `dst.copy_from_slice(&tail[offset..offset + dst.len()])`
is the copy of the bytes of that range into `dst` when the range fits the tail, and a panic
otherwise. -/
theorem copy_slice_region (t : Array U8) (dst : Raw.UninitSlice) (off : Usize)
    (hdst : dst.len < 2 ^ 64) (ht : t.size < 2 ^ 64) :
    (do let t46 ← Usize.add off (Raw.UninitSlice.length dst)
        let t35 ← (letI : core.slice.index.SliceIndex (core.ops.range.Range Usize) (Array U8) :=
          instSliceIndexRange;
          (letI : core.ops.index.Index (Array U8) (core.ops.range.Range Usize) :=
          core.slice.instIndexRange; core.ops.index.Index.index (Self := Array U8)
          (Idx := core.ops.range.Range Usize))) t (core.ops.range.Range.mk off t46)
        Raw.UninitSlice.copyFromSlice dst t35
        pure ()) =
      if un off + dst.len ≤ t.size
      then Raw.UninitSlice.copyFromSlice dst (t.extract (un off) (un off + dst.len))
      else M.panic := by
  by_cases hadd : un off + dst.len < 2 ^ 64
  · rw [PagedTip.uadd _ _ (by rw [un_length dst hdst]; exact hadd), pure_bind,
      un_length dst hdst]
    generalize hE : uz (un off + dst.len) = e
    have he : e.val.toNat = un off + dst.len := by rw [← hE]; exact un_uz _ hadd
    have ho : off.val.toNat = un off := rfl
    simp only [core.ops.index.Index.index, he, ho]
    by_cases hin : un off + dst.len ≤ t.size
    · simp [hin]
    · simp [hin]
  · have hn : ¬un off + dst.len ≤ t.size := by omega
    rw [PagedTip.uadd_panic _ _ (by rw [un_length dst hdst]; omega)]
    simp [hn]

/--
`Tail::copy_into` on a tip buffer, for a range that starts at or after the frozen prefix: it
copies the requested range of the content into the region `dst`.

Premises: the invariant in `w`, `hdst` (region length), `hoff` (the range starts in the tail
allocation, so `Cursor::copy_into` is not reached).
Outcomes. The call borrows the tail's readable bytes, which changes nothing, then:
- when the range fits the buffered bytes: exactly the outcomes of `copy_from_slice` of the
  content bytes of the range into `dst` (`hok`);
- panic: exactly when the range does not fit (`hpanic`);
- crash, div: none before the copy.
-/
theorem copy_into_buffered {Q : Post Unit} {w : World} {hs : List Handle} {b : tip.Buffer}
    (h : Inv w hs b) (dst : Raw.UninitSlice) (off : Usize) (hdst : dst.len < 2 ^ 64)
    (hoff : (prefixBytes w b).size ≤ un off)
    (hok : un off + dst.len ≤ un b.len → wp (Raw.UninitSlice.copyFromSlice dst
      ((content w b).extract (un off) (un off + dst.len))) Q w)
    (hpanic : ¬un off + dst.len ≤ un b.len → Q.panic) :
    wp (view.Tail.copy_into (.Buffered b) off dst) Q w := by
  have hvs := h.tailView_size
  have hlen := h.len_eq
  have hl64 := un_lt b.len
  have hv64 : (tailView w b).size < 2 ^ 64 := by omega
  have ho64 := un_lt off
  unfold view.Tail.copy_into
  simp only [pure_bind]
  refine wp_seq' (parts_spec h) ?_
  rintro ⟨p, t⟩ w' ⟨hw, -, ht, -⟩
  simp only at ht
  subst w' ht
  simp only [PagedTip.len_eq, core.slice.Slice.len, pure_bind]
  rw [usub _ _ (by rw [un_raw_len _ hv64]; omega), pure_bind, un_raw_len _ hv64]
  have hpl : un (uz (un b.len - (tailView w b).size)) = (prefixBytes w b).size := by
    rw [un_uz _ (by omega)]; omega
  have hnlt : ¬un off < (prefixBytes w b).size := by omega
  simp only [ult, hpl, hnlt, decide_false, Bool.false_eq_true, ite_false]
  rw [usub _ _ (by rw [hpl]; exact hoff), pure_bind, hpl]
  have hsub : un (uz (un off - (prefixBytes w b).size)) = un off - (prefixBytes w b).size :=
    un_uz _ (by omega)
  refine (congrArg (fun m => wp m Q w)
    (copy_slice_region (tailView w b) dst (uz (un off - (prefixBytes w b).size)) hdst hv64)).mpr ?_
  rw [hsub]
  have hcond : (un off - (prefixBytes w b).size + dst.len ≤ (tailView w b).size) ↔
      (un off + dst.len ≤ un b.len) := by omega
  by_cases hin : un off + dst.len ≤ un b.len
  · have h2 := extract_append_back (prefixBytes w b) (tailView w b)
      (un off - (prefixBytes w b).size) (un off - (prefixBytes w b).size + dst.len)
    have h3 : (prefixBytes w b).size + (un off - (prefixBytes w b).size) = un off := by omega
    have h4 : (prefixBytes w b).size + (un off - (prefixBytes w b).size + dst.len) =
        un off + dst.len := by omega
    rw [h3, h4] at h2
    simp only [hcond.2 hin, ↓reduceIte]
    rw [← h2]
    have := hok hin
    simpa only [content] using this
  · have hn : ¬(un off - (prefixBytes w b).size + dst.len ≤ (tailView w b).size) :=
      fun hc => hin (hcond.1 hc)
    simp only [hn, ↓reduceIte, wp_panic]
    exact hpanic hin

/--
`Tail::copy_into` for both kinds of tail: a range of `tailBytes` that starts in the last
chunk and fits the tail is copied exactly into the region `dst`.

Premises: `TailInv` in `w`, `hdst`, `hstart` (not through the frozen prefix chunks), `hend`.
Outcomes: exactly those of `copy_from_slice` of the bytes of the range into `dst` (`h`).
Nothing happens before the copy but reads.
-/
theorem copy_into_eq {Q : Post Unit} {w : World} {hs : List Handle} (t : view.Tail)
    (ht : TailInv w hs t) (dst : Raw.UninitSlice) (off : Usize) (hdst : dst.len < 2 ^ 64)
    (hstart : lastChunkStart w t ≤ un off) (hend : un off + dst.len ≤ (tailBytes w t).size)
    (h : wp (Raw.UninitSlice.copyFromSlice dst
      ((tailBytes w t).extract (un off) (un off + dst.len))) Q w) :
    wp (view.Tail.copy_into t off dst) Q w := by
  cases t with
  | Buffered b =>
    have hb : Inv w hs b := ht
    have hend' : un off + dst.len ≤ un b.len := by rw [← hb.content_size]; exact hend
    exact copy_into_buffered hb dst off hdst hstart (fun _ => h) (fun hn => absurd hend' hn)
  | Sealed s =>
    have hs64 : s.size < 2 ^ 64 := ht
    unfold view.Tail.copy_into
    simp only [pure_bind]
    refine (congrArg (fun m => wp m Q w) (copy_slice_region s dst off hdst hs64)).mpr ?_
    have hend' : un off + dst.len ≤ s.size := hend
    simp only [hend', ↓reduceIte]
    exact h

/-! ## Reads served from the tail -/

/--
`View::copy_tail_overlap` for a range that lies in the tail: nothing is left for the cache,
and the region `buf` receives exactly the tail bytes of the range.

Premises: `ViewInv` in `w`, `hbuf`, the range is within `[tail_offset, size)`, and it starts
in the last chunk of the tail.
Outcomes: exactly those of `copy_from_slice` of `tailRange w v offset buf.len` into `buf`
followed by the result 0 (`h`). Before the copy the call only reads.
-/
theorem copy_tail_overlap_tail {Q : Post Usize} {B : Type} {w : World} {hs : List Handle}
    (v : view.View B) (hv : ViewInv w hs v) (buf : Raw.UninitSlice) (offset : U64)
    (hbuf : buf.len < 2 ^ 64) (hlo : v.tail_offset.toNat ≤ offset.toNat)
    (hend : offset.toNat + buf.len ≤ v.size.toNat)
    (hchunk : lastChunkStart w v.tail ≤ offset.toNat - v.tail_offset.toNat)
    (h : wp (do Raw.UninitSlice.copyFromSlice buf (tailRange w v offset buf.len); pure 0) Q w) :
    wp (view.View.copy_tail_overlap v buf offset) Q w := by
  have hspan := hv.span
  have hsub0 : offset - offset = 0 := UInt64.sub_self offset
  have hto : (offset - v.tail_offset).toNat = offset.toNat - v.tail_offset.toNat :=
    UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr hlo)
  have hun0 : un (U64.toUsize (0 : U64)) = 0 := by rw [un_u64_toUsize]; rfl
  have hz : U64.toUsize (0 : U64) = 0 := un_inj (by rw [hun0, un_zero])
  have hun : un (U64.toUsize (offset - v.tail_offset)) =
      offset.toNat - v.tail_offset.toNat := by rw [un_u64_toUsize, hto]
  have hidx : Raw.UninitSlice.index buf (0 : Usize).val.toNat buf.len = pure buf := by
    cases buf
    simp [Raw.UninitSlice.index, massert, Raw.add]
  unfold view.View.copy_tail_overlap
  simp only [u64_max_right hlo, pure_bind, u64_sub_eq (Nat.le_refl offset.toNat), hsub0, hz,
    u64_sub_eq hlo, hidx]
  rw [wp_bind] at h ⊢
  refine copy_into_eq v.tail hv.tail buf (U64.toUsize (offset - v.tail_offset)) hbuf
    (by rw [hun]; exact hchunk) (by rw [hun]; omega) ?_
  rw [hun]
  exact h

/-- The end of a range over a region that does not overflow `u64`. -/
theorem end_toNat_region (offset : U64) (r : Raw.UninitSlice) (hr : r.len < 2 ^ 64)
    (hend : offset.toNat + r.len < 2 ^ 64) :
    (offset + Usize.toU64 (Raw.UninitSlice.length r)).toNat = offset.toNat + r.len := by
  rw [UInt64.toNat_add, toU64_toNat, un_length r hr]
  exact Nat.mod_eq_of_lt hend

/-- The end of a range over a region that does not overflow `u64`, as `View::checked_end`
returns it. -/
theorem end_val_toNat_region (offset : U64) (r : Raw.UninitSlice) (hr : r.len < 2 ^ 64)
    (hend : offset.toNat + r.len < 2 ^ 64) :
    (offset + (Raw.UninitSlice.length r).val).toNat = offset.toNat + r.len := by
  have hl : (Raw.UninitSlice.length r).val.toNat = r.len := un_length r hr
  rw [UInt64.toNat_add, hl]
  exact Nat.mod_eq_of_lt hend

/-- The length of a region compared with zero. -/
theorem length_beq_zero (r : Raw.UninitSlice) (hr : r.len < 2 ^ 64) :
    (Raw.UninitSlice.length r == 0) = decide (r.len = 0) := by
  have hl : (Raw.UninitSlice.length r).val.toNat = r.len := un_length r hr
  rw [Commonware.Proofs.PagedRead.usize_beq_eq, hl]
  rfl

/--
`View::fill` for a range that lies in the in-memory tail: it copies the tail bytes of the
range into the region `r` and returns `Ok`. No cache access and no blob read.

Premises: `ViewInv` in `w`, the region is not empty and has a `usize` length, the range is within
`[tail_offset, size)` and starts in the last chunk of the tail.
Outcomes: exactly those of `copy_from_slice` of `tailRange w v offset r.len` into `r` followed by
`Ok(())` (`h`). Before the copy the call only reads.
-/
theorem fill_tail {Q : Post (core.result.Result Unit commonware_runtime.Error)} {B : Type}
    [commonware_runtime.Blob B] {w : World} {hs : List Handle} (v : view.View B)
    (hv : ViewInv w hs v) (r : Raw.UninitSlice) (offset : U64) (hr : r.len < 2 ^ 64)
    (h0 : r.len ≠ 0) (hlo : v.tail_offset.toNat ≤ offset.toNat)
    (hend : offset.toNat + r.len ≤ v.size.toNat)
    (hchunk : lastChunkStart w v.tail ≤ offset.toNat - v.tail_offset.toNat)
    (h : wp (do Raw.UninitSlice.copyFromSlice r (tailRange w v offset r.len); pure (.Ok ())) Q w) :
    wp (view.View.fill.closure_0 v r offset) Q w := by
  have hs64 := v.size.toNat_lt
  have hend64 : offset.toNat + r.len < 2 ^ 64 := by omega
  have hnp : ¬v.size.toNat < offset.toNat + r.len := by omega
  have hnle : ¬offset.toNat + r.len ≤ v.tail_offset.toNat := by omega
  unfold view.View.fill.closure_0
  simp only [M.onDrop_pure_bind, wp_onDrop, M.onDrops_pure_bind, wp_onDrops, pure_bind,
    checked_end_eq, un_length r hr, hend64, ite_true, hnp, and_false, ite_false,
    core.ops.try_trait.Try.branch, u64le, end_val_toNat_region offset r hr hend64,
    length_beq_zero r hr, h0, decide_false, Bool.false_eq_true, decide_eq_true_eq, hnle]
  rw [wp_bind]
  refine copy_tail_overlap_tail v hv r offset hr hlo hend hchunk ?_
  rw [wp_bind] at h ⊢
  refine wp_mono h (fun u w' hu => ?_) id (fun _ hc => hc) id
  simp only [Post.bind_ok, wp_pure, beq_self_eq_true, ↓reduceIte] at hu ⊢
  exact hu

theorem read_into_lent {B : Type} [commonware_runtime.Blob B] {w : World} {hs : List Handle}
    (v : view.View B) (hv : ViewInv w hs v) (buf : Array U8) (offset : U64)
    (hbuf : buf.size ≤ Raw.isizeMax) (h0 : buf.size ≠ 0) (hlo : v.tail_offset.toNat ≤ offset.toNat)
    (hend : offset.toNat + buf.size ≤ v.size.toNat)
    (hchunk : lastChunkStart w v.tail ≤ offset.toNat - v.tail_offset.toNat)
    {lent : List (Array U8 → M Unit)} :
    wp (view.View.read_into.closure_0 v buf offset lent)
      { ok := fun r w' => Stays [] w w' ∧ ViewInv w' hs v
          ∧ tailBytes w' v.tail = tailBytes w v.tail
          ∧ r = (.Ok (), tailRange w v offset buf.size) } w := by
  have hb64 : buf.size < 2 ^ 64 := by unfold Raw.isizeMax at hbuf; omega
  have hts : (tailRange w v offset buf.size).size = buf.size :=
    tailRange_size v hv offset buf.size hlo hend
  unfold view.View.read_into.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, pure_bind, wp_bind]
  rw [Raw.UninitSlice.wp_ofMutSlice buf h0]
  simp only [Post.bind_ok, pure_bind, view.View.fill, wp_bind, wp_pure, wp_withDrops, wp_await]
  generalize hbase : Raw.place ⟨buf.size, 1⟩ w.draw.1 = base
  have hlen : w.draw.2.cells.length = w.cells.length := rfl
  generalize ha : w.draw.2.cells.length = a
  have hst1 : Stays [] w (w.draw.2.addCell ⟨Cell.enc (Raw.UninitSlice.lentAlloc buf base),
      .free⟩) := Stays.trans (LawProof.stays_draw [] w) (LawProof.stays_addCell [] _ _)
  obtain ⟨hv1, hb1, hl1⟩ := hv.stays hst1
  refine fill_tail v hv1 _ offset hb64 h0 hlo hend (by rw [hl1]; exact hchunk) ?_
  have hr1 : tailRange (w.draw.2.addCell ⟨Cell.enc (Raw.UninitSlice.lentAlloc buf base),
      .free⟩) v offset buf.size = tailRange w v offset buf.size := by
    simp only [tailRange, hb1]
  rw [hr1, wp_bind]
  have hh1 : (w.draw.2.addCell ⟨Cell.enc (Raw.UninitSlice.lentAlloc buf base), .free⟩).Holds a
      (Raw.UninitSlice.lentAlloc buf base) .free := by
    subst ha; simp [World.Holds, World.addCell]
  rw [Raw.UninitSlice.wp_copyFromSlice hh1 rfl rfl rfl _ hts.symm (by rw [hts]; exact h0)
    (by simp [Raw.UninitSlice.lentAlloc, hts])]
  simp only [Post.bind_ok, wp_pure, wp_bind]
  generalize hsrc : tailRange w v offset buf.size = src at hts ⊢
  have hbs : (Raw.UninitSlice.lentAlloc buf base).content = .bytes (buf.toList.map some) := rfl
  have hcut : List.take 0 (buf.toList.map some) ++ src.toList.map some ++
      List.drop (0 + src.size) (buf.toList.map some) = src.toList.map some := by
    simp [hts]
  simp only [Raw.UninitSlice.lentAlloc] at hcut hh1 ⊢
  rw [hcut]
  rw [Raw.UninitSlice.wp_endBorrow (hh1.setCell _ .free) rfl rfl (by simp [hts])
    (Raw.UninitSlice.allInit_map_some _) hbuf h0]
  simp only [Post.bind_ok, wp_pure]
  have hnew : ∀ c ∈ [a], c ∈ ([] : List Nat) ∨ w.cells.length ≤ c := by
    intro c hc
    simp only [List.mem_singleton] at hc
    subst hc
    right
    omega
  refine (fun hst3 => ⟨hst3, (hv.stays hst3).1, (hv.stays hst3).2.1, by simp⟩) ?_
  exact LawProof.stays_new (LawProof.stays_new hst1
    (LawProof.stays_setCell _ (List.mem_singleton_self a)) hnew)
    (LawProof.stays_setCell _ (List.mem_singleton_self a)) hnew

/-- `copy_from_slice` of no bytes into an empty region at a non-null pointer does nothing. -/
theorem copyFromSlice_empty (r : Raw.UninitSlice) (h0 : r.len = 0) (hp : r.ptr.isNull = false) :
    Raw.UninitSlice.copyFromSlice r #[] = pure () := by
  cases r
  simp_all [Raw.UninitSlice.copyFromSlice, massert, Raw.copyFromValue, Raw.writeRegion]

/--
`View::fill` of an empty region, at any offset: `Ok` and nothing changes. `View::checked_end`
passes a range of no byte at every offset ("A zero-length read lies in the view at every
offset"), and `fill` returns before it touches the tail, the cache or the blob.

Premise: the region is empty.
Outcomes: ok with `Ok(())` in `w`. No panic, crash or divergence.
-/
theorem fill_empty {Q : Post (core.result.Result Unit commonware_runtime.Error)} {B : Type}
    [commonware_runtime.Blob B] {w : World} (v : view.View B) (r : Raw.UninitSlice)
    (offset : U64) (h0 : r.len = 0) (h : Q.ok (.Ok ()) w) :
    wp (view.View.fill.closure_0 v r offset) Q w := by
  have hr : r.len < 2 ^ 64 := by omega
  have hlt : offset.toNat < 2 ^ 64 := offset.toNat_lt
  unfold view.View.fill.closure_0
  simp only [M.onDrop_pure_bind, wp_onDrop, M.onDrops_pure_bind, wp_onDrops, pure_bind,
    checked_end_eq, un_length r hr, h0, Nat.add_zero, hlt, ite_true, ne_eq, not_true_eq_false,
    false_and, ite_false, core.ops.try_trait.Try.branch, length_beq_zero r hr, decide_true,
    wp_pure]
  exact h

/--
`View::read_into` of an empty buffer, at any offset ("An empty `buf` succeeds at any offset"):
`Ok` and the empty buffer, the world as before.

Premises: none. For every `lent`: the body reaches no await, so the cleanups of the caller are
never pushed.
Outcomes: ok as above. Panic, crash, divergence: none.
-/
theorem read_into_none {B : Type} [commonware_runtime.Blob B] {w : World} (v : view.View B)
    (offset : U64) {lent : List (Array U8 → M Unit)} :
    wp (view.View.read_into.closure_0 v #[] offset lent)
      { ok := fun r w' => w' = w ∧ r = (.Ok (), #[]) } w := by
  unfold view.View.read_into.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, pure_bind, wp_bind, Raw.UninitSlice.ofMutSlice,
    Array.size_empty, ↓reduceIte, wp_pure, Post.bind_ok, view.View.fill, wp_withDrops, wp_await]
  refine fill_empty v _ offset rfl ?_
  simp [Post.bind_ok, wp_pure, Functor.map, pure_bind]

/--
A read that lies in the in-memory tail is served from memory. `read_into` returns `Ok` and the
buffer holds exactly the tail bytes of the range, whatever it held before. No cache access and
no blob read.

Premises: `ViewInv` in `w`, `hbuf` (the slice has at most `isize::MAX` bytes, as every Rust
slice: `UninitSlice::new` lends it to a fresh allocation and the end of the borrow makes a
slice of that allocation again), the range is within `[tail_offset, size)`, and `hchunk` (it
starts in the last chunk of the tail, so the walk over frozen prefix chunks through
`Tail::cursor` and `IoBufs::iter` is not reached). For every `lent`: the body reaches no
await, so the cleanups of the caller are never pushed.
Outcomes.
- ok: `(Ok(()), tailRange w v offset buf.size)`. No cell that existed changed, and of the rest
  of the world only the oracle position moved (`Stays []`): the lent allocation is a new cell,
  and the end of the borrow kills it. The view keeps its invariant and the bytes of its tail.
- panic, crash, div: none.
-/
theorem read_into_tail {B : Type} [commonware_runtime.Blob B] {w : World} {hs : List Handle}
    (v : view.View B) (hv : ViewInv w hs v) (buf : Array U8) (offset : U64)
    (hbuf : buf.size ≤ Raw.isizeMax) (hlo : v.tail_offset.toNat ≤ offset.toNat)
    (hend : offset.toNat + buf.size ≤ v.size.toNat)
    (hchunk : lastChunkStart w v.tail ≤ offset.toNat - v.tail_offset.toNat)
    {lent : List (Array U8 → M Unit)} :
    wp (view.View.read_into.closure_0 v buf offset lent)
      { ok := fun r w' => Stays [] w w' ∧ ViewInv w' hs v
          ∧ tailBytes w' v.tail = tailBytes w v.tail
          ∧ r = (.Ok (), tailRange w v offset buf.size) } w := by
  by_cases h0 : buf.size = 0
  · have hb : buf = #[] := Array.eq_empty_of_size_eq_zero h0
    subst hb
    refine wp_mono (read_into_none v offset) ?_ id (fun _ h => h) id
    rintro r w' ⟨rfl, rfl⟩
    refine ⟨stays_refl [] w', hv, rfl, ?_⟩
    simp [tailRange_zero]
  · exact read_into_lent v hv buf offset hbuf h0 hlo hend hchunk

/-- `View::fill` stops before any read when the end of the range overflows `u64` (with
`OffsetOverflow`) or the range is not empty and ends after the size of the view (with
`BlobInsufficientLength`). -/
theorem fill_err {Q : Post (core.result.Result Unit commonware_runtime.Error)} {B : Type}
    [commonware_runtime.Blob B] {w : World} (v : view.View B) (r : Raw.UninitSlice)
    (offset : U64) (hr : r.len < 2 ^ 64) :
    (2 ^ 64 ≤ offset.toNat + r.len → Q.ok (.Err commonware_runtime.Error.OffsetOverflow) w) →
    (offset.toNat + r.len < 2 ^ 64 → r.len ≠ 0 → v.size.toNat < offset.toNat + r.len →
      Q.ok (.Err commonware_runtime.Error.BlobInsufficientLength) w) →
    2 ^ 64 ≤ offset.toNat + r.len ∨ (r.len ≠ 0 ∧ v.size.toNat < offset.toNat + r.len) →
    wp (view.View.fill.closure_0 v r offset) Q w := by
  intro hov hpast hcase
  unfold view.View.fill.closure_0
  by_cases hn : offset.toNat + r.len < 2 ^ 64
  · have hp0 : r.len ≠ 0 := by omega
    have hp : v.size.toNat < offset.toNat + r.len := by omega
    simp [M.onDrop_pure_bind, wp_onDrop, M.onDrops_pure_bind, wp_onDrops, checked_end_eq,
      un_length r hr, hn, hp0, hp, core.ops.try_trait.Try.branch,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, hpast hn hp0 hp]
  · simp [M.onDrop_pure_bind, wp_onDrop, M.onDrops_pure_bind, wp_onDrops, checked_end_eq,
      un_length r hr, hn, core.ops.try_trait.Try.branch,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from, hov (by omega)]

/--
`View::read_into` of a range whose end overflows `u64` or lies after the size of the view:
the error, and the slice given back as it was.
Premises: `hbuf` (as for `read_into_tail`), the range ends past `u64::MAX` or past the
size, and `herr` names the error of that case. For every `lent`.
Outcomes: ok with `(Err e, buf)`, and of the world only the lent allocation of
`UninitSlice::new` is new (`Stays []`). No panic, UB, crash or divergence.
-/
theorem read_into_err {B : Type} [commonware_runtime.Blob B] {w : World} (v : view.View B)
    (buf : Array U8) (offset : U64) (hbuf : buf.size ≤ Raw.isizeMax)
    (e : commonware_runtime.Error)
    (herr : (2 ^ 64 ≤ offset.toNat + buf.size ∧ e = .OffsetOverflow) ∨
      (offset.toNat + buf.size < 2 ^ 64 ∧ buf.size ≠ 0 ∧ v.size.toNat < offset.toNat + buf.size ∧
        e = .BlobInsufficientLength))
    {lent : List (Array U8 → M Unit)} :
    wp (view.View.read_into.closure_0 v buf offset lent)
      { ok := fun r w' => Stays [] w w' ∧ r = (.Err e, buf) } w := by
  have hb64 : buf.size < 2 ^ 64 := by unfold Raw.isizeMax at hbuf; omega
  have hcase : 2 ^ 64 ≤ offset.toNat + buf.size ∨
      (buf.size ≠ 0 ∧ v.size.toNat < offset.toNat + buf.size) := by
    omega
  by_cases h0 : buf.size = 0
  · exfalso
    have := offset.toNat_lt
    rcases herr with ⟨h, -⟩ | ⟨-, h, -⟩ <;> omega
  · unfold view.View.read_into.closure_0
    simp only [M.onDrops_pure_bind, wp_onDrops, pure_bind, wp_bind]
    rw [Raw.UninitSlice.wp_ofMutSlice buf h0]
    simp only [Post.bind_ok, pure_bind, view.View.fill, wp_bind, wp_pure, wp_withDrops, wp_await]
    generalize hbase : Raw.place ⟨buf.size, 1⟩ w.draw.1 = base
    have hlen : w.draw.2.cells.length = w.cells.length := rfl
    generalize ha : w.draw.2.cells.length = a
    have hst1 : Stays [] w (w.draw.2.addCell ⟨Cell.enc (Raw.UninitSlice.lentAlloc buf base),
        .free⟩) := Stays.trans (LawProof.stays_draw [] w) (LawProof.stays_addCell [] _ _)
    have hh1 : (w.draw.2.addCell ⟨Cell.enc (Raw.UninitSlice.lentAlloc buf base), .free⟩).Holds a
        (Raw.UninitSlice.lentAlloc buf base) .free := by
      subst ha; simp [World.Holds, World.addCell]
    have hnew : ∀ c ∈ [a], c ∈ ([] : List Nat) ∨ w.cells.length ≤ c := by
      intro c hc
      simp only [List.mem_singleton] at hc
      subst hc
      right
      omega
    have hend : ∀ Q : Post (Array U8), Q.ok buf ((w.draw.2.addCell
        ⟨Cell.enc (Raw.UninitSlice.lentAlloc buf base), .free⟩).setCell a
        ⟨Cell.enc { Raw.UninitSlice.lentAlloc buf base with live := false, content := .bytes [] },
          .free⟩) →
        wp (Raw.UninitSlice.endBorrow (.into a base buf.size 0) buf.size) Q
          (w.draw.2.addCell ⟨Cell.enc (Raw.UninitSlice.lentAlloc buf base), .free⟩) := by
      intro Q hq
      rw [Raw.UninitSlice.wp_endBorrow hh1 rfl rfl (by simp [Raw.UninitSlice.lentAlloc])
        (Raw.UninitSlice.allInit_map_some _) hbuf h0]
      simpa using hq
    have hst : Stays [] w ((w.draw.2.addCell
        ⟨Cell.enc (Raw.UninitSlice.lentAlloc buf base), .free⟩).setCell a
        ⟨Cell.enc { Raw.UninitSlice.lentAlloc buf base with live := false, content := .bytes [] },
          .free⟩) :=
      LawProof.stays_new hst1 (LawProof.stays_setCell _ (List.mem_singleton_self a)) hnew
    refine fill_err v _ offset hb64 (fun hov => ?_) (fun hn _ _ => ?_) hcase
    · simp only [Post.bind_ok, wp_pure, wp_bind]
      refine hend _ ?_
      simp only [Post.bind_ok, wp_pure]
      refine ⟨hst, ?_⟩
      simp only at hov
      rcases herr with ⟨-, rfl⟩ | ⟨h, -⟩
      · rfl
      · omega
    · simp only [Post.bind_ok, wp_pure, wp_bind]
      refine hend _ ?_
      simp only [Post.bind_ok, wp_pure]
      refine ⟨hst, ?_⟩
      simp only at hn
      rcases herr with ⟨h, -⟩ | ⟨-, -, -, rfl⟩
      · omega
      · rfl

/-- `read_into` returns `OffsetOverflow` when the end of the range overflows `u64`: the
slice comes back as it was, and of the world only the lent allocation is new. Premise: `hbuf`.
For every `lent`. No panic, UB, crash or divergence. -/
theorem read_into_overflow {B : Type} [commonware_runtime.Blob B] {w : World} (v : view.View B)
    (buf : Array U8) (offset : U64) (hbuf : buf.size ≤ Raw.isizeMax)
    (hov : 2 ^ 64 ≤ offset.toNat + buf.size) {lent : List (Array U8 → M Unit)} :
    wp (view.View.read_into.closure_0 v buf offset lent)
      { ok := fun r w' => Stays [] w w' ∧
          r = (.Err commonware_runtime.Error.OffsetOverflow, buf) } w :=
  read_into_err v buf offset hbuf _ (.inl ⟨hov, rfl⟩)

/-- `read_into` returns `BlobInsufficientLength` when the buffer is not empty and the range ends
after the size of the view: the slice comes back as it was, and of the world only the lent
allocation is new. Premises: `hbuf`, `h0`, `hend`, `hpast`. For every `lent`. No panic, UB,
crash or divergence. -/
theorem read_into_past_end {B : Type} [commonware_runtime.Blob B] {w : World} (v : view.View B)
    (buf : Array U8) (offset : U64) (hbuf : buf.size ≤ Raw.isizeMax) (h0 : buf.size ≠ 0)
    (hend : offset.toNat + buf.size < 2 ^ 64) (hpast : v.size.toNat < offset.toNat + buf.size)
    {lent : List (Array U8 → M Unit)} :
    wp (view.View.read_into.closure_0 v buf offset lent)
      { ok := fun r w' => Stays [] w w' ∧
          r = (.Err commonware_runtime.Error.BlobInsufficientLength, buf) } w :=
  read_into_err v buf offset hbuf _ (.inr ⟨hend, h0, hpast, rfl⟩)

/-- `try_read_sync_into` of a non-empty slice for a range in the tail: the copy goes through the
lent allocation of `UninitSlice::new`. The case of `try_read_sync_tail` with a lent cell. -/
theorem try_read_sync_lent {B : Type} [commonware_runtime.Blob B] {w : World}
    {hs : List Handle} (v : view.View B) (hv : ViewInv w hs v) (buf : Array U8) (offset : U64)
    (hbuf : buf.size ≤ Raw.isizeMax) (h0 : buf.size ≠ 0) (hlo : v.tail_offset.toNat ≤ offset.toNat)
    (hend : offset.toNat + buf.size ≤ v.size.toNat)
    (hchunk : lastChunkStart w v.tail ≤ offset.toNat - v.tail_offset.toNat) :
    wp (view.View.try_read_sync_into v buf offset)
      { ok := fun r w' => Stays [] w w' ∧ ViewInv w' hs v
          ∧ tailBytes w' v.tail = tailBytes w v.tail
          ∧ r = (true, tailRange w v offset buf.size) } w := by
  have hb64 : buf.size < 2 ^ 64 := by unfold Raw.isizeMax at hbuf; omega
  have hs64 := v.size.toNat_lt
  have hend64 : offset.toNat + buf.size < 2 ^ 64 := by omega
  have hnp : ¬v.size.toNat < offset.toNat + buf.size := by omega
  have hnle : ¬offset.toNat + buf.size ≤ v.tail_offset.toNat := by omega
  have hts : (tailRange w v offset buf.size).size = buf.size :=
    tailRange_size v hv offset buf.size hlo hend
  unfold view.View.try_read_sync_into
  simp only [core.slice.Slice.len, pure_bind, checked_end_eq, un_raw_len buf hb64, hend64,
    ite_true, hnp, and_false, ite_false, u64le, end_val_toNat offset buf hb64 hend64,
    decide_false, Bool.false_eq_true, ViewEnv.is_empty, h0, hnle, decide_eq_true_eq, wp_bind]
  rw [Raw.UninitSlice.wp_ofMutSlice buf h0]
  simp only [Post.bind_ok, pure_bind, wp_bind, wp_pure]
  generalize hbase : Raw.place ⟨buf.size, 1⟩ w.draw.1 = base
  have hlen : w.draw.2.cells.length = w.cells.length := rfl
  generalize ha : w.draw.2.cells.length = a
  have hst1 : Stays [] w (w.draw.2.addCell ⟨Cell.enc (Raw.UninitSlice.lentAlloc buf base),
      .free⟩) := Stays.trans (LawProof.stays_draw [] w) (LawProof.stays_addCell [] _ _)
  obtain ⟨hv1, hb1, hl1⟩ := hv.stays hst1
  refine copy_tail_overlap_tail v hv1 _ offset hb64 hlo hend (by rw [hl1]; exact hchunk) ?_
  have hr1 : tailRange (w.draw.2.addCell ⟨Cell.enc (Raw.UninitSlice.lentAlloc buf base),
      .free⟩) v offset buf.size = tailRange w v offset buf.size := by
    simp only [tailRange, hb1]
  rw [hr1, wp_bind]
  have hh1 : (w.draw.2.addCell ⟨Cell.enc (Raw.UninitSlice.lentAlloc buf base), .free⟩).Holds a
      (Raw.UninitSlice.lentAlloc buf base) .free := by
    subst ha; simp [World.Holds, World.addCell]
  rw [Raw.UninitSlice.wp_copyFromSlice hh1 rfl rfl rfl _ hts.symm (by rw [hts]; exact h0)
    (by simp [Raw.UninitSlice.lentAlloc, hts])]
  simp only [Post.bind_ok, wp_pure, wp_bind, beq_self_eq_true, ↓reduceIte]
  generalize hsrc : tailRange w v offset buf.size = src at hts ⊢
  have hcut : List.take 0 (buf.toList.map some) ++ src.toList.map some ++
      List.drop (0 + src.size) (buf.toList.map some) = src.toList.map some := by
    simp [hts]
  simp only [Raw.UninitSlice.lentAlloc] at hcut hh1 ⊢
  rw [hcut]
  rw [Raw.UninitSlice.wp_endBorrow (hh1.setCell _ .free) rfl rfl (by simp [hts])
    (Raw.UninitSlice.allInit_map_some _) hbuf h0]
  simp only [Post.bind_ok, wp_pure]
  have hnew : ∀ c ∈ [a], c ∈ ([] : List Nat) ∨ w.cells.length ≤ c := by
    intro c hc
    simp only [List.mem_singleton] at hc
    subst hc
    right
    omega
  refine (fun hst3 => ⟨hst3, (hv.stays hst3).1, (hv.stays hst3).2.1, by simp⟩) ?_
  exact LawProof.stays_new (LawProof.stays_new hst1
    (LawProof.stays_setCell _ (List.mem_singleton_self a)) hnew)
    (LawProof.stays_setCell _ (List.mem_singleton_self a)) hnew

/--
`try_read_sync_into` for a range that lies in the in-memory tail returns true, and the buffer
holds exactly the tail bytes of the range. No cache access.

Premises: as for `read_into_tail`.
Outcomes: ok with `(true, tailRange w v offset buf.size)`, no cell that existed changed and
of the rest of the world only the oracle position moved (`Stays []`), and the view keeps its
invariant and the bytes of its tail. Panic, crash, divergence: none.
-/
theorem try_read_sync_tail {B : Type} [commonware_runtime.Blob B] {w : World}
    {hs : List Handle} (v : view.View B) (hv : ViewInv w hs v) (buf : Array U8) (offset : U64)
    (hbuf : buf.size ≤ Raw.isizeMax) (hlo : v.tail_offset.toNat ≤ offset.toNat)
    (hend : offset.toNat + buf.size ≤ v.size.toNat)
    (hchunk : lastChunkStart w v.tail ≤ offset.toNat - v.tail_offset.toNat) :
    wp (view.View.try_read_sync_into v buf offset)
      { ok := fun r w' => Stays [] w w' ∧ ViewInv w' hs v
          ∧ tailBytes w' v.tail = tailBytes w v.tail
          ∧ r = (true, tailRange w v offset buf.size) } w := by
  by_cases h0 : buf.size = 0
  · have hs64 := v.size.toNat_lt
    have hb : buf = #[] := Array.eq_empty_of_size_eq_zero h0
    rw [try_read_sync_empty v buf offset h0, wp_pure, h0, tailRange_zero, hb]
    exact ⟨stays_refl [] w, hv, rfl, rfl⟩
  · exact try_read_sync_lent v hv buf offset hbuf h0 hlo hend hchunk

/-! ## A writer reads back what it buffered -/

/-- The view of a writer satisfies the view invariant in `w` when the tip buffer satisfies its
invariant there and its size fits `u64`. So a reader of the view sees the buffered bytes at
the logical offsets `[offset, offset + len)`. -/
theorem writer_view_inv {B Phase : Type} {w : World} {hs : List Handle}
    (wr : writer.Writer B Phase) (h : Inv w hs wr.buffer)
    (hsz : wr.buffer.offset.toNat + un wr.buffer.len < 2 ^ 64) :
    ViewInv w hs (⟨wr.blob, wr.cache_ref, wr.id, wr.buffer.offset + wr.buffer.len.val,
      wr.buffer.offset, .Buffered wr.buffer⟩ : view.View B) :=
  ⟨h, by
    show wr.buffer.offset.toNat + (content w wr.buffer).size = _
    rw [h.content_size, size_toNat _ hsz]⟩

/-- The bytes a writer has buffered at logical offsets `[offset, offset + n)`, in `w`. -/
def bufferedRange (w : World) (b : tip.Buffer) (offset : U64) (n : Nat) : Array U8 :=
  (content w b).extract (offset.toNat - b.offset.toNat) (offset.toNat - b.offset.toNat + n)

/--
`Writer::read_into` for a range inside the tip buffer: `Ok`, the buffer holds exactly the
buffered bytes at those logical offsets, and nothing was read from the cache or the blob. So
a reader observes appended bytes before any flush.

Premises: the invariant of the tip buffer in `w`, `hbuf` (at most `isize::MAX` bytes, as every
Rust slice), `hsz` (the buffer end fits `u64`, else `Writer::view` panics), the range is within
the buffered offsets, and `hchunk` (it starts in the tail allocation of the tip buffer).
Outcomes. A `wp` fact: the copy borrows the tail's readable bytes.
- ok: `(Ok(()), bufferedRange w wr.buffer offset buf.size)`. No cell that existed changed, and
  of the rest of the world only the oracle position moved (`Stays []`). The tip buffer keeps
  its invariant and its content, and `hs` show the same bytes.
- panic, crash, div: none.
For every `lent` of the caller: no await is reached, so its cleanups are never pushed.
-/
theorem writer_read_into_buffered {B Phase : Type} [commonware_runtime.Blob B] {w : World}
    {hs : List Handle} (wr : writer.Writer B Phase) (h : Inv w hs wr.buffer) (buf : Array U8)
    (offset : U64) (hbuf : buf.size ≤ Raw.isizeMax)
    (hsz : wr.buffer.offset.toNat + un wr.buffer.len < 2 ^ 64)
    (hlo : wr.buffer.offset.toNat ≤ offset.toNat)
    (hend : offset.toNat + buf.size ≤ wr.buffer.offset.toNat + un wr.buffer.len)
    (hchunk : (prefixBytes w wr.buffer).size ≤ offset.toNat - wr.buffer.offset.toNat)
    {lent : List (Array U8 → M Unit)} :
    wp (writer.Writer.read_into.closure_0 wr buf offset lent)
      { ok := fun r w' => Stays [] w w' ∧ Inv w' hs wr.buffer
          ∧ content w' wr.buffer = content w wr.buffer ∧ Unmoved hs w w'
          ∧ r = (.Ok (), bufferedRange w wr.buffer offset buf.size) }
      w := by
  have hv := writer_view_inv wr h hsz
  unfold writer.Writer.read_into.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, writer_view_eq, hsz, ite_true, pure_bind,
    view.View.read_into, Future.await]
  refine wp_seq' (read_into_tail _ hv buf offset hbuf hlo
    (by rw [size_toNat _ hsz]; exact hend) hchunk) ?_
  rintro r w' ⟨hst, -, -, rfl⟩
  rw [wp_pure]
  obtain ⟨hi, hc, hu⟩ :=
    h.frame (PagedTip.Laws.keeps_of_stays_nil (stays_foot_nil.mpr hst) h.bufs)
  exact ⟨hst, hi, hc, hu, rfl⟩

/--
`Writer::try_read_sync_into` for a range inside the tip buffer returns true with exactly the
buffered bytes.

Premises: as for `writer_read_into_buffered`.
Outcomes: ok with `(true, bufferedRange w wr.buffer offset buf.size)`, no cell that existed
changed and of the rest of the world only the oracle position moved (`Stays []`), the tip
buffer keeps its invariant and its content, and `hs` show the same bytes. Panic, crash,
divergence: none.
-/
theorem writer_try_read_sync_buffered {B Phase : Type} [commonware_runtime.Blob B]
    {w : World} {hs : List Handle} (wr : writer.Writer B Phase) (h : Inv w hs wr.buffer)
    (buf : Array U8) (offset : U64) (hbuf : buf.size ≤ Raw.isizeMax)
    (hsz : wr.buffer.offset.toNat + un wr.buffer.len < 2 ^ 64)
    (hlo : wr.buffer.offset.toNat ≤ offset.toNat)
    (hend : offset.toNat + buf.size ≤ wr.buffer.offset.toNat + un wr.buffer.len)
    (hchunk : (prefixBytes w wr.buffer).size ≤ offset.toNat - wr.buffer.offset.toNat) :
    wp (writer.Writer.try_read_sync_into wr buf offset)
      { ok := fun r w' => Stays [] w w' ∧ Inv w' hs wr.buffer
          ∧ content w' wr.buffer = content w wr.buffer ∧ Unmoved hs w w'
          ∧ r = (true, bufferedRange w wr.buffer offset buf.size) }
      w := by
  have hv := writer_view_inv wr h hsz
  unfold writer.Writer.try_read_sync_into
  simp only [writer_view_eq, hsz, ite_true, pure_bind]
  refine wp_seq' (try_read_sync_tail _ hv buf offset hbuf hlo
    (by rw [size_toNat _ hsz]; exact hend) hchunk) ?_
  rintro r w' ⟨hst, -, -, rfl⟩
  rw [wp_pure]
  obtain ⟨hi, hc, hu⟩ :=
    h.frame (PagedTip.Laws.keeps_of_stays_nil (stays_foot_nil.mpr hst) h.bufs)
  exact ⟨hst, hi, hc, hu, rfl⟩

/--
`Writer::read_into` of an empty buffer, at any offset: `Ok` and the empty buffer, the world as
before.

Premise: `hsz` (the buffer end fits `u64`, else `Writer::view` panics).
Outcomes: ok as above. Panic, crash, divergence: none. For every `lent`: no await.
-/
theorem writer_read_into_none {B Phase : Type} [commonware_runtime.Blob B] {w : World}
    (wr : writer.Writer B Phase) (hsz : wr.buffer.offset.toNat + un wr.buffer.len < 2 ^ 64)
    (offset : U64) {lent : List (Array U8 → M Unit)} :
    wp (writer.Writer.read_into.closure_0 wr #[] offset lent)
      { ok := fun r w' => w' = w ∧ r = (.Ok (), #[]) } w := by
  unfold writer.Writer.read_into.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, writer_view_eq, hsz, ite_true, pure_bind,
    view.View.read_into, Future.await]
  refine wp_seq' (read_into_none _ offset) ?_
  rintro r w' ⟨rfl, rfl⟩
  rw [wp_pure]
  exact ⟨rfl, rfl⟩

/-- `Writer::try_read_sync_into` of an empty buffer, at any offset, returns true and the empty
buffer and does nothing else. Premise: `hsz`, as `writer_read_into_none`. -/
theorem writer_try_read_none {B Phase : Type} [commonware_runtime.Blob B]
    (wr : writer.Writer B Phase) (hsz : wr.buffer.offset.toNat + un wr.buffer.len < 2 ^ 64)
    (offset : U64) :
    writer.Writer.try_read_sync_into wr #[] offset = pure (true, #[]) := by
  unfold writer.Writer.try_read_sync_into
  simp only [writer_view_eq, hsz, ite_true, pure_bind]
  rw [PagedView.try_read_sync_empty (B := B) _ #[] offset rfl, pure_bind]

/-- Read your writes, on bytes: after an append the buffered bytes at the old end of the
buffer are the appended data. -/
theorem bufferedRange_appended {w w' : World} {hs : List Handle} {b b' : tip.Buffer}
    {data : Array U8} (h : Inv w hs b) (hc : content w' b' = content w b ++ data)
    (ho : b'.offset = b.offset) (offset : U64)
    (hoff : offset.toNat = b.offset.toNat + un b.len) :
    bufferedRange w' b' offset data.size = data := by
  have hsz := h.content_size
  have h1 : offset.toNat - b.offset.toNat = (content w b).size := by omega
  unfold bufferedRange
  rw [ho, hc, h1]
  have h2 := extract_append_back (content w b) data 0 data.size
  simp only [Nat.add_zero] at h2
  rw [h2, Array.extract_size]

/-- What other tasks may do while we hold the tip's handles and `hs` keeps the frozen prefix
bytes of the tip buffer, besides what `Inv.rely` keeps. -/
theorem prefix_rely {w w' : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (hr : Rely (.bufs b.«prefix» :: .mut b.tail :: hs) w w') :
    prefixBytes w' b = prefixBytes w b := by
  obtain ⟨-, hu⟩ := Buf.rely h.bufs hr
  simp only [prefixBytes, hu (.bufs b.«prefix») (by simp)]

/-- Any number of steps of other tasks keeps the invariant, the content and the prefix bytes
of the tip buffer. -/
theorem rely_star {w w' : World} {hs : List Handle} {b : tip.Buffer} (h : Inv w hs b)
    (hr : w' = w ∨ Relation.TransGen (Rely (.bufs b.«prefix» :: .mut b.tail :: hs)) w w') :
    Inv w' hs b ∧ content w' b = content w b ∧ prefixBytes w' b = prefixBytes w b := by
  rcases hr with rfl | hr
  · exact ⟨h, rfl, rfl⟩
  induction hr with
  | single hstep =>
    obtain ⟨hi', hc', -⟩ := h.rely hstep
    exact ⟨hi', hc', prefix_rely h hstep⟩
  | tail _ hstep ih =>
    obtain ⟨hi, hc, hp⟩ := ih
    obtain ⟨hi', hc', -⟩ := hi.rely hstep
    exact ⟨hi', hc'.trans hc, (prefix_rely hi hstep).trans hp⟩

/--
Read your writes. After `Writer::try_append` accepts `data` into one tail allocation,
`Writer::read_into` at the offset it returned gives back exactly `data`, before any flush and
without the cache or blob. This holds in the world the append left and in every world that
steps of other tasks reach from it while we hold the tip's handles and `hs`.

Premises: the invariant of the tip buffer in `w`, with the other handles `hs`. `hfit`: the data
fits the flush threshold, else `try_append` returns `None`. `hsize`: the new end fits `u64`.
`hcap`: the threshold is at most `isize::MAX`. `htail`: the data went into one tail
allocation. `hbuf`: the read buffer has the length of the data. Data split over the old and a
new tail is not covered: the read then starts in a frozen prefix chunk and goes through
`Tail::cursor` and the generated `IoBufs::iter`, which no buffer law describes.

Outcomes. Two `wp` facts: `try_append` writes and allocates buffer memory, `read_into`
borrows it.
- ok: `try_append` returns `Some` of the old end, the tip buffer keeps its invariant and the
  bytes of `hs` are unchanged. Then `read_into` returns `Ok(())` and `data`, with the world
  unchanged.
- panic, crash, div: none under the premises, for either call.
For every `lent` of the caller of `read_into`: no await is reached, so its cleanups are never
pushed.
-/
theorem writer_read_your_write_tail {B Phase : Type} [commonware_runtime.Blob B] {w : World}
    {hs : List Handle} (wr : writer.Writer B Phase) (h : Inv w hs wr.buffer)
    (data buf : Array U8) (hfit : un wr.buffer.len + data.size ≤ un wr.buffer.capacity)
    (hsize : wr.buffer.offset.toNat + un wr.buffer.len + data.size < 2 ^ 64)
    (hcap : un wr.buffer.capacity < 2 ^ 63)
    (htail : data.size ≤ PagedTip.Laws.spare wr.buffer ∨ PagedTip.Laws.spare wr.buffer = 0)
    (hbuf : buf.size = data.size) {lent : List (Array U8 → M Unit)} :
    wp (writer.Writer.try_append wr data)
      { ok := fun r w₁ => r.1 = some (wr.buffer.offset + wr.buffer.len.val)
          ∧ Inv w₁ hs r.2.buffer ∧ Unmoved hs w w₁
          ∧ ∀ w₂, (w₂ = w₁ ∨ Relation.TransGen
              (Rely (.bufs r.2.buffer.«prefix» :: .mut r.2.buffer.tail :: hs)) w₁ w₂) →
            wp (writer.Writer.read_into.closure_0 r.2 buf
                (wr.buffer.offset + wr.buffer.len.val) lent)
              { ok := fun r' w₃ => Stays [] w₂ w₃ ∧ Inv w₃ hs r.2.buffer ∧ Unmoved hs w₂ w₃
                  ∧ r' = (.Ok (), data) } w₂ } w := by
  have hsz0 : wr.buffer.offset.toNat + un wr.buffer.len < 2 ^ 64 := by omega
  have hoff := size_toNat wr.buffer hsz0
  unfold writer.Writer.try_append
  refine wp_seq' (PagedTip.Laws.try_append_spec h data hfit hsz0 hcap) ?_
  rintro ⟨r1, b'⟩ w₁ ⟨hr1, hi, hc, ho, -, -, hl, -, hsh, hu, -⟩
  dsimp only at hr1 hi hc ho hl hsh
  rw [wp_pure]
  refine ⟨hr1, hi, hu, ?_⟩
  intro w₂ hr
  obtain ⟨hi2, hc2, hp2⟩ := rely_star hi hr
  have hpre : (prefixBytes w₁ b').size ≤ un wr.buffer.len := by
    have hlen := h.len_eq
    have hcs := h.content_size
    unfold PagedTip.Laws.AppendShape at hsh
    split at hsh
    · rw [hsh.1]; omega
    · rw [hsh.1, Array.size_append, Array.size_extract, hcs]
      rcases htail with ht | ht
      · omega
      · rw [ht]; omega
  have hread := writer_read_into_buffered (lent := lent)
    ({ wr with buffer := b' } : writer.Writer B Phase)
    hi2 buf (wr.buffer.offset + wr.buffer.len.val) (by unfold Raw.isizeMax; omega)
    (by show b'.offset.toNat + un b'.len < 2 ^ 64; rw [ho, hl]; omega)
    (by show b'.offset.toNat ≤ _; rw [ho, hoff]; omega)
    (by show _ ≤ b'.offset.toNat + un b'.len; rw [ho, hl, hoff, hbuf]; omega)
    (by show (prefixBytes w₂ b').size ≤ _ - b'.offset.toNat; rw [hp2, ho, hoff]; omega)
  have hrange := bufferedRange_appended (w' := w₂) (b' := b') h (hc2.trans hc) ho
    (wr.buffer.offset + wr.buffer.len.val) hoff
  refine wp_mono_ok (Q := { ok := _ }) hread ?_
  rintro r' w₃ ⟨hst, hi3, -, hu3, hr'⟩
  refine ⟨hst, hi3, hu3, ?_⟩
  rw [hr', hbuf]
  exact congrArg _ hrange

end Commonware.Proofs.PagedView.Laws
