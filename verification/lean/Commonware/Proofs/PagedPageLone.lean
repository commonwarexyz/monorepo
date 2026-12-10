import Commonware.LawProof.SliceLawFoot
import Commonware.LawProof.DropBuf
import Commonware.LawProof.PromoteLive
import Commonware.LawProof.CountFrame
import Commonware.LawProof.FreezeLaw
import Commonware.Std.BufferLawsOps
import Commonware.Std.BufferLawsGuar
import Commonware.Proofs.Glue.PagedRead

/-!
# The slice of a buffer that was the only handle of its allocation, once that buffer is dropped

`validate_physical_page` (`paged/mod.rs`) returns `page.freeze().slice(..len)`: it freezes the
page, takes the logical bytes as a slice of the frozen buffer and drops the frozen buffer. The
frozen buffer is the only handle of its allocation (`Lone`, `Buf.freeze_lone`), so the slice is
too once the frozen buffer is gone:

```text
 owner word of b    b.slice(..n), n > 0                       drop b
 empty              a new cell with the empty word            nothing
 descriptor         promote: a record of count 2, named by    count 2 -> 1
                    the cell of b and by a new cell
 record, count 1    fetch_add: count 2, a new cell names it   count 2 -> 1
 any, n = 0         a new cell with the empty word            b released, the new cell kept
```

`IoBuf::slice` aborts the process when the share count would pass `isize::MAX`: a slice of the
result never does (`Buf.slice`'s crash needs a handle that is not `Lone`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- After the drop of `b`, whose cell holds a record word of count `u + 1`, a handle whose new
cell `k` holds the same word is the only handle of the record when `u` is 1. The drop takes one
from the count and frees nothing. -/
theorem drop_shared_lone {W : World} {b c : IoBuf} {word : Ptr} {r : Nat} {rv : RecordV}
    {lk : LockState} (hcb : cellAs (T := Ptr) W b.owner._0.id = some word)
    (hcc : cellAs (T := Ptr) W c.owner._0.id = some word)
    (hrec : recordAt D W word = some (r, rv))
    (hk : W.cells[rv.refs.id]? = some ⟨Cell.enc (2 : Usize), lk⟩) :
    wp (do let _ ← core.marker.Destruct.drop_glue b; pure c)
      { ok := fun c w' => Lone w' c, panic := True, crash := fun _ => True, div := True } W := by
  rw [wp_bind, wp_drop_glue_buf b hcb, wp_bind, drop_view_record hrec,
    wp_drop_unless_unique hrec hk]
  have h21 : ((2 : Usize) = 1) = False := by
    apply propext; constructor
    · intro h; exact absurd (congrArg (fun x : Usize => x.val.toNat) h) (by decide)
    · intro h; exact h.elim
  simp only [h21, ite_false, Post.bind_ok, Bool.false_eq_true, wp_pure]
  have hlt : rv.refs.id < W.cells.length := (List.getElem?_eq_some_iff.mp hk).1
  refine lone_of_record (word := word) (r := r) (rec := rv) ?_ ?_ ?_
  · rw [ptr_count hk]; exact hcc
  · rw [recordAt_shape (allocOf_count hk)]; exact hrec
  · unfold countAt cellAs World.setCell
    rw [List.getElem?_set_self hlt]
    simp only [Option.bind_some, Cell.dec_enc, Option.map_some, Option.some.injEq]
    decide


/-- The first of valid handles is valid on its own. -/
theorem bufs_first {w : World} {h : Handle} : ∀ {hs : List Handle}, Bufs w (h :: hs) → Bufs w [h]
  | [], hb => hb
  | _ :: _, hb => bufs_first (Buf.forget (Buf.perm hb (List.Perm.swap _ _ _)))

/--
`IoBuf::slice(..n)` of a handle that is the only one of its allocation, then the drop of that
handle: the slice is the only handle of its allocation.

Premises: `b` is valid with `hs` and `Lone`.
Outcomes: ok with a `Lone` slice. The post admits the other outcomes: a panic when `n` is past
the end (`slice_to`). There is no crash: the share count is at most 2.
-/
theorem slice_drop_lone {w : World} {b : IoBuf} {hs : List Handle} (hb : Bufs w (.buf b :: hs))
    (hl : Lone w b) (n : Usize) :
    wp (do
        let c ← IoBuf.slice b (core.ops.range.RangeTo.mk n)
        let _ ← core.marker.Destruct.drop_glue b
        pure c)
      { ok := fun c w' => Lone w' c, panic := True, crash := fun _ => True, div := True } w := by
  have hbufs := hb
  obtain ⟨⟨t, g, hbg⟩, -⟩ := hb
  have hblt := foot_lt (bufs_first hbufs)
  rw [wp_bind]
  unfold IoBuf.slice
  rw [wp_bind]
  refine wp_resolve_range b.len (core.ops.range.RangeTo.mk n)
    (core.ops.range.RangeTo.start_bound_eq _) (core.ops.range.RangeTo.end_bound_eq _) rfl
    (fun i j hi hj hij hjl => ?_) (fun _ => trivial)
  simp only [Post.bind_ok]
  by_cases hij' : i = j
  · -- An empty range: a new cell with the empty word, which the drop of b does not reach.
    subst hij'
    simp only [beq_self_eq_true, ↓reduceIte]
    rw [wp_bind]
    have hexp : wp (core.default.Default.default (Self := IoBuf))
        { ok := fun c w' => c = ⟨Ptr.dangling 1, 0, ⟨⟨w.cells.length⟩⟩⟩ ∧
            w' = w.addCell ⟨Cell.enc Ptr.null, .free⟩ } w := by
      rw [wp_default_buf]; exact ⟨rfl, rfl⟩
    refine wp_mono (Buf.wp_and (default_buf hbufs) hexp) ?_ (fun h => h.1.elim)
      (fun _ h => h.1.elim) (fun h => h.1.elim)
    rintro c w1 ⟨⟨hb1, -, hk1, -⟩, rfl, rfl⟩
    rw [Post.bind_ok, wp_pure, Post.bind_ok, wp_bind]
    have hb1' := Buf.perm hb1 (List.Perm.swap _ _ _)
    refine wp_mono (Buf.drop_buf_stays b _ hb1') (fun _ w2 hst => ?_) (fun _ => trivial)
      (fun _ _ => trivial) (fun _ => trivial)
    rw [Post.bind_ok, wp_pure]
    have hfb : foot (w.addCell ⟨Cell.enc Ptr.null, .free⟩) [.buf b] = foot w [.buf b] :=
      (spared_of_keeps (keeps_mono hk1 fun x hx => by
        obtain ⟨y, hy, e, he, hc⟩ := mem_foot.mp hx
        exact mem_foot.mpr
          ⟨y, List.mem_cons.mpr (.inl (List.mem_singleton.mp hy)), e, he, hc⟩)).foot
        (bufs_first hbufs)
    have hown : w.cells.length ∉ foot (w.addCell ⟨Cell.enc Ptr.null, .free⟩) [.buf b] := by
      rw [hfb]
      intro hm
      exact Nat.lt_irrefl _ (hblt _ hm)
    have he := hst.2.2.2.2.2.2.2.2.2.2 w.cells.length (by simp [World.addCell]) hown
    have hcell : cellAs (T := Ptr) w2 w.cells.length = some Ptr.null := by
      have h0 := cellAs_addCell w Ptr.null .free
      unfold cellAs at h0 ⊢
      rw [he]
      exact h0
    unfold Lone
    dsimp only
    rw [hcell]
    exact Or.inl rfl
  · have hne : (i == j) = false := by simp [hij']
    simp only [hne, Bool.false_eq_true, ↓reduceIte]
    have hlt : i.val.toNat < j.val.toNat := by
      have : i.val.toNat ≠ j.val.toNat := fun h => hij' (usize_ext h)
      omega
    show wp (slicePart b i j) _ w
    obtain ⟨a, bb, s', o, x, bl, hp, hfit, hx, hlv, -⟩ := buf_view_into hbg (by unfold blen; omega)
    obtain ⟨word, hcw, h0 |
      ⟨d, a2, bb2, s2, o2, x2, slot, rfl, hp2, hd', hd64, hx2, hl2, hoe, hv, hsl, hdec⟩ |
      ⟨rr, rv, u, lk, hrec, hk⟩⟩ := clone_word_cases hbg
    · -- The empty word: the new cell holds it too, and the drop of b reads no cell.
      subst h0
      unfold slicePart
      rw [wp_bind, wp_retain_null hcw]
      simp only [Post.bind_ok]
      rw [hp, wp_bind, wp_add_in hx hlv (by unfold blen at hfit; omega)]
      simp only [Post.bind_ok]
      rw [wp_bind]
      refine wp_usize_sub_of (Nat.le_of_lt hlt) (fun z _ => ?_)
      simp only [Post.bind_ok]
      rw [wp_bind, wp_owner_new]
      simp only [Post.bind_ok, wp_pure]
      have hcw1 : cellAs (T := Ptr) (w.addCell ⟨Cell.enc (Ptr.addr 0), .free⟩) b.owner._0.id =
          some (.addr 0) := by
        rw [(grows_addCell w (.addr 0) .free).ptr_lt (lt_of_cellAs hcw)]
        exact hcw
      rw [wp_bind, wp_drop_glue_buf b hcw1, wp_bind, drop_view_null]
      simp only [Post.bind_ok, wp_pure, Bool.false_eq_true, ite_false]
      unfold Lone
      dsimp only
      rw [cellAs_addCell]
      exact Or.inl rfl
    · -- A descriptor: the promotion makes a record of count 2, which the drop takes to 1.
      have hlt' : b.owner._0.id < w.cells.length := (List.getElem?_eq_some_iff.mp hsl).1
      unfold slicePart
      rw [wp_bind, wp_retain_desc hp2 hd' hd64 hx2 hl2 hoe hv hsl hdec]
      simp only [Post.bind_ok]
      have hxP : allocOf (promW w b.owner._0.id slot (.into a2 bb2 s2 0)
          ⟨(unpack64 d).size, (unpack64 d).align⟩) a2 = some x2 := by
        rw [promW_eq, (setWord_promU 2 _ _ hsl hdec).alloc]
        exact (ext_refsW w 2 _ _).alloc hx2
      rw [hp] at hp2
      cases hp2
      rw [hp, wp_bind, wp_add_in hxP hl2 (by unfold blen at hfit; omega)]
      simp only [Post.bind_ok]
      rw [wp_bind]
      refine wp_usize_sub_of (Nat.le_of_lt hlt) (fun z _ => ?_)
      simp only [Post.bind_ok]
      rw [wp_bind, wp_owner_new]
      simp only [Post.bind_ok, wp_pure]
      rw [promW_eq]
      have hPlen : (promU w 2 b.owner._0.id slot (.into a bb s' 0)
          ⟨(unpack64 d).size, (unpack64 d).align⟩).cells.length = w.cells.length + 2 := by
        simp [promU, World.setCell, refsW_length]
      have hg := grows_addCell (promU w 2 b.owner._0.id slot (.into a bb s' 0)
        ⟨(unpack64 d).size, (unpack64 d).align⟩) (refsP w 2) .free
      refine drop_shared_lone (word := refsP w 2) (r := w.cells.length + 1) (lk := .free)
        (rv := ⟨⟨w.cells.length⟩, .native (.into a bb s' 0)
          ⟨(unpack64 d).size, (unpack64 d).align⟩⟩) ?_ ?_ ?_ ?_
      · rw [hg.ptr_lt (by rw [hPlen]; omega)]
        unfold cellAs promU World.setCell
        rw [List.getElem?_set_self (by rw [refsW_length]; omega)]
        simp [Cell.dec_enc]
      · dsimp only
        exact cellAs_addCell _ _ _
      · rw [hg.recordAt, recordAt_shape (setWord_promU 2 _ _ hsl hdec).alloc]
        exact recordAt_refsW w 2 _ _
      · dsimp only
        rw [hg.cell_lt (c := w.cells.length) (by rw [hPlen]; omega)]
        unfold promU World.setCell
        rw [List.getElem?_set_ne (show b.owner._0.id ≠ w.cells.length by omega), refsW_count]
    · -- A record of count 1: one more reference, which the drop takes back.
      have hu1 : u.val.toNat = 1 := by
        unfold Lone at hl
        rw [hcw] at hl
        obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
        obtain ⟨r', rec, hrec', hc1⟩ := hl
        rw [hrec] at hrec'
        cases hrec'
        have hcu : cellAs (T := Usize) w rv.refs.id = some u := by
          simp [cellAs, hk, Cell.dec_enc]
        simp only [countAt, hcu, Option.map_some, Option.some.injEq] at hc1
        exact hc1
      have hu : u = 1 := usize_ext hu1
      subst hu
      have hrl : rv.refs.id < w.cells.length := (List.getElem?_eq_some_iff.mp hk).1
      unfold slicePart
      rw [wp_bind, wp_retain_record hcw hrec hk]
      simp only [show ¬ isizeMax < (1 : Usize).val.toNat by decide, ite_false, Post.bind_ok]
      have ha1 : ∀ a', allocOf (upAt w rv.refs.id 1 lk) a' = allocOf w a' := fun a' => by
        unfold upAt; exact allocOf_count hk a'
      rw [hp, wp_bind, wp_add_in (by rw [ha1]; exact hx) hlv
        (by unfold blen at hfit; omega)]
      simp only [Post.bind_ok]
      rw [wp_bind]
      refine wp_usize_sub_of (Nat.le_of_lt hlt) (fun z _ => ?_)
      simp only [Post.bind_ok]
      rw [wp_bind, wp_owner_new]
      simp only [Post.bind_ok, wp_pure]
      have hg := grows_addCell (upAt w rv.refs.id 1 lk) word .free
      refine drop_shared_lone (word := word) (r := rr) (rv := rv) (lk := lk) ?_ ?_ ?_ ?_
      · rw [hg.ptr_lt (by rw [upAt_length]; exact lt_of_cellAs hcw)]
        unfold upAt
        rw [ptr_count hk]
        exact hcw
      · dsimp only
        exact cellAs_addCell _ _ _
      · rw [hg.recordAt, recordAt_shape ha1]
        exact hrec
      · rw [hg.cell_lt (by rw [upAt_length]; exact hrl)]
        unfold upAt World.setCell
        rw [List.getElem?_set_self hrl, wrapAdd_one_one]


/-- `slice_drop_lone` with what the caller makes of the slice. -/
theorem slice_drop_lone_k {α : Type} {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) (hl : Lone w b) (n : Usize) (k : IoBuf → α) :
    wp (do
        let c ← IoBuf.slice b (core.ops.range.RangeTo.mk n)
        let _ ← core.marker.Destruct.drop_glue b
        pure (k c))
      { ok := fun r w' => ∃ c, r = k c ∧ Lone w' c, panic := True, crash := fun _ => True,
        div := True } w := by
  have he : (do
        let c ← IoBuf.slice b (core.ops.range.RangeTo.mk n)
        let _ ← core.marker.Destruct.drop_glue b
        pure (k c)) =
      ((do
        let c ← IoBuf.slice b (core.ops.range.RangeTo.mk n)
        let _ ← core.marker.Destruct.drop_glue b
        pure c) >>= fun c => pure (k c)) := by
    simp only [bind_assoc, pure_bind]
  rw [he, wp_bind]
  exact wp_mono (slice_drop_lone hb hl n)
    (fun c w' hc => by rw [Post.bind_ok, wp_pure]; exact ⟨c, rfl, hc⟩)
    (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)

/-- A run that does not panic runs none of its cleanups. -/
theorem wp_unwinding_iff {α : Type} {cs : List (M Unit)} {m : M α} {Q : Post α} {w : World}
    (h : m.result w ≠ .panic) : wp (M.unwinding cs m) Q w ↔ wp m Q w := by
  unfold wp
  rw [M.result_unwinding cs m w h]

/-- A run whose `wp` fact admits no panic does not panic. -/
theorem noPanic_of_wp {α : Type} {m : M α} {Q : Post α} {w : World} (h : wp m Q w)
    (hQ : ¬ Q.panic) : m.result w ≠ .panic := fun e => by
  unfold wp at h
  rw [e] at h
  exact hQ h

/-- `slice_drop_lone_k` under the cleanups of a generated caller: the slice of a range inside the
buffer does not panic and the drop of a valid buffer does not either, so no cleanup runs. -/
theorem slice_drop_lone_u {α : Type} {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) (hl : Lone w b) (n : Usize) (hn : n.val.toNat ≤ blen b)
    (cs1 cs2 : List (M Unit)) (k : IoBuf → α) :
    wp (do
        let c ← M.unwinding cs1 (IoBuf.slice b (core.ops.range.RangeTo.mk n))
        let _ ← M.unwinding cs2 (core.marker.Destruct.drop_glue b)
        pure (k c))
      { ok := fun r w' => ∃ c, r = k c ∧ Lone w' c, panic := True, crash := fun _ => True,
        div := True } w := by
  have h0 := slice_drop_lone_k hb hl n k
  have hs1 := Buf.slice_to n hb
  rw [wp_bind] at h0 ⊢
  refine (wp_unwinding_iff (noPanic_of_wp hs1 (fun h => h hn))).mpr ?_
  refine wp_mono (Buf.wp_and h0 hs1) ?_ (fun h => h.1) (fun _ h => h.1) (fun h => h.1)
  rintro c w1 ⟨h1, -, hb1, -⟩
  rw [Post.bind_ok] at h1 ⊢
  rw [wp_bind] at h1 ⊢
  have hb1' : Bufs w1 (.buf b :: .buf c :: hs) := Buf.perm hb1 (List.Perm.swap _ _ _)
  refine (wp_unwinding_iff ?_).mpr h1
  exact noPanic_of_wp (Buf.drop_buf hb1') id

end Commonware.LawProof

namespace Commonware.Proofs.Glue.Laws

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Paged
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf (IoBuf IoBufMut)
open Commonware.Buf (Handle Bufs view)
open Commonware.LawProof (Lone)

/-- `validate_physical_page` on a buffer in memory: the buffer it returns is the only handle of its
allocation. Premises: those of `wp_validate_physical_page`. The post admits every other
outcome: `wp_validate_physical_page` states them. -/
theorem validate_lone {w : World} {page : IoBufMut} {hs : List Handle}
    (hb : Bufs w (.mut page :: hs)) {v : Array U8} (hv : view w (.mut page) = some v)
    (hsz : v.size < 2 ^ 64) :
    wp (validate_physical_page page)
      { ok := fun r w' => ∀ buf c, r = .Ok (buf, c) → Lone w' buf
        panic := True, crash := fun _ => True, div := True } w := by
  unfold validate_physical_page
  rw [wp_bind]
  refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
  refine wp_mono (Buf.as_ref hb) ?_ False.elim (fun _ => False.elim) False.elim
  rintro a w1 ⟨hw1, ha⟩
  rw [hv] at ha
  cases ha
  rw [hw1, Post.bind_ok]
  simp only [Checksum.validate_page_eq _ hsz, M.unwinding_pure]
  cases hres : pageResult v with
  | none =>
    simp only [pure_bind]
    rw [wp_bind]
    refine wp_mono (Buf.drop_mut hb) (fun _ w' _ => ?_) (fun _ => trivial)
      (fun _ _ => trivial) (fun _ => trivial)
    rw [Post.bind_ok, wp_pure]
    intro buf c h
    cases h
  | some c =>
    simp only [pure_bind]
    rw [wp_bind]
    refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
    refine wp_mono (Buf.wp_and (Buf.freeze hb) (Buf.freeze_lone hb)) ?_ (fun h => h.1.elim)
      (fun _ h => h.1.elim) (fun h => h.1.elim)
    rintro y w2 ⟨⟨hb2, hv2, -⟩, hl2⟩
    rw [Post.bind_ok]
    simp only [usize_from_u16, pure_bind, M.unwinding_pure]
    refine wp_mono (LawProof.slice_drop_lone_u hb2 hl2 _ (by
        obtain ⟨a, ha, hsa⟩ := Buf.buf_view hb2
        rw [hv2, hv] at ha
        cases ha
        have hle := pageResult_len_le hres
        show (c.len.toUInt64).toNat ≤ _
        simp only [UInt16.toNat_toUInt64]
        omega) _ _
      (fun z => (.Ok (z, c) : RRes (IoBuf × ActiveChecksum)))) ?_
      (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
    rintro r w3 ⟨z, rfl, hz⟩ buf c' h
    cases h
    exact hz

/-- A page read, its buffer read in memory: the buffer it returns is the only handle of its
allocation. Premises: those of `get_page_spec`. The post admits every other outcome:
`get_page_spec` states them. -/
theorem get_page_lone {w : World} (hi : w.pending = []) (hf : w.Fresh) {b : Blob}
    {f : File} (hh : w.disk.handle? b.id = some f) (page_num page_size : U64)
    (options : commonware_runtime.ReadOptions) {hs : List Handle} (hb : Bufs w hs) :
    wp (do
      let fut ← get_page_with_checksum_from_blob b page_num page_size options
      Future.await fut)
      { ok := fun r w' => ∀ buf c, r = .Ok (buf, c) → Lone w' buf
        panic := True, crash := fun _ => True, div := True } w := by
  have hne : w.disk.handle? b.id ≠ none := by rw [hh]; exact fun h => nomatch h
  unfold get_page_with_checksum_from_blob
  simp only [pure_bind]
  unfold get_page_with_checksum_from_blob.closure_0
  rw [M.onDrops_pure_bind, wp_await, wp_onDrops, wp_bind]
  refine wp_mono (physical_page_spec page_num page_size w) ?_ (fun _ => trivial)
    (fun _ _ => trivial) (fun _ => trivial)
  intro r w' hpost
  obtain ⟨hw, hr⟩ := hpost
  rw [hw]
  by_cases hfit : PageFits page_num page_size
  · have hr : ∃ off len, r = .Ok (off, len) ∧
        off.toNat = page_num.toNat * (page_size.toNat + 12) ∧
        len.val.toNat = page_size.toNat + 12 := by
      have hfit' := hfit
      unfold PageFits at hfit'
      simpa only [hfit', and_self, ite_true] using hr
    obtain ⟨off, len, rfl, hoff, hlen⟩ := hr
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind, blob_read_at_world,
      wp_bind, wp_await]
    apply wp_readAtFut hi hf hne off len hb
    · intro _
      rw [Post.bind_crash]
      trivial
    · intro _ e _
      rw [Post.bind_ok]
      simp only [pure_bind, wp_pure, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from]
      intro buf c h
      cases h
    · intro _ bytes hrb y w2 hb2 hv2 _ _ _ _
      rw [Post.bind_ok]
      simp only [pure_bind]
      rw [wp_bind]
      have hn : ∀ v, Buf.view w2 (.muts y) = some v → v.size < 2 ^ 63 := fun _ hv => by
        rw [hv2] at hv; cases hv; exact completion_read_size_lt hrb
      refine wp_mono (Buf.coalesce hb2 hn) ?_ (fun h => h.elim) (fun _ h => h.elim)
        (fun h => h.elim)
      rintro m w3 ⟨hb3, hv3, -, -⟩
      have hsize : bytes.size = page_size.toNat + 12 := by
        rw [← hlen]; exact completion_read_size hh hrb
      rw [Post.bind_ok, wp_bind]
      simp only [core.mem.drop_glue_if, Bool.false_eq_true, ite_false, M.unwinding_cons_pure,
        M.unwinding_nil]
      refine wp_mono (validate_lone hb3 (hv3.trans hv2) (by rw [hsize]; exact hfit.1)) ?_
        (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
      intro res w4 h
      rw [Post.bind_ok, wp_pure]
      exact h
  · have hr : r = .Err .OffsetOverflow := by
      have hfit' := hfit
      unfold PageFits at hfit'
      simpa only [hfit', ite_false] using hr
    subst hr
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    rw [wp_pure]
    intro buf c h
    cases h

end Commonware.Proofs.Glue.Laws
