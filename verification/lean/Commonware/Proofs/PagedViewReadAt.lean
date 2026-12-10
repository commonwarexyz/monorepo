import Commonware.Proofs.PagedViewSetLenLaws
import Commonware.Proofs.BufHolds

/-!
# Paged view: `read_at` over the generated read path

`View::read_at(offset, len)` allocates a buffer of capacity `len`, lends its spare capacity to
`View::fill` as a write-only region, makes the `len` bytes readable once `fill` returned `Ok`,
and freezes the buffer into an `IoBufs`:

```text
 read_at(offset, len)   b = IoBufMut::with_capacity(len)
                        fill(&mut b.chunk_mut()[..len], offset).await
                        advance_mut(len)          b.into(): IoBufs
```

The middle is the step `readUpToFill` of `read_up_to` (`PagedViewSetLenLaws.lean`), on a buffer
with no readable byte, so both reads share `readUpToFill_tail`.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The world `spare_put` names is the world `put_slice` leaves, so it has the guarantees of
`put_slice`: every cell outside the footprint of the handle is as before (`put_stays`), and the
handle it names reaches cells of that footprint or new ones (`put_fresh`). Premises: as
`spare_put`. -/
theorem spare_put_guar {w : World} {b : IoBufMut} {hs : List Handle} (src : Array U8)
    {a base s o : Nat} {x : Alloc} {bl : List (Option U8)} {slot : CellSlot}
    (hb : Bufs w (.mut b :: hs)) (hp : b.ptr = .into a base s o)
    (hslot : w.cells[a]? = some slot) (hx : allocOf w a = some x) (hc : x.content = .bytes bl)
    (hsrc : src.size < 2 ^ 63) (h0 : src.size ≠ 0) (hfit : len b + src.size ≤ cap b) :
    Stays (foot w [.mut b]) w (withBytes w a slot x (storeAt bl (src.toList.map some) (o + len b)))
      ∧ FootFrom (foot w [.mut b]) w
          (withBytes w a slot x (storeAt bl (src.toList.map some) (o + len b)))
          [.mut (setLen b (len b + src.size))] := by
  have hsrc' : src.size ≤ isizeMax := by unfold isizeMax; omega
  have h1 := put_slice_world src hb hsrc'
  have h2 := put_stays src hb hsrc
  have h3 := put_fresh src hb hsrc
  unfold wp at h1 h2 h3
  cases hr : (bytes.buf.buf_mut.BufMut.put_slice b src).result w with
  | ok r w' =>
    rw [hr] at h1 h2 h3
    simp only [Post.holds] at h1 h2 h3
    obtain ⟨hptr, hcap, hown, hlen, -, hcase⟩ := h1
    rcases hcase with ⟨hk0, -⟩ |
      ⟨-, a', base', s', o', x', bl', slot', hp', hslot', hx', hc', -, hw'⟩
    · exact absurd hk0 h0
    · rw [hp] at hp'
      obtain ⟨rfl, rfl, rfl, rfl⟩ : a = a' ∧ base = base' ∧ s = s' ∧ o = o' := by
        cases hp'; exact ⟨rfl, rfl, rfl, rfl⟩
      rw [hslot] at hslot'
      cases hslot'
      rw [hx] at hx'
      cases hx'
      rw [hc] at hc'
      cases hc'
      have hcb := b.cap.val.toNat_lt
      have hr2 : r.2 = setLen b (len b + src.size) := by
        obtain ⟨_, ⟨p2, l2, c2, o2⟩⟩ := r
        obtain ⟨p1, l1, c1, o1⟩ := b
        simp only at hptr hcap hown hlen hcb ⊢
        subst hptr hown hcap
        unfold setLen
        congr
        apply usize_ext
        simp only [len, cap] at hlen hfit ⊢
        have hU : UInt64.size = 2 ^ 64 := rfl
        rw [hlen]
        exact (UInt64.toNat_ofNat_of_lt' (by omega)).symm
      change FootFrom (foot w [.mut b]) w w' [.mut r.2] at h3
      rw [hr2] at h3
      subst hw'
      exact ⟨h2, h3⟩
  | panic =>
    rw [hr] at h1
    simp only [Post.holds] at h1
    omega
  | _ => rw [hr] at h1; simp [Post.holds] at h1

/-- `set_len` to the length a handle has gives the handle back. -/
theorem setLen_self (b : IoBufMut) : setLen b (len b) = b := by
  unfold setLen len
  have h : (⟨b.len.val.toNat.toUInt64⟩ : Usize) = b.len := by
    cases b.len
    simp
  rw [h]

end Commonware.LawProof


namespace Commonware.Proofs.PagedView.Laws

open Commonware Commonware.Buf
open Commonware.Proofs.PagedTip (un uz un_lt un_uz ubeq un_zero panic_bind)
open Commonware.Proofs.PagedTip.Laws (wp_seq')
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf
open commonware_runtime.iobuf.bufs (IoBufs)

/-- `readUpToFill` for a range in the in-memory tail, on a buffer that holds no readable byte
and has room for the range: `Ok` with the buffer whose readable bytes are exactly the tail
bytes of the range, and `n`. Premises: the view invariant in `w`, `0 < n`, the range starts in
`[tail_offset, size)`, ends at or before `size` and starts in the last chunk of the tail, the
buffer is valid with `hs`. Outcomes: ok as above. Panic, UB, crash, divergence: none. -/
theorem readUpToFill_tail {B : Type} [commonware_runtime.Blob B] {w : World} {vs : List Handle}
    (v : view.View B) (hv : ViewInv w vs v) (offset : U64) (n : Nat) (hn : 0 < n)
    (hlo : v.tail_offset.toNat ≤ offset.toNat) (hend : offset.toNat + n ≤ v.size.toNat)
    (hchunk : lastChunkStart w v.tail ≤ offset.toNat - v.tail_offset.toNat)
    {hs : List Handle} {b0 : IoBufMut} (hb0 : Bufs w (.mut b0 :: hs))
    (hl0 : LawProof.len b0 = 0) (hcap : n ≤ cap b0) :
    wp (readUpToFill v offset n b0)
      { ok := fun r w' => r = .Ok (LawProof.setLen b0 n, uz n)
          ∧ Bufs w' (.mut (LawProof.setLen b0 n) :: hs)
          ∧ view w' (.mut (LawProof.setLen b0 n)) = some (tailRange w v offset n)
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
          ∧ Stays (foot w [.mut b0]) w w'
          ∧ FootFrom (foot w [.mut b0]) w w' [.mut (LawProof.setLen b0 n)] } w := by
  have hts := tailRange_size v hv offset n hlo hend
  have hs64 := v.size.toNat_lt
  obtain ⟨a, base, s, o, x, bl, slot, hp, hslot, hx, hl, hw, hcx, hbl, hos, hsz, hch⟩ :=
    LawProof.chunk_mut_spare hb0 (by rw [hl0]; omega)
  unfold readUpToFill
  rw [wp_bind, hch]
  simp only [Post.bind_ok, hl0, Nat.add_zero, Nat.sub_zero]
  have hidx : Raw.UninitSlice.index ⟨.into a base s o, cap b0⟩ 0 n =
      pure ⟨.into a base s o, n⟩ := by
    simp [Raw.UninitSlice.index, massert, Raw.add, hcap]
  rw [wp_bind, hidx]
  simp only [Post.bind_ok, wp_pure, view.View.fill, wp_bind, wp_withDrops, wp_await]
  refine fill_tail v hv ⟨.into a base s o, n⟩ offset (by simp; omega) (by simp; omega) hlo
    (by simpa using hend) hchunk ?_
  simp only []
  -- The copy of the tail bytes into the block, right after no readable byte.
  have hn0 : (tailRange w v offset n).size ≠ 0 := by rw [hts]; omega
  have hfit : o + (tailRange w v offset n).size ≤ bl.length := by
    rw [hts, hbl, ← hos]; omega
  have hcp := LawProof.wp_copyFromSlice_block (base := base) (s := s) hx hslot hl hw hcx
    (tailRange w v offset n) hn0 hfit
  rw [hts] at hcp
  rw [wp_bind, hcp]
  -- advance_mut(n): the handle of put_slice.
  have hcb : n < 2 ^ 63 := by unfold Raw.isizeMax at hsz; omega
  have hun : (uz n).val.toNat = n := un_uz n (by omega)
  have hadv := LawProof.advance_mut_eq b0 (uz n) (by rw [hl0]; omega)
    (by rw [hun, hl0]; omega)
  have hsp := LawProof.spare_put (tailRange w v offset n) hb0 hp hslot hx hcx
    (by rw [hts]; omega) hn0 (by rw [hl0, hts]; omega)
  rw [hl0, hts, LawProof.view_mut_empty hl0, Nat.add_zero, Nat.zero_add] at hsp
  obtain ⟨hb', hview, hk, hu⟩ := hsp
  have hg := LawProof.spare_put_guar (tailRange w v offset n) hb0 hp hslot hx hcx
    (by rw [hts]; omega) hn0 (by rw [hl0, hts]; omega)
  rw [hl0, hts, Nat.add_zero, Nat.zero_add] at hg
  obtain ⟨hst, hff⟩ := hg
  simp only [Post.bind_ok, wp_pure, hadv, hl0, Nat.zero_add, hun,
    Functor.map, bind_pure_comp, pure_bind, Option.map_some, Array.empty_append] at hview ⊢
  show wp (pure (core.result.Result.Ok (LawProof.setLen b0 n, uz n))) _ _
  rw [wp_pure]
  exact ⟨rfl, hb', hview, hk, hu, hst, hff⟩

/-- `Layout::array::<u8>(n)` of at most `isize::MAX` bytes: a layout of `n` bytes at alignment 1. -/
theorem arrayU8_ok {n : Nat} (h : n ≤ Commonware.Raw.isizeMax) :
    Commonware.Raw.Layout.arrayU8 n = .Ok ⟨n, 1⟩ := by
  simp [Commonware.Raw.Layout.arrayU8, Commonware.Raw.Layout.fromSizeAlign,
    Commonware.Raw.Layout.valid, h]

/-- `Layout::array::<u8>(n)` past `isize::MAX` bytes: an error. -/
theorem arrayU8_err {n : Nat} (h : Commonware.Raw.isizeMax < n) :
    Commonware.Raw.Layout.arrayU8 n = .Err {} := by
  simp [Commonware.Raw.Layout.arrayU8, Commonware.Raw.Layout.fromSizeAlign,
    Commonware.Raw.Layout.valid, Nat.not_le.mpr h]

/-- `View::read_at` of a range inside the view whose length one buffer can hold, exactly:
`View::checked_end` passes, so does `Layout::array::<u8>(len)`, then a buffer of capacity `len`,
`readUpToFill` of `len` bytes on it, then on `Ok` the buffer as an `IoBufs`.
Premises: `hin`, the range is empty (at any offset) or ends within the size of the view;
`hlen`, `len` is at most `isize::MAX`, the largest read of a blob (past it
`Error::OffsetOverflow`, `read_at_overflow`). -/
theorem read_at_eq {B : Type} [commonware_runtime.Blob B] (v : view.View B) (offset : U64)
    (len : Usize) (hin : un len = 0 ∨ offset.toNat + un len ≤ v.size.toNat)
    (hlen : un len ≤ Commonware.Raw.isizeMax) :
    view.View.read_at.closure_0 v offset len = M.onDrops [] (do
      let b ← IoBufMut.with_capacity len
      let r ← readUpToFill v offset (un len) b
      match r with
      | .Ok x => do
        let bs ← core.convert.From.from (Self := IoBufs) x.1
        pure (.Ok bs)
      | .Err e => pure (.Err e)) := by
  have hlt : offset.toNat + un len < 2 ^ 64 := by
    have := v.size.toNat_lt; have := offset.toNat_lt; omega
  have hnp : ¬(un len ≠ 0 ∧ v.size.toNat < offset.toNat + un len) := by omega
  have hl : Commonware.Raw.Layout.arrayU8 len.val.toNat = .Ok ⟨un len, 1⟩ := arrayU8_ok hlen
  unfold view.View.read_at.closure_0 readUpToFill
  simp only [M.onDrops_pure_bind, pure_bind, bind_assoc, PagedTip.uz_un, checked_end_eq, hlt,
    ite_true, hnp, ite_false, core.ops.try_trait.Try.branch, hl,
    core.result.Result.map_err_eq]
  congr 1; congr 1; funext b; congr 1; funext y; congr 1; funext r; congr 1; funext f; congr 1
  funext res
  cases res <;>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from, core.convert.Into.into, core.mem.drop_glue_if, PagedTip.uz_un]

/-- The refused case of `read_at_eq`: `View::read_at` of a range inside the view whose length is
past `isize::MAX` returns `Error::OffsetOverflow` before it makes a buffer or reads a byte. -/
theorem read_at_overflow {B : Type} [commonware_runtime.Blob B] (v : view.View B) (offset : U64)
    (len : Usize) (hin : offset.toNat + un len ≤ v.size.toNat)
    (hlen : Commonware.Raw.isizeMax < un len) :
    view.View.read_at.closure_0 v offset len =
      M.onDrops [] (pure (.Err commonware_runtime.Error.OffsetOverflow)) := by
  have hlt : offset.toNat + un len < 2 ^ 64 := by have := v.size.toNat_lt; omega
  have hnp : ¬(un len ≠ 0 ∧ v.size.toNat < offset.toNat + un len) := by omega
  have hl : Commonware.Raw.Layout.arrayU8 len.val.toNat = .Err {} := arrayU8_err hlen
  unfold view.View.read_at.closure_0
  simp [M.onDrops_pure_bind, PagedTip.uz_un, checked_end_eq, hlt, hnp, hl,
    core.result.Result.map_err_eq, core.ops.try_trait.Try.branch,
    core.ops.try_trait.FromResidual.from_residual, core.convert.From.from,
    view.View.read_at.closure_0.closure_0]
  all_goals first | rfl | simp [M.onDrops] | simp [M.onDrops, Functor.map]

/-- The refused case of `read_at_eq` past the view: `View::read_at` of a range that is not empty and
ends past the view returns `BlobInsufficientLength` when its end fits `u64`, `OffsetOverflow`
when it does not, before it makes a buffer or reads a byte (`View::checked_end`). -/
theorem read_at_past {B : Type} [commonware_runtime.Blob B] (v : view.View B) (offset : U64)
    (len : Usize) (h0 : un len ≠ 0) (hpast : v.size.toNat < offset.toNat + un len) :
    view.View.read_at.closure_0 v offset len =
      M.onDrops [] (pure (.Err (if offset.toNat + un len < 2 ^ 64 then
        commonware_runtime.Error.BlobInsufficientLength
      else commonware_runtime.Error.OffsetOverflow))) := by
  unfold view.View.read_at.closure_0
  by_cases hend : offset.toNat + un len < 2 ^ 64
  · simp [checked_end_eq, hend, h0, hpast, core.result.Result.map_err_eq,
      core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from]
    all_goals first | rfl | simp [M.onDrops] | simp [M.onDrops, Functor.map]
  · simp [checked_end_eq, hend, core.result.Result.map_err_eq, core.ops.try_trait.Try.branch,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
    all_goals first | rfl | simp [M.onDrops] | simp [M.onDrops, Functor.map]

/-- The premises of `read_at_eq` hold: a read of no byte at every offset of every view, and at
offset 0 a read of one byte from a view of at least one byte. -/
theorem read_at_eq_premises {B : Type} (v : view.View B) :
    (∀ offset : U64, (un (0 : Usize) = 0 ∨ offset.toNat + un (0 : Usize) ≤ v.size.toNat) ∧
      un (0 : Usize) ≤ Commonware.Raw.isizeMax) ∧
      (0 < v.size.toNat →
        (un (1 : Usize) = 0 ∨ (0 : U64).toNat + un (1 : Usize) ≤ v.size.toNat) ∧
          un (1 : Usize) ≤ Commonware.Raw.isizeMax) := by
  refine ⟨fun _ => ⟨Or.inl rfl, by simp [un, Commonware.Raw.isizeMax]⟩, fun h => ⟨?_, ?_⟩⟩
  · exact Or.inr (by simp [un]; omega)
  · simp [un, Commonware.Raw.isizeMax]

/-- A step that keeps the cells of the tail's handles and of `hs` keeps the invariant of the
tail, its bytes and where its last chunk starts. -/
theorem TailInv.keeps {w w' : World} {hs : List Handle} {t : view.Tail} (h : TailInv w hs t)
    (hk : Keeps (foot w (handles t ++ hs)) w w') :
    TailInv w' hs t ∧ tailBytes w' t = tailBytes w t
      ∧ lastChunkStart w' t = lastChunkStart w t := by
  cases t with
  | Buffered b =>
    have h' : PagedTip.Laws.Inv w hs b := h
    obtain ⟨hb', hu⟩ := Buf.frame h'.bufs hk
    have hp := hu (.bufs b.«prefix») (by simp)
    obtain ⟨hi, hc⟩ := h'.of_views hb' hp (hu _ (by simp))
    refine ⟨hi, hc, ?_⟩
    show (PagedTip.Laws.prefixBytes w' b).size = (PagedTip.Laws.prefixBytes w b).size
    simp only [PagedTip.Laws.prefixBytes, hp]
  | Sealed s => exact ⟨h, rfl, rfl⟩

/-- A step that keeps the cells of the view's handles and of `hs` keeps the invariant of the
view, the bytes of its tail and where its last chunk starts. -/
theorem ViewInv.keeps {B : Type} {w w' : World} {hs : List Handle} {v : view.View B}
    (h : ViewInv w hs v) (hk : Keeps (foot w (handles v.tail ++ hs)) w w') :
    ViewInv w' hs v ∧ tailBytes w' v.tail = tailBytes w v.tail
      ∧ lastChunkStart w' v.tail = lastChunkStart w v.tail := by
  obtain ⟨ht, hb, hl⟩ := h.tail.keeps hk
  exact ⟨⟨ht, by rw [hb]; exact h.span⟩, hb, hl⟩

/-- A step that keeps every cell of `w`, then a step that changes only cells `w` did not have,
keep every cell of `w`. -/
theorem stays_fresh_trans {w w1 w2 : World} {fp : List Nat} (h1 : Stays [] w w1)
    (h2 : Stays fp w1 w2) (hfp : ∀ c ∈ fp, w.cells.length ≤ c) : Stays [] w w2 := by
  obtain ⟨d1, p1, dn1, n1, t1, tr1, wk1, vw1, pos1, len1, c1⟩ := h1
  obtain ⟨d2, p2, dn2, n2, t2, tr2, wk2, vw2, pos2, len2, c2⟩ := h2
  refine ⟨d2.trans d1, p2.trans p1, dn2.trans dn1, n2.trans n1, t2.trans t1, tr2.trans tr1,
    wk2.trans wk1, vw2.trans vw1, Nat.le_trans pos1 pos2, Nat.le_trans len1 len2,
    fun c hc hn => ?_⟩
  have hc1 : c < w1.cells.length := Nat.lt_of_lt_of_le hc len1
  have hnf : c ∉ fp := fun hm => absurd (hfp c hm) (by omega)
  rw [c2 c hc1 hnf, c1 c hc hn]

/--
`View::read_at` for a range in the in-memory tail: `Ok` with a buffer list whose bytes are
exactly the tail bytes of the range, valid with the view's handles and the others of its
invariant, whose bytes stay as they were. The list holds those bytes through its public
functions (`Interface.Buf.Holds`). The call changes no cell that existed: it writes only
into the memory it allocates (`Stays []`).

Premises: the view invariant in `w` with the handles `hs`, those handles and the tail's are
valid, `0 < len < 2 ^ 63` (`IoBufMut::with_capacity` panics past `isize::MAX`), the range starts
in `[tail_offset, size)`, ends at or before `size` and starts in the last chunk of the tail.
Outcomes: ok as above. Panic, UB, crash, divergence: none.
-/
theorem read_at_tail {B : Type} [commonware_runtime.Blob B] {w : World} {hs : List Handle}
    (v : view.View B) (hv : ViewInv w hs v) (hb : Bufs w (handles v.tail ++ hs))
    (offset : U64) (len : Usize) (hlen : 0 < un len) (h63 : un len < 2 ^ 63)
    (hlo : v.tail_offset.toNat ≤ offset.toNat) (hend : offset.toNat + un len ≤ v.size.toNat)
    (hchunk : lastChunkStart w v.tail ≤ offset.toNat - v.tail_offset.toNat) :
    wp (view.View.read_at.closure_0 v offset len)
      { ok := fun r w' => ∃ bs, r = .Ok bs ∧ Bufs w' (.bufs bs :: (handles v.tail ++ hs))
          ∧ view w' (.bufs bs) = some (tailRange w v offset (un len))
          ∧ Interface.Buf.Holds bs (tailRange w v offset (un len)) w'
          ∧ Keeps (foot w (handles v.tail ++ hs)) w w'
          ∧ Unmoved (handles v.tail ++ hs) w w' ∧ Stays [] w w' } w := by
  rw [read_at_eq v offset len (Or.inr hend) (by unfold Commonware.Raw.isizeMax; omega), wp_onDrops,
    wp_bind]
  refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.with_capacity len hb) (Buf.with_capacity_stays len w))
    (Buf.with_capacity_fresh len w)) ?_ (fun h => absurd h63 h.1.1) (fun _ h => h.1.1)
    (fun h => h.1.1)
  rintro b w1 ⟨⟨⟨hb1, hl1, hc1, -, hk1, hu1⟩, hs1⟩, hf1⟩
  have hs1' : Stays [] w w1 := Buf.stays_foot_nil.mp hs1
  have hfr1 : ∀ c ∈ foot w1 [.mut b], w.cells.length ≤ c := fun c hc =>
    (hf1 c hc).resolve_left (by rw [Buf.foot_nil]; exact List.not_mem_nil)
  obtain ⟨hv1, htb, hlc⟩ := hv.keeps hk1
  have hr1 : tailRange w1 v offset (un len) = tailRange w v offset (un len) := by
    simp only [tailRange, htb]
  simp only [Post.bind_ok]
  rw [wp_bind]
  refine wp_mono (readUpToFill_tail v hv1 offset (un len) hlen hlo hend (by rw [hlc]; exact hchunk)
    hb1 hl1 (by rw [hc1]; exact Nat.le_refl _)) ?_ id (fun _ h => h) id
  rintro r w2 ⟨rfl, hb2, hv2, hk2, hu2, hs2, hf2⟩
  have hs12 : Stays [] w w2 := stays_fresh_trans hs1' hs2 hfr1
  have hfr2 : ∀ c ∈ foot w2 [.mut (LawProof.setLen b (un len))], w.cells.length ≤ c :=
    fun c hc => (hf2 c hc).elim (hfr1 c) fun h => Nat.le_trans hs1'.2.2.2.2.2.2.2.2.2.1 h
  simp only [Post.bind_ok]
  rw [wp_bind]
  refine wp_mono (Buf.wp_and (Interface.Buf.into_holds hb2) (Buf.into_bufs_stays _ w2 hb2)) ?_
    (fun h => h.1) (fun _ h => h.1) (fun h => h.1)
  rintro bs w3 ⟨⟨hb3, hv3, hk3, hu3, hh3⟩, hs3⟩
  simp only [Post.bind_ok]
  rw [wp_pure]
  refine ⟨bs, rfl, hb3, by rw [hv3, hv2, hr1], (by rw [← hr1]; exact hh3 _ hv2), ?_, ?_,
    stays_fresh_trans hs12 hs3 hfr2⟩
  · exact Buf.keeps_trans_foot hk1 (Buf.keeps_trans_foot hk2 hk3)
  · exact PagedTip.Laws.unmoved_trans hu1 (PagedTip.Laws.unmoved_trans hu2 hu3)

/-- `readUpToFill` of no byte, at any offset, on a buffer with no readable byte and no capacity:
`Ok` with the buffer and 0, the world as before. The region it lends to `fill` is empty, so
`fill` returns before it reads.
Premises: the buffer is valid with `hs`, holds no readable byte and has no capacity.
Outcomes: ok as above. Panic, UB, crash, divergence: none. -/
theorem readUpToFill_none {B : Type} [commonware_runtime.Blob B] {w : World}
    (v : view.View B) (offset : U64) {hs : List Handle} {b0 : IoBufMut}
    (hb0 : Bufs w (.mut b0 :: hs)) (hl0 : LawProof.len b0 = 0) (hc0 : cap b0 = 0) :
    wp (readUpToFill v offset 0 b0) { ok := fun r w' => r = .Ok (b0, uz 0) ∧ w' = w } w := by
  have hun : (uz 0).val.toNat = 0 := un_uz 0 (by omega)
  have hadv := LawProof.advance_mut_eq b0 (uz 0) (by rw [hl0]; omega) (by rw [hun]; omega)
  rw [hun, Nat.add_zero, LawProof.setLen_self] at hadv
  have hidx : ∀ p : Raw.Ptr, Raw.UninitSlice.index ⟨p, 0⟩ 0 0 = pure ⟨p, 0⟩ := by
    intro p
    simp [Raw.UninitSlice.index, massert, Raw.add]
  unfold readUpToFill
  rw [wp_bind, LawProof.chunk_mut_empty hb0 hc0]
  simp only [Post.bind_ok]
  rw [wp_bind, hidx]
  simp only [Post.bind_ok, wp_pure, view.View.fill, wp_bind, wp_withDrops, wp_await]
  refine fill_empty v ⟨_, 0⟩ offset rfl ?_
  simp only [Post.bind_ok, hadv, pure_bind, wp_pure]
  simp

/-- `truncate` keeps the cells a buffer handle reaches. -/
theorem foot_truncTo (w : World) (b : IoBufMut) (n : Nat) :
    foot w [.mut (truncTo b n)] = foot w [.mut b] := rfl

/--
`View::read_up_to` into a buffer with room for the bytes available, of no byte at any offset,
at or past the end, or of a range that starts in the last chunk of the tail: "Reads up to `len`
bytes starting at `offset`, but only as many as are available."

Premises: the view invariant in `w`, `hinto` (the buffer argument converts to `b` without an
effect), the buffer is valid with `hs`, and its capacity covers the bytes available.
Outcomes.
- `len = 0`, or a byte available: Ok with a valid buffer whose readable bytes are exactly the
  tail bytes of the available range (none for `len = 0`), and their count.
- `len > 0` and no byte available (the offset is at or past the size): Err
  `BlobInsufficientLength`, the buffer dropped.
In each only cells of the buffer changed (`Stays`), and the other handles keep their cells and
bytes. Panic, UB, crash, divergence: none.
-/
theorem read_up_to_fits {B Impl2 : Type} [core.marker.Destruct Impl2]
    [core.convert.Into Impl2 IoBufMut] [commonware_runtime.Blob B] {w : World} {vs : List Handle}
    (v : view.View B) (hv : ViewInv w vs v) (offset : U64) (len : Usize) (bufs : Impl2)
    (b : IoBufMut) (hinto : core.convert.Into.into (T := IoBufMut) bufs = pure b)
    {hs : List Handle} (hb : Bufs w (.mut b :: hs)) (hcap : available v offset len ≤ cap b)
    (hr : un len = 0 ∨ v.size.toNat ≤ offset.toNat ∨ v.tail_offset.toNat ≤ offset.toNat ∧
      lastChunkStart w v.tail ≤ offset.toNat - v.tail_offset.toNat) :
    wp (view.View.read_up_to.closure_0 v offset len bufs)
      { ok := fun r w' => Stays (foot w [.mut b]) w w' ∧ Keeps (foot w hs) w w' ∧
          Unmoved hs w w' ∧
          ((un len = 0 ∨ 0 < available v offset len) →
            ∃ b', r = .Ok (b', uz (available v offset len)) ∧ Bufs w' (.mut b' :: hs) ∧
              view w' (.mut b') = some (tailRange w v offset (available v offset len))) ∧
          (0 < un len → available v offset len = 0 →
            r = .Err commonware_runtime.Error.BlobInsufficientLength) } w := by
  by_cases h0 : un len = 0
  · have ha : available v offset len = 0 := by unfold available; omega
    rw [read_up_to_zero v offset len bufs b hinto h0, wp_onDrops, wp_pure]
    obtain ⟨hb0, -, -⟩ := truncTo_ok 0 hb
    have hl0 : LawProof.len (truncTo b 0) = 0 := by rw [LawProof.len_truncTo]; simp
    refine ⟨stays_refl _ w, keeps_refl _ w, fun _ _ => rfl, fun _ => ⟨truncTo b 0, ?_, hb0, ?_⟩,
      fun h => absurd h0 (by omega)⟩
    · rw [ha]; rfl
    · rw [ha, tailRange_zero]; exact LawProof.view_mut_empty hl0
  by_cases hz : available v offset len = 0
  · have heof : v.size.toNat ≤ offset.toNat := by unfold available at hz; omega
    rw [read_up_to_eof v offset len bufs b hinto (by omega) heof, wp_onDrops, wp_bind]
    refine wp_mono (Buf.wp_and (Buf.drop_mut hb) (Buf.drop_mut_stays b w hb)) ?_
      (fun h => h.1) (fun _ h => h.1) (fun h => h.1)
    rintro _ w' ⟨⟨-, hk, hu⟩, hst⟩
    simp only [Post.bind_ok, wp_pure]
    exact ⟨hst, hk, hu, fun h => absurd (h.resolve_left h0) (by omega),
      fun _ _ => by first | rfl | trivial⟩
  have hin : offset.toNat < v.size.toNat := by unfold available at hz; omega
  obtain ⟨hlo, hchunk⟩ := (hr.resolve_left h0).resolve_left (by omega)
  have hend : offset.toNat + available v offset len ≤ v.size.toNat := by
    unfold available; omega
  rw [read_up_to_eq v offset len bufs b hinto, wp_onDrops]
  simp only [h0, hz, ite_false]
  obtain ⟨hb0, -, -⟩ := truncTo_ok 0 hb
  have hl0 : LawProof.len (truncTo b 0) = 0 := by rw [LawProof.len_truncTo]; simp
  refine wp_mono (readUpToFill_tail v hv offset _ (by omega) hlo hend hchunk hb0 hl0 hcap) ?_ id
    (fun _ h => h) id
  rintro r w' ⟨rfl, hb', hview, hk, hu, hst, -⟩
  rw [foot_truncTo] at hst
  exact ⟨hst, hk, hu, fun _ => ⟨_, rfl, hb', hview⟩,
    fun _ h => by first | exact h.elim | exact absurd h hz⟩

/--
`View::read_at` of no byte, at any offset: `Ok` with a buffer list that holds no byte, valid
with `hs`, whose handles keep their bytes ("A zero-length read succeeds at any offset").
`View::checked_end` passes, the buffer has no capacity, and `fill` returns before it reads.
The call changes no cell that existed (`Stays []`).

Premises: the handles `hs` are valid together, `len = 0`.
Outcomes: ok as above. Panic, UB, crash, divergence: none.
-/
theorem read_at_none {B : Type} [commonware_runtime.Blob B] {w : World} {hs : List Handle}
    (v : view.View B) (hb : Bufs w hs) (offset : U64) (len : Usize) (h0 : un len = 0) :
    wp (view.View.read_at.closure_0 v offset len)
      { ok := fun r w' => ∃ bs, r = .Ok bs ∧ Bufs w' (.bufs bs :: hs)
          ∧ Interface.Buf.Holds bs #[] w'
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' ∧ Stays [] w w' } w := by
  have h0' : len.val.toNat = 0 := h0
  rw [read_at_eq v offset len (Or.inl h0) (by rw [h0]; unfold Commonware.Raw.isizeMax; omega),
    wp_onDrops, wp_bind, h0]
  refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.with_capacity len hb)
    (Buf.with_capacity_stays len w)) (Buf.with_capacity_fresh len w)) ?_
    (fun h => h.1.1 (by omega)) (fun _ h => h.1.1) (fun h => h.1.1)
  rintro b w1 ⟨⟨⟨hb1, hl1, hc1, -, hk1, hu1⟩, hs1⟩, hf1⟩
  have hs1' : Stays [] w w1 := Buf.stays_foot_nil.mp hs1
  have hfr1 : ∀ c ∈ foot w1 [.mut b], w.cells.length ≤ c := fun c hc =>
    (hf1 c hc).resolve_left (by rw [Buf.foot_nil]; exact List.not_mem_nil)
  simp only [Post.bind_ok]
  rw [wp_bind]
  refine wp_mono (readUpToFill_none v offset hb1 hl1 (by rw [hc1]; exact h0')) ?_ id
    (fun _ h => h) id
  rintro r w2 ⟨rfl, rfl⟩
  simp only [Post.bind_ok]
  rw [wp_bind]
  refine wp_mono (Buf.wp_and (Interface.Buf.into_holds hb1) (Buf.into_bufs_stays _ w2 hb1)) ?_
    (fun h => h.1) (fun _ h => h.1) (fun h => h.1)
  rintro bs w3 ⟨⟨hb3, hv3, hk3, hu3, hh3⟩, hs3⟩
  simp only [Post.bind_ok]
  rw [wp_pure]
  exact ⟨bs, rfl, hb3, hh3 _ (LawProof.view_mut_empty hl1), Buf.keeps_trans_foot hk1 hk3,
    PagedTip.Laws.unmoved_trans hu1 hu3, stays_fresh_trans hs1' hs3 hfr1⟩

/--
`Writer::read_at` for a range inside the tip buffer: `Ok` with a buffer list whose bytes are
exactly the buffered bytes of the range, valid with the tip's handles and `hs`, and holding
those bytes through its public functions (`Interface.Buf.Holds`). The call changes
no cell that existed (`Stays []`), so the tip keeps its invariant and its bytes.

Premises: as `writer_read_into_buffered`, for `len` bytes with `0 < len < 2 ^ 63`.
Outcomes: ok as above. Panic, UB, crash, divergence: none.
-/
theorem writer_read_at_buffered {B Phase : Type} [commonware_runtime.Blob B] {w : World}
    {hs : List Handle} (wr : writer.Writer B Phase) (h : PagedTip.Laws.Inv w hs wr.buffer)
    (offset : U64) (len : Usize) (hlen : 0 < un len) (h63 : un len < 2 ^ 63)
    (hsz : wr.buffer.offset.toNat + un wr.buffer.len < 2 ^ 64)
    (hlo : wr.buffer.offset.toNat ≤ offset.toNat)
    (hend : offset.toNat + un len ≤ wr.buffer.offset.toNat + un wr.buffer.len)
    (hchunk : (PagedTip.Laws.prefixBytes w wr.buffer).size ≤
      offset.toNat - wr.buffer.offset.toNat) :
    wp (writer.Writer.read_at.closure_0 wr offset len)
      { ok := fun r w' => ∃ bs, r = .Ok bs
          ∧ Bufs w' (.bufs bs :: ([.bufs wr.buffer.«prefix», .mut wr.buffer.tail] ++ hs))
          ∧ view w' (.bufs bs) = some (bufferedRange w wr.buffer offset (un len))
          ∧ Interface.Buf.Holds bs (bufferedRange w wr.buffer offset (un len)) w'
          ∧ Stays [] w w' } w := by
  have hv := writer_view_inv wr h hsz
  unfold writer.Writer.read_at.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, writer_view_eq, hsz, ite_true, pure_bind,
    view.View.read_at, Future.await]
  refine wp_seq' (read_at_tail _ hv h.bufs offset len hlen h63 hlo
    (by rw [PagedTip.size_toNat _ hsz]; exact hend) hchunk) ?_
  rintro r w' ⟨bs, rfl, hb', hv', hh', -, -, hst⟩
  rw [wp_pure]
  exact ⟨bs, rfl, hb', hv', hh', hst⟩

/--
`Writer::read_at` of no byte, at any offset: `Ok` with a buffer list, valid on its own, that
holds no byte. The call changes no cell that existed (`Stays []`).

Premises: the tip buffer's invariant with `hs`, its end fits `u64`, `len = 0`.
Outcomes: ok as above. Panic, UB, crash, divergence: none.
-/
theorem writer_read_at_none {B Phase : Type} [commonware_runtime.Blob B] {w : World}
    {hs : List Handle} (wr : writer.Writer B Phase) (h : PagedTip.Laws.Inv w hs wr.buffer)
    (hsz : wr.buffer.offset.toNat + un wr.buffer.len < 2 ^ 64) (offset : U64) (len : Usize)
    (h0 : un len = 0) :
    wp (writer.Writer.read_at.closure_0 wr offset len)
      { ok := fun r w' => ∃ bs, r = .Ok bs ∧ Bufs w' [.bufs bs]
          ∧ Interface.Buf.Holds bs #[] w' ∧ Stays [] w w' } w := by
  unfold writer.Writer.read_at.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, writer_view_eq, hsz, ite_true, pure_bind,
    view.View.read_at, Future.await]
  refine wp_seq' (read_at_none _ h.bufs offset len h0) ?_
  rintro r w' ⟨bs, rfl, hb', hh', -, -, hst⟩
  rw [wp_pure]
  exact ⟨bs, rfl, PagedTip.Laws.forget_all
    (Buf.perm hb' (List.perm_append_comm (l₁ := [Buf.Handle.bufs bs]))), hh', hst⟩

/--
`Writer::read_up_to` into a buffer with room for the bytes available, of no byte at any offset,
at or past the end `e` of the tip buffer, or of a range that starts in the tip at or past its
prefix: `read_up_to_fits` on the writer's view, whose tail is the tip buffer.

Premises: the tip buffer's invariant with `hs`, `e` fits `u64`, `hinto`, the buffer is valid
with `hs'` and its capacity covers the bytes available, `min (e - offset) len`.
Outcomes: as `read_up_to_fits`, with the buffered bytes of the range. Panic, UB, crash,
divergence: none.
-/
theorem writer_read_up_to_buffered {B Phase Impl2 : Type} [core.marker.Destruct Impl2]
    [core.convert.Into Impl2 IoBufMut] [commonware_runtime.Blob B] {w : World}
    {hs : List Handle} (wr : writer.Writer B Phase) (h : PagedTip.Laws.Inv w hs wr.buffer)
    (hsz : wr.buffer.offset.toNat + un wr.buffer.len < 2 ^ 64) (offset : U64) (len : Usize)
    (bufs : Impl2) (b : IoBufMut) (hinto : core.convert.Into.into (T := IoBufMut) bufs = pure b)
    {hs' : List Handle} (hb : Bufs w (.mut b :: hs'))
    (hcap : min (wr.buffer.offset.toNat + un wr.buffer.len - offset.toNat) (un len) ≤ cap b)
    (hr : un len = 0 ∨ wr.buffer.offset.toNat + un wr.buffer.len ≤ offset.toNat ∨
      wr.buffer.offset.toNat ≤ offset.toNat ∧
        (PagedTip.Laws.prefixBytes w wr.buffer).size ≤ offset.toNat - wr.buffer.offset.toNat) :
    wp (writer.Writer.read_up_to.closure_0 wr offset len bufs)
      { ok := fun r w' => Stays (foot w [.mut b]) w w' ∧
          ((un len = 0 ∨ offset.toNat < wr.buffer.offset.toNat + un wr.buffer.len) →
            ∃ b', r = .Ok (b', uz (min (wr.buffer.offset.toNat + un wr.buffer.len -
              offset.toNat) (un len))) ∧ Bufs w' (.mut b' :: hs') ∧
              view w' (.mut b') = some (bufferedRange w wr.buffer offset
                (min (wr.buffer.offset.toNat + un wr.buffer.len - offset.toNat) (un len)))) ∧
          (0 < un len → wr.buffer.offset.toNat + un wr.buffer.len ≤ offset.toNat →
            r = .Err commonware_runtime.Error.BlobInsufficientLength) } w := by
  have hv := writer_view_inv wr h hsz
  have he := PagedTip.size_toNat _ hsz
  unfold writer.Writer.read_up_to.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, writer_view_eq, hsz, ite_true, pure_bind,
    core.mem.drop_glue_if, Bool.false_eq_true, ite_false, M.unwinding_pure,
    M.unwinding_cons_pure, M.unwinding_nil, view.View.read_up_to, Future.await, bind_pure]
  refine wp_mono (read_up_to_fits _ hv offset len bufs b hinto hb
    (by simp only [available, he]; exact hcap) (by simp only [he]; exact hr)) ?_ id
    (fun _ h => h) id
  rintro r w' ⟨hst, -, -, hok, herr⟩
  simp only [available, he] at hok herr
  refine ⟨hst, fun hk => hok ?_, fun hl hp => herr hl (by omega)⟩
  rcases hk with h0 | hlt
  · exact Or.inl h0
  · by_cases h0 : un len = 0
    · exact Or.inl h0
    · right; omega

/--
`Writer::read_up_to` into a buffer with less capacity than the bytes available,
`min (e - offset) len` with `e` the end of the tip buffer: `read_up_to_small_buffer_panics`
on the writer's view.

Premises: `e` fits `u64`, `hinto`, the buffer is valid with `hs`, `hsmall`.
Outcomes: panic, nothing else. No UB, crash or divergence.
-/
theorem writer_read_up_to_small {B Phase Impl2 : Type} [core.marker.Destruct Impl2]
    [core.convert.Into Impl2 IoBufMut] [commonware_runtime.Blob B] {w : World}
    (wr : writer.Writer B Phase) (hsz : wr.buffer.offset.toNat + un wr.buffer.len < 2 ^ 64)
    (offset : U64) (len : Usize) (bufs : Impl2) (b : IoBufMut)
    (hinto : core.convert.Into.into (T := IoBufMut) bufs = pure b)
    {hs : List Handle} (hb : Bufs w (.mut b :: hs))
    (hsmall : cap b < min (wr.buffer.offset.toNat + un wr.buffer.len - offset.toNat) (un len)) :
    wp (writer.Writer.read_up_to.closure_0 wr offset len bufs)
      { ok := fun _ _ => False, panic := True } w := by
  have he := PagedTip.size_toNat _ hsz
  unfold writer.Writer.read_up_to.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, writer_view_eq, hsz, ite_true, pure_bind,
    core.mem.drop_glue_if, Bool.false_eq_true, ite_false, M.unwinding_pure,
    M.unwinding_cons_pure, M.unwinding_nil, view.View.read_up_to, Future.await, bind_pure]
  exact read_up_to_small_buffer_panics _ offset len bufs b hinto hb
    (by simp only [available, he]; exact hsmall)

end Commonware.Proofs.PagedView.Laws
