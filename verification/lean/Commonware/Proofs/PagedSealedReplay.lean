import Commonware.Proofs.PagedSealedLaws
import Commonware.Proofs.PagedReadFill

/-!
# Replaying a sealed handle on the storage model

`Sealed::replay` builds a `Replay`. `Replay::ensure`, `seek_to` and the `Buf` methods then read
the logical bytes of the sealed view. This file joins `PagedSealedLaws.lean` (the handle) with
`PagedReadFill.lean` (the replay) for a handle on the model blob.

```text
 Sealed s, Wf s, partial page valid in w    geomOf w s = (page size, full pages, partial page)
   replay                 -->  Replay r, ReplayAt (bytesIn w') (geomOf w s) v r 0, every v
                               r holds a new Bytes of a clone of the partial page    wp_replay
   seek_to off (<= size)  -->  ReplayAt ... r' off
   ensure n               -->  ReplayAt again, EnsureResult                          wp_ensure
   chunk / advance k      -->  a prefix of the content from the position / position + k
```

`content (geomOf w s) v` is what the handle stands for when the blob shows `v`: the logical bytes
of the full pages on the blob, then the partial page as it shows in `w`. `Backed w s v` says
every full page is on the blob and validates in full. Then a replay never reports
`InvalidChecksum` for a page (`fillError_backed`).

`wp_replay` gives the two world premises of `wp_ensure`, `ensure_crashSafe` and
`wpv_ensure_crashSafe`: `ReplayAt` at the bytes of the world the replay returns in, and the
replay's handles valid there next to the partial page of the handle and any other handles.
`ensurePre_stays` carries the other premises of `ensure_crashSafe` from the world `replay`
started in.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedSealed

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.PagedRead
open Commonware.Proofs.PagedSealed.Laws (partialLen partialHandles partialBytes Wf
  partialBytes_size partial_len_bind)
open commonware_runtime.iobuf.buf (IoBuf)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.sealed (Sealed SealedInner)
open commonware_runtime.utils.buffer.paged.read (PageReader Replay ReplayBuf)

variable {B : Type}

/-! ## The shape of a replay -/

/-- The number of full pages on the blob. -/
def fullPages (s : Sealed B) : Nat := (s.inner.val.size.toNat - partialLen s) / pageSize s

/-- The number of physical pages the size stands for: the full pages and the partial one. -/
def storedPages (s : Sealed B) : Nat := fullPages s + (if 0 < partialLen s then 1 else 0)

/-- The full pages of a well formed handle are the whole pages of its size. -/
theorem Laws.Wf.fullPages_eq {s : Sealed B} (h : Wf s) :
    fullPages s = s.inner.val.size.toNat / pageSize s := by
  unfold fullPages
  rw [h.tail_lt]
  have hd := Nat.div_add_mod s.inner.val.size.toNat (pageSize s)
  have : s.inner.val.size.toNat - s.inner.val.size.toNat % pageSize s =
      pageSize s * (s.inner.val.size.toNat / pageSize s) := by omega
  rw [this, Nat.mul_div_cancel_left _ h.page]

/-- The stored pages of a well formed handle are the pages `PageReader::new` expects. -/
theorem Laws.Wf.storedPages_eq {s : Sealed B} (h : Wf s) :
    storedPages s = logicalPages s.inner.val.size.toNat (pageSize s) := by
  unfold storedPages
  rw [h.fullPages_eq, logicalPages_eq _ _ h.page, h.tail_lt]
  by_cases hm : s.inner.val.size.toNat % pageSize s = 0
  · simp [hm]
  · simp [hm]

/-- The shape of the replay of a sealed handle, with its partial page as it shows in `w`. -/
def geomOf (w : World) (s : Sealed B) : Geom :=
  ⟨pageSize s, fullPages s, (partialBytes w s).toList⟩

/-- The shape reads only the bytes of the partial page: steps that keep them keep it. -/
theorem geomOf_unmoved {w w' : World} {hs : List Buf.Handle} {s : Sealed B}
    (hu : Buf.Unmoved (partialHandles s ++ hs) w w') : geomOf w' s = geomOf w s := by
  unfold geomOf partialBytes
  unfold partialHandles at hu
  split
  · rfl
  · rename_i p hp
    rw [hp] at hu
    rw [hu (.buf p) (by simp)]

/-- The logical size of a well formed handle is the size of its content. -/
theorem Laws.Wf.total_eq {w : World} {hs : List Buf.Handle} {s : Sealed B} (h : Wf s)
    (hb : Buf.Bufs w (partialHandles s ++ hs)) : (geomOf w s).total = s.inner.val.size.toNat := by
  show fullPages s * pageSize s + (partialBytes w s).toList.length = s.inner.val.size.toNat
  rw [h.fullPages_eq, Array.length_toList, partialBytes_size hb, h.tail_lt, Nat.mul_comm]
  exact Nat.div_add_mod _ _

/-- The pages a replay of a handle can take are its stored pages. -/
theorem maxPage_eq {w : World} {hs : List Buf.Handle} {s : Sealed B}
    (hb : Buf.Bufs w (partialHandles s ++ hs)) : (geomOf w s).maxPage = storedPages s := by
  unfold Geom.maxPage storedPages
  show fullPages s + (if (partialBytes w s).toList = [] then 0 else 1) = _
  have hsz := partialBytes_size hb
  by_cases ht : partialLen s = 0
  · have : (partialBytes w s).toList = [] := by
      rw [← List.length_eq_zero_iff, Array.length_toList]; omega
    simp [this, ht]
  · have : (partialBytes w s).toList ≠ [] := by
      intro he
      rw [← List.length_eq_zero_iff, Array.length_toList] at he
      omega
    have hpos : 0 < partialLen s := by omega
    simp [this, hpos]

/-- The replay `Sealed::replay` returns when the frozen tail of its reader is `t`: a reader over
the stored pages, an empty buffer, positioned at offset 0. A batch has a quarter of the pages
that fit `buffer_size`, and at least one. -/
def replayOf (s : Sealed B) (t : Option RBytes)
    (bufferSize : core.num.nonzero.NonZero Usize) (opts : commonware_runtime.ReadOptions) :
    Replay B :=
  ⟨readerOf s.inner.val.blob ((pageSize s + 12) * storedPages s).toUInt64 s.inner.val.size t
      (usz (max (bufferSize.val.val.toNat / (pageSize s + 12)) 1))
      (pageSizeOf s.inner.val.cache_ref) opts,
    ⟨usz (pageSize s + 12), U16.toUsize (pageSizeOf s.inner.val.cache_ref).val, deque [], 0, 0, 0⟩,
    false⟩

/-- The replay reads the blob of the handle. -/
@[simp] theorem replayOf_blob (s : Sealed B) (t : Option RBytes)
    (bufferSize : core.num.nonzero.NonZero Usize) (opts : commonware_runtime.ReadOptions) :
    (replayOf s t bufferSize opts).reader.blob = s.inner.val.blob := rfl

/-- Nothing is in flight. -/
@[simp] theorem replayOf_inflight (s : Sealed B) (t : Option RBytes)
    (bufferSize : core.num.nonzero.NonZero Usize) (opts : commonware_runtime.ReadOptions) :
    items (replayOf s t bufferSize opts).reader.inflight = [] := items_deque []

/-- The replay holds one handle: its frozen tail. -/
theorem replayHandles_replayOf (s : Sealed B) (t : Option RBytes)
    (bufferSize : core.num.nonzero.NonZero Usize) (opts : commonware_runtime.ReadOptions) :
    replayHandles (replayOf s t bufferSize opts) = (t.map Buf.Handle.bytes).toList := rfl

/-! ## `replay` -/

/--
`Sealed::replay` on a well formed handle up to the clone of the partial page. It returns
`Err(OffsetOverflow)` exactly when the physical size of the stored pages does not fit a `u64`.
Otherwise it clones the counted `Arc` of the blob (one more reference on its count cell) and the
partial page, builds the reader with the two clones and returns a replay of it. A panic of the
clone of the partial page would drop the clone of the `Arc` first. The steps before the clones
read fields and the length of the partial page only.
-/
theorem replay_norm [core.marker.Destruct B] (s : Sealed B)
    (bufferSize : core.num.nonzero.NonZero Usize)
    (opts : commonware_runtime.ReadOptions) (h : Wf s) :
    Sealed.replay s bufferSize opts =
      if (pageSize s + 12) * storedPages s < 2 ^ 64 then
        (do
          let b ← core.clone.Clone.clone s.inner.val.blob
          let t ← M.unwinding [core.mem.drop_glue b]
            (core.clone.Clone.clone s.inner.val.partial_page)
          let rd ← PageReader.new b ((pageSize s + 12) * storedPages s).toUInt64
            s.inner.val.size t (usz (max (bufferSize.val.val.toNat / (pageSize s + 12)) 1))
            (pageSizeOf s.inner.val.cache_ref) opts
          let r ← Replay.new rd
          pure (.Ok r))
      else pure (.Err .OffsetOverflow) := by
  unfold Sealed.replay
  have hf : ∀ p, Sealed.replay.closure_0 (B := B) p = pure (usz (Buf.blen p)).val := by
    intro p
    simp only [Sealed.replay.closure_0, iobuf_len, pure_bind, usize_toU64]
  have hP := h.page
  have hPlt : pageSize s < 2 ^ 16 := (pageSizeOf s.inner.val.cache_ref).val.toNat_lt
  have hsz := s.inner.val.size.toNat_lt
  have ht := h.tail_lt
  have hle := h.tail_le
  have e16 : (UInt16.toUInt64 (pageSizeOf s.inner.val.cache_ref).val).toNat = pageSize s :=
    UInt16.toNat_toUInt64 _
  have e12 : (12 : U64).toNat = 12 := rfl
  have hpps : UInt16.toUInt64 (pageSizeOf s.inner.val.cache_ref).val + 12 =
      (pageSize s + 12).toUInt64 := by
    rw [u64_add_val (by rw [e16, e12]; omega), e16, e12]
  have epps : (pageSize s + 12).toUInt64.toNat = pageSize s + 12 := toNat_toUInt64 (by omega)
  have etail : (partialLen s).toUInt64.toNat = partialLen s := toNat_toUInt64 (by omega)
  simp only [cache_page_size, pure_bind, widen_nz16_u64,
    core.num.U64.checked_add, core.num.nonzero.NonZero.get, e16, e12,
    show pageSize s + 12 < 2 ^ 64 by omega, ite_true, core.option.Option.ok_or_eq,
    core.ops.try_trait.Try.branch, hpps, u64_toUsize, usize_beq_eq, epps, usize_zero_n,
    show ¬ (pageSize s + 12 = 0) by omega, decide_false, Bool.not_false, massert_true]
  rw [usize_div_eq (by show (pageSize s + 12).toUInt64.toNat ≠ 0; rw [epps]; omega)]
  simp only [pure_bind, usize_max_eq, epps, usize_one_n]
  rw [partial_len_bind s _ hf]
  rw [u64_sub_eq (by rw [etail]; exact hle), etail]
  simp only [pure_bind, u64_beq_eq, e16, u64_zero_n, show ¬ (pageSize s = 0) by omega,
    decide_false, Bool.not_false, massert_true]
  have efull : (s.inner.val.size.toNat - partialLen s).toUInt64.toNat =
      s.inner.val.size.toNat - partialLen s := toNat_toUInt64 (by omega)
  rw [u64_div_eq (by rw [e16]; omega), efull, e16]
  have hfp : (s.inner.val.size.toNat - partialLen s) / pageSize s = fullPages s := rfl
  have hfl : fullPages s ≤ s.inner.val.size.toNat - partialLen s := Nat.div_le_self _ _
  have eF : (fullPages s).toUInt64.toNat = fullPages s := toNat_toUInt64 (by omega)
  have hNlt : storedPages s < 2 ^ 64 := by
    unfold storedPages
    split <;> omega
  have eN : (storedPages s).toUInt64.toNat = storedPages s := toNat_toUInt64 hNlt
  have hpages : U64.add (fullPages s).toUInt64
      (if decide (0 < partialLen s) = true then 1 else 0) =
      pure (storedPages s).toUInt64 := by
    unfold storedPages at hNlt ⊢
    by_cases ht0 : 0 < partialLen s
    · simp only [ht0, decide_true, ite_true] at hNlt ⊢
      rw [u64_add_eq (by rw [eF, u64_one_n]; exact hNlt), eF, u64_one_n]
    · simp only [ht0, decide_false, Bool.false_eq_true, ite_false] at hNlt ⊢
      rw [u64_add_eq (by rw [eF, u64_zero_n]; exact hNlt), eF, u64_zero_n]
  have hbs : (usz (bufferSize.val.val.toNat / (pageSize s + 12))).val.toNat =
      bufferSize.val.val.toNat / (pageSize s + 12) :=
    usz_n (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) (usize_lt _))
  simp only [pure_bind, u64_gt_eq, etail, u64_zero_n, core.convert.From.from, hfp, hpages,
    core.num.U64.checked_mul, epps, eN, hbs, M.unwinding_pure, core.mem.drop_glue_if, ite_true,
    Bool.false_eq_true, ite_false, M.unwinding_cons_pure, M.unwinding_nil]
  by_cases hfit : (pageSize s + 12) * storedPages s < 2 ^ 64
  · simp only [hfit, ite_true, pure_bind]
    rw [u64_mul_val (by rw [epps, eN]; exact hfit), epps, eN]
  · simp only [hfit, ite_false, pure_bind, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from]

/-- The reader of the replay that `Sealed::replay` returns has the shape of the handle, when its
frozen tail `t` shows the bytes of the partial page in `w` through `img`. -/
theorem readerOk_replayOf {img : Img} {w : World} {hs : List Buf.Handle} {s : Sealed B}
    (h : Wf s) (hb : Buf.Bufs w (partialHandles s ++ hs))
    (bufferSize : core.num.nonzero.NonZero Usize) (opts : commonware_runtime.ReadOptions)
    (hfit : (pageSize s + 12) * storedPages s < 2 ^ 64) (t : Option RBytes)
    (hnone : s.inner.val.partial_page = none → t = none)
    (hsome : ∀ p, s.inner.val.partial_page = some p → ∃ y, t = some y ∧ img y = partialBytes w s) :
    ReaderOk img (geomOf w s) (replayOf s t bufferSize opts).reader := by
  have hP := h.page
  have hPlt : pageSize s < 2 ^ 16 := (pageSizeOf s.inner.val.cache_ref).val.toNat_lt
  have ht := h.tail_lt
  have hmod := Nat.mod_lt s.inner.val.size.toNat hP
  have hbs := usize_lt bufferSize.val
  have hdiv := Nat.div_le_self bufferSize.val.val.toNat (pageSize s + 12)
  have hpsz := partialBytes_size hb
  have ebp : (usz (max (bufferSize.val.val.toNat / (pageSize s + 12)) 1)).val.toNat =
      max (bufferSize.val.val.toNat / (pageSize s + 12)) 1 := usz_n (by omega)
  have epps : (usz (pageSize s + 12)).val.toNat = pageSize s + 12 := usz_n (by omega)
  refine ⟨hP, hPlt, u16_toUsize _, epps, ?_, (h.total_eq hb).symm, ?_, ?_, ?_, ?_, rfl, rfl⟩
  · show (match t with
        | none => ((pageSize s + 12) * storedPages s).toUInt64
        | some _ => (((pageSize s + 12) * storedPages s).toUInt64.toNat -
            (pageSize s + 12)).toUInt64).toNat = fullPages s * (pageSize s + 12)
    have htl := h.tail
    unfold storedPages at hfit ⊢
    cases hp : s.inner.val.partial_page with
    | none =>
      rw [hnone hp]
      have hz : partialLen s = 0 := by unfold partialLen; rw [hp]
      simp only [hz, Nat.lt_irrefl, ite_false, Nat.add_zero] at hfit ⊢
      rw [toNat_toUInt64 hfit, Nat.mul_comm]
    | some p =>
      rw [hp] at htl
      obtain ⟨y, hy, -⟩ := hsome p hp
      rw [hy]
      have hz : 0 < partialLen s := by unfold partialLen; rw [hp]; exact htl.1
      simp only [hz, ite_true] at hfit ⊢
      rw [toNat_toUInt64 hfit, Nat.mul_add, Nat.mul_one, Nat.add_sub_cancel,
        toNat_toUInt64 (by rw [Nat.mul_add, Nat.mul_one] at hfit; omega), Nat.mul_comm]
  · show (partialBytes w s).toList.length < pageSize s
    rw [Array.length_toList, hpsz, ht]
    exact hmod
  · have htl := h.tail
    cases hp : s.inner.val.partial_page with
    | none =>
      have ht0 := hnone hp
      subst ht0
      show (partialBytes w s).toList = []
      unfold partialBytes
      rw [hp]
    | some p =>
      rw [hp] at htl
      obtain ⟨y, rfl, himg⟩ := hsome p hp
      show (img y).toList = (partialBytes w s).toList ∧ (partialBytes w s).toList ≠ []
      refine ⟨by rw [himg], ?_⟩
      intro he
      have hz : (partialBytes w s).size = 0 := by rw [← Array.length_toList, he]; rfl
      have hl : partialLen s = Buf.blen p := by unfold partialLen; rw [hp]
      omega
  · show 0 < (usz (((usz (max (bufferSize.val.val.toNat / (pageSize s + 12)) 1)).val.toNat + 3) /
      4)).val.toNat
    rw [ebp, usz_n (by omega)]
    omega
  · show (geomOf w s).maxPage * (pageSize s + 12) < 2 ^ 64
    rw [maxPage_eq hb, Nat.mul_comm]
    exact hfit

/-- Two buffer calls: the first keeps the rest of the world outside `fp` and makes `hs` from the
cells of `fp` and new cells, the second changes only cells `hs` reach. Together they keep the
rest of the world outside `fp`. -/
theorem stays_fresh_trans {fp : List Nat} {w w₁ w₂ : World} {hs : List Buf.Handle}
    (h₁ : Buf.Stays fp w w₁) (hf : Buf.FootFrom fp w w₁ hs)
    (h₂ : Buf.Stays (Buf.foot w₁ hs) w₁ w₂) : Buf.Stays fp w w₂ := by
  obtain ⟨a1, b1, c1, d1, e1, f1, x1, y1, g1, l1, k1⟩ := h₁
  obtain ⟨a2, b2, c2, d2, e2, f2, x2, y2, g2, l2, k2⟩ := h₂
  refine ⟨a2.trans a1, b2.trans b1, c2.trans c1, d2.trans d1, e2.trans e1, f2.trans f1,
    x2.trans x1, y2.trans y1, Nat.le_trans g1 g2, Nat.le_trans l1 l2, fun c hc hfp => ?_⟩
  exact (k2 c (Nat.lt_of_lt_of_le hc l1) (hf.not_mem hfp hc)).trans (k1 c hc hfp)

/-- The handles in front stay valid when the ones behind them are forgotten. -/
theorem bufs_front {w : World} {own hs : List Buf.Handle} (hb : Buf.Bufs w (own ++ hs)) :
    Buf.Bufs w own := by
  have hp : Buf.Bufs w (hs ++ own) := Buf.perm hb List.perm_append_comm
  clear hb
  induction hs with
  | nil => exact hp
  | cons h t ih => exact ih (Buf.forget hp)

/--
`Sealed::replay` on a well formed handle returns a replay at position 0 of the content of the
handle, for whatever the blob shows, holding a handle of its own of the partial page and one
more reference to the blob.

Premises: `Wf s` (what `Sealed::new` asks of its parts), the partial page valid in `w` with
any other handles `hs`, `ha` (the count of the blob's `Arc` holds a reference: the caller holds
`s`, whose inner holds one) and `ho` (no handle named here reaches that count cell). A handle
from `Sealed::new` or a clone meets the last three (`Ready`, `wp_new_ready`,
`wp_clone_ready`).

Outcomes.
- ok, when the physical size of the stored pages fits a `u64`: `Ok` of `replayOf s t`, whose
  frozen tail `t` is a new `Bytes` of a clone of the partial page and whose reader holds a
  clone of the blob's `Arc`: the count cell holds one more than in `w`. `ReplayAt` at position 0
  for every `v` the blob may show, at the bytes of the world it returns in and the shape of the
  handle in `w`. The replay's handles are valid there with the partial page and `hs`, which
  keep their bytes, and `hs` are spared (`Buf.Spared`: their cells but shared counts are
  unchanged, the clone moves the count of the partial page). The world changed only at the
  count cell of the blob's `Arc` and at cells the partial page reaches (`Stays`: disk,
  requests and trace as in `w`). The replay reads the blob of the handle and has nothing in
  flight (`replayOf_blob`, `replayOf_inflight`).
- ok, otherwise: `Err(OffsetOverflow)`, the world unchanged.
- panic: never.
- crash: at the clone of the blob's `Arc` (its count above `isize::MAX`) or of the partial
  page (the shared count would overflow), in a world that differs from `w` only at the count
  cell and at cells the partial page reaches (`Stays`).
- div: never.
-/
theorem wp_replay [core.marker.Destruct B] {w : World} {hs : List Buf.Handle} (s : Sealed B)
    (bufferSize : core.num.nonzero.NonZero Usize) (opts : commonware_runtime.ReadOptions)
    (h : Wf s) (hb : Buf.Bufs w (partialHandles s ++ hs)) (ha : s.inner.val.blob.Alive w)
    (ho : s.inner.val.blob.strong.id ∉ Buf.foot w (partialHandles s ++ hs)) :
    wp (Sealed.replay s bufferSize opts)
      { ok := fun res w' =>
          if (pageSize s + 12) * storedPages s < 2 ^ 64 then
            ∃ t, res = .Ok (replayOf s t bufferSize opts) ∧
              (∀ v, ReplayAt (Buf.bytesIn w') (geomOf w s) v (replayOf s t bufferSize opts) 0) ∧
              Buf.Bufs w' (replayHandles (replayOf s t bufferSize opts) ++
                (partialHandles s ++ hs)) ∧
              Buf.Spared hs w w' ∧
              Buf.Unmoved (partialHandles s ++ hs) w w' ∧
              Buf.Stays (s.inner.val.blob.strong.id :: Buf.foot w (partialHandles s)) w w' ∧
              ∃ n l, w.Holds s.inner.val.blob.strong.id n l ∧
                w'.Holds s.inner.val.blob.strong.id (Std.Count.up n) l
          else res = .Err .OffsetOverflow ∧ w' = w
        crash := fun w' =>
          Buf.Stays (s.inner.val.blob.strong.id :: Buf.foot w (partialHandles s)) w w' } w := by
  have hP := h.page
  have hPlt : pageSize s < 2 ^ 16 := (pageSizeOf s.inner.val.cache_ref).val.toNat_lt
  have hmod := Nat.mod_lt s.inner.val.size.toNat hP
  rw [replay_norm s bufferSize opts h]
  by_cases hfit : (pageSize s + 12) * storedPages s < 2 ^ 64
  · simp only [hfit, ↓reduceIte]
    have ePbs : ((pageSize s + 12) * storedPages s).toUInt64.toNat =
        (pageSize s + 12) * storedPages s := toNat_toUInt64 hfit
    -- The assertions of `PageReader::new` hold for a tail of the length of the partial page.
    have hok : ∀ t : Option IoBuf, (∀ q, t = some q → ∃ p, s.inner.val.partial_page = some p ∧
        Buf.blen q = Buf.blen p) → (t = none → s.inner.val.partial_page = none) →
        NewOk ((pageSize s + 12) * storedPages s).toUInt64 s.inner.val.size t
          (pageSizeOf s.inner.val.cache_ref) := by
      intro t hq hn
      refine ⟨?_, ?_, ?_⟩
      · show ((pageSize s + 12) * storedPages s).toUInt64.toNat % (pageSize s + 12) = 0
        rw [ePbs, Nat.mul_mod_right]
      · show ((pageSize s + 12) * storedPages s).toUInt64.toNat / (pageSize s + 12) = _
        rw [ePbs, Nat.mul_div_cancel_left _ (by omega)]
        exact h.storedPages_eq
      · intro q hq'
        obtain ⟨p, hp, hl⟩ := hq q hq'
        have htl := h.tail
        rw [hp] at htl
        rw [hl]
        exact htl
    have hrep : ∀ rd : PageReader B, Replay.new rd =
        pure ⟨rd, ⟨rd.physical_page_size, rd.page_size, deque [], 0, 0, 0⟩, false⟩ :=
      replay_new_eq
    -- The clone of the blob's `Arc` stores one more reference in its count cell, which no
    -- handle named here reaches. Above `isize::MAX` it aborts there.
    obtain ⟨n, l, hn, h1⟩ := ha
    have hlt : s.inner.val.blob.strong.id < w.cells.length :=
      (List.getElem?_eq_some_iff.mp hn).1
    rw [wp_bind, Std.Arc.clone_eq, Std.Arc.wp_clone_of_holds _ hn]
    simp only [show n.val.toNat ≠ 0 by omega, ite_false]
    generalize hw0 : w.setCell s.inner.val.blob.strong.id ⟨Cell.enc (Std.Count.up n), l⟩ = w0
    have hs0 : Buf.Stays [s.inner.val.blob.strong.id] w w0 := by
      subst hw0
      exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _, by simp,
        fun c _ hc => World.setCell_get_ne
          (fun he => hc (by rw [he]; exact List.mem_singleton_self _)) _ _⟩
    have hn0 : w0.cells[s.inner.val.blob.strong.id]? =
        some ⟨Cell.enc (Std.Count.up n), l⟩ := by
      subst hw0
      exact World.setCell_get hn _
    have hk0 : Buf.Keeps (Buf.foot w (partialHandles s ++ hs)) w w0 := by
      subst hw0
      exact ⟨by simp, fun i hi => World.setCell_get_ne (fun he => ho (by subst he; exact hi)) _ _⟩
    obtain ⟨hb0, hu0⟩ := Buf.frame hb hk0
    have hsub : ∀ x ∈ partialHandles s, x ∈ partialHandles s ++ hs :=
      fun x hx => List.mem_append_left _ hx
    have hfp : Buf.foot w0 (partialHandles s) = Buf.foot w (partialHandles s) :=
      Buf.foot_keeps (bufs_front hb) (Buf.keeps_mono hk0 (Buf.foot_mono hsub))
    -- What the steps after the clone leave, seen from the start.
    have hstays : ∀ {w'}, Buf.Stays (Buf.foot w0 (partialHandles s)) w0 w' →
        Buf.Stays (s.inner.val.blob.strong.id :: Buf.foot w (partialHandles s)) w w' := by
      intro w' h'
      rw [hfp] at h'
      exact (hs0.mono fun x hx => by
        rw [List.mem_singleton] at hx; rw [hx]; exact List.mem_cons_self ..).trans
        (h'.mono fun x hx => List.mem_cons_of_mem _ hx)
    have hcount : ∀ {w'}, Buf.Stays (Buf.foot w0 (partialHandles s)) w0 w' →
        w'.Holds s.inner.val.blob.strong.id (Std.Count.up n) l := fun h' =>
      h'.slot (fun hm => ho (Buf.foot_mono hsub _ (by rw [hfp] at hm; exact hm))) hn0
    have hspared : ∀ {w'}, Buf.Spared hs w0 w' → Buf.Spared hs w w' := fun h' =>
      (Buf.spared_of_keeps (Buf.keeps_mono hk0 (Buf.foot_mono fun x hx =>
        List.mem_append_right _ hx))).trans h'
    by_cases hbig : n.val.toNat > Raw.isizeMax
    · simp only [hbig, ite_true, Post.bind_crash]
      exact hstays (Buf.stays_refl _ w0)
    simp only [hbig, ite_false, Post.bind_ok]
    cases hp : s.inner.val.partial_page with
    | none =>
      have hph : partialHandles s = [] := by unfold partialHandles; rw [hp]
      rw [show core.clone.Clone.clone (none : Option IoBuf) = pure none from rfl, M.unwinding_pure,
        pure_bind, wp_bind]
      refine wp_mono (wp_reader_new (hs := partialHandles s ++ hs) _ _ _ none _ _ opts
        (hok none (fun q hq => nomatch hq) (fun _ => hp)) hP (fun q hq => nomatch hq) hb0) ?_
        (fun h => h.elim)
        (fun _ h' => hstays (by rw [hph]; exact h')) (fun h => h.elim)
      rintro rd w' ⟨t, rfl, hnone, -, hb', -, -, -⟩
      obtain ⟨rfl, rfl⟩ := hnone rfl
      show wp _ _ _
      simp only [hrep, pure_bind]
      rw [wp_pure]
      refine ⟨none, rfl, fun v => ?_, hb0, hspared (Buf.spared_refl _ _), hu0,
        hstays (Buf.stays_refl _ _), n, l, hn, hcount (Buf.stays_refl _ _)⟩
      rw [← geomOf_unmoved hu0]
      exact replayAt_new _ v _
        (readerOk_replayOf h hb0 bufferSize opts hfit none (fun _ => rfl)
          (fun q hq => by rw [hp] at hq; cases hq)) rfl
    | some p =>
      have hph : partialHandles s = [.buf p] := by unfold partialHandles; rw [hp]
      have hbp : Buf.Bufs w0 (.buf p :: hs) := by rw [hph] at hb0; exact hb0
      obtain ⟨a, ha', hasz⟩ := Buf.buf_view hbp
      have htl := h.tail
      rw [hp] at htl
      rw [show core.clone.Clone.clone (some p) =
          (do let c ← core.clone.Clone.clone p; pure (some c)) from rfl, M.unwinding_bind]
      simp only [M.unwinding_pure]
      rw [bind_assoc, wp_bind]
      -- The clone does not panic, so the drop of the blob's clone around it never runs.
      refine wp_mono (M.wp_unwinding _ _ _ _ ?_ (Buf.wp_and (Buf.wp_and
        (Buf.clone_spared hbp) (Buf.clone_stays p w0 hbp)) (Buf.clone_fresh p w0 hbp))) ?_
        (fun h => h.1.1.elim) (fun _ h' => hstays (by rw [hph]; exact h'.1.1))
        (fun h => h.1.1.elim)
      · exact fun h => h.1.1.elim
      rintro c w1 ⟨⟨⟨hb1, hv1, hk1, hu1⟩, hst1⟩, hfr1⟩
      show wp _ _ w1
      simp only [pure_bind]
      rw [wp_bind]
      obtain ⟨a1, ha1, hasz1⟩ := Buf.buf_view hb1
      have hlen : Buf.blen c = Buf.blen p := by
        rw [hv1, ha'] at ha1
        cases ha1
        omega
      refine wp_mono (wp_reader_new (hs := .buf p :: hs) _ _ _ (some c) _ _ opts
        (hok (some c) (fun q hq => by cases hq; exact ⟨p, hp, hlen⟩) (fun hq => nomatch hq)) hP
        (fun q hq => by cases hq; omega) hb1) ?_
        (fun h => h.elim)
        (fun _ h' => hstays (by rw [hph]; exact stays_fresh_trans hst1 hfr1 h')) (fun h => h.elim)
      rintro rd w2 ⟨t, rfl, -, hsome, hb2, hk2, hu2, hst2⟩
      obtain ⟨y, rfl, hv2⟩ := hsome c rfl
      show wp _ _ w2
      simp only [hrep, pure_bind]
      rw [wp_pure]
      have himg : Buf.bytesIn w2 y = partialBytes w0 s := by
        unfold Buf.bytesIn partialBytes
        rw [hv2, hv1, hp]
      have hst02 : Buf.Stays (Buf.foot w0 (partialHandles s)) w0 w2 := by
        rw [hph]; exact stays_fresh_trans hst1 hfr1 hst2
      refine ⟨some y, rfl, fun v => ?_, by rw [hph]; exact hb2, hspared (hk1.trans hk2.tail),
        fun x hx => ((hu2 x (by rw [hph] at hx; exact hx)).trans
          (hu1 x (by rw [hph] at hx; exact hx))).trans (hu0 x hx),
        hstays hst02, n, l, hn, hcount hst02⟩
      rw [← geomOf_unmoved hu0]
      exact replayAt_new _ v _
        (readerOk_replayOf (hs := hs) h hb0 bufferSize opts hfit (some y)
          (fun hq => by rw [hp] at hq; cases hq)
          (fun q hq => ⟨y, rfl, himg⟩)) rfl
  · rw [ite_eq_right hfit, wp_pure]
    simp [hfit]

/-! ## The count premises of a replay hold for a handle from `Sealed::new` or a clone -/

/--
A handle `s` as its holder has it, with the buffer handles `hs` beside it: the partial page
and `hs` are valid, the count cells of the blob's `Arc` and of the handle's own `Arc` each
hold a reference, they are two cells, and no handle named here reaches either. The first three
facts are the premises `hb`, `ha` and `ho` of `wp_replay` and `replay_always`.
`Sealed::new` makes a ready handle (`wp_new_ready`) and a clone keeps it ready
(`wp_clone_ready`).
-/
structure Ready (s : Sealed B) (hs : List Buf.Handle) (w : World) : Prop where
  bufs : Buf.Bufs w (partialHandles s ++ hs)
  blob : s.inner.val.blob.Alive w
  blob_out : s.inner.val.blob.strong.id ∉ Buf.foot w (partialHandles s ++ hs)
  own : s.inner.Alive w
  own_ne : s.inner.strong.id ≠ s.inner.val.blob.strong.id
  own_out : s.inner.strong.id ∉ Buf.foot w (partialHandles s ++ hs)

/-- The handles of the partial page, from the page alone. -/
theorem partialHandles_eq (s : Sealed B) :
    partialHandles s = s.inner.val.partial_page.toList.map Buf.Handle.buf := by
  unfold partialHandles
  cases s.inner.val.partial_page <;> rfl

/-- A new cell keeps every cell of a footprint whose cells exist. -/
theorem keeps_addCell {fp : List Nat} {w : World} (hlt : ∀ i ∈ fp, i < w.cells.length)
    (c : CellSlot) : Buf.Keeps fp w (w.addCell c) :=
  ⟨by simp, fun i hi => by simp [List.getElem?_append_left (hlt i hi)]⟩

/-- A write of a cell outside a footprint keeps the footprint. -/
theorem keeps_setCell {fp : List Nat} {w : World} {i : Nat} (hi : i ∉ fp) (c : CellSlot) :
    Buf.Keeps fp w (w.setCell i c) :=
  ⟨by simp, fun j hj => World.setCell_get_ne (fun h => by subst h; exact hi hj) w c⟩

/-- A cell that holds a value exists. -/
theorem lt_of_holds {T : Type} [Cell T] {w : World} {i : Nat} {x : T} {l : LockState}
    (h : w.Holds i x l) : i < w.cells.length := by
  rcases Nat.lt_or_ge i w.cells.length with hlt | hge
  · exact hlt
  · have h' : w.cells[i]? = _ := h
    rw [List.getElem?_eq_none hge] at h'
    cases h'

/--
`Sealed::new` makes a handle that meets the count premises of a replay: its own `Arc` is a
new cell that holds 1, and the blob's `Arc`, the partial page and `hs` are as the caller
held them.

Premises: the partial page `pp` and `hs` valid in `w`, the blob's `Arc` live, and its
count cell reached by none of them. Outcomes: ok, the handle of the parts, `Ready` in the
world of the return. Panic, crash and divergence: never (`wp_new`).
-/
theorem wp_new_ready (blob : Std.Arc B) (size : U64) (pp : Option IoBuf) (cr : cache.CacheRef)
    (id : U64) {w : World} {hs : List Buf.Handle}
    (hb : Buf.Bufs w (pp.toList.map Buf.Handle.buf ++ hs)) (ha : blob.Alive w)
    (ho : blob.strong.id ∉ Buf.foot w (pp.toList.map Buf.Handle.buf ++ hs)) :
    wp (Sealed.new blob size pp cr id)
      { ok := fun s w' => s.inner.val = ⟨blob, size, pp, cr, id⟩ ∧ Ready s hs w' } w := by
  rw [wp_new]
  have hk := keeps_addCell (Buf.foot_lt hb) ⟨Cell.enc (⟨1⟩ : Usize), .free⟩
  have hf := Buf.foot_keeps hb hk
  obtain ⟨n, l, hn, h1⟩ := ha
  refine ⟨rfl, ?_, ⟨n, l, hn.addCell _, h1⟩, ?_, Std.Arc.alive_new _ w, ?_, ?_⟩
  · rw [partialHandles_eq]; exact (Buf.frame hb hk).1
  · rw [partialHandles_eq]; dsimp only; rw [hf]; exact ho
  · have := lt_of_holds hn
    exact fun h => by dsimp only at h; omega
  · rw [partialHandles_eq]; dsimp only; rw [hf]
    exact fun h => Nat.lt_irrefl _ (Buf.foot_lt hb _ h)

/--
A clone of a ready handle is the same handle, and it stays ready: the clone moves only the
count cell of the handle's own `Arc`, which is not the blob's and which no buffer handle
named here reaches.

Premises: `Ready s hs w`. Outcomes: ok, `s` again and `Ready s hs` in the world of the
return, which differs from `w` only in that count cell, one higher. Panic: never. Crash: the
abort of a count above `isize::MAX`, in the same world. Divergence: never.
-/
theorem wp_clone_ready {s : Sealed B} {hs : List Buf.Handle} {w : World} (hr : Ready s hs w) :
    wp (core.clone.Clone.clone s)
      { ok := fun s' w' => s' = s ∧ Ready s hs w' ∧ ∃ n l, w.Holds s.inner.strong.id n l ∧
          w' = w.setCell s.inner.strong.id ⟨Cell.enc (Std.Count.up n), l⟩,
        crash := fun w' => ∃ n l, w.Holds s.inner.strong.id n l ∧
          w' = w.setCell s.inner.strong.id ⟨Cell.enc (Std.Count.up n), l⟩ } w := by
  obtain ⟨n, l, hn, h1⟩ := hr.own
  rw [clone_eq, wp_bind, Std.Count.wp_retain_of_holds hn]
  have h0 : n.val.toNat ≠ 0 := by omega
  simp only [h0, ite_false]
  split
  · exact ⟨n, l, hn, rfl⟩
  · rename_i hle
    rw [Post.bind_ok, wp_pure]
    have hk := keeps_setCell (w := w) hr.own_out ⟨Cell.enc (Std.Count.up n), l⟩
    have hf := Buf.foot_keeps hr.bufs hk
    obtain ⟨m, l', hm, hm1⟩ := hr.blob
    refine ⟨rfl, ⟨(Buf.frame hr.bufs hk).1, ⟨m, l', hm.setCell_ne hr.own_ne.symm _, hm1⟩,
      by rw [hf]; exact hr.blob_out, ⟨Std.Count.up n, l, hn.setCell _ _, ?_⟩, hr.own_ne,
      by rw [hf]; exact hr.own_out⟩, n, l, hn, rfl⟩
    rw [Std.Count.up_toNat (by omega)]
    omega

/-- The count premises of `wp_replay` from a ready handle. -/
theorem Ready.replay {w : World} {hs : List Buf.Handle} {s : Sealed B} (hr : Ready s hs w) :
    Buf.Bufs w (partialHandles s ++ hs) ∧ s.inner.val.blob.Alive w ∧
      s.inner.val.blob.strong.id ∉ Buf.foot w (partialHandles s ++ hs) :=
  ⟨hr.bufs, hr.blob, hr.blob_out⟩

/-- The premises of `ensure_crashSafe` about requests and the disk read no cell: a step that
keeps the rest of the world (`Stays`) keeps them. With `wp_replay` they carry from the world
`Sealed::replay` started in to the world it returns in. -/
theorem ensurePre_stays {fp : List Nat} {w w' : World} {I : Disk → Prop} {id : Nat} {v : Bytes}
    (hst : Buf.Stays fp w w') (htame : Tame w) (hsafe : CrashSafe I w) (ht : w.TicketsOk)
    (hs : Steady id v w) : Tame w' ∧ CrashSafe I w' ∧ w'.TicketsOk ∧ Steady id v w' := by
  obtain ⟨hd, hp, hdone, hn, -, -, -, -, -, -, -⟩ := hst
  refine ⟨Tame.congr hd hp htame, ?_, World.TicketsOk.congr hp hdone hn ht,
    Steady.congr hd hp hs⟩
  intro d hc
  apply hsafe d
  unfold crashStates inflight at hc ⊢
  rw [hd, hp] at hc
  exact hc

/-- The blob holds every full page of the handle and each validates with a checksum that
covers the whole page. This is what `Writer::seal` is to establish for the bytes it flushed. -/
def Backed (w : World) (s : Sealed B) (v : Array U8) : Prop :=
  ∀ p, p < fullPages s → PageFull (geomOf w s) v p

/-- On a backed handle a fill can only fail with the error of its read. -/
theorem fillError_backed {w : World} {s : Sealed B} {v : Array U8} (hb : Backed w s v) {bp : Nat}
    {e : commonware_runtime.Error} (he : FillError (geomOf w s) v bp e) :
    ∃ e0 m, e = ofModel e0 ∧
      ReadError (bp * (geomOf w s).pps) (m * (geomOf w s).pps) v e0 := by
  rcases he with ⟨-, p, -, hp, -, hnot⟩ | h
  · exact absurd (hb p hp) hnot
  · exact h

/--
`ensure` keeps every disk invariant `I` over the crash states: if they all satisfy `I` before
the call, they all do in each world the call returns in or dies in.

Premises: `ReplayAt g v r pos` at the bytes of `w`, the replay's handles valid in `w` with
any others `hs`, at most 3 batches in flight. The world is `Tame`, `CrashSafe I`, has well
formed tickets, the blob is `Steady` at `v` (no pending request writes it), and every queued
batch is a started read of its pages (`BatchOk`).

Outcomes.
- ok: `Ok` or `Err` as in `wp_ensure` (`EnsureResult`), `ReplayAt` again at `pos` at the bytes
  of the world it returns in, the replay's handles valid with `hs`, `hs` spared (`Buf.Spared`)
  and keeping their bytes, and `CrashSafe I`. The reads in flight, the dropped ones included,
  add no crash state.
- panic: never.
- crash: at a wait or at the clone of the frozen tail. `CrashSafe I` holds in that world.
- div: never.
Not covered: a world visited between two steps of the call (`Prog.Visits`). Only the final
world and the crash worlds are stated.
-/
theorem ensure_crashSafe [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {g : Geom} {v : Bytes} {hs : List Buf.Handle} (r : Replay Blob)
    (n : Usize) (pos : Nat) (I : Disk → Prop) {w : World} (h : ReplayAt (Buf.bytesIn w) g v r pos)
    (hb : Buf.Bufs w (replayHandles r ++ hs)) (hlen : (items r.reader.inflight).length ≤ 3)
    (htame : Tame w) (hsafe : CrashSafe I w) (ht : w.TicketsOk)
    (hst : Steady r.reader.blob.val.id v w)
    (hq : ∀ x ∈ items r.reader.inflight, BatchOk g r.reader.blob.val.id v w x) :
    wp (Replay.ensure.closure_0 r n)
      { ok := fun x w' => CrashSafe I w' ∧ ReplayAt (Buf.bytesIn w') g v x.2 pos ∧
          Buf.Bufs w' (replayHandles x.2 ++ hs) ∧ Buf.Spared hs w w' ∧
          Buf.Unmoved hs w w' ∧ EnsureResult g v pos n x.2 x.1,
        crash := fun w' => CrashSafe I w' } w := by
  refine wp_mono (wp_ensure r n pos (stable_crashSafe r.reader.blob.val.id I) h hb hlen
    ⟨⟨htame, hsafe⟩, ht, hst, hq⟩) ?_ id (fun _ hc => hc.1.2) id
  rintro x w' ⟨hat, hb', hk, hu, -, -, henv, hres⟩
  exact ⟨henv.1.2, hat, hb', hk, hu, hres⟩

/--
`ensure` changes nothing on the disk: started from a world in which only reads are pending,
the disk is the same in every world the call leaves, at a return and at a crash, and still only
reads are pending. Premises as in `ensure_crashSafe`, with only reads pending in place of
`Tame` and `CrashSafe`.
-/
theorem ensure_disk_unchanged [LawProof.OwnerDropsRun RawBytes.callerOwners]
    {g : Geom} {v : Bytes} {hs : List Buf.Handle} (r : Replay Blob)
    (n : Usize) (pos : Nat) {w : World} (h : ReplayAt (Buf.bytesIn w) g v r pos)
    (hb : Buf.Bufs w (replayHandles r ++ hs)) (hlen : (items r.reader.inflight).length ≤ 3)
    (hreads : OnlyReads w) (ht : w.TicketsOk) (hst : Steady r.reader.blob.val.id v w)
    (hq : ∀ x ∈ items r.reader.inflight, BatchOk g r.reader.blob.val.id v w x) :
    wp (Replay.ensure.closure_0 r n)
      { ok := fun x w' => w'.disk = w.disk ∧ OnlyReads w' ∧
          ReplayAt (Buf.bytesIn w') g v x.2 pos ∧ Buf.Bufs w' (replayHandles x.2 ++ hs) ∧
          EnsureResult g v pos n x.2 x.1,
        crash := fun w' => w'.disk = w.disk ∧ OnlyReads w' } w := by
  refine wp_mono (wp_ensure r n pos (stable_disk r.reader.blob.val.id w.disk) h hb hlen
    ⟨⟨rfl, hreads⟩, ht, hst, hq⟩) ?_ id (fun _ hc => hc.1) id
  rintro x w' ⟨hat, hb', -, -, -, -, henv, hres⟩
  exact ⟨henv.1.1, henv.1.2, hat, hb', hres⟩

end Commonware.Proofs.PagedSealed

