import Commonware.Proofs.PagedSealed
import Commonware.Proofs.PagedViewLaws

/-!
# The sealed read handle through the buffer laws

`Sealed` (`sealed.rs`) keeps its partial last page as an `IoBuf`, a handle into the memory of
a world. So the bytes of the partial page are read in a world (`partialBytes w s`), and
`Sealed::view`, which borrows them (`AsRef`), is a `wp` fact. The length of the page is a
field (`IoBuf::len`), so `Wf` and the offsets need no world. No buffer definition or buffer
operation is unfolded here.

```text
 logical bytes   [ full page 0 | ... | full page n-1 | partial page                     ]
                   on the blob                          partialBytes w s, partialLen s bytes
 tail_offset     = size - partialLen s
```

Every read method of `Sealed` builds the view and calls the method of the same name of
`View`. Here each is a rule: whatever the `View` method on `viewOf w s` guarantees in `w`, the
`Sealed` method guarantees. The premise `Bufs w (partialHandles s ++ hs)` says the partial
page is a valid handle in `w`. Other tasks may hold clones of it, and `Rely` keeps its bytes.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedSealed.Laws

open Commonware Commonware.Buf
open Commonware.Proofs.PagedRead (usz toNat_toUInt64 usize_toU64 u64_sub_eq u64_sub_panic
  index_full)
open Commonware.Proofs.PagedSealed (pageSize)
open Commonware.Proofs.PagedView.Laws (ViewInv tailBytes tailRange lastChunkStart)
open commonware_runtime.iobuf.buf (IoBuf)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.sealed (Sealed SealedInner)
open commonware_runtime.utils.buffer.paged.view (View Tail)

variable {B : Type}

/-! ## The partial page -/

/-- The length of the partial last page, zero when there is none. -/
def partialLen (s : Sealed B) : Nat :=
  match s.inner.val.partial_page with
  | none => 0
  | some p => blen p

/-- The buffer handles the handle holds: its partial page, when there is one. -/
def partialHandles (s : Sealed B) : List Handle :=
  match s.inner.val.partial_page with
  | none => []
  | some p => [.buf p]

/-- The bytes of the partial last page in `w`, empty when there is none. -/
def partialBytes (w : World) (s : Sealed B) : Array U8 :=
  match s.inner.val.partial_page with
  | none => #[]
  | some p => (view w (.buf p)).getD #[]

/-- The bytes of a valid partial page are `partialLen` bytes. -/
theorem partialBytes_size {w : World} {hs : List Handle} {s : Sealed B}
    (hb : Bufs w (partialHandles s ++ hs)) : (partialBytes w s).size = partialLen s := by
  unfold partialBytes partialLen
  unfold partialHandles at hb
  split
  · rfl
  · rename_i p hp
    rw [hp] at hb
    obtain ⟨a, ha, hsz⟩ := buf_view hb
    rw [ha]
    exact hsz

/-- What other tasks may do while we hold the partial page and `hs` keeps its bytes. -/
theorem partialBytes_rely {w w' : World} {hs : List Handle} {s : Sealed B}
    (hb : Bufs w (partialHandles s ++ hs)) (hr : Rely (partialHandles s ++ hs) w w') :
    Bufs w' (partialHandles s ++ hs) ∧ partialBytes w' s = partialBytes w s := by
  obtain ⟨hb', hu⟩ := Buf.rely hb hr
  refine ⟨hb', ?_⟩
  unfold partialBytes
  unfold partialHandles at hu
  split
  · rfl
  · rename_i p hp
    rw [hp] at hu
    rw [hu (.buf p) (by simp)]

/-- What the parts given to `Sealed::new` must satisfy: a partial page is not empty and has
`size % page_size` bytes, and without one the size is a whole number of pages. -/
structure Wf (s : Sealed B) : Prop where
  page : 0 < pageSize s
  tail : match s.inner.val.partial_page with
    | none => s.inner.val.size.toNat % pageSize s = 0
    | some p => 0 < blen p ∧ blen p = s.inner.val.size.toNat % pageSize s

/-- The partial page is shorter than a page and inside the size. -/
theorem Wf.tail_lt {s : Sealed B} (h : Wf s) :
    partialLen s = s.inner.val.size.toNat % pageSize s := by
  have ht := h.tail
  unfold partialLen
  cases hp : s.inner.val.partial_page with
  | none => rw [hp] at ht; simpa using ht.symm
  | some p => rw [hp] at ht; exact ht.2

theorem Wf.tail_le {s : Sealed B} (h : Wf s) : partialLen s ≤ s.inner.val.size.toNat := by
  rw [h.tail_lt]
  exact Nat.mod_le _ _

/-- `Wf` is satisfiable: an empty handle, for a cache with a positive page size. `Wf` reads
no count cell, so the two `Arc`s are any. -/
theorem wf_empty (blob : Std.Arc B) (cr : cache.CacheRef) (id : U64) (c : Sync.Atomic Usize)
    (hp : 0 < (PagedRead.pageSizeOf cr).val.toNat) : Wf ⟨⟨⟨blob, 0, none, cr, id⟩, c⟩⟩ :=
  ⟨hp, Nat.zero_mod _⟩

/-- `Wf` is satisfiable: a handle that is one partial page, any `IoBuf` shorter than a page. -/
theorem wf_partial (blob : Std.Arc B) (cr : cache.CacheRef) (id : U64) (c : Sync.Atomic Usize)
    (p : IoBuf) (h0 : 0 < blen p) (hlt : blen p < (PagedRead.pageSizeOf cr).val.toNat) :
    Wf ⟨⟨⟨blob, (blen p).toUInt64, some p, cr, id⟩, c⟩⟩ := by
  have hps := (PagedRead.pageSizeOf cr).val.toNat_lt
  refine ⟨by show 0 < (PagedRead.pageSizeOf cr).val.toNat; omega, h0, ?_⟩
  show blen p = (blen p).toUInt64.toNat % (PagedRead.pageSizeOf cr).val.toNat
  rw [toNat_toUInt64 (by omega), Nat.mod_eq_of_lt hlt]

/-- The length of the partial page as `partial_offset` and `replay` compute it. It reads only
the length field of the page. -/
theorem partial_len_bind {β : Type} (s : Sealed B) (f : IoBuf → M U64)
    (hf : ∀ p, f p = pure (usz (blen p)).val) (k : U64 → M β) :
    (do
      let o ← core.option.Option.as_ref s.inner.val.partial_page
      let v ← core.option.Option.map_or o (0 : U64) f
      k v) = k (partialLen s).toUInt64 := by
  unfold partialLen
  cases s.inner.val.partial_page with
  | none => rfl
  | some p =>
    simp only [core.option.Option.as_ref, pure_bind, core.option.Option.map_or_eq, hf]
    rfl

theorem closure_len (p : IoBuf) :
    Sealed.partial_offset.closure_0 (B := B) p = pure (usz (blen p)).val := by
  simp only [Sealed.partial_offset.closure_0, buf_len'_eq, pure_bind, usize_toU64]
  rfl

/-- `partial_offset`: the logical offset at which the partial-page bytes begin, `size` when
there is no partial page. It reads only the length field of the page, so it is an equation.
It panics only when the partial page is longer than the size, which `Wf` excludes. -/
theorem partial_offset_eq (s : Sealed B) (h : partialLen s ≤ s.inner.val.size.toNat) :
    Sealed.partial_offset s = pure (s.inner.val.size.toNat - partialLen s).toUInt64 := by
  unfold Sealed.partial_offset
  have hl := s.inner.val.size.toNat_lt
  simp only [pure_bind]
  rw [partial_len_bind s _ closure_len]
  rw [u64_sub_eq (by rw [toNat_toUInt64 (by omega)]; exact h), toNat_toUInt64 (by omega)]
  simp only [pure_bind]

/-- `partial_offset` panics when the partial page is longer than the size. -/
theorem partial_offset_panic (s : Sealed B) (hs : partialLen s < 2 ^ 64)
    (h : s.inner.val.size.toNat < partialLen s) : Sealed.partial_offset s = M.panic := by
  unfold Sealed.partial_offset
  simp only [pure_bind]
  rw [partial_len_bind s _ closure_len]
  rw [u64_sub_panic (by rw [toNat_toUInt64 hs]; exact h)]
  rfl

/-! ## The view -/

/-- The view a sealed handle reads through in `w`: the bytes of the partial page are the
tail, and it starts where the full pages end. -/
def viewOf (w : World) (s : Sealed B) : View B :=
  ⟨s.inner.val.blob, s.inner.val.cache_ref, s.inner.val.id, s.inner.val.size,
    (s.inner.val.size.toNat - partialLen s).toUInt64, Tail.Sealed (partialBytes w s)⟩

/--
`Sealed::view` returns `viewOf w s`.

Premises: the partial page is valid in `w`, `h` (it is not longer than the size, else
`partial_offset` panics: `partial_offset_panic`).
Outcomes. A `wp` fact: the call borrows the bytes of the partial page.
- ok: `viewOf w s` with the world unchanged.
- panic, crash, div: none.
-/
theorem view_spec {w : World} {hs : List Handle} (s : Sealed B)
    (hb : Bufs w (partialHandles s ++ hs)) (h : partialLen s ≤ s.inner.val.size.toNat) :
    wp (Sealed.view s) { ok := fun v w' => w' = w ∧ v = viewOf w s } w := by
  unfold Sealed.view
  have hq : @Commonware.Std.QuietDrop (Array U8) core.marker.Destruct.none :=
    @Commonware.Std.QuietDrop.mk _ core.marker.Destruct.none fun _ => rfl
  simp only [pure_bind, partial_offset_eq s h, core.option.Option.as_ref, index_full]
  unfold viewOf partialBytes
  unfold partialHandles at hb
  revert hb
  cases s.inner.val.partial_page with
  | none =>
    intro _
    simp only [core.option.Option.map_or_eq, pure_bind]
    rw [wp_pure]
    exact ⟨rfl, rfl⟩
  | some p =>
    intro hb
    simp only [core.option.Option.map_or_eq, Sealed.view.closure_0, bind_assoc]
    refine PagedTip.Laws.wp_seq' (buf_as_ref hb) ?_
    rintro a w' ⟨rfl, ha⟩
    simp only [pure_bind]
    rw [wp_pure, ha]
    exact ⟨rfl, rfl⟩

/-- A method that builds the view and then runs `k` guarantees what `k` on `viewOf w s`
guarantees in `w`. Premises: as for `view_spec`. -/
theorem view_bind {α : Type} {w : World} {hs : List Handle} (s : Sealed B)
    (hb : Bufs w (partialHandles s ++ hs)) (h : partialLen s ≤ s.inner.val.size.toNat)
    (k : View B → M α) (Q : Post α) (hk : wp (k (viewOf w s)) Q w) :
    wp (Sealed.view s >>= k) Q w :=
  PagedTip.Laws.wp_seq' (view_spec s hb h) (fun _ _ ⟨hw, hv⟩ => by rw [hw, hv]; exact hk)

/-- `view_bind` under cleanups `cs` of the caller: building the view does not panic, so they
never run. Premises: as for `view_spec`. -/
theorem view_bind_unwinding {α : Type} {w : World} {hs : List Handle} (s : Sealed B)
    (hb : Bufs w (partialHandles s ++ hs)) (h : partialLen s ≤ s.inner.val.size.toNat)
    (cs : List (M Unit)) (k : View B → M α) (Q : Post α) (hk : wp (k (viewOf w s)) Q w) :
    wp (M.unwinding cs (Sealed.view s) >>= k) Q w :=
  PagedTip.Laws.wp_seq' (M.wp_unwinding _ _ _ _ (fun h => h) (view_spec s hb h))
    (fun _ _ ⟨hw, hv⟩ => by rw [hw, hv]; exact hk)

/-- The view of a well formed handle satisfies the view invariant in `w` when its partial
page is valid there. -/
theorem viewInv_viewOf {w : World} {hs : List Handle} {s : Sealed B} (h : Wf s)
    (hb : Bufs w (partialHandles s ++ hs)) : ViewInv w [] (viewOf w s) := by
  have hle := h.tail_le
  have hsz := s.inner.val.size.toNat_lt
  have hp := partialBytes_size hb
  refine ⟨?_, ?_⟩
  · show (partialBytes w s).size < 2 ^ 64
    omega
  · show (s.inner.val.size.toNat - partialLen s).toUInt64.toNat + (partialBytes w s).size =
      s.inner.val.size.toNat
    rw [toNat_toUInt64 (by omega)]
    omega

/-! ## The read methods are the methods of the view -/

section reads

variable [commonware_runtime.Blob B]

/-- `Sealed::read_at` guarantees what `View::read_at` on `viewOf w s` guarantees in `w`.
Premises: as for `view_spec`. -/
theorem read_at_rule {w : World} {hs : List Handle} (s : Sealed B)
    (offset : U64) (len : Usize) (hb : Bufs w (partialHandles s ++ hs))
    (h : partialLen s ≤ s.inner.val.size.toNat) {Q : Post _}
    (hv : wp (do let fut ← View.read_at (viewOf w s) offset len; Future.await fut) Q w) :
    wp (do let fut ← Sealed.read_at s offset len; Future.await fut) Q w := by
  unfold Sealed.read_at Sealed.read_at.closure_0
  simp only [pure_bind, wp_await]
  refine view_bind s hb h _ Q ?_
  simpa only [bind_pure, PagedSealed.pair_eta] using hv

/-- `Sealed::read_into` guarantees what `View::read_into` on `viewOf w s` guarantees in `w`.
Premises: as for `view_spec`. -/
theorem read_into_rule {w : World} {hs : List Handle} (s : Sealed B)
    (buf : Array U8) (offset : U64) (hb : Bufs w (partialHandles s ++ hs))
    (h : partialLen s ≤ s.inner.val.size.toNat) {Q : Post _}
    (hv : wp (do let fut ← View.read_into (viewOf w s) buf offset; Future.await fut) Q w) :
    wp (do let fut ← Sealed.read_into s buf offset; Future.await fut) Q w := by
  unfold Sealed.read_into Sealed.read_into.closure_0
  simp only [pure_bind, wp_await]
  refine view_bind s hb h _ Q ?_
  simpa only [bind_pure, PagedSealed.pair_eta] using hv

/-- `Sealed::read_up_to` guarantees what `View::read_up_to` on `viewOf w s` guarantees in `w`,
for every drop of the buffer argument.
Premises: as for `view_spec`. -/
theorem read_up_to_rule {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 commonware_runtime.iobuf.buf.IoBufMut] {w : World}
    {hs : List Handle} (s : Sealed B)
    (offset : U64) (len : Usize) (bufs : Impl1) (hb : Bufs w (partialHandles s ++ hs))
    (h : partialLen s ≤ s.inner.val.size.toNat) {Q : Post _}
    (hv : wp (do let fut ← View.read_up_to (viewOf w s) offset len bufs; Future.await fut) Q w) :
    wp (do let fut ← Sealed.read_up_to s offset len bufs; Future.await fut) Q w := by
  unfold Sealed.read_up_to Sealed.read_up_to.closure_0
  simp only [pure_bind, wp_await, core.mem.drop_glue_if, ite_true, Bool.false_eq_true, ite_false,
    M.unwinding_cons_pure, M.unwinding_nil]
  refine view_bind_unwinding s hb h _ _ Q ?_
  simpa only [bind_pure, PagedSealed.pair_eta] using hv

/-- `Sealed::read_many_into` guarantees what `View::read_many_into` on `viewOf w s` guarantees in
`w`.
Premises: as for `view_spec`. -/
theorem read_many_into_rule {w : World} {hs : List Handle} (s : Sealed B)
    (buf : Array U8) (offsets : Array U64)
    (itemSize : core.num.nonzero.NonZero Usize) (hb : Bufs w (partialHandles s ++ hs))
    (h : partialLen s ≤ s.inner.val.size.toNat) {Q : Post _}
    (hv : wp (do
        let fut ← View.read_many_into (viewOf w s) buf offsets itemSize
        Future.await fut) Q w) :
    wp (do let fut ← Sealed.read_many_into s buf offsets itemSize; Future.await fut) Q w := by
  unfold Sealed.read_many_into Sealed.read_many_into.closure_0
  simp only [pure_bind, wp_await]
  refine view_bind s hb h _ Q ?_
  simpa only [bind_pure, PagedSealed.pair_eta] using hv

/-- `Sealed::read_ranges_into` guarantees what `View::read_ranges_into` on
`viewOf w s` guarantees in `w`.
Premises: as for `view_spec`. -/
theorem read_ranges_into_rule {w : World} {hs : List Handle} (s : Sealed B)
    (buf : Array U8) (ranges : Array (U64 × Usize)) (hb : Bufs w (partialHandles s ++ hs))
    (h : partialLen s ≤ s.inner.val.size.toNat) {Q : Post _}
    (hv : wp (do let fut ← View.read_ranges_into (viewOf w s) buf ranges; Future.await fut) Q w) :
    wp (do let fut ← Sealed.read_ranges_into s buf ranges; Future.await fut) Q w := by
  unfold Sealed.read_ranges_into Sealed.read_ranges_into.closure_0
  simp only [pure_bind, wp_await]
  refine view_bind s hb h _ Q ?_
  simpa only [bind_pure, PagedSealed.pair_eta] using hv

omit [commonware_runtime.Blob B] in
/-- `Sealed::try_read_sync_into` guarantees what `View::try_read_sync_into` on
`viewOf w s` guarantees in `w`.
Premises: as for `view_spec`. -/
theorem try_read_sync_into_rule {w : World} {hs : List Handle} (s : Sealed B)
    (buf : Array U8) (offset : U64) (hb : Bufs w (partialHandles s ++ hs))
    (h : partialLen s ≤ s.inner.val.size.toNat) {Q : Post _}
    (hv : wp (View.try_read_sync_into (viewOf w s) buf offset) Q w) :
    wp (Sealed.try_read_sync_into s buf offset) Q w := by
  unfold Sealed.try_read_sync_into
  refine view_bind s hb h _ Q ?_
  simpa only [bind_pure, PagedSealed.pair_eta] using hv

/-- `Sealed::try_read_many_sync_into` guarantees what `View::try_read_many_sync_into` on
`viewOf w s` guarantees in `w`.
Premises: as for `view_spec`. -/
theorem try_read_many_sync_into_rule {w : World} {hs : List Handle} (s : Sealed B)
    (buf : Array U8) (offsets : Array U64)
    (itemSize : core.num.nonzero.NonZero Usize) (hb : Bufs w (partialHandles s ++ hs))
    (h : partialLen s ≤ s.inner.val.size.toNat) {Q : Post _}
    (hv : wp (View.try_read_many_sync_into (viewOf w s) buf offsets itemSize) Q w) :
    wp (Sealed.try_read_many_sync_into s buf offsets itemSize) Q w := by
  unfold Sealed.try_read_many_sync_into
  refine view_bind s hb h _ Q ?_
  simpa only [bind_pure, PagedSealed.pair_eta] using hv

/-- `Sealed::try_read_ranges_sync_into` guarantees what `View::try_read_ranges_sync_into` on
`viewOf w s` guarantees in `w`.
Premises: as for `view_spec`. -/
theorem try_read_ranges_sync_into_rule {w : World} {hs : List Handle} (s : Sealed B)
    (buf : Array U8) (ranges : Array (U64 × Usize)) (hb : Bufs w (partialHandles s ++ hs))
    (h : partialLen s ≤ s.inner.val.size.toNat) {Q : Post _}
    (hv : wp (View.try_read_ranges_sync_into (viewOf w s) buf ranges) Q w) :
    wp (Sealed.try_read_ranges_sync_into s buf ranges) Q w := by
  unfold Sealed.try_read_ranges_sync_into
  refine view_bind s hb h _ Q ?_
  simpa only [bind_pure, PagedSealed.pair_eta] using hv

/--
`Sealed::read_into` for a range inside the partial last page: it returns `Ok` and the buffer
holds exactly the bytes of the partial page at that range, whatever it held before. No cache
access and no blob read.

Premises: `Wf`, the partial page is valid in `w`, `hbuf` (at most `isize::MAX` bytes, as every
Rust slice), the range lies in `[size - partialLen, size)`.
Outcomes. A `wp` fact: the call borrows the bytes of the partial page.
- ok: `Ok(())` and the bytes of the range. No cell that existed changed, and of the rest of the
  world only the oracle position moved (`Stays []`). The partial page and `hs` stay valid and
  show the same bytes.
- panic, crash, div: none.
-/
theorem read_into_partial {w : World} {hs : List Handle} {s : Sealed B} (h : Wf s)
    (hb : Bufs w (partialHandles s ++ hs)) (buf : Array U8) (offset : U64)
    (hbuf : buf.size ≤ Raw.isizeMax) (hlo : s.inner.val.size.toNat - partialLen s ≤ offset.toNat)
    (hend : offset.toNat + buf.size ≤ s.inner.val.size.toNat) :
    wp (do let fut ← Sealed.read_into s buf offset; Future.await fut)
      { ok := fun r w' => Stays [] w w' ∧ Bufs w' (partialHandles s ++ hs)
          ∧ Unmoved (partialHandles s ++ hs) w w'
          ∧ r = (.Ok (), (partialBytes w s).extract
          (offset.toNat - (s.inner.val.size.toNat - partialLen s))
          (offset.toNat - (s.inner.val.size.toNat - partialLen s) + buf.size)) } w := by
  have hle := h.tail_le
  have hsz := s.inner.val.size.toNat_lt
  have hoff : (viewOf w s).tail_offset.toNat = s.inner.val.size.toNat - partialLen s :=
    toNat_toUInt64 (by omega)
  refine read_into_rule s buf offset hb hle ?_
  have hv := PagedView.Laws.read_into_tail (viewOf w s) (viewInv_viewOf h hb) buf offset hbuf
    (by rw [hoff]; exact hlo) hend (Nat.zero_le _) (lent := [])
  unfold PagedView.Laws.tailRange at hv
  rw [hoff] at hv
  show wp (View.read_into (viewOf w s) buf offset >>= fun fut => Future.await fut) _ w
  unfold View.read_into
  simp only [pure_bind, wp_await]
  refine wp_mono hv (fun r w' ⟨hst, _, _, hr⟩ => ?_) id (fun _ h => h) id
  obtain ⟨hb', hu⟩ :=
    Buf.frame hb (PagedTip.Laws.keeps_of_stays_nil (stays_foot_nil.mpr hst) hb)
  exact ⟨hst, hb', hu, hr⟩

end reads

end Commonware.Proofs.PagedSealed.Laws
