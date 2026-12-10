import Commonware.Proofs.PagedRealClauses
import Commonware.Proofs.PagedSealSpec
import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.PagedSealedBacked

/-!
# `Writer::try_snapshot` and the reads of the sealed handle it returns

`try_snapshot` returns `None` while the write buffer holds a full page that has not been
written. A live writer holds less than one page (`SmallTip`), so the call returns the handle
that `sealed_handle` builds:

```text
 try_snapshot   has_flush_work(false) = false: no full page is buffered
                sealed_handle: the blob's Arc cloned (its count one more), the tip copied into
                a new IoBuf, the cache, Sealed::new (a new Arc)
                the writer is live again: its cells are kept and the blob's count stays alive
 Sealed reads   a range in the partial page reads the frozen copy, as the view of the handle
```

`SealedOf` is what a handle holds of the bytes it was captured with: its size, a partial page
that is valid and shows the bytes after the last whole page, the counts a replay of it asks for,
and a blob that holds the bytes below the partial page (`PagedSealedBacked.lean`). Reads below
the partial page through the page cache are not covered.
-/

namespace Commonware.Proofs.PagedSnapshot

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open commonware_runtime.iobuf.buf (IoBuf)
open Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedClient (Live Recoverable)
open Commonware.Proofs.PagedSealed.Laws (partialHandles partialBytes partialLen Wf)
open Commonware.Proofs.PagedTip (un)

/-- What the sealed handle `x` holds in `w` of the bytes `A` with page size `ps`: a well formed
handle of size `A.size` and page size `ps`, whose partial page is valid and shows the bytes of
`A` after its last whole page, `A` shorter than `2 ^ 63` bytes, as every live writer's, the
counts a replay of it asks for (`ReplayReady`), and a blob that holds the whole pages of `A`
(`BlobHolds`). -/
structure SealedOf (x : Sealed Blob) (ps : Nat) (A : Bytes) (w : World) : Prop where
  wf : Wf x
  bufs : Buf.Bufs w (partialHandles x)
  size : x.inner.val.size.toNat = A.size
  page : PagedSealed.pageSize x = ps
  bytes : partialBytes w x = A.extract (A.size / ps * ps) A.size
  small : A.size < 2 ^ 63
  ready : PagedSealed.ReplayReady x w
  holds : PagedSealed.BlobHolds x A w

section live

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName} {A S : Bytes}

/-- The tip of a live writer holds the bytes after its whole pages. -/
theorem live_tip_eq (h : Live s w nm A S) :
    tipOf w s = A.extract (A.size / psOf s * psOf s) A.size := by
  obtain ⟨g, hi, -, -, hA, -⟩ := h.inv
  have hp : (payload (psOf s) g.f.visible (cpOf s)).size = cpOf s * psOf s :=
    PagedJournal.payload_size (PagedJournal.Inv.vis_size hi)
  rw [← Interface.Paged.Real.live_cp_eq h, ← hA]
  unfold dataOf
  rw [PagedClient.extract_append_right _ _ (by rw [hp]; exact Nat.le_refl _), hp,
    Array.size_append, hp, Nat.sub_self, Nat.add_sub_cancel_left]
  simp

/-- The tip of a live writer starts at its whole pages and ends at its size. -/
theorem live_tip_sum (h : Live s w nm A S) :
    s.buffer.offset.toNat + un s.buffer.len = A.size ∧
      s.buffer.offset.toNat = A.size / psOf s * psOf s := by
  obtain ⟨g, hi, -, -, -, -⟩ := h.inv
  have hsz := Interface.Paged.Real.live_size_eq h
  have hcp := Interface.Paged.Real.live_cp_eq h
  have hoff := hi.shape.tip_off
  have hts := hi.shape.tip_size
  refine ⟨?_, ?_⟩
  · rw [hoff, ← hts, ← hsz]
  · rw [hoff, hcp]

end live

/-! ## Arithmetic of the partial page -/

/-- What remains of a number after its remainder: the whole multiples. -/
theorem sub_mod_eq (n p : Nat) : n - n % p = n / p * p := by
  have h := Nat.mod_add_div n p
  rw [Nat.mul_comm] at h
  omega

/-- A range read out of the bytes after the whole pages is the range of the bytes. -/
theorem extract_tail {A : Bytes} {q off n : Nat} (hq : q ≤ off) (he : off + n ≤ A.size) :
    (A.extract q A.size).extract (off - q) (off - q + n) = A.extract off (off + n) := by
  rw [Array.extract_extract, show q + (off - q) = off by omega,
    show min (q + (off - q + n)) A.size = off + n by omega]

section snapshot

variable {s : Writer Blob Append} {w : World} {nm : BlobName} {A S : Bytes}

/--
`Writer::sealed_handle` of a live writer at its own id: a sealed handle of the writer's bytes,
and the writer is live again with the same bytes.

Premises: `Live s w nm A S`.
Outcomes. Ok: a handle `x` with `SealedOf x (psOf s) A` in the new world, its partial page
valid together with the writer's handles. Outside buffer memory the world is as before
(`Rest`): no I/O. Crash: when the clone of the blob's `Arc` aborts, at a count past
`isize::MAX` in `w` (`CountOver`), with the world outside buffer memory as before. Panic,
divergence: never.
-/
theorem live_sealed_handle (h : Live s w nm A S) :
    wp (Writer_Append.sealed_handle s s.id)
      { ok := fun x w' => PagedTip.Laws.Rest w w' ∧ Live s w' nm A S ∧ SealedOf x (psOf s) A w'
          ∧ Buf.Bufs w' (handles s ++ partialHandles x) ∧ x.blobArc = s.blob
        crash := fun w' => PagedTip.Laws.Rest w w' ∧ PagedSeal.CountOver s.blob w w' } w := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hsh := hi.shape
  have hsm := h.small
  have hb : Buf.Bufs w (handles s) := hsh.tip.bufs
  obtain ⟨hsum, hoff⟩ := live_tip_sum h
  have hlt := h.size_lt
  have hsz : s.buffer.offset.toNat + un s.buffer.len < 2 ^ 64 := by omega
  refine PagedSeal.wp_sealed_handle s s.id (hs := []) hsh hsm hsz
    (by rw [List.append_nil]; exact hb) hi.alive (by rw [List.append_nil]; exact hi.out) _ ?_
    (fun w' hr hc => ⟨hr, hc⟩)
  intro x w' hblob hsize hcache hid hnone hsome hready hrest hcount hcells hown hff hwv
  -- The writer: its cells are kept and the count of its blob stays alive.
  have hk : Buf.Keeps (Buf.foot w (handles s)) w w' :=
    ⟨hcells.1, fun c hc => hcells.2 c (Buf.foot_lt hb c hc) fun hm => by
      rw [List.mem_singleton] at hm
      exact hi.out (hm ▸ hc)⟩
  have hcnt : CountKept s w w' := fun ha ho => by
    obtain ⟨n, l, hn, h1⟩ := ha
    obtain ⟨hle, hn'⟩ := hcount n l hn
    refine ⟨⟨Std.Count.up n, l, hn', by rw [Std.Count.up_toNat hle]; omega⟩, ?_⟩
    rw [Buf.foot_keeps hb hk]
    exact ho
  have hlive : Live s w' nm A S := by
    refine ⟨⟨g, hi.frame hk (held_rest hi.held hrest) (syncRel_rest hi.rel hrest) hcnt, hnm,
      hfull, ?_, hS⟩, h.small, h.fits⟩
    unfold dataOf
    rw [(hi.shape.frame hk).2]
    exact hA
  -- The handle: its fields and its partial page.
  have hbx : Buf.Bufs w' (partialHandles x) :=
    PagedTip.Laws.forget_all (Buf.perm hready.bufs List.perm_append_comm)
  have hps := hsh.ps_pos
  have hpage : PagedSealed.pageSize x = psOf s := by
    unfold PagedSealed.pageSize psOf
    rw [hcache]
    rfl
  have hsize' : x.inner.val.size.toNat = A.size := by
    rw [hsize, PagedTip.size_toNat _ hsz, hsum]
  have hlen := hsh.tip_size
  have hts := Interface.Paged.Real.live_tip_size h
  have htip := live_tip_eq h
  have hjoint : Buf.Bufs w' (handles s ++ partialHandles x) :=
    Buf.perm hready.bufs (by rw [List.append_nil]; exact List.perm_append_comm)
  -- The counts a replay asks for, and the blob, which holds the writer's whole pages.
  have hrr := PagedSealed.replayReady_of_ready hready
  have hholds : Wf x → PagedSealed.BlobHolds x A w' := fun hwf =>
    PagedSealed.live_blobHolds h hrest hblob hpage
      ((PagedSealed.fullPages_of hwf hsize' hpage).trans (Interface.Paged.Real.live_cp_eq h).symm)
  refine ⟨hrest, hlive, ?_, hjoint, hblob⟩
  by_cases h0 : un s.buffer.len = 0
  · have hpn := hnone h0
    have hmod : A.size % psOf s = 0 := by rw [← hts, hlen, h0]
    have hwf : Wf x := by
      refine ⟨by rw [hpage]; exact hps, ?_⟩
      simp only [hpn]
      rw [hsize', hpage]
      exact hmod
    refine ⟨hwf, hbx, hsize', hpage, ?_, hlt, hrr, hholds hwf⟩
    unfold partialBytes
    simp only [hpn]
    rw [← htip]
    exact (Array.eq_empty_of_size_eq_zero (by rw [hts, hmod])).symm
  · obtain ⟨b, hpb, hvb⟩ := hsome h0
    have hph : partialHandles x = [.buf b] := by
      unfold partialHandles
      rw [hpb]
    rw [hph] at hbx
    obtain ⟨a, ha, hasz⟩ := Buf.buf_view hbx
    rw [hvb] at ha
    cases ha
    have hwf : Wf x := by
      refine ⟨by rw [hpage]; exact hps, ?_⟩
      simp only [hpb]
      rw [hsize', hpage, ← hts, ← hasz, hlen]
      exact ⟨Nat.pos_of_ne_zero h0, rfl⟩
    refine ⟨hwf, by rw [hph]; exact hbx, hsize', hpage, ?_, hlt, hrr, hholds hwf⟩
    unfold partialBytes
    simp only [hpb, hvb, Option.getD_some]
    exact htip

/--
`Writer::try_snapshot` of a live writer: `Some` sealed handle of the writer's bytes, and the
writer is live again with the same bytes. No full page is buffered, so `has_flush_work(false)` is
false and the call is `sealed_handle`.

Premises and outcomes: those of `live_sealed_handle`, with `some x` for the handle.
-/
theorem live_try_snapshot (h : Live s w nm A S) :
    wp (Writer_Append.try_snapshot s)
      { ok := fun r w' => PagedTip.Laws.Rest w w' ∧ Live s w' nm A S ∧
          ∃ x, r = some x ∧ SealedOf x (psOf s) A w' ∧
            Buf.Bufs w' (handles s ++ partialHandles x) ∧ x.blobArc = s.blob
        crash := fun w' => PagedTip.Laws.Rest w w' ∧ PagedSeal.CountOver s.blob w w' } w := by
  obtain ⟨g, hi, -, -, -, -⟩ := h.inv
  unfold Writer_Append.try_snapshot
  simp only [has_flush_work_eq s false hi.shape.ps_pos, workB_small hi.shape h.small false,
    Bool.false_and, pure_bind, Bool.false_eq_true, ite_false]
  rw [wp_bind]
  refine wp_mono (live_sealed_handle h) ?_ id (fun _ h => h) id
  rintro x w' ⟨hr, hl, hso, hj, hxb⟩
  simp only [Post.bind_ok, wp_pure]
  exact ⟨hr, hl, x, rfl, hso, hj, hxb⟩

/-- `flush_internal(false, _)` of a writer with less than a page buffered has no work: it returns
`Ok(false)` and the same writer, without I/O. -/
theorem flush_none_partial (s : Writer Blob Append) (hs : Shape s w) (hsm : SmallTip s)
    (sync : Bool) {lent : List (Writer Blob Append → M Unit)} :
    Writer.flush_internal.closure_0 s false sync lent = M.onDrops [] (pure (.Ok false, s)) := by
  unfold Writer.flush_internal.closure_0
  simp only [M.onDrops_pure_bind, has_flush_work_eq s false hs.ps_pos, workB_small hs hsm false,
    Bool.false_and, pure_bind, Bool.false_eq_true, ite_false, M.unwinding_pure]

/--
`Writer::snapshot` of a live writer: Ok with the writer and a sealed handle of its bytes, and
the writer is live again with the same bytes. No full page is buffered, so the flush has no work
and the call is `sealed_handle`.

Premises: `Live s w nm A S`.
Outcomes. Ok: `Ok (s, x)` with `SealedOf x (psOf s) A` in the new world, outside buffer memory
the world as before (`Rest`). Err: never. Crash: as `live_sealed_handle`. Panic, divergence:
never.
-/
theorem live_snapshot (h : Live s w nm A S) :
    wp (Writer_Append.snapshot.closure_0 s)
      { ok := fun r w' => PagedTip.Laws.Rest w w' ∧ ∃ x, r = .Ok (s, x) ∧
          Live s w' nm A S ∧ SealedOf x (psOf s) A w' ∧
          Buf.Bufs w' (handles s ++ partialHandles x) ∧ x.blobArc = s.blob
        crash := fun w' => PagedTip.Laws.Rest w w' ∧ PagedSeal.CountOver s.blob w w' } w := by
  obtain ⟨g, hi, -, -, -, -⟩ := h.inv
  unfold Writer_Append.snapshot.closure_0
  simp only [Writer.flush_internal, pure_bind, Future.await,
    flush_none_partial s hi.shape h.small, core.ops.try_trait.Try.branch, M.unwinding_pure]
  rw [wp_bind, wp_onDrops, wp_pure]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_onDrops, wp_pure]
  simp only [Post.bind_ok, pure_bind, M.unwinding_pure]
  -- `sealed_handle` does not panic, so the drop of the writer on its unwind edge never runs.
  rw [wp_bind]
  refine M.wp_unwinding_of_noPanic _ _ _ _
    (wp_mono (live_sealed_handle h) ?_ id (fun _ h => h) id)
  rintro x w' ⟨hr, hl, hso, hj, hxb⟩
  simp only [Post.bind_ok, wp_pure]
  exact ⟨hr, x, rfl, hl, hso, hj, hxb⟩

end snapshot

/-! ## The reads of a sealed handle in its partial page -/

section sealed

variable {x : Sealed Blob} {ps : Nat} {A : Bytes} {w : World}

/-- The partial page of a handle that holds `A` starts at the last whole page of `A`. -/
theorem SealedOf.start (h : SealedOf x ps A w) :
    x.inner.val.size.toNat - partialLen x = A.size / ps * ps := by
  rw [h.wf.tail_lt, h.size, h.page]
  exact sub_mod_eq _ _

/-- A step that keeps the cells of the partial page, the counts a replay asks for and the blob
keeps what a handle holds. -/
theorem SealedOf.of_keeps (h : SealedOf x ps A w) {w' : World}
    (hk : Buf.Keeps (Buf.foot w (partialHandles x)) w w') (hr : PagedSealed.ReplayReady x w')
    (hh : PagedSealed.BlobHolds x A w') : SealedOf x ps A w' := by
  obtain ⟨hb', hu⟩ := Buf.frame h.bufs hk
  refine ⟨h.wf, hb', h.size, h.page, ?_, h.small, hr, hh⟩
  rw [← h.bytes]
  unfold partialBytes
  unfold partialHandles at hu
  split
  · rfl
  · rename_i p hp
    rw [hp] at hu
    rw [hu (.buf p) (by simp)]

/-- A step after which the partial page is valid and shows the same bytes, the counts a replay
asks for hold and the blob holds the whole pages keeps what a handle holds. -/
theorem SealedOf.of_unmoved (h : SealedOf x ps A w) {w' : World}
    (hb : Buf.Bufs w' (partialHandles x)) (hu : Buf.Unmoved (partialHandles x) w w')
    (hr : PagedSealed.ReplayReady x w') (hh : PagedSealed.BlobHolds x A w') :
    SealedOf x ps A w' := by
  refine ⟨h.wf, hb, h.size, h.page, ?_, h.small, hr, hh⟩
  rw [← h.bytes]
  unfold partialBytes
  unfold partialHandles at hu
  split
  · rfl
  · rename_i p hp
    rw [hp] at hu
    rw [hu (.buf p) (by simp)]

/-- A step that changes no cell that existed keeps what a handle holds. -/
theorem SealedOf.of_stays (h : SealedOf x ps A w) {w' : World} (hst : Buf.Stays [] w w') :
    SealedOf x ps A w' :=
  h.of_keeps (PagedTip.Laws.keeps_of_stays_nil (Buf.stays_foot_nil.mpr hst) h.bufs)
    (h.ready.of_stays hst) (h.holds.of_stays hst)

/-- What a handle holds does not read the oracle. -/
theorem SealedOf.withTape (h : SealedOf x ps A w) (τ : Nat → Nat) :
    SealedOf x ps A (w.withTape τ) :=
  h.of_keeps (Buf.keeps_of_cells rfl) (h.ready.withTape τ) (h.holds.withTape τ)

/-- `Sealed::size` returns the size field. -/
theorem sealed_size_eq (x : Sealed Blob) : Sealed.size x = pure x.inner.val.size := by
  unfold Sealed.size
  simp

/--
`Sealed::read_into` of a range in the partial page of a handle that holds `A`: Ok and the
bytes of `A` at the range. No cell that existed changed (`Stays []`), and the handle still
holds `A`.

Premises: `SealedOf x ps A w`, the range starts at or after the last whole page of `A` and
ends at or before its end. Outcomes: ok as above. Err, panic, crash, divergence: never.
-/
theorem sealed_read_into (h : SealedOf x ps A w) (buf : Array U8) (off : U64)
    (hlo : A.size / ps * ps ≤ off.toNat) (hhi : off.toNat + buf.size ≤ A.size) :
    wp (do let fut ← Sealed.read_into x buf off; Future.await fut)
      { ok := fun r w' => Buf.Stays [] w w' ∧ SealedOf x ps A w' ∧
          r = (.Ok (), A.extract off.toNat (off.toNat + buf.size)) } w := by
  have hq := h.start
  have hsm := h.small
  refine wp_mono (PagedSealed.Laws.read_into_partial h.wf (hs := [])
    (by rw [List.append_nil]; exact h.bufs) buf off (by unfold Raw.isizeMax; omega)
    (by rw [hq]; exact hlo) (by rw [h.size]; exact hhi)) ?_ id (fun _ h => h) id
  rintro r w' ⟨hst, -, -, hr⟩
  refine ⟨hst, h.of_stays hst, ?_⟩
  rw [hr, hq, h.bytes, extract_tail hlo hhi]

/--
`Sealed::try_read_sync_into` of a range in the partial page of a handle that holds `A`: true
and the bytes of `A` at the range. No cell that existed changed, and the handle still holds `A`.

Premises: as `sealed_read_into`. Outcomes: ok as above. Panic, crash, divergence: never.
-/
theorem sealed_try_read (h : SealedOf x ps A w) (buf : Array U8) (off : U64)
    (hlo : A.size / ps * ps ≤ off.toNat) (hhi : off.toNat + buf.size ≤ A.size) :
    wp (Sealed.try_read_sync_into x buf off)
      { ok := fun r w' => Buf.Stays [] w w' ∧ SealedOf x ps A w' ∧
          r = (true, A.extract off.toNat (off.toNat + buf.size)) } w := by
  have hq := h.start
  have hsm := h.small
  have hle := h.wf.tail_le
  have hsz := x.inner.val.size.toNat_lt
  have hb0 : Buf.Bufs w (partialHandles x ++ []) := by rw [List.append_nil]; exact h.bufs
  have hoff : (PagedSealed.Laws.viewOf w x).tail_offset.toNat =
      x.inner.val.size.toNat - partialLen x := PagedRead.toNat_toUInt64 (by omega)
  refine PagedSealed.Laws.try_read_sync_into_rule x buf off hb0 hle ?_
  refine wp_mono (PagedView.Laws.try_read_sync_tail (PagedSealed.Laws.viewOf w x)
    (PagedSealed.Laws.viewInv_viewOf h.wf hb0) buf off (by unfold Raw.isizeMax; omega)
    (by rw [hoff, hq]; exact hlo) (by show _ ≤ x.inner.val.size.toNat; rw [h.size]; exact hhi)
    (Nat.zero_le _)) ?_ id (fun _ h => h) id
  rintro r w' ⟨hst, -, -, hr⟩
  refine ⟨hst, h.of_stays hst, ?_⟩
  rw [hr]
  unfold PagedView.Laws.tailRange
  rw [hoff, hq]
  show (true, (partialBytes w x).extract _ _) = _
  rw [h.bytes, extract_tail hlo hhi]

/--
`Sealed::read_at` of at least one byte in the partial page of a handle that holds `A`: Ok with a
buffer list that holds the bytes of `A` at the range (`Interface.Buf.Holds`). No cell that
existed changed: the call writes only into the memory it allocates, and the handle still holds
`A`.

Premises: as `sealed_read_into`, for `len` bytes with `0 < len`. Outcomes: ok as above. Err,
panic, crash, divergence: never.
-/
theorem sealed_read_at (h : SealedOf x ps A w) (off : U64) (len : Usize)
    (hlen : 0 < len.val.toNat) (hlo : A.size / ps * ps ≤ off.toNat)
    (hhi : off.toNat + len.val.toNat ≤ A.size) :
    wp (do let fut ← Sealed.read_at x off len; Future.await fut)
      { ok := fun r w' => Buf.Stays [] w w' ∧ SealedOf x ps A w' ∧ ∃ bs, r = .Ok bs ∧
          Interface.Buf.Holds bs (A.extract off.toNat (off.toNat + len.val.toNat)) w' } w := by
  have hq := h.start
  have hsm := h.small
  have hle := h.wf.tail_le
  have hsz := x.inner.val.size.toNat_lt
  have hb0 : Buf.Bufs w (partialHandles x ++ []) := by rw [List.append_nil]; exact h.bufs
  have hoff : (PagedSealed.Laws.viewOf w x).tail_offset.toNat =
      x.inner.val.size.toNat - partialLen x := PagedRead.toNat_toUInt64 (by omega)
  refine PagedSealed.Laws.read_at_rule x off len hb0 hle ?_
  have hv := PagedView.Laws.read_at_tail (PagedSealed.Laws.viewOf w x)
    (PagedSealed.Laws.viewInv_viewOf h.wf hb0) (Buf.bufs_nil w) off len hlen
    (by unfold PagedTip.un; omega) (by rw [hoff, hq]; exact hlo)
    (by show _ ≤ x.inner.val.size.toNat; rw [h.size]; exact hhi) (Nat.zero_le _)
  unfold view.View.read_at
  simp only [pure_bind, wp_await]
  refine wp_mono hv ?_ id (fun _ h => h) id
  rintro r w' ⟨bs, rfl, -, -, hh, -, -, hst⟩
  refine ⟨hst, h.of_stays hst, bs, rfl, ?_⟩
  unfold PagedView.Laws.tailRange at hh
  rw [hoff, hq] at hh
  have he : (partialBytes w x).extract (off.toNat - A.size / ps * ps)
      (off.toNat - A.size / ps * ps + len.val.toNat) =
      A.extract off.toNat (off.toNat + len.val.toNat) := by
    rw [h.bytes, extract_tail hlo hhi]
  exact he ▸ hh

/--
`Sealed::read_at` of a range that is not empty and ends past the bytes `A` of a handle: `Err` with
`BlobInsufficientLength`, or `OffsetOverflow` when the end overflows `u64`, before any buffer or
read: the world is as before.

Premises: `SealedOf x ps A w`, `0 < len`, `A.size < off + len`. Outcomes: ok as above. Panic, crash,
divergence: never.
-/
theorem sealed_read_at_past (h : SealedOf x ps A w) (off : U64) (len : Usize)
    (hlen : 0 < len.val.toNat) (hpast : A.size < off.toNat + len.val.toNat) :
    wp (do let fut ← Sealed.read_at x off len; Future.await fut)
      { ok := fun r w' => w' = w ∧ r = .Err (if off.toNat + len.val.toNat < 2 ^ 64 then
          commonware_runtime.Error.BlobInsufficientLength
        else commonware_runtime.Error.OffsetOverflow) } w := by
  have hle := h.wf.tail_le
  have hb0 : Buf.Bufs w (partialHandles x ++ []) := by rw [List.append_nil]; exact h.bufs
  refine PagedSealed.Laws.read_at_rule x off len hb0 hle ?_
  unfold view.View.read_at
  simp only [pure_bind, wp_await]
  have hpast' : (PagedSealed.Laws.viewOf w x).size.toNat < off.toNat + PagedTip.un len := by
    show x.inner.val.size.toNat < _
    rw [h.size]
    unfold PagedTip.un
    omega
  rw [PagedView.Laws.read_at_past _ off len (by unfold PagedTip.un; omega) hpast', wp_onDrops,
    wp_pure]
  exact ⟨rfl, rfl⟩

/--
`Sealed::read_at` of no byte, at any offset, of a handle that holds `A` ("A zero-length read
succeeds at any offset"): Ok with a buffer list that holds no byte (`Interface.Buf.Holds`). No
cell that existed changed, and the handle still holds `A`.

Premises: `SealedOf x ps A w`, `len = 0`. Outcomes: ok as above. Err, panic, crash, divergence:
never.
-/
theorem sealed_read_at_none (h : SealedOf x ps A w) (off : U64) (len : Usize)
    (h0 : len.val.toNat = 0) :
    wp (do let fut ← Sealed.read_at x off len; Future.await fut)
      { ok := fun r w' => Buf.Stays [] w w' ∧ SealedOf x ps A w' ∧ ∃ bs, r = .Ok bs ∧
          Interface.Buf.Holds bs #[] w' } w := by
  have hb0 : Buf.Bufs w (partialHandles x ++ []) := by rw [List.append_nil]; exact h.bufs
  refine PagedSealed.Laws.read_at_rule x off len hb0 h.wf.tail_le ?_
  unfold view.View.read_at
  simp only [pure_bind, wp_await]
  refine wp_mono (PagedView.Laws.read_at_none _ (Buf.bufs_nil w) off len h0) ?_ id
    (fun _ h => h) id
  rintro r w' ⟨bs, rfl, -, hh, -, -, hst⟩
  exact ⟨hst, h.of_stays hst, bs, rfl, hh⟩

/--
`Sealed::read_into` of an empty buffer, at any offset, of a handle that holds `A` ("An empty
`buf` succeeds at any offset"): Ok and the empty buffer, the world as before.

Premise: `SealedOf x ps A w`. Outcomes: ok as above. Err, panic, crash, divergence: never.
-/
theorem sealed_read_into_none (h : SealedOf x ps A w) (off : U64) :
    wp (do let fut ← Sealed.read_into x #[] off; Future.await fut)
      { ok := fun r w' => Buf.Stays [] w w' ∧ SealedOf x ps A w' ∧ r = (.Ok (), #[]) } w := by
  have hb0 : Buf.Bufs w (partialHandles x ++ []) := by rw [List.append_nil]; exact h.bufs
  refine PagedSealed.Laws.read_into_rule x #[] off hb0 h.wf.tail_le ?_
  unfold view.View.read_into
  simp only [pure_bind, wp_await]
  refine wp_mono (PagedView.Laws.read_into_none _ off) ?_ id (fun _ h => h) id
  rintro r w' ⟨rfl, rfl⟩
  exact ⟨Buf.stays_refl [] _, h, rfl⟩

/--
`Sealed::try_read_sync_into` of an empty buffer, at any offset, of a handle that holds `A`: true
and the empty buffer, the world as before.

Premise: `SealedOf x ps A w`. Outcomes: ok as above. Panic, crash, divergence: never.
-/
theorem sealed_try_read_none (h : SealedOf x ps A w) (off : U64) :
    wp (Sealed.try_read_sync_into x #[] off)
      { ok := fun r w' => Buf.Stays [] w w' ∧ SealedOf x ps A w' ∧ r = (true, #[]) } w := by
  have hb0 : Buf.Bufs w (partialHandles x ++ []) := by rw [List.append_nil]; exact h.bufs
  refine PagedSealed.Laws.try_read_sync_into_rule x #[] off hb0 h.wf.tail_le ?_
  rw [PagedView.try_read_sync_empty _ #[] off rfl, wp_pure]
  exact ⟨Buf.stays_refl [] _, h, rfl⟩

/--
`Sealed::read_up_to` of a handle that holds `A`, into a new buffer of capacity `n` the caller
makes (`IoBufMut::with_capacity`) and that covers the bytes available: "Reads up to `len` bytes
starting at `offset`, but only as many as are available." No cell that existed changed, and the
handle still holds `A`.

Premises: `SealedOf x ps A w`; the read asks for no byte or starts at or after the last whole
page of `A`; the bytes available, `min (A.size - off) len`, are at most `n`, and `n < 2 ^ 63`.
Outcomes: what `UpTo` says. No byte asked or a byte available: Ok with a buffer that holds the
bytes of `A` from `off` on, as many as are available, and their count. A byte asked and none
available: Err `BlobInsufficientLength`. Panic, crash, divergence: never.
-/
theorem sealed_read_up_to_new (h : SealedOf x ps A w) (off : U64) (len n : Usize)
    (hr : len.val.toNat = 0 ∨ A.size / ps * ps ≤ off.toNat)
    (hcap : min (A.size - off.toNat) len.val.toNat ≤ n.val.toNat) (hn : n.val.toNat < 2 ^ 63) :
    wp (do
        let b ← commonware_runtime.iobuf.buf.IoBufMut.with_capacity n
        let fut ← Sealed.read_up_to x off len b
        Future.await fut)
      { ok := fun r w' => Buf.Stays [] w w' ∧ SealedOf x ps A w' ∧
          Interface.Paged.UpTo A off len r w' } w := by
  have hq := h.start
  have hsm := h.small
  have hsz := x.inner.val.size.toNat_lt
  rw [wp_bind]
  refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.with_capacity n (Buf.bufs_nil w))
    (Buf.with_capacity_stays n w)) (Buf.with_capacity_fresh n w)) ?_
    (fun h' => absurd hn h'.1.1) (fun _ h' => h'.1.1) (fun h' => h'.1.1)
  rintro b w1 ⟨⟨⟨hb1, -, hc1, -, -, -⟩, hs1⟩, hf1⟩
  have hs1' : Buf.Stays [] w w1 := Buf.stays_foot_nil.mp hs1
  have hfr1 : ∀ c ∈ Buf.foot w1 [.mut b], w.cells.length ≤ c := fun c hc =>
    (hf1 c hc).resolve_left (by rw [Buf.foot_nil]; exact List.not_mem_nil)
  have h1 := h.of_stays hs1'
  have hb0 : Buf.Bufs w1 (partialHandles x ++ []) := by rw [List.append_nil]; exact h1.bufs
  have hle := h1.wf.tail_le
  simp only [Post.bind_ok]
  refine PagedSealed.Laws.read_up_to_rule x off len b hb0 hle ?_
  unfold view.View.read_up_to
  simp only [pure_bind, wp_await]
  have hoff : (PagedSealed.Laws.viewOf w1 x).tail_offset.toNat =
      x.inner.val.size.toNat - partialLen x := PagedRead.toNat_toUInt64 (by omega)
  have hvs : (PagedSealed.Laws.viewOf w1 x).size.toNat = A.size := h.size
  have hav : PagedView.available (PagedSealed.Laws.viewOf w1 x) off len =
      min (A.size - off.toNat) len.val.toNat := by
    unfold PagedView.available
    rw [hvs]
  have hr' : un len = 0 ∨ (PagedSealed.Laws.viewOf w1 x).size.toNat ≤ off.toNat ∨
      (PagedSealed.Laws.viewOf w1 x).tail_offset.toNat ≤ off.toNat ∧
        PagedView.Laws.lastChunkStart w1 (PagedSealed.Laws.viewOf w1 x).tail ≤
          off.toNat - (PagedSealed.Laws.viewOf w1 x).tail_offset.toNat := by
    rcases hr with h0 | hlo
    · exact Or.inl h0
    · exact Or.inr (Or.inr ⟨by rw [hoff, hq]; exact hlo, Nat.zero_le _⟩)
  refine wp_mono (PagedView.Laws.read_up_to_fits (PagedSealed.Laws.viewOf w1 x)
    (PagedSealed.Laws.viewInv_viewOf h1.wf hb0) off len b b rfl hb1
    (by rw [hav, hc1]; exact hcap) hr') ?_ id (fun _ h => h) id
  rintro r w2 ⟨hst, -, -, hok, herr⟩
  have hs12 : Buf.Stays [] w w2 := PagedView.Laws.stays_fresh_trans hs1' hst hfr1
  refine ⟨hs12, h.of_stays hs12, fun hk => ?_, fun hl hp => herr hl (by rw [hav]; omega)⟩
  have hk' : un len = 0 ∨ 0 < PagedView.available (PagedSealed.Laws.viewOf w1 x) off len := by
    rcases hk with h0 | hlt
    · exact Or.inl h0
    · by_cases h0 : un len = 0
      · exact Or.inl h0
      · right; rw [hav]; unfold un at h0; omega
  obtain ⟨b', rfl, hb', hview⟩ := hok hk'
  have hav64 : min (A.size - off.toNat) len.val.toNat < 2 ^ 64 := by omega
  have hk64 : (PagedTip.uz (PagedView.available (PagedSealed.Laws.viewOf w1 x) off len)).val.toNat
      = min (A.size - off.toNat) len.val.toNat := by
    rw [hav]; exact PagedTip.un_uz _ hav64
  refine ⟨b', _, rfl, hk64, ?_⟩
  have hh := Interface.Buf.holdsMut_of hb' hview
  rw [hk64]
  rw [hav] at hh
  by_cases h0 : len.val.toNat = 0
  · rw [h0, Nat.min_zero] at hh ⊢
    rw [PagedView.Laws.tailRange_zero] at hh
    rw [Nat.add_zero, Array.extract_empty_of_stop_le_start (Nat.le_refl _)]
    exact hh
  have hlo : A.size / ps * ps ≤ off.toNat := hr.resolve_left h0
  have hhi : off.toNat + min (A.size - off.toNat) len.val.toNat ≤ A.size := by omega
  unfold PagedView.Laws.tailRange at hh
  rw [hoff, hq] at hh
  have he : (partialBytes w1 x).extract (off.toNat - A.size / ps * ps)
      (off.toNat - A.size / ps * ps + min (A.size - off.toNat) len.val.toNat) =
      A.extract off.toNat (off.toNat + min (A.size - off.toNat) len.val.toNat) := by
    rw [h1.bytes, extract_tail hlo hhi]
  exact he ▸ hh

/--
`Sealed::read_up_to` of a handle that holds `A`, into a new buffer of capacity `n` that is
less than the bytes available, at any offset: "Panics if `bufs` has less capacity than the
number of bytes read". `IoBufMut::with_capacity n` panics when `n` exceeds `isize::MAX`, and
`read_up_to` otherwise, at the index of the spare capacity.

Premises: `SealedOf x ps A w`, `n < min (A.size - off) len`.
Outcomes: panic, nothing else. No crash or divergence.
-/
theorem sealed_read_up_to_small (h : SealedOf x ps A w) (off : U64) (len n : Usize)
    (hsmall : n.val.toNat < min (A.size - off.toNat) len.val.toNat) :
    wp (do
        let b ← commonware_runtime.iobuf.buf.IoBufMut.with_capacity n
        let fut ← Sealed.read_up_to x off len b
        Future.await fut)
      { ok := fun _ _ => False, panic := True } w := by
  rw [wp_bind]
  refine wp_mono (Buf.wp_and (Buf.with_capacity n (Buf.bufs_nil w))
    (Buf.with_capacity_stays n w)) ?_ (fun _ => trivial) (fun _ h' => h'.1.elim)
    (fun h' => h'.1.elim)
  rintro b w1 ⟨⟨hb1, -, hc1, -, -, -⟩, hs1⟩
  have h1 := h.of_stays (Buf.stays_foot_nil.mp hs1)
  have hb0 : Buf.Bufs w1 (partialHandles x ++ []) := by rw [List.append_nil]; exact h1.bufs
  simp only [Post.bind_ok]
  refine PagedSealed.Laws.read_up_to_rule x off len b hb0 h1.wf.tail_le ?_
  unfold view.View.read_up_to
  simp only [pure_bind, wp_await]
  have hvs : (PagedSealed.Laws.viewOf w1 x).size.toNat = A.size := h.size
  exact PagedView.Laws.read_up_to_small_buffer_panics _ off len b b rfl hb1
    (by unfold PagedView.available; rw [hvs, hc1]; exact hsmall)

end sealed

/-! ## No I/O: every crash predicate is kept -/

/-- A call that, from every oracle, returns having changed no cell that existed and nothing
outside the cells keeps every crash predicate at every world it visits whose disk is well
formed. -/
theorem always_of_stays {α : Type} {m : M α} {w : World} {I : Disk → Prop}
    (hm : ∀ τ, wp m { ok := fun _ w' => Buf.Stays [] (w.withTape τ) w' } (w.withTape τ))
    (hI : CrashSafe I w) : M.Always m (fun u => u.disk.WellFormed → CrashSafe I u) w :=
  fun _ ⟨_, hv⟩ hwfv => M.crashSafe_of_wp
    (Q := { ok := fun _ w' => CrashSafe I w' })
    (fun τ => wp_mono (hm τ)
      (fun _ _ hr => crashSafe_of_stays (w := w.withTape τ) (fun d hd => hI d hd) hr) id
      (fun _ h => h) id)
    (fun _ _ h => h) (fun _ h => h.elim) id id hv hwfv

/-- A death at any point of `Writer::try_snapshot` of a live writer leaves what a death before
it leaves: the call does no I/O. Premise: `Live s w nm A S`, and `I` holds of every crash
state of `w`. -/
theorem live_try_snapshot_always {s : Writer Blob Append} {w : World} {nm : BlobName}
    {A S : Bytes} (h : Live s w nm A S) {I : Disk → Prop} (hI : CrashSafe I w) :
    M.Always (Writer_Append.try_snapshot s) (fun v => v.disk.WellFormed → CrashSafe I v) w :=
  fun _ ⟨_, hv⟩ hwfv => M.crashSafe_of_wp
    (Q := { ok := fun _ w' => CrashSafe I w', crash := fun w' => CrashSafe I w' })
    (fun τ => wp_mono (live_try_snapshot (h.withTape τ))
      (fun _ _ hr => PagedSync.Laws.crashSafe_rest (w := w.withTape τ) (fun d hd => hI d hd)
        hr.1) id
      (fun _ hr => PagedSync.Laws.crashSafe_rest (w := w.withTape τ) (fun d hd => hI d hd)
        hr.1) id)
    (fun _ _ h => h) (fun _ h => h) id id hv hwfv

/-- A death at any point of `Writer::snapshot` of a live writer leaves what a death before it
leaves: the call does no I/O. Premise: `Live s w nm A S`, and `I` holds of every crash state of
`w`. -/
theorem live_snapshot_always {s : Writer Blob Append} {w : World} {nm : BlobName}
    {A S : Bytes} (h : Live s w nm A S) {I : Disk → Prop} (hI : CrashSafe I w) :
    M.Always (Writer_Append.snapshot.closure_0 s) (fun v => v.disk.WellFormed → CrashSafe I v)
      w :=
  fun _ ⟨_, hv⟩ hwfv => M.crashSafe_of_wp
    (Q := { ok := fun _ w' => CrashSafe I w', crash := fun w' => CrashSafe I w' })
    (fun τ => wp_mono (live_snapshot (h.withTape τ))
      (fun _ _ hr => PagedSync.Laws.crashSafe_rest (w := w.withTape τ) (fun d hd => hI d hd)
        hr.1) id
      (fun _ hr => PagedSync.Laws.crashSafe_rest (w := w.withTape τ) (fun d hd => hI d hd)
        hr.1) id)
    (fun _ _ h => h) (fun _ h => h) id id hv hwfv

/-! ## `Writer::seal` of a live writer -/

/-- The end of `Writer::seal` after its sync started: the sealed handle of the writer, whose
panic drops the handle of the sync and the writer, then the drop of the writer. An error of the
start of the sync passes through. -/
def sealTailK (r : RRes (Writer Blob Append × commonware_runtime.utils.handle.Handle Unit)) :
    M PagedSeal.SealRes :=
  match r with
  | .Err e => pure (.Err e)
  | .Ok x => do
    let sealed ← M.unwinding [commonware_runtime.utils.handle.Handle.drop x.2,
        core.mem.drop_glue x.1] (Writer_Append.sealed_handle x.1 x.1.id)
    core.mem.drop_glue x.1
    pure (.Ok (sealed, x.2))

/-- `seal` waits for an earlier sync, then runs `start_sync`, then the end, up to the marks
that only a drop of the future reads. -/
theorem seal_erase (s : Writer Blob Append) :
    (Writer_Append.seal.closure_0 s).erase =
      (Writer.wait_for_sync.closure_0 s >>= fun r => match r with
        | .Err e => pure (.Err e)
        | .Ok s1 => Writer.start_sync.closure_0 s1 >>= sealTailK).erase := by
  rw [PagedSeal.seal_eq, wait_for_sync_writer_eq]
  unfold PagedSeal.sealW waitSyncW
  simp only [M.erase_onDrop, M.erase_bind, bind_assoc]
  congr 1
  funext x
  obtain ⟨r, st⟩ := x
  cases r with
  | Err e => simp only [M.erase_bind, M.erase_pure, bind_assoc, pure_bind]
  | Ok u =>
    simp only [M.erase_bind, M.erase_pure, bind_assoc, pure_bind]
    rw [start_sync_writer_eq]
    unfold startSyncW
    simp only [M.erase_onDrop, M.erase_bind, M.erase_pure, bind_assoc, pure_bind]
    congr 1
    funext y
    obtain ⟨r2, s2⟩ := y
    cases r2 with
    | Err e => simp only [sealTailK, M.erase_bind, M.erase_pure, bind_assoc, pure_bind]
    | Ok v => simp only [sealTailK, M.erase_bind, M.erase_pure, bind_assoc, pure_bind]

/-- A fact about a program carries over to one with the same erasure. -/
theorem wpv_of_erase {α : Type} {m m' : M α} (h : m.erase = m'.erase) {V : World → Prop}
    {Q : Post α} {w : World} (h' : wpv V m' Q w) : wpv V m Q w :=
  ⟨(wp_congr_erase h Q w).mpr h'.1, (M.always_congr_erase h V w).mpr h'.2⟩

section sealing

variable {w : World} {nm : BlobName} {A S : Bytes}

/--
The end of `Writer::seal` for a live writer `s2` whose sync started: `sealed_handle`, then the
drop of the writer, whose `Arc` the sealed handle shares.

Premises: `Live s2 w nm A S`.
Outcomes. Ok: `Ok (x, hd)` with `SealedOf x (psOf s2) A`, outside buffer memory the world as
before (`Rest`). Crash: when the clone of the blob's `Arc` aborts, at a count above
`isize::MAX` in `w` (`CountOver`), with the world outside buffer memory as before. Err, panic,
divergence: never.
-/
theorem live_seal_tail {s2 : Writer Blob Append} {hd : commonware_runtime.utils.handle.Handle Unit}
    (h : Live s2 w nm A S) :
    wp (sealTailK (.Ok (s2, hd)))
      { ok := fun r w' => PagedTip.Laws.Rest w w' ∧ ∃ x, r = .Ok (x, hd) ∧
          SealedOf x (psOf s2) A w'
        crash := fun w' => PagedTip.Laws.Rest w w' ∧ PagedSeal.CountOver s2.blob w w' } w := by
  obtain ⟨g, hi, -, -, -, -⟩ := h.inv
  have hsh := hi.shape
  have hsm := h.small
  have hb : Buf.Bufs w (handles s2 ++ []) := by rw [List.append_nil]; exact hsh.tip.bufs
  obtain ⟨hsum, -⟩ := live_tip_sum h
  have hlt := h.size_lt
  have hsz : s2.buffer.offset.toNat + un s2.buffer.len < 2 ^ 64 := by omega
  refine PagedSeal.wp_seal_tail s2 s2.sync_state hd hsh hsm hsz hb hi.alive
    (by rw [List.append_nil]; exact hi.out) _ ?_ (fun w' hr hc => ⟨hr, hc⟩)
  intro x w' hblob hsize hcache hid hnone hsome hready hrest hcount hcells hsp hu hnew hff hwv
  refine ⟨hrest, x, rfl, ?_⟩
  have hbx : Buf.Bufs w' (partialHandles x) :=
    PagedTip.Laws.forget_all (Buf.perm hready.bufs List.perm_append_comm)
  have hps := hsh.ps_pos
  have hpage : PagedSealed.pageSize x = psOf s2 := by
    unfold PagedSealed.pageSize psOf
    rw [hcache]
    rfl
  have hsize' : x.inner.val.size.toNat = A.size := by
    rw [hsize, PagedTip.size_toNat _ hsz, hsum]
  have hlen := hsh.tip_size
  have hts := Interface.Paged.Real.live_tip_size h
  have htip := live_tip_eq h
  -- The counts a replay asks for, and the blob, which holds the writer's whole pages.
  have hrr := PagedSealed.replayReady_of_ready hready
  have hholds : Wf x → PagedSealed.BlobHolds x A w' := fun hwf =>
    PagedSealed.live_blobHolds h hrest hblob hpage
      ((PagedSealed.fullPages_of hwf hsize' hpage).trans (Interface.Paged.Real.live_cp_eq h).symm)
  by_cases h0 : un s2.buffer.len = 0
  · have hpn := hnone h0
    have hmod : A.size % psOf s2 = 0 := by rw [← hts, hlen, h0]
    have hwf : Wf x := by
      refine ⟨by rw [hpage]; exact hps, ?_⟩
      simp only [hpn]
      rw [hsize', hpage]
      exact hmod
    refine ⟨hwf, hbx, hsize', hpage, ?_, hlt, hrr, hholds hwf⟩
    unfold partialBytes
    simp only [hpn]
    rw [← htip]
    exact (Array.eq_empty_of_size_eq_zero (by rw [hts, hmod])).symm
  · obtain ⟨b, hpb, hvb⟩ := hsome h0
    have hph : partialHandles x = [.buf b] := by
      unfold partialHandles
      rw [hpb]
    rw [hph] at hbx
    obtain ⟨a, ha, hasz⟩ := Buf.buf_view hbx
    rw [hvb] at ha
    cases ha
    have hwf : Wf x := by
      refine ⟨by rw [hpage]; exact hps, ?_⟩
      simp only [hpb]
      rw [hsize', hpage, ← hts, ← hasz, hlen]
      exact ⟨Nat.pos_of_ne_zero h0, rfl⟩
    refine ⟨hwf, by rw [hph]; exact hbx, hsize', hpage, ?_, hlt, hrr, hholds hwf⟩
    unfold partialBytes
    simp only [hpb, hvb, Option.getD_some]
    exact htip

/-- What `Writer::seal` of a live writer leaves: every crash state holds `S`, and an Ok returns
a handle that holds the writer's bytes. -/
def sealPost (s : Writer Blob Append) (nm : BlobName) (A S : Bytes) : Post PagedSeal.SealRes where
  ok r w' := CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) w' ∧
    ∀ x hd, r = .Ok (x, hd) → SealedOf x (psOf s) A w'
  crash w' := CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) w'

/--
`Writer::seal` of a live writer: it waits for a started sync, flushes the tip, starts a sync of
the blob and returns a sealed handle of the writer's bytes. The writer is consumed.

Premises: `Live s w nm A S`.
Outcomes. Ok: `Ok (x, hd)` with `SealedOf x (psOf s) A`. Err: the writer was dropped. Ok, Err
and crash: every crash state holds `S`. Panic, divergence: never. Every visited world whose disk
is well formed: every crash state holds `S`. What the handle `hd` makes durable once awaited is
not stated.
-/
theorem live_seal
    {s : Writer Blob Append} (h : Live s w nm A S) :
    wpv (fun v => v.disk.WellFormed → CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) v)
      (Writer_Append.seal.closure_0 s) (sealPost s nm A S) w := by
  refine wpv_of_erase (seal_erase s) ?_
  have hV : ∀ v, SafeAt (Recoverable s.blob.val.id nm (psOf s) S) v →
      (v.disk.WellFormed → CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) v) :=
    fun _ hv _ => hv.2
  refine wpv_bind_of (wpv_mono (PagedClient.live_wait_for_sync h) (fun _ _ h => h) id
    (fun _ h => h) id hV) ?_ id (fun _ h => h) id
  intro r w1 hr
  cases r with
  | Err e =>
    simp only [wpv_pure]
    exact ⟨⟨hr, fun x hd he => nomatch he⟩, fun _ => hr⟩
  | Ok s1 =>
    obtain ⟨h1, rfl⟩ := hr
    refine wpv_bind_of (wpv_mono (PagedClient.live_start_sync h1) (fun _ _ h => h) id
      (fun _ h => h) id hV) ?_ id (fun _ h => h) id
    intro r2 w2 hr2
    cases r2 with
    | Err e =>
      simp only [sealTailK, wpv_pure]
      exact ⟨⟨hr2, fun x hd he => nomatch he⟩, fun _ => hr2⟩
    | Ok x =>
      obtain ⟨s2, hd⟩ := x
      obtain ⟨h2, hblob2, hcr2⟩ := hr2
      have hps2 : psOf s2 = psOf s := by
        unfold psOf
        rw [hcr2]
      have hsafe2 : CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) w2 := by
        have h0 := h2.safeAt.2
        rw [hblob2, hps2] at h0
        exact h0
      refine ⟨wp_mono (live_seal_tail h2) ?_ id
        (fun w' hr => PagedSync.Laws.crashSafe_rest hsafe2 hr.1) id, ?_⟩
      · rintro r w' ⟨hrest, x, rfl, hso⟩
        refine ⟨PagedSync.Laws.crashSafe_rest hsafe2 hrest, fun x' hd' he => ?_⟩
        cases he
        rw [hps2] at hso
        exact hso
      · exact fun _ ⟨_, hv⟩ hwfv => M.crashSafe_of_wp
          (Q := { ok := fun _ w' => CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) w',
                  crash := fun w' => CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) w' })
          (fun τ => wp_mono (live_seal_tail (h2.withTape τ))
            (fun _ _ hr => PagedSync.Laws.crashSafe_rest (w := w2.withTape τ)
              (fun d hd => hsafe2 d hd) hr.1) id
            (fun _ hr => PagedSync.Laws.crashSafe_rest (w := w2.withTape τ)
              (fun d hd => hsafe2 d hd) hr.1) id)
          (fun _ _ h => h) (fun _ h => h) id id hv hwfv

end sealing

end Commonware.Proofs.PagedSnapshot

/-! ## The clauses of the sealed handle at the generated functions -/

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.PagedSession (validData)
open Commonware.Proofs.PagedSnapshot (SealedOf)
open Commonware.Proofs.PagedInv (handles psOf tipOf)
open Commonware.Proofs.PagedSealed.Laws (partialHandles)

/-- The sealed handle `x` in world `w` stands for `v`: it holds the bytes of `v`, with its page
size (`SealedOf`). Its partial page shows the bytes after the last whole page, the count of its
blob's `Arc` is live and apart from that page, and its blob holds the whole pages, each
validating in full, with only a sync of the blob in flight: what `Sealed::replay` asks of the
handle (`PagedSealed.wp_replay`). -/
def RealSRep (v : SealedView) (x : Sealed Blob) (w : World) : Prop :=
  SealedOf x v.ps v.bytes w

/-- The caller holds the writer `s`, which stands for `a`, and the sealed handle `x`, which
stands for `v`, apart from each other: the writer's buffer handles and the partial page of `x`
are valid together, and both read the same blob. -/
def RealBoth (a : View) (s : Writer Blob Append) (v : SealedView) (x : Sealed Blob)
    (w : World) : Prop :=
  RealRep a s w ∧ RealSRep v x w ∧ Buf.Bufs w (handles s ++ partialHandles x) ∧
    x.blobArc = s.blob

/-- A writer and a sealed handle held apart each stand for their view. -/
theorem both_clause (a : View) (s : Writer Blob Append) (v : SealedView) (x : Sealed Blob)
    (w : World) (h : RealBoth a s v x w) : RealRep a s w ∧ RealSRep v x w :=
  ⟨h.1, h.2.1⟩

/-- `Writer::try_snapshot` of a writer that stands for a view. -/
theorem trySnapshot_clause (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps validData a.name a.ps a.synced) v)
      (realOps.trySnapshot s)
      { ok := fun r w' => (∃ x, r = some x ∧ RealBoth a s ⟨a.ps, a.bytes⟩ x w') ∧
          w'.disk = w.disk ∧ w'.pending = w.pending
        crash := CrashSafe (Keeps validData a.name a.ps a.synced) } w := by
  have hsafe := (rep_clause a s w h).2.2.2
  obtain ⟨hl, hps⟩ := h
  refine ⟨wp_mono (PagedSnapshot.live_try_snapshot hl) ?_ id
    (fun w' hr => PagedSync.Laws.crashSafe_rest hsafe hr.1) id,
    PagedSnapshot.live_try_snapshot_always hl hsafe⟩
  rintro r w' ⟨hr, hl', x, hx, hso, hj, hxb⟩
  exact ⟨⟨x, hx, ⟨hl', hps⟩, hps ▸ hso, hj, hxb⟩, hr.1, hr.2.1⟩

/-- `Writer::snapshot` of a writer that stands for a view. -/
theorem snapshot_clause (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps validData a.name a.ps a.synced) v)
      (call (realOps.snapshot s))
      { ok := fun r w' => (∃ s' x, r = .Ok (s', x) ∧ RealBoth a s' ⟨a.ps, a.bytes⟩ x w') ∧
          w'.disk = w.disk ∧ w'.pending = w.pending
        crash := CrashSafe (Keeps validData a.name a.ps a.synced) } w := by
  have hsafe := (rep_clause a s w h).2.2.2
  obtain ⟨hl, hps⟩ := h
  show wpv _ (Writer_Append.snapshot.closure_0 s) _ w
  refine ⟨wp_mono (PagedSnapshot.live_snapshot hl) ?_ id
    (fun w' hr => PagedSync.Laws.crashSafe_rest hsafe hr.1) id,
    PagedSnapshot.live_snapshot_always hl hsafe⟩
  rintro r w' ⟨hr, x, rfl, hl', hso, hj, hxb⟩
  exact ⟨⟨s, x, rfl, ⟨hl', hps⟩, hps ▸ hso, hj, hxb⟩, hr.1, hr.2.1⟩

/-- `Writer::append` of data that completes no page, next to a sealed handle held apart from
the writer: the handle's partial page is one of the caller's handles that `live_append` spares
and leaves showing the same bytes. -/
theorem appendSealed_clause
    (a : View) (s : Writer Blob Append) (v : SealedView)
    (x : Sealed Blob) (w : World) (data : Array U8) (h : RealBoth a s v x w)
    (hd : a.bytes.size % a.ps + data.size < a.ps) :
    wpv (SafeAt (Keeps validData a.name a.ps a.synced)) (call (realOps.append s data))
      { ok := fun r w' => ∃ s' n, r = .Ok (s', n) ∧ n.toNat = a.bytes.size ∧
          RealBoth (a.step (.append data)) s' v x w' } w := by
  obtain ⟨⟨hl, hps⟩, hx, hb, hxb⟩ := h
  have hpos := live_ps_pos hl
  have hd' : (tipOf w s).size + data.size < psOf s := by
    rw [live_tip_size hl, hps]
    exact hd
  have h := PagedClient.live_append hl data hd' hb
  rw [hps] at h hpos
  show wpv _ (Writer.append.closure_0 s data) _ w
  refine wpv_mono h ?_ id (fun _ h => h) id (fun _ hv => safeAt_keeps hpos hv)
  rintro r w' ⟨n, s', rfl, hn, hblob', hcr, hl', hb', hsp, hu, hrest⟩
  have hbx : Buf.Bufs w' (partialHandles x) := PagedTip.Laws.forget_all hb'
  -- The blob's count stays live: the writer the append returns holds it.
  have halive : x.blobArc.Alive w' := by
    obtain ⟨g', hi', -⟩ := hl'.inv
    rw [hxb, ← hblob']
    exact hi'.alive
  refine ⟨s', n, rfl, hn, ⟨hl', ?_⟩, ?_, hb', hxb.trans hblob'.symm⟩
  · show psOf s' = a.ps
    rw [← hps]
    unfold psOf
    rw [hcr]
  · exact PagedSnapshot.SealedOf.of_unmoved hx hbx hu
      (hx.ready.of_spared (by rw [List.append_nil]; exact hbx) halive hsp) (hx.holds.rest hrest)

/-- `Sealed::size` returns the number of bytes. -/
theorem sealedSize_clause (v : SealedView) (x : Sealed Blob) (w : World) (h : RealSRep v x w) :
    ∃ n, realOps.sealedSize x = pure n ∧ n.toNat = v.bytes.size :=
  ⟨x.inner.val.size, PagedSnapshot.sealed_size_eq x, h.size⟩

/-- `Sealed::read_into` of a range in the page that holds the end of the bytes, or of an empty
buffer at any offset. -/
theorem sealedRead_clause (v : SealedView) (x : Sealed Blob) (w : World) (buf : Array U8)
    (off : U64) (I : Disk → Prop) (h : RealSRep v x w)
    (hr : buf.size = 0 ∨ v.bytes.size / v.ps * v.ps ≤ off.toNat ∧
      off.toNat + buf.size ≤ v.bytes.size)
    (hI : CrashSafe I w) :
    wpv (fun u => u.disk.WellFormed → CrashSafe I u) (call (realOps.sealedReadInto x buf off))
      { ok := fun r w' => r = (.Ok (), v.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          RealSRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  show wpv _ (do let fut ← Sealed.read_into x buf off; Future.await fut) _ w
  by_cases hb : buf.size = 0
  · obtain rfl : buf = #[] := Array.eq_empty_of_size_eq_zero hb
    rw [Array.size_empty, Nat.add_zero, Array.extract_empty_of_stop_le_start (Nat.le_refl _)]
    exact ⟨wp_mono (PagedSnapshot.sealed_read_into_none h off)
      (fun r w' ⟨hst, h', hr⟩ => ⟨hr, h', hst.1, hst.2.1⟩) id (fun _ h => h) id,
      PagedSnapshot.always_of_stays (fun τ => wp_mono
        (PagedSnapshot.sealed_read_into_none (h.withTape τ) off) (fun _ _ hr => hr.1) id
        (fun _ h => h) id) hI⟩
  obtain ⟨hlo, hhi⟩ := hr.resolve_left hb
  refine ⟨wp_mono (PagedSnapshot.sealed_read_into h buf off hlo hhi)
    (fun r w' ⟨hst, h', hr⟩ => ⟨hr, h', hst.1, hst.2.1⟩) id (fun _ h => h) id,
    PagedSnapshot.always_of_stays (fun τ => wp_mono
      (PagedSnapshot.sealed_read_into (h.withTape τ) buf off hlo hhi) (fun _ _ hr => hr.1) id
      (fun _ h => h) id) hI⟩

/-- `Sealed::try_read_sync_into` of a range in the page that holds the end of the bytes, or of
an empty buffer at any offset. -/
theorem sealedTryRead_clause (v : SealedView) (x : Sealed Blob) (w : World) (buf : Array U8)
    (off : U64) (I : Disk → Prop) (h : RealSRep v x w)
    (hr : buf.size = 0 ∨ v.bytes.size / v.ps * v.ps ≤ off.toNat ∧
      off.toNat + buf.size ≤ v.bytes.size)
    (hI : CrashSafe I w) :
    wpv (fun u => u.disk.WellFormed → CrashSafe I u) (realOps.sealedTryRead x buf off)
      { ok := fun r w' => r = (true, v.bytes.extract off.toNat (off.toNat + buf.size)) ∧
          RealSRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  by_cases hb : buf.size = 0
  · obtain rfl : buf = #[] := Array.eq_empty_of_size_eq_zero hb
    rw [Array.size_empty, Nat.add_zero, Array.extract_empty_of_stop_le_start (Nat.le_refl _)]
    exact ⟨wp_mono (PagedSnapshot.sealed_try_read_none h off)
      (fun r w' ⟨hst, h', hr⟩ => ⟨hr, h', hst.1, hst.2.1⟩) id (fun _ h => h) id,
      PagedSnapshot.always_of_stays (fun τ => wp_mono
        (PagedSnapshot.sealed_try_read_none (h.withTape τ) off) (fun _ _ hr => hr.1) id
        (fun _ h => h) id) hI⟩
  obtain ⟨hlo, hhi⟩ := hr.resolve_left hb
  exact ⟨wp_mono (PagedSnapshot.sealed_try_read h buf off hlo hhi)
    (fun _ _ ⟨hst, h', hr⟩ => ⟨hr, h', hst.1, hst.2.1⟩) id (fun _ h => h) id,
    PagedSnapshot.always_of_stays (fun τ => wp_mono
      (PagedSnapshot.sealed_try_read (h.withTape τ) buf off hlo hhi) (fun _ _ hr => hr.1) id
      (fun _ h => h) id) hI⟩

/-- `Sealed::read_at` of a range in the page that holds the end of the bytes, or of no byte at
any offset. -/
theorem sealedReadAt_clause (v : SealedView) (x : Sealed Blob) (w : World) (off : U64)
    (len : Usize) (I : Disk → Prop) (h : RealSRep v x w)
    (hr : len.val.toNat = 0 ∨ v.bytes.size / v.ps * v.ps ≤ off.toNat ∧
      off.toNat + len.val.toNat ≤ v.bytes.size) (hI : CrashSafe I w) :
    wpv (fun u => u.disk.WellFormed → CrashSafe I u) (call (realOps.sealedReadAt x off len))
      { ok := fun r w' => (∃ bs, r = .Ok bs ∧
          Buf.Holds bs (v.bytes.extract off.toNat (off.toNat + len.val.toNat)) w') ∧
          RealSRep v x w' ∧ w'.disk = w.disk ∧ w'.pending = w.pending } w := by
  show wpv _ (do let fut ← Sealed.read_at x off len; Future.await fut) _ w
  by_cases hl : len.val.toNat = 0
  · rw [hl, Nat.add_zero, Array.extract_empty_of_stop_le_start (Nat.le_refl _)]
    refine ⟨wp_mono (PagedSnapshot.sealed_read_at_none h off len hl)
      (fun r w' ⟨hst, h', hr⟩ => ⟨hr, h', hst.1, hst.2.1⟩) id (fun _ h => h) id,
      PagedSnapshot.always_of_stays (fun τ => wp_mono
        (PagedSnapshot.sealed_read_at_none (h.withTape τ) off len hl) (fun _ _ hr => hr.1) id
        (fun _ h => h) id) hI⟩
  obtain ⟨hlo, hhi⟩ := hr.resolve_left hl
  refine ⟨wp_mono (PagedSnapshot.sealed_read_at h off len (by omega) hlo hhi)
    (fun r w' ⟨hst, h', hr⟩ => ⟨hr, h', hst.1, hst.2.1⟩) id (fun _ h => h) id,
    PagedSnapshot.always_of_stays (fun τ => wp_mono
      (PagedSnapshot.sealed_read_at (h.withTape τ) off len (by omega) hlo hhi)
      (fun _ _ hr => hr.1) id (fun _ h => h) id) hI⟩

/-- `Sealed::read_at` of a range that is not empty and ends past the bytes. -/
theorem sealedReadAtPast_clause (v : SealedView) (x : Sealed Blob) (w : World) (off : U64)
    (len : Usize) (h : RealSRep v x w) (hl : 0 < len.val.toNat)
    (hpast : v.bytes.size < off.toNat + len.val.toNat) :
    wp (call (realOps.sealedReadAt x off len))
      { ok := fun r w' => w' = w ∧ r = .Err (if off.toNat + len.val.toNat < 2 ^ 64 then
          .BlobInsufficientLength else .OffsetOverflow) } w := by
  show wp (do let fut ← Sealed.read_at x off len; Future.await fut) _ w
  exact PagedSnapshot.sealed_read_at_past h off len hl hpast

/-- `Sealed::read_up_to` into a new buffer with room for the bytes available, of no byte at any
offset, or from an offset in or past the page that holds the end of the bytes. -/
theorem sealedReadUpTo_clause (v : SealedView) (x : Sealed Blob) (w : World) (off : U64)
    (len n : Usize) (I : Disk → Prop) (h : RealSRep v x w)
    (hr : len.val.toNat = 0 ∨ v.bytes.size / v.ps * v.ps ≤ off.toNat)
    (hcap : min (v.bytes.size - off.toNat) len.val.toNat ≤ n.val.toNat)
    (hn : n.val.toNat < 2 ^ 63) (hI : CrashSafe I w) :
    wpv (fun u => u.disk.WellFormed → CrashSafe I u) (Spec.sealedReadUpToNew realOps x off len n)
      { ok := fun r w' => UpTo v.bytes off len r w' ∧ RealSRep v x w' ∧ w'.disk = w.disk ∧
          w'.pending = w.pending } w := by
  show wpv _ (do
    let b ← commonware_runtime.iobuf.buf.IoBufMut.with_capacity n
    let fut ← Sealed.read_up_to x off len b
    Future.await fut) _ w
  exact ⟨wp_mono (PagedSnapshot.sealed_read_up_to_new h off len n hr hcap hn)
    (fun r w' ⟨hst, h', hr⟩ => ⟨hr, h', hst.1, hst.2.1⟩) id (fun _ h => h) id,
    PagedSnapshot.always_of_stays (fun τ => wp_mono
      (PagedSnapshot.sealed_read_up_to_new (h.withTape τ) off len n hr hcap hn)
      (fun _ _ hr => hr.1) id (fun _ h => h) id) hI⟩

/-- `Sealed::read_up_to` into a new buffer with less room than the bytes available. -/
theorem sealedReadUpToSmall_clause (v : SealedView) (x : Sealed Blob) (w : World) (off : U64)
    (len n : Usize) (h : RealSRep v x w)
    (hsmall : n.val.toNat < min (v.bytes.size - off.toNat) len.val.toNat) :
    wp (Spec.sealedReadUpToNew realOps x off len n) { ok := fun _ _ => False, panic := True } w :=
  PagedSnapshot.sealed_read_up_to_small h off len n hsmall


/-- `Writer::seal` of a writer that stands for a view. -/
theorem seal_clause
    (a : View) (s : Writer Blob Append) (w : World) (h : RealRep a s w) :
    wpv (fun v => v.disk.WellFormed → CrashSafe (Keeps validData a.name a.ps a.synced) v)
      (call (realOps.«seal» s))
      (resultPost (fun r w' => RealSRep ⟨a.ps, a.bytes⟩ r.1 w')
        (Keeps validData a.name a.ps a.synced)) w := by
  obtain ⟨hl, hps⟩ := h
  have hpos := live_ps_pos hl
  have hwf : w.disk.WellFormed := hl.safeAt.1.disk
  have h := PagedSnapshot.live_seal hl
  unfold PagedSnapshot.sealPost at h
  rw [hps] at h hpos
  show wpv _ (Writer_Append.seal.closure_0 s) _ w
  have h' := wpv_withV (wpv_of_wp h.1 (always_wellFormed (Writer_Append.seal.closure_0 s) hwf))
  refine ⟨wp_mono h'.1 ?_ (fun h => h) ?_ (fun h => h),
    h.2.mono fun v hv hwfv => keeps_of_recoverable hwfv hpos (hv hwfv)⟩
  · rintro r w' ⟨⟨hc, hx⟩, hwf'⟩
    cases r with
    | Ok y =>
      obtain ⟨x, hd⟩ := y
      exact hx x hd rfl
    | Err e => exact keeps_of_recoverable hwf' hpos hc
  · rintro w' ⟨hc, hwf'⟩
    exact keeps_of_recoverable hwf' hpos hc

end Commonware.Proofs.Interface.Paged.Real
