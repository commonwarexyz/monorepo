import Commonware.Proofs.PagedWriterPathSync
import Commonware.Proofs.PagedSealedReplay

/-!
# The specification of `Writer::seal`

`Writer::seal` (writer.rs 720-728) waits for an earlier sync, flushes the tip with its
partial page, starts a sync of the blob and hands reads to an immutable `Sealed` handle.
Its future owns the writer and drops it at every exit.

```text
 wait_for_pending   Clean, Dirty: nothing.  Pending: await the stored completion
 flush_internal     no flush work: Ok(false) at once, no I/O
 start_sync         Clean: a ready handle.  Dirty: one blob sync issued, not awaited
 sealed_handle      assert current_page * page_size = tip offset, copy the partial page,
                    clone the blob's Arc, Sealed::new
 drop of the writer one reference less on the blob's Arc: the Sealed holds another
```

`wp_seal_quiet` covers a writer whose buffered bytes all reached the blob and whose sync
state is `Clean` or `Dirty`. Its only storage step is the issue of the sync. Every other
step is cell work, which runs no background completion. So it holds in every world, also
one where requests of other blobs are in flight.
-/

namespace Commonware.Proofs.PagedSeal

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open commonware_runtime.iobuf.buf (IoBuf)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedTip (un uz)

/-! ## `seal` as an equation -/

section eqn

variable [core.marker.Destruct Blob]

/-- What `Writer::seal` returns: a read handle and the handle of the started sync. -/
abbrev SealRes : Type :=
  RRes (Sealed Blob × commonware_runtime.utils.handle.Handle Unit)

/-- What `Writer::seal` does (writer.rs 720-728). The future owns the writer: a drop of it
before its first poll drops the writer. At an await the writer is lent to the callee: a drop
drops the writer as the callee holds it there. A panic of `sealed_handle` drops the handle of
the started sync, then the writer. -/
def sealW (s : Writer Blob Append) : M SealRes :=
  M.onDrop (core.mem.drop_glue s) do
  let x ← waitPending s.sync_state [fun st => core.mem.drop_glue { s with sync_state := st }]
  match x.1 with
  | .Err e => do
    core.mem.drop_glue { s with sync_state := x.2 }
    pure (.Err e)
  | .Ok _ => do
    let y ← Writer.flush_internal.closure_0 { s with sync_state := x.2 } true false
      [fun s' => core.mem.drop_glue s']
    match y.1 with
    | .Err e => do
      core.mem.drop_glue y.2
      pure (.Err e)
    | .Ok _ => do
      let z ← startSyncSt y.2.sync_state y.2.blob
        [fun st => core.mem.drop_glue { y.2 with sync_state := st }]
      let sealed ← M.unwinding [commonware_runtime.utils.handle.Handle.drop z.1,
          core.mem.drop_glue { y.2 with sync_state := z.2 }]
        (Writer_Append.sealed_handle { y.2 with sync_state := z.2 } y.2.id)
      core.mem.drop_glue { y.2 with sync_state := z.2 }
      pure (.Ok (sealed, z.1))

/-- The generated `seal` is `sealW`. No hypotheses. -/
theorem seal_eq (s : Writer Blob Append) : Writer_Append.seal.closure_0 s = sealW s := by
  unfold Writer_Append.seal.closure_0 sealW
  simp only [M.onDrops_pure_bind, M.onDrops_singleton, M.onDrop_pure_bind,
    SyncState.wait_for_pending, wait_for_pending_eq,
    Writer.flush_internal, SyncState.start_sync, start_sync_state_eq, pure_bind, Future.await,
    M.unwinding_pure]
  congr 2
  funext x
  obtain ⟨r, st⟩ := x
  cases r with
  | Err e =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
      core.convert.From.from]
  | Ok u =>
    simp only [core.ops.try_trait.Try.branch, pure_bind, M.unwinding_pure]
    congr 1
    funext y
    obtain ⟨r2, s2⟩ := y
    cases r2 with
    | Err e =>
      simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual,
        core.convert.From.from]
    | Ok b => simp only [core.ops.try_trait.Try.branch, pure_bind, M.unwinding_pure]

end eqn

/-! ## The read handle -/

section handle

/-- The clone of a page cache handle is the handle: its fields are copied, the shared parts
are erased references. -/
theorem cache_clone_eq (c : cache.CacheRef) :
    core.clone.Clone.clone (Self := cache.CacheRef)
      (self := commonware_runtime.«commonware_runtime::utils::buffer::paged::cache::{impl#13}») c =
      pure c := rfl

variable {w : World}

/-- The assertion of `sealed_handle` holds for a writer whose tip starts at `current_page`
(`Shape.tip_off`): the full pages times the page size do not overflow and are the offset. -/
theorem sealed_assert (s : Writer Blob Append) (hsh : Shape s w) :
    core.cmp.PartialEq.eq (Self := Option U64) (Rhs := Option U64)
      (if s.current_page.toNat * (UInt16.toUInt64 s.cache_ref.page_size.val).toNat < 2 ^ 64 then
        some (s.current_page * UInt16.toUInt64 s.cache_ref.page_size.val) else none)
      (some s.buffer.offset) = pure true := by
  have hoff := hsh.tip_off
  have hps : (UInt16.toUInt64 s.cache_ref.page_size.val).toNat = psOf s := by
    simp [psOf, WriterEnv.pageSizeOf]
  have hcp : s.current_page.toNat = cpOf s := rfl
  have hlt : s.current_page.toNat * (UInt16.toUInt64 s.cache_ref.page_size.val).toNat < 2 ^ 64 := by
    rw [hps, hcp, ← hoff]; exact s.buffer.offset.toNat_lt
  have heq : s.current_page * UInt16.toUInt64 s.cache_ref.page_size.val = s.buffer.offset := by
    apply UInt64.toNat_inj.mp
    rw [UInt64.toNat_mul, Nat.mod_eq_of_lt hlt, hps, hcp, hoff]
  simp only [hlt, ite_true, heq]
  show (pure (s.buffer.offset == s.buffer.offset) : M Bool) = pure true
  rw [beq_self_eq_true]

/-- A cell write keeps the world outside buffer memory. -/
theorem rest_setCell (w : World) (i : Nat) (c : CellSlot) :
    PagedTip.Laws.Rest w (w.setCell i c) :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _⟩

/-- A cell write changes no other cell. -/
theorem setCell_cellsOut (w : World) (i : Nat) (c : CellSlot) :
    Buf.CellsOut [i] w (w.setCell i c) :=
  ⟨by simp [World.setCell], fun j _ hj => World.setCell_get_ne
    (fun h => hj (List.mem_singleton.mpr h)) w c⟩

/-- A new cell changes no cell. -/
theorem addCell_cellsOut (w : World) (c : CellSlot) : Buf.CellsOut [] w (w.addCell c) :=
  ⟨by simp [World.addCell], fun j hj _ => by simp [World.addCell, List.getElem?_append_left hj]⟩

/-- A new cell keeps the world outside buffer memory. -/
theorem rest_addCell (w : World) (c : CellSlot) : PagedTip.Laws.Rest w (w.addCell c) :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _⟩

/-- The crash of `Arc::clone` on the count cell of `a`, in a call that starts in `w`: the cell held
more than `isize::MAX` references in `w`, and holds one more in `w'`. -/
def CountOver (a : Std.Arc Blob) (w w' : World) : Prop :=
  ∃ (n : Usize) (l : LockState), Raw.isizeMax < n.val.toNat ∧ w.Holds a.strong.id n l ∧
    w'.Holds a.strong.id (Std.Count.up n) l

/--
`Writer::sealed_handle` (writer.rs 691-713): the read handle of the flushed bytes.

Premises: the fields of the writer without I/O (`Shape`: the tip starts at `current_page`,
which makes the assertion hold), less than one page buffered (`SmallTip`), the logical size
fits a `u64` (`hsz`), the tip and the caller's handles `hs` are valid together, and the
count cell of the blob's `Arc` holds a reference that none of them reaches.

Outcomes. Ok: a handle whose fields are the blob's `Arc`, the size `offset + len`, a new
buffer with the bytes of the tip's tail when the tip is not empty (none when it is), the
cache handle and `id`. It is ready next to the tip and `hs` (`PagedSealed.Ready`). The count
cell of its own `Arc` and every cell its page reaches are new: at or above the number of cells
of `w`. Outside buffer memory the world is as before, with its weak memory and views, the
count cell holds one more reference, and the cells the tip and `hs` reach are kept. Crash: when the
clone of the `Arc` aborts, when the count cell held more than `isize::MAX` references at the
start (`CountOver`), with the world outside buffer memory as before. Panic, divergence: never.
-/
theorem wp_sealed_handle [core.marker.Destruct Blob] (s : Writer Blob Append) (id : U64)
    {hs : List Buf.Handle}
    (hsh : Shape s w) (hsm : SmallTip s) (hsz : s.buffer.offset.toNat + un s.buffer.len < 2 ^ 64)
    (hb : Buf.Bufs w (handles s ++ hs)) (ha : s.blob.Alive w)
    (hout : s.blob.strong.id ∉ Buf.foot w (handles s ++ hs)) (Q : Post (Sealed Blob))
    (hok : ∀ x w', x.inner.val.blob = s.blob →
      x.inner.val.size = s.buffer.offset + s.buffer.len.val →
      x.inner.val.cache_ref = s.cache_ref → x.inner.val.id = id →
      (un s.buffer.len = 0 → x.inner.val.partial_page = none) →
      (un s.buffer.len ≠ 0 → ∃ b, x.inner.val.partial_page = some b ∧
        Buf.view w' (.buf b) = some (tipOf w s)) →
      PagedSealed.Ready x (handles s ++ hs) w' → PagedTip.Laws.Rest w w' →
      (∀ n l, w.Holds s.blob.strong.id n l →
        n.val.toNat ≤ Raw.isizeMax ∧ w'.Holds s.blob.strong.id (Std.Count.up n) l) →
      Buf.CellsOut [s.blob.strong.id] w w' → w.cells.length ≤ x.inner.strong.id →
      Buf.FootFrom [] w w' (PagedSealed.Laws.partialHandles x) →
      w'.weak = w.weak ∧ w'.views = w.views → Q.ok x w')
    (hcrash : ∀ w', PagedTip.Laws.Rest w w' → CountOver s.blob w w' → Q.crash w') :
    wp (Writer_Append.sealed_handle s id) Q w := by
  unfold Writer_Append.sealed_handle
  simp only [cache.CacheRef.page_size', pure_bind, widen_u64_eq, core.num.U64.checked_mul]
  rw [sealed_assert s hsh, pure_bind, if_pos rfl, PagedTip.is_empty_eq, pure_bind,
    cache_clone_eq]
  simp only [Std.Arc.clone_eq, PagedTip.size_eq, hsz, ite_true, pure_bind, M.unwinding_pure,
    core.mem.drop_glue_if, ↓reduceIte, M.unwinding_cons_pure, M.unwinding_cons_cons_pure,
    M.unwinding_cons_cons_cons_pure, M.unwinding_nil]
  -- The clone of the blob's `Arc` and `Sealed::new`, in a world `w1` after the copy of the page.
  -- A panic of the clone would drop the page: the clone aborts or returns.
  have htail : ∀ (pp : Option IoBuf) (w1 : World), PagedTip.Laws.Rest w w1 →
      w1.weak = w.weak ∧ w1.views = w.views → Buf.CellsOut [] w w1 →
      (∀ (n : Usize) (l : LockState), w.Holds s.blob.strong.id n l →
        w1.Holds s.blob.strong.id n l) →
      Buf.Bufs w1 (pp.toList.map Buf.Handle.buf ++ (handles s ++ hs)) →
      s.blob.strong.id ∉ Buf.foot w1 (pp.toList.map Buf.Handle.buf ++ (handles s ++ hs)) →
      (un s.buffer.len = 0 → pp = none) →
      (un s.buffer.len ≠ 0 → ∃ b, pp = some b ∧ Buf.view w1 (.buf b) = some (tipOf w s)) →
      Buf.FootFrom [] w w1 (pp.toList.map Buf.Handle.buf) →
      wp (do
        let t38 ← M.unwinding [core.mem.drop_glue pp] s.blob.clone
        Sealed.new t38 (s.buffer.offset + s.buffer.len.val) pp s.cache_ref id) Q w1 := by
    intro pp w1 hr1 hw1 hc1 hh1 hb1 ho1 hpn hps hff
    have hk1 : Buf.Keeps (Buf.foot w (handles s ++ hs)) w w1 :=
      ⟨hc1.1, fun c hm => hc1.2 c (Buf.foot_lt hb c hm) List.not_mem_nil⟩
    obtain ⟨n, l, hn, h1⟩ := ha
    have hn1 := hh1 n l hn
    rw [wp_bind]
    refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
    rw [Std.Arc.wp_clone_of_holds s.blob hn1]
    dsimp only
    have h0 : n.val.toNat ≠ 0 := by omega
    simp only [h0, ite_false]
    split
    · rename_i hgt
      exact hcrash _ (hr1.trans (rest_setCell _ _ _)) ⟨n, l, hgt, hn, hn1.setCell _ _⟩
    · rename_i hle
      rw [Post.bind_ok]
      have hk2 := PagedSealed.keeps_setCell (w := w1) ho1 ⟨Cell.enc (Std.Count.up n), l⟩
      obtain ⟨hb2, hu2⟩ := Buf.frame hb1 hk2
      have hfe2 := Buf.foot_keeps hb1 hk2
      have hn2 : (w1.setCell s.blob.strong.id ⟨Cell.enc (Std.Count.up n), l⟩).Holds
          s.blob.strong.id (Std.Count.up n) l := hn1.setCell _ _
      have ha2 : s.blob.Alive (w1.setCell s.blob.strong.id ⟨Cell.enc (Std.Count.up n), l⟩) :=
        ⟨Std.Count.up n, l, hn2, by rw [Std.Count.up_toNat (by omega)]; omega⟩
      have hR := PagedSealed.wp_new_ready s.blob (s.buffer.offset + s.buffer.len.val) pp
        s.cache_ref id hb2 ha2 (by rw [hfe2]; exact ho1)
      simp only [sealed.Sealed.new, pure_bind, wp_bind, Std.Arc.wp_new, Post.bind_ok,
        wp_pure] at hR ⊢
      have hk3 := PagedSealed.keeps_addCell (Buf.foot_lt hb2)
        (w := w1.setCell s.blob.strong.id ⟨Cell.enc (Std.Count.up n), l⟩)
        ⟨Cell.enc (⟨1⟩ : Usize), .free⟩
      obtain ⟨-, hu3⟩ := Buf.frame hb2 hk3
      have hsub : ∀ c ∈ Buf.foot w (handles s ++ hs),
          c ∈ Buf.foot w1 (pp.toList.map Buf.Handle.buf ++ (handles s ++ hs)) := by
        intro c hc
        have he : Buf.foot w1 (handles s ++ hs) = Buf.foot w (handles s ++ hs) :=
          Buf.foot_keeps hb hk1
        exact Buf.foot_mono (fun _ hx => List.mem_append_right _ hx) c (he ▸ hc)
      refine hok _ _ rfl rfl rfl rfl (fun h => by rw [hpn h]) (fun h => ?_) hR.2
        ((hr1.trans (rest_setCell _ _ _)).trans (rest_addCell _ _)) (fun n' l' hn' => ?_)
        ((((hc1.mono fun _ h => absurd h List.not_mem_nil).trans
          (setCell_cellsOut w1 _ _) fun _ _ h => h).trans (addCell_cellsOut _ _)
          fun _ _ h => absurd h List.not_mem_nil)) ?_ ?_ hw1
      · obtain ⟨b, rfl, hvb⟩ := hps h
        refine ⟨b, rfl, ?_⟩
        have hm : Buf.Handle.buf b ∈ (some b).toList.map Buf.Handle.buf ++ (handles s ++ hs) :=
          List.mem_append_left _ (by simp)
        rw [hu3 _ hm, hu2 _ hm, hvb]
      · obtain ⟨rfl, rfl⟩ := hn.unique hn'
        exact ⟨by omega, hn2.addCell _⟩
      · -- The count cell of the new Arc is a new cell.
        show w.cells.length ≤ (w1.cells.set s.blob.strong.id _).length
        rw [List.length_set]
        exact hc1.1
      · -- The page reaches only new cells: the cell steps after the copy keep its cells.
        have hbp : Buf.Bufs w1 (pp.toList.map Buf.Handle.buf) :=
          PagedTip.Laws.bufs_sub hb1 (List.sublist_append_left _ _)
        have hbp2 : Buf.Bufs (w1.setCell s.blob.strong.id ⟨Cell.enc (Std.Count.up n), l⟩)
            (pp.toList.map Buf.Handle.buf) :=
          PagedTip.Laws.bufs_sub hb2 (List.sublist_append_left _ _)
        rw [PagedSealed.partialHandles_eq]
        exact (hff.keeps (Buf.keeps_mono hk2 (Buf.foot_mono fun y hy =>
          List.mem_append_left _ hy)) hbp).keeps (Buf.keeps_mono hk3 (Buf.foot_mono fun y hy =>
          List.mem_append_left _ hy)) hbp2
  rw [wp_ite]
  refine ⟨fun h0 => ?_, fun h0 => ?_⟩
  · have h0' : un s.buffer.len = 0 := of_decide_eq_true h0
    exact htail none w (PagedTip.Laws.Rest.refl w) ⟨rfl, rfl⟩ (Buf.CellsOut.refl _ w)
      (fun _ _ h => h) (by simpa using hb) (by simpa using hout) (fun _ => rfl)
      (fun h => absurd h0' h) (Buf.FootFrom.nil _ _ _)
  · have h0' : un s.buffer.len ≠ 0 := fun h => h0 (decide_eq_true h)
    have hlt : un s.buffer.len < un s.buffer.page_size := by
      rw [hsh.tip_ps]; exact hsm
    have hdata : (tipOf w s).size < 2 ^ 63 := by
      rw [hsh.tip_size]
      have : psOf s < 2 ^ 16 := (WriterEnv.pageSizeOf s.cache_ref).val.toNat_lt
      have : un s.buffer.len < psOf s := hsm
      omega
    rw [wp_bind]
    refine wp_mono (PagedTip.Laws.partial_spec hsh.tip) (fun a w0 ha => ?_)
      (fun h => absurd h (Nat.not_le.mpr hlt)) (fun _ h => h.elim) (fun h => h.elim)
    obtain ⟨hw0, -, ha'⟩ := ha
    subst w0
    subst a
    rw [Post.bind_ok, wp_bind]
    refine wp_mono (Buf.wp_and (Buf.wp_and (Buf.copy_from_slice (tipOf w s) hb hdata)
      (Buf.copy_from_slice_stays (tipOf w s) hb hdata))
      (Buf.copy_from_slice_fresh (tipOf w s) hb hdata)) (fun b w1 h1 => ?_)
      (fun h => h.1.1.elim) (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
    obtain ⟨⟨⟨hb1, hv1, hk1, -⟩, hst1⟩, hfr1⟩ := h1
    have hst : Buf.Stays (Buf.foot w []) w w1 := hst1
    have hfr : Buf.FootFrom (Buf.foot w []) w w1 [.buf b] := hfr1
    obtain ⟨n, l, hn, -⟩ := ha
    have hlt0 : s.blob.strong.id < w.cells.length := PagedSealed.lt_of_holds hn
    have hnf : s.blob.strong.id ∉ Buf.foot w ([] : List Buf.Handle) := by
      intro hm; exact (Buf.foot_mono (hs := []) (hs' := handles s ++ hs)
        (fun _ hx => nomatch hx) _ hm |> hout)
    rw [Post.bind_ok]
    refine htail (some b) w1 ⟨hst.1, hst.2.1, hst.2.2.1, hst.2.2.2.1, hst.2.2.2.2.1,
        hst.2.2.2.2.2.1, hst.2.2.2.2.2.2.2.2.1⟩ ⟨hst.2.2.2.2.2.2.1, hst.2.2.2.2.2.2.2.1⟩ (by
          have h := Buf.CellsOut.of_stays hst
          rwa [Buf.foot_nil] at h)
      (fun n' l' hn' => ?_) (by simpa using hb1) ?_ (fun h => absurd h h0') (fun _ => ⟨b, rfl, hv1⟩)
      (by rw [Buf.foot_nil] at hfr; simpa using hfr)
    · have hl := PagedSealed.lt_of_holds hn'
      show w1.cells[s.blob.strong.id]? = _
      rw [hst.2.2.2.2.2.2.2.2.2.2 _ hl hnf]
      exact hn'
    · have he : Buf.foot w1 (handles s ++ hs) = Buf.foot w (handles s ++ hs) :=
        Buf.foot_keeps hb hk1
      intro hm
      simp only [Option.toList_some, List.map_cons, List.map_nil, List.singleton_append] at hm
      rcases Buf.foot_cons _ hm with hm | hm
      · exact hfr.not_mem hnf hlt0 hm
      · exact hout (he ▸ hm)

end handle

/-! ## `seal` of a writer whose bytes all reached the blob -/

section quiet

variable [core.marker.Destruct Blob] {w : World}

/-- `wait_for_pending` of a state with no stored completion does nothing, for every `lent`. -/
theorem waitPending_quiet {st : SyncState} {lent : List (SyncState → M Unit)}
    (h : st = .Clean ∨ st = .Dirty) :
    waitPending st lent = M.onDrops [] (pure (.Ok (), st)) := by
  rcases h with rfl | rfl <;> rfl

/-- `flush_internal(true, _)` of a writer with less than a page buffered, all of it flushed,
has no work: it returns `Ok(false)` and the same writer, without I/O. -/
theorem flush_none_flushed (s : Writer Blob Append) (hs : Shape s w) (hsm : SmallTip s)
    (hd : dirtyB 0 s.buffer.len s.partial_page_state = false) (sync : Bool)
    {lent : List (Writer Blob Append → M Unit)} :
    Writer.flush_internal.closure_0 s true sync lent = M.onDrops [] (pure (.Ok false, s)) := by
  unfold Writer.flush_internal.closure_0
  simp only [M.onDrops_pure_bind, has_flush_work_eq s true hs.ps_pos, workB_small hs hsm true, hd,
    Bool.true_and, pure_bind, Bool.false_eq_true, ite_false, M.unwinding_pure]

/-- A release after a retain gives back the count. -/
theorem down_up {n : Usize} (h : n.val.toNat ≤ Raw.isizeMax) :
    Std.Count.down (Std.Count.up n) = n := by
  apply RInt.toInt_inj.mp
  rw [Std.Count.toInt_usize, Std.Count.toInt_usize,
    Std.Count.down_toNat (by rw [Std.Count.up_toNat h]; omega), Std.Count.up_toNat h]
  simp

/--
The end of `seal`: `sealed_handle`, then the drop of the writer, whose `Arc` the read handle
shares. A panic of `sealed_handle` would drop `hd` and the writer: it does not panic here.
Premises as `wp_sealed_handle` for the writer with any sync state `st`. Ok: the read
handle and `hd`, in a world that is as before outside buffer memory, with its weak memory and
views, where the count cell holds what it held, of the cells of `w` only the count cell and the
cells of the tip changed,
and the read handle is ready next to `hs`, with a new count cell of its own `Arc` and a page
that reaches new cells only. Crash: when the clone of the `Arc` aborts, at a count above
`isize::MAX` at the start (`CountOver`).
-/
theorem wp_seal_tail (s : Writer Blob Append) (st : SyncState)
    (hd : commonware_runtime.utils.handle.Handle Unit) {hs : List Buf.Handle}
    (hsh : Shape s w) (hsm : SmallTip s) (hsz : s.buffer.offset.toNat + un s.buffer.len < 2 ^ 64)
    (hb : Buf.Bufs w (handles s ++ hs)) (ha : s.blob.Alive w)
    (hout : s.blob.strong.id ∉ Buf.foot w (handles s ++ hs)) (Q : Post SealRes)
    (hok : ∀ x w', x.inner.val.blob = s.blob →
      x.inner.val.size = s.buffer.offset + s.buffer.len.val →
      x.inner.val.cache_ref = s.cache_ref → x.inner.val.id = s.id →
      (un s.buffer.len = 0 → x.inner.val.partial_page = none) →
      (un s.buffer.len ≠ 0 → ∃ b, x.inner.val.partial_page = some b ∧
        Buf.view w' (.buf b) = some (tipOf w s)) →
      PagedSealed.Ready x hs w' → PagedTip.Laws.Rest w w' →
      (∀ n l, w.Holds s.blob.strong.id n l → w'.Holds s.blob.strong.id (n : Usize) l) →
      Buf.CellsOut (s.blob.strong.id :: Buf.foot w (handles s)) w w' →
      Buf.Spared hs w w' → Buf.Unmoved hs w w' → w.cells.length ≤ x.inner.strong.id →
      Buf.FootFrom [] w w' (PagedSealed.Laws.partialHandles x) →
      w'.weak = w.weak ∧ w'.views = w.views → Q.ok (.Ok (x, hd)) w')
    (hcrash : ∀ w', PagedTip.Laws.Rest w w' → CountOver s.blob w w' → Q.crash w') :
    wp (do
      let sealed ← M.unwinding [commonware_runtime.utils.handle.Handle.drop hd,
          core.mem.drop_glue { s with sync_state := st }]
        (Writer_Append.sealed_handle { s with sync_state := st } s.id)
      core.mem.drop_glue { s with sync_state := st }
      pure (.Ok (sealed, hd))) Q w := by
  rw [wp_bind]
  refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
  have hsh' : Shape { s with sync_state := st } w :=
    ⟨hsh.ps_pos, hsh.tip, hsh.tip_ps, hsh.tip_off, hsh.ds_none⟩
  refine wp_sealed_handle { s with sync_state := st } s.id (hs := hs) hsh' hsm hsz hb ha hout _
    (fun x w₁ hxb hxs hxc hxi hpn hpv hR hr₁ hh₁ hk₁ hnew hff hw₁ => ?_) hcrash
  dsimp only
  rw [Post.bind_ok, wp_bind]
  refine PagedInv.wp_drop_writer_seq _ ?_
  rw [Std.Arc.drop_glue_eq]
  obtain ⟨n, l, hn, h1⟩ := ha
  obtain ⟨hle, hn₁⟩ := hh₁ n l hn
  have hup := Std.Count.up_toNat hle
  -- The tip and the caller's handles keep their cells across `sealed_handle`.
  have hkw : Buf.Keeps (Buf.foot w (handles s ++ hs)) w w₁ :=
    ⟨hk₁.1, fun c hm => hk₁.2 c (Buf.foot_lt hb c hm) fun he => hout
      (List.mem_singleton.mp he ▸ hm)⟩
  have hfw := Buf.foot_keeps hb hkw
  have hbo : s.blob.strong.id ∉ Buf.foot w₁
      (PagedSealed.Laws.partialHandles x ++ (handles s ++ hs)) := hxb ▸ hR.blob_out
  refine Std.Arc.wp_drop_alive s.blob ⟨_, _, hn₁, by omega⟩ _ (fun n' l' hn' h1' => ?_)
    (fun n' l' hn' _ => ?_)
  · obtain ⟨rfl, rfl⟩ := hn₁.unique hn'
    omega
  obtain ⟨rfl, rfl⟩ := hn₁.unique hn'
  dsimp only
  rw [down_up hle]
  have hk2 := PagedSealed.keeps_setCell (w := w₁) hbo ⟨Cell.enc n, l⟩
  obtain ⟨hb2, hu2⟩ := Buf.frame hR.bufs hk2
  have hf2 := Buf.foot_keeps hR.bufs hk2
  have hperm : (PagedSealed.Laws.partialHandles x ++ (handles s ++ hs)).Perm
      (.bufs s.buffer.«prefix» :: .mut s.buffer.tail ::
        (PagedSealed.Laws.partialHandles x ++ hs)) :=
    List.perm_middle.trans (List.perm_middle.cons _)
  refine wp_mono (PagedTip.Laws.wp_drop (b := s.buffer) (Buf.perm hb2 hperm))
    (fun _ w₃ h3 => ?_) False.elim (fun _ h => h.elim) False.elim
  obtain ⟨hb3, hsp3, hu3, hst3⟩ := h3
  rw [Post.bind_ok, wp_pure]
  -- The read handle, the tip and the caller's handles across the two cell steps.
  have hsubT : ∀ y ∈ handles s, y ∈ PagedSealed.Laws.partialHandles x ++ (handles s ++ hs) :=
    fun y hy => List.mem_append_right _ (List.mem_append_left _ hy)
  have hsubH : ∀ y ∈ hs, y ∈ PagedSealed.Laws.partialHandles x ++ (handles s ++ hs) :=
    fun y hy => List.mem_append_right _ (List.mem_append_right _ hy)
  have hsubP : ∀ y ∈ PagedSealed.Laws.partialHandles x ++ hs,
      y ∈ PagedSealed.Laws.partialHandles x ++ (handles s ++ hs) := by
    intro y hy
    rcases List.mem_append.mp hy with h | h
    · exact List.mem_append_left _ h
    · exact hsubH y h
  have hbT : Buf.Bufs w₁ (handles s) := Buf.perm (PagedTip.Laws.bufs_sub hR.bufs
    (List.sublist_append_right _ _)) List.Perm.rfl |> fun h =>
      PagedTip.Laws.bufs_sub h (List.sublist_append_left _ _)
  have hT1 : Buf.foot w₁ (handles s) = Buf.foot w (handles s) := Buf.foot_keeps
    (PagedTip.Laws.bufs_sub hb (List.sublist_append_left _ _))
    (Buf.keeps_mono hkw (Buf.foot_mono fun y hy => List.mem_append_left _ hy))
  have hT2 : Buf.foot (w₁.setCell s.blob.strong.id ⟨Cell.enc n, l⟩) (handles s) =
      Buf.foot w₁ (handles s) := Buf.foot_keeps hbT (Buf.keeps_mono hk2 (Buf.foot_mono hsubT))
  have htip : ∀ c ∈ Buf.foot (w₁.setCell s.blob.strong.id ⟨Cell.enc n, l⟩) (handles s),
      c ∈ Buf.foot w₁ (PagedSealed.Laws.partialHandles x ++ (handles s ++ hs)) := fun c hc =>
    hf2 ▸ Buf.foot_mono hsubT c hc
  have hcell : ∀ c, c < (w₁.setCell s.blob.strong.id ⟨Cell.enc n, l⟩).cells.length →
      c ∉ Buf.foot w₁ (PagedSealed.Laws.partialHandles x ++ (handles s ++ hs)) →
      w₃.cells[c]? = (w₁.setCell s.blob.strong.id ⟨Cell.enc n, l⟩).cells[c]? :=
    fun c hc hn => hst3.2.2.2.2.2.2.2.2.2.2 c hc fun hm => hn (htip c hm)
  have hbP2 : Buf.Bufs (w₁.setCell s.blob.strong.id ⟨Cell.enc n, l⟩)
      (PagedSealed.Laws.partialHandles x ++ hs) :=
    PagedTip.Laws.bufs_sub hb2 (List.Sublist.append_left (List.sublist_append_right _ _) _)
  have hfP : ∀ c ∈ Buf.foot w₃ (PagedSealed.Laws.partialHandles x ++ hs),
      c ∈ Buf.foot w₁ (PagedSealed.Laws.partialHandles x ++ (handles s ++ hs)) := by
    intro c hc
    rw [Buf.Spared.foot hsp3 hbP2] at hc
    exact hf2 ▸ Buf.foot_mono hsubP c hc
  have hn₂ : (w₁.setCell s.blob.strong.id ⟨Cell.enc n, l⟩).Holds s.blob.strong.id n l :=
    hn₁.setCell n l
  have hn₃ : w₃.Holds s.blob.strong.id n l := by
    unfold World.Holds
    rw [hcell _ (PagedSealed.lt_of_holds hn₂) hbo]
    exact hn₂
  have hown : x.inner.Alive w₃ := by
    obtain ⟨m, k, hm, hm1⟩ := hR.own
    have hne : x.inner.strong.id ≠ s.blob.strong.id := hxb ▸ hR.own_ne
    have hm₂ := hm.setCell_ne hne ⟨Cell.enc n, l⟩
    refine ⟨m, k, ?_, hm1⟩
    unfold World.Holds
    rw [hcell _ (PagedSealed.lt_of_holds hm₂) hR.own_out]
    exact hm₂
  refine hok x w₃ hxb hxs hxc hxi hpn (fun h0 => ?_)
    ⟨hb3, hxb ▸ ⟨n, l, hn₃, h1⟩, fun hm => hbo (hfP _ (hxb ▸ hm)), hown, hR.own_ne,
      fun hm => hR.own_out (hfP _ hm)⟩
    ((hr₁.trans (rest_setCell _ _ _)).trans ⟨hst3.1, hst3.2.1, hst3.2.2.1, hst3.2.2.2.1,
      hst3.2.2.2.2.1, hst3.2.2.2.2.2.1, hst3.2.2.2.2.2.2.2.2.1⟩)
    (fun n' l' hn' => by obtain ⟨rfl, rfl⟩ := hn.unique hn'; exact hn₃)
    ((((hk₁.mono fun c h => by simp at h; simp [h]).trans (setCell_cellsOut w₁ _ _)
      fun c _ h => by simp at h; simp [h]).trans (Buf.CellsOut.of_stays hst3)
      fun c _ h => List.mem_cons_of_mem _ (hT1 ▸ hT2 ▸ h)))
    (((Buf.spared_of_keeps (Buf.keeps_mono hkw (Buf.foot_mono fun y hy =>
        List.mem_append_right _ hy))).trans
      (Buf.spared_of_keeps (Buf.keeps_mono hk2 (Buf.foot_mono hsubH)))).trans
      (hsp3.mono fun y hy => List.mem_append_right _ hy))
    (fun y hy => (hu3 y (List.mem_append_right _ hy)).trans ((hu2 y (hsubH y hy)).trans
      ((Buf.frame (PagedTip.Laws.bufs_sub hb (List.sublist_append_right _ _))
        (Buf.keeps_mono hkw (Buf.foot_mono fun z hz => List.mem_append_right _ hz))).2 y hy)))
    hnew (fun c hc => by
      -- The two cell steps after sealed_handle keep the cells of the page.
      rw [(hsp3.mono fun y hy => List.mem_append_left _ hy).foot
          (PagedTip.Laws.bufs_sub hbP2 (List.sublist_append_left _ _)),
        Buf.foot_keeps (PagedTip.Laws.bufs_sub hR.bufs (List.sublist_append_left _ _))
          (Buf.keeps_mono hk2 (Buf.foot_mono fun y hy => List.mem_append_left _ hy))] at hc
      exact hff c hc)
    ⟨hst3.2.2.2.2.2.2.1.trans hw₁.1, hst3.2.2.2.2.2.2.2.1.trans hw₁.2⟩
  obtain ⟨b, hbp, hv⟩ := hpv h0
  have hmP : Buf.Handle.buf b ∈ PagedSealed.Laws.partialHandles x := by
    rw [PagedSealed.partialHandles_eq, hbp]; simp
  exact ⟨b, hbp, (hu3 _ (List.mem_append_left _ hmP)).trans
    ((hu2 _ (List.mem_append_left _ hmP)).trans hv)⟩

/--
A writer that `seal` seals without I/O but the start of its sync, next to the caller's
handles `hs`: the fields without I/O (`Shape`), less than one page buffered, every buffered
byte flushed (no flush work), the sync state `Clean` or `Dirty` (no stored completion), a
logical size that fits a `u64`, the tip and `hs` valid together, and the count cell of the
blob's `Arc` holding a reference that none of them reaches.
-/
structure Quiet (s : Writer Blob Append) (hs : List Buf.Handle) (w : World) : Prop where
  shape : Shape s w
  small : SmallTip s
  flushed : dirtyB 0 s.buffer.len s.partial_page_state = false
  state : s.sync_state = .Clean ∨ s.sync_state = .Dirty
  size : s.buffer.offset.toNat + un s.buffer.len < 2 ^ 64
  bufs : Buf.Bufs w (handles s ++ hs)
  alive : s.blob.Alive w
  out : s.blob.strong.id ∉ Buf.foot w (handles s ++ hs)

/--
What `seal` of a quiet writer does outside the cells, from the world `w` of the call to the
world `w₁` its cell steps start in, and the sync handle `hd` it returns. `Clean`: nothing,
and a handle that is ready with Ok. `Dirty`: one sync of the blob is issued (requests in
flight may complete in the background of the issue) and the handle awaits its ticket.
-/
def SealIO (s : Writer Blob Append) (hd : commonware_runtime.utils.handle.Handle Unit)
    (w w₁ : World) : Prop :=
  w₁.cells = w.cells ∧
  ((s.sync_state = .Clean ∧ HandleOf hd .Clean ∧ w₁ = w) ∨
   (s.sync_state = .Dirty ∧ ∃ t, w.exec (.issue (.sync s.blob.val.id)) = .next t w₁ ∧
     HandleOf hd (.Pending (completionOf t))))

/-- A world with the cells of `w` keeps a quiet writer quiet. -/
theorem Quiet.cells {s : Writer Blob Append} {hs : List Buf.Handle} {w₁ : World}
    (h : Quiet s hs w) (hc : w₁.cells = w.cells) : Quiet s hs w₁ := by
  have hk : ∀ fp, Buf.Keeps fp w w₁ := fun _ =>
    ⟨by rw [hc]; exact Nat.le_refl _, fun _ _ => by rw [hc]⟩
  obtain ⟨n, l, hn, h1⟩ := h.alive
  refine ⟨(h.shape.frame (hk _)).1, h.small, h.flushed, h.state, h.size,
    (Buf.frame h.bufs (hk _)).1, ⟨n, l, ?_, h1⟩, by rw [Buf.foot_keeps h.bufs (hk _)]; exact h.out⟩
  unfold World.Holds at hn ⊢
  rw [hc]
  exact hn

/--
`Writer::seal` (writer.rs 720-728) of a writer whose buffered bytes all reached the blob, in
any world: also one with requests of other blobs in flight.

Premises: `Quiet` (the writer and the caller's handles `hs`).

Outcomes. Ok: a read handle and a sync handle, with `SealIO` from `w` to the world `w₁` its
cell steps start in: nothing in the state `Clean` (a ready handle), the issue of one sync of
the blob in the state `Dirty` (the handle of its ticket). The read handle holds the writer's
blob `Arc`, its logical size, a new copy of the bytes of the tip's tail when the tip is not
empty, the cache handle and the writer's id, and it is ready next to `hs`. Its own count cell
and every cell its page reaches are new: at or above the number of cells of `w₁`. The writer is
dropped: the count cell holds what it held in `w₁`, of the cells of `w₁` only the count
cell and the cells of the tip changed, `hs` are spared and show the same bytes, and outside
buffer memory the world is `w₁`, with its weak memory and views. Err: never. Panic: never. Crash:
only where the clone of the
blob's `Arc` aborts at a count above `isize::MAX`, in a world that is `w₁` outside buffer
memory. Divergence: never.
-/
theorem wp_seal_quiet (s : Writer Blob Append) {hs : List Buf.Handle} (h : Quiet s hs w)
    (Q : Post SealRes)
    (hok : ∀ x hd w₁ w', SealIO s hd w w₁ → x.inner.val.blob = s.blob →
      x.inner.val.size = s.buffer.offset + s.buffer.len.val →
      x.inner.val.cache_ref = s.cache_ref → x.inner.val.id = s.id →
      (un s.buffer.len = 0 → x.inner.val.partial_page = none) →
      (un s.buffer.len ≠ 0 → ∃ b, x.inner.val.partial_page = some b ∧
        Buf.view w' (.buf b) = some (tipOf w s)) →
      PagedSealed.Ready x hs w' → PagedTip.Laws.Rest w₁ w' →
      (∀ n l, w₁.Holds s.blob.strong.id n l → w'.Holds s.blob.strong.id (n : Usize) l) →
      Buf.CellsOut (s.blob.strong.id :: Buf.foot w₁ (handles s)) w₁ w' →
      Buf.Spared hs w₁ w' → Buf.Unmoved hs w₁ w' → w₁.cells.length ≤ x.inner.strong.id →
      Buf.FootFrom [] w₁ w' (PagedSealed.Laws.partialHandles x) →
      w'.weak = w₁.weak ∧ w'.views = w₁.views → Q.ok (.Ok (x, hd)) w')
    (hcrash : ∀ hd w₁ w', SealIO s hd w w₁ → PagedTip.Laws.Rest w₁ w' → Q.crash w') :
    wp (Writer_Append.seal.closure_0 s) Q w := by
  rw [seal_eq]
  unfold sealW
  rw [wp_onDrop, wp_bind, waitPending_quiet h.state, wp_onDrops, wp_pure, Post.bind_ok]
  dsimp only
  rw [wp_bind, flush_none_flushed s h.shape h.small h.flushed, wp_onDrops, wp_pure,
    Post.bind_ok]
  dsimp only
  rw [wp_bind]
  rcases h.state with hc | hc
  · rw [hc]
    show wp (M.onDrops [] (pure _)) _ w
    rw [wp_onDrops, wp_pure, Post.bind_ok]
    dsimp only
    have hio : SealIO s ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩ w w :=
      ⟨rfl, .inl ⟨hc, rfl, rfl⟩⟩
    exact wp_seal_tail s .Clean _ h.shape h.small h.size h.bufs h.alive h.out Q
      (hok · _ w · hio) (fun w' hr _ => hcrash _ w w' hio hr)
  · have hp : (startSyncSt SyncState.Dirty s.blob).result w ≠ .panic :=
      startSyncSt_noPanic_any SyncState.Dirty s.blob.val w
    rw [hc, (startSyncSt_unwLe SyncState.Dirty s.blob _).wp_eq hp]
    unfold startSyncSt
    simp only [List.map_nil, M.unwinding_nil]
    show wp (M.onDrops [] (do
        let hh ← M.withDrops _ (← commonware_runtime.Blob.start_sync s.blob)
        pure ((⟨commonware_runtime.utils.handle.Handle.await hh⟩ :
            commonware_runtime.utils.handle.Handle Unit),
          SyncState.Pending (completionOfHandle hh)))) _ w
    rw [wp_onDrops, ArcBlob.start_sync_eq, wp_call_await_drops, blob_start_sync_await, wp_bind]
    unfold M.issue
    rw [wp_op]
    cases hx : w.exec (.issue (.sync s.blob.val.id)) with
    | next t w₁ =>
      dsimp only
      simp only [Post.bind_ok, wp_pure]
      have hcells : w₁.cells = w.cells := by
        simp only [World.exec, Exec.next.injEq] at hx
        obtain ⟨-, rfl⟩ := hx
        exact World.background_cells _ _ _
      have h₁ := h.cells hcells
      have hio : SealIO s ⟨commonware_runtime.utils.handle.Handle.await (syncHandle t)⟩ w w₁ :=
        ⟨hcells, .inr ⟨hc, t, hx, rfl⟩⟩
      have htip : tipOf w₁ s = tipOf w s :=
        (h.shape.frame ⟨by rw [hcells]; exact Nat.le_refl _, fun _ _ => by rw [hcells]⟩).2
      exact wp_seal_tail s _ _ h₁.shape h₁.small h₁.size h₁.bufs h₁.alive h₁.out Q
        (fun x w' a1 a2 a3 a4 a5 a6 => hok x _ w₁ w' hio a1 a2 a3 a4 a5 fun h0 => by
          obtain ⟨b, hb, hv⟩ := a6 h0
          exact ⟨b, hb, hv.trans (by rw [htip])⟩) (fun w' hr _ => hcrash _ w₁ w' hio hr)
    | crash w₁ => exact absurd hx (exec_issue_ne_crash _ _ _)
    | hang => simp [World.exec] at hx

end quiet

end Commonware.Proofs.PagedSeal
