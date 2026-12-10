import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.PagedReadWorld

/-!
# Reading ahead (`top_up` and `read_batch` of `read.rs`)

```text
 queue (inflight)     [ batch at blob_page ][ next batch ][ next batch ]      at most 3
 read_batch           front batch starts at blob_page?
                        yes: pop it, top up the queue, wait for it
                               Ok   -> its bytes
                               Err  -> demand path
                        no:  demand path
 demand path          clear the queue, start the batch at blob_page, top up, wait for it
```

A batch that is cleared from the queue is not cancelled in the model: its read stays pending
and may complete at any later step. `Env` holds for the new queue in every world, and the
predicate `S` it carries is kept whatever those reads do (`PagedReadWorld.lean`).

The theorems do not assume that the queue is contiguous or starts at the position. That is the
state a fill leaves when its future is dropped after it took the front batch.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedRead

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Paged
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.read (PageReader Replay ReplayBuf BufferState Inflight)


/-- `Inflight::end`: "The page after the batch's last page." -/
theorem inflight_end_eq (x : Inflight) (h : x.first_page.toNat + x.pages.val.toNat < 2 ^ 64) :
    Inflight.end x = pure (x.first_page.toNat + x.pages.val.toNat).toUInt64 := by
  unfold Inflight.end
  simp only [widen_usize_u64, pure_bind]
  rw [u64_add_eq h]
  rfl

/-- A reader with another queue has the same shape. -/
theorem ReaderOk.with_inflight {img : Img} {g : Geom} {rd : PageReader Blob} (h : ReaderOk img g rd)
    (q : Deque Inflight) : ReaderOk img g { rd with inflight := q } :=
  ⟨h.ps_pos, h.ps_lt, h.ps_eq, h.pps_eq, h.pbs_eq, h.lbs_eq, h.tail_lt, h.partial_eq, h.batch,
    h.room, h.lend, h.pend⟩

/--
`PageReader::top_up`: "Start batches after the queued ones, or after `consumed_end` when none
is queued, until `MAX_READ_AHEAD` are in flight or the blob ends." On a reader whose queue is
within the stored pages it always returns `Ok`: it never dies and never panics. Only the queue
changes, it holds at most 3 batches, and every batch in it is a started read.
-/
theorem wp_top_up {S : World → Prop} {img : Img} {g : Geom} {v : Bytes} (rd : PageReader Blob)
    (hS : World.Stable (StartFoot rd.blob.val.id) S) (hrd : ReaderOk img g rd) (ce : U64)
    (hce : ce.toNat ≤ g.full) (hlen : (items rd.inflight).length ≤ 3) {w : World}
    (henv : Env S g rd.blob.val.id v (items rd.inflight) w)
    {lent : List (PageReader Blob → M Unit)} :
    wp (PageReader.top_up.closure_0 rd ce lent)
      { ok := fun x w' => x.1 = .Ok () ∧ x.2 = { rd with inflight := x.2.inflight } ∧
          (items x.2.inflight).length ≤ 3 ∧
          Env S g rd.blob.val.id v (items x.2.inflight) w' } w := by
  unfold PageReader.top_up.closure_0
  have hfull : g.full < 2 ^ 64 := by
    have := hrd.pbs_eq
    have := rd.physical_blob_size.toNat_lt
    have := Nat.le_mul_of_pos_right g.full (show 0 < g.ps + 12 from Nat.succ_pos _)
    omega
  simp only [M.onDrops_pure_bind, wp_onDrops, dq_back, M.unwinding_pure, pure_bind]
  -- The first page to start: the end of the queue, or the page after the consumed batch.
  have hnext : ∃ next : U64,
      core.option.Option.map_or (items rd.inflight).getLast? ce Inflight.end = pure next ∧
        next.toNat ≤ g.full := by
    rw [core.option.Option.map_or_eq]
    cases hl : (items rd.inflight).getLast? with
    | none => exact ⟨ce, rfl, hce⟩
    | some x =>
      obtain ⟨t, -, -, -, hle⟩ := henv.2.2.2 x (List.mem_of_getLast? hl)
      refine ⟨_, inflight_end_eq x (by omega), ?_⟩
      rw [toNat_toUInt64 (by omega)]
      exact hle
  obtain ⟨next, hn, hnle⟩ := hnext
  rw [hn]
  simp only [M.unwinding_pure, pure_bind]
  refine wp_rustLoop_variant
    (fun s w' => (∃ q, s.2 = { rd with inflight := q }) ∧ (items s.2.inflight).length ≤ 3 ∧
      s.1.toNat ≤ g.full ∧ Env S g rd.blob.val.id v (items s.2.inflight) w')
    (fun s _ => 3 - (items s.2.inflight).length) ?_ ⟨⟨rd.inflight, rfl⟩, hlen, hnle, henv⟩
  rintro ⟨nx, self⟩ w1 ⟨⟨q, hq⟩, hl, hnx, he⟩
  simp only at hq hl hnx he
  subst hq
  simp only at hl he
  have e3 : (3 : Usize).val.toNat = 3 := rfl
  simp only [dq_len, M.unwinding_pure, pure_bind, usize_lt_eq,
    usz_n (show (items q).length < 2 ^ 64 by omega), e3]
  by_cases h3 : (items q).length < 3
  · simp only [h3, decide_true, ite_true, PageReader.start_batch, M.unwinding_pure, pure_bind,
      wp_withDrops_bind]
    -- Starting a batch cannot panic, so the caller's cleanups around its await never run.
    rw [wp_bind]
    refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
    rw [wp_withDrops]
    refine wp_mono (wp_start_batch { rd with inflight := q } hS (hrd.with_inflight q) nx hnx he)
      ?_ False.elim (fun _ => False.elim) False.elim
    rintro res w2 ⟨he2, hcase⟩
    rcases hcase with ⟨-, rfl⟩ | ⟨hlt, x, rfl, hfp, hpages, hbx⟩
    · simp only [Post.bind_ok, core.ops.try_trait.Try.branch, M.unwinding_pure, pure_bind,
        wp_pure, Post.loop_ok_inr]
      exact ⟨trivial, trivial, hl, he2⟩
    · obtain ⟨t, hrt, hticket, hpos, hle⟩ := hbx
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, M.unwinding_pure, pure_bind,
        inflight_end_eq x (by omega), dq_push_back, wp_pure, Post.loop_ok_inl]
      refine ⟨⟨⟨_, rfl⟩, ?_, ?_, he2.1, he2.2.1, he2.2.2.1, ?_⟩, ?_⟩
      · simp only [items_deque, List.length_append, List.length_singleton]
        omega
      · show (x.first_page.toNat + x.pages.val.toNat).toUInt64.toNat ≤ g.full
        rw [toNat_toUInt64 (by omega)]
        exact hle
      · intro y hy
        simp only [items_deque, List.mem_append, List.mem_singleton] at hy
        rcases hy with hy | rfl
        · exact he2.2.2.2 y hy
        · exact ⟨t, hrt, hticket, hpos, hle⟩
      · simp only [items_deque, List.length_append, List.length_singleton]
        omega
  · simp only [h3, decide_false, Bool.false_eq_true, ite_false, wp_pure, Post.loop_ok_inr]
    exact ⟨trivial, trivial, hl, he⟩

/-- A queued batch stays one: every effect of the footprint keeps its ticket. -/
theorem batchOk_stable (g : Geom) (id : Nat) (v : Bytes) (x : Inflight) :
    World.Stable (ReadFoot id) fun w => BatchOk g id v w x := by
  constructor
  · rintro e he w r w' ⟨t, h1, h2, h3, h4⟩ hx
    exact ⟨t, h1, (readTicket_stable t id _ _ v).next e (readFoot_spares he) w r w' h2 hx, h3, h4⟩
  · rintro e he w w' ⟨t, h1, h2, h3, h4⟩ hx
    exact ⟨t, h1, (readTicket_stable t id _ _ v).crash e (readFoot_spares he) w w' h2 hx, h3, h4⟩

/-- What `read_batch` returns for a reader at page `bp`, from world `w` to `w'` with the
handles `hs` held throughout: a new buffer of a batch of whole pages from that page as the
blob shows them, valid with `hs`, or a read error of such a range. `hs` keep their cells and
their bytes. -/
def ReadBatchResult (g : Geom) (v : Bytes) (bp : Nat) (hs : List Buf.Handle) (w w' : World)
    (res : RRes (Usize × commonware_runtime.iobuf.bufs.IoBufsMut)) : Prop :=
  Buf.Keeps (Buf.foot w hs) w w' ∧ Buf.Unmoved hs w w' ∧
    ((∃ pages bufs, res = .Ok (pages, bufs) ∧ 0 < pages.val.toNat ∧
        bp + pages.val.toNat ≤ g.full ∧ Buf.Bufs w' (.muts bufs :: hs) ∧
        Buf.view w' (.muts bufs) =
          some (v.extract (bp * g.pps) (bp * g.pps + pages.val.toNat * g.pps)) ∧
        bp * g.pps + pages.val.toNat * g.pps ≤ v.size ∧ pages.val.toNat * g.pps < 2 ^ 63) ∨
      ∃ e0 m, res = .Err (ofModel e0) ∧ Buf.Bufs w' hs ∧ ReadError (bp * g.pps) (m * g.pps) v e0)

/-- Two steps that each keep the cells and bytes of `hs` keep them together. -/
theorem keeps_unmoved_trans {hs : List Buf.Handle} {w w1 w2 : World}
    (hk1 : Buf.Keeps (Buf.foot w hs) w w1) (hu1 : Buf.Unmoved hs w w1)
    (hk2 : Buf.Keeps (Buf.foot w1 hs) w1 w2) (hu2 : Buf.Unmoved hs w1 w2) :
    Buf.Keeps (Buf.foot w hs) w w2 ∧ Buf.Unmoved hs w w2 :=
  ⟨Buf.keeps_trans_foot hk1 hk2, fun x hx => (hu2 x hx).trans (hu1 x hx)⟩

/-- Two steps that spare `hs` and keep their bytes spare them and keep their bytes. -/
theorem spared_unmoved_trans {hs : List Buf.Handle} {w w1 w2 : World}
    (hk1 : Buf.Spared hs w w1) (hu1 : Buf.Unmoved hs w w1)
    (hk2 : Buf.Spared hs w1 w2) (hu2 : Buf.Unmoved hs w1 w2) :
    Buf.Spared hs w w2 ∧ Buf.Unmoved hs w w2 :=
  ⟨hk1.trans hk2, fun x hx => (hu2 x hx).trans (hu1 x hx)⟩

/-- A result from a world with the same cells and bytes of `hs` as `w` is one from `w`. -/
theorem ReadBatchResult.pre {g : Geom} {v : Bytes} {bp : Nat} {hs : List Buf.Handle}
    {w w1 w' : World} {res : RRes (Usize × commonware_runtime.iobuf.bufs.IoBufsMut)}
    (h : ReadBatchResult g v bp hs w1 w' res) (hk : Buf.Keeps (Buf.foot w hs) w w1)
    (hu : Buf.Unmoved hs w w1) : ReadBatchResult g v bp hs w w' res :=
  ⟨(keeps_unmoved_trans hk hu h.1 h.2.1).1, (keeps_unmoved_trans hk hu h.1 h.2.1).2, h.2.2⟩

/--
`PageReader::read_batch`: "Read the batch at the decoder's position, taking the one read ahead
for it when its read lands and reading on demand otherwise." For a reader that stands before
a stored page, in every world, with the handles `hs` held and valid:

- it returns a new buffer of a batch of whole pages from that page, exactly as the blob shows
  them, valid with `hs`, or the read error of the demand read. An error of a batch read ahead
  is not returned: the queue is discarded and the batch is read on demand. `hs` keep their
  cells and their bytes (`ReadBatchResult`).
- only the queue of the reader changes. The position does not move.
- it never panics (`expect("pages remain to be issued")` cannot fail) and never hangs.
- the process can die at a wait. Then, as at every return, `S` holds and the discarded reads
  are still pending.
-/
theorem wp_read_batch {S : World → Prop} {img : Img} {g : Geom} {v : Bytes}
    (rd : PageReader Blob) (hS : World.Stable (ReadFoot rd.blob.val.id) S) (hrd : ReaderOk img g rd)
    (hbp : rd.blob_page.toNat < g.full) (hlen : (items rd.inflight).length ≤ 3) {w : World}
    {hs : List Buf.Handle} (henv : Env S g rd.blob.val.id v (items rd.inflight) w)
    (hb : Buf.Bufs w hs) {lent : List (PageReader Blob → M Unit)} :
    wp (PageReader.read_batch.closure_0 rd lent)
      { ok := fun x w' => x.2 = { rd with inflight := x.2.inflight } ∧
          (items x.2.inflight).length ≤ 3 ∧ Env S g rd.blob.val.id v (items x.2.inflight) w' ∧
          ReadBatchResult g v rd.blob_page.toNat hs w w' x.1,
        crash := fun w' => Env S g rd.blob.val.id v [] w' } w := by
  unfold PageReader.read_batch.closure_0
  extract_lets bb158 bb143 msg t93 tt ff bb56 t8 t7 bb154
  have hfull : g.full < 2 ^ 64 := by
    have := hrd.pbs_eq
    have := rd.physical_blob_size.toNat_lt
    have := Nat.le_mul_of_pos_right g.full (show 0 < g.ps + 12 from Nat.succ_pos _)
    omega
  -- Starting reads keeps S, a queued batch and every cell.
  have hSt : ∀ (x : Inflight) (c : List CellSlot), World.Stable (StartFoot rd.blob.val.id)
      fun w' => (S w' ∧ BatchOk g rd.blob.val.id v w' x) ∧ w'.cells = c := fun x c =>
    ((hS.and (batchOk_stable g rd.blob.val.id v x)).mono fun _ h => h.1).and
      ((cells_stable c).mono fun _ h => h.2)
  -- The wait for a batch at the position, with its result as read_batch returns it.
  have hwait : ∀ (x : Inflight) (q : Deque Inflight) (w1 : World), x.first_page = rd.blob_page →
      (items q).length ≤ 3 → Env S g rd.blob.val.id v (items q) w1 →
      BatchOk g rd.blob.val.id v w1 x →
      Buf.Bufs w1 hs →
      wp (Inflight.wait.closure_0 x)
        { ok := fun res w' => Env S g rd.blob.val.id v (items q) w' ∧
            ((∃ bufs, res = .Ok bufs ∧
              ReadBatchResult g v rd.blob_page.toNat hs w1 w' (.Ok (x.pages, bufs))) ∨
            (∃ e, res = .Err e ∧ ReadBatchResult g v rd.blob_page.toNat hs w1 w' (.Err e))),
          crash := fun w' => Env S g rd.blob.val.id v [] w' } w1 := by
    intro x q w1 hfp hq he1 hbx hb1
    obtain ⟨t, hrt, hticket, hpos, hle⟩ := hbx
    refine wp_mono (wp_inflight_wait hS x he1 ⟨t, hrt, hticket, hpos, hle⟩ hb1) ?_ False.elim
      (fun _ h => h.mono (fun _ hx => nomatch hx)) False.elim
    rintro res w2 ⟨he2, hk, hu, hres⟩
    refine ⟨he2, ?_⟩
    rw [hfp] at hres hle
    rcases hres with ⟨bufs, rfl, hb2, hview, hin, h63⟩ | ⟨e0, rfl, hb2, herr⟩
    · exact Or.inl ⟨bufs, rfl, hk, hu, Or.inl ⟨_, _, rfl, hpos, hle, hb2, hview, hin, h63⟩⟩
    · exact Or.inr ⟨_, rfl, hk, hu, Or.inr ⟨e0, _, rfl, hb2, herr⟩⟩
  -- The demand path: discard the queue and read the batch at the position.
  have hdemand : ∀ (q : Deque Inflight) (w1 : World),
      (∀ y ∈ items q, ∃ t, y.read = readHandle t) → Env S g rd.blob.val.id v [] w1 →
      Buf.Bufs w1 hs →
      wp (bb56 { rd with inflight := q })
        { ok := fun x w' => x.2 = { rd with inflight := x.2.inflight } ∧
            (items x.2.inflight).length ≤ 3 ∧ Env S g rd.blob.val.id v (items x.2.inflight) w' ∧
            ReadBatchResult g v rd.blob_page.toNat hs w1 w' x.1,
          crash := fun w' => Env S g rd.blob.val.id v [] w' } w1 := by
    intro q w1 hq he1 hb1
    simp only [bb56, bb158, bb143, msg, t93, tt, ff, dq_clear_inflight _ hq, pure_bind,
      PageReader.start_batch, PageReader.top_up, Inflight.wait, wp_withDrops_bind]
    rw [wp_bind]
    refine wp_mono (wp_start_batch { rd with inflight := deque [] }
      ((hS.mono fun _ h => h.1).and ((cells_stable w1.cells).mono fun _ h => h.2))
      (hrd.with_inflight _) rd.blob_page (Nat.le_of_lt hbp) (q := [])
      ⟨⟨he1.1, rfl⟩, he1.2.1, he1.2.2.1, fun _ h => nomatch h⟩) ?_ False.elim
      (fun _ => False.elim) False.elim
    rintro res w2 ⟨⟨⟨hs2, hc2⟩, ht2, hst2, -⟩, hcase⟩
    rcases hcase with ⟨hge, -⟩ | ⟨hlt, x, rfl, hfp, hpages, hbx⟩
    · omega
    · obtain ⟨t, hrt, hticket, hpos, hle⟩ := hbx
      have hbx : BatchOk g rd.blob.val.id v w2 x := ⟨t, hrt, hticket, hpos, hle⟩
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
        core.option.Option.expect, inflight_end_eq x (by omega), wp_withDrop_bind,
        wp_withDrops_bind]
      rw [wp_bind]
      refine wp_mono (wp_top_up { rd with inflight := deque [] } (hSt x w1.cells)
        (hrd.with_inflight _) (x.first_page.toNat + x.pages.val.toNat).toUInt64
        (by rw [toNat_toUInt64 (by omega)]; exact hle) (by simp)
        (w := w2) ⟨⟨⟨hs2, hbx⟩, hc2⟩, ht2, hst2, by simp⟩) ?_ False.elim
        (fun _ => False.elim) False.elim
      rintro ⟨r1, rd1⟩ w3 ⟨hr1, hrd1, hl1, ⟨⟨hs3, hbx3⟩, hc3⟩, ht3, hst3, hq3⟩
      simp only at hr1 hrd1 hl1 hq3
      subst hr1
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind]
      rw [wp_bind, wp_withDrops]
      refine wp_mono (hwait x rd1.inflight w3 hfp hl1 ⟨hs3, ht3, hst3, hq3⟩ hbx3
        (bufs_of_cells hb1 hc3).1) ?_ False.elim (fun _ h => h) False.elim
      rintro res w4 ⟨he4, hres⟩
      rcases hres with ⟨bufs, rfl, hrr⟩ | ⟨e, rfl, hrr⟩
      · simp only [Post.bind_ok, pure_bind, wp_pure]
        exact ⟨hrd1, hl1, he4, hrr.pre (Buf.keeps_of_cells hc3) (bufs_of_cells hb1 hc3).2⟩
      · simp only [Post.bind_ok, pure_bind, wp_pure,
          core.ops.try_trait.FromResidual.from_residual, from_self, drop_glue_if_inflight hrt]
        exact ⟨hrd1, hl1, he4, hrr.pre (Buf.keeps_of_cells hc3) (bufs_of_cells hb1 hc3).2⟩
  simp only [M.onDrops_pure_bind, wp_onDrops, t7, t8, bb158]
  rw [dq_pop_front_if, wp_bind]
  cases hq : items rd.inflight with
  | nil =>
    simp only [wp_pure, Post.bind_ok]
    exact hdemand rd.inflight w (by rw [hq]; exact fun _ h => nomatch h)
      (henv.mono (fun _ h => nomatch h)) hb
  | cons x rest =>
    rw [hq] at henv hlen
    simp only [PageReader.read_batch.closure_0.closure_0, pure_bind]
    by_cases hfp : x.first_page = rd.blob_page
    · have hbx := henv.2.2.2 x (by simp)
      obtain ⟨t, hrt, hticket, hpos, hle⟩ := hbx
      have hbx : BatchOk g rd.blob.val.id v w x := ⟨t, hrt, hticket, hpos, hle⟩
      have hbeq : (x.first_page == rd.blob_page) = true := by simp [hfp]
      simp only [hbeq, ite_true, wp_pure, Post.bind_ok,
        inflight_end_eq x (by omega), pure_bind, PageReader.top_up, Inflight.wait,
        wp_withDrop_bind, wp_withDrops_bind, bb154, tt, ff]
      rw [wp_bind]
      refine wp_mono (wp_top_up { rd with inflight := deque rest } (hSt x w.cells)
        (hrd.with_inflight _) (x.first_page.toNat + x.pages.val.toNat).toUInt64
        (by rw [toNat_toUInt64 (by omega)]; exact hle)
        (by simp only [items_deque]; simp only [List.length_cons] at hlen; omega)
        (w := w) ⟨⟨⟨henv.1, hbx⟩, rfl⟩, henv.2.1, henv.2.2.1, fun y hy => henv.2.2.2 y (by
          simp only [items_deque] at hy
          exact List.mem_cons_of_mem _ hy)⟩) ?_ False.elim (fun _ => False.elim) False.elim
      rintro ⟨r1, rd1⟩ w3 ⟨hr1, hrd1, hl1, ⟨⟨hs3, hbx3⟩, hc3⟩, ht3, hst3, hq3⟩
      simp only at hr1 hrd1 hl1 hq3
      subst hr1
      obtain ⟨q1, rfl⟩ : ∃ q1, rd1 = { rd with inflight := q1 } := ⟨_, hrd1⟩
      have ⟨hb3, hu3⟩ := bufs_of_cells hb hc3
      simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind]
      rw [wp_bind, wp_withDrops]
      refine wp_mono (hwait x q1 w3 hfp hl1 ⟨hs3, ht3, hst3, hq3⟩ hbx3 hb3) ?_ False.elim
        (fun _ h => h) False.elim
      rintro res w4 ⟨he4, hres⟩
      rcases hres with ⟨bufs, rfl, hrr⟩ | ⟨e, rfl, hrr⟩
      · simp only [Post.bind_ok, pure_bind, drop_glue_if_inflight hrt, bb158, wp_pure]
        exact ⟨trivial, hl1, he4, hrr.pre (Buf.keeps_of_cells hc3) hu3⟩
      · simp only [Post.bind_ok]
        have hrr' := hrr.pre (Buf.keeps_of_cells hc3) hu3
        obtain ⟨hk4, hu4, hr4⟩ := hrr'
        have hb4 : Buf.Bufs w4 hs := by
          rcases hr4 with ⟨_, _, hc, -⟩ | ⟨e0, m, -, hb4, -⟩
          · cases hc
          · exact hb4
        refine wp_mono (hdemand q1 w4 he4.reads (he4.mono (fun _ h => nomatch h)) hb4) ?_ id
          (fun _ h => h) id
        rintro y w5 ⟨h1, h2, h3, h4⟩
        exact ⟨h1, h2, h3, h4.pre (Buf.keeps_trans_foot (Buf.keeps_of_cells hc3) hrr.1) hu4⟩
    · have hne : (x.first_page == rd.blob_page) = false := by simpa using hfp
      simp only [hne, Bool.false_eq_true, ite_false, wp_pure, Post.bind_ok]
      exact hdemand (deque (x :: rest)) w henv.reads (henv.mono (fun _ h => nomatch h)) hb

end Commonware.Proofs.PagedRead
