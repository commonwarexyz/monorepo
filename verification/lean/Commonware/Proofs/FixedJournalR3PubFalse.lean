import Commonware.Proofs.FixedJournalLawsWriterLive
import Commonware.Proofs.Glue.JournalEnv
import Commonware.Proofs.FixedRecoveryFill
import Commonware.Proofs.MetadataRealStore
import Commonware.Proofs.ArcBlob
import Commonware.Proofs.PagedWriterInv
import Commonware.Proofs.PagedWriterFrames

/-!
# The drop of a blob handle does not meet `stepPost (BlobStep ..)`

The journal proofs ask of each destructor of the opaque parts the one relation step law
`stepPost (BlobStep C home Backed) w` (`Glue/JournalEnv.lean`). Its return clause asks
`StoreKept`: every live store handle is still live where the step returns. At the model
storage with `C := storeContract n` this is false for the drop of a blob handle of a live store:
the drop releases the lease of its open at once (`Request.instant`), and the store, which holds
the lease of both its copies, is not live where the drop returns.

```text
 w0         liveStore live, nothing pending
  |  drop of blob handle 0 of liveStore: the close takes effect at its issue
  v
 w0.closed 0   the lease of copy 0 is released: liveStore is not live   close_own_not_live
```

So no law that asks this one relation of the destructor of a blob handle has an instance at
the model storage (`drop_blob_not_blobStep`). The journal proofs state each destructor with two
relations (`Glue/JournalModelDrop.lean`).

`BTreeMap::extend` of the recovered writers has an effect when a key repeats: it drops the
writer it replaces (`extend_not_pure`).
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal
open Commonware.Proofs.FixedJournal.LawsW (live_tape cutAt_not_live)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open commonware_runtime.utils.buffer.paged.writer (Recovering)

/-! ## Runs that die or return in a known world -/

/-- Every postcondition that `m` meets from `w` accepts a crash in `w'`. -/
def DiesAt {α : Type} (m : M α) (w w' : World) : Prop := ∀ Q : Post α, wp m Q w → Q.crash w'

/-- Every postcondition that `m` meets from `w` accepts the return of `a` in `w'`. -/
def RetAt {α : Type} (m : M α) (a : α) (w w' : World) : Prop :=
  ∀ Q : Post α, wp m Q w → Q.ok a w'

theorem RetAt.pure {α : Type} (a : α) (w : World) : RetAt (Pure.pure a) a w w :=
  fun Q h => by rwa [wp_pure] at h

theorem RetAt.bind {α β : Type} {m : M α} {k : α → M β} {a : α} {b : β} {w w₁ w₂ : World}
    (h₁ : RetAt m a w w₁) (h₂ : RetAt (k a) b w₁ w₂) : RetAt (m >>= k) b w w₂ :=
  fun Q h => by
    rw [wp_bind] at h
    exact h₂ Q (h₁ _ h)

theorem DiesAt.left {α β : Type} {m : M α} {k : α → M β} {w w' : World}
    (h : DiesAt m w w') : DiesAt (m >>= k) w w' :=
  fun Q hq => by
    rw [wp_bind] at hq
    exact h _ hq

theorem DiesAt.right {α β : Type} {m : M α} {k : α → M β} {a : α} {w w₁ w' : World}
    (h₁ : RetAt m a w w₁) (h₂ : DiesAt (k a) w₁ w') : DiesAt (m >>= k) w w' :=
  fun Q hq => by
    rw [wp_bind] at hq
    exact h₂ Q (h₁ _ hq)

/-! ## A world with a live store whose next oracle answer is a crash -/

/-- `liveWorld` of the store examples, where the generated `Wrapper::empty` made the buffers
of `liveStore`, with an oracle that answers every request with a crash. -/
noncomputable def w0 : World := { liveWorld with tape := fun _ => 1 }

theorem w0_disk : w0.disk = world0.disk := liveWorld_stays.1

theorem w0_live
    (n : Nat) : (storeContract n).Live liveStore w0 :=
  (storeContract_live_iff n liveStore w0).2
    ⟨live_tape (.inl liveStore_idle) _, by rw [w0_disk]; exact linksAgree_world0⟩

theorem w0_fresh : w0.Fresh := ⟨liveStore_idle.fresh.done, liveStore_idle.fresh.pending⟩

/--
A run that dies inside an awaited request other than a store sync does not meet
`stepPost (BlobStep (storeContract n) home Backed) w` from a world with a live store: the
crash clause asks the store to be live in a world where the request is pending. The request
may start in a world `w'` other than `w` with nothing pending, such as `w` after a step on a
count cell.
-/
theorem not_blobStep_of_dies
    {α : Type} (n : Nat) (home : Config Unit)
    (Backed : Disk → U64 → Prop) {m : M α} {w w' : World} {s : Store}
    (hl : (storeContract n).Live s w) (hi : w'.pending = []) {req : Request}
    (hreq : ∀ id, req ≠ .sync id) (hd : DiesAt m w (w'.cutAt req))
    (ok : α → World → Prop) :
    ¬ wp m (stepPost (BlobStep (storeContract n) home Backed) w ok) w := fun h =>
  cutAt_not_live hi hreq ((hd _ h).1.1 s hl).1

/-! ## The drop of a blob handle -/

/--
No destructor law of a blob handle in the shape `stepPost (BlobStep (storeContract n) home
Backed)` holds at the model storage. The drop of blob handle 0 of `liveStore` in `w0` releases
the lease of its copy 0 at once and returns in `w0.closed` of that handle, where `liveStore` is
not live.
-/
theorem drop_blob_not_blobStep
    (n : Nat) (home : Config Unit)
    (Backed : Disk → U64 → Prop) :
    ¬ ∀ (b : SBlob) (w : World),
      wp (core.mem.drop_glue b)
        (stepPost (BlobStep (storeContract n) home Backed) w fun _ _ => True) w := fun h => by
  have hl : LiveIdle liveStore w0 := liveStore_idle.congr rfl liveStore_idle.idle w0_fresh rfl
  have h1 : wp (copy liveStore._0 0).blob.close
      (stepPost (BlobStep (storeContract n) home Backed) w0 fun _ _ => True) w0 :=
    h (copy liveStore._0 0).blob w0
  rw [wp_close hl.idle hl.fresh] at h1
  exact LawsW.close_own_not_live hl (by decide)
    ((storeContract_live_iff n liveStore _).1 (h1.1.1.1 liveStore (w0_live n))).1

/-! ## The recovered writers

A writer holds its blob handle in a counted `Arc`. In `wc` the count cell of `arc0`, the
first cell after those of `w0`, holds one reference. The writer's tip is the empty one that
`Buffer::from` makes from `wc`, in `wt`, where the count cell is unchanged. So the drop of a
writer on `arc0` releases the last reference and closes blob handle 0 in `wzt`, where the count
cell holds 0.

```text
 wc = w0 + count cell cnt0 (1)  --Buffer::from-->  wt  --release-->  wzt (count 0)
                                                         --close of blob 0-->  dies
```
-/

/-- A page cache handle. Its contents do not matter here. -/
def cache0 : commonware_runtime.utils.buffer.paged.cache.CacheRef :=
  ⟨⟨1, by decide⟩, default, default⟩

/-- The cell after the cells of `w0`. -/
noncomputable def cnt0 : Nat := w0.cells.length

/-- `w0` with one cell more: the count cell of `arc0`, which holds one reference. -/
noncomputable def wc : World := w0.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩

/-- `wc` after the release of the last reference of `arc0`. -/
noncomputable def wz : World := wc.setCell cnt0 ⟨Cell.enc (Std.Count.down ⟨1⟩), .free⟩

/-- The counted `Arc` of blob handle 0, the handle of copy 0 of `liveStore`, with its count
cell `cnt0` in `wc`. -/
noncomputable def arc0 : Std.Arc SBlob := ⟨(⟨0⟩ : Commonware.Runtime.Blob), ⟨cnt0⟩⟩

theorem wc_fresh : wc.Fresh := ⟨w0_fresh.1, w0_fresh.2⟩

theorem cnt0_lt : cnt0 < wc.cells.length := by simp [wc, World.addCell, cnt0]

theorem wc_holds : wc.Holds arc0.strong.id (⟨1⟩ : Usize) .free := by
  simp [World.Holds, wc, World.addCell, arc0, cnt0]

/-- The empty tip that `Buffer::from(0, &[], 2, 1)` makes from `wc`, and the world after. -/
noncomputable def tip0 : commonware_runtime.utils.buffer.paged.tip.Buffer × World :=
  Classical.choose (PagedInv.tip_empty_runs wc (Buf.bufs_nil wc) ⟨2⟩ ⟨1⟩ (by decide) (by decide)
    (by decide))

theorem tip0_spec :
    (commonware_runtime.utils.buffer.paged.tip.Buffer.«from» 0 #[] ⟨2⟩ ⟨1⟩).result wc =
        .ok tip0.1 tip0.2
      ∧ PagedTip.Laws.Inv tip0.2 [] tip0.1 ∧ PagedTip.Laws.content tip0.2 tip0.1 = #[]
      ∧ tip0.1.offset = 0 ∧ tip0.1.capacity = ⟨2⟩ ∧ tip0.1.page_size = ⟨1⟩
      ∧ PagedTip.un tip0.1.len = 0 ∧ Buf.Unmoved [] wc tip0.2
      ∧ Buf.Stays (Buf.foot wc []) wc tip0.2
      ∧ Buf.FootFrom (Buf.foot wc []) wc tip0.2 [.bufs tip0.1.«prefix», .mut tip0.1.tail] :=
  Classical.choose_spec
    (PagedInv.tip_empty_runs wc (Buf.bufs_nil wc) ⟨2⟩ ⟨1⟩ (by decide) (by decide)
    (by decide))

/-- `wc` after the empty tip was made: only new cells and the oracle position differ. -/
noncomputable def wt : World := tip0.2

/-- `wt` after the release of the last reference of `arc0`. -/
noncomputable def wzt : World := wt.setCell cnt0 ⟨Cell.enc (Std.Count.down ⟨1⟩), .free⟩

theorem wt_stays : Buf.Stays [] wc wt := by
  have h := tip0_spec.2.2.2.2.2.2.2.2.1
  rwa [Buf.foot_nil] at h

theorem wt_fresh : wt.Fresh :=
  ⟨by rw [wt_stays.2.2.1, wt_stays.2.2.2.1]; exact wc_fresh.1,
    by rw [wt_stays.2.1, wt_stays.2.2.2.1]; exact wc_fresh.2⟩

theorem wt_holds : wt.Holds arc0.strong.id (⟨1⟩ : Usize) .free := by
  have h := wt_stays.2.2.2.2.2.2.2.2.2.2 cnt0 cnt0_lt List.not_mem_nil
  show wt.cells[cnt0]? = some ⟨Cell.enc (⟨1⟩ : Usize), .free⟩
  rw [h]
  exact wc_holds

theorem wzt_pending : wzt.pending = [] := wt_stays.2.1.trans liveStore_idle.idle

/-- `liveStore` is live in `wt`: its buffers reach cells of `w0` only, and no cell of `w0`
changed. -/
theorem wt_live
    (n : Nat) : (storeContract n).Live liveStore wt := by
  have h : LiveIdle liveStore w0 := liveStore_idle.congr rfl liveStore_idle.idle w0_fresh rfl
  have hk : Buf.Keeps (Buf.foot w0 (bufsOf liveStore._0 ++ [])) w0 wt := by
    refine ⟨Nat.le_trans (by simp [wc, World.addCell]) wt_stays.2.2.2.2.2.2.2.2.2.1,
      fun i hi => ?_⟩
    have hlt := Buf.foot_lt h.shows.bufs i hi
    have hlt' : i < wc.cells.length := by simp [wc, World.addCell]; omega
    rw [wt_stays.2.2.2.2.2.2.2.2.2.2 i hlt' List.not_mem_nil]
    simp [wc, World.addCell, List.getElem?_append_left hlt]
  obtain ⟨hv, hb, he⟩ := h.valid.frame h.shows hk
  have hd : wt.disk = w0.disk := wt_stays.1
  refine (storeContract_live_iff n liveStore wt).2 ⟨.inl ⟨hv,
    wt_stays.2.1.trans liveStore_idle.idle, wt_fresh, h.quiet,
    fun i hi2 => by rw [he i hi2, hd]; exact h.copies i hi2, hb⟩,
    by rw [hd, w0_disk]; exact linksAgree_world0⟩

/-- A paged writer in phase `P` on blob handle 0, held through `arc0`, with the empty tip of
`tip0`. -/
noncomputable def writer0 (P : Type) :
    commonware_runtime.utils.buffer.paged.writer.Writer SBlob P :=
  commonware_runtime.utils.buffer.paged.writer.Writer.make (phase := ⟨⟩) (blob := arc0)
    (current_page := 0) (partial_page_state := none) (durable_page_state := none)
    (sync_state := .Clean) (id := 0) (cache_ref := cache0) (buffer := tip0.1)

/-- Recovered writers: one writer, at index 0. -/
noncomputable def pending0 : FixedRecovery.Pending Storage := ⟨[(0, writer0 _)]⟩

/-! ## The blob set -/

/-- A blob set whose tail writer is on blob handle 0 and that has no sealed blob. -/
noncomputable def writable0 : Writable Storage where
  partition := ⟨⟨⟩, "", cache0, ⟨1, by decide⟩⟩
  metrics := ⟨⟨⟩, ⟨⟩, ⟨⟩⟩
  tail := writer0 _
  oldest_blob_index := 0
  sealed := #[]
  sealed_snapshot := none
  tail_predecessor_sync := none

/-! ## Two recovered writers on one count cell -/

/-- No postcondition holds of `m` from `w`: the run reaches undefined behaviour. -/
def UbAt {α : Type} (m : M α) (w : World) : Prop := ∀ Q : Post α, ¬ wp m Q w

/-- `UbAt` reads only what `wp` reads: two computations with the same `wp` from `w`. -/
theorem UbAt.of_wp_eq {α : Type} {m m' : M α} {w : World} (he : ∀ Q, wp m Q w = wp m' Q w)
    (h : UbAt m' w) : UbAt m w := fun Q hq => h Q (he Q ▸ hq)

theorem UbAt.left {α β : Type} {m : M α} {k : α → M β} {w : World} (h : UbAt m w) :
    UbAt (m >>= k) w := fun Q hq => by
  rw [wp_bind] at hq
  exact h _ hq

/-- A drop of parts whose first part is undefined behaviour is undefined behaviour. -/
theorem UbAt.dropParts {c : M Unit} {cs : List (M Unit)} {w : World} (h : UbAt c w) :
    UbAt (M.dropParts (c :: cs)) w := fun Q hq => by
  have hub : c.result w = .ub := by
    have h' := h { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True }
    rw [wp_def] at h'
    cases hr : c.result w <;> simp_all [Post.holds]
  rw [wp_def, M.result_dropParts_ub hub] at hq
  exact hq

/-- A drop of parts whose first part does not panic, then more code: the first part, the rest
of the parts, then that code. -/
theorem UbAt.dropParts_cons {β : Type} {c : M Unit} {cs : List (M Unit)} {k : Unit → M β}
    {w : World} (hne : c.result w ≠ .panic) (h : UbAt ((c >>= fun _ => M.dropParts cs) >>= k) w) :
    UbAt (M.dropParts (c :: cs) >>= k) w := fun Q hq => by
  apply h Q
  rw [wp_bind] at hq ⊢
  rw [wp_def, M.result_dropParts_cons c cs w hne, ← wp_def] at hq
  exact hq

/-- A drop of two parts whose sequence is undefined behaviour is undefined behaviour: the first
part does not panic there, so the drop runs the two parts in sequence. -/
theorem UbAt.dropParts_two_of_seq {a b : M Unit} {w : World} (h : UbAt (a >>= fun _ => b) w) :
    UbAt (M.dropParts [a, b]) w := fun Q hq => by
  have hne : a.result w ≠ .panic := fun hp => h
    { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True } (by
      rw [wp_bind, wp_def, hp]; trivial)
  exact h Q (by rw [← M.wp_dropParts_two hne]; exact hq)

theorem UbAt.right {α β : Type} {m : M α} {k : α → M β} {a : α} {w w₁ : World}
    (h₁ : RetAt m a w w₁) (h₂ : UbAt (k a) w₁) : UbAt (m >>= k) w := fun Q hq => by
  rw [wp_bind] at hq
  exact h₂ Q (h₁ _ hq)

/-- A run whose every postcondition accepts a return from which the continuation reaches
undefined behaviour: with the continuation it reaches undefined behaviour. -/
theorem UbAt.of_ret {α β : Type} {m : M α} {k : α → M β} {w : World}
    (h : ∀ Q : Post α, wp m Q w → ∃ a w₁, Q.ok a w₁ ∧ UbAt (k a) w₁) : UbAt (m >>= k) w :=
  fun Q hq => by
    rw [wp_bind] at hq
    obtain ⟨a, w₁, hok, hub⟩ := h _ hq
    exact hub Q hok

/-- Recovered writers: the writer `x` at the keys 0 and 1, so the two entries hold one `Arc`
and share its count cell. No Rust program reaches this state: the model can state it. -/
def twice (x : FixedRecovery.Wr Storage) : FixedRecovery.Pending Storage := ⟨[(0, x), (1, x)]⟩

/-- The count cell of `arc0` after the release of its last reference. -/
def zeroSlot : CellSlot := ⟨Cell.enc (Std.Count.down ⟨1⟩), .free⟩

/-- The drop of `arc0` from a world with nothing pending whose count cell of `arc0` holds 1: it
releases the last reference and closes blob handle 0, which takes effect at once. -/
theorem retAt_drop_arc0 {w : World} (h1 : w.Holds arc0.strong.id (⟨1⟩ : Usize) .free)
    (hi : w.pending = []) (hf : w.Fresh) (_ht : w.tape w.pos ≠ 1) :
    RetAt (core.mem.drop_glue arc0) () w ((w.setCell arc0.strong.id zeroSlot).closed 0) :=
  fun Q hq => by
    rw [Std.Arc.drop_glue_eq, Std.Arc.wp_drop_of_holds arc0 h1] at hq
    simp only [show (⟨1⟩ : Usize).val.toNat = 1 from rfl, Nat.one_ne_zero, ite_false,
      ite_true] at hq
    have hq' : wp (arc0.val.close) Q (w.setCell arc0.strong.id zeroSlot) := hq
    have hi' : (w.setCell arc0.strong.id zeroSlot).pending = [] := hi
    rw [wp_close hi' (ArcBlob.fresh_setCell hf _ _)] at hq'
    exact hq'

/-- The drop of `arc0` where its count cell holds 0 is undefined behaviour. -/
theorem ubAt_drop_arc0 {w : World} (h0 : w.Holds arc0.strong.id (Std.Count.down ⟨1⟩) .free) :
    UbAt (core.mem.drop_glue arc0) w := fun Q hq => by
  have hz : (Std.Count.down ⟨1⟩ : Usize).val.toNat = 0 := by decide
  rw [Std.Arc.drop_glue_eq, Std.Arc.wp_drop_of_holds arc0 h0,
    ite_eq_left_of_eq_true _ _ (eq_true hz)] at hq
  exact hq

/--
The drop of the recovered writers needs the counts premise. Two writers that share one count
cell held at 1 each hold a reference on their own (`Alive`, all that `Writers` asks of a
writer through `PagedInv.Inv.alive`), but their count cells are not distinct, as `HeldW`
asks, and the generated drop of the map reaches undefined behaviour: the first drop releases
the last reference and closes the blob, then releases its tip buffer, and the second releases
a count of 0. Every error exit of `repair_to` drops the recovery and so this map.
`RepairReadyM.counts` (`WApart`, whose first part is `HeldW`) excludes the state.

Premises: the writer holds `arc0`, whose count cell holds 1 in `w`, nothing is pending, the
tickets are fresh, the next oracle answer is not a crash, and the handles of the writer's tip
are valid and do not reach the count cell (`twice_writer0_ub`: `writer0` in `wtOk` meets
them). Outcomes: no postcondition holds of the drop of `twice x` (`UbAt`).
-/
theorem pending_drop_needs_counts (x : FixedRecovery.Wr Storage) (hx : x.blob = arc0)
    {w : World} (h1 : w.Holds arc0.strong.id (⟨1⟩ : Usize) .free) (hi : w.pending = [])
    (hf : w.Fresh) (ht : w.tape w.pos ≠ 1) (hb : Buf.Bufs w (PagedInv.handles x))
    (hout : arc0.strong.id ∉ Buf.foot w (PagedInv.handles x)) :
    (∀ e ∈ (twice x).entries, e.2.blob.Alive w) ∧
      ¬ ((twice x).entries.map (·.2.blob.strong.id)).Nodup ∧
      UbAt (core.mem.drop_glue (twice x)) w := by
  refine ⟨fun e he => ?_, fun h => ?_, ?_⟩
  · simp only [twice, List.mem_cons, List.not_mem_nil, or_false] at he
    rcases he with rfl | rfl <;> exact ⟨⟨1⟩, .free, by rw [hx]; exact h1, by decide⟩
  · simp [twice] at h
  · -- The map drops its two entries as a slice. Each is a pair whose key drops without effect:
    -- the drop of the pair is that of x. The drop of x twice is undefined behaviour, so the first
    -- does not panic and the slice drop is the drop of x, then the drop of x.
    show UbAt (M.dropParts [M.dropParts [pure (), core.mem.drop_glue x],
      M.dropParts [pure (), core.mem.drop_glue x]]) w
    simp only [M.dropParts_pure_cons, M.dropParts_single]
    refine UbAt.dropParts_two_of_seq (UbAt.of_wp_eq (m' := core.mem.drop_glue x >>= fun _ =>
      (core.mem.drop_glue x >>= fun _ => (pure () : M Unit))) (fun Q => ?_) ?_)
    · simp [wp_bind, Post.bind, wp_erase, wp_pure]
    rw [PagedInv.drop_writer_eq, hx]
    -- The first release returns, so the drop of the writer is that release, then the tip.
    have hne : (core.mem.drop_glue arc0).result w ≠ .panic := fun hp => by
      have hw : wp (core.mem.drop_glue arc0) { ok := fun _ _ => True } w := by
        rw [Std.Arc.drop_glue_eq, Std.Arc.wp_drop_of_holds arc0 h1]
        simp only [show (⟨1⟩ : Usize).val.toNat = 1 from rfl, Nat.one_ne_zero, ite_false,
          ite_true]
        show wp (arc0.val.close) _ (w.setCell arc0.strong.id zeroSlot)
        have hi' : (w.setCell arc0.strong.id zeroSlot).pending = [] := hi
        rw [wp_close hi' (ArcBlob.fresh_setCell hf _ _)]
        trivial
      rw [wp_def, hp] at hw
      exact hw
    refine UbAt.dropParts_cons hne ?_
    rw [bind_assoc]
    -- The first release changes the count cell only, so the tip stays valid.
    have hk : Buf.Keeps (Buf.foot w (PagedInv.handles x)) w
        ((w.setCell arc0.strong.id zeroSlot).closed 0) :=
      ⟨by simp [World.closed, World.setCell], fun c hc =>
        List.getElem?_set_ne fun h => hout (by rw [show arc0.strong.id = c from h]; exact hc)⟩
    have hfz := Buf.foot_keeps hb hk
    have hz : ((w.setCell arc0.strong.id zeroSlot).closed 0).cells[arc0.strong.id]? =
        some zeroSlot := by
      show (w.cells.set arc0.strong.id zeroSlot)[arc0.strong.id]? = some zeroSlot
      exact List.getElem?_set_self (PagedInv.lt_of_holds h1)
    refine UbAt.right (retAt_drop_arc0 h1 hi hf ht) (UbAt.of_ret fun Q hq => ?_)
    rw [M.dropParts_single, wp_erase] at hq
    -- The tip drop returns and keeps the count cell at 0, so the second release is UB.
    obtain ⟨_, w₁, hq₁, -, -, -, hst⟩ := PagedFrame.wp_ok_exists
      (wp_and hq (PagedTip.Laws.wp_drop (b := x.buffer) (hs := []) (Buf.frame hb hk).1))
      (fun h => h.2) (fun _ h => h.2) (fun h => h.2)
    have h0 : arc0.strong.id ∉ Buf.foot ((w.setCell arc0.strong.id zeroSlot).closed 0)
        (PagedInv.handles x) := by
      rw [hfz]; exact hout
    exact ⟨(), w₁, hq₁, UbAt.left (UbAt.dropParts (ubAt_drop_arc0 (hst.slot h0 hz)))⟩

/-- `wt` with an oracle that lets every request complete. -/
noncomputable def wtOk : World := { wt with tape := fun _ => 0 }

/-- The premises of `pending_drop_needs_counts` hold: `writer0`, whose tip `Buffer::from` made
from `wc`, in `wtOk`. Two copies of it in one map hold a reference each, share a count cell,
and their drop is undefined behaviour. -/
theorem twice_writer0_ub :
    (∀ e ∈ (twice (writer0 _)).entries, e.2.blob.Alive wtOk) ∧
      ¬ ((twice (writer0 _)).entries.map (·.2.blob.strong.id)).Nodup ∧
      UbAt (core.mem.drop_glue (twice (writer0 _))) wtOk := by
  have hc : wtOk.cells = wt.cells := rfl
  have hb : Buf.Bufs wt (PagedInv.handles (writer0 Recovering)) := tip0_spec.2.1.bufs
  have hk : Buf.Keeps (Buf.foot wt (PagedInv.handles (writer0 Recovering))) wt wtOk :=
    ⟨Nat.le_of_eq (congrArg List.length hc).symm, fun c _ => by rw [hc]⟩
  have hout : arc0.strong.id ∉ Buf.foot wtOk (PagedInv.handles (writer0 Recovering)) := by
    rw [Buf.foot_keeps hb hk]
    refine tip0_spec.2.2.2.2.2.2.2.2.2.not_mem (by rw [Buf.foot_nil]; exact List.not_mem_nil) ?_
    exact cnt0_lt
  exact pending_drop_needs_counts (writer0 _) rfl wt_holds
    (wt_stays.2.1.trans liveStore_idle.idle)
    ⟨wt_fresh.1, wt_fresh.2⟩ (by show (0 : Nat) ≠ 1; decide) (Buf.frame hb hk).1 hout

/-! ## `BTreeMap::extend` with a key the map holds -/

/-- The count cell of `arc0` in `wzt` holds 0: its last reference was released. -/
theorem wzt_holds0 : wzt.Holds arc0.strong.id (Std.Count.down ⟨1⟩) .free := by
  show wzt.cells[cnt0]? = some ⟨Cell.enc (Std.Count.down ⟨1⟩), .free⟩
  exact List.getElem?_set_self (PagedInv.lt_of_holds wt_holds)

/-- The drop of `writer0` in `wzt` releases a count of 0: undefined behaviour. -/
theorem ubAt_writer0 {P : Type} : UbAt (core.mem.drop_glue (writer0 P)) wzt := by
  rw [PagedInv.drop_writer_eq]
  exact UbAt.dropParts (ubAt_drop_arc0 wzt_holds0)

/-- Extending `pending0` with a writer under its key 0 replaces the stored writer and drops
it: `extend` inserts each item and drops the value `insert` returns. In `wzt` that drop is
undefined behaviour. -/
theorem ubAt_extend :
    UbAt (core.iter.traits.collect.Extend.extend (T := U64 × FixedRecovery.Wr Storage) pending0
      (#[((0 : U64), writer0 _)] :
        alloc.vec.Vec (U64 × FixedRecovery.Wr Storage) alloc.alloc.Global)) wzt := by
  simp only [core.iter.traits.collect.Extend.extend, Commonware.Std.IntoItems.items,
    core.iter.traits.collect.Extend.extend_items, pure_bind, bind_assoc, List.foldlM_cons,
    List.foldlM_nil, pending0, Commonware.Std.Collections.extendOne]
  have hins : Commonware.Std.Collections.insertEntry (0 : U64)
      (writer0 commonware_runtime.utils.buffer.paged.writer.Recovering)
      [((0 : U64), writer0 commonware_runtime.utils.buffer.paged.writer.Recovering)] =
      (some (writer0 _), [((0 : U64), writer0 _)]) := rfl
  rw [hins]
  exact UbAt.left <| UbAt.right (RetAt.pure () wzt) <| UbAt.left ubAt_writer0

/--
`BTreeMap::extend` of the recovered writers is no equation without effect. Extending a map
with a writer under a key the map holds drops the replaced writer, which closes its blob
handle. From a world where its count cell holds 0 that drop is undefined behaviour, which
no `pure` is. So `sync_pending` is stated with fresh keys (`syncAllPost`, `extend_eq_of_fresh`).
-/
theorem extend_not_pure :
    ¬ ∀ (p : FixedRecovery.Pending Storage)
      (v : alloc.vec.Vec (U64 × FixedRecovery.Wr Storage) alloc.alloc.Global),
      ∃ p', core.iter.traits.collect.Extend.extend (T := U64 × FixedRecovery.Wr Storage) p v =
        pure ((), p') := fun h => by
  obtain ⟨p', hp⟩ := h pending0 #[((0 : U64), writer0 _)]
  have hw : wp (core.iter.traits.collect.Extend.extend (T := U64 × FixedRecovery.Wr Storage)
      pending0 (#[((0 : U64), writer0 _)] :
        alloc.vec.Vec (U64 × FixedRecovery.Wr Storage) alloc.alloc.Global))
      { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True } wzt := by
    rw [hp, wp_pure]
    trivial
  exact ubAt_extend _ hw

end Commonware.Proofs.FixedJournal.R3Pub
