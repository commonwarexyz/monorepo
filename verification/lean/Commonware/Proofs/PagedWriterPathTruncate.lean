import Commonware.Proofs.PagedWriterPathShrinkRun

/-!
# `Recovery::truncate` keeps the invariant and loses nothing below the new size

`truncate` of `runtime/src/utils/buffer/paged/writer.rs`, as extracted, on the storage model.

```text
 truncate(size)
   size >= length        sync
   size <  length        shrink(size), then sync
                           page boundary:  sync, resize, forget the partial page
                           partial page:   sync, resize if the page count changes,
                                           read the page, three slot writes
                           size = 0:       the page boundary case with no page left

 Ok                      the invariant, min(size, length) logical bytes, the first of before,
                         Clean and Flushed. The pages below the new size are valid full
                         pages if they were before
 Err, crash              before the first sync completed: Dur of a ghost of before
                         after it: TruncHeld. The pages below the new size are those of
                         before, the first min(size, length) logical bytes are in place
 recoverable form        under FullBelow and LastCovers (the old pages below the new size
                         were valid): the bytes are a recoverable prefix (PrefixHeld)
```

No page below current_page is assumed valid. `Recovery::open` validates only the last page,
and the journal runs `truncate` on a blob whose earlier pages a forward scan checked only up
to the new size.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedShrink

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedOpen (OpenEnv)
open Commonware.Proofs.PagedTip (un uz)
open Commonware.Proofs.PagedJournal (synced PrefixHeld ValidPrefix IsPre)

/-! ## `truncate` as an equation -/

section eqn

variable {B : Type} [core.marker.Destruct B] [commonware_runtime.Blob B]

/-- What `truncate` does (writer.rs:433-438): shrink when the size is below the length, then
sync. A failed shrink returns its error. A drop of the future before its first poll drops the
writer. -/
def truncateM (s : Writer B Recovering) (size : U64) :
    M (core.result.Result (Writer B Recovering) RErr) :=
  M.onDrop (core.mem.drop_glue s) do
  let sz ← Writer.size s
  if U64.lt size sz then do
    let r ← Writer_Recovering.shrink.closure_0 s size
    match r with
    | .Ok s1 => Writer.sync.closure_0 s1
    | .Err e => pure (.Err e)
  else Writer.sync.closure_0 s

/-- The generated `truncate` is `truncateM`. No hypotheses. -/
theorem truncate_eq (s : Writer B Recovering) (size : U64) :
    Writer_Recovering.truncate.closure_0 s size = truncateM s size := by
  unfold Writer_Recovering.truncate.closure_0 truncateM
  simp only [M.onDrops_pure_bind, M.onDrops_singleton, M.onDrop_pure_bind,
    Writer_Recovering.shrink, Writer.sync, Future.await, pure_bind,
    bind_assoc]
  refine congrArg (M.onDrop (core.mem.drop_glue s)) ?_
  congr 1
  funext sz
  split
  · congr 1
    funext r
    cases r <;> simp [core.ops.try_trait.Try.branch,
      core.ops.try_trait.FromResidual.from_residual, core.convert.From.from]
  · simp

end eqn

/-! ## The contract of `truncate` -/

section spec

open Commonware.Proofs.PagedJournal (dataOf_size extract_self)

variable [core.marker.Destruct Blob]

omit [core.marker.Destruct Blob] in
/-- `Writer::size` of a writer inside the file limit: pure, the logical length. -/
theorem size_eq_sizeOf {s : Writer Blob Recovering} {w0 : World} (hs : Shape s w0)
    (hsmall : SmallTip s)
    (hfits : Fits s) : ∃ v : U64, Writer.size s = pure v ∧ v.toNat = PagedInv.sizeOf s := by
  have hlen : s.buffer.offset.toNat + un s.buffer.len = PagedInv.sizeOf s := by
    rw [PagedInv.sizeOf, hs.tip_off]
  have hfit := fits_cp hfits
  unfold fileMax dataOffset at hfit
  unfold SmallTip at hsmall
  have h1 : (cpOf s + 1) * psOf s ≤ (cpOf s + 1) * (psOf s + 12) :=
    Nat.mul_le_mul_left _ (by omega)
  have h64 : PagedInv.sizeOf s < 2 ^ 64 := by
    unfold PagedInv.sizeOf
    rw [Nat.succ_mul] at h1
    omega
  refine ⟨s.buffer.offset + s.buffer.len.val, ?_, ?_⟩
  · unfold Writer.size
    simp only [PagedTip.size_eq, hlen, h64, ite_true, bind_pure]
  · rw [PagedTip.size_toNat _ (by rw [hlen]; exact h64), hlen]

/--
The postcondition of `truncate(size)` started with ghost `g`, where `n` is the smaller of
`size` and the logical length and `V` the visible file of before.

Ok: the invariant holds on the same blob and cache, the writer holds exactly the first `n`
logical bytes of before, and the state is `Clean` and `Flushed` (so all `n` bytes are
durable). The pages below `current_page` are valid full pages (`AllFull`) if they were before,
and already if only the pages of `V` below the new size were (`FullBelow`): `truncate` does
not touch them. With less than one page buffered `n / page size` is the exact bound in every
branch (it is `current_page` when only the sync runs).

Error or crash: every crash state is `TruncCut`. No panic.
-/
def truncatePost (w : World) (s : Writer Blob Recovering) (g : Ghost) (size : U64) :
    Post (core.result.Result (Writer Blob Recovering) RErr) where
  ok r w' :=
    match r with
    | .Ok s' =>
      (∃ g', Inv s' w' g' ∧ g'.nm = g.nm ∧
        dataOf w' s' g'.f = (dataOf w s g.f).extract 0 (min size.toNat (PagedInv.sizeOf s)) ∧
        (AllFull s g.f.visible → AllFull s' g'.f.visible) ∧
        (FullBelow (psOf s) g.f.visible (min size.toNat (PagedInv.sizeOf s)) →
          AllFull s' g'.f.visible)) ∧
        PagedInv.sizeOf s' = min size.toNat (PagedInv.sizeOf s) ∧
        cleanB s'.sync_state = true ∧ Flushed s' ∧ s'.blob = s.blob ∧
        s'.cache_ref = s.cache_ref
    | .Err _ => CrashSafe (FileIn s.blob.val.id g.nm
        (TruncCut w s g (min size.toNat (PagedInv.sizeOf s)))) w'
  panic := False
  crash w' := CrashSafe (FileIn s.blob.val.id g.nm
    (TruncCut w s g (min size.toNat (PagedInv.sizeOf s)))) w'
  div := False

/-- What `truncate` leaves of the cells of the world `w` it starts in. Ok: no cell of `w`
changed, and the handles of the writer it returns reach cells the writer's handles reached in
`w` or new cells. Err: the writer was dropped, and of the cells of `w` only the count cell of
the blob's `Arc` changed. -/
def truncateCells (w : World) (s : Writer Blob Recovering)
    (r : core.result.Result (Writer Blob Recovering) RErr) (w' : World) : Prop :=
  match r with
  | .Ok s' => Buf.CellsOut (Buf.foot w (handles s)) w w' ∧
      Buf.FootFrom (Buf.foot w (handles s)) w w' (handles s')
  | .Err _ => Buf.CellsOut (s.blob.strong.id :: Buf.foot w (handles s)) w w'

omit [core.marker.Destruct Blob] in
/-- With less than one page buffered the target page of a size at most the length is at most
`current_page`. -/
theorem div_le_cp {s : Writer Blob Recovering}
    (hsmall : SmallTip s) {T : Nat} (hT : T ≤ PagedInv.sizeOf s) : T / psOf s ≤ cpOf s := by
  have hdm := Nat.div_add_mod' T (psOf s)
  unfold PagedInv.sizeOf at hT
  unfold SmallTip at hsmall
  apply Nat.le_of_lt_succ
  apply Nat.lt_of_mul_lt_mul_right (a := psOf s)
  rw [Nat.succ_mul]
  omega

end spec

section main

open Commonware.Proofs.PagedJournal (dataOf_size extract_self div_mod_page)

variable [core.marker.Destruct Blob]

/--
`Recovery::truncate` (writer.rs:433-438), as extracted, keeps the writer invariant and loses
nothing below the new size, on the model blob. It starts from the invariant alone: no page
below `current_page` is assumed valid.

- Ok: the invariant holds for the returned writer on the same blob and cache. It holds
  exactly the first `min size length` logical bytes of before, and it is `Clean` and
  `Flushed`: all of them are durable. If the pages of the old file below the new size were
  valid full pages, every page below `current_page` is one now (`AllFull`).
- Error or crash, wherever `truncate` stops: every crash state is `TruncCut`. Before the
  first sync completed it satisfies `Dur` of a ghost of before. After it, it is `TruncHeld`.
  An invalid or too short target page makes `truncate` return `InvalidChecksum`.

It never panics. Cases: `size` at or above the length (only the sync), a page boundary
(resize, no slot write), a partial page (resize when the page count changes, page read, tip
replaced, three slot writes, also when the page covers exactly the new length), `size = 0`.

- Ok: of the cells of the start only those of the tip buffer changed (a shrink replaces the
  tip), and the writer's handles reach cells they reached at the start or new cells. Err: of
  the cells of the start only the count cell of the blob's `Arc` and the cells of the tip
  buffer changed (`truncateCells`).

Hypotheses: `hdrop` (`BlobDropSafe`, the destructor of the blob), `Inv`,
`SmallTip`, `Fits`. Not covered: a tip of a page or more, other tasks, the page cache.
-/
theorem truncate_cells_spec (hdrop : BlobDropSafe)
    {s : Writer Blob Recovering} {w : World} {g : Ghost} (size : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) :
    wp (Writer_Recovering.truncate.closure_0 s size)
      { ok := fun r w' => (truncatePost w s g size).ok r w' ∧ truncateCells w s r w'
        panic := False
        crash := (truncatePost w s g size).crash
        div := False } w := by
  obtain ⟨v, hv, hvn⟩ := size_eq_sizeOf hinv.shape hsmall hfits
  have hps0 := hinv.shape.ps_pos
  rw [truncate_eq]
  unfold truncateM
  rw [wp_onDrop, hv, pure_bind, u64_lt, hvn]
  by_cases hlt : size.toNat < PagedInv.sizeOf s
  · have hmin : min size.toNat (PagedInv.sizeOf s) = size.toNat := Nat.min_eq_left (by omega)
    have hqcp := div_le_cp hsmall (Nat.le_of_lt hlt)
    simp only [hlt, decide_true, ite_true]
    rw [wp_bind]
    refine wp_mono (shrink_cells_spec hdrop size hinv hsmall hfits hlt) (fun r w1 h => ?_)
      False.elim (fun w' h => ?_) False.elim
    · cases r with
      | Err e =>
        simp only [Post.bind_ok, wp_pure]
        refine ⟨?_, h.2⟩
        show CrashSafe _ w1
        rw [hmin]
        exact h.1
      | Ok s2 =>
        obtain ⟨⟨g2, hI2, hnm2, hb2, hc2, hsz2, hd2, hsm2, hft2, hcp2, hpg2, hcr2⟩, hcw1, hff1⟩ := h
        have hps2 : psOf s2 = psOf s := by unfold psOf; rw [hc2]
        have hconv : ∀ c, (Dur (psOf s2) g2 c ∨ Dur (psOf s2) (cleanGhost s2 g2.f g2.nm) c) →
            TruncCut w s g (min size.toNat (PagedInv.sizeOf s)) c := by
          intro c hc
          rw [hmin]
          exact Or.inr (hcr2 c hc)
        have hfull2 : FullBelow (psOf s) g.f.visible size.toNat → AllFull s2 g2.f.visible := by
          intro hfb i hi
          rw [hps2]
          rw [hcp2] at hi
          rw [hpg2 i hi]
          exact hfb i hi
        simp only [Post.bind_ok]
        refine wp_mono (sync_cells_spec hdrop s2 w1 g2 hI2 hft2 hsm2) (fun r' w2 h' => ?_)
          False.elim (fun w' h' => ?_) False.elim
        · cases r' with
          | Err e =>
            have h2 : CrashSafe (FileIn s2.blob.val.id g2.nm _) w2 := h'.1
            rw [hb2, hnm2] at h2
            have h3 := h'.2
            rw [syncCells, hb2] at h3
            exact ⟨CrashSafe.file_mono hconv h2, cellsOut_drop hcw1
              (fun c hc => (hff1 c hc).imp (fun h => absurd h List.not_mem_nil) id) h3⟩
          | Ok s' =>
            obtain ⟨⟨⟨g', hI', hnm', hd', _, hf', _⟩, hcl', hfl', hb', hc', hsz'⟩, hcw2, hbuf'⟩ :=
              h'
            refine ⟨⟨⟨g', hI', hnm'.trans hnm2, by rw [hd', hd2, hmin], fun hall => ?_,
              fun hfb => ?_⟩, by rw [hsz', hsz2, hmin], hcl', hfl', hb'.trans hb2,
              hc'.trans hc2⟩, hcw1.trans hcw2 (by intro _ _ h; cases h), fun c hm => ?_⟩
            · exact hf' (hfull2 fun i hi => hall i (by omega))
            · rw [hmin] at hfb
              exact hf' (hfull2 hfb)
            · have hh : handles s' = handles s2 := by unfold handles; rw [hbuf']
              rw [hh, foot_of_cellsOut_nil (hs := handles s2) hI2.shape.tip.bufs hcw2] at hm
              exact (hff1 c hm).imp (fun h => absurd h List.not_mem_nil) id
        · have h2 : CrashSafe (FileIn s2.blob.val.id g2.nm _) w' := h'
          rw [hb2, hnm2] at h2
          exact CrashSafe.file_mono hconv h2
    · simp only [Post.bind_crash]
      show CrashSafe _ w'
      rw [hmin]
      exact h
  · have hmin : min size.toNat (PagedInv.sizeOf s) = PagedInv.sizeOf s :=
      Nat.min_eq_right (by omega)
    simp only [hlt, decide_false, Bool.false_eq_true, ite_false]
    refine wp_mono (sync_cells_spec hdrop s w g hinv hfits hsmall) (fun r w1 h => ?_) False.elim
      (fun w' h => ?_) False.elim
    · cases r with
      | Err e => exact ⟨CrashSafe.file_mono (fun c hc => Or.inl hc) h.1, h.2⟩
      | Ok s' =>
        obtain ⟨⟨⟨g', hI', hnm', hd', _, hf', _⟩, hcl', hfl', hb', hc', hsz'⟩, hcw1, hbuf'⟩ := h
        refine ⟨⟨⟨g', hI', hnm', ?_, hf', fun hfb => hf' fun i hi => hfb i ?_⟩,
          by rw [hsz', hmin], hcl', hfl', hb', hc'⟩,
          hcw1.mono (fun _ h => absurd h List.not_mem_nil),
          footFrom_same hinv.shape.tip.bufs hcw1 hbuf'⟩
        · rw [hd', hmin, ← dataOf_size hinv, extract_self]
        · rw [hmin]
          unfold PagedInv.sizeOf
          rw [(div_mod_page hps0 hsmall).1]
          exact hi
    · exact CrashSafe.file_mono (fun c hc => Or.inl hc) h

/-- `Recovery::truncate` keeps the writer invariant and loses nothing below the new size
(`truncate_cells_spec` without the cells). -/
theorem truncate_spec (hdrop : BlobDropSafe)
    {s : Writer Blob Recovering} {w : World} {g : Ghost} (size : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) :
    wp (Writer_Recovering.truncate.closure_0 s size) (truncatePost w s g size) w :=
  wp_mono (truncate_cells_spec hdrop size hinv hsmall hfits) (fun _ _ h => h.1) id
    (fun _ h => h) id

end main

/-! ## The durable bytes below the new size -/

section durBelow

open Commonware.Proofs.PagedJournal (Covers pageAt_get payload_get kept_result pageResult_len
  idx_cases2 lt_mul_of_lt mul_succ_le_of_lt_div)

/--
A crash content that satisfies `Dur` of a ghost holds the first `m` durable bytes of that
ghost in the form `TruncHeld`: the pages below `m` are those of the visible file, the bytes
agree, and a last partial page validates far enough if it did in the visible file, or
without condition when it is the durable partial page. No page is assumed valid.

Hypotheses: `hcov` (`Covers`, the content relation of the ghost, which `Inv` gives) and
`hres` (the durable partial page validates to its checksum).
-/
theorem dur_truncHeld {ps cp : Nat} {V t c : Bytes} {γ : Ghost} (hcov : Covers ps V cp t γ)
    (hres : ∀ d0 a, γ.dpage = some (d0, a) → pageResult d0 = some a)
    (hd : Dur ps γ c) {m : Nat} (hm : m ≤ syncedLen ps γ) :
    TruncHeld ps V (payload ps V cp ++ t) cp m c := by
  have hps := hcov.ps_pos
  obtain ⟨hKc, hpages, hpart⟩ := hd
  obtain ⟨hext, hLle⟩ := hcov.extract
  have hsnap := hcov.snap_size
  have hpsz := Commonware.Proofs.PagedJournal.payload_size hsnap
  have hdm := Nat.div_add_mod' m ps
  have hml := Nat.mod_lt m hps
  have hlow : ∀ i k, i < γ.K → k < ps → ∀ e : Bytes,
      c[i * (ps + 12) + k]? = (payload ps γ.snap γ.K ++ e)[i * ps + k]? := by
    intro i k hi hk e
    rw [Array.getElem?_append, hpsz, ite_eq_left (lt_mul_of_lt hk hi), payload_get hsnap hi hk,
      ← pageAt_get ps c i k (by omega), hpages i hi, pageAt_get ps γ.snap i k (by omega)]
  have hDm : ∀ j, j < m → ((payload ps V cp ++ t).extract 0 m)[j]? = (synced ps γ)[j]? := by
    intro j hj
    rw [extract_get_lt _ _ _ hj, ← hext, extract_get_lt _ _ _ (by omega)]
  have hLs : ((payload ps V cp ++ t).extract 0 m).size = m := by
    rw [Array.size_extract, Array.size_append,
      Commonware.Proofs.PagedJournal.payload_size hcov.vis_size]
    omega
  have hbelow : ∀ q, q < γ.K → (q + 1) * (ps + 12) ≤ c.size ∧
      (LastCovers ps V cp m → m / ps = q → m % ps ≠ 0 →
        ∃ x, pageResult (pageAt ps c q) = some x ∧ m % ps ≤ x.len.toNat) := by
    intro q hq
    have h1 : (q + 1) * (ps + 12) ≤ γ.K * (ps + 12) := Nat.mul_le_mul_right _ hq
    refine ⟨by omega, fun hlc hqe hr => ?_⟩
    subst hqe
    obtain ⟨c0, h2, h3⟩ := hlc hr (Nat.lt_of_lt_of_le hq hcov.K_le)
    exact ⟨c0, by rw [hpages _ hq, ← hcov.snap _ hq]; exact h2, h3⟩
  cases hdp : γ.dpage with
  | none =>
    have hL : syncedLen ps γ = γ.K * ps := by simp [syncedLen, hdp]
    have hsy : synced ps γ = payload ps γ.snap γ.K ++ #[] := by simp [synced, hdp]
    rw [hL] at hm
    have hqK : ∀ i, i < m / ps → i < γ.K := by
      intro i hi
      have := mul_succ_le_of_lt_div hi
      apply Nat.lt_of_mul_lt_mul_right (a := ps)
      rw [Nat.succ_mul] at this
      omega
    refine ⟨fun i hi => (hpages i (hqK i hi)).trans (hcov.snap i (hqK i hi)).symm,
      fun i k hk hj => ?_, fun hr => ?_⟩
    · rw [hLs] at hj
      rw [hDm _ hj, hsy]
      have hiK : i < γ.K := by
        apply Nat.lt_of_mul_lt_mul_right (a := ps)
        omega
      exact hlow i k hiK hk _
    · have hqK' : m / ps < γ.K := by
        apply Nat.lt_of_mul_lt_mul_right (a := ps)
        omega
      obtain ⟨h1, h2⟩ := hbelow _ hqK'
      exact ⟨h1, fun hlc => h2 hlc rfl hr⟩
  | some p =>
    obtain ⟨d0, a⟩ := p
    obtain ⟨halt, _, _, _⟩ := hcov.part d0 a hdp
    obtain ⟨hin, hkept⟩ := hpart d0 a hdp
    have hra := hres d0 a hdp
    have hal := (pageResult_len hra).2
    have hL : syncedLen ps γ = γ.K * ps + a.len.toNat := by simp [syncedLen, hdp]
    have hsy : synced ps γ = payload ps γ.snap γ.K ++ d0.extract 0 a.len.toNat := by
      simp [synced, hdp]
    rw [hL] at hm
    have hpre : (pageAt ps c γ.K).extract 0 a.len.toNat = d0.extract 0 a.len.toNat :=
      TornRewrite.prefix_eq hkept hal
    have hqK : ∀ i, i < m / ps → i < γ.K := by
      intro i hi
      have := mul_succ_le_of_lt_div hi
      apply Nat.lt_of_mul_lt_mul_right (a := ps)
      rw [Nat.succ_mul] at this
      omega
    refine ⟨fun i hi => (hpages i (hqK i hi)).trans (hcov.snap i (hqK i hi)).symm,
      fun i k hk hj => ?_, fun hr => ?_⟩
    · rw [hLs] at hj
      rw [hDm _ hj, hsy]
      rcases idx_cases2 (Nat.le_of_lt halt) (Nat.lt_of_lt_of_le hj hm) with hiK | ⟨rfl, hka⟩
      · exact hlow i k hiK hk _
      · rw [Array.getElem?_append, hpsz, ite_eq_right (by omega),
          show γ.K * ps + k - γ.K * ps = k by omega, extract_get_lt _ _ _ hka,
          ← pageAt_get ps c γ.K k (by omega), ← extract_get_lt (pageAt ps c γ.K) _ k hka, hpre,
          extract_get_lt _ _ _ hka]
    · rcases Nat.lt_or_ge (m / ps) γ.K with hqK' | hqK'
      · obtain ⟨h1, h2⟩ := hbelow _ hqK'
        exact ⟨h1, fun hlc => h2 hlc rfl hr⟩
      · have hqe : m / ps = γ.K := by
          apply Nat.le_antisymm ?_ hqK'
          apply Nat.le_of_lt_succ
          apply Nat.lt_of_mul_lt_mul_right (a := ps)
          rw [Nat.succ_mul]
          omega
        rw [hqe] at hdm ⊢
        refine ⟨hin, fun _ => ?_⟩
        obtain ⟨x, hx, hax, _⟩ := kept_result hkept hra
        exact ⟨x, hx, by omega⟩

end durBelow

section durable

open Commonware.Proofs.PagedJournal (dataOf_size kept_result div_mod_page)

variable {s : Writer Blob Recovering} {w : World} {g : Ghost}

/-- A durable length that ends inside a page ends inside a page of the visible file that
validates far enough: the durable partial page, which a read sees as a kept rewrite. So
`LastCovers` holds at the durable length without a premise. -/
theorem lastCovers_synced (hinv : Inv s w g) :
    LastCovers (psOf s) g.f.visible (cpOf s) (syncedLen (psOf s) g) := by
  intro hr _
  have hps := hinv.shape.ps_pos
  cases hdp : g.dpage with
  | none =>
    have : syncedLen (psOf s) g = g.K * psOf s := by simp [syncedLen, hdp]
    rw [this, Nat.mul_mod_left] at hr
    exact absurd rfl hr
  | some p =>
    obtain ⟨d0, a⟩ := p
    have hL : syncedLen (psOf s) g = g.K * psOf s + a.len.toNat := by simp [syncedLen, hdp]
    obtain ⟨_, hra, halt, _⟩ := hinv.dur_part d0 a hdp
    obtain ⟨hq, hm⟩ := div_mod_page (K := g.K) hps halt
    rw [hL, hq, hm]
    obtain ⟨_, hkept⟩ := (hinv.dur _ (Cuts.visible _)).2.2 d0 a hdp
    obtain ⟨x, hx, hax, _⟩ := kept_result hkept hra
    exact ⟨x, hx, hax⟩

/-- `AllFull` gives the first named premise for every size at most the length. -/
theorem fullBelow_of_allFull (hsmall : SmallTip s) {T : Nat} (hT : T ≤ PagedInv.sizeOf s)
    (hfull : AllFull s g.f.visible) : FullBelow (psOf s) g.f.visible T :=
  fun i hi => hfull i (Nat.lt_of_lt_of_le hi (div_le_cp hsmall hT))

/-- `AllFull` gives the second named premise for every size. -/
theorem lastCovers_of_allFull (hps : 0 < psOf s) (hfull : AllFull s g.f.visible) (T : Nat) :
    LastCovers (psOf s) g.f.visible (cpOf s) T := by
  intro _ hq
  obtain ⟨a, ha, hal⟩ := hfull _ hq
  exact ⟨a, ha, by rw [hal]; exact Nat.le_of_lt (Nat.mod_lt _ hps)⟩

/--
Nothing durable below the new size is lost. Under the two named premises on the file of
before (`FullBelow` and `LastCovers` at `T`), every crash content of `truncate` to `T` bytes
holds the bytes the last completed sync made durable (`synced`), cut at `T`, as a recoverable
prefix. This covers all three cases of `TruncCut`, also a crash before the first sync of
`truncate` completed. No page at or above the new size is assumed valid.

Hypotheses: `Inv` of the state `truncate` started in, `hT`, `hfullB`, `hlastB`.
-/
theorem truncCut_durable_below (hinv : Inv s w g) {T : Nat} (hT : T ≤ PagedInv.sizeOf s)
    (hfullB : FullBelow (psOf s) g.f.visible T)
    (hlastB : LastCovers (psOf s) g.f.visible (cpOf s) T) {c : Bytes}
    (hc : TruncCut w s g T c) :
    PrefixHeld (psOf s) c
      ((synced (psOf s) g).extract 0 (min T (syncedLen (psOf s) g))) := by
  have hps := hinv.shape.ps_pos
  obtain ⟨hpre, hle⟩ := Commonware.Proofs.PagedJournal.Inv.synced_prefix hinv
  have hD := dataOf_size hinv
  have hm : min T (syncedLen (psOf s) g) ≤ syncedLen (psOf s) g := Nat.min_le_right _ _
  have hgoal : (synced (psOf s) g).extract 0 (min T (syncedLen (psOf s) g)) =
      (dataOf w s g.f).extract 0 (min T (syncedLen (psOf s) g)) := by
    rw [← hpre, Array.extract_extract, Nat.zero_add, Nat.zero_add, Nat.min_eq_left hm]
  rw [hgoal]
  have hfullm : FullBelow (psOf s) g.f.visible (min T (syncedLen (psOf s) g)) := fun i hi =>
    hfullB i (Nat.lt_of_lt_of_le hi (Nat.div_le_div_right (Nat.min_le_left _ _)))
  have hlastm : LastCovers (psOf s) g.f.visible (cpOf s) (min T (syncedLen (psOf s) g)) := by
    rcases Nat.le_total T (syncedLen (psOf s) g) with h | h
    · rw [Nat.min_eq_left h]; exact hlastB
    · rw [Nat.min_eq_right h]; exact lastCovers_synced hinv
  rcases hc with (hc | hc) | hc
  · exact (dur_truncHeld (Commonware.Proofs.PagedJournal.Inv.covers hinv)
      (fun d0 a hd => (hinv.dur_part d0 a hd).2.1) hc hm).prefixHeld hps
      (show _ ≤ (dataOf w s g.f).size by rw [hD]; omega) hfullm hlastm
  · have hresC : ∀ d0 a, (cleanGhost s g.f g.nm).dpage = some (d0, a) →
        pageResult d0 = some a := by
      intro d0 a hd
      cases hp : s.partial_page_state with
      | none => simp [cleanGhost, hp] at hd
      | some a' =>
        simp only [cleanGhost, hp, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hd
        obtain ⟨rfl, rfl⟩ := hd
        exact (hinv.vis.part a' hp).1
    exact (dur_truncHeld (Commonware.Proofs.PagedJournal.Inv.cleanCovers hinv) hresC hc
      (Nat.le_trans hm (Commonware.Proofs.PagedJournal.Inv.syncedLen_le_clean hinv))).prefixHeld
      hps (show _ ≤ (dataOf w s g.f).size by rw [hD]; omega) hfullm hlastm
  · refine (hc.prefixHeld hps (by rw [hD]; exact hT) hfullB hlastB).pre
      ⟨by simp only [Array.size_extract]; omega, fun j hj => ?_⟩
    rw [Array.size_extract] at hj
    rw [extract_get_lt _ _ _ (by omega), extract_get_lt _ _ _ (by omega)]

end durable

section crashForms

variable {s : Writer Blob Recovering} {w : World} {g : Ghost}

/-- `truncCut_durable_below` under `AllFull`: when every page below `current_page` of the
file of before was a valid full page, both named premises hold for every new size. -/
theorem truncCut_durable (hinv : Inv s w g) (hfull : AllFull s g.f.visible)
    (hsmall : SmallTip s) {T : Nat} (hT : T ≤ PagedInv.sizeOf s) {c : Bytes}
    (hc : TruncCut w s g T c) :
    PrefixHeld (psOf s) c
      ((synced (psOf s) g).extract 0 (min T (syncedLen (psOf s) g))) :=
  truncCut_durable_below hinv hT (fullBelow_of_allFull hsmall hT hfull)
    (lastCovers_of_allFull hinv.shape.ps_pos hfull T) hc

/--
The crash clause of `truncate_spec` in the terms of the journal: wherever `truncate(size)`
stops without returning Ok, every crash state holds the durable bytes below `size` as a
recoverable prefix, provided the old pages below the new size were valid (`hfullB`,
`hlastB`). `truncate` loses nothing below the new size.
-/
theorem truncate_crash_durable (hinv : Inv s w g) {size : U64}
    (hfullB : FullBelow (psOf s) g.f.visible (min size.toNat (PagedInv.sizeOf s)))
    (hlastB : LastCovers (psOf s) g.f.visible (cpOf s)
      (min size.toNat (PagedInv.sizeOf s)))
    {w' : World} (h : CrashSafe (FileIn s.blob.val.id g.nm
      (TruncCut w s g (min size.toNat (PagedInv.sizeOf s)))) w') :
    CrashSafe (FileIn s.blob.val.id g.nm fun c => PrefixHeld (psOf s) c
      ((synced (psOf s) g).extract 0 (min size.toNat (syncedLen (psOf s) g)))) w' := by
  have hle := (Commonware.Proofs.PagedJournal.Inv.synced_prefix hinv).2
  refine CrashSafe.file_mono (fun c hc => ?_) h
  have := truncCut_durable_below hinv (Nat.min_le_right _ _) hfullB hlastB hc
  rwa [show min (min size.toNat (PagedInv.sizeOf s)) (syncedLen (psOf s) g) =
    min size.toNat (syncedLen (psOf s) g) by omega] at this

end crashForms

end Commonware.Proofs.PagedShrink
