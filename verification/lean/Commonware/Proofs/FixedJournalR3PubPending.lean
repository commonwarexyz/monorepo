import Commonware.Proofs.FixedJournalR3Pub
import Commonware.Proofs.UtilsTryJoinAll

/-!
# The first half of `Recovery::sync_pending` on its generated body

`pendingSyncs` (FixedJournalR3Pub.lean) is the first half of the generated
`Recovery::sync_pending` (fixed.rs 850-857). This file proves its pipeline on the Std bodies
(`wp_pendingSyncs`) and states the contract of the generated `try_join_all`
(utils/src/futures/try_join_all.rs) on the sync futures (`SyncJoinLaw`). The contract is a
theorem (`syncJoinLaw`), and `pendingSyncs_of_join` puts the two together, both in
FixedJournalR3PubJoinPoll.lean:

```text
 step                                  how
 extract_if(.., needs_sync)            Std body; needs_sync is a pure test (needs_sync_eq)
 .map(async sync).collect()            Std bodies: the futures of the taken writers, in order
 write-backs of the borrowed map       Std bodies: the map keeps the writers that need no sync
 try_join_all(futures).await           SyncJoinLaw: the generated function on the sync
                                       futures, partial (syncJoinLaw)
 the writers left in the map           durable to their size (syncedLen_of_clean)
```

`SyncJoinLaw` states, for the sync futures of flushed writers that are apart, what each sync
alone does, joined: Ok returns the writers in order on the same blobs, each blob durable to its
size, in a world at rest. An error leaves the requests of the dropped syncs in flight. Every
outcome keeps the checkpoint copies and loses no backing. It is partial: the await of the
generated function is a poll loop, and the model polls with no waker (DESIGN.md 6.2), so a
world whose oracle keeps a polled sync pending polls it forever.
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open commonware_storage.metadata (Config)
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked)
open Commonware.Proofs.Journal.Model (Rest Backed)
open commonware_storage.journal.contiguous.fixed (Recovery)
open commonware_runtime.utils.buffer.paged.writer (Writer)

/-! ## `needs_sync` -/

/-- What `Writer::needs_sync` (writer.rs 1011) returns: the sync state is not `Clean`, or a
flush with the partial page has work. -/
def needsSyncB (wr : Wr Storage) : Bool :=
  !PagedSync.cleanB wr.sync_state || PagedInv.workB wr true

/-- `needs_sync` is the pure test `needsSyncB`. Hypothesis: the page size is not zero. -/
theorem needs_sync_eq (wr : Wr Storage) (hps : 0 < PagedInv.psOf wr) :
    Writer.needs_sync wr = pure (needsSyncB wr) := by
  unfold Writer.needs_sync needsSyncB
  dsimp only
  simp only [PagedSync.is_clean_eq, pure_bind, PagedInv.has_flush_work_eq wr true hps]
  cases PagedSync.cleanB wr.sync_state <;> rfl

/-- A writer that needs no sync made all its bytes durable. In a `Clean` state the ghost is the
visible file, and without flush work the flushed partial page covers the whole tip. -/
theorem syncedLen_of_clean {wr : Wr Storage} {w : World} {g : PagedInv.Ghost}
    (hi : PagedInv.Inv wr w g) (hsm : PagedInv.SmallTip wr) (hn : needsSyncB wr = false) :
    PagedInv.syncedLen (PagedInv.psOf wr) g = PagedInv.sizeOf wr := by
  simp only [needsSyncB, Bool.or_eq_false_iff, Bool.not_eq_eq_eq_not, Bool.not_false] at hn
  obtain ⟨hc, hw⟩ := hn
  obtain ⟨hK, -, hd⟩ := hi.ds_clean hc
  rw [PagedInv.workB_small hi.shape hsm, Bool.true_and] at hw
  have hfl : PagedTip.un wr.buffer.len ≠ 0 → ∃ a, wr.partial_page_state = some a ∧
      a.len.toNat = PagedTip.un wr.buffer.len := by
    intro hne
    have h0 : (wr.buffer.len != 0) = true := by
      rw [bne_iff_ne]
      intro h
      apply hne
      rw [h]
      rfl
    cases hp : wr.partial_page_state with
    | none => simp [PagedBuild.dirtyB, h0, hp] at hw
    | some a =>
      refine ⟨a, rfl, ?_⟩
      simp only [PagedBuild.dirtyB, h0, hp, Bool.true_and, Bool.or_eq_false_iff, bne_eq_false_iff_eq]
        at hw
      rw [← hw.2]
      exact (Commonware.Proofs.Paged.toNat_cast_U16_Usize a.len).symm
  unfold PagedInv.syncedLen PagedInv.sizeOf
  rw [hd, hK]
  by_cases h0 : PagedTip.un wr.buffer.len = 0
  · cases hp : wr.partial_page_state with
    | none => simp [h0]
    | some a =>
      have hle := (hi.vis.part a hp).2.2.2.1
      rw [hi.shape.tip_size, h0] at hle
      simp [h0]
      omega
  · obtain ⟨a, hp, ha⟩ := hfl h0
    simp [hp, ha]

/-! ## The iterator pipeline -/

/-- The sync future `sync_pending` builds for the entry `x`: `writer.sync()`, mapped to the
pair with its key. -/
abbrev syncFut (A : Type) (x : U64 × Wr Storage) :
    Future (core.result.Result (U64 × Wr Storage) RErr) :=
  Recovery.sync_pending.closure_0.closure_1.closure_0 (E := Storage) (A := A) x.2 x.1

/-- The generated `try_join_all` of the sync futures of the entries `xs`, in order, awaited. -/
def joinSyncs (A : Type) (xs : List (U64 × Wr Storage)) :
    M (core.result.Result Synced RErr) := do
  let j ← commonware_utils.futures.try_join_all.try_join_all (T := U64 × Wr Storage)
    (E := RErr) (xs.map (syncFut A)).toArray
  Future.await j

/-- The entries that need a sync, in order. -/
def takenOf (l : List (U64 × Wr Storage)) : List (U64 × Wr Storage) :=
  l.filter fun x => needsSyncB x.2

/-- The entries that need no sync, in order. -/
def keptOf (l : List (U64 × Wr Storage)) : List (U64 × Wr Storage) :=
  l.filter fun x => !needsSyncB x.2

/-- The predicate of `extract_if` in `sync_pending`. -/
abbrev syncPred (A : Type) : U64 → Wr Storage → M (Bool × Wr Storage) :=
  Recovery.sync_pending.closure_0.closure_0 (E := Storage) (A := A)

/-- The iterator `extract_if` returns in `sync_pending`. -/
abbrev XIf : Type :=
  alloc.collections.btree.map.ExtractIf U64 (Wr Storage) core.ops.range.RangeFull
    (U64 → Wr Storage → M (Bool × Wr Storage)) alloc.alloc.Global

/-- The iterator `map` returns in `sync_pending`. -/
abbrev XMap : Type :=
  core.iter.adapters.map.Map XIf
    (core.iter.traits.iterator.Iterator.Item XIf →
      M (Future (core.result.Result (U64 × Wr Storage) RErr)))

/-- One call of `ExtractIf::next` with the pure test: the first entry that needs a sync, the
entries before it appended to `done`, and the entries after it. -/
def splitFirst : List (U64 × Wr Storage) → List (U64 × Wr Storage) →
    Option (U64 × Wr Storage) × List (U64 × Wr Storage) × List (U64 × Wr Storage)
  | done, [] => (none, done, [])
  | done, x :: t => if needsSyncB x.2 then (some x, done, t) else splitFirst (done ++ [x]) t

theorem splitFirst_first : ∀ (done rest : List (U64 × Wr Storage)),
    (splitFirst done rest).1 = (takenOf rest).head?
  | _, [] => rfl
  | done, x :: t => by
    unfold splitFirst takenOf
    cases hx : needsSyncB x.2
    · simp only [hx, Bool.false_eq_true, ite_false, List.filter_cons]
      exact splitFirst_first _ t
    · simp [hx]

theorem splitFirst_rest : ∀ (done rest : List (U64 × Wr Storage)),
    takenOf (splitFirst done rest).2.2 = (takenOf rest).tail
  | _, [] => rfl
  | done, x :: t => by
    unfold splitFirst
    cases hx : needsSyncB x.2
    · simp only [hx, Bool.false_eq_true, ite_false]
      rw [splitFirst_rest]
      simp [takenOf, hx]
    · simp [takenOf, hx]

theorem splitFirst_kept : ∀ (done rest : List (U64 × Wr Storage)),
    (splitFirst done rest).2.1 ++ keptOf (splitFirst done rest).2.2 = done ++ keptOf rest
  | _, [] => rfl
  | done, x :: t => by
    unfold splitFirst
    cases hx : needsSyncB x.2
    · simp only [hx, Bool.false_eq_true, ite_false]
      rw [splitFirst_kept]
      simp [keptOf, hx]
    · simp [keptOf, hx]

theorem splitFirst_sub : ∀ (done rest : List (U64 × Wr Storage)),
    ∀ y ∈ (splitFirst done rest).2.2, y ∈ rest
  | _, [] => fun _ h => h
  | done, x :: t => by
    unfold splitFirst
    cases hx : needsSyncB x.2
    · simp only [hx, Bool.false_eq_true, ite_false]
      exact fun y hy => List.mem_cons_of_mem _ (splitFirst_sub _ t y hy)
    · simp only [hx, ite_true]
      exact fun y hy => List.mem_cons_of_mem _ hy

/-- `extractNext` over the full range with the test of `sync_pending` is `splitFirst`. -/
theorem extractNext_eq (A : Type) : ∀ (done rest : List (U64 × Wr Storage)),
    (∀ x ∈ rest, 0 < PagedInv.psOf x.2) →
    Commonware.Std.Collections.extractNext core.ops.range.RangeFull.mk (syncPred A) [] done rest =
      pure (splitFirst done rest)
  | _, [], _ => rfl
  | done, x :: t, hps => by
    obtain ⟨k, v⟩ := x
    have hv : syncPred A k v = pure (needsSyncB v, v) := by
      show (do let ret ← Writer.needs_sync v; pure (ret, v) : M _) = _
      rw [needs_sync_eq v (hps _ List.mem_cons_self), pure_bind]
    have ih := extractNext_eq A (done ++ [(k, v)]) t fun y hy => hps y (List.mem_cons_of_mem _ hy)
    have he : core.ops.range.RangeBounds.end_bound (Self := core.ops.range.RangeFull) (T := U64)
        core.ops.range.RangeFull.mk = pure .Unbounded := rfl
    unfold Commonware.Std.Collections.extractNext
    simp only [hv, he, pure_bind, Commonware.Std.Collections.withinEnd, ite_true,
      Commonware.Std.Iter.unwindingAt_nil]
    unfold splitFirst
    cases hx : needsSyncB v
    · simp only [Bool.false_eq_true, ite_false]
      exact ih
    · rfl

/-- The `sync_pending` iterator after one call of `next`. -/
def stepIt (m : XMap) : XMap :=
  ⟨⟨(splitFirst m.iter.done m.iter.rest).2.1, (splitFirst m.iter.done m.iter.rest).2.2,
    m.iter.range, m.iter.pred⟩, m.f⟩

/-- `Map::next` of the `sync_pending` iterator: the future of the first entry that needs a
sync, and the iterator after it. -/
theorem mapNext_eq (A : Type) (m : XMap) (hr : m.iter.range = core.ops.range.RangeFull.mk)
    (hp : m.iter.pred = syncPred A)
    (hf : m.f = Recovery.sync_pending.closure_0.closure_1 (E := Storage) (A := A))
    (hps : ∀ x ∈ m.iter.rest, 0 < PagedInv.psOf x.2) :
    core.iter.traits.iterator.Iterator.next m =
      pure ((splitFirst m.iter.done m.iter.rest).1.map (syncFut A), stepIt m) := by
  obtain ⟨⟨done, rest, range, pred⟩, f⟩ := m
  dsimp only at hr hp hf hps ⊢
  subst hr hp hf
  simp only [core.iter.traits.iterator.Iterator.next, List.map_nil, extractNext_eq A done rest hps,
    pure_bind]
  cases (splitFirst done rest).1 <;> rfl

/-- Draining an iterator whose `next` is pure, walks `items` and keeps `J` on the iterators
where `J` holds: it returns the items in order and an iterator where `J` holds and nothing
is left, terminates, and leaves the world unchanged. -/
theorem wp_drain_on {I : Type} [core.iter.traits.iterator.Iterator I]
    (items : I → List (core.iter.traits.iterator.Iterator.Item I)) (J : I → Prop)
    (h : ∀ it, J it → ∃ it', core.iter.traits.iterator.Iterator.next it =
      pure ((items it).head?, it') ∧ items it' = (items it).tail ∧ J it')
    (it : I) (hj : J it)
    {Q : Post (List (core.iter.traits.iterator.Iterator.Item I) × I)} {w : World}
    (hq : ∀ it', J it' → items it' = [] → Q.ok (items it, it') w) :
    wp (Commonware.Std.Iter.drain it) Q w := by
  unfold Commonware.Std.Iter.drain
  refine wp_rustLoop_variant
    (Inv := fun s w' => w' = w ∧ J s.2 ∧ s.1.reverse ++ items s.2 = items it)
    (measure := fun s _ => (items s.2).length) ?_ ⟨rfl, hj, by simp⟩
  rintro ⟨acc, cur⟩ w' ⟨rfl, hjc, hs⟩
  obtain ⟨it', hn, hi, hj'⟩ := h cur hjc
  simp only [Commonware.Std.Iter.drainStep, hn, pure_bind]
  cases hx : items cur with
  | nil =>
    rw [hx] at hs hi
    simp only [List.head?_nil, wp_pure, Post.loop_ok_inr]
    simp only [List.append_nil] at hs
    rw [hs]
    exact hq it' hj' (by simpa using hi)
  | cons a t =>
    rw [hx] at hs hi
    simp only [List.head?_cons, wp_pure, Post.loop_ok_inl, List.tail_cons] at hi ⊢
    refine ⟨⟨trivial, hj', ?_⟩, ?_⟩
    · simp [hi, ← hs]
    · simp [hi]

/-- The futures the `sync_pending` iterator has left to yield. -/
def itemsOf (A : Type) (m : XMap) : List (Future (core.result.Result (U64 × Wr Storage) RErr)) :=
  (takenOf m.iter.rest).map (syncFut A)

/-- What the `sync_pending` iterator keeps while `collect` drains it: its range, its test and
its closure, page sizes that are not zero, and the entries it keeps, `K`. -/
def IterOk (A : Type) (K : List (U64 × Wr Storage)) (m : XMap) : Prop :=
  m.iter.range = core.ops.range.RangeFull.mk ∧ m.iter.pred = syncPred A ∧
    m.f = Recovery.sync_pending.closure_0.closure_1 (E := Storage) (A := A) ∧
    (∀ x ∈ m.iter.rest, 0 < PagedInv.psOf x.2) ∧ m.iter.done ++ keptOf m.iter.rest = K

theorem iterOk_step (A : Type) (K : List (U64 × Wr Storage)) (m : XMap) (h : IterOk A K m) :
    ∃ m', core.iter.traits.iterator.Iterator.next m = pure ((itemsOf A m).head?, m') ∧
      itemsOf A m' = (itemsOf A m).tail ∧ IterOk A K m' := by
  obtain ⟨hr, hp, hf, hps, hk⟩ := h
  refine ⟨stepIt m, ?_, ?_, ⟨hr, hp, hf, fun x hx => hps x (splitFirst_sub _ _ x hx), ?_⟩⟩
  · rw [mapNext_eq A m hr hp hf hps, itemsOf, List.head?_map, splitFirst_first]
  · simp only [itemsOf, stepIt, splitFirst_rest, List.map_tail]
  · simp only [stepIt]
    rw [splitFirst_kept, hk]

theorem keptOf_of_takenOf_nil {l : List (U64 × Wr Storage)} (h : takenOf l = []) :
    keptOf l = l := by
  unfold takenOf at h
  unfold keptOf
  rw [List.filter_eq_self]
  intro x hx
  have := List.filter_eq_nil_iff.mp h x hx
  simpa using this

/-- `collect` drains the `sync_pending` iterator: the futures of the entries that need a sync,
in order, and an iterator that keeps the others. -/
theorem wp_drain_sync (A : Type) (K : List (U64 × Wr Storage)) (m : XMap) (hm : IterOk A K m)
    {Q : Post (List (Future (core.result.Result (U64 × Wr Storage) RErr)) × XMap)} {w : World}
    (hq : ∀ it', IterOk A K it' → itemsOf A it' = [] → Q.ok (itemsOf A m, it') w) :
    wp (Commonware.Std.Iter.drain m) Q w :=
  wp_drain_on (itemsOf A) (IterOk A K) (iterOk_step A K) m hm hq

/-- `extract_if(..)` over the whole map starts before its first entry and changes nothing. -/
theorem extract_if_full (A : Type) (p : FixedRecovery.Pending Storage) :
    alloc.collections.btree.map.BTreeMap.extract_if (R := core.ops.range.RangeFull) p
      core.ops.range.RangeFull.mk (syncPred A) =
      pure ⟨[], p.entries, core.ops.range.RangeFull.mk, syncPred A⟩ := by
  rw [alloc.collections.btree.map.BTreeMap.extract_if_eq]
  obtain ⟨es⟩ := p
  cases es with
  | nil => rfl
  | cons e es =>
    have hs : core.ops.range.RangeBounds.start_bound (Self := core.ops.range.RangeFull)
        (T := U64) core.ops.range.RangeFull.mk = pure .Unbounded := rfl
    simp only [hs, pure_bind]
    rfl

/-- The first half of `sync_pending` is `try_join_all` of the sync futures of the entries that
need a sync, in key order, and leaves in the map the entries that need none, in key order.
`extract_if`, `needs_sync`, `map`, `collect` and the write-backs of the map are their bodies.
Hypothesis: every writer has a page size that is not zero. -/
theorem wp_pendingSyncs (A : Type) (p : FixedRecovery.Pending Storage)
    (hps : ∀ x ∈ p.entries, 0 < PagedInv.psOf x.2)
    {Q : Post (core.result.Result Synced RErr × FixedRecovery.Pending Storage)} {w : World}
    (h : wp (joinSyncs A (takenOf p.entries))
      (Q.withOk fun res w' => Q.ok (res, ⟨keptOf p.entries⟩) w') w) :
    wp (pendingSyncs A p) Q w := by
  unfold pendingSyncs
  rw [extract_if_full A p]
  simp only [pure_bind, alloc.collections.btree.map.ExtractIf.lends_eq,
    core.iter.adapters.map.Map.lends_eq]
  rw [wp_bind]
  unfold core.iter.traits.iterator.Iterator.map
  rw [wp_pure, Post.bind_ok, wp_bind, core.iter.traits.iterator.Iterator.collect'lend_eq, wp_bind]
  refine wp_drain_on ?items ?J ?h _ ?hj ?hq
  case items => exact itemsOf A
  case J => exact IterOk A (keptOf p.entries)
  case h => exact iterOk_step A _
  case hj => exact ⟨rfl, rfl, rfl, hps, List.nil_append _⟩
  intro it' hj hnil
  obtain ⟨-, -, -, -, hk⟩ := hj
  have hrest : keptOf it'.iter.rest = it'.iter.rest :=
    keptOf_of_takenOf_nil (List.map_eq_nil_iff.mp hnil)
  rw [hrest] at hk
  simp only [Post.bind_ok]
  erw [wp_bind, wp_pure, Post.bind_ok]
  rw [wp_pure, Post.bind_ok]
  dsimp only
  rw [hk]
  unfold joinSyncs at h
  rw [wp_bind] at h ⊢
  refine wp_mono h (fun j w₁ hj => ?_) id (fun _ hc => hc) id
  rw [Post.bind_ok] at hj ⊢
  rw [wp_bind]
  refine wp_mono hj (fun res w₂ hr => ?_) id (fun _ hc => hc) id
  rw [Post.bind_ok, wp_pure]
  exact hr

/-! ## The contract of `try_join_all` on the sync futures -/

/-- No backing of a blob by name is lost between `w` and `w'`: every prefix of logical bytes
in valid pages of every crash state of `w` is one of every crash state of `w'`. -/
def NamesKept (ps : Nat) (w w' : World) : Prop :=
  ∀ nm L, CrashSafe (BlobBacked ps nm L) w → CrashSafe (BlobBacked ps nm L) w'

/--
What `try_join_all` of the sync futures of the writers `xs` leaves, awaited, between the
world `w` of the call and a world it stops in. Wherever it stops every crash state shows old
checkpoint copies, and no backing of a blob is lost. Ok returns the writers in the order of
`xs`, with their keys, their blob handles and their tips, in a world at rest in which the store
handles opened with `home` stay usable, every blob of `xs` holds all the bytes of its writer in
valid pages of every crash state, and no cell of `w` changed. An error leaves the requests of
the dropped syncs in flight: every pending request is a read, write, sync or close through a
blob handle of `xs`, on an object outside the partition of the store. Of the cells of `w` only
the cells the drops of the writers of `xs` change (`dropCells`) changed.
-/
def joinPost (n : Nat) (G : Geom) (home : Config Unit) (xs : List (U64 × Wr Storage))
    (w : World) : Post (core.result.Result Synced RErr) where
  ok res w' := Old (copiesView home.partition) w w' ∧ NamesKept G.ps w w' ∧
    match res with
    | .Ok v => HomeKept n home w w' ∧ Rest home w' ∧ Buf.CellsOut [] w w' ∧
        v.toList.map (·.1) = xs.map (·.1) ∧ v.toList.map (·.2.blob) = xs.map (·.2.blob) ∧
        (∀ x ∈ xs, CrashSafe (BlobBacked G.ps ⟨G.part, G.key x.1.toNat⟩ (PagedInv.sizeOf x.2)) w') ∧
        v.toList.map (fun y => (y.2.blob, PagedInv.handles y.2)) =
          xs.map (fun x => (x.2.blob, PagedInv.handles x.2))
    | .Err _ => (∀ q ∈ w'.pending,
          q.req.Inside fun i => handleIds xs i ∧ NotIn home.partition w'.disk i) ∧
        w'.disk.WellFormed ∧ Buf.CellsOut (dropCells (xs.map (·.2)) w) w w'
  crash w' := Old (copiesView home.partition) w w' ∧ NamesKept G.ps w w'

/--
The contract of the generated `commonware_utils::futures::try_join_all`
(utils/src/futures/try_join_all.rs) on the futures `sync_pending` builds (fixed.rs 850-857),
each `writer.sync().await` mapped to the pair with its key. From a world at rest whose blob
partition is not the partition of the store, with writers of their blobs (`WrOf`) whose
buffered bytes all reached their blobs (`Flushed`) and that are apart (`PendApart`: count
cells held and outside every tip buffer, valid tips that reach no common cell, distinct keys
and blob handles), fewer than `2^64` of them (the `Vec` that holds their futures), the await
meets `joinPost` and does not panic. Partial: it may diverge. A theorem: `syncJoinLaw`
(FixedJournalR3PubJoinPoll.lean).

Why `Flushed`. The sync of a writer with bytes past its flushed partial page rewrites that
page and keeps the checksum slot of `durable_page_state`. `WrOf` does not make that slot the
one every crash state holds, and a torn rewrite that keeps no durable slot loses the page
(`PendingCheck.not_namesKept`). A flushed writer with less than one page buffered has no
flush work, so its sync writes nothing: it awaits the completion it stored or syncs its blob.
`Flushed` restricts the law: `Recovery::append` (fixed.rs 742) buffers items in a tip, and the
rebuild of the offsets of the contiguous variable journal syncs such writers (variable.rs 1399,
2176). Their syncs are not covered.

Why partial. The await is a poll loop (`Future.ofPoll`). Up to 30 futures go to upstream's
small collector, which polls every pending one in order at each poll (`TryJoinAll.poll`),
more go to `Unordered`, which polls them through `FuturesUnordered` in an order the oracle
draws. A poll of a sync future in front of its ticket is pending when the oracle answers other
than 0 (`M.pollOnce`), and the yield after a pending poll crashes only on answer 1, so a world
whose oracle answers 2 forever polls a pending sync forever. Rust's executor polls again after
the wake that the completion of the request sends. No total law holds of the model.

How it is proved. The per-element rule `wp_join_elems` (UtilsTryJoinAllElems.lean) composes
the claims of each future under the polls of one task: a poll runs a sync future up to a
ticket it cannot take, the polls of the other futures run before its next poll, and requests
complete in the background at any effect. The claims of the sync futures are proved over the
generated body (`joinSyncs_of_rely`, `hpoll_sync`, `hcancel_sync`, `hdropv_sync`).

Why it holds. Each future awaits the completion its writer stored or syncs its own blob,
through its own handle, and moves at most its own count cell and the cells of its own tip (on
an error the sync drops its writer, which releases its tip). A sync makes logged mutations
durable and adds no crash state, so every crash state of a later world is one of the world of
the call: no backing is lost and the copies are old. No future touches the page cache or its
tip, so a sync returns its writer with the tip it had. At the first error `try_join_all`
drops the futures that have not returned where they stand and the writers it collected, and
a sync a dropped future issued stays in flight: the error clause says so.
-/
def SyncJoinLaw (n : Nat) (G : Geom) (home : Config Unit) (A : Type) : Prop :=
  ∀ (xs : List (U64 × Wr Storage)) (w : World), Rest home w → G.part ≠ home.partition →
    (∀ x ∈ xs, ∃ D, WrOf G x.1.toNat x.2 D w) → (∀ x ∈ xs, PagedInv.Flushed x.2) →
    PendApart ⟨xs⟩ w → xs.length < 2 ^ 64 →
    wp (joinSyncs A xs) { joinPost n G home xs w with div := True } w

/-- The await of the generated `try_join_all` of no sync future returns Ok of no writers, with
no effect. Outcomes: Ok only. -/
theorem joinSyncs_nil (A : Type) (Q : Post (core.result.Result Synced RErr)) (w : World) :
    wp (joinSyncs A []) Q w = Q.ok (.Ok #[]) w := by
  unfold joinSyncs
  simp only [List.map_nil, wp_bind,
    Commonware.Proofs.TryJoinAll.wp_try_join_all_vec_nil, Post.bind_ok, Future.await,
    Commonware.Proofs.TryJoinAll.wp_joinNil]

/-- `SyncJoinLaw` at no sync future holds of the generated code, in a world at rest: Ok of no
writers in the world of the call. Outcomes: Ok only. -/
theorem syncJoinLaw_nil {n : Nat} {G : Geom} {home : Config Unit} {A : Type} {w : World}
    (hr : Rest home w) : wp (joinSyncs A []) { joinPost n G home [] w with div := True } w := by
  rw [joinSyncs_nil]
  refine ⟨Old.refl _ w, fun _ _ h => h, HomeKept.refl n home w, hr, Buf.CellsOut.refl _ w, rfl,
    rfl, fun _ h => absurd h List.not_mem_nil, rfl⟩

/-! ## The law of the first half of `sync_pending` -/

/-- Backing below `k` in every crash state is kept when no backing of a blob is lost. -/
theorem backed_of_names {lo : Nat} {k : U64} {w w' : World}
    (h : CrashSafe (fun d => Backed G lo d k) w) (hn : NamesKept G.ps w w') :
    CrashSafe (fun d => Backed G lo d k) w' := by
  intro d hd b hb hlt
  exact hn _ _ (fun d0 h0 => h d0 h0 b hb hlt) d hd

/-- A writer that needs no sync holds all its bytes in valid pages of every crash state. -/
theorem clean_backed {b : Nat} {wr : Wr Storage} {D : Nat} {w : World}
    (h : WrOf G b wr D w) (hn : needsSyncB wr = false) :
    CrashSafe (BlobBacked G.ps ⟨G.part, G.key b⟩ (PagedInv.sizeOf wr)) w := by
  obtain ⟨⟨g, hi, hf, hnm, -⟩, hps, -, hsm⟩ := h
  have hd : PagedJournal.DurableLen wr w ⟨G.part, G.key b⟩ (PagedInv.sizeOf wr) :=
    ⟨g, hi, hf, hnm, Nat.le_of_eq (syncedLen_of_clean hi hsm hn).symm⟩
  intro d hd'
  rw [← hps]
  exact BlobBacked.of_fileIn (hd.crashSafe d hd')

/-- Writers of a map that are apart stay apart in a sublist of its entries. -/
theorem PendApart.sub {p : FixedRecovery.Pending Storage} {xs : List (U64 × Wr Storage)}
    {w : World} (h : PendApart p w) (hs : xs.Sublist p.entries) : PendApart ⟨xs⟩ w :=
  ⟨⟨fun y hy => by
      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hy
      exact h.held.1 _ (List.mem_map_of_mem (hs.subset hx)),
    (h.held.2.sublist ((hs.map _).map _))⟩,
   fun x hx y hy => h.out x (hs.subset hx) y (hs.subset hy),
   h.keys.sublist (hs.map _), h.ids.sublist (hs.map _), fun x hx => h.bufs x (hs.subset hx),
   fun x hx y hy => h.disj x (hs.subset hx) y (hs.subset hy)⟩

/-- An insert of a key that the entries do not hold returns no old value. -/
theorem insertEntry_none {K V : Type} [Ord K] [Std.LawfulEqOrd K] (k : K) (v : V) :
    ∀ es : List (K × V), k ∉ es.map (·.1) →
      (Commonware.Std.Collections.insertEntry k v es).1 = none
  | [], _ => rfl
  | (k', v') :: t, h => by
    unfold Commonware.Std.Collections.insertEntry
    cases hc : compare k k' with
    | lt => rfl
    | eq => exact absurd (List.mem_cons.mpr (.inl (Std.compare_eq_iff_eq.mp hc))) h
    | gt => exact insertEntry_none k v t fun hm => h (List.mem_cons_of_mem _ hm)

/-- The keys after an insert that returned no old value: the old keys and the new one. -/
theorem insertEntry_keys {K V : Type} [Ord K] (k : K) (v : V) :
    ∀ es : List (K × V), (Commonware.Std.Collections.insertEntry k v es).1 = none →
      ((Commonware.Std.Collections.insertEntry k v es).2.map (·.1)).Perm (k :: es.map (·.1))
  | [], _ => List.Perm.refl _
  | (k', v') :: t, h => by
    unfold Commonware.Std.Collections.insertEntry at h ⊢
    cases hc : compare k k' with
    | lt => simp only [hc]; exact List.Perm.refl _
    | eq => simp only [hc] at h; cases h
    | gt =>
      simp only [hc] at h ⊢
      exact ((insertEntry_keys k v t h).cons k').trans (List.Perm.swap _ _ _)

/-- Items whose keys are distinct from each other and from the entries are fresh. -/
theorem fresh_of_nodup {K V : Type} [Ord K] [Std.LawfulEqOrd K] :
    ∀ (es xs : List (K × V)), (es.map (·.1) ++ xs.map (·.1)).Nodup →
      Commonware.Std.Collections.Fresh es xs
  | _, [], _ => trivial
  | es, kv :: t, h => by
    have hk : kv.1 ∉ es.map (·.1) := fun hm =>
      (List.nodup_append.mp h).2.2 _ hm _ (List.mem_cons_self) rfl
    have h1 := insertEntry_none kv.1 kv.2 es hk
    refine ⟨h1, fresh_of_nodup _ t ?_⟩
    have hp := ((insertEntry_keys kv.1 kv.2 es h1).append_right (t.map (·.1))).trans
      (by simp only [List.cons_append]; exact List.perm_middle.symm)
    exact hp.nodup_iff.mpr (by simpa using h)

/-- A request through a handle in `X` is one through a handle in every larger set. -/
theorem inside_mono {X Y : Nat → Prop} (hXY : ∀ i, X i → Y i) {req : Request}
    (h : req.Inside X) : req.Inside Y := by
  cases req <;> first | exact hXY _ h | exact h

end Commonware.Proofs.FixedJournal.R3Pub
