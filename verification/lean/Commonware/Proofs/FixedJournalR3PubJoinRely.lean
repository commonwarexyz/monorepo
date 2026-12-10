import Commonware.Runtime.QuietLaws
import Commonware.Runtime.WorldFrameLaws
import Commonware.Proofs.FixedJournalR3WriterLocal
import Commonware.Proofs.FixedJournalR3PubPendingJoin

/-!
# What every step of the join of the sync futures keeps

`joinSyncs_of_claims` (FixedJournalR3PubPendingJoin.lean) asks each poll and each drop of a
sync future to keep `JoinInv`. All of `JoinInv` but its clause on cells is kept by every
effect a sync future of a flushed writer can perform, whatever the other futures did before:

```text
 JoinEff xs, the effects        an issue of a sync or a close through a blob handle of xs,
                                every other effect but a weak access
 JoinFlight, the invariant      every crash state is one of w0 and the world is tame, every
                                request in flight is a sync through a blob handle of xs, the
                                disk is well formed, the tickets fresh and in use once, the
                                objects behind
                                xs stay outside the partition of the store, the store's objects
                                are those of w0, the replies of w0 stay, every blob object of
                                w0 keeps its name, link, count and visible bytes
```

`joinFlight_stable` is a footprint invariant (`World.Stable`): a computation within `JoinEff`
keeps it at every world it returns or crashes in, in every schedule, with every completion in
the background (`wp_and_within`). While it holds the crash states are exactly the crashes of
the disk (`JoinFlight.crashStates_iff`): a sync in flight leaves nothing.

The polls and drops of the other futures are steps that the claims of one future survive
(`Rely`, at the end of this file).
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open commonware_storage.metadata (Config)
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked)
open Commonware.Proofs.Journal.Model (Rest)
open Commonware.Proofs.TryJoinAll (elemPollPost elemDropPost)

/-! ## The effects of the join -/

/-- A sync through a blob handle of `xs`: what the join of their sync futures leaves in
flight. -/
def SyncOf (xs : List (U64 × Wr Storage)) (r : Request) : Prop :=
  ∃ x ∈ xs, r = .sync x.2.blob.val.id

/-- The effects of the sync futures of `xs`: an issue of a sync or a close through one of
their blob handles, and every other effect but a weak access. -/
def JoinEff (xs : List (U64 × Wr Storage)) : Eff → Prop
  | .issue r => SyncOf xs r ∨ ∃ x ∈ xs, r = .close x.2.blob.val.id
  | .weak _ _ => False
  | _ => True

theorem JoinEff.leavesNothing {xs : List (U64 × Wr Storage)} {e : Eff} (h : JoinEff xs e) :
    LeavesNothing e := by
  cases e with
  | issue r =>
    rcases (h : SyncOf xs r ∨ ∃ x ∈ xs, r = .close x.2.blob.val.id) with ⟨x, -, rfl⟩ | ⟨x, -, rfl⟩
    · rfl
    · rfl
  | weak _ _ => exact h.elim
  | _ => trivial

theorem JoinEff.issuesIn {xs : List (U64 × Wr Storage)} {e : Eff} (h : JoinEff xs e) :
    IssuesIn (SyncOf xs) e := by
  cases e with
  | issue r =>
    rcases (h : SyncOf xs r ∨ ∃ x ∈ xs, r = .close x.2.blob.val.id) with hs | ⟨x, -, rfl⟩
    · exact .inl hs
    · exact .inr rfl
  | _ => trivial

theorem JoinEff.outside {xs : List (U64 × Wr Storage)} {P : String} {d0 : Disk}
    (h0 : ∀ i, handleIds xs i → NotIn P d0 i) {e : Eff} (h : JoinEff xs e) :
    Outside P (d0.partIdx P) e := by
  have hn : ∀ x ∈ xs, ¬ d0.partIdx P x.2.blob.val.id := by
    rintro x hx ⟨f, hf, hin⟩
    obtain ⟨g, hg, hng⟩ := h0 _ ⟨x, hx, rfl⟩
    rw [hf] at hg
    cases hg
    exact hng hin
  cases e with
  | issue r =>
    rcases (h : SyncOf xs r ∨ ∃ x ∈ xs, r = .close x.2.blob.val.id) with ⟨x, hx, rfl⟩ |
      ⟨x, hx, rfl⟩
    · exact hn x hx
    · exact hn x hx
  | _ => trivial

/-- An invariant of every effect is one of every footprint. -/
theorem stable_of_all {A : Eff → Prop} {S : World → Prop} (h : Glue.Stable S) :
    World.Stable A S :=
  ⟨fun e _ w r w' hw hx => by have := h e w hw; rw [hx] at this; exact this,
    fun e _ w w' hw hx => by have := h e w hw; rw [hx] at this; exact this⟩

/-! ## The invariant -/

/-- What every world of the join of the sync futures of `xs` keeps from the world `w0` of the
call, but the cells: `JoinInv` without its clause on cells, with the frame of the store's
partition and with tameness. -/
structure JoinFlight (home : Config Unit) (xs : List (U64 × Wr Storage)) (w0 w : World) :
    Prop where
  shrinks : Runtime.Shrinks w0 w
  syncs : PendingIn (SyncOf xs) w
  wf : w.disk.WellFormed
  fresh : w.Fresh
  tickets : w.TicketsOk
  out : ∀ i, handleIds xs i → NotIn home.partition w.disk i
  framed : Framed home.partition (w0.disk.partIdx home.partition) w0.disk w
  replies : ∀ t x, w0.reply? t = some x → w.reply? t = some x
  files : FilesKept w0 w

variable {home : Config Unit} {xs : List (U64 × Wr Storage)} {w0 w : World}

/-- Every effect within `JoinEff` keeps `JoinFlight`, when it returns and when the process dies
at it. Premise: the objects behind the blob handles of `xs` are outside the store's partition
in `w0`. -/
theorem joinFlight_stable (h0 : ∀ i, handleIds xs i → NotIn home.partition w0.disk i) :
    World.Stable (JoinEff xs) (JoinFlight home xs w0) := by
  have h1 : World.Stable (JoinEff xs) (Runtime.Shrinks w0) :=
    (shrinks_stable w0).mono fun _ he => JoinEff.leavesNothing he
  have h2 : World.Stable (JoinEff xs) (PendingIn (SyncOf xs)) :=
    (stable_pendingIn (SyncOf xs)).mono fun _ he => JoinEff.issuesIn he
  have h3 : World.Stable (JoinEff xs) fun w => w.disk.WellFormed := stable_of_all stable_wellFormed
  have h4 : World.Stable (JoinEff xs) World.Fresh := stable_of_all stable_fresh
  have h4' : World.Stable (JoinEff xs) World.TicketsOk :=
    World.ticketsOk_stable.mono fun _ _ => trivial
  have h5 : World.Stable (JoinEff xs)
      fun w => ∀ i, handleIds xs i → NotIn home.partition w.disk i :=
    stable_of_all (stable_of_diskStable (diskStable_notIn home.partition (handleIds xs)))
  have h6 : World.Stable (JoinEff xs)
      (Framed home.partition (w0.disk.partIdx home.partition) w0.disk) :=
    (framed_stable home.partition (w0.disk.partIdx home.partition) w0.disk).mono
      fun _ he => JoinEff.outside h0 he
  have h7 : World.Stable (JoinEff xs) fun w => ∀ t x, w0.reply? t = some x → w.reply? t = some x :=
    stable_of_all (R3W.stable_replies w0)
  have h8 : World.Stable (JoinEff xs) fun w => PendingIn (SyncOf xs) w ∧ FilesKept w0 w :=
    (stable_filesKept (fun _ hr => by obtain ⟨x, -, rfl⟩ := hr; exact ⟨_, rfl⟩) w0).mono
      fun _ he => JoinEff.issuesIn he
  constructor
  · intro e he w r w' hw hx
    exact ⟨h1.next e he w r w' hw.shrinks hx, h2.next e he w r w' hw.syncs hx,
      h3.next e he w r w' hw.wf hx, h4.next e he w r w' hw.fresh hx,
      h4'.next e he w r w' hw.tickets hx, h5.next e he w r w' hw.out hx,
      h6.next e he w r w' hw.framed hx,
      h7.next e he w r w' hw.replies hx, (h8.next e he w r w' ⟨hw.syncs, hw.files⟩ hx).2⟩
  · intro e he w w' hw hx
    exact ⟨h1.crash e he w w' hw.shrinks hx, h2.crash e he w w' hw.syncs hx,
      h3.crash e he w w' hw.wf hx, h4.crash e he w w' hw.fresh hx,
      h4'.crash e he w w' hw.tickets hx, h5.crash e he w w' hw.out hx,
      h6.crash e he w w' hw.framed hx,
      h7.crash e he w w' hw.replies hx, (h8.crash e he w w' ⟨hw.syncs, hw.files⟩ hx).2⟩

/-- Only syncs are in flight in a world of `JoinFlight`: none of them leaves anything. -/
theorem JoinFlight.quiet (h : JoinFlight home xs w0 w) : QuietPending w := by
  intro p hp
  obtain ⟨x, -, he⟩ := h.syncs p hp
  rw [he]
  rfl

/-- The crash states of a world of `JoinFlight` are exactly the crashes of its disk. -/
theorem JoinFlight.crashStates_iff (h : JoinFlight home xs w0 w) (d : Disk) :
    crashStates w d ↔ w.disk.crashed d :=
  crashStates_quiet h.quiet d

/-- `JoinInv` is `JoinFlight` and the clause on cells. -/
theorem JoinFlight.joinInv (h : JoinFlight home xs w0 w)
    (hc : Buf.CellsOut (dropCells (xs.map (·.2)) w0) w0 w) : JoinInv home xs w0 w :=
  ⟨h.shrinks, h.syncs, h.wf, h.fresh, h.tickets, h.out, h.framed, h.replies, h.files, hc⟩

/-- A world of `JoinInv` is one of `JoinFlight`. -/
theorem JoinInv.flight (h : JoinInv home xs w0 w) : JoinFlight home xs w0 w :=
  ⟨h.shrinks, h.syncs, h.wf, h.fresh, h.tickets, h.out, h.framed, h.replies, h.files⟩

/-- The world of the call is one of `JoinFlight`. -/
theorem JoinFlight.start {G : Geom} (hr : Rest home w0) (hpart : G.part ≠ home.partition)
    (hw : ∀ x ∈ xs, ∃ D, WrOf G x.1.toNat x.2 D w0) : JoinFlight home xs w0 w0 :=
  (JoinInv.start hr hpart hw).flight

/-! ## The rely of one sync future

While the sync future of entry `i` waits, the polls and drops of the other futures run. Each
of them issues only syncs and closes through its own blob handle (`JoinEff [y]`) and changes
only its own drop cells. The claims of future `i` survive such steps (`Rely`):

```text
 clause of Rely w0 x w w'    kept by the steps of the future of y /= x because
 shrinks                     a sync or a close leaves nothing        shrinks_stable
 syncs of x's blob           the issues are syncs of y's blob        stable_pendingAll
   in flight in w' were        (PendApart: distinct handles), a
   in flight in w              completion removes one
 started syncs of x's blob   every effect keeps a started sync       syncTicket_stable
 drop cells of x             y's drop cells are apart from x's       dropCells_apart
```
-/

/-- What the steps of the other sync futures keep for the sync future of the entry `x`, from
`w` to `w'`: no crash state is added and the world stays tame, every sync of the blob of `x`
in flight in `w'` was in flight in `w`, every started sync of that blob stays started, and the
drop cells `x` has in `w0` keep their slots. -/
structure Rely (w0 : World) (x : U64 × Wr Storage) (w w' : World) : Prop where
  shrinks : Runtime.Shrinks w w'
  syncs : PendingAll (fun q => q.req = .sync x.2.blob.val.id → q ∈ w.pending) w'
  tickets : ∀ t m v0, SyncTicket t x.2.blob.val.id m v0 w → SyncTicket t x.2.blob.val.id m v0 w'
  cells : ∀ c ∈ dropCells [x.2] w0, c < w0.cells.length → w'.cells[c]? = w.cells[c]?

/-- `Rely` but its clause on cells: what every effect of another sync future keeps. -/
def RelyFlight (x : U64 × Wr Storage) (w w' : World) : Prop :=
  Runtime.Shrinks w w' ∧ PendingAll (fun q => q.req = .sync x.2.blob.val.id → q ∈ w.pending) w' ∧
    ∀ t m v0, SyncTicket t x.2.blob.val.id m v0 w → SyncTicket t x.2.blob.val.id m v0 w'

/-- `RelyFlight` holds from a tame world to itself. -/
theorem RelyFlight.refl {x : U64 × Wr Storage} {w : World} (h : Tame w) : RelyFlight x w w :=
  ⟨Runtime.Shrinks.refl h, fun _ hq _ => hq, fun _ _ _ h => h⟩

/-- The effects of the sync future of `y` keep `RelyFlight x w` when the two blob handles
differ. -/
theorem relyFlight_stable {x y : U64 × Wr Storage} (hne : y.2.blob.val.id ≠ x.2.blob.val.id)
    (w : World) : World.Stable (JoinEff [y]) (RelyFlight x w) := by
  have h1 : World.Stable (JoinEff [y]) (Runtime.Shrinks w) :=
    (shrinks_stable w).mono fun _ he => JoinEff.leavesNothing he
  have h2 : World.Stable (JoinEff [y])
      (PendingAll fun q => q.req = .sync x.2.blob.val.id → q ∈ w.pending) := by
    refine (stable_pendingAll _).mono fun e he => ?_
    cases e with
    | issue r =>
      rcases (he : SyncOf [y] r ∨ ∃ z ∈ [y], r = .close z.2.blob.val.id) with
        ⟨z, hz, rfl⟩ | ⟨z, hz, rfl⟩
      · rw [List.mem_singleton] at hz
        subst hz
        exact .inl fun _ _ h => absurd (Request.sync.inj h) hne
      · exact .inr rfl
    | _ => trivial
  have h3 : World.Stable (JoinEff [y]) fun w' =>
      ∀ t m v0, SyncTicket t x.2.blob.val.id m v0 w → SyncTicket t x.2.blob.val.id m v0 w' :=
    ⟨fun e _ _ r _ hw hx t m v0 h0 =>
        (syncTicket_stable t _ m v0).next e trivial _ r _ (hw t m v0 h0) hx,
      fun e _ _ _ hw hx t m v0 h0 =>
        (syncTicket_stable t _ m v0).crash e trivial _ _ (hw t m v0 h0) hx⟩
  exact h1.and (h2.and h3)

/-- Writers that are apart have distinct blob handles at distinct entries. -/
theorem PendApart.ids_ne {xs : List (U64 × Wr Storage)} {w : World} (ha : PendApart ⟨xs⟩ w)
    {i k : Nat} {x y : U64 × Wr Storage} (hx : xs[i]? = some x) (hy : xs[k]? = some y)
    (hik : i ≠ k) : x.2.blob.val.id ≠ y.2.blob.val.id := by
  intro he
  have hn : (xs.map (·.2.blob.val.id)).Nodup := ha.ids
  have hi : i < (xs.map (·.2.blob.val.id)).length := by
    rw [List.length_map]
    exact (List.getElem?_eq_some_iff.mp hx).1
  exact hik (hn.eq_of_getElem?_eq hi (by simp [List.getElem?_map, hx, hy, he]))

/-- Writers that are apart have distinct count cells at distinct entries. -/
theorem PendApart.cnt_ne {xs : List (U64 × Wr Storage)} {w : World} (ha : PendApart ⟨xs⟩ w)
    {i k : Nat} {x y : U64 × Wr Storage} (hx : xs[i]? = some x) (hy : xs[k]? = some y)
    (hik : i ≠ k) : x.2.blob.strong.id ≠ y.2.blob.strong.id := by
  intro he
  have hn : (xs.map (·.2.blob.strong.id)).Nodup := by
    simpa [List.map_map, Function.comp_def] using ha.held.2
  have hi : i < (xs.map (·.2.blob.strong.id)).length := by
    rw [List.length_map]
    exact (List.getElem?_eq_some_iff.mp hx).1
  exact hik (hn.eq_of_getElem?_eq hi (by simp [List.getElem?_map, hx, hy, he]))

/-- The drop cells of two entries of writers that are apart are disjoint: distinct count
cells, no count cell in a tip, tips that reach no common cell. -/
theorem dropCells_apart {xs : List (U64 × Wr Storage)} {w : World} (ha : PendApart ⟨xs⟩ w)
    {i k : Nat} {x y : U64 × Wr Storage} (hx : xs[i]? = some x) (hy : xs[k]? = some y)
    (hik : i ≠ k) : ∀ c ∈ dropCells [y.2] w, c ∉ dropCells [x.2] w := by
  have hne := ha.cnt_ne hx hy hik
  have hxm : x ∈ xs := List.mem_of_getElem? hx
  have hym : y ∈ xs := List.mem_of_getElem? hy
  intro c hc hcx
  simp only [dropCells, List.flatMap_cons, List.flatMap_nil, List.append_nil,
    List.mem_cons] at hc hcx
  rcases hc with rfl | hc <;> rcases hcx with h | h
  · exact hne h.symm
  · exact ha.out y hym x hxm h
  · exact ha.out x hxm y hym (h ▸ hc)
  · exact ha.disj x hxm y hym hne c h hc

/-- Every effect of the sync future of entry `i` keeps `RelyFlight` of every other entry. -/
theorem othersFlight_stable {xs : List (U64 × Wr Storage)} {w0 : World} (ha : PendApart ⟨xs⟩ w0)
    {i : Nat} {x : U64 × Wr Storage} (hx : xs[i]? = some x) (w : World) :
    World.Stable (JoinEff [x]) fun w' => ∀ k y, k ≠ i → xs[k]? = some y → RelyFlight y w w' := by
  have hst : ∀ k y, k ≠ i → xs[k]? = some y → World.Stable (JoinEff [x]) (RelyFlight y w) :=
    fun _ _ hk hy => relyFlight_stable (ha.ids_ne hx hy (Ne.symm hk)) w
  exact ⟨fun e he _ r _ hw hx' k y hk hy => (hst k y hk hy).next e he _ r _ (hw k y hk hy) hx',
    fun e he _ _ hw hx' k y hk hy => (hst k y hk hy).crash e he _ _ (hw k y hk hy) hx'⟩

/-- The effects of the sync future of one entry are effects of the join. -/
theorem JoinEff.of_mem {xs : List (U64 × Wr Storage)} {x : U64 × Wr Storage} (hx : x ∈ xs)
    {e : Eff} (h : JoinEff [x] e) : JoinEff xs e := by
  cases e with
  | issue r =>
    rcases (h : SyncOf [x] r ∨ ∃ z ∈ [x], r = .close z.2.blob.val.id) with
      ⟨z, hz, rfl⟩ | ⟨z, hz, rfl⟩
    · rw [List.mem_singleton] at hz
      subst hz
      exact .inl ⟨z, hx, rfl⟩
    · rw [List.mem_singleton] at hz
      subst hz
      exact .inr ⟨z, hx, rfl⟩
  | weak _ _ => exact h.elim
  | _ => trivial

/-- A computation within the effects of the sync future of entry `i`, started in a world of the
claims, ends in `RelyFlight` of every other entry wherever it returns or the process dies. -/
theorem wp_othersFlight {α : Type} {m : M α} {home : Config Unit} {xs : List (U64 × Wr Storage)}
    {w0 w : World} (ha : PendApart ⟨xs⟩ w0) (hJ : JoinInv home xs w0 w) {i : Nat}
    {x : U64 × Wr Storage} (hx : xs[i]? = some x) (hm : m.Within (JoinEff [x])) {Q : Post α}
    (h : wp m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ ∀ k y, k ≠ i → xs[k]? = some y → RelyFlight y w w',
           panic := Q.panic,
           crash := fun w' => Q.crash w' ∧ ∀ k y, k ≠ i → xs[k]? = some y → RelyFlight y w w',
           div := Q.div } w :=
  wp_and_within (othersFlight_stable ha hx w) hm (fun _ _ _ _ => RelyFlight.refl hJ.shrinks.1) h

/-- A step of the sync future of entry `i` that changes only its drop cells, within
`RelyFlight` of every other entry, is a step of the rely of every other entry. -/
theorem Rely.of_step {xs : List (U64 × Wr Storage)} {w0 w w' : World} (ha : PendApart ⟨xs⟩ w0)
    {i : Nat} {x : U64 × Wr Storage} (hx : xs[i]? = some x)
    (hlen : w0.cells.length ≤ w.cells.length) (hc : Buf.CellsOut (dropCells [x.2] w0) w w')
    (hf : ∀ k y, k ≠ i → xs[k]? = some y → RelyFlight y w w') :
    ∀ k, k ≠ i → ∀ y, xs[k]? = some y → Rely w0 y w w' := by
  intro k hk y hy
  obtain ⟨h1, h2, h3⟩ := hf k y hk hy
  exact ⟨h1, h2, h3, fun c hcy hlt =>
    hc.2 c (Nat.lt_of_lt_of_le hlt hlen) (dropCells_apart ha hx hy (Ne.symm hk) c hcy)⟩

/-- A draw is a step of the rely of every entry. -/
theorem Rely.draw {home : Config Unit} {xs : List (U64 × Wr Storage)} {w0 w : World}
    (h : JoinInv home xs w0 w) (x : U64 × Wr Storage) : Rely w0 x w w.draw.2 :=
  ⟨⟨Tame.congr (w := w) (w' := w.draw.2) rfl rfl h.shrinks.1, fun _ hd => hd⟩,
    fun _ hq _ => hq, fun _ _ _ ht => ht.draw, fun _ _ _ => rfl⟩

/-- The claim on a returned value survives the rely of its entry. -/
theorem JoinOut.rely {G : Geom} {xs : List (U64 × Wr Storage)} {w0 w w' : World} {i : Nat}
    {v : U64 × Wr Storage} (h : JoinOut G xs w0 i v w)
    (hr : ∀ x, xs[i]? = some x → Rely w0 x w w') : JoinOut G xs w0 i v w' := by
  obtain ⟨x, hx, h1, h2, h3, h4, h5, h6⟩ := h
  have hr := hr x hx
  exact ⟨x, hx, h1, h2, h3, hr.shrinks.crashSafe h4, fun q hq he => h5 q (hr.syncs q hq he) he,
    fun c hc hlt => (hr.cells c hc hlt).trans (h6 c hc hlt)⟩

/-! ## The join with the rely fixed -/

/-- The rely of the join: a step from `w` to `w'` is one of `Rely` for the entry `i`. -/
def JoinRl (w0 : World) (xs : List (U64 × Wr Storage)) (i : Nat) (w w' : World) : Prop :=
  ∀ x, xs[i]? = some x → Rely w0 x w w'

/--
The await of the generated `try_join_all` of the sync futures of `xs` meets `joinPost`, from
the claims of the sync futures, with the rely fixed to `Rely`: the claim on a returned value
survives it (`JoinOut.rely`) and a draw is a step of it (`Rely.draw`). What is left is the
claim on a pending future (`PS`) and what each poll and drop of a sync future does.

Premises: as `joinSyncs_of_claims` with `Rl := JoinRl w0 xs`, without `hout` and `hrely`.
Outcomes: `joinPost`. Ok and Err as it says, panic never, crash with old copies and no backing
lost, divergence allowed (the await is a poll loop).
-/
theorem joinSyncs_of_rely {n : Nat} {G : Geom} {A : Type}
    {PS : Nat → Future (core.result.Result (U64 × Wr Storage) RErr) → World → Prop}
    (xs : List (U64 × Wr Storage)) (w0 : World) (hr : Rest home w0)
    (hpart : G.part ≠ home.partition) (hw : ∀ x ∈ xs, ∃ D, WrOf G x.1.toNat x.2 D w0)
    (hlen : xs.length < 2 ^ 64) (hps : ∀ i f w w', PS i f w → JoinRl w0 xs i w w' → PS i f w')
    (hpoll : ∀ i f w, JoinInv home xs w0 w → PS i f w →
      wp (Future.poll f) (elemPollPost PS (JoinOut G xs w0) (JoinRl w0 xs) (JoinInv home xs w0)
        (fun (_ : RErr) (_ : World) => True) False (joinPost n G home xs w0).crash i w) w)
    (hcancel : ∀ e i f w, JoinInv home xs w0 w → PS i f w →
      wp (M.cancel f) (elemDropPost (JoinRl w0 xs) (JoinInv home xs w0)
        (fun (_ : RErr) (_ : World) => True) False (joinPost n G home xs w0).crash e i w) w)
    (hdropv : ∀ e i v w, JoinInv home xs w0 w → JoinOut G xs w0 i v w →
      wp (core.mem.drop_glue v) (elemDropPost (JoinRl w0 xs) (JoinInv home xs w0)
        (fun (_ : RErr) (_ : World) => True) False (joinPost n G home xs w0).crash e i w) w)
    (hstart : ∀ i x, xs[i]? = some x → PS i (syncFut A x) w0) :
    wp (joinSyncs A xs) { joinPost n G home xs w0 with div := True } w0 :=
  joinSyncs_of_claims xs w0 hr hpart hw hlen hps (fun _ _ _ _ h hr => h.rely hr) hpoll hcancel
    hdropv (fun _ hJ _ x _ => Rely.draw hJ x) hstart

end Commonware.Proofs.FixedJournal.R3Pub
