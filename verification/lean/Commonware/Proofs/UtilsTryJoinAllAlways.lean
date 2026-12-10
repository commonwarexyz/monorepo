import Commonware.Proofs.UtilsTryJoinAllHandles
import Commonware.Proofs.PagedWriterFootOps
import Commonware.Runtime.VisitedWithin

/-!
# Every world the join of handles passes through

`Proofs/UtilsTryJoinAllHandles.lean` proves what the await of the generated `try_join_all` over
handles returns. This file proves which effects the call and the await perform on the way: when
every handle is made of ticket reads (`Handle.TicketOnly`), so is the join
(`ticketOnly_join_handles`). A world predicate that ticket reads keep then holds in every world
the join passes through (`always_join_handles`), also on a run that never returns.

```text
 piece                          its effects
 element future of a handle     the polls of the handle, the yield between two polls
 small collector, one poll      one poll of each pending element, drops of finished rests
 unordered collector, one poll  draws, polls of items, drops of finished rests, of the slots
 the call                       none: it builds the state of the returned future
```

The state of a collector holds futures, and a future may perform any effect. Each rule carries
an invariant of the states: every future in it is made of ticket reads. A poll from such a state
leaves such a state (`within_ofPoll_inv`).
-/

namespace Commonware.Proofs.TryJoinAll

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.PagedFootOps (until_rustLoop within_of_until)
open futures_util.future.try_join_all (TryMaybeDone)

/-! ## Polls of a state with an invariant -/

section rules

variable {α : Type} {A B : Eff → Prop}

/-- One poll of a computation within a footprint that turns its waits into polls: within it,
and what is left of the computation is within it too. -/
theorem until_pollOnce (hpoll : ∀ t, A (.wait t) → A .draw ∧ A (.poll t))
    (hlock : Eff.PollsLocks A) {m : M α} (hm : m.Within A) :
    (M.pollOnce m).Until A B (fun r => r.2.Within A) :=
  fun n => ((hm n).pollGo hpoll hlock []).until.bind fun x _ => .ret _ (hm.pollRest x)

/-- A caught computation: what a return meets is kept, a panic returns `none`. -/
theorem until_catchPanic {m : M α} {P : α → Prop} (h : m.Until A B P) :
    (M.catchPanic m).Until A B (fun o => ∀ a, o = some a → P a) := fun n =>
  Prog.Until.mono (fun o ho a he => by subst he; exact ho) (h n).catchPanic

/-- One poll of a computation as a branch: within the footprint, and the state it leaves is
within it too, the state a panic leaves included. -/
theorem until_branchPoll (hpoll : ∀ t, A (.wait t) → A .draw ∧ A (.poll t))
    (hlock : Eff.PollsLocks A) {f : Future α} (hf : f.Within A) :
    (Future.branchPoll f).Until A B (fun r => r.2.Within A) := by
  unfold Future.branchPoll
  refine (until_catchPanic (until_pollOnce hpoll hlock hf (B := B))).bind fun x hx => ?_
  rcases x with _ | ⟨r, rest⟩
  · exact M.until_pure _ M.within_unreachable
  · cases r <;> exact M.until_pure _ (hx _ rfl)

/-- The same poll called from code written with Rust's `Poll`. -/
theorem until_toRust_branchPoll (hpoll : ∀ t, A (.wait t) → A .draw ∧ A (.poll t))
    (hlock : Eff.PollsLocks A) {f : Future α} (hf : f.Within A) :
    (PollFn.toRust Future.branchPoll f).Until A B (fun r => r.2.Within A) := by
  rw [Future.toRust_branchPoll]
  refine (until_pollOnce hpoll hlock hf).bind fun x hx => ?_
  obtain ⟨r, rest⟩ := x
  cases r <;> exact M.until_pure _ hx

/-- A poll written with Rust's `Poll`, passed to Core: what its state meets is kept. -/
theorem until_ofRust {S T : Type} {p : S → M (core.task.poll.Poll T × S)} {s : S}
    {P : S → Prop} (h : (p s).Until A B (fun r => P r.2)) :
    (PollFn.ofRust p s).Until A B (fun r => P r.2) :=
  h.bind fun _ hx => M.until_pure _ hx

/-- A poll of Core called from code written with Rust's `Poll`: what its state meets is kept. -/
theorem until_toRust {S T : Type} {p : PollFn S T} {s : S} {P : S → Prop}
    (h : (p s).Until A B (fun r => P r.2)) :
    (PollFn.toRust p s).Until A B (fun r => P r.2) := by
  refine h.bind fun x hx => ?_
  obtain ⟨o, s'⟩ := x
  cases o
  · exact M.until_pure _ hx
  · exact M.until_pure _ hx
  · exact M.until_panic

/--
The future of a hand-written poll is within a footprint when its state has an invariant:
every poll from a state with it stays within the footprint and leaves a state with it, the
drop of such a state stays within the footprint, and the footprint has the sleep between two
polls. No other state is ever polled or dropped.
-/
theorem within_ofPoll_inv {S T : Type} {drop : S → M Unit} {poll : PollFn S T}
    (Inv : S → Prop) (hsl : A (.task .sleep))
    (hp : ∀ s, Inv s → (poll s).Until A (fun _ => False) (fun r => Inv r.2))
    (hd : ∀ s, Inv s → (drop s).Within A) {s : S} (hs : Inv s) :
    (Future.ofPoll drop poll s).Within A := by
  unfold Future.ofPoll
  refine M.within_onDrop (hd s hs) (within_of_until (P := fun _ => True)
    (until_rustLoop (Q := fun _ => True) Inv (fun s hs => ?_) hs))
  unfold ofPollStep
  refine (hp s hs).bind fun r hr => ?_
  obtain ⟨p, s'⟩ := r
  cases p with
  | Ready t => exact (hd s' hr).until.bind fun _ _ => M.until_pure _ trivial
  | Pending =>
    exact (M.within_withDrop (hd s' hr) (M.within_sleep hsl)).until.bind fun _ _ =>
      M.until_pure _ hr
  | Panicked =>
    exact (M.within_unwindRun fun c hc => by
      rw [List.mem_singleton.mp hc]; exact hd s' hr).until.bind fun _ _ => M.until_panic

/-- Dropping a list drops each element in order: within a footprint that has each drop. -/
theorem within_dropAll {T : Type} [core.marker.Destruct T] :
    ∀ {l : List T}, (∀ x ∈ l, (core.mem.drop_glue x).Within A) →
      (Commonware.Std.dropAll l).Within A
  | [], _ => M.within_pure ()
  | x :: l, h => by
    simp only [Commonware.Std.dropAll]
    exact (h x (List.mem_cons_self ..)).bind fun _ =>
      within_dropAll fun y hy => h y (List.mem_cons_of_mem _ hy)

end rules

/-- A ticket read polls a ticket in place of a wait. -/
theorem ticketRead_polls : ∀ t, Eff.TicketRead (.wait t) → Eff.TicketRead .draw ∧
    Eff.TicketRead (.poll t) := fun _ _ => ⟨trivial, trivial⟩

/-- A ticket read is no cell operation, so no lock. -/
theorem ticketRead_locks : Eff.PollsLocks Eff.TicketRead :=
  Eff.pollsLocks_of_no_cell fun _ h => h

/-! ## The element futures -/

section elems

variable {B : Eff → Prop}

/-- One poll of a handle made of ticket reads: ticket reads, and the handle it leaves is made
of ticket reads (the spent handle panics at its next poll). -/
theorem until_handlePoll {T : Type} {h : commonware_runtime.utils.handle.Handle T}
    (hh : h.fut.TicketOnly) :
    (commonware_runtime.utils.handle.Handle.poll h).Until Eff.TicketRead B
      (fun r => r.2.fut.TicketOnly) := by
  unfold commonware_runtime.utils.handle.Handle.poll
  refine (until_branchPoll ticketRead_polls ticketRead_locks hh).bind fun x hx => ?_
  obtain ⟨p, rest⟩ := x
  cases p with
  | Ready r => exact M.until_pure _ M.within_unreachable
  | Pending => exact M.until_pure _ hx
  | Panicked => exact M.until_pure _ M.within_unreachable

/-- The element future of a handle made of ticket reads is made of ticket reads. -/
theorem ticketOnly_elemOf {h : UnitH} (hh : h.fut.TicketOnly) : (elemOf h).TicketOnly :=
  within_ofPoll_inv (fun h : UnitH => h.fut.TicketOnly) trivial
    (fun _ hs => until_handlePoll hs) (fun _ hs => M.within_cancel hs) hh

end elems

/-! ## The small collector -/

section small

variable {B : Eff → Prop}

/-- An element of the small collector: a future made of ticket reads, a value, or nothing. -/
def ElemT : TryMaybeDone (Future HRes) Unit → Prop
  | .Future f => f.TicketOnly
  | _ => True

/-- The drop of such an element: a drop of its future, of its value, or nothing. -/
theorem ticketOnly_drop_elem [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, (core.mem.drop_glue v).TicketOnly) :
    ∀ e, ElemT e → (core.mem.drop_glue e).TicketOnly
  | .Future _, hf => M.within_cancel hf
  | .Done v, _ => hdT v
  | .Gone, _ => M.within_pure ()

theorem elemT_cons {e : TryMaybeDone (Future HRes) Unit}
    {l : List (TryMaybeDone (Future HRes) Unit)} (he : ElemT e) (hl : ∀ x ∈ l, ElemT x) :
    ∀ x ∈ e :: l, ElemT x := by
  intro x hx
  rcases List.mem_cons.mp hx with rfl | hx
  · exact he
  · exact hl x hx

/--
One pass of the small collector over elements made of ticket reads: ticket reads, and the
elements it returns are made of ticket reads. Each pending element is polled once, a finished
rest is dropped, and an error drops every element.
-/
theorem until_pollElems [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, (core.mem.drop_glue v).TicketOnly)
    [dE : core.marker.Destruct commonware_runtime.Error]
    (hdE : ∀ e : commonware_runtime.Error, (core.mem.drop_glue e).TicketOnly) :
    ∀ (rest acc : List (TryMaybeDone (Future HRes) Unit)) (pending : Bool),
      (∀ e ∈ rest, ElemT e) → (∀ e ∈ acc, ElemT e) →
      (futures_util.future.try_join_all.pollElems Future.branchPoll rest acc pending).Until
        Eff.TicketRead B (fun r => match r with
          | .done _ elems => ∀ e ∈ elems, ElemT e
          | .panicked elems => ∀ e ∈ elems, ElemT e
          | .err _ => True)
  | [], acc, pending, _, hacc => by
    simp only [futures_util.future.try_join_all.pollElems]
    exact M.until_pure _ fun e he => hacc e (List.mem_reverse.mp he)
  | .Done v :: rest, acc, pending, hrest, hacc => by
    simp only [futures_util.future.try_join_all.pollElems]
    exact until_pollElems hdT hdE rest _ pending (fun e he => hrest e (List.mem_cons_of_mem _ he))
      (elemT_cons trivial hacc)
  | .Gone :: rest, acc, _, hrest, hacc => by
    simp only [futures_util.future.try_join_all.pollElems]
    refine M.until_pure _ fun e he => ?_
    rcases List.mem_append.mp he with he | he
    · exact hacc e (List.mem_reverse.mp he)
    · exact hrest e he
  | .Future f :: rest, acc, pending, hrest, hacc => by
    have hrest' : ∀ e ∈ rest, ElemT e := fun e he => hrest e (List.mem_cons_of_mem _ he)
    simp only [futures_util.future.try_join_all.pollElems]
    refine (until_branchPoll ticketRead_polls ticketRead_locks
      (hrest _ (List.mem_cons_self ..))).bind fun x hx => ?_
    obtain ⟨p, f'⟩ := x
    have hslice : ∀ s : TryMaybeDone (Future HRes) Unit, ElemT s →
        ∀ e ∈ acc.reverse ++ s :: rest, ElemT e := fun s hs e he => by
      rcases List.mem_append.mp he with he | he
      · exact hacc e (List.mem_reverse.mp he)
      · rcases List.mem_cons.mp he with rfl | he
        · exact hs
        · exact hrest' e he
    cases p with
    | Panicked => exact M.until_pure _ (hslice _ hx)
    | Pending => exact until_pollElems hdT hdE rest _ true hrest' (elemT_cons hx hacc)
    | Ready r =>
      cases r with
      | Ok v =>
        refine (until_catchPanic ((M.within_cancel hx).until (B := B))).bind
          fun o _ => ?_
        rcases o with _ | _
        · exact M.until_pure _ (hslice _ trivial)
        · exact until_pollElems hdT hdE rest _ pending hrest' (elemT_cons trivial hacc)
      | Err e =>
        refine (until_catchPanic ((M.within_cancel hx).until (B := B))).bind
          fun o _ => ?_
        rcases o with _ | _
        · exact (M.within_unwindRun fun c hc => by
            rw [List.mem_singleton.mp hc]; exact hdE e).until.bind fun _ _ =>
              M.until_pure _ (hslice _ trivial)
        · refine (until_catchPanic ((M.within_dropParts fun c hc => ?_).until (B := B))).bind
            fun o _ => ?_
          · obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hc
            rcases List.mem_append.mp hx with hx | hx
            · exact ticketOnly_drop_elem hdT x (hacc x (List.mem_reverse.mp hx))
            · exact ticketOnly_drop_elem hdT x (hrest' x hx)
          · rcases o with _ | _
            · exact (M.within_unwindRun fun c hc => by
                rw [List.mem_singleton.mp hc]; exact hdE e).until.bind fun _ _ =>
                  M.until_pure _ fun _ h => nomatch h
            · exact M.until_pure _ trivial

/-- A state of the small collector whose elements are made of ticket reads. -/
def SmallT (t : futures_util.future.try_join_all.TryJoinAll (Future HRes)) : Prop :=
  ∃ elems, t.kind = .Small elems ∧ ∀ e ∈ elems, ElemT e

/-- One poll of the small collector from such a state: ticket reads, and such a state again. -/
theorem until_tryJoinAll_poll [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, (core.mem.drop_glue v).TicketOnly)
    [dE : core.marker.Destruct commonware_runtime.Error]
    (hdE : ∀ e : commonware_runtime.Error, (core.mem.drop_glue e).TicketOnly)
    {t : futures_util.future.try_join_all.TryJoinAll (Future HRes)} (ht : SmallT t) :
    (futures_util.future.try_join_all.TryJoinAll.poll Future.branchPoll t).Until
      Eff.TicketRead B (fun r => SmallT r.2) := by
  obtain ⟨elems, hk, he⟩ := ht
  obtain ⟨kind⟩ := t
  simp only at hk
  subst hk
  unfold futures_util.future.try_join_all.TryJoinAll.poll
  dsimp only
  refine (until_pollElems hdT hdE elems [] false he (fun _ h => nomatch h)).bind
    fun r hr => ?_
  rcases r with ⟨b, elems'⟩ | e | elems'
  · cases b with
    | true => exact M.until_pure _ ⟨elems', rfl, hr⟩
    | false =>
      dsimp only
      split
      · exact M.until_pure _ ⟨[], rfl, fun _ h => nomatch h⟩
      · exact fun _ => .panic
  · exact M.until_pure _ ⟨[], rfl, fun _ h => nomatch h⟩
  · exact M.until_pure _ ⟨elems', rfl, hr⟩

/-- The drop of such a state: the elements, first to last, one stack entry each. -/
theorem ticketOnly_drop_small [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, (core.mem.drop_glue v).TicketOnly)
    [dE : core.marker.Destruct commonware_runtime.Error]
    {t : futures_util.future.try_join_all.TryJoinAll (Future HRes)} (ht : SmallT t) :
    (core.mem.drop_glue t).TicketOnly := by
  obtain ⟨elems, hk, he⟩ := ht
  obtain ⟨kind⟩ := t
  simp only at hk
  subst hk
  refine M.within_dropParts fun c hc => ?_
  obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hc
  exact ticketOnly_drop_elem hdT x (he x hx)

end small

/-! ## The unordered collector -/

section unordered

variable {B : Eff → Prop}

/-- One poll of an item of the set whose future is made of ticket reads: ticket reads, and the
item it leaves has such a future. -/
theorem until_indexed_poll {x : IdxF} (hx : x.future.TicketOnly) :
    (commonware_utils.futures.try_join_all.Indexed.Future.poll x).Until Eff.TicketRead B
      (fun r => r.2.future.TicketOnly) := by
  unfold commonware_utils.futures.try_join_all.Indexed.Future.poll
  refine M.Until.handBack (until_branchPoll ticketRead_polls ticketRead_locks hx)
    (fun y hy => ?_) (M.until_pure _ hx)
  obtain ⟨p, f'⟩ := y
  refine M.Until.handBack (P := fun _ => True) (M.Within.until (M.within_check p))
    (fun t5 _ => ?_) (M.until_pure _ hy)
  refine M.Until.handBack (P := fun _ => True) ?_ (fun _ _ => M.until_pure _ hy)
    (M.until_pure _ hy)
  apply M.Within.until
  cases t5 with
  | Pending => exact M.within_pure _
  | Ready r =>
    cases r <;>
      simp only [core.task.poll.Poll.map,
        commonware_utils.futures.try_join_all.Indexed.Future.poll.closure_0,
        commonware_utils.futures.try_join_all.Indexed.Future.poll.closure_0.closure_0,
        core.result.Result.map, pure_bind] <;>
      exact M.within_pure _

/-- The polls of one `poll_next` of a set of items made of ticket reads: draws and polls of
items, drops of finished rests. The items it leaves are made of ticket reads. -/
theorem until_pollNextGo :
    ∀ (fuel : Nat) (items : List IdxF), (∀ x ∈ items, x.future.TicketOnly) →
      (futures_util.stream.futures_unordered.FuturesUnordered.pollNextGo
        commonware_utils.futures.try_join_all.Indexed.Future.poll
        core.mem.drop_glue fuel items).Until Eff.TicketRead B
        (fun r => ∀ x ∈ r.2, x.future.TicketOnly)
  | 0, items, h => by
    simp only [futures_util.stream.futures_unordered.FuturesUnordered.pollNextGo]
    exact M.until_pure _ h
  | fuel + 1, items, h => by
    simp only [futures_util.stream.futures_unordered.FuturesUnordered.pollNextGo]
    split
    · exact M.until_pure _ fun _ hx => nomatch hx
    · refine (M.within_draw trivial).until.bind fun d _ => ?_
      split
      · exact M.until_pure _ h
      · refine (until_indexed_poll (B := B) (h _ (List.getElem_mem _))).bind fun y hy => ?_
        obtain ⟨res, f'⟩ := y
        have hsub : ∀ x ∈ items.eraseIdx ((d - 1) % items.length), x.future.TicketOnly :=
          fun x hx => h x (List.mem_of_mem_eraseIdx hx)
        cases res with
        | Ready out =>
          refine (until_catchPanic ((M.within_cancel hy).until (B := B))).bind
            fun o _ => ?_
          rcases o with _ | _ <;> exact M.until_pure _ hsub
        | Panicked =>
          exact (M.within_unwindRun fun c hc => by
            rw [List.mem_singleton.mp hc]; exact M.within_cancel hy).until.bind fun _ _ =>
              M.until_pure _ hsub
        | Pending =>
          refine until_pollNextGo fuel _ fun x hx => ?_
          rcases List.mem_cons.mp hx with rfl | hx
          · exact hy
          · exact hsub x hx

end unordered

/-! ### The slots of the unordered collector -/

section slots

variable {A : Eff → Prop}

/-- `v[i]` on a vector: the element, or a panic. No effect. -/
theorem within_index_usize {T : Type} (a : Array T) (i : Usize) :
    (core.slice.index_usize a i).Within A := by
  unfold core.slice.index_usize
  split
  · exact M.within_pure _
  · exact M.within_panic

/-- `v[i] = x` on a vector: the new vector, or a panic. No effect. -/
theorem within_set_usize {T : Type} (a : Array T) (i : Usize) (x : T) :
    (core.slice.set_usize a i x).Within A := by
  unfold core.slice.set_usize
  split
  · exact M.within_pure _
  · exact M.within_panic

/-- The drop of a slot of the unordered collector: its value, if any. -/
theorem ticketOnly_drop_slot [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, (core.mem.drop_glue v).TicketOnly) :
    ∀ x : Option Unit, (core.mem.drop_glue x).TicketOnly
  | some v => hdT v
  | none => M.within_pure ()

/-- Collecting the slots unwrapped: no effect but a panic at an empty slot. -/
theorem within_drain_unwrap (l : List (Option Unit)) :
    (Commonware.Std.Iter.drain (I := core.iter.adapters.map.Map
      (alloc.vec.into_iter.IntoIter (Option Unit) alloc.alloc.Global) (Option Unit → M Unit))
      ⟨⟨l⟩, core.option.Option.unwrap⟩).Within A := by
  unfold Commonware.Std.Iter.drain
  refine within_of_until (P := fun _ => True) (until_rustLoop (Q := fun _ => True)
    (fun s => s.2.f = core.option.Option.unwrap) (fun s hs => ?_) rfl)
  obtain ⟨acc, ⟨⟨rest⟩, f⟩⟩ := s
  simp only at hs
  subst hs
  cases rest with
  | nil =>
    simp only [Commonware.Std.Iter.drainStep, core.iter.traits.iterator.Iterator.next,
      List.head?_nil, pure_bind]
    exact M.until_pure _ trivial
  | cons a rest =>
    cases a with
    | none =>
      simp only [Commonware.Std.Iter.drainStep, core.iter.traits.iterator.Iterator.next,
        List.head?_cons, pure_bind,
        bind_assoc, core.option.Option.unwrap, Commonware.Std.TypeEq.cast]
      exact fun _ => .panic
    | some u =>
      simp only [Commonware.Std.Iter.drainStep, core.iter.traits.iterator.Iterator.next,
        List.head?_cons, pure_bind,
        bind_assoc, core.option.Option.unwrap, Commonware.Std.TypeEq.cast]
      exact M.until_pure _ rfl

end slots

/-- A state of the unordered collector whose items are made of ticket reads. -/
def UnordT (u : UState) : Prop := ∀ x ∈ u.futures.items, x.future.TicketOnly

/--
One poll of the unordered collector from a state whose items are made of ticket reads: ticket
reads, and such a state again. It runs `poll_next` of the set until it is pending, empty or
yields an error. An Ok output fills its slot, an error drops the slots and the set. Premises:
the drops of `()` and of errors are ticket reads: a panic while an Ok output is stored drops
the output, and one in the drops after an error drops the error.
-/
theorem until_unordered_poll {B : Eff → Prop} [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, (core.mem.drop_glue v).TicketOnly)
    [dE : core.marker.Destruct commonware_runtime.Error]
    (hdE : ∀ e : commonware_runtime.Error, (core.mem.drop_glue e).TicketOnly) {u : UState}
    (hu : UnordT u) :
    (commonware_utils.futures.try_join_all.Unordered.Future.poll (T := Unit)
      (E := commonware_runtime.Error) u).Until Eff.TicketRead B (fun r => UnordT r.2) := by
  unfold commonware_utils.futures.try_join_all.Unordered.Future.poll
  refine until_rustLoop (Q := fun (r : PollOut
      (core.result.Result (alloc.vec.Vec Unit alloc.alloc.Global) commonware_runtime.Error) ×
      UState) => UnordT r.2) UnordT (fun s hs => ?_) hu
  simp only [futures_util.stream.stream.StreamExt.poll_next_unpin,
    futures_core.stream.Stream.poll_next,
    futures_util.stream.futures_unordered.FuturesUnordered.poll_next_unpin]
  refine M.Until.handBack (P := fun x => ∀ y ∈ x.2.items, y.future.TicketOnly) ?_
    (fun y hy => ?_) (M.until_pure _ hs)
  · simp only [futures_util.stream.futures_unordered.FuturesUnordered.pollNextUnpinWith]
    split
    · exact M.until_pure _ fun _ h => nomatch h
    · exact (until_pollNextGo _ _ hs).bind fun x hx => M.until_pure _ hx
  obtain ⟨p2, t46⟩ := y
  refine M.Until.handBack (P := fun _ => True) (M.Within.until (M.within_check p2))
    (fun t5 _ => ?_) (M.until_pure _ hy)
  cases t5 with
  | Pending =>
    simp only [core.mem.drop_glue_if, ite_true, core.mem.drop_glue, core.marker.Destruct.drop_glue,
      pure_bind]
    exact M.until_pure _ hy
  | Ready o =>
    cases o with
    | none =>
      simp only [pure_bind, core.mem.take, core.default.Default.default,
        alloc.vec.Vec_Global.new, core.iter.traits.collect.IntoIterator.into_iter,
        core.iter.traits.iterator.Iterator.map, core.iter.traits.iterator.Iterator.collect,
        bind_assoc, M.handBack_pure]
      refine M.Until.bind (P := fun r => UnordT r.2) ?_ fun _ hr => M.until_pure _ hr
      refine M.Until.handBack (P := fun _ => True)
        ((within_drain_unwrap s.values.toList).bind fun _ => M.within_pure _).until
        (fun x _ => ?_) (M.until_pure _ hy)
      simp only [core.iter.traits.collect.FromIterator.from_items, core.mem.drop_glue_if, ite_true,
        core.mem.drop_glue, core.marker.Destruct.drop_glue, pure_bind]
      exact M.until_pure _ hy
    | some r =>
      cases r with
      | Ok iv =>
        simp only [pure_bind, core.ops.index.IndexMut.index_mut, bind_assoc]
        refine M.Until.handBack (P := fun x => ∀ v, (x.2 v).Within Eff.TicketRead)
          (M.until_unwinding (fun c hc => ?_) ((within_index_usize _ _).until.bind fun _ _ =>
            M.until_pure _ fun _ => within_set_usize _ _ _))
          (fun x hx => ?_) (M.until_pure _ hy)
        · rw [List.mem_singleton] at hc
          subst hc
          simp only [core.mem.drop_glue_if, ite_true]
          exact ticketOnly_drop_slot hdT _
        refine M.Until.handBack (P := fun _ => True) (ticketOnly_drop_slot hdT _).until
          (fun _ _ => ?_) ((hx _).until.bind fun _ _ => M.until_pure _ hy)
        refine M.Until.handBack (P := fun _ => True) (hx _).until (fun _ _ => ?_)
          (M.until_pure _ hy)
        exact M.until_pure _ hy
      | Err e =>
        simp only [pure_bind, alloc.vec.Vec_Global.new, M.unwinding_pure, M.handBack_pure]
        refine M.Until.bind (P := fun r => UnordT r.2) ?_ fun _ hr => M.until_pure _ hr
        refine M.Until.handBack (P := fun _ => True) (M.Within.until
          (M.within_unwinding (fun c hc => ?_)
            (Std.within_dropSlice (l := s.values.toList) fun x _ => ticketOnly_drop_slot hdT x)))
          (fun _ _ => ?_) (M.until_pure _ hy)
        · rw [List.mem_singleton] at hc
          subst hc
          exact hdE e
        simp only [futures_util.stream.futures_unordered.FuturesUnordered.clear_out, bind_assoc]
        refine M.Until.handBack (P := fun x => x.2.items = []) ?_ (fun y hy' => ?_)
          (M.until_pure _ hy)
        · refine M.until_unwinding (fun c hc => ?_) ?_
          · rw [List.mem_singleton] at hc
            subst hc
            exact hdE e
          refine M.Until.bind (P := fun _ => True) ?_ fun _ _ => M.until_pure _ rfl
          exact M.Within.until (M.within_catchPanic
            (within_dropAll (l := t46.items) fun x hx => M.within_cancel (hy x hx)))
        obtain ⟨p24, t47⟩ := y
        have ht : t47.items = [] := hy'
        refine M.Until.handBack (P := fun _ => True) (M.Within.until
          (M.within_unwinding (fun c hc => ?_) (M.within_rethrow p24))) (fun _ _ => ?_) ?_
        · rw [List.mem_singleton] at hc
          subst hc
          exact hdE e
        · simp only [pure_bind, core.mem.drop_glue_if]
          exact M.until_pure _ fun x h => by rw [ht] at h; exact absurd h List.not_mem_nil
        · exact M.until_pure _ fun x h => by rw [ht] at h; exact absurd h List.not_mem_nil

/-- The drop of such a state: the slots, then the items of the set. -/
theorem ticketOnly_drop_unordered [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, (core.mem.drop_glue v).TicketOnly) {u : UState} (hu : UnordT u) :
    (core.mem.drop_glue u).TicketOnly := by
  show (M.dropParts [Std.dropSlice u.values.toList, Std.dropAll u.futures.items]).Within _
  refine M.within_dropParts fun c hc => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
  rcases hc with rfl | rfl
  · exact Std.within_dropSlice (l := u.values.toList) fun x _ => ticketOnly_drop_slot hdT x
  · exact within_dropAll (l := u.futures.items) fun x hx => M.within_cancel (hu x hx)

/-! ## The future the call returns -/

/-- A state of the future the call returns whose futures are made of ticket reads. -/
def JStateT : JState → Prop
  | .Left t => SmallT t
  | .Right u => UnordT u

/-- One poll of the future the call returns, from such a state: ticket reads, and such a state
again. -/
theorem until_join_poll [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, (core.mem.drop_glue v).TicketOnly)
    [dE : core.marker.Destruct commonware_runtime.Error]
    (hdE : ∀ e : commonware_runtime.Error, (core.mem.drop_glue e).TicketOnly) {s : JState} (hs : JStateT s) :
    (futures_util.future.either.Either.poll
      (futures_util.future.try_join_all.TryJoinAll.poll Future.branchPoll)
      commonware_utils.futures.try_join_all.Unordered.Future.poll s).Until
      Eff.TicketRead
      (fun _ => False) (fun r => JStateT r.2) := by
  cases s with
  | Left t =>
    refine (until_tryJoinAll_poll hdT hdE hs).bind fun x hx => ?_
    obtain ⟨p, t'⟩ := x
    exact M.until_pure _ hx
  | Right u =>
    refine (until_unordered_poll hdT hdE hs).bind fun x hx => ?_
    obtain ⟨p, u'⟩ := x
    exact M.until_pure _ hx

/-- The future the call returns, in a state whose futures are made of ticket reads, is made of
ticket reads: its polls, the yields between them and the drops of its state. -/
theorem ticketOnly_joinFut [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, (core.mem.drop_glue v).TicketOnly)
    [dE : core.marker.Destruct commonware_runtime.Error]
    (hdE : ∀ e : commonware_runtime.Error, (core.mem.drop_glue e).TicketOnly) {s : JState} (hs : JStateT s) :
    (joinFut s).TicketOnly := by
  refine within_ofPoll_inv JStateT trivial (fun s hs => until_join_poll hdT hdE hs)
    (fun s hs => ?_) hs
  cases s with
  | Left t => exact ticketOnly_drop_small hdT hs
  | Right u => exact ticketOnly_drop_unordered hdT hs


/-! ## The call -/

section call

variable {A B : Eff → Prop}

/-- `drain` of an iterator that hands out `l` with no effect and ends as `e`: no effect, and
it returns `l` and `e`. -/
theorem until_drain_yieldsBy {I α : Type} (next : I → List (I → M Unit) → M (Option α × I))
    (sh : I → M (Usize × Option Usize)) (l : List α) (it e : I) (acc : List α)
    (hy : YieldsBy (next · []) it l e) :
    (@rustLoop _ _ (@Commonware.Std.Iter.drainStep I
      { Item := α, next := next, size_hint := sh }) (acc, it)).Until A B
      (fun r => r = (acc.reverse ++ l, e)) := by
  refine until_rustLoop
    (fun s => ∃ l1, YieldsBy (next · []) s.2 l1 e ∧ s.1.reverse ++ l1 = acc.reverse ++ l)
    (fun s hs => ?_) ⟨l, hy, rfl⟩
  obtain ⟨acc', it'⟩ := s
  obtain ⟨l1, hy1, heq⟩ := hs
  cases l1 with
  | nil =>
    have hn : next it' [] = pure (none, e) := hy1
    simp only [Commonware.Std.Iter.drainStep]
    show (next it' [] >>= _).Until _ _ _
    rw [hn, pure_bind]
    exact M.until_pure _ (by simpa using heq)
  | cons a l1 =>
    obtain ⟨it'', hn, hy2⟩ := hy1
    simp only [Commonware.Std.Iter.drainStep]
    show (next it' [] >>= _).Until _ _ _
    rw [show next it' [] = pure (some a, it'') from hn, pure_bind]
    exact M.until_pure _ ⟨l1, hy2, by simpa using heq⟩

/-- `drain` of an iterator that hands out `l` with no effect and ends as `e`. -/
theorem until_drain_yieldsInst {I : Type} {inst : core.iter.traits.iterator.Iterator I}
    (l : List (@core.iter.traits.iterator.Iterator.Item I inst)) (it e : I)
    (hy : YieldsBy (@core.iter.traits.iterator.Iterator.next I inst · []) it l e) :
    (@Commonware.Std.Iter.drain I inst it).Until A B (fun r => r = (l, e)) := by
  cases inst with
  | mk Item next sh =>
    unfold Commonware.Std.Iter.drain
    simpa using
      until_drain_yieldsBy (A := A) (B := B) (fun s lent => next s lent) sh l it e [] hy

/-- Upstream `try_join_all` of an iterator whose size hint has an upper bound of at most 30,
that hands out the futures `l` with no effect and whose end drops nothing: no effect, and the
small collector over `l`. -/
theorem until_upstream_small {I T E : Type}
    [p : core.iter.traits.collect.IntoIterator.Pinned I (Future (core.result.Result T E))]
    [core.marker.Destruct T] [core.marker.Destruct E]
    (iter : I) (it e : p.IntoIter) (l : List (Future (core.result.Result T E))) (lo n : Usize)
    (hinto : p.into_iter iter = pure it)
    (hsize : p.iter.size_hint it = pure (lo, some n)) (hn : n.val.toNat ≤ 30)
    (hy : YieldsBy p.iter.next it l e) (hdrop : p.drop.drop_glue e = pure ()) :
    (futures_util.future.try_join_all.try_join_all iter).Until A B
      (fun t => t = ⟨.Small (l.map .Future)⟩) := by
  unfold futures_util.future.try_join_all.try_join_all
  rw [hinto, pure_bind, hsize, pure_bind]
  unfold Commonware.Std.Iter.drain
  refine (until_drain_yieldsBy (fun s lent => p.iter.next s lent) p.iter.size_hint l it e [] hy).bind
    fun r hr => ?_
  subst hr
  simp only [List.reverse_nil, List.nil_append, hdrop, pure_bind, hn, ite_true]
  exact M.until_pure _ rfl

/-- The generated `try_join_all` of at most 30 handles: no effect, and the future of the small
collector over the element future of each handle. -/
theorem until_try_join_all_small [dT : core.marker.Destruct Unit]
    [dE : core.marker.Destruct commonware_runtime.Error]
    (v : alloc.vec.Vec UnitH alloc.alloc.Global) (hsmall : v.toList.length ≤ 30) :
    (commonware_utils.futures.try_join_all.try_join_all (T := Unit)
      (E := commonware_runtime.Error)
      (Commonware.Std.Awaits.mk (D := UnitH) v commonware_runtime.utils.handle.Handle.poll)).Until
      A B (fun f =>
        f = joinFut (.Left ⟨.Small (v.toList.map fun hd => .Future (elemOf hd))⟩)) := by
  unfold commonware_utils.futures.try_join_all.try_join_all
  simp only [core.iter.traits.collect.IntoIterator.into_iter,
    core.iter.traits.collect.IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.size_hint,
    core.iter.traits.iterator.Iterator.Pinned.size_hint,
    core.option.Option.filter, commonware_utils.futures.try_join_all.try_join_all.closure_0,
    Commonware.Std.Iter.exactHint, pure_bind, M.unwinding_pure]
  simp only [usz_le30 hsmall, ↓reduceIte, pure_bind, M.unwinding_pure, core.mem.drop_glue_if,
    Bool.false_eq_true, M.unwinding_cons_pure, M.unwinding_nil]
  obtain ⟨lo', up', hy⟩ := yields_bounded commonware_runtime.utils.handle.Handle.poll v.toList
    (Commonware.Std.Iter.usz v.toList.length) (Commonware.Std.Iter.usz v.toList.length)
  refine (until_upstream_small _ _ _ _ _ _ rfl rfl ?_ hy rfl).bind fun t ht => ?_
  · rw [usz_toNat (by omega)]; exact hsmall
  subst ht
  simp only [List.map_map]
  exact M.until_pure _ rfl


/-- The generated `try_join_all` of more than 30 handles: effects in `A` only, and the future of
the unordered collector with an empty slot per handle and the set of the element futures.
Premise: the element futures are within `A`. The slots are collected under the drop of the set,
which a panic there would run. -/
theorem until_try_join_all_big [dT : core.marker.Destruct Unit]
    [dE : core.marker.Destruct commonware_runtime.Error]
    (v : alloc.vec.Vec UnitH alloc.alloc.Global) (hbig : 30 < v.toList.length)
    (hlen : v.toList.length < 2 ^ 64)
    (hx : ∀ x ∈ idxItems commonware_runtime.utils.handle.Handle.poll v.toList 0,
      x.future.Within A) :
    (commonware_utils.futures.try_join_all.try_join_all (T := Unit)
      (E := commonware_runtime.Error)
      (Commonware.Std.Awaits.mk (D := UnitH) v commonware_runtime.utils.handle.Handle.poll)).Until
      A B (fun f => f = joinFut (.Right ⟨(List.replicate v.toList.length none).toArray,
        ⟨(idxItems commonware_runtime.utils.handle.Handle.poll v.toList 0).reverse⟩⟩)) := by
  unfold commonware_utils.futures.try_join_all.try_join_all
  simp only [core.iter.traits.collect.IntoIterator.into_iter,
    core.iter.traits.collect.IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.size_hint,
    core.iter.traits.iterator.Iterator.Pinned.size_hint,
    core.option.Option.filter, commonware_utils.futures.try_join_all.try_join_all.closure_0,
    Commonware.Std.Iter.exactHint, pure_bind, usz_not_le30 hbig hlen, M.unwinding_pure]
  simp only [core.mem.drop_glue, core.marker.Destruct.drop_glue,
    core.iter.traits.iterator.Iterator.enumerate, core.iter.traits.iterator.Iterator.map,
    core.iter.traits.iterator.Iterator.collect, pure_bind, Bool.false_eq_true, ↓reduceIte,
    bind_assoc, M.unwinding_pure, core.mem.drop_glue_if, M.unwinding_cons_pure, M.unwinding_nil]
  obtain ⟨c', hy⟩ := yields_enum commonware_runtime.utils.handle.Handle.poll v.toList 0
    (by omega)
  refine (until_drain_yieldsInst _ _ _ hy).bind fun r hr => ?_
  subst hr
  simp only [core.iter.traits.collect.FromIterator.from_items,
    futures_util.stream.futures_unordered.FuturesUnordered.len, pure_bind, List.length_reverse,
    idxItems_length]
  refine (M.until_unwinding (P := fun a => a = (List.replicate v.toList.length none).toArray)
    (fun c hc => ?_) ((until_drain_yieldsInst _ _ _
    (yields_range v.toList.length 0 v.toList.length (by omega) hlen)).bind fun r hr => ?_)).bind
    fun r hr => ?_
  · simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
    rcases hc with rfl | rfl
    · exact within_dropAll fun x hm => M.within_cancel (hx x (List.mem_reverse.mp hm))
    · exact M.within_pure ()
  · subst hr
    exact M.until_pure _ rfl
  subst hr
  exact M.until_pure _ rfl


end call

/-! ## The join of handles -/

/-- An item of the set of the unordered collector, as the call builds it: the element future of
one of the handles. -/
theorem mem_idxItems {poll : PollFn UnitH HRes} :
    ∀ {l : List UnitH} {c : Nat} {x : IdxF}, x ∈ idxItems poll l c →
      ∃ h ∈ l, x.future = Future.ofPoll core.mem.drop_glue poll h
  | [], _, _, hx => absurd hx List.not_mem_nil
  | h :: l, c, x, hx => by
    rcases List.mem_cons.mp hx with rfl | hx
    · exact ⟨h, List.mem_cons_self .., rfl⟩
    · obtain ⟨h', hm, he⟩ := mem_idxItems hx
      exact ⟨h', List.mem_cons_of_mem _ hm, he⟩

/--
The generated `try_join_all` of handles and its await perform ticket reads only: draws, waits
and polls of tickets, yields. Premises: fewer than `2^64` handles, each made of ticket reads,
and drops of `()` and of errors made of ticket reads (an error drops in the unwind of a pass
of the small collector whose drop of the slice panicked). Every path is covered, also one that
panics or never returns.
-/
theorem ticketOnly_join_handles [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, (core.mem.drop_glue v).TicketOnly)
    [dE : core.marker.Destruct commonware_runtime.Error]
    (hdE : ∀ e : commonware_runtime.Error, (core.mem.drop_glue e).TicketOnly)
    (v : alloc.vec.Vec UnitH alloc.alloc.Global) (hlen : v.toList.length < 2 ^ 64)
    (hh : ∀ h ∈ v.toList, h.fut.TicketOnly) :
    (do
      let f ← commonware_utils.futures.try_join_all.try_join_all (T := Unit)
        (E := commonware_runtime.Error)
        (Commonware.Std.Awaits.mk (D := UnitH) v commonware_runtime.utils.handle.Handle.poll)
      Future.await f).TicketOnly := by
  refine within_of_until (P := fun _ => True) ?_
  by_cases hsmall : v.toList.length ≤ 30
  · refine (until_try_join_all_small v hsmall).bind fun f hf => ?_
    subst hf
    refine (ticketOnly_joinFut hdT hdE (s := .Left _)
      (show SmallT _ from ⟨_, rfl, fun e he => ?_⟩)).until
    obtain ⟨h, hm, rfl⟩ := List.mem_map.mp he
    exact ticketOnly_elemOf (hh h hm)
  · refine (until_try_join_all_big v (by omega) hlen fun x hx => ?_).bind fun f hf => ?_
    · obtain ⟨h, hm, he⟩ := mem_idxItems hx
      rw [he]
      exact ticketOnly_elemOf (hh h hm)
    subst hf
    refine (ticketOnly_joinFut hdT hdE (s := .Right _) fun x hx => ?_).until
    obtain ⟨h, hm, he⟩ := mem_idxItems (List.mem_reverse.mp hx)
    rw [he]
    exact ticketOnly_elemOf (hh h hm)

/-- A world predicate that ticket reads keep holds in every world the generated `try_join_all`
of handles made of ticket reads and its await pass through, on every run. -/
theorem always_join_handles [dT : core.marker.Destruct Unit]
    (hdT : ∀ v : Unit, (core.mem.drop_glue v).TicketOnly)
    [dE : core.marker.Destruct commonware_runtime.Error]
    (hdE : ∀ e : commonware_runtime.Error, (core.mem.drop_glue e).TicketOnly)
    (v : alloc.vec.Vec UnitH alloc.alloc.Global) (hlen : v.toList.length < 2 ^ 64)
    (hh : ∀ h ∈ v.toList, h.fut.TicketOnly) {S : World → Prop}
    (hS : World.Stable Eff.TicketRead S) {w : World} (hw : S w) :
    M.Always (do
      let f ← commonware_utils.futures.try_join_all.try_join_all (T := Unit)
        (E := commonware_runtime.Error)
        (Commonware.Std.Awaits.mk (D := UnitH) v commonware_runtime.utils.handle.Handle.poll)
      Future.await f) S w :=
  (ticketOnly_join_handles hdT hdE v hlen hh).always hS hw

end Commonware.Proofs.TryJoinAll
