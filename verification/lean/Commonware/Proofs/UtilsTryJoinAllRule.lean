import Commonware.Proofs.UtilsTryJoinAll
import Commonware.Core.DropList
import Commonware.Std.DropSliceLaws

/-!
# The generated `try_join_all` over any element futures: one poll-wise rule

The future that the generated `try_join_all` (utils/src/futures/try_join_all.rs) returns is awaited
by one task, which polls the elements itself: up to 30 through upstream's small collector
(`TryJoinAll::poll`), more through `Unordered` and the set `FuturesUnordered`. This file proves
what the await does for ANY element futures, once for both collectors, from what each poll and
each drop of one element does to a predicate over all the elements.

```text
 slot of element k     its future while it runs, its value once it returned Ok, Gone after an
                       error or a drop
 I sl w                the caller's predicate over the slots sl (one per element, in order)
 IE e sl w             the same after an element returned the error e, while the others drop

 obligation            what it asks
 a poll of slot k      from I: Pending, I with the rest in slot k. Ok v, I with Done v in slot
                       k, and a rest that owes nothing. Err e, IE e with slot k Gone, and a
                       rest that owes nothing (PollsKeep)
 a drop after e        from IE e: a future dropped where it stands, or a value by the
                       destructor of T, IE e with the slot Gone (DropsKeep)
 a draw of the join    keeps I: the oracle order of FuturesUnordered, the yield between polls
 the yield             the process may die there: every world of I meets the crash post
```

Outcomes of the await (`wp_join_await_rule`). Ok: the values in order, every slot done. Err e:
every slot Gone. A panic or a crash only where an element's poll or drop has one, or at the
yield between two polls. Divergence allowed: the await is a poll loop (partial).
-/

namespace Commonware.Proofs.TryJoinAll

open Commonware Commonware.Runtime
open futures_util.future.try_join_all (TryMaybeDone)

/-! ## Slots and the obligations of the elements -/

/-- Dropping the future `f` where it stands runs nothing. -/
def OwesNothing {α : Type} (f : Future α) : Prop :=
  ∀ (Q : Post Unit) (w : World), wp (M.cancel f) Q w ↔ Q.ok () w

/-- The slot of an element of the join: its future while it runs, its value once it returned
Ok, `Gone` once it returned an error or was dropped. -/
abbrev Slot (T E : Type) := TryMaybeDone (Future (core.result.Result T E)) T

section rule

variable {T E : Type}

/-- The post that one poll of the element in slot `k` of `sl` meets. Pending: `I` with the rest
in the slot. Ok: `I` with the value in the slot. Err: `IE` with the slot `Gone`. A rest after
`Ready` owes nothing. A panic meets `pn`, a crash `cr`, and divergence is allowed. -/
def slotPost (I : List (Slot T E) → World → Prop) (IE : E → List (Slot T E) → World → Prop)
    (pn : Prop) (cr : World → Prop) (sl : List (Slot T E)) (k : Nat) :
    Post (Option (core.result.Result T E) × Future (core.result.Result T E)) where
  ok r w := match r.1 with
    | none => I (sl.set k (.Future r.2)) w
    | some (.Ok v) => OwesNothing r.2 ∧ I (sl.set k (.Done v)) w
    | some (.Err e) => OwesNothing r.2 ∧ IE e (sl.set k .Gone) w
  panic := pn
  crash := cr
  div := True

/-- Every poll of an element in a world of `I` meets `slotPost`. -/
def PollsKeep (I : List (Slot T E) → World → Prop) (IE : E → List (Slot T E) → World → Prop)
    (pn : Prop) (cr : World → Prop) : Prop :=
  ∀ sl k f w, I sl w → sl[k]? = some (.Future f) →
    wp (Future.poll f) (slotPost I IE pn cr sl k) w

/-- The post of a drop of slot `k` of `sl` after the error `e`: `IE e` with the slot `Gone`. -/
def dropPost (IE : E → List (Slot T E) → World → Prop) (pn : Prop) (cr : World → Prop) (e : E)
    (sl : List (Slot T E)) (k : Nat) : Post Unit where
  ok _ w := IE e (sl.set k .Gone) w
  panic := pn
  crash := cr
  div := True

/-- After an error, every drop of a slot keeps `IE`: a future dropped where it stands, a
value by the destructor of `T`. -/
def DropsKeep [core.marker.Destruct T] (IE : E → List (Slot T E) → World → Prop) (pn : Prop)
    (cr : World → Prop) : Prop :=
  (∀ e sl k f w, IE e sl w → sl[k]? = some (.Future f) →
    wp (M.cancel f) (dropPost IE pn cr e sl k) w) ∧
  (∀ e sl k v w, IE e sl w → sl[k]? = some (.Done v) →
    wp (core.mem.drop_glue v) (dropPost IE pn cr e sl k) w)

/-! ## Lists of slots -/

theorem set_mid {α : Type} (a : List α) (x y : α) (b : List α) :
    (a ++ x :: b).set a.length y = a ++ y :: b := by
  induction a with
  | nil => rfl
  | cons c a ih => simp [ih]

theorem getElem?_mid {α : Type} (a : List α) (x : α) (b : List α) :
    (a ++ x :: b)[a.length]? = some x := by
  simp

theorem set_of_getElem? {α : Type} {l : List α} {k : Nat} {x : α} (h : l[k]? = some x) :
    l.set k x = l := by
  obtain ⟨hk, rfl⟩ := List.getElem?_eq_some_iff.mp h
  exact List.set_getElem_self hk

/-! ## The drops after an error -/

/-- The error phase: `IE e sl` holds, the entries `D` (a position and its slot) are still to
drop, at distinct positions, and every other slot is `Gone`. -/
def ErrInv (IE : E → List (Slot T E) → World → Prop) (e : E) (sl : List (Slot T E))
    (D : List (Nat × Slot T E)) (w : World) : Prop :=
  IE e sl w ∧ (∀ p s, (p, s) ∈ D → sl[p]? = some s) ∧ (D.map (·.1)).Nodup ∧
    ∀ p, p < sl.length → p ∉ D.map (·.1) → sl[p]? = some .Gone

/-- With nothing left to drop every slot is `Gone`. -/
theorem ErrInv.all_gone {IE : E → List (Slot T E) → World → Prop} {e : E} {sl : List (Slot T E)}
    {w : World} (h : ErrInv IE e sl [] w) : ∀ s ∈ sl, s = .Gone := by
  intro s hs
  obtain ⟨p, hp, rfl⟩ := List.getElem_of_mem hs
  have := h.2.2.2 p hp (by simp)
  rw [List.getElem?_eq_getElem hp] at this
  exact Option.some.inj this

/-- After the drop of the first entry, the rest is still to drop and its slot is `Gone`. -/
theorem ErrInv.next {IE : E → List (Slot T E) → World → Prop} {e : E} {sl : List (Slot T E)}
    {p : Nat} {s : Slot T E} {D : List (Nat × Slot T E)} {w w' : World}
    (h : ErrInv IE e sl ((p, s) :: D) w) (hI' : IE e (sl.set p .Gone) w') :
    ErrInv IE e (sl.set p .Gone) D w' := by
  obtain ⟨-, hD, hnd, hg⟩ := h
  have hnd' : p ∉ D.map (·.1) ∧ (D.map (·.1)).Nodup := by
    simpa using hnd
  refine ⟨hI', ?_, hnd'.2, ?_⟩
  · intro q t hmem
    have hqp : q ≠ p := by
      rintro rfl
      exact hnd'.1 (List.mem_map_of_mem (f := fun x : Nat × Slot T E => x.1) hmem)
    rw [List.getElem?_set_ne (Ne.symm hqp)]
    exact hD q t (List.mem_cons_of_mem _ hmem)
  · intro q hq hqn
    rw [List.length_set] at hq
    by_cases hqp : q = p
    · rw [hqp] at hq ⊢
      simp [List.getElem?_set_self hq]
    · rw [List.getElem?_set_ne (Ne.symm hqp)]
      exact hg q hq (by simp [hqp, hqn])

/-- The drop of a future that is the first entry to drop: where it stands. -/
theorem wp_cancel_errInv [dT : core.marker.Destruct T] {IE : E → List (Slot T E) → World → Prop}
    {pn : Prop} {cr : World → Prop} (hdrop : DropsKeep IE pn cr) {e : E} {sl : List (Slot T E)}
    {p : Nat} {f : Future (core.result.Result T E)} {D : List (Nat × Slot T E)} {w : World}
    (h : ErrInv IE e sl ((p, .Future f) :: D) w) (Q : Post Unit) (hpn : pn → Q.panic)
    (hcr : ∀ w', cr w' → Q.crash w') (hdv : Q.div)
    (hq : ∀ w', ErrInv IE e (sl.set p .Gone) D w' → Q.ok () w') :
    wp (M.cancel f) Q w :=
  wp_mono (hdrop.1 e sl p f w h.1 (h.2.1 p _ (List.mem_cons_self ..)))
    (fun _ w' h' => hq w' (h.next h')) hpn hcr (fun _ => hdv)

/-- The drop of a value that is the first entry to drop: its destructor. -/
theorem wp_dropVal_errInv [dT : core.marker.Destruct T] {IE : E → List (Slot T E) → World → Prop}
    {pn : Prop} {cr : World → Prop} (hdrop : DropsKeep IE pn cr) {e : E} {sl : List (Slot T E)}
    {p : Nat} {v : T} {D : List (Nat × Slot T E)} {w : World}
    (h : ErrInv IE e sl ((p, .Done v) :: D) w) (Q : Post Unit) (hpn : pn → Q.panic)
    (hcr : ∀ w', cr w' → Q.crash w') (hdv : Q.div)
    (hq : ∀ w', ErrInv IE e (sl.set p .Gone) D w' → Q.ok () w') :
    wp (core.mem.drop_glue v) Q w :=
  wp_mono (hdrop.2 e sl p v w h.1 (h.2.1 p _ (List.mem_cons_self ..)))
    (fun _ w' h' => hq w' (h.next h')) hpn hcr (fun _ => hdv)

/-- The drop of a slot that is the first entry to drop. -/
theorem wp_drop_errInv [dT : core.marker.Destruct T] {IE : E → List (Slot T E) → World → Prop}
    {pn : Prop} {cr : World → Prop} (hdrop : DropsKeep IE pn cr) {e : E} {sl : List (Slot T E)}
    {p : Nat} {s : Slot T E} {D : List (Nat × Slot T E)} {w : World}
    (h : ErrInv IE e sl ((p, s) :: D) w) (Q : Post Unit) (hpn : pn → Q.panic)
    (hcr : ∀ w', cr w' → Q.crash w') (hdv : Q.div)
    (hq : ∀ w', ErrInv IE e (sl.set p .Gone) D w' → Q.ok () w') :
    wp (core.mem.drop_glue s) Q w := by
  cases s with
  | Future f => exact wp_cancel_errInv hdrop h Q hpn hcr hdv hq
  | Done v => exact wp_dropVal_errInv hdrop h Q hpn hcr hdv hq
  | Gone =>
    show wp (pure ()) Q w
    rw [wp_pure]
    have hps : sl[p]? = some .Gone := h.2.1 p _ (List.mem_cons_self ..)
    exact hq w (h.next (by rw [set_of_getElem? hps]; exact h.1))

/-- The slots `l` at positions `o, o + 1, ...`, as entries to drop. -/
def slotsAt : Nat → List (Slot T E) → List (Nat × Slot T E)
  | _, [] => []
  | o, s :: l => (o, s) :: slotsAt (o + 1) l

theorem mem_slotsAt : ∀ {o : Nat} {l : List (Slot T E)} {p : Nat} {s : Slot T E},
    (p, s) ∈ slotsAt o l → ∃ i, p = o + i ∧ l[i]? = some s
  | _, [], _, _, h => absurd h List.not_mem_nil
  | o, t :: l, p, s, h => by
    rcases List.mem_cons.mp h with h | h
    · obtain ⟨rfl, rfl⟩ := Prod.mk.inj h
      exact ⟨0, rfl, rfl⟩
    · obtain ⟨i, rfl, hi⟩ := mem_slotsAt h
      exact ⟨i + 1, by omega, hi⟩

theorem slotsAt_fst : ∀ (o : Nat) (l : List (Slot T E)),
    (slotsAt o l).map (·.1) = List.range' o l.length
  | _, [] => rfl
  | o, _ :: l => by simp [slotsAt, slotsAt_fst (o + 1) l, List.range'_succ]

theorem map_slotsAt {β : Type} (f : Slot T E → β) : ∀ (o : Nat) (l : List (Slot T E)),
    (slotsAt o l).map (fun x => f x.2) = l.map f
  | _, [] => rfl
  | o, s :: l => by simp [slotsAt, map_slotsAt f (o + 1) l]

/-- Drops that never panic meet every bound on panics. -/
theorem DropsKeep.weaken [core.marker.Destruct T] {IE : E → List (Slot T E) → World → Prop}
    {cr : World → Prop} (h : DropsKeep IE False cr) (pn : Prop) : DropsKeep IE pn cr :=
  ⟨fun e sl k f w hI hk => wp_mono (h.1 e sl k f w hI hk) (fun _ _ x => x) (fun x => x.elim)
      (fun _ x => x) id,
    fun e sl k v w hI hk => wp_mono (h.2 e sl k v w hI hk) (fun _ _ x => x) (fun x => x.elim)
      (fun _ x => x) id⟩

/-- Dropping the entries `P` after an error as the parts of one value (`M.dropParts`), where
they are the first entries to drop. The drops never panic: after a panic the later parts still
drop, and a second panic aborts at a world that `DropsKeep` does not describe. -/
theorem wp_dropParts_entries [dT : core.marker.Destruct T]
    {IE : E → List (Slot T E) → World → Prop} {cr : World → Prop}
    (hdrop : DropsKeep IE False cr) (e : E) :
    ∀ (P D : List (Nat × Slot T E)) (sl : List (Slot T E)) (w : World),
      ErrInv IE e sl (P ++ D) w →
      ∀ (Q : Post Unit), (∀ w', cr w' → Q.crash w') → Q.div →
      (∀ sl' w', ErrInv IE e sl' D w' → Q.ok () w') →
      wp (M.dropParts (P.map fun x => core.mem.drop_glue x.2)) Q w
  | [], D, sl, w, h, Q, _, _, hq => by
    simp only [List.map_nil, M.dropParts_nil, wp_pure]
    exact hq sl w (by simpa using h)
  | (p, s) :: P, D, sl, w, h, Q, hcr, hdv, hq => by
    simp only [List.map_cons]
    refine M.wp_dropParts_cons ?_
    refine wp_drop_errInv hdrop (D := P ++ D) (by simpa using h) _ (fun x => x)
      (fun w' x => hcr w' x) hdv ?_
    intro w' h'
    exact wp_dropParts_entries hdrop e P D _ w' h' Q hcr hdv hq

/-- The error phase of the small collector, after the element at position `a.length` returned an
error: the slots before it and after it are to drop. -/
theorem errInv_mid {IE : E → List (Slot T E) → World → Prop} {e : E} {a b : List (Slot T E)}
    {w : World} (h : IE e (a ++ .Gone :: b) w) :
    ErrInv IE e (a ++ .Gone :: b) (slotsAt 0 a ++ slotsAt (a.length + 1) b) w := by
  refine ⟨h, fun p s hp => ?_, ?_, fun p hp hpn => ?_⟩
  · rcases List.mem_append.mp hp with hp | hp
    · obtain ⟨i, rfl, hi⟩ := mem_slotsAt hp
      have hlt : i < a.length := (List.getElem?_eq_some_iff.mp hi).1
      rw [Nat.zero_add, List.getElem?_append_left hlt]
      exact hi
    · obtain ⟨i, rfl, hi⟩ := mem_slotsAt hp
      rw [List.getElem?_append_right (by omega)]
      simpa [show a.length + 1 + i - a.length = i + 1 by omega] using hi
  · rw [List.map_append, slotsAt_fst, slotsAt_fst]
    refine List.nodup_append.mpr ⟨List.nodup_range' .., List.nodup_range' .., ?_⟩
    intro x hx y hy hxy
    subst hxy
    simp [List.mem_range'] at hx hy
    omega
  · rw [List.map_append, slotsAt_fst, slotsAt_fst] at hpn
    simp only [List.mem_append, List.mem_range', not_or, not_exists, not_and] at hpn
    simp only [List.length_append, List.length_cons] at hp
    have hpa : p = a.length := by
      rcases Nat.lt_trichotomy p a.length with hlt | heq | hgt
      · exact absurd (by omega) (hpn.1 p hlt)
      · exact heq
      · exact absurd (by omega) (hpn.2 (p - (a.length + 1)) (by omega))
    rw [hpa]
    simp

/-! ## The small collector -/

/-- The values of a slice whose every element is done. -/
theorem doneValues_eq {l : List (Slot T E)} (h : ∀ s ∈ l, ∃ v, s = .Done v) :
    ∃ vs, futures_util.future.try_join_all.doneValues l = some vs ∧ l = vs.map .Done := by
  induction l with
  | nil => exact ⟨[], rfl, rfl⟩
  | cons s l ih =>
    obtain ⟨v, rfl⟩ := h s (List.mem_cons_self ..)
    obtain ⟨vs, hvs, rfl⟩ := ih fun s' hs' => h s' (List.mem_cons_of_mem _ hs')
    exact ⟨v :: vs, by simp [futures_util.future.try_join_all.doneValues, hvs], rfl⟩

/--
One pass of the small collector over the slots `rest`, the slots before them in `acc`, last first.
Each slot is polled once, in order. Done: the slots after the pass, in a world of `I`, every
one done when the pending flag is false. Err: an element returned the error, and every other
slot was dropped, first to last, in a world of `IE` with every slot `Gone`. Premises: no poll of
an element panics, no drop after an error panics (the slice drops as one value, `M.dropParts`).
So the pass never hands back a panic. A crash where a poll or a drop has one.
-/
theorem wp_pollElems_rule [dT : core.marker.Destruct T] [dE : core.marker.Destruct E]
    {I : List (Slot T E) → World → Prop} {IE : E → List (Slot T E) → World → Prop}
    {cr : World → Prop} (hpoll : PollsKeep I IE False cr) (hdrop : DropsKeep IE False cr) :
    ∀ (rest acc : List (Slot T E)) (pending : Bool) (w : World),
      I (acc.reverse ++ rest) w → .Gone ∉ acc.reverse ++ rest →
      (pending = false → ∀ s ∈ acc, ∃ v, s = .Done v) →
      ∀ (Q : Post (futures_util.future.try_join_all.PassOut (Future (core.result.Result T E))
        T E)),
      (∀ w', cr w' → Q.crash w') → Q.div →
      (∀ b elems w', I elems w' → .Gone ∉ elems →
        (b = false → ∀ s ∈ elems, ∃ v, s = .Done v) → Q.ok (.done b elems) w') →
      (∀ e sl w', IE e sl w' → (∀ s ∈ sl, s = .Gone) → Q.ok (.err e) w') →
      wp (futures_util.future.try_join_all.pollElems Future.branchPoll rest acc pending) Q w := by
  intro rest
  induction rest with
  | nil =>
    intro acc pending w hI hng hpend Q _ _ hok _
    simp only [futures_util.future.try_join_all.pollElems, wp_pure]
    rw [List.append_nil] at hI hng
    exact hok _ _ w hI hng fun hb s hs => hpend hb s (List.mem_reverse.mp hs)
  | cons s rest ih =>
    intro acc pending w hI hng hpend Q hcr hdv hok herr
    cases s with
    | Gone => exact absurd (List.mem_append_right _ (List.mem_cons_self ..)) hng
    | Done v =>
      simp only [futures_util.future.try_join_all.pollElems]
      refine ih (.Done v :: acc) pending w (by simpa using hI) (by simpa using hng) ?_ Q hcr
        hdv hok herr
      intro hb s hs
      rcases List.mem_cons.mp hs with rfl | hs
      · exact ⟨v, rfl⟩
      · exact hpend hb s hs
    | Future f =>
      simp only [futures_util.future.try_join_all.pollElems, Future.branchPoll, wp_bind]
      have hk : (acc.reverse ++ .Future f :: rest)[acc.length]? = some (.Future f) := by
        simp
      have hset : ∀ y : Slot T E,
          (acc.reverse ++ .Future f :: rest).set acc.length y = acc.reverse ++ y :: rest := by
        intro y
        simp
      refine M.wp_catchPanic _ _ w
        (wp_mono (hpoll _ acc.length f w hI hk) ?_ False.elim hcr (fun _ => hdv))
      rintro ⟨o, f'⟩ w' hr
      cases o with
      | none =>
        simp only [slotPost, hset] at hr
        simp only [Post.caught, Post.bind_ok, wp_pure]
        refine ih (.Future f' :: acc) true w' (by simpa using hr) ?_ (fun hc => nomatch hc) Q
          hcr hdv hok herr
        simp only [List.reverse_cons, List.append_assoc, List.singleton_append]
        simp at hng ⊢
        exact hng
      | some r =>
        cases r with
        | Ok v =>
          simp only [slotPost, hset] at hr
          simp only [Post.caught, Post.bind_ok, wp_pure, wp_bind]
          refine M.wp_catchPanic_of_not_panic _ _ w' ?_
          show wp (M.cancel f') _ w'
          rw [hr.1]
          refine ih (.Done v :: acc) pending w' (by simpa using hr.2) ?_ ?_ Q hcr hdv hok herr
          · simp only [List.reverse_cons, List.append_assoc, List.singleton_append]
            simp at hng ⊢
            exact hng
          · intro hb s hs
            rcases List.mem_cons.mp hs with rfl | hs
            · exact ⟨v, rfl⟩
            · exact hpend hb s hs
        | Err e =>
          simp only [slotPost, hset] at hr
          simp only [Post.caught, Post.bind_ok, wp_pure, wp_bind]
          refine M.wp_catchPanic_of_not_panic _ _ w' ?_
          show wp (M.cancel f') _ w'
          rw [hr.1]
          simp only [Post.bind_ok, wp_bind]
          refine M.wp_catchPanic_of_not_panic _ _ w' ?_
          have hE := errInv_mid (e := e) (a := acc.reverse) (b := rest) hr.2
          simp only [List.length_reverse] at hE
          have hmap : (acc.reverse ++ rest).map core.mem.drop_glue =
              (slotsAt 0 acc.reverse ++ slotsAt (acc.length + 1) rest).map
                fun x => core.mem.drop_glue x.2 := by
            rw [List.map_append, List.map_append, map_slotsAt, map_slotsAt]
          rw [hmap]
          refine wp_dropParts_entries hdrop e _ [] _ w' (by simpa using hE) _ (by exact hcr)
            (by exact hdv) ?_
          intro sl' w'' h''
          simp only [Post.bind_ok, wp_pure]
          exact herr e sl' w'' h''.1 h''.all_gone


/-! ## Draining an iterator that hands out its items with no effect -/

/-- The iterator `it` hands out the items `l` with no effect, then ends as `e`. -/
def Yields {I : Type} [core.iter.traits.iterator.Iterator I] :
    I → List (core.iter.traits.iterator.Iterator.Item I) → I → Prop
  | it, [], e => core.iter.traits.iterator.Iterator.next it = pure (none, e)
  | it, a :: l, e => ∃ it', core.iter.traits.iterator.Iterator.next it = pure (some a, it') ∧
      Yields it' l e

theorem wp_drain_yields {I : Type} [core.iter.traits.iterator.Iterator I] :
    ∀ (l : List (core.iter.traits.iterator.Iterator.Item I)) (it e : I)
      (acc : List (core.iter.traits.iterator.Iterator.Item I)), Yields it l e →
      ∀ (Q : Post (List (core.iter.traits.iterator.Iterator.Item I) × I)) (w : World),
      Q.ok (acc.reverse ++ l, e) w →
      wp (rustLoop Commonware.Std.Iter.drainStep (acc, it)) Q w
  | [], it, e, acc, hy, Q, w, hq => by
    rw [wp_rustLoop_unfold]
    simp only [Commonware.Std.Iter.drainStep, wp_bind]
    show wp (core.iter.traits.iterator.Iterator.next it) _ w
    rw [hy]
    simpa [wp_pure] using hq
  | a :: l, it, e, acc, ⟨it', hn, hy⟩, Q, w, hq => by
    rw [wp_rustLoop_unfold]
    simp only [Commonware.Std.Iter.drainStep, wp_bind]
    show wp (core.iter.traits.iterator.Iterator.next it) _ w
    rw [hn]
    simp only [wp_pure, Post.bind_ok]
    exact wp_drain_yields l it' e (a :: acc) hy Q w (by simpa using hq)

/-- A list of filled slots of the unordered collector, unwrapped one after another. -/
theorem yields_unwrapOf :
    ∀ (vs : List T),
      Yields (I := core.iter.adapters.map.Map (alloc.vec.into_iter.IntoIter (Option T)
          alloc.alloc.Global) (Option T → M T))
        ⟨⟨vs.map some⟩, core.option.Option.unwrap⟩ vs
        ⟨⟨[]⟩, core.option.Option.unwrap⟩
  | [] => by
    simp [Yields, core.iter.traits.iterator.Iterator.next]
  | v :: vs => by
    refine ⟨⟨⟨vs.map some⟩, core.option.Option.unwrap⟩, ?_, yields_unwrapOf vs⟩
    simp [core.iter.traits.iterator.Iterator.next, core.option.Option.unwrap,
      Commonware.Std.TypeEq.cast]

/-! ## The unordered collector -/

/-- An item of the set of the unordered collector: an element future and its position. -/
abbrev IdxOf (T E : Type) :=
  commonware_utils.futures.try_join_all.Indexed (Future (core.result.Result T E))

/-- The position of an item. -/
abbrev posOf (x : IdxOf T E) : Nat := x.index.val.toNat

/-- The state of the unordered collector. -/
abbrev UStateOf (T E : Type) :=
  commonware_utils.futures.try_join_all.Unordered (Future (core.result.Result T E)) T

/-- The slots that the values `vals` and the items `items` of the unordered collector hold: a
slot per position, the value at every filled position, the future of each item at its
position, items at distinct positions, and `Gone` at every position with neither. -/
structure UAbs (sl : List (Slot T E)) (vals : alloc.vec.Vec (Option T) alloc.alloc.Global)
    (items : List (IdxOf T E)) : Prop where
  size : vals.size = sl.length
  fut : ∀ x ∈ items, sl[posOf x]? = some (TryMaybeDone.Future x.future)
  nodup : (items.map posOf).Nodup
  done : ∀ (i : Nat) (v : T), vals[i]? = some (some v) → sl[i]? = some (TryMaybeDone.Done v)
  gone : ∀ i : Nat, vals[i]? = some none → i ∉ items.map posOf → sl[i]? = some TryMaybeDone.Gone

theorem perm_getElem_eraseIdx {α : Type} (l : List α) (k : Nat) (hk : k < l.length) :
    l.Perm (l[k] :: l.eraseIdx k) := by
  rw [List.eraseIdx_eq_take_drop_succ]
  have h : l = List.take k l ++ l[k] :: List.drop (k + 1) l := by
    conv => lhs; rw [← List.take_append_drop k l]
    rw [List.drop_eq_getElem_cons hk]
  have hp : (List.take k l ++ l[k] :: List.drop (k + 1) l).Perm
      (l[k] :: (List.take k l ++ List.drop (k + 1) l)) := List.perm_middle
  rw [← h] at hp
  exact hp

theorem noGone_set {sl : List (Slot T E)} (h : .Gone ∉ sl) {k : Nat} {s : Slot T E}
    (hs : s ≠ .Gone) : .Gone ∉ sl.set k s := by
  intro hm
  rcases List.mem_or_eq_of_mem_set hm with hm | hm
  · exact h hm
  · exact hs hm.symm

namespace UAbs

variable {sl : List (Slot T E)} {vals : alloc.vec.Vec (Option T) alloc.alloc.Global}
  {items : List (IdxOf T E)}

theorem lt_of_getElem? {l : List (Slot T E)} {i : Nat} {s : Slot T E} (h : l[i]? = some s) :
    i < l.length := (List.getElem?_eq_some_iff.mp h).1

/-- The positions of the items after the one at index `k` leaves. -/
theorem erase_pos (h : UAbs sl vals items) {k : Nat} (hk : k < items.length) :
    posOf items[k] ∉ (items.eraseIdx k).map posOf ∧ ((items.eraseIdx k).map posOf).Nodup ∧
      ∀ i, i ∈ items.map posOf ↔ i = posOf items[k] ∨ i ∈ (items.eraseIdx k).map posOf := by
  have hp := (perm_getElem_eraseIdx items k hk).map posOf
  have hnd := hp.nodup_iff.mp h.nodup
  simp only [List.map_cons, List.nodup_cons] at hnd
  refine ⟨hnd.1, hnd.2, fun i => ?_⟩
  rw [hp.mem_iff]
  simp

theorem not_done_of_fut (h : UAbs sl vals items) {x : IdxOf T E} (hx : x ∈ items) :
    vals[posOf x]? = some none := by
  have hf := h.fut x hx
  have hlt : posOf x < vals.size := by rw [h.size]; exact lt_of_getElem? hf
  rw [Array.getElem?_eq_getElem hlt]
  cases hv : vals[posOf x] with
  | none => rfl
  | some v =>
    have := h.done (posOf x) v (by rw [Array.getElem?_eq_getElem hlt, hv])
    rw [hf] at this
    cases this

/-- The item at index `k` was polled and is pending: its rest is the first item. -/
theorem pend (h : UAbs sl vals items) {k : Nat} (hk : k < items.length)
    (f' : Future (core.result.Result T E)) :
    UAbs (sl.set (posOf items[k]) (.Future f')) vals
      ({ items[k] with future := f' } :: items.eraseIdx k) := by
  obtain ⟨hnot, hnd, hmem⟩ := h.erase_pos hk
  have hx : items[k] ∈ items := List.getElem_mem hk
  have hlt : posOf items[k] < sl.length := lt_of_getElem? (h.fut _ hx)
  refine ⟨by rw [List.length_set]; exact h.size, ?_, ?_, ?_, ?_⟩
  · intro y hy
    rcases List.mem_cons.mp hy with rfl | hy
    · exact List.getElem?_set_self hlt
    · have hne : posOf y ≠ posOf items[k] := fun hc =>
        hnot (hc ▸ List.mem_map_of_mem hy)
      rw [List.getElem?_set_ne (Ne.symm hne)]
      exact h.fut y (List.mem_of_mem_eraseIdx hy)
  · exact List.nodup_cons.mpr ⟨hnot, hnd⟩
  · intro i v hv
    have hd := h.done i v hv
    have hne : i ≠ posOf items[k] := by
      rintro rfl
      rw [h.fut _ hx] at hd
      cases hd
    rw [List.getElem?_set_ne (Ne.symm hne)]
    exact hd
  · intro i hv hi
    have hne : i ≠ posOf items[k] := fun hc => hi (by rw [hc]; exact List.mem_cons_self ..)
    have hi' : i ∉ items.map posOf := by
      rw [hmem]
      rintro (hc | hc)
      · exact hne hc
      · exact hi (List.mem_cons_of_mem _ hc)
    rw [List.getElem?_set_ne (Ne.symm hne)]
    exact h.gone i hv hi'

/-- `vals'` is `vals` with the value `v` at position `k`. -/
def _root_.Commonware.Proofs.TryJoinAll.ValsSet (vals : alloc.vec.Vec (Option T) alloc.alloc.Global)
    (k : Nat) (v : T) (vals' : alloc.vec.Vec (Option T) alloc.alloc.Global) : Prop :=
  vals'.size = vals.size ∧ ∀ j, vals'[j]? = if j = k then some (some v) else vals[j]?

/-- The item at index `k` returned Ok `v`: its position is empty, and with `v` there the slots hold
the value and the other items. -/
theorem ready_ok (h : UAbs sl vals items) {k : Nat} (hk : k < items.length) (v : T) :
    vals[posOf items[k]]? = some none ∧
    ∀ vals', ValsSet vals (posOf items[k]) v vals' →
      UAbs (sl.set (posOf items[k]) (.Done v)) vals' (items.eraseIdx k) := by
  obtain ⟨hnot, hnd, hmem⟩ := h.erase_pos hk
  have hx : items[k] ∈ items := List.getElem_mem hk
  have hlt : posOf items[k] < sl.length := lt_of_getElem? (h.fut _ hx)
  refine ⟨h.not_done_of_fut hx, fun vals' ⟨hsz, hget⟩ => ⟨?_, ?_, hnd, ?_, ?_⟩⟩
  · rw [hsz, List.length_set]; exact h.size
  · intro y hy
    have hne : posOf y ≠ posOf items[k] := fun hc => hnot (hc ▸ List.mem_map_of_mem hy)
    rw [List.getElem?_set_ne (Ne.symm hne)]
    exact h.fut y (List.mem_of_mem_eraseIdx hy)
  · intro i v' hv
    rw [hget] at hv
    by_cases hik : i = posOf items[k]
    · simp only [hik, ↓reduceIte] at hv
      cases hv
      rw [hik]
      exact List.getElem?_set_self hlt
    · simp only [hik, ↓reduceIte] at hv
      rw [List.getElem?_set_ne (Ne.symm hik)]
      exact h.done i v' hv
  · intro i hv hi
    rw [hget] at hv
    by_cases hik : i = posOf items[k]
    · simp only [hik, ↓reduceIte] at hv
      cases hv
    · simp only [hik, ↓reduceIte] at hv
      have hi' : i ∉ items.map posOf := by
        rw [hmem]
        rintro (hc | hc)
        · exact hik hc
        · exact hi hc
      rw [List.getElem?_set_ne (Ne.symm hik)]
      exact h.gone i hv hi'

/-- The item at index `k` returned an error: its slot is `Gone`, the others stay. -/
theorem ready_err (h : UAbs sl vals items) {k : Nat} (hk : k < items.length) :
    UAbs (sl.set (posOf items[k]) .Gone) vals (items.eraseIdx k) := by
  obtain ⟨hnot, hnd, hmem⟩ := h.erase_pos hk
  have hx : items[k] ∈ items := List.getElem_mem hk
  have hlt : posOf items[k] < sl.length := lt_of_getElem? (h.fut _ hx)
  refine ⟨by rw [List.length_set]; exact h.size, ?_, hnd, ?_, ?_⟩
  · intro y hy
    have hne : posOf y ≠ posOf items[k] := fun hc => hnot (hc ▸ List.mem_map_of_mem hy)
    rw [List.getElem?_set_ne (Ne.symm hne)]
    exact h.fut y (List.mem_of_mem_eraseIdx hy)
  · intro i v hv
    have hd := h.done i v hv
    have hne : i ≠ posOf items[k] := by
      rintro rfl
      rw [h.fut _ hx] at hd
      cases hd
    rw [List.getElem?_set_ne (Ne.symm hne)]
    exact hd
  · intro i hv hi
    by_cases hik : i = posOf items[k]
    · rw [hik]
      exact List.getElem?_set_self hlt
    · have hi' : i ∉ items.map posOf := by
        rw [hmem]
        rintro (hc | hc)
        · exact hik hc
        · exact hi hc
      rw [List.getElem?_set_ne (Ne.symm hik)]
      exact h.gone i hv hi'

end UAbs

/-- One poll of an item of the set: one poll of its element, the output tagged with its
position. The obligations of `PollsKeep` at the item's slot, whose polls do not panic, so the
poll never hands back a panic. -/
theorem wp_poll_indexed_rule {I : List (Slot T E) → World → Prop}
    {IE : E → List (Slot T E) → World → Prop} {cr : World → Prop}
    (hpoll : PollsKeep I IE False cr) {sl : List (Slot T E)} {x : IdxOf T E} {w : World}
    (hI : I sl w) (hx : sl[posOf x]? = some (.Future x.future))
    (Q : Post (PollOut (core.result.Result (Usize × T) E) × IdxOf T E))
    (hcr : ∀ w', cr w' → Q.crash w') (hdv : Q.div)
    (hp : ∀ f' w', I (sl.set (posOf x) (.Future f')) w' →
      Q.ok (.Pending, { x with future := f' }) w')
    (hok : ∀ v f' w', OwesNothing f' → I (sl.set (posOf x) (.Done v)) w' →
      Q.ok (.Ready (.Ok (x.index, v)), { x with future := f' }) w')
    (herr : ∀ e f' w', OwesNothing f' → IE e (sl.set (posOf x) .Gone) w' →
      Q.ok (.Ready (.Err e), { x with future := f' }) w') :
    wp (commonware_utils.futures.try_join_all.Indexed.Future.poll x) Q w := by
  unfold commonware_utils.futures.try_join_all.Indexed.Future.poll
  apply M.wp_handBack_of_not_panic
  simp only [Future.branchPoll, wp_bind]
  refine M.wp_catchPanic _ _ w
    (wp_mono (hpoll sl (posOf x) x.future w hI hx) ?_ False.elim hcr (fun _ => hdv))
  rintro ⟨o, f'⟩ w' hr
  cases o with
  | none =>
    simp only [slotPost] at hr
    simp [Post.caught, Post.bind_ok, wp_pure, PollOut.handBack_check, core.task.poll.Poll.map,
      PollOut.ofPoll]
    exact hp f' w' hr
  | some r =>
    cases r with
    | Ok v =>
      simp only [slotPost] at hr
      simp [Post.caught, Post.bind_ok, wp_pure, PollOut.handBack_check,
        core.task.poll.Poll.map, PollOut.ofPoll,
        commonware_utils.futures.try_join_all.Indexed.Future.poll.closure_0,
        commonware_utils.futures.try_join_all.Indexed.Future.poll.closure_0.closure_0,
        core.result.Result.map]
      exact hok v f' w' hr.1 hr.2
    | Err e =>
      simp only [slotPost] at hr
      simp [Post.caught, Post.bind_ok, wp_pure, PollOut.handBack_check,
        core.task.poll.Poll.map, PollOut.ofPoll,
        commonware_utils.futures.try_join_all.Indexed.Future.poll.closure_0,
        core.result.Result.map]
      exact herr e f' w' hr.1 hr.2

/--
The polls of one `poll_next` of the set, from slots that the values `vals` and the items hold.
Draws pick items in oracle order. Pending: the slots hold the values and the items, in another
order. Ok: an item returned the value `v`, its position was empty, and with `v` there the slots
hold the values and the other items. Err: an item returned the error, its slot `Gone`. The
item that returned is dropped, which runs nothing.
-/
theorem wp_pollNextGo_rule {I : List (Slot T E) → World → Prop}
    {IE : E → List (Slot T E) → World → Prop} {cr : World → Prop}
    (hpoll : PollsKeep I IE False cr) (hdraw : ∀ sl w, I sl w → I sl w.draw.2)
    (vals : alloc.vec.Vec (Option T) alloc.alloc.Global) :
    ∀ (fuel : Nat) (items : List (IdxOf T E)) (sl : List (Slot T E)) (w : World),
      I sl w → UAbs sl vals items → .Gone ∉ sl → items ≠ [] →
      ∀ (Q : Post (PollOut (Option (core.result.Result (Usize × T) E)) ×
        List (IdxOf T E))),
      (∀ w', cr w' → Q.crash w') → Q.div →
      (∀ items' sl' w', I sl' w' → UAbs sl' vals items' → .Gone ∉ sl' →
        Q.ok (.Pending, items') w') →
      (∀ (i : Usize) v items' sl' w', I sl' w' → .Gone ∉ sl' → vals[i.val.toNat]? = some none →
        (∀ vals', ValsSet vals i.val.toNat v vals' → UAbs sl' vals' items') →
        Q.ok (.Ready (some (.Ok (i, v))), items') w') →
      (∀ e items' sl' w', IE e sl' w' → UAbs sl' vals items' →
        Q.ok (.Ready (some (.Err e)), items') w') →
      wp (futures_util.stream.futures_unordered.FuturesUnordered.pollNextGo
        commonware_utils.futures.try_join_all.Indexed.Future.poll
        core.mem.drop_glue fuel items) Q w
  | 0, items, sl, w, hI, hu, hng, _, Q, _, _, hp, _, _ => by
    simp only [futures_util.stream.futures_unordered.FuturesUnordered.pollNextGo, wp_pure]
    exact hp items sl w hI hu hng
  | fuel + 1, items, sl, w, hI, hu, hng, hne, Q, hcr, hdv, hp, hok, herr => by
    have hlen : items.length ≠ 0 := fun h => hne (List.eq_nil_of_length_eq_zero h)
    simp only [futures_util.stream.futures_unordered.FuturesUnordered.pollNextGo, hlen,
      dite_false, wp_bind]
    show wp (M.draw) _ w
    rw [wp_draw]
    have hI' := hdraw sl w hI
    by_cases hd : w.draw.1 = 0
    · simp only [Post.bind_ok, hd, ite_true, wp_pure]
      exact hp items sl _ hI' hu hng
    · simp only [Post.bind_ok, hd, ite_false, wp_bind]
      have hk : (w.draw.1 - 1) % items.length < items.length :=
        Nat.mod_lt _ (Nat.pos_of_ne_zero hlen)
      have hmem : items[(w.draw.1 - 1) % items.length] ∈ items := List.getElem_mem hk
      refine wp_poll_indexed_rule hpoll hI' (hu.fut _ hmem) _ (by exact hcr)
        (by exact hdv) ?_ ?_ ?_
      · intro f' w' hr
        simp only [Post.bind_ok]
        exact wp_pollNextGo_rule hpoll hdraw vals fuel _ _ w' hr (hu.pend hk f')
          (noGone_set hng (by simp)) (List.cons_ne_nil _ _) Q hcr hdv hp hok herr
      · intro v f' w' hon hr
        simp only [Post.bind_ok, wp_bind]
        refine M.wp_catchPanic_of_not_panic _ _ w' ?_
        show wp (M.cancel f') _ w'
        rw [hon]
        simp only [Post.bind_ok, wp_pure]
        obtain ⟨hnone, hset⟩ := hu.ready_ok hk v
        exact hok _ v _ _ w' hr (noGone_set hng (by simp)) hnone hset
      · intro e f' w' hon hr
        simp only [Post.bind_ok, wp_bind]
        refine M.wp_catchPanic_of_not_panic _ _ w' ?_
        show wp (M.cancel f') _ w'
        rw [hon]
        simp only [Post.bind_ok, wp_pure]
        exact herr e _ _ w' hr (hu.ready_err hk)

/-! ### The drops of the unordered collector after an error -/

/-- The filled positions of the values `l` from position `o`, as entries to drop. -/
def valsAt : Nat → List (Option T) → List (Nat × Slot T E)
  | _, [] => []
  | o, none :: l => valsAt o.succ l
  | o, some v :: l => (o, .Done v) :: valsAt o.succ l

theorem mem_valsAt : ∀ {o : Nat} {l : List (Option T)} {p : Nat} {s : Slot T E},
    (p, s) ∈ valsAt (E := E) o l → ∃ i v, p = o + i ∧ s = .Done v ∧ l[i]? = some (some v)
  | _, [], _, _, h => absurd h List.not_mem_nil
  | o, none :: l, p, s, h => by
    obtain ⟨i, v, rfl, rfl, hi⟩ := mem_valsAt (o := o.succ) h
    exact ⟨i + 1, v, by omega, rfl, hi⟩
  | o, some v :: l, p, s, h => by
    rcases List.mem_cons.mp h with h | h
    · obtain ⟨rfl, rfl⟩ := Prod.mk.inj h
      exact ⟨0, v, rfl, rfl, rfl⟩
    · obtain ⟨i, v', rfl, rfl, hi⟩ := mem_valsAt (o := o.succ) h
      exact ⟨i + 1, v', by omega, rfl, hi⟩

theorem mem_valsAt_of : ∀ {o : Nat} {l : List (Option T)} {i : Nat} {v : T},
    l[i]? = some (some v) → o + i ∈ (valsAt (E := E) o l).map (·.1)
  | _, [], _, _, h => by simp at h
  | o, x :: l, 0, v, h => by
    simp at h
    subst h
    simp [valsAt]
  | o, none :: l, i + 1, v, h => by
    have := mem_valsAt_of (o := o.succ) (l := l) (i := i) (v := v) (by simpa using h)
    simp only [valsAt]
    rwa [show o + (i + 1) = o.succ + i by omega]
  | o, some x :: l, i + 1, v, h => by
    have := mem_valsAt_of (o := o.succ) (l := l) (i := i) (v := v) (by simpa using h)
    simp only [valsAt, List.map_cons, List.mem_cons]
    exact .inr (by rwa [show o + (i + 1) = o.succ + i by omega])

theorem valsAt_ge : ∀ {o : Nat} {l : List (Option T)} {p : Nat},
    p ∈ (valsAt (E := E) o l).map (·.1) → o ≤ p := by
  intro o l p h
  obtain ⟨⟨p', s⟩, hm, rfl⟩ := List.mem_map.mp h
  obtain ⟨i, v, rfl, -, -⟩ := mem_valsAt hm
  omega

theorem valsAt_nodup : ∀ (o : Nat) (l : List (Option T)),
    ((valsAt (E := E) o l).map (·.1)).Nodup
  | _, [] => List.nodup_nil
  | o, none :: l => valsAt_nodup o.succ l
  | o, some v :: l => by
    simp only [valsAt, List.map_cons]
    refine List.nodup_cons.mpr ⟨fun h => ?_, valsAt_nodup o.succ l⟩
    have := valsAt_ge h
    omega

/-- The items `l` of the set, as entries to drop. -/
def itemsAt (l : List (IdxOf T E)) : List (Nat × Slot T E) :=
  l.map fun x => (posOf x, .Future x.future)

/-- Dropping the values after an error, where their filled positions are the first entries to
drop. -/
theorem wp_dropAll_valsAt [dT : core.marker.Destruct T] {IE : E → List (Slot T E) → World → Prop}
    {pn : Prop} {cr : World → Prop} (hdrop : DropsKeep IE pn cr) (e : E) :
    ∀ (l : List (Option T)) (o : Nat) (D : List (Nat × Slot T E)) (sl : List (Slot T E))
      (w : World), ErrInv IE e sl (valsAt o l ++ D) w →
      ∀ (Q : Post Unit), (pn → Q.panic) → (∀ w', cr w' → Q.crash w') → Q.div →
      (∀ sl' w', ErrInv IE e sl' D w' → Q.ok () w') →
      wp (Commonware.Std.dropAll l) Q w
  | [], _, D, sl, w, h, Q, _, _, _, hq => by
    simp only [Commonware.Std.dropAll, wp_pure]
    exact hq sl w (by simpa [valsAt] using h)
  | none :: l, o, D, sl, w, h, Q, hpn, hcr, hdv, hq => by
    simp only [Commonware.Std.dropAll, wp_bind]
    show wp (pure ()) _ w
    rw [wp_pure]
    simp only [Post.bind_ok]
    exact wp_dropAll_valsAt hdrop e l o.succ D sl w (by simpa [valsAt] using h) Q hpn hcr hdv hq
  | some v :: l, o, D, sl, w, h, Q, hpn, hcr, hdv, hq => by
    simp only [Commonware.Std.dropAll, wp_bind]
    show wp (core.mem.drop_glue v) _ w
    refine wp_dropVal_errInv hdrop (D := valsAt o.succ l ++ D) (by simpa [valsAt] using h) _
      (by exact hpn) (by exact hcr) (by exact hdv) ?_
    intro w' h'
    simp only [Post.bind_ok]
    exact wp_dropAll_valsAt hdrop e l o.succ D _ w' h' Q hpn hcr hdv hq

/-- Dropping the items of the set after an error, where they are the first entries to drop. -/
theorem wp_dropAll_itemsAt [dT : core.marker.Destruct T] {IE : E → List (Slot T E) → World → Prop}
    {pn : Prop} {cr : World → Prop} (hdrop : DropsKeep IE pn cr) (e : E) :
    ∀ (l : List (IdxOf T E)) (D : List (Nat × Slot T E)) (sl : List (Slot T E)) (w : World),
      ErrInv IE e sl (itemsAt l ++ D) w →
      ∀ (Q : Post Unit), (pn → Q.panic) → (∀ w', cr w' → Q.crash w') → Q.div →
      (∀ sl' w', ErrInv IE e sl' D w' → Q.ok () w') →
      wp (Commonware.Std.dropAll l) Q w
  | [], D, sl, w, h, Q, _, _, _, hq => by
    simp only [Commonware.Std.dropAll, wp_pure]
    exact hq sl w (by simpa [itemsAt] using h)
  | x :: l, D, sl, w, h, Q, hpn, hcr, hdv, hq => by
    simp only [Commonware.Std.dropAll, wp_bind]
    show wp (M.cancel x.future) _ w
    refine wp_cancel_errInv hdrop (D := itemsAt l ++ D) (by simpa [itemsAt] using h) _
      (by exact hpn) (by exact hcr) (by exact hdv) ?_
    intro w' h'
    simp only [Post.bind_ok]
    exact wp_dropAll_itemsAt hdrop e l D _ w' h' Q hpn hcr hdv hq

/-- The error phase of the unordered collector: the filled positions, then the items, are to
drop. -/
theorem errInv_unord {IE : E → List (Slot T E) → World → Prop} {e : E} {sl : List (Slot T E)}
    {vals : alloc.vec.Vec (Option T) alloc.alloc.Global} {items : List (IdxOf T E)} {w : World}
    (hI : IE e sl w) (hu : UAbs sl vals items) :
    ErrInv IE e sl (valsAt 0 vals.toList ++ itemsAt items) w := by
  have hval : ∀ p, p ∈ (valsAt (E := E) 0 vals.toList).map (·.1) →
      ∃ v, sl[p]? = some (.Done v) := by
    intro p hp
    obtain ⟨⟨p', s⟩, hm, rfl⟩ := List.mem_map.mp hp
    obtain ⟨i, v, rfl, -, hi⟩ := mem_valsAt hm
    exact ⟨v, hu.done _ v (by simpa using hi)⟩
  refine ⟨hI, fun p s hp => ?_, ?_, fun p hp hpn => ?_⟩
  · rcases List.mem_append.mp hp with hp | hp
    · obtain ⟨i, v, rfl, rfl, hi⟩ := mem_valsAt hp
      exact hu.done _ v (by simpa using hi)
    · obtain ⟨x, hx, hxe⟩ := List.mem_map.mp hp
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj hxe
      exact hu.fut x hx
  · rw [List.map_append]
    refine List.nodup_append.mpr ⟨valsAt_nodup 0 _, ?_, ?_⟩
    · simpa [itemsAt, Function.comp_def] using hu.nodup
    · intro a ha b hb hab
      subst hab
      obtain ⟨v, hv⟩ := hval a ha
      simp only [itemsAt, List.map_map, Function.comp_def] at hb
      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hb
      rw [hu.fut x hx] at hv
      cases hv
  · rw [List.map_append, List.mem_append, not_or] at hpn
    have hlt : p < vals.size := by rw [hu.size]; exact hp
    cases hv : vals[p] with
    | some v =>
      have hm := mem_valsAt_of (E := E) (o := 0) (l := vals.toList) (i := p) (v := v)
        (by simp [hlt, hv])
      exact absurd (by simpa using hm) hpn.1
    | none =>
      refine hu.gone p (by rw [Array.getElem?_eq_getElem hlt, hv]) ?_
      intro hm
      apply hpn.2
      simpa [itemsAt, Function.comp_def] using hm

theorem eq_map_some_of {α : Type} :
    ∀ (l : List (Option α)), (∀ x ∈ l, x ≠ none) → l = (l.filterMap id).map some
  | [], _ => rfl
  | none :: _, h => absurd rfl (h none (List.mem_cons_self ..))
  | some v :: l, h => by
    show some v :: l = some v :: (l.filterMap id).map some
    rw [← eq_map_some_of l fun x hx => h x (List.mem_cons_of_mem _ hx)]

/-- With no item left and no slot `Gone`, every position holds a value. -/
theorem UAbs.all_done {sl : List (Slot T E)} {vals : alloc.vec.Vec (Option T) alloc.alloc.Global}
    (hu : UAbs sl vals []) (hng : .Gone ∉ sl) :
    ∃ vs : List T, vals.toList = vs.map some ∧
      sl = vs.map (TryMaybeDone.Done (F := Future (core.result.Result T E))) := by
  have hall : ∀ x ∈ vals.toList, x ≠ none := by
    intro x hx hxn
    subst hxn
    obtain ⟨i, hi, hget⟩ := List.getElem_of_mem hx
    have hg : vals[i]? = some none := by
      rw [← Array.getElem?_toList, List.getElem?_eq_getElem hi, hget]
    exact hng (List.mem_of_getElem? (hu.gone i hg (by simp)))
  obtain ⟨vs, hvs⟩ : ∃ vs : List T, vals.toList = vs.map some := ⟨_, eq_map_some_of _ hall⟩
  refine ⟨vs, hvs, List.ext_getElem? fun i => ?_⟩
  have hlen : sl.length = vs.length := by
    rw [← hu.size, ← Array.length_toList, hvs, List.length_map]
  by_cases hi : i < vs.length
  · have hv : vals[i]? = some (some vs[i]) := by
      rw [← Array.getElem?_toList, hvs]
      simp [hi]
    rw [hu.done i _ hv]
    simp [hi]
  · rw [List.getElem?_eq_none (by omega), List.getElem?_eq_none (by simp; omega)]

set_option maxHeartbeats 400000 in
/--
One poll of the unordered collector (try_join_all.rs `Unordered::poll`): `poll_next` of the set
until it is pending, empty or yields an error. Each Ok output fills its position. Pending: the
slots of the new state, in a world of `I`. Empty: Ok of the values in order, every slot done.
Err: the values and the set were dropped, every slot `Gone`, in a world of `IE`. Partial: the
loop accepts divergence.
-/
theorem wp_unordered_poll_rule [dT : core.marker.Destruct T] [dE : core.marker.Destruct E]
    {I : List (Slot T E) → World → Prop} {IE : E → List (Slot T E) → World → Prop}
    {cr : World → Prop} (hpoll : PollsKeep I IE False cr) (hdrop : DropsKeep IE False cr)
    (hdraw : ∀ sl w, I sl w → I sl w.draw.2) {sl : List (Slot T E)} {u : UStateOf T E}
    {w : World} (hI : I sl w) (hu : UAbs sl u.values u.futures.items) (hng : .Gone ∉ sl)
    (Q : Post (PollOut (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E) ×
      UStateOf T E))
    (hcr : ∀ w', cr w' → Q.crash w') (hdiv : Q.div)
    (hp : ∀ sl' u' w', I sl' w' → UAbs sl' u'.values u'.futures.items → .Gone ∉ sl' →
      Q.ok (.Pending, u') w')
    (hok : ∀ (vs : List T) u' w',
      I (vs.map (TryMaybeDone.Done (F := Future (core.result.Result T E)))) w' →
      u'.values.size = 0 → u'.futures.items = [] →
      Q.ok (.Ready (.Ok vs.toArray), u') w')
    (herr : ∀ e sl' u' w', IE e sl' w' → (∀ s ∈ sl', s = .Gone) → u'.values.size = 0 →
      u'.futures.items = [] → Q.ok (.Ready (.Err e), u') w') :
    wp (commonware_utils.futures.try_join_all.Unordered.Future.poll (T := T) (E := E) u) Q w := by
  unfold commonware_utils.futures.try_join_all.Unordered.Future.poll
  apply wp_rustLoop (fun (s : UStateOf T E) v =>
    ∃ sl, I sl v ∧ UAbs sl s.values s.futures.items ∧ .Gone ∉ sl) hdiv _ ⟨sl, hI, hu, hng⟩
  rintro s v ⟨sl, hv, hus, hng⟩
  apply M.wp_handBack_of_not_panic
  simp only [futures_util.stream.stream.StreamExt.poll_next_unpin,
    futures_core.stream.Stream.poll_next,
    futures_util.stream.futures_unordered.FuturesUnordered.poll_next_unpin,
    futures_util.stream.futures_unordered.FuturesUnordered.pollNextUnpinWith]
  by_cases hem : s.futures.items.isEmpty = true
  · rw [if_pos hem]
    have hnil : s.futures.items = [] := List.isEmpty_iff.mp hem
    obtain ⟨vs, hvals, hsl⟩ := (hnil ▸ hus).all_done hng
    simp only [wp_pure, pure_bind, PollOut.handBack_check, core.mem.take,
      core.default.Default.default, alloc.vec.Vec_Global.new, M.handBack_pure,
      core.iter.traits.collect.IntoIterator.into_iter, core.iter.traits.iterator.Iterator.map,
      core.iter.traits.iterator.Iterator.collect, Commonware.Std.Iter.drain]
    rw [wp_bind]
    apply M.wp_handBack_of_not_panic
    rw [hvals, wp_bind]
    refine wp_drain_yields _ _ _ [] (yields_unwrapOf vs) _ v ?_
    simp [Post.bind_ok, wp_pure, core.mem.drop_glue_if, core.mem.drop_glue,
      core.marker.Destruct.drop_glue, core.iter.traits.collect.FromIterator.from_items]
    exact hok vs _ v (hsl ▸ hv) rfl rfl
  · rw [if_neg hem]
    have hne : s.futures.items ≠ [] := fun h => hem (by simp [h])
    rw [wp_bind]
    refine wp_pollNextGo_rule hpoll hdraw s.values _ _ sl v hv hus hng hne _
      (by exact hcr) (by exact hdiv) ?_ ?_ ?_
    · intro items' sl' w' hj hu' hng'
      simp only [Post.bind_ok, wp_pure, PollOut.handBack_check]
      simp [Post.bind_ok, wp_pure, core.mem.drop_glue_if, core.mem.drop_glue,
        core.marker.Destruct.drop_glue]
      exact hp sl' _ w' hj hu' hng'
    · intro i val items' sl' w' hj hng' hnone hset
      have hlt : i.val.toNat < s.values.size := by
        have := (Array.getElem?_eq_some_iff.mp hnone).1
        exact this
      simp only [Post.bind_ok, wp_pure, PollOut.handBack_check]
      simp [Post.bind_ok, wp_pure, core.ops.index.IndexMut.index_mut, core.slice.index_usize,
        core.slice.set_usize, hlt]
      have h0 : s.values[i.val.toNat] = none := by
        rw [Array.getElem?_eq_getElem hlt] at hnone
        exact Option.some.inj hnone
      simp only [h0]
      rw [show (core.mem.drop_glue (none : Option T) : M Unit) = pure () from rfl,
        M.handBack_pure, wp_pure]
      refine ⟨sl', hj, hset _ ⟨by simp, fun j => ?_⟩, hng'⟩
      by_cases hjk : j = i.val.toNat
      · subst hjk
        simp [hlt]
      · simp [hjk, Ne.symm hjk]
    · intro e items' sl' w' hj hu'
      simp only [Post.bind_ok, wp_pure, PollOut.handBack_check]
      simp [Post.bind_ok, wp_pure, wp_bind, alloc.vec.Vec_Global.new]
      apply M.wp_handBack_of_not_panic
      refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
      show wp (Commonware.Std.dropSlice s.values.toList) _ w'
      refine Commonware.Std.wp_dropSlice_of_dropAll ?_
      refine wp_dropAll_valsAt hdrop e s.values.toList 0 (itemsAt items') sl' w'
        (errInv_unord hj hu') _ False.elim (by exact hcr) (by exact hdiv) ?_
      intro sl'' w'' h''
      simp only [futures_util.stream.futures_unordered.FuturesUnordered.clear_out]
      apply M.wp_handBack_of_not_panic
      refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
      simp only [wp_bind]
      refine M.wp_catchPanic_of_not_panic _ _ w'' ?_
      refine wp_dropAll_itemsAt hdrop e items' [] sl'' w'' (by simpa using h'') _ False.elim
        (by exact hcr) (by exact hdiv) ?_
      intro sl''' w''' h'''
      simp [Post.bind_ok, wp_pure, core.mem.drop_glue_if, M.handBack_rethrow, M.rethrow,
        M.unwinding_pure]
      exact herr e sl''' _ w''' h'''.1 h'''.all_gone rfl rfl


/-! ### The state the call builds -/

theorem usz_toNat {n : Nat} (hn : n < 2 ^ 64) : (Commonware.Std.Iter.usz n).val.toNat = n := by
  simp [Commonware.Std.Iter.usz]; omega

/-- The items the unordered collector starts with: each future with its position, from `c`. -/
def idxItemsOf : List (Future (core.result.Result T E)) → Nat → List (IdxOf T E)
  | [], _ => []
  | f :: l, c => ⟨f, Commonware.Std.Iter.usz c⟩ :: idxItemsOf l (c + 1)

theorem idxItemsOf_length :
    ∀ (l : List (Future (core.result.Result T E))) (c : Nat), (idxItemsOf l c).length = l.length
  | [], _ => rfl
  | _ :: l, c => by simp [idxItemsOf, idxItemsOf_length l (c + 1)]

theorem mem_idxItemsOf : ∀ {l : List (Future (core.result.Result T E))} {c : Nat} {x : IdxOf T E},
    c + l.length < 2 ^ 64 → x ∈ idxItemsOf l c →
      ∃ i, ∃ hi : i < l.length, posOf x = c + i ∧ x.future = l[i]
  | [], _, _, _, h => absurd h List.not_mem_nil
  | f :: l, c, x, hc, h => by
    rcases List.mem_cons.mp h with rfl | h
    · refine ⟨0, by simp, ?_, rfl⟩
      show (Commonware.Std.Iter.usz c).val.toNat = c + 0
      rw [usz_toNat (by simp at hc; omega)]
      rfl
    · obtain ⟨i, hi, hp, hf⟩ := mem_idxItemsOf (by simp at hc ⊢; omega) h
      exact ⟨i + 1, by simp; omega, by rw [hp]; omega, by simpa using hf⟩

theorem idxItemsOf_pos : ∀ (l : List (Future (core.result.Result T E))) (c : Nat),
    c + l.length < 2 ^ 64 → (idxItemsOf l c).map posOf = List.range' c l.length
  | [], _, _ => rfl
  | f :: l, c, hc => by
    simp only [idxItemsOf, List.map_cons, List.length_cons, List.range'_succ]
    have h1 : posOf (⟨f, Commonware.Std.Iter.usz c⟩ : IdxOf T E) = c :=
      usz_toNat (by simp at hc; omega)
    rw [h1, idxItemsOf_pos l (c + 1) (by simp at hc; omega)]

/-- The unordered collector as the call builds it holds the slots of the futures `fs`: no value,
each future at its position. -/
theorem uabs_start (fs : List (Future (core.result.Result T E))) (hlen : fs.length < 2 ^ 64) :
    UAbs (fs.map .Future) (List.replicate fs.length none).toArray (idxItemsOf fs 0).reverse where
  size := by simp
  fut x hx := by
    obtain ⟨i, hi, hp, hf⟩ := mem_idxItemsOf (by omega) (List.mem_reverse.mp hx)
    rw [hp, hf]
    simp [hi]
  nodup := by
    rw [List.map_reverse, (List.reverse_perm _).nodup_iff, idxItemsOf_pos fs 0 (by omega)]
    exact List.nodup_range' ..
  done i v hv := by
    simp [Array.getElem?_replicate] at hv
  gone i hv hi := by
    rw [List.map_reverse, List.mem_reverse, idxItemsOf_pos fs 0 (by omega)] at hi
    simp [Array.getElem?_replicate] at hv
    exact absurd (List.mem_range'_1.mpr ⟨Nat.zero_le _, by simpa using hv⟩) hi

/-! ## The await of the join -/

/-- The state of the future that the generated `try_join_all` returns: upstream's collector, or
`Unordered`. -/
abbrev JStateOf (T E : Type) := futures_util.future.either.Either
  (futures_util.future.try_join_all.TryJoinAll (Future (core.result.Result T E))) (UStateOf T E)

/-- The future that the generated `try_join_all` returns, in state `s`. -/
abbrev joinFutOf [dT : core.marker.Destruct T] [dE : core.marker.Destruct E] (s : JStateOf T E) :
    Future (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E) :=
  Commonware.Future.ofPoll
    (letI : core.marker.Destruct (futures_util.future.try_join_all.TryJoinAll
        (Future (core.result.Result T E))) :=
      futures_util.future.try_join_all.instDestructTryJoinAll
     letI : core.marker.Destruct (UStateOf T E) :=
      commonware_utils.futures.try_join_all.Unordered.instDestruct
     letI : core.marker.Destruct (JStateOf T E) := instDestructEither
     core.mem.drop_glue)
    (futures_util.future.either.Either.poll
      (futures_util.future.try_join_all.TryJoinAll.poll Future.branchPoll)
      commonware_utils.futures.try_join_all.Unordered.Future.poll) s

/-- The slots that a state of the join holds, in a world of `I`: the slice of the small
collector, or the values and the items of the unordered collector. No slot is `Gone`. -/
def JoinAbs (I : List (Slot T E) → World → Prop) : JStateOf T E → World → Prop
  | .Left t, w => match t.kind with
    | .Small sl => I sl w ∧ .Gone ∉ sl
    | .Big _ _ => False
  | .Right u, w => ∃ sl, I sl w ∧ UAbs sl u.values u.futures.items ∧ .Gone ∉ sl

theorem JoinAbs.draw {I : List (Slot T E) → World → Prop}
    (hdraw : ∀ sl w, I sl w → I sl w.draw.2) {s : JStateOf T E} {w : World}
    (h : JoinAbs I s w) : JoinAbs I s w.draw.2 := by
  cases s with
  | Left t =>
    rcases t with ⟨kind⟩
    cases kind with
    | Small sl => exact ⟨hdraw sl w h.1, h.2⟩
    | Big _ _ => exact h.elim
  | Right u =>
    obtain ⟨sl, hI, hu, hng⟩ := h
    exact ⟨sl, hdraw sl w hI, hu, hng⟩

theorem JoinAbs.inv {I : List (Slot T E) → World → Prop} {s : JStateOf T E} {w : World}
    (h : JoinAbs I s w) : ∃ sl, I sl w := by
  cases s with
  | Left t =>
    rcases t with ⟨kind⟩
    cases kind with
    | Small sl => exact ⟨sl, h.1⟩
    | Big _ _ => exact h.elim
  | Right u =>
    obtain ⟨sl, hI, -⟩ := h
    exact ⟨sl, hI⟩

/--
The await of the future that the generated `try_join_all` returns, from a state whose slots
`JoinAbs` describes, for any element futures.

Premises: every poll of an element keeps `I` as `PollsKeep` says, every drop after an error keeps
`IE` as `DropsKeep` says and never panics, a draw keeps `I`, and every world of `I` meets `cr`.

Outcomes. Ok: the values of the elements in order, in a world of `I` with every slot done.
Err: an element returned the error, the others were dropped, in a world of `IE` with every
slot `Gone`. Panic: none, as no poll of an element panics. Crash: where an element's
poll or drop crashes, or at the yield between two polls, in a world of `I` (`cr`).
Divergence: allowed, the await is a poll loop.
-/
theorem wp_join_await_rule [dT : core.marker.Destruct T] [dE : core.marker.Destruct E]
    {I : List (Slot T E) → World → Prop} {IE : E → List (Slot T E) → World → Prop}
    {cr : World → Prop} (hpoll : PollsKeep I IE False cr) (hdrop : DropsKeep IE False cr)
    (hdraw : ∀ sl w, I sl w → I sl w.draw.2) (hcrash : ∀ sl w, I sl w → cr w)
    {s : JStateOf T E} {w : World} (hs : JoinAbs I s w)
    (Q : Post (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E))
    (hcr : ∀ w', cr w' → Q.crash w') (hdiv : Q.div)
    (hok : ∀ (vs : List T) w',
      I (vs.map (TryMaybeDone.Done (F := Future (core.result.Result T E)))) w' →
      Q.ok (.Ok vs.toArray) w')
    (herr : ∀ e sl w', IE e sl w' → (∀ s ∈ sl, s = .Gone) → Q.ok (.Err e) w') :
    wp (joinFutOf s) Q w := by
  apply wp_ofPoll (JoinAbs I) hdiv _ hs
  intro s v hinv
  have yield_ok : ∀ s' (v' : World), JoinAbs I s' v' →
      (if v'.draw.1 = 1 then Q.crash v'.draw.2 else JoinAbs I s' v'.draw.2) := by
    intro s' v' hi'
    have hd := hi'.draw hdraw
    split
    · obtain ⟨sl, hI⟩ := hd.inv
      exact hcr _ (hcrash sl _ hI)
    · exact hd
  cases s with
  | Left t =>
    rcases t with ⟨kind⟩
    cases kind with
    | Big _ _ => exact hinv.elim
    | Small sl =>
      obtain ⟨hI, hng⟩ := hinv
      simp only [futures_util.future.either.Either.poll,
        futures_util.future.try_join_all.TryJoinAll.poll, wp_bind]
      refine wp_pollElems_rule hpoll hdrop sl [] false v (by simpa using hI)
        (by simpa using hng) (fun _ s hs => absurd hs List.not_mem_nil) _
        (by exact hcr) (by exact hdiv) ?_ ?_
      · intro b elems w' hj hng' hall
        cases b with
        | true =>
          simp only [Post.bind_ok, wp_pure, Post.poll]
          exact yield_ok (.Left ⟨.Small elems⟩) w' ⟨hj, hng'⟩
        | false =>
          obtain ⟨vs, hvs, rfl⟩ := doneValues_eq (hall rfl)
          simp only [Post.bind_ok, hvs, wp_pure, Post.poll]
          simp [core.mem.drop_glue, core.marker.Destruct.drop_glue, Commonware.Std.dropAll,
            wp_pure, Post.withOk]
          exact hok vs w' hj
      · intro e sl' w' hj hall
        simp only [Post.bind_ok, wp_pure, Post.poll]
        simp [core.mem.drop_glue, core.marker.Destruct.drop_glue, Commonware.Std.dropAll,
          wp_pure, Post.withOk]
        exact herr e sl' w' hj hall
  | Right u =>
    obtain ⟨sl, hI, hu, hng⟩ := hinv
    simp only [futures_util.future.either.Either.poll, wp_bind]
    refine wp_unordered_poll_rule hpoll hdrop hdraw hI hu hng _
      (by exact hcr)
      (by exact hdiv) ?_ ?_ ?_
    · intro sl' u' w' hj hu' hng'
      simp only [Post.withOk, PollOut.ofPoll, Post.bind_ok, wp_pure, Post.poll]
      exact yield_ok (.Right u') w' ⟨sl', hj, hu', hng'⟩
    · intro vs u' w' hj hsz hit
      simp only [Post.withOk, PollOut.ofPoll, Post.bind_ok, wp_pure, Post.poll]
      have hvals : u'.values = #[] := Array.eq_empty_of_size_eq_zero hsz
      simp [core.mem.drop_glue, core.marker.Destruct.drop_glue, Commonware.Std.dropAll,
        wp_pure, Post.withOk, hvals, hit]
      exact hok vs w' hj
    · intro e sl' u' w' hj hall hsz hit
      simp only [Post.withOk, PollOut.ofPoll, Post.bind_ok, wp_pure, Post.poll]
      have hvals : u'.values = #[] := Array.eq_empty_of_size_eq_zero hsz
      simp [core.mem.drop_glue, core.marker.Destruct.drop_glue, Commonware.Std.dropAll,
        wp_pure, Post.withOk, hvals, hit]
      exact herr e sl' w' hj hall


/-! ## The call: what the generated `try_join_all` builds

```text
 elements   upper size hint      the state of the returned future
 n <= 30    Some(n), kept        upstream's small collector: Small, one slot per element, in
                                 order (wp_try_join_all_vec_small)
 n > 30     Some(n), filtered    Unordered: n empty positions, and the set of the elements,
            out                  each with its position (wp_try_join_all_vec_big)
```

Both paths only build values: no effect, no panic below `2^64` elements.
-/

/-- The function `next` hands out the items `l` from `it` with no effect, then ends as `e`. -/
def YieldsBy {I α : Type} (next : I → M (Option α × I)) : I → List α → I → Prop
  | it, [], e => next it = pure (none, e)
  | it, a :: l, e => ∃ it', next it = pure (some a, it') ∧ YieldsBy next it' l e

theorem wp_drain_yieldsBy {I α : Type} (next : I → List (I → M Unit) → M (Option α × I))
    (sh : I → M (Usize × Option Usize)) :
    ∀ (l : List α) (it e : I) (acc : List α), YieldsBy (next · []) it l e →
      ∀ (Q : Post (List α × I)) (w : World), Q.ok (acc.reverse ++ l, e) w →
      wp (@rustLoop _ _ (@Commonware.Std.Iter.drainStep I
        { Item := α, next := next, size_hint := sh }) (acc, it)) Q w
  | [], it, e, acc, hy, Q, w, hq => by
    rw [wp_rustLoop_unfold]
    simp only [Commonware.Std.Iter.drainStep, wp_bind]
    show wp (next it []) _ w
    rw [show next it [] = pure (none, e) from hy]
    simpa [wp_pure] using hq
  | a :: l, it, e, acc, ⟨it', hn, hy⟩, Q, w, hq => by
    rw [wp_rustLoop_unfold]
    simp only [Commonware.Std.Iter.drainStep, wp_bind]
    show wp (next it []) _ w
    rw [show next it [] = pure (some a, it') from hn]
    simp only [wp_pure, Post.bind_ok]
    exact wp_drain_yieldsBy next sh l it' e (a :: acc) hy Q w (by simpa using hq)

/-- `drain` of an iterator that hands out `l` and ends as `e`: `l` and `e`, no effect. -/
theorem wp_drain_yieldsInst {I : Type} {inst : core.iter.traits.iterator.Iterator I}
    (l : List (@core.iter.traits.iterator.Iterator.Item I inst)) (it e : I)
    (hy : YieldsBy (@core.iter.traits.iterator.Iterator.next I inst · []) it l e)
    (Q : Post (List (@core.iter.traits.iterator.Iterator.Item I inst) × I)) (w : World)
    (hq : Q.ok (l, e) w) : wp (@Commonware.Std.Iter.drain I inst it) Q w := by
  cases inst with
  | mk Item next sh =>
    exact wp_drain_yieldsBy (fun s lent => next s lent) sh l it e [] hy Q w (by simpa using hq)

/-- Upstream `try_join_all` (Std/TryJoinAll.lean) of an iterator whose size hint has an upper
bound of at most 30, that hands out the futures `l` with no effect and whose end drops
nothing: the small collector over `l`, in order, with no effect. -/
theorem wp_upstream_small {I T E : Type}
    [p : core.iter.traits.collect.IntoIterator.Pinned I (Future (core.result.Result T E))]
    [core.marker.Destruct T] [core.marker.Destruct E]
    (iter : I) (it e : p.IntoIter) (l : List (Future (core.result.Result T E))) (lo n : Usize)
    (hinto : p.into_iter iter = pure it)
    (hsize : p.iter.size_hint it = pure (lo, some n)) (hn : n.val.toNat ≤ 30)
    (hy : YieldsBy p.iter.next it l e)
    (hdrop : p.drop.drop_glue e = pure ())
    (Q : Post (futures_util.future.try_join_all.TryJoinAll (Future (core.result.Result T E))))
    (w : World) (h : Q.ok ⟨.Small (l.map .Future)⟩ w) :
    wp (futures_util.future.try_join_all.try_join_all iter) Q w := by
  unfold futures_util.future.try_join_all.try_join_all
  rw [hinto, pure_bind, wp_bind, hsize, wp_pure]
  simp only [Post.bind_ok]
  rw [wp_bind]
  unfold Commonware.Std.Iter.drain
  refine wp_drain_yieldsBy (fun s lent => p.iter.next s lent) p.iter.size_hint l it e [] hy _ w ?_
  simp only [List.reverse_nil, List.nil_append, Post.bind_ok, wp_bind, hdrop, wp_pure]
  simp only [hn, ite_true, wp_pure]
  exact h

/-- One `saturating_sub(1)` of a bound of `Bounded`. -/
def dec1 (x : Usize) : Usize :=
  ⟨x.val - (if (1 : Usize).val ≤ x.val then (1 : Usize).val else x.val)⟩


theorem toInt_usz {n : Nat} (hn : n < 2 ^ 64) :
    RInt.toInt (Commonware.Std.Iter.usz n) = (n : Int) := by
  show ((Commonware.Std.Iter.usz n).val.toNat : Int) = _
  rw [usz_toNat hn]

theorem usz_le30 {n : Nat} (hn : n ≤ 30) : (Commonware.Std.Iter.usz n).le 30 = true := by
  unfold Usize.le Commonware.RInt.le
  rw [toInt_usz (by omega)]
  simp; omega

theorem usz_not_le30 {n : Nat} (hn : 30 < n) (hn' : n < 2 ^ 64) :
    (Commonware.Std.Iter.usz n).le 30 = false := by
  unfold Usize.le Commonware.RInt.le
  rw [toInt_usz hn']
  simp; omega

theorem usz_succ (c : Nat) :
    Commonware.Std.Iter.usz c + 1 = Commonware.Std.Iter.usz (c + 1) := by
  unfold Commonware.Std.Iter.usz
  show (⟨UInt64.ofNat c + (1 : Usize).val⟩ : Usize) = _
  congr 1
  apply UInt64.toNat_inj.mp
  have h1 : (Usize.val 1).toNat = 1 := by decide
  simp [UInt64.toNat_add, UInt64.toNat_ofNat, h1]

theorem compare_usz_lt {s n : Nat} (hs : s < n) (hn : n < 2 ^ 64) :
    compare (Commonware.Std.Iter.usz s) (Commonware.Std.Iter.usz n) = .lt := by
  show compare (UInt64.ofNat s) (UInt64.ofNat n) = .lt
  have h : UInt64.ofNat s < UInt64.ofNat n := by
    rw [UInt64.lt_iff_toNat_lt]; simp; omega
  simp only [compare, compareOfLessAndEq, h, ite_true]

theorem compare_usz_self (n : Nat) :
    compare (Commonware.Std.Iter.usz n) (Commonware.Std.Iter.usz n) = .eq := by
  show compare (UInt64.ofNat n) (UInt64.ofNat n) = .eq
  simp only [compare, compareOfLessAndEq]; simp

theorem fwd_usz {s : Nat} (hs : s + 1 < 2 ^ 64) :
    core.iter.range.Step.forward_checked (Commonware.Std.Iter.usz s) ⟨1⟩ =
      pure (some (Commonware.Std.Iter.usz (s + 1))) := by
  have h1 : (Commonware.Std.Iter.usz s).val.toNat + (⟨1⟩ : Usize).val.toNat < 2 ^ 64 := by
    rw [usz_toNat (by omega)]; exact hs
  show pure (if _ then _ else _) = _
  rw [if_pos h1, ← usz_succ]
  rfl

/-- The iterator the unordered collector collects its positions from. -/
abbrev RangeOf (T : Type) : Type :=
  core.iter.adapters.map.Map (core.ops.range.Range Usize) (Usize → M (Option T))

/-- The range `s..n` mapped to empty positions: `n - s` of them. -/
theorem yields_rangeOf {Impl3 : Type} :
    ∀ (k s n : Nat), s + k = n → n < 2 ^ 64 →
      YieldsBy (core.iter.traits.iterator.Iterator.next (Self := RangeOf T))
        ⟨⟨Commonware.Std.Iter.usz s, Commonware.Std.Iter.usz n⟩,
          commonware_utils.futures.try_join_all.try_join_all.closure_2 (T := T) (E := E)
            (Impl3 := Impl3)⟩
        (List.replicate k none)
        ⟨⟨Commonware.Std.Iter.usz n, Commonware.Std.Iter.usz n⟩,
          commonware_utils.futures.try_join_all.try_join_all.closure_2 (T := T) (E := E)
            (Impl3 := Impl3)⟩
  | 0, s, n, hk, _ => by
    obtain rfl : s = n := by omega
    simp [YieldsBy, List.replicate, core.iter.traits.iterator.Iterator.next, compare_usz_self]
  | k + 1, s, n, hk, hn => by
    refine ⟨⟨⟨Commonware.Std.Iter.usz (s + 1), Commonware.Std.Iter.usz n⟩, _⟩, ?_,
      yields_rangeOf k (s + 1) n (by omega) hn⟩
    simp [core.iter.traits.iterator.Iterator.next, compare_usz_lt (show s < n by omega) hn,
      fwd_usz (show s + 1 < 2 ^ 64 by omega)]
    rfl

/-! ### A `Vec` of computations -/

/-- The bound `IntoIterator<Item = Future>` at which the join takes a `Vec` of computations. -/
abbrev vecP (R : Type) :
    core.iter.traits.collect.IntoIterator.Pinned (Array (Future R)) (Future R) :=
  _root_.instIntoIteratorPinnedArray

/-- The iterator of a `Vec` of computations under that bound. -/
abbrev VecIt (R : Type) : Type := @core.iter.traits.collect.IntoIterator.IntoIter
  (Array (Future R)) (@instIntoIteratorOfPinned _ _ (vecP R))

/-- `Bounded` over the computations hands them out, in order. -/
theorem yields_bounded_vec {R : Type} :
    ∀ (l : List (Future R)) (lo up : Usize), ∃ lo' up',
      YieldsBy (letI : core.iter.traits.iterator.Iterator (VecIt R) :=
          @instIteratorIntoIterPinned _ _ (vecP R)
        commonware_utils.futures.try_join_all.Bounded.Iterator.next (I := VecIt R))
        ⟨⟨l⟩, lo, up⟩ l ⟨⟨[]⟩, lo', up'⟩
  | [], lo, up => ⟨dec1 lo, dec1 up, rfl⟩
  | f :: l, lo, up => by
    obtain ⟨lo', up', hy⟩ := yields_bounded_vec l (dec1 lo) (dec1 up)
    exact ⟨lo', up', ⟨⟨l⟩, dec1 lo, dec1 up⟩, rfl, hy⟩

/-- The iterator the unordered collector collects its set from, over a `Vec` of computations. -/
abbrev EnumVec (T E : Type) : Type :=
  core.iter.adapters.map.Map (core.iter.adapters.enumerate.Enumerate
    (VecIt (core.result.Result T E))) ((Usize × Future (core.result.Result T E)) → M (IdxOf T E))

/-- The enumerated computations, each with its position. -/
theorem yields_enum_vec :
    ∀ (l : List (Future (core.result.Result T E))) (c : Nat), c + l.length < 2 ^ 64 → ∃ c',
      YieldsBy (core.iter.traits.iterator.Iterator.next (Self := EnumVec T E))
        ⟨⟨⟨l⟩, Commonware.Std.Iter.usz c⟩,
          commonware_utils.futures.try_join_all.try_join_all.closure_1 (T := T) (E := E)
            (Impl3 := Array (Future (core.result.Result T E)))⟩
        (idxItemsOf l c)
        ⟨⟨⟨[]⟩, c'⟩,
          commonware_utils.futures.try_join_all.try_join_all.closure_1 (T := T) (E := E)
            (Impl3 := Array (Future (core.result.Result T E)))⟩
  | [], c, _ => ⟨_, rfl⟩
  | f :: l, c, hc => by
    obtain ⟨c', hy⟩ := yields_enum_vec l (c + 1) (by simp at hc; omega)
    refine ⟨c', _, ?_, hy⟩
    have h1 : (Commonware.Std.Iter.usz c).val.toNat + 1 < 2 ^ 64 := by
      rw [usz_toNat (by simp at hc; omega)]; simp at hc; omega
    simp only [core.iter.traits.iterator.Iterator.next, h1, ite_true, usz_succ]
    rfl

/-- The generated `try_join_all` of at most 30 computations: upstream's small collector with
one slot per computation, in order. No effect. -/
theorem wp_try_join_all_vec_small [dT : core.marker.Destruct T] [dE : core.marker.Destruct E]
    (a : Array (Future (core.result.Result T E)))
    (Q : Post (Future (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E)))
    (w : World) (hsmall : a.toList.length ≤ 30)
    (h : Q.ok (joinFutOf (.Left ⟨.Small (a.toList.map .Future)⟩)) w) :
    wp (commonware_utils.futures.try_join_all.try_join_all (T := T) (E := E) a) Q w := by
  unfold commonware_utils.futures.try_join_all.try_join_all
  simp only [core.iter.traits.collect.IntoIterator.into_iter,
    core.iter.traits.collect.IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.size_hint,
    core.iter.traits.iterator.Iterator.Pinned.size_hint,
    core.option.Option.filter, commonware_utils.futures.try_join_all.try_join_all.closure_0,
    Commonware.Std.Iter.exactHint, wp_bind, pure_bind, M.unwinding_pure]
  rw [if_pos (usz_le30 hsmall), M.unwinding_pure, wp_pure]
  simp only [Post.bind_ok, core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte,
    M.unwinding_cons_pure, M.unwinding_nil]
  rw [wp_bind]
  obtain ⟨lo', up', hy⟩ := yields_bounded_vec a.toList
    (Commonware.Std.Iter.usz a.toList.length) (Commonware.Std.Iter.usz a.toList.length)
  refine wp_upstream_small _ _ _ _ _ _ rfl rfl ?_ hy (by rfl) _ w ?_
  · rw [usz_toNat (by omega)]; exact hsmall
  · simp only [Post.bind_ok, wp_pure]
    exact h

/-- The generated `try_join_all` of more than 30 computations: `Unordered` with an empty
position per computation and the set of the computations with their positions. No effect. -/
theorem wp_try_join_all_vec_big [dT : core.marker.Destruct T] [dE : core.marker.Destruct E]
    (a : Array (Future (core.result.Result T E)))
    (Q : Post (Future (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E)))
    (w : World) (hbig : 30 < a.toList.length) (hlen : a.toList.length < 2 ^ 64)
    (h : Q.ok (joinFutOf (.Right ⟨(List.replicate a.toList.length none).toArray,
      ⟨(idxItemsOf a.toList 0).reverse⟩⟩)) w) :
    wp (commonware_utils.futures.try_join_all.try_join_all (T := T) (E := E) a) Q w := by
  unfold commonware_utils.futures.try_join_all.try_join_all
  simp only [core.iter.traits.collect.IntoIterator.into_iter,
    core.iter.traits.collect.IntoIterator.Pinned.into_iter,
    core.iter.traits.iterator.Iterator.size_hint,
    core.iter.traits.iterator.Iterator.Pinned.size_hint,
    core.option.Option.filter, commonware_utils.futures.try_join_all.try_join_all.closure_0,
    Commonware.Std.Iter.exactHint, wp_bind, pure_bind, M.unwinding_pure]
  rw [if_neg (by rw [usz_not_le30 hbig hlen]; simp)]
  simp only [wp_bind, core.mem.drop_glue, core.marker.Destruct.drop_glue, wp_pure,
    Post.bind_ok, core.iter.traits.iterator.Iterator.enumerate,
    core.iter.traits.iterator.Iterator.map, core.iter.traits.iterator.Iterator.collect, pure_bind,
    core.mem.drop_glue_if, Bool.false_eq_true, ↓reduceIte, M.unwinding_cons_pure, M.unwinding_nil,
    M.unwinding_pure]
  obtain ⟨c', hy⟩ := yields_enum_vec a.toList 0 (by omega)
  refine wp_drain_yieldsInst _ _ _ hy _ w ?_
  simp only [Post.bind_ok]
  show wp (pure _) _ w
  simp only [wp_pure, Post.bind_ok, wp_bind]
  show wp (pure _) _ w
  simp only [wp_pure, Post.bind_ok, wp_bind]
  rw [List.length_reverse, idxItemsOf_length]
  refine M.wp_unwinding_of_noPanic _ _ _ _ ?_
  rw [wp_bind]
  refine wp_drain_yieldsInst _ _ _
    (yields_rangeOf a.toList.length 0 a.toList.length (by omega) hlen) _ w ?_
  simp only [Post.bind_ok]
  show wp (pure _) _ w
  simp only [wp_pure, Post.bind_ok]
  exact h

/--
The generated `try_join_all` of the computations `a`, awaited: `wp_join_await_rule` from the state
the call builds.

Premises: fewer than `2^64` computations, `I` of their slots in the world of the call, and the
premises of `wp_join_await_rule`.

Outcomes: those of `wp_join_await_rule`. Ok: the values in order, in a world of `I` with every
slot done. Err: in a world of `IE` with every slot `Gone`. No panic, crash only by `cr`.
Divergence allowed.
-/
theorem wp_join_vec [dT : core.marker.Destruct T] [dE : core.marker.Destruct E]
    {I : List (Slot T E) → World → Prop} {IE : E → List (Slot T E) → World → Prop}
    {cr : World → Prop} (hpoll : PollsKeep I IE False cr) (hdrop : DropsKeep IE False cr)
    (hdraw : ∀ sl w, I sl w → I sl w.draw.2) (hcrash : ∀ sl w, I sl w → cr w)
    (a : Array (Future (core.result.Result T E))) (hlen : a.toList.length < 2 ^ 64) {w : World}
    (hI : I (a.toList.map .Future) w)
    (Q : Post (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E))
    (hcr : ∀ w', cr w' → Q.crash w') (hdiv : Q.div)
    (hok : ∀ (vs : List T) w',
      I (vs.map (TryMaybeDone.Done (F := Future (core.result.Result T E)))) w' →
      Q.ok (.Ok vs.toArray) w')
    (herr : ∀ e sl w', IE e sl w' → (∀ s ∈ sl, s = .Gone) → Q.ok (.Err e) w') :
    wp (do
      let f ← commonware_utils.futures.try_join_all.try_join_all (T := T) (E := E) a
      Future.await f) Q w := by
  rw [wp_bind]
  have hstart : ∀ s, JoinAbs I s w → (Q.bind fun f => Future.await f).ok (joinFutOf s) w :=
    fun s hs => wp_join_await_rule hpoll hdrop hdraw hcrash hs Q hcr hdiv hok herr
  have hng : .Gone ∉ a.toList.map (TryMaybeDone.Future (T := T)) := by simp
  by_cases hsmall : a.toList.length ≤ 30
  · exact wp_try_join_all_vec_small a _ w hsmall (hstart _ ⟨hI, hng⟩)
  · exact wp_try_join_all_vec_big a _ w (by omega) hlen
      (hstart _ ⟨_, hI, uabs_start a.toList hlen, hng⟩)

end rule

end Commonware.Proofs.TryJoinAll
