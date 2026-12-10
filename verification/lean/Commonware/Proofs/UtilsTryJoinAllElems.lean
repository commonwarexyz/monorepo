import Commonware.Proofs.UtilsTryJoinAllRule

/-!
# The generated `try_join_all` with one claim per element

`wp_join_vec` (UtilsTryJoinAllRule.lean) takes one predicate over all slots. This file gives
it the form of one claim per element. Element `i` has a claim on its pending future (`PS i`)
and one on its value (`OUT i`). Each claim survives the steps that the other elements and the
join take while element `i` waits (`Rl i`, the rely of element `i`). One predicate `J` on
the world holds throughout, and `ERR e` holds once an element returned the error `e`.

```text
 obligation               what it asks
 a poll of element i      from J and PS i: Pending gives PS i of the rest, Ok v gives OUT i v,
                          Err e gives ERR e, and a rest after Ready owes nothing. J holds
                          again, and the poll is a rely step of every other element
 a drop after an error    from J, ERR e and the claim of the slot: J and ERR e again, and the
                          drop is a rely step of every other element
 a draw of the join       keeps J and is a rely step of every element
 the yield between polls  every world of J meets the crash post
```

Outcomes of the call and the await (`wp_join_elems`). Ok: the values in order, in a world of
`J` where `OUT i` holds of value `i`. Err e: a world of `J` and `ERR e`. A panic or a crash
only where a poll or a drop has one, or at the yield between two polls. Divergence allowed: the
await is a poll loop (partial).
-/

namespace Commonware.Proofs.TryJoinAll

open Commonware Commonware.Runtime
open futures_util.future.try_join_all (TryMaybeDone)

section elems

variable {T E : Type}

/-- The claim on slot `i`: the claim on its pending future, or the one on its value. A slot
that is `Gone` carries no claim. -/
def SlotClaim (PS : Nat → Future (core.result.Result T E) → World → Prop)
    (OUT : Nat → T → World → Prop) (i : Nat) : Slot T E → World → Prop
  | .Future f, w => PS i f w
  | .Done v, w => OUT i v w
  | .Gone, _ => True

/-- `len` slots, `J`, and the claim of every slot. -/
def ClaimsInv (PS : Nat → Future (core.result.Result T E) → World → Prop)
    (OUT : Nat → T → World → Prop) (J : World → Prop) (len : Nat) (sl : List (Slot T E))
    (w : World) : Prop :=
  sl.length = len ∧ J w ∧ ∀ i s, sl[i]? = some s → SlotClaim PS OUT i s w

/-- What one poll of element `i`, started in `w`, ends in: `J`, a rely step of every other
element, and the claim of what the poll returned. -/
def elemPollPost (PS : Nat → Future (core.result.Result T E) → World → Prop)
    (OUT : Nat → T → World → Prop) (Rl : Nat → World → World → Prop) (J : World → Prop)
    (ERR : E → World → Prop) (pn : Prop) (cr : World → Prop) (i : Nat) (w : World) :
    Post (Option (core.result.Result T E) × Future (core.result.Result T E)) where
  ok r w' := J w' ∧ (∀ j, j ≠ i → Rl j w w') ∧ match r.1 with
    | none => PS i r.2 w'
    | some (.Ok v) => OwesNothing r.2 ∧ OUT i v w'
    | some (.Err e) => OwesNothing r.2 ∧ ERR e w'
  panic := pn
  crash := cr
  div := True

/-- What one drop of the slot of element `i` after the error `e`, started in `w`, ends in:
`J`, `ERR e`, and a rely step of every other element. -/
def elemDropPost (Rl : Nat → World → World → Prop) (J : World → Prop) (ERR : E → World → Prop)
    (pn : Prop) (cr : World → Prop) (e : E) (i : Nat) (w : World) : Post Unit where
  ok _ w' := J w' ∧ ERR e w' ∧ ∀ j, j ≠ i → Rl j w w'
  panic := pn
  crash := cr
  div := True

variable {PS : Nat → Future (core.result.Result T E) → World → Prop}
  {OUT : Nat → T → World → Prop} {Rl : Nat → World → World → Prop} {J : World → Prop}

theorem SlotClaim.rely (hps : ∀ i f w w', PS i f w → Rl i w w' → PS i f w')
    (hout : ∀ i v w w', OUT i v w → Rl i w w' → OUT i v w') {i : Nat} {s : Slot T E}
    {w w' : World} (h : SlotClaim PS OUT i s w) (hr : Rl i w w') : SlotClaim PS OUT i s w' := by
  cases s with
  | Future f => exact hps i f w w' h hr
  | Done v => exact hout i v w w' h hr
  | Gone => trivial

/-- Slot `k` set anew: `J` and its new claim hold, and every other slot keeps its claim
across a rely step of its element. -/
theorem ClaimsInv.set (hps : ∀ i f w w', PS i f w → Rl i w w' → PS i f w')
    (hout : ∀ i v w w', OUT i v w → Rl i w w' → OUT i v w') {len : Nat} {sl : List (Slot T E)}
    {k : Nat} {s : Slot T E} {w w' : World} (h : ClaimsInv PS OUT J len sl w) (hJ : J w')
    (hr : ∀ j, j ≠ k → Rl j w w') (hs : SlotClaim PS OUT k s w') :
    ClaimsInv PS OUT J len (sl.set k s) w' := by
  refine ⟨by rw [List.length_set]; exact h.1, hJ, fun i s' hi => ?_⟩
  by_cases hik : i = k
  · subst hik
    rw [List.getElem?_set_self'] at hi
    cases hl : sl[i]? with
    | none => rw [hl] at hi; cases hi
    | some x => rw [hl] at hi; cases hi; exact hs
  · rw [List.getElem?_set_ne (Ne.symm hik)] at hi
    exact SlotClaim.rely hps hout (h.2.2 i s' hi) (hr i hik)

/--
The generated `try_join_all` of the computations `a`, awaited, with one claim per element.

Premises: the claims of element `i` survive its rely (`hps`, `hout`). Every poll of element
`i` from `J` and `PS i` meets `elemPollPost` and never panics (`hpoll`), every drop after an
error meets
`elemDropPost` and never panics (`hcancel` for a pending future, `hdropv` for a value: the
slice of the small collector drops as one value), a draw keeps `J`
and is a rely step of every element (`hdraw`), every world of `J` meets `cr`, fewer than
`2^64` computations, and `J` and `PS i` of computation `i` in the world of the call.

Outcomes. Ok: one value per computation, in order, in a world of `J` where `OUT i` holds of
value `i`. Err e: a world of `J` and `ERR e`, every other element dropped. Panic: none. Crash:
only by `cr`. Divergence: allowed.
-/
theorem wp_join_elems [dT : core.marker.Destruct T] [dE : core.marker.Destruct E]
    {ERR : E → World → Prop} {cr : World → Prop}
    (hps : ∀ i f w w', PS i f w → Rl i w w' → PS i f w')
    (hout : ∀ i v w w', OUT i v w → Rl i w w' → OUT i v w')
    (hpoll : ∀ i f w, J w → PS i f w →
      wp (Future.poll f) (elemPollPost PS OUT Rl J ERR False cr i w) w)
    (hcancel : ∀ e i f w, J w → ERR e w → PS i f w →
      wp (M.cancel f) (elemDropPost Rl J ERR False cr e i w) w)
    (hdropv : ∀ e i v w, J w → ERR e w → OUT i v w →
      wp (core.mem.drop_glue v) (elemDropPost Rl J ERR False cr e i w) w)
    (hdraw : ∀ w, J w → J w.draw.2 ∧ ∀ i, Rl i w w.draw.2) (hcrash : ∀ w, J w → cr w)
    (a : Array (Future (core.result.Result T E))) (hlen : a.toList.length < 2 ^ 64) {w : World}
    (hJ : J w) (hstart : ∀ i f, a.toList[i]? = some f → PS i f w)
    (Q : Post (core.result.Result (alloc.vec.Vec T alloc.alloc.Global) E))
    (hcr : ∀ w', cr w' → Q.crash w') (hdiv : Q.div)
    (hok : ∀ (vs : List T) w', vs.length = a.toList.length → J w' →
      (∀ i v, vs[i]? = some v → OUT i v w') → Q.ok (.Ok vs.toArray) w')
    (herr : ∀ e w', J w' → ERR e w' → Q.ok (.Err e) w') :
    wp (do
      let f ← commonware_utils.futures.try_join_all.try_join_all (T := T) (E := E) a
      Future.await f) Q w := by
  have hset := @ClaimsInv.set T E PS OUT Rl J hps hout
  refine wp_join_vec (I := ClaimsInv PS OUT J a.toList.length)
    (IE := fun e sl w => ClaimsInv PS OUT J a.toList.length sl w ∧ ERR e w)
    (cr := cr) ?_ ⟨?_, ?_⟩ ?_ (fun _ w h => hcrash w h.2.1) a hlen
    ⟨List.length_map .., hJ, ?_⟩ Q hcr hdiv ?_ ?_
  · intro sl k f w hI hk
    refine wp_mono (hpoll k f w hI.2.1 (hI.2.2 k _ hk)) (fun r w' h => ?_) id (fun _ h => h)
      (fun _ => trivial)
    obtain ⟨hJ', hr, hres⟩ := h
    obtain ⟨o, rest⟩ := r
    rcases o with _ | (v | e)
    · exact hset hI hJ' hr hres
    · exact ⟨hres.1, hset hI hJ' hr hres.2⟩
    · exact ⟨hres.1, hset hI hJ' hr trivial, hres.2⟩
  · intro e sl k f w hIE hk
    refine wp_mono (hcancel e k f w hIE.1.2.1 hIE.2 (hIE.1.2.2 k _ hk)) (fun _ w' h => ?_) id
      (fun _ h => h) (fun _ => trivial)
    exact ⟨hset hIE.1 h.1 h.2.2 trivial, h.2.1⟩
  · intro e sl k v w hIE hk
    refine wp_mono (hdropv e k v w hIE.1.2.1 hIE.2 (hIE.1.2.2 k _ hk)) (fun _ w' h => ?_) id
      (fun _ h => h) (fun _ => trivial)
    exact ⟨hset hIE.1 h.1 h.2.2 trivial, h.2.1⟩
  · intro sl w hI
    obtain ⟨hJ', hr⟩ := hdraw w hI.2.1
    exact ⟨hI.1, hJ', fun i s hs => SlotClaim.rely hps hout (hI.2.2 i s hs) (hr i)⟩
  · intro i s hs
    rw [List.getElem?_map] at hs
    cases hf : a.toList[i]? with
    | none => rw [hf] at hs; cases hs
    | some f => rw [hf] at hs; cases hs; exact hstart i f hf
  · intro vs w' hI
    refine hok vs w' (by simpa using hI.1) hI.2.1 fun i v hv => ?_
    exact hI.2.2 i (.Done v) (by rw [List.getElem?_map, hv]; rfl)
  · intro e sl w' hIE _
    exact herr e w' hIE.1.2.1 hIE.2

end elems

end Commonware.Proofs.TryJoinAll
