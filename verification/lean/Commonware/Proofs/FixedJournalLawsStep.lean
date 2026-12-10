import Commonware.Proofs.FixedJournalBasic

/-!
# Fixed journal proofs: a step with one relation for a return and one for a crash

A step of an opaque layer is specified by two relations between the world it starts in and
the world it stops in.

```text
 stepPost2 Lr Lc w ok     return in w': Lr w w' and ok     crash in w': Lc w w'
```

The two differ at the real store. A handle of the checkpoint store is usable in a quiet
world only. The crash world of an awaited request has that request in flight, so no relation
that keeps handles usable holds at a crash (`storeKept_crash_clause_false` in
`FixedJournalLawsWriterLive.lean`). So `Lc` speaks about crash states only: the durable
entries and the backing. `Lr` may also keep handles usable.

```text
 step_keep2     a step in front of a continuation: P kept by Lr, Pc reached from P by Lc
 call_keep2     the same for a call that returns a future which is awaited at once
 step_mono2     a step of two relations is a step of every weaker pair
 AtRest Rest L  the return relation L with a world at rest at its end
 step_rest      step_keep2 for a return relation AtRest Rest Lr: the continuation gets Rest
 call_rest      the same for a call that returns a future which is awaited at once
```

`stepPost L w ok` of `Glue/JournalEnv.lean` is `stepPost2 L L w ok`.
-/

namespace Commonware.Proofs.FixedJournal

open Commonware Commonware.Runtime Commonware.Proofs.Journal

/--
The postcondition of a step of the opaque parts with one relation for a return and one for a
crash: `Lr` holds between the world before and the world the step returns in, with `ok` of
the value, and `Lc` holds between the world before and a world the step dies in. The step
does not panic and does not diverge.
-/
def stepPost2 {α : Type} (Lr Lc : World → World → Prop) (w : World) (ok : α → World → Prop) :
    Post α where
  ok a w' := Lr w w' ∧ ok a w'
  crash w' := Lc w w'

/-- The one-relation postcondition is the two-relation one with the same relation twice. -/
theorem stepPost_eq {α : Type} (L : World → World → Prop) (w : World) (ok : α → World → Prop) :
    stepPost L w ok = stepPost2 L L w ok := rfl

/-- A step of two relations is a step of every weaker pair, with a weaker fact on return. -/
theorem step_mono2 {Lr Lc Lr' Lc' : World → World → Prop} {α : Type} {m : M α}
    {ok ok' : α → World → Prop} {w : World} (h : wp m (stepPost2 Lr Lc w ok) w)
    (hr : ∀ w', Lr w w' → Lr' w w') (hc : ∀ w', Lc w w' → Lc' w w')
    (hok : ∀ a w', ok a w' → ok' a w') : wp m (stepPost2 Lr' Lc' w ok') w :=
  wp_mono h (fun a w' h' => ⟨hr w' h'.1, hok a w' h'.2⟩) False.elim (fun w' h' => hc w' h')
    False.elim

/-- A step with a specification in front of a continuation. A world predicate `P` that
return steps keep holds when the continuation starts. At a crash inside the step the
predicate `Pc` holds, which crash steps reach from `P`. -/
theorem step_keep2 {Lr Lc : World → World → Prop} {P Pc : World → Prop} {α β : Type}
    (hP : ∀ w₂ w₃, P w₂ → Lr w₂ w₃ → P w₃) (hPc : ∀ w₂ w₃, P w₂ → Lc w₂ w₃ → Pc w₃)
    {m : M α} {ok : α → World → Prop} {w : World} (h : wp m (stepPost2 Lr Lc w ok) w)
    (hw : P w) (k : α → M β) (Q : Post β) (hcrash : ∀ w', Pc w' → Q.crash w')
    (hk : ∀ a w', P w' → ok a w' → wp (k a) Q w') : wp (m >>= k) Q w := by
  rw [wp_bind]
  refine wp_mono h ?_ False.elim ?_ False.elim
  · rintro a w' ⟨hl, ha⟩
    exact hk a w' (hP w w' hw hl) ha
  · intro w' hl
    exact hcrash w' (hPc w w' hw hl)

/-- `step_keep2` for a call that returns a future which is awaited at once. -/
theorem call_keep2 {Lr Lc : World → World → Prop} {P Pc : World → Prop} {α β : Type}
    (hP : ∀ w₂ w₃, P w₂ → Lr w₂ w₃ → P w₃) (hPc : ∀ w₂ w₃, P w₂ → Lc w₂ w₃ → Pc w₃)
    {m : M (Future α)} {ok : α → World → Prop} {w : World}
    (h : wp (do let f ← m; Future.await f) (stepPost2 Lr Lc w ok) w) (hw : P w)
    (k : α → M β) (Q : Post β) (hcrash : ∀ w', Pc w' → Q.crash w')
    (hk : ∀ a w', P w' → ok a w' → wp (k a) Q w') :
    wp (m >>= fun f => Future.await f >>= k) Q w := by
  rw [wp_call_await]
  refine wp_mono h ?_ False.elim ?_ False.elim
  · rintro a w' ⟨hl, ha⟩
    exact hk a w' (hP w w' hw hl) ha
  · intro w' hl
    exact hcrash w' (hPc w w' hw hl)

/-! ## Worlds at rest -/

/--
A return relation that hands back a world at rest: `L` relates the two worlds and `Rest`
holds of the world the step returns in. The laws of the opaque parts are stated for a world
predicate `Rest` that the reader picks. At the model storage it says that no request is
pending, tickets are fresh and the links of the disk agree (`Rest` in
`FixedJournalLawsWriterFrame.lean`). With `Rest := fun _ => True` it says nothing.
-/
def AtRest (Rest : World → Prop) (L : World → World → Prop) (w w' : World) : Prop :=
  L w w' ∧ Rest w'

/-- A computation hands back a world at rest when it returns. Nothing else is said. -/
def restPost (α : Type) (Rest : World → Prop) : Post α where
  ok _ w' := Rest w'
  panic := True
  crash _ := True
  div := True

/-- `step_keep2` for a step that hands back a world at rest. The continuation starts in a
world at rest in which `P` holds. `P` need not speak about rest: return steps of `Lr`
keep it. -/
theorem step_rest {Rest : World → Prop} {Lr Lc : World → World → Prop} {P Pc : World → Prop}
    {α β : Type} (hP : ∀ w₂ w₃, P w₂ → Lr w₂ w₃ → P w₃)
    (hPc : ∀ w₂ w₃, P w₂ → Lc w₂ w₃ → Pc w₃) {m : M α} {ok : α → World → Prop} {w : World}
    (h : wp m (stepPost2 (AtRest Rest Lr) Lc w ok) w) (hw : P w) (k : α → M β) (Q : Post β)
    (hcrash : ∀ w', Pc w' → Q.crash w')
    (hk : ∀ a w', Rest w' → P w' → ok a w' → wp (k a) Q w') : wp (m >>= k) Q w := by
  rw [wp_bind]
  refine wp_mono h ?_ False.elim ?_ False.elim
  · rintro a w' ⟨⟨hl, hr⟩, ha⟩
    exact hk a w' hr (hP w w' hw hl) ha
  · intro w' hl
    exact hcrash w' (hPc w w' hw hl)

/-- `step_rest` for a call that returns a future which is awaited at once. -/
theorem call_rest {Rest : World → Prop} {Lr Lc : World → World → Prop} {P Pc : World → Prop}
    {α β : Type} (hP : ∀ w₂ w₃, P w₂ → Lr w₂ w₃ → P w₃)
    (hPc : ∀ w₂ w₃, P w₂ → Lc w₂ w₃ → Pc w₃) {m : M (Future α)} {ok : α → World → Prop}
    {w : World} (h : wp (do let f ← m; Future.await f) (stepPost2 (AtRest Rest Lr) Lc w ok) w)
    (hw : P w) (k : α → M β) (Q : Post β) (hcrash : ∀ w', Pc w' → Q.crash w')
    (hk : ∀ a w', Rest w' → P w' → ok a w' → wp (k a) Q w') :
    wp (m >>= fun f => Future.await f >>= k) Q w := by
  rw [wp_call_await]
  refine wp_mono h ?_ False.elim ?_ False.elim
  · rintro a w' ⟨⟨hl, hr⟩, ha⟩
    exact hk a w' hr (hP w w' hw hl) ha
  · intro w' hl
    exact hcrash w' (hPc w w' hw hl)

end Commonware.Proofs.FixedJournal
