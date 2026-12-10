import Commonware.Proofs.Glue.JournalEnv

/-!
# Fixed journal proofs: generic rules

Rules about `wp` that mention no hypothesis bundle and no extracted function. The modules of
the fixed journal proofs share them. Nothing here depends on the storage context, on the
paged writer or on the checkpoint contract beyond the vocabulary of `JournalEnv.lean`.

```text
 wp_call_await       a call that returns a future, awaited at once
 wp_any              a postcondition that holds of everything
 step_keep           a step with a specification, under a predicate the step relation keeps
 call_keep           the same for a call that returns a future
 oldOrNew_then_old   old or new entries, then old entries
 oldOrNew_of_old_then  old entries, then old or new entries
```
-/

namespace Commonware.Proofs.FixedJournal

open Commonware Commonware.Runtime Commonware.Proofs.Metadata Commonware.Proofs.Journal

/-- A call that returns a future, awaited at once, in front of a continuation. -/
theorem wp_call_await {α β : Type} (m : M (Future α)) (k : α → M β) (Q : Post β) (w : World) :
    wp (m >>= fun f => Future.await f >>= k) Q w =
      wp (do let f ← m; Future.await f) (Q.bind k) w := by
  rw [← wp_bind, bind_assoc]

/--
Every outcome of a computation without undefined behaviour at `w` meets a postcondition that
holds of everything. `h0` is any `wp` fact of the computation at `w`: it rules out undefined
behaviour, which no postcondition accepts.
-/
theorem wp_any {α : Type} {m : M α} {Q₀ : Post α} {w : World} (h0 : wp m Q₀ w) (Q : Post α)
    (hok : ∀ a w', Q.ok a w') (hp : Q.panic) (hc : ∀ w', Q.crash w') (hd : Q.div) : wp m Q w :=
  wp_mono h0 (fun a w' _ => hok a w') (fun _ => hp) (fun w' _ => hc w') (fun _ => hd)

/-- A step with a specification in front of a continuation. A world predicate that steps of
`L` keep holds when the continuation starts and at a crash inside the step. -/
theorem step_keep {L : World → World → Prop} {P : World → Prop} {α β : Type}
    (hP : ∀ w₂ w₃, P w₂ → L w₂ w₃ → P w₃) {m : M α} {ok : α → World → Prop} {w : World}
    (h : wp m (stepPost L w ok) w) (hw : P w) (k : α → M β) (Q : Post β)
    (hcrash : ∀ w', P w' → Q.crash w') (hk : ∀ a w', P w' → ok a w' → wp (k a) Q w') :
    wp (m >>= k) Q w := by
  rw [wp_bind]
  refine wp_mono h ?_ False.elim ?_ False.elim
  · rintro a w' ⟨hl, ha⟩
    exact hk a w' (hP w w' hw hl) ha
  · intro w' hl
    exact hcrash w' (hP w w' hw hl)

/-- `step_keep` for a call that returns a future which is awaited at once. -/
theorem call_keep {L : World → World → Prop} {P : World → Prop} {α β : Type}
    (hP : ∀ w₂ w₃, P w₂ → L w₂ w₃ → P w₃) {m : M (Future α)} {ok : α → World → Prop}
    {w : World} (h : wp (do let f ← m; Future.await f) (stepPost L w ok) w) (hw : P w)
    (k : α → M β) (Q : Post β) (hcrash : ∀ w', P w' → Q.crash w')
    (hk : ∀ a w', P w' → ok a w' → wp (k a) Q w') :
    wp (m >>= fun f => Future.await f >>= k) Q w := by
  rw [wp_call_await]
  refine wp_mono h ?_ False.elim ?_ False.elim
  · rintro a w' ⟨hl, ha⟩
    exact hk a w' (hP w w' hw hl) ha
  · intro w' hl
    exact hcrash w' (hP w w' hw hl)

/-- Old or new entries stay old or new across a step that shows old entries. -/
theorem oldOrNew_then_old {X : Type} {view : Disk → X} {w₁ w₂ w₃ : World} {new : X}
    (h₁ : OldOrNew view w₁ w₂ new) (h₂ : Old view w₂ w₃) : OldOrNew view w₁ w₃ new := by
  intro d₃ hd₃
  obtain ⟨d₂, hd₂, e₂⟩ := h₂ d₃ hd₃
  rcases h₁ d₂ hd₂ with ⟨d₁, hd₁, e₁⟩ | hnew
  · exact Or.inl ⟨d₁, hd₁, e₂.trans e₁⟩
  · exact Or.inr (e₂.trans hnew)

/-- Old entries followed by old or new entries are old or new. -/
theorem oldOrNew_of_old_then {X : Type} {view : Disk → X} {w₁ w₂ w₃ : World} {new : X}
    (h₁ : Old view w₁ w₂) (h₂ : OldOrNew view w₂ w₃ new) : OldOrNew view w₁ w₃ new := by
  intro d₃ hd₃
  rcases h₂ d₃ hd₃ with ⟨d₂, hd₂, e₂⟩ | hnew
  · obtain ⟨d₁, hd₁, e₁⟩ := h₁ d₂ hd₂
    exact Or.inl ⟨d₁, hd₁, e₂.trans e₁⟩
  · exact Or.inr hnew

end Commonware.Proofs.FixedJournal
