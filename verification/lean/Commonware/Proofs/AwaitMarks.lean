import Commonware.Core.BothLaws
import Commonware.Runtime.VisitedWp
import Commonware.Core.Until
import Commonware.Runtime.NoIssue
import Commonware.Core.DropList
import Commonware.Core.UnwindLaws
import Commonware.LawProof.AlwaysCalc

/-!
# Scope marks of a generated async body, as a run sees them

A generated async body owes drops while it is a future (Core/Conc.lean):

```text
 async fn f(g: G) { let a = A; x.await; ... }
   M.onDrop (drop g) (pure ())                    first line: unpolled, a drop drops g
   M.withDrop (drop a) (Future.await x)           at the await: a drop drops a
```

A body whose drops come from rustc's drop elaboration (Core/Drops.lean) pushes one stack entry
per destructor: `M.onDrops [drop g] (pure ())`, `M.withDrops [drop a] (Future.await x)`. Each
law below has a list form with `Drops` in its name, where each cleanup is in the footprint.

A run that is not dropped passes every mark without running its cleanup. So the outcome of a
run (`wp`) and the worlds it passes through (`M.Always`, `wpv`) do not see the marks. A drop
does see them: footprint and cleanup judgments (`Within`, `Until`, `Keeps`) check each cleanup.

```text
 judgment        a mark                            lemmas
 wp              invisible                         wp_onDrop, wp_withDrop (Core), wp_withDrop_bind
 M.Always, wpv   invisible                         always_onDrop, always_withDrop(_bind), wpv_*
 all three       programs equal up to their marks  wp_congr_erase, M.always_congr_erase,
                                                   wpv_congr_erase
 Within, Until   its cleanup is in the footprint   within_onDrop, within_withDrop (Core), until_*
 NoIssue         its cleanup issues nothing        noIssue_onDrop_pure
```
-/

namespace Commonware

variable {α : Type}

/-- A run passes a mark without running anything. -/
theorem Prog.visits_mark_iff {mk : Mark} {p : Prog α} {w w' : World} :
    (Prog.mark mk p).Visits w w' ↔ p.Visits w w' := by
  constructor
  · intro h
    cases h with
    | here => exact .here _ _
    | mark h => exact h
  · exact .mark

/-- A run of a program without its marks passes the same worlds. -/
theorem Prog.visits_erase {p : Prog α} {w w' : World} : p.erase.Visits w w' ↔ p.Visits w w' := by
  induction p generalizing w with
  | op e k ih =>
    show (Prog.op e fun r => (k r).erase).Visits w w' ↔ _
    constructor
    · intro h
      cases h with
      | here => exact .here _ _
      | next hx h => exact .next hx ((ih _).mp h)
      | crash hx => exact .crash hx
    · intro h
      cases h with
      | here => exact .here _ _
      | next hx h => exact .next hx ((ih _).mpr h)
      | crash hx => exact .crash hx
  | mark mk p ih =>
    show p.erase.Visits w w' ↔ _
    rw [ih, Prog.visits_mark_iff]
  | _ => exact Iff.rfl

namespace M

/-- A run of `m` without its marks passes the same worlds. -/
theorem visits_erase {m : M α} {w w' : World} : m.erase.Visits w w' ↔ m.Visits w w' :=
  exists_congr fun _ => Prog.visits_erase

theorem always_erase {m : M α} {V : World → Prop} {w : World} :
    m.erase.Always V w ↔ m.Always V w :=
  forall_congr' fun _ => imp_congr_left visits_erase

/-- A run passes the scope of a first poll without running its cleanup. -/
@[simp] theorem always_onDrop {c : M Unit} {m : M α} {V : World → Prop} {w : World} :
    (M.onDrop c m).Always V w ↔ m.Always V w := by
  rw [← always_erase, M.erase_onDrop, always_erase]

/-- A run passes the scope of an await without running its cleanup. -/
@[simp] theorem always_withDrop {c : M Unit} {m : M α} {V : World → Prop} {w : World} :
    (M.withDrop c m).Always V w ↔ m.Always V w := by
  rw [← always_erase, M.erase_withDrop, always_erase]

/-- An unstarted body is within a footprint up to the first blocked effect when its cleanup
is within the footprint and the body is. -/
theorem until_onDrop {A B : Eff → Prop} {P : α → Prop} {c : M Unit} {m : M α}
    (hc : c.Within A) (hm : m.Until A B P) : (M.onDrop c m).Until A B P :=
  fun n => .mark _ _ (hc n).toCleanup (.mark _ _ trivial (.mark _ _ trivial (hm n)))

/-- The scope of an await, for `Until`: its cleanup must be within the footprint. -/
theorem until_withDrop {A B : Eff → Prop} {P : α → Prop} {c : M Unit} {m : M α}
    (hc : c.Within A) (hm : m.Until A B P) : (M.withDrop c m).Until A B P :=
  fun n => .mark _ _ (hc n).toCleanup ((hm n).bind fun a ha => .mark _ _ trivial (.ret a ha))

/-- A scope that owns nothing is within every footprint that its body is within. -/
theorem within_onDrop_pure {A : Eff → Prop} {m : M α} (hm : m.Within A) :
    (M.onDrop (pure ()) m).Within A :=
  M.within_onDrop (M.within_pure _) hm

/-- A scope that owns nothing, for `Until`. -/
theorem until_onDrop_pure {A B : Eff → Prop} {P : α → Prop} {m : M α} (hm : m.Until A B P) :
    (M.onDrop (pure ()) m).Until A B P :=
  until_onDrop (M.within_pure _) hm

/-- A scope that owns nothing issues nothing when its future is dropped. -/
theorem noIssue_onDrop_pure {m : M α} (hm : m.NoIssue) : (M.onDrop (pure ()) m).NoIssue :=
  fun n => ⟨trivial, trivial, trivial, hm n⟩

/-- The first line of a generated async body scopes what follows it. -/
theorem onDrop_pure_bind (c : M Unit) (f : Unit → M α) :
    (M.onDrop c (pure ()) >>= f) = M.onDrop c (f ()) := M.ext fun _ => rfl

/-- The scope of a first poll extends over what runs after the body. -/
theorem onDrop_bind {β : Type} (c : M Unit) (m : M α) (f : α → M β) :
    (M.onDrop c m >>= f) = M.onDrop c (m >>= f) := M.ext fun _ => rfl

end M

@[simp, wp_simps] theorem wpv_onDrop {V : World → Prop} {c : M Unit} {m : M α} {Q : Post α}
    {w : World} : wpv V (M.onDrop c m) Q w ↔ wpv V m Q w := by
  simp only [wpv, wp_onDrop, M.always_onDrop]

@[simp, wp_simps] theorem wpv_withDrop {V : World → Prop} {c : M Unit} {m : M α} {Q : Post α}
    {w : World} : wpv V (M.withDrop c m) Q w ↔ wpv V m Q w := by
  simp only [wpv, wp_withDrop, M.always_withDrop]

/-! ## An await followed by more code

The scope of an await ends where the await returns, so it does not reassociate with what
follows. These forms drop it in place, and the rest of the body reassociates again.
-/

@[simp, wp_simps] theorem wp_withDrop_bind {β : Type} (c : M Unit) (m : M α) (f : α → M β)
    (Q : Post β) (w : World) : wp (M.withDrop c m >>= f) Q w = wp (m >>= f) Q w := by
  simp only [wp_bind, wp_withDrop]

@[simp, wp_simps] theorem wpv_withDrop_bind {β : Type} {V : World → Prop} (c : M Unit)
    (m : M α) (f : α → M β) (Q : Post β) (w : World) :
    wpv V (M.withDrop c m >>= f) Q w ↔ wpv V (m >>= f) Q w := by
  rw [wpv_bind, wpv_withDrop, wpv_bind]


/-! ## Programs with the same erasure

Two programs that differ only in their marks have the same runs. So `wp`, `M.Always` and
`wpv` of one are those of the other. `simp only [M.erase_bind, M.erase_withDrop,
M.erase_onDrop]` shows two such programs equal up to marks anywhere in a bind chain, also
under a binder where no judgment is.
-/

theorem wp_congr_erase {m m' : M α} (h : m.erase = m'.erase) (Q : Post α) (w : World) :
    wp m Q w = wp m' Q w := by
  rw [← wp_erase, h, wp_erase]

theorem M.always_congr_erase {m m' : M α} (h : m.erase = m'.erase) (V : World → Prop)
    (w : World) : m.Always V w ↔ m'.Always V w := by
  rw [← M.always_erase, h, M.always_erase]

theorem wpv_congr_erase {m m' : M α} (h : m.erase = m'.erase) (V : World → Prop) (Q : Post α)
    (w : World) : wpv V m Q w ↔ wpv V m' Q w := by
  simp only [wpv, wp_congr_erase h, M.always_congr_erase h]

/-- The scope of an await after the call that made its future, as `m >>= fun x => ..` with
the await inside the binder: a run does not see it. -/
theorem wp_bind_withDrop {γ β : Type} (m : M γ) (c : γ → M Unit) (f : γ → M α)
    (k : γ → α → M β) (Q : Post β) (w : World) :
    wp (m >>= fun x => M.withDrop (c x) (f x) >>= k x) Q w = wp (m >>= fun x => f x >>= k x) Q w :=
  wp_congr_erase (by simp only [M.erase_bind, M.erase_withDrop]) Q w

/-- `wp_bind_withDrop` with the await as the last step. -/
theorem wp_bind_withDrop_end {γ : Type} (m : M γ) (c : γ → M Unit) (f : γ → M α) (Q : Post α)
    (w : World) : wp (m >>= fun x => M.withDrop (c x) (f x)) Q w = wp (m >>= f) Q w :=
  wp_congr_erase (by simp only [M.erase_bind, M.erase_withDrop]) Q w


/-- The scope of an await followed by more code, for the worlds a run passes through. -/
theorem M.always_withDrop_bind {β : Type} {c : M Unit} {m : M α} {f : α → M β}
    {V : World → Prop} {w : World} :
    (M.withDrop c m >>= f).Always V w ↔ (m >>= f).Always V w :=
  M.always_congr_erase (by simp only [M.erase_bind, M.erase_withDrop]) V w

/-- A run has the result of the program without its marks. -/
theorem M.result_erase (m : M α) (w : World) : m.erase.result w = m.result w := by
  by_cases hex : ∃ n, m.run n w ≠ .div
  · obtain ⟨n, hn⟩ := hex
    have he : m.erase.run n w = m.run n w := Prog.run_erase _ _
    rw [M.result_eq_run m.erase w n (he ▸ hn), M.result_eq_run m w n hn, he]
  · have hd : ∀ n, m.run n w = .div := fun n =>
      Classical.byContradiction fun hc => hex ⟨n, hc⟩
    have he : ∀ n, m.erase.run n w = .div := fun n =>
      (Prog.run_erase (m.tree n) w).trans (hd n)
    rw [M.result_eq_div _ w he, M.result_eq_div m w hd]

theorem wpd_congr_erase {m m' : M α} (h : m.erase = m'.erase) (Q : Post α) (w : World) :
    wpd m Q w ↔ wpd m' Q w := by
  unfold wpd
  rw [← M.result_erase m, ← M.result_erase m', h]

/-- A run passes the scope of a first poll without running its cleanup, for `wpd`. -/
theorem wpd_onDrop {c : M Unit} {m : M α} {Q : Post α} {w : World} :
    wpd (M.onDrop c m) Q w ↔ wpd m Q w :=
  wpd_congr_erase (M.erase_onDrop c m) Q w

/-! ## An await followed by more code, for footprints

The scope of an await ends where the await returns. A footprint judgment of the code after it
is one of the program without the scope, once the cleanup is in the footprint.
-/

/-- A pop mark in front of every continuation adds nothing for `Until`. -/
theorem Prog.until_bind_pop {β : Type} {A B : Eff → Prop} {P : β → Prop} {p : Prog α}
    {g : α → Prog β} (h : (p.bind g).Until A B P) :
    (p.bind fun a => .mark .pop (g a)).Until A B P := by
  induction p with
  | ret a => exact .mark _ _ trivial h
  | op e k ih =>
    rw [Prog.bind_op] at h ⊢
    cases h with
    | stop _ _ he => exact .stop _ _ he
    | op _ _ he hk => exact .op _ _ he fun r => ih r (hk r)
  | mark mk p ih =>
    rw [Prog.bind_mark] at h ⊢
    cases h with
    | mark _ _ hm hp => exact .mark _ _ hm (ih hp)
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div

/-- The scope of an await followed by more code, for `Until`: its cleanup must be in the
footprint. -/
theorem M.until_withDrop_bind {β : Type} {A B : Eff → Prop} {P : β → Prop} {c : M Unit}
    {m : M α} {f : α → M β} (hc : c.Within A) (h : (m >>= f).Until A B P) :
    (M.withDrop c m >>= f).Until A B P := fun n => by
  have hn : ((m.tree n).bind fun a => (f a).tree n).Until A B P := h n
  show Prog.Until A B P (Prog.bind (.mark (.push (c.tree n).toCleanup)
    ((m.tree n).bind fun a => .mark .pop (.ret a))) fun a => (f a).tree n)
  simp only [Prog.bind_mark, Prog.bind_assoc, Prog.bind_ret]
  exact .mark _ _ (hc n).toCleanup (Prog.until_bind_pop hn)

/-- A pop mark in front of every continuation adds nothing for `Within`. -/
theorem Prog.within_bind_pop {β : Type} {A : Eff → Prop} {p : Prog α} {g : α → Prog β}
    (h : (p.bind g).Within A) : (p.bind fun a => .mark .pop (g a)).Within A := by
  induction p with
  | ret a => exact .mark _ _ trivial h
  | op e k ih =>
    rw [Prog.bind_op] at h ⊢
    cases h with
    | op _ _ he hk => exact .op _ _ he fun r => ih r (hk r)
  | mark mk p ih =>
    rw [Prog.bind_mark] at h ⊢
    cases h with
    | mark _ _ hm hp => exact .mark _ _ hm (ih hp)
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div

/-- The scope of an await followed by more code, for `Within`. -/
theorem M.within_withDrop_bind {β : Type} {A : Eff → Prop} {c : M Unit} {m : M α}
    {f : α → M β} (hc : c.Within A) (h : (m >>= f).Within A) :
    (M.withDrop c m >>= f).Within A := fun n => by
  have hn : ((m.tree n).bind fun a => (f a).tree n).Within A := h n
  show Prog.Within A (Prog.bind (.mark (.push (c.tree n).toCleanup)
    ((m.tree n).bind fun a => .mark .pop (.ret a))) fun a => (f a).tree n)
  simp only [Prog.bind_mark, Prog.bind_assoc, Prog.bind_ret]
  exact .mark _ _ (hc n).toCleanup (Prog.within_bind_pop hn)

/-! ## Cleanup lists

Code generated with drops from rustc pushes one stack entry per destructor (`M.withDrops`,
`M.onDrops`, Core/Drops.lean). A run passes them as it passes one entry: the laws below are
those above for a list, with each cleanup in the footprint.
-/

namespace M

/-- A run passes the scope of a first poll without running its cleanups. -/
@[simp] theorem always_onDrops {cs : List (M Unit)} {m : M α} {V : World → Prop} {w : World} :
    (M.onDrops cs m).Always V w ↔ m.Always V w := by
  rw [← always_erase, M.erase_onDrops, always_erase]

/-- A run passes the scope of an await without running its cleanups. -/
@[simp] theorem always_withDrops {cs : List (M Unit)} {m : M α} {V : World → Prop}
    {w : World} : (M.withDrops cs m).Always V w ↔ m.Always V w := by
  rw [← always_erase, M.erase_withDrops, always_erase]

/-- The scope of a first poll that owns nothing. -/
private theorem within_mark_here {A : Eff → Prop} : (M.mark .here).Within A :=
  fun _ => .mark _ _ trivial (.ret ())

/-- No cleanup of an empty list is outside a footprint. -/
theorem forall_within_nil {A : Eff → Prop} : ∀ c ∈ ([] : List (M Unit)), c.Within A :=
  fun _ h => nomatch h

/-- Each cleanup of a list is within a footprint when its head and its tail are. -/
theorem forall_within_cons {A : Eff → Prop} {c : M Unit} {cs : List (M Unit)} (hc : c.Within A)
    (hcs : ∀ d ∈ cs, d.Within A) : ∀ d ∈ c :: cs, d.Within A :=
  fun _ h => (List.mem_cons.mp h).elim (fun e => e ▸ hc) (hcs _)

/-- The entries of a lent applied to one value are within a footprint when each entry is, on
every value. -/
theorem forall_within_map {X : Type} {A : Eff → Prop} {lent : List (X → M Unit)}
    (h : ∀ e ∈ lent, ∀ x, (e x).Within A) (x : X) :
    ∀ c ∈ lent.map (fun e => e x), c.Within A := by
  intro c hc
  obtain ⟨e, he, rfl⟩ := List.mem_map.1 hc
  exact h e he x

/-- An unstarted body: a drop of it runs each cleanup, so each is in the footprint. -/
theorem within_onDrops {A : Eff → Prop} {cs : List (M Unit)} {m : M α}
    (hc : ∀ c ∈ cs, c.Within A) (hm : m.Within A) : (M.onDrops cs m).Within A :=
  (M.within_withDrops hc within_mark_here).bind fun _ => hm

/-- The scope of a first poll that owns nothing, for `Until`. -/
private theorem until_mark_here {A B : Eff → Prop} :
    (M.mark .here).Until A B (fun _ => True) :=
  fun _ => .mark .here _ trivial (.ret () trivial)

/-- An unstarted body, for `Until`: each cleanup must be within the footprint. -/
theorem until_onDrops {A B : Eff → Prop} {P : α → Prop} {cs : List (M Unit)} {m : M α}
    (hc : ∀ c ∈ cs, c.Within A) (hm : m.Until A B P) : (M.onDrops cs m).Until A B P :=
  (M.until_withDrops hc until_mark_here).bind fun _ _ => hm

/-- A scope that owns nothing is within every footprint that its body is within. -/
theorem within_onDrops_nil {A : Eff → Prop} {m : M α} (hm : m.Within A) :
    (M.onDrops [] m).Within A :=
  within_onDrops (fun _ h => nomatch h) hm

/-- A scope that owns nothing, for `Until`. -/
theorem until_onDrops_nil {A B : Eff → Prop} {P : α → Prop} {m : M α} (hm : m.Until A B P) :
    (M.onDrops [] m).Until A B P :=
  until_onDrops (fun _ h => nomatch h) hm

/-- A scope that owns nothing issues nothing when its future is dropped. -/
theorem noIssue_onDrops_nil {m : M α} (hm : m.NoIssue) : (M.onDrops [] m).NoIssue :=
  fun n => ⟨trivial, hm n⟩

/-- The first line of a generated async body scopes what follows it. -/
theorem onDrops_pure_bind (cs : List (M Unit)) (f : Unit → M α) :
    (M.onDrops cs (pure ()) >>= f) = M.onDrops cs (f ()) := by
  simp only [M.onDrops, bind_assoc, pure_bind]

/-- The scope of a first poll extends over what runs after the body. -/
theorem onDrops_bind {β : Type} (cs : List (M Unit)) (m : M α) (f : α → M β) :
    (M.onDrops cs m >>= f) = M.onDrops cs (m >>= f) := by
  simp only [M.onDrops, bind_assoc]

/-- A list of one cleanup is that cleanup as its own stack entry. -/
theorem withDrops_singleton (c : M Unit) (m : M α) : M.withDrops [c] m = M.withDrop c m := rfl

/-- An unstarted body that owes a list of one cleanup owes that cleanup. -/
theorem onDrops_singleton (c : M Unit) (m : M α) : M.onDrops [c] m = M.onDrop c m :=
  M.ext fun _ => rfl

end M

@[simp, wp_simps] theorem wpv_onDrops {V : World → Prop} {cs : List (M Unit)} {m : M α}
    {Q : Post α} {w : World} : wpv V (M.onDrops cs m) Q w ↔ wpv V m Q w := by
  simp only [wpv, wp_onDrops, M.always_onDrops]

@[simp, wp_simps] theorem wpv_withDrops {V : World → Prop} {cs : List (M Unit)} {m : M α}
    {Q : Post α} {w : World} : wpv V (M.withDrops cs m) Q w ↔ wpv V m Q w := by
  simp only [wpv, wp_withDrops, M.always_withDrops]

@[simp, wp_simps] theorem wpv_withDrops_bind {β : Type} {V : World → Prop}
    (cs : List (M Unit)) (m : M α) (f : α → M β) (Q : Post β) (w : World) :
    wpv V (M.withDrops cs m >>= f) Q w ↔ wpv V (m >>= f) Q w := by
  rw [wpv_bind, wpv_withDrops, wpv_bind]

/-- The scope of an await after the call that made its future: a run does not see it. -/
theorem wp_bind_withDrops {γ β : Type} (m : M γ) (cs : γ → List (M Unit)) (f : γ → M α)
    (k : γ → α → M β) (Q : Post β) (w : World) :
    wp (m >>= fun x => M.withDrops (cs x) (f x) >>= k x) Q w =
      wp (m >>= fun x => f x >>= k x) Q w :=
  wp_congr_erase (by simp only [M.erase_bind, M.erase_withDrops]) Q w

/-- `wp_bind_withDrops` with the await as the last step. -/
theorem wp_bind_withDrops_end {γ : Type} (m : M γ) (cs : γ → List (M Unit)) (f : γ → M α)
    (Q : Post α) (w : World) :
    wp (m >>= fun x => M.withDrops (cs x) (f x)) Q w = wp (m >>= f) Q w :=
  wp_congr_erase (by simp only [M.erase_bind, M.erase_withDrops]) Q w

/-- The scope of an await followed by more code, for the worlds a run passes through. -/
theorem M.always_withDrops_bind {β : Type} {cs : List (M Unit)} {m : M α} {f : α → M β}
    {V : World → Prop} {w : World} :
    (M.withDrops cs m >>= f).Always V w ↔ (m >>= f).Always V w :=
  M.always_congr_erase (by simp only [M.erase_bind, M.erase_withDrops]) V w

/-- The scope of an await after the call that made its future, for the worlds a run passes
through: a run does not see it. -/
theorem M.always_bind_withDrops {γ β : Type} {m : M γ} {cs : γ → List (M Unit)}
    {f : γ → M α} {k : γ → α → M β} {V : World → Prop} {w : World} :
    (m >>= fun x => M.withDrops (cs x) (f x) >>= k x).Always V w ↔
      (m >>= fun x => f x >>= k x).Always V w :=
  M.always_congr_erase (by simp only [M.erase_bind, M.erase_withDrops]) V w

/-- A run passes the scope of a first poll without running its cleanups, for `wpd`. -/
theorem wpd_onDrops {cs : List (M Unit)} {m : M α} {Q : Post α} {w : World} :
    wpd (M.onDrops cs m) Q w ↔ wpd m Q w :=
  wpd_congr_erase (M.erase_onDrops cs m) Q w

/-- A run passes the scope of an await without running its cleanups, for `wpd`. -/
theorem wpd_withDrops {cs : List (M Unit)} {m : M α} {Q : Post α} {w : World} :
    wpd (M.withDrops cs m) Q w ↔ wpd m Q w :=
  wpd_congr_erase (M.erase_withDrops cs m) Q w

/-- The scope of an await followed by more code, for `Until`: each cleanup must be in the
footprint. -/
theorem M.until_withDrops_bind {β : Type} {A B : Eff → Prop} {P : β → Prop}
    {cs : List (M Unit)} {m : M α} {f : α → M β} (hc : ∀ c ∈ cs, c.Within A)
    (h : (m >>= f).Until A B P) : (M.withDrops cs m >>= f).Until A B P := by
  induction cs generalizing m with
  | nil => exact h
  | cons c cs ih =>
    exact ih (fun d hd => hc d (List.mem_cons_of_mem c hd))
      (M.until_withDrop_bind (hc c List.mem_cons_self) h)

/-- The scope of an await followed by more code, for `Within`. -/
theorem M.within_withDrops_bind {β : Type} {A : Eff → Prop} {cs : List (M Unit)} {m : M α}
    {f : α → M β} (hc : ∀ c ∈ cs, c.Within A) (h : (m >>= f).Within A) :
    (M.withDrops cs m >>= f).Within A := by
  induction cs generalizing m with
  | nil => exact h
  | cons c cs ih =>
    exact ih (fun d hd => hc d (List.mem_cons_of_mem c hd))
      (M.within_withDrop_bind (hc c List.mem_cons_self) h)

end Commonware


/-! ## The drop of a value with parts: its worlds, and its steps where no part panics

`M.dropParts cs` runs each part as a stack entry: after a part panics the later parts run, and
a panic of one of them aborts. A world the drop passes through is one that some part passes
through, from a world an earlier part passed through (`M.always_dropParts`). Where no part
panics, the drop is the parts in sequence (`M.wp_dropParts_pair`, `M.wp_dropParts_cons`).
-/

namespace Commonware.Prog

/-- The worlds of a cleanup made from `p`, followed by `k`, or by `kp` after a panic of it:
those of `p`, and those of `k` or of `kp` from a world that `p` passes through. -/
theorem visits_toCleanup_andThen_from {p k kp : Prog Unit} {w w' : World}
    (hv : (p.toCleanup.andThen k kp).Visits w w') :
    p.Visits w w' ∨ ∃ w₁, p.Visits w w₁ ∧ (k.Visits w₁ w' ∨ kp.Visits w₁ w') := by
  induction p generalizing w with
  | ret a => exact .inr ⟨w, .here _ _, .inl hv⟩
  | panic => exact .inr ⟨w, .here _ _, .inr hv⟩
  | ub => cases hv; exact .inl (.here _ _)
  | abort => cases hv; exact .inl (.here _ _)
  | div => cases hv; exact .inl (.here _ _)
  | op e f ih =>
    cases hv with
    | here => exact .inl (.here _ _)
    | next hx h' =>
      rcases ih _ h' with h1 | ⟨w₁, h1, h2⟩
      · exact .inl (.next hx h1)
      · exact .inr ⟨w₁, .next hx h1, h2⟩
    | crash hx => exact .inl (.crash hx)
  | mark m p ih =>
    rcases ih hv with h1 | ⟨w₁, h1, h2⟩
    · exact .inl (.mark h1)
    · exact .inr ⟨w₁, .mark h1, h2⟩

/-- A destructor as a cleanup, run as a program, is the destructor without its marks. -/
theorem toCleanup_toProg (p : Prog Unit) : p.toCleanup.toProg = p.erase := by
  induction p with
  | ret a => rfl
  | op e k ih =>
    simp only [toCleanup, Cleanup.toProg, erase]
    congr 1
    funext r
    exact ih r
  | mark m p ih => exact ih
  | _ => rfl

/-- A run of a cleanup followed by `k`, or by `kp` after a panic of it, that returns: the
cleanup returned and then `k` did, or `kp` returned from some world. -/
theorem andThen_run_ok {c : Cleanup} {k kp : Prog Unit} {w w' : World}
    (h : (c.andThen k kp).run w = .ok () w') :
    (∃ w₁, c.toProg.run w = .ok () w₁ ∧ k.run w₁ = .ok () w') ∨ ∃ w₁, kp.run w₁ = .ok () w' := by
  induction c generalizing w with
  | done => exact .inl ⟨w, rfl, h⟩
  | panic => exact .inr ⟨w, h⟩
  | ub => cases h
  | abort => cases h
  | div => cases h
  | op e f ih =>
    rw [Cleanup.andThen, run_op] at h
    split at h
    · next r w₁ heq =>
      rcases ih r h with ⟨w₂, h1, h2⟩ | h2
      · refine .inl ⟨w₂, ?_, h2⟩
        show (Prog.op e fun r => (f r).toProg).run w = _
        rw [run_op, heq]
        exact h1
      · exact .inr h2
    · cases h
    · cases h

/-- An entry of an unwind runs as the cleanup before its rests: its mark changes no run. -/
theorem run_unwindStep (c : Cleanup) (k kp : Prog Unit) (w : World) :
    (c.unwindStep k kp).run w = (c.andThen k kp).run w := by
  cases c <;> rfl

/-- An entry of an unwind passes through the worlds of the cleanup before its rests. -/
theorem visits_unwindStep {c : Cleanup} {k kp : Prog Unit} {w w' : World}
    (hv : (c.unwindStep k kp).Visits w w') : (c.andThen k kp).Visits w w' := by
  cases c with
  | done => exact hv
  | div => exact hv
  | _ =>
    cases hv with
    | here => exact .here _ _
    | mark h => exact h

/-- A run of cleanups while a panic unwinds never returns: it ends in the panic, an abort,
undefined behaviour or divergence. -/
theorem unwindAll_run_ne_ok (s : List Cleanup) (w w' : World) :
    (unwindAll s).run w ≠ .ok () w' := by
  induction s generalizing w with
  | nil => intro h; cases h
  | cons c s ih =>
    intro h
    rw [unwindAll, run_unwindStep] at h
    rcases andThen_run_ok h with ⟨w₁, -, h2⟩ | ⟨w₁, h2⟩
    · exact ih w₁ h2
    · cases h2

end Commonware.Prog

namespace M

open Commonware

/-- The cleanups of a stack, run in sequence or while a panic unwinds, pass only through worlds
that meet `V` when each cleanup, run from any world that meets `V`, does. -/
theorem visits_runAll_unwindAll {cs : List (M Unit)} {V : World → Prop}
    (h : ∀ c ∈ cs, ∀ w, V w → c.Always V w) (n : Nat) {w w' : World} (hw : V w) :
    ((Prog.runAll (stackAt cs n)).Visits w w' → V w') ∧
      ((Prog.unwindAll (stackAt cs n)).Visits w w' → V w') := by
  suffices key : ∀ (cs : List (M Unit)), (∀ c ∈ cs, ∀ w, V w → c.Always V w) → ∀ w w', V w →
      ((Prog.runAll (stackAt cs n)).Visits w w' → V w') ∧
      ((Prog.unwindAll (stackAt cs n)).Visits w w' → V w') from key cs h w w' hw
  intro cs
  induction cs with
  | nil =>
    intro _ w w' hw
    exact ⟨fun hv => by cases hv; exact hw, fun hv => by cases hv; exact hw⟩
  | cons c cs ih =>
    intro hcs w w' hw
    have hc : ∀ w₁, (c.tree n).Visits w w₁ → V w₁ :=
      fun w₁ h1 => hcs c List.mem_cons_self w hw w₁ ⟨n, h1⟩
    have hrest := ih fun d hd => hcs d (List.mem_cons_of_mem c hd)
    constructor
    · intro hv
      rcases Prog.visits_toCleanup_andThen_from (p := c.tree n) (k := Prog.runAll (stackAt cs n))
        (kp := Prog.unwindAll (stackAt cs n)) hv with h1 | ⟨w₁, h1, h2 | h2⟩
      · exact hc w' h1
      · exact (hrest w₁ w' (hc w₁ h1)).1 h2
      · exact (hrest w₁ w' (hc w₁ h1)).2 h2
    · intro hv
      have hv' := Prog.visits_unwindStep (c := (c.tree n).toCleanup)
        (k := Prog.unwindAll (stackAt cs n)) (kp := .abort) hv
      rcases Prog.visits_toCleanup_andThen_from (p := c.tree n) (k := Prog.unwindAll (stackAt cs n))
        (kp := .abort) hv' with h1 | ⟨w₁, h1, h2 | h2⟩
      · exact hc w' h1
      · exact (hrest w₁ w' (hc w₁ h1)).2 h2
      · cases h2
        exact hc _ h1

/-- Every world the drop of a value with parts passes through meets `V` when each part, run
from any world that meets `V`, passes only through worlds that meet it. A part may panic: the
parts after it still run, from a world it passed through. -/
theorem always_dropParts {cs : List (M Unit)} {V : World → Prop}
    (h : ∀ c ∈ cs, ∀ w, V w → c.Always V w) {w : World} (hw : V w) :
    (dropParts cs).Always V w := by
  rintro w' ⟨n, hv⟩
  exact (visits_runAll_unwindAll h n hw).1 hv

/-- The drop of a value of two parts meets `Q` where the first part, then the second, meet it
without a panic: the drop is then the two parts in sequence. -/
theorem wp_dropParts_pair {a b : M Unit} {Q : Post Unit} {w : World}
    (h : wp (a >>= fun _ => b) { Q with panic := False } w) : wp (dropParts [a, b]) Q w := by
  rw [wp_bind] at h
  refine wp_dropParts_cons (wp_mono h (fun _ w' h' => ?_) id (fun _ h' => h') id)
  show wp (dropParts [b]) Q w'
  rw [dropParts_single, wp_erase]
  exact wp_mono h' (fun _ _ h => h) False.elim (fun _ h => h) id

/-- A drop of parts whose first part is undefined behaviour is undefined behaviour. -/
theorem result_dropParts_ub {c : M Unit} {cs : List (M Unit)} {w : World}
    (h : c.result w = .ub) : (dropParts (c :: cs)).result w = .ub := by
  rw [result_dropParts_cons c cs w (by rw [h]; exact fun e => nomatch e), result_bind, h]

/-- A drop of parts that returns ran its parts in sequence, each returning: a part that panics
leaves the later parts to an unwind, which never returns. -/
theorem result_dropParts_ok {c : M Unit} {cs : List (M Unit)} {w w' : World}
    (h : (dropParts (c :: cs)).result w = .ok () w') :
    ∃ w₁, c.result w = .ok () w₁ ∧ (dropParts cs).result w₁ = .ok () w' := by
  have hnd : ∃ n, (dropParts (c :: cs)).run n w ≠ .div := by
    by_cases hex : ∃ n, (dropParts (c :: cs)).run n w ≠ .div
    · exact hex
    · rw [result_eq_div _ w fun n => Classical.byContradiction fun hc => hex ⟨n, hc⟩] at h
      cases h
  obtain ⟨n, hn⟩ := hnd
  rw [result_eq_run _ w n hn] at h
  rcases Prog.andThen_run_ok (c := (c.tree n).toCleanup) (k := Prog.runAll (stackAt cs n))
    (kp := Prog.unwindAll (stackAt cs n)) h with ⟨w₁, h1, h2⟩ | ⟨w₁, h2⟩
  · rw [Prog.toCleanup_toProg, Prog.run_erase] at h1
    refine ⟨w₁, ?_, ?_⟩
    · have h1' : c.run n w = .ok () w₁ := h1
      rw [result_eq_run c w n (by rw [h1']; exact fun e => nomatch e), h1']
    · have h2' : (dropParts cs).run n w₁ = .ok () w' := h2
      rw [result_eq_run _ w₁ n (by rw [h2']; exact fun e => nomatch e), h2']
  · exact absurd h2 (Prog.unwindAll_run_ne_ok _ w₁ w')

end M

/-! ## Cleanups that a run without a panic never reaches

A caller lends a generated function the drops of its own unwind edge (`lent`). They run only
where the function panics. So from a world where the function without them does not panic, the
function with them has the same outcome and passes only the worlds the other passes
(`M.UnwLe`). A proof about the run without them carries over where that run does not panic.

```text
 m                     M.UnwLe m m'                       m'
 returns a at w'       returns a at w', same worlds       M.unwinding cs m: the same
 panics                nothing said                       the cleanups cs, then the panic
```
-/

namespace Commonware.Prog

variable {α : Type}

/-- A run of a tree whose panics were replaced by `h` returns as the tree does, or as `h` does
from some world. -/
theorem run_onPanic_ok {p h : Prog α} {w w' : World} {a : α}
    (e : (p.onPanic h).run w = .ok a w') :
    p.run w = .ok a w' ∨ ∃ w₁, h.run w₁ = .ok a w' := by
  induction p generalizing w with
  | panic => exact .inr ⟨w, e⟩
  | op ef k ih =>
    rw [onPanic, run_op] at e
    rw [run_op]
    cases hx : w.exec ef with
    | next r w₁ =>
      rw [hx] at e
      exact ih r e
    | crash w₁ => rw [hx] at e; cases e
    | hang => rw [hx] at e; cases e
  | mark m p ih => exact ih e
  | _ => exact .inl e

/-- A world that a tree whose panics were replaced by `h` passes through: one the tree passes
through, or one that `h` passes through from a world the tree passes through. -/
theorem visits_onPanic_split {p h : Prog α} {w w' : World} (hv : (p.onPanic h).Visits w w') :
    p.Visits w w' ∨ ∃ w₁, p.Visits w w₁ ∧ h.Visits w₁ w' := by
  induction p generalizing w with
  | panic => exact .inr ⟨w, .here _ _, hv⟩
  | op e k ih =>
    simp only [onPanic] at hv
    cases hv with
    | here => exact .inl (.here _ _)
    | next hx hv' =>
      rcases ih _ hv' with h1 | ⟨w₁, h1, h2⟩
      · exact .inl (.next hx h1)
      · exact .inr ⟨w₁, .next hx h1, h2⟩
    | crash hx => exact .inl (.crash hx)
  | mark m p ih =>
    simp only [onPanic] at hv
    cases hv with
    | here => exact .inl (.here _ _)
    | mark hv' =>
      rcases ih hv' with h1 | ⟨w₁, h1, h2⟩
      · exact .inl (.mark h1)
      · exact .inr ⟨w₁, .mark h1, h2⟩
  | _ => exact .inl hv

/-- `p'` is `p` with some panics replaced by other trees: the same effects in the same order,
the same leaves elsewhere. -/
inductive PanicExt : Prog α → Prog α → Prop
  | ret (a : α) : PanicExt (.ret a) (.ret a)
  | panic (q : Prog α) : PanicExt .panic q
  | ub : PanicExt .ub .ub
  | abort : PanicExt .abort .abort
  | div : PanicExt .div .div
  | op (e : Eff) (k k' : e.Resp → Prog α) (h : ∀ r, PanicExt (k r) (k' r)) :
      PanicExt (.op e k) (.op e k')
  | mark (m : Mark) (p p' : Prog α) (h : PanicExt p p') : PanicExt (.mark m p) (.mark m p')

namespace PanicExt

theorem refl (p : Prog α) : PanicExt p p := by
  induction p with
  | ret a => exact .ret a
  | panic => exact .panic _
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k ih => exact .op e k k ih
  | mark m p ih => exact .mark m p p ih

theorem trans {p q r : Prog α} (h₁ : PanicExt p q) (h₂ : PanicExt q r) : PanicExt p r := by
  induction h₁ generalizing r with
  | ret a => exact h₂
  | panic q => exact .panic r
  | ub => exact h₂
  | abort => exact h₂
  | div => exact h₂
  | op e k k' _ ih =>
    cases h₂ with
    | op _ _ k'' h => exact .op e k k'' fun x => ih x (h x)
  | mark m p p' _ ih =>
    cases h₂ with
    | mark _ _ p'' h => exact .mark m p p'' (ih h)

/-- A replacement of panics, then the same continuations or replaced ones. -/
theorem bind {β : Type} {p p' : Prog α} {k k' : α → Prog β} (h : PanicExt p p')
    (hk : ∀ a, PanicExt (k a) (k' a)) : PanicExt (p.bind k) (p'.bind k') := by
  induction h with
  | ret a => exact hk a
  | panic q => exact .panic _
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k₁ k₁' _ ih => exact .op e _ _ ih
  | mark m p p' _ ih => exact .mark m _ _ ih

/-- More panics replaced on the right. -/
theorem onPanic_right {p p' : Prog α} (h : PanicExt p p') (q : Prog α) :
    PanicExt p (p'.onPanic q) := by
  induction h with
  | ret a => exact .ret a
  | panic q' => exact .panic _
  | ub => exact .ub
  | abort => exact .abort
  | div => exact .div
  | op e k k' _ ih => exact .op e _ _ ih
  | mark m p p' _ ih => exact .mark m _ _ ih

end PanicExt

end Commonware.Prog

namespace M

open Commonware

variable {α β : Type}

/-- A panic under cleanups never returns: the cleanups run, then the panic goes on. -/
theorem result_unwinding_ne_ok {cs : List (M Unit)} {m : M α} {w w' : World} {a : α}
    (h : m.result w = .panic) : (M.unwinding cs m).result w ≠ .ok a w' := by
  intro e
  have hnd : ∃ n, (M.unwinding cs m).run n w ≠ .div := by
    by_cases hex : ∃ n, (M.unwinding cs m).run n w ≠ .div
    · exact hex
    · rw [result_eq_div _ w fun n => Classical.byContradiction fun hc => hex ⟨n, hc⟩] at e
      cases e
  obtain ⟨n, hn⟩ := hnd
  rw [result_eq_run _ w n hn] at e
  rcases Prog.run_onPanic_ok (p := m.tree n) (h := Prog.unwindThen (stackAt cs n)) e with
    hr | ⟨w₁, hr⟩
  · have hm : m.run n w = .ok a w' := hr
    rw [result_eq_run m w n (by rw [hm]; exact fun e => nomatch e), hm] at h
    cases h
  · rw [Prog.unwindThen, Prog.run_bind] at hr
    cases hu : (Prog.unwindAll (stackAt cs n)).run w₁ with
    | ok b w₂ => rw [hu] at hr; cases hr
    | _ => rw [hu] at hr; cases hr

/-- A return of `m` with cleanups on its unwind paths is a return of `m`. -/
theorem result_ok_of_unwinding {cs : List (M Unit)} {m : M α} {w w' : World} {a : α}
    (h : (M.unwinding cs m).result w = .ok a w') : m.result w = .ok a w' := by
  by_cases hp : m.result w = .panic
  · exact absurd h (result_unwinding_ne_ok hp)
  · rwa [result_unwinding cs m w hp] at h

/-- `m'` is `m` up to cleanups on its unwind paths: from a world where `m` does not panic,
`m'` has the outcome of `m` and every `Always` fact of `m` holds of `m'`. From a world where
`m` panics, `m'` does not return: its cleanups end in that panic, an abort, a hang or undefined
behaviour. In each unfolding, the tree of `m'` without marks is that of `m` with some panics
replaced (`ext`), so a healthy run of `m'` is one of `m`. -/
structure UnwLe (m m' : M α) : Prop where
  same : ∀ w, m.result w ≠ .panic →
    m'.result w = m.result w ∧ ∀ V, m.Always V w → m'.Always V w
  noRet : ∀ w, m.result w = .panic → ∀ a w', m'.result w ≠ .ok a w'
  ext : ∀ n, Prog.PanicExt (m.tree n).erase (m'.tree n).erase

namespace UnwLe

theorem refl (m : M α) : UnwLe m m :=
  ⟨fun _ _ => ⟨rfl, fun _ h => h⟩, fun _ h _ _ e => (by rw [h] at e; cases e),
    fun _ => .refl _⟩

theorem trans {m₁ m₂ m₃ : M α} (h₁ : UnwLe m₁ m₂) (h₂ : UnwLe m₂ m₃) : UnwLe m₁ m₃ := by
  refine ⟨fun w hp => ?_, fun w hp a w' e => ?_, fun n => (h₁.ext n).trans (h₂.ext n)⟩
  · have h₁w := h₁.same w hp
    have h₂w := h₂.same w (by rw [h₁w.1]; exact hp)
    exact ⟨h₂w.1.trans h₁w.1, fun V h => h₂w.2 V (h₁w.2 V h)⟩
  · by_cases hp₂ : m₂.result w = .panic
    · exact h₂.noRet w hp₂ a w' e
    · rw [(h₂.same w hp₂).1] at e
      exact h₁.noRet w hp a w' e

/-- Programs that differ only in marks. -/
theorem of_erase {m m' : M α} (h : m.erase = m'.erase) : UnwLe m m' := by
  have he : ∀ w, m'.result w = m.result w := fun w => by
    rw [← result_erase m', ← h, result_erase]
  refine ⟨fun w _ => ⟨he w, fun V hv => (M.always_congr_erase h V w).mp hv⟩,
    fun w hp a w' e => ?_, fun n => ?_⟩
  · rw [he w, hp] at e
    cases e
  · rw [← tree_erase, ← tree_erase, h]
    exact .refl _

/-- Cleanups on the unwind paths of `m`. -/
theorem unwinding (cs : List (M Unit)) (m : M α) : UnwLe m (M.unwinding cs m) :=
  ⟨fun w hp => ⟨result_unwinding cs m w hp, fun _ h => LawProof.always_unwinding hp h⟩,
    fun _ hp _ _ => result_unwinding_ne_ok hp, fun n => by
      rw [tree_unwinding, Prog.erase_onPanic]
      exact (Prog.PanicExt.refl _).onPanic_right _⟩

/-- `unwinding` after a relation. -/
theorem unwinding_right {m m' : M α} (h : UnwLe m m') (cs : List (M Unit)) :
    UnwLe m (M.unwinding cs m') :=
  h.trans (unwinding cs m')

/-- The scope marks of an await, after a relation. -/
theorem withDrops_right {m m' : M α} (h : UnwLe m m') (cs : List (M Unit)) :
    UnwLe m (M.withDrops cs m') :=
  h.trans (of_erase (M.erase_withDrops cs m').symm)

/-- More cleanups after those of the left: the unwind goes on into them. -/
theorem unwinding_append_right (cs ds : List (M Unit)) (m : M α) :
    UnwLe (M.unwinding cs m) (M.unwinding (cs ++ ds) m) := by
  rw [M.unwinding_append]
  exact unwinding ds _

/-- The scope marks of an unstarted body, on both sides. -/
theorem onDrops {m m' : M α} (h : UnwLe m m') (cs ds : List (M Unit)) :
    UnwLe (M.onDrops cs m) (M.onDrops ds m') :=
  (of_erase (M.erase_onDrops cs m)).trans (h.trans (of_erase (M.erase_onDrops ds m').symm))

/-- No cleanup on the left, cleanups on the right. -/
theorem unwinding_nil_left (cs : List (M Unit)) (m : M α) :
    UnwLe (M.unwinding [] m) (M.unwinding cs m) := by
  rw [M.unwinding_nil]
  exact unwinding cs m

/-- An await under its scope marks, with cleanups on the right only. -/
theorem await (cs ds ds' : List (M Unit)) (m : M α) :
    UnwLe (M.unwinding [] (M.withDrops ds m)) (M.unwinding cs (M.withDrops ds' m)) := by
  rw [M.unwinding_nil]
  exact (of_erase (by rw [M.erase_withDrops, M.erase_withDrops])).unwinding_right cs

/-- A sequence of related parts. -/
theorem bind {m m' : M α} {f f' : α → M β} (hm : UnwLe m m') (hf : ∀ a, UnwLe (f a) (f' a)) :
    UnwLe (m >>= f) (m' >>= f') := by
  refine ⟨fun w hp => ?_, fun w hp b w' e => ?_, fun n => ?_⟩
  rotate_left 2
  · rw [tree_bind, tree_bind, Prog.erase_bind, Prog.erase_bind]
    exact (hm.ext n).bind fun a => (hf a).ext n
  · have hpm : m.result w ≠ .panic := fun e => hp (by rw [result_bind, e])
    obtain ⟨he, ha⟩ := hm.same w hpm
    -- At each return of `m` the continuation does not panic.
    have hpf : ∀ a w₁, m.result w = .ok a w₁ → (f a).result w₁ ≠ .panic := fun a w₁ e e' =>
      hp (by rw [result_bind, e]; exact e')
    refine ⟨?_, fun V hv => ?_⟩
    · rw [result_bind, result_bind, he]
      cases hr : m.result w with
      | ok a w₁ => exact ((hf a).same w₁ (hpf a w₁ hr)).1
      | _ => rfl
    · rw [M.always_bind] at hv ⊢
      refine ⟨ha V hv.1, fun a w₁ hr => ?_⟩
      rw [he] at hr
      exact ((hf a).same w₁ (hpf a w₁ hr)).2 V (hv.2 a w₁ hr)
  · -- The panic of the sequence is a panic of `m` or of the continuation after a return.
    rw [result_bind] at hp e
    by_cases hpm : m.result w = .panic
    · cases hr : m'.result w with
      | ok a w₁ => exact hm.noRet w hpm a w₁ hr
      | _ => rw [hr] at e; cases e
    · rw [(hm.same w hpm).1] at e
      cases hr : m.result w with
      | ok a w₁ =>
        rw [hr] at hp e
        exact (hf a).noRet w₁ hp b w' e
      | _ => rw [hr] at e; cases e

/-- The `wp` of `m'` is that of `m` where `m` does not panic. -/
theorem wp_eq {m m' : M α} (h : UnwLe m m') {w : World} (hp : m.result w ≠ .panic)
    (Q : Post α) : wp m' Q w = wp m Q w := by
  unfold wp
  rw [(h.same w hp).1]

/-- An `Always` fact of `m` holds of `m'` where `m` does not panic. -/
theorem always {m m' : M α} (h : UnwLe m m') {w : World} (hp : m.result w ≠ .panic)
    {V : World → Prop} (hv : m.Always V w) : m'.Always V w :=
  (h.same w hp).2 V hv

/-- `always` with the same code after both. -/
theorem always_bind {m m' : M α} {f : α → M β} (h : UnwLe m m') {w : World}
    (hp : m.result w ≠ .panic) {V : World → Prop} (hv : (m >>= f).Always V w) :
    (m' >>= f).Always V w := by
  rw [M.always_bind] at hv ⊢
  exact ⟨(h.same w hp).2 V hv.1, fun a w₁ hr => hv.2 a w₁ (by rwa [(h.same w hp).1] at hr)⟩

end UnwLe

/-- A `wp` fact whose post allows no panic says that the run does not panic. -/
theorem result_ne_panic_of_wp {m : M α} {Q : Post α} {w : World} (h : wp m Q w)
    (hQ : ¬ Q.panic) : m.result w ≠ .panic := fun e => hQ (by unfold wp at h; rw [e] at h; exact h)

/-- The post that accepts every outcome but a panic. -/
def noPanicPost (α : Type) : Post α where
  ok _ _ := True
  crash _ := True
  div := True

/-- A run that meets `noPanicPost` does not panic. -/
theorem result_ne_panic {m : M α} {w : World} (h : wp m (noPanicPost α) w) :
    m.result w ≠ .panic :=
  result_ne_panic_of_wp h id

/-- A first step under the cleanups of its unwind edge, then `f`. The `wp` fact of the step
allows no panic, so the cleanups never run. -/
theorem wp_seq_unw {α β : Type} {cs : List (M Unit)} {m : M α} {f : α → M β} {P : Post α}
    {Q : Post β} {w : World} (h : wp m P w) (hok : ∀ a w', P.ok a w' → wp (f a) Q w')
    (hp : P.panic → False) (hc : ∀ w', P.crash w' → Q.crash w') (hd : P.div → Q.div) :
    wp (M.unwinding cs m >>= f) Q w := by
  rw [wp_bind]
  exact wp_mono (M.wp_unwinding cs m { P with panic := False } w id
    (wp_mono h (fun _ _ h => h) hp (fun _ h => h) (fun h => h))) hok False.elim hc hd

/-- An `Always` fact of a step that does not panic holds with cleanups on its unwind edge. -/
theorem always_unw_of {α : Type} {cs : List (M Unit)} {m : M α} {w : World}
    {V : World → Prop} (hp : m.result w ≠ .panic) (h : m.Always V w) :
    (M.unwinding cs m).Always V w :=
  (UnwLe.unwinding cs m).always hp h

/-- `always_unw_of` followed by more code. -/
theorem always_unw_bind {α β : Type} {cs : List (M Unit)} {m : M α} {f : α → M β}
    {w : World} {V : World → Prop} (hp : m.result w ≠ .panic) (h : (m >>= f).Always V w) :
    (M.unwinding cs m >>= f).Always V w :=
  (UnwLe.unwinding cs m).always_bind hp h

/-- `wp_seq_unw` for a first step that neither panics, crashes nor diverges. -/
theorem wp_seq_unw' {α β : Type} {cs : List (M Unit)} {m : M α} {f : α → M β}
    {ok : α → World → Prop} {Q : Post β} {w : World} (h : wp m { ok := ok } w)
    (hok : ∀ a w', ok a w' → wp (f a) Q w') : wp (M.unwinding cs m >>= f) Q w :=
  wp_seq_unw h hok False.elim (fun _ => False.elim) False.elim

/-- Every world a run of `m` with cleanups on its unwind paths passes through meets `V` when
`m` passes only through such worlds and each cleanup, run from any world that meets `V`, does
too: the cleanups run one after the other from a world of `m`. -/
theorem always_unwinding_of_cleanups {α : Type} {cs : List (M Unit)} {m : M α}
    {V : World → Prop} (hc : ∀ c ∈ cs, ∀ w, V w → c.Always V w) {w : World}
    (h : m.Always V w) : (M.unwinding cs m).Always V w := by
  rintro w' ⟨n, hv⟩
  rw [M.tree_unwinding] at hv
  rcases Prog.visits_onPanic_split hv with hv | ⟨w₁, h1, h2⟩
  · exact h w' ⟨n, hv⟩
  · rcases Prog.visits_bind.mp h2 with h3 | ⟨a, w₂, hr, -⟩
    · exact (visits_runAll_unwindAll hc n (h w₁ ⟨n, h1⟩)).2 h3
    · exact absurd hr (Prog.unwindAll_run_ne_ok _ _ _)

/-- `always_unwinding_of_cleanups` followed by more code, which starts from the returns of `m`
in worlds that meet `V`. -/
theorem always_bind_unwinding_of_cleanups {α β : Type} {cs : List (M Unit)} {m : M α}
    {f : α → M β} {V : World → Prop} (hc : ∀ c ∈ cs, ∀ w, V w → c.Always V w) {w : World}
    (h : m.Always V w) (hf : ∀ a w₁, m.result w = .ok a w₁ → V w₁ → (f a).Always V w₁) :
    (M.unwinding cs m >>= f).Always V w :=
  have hA := always_unwinding_of_cleanups hc h
  M.always_bind.mpr ⟨hA, fun a w₁ hr =>
    hf a w₁ (result_ok_of_unwinding hr) (hA.result_ok hr)⟩

end M
