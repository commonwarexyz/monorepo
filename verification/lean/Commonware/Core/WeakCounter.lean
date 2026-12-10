import Commonware.Core.WeakSync
import Commonware.Core.WeakRobust
import Commonware.Core.AtomicLaws
import Commonware.Core.Footprint

/-!
# A counter on the weak memory

In a crate extracted with the switch `memory = ["weak"]`, `Atomic::fetch_add` is an RMW of a
location of the weak memory (Core/WeakSync.lean). Core/WeakRobust.lean proves once that the
RMWs of a location that only RMWs wrote read its last message, for every task, ordering and
interleaving (`rmw_ok`). This file states that pattern of a world as one premise, proves that
the creation of the model establishes it, and gives the rule of `fetch_add` under it.

```text
 w.WeakCounter id x     location id of the weak memory, in the weak mode: every message but
                        the last is glued, the last holds x, and the task at path [] has seen
                        its creation and every non-atomic read of it, so its RMWs do not race
 Weak.new x             establishes it in every world                (wp_new_weakCounter)
 Weak.fetch_add a d o   returns x and establishes it for wrapAdd x d  (wp_fetch_add_weakCounter)
 (o not SeqCst)         the views, that location and the oracle position change, nothing else
```

Generated code runs at path `[]` (Core/WeakWorld.lean). A counter whose other RMWs run in
other tasks keeps the pattern (`Weak.Robust.stable`): only a store or a non-atomic write to
it ends it.
-/

namespace World

open Commonware Commonware.Weak Commonware.Weak.Robust

/-- Location `id` of the weak memory is a counter that holds `x`: only RMWs wrote it since its
creation, its last value is `x`, and an RMW by the task at path `[]` with an ordering other than
SeqCst does not race. -/
def WeakCounter {T : Type} [Cell T] (w : World) (id : Nat) (x : T) : Prop :=
  ∃ l, w.weak.loc id = some l ∧ RmwOnly l ∧ lastVal l = some (Cell.enc x) ∧
    racy l (w.views.get []) .rlx = false

/-- One weak access to location `id` by the task at path `[]`: the oracle gave the access its
choice, the weak memory and the views changed, every other location and every allocation of the
weak memory are as before, and nothing else changed. -/
def WeakStep (id : Nat) (w w' : World) : Prop :=
  (∃ m vs, w' = { w with weak := m, views := vs, pos := w.pos + 1 }) ∧
    (∀ y, y ≠ id → w'.weak.loc y = w.weak.loc y) ∧ w'.weak.plains = w.weak.plains

/-- The premise reads the weak memory and the views only. -/
theorem WeakCounter.congr {T : Type} [Cell T] {w w' : World} {id : Nat} {x : T}
    (h : w.WeakCounter id x) (hw : w'.weak = w.weak) (hv : w'.views = w.views) :
    w'.WeakCounter id x := by
  unfold WeakCounter; rw [hw, hv]; exact h

end World

namespace Commonware.Weak.Robust

open Commonware.Weak

variable {α : Type}

/-- An access whose ordering is not SeqCst races exactly when a Relaxed one does. -/
theorem racy_of_ne_sc {l : Loc α} {t : TView} {o : Ord} (ho : o ≠ .sc) :
    racy l t o = racy l t .rlx := by
  cases o <;> first | rfl | exact absurd rfl ho

/-- A successful RMW of an RMW-only location keeps every event of the task's hb. -/
theorem rmw_hb [DecidableEq α] {m m' : Mem α} {x : Nat} {l : Loc α} (hx : m.loc x = some l)
    (h : RmwOnly l) {t t' : TView} {f : α → α} {o : Ord} {k : Nat} {r : Option α}
    (hs : Op.step m t (.rmw x f o) k = .ok r t' m') {e : Nat} (he : t.hb.contains e = true) :
    t'.hb.contains e = true := by
  obtain ⟨msg, hm, hg, -⟩ := last_msg h
  rw [rmw_step hx h, rmwAt, hm] at hs
  simp only [hg, Bool.or_false] at hs
  split at hs
  · cases hs
  · simp only [Out.ok.injEq] at hs
    obtain ⟨-, rfl, -⟩ := hs
    have he' : e ∈ t.hb := by simpa using he
    unfold loadView
    split <;> simp [View.join, he']

end Commonware.Weak.Robust

namespace Commonware.Sync.Weak

open Commonware Commonware.Weak Commonware.Weak.Robust

variable {T : Type}

/--
`fetch_add` of a weak counter: the old value, and the counter advanced.
Premises: location `a.id` holds the counter `x` (`WeakCounter`), and the ordering is not SeqCst.
Outcomes.
- ok: `x`, in a world where the location holds the counter `wrapAdd x d` and that differs from
  `w` by one weak access to `a.id` (`WeakStep`).
- panic, crash, divergence, undefined behaviour: never.
-/
theorem wp_fetch_add_weakCounter [RInt T] [Cell T] [IntCell T] {w : World} {a : Atomic T}
    {x : T} (h : w.WeakCounter a.id x) (d : T) {o : Weak.Ord} (ho : o ≠ .sc) {Q : Post T}
    (hQ : ∀ w', w'.WeakCounter a.id (Atomic.wrapAdd x d) → World.WeakStep a.id w w' →
      Q.ok x w') :
    wp (fetch_add a d o) Q w := by
  obtain ⟨l, hx, hr, hv, hrc⟩ := h
  have hu : (CellUpd.add (RInt.toInt d) (RInt.signed T) (RInt.bits T)).apply (Cell.enc x) =
      some (Cell.enc (Atomic.wrapAdd x d)) := by
    rw [IntCell.enc_eq x, IntCell.enc_eq, Atomic.wrapAdd, RInt.toInt_ofInt]
    rfl
  let f : Val → Val :=
    fun v => ((CellUpd.add (RInt.toInt d) (RInt.signed T) (RInt.bits T)).apply v).getD v
  let k := w.tape w.pos
  have hne : Op.step w.weak (w.views.get []) (.rmw a.id f o) k ≠ .ub := by
    rw [Ne, rmw_ub_iff hx hr, racy_of_ne_sc ho, hrc]
    simp
  obtain ⟨r, t', m', hs⟩ : ∃ r t' m', Op.step w.weak (w.views.get []) (.rmw a.id f o) k =
      .ok r t' m' := by
    cases hst : Op.step w.weak (w.views.get []) (.rmw a.id f o) k with
    | ub => exact absurd hst hne
    | ok r t' m' => exact ⟨r, t', m', rfl⟩
  obtain ⟨-, hrv, l', hx', hr', hv', hna, hnaR, hpl, hoth⟩ := rmw_ok hx hr hs
  rw [hv] at hrv
  subst hrv
  -- The access answers the value of the last message, and the update applies to it.
  simp only [fetch_add, rmw, access, wp_bind, wp_draw, Post.bind_ok, World.draw]
  erw [wp_op]
  simp only [World.exec, World.weakStep, WeakAccess.run, WeakAccess.toOp, WeakAccess.prep]
  simp only [f, k] at hs
  rw [hs]
  simp only [Post.bind_ok, hu, Option.isNone_some, Bool.false_eq_true, ite_false, wp_decode,
    Option.bind_some, Cell.dec_enc]
  -- The counter holds the sum in the new world, and nothing else of the world changed.
  refine hQ _ ⟨l', hx', hr', ?_, ?_⟩ ⟨⟨m', _, rfl⟩, fun y hy => hoth y hy, hpl⟩
  · rw [hv', hv]; simp [f, hu]
  · simp only [Views.get_set_self]
    have hb := racy_of_ne_sc (l := l) (t := w.views.get []) ho
    simp only [racy, badAccess, Bool.or_eq_false_iff, bne_eq_false_iff_eq, Bool.not_eq_false',
      View.hasAll, List.all_eq_true] at hrc ⊢
    obtain ⟨⟨hsc, hna0⟩, hall⟩ := hrc
    refine ⟨⟨by rw [hr'.weak]; exact hsc.trans hr.weak, ?_⟩, ?_⟩
    · rw [hna]; exact rmw_hb hx hr hs hna0
    · intro e he; rw [hnaR] at he; exact rmw_hb hx hr hs (hall e he)

/--
`Atomic::new` on the weak memory makes a counter: the world right after the creation satisfies
`WeakCounter` for the new location and its value.
Premises: none, every world.
Outcomes.
- ok: a handle to the location that was the first free index of the weak memory, in a world
  where it holds the counter `v` and that differs from `w` by one weak access to it.
- panic, crash, divergence, undefined behaviour: never.
-/
theorem wp_new_weakCounter [Cell T] {w : World} (v : T) {Q : Post (Atomic T)}
    (hQ : ∀ w', w'.WeakCounter w.weak.locs.length v →
      World.WeakStep w.weak.locs.length w w' → Q.ok ⟨w.weak.locs.length⟩ w') :
    wp (new v) Q w := by
  simp only [new, access, wp_bind, wp_draw, Post.bind_ok, World.draw]
  erw [wp_op]
  simp only [World.exec, World.weakStep, WeakAccess.run, WeakAccess.toOp, WeakAccess.prep]
  simp only [Op.step, Op.stepAt, Mem.loc, List.length_singleton, List.getElem?_cons_zero,
    Option.getD_some, List.length_append, List.getElem?_append_right (Nat.le_refl _),
    Nat.sub_self, Nat.lt_succ_self, decide_true, Option.isNone_none, Bool.and_self, ite_true,
    Post.bind_ok, Int.toNat_natCast, wp_pure]
  -- The new location: one message of v, unglued, in the weak mode, made by event next.
  refine hQ _ ?_ ⟨⟨_, _, rfl⟩, ?_, rfl⟩
  · refine ⟨⟨[⟨Cell.enc v, w.weak.next, (w.views.get []).cur.join [w.weak.next], false, []⟩],
        false, w.weak.next, [], []⟩,
      ?_, ⟨rfl, by simp, fun i hi => by simp at hi, rfl⟩, rfl, ?_⟩
    · simp [Mem.loc]
    · simp [racy, badAccess, TView.add, View.join, View.hasAll, Views.get_set_self]
  · intro y hy
    simp only [Mem.loc, List.getElem?_set_ne (Ne.symm hy)]
    rcases Nat.lt_or_ge y w.weak.locs.length with h | h
    · rw [List.getElem?_append_left h]
    · rw [List.getElem?_eq_none (by simp; omega), List.getElem?_eq_none (by omega)]

end Commonware.Sync.Weak

/-! ## Code without weak effects keeps the weak memory

An effect other than `Eff.weak` writes neither the weak memory nor the views of the tasks
(`exec_sameWeak`). So every footprint without weak effects keeps both (`stable_sameWeak`), and
with them every fact that reads only these two parts, such as a weak counter
(`stable_weakCounter`). Code proved `Within` such a footprint carries a counter premise to
every world it stops in, by `wp_and_within`. -/

namespace World

open Commonware

theorem completeAt_sameWeak (w : World) (i : Nat) (fate : Option Nat) :
    (w.completeAt i fate).weak = w.weak ∧ (w.completeAt i fate).views = w.views := by
  unfold completeAt
  split <;> exact ⟨rfl, rfl⟩

theorem background_sameWeak (allow : Pending → Bool) (budget : Nat) (w : World) :
    (w.background allow budget).weak = w.weak ∧ (w.background allow budget).views = w.views := by
  induction budget generalizing w with
  | zero => exact ⟨rfl, rfl⟩
  | succ n ih =>
    unfold background
    simp only
    split
    · exact ⟨rfl, rfl⟩
    · split
      · exact ⟨rfl, rfl⟩
      · rw [(ih _).1, (ih _).2, (completeAt_sameWeak _ _ _).1, (completeAt_sameWeak _ _ _).2]
        exact ⟨rfl, rfl⟩

theorem completeNow_sameWeak (w : World) (t : Nat) (fate : Option Nat) :
    (w.completeNow t fate).weak = w.weak ∧ (w.completeNow t fate).views = w.views := by
  unfold completeNow
  split
  · exact completeAt_sameWeak _ _ _
  · exact ⟨rfl, rfl⟩

theorem drain_sameWeak (sel : Pending → Bool) (w : World) :
    (w.drain sel).weak = w.weak ∧ (w.drain sel).views = w.views := by
  unfold drain
  generalize w.pending.filter sel = l
  induction l generalizing w with
  | nil => exact ⟨rfl, rfl⟩
  | cons q rest ih =>
    rw [List.foldl_cons, (ih _).1, (ih _).2]
    exact completeNow_sameWeak _ _ _

theorem completeTicket_sameWeak (w : World) (t : Nat) (fate : Option Nat) :
    (w.completeTicket t fate).weak = w.weak ∧ (w.completeTicket t fate).views = w.views := by
  unfold completeTicket
  split
  · exact ⟨rfl, rfl⟩
  · rw [(completeNow_sameWeak _ _ _).1, (completeNow_sameWeak _ _ _).2, (drain_sameWeak _ _).1,
      (drain_sameWeak _ _).2]
    exact background_sameWeak _ _ _

/-- An effect that is not a weak effect leaves the weak memory and the views as they are. -/
theorem exec_sameWeak {w w' : World} {e : Eff} (he : ¬ e.IsWeak) {r : e.Resp}
    (h : w.exec e = .next r w') : w'.weak = w.weak ∧ w'.views = w.views := by
  cases e with
  | draw => simp only [exec, Exec.next.injEq] at h; rw [← h.2]; exact ⟨rfl, rfl⟩
  | emit ev => simp only [exec, Exec.next.injEq] at h; rw [← h.2]; exact ⟨rfl, rfl⟩
  | issue q =>
    simp only [exec, Exec.next.injEq] at h
    rw [← h.2]
    split
    · rw [(completeAt_sameWeak _ _ _).1, (completeAt_sameWeak _ _ _).2]
      exact background_sameWeak _ _ w
    · exact background_sameWeak _ _ w
  | wait t =>
    simp only [exec] at h
    split at h
    · exact absurd h (by simp)
    · split at h
      · simp only [Exec.next.injEq] at h
        rw [← h.2, (completeTicket_sameWeak _ _ _).1, (completeTicket_sameWeak _ _ _).2]
        exact ⟨(background_sameWeak _ _ w).1, (background_sameWeak _ _ w).2⟩
      · exact absurd h (by simp)
  | poll t =>
    simp only [exec, Exec.next.injEq] at h
    rw [← h.2]
    exact background_sameWeak _ _ w
  | cell c =>
    simp only [exec] at h
    split at h
    · simp only [Exec.next.injEq] at h; rw [← h.2]; exact ⟨rfl, rfl⟩
    · exact absurd h (by simp)
  | yield =>
    simp only [exec] at h
    split at h
    · exact absurd h (by simp)
    · simp only [Exec.next.injEq] at h; rw [← h.2]; exact ⟨rfl, rfl⟩
  | task op => rcases exec_task_next h with rfl | rfl <;> exact ⟨rfl, rfl⟩
  | tls key put => obtain ⟨_, rfl⟩ := exec_tls_next h; exact ⟨rfl, rfl⟩
  | weak p op => exact absurd trivial he

/-- The process dies only at a wait or a yield, which write no weak memory and no view. -/
theorem exec_crash_sameWeak {w w' : World} {e : Eff} (h : w.exec e = .crash w') :
    w'.weak = w.weak ∧ w'.views = w.views := by
  cases e with
  | wait t =>
    simp only [exec] at h
    split at h
    · simp only [Exec.crash.injEq] at h
      rw [← h]
      exact background_sameWeak _ _ w
    · split at h <;> exact absurd h (by simp)
  | yield =>
    simp only [exec] at h
    split at h
    · simp only [Exec.crash.injEq] at h; rw [← h]; exact ⟨rfl, rfl⟩
    · exact absurd h (by simp)
  | task op => rw [exec_task_crash h]; exact ⟨rfl, rfl⟩
  | tls key put => exact absurd h (exec_tls_ne_crash _ _ _ _)
  | cell c =>
    simp only [exec] at h
    split at h <;> exact absurd h (by simp)
  | _ => simp [exec] at h

/-- Every footprint without weak effects keeps the weak memory and the views. -/
theorem stable_sameWeak {A : Eff → Prop} (hA : ∀ e, A e → ¬ e.IsWeak)
    (m : Weak.Mem Val) (vs : Weak.Views) :
    World.Stable A (fun w => w.weak = m ∧ w.views = vs) :=
  ⟨fun e he _ _ _ hw hx => by
      rw [(exec_sameWeak (hA e he) hx).1, (exec_sameWeak (hA e he) hx).2]; exact hw,
    fun _ _ _ _ hw hx => by
      rw [(exec_crash_sameWeak hx).1, (exec_crash_sameWeak hx).2]; exact hw⟩

/-- Every footprint without weak effects keeps a weak counter. -/
theorem stable_weakCounter {T : Type} [Cell T] {A : Eff → Prop} (hA : ∀ e, A e → ¬ e.IsWeak)
    (id : Nat) (x : T) : World.Stable A (fun w => w.WeakCounter id x) :=
  ⟨fun e he _ _ _ hw hx =>
      hw.congr (exec_sameWeak (hA e he) hx).1 (exec_sameWeak (hA e he) hx).2,
    fun _ _ _ _ hw hx => hw.congr (exec_crash_sameWeak hx).1 (exec_crash_sameWeak hx).2⟩

/-- Code within a footprint without weak effects keeps a weak counter: to prove a
postcondition it is enough to prove it at the returns where the counter is as before. -/
theorem wp_weakCounter {α T : Type} [Cell T] {A : Eff → Prop} (hA : ∀ e, A e → ¬ e.IsWeak)
    {m : M α} (hm : m.Within A) {w : World} {id : Nat} {x : T} (hw : w.WeakCounter id x)
    {Q : Post α}
    (h : wp m { ok := fun a w' => w'.WeakCounter id x → Q.ok a w', panic := Q.panic,
                crash := Q.crash, div := Q.div } w) :
    wp m Q w :=
  wp_mono (wp_and_within (stable_weakCounter hA id x) hm hw h)
    (fun _ _ h' => h'.1 h'.2) (fun h' => h') (fun _ h' => h'.1) (fun h' => h')

end World
