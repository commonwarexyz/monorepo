import Commonware.Std.ArcLaws
import Commonware.Core.RawConcCheck

/-!
# A counted `Arc` among tasks: the count from the counting layer

The laws of `Arc::clone` and `Drop for Arc` in the rely-guarantee judgment, with the rely
and guarantee of the counting layer (Core/RawConcRep.lean). Each strong reference is an
`H.arc` entry of the task that holds it, and `Live` keeps every count equal to its entries.
So "the count stays at least the references this task holds", the rely that Std/CountRG.lean and
Std/ArcLaws.lean take as a premise, is a theorem here (`refs_stable`, `countAtLeast_of_refs`).

```text
 Refs D i c k s       Live, and task i holds at least k references of the Arc with count cell c
 WeakRefs D i c k s   Refs, and task i holds a Weak of c
 Dead D c s           Live, no task holds a reference of c, and the cell exists
 refs_stable          Refs survives every step of a task outside the team of i
 dead_of_step         Dead survives every step of every task: no reference comes back, so the
                      content, dropped at the release that took the count to 0, is never reached
 rgAt_clone_tasks     Arc::clone: one more reference for i
 rgAt_drop_tasks      Drop for Arc: one less, and the content's drop runs from Dead
 rgAt_upgrade_tasks   Weak::upgrade: std's loop under contention, none or one more reference
```

Each law takes its guarantee step as a premise `hG`: the step on the count cell, with the
ghost update of the operation, is a step of the team. The checks at the end decide it on
concrete states of Core/RawConcCheck.lean.
-/

namespace Commonware.Std.Arc

open Commonware Commonware.Sync Commonware.Raw Commonware.Raw.Rep

variable {D : Decoders} {L : List H}

/-- Task `i` holds at least `k` references of the `Arc` whose count cell is `c`, and the
counting layer holds. -/
def Refs (D : Decoders) (i : Nat) (c : Atomic Usize) (k : Nat) (s : GWorld Ghost) : Prop :=
  Live D s ∧ k ≤ s.2.held.count (i, .arc c)

/-- No task holds a reference of the `Arc` whose count cell is `c`, and the cell exists. -/
def Dead (D : Decoders) (c : Atomic Usize) (s : GWorld Ghost) : Prop :=
  Live D s ∧ arcRefs (s.2.held ++ s.2.over) c = 0 ∧ c.id < (cellsOf s.1).cells.length

/-! ## What the layer gives -/

/-- A step of another task keeps every entry of task `i`, with its multiplicity. -/
theorem count_held_of_step {j i : Nat} {x : H} {s s' : GWorld Ghost}
    (hst : TaskStep D L j s s') (hl : Live D s) (hij : i ≠ j) :
    s.2.held.count (i, x) ≤ s'.2.held.count (i, x) := by
  obtain ⟨-, -, -, -, -, ⟨sent, hf, -⟩, -⟩ := hst hl
  have hp : (fun e : Nat × H => e.1 != j) (i, x) = true := by simpa using hij
  have hc := fun l => List.count_filter (p := fun e : Nat × H => e.1 != j) (a := (i, x)) (l := l) hp
  have h1 := congrArg (List.count (i, x)) hf
  rw [hc, List.count_append, hc] at h1
  have h2 : (s'.2.held.filter fun e => e.1 != j).count (i, x) ≤ s'.2.held.count (i, x) :=
    (List.filter_sublist).count_le _
  rw [hc] at h2
  omega

theorem refs_stable {T : List Nat} {i : Nat} (hi : i ∈ T) (c : Atomic Usize) (k : Nat) :
    GStable (TaskRely D L T) (Refs D i c k) := by
  intro s s' ⟨hl, hk⟩ ⟨j, hj, hst⟩
  have hij : i ≠ j := fun h => hj (h ▸ hi)
  exact ⟨(hst hl).1, Nat.le_trans hk (count_held_of_step hst hl hij)⟩

theorem dead_of_step {j : Nat} {s s' : GWorld Ghost} {c : Atomic Usize}
    (hst : TaskStep D L j s s') (hd : Dead D c s) : Dead D c s' := by
  obtain ⟨hl, h0, hlt⟩ := hd
  obtain ⟨hl', hlen, -, -, -, -, -, -, -, -, -, -, -, -, harc, -⟩ := hst hl
  refine ⟨hl', ?_, Nat.lt_of_lt_of_le hlt hlen⟩
  apply Nat.eq_zero_of_not_pos
  intro hpos
  rcases harc c (by omega) with h | h <;> omega

theorem dead_stable (T : List Nat) (c : Atomic Usize) : GStable (TaskRely D L T) (Dead D c) :=
  fun _ _ hd ⟨_, _, hst⟩ => dead_of_step hst hd

/-- A task's reference taken past the limit stays while the layer holds. -/
theorem overBy_stable (T : List Nat) (i : Nat) :
    GStable (TaskRely D L T) (fun s => Live D s ∧ OverBy i s) := by
  intro s s' ⟨hl, h, hh⟩ ⟨_, _, hst⟩
  obtain ⟨hl', -, -, hover, -⟩ := hst hl
  exact ⟨hl', h, hover _ hh⟩

theorem enc_of_dec_usize {v : Val} {n : Usize} (h : Cell.dec (T := Usize) v = some n) :
    v = Cell.enc n := by
  rw [IntCell.enc_eq]
  match v, h with
  | .int i, h =>
    have h' : (if RInt.InRange Usize i then some (RInt.ofInt i) else none) = some n := h
    by_cases hr : RInt.InRange Usize i
    · simp only [hr, ↓reduceIte, Option.some.injEq] at h'
      subst h'
      rw [RInt.toInt_ofInt_of_inRange hr]
    · simp only [hr, ↓reduceIte] at h'
      cases h'
  | .unit, h => exact absurd h (by intro h; cases h)
  | .pair _ _, h => exact absurd h (by intro h; cases h)

theorem holds_of_countAt {w : World} {c : Atomic Usize} {m : Nat} (h : countAt w c = some m) :
    ∃ (n : Usize) (l : LockState), w.Holds c.id n l ∧ n.val.toNat = m := by
  unfold countAt cellAs at h
  cases hc : w.cells[c.id]? with
  | none => simp [hc] at h
  | some slot =>
    rw [hc] at h
    obtain ⟨v, lk⟩ := slot
    cases hd : Cell.dec (T := Usize) v with
    | none => simp [hd] at h
    | some n =>
      simp only [Option.bind_some, hd, Option.map_some, Option.some.injEq] at h
      exact ⟨n, lk, by rw [World.Holds, hc, ← enc_of_dec_usize hd], h⟩

theorem count_le_arcRefs (l : List (Nat × H)) (i : Nat) (c : Atomic Usize) :
    l.count (i, .arc c) ≤ arcRefs l c := by
  unfold arcRefs
  rw [List.count, ← List.countP_eq_length_filter]
  exact List.countP_mono_left fun x _ hx => by simp_all

/-- The entry of `c` in `arcsOk`: the count of every `Arc` that some entry names. -/
theorem countAt_of_live {s : GWorld Ghost} {c : Atomic Usize} (hl : Live D s)
    (he : ∃ e ∈ s.2.held ++ s.2.over, e.2 = .arc c) :
    countAt (cellsOf s.1) c = some (arcRefs (s.2.held ++ s.2.over) c) ∧
      arcRefs s.2.held c ≤ isizeMax + 1 := by
  obtain ⟨e, he, hec⟩ := he
  have := List.all_eq_true.mp (Bool.and_eq_true_iff.mp hl.2.1).1 e he
  rw [hec] at this
  simpa using this

/-- What `Refs` tells about the cell: it holds a count of at least `k`. -/
theorem countAtLeast_of_refs {i k : Nat} {c : Atomic Usize} {s : GWorld Ghost} (hk : 1 ≤ k)
    (h : Refs D i c k s) : Count.CountAtLeast c k s := by
  obtain ⟨hl, hc⟩ := h
  have hmem : (i, H.arc c) ∈ s.2.held := List.count_pos_iff.mp (by omega)
  obtain ⟨hm, -⟩ := countAt_of_live hl ⟨_, List.mem_append_left _ hmem, rfl⟩
  obtain ⟨n, l, hh, hn⟩ := holds_of_countAt hm
  refine ⟨n, l, hh, ?_⟩
  have h1 := count_le_arcRefs s.2.held i c
  have h2 : arcRefs s.2.held c ≤ arcRefs (s.2.held ++ s.2.over) c := by
    unfold arcRefs
    simp only [List.filter_append, List.length_append]
    omega
  omega

/-! ## Clone and drop among tasks -/

section laws

variable {T : Type} {Tm : List Nat} {i k : Nat}

/-- The ghost state after task `i` adds one to count `c` from `n`: one more reference held,
or, when `n` is past the limit and the clone aborts next, one reference past the limit. -/
def retainGhost (i : Nat) (c : Atomic Usize) (g : Ghost) (n : Usize) : Ghost :=
  if n.val.toNat ≤ isizeMax then { g with held := g.held ++ [(i, .arc c)] }
  else { g with over := g.over ++ [(i, .arc c)] }

/-- The ghost state after task `i` gives up one reference of `c`. -/
def releaseGhost (i : Nat) (c : Atomic Usize) (g : Ghost) (_ : Usize) : Ghost :=
  { g with held := g.held.erase (i, .arc c) }

/-- What task `i` knows after the step of a retain that found `old`. -/
def RetainPost (D : Decoders) (i : Nat) (c : Atomic Usize) (k : Nat) (old : Usize)
    (s : GWorld Ghost) : Prop :=
  k ≤ old.val.toNat ∧ (old.val.toNat ≤ isizeMax → Refs D i c (k + 1) s) ∧
    (isizeMax < old.val.toNat → Live D s ∧ OverBy i s)

/-- What task `i` knows after the step of a release that found `old`. -/
def ReleasePost (D : Decoders) (i : Nat) (c : Atomic Usize) (k : Nat) (old : Usize)
    (s : GWorld Ghost) : Prop :=
  k ≤ old.val.toNat ∧ Refs D i c (k - 1) s ∧ (old.val.toNat = 1 → Dead D c s)

theorem arcRefs_eq_countP (l : List (Nat × H)) (c : Atomic Usize) :
    arcRefs l c = l.countP (fun e => e.2 == .arc c) := List.countP_eq_length_filter.symm

theorem arcRefs_erase {l m : List (Nat × H)} {x : Nat × H} {c : Atomic Usize} (hx : x ∈ l)
    (hxc : x.2 = .arc c) : arcRefs (l.erase x ++ m) c + 1 = arcRefs (l ++ m) c := by
  rw [arcRefs_eq_countP, arcRefs_eq_countP]
  have hp : (l ++ m).Perm (x :: (l.erase x ++ m)) := (List.perm_cons_erase hx).append_right m
  rw [hp.countP_eq, List.countP_cons]
  simp [hxc]

theorem countAt_of_holds {w : World} {c : Atomic Usize} {n : Usize} {l : LockState}
    (h : w.Holds c.id n l) : countAt (cellsOf w) c = some n.val.toNat := by
  simp only [countAt, cellAs, cellsOf]
  rw [show w.cells[c.id]? = _ from h]
  simp

theorem lt_of_holds {w : World} {c : Atomic Usize} {n : Usize} {l : LockState}
    (h : w.Holds c.id n l) : c.id < w.cells.length := by
  rcases Nat.lt_or_ge c.id w.cells.length with hc | hc
  · exact hc
  · have h' : w.cells[c.id]? = _ := h
    rw [List.getElem?_eq_none hc] at h'
    cases h'

/--
`Count.retain` (the step of `Arc::clone`) by task `i` of team `Tm` while other tasks run.
Task `i` holds `k >= 1` references, and the layer gives the rest.
- Premise `hG`: the step on the count cell, with the reference added to the ghost state, is a
  step of the team.
- ok: `i` holds one more reference (`Refs D i c (k + 1)`).
- crash: the abort of a count past `isize::MAX`, with the reference past the limit in `over`.
- panic: never. ub: never, since the count is at least `k`. divergence: never (one step).
-/
theorem rgAt_retain_tasks (c : Atomic Usize) (hi : i ∈ Tm) (hk : 1 ≤ k) (n₀ : Nat)
    (hG : ∀ w g n l, Refs D i c k (w, g) → w.Holds c.id n l →
      TaskGuar D L Tm (w, g) (w.setCell c.id ⟨Cell.enc (Count.up n), l⟩, retainGhost i c g n)) :
    (Count.retain c).RGAt n₀ (TaskRely D L Tm) (TaskGuar D L Tm) (Refs D i c k)
      { ok := fun _ s => Refs D i c (k + 1) s, crash := fun s => Live D s ∧ OverBy i s } := by
  have hA : ∀ old, GStable (TaskRely D L Tm) (RetainPost D i c k old) :=
    fun old s s' ⟨h1, h2, h3⟩ hr =>
      ⟨h1, fun h => refs_stable hi c (k + 1) s s' (h2 h) hr,
        fun h => overBy_stable Tm i s s' (h3 h) hr⟩
  have hf := Count.rgAt_updG (c := c) (Count.apply_add · ⟨1⟩) (RetainPost D i c k) n₀
    (retainGhost i c) (fun s h => let ⟨n, l, hh, _⟩ := countAtLeast_of_refs hk h; ⟨n, l, hh⟩)
    (refs_stable hi c k) hA
    (fun w g n l hp hh => by
      have hgs := hG w g n l hp hh
      have ⟨j, _, hst⟩ := hgs
      have hl' := (hst hp.1).1
      obtain ⟨n', l', h', hk'⟩ := countAtLeast_of_refs hk hp
      obtain ⟨rfl, rfl⟩ := hh.unique h'
      have hc := hp.2
      refine ⟨hgs, hk', fun hle => ⟨hl', ?_⟩, fun hlt => ⟨hl', .arc c, ?_⟩⟩
      · simp only [retainGhost, hle, ↓reduceIte, List.count_append]
        simp only at hc
        simp
        omega
      · simp [retainGhost, show ¬ n.val.toNat ≤ isizeMax by omega])
  refine M.RGAt.bind hf (fun old P' hs hP' => ?_) (fun h => h.elim) (fun _ h => h.elim)
    (fun h => h.elim)
  by_cases h0 : old.val.toNat = 0
  · simp only [h0, ite_true]
    exact Count.rgAt_ub n₀ fun s hs' => by have := (hP' s hs').1; omega
  · simp only [h0, ite_false]
    by_cases h1 : old.val.toNat > isizeMax
    · simp only [h1, ite_true]
      exact Count.rgAt_abort n₀ hs fun s h => (hP' s h).2.2 h1
    · simp only [h1, ite_false]
      exact M.rgAt_pure () hs fun s h => (hP' s h).2.1 (by omega)

/--
`Arc::clone` by task `i` of team `Tm` while other tasks run: one more reference for `i`.
- Premises: `i` holds `k >= 1` references of `a`, and `hG` as in `rgAt_retain_tasks`.
- ok: the same `Arc`, and `i` holds `k + 1` references.
- crash: the abort past `isize::MAX`, with the reference past the limit in `over`.
- panic, ub, divergence: never.
-/
theorem rgAt_clone_tasks (a : Arc T) (hi : i ∈ Tm) (hk : 1 ≤ k) (n₀ : Nat)
    (hG : ∀ w g n l, Refs D i a.strong k (w, g) → w.Holds a.strong.id n l →
      TaskGuar D L Tm (w, g)
        (w.setCell a.strong.id ⟨Cell.enc (Count.up n), l⟩, retainGhost i a.strong g n)) :
    a.clone.RGAt n₀ (TaskRely D L Tm) (TaskGuar D L Tm) (Refs D i a.strong k)
      { ok := fun r s => r = a ∧ Refs D i a.strong (k + 1) s,
        crash := fun s => Live D s ∧ OverBy i s } :=
  M.RGAt.bind (rgAt_retain_tasks a.strong hi hk n₀ hG)
    (fun _ _ hs hP' => M.rgAt_pure a hs fun s h => ⟨rfl, hP' s h⟩)
    (fun h => h.elim) (fun _ h => h) (fun h => h.elim)

/--
`Count.release` (the step of `Drop for Arc`) by task `i` of team `Tm` while other tasks run.
- Premises: `i` holds `k >= 1` references, and `hG`: the step on the count cell, with one
  reference of `i` removed from the ghost state, is a step of the team.
- ok b: `i` holds `k - 1` references, and when `b` (the count went from 1 to 0) the `Arc` is
  dead: no task holds a reference, now or after any later step.
- panic, crash, divergence: never. ub: never, since the count is at least `k`.
-/
theorem rgAt_release_tasks (c : Atomic Usize) (hi : i ∈ Tm) (hk : 1 ≤ k) (n₀ : Nat)
    (hG : ∀ w g n l, Refs D i c k (w, g) → w.Holds c.id n l →
      TaskGuar D L Tm (w, g) (w.setCell c.id ⟨Cell.enc (Count.down n), l⟩, releaseGhost i c g n)) :
    (Count.release c).RGAt n₀ (TaskRely D L Tm) (TaskGuar D L Tm) (Refs D i c k)
      { ok := fun b s => Refs D i c (k - 1) s ∧ (b = true → Dead D c s) } := by
  have hA : ∀ old, GStable (TaskRely D L Tm) (ReleasePost D i c k old) :=
    fun old s s' ⟨h1, h2, h3⟩ hr =>
      ⟨h1, refs_stable hi c (k - 1) s s' h2 hr, fun h => dead_stable Tm c s s' (h3 h) hr⟩
  have hf := Count.rgAt_updG (c := c) (Count.apply_sub · ⟨1⟩) (ReleasePost D i c k) n₀
    (releaseGhost i c) (fun s h => let ⟨n, l, hh, _⟩ := countAtLeast_of_refs hk h; ⟨n, l, hh⟩)
    (refs_stable hi c k) hA
    (fun w g n l hp hh => by
      have hgs := hG w g n l hp hh
      have ⟨j, _, hst⟩ := hgs
      have hl' := (hst hp.1).1
      obtain ⟨n', l', h', hk'⟩ := countAtLeast_of_refs hk hp
      obtain ⟨rfl, rfl⟩ := hh.unique h'
      have hc := hp.2
      simp only at hc
      have hmem : (i, H.arc c) ∈ g.held := List.count_pos_iff.mp (by omega)
      refine ⟨hgs, hk', ⟨hl', ?_⟩, fun h1 => ⟨hl', ?_, ?_⟩⟩
      · simp only [releaseGhost, List.count_erase_self]
        omega
      · obtain ⟨hm, -⟩ := countAt_of_live hp.1 ⟨_, List.mem_append_left _ hmem, rfl⟩
        rw [countAt_of_holds hh, h1] at hm
        have := arcRefs_erase (m := g.over) hmem rfl
        simp only [releaseGhost]
        simp only [Option.some.injEq] at hm
        omega
      · simp only [cellsOf, World.setCell, List.length_set]
        exact lt_of_holds hh)
  refine M.RGAt.bind hf (fun old P' hs hP' => ?_) (fun h => h.elim) (fun _ h => h.elim)
    (fun h => h.elim)
  by_cases h0 : old.val.toNat = 0
  · simp only [h0, ite_true]
    exact Count.rgAt_ub n₀ fun s hs' => by have := (hP' s hs').1; omega
  · simp only [h0, ite_false]
    exact M.rgAt_pure _ hs fun s h => ⟨(hP' s h).2.1, fun hb => (hP' s h).2.2 (by simpa using hb)⟩

/--
`Drop for Arc` by task `i` of team `Tm` while other tasks run. The content's drop runs only at
the release that took the count from 1 to 0, and from then on no task holds a reference.
- Premises: `i` holds `k >= 1` references of `a`, `hG` as in `rgAt_release_tasks`, and the
  content's drop satisfies `Q` from a state where the `Arc` is dead.
- ok: `i` holds `k - 1` references, or what the content's drop returns.
- panic, crash, divergence: those of the content's drop. ub: never from the count.
-/
theorem rgAt_drop_tasks [core.marker.Destruct T] (a : Arc T) (hi : i ∈ Tm) (hk : 1 ≤ k) (n₀ : Nat)
    (hG : ∀ w g n l, Refs D i a.strong k (w, g) → w.Holds a.strong.id n l →
      TaskGuar D L Tm (w, g)
        (w.setCell a.strong.id ⟨Cell.enc (Count.down n), l⟩, releaseGhost i a.strong g n))
    (Q : GPost Ghost Unit) (hok : ∀ s, Refs D i a.strong (k - 1) s → Q.ok () s)
    (hlast : (core.mem.drop_glue a.val).RGAt n₀ (TaskRely D L Tm) (TaskGuar D L Tm)
      (Dead D a.strong) Q) :
    a.drop.RGAt n₀ (TaskRely D L Tm) (TaskGuar D L Tm) (Refs D i a.strong k) Q := by
  refine M.RGAt.bind (rgAt_release_tasks a.strong hi hk n₀ hG) (fun b P' hs hP' => ?_)
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  cases b
  · exact M.rgAt_pure () hs fun s h => hok s (hP' s h).1
  · exact fun m hm => (hlast m hm).pre hs fun s h => (hP' s h).2 rfl

end laws

/-! ## Upgrade among tasks -/

section upgrade

variable {T : Type} {Tm : List Nat} {i k : Nat}

/-- Task `i` holds a `Weak` of the `Arc` whose count cell is `c`, and at least `k` of its
references. -/
def WeakRefs (D : Decoders) (i : Nat) (c : Atomic Usize) (k : Nat) (s : GWorld Ghost) : Prop :=
  Refs D i c k s ∧ (i, .weak c) ∈ s.2.held

theorem weakRefs_stable (hi : i ∈ Tm) (c : Atomic Usize) (k : Nat) :
    GStable (TaskRely D L Tm) (WeakRefs D i c k) := by
  intro s s' ⟨hr, hw⟩ hrel
  have ⟨j, hj, hst⟩ := hrel
  have hij : i ≠ j := fun h => hj (h ▸ hi)
  exact ⟨refs_stable hi c k s s' hr hrel, mem_held_of_step hst hr.1 hw hij⟩

/-- The ghost state after task `i` gains a reference of `c` by `Weak::upgrade`. -/
def upgradeGhost (i : Nat) (c : Atomic Usize) (g : Ghost) : Ghost :=
  { g with held := g.held ++ [(i, .arc c)] }

/-- The count of an `Arc` that a `Weak` of a task names. -/
theorem countAt_of_weak {s : GWorld Ghost} {c : Atomic Usize} (hl : Live D s)
    (he : (i, H.weak c) ∈ s.2.held) :
    countAt (cellsOf s.1) c = some (arcRefs (s.2.held ++ s.2.over) c) := by
  have := List.all_eq_true.mp (Bool.and_eq_true_iff.mp hl.2.1).1 (i, .weak c)
    (List.mem_append_left _ he)
  simpa using this

/-- A scheduling draw while other tasks run changes nothing that an assertion reads. -/
theorem rgAt_draw {γ : Type} {R G : GRel γ} (iR : Idle R) (iG : Idle G) {P : GWorld γ → Prop}
    (hs : GStable R P) (n₀ : Nat) : M.draw.RGAt n₀ R G P { ok := fun _ s => P s } := by
  intro m _
  refine .op _ _ (fun _ s => P s) hs ?_ ?_ ?_ ?_ ?_
  · intro w g r w' hp hst
    obtain ⟨-, rfl⟩ := Eff.step_draw hst
    exact ⟨g, iG.2.1 w g, hs _ _ hp (iR.2.1 w g)⟩
  · intro h; cases h
  · intro w g w' _ hc; simp [World.exec] at hc
  · intro w g _ hh; simp [World.exec] at hh
  · exact fun r => .ret r hs fun _ h => h

/-- A read of an atomic while other tasks run: it changes nothing. A value that is no encoding
panics. -/
theorem rgAt_load {γ : Type} {R G : GRel γ} {U : Type} [Cell U] (a : Atomic U) (iG : Idle G)
    {P : GWorld γ → Prop} (hs : GStable R P) (n₀ : Nat) :
    a.load.RGAt n₀ R G P { ok := fun _ s => P s, panic := True } := by
  intro m _
  refine .op _ _ (fun _ s => P s) hs ?_ ?_ ?_ ?_ ?_
  · intro w g r w' hp hst
    rcases hst with hst | hst
    · obtain ⟨cs, h1, rfl⟩ := World.exec_cell_next hst
      simp only [CellOp.step, Option.some.injEq, Prod.mk.injEq] at h1
      obtain ⟨-, rfl⟩ := h1
      exact ⟨g, iG.1 _, hp⟩
    · cases hst
  · intro h; cases h
  · intro w g w' _ hc; exact absurd hc Count.exec_cell_ne_crash
  · intro w g _ hh
    rw [World.exec_cell_of_step (show CellOp.step (.get a.id) w.cells = some _ from rfl)] at hh
    cases hh
  · intro r
    cases r with
    | none => exact .panic hs fun _ _ => trivial
    | some v =>
      cases hd : Cell.dec (T := U) v with
      | none =>
        have : (decode (T := U) (some v)).tree m = .panic := by simp [decode, hd]
        show Prog.RG R G _ (fun s => P s) ((decode (T := U) (some v)).tree m)
        rw [this]
        exact .panic hs fun _ _ => trivial
      | some x =>
        have : (decode (T := U) (some v)).tree m = .ret x := by simp [decode, hd]
        show Prog.RG R G _ (fun s => P s) ((decode (T := U) (some v)).tree m)
        rw [this]
        exact .ret x hs fun _ h => h

/-- What task `i` knows after the compare-exchange step that found `m` where it expected `n`. -/
def CasPost (D : Decoders) (i : Nat) (c : Atomic Usize) (k : Nat) (n : Usize)
    (r : Option Val) (s : GWorld Ghost) : Prop :=
  ∃ m : Usize, r = some (Cell.enc m) ∧ (m = n → WeakRefs D i c (k + 1) s) ∧
    (m ≠ n → WeakRefs D i c k s)

/--
The compare-exchange of `Weak::upgrade` by task `i`, from `n` to one more, while other tasks
run. It succeeds exactly when the count is still `n`.
- Premises: `i` holds a `Weak` and `k` references, `0 < n <= isize::MAX`, and `hG`: the
  successful step, with the new reference in the ghost state, is a step of the team.
- ok: `Ok`, and `i` holds `k + 1` references, or `Err`, and nothing changed for `i`.
- panic, crash, ub, divergence: never.
-/
theorem rgAt_cas_up (c : Atomic Usize) (n : Usize) (hi : i ∈ Tm) (hn0 : 0 < n.val.toNat)
    (hn : n.val.toNat ≤ isizeMax) (n₀ : Nat)
    (hG : ∀ w g l, WeakRefs D i c k (w, g) → w.Holds c.id n l → 0 < n.val.toNat →
      n.val.toNat ≤ isizeMax →
      TaskGuar D L Tm (w, g) (w.setCell c.id ⟨Cell.enc (Count.up n), l⟩, upgradeGhost i c g)) :
    (c.compare_exchange n (Count.up n)).RGAt n₀ (TaskRely D L Tm) (TaskGuar D L Tm)
      (WeakRefs D i c k)
      { ok := fun r s => match r with
          | .Ok _ => WeakRefs D i c (k + 1) s
          | .Err _ => WeakRefs D i c k s } := by
  have hPk : ∀ r, GStable (TaskRely D L Tm) (CasPost D i c k n r) :=
    fun r s s' ⟨m, h1, h2, h3⟩ hr =>
      ⟨m, h1, fun h => weakRefs_stable hi c (k + 1) s s' (h2 h) hr,
        fun h => weakRefs_stable hi c k s s' (h3 h) hr⟩
  have hcell : (M.cell (.upd c.id (.cas (Cell.enc n) (Cell.enc (Count.up n))))).RGAt n₀
      (TaskRely D L Tm) (TaskGuar D L Tm) (WeakRefs D i c k)
      { ok := CasPost D i c k n } := by
    intro m _
    refine .op _ _ (CasPost D i c k n) (weakRefs_stable hi c k) ?_ ?_ ?_ ?_ ?_
    · intro w g r w' hp hst
      obtain ⟨n', l, hh0, -⟩ := holds_of_countAt (countAt_of_weak hp.1.1 hp.2)
      have hh : w.Holds c.id n' l := hh0
      have hx := World.exec_upd hh
        (show (CellUpd.cas (Cell.enc n) (Cell.enc (Count.up n))).apply (Cell.enc n') =
          some (if Cell.enc n' = (Cell.enc n : Val) then Cell.enc (Count.up n) else Cell.enc n')
          from rfl)
      rcases hst with hst | hst
      · rw [hx] at hst
        cases hst
        by_cases hm : n' = n
        · subst hm
          simp only [ite_true]
          have hgs := hG w g l hp hh hn0 hn
          have ⟨j, _, hst⟩ := hgs
          have hl' := (hst hp.1.1).1
          refine ⟨upgradeGhost i c g, hgs, n', rfl, fun _ => ⟨⟨hl', ?_⟩, ?_⟩, fun h => absurd rfl h⟩
          · have := hp.1.2
            simp only [upgradeGhost, List.count_append]
            simp only at this
            simp
            omega
          · exact List.mem_append_left _ hp.2
        · have hne : (Cell.enc n' : Val) ≠ Cell.enc n := fun h => hm (Count.enc_usize_inj h)
          simp only [hne, ite_false]
          rw [World.setCell_self hh]
          exact ⟨g, (idle_guar D L hi).1 _, n', rfl, fun h => absurd h hm, fun _ => hp⟩
      · cases hst
    · intro h; cases h
    · intro w g w' _ hc; exact absurd hc Count.exec_cell_ne_crash
    · intro w g hp hh
      obtain ⟨n', l, hn0', -⟩ := holds_of_countAt (countAt_of_weak hp.1.1 hp.2)
      have hn' : w.Holds c.id n' l := hn0'
      rw [World.exec_upd hn'
        (show (CellUpd.cas (Cell.enc n) (Cell.enc (Count.up n))).apply (Cell.enc n') =
          some (if Cell.enc n' = (Cell.enc n : Val) then Cell.enc (Count.up n) else Cell.enc n')
          from rfl)] at hh
      cases hh
    · exact fun r => .ret r (hPk r) fun _ h => h
  refine M.RGAt.bind hcell (fun r P' hs hP' => ?_) (fun h => h.elim) (fun _ h => h.elim)
    (fun h => h.elim)
  by_cases hr : ∃ m : Usize, r = some (Cell.enc m)
  · obtain ⟨m, rfl⟩ := hr
    have hdec : decode (T := Usize) (some (Cell.enc m)) = pure m := by simp [decode]
    show (do
      let old ← decode (T := Usize) (some (Cell.enc m))
      if (Cell.enc m : Val) = Cell.enc n then pure (core.result.Result.Ok old)
      else pure (core.result.Result.Err old)).RGAt _ _ _ _ _
    rw [hdec]
    have hpost : ∀ s, P' s → (m = n → WeakRefs D i c (k + 1) s) ∧ (m ≠ n → WeakRefs D i c k s) :=
      fun s h => by
        obtain ⟨m', h1, h2, h3⟩ := hP' s h
        have := Count.enc_usize_inj (Option.some.inj h1)
        subst this
        exact ⟨h2, h3⟩
    by_cases hm : m = n
    · subst hm
      simp only [ite_true]
      exact M.RGAt.bind (M.rgAt_pure m hs (Q := { ok := fun _ s => P' s }) fun _ h => h)
        (fun x P'' hs'' hP'' => M.rgAt_pure _ hs'' fun s h => (hpost s (hP'' s h)).1 rfl)
        (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
    · have hne : (Cell.enc m : Val) ≠ Cell.enc n := fun h => hm (Count.enc_usize_inj h)
      simp only [hne, ite_false]
      exact M.RGAt.bind (M.rgAt_pure m hs (Q := { ok := fun _ s => P' s }) fun _ h => h)
        (fun x P'' hs'' hP'' => M.rgAt_pure _ hs'' fun s h => (hpost s (hP'' s h)).2 hm)
        (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  · exact fun _ _ => Prog.RG.of_false (fun s h => by
      obtain ⟨m, h1, -⟩ := hP' s h
      exact hr ⟨m, h1⟩) _

/--
`Weak::upgrade` by task `i` of team `Tm` while other tasks run: std's `fetch_update` loop
under contention. Every answer is sound for every interleaving: `some` gives `i` a new
reference of the same allocation, `none` changes nothing for `i`.
- Premises: `i` holds a `Weak` of `c` and `k` references, and `hG`: a successful
  compare-exchange from `0 < n <= isize::MAX`, with the new reference in the ghost state, is a
  step of the team.
- ok: `none` with nothing changed for `i`, or `some a` with `a` the `Arc` of `x` and `c` and
  `k + 1` references held by `i`.
- panic: allowed. std panics when the count is past `isize::MAX` (`checked_increment`), and a
  count cell that holds no count panics at the load. The theorem does not separate the two.
- crash, ub: never. divergence: allowed. Other tasks can change the count between every load
  and compare-exchange forever.
-/
theorem rgAt_upgrade_tasks (x : T) (c : Atomic Usize) (hi : i ∈ Tm) (n₀ : Nat)
    (hG : ∀ w g n l, WeakRefs D i c k (w, g) → w.Holds c.id n l → 0 < n.val.toNat →
      n.val.toNat ≤ isizeMax →
      TaskGuar D L Tm (w, g) (w.setCell c.id ⟨Cell.enc (Count.up n), l⟩, upgradeGhost i c g)) :
    (Arc.Weak.mk (some (x, c))).upgrade.RGAt n₀ (TaskRely D L Tm) (TaskGuar D L Tm)
      (WeakRefs D i c k)
      { ok := fun r s => match r with
          | none => WeakRefs D i c k s
          | some a => a = ⟨x, c⟩ ∧ WeakRefs D i c (k + 1) s,
        panic := True, div := True } := by
  have hs := weakRefs_stable (D := D) (L := L) hi c k
  show (rustLoop (Arc.upgradeTurn x c) ()).RGAt _ _ _ _ _
  · let Q : GPost Ghost (Option (Arc T)) :=
      { ok := fun r s => match r with
          | none => WeakRefs D i c k s
          | some a => a = ⟨x, c⟩ ∧ WeakRefs D i c (k + 1) s,
        panic := True, div := True }
    have hbody : (Arc.upgradeTurn x c ()).RGAt n₀ (TaskRely D L Tm) (TaskGuar D L Tm)
        (WeakRefs D i c k) (loopGPost Q fun _ => WeakRefs D i c k) := by
      refine M.RGAt.bind (rgAt_load c (idle_guar D L hi) hs n₀) (fun nv P'' hs'' hP'' => ?_)
        (fun _ => trivial) (fun _ h => h.elim) (fun h => h.elim)
      by_cases h0 : nv.val.toNat = 0
      · simp only [h0, ite_true]
        exact M.rgAt_pure _ hs'' fun s h => hP'' s h
      · simp only [h0, ite_false]
        by_cases h1 : nv.val.toNat > isizeMax
        · simp only [h1, ite_true]
          exact fun _ _ => .panic hs'' fun _ _ => trivial
        · simp only [h1, ite_false]
          have hcas := rgAt_cas_up (D := D) (L := L) (k := k) c nv hi (by omega) (by omega) n₀
            (fun w g l hp hh h0 h1 => hG w g nv l hp hh h0 h1)
          refine M.RGAt.bind (fun m hm => (hcas m hm).pre hs'' hP'')
            (fun res P3 hs3 hP3 => ?_) (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
          cases res with
          | Ok _ => exact M.rgAt_pure _ hs3 fun s h => ⟨rfl, hP3 s h⟩
          | Err _ => exact M.rgAt_pure _ hs3 fun s h => hP3 s h
    intro m hm
    exact (RG.loopGo m (fun _ => WeakRefs D i c k) (fun _ => hs) trivial
      (fun _ => hbody m hm) m ()).pre hs fun _ h => h

end upgrade

/-! ## The steps of `Arc` checked

`taskStepB` (Core/RawConcCheck.lean) on the worlds before and after one operation of Std/Arc.lean,
run from `World.init []`, with the ghost states before and after it. Each accepted step has a
rejected twin from the same state, so the accepted ones do not pass by a false `Live`.

```text
 check                 step of task j                                         taskStepB
 cloneHeld             Arc::clone of a held reference, one more reference     true
 cloneUncounted        the same, the ghost state unchanged                    false
 cloneForeign          Arc::clone by a task that holds nothing of the Arc     false
 cloneLent             the same through a lent Arc (the Arc inside an Arc)    true
 dropOne               Drop for Arc of one of two references                  true
 dropLast              Drop for Arc of the last reference                     true
 dropKept              the last drop, the reference kept in the ghost state   false
 upgradeSome           Weak::upgrade at count 1 by a task holding a Weak      true
 upgradeUncounted      the same, the new reference not in the ghost state     false
 upgradeZero           Weak::upgrade at count 0: none, nothing changes        true
 resurrect             a reference added at count 0 through a Weak            false
 downgrade             Arc::downgrade: a Weak of a held reference             true
 weakConjured          a Weak of an Arc the task does not reach               false
 overArc               a clone past the limit: the reference in over          true
```
-/

namespace Checks

open Commonware.Raw.ConcChecks Commonware.Raw.RepExamples

/-- An `Arc` of `()` whose count cell holds `n`. -/
def arcN (n : Nat) : M (Arc Unit) := do
  let c ← Atomic.new (usize n)
  pure ⟨(), c⟩

def cloneBy (j : Nat) (lent : Bool) (g' : Arc Unit → List (Nat × H)) : Bool :=
  checkStep (arcN 1) Arc.clone j (fun a => if lent then [.arc a.strong] else [])
    (fun a => ⟨[(0, .arc a.strong)], []⟩) (fun a _ => ⟨g' a, []⟩)

theorem cloneHeld_ok : cloneBy 0 false (fun a => [(0, .arc a.strong), (0, .arc a.strong)]) = true :=
  by rfl

theorem cloneUncounted_rejected : cloneBy 0 false (fun a => [(0, .arc a.strong)]) = false := by
  rfl

theorem cloneForeign_rejected :
    cloneBy 1 false (fun a => [(0, .arc a.strong), (1, .arc a.strong)]) = false := by rfl

theorem cloneLent_ok : cloneBy 1 true (fun a => [(0, .arc a.strong), (1, .arc a.strong)]) = true :=
  by rfl

def dropFrom (n : Nat) (g' : Arc Unit → List (Nat × H)) : Bool :=
  checkStep (arcN n) Arc.drop 0 (fun _ => [])
    (fun a => ⟨(List.range n).map fun _ => (0, .arc a.strong), []⟩) (fun a _ => ⟨g' a, []⟩)

theorem dropOne_ok : dropFrom 2 (fun a => [(0, .arc a.strong)]) = true := by rfl

theorem dropLast_ok : dropFrom 1 (fun _ => []) = true := by rfl

theorem dropKept_rejected : dropFrom 1 (fun a => [(0, .arc a.strong)]) = false := by rfl

def upgradeAt (n : Nat) (g' : Arc Unit → List (Nat × H)) : Bool :=
  checkStep (arcN n) (fun a => (Arc.Weak.mk (some ((), a.strong))).upgrade) 1 (fun _ => [])
    (fun a => ⟨(List.range n).map (fun _ => (0, .arc a.strong)) ++ [(1, .weak a.strong)], []⟩)
    (fun a _ => ⟨g' a, []⟩)

theorem upgradeSome_ok :
    upgradeAt 1 (fun a => [(0, .arc a.strong), (1, .weak a.strong), (1, .arc a.strong)]) = true :=
  by rfl

theorem upgradeUncounted_rejected :
    upgradeAt 1 (fun a => [(0, .arc a.strong), (1, .weak a.strong)]) = false := by rfl

theorem upgradeZero_ok : upgradeAt 0 (fun a => [(1, .weak a.strong)]) = true := by rfl

/-- Task 1 holds a `Weak` of an `Arc` whose count is 0 and adds one to the count. -/
def resurrect : Bool :=
  checkStep (arcN 0) (fun a => a.strong.fetch_add (usize 1)) 1 (fun _ => [])
    (fun a => ⟨[(1, .weak a.strong)], []⟩)
    (fun a _ => ⟨[(1, .weak a.strong), (1, .arc a.strong)], []⟩)

theorem resurrect_rejected : resurrect = false := by rfl

def weakBy (j : Nat) : Bool :=
  checkStep (arcN 1) Arc.downgrade j (fun _ => [])
    (fun a => ⟨[(0, .arc a.strong)], []⟩)
    (fun a _ => ⟨[(0, .arc a.strong), (j, .weak a.strong)], []⟩)

theorem downgrade_ok : weakBy 0 = true := by rfl

theorem weakConjured_rejected : weakBy 1 = false := by rfl

/-- Task 1 raises a count of 2 and keeps the reference in `over`, as a clone does whose
`fetch_add` found a count past the limit. -/
def overArc : Bool :=
  checkStep (arcN 2) (fun a => a.strong.fetch_add (usize 1)) 1 (fun _ => [])
    (fun a => ⟨[(0, .arc a.strong), (1, .arc a.strong)], []⟩)
    (fun a _ => ⟨[(0, .arc a.strong), (1, .arc a.strong)], [(1, .arc a.strong)]⟩)

theorem overArc_ok : overArc = true := by rfl

end Checks

end Commonware.Std.Arc
