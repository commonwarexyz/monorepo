import Commonware.Std.Count
import Commonware.Core.RawConc

/-!
# Reference counts while other tasks run

The laws of `Count.retain` and `Count.release` in the rely-guarantee judgment of Core/RawConc.lean.
Each needs a rely that keeps the count at least the references the task holds
(`CountAtLeast`), and guarantees one step on the count cell and nothing else. With the rely and
guarantee of the counting layer (Core/RawConcRep.lean) that rely is a theorem: Std/ArcRG.lean.
-/

namespace Commonware.Std.Count

open Commonware Commonware.Sync
open Commonware.Raw (isizeMax)

variable {c : Atomic Usize}

section rg

variable {γ : Type} {R G : GRel γ}

/-- The cell of `c` holds a count of at least `k`. -/
def CountAtLeast (c : Atomic Usize) (k : Nat) (s : GWorld γ) : Prop :=
  ∃ (n : Usize) (l : LockState), s.1.Holds c.id n l ∧ k ≤ n.val.toNat

theorem enc_usize_inj {a b : Usize} (h : (Cell.enc a : Val) = Cell.enc b) : a = b := by
  have := congrArg (Cell.dec (T := Usize)) h
  simpa [Cell.dec_enc] using this

theorem exec_cell_ne_crash {op : CellOp} {w w' : World} : w.exec (.cell op) ≠ .crash w' := by
  simp only [World.exec]
  split <;> simp

/--
One integer update of the count cell of `c`, read back as the old count, with the ghost state
`gu g old` after it. From a state where the cell holds a count, the step is a guarantee step to
the state that `A old` describes, and that assertion survives the rely.
-/
theorem rgAt_updG {u : CellUpd} {f : Usize → Usize}
    (hu : ∀ n : Usize, u.apply (Cell.enc n) = some (Cell.enc (f n)))
    {P : GWorld γ → Prop} (A : Usize → GWorld γ → Prop) (n₀ : Nat) (gu : γ → Usize → γ)
    (hP : ∀ s, P s → ∃ (n : Usize) (l : LockState), s.1.Holds c.id n l) (hs : GStable R P)
    (hA : ∀ n, GStable R (A n))
    (hstep : ∀ w g n l, P (w, g) → w.Holds c.id n l →
      G (w, g) (w.setCell c.id ⟨Cell.enc (f n), l⟩, gu g n) ∧
        A n (w.setCell c.id ⟨Cell.enc (f n), l⟩, gu g n)) :
    (M.cell (.upd c.id u) >>= decode (T := Usize)).RGAt n₀ R G P
      { ok := A, panic := False } := by
  intro m _
  show Prog.RG R G _ P (Prog.op (.cell (.upd c.id u)) fun r => (decode r).tree m)
  refine .op _ _ (fun r s => ∃ n, r = some (Cell.enc n) ∧ A n s) hs ?_ ?_ ?_ ?_ ?_
  · intro w g r w' hp hst
    obtain ⟨n, l, hh⟩ := hP _ hp
    have hx := World.exec_upd hh (hu n)
    rcases hst with hst | hst
    · rw [hx] at hst
      cases hst
      exact ⟨gu g n, (hstep w g n l hp hh).1, n, rfl, (hstep w g n l hp hh).2⟩
    · cases hst
  · intro h; cases h
  · intro w g w' _ hc; exact absurd hc exec_cell_ne_crash
  · intro w g hp hh
    obtain ⟨n, l, hn⟩ := hP _ hp
    rw [World.exec_upd hn (hu n)] at hh
    cases hh
  · intro r
    by_cases hr : ∃ n : Usize, r = some (Cell.enc n)
    · obtain ⟨n, rfl⟩ := hr
      have ht : (decode (T := Usize) (some (Cell.enc n))).tree m = .ret n := by
        simp [decode, Cell.dec_enc]
      rw [ht]
      refine .ret n ?_ ?_
      · intro s s' ⟨n', h1, h2⟩ hr
        exact ⟨n', h1, hA n' s s' h2 hr⟩
      · intro s ⟨n', h1, h2⟩
        cases enc_usize_inj (Option.some.inj h1)
        exact h2
    · exact Prog.RG.of_false (fun s ⟨n, h, _⟩ => hr ⟨n, h⟩) _

/-- `rgAt_updG` with the ghost state unchanged by the step. -/
theorem rgAt_upd {u : CellUpd} {f : Usize → Usize}
    (hu : ∀ n : Usize, u.apply (Cell.enc n) = some (Cell.enc (f n)))
    {P : GWorld γ → Prop} (A : Usize → GWorld γ → Prop) (n₀ : Nat)
    (hP : ∀ s, P s → ∃ (n : Usize) (l : LockState), s.1.Holds c.id n l) (hs : GStable R P)
    (hA : ∀ n, GStable R (A n))
    (hstep : ∀ w g n l, P (w, g) → w.Holds c.id n l →
      G (w, g) (w.setCell c.id ⟨Cell.enc (f n), l⟩, g) ∧
        A n (w.setCell c.id ⟨Cell.enc (f n), l⟩, g)) :
    (M.cell (.upd c.id u) >>= decode (T := Usize)).RGAt n₀ R G P
      { ok := A, panic := False } :=
  rgAt_updG hu A n₀ (fun g _ => g) hP hs hA hstep


/-- The integer update of `fetch_add d` on a count cell gives the wrapped sum. -/
theorem apply_add (n d : Usize) :
    (CellUpd.add (RInt.toInt d) (RInt.signed Usize) (RInt.bits Usize)).apply (Cell.enc n) =
      some (Cell.enc (Atomic.wrapAdd n d)) := by
  rw [IntCell.enc_eq, IntCell.enc_eq, Atomic.wrapAdd, RInt.toInt_ofInt]
  rfl

/-- The integer update of `fetch_sub d` on a count cell gives the wrapped difference. -/
theorem apply_sub (n d : Usize) :
    (CellUpd.add (-RInt.toInt d) (RInt.signed Usize) (RInt.bits Usize)).apply (Cell.enc n) =
      some (Cell.enc (Atomic.wrapSub n d)) := by
  rw [IntCell.enc_eq, IntCell.enc_eq, Atomic.wrapSub, RInt.toInt_ofInt]
  rfl

theorem rgAt_ub {α : Type} {P : GWorld γ → Prop} {Q : GPost γ α} (n₀ : Nat) (h : ∀ s, ¬ P s) :
    (M.ub : M α).RGAt n₀ R G P Q := fun _ _ => .ub h

theorem rgAt_abort {α : Type} {P : GWorld γ → Prop} {Q : GPost γ α} (n₀ : Nat)
    (hs : GStable R P) (h : ∀ s, P s → Q.crash s) : (M.abort : M α).RGAt n₀ R G P Q :=
  fun _ _ => .abort hs h

/--
`retain` while other tasks run. The task holds `k >= 1` references, and the rely keeps the count
at least that many, before and after the step. The step is the guarantee step that adds one.

- ok: the count is at least `k + 1`, and stays so under the rely.
- panic: never. ub: never, since the count is not 0.
- crash: the abort of a count above `isize::MAX`, which this law does not exclude: that needs a
  bound on the number of references (the overflow window of Core/RawConcRep.lean).
- divergence: never (one step).
-/
theorem rgAt_retain {k : Nat} (n₀ : Nat) (hk : 1 ≤ k)
    (hR : GStable R (CountAtLeast c k)) (hR' : GStable R (CountAtLeast c (k + 1)))
    (hG : ∀ w g n l, w.Holds c.id n l → k ≤ n.val.toNat →
      G (w, g) (w.setCell c.id ⟨Cell.enc (up n), l⟩, g))
    (Q : GPost γ Unit) (hok : ∀ s, CountAtLeast c (k + 1) s → Q.ok () s)
    (hcrash : ∀ s, Q.crash s) :
    (retain c).RGAt n₀ R G (CountAtLeast c k) Q := by
  let A : Usize → GWorld γ → Prop := fun old s =>
    k ≤ old.val.toNat ∧ (old.val.toNat ≤ isizeMax → CountAtLeast c (k + 1) s)
  have hA : ∀ old, GStable R (A old) := fun old s s' ⟨h1, h2⟩ hr =>
    ⟨h1, fun hle => hR' s s' (h2 hle) hr⟩
  have hf := rgAt_upd (c := c) (apply_add · ⟨1⟩) A n₀ (fun _ ⟨n, l, h, _⟩ => ⟨n, l, h⟩) hR hA
    (fun w g n l ⟨n', l', h', hk'⟩ hh => by
      obtain ⟨rfl, rfl⟩ := hh.unique h'
      refine ⟨hG w g n l hh hk', hk', fun hle => ⟨up n, l, hh.setCell _ l, ?_⟩⟩
      rw [up_toNat hle]; omega)
  refine M.RGAt.bind hf (fun old P' hs hP' => ?_) (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  by_cases h0 : old.val.toNat = 0
  · simp only [h0, ite_true]
    exact rgAt_ub n₀ fun s hs' => by have := (hP' s hs').1; omega
  · simp only [h0, ite_false]
    by_cases h1 : old.val.toNat > isizeMax
    · simp only [h1, ite_true]
      exact rgAt_abort n₀ hs fun s _ => hcrash s
    · simp only [h1, ite_false]
      exact M.rgAt_pure () hs fun s hs' => hok s ((hP' s hs').2 (by omega))

/--
`release` while other tasks run. The task holds `k >= 1` references, and the rely keeps the
count at least `k` before the step and at least `k - 1` after it. The step is the guarantee step
that removes one.

- ok b: the count is at least `k - 1`, and `b` (the count went from 1 to 0) only when `k = 1`.
- panic, crash, divergence: never. ub: never, since the count is not 0.
-/
theorem rgAt_release {k : Nat} (n₀ : Nat) (hk : 1 ≤ k)
    (hR : GStable R (CountAtLeast c k)) (hR' : GStable R (CountAtLeast c (k - 1)))
    (hG : ∀ w g n l, w.Holds c.id n l → k ≤ n.val.toNat →
      G (w, g) (w.setCell c.id ⟨Cell.enc (down n), l⟩, g))
    (Q : GPost γ Bool) (hok : ∀ b s, CountAtLeast c (k - 1) s → (b = true → k = 1) → Q.ok b s) :
    (release c).RGAt n₀ R G (CountAtLeast c k) Q := by
  let A : Usize → GWorld γ → Prop := fun old s => k ≤ old.val.toNat ∧ CountAtLeast c (k - 1) s
  have hA : ∀ old, GStable R (A old) := fun old s s' ⟨h1, h2⟩ hr => ⟨h1, hR' s s' h2 hr⟩
  have hf := rgAt_upd (c := c) (apply_sub · ⟨1⟩) A n₀ (fun _ ⟨n, l, h, _⟩ => ⟨n, l, h⟩) hR hA
    (fun w g n l ⟨n', l', h', hk'⟩ hh => by
      obtain ⟨rfl, rfl⟩ := hh.unique h'
      refine ⟨hG w g n l hh hk', hk', ⟨down n, l, hh.setCell _ l, ?_⟩⟩
      rw [down_toNat (by omega)]; omega)
  refine M.RGAt.bind hf (fun old P' hs hP' => ?_) (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  by_cases h0 : old.val.toNat = 0
  · simp only [h0, ite_true]
    exact rgAt_ub n₀ fun s hs' => by have := (hP' s hs').1; omega
  · simp only [h0, ite_false]
    exact M.rgAt_pure _ hs fun s hs' => hok _ s (hP' s hs').2 (fun hb => by
      have := (hP' s hs').1; simp at hb; omega)

end rg

end Commonware.Std.Count
