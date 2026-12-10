import Commonware.Proofs.BufRealClauses

/-!
# The append law under a caller's cleanups

A caller that calls `out.append(x)` with locals of its own to drop lends its cleanups to the
call (`lent`, `Core/Unwind.lean`): they run only if `append` panics. `Writer::read_range` and
`Writer::read_tail` call it so, under the drops of their page and their output. `Buf.append`
holds for every `lent`. Stated at the empty list only, it would say nothing about those calls.

Five appends that are the generated one when there are no cleanups, so the law at the empty
list accepts each (`under_nil`), but that read the cleanups. The law for every `lent` refuses
each, at the premise world of `premises_real`:

```text
 append        under cleanups                  refused because
 runsLent      runs them after it returns      a cleanup that panics makes the call panic
 panicsLent    panics                          the law allows no panic
 divLent       never returns                   the law allows no divergence
 abortLent     aborts the process              the law allows no crash
 dropsLent     drops c and returns b           the list then lacks the bytes of c
```

`premises_real` meets the premise of the law at the generated functions: a chunk list of `[1]`
and a buffer of `[2]` held together, built from nothing held. `law_under_cleanups` is the law
there under the cleanup that drops the list. In Rust, `append` panics only when a buffer it
drops is the last view of a caller's `Bytes::from_owner` owner whose `Drop` panics. `Bufs`
excludes such a buffer (`LawProof/Append.lean`).
-/

namespace Commonware.Proofs.BufAppendLent

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs
open Commonware.Buf (Handle Bufs view Spared Unmoved perm)
open Commonware.Proofs.Interface.Buf.Real (RealOwn copy_clause fromBuf_clause own_nil_clause
  wp_both)

/-- The post of `Buf.append` for `b`, `c` and the other handles `hs`, from `w`. -/
def lawPost (w : World) (b : IoBufs) (c : IoBuf) (hs : List Handle) : Post (Unit × IoBufs) :=
  { ok := fun r w' => Bufs w' (.bufs r.2 :: hs)
      ∧ view w' (.bufs r.2) = (view w (.bufs b)).bind (fun x => (view w (.buf c)).map (x ++ ·))
      ∧ Spared hs w w' ∧ Unmoved hs w w' }

/-- The premise of the law holds at the generated functions: from nothing held,
`IoBuf::copy_from_slice` of `[2]` and of `[1]`, then `From<IoBuf> for IoBufs` of the second,
give a chunk list of `[1]` and a buffer of `[2]`, valid together. -/
theorem premises_real : ∃ w b c, Bufs w [.bufs b, .buf c] ∧ view w (.bufs b) = some #[1]
    ∧ view w (.buf c) = some #[2] := by
  have a1 := copy_clause [] World.init #[2] (own_nil_clause _) (by decide)
  obtain ⟨c, w1, h1, -⟩ := wp_both a1 a1
  have a2 := copy_clause _ w1 #[1] h1 (by decide)
  obtain ⟨b0, w2, h2, -⟩ := wp_both a2 a2
  have a3 := fromBuf_clause _ w2 b0 #[1] h2
  obtain ⟨b, w3, h3, -⟩ := wp_both a3 a3
  exact ⟨w3, b, c, h3.1, (h3.2 _ (List.mem_cons_self ..)).1,
    (h3.2 _ (List.mem_cons_of_mem _ (List.mem_cons_self ..))).1⟩

/-- The law at every cleanup list holds at the generated `IoBufs::append` (`Buf.append`).
Premise: `b`, `c` and `hs` valid together. Outcomes: ok only, for every `lent`. -/
theorem generated_all : ∀ w b c hs (lent : List (IoBufs → M Unit)),
    Bufs w (.bufs b :: .buf c :: hs) → wp (IoBufs.append b c lent) (lawPost w b c hs) w :=
  fun _ _ _ _ _ hb => Commonware.Buf.append hb

/-- At the premise world, `append` under the cleanup that drops the list returns the list of
`[1, 2]`, valid. Outcomes: ok only. -/
theorem law_under_cleanups : ∃ w b c, Bufs w [.bufs b, .buf c] ∧
    wp (IoBufs.append b c [fun s => core.marker.Destruct.drop_glue s])
      { ok := fun r w' => Bufs w' [.bufs r.2] ∧ view w' (.bufs r.2) = some #[1, 2] } w := by
  obtain ⟨w, b, c, hb, hvb, hvc⟩ := premises_real
  refine ⟨w, b, c, hb, wp_mono (Commonware.Buf.append hb) (fun r w' h => ⟨h.1, ?_⟩) id
    (fun _ h => h) id⟩
  rw [h.2.1, hvb, hvc]
  rfl

/-! ## Appends that read the cleanups -/

/-- The generated `append` when there are no cleanups, and `x` when there are some. -/
def under (x : IoBufs → IoBuf → List (IoBufs → M Unit) → M (Unit × IoBufs))
    (b : IoBufs) (c : IoBuf) (lent : List (IoBufs → M Unit)) : M (Unit × IoBufs) :=
  if lent.isEmpty then IoBufs.append b c [] else x b c lent

/-- Runs the cleanups after it returns. -/
def runsLent : IoBufs → IoBuf → List (IoBufs → M Unit) → M (Unit × IoBufs) :=
  under fun b c lent => do
    let r ← IoBufs.append b c []
    (lent.map fun e => e r.2).forM id
    pure r

/-- Panics under cleanups. -/
def panicsLent : IoBufs → IoBuf → List (IoBufs → M Unit) → M (Unit × IoBufs) :=
  under fun _ _ _ => M.panic

/-- Never returns under cleanups. -/
def divLent : IoBufs → IoBuf → List (IoBufs → M Unit) → M (Unit × IoBufs) :=
  under fun _ _ _ => M.div

/-- Aborts the process under cleanups. -/
def abortLent : IoBufs → IoBuf → List (IoBufs → M Unit) → M (Unit × IoBufs) :=
  under fun _ _ _ => M.abort

/-- Drops `c` and returns `b` under cleanups. -/
def dropsLent : IoBufs → IoBuf → List (IoBufs → M Unit) → M (Unit × IoBufs) :=
  under fun b c _ => do
    core.marker.Destruct.drop_glue c
    pure ((), b)

/-- The law at the empty cleanup list accepts every append built by `under`: there it is the
generated one. -/
theorem under_nil (x : IoBufs → IoBuf → List (IoBufs → M Unit) → M (Unit × IoBufs)) :
    ∀ w b c hs, Bufs w (.bufs b :: .buf c :: hs) → wp (under x b c []) (lawPost w b c hs) w :=
  fun _ _ _ _ hb => Commonware.Buf.append hb

/-- The law at every cleanup list, at the premise world under the cleanups `l`, refutes an
append whose run there meets no post that the law's post implies. -/
theorem refuted {f : IoBufs → IoBuf → List (IoBufs → M Unit) → M (Unit × IoBufs)}
    (l : List (IoBufs → M Unit))
    (h : ∀ w b c, Bufs w [.bufs b, .buf c] → view w (.bufs b) = some #[1] →
      view w (.buf c) = some #[2] → ¬ wp (f b c l) (lawPost w b c []) w) :
    ¬ ∀ w b c hs lent, Bufs w (.bufs b :: .buf c :: hs) →
      wp (f b c lent) (lawPost w b c hs) w := fun H => by
  obtain ⟨w, b, c, hb, hvb, hvc⟩ := premises_real
  exact h w b c hb hvb hvc (H w b c [] l hb)

theorem runsLent_refused : ¬ ∀ w b c hs lent, Bufs w (.bufs b :: .buf c :: hs) →
    wp (runsLent b c lent) (lawPost w b c hs) w :=
  refuted [fun _ => M.panic] fun w b c hb _ _ h => by
    simp only [runsLent, under, List.isEmpty_cons, Bool.false_eq_true, ite_false, wp_bind] at h
    obtain ⟨r, w', hk, -⟩ := wp_both h (Commonware.Buf.append hb)
    simp [lawPost] at hk

theorem panicsLent_refused : ¬ ∀ w b c hs lent, Bufs w (.bufs b :: .buf c :: hs) →
    wp (panicsLent b c lent) (lawPost w b c hs) w :=
  refuted [fun _ => pure ()] fun w b c _ _ _ h => by
    simp [panicsLent, under, lawPost] at h

theorem divLent_refused : ¬ ∀ w b c hs lent, Bufs w (.bufs b :: .buf c :: hs) →
    wp (divLent b c lent) (lawPost w b c hs) w :=
  refuted [fun _ => pure ()] fun w b c _ _ _ h => by
    simp [divLent, under, lawPost] at h

theorem abortLent_refused : ¬ ∀ w b c hs lent, Bufs w (.bufs b :: .buf c :: hs) →
    wp (abortLent b c lent) (lawPost w b c hs) w :=
  refuted [fun _ => pure ()] fun w b c _ _ _ h => by
    simp [abortLent, under, lawPost] at h

theorem dropsLent_refused : ¬ ∀ w b c hs lent, Bufs w (.bufs b :: .buf c :: hs) →
    wp (dropsLent b c lent) (lawPost w b c hs) w :=
  refuted [fun _ => pure ()] fun w b c hb hvb hvc h => by
    simp only [dropsLent, under, List.isEmpty_cons, Bool.false_eq_true, ite_false, wp_bind] at h
    have hd := Commonware.Buf.drop_buf (perm hb (List.Perm.swap ..))
    obtain ⟨_, w', hk, -, -, hu⟩ := wp_both h hd
    simp only [wp_pure] at hk
    have h1 := hk.2.1
    rw [hu _ (List.mem_cons_self ..), hvb, hvc] at h1
    exact absurd h1 (by decide)

end Commonware.Proofs.BufAppendLent
