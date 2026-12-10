import Commonware.Core.Conc
import Commonware.Core.Wp

/-!
# Unfolding rules for interleaved computations

`Prog.both sa sb p q` runs two trees interleaved. This file gives one equation per shape of the
two heads, so that a proof can step through a schedule it chose. Each state of the run pushes
what a drop of the run owes (`Prog.dropTwo`) and each step pops it. A run passes marks without
an effect, so the `wp` forms do not show them.

```text
 left      right     both sa sb left right
 ret a     q         sa a: q is dropped where it stands (cancel q), then ret (some a, none)
                     else q runs alone to its end
 panic     q         panic                         div   q     div
 op e k    ret b     sb b: the left tree is dropped, then ret (none, some b). Else left runs
 op e k    panic     panic                         op e k  div   div
 op e k    op e' k'  draw n.  n even: e runs, then both (k r) right
                              n odd:  e' runs, then both left (k' r')
```

- `Prog.both_*`, `Prog.bothGo_*`: the equations on trees. `Prog.run_both_op_op`: one scheduling
  step on a world.
- `M.both_*`: the same for computations whose head is known, as equalities in `M` with the
  marks (`M.mark`), or of the computations without marks (`M.erase`) where a side returned. A
  side that starts with an effect is written `M.lift (.op e .ret) >>= g`. `M.issue r`, `M.wait t`,
  `M.poll t`, `M.draw` and `M.emit ev` are of this form by `M.issue_eq` and its siblings.
- `wp_both_op_op`, `wp_op_bind`: the `wp` forms for stepping.
- Rules for the easy shapes: `wp_both_pure_left`, `wp_both_pure_right`, `wp_join_pure_left`,
  `wp_join_pure_right`, `wp_select_pure_left`, `wp_select_op_pure`, `wp_joinAll_singleton`,
  `wp_joinUntil_singleton`, `M.joinAll_nil`, `M.joinUntil_nil`, `wp_join`, `wp_select`.
-/

namespace Commonware

namespace Prog

variable {α β : Type} (sa : α → Bool) (sb : β → Bool)

/-! ## Equations of `bothGo` and `both` on trees -/

section go

variable (e : Eff) (left : e.Resp → List Cleanup → Prog β → Prog (Option α × Option β))
  (da : Prog Unit) (dr : List Cleanup → Prog β → Cleanup) (sq0 sq : List Cleanup) (q0 : Prog β)

@[simp] theorem bothGo_ret (b : β) :
    bothGo sb e left da dr sq0 q0 sq (.ret b) =
      if sb b then da.bind fun _ => .mark .pop (.ret (none, some b))
      else .op e fun r => .mark .pop (left r sq0 q0) := rfl

@[simp] theorem bothGo_panic : bothGo sb e left da dr sq0 q0 sq .panic = .panic := rfl

@[simp] theorem bothGo_div : bothGo sb e left da dr sq0 q0 sq .div = .div := rfl

/-- Both sides at an effect: one oracle answer picks the side that moves. -/
theorem bothGo_op (e' : Eff) (k' : e'.Resp → Prog β) :
    bothGo sb e left da dr sq0 q0 sq (.op e' k') = .op .draw fun n =>
      if n % 2 = 0 then .op e fun r => .mark .pop (left r sq0 q0)
      else .op e' fun r' => .mark .pop (.mark (.push (dr sq (k' r')))
        (.mark .here (bothGo sb e left da dr sq (k' r') sq (k' r')))) := rfl

@[simp] theorem bothGo_mark (m : Mark) (q : Prog β) :
    bothGo sb e left da dr sq0 q0 sq (.mark m q) =
      bothGo sb e left da dr sq0 q0 (m.step sq) q := rfl

end go

/--
The left side returned: it stops the run and the right side is dropped where it stands, or
the right side runs alone to its end.
-/
@[simp] theorem both_ret (a : α) (q : Prog β) :
    both sa sb (.ret a) q = .mark (.push (dropTwo (.ret a) [] q [])) (.mark .here
      (if sa a then (q.cancel []).bind fun _ => .mark .pop (.ret (some a, none))
       else .mark .pop (q.bind fun b => .ret (some a, some b)))) := rfl

@[simp] theorem both_panic (q : Prog β) :
    both sa sb (.panic : Prog α) q =
      .mark (.push (dropTwo (.panic : Prog α) [] q [])) (.mark .here .panic) := rfl

@[simp] theorem both_div (q : Prog β) :
    both sa sb (.div : Prog α) q = .mark (.push .div) (.mark .here .div) := rfl

theorem both_op (e : Eff) (k : e.Resp → Prog α) (q : Prog β) :
    both sa sb (.op e k) q = .mark (.push (dropTwo (.op e k) [] q [])) (.mark .here
      (bothGo sb e
        (fun r sq q => .mark (.push (dropTwo (k r) [] q sq))
          (.mark .here (bothAt sa sb sq q [] (k r) [] (k r))))
        (.ret ()) (fun sq q' => dropTwo (.op e k) [] q' sq) [] q [] q)) := rfl

/--
The right side returned: it stops the run, or the left side runs alone to its end. When it
stops the run, the effect `e` the left side is at does not run, and the left side owes nothing.
-/
@[simp] theorem both_op_ret (e : Eff) (k : e.Resp → Prog α) (b : β) :
    both sa sb (.op e k) (.ret b) = .mark (.push .done) (.mark .here
      (if sb b then .mark .pop (.ret (none, some b))
       else .op e fun r => .mark .pop (both sa sb (k r) (.ret b)))) := by
  simp only [both, bothAt, bothGo]
  split <;> rfl

@[simp] theorem both_op_panic (e : Eff) (k : e.Resp → Prog α) :
    both sa sb (.op e k) (.panic : Prog β) = .mark (.push .done) (.mark .here .panic) := rfl

@[simp] theorem both_op_div (e : Eff) (k : e.Resp → Prog α) :
    both sa sb (.op e k) (.div : Prog β) = .mark (.push .div) (.mark .here .div) := rfl

/-- Both sides at an effect: one oracle answer picks the side that moves. -/
theorem both_op_op (e : Eff) (k : e.Resp → Prog α) (e' : Eff) (k' : e'.Resp → Prog β) :
    both sa sb (.op e k) (.op e' k') = .mark (.push .done) (.mark .here (.op .draw fun n =>
      if n % 2 = 0 then .op e fun r => .mark .pop (both sa sb (k r) (.op e' k'))
      else .op e' fun r' => .mark .pop (both sa sb (.op e k) (k' r')))) := rfl

/-- The left side returned, without the marks of the run. -/
theorem both_ret_erase (a : α) (q : Prog β) :
    (both sa sb (.ret a) q).erase =
      if sa a then (q.cancel []).erase.bind fun _ => .ret (some a, none)
      else q.erase.bind fun b => .ret (some a, some b) := by
  rw [both_ret]
  cases sa a <;> simp [erase_bind, erase]

/--
A right side that returned without stopping the run: the left side runs alone, as a task, so
without its marks (a task is not dropped where it stands).
-/
theorem both_ret_right (p : Prog α) (b : β) (h : sb b = false) :
    (both sa sb p (.ret b)).erase =
      p.erase.bind fun a => .ret (if sa a then (some a, none) else (some a, some b)) := by
  suffices hs : ∀ (sp0 : List Cleanup) (p0 : Prog α) (sp : List Cleanup),
      (bothAt sa sb [] (.ret b) sp0 p0 sp p).erase =
        p.erase.bind fun a => .ret (if sa a then (some a, none) else (some a, some b)) from
    hs [] p []
  induction p with
  | ret a =>
    intro _ _ _
    cases hs : sa a <;> simp [bothAt, hs, erase, pushAll, cancel, runAll]
  | panic => intros; rfl
  | ub => intros; rfl
  | abort => intros; rfl
  | div => intros; rfl
  | op e k ih =>
    intro sp0 p0 sp
    show Prog.erase (bothGo sb e _ _ _ [] (.ret b) [] (.ret b)) = _
    rw [bothGo_ret, h]
    simp only [Bool.false_eq_true, ↓reduceIte, erase, bind_op]
    congr 1
    funext r
    exact ih r _ _ _
  | mark m p ih => intro sp0 p0 sp; exact ih _ _ _

/-- One scheduling step of two sides at an effect, on a world. -/
theorem run_both_op_op (e : Eff) (k : e.Resp → Prog α) (e' : Eff) (k' : e'.Resp → Prog β)
    (w : World) :
    (both sa sb (.op e k) (.op e' k')).run w =
      if w.draw.1 % 2 = 0 then
        match w.draw.2.exec e with
        | .next r w' => (both sa sb (k r) (.op e' k')).run w'
        | .crash w' => .crash w'
        | .hang => .div
      else
        match w.draw.2.exec e' with
        | .next r' w' => (both sa sb (.op e k) (k' r')).run w'
        | .crash w' => .crash w'
        | .hang => .div := by
  have hd : w.exec .draw = .next w.draw.1 w.draw.2 := rfl
  rw [both_op_op, run_mark, run_mark, run_op, hd]
  dsimp only
  split
  · rw [run_op]; cases w.draw.2.exec e <;> rfl
  · rw [run_op]; cases w.draw.2.exec e' <;> rfl

end Prog

end Commonware

namespace M

open Commonware

variable {α β : Type} (sa : α → Bool) (sb : β → Bool)

/-! ## Computations with a known head -/

theorem draw_eq : M.draw = lift (.op .draw .ret) := rfl
theorem emit_eq (ev : Event) : M.emit ev = lift (.op (.emit ev) .ret) := rfl
theorem issue_eq (r : Runtime.Request) : M.issue r = lift (.op (.issue r) .ret) := rfl
theorem wait_eq (t : Nat) : M.wait t = lift (.op (.wait t) .ret) := rfl
theorem poll_eq (t : Nat) : M.poll t = lift (.op (.poll t) .ret) := rfl

@[simp] theorem tree_map (g : α → β) (m : M α) (n : Nat) :
    (g <$> m).tree n = (m.tree n).bind fun a => .ret (g a) := rfl

@[simp] theorem tree_ite (c : Prop) [Decidable c] (t e : M α) (n : Nat) :
    (if c then t else e).tree n = if c then t.tree n else e.tree n := by
  split <;> rfl

/--
Two computations without loops, interleaved: the interleaving of their trees, each with its
weak accesses undefined.
-/
theorem both_lift (p : Prog α) (q : Prog β) :
    both sa sb (lift p) (lift q) = lift (Prog.both sa sb p.noWeak q.noWeak) := M.ext fun _ => rfl

/--
The left side returned, without marks: it stops the run and the right side is dropped where
it stands, or the right side runs alone to its end.
-/
theorem both_pure_left (a : α) (m' : M β) :
    (both sa sb (pure a) m').erase =
      (if sa a then M.cancel m'.noWeak >>= fun _ => pure (some a, none)
       else m'.noWeak >>= fun b => pure (some a, some b)).erase := by
  apply M.ext
  intro n
  show (Prog.both sa sb (.ret a) (m'.tree n).noWeak).erase = _
  rw [Prog.both_ret_erase]
  cases h : sa a
  · simp only [Bool.false_eq_true, ↓reduceIte, tree_erase, tree_bind, tree_pure,
      Prog.erase_bind]
    rfl
  · simp only [↓reduceIte, tree_erase, tree_bind, tree_pure, Prog.erase_bind]
    rfl

@[simp] theorem both_panic_left (m' : M β) : (both sa sb (M.panic : M α) m').erase = M.panic :=
  M.ext fun _ => rfl

@[simp] theorem both_unreachable_left (m' : M β) :
    (both sa sb (M.unreachable : M α) m').erase = M.unreachable := M.ext fun _ => rfl

@[simp] theorem both_div_left (m' : M β) : (both sa sb (M.div : M α) m').erase = M.div :=
  M.ext fun _ => rfl

/-- A right side that returned without stopping the run: the left side runs alone, as a task. -/
theorem bothInTask_pure_right (m : M α) (b : β) (h : sb b = false) :
    (bothInTask sa sb m (pure b)).erase =
      m.erase >>= fun a => pure (if sa a then (some a, none) else (some a, some b)) :=
  M.ext fun n => Prog.both_ret_right sa sb (m.tree n) b h

/-- The same for two tasks: the left side runs alone, with its weak accesses undefined. -/
theorem both_pure_right (m : M α) (b : β) (h : sb b = false) :
    (both sa sb m (pure b)).erase =
      m.noWeak.erase >>= fun a => pure (if sa a then (some a, none) else (some a, some b)) :=
  bothInTask_pure_right sa sb m.noWeak b h

/--
Left at an effect that is no weak access, right returned: the right side stops the run or the
left runs alone.
-/
theorem both_op_pure (e : Eff) (he : ¬ e.IsAccess) (g : e.Resp → M α) (b : β) :
    both sa sb (lift (.op e .ret) >>= g) (pure b) =
      M.mark (.push .done) >>= fun _ => M.mark .here >>= fun _ =>
        if sb b then M.mark .pop >>= fun _ => pure (none, some b)
        else lift (.op e .ret) >>= fun r => M.mark .pop >>= fun _ => both sa sb (g r) (pure b) := by
  apply M.ext
  intro n
  show Prog.both sa sb (Prog.op e fun r => (g r).tree n).noWeak (.ret b) = _
  rw [Prog.noWeak_op he, Prog.both_op_ret]
  cases h : sb b
  · simp only [Bool.false_eq_true, ↓reduceIte]; rfl
  · simp only [↓reduceIte]; rfl

@[simp] theorem both_op_panic (e : Eff) (he : ¬ e.IsAccess) (g : e.Resp → M α) :
    both sa sb (lift (.op e .ret) >>= g) (M.panic : M β) =
      M.mark (.push .done) >>= fun _ => M.mark .here >>= fun _ => M.panic :=
  M.ext fun n => by
    show Prog.both sa sb (Prog.op e fun r => (g r).tree n).noWeak .panic = _
    rw [Prog.noWeak_op he]
    rfl

@[simp] theorem both_op_div (e : Eff) (he : ¬ e.IsAccess) (g : e.Resp → M α) :
    both sa sb (lift (.op e .ret) >>= g) (M.div : M β) =
      M.mark (.push .div) >>= fun _ => M.mark .here >>= fun _ => M.div :=
  M.ext fun n => by
    show Prog.both sa sb (Prog.op e fun r => (g r).tree n).noWeak .div = _
    rw [Prog.noWeak_op he]
    rfl

/--
Both sides at an effect that is no weak access. One oracle answer picks the side that moves:
even for the left, odd for the right. The other side waits with its effect not yet run.
-/
theorem both_op_op (e : Eff) (he : ¬ e.IsAccess) (g : e.Resp → M α) (e' : Eff)
    (he' : ¬ e'.IsAccess) (g' : e'.Resp → M β) :
    both sa sb (lift (.op e .ret) >>= g) (lift (.op e' .ret) >>= g') =
      M.mark (.push .done) >>= fun _ => M.mark .here >>= fun _ => M.draw >>= fun n =>
        if n % 2 = 0 then
          lift (.op e .ret) >>= fun r => M.mark .pop >>= fun _ =>
            both sa sb (g r) (lift (.op e' .ret) >>= g')
        else
          lift (.op e' .ret) >>= fun r' => M.mark .pop >>= fun _ =>
            both sa sb (lift (.op e .ret) >>= g) (g' r') := by
  apply M.ext
  intro n
  show Prog.both sa sb (Prog.op e fun r => (g r).tree n).noWeak
    (Prog.op e' fun r' => (g' r').tree n).noWeak = _
  rw [Prog.noWeak_op he, Prog.noWeak_op he', Prog.both_op_op]
  simp only [draw_eq, M.mark, tree_bind, tree_lift, Prog.bind_op, Prog.bind_ret, tree_ite,
    Prog.bind_mark, ← Prog.noWeak_op he, ← Prog.noWeak_op he']
  rfl

end M

namespace M

open Commonware

variable {α β : Type}

@[simp] theorem tree_both (sa : α → Bool) (sb : β → Bool) (m : M α) (m' : M β) (n : Nat) :
    (both sa sb m m').tree n = Prog.both sa sb (m.tree n).noWeak (m'.tree n).noWeak := rfl

/-! ## A side of `both` that runs alone: `M.noWeak` on known shapes -/

@[simp] theorem noWeak_pure (a : α) : (pure a : M α).noWeak = pure a := M.ext fun _ => rfl

@[simp] theorem noWeak_panic : (M.panic : M α).noWeak = M.panic := M.ext fun _ => rfl

@[simp] theorem noWeak_unreachable : (M.unreachable : M α).noWeak = M.unreachable :=
  M.ext fun _ => rfl

theorem noWeak_bind (m : M α) (f : α → M β) :
    (m >>= f).noWeak = m.noWeak >>= fun a => (f a).noWeak :=
  M.ext fun n => Prog.noWeak_bind (m.tree n) fun a => (f a).tree n

/-- An effect that is no weak access stays. -/
theorem noWeak_lift_op {e : Eff} (he : ¬ e.IsAccess) :
    (M.lift (.op e .ret) : M e.Resp).noWeak = M.lift (.op e .ret) :=
  M.ext fun _ => by
    show (Prog.op e .ret).noWeak = _
    rw [Prog.noWeak_op he]
    rfl

@[simp] theorem noWeak_ite (c : Prop) [Decidable c] (t e : M α) :
    (if c then t else e).noWeak = if c then t.noWeak else e.noWeak := by
  split <;> rfl

/-! ## Easy shapes of `joinAll` and `joinUntil` -/

@[simp, wp_simps] theorem joinAll_nil : joinAll ([] : List (M α)) = pure [] := rfl

theorem joinAll_cons (m : M α) (rest : List (M α)) :
    joinAll (m :: rest) = join m (joinAll rest) >>= fun x => pure (x.1 :: x.2) := rfl

@[simp, wp_simps] theorem joinUntil_nil (stop : α → Bool) :
    joinUntil stop ([] : List (M α)) = pure [] := rfl

end M

namespace Commonware

/-- Marks have no effect: a computation without them means the same. -/
@[simp] theorem wp_erase {α : Type} (m : M α) (Q : Post α) (w : World) :
    wp m.erase Q w = wp m Q w := by
  have h : m.erase.result w = m.result w := by
    by_cases hex : ∃ n, m.run n w ≠ .div
    · obtain ⟨n, hn⟩ := hex
      have he : m.erase.run n w = m.run n w := Prog.run_erase _ _
      rw [M.result_eq_run m.erase w n (he ▸ hn), M.result_eq_run m w n hn, he]
    · have hd : ∀ n, m.run n w = .div := fun n =>
        Classical.byContradiction fun hc => hex ⟨n, hc⟩
      have he : ∀ n, m.erase.run n w = .div := fun n =>
        (Prog.run_erase (m.tree n) w).trans (hd n)
      rw [M.result_eq_div _ w he, M.result_eq_div m w hd]
  simp only [wp, h]

/-- The scope of an await is only marks: without them it is the awaitee. -/
@[simp] theorem M.erase_withDrop {α : Type} (c : M Unit) (m : M α) :
    (M.withDrop c m).erase = m.erase :=
  M.ext fun n => by
    show ((m.tree n).bind fun a => Prog.mark .pop (.ret a)).erase = (m.tree n).erase
    rw [Prog.erase_bind]
    exact Prog.bind_ret_right _

/-- What an unstarted body owns is only marks: without them it is the body. -/
@[simp] theorem M.erase_onDrop {α : Type} (c : M Unit) (m : M α) :
    (M.onDrop c m).erase = m.erase := M.ext fun _ => rfl

/-- The cleanup an await owes runs only when the future is dropped, never in a run. -/
@[simp, wp_simps] theorem wp_withDrop {α : Type} (c : M Unit) (m : M α) (Q : Post α)
    (w : World) : wp (M.withDrop c m) Q w = wp m Q w := by
  rw [← wp_erase, M.erase_withDrop, wp_erase]

/-- What an unstarted body owns runs only when it is dropped, never in a run. -/
@[simp, wp_simps] theorem wp_onDrop {α : Type} (c : M Unit) (m : M α) (Q : Post α)
    (w : World) : wp (M.onDrop c m) Q w = wp m Q w := by
  rw [← wp_erase, M.erase_onDrop, wp_erase]

section rules

variable {α β : Type} (sa : α → Bool) (sb : β → Bool) {w : World}

/-! ## `wp` forms -/

/-- An effect, then more code: what `World.exec` returns decides. -/
theorem wp_op_bind (e : Eff) (g : e.Resp → M β) (Q : Post β) :
    wp (M.lift (.op e .ret) >>= g) Q w = match w.exec e with
      | .next r w' => wp (g r) Q w'
      | .crash w' => Q.crash w'
      | .hang => Q.div := by
  rw [wp_bind, wp_op]
  cases w.exec e <;> rfl

/-- A mark has no effect. -/
@[simp, wp_simps] theorem wp_mark_bind {α : Type} (mk : Mark) (f : Unit → M α) (Q : Post α) :
    wp (M.mark mk >>= f) Q w = wp (f ()) Q w := by
  rw [← wp_erase, show (M.mark mk >>= f).erase = (f ()).erase from M.ext fun _ => rfl, wp_erase]

/--
The left side returned: it stops the run and the right side is dropped where it stands, or the
right side runs alone to its end.
-/
theorem wp_both_pure_left (a : α) (m' : M β) (Q : Post (Option α × Option β)) :
    wp (M.both sa sb (pure a) m') Q w =
      if sa a then wp (M.cancel m'.noWeak) (Q.withOk fun _ w' => Q.ok (some a, none) w') w
      else wp m'.noWeak (Q.withOk fun b w' => Q.ok (some a, some b) w') w := by
  conv => lhs; rw [← wp_erase, M.both_pure_left]
  split
  · rw [wp_erase, wp_bind]
    simp only [Post.bind, Post.withOk, wp_pure]
  · rw [wp_erase, wp_bind]
    simp only [Post.bind, Post.withOk, wp_pure]

/-- A right side that returned without stopping the run: the left side runs alone, as a task. -/
theorem wp_both_pure_right (m : M α) (b : β) (h : sb b = false)
    (Q : Post (Option α × Option β)) :
    wp (M.both sa sb m (pure b)) Q w =
      wp (m.noWeak.erase >>= fun a => pure (if sa a then (some a, none) else (some a, some b))) Q
        w := by
  rw [← M.both_pure_right sa sb m b h, wp_erase]

/--
Left at an effect, right returned: the right side stops the run, or the left runs alone. When
it stops the run, the left side owes nothing: it stands at an effect, with no mark before it.
-/
theorem wp_both_op_pure (e : Eff) (he : ¬ e.IsAccess) (g : e.Resp → M α) (b : β)
    (Q : Post (Option α × Option β)) :
    wp (M.both sa sb (M.lift (.op e .ret) >>= g) (pure b)) Q w =
      if sb b then Q.ok (none, some b) w
      else match w.exec e with
        | .next r w' => wp (M.both sa sb (g r) (pure b)) Q w'
        | .crash w' => Q.crash w'
        | .hang => Q.div := by
  rw [M.both_op_pure _ _ e he, wp_mark_bind, wp_mark_bind]
  split
  · rw [wp_mark_bind, wp_pure]
  · rw [wp_op_bind]
    simp only [wp_mark_bind]

/--
One scheduling step of two sides at an effect. The oracle answer `w.draw.1` picks the side:
even runs the effect of the left side, odd the effect of the right side.
-/
theorem wp_both_op_op (e : Eff) (he : ¬ e.IsAccess) (g : e.Resp → M α) (e' : Eff)
    (he' : ¬ e'.IsAccess) (g' : e'.Resp → M β) (Q : Post (Option α × Option β)) :
    wp (M.both sa sb (M.lift (.op e .ret) >>= g) (M.lift (.op e' .ret) >>= g')) Q w =
      if w.draw.1 % 2 = 0 then
        match w.draw.2.exec e with
        | .next r w' => wp (M.both sa sb (g r) (M.lift (.op e' .ret) >>= g')) Q w'
        | .crash w' => Q.crash w'
        | .hang => Q.div
      else
        match w.draw.2.exec e' with
        | .next r' w' => wp (M.both sa sb (M.lift (.op e .ret) >>= g) (g' r')) Q w'
        | .crash w' => Q.crash w'
        | .hang => Q.div := by
  rw [M.both_op_op _ _ e he g e' he', wp_mark_bind, wp_mark_bind, wp_bind, wp_draw, Post.bind_ok]
  split <;> rw [wp_op_bind] <;> simp only [wp_mark_bind]

/-- A join is the interleaving without early stop. Its two results are both there. -/
theorem wp_join (f : Future α) (g : Future β) (Q : Post (α × β)) :
    wp (M.join f g) Q w =
      wp (M.both (fun _ => false) (fun _ => false) f g)
        (Q.withOk fun x w' => match x with
          | (some a, some b) => Q.ok (a, b) w'
          | _ => Q.panic) w := by
  show wp (M.both _ _ f g >>= _) Q w = _
  rw [wp_bind]
  congr 1
  simp only [Post.bind, Post.withOk, Post.mk.injEq, and_self, and_true]
  funext x w'
  rcases x with ⟨_ | a, _ | b⟩ <;> simp

/-- A select is the interleaving that stops at the first result. -/
theorem wp_select (f : Future α) (g : Future β) (Q : Post (α ⊕ β)) :
    wp (M.select f g) Q w =
      wp (M.both (fun _ => true) (fun _ => true) f g)
        (Q.withOk fun x w' => match x with
          | (some a, _) => Q.ok (.inl a) w'
          | (none, some b) => Q.ok (.inr b) w'
          | (none, none) => Q.panic) w := by
  show wp (M.both _ _ f g >>= _) Q w = _
  rw [wp_bind]
  congr 1
  simp only [Post.bind, Post.withOk, Post.mk.injEq, and_self, and_true]
  funext x w'
  rcases x with ⟨_ | a, _ | b⟩ <;> simp

/-- A join with a left side that is ready: the right side runs alone. -/
@[simp, wp_simps] theorem wp_join_pure_left (a : α) (m' : M β) (Q : Post (α × β)) :
    wp (M.join (pure a) m') Q w = wp (m'.noWeak >>= fun b => pure (a, b)) Q w := by
  rw [wp_join, wp_both_pure_left, wp_bind]
  simp only [Bool.false_eq_true, ↓reduceIte, Post.bind, Post.withOk, wp_pure]

/-- A join with a right side that is ready: the left side runs alone. -/
@[simp, wp_simps] theorem wp_join_pure_right (m : M α) (b : β) (Q : Post (α × β)) :
    wp (M.join m (pure b)) Q w = wp (m.noWeak >>= fun a => pure (a, b)) Q w := by
  rw [wp_join, wp_both_pure_right _ _ m b rfl, wp_bind, wp_erase, wp_bind]
  simp only [Bool.false_eq_true, ↓reduceIte, Post.bind, Post.withOk, wp_pure]

/-- A select with a left side that is ready: it wins, and the right side is dropped. -/
@[simp, wp_simps] theorem wp_select_pure_left (a : α) (m' : M β) (Q : Post (α ⊕ β)) :
    wp (M.select (pure a) m') Q w =
      wp (M.cancel m'.noWeak) (Q.withOk fun _ w' => Q.ok (.inl a) w') w := by
  rw [wp_select, wp_both_pure_left]
  simp only [↓reduceIte, Post.withOk]

/--
A select with a right side that is ready and a left side at an effect: the right wins, and
the left side runs no effect, not even its first one. Not a simp rule: use it by name.
-/
theorem wp_select_op_pure (e : Eff) (he : ¬ e.IsAccess) (g : e.Resp → M α) (b : β)
    (Q : Post (α ⊕ β)) :
    wp (M.select (M.lift (.op e .ret) >>= g) (pure b)) Q w = Q.ok (.inr b) w := by
  rw [wp_select, wp_both_op_pure _ _ e he]
  simp only [↓reduceIte, Post.withOk]

/-- One future joined alone runs alone. -/
@[simp, wp_simps] theorem wp_joinAll_singleton (m : M α) (Q : Post (List α)) :
    wp (M.joinAll [m]) Q w = wp (m.noWeak >>= fun a => pure [a]) Q w := by
  rw [M.joinAll_cons, M.joinAll_nil, wp_bind, wp_join_pure_right, wp_bind, wp_bind]
  simp only [Post.bind, wp_pure]

/-- One future under `joinUntil` runs alone, whatever the stop test says of its result. -/
@[simp, wp_simps] theorem wp_joinUntil_singleton (stop : α → Bool) (m : M α)
    (Q : Post (List (Option α))) :
    wp (M.joinUntil stop [m]) Q w = wp (m >>= fun a => pure [some a]) Q w := by
  show wp (M.bothInTask stop _ m (pure []) >>= _) Q w = _
  rw [wp_bind, ← wp_erase, M.bothInTask_pure_right _ _ m [] rfl, wp_bind, wp_erase, wp_bind]
  simp only [Post.bind, wp_pure]
  congr 2
  funext a w'
  cases stop a <;> rfl

end rules

end Commonware
