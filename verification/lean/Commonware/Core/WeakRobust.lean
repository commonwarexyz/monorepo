import Commonware.Core.WeakCountSim

/-!
# Robustness: weak locations that behave as cells

The view semantics of Core/Weak.lean gives every access to an atomic location a choice of
message or slot. Two access patterns have no observable choice. This file proves each once, for
every task view, ordering and choice, so that a site that follows the pattern needs no proof of
its own about weak memory.

(a) RMW-only. Every message of the history but the last is glued (an RMW read it), and the
last is not.

```text
 hist   m0 (glued)  m1 (glued)  ...  m(n-1)            an RMW of any task, any ordering:
                                                      reads m(n-1), glues it, appends f m(n-1)
 ub     exactly when the location's creation, last non-atomic write or a non-atomic read since
        then does not happen before the task, or the ordering is SeqCst (the weak mode)
```

So the RMWs of such a location return, in the order the run performs them, the values that a
cell updated by the same functions in the same order returns (`rmw_ok`, `rmw_ub_iff`). Every
step of every task keeps the pattern except a store and a non-atomic write to the location
(`stable`): a load or a failed compare-exchange reads without writing, and a successful one is
an RMW. The run order is the interleaving: the simulation holds for every interleaving the
oracle picks.

Outside the premise the conclusion fails (`casFail_stale`, `afterStore_rmw_old`): a failed
compare-exchange is a load ([atomics.types.operations]: "these operations are atomic load
operations") and may return a value older than the last, and after a plain store an RMW may
read the message before it.
-/

namespace Commonware.Weak.Robust

open Commonware.Weak Commonware.Weak.Count

variable {α : Type}

/-- Every message but the last is glued, the last is not, and the location is in the weak
mode. -/
structure RmwOnly (l : Loc α) : Prop where
  weak : l.sc = false
  pos : 0 < l.hist.length
  glued : ∀ i, i + 1 < l.hist.length → gluedAt l.hist i = true
  last : gluedAt l.hist (l.hist.length - 1) = false

/-- The value of the last message in modification order: what a cell of the location holds. -/
def lastVal (l : Loc α) : Option α := l.hist.getLast?.map (·.val)

/-- An access is undefined at this location for this task: the location is in the SeqCst mode
or the ordering is SeqCst, or its creation, last non-atomic write or a non-atomic read since
then does not happen before the task. -/
def racy (l : Loc α) (t : TView) (o : Ord) : Bool := badAccess l t o || !t.hb.hasAll l.naReads

/-- The message an RMW appends after reading msg. -/
def rmwMsg (m : Mem α) (t : TView) (o : Ord) (msg : Msg α) (v : α) : Msg α :=
  ⟨v, m.next, ((if o.isRel then t.cur else t.rel).join [m.next]).join msg.view, false,
    (if o.isRel then t.hb.join [m.next] else t.relHb).join msg.hb⟩

theorem glue_length' (h : List (Msg α)) (i : Nat) : (glue h i).length = h.length := by
  simp [glue]

theorem gluedAt_glue (h : List (Msg α)) (i j : Nat) :
    gluedAt (glue h i) j = (if j = i ∧ j < h.length then true else gluedAt h j) := by
  simp only [gluedAt, glue, List.getElem?_modify]
  by_cases hj : j = i
  · subst hj
    by_cases hl : j < h.length
    · simp [hl]
    · simp [hl]
  · simp [hj, Ne.symm hj]

theorem gluedAt_append_lt (h : List (Msg α)) (n : Msg α) {i : Nat} (hi : i < h.length) :
    gluedAt (h ++ [n]) i = gluedAt h i := by
  simp [gluedAt, List.getElem?_append_left hi]

theorem gluedAt_append_len (h : List (Msg α)) (n : Msg α) :
    gluedAt (h ++ [n]) h.length = n.glued := by
  simp [gluedAt]

theorem loc_set_self {m : Mem α} {x : Nat} {l : Loc α} (hx : m.loc x = some l) (l' : Loc α)
    (n : Nat) :
    ({ m with locs := m.locs.set x (some l'), next := n } : Mem α).loc x = some l' := by
  have hlt : x < m.locs.length := by
    rcases Nat.lt_or_ge x m.locs.length with h | h
    · exact h
    · simp [Mem.loc, List.getElem?_eq_none h] at hx
  simp [Mem.loc, List.getElem?_set_self hlt]

theorem loc_set_ne (m : Mem α) {x y : Nat} (hy : y ≠ x) (v : Option (Loc α)) (n : Nat) :
    ({ m with locs := m.locs.set y v, next := n } : Mem α).loc x = m.loc x := by
  simp [Mem.loc, List.getElem?_set_ne hy]

/-- Only the last index survives the filter of an RMW's options. -/
theorem filter_last (h : List (Msg α)) (s : Nat) (hpos : 0 < h.length) (hs : s ≤ h.length - 1)
    (hg : ∀ i, i + 1 < h.length → gluedAt h i = true) (hl : gluedAt h (h.length - 1) = false) :
    (List.range' s (h.length - s)).filter (fun i => !gluedAt h i) = [h.length - 1] := by
  have e : h.length - s = (h.length - 1 - s) + 1 := by omega
  rw [e, List.range'_concat, List.filter_append]
  have h1 : (List.range' s (h.length - 1 - s)).filter (fun i => !gluedAt h i) = [] := by
    rw [List.filter_eq_nil_iff]
    intro i hi
    rw [List.mem_range'_1] at hi
    simp [hg i (by omega)]
  rw [h1, List.nil_append]
  have e2 : s + (h.length - 1 - s) = h.length - 1 := by omega
  simp [e2, hl]

/-- The one option of an RMW of an RMW-only location: its last message. -/
theorem rmw_options [DecidableEq α] {m : Mem α} {x : Nat} {l : Loc α} (hx : m.loc x = some l)
    (h : RmwOnly l) (t : TView) (f : α → α) (o : Ord) :
    (Op.rmw x f o).options m t = [l.hist.length - 1] := by
  have hs : seenUpTo t.cur l.hist ≤ l.hist.length := seenUpTo_le_length _ _
  simp only [Op.options, hx, Option.map_some, Option.getD_some, readable, h.weak,
    Bool.false_eq_true, ite_false]
  exact filter_last l.hist _ h.pos (by omega) h.glued h.last

/-- An RMW of an RMW-only location, with any choice, is the RMW of its last message. -/
theorem rmw_step [DecidableEq α] {m : Mem α} {x : Nat} {l : Loc α} (hx : m.loc x = some l)
    (h : RmwOnly l) (t : TView) (f : α → α) (o : Ord) (k : Nat) :
    Op.step m t (.rmw x f o) k = rmwAt m t x l o (l.hist.length - 1) f := by
  simp only [Op.step, rmw_options hx h, List.length_singleton, Nat.mod_one,
    List.getElem?_cons_zero, Option.getD_some, Op.stepAt, hx]

/-- The last message of an RMW-only location. -/
theorem last_msg {l : Loc α} (h : RmwOnly l) :
    ∃ msg, l.hist[l.hist.length - 1]? = some msg ∧ msg.glued = false ∧
      lastVal l = some msg.val := by
  have hlt : l.hist.length - 1 < l.hist.length := by have := h.pos; omega
  refine ⟨l.hist[l.hist.length - 1], List.getElem?_eq_getElem hlt, ?_, ?_⟩
  · have := h.last
    simpa [gluedAt, List.getElem?_eq_getElem hlt] using this
  · simp [lastVal, List.getLast?_eq_getElem?, List.getElem?_eq_getElem hlt]

/-- Gluing the last message and appending an unglued one keeps the pattern. -/
theorem rmwOnly_snoc {l : Loc α} (h : RmwOnly l) (n : Msg α) (hn : n.glued = false)
    (l' : Loc α) (hh : l'.hist = glue l.hist (l.hist.length - 1) ++ [n]) (hsc : l'.sc = l.sc) :
    RmwOnly l' where
  weak := by rw [hsc]; exact h.weak
  pos := by simp [hh]
  glued := by
    intro i hi
    have hlen := glue_length' l.hist (l.hist.length - 1)
    rw [hh] at hi ⊢
    simp only [List.length_append, List.length_singleton, hlen] at hi
    rw [gluedAt_append_lt _ _ (by rw [hlen]; omega), gluedAt_glue]
    by_cases he : i = l.hist.length - 1
    · have hp := h.pos
      exact ite_eq_left_of_eq_true _ _ (eq_true ⟨he, by omega⟩)
    · simp only [he, false_and, ite_false]
      exact h.glued i (by omega)
  last := by
    have hlen := glue_length' l.hist (l.hist.length - 1)
    have e : l'.hist.length - 1 = (glue l.hist (l.hist.length - 1)).length := by
      rw [hh]; simp
    rw [e, hh, gluedAt_append_len]
    exact hn

variable [DecidableEq α]

/--
(a), undefined behaviour. An RMW of an RMW-only location by a task with view t, with any
ordering and choice, is undefined exactly when the access races (`racy`).
-/
theorem rmw_ub_iff {m : Mem α} {x : Nat} {l : Loc α} (hx : m.loc x = some l) (h : RmwOnly l)
    (t : TView) (f : α → α) (o : Ord) (k : Nat) :
    Op.step m t (.rmw x f o) k = .ub ↔ racy l t o = true := by
  obtain ⟨msg, hm, hg, -⟩ := last_msg h
  rw [rmw_step hx h, rmwAt, hm]
  simp only [racy, hg, Bool.or_false]
  split <;> simp_all

/--
(a), the value. An RMW of an RMW-only location that is not undefined, by any task, with any
ordering and choice, returns the value of the last message, as a cell returns its value. It
appends the updated value as the new last message, and the location stays RMW-only, so the next
RMW of any task reads that value. Nothing else of the memory changes but the event counter.
-/
theorem rmw_ok {m m' : Mem α} {x : Nat} {l : Loc α} (hx : m.loc x = some l) (h : RmwOnly l)
    {t t' : TView} {f : α → α} {o : Ord} {k : Nat} {r : Option α}
    (hs : Op.step m t (.rmw x f o) k = .ok r t' m') :
    racy l t o = false ∧ r = lastVal l ∧
      ∃ l', m'.loc x = some l' ∧ RmwOnly l' ∧ lastVal l' = (lastVal l).map f ∧
        l'.na = l.na ∧ l'.naReads = l.naReads ∧ m'.plains = m.plains ∧
        ∀ y, y ≠ x → m'.loc y = m.loc y := by
  obtain ⟨msg, hm, hg, hv⟩ := last_msg h
  rw [rmw_step hx h, rmwAt, hm] at hs
  simp only [hg, Bool.or_false] at hs
  split at hs
  · cases hs
  · rename_i hb
    simp only [Out.ok.injEq] at hs
    obtain ⟨rfl, -, rfl⟩ := hs
    have hlen := glue_length' l.hist (l.hist.length - 1)
    refine ⟨by simpa [racy] using hb, hv.symm, _, loc_set_self hx _ _,
      rmwOnly_snoc h (rmwMsg m t o msg (f msg.val)) rfl _ ?_ rfl, ?_, rfl, rfl, rfl,
      fun y hy => loc_set_ne m hy.symm _ _⟩
    · simp only [insertAt]
      rw [List.take_of_length_le (by omega), List.drop_of_length_le (by omega),
        List.append_nil]
      rfl
    · rw [hv]
      simp only [lastVal, insertAt]
      rw [List.take_of_length_le (by omega), List.drop_of_length_le (by omega),
        List.append_nil]
      simp

/-! ## Which steps keep the pattern -/

/-- A plain write to x: a store or a non-atomic write. The steps that end the pattern. -/
def plainWrite (x : Nat) : Op α → Bool
  | .store y _ _ => y == x
  | .naWrite y _ => y == x
  | _ => false

omit [DecidableEq α] in
/-- A successful RMW at index i: the message it read is not glued, and what it leaves. -/
theorem rmwAt_ok {m m' : Mem α} {t t' : TView} {y : Nat} {l0 : Loc α} {o : Ord} {i : Nat}
    {f : α → α} {r : Option α} (hs : rmwAt m t y l0 o i f = .ok r t' m') :
    ∃ msg, l0.hist[i]? = some msg ∧ msg.glued = false ∧
      m' = { m with
        locs := m.locs.set y (some { l0 with
          hist := insertAt (glue l0.hist i) (i + 1) (rmwMsg m t o msg (f msg.val)),
          aReads := l0.aReads ++ [m.next] }),
        next := m.next + 1 } := by
  unfold rmwAt at hs
  rcases hm : l0.hist[i]? with _ | msg
  · simp [hm] at hs
  · simp only [hm] at hs
    split at hs
    · cases hs
    · rename_i hb
      simp only [Out.ok.injEq] at hs
      refine ⟨msg, rfl, ?_, hs.2.2.symm⟩
      simp only [Bool.or_eq_true, not_or, Bool.not_eq_true] at hb
      exact hb.2

omit [DecidableEq α] in
/-- A successful RMW of an RMW-only location keeps it RMW-only. -/
theorem rmwAt_keeps {m m' : Mem α} {t t' : TView} {x : Nat} {l : Loc α} (hx : m.loc x = some l)
    (h : RmwOnly l) {o : Ord} {i : Nat} {f : α → α} {r : Option α}
    (hs : rmwAt m t x l o i f = .ok r t' m') : ∃ l', m'.loc x = some l' ∧ RmwOnly l' := by
  obtain ⟨msg, hm, hg, rfl⟩ := rmwAt_ok hs
  have hlt : i < l.hist.length := by
    rcases Nat.lt_or_ge i l.hist.length with h0 | h0
    · exact h0
    · simp [List.getElem?_eq_none h0] at hm
  have hi : i = l.hist.length - 1 := by
    rcases Nat.lt_or_ge (i + 1) l.hist.length with h1 | h1
    · have := h.glued i h1
      simp [gluedAt, hm, hg] at this
    · omega
  subst hi
  have hlen := glue_length' l.hist (l.hist.length - 1)
  refine ⟨_, loc_set_self hx _ _, rmwOnly_snoc h (rmwMsg m t o msg (f msg.val)) rfl _ ?_ rfl⟩
  simp only [insertAt]
  rw [List.take_of_length_le (by omega), List.drop_of_length_le (by omega), List.append_nil]

omit [DecidableEq α] in
/-- A step that changes at most the location y: if y is not x, x keeps its record. -/
theorem keep_other {m : Mem α} {x y : Nat} {l : Loc α} (hx : m.loc x = some l) (h : RmwOnly l)
    (hy : y ≠ x) (v : Option (Loc α)) (n : Nat) :
    ∃ l', ({ m with locs := m.locs.set y v, next := n } : Mem α).loc x = some l' ∧
      RmwOnly l' := ⟨l, by rw [loc_set_ne m hy]; exact hx, h⟩

/--
(a), which interleavings. Every step of every task, at any path, with any choice, keeps a
location RMW-only, except a plain write to it: a load, a non-atomic read and a failed
compare-exchange only read it, an RMW and a successful compare-exchange keep it (`rmw_ok`),
and every other step leaves it alone. So in every run whose plain writes avoid x, each RMW of x
reads the last message.
-/
theorem stable {m m' : Mem α} {x : Nat} {l : Loc α} (hx : m.loc x = some l) (h : RmwOnly l)
    {t t' : TView} {op : Op α} {k : Nat} {r : Option α} (hw : plainWrite x op = false)
    (hs : Op.step m t op k = .ok r t' m') : ∃ l', m'.loc x = some l' ∧ RmwOnly l' := by
  obtain ⟨i, hs⟩ : ∃ i, op.stepAt m t i = .ok r t' m' := ⟨_, hs⟩
  have same : ∀ (l' : Loc α) (n : Nat), l'.hist = l.hist → l'.sc = l.sc →
      ∃ l'', ({ m with locs := m.locs.set x (some l'), next := n } : Mem α).loc x = some l'' ∧
        RmwOnly l'' := fun l' n hh hsc =>
    ⟨l', loc_set_self hx _ _, ⟨by rw [hsc]; exact h.weak, by rw [hh]; exact h.pos,
      by rw [hh]; exact h.glued, by rw [hh]; exact h.last⟩⟩
  cases op with
  | load y o =>
    simp only [Op.stepAt] at hs
    rcases hy0 : m.loc y with _ | l0
    · simp [hy0] at hs
    · simp only [hy0] at hs
      rcases hm : l0.hist[i]? with _ | msg
      · simp [hm] at hs
      · simp only [hm] at hs
        split at hs
        · cases hs
        · simp only [Out.ok.injEq] at hs
          obtain ⟨-, -, rfl⟩ := hs
          by_cases hy : y = x
          · subst hy; rw [hx] at hy0; cases hy0; exact same _ _ rfl rfl
          · exact keep_other hx h hy _ _
  | store y v o =>
    simp only [plainWrite, beq_eq_false_iff_ne] at hw
    simp only [Op.stepAt] at hs
    rcases hy0 : m.loc y with _ | l0
    · simp [hy0] at hs
    · simp only [hy0] at hs
      split at hs
      · cases hs
      · simp only [Out.ok.injEq] at hs
        obtain ⟨-, -, rfl⟩ := hs
        exact keep_other hx h hw _ _
  | rmw y f o =>
    simp only [Op.stepAt] at hs
    rcases hy0 : m.loc y with _ | l0
    · simp [hy0] at hs
    · simp only [hy0] at hs
      by_cases hy : y = x
      · subst hy; rw [hx] at hy0; cases hy0; exact rmwAt_keeps hx h hs
      · obtain ⟨-, -, -, rfl⟩ := rmwAt_ok hs
        exact keep_other hx h hy _ _
  | cas y a b os of =>
    simp only [Op.stepAt] at hs
    rcases hy0 : m.loc y with _ | l0
    · simp [hy0] at hs
    · simp only [hy0] at hs
      rcases hm : l0.hist[i]? with _ | msg
      · simp [hm] at hs
      · simp only [hm] at hs
        split at hs
        · by_cases hy : y = x
          · subst hy; rw [hx] at hy0; cases hy0; exact rmwAt_keeps hx h hs
          · obtain ⟨-, -, -, rfl⟩ := rmwAt_ok hs
            exact keep_other hx h hy _ _
        · split at hs
          · cases hs
          · simp only [Out.ok.injEq] at hs
            obtain ⟨-, -, rfl⟩ := hs
            by_cases hy : y = x
            · subst hy; rw [hx] at hy0; cases hy0; exact same _ _ rfl rfl
            · exact keep_other hx h hy _ _
  | fence o =>
    simp only [Op.stepAt] at hs
    split at hs <;> simp only [Out.ok.injEq, reduceCtorEq] at hs <;>
      (obtain ⟨-, -, rfl⟩ := hs; exact ⟨l, hx, h⟩)
  | create y v sc =>
    simp only [Op.stepAt] at hs
    split at hs
    · rename_i hc
      simp only [Out.ok.injEq] at hs
      obtain ⟨-, -, rfl⟩ := hs
      by_cases hy : y = x
      · subst hy; simp [hx] at hc
      · exact keep_other hx h hy _ _
    · cases hs
  | naRead y =>
    simp only [Op.stepAt] at hs
    rcases hy0 : m.loc y with _ | l0
    · simp [hy0] at hs
    · simp only [hy0] at hs
      rcases hm : l0.hist.getLast? with _ | msg
      · simp [hm] at hs
      · simp only [hm] at hs
        split at hs
        · cases hs
        · simp only [Out.ok.injEq] at hs
          obtain ⟨-, -, rfl⟩ := hs
          by_cases hy : y = x
          · subst hy; rw [hx] at hy0; cases hy0; exact same _ _ rfl rfl
          · exact keep_other hx h hy _ _
  | naWrite y v =>
    simp only [plainWrite, beq_eq_false_iff_ne] at hw
    simp only [Op.stepAt] at hs
    rcases hy0 : m.loc y with _ | l0
    · simp [hy0] at hs
    · simp only [hy0] at hs
      split at hs
      · cases hs
      · simp only [Out.ok.injEq] at hs
        obtain ⟨-, -, rfl⟩ := hs
        exact keep_other hx h hw _ _
  | alloc p =>
    simp only [Op.stepAt] at hs
    split at hs
    · simp only [Out.ok.injEq] at hs
      obtain ⟨-, -, rfl⟩ := hs
      exact ⟨l, hx, h⟩
    · cases hs
  | read p =>
    simp only [Op.stepAt] at hs
    split at hs
    · cases hs
    · split at hs
      · cases hs
      · simp only [Out.ok.injEq] at hs
        obtain ⟨-, -, rfl⟩ := hs
        exact ⟨l, hx, h⟩
  | write p =>
    simp only [Op.stepAt] at hs
    split at hs
    · cases hs
    · split at hs
      · cases hs
      · simp only [Out.ok.injEq] at hs
        obtain ⟨-, -, rfl⟩ := hs
        exact ⟨l, hx, h⟩
  | free p =>
    simp only [Op.stepAt] at hs
    split at hs
    · cases hs
    · split at hs
      · cases hs
      · simp only [Out.ok.injEq] at hs
        obtain ⟨-, -, rfl⟩ := hs
        exact ⟨l, hx, h⟩

/-! ## Outside the premise -/

/-- The value an operation returns, `none` when it is undefined. -/
def outVal {β : Type} : Out β → Option (Option β)
  | .ok r _ _ => some r
  | .ub => none

/-- The memory after an operation. -/
def outMem {β : Type} : Out β → Option (Mem β)
  | .ok _ _ m => some m
  | .ub => none

/-- Location 0 after its creation (event 0, value 0) and one RMW to 1 (event 1). -/
def twoMsgs : Mem Nat :=
  ⟨[some ⟨[⟨0, 0, [0], true, []⟩, ⟨1, 1, [0, 1], false, [0, 1]⟩], false, 0, [], []⟩], [], 2⟩

/-- A task that saw the creation and nothing since: a task forked before the RMW. -/
def sawCreation : TView := ⟨[0], [], [], [0], [], []⟩

theorem twoMsgs_rmwOnly : ∃ l, twoMsgs.loc 0 = some l ∧ RmwOnly l ∧ lastVal l = some 1 :=
  ⟨_, rfl, ⟨rfl, by decide, fun i hi => by
    match i, hi with
    | 0, _ => rfl, rfl⟩, rfl⟩

/--
Outside (a): a failed compare-exchange is a load. On an RMW-only location whose last value is 1,
a task that has not seen the RMW may compare with 1 and fail with the old value 0. A cell holding
1 would succeed.
-/
theorem casFail_stale :
    outVal (Op.step twoMsgs sawCreation (.cas 0 1 2 .rlx .rlx) 0) = some (some 0) := by decide

/-- Outside (a): a load of an RMW-only location may return a value older than the last. -/
theorem load_stale : outVal (Op.step twoMsgs sawCreation (.load 0 .rlx) 0) = some (some 0) := by
  decide

/-- Location 0 just created with value 0 (event 0). -/
def created : Mem Nat := ⟨[some ⟨[⟨0, 0, [0], false, []⟩], false, 0, [], []⟩], [], 1⟩

/--
Outside (a): after a plain store the pattern is gone. One task stores 1, then a fetch-add by a
task that has not seen the store reads 0, the message before it, though the last value is 1. A
cell would return 1.
-/
theorem afterStore_rmw_old :
    ((outMem (Op.step created sawCreation (.store 0 1 .rlx) 0)).map fun m =>
      (outVal (Op.step m sawCreation (.rmw 0 (· + 1) .rlx) 0), (m.loc 0).bind lastVal)) =
      some (some (some 0), some 1) := by decide

/-! ## (b) Loads, and stores that all write one constant

The pattern of `SlotState::record_hit`: while readers share a borrow, the location is only
loaded and stored, and every store writes the same constant c. Message j - 1 is the last write
before the phase, and every task in the phase has seen it (`SeenFrom`): that is what the start
of the shared borrow gives in Rust.

```text
 hist   ...  m(j-1) = v0  |  c  c  ...  c        every message from j on holds c
 load   by a task that saw m(j-1): v0 or c       (`load_const`)
 store  of c: lands after m(j-1), keeps the tail and what every task has seen (`store_const`)
```

So every load returns v0 or c, and the last value is v0 or c (`last_const`). Per location,
coherence orders all accesses of x in one order that agrees with each task's program order and
with what each load read (C++ [intro.races], write-read and read-read coherence). Argued, not
proved here: since x is the only location written in the phase, that order is an interleaving
of the tasks' accesses with the same results, so the results are those of an interleaving.
Outside the premise the conclusion fails: a task that has not seen m(j-1) reads older values
(`unseen_stale`), and a store of another value is read back (`otherStore_read`).
-/

/-- From index j on every message holds c, and message j - 1 exists. -/
structure ConstFrom (l : Loc α) (j : Nat) (c : α) : Prop where
  pos : 0 < j
  le : j ≤ l.hist.length
  tail : ∀ i msg, j ≤ i → l.hist[i]? = some msg → msg.val = c
  /-- No RMW has read a message: the pattern has none. -/
  free : ∀ i, gluedAt l.hist i = false

/-- The task has seen message j - 1 or a later one, so it never reads before it. -/
def SeenFrom (l : Loc α) (j : Nat) (t : TView) : Prop := j ≤ seenUpTo t.cur l.hist

omit [DecidableEq α] in
/-- Indexes of a list with one message inserted at p. -/
theorem insertAt_getElem? (h : List (Msg α)) {p : Nat} (hp : p ≤ h.length) (msg : Msg α)
    (i : Nat) :
    (insertAt h p msg)[i]? = if i < p then h[i]? else if i = p then some msg else h[i - 1]? := by
  have e : h = h.take p ++ h.drop p := (List.take_append_drop p h).symm
  have ht : (h.take p).length = p := by simp [Nat.min_eq_left hp]
  simp only [insertAt]
  by_cases h1 : i < p
  · simp only [h1, ↓reduceIte]
    rw [List.append_assoc, List.getElem?_append_left (by omega), List.getElem?_take_of_lt h1]
  · simp only [h1, ↓reduceIte]
    rw [List.append_assoc, List.getElem?_append_right (by omega), ht]
    by_cases h2 : i = p
    · subst h2; simp
    · simp only [h2, ↓reduceIte]
      rw [List.getElem?_append_right (by simp; omega), List.getElem?_drop]
      congr 1; simp; omega

omit [DecidableEq α] in
/-- Inserting a message never lowers what a view has seen. -/
theorem seenUpTo_insertAt (cur : View) (h : List (Msg α)) {p : Nat} (hp : p ≤ h.length)
    (msg : Msg α) : seenUpTo cur h ≤ seenUpTo cur (insertAt h p msg) := by
  cases hk : seenUpTo cur h with
  | zero => exact Nat.zero_le _
  | succ k =>
    obtain ⟨m0, hm0, hc⟩ := seenUpTo_found hk
    have hlt : k < h.length := by
      rcases Nat.lt_or_ge k h.length with h0 | h0
      · exact h0
      · simp [List.getElem?_eq_none h0] at hm0
    by_cases hkp : k < p
    · have := seenUpTo_ge (cur := cur) (h := insertAt h p msg) (i := k)
        (by rw [insertAt_getElem? h hp]; simp only [hkp, ↓reduceIte]; exact hm0) hc
      omega
    · have h1 : ¬ k + 1 < p := by omega
      have h2 : ¬ k + 1 = p := by omega
      have := seenUpTo_ge (cur := cur) (h := insertAt h p msg) (i := k + 1)
        (by rw [insertAt_getElem? h hp]; simp only [h1, h2, ↓reduceIte, Nat.add_sub_cancel]
            exact hm0) hc
      omega

omit [DecidableEq α] in
/-- `Op.step` runs one of the options of the operation. -/
theorem step_mem (m : Mem α) (t : TView) (op : Op α) (k : Nat) [DecidableEq α] :
    ∃ i, Op.step m t op k = op.stepAt m t i ∧ (op.options m t ≠ [] → i ∈ op.options m t) := by
  refine ⟨_, rfl, fun hne => ?_⟩
  have hpos : 0 < (op.options m t).length := by
    cases hh : op.options m t with
    | nil => exact absurd hh hne
    | cons a l => simp
  have hlt : k % (op.options m t).length < (op.options m t).length := Nat.mod_lt _ hpos
  rw [List.getElem?_eq_getElem hlt, Option.getD_some]
  exact List.getElem_mem hlt

omit [DecidableEq α] in
/-- Every index a load may read is at or after j - 1, for a task that saw message j - 1. -/
theorem readable_ge {l : Loc α} {j : Nat} {c : α} (hc : ConstFrom l j c) {t : TView}
    (hs : SeenFrom l j t) {i : Nat} (hi : i ∈ readable l t.cur) :
    j - 1 ≤ i ∧ i < l.hist.length := by
  have hle := seenUpTo_le_length t.cur l.hist
  have := hc.le
  have := hc.pos
  unfold SeenFrom at hs
  simp only [readable] at hi
  split at hi
  · simp at hi; omega
  · rw [List.mem_range'_1] at hi; omega

/-- (b), loads. A load by a task that saw message j - 1 returns v0, the value of message j - 1,
or c. -/
theorem load_const {m m' : Mem α} {x : Nat} {l : Loc α} (hx : m.loc x = some l) {j : Nat}
    {c : α} (hc : ConstFrom l j c) {t t' : TView} (hs : SeenFrom l j t) {o : Ord} {k : Nat}
    {r : Option α} (h : Op.step m t (.load x o) k = .ok r t' m') :
    ∃ msg, l.hist[j - 1]? = some msg ∧ (r = some msg.val ∨ r = some c) := by
  obtain ⟨i, hi, hmem⟩ := step_mem m t (.load x o) k
  have hne : (Op.load x o : Op α).options m t ≠ [] := by
    simp only [Op.options, hx, Option.map_some, Option.getD_some]
    intro he
    have := hc.le
    have := hc.pos
    simp only [readable] at he
    split at he
    · simp at he
    · have hle := seenUpTo_le_length t.cur l.hist
      unfold SeenFrom at hs
      simp at he; omega
  have hmem := hmem hne
  simp only [Op.options, hx, Option.map_some, Option.getD_some] at hmem
  obtain ⟨hge, hlt⟩ := readable_ge hc hs hmem
  have hj : j - 1 < l.hist.length := by have := hc.le; have := hc.pos; omega
  refine ⟨l.hist[j - 1], List.getElem?_eq_getElem hj, ?_⟩
  rw [hi] at h
  simp only [Op.stepAt, hx, List.getElem?_eq_getElem hlt] at h
  split at h
  · cases h
  · simp only [Out.ok.injEq] at h
    obtain ⟨rfl, -, -⟩ := h
    by_cases he : i = j - 1
    · subst he; exact .inl rfl
    · exact .inr (congrArg some (hc.tail i _ (by omega) (List.getElem?_eq_getElem hlt)))

omit [DecidableEq α] in
/-- The last value of a location in the pattern is v0 or c. -/
theorem last_const {l : Loc α} {j : Nat} {c : α} (hc : ConstFrom l j c) :
    ∃ msg, l.hist[j - 1]? = some msg ∧ (lastVal l = some msg.val ∨ lastVal l = some c) := by
  have hj : j - 1 < l.hist.length := by have := hc.le; have := hc.pos; omega
  refine ⟨l.hist[j - 1], List.getElem?_eq_getElem hj, ?_⟩
  have hlast : lastVal l = some l.hist[l.hist.length - 1].val := by
    simp [lastVal, List.getLast?_eq_getElem?, List.getElem?_eq_getElem (by omega :
      l.hist.length - 1 < l.hist.length)]
  rw [hlast]
  by_cases he : l.hist.length - 1 = j - 1
  · simp [he]
  · exact .inr (congrArg some (hc.tail _ _ (by omega) (List.getElem?_eq_getElem (by omega))))

/--
(b), stores. A store of c by a task that saw message j - 1, with any ordering and choice, keeps
the pattern: message j - 1 stays where it is, every message from j on holds c, and every task
that had seen message j - 1 still has.
-/
theorem store_const {m m' : Mem α} {x : Nat} {l : Loc α} (hx : m.loc x = some l) {j : Nat}
    {c : α} (hc : ConstFrom l j c) {t t' : TView} (hs : SeenFrom l j t) {o : Ord} {k : Nat}
    {r : Option α} (h : Op.step m t (.store x c o) k = .ok r t' m') :
    ∃ l', m'.loc x = some l' ∧ ConstFrom l' j c ∧ l'.hist[j - 1]? = l.hist[j - 1]? ∧
      ∀ u : TView, SeenFrom l j u → SeenFrom l' j u := by
  obtain ⟨p, hp, hmem⟩ := step_mem m t (.store x c o) k
  have hle := seenUpTo_le_length t.cur l.hist
  unfold SeenFrom at hs
  have hne : (Op.store x c o : Op α).options m t ≠ [] := by
    simp only [Op.options, hx, Option.map_some, Option.getD_some, slots]
    split
    · simp
    · intro he
      have hin : l.hist.length ∈ (List.range' (seenUpTo t.cur l.hist)
          (l.hist.length + 1 - seenUpTo t.cur l.hist)).filter
            (fun p => p == 0 || !gluedAt l.hist (p - 1)) := by
        rw [List.mem_filter, List.mem_range'_1]
        refine ⟨by omega, ?_⟩
        simp [hc.free]
      rw [he] at hin
      simp at hin
  have hmem := hmem hne
  simp only [Op.options, hx, Option.map_some, Option.getD_some, slots] at hmem
  have hpj : j ≤ p := by
    have := hc.le
    split at hmem
    · simp at hmem; omega
    · rw [List.mem_filter, List.mem_range'_1] at hmem; omega
  rw [hp] at h
  simp only [Op.stepAt, hx] at h
  split at h
  · cases h
  · rename_i hb
    have hpl : p ≤ l.hist.length := by
      simp only [Bool.or_eq_true, not_or, Bool.not_eq_true, decide_eq_false_iff_not,
        Nat.not_lt] at hb
      exact hb.2
    simp only [Out.ok.injEq] at h
    obtain ⟨-, -, rfl⟩ := h
    refine ⟨_, loc_set_self hx _ _, ⟨hc.pos, ?_, ?_, ?_⟩, ?_, fun u hu => ?_⟩
    · simp only [insertAt, List.length_append, List.length_take, List.length_singleton,
        List.length_drop]
      have := hc.le
      omega
    · intro i msg hi hm
      rw [insertAt_getElem? _ hpl] at hm
      split at hm
      · exact hc.tail i msg hi hm
      · split at hm
        · cases hm; rfl
        · exact hc.tail (i - 1) msg (by omega) hm
    · intro i
      simp only [gluedAt]
      rw [insertAt_getElem? _ hpl]
      split
      · exact hc.free i
      · split
        · rfl
        · exact hc.free (i - 1)
    · show (insertAt l.hist p _)[j - 1]? = _
      rw [insertAt_getElem? _ hpl]
      have hjp : j - 1 < p := by have := hc.pos; omega
      simp only [hjp, ↓reduceIte]
    · exact Nat.le_trans hu (seenUpTo_insertAt _ _ hpl _)

/-- Location 0: an old value 5, then v0 = 0 when the phase starts (index 1), then one store of
c = 1 in the phase. -/
def phase : Mem Nat :=
  ⟨[some ⟨[⟨5, 0, [0], false, []⟩, ⟨0, 1, [0, 1], false, []⟩, ⟨1, 2, [0, 1, 2], false, []⟩],
    false, 0, [], []⟩], [], 3⟩

theorem phase_const : ∃ l, phase.loc 0 = some l ∧ ConstFrom l 2 1 :=
  ⟨_, rfl, ⟨by decide, by decide, fun i msg hi hm => by
    match i, hi, hm with
    | 2, _, hm => cases hm; rfl
    | n + 3, _, hm => simp at hm, fun i => by
    match i with
    | 0 => rfl
    | 1 => rfl
    | 2 => rfl
    | n + 3 => simp [gluedAt]⟩⟩

/-- Outside (b): a task that has not seen the start of the phase (it saw only the creation) may
read 5, neither v0 nor c. -/
theorem unseen_stale : outVal (Op.step phase sawCreation (.load 0 .rlx) 0) = some (some 5) := by
  decide

/-- A task that saw the start of the phase. -/
def sawPhase : TView := ⟨[0, 1], [], [], [0, 1], [], []⟩

/-- Outside (b): after a store of 2, which is not c, a load in the phase may return 2. -/
theorem otherStore_read :
    ((outMem (Op.step phase sawPhase (.store 0 2 .rlx) 0)).map fun m =>
      outVal (Op.step m sawPhase (.load 0 .rlx) 1)) = some (some (some 2)) := by decide

end Commonware.Weak.Robust
