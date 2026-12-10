import Commonware.Core.WeakCount

/-!
# The count model of Core/WeakCount.lean runs on the weak semantics

Core/WeakCount.lean states the count of `owner.rs` as steps of its own (`St`). Here the count
is location 0 of a memory of Core/Weak.lean, and every access to it is `Op.step` with the view
of the task that runs it. `abs` reads a `St` off such a state: the messages without their glue
flags, and as `seen u` the last index whose id is in the cur of `u`. Every weak step of the
protocol is a step of `St` between the abstractions (`abs_step`). So `rely_stable`,
`uniq_of_read_one` and `final_of_dec_one` hold of the weak runs (`winv_of_reach`,
`wuniq_of_read_one`, `wfinal_of_dec_one`).

Two facts carry it, the two that Core/WeakCount.lean took as the definition of its steps:

```text
 rmw_last     an RMW that is not ub reads the last message, because every earlier message is
              glued: every write after the creation is an RMW, and an RMW glues what it read
 seen_load    after a load of index i the last message id in cur is the one at i: the load may
              not read before what cur has seen (coherence), and nothing it adds names a later
              message (ids are fresh, a message's view names no later message)
```

Handles and payload accesses stay ghost, as in Core/WeakCount.lean: a payload access is an event
in the view of its task, and a handle passes through a synchronizing hand-over.
-/

namespace Commonware.Weak.Count

open Commonware.Weak

/-! ## The last message an id of a view names -/

section seen

variable {α : Type}

theorem seenUpTo_ge {cur : View} {h : List (Msg α)} {i : Nat} {m : Msg α} (hm : h[i]? = some m)
    (hc : m.id ∈ cur) : i + 1 ≤ seenUpTo cur h := by
  induction h generalizing i with
  | nil => simp at hm
  | cons a rest ih =>
    simp only [seenUpTo]
    cases i with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hm
      subst hm
      by_cases hr : seenUpTo cur rest > 0
      · simp only [hr, ite_true]; omega
      · simp [hr, hc]
    | succ j =>
      have := ih (by simpa using hm)
      simp only [show seenUpTo cur rest > 0 by omega, ite_true]
      omega

theorem seenUpTo_le {cur : View} {h : List (Msg α)} {k : Nat}
    (hk : ∀ j m, k ≤ j → h[j]? = some m → m.id ∉ cur) : seenUpTo cur h ≤ k := by
  induction h generalizing k with
  | nil => simp [seenUpTo]
  | cons a rest ih =>
    simp only [seenUpTo]
    cases k with
    | zero =>
      have hr := ih (k := 0) fun j m _ hm => hk (j + 1) m (Nat.zero_le _) (by simpa using hm)
      have ha := hk 0 a (Nat.le_refl _) rfl
      simp [show seenUpTo cur rest = 0 by omega, ha]
    | succ k =>
      have hr := ih (k := k) fun j m hj hm => hk (j + 1) m (by omega) (by simpa using hm)
      by_cases h0 : seenUpTo cur rest > 0
      · simp only [h0, ite_true]; omega
      · simp only [h0, ite_false]; split <;> omega

theorem seenUpTo_found {cur : View} {h : List (Msg α)} {k : Nat} (hs : seenUpTo cur h = k + 1) :
    ∃ m, h[k]? = some m ∧ m.id ∈ cur := by
  induction h generalizing k with
  | nil => simp [seenUpTo] at hs
  | cons a rest ih =>
    simp only [seenUpTo] at hs
    by_cases h0 : seenUpTo cur rest > 0
    · simp only [h0, ite_true] at hs
      cases k with
      | zero => omega
      | succ k =>
        obtain ⟨m, hm, hc⟩ := ih (k := k) (by omega)
        exact ⟨m, by simpa using hm, hc⟩
    · simp only [h0, ite_false] at hs
      by_cases ha : a.id ∈ cur
      · simp only [ha, List.contains_iff_mem, ite_true] at hs
        have : k = 0 := by omega
        subst this
        exact ⟨a, rfl, ha⟩
      · simp [ha] at hs

theorem seenUpTo_snoc (cur : View) (h : List (Msg α)) (m : Msg α) :
    seenUpTo cur (h ++ [m]) = if m.id ∈ cur then h.length + 1 else seenUpTo cur h := by
  induction h with
  | nil => by_cases hc : m.id ∈ cur <;> simp [seenUpTo, hc]
  | cons a rest ih =>
    simp only [List.cons_append, seenUpTo, ih]
    by_cases hc : m.id ∈ cur
    · simp [hc]
    · simp only [hc, ite_false]

theorem seenUpTo_ext {c1 c2 : View} {h : List (Msg α)}
    (he : ∀ m ∈ h, (m.id ∈ c1 ↔ m.id ∈ c2)) : seenUpTo c1 h = seenUpTo c2 h := by
  induction h with
  | nil => rfl
  | cons a rest ih =>
    simp only [seenUpTo]
    rw [ih fun m hm => he m (List.mem_cons_of_mem _ hm)]
    have := he a List.mem_cons_self
    by_cases ha : a.id ∈ c1
    · simp [ha, this.mp ha]
    · simp [ha, show a.id ∉ c2 from fun h => ha (this.mpr h)]

theorem seenUpTo_map {β : Type} (cur : View) (h : List (Msg α)) (g : Msg α → Msg β)
    (hg : ∀ m, (g m).id = m.id) : seenUpTo cur (h.map g) = seenUpTo cur h := by
  induction h with
  | nil => rfl
  | cons a rest ih => simp only [List.map_cons, seenUpTo, ih, hg]

theorem seenUpTo_le_length (cur : View) (h : List (Msg α)) : seenUpTo cur h ≤ h.length := by
  induction h with
  | nil => simp [seenUpTo]
  | cons a rest ih =>
    simp only [seenUpTo, List.length_cons]
    split
    · omega
    · split <;> omega

theorem seenUpTo_mono {c1 c2 : View} {h : List (Msg α)} (hs : ∀ x ∈ c1, x ∈ c2) :
    seenUpTo c1 h ≤ seenUpTo c2 h := by
  cases hk : seenUpTo c1 h with
  | zero => exact Nat.zero_le _
  | succ k =>
    obtain ⟨m, hm, hc⟩ := seenUpTo_found hk
    exact seenUpTo_ge hm (hs _ hc)

theorem seenUpTo_join (c1 c2 : View) (h : List (Msg α)) :
    seenUpTo (c1.join c2) h = max (seenUpTo c1 h) (seenUpTo c2 h) := by
  have h1 := seenUpTo_mono (h := h) (c1 := c1) (c2 := c1.join c2)
    fun x hx => (mem_join _ _ _).mpr (.inl hx)
  have h2 := seenUpTo_mono (h := h) (c1 := c2) (c2 := c1.join c2)
    fun x hx => (mem_join _ _ _).mpr (.inr hx)
  have h3 : seenUpTo (c1.join c2) h ≤ max (seenUpTo c1 h) (seenUpTo c2 h) := by
    apply seenUpTo_le
    intro j m hj hm hc
    rcases (mem_join _ _ _).mp hc with hc | hc
    · have := seenUpTo_ge hm hc; omega
    · have := seenUpTo_ge (cur := c2) hm hc; omega
  omega

end seen

/-! ## The protocol on the weak semantics -/

/-- `fetch_add(1, Relaxed)` of `clone_shared` on the count, location 0. -/
def cloneOp : Op Nat := .rmw 0 (· + 1) .rlx

/-- `fetch_sub(1, Release)` of `drop_unless_unique`. -/
def decOp : Op Nat := .rmw 0 (· - 1) .rel

/-- A state of the protocol on the weak semantics: the memory, whose location 0 is the count, the
view of each task, and the ghost handles and payload accesses of Core/WeakCount.lean. -/
structure WSt where
  mem : Mem Nat
  view : Nat → TView
  handles : List Nat
  pay : List Nat

/-- The messages of the count in a memory. -/
def histOf (m : Mem Nat) : List (Msg Nat) := ((m.loc 0).map (·.hist)).getD []

/-- The steps of the protocol. A count access is `Op.step` with the view of its task and any
oracle choice `k` that is not ub. A payload read and a hand-over are as in Core/WeakCount.lean. -/
inductive WStep : WSt → WSt → Prop where
  | clone (ws : WSt) (u k : Nat) (r : Option Nat) (t : TView) (m : Mem Nat) :
      u ∈ ws.handles → Op.step ws.mem (ws.view u) cloneOp k = .ok r t m →
      WStep ws ⟨m, upd ws.view u t, u :: ws.handles, ws.pay⟩
  | dec (ws : WSt) (u k : Nat) (r : Option Nat) (t : TView) (m : Mem Nat) :
      u ∈ ws.handles → Op.step ws.mem (ws.view u) decOp k = .ok r t m →
      WStep ws ⟨m, upd ws.view u t, remove1 u ws.handles, ws.pay⟩
  | load (ws : WSt) (u k : Nat) (o : Ord) (r : Option Nat) (t : TView) (m : Mem Nat) :
      Op.step ws.mem (ws.view u) (.load 0 o) k = .ok r t m →
      WStep ws ⟨m, upd ws.view u t, ws.handles, ws.pay⟩
  | fenceAcq (ws : WSt) (u : Nat) (t : TView) (m : Mem Nat) :
      Op.step ws.mem (ws.view u) (.fence .acq) 0 = .ok none t m →
      WStep ws ⟨m, upd ws.view u t, ws.handles, ws.pay⟩
  | payRead (ws : WSt) (u : Nat) : u ∈ ws.handles →
      WStep ws ⟨{ ws.mem with next := ws.mem.next + 1 },
        upd ws.view u ((ws.view u).add ws.mem.next), ws.handles, ws.mem.next :: ws.pay⟩
  | give (ws : WSt) (u w : Nat) : u ∈ ws.handles → u ≠ w →
      WStep ws ⟨ws.mem,
        upd ws.view w { ws.view w with cur := (ws.view w).cur.join (ws.view u).cur,
                                       hb := (ws.view w).hb.join (ws.view u).hb },
        w :: remove1 u ws.handles, ws.pay⟩

/-- The record as `with_refs` makes it: the count created with value 1 by task 0, which holds
the one handle. -/
def winit : WSt :=
  ⟨⟨[some ⟨[⟨1, 0, [0], false, []⟩], false, 0, [], []⟩], [], 1⟩,
    upd (fun _ => TView.empty) 0 ⟨[0], [], [], [0], [], []⟩, [0], []⟩

/-- `winit` is what the creation of the count gives, from an empty memory and view. -/
theorem winit_create :
    (Op.create 0 1 false).stepAt (⟨[none], [], 0⟩ : Mem Nat) TView.empty 0 =
      .ok none ⟨[0], [], [], [0], [], []⟩ winit.mem := by
  rfl

/-- The states that weak steps reach from `winit`. -/
inductive WReach : WSt → Prop where
  | init : WReach winit
  | step {ws ws' : WSt} : WReach ws → WStep ws ws' → WReach ws'

/-- The messages without their glue flags. -/
def unglue (h : List (Msg Nat)) : List (Msg Nat) := h.map fun m => { m with glued := false }

/-- The state of Core/WeakCount.lean that a weak state stands for. `seen u` is the index of the
last count message whose id is in the cur of `u`. -/
def abs (ws : WSt) : St where
  hist := unglue (histOf ws.mem)
  seen u := seenUpTo (ws.view u).cur (histOf ws.mem) - 1
  view := ws.view
  handles := ws.handles
  pay := ws.pay
  next := ws.mem.next

/-- What the weak states of the protocol keep. -/
structure WInv (ws : WSt) : Prop where
  loc : ∃ l, ws.mem.loc 0 = some l ∧ l.sc = false ∧ l.naReads = []
  ne : histOf ws.mem ≠ []
  glued : ∀ i : Nat, i + 1 < (histOf ws.mem).length → gluedAt (histOf ws.mem) i = true
  free : gluedAt (histOf ws.mem) ((histOf ws.mem).length - 1) = false
  ids : ∀ (i j : Nat) (mi mj : Msg Nat), i < j → (histOf ws.mem)[i]? = some mi → (histOf ws.mem)[j]? = some mj →
    mi.id < mj.id
  fresh : ∀ m ∈ histOf ws.mem, m.id < ws.mem.next
  vfresh : ∀ u x : Nat, x ∈ (ws.view u).cur ∨ x ∈ (ws.view u).acq → x < ws.mem.next
  mfresh : ∀ m ∈ histOf ws.mem, ∀ x ∈ m.view, x < ws.mem.next
  rel : ∀ u : Nat, (ws.view u).rel = []
  mview : ∀ (i j : Nat) (mi mj : Msg Nat), i < j → (histOf ws.mem)[i]? = some mi → (histOf ws.mem)[j]? = some mj →
    mj.id ∉ mi.view
  acq : ∀ (u j : Nat) (mj : Msg Nat), (histOf ws.mem)[j]? = some mj → mj.id ∈ (ws.view u).acq →
    j + 1 ≤ seenUpTo (ws.view u).cur (histOf ws.mem)

/-! ## What one access of the count does -/

theorem histOf_eq {m : Mem Nat} {l : Loc Nat} (h : m.loc 0 = some l) : histOf m = l.hist := by
  simp [histOf, h]

theorem loc_set {m : Mem Nat} {l : Loc Nat} (h : m.loc 0 = some l) (l' : Loc Nat) (n : Nat) :
    ({ m with locs := m.locs.set 0 (some l'), next := n } : Mem Nat).loc 0 = some l' := by
  have hlt : 0 < m.locs.length := by
    rcases Nat.lt_or_ge 0 m.locs.length with h0 | h0
    · exact h0
    · simp [Mem.loc, List.getElem?_eq_none (by omega : m.locs.length ≤ 0)] at h
  simp [Mem.loc, hlt]

theorem glue_length (h : List (Msg Nat)) (i : Nat) : (glue h i).length = h.length := by
  simp [glue]

/--
Link (a). An RMW of the count that is not ub reads the last message, the one message that is
not glued, and appends its own message after it.
-/
theorem rmw_step {ws : WSt} {t t' : TView} {f : Nat → Nat} {o : Ord} {k : Nat}
    {r : Option Nat} {m' : Mem Nat} (I : WInv ws)
    (h : Op.step ws.mem t (.rmw 0 f o) k = .ok r t' m') :
    ∃ msg, (histOf ws.mem)[(histOf ws.mem).length - 1]? = some msg ∧ r = some msg.val ∧
      t' = loadView t o msg ws.mem.next ∧ m'.next = ws.mem.next + 1 ∧
      histOf m' = glue (histOf ws.mem) ((histOf ws.mem).length - 1) ++
        [⟨f msg.val, ws.mem.next,
          ((if o.isRel then t.cur else t.rel).join [ws.mem.next]).join msg.view, false,
          (if o.isRel then t.hb.join [ws.mem.next] else t.relHb).join msg.hb⟩] ∧
      ∃ l', m'.loc 0 = some l' ∧ l'.sc = false ∧ l'.naReads = [] := by
  obtain ⟨l, hl, hsc, hna⟩ := I.loc
  have hh := histOf_eq hl
  obtain ⟨i, h⟩ : ∃ i, (Op.rmw 0 f o).stepAt ws.mem t i = .ok r t' m' := ⟨_, h⟩
  simp only [Op.stepAt, hl, rmwAt] at h
  cases hi : l.hist[i]? with
  | none => simp [hi] at h
  | some msg =>
    simp only [hi] at h
    split at h
    · cases h
    · rename_i hb
      simp only [Bool.or_eq_true, not_or, Bool.not_eq_true] at hb
      have hg : msg.glued = false := hb.2
      have hlast : i = l.hist.length - 1 := by
        have hlt : i < l.hist.length := by
          rcases Nat.lt_or_ge i l.hist.length with h0 | h0
          · exact h0
          · simp [List.getElem?_eq_none h0] at hi
        rcases Nat.lt_or_ge (i + 1) l.hist.length with h1 | h1
        · have := I.glued i (by rw [hh]; exact h1)
          rw [hh] at this
          simp [gluedAt, hi, hg] at this
        · omega
      subst hlast
      simp only [Out.ok.injEq] at h
      obtain ⟨rfl, rfl, rfl⟩ := h
      refine ⟨msg, by rw [hh]; exact hi, rfl, rfl, rfl, ?_, _, loc_set hl _ _, hsc, hna⟩
      rw [histOf_eq (loc_set hl _ _), hh]
      simp only [insertAt]
      have hlen := glue_length l.hist (l.hist.length - 1)
      have hpos : 0 < l.hist.length := by
        rcases Nat.lt_or_ge 0 l.hist.length with h0 | h0
        · exact h0
        · simp [List.getElem?_eq_none (by omega : l.hist.length ≤ l.hist.length - 1)] at hi
      rw [List.take_of_length_le (by omega), List.drop_of_length_le (by omega), List.append_nil]

theorem hist_pos {ws : WSt} (I : WInv ws) : 0 < (histOf ws.mem).length := by
  cases h : histOf ws.mem with
  | nil => exact absurd h I.ne
  | cons _ _ => simp

/--
Link (b), its first half. A load of the count that is not ub reads an index at or after the
last one whose id is in cur: the options of `Op.step` are `readable`.
-/
theorem load_step {ws : WSt} {t t' : TView} {o : Ord} {k : Nat} {r : Option Nat}
    {m' : Mem Nat} (I : WInv ws) (h : Op.step ws.mem t (.load 0 o) k = .ok r t' m') :
    ∃ i msg, (histOf ws.mem)[i]? = some msg ∧ seenUpTo t.cur (histOf ws.mem) ≤ i + 1 ∧
      r = some msg.val ∧ t' = loadView t o msg ws.mem.next ∧ m'.next = ws.mem.next + 1 ∧
      histOf m' = histOf ws.mem ∧ ∃ l', m'.loc 0 = some l' ∧ l'.sc = false ∧ l'.naReads = [] := by
  obtain ⟨l, hl, hsc, hna⟩ := I.loc
  have hh := histOf_eq hl
  have hpos := hist_pos I
  rw [hh] at hpos
  have hopt : (Op.load 0 o : Op Nat).options ws.mem t =
      List.range' (seenUpTo t.cur l.hist - 1) (l.hist.length - (seenUpTo t.cur l.hist - 1)) := by
    simp [Op.options, hl, readable, hsc]
  have hle := seenUpTo_le_length t.cur l.hist
  have hlen : 0 < ((Op.load 0 o : Op Nat).options ws.mem t).length := by
    rw [hopt, List.length_range']; omega
  obtain ⟨i, hi, h⟩ : ∃ i, i ∈ (Op.load 0 o : Op Nat).options ws.mem t ∧
      (Op.load 0 o).stepAt ws.mem t i = .ok r t' m' := by
    refine ⟨_, ?_, h⟩
    simp only [List.getElem?_eq_getElem (Nat.mod_lt _ hlen), Option.getD_some]
    exact List.getElem_mem _
  rw [hopt, List.mem_range'_1] at hi
  simp only [Op.stepAt, hl] at h
  cases hm : l.hist[i]? with
  | none => simp [hm] at h
  | some msg =>
    simp only [hm] at h
    split at h
    · cases h
    · simp only [Out.ok.injEq] at h
      obtain ⟨rfl, rfl, rfl⟩ := h
      refine ⟨i, msg, by rw [hh]; exact hm, by rw [hh]; omega, rfl, rfl, rfl, ?_, _,
        loc_set hl _ _, hsc, hna⟩
      simp [histOf_eq (loc_set hl _ _), hh]

/-- An acquire fence joins `acq` into `cur` and changes no memory. -/
theorem fence_step {m m' : Mem Nat} {t t' : TView}
    (h : Op.step m t (.fence .acq) 0 = .ok none t' m') :
    t' = { t with cur := t.cur.join t.acq, hb := t.hb.join t.acqHb } ∧ m' = m := by
  simp only [Op.step, Op.stepAt, Out.ok.injEq] at h
  exact ⟨h.2.1.symm, h.2.2.symm⟩

/-! ## The abstraction -/

theorem unglue_glue (h : List (Msg Nat)) (i : Nat) : unglue (glue h i) = unglue h := by
  induction h generalizing i with
  | nil => simp [unglue, glue]
  | cons a l ih =>
    cases i with
    | zero => simp [unglue, glue, List.modify_zero_cons]
    | succ i =>
      simp only [glue, List.modify_succ_cons, unglue, List.map_cons]
      exact congrArg _ (ih i)

theorem seenUpTo_unglue (cur : View) (h : List (Msg Nat)) :
    seenUpTo cur (unglue h) = seenUpTo cur h :=
  seenUpTo_map cur h _ fun _ => rfl

theorem seenUpTo_glue (cur : View) (h : List (Msg Nat)) (i : Nat) :
    seenUpTo cur (glue h i) = seenUpTo cur h := by
  rw [← seenUpTo_unglue cur (glue h i), unglue_glue, seenUpTo_unglue]

theorem glue_getElem? (h : List (Msg Nat)) (i j : Nat) :
    (glue h i)[j]? = h[j]?.map fun m => if i = j then { m with glued := true } else m := by
  simp [glue, List.getElem?_modify]

theorem St.ext' {a b : St} (h1 : a.hist = b.hist) (h2 : ∀ u, a.seen u = b.seen u)
    (h3 : ∀ u, a.view u = b.view u) (h4 : a.handles = b.handles) (h5 : a.pay = b.pay)
    (h6 : a.next = b.next) : a = b := by
  obtain ⟨_, _, _, _, _, _⟩ := a
  obtain ⟨_, _, _, _, _, _⟩ := b
  simp only [St.mk.injEq]
  exact ⟨h1, funext h2, funext h3, h4, h5, h6⟩

theorem loadView_unglue (t : TView) (o : Ord) (m : Msg Nat) (e : Nat) :
    loadView t o { m with glued := false } e = loadView t o m e := rfl

theorem abs_last (ws : WSt) : (abs ws).last = (histOf ws.mem).length - 1 := by
  simp [St.last, abs, unglue]

theorem abs_msg {ws : WSt} {i : Nat} {m : Msg Nat} (h : (histOf ws.mem)[i]? = some m) :
    (abs ws).msg i = { m with glued := false } := by
  simp [St.msg, abs, unglue, List.getElem?_map, h]

theorem abs_val {ws : WSt} {i : Nat} {m : Msg Nat} (h : (histOf ws.mem)[i]? = some m) :
    (abs ws).val i = m.val := by
  simp [St.val, abs, unglue, List.getElem?_map, h]

/-- A fresh event names no message of the count. -/
theorem seenUpTo_fresh {ws : WSt} (I : WInv ws) {c : View} (hc : ∀ x ∈ c, ws.mem.next ≤ x) :
    seenUpTo c (histOf ws.mem) = 0 := by
  have := seenUpTo_le (k := 0) (cur := c) (h := histOf ws.mem) fun j m _ hm hx => by
    have := I.fresh m (List.mem_of_getElem? hm)
    have := hc _ hx
    omega
  omega

theorem seenUpTo_join_fresh {ws : WSt} (I : WInv ws) (c : View) {d : View}
    (hd : ∀ x ∈ d, ws.mem.next ≤ x) :
    seenUpTo (c.join d) (histOf ws.mem) = seenUpTo c (histOf ws.mem) := by
  rw [seenUpTo_join, seenUpTo_fresh I hd]
  omega

theorem loadView_e (t : TView) (o : Ord) (m : Msg Nat) (e : Nat) : e ∈ (loadView t o m e).cur := by
  unfold loadView
  split <;> simp [mem_join]

theorem loadView_id (t : TView) (o : Ord) (m : Msg Nat) (e : Nat) :
    m.id ∈ (loadView t o m e).cur := by
  unfold loadView
  split <;> simp [mem_join]

theorem loadView_rel (t : TView) (o : Ord) (m : Msg Nat) (e : Nat) :
    (loadView t o m e).rel = t.rel := by
  unfold loadView
  split <;> rfl

/-- The cur of a load: the old cur, the message read, the event, and the message view only when
the load acquires. -/
theorem loadView_cur_mem (t : TView) (o : Ord) (m : Msg Nat) (e x : Nat)
    (h : x ∈ (loadView t o m e).cur) :
    x ∈ t.cur ∨ x = m.id ∨ x = e ∨ (o.isAcq = true ∧ x ∈ m.view) := by
  unfold loadView at h
  split at h <;> rename_i ho <;> simp [mem_join] at h
  · rcases h with (h | h | h) | h <;> simp_all
  · rcases h with h | h | h <;> simp_all

theorem loadView_acq_mem (t : TView) (o : Ord) (m : Msg Nat) (e x : Nat)
    (h : x ∈ (loadView t o m e).acq) : x ∈ t.acq ∨ x ∈ m.view := by
  unfold loadView at h
  split at h <;> simp [mem_join] at h <;> simp_all

/-- What a load adds to cur and acq. -/
theorem loadView_mem (t : TView) (o : Ord) (m : Msg Nat) (e x : Nat)
    (h : x ∈ (loadView t o m e).cur ∨ x ∈ (loadView t o m e).acq) :
    x ∈ t.cur ∨ x ∈ t.acq ∨ x = m.id ∨ x = e ∨ x ∈ m.view := by
  rcases h with h | h
  · rcases loadView_cur_mem t o m e x h with h | h | h | ⟨-, h⟩ <;> simp [h]
  · rcases loadView_acq_mem t o m e x h with h | h <;> simp [h]

theorem upd_view_ne {v : Nat → TView} {u x : Nat} {t : TView} (h : x ≠ u) :
    upd v u t x = v x := upd_ne v t h

theorem unglue_snoc (h : List (Msg Nat)) (m : Msg Nat) :
    unglue (h ++ [m]) = unglue h ++ [{ m with glued := false }] := by
  simp [unglue]

/-- An entry of the history after an RMW: an old message with its id, view and value, or the new
one. -/
theorem snoc_get {h : List (Msg Nat)} {k j : Nat} {new m' : Msg Nat}
    (hj : (glue h k ++ [new])[j]? = some m') :
    (∃ m, h[j]? = some m ∧ m'.id = m.id ∧ m'.view = m.view ∧ m'.val = m.val) ∨
      (j = h.length ∧ m' = new) := by
  rcases Nat.lt_or_ge j h.length with hlt | hge
  · left
    rw [List.getElem?_append_left (by rw [glue_length]; exact hlt), glue_getElem?] at hj
    cases hm : h[j]? with
    | none => simp [hm] at hj
    | some m =>
      rw [hm] at hj
      simp only [Option.map_some, Option.some.injEq] at hj
      subst hj
      refine ⟨m, rfl, ?_⟩
      split <;> simp
  · right
    rw [List.getElem?_append_right (by rw [glue_length]; exact hge), glue_length] at hj
    rcases Nat.lt_or_ge (j - h.length) 1 with h1 | h1
    · have : j = h.length := by omega
      subst this
      simp at hj
      exact ⟨rfl, hj.symm⟩
    · rw [List.getElem?_eq_none (by simp; omega)] at hj
      cases hj

theorem mem_getElem? {l : List (Msg Nat)} {m : Msg Nat} (h : m ∈ l) :
    ∃ j : Nat, l[j]? = some m := by
  obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem h
  exact ⟨j, List.getElem?_eq_getElem hj⟩

/-- An RMW of the count by task `u` is `St.rmw` of the abstraction, and keeps `WInv`. -/
theorem abs_rmw {ws : WSt} {u k : Nat} {f : Nat → Nat} {o : Ord} {r : Option Nat} {t : TView}
    {m' : Mem Nat} (I : WInv ws) (h : Op.step ws.mem (ws.view u) (.rmw 0 f o) k = .ok r t m')
    (hs : List Nat) :
    abs ⟨m', upd ws.view u t, hs, ws.pay⟩ =
        { (abs ws).rmw u o (f ((abs ws).val (abs ws).last)) with handles := hs } ∧
      r = some ((abs ws).val (abs ws).last) ∧ WInv ⟨m', upd ws.view u t, hs, ws.pay⟩ := by
  obtain ⟨msg, hmsg, rfl, rfl, hnext, hhist, hloc⟩ := rmw_step I h
  have hpos := hist_pos I
  have hlast := abs_last ws
  have hval := abs_val hmsg
  have hm := abs_msg hmsg
  have hglen := glue_length (histOf ws.mem) ((histOf ws.mem).length - 1)
  have hmid : msg.id < ws.mem.next := I.fresh msg (List.mem_of_getElem? hmsg)
  have hmv : ∀ z ∈ msg.view, z < ws.mem.next := I.mfresh msg (List.mem_of_getElem? hmsg)
  have hseen : ∀ x, seenUpTo (upd ws.view u (loadView (ws.view u) o msg ws.mem.next) x).cur
      (histOf m') = if x = u then (histOf ws.mem).length + 1
        else seenUpTo (ws.view x).cur (histOf ws.mem) := by
    intro x
    rw [hhist, seenUpTo_snoc, seenUpTo_glue, hglen]
    by_cases hx : x = u
    · subst hx; simp [loadView_e]
    · rw [upd_ne _ _ hx]
      have : ws.mem.next ∉ (ws.view x).cur := fun h => by have := I.vfresh x _ (.inl h); omega
      simp [hx, this]
  refine ⟨St.ext' ?_ ?_ ?_ rfl rfl ?_, by rw [hlast, hval], ?_⟩
  · show unglue (histOf m') = unglue (histOf ws.mem) ++
      [⟨f ((abs ws).val (abs ws).last), ws.mem.next,
        ((if o.isRel then (ws.view u).cur else (ws.view u).rel).join [ws.mem.next]).join
          ((abs ws).msg (abs ws).last).view, false,
        (if o.isRel then (ws.view u).hb.join [ws.mem.next] else (ws.view u).relHb).join
          ((abs ws).msg (abs ws).last).hb⟩]
    rw [hlast, hval, hm, hhist, unglue_snoc, unglue_glue]
  · intro x
    show seenUpTo _ _ - 1 = upd (abs ws).seen u (unglue (histOf ws.mem)).length x
    rw [hseen]
    by_cases hx : x = u
    · subst hx; simp [unglue]
    · simp only [hx, ite_false, upd_ne _ _ hx]; rfl
  · intro x
    show upd ws.view u (loadView (ws.view u) o msg ws.mem.next) x =
      upd ws.view u (loadView (ws.view u) o ((abs ws).msg (abs ws).last) ws.mem.next) x
    rw [hlast, hm, loadView_unglue]
  · exact hnext
  · refine ⟨hloc, by rw [hhist]; simp, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · intro i hi
      simp only at hi ⊢
      have hi2 : i < (histOf ws.mem).length := by rw [hhist] at hi; simp [hglen] at hi; omega
      rw [hhist]
      simp only [gluedAt]
      rw [List.getElem?_append_left (by rw [hglen]; omega), glue_getElem?]
      by_cases hi' : (histOf ws.mem).length - 1 = i
      · cases hx : (histOf ws.mem)[i]? with
        | none => rw [List.getElem?_eq_getElem hi2] at hx; cases hx
        | some _ => simp [hi']
      · have := I.glued i (by omega)
        simp only [gluedAt] at this
        cases hx : (histOf ws.mem)[i]? with
        | none => simp [hx] at this
        | some _ => simp_all
    · simp only
      rw [hhist]
      simp [gluedAt, hglen]
    · intro i j mi mj hij hi hj
      simp only at hi hj
      rw [hhist] at hi hj
      rcases snoc_get hj with ⟨m2, hm2, hid2, -, -⟩ | ⟨rfl, rfl⟩
      · rcases snoc_get hi with ⟨m1, hm1, hid1, -, -⟩ | ⟨rfl, -⟩
        · rw [hid1, hid2]; exact I.ids i j m1 m2 hij hm1 hm2
        · have := (List.getElem?_eq_some_iff.mp hm2).1
          omega
      · rcases snoc_get hi with ⟨m1, hm1, hid1, -, -⟩ | ⟨rfl, -⟩
        · rw [hid1]; exact I.fresh m1 (List.mem_of_getElem? hm1)
        · omega
    · intro m hmem
      simp only at hmem ⊢
      rw [hnext]
      rw [hhist] at hmem
      obtain ⟨j, hj⟩ := mem_getElem? hmem
      rcases snoc_get hj with ⟨m1, hm1, hid1, -, -⟩ | ⟨-, rfl⟩
      · rw [hid1]; have := I.fresh m1 (List.mem_of_getElem? hm1); omega
      · simp
    · intro x z hz
      simp only at hz ⊢
      rw [hnext]
      by_cases hx : x = u
      · subst hx
        rw [upd_self] at hz
        rcases loadView_mem _ _ _ _ _ hz with hz | hz | rfl | rfl | hz
        · have := I.vfresh x z (.inl hz); omega
        · have := I.vfresh x z (.inr hz); omega
        · omega
        · omega
        · have := hmv z hz; omega
      · rw [upd_ne _ _ hx] at hz
        have := I.vfresh x z hz; omega
    · intro m hmem z hz
      simp only at hmem ⊢
      rw [hnext]
      rw [hhist] at hmem
      obtain ⟨j, hj⟩ := mem_getElem? hmem
      rcases snoc_get hj with ⟨m1, hm1, -, hv1, -⟩ | ⟨-, rfl⟩
      · rw [hv1] at hz; have := I.mfresh m1 (List.mem_of_getElem? hm1) z hz; omega
      · simp only [mem_join, List.mem_cons, List.not_mem_nil, or_false] at hz
        rcases hz with (hz | rfl) | hz
        · split at hz
          · have := I.vfresh u z (.inl hz); omega
          · rw [I.rel u] at hz; cases hz
        · omega
        · have := hmv z hz; omega
    · intro x
      simp only
      by_cases hx : x = u
      · subst hx; rw [upd_self, loadView_rel, I.rel]
      · rw [upd_ne _ _ hx, I.rel]
    · intro i j mi mj hij hi hj
      simp only at hi hj
      rw [hhist] at hi hj
      rcases snoc_get hi with ⟨m1, hm1, -, hv1, -⟩ | ⟨rfl, -⟩
      · rw [hv1]
        rcases snoc_get hj with ⟨m2, hm2, hid2, -, -⟩ | ⟨-, rfl⟩
        · rw [hid2]; exact I.mview i j m1 m2 hij hm1 hm2
        · intro hz; have := I.mfresh m1 (List.mem_of_getElem? hm1) _ hz; simp at this
      · rcases snoc_get hj with ⟨m2, hm2, -, -, -⟩ | ⟨hjl, -⟩
        · have := (List.getElem?_eq_some_iff.mp hm2).1; omega
        · omega
    · intro x j mj hj hacq
      simp only at hj hacq ⊢
      rw [hseen]
      by_cases hx : x = u
      · simp only [hx, ite_true]
        have := (List.getElem?_eq_some_iff.mp hj).1
        rw [hhist] at this
        simp [hglen] at this
        omega
      · simp only [hx, ite_false]
        rw [upd_ne _ _ hx] at hacq
        rw [hhist] at hj
        rcases snoc_get hj with ⟨m1, hm1, hid1, -, -⟩ | ⟨-, rfl⟩
        · rw [hid1] at hacq; exact Nat.le_trans (I.acq x j m1 hm1 hacq) (Nat.le_refl _)
        · have := I.vfresh x _ (.inr hacq); simp at this

/--
Link (b). A load of the count by task `u` is `St.load` of the index it read, which `St.Step`
allows (at or after `seen u`), and keeps `WInv`. After it the last message id in the cur of
`u` is the one it read.
-/
theorem abs_load {ws : WSt} {u k : Nat} {o : Ord} {r : Option Nat} {t : TView} {m' : Mem Nat}
    (I : WInv ws) (h : Op.step ws.mem (ws.view u) (.load 0 o) k = .ok r t m') :
    ∃ i, (abs ws).seen u ≤ i ∧ i < (abs ws).hist.length ∧ r = some ((abs ws).val i) ∧
      abs ⟨m', upd ws.view u t, ws.handles, ws.pay⟩ = (abs ws).load u o i ∧
      WInv ⟨m', upd ws.view u t, ws.handles, ws.pay⟩ := by
  obtain ⟨i, msg, hmsg, hle, rfl, rfl, hnext, hhist, hloc⟩ := load_step I h
  have hi : i < (histOf ws.mem).length := (List.getElem?_eq_some_iff.mp hmsg).1
  have hmid : msg.id < ws.mem.next := I.fresh msg (List.mem_of_getElem? hmsg)
  have hmv : ∀ z ∈ msg.view, z < ws.mem.next := I.mfresh msg (List.mem_of_getElem? hmsg)
  have hcur : seenUpTo (loadView (ws.view u) o msg ws.mem.next).cur (histOf ws.mem) = i + 1 := by
    apply Nat.le_antisymm
    · apply seenUpTo_le
      intro j mj hj hmj hin
      rcases loadView_cur_mem _ _ _ _ _ hin with hin | hin | hin | ⟨-, hin⟩
      · have := seenUpTo_ge hmj hin; omega
      · have := I.ids i j msg mj (by omega) hmsg hmj; omega
      · have := I.fresh mj (List.mem_of_getElem? hmj); omega
      · exact I.mview i j msg mj (by omega) hmsg hmj hin
    · exact seenUpTo_ge hmsg (loadView_id _ _ _ _)
  have hseen : ∀ x, seenUpTo (upd ws.view u (loadView (ws.view u) o msg ws.mem.next) x).cur
      (histOf m') = if x = u then i + 1 else seenUpTo (ws.view x).cur (histOf ws.mem) := by
    intro x
    rw [hhist]
    by_cases hx : x = u
    · subst hx; simp [hcur]
    · simp [hx]
  refine ⟨i, ?_, by simp [abs, unglue]; exact hi, by rw [abs_val hmsg],
    St.ext' ?_ ?_ ?_ rfl rfl ?_, ?_⟩
  · show seenUpTo (ws.view u).cur (histOf ws.mem) - 1 ≤ i
    omega
  · show unglue (histOf m') = unglue (histOf ws.mem)
    rw [hhist]
  · intro x
    show seenUpTo _ _ - 1 = upd (abs ws).seen u i x
    rw [hseen]
    by_cases hx : x = u
    · subst hx; simp
    · simp only [hx, ite_false, upd_ne _ _ hx]; rfl
  · intro x
    show upd ws.view u (loadView (ws.view u) o msg ws.mem.next) x =
      upd ws.view u (loadView (ws.view u) o ((abs ws).msg i) ws.mem.next) x
    rw [abs_msg hmsg, loadView_unglue]
  · exact hnext
  · refine ⟨hloc, by rw [hhist]; exact I.ne, by rw [hhist]; exact I.glued,
      by rw [hhist]; exact I.free, by rw [hhist]; exact I.ids, ?_, ?_, ?_, ?_,
      by rw [hhist]; exact I.mview, ?_⟩
    · intro m hm
      simp only at hm ⊢
      rw [hhist] at hm
      rw [hnext]
      have := I.fresh m hm; omega
    · intro x z hz
      simp only at hz ⊢
      rw [hnext]
      by_cases hx : x = u
      · subst hx
        rw [upd_self] at hz
        rcases loadView_mem _ _ _ _ _ hz with hz | hz | rfl | rfl | hz
        · have := I.vfresh x z (.inl hz); omega
        · have := I.vfresh x z (.inr hz); omega
        · omega
        · omega
        · have := hmv z hz; omega
      · rw [upd_ne _ _ hx] at hz
        have := I.vfresh x z hz; omega
    · intro m hm z hz
      simp only at hm ⊢
      rw [hhist] at hm
      rw [hnext]
      have := I.mfresh m hm z hz; omega
    · intro x
      simp only
      by_cases hx : x = u
      · subst hx; rw [upd_self, loadView_rel, I.rel]
      · rw [upd_ne _ _ hx, I.rel]
    · intro x j mj hj hacq
      simp only at hj hacq ⊢
      rw [hseen]
      rw [hhist] at hj
      by_cases hx : x = u
      · subst hx
        simp only [ite_true]
        rw [upd_self] at hacq
        rcases loadView_acq_mem _ _ _ _ _ hacq with hacq | hacq
        · have := I.acq x j mj hj hacq; omega
        · rcases Nat.lt_or_ge i j with hij | hij
          · exact absurd hacq (I.mview i j msg mj hij hmsg hj)
          · omega
      · simp only [hx, ite_false]
        rw [upd_ne _ _ hx] at hacq
        exact I.acq x j mj hj hacq

/-- An acquire fence of task `u` is `St.fenceAcq`: what `acq` adds names no later message than
`cur` already does. -/
theorem abs_fence {ws : WSt} {u : Nat} {t : TView} {m' : Mem Nat} (I : WInv ws)
    (h : Op.step ws.mem (ws.view u) (.fence .acq) 0 = .ok none t m') :
    abs ⟨m', upd ws.view u t, ws.handles, ws.pay⟩ = (abs ws).fenceAcq u ∧
      WInv ⟨m', upd ws.view u t, ws.handles, ws.pay⟩ := by
  obtain ⟨rfl, rfl⟩ := fence_step h
  have hle : seenUpTo (ws.view u).acq (histOf ws.mem) ≤ seenUpTo (ws.view u).cur (histOf ws.mem) := by
    cases hk : seenUpTo (ws.view u).acq (histOf ws.mem) with
    | zero => exact Nat.zero_le _
    | succ k =>
      obtain ⟨m, hm, hc⟩ := seenUpTo_found hk
      exact I.acq u k m hm hc
  have hj : seenUpTo ((ws.view u).cur.join (ws.view u).acq) (histOf ws.mem) =
      seenUpTo (ws.view u).cur (histOf ws.mem) := by
    rw [seenUpTo_join]; omega
  refine ⟨St.ext' rfl ?_ (fun _ => rfl) rfl rfl rfl, ?_⟩
  · intro x
    show seenUpTo (upd ws.view u _ x).cur _ - 1 = seenUpTo (ws.view x).cur _ - 1
    by_cases hx : x = u
    · subst hx; rw [upd_self]; exact congrArg (· - 1) hj
    · rw [upd_ne _ _ hx]
  · refine ⟨I.loc, I.ne, I.glued, I.free, I.ids, I.fresh, ?_, I.mfresh, ?_, I.mview, ?_⟩
    · intro x z hz
      simp only at hz ⊢
      by_cases hx : x = u
      · subst hx
        rw [upd_self] at hz
        simp only [mem_join] at hz
        rcases hz with (hz | hz) | hz
        · exact I.vfresh x z (.inl hz)
        · exact I.vfresh x z (.inr hz)
        · exact I.vfresh x z (.inr hz)
      · rw [upd_ne _ _ hx] at hz; exact I.vfresh x z hz
    · intro x
      simp only
      by_cases hx : x = u
      · subst hx; rw [upd_self]; exact I.rel x
      · rw [upd_ne _ _ hx]; exact I.rel x
    · intro x j mj hjm hacq
      simp only at hjm hacq ⊢
      by_cases hx : x = u
      · subst hx
        rw [upd_self] at hacq ⊢
        exact Nat.le_trans (I.acq x j mj hjm hacq)
          (seenUpTo_mono fun z hz => (mem_join _ _ _).mpr (.inl hz))
      · rw [upd_ne _ _ hx] at hacq ⊢
        exact I.acq x j mj hjm hacq

/-- A payload read of task `u` is `St.payRead`: its fresh event names no message. -/
theorem abs_payRead {ws : WSt} {u : Nat} (I : WInv ws) :
    abs ⟨{ ws.mem with next := ws.mem.next + 1 }, upd ws.view u ((ws.view u).add ws.mem.next),
        ws.handles, ws.mem.next :: ws.pay⟩ = (abs ws).payRead u ∧
      WInv ⟨{ ws.mem with next := ws.mem.next + 1 }, upd ws.view u ((ws.view u).add ws.mem.next),
        ws.handles, ws.mem.next :: ws.pay⟩ := by
  have hh : histOf { ws.mem with next := ws.mem.next + 1 } = histOf ws.mem := rfl
  have hj := seenUpTo_join_fresh I (ws.view u).cur (d := [ws.mem.next]) (by simp)
  refine ⟨St.ext' rfl ?_ (fun _ => rfl) rfl rfl rfl, ?_⟩
  · intro x
    show seenUpTo (upd ws.view u _ x).cur (histOf ws.mem) - 1 = seenUpTo (ws.view x).cur _ - 1
    by_cases hx : x = u
    · subst hx; rw [upd_self]; exact congrArg (· - 1) hj
    · rw [upd_ne _ _ hx]
  · obtain ⟨loc, ne, glued, free, ids, fresh, vfresh, mfresh, rel, mview, acq⟩ := I
    refine ⟨loc, ne, glued, free, ids, fun m hm => by have := fresh m hm; simp; omega, ?_,
      fun m hm z hz => by have := mfresh m hm z hz; simp; omega, ?_, mview, ?_⟩
    · intro x z hz
      simp only at hz ⊢
      by_cases hx : x = u
      · subst hx
        rw [upd_self] at hz
        simp only [TView.add, mem_join, List.mem_cons, List.not_mem_nil, or_false] at hz
        rcases hz with (hz | rfl) | hz
        · have := vfresh x z (.inl hz); omega
        · omega
        · have := vfresh x z (.inr hz); omega
      · rw [upd_ne _ _ hx] at hz; have := vfresh x z hz; omega
    · intro x
      simp only
      by_cases hx : x = u
      · subst hx; rw [upd_self]; exact rel x
      · rw [upd_ne _ _ hx]; exact rel x
    · intro x j mj hjm hacq
      simp only at hjm hacq ⊢
      by_cases hx : x = u
      · subst hx
        rw [upd_self] at hacq ⊢
        exact Nat.le_trans (acq x j mj hjm hacq)
          (seenUpTo_mono fun z hz => (mem_join _ _ _).mpr (.inl hz))
      · rw [upd_ne _ _ hx] at hacq ⊢
        exact acq x j mj hjm hacq

/-- A hand-over from `u` to `w` is `St.give`: the last message the receiver has seen is the
later of the two. -/
theorem abs_give {ws : WSt} {u w : Nat} (I : WInv ws) :
    abs ⟨ws.mem,
        upd ws.view w { ws.view w with cur := (ws.view w).cur.join (ws.view u).cur,
                                       hb := (ws.view w).hb.join (ws.view u).hb },
        w :: remove1 u ws.handles, ws.pay⟩ = (abs ws).give u w ∧
      WInv ⟨ws.mem,
        upd ws.view w { ws.view w with cur := (ws.view w).cur.join (ws.view u).cur,
                                       hb := (ws.view w).hb.join (ws.view u).hb },
        w :: remove1 u ws.handles, ws.pay⟩ := by
  have hj := seenUpTo_join (ws.view w).cur (ws.view u).cur (histOf ws.mem)
  refine ⟨St.ext' rfl ?_ (fun _ => rfl) rfl rfl rfl, ?_⟩
  · intro x
    show seenUpTo (upd ws.view w _ x).cur (histOf ws.mem) - 1 =
      upd (abs ws).seen w (max ((abs ws).seen w) ((abs ws).seen u)) x
    by_cases hx : x = w
    · subst hx
      rw [upd_self, upd_self]
      show _ = max (seenUpTo (ws.view x).cur _ - 1) (seenUpTo (ws.view u).cur _ - 1)
      rw [hj]
      omega
    · rw [upd_ne _ _ hx, upd_ne _ _ hx]; rfl
  · obtain ⟨loc, ne, glued, free, ids, fresh, vfresh, mfresh, rel, mview, acq⟩ := I
    refine ⟨loc, ne, glued, free, ids, fresh, ?_, mfresh, ?_, mview, ?_⟩
    · intro x z hz
      simp only at hz ⊢
      by_cases hx : x = w
      · subst hx
        rw [upd_self] at hz
        simp only [mem_join] at hz
        rcases hz with (hz | hz) | hz
        · exact vfresh x z (.inl hz)
        · exact vfresh u z (.inl hz)
        · exact vfresh x z (.inr hz)
      · rw [upd_ne _ _ hx] at hz; exact vfresh x z hz
    · intro x
      simp only
      by_cases hx : x = w
      · subst hx; rw [upd_self]; exact rel x
      · rw [upd_ne _ _ hx]; exact rel x
    · intro x j mj hjm hacq
      simp only at hjm hacq ⊢
      by_cases hx : x = w
      · subst hx
        rw [upd_self] at hacq ⊢
        exact Nat.le_trans (acq x j mj hjm hacq)
          (seenUpTo_mono fun z hz => (mem_join _ _ _).mpr (.inl hz))
      · rw [upd_ne _ _ hx] at hacq ⊢
        exact acq x j mj hjm hacq

/-- Every weak step of the protocol is a step of Core/WeakCount.lean between the abstractions,
and keeps `WInv`. -/
theorem abs_step {ws ws' : WSt} (I : WInv ws) (h : WStep ws ws') :
    Step (abs ws) (abs ws') ∧ WInv ws' := by
  cases h with
  | clone u k r t m hu hs =>
    obtain ⟨heq, -, hI⟩ := abs_rmw I hs (u :: ws.handles)
    have := Step.clone (abs ws) u hu
    exact ⟨heq ▸ this, hI⟩
  | dec u k r t m hu hs =>
    obtain ⟨heq, -, hI⟩ := abs_rmw I hs (remove1 u ws.handles)
    have := Step.dec (abs ws) u hu
    exact ⟨heq ▸ this, hI⟩
  | load u k o r t m hs =>
    obtain ⟨i, hle, hi, -, heq, hI⟩ := abs_load I hs
    exact ⟨heq ▸ Step.load (abs ws) u o i hle hi, hI⟩
  | fenceAcq u t m hs =>
    obtain ⟨heq, hI⟩ := abs_fence I hs
    exact ⟨heq ▸ Step.fenceAcq (abs ws) u, hI⟩
  | payRead u hu =>
    obtain ⟨heq, hI⟩ := abs_payRead (u := u) I
    exact ⟨heq ▸ Step.payRead (abs ws) u hu, hI⟩
  | give u w hu hw =>
    obtain ⟨heq, hI⟩ := abs_give (u := u) (w := w) I
    exact ⟨heq ▸ Step.give (abs ws) u w hu hw, hI⟩

theorem abs_init : abs winit = init := by
  refine St.ext' rfl ?_ (fun _ => rfl) rfl rfl rfl
  intro x
  by_cases hx : x = 0
  · subst hx; rfl
  · show seenUpTo (upd (fun _ => TView.empty) 0 ⟨[0], [], [], [0], [], []⟩ x).cur _ - 1 = 0
    rw [upd_ne _ _ hx]
    rfl

theorem winv_init : WInv winit := by
  refine ⟨⟨_, rfl, rfl, rfl⟩, by simp [winit, histOf, Mem.loc], ?_, rfl, ?_, ?_, ?_, ?_, ?_, ?_,
    ?_⟩
  · intro i hi
    simp [winit, histOf, Mem.loc] at hi
  · intro i j mi mj hij _ hj
    have := (List.getElem?_eq_some_iff.mp hj).1
    simp [winit, histOf, Mem.loc] at this
    omega
  · intro m hm
    simp [winit, histOf, Mem.loc] at hm
    subst hm
    decide
  · intro u x hx
    by_cases hu : u = 0
    · subst hu; simp [winit, upd, TView.empty] at hx; simp [winit, hx]
    · simp [winit, upd, hu, TView.empty] at hx
  · intro m hm x hx
    simp [winit, histOf, Mem.loc] at hm
    subst hm
    simp at hx
    simp [winit, hx]
  · intro u
    by_cases hu : u = 0
    · subst hu; rfl
    · simp [winit, upd, hu, TView.empty]
  · intro i j mi mj hij _ hj
    have := (List.getElem?_eq_some_iff.mp hj).1
    simp [winit, histOf, Mem.loc] at this
    omega
  · intro u j mj hj hacq
    by_cases hu : u = 0
    · subst hu; simp [winit, upd] at hacq
    · simp [winit, upd, hu, TView.empty] at hacq

/-- Every weak state the protocol reaches stands for a state Core/WeakCount.lean reaches. -/
theorem wreach_abs {ws : WSt} (h : WReach ws) : Reach (abs ws) ∧ WInv ws := by
  induction h with
  | init => rw [abs_init]; exact ⟨.init, winv_init⟩
  | step _ hs ih =>
    obtain ⟨hst, hI⟩ := abs_step ih.2 hs
    exact ⟨.step ih.1 hst, hI⟩

/-! ## The facts of Core/WeakCount.lean on the weak semantics -/

/--
The count invariant survives every weak step of every task. It is `Inv` of Core/WeakCount.lean
read off the weak state.
- Premises: a weak state that keeps `WInv` and whose abstraction satisfies `Inv`.
- Outcomes: a fact about one step, no Err, panic, crash or divergence outcome.
-/
theorem wrely_stable {ws ws' : WSt} (I : WInv ws) (hI : Inv (abs ws)) (h : WStep ws ws') :
    Inv (abs ws') :=
  rely_stable hI (abs_step I h).1

/-- Every weak state the protocol reaches satisfies the count invariant. -/
theorem winv_of_reach {ws : WSt} (h : WReach ws) : Inv (abs ws) :=
  inv_of_reach (wreach_abs h).1

/--
`is_unique` (and the fast path of `drop_unless_unique`) on the weak semantics. An Acquire load
of the count by a task that holds a handle, with any oracle choice that is not ub, that reads 1:
that task holds the only handle, and every payload access happens before it after the load
(in its hb view), so the mutation or free that follows races with none of them.
- Premises: a reachable weak state, `u` holds a handle, the load step and its value 1.
- Outcomes: a fact about one step, no Err, panic, crash or divergence outcome.
-/
theorem wuniq_of_read_one {ws : WSt} {u k : Nat} {t : TView} {m' : Mem Nat} (R : WReach ws)
    (hu : u ∈ ws.handles) (h : Op.step ws.mem (ws.view u) (.load 0 .acq) k = .ok (some 1) t m') :
    ws.handles = [u] ∧ ∀ e ∈ ws.pay, e ∈ t.hb := by
  obtain ⟨hR, I⟩ := wreach_abs R
  obtain ⟨i, hs, hi, hr, heq, -⟩ := abs_load I h
  have h1 : (abs ws).val i = 1 := by simp only [Option.some.injEq] at hr; omega
  obtain ⟨-, hh, hp⟩ := uniq_of_read_one hR hu hs hi h1
  have ht : ((abs ws).load u .acq i).view u = t := by
    have := congrArg (fun s => s.view u) heq
    simp only [abs, upd_self] at this
    exact this.symm
  exact ⟨hh, fun e he => ht ▸ hp e he⟩

/--
The last decrement of `drop_unless_unique` on the weak semantics. A Release `fetch_sub` of the
count by a task that holds a handle, with any oracle choice that is not ub, that reads 1, then
`fence(Acquire)`: no handle is left, and every payload access happens before the task after
the fence (in its hb view), so the free races with none of them.
- Premises: a reachable weak state, `u` holds a handle, the decrement reads 1, the fence step.
- Outcomes: a fact about two steps, no Err, panic, crash or divergence outcome.
-/
theorem wfinal_of_dec_one {ws : WSt} {u k : Nat} {t t2 : TView} {m' m2 : Mem Nat}
    (R : WReach ws) (hu : u ∈ ws.handles)
    (h : Op.step ws.mem (ws.view u) decOp k = .ok (some 1) t m')
    (hf : Op.step m' t (.fence .acq) 0 = .ok none t2 m2) :
    remove1 u ws.handles = [] ∧ ∀ e ∈ ws.pay, e ∈ t2.hb := by
  obtain ⟨hR, I⟩ := wreach_abs R
  obtain ⟨heq, hr, -⟩ := abs_rmw I h (remove1 u ws.handles)
  have h1 : (abs ws).val (abs ws).last = 1 := by simp only [Option.some.injEq] at hr; omega
  obtain ⟨hh, hp⟩ := final_of_dec_one hR hu h1
  obtain ⟨rfl, -⟩ := fence_step hf
  have heq' : abs ⟨m', upd ws.view u t, remove1 u ws.handles, ws.pay⟩ = (abs ws).dec u := heq
  have ht : ((abs ws).dec u).view u = t := by
    have := congrArg (fun s => s.view u) heq'
    simp only [abs, upd_self] at this
    exact this.symm
  refine ⟨hh, fun e he => ?_⟩
  have := hp e he
  simp only [St.fenceAcq, upd_self, ht] at this
  exact this

end Commonware.Weak.Count
