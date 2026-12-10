import Commonware.Core.Weak

/-!
# The reference count of owner.rs over weak atomics

A standalone model of one record of `runtime/src/iobuf/owner.rs`: its count, the handles that
tasks hold, and the payload accesses. Core does not use it. It shows that the count protocol
keeps an invariant under every step of every task, so each task can rely on it while the
others run, and that the invariant gives `is_unique` and `drop_unless_unique` what they need.

```text
 Rust (owner.rs)                       step here
 clone_shared: fetch_add(1, Relaxed)   clone u     RMW on the last message, Relaxed
 drop_unless_unique: load(Acquire)     load u acq i
   == 1: the caller frees              post: uniq_of_read_one
   else fetch_sub(1, Release)          dec u       RMW on the last message, Release
   old == 1: fence(Acquire), free      fenceAcq u. post: final_of_dec_one
 is_unique: load(Acquire) == 1         load u acq i. post: uniq_of_read_one
 a read of the payload                 payRead u
 a handle moves to another task        give u w    the receiver gains the sender's view
```

The views, the message views and the effect of a load are those of `Core/Weak.lean`
(`TView`, `Msg`, `loadView`, the message view of `rmwAt`). Two parts are ghost:

```text
 seen u    the index of the last count message whose id is in u's cur. A load may read an
           index at or after it (coherence). It moves to i when u reads index i, to the new
           last index at u's RMW, and to the larger one when u receives a handle
 handles   one entry per live handle: the task that holds it
```

Every write of the count after its creation is an RMW, and in `Core/Weak.lean` an RMW reads a
message that no RMW has read yet. So each RMW reads the last message and appends after it,
as `St.rmw` does here. Core/WeakCountSim.lean proves this, and that `seen u` is the last index
whose id is in the cur of `u`, against `Op.step`: every weak step of the protocol is a `Step`.

The invariant `Inv`, with `H s i` the number of handles whose holder has seen at most index i:

```text
 total   the last value is the number of handles
 lower   H s i <= value i              each value counts the handles of those who saw it
 tight   value i = H s i -> every      once a value counts only those, no other handle
         later value equals value i    can appear after it
 step1   neighbouring values differ by one
 pub     every payload access is in the hb view of the last message, or in the hb of a
         task that holds a handle
```

Without `fence(Acquire)` or with a Relaxed load the posts fail: `nofence_misses` and
`relaxed_uniq_misses` are reachable states where they do.
-/

namespace Commonware.Weak.Count

open Commonware.Weak

/-- A function with one point changed. -/
def upd {β : Type} (f : Nat → β) (u : Nat) (b : β) : Nat → β :=
  fun x => if x = u then b else f x

@[simp] theorem upd_self {β : Type} (f : Nat → β) (u : Nat) (b : β) : upd f u b u = b := by
  simp [upd]

@[simp] theorem upd_ne {β : Type} (f : Nat → β) {u x : Nat} (b : β) (h : x ≠ u) :
    upd f u b x = f x := by
  simp [upd, h]

/-- Removes the first entry equal to u. -/
def remove1 (u : Nat) : List Nat → List Nat
  | [] => []
  | a :: l => if a = u then l else a :: remove1 u l

/-- The state of one record: the count's messages in modification order, what each task has
seen and knows, the live handles by holder, the payload accesses, the next event id. -/
structure St where
  hist : List (Msg Nat)
  seen : Nat → Nat
  view : Nat → TView
  handles : List Nat
  pay : List Nat
  next : Nat

namespace St

/-- The value of the message at index i. -/
def val (s : St) (i : Nat) : Nat := (s.hist[i]?.map (·.val)).getD 0

/-- The index of the last message. -/
def last (s : St) : Nat := s.hist.length - 1

/-- The message at index i. -/
def msg (s : St) (i : Nat) : Msg Nat := s.hist[i]?.getD ⟨0, 0, [], false, []⟩

/-- The handles whose holder has seen at most index i. -/
def H (s : St) (i : Nat) : Nat := (s.handles.filter fun u => s.seen u ≤ i).length

/-- Task u's RMW on the last message with ordering o, writing v: the message view and the
task view of `rmwAt`. -/
def rmw (s : St) (u : Nat) (o : Ord) (v : Nat) : St :=
  let m := s.msg s.last
  let t := s.view u
  let e := s.next
  let mv := ((if o.isRel then t.cur else t.rel).join [e]).join m.view
  let mh := (if o.isRel then t.hb.join [e] else t.relHb).join m.hb
  { s with hist := s.hist ++ [⟨v, e, mv, false, mh⟩], seen := upd s.seen u s.hist.length,
           view := upd s.view u (loadView t o m e), next := e + 1 }

/-- clone_shared: fetch_add(1, Relaxed) by a holder. -/
def clone (s : St) (u : Nat) : St :=
  { s.rmw u .rlx (s.val s.last + 1) with handles := u :: s.handles }

/-- The decrement of drop_unless_unique: fetch_sub(1, Release). -/
def dec (s : St) (u : Nat) : St :=
  { s.rmw u .rel (s.val s.last - 1) with handles := remove1 u s.handles }

/-- A load of index i by task u with ordering o. -/
def load (s : St) (u : Nat) (o : Ord) (i : Nat) : St :=
  { s with seen := upd s.seen u i,
           view := upd s.view u (loadView (s.view u) o (s.msg i) s.next), next := s.next + 1 }

/-- fence(Acquire) by task u. -/
def fenceAcq (s : St) (u : Nat) : St :=
  { s with view := upd s.view u { s.view u with cur := (s.view u).cur.join (s.view u).acq,
                                                 hb := (s.view u).hb.join (s.view u).acqHb } }

/-- A read of the payload by task u. -/
def payRead (s : St) (u : Nat) : St :=
  { s with pay := s.next :: s.pay,
           view := upd s.view u ((s.view u).add s.next),
           next := s.next + 1 }

/-- Task u hands one handle to task w through a synchronizing channel. -/
def give (s : St) (u w : Nat) : St :=
  { s with handles := w :: remove1 u s.handles,
           seen := upd s.seen w (max (s.seen w) (s.seen u)),
           view := upd s.view w { s.view w with cur := (s.view w).cur.join (s.view u).cur,
                                                 hb := (s.view w).hb.join (s.view u).hb } }

end St

/-- The steps of the protocol, each with what Rust requires of it. -/
inductive Step : St → St → Prop where
  | clone (s : St) (u : Nat) : u ∈ s.handles → Step s (s.clone u)
  | dec (s : St) (u : Nat) : u ∈ s.handles → Step s (s.dec u)
  | load (s : St) (u : Nat) (o : Ord) (i : Nat) :
      s.seen u ≤ i → i < s.hist.length → Step s (s.load u o i)
  | fenceAcq (s : St) (u : Nat) : Step s (s.fenceAcq u)
  | payRead (s : St) (u : Nat) : u ∈ s.handles → Step s (s.payRead u)
  | give (s : St) (u w : Nat) : u ∈ s.handles → u ≠ w → Step s (s.give u w)

/-- The record as with_refs makes it: one message of value 1, held by task 0. -/
def init : St where
  hist := [⟨1, 0, [0], false, []⟩]
  seen := fun _ => 0
  view := upd (fun _ => TView.empty) 0 ⟨[0], [], [], [0], [], []⟩
  handles := [0]
  pay := []
  next := 1

/-- The states that steps reach from `init`. -/
inductive Reach : St → Prop where
  | init : Reach init
  | step {s s' : St} : Reach s → Step s s' → Reach s'

/-- The count invariant (see the module doc). -/
structure Inv (s : St) : Prop where
  ne : s.hist ≠ []
  total : s.val s.last = s.handles.length
  seen_lt : ∀ u, s.seen u < s.hist.length
  lower : ∀ i, i < s.hist.length → s.H i ≤ s.val i
  tight : ∀ i j, i ≤ j → j < s.hist.length → s.val i = s.H i → s.val j = s.val i
  step1 : ∀ j, j + 1 < s.hist.length →
    s.val (j + 1) = s.val j + 1 ∨ s.val (j + 1) + 1 = s.val j
  pub : ∀ e ∈ s.pay, e ∈ (s.msg s.last).hb ∨
    ∃ u ∈ s.handles, e ∈ (s.view u).hb


theorem mem_join (a b : View) (x : Nat) : x ∈ a.join b ↔ x ∈ a ∨ x ∈ b := by
  unfold View.join
  by_cases ha : x ∈ a <;> simp [ha]

theorem remove1_length {u : Nat} {l : List Nat} (h : u ∈ l) :
    (remove1 u l).length + 1 = l.length := by
  induction l with
  | nil => simp at h
  | cons a l ih =>
    by_cases ha : a = u
    · simp [remove1, ha]
    · have : u ∈ l := by
        simp at h; rcases h with h | h
        · exact absurd h.symm ha
        · exact h
      simp [remove1, ha, ih this]

theorem mem_remove1 {u x : Nat} {l : List Nat} (h : x ∈ remove1 u l) : x ∈ l := by
  induction l with
  | nil => simp [remove1] at h
  | cons a l ih =>
    by_cases ha : a = u
    · simp [remove1, ha] at h; simp [h]
    · simp [remove1, ha] at h
      rcases h with h | h
      · simp [h]
      · simp [ih h]

theorem mem_remove1_of_ne {u x : Nat} {l : List Nat} (h : x ∈ l) (hx : x ≠ u) :
    x ∈ remove1 u l := by
  induction l with
  | nil => simp at h
  | cons a l ih =>
    by_cases ha : a = u
    · subst ha; simp at h; simp [remove1]
      rcases h with h | h
      · exact absurd h hx
      · exact h
    · simp at h
      rcases h with h | h
      · subst h; simp [remove1, ha]
      · simp [remove1, ha, ih h]

theorem filter_remove1 {u : Nat} {l : List Nat} (h : u ∈ l) (p : Nat → Bool) :
    ((remove1 u l).filter p).length + (if p u then 1 else 0) = (l.filter p).length := by
  induction l with
  | nil => simp at h
  | cons a l ih =>
    by_cases ha : a = u
    · subst ha; by_cases hp : p a = true <;> simp [remove1, hp]
    · have : u ∈ l := by
        simp at h; rcases h with h | h
        · exact absurd h.symm ha
        · exact h
      have := ih this
      by_cases hp : p a = true <;> simp [remove1, ha, hp] <;> omega

theorem filter_mono {l : List Nat} {p q : Nat → Bool}
    (h : ∀ x ∈ l, p x = true → q x = true) :
    (l.filter p).length ≤ (l.filter q).length := by
  induction l with
  | nil => simp
  | cons a l ih =>
    have ih := ih (fun x hx => h x (by simp [hx]))
    by_cases hp : p a = true
    · have hq := h a (by simp) hp
      simp [hp, hq]; omega
    · by_cases hq : q a = true <;> simp [hp, hq] <;> omega

theorem filter_le_length (l : List Nat) (p : Nat → Bool) : (l.filter p).length ≤ l.length :=
  List.length_filter_le p l

namespace St

theorem val_snoc {s s' : St} {m : Msg Nat} (h : s'.hist = s.hist ++ [m]) {i : Nat}
    (hi : i < s.hist.length) : s'.val i = s.val i := by
  simp [val, h, List.getElem?_append_left hi]

theorem val_snoc_last {s s' : St} {m : Msg Nat} (h : s'.hist = s.hist ++ [m]) :
    s'.val s.hist.length = m.val := by
  simp [val, h]

theorem msg_snoc_last {s s' : St} {m : Msg Nat} (h : s'.hist = s.hist ++ [m]) :
    s'.msg s.hist.length = m := by
  simp [msg, h]

theorem last_snoc {s s' : St} {m : Msg Nat} (h : s'.hist = s.hist ++ [m]) :
    s'.last = s.hist.length := by
  simp [last, h]

end St

theorem loadView_cur (t : TView) (o : Ord) (m : Msg Nat) (e x : Nat) (h : x ∈ t.cur) :
    x ∈ (loadView t o m e).cur := by
  unfold loadView
  split <;> simp [mem_join, h]

theorem loadView_acq_view (t : TView) (o : Ord) (m : Msg Nat) (e x : Nat) (ho : o.isAcq = true)
    (h : x ∈ m.view) : x ∈ (loadView t o m e).cur := by
  unfold loadView
  simp [ho, mem_join, h]

theorem loadView_acq_acq (t : TView) (o : Ord) (m : Msg Nat) (e x : Nat) (ho : o.isAcq = false)
    (h : x ∈ m.view) : x ∈ (loadView t o m e).acq := by
  unfold loadView
  simp [ho, mem_join, h]

theorem loadView_hb (t : TView) (o : Ord) (m : Msg Nat) (e x : Nat) (h : x ∈ t.hb) :
    x ∈ (loadView t o m e).hb := by
  unfold loadView
  split <;> simp [mem_join, h]

theorem loadView_acq_hb (t : TView) (o : Ord) (m : Msg Nat) (e x : Nat) (ho : o.isAcq = true)
    (h : x ∈ m.hb) : x ∈ (loadView t o m e).hb := by
  unfold loadView
  simp [ho, mem_join, h]

theorem loadView_acqHb (t : TView) (o : Ord) (m : Msg Nat) (e x : Nat) (ho : o.isAcq = false)
    (h : x ∈ m.hb) : x ∈ (loadView t o m e).acqHb := by
  unfold loadView
  simp [ho, mem_join, h]

theorem Inv.len_pos {s : St} (I : Inv s) : 0 < s.hist.length := by
  have := I.ne
  cases h : s.hist with
  | nil => exact absurd h this
  | cons _ _ => simp

theorem Inv.last_lt {s : St} (I : Inv s) : s.last + 1 = s.hist.length := by
  have := I.len_pos
  unfold St.last; omega

/-- A clone keeps the invariant. -/
theorem inv_clone {s : St} {u : Nat} (I : Inv s) (hu : u ∈ s.handles) : Inv (s.clone u) := by
  have hl := I.last_lt
  have hh : (s.clone u).hist = s.hist ++ [_] := rfl
  have hval := fun i (hi : i < s.hist.length) => St.val_snoc hh hi
  have hvl := St.val_snoc_last hh
  have hlast := St.last_snoc hh
  have hseen : (s.clone u).seen = upd s.seen u s.hist.length := rfl
  have hhan : (s.clone u).handles = u :: s.handles := rfl
  -- Below the new message: the cloner's entries no longer count.
  have hH : ∀ i, i < s.hist.length →
      (s.clone u).H i ≤ s.H i ∧ (s.clone u).H i + 1 ≤ s.handles.length := by
    intro i hi
    have hnot : ¬ upd s.seen u s.hist.length u ≤ i := by simp; omega
    have e1 : (s.clone u).H i =
        (s.handles.filter fun x => decide (upd s.seen u s.hist.length x ≤ i)).length := by
      have hn : ¬ s.hist.length ≤ i := by omega
      simp [St.H, hseen, hhan, hn]
    rw [e1]
    constructor
    · apply filter_mono
      intro x _ hx
      by_cases hxu : x = u
      · subst hxu; simp at hx; omega
      · simp [hxu] at hx; simp [hx]
    · have := filter_remove1 hu (fun x => decide (upd s.seen u s.hist.length x ≤ i))
      have h2 := filter_le_length (remove1 u s.handles)
        (fun x => decide (upd s.seen u s.hist.length x ≤ i))
      have h3 := remove1_length hu
      simp only [hnot, decide_false] at this
      simp at this; omega
  have hHn : (s.clone u).H s.hist.length ≤ s.handles.length + 1 := by
    have := filter_le_length (s.clone u).handles
      (fun x => decide ((s.clone u).seen x ≤ s.hist.length))
    simp [St.H, hhan] at this ⊢; omega
  refine ⟨by simp [hh], ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [hlast, hvl, hhan]; simp; have := I.total; simp [St.val] at this ⊢; omega
  · intro x
    simp [hh, hseen]
    by_cases hxu : x = u
    · subst hxu; simp
    · simp [hxu]; have := I.seen_lt x; omega
  · intro i hi
    simp [hh] at hi
    by_cases hlt : i < s.hist.length
    · rw [hval i hlt]; exact Nat.le_trans (hH i hlt).1 (I.lower i hlt)
    · have : i = s.hist.length := by omega
      subst this; rw [hvl]; have := I.total; simp; omega
  · intro i j hij hj heq
    simp [hh] at hj
    by_cases hlt : i < s.hist.length
    · exfalso
      rw [hval i hlt] at heq
      have h1 := (hH i hlt)
      have h2 := I.lower i hlt
      have h3 := I.tight i s.last (by omega) (by omega) (by omega)
      have := I.total
      omega
    · have : i = s.hist.length := by omega
      have : j = s.hist.length := by omega
      subst_vars; rfl
  · intro j hj
    simp [hh] at hj
    by_cases hlt : j + 1 < s.hist.length
    · rw [hval j (by omega), hval (j + 1) hlt]; exact I.step1 j hlt
    · have : j + 1 = s.hist.length := by omega
      rw [this, hvl, hval j (by omega)]
      left; have : j = s.last := by omega
      subst this; rfl
  · intro e he
    rcases I.pub e he with h | ⟨x, hx, h⟩
    · left; rw [hlast, St.msg_snoc_last hh]; simp [mem_join, h]
    · right; refine ⟨x, by rw [hhan]; simp [hx], ?_⟩
      by_cases hxu : x = u
      · subst hxu; simp [St.clone, St.rmw]; exact loadView_hb _ _ _ _ _ h
      · simp [St.clone, St.rmw, hxu, h]

/-- A decrement keeps the invariant. -/
theorem inv_dec {s : St} {u : Nat} (I : Inv s) (hu : u ∈ s.handles) : Inv (s.dec u) := by
  have hl := I.last_lt
  have hh : (s.dec u).hist = s.hist ++ [_] := rfl
  have hval := fun i (hi : i < s.hist.length) => St.val_snoc hh hi
  have hvl := St.val_snoc_last hh
  have hlast := St.last_snoc hh
  have hseen : (s.dec u).seen = upd s.seen u s.hist.length := rfl
  have hhan : (s.dec u).handles = remove1 u s.handles := rfl
  have hrl := remove1_length hu
  have htot := I.total
  have hH : ∀ i, i < s.hist.length →
      (s.dec u).H i ≤ s.H i ∧ (s.dec u).H i + 1 ≤ s.handles.length := by
    intro i hi
    have e1 : (s.dec u).H i =
        ((remove1 u s.handles).filter
          fun x => decide (upd s.seen u s.hist.length x ≤ i)).length :=
      by simp [St.H, hseen, hhan]
    rw [e1]
    have hm := filter_mono (l := remove1 u s.handles)
      (p := fun x => decide (upd s.seen u s.hist.length x ≤ i))
      (q := fun x => decide (s.seen x ≤ i)) (by
        intro x _ hx
        by_cases hxu : x = u
        · subst hxu; simp at hx; omega
        · simp [hxu] at hx; simp [hx])
    have := filter_remove1 hu (fun x => decide (s.seen x ≤ i))
    have h2 := filter_le_length (remove1 u s.handles)
      (fun x => decide (upd s.seen u s.hist.length x ≤ i))
    constructor
    · unfold St.H; split at this <;> omega
    · omega
  have hHn : (s.dec u).H s.hist.length ≤ s.handles.length - 1 := by
    have := filter_le_length (s.dec u).handles
      (fun x => decide ((s.dec u).seen x ≤ s.hist.length))
    simp [St.H, hhan] at this ⊢; omega
  have hv : (s.dec u).val s.hist.length = s.handles.length - 1 := by
    rw [hvl]; simp; omega
  refine ⟨by simp [hh], ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [hlast, hv, hhan]; omega
  · intro x
    simp [hh, hseen]
    by_cases hxu : x = u
    · subst hxu; simp
    · simp [hxu]; have := I.seen_lt x; omega
  · intro i hi
    simp [hh] at hi
    by_cases hlt : i < s.hist.length
    · rw [hval i hlt]; exact Nat.le_trans (hH i hlt).1 (I.lower i hlt)
    · have : i = s.hist.length := by omega
      subst this; rw [hv]; exact hHn
  · intro i j hij hj heq
    simp [hh] at hj
    by_cases hlt : i < s.hist.length
    · exfalso
      rw [hval i hlt] at heq
      have h1 := (hH i hlt)
      have h2 := I.lower i hlt
      have h3 := I.tight i s.last (by omega) (by omega) (by omega)
      omega
    · have : i = s.hist.length := by omega
      have : j = s.hist.length := by omega
      subst_vars; rfl
  · intro j hj
    simp [hh] at hj
    by_cases hlt : j + 1 < s.hist.length
    · rw [hval j (by omega), hval (j + 1) hlt]; exact I.step1 j hlt
    · have : j + 1 = s.hist.length := by omega
      rw [this, hv, hval j (by omega)]
      right; have : j = s.last := by omega
      subst this
      have : 0 < s.handles.length := List.length_pos_of_mem hu
      omega
  · intro e he
    rcases I.pub e he with h | ⟨x, hx, h⟩
    · left; rw [hlast, St.msg_snoc_last hh]; simp [mem_join, h]
    · by_cases hxu : x = u
      · subst hxu; left; rw [hlast, St.msg_snoc_last hh]; simp [mem_join, h, Ord.isRel]
      · right; refine ⟨x, by rw [hhan]; exact mem_remove1_of_ne hx hxu, ?_⟩
        simp [St.dec, St.rmw, hxu, h]

/-- A load keeps the invariant. -/
theorem inv_load {s : St} {u : Nat} {o : Ord} {i : Nat} (I : Inv s) (hs : s.seen u ≤ i)
    (hi : i < s.hist.length) : Inv (s.load u o i) := by
  have hv : (s.load u o i).val = s.val := rfl
  have hl : (s.load u o i).last = s.last := rfl
  have hH : ∀ k, (s.load u o i).H k ≤ s.H k := by
    intro k
    apply filter_mono
    intro x _ hx
    by_cases hxu : x = u
    · subst hxu; simp [St.load] at hx; simp; omega
    · simp [St.load, hxu] at hx; simp [hx]
  refine ⟨I.ne, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [hv, hl]; exact I.total
  · intro x
    by_cases hxu : x = u
    · subst hxu; simp [St.load]; exact hi
    · simp [St.load, hxu]; exact I.seen_lt x
  · intro k hk; rw [hv]; exact Nat.le_trans (hH k) (I.lower k hk)
  · intro a b hab hb heq
    have hhl : (s.load u o i).hist.length = s.hist.length := rfl
    rw [hhl] at hb
    rw [hv] at heq ⊢
    have := hH a
    exact I.tight a b hab hb (by have := I.lower a (by omega); omega)
  · intro j hj; rw [hv]; exact I.step1 j hj
  · intro e he
    rcases I.pub e he with h | ⟨x, hx, h⟩
    · left; exact h
    · right; refine ⟨x, hx, ?_⟩
      by_cases hxu : x = u
      · subst hxu; simp [St.load]; exact loadView_hb _ _ _ _ _ h
      · simp [St.load, hxu, h]

/-- An Acquire fence keeps the invariant. -/
theorem inv_fenceAcq {s : St} {u : Nat} (I : Inv s) : Inv (s.fenceAcq u) := by
  refine ⟨I.ne, I.total, I.seen_lt, I.lower, I.tight, I.step1, ?_⟩
  intro e he
  rcases I.pub e he with h | ⟨x, hx, h⟩
  · left; exact h
  · right; refine ⟨x, hx, ?_⟩
    by_cases hxu : x = u
    · subst hxu; simp [St.fenceAcq, mem_join, h]
    · simp [St.fenceAcq, hxu, h]

/-- A payload read by a holder keeps the invariant. -/
theorem inv_payRead {s : St} {u : Nat} (I : Inv s) (hu : u ∈ s.handles) :
    Inv (s.payRead u) := by
  refine ⟨I.ne, I.total, I.seen_lt, I.lower, I.tight, I.step1, ?_⟩
  intro e he
  simp only [St.payRead, List.mem_cons] at he
  rcases he with he | he
  · right; refine ⟨u, hu, ?_⟩; subst he; simp [St.payRead, TView.add, mem_join]
  · rcases I.pub e he with h | ⟨x, hx, h⟩
    · left; exact h
    · right; refine ⟨x, hx, ?_⟩
      by_cases hxu : x = u
      · subst hxu; simp [St.payRead, TView.add, mem_join, h]
      · simp [St.payRead, hxu, h]

/-- Handing a handle to another task keeps the invariant. -/
theorem inv_give {s : St} {u w : Nat} (I : Inv s) (hu : u ∈ s.handles) (hw : u ≠ w) :
    Inv (s.give u w) := by
  have hv : (s.give u w).val = s.val := rfl
  have hl : (s.give u w).last = s.last := rfl
  have hrl := remove1_length hu
  have hH : ∀ k, (s.give u w).H k ≤ s.H k := by
    intro k
    have hm := filter_mono (l := remove1 u s.handles)
      (p := fun x => decide (upd s.seen w (max (s.seen w) (s.seen u)) x ≤ k))
      (q := fun x => decide (s.seen x ≤ k)) (by
        intro x _ hx
        by_cases hxw : x = w
        · subst hxw; simp at hx; simp; omega
        · simp [hxw] at hx; simp [hx])
    have hr := filter_remove1 hu (fun x => decide (s.seen x ≤ k))
    have e1 : (s.give u w).H k = (if max (s.seen w) (s.seen u) ≤ k then 1 else 0) +
        ((remove1 u s.handles).filter
          fun x => decide (upd s.seen w (max (s.seen w) (s.seen u)) x ≤ k)).length := by
      simp only [St.H, St.give, List.filter_cons, upd_self]
      by_cases hmk : max (s.seen w) (s.seen u) ≤ k
      · simp [hmk]; exact Nat.add_comm _ _
      · simp [hmk]; rfl
    rw [e1]; unfold St.H
    by_cases hk : s.seen u ≤ k
    · simp [hk] at hr
      by_cases hmk : max (s.seen w) (s.seen u) ≤ k <;> (simp [hmk]) <;> omega
    · have hmk : ¬ max (s.seen w) (s.seen u) ≤ k := by omega
      simp [hk] at hr; simp [hmk]; omega
  refine ⟨I.ne, ?_, ?_, ?_, ?_, I.step1, ?_⟩
  · rw [hv, hl, I.total]; simp [St.give]; omega
  · intro x
    by_cases hxw : x = w
    · subst hxw; simp [St.give]; have := I.seen_lt x; have := I.seen_lt u; omega
    · simp [St.give, hxw]; exact I.seen_lt x
  · intro k hk; rw [hv]; exact Nat.le_trans (hH k) (I.lower k hk)
  · intro a b hab hb heq
    have hhl : (s.give u w).hist.length = s.hist.length := rfl
    rw [hhl] at hb
    rw [hv] at heq ⊢
    have := hH a
    exact I.tight a b hab hb (by have := I.lower a (by omega); omega)
  · intro e he
    rcases I.pub e he with h | ⟨x, hx, h⟩
    · left; exact h
    · right
      by_cases hxu : x = u
      · subst hxu; refine ⟨w, by simp [St.give], ?_⟩; simp [St.give, mem_join, h]
      · refine ⟨x, by simp [St.give, mem_remove1_of_ne hx hxu], ?_⟩
        by_cases hxw : x = w
        · subst hxw; simp [St.give, mem_join, h]
        · simp [St.give, hxw, h]

/-- The record as made meets the invariant. -/
theorem inv_init : Inv init := by
  refine ⟨by simp [init], by decide, ?_, ?_, ?_, ?_, by simp [init]⟩
  · intro x; simp [init]
  · intro i hi; simp [init] at hi; subst hi; decide
  · intro i j hij hj _
    have : j = 0 := by simpa [init] using hj
    subst this
    have : i = 0 := by omega
    subst this; rfl
  · intro j hj; simp [init] at hj

/-- Every step of every task keeps the invariant: each task may rely on it while the others
run. -/
theorem rely_stable {s s' : St} (I : Inv s) (h : Step s s') : Inv s' := by
  cases h with
  | clone u hu => exact inv_clone I hu
  | dec u hu => exact inv_dec I hu
  | load u o i hs hi => exact inv_load I hs hi
  | fenceAcq u => exact inv_fenceAcq I
  | payRead u hu => exact inv_payRead I hu
  | give u w hu hw => exact inv_give I hu hw

/-- Every reachable state meets the invariant. -/
theorem inv_of_reach {s : St} (h : Reach s) : Inv s := by
  induction h with
  | init => exact inv_init
  | step _ hs ih => exact rely_stable ih hs

theorem handles_one {s : St} {u : Nat} (hu : u ∈ s.handles) (h : s.handles.length = 1) :
    s.handles = [u] := by
  cases hh : s.handles with
  | nil => rw [hh] at hu; simp at hu
  | cons a l =>
    rw [hh] at h hu
    cases l with
    | nil => simp at hu; simp [hu]
    | cons b l => simp at h

/-- is_unique, and the fast path of drop_unless_unique, while other tasks run: a holder whose
load reads 1 read the last message and holds the only handle, and after an Acquire load every
payload access happens before it (its hb), so the mutation or the free that follows races with
nothing.
Premises: the state is reachable, u holds a handle, i is an index u may read. A fact about
the step: it has no Err, panic, crash or divergence outcome. -/
theorem uniq_of_read_one {s : St} {u i : Nat} (R : Reach s) (hu : u ∈ s.handles)
    (hs : s.seen u ≤ i) (hi : i < s.hist.length) (h1 : s.val i = 1) :
    i = s.last ∧ s.handles = [u] ∧ ∀ e ∈ s.pay, e ∈ ((s.load u .acq i).view u).hb := by
  have I := inv_of_reach R
  have hl := I.last_lt
  have hpos : 0 < s.H i :=
    List.length_pos_of_mem (List.mem_filter.mpr ⟨hu, by simp [hs]⟩)
  have hlow := I.lower i hi
  have hHi : s.val i = s.H i := by omega
  have hlast : i = s.last := by
    apply Classical.byContradiction
    intro hne
    have hlt : i + 1 < s.hist.length := by omega
    have := I.step1 i hlt
    have := I.tight i (i + 1) (by omega) hlt hHi
    omega
  have htot := I.total
  rw [← hlast, h1] at htot
  have hone := handles_one hu htot.symm
  refine ⟨hlast, hone, ?_⟩
  intro e he
  have hv : (s.load u .acq i).view u = loadView (s.view u) .acq (s.msg i) s.next := by
    simp [St.load]
  rw [hv]
  rcases I.pub e he with h | ⟨x, hx, h⟩
  · rw [← hlast] at h; exact loadView_acq_hb _ _ _ _ _ rfl h
  · rw [hone] at hx; simp at hx; subst hx; exact loadView_hb _ _ _ _ _ h

/-- The slow path of drop_unless_unique while other tasks run: when the Release decrement
reads 1, no handle is left, and after fence(Acquire) every payload access happens before the
task (its hb), so the free races with nothing. Premises: the state is reachable, u holds a handle,
the last value is 1 (the value the decrement reads). A fact about the steps: no Err, panic,
crash or divergence outcome. -/
theorem final_of_dec_one {s : St} {u : Nat} (R : Reach s) (hu : u ∈ s.handles)
    (h1 : s.val s.last = 1) :
    (s.dec u).handles = [] ∧ ∀ e ∈ s.pay, e ∈ (((s.dec u).fenceAcq u).view u).hb := by
  have I := inv_of_reach R
  have htot := I.total
  rw [h1] at htot
  have hone := handles_one hu htot.symm
  refine ⟨by simp [St.dec, hone, remove1], ?_⟩
  intro e he
  have hv : (((s.dec u).fenceAcq u).view u).hb =
      (loadView (s.view u) .rel (s.msg s.last) s.next).hb.join
        (loadView (s.view u) .rel (s.msg s.last) s.next).acqHb := by
    simp [St.fenceAcq, St.dec, St.rmw]
  rw [hv, mem_join]
  rcases I.pub e he with h | ⟨x, hx, h⟩
  · right; exact loadView_acqHb _ _ _ _ _ rfl h
  · rw [hone] at hx; simp at hx; subst hx; left; exact loadView_hb _ _ _ _ _ h

/-- Task 0 clones, hands the clone to task 1, task 1 reads the payload (event 2) and drops
its handle with the Release decrement. The count is back at 1, held by task 0. -/
def ceState : St := (((init.clone 0).give 0 1).payRead 1).dec 1

theorem ceState_reach : Reach ceState :=
  .step (.step (.step (.step .init (.clone _ 0 (by decide))) (.give _ 0 1 (by decide)
    (by decide))) (.payRead _ 1 (by decide))) (.dec _ 1 (by decide))

/-- Counterexample to `uniq_of_read_one` with a Relaxed load: in a reachable state task 0
holds the only handle and reads 1 at the last message, yet task 1's payload read does not
happen before it (not in its hb). The mutation after is_unique, or the free after the fast
path, would race with it. -/
theorem relaxed_uniq_misses : Reach ceState ∧ 0 ∈ ceState.handles ∧ ceState.seen 0 ≤ 2 ∧
    2 < ceState.hist.length ∧ ceState.val 2 = 1 ∧ 2 ∈ ceState.pay ∧
    2 ∉ ((ceState.load 0 .rlx 2).view 0).hb :=
  ⟨ceState_reach, by decide +kernel⟩

/-- Counterexample to `final_of_dec_one` without the fence: in a reachable state task 0's
decrement reads 1, yet task 1's payload read is not in its hb. The free would race with it. -/
theorem nofence_misses :
    Reach ceState ∧ 0 ∈ ceState.handles ∧ ceState.val ceState.last = 1 ∧
    2 ∈ ceState.pay ∧ 2 ∉ ((ceState.dec 0).view 0).hb :=
  ⟨ceState_reach, by decide +kernel⟩

end Commonware.Weak.Count
