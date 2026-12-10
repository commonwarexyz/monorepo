import Commonware.Std.Iter
import Commonware.Core.WpLoop

/-!
# Laws of the iterator models

Range iteration over `u64` yields exactly `start, start + 1, ..., end` in order and then
stops, also when `end = u64::MAX`. An iterator whose `next` is pure and walks a list
(`PureNext`) drains to that list, so `collect` and `any` have closed forms. The adapters
`Rev`, `Take` and `Copied` keep that property.

```text
 PureNext items       next it      = pure (head? (items it), it'),  items it' = tail
 PureNextBack items   next_back it = pure (getLast? (items it), it'), items it' = dropLast
 Rev    items = reverse of the inner items
 Take   items = the first n inner items
 Copied items = the inner items
```
-/

namespace Commonware.Std.IterLaws

open core.iter.traits.iterator core.iter.traits.double_ended core.iter.traits.collect
open core.ops.range Commonware

/-! ## Ranges -/

/-- One step of `RangeInclusive<u64>` as a pure function: the item `start`, and `start` one
further, wrapping at `u64::MAX`, where only the wrap sets `exhausted`. -/
def rangeStep (r : RangeInclusive U64) : Option U64 × RangeInclusive U64 :=
  if r.exhausted = true ∨ r.«end» < r.start then (none, r)
  else (some r.start,
    { r with start := r.start + 1, exhausted := decide (2 ^ 64 ≤ r.start.toNat + 1) })

/-- `RangeInclusive::new` builds the range with the flag cleared. -/
theorem range_new (a b : U64) : RangeInclusive.new a b = pure ⟨a, b, false⟩ := rfl

/-- `into_iter` of a range is the range. -/
theorem range_into_iter (r : RangeInclusive U64) :
    IntoIterator.into_iter (Self := RangeInclusive U64) r = pure r := rfl

/-- `next` on a `u64` range is `rangeStep`: pure. -/
theorem range_next (r : RangeInclusive U64) :
    Iterator.next (Self := RangeInclusive U64) r = pure (rangeStep r) := by
  obtain ⟨s, e, x⟩ := r
  simp only [Iterator.next]
  unfold rangeStep
  by_cases hx : x = true
  · simp [hx]
  · have hx' : x = false := by simpa using hx
    subst hx'
    by_cases hgt : e < s
    · have : compare s e = .gt := Std.compare_eq_gt.mpr hgt
      simp [this, hgt]
    · have : compare s e ≠ .gt := fun h => hgt (Std.compare_eq_gt.mp h)
      simp [this, hgt, core.iter.range.Step.forward_overflowing]

/-- `n` steps of a range: the items they yield, in order, and the range after them. -/
def rangeIter : Nat → RangeInclusive U64 → List U64 × RangeInclusive U64
  | 0, r => ([], r)
  | n + 1, r =>
    let s := rangeStep r
    let t := rangeIter n s.2
    (s.1.toList ++ t.1, t.2)

/-- The range after its last item `e`: `start` one past `e`, and `exhausted` set only when
that step wrapped, at `e = u64::MAX`. -/
def rangeEnd (e : U64) : RangeInclusive U64 := ⟨e + 1, e, decide (2 ^ 64 ≤ e.toNat + 1)⟩

/-- From `s` up to `e`, `e - s + 1` steps yield `s, s + 1, ..., e` and leave the range at
`rangeEnd e`. -/
theorem rangeIter_upto (e : U64) :
    ∀ (d : Nat) (s : U64), s.toNat + d = e.toNat →
      rangeIter (d + 1) ⟨s, e, false⟩ =
        ((List.range' s.toNat (d + 1)).map UInt64.ofNat, rangeEnd e) := by
  intro d
  induction d with
  | zero =>
    intro s hs
    have : s = e := UInt64.toNat_inj.mp (by omega)
    subst this
    simp [rangeIter, rangeStep, rangeEnd]
  | succ d ih =>
    intro s hs
    have hlt : s < e := UInt64.lt_iff_toNat_lt.mpr (by omega)
    have hnot : ¬ e < s := fun h => by
      have := UInt64.lt_iff_toNat_lt.mp h; omega
    have hfit : ¬ 2 ^ 64 ≤ s.toNat + 1 := by have := e.toNat_lt; omega
    have hsucc : (s + 1).toNat = s.toNat + 1 := by
      have := e.toNat_lt
      rw [UInt64.toNat_add]; simp; omega
    have step : rangeStep ⟨s, e, false⟩ = (some s, ⟨s + 1, e, false⟩) := by
      simp [rangeStep, hnot, hfit]
    rw [rangeIter, step]
    simp only
    rw [ih (s + 1) (by omega), hsucc]
    simp [List.range'_succ]

/-- An exhausted range yields nothing and stays as it is. -/
theorem rangeStep_exhausted (s e : U64) : rangeStep ⟨s, e, true⟩ = (none, ⟨s, e, true⟩) := by
  simp [rangeStep]

/-- A range whose start is above its end yields nothing. -/
theorem rangeStep_empty (s e : U64) (h : e < s) (x : Bool) :
    rangeStep ⟨s, e, x⟩ = (none, ⟨s, e, x⟩) := by
  simp [rangeStep, h]

/-- The range after its last item yields nothing: its start is past its end, or the step to
it wrapped and set `exhausted`. -/
theorem rangeStep_rangeEnd (e : U64) : rangeStep (rangeEnd e) = (none, rangeEnd e) := by
  unfold rangeEnd
  by_cases h : 2 ^ 64 ≤ e.toNat + 1
  · simp [rangeStep, h]
  · have hlt : e < e + 1 := by
      apply UInt64.lt_iff_toNat_lt.mpr
      rw [UInt64.toNat_add]; simp; omega
    simp [rangeStep, h, hlt]

/-- The whole `for blob in s..=e` loop: `s..=e` yields exactly the integers from `s` to `e`
in increasing order, then `None` forever. -/
theorem range_yields (s e : U64) (h : s ≤ e) :
    rangeIter (e.toNat - s.toNat + 1) ⟨s, e, false⟩ =
        ((List.range' s.toNat (e.toNat - s.toNat + 1)).map UInt64.ofNat, rangeEnd e) ∧
      rangeStep (rangeEnd e) = (none, rangeEnd e) := by
  have := UInt64.le_iff_toNat_le.mp h
  exact ⟨rangeIter_upto e _ s (by omega), rangeStep_rangeEnd e⟩


/-! ## Iterators over a list -/

section ListIter

variable {I : Type} [Iterator I]

/-- `next` is pure and walks `items` from the front. -/
def PureNext (items : I → List (Iterator.Item I)) : Prop :=
  ∀ it, ∃ it', Iterator.next it = pure ((items it).head?, it') ∧ items it' = (items it).tail

/-- `next_back` is pure and walks `items` from the back. -/
def PureNextBack [DoubleEndedIterator I] (items : I → List (Iterator.Item I)) : Prop :=
  ∀ it, ∃ it', DoubleEndedIterator.next_back it = pure ((items it).getLast?, it') ∧
    items it' = (items it).dropLast

/-- Draining a list iterator returns its items in order and an empty iterator, terminates,
and leaves the world unchanged. -/
theorem wp_drain {items : I → List (Iterator.Item I)} (h : PureNext items) (it : I)
    {Q : Post (List (Iterator.Item I) × I)} {w : World}
    (hq : ∀ it', items it' = [] → Q.ok (items it, it') w) :
    wp (Commonware.Std.Iter.drain it) Q w := by
  unfold Commonware.Std.Iter.drain
  refine wp_rustLoop_variant
    (Inv := fun s w' => w' = w ∧ s.1.reverse ++ items s.2 = items it)
    (measure := fun s _ => (items s.2).length) ?_ ⟨rfl, by simp⟩
  rintro ⟨acc, cur⟩ w' ⟨rfl, hs⟩
  obtain ⟨it', hn, hi⟩ := h cur
  simp only [Commonware.Std.Iter.drainStep, hn, pure_bind]
  cases hx : items cur with
  | nil =>
    rw [hx] at hs hi
    simp only [List.head?_nil, wp_pure, Post.loop_ok_inr]
    simp only [List.append_nil] at hs
    rw [hs]
    exact hq it' (by simpa using hi)
  | cons a t =>
    rw [hx] at hs hi
    simp only [List.head?_cons, wp_pure, Post.loop_ok_inl, List.tail_cons] at hi ⊢
    refine ⟨⟨trivial, ?_⟩, ?_⟩
    · simp [hi, ← hs]
    · simp [hi]

/-- `collect::<Vec<_>>()` on a list iterator is the array of its items. -/
theorem wp_collect_vec {items : I → List (Iterator.Item I)} (h : PureNext items) (it : I)
    {Q : Post (alloc.vec.Vec (Iterator.Item I) alloc.alloc.Global)} {w : World}
    (hq : Q.ok (items it).toArray w) :
    wp (Iterator.collect (Self := I) (B := alloc.vec.Vec (Iterator.Item I) alloc.alloc.Global) it)
      Q w := by
  unfold Iterator.collect
  rw [wp_bind]
  exact wp_drain h it (fun _ _ => by simpa [FromIterator.from_items] using hq)

/-- `any` with a pure predicate on a list iterator is `List.any` of its items. -/
theorem wp_any {items : I → List (Iterator.Item I)} (h : PureNext items)
    (p : Iterator.Item I → Bool) (f : Iterator.Item I → M Bool) (hf : ∀ x, f x = pure (p x))
    (it : I) {Q : Post (Bool × I)} {w : World}
    (hq : ∀ it', Q.ok ((items it).any p, it') w) :
    wp (Iterator.any it f) Q w := by
  unfold Iterator.any
  refine wp_rustLoop_variant
    (Inv := fun s w' => w' = w ∧ ∃ pre, pre ++ items s = items it ∧ pre.any p = false)
    (measure := fun s _ => (items s).length) ?_ ⟨rfl, [], by simp, rfl⟩
  rintro cur w' ⟨rfl, pre, hs, hpre⟩
  obtain ⟨it', hn, hi⟩ := h cur
  simp only [Commonware.Std.Iter.anyStep, hn, pure_bind]
  cases hx : items cur with
  | nil =>
    rw [hx] at hs
    simp only [List.head?_nil, wp_pure, Post.loop_ok_inr]
    have := hq it'
    rwa [← hs, List.append_nil, hpre] at this
  | cons a t =>
    rw [hx] at hs hi
    simp only [List.head?_cons, hf, pure_bind]
    cases hpa : p a with
    | true =>
      simp only [ite_true, wp_pure, Post.loop_ok_inr]
      have := hq it'
      rwa [← hs, List.any_append, hpre, List.any_cons, hpa] at this
    | false =>
      simp only [Bool.false_eq_true, ite_false, wp_pure, Post.loop_ok_inl]
      simp only [List.tail_cons] at hi
      refine ⟨⟨trivial, pre ++ [a], ?_, ?_⟩, ?_⟩
      · simp [hi, ← hs]
      · simp [hpre, hpa]
      · simp [hi]

end ListIter


/-! ## Adapters -/

section Adapters

variable {I : Type} [Iterator I]

open core.iter.adapters.rev core.iter.adapters.take core.iter.adapters.copied

/-- `rev`, `take` and `copied` only wrap the iterator. -/
theorem rev_eq {J : Type} (it : J) : Iterator.rev it = pure ⟨it⟩ := rfl
theorem take_eq {J : Type} (it : J) (n : Usize) : Iterator.take it n = pure ⟨it, n⟩ := rfl
theorem copied_eq {J T : Type} (it : J) : Iterator.copied (T := T) it = pure ⟨it⟩ := rfl

/-- `Rev` walks the inner items backwards. -/
theorem pureNext_rev [DoubleEndedIterator I] {items : I → List (Iterator.Item I)}
    (h : PureNextBack items) :
    PureNext (I := Rev I) (fun r => (items r.iter).reverse) := by
  intro r
  obtain ⟨it', hn, hi⟩ := h r.iter
  refine ⟨⟨it'⟩, ?_, ?_⟩
  · show (do
      let (x, it) ← DoubleEndedIterator.next_back r.iter
      pure (x, (⟨it⟩ : Rev I))) = _
    rw [hn, pure_bind, List.head?_reverse]
  · show (items it').reverse = _
    rw [hi, ← List.tail_reverse]

/-- `Take` walks the first `n` inner items. -/
theorem pureNext_take {items : I → List (Iterator.Item I)} (h : PureNext items) :
    PureNext (I := Take I) (fun t => (items t.iter).take t.n.val.toNat) := by
  intro t
  by_cases hn : t.n.val = 0
  · refine ⟨t, ?_, by simp [hn]⟩
    show (if t.n.val = 0 then pure (none, t) else _) = _
    simp [hn]
  · obtain ⟨it', hnx, hi⟩ := h t.iter
    have hpos : t.n.val.toNat ≠ 0 := fun h0 => hn (UInt64.toNat_inj.mp (by simpa using h0))
    refine ⟨⟨it', ⟨t.n.val - 1⟩⟩, ?_, ?_⟩
    · show (if t.n.val = 0 then pure (none, t) else do
          let (x, it) ← Iterator.next t.iter
          pure (x, (⟨it, ⟨t.n.val - 1⟩⟩ : Take I))) = _
      simp only [hn, ↓reduceIte, hnx, pure_bind]
      obtain ⟨k, hk⟩ : ∃ k, t.n.val.toNat = k + 1 := ⟨t.n.val.toNat - 1, by omega⟩
      simp only [hk]
      cases items t.iter <;> simp
    · show (items it').take (t.n.val - 1).toNat = _
      have hsub : (t.n.val - 1).toNat = t.n.val.toNat - 1 := by
        rw [UInt64.toNat_sub_of_le]
        · simp
        · exact UInt64.le_iff_toNat_le.mpr (by simp; omega)
      rw [hi, hsub]
      obtain ⟨k, hk⟩ : ∃ k, t.n.val.toNat = k + 1 := ⟨t.n.val.toNat - 1, by omega⟩
      simp only [hk, Nat.add_sub_cancel]
      cases items t.iter <;> simp

/-- `Copied` walks the inner items. -/
theorem pureNext_copied {items : I → List (Iterator.Item I)} (h : PureNext items) :
    PureNext (I := Copied I) (fun c => items c.it) := by
  intro c
  obtain ⟨it', hn, hi⟩ := h c.it
  refine ⟨⟨it'⟩, ?_, hi⟩
  show (do
    let (x, it) ← Iterator.next c.it
    pure (x, (⟨it⟩ : Copied I))) = _
  rw [hn, pure_bind]

end Adapters

end Commonware.Std.IterLaws

