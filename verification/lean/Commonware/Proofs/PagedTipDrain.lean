import Commonware.Proofs.PagedTipAppend
import Commonware.Std.IterLaws

/-!
# Paged tip buffer: arithmetic and the chunk walk of `drain_full_pages`

The facts `Proofs/PagedTipLawsDrain.lean` proves `drain_full_pages` with: the full pages of
the buffered length, two facts on extracting from a concatenation, and the chunk walk.

`drain_full_pages` asserts that every drained chunk is a whole number of pages
(`drained.iter().all(..)`). `chunkCheck` names that walk: the generated `IoBufs::iter`, then
`Iterator::all` over the `Map` it returns, whose `next` and drop are models of
`Std/Adapters.lean`.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedTip

open Commonware
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- Full pages in front of a partial page: the length rounded down to whole pages, when the
first part is already whole pages. -/
theorem full_split (p v ps : Nat) (hps : 0 < ps) (hp : p % ps = 0) :
    (p + v) / ps * ps = p + (v - v % ps) := by
  obtain ⟨k, rfl⟩ : ∃ k, p = ps * k := ⟨p / ps, by have := Nat.div_add_mod p ps; omega⟩
  rw [Nat.mul_add_div hps, Nat.add_mul]
  have h1 := Nat.div_add_mod v ps
  have h2 := Nat.mod_le v ps
  rw [Nat.mul_comm (v / ps) ps, Nat.mul_comm k ps]
  omega

theorem sub_mod_self (v ps : Nat) : (v - v % ps) % ps = 0 := by
  have h1 := Nat.div_add_mod v ps
  have h2 : v - v % ps = ps * (v / ps) := by omega
  rw [h2, Nat.mul_mod_right]

/-- A multiple of `ps` above `ps` is at least two pages. -/
theorem two_le_of_mod (x ps : Nat) (hx : x % ps = 0) (hgt : ps < x) : 2 * ps ≤ x := by
  have h := Nat.div_add_mod x ps
  rw [hx] at h
  obtain ⟨q, rfl⟩ : ∃ q, x = ps * q := ⟨x / ps, by omega⟩
  rcases q with _ | _ | q
  · simp at hgt
  · simp at hgt
  · clear h
    rw [Nat.mul_succ, Nat.mul_succ]; omega

/-- The number of buffered bytes in full pages. -/
def fullLen (b : tip.Buffer) : Nat := un b.len / un b.page_size * un b.page_size

/--
The chunk assertion of `drain_full_pages`: walk the drained chunks, ask whether each is a
whole number of pages. `IoBufs::iter` is generated, `Iterator::all` and the `next` of the
`Map` it walks are models. The iterator has no drop: rustc's drop elaboration drops nothing
there.
-/
def chunkCheck (ps : Usize) (d : IoBufs) : M Bool := do
  let it ← IoBufs.iter d
  let r ← core.iter.traits.iterator.Iterator.all it (tip.Buffer.drain_full_pages.closure_0 ps)
  pure r.1

theorem un_uz_zero : un (uz 0) = 0 := rfl

theorem ite_ite_same {α : Type} (p q : Prop) [Decidable p] [Decidable q] (x y : α)
    (h : p ∨ q) : (if p then x else if q then x else y) = x := by
  by_cases hp : p <;> by_cases hq : q <;> simp_all

/-! ## Extracting from a concatenation -/

theorem extract_append_front {α : Type} (a v : Array α) (k : Nat) :
    (a ++ v).extract 0 (a.size + k) = a ++ v.extract 0 k := by
  rw [Array.extract_append, Array.extract_eq_self_of_le (Nat.le_add_right _ _)]
  simp

theorem extract_append_back {α : Type} (a v : Array α) (i j : Nat) :
    (a ++ v).extract (a.size + i) (a.size + j) = v.extract i j := by
  rw [Array.extract_append]
  simp

/-- No full page is buffered exactly when the length is below the page size. -/
theorem fullLen_zero_iff (b : tip.Buffer) (hps : 0 < un b.page_size) :
    fullLen b = 0 ↔ un b.len < un b.page_size := by
  unfold fullLen
  constructor
  · intro h0
    rcases Nat.lt_or_ge (un b.len) (un b.page_size) with hlt | hge
    · exact hlt
    · have h1 : 0 < un b.len / un b.page_size := Nat.div_pos hge hps
      have h2 := Nat.mul_pos h1 hps
      omega
  · intro hlt
    rw [Nat.div_eq_of_lt hlt, Nat.zero_mul]

/--
The walk is not `pure true` at any buffer: `Iterator::all` is a loop, and a loop is `div`
at fuel 0 while `pure true` is not. A fact that the walk passes is a fact about its result in
a world, as `Laws.chunkCheck_of_walk` states it.
-/
theorem chunkCheck_ne_pure (ps : Usize) (d : IoBufs) : chunkCheck ps d ≠ pure true := by
  intro h
  have h0 := congrArg (fun m : M Bool => m.tree 0) h
  simp only [chunkCheck, M.tree_bind, core.iter.traits.iterator.Iterator.all_eq, rustLoop_tree,
    M.tree_pure] at h0
  cases hi : (IoBufs.iter d).tree 0 <;> rw [hi] at h0 <;> simp [rustLoop.go] at h0

/-- One step of `Iterator::all`, the body its equation lemma exposes. -/
theorem all_step_eq {I : Type} [core.iter.traits.iterator.Iterator I]
    (f : core.iter.traits.iterator.Iterator.Item I → M Bool) (it : I) :
    Commonware.Std.Iter.allStep f it = (do
      let (x, it) ← core.iter.traits.iterator.Iterator.next it
      match x with
      | none => pure (.inr (true, it))
      | some a => if ← f a then pure (.inl it) else pure (.inr (false, it))) := rfl

open core.iter.traits.iterator Commonware.Std.IterLaws in
/-- `Iterator::all` on an iterator whose `next` walks a list, with a predicate that accepts
every item, returns true, leaves the world unchanged and drains the iterator. -/
theorem result_all_true {I : Type} [Iterator I] {items : I → List (Iterator.Item I)}
    (h : PureNext items) (f : Iterator.Item I → M Bool) (it : I)
    (hf : ∀ x ∈ items it, f x = pure true) (w : World) :
    ∃ it', (Iterator.all it f).result w = .ok (true, it') w := by
  have key : wp (Iterator.all it f) { ok := fun r w' => r.1 = true ∧ w' = w } w := by
    rw [Iterator.all_eq]
    refine wp_rustLoop_variant
      (Inv := fun s w' => w' = w ∧ ∀ x ∈ items s, f x = pure true)
      (measure := fun s _ => (items s).length) ?_ ⟨rfl, hf⟩
    rintro cur w' ⟨rfl, hs⟩
    obtain ⟨it', hn, hi⟩ := h cur
    rw [all_step_eq]
    simp only [hn, pure_bind]
    cases hx : items cur with
    | nil => simp only [List.head?_nil, wp_pure, Post.loop_ok_inr, and_self]
    | cons a t =>
      rw [hx] at hs hi
      simp only [List.head?_cons, hs a (by simp), pure_bind, ite_true, wp_pure,
        Post.loop_ok_inl]
      refine ⟨⟨trivial, fun x hx' => hs x (by
        rw [hi] at hx'
        exact List.mem_cons_of_mem a (by simpa using hx'))⟩, ?_⟩
      simp [hi]
  unfold wp at key
  revert key
  cases (Iterator.all it f).result w with
  | ok r w' =>
    rintro ⟨h1, rfl⟩
    exact ⟨r.2, by rw [← h1]⟩
  | panic => intro h; exact h.elim
  | ub => intro h; exact h.elim
  | crash _ => intro h; exact h.elim
  | div => intro h; exact h.elim
