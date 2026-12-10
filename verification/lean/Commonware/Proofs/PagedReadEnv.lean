import Commonware.Proofs.PagedReadArith
import Commonware.Std.BufferLawsBytes
import Commonware.Proofs.ArcBlob
import Commonware.Glue.ReadManyLaws
import Commonware.Std.DropSliceLaws

/-!
# The std, bytes and cache operations the paged reader calls

`read.rs` and `sealed.rs` call `VecDeque`, `bytes::Bytes`, `Arc::new`, `CacheRef::page_size`
and `Iterator for Range<usize>`. Each has a body in `Std` or in the generated tree. This file
states one equation per operation, in the names the reader proofs use, proved from the
equation lemma (`_eq`) next to its body.

```text
 items q, deque l      a VecDeque is the list of its elements, front first
 pageSizeOf c          the page size field of a CacheRef
 dq_*, bytes_*,        one equation per operation
 arc_new, cache_page_size, range_next
```

Every operation here but the clear of buffered batches is pure in what the model observes: it
reads or rebuilds the value it is given, runs no I/O and reads no shared state that decides
its result.

- `VecDeque::push_back` may reallocate. Its only panic is "capacity overflow", when the grown
  buffer would exceed `isize::MAX` bytes. That needs a deque of more than 2^62 bytes already
  allocated, more than any 64-bit target can address. A failed allocation aborts the process.
- `VecDeque::pop_front_if` runs no predicate on an empty deque (`front_mut()?` first).
- `VecDeque::clear` is `truncate(0)`, which drops every element front to back
  (`dq_clear_inflight_drops`). An `Inflight` drops its read handle. The handle of a started
  read drops without effect and its read stays pending, so a queue of such batches clears
  without effect (`dq_clear_inflight`). A batch whose handle owes code runs it
  (`dq_clear_inflight_false`). At `BufferState` each drop is the drop of a `Bytes`, a law of
  `Std/BufferLawsBytes.lean`, so the clear is a `wp` law (`wp_clear_batches`). For an element
  type with an observable drop no equation holds of the source (`dq_clear_any_type_false`).
- `Clone for Bytes` and the drop of a `Bytes` change a shared reference count. No result
  depends on it, unlike `CacheRef::next_id` (`fetch_add`).
- `CacheRef::page_size` (`cache.rs` 680) returns a field.
-/

namespace Commonware.Proofs.PagedRead

open Commonware
open commonware_runtime.iobuf.buf (IoBuf)
open commonware_runtime.utils.buffer.paged

/-- The deque type of extracted code. -/
abbrev Deque (T : Type) : Type := alloc.collections.vec_deque.VecDeque T alloc.alloc.Global

/-- The elements of a deque, front first. -/
def items {T : Type} (q : Deque T) : List T := q.items

/-- The deque with these elements. -/
def deque {T : Type} (l : List T) : Deque T := ⟨l⟩

@[simp] theorem items_deque {T : Type} (l : List T) : items (deque l) = l := rfl

@[simp] theorem deque_items {T : Type} (q : Deque T) : deque (items q) = q := rfl

theorem deque_inj {T : Type} {l l' : List T} (h : deque l = deque l') : l = l' := by
  rw [← items_deque l, h, items_deque]

/-- The result type of a function. -/
abbrev Cod {α β : Type} (_ : α → β) : Type := β

/-- `bytes::Bytes` as the generated reader holds it: the type of the `buffer` field of a
`BufferState`. The reader's statements name `Bytes` through it only. -/
abbrev RBytes : Type := Cod read.BufferState.buffer

/-- What each `Bytes` handle shows. The reader's definitions and laws take it as a parameter
`img`: `Buf.bytesIn w` gives it in a world `w`. -/
abbrev Img : Type := RBytes → Array U8

/-- The configured page size of a cache handle. -/
def pageSizeOf (c : cache.CacheRef) : core.num.nonzero.NonZero U16 := c.page_size

/-! ## One equation per operation -/

open alloc.collections.vec_deque in
@[simp] theorem dq_new {T : Type} : VecDeque_Global.new (T := T) = pure (deque []) :=
  VecDeque_Global.new_eq

open alloc.collections.vec_deque in
@[simp] theorem dq_len {T : Type} (q : Deque T) :
    VecDeque.len q = pure (usz (items q).length) :=
  VecDeque.len_eq q

open alloc.collections.vec_deque in
@[simp] theorem dq_is_empty {T : Type} (q : Deque T) :
    VecDeque.is_empty q = pure (items q).isEmpty :=
  VecDeque.is_empty_eq q

open alloc.collections.vec_deque in
@[simp] theorem dq_front {T : Type} (q : Deque T) : VecDeque.front q = pure (items q).head? :=
  VecDeque.front_eq q

open alloc.collections.vec_deque in
@[simp] theorem dq_back {T : Type} (q : Deque T) : VecDeque.back q = pure (items q).getLast? :=
  VecDeque.back_eq q

open alloc.collections.vec_deque in
@[simp] theorem dq_push_back {T : Type} (q : Deque T) (x : T) :
    VecDeque.push_back q x = pure ((), deque (items q ++ [x])) :=
  VecDeque.push_back_eq q x

open alloc.collections.vec_deque in
@[simp] theorem dq_pop_front {T : Type} (q : Deque T) :
    VecDeque.pop_front q = pure ((items q).head?, deque (items q).tail) :=
  VecDeque.pop_front_eq q

open alloc.collections.vec_deque in
theorem dq_pop_front_if {T : Type} (q : Deque T) (f : T → M (Bool × T)) :
    VecDeque.pop_front_if q f =
      (match items q with
      | [] => pure (none, q)
      | x :: rest => do
        let (b, x') ← f x
        if b then pure (some x', deque rest) else pure (none, deque (x' :: rest))) :=
  VecDeque.pop_front_if_eq q f

/-- A batch drops its read handle. The batch of a started read drops without effect, and its
read stays pending. -/
theorem drop_glue_inflight {x : read.Inflight} {t : Nat}
    (h : x.read = Commonware.Glue.readHandle t) : core.mem.drop_glue x = pure () := by
  show core.mem.drop_glue x.read = pure ()
  rw [h]
  exact Commonware.Glue.cancel_readHandle t

/-- The drop of a batch of a started read on a path where Rust may or may not own it runs
nothing. -/
theorem drop_glue_if_inflight {x : read.Inflight} {t : Nat}
    (h : x.read = Commonware.Glue.readHandle t) (f : Bool) :
    core.mem.drop_glue_if f x = pure () := by
  cases f
  · rfl
  · exact drop_glue_inflight h

/-- A slice of batches of started reads drops without effect. -/
theorem dropSlice_inflight {l : List read.Inflight}
    (h : ∀ x ∈ l, ∃ t, x.read = Commonware.Glue.readHandle t) :
    Commonware.Std.dropSlice l = pure () :=
  Commonware.Std.dropSlice_pure_of fun x hx => (h x hx).elim fun _ ht => drop_glue_inflight ht

/-- `VecDeque::clear` of a read-ahead queue whose every batch holds the handle of a started
read: each batch drops its handle, which runs nothing and leaves its read pending, and the
queue is empty. -/
theorem dq_clear_inflight (q : Deque read.Inflight)
    (hq : ∀ x ∈ items q, ∃ t, x.read = Commonware.Glue.readHandle t) :
    alloc.collections.vec_deque.VecDeque.clear q = pure ((), deque []) := by
  rw [alloc.collections.vec_deque.VecDeque.clear_eq_drop, dropSlice_inflight (l := q.items) hq,
    pure_bind]
  rfl

/-- The handles of a list of buffered batches: their `Bytes`. -/
def batchHandles (l : List read.BufferState) : List Buf.Handle :=
  l.map fun s => .bytes s.buffer

/-- A step that keeps the cells of a footprint and then another that keeps them again. -/
theorem keeps_trans {fp : List Nat} {w₁ w₂ w₃ : World} (h₁ : Buf.Keeps fp w₁ w₂)
    (h₂ : Buf.Keeps fp w₂ w₃) : Buf.Keeps fp w₁ w₃ :=
  ⟨Nat.le_trans h₁.1 h₂.1, fun i hi => (h₂.2 i hi).trans (h₁.2 i hi)⟩

/-- The first handles of a valid list are valid. -/
theorem bufs_take {w : World} {ks : List Buf.Handle} :
    ∀ {hs : List Buf.Handle}, Buf.Bufs w (ks ++ hs) → Buf.Bufs w ks
  | [], h => by rw [List.append_nil] at h; exact h
  | _ :: _, h => bufs_take (Buf.forget (Buf.perm h List.perm_middle))

/-- Dropping batches front to back drops their `Bytes` (`Buf.bytes_drop`). The other handles
`hs` stay valid, are spared (`Buf.Spared`: each drop moves a shared count) and show the same
bytes, and the world changes only at cells the dropped handles reached in `w`. Outcomes: ok
only. -/
theorem wp_dropAll_batches {hs : List Buf.Handle} :
    ∀ (l : List read.BufferState) (w : World), Buf.Bufs w (batchHandles l ++ hs) →
      wp (Commonware.Std.dropAll l)
        { ok := fun _ w' => Buf.Bufs w' hs ∧ Buf.Spared hs w w' ∧
            Buf.Unmoved hs w w' ∧ Buf.Stays (Buf.foot w (batchHandles l)) w w' } w
  | [], w, hb => by
    rw [Commonware.Std.dropAll, wp_pure]
    exact ⟨hb, Buf.spared_refl _ _, fun _ _ => rfl, Buf.stays_refl _ _⟩
  | x :: rest, w, hb => by
    rw [Commonware.Std.dropAll, wp_bind]
    have hb' : Buf.Bufs w (.bytes x.buffer :: (batchHandles rest ++ hs)) := hb
    refine wp_mono (Buf.wp_and (Buf.bytes_drop hb') (Buf.bytes_drop_stays x.buffer w hb')) ?_
      (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
    rintro _ w1 ⟨⟨hb1, hk1, hu1⟩, hst1⟩
    refine wp_mono (wp_dropAll_batches rest w1 hb1) ?_ id (fun _ => id) id
    rintro _ w2 ⟨hb2, hk2, hu2, hst2⟩
    have hkr : Buf.Spared (batchHandles rest) w w1 :=
      hk1.mono fun _ hx => List.mem_append_left _ hx
    have hkh : Buf.Spared hs w w1 := hk1.mono fun _ hx => List.mem_append_right _ hx
    rw [hkr.foot (bufs_take (Buf.forget hb'))] at hst2
    have hsub : ∀ l' ⊆ batchHandles (x :: rest), ∀ c ∈ Buf.foot w l',
        c ∈ Buf.foot w (batchHandles (x :: rest)) := fun _ hl => Buf.foot_mono hl
    refine ⟨hb2, hkh.trans hk2,
      fun h hm => (hu2 h hm).trans (hu1 h (List.mem_append_right _ hm)), ?_⟩
    exact (hst1.mono (hsub _ (by simp [batchHandles]))).trans
      (hst2.mono (hsub _ (by simp [batchHandles])))

open alloc.collections.vec_deque in
/-- `VecDeque::clear` on the deque of buffered batches is `truncate(0)`: it drops every
batch front to back and returns an empty deque. The other handles `hs` stay valid, are spared
and show the same bytes, and the world changes only at cells the batches reached in `w`
(`Stays`: disk, requests, trace and every other cell as in `w`).

Premises: the batches' handles valid in `w` with `hs`. Outcomes: ok as stated. Never a panic,
a crash or divergence. -/
theorem wp_clear_batches {w : World} {hs : List Buf.Handle} (q : Deque read.BufferState)
    (hb : Buf.Bufs w (batchHandles (items q) ++ hs)) :
    wp (VecDeque.clear q)
      { ok := fun r w' => r.2 = deque [] ∧ Buf.Bufs w' hs ∧ Buf.Spared hs w w' ∧
          Buf.Unmoved hs w w' ∧ Buf.Stays (Buf.foot w (batchHandles (items q))) w w' } w := by
  rw [VecDeque.clear_eq_drop, wp_bind]
  refine Commonware.Std.wp_dropSlice_of_dropAll
    (wp_mono (wp_dropAll_batches (items q) w hb) ?_ id (fun _ => id) id)
  rintro _ w' ⟨hb', hk, hu, hst⟩
  show wp (pure _) _ w'
  rw [wp_pure]
  exact ⟨rfl, hb', hk, hu, hst⟩

@[simp] theorem arc_new {T : Type} (x : T) : alloc.rcs.arc.Arc_Global.new x = pure x :=
  alloc.rcs.arc.Arc_Global.new_eq x

/-- `CacheRef::page_size` (`cache.rs` 680), generated: it returns the field. This is its
equation lemma. -/
@[simp] theorem cache_page_size (c : cache.CacheRef) :
    cache.CacheRef.page_size' c = pure (pageSizeOf c) := rfl

theorem range_next (r : core.ops.range.Range Usize) :
    core.iter.traits.iterator.Iterator.next (Self := core.ops.range.Range Usize) r =
      pure (if r.start.val.toNat < r.end.val.toNat
        then (some r.start, ⟨usz (r.start.val.toNat + 1), r.end⟩) else (none, r)) :=
  core.ops.range.Range.next_usize r


/-- The clear equation at `Inflight` is `VecDeque::clear` as the source runs it: drop every
element front to back, then hold none. -/
theorem dq_clear_inflight_drops (q : Deque read.Inflight) :
    alloc.collections.vec_deque.VecDeque.clear q =
      (do Commonware.Std.dropSlice (items q); pure ((), deque [])) :=
  alloc.collections.vec_deque.VecDeque.clear_eq_drop q

/-- A batch whose read handle owes code that panics when it is dropped. -/
def loudBatch : read.Inflight := ⟨0, usz 0, ⟨M.onDrop M.panic M.panic⟩⟩

/-- The clear of a queue of batches has no equation without its premise: a batch whose handle
owes code runs it, here a panic. -/
theorem dq_clear_inflight_false :
    ¬ ∀ q : Deque read.Inflight,
      alloc.collections.vec_deque.VecDeque.clear q = pure ((), deque []) := by
  intro h
  have h0 := congrArg (fun m : M (Unit × Deque read.Inflight) => m.tree 0) (h (deque [loudBatch]))
  have h1 : (alloc.collections.vec_deque.VecDeque.clear (deque [loudBatch])).tree 0 = .panic :=
    rfl
  simp only [h1] at h0
  cases h0

/-! ## Why `clear` has no equation for every element type -/

/-- `VecDeque::clear` as the source runs it (`truncate(0)`): every element is dropped, front to
back, then the deque is empty. -/
def rustClear {T : Type} [core.marker.Destruct T] (l : List T) : M (Unit × List T) := do
  Commonware.Std.dropSlice l
  pure ((), [])

/-- An element type whose drop is observable: it panics. -/
structure Loud where
  mk ::

instance : core.marker.Destruct Loud := ⟨fun _ => M.panic⟩

/-- Clearing a deque that holds one `Loud` panics. -/
theorem rustClear_loud : rustClear [Loud.mk] = M.panic := by
  apply M.ext
  intro n
  rfl

/-- The counterexample to a clear equation for every element type: `clear q = pure ((), [])`
fails at `Loud`. -/
theorem dq_clear_any_type_false : rustClear [Loud.mk] ≠ pure ((), []) := by
  rw [rustClear_loud]
  intro h
  have h0 := congrArg (fun m : M (Unit × List Loud) => m.tree 0) h
  simp at h0

/-- The `Std` model of `VecDeque::clear` runs the destructor of each element, as the source
does: at `Loud` it is `rustClear` and panics. -/
theorem std_clear_runs_drop :
    alloc.collections.vec_deque.VecDeque.clear (deque [Loud.mk]) =
      (do Commonware.Std.dropSlice (items (deque [Loud.mk])); pure ((), deque [])) := rfl

end Commonware.Proofs.PagedRead
