import Commonware.Proofs.PagedRealClauses
import Commonware.Proofs.PagedReadArith

/-!
# `CacheRef::new` at the generated code

`CacheRef::new(page_size, capacity)` (paged/cache.rs) makes the id counter of the cache with
`Atomic::new(0)` and the page table with `Cache::new`: utils `Cache::new` (its tables), the
prefill of `capacity` slots, each a zeroed page buffer and a slot state, then the hint table and
the batch registry. This file walks the generated code:

```text
 CacheRef::new p n          ok: the counter is a weak counter of 0 (CacheOk of the real
                            instance), page_size' is p, Frame        wp_cacheRef_new
   Atomic::new(0)           a new weak location, every counter kept  wp_weak_new_frame
   paged Cache::new p n     Frame                                    wp_pagedCache_new
     utils Cache::new n     a value: empty slots, no detached slot   wp_utilsCache_new
     prefill                n rounds, one slot each                  wp_prefill
       IoBufMut::zeroed     new cells only (Stays)
       SlotState::default   a new weak location                      wp_slotState_default
     hints, page fetches,   values, and a new cell for the lock      wp_batchRegistry_default
     batch registry
   RwLock::new              a new cell
```

`Frame w w'`: no storage request issued or completed, and every weak counter of `w` still a
counter with its value. Every table stays below `isize::MAX` bytes for fewer than `2 ^ 56`
pages, so no step panics. A run never crashes or diverges: the model has no allocation that the
system refuses, and the prefill ends after `n` rounds.
-/

namespace Commonware.Proofs.PagedNewCache

open Commonware Commonware.Runtime Commonware.Glue

/-- What `CacheRef::new` leaves of the world: no storage request issued or completed, and
every counter of the weak memory still a counter with its value. -/
def Frame (w w' : World) : Prop :=
  w'.disk = w.disk ∧ w'.pending = w.pending ∧ w'.done = w.done ∧ w'.next = w.next ∧
    ∀ (id : Nat) (x : U64), w.WeakCounter id x → w'.WeakCounter id x

theorem Frame.refl (w : World) : Frame w w :=
  ⟨rfl, rfl, rfl, rfl, fun _ _ h => h⟩

theorem Frame.addCell (w : World) (s : CellSlot) : Frame w (w.addCell s) :=
  ⟨rfl, rfl, rfl, rfl, fun _ _ h => h.congr rfl rfl⟩

theorem Frame.trans {w1 w2 w3 : World} (h1 : Frame w1 w2) (h2 : Frame w2 w3) : Frame w1 w3 :=
  ⟨h2.1.trans h1.1, h2.2.1.trans h1.2.1, h2.2.2.1.trans h1.2.2.1, h2.2.2.2.1.trans h1.2.2.2.1,
    fun id x h => h2.2.2.2.2 id x (h1.2.2.2.2 id x h)⟩

open Commonware.Weak Commonware.Weak.Robust in
/-- `Atomic::new` on the weak memory keeps every counter: it adds a location after them and
the task's view only grows. -/
theorem wp_weak_new_frame {T : Type} [Cell T] {w : World} (v : T)
    {Q : Post (Commonware.Sync.Atomic T)}
    (hQ : ∀ w', Frame w w' → w'.WeakCounter w.weak.locs.length v → Q.ok ⟨w.weak.locs.length⟩ w') :
    wp (Commonware.Sync.Weak.new v) Q w := by
  simp only [Commonware.Sync.Weak.new, Commonware.Sync.Weak.access, wp_bind, wp_draw,
    Post.bind_ok, World.draw]
  erw [wp_op]
  simp only [World.exec, World.weakStep, WeakAccess.run, WeakAccess.toOp, WeakAccess.prep]
  simp only [Op.step, Op.stepAt, Mem.loc, List.length_singleton, List.getElem?_cons_zero,
    Option.getD_some, List.length_append, List.getElem?_append_right (Nat.le_refl _),
    Nat.sub_self, Nat.lt_succ_self, decide_true, Option.isNone_none, Bool.and_self, ite_true,
    Post.bind_ok, Int.toNat_natCast, wp_pure]
  refine hQ _ ⟨rfl, rfl, rfl, rfl, ?_⟩ ?_
  · intro id x ⟨l, hl, hr, hlast, hrc⟩
    have hid : id < w.weak.locs.length := by
      unfold Mem.loc at hl
      rcases Nat.lt_or_ge id w.weak.locs.length with h | h
      · exact h
      · rw [List.getElem?_eq_none h] at hl
        simp at hl
    refine ⟨l, ?_, hr, hlast, ?_⟩
    · simp only [Mem.loc] at hl ⊢
      rw [List.getElem?_set_ne (by omega), List.getElem?_append_left hid]
      exact hl
    · simp only [Views.get_set_self]
      simp only [racy, badAccess, Bool.or_eq_false_iff, bne_eq_false_iff_eq, Bool.not_eq_false',
        View.hasAll, List.all_eq_true, TView.add] at hrc ⊢
      obtain ⟨⟨hsc, hna⟩, hall⟩ := hrc
      refine ⟨⟨hsc, ?_⟩, ?_⟩
      · simp only [View.join, List.contains_append, Bool.or_eq_true]
        exact Or.inl hna
      · intro e he
        simp only [View.join, List.contains_append, Bool.or_eq_true]
        exact Or.inl (hall e he)
  · refine ⟨⟨[⟨Cell.enc v, w.weak.next, (w.views.get []).cur.join [w.weak.next], false, []⟩],
        false, w.weak.next, [], []⟩, ?_, ⟨rfl, by simp, fun i hi => by simp at hi, rfl⟩, rfl, ?_⟩
    · simp [Mem.loc]
    · simp [racy, badAccess, TView.add, View.join, View.hasAll, Views.get_set_self]

open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf (IoBufMut)
open Commonware.Proofs.PagedOpen (OpenEnv)
open Commonware.Proofs.PagedRead (usz usize_lt_eq usize_sub_eq usize_div_eq usize_beq_eq
  usize_max_eq toNat_toUInt64)

/-- The page table of the paged cache: pages by blob and page number. -/
abbrev Table : Type := commonware_utils.cache.Cache (U64 × U64) IoBufMut

/-- The closure that makes the zeroed page buffers of the page table. -/
abbrev Maker : Type := Commonware.Std.FnSt Unit (Unit → Unit → M (IoBufMut × Unit))

/-- `p + 12` of a page size widened to `u64` does not overflow. -/
theorem add12_eq (p : core.num.nonzero.NonZero U16) :
    ∃ z, U64.add p.val.toUInt64 (12 : U64) = pure z := by
  have hrange : RInt.InRange U64 ((p.val.toUInt64.toNat : Int) + 12) := by
    have := p.val.toNat_lt
    refine ⟨?_, ?_⟩
    · show (0 : Int) ≤ _; omega
    · show _ ≤ (2 ^ 64 - 1 : Int)
      simp only [UInt16.toNat_toUInt64]
      omega
  refine ⟨RInt.ofInt ((p.val.toUInt64.toNat : Int) + 12), ?_⟩
  show RInt.check (RInt.toInt p.val.toUInt64 + RInt.toInt (12 : U64)) = _
  rw [show RInt.toInt p.val.toUInt64 = (p.val.toUInt64.toNat : Int) from rfl,
    show RInt.toInt (12 : U64) = 12 from rfl]
  unfold RInt.check
  simp only [hrange, ↓reduceIte]


/-- The next power of two of a number at most `2 ^ k` is at most `2 ^ k`. -/
theorem nextPowerOfTwo_le_pow {n : Nat} (k : Nat) (h : n ≤ 2 ^ k) : Nat.nextPowerOfTwo n ≤ 2 ^ k :=
  Nat.nextPowerOfTwo_le h ⟨k, rfl⟩

/-- The clones of a value whose `clone` is the value itself. -/
theorem cloneN_pure {T : Type} {iC : core.clone.Clone T} {iD : core.marker.Destruct T} (elem : T)
    (hc : core.clone.Clone.clone elem = (pure elem : M T)) :
    ∀ k made, Commonware.Std.VecFromElem.cloneN elem k made =
      pure (made ++ List.replicate k elem) := by
  intro k
  induction k with
  | zero => intro made; simp [Commonware.Std.VecFromElem.cloneN]
  | succ k ih =>
    intro made
    rw [Commonware.Std.VecFromElem.cloneN, hc, M.unwinding_pure, pure_bind, ih]
    simp [List.replicate_succ]

/-- `vec![elem; n]` of a value whose `clone` is the value itself, within `isize::MAX` bytes. -/
theorem from_elem_pure {T : Type} {iC : core.clone.Clone T} {iD : core.marker.Destruct T}
    {iM : Commonware.Std.MemSize T} (elem : T) (n : Usize)
    (hc : core.clone.Clone.clone elem = (pure elem : M T)) (hpos : 0 < n.val.toNat)
    (hn : n.val.toNat * Commonware.Std.MemSize.bytes T < 2 ^ 63) :
    ∃ v, alloc.vec.from_elem_global elem n = pure v := by
  unfold alloc.vec.from_elem_global
  simp only [alloc.vec.Vec_Global.with_capacity_eq, hn, ↓reduceIte, M.unwinding_pure, pure_bind]
  split
  · omega
  · rw [cloneN_pure elem hc, pure_bind]
    exact ⟨_, rfl⟩

/-- A step whose computation is a value. -/
theorem wp_of_pure_eq {α : Type} {m : M α} {a : α} (h : m = pure a) {Q : Post α} {w : World}
    (hQ : Q.ok a w) : wp m Q w := by
  rw [h, wp_pure]; exact hQ

/-- A call that changes nothing but cells and the oracle position keeps the frame. -/
theorem Frame.of_stays {fp : List Nat} {w w' : World} (h : Commonware.Buf.Stays fp w w') :
    Frame w w' :=
  ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1, fun _ _ hc => hc.congr h.2.2.2.2.2.2.1 h.2.2.2.2.2.2.2.1⟩

/-- `HashTable::with_capacity` of at most `2 ^ 57` elements of at most 16 bytes returns, at every
target: its buckets and their control bytes fit `isize::MAX` bytes. -/
theorem withCapacity_pure {T A : Type} {iM : Commonware.Std.MemSize T}
    (g : Commonware.Std.HashTable.Group) (n : Nat) (hs : Commonware.Std.MemSize.bytes T ≤ 16)
    (hn : n ≤ 2 ^ 57) :
    ∃ t, (Commonware.Std.HashTable.withCapacity g n : M (hashbrown.table.HashTable T A)) =
      pure t := by
  unfold Commonware.Std.HashTable.withCapacity
  split
  · exact ⟨_, rfl⟩
  · have hb : ∃ nb, Commonware.Std.HashTable.bucketsFor g.width
        (Commonware.Std.MemSize.bytes T) n = some nb ∧ nb ≤ 2 ^ 58 := by
      unfold Commonware.Std.HashTable.bucketsFor
      split
      · refine ⟨_, rfl, ?_⟩
        split
        · omega
        · split <;> omega
      · rw [if_neg (by omega)]
        exact ⟨_, rfl, nextPowerOfTwo_le_pow 58 (by omega)⟩
    rcases hb with ⟨nb, hnb, hle⟩
    rw [hnb]
    have hfit : Commonware.Std.HashTable.layoutFits g.width (Commonware.Std.MemSize.bytes T) nb =
        true := by
      unfold Commonware.Std.HashTable.layoutFits
      simp only [Bool.or_eq_true, decide_eq_true_eq]
      left
      have := Nat.mul_le_mul hs hle
      omega
    simp only [hfit, ↓reduceIte]
    exact ⟨_, rfl⟩

/-- `SmallQueue::new`: no effect. -/
theorem smallQueue_new_pure (n : Usize) :
    ∃ q, commonware_utils.cache.SmallQueue.new n = pure q := by
  unfold commonware_utils.cache.SmallQueue.new
  simp only [core.num.Usize.div_ceil_eq, show (2 : Usize).val ≠ 0 by decide, ↓reduceIte, pure_bind]
  exact ⟨_, rfl⟩

/-- `MainRing::new`: no effect. -/
theorem mainRing_new_pure (n : Usize) : ∃ q, commonware_utils.cache.MainRing.new n = pure q :=
  ⟨_, rfl⟩

/-- `GhostQueue::new` of fewer than `2 ^ 56` keys of 40 bytes: no effect. -/
theorem ghostQueue_new_pure (n : Usize) (hn : n.val.toNat < 2 ^ 56) :
    ∃ q, (letI : Commonware.Std.MemSize (commonware_utils.cache.GhostSlot (U64 × U64)) := ⟨40⟩
      commonware_utils.cache.GhostQueue.new (K := U64 × U64) n) = pure q := by
  have h2v : (2 : Usize).val.toNat = 2 := rfl
  have h2 : n.val.toNat * (2 : Usize).val.toNat < 2 ^ 64 := by rw [h2v]; omega
  have ht := withCapacity_pure (T := Usize) (A := hashbrown.alloc.inner.Global) (iM := ⟨8⟩)
    Commonware.Std.HashTable.target (n.val.toNat * (2 : Usize).val.toNat).toUInt64.toNat
    (by show 8 ≤ 16; omega) (by rw [h2v, toNat_toUInt64 (by omega)]; omega)
  unfold commonware_utils.cache.GhostQueue.new
  simp only [core.num.Usize.checked_mul, h2, ↓reduceIte, pure_bind, core.option.Option.expect_eq,
    hashbrown.table.HashTable_Global.with_capacity_eq, alloc.vec.Vec_Global.with_capacity]
  rw [ht.choose_spec, pure_bind]
  split
  · simp only [M.unwinding_pure, pure_bind]
    exact ⟨_, rfl⟩
  · rename_i hneg
    exact (hneg (by show n.val.toNat * 40 < 2 ^ 63; omega)).elim

/-- `Default for ResidentSlot`: no effect. -/
theorem residentSlot_default_pure : ∃ r, (core.default.Default.default
    (Self := commonware_utils.cache.ResidentSlot)
    (self := commonware_utils.«commonware_utils::cache::{impl#5}»)) = pure r :=
  ⟨_, rfl⟩

set_option maxRecDepth 10000 in
/-- The page table of a cache: `Cache::new` of utils at fewer than `2 ^ 56` pages returns an
empty table of that limit, with no effect. -/
theorem wp_utilsCache_new (cap : core.num.nonzero.NonZero Usize)
    (hcap : cap.val.val.toNat < 2 ^ 56) (w : World)
    {Q : Post Table}
    (hQ : ∀ c, c.slotCount = 0 → c.freeCount = 0 → c.limit = cap.val → Q.ok c w) :
    wp (letI : Commonware.Std.MemSize
          (commonware_utils.cache.Entry (U64 × U64) IoBufMut) := ⟨56⟩
        letI : Commonware.Std.MemSize (commonware_utils.cache.GhostSlot (U64 × U64)) := ⟨40⟩
        commonware_utils.cache.Cache.new (K := U64 × U64) (V := IoBufMut) cap) Q w := by
  have hpos : 0 < cap.val.val.toNat := by
    have hne := cap.ne
    rcases Nat.eq_zero_or_pos cap.val.val.toNat with h | h
    · exact (hne (Commonware.Proofs.PagedRead.usize_ext h)).elim
    · exact h
  unfold commonware_utils.cache.Cache.new
  simp only [core.num.nonzero.NonZero.get_eq, pure_bind]
  split
  · -- one page: no small queue
    have h2v : (2 : Usize).val.toNat = 2 := rfl
    have h2 : cap.val.val.toNat * (2 : Usize).val.toNat < 2 ^ 64 := by rw [h2v]; omega
    have ht := withCapacity_pure (T := Usize) (A := hashbrown.alloc.inner.Global) (iM := ⟨8⟩)
      Commonware.Std.HashTable.target (cap.val.val.toNat * (2 : Usize).val.toNat).toUInt64.toNat
      (by show 8 ≤ 16; omega) (by rw [h2v, toNat_toUInt64 (by omega)]; omega)
    have hrs := residentSlot_default_pure
    have hfe := from_elem_pure (iC := commonware_utils.«commonware_utils::cache::{impl#19}»)
      (iD := commonware_utils.cache.ResidentSlot.instDestruct) (iM := ⟨24⟩) hrs.choose cap.val rfl
      hpos (by show _ * 24 < 2 ^ 63; omega)
    have hsm : ((0 : Usize)).val.toNat ≤ cap.val.val.toNat := by show 0 ≤ _; omega
    have hsq := smallQueue_new_pure ((0 : Usize))
    have hdiv := usize_div_eq (x := cap.val) (y := 2) (by decide)
    have hgq := ghostQueue_new_pure (usz (cap.val.val.toNat / (2 : Usize).val.toNat))
      (by rw [h2v]; show (cap.val.val.toNat / 2).toUInt64.toNat < 2 ^ 56
          rw [toNat_toUInt64 (by omega)]; omega)
    have hmr := mainRing_new_pure (usz (cap.val.val.toNat - ((0 : Usize)).val.toNat))
    simp only [core.num.Usize.checked_mul, h2, ↓reduceIte, pure_bind, core.option.Option.expect_eq,
      hashbrown.table.HashTable_Global.with_capacity_eq]
    rw [ht.choose_spec, pure_bind]
    simp only [show (core.default.Default.default : M ahash.random_state.RandomState) = pure ⟨⟩
      from rfl, M.unwinding_pure, pure_bind]
    simp only [alloc.vec.Vec_Global.with_capacity]
    split
    · rename_i hlt56
      simp only [M.unwinding_pure, pure_bind, alloc.vec.Vec_Global.new]
      rw [hrs.choose_spec, M.unwinding_pure, pure_bind, hfe.choose_spec, M.unwinding_pure,
        pure_bind, hsq.choose_spec, M.unwinding_pure, pure_bind, usize_sub_eq hsm]
      simp only [M.unwinding_pure, pure_bind]
      rw [hmr.choose_spec]
      try simp only [massert]
      simp only [M.unwinding_pure, pure_bind, show ((2 : Usize) == 0) = false by decide,
        Bool.not_false, ↓reduceIte, hdiv]
      rw [hgq.choose_spec]
      simp only [M.unwinding_pure, pure_bind, wp_pure]
      exact hQ _ rfl rfl rfl
    · rename_i hneg
      exact (hneg (by show cap.val.val.toNat * 56 < 2 ^ 63; omega)).elim
  · -- more pages: a small queue of a tenth of them, at least one
    have hdiv10 := usize_div_eq (x := cap.val) (y := 10) (by decide)
    have hmax := usize_max_eq (usz (cap.val.val.toNat / (10 : Usize).val.toNat)) 1
    simp only [massert, show ((10 : Usize) == 0) = false by decide, Bool.not_false, ↓reduceIte,
      pure_bind, hdiv10]
    rw [hmax, pure_bind]
    have hsm : (usz (max (usz (cap.val.val.toNat / (10 : Usize).val.toNat)).val.toNat
        (1 : Usize).val.toNat)).val.toNat ≤ cap.val.val.toNat := by
      have h10 : (10 : Usize).val.toNat = 10 := rfl
      have h1 : (1 : Usize).val.toNat = 1 := rfl
      have e1 : (cap.val.val.toNat / 10).toUInt64.toNat = cap.val.val.toNat / 10 :=
        toNat_toUInt64 (by omega)
      have e2 : (max (cap.val.val.toNat / 10) 1).toUInt64.toNat = max (cap.val.val.toNat / 10) 1 :=
        toNat_toUInt64 (by omega)
      simp only [usz, h10, h1, e1, e2]
      omega
    generalize usz (max (usz (cap.val.val.toNat / (10 : Usize).val.toNat)).val.toNat
      (1 : Usize).val.toNat) = small at hsm ⊢
    have h2v : (2 : Usize).val.toNat = 2 := rfl
    have h2 : cap.val.val.toNat * (2 : Usize).val.toNat < 2 ^ 64 := by rw [h2v]; omega
    have ht := withCapacity_pure (T := Usize) (A := hashbrown.alloc.inner.Global) (iM := ⟨8⟩)
      Commonware.Std.HashTable.target (cap.val.val.toNat * (2 : Usize).val.toNat).toUInt64.toNat
      (by show 8 ≤ 16; omega) (by rw [h2v, toNat_toUInt64 (by omega)]; omega)
    have hrs := residentSlot_default_pure
    have hfe := from_elem_pure (iC := commonware_utils.«commonware_utils::cache::{impl#19}»)
      (iD := commonware_utils.cache.ResidentSlot.instDestruct) (iM := ⟨24⟩) hrs.choose cap.val rfl
      hpos (by show _ * 24 < 2 ^ 63; omega)
    have hsq := smallQueue_new_pure small
    have hdiv := usize_div_eq (x := cap.val) (y := 2) (by decide)
    have hgq := ghostQueue_new_pure (usz (cap.val.val.toNat / (2 : Usize).val.toNat))
      (by rw [h2v]; show (cap.val.val.toNat / 2).toUInt64.toNat < 2 ^ 56
          rw [toNat_toUInt64 (by omega)]; omega)
    have hmr := mainRing_new_pure (usz (cap.val.val.toNat - small.val.toNat))
    simp only [core.num.Usize.checked_mul, h2, ↓reduceIte, pure_bind, core.option.Option.expect_eq,
      hashbrown.table.HashTable_Global.with_capacity_eq]
    rw [ht.choose_spec, pure_bind]
    simp only [show (core.default.Default.default : M ahash.random_state.RandomState) = pure ⟨⟩
      from rfl, M.unwinding_pure, pure_bind]
    simp only [alloc.vec.Vec_Global.with_capacity]
    split
    · rename_i hlt56
      simp only [M.unwinding_pure, pure_bind, alloc.vec.Vec_Global.new]
      rw [hrs.choose_spec, M.unwinding_pure, pure_bind, hfe.choose_spec, M.unwinding_pure,
        pure_bind, hsq.choose_spec, M.unwinding_pure, pure_bind, usize_sub_eq hsm]
      simp only [M.unwinding_pure, pure_bind]
      rw [hmr.choose_spec]
      simp only [M.unwinding_pure, pure_bind, massert, show ((2 : Usize) == 0) = false by decide,
        Bool.not_false, ↓reduceIte, hdiv]
      rw [hgq.choose_spec]
      simp only [M.unwinding_pure, pure_bind, wp_pure]
      exact hQ _ rfl rfl rfl
    · rename_i hneg
      exact (hneg (by show cap.val.val.toNat * 56 < 2 ^ 63; omega)).elim

/-- `usize` comparison of a vector's length. -/
theorem lt_raw_len {T : Type} (a : Array T) (y : Usize) (ha : a.size < 2 ^ 64) :
    Usize.lt (core.slice.raw_len a) y = true ↔ a.size < y.val.toNat := by
  rw [usize_lt_eq, decide_eq_true_iff]
  show a.size.toUInt64.toNat < _ ↔ _
  rw [toNat_toUInt64 ha]

/-- `Default for SlotState`: a new atomic of the weak memory. -/
theorem wp_slotState_default (w : World) {Q : Post commonware_utils.cache.SlotState}
    (hQ : ∀ s w', Frame w w' → Q.ok s w') :
    wp (core.default.Default.default (Self := commonware_utils.cache.SlotState)
      (self := commonware_utils.«commonware_utils::cache::{impl#31}»)) Q w := by
  show wp commonware_utils.cache.SlotState.Default.default Q w
  unfold commonware_utils.cache.SlotState.Default.default
  rw [wp_bind]
  refine wp_weak_new_frame _ fun w' hf _ => ?_
  rw [Post.bind_ok, wp_pure]
  exact hQ _ _ hf

set_option maxRecDepth 10000 in
/-- The prefill of an empty page table of at most `2 ^ 56` slots with page buffers of at most
`2 ^ 16` bytes: one zeroed buffer and one slot state per round until the limit, then the detached
slots reversed. Ok with the frame. Never a panic, a crash or divergence. -/
theorem wp_prefill (c : Table)
    (slot : Usize) (hslot : slot.val.toNat < 2 ^ 16) (hlim : c.limit.val.toNat < 2 ^ 56)
    (hs0 : c.slotCount = 0) (hf0 : c.freeCount = 0) (w : World)
    {Q : Post (Unit × Table × Maker)}
    (hQ : ∀ r w', Frame w w' → Q.ok r w') :
    wp (commonware_utils.cache.Cache.prefill c
        (Commonware.Std.FnSt.ofFn1 (cache.Cache.new.closure_0 slot))) Q w := by
  suffices h : wp (commonware_utils.cache.Cache.prefill c
      (Commonware.Std.FnSt.ofFn1 (cache.Cache.new.closure_0 slot)))
      { ok := fun _ w' => Frame w w' } w from
    wp_mono h (fun r w' h => hQ r w' h) (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  have hK : (core.default.Default.default : M (U64 × U64)) = pure (0, 0) := by
    show (do let u ← (pure 0 : M U64)
             let t ← M.unwinding [core.mem.drop_glue u] (pure 0 : M U64)
             pure (u, t)) = _
    simp only [pure_bind, M.unwinding_pure]
  unfold commonware_utils.cache.Cache.prefill
  simp only [alloc.vec.Vec.len, M.unwinding_pure, pure_bind]
  -- one new slot per round until the limit
  refine wp_rustLoop_variant
    (Inv := fun s w' => s.2.1 = Commonware.Std.FnSt.ofFn1 (cache.Cache.new.closure_0 slot) ∧
      s.2.2.val.toNat = 0 ∧ s.1.freeCount = s.1.slotCount ∧ s.1.limit = c.limit ∧
      s.1.slotCount ≤ c.limit.val.toNat ∧ Frame w w')
    (measure := fun s _ => c.limit.val.toNat - s.1.slotCount) ?_ ?_
  · intro ⟨self, make, start⟩ w1 hinv
    have hmk : make = Commonware.Std.FnSt.ofFn1 (cache.Cache.new.closure_0 slot) := hinv.1
    have hst : start.val.toNat = 0 := hinv.2.1
    have hfs : self.freeCount = self.slotCount := hinv.2.2.1
    have hlm : self.limit = c.limit := hinv.2.2.2.1
    have hsl : self.slotCount ≤ c.limit.val.toNat := hinv.2.2.2.2.1
    have hf1 : Frame w w1 := hinv.2.2.2.2.2
    subst hmk
    dsimp only
    have hlt64 : self.slotCount < 2 ^ 64 := by
      show self.slotCount < 2 ^ 64; omega
    have hcap56 : self.limit.val.toNat < 2 ^ 56 := by
      show self.limit.val.toNat < 2 ^ 56; rw [hlm]; exact hlim
    split
    · -- a slot below the limit: fill it
      rename_i hcmp
      have hcmp' : self.slotCount < self.limit.val.toNat := (lt_raw_len _ _ hlt64).mp hcmp
      simp only [hK, M.unwinding_pure, pure_bind, Commonware.Std.FnSt.run,
        Commonware.Std.FnSt.ofFn1, bind_assoc]
      -- the page buffer: IoBufMut::zeroed(slot)
      rw [wp_bind]
      refine M.wp_unwinding _ _ _ _ (fun h => h) ?_
      rw [wp_bind]
      simp only [cache.Cache.new.closure_0]
      refine wp_mono (Buf.wp_and (Buf.zeroed slot (Buf.bufs_nil w1)) (Buf.zeroed_stays slot w1)) ?_
        (fun h => (h.1 (by omega)).elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
      intro b w2 h2
      have hf2 : Frame w1 w2 := Frame.of_stays h2.2
      simp only [Post.bind_ok, wp_pure]
      -- its slot state: a new atomic of the weak memory
      rw [wp_bind]
      refine M.wp_unwinding _ _ _ _ (fun h => h) ?_
      refine wp_slotState_default w2 fun st w3 hf3 => ?_
      rw [Post.bind_ok]
      have hfs' : self.freeCount = self.slotCount := hfs
      simp only [alloc.vec.Vec.push, show self.slotCount + 1 < 2 ^ 64 by omega,
        show self.freeCount + 1 < 2 ^ 64 by omega, ↓reduceIte, M.unwinding_pure, pure_bind,
        wp_pure, Post.loop_ok_inl]
      have hcap : self.limit = commonware_utils.cache.Cache.limit c := hlm
      refine ⟨⟨?_, ?_, ?_, ?_, ?_, (hf1.trans hf2).trans hf3⟩, ?_⟩
      · trivial
      · exact hst
      · show (Array.push self.freeList _).size = (Array.push self.slotList _).size
        simp only [Array.size_push, hfs']
      · exact hcap
      · show (Array.push self.slotList _).size ≤ _
        rw [Array.size_push, ← hcap]
        have e : self.slotCount = self.slotList.size := rfl
        omega
      · show (commonware_utils.cache.Cache.limit c).val.toNat - (Array.push self.slotList _).size <
          (commonware_utils.cache.Cache.limit c).val.toNat - self.slotCount
        rw [Array.size_push, ← hcap]
        have e : self.slotCount = self.slotList.size := rfl
        omega
    · -- the limit: the detached slots reversed, the closure dropped
      rename_i hcmp
      have hidx : ∀ (a : Array Usize) (r : core.ops.range.RangeFrom Usize),
          core.ops.index.IndexMut.index_mut a r =
            (do
              let x ← (if r.start.val.toNat ≤ a.size then pure (a.extract r.start.val.toNat a.size)
                else M.panic)
              pure (x, Commonware.Std.spliceBack a r.start.val.toNat a.size)) := fun _ _ => rfl
      have hdrop : core.mem.drop_glue (Commonware.Std.FnSt.ofFn1 (cache.Cache.new.closure_0 slot)) =
          (pure () : M Unit) := rfl
      rw [hidx]
      simp only [hst, Nat.zero_le, ↓reduceIte, pure_bind, M.unwinding_pure,
        core.slice.Slice.reverse_eq, Commonware.Std.spliceBack, Array.size_reverse,
        Array.size_extract, massert, hdrop]
      simp only [Nat.sub_zero, Nat.min_self, decide_true, ↓reduceIte, pure_bind, wp_pure,
        Post.loop_ok_inr]
      exact hf1
  · refine ⟨rfl, ?_, by rw [hf0, hs0], rfl, by rw [hs0]; omega, Frame.refl w⟩
    show (c.freeCount.toUInt64).toNat = 0
    rw [hf0]
    rfl

/-- The page table of the paged cache and its prefill. -/
theorem wp_utilsNew_prefill (cap : core.num.nonzero.NonZero Usize)
    (hcap : cap.val.val.toNat < 2 ^ 56) (slot : Usize) (hslot : slot.val.toNat < 2 ^ 16) (w : World)
    {Q : Post (Unit × Table × Maker)}
    (hQ : ∀ r w', Frame w w' → Q.ok r w') :
    wp ((letI : Commonware.Std.MemSize
            (commonware_utils.cache.Entry (U64 × U64) IoBufMut) := ⟨56⟩
         letI : Commonware.Std.MemSize (commonware_utils.cache.GhostSlot (U64 × U64)) := ⟨40⟩
         commonware_utils.cache.Cache.new (K := U64 × U64)
           (V := IoBufMut) cap) >>= fun c =>
      commonware_utils.cache.Cache.prefill c
        (Commonware.Std.FnSt.ofFn1 (cache.Cache.new.closure_0 slot))) Q w := by
  rw [wp_bind]
  refine wp_utilsCache_new cap hcap w fun c hs0 hf0 hl => ?_
  rw [Post.bind_ok]
  exact wp_prefill c slot hslot (by rw [hl]; exact hcap) hs0 hf0 w hQ


/-- `Default for BatchRegistry`: an empty map and a new lock of an empty list. -/
theorem wp_batchRegistry_default (w : World) {Q : Post cache.BatchRegistry}
    (hQ : ∀ b w', Frame w w' → Q.ok b w') :
    wp (core.default.Default.default (Self := cache.BatchRegistry)
      (self := commonware_runtime.«commonware_runtime::utils::buffer::paged::cache::{impl#12}»))
      Q w := by
  have hmap : ∀ {K V : Type}, (core.default.Default.default :
      M (ahash.hash_map.AHashMap K V ahash.random_state.RandomState)) = pure ⟨⟨[]⟩⟩ := rfl
  have hmutex : ∀ {R T : Type} [Cell T] [core.default.Default T],
      (core.default.Default.default : M (lock_api.mutex.Mutex R T)) =
        core.default.Default.default >>= fun v => Commonware.Sync.Mutex.new v := rfl
  have hvec : ∀ {T : Type},
      (core.default.Default.default : M (alloc.vec.Vec T alloc.alloc.Global)) = pure #[] := rfl
  show wp cache.BatchRegistry.Default.default Q w
  unfold cache.BatchRegistry.Default.default
  simp only [hmap, hmutex, hvec, pure_bind, wp_bind, Commonware.Sync.Mutex.wp_new, Post.bind_ok,
    wp_pure]
  exact hQ _ _ (Frame.addCell w _)

/-- The paged `Cache::new` of fewer than `2 ^ 56` pages: Ok with the frame. Never a panic, a
crash or divergence. -/
theorem wp_pagedCache_new (p : core.num.nonzero.NonZero U16) (cap : core.num.nonzero.NonZero Usize)
    (hcap : cap.val.val.toNat < 2 ^ 56) (w : World) {Q : Post cache.Cache}
    (hQ : ∀ c w', Frame w w' → Q.ok c w') : wp (cache.Cache.new p cap) Q w := by
  unfold cache.Cache.new
  simp only [commonware_utils.Widen.widen, commonware_utils.NonZero_U16.Widen_Usize.widen,
    core.num.nonzero.NonZero.get_eq, core.convert.From.«from», pure_bind]
  rw [← bind_assoc, wp_bind]
  have hps := p.val.toNat_lt
  refine wp_utilsNew_prefill cap hcap _ (by simp; omega) w ?_
  intro r w1 hf1
  simp only [Post.bind_ok]
  have h4 : cap.val.val.toNat * (4 : Usize).val.toNat < 2 ^ 64 := by
    show cap.val.val.toNat * 4 < 2 ^ 64
    omega
  have hm : (cap.val * 4).val.toNat = cap.val.val.toNat * 4 := by
    show (cap.val.val * 4).toNat = _
    rw [UInt64.toNat_mul]
    show cap.val.val.toNat * 4 % 2 ^ 64 = _
    omega
  have h63 : (cap.val * 4).val.toNat ≤ 2 ^ 63 := by omega
  simp only [core.num.Usize.saturating_mul_eq, h4, ↓reduceIte, core.num.Usize.next_power_of_two_eq,
    h63, pure_bind]
  have hp58 : Nat.nextPowerOfTwo (cap.val * 4).val.toNat ≤ 2 ^ 58 :=
    nextPowerOfTwo_le_pow 58 (by omega)
  have hlt : (Nat.nextPowerOfTwo (cap.val * 4).val.toNat).toUInt64.toNat =
      Nat.nextPowerOfTwo (cap.val * 4).val.toNat := by
    rw [Nat.toUInt64_eq, UInt64.toNat_ofNat']
    omega
  have hv := from_elem_pure (iC := commonware_runtime.«core::clone::impls::{impl#16}»)
    (iD := instDestructU32) (iM := ⟨4⟩) (4294967295 : U32)
    ⟨(Nat.nextPowerOfTwo (cap.val * 4).val.toNat).toUInt64⟩ rfl
    (by show 0 < _; rw [hlt]; exact Nat.pos_of_isPowerOfTwo (Nat.isPowerOfTwo_nextPowerOfTwo _))
    (by show _ * 4 < 2 ^ 63; rw [hlt]; omega)
  rw [hv.choose_spec, pure_bind, ahash.hash_map.AHashMap_RandomState.new_eq, pure_bind, wp_bind]
  refine wp_batchRegistry_default w1 fun b w2 hf2 => ?_
  rw [Post.bind_ok, wp_pure]
  exact hQ _ _ (hf1.trans hf2)

/-- `CacheRef::new` of fewer than `2 ^ 56` pages: Ok with a cache whose id counter is a weak
counter of 0 and whose page size is `p`, with the frame. Never a panic, a crash or divergence. -/
theorem wp_cacheRef_new (p : core.num.nonzero.NonZero U16) (cap : core.num.nonzero.NonZero Usize)
    (hcap : cap.val.val.toNat < 2 ^ 56) (w : World) {Q : Post cache.CacheRef}
    (hQ : ∀ cr w', Frame w w' → w'.WeakCounter (OpenEnv.counter cr).id (0 : U64) →
      cache.CacheRef.page_size' cr = pure p → Q.ok cr w') :
    wp (cache.CacheRef.new p cap) Q w := by
  obtain ⟨z, hz⟩ := add12_eq p
  unfold cache.CacheRef.new
  simp only [commonware_utils.Widen.widen, commonware_utils.NonZero_U16.Widen_U64.widen,
    core.num.nonzero.NonZero.get_eq, core.convert.From.«from», pure_bind, hz,
    core.num.U64.is_multiple_of_eq, alloc.rcs.arc.Arc_Global.new_eq, ite_self]
  rw [wp_bind]
  apply wp_weak_new_frame
  intro w1 hf1 hc1
  simp only [Post.bind_ok, wp_bind]
  apply wp_pagedCache_new p cap hcap w1
  intro c w2 hf2
  simp only [Post.bind_ok, lock_api.rwlock.RwLock.new_eq, wp_bind, Commonware.Sync.RwLock.wp_new,
    wp_pure]
  have hf3 := Frame.addCell w2 ⟨Cell.enc c, .free⟩
  exact hQ _ _ ((hf1.trans hf2).trans hf3) (hf3.2.2.2.2 _ _ (hf2.2.2.2.2 _ _ hc1)) rfl

end Commonware.Proofs.PagedNewCache

namespace Commonware.Proofs.Interface.Paged.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open Commonware.Proofs.PagedNewCache (Frame wp_cacheRef_new)

/-- A frame keeps a fresh handle fresh: the disk, the requests in flight and the tickets are as
before. -/
theorem fresh_of_frame {nm : BlobName} {c : Bytes} {b : Blob} {size : U64} {w w' : World}
    (h : Fresh nm c b size w) (hf : Frame w w') : Fresh nm c b size w' := by
  obtain ⟨hd, hp, hdn, hn, -⟩ := hf
  refine ⟨by rw [hp]; exact h.idle, ⟨?_, ?_⟩, by rw [hd]; exact h.wf, by rw [hd]; exact h.file,
    h.size⟩
  · intro x hx; rw [hdn] at hx; rw [hn]; exact h.fresh.done x hx
  · intro q hq; rw [hp] at hq; rw [hn]; exact h.fresh.pending q hq

/-- `CacheRef::new` at the generated code: `newCache_spec` of the real instance. -/
theorem newCache_clause (p : core.num.nonzero.NonZero U16) (pages : core.num.nonzero.NonZero Usize)
    (w : World) (hpages : pages.val.val.toNat < 2 ^ 56) :
    wp (realOps.newCache p pages)
      { ok := fun cr w' => CacheOkC cr w' ∧ realOps.pageSize cr = pure p ∧ w'.disk = w.disk ∧
          w'.pending = w.pending ∧ ∀ nm c b size, Fresh nm c b size w → Fresh nm c b size w' } w :=
  wp_cacheRef_new p pages hpages w fun _ _ hf hc hp =>
    ⟨⟨0, hc⟩, hp, hf.1, hf.2.1, fun _ _ _ _ h => fresh_of_frame h hf⟩


end Commonware.Proofs.Interface.Paged.Real
