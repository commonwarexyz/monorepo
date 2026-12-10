import Commonware.Proofs.MetadataRealClauses

/-!
# The real metadata store: retain

`Metadata::retain` hands every staged entry, in key order, to the caller's predicate and keeps the
entries it accepts (storage.rs, `Inner::retain`, through `BTreeMap::retain`). It compares the
number of entries before and after, and a change counts as a change of the key order, so the
next commit rewrites its copy:

```text
 the predicate                 staged entries          key_order_changed
 accepts every entry           unchanged               unchanged
 rejects an entry              the accepted ones       next_version
```

The predicate here is a closure that answers `p k v` and keeps its state (`predFn`), the Rust
closure `|k, v| p(k, v)` whose captures are data. The counts are `usize` values, so the
comparison needs fewer than 2^64 entries: a store that holds every key is excluded by the
premise that some key is absent.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info)
open Commonware.Std.Collections (lookup)
open Commonware.Std.CollectionsLaws (lookup_u64)

/-! ## The handle after retain -/

/-- The entries a predicate accepts, in their order. -/
def kept (p : U64 → V64 → Bool) (l : List KV) : List KV := l.filter fun e => p e.1 e.2

/-- The handle after `retain` with predicate `p` (storage.rs:331-342). -/
def retainS (s : Store) (p : U64 → V64 → Bool) : Store :=
  if (kept p s._0.map.entries).length = s._0.map.entries.length then
    ⟨s._0.withMap ⟨kept p s._0.map.entries⟩⟩
  else
    ⟨{ s._0.withMap ⟨kept p s._0.map.entries⟩ with
      state := { s._0.state with key_order_changed := s._0.state.next_version } }⟩

/-- A predicate as a Rust closure whose captures are data: it answers `p k v` and keeps its
state, and dropping it runs nothing. -/
def predFn {L : Type} (p : U64 → V64 → Bool) (st : L) :
    Commonware.Std.FnSt L (L → U64 → V64 → M (Bool × L)) :=
  Commonware.Std.FnSt.mk (fun st k v => pure (p k v, st)) st

/-! ## Counting distinct keys -/

/-- A strictly increasing list of numbers in `[a, b)` has at most `b - a` elements. -/
theorem length_le_of_increasing : ∀ (xs : List Nat) (a b : Nat), xs.Pairwise (· < ·) →
    (∀ x ∈ xs, a ≤ x ∧ x < b) → xs.length ≤ b - a
  | [], _, _, _, _ => Nat.zero_le _
  | x :: t, a, b, hs, hb => by
    rw [List.pairwise_cons] at hs
    have hx := hb x (List.mem_cons_self ..)
    have ht := length_le_of_increasing t (x + 1) b hs.2 fun y hy =>
      ⟨hs.1 y hy, (hb y (List.mem_cons_of_mem _ hy)).2⟩
    simp only [List.length_cons]
    omega

/-- A strictly increasing list of numbers below `b` that misses some `m < b` has fewer than
`b` elements. -/
theorem length_lt_of_missing (xs : List Nat) (b m : Nat) (hs : xs.Pairwise (· < ·))
    (hb : ∀ x ∈ xs, x < b) (hm : m < b) (hn : m ∉ xs) : xs.length < b := by
  let f : Nat → Nat := fun x => if x < m then x else x - 1
  have hmap : (xs.map f).Pairwise (· < ·) := by
    rw [List.pairwise_map]
    refine hs.imp_of_mem fun {x y} hx hy hxy => ?_
    have hxm : x ≠ m := fun h => hn (h ▸ hx)
    have hym : y ≠ m := fun h => hn (h ▸ hy)
    simp only [f]
    split <;> split <;> omega
  have hbound : ∀ z ∈ xs.map f, 0 ≤ z ∧ z < b - 1 := by
    intro z hz
    rw [List.mem_map] at hz
    obtain ⟨x, hx, rfl⟩ := hz
    have hxm : x ≠ m := fun h => hn (h ▸ hx)
    have := hb x hx
    simp only [f]
    split <;> omega
  have := length_le_of_increasing (xs.map f) 0 (b - 1) hmap hbound
  rw [List.length_map] at this
  omega

/-- Ascending `u64` keys that miss some key number fewer than 2^64. -/
theorem length_lt_of_absent {l : List KV} (hs : (l.map Prod.fst).Pairwise (· < ·)) {k : U64}
    (hk : l.lookup k = none) : l.length < 2 ^ 64 := by
  have hnot : k.toNat ∉ (l.map Prod.fst).map UInt64.toNat := by
    intro h
    rw [List.mem_map] at h
    obtain ⟨x, hx, hxk⟩ := h
    have hxk' : x = k := UInt64.toNat_inj.mp hxk
    subst hxk'
    rw [List.mem_map] at hx
    obtain ⟨e, he, rfl⟩ := hx
    have := List.lookup_eq_none_iff.mp hk e he
    simp at this
  have hsorted : ((l.map Prod.fst).map UInt64.toNat).Pairwise (· < ·) := by
    rw [List.pairwise_map]
    exact hs.imp fun h => UInt64.lt_iff_toNat_lt.mp h
  have := length_lt_of_missing _ (2 ^ 64) k.toNat hsorted
    (fun x hx => by
      rw [List.mem_map] at hx
      obtain ⟨y, -, rfl⟩ := hx
      exact y.toNat_lt) k.toNat_lt hnot
  simpa using this


/-! ## The equation of the generated code -/

/-- The closure that `Inner::retain` hands to `BTreeMap::retain`: the caller's predicate is its
state. -/
abbrev retainWrap {L : Type} (f : Commonware.Std.FnSt L (L → U64 → V64 → M (Bool × L))) :=
  Commonware.Std.FnSt.mkPlain2
    (fun s_ => Inner.retain.closure_0'lend (Lend_S := L) (E := Storage) (K := U64) (V := V64) s_)
    f

/-- `BTreeMap::retain` with the closure of `Inner::retain` around a predicate closure keeps the
entries the predicate accepts and hands the closure back as it was. -/
theorem retainEntriesSt_pred {L : Type} (p : U64 → V64 → Bool) (st : L) :
    ∀ l : List KV, Commonware.Std.Collections.retainEntriesSt (retainWrap (predFn p st)) l =
      pure (kept p l, retainWrap (predFn p st))
  | [] => rfl
  | (k, v) :: t => by
    have ih := retainEntriesSt_pred p st t
    have hk : core.mem.drop_glue k = pure () := rfl
    have hv : core.mem.drop_glue v = pure () := rfl
    simp only [Commonware.Std.Collections.retainEntriesSt, Commonware.Std.FnSt.run2',
      retainWrap, predFn, Inner.retain.closure_0'lend, Commonware.Std.FnSt.run2,
      Commonware.Std.FnSt.mk, Commonware.Std.FnSt.mkPlain2, List.map_cons, List.map_nil,
      M.unwinding_pure, pure_bind, kept, List.filter_cons]
    simp only [retainWrap, predFn, Inner.retain.closure_0'lend, Commonware.Std.FnSt.run2,
      Commonware.Std.FnSt.mk, Commonware.Std.FnSt.mkPlain2, List.map_nil, pure_bind] at ih
    cases hp : p k v
    · simp only [hk, hv, pure_bind, Bool.false_eq_true, ite_false]
      exact ih
    · first
        | (simp only [ih, pure_bind, kept]; done)
        | (simp only [ih, pure_bind, kept]; rfl)
        | simp [ih, kept]

/-- Two lengths below 2^64 differ as `usize` values exactly when they differ. -/
theorem usize_bne {a b : Nat} (ha : a < 2 ^ 64) (hb : b < 2 ^ 64) :
    ((⟨a.toUInt64⟩ : Usize) != ⟨b.toUInt64⟩) = !decide (a = b) := by
  have h : (⟨a.toUInt64⟩ : Usize) = ⟨b.toUInt64⟩ ↔ a = b := by
    constructor
    · intro he
      have := congrArg (fun u : Usize => u.val.toNat) he
      simp only [Nat.toUInt64, UInt64.toNat_ofNat'] at this
      omega
    · intro he; rw [he]
  by_cases hab : a = b
  · simp [hab]
  · have : ¬ ((⟨a.toUInt64⟩ : Usize) = ⟨b.toUInt64⟩) := fun he => hab (h.mp he)
    simp [hab, this]

/-- `retain` with a predicate closure leaves `retainS` and hands the closure back as it was. It
needs fewer than 2^64 staged entries: the generated code compares the counts as `usize`
values. -/
theorem retain_eq {L : Type} (s : Store) (p : U64 → V64 → Bool) (st : L)
    (hlen : s._0.map.entries.length < 2 ^ 64) :
    commonware_storage.metadata.storage.Metadata.retain s (predFn p st) =
      pure ((), retainS s p, predFn p st) := by
  have hle : (kept p s._0.map.entries).length ≤ s._0.map.entries.length :=
    List.length_filter_le _ _
  have hne := usize_bne (by omega : (kept p s._0.map.entries).length < 2 ^ 64) hlen
  have hw := retainEntriesSt_pred p st s._0.map.entries
  unfold commonware_storage.metadata.storage.Metadata.retain
    commonware_storage.metadata.storage.Inner.retain'lend
  simp only [retainWrap] at hw
  simp only [alloc.collections.btree.map.BTreeMap.len,
    alloc.collections.btree.map.BTreeMap.retain'lend_eq, Commonware.Std.FnSt.lends_eq,
    Commonware.Std.FnSt.dropNow_eq, Commonware.Std.FnSt.mk_state, Commonware.Std.FnSt.mk_drop,
    Commonware.Std.FnSt.mkPlain2_state, Commonware.Std.FnSt.mkPlain2_drop, hw, pure_bind, hne]
  by_cases hl : (kept p s._0.map.entries).length = s._0.map.entries.length
  · simp [hl, retainS, predFn, Commonware.Std.FnSt.drop_glue_eq]
  · simp [hl, retainS, predFn, Commonware.Std.FnSt.drop_glue_eq]

/-! ## The abstract state and the invariant -/

section frame

variable (s : Store) (p : U64 → V64 → Bool)

@[simp] theorem retainS_map : (retainS s p)._0.map = ⟨kept p s._0.map.entries⟩ := by
  simp only [retainS]; split <;> rfl

@[simp] theorem retainS_blobs : (retainS s p)._0.state.blobs = s._0.state.blobs := by
  simp only [retainS]; split <;> rfl

@[simp] theorem retainS_partition : (retainS s p)._0.partition = s._0.partition := by
  simp only [retainS]; split <;> rfl

@[simp] theorem retainS_pending : (retainS s p)._0.state.pending = s._0.state.pending := by
  simp only [retainS]; split <;> rfl

@[simp] theorem retainS_cursor : (retainS s p)._0.state.cursor = s._0.state.cursor := by
  simp only [retainS]; split <;> rfl

@[simp] theorem retainS_next_version :
    (retainS s p)._0.state.next_version = s._0.state.next_version := by
  simp only [retainS]; split <;> rfl

@[simp] theorem cur_retainS : cur (retainS s p)._0 = cur s._0 := by simp [cur]

@[simp] theorem tgt_retainS : tgt (retainS s p)._0 = tgt s._0 := by simp [tgt]

/-- `retain` leaves both copies as they were. -/
@[simp] theorem copy_retainS (i : Nat) : copy (retainS s p)._0 i = copy s._0 i := by
  simp [copy]

end frame

/-- On ascending keys, the value under a key after a filter is the value before it when the
filter accepts the entry. -/
theorem lookup_filter (q : KV → Bool) (k : U64) : ∀ {l : List KV},
    (l.map Prod.fst).Pairwise (· < ·) →
      (l.filter q).lookup k = (l.lookup k).filter fun v => q (k, v)
  | [], _ => rfl
  | (k', v') :: t, hs => by
    rw [List.map_cons, List.pairwise_cons] at hs
    have ih := lookup_filter q k hs.2
    by_cases hkk : k = k'
    · subst hkk
      have hft : (t.filter q).lookup k = none := by
        rw [List.lookup_eq_none_iff]
        intro e he
        have := hs.1 e.1 (List.mem_map.mpr ⟨e, (List.mem_filter.mp he).1, rfl⟩)
        simp only [bne_iff_ne, ne_eq]
        exact fun h => UInt64.lt_irrefl k (h ▸ this)
      cases hq : q (k, v') <;> simp [hq, List.lookup, hft, Option.filter]
    · have hne : (k == k') = false := by simpa using hkk
      cases hq : q (k', v') <;> simp [hq, List.lookup, hne, ih]

/-- `retain` keeps the staged entries the predicate accepts. -/
theorem stagedOf_retainS (s : Store) (p : U64 → V64 → Bool) {cb : Copies}
    (hv : ValidAt s._0 cb) :
    stagedOf (retainS s p)._0 = fun k => (stagedOf s._0 k).filter (p k) := by
  funext k
  simp only [stagedOf, retainS_map, lookup_u64, kept]
  exact lookup_filter (fun e => p e.1 e.2) k hv.sorted

/-- A filter that keeps the count keeps every entry. -/
theorem retainS_of_same (s : Store) (p : U64 → V64 → Bool)
    (h : (kept p s._0.map.entries).length = s._0.map.entries.length) : retainS s p = s := by
  have he : kept p s._0.map.entries = s._0.map.entries :=
    List.filter_eq_self.mpr (List.length_filter_eq_length_iff.mp h)
  simp [retainS, he]

/-- `retain` keeps the handle well formed. Rejecting an entry ends the freshness of both
copies. -/
theorem valid_retainS (s : Store) (p : U64 → V64 → Bool) {cb : Copies} (hv : ValidAt s._0 cb) :
    ValidAt (retainS s p)._0 cb := by
  by_cases h : (kept p s._0.map.entries).length = s._0.map.entries.length
  · rw [retainS_of_same s p h]
    exact hv
  · have hkoc : (retainS s p)._0.state.key_order_changed = s._0.state.next_version := by
      simp only [retainS, h, ite_false]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, hv.loads⟩
    · simpa using hv.two
    · simpa using hv.cursor
    · simp only [retainS_map, kept]
      exact List.Pairwise.sublist (List.Sublist.map _ List.filter_sublist) hv.sorted
    · simpa using hv.next
    · simpa using hv.wins
    · right
      have hn := hv.next
      simp only [hkoc, cur_retainS, copy_retainS, UInt64.lt_iff_toNat_lt]
      omega
    · simp [hkoc]
    · simpa using hv.sub
    · intro i hi; exact hv.size i hi
    · intro i hi; simpa using hv.ver i hi
    · intro i hi hle
      rw [hkoc, copy_retainS] at hle
      exact absurd hle (not_fresh_after_key_change s._0 hv i hi)

/-- `retain` keeps a handle matching its world: the copies do not change. -/
theorem liveIdle_retainS (s : Store) (p : U64 → V64 → Bool) (w : World) (hl : LiveIdle s w) :
    LiveIdle (retainS s p) w := by
  have hd : ∀ i, (copy (retainS s p)._0 i).data = (copy s._0 i).data := fun i => by simp
  have hc : copiesOf w (retainS s p)._0 = copiesOf w s._0 := copiesOf_congr hd
  refine ⟨by show ValidAt _ _; rw [hc]; exact valid_retainS s p hl.valid, hl.idle, hl.fresh,
    by simpa using hl.quiet, ?_, by rw [hc]; exact hl.shows.congr hd⟩
  intro i hi
  rw [hc]
  simpa using hl.copies i hi

/-- `retain` changes the staged entries and keeps the rest of the abstract state. -/
theorem absOf_retainS (s : Store) (p : U64 → V64 → Bool) {cb : Copies} (hv : ValidAt s._0 cb) :
    absOf (retainS s p) =
      { absOf s with staged := fun k => ((absOf s).staged k).filter (p k) } := by
  unfold absOf
  rw [stagedOf_retainS s p hv]
  simp

end Commonware.Proofs.Metadata.Real

/-! ## The clause -/

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)
open Commonware.Std.CollectionsLaws (lookup_u64)

/-- `Metadata::retain` with a predicate closure: it returns nothing, hands the closure back as it
was, and the handle stands for the view whose entries are those the predicate accepts. It needs
a key the store does not hold, so that the entries number fewer than 2^64. -/
theorem retain_clause (a : View U64 V64 Unit) (s : Store) (w : World) (L : Type) (st : L)
    (p : U64 → V64 → Bool) (h : RealRep a s w) (hk : ∃ k, a.map k = none) :
    ∃ s', commonware_storage.metadata.storage.Metadata.retain s (predFn p st) =
        pure ((), s', predFn p st) ∧
      RealRep { a with map := fun k => (a.map k).filter (p k) } s' w := by
  obtain ⟨hl, hm, hp, hr, hs⟩ := h
  obtain ⟨k, hk⟩ := hk
  have hlen : s._0.map.entries.length < 2 ^ 64 := by
    refine length_lt_of_absent hl.valid.sorted (k := k) ?_
    rw [← lookup_u64]
    have : stagedOf s._0 k = none := by rw [hm]; exact hk
    exact this
  refine ⟨retainS s p, retain_eq s p st hlen, liveIdle_retainS s p w hl, ?_, ?_, ?_, hs⟩
  · show stagedOf (retainS s p)._0 = _
    rw [stagedOf_retainS s p hl.valid, hm]
  · show (retainS s p)._0.partition = a.cfg.partition
    rw [retainS_partition, hp]
  · show a.room ≤ (absOf (retainS s p)).headroom
    rw [absOf_retainS s p hl.valid]
    exact hr

end Commonware.Proofs.Interface.Metadata.Real
