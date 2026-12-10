import Commonware.Proofs.MetadataRealPure2
import Commonware.Proofs.AwaitMarks
import Commonware.Core.DropList

/-!
# The real metadata store: clear, get_mut, upsert, put_sync, upsert_sync and keys

Each of these pub methods of `Metadata` is one of the operations proved before, on a handle this
file names:

```text
 method        generated code                       is
 clear         Inner::clear                         clearedS: no entry, key order changed
 get_mut       Inner::get_mut, BTreeMap::get_mut    the value; the handle is put of the value it
                                                    holds; a write through the reference is put
 upsert        get_mut or V::default(), the closure put k (g x) for a closure that maps x by g
 put_sync      Inner::put, then Inner::sync         sync of putS (put_sync_wpv)
 upsert_sync   Inner::upsert, then Inner::sync      sync of putS (upsert_sync_wpv)
 keys          BTreeMap::keys                       the keys of the staged entries, in order
```
-/

namespace Commonware.Proofs.Metadata.Real


open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info)
open Commonware.Std.Collections (lookup)

/-- The handle after `clear` (storage.rs:266-274). -/
def clearedS (s : Store) : Store :=
  ⟨{ s._0.withMap ⟨[]⟩ with
    state := { s._0.state with key_order_changed := s._0.state.next_version } }⟩

section frame

variable (s : Store)

@[simp] theorem clearS_map : (clearedS s)._0.map = ⟨[]⟩ := rfl

theorem clearS_koc : (clearedS s)._0.state.key_order_changed = s._0.state.next_version := rfl

@[simp] theorem clearS_blobs : (clearedS s)._0.state.blobs = s._0.state.blobs := rfl

@[simp] theorem clearS_partition : (clearedS s)._0.partition = s._0.partition := rfl

@[simp] theorem clearS_pending : (clearedS s)._0.state.pending = s._0.state.pending := rfl

@[simp] theorem clearS_cursor : (clearedS s)._0.state.cursor = s._0.state.cursor := rfl

@[simp] theorem clearS_next_version :
    (clearedS s)._0.state.next_version = s._0.state.next_version := rfl

@[simp] theorem cur_clearS : cur (clearedS s)._0 = cur s._0 := by simp [cur]

@[simp] theorem tgt_clearS : tgt (clearedS s)._0 = tgt s._0 := by simp [tgt]

/-- `clear` leaves both copies as they were. -/
@[simp] theorem copy_clearS (i : Nat) : copy (clearedS s)._0 i = copy s._0 i := by
  simp [copy]

end frame

/-- `clear` returns nothing and leaves `clearedS`. -/
theorem storeClear_eq (s : Store) :
    commonware_storage.metadata.storage.Metadata.clear s = pure ((), clearedS s) := by
  unfold commonware_storage.metadata.storage.Metadata.clear
    commonware_storage.metadata.storage.Inner.clear clearedS
  simp only [alloc.collections.btree.map.BTreeMap.clear_eq, pure_bind, bind_pure_comp]
  rfl

/-- After `clear` no key is staged. -/
theorem stagedOf_clearS (s : Store) : stagedOf (clearedS s)._0 = fun _ => none := by
  funext k
  simp [stagedOf, Std.Collections.lookup]

/-- `clear` keeps the handle well formed and ends the freshness of both copies. -/
theorem valid_clearS (s : Store) {cb : Copies} (hv : ValidAt s._0 cb) :
    ValidAt (clearedS s)._0 cb := by
  have hkoc := clearS_koc s
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, hv.loads⟩
  · simpa using hv.two
  · simpa using hv.cursor
  · simp
  · simpa using hv.next
  · simpa using hv.wins
  · right
    have hn := hv.next
    simp only [hkoc, cur_clearS, copy_clearS, UInt64.lt_iff_toNat_lt]
    omega
  · simp [hkoc]
  · simpa using hv.sub
  · intro i hi; exact hv.size i hi
  · intro i hi; simpa using hv.ver i hi
  · intro i hi hle
    rw [hkoc, copy_clearS] at hle
    exact absurd hle (not_fresh_after_key_change s._0 hv i hi)

/-- `clear` keeps a handle matching its world: the copies do not change. -/
theorem liveIdle_clearS (s : Store) (w : World) (hl : LiveIdle s w) : LiveIdle (clearedS s) w := by
  have hd : ∀ i, (copy (clearedS s)._0 i).data = (copy s._0 i).data := fun i => by simp
  have hc : copiesOf w (clearedS s)._0 = copiesOf w s._0 := copiesOf_congr hd
  refine ⟨by show ValidAt _ _; rw [hc]; exact valid_clearS s hl.valid, hl.idle, hl.fresh,
    by simpa using hl.quiet, ?_, by rw [hc]; exact hl.shows.congr hd⟩
  intro i hi
  rw [hc]
  simpa using hl.copies i hi

/-- `clear` empties the staged entries and keeps the rest of the abstract state. -/
theorem absOf_clearS (s : Store) :
    absOf (clearedS s) = { absOf s with staged := fun _ => none } := by
  unfold absOf
  rw [stagedOf_clearS s]
  simp [entriesOf]



open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Wrapper Info)
open Commonware.Std.Collections (lookup insertEntry setEntry)
open Commonware.Std.CollectionsLaws (lookup_u64 hits_u64 lookup_none_of_not_mem insert_returns)

/-- On ascending keys, replacing the value of a stored key is inserting it. -/
theorem setEntry_eq_insert (k : U64) (v : V64) : ∀ {l : List KV},
    (l.map Prod.fst).Pairwise (· < ·) → l.lookup k ≠ none →
      setEntry k v l = (insertEntry k v l).2
  | [], _, h => absurd rfl h
  | (k', v') :: t, hs, h => by
    simp only [List.map_cons, List.pairwise_cons] at hs
    simp only [setEntry, hits_u64]
    unfold insertEntry
    rcases hcmp : compare k k' with _ | _ | _
    · have hlt : k < k' := Std.compare_eq_lt.mp hcmp
      have hnot : k ∉ t.map Prod.fst := fun hm =>
        absurd (UInt64.lt_trans hlt (hs.1 k hm)) (UInt64.lt_irrefl k)
      have hne : (k == k') = false := by simpa using UInt64.ne_of_lt hlt
      simp [List.lookup, hne, lookup_none_of_not_mem hnot] at h
    · have : k = k' := Std.compare_eq_iff_eq.mp hcmp
      subst this
      simp
    · have hgt : k' < k := Std.compare_eq_gt.mp hcmp
      have hne : (k == k') = false := by simpa using (UInt64.ne_of_lt hgt).symm
      simp only [hne, Bool.false_eq_true, ite_false]
      simp only [List.lookup, hne] at h
      rw [setEntry_eq_insert k v hs.2 h]

/-- The value a stored key holds, inserted again, leaves the entries as they are. -/
theorem insert_same (k : U64) (v : V64) : ∀ {l : List KV},
    (l.map Prod.fst).Pairwise (· < ·) → l.lookup k = some v → (insertEntry k v l).2 = l
  | [], _, h => by simp [List.lookup] at h
  | (k', v') :: t, hs, h => by
    simp only [List.map_cons, List.pairwise_cons] at hs
    unfold insertEntry
    split
    · rename_i hc
      have hlt : k < k' := Std.compare_eq_lt.mp hc
      have hnot : k ∉ t.map Prod.fst := fun hm =>
        absurd (UInt64.lt_trans hlt (hs.1 k hm)) (UInt64.lt_irrefl k)
      have hne : (k == k') = false := by simpa using UInt64.ne_of_lt hlt
      simp [List.lookup, hne, lookup_none_of_not_mem hnot] at h
    · rename_i hc
      have : k = k' := Std.compare_eq_iff_eq.mp hc
      subst this
      simp [List.lookup] at h
      simp [h]
    · rename_i hc
      have hgt : k' < k := Std.compare_eq_gt.mp hc
      have hne : (k == k') = false := by simpa using (UInt64.ne_of_lt hgt).symm
      simp only [List.lookup, hne] at h
      simp [insert_same k v hs.2 h]

/-- The handle after `get_mut k` returned: the key marked in both copies when it is stored,
which is `put` of the value it holds. -/
def getMutS (s : Store) (k : U64) : Store :=
  match stagedOf s._0 k with
  | some v0 => putS s k v0
  | none => s

/-- What writing `v` through the reference `get_mut k` returned leaves: `put k v` when the key is
stored. With no stored key there is no reference, and the handle stays. -/
def getMutWb (s : Store) (k : U64) (v : V64) : Store :=
  match stagedOf s._0 k with
  | some _ => putS s k v
  | none => s

/-- `Inner::get_mut` returns the stored value, a write-back and the marked handle. -/
theorem inner_getMut_eq (s : Store) (k : U64) {cb : Copies} (hv : ValidAt s._0 cb) :
    commonware_storage.metadata.storage.Inner.get_mut s._0 k =
      pure (stagedOf s._0 k, (fun v => pure (getMutWb s k v)._0), (getMutS s k)._0) := by
  have hclone : ∀ x : U64, core.clone.Clone.clone x = pure x := fun _ => rfl
  have hl : ∀ q, Std.Collections.lookup q s._0.map.entries = s._0.map.entries.lookup q :=
    fun q => lookup_u64 q _
  unfold commonware_storage.metadata.storage.Inner.get_mut getMutS getMutWb stagedOf
  simp only [alloc.collections.btree.map.BTreeMap.get_mut, hl, pure_bind, bind_pure_comp]
  cases hk : s._0.map.entries.lookup k with
  | none =>
    simp [core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual]
  | some v0 =>
    have hsome : s._0.map.entries.lookup k ≠ none := by rw [hk]; simp
    have hsame := insert_same k v0 hv.sorted hk
    have hset : ∀ v, setEntry k v s._0.map.entries = (insertEntry k v s._0.map.entries).2 :=
      fun v => setEntry_eq_insert k v hv.sorted hsome
    have hins : ∀ v, (insertEntry k v s._0.map.entries).1 = some v0 := fun v => by
      rw [insert_returns k v hv.sorted, hk]
    obtain ⟨b0, b1, hb⟩ := blobs_two s._0 hv
    have hs0 : Usize.sub 1 (⟨0⟩ : Usize) = pure ⟨1⟩ := rfl
    have hs1 : Usize.sub 1 (⟨1⟩ : Usize) = pure ⟨0⟩ := rfl
    have h0 : RInt.toInt (⟨0⟩ : Usize) < 2 := by decide
    have h1 : RInt.toInt (⟨1⟩ : Usize) < 2 := by decide
    rcases cursor_cases s._0 hv.cursor with hc | hc <;>
    · simp [hc, hb, hs0, hs1, h0, h1, massert, core.slice.index_usize, core.slice.set_usize,
        alloc.collections.btree.set.BTreeSet.insert_eq, hclone, putS, hins, hset, hsame,
        markAt, mark, cur, tgt, core.ops.try_trait.Try.branch]

/-- `get_mut` returns the stored value, a write-back and the marked handle. -/
theorem getMut_eq (s : Store) (k : U64) {cb : Copies} (hv : ValidAt s._0 cb) :
    commonware_storage.metadata.storage.Metadata.get_mut s k =
      pure (stagedOf s._0 k, (fun v => pure (getMutWb s k v)), getMutS s k) := by
  unfold commonware_storage.metadata.storage.Metadata.get_mut
  simp only [inner_getMut_eq s k hv, pure_bind]

/-- `Inner::put` returns the staged value and leaves the inner handle of `putS`. -/
theorem inner_put_eq (s : Store) (k : U64) (v : V64) {cb : Copies} (hv : ValidAt s._0 cb) :
    commonware_storage.metadata.storage.Inner.put s._0 k v =
      pure (stagedOf s._0 k, (putS s k v)._0) := by
  have hclone : ∀ x : U64, core.clone.Clone.clone x = pure x := fun _ => rfl
  have hdrop : ∀ x : U64, core.mem.drop_glue x = pure () := fun _ => rfl
  have hr : (insertEntry k v s._0.map.entries).1 = stagedOf s._0 k := by
    unfold stagedOf; rw [lookup_u64]
    exact insert_returns k v hv.sorted
  unfold commonware_storage.metadata.storage.Inner.put putS
  simp only [alloc.collections.btree.map.BTreeMap.insert_eq, core.option.Option.is_some,
    hclone, M.unwinding_pure, bind_pure_comp, pure_bind, hr]
  obtain ⟨b0, b1, hb⟩ := blobs_two s._0 hv
  have hs0 : Usize.sub 1 (⟨0⟩ : Usize) = pure ⟨1⟩ := rfl
  have hs1 : Usize.sub 1 (⟨1⟩ : Usize) = pure ⟨0⟩ := rfl
  have h0 : RInt.toInt (⟨0⟩ : Usize) < 2 := by decide
  have h1 : RInt.toInt (⟨1⟩ : Usize) < 2 := by decide
  rcases cursor_cases s._0 hv.cursor with hc | hc <;>
  · simp [hc, hb, hs0, hs1, h0, h1, massert, core.slice.index_usize, core.slice.set_usize,
      alloc.collections.btree.set.BTreeSet.insert_eq, core.mem.drop_glue_if,
      alloc.collections.btree.map.BTreeMap.len, markAt, mark, cur, tgt]
    split <;> rfl


/-- The value of `V::default()` for the checkpoint's values: a zero. -/
theorem default_v64 : core.default.Default.default (Self := V64) = pure (⟨0⟩ : V64) := rfl

/-- `upsert k` with a closure that stores `g x` for the value `x` it is given: `put k (g x)` for
the stored value, or for `V::default()` when the key is absent. -/
theorem upsert_eq (s : Store) (k : U64) (g : V64 → V64) (d : M Unit) {cb : Copies}
    (hv : ValidAt s._0 cb) :
    commonware_storage.metadata.storage.Metadata.upsert s k ⟨fun x => pure ((), g x), d⟩ =
      pure ((), putS s k (g ((stagedOf s._0 k).getD ⟨0⟩))) := by
  unfold commonware_storage.metadata.storage.Metadata.upsert
    commonware_storage.metadata.storage.Inner.upsert
  simp only [inner_getMut_eq s k hv, pure_bind]
  cases hk : stagedOf s._0 k with
  | none =>
    simp [getMutS, hk, default_v64, inner_put_eq s k _ hv, core.mem.drop_glue_if]
  | some v0 =>
    simp [getMutWb, hk, core.mem.drop_glue_if]


/-- The scope of a first poll that owns cleanups and runs nothing: the run is that of the body. -/
theorem wpv_onDrops_unit {β : Type} {V : World → Prop} {cs : List (M Unit)} {f : Unit → M β}
    {Q : Post β} {w : World} :
    wpv V (M.onDrops cs (pure ()) >>= f) Q w ↔ wpv V (f ()) Q w := by
  rw [wpv_bind]
  simp only [wpv, Commonware.wp_onDrops, M.always_onDrops, wp_pure, M.always_pure, Post.bindV]
  exact ⟨fun h => h.1, fun h => ⟨h, h.2.start⟩⟩

/-- The drop of the value `put` returned runs nothing. -/
theorem drop_option_v64 (o : Option V64) :
    (letI : core.marker.Destruct (Option V64) := instDestructOption; core.mem.drop_glue) o =
      pure () := by
  cases o <;> rfl

/-- `put_sync` runs as `sync` on the handle after `put`. -/
theorem put_sync_wpv (s : Store) (k : U64) (v : V64) {cb : Copies} (hv : ValidAt s._0 cb)
    {V : World → Prop} {Q : Post (core.result.Result Store MError)} {w : World} :
    wpv V (commonware_storage.metadata.storage.Metadata.put_sync.closure_0 s k v) Q w ↔
      wpv V (commonware_storage.metadata.storage.Metadata.sync.closure_0 (putS s k v)) Q w := by
  unfold commonware_storage.metadata.storage.Metadata.put_sync.closure_0
    commonware_storage.metadata.storage.Metadata.sync.closure_0
  rw [wpv_onDrops_unit, wpv_onDrops_unit]
  simp only [inner_put_eq s k v hv, pure_bind, drop_option_v64]


/-- `Inner::upsert` with a closure that stores `g x` for the value `x` it is given. -/
theorem inner_upsert_eq (s : Store) (k : U64) (g : V64 → V64) (d : M Unit) {cb : Copies}
    (hv : ValidAt s._0 cb) :
    commonware_storage.metadata.storage.Inner.upsert s._0 k ⟨fun x => pure ((), g x), d⟩ =
      pure ((), (putS s k (g ((stagedOf s._0 k).getD ⟨0⟩)))._0) := by
  unfold commonware_storage.metadata.storage.Inner.upsert
  simp only [inner_getMut_eq s k hv, pure_bind]
  cases hk : stagedOf s._0 k with
  | none => simp [getMutS, hk, default_v64, inner_put_eq s k _ hv, core.mem.drop_glue_if]
  | some v0 => simp [getMutWb, hk, core.mem.drop_glue_if]

/-- `upsert_sync` runs as `sync` on the handle after `upsert`. -/
theorem upsert_sync_wpv (s : Store) (k : U64) (g : V64 → V64) (d : M Unit) {cb : Copies}
    (hv : ValidAt s._0 cb)
    {V : World → Prop} {Q : Post (core.result.Result Store MError)} {w : World} :
    wpv V (commonware_storage.metadata.storage.Metadata.upsert_sync.closure_0 s k
        ⟨fun x => pure ((), g x), d⟩) Q w ↔
      wpv V (commonware_storage.metadata.storage.Metadata.sync.closure_0
        (putS s k (g ((stagedOf s._0 k).getD ⟨0⟩)))) Q w := by
  unfold commonware_storage.metadata.storage.Metadata.upsert_sync.closure_0
    commonware_storage.metadata.storage.Metadata.sync.closure_0
  rw [wpv_onDrops_unit, wpv_onDrops_unit]
  simp only [inner_upsert_eq s k g d hv, pure_bind]


/-- `keys` is an iterator over the keys of the staged entries, in order. -/
theorem storeKeys_eq (s : Store) :
    commonware_storage.metadata.storage.Metadata.keys s =
      pure (⟨s._0.map.entries.map Prod.fst⟩ : alloc.collections.btree.map.Keys U64 V64) := rfl

end Commonware.Proofs.Metadata.Real
