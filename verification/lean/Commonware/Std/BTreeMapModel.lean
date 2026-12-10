import Commonware.Std.Alloc
import Commonware.Core.Prelude

/-!
# An ordered map model of `BTreeMap<u64, V>`

Pure functions over the entry list of `alloc.collections.btree.map.BTreeMap`, and their laws.
This file defines no name that extracted code calls. The hand models of `BTreeMap::get`,
`keys`, `first_key_value` and `last_key_value` can be defined through it.

```text
 entries   [(k0, v0), (k1, v1), ..., (km, vm)]     WF: k0 < k1 < ... < km
 first     k0          the key keys().next() returns
 last      km          the key keys().next_back() returns
 lookup k  the value stored under k
```
-/

namespace Commonware.Std.BTreeMapModel

open alloc.collections.btree.map

variable {V A : Type}

/-- The keys in iteration order. -/
def keyList (m : BTreeMap U64 V A) : List U64 := m.entries.map Prod.fst

/-- The entries are strictly ascending by key. -/
def WF (m : BTreeMap U64 V A) : Prop := (keyList m).Pairwise (· < ·)

/-- The value stored under `k`. -/
def lookup (m : BTreeMap U64 V A) (k : U64) : Option V := m.entries.lookup k

/-- The smallest key of a well formed map. -/
def first (m : BTreeMap U64 V A) : Option U64 := (keyList m).head?

/-- The largest key of a well formed map. -/
def last (m : BTreeMap U64 V A) : Option U64 := (keyList m).getLast?

/-- The empty map is well formed. -/
theorem wf_empty : WF (⟨[]⟩ : BTreeMap U64 V A) := List.Pairwise.nil

/-- A map has a first key exactly when it has a last key. -/
theorem first_isSome_iff_last (m : BTreeMap U64 V A) :
    (first m).isSome ↔ (last m).isSome := by
  unfold first last
  cases keyList m <;> simp

/-- The first key is at most every key. -/
theorem first_le {m : BTreeMap U64 V A} (h : WF m) {a k : U64} (ha : first m = some a)
    (hk : k ∈ keyList m) : a ≤ k := by
  unfold WF at h
  unfold first at ha
  cases hl : keyList m with
  | nil => rw [hl] at hk; cases hk
  | cons x t =>
    rw [hl] at h ha hk
    cases ha
    rcases List.mem_cons.mp hk with rfl | hk
    · exact UInt64.le_refl _
    · exact UInt64.le_of_lt (List.rel_of_pairwise_cons h hk)

/-- Every key is at most the last key. -/
theorem le_last {m : BTreeMap U64 V A} (h : WF m) {b k : U64} (hb : last m = some b)
    (hk : k ∈ keyList m) : k ≤ b := by
  unfold WF at h
  unfold last at hb
  rw [← List.head?_reverse] at hb
  have h' := List.pairwise_reverse.mpr h
  have hk' := List.mem_reverse.mpr hk
  cases hl : (keyList m).reverse with
  | nil => rw [hl] at hk'; cases hk'
  | cons x t =>
    rw [hl] at h' hb hk'
    cases hb
    rcases List.mem_cons.mp hk' with rfl | hk'
    · exact UInt64.le_refl _
    · exact UInt64.le_of_lt (List.rel_of_pairwise_cons h' hk')

/-- A key has a value exactly when it is one of the keys. -/
theorem lookup_isSome_iff (m : BTreeMap U64 V A) (k : U64) :
    (lookup m k).isSome ↔ k ∈ keyList m := by
  unfold lookup keyList
  induction m.entries with
  | nil => simp [List.lookup]
  | cons e t ih =>
    obtain ⟨a, v⟩ := e
    by_cases hka : k = a
    · subst hka; simp [List.lookup]
    · have : (k == a) = false := by simpa using hka
      simp [List.lookup, this, ih, hka]

end Commonware.Std.BTreeMapModel
