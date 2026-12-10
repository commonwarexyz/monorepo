import Commonware.Proofs.FixedJournalR3RepairAnchor
import Commonware.Proofs.FixedJournalR3Open

/-!
# `Recovery::open` at the model storage: the steps of the blob layer

The calls of `blobs.rs` that the recovery path of `Recovery::open` makes, at the model
storage `Storage` next to the checkpoint store of `storeContract n`.

```text
 Partition::indices        pure: every name has eight bytes, the indices are the indices
                           of the names, ascending                       indices_m
 Partition::open_recovery  R3W.open_recovery_m
```

Distinct names have distinct indices (`nameIndex_inj`), so the map insert of the open loop
never replaces a writer.
-/

namespace Commonware.Proofs.FixedJournal.R3Open

open Commonware Commonware.Runtime Commonware.Proofs.Metadata Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal.Recover (Names Idx nameIndex)
open commonware_storage.journal.contiguous.blobs (Partition)

/-! ## A blob index determines its eight byte name -/

/-- The big-endian fold determines its start value and its bytes, for two byte lists of one
length. -/
theorem beFold_inj : ∀ (l₁ l₂ : List U8) (a₁ a₂ : Nat), l₁.length = l₂.length →
    l₁.foldl (fun acc b => acc * 256 + b.toNat) a₁ =
      l₂.foldl (fun acc b => acc * 256 + b.toNat) a₂ → a₁ = a₂ ∧ l₁ = l₂
  | [], [], _, _, _, h => ⟨h, rfl⟩
  | [], _ :: _, _, _, hl, _ => by simp at hl
  | _ :: _, [], _, _, hl, _ => by simp at hl
  | x :: t, y :: u, a₁, a₂, hl, h => by
    have hl' : t.length = u.length := by simpa using hl
    obtain ⟨h1, h2⟩ := beFold_inj t u _ _ hl' (by simpa [List.foldl_cons] using h)
    have hx := x.toNat_lt
    have hy := y.toNat_lt
    have hxy : x.toNat = y.toNat := by omega
    exact ⟨by omega, by rw [UInt8.toNat_inj.mp hxy, h2]⟩

/-- The big-endian fold of `n` bytes from `a` is below `(a + 1) * 256 ^ n`. -/
theorem beFold_lt : ∀ (l : List U8) (a : Nat),
    l.foldl (fun acc b => acc * 256 + b.toNat) a < (a + 1) * 256 ^ l.length
  | [], a => by simp
  | x :: t, a => by
    have h := beFold_lt t (a * 256 + x.toNat)
    have hx := x.toNat_lt
    have h2 : (a * 256 + x.toNat + 1) * 256 ^ t.length ≤ (a + 1) * 256 ^ (t.length + 1) := by
      calc (a * 256 + x.toNat + 1) * 256 ^ t.length
          ≤ ((a + 1) * 256) * 256 ^ t.length := Nat.mul_le_mul_right _ (by omega)
        _ = (a + 1) * 256 ^ (t.length + 1) := by
          rw [Nat.pow_succ, Nat.mul_assoc, Nat.mul_comm 256]
    simpa [List.foldl_cons] using Nat.lt_of_lt_of_le h h2

/-- Two eight byte names with the same blob index are the same name. -/
theorem nameIndex_inj {a b : Array U8} (ha : a.size = 8) (hb : b.size = 8)
    (h : nameIndex a = nameIndex b) : a = b := by
  have h1 := beFold_lt a.toList 0
  have h2 := beFold_lt b.toList 0
  simp only [Array.length_toList, ha, hb] at h1 h2
  have hv := congrArg UInt64.toNat h
  simp only [nameIndex, Commonware.Std.beValue, ← Array.foldl_toList, UInt64.toNat_ofNat'] at hv
  rw [Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)] at hv
  have := (beFold_inj a.toList b.toList 0 0 (by simp [ha, hb]) hv).2
  exact Array.toList_inj.mp this

/-! ## Partition::indices -/

/--
`Partition::indices` (blobs.rs): decode every name as a big-endian `u64` and sort. For fewer
than `2^59` names it returns with no effect. Ok: every name has eight bytes, and the result
is the indices of the names in ascending order. Err: a name without eight bytes. Panic,
crash and divergence: never.
-/
theorem indices_m (names : Names) (hsz : names.size < 2 ^ 59) (w : World) :
    wp (Partition.indices (E := Storage) names)
      { ok := fun r w' => w' = w ∧ ∀ v, r = .Ok v → (∀ nm ∈ names, nm.size = 8) ∧
          v.toList.Perm (names.toList.map nameIndex) ∧
          v.toList.Pairwise (fun x y => compare x y != .gt) } w := by
  have hcap : ∀ n : Usize, n.val.toNat < 2 ^ 59 →
      alloc.vec.Vec_Global.with_capacity (T := U64) n = pure #[] :=
    fun n h => alloc.vec.Vec_Global.with_capacity_u64 n h
  have hderef : ∀ v : Idx, core.ops.deref.DerefMut.deref_mut v =
      pure (v, fun a => (pure a : M Idx)) := fun v => alloc.vec.Vec.deref_mut_eq v
  obtain ⟨n, hn, hnv⟩ := Commonware.Std.CollectionsLaws.vec_len_eq names
    (Nat.lt_trans hsz (by decide))
  unfold Partition.indices
  simp only [hn, pure_bind, hcap n (hnv ▸ hsz),
    Commonware.Std.CollectionsLaws.vec_into_iter]
  refine wp_rustLoop_variant
    (Inv := fun s w' => w' = w ∧ s.1.size + s.2.rest.length ≤ names.size ∧
      ∃ done, names.toList = done ++ s.2.rest ∧ (∀ nm ∈ done, nm.size = 8) ∧
        s.1.toList = done.map nameIndex)
    (measure := fun s _ => s.2.rest.length) ?_ ?_
  · rintro ⟨v, it⟩ w' ⟨rfl, hlen, done, hsplit, h8s, hv⟩
    simp only at hlen hsplit hv
    obtain ⟨rest⟩ := it
    cases rest with
    | nil =>
      simp only [core.iter.traits.iterator.Iterator.next, List.head?, pure_bind, hderef,
        core.slice.Slice.sort_unstable_eq, wp_pure, Post.loop_ok_inr]
      refine ⟨by trivial, fun v' he => ?_⟩
      cases he
      simp only [List.append_nil] at hsplit
      refine ⟨fun nm hnm => h8s nm (hsplit ▸ Array.mem_def.mp hnm), ?_, ?_⟩
      · rw [List.toList_toArray, hsplit]
        refine (List.mergeSort_perm _ _).trans ?_
        rw [hv]
      · rw [List.toList_toArray]
        refine List.pairwise_mergeSort (le := fun x y : U64 => compare x y != .gt) ?_ ?_ _
        · intro a b c hab hbc
          simp only [bne_iff_ne, ne_eq, Std.compare_eq_gt] at hab hbc ⊢
          exact fun h => by
            have := UInt64.lt_of_lt_of_le h (UInt64.not_lt.mp hab)
            exact hbc (UInt64.lt_of_le_of_lt (UInt64.le_refl _) this)
        · intro a b
          simp only [bne_iff_ne, ne_eq, Std.compare_eq_gt, Bool.or_eq_true, decide_eq_true_eq]
          rcases UInt64.le_total a b with h | h
          · exact .inl (UInt64.not_lt.mpr h)
          · exact .inr (UInt64.not_lt.mpr h)
    | cons nm rest =>
      simp only [core.iter.traits.iterator.Iterator.next, List.head?, List.tail, pure_bind,
        alloc.vec.Vec.as_slice, core.array.try_from_slice]
      simp only [List.length_cons] at hlen
      by_cases h8 : Array.size nm = (8 : Usize).val.toNat
      · have hpush := Commonware.Std.CollectionsLaws.push_eq (A := alloc.alloc.Global) v
          (nameIndex nm) (by omega)
        simp only [h8, ↓reduceIte, core.result.Result.map_err, pure_bind, branch_ok,
          core.num.U64.from_be_bytes]
        rw [show UInt64.ofNat (Commonware.Std.beValue nm) = nameIndex nm from rfl, hpush]
        simp only [pure_bind, wp_pure, Post.loop_ok_inl, Array.size_push, List.length_cons]
        refine ⟨⟨by trivial, by omega, done ++ [nm], by simpa using hsplit, fun x hx => ?_,
          by simp [hv]⟩, Nat.lt_succ_self _⟩
        rcases List.mem_append.mp hx with hx | hx
        · exact h8s x hx
        · rw [List.mem_singleton.mp hx]
          exact h8
      · obtain ⟨s, hs⟩ := commonware_formatting.hex_pure nm
        simp only [h8, ↓reduceIte, core.result.Result.map_err, Partition.indices.closure_0,
          core.ops.deref.Deref.deref, hs, pure_bind, branch_err, from_residual_err, wp_pure,
          Post.loop_ok_inr]
        exact ⟨by trivial, fun _ he => nomatch he⟩
  · exact ⟨rfl, by simp, [], by simp, by simp, by simp⟩

end Commonware.Proofs.FixedJournal.R3Open
