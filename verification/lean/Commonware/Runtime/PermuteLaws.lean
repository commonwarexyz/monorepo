import Commonware.Runtime.FileOps

/-!
# The order of a scan

`Storage::scan` promises no order. `permute` turns one oracle answer into an order. It returns
a permutation, and every permutation is the answer to some oracle value, so the model returns
exactly the orders the contract allows.

```text
 permute code (a :: rest)
   = insert a at position (code % (len rest + 1))
       into permute (code / (len rest + 1)) rest

 [a, b, c]   code 0 -> [a, b, c]   code 1 -> [b, a, c]   code 2 -> [b, c, a]
```
-/

namespace Commonware.Runtime

variable {α : Type}

/-- A scan order has as many names as the partition. -/
theorem permute_length (code : Nat) (l : List α) : (permute code l).length = l.length := by
  induction l generalizing code with
  | nil => rfl
  | cons a rest ih =>
    have hlt : code % (rest.length + 1) < rest.length + 1 := Nat.mod_lt _ (Nat.succ_pos _)
    simp only [permute]
    rw [List.length_insertIdx_of_le_length (by rw [ih]; omega), ih, List.length_cons]

/-- A scan order is a permutation of the names. -/
theorem permute_perm (code : Nat) (l : List α) : (permute code l).Perm l := by
  induction l generalizing code with
  | nil => exact List.Perm.refl _
  | cons a rest ih =>
    have hlt : code % (rest.length + 1) < rest.length + 1 := Nat.mod_lt _ (Nat.succ_pos _)
    simp only [permute]
    exact (List.perm_insertIdx a _ (by rw [permute_length]; omega)).trans
      (List.Perm.cons a (ih _))

private theorem insertIdx_append_length (l₁ l₂ : List α) (a : α) :
    (l₁ ++ l₂).insertIdx l₁.length a = l₁ ++ a :: l₂ := by
  induction l₁ with
  | nil => simp
  | cons x xs ih => simp [List.insertIdx_succ_cons, ih]

/-- Every permutation of the names is a scan order for some oracle answer. -/
theorem permute_complete (l l' : List α) (h : l'.Perm l) : ∃ code, permute code l = l' := by
  induction l generalizing l' with
  | nil => exact ⟨0, by rw [List.Perm.eq_nil h]; rfl⟩
  | cons a rest ih =>
    have ha : a ∈ l' := h.symm.subset (List.mem_cons_self ..)
    obtain ⟨l₁, l₂, rfl⟩ := List.append_of_mem ha
    have hrest : (l₁ ++ l₂).Perm rest :=
      List.Perm.cons_inv ((List.perm_middle.symm).trans h)
    obtain ⟨c, hc⟩ := ih (l₁ ++ l₂) hrest
    have hlen : l₁.length < rest.length + 1 := by
      have := hrest.length_eq
      simp only [List.length_append] at this
      omega
    refine ⟨l₁.length + (rest.length + 1) * c, ?_⟩
    simp only [permute]
    rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hlen,
      Nat.add_mul_div_left _ _ (Nat.succ_pos _), Nat.div_eq_of_lt hlen, Nat.zero_add, hc]
    exact insertIdx_append_length l₁ l₂ a

end Commonware.Runtime
