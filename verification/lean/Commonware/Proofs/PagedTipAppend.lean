import Commonware.Proofs.PagedTipInv

/-!
# Paged tip buffer: the arithmetic of `append` and the equations of `try_append`

`Buffer::append` grows the tail by `allocate_growth` when the data does not fit its spare
room. `growRequest` is the capacity it asks for, and the lemmas below bound it. The buffer
facts of `append` and `try_append` are stated through the buffer laws in
`Proofs/PagedTipLawsAppend.lean`.

```text
 append(data), data fits the spare room of the tail:
   prefix | tail ........ spare |      ->   prefix | tail data .. spare |

 append(data), data does not fit:
   prefix | tail .. spare |            ->   prefix  tail first | rest ........ |
                                            (old tail is full and joins the prefix,
                                             the new tail is a fresh allocation of
                                             growRequest bytes, whole pages)
```

`try_append` checks the flush threshold before it touches a buffer. The equations here cover
that check: the path that returns `None` and the offset it reads before it calls `append`.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedTip

open Commonware
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-- `compare` on two `usize` values is `gt` exactly when the first is larger. -/
theorem compare_gt (a b : Usize) : (compare a.val b.val == .gt) = decide (un b < un a) := by
  have hc : compare a.val b.val =
      if a.val < b.val then .lt else if a.val = b.val then .eq else .gt := rfl
  rw [hc]
  by_cases h1 : a.val < b.val
  · have := UInt64.lt_iff_toNat_lt.mp h1
    have h2 : ¬un b < un a := by show ¬b.val.toNat < a.val.toNat; omega
    simp [h1, h2]
  · by_cases h2 : a.val = b.val
    · have h3 : ¬un b < un a := by show ¬b.val.toNat < a.val.toNat; rw [h2]; omega
      simp [h1, h2, h3]
    · have h3 : un b < un a := by
        have h4 : ¬un a < un b := fun h => h1 (UInt64.lt_iff_toNat_lt.mpr h)
        have h5 : un a ≠ un b := fun h => h2 (UInt64.toNat_inj.mp h)
        omega
      simp [h1, h2, h3]

theorem umax (a b : Usize) :
    core.cmp.Ord.max (Self := Usize) a b = pure (uz (max (un a) (un b))) := by
  show pure (if compare a.val b.val == .gt then a else b) = _
  congr 1
  apply un_inj
  rw [un_uz _ (by have := un_lt a; have := un_lt b; omega), compare_gt]
  by_cases h : un b < un a <;> simp [h] <;> omega

theorem umin (a b : Usize) :
    core.cmp.Ord.min (Self := Usize) a b = pure (uz (min (un a) (un b))) := by
  show pure (if compare a.val b.val == .gt then b else a) = _
  congr 1
  apply un_inj
  rw [un_uz _ (by have := un_lt a; have := un_lt b; omega), compare_gt]
  by_cases h : un b < un a <;> simp [h] <;> omega

/-! ## The growth request of `allocate_growth` -/

/--
The capacity `allocate_growth` requests for the next tail. `filled` is the buffered length
once the current tail is full. The target is the larger of the bytes that still need room and
the buffered length, the latter capped by the remaining flush budget and at least one page.
The request is the target rounded up to whole pages.
-/
def growRequest (len spare additional capacity ps : Nat) : Nat :=
  nextMul (max (additional - spare) (max ps (min (len + spare) (capacity - (len + spare))))) ps

/-- The request holds the bytes that do not fit the current tail. -/
theorem le_growRequest (len spare additional capacity ps : Nat) :
    additional - spare ≤ growRequest len spare additional capacity ps :=
  Nat.le_trans (Nat.le_max_left _ _) (le_nextMul _ _)

/-- Growth is geometric: the request is at least the buffered length once the tail is full,
capped by the remaining flush budget, and at least one page. -/
theorem growRequest_ge (len spare additional capacity ps : Nat) :
    ps ≤ growRequest len spare additional capacity ps ∧
      min (len + spare) (capacity - (len + spare)) ≤
        growRequest len spare additional capacity ps := by
  have h := le_nextMul (max (additional - spare)
    (max ps (min (len + spare) (capacity - (len + spare))))) ps
  unfold growRequest
  omega

/-- The request is a whole number of pages. -/
theorem growRequest_mod (len spare additional capacity ps : Nat) (hps : 0 < ps) :
    growRequest len spare additional capacity ps % ps = 0 :=
  nextMul_mod _ _ hps

/-- The request is less than the buffered length plus the new bytes plus two pages. -/
theorem growRequest_lt (len spare additional capacity ps : Nat) (hps : 0 < ps)
    (hgt : spare < additional) :
    growRequest len spare additional capacity ps < len + additional + 2 * ps := by
  have h := nextMul_lt (max (additional - spare)
    (max ps (min (len + spare) (capacity - (len + spare))))) ps hps
  unfold growRequest
  omega

/--
Within the flush threshold the request stays within the remaining budget: when the buffered
length and the new bytes do not exceed `capacity`, the filled tail plus the new allocation
do not exceed it either.
-/
theorem growRequest_le_budget (len spare additional capacity ps : Nat) (hps : 0 < ps)
    (hfill : (len + spare) % ps = 0) (hcap : capacity % ps = 0) (hgt : spare < additional)
    (hfit : len + additional ≤ capacity) :
    len + spare + growRequest len spare additional capacity ps ≤ capacity := by
  have hrem : (capacity - (len + spare)) % ps = 0 := by
    have h1 := Nat.div_add_mod capacity ps
    have h2 := Nat.div_add_mod (len + spare) ps
    rw [hcap] at h1; rw [hfill] at h2
    have h3 : capacity - (len + spare) = ps * (capacity / ps - (len + spare) / ps) := by
      rw [Nat.mul_sub]; omega
    rw [h3, Nat.mul_mod_right]
  have hpos : 0 < capacity - (len + spare) := by omega
  have hge : ps ≤ capacity - (len + spare) := by
    rcases Nat.lt_or_ge (capacity - (len + spare)) ps with h | h
    · rw [Nat.mod_eq_of_lt h] at hrem; omega
    · exact h
  have hle : growRequest len spare additional capacity ps ≤ capacity - (len + spare) := by
    apply nextMul_le _ _ _ hps hrem
    omega
  omega


/-! ## `try_append` -/

/--
`Buffer::try_append` returns `None` without changing the buffer when the data does not fit
the flush threshold, also when the new length would overflow `usize`. No invariant needed.
Hypotheses: `hdata`.
-/
theorem try_append_none (b : tip.Buffer) (data : Array U8) (hdata : data.size < 2 ^ 64)
    (hbig : un b.capacity < un b.len + data.size) :
    tip.Buffer.try_append b data = pure (none, b) := by
  unfold tip.Buffer.try_append
  simp only [core.slice.Slice.len, pure_bind, TipEnv.checked_add, un_raw_len data hdata]
  by_cases hend : un b.len + data.size < 2 ^ 64
  · simp [hend, core.ops.try_trait.Try.branch, ugt, un_uz _ hend, hbig]
  · simp [hend, core.ops.try_trait.Try.branch, core.ops.try_trait.FromResidual.from_residual]

/--
`Buffer::try_append` when the data fits the flush threshold: it takes the logical offset
`size()` first, which panics when `offset + len` overflows `u64`, then appends.
Hypotheses: `hdata`.
-/
theorem try_append_eq (b : tip.Buffer) (data : Array U8) (hdata : data.size < 2 ^ 64)
    (hfit : un b.len + data.size ≤ un b.capacity) :
    tip.Buffer.try_append b data =
      if b.offset.toNat + un b.len < 2 ^ 64 then do
        let r ← tip.Buffer.append b data
        pure (some (b.offset + b.len.val), r.2)
      else M.panic := by
  have hc := un_lt b.capacity
  have hend : un b.len + data.size < 2 ^ 64 := by omega
  have hnb : ¬un b.capacity < un b.len + data.size := by omega
  unfold tip.Buffer.try_append
  simp only [core.slice.Slice.len, pure_bind, TipEnv.checked_add, un_raw_len data hdata, hend,
    ite_true, core.ops.try_trait.Try.branch, ugt, un_uz _ hend, hnb, decide_false, size_eq]
  by_cases hsz : b.offset.toNat + un b.len < 2 ^ 64 <;> simp [hsz]

/-- `Buffer::try_append` panics when the data fits the threshold and `offset + len`
overflows `u64`: "buffer size overflow". Hypotheses: `hdata`. -/
theorem try_append_size_panic (b : tip.Buffer) (data : Array U8)
    (hdata : data.size < 2 ^ 64) (hfit : un b.len + data.size ≤ un b.capacity)
    (hov : 2 ^ 64 ≤ b.offset.toNat + un b.len) :
    tip.Buffer.try_append b data = M.panic := by
  have hn : ¬b.offset.toNat + un b.len < 2 ^ 64 := by omega
  rw [try_append_eq b data hdata hfit]
  simp only [hn, ite_false]

end Commonware.Proofs.PagedTip
