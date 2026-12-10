import Commonware.Proofs.FixedJournalR3Open

/-!
# Recovery::open: the cut of a suspect blob keeps the protected prefix

`Recovery::open` (fixed.rs:499-568) scans each of the two newest blobs from the acknowledged
prefix up to a limit and truncates the blob to the item aligned prefix of the scanned length.
The truncate loses the bytes above its cut. This file shows that the cut is never below the
protected prefix of the blob: the bytes of whole items that are a valid prefix of the visible
bytes (fixed.rs:517-524, "the repair keeps every acknowledged item, even with the cap below
it").

```text
 scan result n, limit, writer size       min D limit <= n   (PagedScan.scanOf_ge_of_valid)
 the code truncates only when            n < limit, or n = size          (limit_reached)
 so D <= n, and D is whole items         D <= (n / chunk) * chunk        (cut_keeps_protected)
```
-/

namespace Commonware.Proofs.FixedJournal.R3Open

open Commonware Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal.Recover (dceil smul)

/-- A multiple of `c` at most `n` is at most `n` rounded down to a multiple of `c`. -/
theorem aligned_le {c D n : Nat} (hc : 0 < c) (hD : c ∣ D) (h : D ≤ n) : D ≤ n / c * c := by
  obtain ⟨k, rfl⟩ := hD
  have hk : k ≤ n / c := (Nat.le_div_iff_mul_le hc).mpr (by rw [Nat.mul_comm]; exact h)
  calc c * k = k * c := Nat.mul_comm _ _
    _ ≤ n / c * c := Nat.mul_le_mul_right _ hk

/--
The cut of a suspect blob is at or above its protected prefix. `D` bytes of whole items are
a valid prefix inside the writer, the scan returned `n` with `min D limit <= n`, and the scan
stopped below its limit or reached the end of the writer. Then `D` is at most `n` rounded
down to whole items, which is the length the code truncates to.
-/
theorem cut_keeps_protected {c D n limit size : Nat} (hc : 0 < c) (hD : c ∣ D)
    (hsize : D ≤ size) (hscan : min D limit ≤ n) (hreach : n < limit ∨ n = size) :
    D ≤ n / c * c :=
  aligned_le hc hD (by omega)

/-- The value of the saturating product of the walk. -/
theorem toInt_smul (a b : U64) :
    RInt.toInt (smul a b) = min (RInt.toInt a * RInt.toInt b) U64MAX := by
  have h := Int.mul_nonneg (toInt_nonneg a) (toInt_nonneg b)
  unfold smul
  rw [toInt_ofInt_u64 (by omega) (by omega)]

/-- The quotient rounded up times the divisor is at least the dividend. -/
theorem le_dceil_mul (a b : U64) (hb : RInt.toInt b ≠ 0) :
    RInt.toInt a ≤ RInt.toInt (dceil a b) * RInt.toInt b := by
  have ha := toInt_nonneg a
  have hb0 := toInt_nonneg b
  have hamax := toInt_le_max a
  have hpos : 0 < RInt.toInt b := by omega
  have h1 := Int.mul_ediv_add_emod (RInt.toInt a + RInt.toInt b - 1) (RInt.toInt b)
  have h2 := Int.emod_lt_of_pos (RInt.toInt a + RInt.toInt b - 1) hpos
  have h3 : (RInt.toInt a + RInt.toInt b - 1) / RInt.toInt b ≤ RInt.toInt a := by
    by_cases ha0 : RInt.toInt a = 0
    · rw [ha0, Int.ediv_eq_zero_of_lt (by omega) (by omega)]
      omega
    · apply Int.ediv_le_of_le_mul hpos
      have h5 : (RInt.toInt a - 1) * RInt.toInt b =
          RInt.toInt a * RInt.toInt b - RInt.toInt b := by rw [Int.sub_mul, Int.one_mul]
      have h6 := Int.mul_le_mul_of_nonneg_left (show 1 ≤ RInt.toInt b by omega)
        (show 0 ≤ RInt.toInt a - 1 by omega)
      omega
  have h4 : 0 ≤ (RInt.toInt a + RInt.toInt b - 1) / RInt.toInt b :=
    Int.ediv_nonneg (by omega) (by omega)
  unfold dceil
  rw [toInt_ofInt_u64 h4 (by omega), Int.mul_comm]
  omega

/--
A bounded open stops at its limit with fewer whole items than required only when the limit
is the size of the writer (fixed.rs:525-531, 546-549). The limit is the required bytes
rounded up to a page, capped at the size, so a scan that reached a limit below the size
covers the required items. Premises: nonzero page and item size, `r` is the limit, and
`r / chunk < req`.
-/
theorem limit_reached (req chunk page size r : U64) (hpage : RInt.toInt page ≠ 0)
    (hchunk : RInt.toInt chunk ≠ 0)
    (hr : r = umin (smul (dceil (smul req chunk) page) page) size)
    (hlt : RInt.toInt (blobOf r chunk) < RInt.toInt req) : r = size := by
  have hX := toInt_smul req chunk
  have hY := toInt_smul (dceil (smul req chunk) page) page
  have hceil := le_dceil_mul (smul req chunk) page hpage
  have hrv : RInt.toInt r =
      min (RInt.toInt (smul (dceil (smul req chunk) page) page)) (RInt.toInt size) := by
    rw [hr, toInt_umin]
  have hcpos : 0 < RInt.toInt chunk := by
    have := toInt_nonneg chunk
    omega
  have hlt' : RInt.toInt r < RInt.toInt req * RInt.toInt chunk := by
    rw [toInt_blobOf] at hlt
    exact (Int.ediv_lt_iff_lt_mul hcpos).mp hlt
  have hs := toInt_le_max size
  have hrm := toInt_le_max r
  apply u64_ext
  generalize RInt.toInt req * RInt.toInt chunk = P at hX hlt'
  generalize RInt.toInt (dceil (smul req chunk) page) * RInt.toInt page = Q at hY hceil
  omega

end Commonware.Proofs.FixedJournal.R3Open
