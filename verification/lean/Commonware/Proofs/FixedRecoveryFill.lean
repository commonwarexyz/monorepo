import Commonware.Proofs.FixedRecoveryHelpers
import Commonware.Std.CollectionsLaws

/-!
# `Inner::classify_fill`

A blob is classified by comparing the number of items it holds on disk with its logical
capacity. The capacity is `items_per_blob`, less the part of the blob that lies below the
pruning boundary.

```text
 blob b:   b*n            pb                 (b+1)*n
           |--- skipped ---|---- capacity ----|          skipped = min(max(pb - b*n, 0), n)

 items on disk  <  capacity   Short
 items on disk  =  capacity   Full
 items on disk  >  capacity   Overfull
```

The paged writer has no model. Its `size` call is assumed to return a byte count without any
effect (`SizeModel`). A missing blob holds zero items. The map lookup is the real one:
`BTreeMap::get` returns the value of the entry whose key equals the blob index.
-/

namespace Commonware.Proofs.FixedRecovery

open Commonware
open commonware_storage.journal.contiguous
open commonware_storage.journal.contiguous.fixed

/-! ## Models of the `core` calls -/

/-- `a - b`, or zero when `b` is larger. -/
def ssub (a b : U64) : U64 := RInt.ofInt (max (RInt.toInt a - RInt.toInt b) 0)

theorem toInt_ssub (a b : U64) :
    RInt.toInt (ssub a b) = max (RInt.toInt a - RInt.toInt b) 0 := by
  have := toInt_nonneg b
  have := toInt_le_max a
  exact toInt_ofInt_u64 (by omega) (by omega)

theorem saturating_sub_eq (a b : U64) : core.num.U64.saturating_sub a b = pure (ssub a b) := by
  unfold core.num.U64.saturating_sub
  congr 1
  apply u64_ext
  rw [toInt_ssub]
  split
  · rename_i h
    have h' := (le_iff_toInt b a).mp h
    simp only [toInt_eq_toNat] at h' ⊢
    rw [UInt64.toNat_sub_of_le _ _ h]
    omega
  · rename_i h
    have h' := mt (le_iff_toInt b a).mpr h
    show ((0 : UInt64).toNat : Int) = _
    simp only [UInt64.toNat_zero]
    omega

/-- Three way comparison of two `u64`. -/
def ucmp (a b : U64) : core.cmp.Ordering :=
  if RInt.toInt a < RInt.toInt b then .Less
  else if RInt.toInt a = RInt.toInt b then .Equal else .Greater

theorem ord_cmp_eq (a b : U64) : core.cmp.Ord.cmp (Self := U64) a b = pure (ucmp a b) := by
  show pure (match compare a b with
    | .lt => core.cmp.Ordering.Less | .eq => .Equal | .gt => .Greater) = _
  rw [compare_u64]; unfold ucmp
  by_cases h1 : RInt.toInt a < RInt.toInt b
  · simp only [h1, ite_true]
  · by_cases h2 : RInt.toInt a = RInt.toInt b
    · simp only [h2, Int.lt_irrefl, ite_true, ite_false]
    · simp only [h1, h2, ite_false]

/-! ## Specification -/

/-- The logical capacity of blob `b` as an integer. -/
def capInt (pb b n : Int) : Int := n - min (max (pb - b * n) 0) n

/-- The logical capacity of a blob whose first position is `s`. -/
def capOf (pb s n : U64) : U64 :=
  RInt.ofInt (RInt.toInt n - RInt.toInt (umin (ssub pb s) n))

theorem toInt_capOf (pb s n : U64) :
    RInt.toInt (capOf pb s n) =
      RInt.toInt n - min (max (RInt.toInt pb - RInt.toInt s) 0) (RInt.toInt n) := by
  have := toInt_nonneg n
  have := toInt_le_max n
  unfold capOf
  rw [toInt_ofInt_u64 (by rw [toInt_umin, toInt_ssub]; omega)
    (by rw [toInt_umin, toInt_ssub]; omega), toInt_umin, toInt_ssub]

/-- The fill of a blob that holds `len` items and has capacity `cap`. -/
def fillOf (len cap : U64) : BlobFill :=
  match ucmp len cap with
  | .Less => .Short len
  | .Equal => .Full len
  | .Greater => .Overfull len cap

/-- What `classify_fill` returns for a blob `b` that holds `len` items on disk. -/
def classify (len pb b n : U64) : core.result.Result BlobFill JErr :=
  match firstPos b n with
  | .Ok s => .Ok (fillOf len (capOf pb s n))
  | .Err e => .Err e

/-- `classify` read back through the integers. A blob is `Short`, `Full` or `Overfull`
exactly by comparing its item count with its capacity. The only error is `OffsetOverflow`,
exactly when the first position of the blob does not fit in `u64`. -/
theorem classify_cases (len pb b n : U64) :
    (U64MAX < RInt.toInt b * RInt.toInt n ∧ classify len pb b n = .Err .OffsetOverflow) ∨
      (RInt.toInt b * RInt.toInt n ≤ U64MAX ∧
        ∃ cap : U64, RInt.toInt cap = capInt (RInt.toInt pb) (RInt.toInt b) (RInt.toInt n) ∧
          ((RInt.toInt len < RInt.toInt cap ∧ classify len pb b n = .Ok (.Short len)) ∨
            (RInt.toInt len = RInt.toInt cap ∧ classify len pb b n = .Ok (.Full len)) ∨
            (RInt.toInt cap < RInt.toInt len ∧
              classify len pb b n = .Ok (.Overfull len cap)))) := by
  unfold classify
  rcases firstPos_cases b n with ⟨s, h1, h2, h3⟩ | ⟨h1, h2⟩
  · refine .inr ⟨h3, capOf pb s n, by rw [toInt_capOf, h2]; rfl, ?_⟩
    rw [h1]
    simp only [fillOf, ucmp]
    by_cases c1 : RInt.toInt len < RInt.toInt (capOf pb s n)
    · exact .inl ⟨c1, by simp only [c1, ite_true]⟩
    · by_cases c2 : RInt.toInt len = RInt.toInt (capOf pb s n)
      · exact .inr (.inl ⟨c2, by simp only [c2, Int.lt_irrefl, ite_true, ite_false]⟩)
      · exact .inr (.inr ⟨by omega, by simp only [c1, c2, ite_false]⟩)
  · exact .inl ⟨h2, by rw [h1]⟩

theorem capInt_range (pb b n : Int) (hn : 0 ≤ n) : 0 ≤ capInt pb b n ∧ capInt pb b n ≤ n := by
  unfold capInt; omega

/-- A blob at or above the pruning boundary has the full capacity. -/
theorem capInt_full (pb b n : Int) (hn : 0 ≤ n) (h : pb ≤ b * n) : capInt pb b n = n := by
  unfold capInt; omega

/-- The blob that holds the pruning boundary keeps the positions from the boundary on. -/
theorem capInt_mid (pb b n : Int) (h1 : b * n ≤ pb) (h2 : pb ≤ (b + 1) * n) :
    capInt pb b n = (b + 1) * n - pb := by
  rw [Int.add_mul, Int.one_mul] at h2 ⊢
  unfold capInt; omega

/-- A blob that lies below the pruning boundary has no capacity. -/
theorem capInt_below (pb b n : Int) (h : (b + 1) * n ≤ pb) (hn : 0 ≤ n) :
    capInt pb b n = 0 := by
  rw [Int.add_mul, Int.one_mul] at h
  unfold capInt; omega

/-! ## The extracted function -/

/-- The recovering paged writer of one blob. -/
abbrev Wr (E : Type) [commonware_runtime.Storage E] : Type :=
  commonware_runtime.utils.buffer.paged.writer.Writer (commonware_runtime.Storage.Blob E)
    commonware_runtime.utils.buffer.paged.writer.Recovering

/-- The map from blob index to writer that recovery walks. -/
abbrev Pending (E : Type) [commonware_runtime.Storage E] : Type :=
  alloc.collections.btree.map.BTreeMap U64 (Wr E) alloc.alloc.Global

/-- The assumption on the paged writer: `size` returns the byte size `sz wr` of the blob and
does nothing else. -/
def SizeModel {W : Type} (size : W → M U64) (sz : W → U64) : Prop :=
  ∀ wr, size wr = pure (sz wr)

/-- `SizeModel` can be met: a `size` that returns a stored number meets it. -/
example (sz : Nat → U64) : SizeModel (fun wr => pure (sz wr)) sz := fun _ => rfl

section fill

variable {E A : Type} [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [commonware_codec.codec.FixedSize A]

/-- The number of whole items blob `b` holds on disk: its byte size divided by the item size,
or zero when the map has no entry for `b`. -/
def itemsOnDisk (A : Type) [commonware_codec.codec.FixedSize A] (pending : Pending E)
    (sz : Wr E → U64) (b : U64) : U64 :=
  match Commonware.Std.BTreeMapModel.lookup pending b with
  | none => 0
  | some wr => blobOf (sz wr) (chunk A)

/-- The size law for the writers stored in a map: `size` of each of them returns its byte
size `sz wr` and does nothing else. The extracted `Writer::size` adds two fields with an
overflow check, so the law cannot hold of every value of the writer type. It holds of a
writer whose buffer end fits a `u64`. -/
def SizedIn (pending : Pending E) (sz : Wr E → U64) : Prop :=
  ∀ b wr, Commonware.Std.BTreeMapModel.lookup pending b = some wr →
    commonware_runtime.utils.buffer.paged.writer.Writer.size wr = pure (sz wr)

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- The size law for every writer gives the law for the writers of any map. -/
theorem SizedIn.of_model {sz : Wr E → U64}
    (hsz : SizeModel (commonware_runtime.utils.buffer.paged.writer.Writer.size
      (B := commonware_runtime.Storage.Blob E)
      (Phase := commonware_runtime.utils.buffer.paged.writer.Recovering)) sz)
    (pending : Pending E) : SizedIn pending sz := fun _ wr _ => hsz wr

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- `classify_fill` returns `classify` of the items the blob holds on disk. It has no effect
and does not panic, for every map whose writers meet the size law and all `u64` inputs. -/
theorem classify_fill_eq_on (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    {sz : Wr E → U64} (pending : Pending E) (hsz : SizedIn pending sz) (n pb b : U64) :
    Inner.classify_fill (E := E) (A := A) pending n pb b =
      pure (classify (itemsOnDisk A pending sz b) pb b n) := by
  have hc := chunk_ne_zero hA
  have hlen : core.option.Option.map_or (pending.entries.lookup b) (0 : U64)
      (Inner.classify_fill.closure_0 (E := E) (A := A)) =
        pure (itemsOnDisk A pending sz b) := by
    rw [core.option.Option.map_or_eq]
    unfold itemsOnDisk Commonware.Std.BTreeMapModel.lookup
    cases hl : pending.entries.lookup b with
    | none => rfl
    | some wr =>
      show Inner.classify_fill.closure_0 (E := E) (A := A) wr = _
      unfold Inner.classify_fill.closure_0
      simp only [hsz b wr hl, chunk_size_u64_eq (E := E) hA, pure_bind, beq_zero_false hc,
        Bool.not_false, massert, ite_true]
      have hs := toInt_nonneg (sz wr)
      have hc0 := toInt_nonneg (chunk A)
      simp only [U64.div, RInt.div, hc, ite_false, Int.tdiv_eq_ediv_of_nonneg hs]
      exact check_eq_pure (Int.ediv_nonneg hs hc0)
        (Int.le_trans (Int.ediv_le_self _ hs) (toInt_le_max _))
  unfold Inner.classify_fill classify
  simp only [alloc.collections.btree.map.BTreeMap.get, Commonware.Std.CollectionsLaws.lookup_u64,
    pure_bind, hlen, blob_first_position_eq]
  cases firstPos b n with
  | Err e => simp only [branch_err, pure_bind, from_residual_err]
  | Ok s =>
    simp only [branch_ok, pure_bind, saturating_sub_eq, ord_min_eq, ord_cmp_eq]
    have hsub : U64.sub n (umin (ssub pb s) n) = pure (capOf pb s n) := by
      have := toInt_nonneg n
      have := toInt_le_max n
      have := toInt_ssub pb s
      have := toInt_umin (ssub pb s) n
      exact check_eq_pure (by omega) (by omega)
    simp only [hsub, pure_bind, fillOf]
    cases ucmp (itemsOnDisk A pending sz b) (capOf pb s n) <;> rfl

omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- `classify_fill_eq_on` under the size law for every writer. -/
theorem classify_fill_eq (hA : commonware_codec.codec.FixedSize.SIZE (Self := A) ≠ 0)
    {sz : Wr E → U64}
    (hsz : SizeModel (commonware_runtime.utils.buffer.paged.writer.Writer.size
      (B := commonware_runtime.Storage.Blob E)
      (Phase := commonware_runtime.utils.buffer.paged.writer.Recovering)) sz)
    (pending : Pending E) (n pb b : U64) :
    Inner.classify_fill (E := E) (A := A) pending n pb b =
      pure (classify (itemsOnDisk A pending sz b) pb b n) :=
  classify_fill_eq_on hA pending (SizedIn.of_model hsz pending) n pb b

end fill

end Commonware.Proofs.FixedRecovery
