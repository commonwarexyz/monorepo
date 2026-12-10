import Commonware.Proofs.FixedJournalBasic
import Commonware.Proofs.CheckpointStage
import Commonware.Proofs.FixedJournalOpen
import Commonware.Proofs.FixedRecoveryBoundary
import Commonware.Proofs.PagedWriterScanLoop

/-!
# `Recovery::open` on its recovery path: operations, guards and laws

`Recovery::open` (fixed.rs:432-594) without a staged clear target calls generated code,
Std models and a few operations that have no Lean definition or whose facts are not proved
yet. This file names those operations (`OpenOps`), the facts the walk assumes of them
(`OpenLaws`, one structure), and shows the facts can be met together.

```text
 no definition       Storage::scan, Storage::open, the destructors
 extracted, no fact  Writer::open, Writer::recoverable_prefix_len_at_most, Writer::truncate
 extracted, proved   CacheRef::clone (clone_cache_eq), CacheRef::page_size (page_size_eq),
                     commonware_formatting::hex (commonware_formatting.hex_pure)
 Std model, proved   Option::unwrap_or, slice::first, sort_unstable, Vec::with_capacity,
                     DerefMut for Vec (their Std equation lemmas), u64::saturating_mul
                     (sat_mul_eq), u64::div_ceil (div_ceil_eq)
```

A step of the storage context or of the paged writer is specified against a step relation
`L` on worlds, as `RepairLaws` does for `repair_to`. Guards `G` carry what one step
establishes for a later one: a scan lists a blob, an open returns its handle, a writer sits
on a blob, a prefix scan returned a length.
-/

namespace Commonware.Proofs.FixedJournal.Recover

open Commonware Commonware.Runtime Commonware.Proofs.Metadata Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

/-- `commonware_runtime::Error`. -/
abbrev RErr := commonware_runtime.Error

/-- The page cache handle of a journal. -/
abbrev Cache := commonware_runtime.utils.buffer.paged.cache.CacheRef

/-- A blob handle of the storage context `E`. -/
abbrev SBlob (E : Type) [commonware_runtime.Storage E] : Type := commonware_runtime.Storage.Blob E

/-- The names a scan returns. -/
abbrev Names := alloc.vec.Vec (alloc.vec.Vec U8 alloc.alloc.Global) alloc.alloc.Global

/-- A vector of blob indices. -/
abbrev Idx := alloc.vec.Vec U64 alloc.alloc.Global

/-- The configuration of a fixed journal. -/
abbrev JConfig := commonware_storage.journal.contiguous.fixed.Config

/-- The options of a blob read. -/
abbrev ROpts := commonware_runtime.ReadOptions

/-- A nonzero `usize`. -/
abbrev NzUsize := core.num.nonzero.NonZero Usize

/--
The operations the recovery path of `Recovery::open` calls that have no Lean definition, and
the three methods of the paged writer whose facts are assumed. A field is a class method of
the storage context, an opaque constant of the generated declarations or an extracted
function.
-/
structure OpenOps (E : Type) [commonware_runtime.Storage E] where
  /-- `core.mem.drop_glue`: the destructor of a value. -/
  drop : {T : Type} → [core.marker.Destruct T] → T → M Unit
  /-- `CacheRef::clone`. -/
  cloneCache : Cache → M Cache
  /-- `Option::<u64>::unwrap_or`. -/
  unwrapOr : Option U64 → U64 → M U64
  /-- `<[u64]>::first`. -/
  first : Array U64 → M (Option U64)
  /-- `Vec::<u64>::with_capacity`. -/
  withCapacity : Usize → M Idx
  /-- `DerefMut::deref_mut` of a `Vec<u64>`: the slice and its write-back. -/
  derefMut : Idx → M (Array U64 × (Array U64 → M Idx))
  /-- `<[u64]>::sort_unstable`. -/
  sort : Array U64 → M (Unit × Array U64)
  /-- `commonware_formatting::hex`. -/
  hex : Array U8 → M alloc.string.String
  /-- `u64::saturating_mul`. -/
  satMul : U64 → U64 → M U64
  /-- `u64::div_ceil`. -/
  divCeil : U64 → U64 → M U64
  /-- `CacheRef::page_size`. -/
  pageSize : Cache → M (core.num.nonzero.NonZero U16)
  /-- `Storage::scan`. -/
  scan : E → String → M (Future (core.result.Result Names RErr))
  /-- `Storage::open`. -/
  openBlob : E → String → Array U8 → M (Future (core.result.Result (SBlob E × U64) RErr))
  /-- `Writer::<Recovering>::open` of the paged buffer. -/
  writerOpen : SBlob E → U64 → Usize → Cache → M (Future (core.result.Result (Wr E) RErr))
  /-- `Writer::recoverable_prefix_len_at_most`. -/
  scanPrefix : Wr E → U64 → U64 → NzUsize → ROpts → M (Future (core.result.Result U64 RErr))
  /-- `Writer::<Recovering>::truncate`. -/
  truncate : Wr E → U64 → M (Future (core.result.Result (Wr E) RErr))

variable {E : Type} [commonware_runtime.Storage E]

/-- The constants extracted code calls. -/
def openOps (E : Type) [commonware_runtime.Storage E]
    [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
    [core.marker.Destruct (commonware_runtime.Storage.Blob E)] : OpenOps E where
  drop := core.mem.drop_glue
  cloneCache := core.clone.Clone.clone
  unwrapOr := core.option.Option.unwrap_or
  first := core.slice.Slice.first
  withCapacity := alloc.vec.Vec_Global.with_capacity
  derefMut := core.ops.deref.DerefMut.deref_mut
  sort := core.slice.Slice.sort_unstable
  hex := commonware_formatting.hex
  satMul := core.num.U64.saturating_mul
  divCeil := core.num.U64.div_ceil
  pageSize := commonware_runtime.utils.buffer.paged.cache.CacheRef.page_size'
  scan := commonware_runtime.Storage.scan
  openBlob := commonware_runtime.Storage.«open»
  writerOpen := commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.«open»
  scanPrefix := commonware_runtime.utils.buffer.paged.writer.Writer.recoverable_prefix_len_at_most
  truncate := commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.truncate

/-- `a.saturating_mul(b)`: the product, or `u64::MAX` when it does not fit. -/
def smul (a b : U64) : U64 := RInt.ofInt (min (RInt.toInt a * RInt.toInt b) U64MAX)

/-- `a.div_ceil(b)` for a nonzero `b`: the quotient rounded up. -/
def dceil (a b : U64) : U64 := RInt.ofInt ((RInt.toInt a + RInt.toInt b - 1) / RInt.toInt b)

/-- Operations that do nothing: every call returns at once and changes no world. A step of
the storage context or of the writer fails. -/
def idleOps (E : Type) [commonware_runtime.Storage E] : OpenOps E where
  drop _ := pure ()
  cloneCache c := pure c
  unwrapOr o d := pure (o.getD d)
  first a := pure a[0]?
  withCapacity _ := pure #[]
  derefMut v := pure (v, fun a => pure a)
  sort a := pure ((), a)
  hex _ := pure ""
  satMul a b := pure (smul a b)
  divCeil a b := pure (dceil a b)
  pageSize _ := pure ⟨1, by decide⟩
  scan _ _ := pure (pure (.Err .Closed))
  openBlob _ _ _ := pure (pure (.Err .Closed))
  writerOpen _ _ _ _ := pure (pure (.Err .Closed))
  scanPrefix _ _ _ _ _ := pure (pure (.Err .Closed))
  truncate _ _ := pure (pure (.Err .Closed))

/-- The key of blob `b` in its partition: `b.to_be_bytes()` (blobs.rs). -/
def blobKey (b : U64) : Array U8 := Commonware.Std.beBytes 8 b.toNat

/-- The index a blob name denotes: `u64::from_be_bytes` (blobs.rs `Partition::indices`). -/
def nameIndex (nm : Array U8) : U64 := UInt64.ofNat (Commonware.Std.beValue nm)

/--
The guards of the laws. Each is established by one step and needed by a later one.

```text
 listed p nm w        the scan of partition p listed the name nm, and the blob is still there
 blob h b             h is the handle Storage::open returned for blob b
 writer wr b          wr is a recovering writer on blob b
 scanned wr b p l n w the prefix scan of wr from p up to l returned n, in world w
```
-/
structure Guards (E : Type) [commonware_runtime.Storage E] where
  listed : String → Array U8 → World → Prop
  blob : SBlob E → U64 → Prop
  writer : Wr E → U64 → Prop
  scanned : Wr E → U64 → U64 → U64 → U64 → World → Prop

/-- Guards that hold of every sized writer and of everything else. -/
def Guards.all (E : Type) [commonware_runtime.Storage E] : Guards E where
  listed _ _ _ := True
  blob _ _ := True
  writer wr _ := SizeOk wr
  scanned _ _ _ _ _ _ := True

/--
The types whose destructor the recovery path runs, each with the `Destruct` instance in
scope: the instances of the context and of its blob handle are parameters, the others are
the structural instances of the generated types and of the Std models.
-/
inductive DropOf (E : Type) [commonware_runtime.Storage E] [core.marker.Destruct E]
    [core.marker.Destruct (commonware_runtime.Storage.Blob E)] :
    (T : Type) → core.marker.Destruct T → Prop
  | ctx : DropOf E E inferInstance
  | cfg : DropOf E JConfig inferInstance
  | checkpoint : DropOf E (Checkpoint E) inferInstance
  | partition : DropOf E (Partition E) inferInstance
  | pending : DropOf E (FixedRecovery.Pending E) inferInstance
  | writer : DropOf E (Option (Wr E)) inferInstance

/-! ## Std operations with a body

The operation has a Lean definition in the Std models. Its fact is the equation lemma of that
model, restated for the values the walk computes with.
-/

/-- The quotient rounded up in the integers is the quotient rounded up in the naturals. -/
theorem dceil_eq (a b : U64) (hb : RInt.toInt b ≠ 0) :
    dceil a b = (Commonware.Proofs.PagedScan.dceil a.toNat b.toNat).toUInt64 := by
  have hbn : b.toNat ≠ 0 := fun h => hb (by rw [toInt_eq_toNat, h]; rfl)
  have hpos : 0 < b.toNat := Nat.pos_of_ne_zero hbn
  have hle := Commonware.Proofs.PagedScan.dceil_le a.toNat hpos
  have ha := a.toNat_lt
  have hnat := Commonware.Proofs.PagedRead.nat_div_ceil a.toNat b.toNat hpos
  have hq : ((a.toNat : Int) + (b.toNat : Int) - 1) / (b.toNat : Int) =
      ((Commonware.Proofs.PagedScan.dceil a.toNat b.toNat : Nat) : Int) := by
    have h1 : ((a.toNat : Int) + (b.toNat : Int) - 1) = ((a.toNat + b.toNat - 1 : Nat) : Int) := by
      omega
    rw [h1, ← Int.natCast_ediv, hnat]
    rfl
  apply u64_ext
  unfold dceil
  rw [toInt_eq_toNat a, toInt_eq_toNat b, hq, toInt_ofInt_u64 (Int.natCast_nonneg _) (by omega),
    toInt_eq_toNat]
  have hm : (Commonware.Proofs.PagedScan.dceil a.toNat b.toNat).toUInt64.toNat =
      Commonware.Proofs.PagedScan.dceil a.toNat b.toNat := by
    simp only [Nat.toUInt64, UInt64.toNat_ofNat']
    omega
  rw [hm]

/-- `u64::div_ceil` with a nonzero divisor returns the quotient rounded up (std
`div_ceil`: "This function will panic if `rhs` is zero"). The operation has a body in the
Std models, so the field `div_ceil_eq` of `OpenLaws` is this theorem. -/
theorem div_ceil_eq (a b : U64) (hb : RInt.toInt b ≠ 0) :
    core.num.U64.div_ceil a b = pure (dceil a b) := by
  have hbn : b.toNat ≠ 0 := fun h => hb (by rw [toInt_eq_toNat, h]; rfl)
  rw [Commonware.Proofs.PagedScan.u64_div_ceil_eq a b hbn, dceil_eq a b hb]

/-- The saturating product of the Std model is the saturating product of the walk. -/
theorem smul_eq (a b : U64) :
    (if a.toNat * b.toNat < 2 ^ 64 then a * b else 18446744073709551615) = smul a b := by
  apply u64_ext
  have hprod : RInt.toInt a * RInt.toInt b = ((a.toNat * b.toNat : Nat) : Int) := by
    rw [toInt_eq_toNat, toInt_eq_toNat]
    exact (Int.natCast_mul _ _).symm
  have hm : (a * b).toNat = (a.toNat * b.toNat) % 2 ^ 64 := UInt64.toNat_mul a b
  unfold smul
  rw [hprod]
  generalize a.toNat * b.toNat = k at hm ⊢
  split
  · rename_i hk
    rw [toInt_eq_toNat, hm, Nat.mod_eq_of_lt hk, toInt_ofInt_u64 (by omega) (by omega)]
    omega
  · rw [toInt_ofInt_u64 (by omega) (by omega)]
    show ((18446744073709551615 : Nat) : Int) = _
    omega

/-- `u64::saturating_mul`: "Saturating integer multiplication." -/
theorem sat_mul_eq (a b : U64) : core.num.U64.saturating_mul a b = pure (smul a b) := by
  rw [core.num.U64.saturating_mul_eq, smul_eq]

/-! ## The page cache handle

`CacheRef` is a generated structure (cache.rs). Its clone and its page size are generated
functions, so the two facts the walk uses are equations by computation.
-/

/-- `CacheRef::clone` copies the handle. -/
theorem clone_cache_eq (c : Cache) : core.clone.Clone.clone c = pure c := rfl

/-- `CacheRef::page_size` reads the field. -/
theorem page_size_eq (c : Cache) :
    commonware_runtime.utils.buffer.paged.cache.CacheRef.page_size' c = pure c.page_size := rfl

/-- Every page cache handle has a page size that is not zero: `NonZero` carries the proof. The
walk of `Recovery::open` also takes it as a premise on the handle of its configuration
(`OpenReady.page`), which this discharges. -/
theorem page_size_ne_zero (c : Cache) :
    ∃ p, commonware_runtime.utils.buffer.paged.cache.CacheRef.page_size' c = pure p ∧
      RInt.toInt p.val ≠ 0 := by
  refine ⟨c.page_size, page_size_eq c, fun h => c.page_size.ne ?_⟩
  exact RInt.toInt_inj.mp (h.trans (by decide))

section laws

variable [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [core.marker.Destruct E] [dB : core.marker.Destruct (commonware_runtime.Storage.Blob E)]

/--
What the recovery path of `Recovery::open` assumes of the operations it calls, for a step
relation `L`, guards `G` and the blob partitions `BlobPart` of the journal. The walk at
the model storage, `R3Open.open_walk`, proves what it needs at the generated code.
-/
structure OpenLaws (L : World → World → Prop) (G : Guards E) (BlobPart : String → Prop)
    (ops : OpenOps E) : Prop where
  /-- `Storage::scan` of a blob partition of the journal lists its blobs. A `Vec` of names
  holds fewer than `2^59` of them (24 bytes each, `isize::MAX` bytes at most). -/
  scan_spec : ∀ (ctx : E) (name : String) (w : World), BlobPart name →
    wp (do let f ← ops.scan ctx name; Future.await f)
      (stepPost L w fun r w' => ∀ names, r = .Ok names →
        names.size < 2 ^ 59 ∧ ∀ nm ∈ names, G.listed name nm w') w
  /-- `Storage::open` of a listed blob of a blob partition, under the key its index encodes
  to. The blob exists, so the open creates nothing. -/
  open_blob_spec : ∀ (ctx : E) (name : String) (nm : Array U8) (w : World), BlobPart name →
    G.listed name nm w → nm.size = 8 →
    wp (do let f ← ops.openBlob ctx name (blobKey (nameIndex nm)); Future.await f)
      (stepPost L w fun r _ => ∀ h sz, r = .Ok (h, sz) → G.blob h (nameIndex nm)) w
  /-- `Writer::<Recovering>::open` on a blob handle (paged writer.rs). -/
  writer_open_spec : ∀ (h : SBlob E) (b size : U64) (wb : Usize) (cache : Cache) (w : World),
    G.blob h b →
    wp (do let f ← ops.writerOpen h size wb cache; Future.await f)
      (stepPost L w fun r _ => ∀ wr, r = .Ok wr → G.writer wr b) w
  /-- `Writer::recoverable_prefix_len_at_most` (paged writer.rs) reads and validates pages of
  the blob from `proven` up to `limit`. -/
  scan_prefix_spec : ∀ (wr : Wr E) (b proven limit : U64) (buf : NzUsize) (opts : ROpts)
    (w : World), G.writer wr b →
    wp (do let f ← ops.scanPrefix wr proven limit buf opts; Future.await f)
      (stepPost L w fun r w' => ∀ n, r = .Ok n → G.scanned wr b proven limit n w') w
  /-- `Writer::<Recovering>::truncate` (paged writer.rs) to a length between the scanned
  start and the length the scan just returned, other than the current size. -/
  truncate_spec : ∀ (wr : Wr E) (b proven limit n bytes : U64) (w : World), G.writer wr b →
    G.scanned wr b proven limit n w → RInt.toInt proven ≤ RInt.toInt bytes →
    RInt.toInt bytes ≤ RInt.toInt n → bytes ≠ szOf wr →
    wp (do let f ← ops.truncate wr bytes; Future.await f)
      (stepPost L w fun r _ => ∀ wr', r = .Ok wr' → G.writer wr' b) w
  /-- The buffer end of a writer that open or truncate returned fits a `u64`. -/
  writer_sized : ∀ (wr : Wr E) (b : U64), G.writer wr b → SizeOk wr
  /-- No step removes a listed blob. -/
  listed_keep : ∀ (p : String) (nm : Array U8) (w w' : World), L w w' → G.listed p nm w →
    G.listed p nm w'
  /-- A destructor writes nothing. `Blob` (runtime lib.rs:924-926): "When a blob is dropped,
  any unsynced changes may be discarded. Dropping does not synchronize the blob." The law is
  for the types and instances of `DropOf`. -/
  drop_spec : ∀ {T : Type} {inst : core.marker.Destruct T} (x : T) (w : World),
    DropOf E T inst → wp (@OpenOps.drop E _ ops T inst x) (stepPost L w fun _ _ => True) w


omit [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] in
/-- `OpenLaws` holds for the operations that do nothing, for every reflexive step relation,
the guards `Guards.all` and every set of partition names. So the laws are consistent. This
says nothing about the real operations. -/
theorem openLaws_satisfiable (L : World → World → Prop) (hL : ∀ w, L w w)
    (BlobPart : String → Prop) : OpenLaws L (Guards.all E) BlobPart (idleOps E) where
  scan_spec _ _ w _ := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨hL w, fun _ he => nomatch he⟩
  open_blob_spec _ _ _ w _ _ _ := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨hL w, fun _ _ he => nomatch he⟩
  writer_open_spec _ _ _ _ _ w _ := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨hL w, fun _ he => nomatch he⟩
  scan_prefix_spec _ _ _ _ _ _ w _ := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨hL w, fun _ he => nomatch he⟩
  truncate_spec _ _ _ _ _ _ w _ _ _ _ _ := by
    show wp (pure _) _ w
    rw [wp_pure]
    exact ⟨hL w, fun _ he => nomatch he⟩
  writer_sized _ _ h := h
  listed_keep _ _ _ _ _ h := h
  drop_spec _ w _ := by
    show wp (pure ()) _ w
    rw [wp_pure]
    exact ⟨hL w, trivial⟩

variable {L : World → World → Prop} {G : Guards E} {BlobPart : String → Prop}

/-- A destructor in front of a continuation, under a predicate that steps of `L` keep. -/
theorem drop_then (R : OpenLaws L G BlobPart (openOps E)) {T α : Type}
    {inst : core.marker.Destruct T} (x : T) (hd : DropOf E T inst) (k : Unit → M α)
    (Q : Post α) {P : World → Prop} (hP : ∀ w₂ w₃, P w₂ → L w₂ w₃ → P w₃) {w : World}
    (hw : P w) (hcrash : ∀ w', P w' → Q.crash w') (hk : ∀ w', P w' → wp (k ()) Q w') :
    wp (@core.mem.drop_glue T inst x >>= k) Q w :=
  step_keep hP (R.drop_spec x w hd) hw k Q hcrash fun _ w' h _ => hk w' h

/-- A conditional destructor in front of a continuation. -/
theorem drop_if_then (R : OpenLaws L G BlobPart (openOps E)) {T α : Type}
    {inst : core.marker.Destruct T} (flag : Bool) (x : T) (hd : DropOf E T inst)
    (k : Unit → M α) (Q : Post α) {P : World → Prop} (hP : ∀ w₂ w₃, P w₂ → L w₂ w₃ → P w₃)
    {w : World} (hw : P w) (hcrash : ∀ w', P w' → Q.crash w')
    (hk : ∀ w', P w' → wp (k ()) Q w') :
    wp (@core.mem.drop_glue_if T inst flag x >>= k) Q w := by
  unfold core.mem.drop_glue_if
  cases flag with
  | true => exact drop_then R x hd k Q hP hw hcrash hk
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, pure_bind]
    exact hk w hw

end laws

/-! ## Computations made of steps -/

/--
`m` is made of steps of `L`: it does not panic and does not diverge, every world predicate
that steps of `L` keep holds in the world it returns or dies in, and `ok` holds of a normal
return. This is the crash shape of DESIGN.md section 7 for a computation of several steps.
-/
def Steps {α : Type} (L : World → World → Prop) (m : M α) (w : World)
    (ok : α → World → Prop) : Prop :=
  ∀ (P : World → Prop), (∀ w₂ w₃, P w₂ → L w₂ w₃ → P w₃) → P w →
    wp m { ok := fun a w' => P w' ∧ ok a w', crash := fun w' => P w' } w

variable {α β : Type} {L : World → World → Prop}

/-- One specified step is a computation of steps. -/
theorem Steps.of_step {m : M α} {w : World} {ok : α → World → Prop}
    (h : wp m (stepPost L w ok) w) : Steps L m w ok := by
  intro P hP hw
  refine wp_mono h ?_ False.elim ?_ False.elim
  · rintro a w' ⟨hl, ha⟩
    exact ⟨hP w w' hw hl, ha⟩
  · intro w' hl
    exact hP w w' hw hl

/-- A computation of steps in front of a continuation, under a kept predicate. -/
theorem Steps.keep {m : M α} {w : World} {ok : α → World → Prop} (h : Steps L m w ok)
    {P : World → Prop} (hP : ∀ w₂ w₃, P w₂ → L w₂ w₃ → P w₃) (hw : P w) (k : α → M β)
    (Q : Post β) (hcrash : ∀ w', P w' → Q.crash w')
    (hk : ∀ a w', P w' → ok a w' → wp (k a) Q w') : wp (m >>= k) Q w := by
  rw [wp_bind]
  refine wp_mono (h P hP hw) ?_ False.elim ?_ False.elim
  · rintro a w' ⟨hp, ha⟩
    exact hk a w' hp ha
  · intro w' hp
    exact hcrash w' hp

/-- A weaker result predicate. -/
theorem Steps.mono {m : M α} {w : World} {ok ok' : α → World → Prop} (h : Steps L m w ok)
    (hok : ∀ a w', ok a w' → ok' a w') : Steps L m w ok' := by
  intro P hP hw
  refine wp_mono (h P hP hw) ?_ id (fun _ => id) id
  rintro a w' ⟨hp, ha⟩
  exact ⟨hp, hok a w' ha⟩

/-- A return is a computation of no step. -/
theorem Steps.pure (a : α) {w : World} {ok : α → World → Prop} (h : ok a w) :
    Steps L (pure a) w ok := by
  intro P _ hw
  rw [wp_pure]
  exact ⟨hw, h⟩

end Commonware.Proofs.FixedJournal.Recover

