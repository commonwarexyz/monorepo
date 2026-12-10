import Commonware.LawProof.Ext
import Commonware.Std.FormatterLaws
import Commonware.LawProof.Format
import Commonware.Core.RawCounterexamples

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The descriptor word of a block of `n` bytes at alignment 1 without a tail. -/
def descWord (n : Nat) : Nat := n * 2 ^ 24 + 1

theorem tail_field_zero : Format.tail_field F64 ⟨0⟩ = pure (some 0) := by
  unfold Format.tail_field
  simp only [tail_shift_eq, pure_bind, massert, U64.shr, U64.shl, RInt.shr, RInt.shl,
    toInt_u64, toInt_u32, Usize.toU64, RInt.cast, toInt_usize]
  simp (config := { decide := true })
  rfl

theorem pack_small {n : Nat} (h0 : 0 < n) (hn : n < 2 ^ 40) :
    Format.pack F64 ⟨n, 1⟩ ⟨0⟩ = pure (some (UInt64.ofNat (descWord n))) := by
  unfold Format.pack
  simp only [size_shift_eq, tail_field_zero, pure_bind, massert, U64.shr, U64.shl, RInt.shr,
    RInt.shl, toInt_u64, toInt_u32, Usize.toU64, U32.toU64, RInt.cast, toInt_usize,
    Layout.sizeU, Layout.alignU, core.num.Usize.trailing_zeros]
  simp (config := { decide := true })
  have e1 : ((n : Int) % 18446744073709551616) = ((n : Nat) : Int) := by omega
  have e2 : n % 2 ^ 64 = n := Nat.mod_eq_of_lt (by omega)
  have e3 : n / 1099511627776 = 0 := Nat.div_eq_of_lt (by omega)
  have e4 : Std.trailingZeros64 1 = 0 := by decide
  have e5 : ((n * 16777216 : Nat) : Int) = (n : Int) * 16777216 := by omega
  have e6 : ((n : Int) / 1099511627776) = 0 := by omega
  have hne : UInt64.ofNat n ≠ 0 := by
    intro h
    have := congrArg UInt64.toNat h
    rw [UInt64.toNat_ofNat', e2] at this
    simp at this
    omega
  simp only [e1, ofInt_u64, UInt64.toNat_ofNat', e2, e4, e6, hne, ← e5]
  simp (config := { decide := true })
  congr 2
  apply UInt64.toNat_inj.mp
  have z : UInt64.toNat (RInt.ofInt (↑(UInt64.toNat (RInt.ofInt 0 : UInt64)) * 2) : UInt64) = 0 :=
    rfl
  have h7 : 2 ^ 24 * n + 1 = 2 ^ 24 * n ||| 1 := Nat.two_pow_add_eq_or_of_lt (by decide) n
  have h8 : n * 16777216 % 2 ^ 64 = 2 ^ 24 * n := by
    rw [Nat.mod_eq_of_lt (by omega)]; omega
  have h9 : descWord n % 2 ^ 64 = 2 ^ 24 * n + 1 := by
    unfold descWord; rw [Nat.mod_eq_of_lt (by omega)]; omega
  simp only [U64.or, UInt64.toNat_or, UInt64.toNat_mul, UInt64.toNat_ofNat', z, e2,
    show UInt64.toNat 16777216 = 16777216 from rfl, show (Usize.val 1).toNat = 1 from rfl, h8, h9,
    Nat.or_zero]
  exact h7.symm

theorem pack_large {n : Nat} (hn : 2 ^ 40 ≤ n) (hn' : n < 2 ^ 64) :
    Format.pack F64 ⟨n, 1⟩ ⟨0⟩ = pure none := by
  unfold Format.pack
  simp only [size_shift_eq, tail_field_zero, pure_bind, massert, U64.shr, U64.shl, RInt.shr,
    RInt.shl, toInt_u64, toInt_u32, Usize.toU64, U32.toU64, RInt.cast, toInt_usize,
    Layout.sizeU, Layout.alignU, core.num.Usize.trailing_zeros]
  simp (config := { decide := true })
  have e1 : ((n : Int) % 18446744073709551616) = ((n : Nat) : Int) := by omega
  have e2 : n % 2 ^ 64 = n := Nat.mod_eq_of_lt hn'
  have e6 : ((n : Int) / 1099511627776) = ((n / 1099511627776 : Nat) : Int) := by omega
  have hne : UInt64.ofNat n ≠ 0 := by
    intro h
    have := congrArg UInt64.toNat h
    rw [UInt64.toNat_ofNat', e2] at this
    simp at this
    omega
  have hne' : UInt64.ofNat (n / 1099511627776) ≠ 0 := by
    intro h
    have := congrArg UInt64.toNat h
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega)] at this
    simp at this
    omega
  simp only [e1, ofInt_u64, UInt64.toNat_ofNat', e2, e6, hne, hne']
  exact fun _ h => h.elim

/-- `Descriptor::new` of `n` bytes at alignment 1 without a tail, for a size the 40 bits of
`FORMAT_64` hold. -/
theorem desc_new_small {n : Nat} (h0 : 0 < n) (hn : n < 2 ^ 40) :
    Descriptor.new ⟨n, 1⟩ ⟨0⟩ = pure (some ⟨⟨UInt64.ofNat (descWord n)⟩⟩) := by
  unfold Descriptor.new FORMAT FORMAT_64
  simp only [pure_bind]
  rw [show (Format.mk (6 : U32) 17 40) = F64 from rfl, pack_small h0 hn]
  simp only [pure_bind, U64.toUsize, RInt.cast, toInt_u64]
  congr 3
  show (⟨RInt.ofInt ((UInt64.toNat (UInt64.ofNat (descWord n)) : Nat) : Int)⟩ : Usize) = _
  rw [ofInt_u64, UInt64.ofNat_toNat]

/-- `Descriptor::new` of a size from `2 ^ 40`: no descriptor. -/
theorem desc_new_large {n : Nat} (hn : 2 ^ 40 ≤ n) (hn' : n < 2 ^ 64) :
    Descriptor.new ⟨n, 1⟩ ⟨0⟩ = pure none := by
  unfold Descriptor.new FORMAT FORMAT_64
  simp only [pure_bind]
  rw [show (Format.mk (6 : U32) 17 40) = F64 from rfl, pack_large hn hn']
  simp only [pure_bind]

theorem unpack_descWord (n : Nat) : unpack64 (descWord n) = ⟨n, 1, 0⟩ := by
  unfold unpack64 descWord
  have h1 : (n * 2 ^ 24 + 1) / 2 ^ 24 = n := by omega
  have h2 : (n * 2 ^ 24 + 1) / 2 % 2 ^ 6 = 0 := by omega
  have h3 : (n * 2 ^ 24 + 1) / 2 ^ 7 % 2 ^ 17 = 0 := by omega
  rw [h1, h2, h3]

/-! ## Stepping the allocation -/

/-- The block `alloc(l)` makes at the drawn placement `k`: never written, or zero for
`alloc_zeroed`. -/
def newBlock (l : Layout) (k : Nat) (z : Bool) : Alloc :=
  { base := place l k, layout := l, live := true, writable := true, heap := true,
    content := .bytes (List.replicate l.size (if z then some 0 else none)) }

/-- The world after `alloc(l)`: the oracle drew a placement and a new cell holds the block. -/
def allocW (w : World) (l : Layout) (z : Bool) : World :=
  w.draw.2.addCell ⟨Cell.enc (newBlock l w.draw.1 z), .free⟩

/-- The pointer `alloc(l)` returns: the first byte of the new cell. -/
def allocP (w : World) (l : Layout) : Ptr := .into w.cells.length (place l w.draw.1) l.size 0

theorem wp_alloc {l : Layout} (hv : l.valid = true) (hs : 0 < l.size) (z : Bool)
    (Q : Post Ptr) (w : World) : wp (Raw.alloc l z) Q w = Q.ok (allocP w l) (allocW w l z) := by
  unfold Raw.alloc Raw.fresh
  have : (l.valid && decide (0 < l.size)) = true := by simp [hv, hs]
  simp only [this, ↓reduceIte, wp_bind, wp_draw, Post.bind_ok, wp_newCell, wp_pure]
  rfl

theorem layout_valid_one {n : Nat} (hn : n < 2 ^ 63) : (Layout.mk n 1).valid = true := by
  unfold Layout.valid
  simp only [isizeMax]
  simp (config := { decide := true })
  omega

theorem fromSizeAlign_one {n : Nat} (hn : n < 2 ^ 63) :
    Layout.fromSizeAlign n 1 = .Ok ⟨n, 1⟩ := by
  unfold Layout.fromSizeAlign
  simp only [layout_valid_one hn, ↓reduceIte]

theorem place_pos {l : Layout} (hv : l.valid = true) (hs : 0 < l.size) (k : Nat) :
    0 < place l k := (Counterexamples.place_bounds hv hs k).1

theorem descWord_lt {n : Nat} (hn : n < 2 ^ 40) : descWord n < 2 ^ 64 := by
  unfold descWord; omega

theorem wp_native_desc (base : Ptr) {n : Nat} (h0 : 0 < n) (hn : n < 2 ^ 40) (Q : Post Owner)
    (w : World) : wp (Owner.native base ⟨n, 1⟩) Q w = Q.ok ⟨.addr (descWord n)⟩ w := by
  unfold Owner.native
  dsimp only
  rw [show (0 : Usize) = ⟨0⟩ from rfl, desc_new_small h0 hn]
  simp only [wp_bind, wp_pure, Post.bind_ok, core.option.Option.map_or_else_eq]
  show wp (Owner.From_commonware_runtime_iobuf_owner_Descriptor.«from» _) Q w = _
  unfold Owner.From_commonware_runtime_iobuf_owner_Descriptor.«from»
  simp only [wp_bind, wp_pure, Post.bind_ok]
  rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (descWord_lt hn)]

theorem nonNull_allocP {l : Layout} (hv : l.valid = true) (hs : 0 < l.size) (w : World) :
    (allocP w l).nonNull? = some (allocP w l) := by
  unfold Ptr.nonNull? Ptr.isNull Ptr.address allocP
  have := place_pos hv hs w.draw.1
  have h1 : (place l w.draw.1 + 0 == 0) = false := by simp; omega
  simp only [h1, Bool.false_eq_true, ↓reduceIte]

theorem wp_allocate_desc {cap : Usize} {z : Bool} (h0 : 0 < cap.val.toNat)
    (hn : cap.val.toNat < 2 ^ 40) (Q : Post (Ptr × Owner)) (w : World) :
    wp (Owner.allocate cap 1 z) Q w =
      Q.ok (allocP w ⟨cap.val.toNat, 1⟩, ⟨.addr (descWord cap.val.toNat)⟩)
        (allocW w ⟨cap.val.toNat, 1⟩ z) := by
  have hv := layout_valid_one (n := cap.val.toNat) (by omega)
  unfold Owner.allocate
  have hgt : Usize.gt cap 0 = true := by
    simp only [Usize.gt, RInt.gt, toInt_usize, decide_eq_true_eq]
    exact_mod_cast h0
  simp only [hgt, ↓reduceIte, wp_bind, wp_pure, Post.bind_ok, show (Usize.val 1).toNat = 1 from rfl,
    fromSizeAlign_one (n := cap.val.toNat) (by omega), core.result.Result.expect_eq]
  cases z <;>
  simp only [Bool.false_eq_true, ite_false, ite_true, wp_bind, wp_alloc hv h0, Post.bind_ok,
    wp_pure, nonNull_allocP hv h0, core.option.Option.unwrap_or_else_plain, wp_native_desc _ h0 hn]

theorem branch_some {T : Type} (v : T) :
    core.ops.try_trait.Try.branch (Self := Option T) (some v) = pure (.Continue v) := rfl

theorem branch_none {T : Type} :
    core.ops.try_trait.Try.branch (Self := Option T) none = pure (.Break none) := rfl

theorem usize_ne_zero {n : Usize} (h0 : 0 < n.val.toNat) : (n == 0) = false := by
  cases h : n == 0 with
  | false => rfl
  | true =>
    have : n = 0 := by simpa using h
    subst this
    exact absurd h0 (by decide)

/-- The `IoBufMut` that `with_capacity(n)` and `zeroed(n)` return for a size a descriptor
holds: the new block, `len` readable bytes, capacity `n`, the descriptor word. -/
def descMut (w : World) (n len : Usize) : IoBufMut :=
  ⟨allocP w ⟨n.val.toNat, 1⟩, len, n, ⟨.addr (descWord n.val.toNat)⟩⟩

theorem wp_with_capacity_desc {n : Usize} (h0 : 0 < n.val.toNat) (hn : n.val.toNat < 2 ^ 40)
    (Q : Post IoBufMut) (w : World) :
    wp (IoBufMut.with_capacity n) Q w = Q.ok (descMut w n 0) (allocW w ⟨n.val.toNat, 1⟩ false) := by
  unfold IoBufMut.with_capacity IoBufMut.with_alignment IoBufMut.try_with_alignment
  simp only [core.num.nonzero.NonZero_Usize.MIN_eq, wp_bind, wp_pure, Post.bind_ok,
    usize_ne_zero h0, Bool.false_eq_true, ↓reduceIte, core.num.nonzero.NonZero.get_eq,
    show (Usize.val 1).toNat = 1 from rfl, fromSizeAlign_one (n := n.val.toNat) (by omega),
    core.result.Result.ok_eq_drop, branch_some, wp_allocate_desc h0 hn,
    core.option.Option.expect_eq]
  rfl

/-! ## The record path: a size a descriptor cannot hold -/

/-- The record `Owner::native` makes for the block at `base`: count cell `c`, native storage. -/
def nativeRec (c : Nat) (base : Ptr) (l : Layout) : Record := ⟨⟨c⟩, .Native base l⟩

/-- The boxed record `Box::new` places at the drawn placement `k`. -/
def recBox (k c : Nat) (base : Ptr) (l : Layout) : Alloc where
  base := place ⟨40, 8⟩ k
  layout := ⟨40, 8⟩
  live := true
  writable := true
  heap := true
  content := .typed recordTag (some (Cell.enc (nativeRec c base l)))

/-- The world after `Owner::native(base, l)` takes the record path: a count cell that holds 1,
then the boxed record at a drawn placement. -/
def nativeRecW (w : World) (base : Ptr) (l : Layout) : World :=
  (w.addCell ⟨Cell.enc (1 : Usize), .free⟩).draw.2.addCell
    ⟨Cell.enc (recBox (w.addCell ⟨Cell.enc (1 : Usize), .free⟩).draw.1 w.cells.length base l),
      .free⟩

/-- The record word `Owner::native` returns on the record path. -/
def nativeRecP (w : World) : Ptr :=
  .into (w.addCell ⟨Cell.enc (1 : Usize), .free⟩).cells.length
    (place ⟨40, 8⟩ (w.addCell ⟨Cell.enc (1 : Usize), .free⟩).draw.1) 40 0

/-- A call whose `wp` at `w` is one ok outcome for every post does not panic there. -/
theorem result_ne_panic_of_ok {α : Type} {m : M α} {w w' : World} {a : α}
    (h : ∀ Q : Post α, wp m Q w = Q.ok a w') : m.result w ≠ .panic := fun e => by
  have hb := h ⟨fun _ _ => False, True, fun _ => False, False⟩
  unfold wp at hb
  rw [e] at hb
  exact cast hb trivial

/-- A call whose `wp` at `w` is one ok outcome for every post does not panic there, so the
cleanups of its unwind edge never run. -/
theorem wp_unwinding_of_ok {α : Type} {cs : List (M Unit)} {m : M α} {w w' : World} {a : α}
    (h : ∀ Q : Post α, wp m Q w = Q.ok a w') (Q : Post α) :
    wp (M.unwinding cs m) Q w = Q.ok a w' := by
  have hne := result_ne_panic_of_ok h
  unfold wp at h ⊢
  rw [M.result_unwinding cs m w hne]
  exact h Q

/-- Native storage has no drop glue: the release of its record frees the block. So the drop of
the storage on an unwind edge of `Owner::with_refs` does nothing. -/
theorem drop_glue_native (b : Ptr) (l : Layout) :
    core.marker.Destruct.drop_glue (self := Storage.instDestruct) (Storage.Native b l) =
      (pure () : M Unit) := rfl

theorem wp_native_rec (base : Ptr) {n : Nat} (hn : 2 ^ 40 ≤ n) (hn' : n < 2 ^ 64)
    (Q : Post Owner) (w : World) :
    wp (Owner.native base ⟨n, 1⟩) Q w = Q.ok ⟨nativeRecP w⟩ (nativeRecW w base ⟨n, 1⟩) := by
  unfold Owner.native
  dsimp only
  rw [show (0 : Usize) = ⟨0⟩ from rfl, desc_new_large hn hn']
  simp only [wp_bind, wp_pure, Post.bind_ok, core.option.Option.map_or_else_eq]
  unfold Owner.native.closure_0 native_record Owner.new Owner.with_refs
  simp only [wp_bind, core.sync.atomic.Atomic_Usize.new_eq, core.mem.drop_glue_if, ↓reduceIte,
    Bool.false_eq_true, core.mem.drop_glue, drop_glue_native, M.unwinding_cons_pure,
    M.unwinding_nil]
  unfold Commonware.Sync.Atomic.new alloc.boxed.Box_Global.new Raw.boxIntoRaw Raw.fresh
  simp only [wp_bind, wp_pure, Post.bind_ok, wp_newCell, wp_draw,
    show ((⟨40, 8⟩ : Layout).valid = true) = True from by decide,
    show ((⟨40, 8⟩ : Layout).size = 0) = False from by decide, ↓reduceIte]
  rfl

theorem wp_allocate_rec {cap : Usize} {z : Bool} (hn : 2 ^ 40 ≤ cap.val.toNat)
    (hn' : cap.val.toNat < 2 ^ 63) (Q : Post (Ptr × Owner)) (w : World) :
    wp (Owner.allocate cap 1 z) Q w =
      Q.ok (allocP w ⟨cap.val.toNat, 1⟩, ⟨nativeRecP (allocW w ⟨cap.val.toNat, 1⟩ z)⟩)
        (nativeRecW (allocW w ⟨cap.val.toNat, 1⟩ z) (allocP w ⟨cap.val.toNat, 1⟩)
          ⟨cap.val.toNat, 1⟩) := by
  have h0 : 0 < cap.val.toNat := by omega
  have hv := layout_valid_one hn'
  unfold Owner.allocate
  have hgt : Usize.gt cap 0 = true := by
    simp only [Usize.gt, RInt.gt, toInt_usize, decide_eq_true_eq]
    exact_mod_cast h0
  simp only [hgt, ↓reduceIte, wp_bind, wp_pure, Post.bind_ok,
    show (Usize.val 1).toNat = 1 from rfl, fromSizeAlign_one hn', core.result.Result.expect_eq]
  cases z <;>
  simp only [Bool.false_eq_true, ite_false, ite_true, wp_bind, wp_alloc hv h0, Post.bind_ok,
    wp_pure, nonNull_allocP hv h0, core.option.Option.unwrap_or_else_plain,
    wp_native_rec _ hn (by omega)]

theorem fromSizeAlign_big {n : Nat} (hn : 2 ^ 63 ≤ n) :
    ∃ e, Layout.fromSizeAlign n 1 = .Err e := by
  unfold Layout.fromSizeAlign
  have : (Layout.mk n 1).valid = false := by
    unfold Layout.valid
    simp only [isizeMax]
    simp (config := { decide := true })
    omega
  simp only [this, Bool.false_eq_true, ↓reduceIte]
  exact ⟨{}, trivial⟩

theorem wp_allocate_big {cap : Usize} {z : Bool} (hn : 2 ^ 63 ≤ cap.val.toNat)
    (Q : Post (Ptr × Owner)) (w : World) : wp (Owner.allocate cap 1 z) Q w = Q.panic := by
  have h0 : 0 < cap.val.toNat := by omega
  obtain ⟨e, he⟩ := fromSizeAlign_big hn
  unfold Owner.allocate
  have hgt : Usize.gt cap 0 = true := by
    simp only [Usize.gt, RInt.gt, toInt_usize, decide_eq_true_eq]
    exact_mod_cast h0
  simp only [hgt, ↓reduceIte, wp_bind, wp_pure, Post.bind_ok,
    show (Usize.val 1).toNat = 1 from rfl, he, core.result.Result.expect_eq,
    Commonware.Raw.LayoutError.unwrapFailed_eq, wp_panic, Post.bind_panic]

/-- The `IoBufMut` of the record path: the new block, `len` readable bytes, capacity `n`, the
word of the new record. -/
def recMut (w : World) (n len : Usize) (z : Bool) : IoBufMut :=
  ⟨allocP w ⟨n.val.toNat, 1⟩, len, n, ⟨nativeRecP (allocW w ⟨n.val.toNat, 1⟩ z)⟩⟩

/-- The world of the record path. -/
def recW (w : World) (n : Nat) (z : Bool) : World :=
  nativeRecW (allocW w ⟨n, 1⟩ z) (allocP w ⟨n, 1⟩) ⟨n, 1⟩

theorem wp_with_capacity_rec {n : Usize} (hn : 2 ^ 40 ≤ n.val.toNat) (hn' : n.val.toNat < 2 ^ 63)
    (Q : Post IoBufMut) (w : World) :
    wp (IoBufMut.with_capacity n) Q w = Q.ok (recMut w n 0 false) (recW w n.val.toNat false) := by
  unfold IoBufMut.with_capacity IoBufMut.with_alignment IoBufMut.try_with_alignment
  simp only [core.num.nonzero.NonZero_Usize.MIN_eq, wp_bind, wp_pure, Post.bind_ok,
    usize_ne_zero (n := n) (by omega), Bool.false_eq_true, ↓reduceIte,
    core.num.nonzero.NonZero.get_eq, show (Usize.val 1).toNat = 1 from rfl, fromSizeAlign_one hn',
    core.result.Result.ok_eq_drop, branch_some, wp_allocate_rec hn hn',
    core.option.Option.expect_eq]
  rfl

theorem wp_with_capacity_big {n : Usize} (hn : 2 ^ 63 ≤ n.val.toNat) (Q : Post IoBufMut)
    (w : World) : wp (IoBufMut.with_capacity n) Q w = Q.panic := by
  obtain ⟨e, he⟩ := fromSizeAlign_big hn
  unfold IoBufMut.with_capacity IoBufMut.with_alignment IoBufMut.try_with_alignment
  simp only [core.num.nonzero.NonZero_Usize.MIN_eq, wp_bind, wp_pure, Post.bind_ok,
    usize_ne_zero (n := n) (by omega), Bool.false_eq_true, ↓reduceIte,
    core.num.nonzero.NonZero.get_eq, show (Usize.val 1).toNat = 1 from rfl, he,
    Commonware.Raw.LayoutError.ok_err, branch_none, core.option.Option.expect_eq]
  show wp (pure (none : Option IoBufMut)) _ w = _
  simp only [wp_pure, Post.bind_ok, wp_panic]

theorem wp_with_capacity_zero {n : Usize} (h0 : n.val.toNat = 0) (Q : Post IoBufMut)
    (w : World) :
    wp (IoBufMut.with_capacity n) Q w = Q.ok ⟨Ptr.dangling 1, 0, 0, ⟨Ptr.null⟩⟩ w := by
  have hz : n = 0 := by
    cases n with | mk v => congr; exact UInt64.toNat_inj.mp (by rw [h0]; rfl)
  subst hz
  unfold IoBufMut.with_capacity IoBufMut.with_alignment IoBufMut.try_with_alignment
  simp only [core.num.nonzero.NonZero_Usize.MIN_eq, wp_bind, wp_pure, Post.bind_ok,
    show ((0 : Usize) == 0) = true from rfl, ↓reduceIte, wp_default_mut,
    core.option.Option.expect_eq]

theorem wp_zeroed_desc {n : Usize} (h0 : 0 < n.val.toNat) (hn : n.val.toNat < 2 ^ 40)
    (Q : Post IoBufMut) (w : World) :
    wp (IoBufMut.zeroed n) Q w = Q.ok (descMut w n n) (allocW w ⟨n.val.toNat, 1⟩ true) := by
  unfold IoBufMut.zeroed IoBufMut.zeroed_with_alignment
  simp only [core.num.nonzero.NonZero_Usize.MIN_eq, wp_bind, wp_pure, Post.bind_ok,
    usize_ne_zero h0, Bool.false_eq_true, ↓reduceIte, core.num.nonzero.NonZero.get_eq,
    wp_allocate_desc h0 hn]
  rfl

theorem wp_zeroed_rec {n : Usize} (hn : 2 ^ 40 ≤ n.val.toNat) (hn' : n.val.toNat < 2 ^ 63)
    (Q : Post IoBufMut) (w : World) :
    wp (IoBufMut.zeroed n) Q w = Q.ok (recMut w n n true) (recW w n.val.toNat true) := by
  unfold IoBufMut.zeroed IoBufMut.zeroed_with_alignment
  simp only [core.num.nonzero.NonZero_Usize.MIN_eq, wp_bind, wp_pure, Post.bind_ok,
    usize_ne_zero (n := n) (by omega), Bool.false_eq_true, ↓reduceIte,
    core.num.nonzero.NonZero.get_eq, wp_allocate_rec hn hn']
  rfl

theorem wp_zeroed_big {n : Usize} (hn : 2 ^ 63 ≤ n.val.toNat) (Q : Post IoBufMut) (w : World) :
    wp (IoBufMut.zeroed n) Q w = Q.panic := by
  unfold IoBufMut.zeroed IoBufMut.zeroed_with_alignment
  simp only [core.num.nonzero.NonZero_Usize.MIN_eq, wp_bind, wp_pure, Post.bind_ok,
    usize_ne_zero (n := n) (by omega), Bool.false_eq_true, ↓reduceIte,
    core.num.nonzero.NonZero.get_eq, wp_allocate_big hn, Post.bind_panic]

theorem wp_zeroed_zero {n : Usize} (h0 : n.val.toNat = 0) (Q : Post IoBufMut) (w : World) :
    wp (IoBufMut.zeroed n) Q w = Q.ok ⟨Ptr.dangling 1, 0, 0, ⟨Ptr.null⟩⟩ w := by
  have hz : n = 0 := by
    cases n with | mk v => congr; exact UInt64.toNat_inj.mp (by rw [h0]; rfl)
  subst hz
  unfold IoBufMut.zeroed IoBufMut.zeroed_with_alignment
  simp only [core.num.nonzero.NonZero_Usize.MIN_eq, wp_bind, wp_pure, Post.bind_ok,
    show ((0 : Usize) == 0) = true from rfl, ↓reduceIte, wp_default_mut]

end Commonware.LawProof
