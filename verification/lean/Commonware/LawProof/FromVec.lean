import Commonware.LawProof.BlockRec
import Commonware.LawProof.AsMut
import Commonware.LawProof.SetLen
import Commonware.LawProof.FreezeLaw
import Commonware.LawProof.Chunks
import Commonware.LawProof.WithinLaws
import Commonware.LawProof.VocabRely
import Commonware.LawProof.Frame

/-!
# `From<Vec<u8>> for IoBufs` over the generated code

`IoBufs::from(vec)` (bufs.rs) makes an `IoBuf` of the vector and wraps it as one chunk.
`IoBuf::from(vec)` (buf.rs) is `IoBufMut::from(vec)` and then `freeze`. `IoBufMut::from(vec)`
reads the vector's capacity, makes the empty buffer for a capacity of 0, and otherwise takes
over the vector's allocation (`Owner::adopt_vec`): a layout of `cap` bytes (`expect`), the
block (`Raw.adoptVec`) and its owner word (`Owner::native`: a descriptor below `2 ^ 40`
bytes, else a new record).

```text
 v.size            capacity read            IoBufs::from(v)
 below 2 ^ 63      v.size to isize::MAX     ok, one chunk that shows v (bufs_from_vec_of)
 2 ^ 63 to 2 ^ 64  v.size                   panic: no layout of that size
                                            (bufs_from_vec_false)
 2 ^ 64 and more   v.size mod 2 ^ 64        UB where that is above 0 and below v.size
                                            (bufs_from_vec_stays_false)
```

A Rust `Vec<u8>` holds at most `isize::MAX` bytes. The last two rows describe no Rust value: the
Lean `Vec` is an `Array` of any size. The laws `bufs_from_vec` and `bufs_from_vec_stays`
quantify over every `Array`, so they are false as stated. Their nearest true statements ask
`v.size < 2 ^ 63` and `v.size < 2 ^ 64`. `bufs_from_vec_within` and `bufs_from_vec_noIssue`
hold as stated: the walk accepts panics and UB.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner commonware_runtime.iobuf.bufs

/-! ## The capacity a byte vector reports -/

/-- The capacity `Vec::capacity` reports for a byte vector of `n` bytes, at the answer `d`. -/
abbrev capU8 (n d : Nat) : Nat := Commonware.Std.vecCapacity n 1 d

theorem capU8_bounds {n : Nat} (hn : n < 2 ^ 63) (d : Nat) :
    n ≤ capU8 n d ∧ capU8 n d < 2 ^ 63 := by
  have := Commonware.Std.vecCapacity_u8 n d (by omega)
  unfold capU8
  omega

theorem capU8_big {n : Nat} (hn : 2 ^ 63 - 1 ≤ n) (d : Nat) : capU8 n d = n := by
  unfold capU8 Commonware.Std.vecCapacity
  simp only [Nat.one_ne_zero, if_false, Nat.div_one]
  rw [if_pos hn]

/-- `Vec::capacity` of a byte vector: one draw. -/
theorem wp_capacity_u8 (v : Array U8) (Q : Post Usize) (w : World) :
    wp (alloc.vec.Vec.capacity (T := U8) (A := alloc.alloc.Global) v) Q w =
      Q.ok ⟨(capU8 v.size w.draw.1).toUInt64⟩ w.draw.2 := by
  rw [alloc.vec.Vec.capacity_eq]
  simp only [wp_bind, wp_draw, Post.bind_ok, wp_pure]
  rfl

theorem usize_toNat_of_lt {n : Nat} (h : n < 2 ^ 64) : (⟨n.toUInt64⟩ : Usize).val.toNat = n :=
  UInt64.toNat_ofNat_of_lt' h

/-! ## The panic from `2 ^ 63` bytes and the UB of a wrapped capacity -/

/-- `Owner::adopt_vec` with a capacity of `2 ^ 63` or more: no layout, `expect` panics. -/
theorem wp_adopt_vec_big {v : Array U8} {cap : Usize} (hc : 2 ^ 63 ≤ cap.val.toNat)
    (Q : Post (Ptr × Usize × Usize × Owner)) (w : World) :
    wp (Owner.adopt_vec v cap) Q w = Q.panic := by
  obtain ⟨e, he⟩ := fromSizeAlign_big hc
  have hgt : Usize.gt cap 0 = true := by
    simp only [Usize.gt, RInt.gt, toInt_usize, decide_eq_true_eq]
    have : (0 : Nat) < cap.val.toNat := by omega
    exact_mod_cast this
  unfold Owner.adopt_vec
  simp only [alloc.vec.Vec.len, wp_bind, wp_pure, Post.bind_ok, hgt, ↓reduceIte,
    Layout.arrayU8, he, core.result.Result.expect_eq, Commonware.Raw.LayoutError.unwrapFailed_eq,
    wp_panic, Post.bind_panic]

/-- `IoBufMut::from(vec)` of `2 ^ 63` bytes or more, below `2 ^ 64`: a panic. -/
theorem wp_mut_from_vec_big {v : Array U8} (hv : 2 ^ 63 ≤ v.size) (hv' : v.size < 2 ^ 64)
    (Q : Post IoBufMut) (w : World) :
    wp (IoBufMut.From_alloc_vec_Vec.«from» v) Q w = Q.panic := by
  have hc := capU8_big (n := v.size) (by omega) w.draw.1
  unfold IoBufMut.From_alloc_vec_Vec.«from»
  simp only [wp_bind, wp_capacity_u8, Post.bind_ok, hc]
  have hne : ((⟨v.size.toUInt64⟩ : Usize) == 0) = false :=
    usize_ne_zero (by rw [usize_toNat_of_lt hv']; omega)
  simp only [hne, Bool.false_eq_true, ↓reduceIte, wp_bind,
    wp_adopt_vec_big (show 2 ^ 63 ≤ (⟨v.size.toUInt64⟩ : Usize).val.toNat by
      rw [usize_toNat_of_lt hv']; exact hv), Post.bind_panic]

/-- `IoBufMut::from(vec)` of `2 ^ 64 + 1` bytes: the capacity read wraps to 1, below the length,
and taking over the allocation is UB. -/
theorem wp_mut_from_vec_wrap {v : Array U8} (hv : v.size = 2 ^ 64 + 1) (Q : Post IoBufMut)
    (w : World) : ¬ wp (IoBufMut.From_alloc_vec_Vec.«from» v) Q w := by
  have hc := capU8_big (n := v.size) (by omega) w.draw.1
  have h1 : (⟨v.size.toUInt64⟩ : Usize) = 1 := by rw [hv]; rfl
  unfold IoBufMut.From_alloc_vec_Vec.«from»
  simp only [wp_bind, wp_capacity_u8, Post.bind_ok, hc, h1]
  unfold Owner.adopt_vec
  simp only [show ((1 : Usize) == 0) = false from rfl, Bool.false_eq_true, ↓reduceIte,
    alloc.vec.Vec.len, wp_bind, wp_pure, Post.bind_ok, show Usize.gt 1 0 = true from rfl,
    Layout.arrayU8, show (Usize.val 1).toNat = 1 from rfl, fromSizeAlign_one (n := 1) (by decide),
    core.result.Result.expect_eq]
  unfold Raw.adoptVec
  have : ¬ (v.size ≤ 1) := by omega
  simp only [this, decide_false, Bool.false_and, Bool.false_eq_true, ↓reduceIte, wp_ub]
  simp

/-- `IoBufs::from(vec)` through `IoBuf::from`: the chunk of `IoBufMut::from(vec)` frozen. -/
theorem from_vec_eq (v : Array U8) :
    core.convert.From.«from» (Self := IoBufs) (T := alloc.vec.Vec U8 alloc.alloc.Global) v =
      ((IoBufMut.From_alloc_vec_Vec.«from» v >>= fun m => IoBufMut.freeze m)
        >>= fun b => IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from» b) := rfl

theorem wp_from_vec_big {v : Array U8} (hv : 2 ^ 63 ≤ v.size) (hv' : v.size < 2 ^ 64)
    (Q : Post IoBufs) (w : World) :
    wp (core.convert.From.«from» (Self := IoBufs) (T := alloc.vec.Vec U8 alloc.alloc.Global) v)
      Q w = Q.panic := by
  rw [from_vec_eq, wp_bind, wp_bind, wp_mut_from_vec_big hv hv']
  rfl

/--
`bufs_from_vec` of `Std/BufferLawsOps.lean` is false as stated. From the initial world, a
vector of `2 ^ 63` bytes, which the Lean `Vec` admits and Rust's does not, reports a capacity
of `2 ^ 63`, and `IoBufs::from` panics at its layout where the law promises a normal return.
The true form is `bufs_from_vec_of`.
-/
theorem bufs_from_vec_false :
    ¬ ∀ {w : World} {hs : List Handle} (v : alloc.vec.Vec U8 alloc.alloc.Global), Bufs w hs →
      wp (core.convert.From.«from» (Self := IoBufs) v)
        { ok := fun y w' => Bufs w' (.bufs y :: hs) ∧ view w' (.bufs y) = some v
            ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  intro h
  have := h (w := World.init []) (hs := []) (Array.replicate (2 ^ 63) (0 : U8)) (bufs_init [])
  rw [wp_from_vec_big (by simp) (by simp)] at this
  exact this

/--
`bufs_from_vec_stays` of `Std/BufferLawsGuar.lean` is false as stated. A vector of
`2 ^ 64 + 1` bytes, which no Rust `Vec` is, reports a capacity that wraps to 1, below its
length, and taking over its allocation is UB, which no postcondition accepts. The true form is
`bufs_from_vec_stays_of`.
-/
theorem bufs_from_vec_stays_false :
    ¬ ∀ (v : alloc.vec.Vec U8 alloc.alloc.Global) (w : World),
      wp (core.convert.From.«from» (Self := IoBufs) v) (staysPost (foot w []) w) w := by
  intro h
  have := h (Array.replicate (2 ^ 64 + 1) (0 : U8)) (World.init [])
  rw [from_vec_eq, wp_bind, wp_bind] at this
  exact wp_mut_from_vec_wrap (by simp) _ _ this

/-! ## Every effect is a buffer effect -/

within_lemma commonware_runtime.iobuf.owner.Owner.adopt_vec
within_lemma commonware_runtime.iobuf.buf.IoBufMut.From_alloc_vec_Vec.«from»
within_lemma (ownerDrops) commonware_runtime.iobuf.buf.IoBuf.From_alloc_vec_Vec.«from»
within_lemma (ownerDrops) commonware_runtime.iobuf.bufs.IoBufs.From_alloc_vec_Vec_U8_Global.«from»

/-- `bufs_from_vec_within` of `Std/BufferLawsAlways.lean`: every effect of `IoBufs::from(vec)`
is a buffer effect, for every vector. Premises: none. Outcomes: a statement about every effect
the call may perform, on every path, the panic and UB ones too. -/
theorem bufs_from_vec_within
    [OwnerDropsRun RawBytes.callerOwners] (v : alloc.vec.Vec U8 alloc.alloc.Global) :
    (core.convert.From.«from» (Self := IoBufs) v).Within BufEff :=
  IoBufs.From_alloc_vec_Vec_U8_Global.«from».within_buf v

/-- `bufs_from_vec_noIssue` of `Std/BufferLawsAlways.lean`: `IoBufs::from(vec)` issues no
storage request, for every vector. Premises: none. Outcomes: as `bufs_from_vec_within`. -/
theorem bufs_from_vec_noIssue
    [OwnerDropsRun RawBytes.callerOwners] (v : alloc.vec.Vec U8 alloc.alloc.Global) :
    (core.convert.From.«from» (Self := IoBufs) v).NoIssue :=
  noIssue_of_within (bufs_from_vec_within v)

/-! ## Taking over the allocation of a vector -/

/-- The bytes of the block `Owner::adopt_vec` takes over: those of `v`, then never written. -/
def adoptBytes (v : Array U8) (cap : Nat) : List (Option U8) :=
  storeAt (List.replicate cap none) (v.toList.map some) 0

/-- The cell `alloc` would add for a block of `cap` bytes in `w`. -/
def allocSlot (w : World) (cap : Nat) : CellSlot :=
  ⟨Cell.enc (newBlock ⟨cap, 1⟩ w.draw.1 false), .free⟩

/-- `u`, a world that extends the world of `alloc` for `cap` bytes, with the bytes of `v` in the
new block. -/
def adoptOf (u w : World) (v : Array U8) (cap : Nat) : World :=
  withBytes u w.cells.length (allocSlot w cap) (newBlock ⟨cap, 1⟩ w.draw.1 false)
    (adoptBytes v cap)

/-- The world after `Raw.adoptVec v cap`. -/
abbrev adoptW (w : World) (v : Array U8) (cap : Nat) : World :=
  adoptOf (allocW w ⟨cap, 1⟩ false) w v cap

/-- The world after `Raw.adoptVec v cap` and the record path of `Owner::native`. -/
abbrev adoptRecW (w : World) (v : Array U8) (cap : Nat) : World :=
  adoptOf (recW w cap false) w v cap

theorem adoptBytes_eq (v : Array U8) {cap : Nat} (hv : v.size ≤ cap) :
    adoptBytes v cap = v.toList.map some ++ List.replicate (cap - v.size) none := by
  simp [adoptBytes, storeAt, List.drop_replicate]

theorem wp_adoptVec {v : Array U8} {cap : Nat} (h0 : 0 < cap) (hv : v.size ≤ cap)
    (hc : cap < 2 ^ 63) (Q : Post Ptr) (w : World) :
    wp (Raw.adoptVec v cap) Q w = Q.ok (allocP w ⟨cap, 1⟩) (adoptW w v cap) := by
  unfold Raw.adoptVec Raw.fresh
  have h1 : (decide (v.size ≤ cap) && decide (cap ≤ isizeMax)) = true := by
    rw [Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq]
    exact ⟨hv, by unfold isizeMax; omega⟩
  have h2 : cap ≠ 0 := by omega
  simp only [h1, h2, ↓reduceIte, wp_bind, wp_draw, Post.bind_ok, wp_newCell, wp_pure]
  congr 1
  simp only [adoptW, adoptOf, withBytes, allocW, allocSlot, World.setCell, World.addCell,
    adoptBytes_eq v hv, newBlock]
  congr 1
  simp [World.draw]

theorem allocSlot_mem (w : World) (cap : Nat) :
    (allocW w ⟨cap, 1⟩ false).cells[w.cells.length]? = some (allocSlot w cap) := by
  simp [allocW, World.addCell, allocSlot, World.draw]

theorem nativeRecW_adoptOf (w : World) (v : Array U8) (cap : Nat) (base : Ptr) (l : Layout) :
    nativeRecW (adoptW w v cap) base l =
      adoptOf (nativeRecW (allocW w ⟨cap, 1⟩ false) base l) w v cap := by
  simp only [adoptW, adoptOf, withBytes, nativeRecW, World.setCell, World.addCell, World.draw,
    allocW]
  congr 1
  simp [List.set_append_left]

theorem nativeRecP_adoptW (w : World) (v : Array U8) (cap : Nat) :
    nativeRecP (adoptW w v cap) = nativeRecP (allocW w ⟨cap, 1⟩ false) := by
  simp [nativeRecP, adoptW, adoptOf, withBytes, World.setCell, World.addCell, World.draw, allocW]

theorem nonNullUnchecked_allocP {l : Layout} (hv : l.valid = true) (hs : 0 < l.size) (w : World) :
    Ptr.nonNullUnchecked (allocP w l) = pure (allocP w l) := by
  unfold Ptr.nonNullUnchecked Ptr.isNull Ptr.address allocP
  have := place_pos hv hs w.draw.1
  have h1 : (place l w.draw.1 + 0 == 0) = false := by simp; omega
  simp only [h1, Bool.false_eq_true, ↓reduceIte]

/-- A write of bytes into the block of a held `IoBufMut` keeps the handles valid. -/
theorem bufs_rewrite {a : Nat} {w w' : World} (hr : Rewrite a w w') {b : IoBufMut}
    {hs : List Handle} (hb : Bufs w (.mut b :: hs)) : Bufs w' (.mut b :: hs) := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  obtain ⟨rest, hk, hperm, -⟩ := held_index hbg
  have hrep' : repH D (cellsLess D (cellsOf w') g.over) (Handle.mut b).h = true :=
    (hr.toCells.cellsLess g.over).repH_mono (rep_of_bufsAt hbg (List.mem_cons_self ..))
  exact ⟨⟨i, _, live_rewrite (e' := (i, (Handle.mut b).h)) hr.toCells hk rfl rfl hrep' hbg.1,
    hbg.2.1, rest, perm_set hk hperm⟩, hcn⟩

/-- The bytes of `v` stored into the new block of a world `u` that extends the world of `alloc`
for `c` bytes, and the length of the handle over it set to `v.size`: the handle is valid and
shows `v`. -/
theorem bufs_adopt {u w : World} {hs : List Handle} {v : Array U8} {c : Nat} {m0 : IoBufMut}
    (hB : Bufs u (.mut m0 :: hs)) (hslot : u.cells[w.cells.length]? = some (allocSlot w c))
    (hx : allocOf u w.cells.length = some (newBlock ⟨c, 1⟩ w.draw.1 false))
    (hptr : m0.ptr = allocP w ⟨c, 1⟩) (hcap : m0.cap.val.toNat = c) (hv : v.size ≤ c) :
    Bufs (adoptOf u w v c) (.mut (setLen m0 v.size) :: hs) ∧
      view (adoptOf u w v c) (.mut (setLen m0 v.size)) = some v := by
  have hg : Grown (List.replicate c none) (adoptBytes v c) :=
    grown_storeAt (src := v.toList) (off := 0) (by simp; omega)
  have hr := rewrite_withBytes hslot hx rfl hg
  have hB1 := bufs_rewrite hr hB
  have hbs : bytesAt (adoptOf u w v c) (allocP w ⟨c, 1⟩) v.size = some v.toList := by
    have := bytesAt_store (w := u) (a := w.cells.length) (base := place ⟨c, 1⟩ w.draw.1)
      (s := c) (o := 0) (x := newBlock ⟨c, 1⟩ w.draw.1 false) (bl := List.replicate c none)
      (v := v.toList) (slot := allocSlot w c) hslot rfl (by simp; omega)
    simpa [adoptOf, adoptBytes, allocP] using this
  have hreg : region (adoptOf u w v c) m0 v.size = some v := by
    unfold region
    rw [if_pos (by rw [hcap]; exact hv), hptr, hbs]
    simp
  obtain ⟨hB2, hview, -⟩ := setLen_ok hB1 (by show v.size ≤ m0.cap.val.toNat; omega)
    (by show (region (adoptOf u w v c) m0 v.size).isSome = true; rw [hreg]; rfl)
  exact ⟨hB2, hview.trans hreg⟩

theorem adoptW_cells (w : World) (v : Array U8) (c : Nat) :
    ∃ new, (adoptW w v c).cells = w.cells ++ new :=
  ⟨[{ allocSlot w c with value := Cell.enc ({ newBlock ⟨c, 1⟩ w.draw.1 false with
      content := .bytes (adoptBytes v c) } : Alloc) }],
    by simp [adoptW, adoptOf, withBytes, World.setCell, allocW, World.addCell, World.draw]⟩

theorem recW_slot (w : World) (c : Nat) :
    (recW w c false).cells[w.cells.length]? = some (allocSlot w c) := by
  obtain ⟨-, h⟩ : True ∧ (recW w c false).cells[w.cells.length]? =
      (allocW w ⟨c, 1⟩ false).cells[w.cells.length]? := by
    refine ⟨trivial, ?_⟩
    simp only [recW, nativeRecW, World.addCell, World.draw]
    rw [List.getElem?_append_left (by simp [allocW, World.addCell, World.draw]),
      List.getElem?_append_left (by simp [allocW, World.addCell, World.draw])]
  rw [h]; exact allocSlot_mem w c

theorem adoptRecW_cells (w : World) (v : Array U8) (c : Nat) :
    ∃ new, (adoptRecW w v c).cells = w.cells ++ new := by
  obtain ⟨new, h⟩ := recW_cells w c false
  refine ⟨new.set 0 { allocSlot w c with
    value := Cell.enc ({ newBlock ⟨c, 1⟩ w.draw.1 false with content := .bytes (adoptBytes v c) } :
      Alloc) }, ?_⟩
  simp only [adoptRecW, adoptOf, withBytes, World.setCell, h]
  rw [List.set_append_right _ _ (Nat.le_refl _), Nat.sub_self]

/-- `Owner::adopt_vec` below `2 ^ 40` bytes: the block of the vector under a descriptor word. -/
theorem bufs_adopt_desc {w : World} {hs : List Handle} {v : Array U8} {c : Nat} (hb : Bufs w hs)
    (h0 : 0 < c) (hc : c < 2 ^ 40) (hv : v.size ≤ c) :
    Bufs (adoptW w v c)
        (.mut ⟨allocP w ⟨c, 1⟩, ⟨v.size.toUInt64⟩, ⟨c.toUInt64⟩, ⟨.addr (descWord c)⟩⟩ :: hs) ∧
      view (adoptW w v c)
        (.mut ⟨allocP w ⟨c, 1⟩, ⟨v.size.toUInt64⟩, ⟨c.toUInt64⟩, ⟨.addr (descWord c)⟩⟩) = some v ∧
      Keeps (foot w hs) w (adoptW w v c) ∧ Unmoved hs w (adoptW w v c) := by
  have hct : (⟨c.toUInt64⟩ : Usize).val.toNat = c := usize_toNat_of_lt (by omega)
  obtain ⟨hB0, -, -⟩ := bufs_newDesc (len := 0) (cap := ⟨c.toUInt64⟩) (z := false) hb h0 hc hct
    (Nat.zero_le _) (by unfold Rep.bytesAt; simp)
  obtain ⟨hB, hview⟩ := bufs_adopt (v := v) hB0 (allocSlot_mem w c) (allocOf_allocW w ⟨c, 1⟩ false)
    rfl hct hv
  have hku := keeps_unmoved_ext hb (adoptW_cells w v c)
  exact ⟨hB, hview, hku.1, hku.2⟩

/-- `Owner::adopt_vec` from `2 ^ 40` bytes: the block of the vector under a new record. -/
theorem bufs_adopt_rec {w : World} {hs : List Handle} {v : Array U8} {c : Nat} (hb : Bufs w hs)
    (h0 : 0 < c) (hc : c < 2 ^ 63) (hv : v.size ≤ c) :
    Bufs (adoptRecW w v c) (.mut ⟨allocP w ⟨c, 1⟩, ⟨v.size.toUInt64⟩, ⟨c.toUInt64⟩,
        ⟨nativeRecP (allocW w ⟨c, 1⟩ false)⟩⟩ :: hs) ∧
      view (adoptRecW w v c) (.mut ⟨allocP w ⟨c, 1⟩, ⟨v.size.toUInt64⟩, ⟨c.toUInt64⟩,
        ⟨nativeRecP (allocW w ⟨c, 1⟩ false)⟩⟩) = some v ∧
      Keeps (foot w hs) w (adoptRecW w v c) ∧ Unmoved hs w (adoptRecW w v c) := by
  have hct : (⟨c.toUInt64⟩ : Usize).val.toNat = c := usize_toNat_of_lt (by omega)
  obtain ⟨hB0, -, -⟩ := bufs_newRec (len := 0) (cap := ⟨c.toUInt64⟩) (z := false) hb h0 hc hct
    (Nat.zero_le _) (by unfold Rep.bytesAt; simp)
  obtain ⟨hB, hview⟩ := bufs_adopt (v := v) hB0 (recW_slot w c) (allocOf_recW w c false) rfl hct hv
  have hku := keeps_unmoved_ext hb (adoptRecW_cells w v c)
  exact ⟨hB, hview, hku.1, hku.2⟩

theorem usize_gt_zero {n : Usize} (h0 : 0 < n.val.toNat) : Usize.gt n 0 = true := by
  simp only [Usize.gt, RInt.gt, toInt_usize, decide_eq_true_eq]
  exact_mod_cast h0

/-- `Owner::adopt_vec` below `2 ^ 40` bytes: the vector's block under a descriptor word. -/
theorem wp_adopt_vec_desc {v : Array U8} {cap : Usize} (h0 : 0 < cap.val.toNat)
    (hc : cap.val.toNat < 2 ^ 40) (hv : v.size ≤ cap.val.toNat)
    (Q : Post (Ptr × Usize × Usize × Owner)) (w : World) :
    wp (Owner.adopt_vec v cap) Q w =
      Q.ok (allocP w ⟨cap.val.toNat, 1⟩, core.slice.raw_len v, cap,
        ⟨.addr (descWord cap.val.toNat)⟩) (adoptW w v cap.val.toNat) := by
  have hl := layout_valid_one (n := cap.val.toNat) (by omega)
  unfold Owner.adopt_vec
  simp only [alloc.vec.Vec.len, wp_bind, wp_pure, Post.bind_ok, usize_gt_zero h0, ↓reduceIte,
    Layout.arrayU8, fromSizeAlign_one (n := cap.val.toNat) (by omega),
    core.result.Result.expect_eq, wp_adoptVec h0 hv (by omega)]
  rw [nonNullUnchecked_allocP hl h0]
  simp only [wp_pure, wp_bind, Post.bind_ok, wp_native_desc _ h0 hc]

/-- `Owner::adopt_vec` from `2 ^ 40` bytes: the vector's block under a new record. -/
theorem wp_adopt_vec_rec {v : Array U8} {cap : Usize} (hn : 2 ^ 40 ≤ cap.val.toNat)
    (hc : cap.val.toNat < 2 ^ 63) (hv : v.size ≤ cap.val.toNat)
    (Q : Post (Ptr × Usize × Usize × Owner)) (w : World) :
    wp (Owner.adopt_vec v cap) Q w =
      Q.ok (allocP w ⟨cap.val.toNat, 1⟩, core.slice.raw_len v, cap,
        ⟨nativeRecP (allocW w ⟨cap.val.toNat, 1⟩ false)⟩) (adoptRecW w v cap.val.toNat) := by
  have h0 : 0 < cap.val.toNat := by omega
  have hl := layout_valid_one (n := cap.val.toNat) (by omega)
  unfold Owner.adopt_vec
  simp only [alloc.vec.Vec.len, wp_bind, wp_pure, Post.bind_ok, usize_gt_zero h0, ↓reduceIte,
    Layout.arrayU8, fromSizeAlign_one (n := cap.val.toNat) (by omega),
    core.result.Result.expect_eq, wp_adoptVec h0 hv (by omega)]
  rw [nonNullUnchecked_allocP hl h0]
  simp only [wp_pure, wp_bind, Post.bind_ok, wp_native_rec _ hn (by omega)]
  rw [nativeRecW_adoptOf, nativeRecP_adoptW]
  rfl

theorem stays_draw (fp : List Nat) (w : World) : Stays fp w w.draw.2 :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, by show w.pos ≤ w.pos + 1; omega, Nat.le_refl _,
    fun _ _ _ => rfl⟩

/-- New bytes in a cell that `w` did not have keep what `Stays` says of `w`. -/
theorem Stays.withBytes {fp : List Nat} {w u : World} (h : Stays fp w u) {a : Nat}
    (ha : w.cells.length ≤ a) (s : CellSlot) (x : Alloc) (bl : List (Option U8)) :
    Stays fp w (LawProof.withBytes u a s x bl) := by
  obtain ⟨a1, b1, c1, d1, e1, f1, x1, y1, g1, l1, k1⟩ := h
  refine ⟨a1, b1, c1, d1, e1, f1, x1, y1, g1, ?_, fun c hc hf => ?_⟩
  · simp only [LawProof.withBytes, World.setCell, List.length_set]; exact l1
  · simp only [LawProof.withBytes, World.setCell]
    rw [List.getElem?_set_ne (by omega)]
    exact k1 c hc hf

/-- The handle over a vector's block under a descriptor reaches only the new block. -/
theorem fresh_adopt_desc (w : World) (v : Array U8) (c : Nat) (len cap : Usize) :
    ∀ x ∈ foot (adoptW w v c) [.mut ⟨allocP w ⟨c, 1⟩, len, cap, ⟨.addr (descWord c)⟩⟩],
      w.cells.length ≤ x := by
  intro x hx
  simp [foot, footOf, Handle.h, footH, allocP, allocId, recordId] at hx
  omega

/-- The handle over a vector's block under a new record reaches only new cells. -/
theorem fresh_adopt_rec (w : World) (v : Array U8) (n len : Usize) (hv : v.size ≤ n.val.toNat) :
    ∀ x ∈ foot (adoptRecW w v n.val.toNat) [.mut ⟨allocP w ⟨n.val.toNat, 1⟩, len, n,
      ⟨nativeRecP (allocW w ⟨n.val.toNat, 1⟩ false)⟩⟩], w.cells.length ≤ x := by
  have hg : Grown (List.replicate n.val.toNat none) (adoptBytes v n.val.toNat) :=
    grown_storeAt (src := v.toList) (off := 0) (by simp; omega)
  have hr := rewrite_withBytes (recW_slot w n.val.toNat) (allocOf_recW w n.val.toNat false) rfl hg
  have he : foot (adoptRecW w v n.val.toNat) [.mut (recMut w n len false)] =
      foot (recW w n.val.toNat false) [.mut (recMut w n len false)] :=
    foot_congr (fun e => footH_rewrite hr e)
  intro x hx
  have hx' : x ∈ foot (adoptRecW w v n.val.toNat) [.mut (recMut w n len false)] := hx
  rw [he] at hx'
  exact foot_recMut w n len false x hx'

/-- `IoBufMut::from(vec)` of fewer than `2 ^ 63` bytes: a valid handle that shows the vector,
nothing of the other handles changed, no cell of `w` changed, and the handle reaches new cells
only. -/
theorem mut_from_vec {w : World} {hs : List Handle} {v : Array U8} (hb : Bufs w hs)
    (hv : v.size < 2 ^ 63) :
    wp (IoBufMut.From_alloc_vec_Vec.«from» v)
      { ok := fun m w' => Bufs w' (.mut m :: hs) ∧ view w' (.mut m) = some v
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' ∧ Stays [] w w'
          ∧ FootFrom [] w w' [.mut m] } w := by
  have hd := frame hb (show Keeps (foot w hs) w w.draw.2 from keeps_of_cells rfl)
  have hfoot : foot w.draw.2 hs = foot w hs := foot_of_cells rfl
  obtain ⟨hlo, hhi⟩ := capU8_bounds hv w.draw.1
  have hct : (⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat = capU8 v.size w.draw.1 :=
    usize_toNat_of_lt (by omega)
  -- What holds at the world after the draw holds at the start.
  have back : ∀ {m : IoBufMut} {w' : World}, Bufs w' (.mut m :: hs) → view w' (.mut m) = some v →
      Keeps (foot w.draw.2 hs) w.draw.2 w' → Unmoved hs w.draw.2 w' → Stays [] w.draw.2 w' →
      (∀ x ∈ foot w' [.mut m], w.cells.length ≤ x) →
      Bufs w' (.mut m :: hs) ∧ view w' (.mut m) = some v ∧ Keeps (foot w hs) w w' ∧
        Unmoved hs w w' ∧ Stays [] w w' ∧ FootFrom [] w w' [.mut m] := by
    intro m w' h1 h2 h3 h4 h5 h6
    rw [hfoot] at h3
    exact ⟨h1, h2, h3, fun h hh => (h4 h hh).trans (hd.2 h hh), (stays_draw [] w).trans h5,
      fun x hx => .inr (h6 x hx)⟩
  unfold IoBufMut.From_alloc_vec_Vec.«from»
  simp only [wp_bind, wp_capacity_u8, Post.bind_ok]
  by_cases hc0 : capU8 v.size w.draw.1 = 0
  · -- The empty buffer: the vector is empty.
    have hz : ((⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize) == 0) = true := by
      rw [hc0]; rfl
    have hv0 : v.size = 0 := by omega
    simp only [hz, ↓reduceIte, wp_bind, wp_default_mut, Post.bind_ok, wp_pure]
    have := default_mut hd.1
    rw [wp_default_mut] at this
    obtain ⟨hB, -, -, hk, hu⟩ := this
    refine back hB ?_ hk hu (stays_refl _ _) fun x hx => ?_
    · rw [Array.eq_empty_of_size_eq_zero hv0]
      rfl
    · simp [foot, footOf, Handle.h, footH, allocId, Ptr.dangling, Ptr.null, recordId] at hx
  · have h0 : 0 < (⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat := by omega
    have hne : ((⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize) == 0) = false := usize_ne_zero h0
    simp only [hne, Bool.false_eq_true, ↓reduceIte, wp_bind]
    by_cases hd40 : capU8 v.size w.draw.1 < 2 ^ 40
    · rw [wp_adopt_vec_desc h0 (by omega) (by omega)]
      simp only [Post.bind_ok, wp_pure]
      have hst := Stays.withBytes (stays_allocW [] w.draw.2
        ⟨(⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat, 1⟩ false) (Nat.le_refl _)
        (allocSlot w.draw.2 (⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat)
        (newBlock ⟨(⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat, 1⟩ w.draw.2.draw.1 false)
        (adoptBytes v (⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat)
      have hfr := fresh_adopt_desc w.draw.2 v
        (⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat (core.slice.raw_len v)
        ⟨(capU8 v.size w.draw.1).toUInt64⟩
      rw [hct] at *
      obtain ⟨hB, hview, hk, hu⟩ := bufs_adopt_desc (v := v) hd.1 (by omega) hd40 hlo
      exact back hB hview hk hu hst hfr
    · rw [wp_adopt_vec_rec (by omega) (by omega) (by omega)]
      simp only [Post.bind_ok, wp_pure]
      have hst := Stays.withBytes (stays_recW [] w.draw.2
        (⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat false) (by
          obtain ⟨new, h⟩ := recW_cells w.draw.2
            (⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat false
          exact Nat.le_refl _)
        (allocSlot w.draw.2 (⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat)
        (newBlock ⟨(⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat, 1⟩ w.draw.2.draw.1 false)
        (adoptBytes v (⟨(capU8 v.size w.draw.1).toUInt64⟩ : Usize).val.toNat)
      have hfr := fresh_adopt_rec w.draw.2 v ⟨(capU8 v.size w.draw.1).toUInt64⟩
        (core.slice.raw_len v) (by omega)
      rw [hct] at *
      obtain ⟨hB, hview, hk, hu⟩ := bufs_adopt_rec (v := v) hd.1 (by omega) hhi hlo
      exact back hB hview hk hu hst hfr

/--
`bufs_from_vec` of `Std/BufferLawsOps.lean` over the generated `IoBufs::from(vec)`, for a
vector of fewer than `2 ^ 63` bytes: one chunk over the vector's own allocation that shows its
bytes, valid with the others, and nothing of theirs changed.
Premises: the handles `hs` are valid together, and the vector holds fewer than `2 ^ 63` bytes, as
every Rust `Vec<u8>` does (its allocation is at most `isize::MAX` bytes).
Outcomes: ok only. No panic, UB, crash or divergence. Without the size premise the law is false
(`bufs_from_vec_false`).
-/
theorem bufs_from_vec_of {w : World} {hs : List Handle} (v : alloc.vec.Vec U8 alloc.alloc.Global)
    (hb : Bufs w hs) (hv : v.size < 2 ^ 63) :
    wp (core.convert.From.«from» (Self := IoBufs) v)
      { ok := fun y w' => Bufs w' (.bufs y :: hs) ∧ view w' (.bufs y) = some v
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  rw [from_vec_eq, wp_bind, wp_bind]
  refine wp_mono (mut_from_vec hb hv) (fun m w1 h1 => ?_) (fun h => h.elim) (fun _ h => h.elim)
    (fun h => h.elim)
  obtain ⟨hB1, hv1, hk1, hu1, -⟩ := h1
  show wp (IoBufMut.freeze m) _ w1
  refine wp_mono (freeze hB1) (fun y w2 h2 => ?_) (fun h => h.elim) (fun _ h => h.elim)
    (fun h => h.elim)
  obtain ⟨hB2, hv2, hk2, hu2⟩ := h2
  show wp (IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from» y) _ w2
  refine wp_mono (buf_into_bufs hB2) (fun z w3 h3 => ?_) (fun h => h.elim) (fun _ h => h.elim)
    (fun h => h.elim)
  obtain ⟨hB3, hv3, hk3, hu3⟩ := h3
  exact ⟨hB3, hv3.trans (hv2.trans hv1), keeps_trans_foot (keeps_trans_foot hk1 hk2) hk3,
    fun h hh => ((hu3 h hh).trans (hu2 h hh)).trans (hu1 h hh)⟩

/--
`bufs_from_vec_stays` of `Std/BufferLawsGuar.lean` over the generated code, for a vector of
fewer than `2 ^ 64` bytes: a normal return changes no cell that existed and nothing of the world
but new cells and the oracle position.
Premise: the vector holds fewer than `2 ^ 64` bytes (a Rust `Vec<u8>` holds fewer than `2 ^ 63`).
Outcomes: ok below `2 ^ 63` bytes, a panic from there. No UB, crash or divergence. Without the
premise the law is false (`bufs_from_vec_stays_false`).
-/
theorem bufs_from_vec_stays_of (v : alloc.vec.Vec U8 alloc.alloc.Global) (w : World)
    (hv : v.size < 2 ^ 64) :
    wp (core.convert.From.«from» (Self := IoBufs) v) (staysPost (foot w []) w) w := by
  by_cases hbig : 2 ^ 63 ≤ v.size
  · rw [wp_from_vec_big hbig hv]; trivial
  rw [from_vec_eq, wp_bind, wp_bind]
  refine wp_mono (mut_from_vec (bufs_nil w) (by omega)) (fun m w1 h1 => ?_) (fun h => h.elim)
    (fun _ h => h.elim) (fun h => h.elim)
  obtain ⟨hB1, -, -, -, hs1, hf1⟩ := h1
  show wp (IoBufMut.freeze m) _ w1
  refine wp_mono (freeze_stays m w1 hB1) (fun y w2 h2 => ?_) (fun _ => trivial) (fun _ _ => trivial)
    (fun _ => trivial)
  show wp (IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from» y) _ w2
  unfold IoBufs.From_commonware_runtime_iobuf_buf_IoBuf.«from»
  simp only [wp_pure]
  show Stays (foot w []) w w2
  rw [foot_nil]
  exact Stays.step hs1 hf1 h2

end Commonware.LawProof
