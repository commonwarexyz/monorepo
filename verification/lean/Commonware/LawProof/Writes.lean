import Commonware.LawProof.Reads

/-!
# `BufMut::put_slice` of `IoBufMut` over the generated `iobuf`

The law `put` of `Std/BufferLawsOps.lean`, now of the generated `put_slice` (the class `BufMut`
has `put_slice` as a method). Proved here: what the call does to the handle and to the
world. The bytes of `src` follow the readable bytes, the length grows by their number, the
capacity, pointer and owner word stay, only the cells that the handle reaches change
(`Stays`), and it panics exactly when they do not fit.

Two premises the value-model law does not have. `src.size <= isizeMax`: `<[u8]>::len` reads the
length as a `usize` (`core.slice.raw_len`), which wraps at `2^64`, so for a larger array the
check and the copy see a short slice and the law is false. Every Rust slice satisfies it. A
non-null pointer: `Rep` does not give it (see `Reads.lean`), and an empty write at a null
pointer is undefined behaviour.

Open for the full law: `Bufs w' (.mut b' :: hs)`, `Keeps (foot w hs) w w'` and
`Unmoved hs w w'`. They need that the block of an `IoBufMut` is in the footprint of no other
handle (separation) and that `Inv` reads only the cells of the footprints (congruence).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- Rewriting one cell of `fp` leaves the rest of the world. -/
theorem stays_setCell {fp : List Nat} {w : World} {a : Nat} (s : CellSlot) (ha : a ∈ fp) :
    Stays fp w (w.setCell a s) := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _, by simp [World.setCell], ?_⟩
  intro c _ hc
  have : a ≠ c := fun h => hc (h ▸ ha)
  simp only [World.setCell]
  exact List.getElem?_set_ne this

theorem toInt_usize' (n : Usize) : RInt.toInt n = (n.val.toNat : Int) := rfl

theorem usize_ext {x y : Usize} (h : x.val.toNat = y.val.toNat) : x = y := by
  rcases x with ⟨x⟩
  rcases y with ⟨y⟩
  have : x = y := UInt64.toNat_inj.mp h
  subst this
  rfl

/-- Checked subtraction that does not underflow. -/
theorem wp_usize_sub_of {x y : Usize} {Q : Post Usize} {w : World}
    (h : y.val.toNat ≤ x.val.toNat)
    (hq : ∀ z : Usize, z.val.toNat = x.val.toNat - y.val.toNat → Q.ok z w) :
    wp (Usize.sub x y) Q w := by
  show wp (RInt.sub x y) Q w
  rw [RInt.wp_sub]
  have hx := x.val.toNat_lt
  refine ⟨fun _ z hz => hq z ?_, fun hn => absurd ?_ hn⟩
  · rw [toInt_usize', toInt_usize', toInt_usize'] at hz
    omega
  · rw [toInt_usize', toInt_usize']
    exact ⟨by show (0 : Int) ≤ _; omega, by show _ ≤ (2 ^ 64 - 1 : Int); omega⟩

/-- Checked addition that does not overflow. -/
theorem wp_usize_add_of {x y : Usize} {Q : Post Usize} {w : World}
    (h : x.val.toNat + y.val.toNat < 2 ^ 64)
    (hq : ∀ z : Usize, z.val.toNat = x.val.toNat + y.val.toNat → Q.ok z w) :
    wp (Usize.add x y) Q w := by
  show wp (RInt.add x y) Q w
  rw [RInt.wp_add]
  refine ⟨fun _ z hz => hq z ?_, fun hn => absurd ?_ hn⟩
  · rw [toInt_usize', toInt_usize', toInt_usize'] at hz
    omega
  · rw [toInt_usize', toInt_usize']
    exact ⟨by show (0 : Int) ≤ _; omega, by show _ ≤ (2 ^ 64 - 1 : Int); omega⟩

theorem usize_gt (x y : Usize) : Usize.gt x y = decide (y.val.toNat < x.val.toNat) := by
  show decide (RInt.toInt x > RInt.toInt y) = _
  rw [toInt_usize', toInt_usize']
  simp only [gt_iff_lt, Int.ofNat_lt]

theorem raw_len_toNat {src : Array U8} (h : src.size ≤ isizeMax) :
    (core.slice.raw_len src).val.toNat = src.size := by
  unfold core.slice.raw_len
  unfold isizeMax at h
  have hs : UInt64.size = 2 ^ 64 := rfl
  exact UInt64.toNat_ofNat_of_lt' (by omega)

/-- A heap block is a live, writable byte allocation of exactly its size. -/
theorem heapBlock_facts {w : World} {a b : Nat} {l : Layout} (h : heapBlock w a b l = true) :
    ∃ x bl, allocOf w a = some x ∧ x.live = true ∧ x.writable = true ∧
      x.content = .bytes bl ∧ bl.length = l.size := by
  obtain ⟨x, bl, hx, hl, -, hw, -, -, -, -, hcx, hlen, -⟩ := heapBlock_spec h
  exact ⟨x, bl, hx, hl, hw, hcx, hlen⟩

/-- A native view with an extent lies in a live, writable byte allocation, at an offset that
leaves exactly the extent to its end. -/
theorem nativeView_block {w : World} {base : Ptr} {l : Layout} {p : Ptr} {n cap : Nat}
    (h : nativeView w base l p n (some cap) = true) :
    ∃ a b s o x bl, p = .into a b s o ∧ allocOf w a = some x ∧ x.live = true ∧
      x.writable = true ∧ x.content = .bytes bl ∧ bl.length = s ∧ o + cap = s := by
  match base, p, h with
  | .into a b s 0, .into a' b' s' o, h =>
    simp only [nativeView, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨hb, hs⟩, ha⟩, hb'⟩, hs'⟩, -⟩, he⟩, -⟩ := h
    obtain ⟨x, bl, hx, hl, hw, hcx, hlen⟩ := heapBlock_facts hb
    subst ha hb' hs'
    exact ⟨_, _, _, o, x, bl, rfl, hx, hl, hw, hcx, by omega, he⟩
  | .into _ _ _ (_ + 1), _, h => simp [nativeView] at h
  | .addr _, _, h => simp [nativeView] at h
  | .into _ _ _ 0, .addr _, h => simp [nativeView] at h

/-- What `Rep` of an `IoBufMut` with capacity gives its block: the pointer is into a live,
writable byte allocation, at an offset that leaves exactly `cap` bytes to its end. -/
theorem repMut_block {D' : Decoders} {w : World} {p : Ptr} {n cap : Nat} {word : Ptr}
    (h : repMut D' w p n cap word = true) (hc : 0 < cap) :
    ∃ a base s o x bl, p = .into a base s o ∧ allocOf w a = some x ∧ x.live = true ∧
      x.writable = true ∧ x.content = .bytes bl ∧ bl.length = s ∧ o + cap = s := by
  unfold repMut at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨-, h⟩ := h
  match word, p, h with
  | .addr 0, _, h =>
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    omega
  | .addr (d + 1), .into a base s o, h =>
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    obtain ⟨⟨⟨⟨⟨⟨-, -⟩, -⟩, hb⟩, hs⟩, ho⟩, -⟩ := h
    obtain ⟨x, bl, hx, hl, hw, hcx, hlen⟩ := heapBlock_facts hb
    exact ⟨a, base, s, o, x, bl, rfl, hx, hl, hw, hcx, by simp only at hlen; omega, by omega⟩
  | .addr (d + 1), .addr _, h => simp at h
  | .into r b s o, p, h =>
    simp only at h
    split at h
    · simp only [Bool.and_eq_true] at h
      exact nativeView_block h.2
    · cases h


theorem allInit_append (l₁ l₂ : List (Option U8)) :
    allInit (l₁ ++ l₂) = (allInit l₁).bind fun a => (allInit l₂).map fun b => a ++ b := by
  induction l₁ with
  | nil =>
    simp only [List.nil_append, allInit, Option.bind_some, List.nil_append]
    cases allInit l₂ <;> rfl
  | cons x xs ih =>
    cases x with
    | none => rfl
    | some v =>
      simp only [List.cons_append, allInit, ih]
      cases allInit xs <;> cases allInit l₂ <;> rfl

theorem allInit_map_some (l : List U8) : allInit (l.map some) = some l := by
  induction l with
  | nil => rfl
  | cons x xs ih => simp only [List.map_cons, allInit, ih]; rfl

/-- The written bytes of a view, from `bytesAt` and its allocation. -/
theorem allInit_of_bytesAt {w : World} {a base s o len : Nat} {x : Alloc}
    {bl : List (Option U8)} {bs : List U8} (hx : allocOf w a = some x) (hl : x.live = true)
    (hc : x.content = .bytes bl) (hfit : o + len ≤ bl.length)
    (hbs : bytesAt w (.into a base s o) len = some bs) :
    allInit ((bl.drop o).take len) = some bs := by
  unfold bytesAt at hbs
  by_cases h0 : len = 0
  · subst h0
    simp only [ite_true, Option.some.injEq] at hbs
    subst hbs
    simp [allInit]
  · simp only [h0, ite_false, hx, Option.bind_some, Alloc.region, hc, hl, Bool.true_and,
      decide_eq_true_eq, hfit, ite_true] at hbs
    exact hbs

/-- The bytes of an allocation after `data` is stored at offset `off` (`writeRegion`). -/
def storeAt (bl data : List (Option U8)) (off : Nat) : List (Option U8) :=
  bl.take off ++ data ++ bl.drop (off + data.length)

/-- The world after the allocation `x` in cell `a` gets the bytes `bl'`. -/
def withBytes (w : World) (a : Nat) (slot : CellSlot) (x : Alloc) (bl' : List (Option U8)) :
    World :=
  w.setCell a { slot with value := Cell.enc ({ x with content := .bytes bl' } : Alloc) }

/-- After a write of `src` right after the `len` written bytes of a view, the view grown by
`src.length` shows the old bytes followed by `src`. -/
theorem bytesAt_write {w : World} {a base s o len : Nat} {x : Alloc} {bl : List (Option U8)}
    {bs src : List U8} {slot : CellSlot}
    (hx : allocOf w a = some x) (hl : x.live = true) (hc : x.content = .bytes bl)
    (hfit : o + len + src.length ≤ bl.length) (hslot : w.cells[a]? = some slot)
    (hbs : bytesAt w (.into a base s o) len = some bs) (hk : 0 < src.length) :
    bytesAt (withBytes w a slot x (storeAt bl (src.map some) (o + len)))
      (.into a base s o) (len + src.length) = some (bs ++ src) := by
  have hlt : a < w.cells.length := by
    rcases List.getElem?_eq_some_iff.mp hslot with ⟨h, -⟩
    exact h
  have hold := allInit_of_bytesAt hx hl hc (by omega) hbs
  have hne : len + src.length ≠ 0 := by omega
  unfold bytesAt
  simp only [hne, ite_false]
  have hx' : allocOf (withBytes w a slot x (storeAt bl (src.map some) (o + len))) a =
      some { x with content := .bytes (storeAt bl (src.map some) (o + len)) } := by
    unfold allocOf cellAs withBytes
    simp only [World.setCell, List.getElem?_set_self hlt, Option.bind_some, Cell.dec_enc]
  rw [hx']
  simp only [Option.bind_some, Alloc.region, hl, Bool.true_and, storeAt, List.length_map]
  have hlen1 : (bl.take (o + len)).length = o + len := by
    rw [List.length_take]; omega
  have hlen2 : (bl.take (o + len) ++ src.map some ++ bl.drop (o + len + src.length)).length =
      bl.length := by
    simp only [List.length_append, List.length_take, List.length_map, List.length_drop]
    omega
  have hfit' : o + (len + src.length) ≤
      (bl.take (o + len) ++ src.map some ++ bl.drop (o + len + src.length)).length := by
    rw [hlen2]; omega
  simp only [hfit', decide_true, ite_true, Option.bind_some]
  have hdrop : (bl.take (o + len) ++ src.map some ++ bl.drop (o + len + src.length)).drop o =
      (bl.drop o).take len ++ src.map some ++ bl.drop (o + len + src.length) := by
    rw [List.append_assoc, List.drop_append_of_le_length (by omega), List.drop_take,
      List.append_assoc]
    congr 2
    omega
  rw [hdrop]
  have htake : ((bl.drop o).take len ++ src.map some ++ bl.drop (o + len + src.length)).take
      (len + src.length) = (bl.drop o).take len ++ src.map some := by
    rw [List.append_assoc]
    have h1 : ((bl.drop o).take len).length = len := by
      rw [List.length_take, List.length_drop]; omega
    rw [List.take_append, h1, Nat.add_sub_cancel_left,
      List.take_of_length_le (l := (bl.drop o).take len) (by omega)]
    rw [List.take_append, List.length_map, Nat.sub_self, List.take_zero, List.append_nil,
      List.take_of_length_le (l := src.map some) (by simp)]
  rw [htake, allInit_append, hold, allInit_map_some]
  rfl

/-- `p.add(n)` inside a live allocation. -/
theorem wp_add_in {w : World} {a base s o len : Nat} {x : Alloc} (hx : allocOf w a = some x)
    (hl : x.live = true) (hfit : o + len ≤ s) (Q : Post Ptr) :
    wp (Raw.add (.into a base s o) len) Q w = Q.ok (.into a base s (o + len)) w := by
  unfold Raw.add
  by_cases h0 : len = 0
  · subst h0; simp
  · simp only [h0, ite_false, load, wp_bind, wp_readCell]
    have hc : (w.cells[a]?.bind fun s => (Cell.dec s.value : Option Alloc)) = some x := hx
    rw [hc]
    simp [hl, hfit]

/-- A write of non-empty bytes into a live, writable byte allocation. -/
theorem wp_writeRegion_bytes {w : World} {a base s o : Nat} {x : Alloc} {bl : List (Option U8)}
    {data : List (Option U8)} {slot : CellSlot} (hx : allocOf w a = some x)
    (hslot : w.cells[a]? = some slot) (hl : x.live = true) (hw : x.writable = true)
    (hc : x.content = .bytes bl) (hne : data ≠ []) (hfit : o + data.length ≤ bl.length)
    (Q : Post Unit) :
    wp (writeRegion (.into a base s o) data) Q w =
      Q.ok () (withBytes w a slot x (storeAt bl data o)) := by
  have hdec : (Cell.dec slot.value : Option Alloc) = some x := by
    have : (w.cells[a]?.bind fun s => (Cell.dec s.value : Option Alloc)) = some x := hx
    rw [hslot] at this
    exact this
  have hemp : data.isEmpty = false := by
    cases data with
    | nil => exact absurd rfl hne
    | cons _ _ => rfl
  unfold writeRegion
  simp only [hemp, Bool.false_eq_true, ite_false, load, wp_bind, wp_readCell]
  have hc' : (w.cells[a]?.bind fun s => (Cell.dec s.value : Option Alloc)) = some x := hx
  rw [hc']
  simp only [Post.bind_ok, hc, hl, hw, Bool.true_and, decide_eq_true_eq, hfit, ite_true, store,
    wp_bind, wp_swapCell, hslot, hdec, wp_pure]
  simp only [withBytes, storeAt, hl, hw]

/-- The cell of a pointer's allocation, as a list. -/
theorem allocId_mem_foot (w : World) (b : IoBufMut) {a base s o : Nat}
    (hp : b.ptr = .into a base s o) : a ∈ foot w [.mut b] := by
  simp [foot, footOf, Handle.h, footH, hp, allocId]

/--
`BufMut::put_slice` of `IoBufMut`: the bytes of `src` follow the readable bytes.
Premises: the handle is valid with others, its pointer is not null, and `src` has at most
`isize::MAX` bytes (see the module docs).
Ok: the view is the old view followed by `src`, the length grows by `src.size`, capacity,
pointer and owner word stay, and of the cells that existed only those the handle reaches
changed. Panic: exactly when `src` does not fit. No undefined behaviour, crash or divergence.
-/
theorem put_slice_handle {w : World} {b : IoBufMut} {hs : List Handle} (src : Array U8)
    (hb : Bufs w (.mut b :: hs)) (hnn : b.ptr.isNull = false) (hsrc : src.size ≤ isizeMax) :
    wp (bytes.buf.buf_mut.BufMut.put_slice b src)
      { ok := fun r w' => view w' (.mut r.2) = (view w (.mut b)).map (· ++ src)
          ∧ len r.2 = len b + src.size ∧ cap r.2 = cap b ∧ r.2.ptr = b.ptr
          ∧ r.2.owner = b.owner ∧ Stays (foot w [.mut b]) w w'
        panic := cap b < len b + src.size } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  obtain ⟨hbs0, hn, hncap, -⟩ := repMut_facts hrep
  rw [lessOf, bytesAt_cellsLess] at hbs0
  obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hbs0
  have hlenlt := b.len.val.toNat_lt
  have hcaplt := b.cap.val.toNat_lt
  have hk : (core.slice.raw_len src).val.toNat = src.size := raw_len_toNat hsrc
  show wp (IoBufMut.BufMut.put_slice b src) _ w
  unfold IoBufMut.BufMut.put_slice
  simp only [List.map_nil, M.unwinding_nil]
  rw [wp_bind]
  refine wp_usize_sub_of hncap (fun z hz => ?_)
  simp only [Post.bind_ok, core.slice.Slice.len, wp_bind, wp_pure, usize_gt, hz, hk]
  by_cases hfit : b.cap.val.toNat - b.len.val.toNat < src.size
  · simp only [hfit, decide_true, ite_true, pure_bind, wp_bind,
      commonware_runtime.iobuf.panic_advance, wp_panic]
    show cap b < len b + src.size
    unfold cap len
    omega
  · simp only [hfit, decide_false, Bool.false_eq_true, ite_false, pure_bind]
    by_cases hk0 : src.size = 0
    · -- An empty source: no cell is written.
      have hsrc0 : src = #[] := Array.eq_empty_of_size_eq_zero hk0
      subst hsrc0
      have hz0 : (core.slice.raw_len (#[] : Array U8)).val.toNat = 0 := rfl
      by_cases hl0 : b.len.val.toNat = 0
      · simp only [Raw.add, hl0, ite_true, pure_bind, copyFromValue, hz0, Nat.zero_le,
          ite_true, List.take_zero, List.map_nil, writeRegion, List.isEmpty_nil, hnn,
          Bool.false_eq_true, ite_false]
        rw [wp_bind]
        refine wp_usize_add_of (by rw [hz0]; omega) (fun z' hz' => ?_)
        simp only [Post.bind_ok, wp_pure]
        rw [hz0] at hz'
        have hzl : z' = b.len := usize_ext (by omega)
        subst hzl
        refine ⟨?_, by simp [len], by trivial, by trivial, by trivial, stays_refl _ _⟩
        cases view w (.mut b) <;> simp
      · obtain ⟨a, base, s, o, x, bl, hp, hx, hl, -, -, -, hos⟩ := repMut_block hrep (by omega)
        rw [lessOf, allocOf_cellsLess] at hx
        rw [wp_bind]
        have e : Raw.add b.ptr b.len.val.toNat = Raw.add (.into a base s o) b.len.val.toNat := by
          rw [hp]
        have hnn' : (Ptr.into a base s (o + b.len.val.toNat)).isNull = false := by
          simp only [Ptr.isNull, Ptr.address, beq_eq_false_iff_ne, ne_eq]
          omega
        rw [e, wp_add_in hx hl (by omega)]
        simp only [Post.bind_ok, copyFromValue, hz0, Nat.zero_le, ite_true, List.take_zero,
          List.map_nil, writeRegion, List.isEmpty_nil, hnn', Bool.false_eq_true, ite_false,
          wp_bind, wp_pure]
        refine wp_usize_add_of (by rw [hz0]; omega) (fun z' hz' => ?_)
        simp only [Post.bind_ok, wp_pure]
        rw [hz0] at hz'
        have hzl : z' = b.len := usize_ext (by omega)
        subst hzl
        refine ⟨?_, by simp [len], by trivial, by trivial, by trivial, stays_refl _ _⟩
        cases view w (.mut b) <;> simp
    · -- A non-empty source: the bytes go right after the readable ones.
      have hcap0 : 0 < b.cap.val.toNat := by omega
      obtain ⟨a, base, s, o, x, bl, hp, hx, hl, hw, hc, hbl, hos⟩ := repMut_block hrep hcap0
      rw [lessOf, allocOf_cellsLess] at hx
      obtain ⟨slot, hslot⟩ : ∃ slot, w.cells[a]? = some slot := by
        unfold allocOf cellAs at hx
        cases h : w.cells[a]? with
        | none => rw [h] at hx; cases hx
        | some sl => exact ⟨sl, rfl⟩
      rw [wp_bind]
      have e : Raw.add b.ptr b.len.val.toNat = Raw.add (.into a base s o) b.len.val.toNat := by
        rw [hp]
      rw [e, wp_add_in hx hl (by omega)]
      simp only [Post.bind_ok, wp_bind, copyFromValue, hk, Nat.le_refl, ite_true]
      have htake : List.take src.size src.toList = src.toList :=
        List.take_of_length_le (by simp)
      rw [htake]
      have hne : src.toList.map some ≠ [] := by
        intro h
        have := congrArg List.length h
        simp only [List.length_map, Array.length_toList, List.length_nil] at this
        exact hk0 this
      have hfit2 : o + b.len.val.toNat + (src.toList.map some).length ≤ bl.length := by
        simp only [List.length_map, Array.length_toList]
        omega
      rw [wp_writeRegion_bytes hx hslot hl hw hc hne hfit2]
      simp only [Post.bind_ok]
      have hle : b.len.val.toNat + src.size ≤ b.cap.val.toNat := by omega
      have hlt64 : b.len.val.toNat + (core.slice.raw_len src).val.toNat < 2 ^ 64 := by
        rw [hk]; omega
      rw [wp_bind]
      refine wp_usize_add_of hlt64 (fun z' hz' => ?_)
      simp only [Post.bind_ok, wp_pure]
      rw [hk] at hz'
      refine ⟨?_, by simp [len, hz'], by trivial, by trivial, by trivial,
        stays_setCell _ (allocId_mem_foot w b hp)⟩
      have hbs' : bytesAt w (.into a base s o) b.len.val.toNat = some bs := hp ▸ hbs
      have hwr := bytesAt_write (src := src.toList) hx hl hc (by simp; omega) hslot hbs'
        (by simp; omega)
      have hzn : z'.val.toNat = b.len.val.toNat + src.toList.length := by simp [hz']
      show (bytesAt _ b.ptr z'.val.toNat).map List.toArray =
        ((bytesAt w b.ptr b.len.val.toNat).map List.toArray).map (· ++ src)
      rw [hzn, hp, hwr, hbs']
      simp

end Commonware.LawProof
