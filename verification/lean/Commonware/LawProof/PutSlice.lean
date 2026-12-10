import Commonware.LawProof.Rewrite

/-!
# `BufMut::put_slice` of `IoBufMut` in full

The law `put_slice` of `Std/BufferLawsOps.lean` over the generated `put_slice`, with every
clause: the handle stays valid with the others (`Bufs w'`), the others keep their cells
(`Keeps`) and bytes (`Unmoved`), and the companions `put_stays` and `put_fresh`.

```text
 clause                 from
 view, len, cap,        put_slice_handle (Writes.lean): the generated body over raw memory
   panic, Stays
 the exact world        put_slice_world: nothing for an empty source, else one cell, the block
 Bufs w'                live_rewrite (Rewrite.lean): the block's bytes grew, the writer's entry
                        gets its new length
 Keeps, Unmoved         sole_not_mem_footH (Sole.lean): no other named handle reaches the block
```

The class `BufMut` has `put_slice` as a method that returns the buffer with `()`: the law states
its result as `r.2`. The premise `src.size < 2 ^ 63` is the law's: `<[u8]>::len` wraps at
`2 ^ 64` (`core.slice.raw_len`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- Two laws of one call hold together. -/
theorem wp_and' {α : Type} {m : M α} {Q Q' : Post α} {w : World} (h : wp m Q w)
    (h' : wp m Q' w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ Q'.ok a w'
           panic := Q.panic ∧ Q'.panic
           crash := fun w' => Q.crash w' ∧ Q'.crash w'
           div := Q.div ∧ Q'.div } w := by
  unfold wp at *
  cases hm : m.result w <;> rw [hm] at h h' <;> simp only [Post.holds] at h h' ⊢
  all_goals first | exact ⟨h, h'⟩ | exact h

/-- The positions of the named handles among the held entries: the first one of `x`, and for
each other named handle a different one. -/
theorem held_index {w : World} {x : Handle} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w (x :: hs) i g) (hsx : x.Single := by trivial) :
    ∃ rest, g.held[g.held.idxOf (i, x.h)]? = some (i, x.h) ∧
      ((i, x.h) :: (entries i hs ++ rest)).Perm g.held ∧
      ∀ h ∈ hs, ∀ e ∈ h.parts, ∃ j, g.held[j]? = some (i, e) ∧ j ≠ g.held.idxOf (i, x.h) := by
  obtain ⟨-, -, rest, hp⟩ := hb
  have hp' : ((i, x.h) :: (entries i hs ++ rest)).Perm g.held := by
    rw [entries_cons_single i hs hsx] at hp; exact hp
  have hmem : (i, x.h) ∈ g.held := hp'.subset (List.mem_cons_self ..)
  have hlt := List.idxOf_lt_length_of_mem hmem
  refine ⟨rest, ?_, hp', fun h hh e hpe => ?_⟩
  · rw [List.getElem?_eq_some_iff]
    exact ⟨hlt, List.getElem_idxOf hlt⟩
  · have he : (entries i hs ++ rest).Perm (g.held.erase (i, x.h)) :=
      (List.perm_cons _).mp (hp'.trans (List.perm_cons_erase hmem))
    have hm : (i, e) ∈ g.held.erase (i, x.h) :=
      he.subset (List.mem_append_left _ (mem_entries hh hpe))
    obtain ⟨j, hj, hne⟩ := idx_other hmem hm
    exact ⟨j, hj, hne⟩

/-- `Rep` of an `IoBufMut` holds for a longer length when those bytes are written. -/
theorem repMut_len {D' : Decoders} {w : World} {p : Ptr} {n n' cap : Nat} {word : Ptr}
    (h : repMut D' w p n cap word = true) (hn : n' ≤ cap) (hb : (bytesAt w p n').isSome = true) :
    repMut D' w p n' cap word = true := by
  unfold repMut at h ⊢
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h ⊢
  refine ⟨⟨hn, h.1.2⟩, ?_⟩
  obtain ⟨-, h⟩ := h
  match word, p, h with
  | .addr 0, p, h => exact h
  | .addr (d + 1), .into c b s o, h =>
    simp only [Bool.and_eq_true] at h ⊢
    exact ⟨h.1, hb⟩
  | .addr (d + 1), .addr _, h => simp at h
  | .into r b s o, p, h =>
    simp only at h ⊢
    split at h
    · rename_i r' refs base l' hrec
      simp only [Bool.and_eq_true] at h ⊢
      refine ⟨h.1, ?_⟩
      have hv := h.2
      match base, p, hv with
      | .into a0 b0 s0 0, .into a' b' s' o', hv =>
        simp only [nativeView, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hv ⊢
        obtain ⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, -⟩, h7⟩, -⟩ := hv
        exact ⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, by omega⟩, h7⟩, hb⟩
      | .into _ _ _ (_ + 1), _, hv => simp [nativeView] at hv
      | .addr _, _, hv => simp [nativeView] at hv
      | .into _ _ _ 0, .addr _, hv => simp [nativeView] at hv
    · cases h

/-- The bytes after a store of written bytes: as many, and the written ones still written. -/
theorem grown_storeAt {bl : List (Option U8)} {src : List U8} {off : Nat}
    (hfit : off + src.length ≤ bl.length) : Grown bl (storeAt bl (src.map some) off) := by
  have hlen : (storeAt bl (src.map some) off).length = bl.length := by
    simp only [storeAt, List.length_append, List.length_take, List.length_map, List.length_drop]
    omega
  refine ⟨hlen, fun i u hi => ?_⟩
  unfold storeAt
  rw [List.append_assoc]
  by_cases h1 : i < off
  · refine ⟨u, ?_⟩
    rw [List.getElem?_append_left (by simp; omega), List.getElem?_take]
    simp only [h1, ↓reduceIte]
    exact hi
  · rw [List.getElem?_append_right (by simp; omega)]
    have htk : (bl.take off).length = off := by simp; omega
    rw [htk]
    by_cases h2 : i - off < src.length
    · rw [List.getElem?_append_left (by simp; exact h2), List.getElem?_map]
      obtain ⟨u', hu'⟩ : ∃ u', src[i - off]? = some u' := ⟨_, List.getElem?_eq_getElem h2⟩
      exact ⟨u', by rw [hu']; rfl⟩
    · rw [List.getElem?_append_right (by simp; omega), List.getElem?_drop, List.length_map]
      refine ⟨u, ?_⟩
      rw [← hi]
      congr 1
      omega

/-- The world of a write of bytes into an allocation is a `Rewrite` of it. -/
theorem rewrite_withBytes {w : World} {a : Nat} {slot : CellSlot} {x : Alloc}
    {bl bl' : List (Option U8)} (hslot : w.cells[a]? = some slot) (hx : allocOf w a = some x)
    (hc : x.content = .bytes bl) (hg : Grown bl bl') :
    Rewrite a w (withBytes w a slot x bl') := by
  have hlt : a < w.cells.length := (List.getElem?_eq_some_iff.mp hslot).1
  have hdec : (Cell.dec slot.value : Option Alloc) = some x := by
    have : (w.cells[a]?.bind fun s => (Cell.dec s.value : Option Alloc)) = some x := hx
    rw [hslot] at this; exact this
  refine ⟨by simp [withBytes, World.setCell], fun c hc' => ?_, slot, x, bl, bl', hslot, hdec,
    hc, hg, ?_⟩
  · simp only [withBytes, World.setCell]
    exact List.getElem?_set_ne (Ne.symm hc')
  · simp only [withBytes, World.setCell, List.getElem?_set_self hlt]

/-- A write of bytes keeps the footprint of every handle: `footH` reads pointer cells and
records, never bytes. -/
theorem footH_rewrite {D' : Decoders} {a : Nat} {w w' : World} (hr : Rewrite a w w') (y : H) :
    footH D' w' y = footH D' w y := by
  have hrc : recordCells D' w' = recordCells D' w := by
    funext r; unfold recordCells; rw [hr.recordOf]
  have hbc : bytesCells D' w' = bytesCells D' w := by
    funext b; unfold bytesCells; rw [hrc]
  have hrf : recordFoot D' w' = recordFoot D' w := by
    funext r; unfold recordFoot; rw [hrc, hr.recordOf, hbc]
  cases y <;> simp only [footH, hr.ptr, hrf, hbc]

/-- A write of bytes to cell `a` keeps the bytes of every handle whose footprint misses `a`. -/
theorem viewBytes_rewrite {a : Nat} {w w' : World} (hr : Rewrite a w w') {x : Handle}
    (ha : a ∉ footH D w x.h) (hsx : x.Single := by trivial) :
    viewBytes w' x.h = viewBytes w x.h := by
  have hp : ∀ p : Ptr, (allocId p).toList ⊆ footH D w x.h → allocId p ≠ some a := by
    intro p hsub he
    exact ha (hsub (by rw [he]; exact List.mem_singleton_self a))
  cases x with
  | bufs b => exact hsx.elim
  | muts b => exact hsx.elim
  | «mut» b =>
    exact hr.bytesAt_eq (hp b.ptr fun c hc => by
      simp only [Handle.h, footH]; exact List.mem_append_left _ hc) _
  | buf b =>
    exact hr.bytesAt_eq (hp b.ptr fun c hc => by
      simp only [Handle.h, footH]
      exact List.mem_append_left _ (List.mem_cons_of_mem _ hc)) _
  | bytes b =>
    exact hr.bytesAt_eq (hp b.ptr fun c hc => by
      simp only [Handle.h, footH, bytesCells]; exact List.mem_append_left _ hc) _


/-- The pointer of a valid `IoBufMut` is not null. -/
theorem mut_nonnull {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    b.ptr.isNull = false := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  exact ((repMut_fits hrep).1.nonnull).1

/--
`BufMut::put_slice` of `IoBufMut`: the world it leaves. For an empty source no cell changes.
Otherwise the bytes of `src` are stored in the block right after the readable ones, and no
other cell changes. Premises: the handle is valid with others, `src` has at most
`isize::MAX` bytes. Panic: exactly when `src` does not fit. No undefined behaviour, crash or
divergence.
-/
theorem put_slice_world {w : World} {b : IoBufMut} {hs : List Handle} (src : Array U8)
    (hb : Bufs w (.mut b :: hs)) (hsrc : src.size ≤ isizeMax) :
    wp (bytes.buf.buf_mut.BufMut.put_slice b src)
      { ok := fun r w' => r.2.ptr = b.ptr ∧ r.2.cap = b.cap ∧ r.2.owner = b.owner ∧
          len r.2 = len b + src.size ∧ len b + src.size ≤ cap b ∧
          ((src.size = 0 ∧ w' = w) ∨
            (0 < src.size ∧ ∃ a base s o x bl slot, b.ptr = .into a base s o ∧
              w.cells[a]? = some slot ∧ allocOf w a = some x ∧ x.content = .bytes bl ∧
              o + len b + src.size ≤ bl.length ∧
              w' = withBytes w a slot x (storeAt bl (src.toList.map some) (o + len b))))
        panic := cap b < len b + src.size } w := by
  have hnn := mut_nonnull hb
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  obtain ⟨-, hn, hncap, -⟩ := repMut_facts hrep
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
    · have hsrc0 : src = #[] := Array.eq_empty_of_size_eq_zero hk0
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
        exact ⟨by simp, by simp, by simp, by simp [len], by unfold len cap; simp; omega,
          .inl ⟨by simp, by simp⟩⟩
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
        exact ⟨by simp, by simp, by simp, by simp [len], by unfold len cap; simp; omega,
          .inl ⟨by simp, by simp⟩⟩
    · have hcap0 : 0 < b.cap.val.toNat := by omega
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
      have hlt64 : b.len.val.toNat + (core.slice.raw_len src).val.toNat < 2 ^ 64 := by
        rw [hk]; omega
      rw [wp_bind]
      refine wp_usize_add_of hlt64 (fun z' hz' => ?_)
      simp only [Post.bind_ok, wp_pure]
      rw [hk] at hz'
      refine ⟨by simp, by simp, by simp, by simp [len, hz'], by unfold len cap; omega,
        .inr ⟨by omega, a, base, s, o, x, bl, slot, hp, hslot, hx, hc, ?_, rfl⟩⟩
      unfold len
      simp only [List.length_map, Array.length_toList] at hfit2
      omega

/--
`BufMut::put_slice` of `IoBufMut` (the law `put_slice` of `Std/BufferLawsOps.lean`): `src`
follows the readable bytes, capacity kept, the other handles keep their cells and bytes.
Premises: the handle is valid with others `hs`, and `src` has fewer than `2 ^ 63` bytes.
Ok: the handle `r.2` is valid with `hs`, its view is the old view followed by `src`, its length
grew by `src.size`, its capacity is the same, `Keeps (foot w hs)` and `Unmoved hs`.
Panic: exactly when `src` does not fit. No undefined behaviour, crash or divergence.
-/
theorem put_slice {w : World} {b : IoBufMut} {hs : List Handle} (src : Array U8)
    (hb : Bufs w (.mut b :: hs)) (hsrc : src.size < 2 ^ 63) :
    wp (bytes.buf.buf_mut.BufMut.put_slice b src)
      { ok := fun r w' => Bufs w' (.mut r.2 :: hs)
          ∧ view w' (.mut r.2) = (view w (.mut b)).map (· ++ src)
          ∧ len r.2 = len b + src.size ∧ cap r.2 = cap b
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w'
        panic := cap b < len b + src.size } w := by
  have hsrc' : src.size ≤ isizeMax := by unfold isizeMax; omega
  refine wp_mono (wp_and' (put_slice_handle src hb (mut_nonnull hb) hsrc')
    (put_slice_world src hb hsrc')) ?_ (fun h => h.1) (fun _ h => h.1) (fun h => h.1)
  rintro r w' ⟨⟨hview, hlen, hcap, hptr, hown, -⟩, ⟨-, -, -, -, hle, hcase⟩⟩
  rcases hcase with ⟨hk0, rfl⟩ | ⟨hk0, a, base, s, o, x, bl, slot, hp, hslot, hx, hcx, hfit, rfl⟩
  · -- An empty source: the same handle in the same world.
    have hr2 : r.2 = b := by
      obtain ⟨_, ⟨p2, l2, c2, o2⟩⟩ := r
      obtain ⟨p1, l1, c1, o1⟩ := b
      simp only at hptr hcap hown hlen ⊢
      subst hptr hown
      simp only [len, hk0, Nat.add_zero] at hlen
      have hl : l2 = l1 := usize_ext hlen
      have hc : c2 = c1 := by unfold cap at hcap; exact usize_ext hcap
      subst hl hc
      rfl
    obtain ⟨u, r2⟩ := r
    simp only at hr2 hview hlen hcap ⊢
    subst hr2
    exact ⟨hb, hview, hlen, hcap, keeps_refl _ _, fun _ _ => rfl⟩
  · -- A write: one cell changed, the block of `b`.
    have hg := grown_storeAt (src := src.toList) (off := o + len b) (by simp; omega)
    have hr := rewrite_withBytes hslot hx hcx hg
    obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
    obtain ⟨rest, hk, hperm, hothers⟩ := held_index hbg
    have hinv := hbg.1.1
    have hp' : allocId b.ptr = some a := by rw [hp]; rfl
    have hcap0 : 0 < b.cap.val.toNat := by unfold len cap at *; omega
    -- No other named handle reaches the block.
    have hnot : ∀ h ∈ hs, ∀ e ∈ h.parts, a ∉ footH D w e := by
      intro h hh e he
      obtain ⟨j, hj, hjk⟩ := hothers h hh e he
      have hkh : g.handles[g.held.idxOf (i, (Handle.mut b).h)]? = some (Handle.mut b).h := by
        unfold Ghost.handles; rw [List.getElem?_map, hk]; rfl
      have hjh : g.handles[j]? = some e := by
        unfold Ghost.handles; rw [List.getElem?_map, hj]; rfl
      obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
      have := sole_not_mem_footH hinv hkh hjh (Ne.symm hjk) (.inl hcap0) hp' hy
      simp only at this
      exact fun hm => this (by rwa [← footH_lessOf w g y.h] at hm)
    refine ⟨?_, hview, hlen, hcap, ⟨Nat.le_of_eq hr.1.symm, fun c hc => ?_⟩, fun h hh => ?_⟩
    · -- The writer's entry gets its new length, the rest of the ghost stays.
      have hshape : shape (Handle.mut r.2).h = shape (Handle.mut b).h := by
        simp only [Handle.h, shape, hptr, hown]
        unfold cap at hcap
        rw [usize_ext hcap]
      have hrep0 := rep_of_bufsAt hbg (List.mem_cons_self ..)
      simp only [Handle.h, repH] at hrep0
      have hv := hr.toCells.cellsLess g.over
      have hrep1 := hv.repMut_mono hrep0
      have hbytes : (bytesAt (cellsLess D (cellsOf (withBytes w a slot x
          (storeAt bl (src.toList.map some) (o + len b)))) g.over) b.ptr (len b + src.size)).isSome
          = true := by
        rw [bytesAt_cellsLess]
        have h0 := rep_of_bufsAt hbg (List.mem_cons_self ..)
        simp only [Handle.h, repH] at h0
        obtain ⟨hb0, -, -, -⟩ := repMut_facts h0
        rw [lessOf, bytesAt_cellsLess] at hb0
        obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hb0
        have hv' : view (withBytes w a slot x (storeAt bl (src.toList.map some) (o + len b)))
            (.mut r.2) = some (bs.toArray ++ src) := by
          rw [hview]; simp [view, Handle.h, viewBytes, hbs]
        have hlen' : r.2.len.val.toNat = len b + src.size := hlen
        simp only [view, Handle.h, viewBytes, hptr, hlen', Option.map_eq_some_iff] at hv'
        obtain ⟨l', hl', -⟩ := hv'
        rw [hl']; rfl
      have hrep : repH D (cellsLess D (cellsOf (withBytes w a slot x
          (storeAt bl (src.toList.map some) (o + len b)))) g.over) (Handle.mut r.2).h = true := by
        simp only [Handle.h, repH, hptr, hown]
        have : r.2.len.val.toNat = len b + src.size := hlen
        rw [this]
        have hc' : r.2.cap.val.toNat = b.cap.val.toNat := hcap
        rw [hc']
        exact repMut_len hrep1 (by unfold len cap at *; omega) hbytes
      have hlive := live_rewrite (e' := (i, (Handle.mut r.2).h)) hr.toCells hk rfl hshape hrep hbg.1
      refine ⟨⟨i, ⟨g.held.set (g.held.idxOf (i, (Handle.mut b).h)) (i, (Handle.mut r.2).h),
        g.over⟩, hlive, hbg.2.1, rest, ?_⟩, hcn.swap trivial⟩
      exact perm_set hk hperm
    · -- Keeps: the block is in no footprint of `hs`.
      have hca : c ≠ a := by
        intro he
        subst he
        obtain ⟨h, hh, e, he, hm⟩ := mem_foot.mp hc
        exact hnot h hh e he hm
      exact hr.2.1 c hca
    · -- Unmoved: the bytes of `hs` are outside the block.
      refine view_congr fun e he => ?_
      obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
      exact viewBytes_rewrite hr (hnot h hh _ he) hy


/-! ## The companions -/

/-- `put_stays` of `Std/BufferLawsGuar.lean` over the generated code, with the premises it
needs: the handle is valid, `src` has fewer than `2 ^ 63` bytes. A normal return changed only
cells that `b` reaches. -/
theorem put_stays {w : World} {b : IoBufMut} {hs : List Handle} (src : Array U8)
    (hb : Bufs w (.mut b :: hs)) (hsrc : src.size < 2 ^ 63) :
    wp (bytes.buf.buf_mut.BufMut.put_slice b src) (staysPost (foot w [.mut b]) w) w := by
  have hsrc' : src.size ≤ isizeMax := by unfold isizeMax; omega
  exact wp_mono (put_slice_handle src hb (mut_nonnull hb) hsrc') (fun _ _ h => h.2.2.2.2.2)
    (fun _ => trivial) (fun _ h => h.elim) (fun h => h.elim)

/-- `put_fresh` of `Std/BufferLawsGuar.lean` over the generated code, with the premises of
`put_stays`: the returned handle reaches the cells of `b`. -/
theorem put_fresh {w : World} {b : IoBufMut} {hs : List Handle} (src : Array U8)
    (hb : Bufs w (.mut b :: hs)) (hsrc : src.size < 2 ^ 63) :
    wp (bytes.buf.buf_mut.BufMut.put_slice b src)
      (freshPost (foot w [.mut b]) w fun r => [.mut r.2]) w := by
  have hsrc' : src.size ≤ isizeMax := by unfold isizeMax; omega
  refine wp_mono (put_slice_world src hb hsrc') ?_ (fun _ => trivial) (fun _ h => h.elim)
    (fun h => h.elim)
  rintro r w' ⟨hptr, -, hown, -, -, hcase⟩
  have hf : ∀ v : World, foot v [.mut r.2] = foot v [.mut b] := by
    intro v; simp [foot, footOf, Handle.h, footH, hptr, hown]
  intro c hc
  left
  rw [hf] at hc
  rcases hcase with ⟨-, rfl⟩ | ⟨-, a, base, s, o, x, bl, slot, hp, hslot, hx, hcx, hfit, rfl⟩
  · exact hc
  · have hg := grown_storeAt (src := src.toList) (off := o + len b) (by simp; omega)
    have hr := rewrite_withBytes hslot hx hcx hg
    simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil] at hc ⊢
    rwa [footH_rewrite hr] at hc

/-- An `IoBufMut` whose pointer names cell 1 of `dangGood`, a record: its "block" holds a
typed value. -/
def ubMut : IoBufMut := ⟨.into 1 8 8 0, 0, 8, ⟨.addr (8 * 2 ^ 24 + 1)⟩⟩

theorem put_ub_run : (bytes.buf.buf_mut.BufMut.put_slice ubMut #[1]).run 60 dangGood = .ub := by
  rfl

/-- `put_stays` as `Std/BufferLawsGuar.lean` states it, without a premise, is false for the
generated code: `put_slice` of a handle whose block does not exist is undefined behaviour,
which no `wp` post admits. The same holds of every companion law stated without `Bufs`. -/
theorem put_stays_false :
    ¬ ∀ (b : IoBufMut) (src : Array U8) (w : World),
      wp (bytes.buf.buf_mut.BufMut.put_slice b src) (staysPost (foot w [.mut b]) w) w := by
  intro h
  have h1 := h ubMut #[1] dangGood
  unfold wp at h1
  rw [M.result_eq_run _ _ 60 (by rw [put_ub_run]; exact fun h => nomatch h), put_ub_run] at h1
  exact h1

/-- The generated `put_slice` with the drops its caller lends is the call with none, under one scope
of those drops on the handle it was given: its only panics come before its write. -/
theorem put_slice_lent (b : IoBufMut) (src : Array U8) (lent : List (IoBufMut → M Unit)) :
    IoBufMut.BufMut.put_slice b src lent =
      M.unwinding (lent.map fun e => e b) (IoBufMut.BufMut.put_slice b src []) := by
  unfold IoBufMut.BufMut.put_slice
  simp only [List.map_nil, M.unwinding_nil, M.unwinding_bind, M.unwinding_pure]
  congr 1; funext t30
  congr 1; funext t9
  by_cases h : t9.gt t30 = true
  · simp only [h, ite_true, M.unwinding_bind]
    congr 1; funext t14
    congr 1; funext t13
    exact t13.elim
  · simp only [h, Bool.false_eq_true, ite_false, M.unwinding_bind, M.unwinding_pure]

/-- `put_slice` of `data` into an empty buffer of capacity `data.len()` does not panic.
Premises: the handle is valid with others, `data` has fewer than `2 ^ 63` bytes, the length is zero
and the capacity is the length of `data`. -/
theorem put_slice_fit_noPanic {w : World} {b : IoBufMut} {hs : List Handle} {data : Array U8}
    (hb : Bufs w (.mut b :: hs)) (hdata : data.size < 2 ^ 63) (hlen : len b = 0)
    (hcap : cap b = (core.slice.raw_len data).val.toNat) :
    (IoBufMut.BufMut.put_slice b data []).result w ≠ .panic := by
  have hk : (core.slice.raw_len data).val.toNat = data.size :=
    raw_len_toNat (by unfold isizeMax; omega)
  intro e
  have h : wp (IoBufMut.BufMut.put_slice b data []) _ w := put_slice data hb hdata
  unfold wp at h
  rw [e] at h
  change cap b < len b + data.size at h
  rw [hcap, hlen, hk] at h
  omega

end Commonware.LawProof
