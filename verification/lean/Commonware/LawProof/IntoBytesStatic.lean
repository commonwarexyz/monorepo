import Commonware.LawProof.IntoBytes
import Commonware.LawProof.Block
import Commonware.LawProof.BytesLaws

/-!
# `From<IoBuf> for Bytes` on the static path

An `IoBuf` with readable bytes and the empty owner word views a `'static` region. The generated
code reads the view (`slice::from_raw_parts`), makes `Bytes::from_static` of it, then drops the
`IoBuf`. The model gives each `'static` slice its own read-only allocation (`Raw.staticSlice`),
so the `Bytes` shows the same bytes from a new cell:

```text
 cell      0 ............................ n-1 | n
 before    the IoBuf's region, counts, words  |
 after     the same                           | read-only copy of the view, not of the heap:
                                              | the view of the new static Bytes
```

The new cell is no record (`recordAt_staticW`), so every reference past the limit lowers the same
count (`live_ext`). The static `Bytes` claims no cell, and its allocation is new, so no list of
`Inv` names it (`live_newStatic`). The drop of the `IoBuf` is the law `drop_buf`.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The allocation that `Bytes::from_static` makes for `v` at the drawn placement `k`. -/
def staticAlloc (v : Array U8) (k : Nat) : Alloc :=
  { base := place ⟨v.size, 1⟩ k, layout := ⟨v.size, 1⟩, live := true, writable := false,
    heap := false, content := .bytes (v.toList.map some) }

/-- The world after `Bytes::from_static(v)`: one draw and the new cell. -/
def staticW (w : World) (v : Array U8) : World :=
  w.draw.2.addCell ⟨Cell.enc (staticAlloc v w.draw.1), .free⟩

/-- The pointer of `Bytes::from_static(v)`: the first byte of the new cell. -/
def staticP (w : World) (v : Array U8) : Ptr :=
  .into w.cells.length (place ⟨v.size, 1⟩ w.draw.1) v.size 0

/-- `Bytes::from_static` of a slice of 1 to `isize::MAX` bytes. Ok only. -/
theorem wp_fromStatic {v : Array U8} (h0 : v.size ≠ 0) (hv : v.size ≤ isizeMax)
    (Q : Post RawBytes.Bytes) (w : World) :
    wp (Bytes.fromStatic v) Q w = Q.ok ⟨staticP w v, v.size, .static⟩ (staticW w v) := by
  unfold Bytes.fromStatic staticSlice fresh
  simp only [hv, h0, ↓reduceIte, wp_bind, wp_draw, Post.bind_ok, wp_newCell, wp_pure]
  rfl

theorem recordAt_staticW (D' : Decoders) (w : World) (v : Array U8) :
    Rep.recordAt D' (cellsOf (staticW w v)) = Rep.recordAt D' (cellsOf w) :=
  recordAt_snocBytes rfl fun x hx => by
    rw [Cell.dec_enc, Option.some.injEq] at hx
    exact ⟨_, by rw [← hx]; rfl⟩

theorem allocOf_staticW (w : World) (v : Array U8) :
    allocOf (staticW w v) w.cells.length = some (staticAlloc v w.draw.1) := by
  unfold allocOf Rep.cellAs
  show ((w.cells ++
      [(⟨Cell.enc (staticAlloc v w.draw.1), .free⟩ : CellSlot)])[w.cells.length]?).bind
    (fun s => Cell.dec s.value) = _
  rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self, List.getElem?_cons_zero,
    Option.bind_some]
  exact Cell.dec_enc _

/-- The new cell holds `v`, written. -/
theorem bytesAt_staticAlloc {u : World} {v : Array U8} {a k : Nat}
    (hx : allocOf u a = some (staticAlloc v k)) (h0 : v.size ≠ 0) :
    bytesAt u (.into a (place ⟨v.size, 1⟩ k) v.size 0) v.size = some v.toList := by
  unfold bytesAt
  split
  · rename_i h; exact absurd h h0
  · simp only [hx, Option.bind_some, Alloc.region, staticAlloc, List.length_map,
      Array.length_toList, Nat.zero_add, Nat.le_refl, decide_true, Bool.and_self, ↓reduceIte,
      List.drop_zero]
    rw [List.take_of_length_le (by simp), allInit_map_some]

/-- `Rep` of the static `Bytes` over the new cell. -/
theorem repBytes_staticAlloc {D' : Decoders} {u : World} {v : Array U8} {a k : Nat}
    (hx : allocOf u a = some (staticAlloc v k)) (h0 : v.size ≠ 0) (hv : v.size ≤ isizeMax) :
    repBytes D' u ⟨.into a (place ⟨v.size, 1⟩ k) v.size 0, v.size, .static⟩ = true := by
  have hval : (Layout.mk v.size 1).valid = true :=
    layout_valid_one (by simp only [isizeMax] at hv; omega)
  obtain ⟨hb0, -, hbend⟩ := Counterexamples.place_bounds hval (Nat.pos_of_ne_zero h0) k
  have hbs := bytesAt_staticAlloc hx h0
  unfold repBytes provOk staticView
  simp only [hx, Option.any_some, hbs, Option.isSome_some]
  simp [staticAlloc, hbend, hv, hb0, Nat.pos_of_ne_zero h0, hval, Nat.mod_one]

/-- (F) The counting layer after `Bytes::from_static(v)` with task `i` holding the new `Bytes`. -/
theorem live_newStatic {w : World} {g : Ghost} {i : Nat} {v : Array U8} (hl : Live D (w, g))
    (h0 : v.size ≠ 0) (hv : v.size ≤ isizeMax) :
    Live D (staticW w v, ⟨g.held ++ [(i, staticB (staticP w v) v.size)], g.over⟩) := by
  have hE : Ext (cellsOf w) (cellsOf (staticW w v)) := ⟨[_], rfl⟩
  have hrec := recordAt_staticW D w v
  have hov : ∀ e ∈ g.over, overCell D (cellsOf (staticW w v)) e.2 = overCell D (cellsOf w) e.2 :=
    fun e _ => by
      rcases e with ⟨j, y⟩
      cases y with
      | token word =>
        show (Rep.recordAt D (cellsOf (staticW w v)) word).map (·.2.refs.id) =
          (Rep.recordAt D (cellsOf w) word).map (·.2.refs.id)
        rw [hrec]
      | _ => rfl
  have hl1 := live_ext hl hE hov
  obtain ⟨hinv0, harc0, -⟩ := hl
  have hEl : Ext (lessOf w g) (lessOf (staticW w v) g) :=
    hE.cellsLess fun e he => .inl (hov e he)
  obtain ⟨hw, hR, hS⟩ := hEl.reads hinv0
  obtain ⟨hreps0, -, -, -, -⟩ := inv_parts hinv0
  have hlen : (lessOf w g).cells.length = w.cells.length := lessOf_length w g
  have hne : ∀ {c : Nat}, c < (lessOf w g).cells.length → c ≠ w.cells.length := fun hc he => by
    omega
  have hx : allocOf (lessOf (staticW w v) g) w.cells.length = some (staticAlloc v w.draw.1) := by
    unfold lessOf
    rw [allocOf_cellsLess]
    exact allocOf_staticW w v
  refine live_static hl1 (repBytes_staticAlloc hx h0 hv) (fun a ha j hj ej hs => ?_)
    (fun a ha => ?_) (fun a ha => ?_)
  · cases ha
    have hy := List.mem_of_getElem? ej
    rw [soleAlloc_shape (hw hj hy)] at hs
    exact hne (soleAlloc_lt (hreps0 hj hy) hs) rfl
  · cases ha
    refine ⟨fun hm => ?_, fun hm => ?_⟩
    · unfold sepAtomics at hm
      simp only [List.mem_append, mem_dedup] at hm
      rcases hm with (hm | hm) | hm
      · exact hne (ownerCells_lt hinv0 hm) rfl
      · rw [countCells_loc hw hR hS] at hm
        exact hne (countCells_lt hinv0 hm) rfl
      · exact hne (by rw [hlen]; exact arcCells_lt (u := cellsOf w) harc0 hm) rfl
    · unfold sepOwned at hm
      obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hm
      cases y with
      | own c => cases hyc; exact hne (owned_lt hinv0 hy) rfl
      | _ => cases hyc
  · -- the new static cell is claimed by no reference past the limit
    cases ha
    exact overFree_ext (g := g) ((Bool.and_eq_true _ _).mp harc0).2 rfl
      (fun c hc => by unfold allocOf Rep.cellAs; rw [hE.cell_lt hc]) hE.length (Nat.le_refl _)

/--
`into_bytes_view` on the static path: an `IoBuf` with readable bytes and the empty owner word
gives a static `Bytes` of the same bytes in a new read-only cell, valid with the others, which
reaches that cell only, and the drop of the `IoBuf` spares them.
Premises: the handle is valid with `hs`, has readable bytes, and its owner cell holds the empty
word. Outcomes: ok only. No panic (the view is at most `isize::MAX` bytes), no UB (its bytes
are written), no crash, no divergence.
-/
theorem into_bytes_view_static {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) (h0 : b.len.val.toNat ≠ 0)
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some (.addr 0)) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) (intoBytesPost w b hs) w := by
  have hb0 := hb
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH, Option.any_eq_true] at hrep
  obtain ⟨word, -, hrb⟩ := hrep
  obtain ⟨hf, hbs, -⟩ := repBuf_fits hrb
  obtain ⟨hnn, hn⟩ := hf.nonnull
  rw [lessOf, bytesAt_cellsLess] at hbs
  obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hbs
  have hsz : bs.toArray.size = b.len.val.toNat := by
    rw [List.size_toArray]; exact bytesAt_length hbs
  rw [from_bytes_static_eq h0 hcw, wp_bind,
    wp_unwinding_of_ok (wp_fromRawParts_of_bytesAt hbs (fun _ => hnn) hn)]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_unwinding_of_ok (fun Q =>
    wp_fromStatic (by rw [hsz]; exact h0) (by rw [hsz]; exact hn) Q w)]
  simp only [Post.bind_ok]
  rw [wp_bind]
  have hL := live_newStatic (i := i) hbg.1 (v := bs.toArray) (by rw [hsz]; exact h0)
    (by rw [hsz]; exact hn)
  obtain ⟨-, ho, rest, hp⟩ := hbg
  have hB : Bufs (staticW w bs.toArray)
      (.buf b :: .bytes ⟨staticP w bs.toArray, bs.toArray.size, .static⟩ :: hs) := by
    refine ⟨⟨i, _, hL, fun ⟨h, hh⟩ => ho ⟨h, hh⟩, rest, ?_⟩, by canons⟩
    have hp' : ((i, (Handle.buf b).h) :: (entries i hs ++ rest)).Perm g.held := hp
    show ((i, (Handle.buf b).h) :: (i, staticB (staticP w bs.toArray) bs.toArray.size) ::
      (entries i hs ++ rest)).Perm (g.held ++ [(i, staticB (staticP w bs.toArray) bs.toArray.size)])
    exact (List.Perm.swap _ _ _).trans
      ((List.perm_append_singleton _ _).symm.trans (hp'.append_right _))
  have hku := keeps_unmoved_ext (forget hb0) (w' := staticW w bs.toArray) ⟨[_], rfl⟩
  refine wp_mono (drop_buf_law hB) ?_ (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro _ w3 ⟨hb3, hsp3, hun3⟩
  simp only [Post.bind_ok, wp_pure]
  refine ⟨hb3, ?_, (spared_of_keeps hku.1).trans hsp3.tail,
    fun h hh => (hun3 h (List.mem_cons_of_mem _ hh)).trans (hku.2 h hh), fun c hc => .inr (by
      simp [foot, footOf, Handle.h, footH, bytesCells, staticP, allocId] at hc
      omega)⟩
  rw [hun3 _ (List.mem_cons_self ..)]
  have hx : allocOf (staticW w bs.toArray) w.cells.length =
      some (staticAlloc bs.toArray w.draw.1) := allocOf_staticW w bs.toArray
  have hv1 := bytesAt_staticAlloc hx (by rw [hsz]; exact h0)
  show (bytesAt _ (staticP w bs.toArray) bs.toArray.size).map List.toArray =
    (bytesAt w b.ptr b.len.val.toNat).map List.toArray
  rw [hbs]
  unfold staticP
  rw [hv1]

end Commonware.LawProof
