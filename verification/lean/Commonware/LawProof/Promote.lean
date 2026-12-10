import Commonware.LawProof.CloneLaw
import Commonware.LawProof.Alloc

/-!
# The first share of a descriptor `IoBuf`: promotion to a record

The generated `IoBuf::retain` of a handle whose owner cell holds a descriptor calls
`OwnerCell::promote`. It boxes a record with count 2 over the descriptor's block and stores
the record word in the cell with one compare-exchange.

```text
 w        cell c holds .addr d (descriptor: size, align, tail), view p = .into a bb s o, len n
 step 1   count cell k = |w| holds 2                             (Atomic::new)
 step 2   draw, record cell r = |w| + 1 over block a at base bb   (Box::new, Box::into_raw)
 step 3   compare-exchange of cell c: stored address d = d, so    (OwnerCell::promote)
          cell c holds the record word, answer Ok
 clone    owner cell N = |w| + 2 holds the record word            (OwnerCell::new)
```

With a stored address equal to the pointer's address (`Cell Ptr`, Core/RawPtr.lean) the
exchange cannot fail in a run of one task.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## Stepping the generated code -/

/-- The world after `Owner::with_refs(Native(base, l), u)`: a count cell that holds `u`, then the
boxed record at a drawn placement. -/
def refsW (w : World) (u : Usize) (base : Ptr) (l : Layout) : World :=
  (w.addCell ⟨Cell.enc u, .free⟩).draw.2.addCell
    ⟨Cell.enc (recBox (w.addCell ⟨Cell.enc u, .free⟩).draw.1 w.cells.length base l), .free⟩

/-- The record word `Owner::with_refs` returns. -/
def refsP (w : World) (u : Usize) : Ptr :=
  .into (w.addCell ⟨Cell.enc u, .free⟩).cells.length
    (place ⟨40, 8⟩ (w.addCell ⟨Cell.enc u, .free⟩).draw.1) 40 0

theorem refsW_length (w : World) (u : Usize) (base : Ptr) (l : Layout) :
    (refsW w u base l).cells.length = w.cells.length + 2 := by
  simp [refsW, World.addCell, World.draw]

/-- The generated `Owner::with_refs` with native storage. Ok only. -/
theorem wp_with_refs (base : Ptr) (l : Layout) (u : Usize) (Q : Post Owner) (w : World) :
    wp (Owner.with_refs (.Native base l) u) Q w = Q.ok ⟨refsP w u⟩ (refsW w u base l) := by
  unfold Owner.with_refs
  simp only [wp_bind, core.sync.atomic.Atomic_Usize.new_eq, core.mem.drop_glue_if, ↓reduceIte,
    Bool.false_eq_true, core.mem.drop_glue, drop_glue_native, M.unwinding_cons_pure,
    M.unwinding_nil]
  unfold Commonware.Sync.Atomic.new alloc.boxed.Box_Global.new Raw.boxIntoRaw Raw.fresh
  simp only [wp_bind, wp_pure, Post.bind_ok, wp_newCell, wp_draw,
    show ((⟨40, 8⟩ : Layout).valid = true) = True from by decide,
    show ((⟨40, 8⟩ : Layout).size = 0) = False from by decide, ↓reduceIte]
  rfl

/-- The generated `Descriptor::into_record_inline` of a descriptor word `d` for a view at offset
`o` of `e` bytes: the base of the block, the descriptor's layout, a record with count `u`.
Ok only. -/
theorem wp_into_record_desc {w : World} {d a bb s o : Nat} {e u : Usize} {x : Alloc}
    (hd64 : d < 2 ^ 64) (hx : allocOf w a = some x) (hl : x.live = true)
    (hoe : o + e.val.toNat + (unpack64 d).tail = (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true) (Q : Post Owner) :
    wp (Descriptor.into_record_inline ⟨addrOf (.addr d)⟩ (.into a bb s o) e u) Q w =
      Q.ok ⟨refsP w u⟩ (refsW w u (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩) := by
  have hsz : (unpack64 d).size < 2 ^ 64 := by
    show d / 2 ^ 24 < 2 ^ 64
    omega
  have hal : (unpack64 d).align < 2 ^ 64 := by
    show 2 ^ (d / 2 % 2 ^ 6) < 2 ^ 64
    exact Nat.pow_lt_pow_right (by decide) (by omega)
  have htl : (unpack64 d).tail < 2 ^ 64 := by
    show d / 2 ^ 7 % 2 ^ 17 < 2 ^ 64
    omega
  have hf : Descriptor.fields ⟨addrOf (.addr d)⟩ = pure (fieldsOf d) := by
    have := fields_eq d.toUInt64
    rwa [show d.toUInt64.toNat = d from UInt64.toNat_ofNat_of_lt' hd64] at this
  have hsz' : (UInt64.ofNat (unpack64 d).size).toNat = (unpack64 d).size :=
    UInt64.toNat_ofNat_of_lt' hsz
  have hal' : (UInt64.ofNat (unpack64 d).align).toNat = (unpack64 d).align :=
    UInt64.toNat_ofNat_of_lt' hal
  have htl' : (UInt64.ofNat (unpack64 d).tail).toNat = (unpack64 d).tail :=
    UInt64.toNat_ofNat_of_lt' htl
  have hle1 : UInt64.ofNat (unpack64 d).tail ≤ UInt64.ofNat (unpack64 d).size := by
    rw [UInt64.le_iff_toNat_le, hsz', htl']; omega
  have hst : (UInt64.ofNat (unpack64 d).size - UInt64.ofNat (unpack64 d).tail).toNat =
      (unpack64 d).size - (unpack64 d).tail := by
    rw [UInt64.toNat_sub_of_le _ _ hle1, hsz', htl']
  have hle : e.val ≤ UInt64.ofNat (unpack64 d).size - UInt64.ofNat (unpack64 d).tail := by
    rw [UInt64.le_iff_toNat_le, hst]; omega
  have hoff : (UInt64.ofNat (unpack64 d).size - UInt64.ofNat (unpack64 d).tail - e.val).toNat
      = o := by
    rw [UInt64.toNat_sub_of_le _ _ hle, hst]
    omega
  unfold Descriptor.into_record_inline Descriptor.base Descriptor.layout
  simp only [hf, pure_bind, core.num.Usize.wrapping_sub_eq, fieldsOf]
  rw [wp_bind]
  have hsub := wp_sub_back (b := bb) (s := s) (o := o) hx hl
  simp only [hoff] at hsub ⊢
  rw [hsub]
  simp only [Post.bind_ok, Layout.fromSizeAlignUnchecked, Layout.fromSizeAlign, hsz', hal', hv,
    ite_true, pure_bind]
  rw [wp_with_refs]

/-- The generated pointer compare-exchange on a cell that decodes as `.addr d`, expecting `.addr d`:
the stored address is `d` (`Ptr.dec_some_pair`), so the cell takes `new` and the answer is Ok.
No panic, no undefined behaviour, no divergence. -/
theorem wp_cas_desc {w : World} {c : Atomic Ptr} {d : Nat} {new : Ptr} {slot : CellSlot}
    (hs : w.cells[c.id]? = some slot) (hv : (Cell.dec slot.value : Option Ptr) = some (.addr d))
    (succ fail : AtomicOrdering) (hf : fail.validLoad = true)
    (Q : Post (core.result.Result Ptr Ptr)) :
    wp (ptrCompareExchange c (.addr d) new succ fail) Q w =
      Q.ok (.Ok (.addr d)) (w.setCell c.id { slot with value := Cell.enc new }) := by
  obtain ⟨v, hsv⟩ := Ptr.dec_some_pair hv
  have hv' : (Cell.dec ((Val.int (d : Int)).pair v) : Option Ptr) = some (.addr d) := by
    rw [hsv] at hv; exact hv
  unfold ptrCompareExchange
  rw [wp_bind, wp_massert]
  simp only [hf, Bool.true_eq_false, false_implies, and_true, true_implies, Post.bind_ok]
  rw [wp_bind, wp_cell]
  simp only [CellOp.step, hs, hsv, CellUpd.apply, Ptr.address, ite_true, Post.bind_ok]
  rw [wp_bind, wp_decode]
  simp only [Option.bind_some, hv', Post.bind_ok, ite_true, wp_pure]
  rfl

/-- The generated `From<Descriptor> for Owner` gives back the descriptor word. Ok only. -/
theorem from_desc_eq {d : Nat} (hd64 : d < 2 ^ 64) :
    (core.convert.From.«from» (Self := Owner) (T := Descriptor) ⟨addrOf (.addr d)⟩ : M Owner) =
      pure ⟨.addr d⟩ := by
  show Owner.From_commonware_runtime_iobuf_owner_Descriptor.«from» _ = _
  unfold Owner.From_commonware_runtime_iobuf_owner_Descriptor.«from»
  simp only [pure_bind, addrOf, usize, Ptr.address]
  rw [show d.toUInt64.toNat = d from UInt64.toNat_ofNat_of_lt' hd64]

/-- The world after the promotion of the descriptor in cell `c` (slot `slot`): the record with
count 2 over the block at `base`, and cell `c` holding its word. -/
def promW (w : World) (c : Nat) (slot : CellSlot) (base : Ptr) (l : Layout) : World :=
  (refsW w 2 base l).setCell c { slot with value := Cell.enc (refsP w 2) }

theorem refsW_cell {w : World} {i : Nat} {slot : CellSlot} (u : Usize) (base : Ptr) (l : Layout)
    (hs : w.cells[i]? = some slot) : (refsW w u base l).cells[i]? = some slot := by
  have hi : i < w.cells.length := (List.getElem?_eq_some_iff.mp hs).1
  simp only [refsW, World.addCell, World.draw]
  rw [List.getElem?_append_left (by simp; omega), List.getElem?_append_left hi, hs]

/-- The generated `OwnerCell::promote` of a descriptor `d` that cell `cc` holds, for the view at
offset `o` of `e` bytes: a record with count 2 over the block, stored in the cell. Ok only. -/
theorem wp_promote_desc {w : World} {cc : OwnerCell} {slot : CellSlot} {d a bb s o : Nat}
    {e : Usize} {x : Alloc} (hd64 : d < 2 ^ 64) (hx : allocOf w a = some x) (hl : x.live = true)
    (hoe : o + e.val.toNat + (unpack64 d).tail = (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true)
    (hs : w.cells[cc._0.id]? = some slot)
    (hdec : (Cell.dec slot.value : Option Ptr) = some (.addr d)) (Q : Post Owner) :
    wp (OwnerCell.promote cc ⟨addrOf (.addr d)⟩ (.into a bb s o) e) Q w =
      Q.ok ⟨refsP w 2⟩
        (promW w cc._0.id slot (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩) := by
  unfold OwnerCell.promote
  rw [wp_bind, wp_into_record_desc hd64 hx hl hoe hv]
  simp only [Post.bind_ok]
  rw [wp_bind, from_desc_eq hd64, wp_pure]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_cas_desc (refsW_cell 2 _ _ hs) hdec _ _ rfl]
  simp only [Post.bind_ok, wp_pure]
  rfl

/-- The generated `IoBuf::retain` of a handle whose owner cell holds the descriptor `d`: the
promotion. Ok only. -/
theorem wp_retain_desc {w : World} {b : IoBuf} {slot : CellSlot} {d a bb s o : Nat} {x : Alloc}
    (hptr : b.ptr = .into a bb s o) (hd : d % 2 = 1) (hd64 : d < 2 ^ 64)
    (hx : allocOf w a = some x) (hl : x.live = true)
    (hoe : o + b.len.val.toNat + (unpack64 d).tail = (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true)
    (hs : w.cells[b.owner._0.id]? = some slot)
    (hdec : (Cell.dec slot.value : Option Ptr) = some (.addr d)) (Q : Post Owner) :
    wp (IoBuf.retain b) Q w =
      Q.ok ⟨refsP w 2⟩
        (promW w b.owner._0.id slot (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩) := by
  have hc : cellAs (T := Ptr) w b.owner._0.id = some (.addr d) := by
    unfold cellAs; rw [hs]; exact hdec
  unfold IoBuf.retain
  rw [wp_bind, wp_owner_load _ hc]
  simp only [Post.bind_ok]
  rw [wp_bind, descriptor_eq, wp_pure]
  simp only [Post.bind_ok, Ptr.address, hd, ite_true]
  unfold IoBuf.promote
  simp only [pure_bind, bind_pure]
  rw [hptr, wp_promote_desc hd64 hx hl hoe hv hs hdec]

/-- The generated clone of a handle whose owner cell holds the descriptor `d`: the promotion,
then a new owner cell that holds the record word. Ok only: no panic, no undefined behaviour, no
divergence, no crash. -/
theorem wp_clone_desc {w : World} {b : IoBuf} {slot : CellSlot} {d a bb s o : Nat} {x : Alloc}
    (hptr : b.ptr = .into a bb s o) (hd : d % 2 = 1) (hd64 : d < 2 ^ 64)
    (hx : allocOf w a = some x) (hl : x.live = true)
    (hoe : o + b.len.val.toNat + (unpack64 d).tail = (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true)
    (hs : w.cells[b.owner._0.id]? = some slot)
    (hdec : (Cell.dec slot.value : Option Ptr) = some (.addr d)) (Q : Post IoBuf) :
    wp (core.clone.Clone.clone b) Q w =
      Q.ok ⟨b.ptr, b.len, ⟨⟨w.cells.length + 2⟩⟩⟩
        ((promW w b.owner._0.id slot (.into a bb s 0)
          ⟨(unpack64 d).size, (unpack64 d).align⟩).addCell ⟨Cell.enc (refsP w 2), .free⟩) := by
  show wp (IoBuf.Clone.clone b) Q w = _
  unfold IoBuf.Clone.clone
  rw [wp_bind, wp_retain_desc hptr hd hd64 hx hl hoe hv hs hdec]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_owner_new]
  simp [promW, World.setCell, refsW_length]

/-! ## What `Bufs` gives the generated clone -/

/-- What `Bufs` gives about the owner word of a held `IoBuf`, as the generated clone reads it:
empty, a descriptor over a live block, or a record whose count cell holds a count. -/
theorem clone_word_cases {w : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost}
    (hbg : BufsAt w (.buf b :: hs) i g) :
    ∃ word, cellAs (T := Ptr) w b.owner._0.id = some word ∧
      (word = .addr 0 ∨
       (∃ d a bb s o x slot, word = .addr d ∧ b.ptr = .into a bb s o ∧ d % 2 = 1 ∧ d < 2 ^ 64 ∧
         allocOf w a = some x ∧ x.live = true ∧
         o + b.len.val.toNat + (unpack64 d).tail = (unpack64 d).size ∧
         (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true ∧
         w.cells[b.owner._0.id]? = some slot ∧
         (Cell.dec slot.value : Option Ptr) = some (.addr d)) ∨
       (∃ r rv, ∃ u : Usize, ∃ lk, recordAt D w word = some (r, rv) ∧
         w.cells[rv.refs.id]? = some ⟨Cell.enc u, lk⟩)) := by
  have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  have hR := raisedTo_lessOf w g
  unfold Handle.h repH at hrep
  obtain ⟨word, hcw0, hrb⟩ := any_some_of hrep
  have hcw : cellAs (T := Ptr) w b.owner._0.id = some word := by
    rw [← cellAs_ptr_cellsLess D w g.over]; exact hcw0
  refine ⟨word, hcw, ?_⟩
  unfold repBuf at hrb
  rcases Bool.or_eq_true_iff.mp hrb with hcore | hext
  · rcases (repBufCore_facts hcore).raise hR with h0 |
      ⟨d, a, bb, s, o, x, bl, hw, hp, hd, hd64, hx, hl, -, -, -, -, hoe, -, hv, -⟩ |
      ⟨r, refs, a, bb, l, xa, u, bl, hrec, hu, -⟩
    · exact .inl h0
    · subst hw
      unfold cellAs at hcw
      cases hs' : w.cells[b.owner._0.id]? with
      | none => rw [hs'] at hcw; cases hcw
      | some slot =>
        rw [hs'] at hcw
        exact .inr (.inl ⟨d, a, bb, s, o, x, slot, rfl, hp, hd, hd64, hx, hl, hoe, hv, rfl, hcw⟩)
    · obtain ⟨lk, hk⟩ := usize_holds hu
      exact .inr (.inr ⟨r, _, u, lk, hrec, hk⟩)
  · cases hrecL : recordAt D (lessOf w g) word with
    | none => rw [hrecL] at hext; cases hext
    | some e =>
      obtain ⟨r, refs, st⟩ := e
      cases st with
      | native _ _ => rw [hrecL] at hext; cases hext
      | external bs =>
        rw [hrecL] at hext
        simp only [Bool.and_eq_true] at hext
        obtain ⟨⟨⟨⟨-, hco⟩, -⟩, -⟩, -⟩ := hext
        have hrec : recordAt D w word = some (r, ⟨refs, .external bs⟩) := by
          rw [recordAt_shape hR.1]; exact hrecL
        obtain ⟨k, hk, -⟩ := any_some_of hco
        obtain ⟨k', hk', -⟩ := hR.2 refs k hk
        unfold countAt at hk'
        obtain ⟨u, hu, -⟩ := Option.map_eq_some_iff.mp hk'
        obtain ⟨lk, hlk⟩ := usize_holds hu
        exact .inr (.inr ⟨r, _, u, lk, hrec, hlk⟩)

/-! ## What the clone leaves of the world -/

theorem owner_mem_foot (w : World) (b : IoBuf) : b.owner._0.id ∈ foot w [.buf b] := by
  simp only [foot_cons_eq, foot_nil, List.append_nil, footOf]
  exact List.mem_cons_self ..

/-- The count cell of the record that the owner cell of `b` names is a cell of `b`'s foot. -/
theorem refs_mem_foot {w : World} {b : IoBuf} {word : Ptr} {r : Nat} {rv : RecordV}
    (hc : cellAs (T := Ptr) w b.owner._0.id = some word) (hrec : recordAt D w word = some (r, rv)) :
    rv.refs.id ∈ foot w [.buf b] := by
  obtain ⟨⟨bb, s, rfl⟩, hro, -⟩ := recordAt_spec hrec
  simp only [foot_cons_eq, foot_nil, List.append_nil, footOf]
  show rv.refs.id ∈ b.owner._0.id :: (allocId b.ptr).toList ++
      (recordId (cellAs (T := Ptr) w b.owner._0.id)).toList.flatMap (recordFoot D w)
  rw [hc]
  apply List.mem_cons_of_mem
  apply List.mem_append_right
  simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil]
  unfold recordFoot recordCells
  rw [hro]
  simp

theorem stays_addCell (fp : List Nat) (w : World) (s : CellSlot) : Stays fp w (w.addCell s) := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, Nat.le_refl _, ?_, ?_⟩
  · simp [World.addCell]
  · intro c hc _
    show (w.cells ++ [s])[c]? = _
    rw [List.getElem?_append_left hc]

/-- The world of the descriptor clone leaves every cell of `w` but cell `c`. -/
theorem stays_cloneDesc {fp : List Nat} {w : World} {c : Nat} (slot : CellSlot) (base : Ptr)
    (l : Layout) (s : CellSlot) (hc : c ∈ fp) : Stays fp w ((promW w c slot base l).addCell s) := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_, ?_⟩
  · simp [promW, refsW, World.setCell, World.addCell, World.draw]
  · simp [promW, refsW, World.setCell, World.addCell, World.draw]
    omega
  · intro i hi hif
    have hne : c ≠ i := fun h => hif (h ▸ hc)
    simp only [promW, refsW, World.setCell, World.addCell, World.draw]
    rw [List.getElem?_append_left (by
          simp only [List.length_set, List.length_append, List.length_cons, List.length_nil]
          omega),
      List.getElem?_set_ne hne, List.getElem?_append_left (by
          simp only [List.length_append, List.length_cons, List.length_nil]
          omega),
      List.getElem?_append_left hi]

/--
`clone_stays` of `Std/BufferLawsGuar.lean` over the generated code: a clone changes no cell that
existed outside the foot of `b`.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: ok (the owner cell of `b` on a promotion, its count cell on a record word, new cells),
or the abort after the increment of a count above `MAX_REFCOUNT` (the post accepts it). No panic,
no undefined behaviour, no divergence.
-/
theorem clone_stays (b : IoBuf) (w : World) {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    wp (core.clone.Clone.clone b) (staysPost (foot w [.buf b]) w) w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  obtain ⟨word, hcw, h0 | ⟨d, a, bb, s, o, x, slot, rfl, hp, hd, hd64, hx, hl, hoe, hv, hsl, hdec⟩ |
    ⟨r, rv, u, lk, hrec, hk⟩⟩ := clone_word_cases hbg
  · subst h0
    rw [wp_clone_null hcw]
    exact stays_addCell _ _ _
  · rw [wp_clone_desc hp hd hd64 hx hl hoe hv hsl hdec]
    exact stays_cloneDesc _ _ _ _ (owner_mem_foot w b)
  · rw [wp_clone_record hcw hrec hk]
    split
    · trivial
    · exact (stays_count _ (refs_mem_foot hcw hrec)).trans (stays_addCell _ _ _)

/-! ## The cells the handles reach after a clone -/

theorem foot_buf_eq (w : World) (b : IoBuf) :
    foot w [.buf b] = b.owner._0.id :: (allocId b.ptr).toList ++
      (recordId (cellAs (T := Ptr) w b.owner._0.id)).toList.flatMap (recordFoot D w) := by
  simp only [foot_cons_eq, foot_nil, List.append_nil, footOf]
  rfl

theorem alloc_mem_foot {w : World} {b : IoBuf} {a : Nat} (ha : allocId b.ptr = some a) :
    a ∈ foot w [.buf b] := by
  rw [foot_buf_eq, ha]
  exact List.mem_cons_of_mem _ (List.mem_append_left _ (List.mem_singleton_self _))

theorem recordFoot_mem_foot {w : World} {b : IoBuf} {word : Ptr} {r : Nat}
    (hc : cellAs (T := Ptr) w b.owner._0.id = some word) (hr : recordId (some word) = some r)
    {x : Nat} (hx : x ∈ recordFoot D w r) : x ∈ foot w [.buf b] := by
  rw [foot_buf_eq, hc, hr]
  exact List.mem_cons_of_mem _ (List.mem_append_right _ (by simpa using hx))

/-- The world after the generated clone of a descriptor `IoBuf`. -/
def cloneDescW (w : World) (c : Nat) (slot : CellSlot) (base : Ptr) (l : Layout) : World :=
  (promW w c slot base l).addCell ⟨Cell.enc (refsP w 2), .free⟩

theorem refsP_eq (w : World) :
    refsP w 2 = .into (w.cells.length + 1)
      (place ⟨40, 8⟩ (w.addCell ⟨Cell.enc (2 : Usize), .free⟩).draw.1) 40 0 := by
  simp [refsP, World.addCell]

theorem allocOf_cloneDesc_rec {w : World} {c : Nat} (slot : CellSlot) (base : Ptr) (l : Layout)
    (hc : c < w.cells.length) :
    allocOf (cloneDescW w c slot base l) (w.cells.length + 1) =
      some (recBox (w.addCell ⟨Cell.enc (2 : Usize), .free⟩).draw.1 w.cells.length base l) := by
  unfold allocOf Rep.cellAs
  simp only [cloneDescW, promW, refsW, World.setCell, World.addCell, World.draw]
  rw [List.getElem?_append_left (by
      simp only [List.length_set, List.length_append, List.length_cons, List.length_nil]
      omega),
    List.getElem?_set_ne (by omega)]
  rw [List.getElem?_append_right (by simp), List.length_append, List.length_singleton,
    Nat.sub_self, List.getElem?_cons_zero, Option.bind_some]
  exact Cell.dec_enc _

theorem recordOf_cloneDesc {w : World} {c : Nat} (slot : CellSlot) (base : Ptr) (l : Layout)
    (hc : c < w.cells.length) :
    recordOf D (cloneDescW w c slot base l) (w.cells.length + 1) =
      some ⟨⟨w.cells.length⟩, .native base l⟩ := by
  unfold recordOf
  rw [allocOf_cloneDesc_rec slot base l hc, Option.bind_some]
  show (if recordTag == recordTag then D.record (Cell.enc (nativeRec _ _ _)) else none) = _
  simp only [beq_self_eq_true, ↓reduceIte, D, Cell.dec_enc, Option.map_some]
  rfl

theorem cellAs_cloneDesc_c {w : World} {c : Nat} (slot : CellSlot) (base : Ptr) (l : Layout)
    (hc : c < w.cells.length) :
    cellAs (T := Ptr) (cloneDescW w c slot base l) c = some (refsP w 2) := by
  unfold Rep.cellAs
  simp only [cloneDescW, promW, refsW, World.setCell, World.addCell, World.draw]
  rw [List.getElem?_append_left (by
      simp only [List.length_set, List.length_append, List.length_cons, List.length_nil]
      omega),
    List.getElem?_set_self (by simp; omega)]
  simp

theorem cellAs_cloneDesc_new {w : World} {c : Nat} (slot : CellSlot) (base : Ptr) (l : Layout) :
    cellAs (T := Ptr) (cloneDescW w c slot base l) (w.cells.length + 2) = some (refsP w 2) := by
  unfold Rep.cellAs
  simp only [cloneDescW, promW, refsW, World.setCell, World.addCell, World.draw]
  rw [List.getElem?_append_right (by simp)]
  simp

theorem recordFoot_cloneDesc {w : World} {c a bb s : Nat} (slot : CellSlot) (l : Layout)
    (hc : c < w.cells.length) :
    recordFoot D (cloneDescW w c slot (.into a bb s 0) l) (w.cells.length + 1) =
      [w.cells.length + 1, w.cells.length, a] := by
  unfold recordFoot recordCells
  rw [recordOf_cloneDesc slot _ l hc]
  rfl

/-- After the clone of a descriptor `IoBuf`, a handle over the view of `b` whose owner cell holds
the record word reaches the cells of `b` and new ones. -/
theorem footFrom_cloneDesc {w : World} {b : IoBuf} {c a bb s o N : Nat} (slot : CellSlot)
    (l : Layout) (hp : b.ptr = .into a bb s o) (hc : c < w.cells.length)
    (hN : cellAs (T := Ptr) (cloneDescW w c slot (.into a bb s 0) l) N = some (refsP w 2))
    (hNf : N ∈ foot w [.buf b] ∨ w.cells.length ≤ N) :
    ∀ x ∈ foot (cloneDescW w c slot (.into a bb s 0) l) [.buf ⟨b.ptr, b.len, ⟨⟨N⟩⟩⟩],
      x ∈ foot w [.buf b] ∨ w.cells.length ≤ x := by
  intro x hx
  rw [foot_buf_eq] at hx
  change x ∈ N :: (allocId b.ptr).toList ++ (recordId (cellAs (T := Ptr)
    (cloneDescW w c slot (.into a bb s 0) l) N)).toList.flatMap (recordFoot D _) at hx
  rw [hN, refsP_eq] at hx
  simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
    List.append_nil] at hx
  rw [recordFoot_cloneDesc slot l hc, hp] at hx
  have ha : allocId b.ptr = some a := by rw [hp]; rfl
  simp only [allocId, Option.toList_some, List.cons_append, List.nil_append, List.mem_cons,
    List.not_mem_nil, or_false] at hx
  rcases hx with rfl | rfl | rfl | rfl | rfl
  · exact hNf
  · exact .inl (alloc_mem_foot ha)
  · exact .inr (by omega)
  · exact .inr (Nat.le_refl _)
  · exact .inl (alloc_mem_foot ha)

theorem lt_of_cellAs {T : Type} [Cell T] {w : World} {c : Nat} {x : T}
    (h : cellAs (T := T) w c = some x) : c < w.cells.length := by
  unfold cellAs at h
  cases hs : w.cells[c]? with
  | none => rw [hs] at h; cases h
  | some s => exact (List.getElem?_eq_some_iff.mp hs).1

/-- After a clone that keeps every allocation and the word of `b`, and puts the same word in a
new cell `N`, both handles reach the cells of `b` and new ones. -/
theorem footFrom_sameWord {w w' : World} {b : IoBuf} {word : Ptr} {N : Nat}
    (ha : ∀ a, allocOf w' a = allocOf w a)
    (hc : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hc' : cellAs (T := Ptr) w' b.owner._0.id = some word)
    (hN : cellAs (T := Ptr) w' N = some word) (hNf : w.cells.length ≤ N) :
    FootFrom (foot w [.buf b]) w w' [.buf ⟨b.ptr, b.len, ⟨⟨N⟩⟩⟩] ∧
      FootFrom (foot w [.buf b]) w w' [.buf b] := by
  have hrf := recordFoot_congr (D' := D) ha
  constructor
  · intro x hx
    rw [foot_buf_eq] at hx
    change x ∈ N :: (allocId b.ptr).toList ++
      (recordId (cellAs (T := Ptr) w' N)).toList.flatMap (recordFoot D w') at hx
    rw [hN, hrf] at hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact .inr hNf
    · left; rw [foot_buf_eq, hc]; exact List.mem_cons_of_mem _ hx
  · intro x hx
    rw [foot_buf_eq, hc', hrf] at hx
    left; rw [foot_buf_eq, hc]; exact hx

/-- The cells both handles reach after the generated clone, for every owner word. Premise:
`Bufs w (.buf b :: hs)`. The crash is the abort after the increment of a count above
`MAX_REFCOUNT`. -/
theorem clone_feet (b : IoBuf) (w : World) {hs : List Handle} (hb : Bufs w (.buf b :: hs))
    (Q : Post IoBuf)
    (hok : ∀ y w', FootFrom (foot w [.buf b]) w w' [.buf y] →
      FootFrom (foot w [.buf b]) w w' [.buf b] → Q.ok y w')
    (hcr : ∀ w', Q.crash w') : wp (core.clone.Clone.clone b) Q w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  obtain ⟨word, hcw, h0 | ⟨d, a, bb, s, o, x, slot, rfl, hp, hd, hd64, hx, hl, hoe, hv, hsl, hdec⟩ |
    ⟨r, rv, u, lk, hrec, hk⟩⟩ := clone_word_cases hbg
  · subst h0
    rw [wp_clone_null hcw]
    have hg := grows_addCell w (.addr 0) .free
    have hlt := lt_of_cellAs hcw
    obtain ⟨h1, h2⟩ := footFrom_sameWord hg.alloc hcw (by rw [hg.ptr_lt hlt]; exact hcw)
      (cellAs_addCell w _ _) (Nat.le_refl _)
    exact hok _ _ h1 h2
  · rw [wp_clone_desc hp hd hd64 hx hl hoe hv hsl hdec]
    have hlt : b.owner._0.id < w.cells.length := (List.getElem?_eq_some_iff.mp hsl).1
    exact hok _ _
      (footFrom_cloneDesc slot _ hp hlt (cellAs_cloneDesc_new slot _ _) (.inr (by omega)))
      (footFrom_cloneDesc (N := b.owner._0.id) slot _ hp hlt (cellAs_cloneDesc_c slot _ _ hlt)
        (.inl (owner_mem_foot w b)))
  · rw [wp_clone_record hcw hrec hk]
    split
    · exact hcr _
    · have hg := grows_addCell (upAt w rv.refs.id u lk) word .free
      have hlt := lt_of_cellAs hcw
      have hlen := upAt_length w rv.refs.id u lk
      have ha : ∀ a, allocOf ((upAt w rv.refs.id u lk).addCell ⟨Cell.enc word, .free⟩) a =
          allocOf w a := fun a => by rw [hg.alloc]; exact allocOf_count hk a
      have hN := cellAs_addCell (upAt w rv.refs.id u lk) word .free
      rw [hlen] at hN
      obtain ⟨h1, h2⟩ := footFrom_sameWord ha hcw
        (by rw [hg.ptr_lt (by rw [hlen]; exact hlt)]; unfold upAt; rw [ptr_count hk]; exact hcw)
        hN (Nat.le_refl _)
      exact hok _ _ h1 h2

/--
`clone_fresh` of `Std/BufferLawsGuar.lean` over the generated code: the new handle reaches the
cells of `b` and new ones.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: ok, or the abort after the increment of a count above `MAX_REFCOUNT` (accepted). No
panic, no undefined behaviour, no divergence.
-/
theorem clone_fresh (b : IoBuf) (w : World) {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    wp (core.clone.Clone.clone b) (freshPost (foot w [.buf b]) w fun y => [.buf y]) w :=
  clone_feet b w hb _ (fun _ _ h _ => h) (fun _ => trivial)

/--
`clone_foot` of `Std/BufferLawsGuar.lean` over the generated code: afterwards `b` reaches its own
cells and new ones (on a promotion its cell names the new record, its count cell and its block).
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: as `clone_fresh`.
-/
theorem clone_foot (b : IoBuf) (w : World) {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    wp (core.clone.Clone.clone b) (freshPost (foot w [.buf b]) w fun _ => [.buf b]) w :=
  clone_feet b w hb _ (fun _ _ _ h => h) (fun _ => trivial)

end Commonware.LawProof
