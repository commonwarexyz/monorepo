import Commonware.LawProof.DropMut
import Commonware.LawProof.LiveDown
import Commonware.LawProof.CountOdd
import Commonware.LawProof.CountFrame

/-!
# The drop of an `IoBuf` over the generated `iobuf`

`IoBuf::drop` reads the owner word from the owner cell, asks `Owner::drop_view` whether
this handle is the last one, and if so calls `Owner::release_unique` over its view:

```text
 word          drop_view                                release_unique      cells changed
 null          is_empty: false                          not called          none
 descriptor    true                                     frees the block     the view's block
 record        load (Acquire) reads the raw count u:
               u = 1: true                              release_record      the record (and
                                                        (count 1 asserted)  what it keeps)
               u > 1: fetch_sub (Release) returns u,    not called          the count cell:
               which is not 1: false                                        u -> u - 1
```

A native record keeps a block, freed with it. An external record keeps a `Bytes`:
`drop_in_place` empties the record, the `Bytes` drop takes one from its count and at the
last release frees its heap block or releases its owner's view, then the record is freed.

In one task the load and the `fetch_sub` read the same count, so the branch of
`drop_shared_race_final` (the `fetch_sub` returns 1) is not taken: another task
must release between them, which the rely-guarantee form describes.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## Reading a count cell -/

/-- A `usize` decodes only from its own encoding. -/
theorem usize_enc_of_dec {v : Val} {u : Usize} (h : (Cell.dec v : Option Usize) = some u) :
    v = Cell.enc u := by
  cases v with
  | unit => cases h
  | pair _ _ => cases h
  | int i =>
    have h' : (if RInt.InRange Usize i then some (RInt.ofInt i : Usize) else none) = some u := h
    split at h'
    · rename_i hr
      cases h'
      show Val.int i = Val.int (RInt.toInt (RInt.ofInt i : Usize))
      rw [RInt.toInt_ofInt_of_inRange hr]
    · cases h'

/-- A cell that `cellAs` reads as a `usize` holds its encoding. -/
theorem usize_holds {w : World} {k : Nat} {u : Usize} (h : cellAs (T := Usize) w k = some u) :
    ∃ lk, w.cells[k]? = some ⟨Cell.enc u, lk⟩ := by
  unfold cellAs at h
  cases hs : w.cells[k]? with
  | none => rw [hs] at h; cases h
  | some slot =>
    rw [hs] at h
    obtain ⟨v, lk⟩ := slot
    have h' : (Cell.dec v : Option Usize) = some u := h
    exact ⟨lk, by rw [usize_enc_of_dec h']⟩

/-! ## The generated drop, by owner word -/

/-- The generated destructor of an `IoBuf` reads the owner word, then releases the view when
`drop_view` says this was the last reference. -/
theorem wp_drop_glue_buf (b : IoBuf) {word : Ptr}
    (hc : cellAs (T := Ptr) w b.owner._0.id = some word) (Q : Post Unit) :
    wp (core.marker.Destruct.drop_glue b) Q w =
      wp (do
        if ← Owner.drop_view ⟨word⟩ then Owner.release_unique ⟨word⟩ b.ptr b.len
        else pure ()) Q w := by
  show wp (do let (_, _) ← IoBuf.Drop.drop b; pure ()) Q w = _
  unfold IoBuf.Drop.drop OwnerCell.get
  simp only [bind_assoc, pure_bind, List.map_nil, M.unwinding_nil]
  rw [wp_bind]
  unfold Atomic.get_mut
  rw [wp_bind, wp_readCell]
  unfold cellAs at hc
  rw [hc]
  simp only [Post.bind_ok, wp_pure]
  rw [wp_bind, wp_bind]
  congr 1
  congr 1
  funext t
  cases t <;> simp

section Generic

/-! The lemmas of this section hold for every destructor of owners: a nested release (inside
the drop of a share's owner) runs with the one that reaches no owner. -/

variable [OD : OwnerDrops]

/-- With a record word whose record counts 1 and keeps a native block, the generated
`release_unique` frees the block, then the record. -/
theorem wp_release_native' {w : World} {r b : Nat} {x : Alloc} {val : Val} {rg : Record}
    {lay : Layout} {a : Nat} {xa : Alloc} {p : Ptr} {e : Usize}
    (hx : allocOf w r = some x) (hl : x.live = true) (hb : x.base = b) (hh : x.heap = true)
    (hy : x.layout = ⟨40, 8⟩) (hc : x.content = .typed recordTag (some val))
    (hd : (Cell.dec val : Option Record) = some rg) (hev : b % 2 = 0) (hb0 : 0 < b)
    (hst : rg.storage = .Native (.into a xa.base lay.size 0) lay)
    (hcnt : cellAs (T := Usize) w rg.refs.id = some ⟨1⟩)
    (hxa : allocOf w a = some xa) (hla : xa.live = true) (hha : xa.heap = true)
    (hya : xa.layout = lay) (hza : 0 < lay.size) (hne : a ≠ r) (Q : Post Unit) :
    wp (Owner.release_unique ⟨.into r b 40 0⟩ p e) Q w = Q.ok () (freeAt (freeAt w a) r) := by
  have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
      wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))
        fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have gr : ∀ Q' : Post Record,
      wp (Ref.get (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))) Q' w =
        Q'.ok rg w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have hx' : allocOf (freeAt w a) r = some x := by rw [allocOf_freeAt_ne (Ne.symm hne)]; exact hx
  have hodd : ¬ (b + 0) % 2 = 1 := by omega
  have hnn : (b + 0 == 0) = false := by simp only [beq_eq_false_iff_ne]; omega
  unfold Owner.release_unique
  simp only [descriptor_eq, Ptr.address, hodd, ite_false, pure_bind, bind_pure]
  unfold Owner.release_record
  simp only [Ptr.nonNull?, Ptr.isNull, Ptr.address, hnn, Bool.false_eq_true, ite_false,
    pure_bind, bind_pure]
  rw [wp_bind, gf]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_load_usize _ hcnt _ rfl]
  have hle : Usize.le ⟨1⟩ 1 = true := by decide
  simp only [Post.bind_ok, hle, ite_true]
  rw [wp_bind, gr]
  simp only [Post.bind_ok, hst]
  rw [wp_bind, gr]
  simp only [Post.bind_ok, hst]
  rw [wp_bind, gr]
  simp only [Post.bind_ok, hst]
  rw [wp_bind, wp_dealloc hxa hla hha rfl hya rfl hza]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_dealloc hx' hl hh hb hy rfl (by decide)]
  simp only [Post.bind_ok, wp_pure]


/-! ## The parts of the proof that read no program -/


/-- With a null word the generated `drop_view` answers false and reads no cell. -/
theorem drop_view_null : Owner.drop_view ⟨.addr 0⟩ = pure false := by
  unfold Owner.drop_view Owner.drop_unless_unique
  simp [descriptor_eq, is_empty_eq, Ptr.address, core.option.Option.is_some_eq]

/-- With a descriptor word the generated `drop_view` answers true and reads no cell. -/
theorem drop_view_desc {d : Nat} (hd : d % 2 = 1) : Owner.drop_view ⟨.addr d⟩ = pure true := by
  unfold Owner.drop_view
  simp [descriptor_eq, Ptr.address, hd, core.option.Option.is_some_eq]

/-- With a record word the generated `drop_view` is `drop_unless_unique`. -/
theorem drop_view_record {D' : Decoders} {w : World} {word : Ptr} {r : Nat} {rec : RecordV}
    (h : recordAt D' w word = some (r, rec)) :
    Owner.drop_view ⟨word⟩ = Owner.drop_unless_unique ⟨word⟩ := by
  unfold Owner.drop_view
  simp [descriptor_record h, core.option.Option.is_some_eq]

/-- With a record word whose raw count is `u`, the generated `drop_unless_unique` answers true
when `u` is 1, and otherwise takes one from the count with `fetch_sub` and answers false. -/
theorem wp_drop_unless_unique {w : World} {word : Ptr} {r : Nat} {rv : RecordV} {u : Usize}
    {lk : LockState} (hrec : recordAt D w word = some (r, rv))
    (hk : w.cells[rv.refs.id]? = some ⟨Cell.enc u, lk⟩) (Q : Post Bool) :
    wp (Owner.drop_unless_unique ⟨word⟩) Q w =
      if u = 1 then Q.ok true w
      else Q.ok false (w.setCell rv.refs.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩) := by
  obtain ⟨b, x, val, rg, rfl, hx, hl, hb, hh, hy, hc, hd, hrefs, -⟩ := record_val hrec
  have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
      wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))
        fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  rw [← hrefs] at hk
  have hu : cellAs (T := Usize) w rg.refs.id = some u := by
    unfold cellAs; rw [hk]; simp [Cell.dec_enc]
  unfold Owner.drop_unless_unique Owner.refs Owner.record
  simp only [is_empty_record hrec, pure_bind, Bool.false_eq_true, ite_false]
  rw [wp_bind, gf]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_load_usize _ hu _ rfl]
  simp only [Post.bind_ok]
  by_cases h1 : u = 1
  · subst h1
    simp
  · have hf : (u == 1) = false := by simpa using h1
    simp only [hf, h1, Bool.false_eq_true, ite_false]
    rw [wp_bind, gf]
    simp only [Post.bind_ok]
    rw [wp_bind, core.sync.atomic.Atomic_Usize.fetch_sub_eq, Atomic.wp_fetch_sub_of_holds hk]
    simp only [Post.bind_ok, hf, Bool.false_eq_true, ite_false, wp_pure, hrefs]

/-- With a descriptor word, the generated `release_unique` of a view at offset `o` of `e` bytes,
followed by the descriptor's tail up to the end of the block, frees the block with the
descriptor's layout. -/
theorem wp_release_desc_tail {w : World} {d a bb s o : Nat} {e : Usize} {x : Alloc}
    (hd : d % 2 = 1) (hd64 : d < 2 ^ 64)
    (hx : allocOf w a = some x) (hl : x.live = true) (hh : x.heap = true) (hb : x.base = bb)
    (hy : x.layout = ⟨(unpack64 d).size, (unpack64 d).align⟩) (hs : s = (unpack64 d).size)
    (hoe : o + e.val.toNat + (unpack64 d).tail = (unpack64 d).size) (hz : 0 < (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true) (Q : Post Unit) :
    wp (Owner.release_unique ⟨.addr d⟩ (.into a bb s o) e) Q w = Q.ok () (freeAt w a) := by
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
  unfold Owner.release_unique
  simp only [descriptor_eq, Ptr.address, hd, ite_true, pure_bind, bind_pure]
  unfold Descriptor.release Descriptor.base Descriptor.layout
  simp only [hf, pure_bind, core.num.Usize.wrapping_sub_eq, fieldsOf, bind_assoc]
  rw [wp_bind]
  have hsub := wp_sub_back (b := bb) (s := s) (o := o) hx hl
  simp only [hoff] at hsub ⊢
  rw [hsub]
  simp only [Post.bind_ok, Layout.fromSizeAlignUnchecked, Layout.fromSizeAlign, hsz', hal', hv,
    ite_true, pure_bind]
  rw [wp_bind, wp_dealloc hx hl hh hb hy hs hz]
  simp only [Post.bind_ok, wp_pure]

/-! ## What a release changes -/

/-- `w'` is `w` with at most the cells of `F` changed: no cell added or lost, nothing but
cells changed. -/
def OnlyIn (F : List Nat) (w w' : World) : Prop :=
  CellsOnly w w' ∧ w'.cells.length = w.cells.length ∧ ∀ c, c ∉ F → w'.cells[c]? = w.cells[c]?

omit OD in
theorem OnlyIn.refl (F : List Nat) (w : World) : OnlyIn F w w :=
  ⟨⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩, rfl, fun _ _ => rfl⟩

omit OD in
theorem OnlyIn.trans {F G : List Nat} {w1 w2 w3 : World} (h1 : OnlyIn F w1 w2)
    (h2 : OnlyIn G w2 w3) : OnlyIn (F ++ G) w1 w3 :=
  ⟨h1.1.trans h2.1, h2.2.1.trans h1.2.1, fun c hc => by
    rw [List.mem_append, not_or] at hc
    rw [h2.2.2 c hc.2, h1.2.2 c hc.1]⟩

omit OD in
theorem OnlyIn.mono {F G : List Nat} {w w' : World} (h : OnlyIn F w w')
    (hs : ∀ c ∈ F, c ∈ G) : OnlyIn G w w' :=
  ⟨h.1, h.2.1, fun c hc => h.2.2 c fun hf => hc (hs c hf)⟩

omit OD in
theorem onlyIn_setCell (w : World) (k : Nat) (s : CellSlot) : OnlyIn [k] w (w.setCell k s) := by
  refine ⟨⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩, by simp [World.setCell], fun c hc => ?_⟩
  have hne : k ≠ c := fun e => hc (e ▸ List.mem_singleton_self _)
  simp [World.setCell, List.getElem?_set_ne hne]

omit OD in
theorem onlyIn_freeAt {w : World} {a : Nat} {x : Alloc} (hx : allocOf w a = some x) :
    OnlyIn [a] w (freeAt w a) := by
  have hf := freed_freeAt hx
  exact ⟨cellsOnly_freeAt w a, hf.1, fun c hc => hf.2.1 c hc⟩

omit OD in
/-- A world with at most the cells of `F` changed stays outside any footprint holding `F`. -/
theorem OnlyIn.stays {F fp : List Nat} {w w' : World} (h : OnlyIn F w w')
    (hs : ∀ c ∈ F, c ∈ fp) : Stays fp w w' := by
  obtain ⟨⟨h1, h2, h3, h4, h5, h6, hw1, hw2, h7⟩, hl, hc⟩ := h
  exact ⟨h1, h2, h3, h4, h5, h6, hw1, hw2, Nat.le_of_eq h7.symm, Nat.le_of_eq hl.symm,
    fun c _ hcf => hc c fun hf => hcf (hs c hf)⟩

/-! ## The release of a view under a null, descriptor or native record word -/

/-- The generated `release_view` of a view that `repBufCore` accepts returns, in a world that
differs only in the view's allocation and the cells of the record the word names.
Premise: `repBufCore` of the view.
Outcomes: ok only (the equation holds for every postcondition). -/
theorem release_view_core {w : World} {word p : Ptr} {e : Usize}
    (hr : repBufCore D w p e.val.toNat word = true) :
    ∃ w', (∀ Q, wp (Owner.release_view ⟨word⟩ p e) Q w = Q.ok () w') ∧
      OnlyIn ((allocId p).toList ++ (recordId (some word)).toList.flatMap (recordCells D w))
        w w' := by
  unfold repBufCore at hr
  simp only [Bool.and_eq_true] at hr
  obtain ⟨-, hr⟩ := hr
  match word, hr with
  | .addr 0, _ =>
    refine ⟨w, fun Q => ?_, OnlyIn.refl _ w⟩
    unfold Owner.release_view
    simp only [drop_view_null, pure_bind, Bool.false_eq_true, ite_false, wp_pure]
  | .addr (d + 1), hr =>
    match p, hr with
    | .into a bb s o, hr =>
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hr
      obtain ⟨⟨⟨⟨⟨hd, hd64⟩, hb⟩, hs⟩, hoe⟩, -⟩ := hr
      obtain ⟨x, bl, hx, hl, hh, -, hbase, hy, hz, hv, hc, -, -⟩ := heapBlock_spec hb
      refine ⟨freeAt w a, fun Q => ?_, (onlyIn_freeAt hx).mono (by simp [allocId])⟩
      unfold Owner.release_view
      simp only [drop_view_desc hd, pure_bind, ite_true]
      rw [wp_bind, wp_release_desc_tail hd hd64 hx hl hh hbase hy hs hoe hz hv]
      simp only [Post.bind_ok, wp_pure]
    | .addr _, hr => simp at hr
  | .into r rb rs ro, hr =>
    simp only at hr
    cases hrec : recordAt D w (.into r rb rs ro) with
    | none => rw [hrec] at hr; cases hr
    | some e =>
      obtain ⟨r', refs, st⟩ := e
      rw [hrec] at hr
      cases st with
      | external _ => cases hr
      | native base l =>
        simp only [Bool.and_eq_true] at hr
        obtain ⟨hco, hnv⟩ := hr
        obtain ⟨b, x, val, rg, hword, hx, hl, hb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrec
        cases hword
        obtain ⟨b1, s1, x1, hw1, -, -, -, -, -, -, -, hb0, hev⟩ := recordAt_alloc hrec
        cases hw1
        obtain ⟨k, hk, -⟩ := any_some_of hco
        unfold countAt at hk
        obtain ⟨u, hu, -⟩ := Option.map_eq_some_iff.mp hk
        obtain ⟨lk, hlk⟩ := usize_holds hu
        have hcells : recordCells D w r = r :: refs.id :: (allocId base).toList := by
          unfold recordCells; rw [(recordAt_spec hrec).2.1]
        have hcr : ∀ c, c ∈ recordCells D w r →
            c ∈ (allocId p).toList ++ (recordId (some (Ptr.into r rb 40 0))).toList.flatMap
              (recordCells D w) := fun c hc' => by
          simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
            List.append_nil]
          exact List.mem_append_right _ hc'
        have hrg : rg.storage = .Native base l := by
          cases hs : rg.storage with
          | Native b' l' => rw [hs] at hst; cases hst; rfl
          | External _ => rw [hs] at hst; cases hst
        by_cases h1 : u = 1
        · subst h1
          unfold nativeView at hnv
          match base, p, hnv with
          | .into a bb s 0, .into a' b' s' o, hnv =>
            simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hnv
            obtain ⟨⟨⟨⟨⟨⟨⟨hhb, hsl⟩, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hnv
            obtain ⟨xa, bl, hxa, hla, hha, -, hba, hya, hza, -, hca, -, -⟩ := heapBlock_spec hhb
            have hne : a ≠ r := by
              intro e
              subst e
              rw [hx] at hxa
              cases hxa
              rw [hc] at hca
              cases hca
            have hx' : allocOf (freeAt w a) r = some x := by
              rw [allocOf_freeAt_ne (Ne.symm hne)]; exact hx
            have hst' : rg.storage = .Native (.into a xa.base l.size 0) l := by
              rw [hrg, hba, hsl]
            have hcnt : cellAs (T := Usize) w rg.refs.id = some 1 := by rw [hrefs]; exact hu
            refine ⟨freeAt (freeAt w a) r, fun Q => ?_, ?_⟩
            · unfold Owner.release_view
              simp only [drop_view_record hrec]
              rw [wp_bind, wp_drop_unless_unique hrec hlk]
              simp only [ite_true, Post.bind_ok]
              rw [wp_bind, wp_release_native' hx hl hb hh hy hc hd hev hb0 hst' hcnt hxa hla hha
                hya hza hne]
              simp only [Post.bind_ok, wp_pure]
            · refine ((onlyIn_freeAt hxa).trans (onlyIn_freeAt hx')).mono fun c hc' => ?_
              apply hcr
              rw [hcells]
              simp only [List.mem_append, List.mem_singleton] at hc'
              rcases hc' with rfl | rfl <;> simp [allocId]
          | .into _ _ _ (_ + 1), _, hnv => simp at hnv
          | .into _ _ _ 0, .addr _, hnv => simp at hnv
          | .addr _, _, hnv => simp at hnv
        · refine ⟨w.setCell refs.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩, fun Q => ?_, ?_⟩
          · unfold Owner.release_view
            simp only [drop_view_record hrec]
            rw [wp_bind, wp_drop_unless_unique hrec hlk]
            simp only [h1, ite_false, Post.bind_ok, Bool.false_eq_true, pure_bind, wp_pure]
          · refine (onlyIn_setCell _ _ _).mono fun c hc' => ?_
            apply hcr
            rw [hcells]
            rw [List.mem_singleton] at hc'
            subst hc'
            simp

/-! ## The release of a view, from the cells it reads -/

omit OD in
theorem allocOf_setCell_ne {w : World} {k a : Nat} (s : CellSlot) (h : a ≠ k) :
    allocOf (w.setCell k s) a = allocOf w a := by
  simp [allocOf, cellAs, World.setCell, List.getElem?_set_ne (Ne.symm h)]

omit OD in
theorem cellAs_setCell_ne {T : Type} [Cell T] {w : World} {k a : Nat} (s : CellSlot)
    (h : a ≠ k) : cellAs (T := T) (w.setCell k s) a = cellAs (T := T) w a := by
  simp [cellAs, World.setCell, List.getElem?_set_ne (Ne.symm h)]

omit OD in
/-- A cell that holds an allocation holds no count. -/
theorem ne_of_alloc_usize {w : World} {a c : Nat} {x : Alloc} {u : Usize}
    (hx : allocOf w a = some x) (hu : cellAs (T := Usize) w c = some u) : a ≠ c := by
  intro e
  subst e
  unfold allocOf cellAs at hx
  unfold cellAs at hu
  cases hs : w.cells[a]? with
  | none => rw [hs] at hx; cases hx
  | some slot =>
    rw [hs] at hx hu
    simp only [Option.bind_some] at hx hu
    rw [alloc_dec_none_of_usize hu] at hx
    cases hx

omit OD in
/-- A byte allocation and a typed one are different cells. -/
theorem ne_of_bytes_typed {w : World} {a r : Nat} {x y : Alloc} {bl : List (Option U8)}
    {ty : Nat} {v : Option Val} (hx : allocOf w a = some x) (hy : allocOf w r = some y)
    (hxc : x.content = .bytes bl) (hyc : y.content = .typed ty v) : a ≠ r := by
  intro e
  subst e
  rw [hx] at hy
  cases hy
  rw [hxc] at hyc
  cases hyc

/-- With a null word the generated `release_view` does nothing. -/
theorem release_view_null (v : World) (p : Ptr) (e : Usize) (Q : Post Unit) :
    wp (Owner.release_view ⟨.addr 0⟩ p e) Q v = Q.ok () v := by
  unfold Owner.release_view
  simp only [drop_view_null, pure_bind, Bool.false_eq_true, ite_false, wp_pure]

/-- With a descriptor word the generated `release_view` frees the block. -/
theorem release_view_desc {v : World} {d a bb s o : Nat} {e : Usize} {x : Alloc}
    (hd : d % 2 = 1) (hd64 : d < 2 ^ 64)
    (hx : allocOf v a = some x) (hl : x.live = true) (hh : x.heap = true) (hb : x.base = bb)
    (hy : x.layout = ⟨(unpack64 d).size, (unpack64 d).align⟩) (hs : s = (unpack64 d).size)
    (hoe : o + e.val.toNat + (unpack64 d).tail = (unpack64 d).size) (hz : 0 < (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true) (Q : Post Unit) :
    wp (Owner.release_view ⟨.addr d⟩ (.into a bb s o) e) Q v = Q.ok () (freeAt v a) := by
  unfold Owner.release_view
  simp only [drop_view_desc hd, pure_bind, ite_true]
  rw [wp_bind, wp_release_desc_tail hd hd64 hx hl hh hb hy hs hoe hz hv]
  simp only [Post.bind_ok, wp_pure]

/-- With a native record word whose count cell holds any `usize`, the generated `release_view`
returns, in a world that differs only in the block, the record and its count. -/
theorem release_view_native {v : World} {word p : Ptr} {e : Usize} {r : Nat} {refs : Atomic Usize}
    {a bb : Nat} {l : Layout} {u : Usize} {xa : Alloc}
    (hrec : recordAt D v word = some (r, ⟨refs, .native (.into a bb l.size 0) l⟩))
    (hu : cellAs (T := Usize) v refs.id = some u)
    (hxa : allocOf v a = some xa) (hla : xa.live = true) (hha : xa.heap = true)
    (hba : xa.base = bb) (hya : xa.layout = l) (hza : 0 < l.size) (hne : a ≠ r) :
    ∃ v', (∀ Q, wp (Owner.release_view ⟨word⟩ p e) Q v = Q.ok () v') ∧
      OnlyIn [a, r, refs.id] v v' := by
  obtain ⟨b, x, val, rg, rfl, hx, hl, hb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrec
  obtain ⟨b1, s1, x1, hw1, -, -, -, -, -, -, -, hb0, hev⟩ := recordAt_alloc hrec
  cases hw1
  obtain ⟨lk, hlk⟩ := usize_holds hu
  have hrg : rg.storage = .Native (.into a xa.base l.size 0) l := by
    rw [hba]
    cases hs : rg.storage with
    | Native b' l' => rw [hs] at hst; cases hst; rfl
    | External _ => rw [hs] at hst; cases hst
  by_cases h1 : u = 1
  · subst h1
    have hx' : allocOf (freeAt v a) r = some x := by
      rw [allocOf_freeAt_ne (Ne.symm hne)]; exact hx
    have hcnt : cellAs (T := Usize) v rg.refs.id = some 1 := by rw [hrefs]; exact hu
    refine ⟨freeAt (freeAt v a) r, fun Q => ?_, ?_⟩
    · unfold Owner.release_view
      simp only [drop_view_record hrec]
      rw [wp_bind, wp_drop_unless_unique hrec hlk]
      simp only [ite_true, Post.bind_ok]
      rw [wp_bind, wp_release_native' hx hl hb hh hy hc hd hev hb0 hrg hcnt hxa hla hha
        hya hza hne]
      simp only [Post.bind_ok, wp_pure]
    · refine ((onlyIn_freeAt hxa).trans (onlyIn_freeAt hx')).mono fun c hc' => ?_
      simp only [List.mem_append, List.mem_singleton] at hc'
      rcases hc' with rfl | rfl <;> simp
  · refine ⟨v.setCell refs.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩, fun Q => ?_,
      (onlyIn_setCell _ _ _).mono fun c hc' => by simp at hc'; simp [hc']⟩
    unfold Owner.release_view
    simp only [drop_view_record hrec]
    rw [wp_bind, wp_drop_unless_unique hrec hlk]
    simp only [h1, ite_false, Post.bind_ok, Bool.false_eq_true, pure_bind, wp_pure]

/-! ## The drop of a `Bytes` -/

omit OD in
/-- `Count::release` of a count that holds `u > 0`: one `fetch_sub`, true when `u` was 1. -/
theorem wp_count_release {v : World} {c : Atomic Usize} {u : Usize} {lk : LockState}
    (hk : v.cells[c.id]? = some ⟨Cell.enc u, lk⟩) (hu : u.val.toNat ≠ 0) (Q : Post Bool) :
    wp (Commonware.Std.Count.release c) Q v =
      Q.ok (decide (u.val.toNat = 1)) (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) := by
  unfold Commonware.Std.Count.release
  rw [wp_bind, Atomic.wp_fetch_sub_of_holds hk]
  simp only [Post.bind_ok, hu, ite_false, wp_pure]

omit OD in
/-- A count that `Rep` accepts for a share is a positive `usize` in its cell. -/
theorem share_count {v : World} {c : Atomic Usize} (h : (countAt v c).any shareCountOk = true) :
    ∃ (u : Usize) (lk : LockState), v.cells[c.id]? = some ⟨Cell.enc u, lk⟩ ∧ u.val.toNat ≠ 0 := by
  obtain ⟨k, hk, hok⟩ := any_some_of h
  unfold countAt at hk
  obtain ⟨u, hu, rfl⟩ := Option.map_eq_some_iff.mp hk
  obtain ⟨lk, hlk⟩ := usize_holds hu
  refine ⟨u, lk, hlk, ?_⟩
  simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq] at hok
  omega

/-- What the generated release of a view reads, by word: nothing (null), the block of a
descriptor, or a native record with any count and its block. -/
def ViewFacts (v : World) (word p : Ptr) (n : Nat) : Prop :=
  word = .addr 0 ∨
  (∃ d a bb s o x bl, word = .addr d ∧ p = .into a bb s o ∧ d % 2 = 1 ∧ d < 2 ^ 64 ∧
    allocOf v a = some x ∧ x.live = true ∧ x.heap = true ∧ x.base = bb ∧
    x.layout = ⟨(unpack64 d).size, (unpack64 d).align⟩ ∧ s = (unpack64 d).size ∧
    o + n + (unpack64 d).tail = (unpack64 d).size ∧ 0 < (unpack64 d).size ∧
    (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true ∧ x.content = .bytes bl) ∨
  (∃ r refs a bb l xa u bl,
    recordAt D v word = some (r, ⟨refs, .native (.into a bb l.size 0) l⟩) ∧
    cellAs (T := Usize) v refs.id = some u ∧ allocOf v a = some xa ∧ xa.live = true ∧
    xa.heap = true ∧ xa.base = bb ∧ xa.layout = l ∧ 0 < l.size ∧ a ≠ r ∧ xa.content = .bytes bl)

omit OD in
theorem repBufCore_facts {v : World} {p : Ptr} {n : Nat} {word : Ptr}
    (h : repBufCore D v p n word = true) : ViewFacts v word p n := by
  unfold repBufCore at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨-, h⟩ := h
  match word, h with
  | .addr 0, _ => exact .inl rfl
  | .addr (d + 1), h =>
    match p, h with
    | .into a bb s o, h =>
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
      obtain ⟨⟨⟨⟨⟨hd, hd64⟩, hb⟩, hs⟩, hoe⟩, -⟩ := h
      obtain ⟨x, bl, hx, hl, hh, -, hbase, hy, hz, hv, hc, -, -⟩ := heapBlock_spec hb
      exact .inr (.inl ⟨d + 1, a, bb, s, o, x, bl, rfl, rfl, hd, hd64, hx, hl, hh, hbase, hy, hs,
        hoe, hz, hv, hc⟩)
    | .addr _, h => simp at h
  | .into r rb rs ro, h =>
    simp only at h
    cases hrec : recordAt D v (.into r rb rs ro) with
    | none => rw [hrec] at h; cases h
    | some e =>
      obtain ⟨r', refs, st⟩ := e
      rw [hrec] at h
      cases st with
      | external _ => cases h
      | native base l =>
        simp only [Bool.and_eq_true] at h
        obtain ⟨hco, hnv⟩ := h
        obtain ⟨k, hk, -⟩ := any_some_of hco
        unfold countAt at hk
        obtain ⟨u, hu, -⟩ := Option.map_eq_some_iff.mp hk
        obtain ⟨b, x, val, rg, hword, hx, -, -, -, -, hc, -, -, -⟩ := record_val hrec
        unfold nativeView at hnv
        match base, p, hnv with
        | .into a bb s 0, .into a' b' s' o, hnv =>
          simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hnv
          obtain ⟨⟨⟨⟨⟨⟨⟨hhb, hsl⟩, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hnv
          obtain ⟨xa, bl, hxa, hla, hha, -, hba, hya, hza, -, hca, -, -⟩ := heapBlock_spec hhb
          subst hsl
          exact .inr (.inr ⟨r', refs, a, bb, l, xa, u, bl, hrec, hu, hxa, hla, hha, hba, hya, hza,
            ne_of_bytes_typed hxa hx hca hc, hca⟩)
        | .into _ _ _ (_ + 1), _, hnv => simp at hnv
        | .into _ _ _ 0, .addr _, hnv => simp at hnv
        | .addr _, _, hnv => simp at hnv

omit OD in
/-- A write of a count cell keeps the facts the release of a view reads. -/
theorem ViewFacts.count {v : World} {word p : Ptr} {n k : Nat} {u0 u' : Usize} {lk : LockState}
    (h : ViewFacts v word p n) (hk : cellAs (T := Usize) v k = some u0) :
    ViewFacts (v.setCell k ⟨Cell.enc u', lk⟩) word p n := by
  rcases h with h | ⟨d, a, bb, s, o, x, bl, hw, hp, hd, hd64, hx, hl, hh, hb, hy, hs, hoe, hz, hv,
    hc⟩ | ⟨r, refs, a, bb, l, xa, u, bl, hrec, hu, hxa, hla, hha, hba, hya, hza, hne, hca⟩
  · exact .inl h
  · refine .inr (.inl ⟨d, a, bb, s, o, x, bl, hw, hp, hd, hd64, ?_, hl, hh, hb, hy, hs, hoe, hz,
      hv, hc⟩)
    rw [allocOf_setCell_ne _ (ne_of_alloc_usize hx hk)]; exact hx
  · obtain ⟨b1, s1, x1, -, hx1, -⟩ := recordAt_alloc hrec
    have hrk : r ≠ k := ne_of_alloc_usize hx1 hk
    have hrec' : recordAt D (v.setCell k ⟨Cell.enc u', lk⟩) word =
        some (r, ⟨refs, .native (.into a bb l.size 0) l⟩) := by
      obtain ⟨⟨b0, s0, hw⟩, -, -⟩ := recordAt_spec hrec
      have hid : recordId (some word) = some r := by rw [hw]; rfl
      rw [recordAt_congr hid ?_]
      · exact hrec
      · simp [World.setCell, List.getElem?_set_ne (Ne.symm hrk)]
    have hu' : ∃ u2, cellAs (T := Usize) (v.setCell k ⟨Cell.enc u', lk⟩) refs.id = some u2 := by
      by_cases hek : refs.id = k
      · subst hek
        refine ⟨u', ?_⟩
        have hlt : refs.id < v.cells.length := cellAs_lt hk
        simp [cellAs, World.setCell, List.getElem?_set_self hlt, Cell.dec_enc]
      · exact ⟨u, by rw [cellAs_setCell_ne _ hek]; exact hu⟩
    obtain ⟨u2, hu2⟩ := hu'
    refine .inr (.inr ⟨r, refs, a, bb, l, xa, u2, bl, hrec', hu2, ?_, hla, hha, hba, hya, hza, hne,
      hca⟩)
    rw [allocOf_setCell_ne _ (ne_of_alloc_usize hxa hk)]; exact hxa

/-- A record emptied in place is no cell that the release of a view frees or writes: those
hold bytes, a count, or a record with its value. -/
def EmptiedAt (v : World) (r0 : Nat) : Prop :=
  ∃ x0 ty, allocOf v r0 = some x0 ∧ x0.content = .typed ty none

omit OD in
theorem EmptiedAt.ne_bytes {v : World} {r0 a : Nat} {x : Alloc} {bl : List (Option U8)}
    (h : EmptiedAt v r0) (hx : allocOf v a = some x) (hc : x.content = .bytes bl) : r0 ≠ a := by
  obtain ⟨x0, ty, hx0, hc0⟩ := h
  exact Ne.symm (ne_of_bytes_typed hx hx0 hc hc0)

omit OD in
theorem EmptiedAt.ne_usize {v : World} {r0 k : Nat} {u : Usize} (h : EmptiedAt v r0)
    (hk : cellAs (T := Usize) v k = some u) : r0 ≠ k := by
  obtain ⟨x0, ty, hx0, -⟩ := h
  exact ne_of_alloc_usize hx0 hk

omit OD in
theorem EmptiedAt.ne_record {v : World} {r0 : Nat} {word : Ptr} {r : Nat} {rec : RecordV}
    (h : EmptiedAt v r0) (hrec : recordAt D v word = some (r, rec)) : r0 ≠ r := by
  obtain ⟨x0, ty, hx0, hc0⟩ := h
  obtain ⟨b, x, val, rg, -, hx, -, -, -, -, hc, -⟩ := record_val hrec
  intro e
  subst e
  rw [hx] at hx0
  cases hx0
  rw [hc] at hc0
  cases hc0

/-- The generated `release_view` of a view whose cells hold what `ViewFacts` asks returns, in a
world that differs only in the view's allocation and the cells of the record its word names,
and keeps every emptied record.
Outcomes: ok only. -/
theorem release_view_facts {v : World} {word p : Ptr} {e : Usize}
    (h : ViewFacts v word p e.val.toNat) :
    ∃ v', (∀ Q, wp (Owner.release_view ⟨word⟩ p e) Q v = Q.ok () v') ∧
      OnlyIn ((allocId p).toList ++ (recordId (some word)).toList.flatMap (recordCells D v))
        v v' ∧ ∀ r0, EmptiedAt v r0 → v'.cells[r0]? = v.cells[r0]? := by
  rcases h with rfl | ⟨d, a, bb, s, o, x, bl, rfl, rfl, hd, hd64, hx, hl, hh, hb, hy, hs, hoe, hz,
    hv, hc⟩ | ⟨r, refs, a, bb, l, xa, u, bl, hrec, hu, hxa, hla, hha, hba, hya, hza, hne, hca⟩
  · exact ⟨v, fun Q => release_view_null v p e Q, OnlyIn.refl _ v, fun _ _ => rfl⟩
  · refine ⟨freeAt v a, fun Q => release_view_desc hd hd64 hx hl hh hb hy hs hoe hz hv Q,
      (onlyIn_freeAt hx).mono (by simp [allocId]), fun r0 h0 => ?_⟩
    exact (onlyIn_freeAt hx).2.2 r0 (by simpa using h0.ne_bytes hx hc)
  · obtain ⟨v', hwp, hon⟩ := release_view_native (p := p) (e := e) hrec hu hxa hla hha hba hya
      hza hne
    refine ⟨v', hwp, hon.mono fun c hc => ?_, fun r0 h0 => hon.2.2 r0 ?_⟩
    · obtain ⟨⟨b0, s0, hw⟩, hro, -⟩ := recordAt_spec hrec
      subst hw
      have hcells : recordCells D v r = r :: refs.id :: [a] := by
        unfold recordCells; rw [hro]; rfl
      simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
        List.append_nil, hcells]
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
      rcases hc with rfl | rfl | rfl <;> simp
    · simp only [List.mem_cons, List.not_mem_nil, or_false, not_or]
      exact ⟨h0.ne_bytes hxa hca, h0.ne_record hrec, h0.ne_usize hu⟩

end Generic

/-- The destructor of a `Bytes` in the generated runtime: `Bytes.drop` with the generated owner
destructors. -/
theorem drop_glue_bytes (bs : Bytes) :
    core.mem.drop_glue bs = Bytes.drop commonware_runtime.ownerDrops.dropOwner bs := by
  unfold core.mem.drop_glue
  rfl

/-- `v` has the allocations of `v0` and counts at least as high: the raw world of a world
whose counts are lowered by the references past the limit (`lessOf`). -/
def RaisedTo (v0 v : World) : Prop :=
  (∀ a, allocOf v a = allocOf v0 a) ∧
    ∀ c k, countAt v0 c = some k → ∃ k', countAt v c = some k' ∧ k ≤ k'

theorem raisedTo_lessOf (w : World) (g : Ghost) : RaisedTo (lessOf w g) w := by
  refine ⟨fun a => (allocOf_cellsLess D w g.over a).symm, fun c k hk => ?_⟩
  change countAt (cellsLess D (cellsOf w) g.over) c = some k at hk
  rw [countAt_cellsLess] at hk
  obtain ⟨k', hk', rfl⟩ := Option.map_eq_some_iff.mp hk
  exact ⟨k', hk', Nat.sub_le _ _⟩

theorem ViewFacts.raise {v0 v : World} {word p : Ptr} {n : Nat} (h : ViewFacts v0 word p n)
    (hR : RaisedTo v0 v) : ViewFacts v word p n := by
  rcases h with h | ⟨d, a, bb, s, o, x, bl, hw, hp, hd, hd64, hx, rest⟩ |
    ⟨r, refs, a, bb, l, xa, u, bl, hrec, hu, hxa, rest⟩
  · exact .inl h
  · exact .inr (.inl ⟨d, a, bb, s, o, x, bl, hw, hp, hd, hd64, by rw [hR.1]; exact hx, rest⟩)
  · have hrec' : recordAt D v word = some (r, ⟨refs, .native (.into a bb l.size 0) l⟩) := by
      rw [recordAt_shape hR.1]; exact hrec
    have hc0 : countAt v0 refs = some u.val.toNat := by unfold countAt; rw [hu]; rfl
    obtain ⟨k', hk', -⟩ := hR.2 refs _ hc0
    unfold countAt at hk'
    obtain ⟨u', hu', -⟩ := Option.map_eq_some_iff.mp hk'
    exact .inr (.inr ⟨r, refs, a, bb, l, xa, u', bl, hrec', hu', by rw [hR.1]; exact hxa, rest⟩)

/-- A share count that `Rep` accepts in `v0` is a positive `usize` in the raw world. -/
theorem raised_count {v0 v : World} {c : Atomic Usize} (hR : RaisedTo v0 v)
    (h : (countAt v0 c).any shareCountOk = true) :
    ∃ (u : Usize) (lk : LockState), v.cells[c.id]? = some ⟨Cell.enc u, lk⟩ ∧ u.val.toNat ≠ 0 := by
  obtain ⟨k, hk, hok⟩ := any_some_of h
  obtain ⟨k', hk', hle⟩ := hR.2 c k hk
  unfold countAt at hk'
  obtain ⟨u, hu, rfl⟩ := Option.map_eq_some_iff.mp hk'
  obtain ⟨lk, hlk⟩ := usize_holds hu
  refine ⟨u, lk, hlk, ?_⟩
  simp only [shareCountOk, Bool.and_eq_true, decide_eq_true_eq] at hok
  omega

/--
The generated drop of a `Bytes` returns, in a world that differs only in the cells of the
`Bytes`: its count, and at the last release its heap block, or what the release of its owner's
view frees. It keeps every emptied record.
Premises: `repBytes` in `v0`, and the world it runs in has the allocations of `v0` and counts at
least as high (the raw world of the lowered world `Live` reads).
Outcomes: ok only. No UB: the count is positive and a freed block is a live heap block of the
layout it is freed with. The owner of a share holds a null, descriptor or native record word,
so the nested owner drop (undefined behaviour) is not reached.
-/
theorem bytes_drop {v0 v : World} {bs : Bytes} (hr : repBytes D v0 bs = true)
    (hR : RaisedTo v0 v) :
    ∃ v', (∀ Q, wp (core.mem.drop_glue bs) Q v = Q.ok () v') ∧
      OnlyIn (bytesCells D v bs) v v' ∧ ∀ r0, EmptiedAt v r0 → v'.cells[r0]? = v.cells[r0]? := by
  obtain ⟨ptr, len, kind⟩ := bs
  unfold repBytes at hr
  simp only [Bool.and_eq_true] at hr
  obtain ⟨-, hr⟩ := hr
  cases kind with
  | static =>
    refine ⟨v, fun Q => ?_, OnlyIn.refl _ v, fun _ _ => rfl⟩
    rw [drop_glue_bytes]
    unfold Bytes.drop
    simp only [wp_pure]
  | heap base l c =>
    simp only [Bool.and_eq_true] at hr
    obtain ⟨hco, hnv⟩ := hr
    obtain ⟨u, lk, hk, hu⟩ := raised_count hR hco
    have hcu : cellAs (T := Usize) v c.id = some u := by
      unfold cellAs; rw [hk]; simp [Cell.dec_enc]
    unfold nativeView at hnv
    match base, ptr, hnv with
    | .into a bb s 0, .into a' b' s' o, hnv =>
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hnv
      obtain ⟨⟨⟨⟨⟨⟨⟨hhb, hsl⟩, -⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hnv
      obtain ⟨xa, bl, hxa0, hla, hha, -, hba, hya, hza, -, hca, -, -⟩ := heapBlock_spec hhb
      have hxa : allocOf v a = some xa := by rw [hR.1]; exact hxa0
      have hac : a ≠ c.id := ne_of_alloc_usize hxa hcu
      have hxa' : allocOf (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) a = some xa := by
        rw [allocOf_setCell_ne _ hac]; exact hxa
      have hset := onlyIn_setCell v c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩
      by_cases h1 : u.val.toNat = 1
      · refine ⟨freeAt (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) a, fun Q => ?_, ?_,
          fun r0 h0 => ?_⟩
        · rw [drop_glue_bytes]
          unfold Bytes.drop
          rw [wp_bind, wp_count_release hk hu]
          simp only [Post.bind_ok, h1, decide_true, ite_true]
          rw [wp_dealloc hxa' hla hha hba hya hsl hza]
        · refine (hset.trans (onlyIn_freeAt hxa')).mono fun x hx => ?_
          simp only [List.mem_append, List.mem_singleton] at hx
          simp only [bytesCells, allocId, Option.toList_some, List.mem_append, List.mem_cons,
            List.mem_singleton]
          omega
        · rw [(onlyIn_freeAt hxa').2.2 r0 (by simpa using h0.ne_bytes hxa hca),
            hset.2.2 r0 (by simpa using h0.ne_usize hcu)]
      · refine ⟨v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩, fun Q => ?_,
          hset.mono fun x hx => ?_, fun r0 h0 => hset.2.2 r0 (by simpa using h0.ne_usize hcu)⟩
        · rw [drop_glue_bytes]
          unfold Bytes.drop
          rw [wp_bind, wp_count_release hk hu]
          simp only [Post.bind_ok, h1, decide_false, Bool.false_eq_true, ite_false, wp_pure]
        · simp only [List.mem_singleton] at hx
          simp only [bytesCells, allocId, Option.toList_some, List.mem_append, List.mem_cons,
            List.mem_singleton]
          omega
    | .into _ _ _ (_ + 1), _, hnv => simp at hnv
    | .into _ _ _ 0, .addr _, hnv => simp at hnv
    | .addr _, _, hnv => simp at hnv
  | owner tag val c =>
    simp only [Bool.and_eq_true] at hr
    obtain ⟨hco, hr⟩ := hr
    obtain ⟨u, lk, hk, hu⟩ := raised_count hR hco
    have hcu : cellAs (T := Usize) v c.id = some u := by
      unfold cellAs; rw [hk]; simp [Cell.dec_enc]
    have htag : tag = ownerTag := by
      by_cases ht : tag = ownerTag
      · exact ht
      · have hn : D.owner tag val = none := by simp [D, ht]
        rw [hn] at hr
        cases hr
    subst htag
    cases hdec : (Cell.dec val : Option BytesOwner) with
    | none =>
      have hn : D.owner ownerTag val = none := by simp [D, hdec]
      rw [hn] at hr
      cases hr
    | some bo =>
      have ho : D.owner ownerTag val = some ⟨bo.owner._0, bo.ptr, bo.len.val.toNat⟩ := by
        simp [D, hdec]
      rw [ho] at hr
      simp only [Bool.and_eq_true] at hr
      obtain ⟨⟨hcore, -⟩, -⟩ := hr
      have hvf := ((repBufCore_facts hcore).raise hR).count (u' := Atomic.wrapSub u ⟨1⟩)
        (lk := lk) hcu
      have hset := onlyIn_setCell v c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩
      have hcells : ∀ x, x ∈ c.id :: ((allocId bo.ptr).toList ++
          (recordId (some bo.owner._0)).toList.flatMap
            (recordCells D (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩))) →
          x ∈ bytesCells D v ⟨ptr, len, .owner ownerTag val c⟩ := by
        intro x hx
        rw [recordCells_congr (allocOf_count hk)] at hx
        unfold bytesCells
        simp only [ho]
        exact List.mem_append_right _ hx
      by_cases h1 : u.val.toNat = 1
      · obtain ⟨v', hwp, hon, hkeep⟩ :=
          release_view_facts (OD := Commonware.RawBytes.callerOwners) (e := bo.len) hvf
        refine ⟨v', fun Q => ?_, (hset.trans hon).mono fun x hx => hcells x ?_,
          fun r0 h0 => ?_⟩
        · rw [drop_glue_bytes]
          unfold Bytes.drop
          rw [wp_bind, wp_count_release hk hu]
          simp only [Post.bind_ok, h1, decide_true, ite_true]
          rw [ownerDrops_owner]
          simp only [hdec, drop_glue_owner]
          unfold BytesOwner.Drop.drop
          simp only [bind_assoc, pure_bind]
          have hwp' : ∀ Q', wp (letI : Commonware.RawBytes.OwnerDrops :=
                Commonware.RawBytes.callerOwners;
              Owner.release_view bo.owner bo.ptr bo.len) Q'
              (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) = Q'.ok () v' := hwp
          rw [wp_bind, hwp']
          simp only [Post.bind_ok, wp_pure]
        · simpa using hx
        · have hr0 : r0 ≠ c.id := h0.ne_usize hcu
          have h0' : EmptiedAt (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) r0 := by
            obtain ⟨x0, ty, hx0, hc0⟩ := h0
            exact ⟨x0, ty, by rw [allocOf_setCell_ne _ hr0]; exact hx0, hc0⟩
          rw [hkeep r0 h0', hset.2.2 r0 (by simpa using hr0)]
      · refine ⟨v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩, fun Q => ?_,
          hset.mono fun x hx => hcells x ?_,
          fun r0 h0 => hset.2.2 r0 (by simpa using h0.ne_usize hcu)⟩
        · rw [drop_glue_bytes]
          unfold Bytes.drop
          rw [wp_bind, wp_count_release hk hu]
          simp only [Post.bind_ok, h1, decide_false, Bool.false_eq_true, ite_false, wp_pure]
        · simp only [List.mem_singleton] at hx
          simp [hx]

/-! ## A record emptied in place

`drop_in_place` of a record leaves its allocation with the same flags and no value. No view,
heap block, count or other record reads it, so `Rep` of what does not name the record stays. -/

/-- `w1` is `w` with the typed allocation of cell `r` emptied of its value. -/
def Emptied (w w1 : World) (r : Nat) : Prop :=
  (∀ a, a ≠ r → allocOf w1 a = allocOf w a) ∧
  (∃ x ty val, allocOf w r = some x ∧ x.content = .typed ty val ∧
    allocOf w1 r = some { x with content := .typed ty none }) ∧
  ∀ c, cellAs (T := Usize) w1 c = cellAs (T := Usize) w c

section Emptied

variable {w w1 : World} {r : Nat}

theorem provOk_emptied (h : Emptied w w1 r) (p : Ptr) : provOk w1 p = provOk w p := by
  match p with
  | .addr _ => rfl
  | .into a _ _ _ =>
    show (allocOf w1 a).any _ = (allocOf w a).any _
    by_cases ha : a = r
    · subst ha
      obtain ⟨x, ty, val, hx, -, hx1⟩ := h.2.1
      rw [hx, hx1]
      rfl
    · rw [h.1 a ha]

theorem bytesAt_emptied (h : Emptied w w1 r) (p : Ptr) (n : Nat) :
    bytesAt w1 p n = bytesAt w p n := by
  unfold bytesAt
  split
  · rfl
  · match p with
    | .addr _ => rfl
    | .into a _ _ o =>
      by_cases ha : a = r
      · subst ha
        obtain ⟨x, ty, val, hx, hc, hx1⟩ := h.2.1
        simp only [hx, hx1, Option.bind_some, Alloc.region, hc]
      · simp only [h.1 a ha]

theorem heapBlock_emptied (h : Emptied w w1 r) (a b : Nat) (l : Layout) :
    heapBlock w1 a b l = heapBlock w a b l := by
  unfold heapBlock
  by_cases ha : a = r
  · subst ha
    obtain ⟨x, ty, val, hx, hc, hx1⟩ := h.2.1
    simp only [hx, hx1, hc, Bool.and_false]
  · rw [h.1 a ha]

theorem staticView_emptied (h : Emptied w w1 r) (p : Ptr) (n : Nat) :
    staticView w1 p n = staticView w p n := by
  unfold staticView
  match p with
  | .addr _ => rfl
  | .into a b s o =>
    simp only [bytesAt_emptied h]
    by_cases ha : a = r
    · subst ha
      obtain ⟨x, ty, val, hx, hc, hx1⟩ := h.2.1
      simp only [hx, hx1, hc, Bool.and_false]
    · rw [h.1 a ha]

theorem nativeView_emptied (h : Emptied w w1 r) (base : Ptr) (l : Layout) (p : Ptr) (n : Nat)
    (e : Option Nat) : nativeView w1 base l p n e = nativeView w base l p n e := by
  unfold nativeView
  simp only [heapBlock_emptied h, bytesAt_emptied h]

theorem countAt_emptied (h : Emptied w w1 r) (c : Atomic Usize) : countAt w1 c = countAt w c := by
  unfold countAt
  rw [h.2.2]

theorem recordAt_emptied (h : Emptied w w1 r) {word : Ptr} (hw : recordId (some word) ≠ some r) :
    recordAt D w1 word = recordAt D w word := by
  match word, hw with
  | .into r' b s 0, hw =>
    have hr : r' ≠ r := fun e => hw (by rw [e]; rfl)
    unfold recordAt
    simp only [h.1 r' hr]
  | .into _ _ _ (_ + 1), _ => rfl
  | .addr _, _ => rfl

theorem repBufCore_emptied (h : Emptied w w1 r) {p : Ptr} {n : Nat} {word : Ptr}
    (hw : recordId (some word) ≠ some r) : repBufCore D w1 p n word = repBufCore D w p n word := by
  unfold repBufCore
  simp only [provOk_emptied h, staticView_emptied h, heapBlock_emptied h, bytesAt_emptied h,
    recordAt_emptied h hw, nativeView_emptied h, countAt_emptied h]

theorem repBytes_emptied (h : Emptied w w1 r) {bs : Bytes}
    (hw : ∀ tag val c o, bs.kind = .owner tag val c → D.owner tag val = some o →
      recordId (some o.word) ≠ some r) :
    repBytes D w1 bs = repBytes D w bs := by
  obtain ⟨ptr, len, kind⟩ := bs
  unfold repBytes
  simp only [provOk_emptied h, staticView_emptied h, nativeView_emptied h, bytesAt_emptied h,
    countAt_emptied h]
  cases kind with
  | static => rfl
  | heap _ _ _ => rfl
  | owner tag val c =>
    simp only
    cases ho : D.owner tag val with
    | none => rfl
    | some o => simp only [repBufCore_emptied h (hw tag val c o rfl ho)]

end Emptied

/-- The store of `drop_in_place` empties the record. -/
theorem emptied_store {w : World} {r : Nat} {x : Alloc} {slot : CellSlot} {ty : Nat}
    {val : Option Val} (hsl : w.cells[r]? = some slot)
    (hd : (Cell.dec slot.value : Option Alloc) = some x) (hc : x.content = .typed ty val) :
    Emptied w (w.setCell r { slot with value := Cell.enc { x with content := .typed ty none } })
      r := by
  have hlt : r < w.cells.length := (List.getElem?_eq_some_iff.mp hsl).1
  refine ⟨fun a ha => allocOf_setCell_ne _ ha, ⟨x, ty, val, ?_, hc, ?_⟩, fun c => ?_⟩
  · unfold allocOf cellAs; rw [hsl]; exact hd
  · simp [allocOf, cellAs, World.setCell, List.getElem?_set_self hlt, Cell.dec_enc]
  · by_cases hcr : c = r
    · subst hcr
      have h1 : cellAs (T := Usize) w c = none := by
        unfold cellAs
        rw [hsl]
        simp only [Option.bind_some]
        cases hu : (Cell.dec slot.value : Option Usize) with
        | none => rfl
        | some u => rw [alloc_dec_none_of_usize hu] at hd; cases hd
      rw [h1]
      simp only [cellAs, World.setCell, List.getElem?_set_self hlt, Option.bind_some]
      cases hu : (Cell.dec (Cell.enc ({ x with content := .typed ty none } : Alloc)) :
          Option Usize) with
      | none => rfl
      | some u =>
        have := alloc_dec_none_of_usize hu
        rw [Cell.dec_enc] at this
        cases this
    · exact cellAs_setCell_ne _ hcr

/-- With a record word whose raw count is 1 and whose record keeps a `Bytes`, the generated
`release_unique` empties the record, drops the `Bytes`, then frees the record. -/
theorem wp_release_external {w w2 : World} {r b : Nat} {x : Alloc} {val : Val} {rg : Record}
    {bs : Bytes} {slot : CellSlot} {p : Ptr} {e : Usize}
    (hx : allocOf w r = some x) (hl : x.live = true) (hb : x.base = b) (hh : x.heap = true)
    (hwr : x.writable = true) (hy : x.layout = ⟨40, 8⟩)
    (hc : x.content = .typed recordTag (some val)) (hd : (Cell.dec val : Option Record) = some rg)
    (hev : b % 2 = 0) (hb0 : 0 < b) (hst : rg.storage = .External bs)
    (hcnt : cellAs (T := Usize) w rg.refs.id = some 1)
    (hsl : w.cells[r]? = some slot) (hdx : (Cell.dec slot.value : Option Alloc) = some x)
    (hin : ∀ Q, wp (core.mem.drop_glue bs) Q
      (w.setCell r { slot with value := Cell.enc { x with content := .typed recordTag none } }) =
        Q.ok () w2)
    (hr2 : allocOf w2 r = some { x with content := .typed recordTag none }) (Q : Post Unit) :
    wp (Owner.release_unique ⟨.into r b 40 0⟩ p e) Q w = Q.ok () (freeAt w2 r) := by
  have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
      wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))
        fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have gr : ∀ Q' : Post Record,
      wp (Ref.get (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))) Q' w =
        Q'.ok rg w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have hodd : ¬ (b + 0) % 2 = 1 := by omega
  have hnn : (b + 0 == 0) = false := by simp only [beq_eq_false_iff_ne]; omega
  unfold Owner.release_unique
  simp only [descriptor_eq, Ptr.address, hodd, ite_false, pure_bind, bind_pure]
  unfold Owner.release_record
  simp only [Ptr.nonNull?, Ptr.isNull, Ptr.address, hnn, Bool.false_eq_true, ite_false,
    pure_bind]
  rw [wp_bind, gf]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_load_usize _ hcnt _ rfl]
  have hle : Usize.le 1 1 = true := by decide
  simp only [Post.bind_ok, hle, ite_true]
  rw [wp_bind, gr]
  simp only [Post.bind_ok, hst]
  rw [wp_bind]
  unfold dropInPlace readTyped load
  have htag : recordTag = RECORD_TAG := rfl
  simp only [wp_bind, wp_readCell, hsl, Option.bind_some, hdx, Post.bind_ok, hl, hb, hc,
    beq_self_eq_true, ite_true, hd, wp_pure, hwr, htag]
  unfold store
  simp only [wp_bind, wp_swapCell, hsl, hdx, Post.bind_ok, wp_pure]
  have hdg : core.mem.drop_glue rg = core.mem.drop_glue bs := by
    obtain ⟨refs, st⟩ := rg
    simp only at hst
    subst hst
    rfl
  rw [hb, hl, hwr, htag] at hin hr2
  rw [hdg, hin]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_dealloc hr2 rfl hh rfl hy rfl (by decide)]
  simp only [Post.bind_ok, wp_pure]

/-- Emptying a typed allocation in place, with any lock state. -/
theorem emptied_setCell {v : World} {r : Nat} {x : Alloc} {ty : Nat} {val : Option Val}
    (hx : allocOf v r = some x) (hc : x.content = .typed ty val) (s : CellSlot)
    (hs : s.value = Cell.enc ({ x with content := .typed ty none } : Alloc)) :
    Emptied v (v.setCell r s) r := by
  have hlt : r < v.cells.length := allocOf_lt hx
  refine ⟨fun a ha => allocOf_setCell_ne _ ha, ⟨x, ty, val, hx, hc, ?_⟩, fun c => ?_⟩
  · simp [allocOf, cellAs, World.setCell, List.getElem?_set_self hlt, hs, Cell.dec_enc]
  · by_cases hcr : c = r
    · subst hcr
      have h1 : cellAs (T := Usize) v c = none := by
        cases hu : cellAs (T := Usize) v c with
        | none => rfl
        | some u => exact absurd rfl (ne_of_alloc_usize hx hu)
      rw [h1]
      simp only [cellAs, World.setCell, List.getElem?_set_self hlt, Option.bind_some, hs]
      cases hu : (Cell.dec (Cell.enc ({ x with content := .typed ty none } : Alloc)) :
          Option Usize) with
      | none => rfl
      | some u =>
        have := alloc_dec_none_of_usize hu
        rw [Cell.dec_enc] at this
        cases this
    · exact cellAs_setCell_ne _ hcr

theorem bytesCells_emptied {v v1 : World} {r : Nat} (h : Emptied v v1 r) {bs : Bytes}
    (hw : ∀ tag val c o, bs.kind = .owner tag val c → D.owner tag val = some o →
      recordId (some o.word) ≠ some r) :
    bytesCells D v1 bs = bytesCells D v bs := by
  obtain ⟨ptr, len, kind⟩ := bs
  unfold bytesCells
  cases kind with
  | static => rfl
  | heap _ _ _ => rfl
  | owner tag val c =>
    simp only
    cases ho : D.owner tag val with
    | none => rfl
    | some o =>
      simp only
      have hne := hw tag val c o rfl ho
      cases hid : recordId (some o.word) with
      | none => rfl
      | some r2 =>
        have hr2 : r2 ≠ r := fun e => hne (by rw [hid, e])
        simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil]
        unfold recordCells recordOf
        rw [h.1 r2 hr2]

/-- The owner of a valid share holds a view that `repBufCore` accepts. -/
theorem repBytes_owner_core {v : World} {bs : Bytes} (hr : repBytes D v bs = true) {tag : Nat}
    {val : Val} {c : Atomic Usize} {o : OwnerV} (hk : bs.kind = .owner tag val c)
    (ho : D.owner tag val = some o) : repBufCore D v o.ptr o.len o.word = true := by
  obtain ⟨ptr, len, kind⟩ := bs
  simp only at hk
  subst hk
  unfold repBytes at hr
  simp only [Bool.and_eq_true, ho] at hr
  exact hr.2.2.1.1

/-- The generated destructor of an `IoBuf` is the release of its view under the word in its owner
cell. -/
theorem wp_drop_glue_buf_view (b : IoBuf) {w : World} {word : Ptr}
    (hc : cellAs (T := Ptr) w b.owner._0.id = some word) (Q : Post Unit) :
    wp (core.marker.Destruct.drop_glue b) Q w = wp (Owner.release_view ⟨word⟩ b.ptr b.len) Q w := by
  rw [wp_drop_glue_buf b hc]
  unfold Owner.release_view
  simp only []
  rw [wp_bind, wp_bind]
  congr 1
  congr 1
  funext t
  cases t <;> simp

/-! ## The drop of a valid `IoBuf` -/

/--
The generated `IoBuf::drop` of a valid handle returns, in a world that differs from the start
only in cells of the handle's footprint: the view's block (descriptor), the record's count
(another reference), or the record with what it keeps (last reference, native or external).
Premise: the handle is valid with `hs`, for task `i` and ghost `g`.
Outcomes: ok only (the equation holds for every postcondition): no panic (a record released
counts 1, which `release_record` asserts), no UB, no crash, no divergence.
-/
theorem drop_buf_cases {w : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost}
    (hbg : BufsAt w (.buf b :: hs) i g) :
    ∃ w', (∀ Q, wp (core.marker.Destruct.drop_glue b) Q w = Q.ok () w') ∧
      OnlyIn (footH D w (Handle.buf b).h) w w' := by
  have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  have hR := raisedTo_lessOf w g
  unfold Handle.h repH at hrep
  obtain ⟨word, hcw0, hrb⟩ := any_some_of hrep
  have hcw : cellAs (T := Ptr) w b.owner._0.id = some word := by
    rw [← cellAs_ptr_cellsLess D w g.over]; exact hcw0
  have hfoot : ∀ c, c ∈ (allocId b.ptr).toList ++
      (recordId (some word)).toList.flatMap (recordFoot D w) →
      c ∈ footH D w (Handle.buf b).h := by
    intro c hc
    show c ∈ b.owner._0.id :: (allocId b.ptr).toList ++
      (recordId (cellAs (T := Ptr) w b.owner._0.id)).toList.flatMap (recordFoot D w)
    rw [hcw]
    exact List.mem_cons_of_mem _ hc
  unfold repBuf at hrb
  rcases Bool.or_eq_true_iff.mp hrb with hcore | hext
  · obtain ⟨w', hwp, hon, -⟩ :=
      release_view_facts (e := b.len) ((repBufCore_facts hcore).raise hR)
    refine ⟨w', fun Q => by rw [wp_drop_glue_buf_view b hcw]; exact hwp Q,
      hon.mono fun c hc => hfoot c ?_⟩
    rcases List.mem_append.mp hc with h | h
    · exact List.mem_append_left _ h
    · obtain ⟨r, hr, hcr⟩ := List.mem_flatMap.mp h
      exact List.mem_append_right _ (List.mem_flatMap.mpr ⟨r, hr, List.mem_append_left _ hcr⟩)
  · cases hrecL : recordAt D (lessOf w g) word with
    | none => rw [hrecL] at hext; cases hext
    | some e =>
      obtain ⟨r, refs, st⟩ := e
      cases st with
      | native _ _ => rw [hrecL] at hext; cases hext
      | external bs =>
        rw [hrecL] at hext
        simp only [Bool.and_eq_true] at hext
        obtain ⟨⟨⟨⟨-, hco⟩, -⟩, hrbs⟩, -⟩ := hext
        have hrec : recordAt D w word = some (r, ⟨refs, .external bs⟩) := by
          rw [recordAt_shape hR.1]; exact hrecL
        obtain ⟨b0, x, val, rg, hword, hx, hl, hb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrec
        obtain ⟨b1, s1, xr, hw1, hxr, -, -, -, hwr, -, -, hb0, hev⟩ := recordAt_alloc hrec
        subst hword
        cases hw1
        have hxx : xr = x := by rw [hxr] at hx; exact Option.some.inj hx
        rw [hxx] at hwr
        have hrg : rg.storage = .External bs := by
          cases hs' : rg.storage with
          | Native _ _ => rw [hs'] at hst; cases hst
          | External _ => rw [hs'] at hst; cases hst; rfl
        obtain ⟨k, hk, -⟩ := any_some_of hco
        obtain ⟨k', hk', -⟩ := hR.2 refs k hk
        unfold countAt at hk'
        obtain ⟨u, hu, -⟩ := Option.map_eq_some_iff.mp hk'
        obtain ⟨lk, hlk⟩ := usize_holds hu
        have hro := (recordAt_spec hrec).2.1
        have hrf : recordFoot D w r = [r, refs.id] ++ bytesCells D w bs := by
          unfold recordFoot recordCells
          rw [hro]
        have hin_foot : ∀ c, c ∈ recordFoot D w r → c ∈ footH D w (Handle.buf b).h := by
          intro c hc'
          apply hfoot
          refine List.mem_append_right _ ?_
          simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
            List.append_nil]
          exact hc'
        by_cases h1 : u = 1
        · subst h1
          obtain ⟨slot, hsl, hdx⟩ := slot_of_alloc hx
          obtain ⟨x1, hx1d⟩ : ∃ x1 : Alloc, x1 = { x with content := .typed recordTag none } :=
            ⟨_, rfl⟩
          obtain ⟨s1, hs1⟩ : ∃ s1 : CellSlot, s1 = { slot with value := Cell.enc x1 } := ⟨_, rfl⟩
          have hlt : r < w.cells.length := allocOf_lt hx
          have hltL : r < (lessOf w g).cells.length := by rw [lessOf_length]; exact hlt
          have hxL : allocOf (lessOf w g) r = some x := by rw [← hR.1]; exact hx
          have hE : Emptied w (w.setCell r s1) r := by
            rw [hs1, hx1d]; exact emptied_store hsl hdx hc
          have hE0 : Emptied (lessOf w g) ((lessOf w g).setCell r s1) r :=
            emptied_setCell hxL hc _ (by rw [hs1, hx1d])
          have hnr : ∀ tag val c o, bs.kind = .owner tag val c → D.owner tag val = some o →
              recordId (some o.word) ≠ some r := by
            intro tag val c o hk ho hid
            obtain ⟨refs', base', lay', hro'⟩ :=
              repBufCore_recordAt (repBytes_owner_core hrbs hk ho) hid
            have := record_unique hro' hrecL
            cases this
          have hrb0 : repBytes D ((lessOf w g).setCell r s1) bs = true := by
            rw [repBytes_emptied hE0 hnr]; exact hrbs
          have hx1 : allocOf (w.setCell r s1) r = some x1 := by
            simp [allocOf, cellAs, World.setCell, List.getElem?_set_self hlt, hs1, Cell.dec_enc]
          have hR1 : RaisedTo ((lessOf w g).setCell r s1) (w.setCell r s1) := by
            refine ⟨fun a => ?_, fun c k hk => ?_⟩
            · by_cases ha : a = r
              · subst ha
                rw [hx1]
                simp [allocOf, cellAs, World.setCell, List.getElem?_set_self hltL, hs1,
                  Cell.dec_enc]
              · rw [allocOf_setCell_ne _ ha, allocOf_setCell_ne _ ha, hR.1]
            · rw [countAt_emptied hE0] at hk
              rw [countAt_emptied hE]
              exact hR.2 c k hk
          obtain ⟨w2, hin, hon, hkeep⟩ := bytes_drop hrb0 hR1
          have hEA : EmptiedAt (w.setCell r s1) r := ⟨x1, recordTag, hx1, by rw [hx1d]⟩
          have hr2 : allocOf w2 r = some x1 := by
            unfold allocOf cellAs
            rw [hkeep r hEA]
            exact hx1
          rw [hx1d] at hr2
          rw [hs1, hx1d] at hin
          refine ⟨freeAt w2 r, fun Q => ?_, ?_⟩
          · rw [wp_drop_glue_buf_view b hcw]
            unfold Owner.release_view
            simp only [drop_view_record hrec]
            rw [wp_bind, wp_drop_unless_unique hrec hlk]
            simp only [ite_true, Post.bind_ok]
            rw [wp_bind, wp_release_external hx hl hb hh hwr hy hc hd hev hb0 hrg
              (by rw [hrefs]; exact hu) hsl hdx hin hr2]
            simp only [Post.bind_ok, wp_pure]
          · refine (((onlyIn_setCell w r _).trans hon).trans (onlyIn_freeAt hr2)).mono
              fun c hc' => hin_foot c ?_
            rw [bytesCells_emptied hE hnr] at hc'
            rw [hrf]
            simp only [List.mem_append, List.mem_singleton, List.mem_cons, List.not_mem_nil,
              or_false] at hc' ⊢
            rcases hc' with (h | h) | h
            · exact .inl (.inl h)
            · exact .inr h
            · exact .inl (.inl h)
        · refine ⟨w.setCell refs.id ⟨Cell.enc (Atomic.wrapSub u 1), lk⟩, fun Q => ?_,
            (onlyIn_setCell _ _ _).mono fun c hc' => hin_foot c ?_⟩
          · rw [wp_drop_glue_buf_view b hcw]
            unfold Owner.release_view
            simp only [drop_view_record hrec]
            rw [wp_bind, wp_drop_unless_unique hrec hlk]
            simp only [h1, ite_false, Post.bind_ok, Bool.false_eq_true, pure_bind, wp_pure]
          · rw [List.mem_singleton] at hc'
            subst hc'
            rw [hrf]
            simp

/--
`drop_buf_stays` of `Std/BufferLawsGuar.lean` over the generated `IoBuf::drop`: a return leaves
every cell outside the handle's footprint and everything but cells.
Premise: the handle is valid with `hs`.
Outcomes: ok (the only outcome, as `drop_buf_cases` shows). The post allows the others.
-/
theorem drop_buf_stays (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.marker.Destruct.drop_glue b) (staysPost (foot w [.buf b]) w) w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  obtain ⟨w', h, hon⟩ := drop_buf_cases hbg
  rw [h]
  exact hon.stays fun c hc => by
    simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil]
    exact hc

end Commonware.LawProof
