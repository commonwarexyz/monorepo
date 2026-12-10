import Commonware.Std.BufferLawsOps

/-!
# What a buffer operation leaves of the rest of the world, merges of chunks, stable footprints

Three additions to the laws of `Std/BufferLaws.lean` and `Std/BufferLawsOps.lean`, with the
same rules: each is a theorem of `LawProof/` about the generated `iobuf`, stated only through
the law vocabulary. The right column names what proves it.

```text
 addition          statement                                  proved from
 Stays fp w w'     nothing but cells and the oracle position  its definition (LawProof/Vocab.lean)
                   changed, no cell disappeared, and of the   and its laws (VocabLaws.lean)
                   cells that existed only those in fp
 *_stays           the guarantee of each operation that       the generated body of each call
                   reads or writes cells                      (the file of the call in LawProof/)
 wp_and            two laws of one call hold together         a theorem of wp
 Merges ks parts   ks is parts with neighbours joined and     a fact about lists (Chunks.lean)
                   empty chunks dropped
 foot_keeps        a step that keeps the cells of foot of     footH reads only cells it lists
                   valid handles keeps foot                   (VocabLaws.lean)
 foot_mono,        the footprint of a list of handles is the  foot is a union over the handles
 foot_cons         union of theirs                            (VocabLaws.lean)
 X_fresh           a handle a call makes reaches cells of     the generated body: an allocation
                   the handles it took or new cells           appends cells
 foot_lt           the cells of valid handles exist           Inv (Foot.lean)
```

`Merges` says what a merge of chunks keeps: the bytes, and every property that holds of
each part and of the concatenation of parts that have it (whole pages, for the paged writer).
The walk over the chunks (`IoBufs::iter` and the `next` of the iterator it returns) is
generated and has no law in these files.
-/

namespace Commonware.Buf

open Commonware
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

/-! ## The rest of the world -/

/- `Stays` and `stays_refl` are in Std/BufferLaws.lean: the crash clauses of the laws use it. -/

/-- Two operations in sequence leave the rest of the world. -/
theorem Stays.trans {fp : List Nat} {w₁ w₂ w₃ : World} (h₁ : Stays fp w₁ w₂)
    (h₂ : Stays fp w₂ w₃) : Stays fp w₁ w₃ := by
  first
  | exact Commonware.LawProof.Stays.trans
  | (apply Commonware.LawProof.Stays.trans <;> assumption)
  | (apply Commonware.LawProof.Stays.trans; done)

/-- A larger set of cells that may change. -/
theorem Stays.mono {fp fp' : List Nat} {w w' : World} (h : Stays fp w w')
    (hsub : ∀ c ∈ fp, c ∈ fp') : Stays fp' w w' := by
  first
  | exact Commonware.LawProof.Stays.mono
  | (apply Commonware.LawProof.Stays.mono <;> assumption)
  | (apply Commonware.LawProof.Stays.mono; done)

/-- Two laws of one call hold together. -/
theorem wp_and {α : Type} {m : M α} {Q Q' : Post α} {w : World} (h : wp m Q w)
    (h' : wp m Q' w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ Q'.ok a w'
           panic := Q.panic ∧ Q'.panic
           crash := fun w' => Q.crash w' ∧ Q'.crash w'
           div := Q.div ∧ Q'.div } w := by
  unfold wp at *
  cases hm : m.result w <;> rw [hm] at h h' <;> simp only [Post.holds] at h h' ⊢
  all_goals first | exact ⟨h, h'⟩ | exact h

theorem wp_staysPost_pure {α : Type} (a : α) (fp : List Nat) (w : World) :
    wp (pure a : M α) (staysPost fp w) w := by
  rw [wp_pure]
  exact stays_refl fp w

theorem wp_staysPost_panic {α : Type} (fp : List Nat) (w : World) :
    wp (M.panic : M α) (staysPost fp w) w := by
  simp [staysPost]

/-! ## The guarantee of each operation that reads or writes cells

A call changes, of the cells that existed, only those its handles reach (`foot` of the
handles it takes), and nothing else of the world. Each is proved from the generated body of
the call. A law of a call that takes handles asks them valid (`Bufs`), as its `wp` law does:
at an invalid handle the generated body is undefined behaviour, which `wp` admits in no
outcome. So do the `X_fresh` laws. -/

/-- `IoBufMut::with_capacity`. -/
theorem with_capacity_stays (n : Usize) (w : World) :
    wp (IoBufMut.with_capacity n) (staysPost (foot w []) w) w := by
  first
  | exact Commonware.LawProof.with_capacity_stays
  | (apply Commonware.LawProof.with_capacity_stays <;> assumption)
  | (apply Commonware.LawProof.with_capacity_stays; done)

/-- `AsRef<[u8]>` of `IoBufMut`. -/
theorem as_ref_stays (b : IoBufMut) (w : World) {hs : List Handle}
    (_hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsRef.as_ref (T := Array U8) b) (staysPost (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.as_ref_stays
  | (apply Commonware.LawProof.as_ref_stays <;> assumption)
  | (apply Commonware.LawProof.as_ref_stays; done)

/-- `AsMut<[u8]>` of `IoBufMut` and the end of its borrow. -/
theorem as_mut_stays (b : IoBufMut) (w : World) {hs : List Handle}
    (_hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsMut.as_mut (T := Array U8) b)
      { ok := fun r w' => Stays (foot w [.mut b]) w w'
          ∧ ∀ (w₁ : World) (hs₁ : List Handle) (v : Array U8), Bufs w₁ (.mut b :: hs₁) →
            v.size = len b → wp (r.2 v) (staysPost (foot w₁ [.mut b]) w₁) w₁
        panic := True
        crash := fun _ => True
        div := True } w := by
  first
  | exact Commonware.LawProof.as_mut_stays
  | (apply Commonware.LawProof.as_mut_stays <;> assumption)
  | (apply Commonware.LawProof.as_mut_stays; done)

/-- `IoBufMut::freeze`. -/
theorem freeze_stays (b : IoBufMut) (w : World) {hs : List Handle}
    (_hb : Bufs w (.mut b :: hs)) :
    wp (IoBufMut.freeze b) (staysPost (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.freeze_stays
  | (apply Commonware.LawProof.freeze_stays <;> assumption)
  | (apply Commonware.LawProof.freeze_stays; done)

/-- `From<IoBufMut> for IoBufs` (no target yet, bufs.rs). -/
theorem into_bufs_stays (b : IoBufMut) (w : World) {hs : List Handle}
    (_hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufs) b) (staysPost (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.into_bufs_stays
  | (apply Commonware.LawProof.into_bufs_stays <;> assumption)
  | (apply Commonware.LawProof.into_bufs_stays; done)

/-- `Default for IoBufMut`. -/
theorem default_mut_stays (w : World) :
    wp (core.default.Default.default (Self := IoBufMut)) (staysPost (foot w []) w) w := by
  first
  | exact Commonware.LawProof.default_mut_stays
  | (apply Commonware.LawProof.default_mut_stays <;> assumption)
  | (apply Commonware.LawProof.default_mut_stays; done)

/-- `IoBufMut::zeroed`. -/
theorem zeroed_stays (n : Usize) (w : World) :
    wp (IoBufMut.zeroed n) (staysPost (foot w []) w) w := by
  first
  | exact Commonware.LawProof.zeroed_stays
  | (apply Commonware.LawProof.zeroed_stays <;> assumption)
  | (apply Commonware.LawProof.zeroed_stays; done)

/-- `Default for IoBuf`. -/
theorem default_buf_stays (w : World) :
    wp (core.default.Default.default (Self := IoBuf)) (staysPost (foot w []) w) w := by
  first
  | exact Commonware.LawProof.default_buf_stays
  | (apply Commonware.LawProof.default_buf_stays <;> assumption)
  | (apply Commonware.LawProof.default_buf_stays; done)

set_option linter.unusedVariables false in
/-- `IoBuf::copy_from_slice`. Premises: the handles `hs` are valid, and
`data` has fewer than `2 ^ 63` bytes, as every Rust slice. -/
theorem copy_from_slice_stays {w : World} {hs : List Handle} (data : Array U8)
    (hb : Bufs w hs) (hdata : data.size < 2 ^ 63) :
    wp (IoBuf.copy_from_slice data) (staysPost (foot w []) w) w := by
  first
  | exact Commonware.LawProof.copy_from_slice_stays
  | (apply Commonware.LawProof.copy_from_slice_stays <;> assumption)
  | (apply Commonware.LawProof.copy_from_slice_stays; done)

set_option linter.unusedVariables false in
/-- `BufMut::put_slice` of `IoBufMut`. Premises: `b` is valid, and `src` has
fewer than `2 ^ 63` bytes, as every Rust slice. -/
theorem put_stays {w : World} {b : IoBufMut} {hs : List Handle} (src : Array U8)
    (hb : Bufs w (.mut b :: hs)) (hsrc : src.size < 2 ^ 63) :
    wp (bytes.buf.buf_mut.BufMut.put_slice b src) (staysPost (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.put_stays
  | (apply Commonware.LawProof.put_stays <;> assumption)
  | (apply Commonware.LawProof.put_stays; done)

set_option linter.unusedVariables false in
/-- `BufMut::put_bytes` of `IoBufMut`. Premise: `b` is valid. -/
theorem put_bytes_stays {w : World} {b : IoBufMut} {hs : List Handle} (val : U8) (cnt : Usize)
    (hb : Bufs w (.mut b :: hs)) :
    wp (bytes.buf.buf_mut.BufMut.put_bytes b val cnt) (staysPost (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.put_bytes_stays
  | (apply Commonware.LawProof.put_bytes_stays <;> assumption)
  | (apply Commonware.LawProof.put_bytes_stays; done)

/-- `AsRef<[u8]>` of `IoBuf`. -/
theorem buf_as_ref_stays (b : IoBuf) (w : World) {hs : List Handle}
    (_hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.AsRef.as_ref (T := Array U8) b) (staysPost (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.buf_as_ref_stays
  | (apply Commonware.LawProof.buf_as_ref_stays <;> assumption)
  | (apply Commonware.LawProof.buf_as_ref_stays; done)

/-- `IoBuf::slice`, over a range whose bounds and drop are plain values. -/
theorem slice_stays {R : Type} [core.marker.Destruct R] [core.ops.range.RangeBounds R Usize]
    {s e : core.ops.range.Bound Usize} (b : IoBuf) (r : R) (w : World) {hs : List Handle}
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (_hb : Bufs w (.buf b :: hs)) :
    wp (IoBuf.slice b r) (staysPost (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.slice_stays
  | (apply Commonware.LawProof.slice_stays <;> assumption)
  | (apply Commonware.LawProof.slice_stays; done)

/-- `Clone for IoBuf`. -/
theorem clone_stays (b : IoBuf) (w : World) {hs : List Handle}
    (_hb : Bufs w (.buf b :: hs)) :
    wp (core.clone.Clone.clone b) (staysPost (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.clone_stays
  | (apply Commonware.LawProof.clone_stays <;> assumption)
  | (apply Commonware.LawProof.clone_stays; done)

/-- `Drop for IoBuf`. -/
theorem drop_buf_stays (b : IoBuf) (w : World) {hs : List Handle}
    (_hb : Bufs w (.buf b :: hs)) :
    wp (core.marker.Destruct.drop_glue b) (staysPost (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.drop_buf_stays
  | (apply Commonware.LawProof.drop_buf_stays <;> assumption)
  | (apply Commonware.LawProof.drop_buf_stays; done)

/-- `Drop for IoBufMut`. -/
theorem drop_mut_stays (b : IoBufMut) (w : World) {hs : List Handle}
    (_hb : Bufs w (.mut b :: hs)) :
    wp (core.marker.Destruct.drop_glue b) (staysPost (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.drop_mut_stays
  | (apply Commonware.LawProof.drop_mut_stays <;> assumption)
  | (apply Commonware.LawProof.drop_mut_stays; done)

/-- `Drop for IoBufs` (no target yet, bufs.rs). -/
theorem drop_bufs_stays (b : IoBufs) (w : World) {hs : List Handle}
    (_hb : Bufs w (.bufs b :: hs)) :
    wp (core.marker.Destruct.drop_glue b) (staysPost (foot w [.bufs b]) w) w := by
  first
  | exact Commonware.LawProof.drop_bufs_stays
  | (apply Commonware.LawProof.drop_bufs_stays <;> assumption)
  | (apply Commonware.LawProof.drop_bufs_stays; done)

/-- `From<IoBuf> for IoBufMut`: the unique buffer is reused, a shared one is copied. -/
theorem into_mut_stays (b : IoBuf) (w : World) {hs : List Handle}
    (_hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufMut) b) (staysPost (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.into_mut_stays
  | (apply Commonware.LawProof.into_mut_stays <;> assumption)
  | (apply Commonware.LawProof.into_mut_stays; done)

/-- `From<IoBuf> for Bytes`. -/
theorem into_bytes_stays (b : IoBuf) (w : World) {hs : List Handle}
    (_hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b)
      (staysPost (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.into_bytes_stays
  | (apply Commonware.LawProof.into_bytes_stays <;> assumption)
  | (apply Commonware.LawProof.into_bytes_stays; done)

/-- `From<IoBuf> for IoBufs` (no target yet, bufs.rs). -/
theorem buf_into_bufs_stays (b : IoBuf) (w : World) {hs : List Handle}
    (_hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufs) b) (staysPost (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.buf_into_bufs_stays
  | (apply Commonware.LawProof.buf_into_bufs_stays <;> assumption)
  | (apply Commonware.LawProof.buf_into_bufs_stays; done)

/-- `From<Vec<u8>> for IoBufs` (no target yet, bufs.rs). The vector holds fewer than 2^64
bytes. -/
theorem bufs_from_vec_stays (v : alloc.vec.Vec U8 alloc.alloc.Global) (w : World)
    (_hv : v.size < 2 ^ 64) :
    wp (core.convert.From.«from» (Self := IoBufs) v) (staysPost (foot w []) w) w := by
  first
  | exact Commonware.LawProof.bufs_from_vec_stays_of
  | (apply Commonware.LawProof.bufs_from_vec_stays_of <;> assumption)
  | (apply Commonware.LawProof.bufs_from_vec_stays_of; done)

/-- `Default for IoBufs` (no target yet, bufs.rs). -/
theorem bufs_default_stays (w : World) :
    wp (core.default.Default.default (Self := IoBufs)) (staysPost (foot w []) w) w := by
  first
  | exact Commonware.LawProof.bufs_default_stays
  | (apply Commonware.LawProof.bufs_default_stays <;> assumption)
  | (apply Commonware.LawProof.bufs_default_stays; done)

/-- `IoBufs::append` (no target yet, bufs.rs). -/
theorem append_stays (b : IoBufs) (c : IoBuf) (w : World) {hs : List Handle}
    {lent : List (IoBufs → M Unit)} (_hb : Bufs w (.bufs b :: .buf c :: hs)) :
    wp (IoBufs.append b c lent) (staysPost (foot w [.bufs b, .buf c]) w) w := by
  first
  | exact Commonware.LawProof.append_stays
  | (apply Commonware.LawProof.append_stays <;> assumption)
  | (apply Commonware.LawProof.append_stays; done)

/-- `IoBufsMut::coalesce` (no target yet, bufs.rs). -/
theorem coalesce_stays (b : IoBufsMut) (w : World) {hs : List Handle}
    (_hb : Bufs w (.muts b :: hs)) :
    wp (IoBufsMut.coalesce b) (staysPost (foot w [.muts b]) w) w := by
  first
  | exact Commonware.LawProof.coalesce_stays
  | (apply Commonware.LawProof.coalesce_stays <;> assumption)
  | (apply Commonware.LawProof.coalesce_stays; done)

/-! ## The footprint of handles stays with its cells -/

/-- A step that keeps the cells of the footprint of valid handles keeps the footprint. The
handles must be valid: an invalid handle can name a cell that the step rewrites from one kind
to another (a count to a record), and the footprint grows by the cells it then reaches.
`footH` (Core/RawConcRep.lean) reads only owner cells, records and their storage, which it
lists. -/
theorem foot_keeps {w w' : World} {hs : List Handle} (_hb : Bufs w hs)
    (_h : Keeps (foot w hs) w w') : foot w' hs = foot w hs := by
  first
  | exact Commonware.LawProof.foot_keeps
  | (apply Commonware.LawProof.foot_keeps <;> assumption)
  | (apply Commonware.LawProof.foot_keeps; done)

/-- Worlds with the same cells give every handle the same footprint: `footH` reads cells
only. -/
theorem foot_of_cells {w w' : World} {hs : List Handle} (_h : w'.cells = w.cells) :
    foot w' hs = foot w hs := by
  first
  | exact Commonware.LawProof.foot_of_cells
  | (apply Commonware.LawProof.foot_of_cells <;> assumption)
  | (apply Commonware.LawProof.foot_of_cells; done)

/-- The footprint of fewer handles lies in the footprint of more: `foot` is the union of the
cells each handle reaches. -/
theorem foot_mono {w : World} {hs hs' : List Handle} (_h : ∀ x ∈ hs, x ∈ hs') :
    ∀ c ∈ foot w hs, c ∈ foot w hs' := by
  first
  | exact Commonware.LawProof.foot_mono
  | (apply Commonware.LawProof.foot_mono <;> assumption)
  | (apply Commonware.LawProof.foot_mono; done)

/-- The footprint of `h :: hs` is that of `h` with that of `hs`: `foot` is the union of the
cells each handle reaches. -/
theorem foot_cons {w : World} {h : Handle} {hs : List Handle} :
    ∀ c ∈ foot w (h :: hs), c ∈ foot w [h] ∨ c ∈ foot w hs := by
  first
  | exact Commonware.LawProof.foot_cons
  | (apply Commonware.LawProof.foot_cons <;> assumption)
  | (apply Commonware.LawProof.foot_cons; done)

/-- A step that keeps the cells of a footprint keeps those of a smaller one. -/
theorem keeps_mono {fp fp' : List Nat} {w w' : World} (h : Keeps fp w w')
    (hsub : ∀ c ∈ fp', c ∈ fp) : Keeps fp' w w' := by
  first
  | exact Commonware.LawProof.keeps_mono
  | (apply Commonware.LawProof.keeps_mono <;> assumption)
  | (apply Commonware.LawProof.keeps_mono; done)

/-- A step that keeps the cells of `h :: hs` keeps those of `hs`. -/
theorem keeps_tail {w w' : World} {h : Handle} {hs : List Handle}
    (hk : Keeps (foot w (h :: hs)) w w') : Keeps (foot w hs) w w' := by
  first
  | exact Commonware.LawProof.keeps_tail
  | (apply Commonware.LawProof.keeps_tail <;> assumption)
  | (apply Commonware.LawProof.keeps_tail; done)

/-- Two steps that each keep the cells of `hs` keep them together: the footprint of `hs` is
the same in the middle world. -/
theorem keeps_trans_foot {w w₁ w₂ : World} {hs : List Handle} (h₁ : Keeps (foot w hs) w w₁)
    (h₂ : Keeps (foot w₁ hs) w₁ w₂) : Keeps (foot w hs) w w₂ := by
  first
  | exact Commonware.LawProof.keeps_trans_foot
  | (apply Commonware.LawProof.keeps_trans_foot <;> assumption)
  | (apply Commonware.LawProof.keeps_trans_foot; done)

/-! ## What a call leaves of the handles it does not take

`Spared hs w w'` is the frame of a law for the handles `hs` the call does not take. It is
`Keeps (foot w hs) w w'` without the shared reference counts: a call that clones, slices or
drops a handle moves the count of its record, which every other handle of that record reaches.
-/

/-- Valid handles reach the same cells after a step that holds them: `footH` reads the owner
cells and the record cells, never the value of a count. -/
theorem Spared.foot {hs : List Handle} {w w' : World} (h : Spared hs w w') (hb : Bufs w hs) :
    foot w' hs = foot w hs := by
  first
  | exact Commonware.LawProof.Spared.foot
  | (apply Commonware.LawProof.Spared.foot <;> assumption)
  | (apply Commonware.LawProof.Spared.foot; done)

/-- No cell disappears across a step that holds handles. -/
theorem Spared.len {hs : List Handle} {w w' : World} (h : Spared hs w w') :
    w.cells.length ≤ w'.cells.length := by
  first
  | exact Commonware.LawProof.Spared.len
  | (apply Commonware.LawProof.Spared.len <;> assumption)
  | (apply Commonware.LawProof.Spared.len; done)

theorem Spared.trans {hs : List Handle} {w w₁ w₂ : World} (h₁ : Spared hs w w₁)
    (h₂ : Spared hs w₁ w₂) : Spared hs w w₂ := by
  first
  | exact Commonware.LawProof.Spared.trans
  | (apply Commonware.LawProof.Spared.trans <;> assumption)
  | (apply Commonware.LawProof.Spared.trans; done)

/-- Fewer handles are spared too: a count cell of fewer handles is a count cell of more. -/
theorem Spared.mono {hs hs' : List Handle} {w w' : World} (h : Spared hs w w')
    (hsub : ∀ x ∈ hs', x ∈ hs) : Spared hs' w w' := by
  first
  | exact Commonware.LawProof.Spared.mono
  | (apply Commonware.LawProof.Spared.mono <;> assumption)
  | (apply Commonware.LawProof.Spared.mono; done)

theorem Spared.tail {h : Handle} {hs : List Handle} {w w' : World} (hh : Spared (h :: hs) w w') :
    Spared hs w w' := by
  first
  | exact Commonware.LawProof.Spared.tail
  | (apply Commonware.LawProof.Spared.tail <;> assumption)
  | (apply Commonware.LawProof.Spared.tail; done)

/-- Handles spared across a step together with handles spared across it are spared together:
`foot` and the count cells are unions over the handles. -/
theorem Spared.append {hs ks : List Handle} {w w' : World} (h₁ : Spared hs w w')
    (_h₂ : Spared ks w w') : Spared (hs ++ ks) w w' := by
  first
  | exact Commonware.LawProof.Spared.append
  | (apply Commonware.LawProof.Spared.append <;> assumption)
  | (apply Commonware.LawProof.Spared.append; done)

/-! ## Cells that buffer code does not reach

A cell outside the footprint of a call keeps its slot across it (`Stays.slot`), also when the
call allocates: new cells come after the cells that existed. To hold such a cell across a run
of buffer calls, a proof also needs that the handles the calls make never reach it. A call
makes its handles from the cells of the handles it takes and from new cells only (`FootFrom`,
the `X_fresh` laws), and the cells of valid handles exist (`foot_lt`):

```text
 c < w.cells.length, c not in foot w hs                     the start
 a call on hs makes y, foot w' [y] in foot w hs or new      X_fresh
 so c is not in foot w' [y]                                 FootFrom.not_mem
 a later call on y keeps the slot of c                      X_stays, Stays.slot
 a cell made after w is not in foot w hs                    foot_lt
```

`X_fresh` is proved from the generated body of each call: an allocation appends cells, and a
new handle points at a new block or record or at those of the handles the call took. `foot_lt`
follows from `Inv`: each block, record and count a valid handle reaches is an allocation of
the world (`LawProof/Foot.lean`).
-/

/-- A cell outside `fp` keeps its slot across a step that leaves the rest of the world. A
`World.Holds` fact is such a slot. -/
theorem Stays.slot {fp : List Nat} {w w' : World} (h : Stays fp w w') {c : Nat} (hc : c ∉ fp)
    {x : CellSlot} (hx : w.cells[c]? = some x) : w'.cells[c]? = some x := by
  first
  | exact Commonware.LawProof.Stays.slot
  | (apply Commonware.LawProof.Stays.slot <;> assumption)
  | (apply Commonware.LawProof.Stays.slot; done)

/-- A call that takes no handle keeps every cell that existed. -/
theorem stays_foot_nil {w w' : World} : Stays (foot w []) w w' ↔ Stays [] w w' := by
  first
  | exact Commonware.LawProof.stays_foot_nil
  | (apply Commonware.LawProof.stays_foot_nil <;> assumption)
  | (apply Commonware.LawProof.stays_foot_nil; done)

/-- A cell of `w` outside `fp` is not reached by handles made from `fp` and new cells. -/
theorem FootFrom.not_mem {fp : List Nat} {w w' : World} {hs : List Handle}
    (h : FootFrom fp w w' hs) {c : Nat} (hc : c ∉ fp) (hlt : c < w.cells.length) :
    c ∉ foot w' hs := by
  first
  | exact Commonware.LawProof.FootFrom.not_mem
  | (apply Commonware.LawProof.FootFrom.not_mem <;> assumption)
  | (apply Commonware.LawProof.FootFrom.not_mem; done)

/-- A cell of `w` that neither the handles a call took (`fp`) nor those it kept aside (`hs`)
reach is not reached after the call by the handle `y` it made or by `hs`. -/
theorem FootFrom.step {fp : List Nat} {w w' : World} {y : Handle} {hs : List Handle}
    (hy : FootFrom fp w w' [y]) (hk : Keeps (foot w hs) w w') (hb : Bufs w hs) {c : Nat}
    (hcf : c ∉ fp) (hc : c ∉ foot w hs) (hlt : c < w.cells.length) : c ∉ foot w' (y :: hs) := by
  first
  | exact Commonware.LawProof.FootFrom.step
  | (apply Commonware.LawProof.FootFrom.step <;> assumption)
  | (apply Commonware.LawProof.FootFrom.step; done)

/-- The cells of valid handles exist. -/
theorem foot_lt {w : World} {hs : List Handle} (_hb : Bufs w hs) :
    ∀ c ∈ foot w hs, c < w.cells.length := by
  first
  | exact Commonware.LawProof.foot_lt
  | (apply Commonware.LawProof.foot_lt <;> assumption)
  | (apply Commonware.LawProof.foot_lt; done)

/-- `IoBufMut::with_capacity`: a handle of new cells. -/
theorem with_capacity_fresh (n : Usize) (w : World) :
    wp (IoBufMut.with_capacity n) (freshPost (foot w []) w fun b => [.mut b]) w := by
  first
  | exact Commonware.LawProof.with_capacity_fresh
  | (apply Commonware.LawProof.with_capacity_fresh <;> assumption)
  | (apply Commonware.LawProof.with_capacity_fresh; done)

/-- `Default for IoBufMut`: a handle of new cells. -/
theorem default_mut_fresh (w : World) :
    wp (core.default.Default.default (Self := IoBufMut))
      (freshPost (foot w []) w fun b => [.mut b]) w := by
  first
  | exact Commonware.LawProof.default_mut_fresh
  | (apply Commonware.LawProof.default_mut_fresh <;> assumption)
  | (apply Commonware.LawProof.default_mut_fresh; done)

/-- `IoBufMut::zeroed`: a handle of new cells. -/
theorem zeroed_fresh (n : Usize) (w : World) :
    wp (IoBufMut.zeroed n) (freshPost (foot w []) w fun b => [.mut b]) w := by
  first
  | exact Commonware.LawProof.zeroed_fresh
  | (apply Commonware.LawProof.zeroed_fresh <;> assumption)
  | (apply Commonware.LawProof.zeroed_fresh; done)

/-- `Default for IoBuf`: a handle of new cells. -/
theorem default_buf_fresh (w : World) :
    wp (core.default.Default.default (Self := IoBuf))
      (freshPost (foot w []) w fun b => [.buf b]) w := by
  first
  | exact Commonware.LawProof.default_buf_fresh
  | (apply Commonware.LawProof.default_buf_fresh <;> assumption)
  | (apply Commonware.LawProof.default_buf_fresh; done)

/-- `IoBuf::copy_from_slice`: a handle of new cells. Premises as `copy_from_slice_stays`. -/
theorem copy_from_slice_fresh {w : World} {hs : List Handle} (data : Array U8)
    (hb : Bufs w hs) (hdata : data.size < 2 ^ 63) :
    wp (IoBuf.copy_from_slice data) (freshPost (foot w []) w fun b => [.buf b]) w := by
  first
  | exact Commonware.LawProof.copy_from_slice_fresh
  | (apply Commonware.LawProof.copy_from_slice_fresh <;> assumption)
  | (apply Commonware.LawProof.copy_from_slice_fresh; done)

/-- `IoBufMut::freeze`: a handle of the cells of `b` and new ones. -/
theorem freeze_fresh (b : IoBufMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (IoBufMut.freeze b) (freshPost (foot w [.mut b]) w fun y => [.buf y]) w := by
  first
  | exact Commonware.LawProof.freeze_fresh
  | (apply Commonware.LawProof.freeze_fresh <;> assumption)
  | (apply Commonware.LawProof.freeze_fresh; done)

/-- `From<IoBufMut> for IoBufs`: a handle of the cells of `b` and new ones. -/
theorem into_bufs_fresh (b : IoBufMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufs) b)
      (freshPost (foot w [.mut b]) w fun y => [.bufs y]) w := by
  first
  | exact Commonware.LawProof.into_bufs_fresh
  | (apply Commonware.LawProof.into_bufs_fresh <;> assumption)
  | (apply Commonware.LawProof.into_bufs_fresh; done)

/-- `BufMut::put_slice` of `IoBufMut`: a handle of the cells of `b` and new ones, the new
buffer `r.2`. Premises as `put_stays`. -/
theorem put_fresh {w : World} {b : IoBufMut} {hs : List Handle} (src : Array U8)
    (hb : Bufs w (.mut b :: hs)) (hsrc : src.size < 2 ^ 63) :
    wp (bytes.buf.buf_mut.BufMut.put_slice b src)
      (freshPost (foot w [.mut b]) w fun r => [.mut r.2]) w := by
  first
  | exact Commonware.LawProof.put_fresh
  | (apply Commonware.LawProof.put_fresh <;> assumption)
  | (apply Commonware.LawProof.put_fresh; done)

/-- `BufMut::put_bytes` of `IoBufMut`: a handle of the cells of `b` and new ones, the new
buffer `r.2`. Premise as `put_bytes_stays`. -/
theorem put_bytes_fresh {w : World} {b : IoBufMut} {hs : List Handle} (val : U8) (cnt : Usize)
    (hb : Bufs w (.mut b :: hs)) :
    wp (bytes.buf.buf_mut.BufMut.put_bytes b val cnt)
      (freshPost (foot w [.mut b]) w fun r => [.mut r.2]) w := by
  first
  | exact Commonware.LawProof.put_bytes_fresh
  | (apply Commonware.LawProof.put_bytes_fresh <;> assumption)
  | (apply Commonware.LawProof.put_bytes_fresh; done)

/-- `IoBuf::slice`: a handle of the cells of `b` and new ones. -/
theorem slice_fresh {R : Type} [core.marker.Destruct R] [core.ops.range.RangeBounds R Usize]
    {s e : core.ops.range.Bound Usize} (b : IoBuf) (r : R) (w : World) {hs : List Handle}
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (hb : Bufs w (.buf b :: hs)) :
    wp (IoBuf.slice b r) (freshPost (foot w [.buf b]) w fun y => [.buf y]) w := by
  first
  | exact Commonware.LawProof.slice_fresh
  | (apply Commonware.LawProof.slice_fresh <;> assumption)
  | (apply Commonware.LawProof.slice_fresh; done)

/-- `Clone for IoBuf`: a handle of the cells of `b` and new ones. -/
theorem clone_fresh (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.clone.Clone.clone b) (freshPost (foot w [.buf b]) w fun y => [.buf y]) w := by
  first
  | exact Commonware.LawProof.clone_fresh
  | (apply Commonware.LawProof.clone_fresh <;> assumption)
  | (apply Commonware.LawProof.clone_fresh; done)

/-- `From<IoBuf> for IoBufMut`: a handle of the cells of `b` and new ones. -/
theorem into_mut_fresh (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufMut) b)
      (freshPost (foot w [.buf b]) w fun y => [.mut y]) w := by
  first
  | exact Commonware.LawProof.into_mut_fresh
  | (apply Commonware.LawProof.into_mut_fresh <;> assumption)
  | (apply Commonware.LawProof.into_mut_fresh; done)

/-- `Clone for IoBuf`: afterwards `b` itself reaches its own cells and new ones. The feet are
not equal: the first share of a descriptor writes a new record with two references into the
owner cell of `b` (owner.rs `promote`, `retain_mut`), and the record's cells are new. -/
theorem clone_foot (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.clone.Clone.clone b) (freshPost (foot w [.buf b]) w fun _ => [.buf b]) w := by
  first
  | exact Commonware.LawProof.clone_foot
  | (apply Commonware.LawProof.clone_foot <;> assumption)
  | (apply Commonware.LawProof.clone_foot; done)

/-- `IoBuf::slice`: afterwards `b` itself reaches its own cells and new ones, as for
`clone_foot` (the slice takes its reference through the same promotion). -/
theorem slice_foot {R : Type} [core.marker.Destruct R] [core.ops.range.RangeBounds R Usize]
    {s e : core.ops.range.Bound Usize} (b : IoBuf) (r : R) (w : World) {hs : List Handle}
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (hb : Bufs w (.buf b :: hs)) :
    wp (IoBuf.slice b r) (freshPost (foot w [.buf b]) w fun _ => [.buf b]) w := by
  first
  | exact Commonware.LawProof.slice_foot
  | (apply Commonware.LawProof.slice_foot <;> assumption)
  | (apply Commonware.LawProof.slice_foot; done)

/-- `From<IoBuf> for Bytes`: a handle of the cells of `b` and new ones. -/
theorem into_bytes_fresh (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b)
      (freshPost (foot w [.buf b]) w fun y => [.bytes y]) w := by
  first
  | exact Commonware.LawProof.into_bytes_fresh
  | (apply Commonware.LawProof.into_bytes_fresh <;> assumption)
  | (apply Commonware.LawProof.into_bytes_fresh; done)

/-- `From<IoBuf> for IoBufs`: a handle of the cells of `b` and new ones. -/
theorem buf_into_bufs_fresh (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := IoBufs) b)
      (freshPost (foot w [.buf b]) w fun y => [.bufs y]) w := by
  first
  | exact Commonware.LawProof.buf_into_bufs_fresh
  | (apply Commonware.LawProof.buf_into_bufs_fresh <;> assumption)
  | (apply Commonware.LawProof.buf_into_bufs_fresh; done)

/-- `Default for IoBufs`: a handle of new cells. -/
theorem bufs_default_fresh (w : World) :
    wp (core.default.Default.default (Self := IoBufs))
      (freshPost (foot w []) w fun y => [.bufs y]) w := by
  first
  | exact Commonware.LawProof.bufs_default_fresh
  | (apply Commonware.LawProof.bufs_default_fresh <;> assumption)
  | (apply Commonware.LawProof.bufs_default_fresh; done)

/-- `IoBufs::append`: a handle of the cells of `b` and `c` and new ones. -/
theorem append_fresh (b : IoBufs) (c : IoBuf) (w : World) {hs : List Handle}
    {lent : List (IoBufs → M Unit)} (hb : Bufs w (.bufs b :: .buf c :: hs)) :
    wp (IoBufs.append b c lent) (freshPost (foot w [.bufs b, .buf c]) w fun r => [.bufs r.2]) w := by
  first
  | exact Commonware.LawProof.append_fresh
  | (apply Commonware.LawProof.append_fresh <;> assumption)
  | (apply Commonware.LawProof.append_fresh; done)

/-- `IoBufsMut::coalesce`: a handle of the cells of `b` and new ones. -/
theorem coalesce_fresh (b : IoBufsMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.muts b :: hs)) :
    wp (IoBufsMut.coalesce b) (freshPost (foot w [.muts b]) w fun y => [.mut y]) w := by
  first
  | exact Commonware.LawProof.coalesce_fresh
  | (apply Commonware.LawProof.coalesce_fresh <;> assumption)
  | (apply Commonware.LawProof.coalesce_fresh; done)

/-- The end of the borrow of `AsMut<[u8]>`: the buffer it returns reaches the cells of the
borrowed buffer or new ones: the generated write-back returns the borrowed buffer with new
bytes. -/
theorem as_mut_fresh (b : IoBufMut) (w : World) {hs : List Handle}
    (_hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsMut.as_mut (T := Array U8) b)
      { ok := fun r _ => ∀ (w₁ : World) (hs₁ : List Handle) (v : Array U8),
          Bufs w₁ (.mut b :: hs₁) → v.size = len b →
          wp (r.2 v) (freshPost (foot w₁ [.mut b]) w₁ fun y => [.mut y]) w₁
        panic := True
        crash := fun _ => True
        div := True } w := by
  first
  | exact Commonware.LawProof.as_mut_fresh
  | (apply Commonware.LawProof.as_mut_fresh <;> assumption)
  | (apply Commonware.LawProof.as_mut_fresh; done)

/-- `IoBufMut::truncate` keeps the allocation: the truncated handle holds the same pointer with
a smaller length, so it reaches the cells of `b`. -/
theorem truncTo_fresh (b : IoBufMut) (n : Nat) (w : World) :
    FootFrom (foot w [.mut b]) w w [.mut (truncTo b n)] := by
  first
  | exact Commonware.LawProof.truncTo_fresh
  | (apply Commonware.LawProof.truncTo_fresh <;> assumption)
  | (apply Commonware.LawProof.truncTo_fresh; done)

/-! ## The frame of an owner of handles

A component that owns buffer handles (a store, a writer) states one frame per method. The
caller may hold more handles `hs` next to the component's handles `own`, valid together.

```text
 Bufs w (own ++ hs)  --method-->  Bufs w' (out r ++ hs)
                                  Spared hs w w'                  hs keep their cells but
                                                                  shared counts
                                  Unmoved hs w w'                 and their bytes
                                  CellsOut (foot w own) w w'      no other cell of w changed
                                  FootFrom (foot w own) w w' (out r)
                                                                  out r reaches own's cells
                                                                  or new cells
```

`CellsOut` is the cell part of `Stays`. A method that does I/O changes the disk, so it has no
`Stays`, but it has `CellsOut`. With `FootFrom` it keeps a cell that is no buffer's (a counter
outside every footprint) across the method and out of the footprint of what it returns.
-/

theorem CellsOut.refl (fp : List Nat) (w : World) : CellsOut fp w w := by
  first
  | exact Commonware.LawProof.CellsOut.refl
  | (apply Commonware.LawProof.CellsOut.refl <;> assumption)
  | (apply Commonware.LawProof.CellsOut.refl; done)

theorem CellsOut.of_stays {fp : List Nat} {w w' : World} (h : Stays fp w w') :
    CellsOut fp w w' := by
  first
  | exact Commonware.LawProof.CellsOut.of_stays
  | (apply Commonware.LawProof.CellsOut.of_stays <;> assumption)
  | (apply Commonware.LawProof.CellsOut.of_stays; done)

theorem CellsOut.of_cells {fp : List Nat} {w w' : World} (h : w'.cells = w.cells) :
    CellsOut fp w w' := by
  first
  | exact Commonware.LawProof.CellsOut.of_cells
  | (apply Commonware.LawProof.CellsOut.of_cells <;> assumption)
  | (apply Commonware.LawProof.CellsOut.of_cells; done)

/-- A larger set of cells that may change. -/
theorem CellsOut.mono {fp fp' : List Nat} {w w' : World} (h : CellsOut fp w w')
    (hsub : ∀ c ∈ fp, c ∈ fp') : CellsOut fp' w w' := by
  first
  | exact Commonware.LawProof.CellsOut.mono
  | (apply Commonware.LawProof.CellsOut.mono <;> assumption)
  | (apply Commonware.LawProof.CellsOut.mono; done)

/-- Two steps in sequence: the second changes, of the cells of `w`, only cells of `fp`. -/
theorem CellsOut.trans {fp fp' : List Nat} {w w₁ w₂ : World} (h₁ : CellsOut fp w w₁)
    (h₂ : CellsOut fp' w₁ w₂) (hsub : ∀ c, c < w.cells.length → c ∈ fp' → c ∈ fp) :
    CellsOut fp w w₂ := by
  first
  | exact Commonware.LawProof.CellsOut.trans
  | (apply Commonware.LawProof.CellsOut.trans <;> assumption)
  | (apply Commonware.LawProof.CellsOut.trans; done)

/-- A cell outside `fp` keeps its slot. -/
theorem CellsOut.slot {fp : List Nat} {w w' : World} (h : CellsOut fp w w') {c : Nat}
    (hc : c ∉ fp) {x : CellSlot} (hx : w.cells[c]? = some x) : w'.cells[c]? = some x := by
  first
  | exact Commonware.LawProof.CellsOut.slot
  | (apply Commonware.LawProof.CellsOut.slot <;> assumption)
  | (apply Commonware.LawProof.CellsOut.slot; done)

/-- A step whose call took handles `xs` made from `fp` and new cells changes, of the cells of
`w`, only cells of `fp`. -/
theorem CellsOut.step {fp : List Nat} {xs : List Handle} {w w₁ w₂ : World}
    (h₁ : CellsOut fp w w₁) (hx : FootFrom fp w w₁ xs) (h₂ : CellsOut (foot w₁ xs) w₁ w₂) :
    CellsOut fp w w₂ := by
  first
  | exact Commonware.LawProof.CellsOut.step
  | (apply Commonware.LawProof.CellsOut.step <;> assumption)
  | (apply Commonware.LawProof.CellsOut.step; done)

/-- `CellsOut.step` with the rest of the world: the second step is a buffer call. -/
theorem Stays.step {fp : List Nat} {xs : List Handle} {w w₁ w₂ : World} (h₁ : Stays fp w w₁)
    (hx : FootFrom fp w w₁ xs) (h₂ : Stays (foot w₁ xs) w₁ w₂) : Stays fp w w₂ := by
  first
  | exact Commonware.LawProof.Stays.step
  | (apply Commonware.LawProof.Stays.step <;> assumption)
  | (apply Commonware.LawProof.Stays.step; done)

/-- The footprint of `hs ++ hs'` is that of `hs` with that of `hs'`. -/
theorem foot_append {w : World} :
    ∀ {hs hs' : List Handle}, ∀ c ∈ foot w (hs ++ hs'), c ∈ foot w hs ∨ c ∈ foot w hs' := by
  first
  | exact Commonware.LawProof.foot_append
  | (apply Commonware.LawProof.foot_append <;> assumption)
  | (apply Commonware.LawProof.foot_append; done)

/-- No handle reaches a cell. -/
theorem FootFrom.nil (fp : List Nat) (w w' : World) : FootFrom fp w w' [] := by
  first
  | exact Commonware.LawProof.FootFrom.nil
  | (apply Commonware.LawProof.FootFrom.nil <;> assumption)
  | (apply Commonware.LawProof.FootFrom.nil; done)

/-- Handles among `own` reach the cells of `own`. -/
theorem FootFrom.sub {w : World} {own hs : List Handle} (h : ∀ x ∈ hs, x ∈ own) :
    FootFrom (foot w own) w w hs := by
  first
  | exact Commonware.LawProof.FootFrom.sub
  | (apply Commonware.LawProof.FootFrom.sub <;> assumption)
  | (apply Commonware.LawProof.FootFrom.sub; done)

/-- The handles of two lists made from `fp` and new cells. -/
theorem FootFrom.append {fp : List Nat} {w w' : World} {hs hs' : List Handle}
    (h : FootFrom fp w w' hs) (h' : FootFrom fp w w' hs') : FootFrom fp w w' (hs ++ hs') := by
  first
  | exact Commonware.LawProof.FootFrom.append
  | (apply Commonware.LawProof.FootFrom.append <;> assumption)
  | (apply Commonware.LawProof.FootFrom.append; done)

/-- Fewer handles. -/
theorem FootFrom.mono {fp : List Nat} {w w' : World} {hs hs' : List Handle}
    (h : FootFrom fp w w' hs) (hsub : ∀ x ∈ hs', x ∈ hs) : FootFrom fp w w' hs' := by
  first
  | exact Commonware.LawProof.FootFrom.mono
  | (apply Commonware.LawProof.FootFrom.mono <;> assumption)
  | (apply Commonware.LawProof.FootFrom.mono; done)

/-- A step that keeps the cells of valid handles `hs` and loses no cell keeps where they come
from. -/
theorem FootFrom.keeps {fp : List Nat} {w w₁ w₂ : World} {hs : List Handle}
    (h : FootFrom fp w w₁ hs) (hk : Keeps (foot w₁ hs) w₁ w₂) (hb : Bufs w₁ hs) :
    FootFrom fp w w₂ hs := by
  first
  | exact Commonware.LawProof.FootFrom.keeps
  | (apply Commonware.LawProof.FootFrom.keeps <;> assumption)
  | (apply Commonware.LawProof.FootFrom.keeps; done)

/-- A handle made by a call on handles `xs` that were made from `fp` and new cells. -/
theorem FootFrom.trans {fp : List Nat} {w w₁ w₂ : World} {xs ys : List Handle}
    (h₁ : FootFrom fp w w₁ xs) (hl : w.cells.length ≤ w₁.cells.length)
    (h₂ : FootFrom (foot w₁ xs) w₁ w₂ ys) : FootFrom fp w w₂ ys := by
  first
  | exact Commonware.LawProof.FootFrom.trans
  | (apply Commonware.LawProof.FootFrom.trans <;> assumption)
  | (apply Commonware.LawProof.FootFrom.trans; done)

/-- A larger set of source cells. -/
theorem FootFrom.widen {fp fp' : List Nat} {w w' : World} {hs : List Handle}
    (h : FootFrom fp w w' hs) (hsub : ∀ c ∈ fp, c ∈ fp') : FootFrom fp' w w' hs := by
  first
  | exact Commonware.LawProof.FootFrom.widen
  | (apply Commonware.LawProof.FootFrom.widen <;> assumption)
  | (apply Commonware.LawProof.FootFrom.widen; done)

/-! ## Merges of chunk lists -/

theorem cat_nil_of_sizes {l : List (Array U8)} (h : ∀ a ∈ l, a.size = 0) : cat l = #[] := by
  first
  | exact Commonware.LawProof.cat_nil_of_sizes
  | (apply Commonware.LawProof.cat_nil_of_sizes <;> assumption)
  | (apply Commonware.LawProof.cat_nil_of_sizes; done)

theorem cat_filter (l : List (Array U8)) : cat (l.filter (·.size != 0)) = cat l := by
  first
  | exact Commonware.LawProof.cat_filter
  | (apply Commonware.LawProof.cat_filter <;> assumption)
  | (apply Commonware.LawProof.cat_filter; done)

/-- One chunk of all the bytes merges any parts. -/
theorem merges_one (parts : List (Array U8)) : Merges [cat parts] parts := by
  first
  | exact Commonware.LawProof.merges_one
  | (apply Commonware.LawProof.merges_one <;> assumption)
  | (apply Commonware.LawProof.merges_one; done)

/-- What a merge keeps: a property of every part that empty chunks have and that holds of two
neighbours laid end to end holds of every chunk. Whole pages are such a property. -/
theorem Merges.forall {ks parts : List (Array U8)} (hm : Merges ks parts) {P : Array U8 → Prop}
    (hp : ∀ a ∈ parts, P a) (h0 : P #[]) (happ : ∀ a b, P a → P b → P (a ++ b)) :
    ∀ k ∈ ks, P k := by
  first
  | exact Commonware.LawProof.Merges.forall
  | (apply Commonware.LawProof.Merges.forall <;> assumption)
  | (apply Commonware.LawProof.Merges.forall; done)

end Commonware.Buf
