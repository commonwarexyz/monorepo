import Commonware.LawProof.Basic

/-!
# Buffer laws proved over the generated `iobuf`: reads

Each law of `Std/BufferLaws.lean` and `Std/BufferLawsOps.lean` that reads no cell or only
reads cells, in its statement from the law files with the vocabulary of
`Commonware/LawProof/Vocab.lean`, proved of the generated function. A law whose statement
does not hold of the generated code has a counterexample theorem and the nearest true form.

```text
 law            generated function             status
 len_eq         IoBufMut.len' (len is the      restated: IoBufMut.len is the field, the
                field projection)              method is len'. mut_len'_eq PROVED
 capacity_eq    IoBufMut.capacity              PROVED
 buf_len_eq     IoBuf.len'                     restated as buf_len'_eq, PROVED
 is_empty       IoBuf.is_empty                 PROVED
 as_ref         IoBufMut AsRef                 PROVED
 buf_as_ref     IoBuf AsRef                    PROVED
```

`slice::from_raw_parts` needs a non-null pointer, also for an empty view, and at most
`isize::MAX` bytes. `Rep` gives both (`Fits` in `Basic.lean`): every allocation it accepts has a
base above 0 and at most `isize::MAX` bytes, and an empty view without an allocation has a
non-null pointer.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## Operations that read no cell -/

@[simp] theorem usize_val_zero : (0 : Usize).val = 0 := rfl

/-- `IoBufMut::len`. The generated structure has a field `len`, so the method is `len'`.
Ok only: no panic, crash or divergence. -/
theorem mut_len'_eq (b : IoBufMut) : IoBufMut.len' b = pure ⟨(len b).toUInt64⟩ := by
  unfold IoBufMut.len' len
  simp

/-- `IoBufMut::capacity`. Ok only. -/
theorem capacity_eq (b : IoBufMut) : IoBufMut.capacity b = pure ⟨(cap b).toUInt64⟩ := by
  unfold IoBufMut.capacity cap
  simp

/-- `IoBuf::len`. The generated structure has a field `len`, so the method is `len'`. Ok only. -/
theorem buf_len'_eq (b : IoBuf) : IoBuf.len' b = pure ⟨(blen b).toUInt64⟩ := by
  unfold IoBuf.len' blen
  simp

/-- `IoBuf::is_empty`. Ok only. -/
theorem buf_is_empty_eq (b : IoBuf) : IoBuf.is_empty b = pure (blen b == 0) := by
  unfold IoBuf.is_empty blen
  show pure (b.len == (0 : Usize)) = pure (b.len.val.toNat == 0)
  congr 1
  rcases b with ⟨p, ⟨v⟩, c⟩
  rw [Bool.eq_iff_iff, beq_iff_eq, beq_iff_eq]
  constructor
  · intro h
    have := congrArg Usize.val h
    simp only [usize_val_zero] at this
    simp [this]
  · intro h
    have : v = 0 := UInt64.toNat_inj.mp (by simpa using h)
    subst this
    rfl

/-! ## Reads -/

/-- The view of a handle is what `bytesAt` reads, as an array. -/
theorem view_mut (w : World) (b : IoBufMut) :
    view w (.mut b) = (bytesAt w b.ptr (len b)).map List.toArray := rfl

theorem view_buf (w : World) (b : IoBuf) :
    view w (.buf b) = (bytesAt w b.ptr (blen b)).map List.toArray := rfl

/--
`AsRef<[u8]>` of `IoBufMut`: the readable bytes, read in place.
Premise: the handle is valid with others.
Ok: the world is unchanged and the result is the view. No panic, undefined behaviour, crash
or divergence.
-/
theorem as_ref {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsRef.as_ref (T := Array U8) b)
      { ok := fun a w' => w' = w ∧ view w (.mut b) = some a } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH] at hrep
  obtain ⟨hf, hbs, -, -⟩ := repMut_fits hrep
  obtain ⟨hnn, hn⟩ := hf.nonnull
  rw [lessOf, bytesAt_cellsLess] at hbs
  obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hbs
  show wp (IoBufMut.AsRef_Slice.as_ref b) _ w
  unfold IoBufMut.AsRef_Slice.as_ref
  simp only [wp_bind, wp_pure, Post.bind_ok]
  rw [wp_fromRawParts_of_bytesAt hbs (fun _ => hnn) hn]
  simp only [Post.bind_ok, wp_pure]
  exact ⟨by trivial, by rw [view_mut]; unfold len; rw [hbs]; rfl⟩

/-- What `Rep` of an `IoBuf` gives its view: its bytes are written. -/
theorem repBuf_bytes {D' : Decoders} {w : World} {p : Ptr} {n : Nat} {word : Ptr}
    (h : repBuf D' w p n word = true) : (bytesAt w p n).isSome = true :=
  (repBuf_fits h).2.1

/--
`AsRef<[u8]>` of `IoBuf`: the readable bytes, read in place.
Premise: the handle is valid with others.
Ok: the world is unchanged and the result is the view. No panic, undefined behaviour, crash
or divergence.
-/
theorem buf_as_ref {w : World} {b : IoBuf} {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.AsRef.as_ref (T := Array U8) b)
      { ok := fun a w' => w' = w ∧ view w (.buf b) = some a } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep := rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH, Option.any_eq_true] at hrep
  obtain ⟨word, -, hrep⟩ := hrep
  obtain ⟨hf, hbs, -⟩ := repBuf_fits hrep
  obtain ⟨hnn, hn⟩ := hf.nonnull
  rw [lessOf, bytesAt_cellsLess] at hbs
  obtain ⟨bs, hbs⟩ := Option.isSome_iff_exists.mp hbs
  show wp (IoBuf.AsRef_Slice.as_ref b) _ w
  unfold IoBuf.AsRef_Slice.as_ref
  simp only [wp_bind, wp_pure, Post.bind_ok]
  rw [wp_fromRawParts_of_bytesAt hbs (fun _ => hnn) hn]
  simp only [Post.bind_ok, wp_pure]
  exact ⟨by trivial, by rw [view_buf]; unfold blen; rw [hbs]; rfl⟩

end Commonware.LawProof
