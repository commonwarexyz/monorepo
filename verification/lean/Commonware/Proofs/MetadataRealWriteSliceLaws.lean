import Commonware.Proofs.MetadataRealWriteSlice
import Commonware.Std.BufferLaws

/-!
# The buffer of a metadata copy, through the buffer laws

The steps of the metadata write path on the buffer of a copy, proved from the laws of
`Std/BufferLaws.lean` only. They are `wp` facts: the bytes live in the world, so `as_mut`,
`as_ref` and `freeze` read it, and the end of a borrow and `freeze` change it.

```text
 Rust            here
 buf.as_mut()    the bytes a, and an end of the borrow that makes x readable in any later
                 world where buf is valid
 buf.as_ref()    the bytes a, the world unchanged
 buf.freeze()    an IoBuf showing a, the others unchanged
```

Each takes a valid buffer whose readable bytes are `a`, with no premise on bytes beyond them.
-/

namespace Commonware.Proofs.Metadata.Real.Laws

open Commonware Commonware.Buf
open commonware_runtime.iobuf.buf (IoBufMut IoBuf)

/-- `as_mut` of a valid buffer that shows `a`: the bytes `a`, and an end of the borrow that
makes any `a.size` bytes readable. -/
theorem as_mut_full {w : World} {b : IoBufMut} {hs : List Handle} {a : Array U8}
    (hb : Bufs w (.mut b :: hs)) (hv : view w (.mut b) = some a) :
    wp (core.convert.AsMut.as_mut (T := Array U8) b)
      { ok := fun r w' => w' = w ∧ r.1 = a
          ∧ ∀ (w₁ : World) (hs' : List Handle) (x : Array U8), Bufs w₁ (.mut b :: hs') →
            x.size = a.size →
            wp (r.2 x)
              { ok := fun b' w₂ => Bufs w₂ (.mut b' :: hs') ∧ view w₂ (.mut b') = some x
                  ∧ Buf.len b' = Buf.len b ∧ cap b' = cap b
                  ∧ Keeps (foot w₁ hs') w₁ w₂ ∧ Unmoved hs' w₁ w₂ } w₁ } w := by
  have hsz := view_size hb hv
  refine wp_mono_ok (Q := { ok := _ }) (as_mut hb) ?_
  intro r w' ⟨hw', hva, hback⟩
  refine ⟨hw', ?_, fun w₁ hs' x hb1 hx => hback w₁ hs' x hb1 (by rw [hx, hsz])⟩
  rw [hv] at hva
  exact (Option.some.inj hva).symm

/-- `as_ref` of a valid buffer that shows `a`: the bytes `a`, nothing changed. -/
theorem as_ref_full {w : World} {b : IoBufMut} {hs : List Handle} {a : Array U8}
    (hb : Bufs w (.mut b :: hs)) (hv : view w (.mut b) = some a) :
    wp (core.convert.AsRef.as_ref (T := Array U8) b)
      { ok := fun r w' => w' = w ∧ r = a } w := by
  refine wp_mono_ok (Q := { ok := _ }) (as_ref hb) ?_
  intro r w' ⟨hw', hva⟩
  rw [hv] at hva
  exact ⟨hw', (Option.some.inj hva).symm⟩

/-- `freeze` of a valid buffer that shows `a`: an `IoBuf` that shows `a`, valid with the
other handles, which are unchanged. -/
theorem freeze_full {w : World} {b : IoBufMut} {hs : List Handle} {a : Array U8}
    (hb : Bufs w (.mut b :: hs)) (hv : view w (.mut b) = some a) :
    wp (IoBufMut.freeze b)
      { ok := fun y w' => Bufs w' (.buf y :: hs) ∧ view w' (.buf y) = some a
          ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  refine wp_mono_ok (Q := { ok := _ }) (freeze hb) ?_
  intro y w' ⟨hb', hvy, hk, hu⟩
  exact ⟨hb', hvy.trans hv, hk, hu⟩

end Commonware.Proofs.Metadata.Real.Laws

