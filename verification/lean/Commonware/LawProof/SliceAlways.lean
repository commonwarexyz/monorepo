import Commonware.LawProof.SliceLaw
import Commonware.LawProof.CloneLawAlways

/-!
# `slice_always` over the generated slice

`IoBuf::slice` resolves the range, which performs no effect when the bounds and the drop of the
range are plain values. Then it makes an empty handle, or it takes a reference of `b` as the
clone does (`IoBuf::retain`) and makes a new owner cell for the part.

```text
 range      path                                      walked as
 empty      Default: a new owner cell                  BufIn []
 nonempty   retain, then add, sub, a new owner cell    retain_always, then BufIn []
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The post that pins the world of a return and allows every other outcome. -/
def inWorld {α : Type} (w : World) : Post α where
  ok _ w' := w' = w
  panic := True
  crash _ := True
  div := True

/-- The range resolution performs no effect when the bounds and the drop of the range are plain
values. -/
theorem resolve_range_in {R : Type} [core.marker.Destruct R]
    [core.ops.range.RangeBounds R Usize] {s e : core.ops.range.Bound Usize} {r : R}
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (n : Usize) :
    (resolve_range n r).Within (BufIn []) := by
  unfold resolve_range
  simp only [hs1, he1, pure_bind, core.mem.drop_glue, hd]
  within_walk

/-- The part of the slice after the reference writes no cell of the start. -/
theorem slice_rest_in (o : Owner) (p : Ptr) (i j : Usize) :
    (do
      let t15 ← add p i.val.toNat
      let t24 ← j.sub i
      let t22 ← OwnerCell.new o
      pure ({ ptr := t15, len := t24, owner := t22 } : IoBuf)).Within (BufIn []) := by
  within_walk

/--
`slice_always` of `Std/BufferLawsAlways.lean` over the generated `IoBuf::slice`: every world the
slice passes through differs from the start only in the cells of `b`'s foot, new cells and the
oracle position.
Premises: the bounds and the drop of the range are plain values, `Bufs w (.buf b :: hs)`.
Outcomes: all (the panic of a bad range and the abort after the increment of a full count pass
only through such worlds).
-/
theorem slice_always {w : World} {hs : List Handle} {R : Type} [core.marker.Destruct R]
    [core.ops.range.RangeBounds R Usize] {s e : core.ops.range.Bound Usize} (b : IoBuf) (r : R)
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (hb : Bufs w (.buf b :: hs)) :
    (IoBuf.slice b r).Always (Stays (foot w [.buf b]) w) w := by
  obtain ⟨⟨t, g, hbg⟩, hcn⟩ := hb
  have hrest : ∀ (o : Owner) (i j : Usize) (w1 : World), Stays (foot w [.buf b]) w w1 →
      (do
        let t15 ← add b.ptr i.val.toNat
        let t24 ← j.sub i
        let t22 ← OwnerCell.new o
        pure ({ ptr := t15, len := t24, owner := t22 } : IoBuf)).Always
        (Stays (foot w [.buf b]) w) w1 := fun o i j _ h1 =>
    always_stays_of_within (M.Within.mono (fun _ => bufIn_nil) (slice_rest_in o b.ptr i j)) h1
  unfold IoBuf.slice
  refine M.always_bind_of_wp (Q := inWorld w)
    (always_stays_read (resolve_range_in hs1 he1 hd b.len) _ _)
    (wp_resolve_range b.len r hs1 he1 hd (fun _ _ _ _ _ _ => rfl) (fun _ => trivial)) ?_
  rintro ⟨i, j⟩ w1 hw1
  cases hw1
  dsimp only
  split
  · exact always_stays_read (by within_walk) _ _
  · show (slicePart b i j).Always _ w
    unfold slicePart
    have hm := retain_always b hbg
    obtain ⟨word, hcw, h0 | ⟨d, a, bb, s', o, x, slot, rfl, hp, hd', hd64, hx, hl, hoe, hv, hsl,
      hdec⟩ | ⟨rr, rv, u, lk, hrec, hk⟩⟩ := clone_word_cases hbg
    · subst h0
      exact always_bind_eq hm (fun Q => wp_retain_null hcw Q) (hrest _ _ _ _ (stays_refl _ w))
    · exact always_bind_eq hm (fun Q => wp_retain_desc hp hd' hd64 hx hl hoe hv hsl hdec Q)
        (hrest _ _ _ _ (stays_promW _ _ _ (owner_mem_foot w b)))
    · refine M.always_bind_of_wp (Q := atPost ⟨word⟩ (upAt w rv.refs.id u lk)) hm ?_ ?_
      · rw [wp_retain_record hcw hrec hk]
        split
        · trivial
        · exact ⟨rfl, rfl⟩
      · intro _ _ h
        obtain ⟨rfl, rfl⟩ := h
        exact hrest _ _ _ _ (stays_count _ (refs_mem_foot hcw hrec))

end Commonware.LawProof
