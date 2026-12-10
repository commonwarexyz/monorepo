import Commonware.LawProof.Localize

/-!
# `frame` over the generated buffers

`Std/BufferLaws.lean` states `frame`: an effect that keeps the cells of `foot w hs` keeps
`Bufs w hs` and the bytes of every handle of `hs`. Over the generated buffers `Bufs` names some
ghost, and that ghost may hold other tasks' handles that reach cells outside `foot w hs`. The
proof goes in two steps:

```text
 Bufs w hs, ghost g        bufsAt_localize (L2)     ghost g' with every footprint and
                          ------------------->      every record an entry looks up in
                                                    foot w hs
 Live (w, g')              live_at (L1)             Live (w', g'): w' keeps foot w hs
                          ------------------->
```

The bytes of each handle are those of its parts, and each part reads only the allocation of its
view, a cell of `foot w hs`.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-- The allocation of a handle's view is a cell of its footprint. -/
theorem viewAlloc_footH {w : World} {e : H} {a : Nat} (h : viewAlloc e = some a) :
    a ∈ footH D w e := by
  cases e with
  | buf p n c =>
    cases p with
    | addr _ => cases h
    | into a' _ _ _ =>
      simp only [viewAlloc, Option.some.injEq] at h
      subst h
      simp [footH, allocId]
  | bufMut p n cap word =>
    cases p with
    | addr _ => cases h
    | into a' _ _ _ =>
      simp only [viewAlloc, Option.some.injEq] at h
      subst h
      simp [footH, allocId]
  | bytes b =>
    obtain ⟨ptr, len, kind⟩ := b
    cases ptr with
    | addr _ => cases h
    | into a' _ _ _ =>
      simp only [viewAlloc, Option.some.injEq] at h
      subst h
      simp [footH, bytesCells, allocId]
  | token _ => cases h
  | own _ => cases h
  | arc _ => cases h
  | weak _ => cases h

/-- An effect that keeps the cells of `foot` keeps `Bufs` and the bytes of every handle.

Premises: `Bufs w hs`, and `w'` has every cell of `w` and the same cells of `foot w hs`. A fact
about two worlds: no operation runs, so no panic, crash or divergence. -/
theorem frame {w w' : World} {hs : List Handle} (hb : Bufs w hs)
    (hk : Keeps (foot w hs) w w') : Bufs w' hs ∧ Unmoved hs w w' := by
  obtain ⟨⟨i, g, hg⟩, hc⟩ := hb
  obtain ⟨g', ⟨hl, hno, hperm⟩, hfoot, hlooks⟩ := bufsAt_localize hg
  refine ⟨⟨⟨i, g', live_at hl hfoot hlooks hk.2 hk.1, hno, hperm⟩, hc⟩, ?_⟩
  apply unmoved_of_parts
  intro h hh e he
  apply viewBytes_congr
  intro a ha
  exact hk.2 a (mem_foot.mpr ⟨h, hh, e, he, viewAlloc_footH ha⟩)

end Commonware.LawProof
