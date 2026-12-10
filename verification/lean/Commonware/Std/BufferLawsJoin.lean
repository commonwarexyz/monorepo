import Commonware.Std.BufferLawsGuar

/-!
# Joining valid handle lists

`Bufs w hs` says that the handles `hs` are valid together in `w`. Two lists that are valid
each on its own are valid together when one of them holds only `IoBufMut` handles and the
footprints of the two share no cell (`bufs_join_mut`).

Why only `IoBufMut`. `Bufs w hs` names some ghost of the counting layer
(`Core/RawConcRep.lean`) in which one task holds `hs`. Two lists valid on their own name two
ghosts. A count that other tasks raised past the limit is read without those references
(`Ghost.over`), and all references past the limit of one ghost come from distinct tasks below
`taskBound`, so those of two ghosts need not fit in one. Every cell an `IoBufMut` reaches is
held alone: no reference past the limit reaches it and the count of its record is 1. So the
ghost of the other list, cut down to its footprint, with the `IoBufMut` entries added, holds
both. `LawProof/Join.lean` proves the law over the generated buffers.

```text
 side      holds                         its ghost cut to its footprint
 ms        IoBufMut handles only         the entries of ms, no reference past the limit
 hs        any handles                   the entries of hs, the further tokens and copies of
                                         its counts, its references past the limit
 ms ++ hs  one task holds both           the two, apart: no common cell
```
-/

namespace Commonware.Buf

open Commonware
open commonware_runtime.iobuf.buf

/-- Valid `IoBufMut` handles join valid handles whose cells they do not reach.

Premises: `ms` and `hs` are each valid in `w`, every handle of `ms` is an `IoBufMut`, and no
cell of `foot w ms` is a cell of `foot w hs`. A fact about one world: no operation runs, so
no panic, crash or divergence. -/
theorem bufs_join_mut {w : World} {ms hs : List Handle} (hm : Bufs w ms) (hh : Bufs w hs)
    (_hmut : ∀ h ∈ ms, ∃ b, h = .mut b) (_hd : ∀ c ∈ foot w ms, c ∉ foot w hs) :
    Bufs w (ms ++ hs) := by
  first
  | exact Commonware.LawProof.bufs_join_mut
  | (apply Commonware.LawProof.bufs_join_mut <;> assumption)
  | (apply Commonware.LawProof.bufs_join_mut; done)

end Commonware.Buf
