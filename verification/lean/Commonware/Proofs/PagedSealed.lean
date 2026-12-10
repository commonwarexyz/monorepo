import Commonware.Proofs.PagedReadNew
import Commonware.Std.ArcLaws

/-!
# The sealed read handle (`sealed.rs`)

"An immutable, page-cache-backed read handle for a Blob. The read-only counterpart to
`Writer`." A `Sealed` holds the blob, the logical size, the logical bytes of a partial last
page and the page cache, behind an `Arc` that counts its references (`Std/Arc.lean`):
`new` makes the count cell and a clone adds one to it.

```text
 logical bytes   [ full page 0 | full page 1 | ... | full page n-1 | partial page ]
 where           on the blob, one physical page each (page_size + 12)   in memory (partial_page)
 size            = n * page_size + partial_page.len()
```

This file has the facts about the handle that read no buffer. The partial page is an `IoBuf`,
a handle into the memory of a world: `Proofs/PagedSealedLaws.lean` reads it through the buffer
laws (`Wf`, the view and the read methods), and `Proofs/PagedSealedReplay.lean` states
`Sealed::replay`.

No hypothesis class: the std operations have bodies (`PagedReadEnv.lean`).
-/

namespace Commonware.Proofs.PagedSealed

open Commonware Commonware.Proofs.PagedRead
open commonware_runtime.iobuf.buf (IoBuf)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.sealed (Sealed SealedInner)

variable {B : Type}

/-- The logical page size of the page cache of a sealed handle. -/
def pageSize (s : Sealed B) : Nat := (pageSizeOf s.inner.val.cache_ref).val.toNat

/-- `Sealed::new`: "Construct a Sealed from already-validated parts." It stores them in a new
`Arc`. -/
theorem new_eq (blob : Std.Arc B) (size : U64) (partialPage : Option IoBuf) (cr : cache.CacheRef)
    (id : U64) :
    Sealed.new blob size partialPage cr id =
      (do let inner ← Std.Arc.new ⟨blob, size, partialPage, cr, id⟩; pure ⟨inner⟩) := rfl

/-- `Sealed::new` in a world: the handle of a new `Arc` whose count cell is the next cell of
the world and holds 1. No other effect, no panic. -/
theorem wp_new (blob : Std.Arc B) (size : U64) (partialPage : Option IoBuf) (cr : cache.CacheRef)
    (id : U64) (w : World) (Q : Post (Sealed B)) :
    wp (Sealed.new blob size partialPage cr id) Q w =
      Q.ok ⟨⟨⟨blob, size, partialPage, cr, id⟩, ⟨w.cells.length⟩⟩⟩
        (w.addCell ⟨Cell.enc (⟨1⟩ : Usize), .free⟩) := by
  rw [new_eq, wp_bind, Std.Arc.wp_new, Post.bind_ok, wp_pure]

/-- `Sealed::new` is not the pure handle of its parts: it adds the count cell. -/
theorem new_ne_pure (blob : Std.Arc B) (size : U64) (partialPage : Option IoBuf)
    (cr : cache.CacheRef) (id : U64) (s : Sealed B) :
    Sealed.new blob size partialPage cr id ≠ pure s := by
  intro h
  have h1 := wp_new blob size partialPage cr id World.init
    { ok := fun _ w' => w'.cells.length = World.init.cells.length }
  rw [h, wp_pure] at h1
  have h2 := h1.mp rfl
  simp [World.addCell] at h2

/-- `Sealed::size`: "Returns the size of the blob." -/
theorem size_eq (s : Sealed B) : Sealed.size s = pure s.inner.val.size := rfl

/-- `Clone for Sealed`: the same handle, and one more reference in the count cell of its
`Arc`. "Clones do not coordinate via any lock." -/
theorem clone_eq (s : Sealed B) :
    core.clone.Clone.clone s = (do Std.Count.retain s.inner.strong; pure s) := by
  show Sealed.Clone.clone s = _
  simp only [Sealed.Clone.clone, Std.Arc.clone_eq, Std.Arc.clone_def, bind_assoc, pure_bind]

/-- A clone of a `Sealed` is no copy: from a count of 1 it stores 2. -/
theorem clone_ne_pure (s : Sealed B) : core.clone.Clone.clone s ≠ pure s := by
  rw [clone_eq]
  intro h
  apply Std.Arc.clone_ne_pure s.inner
  rw [Std.Arc.clone_def]
  have h2 : (do Std.Count.retain s.inner.strong; pure s : M (Sealed B)) >>=
      (fun x => pure x.inner) = (pure s : M (Sealed B)) >>= (fun x => pure x.inner) := by rw [h]
  simpa [bind_assoc, pure_bind] using h2

/-- A pair rebuilt from its parts. -/
theorem pair_eta {α β : Type} (p : α × β) : (p.1, p.2) = p := rfl

end Commonware.Proofs.PagedSealed
