import Commonware.Proofs.MetadataRealInitMain
import Commonware.Proofs.MetadataRealCollision

/-!
# What a reopen returns, and what `durableOf` shows

```text
 copy 0       copy 1       reopenOf: init, no request fails      durableOf
 corrupt      any          corrupt: Error::Corruption            copy 1, or no entries
 any          corrupt      corrupt: Error::Corruption            copy 0, or no entries
 invalid      invalid      corrupt: Error::Corruption            no entries
 otherwise                 ok: the copy pick keeps               the same entries
```

`durableOf` is the observer of the crash clauses: total, a copy that does not load counts as
the empty copy of version 0. `reopenOf` is the decoder: what `init` returns (storage.rs:99-156).

- `durableOf_of_reopen`: where the decoder returns entries, `durableOf` shows them.
- `init_safe`, Ok clause: when the generated `init` returns a handle, the decoder of the two
  copies of the crash state it loaded returns exactly the entries of the handle.
- `durableOf_not_reopen`: `durableOf` is not what a reopen loads. On a disk whose two copies
  fail validation it shows no entries, and the decoder returns `Error::Corruption`.

Not proved here: that the generated `init` returns `Error::Corruption` on such a disk when no
request fails. That needs a run of `init` on a quiet tape.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime
open Commonware.Std.Collections (lookup)

theorem shown_of_reopen {c0 c1 : Bytes} {es : List KV} (h : reopenOf c0 c1 = .ok es) :
    shown c0 c1 = fun k => lookup k es := by
  unfold reopenOf at h
  split at h
  · cases h
  · cases h
    rfl

/-- Where the decoder returns entries, the observer shows them. -/
theorem durableOf_of_reopen {part : String} {d : Disk} {es : List KV}
    (h : reopenOf (copyBytes d part 0) (copyBytes d part 1) = .ok es) :
    durableOf part d = fun k => lookup k es :=
  shown_of_reopen h

theorem image_short : image #[0] = .invalid := by
  simp [image, Verifies]

/--
`durableOf` is not what a reopen loads. A disk whose two copies fail validation shows no
entries, while a reopen of it returns `Error::Corruption` (storage.rs:109-113).

Premises: none.
-/
theorem durableOf_not_reopen (part : String) :
    ∃ d : Disk, reopenOf (copyBytes d part 0) (copyBytes d part 1) = .corrupt ∧
      durableOf part d = fun _ => none := by
  obtain ⟨h0, h1⟩ := copyBytes_diskWith2 part #[0] #[0]
  refine ⟨diskWith2 part #[0] #[0], ?_, ?_⟩
  · rw [h0, h1]
    simp [reopenOf, image_short]
  · rw [durableOf_eq_shown, h0, h1]
    funext k
    simp [shown, copyOf, image_short, pick, lookup]

end Commonware.Proofs.Metadata.Real
