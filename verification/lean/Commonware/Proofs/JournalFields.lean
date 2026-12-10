import Commonware.Extracted.commonware_storage.Funs

/-!
# The fields of the generated fixed journal, named in one place

Proofs about the generated journal read the fields of its state `Inner` and build state values.
A refactor of the Rust that renames a field or changes its type changes the generated
structure. This file is the one place where a proof meets those names and types:

```text
 proofs write                              this file gives
 j.barrier, j.bounds, j.checkpoint, ...    the generated projection, or an alias of its new
                                           name after a rename
 j.perBlob                                 the items per blob as a number, whatever type the
                                           field has
 Inner.make blobs cp bounds n hn barrier   a state by named fields, never by position
```

When a refactor renames a field that the proofs read, this file states the old name as an
abbreviation of the new projection, marked `simp` so that `simp` still reduces the reads of a
made state, and the bodies below name the new field. No proof changes.
-/

namespace commonware_storage.journal.contiguous.fixed

variable {E A : Type} [commonware_runtime.Storage E]

/-- The items per blob of a journal state, as a number. -/
abbrev Inner.perBlob (j : Inner E A) : U64 := j.items_per_blob.val

/-- A journal state by named fields: `n` items per blob, which is not zero, and the durability
barrier `barrier`. The metrics are erased. -/
abbrev Inner.make (blobs : commonware_storage.journal.contiguous.blobs.Writable E)
    (checkpoint : commonware_storage.journal.contiguous.checkpoint.Checkpoint E)
    (bounds : core.ops.range.Range U64) (n : U64) (hn : n ≠ 0)
    (barrier : commonware_storage.journal.durability.Barrier) : Inner E A :=
  { blobs := blobs, checkpoint := checkpoint, bounds := bounds, items_per_blob := ⟨n, hn⟩,
    metrics := ⟨⟩, barrier := barrier, _phantom := ⟨⟩ }

end commonware_storage.journal.contiguous.fixed
