import Commonware.Extracted.commonware_storage.Funs

/-!
# The fields of the generated Metadata store, named in one place

Proofs about the generated store read its fields, update them and build values of its private
structures. A refactor of the Rust that renames a field or reorders the fields of a structure
changes the generated structures. This file is the one place where a proof meets those names
and that order:

```text
 proofs write                         this file gives
 s.map, s._0.map                      a field read: the generated projection, or an alias of
                                      its new name after a rename
 s.withMap m                          an update of the staged entries
 Inner.make (context := c) ...        a handle by named fields, never by position
 State.make cursor nv koc blobs p     a sync state by named fields, never by position
```

When a refactor renames a field the proofs read, this file states the old name as an
abbreviation of the new projection, and the bodies below name the new field. No proof changes.
-/

namespace commonware_storage.metadata.storage

/-- The handle with its staged entries replaced. -/
abbrev Inner.withMap {E K V : Type} [commonware_runtime.Storage E] (s : Inner E K V)
    (m : alloc.collections.btree.map.BTreeMap K V alloc.alloc.Global) : Inner E K V :=
  { s with map := m }

/-- A handle from its fields, by name. -/
abbrev Inner.make {E K V : Type} [commonware_runtime.Storage E] (context : E)
    (map : alloc.collections.btree.map.BTreeMap K V alloc.alloc.Global) (partition : String)
    (state : State (commonware_runtime.Storage.Blob E) K)
    (sync_overwrites sync_rewrites keys : Commonware.Erased) : Inner E K V :=
  { context := context, map := map, partition := partition, state := state,
    sync_overwrites := sync_overwrites, sync_rewrites := sync_rewrites, keys := keys }

/-- A sync state from its fields, by name. -/
abbrev State.make {B K : Type} (cursor : Usize) (next_version key_order_changed : U64)
    (blobs : Array (Wrapper B K))
    (pending : Option (futures_util.future.future.shared.Shared
      (Future (core.result.Result Unit commonware_runtime.Error)))) : State B K :=
  { cursor := cursor, next_version := next_version, key_order_changed := key_order_changed,
    blobs := blobs, pending := pending }

end commonware_storage.metadata.storage
