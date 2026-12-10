import Commonware.Extracted.commonware_runtime.Funs

/-!
# The fields of the generated paged writer, named in one place

Proofs about the generated writer read its fields, update them and build writer values. A
refactor of the Rust that renames a field or reorders the fields of `Writer` changes the
generated structure. This file is the one place where a proof meets those names and that order:

```text
 proofs write                         this file gives
 s.current_page, s.buffer, ...        a field read: the generated projection, or an alias of
                                      its new name after a rename
 s.withPage q                         the writer with another current page
 s.withPageBuf q b                    the same and another tip buffer
 s.withSyncState st                   the writer with another sync state
 s.atBoundary q b, s.atPartial q b a  the writer a shrink leaves: at a page boundary, or with a
                                      durable partial page
 Writer.make (current_page := q) ...  a writer by named fields, never by position
 CacheRef.make p a l                  a page cache handle by named fields
 c.slotList, c.freeList              the slots and the detached slots of the page table of a
                                      cache (utils Cache)
 c.slotCount, c.freeCount, c.limit    their numbers, and the resident limit
```

When a refactor renames a field the proofs read, this file states the old name as an
abbreviation of the new projection, marked `simp` so that `simp` still reduces the reads of a
made writer, and the bodies below name the new field. No proof changes.
Updates of one field other than the current page keep the structure instance notation of the
generated code.
-/

namespace commonware_runtime.utils.buffer.paged.writer

variable {B Phase : Type}

/-- The writer with its current page replaced. -/
abbrev Writer.withPage (s : Writer B Phase) (q : U64) : Writer B Phase :=
  { s with current_page := q }

/-- The writer with its sync state replaced. -/
abbrev Writer.withSyncState (s : Writer B Phase) (st : SyncState) : Writer B Phase :=
  { s with sync_state := st }

/-- The writer with its current page and its tip buffer replaced. -/
abbrev Writer.withPageBuf (s : Writer B Phase) (q : U64) (b : tip.Buffer) : Writer B Phase :=
  { s with current_page := q, buffer := b }

/-- The writer with tip page `q`, tip buffer `b` and no partial page. -/
abbrev Writer.atBoundary (s : Writer B Phase) (q : U64) (b : tip.Buffer) : Writer B Phase :=
  { s with partial_page_state := none, durable_page_state := none, current_page := q,
           buffer := b }

/-- The writer with tip page `q`, tip buffer `b`, nothing to sync, and the partial page whose
checksum is `a`, durable. -/
abbrev Writer.atPartial (s : Writer B Phase) (q : U64) (b : tip.Buffer) (a : ActiveChecksum) :
    Writer B Phase :=
  { s with current_page := q, buffer := b, sync_state := .Clean,
           partial_page_state := some a, durable_page_state := some a }

/-- A writer from its fields, by name. -/
abbrev Writer.make (phase : core.marker.PhantomData Phase) (blob : Commonware.Std.Arc B)
    (current_page : U64) (partial_page_state durable_page_state : Option ActiveChecksum)
    (sync_state : SyncState) (id : U64) (cache_ref : cache.CacheRef) (buffer : tip.Buffer) :
    Writer B Phase :=
  { phase := phase, blob := blob, current_page := current_page,
    partial_page_state := partial_page_state, durable_page_state := durable_page_state,
    sync_state := sync_state, id := id, cache_ref := cache_ref, buffer := buffer }

end commonware_runtime.utils.buffer.paged.writer

namespace commonware_runtime.utils.buffer.paged.cache

/-- A page cache handle from its fields, by name. -/
abbrev CacheRef.make (page_size : core.num.nonzero.NonZero U16)
    (next_id : core.sync.atomic.Atomic U64)
    (cache : lock_api.rwlock.RwLock (parking_lot.raw_rwlock.RawRwLock false) Cache) : CacheRef :=
  { page_size := page_size, next_id := next_id, cache := cache }

end commonware_runtime.utils.buffer.paged.cache

namespace commonware_utils.cache

variable {K V : Type}

/-- The slots of a page table. -/
abbrev Cache.slotList (c : Cache K V) : Array (Entry K V) := c.slots

/-- The detached slots of a page table. -/
abbrev Cache.freeList (c : Cache K V) : Array Usize := c.free

/-- The number of slots of a page table: `slots.len()`. -/
abbrev Cache.slotCount (c : Cache K V) : Nat := c.slotList.size

/-- The number of slots a page table holds detached: `free.len()`. -/
abbrev Cache.freeCount (c : Cache K V) : Nat := c.freeList.size

/-- The resident limit of a page table: `capacity`. -/
abbrev Cache.limit (c : Cache K V) : Usize := c.capacity

end commonware_utils.cache
