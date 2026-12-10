import Commonware.Std.Adapters
import Commonware.Std.Alloc
import Commonware.Std.Arc
import Commonware.Std.ArcLaws
import Commonware.Std.ArcRG
import Commonware.Std.AsyncDeps
import Commonware.Std.BTreeMapModel
import Commonware.Std.BufferIO
import Commonware.Std.BufferLaws
import Commonware.Std.BufferLawsAlways
import Commonware.Std.BufferLawsBytes
import Commonware.Std.BufferLawsGuar
import Commonware.Std.BufferLawsIO
import Commonware.Std.BufferLawsJoin
import Commonware.Std.BufferLawsOps
import Commonware.Std.Bytes
import Commonware.Std.BytesAdapters
import Commonware.Std.BytesMutRaw
import Commonware.Std.BytesRaw
import Commonware.Std.BytesRep
import Commonware.Std.Collections
import Commonware.Std.CollectionsLaws
import Commonware.Std.CoreArray
import Commonware.Std.CoreData
import Commonware.Std.CoreInst
import Commonware.Std.CoreNum
import Commonware.Std.CoreOps
import Commonware.Std.CoreTraits
import Commonware.Std.Count
import Commonware.Std.CountRG
import Commonware.Std.CrcFast
import Commonware.Std.Deque
import Commonware.Std.DropSliceLaws
import Commonware.Std.DynFut
import Commonware.Std.FnState
import Commonware.Std.Format
import Commonware.Std.FormatAlloc
import Commonware.Std.FormatLaws
import Commonware.Std.Formatter
import Commonware.Std.FormatterCodec
import Commonware.Std.FormatterLaws
import Commonware.Std.Futures
import Commonware.Std.Handle
import Commonware.Std.HandleDrop
import Commonware.Std.HandleLaws
import Commonware.Std.HashTable
import Commonware.Std.HashTableOps
import Commonware.Std.Hex
import Commonware.Std.Iter
import Commonware.Std.IterLaws
import Commonware.Std.IterMut
import Commonware.Std.IterPinned
import Commonware.Std.Lends
import Commonware.Std.ModelShapes
import Commonware.Std.NonZeroLaws
import Commonware.Std.Opaque
import Commonware.Std.Panicking
import Commonware.Std.Prelude
import Commonware.Std.RangeBounds
import Commonware.Std.RawDrops
import Commonware.Std.RuntimeItems
import Commonware.Std.Sets
import Commonware.Std.SliceIndex
import Commonware.Std.Sync
import Commonware.Std.ThreadLocal
import Commonware.Std.TryJoinAll
import Commonware.Std.UninitView
import Commonware.Std.VecClone
import Commonware.Std.VecDrain
import Commonware.Std.Weak
import Commonware.Std.WrapperLaws
import Commonware.Std.WriteBack
import Commonware.Glue.BusyOps
import Commonware.Glue.Closure
import Commonware.Glue.CrashRunOps
import Commonware.Glue.CrashStep
import Commonware.Glue.Destructors
import Commonware.Glue.Drop
import Commonware.Glue.ErrorConv
import Commonware.Glue.Fresh
import Commonware.Glue.Instances
import Commonware.Glue.Lease
import Commonware.Glue.Model
import Commonware.Glue.OpLaws
import Commonware.Glue.Perform
import Commonware.Glue.Reach
import Commonware.Glue.ReadLaws
import Commonware.Glue.ReadMany
import Commonware.Glue.ReadManyLaws
import Commonware.Glue.StorageBlob
import Commonware.Glue.Supervisor
import Commonware.Glue.SyncHandle
import Commonware.Glue.Transport
import Commonware.Glue.WaitSingle
import Commonware.Std.ModelShapes

/-!
# The shapes of every hand model

`#check_model_shapes` (Std/ModelShapes.lean) over every definition of the modules under
`Commonware.Std` and `Commonware.Glue`, which this module imports. A definition named after
`except` breaks a rule's text for one of the reasons below. A listed name that no longer breaks
a rule fails the build, so the list only shrinks.

```text
 listed                                        why
 Commonware.Std.dropAll                        a loop of drops that stops at a panic: exact
 instDestructHashMap, instDestructHashTable    where the source loops without a guard:
                                               hashbrown raw.rs drop_elements (the std op nb
                                               of differential/src/stdcoll.rs runs a table
                                               whose element drop panics against hashbrown)
 FuturesUnordered.instDestruct                 futures-util futures_unordered/mod.rs Drop:
 instDestructFuturesOrdered                    release_task in a loop, then the queue
 Collections.retainEntries, retainEntriesSt,   GAP: the predicate runs while the collection
 retainList, BTreeMap.retain, retain'lend,     changes, and at its panic Rust leaves the
 Vec.retain                                    collection as retain left it (BackshiftOnDrop,
                                               ExtractIf): the caller's drops need it (lent)
 HashTable.reserveOne, HashTable.rehashGo      take the table by &mut and own nothing; the
                                               rehash guard of a hasher's panic is placeGo's
                                               (M.unwinding of the pending elements)
 AHashMap.insert, AHashMap.remove              take the map by &mut and own nothing once the
                                               key and value move into the call of HashMap's
                                               (ahash src/hash_map.rs 185-187, 269-275)
 Join.await, try_join_all.pollElems,           awaits and polls: a panic of a poll unwinds
 TryJoinAll.poll                               through the poll model of Core (Future.join,
                                               PollOut)
```
-/

#check_model_shapes except
  Commonware.Std.dropAll
  instDestructHashMap
  instDestructHashTable
  futures_util.stream.futures_unordered.FuturesUnordered.instDestruct
  futures_util.stream.futures_ordered.instDestructFuturesOrdered
  Commonware.Std.Collections.retainEntries
  Commonware.Std.Collections.retainEntriesSt
  Commonware.Std.Collections.retainList
  alloc.collections.btree.map.BTreeMap.retain
  alloc.collections.btree.map.BTreeMap.retain'lend
  alloc.vec.Vec.retain
  Commonware.Std.HashTable.reserveOne
  Commonware.Std.HashTable.rehashGo
  ahash.hash_map.AHashMap.insert
  ahash.hash_map.AHashMap.remove
  futures_util.future.join.Join.await
  futures_util.future.try_join_all.pollElems
  futures_util.future.try_join_all.TryJoinAll.poll
