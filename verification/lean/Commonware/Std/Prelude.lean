import Commonware.Std.Opaque
import Commonware.Std.Lends
import Commonware.Std.CoreData
import Commonware.Std.CoreNum
import Commonware.Std.CoreTraits
import Commonware.Std.CoreInst
import Commonware.Std.CoreOps
import Commonware.Std.Alloc
import Commonware.Std.Formatter
import Commonware.Std.Panicking
import Commonware.Std.Bytes
import Commonware.Std.BytesAdapters
import Commonware.Std.Futures
import Commonware.Std.RuntimeItems
import Commonware.Std.RangeBounds
import Commonware.Std.WriteBack
import Commonware.Std.Iter
import Commonware.Std.Collections
import Commonware.Std.VecDrain
import Commonware.Std.VecClone
import Commonware.Std.Sets
import Commonware.Std.HashTable
import Commonware.Std.HashTableOps
import Commonware.Std.Adapters
import Commonware.Std.ExactSize
import Commonware.Std.IterMore
import Commonware.Std.Flatten
import Commonware.Std.Sync
import Commonware.Std.ThreadLocal
import Commonware.Std.Weak
import Commonware.Std.Deque
import Commonware.Std.Hex
import Commonware.Std.SliceIndex
import Commonware.Std.CoreArray
import Commonware.Std.VecBufMut

/-!
# Hand models

Importing this module gives every hand-written model that extracted code refers to. The
`externals.txt` file next to each extracted crate lists the names it needs from here.
-/
