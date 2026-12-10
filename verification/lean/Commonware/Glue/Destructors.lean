import Commonware.Glue.StorageBlob
import Commonware.Glue.Drop

/-!
# Destructors of the model storage and the model blob

Generic extracted code takes `core.marker.Destruct` instances for the types it drops. For the
model these are:

```text
 drop of the storage handle   no effect                    (all state is in the world)
 drop of a blob handle        Blob.close                   (releases the lease of the open)
```

The instances are scoped to `Commonware.Glue`, so a proof chooses them by opening the
namespace. `Blob.close` is the drop of the last owner of a handle only.
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- Dropping the storage handle does nothing. -/
scoped instance : core.marker.Destruct Storage := ⟨fun _ => pure ()⟩

/-- Dropping the last handle of an open releases its lease. -/
scoped instance : core.marker.Destruct Blob := ⟨Blob.close⟩

/-- The same destructor at the spelling generic code uses for the blob type. -/
scoped instance : core.marker.Destruct StorageBlob :=
  inferInstanceAs (core.marker.Destruct Blob)

end Commonware.Glue
