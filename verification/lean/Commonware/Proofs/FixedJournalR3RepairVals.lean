import Commonware.Proofs.FixedJournalRepairEnv
import Commonware.Proofs.MetadataRealStore

/-!
# Values of the repair of the fixed journal

What `Recovery::repair_to` (fixed.rs) retains and persists, what it returns on Ok
(`Repaired`), and the backing a repair keeps below its size. The walk is
`R3R.repairLaw_model`.
-/

namespace Commonware.Proofs.FixedJournal

open Commonware Commonware.Runtime Commonware.Proofs.Metadata Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open commonware_storage.journal.contiguous.fixed (Inner Recovery)
open commonware_storage.journal.contiguous.blobs (Partition)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open Commonware.Proofs.Metadata.Real (storeContract)
open scoped Commonware.Proofs.Metadata.Real

variable {A : Type}
  [commonware_runtime.Clock Storage]
  [commonware_codec.codec.FixedSize A]
  {N : Nat} {home : Config Unit}
  {Backed : Disk → U64 → Prop} {Rest : World → Prop} {BlobPart : String → Prop}
  {JBlob : SBlob Storage → Prop} {JWr : Wr Storage → Prop} {L Lc : World → World → Prop}
    {G : Guards Storage}

/-- The size `repair_to` retains: the recovered end capped at `max_size`. -/
def retained (r : Recovery Storage A) (max_size : U64) : U64 := umin r.bounds.«end» max_size

/-- The blob that holds the retained size. -/
def repairTail (r : Recovery Storage A) (max_size : U64) : U64 :=
  blobOf (retained r max_size) r.cfg.items_per_blob.val

/-- The watermark `repair_to` persists: the recovered watermark capped at the retained
size. -/
def loweredWm (r : Recovery Storage A) (max_size : U64) : U64 :=
  umin r.watermark (retained r max_size)

/-- The checkpoint entries `repair_to` makes durable before it removes anything. -/
noncomputable def repairEntries
    (N : Nat) (r : Recovery Storage A)
    (max_size : U64) : CpEntries :=
  persisted ((storeContract N).abs r.checkpoint.metadata).staged r.cfg.items_per_blob.val
    r.bounds.start
    (loweredWm r max_size)

/-- Every field of a recovery except the recovered writers and the discarded list. -/
def frameOf (r : Recovery Storage A) :=
  (r.context, r.cfg, r.checkpoint, r.partition, r.bounds, r.watermark, r.bounded)

/-- What `repair_to` returns on Ok: the recovery with the retained size as end and the
lowered watermark, and a usable checkpoint that stages the entries of the repair. -/
structure Repaired (N : Nat) (home : Config Unit)
    (r : Recovery Storage A) (max_size : U64) (r' : Recovery Storage A) (w' : World) : Prop where
  bounds : r'.bounds = ⟨r.bounds.start, retained r max_size⟩
  watermark : r'.watermark = loweredWm r max_size
  cfg_eq : r'.cfg = r.cfg
  bounded : r'.bounded = r.bounded
  partition : r'.partition = r.partition
  context : r'.context = r.context
  live : (storeContract N).Live r'.checkpoint.metadata w'
  home_eq : ((storeContract N).abs r'.checkpoint.metadata).home = home
  staged : ((storeContract N).abs r'.checkpoint.metadata).staged = repairEntries N r max_size
  room : ((storeContract N).abs r.checkpoint.metadata).headroom ≤
    ((storeContract N).abs r'.checkpoint.metadata).headroom + 1

omit
  [commonware_runtime.Clock Storage]
  [commonware_codec.codec.FixedSize A] in
/-- `persist` with both entries already staged as requested stages nothing new. -/
theorem persisted_of_same {e : CpEntries} {ipb b wm : U64}
    (hh : hintOf e = (hintFor ipb b).map (·._0)) (hw : wmOf e = some wm) :
    persisted e ipb b wm = e := by
  unfold persisted
  rw [setKey_of_u64Of (k := 1) hh, setKey_of_u64Of (k := 3) (v := some ⟨wm⟩) hw]

/-- Backing below `size` that every crash state of `w` has, every crash state of `w'` has. -/
def BackedKeptBelow (Backed : Disk → U64 → Prop) (size : U64) (w w' : World) : Prop :=
  ∀ n, RInt.toInt n ≤ RInt.toInt size → CrashSafe (fun d => Backed d n) w →
    CrashSafe (fun d => Backed d n) w'

end Commonware.Proofs.FixedJournal
