import Commonware.Proofs.FixedJournalR3OpenBytes
import Commonware.Proofs.FixedJournalR3RepairModel

/-!
# The law of `Writable::recover`

`Recovery::publish` (fixed.rs 955) calls `Writable::recover` (blobs.rs 220) on the writers
that `repair_to` returns. `RecoverLaw` states what the generated `Writable.recover.closure_0`
does, and `recoverLaw_of_debug` (FixedJournalR3RecoverWalk.lean) proves it on the generated
code. Its premises are what the walks of `Recovery::open` and `repair_to` hand on, each proved
there.

```text
 premise             what recover needs it for                     who supplies it
 Tailed              items below size held by the writers,        repair_to (RepairDone)
                     backed in every crash state
 TailExact           the returned tail holds exactly the items    repair_to truncates or syncs
                     below size, and fewer than 2^57 writers      the tail writer, the cover
                     keep Vec::with_capacity of Handle<()>        from the start blob, the
                     (40 bytes) within isize::MAX                 names on disk
 WApart              the error exits drop the writers             open and repair walks
 CountsOut           the drops leave the store's buffers valid,   open and repair walks
                     and the blob set is apart from the store
 OpenTail            an open of the tail blob runs, and finds     open walk (no writer: the name
                     no byte when no writer holds it              is not linked), repair keeps it
 key layout          two writers of two blobs hold two handles,   OpenBytes.key, RepairReadyM.key
                     so a seal's sync is on no other writer's
                     file
 sorted keys         the keys ascend, as in a BTreeMap            repair_to (RepairDone.sorted)
```

`R3Open.openLaw_model` and `R3R.repairLaw_model` prove the walks, and `publish_spec` hands
their results to `RecoverLaw`. The law is false without `OpenTail` and `WApart` for every
valid layout (`R3Pub.recoverLawNoCounter_false`), and without `TailExact` and `CountsOut` too
(`R3Pub.recoverLawTailed_false`: a tail writer with more bytes than the items below `size`).
Both are in `FixedJournalR3PubRecoverCheck.lean` and `FixedJournalR3PubRecoverTail.lean`.
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model (Rest)
open Commonware.Proofs.FixedJournal.R3R (WApart OpenTail CountsOut)
open commonware_storage.journal.contiguous.fixed (Recovery)
open commonware_storage.journal.contiguous.blobs (Partition Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

/--
What `recoverThen` leaves where it stops, `recoverPost` and, on Ok, a blob set that is apart
from the checkpoint store `cp` (`Model.Apart`): the buffers of the store and of the tail are
valid together, and no count cell of the blob set and no cell its tip or its pages reach is a
cell of the store's buffers. A commit of the store after the recovery then keeps what the
blob set holds (`persist_holds`). It may diverge: the await of the sync handles polls a
handle whose request the oracle never completes forever.
-/
def recoverApartPost
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) (cp : Checkpoint Storage)
    (tail size : U64) (w : World) : Post (core.result.Result (Writable Storage) JError) where
  ok res w' := (recoverPost n G lo home cp tail size w).ok res w' ∧
    ∀ blobs, res = .Ok blobs → Model.Apart cp.metadata blobs w'
  crash w' := (recoverPost n G lo home cp tail size w).crash w'
  div := True

/--
The law of `Writable::recover` (blobs.rs 212-279: "Build from recovered
writers: seal every blob below `tail_blob` and install the tail, opening an empty one if
absent") with the error exit of `publish` (fixed.rs 961, the `?`):

    let (sealed_blob, sync) = writer.seal().await?;   // every blob below the tail
    try_join_all(syncs).await?;
    let tail = match tail { Some(writer) => writer, None => partition.open(tail_blob).await? };

Premises: a world at rest whose blob partition is not the partition of the store, writers that
meet `Tailed`, a tail writer that holds exactly the bytes of the items below `size` or no
tail writer and no such item, and fewer than `2^57` writers (`TailExact`), writers that can
drop one after another (`R3R.WApart`: they hold their counts, and their tips are valid and
reach no count cell and no common cell) and whose cells are no cells of the buffers of the
checkpoint store (`R3R.CountsOut`), a usable checkpoint store of `home`, what an open of the
tail blob needs (`R3R.OpenTail`: the id counter of the page cache, and room and no byte under
the tail's name when no writer holds it), a layout that names blob `x` by its eight byte name
(`blobKey`), and keys of the map that ascend.

Outcomes (`recoverApartPost`). Ok blobs: a world at rest, the checkpoint store `cp` live,
every crash state backs `size` and shows old checkpoint copies, and `Holds` of the blob set: the tail blob
holds the items below `size` and knows them durable, the sealed handles and their snapshot
hold their counts and their partial pages are valid and apart (`HistoryHeld`), the tail's
count cell is none of theirs, the tip and the history are apart (`TipApart`). And the blob
set is apart from the store (`Model.Apart`). Err: every crash state backs `size` and shows
old copies. Panic: never. Crash: as Err. Divergence: allowed. The await of `try_join_all` over
the sync handles is a poll loop: a handle whose sync the oracle never completes is polled
forever (each poll draws a scheduling answer, and only a background pass that the oracle
chooses completes a request). The law is partial: it says nothing of a run that diverges.

The exit is part of the law because an error can leave the sync that an earlier `seal`
started in flight: that world is not at rest. The law holds (`recoverLaw_of_debug`,
FixedJournalR3RecoverWalk.lean), with the join of the sync handles proved
(`recover_join`) and the open of the tail blob when no writer holds it (blobs.rs 256).
-/
def RecoverLaw
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) : Prop :=
  ∀ (part : Partition Storage) (p : FixedRecovery.Pending Storage) (tail size : U64)
    (ctx : Storage) (cfg : JCfg) (cp : Checkpoint Storage) (w : World), Rest home w →
    G.part ≠ home.partition → Tailed G lo part p tail size w → TailExact G p tail size →
    (storeContract n).Live cp.metadata w → ((storeContract n).abs cp.metadata).home = home →
    WApart p.entries w → CountsOut n cp p.entries w → OpenTail G part p tail w →
    (∀ x : U64, G.key x.toNat = blobKey x) → (p.entries.map Prod.fst).Pairwise (· < ·) →
    wp (recoverThen part p tail ctx cfg cp) (recoverApartPost n G lo home cp tail size w) w

end Commonware.Proofs.FixedJournal.R3Pub
