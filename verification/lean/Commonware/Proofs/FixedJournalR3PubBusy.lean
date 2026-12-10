import Commonware.Runtime.BusyCloseLaws
import Commonware.Proofs.FixedJournalR3PubSync

/-!
# Destructors of the journal with requests in flight

The destructor laws of the recovery (`FixedJournalLawsDrop.lean`) take the destructor of a
blob handle as a leaf law and hold for every world predicate that the leaf law keeps. The
leaf law here is `Blob::close` in a tame world (`Runtime/BusyCloseLaws.lean`): requests of
any blob may be in flight, also syncs a `seal` started and nobody awaits, and they may
complete in the background of the close in any order and with any fate. A close and the
completions only remove crash states, so each drop is a quiet step from a tame world into a
tame world.

```text
 leaf law                          drops it gives in a tame world
 quiet_blob_tame (a close)         quiet_wr_tame        a recovering writer
                                   quiet_pending_tame   the map of recovered writers
                                   drop_checkpoint_tame the checkpoint store (two closes)
 busy_exit                         the error exit of a recovery method: context, configuration,
                                   checkpoint, partition and writers
```

`busy_exit` holds in a tame world, whatever requests are in flight, with the buffers of the
checkpoint store valid and apart from the cells the drops of the writers change, as
`rec_exit` has them at rest.
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.PagedInv (PathEnv)
open commonware_storage.journal.contiguous.fixed (Recovery)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {home : Config Unit} {Bk : Disk → U64 → Prop}

/-- Buffer calls keep a world tame: they keep the disk and the requests. -/
theorem tame_stays (fp : List Nat) (w w' : World) (h : Tame w) (hs : Buf.Stays fp w w') :
    Tame w' :=
  h.congr hs.1 hs.2.1

/-- The drop of a blob handle in a tame world, whatever is in flight: a close. A quiet step
into a tame world, a quiet step at a crash inside it. Panic, divergence: never. -/
theorem quiet_blob_tame (x : SBlob Storage) : QuietDrop home Bk Tame (core.mem.drop_glue x) := by
  intro w hr
  show wp (Blob.close x) _ w
  exact wp_mono (wp_close_tame x hr)
    (fun _ w' h => ⟨⟨RealOps.quiet_of_crashSub Bk h.2, h.1⟩, trivial⟩) False.elim
    (fun w' h => RealOps.quiet_of_crashSub Bk h.2) False.elim

/-- The drop of a recovering writer in a tame world (`quiet_drop_wr` with the close as its leaf
law). Premises as there: the count cell holds a reference, the tip is valid, does not reach
the count cell and reaches cells of `cs` only. -/
theorem quiet_wr_tame {Phase : Type}
    (wr : commonware_runtime.utils.buffer.paged.writer.Writer (SBlob Storage) Phase)
    (cs : List Nat) :
    StepsOn (fun w => wr.blob.Alive w ∧ Buf.Bufs w (PagedInv.handles wr) ∧
        wr.blob.strong.id ∉ Buf.foot w (PagedInv.handles wr) ∧
        ∀ c ∈ Buf.foot w (PagedInv.handles wr), c ∈ cs)
      (wr.blob.strong.id :: cs) Tame (QuietStep home Bk) (QuietStep home Bk)
      (core.mem.drop_glue wr) :=
  quiet_drop_wr quiet_blob_tame tame_stays wr cs

/-- The drop of the recovered writers in a tame world, in key order. Premises: they can drop one
after another (`DropW`), and `cs` holds the cells their drops change. -/
theorem quiet_pending_tame (m : FixedRecovery.Pending Storage) (cs : List Nat) :
    StepsOn (fun w => DropW (m.entries.map (·.2)) w ∧
        ∀ c ∈ dropCells (m.entries.map (·.2)) w, c ∈ cs) cs Tame
      (QuietStep home Bk) (QuietStep home Bk) (core.mem.drop_glue m) :=
  quiet_writers quiet_blob_tame tame_stays m cs

/-- The drop of the checkpoint store in a tame world: each of its two blob wrappers closes its
blob and releases its buffer. Premises: the store has two copies whose buffers are valid
together and reach the cells `cs`. -/
theorem drop_checkpoint_tame (cp : Checkpoint Storage) (h2 : cp.metadata._0.state.blobs.size = 2)
    (cs : List Nat) :
    StepsOn (fun w => Buf.Bufs w (bufsOf cp.metadata._0) ∧
      Buf.foot w (bufsOf cp.metadata._0) = cs) cs Tame (QuietStep home Bk) (QuietStep home Bk)
      (core.mem.drop_glue cp) := by
  show StepsOn _ cs _ _ _ (core.mem.drop_glue cp.metadata)
  rw [drop_glue_store_wraps, ← dataOf_blobs h2]
  exact quiet_dropWraps quiet_blob_tame tame_stays _ cs

section exit

variable [PathEnv] {A : Type}

/--
The error exit of a recovery method with requests in flight: the fields of the recovery that
are still owned drop, in a tame world (`Tame`: a well formed disk, every pending write or
resize names a handle of this run) whatever requests are in flight, with the premise `hcp` of
`rec_exit` on the buffers of the checkpoint store.

Premises: a world predicate `P` that quiet steps keep holds at the start, the writers that
drop can drop one after another (`DropW`), and a checkpoint that drops has two copies whose
buffers are valid together and reach none of the cells the drops of the writers change.

Outcomes: Ok `ret` in a world where `P` holds. Panic: never. Crash: in a world where `P`
holds. Divergence: never.
-/
theorem busy_exit (r : Recovery Storage A) {β : Type} (ret : β) (f1 f2 f3 f4 f5 : Bool)
    (P : World → Prop) (hP : ∀ w₂ w₃, P w₂ → QuietStep home Bk w₂ w₃ → P w₃)
    {w₁ : World} (ht : Tame w₁) (h : P w₁)
    (hpend : f5 = true → DropW (r.pending.entries.map (·.2)) w₁)
    (hcp : f3 = true → r.checkpoint.metadata._0.state.blobs.size = 2 ∧
      Buf.Bufs w₁ (bufsOf r.checkpoint.metadata._0) ∧ (f5 = true →
        ∀ c ∈ dropCells (r.pending.entries.map (·.2)) w₁,
          c ∉ Buf.foot w₁ (bufsOf r.checkpoint.metadata._0)))
    (Q : Post β) (hok : ∀ w', P w' → Q.ok ret w') (hcrash : ∀ w', P w' → Q.crash w') :
    wp (do
      let _ ← core.mem.drop_glue_if f1 r.context
      let _ ← core.mem.drop_glue_if f2 r.cfg
      let _ ← core.mem.drop_glue_if f3 r.checkpoint
      let _ ← core.mem.drop_glue_if f4 r.partition
      let _ ← core.mem.drop_glue_if f5 r.pending
      pure ret) Q w₁ := by
  rw [drop_glue_if_pure (x := r.context) rfl, drop_glue_if_pure (x := r.cfg) rfl,
    drop_glue_if_pure (Model.partition_glue r.partition), pure_bind, pure_bind]
  simp only [pure_bind]
  have hfin : ∀ w₂, Tame w₂ → P w₂ → (f5 = true → DropW (r.pending.entries.map (·.2)) w₂) →
      wp (do let _ ← core.mem.drop_glue_if f5 r.pending; pure ret) Q w₂ :=
    fun w₂ ht₂ h₂ hp₂ => Model.drop_if_then_on
      (quiet_pending_tame r.pending (dropCells (r.pending.entries.map (·.2)) w₂)) f5 _ Q P hP
      ht₂ (fun h5 => ⟨hp₂ h5, fun _ h => h⟩) h₂ hcrash fun w₃ _ h₃ _ => by
        rw [wp_pure]; exact hok w₃ h₃
  cases f3 with
  | false =>
    rw [show core.mem.drop_glue_if false r.checkpoint = pure () from rfl, pure_bind]
    exact hfin w₁ ht h hpend
  | true =>
    obtain ⟨h2, hb, hout⟩ := hcp rfl
    exact Model.drop_if_then_on (drop_checkpoint_tame r.checkpoint h2 _) true _ Q P hP ht
      (fun _ => ⟨hb, rfl⟩) h hcrash fun w₂ ht₂ h₂ hc₂ =>
        hfin w₂ ht₂ h₂ fun h5 => ((hpend h5).keep hc₂ fun c hc hm => hout h5 c hc hm).1

end exit

end Commonware.Proofs.FixedJournal.R3Pub
