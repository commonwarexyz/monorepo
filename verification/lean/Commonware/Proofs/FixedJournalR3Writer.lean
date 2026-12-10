import Commonware.Proofs.FixedJournalR3WriterLocal
import Commonware.Proofs.FixedJournalLawsWriterSync
import Commonware.Proofs.PagedWriterPath
import Commonware.Proofs.PagedWriterScanJournal

/-!
# The writer of a journal blob in a world, at the model storage

A fact about a paged writer is joint in the writer and the world: the writer meets its
invariant on a plain handle of that world (`PagedInv.Inv`). This file gives the journal
proofs one predicate for it, with what it knows valid and durable.

```text
 AttachedG ps nm wr g w     wr meets Inv in w for the ghost g of the blob named nm, has page
                            size ps, less than one page buffered, fits the file limit, and
                            no sync in flight
 TrackedG ps nm T D wr g w  and the pages of the visible file below the cut T are valid
                            (FullBelow, LastCovers at min T size), and D bytes below T are
                            known durable (D <= min T syncedLen)
 Attached, Tracked          the same for some ghost

 TrackedG.kept              a world that keeps the file of the handle, with nothing pending,
                            the cells of the tip and the count of the blob's Arc (CountKept)
 TrackedG.backed            every crash state backs D bytes under the name     (BlobBacked)
 TrackedG.backed_crash      also in the crash world of a step on other objects (KeptCrash)
 AttachedG.size             Writer::size returns the logical size
```

The cut `T` is there because `Recovery::open` of the paged writer validates the last page
only. A cut at or above the size says that every page is valid (`TrackedG.allFull`). A cut
of 0 says nothing about pages, and every attached writer has it (`AttachedG.tracked_zero`).
-/

namespace Commonware.Proofs.FixedJournal.R3W

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedJournal (ValidPrefix)
open Commonware.Proofs.PagedShrink (FullBelow LastCovers)
open Commonware.Proofs.FixedJournal.LawsW (BlobBacked)
open commonware_storage.metadata (Config)

/-- The writer `wr` is the writer of the blob named `nm` in world `w`, for the ghost `g`. -/
structure AttachedG (ps : Nat) (nm : BlobName) (wr : Writer Blob Recovering) (g : Ghost)
    (w : World) : Prop where
  inv : Inv wr w g
  nm_eq : g.nm = nm
  ps_eq : psOf wr = ps
  small : SmallTip wr
  fits : Fits wr
  quiet : wr.sync_state = .Clean ∨ wr.sync_state = .Dirty

/-- An attached writer whose visible pages below the cut `T` are valid and that knows `D`
bytes below `T` durable. -/
structure TrackedG (ps : Nat) (nm : BlobName) (T D : Nat) (wr : Writer Blob Recovering)
    (g : Ghost) (w : World) : Prop where
  att : AttachedG ps nm wr g w
  full : FullBelow ps g.f.visible (min T (PagedInv.sizeOf wr))
  last : LastCovers ps g.f.visible (cpOf wr) (min T (PagedInv.sizeOf wr))
  dur : D ≤ min T (syncedLen ps g)

/-- `AttachedG` for some ghost. -/
def Attached (ps : Nat) (nm : BlobName) (wr : Writer Blob Recovering) (w : World) : Prop :=
  ∃ g, AttachedG ps nm wr g w

/-- `TrackedG` for some ghost. -/
def Tracked (ps : Nat) (nm : BlobName) (T D : Nat) (wr : Writer Blob Recovering)
    (w : World) : Prop :=
  ∃ g, TrackedG ps nm T D wr g w

variable {ps : Nat} {nm : BlobName} {T D : Nat} {wr : Writer Blob Recovering} {g : Ghost}
  {w w' : World}

/-- An attached writer stays attached in a world that keeps the object behind its handle,
has nothing pending, fresh tickets and a well formed disk, keeps the cells of the tip's handles
(`hk`) and keeps the count of its blob's `Arc` live outside the tip (`CountKept`, false without
it: `attachedG_kept_needs_count`). -/
theorem AttachedG.kept (h : AttachedG ps nm wr g w)
    (hfile : w'.disk.files[wr.blob.val.id]? = w.disk.files[wr.blob.val.id]?) (hi : w'.pending = [])
    (hf : w'.Fresh) (hwf : w'.disk.WellFormed)
    (hk : Buf.Keeps (Buf.foot w (PagedInv.handles wr)) w w') (hcnt : CountKept wr w w') :
    AttachedG ps nm wr g w' := by
  have hp := h.inv.held.plain
  have hplain : Plain w'.disk wr.blob.val.id g.f g.nm := by
    refine ⟨?_, hp.name, hp.settled, hp.committed, hp.held⟩
    have hh := hp.handle
    unfold Disk.handle? at hh ⊢
    rw [hfile]
    exact hh
  have hrel : SyncRel wr.blob.val.id g.f w' wr.sync_state := by
    rcases h.quiet with hq | hq
    · have hr := h.inv.rel
      rw [hq] at hr ⊢
      cases hr with
      | clean _ hpin => exact .clean hi hpin
    · rw [hq]
      exact .dirty hi
  obtain ⟨hs', ht⟩ := h.inv.shape.frame hk
  exact ⟨h.inv.step hs' ht ⟨hf, hwf, hplain⟩ hrel hcnt, h.nm_eq, h.ps_eq, h.small, h.fits,
    h.quiet⟩

/-- `AttachedG.kept` without `CountKept` is false: a step that keeps the file, the requests,
the tickets and the disk but sets the count cell of the writer's `Arc` to 0 leaves a writer
whose drop is undefined behaviour, which no attached writer is (`Inv.alive`). -/
theorem attachedG_kept_needs_count (h : AttachedG ps nm wr g w) (l : LockState) :
    ¬ AttachedG ps nm wr g (w.setCell wr.blob.strong.id ⟨Cell.enc (⟨0⟩ : Usize), l⟩) := by
  intro h'
  obtain ⟨n, l', hh, h1⟩ := h'.inv.alive
  have hlt := lt_of_holds h.inv.alive.choose_spec.choose_spec.1
  have hh' : (w.setCell wr.blob.strong.id ⟨Cell.enc (⟨0⟩ : Usize), l⟩).cells[wr.blob.strong.id]? =
      some ⟨Cell.enc n, l'⟩ := hh
  simp only [World.setCell, List.getElem?_set_self hlt, Option.some.injEq, CellSlot.mk.injEq] at hh'
  have h0 := congrArg (fun v => (Cell.dec (T := Usize) v).map (·.val.toNat)) hh'.1
  simp only [Cell.dec_enc, Option.map_some, Option.some.injEq] at h0
  have hz : UInt64.toNat 0 = 0 := rfl
  omega

theorem TrackedG.kept (h : TrackedG ps nm T D wr g w)
    (hfile : w'.disk.files[wr.blob.val.id]? = w.disk.files[wr.blob.val.id]?) (hi : w'.pending = [])
    (hf : w'.Fresh) (hwf : w'.disk.WellFormed)
    (hk : Buf.Keeps (Buf.foot w (PagedInv.handles wr)) w w') (hcnt : CountKept wr w w') :
    TrackedG ps nm T D wr g w' :=
  ⟨h.att.kept hfile hi hf hwf hk hcnt, h.full, h.last, h.dur⟩

/-- A smaller durable length is tracked too. -/
theorem TrackedG.mono (h : TrackedG ps nm T D wr g w) {D' : Nat} (hD : D' ≤ D) :
    TrackedG ps nm T D' wr g w :=
  ⟨h.att, h.full, h.last, Nat.le_trans hD h.dur⟩

/-- Every crash content of the blob that meets `Dur` of the ghost has a valid prefix of
the tracked durable length. -/
theorem TrackedG.dur_valid (h : TrackedG ps nm T D wr g w) {c : Bytes}
    (hc : Dur (psOf wr) g c) : ValidPrefix ps c D := by
  have hps := h.att.ps_eq
  subst hps
  have hinv := h.att.inv
  have hle := (Commonware.Proofs.PagedJournal.Inv.synced_prefix hinv).2
  have hp := Commonware.Proofs.PagedShrink.truncCut_durable_below hinv
    (Nat.min_le_right T (PagedInv.sizeOf wr)) h.full h.last (Or.inl (Or.inl hc))
  have hv := hp.valid
  rw [Array.size_extract, (Commonware.Proofs.PagedJournal.Inv.covers hinv).synced_size,
    Nat.sub_zero, Nat.min_eq_left (Nat.min_le_right _ _)] at hv
  have hd := h.dur
  exact hv.mono (by omega)

/-- Every crash state of a world in which the writer is tracked backs the tracked durable
length under the name of the blob. -/
theorem TrackedG.backed (h : TrackedG ps nm T D wr g w) : CrashSafe (BlobBacked ps nm D) w := by
  intro d hd
  have hf := h.att.inv.crashSafe d hd
  rw [h.att.nm_eq] at hf
  exact BlobBacked.of_fileIn (hf.mono fun c hc => h.dur_valid hc)

/-- The backing of a tracked writer survives the crash of a step on other objects. -/
theorem TrackedG.backed_crash {n : Nat} {home : Config Unit} {X : Nat → Prop}
    (h : TrackedG ps nm T D wr g w) (hX : ¬ X wr.blob.val.id) (hk : KeptCrash n home X w w') :
    CrashSafe (BlobBacked ps nm D) w' := by
  intro d hd
  have hf := hk.others wr.blob.val.id g.f g.nm hX (.of_plain h.att.inv.held.plain) d hd
  rw [h.att.nm_eq] at hf
  exact BlobBacked.of_fileIn (hf.mono fun c hc => h.dur_valid (h.att.inv.dur c hc))

/-- A tracked writer stays tracked across a step on other objects that returns, keeps the
cells of the writer's tip and keeps the count of the writer's `Arc` live outside its tip. -/
theorem TrackedG.kept_step {n : Nat} {H : Nat → Prop} {BlobPart : String → Prop}
    {home : Config Unit} {X : Nat → Prop} (h : TrackedG ps nm T D wr g w)
    (hX : ¬ X wr.blob.val.id) (hk : Kept n H BlobPart home X w w')
    (hkt : Buf.Keeps (Buf.foot w (PagedInv.handles wr)) w w') (hcnt : CountKept wr w w') :
    TrackedG ps nm T D wr g w' := by
  have hf := Disk.handle_file h.att.inv.held.plain.handle
  exact h.kept ((hk.others _ _ hX hf).trans hf.symm) hk.rest.rest.idle hk.rest.rest.fresh
    hk.rest.wf hkt hcnt

/-- `Writer::size` of an attached writer returns its logical size. It has no effect. -/
theorem AttachedG.size [PagedOpen.OpenEnv] (h : AttachedG ps nm wr g w) :
    ∃ v : U64, Writer.size wr = pure v ∧ v.toNat = PagedInv.sizeOf wr :=
  Commonware.Proofs.PagedShrink.size_eq_sizeOf h.inv.shape h.small h.fits

/-- An attached writer is tracked with the cut 0: nothing is said about its pages. -/
theorem AttachedG.tracked_zero (h : AttachedG ps nm wr g w) : TrackedG ps nm 0 0 wr g w := by
  refine ⟨h, ?_, ?_, Nat.zero_le _⟩
  · rw [Nat.zero_min]
    exact Commonware.Proofs.PagedScan.fullBelow_zero _ _
  · rw [Nat.zero_min]
    intro h0
    exact absurd (Nat.zero_mod _) h0

/-- A cut at or above the size says that every page below the current page is valid. -/
theorem TrackedG.allFull (h : TrackedG ps nm T D wr g w) (hT : PagedInv.sizeOf wr ≤ T) :
    AllFull wr g.f.visible := by
  have hps := h.att.ps_eq
  subst hps
  intro i hi
  refine h.full i ?_
  rw [Nat.min_eq_right hT]
  have hpos := h.att.inv.shape.ps_pos
  have : cpOf wr * psOf wr ≤ PagedInv.sizeOf wr := Nat.le_add_right _ _
  exact Nat.lt_of_lt_of_le hi ((Nat.le_div_iff_mul_le hpos).mpr this)

/-- An attached writer whose pages are all valid is tracked with every cut. -/
theorem AttachedG.tracked (h : AttachedG ps nm wr g w) (hfull : AllFull wr g.f.visible)
    (T : Nat) {D : Nat} (hD : D ≤ min T (syncedLen ps g)) : TrackedG ps nm T D wr g w := by
  have hps := h.ps_eq
  subst hps
  exact ⟨h, Commonware.Proofs.PagedShrink.fullBelow_of_allFull h.small (Nat.min_le_right _ _)
    hfull, Commonware.Proofs.PagedShrink.lastCovers_of_allFull h.inv.shape.ps_pos hfull _, hD⟩

end Commonware.Proofs.FixedJournal.R3W
