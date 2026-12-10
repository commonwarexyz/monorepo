import Commonware.Proofs.FixedJournalLawsWriterBacked

/-!
# Laws of the repair path: what a paged writer backs

The invariant of the paged writer (`PagedInv.Inv`, with its ghost of what the last sync
made durable) in the terms of `BlobBacked`.

```text
 Inv s w g                 every crash state backs syncedLen g bytes     inv_backed
 crashOk s g w'            the same, wherever a method stopped           crashOk_backed
 Inv, Clean, Flushed       syncedLen g is the whole size                 syncedLen_flushed
 SyncSpec (contract of     Writer::sync loses no synced byte and after
 Writer::sync, a def of    Ok backs the whole size                       sync_backed_of_spec
 PagedWriterInv.lean)
```

`SyncSpec` is a statement here, not a theorem. The footprints and the posts of `Writer::sync`,
`truncate` and `open` that the recovery walks use are `PagedLocal.pagedLocal`
(`PagedWriterLocal.lean`). `PathEnv` is a class without fields.
-/

namespace Commonware.Proofs.FixedJournal.LawsW

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedJournal

variable [PathEnv] {Phase : Type}

/-- Every crash state of a world in which the writer meets its invariant backs the bytes its
last completed sync made durable. `hfull` says that the pages below the current page are
valid full pages, which the invariant alone does not say. -/
theorem inv_backed {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) :
    CrashSafe (BlobBacked (psOf s) g.nm (syncedLen (psOf s) g)) w := fun d hd =>
  BlobBacked.of_fileIn ((PagedJournal.Inv.durableOk h hfull).2 _ (Nat.le_refl _) d hd)

/-- Wherever a method of the writer stopped (`crashOk`), every crash state backs the bytes
that were durable when it started. -/
theorem crashOk_backed {s : Writer Blob Phase} {w w' : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) (hc : crashOk s g w') :
    CrashSafe (BlobBacked (psOf s) g.nm (syncedLen (psOf s) g)) w' := fun d hd =>
  BlobBacked.of_fileIn (PagedJournal.crashOk_durable h hfull hc _ (Nat.le_refl _) d hd)

/-- In a `Clean` state with every buffered byte flushed, the durable length is the whole
logical size of the writer. This is the state `Writer::sync` returns. -/
theorem syncedLen_flushed {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hc : cleanB s.sync_state = true) (hfl : Flushed s) :
    syncedLen (psOf s) g = PagedInv.sizeOf s := by
  obtain ⟨hK, -, hdp⟩ := h.ds_clean hc
  have hfl := h.shape.flushed_tip hfl
  rw [h.shape.sizeOf_eq]
  unfold syncedLen
  rw [hK, hdp]
  cases hp : s.partial_page_state with
  | none =>
    have h0 : (tipOf w s).size = 0 := Classical.byContradiction fun hne => by
      obtain ⟨a, ha, -⟩ := hfl hne
      rw [hp] at ha
      cases ha
    simp [h0]
  | some a =>
    obtain ⟨hres, -, -, hle, -⟩ := h.vis.part a hp
    have hpos := (pageResult_len hres).1
    obtain ⟨a', ha', hlen⟩ := hfl (by omega)
    rw [hp] at ha'
    cases ha'
    simp [hlen]

/-- What the journal needs of `Writer::sync` started with ghost `g`: no durable byte is
lost wherever it stops, and after Ok the writer meets its invariant on the same blob with the
same size and every crash state backs that whole size. No panic. -/
def syncBackedPost (s : Writer Blob Phase) (g : Ghost) : Post (RRes (Writer Blob Phase)) where
  ok r w' :=
    CrashSafe (BlobBacked (psOf s) g.nm (syncedLen (psOf s) g)) w' ∧
      ∀ s', r = .Ok s' → WriterInv s' w' ∧ s'.blob = s.blob ∧
        PagedInv.sizeOf s' = PagedInv.sizeOf s ∧
        CrashSafe (BlobBacked (psOf s) g.nm (PagedInv.sizeOf s)) w'
  panic := False
  crash w' := CrashSafe (BlobBacked (psOf s) g.nm (syncedLen (psOf s) g)) w'
  div := True

/--
`Writer::sync` in the terms of `BlobBacked`, from its contract `SyncSpec`. The contract is
the only premise about Commonware code. It is a definition of `PagedWriterInv.lean` that the
writer proofs have to establish. `hfull` is a premise on the writer state. This lemma is the
reduction, not a headline claim.
-/
theorem sync_backed_of_spec [core.marker.Destruct Blob] {Pre : Writer Blob Phase → Prop}
    (hspec : SyncSpec Pre) {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) (hfit : PagedInv.Fits s) (hpre : Pre s) :
    wp (Writer.sync.closure_0 s) (syncBackedPost s g) w := by
  refine wp_mono (hspec s w g h hfit hpre) ?_ id (fun _ hc => crashOk_backed h hfull hc)
    False.elim
  intro r w' hr
  cases r with
  | Err e => exact ⟨crashOk_backed h hfull hr, fun s' he => by cases he⟩
  | Ok s' =>
    obtain ⟨⟨g', hinv, hnm, -, -, hkeep, -⟩, hclean, hfl, hblob, hcache, hsz⟩ := hr
    have hps : psOf s' = psOf s := by unfold psOf; rw [hcache]
    have hb := inv_backed hinv (hkeep hfull)
    rw [syncedLen_flushed hinv hclean hfl, hps, hnm, hsz] at hb
    refine ⟨fun d hd => (hb d hd).mono (PagedJournal.Inv.synced_prefix h).2, fun s'' he => ?_⟩
    cases he
    exact ⟨⟨g', hinv⟩, hblob, hsz, hb⟩

end Commonware.Proofs.FixedJournal.LawsW
