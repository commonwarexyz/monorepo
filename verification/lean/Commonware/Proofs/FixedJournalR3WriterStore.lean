import Commonware.Proofs.FixedJournalR3WriterSync

/-!
# Storage requests on one blob next to an open checkpoint store, at the model storage

```text
 kept_after, keptCrash_cut   one awaited request keeps every object it does not touch
 not_touched_remove, _open   a plain file under another name is not touched
 drop_blob_kept              the drop of a blob handle (a close)
 remove_kept                 Storage::remove of one blob or of a blob partition
 open_kept                   Storage::open of one blob
 open_keptF                  the same with KeptF of FixedJournalR3WriterLocal.lean
```

Each law is stated in the shape of `FixedJournalR3WriterLocal.lean`: `Kept` when the step
returns, `KeptCrash` when the process dies in it, no panic and no divergence.
-/

namespace Commonware.Proofs.FixedJournal.R3W

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal
open Commonware.Proofs.FixedJournal.RealOps
open commonware_storage.metadata (Config)

variable {n : Nat} {H : Nat → Prop} {BlobPart : String → Prop} {home : Config Unit} {w : World}

/-- One request, issued and awaited at rest, keeps every object it does not touch. -/
theorem kept_after (hr : RestH H BlobPart home w) (req : Request)
    (hreq : ∀ k vlo vhi, req ≠ .open home.partition k vlo vhi)
    (hhome : HomeKept n home w (w.after req)) :
    Kept n H BlobPart home (req.touches w.disk) w (w.after req) :=
  ⟨hr.after req hreq, hhome, fun j f hj hf => by
    rw [World.after_disk]
    exact (Disk.complete_untouched _ _ _ _ _ _ hj).trans hf⟩

/-- A crash at the wait of one request leaves every settled object it does not touch with one
of its own crash contents. -/
theorem keptCrash_cut (hr : RestH H BlobPart home w) (req : Request)
    (hold : Old (copiesView home.partition) w (w.cutAt req)) :
    KeptCrash n home (req.touches w.disk) w (w.cutAt req) :=
  ⟨hold, fun j f nm hj hp d hd => by
    obtain ⟨choice, hc⟩ := (crashStates_cutAt hr.rest.idle req d).mp hd
    have hf : (w.disk.interrupt req choice).files[j]? = some f :=
      (Disk.interrupt_untouched _ _ _ hj).trans hp.file
    obtain ⟨c, hcc, h2⟩ := Disk.crashed_settled_file hc hf hp.name hp.settled hp.committed
    exact ⟨_, h2, rfl, hcc⟩⟩

/-- The remove of one blob does not touch a plain file under another name. -/
theorem not_touched_remove {d : Disk} {j : Nat} {f : File} {nm : BlobName} {p : String}
    {k : Bytes} (hp : Plain d j f nm) (hne : nm ≠ ⟨p, k⟩) :
    ¬ (Request.remove p (some k)).touches d j := by
  rintro ⟨g, hg, h⟩
  rw [Disk.handle_file hp.handle] at hg
  cases hg
  rcases h with ⟨m, hm, ht⟩ | ⟨hnone, -⟩
  · rw [hp.name] at hm
    cases hm
    have hfalse : removeTarget p (some k) nm = false := by
      refine LawsW.removeTarget_other ?_
      by_cases hpp : nm.partition = p
      · refine .inr fun hk => hne ?_
        cases nm
        simp_all
      · exact .inl hpp
    rw [hfalse] at ht
    cases ht
  · rw [hp.name] at hnone
    cases hnone

/-- `Blob.close` stays on its blob. -/
theorem close_local (b : Blob) : Local b.id b.close :=
  ⟨(M.within_issue (A := OnBlob b.id) (r := .close b.id) rfl).bind fun _ => M.within_pure (),
    calmD_of_calm (calm_close keptByBlobOps_true b)⟩

/-- The drop of a blob handle that is no handle of the store: a close. It keeps every other
object, the stores opened with `home` and the world at rest. It does not panic and ends. -/
theorem drop_blob_kept (b : SBlob Storage) (hr : RestH H BlobPart home w) (hid : ¬ H b.id) :
    wp (core.mem.drop_glue b)
      { ok := fun _ w' => Kept n H BlobPart home (· = b.id) w w'
        panic := False
        crash := fun w' => KeptCrash n home (· = b.id) w w'
        div := False } w := by
  have h1 : wp (Blob.close b) (LawsW.closedPost w b.id) w := LawsW.close_exact hr.rest b
  refine wp_mono (wp_local (n := n) (close_local b) hr hid h1) ?_ id ?_ id
  · rintro _ w' ⟨-, hk⟩
    exact hk
  · rintro w' ⟨-, hk⟩
    exact hk

/-- `Storage::remove` of one blob or of a whole blob partition, awaited, next to an open
store. It keeps every object the request does not touch and changes no cell. No panic, no
divergence. -/
theorem remove_kept (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String)
    (key : Option (Array U8)) (hr : RestH H BlobPart home w) (hb : BlobPart name) :
    wp (do let f ← commonware_runtime.Storage.remove ctx name key; Future.await f)
      { ok := fun _ w' => Kept n H BlobPart home ((Request.remove name key).touches w.disk) w w' ∧
          Buf.CellsOut [] w w'
        panic := False
        crash := fun w' => KeptCrash n home ((Request.remove name key).touches w.disk) w w'
        div := False } w := by
  have h1 := remove_h (N := n) hhome ctx name key w hr hb
  have h2 : wp (do let f ← commonware_runtime.Storage.remove ctx name key; Future.await f)
      (LawsW.exactPost w (.remove name key) fun _ => True) w := by
    simp only [storage_remove, pure_bind]
    exact LawsW.remove_exact hr.rest ctx name key
  refine wp_mono (wp_and h1 h2) ?_ (fun h => h.1) ?_ (fun h => h.1)
  · rintro a w' ⟨⟨⟨hk, -⟩, -⟩, hw, -⟩
    subst hw
    exact ⟨kept_after hr _ (fun _ _ _ h => by cases h) hk, Buf.CellsOut.of_cells rfl⟩
  · rintro w' ⟨hold, hw⟩
    subst hw
    exact keptCrash_cut hr _ hold

/-- The open of one blob does not touch a plain file under another name. -/
theorem not_touched_open {d : Disk} {j : Nat} {f : File} {nm : BlobName} {p : String}
    {k : Bytes} {vlo vhi : Nat} (hp : Plain d j f nm) (hne : nm ≠ ⟨p, k⟩) :
    ¬ (Request.open p k vlo vhi).touches d j := by
  have hf := Disk.handle_file hp.handle
  rintro (h | ⟨g, hg, hnone, -⟩)
  · unfold Disk.openIndex at h
    split at h
    · rename_i id g hfind
      obtain ⟨hg, hgn, -⟩ := Disk.find_some hfind
      subst h
      rw [hf] at hg
      cases hg
      rw [hp.name] at hgn
      exact hne (Option.some.inj hgn)
    · have := (List.getElem?_eq_some_iff.mp hf).1
      omega
  · rw [hf] at hg
    cases hg
    rw [hp.name] at hnone
    cases hnone

/-- `Storage::open` of one blob of a blob partition, awaited, next to an open store, by the frame
rule: it keeps every object the request does not touch, the objects of the store's partition
and every stored reply (`KeptF`), and an Ok result is a handle of an object linked under the
name in the world it returns in. No panic, no divergence. -/
theorem open_keptF (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String)
    (key : Array U8) (hr : RestH H BlobPart home w) (hb : BlobPart name) :
    wp (do let f ← commonware_runtime.Storage.«open» ctx name key; Future.await f)
      { ok := fun r w' =>
          KeptF H BlobPart home ((Request.open name key 0 0).touches w.disk) w w' ∧
            w' = w.after (.open name key 0 0) ∧ Opened name key r w'
        panic := False
        crash := fun w' => KeptCrash n home ((Request.open name key 0 0).touches w.disk) w w'
        div := False } w := by
  have hne : name ≠ home.partition := fun h => hhome (h ▸ hb)
  simp only [storage_open, pure_bind]
  have hF := wp_and_frame ((outside_open ctx hne key).bind fun _ => M.within_pure _)
    (hr.rest.framed home.partition) (LawsW.open_exact hr.rest ctx name key)
  refine wp_mono hF ?_ (fun h => h.elim) ?_ (fun h => h.elim)
  · rintro r w' ⟨⟨hw, r0, h0, hr0⟩, hF'⟩
    subst hw
    subst hr0
    exact ⟨⟨hr.after _ (fun _ _ _ h => hne (Request.open.inj h).1), hF',
      fun t x h => LawsW.reply?_after h _, fun j f hj hf => by
        rw [World.after_disk]
        exact (Disk.complete_untouched _ _ _ _ _ _ hj).trans hf⟩, rfl, opened_of_reply h0⟩
  · rintro w' ⟨hw, hF'⟩
    have hw' : w' = w.cutAt (.open name key 0 0) := hw
    subst hw'
    exact keptCrash_cut hr _ (LawsW.old_of_framed (hr.rest.framed home.partition) hF')

/-- `Storage::open` of one blob of a blob partition, awaited, next to an open store. It
keeps every object the request does not touch, and an Ok result is a handle of an object
linked under the name in the world it returns in. No panic, no divergence. It is
`open_keptF`, with the frame read as `Kept` (`KeptF.kept`). -/
theorem open_kept (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String)
    (key : Array U8) (hr : RestH H BlobPart home w) (hb : BlobPart name) :
    wp (do let f ← commonware_runtime.Storage.«open» ctx name key; Future.await f)
      { ok := fun r w' =>
          Kept n H BlobPart home ((Request.open name key 0 0).touches w.disk) w w' ∧
            w' = w.after (.open name key 0 0) ∧ Opened name key r w'
        panic := False
        crash := fun w' => KeptCrash n home ((Request.open name key 0 0).touches w.disk) w w'
        div := False } w := by
  refine wp_mono (open_keptF (n := n) hhome ctx name key hr hb) ?_ (fun h => h) (fun _ h => h)
    (fun h => h)
  rintro r w' ⟨hk, hw, ho⟩
  exact ⟨hk.kept hr, hw, ho⟩

end Commonware.Proofs.FixedJournal.R3W
