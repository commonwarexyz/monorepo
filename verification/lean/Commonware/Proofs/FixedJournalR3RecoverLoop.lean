import Commonware.Proofs.FixedJournalR3RecoverDrops
import Commonware.Proofs.FixedJournalR3RecoverJoin
import Commonware.Proofs.FixedJournalR3RecoverParts
import Commonware.Proofs.PagedSealSpec
import Commonware.Glue.ReadManyLaws
import Commonware.Std.HandleDrop
import Commonware.Std.BufferLawsJoin

/-!
# The loop of `Writable::recover`

The loop (blobs.rs 237-252) walks the recovered writers in key order. It seals every writer
below the tail blob and keeps the writer of the tail blob:

```text
 entry (blob, writer)     expected != Some(blob)    Err, drops (LoopW.exit)
                          blob == tail_blob         tail = Some(writer)
                          otherwise                 seal: one read handle and one sync handle
```

`LoopW` is what every pass keeps, from the world `w0` where the loop starts. The writers not
sealed yet (`U`: the entries left and the tail writer, once taken) keep their count cells and
tips as in `w0`. The read handles of the sealed writers (`ss`) hold their counts, their pages
are valid, and every cell the seals made is new: a cell of the read handle's own `Arc` or of
its page is at or above `w0.cells.length`, while every cell of a writer or of the store's
buffers is below it. So the cells of `U`, of `ss` and of the store stay apart. The sync handles
(`hl`) stand for the syncs the seals issued, the only requests in flight.

```text
 cells of w0          count cells and tips of the writers, buffers of the store
 cells the seals add  own Arc and page of each read handle (PagedSeal.wp_seal_quiet)
```
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real
open Commonware.Proofs.Journal Commonware.Proofs.Journal.Model
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedRecovery (Wr)
open commonware_runtime.utils.buffer.paged.sealed (Sealed)
open commonware_storage.metadata (Config)
open Commonware.Proofs.Paged (Plain)

/-- A read handle of a sealed blob of the journal. -/
abbrev SB : Type := Sealed (commonware_runtime.Storage.Blob Storage)

/-- A cell of the footprint of a list of handles is one of the footprint of an element. -/
theorem foot_flatMap {α : Type} {w : World} (f : α → List Buf.Handle) :
    ∀ (l : List α) (c : Nat), c ∈ Buf.foot w (l.flatMap f) → ∃ x ∈ l, c ∈ Buf.foot w (f x)
  | [], c, hc => by rw [List.flatMap_nil, Buf.foot_nil] at hc; cases hc
  | x :: l, c, hc => by
    rw [List.flatMap_cons] at hc
    rcases Buf.foot_append c hc with h | h
    · exact ⟨x, List.mem_cons_self, h⟩
    · obtain ⟨y, hy, h'⟩ := foot_flatMap f l c h
      exact ⟨y, List.mem_cons_of_mem _ hy, h'⟩

/-! ## The objects behind the handles of the writers not sealed -/

/-- The objects behind the handles `ids` are those of the disk `d0`, and every pending request
is a sync of a handle outside `ids`. -/
def FilesKept (ids : List Nat) (d0 : Disk) (w : World) : Prop :=
  (∀ id ∈ ids, w.disk.files[id]? = d0.files[id]?) ∧
    ∀ p ∈ w.pending, ∃ j, p.req = .sync j ∧ j ∉ ids

/-- The effects that issue no request but a sync of a handle outside `ids`. -/
def SyncsOutside (ids : List Nat) : Eff → Prop
  | .issue q => ∃ j, q = .sync j ∧ j ∉ ids
  | _ => True

namespace FilesKept

variable {ids : List Nat} {d0 : Disk} {w w' : World}

theorem congr (hd : w'.disk = w.disk) (hp : w'.pending = w.pending) (h : FilesKept ids d0 w) :
    FilesKept ids d0 w' :=
  ⟨fun id hi => by rw [hd]; exact h.1 id hi, fun p hq => h.2 p (hp ▸ hq)⟩

theorem sub {ids' : List Nat} (h : FilesKept ids d0 w) (hs : ∀ id ∈ ids', id ∈ ids) :
    FilesKept ids' d0 w :=
  ⟨fun id hi => h.1 id (hs id hi), fun p hq => by
    obtain ⟨j, hj, hn⟩ := h.2 p hq
    exact ⟨j, hj, fun hm => hn (hs j hm)⟩⟩

/-- Completing a pending request, a sync of another handle, keeps the objects behind `ids`. -/
theorem completeAt (h : FilesKept ids d0 w) (i : Nat) (fate : Option Nat) :
    FilesKept ids d0 (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    obtain ⟨j, hj, hn⟩ := h.2 p (List.mem_of_getElem? hp)
    refine ⟨fun id hi => ?_, fun q hq => ?_⟩
    · rw [hd, Disk.complete_other_handle _ _ _ _ _ (id := j) (by rw [hj]; rfl)
        (fun he => hn (he ▸ hi))]
      exact h.1 id hi
    · rw [hpend] at hq
      exact h.2 q (List.mem_of_mem_eraseIdx hq)

/-- The world an issue of a sync of a handle outside `ids` appends its request to. -/
theorem issuedAt {j : Nat} (h : FilesKept ids d0 w) (hj : j ∉ ids) :
    FilesKept ids d0 (w.issuedAt (.sync j)) := by
  have hb := background_preserves (FilesKept ids d0) (fun _ _ hd hp h => h.congr hd hp)
    (fun _ i fate h => h.completeAt i fate) (fun _ => true) w.pending.length w h
  refine ⟨hb.1, fun p hpm => ?_⟩
  rcases List.mem_append.mp hpm with hpm | hpm
  · exact hb.2 p hpm
  · rw [List.mem_singleton.mp hpm]
    exact ⟨j, rfl, hj⟩

end FilesKept

/-- Every effect that issues no request but a sync of a handle outside `ids` keeps
`FilesKept`: when it returns and when the process dies at it. -/
theorem filesKept_stable (ids : List Nat) (d0 : Disk) :
    World.Stable (SyncsOutside ids) (FilesKept ids d0) where
  next := by
    intro e he w r w' hw hx
    have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
        FilesKept ids d0 v → FilesKept ids d0 v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), FilesKept ids d0 v →
        FilesKept ids d0 (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
    cases e with
    | issue q =>
      obtain ⟨j, rfl, hj⟩ := he
      exact exec_issue_preserves hx (hw.issuedAt hj) hstep
    | draw => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | emit ev => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | wait t => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | poll t => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | cell c => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | yield => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | task op => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | weak q o => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | tls key put => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
  crash := by
    intro e _ w w' hw hx
    have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
        FilesKept ids d0 v → FilesKept ids d0 v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), FilesKept ids d0 v →
        FilesKept ids d0 (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
    cases e with
    | issue q => exact absurd hx (exec_issue_ne_crash w w' q)
    | draw => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | emit ev => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | wait t => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | poll t => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | cell c => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | yield => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | task op => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | weak q o => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | tls key put => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw

/-- A blob handle whose object is the one of `w0` holds the plain file it held there, in a fresh
and well formed world. -/
theorem held_of_files {id : Nat} {f : File} {nm : BlobName} {w0 w : World}
    (h : PagedSync.Held id f nm w0) (hf : w.disk.files[id]? = w0.disk.files[id]?)
    (hfr : w.Fresh) (hwf : w.disk.WellFormed) : PagedSync.Held id f nm w :=
  ⟨hfr, hwf, ⟨by simp only [Disk.handle?, hf]; exact h.plain.handle, h.plain.name,
    h.plain.settled, h.plain.committed, h.plain.held⟩⟩

/-- The effects that issue no request but a sync of a handle in `ids`. -/
def SyncsIn (ids : List Nat) : Eff → Prop
  | .issue q => ∃ j, q = .sync j ∧ j ∈ ids
  | _ => True

/-- Since the disk `d0`, the disk changed by syncs of the handles `ids` alone: every other
object is the object of `d0`, every plain object behind a handle of `ids` stays plain under
its name, and every pending request is a sync of a handle of `ids`. -/
structure SyncsOnly (ids : List Nat) (d0 : Disk) (w : World) : Prop where
  others : ∀ i, i ∉ ids → w.disk.files[i]? = d0.files[i]?
  plain : ∀ i ∈ ids, ∀ f nm, Plain d0 i f nm → ∃ f', Plain w.disk i f' nm
  pending : ∀ p ∈ w.pending, ∃ j, p.req = .sync j ∧ j ∈ ids

/-- A completed sync of handle `j` changes no other object, and leaves a plain object behind
`j` plain under its name: it makes part of its log durable or fails. -/
theorem complete_sync_keeps (d : Disk) (j mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    (∀ i, i ≠ j → (d.complete (.sync j) mark fate inflight choice).2.1.files[i]? = d.files[i]?) ∧
    ∀ f nm, Plain d j f nm →
      ∃ f', Plain (d.complete (.sync j) mark fate inflight choice).2.1 j f' nm := by
  refine ⟨fun i hi => Disk.complete_other_handle d mark fate inflight choice rfl hi, ?_⟩
  intro f nm hp
  have hh := hp.handle
  simp only [Disk.complete, Disk.completeSync, hh]
  have hset : Plain (d.setFile j (f.settle (mark - f.base))) j (f.settle (mark - f.base)) nm :=
    Commonware.Proofs.PagedSync.plain_setFile hp hp.name hp.settled hp.committed rfl
  cases fate with
  | some c => exact ⟨f, hp⟩
  | none =>
    simp only
    split
    · split
      · exact ⟨_, hset⟩
      · exact ⟨f, hp⟩
    · exact ⟨_, hset⟩

namespace SyncsOnly

variable {ids : List Nat} {d0 : Disk} {w w' : World}

theorem congr (hd : w'.disk = w.disk) (hp : w'.pending = w.pending) (h : SyncsOnly ids d0 w) :
    SyncsOnly ids d0 w' :=
  ⟨fun i hi => by rw [hd]; exact h.others i hi, fun i hi f nm hf => by
    rw [hd]; exact h.plain i hi f nm hf, fun p hq => h.pending p (hp ▸ hq)⟩

/-- Completing a pending request, a sync of a handle of `ids`, keeps `SyncsOnly`. -/
theorem completeAt (h : SyncsOnly ids d0 w) (i : Nat) (fate : Option Nat) :
    SyncsOnly ids d0 (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    obtain ⟨j, hj, hjm⟩ := h.pending p (List.mem_of_getElem? hp)
    have hc := complete_sync_keeps w.disk j p.mark fate ((w.pending.eraseIdx i).map (·.req))
      (fun k => w.peek k)
    rw [hj] at hd
    refine ⟨fun k hk => ?_, fun k hk f nm hf => ?_, fun q hq => ?_⟩
    · rw [hd, hc.1 k (fun he => hk (he ▸ hjm))]
      exact h.others k hk
    · obtain ⟨f1, hf1⟩ := h.plain k hk f nm hf
      by_cases hkj : k = j
      · subst hkj
        rw [hd]
        exact hc.2 f1 nm hf1
      · refine ⟨f1, ?_⟩
        have h1 : (w.completeAt i fate).disk.files[k]? = w.disk.files[k]? := by
          rw [hd]; exact hc.1 k hkj
        exact ⟨by simp only [Disk.handle?, h1]; exact hf1.handle, hf1.name, hf1.settled,
          hf1.committed, hf1.held⟩
    · rw [hpend] at hq
      exact h.pending q (List.mem_of_mem_eraseIdx hq)

/-- The world an issue of a sync of a handle of `ids` appends its request to. -/
theorem issuedAt {j : Nat} (h : SyncsOnly ids d0 w) (hj : j ∈ ids) :
    SyncsOnly ids d0 (w.issuedAt (.sync j)) := by
  have hb := background_preserves (SyncsOnly ids d0) (fun _ _ hd hp h => h.congr hd hp)
    (fun _ i fate h => h.completeAt i fate) (fun _ => true) w.pending.length w h
  refine ⟨hb.others, hb.plain, fun p hpm => ?_⟩
  rcases List.mem_append.mp hpm with hpm | hpm
  · exact hb.pending p hpm
  · rw [List.mem_singleton.mp hpm]
    exact ⟨j, rfl, hj⟩

end SyncsOnly

/-- Every effect that issues no request but a sync of a handle in `ids` keeps `SyncsOnly`:
when it returns and when the process dies at it. -/
theorem syncsOnly_stable (ids : List Nat) (d0 : Disk) :
    World.Stable (SyncsIn ids) (SyncsOnly ids d0) where
  next := by
    intro e he w r w' hw hx
    have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
        SyncsOnly ids d0 v → SyncsOnly ids d0 v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), SyncsOnly ids d0 v →
        SyncsOnly ids d0 (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
    cases e with
    | issue q =>
      obtain ⟨j, rfl, hj⟩ := he
      exact exec_issue_preserves hx (hw.issuedAt hj) hstep
    | draw => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | emit ev => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | wait t => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | poll t => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | cell c => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | yield => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | task op => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | weak q o => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | tls key put => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
  crash := by
    intro e _ w w' hw hx
    have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
        SyncsOnly ids d0 v → SyncsOnly ids d0 v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), SyncsOnly ids d0 v →
        SyncsOnly ids d0 (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
    cases e with
    | issue q => exact absurd hx (exec_issue_ne_crash w w' q)
    | draw => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | emit ev => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | wait t => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | poll t => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | cell c => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | yield => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | task op => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | weak q o => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw
    | tls key put => exact exec_preserves_crash _ hcongr hstep (fun r h => by cases h) hx hw

/--
What the loop of `Writable::recover` keeps from the world `w0` where it starts to the world `w`
of a pass. `Lw` are all the recovered writers, `U` those not sealed yet, `Ls` those sealed, in
the order of their seals, `ss` and `hl` the read handles and the sync handles their seals
returned, `hsS` the buffers of the checkpoint store.
-/
structure LoopW (home : Config Unit) (hsS : List Buf.Handle) (w0 : World)
    (Lw U Ls : List (Wr Storage)) (ss : List SB) (hl : List SyncH) (w : World) : Prop where
  /-- The world is tame and its crash states are crash states of `w0`. -/
  shrinks : Runtime.Shrinks w0 w
  /-- The objects of the store's partition are as in `w0`. -/
  frame : FrameOf home w0 w
  tickets : w.TicketsOk
  /-- The writers not sealed keep their count cells and the cells of their tips. -/
  keep : ∀ x ∈ U, Buf.Keeps (x.blob.strong.id :: Buf.foot w0 (PagedInv.handles x)) w0 w
  /-- Their blob handles are open. -/
  open_ : ∀ x ∈ U, (w.disk.handle? x.blob.val.id).isSome
  /-- The objects behind their blob handles are those of `w0`, and every pending request is a
  sync of another handle. -/
  files : FilesKept (U.map (·.blob.val.id)) w0.disk w
  held : SealedHeld ss w
  /-- Each read handle holds the blob `Arc` of the writer it sealed. -/
  blobs : ss.map (·.inner.val.blob) = Ls.map (·.blob)
  /-- The cells of the read handles are new. -/
  new : ∀ x ∈ ss, w0.cells.length ≤ x.inner.strong.id ∧
    ∀ c ∈ Buf.foot w (pageOf x), w0.cells.length ≤ c
  /-- The buffers of the store keep their cells. -/
  store : Buf.Keeps (Buf.foot w0 hsS) w0 w
  handles : ∀ hd ∈ hl, SealHandle hd w
  pending : ∀ q ∈ w.pending, TicketOf hl q.ticket
  perm : (U ++ Ls).Perm Lw
  len_ss : ss.length = Ls.length
  len_hl : hl.length = Ls.length
  /-- Since `w0` the disk changed by syncs of the writers' handles alone. -/
  syncs : SyncsOnly (Lw.map (·.blob.val.id)) w0.disk w
  /-- The weak memory and the views are those of `w0`. -/
  weak : w.weak = w0.weak ∧ w.views = w0.views

/-- What the loop needs of the world where it starts: the recovered writers can drop one after
another, hold distinct blob handles, their cells are no cells of the store's buffers, and those
buffers are valid. -/
structure LoopStart (hsS : List Buf.Handle) (w0 : World) (Lw : List (Wr Storage)) : Prop where
  drop : DropW Lw w0
  ids : (Lw.map (·.blob.val.id)).Nodup
  out : ∀ x ∈ Lw, x.blob.strong.id ∉ Buf.foot w0 hsS ∧
    ∀ c ∈ Buf.foot w0 (PagedInv.handles x), c ∉ Buf.foot w0 hsS
  store : Buf.Bufs w0 hsS

section loopw

variable {home : Config Unit} {hsS : List Buf.Handle} {w0 w : World}
  {Lw U Ls : List (Wr Storage)} {ss : List SB} {hl : List SyncH}

/-- A cell of a writer of the start is a cell of `w0`. -/
theorem LoopStart.lt_count (h : LoopStart hsS w0 Lw) {x : Wr Storage} (hx : x ∈ Lw) :
    x.blob.strong.id < w0.cells.length := by
  obtain ⟨n, l, hn, -⟩ := h.drop.held.1 x hx
  exact PagedSealed.lt_of_holds hn

theorem LoopStart.lt_tip (h : LoopStart hsS w0 Lw) {x : Wr Storage} (hx : x ∈ Lw) :
    ∀ c ∈ Buf.foot w0 (PagedInv.handles x), c < w0.cells.length :=
  Buf.foot_lt (h.drop.bufs x hx)

/-- The writers not sealed can drop one after another, and their tips reach the cells they
reached in `w0`. -/
theorem LoopW.dropU (h : LoopW home hsS w0 Lw U Ls ss hl w) (hs : LoopStart hsS w0 Lw) :
    DropW U w ∧ ∀ x ∈ U, Buf.foot w (PagedInv.handles x) = Buf.foot w0 (PagedInv.handles x) := by
  have hU : ∀ x ∈ U, x ∈ Lw := fun x hx => h.perm.subset (List.mem_append_left _ hx)
  have hD : DropW U w0 :=
    hs.drop.congr (fun y hy => ⟨y, hU y hy, rfl, rfl⟩) (by
      have hnd := (h.perm.map (·.blob.strong.id)).nodup_iff.mpr hs.drop.held.2
      rw [List.map_append] at hnd
      exact (List.nodup_append.mp hnd).1)
  have hk : ∀ x ∈ U, Buf.Keeps (Buf.foot w0 (PagedInv.handles x)) w0 w := fun x hx =>
    Buf.keeps_mono (h.keep x hx) fun c hc => List.mem_cons_of_mem _ hc
  have hfe : ∀ x ∈ U, Buf.foot w (PagedInv.handles x) = Buf.foot w0 (PagedInv.handles x) :=
    fun x hx => Buf.foot_keeps (hD.bufs x hx) (hk x hx)
  refine ⟨⟨⟨fun x hx => ?_, hD.held.2⟩, fun x hx => (Buf.frame (hD.bufs x hx) (hk x hx)).1,
    fun x hx y hy => by rw [hfe y hy]; exact hD.out x hx y hy,
    fun x hx y hy hxy c hc => by
      rw [hfe x hx] at hc; rw [hfe y hy]; exact hD.disj x hx y hy hxy c hc⟩, hfe⟩
  obtain ⟨n, l, hn, h1⟩ := hD.held.1 x hx
  have hn' : w0.cells[x.blob.strong.id]? = some ⟨Cell.enc n, l⟩ := hn
  exact ⟨n, l, by
    show w.cells[x.blob.strong.id]? = _
    rw [(h.keep x hx).2 _ List.mem_cons_self]; exact hn', h1⟩

/-- The same writers not sealed in another order. -/
theorem LoopW.permU {U' : List (Wr Storage)} (h : LoopW home hsS w0 Lw U Ls ss hl w)
    (hp : U.Perm U') : LoopW home hsS w0 Lw U' Ls ss hl w :=
  { h with
    keep := fun x hx => h.keep x (hp.mem_iff.mpr hx)
    open_ := fun x hx => h.open_ x (hp.mem_iff.mpr hx)
    files := h.files.sub fun id hi => by
      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hi
      exact List.mem_map_of_mem (hp.mem_iff.mpr hx)
    perm := (hp.symm.append_right Ls).trans h.perm }

end loopw

section steps

variable {home : Config Unit} {hsS : List Buf.Handle} {w0 w : World}
  {Lw U Ls : List (Wr Storage)} {ss : List SB} {hl : List SyncH}

/-- The loop starts with every writer unsealed, in a world at rest. -/
theorem LoopW.init (hr : Rest home w0)
    (hopen : ∀ x ∈ Lw, (w0.disk.handle? x.blob.val.id).isSome) :
    LoopW home hsS w0 Lw Lw [] [] [] w0 where
  shrinks := Runtime.Shrinks.refl (Tame.of_pending_nil hr.wf hr.rest.idle)
  frame := FrameOf.refl hr
  tickets := ⟨hr.rest.fresh.done, fun p hp => (by rw [hr.rest.idle] at hp; cases hp),
    (by rw [hr.rest.idle]; exact List.nodup_nil),
    fun p hp => (by rw [hr.rest.idle] at hp; cases hp)⟩
  keep := fun _ _ => Buf.keeps_refl _ _
  open_ := hopen
  files := ⟨fun _ _ => rfl, fun p hp => by rw [hr.rest.idle] at hp; cases hp⟩
  held := ⟨(fun _ h => nomatch h), List.nodup_nil, (fun _ h => nomatch h),
    (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
  blobs := rfl
  new := fun _ h => nomatch h
  store := Buf.keeps_refl _ _
  handles := fun _ h => nomatch h
  pending := fun q hq => by rw [hr.rest.idle] at hq; cases hq
  perm := by rw [List.append_nil]
  len_ss := rfl
  len_hl := rfl
  syncs := ⟨fun _ _ => rfl, fun _ _ f nm hp => ⟨f, hp⟩,
    fun p hp => by rw [hr.rest.idle] at hp; cases hp⟩
  weak := ⟨rfl, rfl⟩

/-! ## What the steps outside the cells keep -/

/-- A step that keeps the world outside buffer memory keeps the shrinking of the crash states. -/
theorem shrinks_rest {w₁ w' : World} (h : Runtime.Shrinks w0 w₁) (hr : PagedTip.Laws.Rest w₁ w') :
    Runtime.Shrinks w0 w' := by
  obtain ⟨hd, hp, -⟩ := hr
  exact ⟨Tame.congr hd hp h.1, fun d hc => h.2 d ((crashStates_congr hd hp d).mp hc)⟩

/-- What `seal` does outside the cells keeps the shrinking of the crash states: nothing, or the
issue of a sync, which leaves nothing. -/
theorem shrinks_sealIO {s : commonware_runtime.utils.buffer.paged.writer.Writer Blob
      commonware_runtime.utils.buffer.paged.writer.Append} {hd : SyncH} {w₁ : World}
    (h : Runtime.Shrinks w0 w) (hio : PagedSeal.SealIO s hd w w₁) : Runtime.Shrinks w0 w₁ := by
  rcases hio.2 with ⟨-, -, rfl⟩ | ⟨-, t, hx, -⟩
  · exact h
  · exact (shrinks_stable w0).next (.issue (.sync s.blob.val.id))
      (show LeavesNothing (.issue (.sync s.blob.val.id)) from rfl) w t w₁ h hx

theorem frameOf_rest {w₁ w' : World} (h : FrameOf home w0 w₁) (hr : PagedTip.Laws.Rest w₁ w') :
    FrameOf home w0 w' := by
  obtain ⟨hd, hp, hdn, -⟩ := hr
  refine ⟨⟨h.1.base, by rw [hd]; exact h.1.fenced, by rw [hd]; exact h.1.kept,
    by rw [hd]; exact h.1.parts, by rw [hp]; exact h.1.pending⟩, fun t x hx => ?_⟩
  simp only [World.reply?, hdn]
  exact h.2 t x hx

theorem ticketsOk_rest {w₁ w' : World} (h : w₁.TicketsOk) (hr : PagedTip.Laws.Rest w₁ w') :
    w'.TicketsOk := by
  obtain ⟨-, hp, hdn, hn, -⟩ := hr
  have hrep : ∀ t, w'.reply? t = w₁.reply? t := fun t => by simp only [World.reply?, hdn]
  exact ⟨by rw [hdn, hn]; exact h.done, by rw [hp, hn]; exact h.pending,
    by rw [hp]; exact h.nodup, by rw [hp]; exact fun p hq => (hrep _).trans (h.apart p hq)⟩

theorem syncTicket_rest {w₁ w' : World} {t id m : Nat} {v0 : Bytes}
    (h : SyncTicket t id m v0 w₁) (hr : PagedTip.Laws.Rest w₁ w') : SyncTicket t id m v0 w' := by
  have hrest := hr
  obtain ⟨hd, hp, hdn, -⟩ := hr
  have hrep : ∀ t, w'.reply? t = w₁.reply? t := fun t => by simp only [World.reply?, hdn]
  refine ⟨ticketsOk_rest h.tickets hrest, by rw [hd]; exact h.shape, ?_⟩
  cases h.state with
  | pending hm hf => exact .pending (by rw [hp]; exact hm) (by rw [hd]; exact hf)
  | ok hr' hf => exact .ok (by rw [hrep]; exact hr') (by rw [hd]; exact hf)
  | err e hr' he => exact .err e (by rw [hrep]; exact hr') he

theorem sealHandle_rest {w₁ w' : World} {hd : SyncH} (h : SealHandle hd w₁)
    (hr : PagedTip.Laws.Rest w₁ w') : SealHandle hd w' := by
  rcases h with h | ⟨t, id, m, v0, hh, ht⟩
  · exact .inl h
  · exact .inr ⟨t, id, m, v0, hh, syncTicket_rest ht hr⟩

theorem sealHandle_next {w₁ w' : World} {hd : SyncH} {e : Eff} {r : e.Resp}
    (h : SealHandle hd w₁) (hx : w₁.exec e = .next r w') : SealHandle hd w' := by
  rcases h with h | ⟨t, id, m, v0, hh, ht⟩
  · exact .inl h
  · exact .inr ⟨t, id, m, v0, hh, (syncTicket_stable t id m v0).next e trivial w₁ r w' ht hx⟩

/-- The background completions before an issue leave only requests that were pending. -/
theorem pending_beforeIssue (w : World) : ∀ q ∈ (beforeIssue w).pending, q ∈ w.pending := by
  refine background_preserves (fun v => ∀ q ∈ v.pending, q ∈ w.pending)
    (fun v v' _ hp hv q hq => hv q (hp ▸ hq)) (fun v i fate hv q hq => ?_) _ _ w
    (fun _ h => h)
  cases hpi : v.pending[i]? with
  | none =>
    have hw : v.completeAt i fate = v := by simp [World.completeAt, hpi]
    rw [hw] at hq
    exact hv q hq
  | some p =>
    rw [(World.completeAt_disk v i fate p hpi).2] at hq
    exact hv q ((List.eraseIdx_sublist _ _).subset hq)

end steps

section sealStep

variable {home : Config Unit} {hsS : List Buf.Handle} {w0 w : World}
  {Lw U Ls : List (Wr Storage)} {ss : List SB} {hl : List SyncH}

/-- Two steps that each keep the cells of a footprint keep them. -/
theorem keeps_trans {fp : List Nat} {w₁ w₂ w₃ : World} (h₁ : Buf.Keeps fp w₁ w₂)
    (h₂ : Buf.Keeps fp w₂ w₃) : Buf.Keeps fp w₁ w₃ :=
  ⟨Nat.le_trans h₁.1 h₂.1, fun i hi => (h₂.2 i hi).trans (h₁.2 i hi)⟩

theorem sealedCells_snoc (ss : List SB) (x : SB) :
    sealedCells (ss ++ [x]) =
      sealedCells ss ++ [x.inner.strong.id, x.inner.val.blob.strong.id] := by
  simp [sealedCells, List.flatMap_append]

/-- One more sealed blob whose cells are none of the others' can drop after them. -/
theorem sealedHeld_snoc {x : SB} (hh : SealedHeld ss w)
    (ha : x.inner.Alive w ∧ x.inner.val.blob.Alive w)
    (hne : x.inner.strong.id ≠ x.inner.val.blob.strong.id)
    (hi : x.inner.strong.id ∉ sealedCells ss) (hb : x.inner.val.blob.strong.id ∉ sealedCells ss)
    (hp : Buf.Bufs w (pageOf x)) (hox : ∀ c ∈ sealedCells (ss ++ [x]), c ∉ Buf.foot w (pageOf x))
    (hoy : ∀ y ∈ ss, x.inner.strong.id ∉ Buf.foot w (pageOf y) ∧
      x.inner.val.blob.strong.id ∉ Buf.foot w (pageOf y))
    (hd : ∀ y ∈ ss, ∀ c ∈ Buf.foot w (pageOf x), c ∉ Buf.foot w (pageOf y)) :
    SealedHeld (ss ++ [x]) w := by
  refine ⟨fun y hy => ?_, ?_, fun y hy => ?_, fun y hy c hc => ?_, fun y hy z hz hyz c hc => ?_⟩
  · rcases List.mem_append.mp hy with hy | hy
    · exact hh.alive y hy
    · rw [List.mem_singleton] at hy; subst hy; exact ha
  · rw [sealedCells_snoc, List.nodup_append]
    refine ⟨hh.nodup, by simp [hne], fun a ha' b hb' hab => ?_⟩
    subst hab
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hb'
    rcases hb' with rfl | rfl
    · exact hi ha'
    · exact hb ha'
  · rcases List.mem_append.mp hy with hy | hy
    · exact hh.pages y hy
    · rw [List.mem_singleton] at hy; subst hy; exact hp
  · rcases List.mem_append.mp hy with hy | hy
    · rw [sealedCells_snoc] at hc
      rcases List.mem_append.mp hc with hc | hc
      · exact hh.out y hy c hc
      · simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
        rcases hc with rfl | rfl
        · exact (hoy y hy).1
        · exact (hoy y hy).2
    · rw [List.mem_singleton] at hy; subst hy; exact hox c hc
  · rcases List.mem_append.mp hy with hy' | hy' <;> rcases List.mem_append.mp hz with hz' | hz'
    · exact hh.disj y hy' z hz' hyz c hc
    · rw [List.mem_singleton] at hz'
      rw [hz']
      exact fun hm => hd y hy' c hm hc
    · rw [List.mem_singleton] at hy'
      rw [hy'] at hc
      exact hd z hz' c hc
    · rw [List.mem_singleton] at hy' hz'
      rw [hy', hz'] at hyz
      exact absurd rfl hyz

/-- The post of the seal of the next unsealed writer `u`: the facts of the pass after it.
`seal` never returns an error. A crash keeps the shrinking of the crash states. -/
def sealPost (home : Config Unit) (hsS : List Buf.Handle) (w0 : World)
    (Lw U Ls : List (Wr Storage)) (ss : List SB) (hl : List SyncH) (u : Wr Storage) :
    Post PagedSeal.SealRes where
  ok r w' := match r with
    | .Ok (x, hd) => LoopW home hsS w0 Lw U (Ls ++ [u]) (ss ++ [x]) (hl ++ [hd]) w'
    | .Err _ => False
  crash w' := Runtime.Shrinks w0 w'

/--
`Writer::seal` of the next unsealed writer `u` in a pass of the loop of `Writable::recover`.

Premises: the facts of the pass (`LoopW`) and of the start (`LoopStart`), and of `u` in `w0`:
the fields of its tip (`Shape`), less than one page buffered (`SmallTip`), no stored
completion and every buffered byte flushed (`Sealable`), a logical size that fits a `u64`, and a
blob handle outside the partition of the store.

Outcomes. Ok (x, hd): the facts of the next pass, with `u` sealed into the read handle `x` and
the sync handle `hd`. Err: never. Panic: never. Crash: the world is tame and its crash states
are crash states of `w0`. Divergence: never.
-/
theorem LoopW.seal {u : Wr Storage} (h : LoopW home hsS w0 Lw (u :: U) Ls ss hl w)
    (hs : LoopStart hsS w0 Lw) (hsh : PagedInv.Shape u w0) (hsm : PagedInv.SmallTip u)
    (hsl : Sealable u) (hsz : u.buffer.offset.toNat + PagedTip.un u.buffer.len < 2 ^ 64)
    (hnh : ¬ w0.disk.partIdx home.partition u.blob.val.id) :
    wp (commonware_runtime.utils.buffer.paged.writer.Writer_Append.seal.closure_0
      (PagedOpen.toAppend u)) (sealPost home hsS w0 Lw U Ls ss hl u) w := by
  obtain ⟨hU, hfe⟩ := h.dropU hs
  have hu : u ∈ u :: U := List.mem_cons_self
  have huL : u ∈ Lw := h.perm.subset (List.mem_append_left _ hu)
  have hku : Buf.Keeps (Buf.foot w0 (PagedInv.handles u)) w0 w :=
    Buf.keeps_mono (h.keep u hu) fun c hc => List.mem_cons_of_mem _ hc
  have hshw := (hsh.frame hku).1
  have hQ : PagedSeal.Quiet (PagedOpen.toAppend u) [] w :=
    ⟨⟨hshw.ps_pos, hshw.tip, hshw.tip_ps, hshw.tip_off, hshw.ds_none⟩, hsm,
      dirtyB_of_flushed hsl.2, hsl.1, hsz, by rw [List.append_nil]; exact hU.bufs u hu,
      hU.held.1 u hu, by rw [List.append_nil]; exact hU.out u hu u hu⟩
  refine PagedSeal.wp_seal_quiet (PagedOpen.toAppend u) hQ _
    (fun x hd w₁ w' hio hxb _ _ _ _ _ hR hr₁ _ hco _ _ hnew hff hwk => ?_)
    (fun hd w₁ w' hio hr₁ => shrinks_rest (shrinks_sealIO h.shrinks hio) hr₁)
  show LoopW home hsS w0 Lw U (Ls ++ [u]) (ss ++ [x]) (hl ++ [hd]) w'
  have hc1 : w₁.cells = w.cells := hio.1
  have hlen : w0.cells.length ≤ w.cells.length := (h.keep u hu).1
  -- The cells the seal changed are the count cell and the tip cells of u, cells of w0.
  have hfu : Buf.foot w₁ (PagedInv.handles u) = Buf.foot w0 (PagedInv.handles u) :=
    (Buf.foot_of_cells hc1).trans (hfe u hu)
  have hcw : Buf.CellsOut (u.blob.strong.id :: Buf.foot w0 (PagedInv.handles u)) w w' := by
    have hco' : Buf.CellsOut (u.blob.strong.id :: Buf.foot w₁ (PagedInv.handles u)) w₁ w' := hco
    rw [hfu] at hco'
    exact ⟨by rw [← hc1]; exact hco'.1, fun c hc hn => by
      rw [hco'.2 c (by rw [hc1]; exact hc) hn, hc1]⟩
  have hF0 : ∀ c ∈ u.blob.strong.id :: Buf.foot w0 (PagedInv.handles u), c < w0.cells.length :=
    fun c hc => by
      rcases List.mem_cons.mp hc with rfl | hc
      · exact hs.lt_count huL
      · exact hs.lt_tip huL c hc
  have hkw : ∀ fp : List Nat, (∀ c ∈ fp, c < w.cells.length) →
      (∀ c ∈ fp, c ∉ u.blob.strong.id :: Buf.foot w0 (PagedInv.handles u)) →
      Buf.Keeps fp w w' := fun fp hlt hn =>
    ⟨hcw.1, fun c hc => hcw.2 c (hlt c hc) (hn c hc)⟩
  -- Writers of the start other than u keep their cells.
  have hnd : ((u :: U) ++ Ls).map (·.blob.strong.id) |>.Nodup :=
    (h.perm.map _).nodup_iff.mpr hs.drop.held.2
  have hapart : ∀ y ∈ U ++ Ls, ∀ c ∈ y.blob.strong.id :: Buf.foot w0 (PagedInv.handles y),
      c ∉ u.blob.strong.id :: Buf.foot w0 (PagedInv.handles u) := by
    intro y hy c hc hcu
    have hyL : y ∈ Lw := h.perm.subset (List.mem_cons_of_mem _ hy)
    have hne : y.blob.strong.id ≠ u.blob.strong.id := by
      intro he
      rw [List.cons_append, List.map_cons, List.nodup_cons] at hnd
      exact hnd.1 (he ▸ List.mem_map_of_mem hy)
    rcases List.mem_cons.mp hc with rfl | hc <;> rcases List.mem_cons.mp hcu with he | hcu
    · exact hne he
    · exact hs.drop.out y hyL u huL hcu
    · exact hs.drop.out u huL y hyL (he ▸ hc)
    · exact hs.drop.disj y hyL u huL hne c hc hcu
  -- The world outside the cells after the seal.
  have hfr1 : FrameOf home w0 w₁ := by
    rcases hio.2 with ⟨-, -, rfl⟩ | ⟨-, t, hx, -⟩
    · exact h.frame
    · exact (frameOf_stable home w0).next (.issue (.sync u.blob.val.id))
        (show Outside home.partition (w0.disk.partIdx home.partition)
          (.issue (.sync u.blob.val.id)) from hnh) w t w₁ h.frame hx
  have hsy1 : SyncsOnly (Lw.map (·.blob.val.id)) w0.disk w₁ := by
    rcases hio.2 with ⟨-, -, rfl⟩ | ⟨-, t, hx, -⟩
    · exact h.syncs
    · exact (syncsOnly_stable _ _).next (.issue (.sync u.blob.val.id))
        ⟨_, rfl, List.mem_map_of_mem (f := fun x : Wr Storage => x.blob.val.id) huL⟩ w t w₁
        h.syncs hx
  have hwk1 : w₁.weak = w.weak ∧ w₁.views = w.views := by
    rcases hio.2 with ⟨-, -, rfl⟩ | ⟨-, t, hx, -⟩
    · exact ⟨rfl, rfl⟩
    · exact World.exec_sameWeak (e := .issue (.sync u.blob.val.id)) (fun h => h) hx
  have htk1 : w₁.TicketsOk := by
    rcases hio.2 with ⟨-, -, rfl⟩ | ⟨-, t, hx, -⟩
    · exact h.tickets
    · exact World.ticketsOk_stable.next _ trivial w t w₁ h.tickets hx
  have hop1 : ∀ y ∈ U, (w₁.disk.handle? y.blob.val.id).isSome := by
    rcases hio.2 with ⟨-, -, rfl⟩ | ⟨-, t, hx, -⟩
    · exact fun y hy => h.open_ y (List.mem_cons_of_mem _ hy)
    · intro y hy
      obtain ⟨-, hd1, -⟩ := exec_issue_inv hx
      rw [hd1]
      exact background_disk (fun d => (d.handle? y.blob.val.id).isSome)
        (fun d req mark fate inflight choice hd' =>
          Disk.complete_handle_isSome hd' req mark fate inflight choice)
        (fun _ => true) w.pending.length w (h.open_ y (List.mem_cons_of_mem _ hy))
  have hids : ((u :: U) ++ Ls).map (·.blob.val.id) |>.Nodup :=
    (h.perm.map _).nodup_iff.mpr hs.ids
  have hnotin : u.blob.val.id ∉ U.map (·.blob.val.id) := by
    rw [List.cons_append, List.map_cons, List.nodup_cons, List.map_append] at hids
    exact fun hm => hids.1 (List.mem_append_left _ hm)
  have hfk1 : FilesKept (U.map (·.blob.val.id)) w0.disk w₁ := by
    have hfk0 : FilesKept (U.map (·.blob.val.id)) w0.disk w :=
      h.files.sub fun id hi => by rw [List.map_cons]; exact List.mem_cons_of_mem _ hi
    rcases hio.2 with ⟨-, -, rfl⟩ | ⟨-, t, hx, -⟩
    · exact hfk0
    · exact (filesKept_stable _ _).next (.issue (.sync u.blob.val.id)) ⟨_, rfl, hnotin⟩ w t w₁
        hfk0 hx
  have hhs1 : ∀ hd' ∈ hl ++ [hd], SealHandle hd' w₁ := by
    rcases hio.2 with ⟨-, hho, rfl⟩ | ⟨-, t, hx, hho⟩
    · intro hd' hm
      rcases List.mem_append.mp hm with hm | hm
      · exact h.handles hd' hm
      · rw [List.mem_singleton] at hm; subst hm; exact .inl hho
    · intro hd' hm
      rcases List.mem_append.mp hm with hm | hm
      · exact sealHandle_next (h.handles hd' hm) hx
      · rw [List.mem_singleton] at hm; subst hm
        obtain ⟨f, -, hst⟩ := SyncTicket.of_issue h.tickets h.shrinks.1.disk.unfinished
          (h.open_ u hu) hx
        exact .inr ⟨t, _, _, _, hho, hst⟩
  have hpd1 : ∀ q ∈ w₁.pending, TicketOf (hl ++ [hd]) q.ticket := by
    rcases hio.2 with ⟨-, -, rfl⟩ | ⟨-, t, hx, hho⟩
    · intro q hq
      obtain ⟨hd', hm, hh⟩ := h.pending q hq
      exact ⟨hd', List.mem_append_left _ hm, hh⟩
    · obtain ⟨-, -, hp⟩ := exec_issue_inv hx
      intro q hq
      rw [hp] at hq
      rcases List.mem_append.mp hq with hq | hq
      · obtain ⟨hd', hm, hh⟩ := h.pending q (pending_beforeIssue w q hq)
        exact ⟨hd', List.mem_append_left _ hm, hh⟩
      · rw [List.mem_singleton] at hq; subst hq
        exact ⟨hd, List.mem_append_right _ List.mem_cons_self, hho⟩
  -- The sealed blobs so far keep their counts and pages.
  have hblobLs : ∀ y ∈ ss, ∃ z ∈ Ls, z.blob = y.inner.val.blob := fun y hy => by
    have hm : y.inner.val.blob ∈ ss.map (·.inner.val.blob) := List.mem_map_of_mem hy
    rw [h.blobs] at hm
    obtain ⟨z, hz, he⟩ := List.mem_map.mp hm
    exact ⟨z, hz, he⟩
  have hnotF : ∀ y ∈ ss, y.inner.strong.id ∉ u.blob.strong.id :: Buf.foot w0 (PagedInv.handles u) ∧
      y.inner.val.blob.strong.id ∉ u.blob.strong.id :: Buf.foot w0 (PagedInv.handles u) :=
    fun y hy => by
      refine ⟨fun hm => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hF0 _ hm) (h.new y hy).1), ?_⟩
      obtain ⟨z, hz, he⟩ := hblobLs y hy
      rw [← he]
      exact hapart z (List.mem_append_right _ hz) _ List.mem_cons_self
  obtain ⟨hh', hpf⟩ := h.held.keep hcw
    (fun c hc => by
      obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hc
      exact fun hm => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hF0 c hm) ((h.new y hy).2 c hcy)))
    fun y hy => ⟨PagedInv.alive_of_cellsOut (h.held.alive y hy).1 hcw (hnotF y hy).1,
      PagedInv.alive_of_cellsOut (h.held.alive y hy).2 hcw (hnotF y hy).2⟩
  -- The new read handle: its own cell and its page are new.
  have hpx : pageOf x = PagedSealed.Laws.partialHandles x := (PagedSealed.partialHandles_eq x).symm
  have hlt1 : ∀ c ∈ sealedCells ss, c < w₁.cells.length := fun c hc => by
    rw [hc1]
    obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hc
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hcy
    obtain ⟨n, l, hn, -⟩ := (h.held.alive y hy).1
    obtain ⟨n', l', hn', -⟩ := (h.held.alive y hy).2
    rcases hcy with rfl | rfl
    · exact PagedSealed.lt_of_holds hn
    · exact PagedSealed.lt_of_holds hn'
  have hpnew : ∀ c ∈ Buf.foot w' (pageOf x), w₁.cells.length ≤ c := fun c hc => by
    rw [hpx] at hc
    rcases hff c hc with h0 | h0
    · cases h0
    · exact h0
  have hub : x.inner.val.blob.strong.id = u.blob.strong.id := by rw [hxb]; rfl
  have hRb : Buf.Bufs w' (pageOf x) := by
    rw [hpx]; simpa using hR.bufs
  have hpages_lt : ∀ y ∈ ss, ∀ c ∈ Buf.foot w' (pageOf y), c < w₁.cells.length := by
    intro y hy c hc
    rw [hpf y hy] at hc
    rw [hc1]
    exact Buf.foot_lt (h.held.pages y hy) c hc
  have hheld : SealedHeld (ss ++ [x]) w' := by
    refine sealedHeld_snoc hh' ⟨hR.own, hR.blob⟩ hR.own_ne
      (fun hm => Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hlt1 _ hm) hnew))
      (fun hm => by
        rw [hub] at hm
        obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hm
        simp only [List.mem_cons, List.not_mem_nil, or_false] at hcy
        rcases hcy with he | he
        · exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (he ▸ hs.lt_count huL) (h.new y hy).1)
        · exact (hnotF y hy).2 (he ▸ List.mem_cons_self))
      hRb (fun c hc hm => ?_) (fun y hy => ⟨fun hm => ?_, fun hm => ?_⟩)
      (fun y hy c hc hm => Nat.lt_irrefl _
        (Nat.lt_of_lt_of_le (hpages_lt y hy c hm) (hpnew c hc)))
    · rw [sealedCells_snoc] at hc
      rcases List.mem_append.mp hc with hc | hc
      · exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hlt1 c hc) (hpnew c hm))
      · simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
        rcases hc with rfl | rfl
        · exact hR.own_out (by rw [← hpx]; simpa using hm)
        · exact hR.blob_out (by rw [← hpx]; simpa using hm)
    · exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hpages_lt y hy _ hm) hnew)
    · rw [hub] at hm
      rw [hpf y hy] at hm
      exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (hs.lt_count huL) ((h.new y hy).2 _ hm))
  have hlt0 : ∀ y ∈ U, ∀ c ∈ y.blob.strong.id :: Buf.foot w0 (PagedInv.handles y),
      c < w0.cells.length := fun y hy c hc => by
    have hyL : y ∈ Lw := h.perm.subset (List.mem_append_left _ (List.mem_cons_of_mem _ hy))
    rcases List.mem_cons.mp hc with rfl | hc
    · exact hs.lt_count hyL
    · exact hs.lt_tip hyL c hc
  exact
    { shrinks := shrinks_rest (shrinks_sealIO h.shrinks hio) hr₁
      frame := frameOf_rest hfr1 hr₁
      tickets := ticketsOk_rest htk1 hr₁
      keep := fun y hy => keeps_trans (h.keep y (List.mem_cons_of_mem _ hy))
        (hkw _ (fun c hc => Nat.lt_of_lt_of_le (hlt0 y hy c hc) hlen)
          (hapart y (List.mem_append_left _ hy)))
      open_ := fun y hy => by rw [hr₁.1]; exact hop1 y hy
      files := hfk1.congr hr₁.1 hr₁.2.1
      held := hheld
      blobs := by
        rw [List.map_append, List.map_append, h.blobs]
        simp only [List.map_cons, List.map_nil, hxb]
        rfl
      new := fun y hy => by
        rcases List.mem_append.mp hy with hy | hy
        · exact ⟨(h.new y hy).1, fun c hc => (h.new y hy).2 c (by rw [← hpf y hy]; exact hc)⟩
        · rw [List.mem_singleton] at hy; subst hy
          refine ⟨Nat.le_trans hlen (by rw [← hc1]; exact hnew), fun c hc => ?_⟩
          exact Nat.le_trans hlen (by rw [← hc1]; exact hpnew c hc)
      store := keeps_trans h.store
        (hkw _ (fun c hc => Nat.lt_of_lt_of_le (Buf.foot_lt hs.store c hc) hlen)
          (fun c hc hm => by
            rcases List.mem_cons.mp hm with rfl | hm
            · exact (hs.out u huL).1 hc
            · exact (hs.out u huL).2 c hm hc))
      handles := fun hd' hm => sealHandle_rest (hhs1 hd' hm) hr₁
      pending := fun q hq => hpd1 q (by rw [← hr₁.2.1]; exact hq)
      perm := by
        rw [← List.append_assoc]
        exact (List.perm_append_singleton u (U ++ Ls)).trans h.perm
      len_ss := by simp [h.len_ss]
      len_hl := by simp [h.len_hl]
      syncs := hsy1.congr hr₁.1 hr₁.2.1
      weak := ⟨hwk.1.trans (hwk1.1.trans h.weak.1), hwk.2.trans (hwk1.2.trans h.weak.2)⟩ }

end sealStep

section exits

variable {home : Config Unit} {Bk : Disk → U64 → Prop}

/-- The drop of a sync handle that a seal returned runs nothing: a ready handle drops its result
`Ok(())`, a ticket handle owes nothing before its first poll. -/
theorem drop_sealHandle (hd : SyncH) (h : PagedSync.HandleOf hd .Clean ∨
      ∃ t, PagedSync.HandleOf hd (.Pending (PagedSync.completionOf t))) :
    core.mem.drop_glue hd = pure () := by
  rcases h with hc | ⟨t, ht⟩
  · have hc' : hd = ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩ := hc
    subst hc'
    exact commonware_runtime.utils.handle.Handle.drop_ready_quiet _
  · have ht' : hd = ⟨(PagedSync.completionOf t)._0.fut⟩ := ht
    subst ht'
    exact cancel_syncHandle t

/-- The drop of a `Vec` of such handles runs nothing. -/
theorem drop_sealHandles (v : alloc.vec.Vec SyncH alloc.alloc.Global)
    (h : ∀ hd ∈ v.toList, PagedSync.HandleOf hd .Clean ∨
      ∃ t, PagedSync.HandleOf hd (.Pending (PagedSync.completionOf t))) :
    core.mem.drop_glue v = pure () :=
  Std.dropSlice_pure_of fun hd hm => drop_sealHandle hd (h hd hm)

/-- A sync handle that a seal returned has one of the two shapes. -/
theorem SealHandle.shape {hd : SyncH} {w : World} (h : SealHandle hd w) :
    PagedSync.HandleOf hd .Clean ∨
      ∃ t, PagedSync.HandleOf hd (.Pending (PagedSync.completionOf t)) := by
  rcases h with h | ⟨t, -, -, -, hh, -⟩
  · exact .inl h
  · exact .inr ⟨t, hh⟩

/--
The drops at the end of an error exit of `Writable::recover`, in a tame world: the tail writer
if one is held, then the read handles of the sealed blobs, then the rest of the exit `k`.

Premises: a world predicate `P` that quiet steps keep holds, the read handles can drop one after
another (`SealedHeld`), a held tail writer holds its count, has valid tip handles that do
not reach its count cell, and none of its cells is a cell of the read handles, and the cells
`fp` exist and are none of the cells these drops change.

Outcomes: those of `k` from a tame world where `P` holds and the cells `fp` are kept. Crash:
inside a close, where `P` holds. Panic, divergence: those of `k`.
-/
theorem exit_tail_sealed {β : Type}
    (tl : Option (commonware_runtime.utils.buffer.paged.writer.Writer Blob
      commonware_runtime.utils.buffer.paged.writer.Append))
    (sv : alloc.vec.Vec SB alloc.alloc.Global) (k : M β) (Q : Post β) (P : World → Prop)
    (hP : ∀ w₂ w₃, P w₂ → QuietStep home Bk w₂ w₃ → P w₃) {w : World} (ht : Tame w) (hw : P w)
    (htl : ∀ s, tl = some s → s.blob.Alive w ∧ Buf.Bufs w (PagedInv.handles s) ∧
      s.blob.strong.id ∉ Buf.foot w (PagedInv.handles s) ∧
      ∀ c ∈ s.blob.strong.id :: Buf.foot w (PagedInv.handles s),
        c ∉ sealedCells sv.toList ++ pageCells sv.toList w)
    (hss : SealedHeld sv.toList w) (hcrash : ∀ w', P w' → Q.crash w') (fp : List Nat)
    (hfp : ∀ c ∈ fp, c < w.cells.length ∧ c ∉ sealedCells sv.toList ++ pageCells sv.toList w ∧
      ∀ s, tl = some s → c ∉ s.blob.strong.id :: Buf.foot w (PagedInv.handles s))
    (hk : ∀ w', Tame w' → P w' → Buf.Keeps fp w w' → wp k Q w') :
    wp (do core.mem.drop_glue tl; core.mem.drop_glue sv; k) Q w := by
  have hsealed : ∀ w₁, Tame w₁ → P w₁ → SealedHeld sv.toList w₁ → Buf.Keeps fp w w₁ →
      pageCells sv.toList w₁ = pageCells sv.toList w →
      wp (do core.mem.drop_glue sv; k) Q w₁ := fun w₁ ht₁ hw₁ hs₁ hk₁ hpc₁ =>
    drop_then_on (sealedVec_tame sv (sealedCells sv.toList ++ pageCells sv.toList w₁)) _ Q
      P hP ht₁ ⟨hs₁, fun _ h => h⟩ hw₁ hcrash fun w₂ ht₂ hw₂ hc₂ => hk w₂ ht₂ hw₂
        (keeps_trans hk₁ ⟨hc₂.1, fun c hc => hc₂.2 c (Nat.lt_of_lt_of_le (hfp c hc).1 hk₁.1)
          (by rw [hpc₁]; exact (hfp c hc).2.1)⟩)
  cases tl with
  | none =>
    show wp (pure () >>= fun _ => (do core.mem.drop_glue sv; k)) Q w
    rw [pure_bind]
    exact hsealed w ht hw hss (Buf.keeps_refl _ _) rfl
  | some s =>
    obtain ⟨ha, hb, ho, hout⟩ := htl s rfl
    show wp (core.mem.drop_glue s >>= fun _ => (do core.mem.drop_glue sv; k)) Q w
    refine drop_then_on
      (quiet_wr_tame (home := home) (Bk := Bk) s (Buf.foot w (PagedInv.handles s)))
      _ Q P hP ht ⟨ha, hb, ho, fun _ h => h⟩ hw hcrash fun w₁ ht₁ hw₁ hc₁ => ?_
    obtain ⟨hs₁, hpf⟩ := hss.keep hc₁ (fun c hc hm => hout c hm (List.mem_append_right _ hc))
      fun y hy => by
        have hy' := mem_sealedCells hy
        exact ⟨PagedInv.alive_of_cellsOut (hss.alive y hy).1 hc₁ fun hm => hout _ hm
            (List.mem_append_left _ hy'.1),
          PagedInv.alive_of_cellsOut (hss.alive y hy).2 hc₁ fun hm => hout _ hm
            (List.mem_append_left _ hy'.2)⟩
    exact hsealed w₁ ht₁ hw₁ hs₁ ⟨hc₁.1, fun c hc => hc₁.2 c (hfp c hc).1 ((hfp c hc).2.2 s rfl)⟩
      (pageCells_congr hpf)

end exits

section exitLoop

variable {home : Config Unit} {Bk : Disk → U64 → Prop} {hsS : List Buf.Handle} {w0 w : World}
  {Lw U Ls : List (Wr Storage)} {ss : List SB} {hl : List SyncH}

/-- Of writers that can drop one after another, the two parts of a split can. -/
theorem dropW_split {l₁ l₂ : List (Wr Storage)} (h : DropW (l₁ ++ l₂) w) :
    DropW l₁ w ∧ DropW l₂ w := by
  have hnd := h.held.2
  rw [List.map_append, List.nodup_append] at hnd
  exact ⟨h.congr (fun y hy => ⟨y, List.mem_append_left _ hy, rfl, rfl⟩) hnd.1,
    h.congr (fun y hy => ⟨y, List.mem_append_right _ hy, rfl, rfl⟩) hnd.2.1⟩

/-- The cells the drops of the unsealed writers change are no cells of the read handles. -/
theorem LoopW.apartU (h : LoopW home hsS w0 Lw U Ls ss hl w) (hs : LoopStart hsS w0 Lw) :
    ∀ c ∈ dropCells U w, c ∉ sealedCells ss ++ pageCells ss w := by
  obtain ⟨-, hfe⟩ := h.dropU hs
  have hnd := (h.perm.map (·.blob.strong.id)).nodup_iff.mpr hs.drop.held.2
  rw [List.map_append, List.nodup_append] at hnd
  intro c hc hm
  obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hc
  have hxL : x ∈ Lw := h.perm.subset (List.mem_append_left _ hx)
  have hold : c < w0.cells.length := by
    rcases List.mem_cons.mp hcx with rfl | hcx
    · exact hs.lt_count hxL
    · rw [hfe x hx] at hcx; exact hs.lt_tip hxL c hcx
  rcases List.mem_append.mp hm with hm | hm
  · obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hm
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hcy
    rcases hcy with rfl | rfl
    · exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le hold (h.new y hy).1)
    · -- the blob cell of a read handle is the count cell of a sealed writer
      have hmb : y.inner.val.blob ∈ ss.map (·.inner.val.blob) := List.mem_map_of_mem hy
      rw [h.blobs] at hmb
      obtain ⟨z, hz, hzb⟩ := List.mem_map.mp hmb
      have hzL : z ∈ Lw := h.perm.subset (List.mem_append_right _ hz)
      rw [← hzb] at hcx
      rcases List.mem_cons.mp hcx with he | hcx
      · exact hnd.2.2 _ (List.mem_map_of_mem hx) _ (List.mem_map_of_mem hz) he.symm
      · rw [hfe x hx] at hcx
        exact hs.drop.out z hzL x hxL hcx
  · obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hm
    exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le hold ((h.new y hy).2 c hcy))

/-- The cells the drops of writers of the start change are no cells of the store's buffers,
when their tips reach the cells they reached in `w0`. -/
theorem LoopStart.store_apart (hs : LoopStart hsS w0 Lw) {U : List (Wr Storage)}
    (hU : ∀ x ∈ U, x ∈ Lw) {w : World}
    (hfe : ∀ x ∈ U, Buf.foot w (PagedInv.handles x) = Buf.foot w0 (PagedInv.handles x)) :
    ∀ c ∈ Buf.foot w0 hsS, c ∉ dropCells U w := by
  intro c hc hm
  obtain ⟨x, hx, hcx⟩ := List.mem_flatMap.mp hm
  rcases List.mem_cons.mp hcx with he | hcx
  · exact (hs.out x (hU x hx)).1 (he ▸ hc)
  · rw [hfe x hx] at hcx
    exact (hs.out x (hU x hx)).2 c hcx hc

/-- No cell of the store's buffers is a count cell of a read handle or a cell of its page. -/
theorem LoopW.store_out (h : LoopW home hsS w0 Lw U Ls ss hl w) (hs : LoopStart hsS w0 Lw) :
    ∀ c ∈ Buf.foot w0 hsS, c ∉ sealedCells ss ++ pageCells ss w := by
  intro c hc hm
  have hlt := Buf.foot_lt hs.store c hc
  rcases List.mem_append.mp hm with hm | hm
  · obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hm
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hcy
    rcases hcy with rfl | rfl
    · exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le hlt (h.new y hy).1)
    · have hmb : y.inner.val.blob ∈ ss.map (·.inner.val.blob) := List.mem_map_of_mem hy
      rw [h.blobs] at hmb
      obtain ⟨z, hz, hzb⟩ := List.mem_map.mp hmb
      have hzL : z ∈ Lw := h.perm.subset (List.mem_append_right _ hz)
      exact (hs.out z hzL).1 (by rw [hzb]; exact hc)
  · obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hm
    exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le hlt ((h.new y hy).2 c hcy))

/--
The drops of the error exit of a pass of the loop of `Writable::recover` (the contiguity check,
blobs.rs 239-243): the writer of the entry, the entries left, the tail writer when one is held,
the sync handles and the read handles, in a tame world, then the rest of the exit `k`.

Premises: the facts of the pass with the writer of the entry, the writers of the entries left
and the held tail writer unsealed (`LoopW`), those of the start (`LoopStart`), and a world
predicate `P` that quiet steps keep and that holds.

Outcomes: those of `k` from a tame world where `P` holds and the buffers of the store keep
their cells. Crash: inside a close, where `P` holds. Panic, divergence: those of `k`.
-/
theorem LoopW.exit {β : Type} {cur : Wr Storage} {rest : List (U64 × Wr Storage)}
    {tw : Option (U64 × Wr Storage)}
    (h : LoopW home hsS w0 Lw (cur :: (rest.map (·.2) ++ tw.toList.map (·.2))) Ls ss hl w)
    (hs : LoopStart hsS w0 Lw) (sv : alloc.vec.Vec SB alloc.alloc.Global) (hsv : sv.toList = ss)
    (hv : alloc.vec.Vec SyncH alloc.alloc.Global) (hhv : hv.toList = hl) (k : M β) (Q : Post β)
    (P : World → Prop) (hP : ∀ w₂ w₃, P w₂ → QuietStep home Bk w₂ w₃ → P w₃) (hw : P w)
    (hcrash : ∀ w', P w' → Q.crash w')
    (hk : ∀ w', Tame w' → P w' → Buf.Keeps (Buf.foot w0 hsS) w0 w' → wp k Q w') :
    wp (do
      core.mem.drop_glue (PagedOpen.toAppend cur)
      core.mem.drop_glue
        (⟨rest⟩ : alloc.collections.btree.map.IntoIter U64 (Wr Storage) alloc.alloc.Global)
      core.mem.drop_glue (tw.map fun x => PagedOpen.toAppend x.2)
      core.mem.drop_glue hv
      core.mem.drop_glue sv
      k) Q w := by
  subst hsv
  subst hhv
  rw [drop_sealHandles hv fun hd hm => (h.handles hd hm).shape]
  simp only [pure_bind]
  obtain ⟨hU, hfe0⟩ := h.dropU hs
  have hap := h.apartU hs
  have ht : Tame w := h.shrinks.1
  have hcur : cur ∈ cur :: (rest.map (·.2) ++ tw.toList.map (·.2)) := List.mem_cons_self
  -- The writer of the entry.
  refine drop_then_on (quiet_wr_tame (home := home) (Bk := Bk) (PagedOpen.toAppend cur)
      (Buf.foot w (PagedInv.handles cur))) _ Q P hP ht
      ⟨hU.held.1 cur hcur, hU.bufs cur hcur, hU.out cur hcur cur hcur, fun _ h => h⟩ hw hcrash
      fun w₁ ht₁ hw₁ hc₁ => ?_
  obtain ⟨hU₁, hfe₁⟩ := hU.tail hc₁
  have hsplit := dropW_split hU₁
  -- The entries left.
  refine drop_then_on (quiet_pending_tame (home := home) (Bk := Bk) ⟨rest⟩
      (dropCells (rest.map (·.2)) w₁)) _ Q P hP ht₁ ⟨hsplit.1, fun _ h => h⟩ hw₁ hcrash
      fun w₂ ht₂ hw₂ hc₂ => ?_
  have hcells₂ : ∀ c ∈ dropCells (tw.toList.map (·.2)) w₁, c ∉ dropCells (rest.map (·.2)) w₁ :=
    fun c hc hm => DropW.apart hU₁ c hm hc
  obtain ⟨hT₂, hfeT⟩ := hsplit.2.keep hc₂ hcells₂
  -- The cells changed so far are cells of unsealed writers: the read handles keep theirs.
  have hc12 : Buf.CellsOut (dropCells (cur :: (rest.map (·.2) ++ tw.toList.map (·.2))) w) w w₂ :=
    (hc₁.mono fun c hc => List.mem_flatMap.mpr ⟨cur, hcur, hc⟩).trans
      (hc₂.mono fun c hc => by
        obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hc
        refine List.mem_flatMap.mpr ⟨y, List.mem_cons_of_mem _ (List.mem_append_left _ hy), ?_⟩
        rcases List.mem_cons.mp hcy with he | hcy
        · exact he ▸ List.mem_cons_self
        · exact List.mem_cons_of_mem _ (by
            rw [hfe₁ y (List.mem_append_left _ hy)] at hcy; exact hcy))
      fun _ _ h => h
  obtain ⟨hss₂, hpf₂⟩ := h.held.keep hc12 (fun c hc hm => hap c hm (List.mem_append_right _ hc))
    fun y hy => by
      have hy' := mem_sealedCells hy
      exact ⟨PagedInv.alive_of_cellsOut (h.held.alive y hy).1 hc12 fun hm =>
          hap _ hm (List.mem_append_left _ hy'.1),
        PagedInv.alive_of_cellsOut (h.held.alive y hy).2 hc12 fun hm =>
          hap _ hm (List.mem_append_left _ hy'.2)⟩
  -- The buffers of the store kept their cells so far.
  have hUL : ∀ x ∈ cur :: (rest.map (·.2) ++ tw.toList.map (·.2)), x ∈ Lw :=
    fun x hx => h.perm.subset (List.mem_append_left _ hx)
  have hst₂ : Buf.Keeps (Buf.foot w0 hsS) w0 w₂ :=
    keeps_trans h.store ⟨hc12.1, fun c hc => hc12.2 c
      (Nat.lt_of_lt_of_le (Buf.foot_lt hs.store c hc) h.store.1)
      (hs.store_apart hUL hfe0 c hc)⟩
  -- The held tail writer, then the read handles.
  refine exit_tail_sealed _ _ k Q P hP ht₂ hw₂ (fun s hs' => ?_) hss₂ hcrash (Buf.foot w0 hsS)
    (fun c hc => ⟨Nat.lt_of_lt_of_le (Buf.foot_lt hs.store c hc) hst₂.1,
      by rw [pageCells_congr hpf₂]; exact h.store_out hs c hc, fun s hs' hm => ?hfp⟩)
    fun w' ht' hw' hk' => hk w' ht' hw' (keeps_trans hst₂ hk')
  cases tw with
  | none => cases hs'
  | some x =>
    have hsx : s = PagedOpen.toAppend x.2 := (Option.some.inj hs').symm
    subst hsx
    have hxT : x.2 ∈ (some x).toList.map (·.2) := by simp
    have hxU : x.2 ∈ cur :: (rest.map (·.2) ++ (some x).toList.map (·.2)) :=
      List.mem_cons_of_mem _ (List.mem_append_right _ hxT)
    refine ⟨hT₂.held.1 x.2 hxT, hT₂.bufs x.2 hxT, hT₂.out x.2 hxT x.2 hxT, fun c hc hm => ?_⟩
    rw [pageCells_congr hpf₂] at hm
    refine hap c (List.mem_flatMap.mpr ⟨x.2, hxU, ?_⟩) hm
    show c ∈ x.2.blob.strong.id :: Buf.foot w (PagedInv.handles x.2)
    have hf₁ := hfe₁ x.2 (List.mem_append_right _ hxT)
    have hx2 : Buf.foot w₂ (PagedInv.handles x.2) = Buf.foot w₁ (PagedInv.handles x.2) :=
      Buf.foot_keeps (hsplit.2.bufs x.2 hxT)
        ⟨hc₂.1, fun c hc' => hc₂.2 c (Buf.foot_lt (hsplit.2.bufs x.2 hxT) c hc')
          fun hm' => hcells₂ c (List.mem_flatMap.mpr ⟨x.2, hxT, List.mem_cons_of_mem _ hc'⟩) hm'⟩
    rcases List.mem_cons.mp hc with he | hc
    · exact he ▸ List.mem_cons_self
    · have hc' : c ∈ Buf.foot w₂ (PagedInv.handles x.2) := hc
      rw [hx2, hf₁] at hc'
      exact List.mem_cons_of_mem _ hc'

  case hfp =>
    cases tw with
      | none => cases hs'
      | some x =>
        have hsx : s = PagedOpen.toAppend x.2 := (Option.some.inj hs').symm
        subst hsx
        have hxT : x.2 ∈ (some x).toList.map (·.2) := by simp
        have hx2 : Buf.foot w₂ (PagedInv.handles x.2) = Buf.foot w (PagedInv.handles x.2) :=
          (Buf.foot_keeps (hsplit.2.bufs x.2 hxT)
            ⟨hc₂.1, fun c hc' => hc₂.2 c (Buf.foot_lt (hsplit.2.bufs x.2 hxT) c hc')
              fun hm' => hcells₂ c (List.mem_flatMap.mpr ⟨x.2, hxT, List.mem_cons_of_mem _ hc'⟩)
                hm'⟩).trans (hfe₁ x.2 (List.mem_append_right _ hxT))
        have hxU := hUL x.2 (List.mem_cons_of_mem _ (List.mem_append_right _ hxT))
        rcases List.mem_cons.mp hm with he | hm
        · exact (hs.out x.2 hxU).1 (he ▸ hc)
        · have hm' : c ∈ Buf.foot w₂ (PagedInv.handles x.2) := hm
          rw [hx2, hfe0 x.2 (List.mem_cons_of_mem _ (List.mem_append_right _ hxT))] at hm'
          exact (hs.out x.2 hxU).2 c hm' hc

end exitLoop

section joinStep

variable {home : Config Unit} {hsS : List Buf.Handle} {w0 w : World}
  {Lw U Ls : List (Wr Storage)} {ss : List SB} {hl : List SyncH}

/-- What the join keeps of the loop's world facts: the shrinking of the crash states, the
frame of the store's partition, the ticket invariant, the objects behind the handles `ids`
of the writers not sealed, the disk changed by syncs of the handles `all` of the writers
alone, and the weak memory and the views. Every ticket read keeps them. -/
def JoinKeeps (home : Config Unit) (w0 : World) (all ids : List Nat) (w : World) : Prop :=
  Runtime.Shrinks w0 w ∧ FrameOf home w0 w ∧ w.TicketsOk ∧ FilesKept ids w0.disk w ∧
    SyncsOnly all w0.disk w ∧ weakOf w = weakOf w0

theorem joinKeeps_stable (home : Config Unit) (w0 : World) (all ids : List Nat) :
    World.Stable Eff.TicketRead (JoinKeeps home w0 all ids) := by
  have hn : ∀ e, Eff.TicketRead e → IssuesNothing e := ticketRead_issuesNothing
  have h1 : World.Stable Eff.TicketRead (Runtime.Shrinks w0) :=
    (shrinks_stable w0).mono fun e he => by
      cases e <;> first | exact (hn _ he).elim | trivial
  have h2 : World.Stable Eff.TicketRead (FrameOf home w0) :=
    (frameOf_stable home w0).mono fun e he => by
      cases e <;> first | exact (hn _ he).elim | trivial
  have h3 : World.Stable Eff.TicketRead World.TicketsOk :=
    World.ticketsOk_stable.mono fun _ _ => trivial
  have h4 : World.Stable Eff.TicketRead (FilesKept ids w0.disk) :=
    (filesKept_stable ids w0.disk).mono fun e he => by
      cases e <;> first | exact (hn _ he).elim | trivial
  have h5 : World.Stable Eff.TicketRead (SyncsOnly all w0.disk) :=
    (syncsOnly_stable all w0.disk).mono fun e he => by
      cases e <;> first | exact (hn _ he).elim | trivial
  exact h1.and (h2.and (h3.and (h4.and (h5.and (weakOf_ticketRead_stable w0)))))

/--
The join of the sync handles after the last pass of the loop of `Writable::recover`
(blobs.rs 253), from `recover_join`.

Premises: the facts of the last pass (`LoopW`), the handles `v` of the pass, fewer than
`2^57`.

Outcomes. Ok or Err: the world is tame, its crash states are crash states of `w0`, the store's
partition is framed as in `w0`, the ticket invariant holds, the objects behind the blob handles
of the writers not sealed are those of `w0`, the disk changed by syncs of the writers' handles
alone, the weak memory and the views are those of `w0`, and no cell of `w` changed. Ok: nothing is
pending. Panic: never. Crash: the world is tame and its crash states are crash
states of `w0`. Divergence: allowed (the join is partial: `recover_join`).
-/
theorem LoopW.join (h : LoopW home hsS w0 Lw U Ls ss hl w)
    (v : alloc.vec.Vec SyncH alloc.alloc.Global) (hv : v.toList = hl)
    (hlen : hl.length < 2 ^ 57) :
    wp (joinHandles v)
      { ok := fun r w' =>
          JoinKeeps home w0 (Lw.map (·.blob.val.id)) (U.map (·.blob.val.id)) w' ∧
          Buf.CellsOut [] w w' ∧
          ∀ u, r = .Ok u → w'.pending = []
        crash := fun w' => Runtime.Shrinks w0 w'
        div := True } w := by
  subst hv
  refine wp_mono (recover_join v (JoinKeeps home w0 _ _) (joinKeeps_stable home w0 _ _) w
      ⟨h.shrinks, h.frame, h.tickets, h.files, h.syncs, by simp [weakOf, h.weak.1, h.weak.2]⟩
      hlen h.handles)
    (fun r w' hr => ⟨hr.1, hr.2.1, fun u hu => hr.2.2 u hu h.pending⟩) id
    (fun _ hc => hc.1) id

end joinStep

section ids

/-- The recovered writers of two different blobs hold two different blob handles, when the
layout names blob `x` by its eight byte name. -/
theorem WrOf.apart_ids {G : LawsW.Geom} (hkey : ∀ x : U64, G.key x.toNat = blobKey x) {b b' : U64}
    {wr wr' : Wr Storage} {D D' : Nat} {w : World} (h : WrOf G b.toNat wr D w)
    (h' : WrOf G b'.toNat wr' D' w) (hne : b ≠ b') : wr.blob.val.id ≠ wr'.blob.val.id := by
  intro he
  obtain ⟨⟨g, hi, -, hnm, -⟩, -⟩ := h
  obtain ⟨⟨g', hi', -, hnm', -⟩, -⟩ := h'
  have hp := hi.held.plain
  have hp' := hi'.held.plain
  rw [he] at hp
  have hf : g.f = g'.f := Option.some.inj (hp.handle.symm.trans hp'.handle)
  have h1 := hp.name
  have h2 := hp'.name
  rw [← hf] at h2
  have hn : g.nm = g'.nm := Option.some.inj (h1.symm.trans h2)
  rw [hnm, hnm'] at hn
  have hk : G.key b.toNat = G.key b'.toNat := congrArg BlobName.name hn
  rw [hkey, hkey] at hk
  exact hne (R3R.blobKey_inj hk)

/-- The recovered writers of a map whose keys are sorted hold distinct blob handles
(`LoopStart.ids`), when the layout names blob `x` by its eight byte name. -/
theorem ids_nodup {G : LawsW.Geom} (hkey : ∀ x : U64, G.key x.toNat = blobKey x) {w : World} :
    ∀ {l : List (U64 × Wr Storage)}, (l.map Prod.fst).Pairwise (· < ·) →
      (∀ x ∈ l, ∃ D, WrOf G x.1.toNat x.2 D w) → (l.map (·.2.blob.val.id)).Nodup
  | [], _, _ => List.nodup_nil
  | x :: l, hs, hw => by
    rw [List.map_cons, List.pairwise_cons] at hs
    rw [List.map_cons, List.nodup_cons]
    refine ⟨fun hm => ?_, ids_nodup hkey hs.2 fun y hy => hw y (List.mem_cons_of_mem _ hy)⟩
    obtain ⟨y, hy, he⟩ := List.mem_map.mp hm
    obtain ⟨D, hx⟩ := hw x List.mem_cons_self
    obtain ⟨D', hy'⟩ := hw y (List.mem_cons_of_mem _ hy)
    have hlt := hs.1 y.1 (List.mem_map_of_mem hy)
    exact WrOf.apart_ids hkey hy' hx (fun h => by rw [h] at hlt; exact absurd hlt (by simp)) he

/-- What the loop needs of the world where it starts (`LoopStart`), from the premises of
`RecoverLaw`: among them the layout that names blob `x` by its eight byte name, and keys of the
map that ascend. -/
theorem loopStart_of
    {n : Nat} {G : LawsW.Geom} {lo : Nat}
    {part : commonware_storage.journal.contiguous.blobs.Partition Storage}
    {p : FixedRecovery.Pending Storage} {tail size : U64}
    {cp : commonware_storage.journal.contiguous.checkpoint.Checkpoint Storage} {w : World}
    (ht : Tailed G lo part p tail size w) (hap : R3R.WApart p.entries w)
    (hco : R3R.CountsOut n cp p.entries w) (hl : (storeContract n).Live cp.metadata w)
    (hkey : ∀ x : U64, G.key x.toNat = blobKey x)
    (hs : (p.entries.map Prod.fst).Pairwise (· < ·)) :
    LoopStart ((storeContract n).handles cp.metadata) w (p.entries.map (·.2)) where
  drop := hap
  ids := by
    rw [List.map_map]
    exact ids_nodup hkey hs fun x hx => ⟨_, ht.writers x hx⟩
  out := fun x hx => by
    obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
    exact hco y hy
  store := R3R.live_bufs hl

end ids

section storeJoin

/-! ## The buffers of the store and the tip of the tail -/

/-- The buffers of the checkpoint store, two `IoBufMut` handles (`bufsOf`), are valid together
with valid handles whose cells they do not reach (`Buf.bufs_join_mut`). -/
theorem store_bufs_join
    {n : Nat} {s : Store} {w : World} {hs : List Buf.Handle}
    (hb : Buf.Bufs w ((storeContract n).handles s)) (hh : Buf.Bufs w hs)
    (hd : ∀ c ∈ Buf.foot w ((storeContract n).handles s), c ∉ Buf.foot w hs) :
    Buf.Bufs w ((storeContract n).handles s ++ hs) :=
  Buf.bufs_join_mut hb hh (fun h hm => by
    have hm' : h ∈ bufsOf s._0 := hm
    simp only [bufsOf, List.mem_cons, List.not_mem_nil, or_false] at hm'
    rcases hm' with rfl | rfl <;> exact ⟨_, rfl⟩) hd

/-- The store and a blob set are apart (`Model.Apart`) when the buffers of the store and the tip
of the tail are each valid, and no count cell of the blob set and no cell its tip or its pages
reach is a cell of the buffers of the store. -/
theorem apart_of_parts
    {s : Store} {blobs : commonware_storage.journal.contiguous.blobs.Writable
      Storage} {w : World}
    (hs : Buf.Bufs w ((storeContract 0).handles s))
    (ht : Buf.Bufs w (PagedInv.handles blobs.tail))
    (hc : ∀ c ∈ writableCells blobs, c ∉ Buf.foot w ((storeContract 0).handles s))
    (hf : ∀ c ∈ dropFoot blobs w, c ∉ Buf.foot w ((storeContract 0).handles s)) :
    Model.Apart s blobs w :=
  ⟨store_bufs_join hs ht fun c hcs hct => hf c (List.mem_append_left _ hct) hcs, hc, hf⟩

end storeJoin

end Commonware.Proofs.FixedJournal.R3Pub
