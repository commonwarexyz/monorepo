import Commonware.Proofs.JournalRealTorn
import Commonware.Proofs.PagedWriterFrames

/-!
# The names a crash shows, across work on one blob

The scope of a reopen (`ScopeJ`, `JournalRealScope.lean`) asks that the legacy partition hold
no blob and that the blob partition hold blob `lo` only. These are facts about the names of a
crash state. A crash names an object by its link, its name and the pick of the crash
(`Disk.crash`), never by its bytes. A blob request on a handle changes no link and no name of
a settled object (`Disk.FileStep`), so work on one blob through its handle leaves crash states
that name what the crash states of its start name.

```text
 nameShape d          the link and the name of every object of d, in index order
 ShapeKept id N w     the disk of w has shape N, object id is settled, every pending
                      request is a blob request on handle id
 OnBlob id            the footprint: every issued request is a blob request on handle id

 m.Within (OnBlob id),  ShapeKept id (nameShape w0.disk) w,  w0 at rest
 ---------------------------------------------------------------------   onBlob_keeps_names
 a crash invariant that reads names only and holds at w0 holds wherever m stops
```
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime
open Commonware.Proofs.FixedJournal.R3W (OnBlob)

/-! ## The names of a crash state

`nameShape`, `claimed_of_shape` and `names_crash_of_shape` are in `JournalRealInitNames.lean`.
-/

/-- A crash invariant that reads the names of the partitions only. -/
def NamesOnly (I : Disk → Prop) : Prop :=
  ∀ d d', (∀ P, d.names P = d'.names P) → I d → I d'

/-! ## A blob request keeps the shape -/

/-- A step of a blob request on handle `id`, with object `id` settled, keeps the shape of the
disk and leaves object `id` settled. -/
theorem nameShape_evolves {d D : Disk} {req : Request} {mark : Nat} {inflight : List Request}
    (h : d.Evolves req mark inflight D) {id : Nat} (hb : req.blob? = some id)
    (hs : ∀ f, d.files[id]? = some f → f.link = .settled) :
    nameShape D = nameShape d ∧ ∀ f, D.files[id]? = some f → f.link = .settled := by
  have ht : ∀ n, req.target n = false := by
    intro n
    cases req <;> simp_all [Request.blob?, Request.target]
  have hpw : Disk.Pointwise (d.FileStep req mark inflight) d D := by
    rcases h with hp | ⟨D₀, g, -, -, hn⟩
    · exact hp
    · exfalso
      obtain ⟨p, n, vlo, vhi, he, -⟩ := hn.name
      rw [he] at hb
      cases hb
  have hstep : ∀ i f f', d.FileStep req mark inflight i f f' → (i = id → f.link = .settled) →
      f'.link = f.link ∧ f'.name = f.name := by
    intro i f f' hst hi
    by_cases hti : req.touches d i
    · have hl := hi (Request.touches_blob hb hti)
      refine ⟨?_, ?_⟩
      · rcases hst.link with h1 | h1 | ⟨n, -, h2, -⟩
        · exact h1
        · rw [h1, hl]
        · rw [ht n] at h2
          cases h2
      · rcases hst.name with h1 | ⟨-, n, -, h2⟩
        · exact h1
        · rw [ht n] at h2
          cases h2
    · rw [hst.untouched hti]
      exact ⟨rfl, rfl⟩
  refine ⟨?_, fun f' hf' => ?_⟩
  · apply List.ext_getElem?
    intro i
    simp only [nameShape, List.getElem?_map]
    obtain ⟨h1, h2⟩ := hpw i
    cases hf : d.files[i]? with
    | none =>
      cases hg : D.files[i]? with
      | none => rfl
      | some g =>
        obtain ⟨f, hf'⟩ := h2 g hg
        rw [hf] at hf'
        cases hf'
    | some f =>
      obtain ⟨f', hf', hst⟩ := h1 f hf
      rw [hf']
      have := hstep i f f' hst fun hi => hs f (hi ▸ hf)
      simp [this.1, this.2]
  · obtain ⟨f, hf⟩ := (hpw id).2 f' hf'
    obtain ⟨f'', hf'', hst⟩ := (hpw id).1 f hf
    rw [hf'] at hf''
    cases hf''
    rw [(hstep id f f' hst fun _ => hs f hf).1]
    exact hs f hf

/-- Interrupting blob requests on handle `id`, with object `id` settled, keeps the shape. -/
theorem interruptAll_shape (order : List Request) (choices : Nat → Nat → Nat) (d : Disk)
    {id : Nat} (h : ∀ r ∈ order, r.blob? = some id)
    (hs : ∀ f, d.files[id]? = some f → f.link = .settled) :
    nameShape (Disk.interruptAll order choices d) = nameShape d := by
  induction order generalizing d choices with
  | nil => rfl
  | cons r rest ih =>
    simp only [Disk.interruptAll]
    obtain ⟨h1, h2⟩ := nameShape_evolves (Disk.interrupt_evolves d r (choices 0) 0 [])
      (h r List.mem_cons_self) hs
    rw [ih _ _ (fun q hq => h q (List.mem_cons_of_mem _ hq)) h2, h1]

/-! ## Work on one blob -/

/-- The disk of `w` has shape `N`, object `id` is settled, and every pending request is a
blob request on handle `id`. -/
structure ShapeKept (id : Nat) (N : List (Link × Option BlobName)) (w : World) : Prop where
  shape : nameShape w.disk = N
  settled : ∀ f, w.disk.files[id]? = some f → f.link = .settled
  pending : ∀ p ∈ w.pending, p.req.blob? = some id

variable {id : Nat} {N : List (Link × Option BlobName)} {w w' : World}

theorem ShapeKept.congr (hd : w'.disk = w.disk) (hp : w'.pending = w.pending)
    (h : ShapeKept id N w) : ShapeKept id N w' :=
  ⟨hd ▸ h.shape, hd ▸ h.settled, hp ▸ h.pending⟩

/-- Completing a pending request, with any fate, keeps `ShapeKept`. -/
theorem ShapeKept.completeAt (h : ShapeKept id N w) (i : Nat) (fate : Option Nat) :
    ShapeKept id N (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    obtain ⟨hn, hs⟩ := nameShape_evolves (Disk.complete_evolves w.disk p.req p.mark fate _ _)
      (h.pending p (List.mem_of_getElem? hp)) h.settled
    refine ⟨?_, ?_, fun q hq => ?_⟩
    · rw [hd, hn]
      exact h.shape
    · rw [hd]
      exact hs
    · rw [hpend] at hq
      exact h.pending q (List.mem_of_mem_eraseIdx hq)

/-- Every effect of the footprint keeps `ShapeKept`: when it returns and when the process
dies at it. -/
theorem shapeKept_stable (id : Nat) (N : List (Link × Option BlobName)) :
    World.Stable (OnBlob id) (ShapeKept id N) where
  next := by
    intro e he w r w' hw hx
    have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
        ShapeKept id N v → ShapeKept id N v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), ShapeKept id N v →
        ShapeKept id N (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
    cases e with
    | issue q =>
      refine exec_issue_preserves (P := ShapeKept id N) hx ?_ hstep
      have hb := background_preserves (ShapeKept id N) hcongr hstep (fun _ => true)
        w.pending.length w hw
      refine ⟨hb.shape, hb.settled, fun p hpm => ?_⟩
      rcases List.mem_append.mp hpm with hpm | hpm
      · exact hb.pending p hpm
      · rw [List.mem_singleton.mp hpm]
        exact he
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
        ShapeKept id N v → ShapeKept id N v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), ShapeKept id N v →
        ShapeKept id N (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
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

/-- A crash state of a world that keeps the shape of a world at rest names what a crash state of
the world at rest names. -/
theorem crashStates_names {w₀ v : World} (hw : w₀.pending = [])
    (hv : ShapeKept id (nameShape w₀.disk) v) {d : Disk} (hd : crashStates v d) :
    ∃ d₀, crashStates w₀ d₀ ∧ ∀ P, d.names P = d₀.names P := by
  obtain ⟨order, choices, cuts, pick, bare, parts, hperm, rfl⟩ := hd
  have hall : ∀ r ∈ order, r.blob? = some id := by
    intro r hr
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp (hperm.mem_iff.mp hr)
    obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hx
    exact hv.pending p hp
  refine ⟨w₀.disk.crash cuts pick bare parts, ⟨[], choices, cuts, pick, bare, parts, ?_, rfl⟩,
    fun P => names_crash_of_shape ?_ _ _ _ _ _ _ _ P⟩
  · simp [inflight, hw]
  · rw [interruptAll_shape order choices v.disk hall hv.settled, hv.shape]

/--
A computation that stays on the blob behind `id` keeps every crash invariant that reads names
only, in every world it passes through: its crash states name what the crash states of a world
at rest `w0` name, as long as it starts with the shape of `w0`.

Premises: `m.Within (OnBlob id)`, a world `w0` at rest whose crash states meet `I`, and the
start `w` keeps the shape of `w0` (`ShapeKept`).
-/
theorem onBlob_keeps_names {α : Type} {m : M α} (hm : m.Within (OnBlob id)) {w₀ : World}
    (hw₀ : w₀.pending = []) (hw : ShapeKept id (nameShape w₀.disk) w) {I : Disk → Prop}
    (hI : NamesOnly I) (h : CrashSafe I w₀) : m.Always (CrashSafe I) w :=
  (M.Within.always (shapeKept_stable id (nameShape w₀.disk)) hm hw).mono fun _ hv d hd =>
    let ⟨d₀, hd₀, he⟩ := crashStates_names hw₀ hv hd
    hI d₀ d (fun P => (he P).symm) (h d₀ hd₀)


/-! ## The walks of `Inner::commit` and `Inner::sync` -/

section walk

open Commonware.Glue Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedFootOps Commonware.Proofs.PagedClient
open commonware_runtime.utils.buffer.paged.writer (Writer Append)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.fixed (Inner)
open Commonware.Proofs.FixedJournal.R3Always (start_sync_walk commit_walk
  tail_start_always tame_of_rest)
open Commonware.Proofs.Durability
open commonware_storage.metadata (Config)

variable {A : Type} {G : Geom} {lo : Nat} {home : Config Unit} {k : U64}

/-- A request that a writer's `wait_for_sync` issues is a blob request on its handle. -/
theorem onBlob_of_wait {i c : Nat} {e : Eff}
    (h : Commonware.Proofs.PagedFrame.CountIo i c e ∨ Buf.BufEff e) : OnBlob i e := by
  rcases h with (h | ⟨u, rfl⟩) | h
  · cases e with
    | issue r => exact Commonware.Proofs.PagedLocal.onBlob_of_ownBlob h
    | _ => trivial
  · trivial
  · cases e <;> first | trivial | exact h.elim


/--
`Writable::start_sync` from a world at rest keeps every crash invariant that reads names only,
in every world it passes through: its wait and the start of the sync of the tail writer issue
blob requests on the handle of the tail only, and its exits keep every crash invariant.

Premises: as `R3Always.start_sync_always`, and `I` reads names only and holds at the start.
-/
theorem start_sync_names [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hpart : G.part ≠ home.partition) (blobs : Writable Storage) (n : U64) {w : World}
    (hr : Rest home w) (hh : Holds G lo blobs n k w) {I : Disk → Prop} (hI : NamesOnly I)
    (hs : CrashSafe I w) :
    (Writable.start_sync.closure_0 blobs).Always (SafeAt I) w := by
  obtain ⟨-, hfit, hsm, -, -, -, g, t, hk⟩ := id hh
  have hb := t.outside hpart
  have hset : ∀ f, w.disk.files[blobs.tail.blob.val.id]? = some f → f.link = .settled := by
    intro f hf
    rw [t.inv.held.plain.file] at hf
    cases hf
    exact t.inv.held.plain.settled
  have hS0 : ShapeKept blobs.tail.blob.val.id (nameShape w.disk) w :=
    ⟨rfl, hset, by rw [hr.rest.idle]; simp⟩
  -- The wait issues blob requests on the handle of the tail only, which keep the names.
  have hW := M.Within.always (shapeKept_stable _ _)
    ((Commonware.Proofs.PagedFrame.within_wait_for_sync blobs.tail fun c hc => by
      have h := t.inv.rel
      rw [hc] at h
      obtain ⟨tk, rfl⟩ := ticketState_of_rel h
      exact ⟨tk, rfl⟩).mono fun _ he => onBlob_of_wait he) hS0
  refine start_sync_walk hpart blobs n hr hh ⟨tame_of_rest hr, hs⟩
    fun _ _ hr₁ t₁ hs₁ hF₁ _ => ?_
  have hA := tail_start_always hr t₁ hb hk.1 hs₁ hfit hsm hF₁
  have hN := onBlob_keeps_names ((within_of_until (until_start_sync within_drop_close _
    t₁.inv.shape.fields hsm (tkOk_of_syncRel t₁.inv.rel))).mono
      fun _ he => Commonware.Proofs.PagedLocal.onBlob_of_ownBlob he) hr.rest.idle
    (hW.result_ok hr₁) hI hs
  exact (hA.and hN).mono fun _ h => (⟨h.1.1, h.2⟩ : SafeAt I _)

/--
`Inner::commit` from a world at rest keeps every crash invariant that reads names only, in
every world it passes through: the start of the sync of the blobs (`start_sync_names`), the
await of its handle and the exits keep it.

Premises: as `R3Always.commit_always`, and `I` reads names only and holds at the start.
-/
theorem commit_names [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (j : Inner Storage A) (k : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hh : Holds G lo j.blobs j.bounds.«end» k w)
    (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2) {I : Disk → Prop} (hI : NamesOnly I)
    (hs : CrashSafe I w) :
    (Inner.commit.closure_0 j).Always (SafeAt I) w :=
  commit_walk j k hr hpart hh hap h2 (start_sync_names hpart j.blobs j.bounds.«end» hr hh hI hs)

end walk


section walkSync

open Commonware.Glue Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real
open Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model
open Commonware.Proofs.Durability
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open Commonware.Proofs.FixedJournal.R3Always (tame_of_rest sync_walk)
open Commonware.Proofs.FixedJournal.R3Reboot (sync_frame_always)
open commonware_storage.metadata (Config)

variable {A : Type} {G : Geom} {lo : Nat} {home : Config Unit}

/-- `Checkpoint::persist` keeps every crash invariant local to another partition than the one
of the store, in every world it passes through. Premises: a usable store with room for one
commit and the keys 1, 2 and 3, a tame world. -/
theorem persist_keeps
    (cp : Checkpoint Storage) (ipb b wm : U64) {w : World}
    (hlive : (storeContract 0).Live cp.metadata w)
    (hroom : 0 < ((storeContract 0).abs cp.metadata).headroom)
    (hkeys : CpKeys ((storeContract 0).abs cp.metadata).staged) {q : String}
    (hq : q ≠ ((storeContract 0).abs cp.metadata).home.partition) {I : Disk → Prop}
    (hI : Disk.LocalTo q I) (ht : Tame w) (hs : CrashSafe I w) :
    (Checkpoint.persist.closure_0 cp ipb b wm).Always (SafeAt I) w := by
  have hfit := FixedJournal.Real.fits_persist_la hlive hkeys ipb b wm
  have hst := staged_persistS (storeContract 0) cp ipb b wm
  have habs := hst.1 ((storeContract 0).valid_of_live _ _ hlive)
  have hl' := hst.2.1 w hlive
  have hroom' : 0 < ((storeContract 0).abs
      (persistS (storeContract 0) cp ipb b wm).metadata).headroom := by
    rw [habs]; exact hroom
  have hq' : q ≠ ((storeContract 0).abs
      (persistS (storeContract 0) cp ipb b wm).metadata).home.partition := by
    rw [habs]; exact hq
  rw [persist_body (storeContract 0) _ _ _ _ ((storeContract 0).valid_of_live _ _ hlive),
    M.always_onDrop]
  exact sync_frame_always 0 _ hl' hroom' hfit hq' hI ht hs

/--
`Inner::sync` from a world at rest keeps every crash invariant that reads names only and is
local to a partition other than the one of the checkpoint store, in every world it passes
through: the start of the sync of the blobs (`start_sync_names`), the await of its handle,
the commit of the checkpoint (`persist_keeps`) and the exits keep it.

Premises: `SyncReady`, and `I` reads names only, is local to `q` other than the partition
of the store, and holds at the start.
-/
theorem sync_names [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) {q : String} (hq : q ≠ home.partition)
    {I : Disk → Prop} (hI : NamesOnly I) (hl : Disk.LocalTo q I) (hs : CrashSafe I w) :
    (Inner.sync.closure_0 j).Always (SafeAt I) w := by
  refine sync_walk j k hr
    (start_sync_names hr.part j.blobs j.bounds.«end» hr.rest hr.holds hI hs)
    fun _ w₂ hpost hv₂ => ?_
  obtain ⟨hkept₂, hkeep₂, hrest₂, -⟩ := hpost
  have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
    (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
  exact persist_keeps j.checkpoint j.perBlob j.bounds.start j.bounds.«end» hlive₂ hr.room
    hr.keys (by rw [hr.home]; exact hq) hl (tame_of_rest hrest₂) hv₂.2


end walkSync

end Commonware.Proofs.Interface.Journal.Real
