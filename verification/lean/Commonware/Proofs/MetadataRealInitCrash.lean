import Commonware.Proofs.MetadataRealInit
import Commonware.Runtime.NamesLaws

/-!
# Crash states around the requests of `init`

```text
 bytesAt d key          the visible bytes of the blob linked under key in d, empty if none

 request                crash states at its cut and after its completion
 open (any outcome)     show, under every name, the bytes some crash state before shows
 read, sync, close      are crash states of the world before
```

An open that fails or is cut may create the name, but only as an empty blob, which shows the
same bytes as no blob. So the durable entries of a store do not change through its opens.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue

/-- The bytes a disk shows under a name. A missing blob reads empty. -/
def bytesAt (d : Disk) (key : BlobName) : Bytes :=
  match d.find key with
  | some (_, f) => f.visible
  | none => #[]

theorem copyBytes_eq_bytesAt (d : Disk) (part : String) (i : Nat) :
    copyBytes d part i = bytesAt d ⟨part, nameOf i⟩ := rfl

/-- The durable entries are a function of the bytes under the two names. -/
theorem durableOf_congr {part : String} {d d' : Disk} (h : bytesAt d' = bytesAt d) :
    durableOf part d' = durableOf part d := by
  unfold durableOf
  simp only [copyBytes_eq_bytesAt, h]

/-- What a lookup sees of a file: its name and its visible bytes. -/
def fileView (f : File) : Option BlobName × Bytes := (f.name, f.visible)

/-- The bytes of the first entry under `key`. -/
def showAt (key : BlobName) : List (Option BlobName × Bytes) → Bytes
  | [] => #[]
  | (n, c) :: rest => if n = some key then c else showAt key rest

theorem bytesAt_eq_showAt (d : Disk) (key : BlobName) :
    bytesAt d key = showAt key (d.files.map fileView) := by
  obtain ⟨files, parts⟩ := d
  unfold bytesAt Disk.find Disk.lookup
  simp only
  induction files with
  | nil => rfl
  | cons f rest ih =>
    simp only [List.findIdx?_cons, List.map_cons, fileView, showAt]
    by_cases hn : f.name = some key
    · simp [hn]
    · simp only [hn, beq_iff_eq, ite_false]
      rw [← ih]
      cases hr : List.findIdx? (fun f => f.name == some key) rest with
      | none => simp
      | some id =>
        simp only [Option.map_some, List.getElem?_cons_succ]
        generalize rest[id]? = o
        cases o <;> rfl

/-- Disks whose files have the same names and visible bytes show the same bytes. -/
theorem bytesAt_congr {d d' : Disk} (h : d'.files.map fileView = d.files.map fileView) :
    bytesAt d' = bytesAt d := by
  funext key
  rw [bytesAt_eq_showAt, bytesAt_eq_showAt, h]

/-- One more file without bytes at the end changes nothing a lookup shows. -/
theorem showAt_append_empty (key : BlobName) (l : List (Option BlobName × Bytes))
    (n : Option BlobName) : showAt key (l ++ [(n, #[])]) = showAt key l := by
  induction l with
  | nil => simp [showAt]
  | cons x rest ih =>
    obtain ⟨m, c⟩ := x
    simp only [List.cons_append, showAt, ih]

/-! ## Old across steps -/

variable {w w' w'' : World}

theorem Old.trans {X : Type} {view : Disk → X} (h1 : Old view w w') (h2 : Old view w' w'') :
    Old view w w'' := by
  intro d'' hd''
  obtain ⟨d', hd', he'⟩ := h2 d'' hd''
  obtain ⟨d, hd, he⟩ := h1 d' hd'
  exact ⟨d, hd, he'.trans he⟩

theorem Old.map {X Y : Type} {view : Disk → X} (g : X → Y) (h : Old view w w') :
    Old (fun d => g (view d)) w w' := by
  intro d' hd'
  obtain ⟨d, hd, he⟩ := h d' hd'
  exact ⟨d, hd, congrArg g he⟩

/-- The durable entries follow the bytes under the two names. -/
theorem Old.durable {part : String} (h : Old bytesAt w w') : Old (durableOf part) w w' := by
  intro d' hd'
  obtain ⟨d, hd, he⟩ := h d' hd'
  exact ⟨d, hd, durableOf_congr he⟩

/-- Every crash state of `w'` is a crash state of `w`. -/
def Calm (w w' : World) : Prop := ∀ d, crashStates w' d → crashStates w d

theorem Calm.refl (w : World) : Calm w w := fun _ h => h

theorem Calm.trans (h1 : Calm w w') (h2 : Calm w' w'') : Calm w w'' :=
  fun d hd => h1 d (h2 d hd)

theorem Calm.old {X : Type} {view : Disk → X} (h : Calm w w') : Old view w w' :=
  fun d hd => ⟨d, h d hd, rfl⟩

/-- A world between two requests of `init`: nothing in flight, a disk of reachable shape. -/
structure Ready (w : World) : Prop where
  idle : w.pending = []
  fresh : w.Fresh
  wf : w.disk.WellFormed

theorem Ready.after (h : Ready w) (req : Request) : Ready (w.after req) where
  idle := by rw [World.after_pending]; exact h.idle
  fresh := h.fresh.after req
  wf := by
    rw [World.after_disk]
    exact h.wf.complete req _ _ _ _

theorem staysWithin_nil (req : Request) (fate : Option Nat) (choice : Nat → Nat) (d : Disk) :
    d.StaysWithin req fate choice [] := by
  unfold Disk.StaysWithin
  split
  · exact .inr (fun r hr => by simp at hr)
  · trivial

/-- The closure law for one awaited request: its completion adds no crash state to its cut. -/
theorem calm_after_cut (h : Ready w) (req : Request) : Calm (w.cutAt req) (w.after req) := by
  intro d hd
  rw [crashStates_after h.idle] at hd
  have h1 := (Disk.crashStates_nil _ _).mpr hd
  have h2 := Disk.complete_crashStates_subset h.wf req (w.disk.mark req)
    (World.fateOf (w.tape w.pos)) [] (fun j => w.tape (w.pos + 1 + j)) []
    (staysWithin_nil _ _ _ _) h1
  unfold crashStates inflight
  rw [World.cutAt_pending, h.idle]
  exact h2

/-- A read, a sync or a close that is cut leaves the crash states of the world before. -/
theorem calm_cut_quiet (h : Ready w) {req : Request} (hq : req.leavesNothing = true) :
    Calm w (w.cutAt req) :=
  fun d hd => (crashStates_cutAt_of_leavesNothing h.idle hq d).mp hd

/-- A read, a sync or a close that completed adds no crash state. -/
theorem calm_after_quiet (h : Ready w) {req : Request} (hq : req.leavesNothing = true) :
    Calm w (w.after req) :=
  (calm_cut_quiet h hq).trans (calm_after_cut h req)

end Commonware.Proofs.Metadata.Real
