import Commonware.Runtime.NamesLaws
import Commonware.Runtime.BlobLaws

/-!
# What one request does to each object

A completion or an interruption changes the objects the request touches and no other, and it
adds at most one object at the end.

```text
 request            touches                                      can add
 read, scan         nothing                                      nothing
 write, resize,     the object behind its handle                 nothing
   sync, close
 open p n           the object linked under p/n, or the index    one object under p/n at
                    a new object gets (Disk.openIndex), and      the end, when the name
                    every unlinked object a crash could link     is free
                    under p/n
 remove p nm        every object linked under a target name,     nothing
                    and every unlinked object a crash could
                    link under one
```

`Disk.FileStep` says what happens to one object: an untouched object is the same object, a
name stays or is unlinked by a remove that targets it, a lease is never taken back, and the
bytes, the log and the mutation counter change in one of five ways (`File.DataStep`).
`Disk.complete_evolves` and `Disk.interrupt_evolves` prove it for every request, both fates
and every oracle answer. The frame rules in `FrameLaws` are corollaries.
-/

namespace Commonware.Runtime

/-! ## The touched set -/

/-- The partition a storage request names. A blob request names none. -/
def Request.part? : Request → Option String
  | .open p _ _ _ | .remove p _ | .scan p => some p
  | _ => none

/-- The names a request can unlink. -/
def Request.target : Request → BlobName → Bool
  | .remove p nm => removeTarget p nm
  | _ => fun _ => false

/-- The indexes whose object the completion or the interruption of a request can change. -/
def Request.touches (d : Disk) : Request → Nat → Prop
  | .read _ _ _, _ => False
  | .scan _, _ => False
  | .write id _ _ _, i => i = id
  | .resize id _, i => i = id
  | .sync id, i => i = id
  | .close id, i => i = id
  | .open p n _ _, i =>
    i = d.openIndex ⟨p, n⟩ ∨
      ∃ f, d.files[i]? = some f ∧ f.name = none ∧ f.link = .unsettled ⟨p, n⟩
  | .remove p nm, i =>
    ∃ f, d.files[i]? = some f ∧
      ((∃ n, f.name = some n ∧ removeTarget p nm n = true) ∨
        (f.name = none ∧ ∃ n, f.link = .unsettled n ∧ removeTarget p nm n = true))

/-! ## One object across one request -/

/--
What a completion does to the bytes, the log and the mutation counter of object `i`.

- `same`: nothing.
- `append`: a write or a resize of this handle logged mutations.
- `settle`: a sync of this handle made the log below its mark durable.
- `reopen`: an open cut the log like a crash. No request on the object was in flight.
- `fresh`: an open completed an unfinished creation. The object had no version.
-/
inductive File.DataStep (req : Request) (mark : Nat) (inflight : List Request) (i : Nat)
    (f f' : File) : Prop
  | same (hd : f'.durable = f.durable) (hl : f'.log = f.log) (hb : f'.base = f.base)
  | append (ms : List Mutation) (h : f' = { f with log := f.log ++ ms })
      (hr : req.logs? = some i)
  | settle (h : f' = f.settle (mark - f.base)) (hr : req = .sync i)
  | reopen (cuts : Nat → Cut) (h : f' = f.reopen cuts)
      (hi : ∀ r ∈ inflight, r.blob? ≠ some i) (hv : f.version ≠ none)
  | fresh (hv : f.version = none) (hd : f'.durable = #[]) (hl : f'.log = []) (hb : f'.base = 0)

/-- What the completion or the interruption of `req` on disk `d` does to object `i`. -/
structure Disk.FileStep (d : Disk) (req : Request) (mark : Nat) (inflight : List Request)
    (i : Nat) (f f' : File) : Prop where
  untouched : ¬ req.touches d i → f' = f
  name : f'.name = f.name ∨ (f'.name = none ∧ ∃ n, f.name = some n ∧ req.target n = true)
  link : f'.link = f.link ∨ f'.link = .settled ∨
    ∃ n, f.name = some n ∧ req.target n = true ∧ f'.link = .unsettled n
  lease : f.lease ≠ .absent → f'.lease ≠ .absent
  data : File.DataStep req mark inflight i f f'

/-- The same indexes hold objects, and each object is related to the object it was. -/
def Disk.Pointwise (S : Nat → File → File → Prop) (d D : Disk) : Prop :=
  ∀ i : Nat, (∀ f, d.files[i]? = some f → ∃ f', D.files[i]? = some f' ∧ S i f f') ∧
    ∀ f', D.files[i]? = some f' → ∃ f, d.files[i]? = some f

/--
The object an open adds at the end. Its index is the one the open touches, its name is the
name of the open and no object had it, and it is empty.
-/
structure Disk.NewFile (d : Disk) (req : Request) (g : File) : Prop where
  touched : req.touches d d.files.length
  name : ∃ p n vlo vhi, req = .open p n vlo vhi ∧ g.name = some ⟨p, n⟩ ∧
    (g.link = .settled ∨ g.link = .unsettled ⟨p, n⟩)
  free : ∀ n, g.name = some n →
    ∀ (i : Nat) (f : File), d.files[i]? = some f → f.name ≠ some n
  empty : g.durable = #[] ∧ g.log = [] ∧ g.base = 0

/-- Each object took one step of `req`, and at most one new object was added at the end. -/
def Disk.Evolves (d : Disk) (req : Request) (mark : Nat) (inflight : List Request) (D : Disk) :
    Prop :=
  Disk.Pointwise (d.FileStep req mark inflight) d D ∨
    ∃ D₀ g, Disk.Pointwise (d.FileStep req mark inflight) d D₀ ∧
      D.files = D₀.files ++ [g] ∧ d.NewFile req g

end Commonware.Runtime

namespace Commonware.Runtime

variable {d D : Disk} {req : Request} {mark : Nat} {inflight : List Request}

/-! ## Steps of single objects -/

theorem Disk.FileStep.refl (d : Disk) (req : Request) (mark : Nat) (inflight : List Request)
    (i : Nat) (f : File) : d.FileStep req mark inflight i f f :=
  ⟨fun _ => rfl, .inl rfl, .inl rfl, fun h => h, .same rfl rfl rfl⟩

private theorem touches_of_logs {id : Nat} (hr : req.logs? = some id) : req.touches d id := by
  cases req <;> simp_all [Request.logs?, Request.touches]

private theorem step_log {id : Nat} (f : File) (hr : req.logs? = some id) (ms : List Mutation) :
    d.FileStep req mark inflight id f { f with log := f.log ++ ms } :=
  ⟨fun h => absurd (touches_of_logs hr) h, .inl rfl, .inl rfl, fun h => h, .append ms rfl hr⟩

private theorem step_settle (id : Nat) (f : File) :
    d.FileStep (.sync id) mark inflight id f (f.settle (mark - f.base)) :=
  ⟨fun h => absurd (show id = id from rfl) h, .inl rfl, .inl rfl, fun h => h, .settle rfl rfl⟩

private theorem step_release (id : Nat) (f : File) :
    d.FileStep (.close id) mark inflight id f { f with lease := .released } :=
  ⟨fun h => absurd (show id = id from rfl) h, .inl rfl, .inl rfl, (fun _ h => by cases h),
    .same rfl rfl rfl⟩

private theorem step_claim (p : String) (n : Bytes) (vlo vhi : Nat) {i : Nat} {f : File}
    (hf : d.files[i]? = some f) :
    d.FileStep (.open p n vlo vhi) mark inflight i f
      (if f.name.isNone && f.link == .unsettled ⟨p, n⟩ then { f with link := .settled }
        else f) := by
  split
  · rename_i hc
    simp only [Bool.and_eq_true, Option.isNone_iff_eq_none, beq_iff_eq] at hc
    exact ⟨fun h => absurd (Or.inr ⟨f, hf, hc.1, hc.2⟩) h, .inl rfl, .inr (.inl rfl),
      fun h => h, .same rfl rfl rfl⟩
  · exact .refl _ _ _ _ _ _

private theorem openIndex_of_find {k : BlobName} {id : Nat} {f : File}
    (hfind : d.find k = some (id, f)) : d.openIndex k = id := by
  simp [Disk.openIndex, hfind]

private theorem step_fresh {p : String} {n : Bytes} {vlo vhi id : Nat} {f : File}
    (hfind : d.find ⟨p, n⟩ = some (id, f)) (hv : f.version = none) (v : Nat) :
    d.FileStep (.open p n vlo vhi) mark inflight id f
      (.fresh ⟨p, n⟩ (some v) .settled false .held) :=
  ⟨fun h => absurd (Or.inl (openIndex_of_find hfind).symm) h,
    .inl (Disk.find_some hfind).2.1.symm, .inr (.inl rfl), (fun _ h => by cases h),
    .fresh hv rfl rfl rfl⟩

private theorem step_reopen {p : String} {n : Bytes} {vlo vhi id v : Nat} {f : File}
    (hfind : d.find ⟨p, n⟩ = some (id, f)) (hv : f.version = some v)
    (hinf : ¬ inflight.any (fun r => r.blob? == some id) = true) (cuts : Nat → Cut) :
    d.FileStep (.open p n vlo vhi) mark inflight id f (f.reopen cuts) :=
  ⟨fun h => absurd (Or.inl (openIndex_of_find hfind).symm) h, .inl rfl, .inr (.inl rfl),
    (fun _ h => by cases h),
    .reopen cuts rfl (fun r hr hb => hinf (List.any_eq_true.mpr ⟨r, hr, by simp [hb]⟩))
      (by rw [hv]; simp)⟩

private theorem step_version {p : String} {n : Bytes} {vlo vhi id : Nat} {f : File}
    (hfind : d.find ⟨p, n⟩ = some (id, f)) (v : Nat) :
    d.FileStep (.open p n vlo vhi) mark inflight id f
      { f with version := some v, tentative := true } :=
  ⟨fun h => absurd (Or.inl (openIndex_of_find hfind).symm) h, .inl rfl, .inl rfl, fun h => h,
    .same rfl rfl rfl⟩

private theorem step_remove (p : String) (nm : Option Bytes) {i : Nat} {f : File}
    (hf : d.files[i]? = some f) :
    d.FileStep (.remove p nm) mark inflight i f (f.remove (removeTarget p nm)) := by
  unfold File.remove
  split
  · rename_i n hn
    split
    · rename_i ht
      exact ⟨fun h => absurd ⟨f, hf, .inl ⟨n, hn, ht⟩⟩ h, .inr ⟨rfl, n, hn, ht⟩,
        .inr (.inl rfl), fun h => h, .same rfl rfl rfl⟩
    · exact .refl _ _ _ _ _ _
  · rename_i n hn hl
    split
    · rename_i ht
      exact ⟨fun h => absurd ⟨f, hf, .inr ⟨hn, n, hl, ht⟩⟩ h, .inl rfl, .inr (.inl rfl),
        fun h => h, .same rfl rfl rfl⟩
    · exact .refl _ _ _ _ _ _
  · exact .refl _ _ _ _ _ _

private theorem step_ghost (p : String) (nm : Option Bytes) {i : Nat} {f : File}
    (hf : d.files[i]? = some f) :
    d.FileStep (.remove p nm) mark inflight i f (f.ghost (removeTarget p nm)) := by
  unfold File.ghost
  split
  · rename_i n hn
    split
    · rename_i ht
      exact ⟨fun h => absurd ⟨f, hf, .inl ⟨n, hn, ht⟩⟩ h, .inr ⟨rfl, n, hn, ht⟩,
        .inr (.inr ⟨n, hn, ht, rfl⟩), fun h => h, .same rfl rfl rfl⟩
    · exact .refl _ _ _ _ _ _
  · exact .refl _ _ _ _ _ _

end Commonware.Runtime


namespace Commonware.Runtime

variable {d D : Disk} {req : Request} {mark : Nat} {inflight : List Request}
  {S : Nat → File → File → Prop}

/-! ## Steps of whole disks -/

private theorem pw_refl : Disk.Pointwise (d.FileStep req mark inflight) d d :=
  fun _ => ⟨fun f hf => ⟨f, hf, .refl _ _ _ _ _ _⟩, fun f hf => ⟨f, hf⟩⟩

private theorem pw_files {D' : Disk} (h : Disk.Pointwise S d D) (hD : D'.files = D.files) :
    Disk.Pointwise S d D' := by
  intro i
  rw [hD]
  exact h i

private theorem pw_mapIdx (g : Nat → File → File)
    (hg : ∀ i f, d.files[i]? = some f → S i f (g i f)) :
    Disk.Pointwise S d { d with files := d.files.mapIdx g } := by
  intro i
  refine ⟨fun f hf => ⟨g i f, by simp [List.getElem?_mapIdx, hf], hg i f hf⟩,
    fun f' hf' => ?_⟩
  simp only [List.getElem?_mapIdx, Option.map_eq_some_iff] at hf'
  obtain ⟨f, hf, -⟩ := hf'
  exact ⟨f, hf⟩

private theorem pw_map (g : File → File) (hg : ∀ i f, d.files[i]? = some f → S i f (g f)) :
    Disk.Pointwise S d (d.mapFiles g) := by
  intro i
  refine ⟨fun f hf => ⟨g f, by simp [Disk.mapFiles, hf], hg i f hf⟩, fun f' hf' => ?_⟩
  simp only [Disk.mapFiles, List.getElem?_map, Option.map_eq_some_iff] at hf'
  obtain ⟨f, hf, -⟩ := hf'
  exact ⟨f, hf⟩

private theorem pw_set {id : Nat} {f g : File} (h : Disk.Pointwise S d D)
    (hf : d.files[id]? = some f) (hg : S id f g) : Disk.Pointwise S d (D.setFile id g) := by
  intro i
  obtain ⟨f₀, hf₀, -⟩ := (h id).1 f hf
  have hlt : id < D.files.length := (List.getElem?_eq_some_iff.mp hf₀).1
  by_cases hi : id = i
  · subst hi
    refine ⟨fun f₁ hf₁ => ⟨g, by simp [Disk.setFile, hlt], ?_⟩, fun _ _ => ⟨f, hf⟩⟩
    rw [hf] at hf₁
    simp only [Option.some.injEq] at hf₁
    subst hf₁
    exact hg
  · simp only [Disk.setFile, List.getElem?_set_ne hi]
    exact h i

private theorem pw_logMuts {id : Nat} {f : File} (hf : d.handle? id = some f)
    (hr : req.logs? = some id) (ms : List Mutation) :
    Disk.Pointwise (d.FileStep req mark inflight) d (d.logMuts id ms) := by
  have hfile := (Disk.handle?_some hf).1
  unfold Disk.logMuts
  rw [hfile]
  exact pw_set pw_refl hfile (step_log f hr ms)

private theorem pw_claim (p : String) (n : Bytes) (vlo vhi : Nat) :
    Disk.Pointwise (d.FileStep (.open p n vlo vhi) mark inflight) d (d.claim ⟨p, n⟩) :=
  pw_map _ fun _ _ hf => step_claim p n vlo vhi hf

private theorem pw_remove (p : String) (nm : Option Bytes) :
    Disk.Pointwise (d.FileStep (.remove p nm) mark inflight) d
      (d.mapFiles (File.remove (removeTarget p nm))) :=
  pw_map _ fun _ _ hf => step_remove p nm hf

private theorem pw_ghost (p : String) (nm : Option Bytes) (pick : Nat → Bool) :
    Disk.Pointwise (d.FileStep (.remove p nm) mark inflight) d
      (d.ghostFiles (removeTarget p nm) pick) :=
  pw_mapIdx _ fun i f hf => by
    split
    · exact step_ghost p nm hf
    · exact .refl _ _ _ _ _ _

private theorem ev_pw (h : Disk.Pointwise (d.FileStep req mark inflight) d D) :
    d.Evolves req mark inflight D := .inl h

private theorem ev_refl : d.Evolves req mark inflight d := .inl pw_refl

private theorem ev_add {g : File} (h : Disk.Pointwise (d.FileStep req mark inflight) d D)
    (hg : d.NewFile req g) : d.Evolves req mark inflight (D.addFile g) :=
  .inr ⟨D, g, h, rfl, hg⟩

/-- The object an open adds under a free name. -/
private theorem newFile {p : String} {n : Bytes} (vlo vhi : Nat) (hfind : d.find ⟨p, n⟩ = none)
    (vr : Option Nat) (link : Link) (tentative : Bool) (lease : Lease)
    (hl : link = .settled ∨ link = .unsettled ⟨p, n⟩) :
    d.NewFile (.open p n vlo vhi) (File.fresh ⟨p, n⟩ vr link tentative lease) := by
  refine ⟨.inl (by simp [Disk.openIndex, hfind]), ⟨p, n, vlo, vhi, rfl, rfl, hl⟩,
    fun k hk => ?_, rfl, rfl, rfl⟩
  simp only [File.fresh, Option.some.injEq] at hk
  subst hk
  exact Disk.find_none hfind

end Commonware.Runtime


namespace Commonware.Runtime

/-! ## Every request evolves the disk -/

private theorem ev_failOpen (d : Disk) (p : String) (n : Bytes) (vlo vhi : Nat)
    (choice : Nat → Nat) (mark : Nat) (inflight : List Request) :
    d.Evolves (.open p n vlo vhi) mark inflight (d.failOpen p n vlo vhi choice).1 := by
  simp only [Disk.failOpen]
  repeat' split
  all_goals first
    | exact ev_refl
    | exact ev_pw (pw_files pw_refl (Disk.storage_addPart_files d p))
    | exact ev_add (pw_files pw_refl (Disk.storage_addPart_files d p))
        (newFile vlo vhi (by assumption) _ _ _ _ (.inr rfl))
    | exact ev_pw (pw_set pw_refl (Disk.find_some (by assumption)).1
        (step_version (by assumption) _))

/--
The frame of a completion. Each object took one step of the request, with either fate and for
every oracle answer, and at most one new object was added at the end.
-/
theorem Disk.complete_evolves (d : Disk) (req : Request) (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    d.Evolves req mark inflight (d.complete req mark fate inflight choice).2.1 := by
  cases req with
  | read id offset len =>
    simp only [Disk.complete, Disk.completeRead]
    repeat' split
    all_goals exact ev_refl
  | write id offset bytes sync =>
    simp only [Disk.complete, Disk.completeWrite]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_logMuts (by assumption) rfl _)
  | resize id len =>
    simp only [Disk.complete, Disk.completeResize]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_logMuts (by assumption) rfl _)
  | sync id =>
    simp only [Disk.complete, Disk.completeSync]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_set pw_refl (Disk.handle?_some (by assumption)).1 (step_settle id _))
  | close id =>
    simp only [Disk.complete, Disk.completeClose]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_set pw_refl (by assumption) (step_release id _))
  | «open» p n vlo vhi =>
    simp only [Disk.complete, Disk.completeOpen]
    cases fate with
    | some c => exact ev_failOpen d p n vlo vhi choice mark inflight
    | none =>
      dsimp only
      repeat' split
      all_goals first
        | exact ev_refl
        | exact ev_add (pw_files (pw_claim p n vlo vhi) (Disk.storage_addPart_files _ _))
            (newFile vlo vhi (by assumption) _ _ _ _ (.inl rfl))
        | exact ev_pw (pw_set (pw_files (pw_claim p n vlo vhi) (Disk.storage_addPart_files _ _))
            (Disk.find_some (by assumption)).1 (step_fresh (by assumption) (by assumption) _))
        | exact ev_pw (pw_set (pw_claim p n vlo vhi) (Disk.find_some (by assumption)).1
            (step_reopen (by assumption) (by assumption) (by assumption) _))
  | remove p name =>
    simp only [Disk.complete, Disk.completeRemove]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_files (pw_ghost p _ _) (Disk.storage_addPart_files _ _))
      | exact ev_pw (pw_files (pw_ghost p _ _) rfl)
      | exact ev_pw (pw_ghost p _ _)
      | exact ev_pw (pw_files (pw_remove p _) (Disk.storage_addPart_files _ _))
      | exact ev_pw (pw_files (pw_remove p _) rfl)
  | scan p =>
    simp only [Disk.complete, Disk.completeScan]
    repeat' split
    all_goals exact ev_refl

/-- The frame of an interruption: the same steps as a completion, for every `mark`. -/
theorem Disk.interrupt_evolves (d : Disk) (req : Request) (choice : Nat → Nat) (mark : Nat)
    (inflight : List Request) : d.Evolves req mark inflight (d.interrupt req choice) := by
  cases req with
  | write id offset bytes sync =>
    simp only [Disk.interrupt]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_logMuts (by assumption) rfl _)
  | resize id len =>
    simp only [Disk.interrupt]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_logMuts (by assumption) rfl _)
  | «open» p n vlo vhi => exact ev_failOpen d p n vlo vhi choice mark inflight
  | remove p name =>
    simp only [Disk.interrupt]
    split
    · exact ev_pw (pw_ghost p _ _)
    · exact ev_refl
  | read id offset len => exact ev_refl
  | sync id => exact ev_refl
  | close id => exact ev_refl
  | scan p => exact ev_refl

end Commonware.Runtime

