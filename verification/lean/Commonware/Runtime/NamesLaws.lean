import Commonware.Runtime.ClosureDefs

/-!
# The shape of every reachable disk

```text
 shape             empty   complete   interrupt   crash    reboot
 namesDistinct     holds   kept       kept        holds*   kept
 settledDistinct   holds   NOT kept   .           holds*   kept
 unfinishedEmpty   holds   kept       kept        kept     kept
 linksAgree        holds   kept       kept        holds    kept
 WellFormed        holds   kept       kept        kept     kept

 holds*   when the disk before the crash has settledDistinct
```

A completion or an interrupted request changes each object in place and adds at most one
object at the end. The new object has a name that no object had before.

```text
 d.files    f0    f1    ...   fk
            |     |           |      one step each: the name stays or the request unlinks it,
            v     v           v      a lease stays, a durably removed object stays removed
 D.files    f0'   f1'   ...   fk'   [ g ]      g is a new object under a free name
```

`Disk.Reachable` is the least set of disks that holds the empty disk and is closed under
completion, crash and reboot. Every reachable disk is well formed, so the crash laws that ask
for a shape hold on every reachable disk without that hypothesis.
-/

namespace Commonware.Runtime

/-! ## One object across one request -/

/-- A name without a committed version has no bytes, no pending mutation and no handle. -/
private def File.unfinishedOk (f : File) : Prop :=
  f.version = none → f.durable = #[] ∧ f.log = [] ∧ f.lease = .absent

/-- An unsettled entry is for the name the object has or had. -/
private def File.linkOk (f : File) : Prop :=
  ∀ k, f.link = .unsettled k → f.name = none ∨ f.name = some k

/-- What a request that unlinks only the names in `target` can do to one object. -/
private structure Step (target : BlobName → Bool) (f f' : File) : Prop where
  name : f'.name = f.name ∨ (f'.name = none ∧ ∃ n, f.name = some n ∧ target n = true)
  lease : f.lease ≠ .absent → f'.lease ≠ .absent
  gone : f.name = none → f.link = .settled → f'.link = .settled
  unfinished : f.unfinishedOk → f'.unfinishedOk
  links : f.linkOk → f'.linkOk

private theorem Step.refl (t : BlobName → Bool) (f : File) : Step t f f :=
  ⟨.inl rfl, id, fun _ h => h, id, id⟩

private theorem Step.name_back {t : BlobName → Bool} {f f' : File} {n : BlobName}
    (h : Step t f f') (hn : f'.name = some n) : f.name = some n := by
  rcases h.name with h1 | ⟨h1, -⟩
  · rw [← h1]; exact hn
  · rw [h1] at hn; cases hn

private theorem step_log {t : BlobName → Bool} {f : File} (hl : f.lease ≠ .absent)
    (ms : List Mutation) : Step t f { f with log := f.log ++ ms } :=
  ⟨.inl rfl, id, fun _ h => h, fun hu hv => absurd (hu hv).2.2 hl, id⟩

private theorem step_settle {t : BlobName → Bool} {f : File} (hl : f.lease ≠ .absent)
    (k : Nat) : Step t f (f.settle k) :=
  ⟨.inl rfl, id, fun _ h => h, fun hu hv => absurd (hu hv).2.2 hl, id⟩

private theorem step_release {t : BlobName → Bool} {f : File} (hl : f.lease = .held) :
    Step t f { f with lease := .released } := by
  refine ⟨.inl rfl, fun _ h => ?_, fun _ h => h, fun hu hv => ?_, id⟩
  · cases h
  · rw [(hu hv).2.2] at hl; cases hl

private theorem step_claim (t : BlobName → Bool) (key : BlobName) (f : File) :
    Step t f (if f.name.isNone && f.link == .unsettled key then { f with link := .settled }
      else f) := by
  split
  · refine ⟨.inl rfl, id, fun _ _ => rfl, id, fun _ k hk => ?_⟩
    cases hk
  · exact Step.refl t f

private theorem step_fresh {t : BlobName → Bool} {f : File} {key : BlobName}
    (hn : f.name = some key) (v : Nat) :
    Step t f (.fresh key (some v) .settled false .held) := by
  refine ⟨.inl hn.symm, fun _ h => ?_, fun _ _ => rfl, fun _ hv => ?_, fun _ k hk => ?_⟩
  · cases h
  · cases hv
  · cases hk

private theorem step_reopen {t : BlobName → Bool} {f : File} {v : Nat} (hv : f.version = some v)
    (cuts : Nat → Cut) : Step t f (f.reopen cuts) := by
  refine ⟨.inl rfl, fun _ h => ?_, fun _ _ => rfl, fun _ h => ?_, fun _ k hk => ?_⟩
  · cases h
  · have h' : f.version = none := h
    rw [hv] at h'; cases h'
  · cases hk

private theorem step_version (t : BlobName → Bool) (f : File) (v : Nat) :
    Step t f { f with version := some v, tentative := true } := by
  refine ⟨.inl rfl, id, fun _ h => h, fun _ hv => ?_, id⟩
  cases hv

private theorem step_remove (t : BlobName → Bool) (f : File) : Step t f (f.remove t) := by
  unfold File.remove
  split
  · rename_i n hn
    split
    · rename_i ht
      refine ⟨.inr ⟨rfl, n, hn, ht⟩, id, fun _ _ => rfl, id, fun _ k hk => ?_⟩
      cases hk
    · exact Step.refl t f
  · split
    · refine ⟨.inl rfl, id, fun _ _ => rfl, id, fun _ k hk => ?_⟩
      cases hk
    · exact Step.refl t f
  · exact Step.refl t f

private theorem step_ghost (t : BlobName → Bool) (f : File) : Step t f (f.ghost t) := by
  unfold File.ghost
  split
  · rename_i n hn
    split
    · rename_i ht
      refine ⟨.inr ⟨rfl, n, hn, ht⟩, id, fun h => ?_, id, fun _ _ _ => .inl rfl⟩
      rw [hn] at h; cases h
    · exact Step.refl t f
  · exact Step.refl t f

/-! ## A whole disk across one request -/

/-- The object behind a handle of this run has a lease. -/
private theorem handle_file {d : Disk} {id : Nat} {f : File} (hf : d.handle? id = some f) :
    d.files[id]? = some f ∧ f.lease ≠ .absent := by
  unfold Disk.handle? at hf
  split at hf
  · split at hf
    · cases hf
    · rename_i hfile hl
      simp only [Option.some.injEq] at hf
      subst hf
      exact ⟨hfile, hl⟩
  · cases hf

/-- The same indexes hold objects, and each object took one step. -/
private def Pointwise (t : BlobName → Bool) (d D : Disk) : Prop :=
  ∀ i : Nat, (∀ f, d.files[i]? = some f → ∃ f', D.files[i]? = some f' ∧ Step t f f') ∧
    ∀ f', D.files[i]? = some f' → ∃ f, d.files[i]? = some f

/-- A new object: its name is free, it is empty when unfinished, its entry is for its name. -/
private def Fresh (d : Disk) (g : File) : Prop :=
  (∀ n, g.name = some n → ∀ (i : Nat) (f : File), d.files[i]? = some f → f.name ≠ some n) ∧
    g.unfinishedOk ∧ g.linkOk

/-- Each object took one step, and at most one new object was added at the end. -/
private def Evolves (t : BlobName → Bool) (d D : Disk) : Prop :=
  Pointwise t d D ∨ ∃ D₀ g, Pointwise t d D₀ ∧ D.files = D₀.files ++ [g] ∧ Fresh d g

private theorem pw_refl {t : BlobName → Bool} {d : Disk} : Pointwise t d d :=
  fun _ => ⟨fun f hf => ⟨f, hf, Step.refl t f⟩, fun f hf => ⟨f, hf⟩⟩

private theorem pw_files {t : BlobName → Bool} {d D D' : Disk} (h : Pointwise t d D)
    (hD : D'.files = D.files) : Pointwise t d D' := by
  intro i
  rw [hD]
  exact h i

private theorem pw_mapIdx {t : BlobName → Bool} (d : Disk) (g : Nat → File → File)
    (hg : ∀ i f, Step t f (g i f)) : Pointwise t d { d with files := d.files.mapIdx g } := by
  intro i
  refine ⟨fun f hf => ⟨g i f, by simp [List.getElem?_mapIdx, hf], hg i f⟩, fun f' hf' => ?_⟩
  simp only [List.getElem?_mapIdx, Option.map_eq_some_iff] at hf'
  obtain ⟨f, hf, -⟩ := hf'
  exact ⟨f, hf⟩

private theorem pw_map {t : BlobName → Bool} (d : Disk) (g : File → File)
    (hg : ∀ f, Step t f (g f)) : Pointwise t d (d.mapFiles g) := by
  intro i
  refine ⟨fun f hf => ⟨g f, by simp [Disk.mapFiles, hf], hg f⟩, fun f' hf' => ?_⟩
  simp only [Disk.mapFiles, List.getElem?_map, Option.map_eq_some_iff] at hf'
  obtain ⟨f, hf, -⟩ := hf'
  exact ⟨f, hf⟩

private theorem pw_claim {t : BlobName → Bool} (d : Disk) (key : BlobName) :
    Pointwise t d (d.claim key) :=
  pw_map d _ (step_claim t key)

private theorem pw_remove (t : BlobName → Bool) (d : Disk) :
    Pointwise t d (d.mapFiles (File.remove t)) :=
  pw_map d _ (step_remove t)

private theorem pw_ghost (t : BlobName → Bool) (d : Disk) (pick : Nat → Bool) :
    Pointwise t d (d.ghostFiles t pick) :=
  pw_mapIdx d _ fun i f => by
    split
    · exact step_ghost t f
    · exact Step.refl t f

private theorem pw_set {t : BlobName → Bool} {d D : Disk} {id : Nat} {f g : File}
    (h : Pointwise t d D) (hf : d.files[id]? = some f) (hg : Step t f g) :
    Pointwise t d (D.setFile id g) := by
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

private theorem pw_logMuts {t : BlobName → Bool} {d : Disk} {id : Nat} {f : File}
    (hf : d.handle? id = some f) (ms : List Mutation) : Pointwise t d (d.logMuts id ms) := by
  obtain ⟨hfile, hl⟩ := handle_file hf
  unfold Disk.logMuts
  rw [hfile]
  exact pw_set pw_refl hfile (step_log hl ms)

private theorem ev_pw {t : BlobName → Bool} {d D : Disk} (h : Pointwise t d D) :
    Evolves t d D := .inl h

private theorem ev_refl {t : BlobName → Bool} {d : Disk} : Evolves t d d := .inl pw_refl

private theorem ev_add {t : BlobName → Bool} {d D : Disk} {g : File} (h : Pointwise t d D)
    (hg : Fresh d g) : Evolves t d (D.addFile g) := .inr ⟨D, g, h, rfl, hg⟩

private theorem fresh_file {d : Disk} {key : BlobName} (hfind : d.find key = none)
    (vr : Option Nat) (link : Link) (tentative : Bool) (lease : Lease)
    (hv : vr = none → lease = .absent) (hl : link = .settled ∨ link = .unsettled key) :
    Fresh d (File.fresh key vr link tentative lease) := by
  refine ⟨fun n hn => ?_, fun h => ⟨rfl, rfl, hv h⟩, fun k hk => ?_⟩
  · simp only [File.fresh, Option.some.injEq] at hn
    subst hn
    exact Disk.find_none hfind
  · rcases hl with rfl | rfl
    · cases hk
    · simp only [File.fresh, Link.unsettled.injEq] at hk
      subst hk
      exact .inr rfl

/-- Every old object is still behind its index, one step later. -/
private theorem ev_forward {t : BlobName → Bool} {d D : Disk} (h : Evolves t d D) {i : Nat}
    {f : File} (hf : d.files[i]? = some f) : ∃ f', D.files[i]? = some f' ∧ Step t f f' := by
  rcases h with h | ⟨D₀, g, h, hD, -⟩
  · exact (h i).1 f hf
  · obtain ⟨f', hf', hs⟩ := (h i).1 f hf
    have hlt : i < D₀.files.length := (List.getElem?_eq_some_iff.mp hf').1
    exact ⟨f', by rw [hD, List.getElem?_append_left hlt]; exact hf', hs⟩

/-- Every object is an old object one step later, except for one index that holds a new one. -/
private theorem ev_back {t : BlobName → Bool} {d D : Disk} (h : Evolves t d D) :
    ∃ m : Nat, ∀ (i : Nat) (f' : File), D.files[i]? = some f' →
      (∃ f, d.files[i]? = some f ∧ Step t f f') ∨ (i = m ∧ Fresh d f') := by
  have back : ∀ {D₀ : Disk}, Pointwise t d D₀ → ∀ (i : Nat) (f' : File),
      D₀.files[i]? = some f' → ∃ f, d.files[i]? = some f ∧ Step t f f' := by
    intro D₀ h i f' hf'
    obtain ⟨f, hf⟩ := (h i).2 f' hf'
    obtain ⟨f'', hf'', hs⟩ := (h i).1 f hf
    rw [hf'] at hf''
    simp only [Option.some.injEq] at hf''
    subst hf''
    exact ⟨f, hf, hs⟩
  rcases h with h | ⟨D₀, g, h, hD, hg⟩
  · exact ⟨0, fun i f' hf' => .inl (back h i f' hf')⟩
  · refine ⟨D₀.files.length, fun i f' hf' => ?_⟩
    rw [hD, List.getElem?_append] at hf'
    split at hf'
    · exact .inl (back h i f' hf')
    · rw [List.getElem?_singleton] at hf'
      split at hf'
      · simp only [Option.some.injEq] at hf'
        subst hf'
        exact .inr ⟨by omega, hg⟩
      · cases hf'

private theorem nd_of_ev {t : BlobName → Bool} {d D : Disk} (h : d.namesDistinct)
    (he : Evolves t d D) : D.namesDistinct := by
  obtain ⟨m, hm⟩ := ev_back he
  intro i j f' g' n hf' hg' hfn hgn
  rcases hm i f' hf' with ⟨f, hf, hsf⟩ | ⟨hi, hnew⟩
  · rcases hm j g' hg' with ⟨g, hg, hsg⟩ | ⟨-, hnew⟩
    · exact h i j f g n hf hg (hsf.name_back hfn) (hsg.name_back hgn)
    · exact absurd (hsf.name_back hfn) (hnew.1 n hgn i f hf)
  · rcases hm j g' hg' with ⟨g, hg, hsg⟩ | ⟨hj, -⟩
    · exact absurd (hsg.name_back hgn) (hnew.1 n hfn j g hg)
    · omega

private theorem ue_of_ev {t : BlobName → Bool} {d D : Disk} (h : d.unfinishedEmpty)
    (he : Evolves t d D) : D.unfinishedEmpty := by
  obtain ⟨m, hm⟩ := ev_back he
  intro i f' hf'
  rcases hm i f' hf' with ⟨f, hf, hs⟩ | ⟨-, hnew⟩
  · exact hs.unfinished (h i f hf)
  · exact hnew.2.1

private theorem la_of_ev {t : BlobName → Bool} {d D : Disk} (h : d.linksAgree)
    (he : Evolves t d D) : D.linksAgree := by
  obtain ⟨m, hm⟩ := ev_back he
  intro i f' k hf'
  rcases hm i f' hf' with ⟨f, hf, hs⟩ | ⟨-, hnew⟩
  · exact hs.links (fun k => h i f k hf) k
  · exact hnew.2.2 k

/-! ## Every request evolves the disk -/

/-- The names a request can unlink. -/
private def reqTarget : Request → BlobName → Bool
  | .remove p nm => removeTarget p nm
  | _ => fun _ => false

private theorem ev_failOpen (t : BlobName → Bool) (d : Disk) (p : String) (n : Bytes)
    (vlo vhi : Nat) (choice : Nat → Nat) : Evolves t d (d.failOpen p n vlo vhi choice).1 := by
  simp only [Disk.failOpen]
  repeat' split
  all_goals first
    | exact ev_refl
    | exact ev_pw (pw_files pw_refl (Disk.storage_addPart_files d p))
    | exact ev_add (pw_files pw_refl (Disk.storage_addPart_files d p))
        (fresh_file (by assumption) _ _ _ _ (fun _ => rfl) (.inr rfl))
    | exact ev_pw (pw_set pw_refl (Disk.find_some (by assumption)).1 (step_version _ _ _))

private theorem ev_complete (d : Disk) (req : Request) (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    Evolves (reqTarget req) d (d.complete req mark fate inflight choice).2.1 := by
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
      | exact ev_pw (pw_logMuts (by assumption) _)
  | resize id len =>
    simp only [Disk.complete, Disk.completeResize]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_logMuts (by assumption) _)
  | sync id =>
    simp only [Disk.complete, Disk.completeSync]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_set pw_refl (handle_file (by assumption)).1
          (step_settle (handle_file (by assumption)).2 _))
  | close id =>
    simp only [Disk.complete, Disk.completeClose]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_set pw_refl (by assumption) (step_release (by assumption)))
  | «open» p n vlo vhi =>
    simp only [Disk.complete, Disk.completeOpen]
    cases fate with
    | some c => exact ev_failOpen _ d p n vlo vhi choice
    | none =>
      dsimp only
      repeat' split
      all_goals first
        | exact ev_refl
        | exact ev_add (pw_files (pw_claim _ _) (Disk.storage_addPart_files _ _))
            (fresh_file (by assumption) _ _ _ _ (fun h => by cases h) (.inl rfl))
        | exact ev_pw (pw_set (pw_files (pw_claim _ _) (Disk.storage_addPart_files _ _))
            (Disk.find_some (by assumption)).1
            (step_fresh (Disk.find_some (by assumption)).2.1 _))
        | exact ev_pw (pw_set (pw_claim _ _) (Disk.find_some (by assumption)).1
            (step_reopen (by assumption) _))
  | remove p name =>
    simp only [Disk.complete, Disk.completeRemove, reqTarget]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_files (pw_ghost _ _ _) (Disk.storage_addPart_files _ _))
      | exact ev_pw (pw_files (pw_ghost _ _ _) rfl)
      | exact ev_pw (pw_ghost _ _ _)
      | exact ev_pw (pw_files (pw_remove _ _) (Disk.storage_addPart_files _ _))
      | exact ev_pw (pw_files (pw_remove _ _) rfl)
  | scan p =>
    simp only [Disk.complete, Disk.completeScan]
    repeat' split
    all_goals exact ev_refl

private theorem ev_interrupt (d : Disk) (req : Request) (choice : Nat → Nat) :
    Evolves (reqTarget req) d (d.interrupt req choice) := by
  cases req with
  | write id offset bytes sync =>
    simp only [Disk.interrupt]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_logMuts (by assumption) _)
  | resize id len =>
    simp only [Disk.interrupt]
    repeat' split
    all_goals first
      | exact ev_refl
      | exact ev_pw (pw_logMuts (by assumption) _)
  | «open» p n vlo vhi => exact ev_failOpen _ d p n vlo vhi choice
  | remove p name =>
    simp only [Disk.interrupt, reqTarget]
    split
    · exact ev_pw (pw_ghost _ _ _)
    · exact ev_refl
  | read id offset len => exact ev_refl
  | sync id => exact ev_refl
  | close id => exact ev_refl
  | scan p => exact ev_refl

/-! ## Names -/

/-- The empty disk has no names. -/
theorem Disk.namesDistinct_empty : Disk.empty.namesDistinct := by
  intro i j f g n hf
  simp [Disk.empty] at hf

/-- Every completion keeps the linked names distinct. -/
theorem Disk.namesDistinct_complete {d : Disk} (h : d.namesDistinct) (req : Request)
    (mark : Nat) (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    (d.complete req mark fate inflight choice).2.1.namesDistinct :=
  nd_of_ev h (ev_complete d req mark fate inflight choice)

/-- A request that a crash interrupts keeps the linked names distinct. -/
theorem Disk.namesDistinct_interrupt {d : Disk} (h : d.namesDistinct) (req : Request)
    (choice : Nat → Nat) : (d.interrupt req choice).namesDistinct :=
  nd_of_ev h (ev_interrupt d req choice)

/-- Any list of interrupted requests keeps the linked names distinct. -/
theorem Disk.namesDistinct_interruptAll {d : Disk} (h : d.namesDistinct) (order : List Request)
    (choices : Nat → Nat → Nat) : (Disk.interruptAll order choices d).namesDistinct := by
  induction order generalizing choices d with
  | nil => exact h
  | cons req rest ih => exact ih (Disk.namesDistinct_interrupt h req (choices 0)) _

/-- A new run sees the same names. -/
theorem Disk.namesDistinct_reboot {d : Disk} (h : d.namesDistinct) : d.reboot.namesDistinct := by
  intro i j f' g' n hf' hg' hfn hgn
  simp only [Disk.reboot, Disk.mapFiles, List.getElem?_map, Option.map_eq_some_iff] at hf' hg'
  obtain ⟨f, hf, rfl⟩ := hf'
  obtain ⟨g, hg, rfl⟩ := hg'
  exact h i j f g n hf hg hfn hgn

/-- A crash leaves at most one object per name when the durably held names are distinct. -/
theorem Disk.namesDistinct_crash {d : Disk} (h : d.settledDistinct) (cuts : Nat → Nat → Cut)
    (pick : BlobName → Nat) (bare : BlobName → Bool) (parts : List String) :
    (d.crash cuts pick bare parts).namesDistinct :=
  crash_names_unique cuts pick bare parts h

/-- Every crash state has at most one object per name, whatever was in flight. -/
theorem Disk.namesDistinct_crashStates {d d' : Disk} (h : d.namesDistinct)
    {inflight : List (Request × Nat)} (hc : d.crashStates inflight d') : d'.namesDistinct := by
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := hc
  exact Disk.namesDistinct_crash (Disk.namesDistinct_interruptAll h order choices).settled _ _ _ _

/-- The empty disk holds no name durably. -/
theorem Disk.settledDistinct_empty : Disk.empty.settledDistinct :=
  Disk.namesDistinct_empty.settled

/-- A new run durably holds the same names. -/
theorem Disk.settledDistinct_reboot {d : Disk} (h : d.settledDistinct) :
    d.reboot.settledDistinct := by
  intro i j f' g' n hf' hg' hfl hgl hfn hgn
  simp only [Disk.reboot, Disk.mapFiles, List.getElem?_map, Option.map_eq_some_iff] at hf' hg'
  obtain ⟨f, hf, rfl⟩ := hf'
  obtain ⟨g, hg, rfl⟩ := hg'
  exact h i j f g n hf hg hfl hgl hfn hgn

/-- The names a crash state durably holds are distinct. -/
theorem Disk.settledDistinct_crash {d : Disk} (h : d.settledDistinct) (cuts : Nat → Nat → Cut)
    (pick : BlobName → Nat) (bare : BlobName → Bool) (parts : List String) :
    (d.crash cuts pick bare parts).settledDistinct :=
  (Disk.namesDistinct_crash h cuts pick bare parts).settled

/-- Two objects under the name p: the first unfinished and unsettled, the second settled. -/
private def twoNames : Disk :=
  { files := [File.fresh ⟨"p", #[0]⟩ none (.unsettled ⟨"p", #[0]⟩) false .absent,
      File.fresh ⟨"p", #[0]⟩ none .settled false .absent],
    parts := [] }

/--
Distinct durable names alone do not survive a completion. An Ok open of a name whose first
holder is unsettled settles that holder while a later object holds the same name durably.
-/
theorem Disk.settledDistinct_complete_needs_namesDistinct :
    ∃ (d : Disk) (req : Request) (mark : Nat) (inflight : List Request) (choice : Nat → Nat),
      d.settledDistinct ∧ ¬ (d.complete req mark none inflight choice).2.1.settledDistinct := by
  refine ⟨twoNames, .open "p" #[0] 0 0, 0, [], fun _ => 0, ?_, ?_⟩
  · intro i j f g n hf hg hfl hgl _ _
    match i, j with
    | 0, _ =>
      simp only [twoNames, List.getElem?_cons_zero, Option.some.injEq] at hf
      subst hf
      cases hfl
    | _ + 1, 0 =>
      simp only [twoNames, List.getElem?_cons_zero, Option.some.injEq] at hg
      subst hg
      cases hgl
    | 1, 1 => rfl
    | i + 2, _ => simp [twoNames] at hf
    | _ + 1, j + 2 => simp [twoNames] at hg
  · intro h
    have hfind : twoNames.find ⟨"p", #[0]⟩ =
        some (0, File.fresh ⟨"p", #[0]⟩ none (.unsettled ⟨"p", #[0]⟩) false .absent) := by
      decide
    have hv : validPartition "p" = true := by simp [validPartition]
    have hn : namesFit "p" (some #[0]) = true := by first | decide | rfl | simp [namesFit]
    have hopen := open_unfinished_name twoNames "p" #[0] 0 0 0 [] (fun _ => 0) 0 _ hfind rfl hv hn
      (Nat.le_refl 0)
    rw [hopen] at h
    have := h 0 1 _ _ ⟨"p", #[0]⟩ rfl rfl rfl rfl rfl rfl
    cases this

/-! ## The well-formed shape -/

/-- The empty disk has no unfinished name. -/
theorem Disk.unfinishedEmpty_empty : Disk.empty.unfinishedEmpty := by
  intro i f hf
  simp [Disk.empty] at hf

/-- Every completion keeps unfinished names empty and without a handle. -/
theorem Disk.unfinishedEmpty_complete {d : Disk} (h : d.unfinishedEmpty) (req : Request)
    (mark : Nat) (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    (d.complete req mark fate inflight choice).2.1.unfinishedEmpty :=
  ue_of_ev h (ev_complete d req mark fate inflight choice)

/-- A request that a crash interrupts keeps unfinished names empty and without a handle. -/
theorem Disk.unfinishedEmpty_interrupt {d : Disk} (h : d.unfinishedEmpty) (req : Request)
    (choice : Nat → Nat) : (d.interrupt req choice).unfinishedEmpty :=
  ue_of_ev h (ev_interrupt d req choice)

/-- A new run keeps unfinished names empty. It holds no handle at all. -/
theorem Disk.unfinishedEmpty_reboot {d : Disk} (h : d.unfinishedEmpty) :
    d.reboot.unfinishedEmpty := by
  intro i f' hf' hv
  simp only [Disk.reboot, Disk.mapFiles, List.getElem?_map, Option.map_eq_some_iff] at hf'
  obtain ⟨f, hf, rfl⟩ := hf'
  obtain ⟨hd, hl, -⟩ := h i f hf hv
  exact ⟨hd, hl, rfl⟩

/-- An object without a version and without bytes has no bytes after its entry is settled. -/
private theorem resolve_bytes {f : File} (hu : f.unfinishedOk) (keep bare : Bool)
    (hv : (f.resolve keep bare).version = none) :
    (f.resolve keep bare).durable = #[] ∧ (f.resolve keep bare).log = [] := by
  have hg : ∀ c : Bool, (if c then f.bare else f).version = none →
      (if c then f.bare else f).durable = #[] ∧ (if c then f.bare else f).log = [] := by
    intro c hc
    cases c
    · exact ⟨(hu hc).1, (hu hc).2.1⟩
    · exact ⟨rfl, rfl⟩
  unfold File.resolve at hv ⊢
  cases hl : f.link with
  | settled =>
    rw [hl] at hv
    exact hg _ hv
  | unsettled n =>
    rw [hl] at hv
    cases keep <;> exact hg _ hv

/-- An object without a version and without bytes has no bytes after a crash. -/
private theorem crash_bytes {g : File} (cuts : Nat → Cut)
    (hg : g.version = none → g.durable = #[] ∧ g.log = [])
    (hv : (g.crash cuts).version = none) : (g.crash cuts).durable = #[] := by
  unfold File.crash at hv ⊢
  split
  · rename_i n hn
    rw [hn] at hv
    obtain ⟨hd, hl⟩ := hg hv
    simp only [hd, hl, crashLog_nil]
  · rfl

/-- A crash leaves unfinished names empty. No object has a handle after a crash. -/
theorem Disk.unfinishedEmpty_crash {d : Disk} (h : d.unfinishedEmpty) (cuts : Nat → Nat → Cut)
    (pick : BlobName → Nat) (bare : BlobName → Bool) (parts : List String) :
    (d.crash cuts pick bare parts).unfinishedEmpty := by
  intro i g hg hv
  obtain ⟨hlog, -, -, hlease, -⟩ := crash_file_shape cuts pick bare parts hg
  refine ⟨?_, hlog, hlease⟩
  rw [Disk.crash_getElem?, Option.map_eq_some_iff] at hg
  obtain ⟨f, hf, rfl⟩ := hg
  exact crash_bytes _ (resolve_bytes (h i f hf) _ _) hv

/-- A request that a crash interrupts keeps the shape of unsettled entries. -/
theorem Disk.linksAgree_interrupt {d : Disk} (h : d.linksAgree) (req : Request)
    (choice : Nat → Nat) : (d.interrupt req choice).linksAgree :=
  la_of_ev h (ev_interrupt d req choice)

/-- The empty disk is well formed. -/
theorem Disk.WellFormed.empty : Disk.empty.WellFormed :=
  ⟨Disk.namesDistinct_empty, Disk.linksAgree_empty, Disk.unfinishedEmpty_empty⟩

/-- Every completion of a request keeps a disk well formed. -/
theorem Disk.WellFormed.complete {d : Disk} (h : d.WellFormed) (req : Request) (mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    (d.complete req mark fate inflight choice).2.1.WellFormed :=
  ⟨Disk.namesDistinct_complete h.names req mark fate inflight choice,
    Disk.linksAgree_complete h.links req mark fate inflight choice,
    Disk.unfinishedEmpty_complete h.unfinished req mark fate inflight choice⟩

/-- A request that a crash interrupts keeps a disk well formed. -/
theorem Disk.WellFormed.interrupt {d : Disk} (h : d.WellFormed) (req : Request)
    (choice : Nat → Nat) : (d.interrupt req choice).WellFormed :=
  ⟨Disk.namesDistinct_interrupt h.names req choice, Disk.linksAgree_interrupt h.links req choice,
    Disk.unfinishedEmpty_interrupt h.unfinished req choice⟩

/-- Any list of interrupted requests keeps a disk well formed. -/
theorem Disk.WellFormed.interruptAll {d : Disk} (h : d.WellFormed) (order : List Request)
    (choices : Nat → Nat → Nat) : (Disk.interruptAll order choices d).WellFormed := by
  induction order generalizing choices d with
  | nil => exact h
  | cons req rest ih => exact ih (h.interrupt req (choices 0)) _

/-- A crash of a well-formed disk leaves a well-formed disk. -/
theorem Disk.WellFormed.crash {d : Disk} (h : d.WellFormed) (cuts : Nat → Nat → Cut)
    (pick : BlobName → Nat) (bare : BlobName → Bool) (parts : List String) :
    (d.crash cuts pick bare parts).WellFormed :=
  ⟨Disk.namesDistinct_crash h.names.settled cuts pick bare parts,
    Disk.linksAgree_crashStates ((d.crashStates_nil _).mpr ⟨cuts, pick, bare, parts, rfl⟩),
    Disk.unfinishedEmpty_crash h.unfinished cuts pick bare parts⟩

/-- Every crash state of a well-formed disk is well formed, whatever was in flight. -/
theorem Disk.WellFormed.crashStates {d d' : Disk} (h : d.WellFormed)
    {inflight : List (Request × Nat)} (hc : d.crashStates inflight d') : d'.WellFormed := by
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := hc
  exact (h.interruptAll order choices).crash cuts pick bare parts

/-- A new run starts from a well-formed disk. -/
theorem Disk.WellFormed.reboot {d : Disk} (h : d.WellFormed) : d.reboot.WellFormed :=
  ⟨Disk.namesDistinct_reboot h.names, Disk.linksAgree_reboot h.links,
    Disk.unfinishedEmpty_reboot h.unfinished⟩

/-! ## Reachable disks -/

/--
The disks a sequence of runs can reach: from the empty disk by completions, crashes with any
requests in flight, and reboots.
-/
inductive Disk.Reachable : Disk → Prop
  | empty : Disk.Reachable Disk.empty
  | complete {d : Disk} (h : Disk.Reachable d) (req : Request) (mark : Nat) (fate : Option Nat)
      (inflight : List Request) (choice : Nat → Nat) :
      Disk.Reachable (d.complete req mark fate inflight choice).2.1
  | crash {d d' : Disk} (h : Disk.Reachable d) (inflight : List (Request × Nat))
      (hc : d.crashStates inflight d') : Disk.Reachable d'
  | reboot {d : Disk} (h : Disk.Reachable d) : Disk.Reachable d.reboot

/-- Every reachable disk is well formed. -/
theorem Disk.Reachable.wellFormed {d : Disk} (h : d.Reachable) : d.WellFormed := by
  induction h with
  | empty => exact Disk.WellFormed.empty
  | complete _ req mark fate inflight choice ih => exact ih.complete req mark fate inflight choice
  | crash _ _ hc ih => exact ih.crashStates hc
  | reboot _ ih => exact ih.reboot

/-- A crash of a reachable disk leaves at most one blob per name. -/
theorem reachable_crash_names_unique {d : Disk} (hr : d.Reachable) (cuts : Nat → Nat → Cut)
    (pick : BlobName → Nat) (bare : BlobName → Bool) (parts : List String) :
    ∀ (i j : Nat) (f g : File) (n : BlobName),
      (d.crash cuts pick bare parts).files[i]? = some f →
      (d.crash cuts pick bare parts).files[j]? = some g → f.name = some n → g.name = some n →
      i = j :=
  crash_names_unique cuts pick bare parts hr.wellFormed.names.settled

/-- Every crash state of a reachable disk has at most one blob per name. -/
theorem reachable_crashStates_names_unique {d d' : Disk} (hr : d.Reachable)
    {inflight : List (Request × Nat)} (hc : d.crashStates inflight d') : d'.namesDistinct :=
  Disk.namesDistinct_crashStates hr.wellFormed.names hc

/--
"An Ok result indicates the blob is durably removed": after an Ok remove of a name on a
reachable disk no crash state has a blob under that name.
-/
theorem reachable_removed_blob_stays_removed {d d' d'' : Disk} {p : String} {nm : Bytes}
    {mark used : Nat} {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat}
    (hr : d.Reachable)
    (h : d.complete (.remove p (some nm)) mark fate inflight choice = (.unit (.Ok ()), d', used))
    (hc : d'.crashStates [] d'') : d''.lookup ⟨p, nm⟩ = none :=
  removed_blob_stays_removed hr.wellFormed.links h hc

/-- After an Ok remove of a partition on a reachable disk no crash state has a blob in it. -/
theorem reachable_removed_partition_stays_removed {d d' d'' : Disk} {p : String}
    {mark used : Nat} {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat}
    (hr : d.Reachable)
    (h : d.complete (.remove p none) mark fate inflight choice = (.unit (.Ok ()), d', used))
    (hc : d'.crashStates [] d'') : d''.names p = [] :=
  removed_partition_stays_removed hr.wellFormed.links h hc

/--
After an Ok open on a reachable disk, every crash state links the opened name to exactly one
object: the one behind the returned handle.
-/
theorem reachable_opened_blob_unique {d d' d'' : Disk} {p : String} {n : Bytes}
    {vlo vhi mark used : Nat} {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat}
    {b : Blob} {size v : Nat} (hr : d.Reachable)
    (h : d.complete (.open p n vlo vhi) mark fate inflight choice =
      (.opened (.Ok (b, size, v)), d', used))
    (hc : d'.crashStates [] d'') (i : Nat) :
    (∃ g, d''.files[i]? = some g ∧ g.name = some ⟨p, n⟩) ↔ i = b.id := by
  have hd' : (d.complete (.open p n vlo vhi) mark fate inflight choice).2.1 = d' := by rw [h]
  have hr' : d'.Reachable := hd' ▸ hr.complete _ mark fate inflight choice
  have hnd := (hr'.wellFormed.crashStates hc).names
  obtain ⟨f, -, hfile, -⟩ := opened_blob_survives_every_crash h hc
  constructor
  · rintro ⟨g, hg, hn⟩
    exact hnd i b.id g _ ⟨p, n⟩ hg hfile hn rfl
  · rintro rfl
    exact ⟨_, hfile, rfl⟩

/-! ## What a completion keeps of one object -/

/-- A handle of this run stays a handle: no completion takes a lease back to absent. -/
theorem Disk.complete_handle_isSome {d : Disk} {id : Nat} (h : (d.handle? id).isSome)
    (req : Request) (mark : Nat) (fate : Option Nat) (inflight : List Request)
    (choice : Nat → Nat) : ((d.complete req mark fate inflight choice).2.1.handle? id).isSome := by
  obtain ⟨f, hf⟩ := Option.isSome_iff_exists.mp h
  obtain ⟨hfile, hl⟩ := handle_file hf
  obtain ⟨f', hf', hs⟩ := ev_forward (ev_complete d req mark fate inflight choice) hfile
  simp [Disk.handle?, hf', hs.lease hl]

/-- A durably removed object stays durably removed through every completion. -/
theorem Disk.complete_keeps_gone {d : Disk} {id : Nat} {f : File} (hf : d.files[id]? = some f)
    (hn : f.name = none) (hl : f.link = .settled) (req : Request) (mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    ∃ f', (d.complete req mark fate inflight choice).2.1.files[id]? = some f' ∧ f'.name = none ∧
      f'.link = .settled := by
  obtain ⟨f', hf', hs⟩ := ev_forward (ev_complete d req mark fate inflight choice) hf
  refine ⟨f', hf', ?_, hs.gone hn hl⟩
  rcases hs.name with h1 | ⟨h1, -⟩
  · rw [h1, hn]
  · exact h1

/-- An object keeps its name through every completion except a remove that selects the name. -/
theorem Disk.complete_keeps_name {d : Disk} {id : Nat} {f : File} {n : BlobName}
    (hf : d.files[id]? = some f) (hn : f.name = some n) (req : Request) (mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat)
    (hreq : ∀ p nm, req = .remove p nm → removeTarget p nm n = false) :
    ∃ f', (d.complete req mark fate inflight choice).2.1.files[id]? = some f' ∧
      f'.name = some n := by
  obtain ⟨f', hf', hs⟩ := ev_forward (ev_complete d req mark fate inflight choice) hf
  refine ⟨f', hf', ?_⟩
  rcases hs.name with h1 | ⟨-, n', hn', ht⟩
  · rw [h1, hn]
  · rw [hn] at hn'
    simp only [Option.some.injEq] at hn'
    subst hn'
    have hfalse : reqTarget req n = false := by
      cases req <;> first | rfl | exact hreq _ _ rfl
    rw [hfalse] at ht
    cases ht

end Commonware.Runtime
