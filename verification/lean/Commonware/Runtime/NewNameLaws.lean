import Commonware.Runtime.WorldFrameLaws

/-!
# No new object under a name that no open names

An object takes a name only when an open creates it (`Disk.NewFile`), and an object loses its
name only to none (a remove, `Disk.FileStep.name`). So a computation that issues no open of a
name in `S` adds no object named in `S`: every object named in `S` where it stops is at an
index where the disk it started from held an object with the same name.

```text
 NoOpenIn S r         request r is no open of a blob named in S
 NoNewName S d0 w     every object of w named in S is at an index where d0 held an object
                      with that name, and no pending request opens a blob named in S

 m.Within (NoOpenEff S),  pending requests NoOpenIn S
 ------------------------------------------------------   wp_noNewName
 NoNewName S (disk of the start) wherever m stops
```

The rule holds on every schedule, also for requests that complete in the background of any
effect, since those requests open no blob named in `S` either.
-/

namespace Commonware.Runtime

open Commonware

/-- Request `r` is no open of a blob named in `S`. -/
def NoOpenIn (S : BlobName → Prop) : Request → Prop
  | .open p n _ _ => ¬ S ⟨p, n⟩
  | _ => True

/-- The effects that issue no open of a blob named in `S`. -/
def NoOpenEff (S : BlobName → Prop) : Eff → Prop
  | .issue r => NoOpenIn S r
  | _ => True

/-- Every object of `w` named in `S` is at an index where `d0` held an object with that
name, and no pending request of `w` opens a blob named in `S`. -/
structure NoNewName (S : BlobName → Prop) (d0 : Disk) (w : World) : Prop where
  old : ∀ (j : Nat) (f : File) (nm : BlobName), w.disk.files[j]? = some f →
    f.name = some nm → S nm → ∃ f0, d0.files[j]? = some f0 ∧ f0.name = some nm
  pending : ∀ p ∈ w.pending, NoOpenIn S p.req

variable {S : BlobName → Prop} {d0 d D : Disk} {w w' : World}

/-- One step of a request that opens no blob named in `S` adds no object named in `S`. -/
theorem Disk.Evolves.noNewName {req : Request} {mark : Nat} {inflight : List Request}
    (h : d.Evolves req mark inflight D) (hr : NoOpenIn S req) {j : Nat} {f' : File}
    {nm : BlobName} (hf' : D.files[j]? = some f') (hn : f'.name = some nm) (hS : S nm) :
    ∃ f, d.files[j]? = some f ∧ f.name = some nm := by
  rcases h.backward hf' with ⟨f, hf, hs⟩ | ⟨-, hg⟩
  · refine ⟨f, hf, ?_⟩
    rcases hs.name with he | ⟨he, -⟩
    · rw [← he, hn]
    · rw [hn] at he
      cases he
  · obtain ⟨p, n, vlo, vhi, rfl, hgn, -⟩ := hg.name
    rw [hgn] at hn
    cases hn
    exact absurd hS hr

/-- The invariant depends on the disk and the pending requests only. -/
theorem NoNewName.congr (hd : w'.disk = w.disk) (hp : w'.pending = w.pending)
    (h : NoNewName S d0 w) : NoNewName S d0 w' :=
  ⟨hd ▸ h.old, hp ▸ h.pending⟩

/-- Completing any pending request, with any fate, keeps the invariant. -/
theorem NoNewName.completeAt (h : NoNewName S d0 w) (i : Nat) (fate : Option Nat) :
    NoNewName S d0 (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    have hev := Disk.complete_evolves w.disk p.req p.mark fate
      ((w.pending.eraseIdx i).map (·.req)) (fun j => w.peek j)
    refine ⟨fun j f nm hf hn hS => ?_, fun q hq => ?_⟩
    · rw [hd] at hf
      obtain ⟨f1, hf1, hn1⟩ := hev.noNewName (h.pending p (List.mem_of_getElem? hp)) hf hn hS
      exact h.old j f1 nm hf1 hn1 hS
    · rw [hpend] at hq
      exact h.pending q (List.mem_of_mem_eraseIdx hq)

/-- Every effect that opens no blob named in `S` keeps the invariant: when it returns and
when the process dies at it. -/
theorem noNewName_stable (S : BlobName → Prop) (d0 : Disk) :
    World.Stable (NoOpenEff S) (NoNewName S d0) where
  next := by
    intro e he w r w' hw hx
    have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
        NoNewName S d0 v → NoNewName S d0 v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), NoNewName S d0 v →
        NoNewName S d0 (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
    cases e with
    | issue q =>
      refine exec_issue_preserves (P := NoNewName S d0) hx ?_ hstep
      have hb := background_preserves (NoNewName S d0) hcongr hstep (fun _ => true)
        w.pending.length w hw
      refine ⟨hb.old, fun p hpm => ?_⟩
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
        NoNewName S d0 v → NoNewName S d0 v' := fun _ _ hd hp h => h.congr hd hp
    have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), NoNewName S d0 v →
        NoNewName S d0 (v.completeAt i fate) := fun _ i fate h => h.completeAt i fate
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
A computation that opens no blob named in `S` adds no object named in `S`.

Premises: `hm`, its footprint, and `hp`: no pending request of the start opens a blob named
in `S`. Outcomes: those of `h`, and at every return and crash every object named in `S` is
at an index where the disk of the start held an object with that name (`NoNewName`).
-/
theorem wp_noNewName {α : Type} {m : M α} (hm : m.Within (NoOpenEff S))
    (hp : ∀ p ∈ w.pending, NoOpenIn S p.req) {Q : Post α} (h : wp m Q w) :
    wp m { ok := fun a w' => Q.ok a w' ∧ NoNewName S w.disk w', panic := Q.panic,
           crash := fun w' => Q.crash w' ∧ NoNewName S w.disk w', div := Q.div } w :=
  wp_and_within (noNewName_stable S w.disk) hm ⟨fun _ f _ hf hn _ => ⟨f, hf, hn⟩, hp⟩ h

/-- A smaller set of names keeps the footprint. -/
theorem NoOpenEff.mono {S' : BlobName → Prop} (hS : ∀ nm, S' nm → S nm) {e : Eff}
    (h : NoOpenEff S e) : NoOpenEff S' e := by
  cases e with
  | issue r =>
    cases r with
    | «open» p n vlo vhi => exact fun h' => h (hS _ h')
    | _ => trivial
  | _ => trivial

/-- A world with nothing pending has no pending open. -/
theorem noOpen_of_idle (h : w.pending = []) : ∀ p ∈ w.pending, NoOpenIn S p.req := by
  simp [h]

end Commonware.Runtime
