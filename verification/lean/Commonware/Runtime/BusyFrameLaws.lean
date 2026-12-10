import Commonware.Runtime.WorldFrameLaws

/-!
# The frame rule with the owner's requests in flight

`WorldFrameLaws` is for worlds in which no request inside the fence is pending. The owner of
the fence often has blob requests in flight while another component works: a started sync, a
write whose future was polled and dropped. They complete in the background of any effect and
change the objects behind the fence, so those are not kept. Crash invariants are.

```text
 Busy P X w            the disk is well formed, X fences P, and every pending request is
                       outside the fence, or inside: a read, write, sync or close through a
                       protected handle

 m.Within (Outside P X),   Busy P X w,   I local to P,   CrashSafe I w
 ---------------------------------------------------------------------   wpd_busy_frame
 wpd m { ok, crash := Busy P X and CrashSafe I, panic, div := True } w
```

Why it holds. Completing a request inside the fence only removes crash states (the closure law
of `ClosureLaws`). A request outside the fence changes no object behind `X`, so a crash state
with it completed, in flight or absent agrees on `P` with one without it: requests inside the
fence act on the objects behind `X` alone, the same way on both disks
(`Disk.Fenced.interruptAll_agree`).

Not covered: an open, remove or resize of the owner in flight. An open appends an object whose
index depends on the order with opens outside the fence, so the two disks no longer agree
index by index.
-/

namespace Commonware.Runtime

open Commonware

variable {P : String} {X : Nat → Prop} {d d1 d2 D : Disk} {req : Request}

/-- A request of the owner of the fence: a read, write, sync or close through a handle in `X`. -/
def Request.Inside (X : Nat → Prop) : Request → Prop
  | .read id _ _ => X id
  | .write id _ _ _ => X id
  | .sync id => X id
  | .close id => X id
  | _ => False

theorem Request.Inside.blob (h : req.Inside X) : ∃ id, req.blob? = some id ∧ X id := by
  cases req <;> first | exact ⟨_, rfl, h⟩ | exact absurd h id

/-- The completion of a request inside the fence is within the request in flight. -/
theorem Request.Inside.closes (h : req.Inside X) (fate : Option Nat) :
    req.closes fate = true := by
  cases req <;> first | (cases fate <;> rfl) | exact absurd h id

/-- A step of a blob request keeps the fence. The object behind its handle may change. -/
theorem Disk.Fenced.evolves_blob (h : d.Fenced P X) {id mark : Nat} {inflight : List Request}
    (hb : req.blob? = some id) (he : d.Evolves req mark inflight D) : D.Fenced P X := by
  refine ⟨fun i f' hf' hin => ?_, fun i hi => ?_⟩
  · rcases he.backward hf' with ⟨f, hf, hs⟩ | ⟨-, hg⟩
    · exact h.inside i f hf (hs.inPart_back hin)
    · obtain ⟨p, n, vlo, vhi, rfl, -⟩ := hg.name
      cases hb
  · obtain ⟨f, hf, hex⟩ := h.guards i hi
    obtain ⟨f', hf', hs⟩ := he.forward hf
    exact ⟨f', hf', fun q hq => hex q (hs.inPart_back hq)⟩

/--
An interrupted blob request acts on the object behind its handle alone: two disks with the
same object there have the same object there afterwards.
-/
theorem Disk.interrupt_agree {id : Nat} (hb : req.blob? = some id)
    (h : d1.files[id]? = d2.files[id]?) (c : Nat → Nat) :
    (d1.interrupt req c).files[id]? = (d2.interrupt req c).files[id]? := by
  have hh : d1.handle? id = d2.handle? id := by simp only [Disk.handle?, h]
  cases req with
  | write i off bytes sync =>
    cases hb
    simp only [Disk.interrupt, hh]
    cases hf : d2.handle? id with
    | none => exact h
    | some f =>
      have hf2 := (Disk.handle?_some hf).1
      have hf1 : d1.files[id]? = some f := h.trans hf2
      simp only
      repeat' split
      all_goals first
        | exact h
        | rw [Disk.files_logMuts_self hf1, Disk.files_logMuts_self hf2]
  | resize i len =>
    cases hb
    simp only [Disk.interrupt, hh]
    cases hf : d2.handle? id with
    | none => exact h
    | some f =>
      have hf2 := (Disk.handle?_some hf).1
      have hf1 : d1.files[id]? = some f := h.trans hf2
      simp only
      repeat' split
      all_goals first
        | exact h
        | rw [Disk.files_logMuts_self hf1, Disk.files_logMuts_self hf2]
  | read i off len => exact h
  | sync i => exact h
  | close i => exact h
  | «open» p n vlo vhi => cases hb
  | remove p n => cases hb
  | scan p => cases hb

end Commonware.Runtime

namespace Commonware.Runtime

open Commonware

variable {P : String} {X : Nat → Prop} {d d1 d2 D : Disk} {req : Request}

/-- Interrupting a request inside or outside the fence keeps the fence. -/
theorem Disk.Fenced.interrupt_mixed (h : d.Fenced P X) (hr : req.Outside P X ∨ req.Inside X)
    (c : Nat → Nat) :
    (d.interrupt req c).Fenced P X ∧
      (d.interrupt req c).parts.contains P = d.parts.contains P := by
  rcases hr with hr | hr
  · exact ⟨(h.interrupt hr c).1, (h.interrupt hr c).2.2⟩
  · obtain ⟨id, hb, -⟩ := hr.blob
    exact ⟨h.evolves_blob hb (d.interrupt_evolves req c 0 []),
      d.interrupt_parts c (Request.part?_of_blob hb P)⟩

/--
Two fenced disks with the same objects behind `X` stay so when the same requests are
interrupted on both, with the same answers, each request inside or outside the fence.
-/
theorem Disk.Fenced.interruptAll_agree (h1 : d1.Fenced P X) (h2 : d2.Fenced P X)
    (ha : ∀ i, X i → d1.files[i]? = d2.files[i]?)
    (hp : d1.parts.contains P = d2.parts.contains P) (order : List Request)
    (hall : ∀ r ∈ order, r.Outside P X ∨ r.Inside X) (choices : Nat → Nat → Nat) :
    (Disk.interruptAll order choices d1).Fenced P X ∧
      (Disk.interruptAll order choices d2).Fenced P X ∧
      (∀ i, X i → (Disk.interruptAll order choices d1).files[i]? =
        (Disk.interruptAll order choices d2).files[i]?) ∧
      (Disk.interruptAll order choices d1).parts.contains P =
        (Disk.interruptAll order choices d2).parts.contains P := by
  induction order generalizing d1 d2 choices with
  | nil => exact ⟨h1, h2, ha, hp⟩
  | cons r rest ih =>
    have hr := hall r (List.mem_cons_self ..)
    obtain ⟨g1, p1⟩ := h1.interrupt_mixed hr (choices 0)
    obtain ⟨g2, p2⟩ := h2.interrupt_mixed hr (choices 0)
    refine ih g1 g2 (fun i hi => ?_) (p1.trans (hp.trans p2.symm))
      (fun r' hr' => hall r' (List.mem_cons_of_mem _ hr')) _
    rcases hr with hr | hr
    · exact ((h1.interrupt hr (choices 0)).2.1 i hi).trans
        ((ha i hi).trans ((h2.interrupt hr (choices 0)).2.1 i hi).symm)
    · obtain ⟨id, hb, hx⟩ := hr.blob
      by_cases hid : i = id
      · subst hid
        exact Disk.interrupt_agree hb (ha i hx) (choices 0)
      · rw [d1.interrupt_untouched r (choices 0) fun ht => hid (Request.touches_blob hb ht),
          d2.interrupt_untouched r (choices 0) fun ht => hid (Request.touches_blob hb ht)]
        exact ha i hi

/-- Interrupting requests inside or outside the fence keeps the fence. -/
theorem Disk.Fenced.interruptAll_mixed (h : d.Fenced P X) (order : List Request)
    (hall : ∀ r ∈ order, r.Outside P X ∨ r.Inside X) (choices : Nat → Nat → Nat) :
    (Disk.interruptAll order choices d).Fenced P X :=
  (h.interruptAll_agree h (fun _ _ => rfl) rfl order hall choices).1

/--
Crashes of two fenced disks with the same objects behind `X`, after the same requests were
interrupted on both, agree on `P`.
-/
theorem Disk.Fenced.crash_agree (h1 : d1.Fenced P X) (h2 : d2.Fenced P X)
    (ha : ∀ i, X i → d1.files[i]? = d2.files[i]?)
    (hp : d1.parts.contains P = d2.parts.contains P) (order : List Request)
    (hall : ∀ r ∈ order, r.Outside P X ∨ r.Inside X) (choices : Nat → Nat → Nat)
    (cuts : Nat → Nat → Cut) (pick : BlobName → Nat) (bare : BlobName → Bool)
    (parts : List String) :
    ((Disk.interruptAll order choices d1).crash cuts pick bare parts).SameOn P
      ((Disk.interruptAll order choices d2).crash cuts pick bare parts) := by
  obtain ⟨g1, g2, hk, hpp⟩ := h1.interruptAll_agree h2 ha hp order hall choices
  exact (g1.sameOn g2 (fun i hi => (hk i hi).symm) hpp.symm).crash cuts pick bare parts

end Commonware.Runtime


namespace Commonware.Runtime

open Commonware

variable {P : String} {X : Nat → Prop} {d : Disk} {req : Request}

/-! ## Crash states with requests on both sides of the fence in flight -/

private theorem mixed_of_perm {order : List Request} {fl : List (Request × Nat)}
    (hperm : order.Perm (fl.map (·.1))) (hfl : ∀ x ∈ fl, x.1.Outside P X ∨ x.1.Inside X) :
    ∀ r ∈ order, r.Outside P X ∨ r.Inside X := by
  intro r hr
  obtain ⟨x, hx, rfl⟩ := List.mem_map.mp (hperm.mem_iff.mp hr)
  exact hfl x hx

/--
A request outside the fence that is in flight next to others does not change what a crash
leaves of `P`: each crash state agrees on `P` with a crash state without it.
-/
theorem Disk.Fenced.crashStates_drop_outside (h : d.Fenced P X) {r : Request} {m : Nat}
    (hr : r.Outside P X) {fl : List (Request × Nat)}
    (hfl : ∀ x ∈ fl, x.1.Outside P X ∨ x.1.Inside X) {c' : Disk}
    (hc : d.crashStates ((r, m) :: fl) c') : ∃ c, d.crashStates fl c ∧ c.SameOn P c' := by
  obtain ⟨order, choices, cuts, pick, bare, parts, hperm, rfl⟩ := hc
  have hperm' : order.Perm (r :: fl.map (·.1)) := by simpa using hperm
  obtain ⟨pre, post, rfl⟩ := List.append_of_mem (hperm'.mem_iff.mpr (List.mem_cons_self ..))
  have hrest : (pre ++ post).Perm (fl.map (·.1)) :=
    (List.perm_middle.symm.trans hperm').cons_inv
  have hall := mixed_of_perm hrest hfl
  have hpre : ∀ x ∈ pre, x.Outside P X ∨ x.Inside X :=
    fun x hx => hall x (List.mem_append_left _ hx)
  have hpost : ∀ x ∈ post, x.Outside P X ∨ x.Inside X :=
    fun x hx => hall x (List.mem_append_right _ hx)
  have e1 : Disk.interruptAll (pre ++ r :: post) choices d =
      Disk.interruptAll post (fun i => choices (pre.length + (i + 1)))
        ((Disk.interruptAll pre choices d).interrupt r (choices (pre.length + 0))) := by
    rw [Disk.interruptAll_append]
    rfl
  have e2 : Disk.interruptAll (pre ++ post)
      (fun i => if i < pre.length then choices i else choices (i + 1)) d =
      Disk.interruptAll post (fun i => choices (pre.length + (i + 1)))
        (Disk.interruptAll pre choices d) := by
    rw [Disk.interruptAll_append,
      Disk.interruptAll_congr pre _ choices d fun i hi => by simp only [hi, ↓reduceIte]]
    refine Disk.interruptAll_congr post _ _ _ fun i _ => ?_
    simp only [show ¬ (pre.length + i < pre.length) by omega, ↓reduceIte, Nat.add_assoc]
  have hdpre := h.interruptAll_mixed pre hpre choices
  obtain ⟨hd2, hk, hpp⟩ := hdpre.interrupt hr (choices (pre.length + 0))
  refine ⟨(Disk.interruptAll (pre ++ post)
      (fun i => if i < pre.length then choices i else choices (i + 1)) d).crash cuts pick bare
      parts, ⟨pre ++ post, _, cuts, pick, bare, parts, hrest, rfl⟩, ?_⟩
  rw [e1, e2]
  exact hdpre.crash_agree hd2 (fun i hi => (hk i hi).symm) hpp.symm post hpost _ cuts pick
    bare parts

/--
The completion of a request outside the fence, with either fate, next to others in flight:
each crash state agrees on `P` with a crash state that has the request in flight instead.
-/
theorem Disk.Fenced.crashStates_complete_outside (h : d.Fenced P X) (hr : req.Outside P X)
    (mark : Nat) (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat)
    {fl : List (Request × Nat)} (hfl : ∀ x ∈ fl, x.1.Outside P X ∨ x.1.Inside X) {c' : Disk}
    (hc : (d.complete req mark fate inflight choice).2.1.crashStates fl c') :
    ∃ c, d.crashStates ((req, mark) :: fl) c ∧ c.SameOn P c' := by
  obtain ⟨order, choices, cuts, pick, bare, parts, hperm, rfl⟩ := hc
  have hall := mixed_of_perm hperm hfl
  obtain ⟨h1, hk1, hp1⟩ := h.interrupt hr fun _ => 0
  obtain ⟨h2, hk2, hp2⟩ := h.complete hr mark fate inflight choice
  refine ⟨(Disk.interruptAll (req :: order)
      (fun i => match i with
        | 0 => fun _ => 0
        | j + 1 => choices j) d).crash cuts pick bare parts,
    ⟨req :: order, _, cuts, pick, bare, parts, by simpa using hperm, rfl⟩, ?_⟩
  exact h1.crash_agree h2 (fun i hi => (hk1 i hi).trans (hk2 i hi).symm) (hp1.trans hp2.symm)
    order hall choices cuts pick bare parts

end Commonware.Runtime


namespace Commonware.Runtime

open Commonware

variable {α : Type} {P : String} {X : Nat → Prop} {w w' : World} {I : Disk → Prop}

/-! ## Worlds -/

/--
The disk is well formed, `X` fences `P`, and every pending request is outside the fence or a
read, write, sync or close through a protected handle.
-/
structure Busy (P : String) (X : Nat → Prop) (w : World) : Prop where
  wf : w.disk.WellFormed
  fenced : w.disk.Fenced P X
  pending : ∀ p ∈ w.pending, p.req.Outside P X ∨ p.req.Inside X

/-- A framed world on a well-formed disk is busy: nothing inside the fence is pending. -/
theorem Busy.of_framed {d0 : Disk} (h : Framed P X d0 w) (hwf : w.disk.WellFormed) :
    Busy P X w :=
  ⟨hwf, h.fenced, fun p hp => .inl (h.pending p hp)⟩

theorem Busy.congr (hd : w'.disk = w.disk) (hp : w'.pending = w.pending) (h : Busy P X w) :
    Busy P X w' :=
  ⟨hd ▸ h.wf, hd ▸ h.fenced, hp ▸ h.pending⟩

private theorem Busy.inflight (h : Busy P X w) :
    ∀ x ∈ inflight w, x.1.Outside P X ∨ x.1.Inside X := by
  intro x hx
  obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hx
  exact h.pending p hp

/-- Completing any pending request of a busy world, with any fate, leaves a busy world. -/
theorem Busy.completeAt (h : Busy P X w) (i : Nat) (fate : Option Nat) :
    Busy P X (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    refine ⟨hd ▸ h.wf.complete _ _ _ _ _, ?_, fun q hq => ?_⟩
    · rw [hd]
      rcases h.pending p (List.mem_of_getElem? hp) with hout | hin
      · exact (h.fenced.complete hout _ _ _ _).1
      · obtain ⟨id, hb, -⟩ := hin.blob
        exact h.fenced.evolves_blob hb (w.disk.complete_evolves _ _ _ _ _)
    · rw [hpend] at hq
      exact h.pending q (List.mem_of_mem_eraseIdx hq)

/--
Completing any pending request of a busy world, with any fate, keeps a crash invariant that
is local to `P`.
-/
theorem Busy.crashSafe_completeAt (h : Busy P X w) (hI : Disk.LocalTo P I)
    (hs : CrashSafe I w) (i : Nat) (fate : Option Nat) : CrashSafe I (w.completeAt i fate) := by
  cases hp : w.pending[i]? with
  | none =>
    have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
    rw [hw]
    exact hs
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
    intro c' hc'
    unfold crashStates Runtime.inflight at hc'
    rw [hd, hpend] at hc'
    have hperm : (w.pending.map fun q => (q.req, q.mark)).Perm
        ((p.req, p.mark) :: (w.pending.eraseIdx i).map fun q => (q.req, q.mark)) :=
      (perm_cons_eraseIdx hp).map _
    have hrest : ∀ x ∈ (w.pending.eraseIdx i).map (fun q => (q.req, q.mark)),
        x.1.Outside P X ∨ x.1.Inside X := by
      intro x hx
      obtain ⟨q, hq, rfl⟩ := List.mem_map.mp hx
      exact h.pending q (List.mem_of_mem_eraseIdx hq)
    rcases h.pending p (List.mem_of_getElem? hp) with hout | hin
    · obtain ⟨c, hc, hsame⟩ :=
        h.fenced.crashStates_complete_outside hout p.mark fate _ _ hrest hc'
      exact hI c c' hsame (hs c ((crashStates_perm hperm _ _).mpr hc))
    · exact hs c' ((crashStates_perm hperm _ _).mpr
        (Disk.complete_crashStates_subset_of_closes h.wf (hin.closes fate) p.mark _ _ _ hc'))

/-- Every effect of the footprint keeps a busy world busy and a local crash invariant. -/
theorem busy_stable (P : String) (X : Nat → Prop) {I : Disk → Prop} (hI : Disk.LocalTo P I) :
    World.Stable (Outside P X) (fun w => Busy P X w ∧ CrashSafe I w) := by
  have hcongr : ∀ v v' : World, v'.disk = v.disk → v'.pending = v.pending →
      Busy P X v ∧ CrashSafe I v → Busy P X v' ∧ CrashSafe I v' := fun v v' hd hp hv =>
    ⟨hv.1.congr hd hp, fun c hc => hv.2 c ((crashStates_congr hd hp c).mp hc)⟩
  have hstep : ∀ (v : World) (i : Nat) (fate : Option Nat), Busy P X v ∧ CrashSafe I v →
      Busy P X (v.completeAt i fate) ∧ CrashSafe I (v.completeAt i fate) := fun v i fate hv =>
    ⟨hv.1.completeAt i fate, hv.1.crashSafe_completeAt hI hv.2 i fate⟩
  constructor
  · intro e he w r w' hw hx
    cases e with
    | issue q =>
      refine exec_issue_preserves (P := fun v => Busy P X v ∧ CrashSafe I v) hx ?_ hstep
      have hb := background_preserves _ hcongr hstep (fun _ => true) w.pending.length w hw
      refine ⟨⟨hb.1.wf, hb.1.fenced, fun p hpm => ?_⟩, fun c' hc' => ?_⟩
      · rcases List.mem_append.mp hpm with hpm | hpm
        · exact hb.1.pending p hpm
        · rw [List.mem_singleton.mp hpm]
          exact .inl he
      · obtain ⟨c, hc, hsame⟩ := hb.1.fenced.crashStates_drop_outside he hb.1.inflight
          ((crashStates_issue_iff (w1 := w.background (fun _ => true) w.pending.length)
            (w' := w.issuedAt q) rfl rfl c').mp hc')
        exact hI c c' hsame (hb.2 c hc)
    | draw => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | emit ev => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | wait t => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | poll t => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | cell c => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | yield => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | task op => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | weak q o => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
    | tls key put => exact exec_preserves_next _ hcongr hstep (fun r h => by cases h) hx hw
  · intro e _ w w' hw hx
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
The frame rule with requests of the owner in flight. A computation whose requests are all
outside the fence keeps every crash invariant that is local to `P`, in the world it returns
in and at every crash, while reads, writes, syncs and closes of the owner complete in the
background in any order and with any fate. Where the computation has a meaning.
-/
theorem wpd_busy_frame {m : M α} (hm : m.Within (Outside P X)) (hw : Busy P X w)
    (hI : Disk.LocalTo P I) (hs : CrashSafe I w) :
    wpd m { ok := fun _ w' => Busy P X w' ∧ CrashSafe I w', panic := True,
            crash := fun w' => Busy P X w' ∧ CrashSafe I w', div := True } w :=
  wpd_within (busy_stable P X hI) hm ⟨hw, hs⟩

end Commonware.Runtime

