import Commonware.Runtime.FrameLaws

/-!
# A fence around one partition

```text
 Disk.files   0        1        2        3        4
              P/a      Q/x      (gone)   P/b      Q/y        X = {0, 2, 3}
              inside            inside   inside
                                handle of a removed P blob: the owner may put it in X
```

`X` fences partition `P` in a disk when every object of `P` is behind an index in `X` and
every object behind `X` exists and belongs to no other partition. A request is outside the
fence when it is a blob request on a handle not in `X`, or an open, remove or scan of another
partition.

- `Disk.Fenced.complete`, `Disk.Fenced.interrupt`: a request outside the fence keeps the
  fence, every object behind `X` and the listing of `P`.
- `Disk.SameOn P`: two disks hold the same objects of `P` behind the same indexes.
  `Disk.LocalTo P I`: the predicate `I` cannot tell such disks apart.
- `Disk.SameOn.crash`: a crash with the same choices keeps `SameOn`.
- `Disk.Fenced.crashSafe_iff`: with every request in flight outside the fence, a predicate
  local to `P` holds in all crash states exactly when it holds after every crash of the disk
  alone. So completing, failing or interrupting requests outside the fence keeps it.
-/

namespace Commonware.Runtime

/-- The object is linked or unsettled under a name of partition `P`. -/
def File.inPart (P : String) (f : File) : Prop :=
  (∃ n, f.name = some n ∧ n.partition = P) ∨ ∃ n, f.link = .unsettled n ∧ n.partition = P

/--
`X` fences partition `P`: every object of `P` is behind an index in `X`, and every index in
`X` holds an object that belongs to no other partition.
-/
structure Disk.Fenced (P : String) (X : Nat → Prop) (d : Disk) : Prop where
  inside : ∀ (i : Nat) (f : File), d.files[i]? = some f → f.inPart P → X i
  guards : ∀ i, X i → ∃ f, d.files[i]? = some f ∧ ∀ q, f.inPart q → q = P

/-- The request is outside the fence: its handle is not in `X`, or its partition is not `P`. -/
def Request.Outside (P : String) (X : Nat → Prop) : Request → Prop
  | .read id _ _ => ¬ X id
  | .write id _ _ _ => ¬ X id
  | .resize id _ => ¬ X id
  | .sync id => ¬ X id
  | .close id => ¬ X id
  | .open q _ _ _ => q ≠ P
  | .remove q _ => q ≠ P
  | .scan q => q ≠ P

variable {P : String} {X : Nat → Prop} {d d' D : Disk} {req : Request} {mark : Nat}
  {inflight : List Request}

/-- A request outside the fence does not name the fenced partition. -/
theorem Request.Outside.part (h : req.Outside P X) : req.part? ≠ some P := by
  cases req <;> simp_all [Request.Outside, Request.part?]

theorem removeTarget_partition {p : String} {nm : Option Bytes} {n : BlobName}
    (h : removeTarget p nm n = true) : n.partition = p := by
  simp only [removeTarget, Bool.and_eq_true, beq_iff_eq] at h
  exact h.1

/-- A request outside the fence touches no object behind `X`. -/
theorem Disk.Fenced.not_touched (h : d.Fenced P X) (hr : req.Outside P X) {i : Nat} (hi : X i) :
    ¬ req.touches d i := by
  obtain ⟨f, hf, hex⟩ := h.guards i hi
  cases req with
  | read id offset len => exact fun ht => ht
  | scan q => exact fun ht => ht
  | write id offset bytes sync => exact fun ht => hr ((show i = id from ht) ▸ hi)
  | resize id len => exact fun ht => hr ((show i = id from ht) ▸ hi)
  | sync id => exact fun ht => hr ((show i = id from ht) ▸ hi)
  | close id => exact fun ht => hr ((show i = id from ht) ▸ hi)
  | «open» q n vlo vhi =>
    rintro (ht | ⟨g, hg, -, hl⟩)
    · unfold Disk.openIndex at ht
      cases hfind : d.find ⟨q, n⟩ with
      | none =>
        rw [hfind] at ht
        have := (List.getElem?_eq_some_iff.mp hf).1
        simp only at ht
        omega
      | some x =>
        obtain ⟨id, g⟩ := x
        rw [hfind] at ht
        simp only at ht
        subst ht
        obtain ⟨hg, hn, -⟩ := Disk.find_some hfind
        rw [hf] at hg
        cases hg
        exact hr (hex q (.inl ⟨⟨q, n⟩, hn, rfl⟩))
    · rw [hf] at hg
      cases hg
      exact hr (hex q (.inr ⟨⟨q, n⟩, hl, rfl⟩))
  | remove q nm =>
    rintro ⟨g, hg, ⟨n, hn, ht⟩ | ⟨-, n, hl, ht⟩⟩
    · rw [hf] at hg
      cases hg
      exact hr (hex q (.inl ⟨n, hn, removeTarget_partition ht⟩))
    · rw [hf] at hg
      cases hg
      exact hr (hex q (.inr ⟨n, hl, removeTarget_partition ht⟩))

/-- An object of `P` after a step was an object of `P` before it. -/
theorem Disk.FileStep.inPart_back {i : Nat} {f f' : File}
    (hs : d.FileStep req mark inflight i f f') (h : f'.inPart P) : f.inPart P := by
  rcases h with ⟨n, hn, hp⟩ | ⟨n, hl, hp⟩
  · rcases hs.name with h1 | ⟨h1, -⟩
    · exact .inl ⟨n, h1 ▸ hn, hp⟩
    · rw [h1] at hn
      cases hn
  · rcases hs.link with h1 | h1 | ⟨n', hn', -, hl'⟩
    · exact .inr ⟨n, h1 ▸ hl, hp⟩
    · rw [h1] at hl
      cases hl
    · rw [hl'] at hl
      cases hl
      exact .inl ⟨n, hn', hp⟩

/-- A step of a request outside the fence keeps the fence and every object behind `X`. -/
theorem Disk.Fenced.evolves (h : d.Fenced P X) (hr : req.Outside P X)
    (he : d.Evolves req mark inflight D) :
    D.Fenced P X ∧ ∀ i, X i → D.files[i]? = d.files[i]? := by
  have hkept : ∀ i, X i → D.files[i]? = d.files[i]? :=
    fun i hi => he.untouched (h.not_touched hr hi)
  refine ⟨⟨fun i f' hf' hin => ?_, fun i hi => ?_⟩, hkept⟩
  · rcases he.backward hf' with ⟨f, hf, hs⟩ | ⟨-, hg⟩
    · exact h.inside i f hf (hs.inPart_back hin)
    · obtain ⟨p, n, vlo, vhi, rfl, hgn, hgl⟩ := hg.name
      exfalso
      rcases hin with ⟨m, hm, hp⟩ | ⟨m, hl, hp⟩
      · rw [hgn] at hm
        cases hm
        exact hr hp
      · rcases hgl with h1 | h1
        · rw [h1] at hl
          cases hl
        · rw [h1] at hl
          cases hl
          exact hr hp
  · rw [hkept i hi]
    exact h.guards i hi

end Commonware.Runtime

namespace Commonware.Runtime

variable {P : String} {X : Nat → Prop} {d d' d'' D : Disk} {req : Request}

/-! ## Requests outside the fence -/

/--
Completing a request outside the fence, with either fate, keeps the fence, every object behind
`X` and the listing of `P`.
-/
theorem Disk.Fenced.complete (h : d.Fenced P X) (hr : req.Outside P X) (mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    (d.complete req mark fate inflight choice).2.1.Fenced P X ∧
      (∀ i, X i → (d.complete req mark fate inflight choice).2.1.files[i]? = d.files[i]?) ∧
      (d.complete req mark fate inflight choice).2.1.parts.contains P = d.parts.contains P :=
  ⟨(h.evolves hr (d.complete_evolves req mark fate inflight choice)).1,
    (h.evolves hr (d.complete_evolves req mark fate inflight choice)).2,
    d.complete_parts mark fate inflight choice hr.part⟩

/-- Interrupting a request outside the fence keeps the fence and every object behind `X`. -/
theorem Disk.Fenced.interrupt (h : d.Fenced P X) (hr : req.Outside P X) (choice : Nat → Nat) :
    (d.interrupt req choice).Fenced P X ∧
      (∀ i, X i → (d.interrupt req choice).files[i]? = d.files[i]?) ∧
      (d.interrupt req choice).parts.contains P = d.parts.contains P :=
  ⟨(h.evolves hr (d.interrupt_evolves req choice 0 [])).1,
    (h.evolves hr (d.interrupt_evolves req choice 0 [])).2, d.interrupt_parts choice hr.part⟩

/-- Interrupting any list of requests outside the fence keeps it and the objects behind `X`. -/
theorem Disk.Fenced.interruptAll (h : d.Fenced P X) (order : List Request)
    (hall : ∀ r ∈ order, r.Outside P X) (choices : Nat → Nat → Nat) :
    (Disk.interruptAll order choices d).Fenced P X ∧
      (∀ i, X i → (Disk.interruptAll order choices d).files[i]? = d.files[i]?) ∧
      (Disk.interruptAll order choices d).parts.contains P = d.parts.contains P := by
  induction order generalizing choices d with
  | nil => exact ⟨h, fun _ _ => rfl, rfl⟩
  | cons r rest ih =>
    obtain ⟨h1, hk1, hp1⟩ := h.interrupt (hall r (List.mem_cons_self ..)) (choices 0)
    obtain ⟨h2, hk2, hp2⟩ := ih h1 (fun r' hr' => hall r' (List.mem_cons_of_mem _ hr'))
      (fun i => choices (i + 1))
    exact ⟨h2, fun i hi => (hk2 i hi).trans (hk1 i hi), hp2.trans hp1⟩

/-! ## Disks that agree on one partition -/

/--
The two disks hold the same objects of partition `P` behind the same indexes, and they agree
on whether `P` is a listed partition.
-/
structure Disk.SameOn (P : String) (d d' : Disk) : Prop where
  left : ∀ (i : Nat) (f : File), d.files[i]? = some f → f.inPart P → d'.files[i]? = some f
  right : ∀ (i : Nat) (f : File), d'.files[i]? = some f → f.inPart P → d.files[i]? = some f
  parts : d.parts.contains P = d'.parts.contains P

theorem Disk.SameOn.refl (P : String) (d : Disk) : d.SameOn P d :=
  ⟨fun _ _ h _ => h, fun _ _ h _ => h, rfl⟩

theorem Disk.SameOn.symm (h : d.SameOn P d') : d'.SameOn P d := ⟨h.right, h.left, h.parts.symm⟩

theorem Disk.SameOn.trans (h : d.SameOn P d') (h' : d'.SameOn P d'') : d.SameOn P d'' :=
  ⟨fun i f hf hin => h'.left i f (h.left i f hf hin) hin,
    fun i f hf hin => h.right i f (h'.right i f hf hin) hin, h.parts.trans h'.parts⟩

/-- Two fenced disks with the same objects behind `X` agree on the fenced partition. -/
theorem Disk.Fenced.sameOn (h : d.Fenced P X) (h' : d'.Fenced P X)
    (hk : ∀ i, X i → d'.files[i]? = d.files[i]?)
    (hp : d'.parts.contains P = d.parts.contains P) : d.SameOn P d' :=
  ⟨fun i f hf hin => (hk i (h.inside i f hf hin)).trans hf,
    fun i f hf hin => (hk i (h'.inside i f hf hin)).symm.trans hf, hp.symm⟩

/-- Disks that agree on a partition link the same names of it behind the same indexes. -/
theorem Disk.SameOn.namesAgree (h : d.SameOn P d') : d.NamesAgree P d' := by
  intro i n hn
  constructor
  · rintro ⟨f, hf, hname⟩
    exact ⟨f, h.left i f hf (.inl ⟨n, hname, hn⟩), hname⟩
  · rintro ⟨f, hf, hname⟩
    exact ⟨f, h.right i f hf (.inl ⟨n, hname, hn⟩), hname⟩

theorem Disk.SameOn.lookup (h : d.SameOn P d') {n : BlobName} (hn : n.partition = P) :
    d.lookup n = d'.lookup n := h.namesAgree.lookup hn

theorem Disk.SameOn.names (h : d.SameOn P d') : d.names P = d'.names P := h.namesAgree.names

theorem Disk.SameOn.hasPartition (h : d.SameOn P d') : d.hasPartition P = d'.hasPartition P :=
  h.namesAgree.hasPartition h.parts

/-- Disks that agree on a partition find the same object, at the same index, under its names. -/
theorem Disk.SameOn.find (h : d.SameOn P d') {n : BlobName} (hn : n.partition = P) :
    d.find n = d'.find n := by
  have key : ∀ (d d' : Disk), d.SameOn P d' → ∀ x, d.find n = some x →
      d'.find n = some x := by
    intro d d' h x hx
    obtain ⟨id, f⟩ := x
    obtain ⟨hf, hname, hl⟩ := Disk.find_some hx
    exact Disk.storage_find_of_lookup ((h.lookup hn).symm.trans hl)
      (h.left id f hf (.inl ⟨n, hname, hn⟩))
  cases hx : d.find n with
  | some x => exact (key d d' h x hx).symm
  | none =>
    cases hx' : d'.find n with
    | none => rfl
    | some x =>
      rw [key d' d h.symm x hx'] at hx
      cases hx

/-- The predicate depends only on partition `P`: its objects, their indexes and its listing. -/
def Disk.LocalTo (P : String) (I : Disk → Prop) : Prop := ∀ d d', d.SameOn P d' → I d → I d'

theorem Disk.LocalTo.iff {I : Disk → Prop} (hI : Disk.LocalTo P I) (h : d.SameOn P d') :
    I d ↔ I d' := ⟨hI d d' h, hI d' d h.symm⟩

/-- A predicate of what `Disk.find` returns for the names of `P` is local to `P`. -/
theorem Disk.localTo_of_find {I : Disk → Prop}
    (h : ∀ d d', (∀ n : BlobName, n.partition = P → d.find n = d'.find n) → I d → I d') :
    Disk.LocalTo P I := fun d d' hs => h d d' fun _ hn => hs.find hn

theorem Disk.LocalTo.and {I J : Disk → Prop} (hI : Disk.LocalTo P I) (hJ : Disk.LocalTo P J) :
    Disk.LocalTo P fun d => I d ∧ J d := fun d d' hs h => ⟨hI d d' hs h.1, hJ d d' hs h.2⟩

end Commonware.Runtime


namespace Commonware.Runtime

variable {P : String} {X : Nat → Prop} {d d' D : Disk} {req : Request}

/-! ## Crashes -/

private theorem claimed_false_of_sameOn (h : d.SameOn P d') {n : BlobName} (hn : n.partition = P)
    (hc : d.claimed n = false) : d'.claimed n = false := by
  cases hc' : d'.claimed n with
  | false => rfl
  | true =>
    obtain ⟨j, f, hf, hl, hname⟩ := (d'.claimed_iff n).mp hc'
    have := (d.claimed_iff n).mpr ⟨j, f, h.right j f hf (.inl ⟨n, hname, hn⟩), hl, hname⟩
    rw [hc] at this
    cases this

private theorem crash_left (h : d.SameOn P d') (cuts : Nat → Nat → Cut)
    (pick : BlobName → Nat) (bare : BlobName → Bool) (parts : List String) (i : Nat) (g : File)
    (hg : (d.crash cuts pick bare parts).files[i]? = some g) (hin : g.inPart P) :
    (d'.crash cuts pick bare parts).files[i]? = some g := by
  rw [Disk.crash_getElem?_crashFile, Option.map_eq_some_iff] at hg
  obtain ⟨f, hf, rfl⟩ := hg
  have hname : ∃ n, d.crashName pick i f = some n ∧ n.partition = P := by
    rcases hin with ⟨n, hn, hp⟩ | ⟨n, hl, -⟩
    · rw [Disk.crashFile_name] at hn
      exact ⟨n, hn, hp⟩
    · unfold Disk.crashFile at hl
      split at hl <;> simp [File.tombstone] at hl
  obtain ⟨n, hcn, hp⟩ := hname
  have hfin : f.inPart P ∧ d'.crashName pick i f = some n := by
    cases hl : f.link with
    | settled =>
      rw [Disk.crashName_settled _ _ _ hl] at hcn
      exact ⟨.inl ⟨n, hcn, hp⟩, by rw [Disk.crashName_settled _ _ _ hl]; exact hcn⟩
    | unsettled m =>
      rw [Disk.crashName_unsettled _ _ _ hl] at hcn
      split at hcn
      · rename_i hk
        cases hcn
        refine ⟨.inr ⟨_, hl, hp⟩, ?_⟩
        rw [Disk.crashName_unsettled _ _ _ hl]
        simp [claimed_false_of_sameOn h hp hk.1, hk.2]
      · cases hcn
  rw [Disk.crash_getElem?_crashFile, h.left i f hf hfin.1]
  simp only [Option.map_some, Option.some.injEq]
  unfold Disk.crashFile
  rw [hcn, hfin.2]

/--
A crash with the same cuts and the same choices keeps two disks in agreement on a partition.
What a crash leaves of the objects of `P` depends on the objects of `P` only.
-/
theorem Disk.SameOn.crash (h : d.SameOn P d') (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) :
    (d.crash cuts pick bare parts).SameOn P (d'.crash cuts pick bare parts) :=
  ⟨crash_left h cuts pick bare parts, crash_left h.symm cuts pick bare parts, rfl⟩

/--
With every request in flight outside the fence, each crash state agrees on `P` with a crash
of the disk alone.
-/
theorem Disk.Fenced.crashStates_sameOn (h : d.Fenced P X) {fl : List (Request × Nat)}
    (hfl : ∀ r ∈ fl, r.1.Outside P X) (hc : d.crashStates fl d') :
    ∃ d'', d.crashed d'' ∧ d''.SameOn P d' := by
  obtain ⟨order, choices, cuts, pick, bare, parts, hperm, rfl⟩ := hc
  have hall : ∀ r ∈ order, r.Outside P X := by
    intro r hr
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp (hperm.mem_iff.mp hr)
    exact hfl x hx
  obtain ⟨h1, hk, hp⟩ := h.interruptAll order hall choices
  exact ⟨_, ⟨cuts, pick, bare, parts, rfl⟩, (h.sameOn h1 hk hp).crash cuts pick bare parts⟩

/--
With every request in flight outside the fence, each crash of the disk alone agrees on `P`
with a crash state.
-/
theorem Disk.Fenced.crashed_sameOn (h : d.Fenced P X) {fl : List (Request × Nat)}
    (hfl : ∀ r ∈ fl, r.1.Outside P X) (hc : d.crashed d') :
    ∃ d'', d.crashStates fl d'' ∧ d'.SameOn P d'' := by
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := hc
  have hall : ∀ r ∈ fl.map (·.1), r.Outside P X := by
    intro r hr
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hr
    exact hfl x hx
  obtain ⟨h1, hk, hp⟩ := h.interruptAll (fl.map (·.1)) hall fun _ _ => 0
  exact ⟨_, ⟨fl.map (·.1), fun _ _ => 0, cuts, pick, bare, parts, List.Perm.refl _, rfl⟩,
    (h.sameOn h1 hk hp).crash cuts pick bare parts⟩

/--
The crash level frame rule. With every request in flight outside the fence, a predicate local
to `P` holds in every crash state exactly when it holds after every crash of the disk alone.
-/
theorem Disk.Fenced.crashSafe_iff (h : d.Fenced P X) {fl : List (Request × Nat)}
    (hfl : ∀ r ∈ fl, r.1.Outside P X) {I : Disk → Prop} (hI : Disk.LocalTo P I) :
    (∀ d', d.crashStates fl d' → I d') ↔ ∀ d', d.crashed d' → I d' := by
  constructor
  · intro hs d' hc
    obtain ⟨d'', hc'', hsame⟩ := h.crashed_sameOn hfl hc
    exact hI d'' d' hsame.symm (hs d'' hc'')
  · intro hs d' hc
    obtain ⟨d'', hc'', hsame⟩ := h.crashStates_sameOn hfl hc
    exact hI d'' d' hsame (hs d'' hc'')

/-- Two fenced disks with the same objects behind `X` show the same to a local predicate. -/
theorem Disk.Fenced.crashed_iff (h : d.Fenced P X) (h' : d'.Fenced P X)
    (hk : ∀ i, X i → d'.files[i]? = d.files[i]?)
    (hp : d'.parts.contains P = d.parts.contains P) {I : Disk → Prop}
    (hI : Disk.LocalTo P I) : (∀ c, d.crashed c → I c) ↔ ∀ c, d'.crashed c → I c := by
  have hs := h.sameOn h' hk hp
  constructor
  · rintro hall c ⟨cuts, pick, bare, parts, rfl⟩
    exact hI _ _ (hs.crash cuts pick bare parts) (hall _ ⟨cuts, pick, bare, parts, rfl⟩)
  · rintro hall c ⟨cuts, pick, bare, parts, rfl⟩
    exact hI _ _ (hs.symm.crash cuts pick bare parts) (hall _ ⟨cuts, pick, bare, parts, rfl⟩)

end Commonware.Runtime


namespace Commonware.Runtime

variable {P : String} {X : Nat → Prop} {d d' D : Disk} {req : Request}

/-! ## The frame rule of one request, and the fence of a whole partition -/

/--
Completing or failing a request outside the fence keeps a crash invariant that is local to
`P`, whatever else outside the fence is in flight before and after.
-/
theorem Disk.Fenced.complete_crashSafe (h : d.Fenced P X) (hr : req.Outside P X) (mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat)
    {fl fl' : List (Request × Nat)} (hfl : ∀ r ∈ fl, r.1.Outside P X)
    (hfl' : ∀ r ∈ fl', r.1.Outside P X) {I : Disk → Prop} (hI : Disk.LocalTo P I) :
    (∀ c, (d.complete req mark fate inflight choice).2.1.crashStates fl' c → I c) ↔
      ∀ c, d.crashStates fl c → I c := by
  obtain ⟨h1, hk, hp⟩ := h.complete hr mark fate inflight choice
  rw [h1.crashSafe_iff hfl' hI, h.crashSafe_iff hfl hI]
  exact (h.crashed_iff h1 hk hp hI).symm

/-- Interrupting a request outside the fence keeps a crash invariant that is local to `P`. -/
theorem Disk.Fenced.interrupt_crashSafe (h : d.Fenced P X) (hr : req.Outside P X)
    (choice : Nat → Nat) {fl fl' : List (Request × Nat)} (hfl : ∀ r ∈ fl, r.1.Outside P X)
    (hfl' : ∀ r ∈ fl', r.1.Outside P X) {I : Disk → Prop} (hI : Disk.LocalTo P I) :
    (∀ c, (d.interrupt req choice).crashStates fl' c → I c) ↔
      ∀ c, d.crashStates fl c → I c := by
  obtain ⟨h1, hk, hp⟩ := h.interrupt hr choice
  rw [h1.crashSafe_iff hfl' hI, h.crashSafe_iff hfl hI]
  exact (h.crashed_iff h1 hk hp hI).symm

/-- The indexes of the objects of partition `P`. -/
def Disk.partIdx (P : String) (d : Disk) (i : Nat) : Prop :=
  ∃ f, d.files[i]? = some f ∧ f.inPart P

/-- With `linksAgree` an object belongs to at most one partition. -/
theorem Disk.linksAgree.inPart_unique (hl : d.linksAgree) {i : Nat} {f : File}
    (hf : d.files[i]? = some f) {p q : String} (hp : f.inPart p) (hq : f.inPart q) : q = p := by
  rcases hp with ⟨n, hn, rfl⟩ | ⟨n, hln, rfl⟩ <;>
    rcases hq with ⟨m, hm, rfl⟩ | ⟨m, hlm, rfl⟩
  · rw [hn] at hm
    cases hm
    rfl
  · rcases hl i f m hf hlm with h0 | h0
    · rw [hn] at h0
      cases h0
    · rw [hn] at h0
      cases h0
      rfl
  · rcases hl i f n hf hln with h0 | h0
    · rw [hm] at h0
      cases h0
    · rw [hm] at h0
      cases h0
      rfl
  · rw [hln] at hlm
    cases hlm
    rfl

/--
On a disk with `linksAgree`, which every reachable disk has, the objects of a partition are a
fence of it. Blob requests on handles of other partitions are then outside the fence.
-/
theorem Disk.fenced_partIdx (hl : d.linksAgree) (P : String) : d.Fenced P (d.partIdx P) :=
  ⟨fun _ f hf hin => ⟨f, hf, hin⟩,
    fun _ ⟨f, hf, hin⟩ => ⟨f, hf, fun _ hq => hl.inPart_unique hf hin hq⟩⟩

/-- A fence can be widened by handles of objects that are in no partition any more. -/
theorem Disk.Fenced.insert (h : d.Fenced P X) {id : Nat} {f : File} (hf : d.files[id]? = some f)
    (hnone : ∀ q, ¬ f.inPart q) : d.Fenced P fun i => X i ∨ i = id :=
  ⟨fun i g hg hin => .inl (h.inside i g hg hin), fun i hi => by
    rcases hi with hi | rfl
    · exact h.guards i hi
    · exact ⟨f, hf, fun q hq => absurd hq (hnone q)⟩⟩

end Commonware.Runtime

