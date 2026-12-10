import Commonware.Runtime.FrameSteps
import Commonware.Runtime.ClosureSim

/-!
# Frame rules for disks

Facts about one component survive storage requests of other components.

```text
 object level      a completion or an interruption leaves every object it does not touch
                   as it is                                   Disk.complete_untouched
 name level        it leaves the names, the lookups and the existence of every partition
                   the request does not name as they are      Disk.complete_names_other
 fence             X fences partition P: every object of P is behind an index in X, and the
                   objects behind X belong to no other partition. A request outside the
                   fence keeps the fence and every object behind X
                                                              Disk.Fenced.complete
 crash level       I is local to P when it only depends on the objects of P. With every
                   request in flight outside the fence, the crash states show to I what a
                   crash of the disk alone shows              Disk.Fenced.crashSafe_iff
```

A request is outside the fence when it is a blob request on a handle not in `X`, or an open,
remove or scan of another partition. All laws hold for `Disk.complete` with either fate and
every oracle answer, and for `Disk.interrupt`.
-/

namespace Commonware.Runtime

variable {d D : Disk} {req : Request} {mark : Nat} {inflight : List Request}

/-! ## Reading an evolution -/

private theorem pointwise_length {S : Nat → File → File → Prop} (h : Disk.Pointwise S d D) :
    D.files.length = d.files.length := by
  apply Nat.le_antisymm
  · apply Nat.le_of_not_lt
    intro hlt
    obtain ⟨f, hf⟩ := (h d.files.length).2 _ (List.getElem?_eq_getElem hlt)
    have := (List.getElem?_eq_some_iff.mp hf).1
    omega
  · apply Nat.le_of_not_lt
    intro hlt
    obtain ⟨f', hf', -⟩ := (h D.files.length).1 _ (List.getElem?_eq_getElem hlt)
    have := (List.getElem?_eq_some_iff.mp hf').1
    omega

/-- Every old object is still behind its index, one step later. -/
theorem Disk.Evolves.forward (h : d.Evolves req mark inflight D) {i : Nat} {f : File}
    (hf : d.files[i]? = some f) :
    ∃ f', D.files[i]? = some f' ∧ d.FileStep req mark inflight i f f' := by
  rcases h with h | ⟨D₀, g, h, hD, -⟩
  · exact (h i).1 f hf
  · obtain ⟨f', hf', hs⟩ := (h i).1 f hf
    have hlt : i < D₀.files.length := (List.getElem?_eq_some_iff.mp hf').1
    exact ⟨f', by rw [hD, List.getElem?_append_left hlt]; exact hf', hs⟩

/-- Every object is an old object one step later, or the one new object at the end. -/
theorem Disk.Evolves.backward (h : d.Evolves req mark inflight D) {i : Nat} {f' : File}
    (hf' : D.files[i]? = some f') :
    (∃ f, d.files[i]? = some f ∧ d.FileStep req mark inflight i f f') ∨
      (i = d.files.length ∧ d.NewFile req f') := by
  have back : ∀ {D₀ : Disk}, Disk.Pointwise (d.FileStep req mark inflight) d D₀ →
      ∀ (i : Nat) (f' : File), D₀.files[i]? = some f' →
        ∃ f, d.files[i]? = some f ∧ d.FileStep req mark inflight i f f' := by
    intro D₀ h i f' hf'
    obtain ⟨f, hf⟩ := (h i).2 f' hf'
    obtain ⟨f'', hf'', hs⟩ := (h i).1 f hf
    rw [hf'] at hf''
    cases hf''
    exact ⟨f, hf, hs⟩
  rcases h with h | ⟨D₀, g, h, hD, hg⟩
  · exact .inl (back h i f' hf')
  · rw [hD, List.getElem?_append] at hf'
    split at hf'
    · exact .inl (back h i f' hf')
    · rw [List.getElem?_singleton] at hf'
      split at hf'
      · cases hf'
        have := pointwise_length h
        exact .inr ⟨by omega, hg⟩
      · cases hf'

/-- An index the request does not touch holds the same object, or none, as before. -/
theorem Disk.Evolves.untouched (h : d.Evolves req mark inflight D) {i : Nat}
    (hi : ¬ req.touches d i) : D.files[i]? = d.files[i]? := by
  cases hf : d.files[i]? with
  | some f =>
    obtain ⟨f', hf', hs⟩ := h.forward hf
    rw [hf', hs.untouched hi]
  | none =>
    cases hf' : D.files[i]? with
    | none => rfl
    | some f' =>
      rcases h.backward hf' with ⟨f, hf₀, -⟩ | ⟨rfl, hg⟩
      · rw [hf] at hf₀
        cases hf₀
      · exact absurd hg.touched hi

/-- At most one object is added, at the end. -/
theorem Disk.Evolves.length (h : d.Evolves req mark inflight D) :
    d.files.length ≤ D.files.length ∧ D.files.length ≤ d.files.length + 1 := by
  rcases h with h | ⟨D₀, g, h, hD, -⟩
  · have := pointwise_length h
    omega
  · have := pointwise_length h
    rw [hD, List.length_append, List.length_singleton]
    omega

end Commonware.Runtime

namespace Commonware.Runtime

variable {d d' D : Disk} {req : Request} {mark : Nat} {inflight : List Request} {q : String}

/-! ## Objects the request does not touch -/

/-- A completion leaves every object it does not touch as it is, with either fate. -/
theorem Disk.complete_untouched (d : Disk) (req : Request) (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) {i : Nat} (hi : ¬ req.touches d i) :
    (d.complete req mark fate inflight choice).2.1.files[i]? = d.files[i]? :=
  (d.complete_evolves req mark fate inflight choice).untouched hi

/-- An interrupted request leaves every object it does not touch as it is. -/
theorem Disk.interrupt_untouched (d : Disk) (req : Request) (choice : Nat → Nat) {i : Nat}
    (hi : ¬ req.touches d i) : (d.interrupt req choice).files[i]? = d.files[i]? :=
  (d.interrupt_evolves req choice 0 []).untouched hi

/-- A completion adds at most one object, at the end. -/
theorem Disk.complete_length (d : Disk) (req : Request) (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    d.files.length ≤ (d.complete req mark fate inflight choice).2.1.files.length ∧
      (d.complete req mark fate inflight choice).2.1.files.length ≤ d.files.length + 1 :=
  (d.complete_evolves req mark fate inflight choice).length

/-- An interrupted request adds at most one object, at the end. -/
theorem Disk.interrupt_length (d : Disk) (req : Request) (choice : Nat → Nat) :
    d.files.length ≤ (d.interrupt req choice).files.length ∧
      (d.interrupt req choice).files.length ≤ d.files.length + 1 :=
  (d.interrupt_evolves req choice 0 []).length

/-- A blob request touches at most the object behind its handle. -/
theorem Request.touches_blob {id i : Nat} (h : req.blob? = some id) (ht : req.touches d i) :
    i = id := by
  cases req <;> simp_all [Request.blob?, Request.touches]

/-- A blob request leaves the object behind every other handle as it is. -/
theorem Disk.complete_other_handle (d : Disk) {req : Request} (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) {id i : Nat} (h : req.blob? = some id)
    (hi : i ≠ id) : (d.complete req mark fate inflight choice).2.1.files[i]? = d.files[i]? :=
  d.complete_untouched req mark fate inflight choice fun ht => hi (Request.touches_blob h ht)

/-- A handle of this run stays one through every completion and keeps its index. -/
theorem Disk.Evolves.handle (h : d.Evolves req mark inflight D) {i : Nat} {f : File}
    (hf : d.handle? i = some f) :
    ∃ f', D.handle? i = some f' ∧ d.FileStep req mark inflight i f f' := by
  obtain ⟨hfile, hl⟩ := Disk.handle?_some hf
  obtain ⟨f', hf', hs⟩ := h.forward hfile
  exact ⟨f', by simp [Disk.handle?, hf', hs.lease hl], hs⟩

/-! ## Names of the partitions the request does not name -/

/-- A request can only unlink names of the partition it names. -/
theorem Request.target_part {n : BlobName} (h : req.target n = true) :
    req.part? = some n.partition := by
  cases req <;> simp_all [Request.target, Request.part?, removeTarget]

/-- Behind every index the two disks link the same name of partition `q`, or none. -/
def Disk.NamesAgree (q : String) (d d' : Disk) : Prop :=
  ∀ (i : Nat) (n : BlobName), n.partition = q →
    ((∃ f, d.files[i]? = some f ∧ f.name = some n) ↔
      ∃ f, d'.files[i]? = some f ∧ f.name = some n)

/-- A request changes no name of a partition it does not name. -/
theorem Disk.Evolves.namesAgree (h : d.Evolves req mark inflight D) (hq : req.part? ≠ some q) :
    d.NamesAgree q D := by
  intro i n hn
  constructor
  · rintro ⟨f, hf, hname⟩
    obtain ⟨f', hf', hs⟩ := h.forward hf
    refine ⟨f', hf', ?_⟩
    rcases hs.name with h1 | ⟨-, n', hn', ht⟩
    · rw [h1, hname]
    · rw [hname] at hn'
      cases hn'
      exact absurd (hn ▸ Request.target_part ht) hq
  · rintro ⟨f', hf', hname⟩
    rcases h.backward hf' with ⟨f, hf, hs⟩ | ⟨-, hg⟩
    · refine ⟨f, hf, ?_⟩
      rcases hs.name with h1 | ⟨h1, -⟩
      · rw [← h1, hname]
      · rw [h1] at hname
        cases hname
    · obtain ⟨p, nn, vlo, vhi, rfl, hgn, -⟩ := hg.name
      rw [hname] at hgn
      cases hgn
      subst hn
      exact absurd rfl hq

/-- Disks that agree on the names of a partition resolve its names to the same handles. -/
theorem Disk.NamesAgree.lookup (h : d.NamesAgree q d') {n : BlobName} (hn : n.partition = q) :
    d.lookup n = d'.lookup n := by
  cases hl : d'.lookup n with
  | none =>
    rw [Disk.storage_lookup_eq_none_iff] at hl ⊢
    intro id f hf hname
    obtain ⟨f', hf', hn'⟩ := (h id n hn).mp ⟨f, hf, hname⟩
    exact hl id f' hf' hn'
  | some id =>
    rw [Disk.storage_lookup_eq_some_iff] at hl ⊢
    obtain ⟨hex, hmin⟩ := hl
    refine ⟨(h id n hn).mpr hex, fun j g hj hg hname => ?_⟩
    obtain ⟨g', hg', hn'⟩ := (h j n hn).mp ⟨g, hg, hname⟩
    exact hmin j g' hj hg' hn'

end Commonware.Runtime


namespace Commonware.Runtime

variable {d d' D : Disk} {req : Request} {mark : Nat} {inflight : List Request} {q : String}

private theorem filterMap_congr_getElem? {α β : Type} (g : α → Option β) :
    ∀ (l l' : List α), (∀ i : Nat, l[i]?.bind g = l'[i]?.bind g) →
      l.filterMap g = l'.filterMap g
  | [], [], _ => rfl
  | [], a :: l', h => by
    have h0 : g a = none := by simpa using (h 0).symm
    have ih := filterMap_congr_getElem? g [] l' fun i => by simpa using h (i + 1)
    rw [List.filterMap_cons, h0]
    exact ih
  | a :: l, [], h => by
    have h0 : g a = none := by simpa using h 0
    have ih := filterMap_congr_getElem? g l [] fun i => by simpa using h (i + 1)
    rw [List.filterMap_cons, h0]
    exact ih
  | a :: l, a' :: l', h => by
    have h0 : g a = g a' := by simpa using h 0
    have ih := filterMap_congr_getElem? g l l' fun i => by simpa using h (i + 1)
    rw [List.filterMap_cons, List.filterMap_cons, h0, ih]

/-- The name an object contributes to the scan of partition `q`. -/
private def nameIn (q : String) (f : File) : Option Bytes :=
  match f.name with
  | some n => if n.partition == q then some n.name else none
  | none => none

private theorem nameIn_eq_some {f : File} {b : Bytes} :
    nameIn q f = some b ↔ ∃ n, f.name = some n ∧ n.partition = q ∧ n.name = b := by
  unfold nameIn
  cases hn : f.name with
  | none => simp
  | some n =>
    by_cases hp : n.partition = q
    · simp [hp]
    · simp [hp]

/-- Disks that agree on the names of a partition scan it alike. -/
theorem Disk.NamesAgree.names (h : d.NamesAgree q d') : d.names q = d'.names q := by
  have key : ∀ (d d' : Disk), d.NamesAgree q d' → ∀ (i : Nat) (b : Bytes),
      d.files[i]?.bind (nameIn q) = some b → d'.files[i]?.bind (nameIn q) = some b := by
    intro d d' h i b hb
    rw [Option.bind_eq_some_iff] at hb ⊢
    obtain ⟨f, hf, hfb⟩ := hb
    obtain ⟨n, hn, hp, hnb⟩ := nameIn_eq_some.mp hfb
    obtain ⟨f', hf', hn'⟩ := (h i n hp).mp ⟨f, hf, hn⟩
    exact ⟨f', hf', nameIn_eq_some.mpr ⟨n, hn', hp, hnb⟩⟩
  have hsymm : d'.NamesAgree q d := fun i n hn => (h i n hn).symm
  show d.files.filterMap (nameIn q) = d'.files.filterMap (nameIn q)
  apply filterMap_congr_getElem?
  intro i
  apply Option.ext
  intro b
  exact ⟨key d d' h i b, key d' d hsymm i b⟩

/-- Disks that agree on the names and on the listing of a partition agree on its existence. -/
theorem Disk.NamesAgree.hasPartition (h : d.NamesAgree q d')
    (hp : d.parts.contains q = d'.parts.contains q) : d.hasPartition q = d'.hasPartition q := by
  unfold Disk.hasPartition
  rw [h.names, hp]

/-! ## The partition list -/

private theorem mem_addPart {p : String} (h : p ≠ q) (d : Disk) :
    q ∈ (d.addPart p).parts ↔ q ∈ d.parts := by
  unfold Disk.addPart
  split
  · rfl
  · simp [Ne.symm h]

private theorem mem_dropPart {p : String} (h : p ≠ q) (d : Disk) :
    q ∈ (d.dropPart p).parts ↔ q ∈ d.parts := by
  simp [Disk.dropPart, List.mem_filter, Ne.symm h]

private theorem failOpen_parts {p : String} (h : p ≠ q) (d : Disk) (n : Bytes) (vlo vhi : Nat)
    (choice : Nat → Nat) :
    (d.failOpen p n vlo vhi choice).1.parts.contains q = d.parts.contains q := by
  simp only [Disk.failOpen]
  repeat' split
  all_goals simp [Disk.addFile, mem_addPart h]

/-- A completion lists or drops no partition but the one it names. -/
theorem Disk.complete_parts (d : Disk) {req : Request} (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) (hq : req.part? ≠ some q) :
    (d.complete req mark fate inflight choice).2.1.parts.contains q = d.parts.contains q := by
  cases req with
  | read id offset len => rw [complete_read_disk]
  | write id offset bytes sync =>
    simp only [Disk.complete, Disk.completeWrite]
    repeat' split
    all_goals simp
  | resize id len =>
    simp only [Disk.complete, Disk.completeResize]
    repeat' split
    all_goals simp
  | sync id =>
    simp only [Disk.complete, Disk.completeSync]
    repeat' split
    all_goals simp
  | close id =>
    simp only [Disk.complete, Disk.completeClose]
    repeat' split
    all_goals simp
  | «open» p n vlo vhi =>
    have hp : p ≠ q := fun h => hq (h ▸ rfl)
    simp only [Disk.complete, Disk.completeOpen]
    cases fate with
    | some c => exact failOpen_parts hp d n vlo vhi choice
    | none =>
      dsimp only
      repeat' split
      all_goals simp [Disk.addFile, Disk.claim, Disk.mapFiles, mem_addPart hp]
  | remove p name =>
    have hp : p ≠ q := fun h => hq (h ▸ rfl)
    simp only [Disk.complete, Disk.completeRemove]
    repeat' split
    all_goals simp [Disk.ghostFiles, Disk.mapFiles, mem_addPart hp, mem_dropPart hp]
  | scan p =>
    simp only [Disk.complete, Disk.completeScan]
    repeat' split
    all_goals rfl

/-- An interrupted request lists or drops no partition but the one it names. -/
theorem Disk.interrupt_parts (d : Disk) {req : Request} (choice : Nat → Nat)
    (hq : req.part? ≠ some q) :
    (d.interrupt req choice).parts.contains q = d.parts.contains q := by
  cases req with
  | write id offset bytes sync =>
    simp only [Disk.interrupt]
    repeat' split
    all_goals simp
  | resize id len =>
    simp only [Disk.interrupt]
    repeat' split
    all_goals simp
  | «open» p n vlo vhi =>
    have hp : p ≠ q := fun h => hq (h ▸ rfl)
    exact failOpen_parts hp d n vlo vhi choice
  | remove p name =>
    simp only [Disk.interrupt]
    split <;> rfl
  | read id offset len => rfl
  | sync id => rfl
  | close id => rfl
  | scan p => rfl

end Commonware.Runtime


namespace Commonware.Runtime

variable {d d' D : Disk} {req : Request} {q : String}

/-! ## Other partitions across one request -/

/-- A completion changes no name of a partition it does not name. -/
theorem Disk.complete_namesAgree (d : Disk) {req : Request} (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) (hq : req.part? ≠ some q) :
    d.NamesAgree q (d.complete req mark fate inflight choice).2.1 :=
  (d.complete_evolves req mark fate inflight choice).namesAgree hq

/-- An interrupted request changes no name of a partition it does not name. -/
theorem Disk.interrupt_namesAgree (d : Disk) {req : Request} (choice : Nat → Nat)
    (hq : req.part? ≠ some q) : d.NamesAgree q (d.interrupt req choice) :=
  (d.interrupt_evolves req choice 0 []).namesAgree hq

/-- A completion leaves the scan of every partition it does not name as it is. -/
theorem Disk.complete_names_other (d : Disk) {req : Request} (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) (hq : req.part? ≠ some q) :
    (d.complete req mark fate inflight choice).2.1.names q = d.names q :=
  (d.complete_namesAgree mark fate inflight choice hq).names.symm

/-- A completion resolves every name of a partition it does not name as before. -/
theorem Disk.complete_lookup_other (d : Disk) {req : Request} (mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) {n : BlobName}
    (hq : req.part? ≠ some n.partition) :
    (d.complete req mark fate inflight choice).2.1.lookup n = d.lookup n :=
  ((d.complete_namesAgree mark fate inflight choice hq).lookup rfl).symm

/-- A completion keeps the existence of every partition it does not name. -/
theorem Disk.complete_hasPartition_other (d : Disk) {req : Request} (mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat)
    (hq : req.part? ≠ some q) :
    (d.complete req mark fate inflight choice).2.1.hasPartition q = d.hasPartition q :=
  ((d.complete_namesAgree mark fate inflight choice hq).hasPartition
    (d.complete_parts mark fate inflight choice hq).symm).symm

/-- An interrupted request leaves the scan of every partition it does not name as it is. -/
theorem Disk.interrupt_names_other (d : Disk) {req : Request} (choice : Nat → Nat)
    (hq : req.part? ≠ some q) : (d.interrupt req choice).names q = d.names q :=
  (d.interrupt_namesAgree choice hq).names.symm

/-- An interrupted request resolves every name of a partition it does not name as before. -/
theorem Disk.interrupt_lookup_other (d : Disk) {req : Request} (choice : Nat → Nat)
    {n : BlobName} (hq : req.part? ≠ some n.partition) :
    (d.interrupt req choice).lookup n = d.lookup n :=
  ((d.interrupt_namesAgree choice hq).lookup rfl).symm

/-- An interrupted request keeps the existence of every partition it does not name. -/
theorem Disk.interrupt_hasPartition_other (d : Disk) {req : Request} (choice : Nat → Nat)
    (hq : req.part? ≠ some q) : (d.interrupt req choice).hasPartition q = d.hasPartition q :=
  ((d.interrupt_namesAgree choice hq).hasPartition (d.interrupt_parts choice hq).symm).symm

/-- A blob request names no partition: it changes no name, no lookup and no partition. -/
theorem Request.part?_of_blob {id : Nat} (h : req.blob? = some id) (q : String) :
    req.part? ≠ some q := by
  cases req <;> simp_all [Request.blob?, Request.part?]

end Commonware.Runtime

