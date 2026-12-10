import Commonware.Runtime.ClosureSim

/-!
# The closure law for a remove that unlinked some of its names

A failed remove of a partition unlinks any subset of its names. The same remove in flight
unlinks all of them. `DiskSim` relates the two disks as long as the run of the other
requests is calm: no interrupted open sets a version on a name that only the completed disk
still links. A run that is not calm is reordered.

```text
 partition p:  x (object 0),  y (object 1, no version)     the failed remove unlinked only x
 in flight:    open x, open y

 after the completion                   before it, the same crash state
 open x   creates object 2              open y   sets a version on object 1
 open y   sets a version on object 1    remove   unlinks x and y, the crash links y again
                                        open x   creates object 2
```

The open that sets the version commutes with every request interrupted before it
(`Disk.interruptAll_setVersion`), so it moves to the front. There it does the same to the
disk before the completion. What is left is one request shorter: `Disk.ghost_mask_crash` is an
induction on the number of requests, and `Disk.crashStates_of_ghost_mask` is the closure law
for such a completion.
-/

namespace Commonware.Runtime

/-! ## Interrupt lists -/

/-- Interrupting a list depends only on the answers of its positions. -/
theorem Disk.interruptAll_congr (order : List Request) (c₁ c₂ : Nat → Nat → Nat) (d : Disk)
    (h : ∀ i, i < order.length → c₁ i = c₂ i) :
    Disk.interruptAll order c₁ d = Disk.interruptAll order c₂ d := by
  induction order generalizing c₁ c₂ d with
  | nil => rfl
  | cons r rest ih =>
    simp only [Disk.interruptAll]
    rw [h 0 (by simp)]
    exact ih _ _ _ fun i hi => h (i + 1) (by simp; omega)

/-- A request interrupted after a list is the last element of the interrupted list. -/
theorem Disk.interruptAll_concat (order : List Request) (req : Request) (c : Nat → Nat → Nat)
    (d : Disk) :
    Disk.interruptAll (order ++ [req]) c d =
      (Disk.interruptAll order c d).interrupt req (c order.length) := by
  induction order generalizing c d with
  | nil => rfl
  | cons r rest ih =>
    simp only [List.cons_append, Disk.interruptAll, List.length_cons]
    exact ih _ _

/-- Two lists interrupted in a row. The second list uses the answers past the first. -/
theorem Disk.interruptAll_append (l₁ l₂ : List Request) (c : Nat → Nat → Nat) (d : Disk) :
    Disk.interruptAll (l₁ ++ l₂) c d =
      Disk.interruptAll l₂ (fun i => c (l₁.length + i)) (Disk.interruptAll l₁ c d) := by
  induction l₁ generalizing c d with
  | nil => simp [Disk.interruptAll]
  | cons r rest ih =>
    simp only [List.cons_append, Disk.interruptAll, List.length_cons, ih]
    refine Disk.interruptAll_congr l₂ _ _ _ fun i _ => ?_
    congr 1
    omega

/-- A request in flight never removes an object. -/
theorem Disk.length_le_interrupt (d : Disk) (req : Request) (c : Nat → Nat) :
    d.files.length ≤ (d.interrupt req c).files.length := by
  have hlogs : ∀ id, req.logs? = some id → d.files.length ≤ (d.interrupt req c).files.length := by
    intro id hid
    rw [Disk.interrupt_logs hid]
    split
    · exact Nat.le_refl _
    · unfold Disk.logMuts
      split <;> simp [Disk.setFile]
  cases req with
  | write id off bytes sync => exact hlogs id rfl
  | resize id len => exact hlogs id rfl
  | «open» p n vlo vhi =>
    simp only [Disk.interrupt, Disk.failOpen]
    repeat' split
    all_goals simp [Disk.addFile, Disk.setFile, Disk.storage_addPart_files]
  | remove p name =>
    simp only [Disk.interrupt]
    split <;> simp [Disk.ghostFiles]
  | _ => simp [Disk.interrupt]

/-! ## Calm runs -/

/-- Without `Z` indexes every run is calm. -/
theorem Disk.calmRun_of_false (order : List Request) (choices : Nat → Nat → Nat) (a : Disk) :
    Disk.CalmRun (fun _ => False) order choices a := by
  induction order generalizing choices a with
  | nil => trivial
  | cons req rest ih => exact ⟨fun _ _ _ _ _ _ _ _ hz => hz.elim, ih _ _⟩

/-- A request that is not calm is an open that sets a version on an object at a `Z` index. -/
theorem Disk.exists_of_not_calm {Z : Nat → Prop} {a : Disk} {req : Request} {c : Nat → Nat}
    (h : ¬a.Calm Z req c) :
    ∃ p n vlo vhi i fa, req = .open p n vlo vhi ∧ a.find ⟨p, n⟩ = some (i, fa) ∧ Z i ∧
      fa.version = none ∧ a.interrupt req c ≠ a :=
  Classical.byContradiction fun hno => h fun p n vlo vhi hreq i fa hfa hz hver =>
    Classical.byContradiction fun hne => hno ⟨p, n, vlo, vhi, i, fa, hreq, hfa, hz, hver, hne⟩

/-- A run is calm, or some request of it is not calm on the disk it is interrupted on. -/
theorem Disk.calmRun_or (Z : Nat → Prop) (order : List Request) (choices : Nat → Nat → Nat)
    (a : Disk) :
    Disk.CalmRun Z order choices a ∨ ∃ pre req post, order = pre ++ req :: post ∧
      ¬(Disk.interruptAll pre choices a).Calm Z req (choices pre.length) := by
  induction order generalizing choices a with
  | nil => exact .inl trivial
  | cons r rest ih =>
    by_cases hc : a.Calm Z r (choices 0)
    · rcases ih (fun i => choices (i + 1)) (a.interrupt r (choices 0)) with
        h | ⟨pre, req, post, rfl, h⟩
      · exact .inl ⟨hc, h⟩
      · exact .inr ⟨r :: pre, req, post, rfl, h⟩
    · exact .inr ⟨[], r, rest, rfl, hc⟩

/-! ## Some names unlinked against all names unlinked -/

/--
Unlinking the names `t` selects on `b` only. A crash of `b` can link every such object
again. An object without a committed version sits at a `Z` index.
-/
theorem FileSim.ghost_right (A : Request → Prop) (Z : Nat → Prop) (i : Nat) (f : File)
    (t : BlobName → Bool) (hl : ∀ k, f.link = .unsettled k → f.name = none ∨ f.name = some k)
    (hver : ∀ n, f.name = some n → t n = true → f.version = none → Z i) :
    FileSim A Z i f (f.ghost t) := by
  cases hn : f.name with
  | none =>
    rw [File.ghost_of_name_none t hn]
    exact FileSim.refl A Z i f
  | some n =>
    cases ht : t n with
    | false =>
      rw [File.ghost_of_not_target t hn ht]
      exact FileSim.refl A Z i f
    | true =>
      rw [File.ghost_of_target t hn ht]
      refine ⟨fun _ => Iff.rfl, .inr ⟨rfl, id, crashWithin_refl _ _,
        .inr (.inr ⟨n, hn, ?_, rfl, rfl, hver n hn ht⟩)⟩⟩
      cases hlk : f.link with
      | settled => exact .inl rfl
      | unsettled k =>
        rcases hl k hlk with h0 | h0
        · rw [hn] at h0; cases h0
        · rw [hn] at h0
          cases h0
          exact .inr rfl

/-- Two disks whose objects are images of the objects of one disk, related index by index. -/
theorem DiskSim.of_mapIdx {A : Request → Prop} {Z : Nat → Prop} {d a b : Disk}
    (ga gb : Nat → File → File) (ha : a.files = d.files.mapIdx ga)
    (hb : b.files = d.files.mapIdx gb)
    (h : ∀ i f, d.files[i]? = some f → FileSim A Z i (ga i f) (gb i f)) : DiskSim A Z a b := by
  refine ⟨by simp [ha, hb], fun i fa fb hfa hfb => ?_⟩
  rw [ha, List.getElem?_mapIdx, Option.map_eq_some_iff] at hfa
  rw [hb, List.getElem?_mapIdx, Option.map_eq_some_iff] at hfb
  obtain ⟨f, hf, rfl⟩ := hfa
  obtain ⟨f', hf', rfl⟩ := hfb
  rw [hf] at hf'
  cases hf'
  exact h i f hf

/--
A disk with some of the selected names unlinked against the disk with all of them unlinked.
A name without a version that only the first disk links sits at an index of `d`.
-/
theorem Disk.ghost_mask_sim (A : Request → Prop) {d : Disk} (hl : d.linksAgree) (e : Disk)
    (t : BlobName → Bool) (m : Nat → Bool) (he : e.files = (d.ghostFiles t m).files) :
    DiskSim A (fun i => i < d.files.length) e (d.ghostFiles t fun _ => true) := by
  refine DiskSim.of_mapIdx (d := d) (fun i f => if m i then f.ghost t else f)
    (fun _ f => f.ghost t) (by rw [he]; rfl) (by simp [Disk.ghostFiles]) fun i f hf => ?_
  cases hm : m i with
  | true => simpa using FileSim.refl A _ i (f.ghost t)
  | false =>
    simpa using FileSim.ghost_right A _ i f t (fun k hk => hl i f k hf hk)
      fun _ _ _ _ => (List.getElem?_eq_some_iff.mp hf).1

/-- An object that still has a name after an unlink was not selected. -/
theorem File.ghost_of_name_some {t : BlobName → Bool} {f : File} {k : BlobName}
    (h : (f.ghost t).name = some k) : f.ghost t = f := by
  cases hn : f.name with
  | none => exact File.ghost_of_name_none t hn
  | some n =>
    cases ht : t n with
    | false => exact File.ghost_of_not_target t hn ht
    | true =>
      rw [File.ghost_of_target t hn ht] at h
      cases h

/-! ## A version set by an interrupted open -/

/-- Two disks with the same objects and the same partitions are equal. -/
theorem Disk.ext_files {x y : Disk} (h₁ : x.files = y.files) (h₂ : x.parts = y.parts) : x = y := by
  cases x
  cases y
  simp_all

/-- An object with a name resolves under that name when the names are distinct. -/
theorem Disk.find_of_named {d : Disk} (hnd : d.namesDistinct) {i : Nat} {f : File} {k : BlobName}
    (hf : d.files[i]? = some f) (hn : f.name = some k) : d.find k = some (i, f) := by
  apply Disk.storage_find_of_lookup _ hf
  rw [Disk.storage_lookup_eq_some_iff]
  refine ⟨⟨f, hf, hn⟩, fun j g hj hg hgn => ?_⟩
  have := hnd j i g f k hg hf hgn hn
  omega

/-- The object with a tentative version: what an interrupted open leaves on an unfinished name. -/
def File.setVersion (f : File) (v : Nat) : File := { f with version := some v, tentative := true }

/-- The disk with a tentative version on object `i`. -/
def Disk.setVersion (d : Disk) (i v : Nat) : Disk :=
  { d with files := d.files.mapIdx fun j f => if j = i then f.setVersion v else f }

/-! ### The version commutes with every disk update -/

/-- Object `j` of the disk with a tentative version on object `i`. -/
private theorem Disk.setVersion_getElem? (d : Disk) (i v j : Nat) :
    (d.setVersion i v).files[j]? =
      if j = i then d.files[j]?.map (·.setVersion v) else d.files[j]? := by
  simp only [Disk.setVersion, List.getElem?_mapIdx]
  split <;> simp

/-- Unlinking a name does not read the version. -/
private theorem File.ghost_setVersion (t : BlobName → Bool) (f : File) (v : Nat) :
    (f.setVersion v).ghost t = (f.ghost t).setVersion v := by
  unfold File.ghost
  simp only [File.setVersion]
  split
  · split <;> rfl
  · rfl

/-- Replacing an object by itself with a tentative version. -/
private theorem Disk.setFile_setVersion {d : Disk} {i : Nat} {f : File}
    (hf : d.files[i]? = some f) (v : Nat) : d.setFile i (f.setVersion v) = d.setVersion i v := by
  obtain ⟨hlt, rfl⟩ := List.getElem?_eq_some_iff.mp hf
  refine Disk.ext_files (List.ext_getElem? fun j => ?_) rfl
  rw [Disk.setVersion_getElem?]
  simp only [Disk.setFile, List.getElem?_set]
  by_cases hji : i = j
  · subst hji
    simp [hlt]
  · have hij : ¬j = i := fun h => hji h.symm
    simp [hji, hij]

private theorem Disk.setVersion_addPart (d : Disk) (i v : Nat) (p : String) :
    (d.setVersion i v).addPart p = (d.addPart p).setVersion i v := by
  by_cases h : d.parts.contains p = true <;>
    simp only [Disk.addPart, Disk.setVersion, h, Bool.false_eq_true, ↓reduceIte]

private theorem Disk.setVersion_addFile {d : Disk} {i : Nat} (hi : i < d.files.length) (v : Nat)
    (g : File) : (d.setVersion i v).addFile g = (d.addFile g).setVersion i v := by
  refine Disk.ext_files (List.ext_getElem? fun j => ?_) rfl
  rw [Disk.setVersion_getElem?]
  simp only [Disk.addFile, List.getElem?_append, Disk.setVersion, List.length_mapIdx,
    List.getElem?_mapIdx]
  by_cases hj : j < d.files.length
  · simp only [hj, ↓reduceIte]
    split <;> simp
  · have hji : ¬j = i := by omega
    simp [hj, hji]

private theorem Disk.setVersion_setFile {d : Disk} {i k : Nat} (hk : k ≠ i) (v : Nat)
    (g : File) : (d.setVersion i v).setFile k g = (d.setFile k g).setVersion i v := by
  refine Disk.ext_files (List.ext_getElem? fun j => ?_) rfl
  rw [Disk.setVersion_getElem?]
  simp only [Disk.setFile, List.getElem?_set, Disk.setVersion, List.length_mapIdx,
    List.getElem?_mapIdx]
  by_cases hkj : k = j
  · subst hkj
    simp only [↓reduceIte, hk]
  · simp only [hkj, ↓reduceIte]
    split <;> simp

private theorem Disk.setVersion_ghostFiles (d : Disk) (i v : Nat) (t : BlobName → Bool)
    (pick : Nat → Bool) :
    (d.setVersion i v).ghostFiles t pick = (d.ghostFiles t pick).setVersion i v := by
  refine Disk.ext_files (List.ext_getElem? fun j => ?_) rfl
  rw [Disk.setVersion_getElem?]
  simp only [Disk.ghostFiles, Disk.setVersion, List.getElem?_mapIdx, Option.map_map]
  cases d.files[j]? with
  | none => simp
  | some f =>
    by_cases hji : j = i <;> cases pick j <;> simp [hji, File.ghost_setVersion]

private theorem Disk.setVersion_logMuts {d : Disk} {i id : Nat} (hid : id ≠ i) (v : Nat)
    (ms : List Mutation) : (d.setVersion i v).logMuts id ms = (d.logMuts id ms).setVersion i v := by
  unfold Disk.logMuts
  rw [Disk.setVersion_getElem?]
  simp only [hid, ↓reduceIte]
  split
  · exact Disk.setVersion_setFile hid v _
  · rfl

/-- A tentative version changes no name, so every name resolves to the same index. -/
private theorem Disk.lookup_setVersion (d : Disk) (i v : Nat) (k : BlobName) :
    (d.setVersion i v).lookup k = d.lookup k := by
  have hname : ∀ (j : Nat) (g : File), (d.setVersion i v).files[j]? = some g →
      ∃ f, d.files[j]? = some f ∧ g.name = f.name := by
    intro j g hg
    rw [Disk.setVersion_getElem?] at hg
    split at hg
    · obtain ⟨f, hf, rfl⟩ := Option.map_eq_some_iff.mp hg
      exact ⟨f, hf, rfl⟩
    · exact ⟨g, hg, rfl⟩
  cases h : d.lookup k with
  | none =>
    rw [Disk.storage_lookup_eq_none_iff] at h ⊢
    intro j g hg
    obtain ⟨f, hf, hn⟩ := hname j g hg
    rw [hn]
    exact h j f hf
  | some id =>
    rw [Disk.storage_lookup_eq_some_iff] at h ⊢
    obtain ⟨⟨f, hf, hn⟩, hmin⟩ := h
    refine ⟨?_, fun j g hj hg => ?_⟩
    · rw [Disk.setVersion_getElem?, hf]
      split
      · exact ⟨_, rfl, hn⟩
      · exact ⟨_, rfl, hn⟩
    · obtain ⟨f', hf', hn'⟩ := hname j g hg
      rw [hn']
      exact hmin j f' hj hf'

/-- The blob a name resolves to after a tentative version was set on object `i`. -/
private theorem Disk.find_setVersion (d : Disk) (i v : Nat) (k : BlobName) :
    (d.setVersion i v).find k =
      (d.find k).map fun x => (x.1, if x.1 = i then x.2.setVersion v else x.2) := by
  simp only [Disk.find, Disk.lookup_setVersion]
  cases d.lookup k with
  | none => rfl
  | some id =>
    simp only [Disk.setVersion_getElem?]
    by_cases h : id = i <;> cases d.files[id]? <;> simp [h]

/-- A handle is valid with or without a tentative version on object `i`. -/
private theorem Disk.handle?_setVersion (d : Disk) (i v id : Nat) :
    (d.setVersion i v).handle? id =
      if id = i then (d.handle? id).map (·.setVersion v) else d.handle? id := by
  simp only [Disk.handle?, Disk.setVersion_getElem?]
  by_cases h : id = i
  · simp only [h, ↓reduceIte]
    cases d.files[i]? with
    | none => rfl
    | some f =>
      simp only [Option.map_some, File.setVersion]
      split <;> rfl
  · simp only [h, ↓reduceIte]

/-- Appending to a log keeps the name and the version of every object. -/
private theorem Disk.logMuts_getElem? {d : Disk} {id i : Nat} {ms : List Mutation} {g : File}
    (hg : (d.logMuts id ms).files[i]? = some g) :
    ∃ f, d.files[i]? = some f ∧ f.name = g.name ∧ f.version = g.version := by
  unfold Disk.logMuts at hg
  split at hg
  · rename_i f' hf'
    simp only [Disk.setFile, List.getElem?_set] at hg
    by_cases hidi : id = i
    · subst hidi
      simp only [↓reduceIte, (List.getElem?_eq_some_iff.mp hf').1, Option.some.injEq] at hg
      subst hg
      exact ⟨f', hf', rfl, rfl⟩
    · simp only [hidi, ↓reduceIte] at hg
      exact ⟨g, hg, rfl, rfl⟩
  · exact ⟨g, hg, rfl, rfl⟩

/-- An interrupted open of a name without a version does nothing or sets a tentative version. -/
theorem Disk.interrupt_open_unfinished {d : Disk} {p : String} {n : Bytes} {i : Nat} {f : File}
    (vlo vhi : Nat) (c : Nat → Nat) (hfind : d.find ⟨p, n⟩ = some (i, f))
    (hver : f.version = none) :
    d.interrupt (.open p n vlo vhi) c =
      if (!validPartition p || !namesFit p (some n) || decide (vhi < vlo)) = true ∨ c 0 = 0 then d
      else d.setVersion i (vlo + c 1 % (vhi - vlo + 1)) := by
  obtain ⟨hf, -, -⟩ := Disk.find_some hfind
  by_cases hv : (!validPartition p || !namesFit p (some n) || decide (vhi < vlo)) = true
  · simp [Disk.interrupt, Disk.failOpen, hv]
  · by_cases hc : c 0 = 0
    · simp [Disk.interrupt, Disk.failOpen, hv, hfind, hver, hc]
    · simp only [Disk.interrupt, Disk.failOpen, hv, hfind, hver, hc, Bool.false_eq_true,
        ↓reduceIte, Option.isNone_none, or_self]
      exact Disk.setFile_setVersion hf _

/-! ## Moving a versioning open to the front

```text
 d ------------- q -------------> d.interrupt q c
 |                                |
 | version on object i            | version on object i
 v                                v
 d.setVersion i v ----- q ------> (d.interrupt q c).setVersion i v
```

The square commutes when object `i` of `d.interrupt q c` has a name and no version. A write
or resize cannot name object `i`: a name without a version has no handle. An open of the name
did nothing, an open of another name touches another object, and a remove did not select the
name.
-/

/--
One request interrupted with and without a tentative version on object `i`. When object `i`
has the name and no version afterwards, it had both before and the version commutes with the
request.
-/
theorem Disk.interrupt_setVersion {d : Disk} (hu : d.unfinishedEmpty) {i : Nat} (v : Nat)
    {key : BlobName} (q : Request) (c : Nat → Nat) (hi : i < d.files.length) {g : File}
    (hg : (d.interrupt q c).files[i]? = some g) (hgn : g.name = some key)
    (hgv : g.version = none) :
    (∃ f, d.files[i]? = some f ∧ f.name = some key ∧ f.version = none) ∧
      (d.setVersion i v).interrupt q c = (d.interrupt q c).setVersion i v := by
  have hsame : (∀ x : Disk, x.interrupt q c = x) →
      (∃ f, d.files[i]? = some f ∧ f.name = some key ∧ f.version = none) ∧
        (d.setVersion i v).interrupt q c = (d.interrupt q c).setVersion i v := by
    intro e
    rw [e] at hg
    rw [e, e]
    exact ⟨⟨g, hg, hgn, hgv⟩, rfl⟩
  have hlogs : ∀ id, q.logs? = some id →
      (∃ f, d.files[i]? = some f ∧ f.name = some key ∧ f.version = none) ∧
        (d.setVersion i v).interrupt q c = (d.interrupt q c).setVersion i v := by
    intro id hid
    rw [Disk.interrupt_logs hid] at hg ⊢
    rw [Disk.interrupt_logs hid, Disk.handle?_setVersion]
    have hback : ∃ f, d.files[i]? = some f ∧ f.name = some key ∧ f.version = none := by
      cases hh : d.handle? id with
      | none =>
        rw [hh] at hg
        exact ⟨g, hg, hgn, hgv⟩
      | some f =>
        rw [hh] at hg
        obtain ⟨f', hf', hn', hv'⟩ := Disk.logMuts_getElem? hg
        exact ⟨f', hf', hn'.trans hgn, hv'.trans hgv⟩
    refine ⟨hback, ?_⟩
    obtain ⟨f, hf, -, hfv⟩ := hback
    by_cases hidi : id = i
    · subst hidi
      have hnone : d.handle? id = none := by
        simp [Disk.handle?, hf, (hu id f hf hfv).2.2]
      simp [hnone]
    · simp only [hidi, ↓reduceIte]
      cases d.handle? id with
      | none => rfl
      | some f' => exact Disk.setVersion_logMuts hidi v _
  cases q with
  | write id off bytes sync => exact hlogs id rfl
  | resize id len => exact hlogs id rfl
  | read _ _ _ => exact hsame fun _ => rfl
  | sync _ => exact hsame fun _ => rfl
  | close _ => exact hsame fun _ => rfl
  | scan _ => exact hsame fun _ => rfl
  | remove p name =>
    by_cases hv : (validPartition p && namesFit p name) = true
    · have e : ∀ x : Disk, x.interrupt (.remove p name) c =
          x.ghostFiles (removeTarget p name) fun _ => true := fun x => by simp [Disk.interrupt, hv]
      rw [e] at hg
      rw [e, e]
      refine ⟨?_, Disk.setVersion_ghostFiles d i v _ _⟩
      simp only [Disk.ghostFiles, List.getElem?_mapIdx, ↓reduceIte, Option.map_eq_some_iff] at hg
      obtain ⟨f, hf, rfl⟩ := hg
      have hsel := File.ghost_of_name_some hgn
      rw [hsel] at hgn hgv
      exact ⟨f, hf, hgn, hgv⟩
    · exact hsame fun x => by simp [Disk.interrupt, hv]
  | «open» p n vlo vhi =>
    by_cases hv : (!validPartition p || !namesFit p (some n) || decide (vhi < vlo)) = true
    · exact hsame fun x => by simp [Disk.interrupt, Disk.failOpen, hv]
    · clear hsame hlogs
      have hfs := Disk.find_setVersion d i v ⟨p, n⟩
      cases hfind : d.find ⟨p, n⟩ with
      | none =>
        rw [hfind, Option.map_none] at hfs
        simp only [Disk.interrupt, Disk.failOpen, hv, hfind, hfs, Bool.false_eq_true,
          ↓reduceIte] at hg ⊢
        have hadd : ∀ F : File, ((d.addPart p).addFile F).files[i]? = some g →
            (∃ f, d.files[i]? = some f ∧ f.name = some key ∧ f.version = none) ∧
              ((d.setVersion i v).addPart p).addFile F =
                ((d.addPart p).addFile F).setVersion i v := by
          intro F hF
          simp only [Disk.addFile, Disk.storage_addPart_files, List.getElem?_append, hi,
            ↓reduceIte] at hF
          rw [Disk.setVersion_addPart]
          exact ⟨⟨g, hF, hgn, hgv⟩,
            Disk.setVersion_addFile (by rw [Disk.storage_addPart_files]; exact hi) v F⟩
        generalize c 0 = c0 at hg ⊢
        rcases c0 with _ | _ | _ | k
        · exact ⟨⟨g, hg, hgn, hgv⟩, rfl⟩
        · have hg' : (d.addPart p).files[i]? = some g := hg
          rw [Disk.storage_addPart_files] at hg'
          exact ⟨⟨g, hg', hgn, hgv⟩, Disk.setVersion_addPart d i v p⟩
        · exact hadd _ hg
        · exact hadd _ hg
      | some x =>
        obtain ⟨k, h⟩ := x
        rw [hfind, Option.map_some] at hfs
        simp only [Disk.interrupt, Disk.failOpen, hv, hfind, hfs, Bool.false_eq_true,
          ↓reduceIte] at hg ⊢
        cases hver : h.version with
        | some w =>
          simp only [hver, Option.isNone_some, Bool.false_eq_true, ↓reduceIte] at hg ⊢
          refine ⟨⟨g, hg, hgn, hgv⟩, ?_⟩
          by_cases hki : k = i <;> simp [hki, hver, File.setVersion]
        | none =>
          by_cases hc : c 0 = 0
          · simp only [hver, hc, Option.isNone_none, ↓reduceIte] at hg ⊢
            refine ⟨⟨g, hg, hgn, hgv⟩, ?_⟩
            by_cases hki : k = i <;> simp [hki, hver, File.setVersion]
          · simp only [hver, hc, Option.isNone_none, ↓reduceIte] at hg ⊢
            by_cases hki : k = i
            · subst hki
              simp only [Disk.setFile, List.getElem?_set, ↓reduceIte, hi, Option.some.injEq] at hg
              subst hg
              cases hgv
            · simp only [Disk.setFile, List.getElem?_set, hki, ↓reduceIte] at hg
              refine ⟨⟨g, hg, hgn, hgv⟩, ?_⟩
              simp only [hki, ↓reduceIte, hver, Option.isNone_none]
              exact Disk.setVersion_setFile hki v _

/--
A list of requests interrupted with and without a tentative version on object `i`. When
object `i` has the name and no version after the list, it had both before and the version
commutes with the whole list.
-/
theorem Disk.interruptAll_setVersion {i : Nat} (v : Nat) {key : BlobName} (order : List Request) :
    ∀ (choices : Nat → Nat → Nat) (d : Disk), d.WellFormed → i < d.files.length →
      (∃ g, (Disk.interruptAll order choices d).files[i]? = some g ∧ g.name = some key ∧
        g.version = none) →
      (∃ f, d.files[i]? = some f ∧ f.name = some key ∧ f.version = none) ∧
        Disk.interruptAll order choices (d.setVersion i v) =
          (Disk.interruptAll order choices d).setVersion i v := by
  induction order with
  | nil => exact fun _ _ _ _ h => ⟨h, rfl⟩
  | cons q rest ih =>
    intro choices d hwf hi hend
    obtain ⟨⟨g, hg, hgn, hgv⟩, hrest⟩ := ih (fun k => choices (k + 1))
      (d.interrupt q (choices 0)) (hwf.interrupt q (choices 0))
      (Nat.lt_of_lt_of_le hi (d.length_le_interrupt q (choices 0))) hend
    obtain ⟨hback, hstep⟩ :=
      Disk.interrupt_setVersion hwf.unfinished v q (choices 0) hi hg hgn hgv
    refine ⟨hback, ?_⟩
    simp only [Disk.interruptAll]
    rw [hstep, hrest]

/-! ## The reordering -/

/-- A tentative version set before or after some names are unlinked. -/
private theorem Disk.setVersion_ghost_mask {d a : Disk} {t : BlobName → Bool} {mask : Nat → Bool}
    (h : a.files = (d.ghostFiles t mask).files) (i v : Nat) :
    (a.setVersion i v).files = ((d.setVersion i v).ghostFiles t mask).files := by
  rw [Disk.setVersion_ghostFiles]
  simp only [Disk.setVersion, h]

/--
The disk `a` is `d` with some of the names of a remove unlinked. Every crash state of `a`
with a list of requests interrupted is a crash state of `d` with the remove and the same
requests interrupted in some order.

A calm run keeps `DiskSim`, with the remove interrupted first on `d`. Otherwise some open
sets a version on a name that the list left linked without one. It moves to the front of the
list and is interrupted on `d` before the remove. The induction is on the number of requests.
-/
theorem Disk.ghost_mask_crash {d a : Disk} (hwf : d.WellFormed) (hwa : a.WellFormed) {p : String}
    (name : Option Bytes) (hv : validPartition p = true)
    (hnf : namesFit p name = true) (mask : Nat → Bool)
    (hfiles : a.files = (d.ghostFiles (removeTarget p name) mask).files) (order : List Request)
    (choices : Nat → Nat → Nat) (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) :
    ∃ order' choices' cuts' pick' bare', order'.Perm (.remove p name :: order) ∧
      (Disk.interruptAll order choices a).crash cuts pick bare parts =
        (Disk.interruptAll order' choices' d).crash cuts' pick' bare' parts := by
  induction hn : order.length using Nat.strongRecOn generalizing d a order choices with
  | ind n ih =>
    rcases Disk.calmRun_or (fun i => i < d.files.length) order choices a with
      hcalm | ⟨pre, req, post, rfl, hstir⟩
    · obtain ⟨choices', h2⟩ := (Disk.ghost_mask_sim (fun _ => True) hwf.links a _ mask
        hfiles).interruptAll hwa.names order (fun _ _ => trivial) choices hcalm
      obtain ⟨cuts', pick', bare', heq⟩ := h2.crash
        (Disk.namesDistinct_interruptAll hwa.names order choices).settled cuts pick bare parts
      refine ⟨.remove p name :: order, fun i => match i with
        | 0 => fun _ => 0
        | i + 1 => choices' i, cuts', pick', bare', List.Perm.refl _, ?_⟩
      simpa [Disk.interruptAll, Disk.interrupt, hv, hnf] using heq
    · obtain ⟨q, nm, vlo, vhi, i, fa, rfl, hfind, hi, hver, hne⟩ := Disk.exists_of_not_calm hstir
      obtain ⟨hfa, hfan, -⟩ := Disk.find_some hfind
      have hia : i < a.files.length := by simpa [hfiles, Disk.ghostFiles] using hi
      have hshape := Disk.interrupt_open_unfinished vlo vhi (choices pre.length) hfind hver
      split at hshape
      · exact absurd hshape hne
      · rename_i hcond
        generalize hvdef : vlo + choices pre.length 1 % (vhi - vlo + 1) = v at hshape
        obtain ⟨⟨f0, hf0, hf0n, hf0v⟩, hcomm⟩ := Disk.interruptAll_setVersion v pre choices a
          hwa hia ⟨fa, hfa, hfan, hver⟩
        have ha1 : a.interrupt (.open q nm vlo vhi) (choices pre.length) = a.setVersion i v := by
          rw [Disk.interrupt_open_unfinished vlo vhi _ (Disk.find_of_named hwa.names hf0 hf0n)
            hf0v, hvdef]
          simp only [hcond, ↓reduceIte]
        have hfd : d.files[i]? = some f0 := by
          rw [hfiles] at hf0
          simp only [Disk.ghostFiles, List.getElem?_mapIdx, Option.map_eq_some_iff] at hf0
          obtain ⟨fd, hfd, rfl⟩ := hf0
          by_cases hm : mask i = true
          · simp only [hm, ↓reduceIte] at hf0n ⊢
            rw [File.ghost_of_name_some hf0n]
            exact hfd
          · simp only [hm]
            exact hfd
        have hd1 : d.interrupt (.open q nm vlo vhi) (choices pre.length) = d.setVersion i v := by
          rw [Disk.interrupt_open_unfinished vlo vhi _ (Disk.find_of_named hwf.names hfd hf0n)
            hf0v, hvdef]
          simp only [hcond, ↓reduceIte]
        have hrun : Disk.interruptAll (pre ++ .open q nm vlo vhi :: post) choices a =
            Disk.interruptAll (pre ++ post)
              (fun k => if k < pre.length then choices k else choices (k + 1))
              (a.setVersion i v) := by
          rw [Disk.interruptAll_append, Disk.interruptAll_append]
          simp only [Disk.interruptAll, Nat.add_zero]
          rw [hshape, ← hcomm, Disk.interruptAll_congr pre
            (fun k => if k < pre.length then choices k else choices (k + 1)) choices _
            fun k hk => by simp [hk]]
          refine Disk.interruptAll_congr post _ _ _ fun k _ => ?_
          have hlt : ¬pre.length + k < pre.length := by omega
          simp only [hlt, ↓reduceIte, Nat.add_assoc]
        obtain ⟨order', choices', cuts', pick', bare', hperm, heq⟩ :=
          ih (pre ++ post).length (by simp at hn ⊢; omega) (d := d.setVersion i v)
            (a := a.setVersion i v) (hd1 ▸ hwf.interrupt _ _) (ha1 ▸ hwa.interrupt _ _)
            (Disk.setVersion_ghost_mask hfiles i v) (pre ++ post)
            (fun k => if k < pre.length then choices k else choices (k + 1)) rfl
        refine ⟨.open q nm vlo vhi :: order', fun k => match k with
          | 0 => choices pre.length
          | k + 1 => choices' k, cuts', pick', bare', ?_, ?_⟩
        · exact (hperm.cons _).trans ((List.Perm.swap _ _ _).trans (List.perm_middle.symm.cons _))
        · rw [hrun, heq]
          simp only [Disk.interruptAll, hd1]

/--
Route three of the closure law. The completed disk `a` is `d` with some of the names of a
remove unlinked. Every crash state of `a` is a crash state of `d` with the remove in flight.
-/
theorem Disk.crashStates_of_ghost_mask {d a : Disk} (hwf : d.WellFormed) (hwa : a.WellFormed)
    {p : String} (name : Option Bytes) (hv : validPartition p = true)
    (hnf : namesFit p name = true) (mask : Nat → Bool)
    (hfiles : a.files = (d.ghostFiles (removeTarget p name) mask).files) (mark : Nat)
    {rest : List (Request × Nat)} {d' : Disk} (h : a.crashStates rest d') :
    d.crashStates ((.remove p name, mark) :: rest) d' := by
  obtain ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩ := h
  obtain ⟨order', choices', cuts', pick', bare', hperm, heq⟩ :=
    Disk.ghost_mask_crash hwf hwa name hv hnf mask hfiles order choices cuts pick bare parts
  exact ⟨order', choices', cuts', pick', bare', parts, hperm.trans (by simpa using hp), heq⟩

end Commonware.Runtime
