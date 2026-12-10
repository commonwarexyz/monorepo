import Commonware.Runtime.CrashContentLaws
import Commonware.Runtime.NamesLaws

/-!
# A simulation between two disks

```text
 a : the disk after a request completed          b : the disk with that request in flight
        |  the other in-flight requests, same order (DiskSim.interrupt)  |
        v                                                                v
 a' -------------------------- DiskSim A Z a' b' ----------------------- b'
        |  crash, any cuts pick bare (DiskSim.crash)                     |
        v                                                                v
 a'.crash cuts pick bare parts          =          b'.crash cuts' pick' bare' parts
```

`DiskSim A Z a b` relates the objects index by index. The crash contents of an object of `a`
are crash contents of the object of `b`. Names and entries agree up to three differences
that a crash of `b` can always resolve the way `a` did:

```text
 object of a                       object of b
 unlinked, settled (gone)          unlinked, any entry (the crash drops it)
 linked under n, settled           linked under n, entry unsettled n (the crash keeps it)
 linked under n                    unlinked, entry unsettled n (the crash links it again)
```

`A` holds for the requests that may still be interrupted on both disks. In the third row
the object of `a` has a committed version, or its index is in `Z`. An open interrupted on
`a` can set a version on a name without one, and `b`, where the name is unlinked, cannot
follow. The run on `a` must therefore be calm: no interrupted open changes such an object
at a `Z` index (`Disk.CalmRun`).
-/

namespace Commonware.Runtime

/-! ## Files -/

/--
How the name and the entry of object `i` of `a` relate to the object of `b`. A name that
only `a` still links has a committed version or sits at a `Z` index.
-/
def NameSim (Z : Nat → Prop) (i : Nat) (fa fb : File) : Prop :=
  (fa.name = fb.name ∧ fa.link = fb.link) ∨
    (∃ n, fa.name = some n ∧ fa.link = .settled ∧ fb.name = some n ∧ fb.link = .unsettled n) ∨
    (∃ n, fa.name = some n ∧ (fa.link = .settled ∨ fa.link = .unsettled n) ∧ fb.name = none ∧
      fb.link = .unsettled n ∧ (fa.version = none → Z i))

/-- An object that a crash may keep: same version, crash contents of `a` within those of `b`. -/
structure FileLive (Z : Nat → Prop) (i : Nat) (fa fb : File) : Prop where
  version : fa.version = fb.version
  tentative : fa.tentative = true → fb.tentative = true
  within : crashWithin fa.durable fa.log fb.durable fb.log
  names : NameSim Z i fa fb

/--
Object `i` of both disks. A handle is valid on both or on neither when a write or resize may
still name it. The object is gone for every crash of `a`, or it is live.
-/
structure FileSim (A : Request → Prop) (Z : Nat → Prop) (i : Nat) (fa fb : File) : Prop where
  lease : (∃ r, A r ∧ r.logs? = some i) → (fa.lease = .absent ↔ fb.lease = .absent)
  shape : (fa.name = none ∧ fa.link = .settled ∧ fb.name = none) ∨ FileLive Z i fa fb

/-- The simulation: the same indexes, related object by object. -/
def DiskSim (A : Request → Prop) (Z : Nat → Prop) (a b : Disk) : Prop :=
  a.files.length = b.files.length ∧
    ∀ (i : Nat) (fa fb : File), a.files[i]? = some fa → b.files[i]? = some fb → FileSim A Z i fa fb

variable {A : Request → Prop} {Z : Nat → Prop}

theorem FileLive.refl (Z : Nat → Prop) (i : Nat) (f : File) : FileLive Z i f f :=
  ⟨rfl, id, crashWithin_refl _ _, .inl ⟨rfl, rfl⟩⟩

theorem FileSim.refl (A : Request → Prop) (Z : Nat → Prop) (i : Nat) (f : File) :
    FileSim A Z i f f :=
  ⟨fun _ => Iff.rfl, .inr (FileLive.refl Z i f)⟩

theorem DiskSim.refl (A : Request → Prop) (Z : Nat → Prop) (d : Disk) : DiskSim A Z d d :=
  ⟨rfl, fun i fa fb ha hb => by
    rw [ha] at hb
    cases hb
    exact FileSim.refl A Z i fa⟩

/-- The simulation only looks at the objects, not at the partition list. -/
theorem DiskSim.files_congr {a b a' b' : Disk} (h : DiskSim A Z a b)
    (ha : a'.files = a.files) (hb : b'.files = b.files) : DiskSim A Z a' b' := by
  unfold DiskSim
  rw [ha, hb]
  exact h

/-- Both objects exist or neither does. -/
theorem DiskSim.getElem? {a b : Disk} (h : DiskSim A Z a b) (i : Nat) :
    (a.files[i]? = none ∧ b.files[i]? = none) ∨
      ∃ fa fb, a.files[i]? = some fa ∧ b.files[i]? = some fb ∧ FileSim A Z i fa fb := by
  by_cases hi : i < a.files.length
  · have hb : i < b.files.length := h.1 ▸ hi
    exact .inr ⟨a.files[i], b.files[i], List.getElem?_eq_getElem hi, List.getElem?_eq_getElem hb,
      h.2 i _ _ (List.getElem?_eq_getElem hi) (List.getElem?_eq_getElem hb)⟩
  · have hb : ¬i < b.files.length := h.1 ▸ hi
    exact .inl ⟨List.getElem?_eq_none (Nat.le_of_not_lt hi),
      List.getElem?_eq_none (Nat.le_of_not_lt hb)⟩

/-- Replace object `id` on both disks by related objects. -/
theorem DiskSim.setFile {a b : Disk} (h : DiskSim A Z a b) (id : Nat) {fa fb : File}
    (hf : FileSim A Z id fa fb) : DiskSim A Z (a.setFile id fa) (b.setFile id fb) := by
  refine ⟨by simp [Disk.setFile, h.1], fun i ga gb ha hb => ?_⟩
  simp only [Disk.setFile, List.getElem?_set] at ha hb
  by_cases hi : id = i
  · subst hi
    simp only [↓reduceIte] at ha hb
    split at ha
    · split at hb
      · cases ha; cases hb; exact hf
      · cases hb
    · cases ha
  · simp only [hi, ↓reduceIte] at ha hb
    exact h.2 i ga gb ha hb

/-- Replace object `id` of `a` by an object related to object `id` of `b`. -/
theorem DiskSim.setFile_left {a b : Disk} (h : DiskSim A Z a b) (id : Nat)
    {fa fb : File} (hb : b.files[id]? = some fb) (hf : FileSim A Z id fa fb) :
    DiskSim A Z (a.setFile id fa) b := by
  have := h.setFile id hf
  rwa [Disk.setFile_self hb] at this

/-- Replace object `id` of `b` by an object that object `id` of `a` is related to. -/
theorem DiskSim.setFile_right {a b : Disk} (h : DiskSim A Z a b) (id : Nat)
    {fa fb : File} (ha : a.files[id]? = some fa) (hf : FileSim A Z id fa fb) :
    DiskSim A Z a (b.setFile id fb) := by
  have := h.setFile id hf
  rwa [Disk.setFile_self ha] at this

/-- Append related objects to both disks. -/
theorem DiskSim.addFile {a b : Disk} (h : DiskSim A Z a b) {fa fb : File}
    (hf : FileSim A Z a.files.length fa fb) : DiskSim A Z (a.addFile fa) (b.addFile fb) := by
  refine ⟨by simp [Disk.addFile, h.1], fun i ga gb ha hb => ?_⟩
  simp only [Disk.addFile, List.getElem?_append] at ha hb
  by_cases hi : i < a.files.length
  · have hi' : i < b.files.length := h.1 ▸ hi
    simp only [hi, hi', ↓reduceIte] at ha hb
    exact h.2 i ga gb ha hb
  · have hi' : ¬i < b.files.length := h.1 ▸ hi
    simp only [hi, hi', ↓reduceIte] at ha hb
    rw [List.getElem?_singleton] at ha hb
    split at ha
    · rename_i h0
      split at hb
      · cases ha; cases hb
        have : i = a.files.length := by omega
        exact this ▸ hf
      · cases hb
    · cases ha

/-- Map every object of both disks to related objects. -/
theorem DiskSim.mapIdx {a b : Disk} (h : DiskSim A Z a b)
    (ga gb : Nat → File → File)
    (hg : ∀ i fa fb, FileSim A Z i fa fb → FileSim A Z i (ga i fa) (gb i fb)) :
    DiskSim A Z { a with files := a.files.mapIdx ga } { b with files := b.files.mapIdx gb } := by
  refine ⟨by simp [h.1], fun i fa' fb' ha hb => ?_⟩
  simp only [List.getElem?_mapIdx, Option.map_eq_some_iff] at ha hb
  obtain ⟨fa, ha, rfl⟩ := ha
  obtain ⟨fb, hb, rfl⟩ := hb
  exact hg i fa fb (h.2 i fa fb ha hb)

/-! ## The crash of one object -/

/-- The name object `i` has after a crash. -/
def Disk.crashName (d : Disk) (pick : BlobName → Nat) (i : Nat) (f : File) : Option BlobName :=
  match f.link with
  | .settled => f.name
  | .unsettled n => if !d.claimed n && pick n == i then some n else none

/-- Object `i` after a crash. -/
def Disk.crashFile (d : Disk) (cuts : Nat → Cut) (pick : BlobName → Nat) (bare : BlobName → Bool)
    (i : Nat) (f : File) : File :=
  match d.crashName pick i f with
  | none => File.tombstone
  | some n =>
    { name := some n, version := if f.tentative && bare n then none else f.version,
      durable := if f.tentative && bare n then #[] else crashLog cuts f.durable f.log,
      log := [], base := 0, link := .settled, tentative := false, lease := .absent }

/-- Object `i` of a crash state in closed form. -/
theorem Disk.crash_getElem?_crashFile (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) (d : Disk) (i : Nat) :
    (d.crash cuts pick bare parts).files[i]? =
      d.files[i]?.map (d.crashFile (cuts i) pick bare i) := by
  rw [Disk.crash_getElem?]
  cases hf : d.files[i]? with
  | none => rfl
  | some f =>
    simp only [Option.map_some, Option.some.injEq]
    unfold Disk.crashFile Disk.crashName File.resolve File.crash
    cases hl : f.link with
    | settled =>
      cases hn : f.name with
      | none => simp [hn]
      | some n =>
        cases hb : (f.tentative && bare n) <;> simp [hn, hb, File.bare]
    | unsettled n =>
      cases hk : (!d.claimed n && pick n == i) <;>
        cases hb : (f.tentative && bare n) <;> simp [hk, hb, File.bare]

/-- The name of object `i` of a crash state. -/
theorem Disk.crashFile_name (d : Disk) (cuts : Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (i : Nat) (f : File) :
    (d.crashFile cuts pick bare i f).name = d.crashName pick i f := by
  unfold Disk.crashFile
  split <;> simp_all [File.tombstone]

theorem Disk.crashName_settled (d : Disk) (pick : BlobName → Nat) (i : Nat) {f : File}
    (hl : f.link = .settled) : d.crashName pick i f = f.name := by
  simp [Disk.crashName, hl]

theorem Disk.crashName_unsettled (d : Disk) (pick : BlobName → Nat) (i : Nat) {f : File}
    {n : BlobName} (hl : f.link = .unsettled n) :
    d.crashName pick i f = if d.claimed n = false ∧ pick n = i then some n else none := by
  simp [Disk.crashName, hl]

/-- A settled object holds the name exactly when the disk claims it. -/
theorem Disk.claimed_iff (d : Disk) (n : BlobName) :
    d.claimed n = true ↔
      ∃ (j : Nat) (f : File), d.files[j]? = some f ∧ f.link = .settled ∧ f.name = some n := by
  unfold Disk.claimed
  rw [List.any_eq_true]
  constructor
  · rintro ⟨f, hmem, hf⟩
    obtain ⟨j, hj⟩ := List.getElem?_of_mem hmem
    simp only [Bool.and_eq_true, beq_iff_eq] at hf
    exact ⟨j, f, hj, hf.1, hf.2⟩
  · rintro ⟨j, f, hj, hl, hn⟩
    exact ⟨f, List.mem_of_getElem? hj, by simp [hl, hn]⟩

/-- The index of the first settled object that holds the name. -/
def Disk.holder (d : Disk) (n : BlobName) : Nat :=
  d.files.findIdx fun f => f.link == .settled && f.name == some n

theorem Disk.holder_spec {d : Disk} {n : BlobName} (h : d.claimed n = true) :
    ∃ f, d.files[d.holder n]? = some f ∧ f.link = .settled ∧ f.name = some n := by
  unfold Disk.claimed at h
  rw [List.any_eq_true] at h
  have hlt : d.holder n < d.files.length := List.findIdx_lt_length_of_exists h
  have hp := List.findIdx_getElem (w := hlt)
  simp only [Bool.and_eq_true, beq_iff_eq] at hp
  exact ⟨_, List.getElem?_eq_getElem hlt, hp.1, hp.2⟩

/-! ## A crash of the first disk is a crash of the second -/

/-- A name that an object of `b` holds durably is held durably by the same object of `a`. -/
theorem DiskSim.settled_holder {a b : Disk} (h : DiskSim A Z a b) {j : Nat}
    {fb : File} {n : BlobName} (hb : b.files[j]? = some fb) (hl : fb.link = .settled)
    (hn : fb.name = some n) : ∃ fa, a.files[j]? = some fa ∧ fa.link = .settled ∧
      fa.name = some n := by
  rcases h.getElem? j with ⟨_, hnone⟩ | ⟨fa, fb', hfa, hfb', hs⟩
  · rw [hnone] at hb; cases hb
  · rw [hb] at hfb'
    cases hfb'
    refine ⟨fa, hfa, ?_⟩
    rcases hs.shape with ⟨_, _, hn'⟩ | hlive
    · rw [hn] at hn'; cases hn'
    · rcases hlive.names with ⟨h1, h2⟩ | ⟨m, _, _, _, h4⟩ | ⟨m, _, _, h3, _⟩
      · exact ⟨h2.trans hl, h1.trans hn⟩
      · rw [hl] at h4; cases h4
      · rw [hn] at h3; cases h3

/-- A name that `a` does not hold durably is not held durably by `b`. -/
theorem DiskSim.claimed_false {a b : Disk} (h : DiskSim A Z a b)
    {n : BlobName} (ha : a.claimed n = false) : b.claimed n = false := by
  cases hb : b.claimed n with
  | false => rfl
  | true =>
    obtain ⟨j, fb, hfb, hl, hn⟩ := (b.claimed_iff n).mp hb
    obtain ⟨fa, hfa, hl', hn'⟩ := h.settled_holder hfb hl hn
    rw [(a.claimed_iff n).mpr ⟨j, fa, hfa, hl', hn'⟩] at ha
    cases ha

/-- The pick for `b` that keeps exactly the objects that the crash of `a` keeps. -/
def simPick (a : Disk) (pick : BlobName → Nat) (n : BlobName) : Nat :=
  if a.claimed n then a.holder n
  else
    match a.files[pick n]? with
    | some f => if f.link = .unsettled n then pick n else a.files.length
    | none => a.files.length

theorem simPick_claimed {a : Disk} (pick : BlobName → Nat) {n : BlobName}
    (h : a.claimed n = true) : simPick a pick n = a.holder n := by
  simp [simPick, h]

/-- Without a durable holder the pick for `b` selects `i` exactly when `a` keeps `i`. -/
theorem simPick_eq_iff {a : Disk} (pick : BlobName → Nat) {n : BlobName} {i : Nat} {fa : File}
    (h : a.claimed n = false) (ha : a.files[i]? = some fa) :
    simPick a pick n = i ↔ pick n = i ∧ fa.link = .unsettled n := by
  have hlt : i < a.files.length := (List.getElem?_eq_some_iff.mp ha).1
  simp only [simPick, h, Bool.false_eq_true, ↓reduceIte]
  constructor
  · intro hi
    split at hi
    · rename_i f hf
      split at hi
      · rename_i hl
        subst hi
        rw [ha] at hf
        cases hf
        exact ⟨rfl, hl⟩
      · omega
    · omega
  · rintro ⟨rfl, hl⟩
    simp [ha, hl]

/-- The durable holder of a name is the only settled object with that name. -/
theorem Disk.holder_eq {a : Disk} (hsd : a.settledDistinct) {n : BlobName} {i : Nat} {fa : File}
    (ha : a.files[i]? = some fa) (hl : fa.link = .settled) (hn : fa.name = some n) :
    a.claimed n = true ∧ a.holder n = i := by
  have hc : a.claimed n = true := (a.claimed_iff n).mpr ⟨i, fa, ha, hl, hn⟩
  obtain ⟨f, hf, hfl, hfn⟩ := Disk.holder_spec hc
  exact ⟨hc, hsd _ _ _ _ n hf ha hfl hl hfn hn⟩

/-- An object that is not a settled holder of the name is not its durable holder. -/
theorem Disk.holder_ne {a : Disk} {n : BlobName} {i : Nat} {fa : File}
    (ha : a.files[i]? = some fa) (h : fa.link ≠ .settled ∨ fa.name ≠ some n)
    (hc : a.claimed n = true) : a.holder n ≠ i := by
  intro hi
  obtain ⟨f, hf, hfl, hfn⟩ := Disk.holder_spec hc
  rw [hi, ha] at hf
  cases hf
  rcases h with h | h
  · exact h hfl
  · exact h hfn

section CrashName

variable {a b : Disk} {i : Nat} {fa fb : File}

/-- Both objects have an unsettled entry for the same name: the crashes keep both or neither. -/
private theorem crashName_both_unsettled (h : DiskSim A Z a b) (pick : BlobName → Nat)
    (ha : a.files[i]? = some fa) {n : BlobName} (hla : fa.link = .unsettled n)
    (hlb : fb.link = .unsettled n) :
    b.crashName (simPick a pick) i fb = a.crashName pick i fa := by
  rw [Disk.crashName_unsettled _ _ _ hla, Disk.crashName_unsettled _ _ _ hlb]
  cases hc : a.claimed n with
  | true =>
    have hne : simPick a pick n ≠ i := by
      rw [simPick_claimed pick hc]
      exact Disk.holder_ne ha (.inl (by rw [hla]; simp)) hc
    simp [hne]
  | false =>
    have hb := h.claimed_false hc
    have hiff := simPick_eq_iff pick hc ha
    by_cases hp : pick n = i
    · simp [hb, hp, hiff.mpr ⟨hp, hla⟩]
    · have hne : simPick a pick n ≠ i := fun hs => hp (hiff.mp hs).1
      simp [hp, hne]

/-- A settled holder in `a` whose entry is unsettled in `b`: the crash of `b` keeps it. -/
private theorem crashName_settled_unsettled (h : DiskSim A Z a b) (hsd : a.settledDistinct)
    (pick : BlobName → Nat) (ha : a.files[i]? = some fa) (hb : b.files[i]? = some fb)
    {n : BlobName} (hla : fa.link = .settled) (hna : fa.name = some n)
    (hlb : fb.link = .unsettled n) :
    b.crashName (simPick a pick) i fb = a.crashName pick i fa := by
  rw [Disk.crashName_settled _ _ _ hla, Disk.crashName_unsettled _ _ _ hlb, hna]
  obtain ⟨hc, hh⟩ := Disk.holder_eq hsd ha hla hna
  have hbc : b.claimed n = false := by
    cases hbc : b.claimed n with
    | false => rfl
    | true =>
      obtain ⟨j, g, hg, hgl, hgn⟩ := (b.claimed_iff n).mp hbc
      obtain ⟨ga, hga, hgal, hgan⟩ := h.settled_holder hg hgl hgn
      have hji : j = i := hsd _ _ _ _ n hga ha hgal hla hgan hna
      rw [hji, hb] at hg
      cases hg
      rw [hlb] at hgl
      cases hgl
  simp [hbc, simPick_claimed pick hc, hh]

/-- The crash of `b` with the simulated pick gives every object the name it has in `a`. -/
theorem DiskSim.crashName (h : DiskSim A Z a b) (hsd : a.settledDistinct) (pick : BlobName → Nat)
    (ha : a.files[i]? = some fa) (hb : b.files[i]? = some fb) :
    b.crashName (simPick a pick) i fb = a.crashName pick i fa := by
  rcases (h.2 i fa fb ha hb).shape with ⟨hn, hl, hnb⟩ | hlive
  · rw [Disk.crashName_settled _ _ _ hl, hn]
    cases hlb : fb.link with
    | settled => rw [Disk.crashName_settled _ _ _ hlb, hnb]
    | unsettled n =>
      rw [Disk.crashName_unsettled _ _ _ hlb]
      have hne : simPick a pick n ≠ i := by
        cases hc : a.claimed n with
        | true =>
          rw [simPick_claimed pick hc]
          exact Disk.holder_ne ha (.inr (by rw [hn]; simp)) hc
        | false =>
          intro hs
          have := ((simPick_eq_iff pick hc ha).mp hs).2
          rw [hl] at this
          cases this
      simp [hne]
  · rcases hlive.names with ⟨h1, h2⟩ | ⟨n, h1, h2, _, h4⟩ | ⟨n, h1, h2, _, h4, _⟩
    · cases hla : fa.link with
      | settled =>
        rw [Disk.crashName_settled _ _ _ hla, Disk.crashName_settled _ _ _ (h2 ▸ hla), h1]
      | unsettled n => exact crashName_both_unsettled h pick ha hla (h2 ▸ hla)
    · exact crashName_settled_unsettled h hsd pick ha hb h2 h1 h4
    · rcases h2 with h2 | h2
      · exact crashName_settled_unsettled h hsd pick ha hb h2 h1 h4
      · exact crashName_both_unsettled h pick ha h2 h4

end CrashName

/-- The bare choice for `b`: drop the version of a name exactly when the crash of `a` did. -/
def simBare (a crashed : Disk) (bare : BlobName → Bool) (n : BlobName) : Bool :=
  match crashed.lookup n with
  | some j => ((a.files[j]?.map (·.tentative)).getD false) && bare n
  | none => false

/-- For the object that the crash of `a` leaves under `n`, the bare choice is that of `a`. -/
theorem simBare_eq {a : Disk} (hsd : a.settledDistinct) (cuts : Nat → Nat → Cut)
    (pick : BlobName → Nat) (bare : BlobName → Bool) (parts : List String) {i : Nat} {fa : File}
    {n : BlobName} (ha : a.files[i]? = some fa) (hk : a.crashName pick i fa = some n) :
    simBare a (a.crash cuts pick bare parts) bare n = (fa.tentative && bare n) := by
  have hfile : (a.crash cuts pick bare parts).files[i]? =
      some (a.crashFile (cuts i) pick bare i fa) := by
    rw [Disk.crash_getElem?_crashFile, ha]; rfl
  have hname : (a.crashFile (cuts i) pick bare i fa).name = some n := by
    rw [Disk.crashFile_name, hk]
  have hlook : (a.crash cuts pick bare parts).lookup n = some i := by
    rw [Disk.storage_lookup_eq_some_iff]
    refine ⟨⟨_, hfile, hname⟩, fun j g hj hg hgn => ?_⟩
    have := crash_names_unique cuts pick bare parts hsd j i g _ n hg hfile hgn hname
    omega
  simp [simBare, hlook, ha]

/-- Cuts for `b` that give every live object the crash contents it has in `a`. -/
theorem DiskSim.exists_cuts {a b : Disk} (h : DiskSim A Z a b)
    (cuts : Nat → Nat → Cut) :
    ∃ cuts' : Nat → Nat → Cut, ∀ (i : Nat) (fa fb : File), a.files[i]? = some fa →
      b.files[i]? = some fb → FileLive Z i fa fb →
      crashLog (cuts' i) fb.durable fb.log = crashLog (cuts i) fa.durable fa.log := by
  have hi : ∀ i : Nat, ∃ c' : Nat → Cut, ∀ (fa fb : File), a.files[i]? = some fa →
      b.files[i]? = some fb → FileLive Z i fa fb →
      crashLog c' fb.durable fb.log = crashLog (cuts i) fa.durable fa.log := by
    intro i
    rcases h.getElem? i with ⟨ha, _⟩ | ⟨fa, fb, ha, hb, _⟩
    · exact ⟨cuts i, fun fa fb hfa => by rw [ha] at hfa; cases hfa⟩
    · by_cases hlive : FileLive Z i fa fb
      · obtain ⟨c', hc'⟩ := hlive.within _ ⟨cuts i, rfl⟩
        refine ⟨c', fun fa' fb' hfa hfb _ => ?_⟩
        rw [ha] at hfa
        rw [hb] at hfb
        cases hfa
        cases hfb
        exact hc'.symm
      · refine ⟨cuts i, fun fa' fb' hfa hfb hl => ?_⟩
        rw [ha] at hfa
        rw [hb] at hfb
        cases hfa
        cases hfb
        exact absurd hl hlive
  exact Classical.axiomOfChoice hi

/--
Every crash state of `a` is a crash state of `b`, as long as the names `a` holds durably are
distinct.
-/
theorem DiskSim.crash {a b : Disk} (h : DiskSim A Z a b)
    (hsd : a.settledDistinct) (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) :
    ∃ cuts' pick' bare', a.crash cuts pick bare parts = b.crash cuts' pick' bare' parts := by
  obtain ⟨cuts', hcuts⟩ := h.exists_cuts cuts
  refine ⟨cuts', simPick a pick, simBare a (a.crash cuts pick bare parts) bare, ?_⟩
  have hfiles : (a.crash cuts pick bare parts).files =
      (b.crash cuts' (simPick a pick) (simBare a (a.crash cuts pick bare parts) bare)
        parts).files := by
    apply List.ext_getElem?
    intro i
    rw [Disk.crash_getElem?_crashFile, Disk.crash_getElem?_crashFile]
    rcases h.getElem? i with ⟨ha, hb⟩ | ⟨fa, fb, ha, hb, hs⟩
    · rw [ha, hb]; rfl
    · rw [ha, hb]
      simp only [Option.map_some, Option.some.injEq]
      have hname := h.crashName hsd pick ha hb
      unfold Disk.crashFile
      rw [hname]
      cases hk : a.crashName pick i fa with
      | none => rfl
      | some n =>
        have hlive : FileLive Z i fa fb := by
          rcases hs.shape with ⟨hn, hl, _⟩ | hl
          · rw [Disk.crashName_settled _ _ _ hl, hn] at hk
            cases hk
          · exact hl
        have hbare : (fb.tentative && simBare a (a.crash cuts pick bare parts) bare n) =
            (fa.tentative && bare n) := by
          rw [simBare_eq hsd cuts pick bare parts ha hk]
          cases hft : fa.tentative
          · simp
          · simp [hlive.tentative hft]
        simp only [hbare, hlive.version, hcuts i fa fb ha hb hlive]
  have hext : ∀ x y : Disk, x.files = y.files → x.parts = y.parts → x = y := by
    intro x y h1 h2
    cases x
    cases y
    simp_all
  exact hext _ _ hfiles rfl

/-! ## Interrupted requests keep the simulation -/

/-- The mutations a write or resize in flight has logged at a crash. -/
def Request.interruptMuts (visible : Bytes) (choice : Nat → Nat) : Request → List Mutation
  | .write _ off bytes _ =>
    if bytes.size = 0 then []
    else if fileMax < off + dataOffset + bytes.size then [] else [.write off bytes false]
  | .resize _ len =>
    let cur := visible.size
    let low := min cur len
    let reached := low + choice 0 % (max cur len - low + 1)
    if reached ≠ cur ∧ reached + dataOffset ≤ fileMax then [.resize reached] else []
  | _ => []

/-- An interrupted write or resize appends to the log of its blob, if the handle is valid. -/
theorem Disk.interrupt_logs {req : Request} {id : Nat} (hid : req.logs? = some id)
    (choice : Nat → Nat) (d : Disk) :
    d.interrupt req choice =
      match d.handle? id with
      | none => d
      | some f => d.logMuts id (req.interruptMuts f.visible choice) := by
  cases req with
  | write i off bytes sync =>
    obtain rfl : i = id := by simpa [Request.logs?] using hid
    simp only [Disk.interrupt, Request.interruptMuts]
    cases d.handle? i with
    | none => rfl
    | some f =>
      simp only
      split
      · exact (Disk.logMuts_nil d i).symm
      · split
        · exact (Disk.logMuts_nil d i).symm
        · rfl
  | resize i len =>
    obtain rfl : i = id := by simpa [Request.logs?] using hid
    simp only [Disk.interrupt, Request.interruptMuts]
    cases d.handle? i with
    | none => rfl
    | some f =>
      simp only
      split
      · rfl
      · exact (Disk.logMuts_nil d i).symm
  | _ => simp [Request.logs?] at hid

/-- A write or resize in flight has logged nothing or one unpinned mutation. -/
theorem Request.interruptMuts_cases (req : Request) (v : Bytes) (c : Nat → Nat) :
    req.interruptMuts v c = [] ∨ ∃ m, req.interruptMuts v c = [m] ∧ m.pinned = false := by
  cases req with
  | write _ off bytes sy =>
    simp only [Request.interruptMuts]
    split
    · exact .inl rfl
    · split
      · exact .inl rfl
      · exact .inr ⟨_, rfl, rfl⟩
  | resize _ len =>
    simp only [Request.interruptMuts]
    split
    · exact .inr ⟨_, rfl, rfl⟩
    · exact .inl rfl
  | _ => exact .inl rfl

/-- A request in flight may have logged nothing more than the log holds. -/
theorem crashWithin_nil_interruptMuts (c : Bytes) (log : List Mutation) (req : Request)
    (v : Bytes) (ch : Nat → Nat) :
    crashWithin c (log ++ []) c (log ++ req.interruptMuts v ch) := by
  rcases req.interruptMuts_cases v ch with h | ⟨m, h, hm⟩
  · rw [h]
    exact crashWithin_refl _ _
  · rw [h, List.append_nil]
    exact crashWithin_append_unpinned c log m hm

/--
What a resize in flight has logged: nothing, or a resize to a length that is not the visible
one, is within the file limit and lies between the two lengths.
-/
theorem Request.interruptMuts_resize_cases (v : Bytes) (c : Nat → Nat) (id len : Nat) :
    (Request.resize id len).interruptMuts v c = [] ∨
      ∃ r, (Request.resize id len).interruptMuts v c = [.resize r] ∧ r ≠ v.size ∧
        r + dataOffset ≤ fileMax ∧ min v.size len ≤ r ∧ r ≤ max v.size len := by
  simp only [Request.interruptMuts]
  have hle : min v.size len ≤ max v.size len := by omega
  split
  · rename_i hc
    exact .inr ⟨_, rfl, hc.1, hc.2, resize_reached_bounds _ _ _ hle⟩
  · exact .inl rfl

/-- A resize in flight logs every such length, for some answer. -/
theorem Request.interruptMuts_resize_reach (v : Bytes) (id len r : Nat)
    (h1 : min v.size len ≤ r) (h2 : r ≤ max v.size len) (h3 : r ≠ v.size)
    (h4 : r + dataOffset ≤ fileMax) :
    (Request.resize id len).interruptMuts v (fun _ => r - min v.size len) = [.resize r] := by
  simp only [Request.interruptMuts, resize_reached_of _ _ r h1 h2]
  simp [h3, h4]

/--
A resize in flight leaves no crash content that the logged resize to its target could not
leave, on a linked and on a removed blob.
-/
theorem crashWithin_interruptMuts_resize (c : Bytes) (log : List Mutation)
    (id len : Nat) (ch : Nat → Nat) :
    crashWithin c (log ++ (Request.resize id len).interruptMuts (applyLog c log) ch) c
      (log ++ [.resize len]) := by
  rcases Request.interruptMuts_resize_cases (applyLog c log) ch id len with
    h0 | ⟨r, h0, -, -, hlo, hhi⟩
  · rw [h0, List.append_nil]
    exact crashWithin_append_unpinned c log _ rfl
  · rw [h0]
    exact crashWithin_failed_resize c log len r hlo hhi

/--
The same request interrupted on two logs keeps the crash contents within, for some answer
on the second log.

```text
 the first log gained resize(r)          the second log gains
 r is a length the second can pick       resize(r)
 otherwise r lies between the two        whatever its answer picks: the length of its crash
 visible lengths                         contents moves toward its visible length anyway
```
-/
theorem crashWithin_interruptMuts (req : Request) {c₁ c₂ : Bytes} {l₁ l₂ : List Mutation}
    (h : crashWithin c₁ l₁ c₂ l₂) (ch : Nat → Nat) :
    ∃ ch', crashWithin c₁ (l₁ ++ req.interruptMuts (applyLog c₁ l₁) ch) c₂
      (l₂ ++ req.interruptMuts (applyLog c₂ l₂) ch') := by
  cases req with
  | write i off bytes sync =>
    refine ⟨ch, ?_⟩
    simp only [Request.interruptMuts]
    by_cases hb : bytes.size = 0
    · simpa [hb] using h
    · simp only [hb, ↓reduceIte]
      split
      · simpa using h
      · exact crashWithin_append h _
  | resize i len =>
    have hnil : ∀ c' : Nat → Nat, crashWithin c₂ l₂ c₂
        (l₂ ++ (Request.resize i len).interruptMuts (applyLog c₂ l₂) c') := fun c' => by
      simpa using crashWithin_nil_interruptMuts c₂ l₂ (.resize i len) (applyLog c₂ l₂) c'
    rcases Request.interruptMuts_resize_cases (applyLog c₁ l₁) ch i len with
      h0 | ⟨r, h0, hne, hfit, hlo, hhi⟩
    · rw [h0, List.append_nil]
      exact ⟨ch, crashWithin_trans h (hnil ch)⟩
    · rw [h0]
      by_cases hin : min (applyLog c₂ l₂).size len ≤ r ∧
          r ≤ max (applyLog c₂ l₂).size len ∧ r ≠ (applyLog c₂ l₂).size
      · refine ⟨fun _ => r - min (applyLog c₂ l₂).size len, ?_⟩
        rw [Request.interruptMuts_resize_reach _ i len r hin.1 hin.2.1 hin.2.2 hfit]
        exact crashWithin_append h _
      · refine ⟨ch, crashWithin_trans (crashWithin_resize_between h r ?_ ?_) (hnil ch)⟩
        · omega
        · omega
  | _ => exact ⟨ch, by simpa [Request.interruptMuts] using h⟩

/-- Appending to both logs keeps two objects related when it keeps the crash contents within. -/
theorem FileSim.logs {i : Nat} {fa fb : File} (hs : FileSim A Z i fa fb)
    {ma mb : List Mutation}
    (hw : crashWithin fa.durable fa.log fb.durable fb.log →
      crashWithin fa.durable (fa.log ++ ma) fb.durable (fb.log ++ mb)) :
    FileSim A Z i { fa with log := fa.log ++ ma } { fb with log := fb.log ++ mb } := by
  refine ⟨hs.lease, ?_⟩
  rcases hs.shape with hdead | hlive
  · exact .inl hdead
  · exact .inr ⟨hlive.version, hlive.tentative, hw hlive.within, hlive.names⟩

/-- A write or resize interrupted on both disks keeps the simulation, for some answers on `b`. -/
private theorem DiskSim.interrupt_logs {a b : Disk} (h : DiskSim A Z a b)
    {req : Request} {id : Nat} (hid : req.logs? = some id) (hA : A req) (c : Nat → Nat) :
    ∃ c', DiskSim A Z (a.interrupt req c) (b.interrupt req c') := by
  simp only [Disk.interrupt_logs hid]
  rcases h.getElem? id with ⟨ha, hb⟩ | ⟨fa, fb, ha, hb, hs⟩
  · exact ⟨c, by simpa [Disk.handle?, ha, hb] using h⟩
  · have hl := hs.lease ⟨req, hA, hid⟩
    by_cases hla : fa.lease = .absent
    · exact ⟨c, by simpa [Disk.handle?, ha, hb, hla, hl.mp hla] using h⟩
    · have hlb : fb.lease ≠ .absent := fun x => hla (hl.mpr x)
      simp only [Disk.handle?, ha, hb, hla, hlb, ↓reduceIte, Disk.logMuts]
      rcases hs.shape with hdead | hlive
      · exact ⟨c, h.setFile id ⟨hs.lease, .inl hdead⟩⟩
      · obtain ⟨c', hw⟩ := crashWithin_interruptMuts req hlive.within c
        exact ⟨c', h.setFile id
          ⟨hs.lease, .inr ⟨hlive.version, hlive.tentative, hw, hlive.names⟩⟩⟩

/-! ### Unlinking a name on both disks -/

theorem File.ghost_of_name_none (t : BlobName → Bool) {f : File} (hn : f.name = none) :
    f.ghost t = f := by
  simp [File.ghost, hn]

theorem File.ghost_of_target (t : BlobName → Bool) {f : File} {n : BlobName}
    (hn : f.name = some n) (ht : t n = true) :
    f.ghost t = { f with name := none, link := .unsettled n } := by
  simp [File.ghost, hn, ht]

theorem File.ghost_of_not_target (t : BlobName → Bool) {f : File} {n : BlobName}
    (hn : f.name = some n) (ht : t n = false) : f.ghost t = f := by
  simp [File.ghost, hn, ht]

/-- Unlinking the same names on both objects keeps them related. -/
theorem FileSim.ghost {i : Nat} {fa fb : File} (hs : FileSim A Z i fa fb)
    (t : BlobName → Bool) : FileSim A Z i (fa.ghost t) (fb.ghost t) := by
  refine ⟨by simpa using hs.lease, ?_⟩
  rcases hs.shape with ⟨hn, hl, hnb⟩ | hlive
  · rw [File.ghost_of_name_none t hn, File.ghost_of_name_none t hnb]
    exact .inl ⟨hn, hl, hnb⟩
  · refine .inr ?_
    rcases hlive.names with ⟨h1, h2⟩ | ⟨n, h1, h2, h3, h4⟩ | ⟨n, h1, h2, h3, h4, h5⟩
    · cases hn : fa.name with
      | none =>
        rw [File.ghost_of_name_none t hn, File.ghost_of_name_none t (h1 ▸ hn)]
        exact hlive
      | some n =>
        cases ht : t n with
        | false =>
          rw [File.ghost_of_not_target t hn ht, File.ghost_of_not_target t (h1 ▸ hn) ht]
          exact hlive
        | true =>
          rw [File.ghost_of_target t hn ht, File.ghost_of_target t (h1 ▸ hn) ht]
          exact ⟨hlive.version, hlive.tentative, hlive.within, .inl ⟨rfl, rfl⟩⟩
    · cases ht : t n with
      | false =>
        rw [File.ghost_of_not_target t h1 ht, File.ghost_of_not_target t h3 ht]
        exact hlive
      | true =>
        rw [File.ghost_of_target t h1 ht, File.ghost_of_target t h3 ht]
        exact ⟨hlive.version, hlive.tentative, hlive.within, .inl ⟨rfl, rfl⟩⟩
    · rw [File.ghost_of_name_none t h3]
      cases ht : t n with
      | false =>
        rw [File.ghost_of_not_target t h1 ht]
        exact hlive
      | true =>
        rw [File.ghost_of_target t h1 ht]
        exact ⟨hlive.version, hlive.tentative, hlive.within, .inl ⟨h3.symm, h4.symm⟩⟩

/-! ### Names that resolve on both disks -/

/-- A name that an object of `b` has in this run is the name of the same object of `a`. -/
theorem DiskSim.named_left {a b : Disk} (h : DiskSim A Z a b) {j : Nat}
    {g : File} {k : BlobName} (hb : b.files[j]? = some g) (hn : g.name = some k) :
    ∃ ga, a.files[j]? = some ga ∧ ga.name = some k := by
  rcases h.getElem? j with ⟨_, hnone⟩ | ⟨fa, fb, hfa, hfb, hs⟩
  · rw [hnone] at hb; cases hb
  · rw [hb] at hfb
    cases hfb
    refine ⟨fa, hfa, ?_⟩
    rcases hs.shape with ⟨_, _, hnb⟩ | hlive
    · rw [hn] at hnb; cases hnb
    · rcases hlive.names with ⟨h1, _⟩ | ⟨m, h1, _, h3, _⟩ | ⟨m, _, _, h3, _⟩
      · exact h1.trans hn
      · rw [hn] at h3
        cases h3
        exact h1
      · rw [hn] at h3; cases h3

/-- A name that is free on `a` is free on `b`. -/
theorem DiskSim.find_none {a b : Disk} (h : DiskSim A Z a b) {k : BlobName}
    (ha : a.find k = none) : b.find k = none := by
  have hl : b.lookup k = none := by
    rw [Disk.storage_lookup_eq_none_iff]
    intro j g hg hn
    obtain ⟨ga, hga, hgn⟩ := h.named_left hg hn
    exact Disk.find_none ha j ga hga hgn
  simp [Disk.find, hl]

/-- A name that resolves on `a` to an object that has the name on `b` resolves there too. -/
theorem DiskSim.find_some {a b : Disk} (h : DiskSim A Z a b) {k : BlobName}
    {i : Nat} {fa fb : File} (ha : a.find k = some (i, fa)) (hb : b.files[i]? = some fb)
    (hn : fb.name = some k) : b.find k = some (i, fb) := by
  apply Disk.storage_find_of_lookup _ hb
  rw [Disk.storage_lookup_eq_some_iff]
  refine ⟨⟨fb, hb, hn⟩, fun j g hj hg hgn => ?_⟩
  obtain ⟨ga, hga, hgan⟩ := h.named_left hg hgn
  exact ((a.storage_lookup_eq_some_iff k i).mp (Disk.find_some ha).2.2).2 j ga hj hga hgan

/-! ### An interrupted open -/

/--
The request interrupted on `a` is calm: an open of a name whose object sits at a `Z` index
and has no version changes nothing.
-/
def Disk.Calm (Z : Nat → Prop) (a : Disk) (req : Request) (c : Nat → Nat) : Prop :=
  ∀ p n vlo vhi, req = .open p n vlo vhi → ∀ i fa, a.find ⟨p, n⟩ = some (i, fa) → Z i →
    fa.version = none → a.interrupt req c = a

/-- Every request of the list is calm on the disk it is interrupted on. -/
def Disk.CalmRun (Z : Nat → Prop) : List Request → (Nat → Nat → Nat) → Disk → Prop
  | [], _, _ => True
  | req :: rest, choices, a =>
    a.Calm Z req (choices 0) ∧
      Disk.CalmRun Z rest (fun i => choices (i + 1)) (a.interrupt req (choices 0))

/-- An open interrupted on both disks keeps the simulation, for some answers on `b`. -/
private theorem DiskSim.interrupt_open {a b : Disk} (h : DiskSim A Z a b)
    (hnd : a.namesDistinct) (p : String) (n : Bytes) (vlo vhi : Nat) (c : Nat → Nat)
    (hcalm : a.Calm Z (.open p n vlo vhi) c) :
    ∃ c', DiskSim A Z (a.interrupt (.open p n vlo vhi) c) (b.interrupt (.open p n vlo vhi) c') := by
  by_cases hv : (!validPartition p || !namesFit p (some n) || decide (vhi < vlo)) = true
  · exact ⟨c, by simpa [Disk.interrupt, Disk.failOpen, hv] using h⟩
  · cases hfa : a.find ⟨p, n⟩ with
    | none =>
      have hfb := h.find_none hfa
      refine ⟨c, ?_⟩
      simp only [Disk.interrupt, Disk.failOpen, hv, hfa, hfb, Bool.false_eq_true, ↓reduceIte]
      have hp := h.files_congr (Disk.storage_addPart_files a p) (Disk.storage_addPart_files b p)
      split
      · exact h
      · exact hp
      · exact hp.addFile (FileSim.refl A Z _ _)
      · exact hp.addFile (FileSim.refl A Z _ _)
    | some x =>
      obtain ⟨i, fa⟩ := x
      obtain ⟨hai, hna, -⟩ := Disk.find_some hfa
      rcases h.getElem? i with ⟨hnone, _⟩ | ⟨fa', fb, hai', hbi, hs⟩
      · rw [hnone] at hai; cases hai
      · rw [hai] at hai'
        cases hai'
        rcases hs.shape with ⟨hn0, _, _⟩ | hlive
        · rw [hna] at hn0; cases hn0
        · have hnb : fb.name = some ⟨p, n⟩ ∨ (fb.name = none ∧ (fa.version = none → Z i)) := by
            rcases hlive.names with ⟨h1, _⟩ | ⟨m, h1, _, h3, _⟩ | ⟨m, h1, _, h3, _, h5⟩
            · exact .inl (h1 ▸ hna)
            · rw [hna] at h1
              cases h1
              exact .inl h3
            · rw [hna] at h1
              cases h1
              exact .inr ⟨h3, h5⟩
          rcases hnb with hnb | ⟨hnb, hz⟩
          · have hfb := h.find_some hfa hbi hnb
            refine ⟨c, ?_⟩
            simp only [Disk.interrupt, Disk.failOpen, hv, hfa, hfb, Bool.false_eq_true,
              ↓reduceIte, ← hlive.version]
            split
            · split
              · exact h
              · refine h.setFile i ⟨hs.lease, .inr ⟨rfl, fun _ => rfl, hlive.within, ?_⟩⟩
                rcases hlive.names with ⟨h1, h2⟩ | ⟨m, h1, h2, h3, h4⟩ | ⟨m, _, _, h3, _⟩
                · exact .inl ⟨h1, h2⟩
                · exact .inr (.inl ⟨m, h1, h2, h3, h4⟩)
                · rw [hnb] at h3; cases h3
            · exact h
          · have hfb : b.find ⟨p, n⟩ = none := by
              have hl : b.lookup ⟨p, n⟩ = none := by
                rw [Disk.storage_lookup_eq_none_iff]
                intro j g hg hgn
                obtain ⟨ga, hga, hgan⟩ := h.named_left hg hgn
                have hji : j = i := hnd j i ga fa _ hga hai hgan hna
                rw [hji, hbi] at hg
                cases hg
                rw [hnb] at hgn
                cases hgn
              simp [Disk.find, hl]
            refine ⟨fun _ => 0, ?_⟩
            have ha : a.interrupt (.open p n vlo vhi) c = a := by
              cases hfv : fa.version with
              | none => exact hcalm p n vlo vhi rfl i fa hfa (hz hfv) hfv
              | some v => simp [Disk.interrupt, Disk.failOpen, hv, hfa, hfv]
            rw [ha]
            simpa [Disk.interrupt, Disk.failOpen, hv, hfb] using h

/-- Every calm interrupted request keeps the simulation, for some answers on `b`. -/
theorem DiskSim.interrupt {a b : Disk} (h : DiskSim A Z a b) (hnd : a.namesDistinct)
    (req : Request) (hA : A req) (c : Nat → Nat) (hcalm : a.Calm Z req c) :
    ∃ c', DiskSim A Z (a.interrupt req c) (b.interrupt req c') := by
  cases req with
  | write id off bytes sync => exact h.interrupt_logs rfl hA c
  | resize id len => exact h.interrupt_logs rfl hA c
  | «open» p n vlo vhi => exact h.interrupt_open hnd p n vlo vhi c hcalm
  | remove p name =>
    refine ⟨c, ?_⟩
    simp only [Disk.interrupt]
    split
    · exact h.mapIdx _ _ fun i fa fb hs => by simpa using hs.ghost _
    · exact h
  | read _ _ _ => exact ⟨c, h⟩
  | sync _ => exact ⟨c, h⟩
  | close _ => exact ⟨c, h⟩
  | scan _ => exact ⟨c, h⟩

/-- Every calm list of interrupted requests keeps the simulation, for some answers on `b`. -/
theorem DiskSim.interruptAll {a b : Disk} (h : DiskSim A Z a b)
    (hnd : a.namesDistinct) (order : List Request) (hA : ∀ r ∈ order, A r)
    (choices : Nat → Nat → Nat) (hcalm : Disk.CalmRun Z order choices a) :
    ∃ choices', DiskSim A Z (Disk.interruptAll order choices a)
      (Disk.interruptAll order choices' b) := by
  induction order generalizing a b choices with
  | nil => exact ⟨choices, h⟩
  | cons req rest ih =>
    obtain ⟨c', h1⟩ := h.interrupt hnd req (hA req (List.mem_cons_self ..)) (choices 0) hcalm.1
    obtain ⟨rest', h2⟩ := ih h1 (Disk.namesDistinct_interrupt hnd req (choices 0))
      (fun r hr => hA r (List.mem_cons_of_mem _ hr)) (fun i => choices (i + 1)) hcalm.2
    refine ⟨fun i => match i with
      | 0 => c'
      | i + 1 => rest' i, ?_⟩
    exact h2

end Commonware.Runtime
