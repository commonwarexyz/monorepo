import Commonware.Runtime.Complete

/-!
# Laws of the crash states of a disk

```text
 d.files[i] = f      settled, linked under n, not tentative
        |
        |  crash (any cuts, pick, bare, parts) after any reads, syncs, scans, closes in flight
        v
 d2.files[i] = { name = n, version = f.version, durable = c, log = [], base = 0,
                 settled, not tentative, no lease }     with crashContents f.durable f.log c

 law                       meaning
 crashed_settled_file      a crash only cuts the log of a settled blob
 crash_names_unique        at most one blob per name after a crash
 crash_file_shape          nothing is pending and no lease survives
 crashStates_perm          the order of the in-flight list does not matter
 crashStates_skip          a read, sync, scan or close in flight adds no crash state
```
-/

namespace Commonware.Runtime

/--
A crash leaves a settled blob under its name with its version. Its contents are one of the cuts
of its log, so a user finds the durable bytes plus some part of the unsynced mutations.
-/
theorem Disk.crashed_settled_file {d d2 : Disk} {i : Nat} {f : File} {n : BlobName}
    (h : d.crashed d2) (hf : d.files[i]? = some f) (hn : f.name = some n)
    (hl : f.link = .settled) (ht : f.tentative = false) :
    ∃ c, crashContents f.durable f.log c ∧
      d2.files[i]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent } := by
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := h
  refine ⟨crashLog (cuts i) f.durable f.log, ⟨cuts i, rfl⟩, ?_⟩
  rw [Disk.crash_getElem?, hf]
  exact congrArg some (File.crash_resolve_settled _ _ _ f n hn hl ht)

/--
The contents a settled blob can have after a crash are exactly the cuts of its log. Every cut
is reachable and nothing else is.
-/
theorem Disk.crashed_settled_file_iff {d : Disk} {i : Nat} {f : File} {n : BlobName}
    (hf : d.files[i]? = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (c : Bytes) :
    (∃ d2, d.crashed d2 ∧
      d2.files[i]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent }) ↔
      crashContents f.durable f.log c := by
  constructor
  · rintro ⟨d2, h, h2⟩
    obtain ⟨c', hc, h3⟩ := Disk.crashed_settled_file h hf hn hl ht
    rw [h2] at h3
    have : c = c' := by simpa using h3
    exact this ▸ hc
  · rintro ⟨cuts, rfl⟩
    refine ⟨d.crash (fun _ => cuts) (fun _ => 0) (fun _ => false) [], ⟨_, _, _, _, rfl⟩, ?_⟩
    rw [Disk.crash_getElem?, hf]
    exact congrArg some (File.crash_resolve_settled _ _ _ f n hn hl ht)

/--
With nothing in flight a crash leaves a settled blob under its name with its version and one of
the cuts of its log.
-/
theorem Disk.crashStates_nil_settled_file {d d2 : Disk} {i : Nat} {f : File} {n : BlobName}
    (h : d.crashStates [] d2) (hf : d.files[i]? = some f) (hn : f.name = some n)
    (hl : f.link = .settled) (ht : f.tentative = false) :
    ∃ c, crashContents f.durable f.log c ∧
      d2.files[i]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent } :=
  Disk.crashed_settled_file ((Disk.crashStates_nil d d2).mp h) hf hn hl ht

/--
With nothing in flight the contents a settled blob can have after a crash are exactly the cuts
of its log.
-/
theorem Disk.crashStates_nil_settled_file_iff {d : Disk} {i : Nat} {f : File} {n : BlobName}
    (hf : d.files[i]? = some f) (hn : f.name = some n) (hl : f.link = .settled)
    (ht : f.tentative = false) (c : Bytes) :
    (∃ d2, d.crashStates [] d2 ∧
      d2.files[i]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent }) ↔
      crashContents f.durable f.log c := by
  rw [← Disk.crashed_settled_file_iff hf hn hl ht c]
  constructor
  · rintro ⟨d2, h, h2⟩; exact ⟨d2, (Disk.crashStates_nil d d2).mp h, h2⟩
  · rintro ⟨d2, h, h2⟩; exact ⟨d2, (Disk.crashStates_nil d d2).mpr h, h2⟩

/--
A crash can keep an unsettled name. When no settled object holds the name, some crash state
links the object under it again, with its version and any cut of its log.
-/
theorem Disk.crashed_unsettled_file {d : Disk} {i : Nat} {f : File} {n : BlobName}
    (hf : d.files[i]? = some f) (hl : f.link = .unsettled n) (hc : d.claimed n = false)
    (ht : f.tentative = false) {c : Bytes} (hcc : crashContents f.durable f.log c) :
    ∃ d2, d.crashed d2 ∧
      d2.files[i]? = some
        { name := some n, version := f.version, durable := c, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent } := by
  obtain ⟨cuts, rfl⟩ := hcc
  refine ⟨d.crash (fun _ => cuts) (fun _ => i) (fun _ => false) [], ⟨_, _, _, _, rfl⟩, ?_⟩
  rw [Disk.crash_getElem?, hf]
  simp [File.resolve, hl, hc, ht, File.crash]

/-- Where the name of a file of a crash state comes from. -/
private theorem crash_name_source {d : Disk} {cuts : Nat → Nat → Cut} {pick : BlobName → Nat}
    {bare : BlobName → Bool} {parts : List String} {i : Nat} {g : File} {n : BlobName}
    (hg : (d.crash cuts pick bare parts).files[i]? = some g) (hn : g.name = some n) :
    ∃ f, d.files[i]? = some f ∧
      ((f.link = .settled ∧ f.name = some n) ∨
        (f.link = .unsettled n ∧ d.claimed n = false ∧ pick n = i)) := by
  rw [Disk.crash_getElem?] at hg
  cases hf : d.files[i]? with
  | none => simp [hf] at hg
  | some f =>
    refine ⟨f, rfl, ?_⟩
    simp only [hf, Option.map_some, Option.some.injEq] at hg
    subst hg
    rw [File.crash_name] at hn
    cases hl : f.link with
    | settled =>
      left
      have hb : ∀ c : Bool, (if c = true then f.bare else f).name = f.name := by
        intro c; cases c <;> rfl
      simp only [File.resolve, hl] at hn
      rw [hb] at hn
      exact ⟨rfl, hn⟩
    | unsettled m =>
      right
      simp only [File.resolve, hl] at hn
      split at hn
      · rename_i hk
        have hmn : m = n := by simpa using hn
        subst hmn
        simpa using hk
      · simp at hn

/--
A crash state has at most one blob per name, as long as the names this run durably holds are
distinct. A new run can open every name without ambiguity.
-/
theorem crash_names_unique {d : Disk} (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String)
    (hd : ∀ (i j : Nat) (f g : File) (n : BlobName), d.files[i]? = some f →
      d.files[j]? = some g → f.link = .settled → g.link = .settled → f.name = some n →
      g.name = some n → i = j) :
    ∀ (i j : Nat) (f g : File) (n : BlobName),
      (d.crash cuts pick bare parts).files[i]? = some f →
      (d.crash cuts pick bare parts).files[j]? = some g → f.name = some n → g.name = some n →
      i = j := by
  intro i j f g n hf hg hfn hgn
  obtain ⟨f0, hf0, hi⟩ := crash_name_source hf hfn
  obtain ⟨g0, hg0, hj⟩ := crash_name_source hg hgn
  have claimed : ∀ (k : Nat) (h : File), d.files[k]? = some h → h.link = .settled →
      h.name = some n → d.claimed n = true := by
    intro k h hk hl hn
    unfold Disk.claimed
    rw [List.any_eq_true]
    exact ⟨h, List.mem_of_getElem? hk, by simp [hl, hn]⟩
  rcases hi with ⟨hl1, hn1⟩ | ⟨_, hc1, hp1⟩
  · rcases hj with ⟨hl2, hn2⟩ | ⟨_, hc2, _⟩
    · exact hd i j f0 g0 n hf0 hg0 hl1 hl2 hn1 hn2
    · rw [claimed i f0 hf0 hl1 hn1] at hc2; cases hc2
  · rcases hj with ⟨hl2, hn2⟩ | ⟨_, _, hp2⟩
    · rw [claimed j g0 hg0 hl2 hn2] at hc1; cases hc1
    · omega

/--
Every blob of a crash state is at rest: no pending mutation, a settled directory entry, no
tentative version and no lease. A new run starts from durable state only.
-/
theorem crash_file_shape {d : Disk} (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) {i : Nat} {g : File}
    (hg : (d.crash cuts pick bare parts).files[i]? = some g) :
    g.log = [] ∧ g.link = .settled ∧ g.tentative = false ∧ g.lease = .absent ∧ g.base = 0 := by
  rw [Disk.crash_getElem?] at hg
  cases hf : d.files[i]? with
  | none => simp [hf] at hg
  | some f =>
    simp only [hf, Option.map_some, Option.some.injEq] at hg
    subst hg
    unfold File.crash
    split <;> simp [File.tombstone]

/--
A reboot changes nothing of a crash state. No handle of the old run is valid after a crash
anyway.
-/
theorem reboot_crash (d : Disk) (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) :
    (d.crash cuts pick bare parts).reboot = d.crash cuts pick bare parts := by
  have hfiles : (d.crash cuts pick bare parts).files.map (fun f => { f with lease := .absent }) =
      (d.crash cuts pick bare parts).files := by
    apply List.ext_getElem?
    intro i
    rw [List.getElem?_map]
    cases hg : (d.crash cuts pick bare parts).files[i]? with
    | none => rfl
    | some g =>
      have h := (crash_file_shape cuts pick bare parts hg).2.2.2.1
      simp only [Option.map_some]
      rw [← h]
  unfold Disk.reboot Disk.mapFiles
  rw [hfiles]

/--
The order in which the in-flight requests are listed does not matter. A crash applies them in
any order anyway.
-/
theorem crashStates_perm {l l2 : List (Request × Nat)} (h : l.Perm l2) (d d2 : Disk) :
    d.crashStates l d2 ↔ d.crashStates l2 d2 := by
  constructor
  · rintro ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩
    exact ⟨order, choices, cuts, pick, bare, parts, hp.trans (h.map _), rfl⟩
  · rintro ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩
    exact ⟨order, choices, cuts, pick, bare, parts, hp.trans (h.symm.map _), rfl⟩

/-- The requests that leave nothing on the disk when a crash interrupts them. -/
def Request.leavesNothing : Request → Bool
  | .read .. | .sync _ | .scan _ | .close _ => true
  | .write .. | .resize .. | .open .. | .remove .. => false

/-- A read, sync, scan or close that a crash interrupts did nothing to the disk. -/
theorem Disk.interrupt_of_leavesNothing {req : Request} (h : req.leavesNothing = true)
    (choice : Nat → Nat) (d : Disk) : d.interrupt req choice = d := by
  cases req <;> first | rfl | simp [Request.leavesNothing] at h

/--
Dropping a read, sync, scan or close from any position of the interrupted requests gives the
same disk. The choices of the later requests move down by one.
-/
theorem Disk.interruptAll_remove {req : Request} (h : req.leavesNothing = true)
    (l1 l2 : List Request) (choices : Nat → Nat → Nat) (d : Disk) :
    Disk.interruptAll (l1 ++ req :: l2) choices d =
      Disk.interruptAll (l1 ++ l2)
        (fun i => if i < l1.length then choices i else choices (i + 1)) d := by
  induction l1 generalizing choices d with
  | nil => simp [Disk.interruptAll, Disk.interrupt_of_leavesNothing h]
  | cons a l1 ih => simp [Disk.interruptAll, ih]

/--
A read, sync, scan or close in flight changes nothing: the crash states are those without it.
An in-flight sync promises nothing. The entries it covers are in the log either way.
-/
theorem crashStates_skip {req : Request} (h : req.leavesNothing = true) (m : Nat)
    (rest : List (Request × Nat)) (d d2 : Disk) :
    d.crashStates ((req, m) :: rest) d2 ↔ d.crashStates rest d2 := by
  constructor
  · rintro ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩
    have hmem : req ∈ order := hp.symm.subset (by simp)
    obtain ⟨l1, l2, rfl⟩ := List.append_of_mem hmem
    refine ⟨l1 ++ l2, fun i => if i < l1.length then choices i else choices (i + 1), cuts, pick,
      bare, parts, ?_, ?_⟩
    · have hp2 : (req :: (l1 ++ l2)).Perm (req :: rest.map (·.1)) := by
        simpa using List.perm_middle.symm.trans hp
      exact (List.perm_cons req).mp hp2
    · rw [Disk.interruptAll_remove h]
  · rintro ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩
    refine ⟨req :: order, fun i => choices (i - 1), cuts, pick, bare, parts, ?_, ?_⟩
    · simpa using hp
    · simp [Disk.interruptAll, Disk.interrupt_of_leavesNothing h]

/-- A read in flight adds no crash state. -/
theorem crashStates_skip_read (id offset len m : Nat) (rest : List (Request × Nat))
    (d d2 : Disk) :
    d.crashStates ((.read id offset len, m) :: rest) d2 ↔ d.crashStates rest d2 :=
  crashStates_skip rfl m rest d d2

/-- A sync in flight adds no crash state and removes none: it promises nothing yet. -/
theorem crashStates_skip_sync (id m : Nat) (rest : List (Request × Nat)) (d d2 : Disk) :
    d.crashStates ((.sync id, m) :: rest) d2 ↔ d.crashStates rest d2 :=
  crashStates_skip rfl m rest d d2

/-- A scan in flight adds no crash state. -/
theorem crashStates_skip_scan (partition : String) (m : Nat) (rest : List (Request × Nat))
    (d d2 : Disk) :
    d.crashStates ((.scan partition, m) :: rest) d2 ↔ d.crashStates rest d2 :=
  crashStates_skip rfl m rest d d2

/-- A close in flight adds no crash state. -/
theorem crashStates_skip_close (id m : Nat) (rest : List (Request × Nat)) (d d2 : Disk) :
    d.crashStates ((.close id, m) :: rest) d2 ↔ d.crashStates rest d2 :=
  crashStates_skip rfl m rest d d2

/--
With one request in flight a crash state is a crash of the disk after that request took effect
in part.
-/
theorem Disk.crashStates_singleton (req : Request) (m : Nat) (d d2 : Disk) :
    d.crashStates [(req, m)] d2 ↔ ∃ choice, (d.interrupt req choice).crashed d2 := by
  constructor
  · rintro ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩
    have : order = [req] := by simpa using hp
    subst this
    exact ⟨choices 0, cuts, pick, bare, parts, rfl⟩
  · rintro ⟨choice, cuts, pick, bare, parts, rfl⟩
    exact ⟨[req], fun _ => choice, cuts, pick, bare, parts, by simp, rfl⟩

/-- Writing an object back in place changes nothing. -/
theorem Disk.setFile_self {d : Disk} {id : Nat} {f : File} (hf : d.files[id]? = some f) :
    d.setFile id f = d := by
  obtain ⟨hlt, rfl⟩ := List.getElem?_eq_some_iff.mp hf
  simp [Disk.setFile]

/-- Appending nothing to a log changes nothing. -/
theorem Disk.logMuts_nil (d : Disk) (id : Nat) : d.logMuts id [] = d := by
  unfold Disk.logMuts
  split
  · rename_i f hf
    simp only [List.append_nil]
    exact Disk.setFile_self hf
  · rfl

/-- Appending to a log changes no name and no directory entry. -/
theorem Disk.claimed_logMuts (d : Disk) (id : Nat) (ms : List Mutation) (n : BlobName) :
    (d.logMuts id ms).claimed n = d.claimed n := by
  unfold Disk.logMuts
  cases hf : d.files[id]? with
  | none => rfl
  | some f =>
    obtain ⟨hlt, rfl⟩ := List.getElem?_eq_some_iff.mp hf
    simp only [Disk.claimed, Disk.setFile]
    rw [Bool.eq_iff_iff, List.any_eq_true, List.any_eq_true]
    constructor
    · rintro ⟨g, hg, hp⟩
      obtain ⟨j, hj⟩ := List.getElem?_of_mem hg
      rw [List.getElem?_set] at hj
      split at hj
      · cases hj
        exact ⟨_, List.getElem_mem hlt, hp⟩
      · exact ⟨g, List.mem_of_getElem? hj, hp⟩
    · rintro ⟨g, hg, hp⟩
      obtain ⟨j, hj⟩ := List.getElem?_of_mem hg
      by_cases hji : id = j
      · subst hji
        rw [List.getElem?_eq_getElem hlt] at hj
        cases hj
        exact ⟨{ d.files[id] with log := d.files[id].log ++ ms },
          List.mem_of_getElem? (List.getElem?_set_self hlt), hp⟩
      · exact ⟨g, List.mem_of_getElem? (by rw [List.getElem?_set_ne hji]; exact hj), hp⟩

/-! ## A resize in flight

```text
 cur      the visible length          len      the target
 low      the shorter of cur and len
 top      the longer of cur and len
 reached  low + choice 0 % (top - low + 1): every length from low to top and no other

 the log gains resize(reached) when reached is not cur and is within the file limit
```
-/

/-- An answer picks a length from `low` to `top`. -/
theorem resize_reached_bounds (low top x : Nat) (h : low ≤ top) :
    low ≤ low + x % (top - low + 1) ∧ low + x % (top - low + 1) ≤ top := by
  have := Nat.mod_lt x (show 0 < top - low + 1 by omega)
  omega

/-- Every length from `low` to `top` is picked by some answer. -/
theorem resize_reached_of (low top r : Nat) (h1 : low ≤ r) (h2 : r ≤ top) :
    low + (r - low) % (top - low + 1) = r := by
  rw [Nat.mod_eq_of_lt (by omega)]
  omega

/-- A resize in flight left what a failed resize leaves, whatever the error code. -/
theorem Disk.interrupt_resize_eq_failed (d : Disk) (id len c : Nat) (choice : Nat → Nat) :
    d.interrupt (.resize id len) choice = (d.completeResize id len (some c) choice).2.1 := by
  simp only [Disk.interrupt, Disk.completeResize]
  cases d.handle? id <;> rfl

/--
What a resize in flight left: nothing, or one logged resize to a length that is not the
visible one, is within the file limit and lies between `low` and `top`, on a linked and on a
removed blob. Pure: no outcomes.
-/
theorem Disk.interrupt_resize_between {d : Disk} {id : Nat} {f : File}
    (hh : d.handle? id = some f) (len : Nat) (choice : Nat → Nat) :
    d.interrupt (.resize id len) choice = d ∨
      ∃ r, d.interrupt (.resize id len) choice = d.logMuts id [.resize r] ∧
        r ≠ f.visible.size ∧ r + dataOffset ≤ fileMax ∧ min f.visible.size len ≤ r ∧
        r ≤ max f.visible.size len := by
  simp only [Disk.interrupt, hh]
  generalize hlow : min f.visible.size len = low
  have hle : low ≤ max f.visible.size len := by
    rw [← hlow]
    omega
  by_cases hc : low + choice 0 % (max f.visible.size len - low + 1) ≠ f.visible.size ∧
      low + choice 0 % (max f.visible.size len - low + 1) + dataOffset ≤ fileMax
  · rw [ite_eq_left hc]
    exact .inr ⟨_, rfl, hc.1, hc.2, resize_reached_bounds _ _ _ hle⟩
  · rw [ite_eq_right hc]
    exact .inl rfl

/--
`Disk.interrupt_resize_between` with a lower bound of 0 on a removed blob, which it implies.
Pure: no outcomes.
-/
theorem Disk.interrupt_resize_cases {d : Disk} {id : Nat} {f : File}
    (hh : d.handle? id = some f) (len : Nat) (choice : Nat → Nat) :
    d.interrupt (.resize id len) choice = d ∨
      ∃ r, d.interrupt (.resize id len) choice = d.logMuts id [.resize r] ∧
        r ≠ f.visible.size ∧ r + dataOffset ≤ fileMax ∧
        (if f.name.isNone then 0 else min f.visible.size len) ≤ r ∧
        r ≤ max f.visible.size len := by
  rcases Disk.interrupt_resize_between hh len choice with h | ⟨r, h, h1, h2, h3, h4⟩
  · exact .inl h
  · exact .inr ⟨r, h, h1, h2, by split <;> omega, h4⟩

/-- A resize in flight reaches every such length, for some answer. -/
theorem Disk.interrupt_resize_reach {d : Disk} {id : Nat} {f : File}
    (hh : d.handle? id = some f) (len r : Nat)
    (h1 : min f.visible.size len ≤ r) (h2 : r ≤ max f.visible.size len)
    (h3 : r ≠ f.visible.size) (h4 : r + dataOffset ≤ fileMax) :
    d.interrupt (.resize id len) (fun _ => r - min f.visible.size len) =
      d.logMuts id [.resize r] := by
  simp only [Disk.interrupt, hh, resize_reached_of _ _ r h1 h2]
  simp [h3, h4]

end Commonware.Runtime
