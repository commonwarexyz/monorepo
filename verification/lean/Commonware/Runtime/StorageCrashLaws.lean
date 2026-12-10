import Commonware.Runtime.StorageLaws

/-!
# What a crash does to the namespace

A crash state is `Disk.crashStates inflight d d''`. With nothing in flight it is `Disk.crash`.

```text
 last event on the name            crash states
 open returned Ok                  the blob is linked, with every byte the open reported
 remove returned Ok                the name is free
 remove failed, name unlinked      the blob is back with its version, or the name is free
 open failed, name created         the name is free, or linked
 open in flight                    also: linked without a version, any later range opens it
 remove in flight                  the blob is still linked, or the name is free
```

The directory entry of a blob is settled after an Ok and unsettled after a failure. A crash
links an unsettled object under its name only when no settled object holds that name.
-/

namespace Commonware.Runtime

/-! ## Names after a crash -/

/-- The name of an object after a crash: a settled entry stays, an unsettled one is decided. -/
theorem File.storage_crash_resolve_name (cuts : Nat → Cut) (keep bare : Bool) (f : File) :
    ((f.resolve keep bare).crash cuts).name =
      match f.link with
      | .settled => f.name
      | .unsettled k => if keep then some k else none := by
  rw [File.crash_name]
  unfold File.resolve
  cases f.link with
  | settled => dsimp only; split <;> rfl
  | unsettled k => dsimp only; split <;> rfl

/-- The name of object `i` of a crash state, from the object before the crash. -/
theorem Disk.storage_crash_name {cuts : Nat → Nat → Cut} {pick : BlobName → Nat}
    {bare : BlobName → Bool} {parts : List String} {d : Disk} {i : Nat} {g : File}
    (hg : (d.crash cuts pick bare parts).files[i]? = some g) :
    ∃ f, d.files[i]? = some f ∧ g.name =
      match f.link with
      | .settled => f.name
      | .unsettled k => if !d.claimed k && pick k == i then some k else none := by
  rw [Disk.crash_getElem?, Option.map_eq_some_iff] at hg
  obtain ⟨f, hf, rfl⟩ := hg
  refine ⟨f, hf, ?_⟩
  rw [File.storage_crash_resolve_name]
  cases f.link <;> rfl

/-- No settled object holds the name. -/
theorem Disk.storage_claimed_eq_false {d : Disk} {k : BlobName}
    (h : ∀ (i : Nat) (f : File), d.files[i]? = some f → f.link = .settled → f.name ≠ some k) :
    d.claimed k = false := by
  unfold Disk.claimed
  rw [List.any_eq_false]
  intro f hf
  obtain ⟨i, hi⟩ := List.getElem?_of_mem hf
  have := h i f hi
  cases hl : f.link with
  | settled => simp [this hl]
  | unsettled n => simp

/-- A settled object holds the name. -/
theorem Disk.storage_claimed_of_settled {d : Disk} {k : BlobName} {i : Nat} {f : File}
    (hf : d.files[i]? = some f) (hl : f.link = .settled) (hn : f.name = some k) :
    d.claimed k = true := by
  unfold Disk.claimed
  rw [List.any_eq_true]
  exact ⟨f, List.mem_of_getElem? hf, by simp [hl, hn]⟩

/-- A crash state depends on the objects only, not on the partition list. -/
theorem Disk.storage_crash_congr {d₁ d₂ : Disk} (h : d₁.files = d₂.files) (cuts : Nat → Nat → Cut)
    (pick : BlobName → Nat) (bare : BlobName → Bool) (parts : List String) :
    d₁.crash cuts pick bare parts = d₂.crash cuts pick bare parts := by
  simp [Disk.crash, Disk.claimed, h]

/--
A name that no settled object holds can be free after a crash, whatever unsettled objects
exist for it.
-/
theorem Disk.unsettled_name_can_vanish (d : Disk) (k : BlobName)
    (h : ∀ (i : Nat) (f : File), d.files[i]? = some f → f.link = .settled → f.name ≠ some k) :
    ∃ d'', d.crashStates [] d'' ∧ d''.lookup k = none := by
  refine ⟨d.crash (fun _ _ => Cut.all) (fun _ => d.files.length) (fun _ => false) [],
    (d.crashStates_nil _).mpr ⟨_, _, _, _, rfl⟩, ?_⟩
  rw [Disk.storage_lookup_eq_none_iff]
  intro i g hg hn
  obtain ⟨f, hf, hname⟩ := Disk.storage_crash_name hg
  have hlt : i < d.files.length := (List.getElem?_eq_some_iff.mp hf).1
  rw [hn] at hname
  cases hl : f.link with
  | settled => rw [hl] at hname; exact h i f hf hl hname.symm
  | unsettled k' =>
    rw [hl] at hname
    have hne : (d.files.length == i) = false := by simp; omega
    simp [hne] at hname

/--
An object with an unsettled entry for a name that no settled object holds can be the blob of
that name after a crash, with any cut of its log.
-/
theorem Disk.unsettled_name_can_stay (d : Disk) (k : BlobName) (i : Nat) (f : File)
    (hf : d.files[i]? = some f) (hl : f.link = .unsettled k)
    (h : ∀ (j : Nat) (g : File), d.files[j]? = some g → g.link = .settled → g.name ≠ some k)
    (cuts : Nat → Cut) (bare : Bool) :
    ∃ d'', d.crashStates [] d'' ∧ d''.find k = some (i, (f.resolve true bare).crash cuts) := by
  refine ⟨d.crash (fun _ => cuts) (fun _ => i) (fun _ => bare) [],
    (d.crashStates_nil _).mpr ⟨_, _, _, _, rfl⟩, ?_⟩
  have hfile : (d.crash (fun _ => cuts) (fun _ => i) (fun _ => bare) []).files[i]? =
      some ((f.resolve true bare).crash cuts) := by
    rw [Disk.crash_getElem?, hf]
    simp [hl, Disk.storage_claimed_eq_false h]
  refine Disk.storage_find_of_lookup ?_ hfile
  rw [Disk.storage_lookup_eq_some_iff]
  refine ⟨⟨_, hfile, by rw [File.storage_crash_resolve_name, hl]; rfl⟩, ?_⟩
  intro j g hj hg hn
  obtain ⟨f', hf', hname⟩ := Disk.storage_crash_name hg
  rw [hn] at hname
  cases hl' : f'.link with
  | settled => rw [hl'] at hname; exact h j f' hf' hl' hname.symm
  | unsettled k' =>
    rw [hl'] at hname
    have hne : (i == j) = false := by simp; omega
    simp [hne] at hname

/-! ## The shape of unsettled entries

```text
 link = unsettled k   name = some k   created by an open that did not return Ok
 link = unsettled k   name = none     unlinked by a remove that did not return Ok
```
-/

/--
Every unsettled directory entry is for the name its object has or had in this run. The empty
disk has this shape, every completion keeps it and every crash state has it.
-/
def Disk.linksAgree (d : Disk) : Prop :=
  ∀ (id : Nat) (f : File) (k : BlobName), d.files[id]? = some f → f.link = .unsettled k →
    f.name = none ∨ f.name = some k

private theorem la_files {d D : Disk} (h : d.linksAgree) (hD : D.files = d.files) :
    D.linksAgree := by
  intro id f k hf
  rw [hD] at hf
  exact h id f k hf

private theorem la_setFile {d : Disk} (h : d.linksAgree) (id : Nat) (g : File)
    (hg : ∀ k, g.link = .unsettled k → g.name = none ∨ g.name = some k) :
    (d.setFile id g).linksAgree := by
  intro j f k hf
  simp only [Disk.setFile, List.getElem?_set] at hf
  split at hf
  · split at hf
    · simp only [Option.some.injEq] at hf
      subst hf
      exact hg k
    · simp at hf
  · exact h j f k hf

private theorem la_update {d : Disk} (h : d.linksAgree) {id : Nat} {f : File}
    (hf : d.files[id]? = some f) (g : File) (hn : g.name = f.name) (hl : g.link = f.link) :
    (d.setFile id g).linksAgree :=
  la_setFile h id g fun k hk => by rw [hn]; exact h id f k hf (hl ▸ hk)

private theorem la_handle {d : Disk} {id : Nat} {f : File} (hf : d.handle? id = some f) :
    d.files[id]? = some f := by
  unfold Disk.handle? at hf
  split at hf
  · split at hf
    · simp at hf
    · simp only [Option.some.injEq] at hf
      subst hf
      assumption
  · simp at hf

private theorem la_logMuts {d : Disk} (h : d.linksAgree) (id : Nat) (ms : List Mutation) :
    (d.logMuts id ms).linksAgree := by
  unfold Disk.logMuts
  split
  · rename_i f hf
    exact la_update h hf _ rfl rfl
  · exact h

private theorem la_mapFiles {d : Disk} (h : d.linksAgree) (g : File → File)
    (hg : ∀ f : File, (∀ k, f.link = .unsettled k → f.name = none ∨ f.name = some k) →
      ∀ k, (g f).link = .unsettled k → (g f).name = none ∨ (g f).name = some k) :
    (d.mapFiles g).linksAgree := by
  intro id f' k hf'
  simp only [Disk.mapFiles, List.getElem?_map, Option.map_eq_some_iff] at hf'
  obtain ⟨f, hf, rfl⟩ := hf'
  exact hg f (fun k => h id f k hf) k

private theorem la_addFile {d : Disk} (h : d.linksAgree) (g : File)
    (hg : ∀ k, g.link = .unsettled k → g.name = none ∨ g.name = some k) :
    (d.addFile g).linksAgree := by
  intro id f k hf
  simp only [Disk.addFile, List.getElem?_append] at hf
  split at hf
  · exact h id f k hf
  · rw [List.getElem?_singleton] at hf
    split at hf
    · simp only [Option.some.injEq] at hf
      subst hf
      exact hg k
    · simp at hf

private theorem la_ghostFiles {d : Disk} (h : d.linksAgree) (target : BlobName → Bool)
    (pick : Nat → Bool) : (d.ghostFiles target pick).linksAgree := by
  intro id f' k hf'
  simp only [Disk.ghostFiles, List.getElem?_mapIdx, Option.map_eq_some_iff] at hf'
  obtain ⟨f, hf, rfl⟩ := hf'
  split
  · unfold File.ghost
    split
    · split
      · intro _; exact .inl rfl
      · exact h id f k hf
    · exact h id f k hf
  · exact h id f k hf

private theorem la_remove {d : Disk} (h : d.linksAgree) (target : BlobName → Bool) :
    (d.mapFiles (File.remove target)).linksAgree := by
  refine la_mapFiles h _ fun f hf k => ?_
  unfold File.remove
  split
  · split
    · intro hk; simp at hk
    · exact hf k
  · split
    · intro hk; simp at hk
    · exact hf k
  · exact hf k

private theorem la_claim {d : Disk} (h : d.linksAgree) (key : BlobName) :
    (d.claim key).linksAgree := by
  refine la_mapFiles h _ fun f hf k => ?_
  split
  · intro hk; simp at hk
  · exact hf k

private theorem la_fresh (key : BlobName) (vr : Option Nat) (link : Link) (t : Bool) (l : Lease)
    (hl : link = .settled ∨ link = .unsettled key) (k : BlobName)
    (hk : (File.fresh key vr link t l).link = .unsettled k) :
    (File.fresh key vr link t l).name = none ∨ (File.fresh key vr link t l).name = some k := by
  rcases hl with rfl | rfl
  · simp [File.fresh] at hk
  · simp only [File.fresh, Link.unsettled.injEq] at hk
    exact .inr (by rw [← hk]; rfl)

private theorem la_failOpen {d : Disk} (h : d.linksAgree) (p : String) (n : Bytes)
    (vlo vhi : Nat) (choice : Nat → Nat) : (d.failOpen p n vlo vhi choice).1.linksAgree := by
  simp only [Disk.failOpen]
  repeat' split
  all_goals first
    | exact h
    | exact la_files h (Disk.storage_addPart_files d p)
    | exact la_addFile (la_files h (Disk.storage_addPart_files d p)) _
        (la_fresh _ _ _ _ _ (.inr rfl))
    | exact la_update h (Disk.find_some (by assumption)).1 _ (by rfl) (by rfl)

/-- The empty disk has no unsettled entry. -/
theorem Disk.linksAgree_empty : Disk.empty.linksAgree := by
  intro id f k hf
  simp [Disk.empty] at hf

/-- Every completion keeps the shape of unsettled entries. -/
theorem Disk.linksAgree_complete {d : Disk} (h : d.linksAgree) (req : Request) (mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) :
    (d.complete req mark fate inflight choice).2.1.linksAgree := by
  cases req with
  | read id offset len =>
    simp only [Disk.complete, Disk.completeRead]
    repeat' split
    all_goals exact h
  | write id offset bytes sync =>
    simp only [Disk.complete, Disk.completeWrite]
    repeat' split
    all_goals first
      | exact h
      | exact la_logMuts h _ _
  | resize id len =>
    simp only [Disk.complete, Disk.completeResize]
    repeat' split
    all_goals first
      | exact h
      | exact la_logMuts h _ _
  | sync id =>
    simp only [Disk.complete, Disk.completeSync]
    repeat' split
    all_goals first
      | exact h
      | exact la_update h (la_handle (by assumption)) _ (by rfl) (by rfl)
  | close id =>
    simp only [Disk.complete, Disk.completeClose]
    repeat' split
    all_goals first
      | exact h
      | exact la_update h (by assumption) _ (by rfl) (by rfl)
  | «open» p n vlo vhi =>
    simp only [Disk.complete, Disk.completeOpen]
    cases fate with
    | some c => exact la_failOpen h p n vlo vhi choice
    | none =>
      dsimp only
      repeat' split
      all_goals first
        | exact h
        | exact la_addFile (la_files (la_claim h _) (Disk.storage_addPart_files _ _)) _
            (la_fresh _ _ _ _ _ (.inl rfl))
        | exact la_setFile (la_files (la_claim h _) (Disk.storage_addPart_files _ _)) _ _
            (la_fresh _ _ _ _ _ (.inl rfl))
        | exact la_setFile (la_claim h _) _ _ (fun k hk => by simp [File.reopen] at hk)
  | remove p name =>
    simp only [Disk.complete, Disk.completeRemove]
    repeat' split
    all_goals first
      | exact h
      | exact la_files (la_ghostFiles h _ _) (Disk.storage_addPart_files _ _)
      | exact la_files (la_ghostFiles h _ _) rfl
      | exact la_ghostFiles h _ _
      | exact la_files (la_remove h _) (Disk.storage_addPart_files _ _)
      | exact la_files (la_remove h _) rfl
  | scan p =>
    simp only [Disk.complete, Disk.completeScan]
    repeat' split
    all_goals exact h

/-- Every crash state has only settled entries, whatever was in flight. -/
theorem Disk.linksAgree_crashStates {d d' : Disk} {inflight : List (Request × Nat)}
    (h : d.crashStates inflight d') : d'.linksAgree := by
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := h
  intro id g k hg hk
  rw [Disk.crash_getElem?, Option.map_eq_some_iff] at hg
  obtain ⟨f, -, rfl⟩ := hg
  have hl : ∀ (c : Nat → Cut) (f' : File), (f'.crash c).link = .settled := by
    intro c f'; unfold File.crash; split <;> rfl
  simp [hl] at hk

/-- A new run keeps the shape of unsettled entries. -/
theorem Disk.linksAgree_reboot {d : Disk} (h : d.linksAgree) : d.reboot.linksAgree :=
  la_mapFiles h _ fun _ hf => hf

/-! ## After an Ok -/

/--
"An Ok result indicates the blob is durably created" and "any data readable when it returns is
crash-durable": after an Ok open every crash state holds the blob under its name, with the
version the open returned and exactly the bytes it held when the open returned.
-/
theorem opened_blob_survives_every_crash {d d' d'' : Disk} {p : String} {n : Bytes}
    {vlo vhi mark used : Nat} {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat}
    {b : Blob} {size v : Nat}
    (h : d.complete (.open p n vlo vhi) mark fate inflight choice =
      (.opened (.Ok (b, size, v)), d', used))
    (hc : d'.crashStates [] d'') :
    ∃ f, d'.files[b.id]? = some f ∧
      d''.files[b.id]? = some
        { name := some ⟨p, n⟩, version := some v, durable := f.durable, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent } ∧
      d''.lookup ⟨p, n⟩ ≠ none := by
  obtain ⟨-, -, f, hf, hn, hlog, -, hver, -, -, hl, ht, -⟩ := complete_open_ok h
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := (d'.crashStates_nil d'').mp hc
  have hfile : (d'.crash cuts pick bare parts).files[b.id]? = some
      { name := some ⟨p, n⟩, version := some v, durable := f.durable, log := [], base := 0,
        link := .settled, tentative := false, lease := .absent } := by
    rw [Disk.crash_getElem?, hf, Option.map_some, File.crash_resolve_settled _ _ _ f _ hn hl ht,
      hlog, hver, crashLog_nil]
  exact ⟨f, hf, hfile, Disk.lookup_ne_none hfile rfl⟩

/--
After an Ok open the name resolves to the opened blob in every crash state: no other object
can get the name in a crash.
-/
theorem opened_blob_found_after_every_crash {d d' d'' : Disk} {p : String} {n : Bytes}
    {vlo vhi mark used : Nat} {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat}
    {b : Blob} {size v : Nat}
    (h : d.complete (.open p n vlo vhi) mark fate inflight choice =
      (.opened (.Ok (b, size, v)), d', used))
    (hc : d'.crashStates [] d'') :
    ∃ f, d'.files[b.id]? = some f ∧
      d''.find ⟨p, n⟩ = some (b.id,
        { name := some ⟨p, n⟩, version := some v, durable := f.durable, log := [], base := 0,
          link := .settled, tentative := false, lease := .absent }) := by
  obtain ⟨f, hf, hfile, -⟩ := opened_blob_survives_every_crash h hc
  obtain ⟨-, -, f', hf', hn, -, -, -, -, -, hl, -, -⟩ := complete_open_ok h
  have hmin := ((d'.storage_lookup_eq_some_iff _ _).mp (complete_open_ok_lookup h)).2
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := (d'.crashStates_nil d'').mp hc
  refine ⟨f, hf, Disk.storage_find_of_lookup ?_ hfile⟩
  rw [Disk.storage_lookup_eq_some_iff]
  refine ⟨⟨_, hfile, rfl⟩, ?_⟩
  intro j g hj hg hname
  obtain ⟨g₀, hg₀, hnm⟩ := Disk.storage_crash_name hg
  rw [hname] at hnm
  cases hl' : g₀.link with
  | settled =>
    rw [hl'] at hnm
    exact hmin j g₀ hj hg₀ hnm.symm
  | unsettled k' =>
    rw [hl'] at hnm
    dsimp only at hnm
    split at hnm
    · rename_i hkeep
      simp only [Option.some.injEq] at hnm
      subst hnm
      simp [Disk.storage_claimed_of_settled hf' hl hn] at hkeep
    · simp at hnm

/-- An Ok remove leaves no unsettled entry for a name it selected. -/
private theorem remove_link {target : BlobName → Bool} {f : File} {k : BlobName}
    (hw : f.link = .unsettled k → f.name = none ∨ f.name = some k)
    (h : (f.remove target).link = .unsettled k) : target k = false := by
  cases hn : f.name with
  | some n =>
    by_cases ht : target n = true
    · simp [File.remove, hn, ht] at h
    · have hf : f.remove target = f := by simp [File.remove, hn, ht]
      rw [hf] at h
      rcases hw h with h1 | h1
      · simp [hn] at h1
      · rw [hn] at h1
        simp only [Option.some.injEq] at h1
        subst h1
        simpa using ht
  | none =>
    cases hl : f.link with
    | settled => simp [File.remove, hn, hl] at h
    | unsettled n =>
      by_cases ht : target n = true
      · simp [File.remove, hn, hl, ht] at h
      · have hf : f.remove target = f := by simp [File.remove, hn, hl, ht]
        rw [hf, hl] at h
        simp only [Link.unsettled.injEq] at h
        subst h
        simpa using ht

/-- After an Ok remove no crash state links a name that the remove selected. -/
private theorem crash_remove_name {d d₁ : Disk} {target : BlobName → Bool} (hw : d.linksAgree)
    (hfiles : d₁.files = (d.mapFiles (File.remove target)).files) {cuts : Nat → Nat → Cut}
    {pick : BlobName → Nat} {bare : BlobName → Bool} {parts : List String} {i : Nat} {g : File}
    {k : BlobName} (hg : (d₁.crash cuts pick bare parts).files[i]? = some g)
    (hn : g.name = some k) : target k = false := by
  obtain ⟨f₁, hf₁, hname⟩ := Disk.storage_crash_name hg
  rw [hfiles] at hf₁
  simp only [Disk.mapFiles, List.getElem?_map, Option.map_eq_some_iff] at hf₁
  obtain ⟨f, hf, rfl⟩ := hf₁
  rw [hn] at hname
  cases hl : (f.remove target).link with
  | settled =>
    rw [hl] at hname
    exact (File.storage_remove_name hname.symm).2
  | unsettled k' =>
    rw [hl] at hname
    dsimp only at hname
    split at hname
    · simp only [Option.some.injEq] at hname
      subst hname
      exact remove_link (hw i f _ hf) hl
    · simp at hname

/--
"An Ok result indicates the blob is durably removed": after an Ok remove of a name no crash
state has a blob under that name.
-/
theorem removed_blob_stays_removed {d d' d'' : Disk} {p : String} {nm : Bytes} {mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat} (hw : d.linksAgree)
    (h : d.complete (.remove p (some nm)) mark fate inflight choice = (.unit (.Ok ()), d', used))
    (hc : d'.crashStates [] d'') : d''.lookup ⟨p, nm⟩ = none := by
  obtain ⟨-, -, -, rfl⟩ := complete_remove_ok_eq h
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := (Disk.crashStates_nil _ d'').mp hc
  rw [Disk.storage_lookup_eq_none_iff]
  intro i g hg hn
  have := crash_remove_name hw (Disk.storage_addPart_files _ p) hg hn
  simp [removeTarget] at this

/-- After an Ok remove of a partition no crash state has a blob in that partition. -/
theorem removed_partition_stays_removed {d d' d'' : Disk} {p : String} {mark used : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat} (hw : d.linksAgree)
    (h : d.complete (.remove p none) mark fate inflight choice = (.unit (.Ok ()), d', used))
    (hc : d'.crashStates [] d'') : d''.names p = [] := by
  obtain ⟨-, -, -, rfl⟩ := complete_remove_partition_ok_eq h
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := (Disk.crashStates_nil _ d'').mp hc
  rw [Disk.storage_names_eq_nil_iff]
  intro i g k hg hn hp
  have := crash_remove_name (d₁ := (d.mapFiles (File.remove (removeTarget p none))).dropPart p)
    hw rfl hg hn
  simp [removeTarget, hp] at this

/-! ## After a failure -/

/-- A name that is left after an unlink was there before and was not selected. -/
theorem File.storage_ghost_name {target : BlobName → Bool} {f : File} {k : BlobName}
    (h : (f.ghost target).name = some k) : f.name = some k ∧ target k = false := by
  unfold File.ghost at h
  split at h
  · rename_i n hn
    split at h
    · simp at h
    · rename_i ht
      rw [hn] at h
      simp only [Option.some.injEq] at h
      subst h
      exact ⟨hn, by simpa using ht⟩
  · rename_i hn
    simp [hn] at h

/--
The disk after an unlink of one name that no directory sync followed. The name is free in this
run. A crash can bring the blob back with any cut of its log, or leave the name free.
-/
private theorem ghost_outcomes {d D : Disk} {p : String} {nm : Bytes}
    (hD : D.files = (d.ghostFiles (removeTarget p (some nm)) fun _ => true).files) {id : Nat}
    {f : File} (hf : d.files[id]? = some f) (hn : f.name = some ⟨p, nm⟩) :
    D.lookup ⟨p, nm⟩ = none ∧
      (∀ c', crashContents f.durable f.log c' → ∃ d'', D.crashStates [] d'' ∧
        d''.find ⟨p, nm⟩ = some (id,
          { name := some ⟨p, nm⟩, version := f.version, durable := c', log := [], base := 0,
            link := .settled, tentative := false, lease := .absent })) ∧
      ∃ d'', D.crashStates [] d'' ∧ d''.lookup ⟨p, nm⟩ = none := by
  have hget : ∀ i : Nat, D.files[i]? = d.files[i]?.map (File.ghost (removeTarget p (some nm))) := by
    intro i; simp [hD, Disk.ghostFiles, List.getElem?_mapIdx]
  have hfree : ∀ (j : Nat) (g : File), D.files[j]? = some g → g.name ≠ some ⟨p, nm⟩ := by
    intro j g hg hname
    rw [hget, Option.map_eq_some_iff] at hg
    obtain ⟨g₀, -, rfl⟩ := hg
    have := (File.storage_ghost_name hname).2
    simp [removeTarget] at this
  refine ⟨(D.storage_lookup_eq_none_iff _).mpr hfree, ?_,
    D.unsettled_name_can_vanish _ fun j g hg _ => hfree j g hg⟩
  rintro c' ⟨cuts, rfl⟩
  have hfile : D.files[id]? = some { f with name := none, link := .unsettled ⟨p, nm⟩ } := by
    rw [hget, hf]; simp [File.ghost, hn, removeTarget]
  obtain ⟨d'', hc, hfind⟩ := D.unsettled_name_can_stay ⟨p, nm⟩ id _ hfile rfl
    (fun j g hg _ => hfree j g hg) cuts false
  refine ⟨d'', hc, ?_⟩
  rw [hfind]
  simp [File.resolve, File.crash]

/--
A remove that fails after the unlink frees the name for this run only. A crash can bring the
blob back under its name, behind the same index, with its version and any crash state of its
bytes. A crash can also leave the name free.
-/
theorem failed_remove_can_come_back (d : Disk) (p : String) (nm : Bytes) (mark c : Nat)
    (inflight : List Request) (choice : Nat → Nat) (id : Nat) (f : File)
    (hf : d.files[id]? = some f) (hn : f.name = some ⟨p, nm⟩) (hv : validPartition p = true)
    (hnf : namesFit p (some nm) = true) (h1 : choice 0 = 1) :
    ∃ d', d.complete (.remove p (some nm)) mark (some c) inflight choice =
        (.unit (.Err (.injected c)), d', 1) ∧
      d'.lookup ⟨p, nm⟩ = none ∧
      (∀ c', crashContents f.durable f.log c' → ∃ d'', d'.crashStates [] d'' ∧
        d''.find ⟨p, nm⟩ = some (id,
          { name := some ⟨p, nm⟩, version := f.version, durable := c', log := [], base := 0,
            link := .settled, tentative := false, lease := .absent })) ∧
      ∃ d'', d'.crashStates [] d'' ∧ d''.lookup ⟨p, nm⟩ = none := by
  have hp : d.hasPartition p = true := Disk.storage_hasPartition_of_name hf hn
  refine ⟨(d.ghostFiles (removeTarget p (some nm)) fun _ => true).addPart p, ?_,
    ghost_outcomes (Disk.storage_addPart_files _ p) hf hn⟩
  simp [Disk.complete, Disk.completeRemove, hv, hnf, h1, hp]

/-- One request in flight at a crash: the crash states of the disk after its partial effect. -/
private theorem crashStates_of_interrupt {d d'' : Disk} (req : Request) (m : Nat)
    (choice : Nat → Nat) (h : (d.interrupt req choice).crashStates [] d'') :
    d.crashStates [(req, m)] d'' := by
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := (Disk.crashStates_nil _ d'').mp h
  exact ⟨[req], fun _ => choice, cuts, pick, bare, parts, List.Perm.refl _, rfl⟩

/--
A remove in flight at a crash has both outcomes: some crash state keeps the blob under its
name with any crash state of its bytes, and some crash state has the name free.
-/
theorem inflight_remove_both_outcomes (d : Disk) (p : String) (nm : Bytes) (m : Nat) (id : Nat)
    (f : File) (hf : d.files[id]? = some f) (hn : f.name = some ⟨p, nm⟩)
    (hv : validPartition p = true) (hnf : namesFit p (some nm) = true) :
    (∀ c', crashContents f.durable f.log c' →
      ∃ d'', d.crashStates [(.remove p (some nm), m)] d'' ∧
        d''.find ⟨p, nm⟩ = some (id,
          { name := some ⟨p, nm⟩, version := f.version, durable := c', log := [], base := 0,
            link := .settled, tentative := false, lease := .absent })) ∧
      ∃ d'', d.crashStates [(.remove p (some nm), m)] d'' ∧ d''.lookup ⟨p, nm⟩ = none := by
  have hi : ∀ choice : Nat → Nat, d.interrupt (.remove p (some nm)) choice =
      d.ghostFiles (removeTarget p (some nm)) fun _ => true := by
    intro choice; simp [Disk.interrupt, hv, hnf]
  obtain ⟨-, hback, d₂, hc₂, hgone⟩ :=
    ghost_outcomes (D := d.ghostFiles (removeTarget p (some nm)) fun _ => true) rfl hf hn
  refine ⟨fun c' hc' => ?_, d₂, crashStates_of_interrupt _ m (fun _ => 0) (by rw [hi]; exact hc₂),
    hgone⟩
  obtain ⟨d₁, hc₁, hfind⟩ := hback c' hc'
  exact ⟨d₁, crashStates_of_interrupt _ m (fun _ => 0) (by rw [hi]; exact hc₁), hfind⟩

/-! ## Creation that did not return Ok -/

/-- What a failed or interrupted open leaves for a free name once it created the name. -/
private theorem failOpen_free {d : Disk} {p : String} {n : Bytes} {vlo vhi : Nat}
    {choice : Nat → Nat} (hfind : d.find ⟨p, n⟩ = none) (hv : validPartition p = true)
    (hnf : namesFit p (some n) = true) (hr : vlo ≤ vhi) (h2 : 2 ≤ choice 0) :
    ∃ vr t used, d.failOpen p n vlo vhi choice =
        ((d.addPart p).addFile (.fresh ⟨p, n⟩ vr (.unsettled ⟨p, n⟩) t .absent), used) ∧
      (choice 0 = 2 → vr = none) := by
  have hc : (!validPartition p || !namesFit p (some n) || decide (vhi < vlo)) = false := by
    simp [hv, hnf]; omega
  simp only [Disk.failOpen, hc, hfind, Bool.false_eq_true, ↓reduceIte]
  split
  · omega
  · omega
  · exact ⟨_, _, _, rfl, fun _ => rfl⟩
  · rename_i h2'
    exact ⟨_, _, _, rfl, fun h => absurd h h2'⟩

/--
A disk whose last object was created under a free name without durability. The name is visible
in this run. A crash can drop it or keep it.
-/
private theorem created_outcomes {d D : Disk} {key : BlobName} {vr : Option Nat} {t : Bool}
    (hfind : d.find key = none)
    (hD : D.files = d.files ++ [File.fresh key vr (.unsettled key) t .absent]) :
    D.lookup key ≠ none ∧ (∃ d'', D.crashStates [] d'' ∧ d''.lookup key = none) ∧
      ∀ cuts bare, ∃ d'', D.crashStates [] d'' ∧ d''.find key = some (d.files.length,
        ((File.fresh key vr (.unsettled key) t .absent).resolve true bare).crash cuts) := by
  have hfile : D.files[d.files.length]? = some (File.fresh key vr (.unsettled key) t .absent) := by
    simp [hD]
  have hsettled : ∀ (j : Nat) (g : File), D.files[j]? = some g → g.link = .settled →
      g.name ≠ some key := by
    intro j g hg hl
    rw [hD, List.getElem?_append] at hg
    split at hg
    · exact Disk.find_none hfind j g hg
    · rw [List.getElem?_singleton] at hg
      split at hg
      · simp only [Option.some.injEq] at hg
        subst hg
        simp [File.fresh] at hl
      · simp at hg
  exact ⟨Disk.lookup_ne_none hfile rfl, D.unsettled_name_can_vanish key hsettled,
    fun cuts bare => D.unsettled_name_can_stay key _ _ hfile rfl hsettled cuts bare⟩

/--
An open of a free name that fails after it created the name leaves the name visible in this
run. A crash can drop the name or keep it.
-/
theorem failed_create_can_vanish (d : Disk) (p : String) (n : Bytes) (vlo vhi mark c : Nat)
    (inflight : List Request) (choice : Nat → Nat) (hfind : d.find ⟨p, n⟩ = none)
    (hv : validPartition p = true) (hnf : namesFit p (some n) = true) (hr : vlo ≤ vhi)
    (h2 : 2 ≤ choice 0) :
    ∃ d' used, d.complete (.open p n vlo vhi) mark (some c) inflight choice =
        (.opened (.Err (.injected c)), d', used) ∧
      d'.lookup ⟨p, n⟩ ≠ none ∧
      (∃ d'', d'.crashStates [] d'' ∧ d''.lookup ⟨p, n⟩ = none) ∧
      ∃ d'', d'.crashStates [] d'' ∧ d''.lookup ⟨p, n⟩ ≠ none := by
  obtain ⟨vr, t, used, hfo, -⟩ := failOpen_free hfind hv hnf hr h2
  obtain ⟨hvis, hgone, hstay⟩ := created_outcomes (vr := vr) (t := t) hfind
    (D := (d.addPart p).addFile (.fresh ⟨p, n⟩ vr (.unsettled ⟨p, n⟩) t .absent))
    (by simp [Disk.addFile, Disk.storage_addPart_files])
  refine ⟨_, used, by simp [Disk.complete, Disk.completeOpen, hfo], hvis, hgone, ?_⟩
  obtain ⟨d'', hc, hf⟩ := hstay (fun _ => Cut.all) false
  exact ⟨d'', hc, by rw [(Disk.find_some hf).2.2]; simp⟩

/--
A crash during the creation of a blob can leave its name without a committed version: the name
is linked and the header was never written.
-/
theorem interrupted_creation_leaves_bare_name (d : Disk) (p : String) (n : Bytes)
    (vlo vhi m : Nat) (hfind : d.find ⟨p, n⟩ = none) (hv : validPartition p = true)
    (hnf : namesFit p (some n) = true) (hr : vlo ≤ vhi) :
    ∃ d'', d.crashStates [(.open p n vlo vhi, m)] d'' ∧
      ∃ id f, d''.find ⟨p, n⟩ = some (id, f) ∧ f.version = none := by
  obtain ⟨vr, t, used, hfo, hvr⟩ :=
    failOpen_free (choice := fun _ => 2) hfind hv hnf hr (Nat.le_refl 2)
  obtain rfl := hvr rfl
  obtain ⟨-, -, hstay⟩ := created_outcomes (vr := none) (t := t) hfind
    (D := (d.addPart p).addFile (.fresh ⟨p, n⟩ none (.unsettled ⟨p, n⟩) t .absent))
    (by simp [Disk.addFile, Disk.storage_addPart_files])
  obtain ⟨d'', hc, hf⟩ := hstay (fun _ => Cut.all) false
  refine ⟨d'', crashStates_of_interrupt _ m (fun _ => 2) ?_, _, _, hf, ?_⟩
  · simp only [Disk.interrupt, hfo]
    exact hc
  · simp [File.fresh, File.resolve, File.crash]

/-- A new run finds the same blobs under the same names, with no lease. -/
theorem Disk.reboot_find {d : Disk} {k : BlobName} {id : Nat} {f : File}
    (h : d.find k = some (id, f)) : d.reboot.find k = some (id, { f with lease := .absent }) := by
  obtain ⟨hf, hn, hl⟩ := Disk.find_some h
  have hget : ∀ j : Nat, d.reboot.files[j]? =
      d.files[j]?.map fun g => { g with lease := .absent } := by
    intro j; simp [Disk.reboot, Disk.mapFiles]
  refine Disk.storage_find_of_lookup ?_ (by rw [hget, hf]; rfl)
  rw [Disk.storage_lookup_eq_some_iff] at hl ⊢
  refine ⟨⟨{ f with lease := .absent }, by rw [hget, hf]; rfl, hn⟩, ?_⟩
  intro j g hj hg
  rw [hget, Option.map_eq_some_iff] at hg
  obtain ⟨g₀, hg₀, rfl⟩ := hg
  exact hl.2 j g₀ hj hg₀

/--
A name without a committed version opens with any valid range: the reply is Ok with the same
object, length 0 and a version of this call's range.
-/
theorem interrupted_creation_opens_with_other_range (d : Disk) (p : String) (n : Bytes)
    (vlo vhi mark : Nat) (inflight : List Request) (choice : Nat → Nat) (id : Nat) (f : File)
    (hfind : d.find ⟨p, n⟩ = some (id, f)) (hver : f.version = none)
    (hv : validPartition p = true) (hnf : namesFit p (some n) = true) (hr : vlo ≤ vhi) :
    ∃ v d', d.complete (.open p n vlo vhi) mark none inflight choice =
        (.opened (.Ok (⟨id⟩, 0, v)), d', 1) ∧ vlo ≤ v ∧ v ≤ vhi := by
  refine ⟨_, _,
    open_unfinished_name d p n vlo vhi mark inflight choice id f hfind hver hv hnf hr,
    by omega, ?_⟩
  have := Nat.mod_lt (choice 0) (show 0 < vhi - vlo + 1 by omega)
  omega

/--
An open with one version range in flight at a crash can leave a disk on which the next run
opens the name with any other valid range: the reply is Ok with a version of the new range.
-/
theorem interrupted_creation_then_open (d : Disk) (p : String) (n : Bytes) (vlo vhi m : Nat)
    (vlo2 vhi2 : Nat) (hfind : d.find ⟨p, n⟩ = none) (hv : validPartition p = true)
    (hnf : namesFit p (some n) = true) (hr : vlo ≤ vhi) (hr2 : vlo2 ≤ vhi2) :
    ∃ d'', d.crashStates [(.open p n vlo vhi, m)] d'' ∧
      ∀ (mark : Nat) (inflight : List Request) (choice : Nat → Nat),
        ∃ b v d₃, d''.reboot.complete (.open p n vlo2 vhi2) mark none inflight choice =
          (.opened (.Ok (b, 0, v)), d₃, 1) ∧ vlo2 ≤ v ∧ v ≤ vhi2 := by
  obtain ⟨d'', hc, id, f, hf, hver⟩ := interrupted_creation_leaves_bare_name d p n vlo vhi m
    hfind hv hnf hr
  refine ⟨d'', hc, fun mark inflight choice => ?_⟩
  obtain ⟨v, d₃, h, hlo, hhi⟩ := interrupted_creation_opens_with_other_range d''.reboot p n
    vlo2 vhi2 mark inflight choice id _ (Disk.reboot_find hf) hver hv hnf hr2
  exact ⟨⟨id⟩, v, d₃, h, hlo, hhi⟩

end Commonware.Runtime
