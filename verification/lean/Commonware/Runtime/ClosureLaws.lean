import Commonware.Runtime.ClosureRemoveLaws

/-!
# The closure law

```text
 d --complete req--> a --crash with rest in flight--> d'
 d --------------------crash with req and rest in flight--> d'      (the same d')
```

Completing a request, with or without a failure, adds no crash state that was not possible
while the request was in flight: `Disk.complete_crashStates_subset`. The proof has three routes.

```text
 the completion left the objects alone    the request is interrupted last and leaves nothing
 the completion changed objects           the request is interrupted first, DiskSim relates
                                          the completed disk to the interrupted one
 a failed remove unlinked some names      the opens that set a version on a name it left
                                          linked are interrupted first, then the remove
                                          (`ClosureRemoveLaws`)
```

The law needs a well-formed disk (every reachable disk is) and `Disk.StaysWithin`, which
excludes one completion that does more than the request can do in flight: an Ok open that
returns a handle index on which a write or resize is already in flight.
`ClosureCounterexamples` shows that the law is false for it.
-/

namespace Commonware.Runtime

/-! ## An in-flight request can leave nothing -/

/-- Appending one unpinned mutation, or nothing, to the log of `b` keeps the objects related. -/
theorem FileSim.log_right {A : Request → Prop} {Z : Nat → Prop} {i : Nat} {fa fb : File}
    (hs : FileSim A Z i fa fb) {mb : List Mutation}
    (hm : mb = [] ∨ ∃ m, mb = [m] ∧ m.pinned = false) :
    FileSim A Z i fa { fb with log := fb.log ++ mb } := by
  refine ⟨hs.lease, ?_⟩
  rcases hs.shape with hdead | hlive
  · exact .inl hdead
  · refine .inr ⟨hlive.version, hlive.tentative, ?_, hlive.names⟩
    rcases hm with rfl | ⟨m, rfl, hm⟩
    · simpa using hlive.within
    · exact crashWithin_trans hlive.within (crashWithin_append_unpinned _ _ m hm)

/-- An interrupted open that draws zeros leaves the disk alone. -/
theorem Disk.failOpen_zero (p : String) (n : Bytes) (vlo vhi : Nat) (d : Disk) :
    (d.failOpen p n vlo vhi fun _ => 0).1 = d := by
  simp only [Disk.failOpen]
  split
  · rfl
  · split
    · rfl
    · split <;> rfl

/-- The handle of a valid request is an object with a lease. -/
theorem Disk.handle?_some {d : Disk} {id : Nat} {f : File} (h : d.handle? id = some f) :
    d.files[id]? = some f ∧ f.lease ≠ .absent := by
  unfold Disk.handle? at h
  split at h
  · split at h
    · cases h
    · rename_i hf hl
      cases h
      exact ⟨hf, hl⟩
  · cases h

/--
Every request in flight can leave nothing: the disk is related to the disk with the request
interrupted, for some answers.
-/
theorem Disk.sim_interrupt {d : Disk} (hl : d.linksAgree) (req : Request) :
    ∃ c, DiskSim (fun _ => False) (fun _ => True) d (d.interrupt req c) := by
  have hlogs : ∀ id, req.logs? = some id →
      DiskSim (fun _ => False) (fun _ => True) d (d.interrupt req fun _ => 0) := by
    intro id hid
    rw [Disk.interrupt_logs hid]
    cases hh : d.handle? id with
    | none => exact DiskSim.refl _ _ d
    | some f =>
      have hf := (Disk.handle?_some hh).1
      simp only [Disk.logMuts, hf]
      exact (DiskSim.refl _ _ d).setFile_right id hf
        ((FileSim.refl _ _ id f).log_right (req.interruptMuts_cases f.visible _))
  cases req with
  | write id off bytes sync => exact ⟨_, hlogs id rfl⟩
  | resize id len => exact ⟨_, hlogs id rfl⟩
  | «open» p n vlo vhi =>
    refine ⟨fun _ => 0, ?_⟩
    simp only [Disk.interrupt, Disk.failOpen_zero]
    exact DiskSim.refl _ _ d
  | remove p name =>
    refine ⟨fun _ => 0, ?_⟩
    simp only [Disk.interrupt]
    split
    · refine DiskSim.of_mapIdx (d := d) (fun _ f => f) (fun _ f => f.ghost (removeTarget p name))
        (List.ext_getElem? fun i => by simp) (by simp [Disk.ghostFiles]) fun i f hf => ?_
      exact FileSim.ghost_right _ _ i f _ (fun k hk => hl i f k hf hk) fun _ _ _ _ => trivial
    · exact DiskSim.refl _ _ d
  | read _ _ _ => exact ⟨fun _ => 0, DiskSim.refl _ _ d⟩
  | sync _ => exact ⟨fun _ => 0, DiskSim.refl _ _ d⟩
  | close _ => exact ⟨fun _ => 0, DiskSim.refl _ _ d⟩
  | scan _ => exact ⟨fun _ => 0, DiskSim.refl _ _ d⟩

/--
One more request in flight only adds crash states: every crash state of a well-formed disk is
a crash state with the request interrupted, for some answers.
-/
theorem Disk.crash_interrupt {d : Disk} (hwf : d.WellFormed) (req : Request)
    (cuts : Nat → Nat → Cut) (pick : BlobName → Nat) (bare : BlobName → Bool)
    (parts : List String) :
    ∃ c cuts' pick' bare',
      d.crash cuts pick bare parts = (d.interrupt req c).crash cuts' pick' bare' parts := by
  obtain ⟨c, hsim⟩ := d.sim_interrupt hwf.links req
  obtain ⟨cuts', pick', bare', h⟩ := hsim.crash hwf.names.settled cuts pick bare parts
  exact ⟨c, cuts', pick', bare', h⟩

/-! ## The routes

Route three, for a failed remove that unlinked some of its names, is
`Disk.crashStates_of_ghost_mask` in `ClosureRemoveLaws`.
-/

/--
Route one. The completed disk `a` is related to `d` with the request interrupted first. No
name that only `a` still links lacks a version, so every run is calm.
-/
theorem Disk.crashStates_of_sim_first {d a : Disk} {req : Request} (mark : Nat)
    {rest : List (Request × Nat)} (c : Nat → Nat)
    (hsim : DiskSim (fun r => r ∈ rest.map (·.1)) (fun _ => False) a (d.interrupt req c))
    (hnd : a.namesDistinct) {d' : Disk} (h : a.crashStates rest d') :
    d.crashStates ((req, mark) :: rest) d' := by
  obtain ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩ := h
  obtain ⟨choices', h2⟩ := hsim.interruptAll hnd order (fun r hr => hp.subset hr) choices
    (Disk.calmRun_of_false order choices a)
  obtain ⟨cuts', pick', bare', heq⟩ :=
    h2.crash (Disk.namesDistinct_interruptAll hnd order choices).settled cuts pick bare parts
  refine ⟨req :: order, fun i => match i with
    | 0 => c
    | i + 1 => choices' i, cuts', pick', bare', parts, ?_, heq⟩
  simpa using hp

/--
Route two. The completion left the objects of `d` alone. The request is interrupted last.
-/
theorem Disk.crashStates_of_files_eq {d a : Disk} (hwf : d.WellFormed) (hfiles : a.files = d.files)
    (req : Request) (mark : Nat) {rest : List (Request × Nat)} {d' : Disk}
    (h : a.crashStates rest d') : d.crashStates ((req, mark) :: rest) d' := by
  obtain ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩ := h
  have hnd : a.namesDistinct := fun i j f g n hf hg =>
    hwf.names i j f g n (hfiles ▸ hf) (hfiles ▸ hg)
  have hsim : DiskSim (fun _ => True) (fun _ => False) a d :=
    (DiskSim.refl _ _ d).files_congr hfiles rfl
  obtain ⟨choices', h2⟩ := hsim.interruptAll hnd order (fun _ _ => trivial) choices
    (Disk.calmRun_of_false order choices a)
  obtain ⟨cuts', pick', bare', heq⟩ :=
    h2.crash (Disk.namesDistinct_interruptAll hnd order choices).settled cuts pick bare parts
  obtain ⟨c, cuts'', pick'', bare'', heq2⟩ :=
    Disk.crash_interrupt (hwf.interruptAll order choices') req cuts' pick' bare' parts
  refine ⟨order ++ [req], fun i => if i < order.length then choices' i else c, cuts'', pick'',
    bare'', parts, ?_, ?_⟩
  · have : (order ++ [req]).Perm (req :: order) := List.perm_append_singleton req order
    exact this.trans (by simpa using hp)
  · rw [heq, heq2, Disk.interruptAll_concat]
    simp only [Nat.lt_irrefl, ↓reduceIte]
    rw [Disk.interruptAll_congr order (fun i => if i < order.length then choices' i else c)
      choices' d fun i hi => by simp [hi]]

/-! ## Completions of blob requests against their interrupts -/

/-- The log of one object extended in two ways. -/
theorem DiskSim.of_logMuts (A : Request → Prop) (Z : Nat → Prop) {d : Disk} {id : Nat}
    {f : File} (hf : d.files[id]? = some f) (ma mb : List Mutation)
    (h : (f.name = none ∧ f.link = .settled) ∨
      crashWithin f.durable (f.log ++ ma) f.durable (f.log ++ mb)) :
    DiskSim A Z (d.logMuts id ma) (d.logMuts id mb) := by
  simp only [Disk.logMuts, hf]
  refine (DiskSim.refl A Z d).setFile id ⟨fun _ => Iff.rfl, ?_⟩
  rcases h with ⟨hn, hl⟩ | hw
  · exact .inl ⟨hn, hl, hn⟩
  · exact .inr ⟨rfl, fun h => h, hw, .inl ⟨rfl, rfl⟩⟩

/-- What a completed write logged is within what the write in flight may have logged. -/
private theorem completeWrite_muts {d : Disk} {id : Nat} {f : File} (hh : d.handle? id = some f)
    (off : Nat) (bytes : Bytes) (sync : Bool) (fate : Option Nat) (choice c : Nat → Nat) :
    ∃ ms, (d.completeWrite id off bytes sync fate choice).2.1 = d.logMuts id ms ∧
      crashWithin f.durable (f.log ++ ms) f.durable
        (f.log ++ (Request.write id off bytes sync).interruptMuts f.visible c) := by
  simp only [Disk.completeWrite, hh]
  cases sync <;> repeat' split
  all_goals first
    | exact ⟨[], (Disk.logMuts_nil d id).symm, crashWithin_nil_interruptMuts _ _ _ _ _⟩
    | (refine ⟨_, rfl, ?_⟩
       simp only [Request.interruptMuts, *]
       first
        | exact crashWithin_refl _ _
        | exact crashWithin_sync_write _ _ _ _
        | exact crashWithin_failedWrite _ _ _ _ _ _)

/-- A completed write against the write in flight. -/
theorem Disk.completeWrite_sim (A : Request → Prop) (Z : Nat → Prop) (d : Disk) (id off : Nat)
    (bytes : Bytes) (sync : Bool) (fate : Option Nat) (choice c : Nat → Nat) :
    (d.completeWrite id off bytes sync fate choice).2.1.files = d.files ∨
      DiskSim A Z (d.completeWrite id off bytes sync fate choice).2.1
        (d.interrupt (.write id off bytes sync) c) := by
  cases hh : d.handle? id with
  | none => exact .inl (by simp [Disk.completeWrite, hh])
  | some f =>
    obtain ⟨ms, hms, hw⟩ := completeWrite_muts hh off bytes sync fate choice c
    rw [hms, Disk.interrupt_logs rfl, hh]
    exact .inr (DiskSim.of_logMuts A Z (Disk.handle?_some hh).1 _ _ (.inr hw))

/--
A completed resize against the resize in flight, for some answer of the interrupt. A failed
resize left exactly what the resize in flight leaves with the same answer. The target of an
Ok resize is one of the lengths the resize in flight reaches. When the target is the visible
length the resize adds no crash content.
-/
theorem Disk.completeResize_sim (A : Request → Prop) (Z : Nat → Prop) (d : Disk) (id len : Nat)
    (fate : Option Nat) (choice : Nat → Nat) :
    (d.completeResize id len fate choice).2.1.files = d.files ∨
      ∃ c, DiskSim A Z (d.completeResize id len fate choice).2.1
        (d.interrupt (.resize id len) c) := by
  cases fate with
  | some c0 =>
    refine .inr ⟨choice, ?_⟩
    rw [Disk.interrupt_resize_eq_failed d id len c0]
    exact DiskSim.refl _ _ _
  | none =>
    cases hh : d.handle? id with
    | none => exact .inl (by simp [Disk.completeResize, hh])
    | some f =>
      have hf := (Disk.handle?_some hh).1
      simp only [Disk.completeResize, hh]
      split
      · exact .inl rfl
      · by_cases hcur : len = f.visible.size
        · refine .inr ⟨choice, ?_⟩
          rw [Disk.interrupt_logs rfl, hh]
          refine DiskSim.of_logMuts A Z hf _ _ (.inr (crashWithin_trans (fun c hc => ?_)
            (crashWithin_nil_interruptMuts _ _ _ _ _)))
          rw [List.append_nil]
          exact (crashContents_append_resize_visible f.durable f.log c).mp (hcur ▸ hc)
        · refine .inr ⟨fun _ => len - min f.visible.size len, ?_⟩
          rw [Disk.interrupt_resize_reach hh len len (by omega) (by omega) hcur (by omega)]
          exact DiskSim.refl _ _ _

/-- A completed sync against the disk it started from: a sync in flight leaves nothing. -/
theorem Disk.completeSync_sim (A : Request → Prop) (Z : Nat → Prop) (d : Disk) (id mark : Nat)
    (fate : Option Nat) (choice : Nat → Nat) :
    (d.completeSync id mark fate choice).2.1.files = d.files ∨
      DiskSim A Z (d.completeSync id mark fate choice).2.1 d := by
  cases hh : d.handle? id with
  | none => exact .inl (by simp [Disk.completeSync, hh])
  | some f =>
    have hset : DiskSim A Z (d.setFile id (f.settle (mark - f.base))) d :=
      (DiskSim.refl A Z d).setFile_left id (Disk.handle?_some hh).1
        ⟨fun _ => Iff.rfl, .inr ⟨rfl, fun h => h, crashWithin_settle _ _ _, .inl ⟨rfl, rfl⟩⟩⟩
    simp only [Disk.completeSync, hh]
    repeat' split
    all_goals first
      | exact .inl rfl
      | exact .inr hset

/-- A completed close against the disk it started from: only the lease changes. -/
theorem Disk.completeClose_sim (A : Request → Prop) (Z : Nat → Prop) (d : Disk) (id : Nat) :
    DiskSim A Z (d.completeClose id).2.1 d := by
  simp only [Disk.completeClose]
  split
  · rename_i f hf
    split
    · rename_i hl
      refine (DiskSim.refl A Z d).setFile_left id hf ⟨fun _ => ?_, .inr ⟨rfl, fun h => h,
        crashWithin_refl _ _, .inl ⟨rfl, rfl⟩⟩⟩
      simp [hl]
    · exact DiskSim.refl A Z d
  · exact DiskSim.refl A Z d

/-- The disk before a close against the disk after it: only the lease differs. -/
theorem Disk.completeClose_sim_rev (A : Request → Prop) (Z : Nat → Prop) (d : Disk) (id : Nat) :
    DiskSim A Z d (d.completeClose id).2.1 := by
  simp only [Disk.completeClose]
  split
  · rename_i f hf
    split
    · rename_i hl
      refine (DiskSim.refl A Z d).setFile_right id hf ⟨fun _ => ?_, .inr ⟨rfl, fun h => h,
        crashWithin_refl _ _, .inl ⟨rfl, rfl⟩⟩⟩
      simp [hl]
    · exact DiskSim.refl A Z d
  · exact DiskSim.refl A Z d

/-- A close keeps every crash state: no lease survives a crash. -/
theorem Disk.crashStates_completeClose {d : Disk} (hwf : d.WellFormed) (id : Nat)
    {rest : List (Request × Nat)} {d' : Disk} (h : d.crashStates rest d') :
    (d.completeClose id).2.1.crashStates rest d' := by
  obtain ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩ := h
  obtain ⟨choices', h2⟩ := (Disk.completeClose_sim_rev (fun _ => True) (fun _ => False) d id
    ).interruptAll hwf.names order (fun _ _ => trivial) choices
    (Disk.calmRun_of_false order choices d)
  obtain ⟨cuts', pick', bare', heq⟩ :=
    h2.crash (Disk.namesDistinct_interruptAll hwf.names order choices).settled cuts pick bare parts
  exact ⟨order, choices', cuts', pick', bare', parts, hp, heq⟩

/-! ## Completions of storage requests against their interrupts -/

/-- Settling the unlinked entries of a name is invisible to every later crash. -/
theorem Disk.claim_sim (A : Request → Prop) (Z : Nat → Prop) (d : Disk) (key : BlobName) :
    DiskSim A Z (d.claim key) d := by
  refine ⟨Disk.storage_claim_length d key, fun i fa fb ha hb => ?_⟩
  rw [Disk.storage_claim_getElem?, hb] at ha
  simp only [Option.map_some, Option.some.injEq] at ha
  subst ha
  split
  · rename_i hc
    simp only [Bool.and_eq_true, Option.isNone_iff_eq_none, beq_iff_eq] at hc
    exact ⟨fun _ => Iff.rfl, .inl ⟨hc.1, rfl, hc.1⟩⟩
  · exact FileSim.refl A Z i fb

/-- The lease an Ok open takes against the lease the object had. -/
private theorem open_lease {d : Disk} {id : Nat} {f : File} {rest : List Request}
    (hf : d.files[id]? = some f)
    (hsw : (d.handle? id).isSome ∨ ∀ r ∈ rest, r.logs? ≠ some id)
    (h : ∃ r, r ∈ rest ∧ r.logs? = some id) :
    (Lease.held = Lease.absent ↔ f.lease = .absent) := by
  obtain ⟨r, hr, hl⟩ := h
  rcases hsw with hs | hs
  · have hne : f.lease ≠ .absent := by
      intro ha
      simp [Disk.handle?, hf, ha] at hs
    exact ⟨fun h => Lease.noConfusion h, fun h => absurd h hne⟩
  · exact absurd hl (hs r hr)

/-- The entry of a reopened or completed name against the entry it had. -/
private theorem open_names (Z : Nat → Prop) {d : Disk} (hl : d.linksAgree) {id : Nat}
    {f g h : File} {key : BlobName} (hf : d.files[id]? = some f) (hn : f.name = some key)
    (hgn : g.name = some key) (hgl : g.link = .settled) (hhn : h.name = some key)
    (hhl : h.link = f.link) : NameSim Z id g h := by
  cases hlk : f.link with
  | settled => exact .inl ⟨hgn.trans hhn.symm, hgl.trans (hhl.trans hlk).symm⟩
  | unsettled k =>
    rcases hl id f k hf hlk with h0 | h0
    · rw [hn] at h0; cases h0
    · rw [hn] at h0
      cases h0
      exact .inr (.inl ⟨key, hgn, hgl, hhn, hhl.trans hlk⟩)

/-- A completed open against the open in flight, for some answers of the interrupt. -/
theorem Disk.completeOpen_sim {d : Disk} (hwf : d.WellFormed) (p : String) (n : Bytes)
    (vlo vhi : Nat) (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat)
    (rest : List Request) (hw : d.StaysWithin (.open p n vlo vhi) fate choice rest) :
    (d.completeOpen p n vlo vhi fate inflight choice).2.1.files = d.files ∨
      ∃ c, DiskSim (fun r => r ∈ rest) (fun _ => False)
        (d.completeOpen p n vlo vhi fate inflight choice).2.1
        (d.interrupt (.open p n vlo vhi) c) := by
  cases fate with
  | some c0 => exact .inr ⟨choice, DiskSim.refl _ _ _⟩
  | none =>
    have hsw : (d.handle? (d.openIndex ⟨p, n⟩)).isSome ∨
        ∀ r ∈ rest, r.logs? ≠ some (d.openIndex ⟨p, n⟩) := hw
    simp only [Disk.completeOpen]
    split
    · exact .inl rfl
    · rename_i hv
      split
      · rename_i hfind
        split
        · exact .inl rfl
        · rename_i hr
          refine .inr ⟨fun i => if i = 0 then 3 else choice 0, ?_⟩
          have hint : d.interrupt (.open p n vlo vhi) (fun i => if i = 0 then 3 else choice 0) =
              (d.addPart p).addFile (.fresh ⟨p, n⟩ (some (vlo + choice 0 % (vhi - vlo + 1)))
                (.unsettled ⟨p, n⟩) true .absent) := by
            simp [Disk.interrupt, Disk.failOpen, hv, hr, hfind]
          rw [hint]
          refine ((Disk.claim_sim _ _ d _).files_congr (Disk.storage_addPart_files _ p)
            (Disk.storage_addPart_files d p)).addFile ⟨fun ⟨r, hrm, hlog⟩ => ?_, .inr ⟨rfl,
              fun h => Bool.noConfusion h, crashWithin_refl _ _,
              .inr (.inl ⟨⟨p, n⟩, rfl, rfl, rfl, rfl⟩)⟩⟩
          rw [Disk.storage_addPart_files, Disk.storage_claim_length] at hlog
          simp only [Disk.openIndex, hfind] at hsw
          rcases hsw with hs | hs
          · simp [Disk.handle?] at hs
          · exact absurd hlog (hs r hrm)
      · rename_i id f hfind
        obtain ⟨hf, hn, -⟩ := Disk.find_some hfind
        simp only [Disk.openIndex, hfind] at hsw
        split
        · rename_i hver
          split
          · exact .inl rfl
          · rename_i hr
            refine .inr ⟨fun i => if i = 0 then 1 else choice 0, ?_⟩
            have hint : d.interrupt (.open p n vlo vhi) (fun i => if i = 0 then 1 else choice 0) =
                d.setFile id { f with
                  version := some (vlo + choice 0 % (vhi - vlo + 1)), tentative := true } := by
              simp [Disk.interrupt, Disk.failOpen, hv, hr, hfind, hver]
            rw [hint]
            obtain ⟨hdur, hlog, -⟩ := hwf.unfinished id f hf hver
            refine ((Disk.claim_sim _ _ d _).files_congr (Disk.storage_addPart_files _ p)
              rfl).setFile id ⟨open_lease (f := f) hf hsw, .inr ⟨rfl,
                fun h => Bool.noConfusion h, ?_, open_names _ hwf.links hf hn rfl rfl hn rfl⟩⟩
            simp only [File.fresh, hdur, hlog]
            exact crashWithin_refl _ _
        · rename_i v hver
          split
          · exact .inl rfl
          · split
            · exact .inl rfl
            · split
              · exact .inl rfl
              · refine .inr ⟨choice, ?_⟩
                have hint : d.interrupt (.open p n vlo vhi) choice = d := by
                  simp [Disk.interrupt, Disk.failOpen, hfind, hver]
                rw [hint]
                exact (Disk.claim_sim _ _ d _).setFile_left id hf ⟨open_lease hf hsw, .inr ⟨rfl,
                  fun h => Bool.noConfusion h, crashWithin_reopen _ _ _,
                  open_names _ hwf.links hf hn hn rfl hn rfl⟩⟩

/-- A name removed for good in `a` against the same name unlinked without durability. -/
theorem FileSim.remove_ghost (A : Request → Prop) (Z : Nat → Prop) (i : Nat) (f : File)
    (t : BlobName → Bool) : FileSim A Z i (f.remove t) (f.ghost t) := by
  refine ⟨fun _ => by simp, ?_⟩
  cases hn : f.name with
  | none =>
    rw [File.ghost_of_name_none t hn]
    cases hl : f.link with
    | settled =>
      have : f.remove t = f := by simp [File.remove, hn, hl]
      rw [this]
      exact (FileSim.refl A Z i f).shape
    | unsettled k =>
      cases ht : t k with
      | true =>
        exact .inl ⟨by simp [File.remove, hn, hl, ht], by simp [File.remove, hn, hl, ht], hn⟩
      | false =>
        have : f.remove t = f := by simp [File.remove, hn, hl, ht]
        rw [this]
        exact (FileSim.refl A Z i f).shape
  | some k =>
    cases ht : t k with
    | true =>
      rw [File.ghost_of_target t hn ht]
      exact .inl ⟨by simp [File.remove, hn, ht], by simp [File.remove, hn, ht], rfl⟩
    | false =>
      rw [File.ghost_of_not_target t hn ht]
      have : f.remove t = f := by simp [File.remove, hn, ht]
      rw [this]
      exact (FileSim.refl A Z i f).shape

/-- A disk with the selected names removed for good against the disk with them unlinked. -/
private theorem remove_ghost_sim (A : Request → Prop) (Z : Nat → Prop) (d e : Disk)
    (t : BlobName → Bool) (he : e.files = (d.mapFiles (File.remove t)).files) :
    DiskSim A Z e (d.ghostFiles t fun _ => true) :=
  DiskSim.of_mapIdx (d := d) (fun _ f => f.remove t) (fun _ f => f.ghost t)
    (by rw [he]; exact List.ext_getElem? fun i => by simp [Disk.mapFiles])
    (by simp [Disk.ghostFiles]) fun i f _ => FileSim.remove_ghost A Z i f t

/--
A completed remove against the remove in flight. A failed remove of a partition unlinks some
of the names that the remove in flight unlinks: the third case.
-/
theorem Disk.completeRemove_sim (A : Request → Prop) (Z : Nat → Prop) (d : Disk) (p : String)
    (name : Option Bytes) (fate : Option Nat) (choice c : Nat → Nat) :
    (d.completeRemove p name fate choice).2.1.files = d.files ∨
      DiskSim A Z (d.completeRemove p name fate choice).2.1 (d.interrupt (.remove p name) c) ∨
      (validPartition p = true ∧ namesFit p name = true ∧
        (d.completeRemove p name fate choice).2.1.files =
        (d.ghostFiles (removeTarget p name) fun i => (choice 0).testBit i).files) := by
  by_cases hvn : (validPartition p && namesFit p name) = true
  · have hv : validPartition p = true := by simp at hvn; exact hvn.1
    have hnf : namesFit p name = true := by simp at hvn; exact hvn.2
    have hint : d.interrupt (.remove p name) c =
        d.ghostFiles (removeTarget p name) fun _ => true := by
      simp only [Disk.interrupt, hvn, ite_true]
    rw [hint]
    simp only [Disk.completeRemove]
    repeat' split
    all_goals first
      | exact .inl rfl
      | exact .inr (.inl ((DiskSim.refl _ _ _).files_congr (Disk.storage_addPart_files _ p) rfl))
      | exact .inr (.inl (remove_ghost_sim _ _ d _ _ (Disk.storage_addPart_files _ p)))
      | exact .inr (.inl (remove_ghost_sim _ _ d _ _ rfl))
      | exact .inr (.inr ⟨hv, hnf, Disk.storage_addPart_files _ p⟩)
      | exact .inr (.inr ⟨hv, hnf, rfl⟩)
  · refine .inl ?_
    have hv' : (!validPartition p || !namesFit p name) = true := by
      cases h1 : validPartition p <;> cases h2 : namesFit p name <;> simp_all
    cases fate <;> simp [Disk.completeRemove, hv']

/-! ## The law -/

/--
Every completion against the same request in flight. The completion left every object alone,
or the completed disk is related to the disk with the request interrupted, or the request is
a remove and the completion unlinked some of its names.
-/
theorem Disk.complete_sim {d : Disk} (hwf : d.WellFormed) (req : Request) (mark : Nat)
    (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat) (rest : List Request)
    (hw : d.StaysWithin req fate choice rest) :
    (d.complete req mark fate inflight choice).2.1.files = d.files ∨
      (∃ c, DiskSim (fun r => r ∈ rest) (fun _ => False)
        (d.complete req mark fate inflight choice).2.1 (d.interrupt req c)) ∨
      ∃ p name, req = .remove p name ∧ validPartition p = true ∧ namesFit p name = true ∧
        (d.complete req mark fate inflight choice).2.1.files =
          (d.ghostFiles (removeTarget p name) fun i => (choice 0).testBit i).files := by
  cases req with
  | read id offset len =>
    refine .inl ?_
    simp only [Disk.complete, Disk.completeRead]
    repeat' split
    all_goals rfl
  | write id off bytes sync =>
    rcases Disk.completeWrite_sim _ _ d id off bytes sync fate choice choice with h | h
    · exact .inl h
    · exact .inr (.inl ⟨choice, h⟩)
  | resize id len =>
    rcases Disk.completeResize_sim _ _ d id len fate choice with h | h
    · exact .inl h
    · exact .inr (.inl h)
  | sync id =>
    rcases Disk.completeSync_sim _ _ d id mark fate choice with h | h
    · exact .inl h
    · exact .inr (.inl ⟨choice, h⟩)
  | close id => exact .inr (.inl ⟨choice, Disk.completeClose_sim _ _ d id⟩)
  | «open» p n vlo vhi =>
    rcases Disk.completeOpen_sim hwf p n vlo vhi fate inflight choice rest hw with h | h
    · exact .inl h
    · exact .inr (.inl h)
  | remove p name =>
    rcases Disk.completeRemove_sim _ _ d p name fate choice choice with h | h | ⟨hv, hnf, h⟩
    · exact .inl h
    · exact .inr (.inl ⟨choice, h⟩)
    · exact .inr (.inr ⟨p, name, rfl, hv, hnf, h⟩)
  | scan p =>
    refine .inl ?_
    simp only [Disk.complete, Disk.completeScan]
    repeat' split
    all_goals rfl

/--
The closure law. Every crash state of the disk after a completion, with the requests `rest`
still in flight, is a crash state of the disk before it with the completed request in flight
too. The reply and the fate do not matter: a failed completion is covered as well.

```text
 (d.complete req mark fate inflight choice).disk  --crash, rest in flight-->  d'
 d  --crash, (req, mark) and rest in flight-->  d'
```
-/
theorem Disk.complete_crashStates_subset {d : Disk} (hwf : d.WellFormed) (req : Request)
    (mark : Nat) (fate : Option Nat) (inflight : List Request) (choice : Nat → Nat)
    (rest : List (Request × Nat)) (hw : d.StaysWithin req fate choice (rest.map (·.1)))
    {d' : Disk} (h : (d.complete req mark fate inflight choice).2.1.crashStates rest d') :
    d.crashStates ((req, mark) :: rest) d' := by
  rcases Disk.complete_sim hwf req mark fate inflight choice _ hw with
    hfiles | ⟨c, hsim⟩ | ⟨p, name, rfl, hv, hnf, hfiles⟩
  · exact Disk.crashStates_of_files_eq hwf hfiles req mark h
  · exact Disk.crashStates_of_sim_first mark c hsim
      (Disk.namesDistinct_complete hwf.names req mark fate inflight choice) h
  · exact Disk.crashStates_of_ghost_mask hwf (hwf.complete _ mark fate inflight choice) name hv
      hnf _ hfiles mark h

/--
One more request in flight only adds crash states. An issue therefore never removes a crash
state.
-/
theorem Disk.crashStates_cons {d : Disk} (hwf : d.WellFormed) (req : Request) (mark : Nat)
    {rest : List (Request × Nat)} {d' : Disk} (h : d.crashStates rest d') :
    d.crashStates ((req, mark) :: rest) d' :=
  Disk.crashStates_of_files_eq hwf rfl req mark h

/-! ## The law by request kind

```text
 no extra hypothesis   read, write (with or without SYNC, empty, failed), resize (Ok or
                       failed), sync, close, failed open, remove of a name or of a partition
                       (Ok or failed), scan
 StaysWithin           open Ok
```
-/

/-- The requests whose completion is within the request in flight on every well-formed disk. -/
def Request.closes (req : Request) (fate : Option Nat) : Bool :=
  match req, fate with
  | .open .., none => false
  | _, _ => true

/-- `StaysWithin` holds outright for every completion other than an Ok open. -/
theorem Disk.staysWithin_of_closes {req : Request} {fate : Option Nat}
    (h : req.closes fate = true) (choice : Nat → Nat) (rest : List Request) (d : Disk) :
    d.StaysWithin req fate choice rest := by
  cases req with
  | «open» p n vlo vhi =>
    cases fate with
    | none => simp [Request.closes] at h
    | some c => exact trivial
  | _ => cases fate <;> exact trivial

/--
The closure law for a read, a write, a resize, a sync, a close, a failed open, a remove and a
scan. No hypothesis besides a well-formed disk.
-/
theorem Disk.complete_crashStates_subset_of_closes {d : Disk} (hwf : d.WellFormed)
    {req : Request} {fate : Option Nat} (hc : req.closes fate = true) (mark : Nat)
    (inflight : List Request) (choice : Nat → Nat) (rest : List (Request × Nat)) {d' : Disk}
    (h : (d.complete req mark fate inflight choice).2.1.crashStates rest d') :
    d.crashStates ((req, mark) :: rest) d' :=
  Disk.complete_crashStates_subset hwf req mark fate inflight choice rest
    (Disk.staysWithin_of_closes hc choice _ d) h

/--
An Ok open stays within when every write and resize in flight names a valid handle: the blob
the open returns then has a handle already, or nothing in flight appends to it.
-/
theorem Disk.staysWithin_open (d : Disk) (p : String) (n : Bytes) (vlo vhi : Nat)
    (choice : Nat → Nat) (rest : List Request)
    (h : ∀ r ∈ rest, ∀ id, r.logs? = some id → (d.handle? id).isSome) :
    d.StaysWithin (.open p n vlo vhi) none choice rest := by
  cases hh : d.handle? (d.openIndex ⟨p, n⟩) with
  | some f => exact .inl (by simp [hh])
  | none =>
    refine .inr fun r hr hl => ?_
    have := h r hr _ hl
    simp [hh] at this

end Commonware.Runtime
