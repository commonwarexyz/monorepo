import Commonware.Proofs.JournalRealInitEmpty

/-!
# The names a crash shows across an open and a commit of the checkpoint

The scope of a reopen (`ScopeJ`, `JournalRealScope.lean`) asks that the legacy partition `{p}`
hold no blob and that `{p}-blobs` hold blob `lo` only. These are facts about the names of a
crash state. A crash names an object by its link, its name and the pick of the crash, never by
its bytes (`names_crash_of_shape`). So the requests of `Journal::init` change the names a crash
shows in two ways only:

```text
 request                      a crash state after it names
 open of n in partition P     what a crash state before it names, but in P, where n may
                              come last (NamesOld, open_names)
 commit of the checkpoint     in every partition but the store's, what a crash before it
                              names (persist_local)
```
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata.Real (crashOne crash_files crashOne_name_congr map_set_of_eq
  claimed_congr crash_addPart resolve_name calm_after_cut Ready storeContract)
open Commonware.Proofs.Checkpoint (CpKeys)
open Commonware.Proofs.FixedJournal
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

/-! ## The names of a crash state -/

/-- The link and the name of every object of disk `d`, in index order. -/
def nameShape (d : Disk) : List (Link × Option BlobName) :=
  d.files.map fun f => (f.link, f.name)

/-- Whether a settled object holds a name reads the shape of the disk only. -/
theorem claimed_of_shape {d d' : Disk} (h : nameShape d = nameShape d') (n : BlobName) :
    d.claimed n = d'.claimed n := by
  have e : ∀ e : Disk, e.claimed n =
      (nameShape e).any fun p => p.1 == .settled && p.2 == some n := by
    intro e
    simp [Disk.claimed, nameShape, List.any_map, Function.comp_def]
  rw [e, e, h]

/-- The name a crash gives an object is the one `Disk.crashName` picks. -/
theorem crashFile_name (d : Disk) (c : Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (i : Nat) (f : File) :
    (d.crashFile c pick bare i f).name = d.crashName pick i f := by
  unfold Disk.crashFile
  split <;> simp_all [File.tombstone]

/-- The names of partition `P` are those that the names of the objects select. -/
theorem names_eq_filterMap (e : Disk) (P : String) :
    e.names P = (e.files.map File.name).filterMap fun o =>
      match o with
      | some n => if n.partition == P then some n.name else none
      | none => none := by
  simp only [Disk.names, List.filterMap_map]
  rfl

/-- Two disks of the same shape crash, with the same pick, to disks with the same names. -/
theorem names_crash_of_shape {d d' : Disk} (h : nameShape d = nameShape d')
    (cuts cuts' : Nat → Nat → Cut) (pick : BlobName → Nat) (bare bare' : BlobName → Bool)
    (parts parts' : List String) (P : String) :
    (d.crash cuts pick bare parts).names P = (d'.crash cuts' pick bare' parts').names P := by
  have hc : ∀ n, d.claimed n = d'.claimed n := claimed_of_shape h
  have hm : (d.crash cuts pick bare parts).files.map File.name =
      (d'.crash cuts' pick bare' parts').files.map File.name := by
    apply List.ext_getElem?
    intro i
    rw [List.getElem?_map, List.getElem?_map, Disk.crash_getElem?_crashFile,
      Disk.crash_getElem?_crashFile]
    have hi := congrArg (·[i]?) h
    simp only [nameShape, List.getElem?_map] at hi
    cases hf : d.files[i]? with
    | none =>
      rw [hf] at hi
      cases hg : d'.files[i]? with
      | none => rfl
      | some g => rw [hg] at hi; cases hi
    | some f =>
      rw [hf] at hi
      cases hg : d'.files[i]? with
      | none => rw [hg] at hi; cases hi
      | some g =>
        rw [hg] at hi
        simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at hi
        simp only [Option.map_some, crashFile_name, Option.some.injEq]
        unfold Disk.crashName
        rw [← hi.1, ← hi.2]
        cases f.link with
        | settled => rfl
        | unsettled n => simp only [hc]
  rw [names_eq_filterMap, names_eq_filterMap, hm]

/-- Whether partition `P` holds no blob reads the objects of `P` only. -/
theorem names_nil_local (P : String) : Disk.LocalTo P (fun d => d.names P = []) :=
  fun d d' hs h => by
    show d'.names P = []
    rw [← hs.names]
    exact h

/-! ## An open -/

/-- A crash after an object was added under a name `key` whose entry is not settled names what
the same crash names without it, and then at most `key`. -/
theorem names_crash_addFile (d : Disk) {g : File} {key : BlobName}
    (hl : g.link = .unsettled key) (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) (q : String) :
    ((d.addFile g).crash cuts pick bare parts).names q = (d.crash cuts pick bare parts).names q ∨
      (q = key.partition ∧ ((d.addFile g).crash cuts pick bare parts).names q =
        (d.crash cuts pick bare parts).names q ++ [key.name]) := by
  have hc : (d.addFile g).claimed = d.claimed := by
    funext n
    simp [Disk.claimed, Disk.addFile, List.any_append, hl]
  have hlast : (crashOne d.claimed cuts pick bare d.files.length g).name =
      if (!d.claimed key && pick key == d.files.length) then some key else none := by
    unfold crashOne
    simp only [File.crash_name, resolve_name, hl]
  rw [names_eq_filterMap, names_eq_filterMap, crash_files, crash_files, hc]
  simp only [Disk.addFile, List.mapIdx_append, List.mapIdx_cons, List.mapIdx_nil, List.map_append,
    List.map_cons, List.map_nil, List.filterMap_append, Nat.zero_add, hlast]
  split
  · by_cases hq : key.partition = q
    · refine .inr ⟨hq.symm, ?_⟩
      simp [hq]
    · refine .inl ?_
      simp [hq]
  · exact .inl (by simp)

/-- A crash of what a failed or cut open of `⟨P, n⟩` leaves names what the same crash of the disk
before names, but in `P`, where `n` may come last. -/
theorem failOpen_crash_names (d : Disk) (P : String) (n : Bytes) (vlo vhi : Nat)
    (choice : Nat → Nat) (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) (q : String) :
    ((d.failOpen P n vlo vhi choice).1.crash cuts pick bare parts).names q =
        (d.crash cuts pick bare parts).names q ∨
      (q = P ∧ ((d.failOpen P n vlo vhi choice).1.crash cuts pick bare parts).names q =
        (d.crash cuts pick bare parts).names q ++ [n]) := by
  have hadd : ∀ (g : File), g.link = .unsettled ⟨P, n⟩ →
      (((d.addPart P).addFile g).crash cuts pick bare parts).names q =
          (d.crash cuts pick bare parts).names q ∨
        (q = P ∧ (((d.addPart P).addFile g).crash cuts pick bare parts).names q =
          (d.crash cuts pick bare parts).names q ++ [n]) := by
    intro g hl
    have h := names_crash_addFile (d.addPart P) hl cuts pick bare parts q
    rw [crash_addPart] at h
    exact h
  unfold Disk.failOpen
  simp only
  split
  · exact .inl rfl
  · split
    · split
      · exact .inl rfl
      · rw [crash_addPart]
        exact .inl rfl
      · exact hadd _ rfl
      · exact hadd _ rfl
    · rename_i id f hfind
      obtain ⟨hfile, -, -⟩ := Disk.find_some hfind
      split
      · split
        · exact .inl rfl
        · refine .inl (names_crash_of_shape ?_ _ _ _ _ _ _ _ q)
          exact map_set_of_eq _ _ _ hfile rfl
      · exact .inl rfl

/-- Every crash state of `w'` names what a crash state of `w` names, but in partition `P`, where
`n` may come last. -/
def NamesOld (P : String) (n : Bytes) (w w' : World) : Prop :=
  ∀ d', crashStates w' d' → ∃ d, crashStates w d ∧
    ∀ q, d'.names q = d.names q ∨ (q = P ∧ d'.names q = d.names q ++ [n])

/-- An open of `n` in partition `P`, whatever it returned, adds at most the name `n` of `P` to
what a crash shows: its cut is a failed open, and its completion adds no crash state to its
cut. -/
theorem open_names {w : World} (h : Ready w) (P : String) (n : Bytes) (vlo vhi : Nat) :
    NamesOld P n w (w.after (.open P n vlo vhi)) := by
  intro d' hd'
  have hc := calm_after_cut h (.open P n vlo vhi) d' hd'
  obtain ⟨choice, cuts, pick, bare, parts, rfl⟩ := (crashStates_cutAt h.idle _ d').mp hc
  exact ⟨w.disk.crash cuts pick bare parts,
    (crashStates_idle h.idle _).mpr ⟨cuts, pick, bare, parts, rfl⟩,
    failOpen_crash_names w.disk P n vlo vhi choice cuts pick bare parts⟩

/-- A step that keeps the disk and the requests in flight keeps what an open added. -/
theorem NamesOld.congr {P : String} {n : Bytes} {w w₁ w₂ : World} (h : NamesOld P n w w₁)
    (hd : w₂.disk = w₁.disk) (hp : w₂.pending = w₁.pending) : NamesOld P n w w₂ :=
  fun d' hd' => h d' ((crashStates_congr hd hp d').mp hd')

/-! ## A commit of the checkpoint -/

/-- `persist` of the checkpoint keeps every crash invariant local to a partition other than the
store's, on every run that returns a checkpoint: its requests are blob requests on the blobs of
the store and its world starts with no request in flight.

Premises: a live store with room for a commit, under the keys of the checkpoint, and no request
in flight. -/
theorem persist_local
    (cp : Checkpoint Storage) (ipb : U64) {w : World}
    (hl : (storeContract 0).Live cp.metadata w)
    (hr : 0 < ((storeContract 0).abs cp.metadata).headroom)
    (hk : CpKeys ((storeContract 0).abs cp.metadata).staged) (hi : w.pending = []) :
    ∀ res w', (Checkpoint.persist.closure_0 cp ipb 0 0).result w = .ok res w' →
      ∀ cp', res = .Ok cp' → ∀ q, q ≠ ((storeContract 0).abs cp.metadata).home.partition →
        ∀ I : Disk → Prop, Disk.LocalTo q I → CrashSafe I w → CrashSafe I w' := by
  intro res w' hres cp' _ q hq I hI hw
  have hfit := FixedJournal.Real.fits_persist_la hl hk ipb 0 0
  have hF := R3R.persist_files (n := 0) hq cp ipb 0 0 hl rfl hr hfit
  unfold wp at hF
  rw [hres] at hF
  exact (hF.crashSafe_iff hI).mpr fun c hc => hw c ((crashStates_idle hi c).mpr hc)

end Commonware.Proofs.Interface.Journal.Real
