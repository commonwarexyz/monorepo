import Commonware.Proofs.MetadataRealInitCrash

/-!
# The opens of `init`

```text
 open of a name, cut or failed     may add the name as an empty blob, unsettled
 crash afterwards                  the name shows no bytes, like a missing blob
```

So every crash state around an open shows, under every name, the bytes of a crash state
before the open (`old_bytes_open`). An open that returns Ok leaves the blob linked, settled,
held, with an empty log, and alone under its name (`named_of_open`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue

/-! ## One file across a crash -/

/-- File `i` of a crash state, from file `i` before the crash. `claimed` tells which names a
settled object holds. -/
def crashOne (claimed : BlobName → Bool) (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (i : Nat) (f : File) : File :=
  let n := match f.link with
    | .settled => f.name
    | .unsettled n => some n
  let keep := match n with
    | some n => !claimed n && pick n == i
    | none => false
  let drop := match n with
    | some n => bare n
    | none => false
  (f.resolve keep drop).crash (cuts i)

theorem crash_files (d : Disk) (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) :
    (d.crash cuts pick bare parts).files = d.files.mapIdx (crashOne d.claimed cuts pick bare) :=
  rfl

variable {claimed : BlobName → Bool} {cuts : Nat → Nat → Cut} {pick : BlobName → Nat}
  {bare : BlobName → Bool}

theorem resolve_name (keep drop : Bool) (f : File) :
    (f.resolve keep drop).name =
      match f.link with
      | .settled => f.name
      | .unsettled n => if keep then some n else none := by
  unfold File.resolve
  cases f.link with
  | settled => simp only; split <;> rfl
  | unsettled n => simp only; split <;> rfl

/-- The name after a crash depends on the name and the link before it. -/
theorem crashOne_name_congr (i : Nat) {f g : File} (hn : g.name = f.name) (hl : g.link = f.link) :
    (crashOne claimed cuts pick bare i g).name = (crashOne claimed cuts pick bare i f).name := by
  unfold crashOne
  simp only [File.crash_name, resolve_name, hn, hl]

/-- A file without bytes has no bytes after a crash. -/
theorem crashOne_visible_empty (i : Nat) {f : File} (hd : f.durable = #[]) (hg : f.log = []) :
    (crashOne claimed cuts pick bare i f).visible = #[] := by
  have hb : ∀ (keep drop : Bool), (f.resolve keep drop).durable = #[] ∧
      (f.resolve keep drop).log = [] := by
    intro keep drop
    unfold File.resolve
    cases f.link with
    | settled => simp only; split <;> simp [File.bare, hd, hg]
    | unsettled n => simp only; split <;> split <;> simp [File.bare, hd, hg]
  have hc : ∀ (c : Nat → Cut) (r : File), r.durable = #[] → r.log = [] →
      (r.crash c).visible = #[] := by
    intro c r h1 h2
    unfold File.crash
    split
    · simp [File.visible, h1, h2, applyLog]
    · rfl
  unfold crashOne
  exact hc _ _ (hb _ _).1 (hb _ _).2

theorem map_set_of_eq {α β : Type} (h : α → β) (l : List α) (i : Nat) {a b : α}
    (hb : l[i]? = some b) (hab : h a = h b) : (l.set i a).map h = l.map h := by
  apply List.ext_getElem?
  intro j
  simp only [List.getElem?_map, List.getElem?_set]
  by_cases hij : i = j
  · subst hij
    obtain ⟨hlt, hget⟩ := List.getElem?_eq_some_iff.mp hb
    simp [hlt, hab, hget]
  · simp [hij]

/-! ## A crash after a file was added or replaced -/

/-- Files with the same links and names give the same claimed names. -/
theorem claimed_congr {d d' : Disk}
    (h : d'.files.map (fun f => (f.link, f.name)) = d.files.map (fun f => (f.link, f.name))) :
    d'.claimed = d.claimed := by
  funext n
  have hm : ∀ l : List File, l.any (fun f => f.link == .settled && f.name == some n) =
      (l.map (fun f => (f.link, f.name))).any (fun x => x.1 == .settled && x.2 == some n) := by
    intro l
    rw [List.any_map]
    rfl
  unfold Disk.claimed
  rw [hm, hm, h]

/-- An added file without bytes whose entry is unsettled shows nothing new after a crash. -/
theorem crash_addFile_bytes (d : Disk) {g : File} (hl : g.link ≠ .settled)
    (hd : g.durable = #[]) (hg : g.log = []) (parts : List String) :
    bytesAt ((d.addFile g).crash cuts pick bare parts) =
      bytesAt (d.crash cuts pick bare parts) := by
  have hc : (d.addFile g).claimed = d.claimed := by
    funext n
    simp [Disk.claimed, Disk.addFile, List.any_append, hl]
  funext key
  rw [bytesAt_eq_showAt, bytesAt_eq_showAt, crash_files, crash_files, hc]
  simp only [Disk.addFile, List.mapIdx_append, List.map_append, List.mapIdx_cons, List.mapIdx_nil,
    List.map_cons, List.map_nil, fileView, crashOne_visible_empty _ hd hg]
  exact showAt_append_empty _ _ _

/-- Replacing a file without bytes by one with the same name and link, also without bytes,
shows nothing new after a crash. -/
theorem crash_setFile_bytes (d : Disk) {id : Nat} {f g : File} (hf : d.files[id]? = some f)
    (hn : g.name = f.name) (hl : g.link = f.link) (hfd : f.durable = #[]) (hfl : f.log = [])
    (hgd : g.durable = #[]) (hgl : g.log = []) (parts : List String) :
    bytesAt ((d.setFile id g).crash cuts pick bare parts) =
      bytesAt (d.crash cuts pick bare parts) := by
  have hc : (d.setFile id g).claimed = d.claimed :=
    claimed_congr (map_set_of_eq _ _ _ hf (by rw [hn, hl]))
  apply bytesAt_congr
  rw [crash_files, crash_files, hc]
  apply List.ext_getElem?
  intro j
  simp only [List.getElem?_map, List.getElem?_mapIdx, Disk.setFile, List.getElem?_set]
  by_cases hij : id = j
  · subst hij
    obtain ⟨hlt, -⟩ := List.getElem?_eq_some_iff.mp hf
    simp only [hlt, ite_true, hf, Option.map_some, Option.some.injEq, fileView, Prod.mk.injEq]
    exact ⟨crashOne_name_congr _ hn hl, by
      rw [crashOne_visible_empty _ hgd hgl, crashOne_visible_empty _ hfd hfl]⟩
  · simp [hij]

/-- A crash does not look at the partition list. -/
theorem crash_addPart (d : Disk) (p : String) (parts : List String) :
    (d.addPart p).crash cuts pick bare parts = d.crash cuts pick bare parts := by
  unfold Disk.addPart
  split <;> rfl

/-- A crash after an open that failed or was cut shows the bytes of the same crash before
the open. -/
theorem failOpen_crash_bytes {d : Disk} (hu : d.unfinishedEmpty) (p : String) (n : Bytes)
    (vlo vhi : Nat) (choice : Nat → Nat) (parts : List String) :
    bytesAt ((d.failOpen p n vlo vhi choice).1.crash cuts pick bare parts) =
      bytesAt (d.crash cuts pick bare parts) := by
  unfold Disk.failOpen
  simp only
  split
  · rfl
  · split
    · split
      · rfl
      · rw [crash_addPart]
      · rw [crash_addFile_bytes _ (by simp [File.fresh]) rfl rfl, crash_addPart]
      · rw [crash_addFile_bytes _ (by simp [File.fresh]) rfl rfl, crash_addPart]
    · rename_i id f hfind
      obtain ⟨hfile, -, -⟩ := Disk.find_some hfind
      split
      · rename_i hv
        split
        · rfl
        · have he := hu id f hfile (by simpa using hv)
          generalize hg : ({ f with version := some _, tentative := true } : File) = g
          have hn : g.name = f.name := by rw [← hg]
          have hl : g.link = f.link := by rw [← hg]
          have hgd : g.durable = #[] := by rw [← hg]; exact he.1
          have hgl : g.log = [] := by rw [← hg]; exact he.2.1
          exact crash_setFile_bytes d hfile hn hl he.1 he.2.1 hgd hgl parts
      · rfl

variable {w : World}

/-- Every crash state at the cut of an open shows the bytes of a crash state before it. -/
theorem old_bytes_cut_open (h : Ready w) (p : String) (n : Bytes) (vlo vhi : Nat) :
    Old bytesAt w (w.cutAt (.open p n vlo vhi)) := by
  intro d' hd'
  obtain ⟨choice, cuts, pick, bare, parts, rfl⟩ := (crashStates_cutAt h.idle _ d').mp hd'
  exact ⟨w.disk.crash cuts pick bare parts,
    (crashStates_idle h.idle _).mpr ⟨cuts, pick, bare, parts, rfl⟩,
    failOpen_crash_bytes h.wf.unfinished p n vlo vhi choice parts⟩

/-- Every crash state after an open, whatever it returned, shows the bytes of a crash state
before it. -/
theorem old_bytes_open (h : Ready w) (p : String) (n : Bytes) (vlo vhi : Nat) :
    Old bytesAt w (w.after (.open p n vlo vhi)) :=
  Old.trans (old_bytes_cut_open h p n vlo vhi) (calm_after_cut h _).old

/-! ## The disk after an open that returned Ok -/

/-- What an Ok open of `key` does to a file that is not the opened one: an unlinked object
that a crash could link under `key` is gone for good. -/
def claimFile (key : BlobName) (f : File) : File :=
  if f.name.isNone && f.link == .unsettled key then { f with link := .settled } else f

theorem claimFile_name (key : BlobName) (f : File) : (claimFile key f).name = f.name := by
  unfold claimFile; split <;> rfl

/-- A file with a name is not touched. -/
theorem claimFile_named (key : BlobName) {f : File} {k : BlobName} (h : f.name = some k) :
    claimFile key f = f := by
  simp [claimFile, h]

/-- The link is unchanged or settled. -/
theorem claimFile_link (key : BlobName) (f : File) :
    (claimFile key f).link = f.link ∨ (claimFile key f).link = .settled := by
  unfold claimFile; split
  · exact .inr rfl
  · exact .inl rfl

theorem claimFile_not_unsettled (key : BlobName) (f : File)
    (h : (claimFile key f).link = .unsettled key) : f.name ≠ none := by
  intro hn
  simp [claimFile, hn] at h
  split at h
  · cases h
  · rename_i hne
    exact hne h

theorem claim_getElem? (d : Disk) (key : BlobName) (j : Nat) :
    (d.claim key).files[j]? = (d.files[j]?).map (claimFile key) := by
  show (d.files.map _)[j]? = _
  rw [List.getElem?_map]
  rfl

theorem claim_length (d : Disk) (key : BlobName) :
    (d.claim key).files.length = d.files.length := by
  show (d.files.map _).length = _
  rw [List.length_map]

theorem addPart_files (d : Disk) (p : String) : (d.addPart p).files = d.files := by
  unfold Disk.addPart; split <;> rfl

/-- The disk after an Ok open: the opened file is new or was linked under the name, and every
other file is the file before, claimed. -/
theorem open_ok_shape {d d' : Disk} {p : String} {n : Bytes} {vlo vhi mark used : Nat}
    {choice : Nat → Nat} {b : Blob} {size v : Nat}
    (h : d.complete (.open p n vlo vhi) mark none [] choice =
      (.opened (.Ok (b, size, v)), d', used)) :
    (∀ j f, d.files[j]? = some f → f.name ≠ some ⟨p, n⟩ → j ≠ b.id) ∧
      ∀ j, j ≠ b.id → d'.files[j]? = (d.files[j]?).map (claimFile ⟨p, n⟩) := by
  simp only [Disk.complete, Disk.completeOpen] at h
  split at h
  · cases h
  · split at h
    · split at h
      · cases h
      · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
        obtain ⟨⟨rfl, -, -⟩, rfl, -⟩ := h
        refine ⟨fun j f hf _ => ?_, fun j hj => ?_⟩
        · have := (List.getElem?_eq_some_iff.mp hf).1
          simp only [ne_eq]; omega
        · simp only [Disk.addFile, addPart_files]
          have hj' : j ≠ d.files.length := hj
          by_cases hlt : j < d.files.length
          · rw [List.getElem?_append_left (by rw [claim_length]; exact hlt), claim_getElem?]
          · have h1 : d.files[j]? = none := List.getElem?_eq_none_iff.mpr (by omega)
            rw [h1, List.getElem?_eq_none_iff.mpr (by
              rw [List.length_append, claim_length]; simp; omega)]
            rfl
    · rename_i id f hfind
      obtain ⟨hfile, hname, -⟩ := Disk.find_some hfind
      have hid : ∀ j g, d.files[j]? = some g → g.name ≠ some ⟨p, n⟩ → j ≠ id := by
        intro j g hg hne hj
        subst hj
        rw [hfile] at hg
        cases hg
        exact hne hname
      have hother : ∀ (g : File) (j : Nat), j ≠ id →
          ((d.claim ⟨p, n⟩).setFile id g).files[j]? =
            (d.files[j]?).map (claimFile ⟨p, n⟩) := by
        intro g j hj
        rw [setFile_other _ hj, claim_getElem?]
      split at h
      · split at h
        · cases h
        · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
          obtain ⟨⟨rfl, -, -⟩, rfl, -⟩ := h
          refine ⟨hid, fun j hj => ?_⟩
          rw [setFile_other _ hj, addPart_files, claim_getElem?]
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · simp only [Prod.mk.injEq, Reply.opened.injEq, core.result.Result.Ok.injEq] at h
              obtain ⟨⟨rfl, -, -⟩, rfl, -⟩ := h
              exact ⟨hid, fun j hj => hother _ j hj⟩

/-- The file an Ok open of the blob of copy `i` returns is that blob: linked, settled, alone
under its name, held, with nothing logged. -/
theorem named_of_open {d d' : Disk} (hwf : d.WellFormed) {part : String} {i : Nat}
    {vlo vhi mark used : Nat} {choice : Nat → Nat} {b : Blob} {size v : Nat}
    (h : d.complete (.open part (nameOf i) vlo vhi) mark none [] choice =
      (.opened (.Ok (b, size, v)), d', used)) :
    ∃ g, Named d' part i b.id g ∧ g.lease = .held ∧ g.log = [] ∧ g.durable.size = size := by
  obtain ⟨-, -, g, hg, hn, hlog, hsz, -, -, -, hlink, htent, hlease⟩ := complete_open_ok h
  have hwf' : d'.WellFormed := by
    have := hwf.complete (.open part (nameOf i) vlo vhi) mark none [] choice
    rwa [h] at this
  refine ⟨g, ⟨hg, hn, hlink, htent, ?_⟩, hlease, hlog, hsz⟩
  intro j f hj hf
  rw [(open_ok_shape h).2 j hj] at hf
  cases hd : d.files[j]? with
  | none => simp [hd] at hf
  | some f0 =>
    simp only [hd, Option.map_some, Option.some.injEq] at hf
    subst hf
    have hname : (claimFile ⟨part, nameOf i⟩ f0).name ≠ some ⟨part, nameOf i⟩ := by
      intro hk
      have hf' : d'.files[j]? = some (claimFile ⟨part, nameOf i⟩ f0) := by
        rw [(open_ok_shape h).2 j hj, hd]; rfl
      exact hj (hwf'.names j b.id _ g _ hf' hg hk hn)
    refine ⟨hname, fun hl => ?_⟩
    have hnn := claimFile_not_unsettled _ _ hl
    have hl0 : f0.link = .unsettled ⟨part, nameOf i⟩ := by
      rcases claimFile_link ⟨part, nameOf i⟩ f0 with h1 | h1
      · rw [← h1]; exact hl
      · rw [h1] at hl; cases hl
    rcases hwf.links j f0 _ hd hl0 with h1 | h1
    · exact hnn h1
    · exact hname (by rw [claimFile_name]; exact h1)

/-- An Ok open of another name keeps the blob of copy `i` as it is. -/
theorem Named.open_other {d d' : Disk} {part : String} {i id : Nat} {f : File}
    (hN : Named d part i id f) {p : String} {n : Bytes} {vlo vhi mark used : Nat}
    {choice : Nat → Nat} {b : Blob} {size v : Nat}
    (h : d.complete (.open p n vlo vhi) mark none [] choice =
      (.opened (.Ok (b, size, v)), d', used))
    (hne : (⟨p, n⟩ : BlobName) ≠ ⟨part, nameOf i⟩) : Named d' part i id f := by
  obtain ⟨hid, hsh⟩ := open_ok_shape h
  obtain ⟨-, -, g, hg, hgn, -, -, -, -, -, hglink, -, -⟩ := complete_open_ok h
  have hidb : id ≠ b.id := hid id f hN.file (by
    rw [hN.name]; intro hk; exact hne (Option.some.inj hk).symm)
  refine ⟨?_, hN.name, hN.link, hN.tentative, ?_⟩
  · rw [hsh id hidb, hN.file]
    exact congrArg some (claimFile_named _ hN.name)
  · intro j f' hj hf'
    by_cases hjb : j = b.id
    · subst hjb
      rw [hg] at hf'
      cases hf'
      exact ⟨by rw [hgn]; intro hk; exact hne (Option.some.inj hk), by
        rw [hglink]; exact fun hk => nomatch hk⟩
    · rw [hsh j hjb] at hf'
      cases hd : d.files[j]? with
      | none => simp [hd] at hf'
      | some f0 =>
        simp only [hd, Option.map_some, Option.some.injEq] at hf'
        subst hf'
        obtain ⟨h1, h2⟩ := hN.alone j f0 hj hd
        refine ⟨by rw [claimFile_name]; exact h1, ?_⟩
        rcases claimFile_link ⟨p, n⟩ f0 with hk | hk
        · rw [hk]; exact h2
        · rw [hk]; exact fun hk => nomatch hk

end Commonware.Proofs.Metadata.Real
