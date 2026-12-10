import Commonware.Proofs.MetadataRealInitHealthy

/-!
# Blob versions along the runs of the generated Metadata

`Storage::open` opens only a blob of the default version 0, so `init` of a disk returns Ok on a
healthy run only when its blobs under the names of the store have that version or none
(`DefaultVersions`, `Interface/MetadataSpec.lean`). No call of the store makes a blob of another
version: `init` opens with the default version range, and no other request changes a version.
So a world all of whose crash states hold blobs of the default version keeps that in every
world `init` and `sync` pass through, on every run (`init_versions`, `sync_versions`).

```text
 request in flight        a crash state of the world with it in flight
 write, resize            the crash of the disk with a longer log: the names and versions of
                          the crash of the disk
 open, versions [0, 0]    as the crash of the disk, and a new blob of version 0 or none, or
                          version 0 on a blob without one
 read, close, sync        no crash state of its own
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Interface.Metadata (DefaultVersions blobNames)
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

/-! ## What a crash makes of names and versions -/

/-- A version that an open of the default range accepts: 0, or none yet. -/
def DefaultVer (v : Option Nat) : Prop := v = none ∨ v = some 0

/-- The fields of a file that a crash reads to name it and give it a version. -/
def crashShape (f : File) : Option BlobName × Link × Bool × Option Nat :=
  (f.name, f.link, f.tentative, f.version)

/-- A crash leaves a file a version only when it keeps a name for it. -/
theorem crash_version' (c : Nat → Cut) (f : File) :
    (f.crash c).version = if f.name.isSome then f.version else none := by
  unfold File.crash; split <;> simp_all [File.tombstone]

theorem resolve_version (k b : Bool) (f : File) :
    (f.resolve k b).version = if f.tentative && b then none else f.version := by
  cases hl : f.link <;> cases k <;> cases b <;> cases ht : f.tentative <;>
    simp [File.resolve, hl, ht, File.bare]

/-- The version after a crash depends on the crash shape of the file before it. -/
theorem crashOne_version_congr {claimed : BlobName → Bool} {cuts : Nat → Nat → Cut}
    {pick : BlobName → Nat} {bare : BlobName → Bool} (i : Nat) {f g : File}
    (h : crashShape g = crashShape f) :
    (crashOne claimed cuts pick bare i g).version =
      (crashOne claimed cuts pick bare i f).version := by
  simp only [crashShape, Prod.mk.injEq] at h
  obtain ⟨hn, hl, ht, hv⟩ := h
  unfold crashOne
  simp only [crash_version', resolve_name, resolve_version, hn, hl, ht, hv]

/-- A crash of a file of a default version leaves a default version. -/
theorem crash_resolve_default {f : File} (h : DefaultVer f.version) (k b : Bool)
    (c : Nat → Cut) : DefaultVer ((f.resolve k b).crash c).version := by
  rw [crash_version', resolve_version]
  unfold DefaultVer at h ⊢
  by_cases h1 : (f.resolve k b).name.isSome = true <;>
    by_cases h2 : (f.tentative && b) = true <;> simp [h1, h2] <;> exact h

theorem crashOne_default {claimed : BlobName → Bool} {cuts : Nat → Nat → Cut}
    {pick : BlobName → Nat} {bare : BlobName → Bool} (i : Nat) {f : File}
    (h : DefaultVer f.version) : DefaultVer (crashOne claimed cuts pick bare i f).version := by
  unfold crashOne
  exact crash_resolve_default h _ _ _

/--
A crash of `D'` keeps the default versions of the same crash of `D` when each file of `D'` has the
crash shape of the file of `D` at its index, or a default version, and the two disks claim the
same names.
-/
theorem crash_dv {part : String} {D D' : Disk} (hcl : ∀ n, D'.claimed n = D.claimed n)
    (hfile : ∀ i (hi : i < D'.files.length),
      (∃ hi' : i < D.files.length, crashShape D'.files[i] = crashShape D.files[i]) ∨
        DefaultVer D'.files[i].version)
    {cuts : Nat → Nat → Cut} {pick : BlobName → Nat} {bare : BlobName → Bool}
    {parts : List String} (h : DefaultVersions part (D.crash cuts pick bare parts)) :
    DefaultVersions part (D'.crash cuts pick bare parts) := by
  intro n hn f' hf' hname
  rw [crash_files] at hf'
  obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp hf'
  rw [List.length_mapIdx] at hi
  rw [List.getElem_mapIdx] at hname ⊢
  have hcl' : D'.claimed = D.claimed := funext hcl
  simp only [hcl'] at hname ⊢
  rcases hfile i hi with ⟨hi', hsh⟩ | hdef
  · have hsh' := hsh
    simp only [crashShape, Prod.mk.injEq] at hsh'
    have he1 := crashOne_name_congr (claimed := D.claimed) (cuts := cuts) (pick := pick)
      (bare := bare) i hsh'.1 hsh'.2.1
    have he2 := crashOne_version_congr (claimed := D.claimed) (cuts := cuts) (pick := pick)
      (bare := bare) i hsh
    have hmem : crashOne D.claimed cuts pick bare i D.files[i] ∈
        (D.crash cuts pick bare parts).files := by
      rw [crash_files]
      exact List.mem_iff_getElem.mpr ⟨i, by simpa using hi', by rw [List.getElem_mapIdx]⟩
    rw [he2]
    exact h n hn _ hmem (he1.symm.trans hname)
  · exact crashOne_default i hdef

/-! ## The requests of the store -/

section requests

variable {part : String} {D : Disk} {cuts : Nat → Nat → Cut} {pick : BlobName → Nat}
  {bare : BlobName → Bool} {parts : List String}

/-- The link and the name of each file: what `Disk.claimed` reads. -/
theorem claimed_eq_of {D D' : Disk}
    (h : D'.files.map (fun f => (f.link, f.name)) = D.files.map (fun f => (f.link, f.name)))
    (n : BlobName) : D'.claimed n = D.claimed n := by
  have e : ∀ E : Disk, E.claimed n = (E.files.map (fun f => (f.link, f.name))).any
      (fun x => x.1 == .settled && x.2 == some n) := fun E => by
    rw [List.any_map]; rfl
  rw [e D', e D, h]

/-- A file replaced by one of the same link and name, and of the same crash shape or a default
version, keeps the default versions of a crash. -/
theorem dv_crash_setFile {id : Nat} {f g : File} (hf : D.files[id]? = some f)
    (hl : g.link = f.link) (hn : g.name = f.name)
    (hg : crashShape g = crashShape f ∨ DefaultVer g.version)
    (h : DefaultVersions part (D.crash cuts pick bare parts)) :
    DefaultVersions part ((D.setFile id g).crash cuts pick bare parts) := by
  obtain ⟨hid, hfe⟩ := List.getElem?_eq_some_iff.mp hf
  refine crash_dv (fun n => claimed_eq_of ?_ n) (fun i hi => ?_) h
  · simp only [Disk.setFile, List.map_set, hl, hn]
    have he : (f.link, f.name) = (D.files.map (fun f => (f.link, f.name)))[id]'(by simpa using hid) :=
      by simp [hfe]
    rw [he]
    exact List.set_getElem_self _
  · have hi2 : i < D.files.length := by simpa [Disk.setFile] using hi
    by_cases hi' : i = id
    · subst hi'
      simp only [Disk.setFile, List.getElem_set_self]
      rcases hg with hg | hg
      · exact .inl ⟨hi2, by rw [hg, hfe]⟩
      · exact .inr hg
    · refine .inl ⟨hi2, ?_⟩
      simp only [Disk.setFile]
      rw [List.getElem_set_ne (Ne.symm hi')]

/-- A longer log keeps the default versions of a crash. -/
theorem dv_crash_logMuts {id : Nat} {ms : List Mutation}
    (h : DefaultVersions part (D.crash cuts pick bare parts)) :
    DefaultVersions part ((D.logMuts id ms).crash cuts pick bare parts) := by
  unfold Disk.logMuts
  split
  · rename_i f hf
    exact dv_crash_setFile hf rfl rfl (.inl rfl) h
  · exact h

/-- A partition directory changes no file, so no crash. -/
theorem dv_crash_addPart {p : String} (h : DefaultVersions part (D.crash cuts pick bare parts)) :
    DefaultVersions part ((D.addPart p).crash cuts pick bare parts) := by
  rw [crash_addPart]; exact h

/-- A new file that holds no name for sure and has a default version keeps the default versions
of a crash. -/
theorem dv_crash_addFile {g : File} (hl : g.link ≠ .settled) (hg : DefaultVer g.version)
    (h : DefaultVersions part (D.crash cuts pick bare parts)) :
    DefaultVersions part ((D.addFile g).crash cuts pick bare parts) := by
  refine crash_dv (fun n => ?_) (fun i hi => ?_) h
  · simp only [Disk.claimed, Disk.addFile, List.any_append, List.any_cons, List.any_nil,
      Bool.or_false]
    have : (g.link == .settled) = false := by
      cases hgl : g.link with
      | settled => exact absurd hgl hl
      | unsettled _ => rfl
    simp [this]
  · simp only [Disk.addFile, List.length_append, List.length_singleton] at hi
    by_cases hi' : i < D.files.length
    · refine .inl ⟨hi', ?_⟩
      simp only [Disk.addFile, List.getElem_append_left hi']
    · have hie : i = D.files.length := by omega
      subst hie
      refine .inr ?_
      simp only [Disk.addFile, List.getElem_append_right (Nat.le_refl _), Nat.sub_self,
        List.getElem_cons_zero]
      exact hg

/-- A resize in flight keeps the default versions of a crash. -/
theorem dv_interrupt_resize {id len : Nat} {c : Nat → Nat}
    (h : DefaultVersions part (D.crash cuts pick bare parts)) :
    DefaultVersions part ((D.interrupt (.resize id len) c).crash cuts pick bare parts) := by
  simp only [Disk.interrupt]
  split
  · exact h
  · split
    · exact dv_crash_logMuts h
    · exact h

/-- An open of the default version range in flight keeps the default versions of a crash. -/
theorem dv_interrupt_open {p : String} {n : Bytes} {c : Nat → Nat}
    (h : DefaultVersions part (D.crash cuts pick bare parts)) :
    DefaultVersions part ((D.interrupt (.open p n 0 0) c).crash cuts pick bare parts) := by
  simp only [Disk.interrupt, Disk.failOpen]
  split
  · exact h
  · split
    · split
      · exact h
      · exact dv_crash_addPart h
      · exact dv_crash_addFile (fun h => nomatch h) (.inl rfl) (dv_crash_addPart h)
      · exact dv_crash_addFile (fun h => nomatch h) (.inr (by simp [File.fresh, Nat.mod_one]))
          (dv_crash_addPart h)
    · rename_i id f hfind
      obtain ⟨hf, -, -⟩ := Disk.find_some hfind
      split
      · split
        · exact h
        · exact dv_crash_setFile hf rfl rfl (.inr (.inr (by simp [Nat.mod_one]))) h
      · exact h

end requests

/-! ## Worlds -/

/-- The world right after the issue of a request on an idle world keeps the default versions of
its crash states when the request in flight keeps them in every crash. -/
theorem dv_cut {part : String} {w : World} (hi : w.pending = [])
    (hs : CrashSafe (DefaultVersions part) w) (req : Request)
    (hreq : ∀ c cuts pick bare parts,
      DefaultVersions part (w.disk.crash cuts pick bare parts) →
      DefaultVersions part ((w.disk.interrupt req c).crash cuts pick bare parts)) :
    CrashSafe (DefaultVersions part) (w.cutAt req) := by
  intro d hd
  obtain ⟨c, cuts, pick, bare, parts, rfl⟩ := (crashStates_cutAt hi req d).mp hd
  exact hreq c cuts pick bare parts
    (hs _ ((crashStates_idle hi _).mpr ⟨cuts, pick, bare, parts, rfl⟩))

/-- The requests of `init` keep the default versions of every crash state. -/
theorem InitSteps.versions (part : String) (w0 : World) :
    InitSteps (SafeAt (DefaultVersions part)) part w0 where
  open_ s i w _ hr _ hs := Storage.always_open hs fun _ _ hx =>
    (safeAt_issue_idle_iff hr.idle hx).mpr
      (safeAt_cutAt hs ⟨fun _ h => nomatch h⟩
        (dv_cut hr.idle hs.2 _ fun _ _ _ _ _ h => dv_interrupt_open h))
  read b off len _ _ _ hs := b.always_read_at off len hs
  close b _ _ _ hs := b.always_close hs
  sync b _ _ _ _ hs := b.always_sync hs
  reset i j b bj bytes bytesj w hr hO hi hj hi2 hj2 hij himg hs := by
    obtain ⟨f, hf, -, -⟩ := hi.handle
    have hiss : Issuable w (.resize b.id 0) := Runtime.issuable_resize (by rw [hf]; rfl) _
    exact Blob.always_resize.mpr ⟨hs, fun _ _ hx => (safeAt_issue_idle_iff hr.idle hx).mpr
      (safeAt_cutAt hs hiss (dv_cut hr.idle hs.2 _ fun _ _ _ _ _ h => dv_interrupt_resize h))⟩
  fresh fp w w' _ h hs := Buf.safeAt_staysStable fp _ w w' h hs

/--
`Metadata::init` keeps blobs of the default version under the names of the store: from a world
all of whose crash states have them, every world the run passes through has them too, on every
run. Premises: `Openable`, and `SafeAt (DefaultVersions part)` of the world before.
-/
theorem init_versions (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : Openable cfg.partition w) (hs : SafeAt (DefaultVersions cfg.partition) w) :
    (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg).Always
      (SafeAt (DefaultVersions cfg.partition)) w :=
  (init_v ctx cfg w ho (InitSteps.versions cfg.partition w) hs).2

/-- The post of a sync that asks nothing. -/
def anyPost : Post (core.result.Result Store MError) where
  ok _ _ := True
  crash _ := True

/--
`Metadata::sync` keeps blobs of the default version: from a live handle whose world has them in
every crash state, every world the run passes through has them too, on every run. Premises: as
`sync_idle`, a tame world, and the default versions in every crash state of the world before.
-/
theorem sync_versions
    (part : String) (s : Store) (w : World) (hl : LiveIdle s w)
    (hroom : 0 < (absOf s).headroom) (hsm : Small s._0) (ht : Tame w)
    (hs : CrashSafe (DefaultVersions part) w) :
    (Metadata.sync.closure_0 s).Always (SafeAt (DefaultVersions part)) w := by
  refine (sync_idle_v (Q := anyPost) (J := DefaultVersions part) s w hl hroom hsm
    ⟨fun _ => trivial, fun _ _ _ _ => trivial, fun _ _ _ _ => trivial, fun _ _ => trivial⟩
    ht fun v _ hc d hd => ?_).2
  obtain ⟨l, -, cuts, pick, bare, parts, rfl⟩ := hc d hd
  exact dv_crash_logMuts (hs _ ((crashStates_idle hl.idle _).mpr ⟨cuts, pick, bare, parts, rfl⟩))

end Commonware.Proofs.Metadata.Real

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real
open Commonware.Proofs.Metadata.Real.Healthy (OpenableName init_wph init_mismatch_h errRes
  init_letters255_refused)
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

/-- Each name of copy `i < 2` is a name of `blobNames`. -/
theorem nameOf_mem {i : Nat} (hi : i < 2) : nameOf i ∈ blobNames := by
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;> decide

/-- In a new run every blob has no handle, so a disk whose blobs have the default version opens
under both names. -/
theorem openable_reboot {part : String} {d : Disk} (h : DefaultVersions part d) (τ : Nat → Nat)
    {i : Nat} (hi : i < 2) : OpenableName (reboot d τ).disk ⟨part, nameOf i⟩ := by
  intro f hf hfn
  have hf' : f ∈ d.files.map (fun f => { f with lease := .absent }) := hf
  obtain ⟨f0, hf0, rfl⟩ := List.mem_map.mp hf'
  exact ⟨h _ (nameOf_mem hi) f0 hf0 hfn, fun h => nomatch h⟩

/--
`Metadata::init` in a new run on a crash state that reopens and whose blobs have the default
version returns Ok on every healthy run. The clause `init_ok` of `Spec` at the generated store.

Premises: `w` is tame, `d` is a crash state of `w` that reopens (`opensC`), every blob of `d`
under the two names has version 0 or none (`DefaultVersions`), a valid partition name.
- Ok: on every healthy run (`okPost`).
- Err, crash, divergence: never on a healthy run.
- panic: allowed here (`init_clause` excludes it).
-/
theorem init_ok_clause (ctx : Storage) (cfg : Config Unit) (w : World) (d : Disk)
    (τ : Nat → Nat) (ht : Tame w) (hd : crashStates w d) (ho : opensC cfg d)
    (hdv : DefaultVersions cfg.partition d) (hv : validPartition cfg.partition = true)
    (hp : cfg.partition.utf8ByteSize ≤ 255) :
    wp (call ((realOps Storage U64 V64 Unit).init ctx cfg))
      (okPost (M.Healthy (call ((realOps Storage U64 V64 Unit).init ctx cfg)) (reboot d τ)))
      (reboot d τ) := by
  obtain ⟨hwf, hcr⟩ := reboot_clause cfg w d τ ht hd ho
  refine okPost_of_wph (init_clause ctx cfg (reboot d τ) rfl (World.fresh_reboot d τ) hwf
    fun d' hd' => (hcr d' hd').1).1 id ?_
  show wph (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) _ _
  exact init_wph ctx cfg ⟨rfl, World.fresh_reboot d τ, hwf⟩ hv hp
    (fun i hi => openable_reboot hdv τ hi) (fun d' hd' => (hcr d' hd').1)

/-! ## Without the versions -/

/-- A blob "left" of version 1 and no byte, in partition "p": what `Storage::open_versioned` of
the range `1..=1` leaves for the name of copy 0. -/
def foreignFile : File :=
  { name := some ⟨"p", nameOf 0⟩, version := some 1, durable := #[], log := [], base := 0,
    link := .settled, tentative := false, lease := .absent }

/-- The configuration of partition "p". -/
def foreignCfg : Config Unit := ⟨"p", ()⟩

/-- The disk of the blob `foreignFile` alone. -/
def foreignDisk : Disk := ⟨[foreignFile], ["p"]⟩

theorem foreignDisk_wf : foreignDisk.WellFormed where
  names := by
    intro i j f g n hi hj _ _
    rcases i with _ | i <;> rcases j with _ | j <;> simp_all [foreignDisk]
  links := by
    intro id f k hf hl
    rcases id with _ | id <;> simp [foreignDisk] at hf
    subst hf
    simp [foreignFile] at hl
  unfinished := by
    intro i f hf hv
    rcases i with _ | i <;> simp [foreignDisk] at hf
    subst hf
    simp [foreignFile] at hv

theorem foreignDisk_reboot : foreignDisk.reboot = foreignDisk := rfl

theorem foreignDisk_crash : foreignDisk.crashed foreignDisk :=
  ⟨fun _ _ => Cut.all, fun _ => 0, fun _ => false, ["p"], by decide⟩

/--
`init_ok` without `DefaultVersions` is false at the generated store: on the crash state
`foreignDisk` of a tame world, which reopens (both copies show no byte), `Metadata::init`
returns `BlobVersionMismatch` on every healthy run, since its blob "left" has version 1.
-/
theorem init_ok_needs_versions : ¬ ∀ (ctx : Storage) (cfg : Config Unit) (w : World) (d : Disk)
    (τ : Nat → Nat), Tame w → crashStates w d → opensC cfg d →
    validPartition cfg.partition = true → cfg.partition.utf8ByteSize ≤ 255 →
    wp (call ((realOps Storage U64 V64 Unit).init ctx cfg))
      (okPost (M.Healthy (call ((realOps Storage U64 V64 Unit).init ctx cfg)) (reboot d τ)))
      (reboot d τ) := by
  intro h
  have ht : Tame (reboot foreignDisk fun _ => 0) := Tame.of_pending_nil foreignDisk_wf rfl
  have hd : crashStates (reboot foreignDisk fun _ => 0) foreignDisk :=
    (crashStates_idle rfl _).mpr foreignDisk_crash
  have ho : opensC foreignCfg foreignDisk := by
    unfold opensC Opens InitRoom
    decide
  have hv : validPartition foreignCfg.partition = true := by simp [foreignCfg, validPartition]
  have hp : foreignCfg.partition.utf8ByteSize ≤ 255 := by
    first | decide | simp [foreignCfg] | rfl
  obtain ⟨τ, hh⟩ := M.healthy_exists (call ((realOps Storage U64 V64 Unit).init ⟨⟩ foreignCfg))
    (reboot foreignDisk fun _ => 0)
  have hh' : M.Healthy (call ((realOps Storage U64 V64 Unit).init ⟨⟩ foreignCfg))
      (reboot foreignDisk τ) := hh
  have hok := h ⟨⟩ foreignCfg (reboot foreignDisk fun _ => 0) foreignDisk τ ht hd ho hv hp
  have hfind : (reboot foreignDisk τ).disk.find ⟨foreignCfg.partition, nameOf 0⟩ =
      some (0, foreignFile) := by
    show foreignDisk.find ⟨foreignCfg.partition, nameOf 0⟩ = some (0, foreignFile)
    decide
  have herr : wph (call ((realOps Storage U64 V64 Unit).init ⟨⟩ foreignCfg)) errRes
      (reboot foreignDisk τ) :=
    init_mismatch_h ⟨⟩ foreignCfg ⟨rfl, World.fresh_reboot _ τ, foreignDisk_wf⟩ hv hp hfind
      (v := 1) rfl (by decide)
  have he := herr hh'
  unfold wp at hok he
  cases hm : (call ((realOps Storage U64 V64 Unit).init ⟨⟩ foreignCfg)).result
    (reboot foreignDisk τ) with
  | ok r w' =>
    rw [hm] at hok he
    obtain ⟨e, rfl⟩ := he
    obtain ⟨t, ht'⟩ := hok hh'
    cases ht'
  | panic => rw [hm] at he; exact he
  | ub => rw [hm] at he; exact he
  | crash w' => rw [hm] at he; exact he
  | div => rw [hm] at he; exact he

/--
`init_empty` without the name premise is false at the generated store, whatever `Rep` stands
for: in a new run on a storage with no blob, `Metadata::init` with the valid partition name of
256 bytes `letters 255` returns an error on every healthy run ("A partition name can have at
most 255 bytes", `Storage`), where the clause asks for Ok (`init_letters255_refused`).
-/
theorem init_empty_needs_names (Rep : View U64 V64 Unit → Store → World → Prop) :
    ¬ ∀ (ctx : Storage) (cfg : Config Unit) (τ : Nat → Nat), validPartition cfg.partition = true →
      wp (call ((realOps Storage U64 V64 Unit).init ctx cfg))
        (initEmptyPost Rep cfg
          (M.Healthy (call ((realOps Storage U64 V64 Unit).init ctx cfg)) (reboot .empty τ)))
        (reboot .empty τ) := by
  intro h
  let cfg : Config Unit := { partition := letters 255, codec_config := () }
  obtain ⟨τ, hh⟩ := M.healthy_exists (call ((realOps Storage U64 V64 Unit).init ⟨⟩ cfg))
    (reboot .empty fun _ => 0)
  have hh' : M.Healthy (call ((realOps Storage U64 V64 Unit).init ⟨⟩ cfg)) (reboot .empty τ) :=
    hh
  have hok := h ⟨⟩ cfg τ (letters_valid 255)
  have herr : wph (call ((realOps Storage U64 V64 Unit).init ⟨⟩ cfg)) errRes (reboot .empty τ) :=
    init_letters255_refused ⟨⟩ ⟨rfl, World.fresh_reboot _ τ, Disk.WellFormed.empty.reboot⟩
  have he := herr hh'
  unfold wp at hok he
  cases hm : (call ((realOps Storage U64 V64 Unit).init ⟨⟩ cfg)).result (reboot .empty τ) with
  | ok r w' =>
    rw [hm] at hok he
    obtain ⟨e, rfl⟩ := he
    exact hok hh'
  | panic => rw [hm] at he; exact he
  | ub => rw [hm] at he; exact he
  | crash w' => rw [hm] at he; exact he
  | div => rw [hm] at he; exact he


/-! ## The versions along the runs of the store -/

/-- The generated `init` in a new run on a storage with no blob holds blobs of the default
version in every crash state of every world it passes through: every blob is made by its own
opens. The clause `init_empty_versions` of `Spec`. -/
theorem init_empty_always (ctx : Storage) (cfg : Config Unit) (τ : Nat → Nat) :
    (call ((realOps Storage U64 V64 Unit).init ctx cfg)).Always
      (SafeAt (DefaultVersions cfg.partition)) (reboot .empty τ) := by
  have ho : Openable cfg.partition (reboot .empty τ) :=
    ⟨rfl, World.fresh_reboot .empty τ, by exact Disk.WellFormed.empty,
      fun d hd i hi2 => Nat.lt_trans
        ((opens_of_nil (files_of_reboot_empty hd)).2 i hi2).1 (by decide),
      fun d hd i hi2 => ((opens_of_nil (files_of_reboot_empty hd)).2 i hi2).2⟩
  have hs0 : SafeAt (DefaultVersions cfg.partition) (reboot .empty τ) :=
    ⟨Tame.of_pending_nil (by exact Disk.WellFormed.empty) rfl, fun d hd _ _ f hf _ => by
      rw [files_of_reboot_empty hd] at hf; cases hf⟩
  show (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg).Always _ _
  exact init_versions ctx cfg _ ho hs0

/-- The world that the generated `init` returns on a storage with no blob holds blobs of the
default version in every crash state: every blob it holds was made by its own opens. -/
theorem init_empty_versions (ctx : Storage) (cfg : Config Unit) (τ : Nat → Nat) {s : Store}
    {w : World}
    (h : (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg).result (reboot .empty τ) =
      .ok (.Ok s) w) :
    SafeAt (DefaultVersions cfg.partition) w :=
  (init_empty_always ctx cfg τ).result_ok h

/-- The generated `init` on an idle world whose crash states reopen and hold blobs of the default
version keeps them in every world it passes through. The clause `init_versions` of `Spec`. -/
theorem init_versions_clause (ctx : Storage) (cfg : Config Unit) (w : World)
    (hi : w.pending = []) (hf : w.Fresh) (hwf : w.disk.WellFormed) (hs : CrashSafe (opensC cfg) w)
    (hdv : SafeAt (DefaultVersions cfg.partition) w) :
    (call ((realOps Storage U64 V64 Unit).init ctx cfg)).Always
      (SafeAt (DefaultVersions cfg.partition)) w := by
  show (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg).Always _ _
  exact init_versions ctx cfg w ⟨hi, hf, hwf,
    fun d hd i hi2 => Nat.lt_trans ((hs d hd).2 i hi2).1 (by decide),
    fun d hd i hi2 => ((hs d hd).2 i hi2).2⟩ hdv

/-- The generated `sync` keeps blobs of the default version in every partition. The clause
`sync_versions` of `Spec`. -/
theorem sync_versions_clause
    (a : View U64 V64 Unit) (s : Store) (w : World) (part : String)
    (h : RealRep a s w) (hf : Fits240 a.map) (hr : 0 < a.room)
    (hs : SafeAt (DefaultVersions part) w) :
    (call ((realOps Storage U64 V64 Unit).sync s)).Always (SafeAt (DefaultVersions part)) w := by
  show (Metadata.sync.closure_0 s).Always _ w
  exact sync_versions part s w h.1 (by have := h.2.2.2.1; omega)
    (small_of_fits h.1.valid (h.2.1 ▸ hf)) h.2.2.2.2.1 hs.2

/-- The visited worlds of a computation whose `wpv` facts are those of another one, from a
`wp` fact and the visited worlds of the other one. -/
theorem always_of_wpv_iff {α : Type} {m m' : M α} {V : World → Prop} {Q : Post α} {w : World}
    (he : wpv V m Q w ↔ wpv V m' Q w) (hw : wp m' Q w) (hA : m'.Always V w) : m.Always V w :=
  (he.mpr ⟨hw, hA⟩).2

/-- The generated `put_sync` keeps blobs of the default version: it runs as `sync` on the
handle after `put`. The clause `put_sync_versions` of `Spec`. -/
theorem put_sync_versions_clause
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (v : V64) (part : String) (h : RealRep a s w) (hf : Fits240 (setKey a.map k (some v)))
    (hr : 0 < a.room) (hs : SafeAt (DefaultVersions part) w) :
    (call ((realOps Storage U64 V64 Unit).put_sync s k v)).Always
      (SafeAt (DefaultVersions part)) w := by
  have h1 := rep_putS a s w k v h
  have hw := (sync_clause (a.step (.put k v)) (putS s k v) w h1 hf hr).1
  have hA := sync_versions_clause (a.step (.put k v)) (putS s k v) w part h1 hf hr hs
  show (commonware_storage.metadata.storage.Metadata.put_sync.closure_0 s k v).Always _ w
  exact always_of_wpv_iff (put_sync_wpv s k v h.1.valid) hw hA

/-- The generated `upsert_sync` keeps blobs of the default version: it runs as `sync` on the
handle after the upsert. The clause `upsert_sync_versions` of `Spec`. -/
theorem upsert_sync_versions_clause
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (g : V64 → V64) (d : M Unit) (part : String) (h : RealRep a s w)
    (hf : Fits240 (setKey a.map k (some (g ((a.map k).getD ⟨0⟩))))) (hr : 0 < a.room)
    (hs : SafeAt (DefaultVersions part) w) :
    (call ((realOps Storage U64 V64 Unit).upsert_sync s k ⟨fun x => pure ((), g x), d⟩)).Always
      (SafeAt (DefaultVersions part)) w := by
  have hm : stagedOf s._0 = a.map := h.2.1
  have h1 := rep_putS a s w k (g ((a.map k).getD ⟨0⟩)) h
  have hw := (sync_clause _ _ w h1 hf hr).1
  have hA := sync_versions_clause _ _ w part h1 hf hr hs
  show (commonware_storage.metadata.storage.Metadata.upsert_sync.closure_0 s k _).Always _ w
  rw [← hm] at hw hA
  exact always_of_wpv_iff (upsert_sync_wpv s k g d h.1.valid) hw hA

/-- A sync from a handle of the generated store whose world holds blobs of the default version
returns to a world that does, on every run. -/
theorem sync_versions_rep
    {a : View U64 V64 Unit} {s s' : Store} {w w' : World}
    (h : RealRep a s w) (hf : Fits240 a.map) (hr : 0 < a.room)
    (hs : CrashSafe (DefaultVersions a.cfg.partition) w)
    (hrun : (Metadata.sync.closure_0 s).result w = .ok (.Ok s') w') :
    SafeAt (DefaultVersions a.cfg.partition) w' :=
  (sync_versions a.cfg.partition s w h.1 (by have := h.2.2.2.1; omega)
    (small_of_fits h.1.valid (h.2.1 ▸ hf)) h.2.2.2.2.1 hs).result_ok hrun

end Commonware.Proofs.Interface.Metadata.Real
