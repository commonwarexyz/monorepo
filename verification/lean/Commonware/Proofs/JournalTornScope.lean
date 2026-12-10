import Commonware.Proofs.Interface.JournalReal
import Commonware.Proofs.MetadataRealCodecLaws

/-!
# What the pin of the journal's exception refuses and what it still excuses

The exception of a journal crash statement is pinned by the storage model at the world of the
crash (`TornPin`, `Interface/JournalSpec.lean`): a unit that a reopen checks verifies with bytes
that no whole crash of that world leaves (`TornAt`, `Runtime/TornUnit.lean`). Four crash states,
each at the exact world of its crash, with no torn write and no checksum coincidence:

```text
 state  the disk                                          the pin
 1      SYNC write of copy 1 (12 bytes) over 20 bytes,    excused: a landed resize needs the
        unsynced write of copy 2 dropped, resize to 12     last write before it, here dropped
 2      copy 0, one unsynced write of bytes 7 .. 12 of     excused: a landed write over part
        copy 1 (its version byte and its CRC) landed       of a unit counts as torn
 3      state 2 on the stale "left" copy (version 1),      excused: a torn copy counts whether
        "right" holds version 10 untouched                 or not a reopen takes it
 4      one whole write over part of a page of a blob      refused: not a section blob
        named "decoy" in {p}-blobs, its slot verifies      (`state4_refused`)
```

States 1, 2 and 3 are what the pin still excuses beyond a coincidence: each shows a copy that
verifies because whole writes made it. Refusing state 1 would make the shrink of the checkpoint
store whole when an older SYNC write of the copy has exactly the length of the shrink, and the
proofs of the store (`MetadataRealPin.lean`) do not exclude that log. Refusing state 2 would
make whole the pieces a failed write landed, each a whole write over part of the copy. Refusing
state 3 needs a model of the decoder: a reopen loads and decodes both copies, so a torn copy
with the lower version that verifies and does not decode fails it, and the pin must admit it.

`noop_fresh`: a journal whose `sync` and `commit` return Ok and write nothing meets `Fresh`.
`Fresh` does not pin `Keeps`, so a statement under some instance of `Fresh` says nothing of the
bytes a crash leaves.
-/

namespace Commonware.Proofs.JournalTornScope

open Commonware Commonware.Runtime
open Commonware.Proofs.Interface.Metadata (blobNames blobBytes CrcEnds)
open Commonware.Proofs.Interface.Journal (TornPasses PageTorn)
open Commonware.Proofs.Metadata.Real (encCopy verifies_encCopy)

/-- The name "left" of a copy of a store. -/
def leftName : Bytes := #[108, 101, 102, 116]
/-- The name "right" of a copy of a store. -/
def rightName : Bytes := #[114, 105, 103, 104, 116]
/-- A blob name that is no section key. -/
def decoyName : Bytes := #[100, 101, 99, 111, 121]

/-- A world with nothing in flight whose disk holds the files `files`. -/
def mkWorld (files : List File) (parts : List String) : World :=
  { World.init [] with disk := ⟨files, parts⟩ }

theorem inflight_mkWorld (files : List File) (parts : List String) :
    inflight (mkWorld files parts) = [] := rfl

theorem order_nil_of_mkWorld {files : List File} {parts : List String} {order : List Request}
    (h : order.Perm ((inflight (mkWorld files parts)).map (·.1))) : order = [] := by
  simpa [inflight_mkWorld] using h

/-- A disk with no file named `n` in partition `part` shows no bytes there. -/
theorem blobBytes_absent {d : Disk} {part : String} {n : Bytes}
    (h : ∀ f ∈ d.files, f.name ≠ some ⟨part, n⟩) : blobBytes d part n = #[] := by
  have hl : d.lookup ⟨part, n⟩ = none := by
    unfold Disk.lookup
    exact List.findIdx?_eq_none_iff.mpr fun f hf => by simpa using h f hf
  simp [blobBytes, Disk.find, hl]

/-- No bytes pass the check of a reopen of a copy. -/
theorem not_crcEnds_empty : ¬ CrcEnds #[] := fun h => absurd h.1 (by decide)

/-! ## State 1: a resize after a dropped write, over an older whole copy -/

/-- Twenty bytes of an older blob. -/
def oldBlob1 : Bytes := Array.replicate 20 0x41
/-- Copy 1 of an empty store. -/
def copy1 : Bytes := encCopy 1 []
/-- Copy 2 of an empty store. -/
def copy2 : Bytes := encCopy 2 []

/-- "left": copy 1 written with SYNC, copy 2 written without, then a resize to 12 bytes. -/
def file1 : File where
  name := some ⟨"p-metadata", leftName⟩
  version := some 0
  durable := oldBlob1
  log := [.write 0 copy1 true, .write 0 copy2 false, .resize 12]
  base := 0
  link := .settled
  tentative := false
  lease := .absent

def w1 : World := mkWorld [file1] ["p-metadata"]

/-- The crash that drops the write of copy 2 and keeps the rest: copy 1, whole. -/
def d1 : Disk :=
  w1.disk.crash (fun _ k => if k = 1 then Cut.none else Cut.all)
    (fun _ => 0) (fun _ => false) ["p-metadata"]

def uLeft : CheckedUnit := ⟨⟨"p-metadata", leftName⟩, none⟩

theorem d1_bytes : d1.bytesOf ⟨"p-metadata", leftName⟩ = copy1 := by
  decide +kernel

theorem d1_left : blobBytes d1 "p-metadata" leftName = copy1 := by
  decide +kernel

theorem state1_tornAt : TornAt w1 uLeft d1 := by
  constructor
  · exact ⟨[], fun _ _ => 0, fun _ k => if k = 1 then Cut.none else Cut.all,
      fun _ => 0, fun _ => false, ["p-metadata"], by simp [w1, inflight_mkWorld], rfl⟩
  · rintro e ⟨order, choices, cuts, pick, bare, parts, hperm, hwhole, rfl, hcov, hres⟩ heq
    have ho := order_nil_of_mkWorld hperm
    subst ho
    simp only [Disk.interruptAllWhole] at hcov hres heq ⊢
    have hcrash : (w1.disk.crash cuts pick bare parts).files =
        [{ name := some ⟨"p-metadata", leftName⟩, version := some 0,
           durable := crashLog (cuts 0) oldBlob1
             [.write 0 copy1 true, .write 0 copy2 false, .resize 12],
           log := [], base := 0, link := .settled, tentative := false, lease := .absent }] := by
      simp [Disk.crash, w1, mkWorld, file1, File.resolve, File.crash]
    have hbyte_e : (w1.disk.crash cuts pick bare parts).bytesOf ⟨"p-metadata", leftName⟩ =
        crashLog (cuts 0) oldBlob1 [.write 0 copy1 true, .write 0 copy2 false, .resize 12] := by
      simp [Disk.bytesOf, Disk.find, Disk.lookup, hcrash, File.visible, applyLog]
    have hbyte_eq :
        crashLog (cuts 0) oldBlob1 [.write 0 copy1 true, .write 0 copy2 false, .resize 12] =
          copy1 := by
      have h1 : [((w1.disk.crash cuts pick bare parts).bytesOf ⟨"p-metadata", leftName⟩)] =
          [d1.bytesOf ⟨"p-metadata", leftName⟩] := heq
      rw [hbyte_e, d1_bytes] at h1
      exact List.cons.inj h1 |>.1
    have hlookup :
        (w1.disk.crash cuts pick bare parts).lookup ⟨"p-metadata", leftName⟩ = some 0 := by
      simp [Disk.lookup, hcrash]
    rcases hwhole 0 1 with hc1 | hc1 <;> rcases hwhole 0 2 with hc2 | hc2
    · simp only [crashLog_cons, crashLog_nil, Mutation.crash, hc1, hc2, Cut.all] at hbyte_eq
      have hne : applyResize (applyWrite (applyWrite oldBlob1 0 copy1) 0 copy2) 12 ≠ copy1 := by
        decide +kernel
      exact hne hbyte_eq
    · simp only [crashLog_cons, crashLog_nil, Mutation.crash, hc1, hc2, Cut.all, Cut.none]
        at hbyte_eq
      have hne : applyResize (applyWrite (applyWrite oldBlob1 0 copy1) 0 copy2)
          (resizeReach (applyWrite (applyWrite oldBlob1 0 copy1) 0 copy2).size 12 0) ≠
            copy1 := by
        decide +kernel
      exact hne hbyte_eq
    · have hreach : Reaches 12 uLeft (w1.disk.crash cuts pick bare parts) := by
        show ((w1.disk.crash cuts pick bare parts).bytesOf ⟨"p-metadata", leftName⟩).size ≠ 0
        rw [hbyte_e, hbyte_eq]
        decide +kernel
      obtain ⟨k', off, b, sy, hlog, hland, -, hord⟩ :=
        hres 0 2 12 hlookup (by rfl) hc2 hreach
      match k' with
      | 0 =>
        simp [Disk.logAt, w1, mkWorld, file1] at hlog
        rcases hord with hlt | hno
        · omega
        · have hnov := hno 1 0 copy2 false (by decide) (by decide) (by rfl)
          apply hnov
          refine ⟨(0, ((w1.disk.crash cuts pick bare parts).bytesOf
            ⟨"p-metadata", leftName⟩).size), by simp [CheckedUnit.spans, uLeft], ?_⟩
          rw [hbyte_e, hbyte_eq]
          decide +kernel
      | 1 =>
        simp [Disk.logAt, w1, mkWorld, file1] at hlog
        rcases hlog with ⟨-, -, rfl⟩
        rw [hc1] at hland
        rcases hland with h | h
        · cases h
        · have hk := congrArg (fun c : Cut => c.keep 0) h
          simp [Cut.none, Cut.all] at hk
      | 2 =>
        simp [Disk.logAt, w1, mkWorld, file1] at hlog
      | k' + 3 =>
        simp [Disk.logAt, w1, mkWorld, file1] at hlog
    · simp only [crashLog_cons, crashLog_nil, Mutation.crash, hc1, hc2, Cut.none] at hbyte_eq
      have hne : applyResize (writeMasked (applyWrite oldBlob1 0 copy1) 0 copy2 (fun _ => false) 0)
          (resizeReach (writeMasked (applyWrite oldBlob1 0 copy1) 0 copy2 (fun _ => false) 0).size
            12 0) ≠ copy1 := by
        decide +kernel
      exact hne hbyte_eq

/-- State 1 is excused: copy 1 passes the check and is torn by the definition, though a write of
it landed whole. -/
theorem state1_excused : TornPasses "p" 8 w1 d1 := by
  refine .inl ⟨leftName, by simp [blobNames, leftName], ?_, state1_tornAt⟩
  show CrcEnds (blobBytes d1 "p-metadata" leftName)
  rw [d1_left]
  exact verifies_encCopy 1 []

/-! ## State 2: one whole write over part of a copy -/

/-- Copy 0 of an empty store. -/
def copy0 : Bytes := encCopy 0 []
/-- Bytes 7 .. 12 of copy 1: the last byte of its version and its CRC. -/
def patch1 : Bytes := copy1.extract 7 12

/-- "left": copy 0, then one unsynced write of the five bytes that make it copy 1. -/
def file2 : File where
  name := some ⟨"p-metadata", leftName⟩
  version := some 0
  durable := copy0
  log := [.write 7 patch1 false]
  base := 0
  link := .settled
  tentative := false
  lease := .absent

def w2 : World := mkWorld [file2] ["p-metadata"]

/-- The crash that keeps the write: copy 1, whole. -/
def d2 : Disk :=
  w2.disk.crash (fun _ _ => Cut.all) (fun _ => 0) (fun _ => false) ["p-metadata"]

theorem d2_bytes : d2.bytesOf ⟨"p-metadata", leftName⟩ = copy1 := by
  decide +kernel

theorem d2_left : blobBytes d2 "p-metadata" leftName = copy1 := by
  decide +kernel

theorem state2_tornAt : TornAt w2 uLeft d2 := by
  constructor
  · exact ⟨[], fun _ _ => 0, fun _ _ => Cut.all, fun _ => 0, fun _ => false, ["p-metadata"],
      by simp [w2, inflight_mkWorld], rfl⟩
  · rintro e ⟨order, choices, cuts, pick, bare, parts, hperm, hwhole, rfl, hcov, -⟩ heq
    have ho := order_nil_of_mkWorld hperm
    subst ho
    simp only [Disk.interruptAllWhole] at hcov heq ⊢
    have hcrash : (w2.disk.crash cuts pick bare parts).files =
        [{ name := some ⟨"p-metadata", leftName⟩, version := some 0,
           durable := crashLog (cuts 0) copy0 [.write 7 patch1 false],
           log := [], base := 0, link := .settled, tentative := false, lease := .absent }] := by
      simp [Disk.crash, w2, mkWorld, file2, File.resolve, File.crash]
    have hbyte_e : (w2.disk.crash cuts pick bare parts).bytesOf ⟨"p-metadata", leftName⟩ =
        crashLog (cuts 0) copy0 [.write 7 patch1 false] := by
      simp [Disk.bytesOf, Disk.find, Disk.lookup, hcrash, File.visible, applyLog]
    have hbyte_eq : crashLog (cuts 0) copy0 [.write 7 patch1 false] = copy1 := by
      have h1 : [((w2.disk.crash cuts pick bare parts).bytesOf ⟨"p-metadata", leftName⟩)] =
          [d2.bytesOf ⟨"p-metadata", leftName⟩] := heq
      rw [hbyte_e, d2_bytes] at h1
      exact List.cons.inj h1 |>.1
    have hlookup :
        (w2.disk.crash cuts pick bare parts).lookup ⟨"p-metadata", leftName⟩ = some 0 := by
      simp [Disk.lookup, hcrash]
    rcases hwhole 0 0 with hc0 | hc0
    · have hover : Overlaps 7 patch1.size (uLeft.spans (w2.disk.crash cuts pick bare parts)) := by
        refine ⟨(0, ((w2.disk.crash cuts pick bare parts).bytesOf
          ⟨"p-metadata", leftName⟩).size), by simp [CheckedUnit.spans, uLeft], ?_⟩
        rw [hbyte_e, hbyte_eq]
        decide +kernel
      have hcover := hcov 0 0 7 patch1 hlookup (by rfl) hc0 hover
      have hle := (hcover (0, ((w2.disk.crash cuts pick bare parts).bytesOf
        ⟨"p-metadata", leftName⟩).size) (by simp [CheckedUnit.spans, uLeft])
        (by rw [hbyte_e, hbyte_eq]; decide +kernel)).1
      omega
    · simp only [crashLog_cons, crashLog_nil, Mutation.crash, hc0, Cut.none] at hbyte_eq
      have hne : writeMasked copy0 7 patch1 (fun _ => false) 0 ≠ copy1 := by decide +kernel
      exact hne hbyte_eq

/-- State 2 is excused: copy 1 passes the check and is torn by the definition, though the one
write that made it landed whole. -/
theorem state2_excused : TornPasses "p" 8 w2 d2 := by
  refine .inl ⟨leftName, by simp [blobNames, leftName], ?_, state2_tornAt⟩
  show CrcEnds (blobBytes d2 "p-metadata" leftName)
  rw [d2_left]
  exact verifies_encCopy 1 []

/-! ## State 3: a torn stale copy beside the copy a reopen takes -/

/-- "right": copy 10, untouched. -/
def file3r : File where
  name := some ⟨"p-metadata", rightName⟩
  version := some 0
  durable := encCopy 10 []
  log := []
  base := 0
  link := .settled
  tentative := false
  lease := .absent

def w3 : World := mkWorld [file3r, file2] ["p-metadata"]

/-- The crash that keeps every write: "left" shows copy 1, "right" copy 10. -/
def d3 : Disk :=
  w3.disk.crash (fun _ _ => Cut.all) (fun _ => 0) (fun _ => false) ["p-metadata"]

theorem d3_left : blobBytes d3 "p-metadata" leftName = copy1 := by
  decide +kernel

/-- The copy a reopen takes, "right", is whole: copy 10. -/
theorem d3_right : blobBytes d3 "p-metadata" rightName = encCopy 10 [] := by
  decide +kernel

theorem state3_tornAt : TornAt w3 uLeft d3 := by
  constructor
  · exact ⟨[], fun _ _ => 0, fun _ _ => Cut.all, fun _ => 0, fun _ => false, ["p-metadata"],
      by simp [w3, inflight_mkWorld], rfl⟩
  · rintro e ⟨order, choices, cuts, pick, bare, parts, hperm, hwhole, rfl, hcov, -⟩ heq
    have ho := order_nil_of_mkWorld hperm
    subst ho
    simp only [Disk.interruptAllWhole] at hcov heq ⊢
    have hbeq1 : (some (⟨"p-metadata", rightName⟩ : BlobName) ==
        some ⟨"p-metadata", leftName⟩) = false := by
      decide
    have hcrash : (w3.disk.crash cuts pick bare parts).files =
        [{ name := some ⟨"p-metadata", rightName⟩, version := some 0,
           durable := crashLog (cuts 0) (encCopy 10 []) [],
           log := [], base := 0, link := .settled, tentative := false, lease := .absent },
         { name := some ⟨"p-metadata", leftName⟩, version := some 0,
           durable := crashLog (cuts 1) copy0 [.write 7 patch1 false],
           log := [], base := 0, link := .settled, tentative := false, lease := .absent }] := by
      simp [Disk.crash, w3, mkWorld, file3r, file2, File.resolve, File.crash]
    have hlookup :
        (w3.disk.crash cuts pick bare parts).lookup ⟨"p-metadata", leftName⟩ = some 1 := by
      simp [Disk.lookup, hcrash, List.findIdx?, List.findIdx?.go, hbeq1]
    have hbyte_e : (w3.disk.crash cuts pick bare parts).bytesOf ⟨"p-metadata", leftName⟩ =
        crashLog (cuts 1) copy0 [.write 7 patch1 false] := by
      simp [Disk.bytesOf, Disk.find, hlookup, hcrash, File.visible, applyLog]
    have hd3_l : d3.bytesOf ⟨"p-metadata", leftName⟩ = copy1 := by decide +kernel
    have hbyte_eq : crashLog (cuts 1) copy0 [.write 7 patch1 false] = copy1 := by
      have h1 : [((w3.disk.crash cuts pick bare parts).bytesOf ⟨"p-metadata", leftName⟩)] =
          [d3.bytesOf ⟨"p-metadata", leftName⟩] := heq
      rw [hbyte_e, hd3_l] at h1
      exact List.cons.inj h1 |>.1
    rcases hwhole 1 0 with hc0 | hc0
    · have hover : Overlaps 7 patch1.size (uLeft.spans (w3.disk.crash cuts pick bare parts)) := by
        refine ⟨(0, ((w3.disk.crash cuts pick bare parts).bytesOf
          ⟨"p-metadata", leftName⟩).size), by simp [CheckedUnit.spans, uLeft], ?_⟩
        rw [hbyte_e, hbyte_eq]
        decide +kernel
      have hcover := hcov 1 0 7 patch1 hlookup (by rfl) hc0 hover
      have hle := (hcover (0, ((w3.disk.crash cuts pick bare parts).bytesOf
        ⟨"p-metadata", leftName⟩).size) (by simp [CheckedUnit.spans, uLeft])
        (by rw [hbyte_e, hbyte_eq]; decide +kernel)).1
      omega
    · simp only [crashLog_cons, crashLog_nil, Mutation.crash, hc0, Cut.none] at hbyte_eq
      have hne : writeMasked copy0 7 patch1 (fun _ => false) 0 ≠ copy1 := by decide +kernel
      exact hne hbyte_eq

/-- State 3 is excused: the stale copy "left" (version 1) passes the check and is torn by the
definition, while the copy a reopen takes, "right" (version 10), is whole. -/
theorem state3_excused : TornPasses "p" 8 w3 d3 := by
  refine .inl ⟨leftName, by simp [blobNames, leftName], ?_, state3_tornAt⟩
  show CrcEnds (blobBytes d3 "p-metadata" leftName)
  rw [d3_left]
  exact verifies_encCopy 1 []

/-! ## State 4: one whole write over part of a page of a blob that is no section -/

def be2 (n : Nat) : Bytes := #[UInt8.ofNat (n / 256), UInt8.ofNat n]
def be4 (n : Nat) : Bytes :=
  #[UInt8.ofNat (n / 16777216), UInt8.ofNat (n / 65536), UInt8.ofNat (n / 256), UInt8.ofNat n]

def data4 : Bytes := #[1, 2, 3, 4]
def data8 : Bytes := #[1, 2, 3, 4, 5, 6, 7, 8]
def slot0B : Bytes := be2 4 ++ be4 (Std.crc32 data4).toNat
def slot1B : Bytes := be2 8 ++ be4 (Std.crc32 data8).toNat
/-- A page of 8 logical bytes whose slot 0 claims 4 bytes. -/
def oldPage : Bytes := data4 ++ #[0, 0, 0, 0] ++ slot0B ++ #[0, 0, 0, 0, 0, 0]
/-- The write that makes it a page whose slot 1 claims all 8 bytes. -/
def pageTail : Bytes := #[5, 6, 7, 8] ++ slot0B ++ slot1B

/-- "decoy" in {p}-blobs: the page, then one unsynced write over its last 16 bytes. -/
def file4 : File where
  name := some ⟨"p-blobs", decoyName⟩
  version := some 0
  durable := oldPage
  log := [.write 4 pageTail false]
  base := 0
  link := .settled
  tentative := false
  lease := .absent

def w4 : World := mkWorld [file4] ["p-blobs"]

/-- The crash that keeps the write. -/
def d4 : Disk :=
  w4.disk.crash (fun _ _ => Cut.all) (fun _ => 0) (fun _ => false) ["p-blobs"]

theorem d4_names : d4.files.map (·.name) = [some ⟨"p-blobs", decoyName⟩] := by
  decide +kernel

/-- Disk `d4` shows no bytes outside {p}-blobs, nor under a name whose length is not that of
"decoy". -/
theorem d4_absent {part : String} {n : Bytes} (h : part ≠ "p-blobs" ∨ n.size ≠ 5) :
    blobBytes d4 part n = #[] := by
  refine blobBytes_absent fun f hf hn => ?_
  have hm : f.name ∈ d4.files.map (·.name) := List.mem_map_of_mem hf
  rw [d4_names, hn] at hm
  simp only [List.mem_cons, List.not_mem_nil, or_false, Option.some.injEq,
    BlobName.mk.injEq] at hm
  obtain ⟨rfl, rfl⟩ := hm
  rcases h with h | h
  · exact h rfl
  · exact h (by decide)

/-- State 4 is refused at the page: "decoy" is no section key, which a reopen would read. -/
theorem state4_not_pageTorn : ¬ PageTorn 8 "p-blobs" w4 d4 := by
  rintro ⟨n, i, j, hn, -, hs, -, -⟩
  have h0 : (blobBytes d4 "p-blobs" n).size = 0 := by
    rw [d4_absent (.inr (by omega))]; rfl
  omega

/-- State 4 is refused: no copy of a checkpoint, no blob in {p}, and no section blob. -/
theorem state4_refused : ¬ TornPasses "p" 8 w4 d4 := by
  rintro (⟨n, -, hc, -⟩ | ⟨n, i, j, -, -, hs, -, -⟩ | ht)
  · rw [d4_absent (.inl (by decide))] at hc
    exact not_crcEnds_empty hc
  · have h0 : (blobBytes d4 "p" n).size = 0 := by rw [d4_absent (.inl (by decide))]; rfl
    omega
  · exact state4_not_pageTorn ht

/-! ## A journal whose sync and commit write nothing meets `Fresh` -/

section noop

open Commonware.Proofs.Interface
open Commonware.Proofs.Interface.Journal (Fresh View)
open Commonware.Proofs.Interface.Journal.Real (realOps realFresh AppendFits NextRunS)
open Commonware.Proofs.FixedJournal.R3Pub (JCfg)
open commonware_storage.journal.contiguous.fixed (Journal)

/-- The public functions of the generated journal, with `sync` and `commit` that return Ok at once
and write nothing. -/
noncomputable def noopOps : Journal.Ops (Journal Storage U64) U64 Storage JCfg :=
  { realOps (A := U64) with
    sync := fun s => pure (pure (.Ok s))
    commit := fun s => pure (pure (.Ok s)) }

/-- A handle of `noopOps` stands for a view when the generated journal's handle stands for it with
some smaller `synced` and some larger `room`. -/
def NoopRep [LawProof.OwnerDropsRun RawBytes.callerOwners] (a : View U64 JCfg)
    (s : Journal Storage U64) (w : World) : Prop :=
  ∃ k r, k ≤ a.size ∧ a.room ≤ r ∧ realFresh.Rep { a with synced := k, room := r } s w

/-- `Fresh` at `noopOps`: `Keeps` true of every disk, `Torn` false. -/
noncomputable def noop_fresh [LawProof.OwnerDropsRun RawBytes.callerOwners] : Fresh noopOps where
  Rep := NoopRep
  Keeps _ _ _ _ _ _ := True
  Torn _ _ _ _ := False
  Fits := AppendFits
  NextRun := NextRunS (A := U64)
  rep_safe a s w h := by
    obtain ⟨k, r, -, -, hr⟩ := h
    exact ⟨(realFresh.rep_safe _ s w hr).1, fun _ _ => trivial⟩
  torn_crc _ _ _ _ _ _ ht := ht.elim
  size_spec a s w h := by
    obtain ⟨k, r, -, -, hr⟩ := h
    exact realFresh.size_spec { a with synced := k, room := r } s w hr
  pruning_spec a s w h := by
    obtain ⟨k, r, -, -, hr⟩ := h
    exact realFresh.pruning_spec { a with synced := k, room := r } s w hr
  sync_spec a s w h _ := by
    have hc : call (noopOps.sync s) = pure (.Ok s) := by
      unfold call noopOps; rw [pure_bind]
    rw [hc, wpv_pure]
    obtain ⟨k, r, hk, hrm, hr⟩ := h
    refine ⟨⟨k, r, hk, by simp [Journal.View.persisted]; omega, hr⟩,
      ⟨(realFresh.rep_safe _ s w hr).1, fun _ _ => .inl trivial⟩⟩
  commit_spec a s w h := by
    have hc : call (noopOps.commit s) = pure (.Ok s) := by
      unfold call noopOps; rw [pure_bind]
    rw [hc, wpv_pure]
    obtain ⟨k, r, hk, hrm, hr⟩ := h
    exact ⟨⟨k, r, hk, hrm, hr⟩, ⟨(realFresh.rep_safe _ s w hr).1, fun _ _ => .inl trivial⟩⟩
  append_spec a s w x h hfit := by
    obtain ⟨k, r, hk, hrm, hr⟩ := h
    have hfit' : realFresh.Fits { a with synced := k, room := r } := hfit
    have ha := realFresh.append_spec { a with synced := k, room := r } s w x hr hfit'
    refine wpv_mono ha ?_ id ?_ id ?_
    · intro res w' hres
      cases res with
      | Ok p =>
        obtain ⟨hpos, hrep'⟩ := hres
        exact ⟨hpos, k, r, by simp [Journal.View.step]; omega, hrm, hrep'⟩
      | Err _ => exact ⟨hres.1, fun _ _ => trivial⟩
    · intro _ hcr; exact ⟨hcr.1, fun _ _ => trivial⟩
    · intro _ hv; exact ⟨hv.1, fun _ _ => trivial⟩
  rep_tape a s w τ h := by
    obtain ⟨k, r, hk, hrm, hr⟩ := h
    exact ⟨k, r, hk, hrm, realFresh.rep_tape _ s w τ hr⟩
  nextRun_tape := realFresh.nextRun_tape
  fresh_run := realFresh.fresh_run
  init_empty ctx cfg w hn := by
    have hi := realFresh.init_empty ctx cfg w hn
    refine wp_mono hi ?_ id (fun _ h => h) id
    intro res w' hres
    cases res with
    | Ok s =>
      obtain ⟨a, hcfg, hsz, hsyn, hst, hrm, hrep⟩ := hres
      exact ⟨a, hcfg, hsz, hsyn, hst, hrm, a.synced, a.room, by omega, Nat.le_refl _, hrep⟩
    | Err _ => exact hres
  sync_ok a s w _ _ := by
    have hc : call (noopOps.sync s) = pure (.Ok s) := by
      unfold call noopOps; rw [pure_bind]
    rw [hc, wp_pure]
    exact fun _ => ⟨s, rfl⟩
  commit_ok a s w _ := by
    have hc : call (noopOps.commit s) = pure (.Ok s) := by
      unfold call noopOps; rw [pure_bind]
    rw [hc, wp_pure]
    exact fun _ => ⟨s, rfl⟩
  append_ok a s w x h hfit := by
    obtain ⟨k, r, -, -, hr⟩ := h
    exact realFresh.append_ok { a with synced := k, room := r } s w x hr hfit

end noop

end Commonware.Proofs.JournalTornScope
