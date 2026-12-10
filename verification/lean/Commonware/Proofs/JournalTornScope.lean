import Commonware.Proofs.Interface.JournalReal
import Commonware.Proofs.MetadataRealCodecLaws
import Commonware.Proofs.JournalRealPinReset

/-!
# What the pin of the journal's exception refuses and what it still excuses

The exception of a journal crash statement is pinned by the storage model at the world of the
crash (`TornPinV` for a sync or a commit, `TornPin` for an open, `Interface/JournalSpec.lean`):
a unit that a reopen checks verifies with bytes that no whole crash of that world leaves
(`TornAt`, `Runtime/TornUnit.lean`). Six crash states, each at the exact world of its crash,
with no torn write and no checksum coincidence:

```text
 state  the disk                                          the pin
 1      SYNC write of copy 1 (12 bytes) over 20 bytes,    refused: copy 1 is whole, the dropped
        unsynced write of copy 2 dropped, resize to 12     write does not hide it (state1_refused)
 2      copy 0, one unsynced write of bytes 7 .. 12 of     excused: a landed write over part
        copy 1 (its version byte and its CRC) landed       of a unit counts as torn
 3      state 2 on the stale "left" copy (version 1),      excused: a torn copy counts whether
        "right" holds version 10 untouched                 or not a reopen takes it
 4      one whole write over part of a page of a blob      refused: not a section blob
        named "decoy" in {p}-blobs, its slot verifies      (`state4_refused`)
 5      copy 1 and one more byte, a resize to 12 landed,   excused: a landed resize needs a
        no write logged                                    landed write that covers the copy
 6      state 4 on the blob of section 99, which holds     refused for a sync or a commit of a
        no item of a view in section 0                     view in section 0 (state6_refused),
                                                           excused for an open (state6_open)
```

States 2, 3 and 5, and state 6 for an open, are what the pin still excuses beyond a
coincidence: each shows a unit that verifies because whole mutations made it. State 1 is
refused: a landed resize may come with an older landed write that ends at its length, when
every write in between that shares a byte with the unit was dropped (`wholeCrashes`). The
checkpoint store has no torn state of that kind to lose: the last write in the log of a copy at
rest is a SYNC write of the whole copy (`HoldsCopy.last`), so a shrink can come with no older
write but that copy, and only when it keeps its length, which leaves the old copy
(`CommitW.whole_copy`). A crash that lands a write and a resize that cuts it stays whole
(`cutLast_not_tornAt`). Refusing state 2 would make whole the pieces a failed write landed,
each a whole write over part of the copy. Refusing state 3 needs a model of the decoder: a
reopen loads and decodes both copies, so a torn copy with the lower version that verifies and
does not decode fails it, and the pin must admit it.

The log of state 5 is also the log of a reset that failed: the model logs a failed resize as a
resize to the length it reached (`w5_failed_reset`). Its crash state is then a stopped reset
(`state5_stop`), which `checkpoint_open_stopPin` pins to a copy torn in the world of the
crash, by the lemma that also tears state 5 (`state5_tornAt`). So refusing state 5 would make
that pin false. Its bytes need no coincidence: a crash after the write and before the resize of
a shrinking rewrite leaves the new copy followed by the tail of the old one, which fails
validation, so the next open resets it. The pin of a sync or a commit takes only the blobs of
the sections of the view, from that of its pruning boundary to that of its size, so it refuses
state 6 for a view whose items lie in section 0 (`state6_refused`). The pin of an open takes any
section key: the open reads every blob of its partitions, so there state 6 passes
(`state6_open`).

`noop_fresh`: a journal whose `sync` and `commit` return Ok and write nothing meets `Fresh`.
`Fresh` does not pin `Keeps`, so a statement under some instance of `Fresh` says nothing of the
bytes a crash leaves.
-/

namespace Commonware.Proofs.JournalTornScope

open Commonware Commonware.Runtime
open Commonware.Proofs.Interface.Metadata (blobNames blobBytes CrcEnds)
open Commonware.Proofs.Interface.Journal (TornPasses PageTorn View)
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

/-- Disk `d1` holds one blob, "left" in {p}-metadata. -/
theorem d1_names : d1.files.map (·.name) = [some ⟨"p-metadata", leftName⟩] := by
  decide +kernel

/-- Disk `d1` shows no bytes but under "left" in {p}-metadata. -/
theorem d1_absent {part : String} {n : Bytes} (h : part ≠ "p-metadata" ∨ n ≠ leftName) :
    blobBytes d1 part n = #[] := by
  refine blobBytes_absent fun f hf hn => ?_
  have hm : f.name ∈ d1.files.map (·.name) := List.mem_map_of_mem hf
  rw [d1_names, hn] at hm
  simp only [List.mem_cons, List.not_mem_nil, or_false, Option.some.injEq,
    BlobName.mk.injEq] at hm
  obtain ⟨rfl, rfl⟩ := hm
  rcases h with h | h
  · exact h rfl
  · exact h rfl

/-- The logged mutations of world `w1`: those of "left", file 0. -/
theorem w1_logAt {i k : Nat} {m : Mutation}
    (h : (Disk.interruptAllWhole [] (fun _ _ => 0) w1.disk).logAt i k = some m) :
    i = 0 ∧ file1.log[k]? = some m := by
  rcases i with _ | i
  · exact ⟨rfl, by simpa [Disk.interruptAllWhole, Disk.logAt, w1, mkWorld] using h⟩
  · simp [Disk.interruptAllWhole, Disk.logAt, w1, mkWorld] at h

theorem file1_log {k : Nat} {m : Mutation} (h : file1.log[k]? = some m) :
    k = 0 ∧ m = .write 0 copy1 true ∨ k = 1 ∧ m = .write 0 copy2 false ∨
      k = 2 ∧ m = .resize 12 := by
  rcases k with _ | _ | _ | k <;> simp [file1] at h <;> simp [h]

theorem copy1_size : copy1.size = 12 := by
  decide +kernel

/-- `d1` is a whole crash of its world: the one write without the SYNC option, of copy 2, is
dropped, and the landed resize to 12 comes with the SYNC write of copy 1 before it, which
covers the blob and ends at the length of the resize, the write in between being dropped. -/
theorem state1_whole : wholeCrashes w1 uLeft d1 := by
  have hsp : uLeft.spans d1 = [(0, 12)] := by
    show [(0, (d1.bytesOf ⟨"p-metadata", leftName⟩).size)] = _
    rw [d1_bytes, copy1_size]
  have hno : ¬ (if (1 : Nat) = 1 then Cut.none else Cut.all) = Cut.all := by
    rw [if_pos rfl]
    exact fun h => absurd (congrArg (fun c : Cut => c.keep 0) h) (by simp [Cut.none, Cut.all])
  refine ⟨[], fun _ _ => 0, fun _ k => if k = 1 then Cut.none else Cut.all, fun _ => 0,
    fun _ => false, ["p-metadata"], by simp [w1, inflight_mkWorld], fun _ k => ?_, rfl, ?_, ?_⟩
  · by_cases h : k = 1
    · exact .inr (by simp [h])
    · exact .inl (by simp [h])
  · -- the one write without the SYNC option, of copy 2, is dropped
    intro i k off b _ hk hc _
    obtain ⟨-, hk⟩ := w1_logAt hk
    rcases file1_log hk with ⟨-, h⟩ | ⟨rfl, -⟩ | ⟨-, h⟩
    · cases h
    · exact absurd hc hno
    · cases h
  · -- the resize to 12: the SYNC write of copy 1 covers the blob and ends at 12
    intro i k len _ hk _ _
    obtain ⟨rfl, hk⟩ := w1_logAt hk
    rcases file1_log hk with ⟨-, h⟩ | ⟨-, h⟩ | ⟨rfl, h⟩
    · cases h
    · cases h
    · cases h
      refine ⟨0, 0, copy1, true, rfl, .inl rfl, ?_, .inr ?_⟩
      · rw [hsp, copy1_size]
        intro r hr _
        simp only [List.mem_singleton] at hr
        subst hr
        omega
      · -- the write of copy 2 in between was dropped, and copy 1 ends at the cut
        intro k'' off' b' sy' h1 h2 hk'' _
        obtain ⟨-, hk''⟩ := w1_logAt hk''
        rcases file1_log hk'' with ⟨h3, -⟩ | ⟨rfl, h⟩ | ⟨h3, -⟩
        · omega
        · cases h
          exact ⟨rfl, hno, by simp [copy1_size]⟩
        · omega

/-- State 1 is no torn unit: `d1` is a whole crash of its world (`state1_whole`). -/
theorem state1_not_tornAt : ¬ TornAt w1 uLeft d1 := fun h => h.2 d1 state1_whole rfl

/-- State 1 is refused at every scope of section keys: copy 1 passes the check of a reopen but is
whole, "right" holds nothing, and no blob of the items is there. -/
theorem state1_refused (K : Bytes → Prop) : ¬ TornPasses "p" 8 K w1 d1 := by
  rintro (⟨n, -, hc, ht⟩ | ⟨n, i, j, -, -, -, hs, -, -⟩ | ⟨n, i, j, -, -, -, hs, -, -⟩)
  · by_cases hn : n = leftName
    · subst hn
      exact state1_not_tornAt ht
    · rw [d1_absent (.inr hn)] at hc
      exact not_crcEnds_empty hc
  · have h0 : (blobBytes d1 "p" n).size = 0 := by rw [d1_absent (.inl (by decide))]; rfl
    omega
  · have h0 : (blobBytes d1 ("p" ++ "-blobs") n).size = 0 := by
      rw [d1_absent (.inl (by decide))]; rfl
    omega

/-! ## A resize that cuts the last write before it, both landed -/

/-- "left": an empty blob, then a SYNC write of twenty bytes and a resize to 12 bytes. -/
def fileC : File where
  name := some ⟨"p-metadata", leftName⟩
  version := some 0
  durable := #[]
  log := [.write 0 oldBlob1 true, .resize 12]
  base := 0
  link := .settled
  tentative := false
  lease := .absent

def wC : World := mkWorld [fileC] ["p-metadata"]

/-- The crash that lands both: the first 12 of the 20 bytes. -/
def dC : Disk :=
  wC.disk.crash (fun _ _ => Cut.all) (fun _ => 0) (fun _ => false) ["p-metadata"]

theorem dC_bytes : dC.bytesOf ⟨"p-metadata", leftName⟩ = Array.replicate 12 0x41 := by
  decide +kernel

/-- The crash that lands every mutation is whole, though the resize cuts the write before it:
that write is the last one before the resize. So the rule that makes state 1 whole keeps the
crashes whole that the last write before a resize explains. -/
theorem cutLast_not_tornAt : ¬ TornAt wC uLeft dC := by
  refine fun h => h.2 dC ⟨[], fun _ _ => 0, fun _ _ => Cut.all, fun _ => 0, fun _ => false,
    ["p-metadata"], by simp [wC, inflight_mkWorld], fun _ _ => .inl rfl, rfl, ?_, ?_⟩ rfl
  · intro i k off b _ hk _ _
    rcases i with _ | i
    · rcases k with _ | _ | k <;>
        simp [Disk.interruptAllWhole, Disk.logAt, wC, mkWorld, fileC] at hk
    · simp [Disk.interruptAllWhole, Disk.logAt, wC, mkWorld] at hk
  · intro i k len _ hk _ _
    rcases i with _ | i
    · rcases k with _ | _ | k
      · simp [Disk.interruptAllWhole, Disk.logAt, wC, mkWorld, fileC] at hk
      · -- the resize: the SYNC write before it covers the 12 bytes, no write lies in between
        refine ⟨0, 0, oldBlob1, true, rfl, .inl rfl, ?_,
          .inr fun k'' _ _ _ h1 h2 => absurd h2 (by omega)⟩
        have hsp : uLeft.spans dC = [(0, 12)] := by
          show [(0, (dC.bytesOf ⟨"p-metadata", leftName⟩).size)] = _
          rw [dC_bytes]; rfl
        have h20 : oldBlob1.size = 20 := by simp [oldBlob1]
        rw [hsp]
        intro r hr _
        simp only [List.mem_singleton] at hr
        subst hr
        omega
      · simp [Disk.interruptAllWhole, Disk.logAt, wC, mkWorld, fileC] at hk
    · simp [Disk.interruptAllWhole, Disk.logAt, wC, mkWorld] at hk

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
theorem state2_excused (K : Bytes → Prop) : TornPasses "p" 8 K w2 d2 := by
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
theorem state3_excused (K : Bytes → Prop) : TornPasses "p" 8 K w3 d3 := by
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
theorem state4_not_pageTorn (K : Bytes → Prop) : ¬ PageTorn 8 "p-blobs" K w4 d4 := by
  rintro ⟨n, i, j, hn, -, -, hs, -, -⟩
  have h0 : (blobBytes d4 "p-blobs" n).size = 0 := by
    rw [d4_absent (.inr (by omega))]; rfl
  omega

/-- State 4 is refused: no copy of a checkpoint, no blob in {p}, and no section blob. -/
theorem state4_refused (K : Bytes → Prop) : ¬ TornPasses "p" 8 K w4 d4 := by
  rintro (⟨n, -, hc, -⟩ | ⟨n, i, j, -, -, -, hs, -, -⟩ | ht)
  · rw [d4_absent (.inl (by decide))] at hc
    exact not_crcEnds_empty hc
  · have h0 : (blobBytes d4 "p" n).size = 0 := by rw [d4_absent (.inl (by decide))]; rfl
    omega
  · exact state4_not_pageTorn K ht

/-! ## State 5: a resize with no write, the log of a reset that failed -/

open Commonware.Proofs.Metadata.Real (Named ResetStop copyBytes copiesView image_invalid_iff)
open Commonware.Proofs.Interface.Journal.Real (tornAt_of_resizes)
open Commonware.Proofs.FixedJournal.R3Pub (StopView)

/-- Copy 1, then one more byte: thirteen bytes that fail validation. -/
def long5 : Bytes := copy1 ++ #[0x99]

/-- "left", held by the open of this run: thirteen durable bytes, nothing logged. -/
def file5a : File where
  name := some ⟨"p-metadata", leftName⟩
  version := some 0
  durable := long5
  log := []
  base := 0
  link := .settled
  tentative := false
  lease := .held

/-- The same blob with a resize to 12 bytes logged. -/
def file5 : File := { file5a with log := [.resize 12] }

/-- The world of an open before its reset of "left". -/
def w5a : World := mkWorld [file5a] ["p-metadata"]

def w5 : World := mkWorld [file5] ["p-metadata"]

/-- The crash that keeps the resize: copy 1, whole. -/
def d5 : Disk :=
  w5.disk.crash (fun _ _ => Cut.all) (fun _ => 0) (fun _ => false) ["p-metadata"]

/-- A crash state of `w5a`: the thirteen bytes. -/
def e5 : Disk :=
  w5a.disk.crash (fun _ _ => Cut.all) (fun _ => 0) (fun _ => false) ["p-metadata"]

/-- The disk of `w5` is the one a reset of "left" (a resize to zero) leaves when it fails after
reaching 12 bytes: the model logs a failed resize as a resize to the length it reached
(`Disk.completeResize`, here with the injected error 0). So the log of `w5` does not tell a
completed resize to 12 from a reset stopped at 12. -/
theorem w5_failed_reset :
    (Disk.completeResize 0 0 (some 0) (fun _ => 12) w5a.disk).2.1 = w5.disk := by
  decide +kernel

theorem d5_left : copyBytes d5 "p-metadata" 0 = copy1 := by
  decide +kernel

theorem e5_left : copyBytes e5 "p-metadata" 0 = long5 := by
  decide +kernel

/-- `d5` is a stopped reset of `e5`: "left" fails validation in `e5`, and `d5` shows a
proper prefix of it that verifies, "right" unchanged. This is the exception of an open that
`checkpoint_open_stopPin` pins to a copy torn in the world of the crash. -/
theorem state5_stop : StopView "p-metadata" w5a (copiesView "p-metadata" d5) := by
  refine ⟨e5, d5, ⟨[], fun _ _ => 0, fun _ _ => Cut.all, fun _ => 0, fun _ => false,
    ["p-metadata"], by simp [w5a, inflight_mkWorld], rfl⟩, ⟨0, by decide, ?_, 12, by decide,
    by rw [e5_left]; decide +kernel, by rw [d5_left, e5_left]; decide +kernel,
    by rw [d5_left]; exact verifies_encCopy 1 [], by decide +kernel⟩, rfl⟩
  rw [e5_left, image_invalid_iff]
  exact ⟨by decide +kernel, by decide +kernel⟩

/-- State 5 is torn at its world by the lemma the pin of the open rests on: a copy whose blob
logs resizes only, neither its durable bytes nor empty (`tornAt_of_resizes`). -/
theorem state5_tornAt : TornAt w5 uLeft d5 := by
  have hN : Named w5.disk "p-metadata" 0 0 file5 :=
    ⟨rfl, rfl, rfl, rfl, fun j g hj hg => by
      exfalso
      rcases j with _ | _ | j
      · exact hj rfl
      · simp [w5, mkWorld] at hg
      · simp [w5, mkWorld] at hg⟩
  have hd : crashStates w5 d5 :=
    ⟨[], fun _ _ => 0, fun _ _ => Cut.all, fun _ => 0, fun _ => false, ["p-metadata"],
      by simp [w5, inflight_mkWorld], rfl⟩
  exact tornAt_of_resizes hN (fun m hm => ⟨12, by simpa [file5] using hm⟩)
    (by simp [w5, inflight_mkWorld]) hd
    (by rw [d5_left]; decide +kernel)
    (by rw [d5_left]; decide +kernel)

/-- State 5 is excused: copy 1 passes the check and is torn by the definition, though every
mutation of the world landed whole. -/
theorem state5_excused (K : Bytes → Prop) : TornPasses "p" 8 K w5 d5 := by
  refine .inl ⟨leftName, by simp [blobNames, leftName], ?_, state5_tornAt⟩
  have h : blobBytes d5 "p-metadata" leftName = copy1 := by decide +kernel
  show CrcEnds (blobBytes d5 "p-metadata" leftName)
  rw [h]
  exact verifies_encCopy 1 []

/-! ## State 6: state 4 on the blob of a section that holds no item of the view -/

/-- The section key of section 99. -/
def sec99Name : Bytes := #[0, 0, 0, 0, 0, 0, 0, 99]

/-- Section 99 in {p}-blobs: the page of state 4, then the same unsynced write. -/
def file6 : File := { file4 with name := some ⟨"p-blobs", sec99Name⟩ }

def w6 : World := mkWorld [file6] ["p-blobs"]

/-- The crash that keeps the write. -/
def d6 : Disk :=
  w6.disk.crash (fun _ _ => Cut.all) (fun _ => 0) (fun _ => false) ["p-blobs"]

theorem d6_bytes : d6.bytesOf ⟨"p-blobs", sec99Name⟩ = data8 ++ slot0B ++ slot1B := by
  decide +kernel

/-- State 6 passes the page pin of an open, which takes any section key: slot 1 of the page of
section 99 verifies and is torn, since a whole write over part of the slot's unit counts as a
tear. -/
theorem state6_pageTorn : PageTorn 8 "p-blobs" (fun _ => True) w6 d6 := by
  refine ⟨sec99Name, 0, 1, by decide, trivial, by decide, by decide +kernel, ?_, ?_⟩
  · have h : (blobBytes d6 "p-blobs" sec99Name).extract 0 20 = data8 ++ slot0B ++ slot1B := by
      decide +kernel
    rw [h]
    unfold Interface.Journal.SlotCrc Interface.Journal.slotLen Interface.Journal.slotSum
    decide +kernel
  · constructor
    · exact ⟨[], fun _ _ => 0, fun _ _ => Cut.all, fun _ => 0, fun _ => false, ["p-blobs"],
        by simp [w6, inflight_mkWorld], rfl⟩
    · rintro e ⟨order, choices, cuts, pick, bare, parts, hperm, hwhole, rfl, hcov, -⟩ heq
      have ho := order_nil_of_mkWorld hperm
      subst ho
      simp only [Disk.interruptAllWhole] at hcov heq ⊢
      have hu : Interface.Journal.slotUnit 8 "p-blobs" sec99Name 0 1 d6 =
          ⟨⟨"p-blobs", sec99Name⟩, some [(0, 8), (14, 20)]⟩ := by
        unfold Interface.Journal.slotUnit Interface.Journal.slotLen
        congr 1
      rw [hu] at hcov heq
      have hcrash : (w6.disk.crash cuts pick bare parts).files =
          [{ name := some ⟨"p-blobs", sec99Name⟩, version := some 0,
             durable := crashLog (cuts 0) oldPage [.write 4 pageTail false],
             log := [], base := 0, link := .settled, tentative := false,
             lease := .absent }] := by
        simp [Disk.crash, w6, mkWorld, file6, file4, File.resolve, File.crash]
      have hlookup :
          (w6.disk.crash cuts pick bare parts).lookup ⟨"p-blobs", sec99Name⟩ = some 0 := by
        simp [Disk.lookup, hcrash]
      have hbyte_e : (w6.disk.crash cuts pick bare parts).bytesOf ⟨"p-blobs", sec99Name⟩ =
          crashLog (cuts 0) oldPage [.write 4 pageTail false] := by
        simp [Disk.bytesOf, Disk.find, hlookup, hcrash, File.visible, applyLog]
      rcases hwhole 0 0 with hc0 | hc0
      · have hover : Overlaps 4 pageTail.size [(0, 8), (14, 20)] :=
          ⟨(0, 8), by simp, by decide +kernel⟩
        have hcover := hcov 0 0 4 pageTail hlookup (by rfl) hc0 hover
        have hle := (hcover (0, 8) (by simp [CheckedUnit.spans]) (by decide)).1
        omega
      · have hfirst : (crashLog (cuts 0) oldPage [.write 4 pageTail false]).extract 0 8 =
            (data8 ++ slot0B ++ slot1B).extract 0 8 := by
          have h1 : [(w6.disk.crash cuts pick bare parts).bytesOf
                ⟨"p-blobs", sec99Name⟩ |>.extract 0 8,
              (w6.disk.crash cuts pick bare parts).bytesOf
                ⟨"p-blobs", sec99Name⟩ |>.extract 14 20] =
              [d6.bytesOf ⟨"p-blobs", sec99Name⟩ |>.extract 0 8,
               d6.bytesOf ⟨"p-blobs", sec99Name⟩ |>.extract 14 20] := heq
          rw [hbyte_e, d6_bytes] at h1
          exact (List.cons.inj h1).1
        simp only [crashLog_cons, crashLog_nil, Mutation.crash, hc0, Cut.none] at hfirst
        have h4 : ((writeMasked oldPage 4 pageTail (fun _ => false) 0).extract 0 8)[4]! ≠
            ((data8 ++ slot0B ++ slot1B).extract 0 8)[4]! := by decide +kernel
        exact h4 (congrArg (fun a : Bytes => a[4]!) hfirst)

/-- State 6 is excused by the pin of an open (`TornPin`): it takes any section key, since the
open reads every blob of its partitions. -/
theorem state6_open : TornPasses "p" 8 (fun _ => True) w6 d6 := .inr (.inr state6_pageTorn)

/-- Disk `d6` holds one blob, section 99 in {p}-blobs. -/
theorem d6_names : d6.files.map (·.name) = [some ⟨"p-blobs", sec99Name⟩] := by
  decide +kernel

/-- Disk `d6` shows no bytes but under section 99 in {p}-blobs. -/
theorem d6_absent {part : String} {n : Bytes} (h : part ≠ "p-blobs" ∨ n ≠ sec99Name) :
    blobBytes d6 part n = #[] := by
  refine blobBytes_absent fun f hf hn => ?_
  have hm : f.name ∈ d6.files.map (·.name) := List.mem_map_of_mem hf
  rw [d6_names, hn] at hm
  simp only [List.mem_cons, List.not_mem_nil, or_false, Option.some.injEq,
    BlobName.mk.injEq] at hm
  obtain ⟨rfl, rfl⟩ := hm
  rcases h with h | h
  · exact h rfl
  · exact h rfl

/-- State 6 is refused by the pin of a sync or a commit (`TornPinV`) of every view whose items
lie in section 0: the blob of section 99 holds no item of the view. -/
theorem state6_refused {A C : Type} (a : View A C) (ipb : Nat) (hs : a.size < ipb) :
    ¬ TornPasses "p" 8 (a.keys ipb) w6 d6 := by
  rintro (⟨n, -, hc, -⟩ | ⟨n, i, j, -, -, -, hsz, -, -⟩ |
    ⟨n, i, j, -, hk, -, hsz, -, -⟩)
  · rw [d6_absent (.inl (by decide))] at hc
    exact not_crcEnds_empty hc
  · have h0 : (blobBytes d6 "p" n).size = 0 := by rw [d6_absent (.inl (by decide))]; rfl
    omega
  · by_cases hn : n = sec99Name
    · subst hn
      have h99 : Std.beValue sec99Name = 99 := by decide +kernel
      have hdiv : a.size / ipb = 0 := Nat.div_eq_of_lt hs
      have h2 := hk.2
      rw [h99, hdiv] at h2
      omega
    · have h0 : (blobBytes d6 ("p" ++ "-blobs") n).size = 0 := by
        rw [d6_absent (.inr hn)]; rfl
      omega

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
  torn_pin _ _ _ _ _ _ ht := ht.elim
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
