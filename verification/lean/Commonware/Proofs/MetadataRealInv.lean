import Commonware.Proofs.MetadataContract
import Commonware.Proofs.MetadataRealCodec
import Commonware.Glue.Instances
import Commonware.Glue.Drop
import Commonware.Runtime.SizeLaws
import Commonware.Std.BufferLaws
import Commonware.Std.BufferLawsGuar
import Commonware.Std.BufferLawsAlways

/-!
# The real metadata store: handle invariant, abstract state, durable entries

The store is the extracted `Metadata<E, u64, VecU64>` with `E` the model storage of
`Commonware/Glue`. This file holds the definitions every proof about it shares.

```text
 handle (Inner)                              disk
   map            staged entries
   blobs[0]       copy "left"    data  ====  visible bytes of the blob  part/left
   blobs[1]       copy "right"   data  ====  visible bytes of the blob  part/right
   cursor         the copy with the highest version: what a reopen loads
   next_version   version the next commit writes  = version of blobs[cursor] + 1
   key_order_changed (koc)   next_version at the last insert or remove of a key
   modified       per copy: keys whose value may differ from the map

 a copy with koc <= its version is fresh: it was written after the last key change,
 so it holds the keys of the map in map order, at known offsets.
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Inner Wrapper Info)
open Commonware.Std.Collections (lookup find)
open commonware_runtime.iobuf.buf (IoBufMut IoBuf)

/-- The blob type of the model storage is the model blob. Instance search does not unfold
`Storage.Blob Storage` by itself. -/
instance : commonware_runtime.Blob (commonware_runtime.Storage.Blob Storage) :=
  inferInstanceAs (commonware_runtime.Blob Blob)

/-- The blob of the model storage. -/
abbrev SBlob := commonware_runtime.Storage.Blob Storage

/-- The model storage handle owns no resource: dropping it does nothing. -/
scoped instance : core.marker.Destruct Storage := ⟨fun _ => pure ()⟩

/--
Dropping a model blob handle closes it. This holds only for the last owner of an open
(`Commonware/Glue/Drop.lean`). The store owns each of its blob handles alone (no `Arc`, no
clone), so for the drops of the metadata store a drop is a close. The instance is scoped to
this namespace so that proofs of code that shares a blob handle do not pick it up.
-/
scoped instance : core.marker.Destruct Blob := ⟨Blob.close⟩

/-- The blob of the model storage drops as the model blob. -/
scoped instance : core.marker.Destruct SBlob := inferInstanceAs (core.marker.Destruct Blob)

@[simp, wp_simps] theorem sblob_read_at_world (b : Blob) (offset : U64) (len : Usize)
    (options : commonware_runtime.ReadOptions) :
    commonware_runtime.Blob.read_at (Self := SBlob) b offset len options =
      pure (readAtFut b offset len) := rfl

@[simp, wp_simps] theorem sblob_resize (b : Blob) (len : U64) :
    commonware_runtime.Blob.resize (Self := SBlob) b len = pure (resizeFut b len) := rfl

@[simp, wp_simps] theorem sblob_sync (b : Blob) :
    commonware_runtime.Blob.sync (Self := SBlob) b = pure (syncFut b) := rfl

@[simp, wp_simps] theorem sblob_start_sync (b : Blob) :
    commonware_runtime.Blob.start_sync (Self := SBlob) b = pure (startSyncFut b) := rfl

/-- The extracted store at the model storage. -/
abbrev Store := commonware_storage.metadata.storage.Metadata Storage U64 V64

/-- The state behind a store handle. -/
abbrev InnerS := Inner Storage U64 V64

/-- One of the two copies as the handle keeps it. -/
abbrev Wrap := Wrapper Blob U64

/-- The name of the blob of copy `i`: `BLOB_NAMES` (storage.rs:15). -/
def nameOf (i : Nat) : Bytes := if i = 0 then #[108, 101, 102, 116] else #[114, 105, 103, 104, 116]

/-- The names of the copies are within the limits of `Storage` in a partition of at most 255
bytes. -/
theorem namesFit_nameOf {p : String} (hp : p.utf8ByteSize ≤ 255) (i : Nat) :
    namesFit p (some (nameOf i)) = true := by
  refine namesFit_some hp ?_ ?_ <;> (unfold nameOf; split <;> decide)

/-- Some `IoBufMut` exists, by the buffer law `Buf.nonempty_mut`. Only `noCopy` uses it, and
no fact reads its bytes. -/
theorem ioBufMut_nonempty : Nonempty IoBufMut := Buf.nonempty_mut

/-- The copy that an index out of range reads. No handle fact reads any of its fields: a valid
handle has two copies and its cursor names one of them. -/
noncomputable def noCopy : Wrap := ⟨⟨0⟩, 0, ⟨[]⟩, ⟨[]⟩, Classical.choice ioBufMut_nonempty⟩

/-- Copy `i` of the handle. An index out of range reads `noCopy`. -/
noncomputable def copy (s : InnerS) (i : Nat) : Wrap := s.state.blobs.getD i noCopy

/-- The index of the copy a reopen loads. -/
def cur (s : InnerS) : Nat := s.state.cursor.val.toNat

/-- The index of the copy the next commit writes. -/
def tgt (s : InnerS) : Nat := 1 - cur s

/-- The store fits one blob page: at most 240 entries, 12 + 17 * 240 = 4092 bytes. -/
def Small (s : InnerS) : Prop := s.map.entries.length ≤ 240

/-- The entries in memory. -/
def stagedOf (s : InnerS) : Entries U64 V64 := fun k => lookup k s.map.entries

/-! ## The bytes of the copies in a world

A handle keeps the bytes of each copy in an `IoBufMut` (`Wrapper.data`, storage.rs:30-37). The
generated buffer keeps its bytes in the heap of the world, so the bytes of a copy are read in
a world through `Std/BufferLaws.lean`.
-/

/-- The bytes of copy 0 and copy 1. -/
abbrev Copies := Nat → Bytes

/-- The bytes the buffer of copy `i` shows in `w`, empty for a buffer that shows none. -/
noncomputable def copiesOf (w : World) (s : InnerS) : Copies := fun i =>
  (Buf.view w (.mut (copy s i).data)).getD #[]


/-- The buffers of the two copies of the handle. -/
noncomputable def bufsOf (s : InnerS) : List Buf.Handle :=
  [.mut (copy s 0).data, .mut (copy s 1).data]

theorem mem_bufsOf {s : InnerS} {i : Nat} (hi : i < 2) :
    Buf.Handle.mut (copy s i).data ∈ bufsOf s := by
  match i, hi with
  | 0, _ => exact List.mem_cons_self ..
  | 1, _ => exact List.mem_cons_of_mem _ (List.mem_cons_self ..)

/-- In world `w` the buffers of the two copies are valid together with the handles `hs` the
caller holds, and they show the bytes `cb`. -/
structure BufShows (w : World) (s : InnerS) (hs : List Buf.Handle) (cb : Copies) : Prop where
  bufs : Buf.Bufs w (bufsOf s ++ hs)
  shows : ∀ i, i < 2 → Buf.view w (.mut (copy s i).data) = some (cb i)

/-- Valid buffers of the copies show the bytes of the world. -/
theorem bufShows_of_bufs {w : World} {s : InnerS} {hs : List Buf.Handle}
    (hb : Buf.Bufs w (bufsOf s ++ hs)) : BufShows w s hs (copiesOf w s) := by
  refine ⟨hb, fun i hi => ?_⟩
  have hb2 : Buf.Bufs w (.mut (copy s 0).data :: .mut (copy s 1).data :: hs) := hb
  have hfront : ∃ hs', Buf.Bufs w (.mut (copy s i).data :: hs') := by
    match i, hi with
    | 0, _ => exact ⟨_, hb2⟩
    | 1, _ => exact ⟨_, Buf.perm hb2 (List.Perm.swap _ _ hs)⟩
  obtain ⟨_, hf⟩ := hfront
  obtain ⟨a, ha⟩ := Option.isSome_iff_exists.mp (Buf.mut_view hf).2.2
  simp only [copiesOf, ha, Option.getD_some]

/-- The bytes the buffers show are the bytes of the world. -/
theorem BufShows.copiesOf {w : World} {s : InnerS} {hs : List Buf.Handle} {cb : Copies}
    (h : BufShows w s hs cb) {i : Nat} (hi : i < 2) :
    copiesOf w s i = cb i := by
  simp only [Real.copiesOf, h.shows i hi, Option.getD_some]

/-- The buffer of copy `i` comes first in a list of valid handles. -/
theorem BufShows.bufs_at {w : World} {s : InnerS} {hs : List Buf.Handle} {cb : Copies}
    (h : BufShows w s hs cb) {i : Nat} (hi : i < 2) :
    ∃ hs', Buf.Bufs w (.mut (copy s i).data :: hs') := by
  have hb : Buf.Bufs w (.mut (copy s 0).data :: .mut (copy s 1).data :: hs) := h.bufs
  match i, hi with
  | 0, _ => exact ⟨_, hb⟩
  | 1, _ => exact ⟨_, Buf.perm hb (List.Perm.swap _ _ hs)⟩

/-- The length field of the buffer of copy `i` is the size of its bytes. -/
theorem BufShows.size {w : World} {s : InnerS} {hs : List Buf.Handle} {cb : Copies}
    (h : BufShows w s hs cb) {i : Nat} (hi : i < 2) :
    (cb i).size = Buf.len (copy s i).data := by
  obtain ⟨_, hb⟩ := h.bufs_at hi
  exact Buf.view_size hb (h.shows i hi)

/-- A step of another task keeps the bytes of the copies. -/
theorem BufShows.rely {w w' : World} {s : InnerS} {hs : List Buf.Handle} {cb : Copies}
    (h : BufShows w s hs cb) (hr : Buf.Rely (bufsOf s ++ hs) w w') :
    BufShows w' s hs cb := by
  obtain ⟨hb, hu⟩ := Buf.rely h.bufs hr
  exact ⟨hb, fun i hi => (hu _ (List.mem_append_left _ (mem_bufsOf hi))).trans (h.shows i hi)⟩

/-- An effect that keeps the cells the buffers read keeps the bytes of the copies. -/
theorem BufShows.frame {w w' : World} {s : InnerS} {hs : List Buf.Handle} {cb : Copies}
    (h : BufShows w s hs cb) (hk : Buf.Keeps (Buf.foot w (bufsOf s ++ hs)) w w') :
    BufShows w' s hs cb := by
  obtain ⟨hb, hu⟩ := Buf.frame h.bufs hk
  exact ⟨hb, fun i hi => (hu _ (List.mem_append_left _ (mem_bufsOf hi))).trans (h.shows i hi)⟩

/-- The entries of copy `i` as a reopen reads them from its bytes. -/
def entriesAt (cb : Copies) (i : Nat) : List KV := (copyOf (cb i)).2

/-- A reopen loads the bytes `b` of a copy: they are empty, or they pass validation and decode
(storage.rs:158-230). -/
def Loads (b : Bytes) : Prop := ∃ ver raw, image b = .valid ver raw

/--
The copy `wr` with bytes `b` was written after the last key change of the map `m`: the bytes
encode the entries `es`, which have the keys of `m` in the same order and differ from `m` only
at modified keys. `lengths` holds the offset and the length of each value.
-/
structure FreshAt (m : List KV) (wr : Wrap) (b : Bytes) (es : List KV) : Prop where
  data : b = encCopy wr.version es
  keys : es.map Prod.fst = m.map Prod.fst
  same : ∀ (i : Nat) (e : KV), m[i]? = some e → e.1 ∉ wr.modified.items → es[i]? = some e
  mod : ∀ k ∈ wr.modified.items, k ∈ m.map Prod.fst
  lens : ∀ (i : Nat) (e : KV), es[i]? = some e →
    find e.1 wr.lengths.entries = some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩

/--
The handle is well formed and its copies hold the bytes `cb`. No world and no buffer is
involved.

```text
 next    next_version = version of blobs[cursor] + 1
 wins    a reopen picks blobs[cursor]: right only with the strictly higher version
 step    the two versions are consecutive, or a key changed after the last commit
 sub     a key modified in blobs[cursor] is modified in the other copy
 size    the bytes of each copy fit a usize
 ver     a reopen reads the version of each copy from its bytes
 fresh   a copy written after the last key change encodes the map (FreshAt)
 loads   a reopen loads each copy: init resets a copy that fails validation, and a commit
         writes a whole encoded copy
```
-/
structure ValidAt (s : InnerS) (cb : Copies) : Prop where
  two : s.state.blobs.size = 2
  cursor : cur s < 2
  sorted : (s.map.entries.map Prod.fst).Pairwise (· < ·)
  next : s.state.next_version.toNat = (copy s (cur s)).version.toNat + 1
  wins : if cur s = 0 then (copy s 1).version ≤ (copy s 0).version
    else (copy s 0).version < (copy s 1).version
  step : (copy s (tgt s)).version.toNat + 1 = (copy s (cur s)).version.toNat ∨
    (copy s (cur s)).version < s.state.key_order_changed
  koc : s.state.key_order_changed ≤ s.state.next_version
  sub : ∀ k ∈ (copy s (cur s)).modified.items, k ∈ (copy s (tgt s)).modified.items
  size : ∀ i, i < 2 → (cb i).size < 2 ^ 63
  ver : ∀ i, i < 2 → (copyOf (cb i)).1 = (copy s i).version
  fresh : ∀ i, i < 2 → s.state.key_order_changed ≤ (copy s i).version →
    ∃ es, FreshAt s.map.entries (copy s i) (cb i) es
  loads : ∀ i, i < 2 → Loads (cb i)

/-- The handle is well formed in `w`: with the bytes its buffers show there. -/
abbrev Valid (w : World) (s : InnerS) : Prop := ValidAt s (copiesOf w s)

/-- Only the bytes of the two copies matter. -/
theorem ValidAt.congr {s : InnerS} {cb cb' : Copies} (h : ValidAt s cb)
    (he : ∀ i, i < 2 → cb' i = cb i) : ValidAt s cb' :=
  ⟨h.two, h.cursor, h.sorted, h.next, h.wins, h.step, h.koc, h.sub,
    fun i hi => he i hi ▸ h.size i hi, fun i hi => he i hi ▸ h.ver i hi,
    fun i hi hk => he i hi ▸ h.fresh i hi hk, fun i hi => he i hi ▸ h.loads i hi⟩


/-- An effect that keeps the cells the buffers of the copies read keeps the handle valid, the
buffers valid and the bytes they show. -/
theorem Valid.frame {w w' : World} {s : InnerS} {hs : List Buf.Handle} (hv : Valid w s)
    (hb : BufShows w s hs (copiesOf w s)) (hk : Buf.Keeps (Buf.foot w (bufsOf s ++ hs)) w w') :
    Valid w' s ∧ BufShows w' s hs (copiesOf w' s) ∧
      ∀ i, i < 2 → copiesOf w' s i = copiesOf w s i := by
  have hb' := hb.frame hk
  have he : ∀ i, i < 2 → copiesOf w' s i = copiesOf w s i := fun i hi => hb'.copiesOf hi
  refine ⟨hv.congr he, ⟨hb'.bufs, fun i hi => ?_⟩, he⟩
  rw [he i hi]
  exact hb'.shows i hi

/-- The bytes of the copies read only the buffers of the copies. -/
theorem copiesOf_congr {w : World} {s s' : InnerS}
    (hd : ∀ i, (copy s' i).data = (copy s i).data) :
    copiesOf w s' = copiesOf w s := by
  funext i
  simp only [copiesOf, hd]

/-- `BufShows` reads only the buffers of the copies. -/
theorem BufShows.congr {w : World} {s s' : InnerS} {hs : List Buf.Handle} {cb : Copies}
    (h : BufShows w s hs cb) (hd : ∀ i, (copy s' i).data = (copy s i).data) :
    BufShows w s' hs cb := by
  have he : bufsOf s' = bufsOf s := by simp only [bufsOf, hd]
  exact ⟨he ▸ h.bufs, fun i hi => by rw [hd]; exact h.shows i hi⟩

/-- The entries of copy `i` as a reopen reads them from the bytes its buffer shows in `w`. -/
noncomputable def entriesOf (w : World) (s : InnerS) (i : Nat) : List KV :=
  (copyOf (copiesOf w s i)).2

/-- The bytes the next commit writes: the staged entries under the next version. -/
def newBytes (s : InnerS) : Bytes := encCopy s.state.next_version s.map.entries

/-- What a handle stands for. The headroom counts the commits before `next_version + 1`
overflows (storage.rs:383). -/
def absOf (s : Store) : State U64 V64 Unit where
  staged := stagedOf s._0
  home := ⟨s._0.partition, ()⟩
  headroom := 2 ^ 64 - 1 - s._0.state.next_version.toNat

/-- The entries a started sync that was not observed writes: those the buffer of the copy at the
cursor shows in `w`. -/
noncomputable def inflightOf (s : Store) (w : World) : Option (Entries U64 V64) :=
  if s._0.state.pending.isSome then some fun k => lookup k (entriesOf w s._0 (cur s._0)) else none

/-! ## The disk side -/

/-- The bytes of copy `i` of the store in partition `part`. A missing blob reads empty. -/
def copyBytes (d : Disk) (part : String) (i : Nat) : Bytes :=
  match d.find ⟨part, nameOf i⟩ with
  | some (_, f) => f.visible
  | none => #[]

/-- The entries a reopen of the store in partition `part` loads from disk `d`. -/
def durableOf (part : String) (d : Disk) : Entries U64 V64 := fun k =>
  lookup k (pick (copyOf (copyBytes d part 0)) (copyOf (copyBytes d part 1)))

/-- `Metadata::init` reads the copies of the store in partition `part` on `d` and does not
panic: each copy is shorter than 2^63 bytes, so the read of the whole copy can return Ok (a
read of more than `bufMax` bytes replies `OffsetOverflow`), and has a version below
`u64::MAX`, so the next version exists (storage.rs:126). A copy that fails validation counts
as version 0. Every copy of a reachable disk is that short (`copyBytes_size_lt`). -/
def InitRoom (part : String) (d : Disk) : Prop :=
  ∀ i, i < 2 → (copyBytes d part i).size < 2 ^ 63 ∧
    (copyOf (copyBytes d part i)).1.toNat + 1 < 2 ^ 64

/-- A reopen of the store in partition `part` on disk `d` returns a handle: `init` does not
return `Error::Corruption` (`reopenOf`) and does not panic (`InitRoom`). `durableOf` is what
that handle holds. -/
def Opens (part : String) (d : Disk) : Prop :=
  reopenOf (copyBytes d part 0) (copyBytes d part 1) ≠ .corrupt ∧ InitRoom part d

/-- The bytes of the two copies of the store in partition `part` on disk `d`: all that a
reopen reads. `durableOf` and `Opens` are functions of them. -/
def copiesView (part : String) (d : Disk) : Bytes × Bytes :=
  (copyBytes d part 0, copyBytes d part 1)

/-- Copy `i` of a pair of copies (copy 0, copy 1): copy 1 for every `i` other than 0. -/
def copyIn (c : Bytes × Bytes) (i : Nat) : Bytes := if i = 0 then c.1 else c.2

theorem copyIn_copiesView {part : String} {d : Disk} {i : Nat} (hi : i < 2) :
    copyIn (copiesView part d) i = copyBytes d part i := by
  rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;> rfl

theorem copyBytes_of_copies {part : String} {d d' : Disk}
    (h : copiesView part d' = copiesView part d) {i : Nat} (hi : i < 2) :
    copyBytes d' part i = copyBytes d part i := by
  rw [← copyIn_copiesView hi, h, copyIn_copiesView hi]

/-- A copy that loads the same and is no longer keeps `init` from panicking. -/
theorem InitRoom.of_le {part : String} {d d' : Disk} (h : InitRoom part d)
    (hle : ∀ i, i < 2 → copyOf (copyBytes d' part i) = copyOf (copyBytes d part i) ∧
      (copyBytes d' part i).size ≤ (copyBytes d part i).size) : InitRoom part d' :=
  fun i hi => ⟨Nat.lt_of_le_of_lt (hle i hi).2 (h i hi).1, by rw [(hle i hi).1]; exact (h i hi).2⟩

/-- Each copy of a disk whose blobs fit in a file is shorter than 2^63 bytes. Every reachable
disk is such a disk (`Disk.Reachable.sizeOk`). -/
theorem copyBytes_size_lt {d : Disk} (hd : d.SizeOk) (part : String) (i : Nat) :
    (copyBytes d part i).size < 2 ^ 63 := by
  unfold copyBytes
  split
  · rename_i id f hf
    have := hd.visible (List.mem_of_getElem? (Disk.find_some hf).1)
    unfold dataOffset fileMax at this
    omega
  · simp

/--
On a disk whose blobs fit in a file, `Opens` is the reopen check and the version clause alone:
its size clause holds there. So a premise `Opens` of a crash state of a reachable disk asks
nothing about sizes.
-/
theorem opens_iff_of_sizeOk {part : String} {d : Disk} (hd : d.SizeOk) :
    Opens part d ↔ reopenOf (copyBytes d part 0) (copyBytes d part 1) ≠ .corrupt ∧
      ∀ i, i < 2 → (copyOf (copyBytes d part i)).1.toNat + 1 < 2 ^ 64 :=
  ⟨fun h => ⟨h.1, fun i hi => (h.2 i hi).2⟩,
    fun h => ⟨h.1, fun i hi => ⟨copyBytes_size_lt hd part i, h.2 i hi⟩⟩⟩

/-- A disk with the bytes of the copies of a disk that reopens reopens. -/
theorem Opens.of_bytes {part : String} {d d' : Disk} (h : Opens part d)
    (hc : ∀ i, copyBytes d' part i = copyBytes d part i) : Opens part d' :=
  ⟨by rw [hc, hc]; exact h.1, h.2.of_le fun i _ => ⟨by rw [hc], Nat.le_of_eq (by rw [hc])⟩⟩

/-- Disks with the same copies load the same entries. -/
theorem durableOf_copies {part : String} {d d' : Disk}
    (h : copiesView part d' = copiesView part d) : durableOf part d' = durableOf part d := by
  have h0 : copyBytes d' part 0 = copyBytes d part 0 := congrArg Prod.fst h
  have h1 : copyBytes d' part 1 = copyBytes d part 1 := congrArg Prod.snd h
  unfold durableOf
  rw [h0, h1]

/-- Disks with the same copies reopen alike. -/
theorem opens_copies {part : String} {d d' : Disk}
    (h : copiesView part d' = copiesView part d) : Opens part d' ↔ Opens part d := by
  have hall : ∀ i, i < 2 → copyOf (copyBytes d' part i) = copyOf (copyBytes d part i) ∧
      (copyBytes d' part i).size ≤ (copyBytes d part i).size := fun i hi =>
    ⟨by rw [copyBytes_of_copies h hi], Nat.le_of_eq (by rw [copyBytes_of_copies h hi])⟩
  have hall' : ∀ i, i < 2 → copyOf (copyBytes d part i) = copyOf (copyBytes d' part i) ∧
      (copyBytes d part i).size ≤ (copyBytes d' part i).size := fun i hi =>
    ⟨(hall i hi).1.symm, Nat.le_of_eq (by rw [copyBytes_of_copies h hi])⟩
  unfold Opens
  rw [copyBytes_of_copies h (by decide : 0 < 2), copyBytes_of_copies h (by decide : 1 < 2)]
  exact and_congr_right fun _ => ⟨fun hr => hr.of_le hall', fun hr => hr.of_le hall⟩

/-- Every crash state of `w'` shows the copies of a crash state of `w`, so it shows its
entries. -/
theorem _root_.Commonware.Proofs.Metadata.Old.copies_durable {part : String} {w w' : World}
    (h : Old (copiesView part) w w') : Old (durableOf part) w w' := fun d' hd' =>
  let ⟨d, hd, he⟩ := h d' hd'
  ⟨d, hd, durableOf_copies he⟩

/-- A crash invariant that holds of a disk when it holds of a disk with the same copies is
kept by a step that shows old copies. -/
theorem _root_.Commonware.Proofs.Metadata.Old.copies_keep {part : String} {w w' : World}
    (h : Old (copiesView part) w w') {Q : Disk → Prop}
    (hQ : ∀ d d', copiesView part d' = copiesView part d → Q d → Q d')
    (hold : CrashSafe Q w) : CrashSafe Q w' := fun d' hd' =>
  let ⟨d, hd, he⟩ := h d' hd'
  hQ d d' he (hold d hd)

/-- A step that shows old copies keeps "every crash state reopens". -/
theorem _root_.Commonware.Proofs.Metadata.Old.copies_opens {part : String} {w w' : World}
    (h : Old (copiesView part) w w') (hold : CrashSafe (Opens part) w) :
    CrashSafe (Opens part) w' :=
  h.copies_keep (fun _ _ he hd => (opens_copies he).mpr hd) hold

/-- A step that shows old copies keeps "every crash state reopens, or shows copies of `T`". -/
theorem _root_.Commonware.Proofs.Metadata.Old.copies_opensOr {part : String} {w w' : World}
    (h : Old (copiesView part) w w') {T : Bytes × Bytes → Prop}
    (hold : CrashSafe (fun d => Opens part d ∨ T (copiesView part d)) w) :
    CrashSafe (fun d => Opens part d ∨ T (copiesView part d)) w' :=
  h.copies_keep (fun _ _ he hd => by
    rw [opens_copies he, he]
    exact hd) hold

/-- A step that shows old copies keeps "every crash state shows entries of `P`, or copies of
`T`". -/
theorem _root_.Commonware.Proofs.Metadata.Old.copies_or {part : String} {w w' : World}
    (h : Old (copiesView part) w w') {P : Entries U64 V64 → Prop} {T : Bytes × Bytes → Prop}
    (hold : CrashSafe (fun d => P (durableOf part d) ∨ T (copiesView part d)) w) :
    CrashSafe (fun d => P (durableOf part d) ∨ T (copiesView part d)) w' :=
  h.copies_keep (fun _ _ he hd => by
    rw [durableOf_copies he, he]
    exact hd) hold

theorem Loads.ne_corrupt {b : Bytes} (h : Loads b) : image b ≠ .corrupt := by
  obtain ⟨_, _, h⟩ := h
  rw [h]
  exact fun h => nomatch h

theorem Loads.ne_invalid {b : Bytes} (h : Loads b) : image b ≠ .invalid := by
  obtain ⟨_, _, h⟩ := h
  rw [h]
  exact fun h => nomatch h

/-- Bytes that fail the checksum test are empty or fail validation: they never corrupt. -/
theorem image_ne_corrupt {b : Bytes} (h : ¬Verifies b) : image b ≠ .corrupt := by
  unfold image
  by_cases hz : b.size = 0
  · rw [if_pos hz]
    exact fun h => nomatch h
  · rw [if_neg hz, if_neg h]
    exact fun h => nomatch h

/-- A reopen returns a handle when one copy loads and the other does not corrupt. -/
theorem reopenOf_ne_corrupt {c0 c1 : Bytes}
    (h : Loads c0 ∧ image c1 ≠ .corrupt ∨ Loads c1 ∧ image c0 ≠ .corrupt) :
    reopenOf c0 c1 ≠ .corrupt := by
  unfold reopenOf
  rw [if_neg]
  · exact fun h => nomatch h
  · rcases h with ⟨h0, h1⟩ | ⟨h1, h0⟩
    · exact fun h => h.elim h0.ne_corrupt (fun h => h.elim h1 fun h => h0.ne_invalid h.1)
    · exact fun h => h.elim h0 (fun h => h.elim h1.ne_corrupt fun h => h1.ne_invalid h.2)

/-- When a reopen returns a handle and one copy fails validation, the other copy loads. -/
theorem loads_of_reopenOf {c0 c1 : Bytes} (h : reopenOf c0 c1 ≠ .corrupt) :
    (image c0 = .invalid → Loads c1) ∧ (image c1 = .invalid → Loads c0) := by
  unfold reopenOf at h
  have hn : ¬(image c0 = .corrupt ∨ image c1 = .corrupt ∨
      (image c0 = .invalid ∧ image c1 = .invalid)) := fun hc => h (if_pos hc)
  refine ⟨fun h0 => ?_, fun h1 => ?_⟩
  · cases h1 : image c1 with
    | valid v raw => exact ⟨v, raw, h1⟩
    | invalid => exact absurd (.inr (.inr ⟨h0, h1⟩)) hn
    | corrupt => exact absurd (.inr (.inl h1)) hn
  · cases h0 : image c0 with
    | valid v raw => exact ⟨v, raw, h0⟩
    | invalid => exact absurd (.inr (.inr ⟨h0, h1⟩)) hn
    | corrupt => exact absurd (.inl h0) hn

/--
File `f` of disk `d` is the blob of copy `i` with bytes `b`: open, linked under its name, the
only file a crash can link under that name, and showing `b`. Its log holds only writes with the
SYNC option, so every crash state shows the same bytes. The last of them writes all of `b` at
offset 0, so a later write over the blob that a crash drops leaves no older write in view.
-/
structure HoldsCopy (d : Disk) (part : String) (i : Nat) (wr : Wrap) (b : Bytes) (f : File) :
    Prop where
  file : d.files[wr.blob.id]? = some f
  name : f.name = some ⟨part, nameOf i⟩
  link : f.link = .settled
  tentative : f.tentative = false
  held : f.lease = .held
  alone : ∀ j g, j ≠ wr.blob.id → d.files[j]? = some g →
    g.name ≠ some ⟨part, nameOf i⟩ ∧ g.link ≠ .unsettled ⟨part, nameOf i⟩
  bytes : f.visible = b
  pinned : ∀ m ∈ f.log, m.pinned = true
  last : f.log = [] ∨ ∃ pre, f.log = pre ++ [.write 0 b true]

/--
The handle is usable in this world and no started sync is unobserved: the world is idle, the
buffers of the copies are valid and both blobs show the bytes the buffers show.
-/
structure LiveIdle (s : Store) (w : World) : Prop where
  valid : Valid w s._0
  idle : w.pending = []
  fresh : w.Fresh
  quiet : s._0.state.pending = none
  copies : ∀ i, i < 2 →
    ∃ f, HoldsCopy w.disk s._0.partition i (copy s._0 i) (copiesOf w s._0 i) f
  shows : BufShows w s._0 [] (copiesOf w s._0)

/-! ## The provisos -/

/-- What a commit leaves in the log of the target blob until a sync covers it: the write of
the new copy, and a resize when the new copy is shorter. -/
def commitLog (old new : Bytes) : List Mutation :=
  .write 0 new false :: (if new.size < old.size then [.resize new.size] else [])

/--
The CRC proviso for one commit that replaces the bytes `old` by `new`: a torn image that
verifies is `old` or `new`. The torn images are the crash contents of the commit log: any
subset of the bytes of `new` over `old`, at any length between, then cut at any length down
to that of `new` when the copy shrinks.
-/
def TornFree (old new : Bytes) : Prop :=
  ∀ t, crashContents old (commitLog old new) t → Verifies t → t = old ∨ t = new

/--
The proviso for the reset of a copy that fails validation (storage.rs:238-242): in no crash
state does a nonempty proper prefix of such a copy verify. A crash can stop the reset at any
length, and a prefix that verified would be loaded by the next reopen.
-/
def ResetSafe (part : String) (w : World) : Prop :=
  ∀ d, crashStates w d → ∀ i, i < 2 → image (copyBytes d part i) = .invalid →
    ∀ m, 0 < m → m < (copyBytes d part i).size → ¬Verifies ((copyBytes d part i).extract 0 m)

/-! ## Destructors and sync handles -/

/-- The drop of the wrappers of the copies by their generated drop glue: the drop of
`[Wrapper; 2]`, first to last, each wrapper its own stack entry (`Std.dropSlice`). Each closes
its blob and releases its buffer (`wp_drop_wrap`). -/
def dropWraps (l : List Wrap) : M Unit := Commonware.Std.dropSlice l

/-- The buffer handles of the wrappers `l`. -/
def dataOf (l : List Wrap) : List Buf.Handle := l.map fun wr => .mut wr.data

/-- The buffers of the wrappers of a handle with two copies are the buffers of its copies. -/
theorem dataOf_blobs {s : InnerS} (h : s.state.blobs.size = 2) :
    dataOf s.state.blobs.toList = bufsOf s := by
  obtain ⟨b0, b1, hb⟩ : ∃ b0 b1, s.state.blobs = #[b0, b1] := by
    rcases hbl : s.state.blobs with ⟨l⟩
    rw [hbl] at h
    rcases l with _ | ⟨b0, _ | ⟨b1, _ | ⟨b2, l⟩⟩⟩ <;> simp at h
    exact ⟨b0, b1, rfl⟩
  simp [dataOf, bufsOf, copy, hb]

/-- The completion a store keeps of a started sync. -/
abbrev Completion := futures_util.future.future.shared.Shared (Future (RRes Unit))

/-- The handle of a started sync. -/
abbrev SyncHandle := commonware_runtime.utils.handle.Handle Unit

/-! ## What a commit sends to storage -/

/-- The requests of one commit, as `write_next_version` decides them (storage.rs:371-582). -/
inductive Plan where
  /-- Nothing to write: the copy a reopen loads holds the staged entries (392-394). -/
  | skip
  /-- One write of the whole copy at offset 0 (446-454, 544-548, 561-573). -/
  | whole (bytes : Bytes)
  /-- A write of the whole copy, then a resize to its length (549-559). -/
  | shrink (bytes : Bytes)

/-- No key was inserted or removed since both copies were written (storage.rs:392, 407). -/
def keyStable (s : InnerS) : Prop := s.state.key_order_changed < (copy s (cur s)).version

noncomputable instance (s : InnerS) : Decidable (keyStable s) := by unfold keyStable; infer_instance

/-- The plan of the next commit of a store that fits one blob page. It reads the length of the
buffer of the target copy, a field of the handle (`Buf.len`). -/
noncomputable def planOf (s : InnerS) : Plan :=
  if keyStable s then
    if (copy s (tgt s)).modified.items.isEmpty then .skip else .whole (newBytes s)
  else if (newBytes s).size < Buf.len (copy s (tgt s)).data then .shrink (newBytes s)
  else .whole (newBytes s)

/-- The end of a commit: a pipelined commit starts a sync, another one is done. -/
def syncOps (b : Blob) (pipelined : Bool) : M (RRes (Option SyncHandle)) :=
  if pipelined then do
    let h ← startSyncFut b
    pure (.Ok (some h))
  else pure (.Ok none)

/-- `Plan.whole`: one write, with the SYNC option unless the commit is pipelined. -/
def wholeOps (b : Blob) (bytes : Bytes) (pipelined : Bool) : M (RRes (Option SyncHandle)) := do
  match ← writeFut b 0 bytes (!pipelined) with
  | .Err e => pure (.Err e)
  | .Ok _ => syncOps b pipelined

/-- `Plan.shrink`: write, resize, then a sync that is awaited unless the commit is pipelined. -/
def shrinkOps (b : Blob) (bytes : Bytes) (pipelined : Bool) : M (RRes (Option SyncHandle)) := do
  match ← writeFut b 0 bytes false with
  | .Err e => pure (.Err e)
  | .Ok _ =>
    match ← resizeFut b bytes.size.toUInt64 with
    | .Err e => pure (.Err e)
    | .Ok _ =>
      if pipelined then syncOps b true
      else do
        match ← syncFut b with
        | .Err e => pure (.Err e)
        | .Ok _ => pure (.Ok none)

/-! ## The handle after a commit -/

/-- The handle of a commit that started no sync: `Handle::ready(Ok(()))` (storage.rs:587). -/
def readyHandle : SyncHandle := ⟨commonware_runtime.utils.handle.Handle.readyFut (.Ok ())⟩

/-- The handle `record_pending` returns for the sync a commit started, if any
(storage.rs:585-593). -/
def handleOf : Option SyncHandle → SyncHandle
  | none => readyHandle
  | some h => ⟨h.fut⟩

/-- The two handles keep the same blob handles. -/
def SameBlobs (s s' : InnerS) : Prop :=
  s'.state.blobs.toList.map (·.blob) = s.state.blobs.toList.map (·.blob)

/-- A handle with the blob handles of one with two copies has two copies. -/
theorem SameBlobs.two {s s' : InnerS} (h : SameBlobs s s') (h2 : s.state.blobs.size = 2) :
    s'.state.blobs.size = 2 := by
  have hl := congrArg List.length h
  simp only [List.length_map, Array.length_toList] at hl
  omega

/--
`s'` is `s` after a commit that wrote the target copy and started the sync `sy`, if any. The
bytes of the copies are those the buffers of `s'` show in `w`: the new copy for the target, and
`kb`, the bytes the kept copy showed before the commit, for the other.

```text
 before   blobs[cursor]  version v      blobs[target]  some older copy
 after    blobs[target'] unchanged      blobs[cursor'] version v + 1, bytes newBytes s
          cursor' = target, next_version' = next_version + 1, map unchanged
```
-/
structure Committed (w : World) (s s' : InnerS) (kb : Bytes) (sy : Option SyncHandle) :
    Prop where
  valid : Valid w s'
  map : s'.map = s.map
  partition : s'.partition = s.partition
  cursor : cur s' = tgt s
  next : s'.state.next_version.toNat = s.state.next_version.toNat + 1
  kept : copy s' (cur s) = copy s (cur s)
  blob : (copy s' (tgt s)).blob = (copy s (tgt s)).blob
  data : copiesOf w s' (tgt s) = newBytes s
  pending : s'.state.pending = sy.map fun h => ⟨h.fut⟩
  shows : BufShows w s' [] (copiesOf w s')
  kept_bytes : copiesOf w s' (cur s) = kb

/--
What the requests of a commit from `w0` must establish so that `write_next_version`
establishes `Q`. After the requests the code runs buffer code before it returns: after Ok it
turns the written buffer back into the buffer of the target copy, after an error it drops the
written buffer. Buffer code changes nothing but cells (`Stays`), so `Q` is owed in every such
world after the requests. After Ok it is owed for every handle a commit can leave, after an error
for every handle with the same blob handles. Both get the buffers of the handle left, valid with
the handles `fr` the caller holds besides the store, and the frame of the commit: `fr` are
spared and show their bytes of `w0`, no other cell of `w0` than those of the copies' buffers
changed, and the buffers of the handle left reach those cells or new ones.
-/
def commitPost (fr : List Buf.Handle) (w0 : World) (s : InnerS)
    (Q : Post (RRes SyncHandle × InnerS)) : Post (RRes (Option SyncHandle)) where
  ok r w' :=
    match r with
    | .Ok sy => ∀ s' w'', (∃ hs, Buf.Stays (Buf.foot w' hs) w' w'') →
        Committed w'' s s' (copiesOf w0 s (cur s)) sy →
        Buf.Bufs w'' (bufsOf s' ++ fr) → Buf.Spared fr w0 w'' → Buf.Unmoved fr w0 w'' →
        Buf.CellsOut (Buf.foot w0 (bufsOf s)) w0 w'' →
        Buf.FootFrom (Buf.foot w0 (bufsOf s)) w0 w'' (bufsOf s') →
        Q.ok (.Ok (handleOf sy), s') w''
    | .Err e => ∀ s' w'', (∃ hs, Buf.Stays (Buf.foot w' hs) w' w'') → SameBlobs s s' →
        Buf.Bufs w'' (bufsOf s' ++ fr) → Buf.Spared fr w0 w'' → Buf.Unmoved fr w0 w'' →
        Buf.CellsOut (Buf.foot w0 (bufsOf s)) w0 w'' →
        Buf.FootFrom (Buf.foot w0 (bufsOf s)) w0 w'' (bufsOf s') → Q.ok (.Err e, s') w''
  panic := Q.panic
  crash := Q.crash
  div := Q.div

/-! ## The worlds buffer code leaves -/

/-- `w1` is `w` after buffer code on the handles `src` and on handles made from them, that held
the handles `hs` aside: nothing but cells and the oracle position changed, of the cells of `w`
only those of `src`, and `hs` are valid in `w` and `w1`, spared and show their bytes of `w`. -/
structure Aside (src hs : List Buf.Handle) (w w1 : World) : Prop where
  stays : Buf.Stays (Buf.foot w src) w w1
  bufs : Buf.Bufs w1 hs
  unmoved : Buf.Unmoved hs w w1
  spared : Buf.Spared hs w w1
  bufs0 : Buf.Bufs w hs

/-- Handles at the end of a valid list are valid. -/
theorem bufs_left {w : World} {hs : List Buf.Handle} :
    ∀ {fr : List Buf.Handle}, Buf.Bufs w (hs ++ fr) → Buf.Bufs w hs
  | [], h => by rw [List.append_nil] at h; exact h
  | x :: fr, h => bufs_left (Buf.forget (Buf.perm h (List.perm_middle (a := x))))

/-- Handles at the start of a valid list are valid. -/
theorem bufs_right {w : World} : ∀ {hs fr : List Buf.Handle}, Buf.Bufs w (hs ++ fr) → Buf.Bufs w fr
  | [], _, h => h
  | _ :: hs, _, h => bufs_right (hs := hs) (Buf.forget h)

theorem Aside.refl {src hs : List Buf.Handle} {w : World} (hb : Buf.Bufs w hs) :
    Aside src hs w w :=
  ⟨Buf.stays_refl _ _, hb, fun _ _ => rfl, Buf.spared_refl _ _, hb⟩

/-- One more buffer call on handles `xs` made from `src` and new cells, that spared `hs`, kept
their bytes and made `x`. -/
theorem Aside.spare {src hs xs : List Buf.Handle} {w w1 w2 : World} {x : Buf.Handle}
    (h : Aside src hs w w1) (hx : Buf.FootFrom (Buf.foot w src) w w1 xs)
    (hs2 : Buf.Stays (Buf.foot w1 xs) w1 w2) (hb : Buf.Bufs w2 (x :: hs))
    (hk : Buf.Spared hs w1 w2) (hu : Buf.Unmoved hs w1 w2) : Aside src hs w w2 :=
  ⟨h.stays.step hx hs2, Buf.forget hb, fun y hy => (hu y hy).trans (h.unmoved y hy),
    h.spared.trans hk, h.bufs0⟩

/-- `Aside.spare` for a call that keeps every cell of `hs`. -/
theorem Aside.step {src hs xs : List Buf.Handle} {w w1 w2 : World} {x : Buf.Handle}
    (h : Aside src hs w w1) (hx : Buf.FootFrom (Buf.foot w src) w w1 xs)
    (hs2 : Buf.Stays (Buf.foot w1 xs) w1 w2) (hb : Buf.Bufs w2 (x :: hs))
    (hk : Buf.Keeps (Buf.foot w1 hs) w1 w2) : Aside src hs w w2 :=
  h.spare hx hs2 hb (Buf.spared_of_keeps hk) (Buf.frame h.bufs hk).2

theorem Aside.disk {src hs : List Buf.Handle} {w w1 : World} (h : Aside src hs w w1) :
    w1.disk = w.disk :=
  h.stays.1

theorem Aside.pending {src hs : List Buf.Handle} {w w1 : World} (h : Aside src hs w w1) :
    w1.pending = w.pending :=
  h.stays.2.1

theorem Aside.done {src hs : List Buf.Handle} {w w1 : World} (h : Aside src hs w w1) :
    w1.done = w.done :=
  h.stays.2.2.1

theorem Aside.next {src hs : List Buf.Handle} {w w1 : World} (h : Aside src hs w w1) :
    w1.next = w.next :=
  h.stays.2.2.2.1

theorem Aside.len {src hs : List Buf.Handle} {w w1 : World} (h : Aside src hs w w1) :
    w.cells.length ≤ w1.cells.length :=
  h.stays.2.2.2.2.2.2.2.2.2.1

/-- Buffer code on handles `src'` made from `src` and new cells, after buffer code on `src`. -/
theorem Aside.trans {src src' hs : List Buf.Handle} {w w1 w2 : World} (h1 : Aside src hs w w1)
    (hx : Buf.FootFrom (Buf.foot w src) w w1 src') (h2 : Aside src' hs w1 w2) :
    Aside src hs w w2 := by
  obtain ⟨s1, -, u1, k1, b0⟩ := h1
  obtain ⟨s2, b2, u2, k2, -⟩ := h2
  exact ⟨s1.step hx s2, b2, fun h hh => (u2 h hh).trans (u1 h hh), k1.trans k2, b0⟩

/-- A handle aside may be forgotten. -/
theorem Aside.tail {src : List Buf.Handle} {x : Buf.Handle} {hs : List Buf.Handle}
    {w w1 : World} (h : Aside src (x :: hs) w w1) : Aside src hs w w1 :=
  ⟨h.stays, Buf.forget h.bufs, fun h' hh => h.unmoved h' (List.mem_cons_of_mem _ hh),
    h.spared.tail, Buf.forget h.bufs0⟩

/-- More handles whose cells may change. -/
theorem Aside.widen {src src' hs : List Buf.Handle} {w w1 : World} (h : Aside src hs w w1)
    (hsub : ∀ x ∈ src, x ∈ src') : Aside src' hs w w1 :=
  ⟨h.stays.mono (Buf.foot_mono hsub), h.bufs, h.unmoved, h.spared, h.bufs0⟩

/-- Spared handles, valid where the step starts, reach the cells they reached. -/
theorem footFrom_spared {fp : List Nat} {w w1 w2 : World} {hs : List Buf.Handle}
    (h : Buf.FootFrom fp w w1 hs) (hk : Buf.Spared hs w1 w2) (hb : Buf.Bufs w1 hs) :
    Buf.FootFrom fp w w2 hs := by
  intro c hc; rw [hk.foot hb] at hc; exact h c hc

/-- Handles aside that are among `src` reach the cells of `src`. -/
theorem Aside.footFrom {src hs xs : List Buf.Handle} {w w1 : World} (h : Aside src hs w w1)
    (hhs : ∀ x ∈ xs, x ∈ hs) (hsrc : ∀ x ∈ xs, x ∈ src) (hb : Buf.Bufs w xs) :
    Buf.FootFrom (Buf.foot w src) w w1 xs :=
  footFrom_spared (Buf.FootFrom.sub hsrc) (h.spared.mono hhs) hb

/-- Tickets stay fresh across buffer code. -/
theorem Aside.fresh {src hs : List Buf.Handle} {w w1 : World} (h : Aside src hs w w1)
    (hf : w.Fresh) : w1.Fresh :=
  ⟨by rw [h.done, h.next]; exact hf.done, by rw [h.pending, h.next]; exact hf.pending⟩

/-- The cells of a commit of `s` from `w0` up to `w`, with `y` the buffer it writes: no cell of
`w0` outside the copies' buffers changed, the kept copy and the handles `fr` are valid in `w0`,
spared and show their bytes, and `y` reaches the cells of the copies' buffers or new cells. -/
structure CellsAt (s : InnerS) (fr : List Buf.Handle) (y : Buf.Handle) (w0 w : World) :
    Prop where
  out : Buf.CellsOut (Buf.foot w0 (bufsOf s)) w0 w
  spared : Buf.Spared (.mut (copy s (cur s)).data :: fr) w0 w
  unmoved : Buf.Unmoved (.mut (copy s (cur s)).data :: fr) w0 w
  fresh : Buf.FootFrom (Buf.foot w0 (bufsOf s)) w0 w [y]
  bufs0 : Buf.Bufs w0 (.mut (copy s (cur s)).data :: fr)

theorem CellsAt.of_aside {s : InnerS} {fr : List Buf.Handle} {y : Buf.Handle} {w0 w : World}
    (h : Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w0 w)
    (hy : Buf.FootFrom (Buf.foot w0 (bufsOf s)) w0 w [y]) : CellsAt s fr y w0 w :=
  ⟨Buf.CellsOut.of_stays h.stays, h.spared, h.unmoved, hy, h.bufs0⟩

/-- Requests change no cell and keep the bytes of the kept copy and of `fr`. -/
theorem CellsAt.cells {s : InnerS} {fr : List Buf.Handle} {y : Buf.Handle} {w0 w w' : World}
    (h : CellsAt s fr y w0 w) (hc : w'.cells = w.cells)
    (hu : Buf.Unmoved (.mut (copy s (cur s)).data :: fr) w w') : CellsAt s fr y w0 w' :=
  ⟨⟨by rw [hc]; exact h.out.1, fun c hc' hf => by rw [hc]; exact h.out.2 c hc' hf⟩,
    h.spared.trans (Buf.spared_of_keeps (Buf.keeps_of_cells hc)),
    fun x hx => (hu x hx).trans (h.unmoved x hx),
    fun c hm => h.fresh c (by rwa [Buf.foot_of_cells hc] at hm), h.bufs0⟩

/-- The handles `fr` show their bytes of `w0`. -/
theorem CellsAt.unmovedFr {s : InnerS} {fr : List Buf.Handle} {y : Buf.Handle} {w0 w : World}
    (h : CellsAt s fr y w0 w) : Buf.Unmoved fr w0 w :=
  fun x hx => h.unmoved x (List.mem_cons_of_mem _ hx)

/-- The handles `fr` are spared. -/
theorem CellsAt.frame {s : InnerS} {fr : List Buf.Handle} {y : Buf.Handle} {w0 w : World}
    (h : CellsAt s fr y w0 w) : Buf.Spared fr w0 w :=
  h.spared.tail

/--
The rule of `write_next_version` for a live idle handle (so no started sync), with room for one
more version, whose store fits one blob page: the generated function sends the requests of the
plan and nothing else. `sync` and `start_sync` call it after `wait_for_pending`, so no completion
is kept (storage.rs:359-360, 366-367). `MetadataRealWrite.lean` proves it.

The buffer calls before the requests change cells, so the requests are owed from every world
they may leave (`Aside`, with the buffer of the kept copy aside). A crash is owed in every world
that differs from `w` only in the cells of the copies' buffers: the clone of the written buffer
may abort the process after it moved the share count. `commitPost` covers the buffer call after
the requests.

It holds for every `lent`, the drops of the caller that lent the state: a run never runs them.
-/
def WriteRule : Prop :=
  ∀ (s : InnerS) (pipelined : Bool) (w : World) (Q : Post (RRes SyncHandle × InnerS)),
    LiveIdle ⟨s⟩ w → Small s → s.state.next_version.toNat + 1 < 2 ^ 64 →
    (match planOf s with
      | .skip => Q.ok (.Ok readyHandle, s) w
      | .whole bytes => (∀ w1, Buf.Stays (Buf.foot w (bufsOf s)) w w1 → Q.crash w1) ∧
        ∀ w1, Aside (bufsOf s) [.mut (copy s (cur s)).data] w w1 →
          wp (wholeOps (copy s (tgt s)).blob bytes pipelined) (commitPost [] w s Q) w1
      | .shrink bytes => (∀ w1, Buf.Stays (Buf.foot w (bufsOf s)) w w1 → Q.crash w1) ∧
        ∀ w1, Aside (bufsOf s) [.mut (copy s (cur s)).data] w w1 →
          wp (shrinkOps (copy s (tgt s)).blob bytes pipelined) (commitPost [] w s Q) w1) →
    ∀ {lent : List (InnerS → M Unit)}, wp (Inner.write_next_version.closure_0 s pipelined lent) Q w

/-! ## The posts of the real store -/

/--
What `init` can leave. Ok: the handle is live, stages what one crash state of the world
before showed, and every crash state of the world after shows the same. Error or crash:
under the reset proviso every crash state shows what a crash state before showed.
-/
def initPostReal (cfg : Config Unit) (w : World) : Post (core.result.Result Store MError) where
  ok r w' :=
    match r with
    | .Ok s =>
      LiveIdle s w' ∧ s._0.partition = cfg.partition ∧
        CrashSafe (fun d => durableOf cfg.partition d = stagedOf s._0) w' ∧
        ∃ d, crashStates w d ∧ stagedOf s._0 = durableOf cfg.partition d
    | .Err _ => ResetSafe cfg.partition w → Old (durableOf cfg.partition) w w'
  crash w' := ResetSafe cfg.partition w → Old (durableOf cfg.partition) w w'

/--
What `destroy` on a handle without a started sync can leave. Ok: every crash state shows the
empty store. Error or crash: every crash state shows old entries or the empty store.
-/
def destroyPostReal (s : Store) (w : World) : Post (core.result.Result Unit MError) where
  ok r w' :=
    match r with
    | .Ok _ => CrashSafe (fun d => durableOf s._0.partition d = noEntries) w'
    | .Err _ => OldOrNew (durableOf s._0.partition) w w' noEntries
  crash w' := OldOrNew (durableOf s._0.partition) w w' noEntries

end Commonware.Proofs.Metadata.Real
