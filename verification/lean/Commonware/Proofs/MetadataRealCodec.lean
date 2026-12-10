import Commonware.Runtime.Disk
import Commonware.Std.RuntimeItems
import Commonware.Extracted.commonware_utils.Types
import Commonware.Std.CollectionsLaws

/-!
# The encoding of one copy of a metadata store

`storage/src/metadata/mod.rs` (format) and `storage.rs:158-230` (`load`), as pure functions
on bytes for the store of the checkpoint: `u64` keys and `VecU64` values.

```text
 one copy    | version (8) | entry 0 | entry 1 | ... | crc32 (4) |
 one entry   | key (8, big endian) | 08 | value (8, big endian) |      17 bytes
 crc32       over every byte before it
 size        12 + 17 * entries, or 0 for a copy that was never written
```

`encCopy` is what a commit writes. `image` is what `load` makes of the bytes of a blob, and
`copyOf` is the version and the entries a reopen takes from them.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware.Runtime (Bytes)
open Commonware.Std (beBytes beValue crc32)
open Commonware.Std.Collections (insertEntry)

/-- The value type of the checkpoint store. -/
abbrev V64 := commonware_utils.sequence.vec_u64.VecU64

/-- One entry of the store. -/
abbrev KV := U64 × V64

/-- The bytes of a key: eight, big endian. -/
def encKey (k : U64) : Bytes := beBytes 8 k.toNat

/-- The bytes of a value: the length byte 8, then eight bytes, big endian. -/
def encVal (v : V64) : Bytes := #[8] ++ beBytes 8 v._0.toNat

/-- The bytes of one entry: key, then value. -/
def encEntry (e : KV) : Bytes := encKey e.1 ++ encVal e.2

/-- The bytes of the entries, in list order. -/
def encBody : List KV → Bytes
  | [] => #[]
  | e :: rest => encEntry e ++ encBody rest

/-- Everything the checksum covers: the version, then the entries. -/
def encPayload (ver : U64) (es : List KV) : Bytes := beBytes 8 ver.toNat ++ encBody es

/-- One copy as a commit writes it (storage.rs:528-537). -/
def encCopy (ver : U64) (es : List KV) : Bytes :=
  encPayload ver es ++ beBytes 4 (crc32 (encPayload ver es)).toNat

/-- The stored checksum matches the bytes before it (storage.rs:181-199). -/
def Verifies (b : Bytes) : Prop :=
  12 ≤ b.size ∧
    UInt32.ofNat (beValue (b.extract (b.size - 4) b.size)) = crc32 (b.extract 0 (b.size - 4))

instance (b : Bytes) : Decidable (Verifies b) := by unfold Verifies; infer_instance

/-- The entry at the front of a body. -/
def entryAt (b : Bytes) : KV :=
  (UInt64.ofNat (beValue (b.extract 0 8)), ⟨UInt64.ofNat (beValue (b.extract 9 17))⟩)

/--
The entries of a body in the order they are stored, as the loop of `load` reads them
(storage.rs:213-224). `none` when a key or a value does not decode.
-/
def decBody (b : Bytes) : Option (List KV) :=
  if b.size = 0 then some []
  else if _h : 17 ≤ b.size ∧ b.getD 8 0 = 8 then
    (decBody (b.extract 17 b.size)).map fun rest => entryAt b :: rest
  else none
termination_by b.size
decreasing_by simp only [Array.size_extract]; omega

/-- The map `load` builds from stored entries: a later entry replaces an earlier one. -/
def insertAll (raw : List KV) : List KV :=
  raw.foldl (fun m e => (insertEntry e.1 e.2 m).2) []

/-- What `load` makes of the bytes of one blob (storage.rs:158-230). -/
inductive Image where
  /-- The copy loads: an empty blob, or a matching checksum over entries that decode. -/
  | valid (ver : U64) (raw : List KV)
  /-- Too short or a checksum mismatch: `Loaded::Invalid`, which `init` resets. -/
  | invalid
  /-- The checksum matches and an entry does not decode: `Error::Corruption`. -/
  | corrupt
  deriving DecidableEq

/-- `load` on the bytes of a blob. -/
def image (b : Bytes) : Image :=
  if b.size = 0 then .valid 0 []
  else if Verifies b then
    match decBody (b.extract 8 (b.size - 4)) with
    | some raw => .valid (UInt64.ofNat (beValue (b.extract 0 8))) raw
    | none => .corrupt
  else .invalid

/--
The version and the entries a reopen takes from the bytes of a blob. A copy that does not
load counts as the empty copy of version 0, which is what `normalize` makes of it
(storage.rs:232-244).
-/
def copyOf (b : Bytes) : U64 × List KV :=
  match image b with
  | .valid ver raw => (ver, insertAll raw)
  | _ => (0, [])

/-- The entries `init` keeps of two copies: the right one only when its version is higher
(storage.rs:117-125). -/
def pick (l r : U64 × List KV) : List KV := if l.1 < r.1 then r.2 else l.2

/-- What a reopen of the store returns. -/
inductive Reopen where
  /-- `init` returns a handle with these entries. -/
  | ok (entries : List KV)
  /-- `init` returns `Error::Corruption`. -/
  | corrupt
  deriving DecidableEq

/--
What a reopen returns from the bytes of the two copies when no request fails
(storage.rs:99-156): `Error::Corruption` when a copy verifies and does not decode (206-222) or
both copies fail validation (109-113), otherwise the entries `pick` keeps.
-/
def reopenOf (c0 c1 : Bytes) : Reopen :=
  if image c0 = .corrupt ∨ image c1 = .corrupt ∨ (image c0 = .invalid ∧ image c1 = .invalid)
  then .corrupt else .ok (pick (copyOf c0) (copyOf c1))

end Commonware.Proofs.Metadata.Real
