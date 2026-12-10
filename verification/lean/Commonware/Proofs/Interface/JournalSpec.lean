import Commonware.Proofs.Interface.MetadataSpec
import Commonware.Runtime.HealthyOracle
import Commonware.Runtime.TornUnit

/-!
# The interface of storage::journal::contiguous::fixed::Journal

What a caller of the fixed journal may rely on, stated over its public functions and their
documented behaviour only. A handle stands for a `View` through `Rep`, a field of `Live`: a
statement that uses `Rep` cannot look inside the handle, so a refactor of the journal changes
the instance, not the statements. The instance at the generated functions is
`Interface/JournalReal.lean`.

```text
 View        what a caller sees
   cfg       the configuration the journal was opened with
   size      positions 0 .. size were appended: size(), the position of the next append
   start     the pruning boundary: pruning_boundary()
   synced    every crash keeps the items start .. synced: a reopen holds them
   room      syncs left before the version counter of the checkpoint overflows
   items     items i is the item appended at position i

 Keeps      a disk keeps the items p .. k with values v and holds none at or above m: what
             a reopen of it shows (Spec.init_spec pins it). A view keeps start .. synced and
             holds nothing at or above size

 Live ops    the clauses that the generated functions meet
   size              returns size, no effect
   pruning_boundary  returns start, no effect
   sync      with a sync left. Ok: synced := size, one sync less left. In every world the
             call passes through, every crash state keeps the view, or holds a torn image of
             a write of this sync whose checksum verifies (Torn)
   commit    Ok: synced := size. In every world the call passes through, every crash state
             keeps the view, or holds a torn image of a write of this commit whose checksum
             verifies (Torn)
   torn      a torn image in a crash at world v holds a unit that a reopen checks, torn at v:
             a copy of the checkpoint in {p}-metadata that ends in the CRC-32C of the bytes
             before it, or a CRC slot of a page of a blob of {p} or {p}-blobs that verifies,
             the blob of a section from that of start to that of size, with bytes no whole
             crash of v leaves (torn_pin, TornPinV)

 Appends ops Live and the clause of append
   append x  Ok: returns the position size, then items size = x and size + 1. Every crash
             state keeps the view with x appended: the item may be durable, nothing else

 Fresh ops   Appends, the clause of init on an empty storage, and what a healthy machine adds
   init_empty  in a new run on a storage with no blob: Ok returns a journal of no item with a
             sync left. An error, a crash or a run that never returns only where the run is
             not healthy
   sync_ok, commit_ok, append_ok
             on a healthy run the call returns Ok, and its clause in Live says with what

 Spec ops    Fresh, a new run on every disk, and the clause of init on a disk a crash left
   init      in a new run on a crash state that keeps the items p .. k and holds none at or
             above m: Ok returns a journal whose size = synced lies in k .. m, whose start is
             at most p and whose items p .. size are the kept ones. An error, a crash or a
             run that never returns only where the run is not healthy. A crash state of the
             open keeps those items, or holds a torn image of its writes that passes the
             check of a reopen through a unit the open tore (OpenTorn, open_torn_pin)

 Reads ops   Spec and the clause of read
   read pos  Ok: the item appended at pos, which lies in start .. size. An error outside
             start .. size, or on a run that is not healthy. The handle keeps its view

 script      the calls in any order from a handle: in every world the run passes through,
             every crash state keeps the view of a point of the script, or holds a torn image
             of a write of a sync or commit from that point. On a healthy run (Fresh): Ok
             with the handle of the view at its end
 prefix      after the calls of a prefix returned Ok, every crash state there reopens (Spec)
             to the items of the view at the end of the prefix: start .. synced at least and
             nothing at or above size. In every world the next call passes through, every
             crash state reopens so (size + 1 with the item, for an append), or holds a torn
             image of a write of that call with a unit torn in the world of the crash
             (Spec.prefix_then_open, TornOf)
```

A run is healthy (`M.Healthy`, `Runtime/Healthy.lean`) when the machine fails in none of the
ways the runtime model lets it: no storage request gets an injected failure, the process does not
die, every sleeping task is woken, and only finitely many polls find their request still in
flight. It is a property of the oracle along the run, which code cannot make false. Every run
has a healthy oracle (`M.healthy_exists`, `Runtime/HealthyOracle.lean`), so the clauses of a
healthy machine are never vacuous: at every handle each call has a run on which it returns Ok
(`Fresh.sync_runs`, `Fresh.commit_runs`, `Fresh.append_runs`, `Reads.read_runs`). `Live` and
`Appends` state safety only: a sync that always returns an error meets them. Alone they say
nothing of a journal: every set of operations meets them, with a `Rep` that no handle meets
(`Live.vacuous`, `Appends.vacuous`). `Fresh` ties `Rep` to a run of `init`
(`Fresh.fresh_handle`). The clauses that say a call succeeds on a healthy machine are fields of
`Fresh`. `Spec` pins `Keeps` by the clause of `init` on a crash state, in a new run that
exists on every disk (`Spec.nextRun_rep`): an instance whose new runs miss every disk that
holds an item would meet `init_spec` and say nothing of a reopen. On a healthy run the process
is not killed, so a crash there is an abort of the code itself, and the clauses refuse it.

The documented behaviour it states. `Mutable::sync`: "Durably persist the journal,
guaranteeing the current state will survive a crash". `Mutable::commit`: "Durably persist the
journal, guaranteeing the current state will survive a crash". `Journal::append`: "Append a
new item to the journal, returning its position". `Journal::size`: "The next value appended to
the journal will be at this position". `Journal::pruning_boundary`: "Return the location before
which all items have been pruned". `Contiguous::read`: "Read the item at the given position",
and the module:
"stored items can be fetched directly by their `position` in the journal, where position is
defined as the item's order of insertion starting from 0". The module's "Data fetched from disk
is always checked for integrity before being returned" is false for a torn image whose CRC-32C
verifies (`MetadataRealCollisionAffine.lean`): `Torn` names that disk, as a disjunct of the
conclusion.

The values of the items. `View` carries them and every clause passes them on: append sets one,
init keeps those of the disk. But a `Rep` that ignores them meets every clause of `Spec`: only
the clause of `read` (`Reads`) observes them. A journal that answers another item than the
one appended at a position has no instance of `Reads` (`JournalMutants`, section items). The
generated journal has no instance of `Reads`: `Journal::read` is not generated yet (its path
through `Reader::locate` and `Blobs::get` is not among the extraction targets), so this
interface states nothing yet about the item values of the generated journal.

Not stated: "no recovery will be needed on startup" (not observable at this interface),
start_sync, prune, destroy, snapshot, append_many, prepare_append, append_prepared,
init_at_most, init_at_size, read_many, try_read_sync, try_read_many_sync, and replay (its
stream has no model).
-/

namespace Commonware.Proofs.Interface.Journal

open Commonware Commonware.Runtime
open Commonware.Proofs.Interface (call)

/-- The errors of the journal. -/
abbrev JError := commonware_storage.journal.Error

/-! ## What a caller sees -/

/-- The abstract state of a journal handle with items of type `A`: no field of the Rust value. -/
structure View (A C : Type) where
  /-- The configuration the journal was opened with. -/
  cfg : C
  /-- Positions `0 .. size` were appended. The next append returns `size`. -/
  size : Nat
  /-- The pruning boundary: positions below it are pruned. -/
  start : Nat
  /-- Every crash keeps the items `start .. synced`. -/
  synced : Nat
  /-- Syncs left before the version counter of the checkpoint overflows and `sync` panics. -/
  room : Nat
  /-- `items i` is the item appended at position `i`. A read sees the positions
  `start .. size`. -/
  items : Nat → A

/-- One public call on a handle. -/
inductive Call (A : Type) where
  | append (x : A)
  | sync
  | commit
  | size
  | pruningBoundary

variable {S A X C : Type}

/-- The view after a commit that returns Ok: every appended item is kept. -/
def View.committed (a : View A C) : View A C := { a with synced := a.size }

/-- The view after a sync that returns Ok: every appended item is kept, one sync less left. -/
def View.persisted (a : View A C) : View A C := { a with synced := a.size, room := a.room - 1 }

/-- The view after a call that returns Ok. -/
def View.step (a : View A C) : Call A → View A C
  | .append x =>
    { a with size := a.size + 1, items := fun i => if i = a.size then x else a.items i }
  | .sync => a.persisted
  | .commit => a.committed
  | .size => a
  | .pruningBoundary => a

/-- The views before each call of a script, and the view at its end. -/
def View.trace (a : View A C) : List (Call A) → List (View A C)
  | [] => [a]
  | c :: p => a :: (a.step c).trace p

/-- The view at the end of a script whose calls all return Ok. -/
def View.final (a : View A C) : List (Call A) → View A C
  | [] => a
  | c :: p => (a.step c).final p

theorem View.mem_trace_self (a : View A C) (p : List (Call A)) : a ∈ a.trace p := by
  cases p <;> simp [View.trace]

theorem View.mem_trace_step {a b : View A C} {c : Call A} {p : List (Call A)}
    (h : b ∈ (a.step c).trace p) : b ∈ a.trace (c :: p) := by
  simp only [View.trace, List.mem_cons]
  exact .inr h

theorem View.cfg_step (a : View A C) (c : Call A) : (a.step c).cfg = a.cfg := by
  cases c <;> rfl

theorem View.cfg_of_mem_trace {a b : View A C} {p : List (Call A)} (h : b ∈ a.trace p) :
    b.cfg = a.cfg := by
  induction p generalizing a with
  | nil => simp only [View.trace, List.mem_singleton] at h; rw [h]
  | cons c p ih =>
    simp only [View.trace, List.mem_cons] at h
    rcases h with rfl | h
    · rfl
    · rw [ih h, View.cfg_step]

/-- The scope of the calls that `Live` covers: no append, and a sync only with a sync left. -/
def LiveOk (a : View A C) : Call A → Prop
  | .append _ => False
  | .sync => 0 < a.room
  | _ => True

/-- The scope of the calls of `Spec`: an append from a view that `Fits`, and a sync only with
a sync left. -/
def SpecOk (Fits : View A C → Prop) (a : View A C) : Call A → Prop
  | .append _ => Fits a
  | .sync => 0 < a.room
  | _ => True

/-- The scope of a script: every call meets `Ok` at the view it starts from. -/
def ScriptOk (Ok : View A C → Call A → Prop) : View A C → List (Call A) → Prop
  | _, [] => True
  | a, c :: p => Ok a c ∧ ScriptOk Ok (a.step c) p

theorem View.cfg_final (a : View A C) (p : List (Call A)) : (a.final p).cfg = a.cfg := by
  induction p generalizing a with
  | nil => rfl
  | cons c p ih =>
    simp only [View.final]
    rw [ih, View.cfg_step]

/-- The scope of a script made of a prefix and a rest: the scope of the prefix, and the scope
of the rest from the view at the end of the prefix. -/
theorem scriptOk_append (Ok : View A C → Call A → Prop) (a : View A C) (q r : List (Call A)) :
    ScriptOk Ok a (q ++ r) ↔ ScriptOk Ok a q ∧ ScriptOk Ok (a.final q) r := by
  induction q generalizing a with
  | nil => simp [ScriptOk, View.final]
  | cons c q ih => simp only [List.cons_append, ScriptOk, View.final, ih, and_assoc]

/--
The public functions of a fixed journal with handle type `S`, item type `A`, context `X` and
configuration `C`. `init`, `append`, `sync` and `commit` return the future that the caller awaits.
`partition`, `pageSize` and `itemsPerBlob` read the three public parts of a configuration that
say where its bytes lie on disk: the prefix of its partitions, the page size of its page cache
and the items each blob holds.
-/
structure Ops (S A X C : Type) where
  init : X → C → M (Future (core.result.Result S JError))
  append : S → A → M (Future (core.result.Result (S × U64) JError))
  sync : S → M (Future (core.result.Result S JError))
  commit : S → M (Future (core.result.Result S JError))
  size : S → M U64
  pruningBoundary : S → M U64
  /-- The field `partition` of a configuration: "Prefix for the journal partitions". -/
  partition : C → String
  /-- `CacheRef::page_size` of the field `page_cache` of a configuration: the logical page size
  of the pages of its blobs. -/
  pageSize : C → M (core.num.nonzero.NonZero U16)
  /-- The field `items_per_blob` of a configuration: "The maximum number of journal items to
  store in each blob". The blob of section `b` holds the positions from `b` times it on. -/
  itemsPerBlob : C → core.num.nonzero.NonZero U64

/-! ## What passes the check of a reopen

A reopen trusts bytes that pass a CRC-32C check. The checkpoint of a journal with prefix `p`
lies in the partition `{p}-metadata`, in the blobs "left" and "right" of a `Metadata` store,
each ending in the CRC-32C of the bytes before it. The items lie in the blobs of `{p}` (legacy)
or `{p}-blobs` (fixed.rs, Partition), "with page-level data integrity": a physical page is a
logical page of `ps` bytes and a CRC record of 12 bytes (paged/mod.rs):

```text
 | logical page, ps bytes | len1 (2) | crc1 (4) | len2 (2) | crc2 (4) |
 a slot (len, crc) verifies when 0 < len <= ps and crc = CRC-32C of the first len bytes
```
-/

/-- The length that slot `j` (0 or 1) of the CRC record of the physical page `pg` holds: two
big-endian bytes at `6 * j` in the last 12 bytes of the page. -/
def slotLen (pg : Bytes) (j : Nat) : Nat :=
  Std.beValue ((pg.extract (pg.size - 12) pg.size).extract (6 * j) (6 * j + 2))

/-- The CRC that slot `j` of the CRC record of the physical page `pg` holds: the four
big-endian bytes after its length. -/
def slotSum (pg : Bytes) (j : Nat) : Nat :=
  Std.beValue ((pg.extract (pg.size - 12) pg.size).extract (6 * j + 2) (6 * j + 6))

/-- Slot `j` of the CRC record of the physical page `pg` verifies: it holds a length that is not
zero and within the logical page, and the CRC-32C of that many leading bytes of the page. -/
def SlotCrc (pg : Bytes) (j : Nat) : Prop :=
  12 ≤ pg.size ∧ 0 < slotLen pg j ∧ slotLen pg j ≤ pg.size - 12 ∧
    UInt32.ofNat (slotSum pg j) = Std.crc32 (pg.extract 0 (slotLen pg j))

/-- Some physical page of some blob in partition `part` of disk `d`, with logical page size
`ps`, holds a slot that verifies. -/
def PageCrc (ps : Nat) (part : String) (d : Disk) : Prop :=
  ∃ (n : Bytes) (i j : Nat), j < 2 ∧
    (i + 1) * (ps + 12) ≤ (Metadata.blobBytes d part n).size ∧
    SlotCrc ((Metadata.blobBytes d part n).extract (i * (ps + 12)) ((i + 1) * (ps + 12))) j

/-- Disk `d` holds bytes that pass the check of a reopen of a journal with partition prefix
`p` and logical page size `ps`: the left or right blob of its checkpoint ends in the CRC-32C
of the bytes before it, or a page of a blob of its items holds a slot that verifies. -/
def CrcPasses (p : String) (ps : Nat) (d : Disk) : Prop :=
  (∃ n ∈ Metadata.blobNames, Metadata.CrcEnds (Metadata.blobBytes d (p ++ "-metadata") n)) ∨
    PageCrc ps p d ∨ PageCrc ps (p ++ "-blobs") d

/-- Disk `d` holds bytes that pass the check of a reopen of a journal with operations `ops` and
configuration `cfg`, at the page size that its page cache returns. -/
def CrcOf (ops : Ops S A X C) (cfg : C) (d : Disk) : Prop :=
  ∃ ps : core.num.nonzero.NonZero U16, ops.pageSize cfg = pure ps ∧
    CrcPasses (ops.partition cfg) ps.val.toNat d

/-- No bytes of the storage with no blob pass the check of a reopen. -/
theorem crcPasses_empty (p : String) (ps : Nat) : ¬ CrcPasses p ps .empty := by
  have hb : ∀ part n, Metadata.blobBytes .empty part n = #[] := fun _ _ => rfl
  rintro (⟨n, -, h⟩ | ⟨n, i, j, -, h, -⟩ | ⟨n, i, j, -, h, -⟩)
  · rw [hb] at h
    exact absurd h.1 (by simp)
  · rw [hb] at h
    simp at h
  · rw [hb] at h
    simp at h

/-! ## What a crash can tear and the check still pass

The units a reopen checks are a blob of the checkpoint, read whole, and a CRC slot of a page
together with the bytes it covers. Such a unit is torn at a world `v` when no crash of `v` that
applies each pending write and resize entirely or not at all leaves its bytes (`TornAt`,
`Runtime/TornUnit.lean`). An exception of a crash statement must hold such a unit that verifies,
torn at the world of the crash: a copy of the checkpoint, or a page of a blob named by a section
key. For a sync or a commit that key is the key of a section of the view, from the section of
its pruning boundary to that of its size (`TornPinV`, `View.keys`): no other blob holds an
item of the view. For an open it is any section key (`TornPin`): the open reads every blob of
its partitions (blobs.rs).

```text
 page i of a blob, ps logical bytes          slot j (len, crc) verifies:
 | 0 .. len | .. ps | len1 crc1 | len2 crc2 |   the unit is [0, len) and the six bytes of slot j
```

The pin also excuses crash states of four kinds that need no coincidence, the last for an open
only (`JournalTornScope.lean`, which also shows crash states it refuses):

- one write that landed over part of a unit: the in-place rewrite of the version byte and the
  CRC of a copy, which leaves a copy that verifies (`TornAt`).
- a torn copy of the checkpoint that a reopen does not take, whatever the copy it takes holds.
  A reopen loads and decodes both copies, so a torn copy with the lower version that verifies
  and does not decode fails it, and the pin does not model the decoder to tell the two apart.
  Least member: the stale copy rewritten in place as above, the other copy whole with a higher
  version.
- a resize that landed with no write logged before it (`TornAt`). The model logs a failed
  resize as a resize to the length it reached, so this log is also that of a reset stopped part
  way, which the pin of the open needs torn. Least member: copy 1 and one more byte, a resize to
  12 landed, nothing else logged.
- for an open, a page of a blob named by any section key: the open reads every blob of its
  partitions, so the scope is the name. Least member: one whole write over part of a page of
  the blob of section 99, its slot verifies. The pin of a sync or a commit of a view whose items
  lie in section 0 refuses that page (`JournalTornScope.state6_refused`).
-/

/-- The unit a reopen checks for slot `j` of physical page `i` of blob `n` in partition
`part`, with logical page size `ps`: the slot and the bytes it covers, at the length that disk
`d` shows in the slot. -/
def slotUnit (ps : Nat) (part : String) (n : Bytes) (i j : Nat) (d : Disk) : CheckedUnit :=
  { name := ⟨part, n⟩
    ranges := some [(i * (ps + 12),
        i * (ps + 12) + slotLen ((Metadata.blobBytes d part n).extract (i * (ps + 12))
          ((i + 1) * (ps + 12))) j),
      (i * (ps + 12) + ps + 6 * j, i * (ps + 12) + ps + 6 * j + 6)] }

/-- The section keys of the blobs that view `a` holds items in, with `ipb` items per blob: those
of the sections from that of its pruning boundary to that of its size, where the next append
goes. A section key is the eight big-endian bytes of its section (blobs.rs). -/
def View.keys (a : View A C) (ipb : Nat) (n : Bytes) : Prop :=
  a.start / ipb ≤ Std.beValue n ∧ Std.beValue n ≤ a.size / ipb

/-- Some physical page of a blob in partition `part` of disk `d` whose name is a section key
(eight bytes, the names recovery reads: blobs.rs) that `K` takes holds a slot that verifies, and
that slot with the bytes it covers is torn at world `v`. -/
def PageTorn (ps : Nat) (part : String) (K : Bytes → Prop) (v : World) (d : Disk) : Prop :=
  ∃ (n : Bytes) (i j : Nat), n.size = 8 ∧ K n ∧ j < 2 ∧
    (i + 1) * (ps + 12) ≤ (Metadata.blobBytes d part n).size ∧
    SlotCrc ((Metadata.blobBytes d part n).extract (i * (ps + 12)) ((i + 1) * (ps + 12))) j ∧
    TornAt v (slotUnit ps part n i j d) d

/-- `CrcPasses` through a torn unit: the left or right blob of the checkpoint ends in the
CRC-32C of the bytes before it and is torn at world `v`, or a page of a section blob of the items
whose key `K` takes holds a slot that verifies and is torn at `v`. -/
def TornPasses (p : String) (ps : Nat) (K : Bytes → Prop) (v : World) (d : Disk) : Prop :=
  (∃ n ∈ Metadata.blobNames, Metadata.CrcEnds (Metadata.blobBytes d (p ++ "-metadata") n) ∧
    TornAt v ⟨⟨p ++ "-metadata", n⟩, none⟩ d) ∨
    PageTorn ps p K v d ∨ PageTorn ps (p ++ "-blobs") K v d

/-- `CrcOf` through a unit torn at world `v`, a page of any section blob: the exception of an
open in a crash at `v`. -/
def TornPin (ops : Ops S A X C) (cfg : C) (v : World) (d : Disk) : Prop :=
  ∃ ps : core.num.nonzero.NonZero U16, ops.pageSize cfg = pure ps ∧
    TornPasses (ops.partition cfg) ps.val.toNat (fun _ => True) v d

/-- `CrcOf` through a unit torn at world `v`, a page of the blob of a section of view `a`
(`View.keys`): the exception of a sync or a commit from `a` in a crash at `v`. -/
def TornPinV (ops : Ops S A X C) (a : View A C) (v : World) (d : Disk) : Prop :=
  ∃ ps : core.num.nonzero.NonZero U16, ops.pageSize a.cfg = pure ps ∧
    TornPasses (ops.partition a.cfg) ps.val.toNat
      (a.keys (ops.itemsPerBlob a.cfg).val.toNat) v d

/-- A scope that takes more keys takes every page that a smaller one takes. -/
theorem PageTorn.mono {ps : Nat} {part : String} {K K' : Bytes → Prop} {v : World} {d : Disk}
    (hK : ∀ n, K n → K' n) (h : PageTorn ps part K v d) : PageTorn ps part K' v d :=
  let ⟨n, i, j, h8, hn, h⟩ := h
  ⟨n, i, j, h8, hK n hn, h⟩

/-- A scope that takes more keys takes every unit that a smaller one takes. -/
theorem TornPasses.mono {p : String} {ps : Nat} {K K' : Bytes → Prop} {v : World} {d : Disk}
    (hK : ∀ n, K n → K' n) (h : TornPasses p ps K v d) : TornPasses p ps K' v d :=
  h.imp id fun h => h.imp (PageTorn.mono hK) (PageTorn.mono hK)

/-- The pin of a view is the pin of its configuration with fewer section keys. -/
theorem TornPinV.tornPin {ops : Ops S A X C} {a : View A C} {v : World} {d : Disk}
    (h : TornPinV ops a v d) : TornPin ops a.cfg v d :=
  let ⟨ps, hps, ht⟩ := h
  ⟨ps, hps, ht.mono fun _ _ => trivial⟩

theorem TornPasses.crcPasses {p : String} {ps : Nat} {K : Bytes → Prop} {v : World} {d : Disk}
    (h : TornPasses p ps K v d) : CrcPasses p ps d := by
  rcases h with ⟨n, hn, hc, -⟩ | ⟨n, i, j, -, -, hj, hs, hc, -⟩ |
    ⟨n, i, j, -, -, hj, hs, hc, -⟩
  · exact .inl ⟨n, hn, hc⟩
  · exact .inr (.inl ⟨n, i, j, hj, hs, hc⟩)
  · exact .inr (.inr ⟨n, i, j, hj, hs, hc⟩)

theorem TornPasses.crashStates {p : String} {ps : Nat} {K : Bytes → Prop} {v : World} {d : Disk}
    (h : TornPasses p ps K v d) : crashStates v d := by
  rcases h with ⟨_, _, _, ht⟩ | ⟨_, _, _, _, _, _, _, _, ht⟩ |
    ⟨_, _, _, _, _, _, _, _, ht⟩
  · exact ht.1
  · exact ht.1
  · exact ht.1

/-- A world with no request in flight and only SYNC writes logged tears no unit
(`not_tornAt_settled`). -/
theorem TornPasses.not_settled {p : String} {ps : Nat} {K : Bytes → Prop} {v : World}
    {d : Disk} (hp : inflight v = []) (hs : v.disk.Settled) : ¬ TornPasses p ps K v d := by
  rintro (⟨_, _, _, ht⟩ | ⟨_, _, _, _, _, _, _, _, ht⟩ |
    ⟨_, _, _, _, _, _, _, _, ht⟩) <;>
    exact not_tornAt_settled hp hs _ _ ht

theorem TornPin.not_settled {ops : Ops S A X C} {cfg : C} {v : World} {d : Disk}
    (hp : inflight v = []) (hs : v.disk.Settled) : ¬ TornPin ops cfg v d :=
  fun ⟨_, _, ht⟩ => TornPasses.not_settled hp hs ht

theorem TornPin.crcOf {ops : Ops S A X C} {cfg : C} {v : World} {d : Disk}
    (h : TornPin ops cfg v d) : CrcOf ops cfg d :=
  let ⟨ps, hps, ht⟩ := h
  ⟨ps, hps, ht.crcPasses⟩

theorem TornPin.crashStates {ops : Ops S A X C} {cfg : C} {v : World} {d : Disk}
    (h : TornPin ops cfg v d) : crashStates v d :=
  let ⟨_, _, ht⟩ := h
  ht.crashStates

/-- Every file of a crash state has an empty log: a crash leaves only durable bytes. -/
theorem crashStates_logs {v : World} {d : Disk} (h : crashStates v d) :
    ∀ f ∈ d.files, f.log = [] := by
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := h
  intro f hf
  simp only [Disk.crash, List.mem_mapIdx] at hf
  obtain ⟨i, hi, rfl⟩ := hf
  exact File.crash_log _ _

/-- A disk with a logged mutation is no crash state, so it holds no torn unit at any world. -/
theorem not_tornPin_of_log {ops : Ops S A X C} {cfg : C} {v : World} {d : Disk} {f : File}
    (hf : f ∈ d.files) (hl : f.log ≠ []) : ¬ TornPin ops cfg v d :=
  fun h => hl (crashStates_logs h.crashStates f hf)

/-! ## The disk side -/

section disk

variable (Keeps : C → (Nat → A) → Nat → Nat → Nat → Disk → Prop)

/-- Disk `d` keeps the items `a.start .. a.synced` of view `a`, with their values, and holds
no item at or above `a.size`: none that was not appended. -/
def KeptBy (a : View A C) (d : Disk) : Prop :=
  Keeps a.cfg a.items a.start a.synced a.size d

/-- A crash state of a sync or a commit from view `a`: it keeps the items of `a`, or the
exception `T` of the writes of the call holds on it. -/
def SyncCrash (a : View A C) (T : Disk → Prop) (d : Disk) : Prop :=
  KeptBy Keeps a d ∨ T d

/-- A crash state of an open of a disk that kept the items `p .. k` with values `v` and held
none at or above `m`: it still does, or the exception `T` of the open holds on it. -/
def OpenCrash (cfg : C) (v : Nat → A) (p k m : Nat) (T : Disk → Prop) (d : Disk) : Prop :=
  Keeps cfg v p k m d ∨ T d

end disk

/-! ## The clauses -/

section posts

variable (Rep : View A C → S → World → Prop)
  (Keeps : C → (Nat → A) → Nat → Nat → Nat → Disk → Prop)

/-- What `sync` on a handle of view `a` can leave, with `T v` the exception of its writes in
a crash at world `v`. Ok: the returned handle has synced = size. Err and crash: every crash
state is a `SyncCrash` with the exception at the world it is a crash state of. Never a panic,
never divergence. -/
def syncPost (a : View A C) (T : World → Disk → Prop) :
    Post (core.result.Result S JError) where
  ok r w' :=
    match r with
    | .Ok s' => Rep a.persisted s' w'
    | .Err _ => SafeAt (SyncCrash Keeps a (T w')) w'
  panic := False
  crash w' := SafeAt (SyncCrash Keeps a (T w')) w'
  div := False

/-- What `commit` on a handle of view `a` can leave, with `T v` the exception of its writes
in a crash at world `v`. Ok: the returned handle has synced = size. Err and crash: every crash
state is a `SyncCrash` with the exception at the world it is a crash state of. Never a panic,
never divergence. -/
def commitPost (a : View A C) (T : World → Disk → Prop) :
    Post (core.result.Result S JError) where
  ok r w' :=
    match r with
    | .Ok s' => Rep a.committed s' w'
    | .Err _ => SafeAt (SyncCrash Keeps a (T w')) w'
  panic := False
  crash w' := SafeAt (SyncCrash Keeps a (T w')) w'
  div := False

/-- What `append` of item `x` on a handle of view `a` can leave. Ok: the position is
`a.size` and the returned handle has one more item. Err and crash: every crash state keeps the
items of `a` and holds none above `a.size`, the item at `a.size` being `x`: the view with `x`
appended, whose synced is that of `a`. Never a panic, never divergence. -/
def appendPost (a : View A C) (x : A) : Post (core.result.Result (S × U64) JError) where
  ok r w' :=
    match r with
    | .Ok (s', pos) => pos.toNat = a.size ∧ Rep (a.step (.append x)) s' w'
    | .Err _ => SafeAt (KeptBy Keeps (a.step (.append x))) w'
  panic := False
  crash w' := SafeAt (KeptBy Keeps (a.step (.append x))) w'
  div := False

/-- What `init` with configuration `cfg` can leave in a new run `w` on a disk that kept the
items `p .. k` with values `v` and held none at or above `m`, with `T cfg w u` the exception
of the open from `w` in a crash at world `u` and `H` the health of the run. Ok: a handle whose
size equals synced and lies in `k .. m`, whose start is at most `p`, and whose items
`p .. size` are those of `v`. Err and crash: only on a run that is not healthy, and every crash
state is an `OpenCrash`. Never a panic. Divergence only on a run that is not healthy: there
recovery may wait forever for a blob sync that the storage never completes. -/
def initPost (T : C → World → World → Disk → Prop) (cfg : C) (v : Nat → A) (p k m : Nat)
    (w : World) (H : Prop) : Post (core.result.Result S JError) where
  ok r w' :=
    match r with
    | .Ok s => ∃ a : View A C, a.cfg = cfg ∧ k ≤ a.synced ∧ a.synced = a.size ∧ a.size ≤ m ∧
        a.start ≤ p ∧ (∀ i, p ≤ i → i < a.size → a.items i = v i) ∧ Rep a s w'
    | .Err _ => ¬ H ∧ SafeAt (OpenCrash Keeps cfg v p k m (T cfg w w')) w'
  panic := False
  crash w' := ¬ H ∧ SafeAt (OpenCrash Keeps cfg v p k m (T cfg w w')) w'
  div := ¬ H

/-- What `init` with configuration `cfg` can leave in a new run on a storage that holds no
blob, with `H` the health of the run. Ok: a handle of a journal of no item, with a sync left.
Err, crash and divergence: only on a run that is not healthy. Never a panic. -/
def initEmptyPost (cfg : C) (H : Prop) : Post (core.result.Result S JError) where
  ok r w' :=
    match r with
    | .Ok s => ∃ a : View A C, a.cfg = cfg ∧ a.size = 0 ∧ a.synced = 0 ∧ a.start = 0 ∧
        0 < a.room ∧ Rep a s w'
    | .Err _ => ¬ H
  panic := False
  crash _ := ¬ H
  div := ¬ H

end posts

/-- What a call can leave on a run of health `H`: an error, a crash or divergence only where `H`
fails. On a healthy run the process is not killed (`M.Healthy`), so a crash there is a process
abort of the code itself. The clause of the function says the rest. -/
def okPost {T : Type} (H : Prop) : Post (core.result.Result T JError) where
  ok r _ := H → ∃ t, r = .Ok t
  panic := True
  crash _ := ¬ H
  div := ¬ H

/-- A call on a healthy run: Ok with a value that meets `P`. Never an error, a panic, a crash
or divergence. -/
def okWith {T : Type} (P : T → World → Prop) : Post (core.result.Result T JError) where
  ok r w' := ∃ t, r = .Ok t ∧ P t w'
  panic := False
  crash _ := False
  div := False

/-- A weaker health premise gives a weaker `okPost`. -/
theorem okPost_mono {T : Type} {m : M (core.result.Result T JError)} {H H' : Prop} {w : World}
    (h : wp m (okPost H) w) (hH : H' → H) : wp m (okPost H') w :=
  wp_mono h (fun _ _ hr hh => hr (hH hh)) id (fun _ hc hh => hc (hH hh))
    (fun hd hh => hd (hH hh))

/--
The safety of a journal with operations `ops`: `Rep`, the two predicates on disks, and one
clause per covered public function. It does not say that a call succeeds: a sync that always
returns an error meets it. `Spec` adds the clauses of a healthy machine.

- `Rep a s w`: handle `s` in world `w` stands for view `a`. Opaque to every statement.
- `Keeps cfg v p k m d`: disk `d` keeps the items `p .. k` of a journal with configuration
  `cfg`, the item at position `i` being `v i`, and holds no item at or above `m`.
  `Spec.init_spec` pins it: a new run opens such a disk to between `k` and `m` items, those
  of `v` from `p`.
- `Torn s w v d`: in a crash at world `v` of a `sync` or `commit` that handle `s` starts in
  `w`, disk `d` holds a torn image of a write of the call whose checksum verifies: neither
  what the disk held nor what the call writes, but a mix of both that the CRC-32C check accepts
  by coincidence. `torn_pin` pins it at the world `v` by the storage model: a unit that a
  reopen checks (a copy of the checkpoint, a CRC slot of a page of a section blob) verifies in
  `d` with bytes that no crash of `v` leaves when each pending write and resize lands entirely
  or not at all (`TornPin`). So no instance takes a disk whose units are whole, nor every
  disk that passes the check (`JournalMutants`, section exceptions). SCOPE: a torn image is
  reached only through a checksum coincidence, out of scope by the owner's rule. Its least
  member: a crash inside the commit of the 29-byte checkpoint copy that `sync` makes (the
  watermark alone), with part of the new bytes landed, where the last four bytes of the copy
  happen to be the CRC-32C of the bytes before them: a reopen takes the torn copy. A `Keeps`
  that bounds the items from above also needs the torn rewrite of the page the items end in,
  which `sync` and `commit` make: part of the new CRC slot landed, so that the slot holds a
  length longer than the bytes written and the CRC-32C of that many leading bytes of the page.
  The pin admits three more kinds of crash state, which need no coincidence (section "What a
  crash can tear and the check still pass").
-/
structure Live (ops : Ops S A X C) where
  Rep : View A C → S → World → Prop
  Keeps : C → (Nat → A) → Nat → Nat → Nat → Disk → Prop
  Torn : S → World → World → Disk → Prop
  /-- A handle's world is tame and every crash state of it keeps the items of the view. -/
  rep_safe : ∀ a s w, Rep a s w → SafeAt (KeptBy Keeps a) w
  /-- A torn image of a sync or commit in a crash at world `v` is torn at `v`: a unit that a
  reopen checks, a copy of the checkpoint or a page of the blob of a section of the view,
  verifies in it with bytes that no whole crash of `v` leaves. -/
  torn_pin : ∀ a s w v d, Rep a s w → Torn s w v d → TornPinV ops a v d
  /-- `Journal::size`: "The next value appended to the journal will be at this position." -/
  size_spec : ∀ a s w, Rep a s w → ∃ x : U64, ops.size s = pure x ∧ x.toNat = a.size
  /-- `Journal::pruning_boundary`: "Return the location before which all items have been
  pruned." -/
  pruning_spec : ∀ a s w, Rep a s w →
    ∃ x : U64, ops.pruningBoundary s = pure x ∧ x.toNat = a.start
  /-- `Journal::sync`: "guaranteeing the current state will survive a crash". -/
  sync_spec : ∀ a s w, Rep a s w → 0 < a.room →
    wpv (fun v => SafeAt (SyncCrash Keeps a (Torn s w v)) v) (call (ops.sync s))
      (syncPost Rep Keeps a (Torn s w)) w
  /-- `Journal::commit`: "guaranteeing the current state will survive a crash". -/
  commit_spec : ∀ a s w, Rep a s w →
    wpv (fun v => SafeAt (SyncCrash Keeps a (Torn s w v)) v) (call (ops.commit s))
      (commitPost Rep Keeps a (Torn s w)) w

/--
The safety of a journal with operations `ops` for a handle it holds: `Live`, and the clause of
`append`.

- `Fits a`: an append from view `a` stays in the scope of the clause.
-/
structure Appends (ops : Ops S A X C) extends Live ops where
  Fits : View A C → Prop
  /-- `Journal::append`: "Append a new item to the journal, returning its position." -/
  append_spec : ∀ a s w x, Rep a s w → Fits a →
    wpv (SafeAt (KeptBy Keeps (a.step (.append x)))) (call (ops.append s x))
      (appendPost Rep Keeps a x) w

/--
Every set of operations meets `Live`: the instance whose `Rep` no handle meets. Each clause
takes a handle, so `Live` says nothing of a journal until `Rep` is tied to a run of
`Journal::init` (`Fresh.fresh_handle`). Its `Keeps` holds of every disk: nothing but `init_spec`
of `Spec` pins what a kept disk is.
-/
def Live.vacuous (ops : Ops S A X C) : Live ops where
  Rep _ _ _ := False
  Keeps _ _ _ _ _ _ := True
  Torn _ _ _ _ := False
  rep_safe _ _ _ h := h.elim
  torn_pin _ _ _ _ _ h := h.elim
  size_spec _ _ _ h := h.elim
  pruning_spec _ _ _ h := h.elim
  sync_spec _ _ _ h := h.elim
  commit_spec _ _ _ h := h.elim

/-- Every set of operations meets `Appends`: `Live.vacuous`, with every view in scope. -/
def Appends.vacuous (ops : Ops S A X C) : Appends ops where
  toLive := Live.vacuous ops
  Fits _ := True
  append_spec _ _ _ _ h := h.elim

/--
A journal with operations `ops` started from an empty storage: `Appends`, the clause of `init`
on a storage with no blob, and what a healthy machine adds: on a run that is healthy
(`M.Healthy`), `init` of an empty storage, `sync`, `commit` and `append` return Ok.

- `NextRun cfg d w`: `w` is a new run on disk `d`, in which the caller created what `cfg`
  names (its page cache), for a configuration that `init` accepts: the instance states which,
  from the documented limits and the code (a valid partition name, a write buffer that fits
  once rounded to whole pages). It says nothing of the oracle (`nextRun_tape`). Neither does
  `Rep` (`rep_tape`). An empty storage has a new run for some configuration (`fresh_run`), and so
  one in which `init` runs healthy (`M.healthy_exists`).

`init_empty` and `fresh_run` tie `Rep` to a run of `init`: an instance cannot make the clauses
of `Live` hold by a `Rep` that no handle meets (`Fresh.fresh_handle`), nor by a `Rep` that only
an oracle which fails the run admits. `Fresh` does not pin `Keeps`: only the clause of `init`
on a disk that a crash left (`Spec.init_spec`) says what a kept disk is. So a statement under
some instance of `Fresh` says nothing of the bytes a crash leaves: an instance may take `Keeps`
true of every disk and `Torn` false, and a journal whose `sync` and `commit` return Ok and
write nothing meets `Fresh` (`JournalTornScope.noop_fresh`).
-/
structure Fresh (ops : Ops S A X C) extends Appends ops where
  NextRun : C → Disk → World → Prop
  /-- A handle stands for its view whatever the oracle answers from now on. -/
  rep_tape : ∀ a s w τ, Rep a s w → Rep a s (w.withTape τ)
  /-- A new run on a disk does not depend on the answers of the oracle. -/
  nextRun_tape : ∀ cfg d w τ, NextRun cfg d w → NextRun cfg d (w.withTape τ)
  /-- Some configuration has a new run on an empty storage, and its new journal takes two
  appends. -/
  fresh_run : ∃ (_ctx : X) (cfg : C) (w : World), NextRun cfg .empty w ∧
    ∀ a : View A C, a.cfg = cfg → a.start = 0 → a.size ≤ 1 → Fits a
  /-- `Journal::init` in a new run on a storage with no blob: "Initialize a new `Journal`
  instance". -/
  init_empty : ∀ ctx cfg w, NextRun cfg .empty w →
    wp (call (ops.init ctx cfg)) (initEmptyPost Rep cfg (M.Healthy (call (ops.init ctx cfg)) w))
      w
  /-- `Mutable::sync` on a healthy machine: it does not return an error. -/
  sync_ok : ∀ a s w, Rep a s w → 0 < a.room →
    wp (call (ops.sync s)) (okPost (M.Healthy (call (ops.sync s)) w)) w
  /-- `Mutable::commit` on a healthy machine: it does not return an error. -/
  commit_ok : ∀ a s w, Rep a s w →
    wp (call (ops.commit s)) (okPost (M.Healthy (call (ops.commit s)) w)) w
  /-- `Journal::append` on a healthy machine: it does not return an error. -/
  append_ok : ∀ a s w x, Rep a s w → Fits a →
    wp (call (ops.append s x)) (okPost (M.Healthy (call (ops.append s x)) w)) w

/--
What a caller of a journal with operations `ops` may rely on: `Fresh`, a new run on every disk,
and the clause of `init` on a disk that a crash left, which pins what a kept disk is.

- `OpenTorn cfg w u d`: in a crash at world `u` of the open from `w`, disk `d` holds a torn
  image of a commit of the checkpoint that the open makes, or a prefix of one where the reset of
  a later open stopped, whose CRC-32C verifies by coincidence: the exception of the open.
  `open_torn_pin` pins it by the storage model at the world `u` of the crash: a unit that a
  reopen checks (a copy of the checkpoint, a page of a section blob) verifies in `d` with bytes
  that no crash of `u` leaves when each pending write and resize lands entirely or not at all
  (`TornPin`). A checksum coincidence is out of scope by the owner's rule. Its
  least member: a crash inside the 29-byte commit of the watermark that the open makes, with
  part of the new bytes landed and the last four bytes of the copy the CRC-32C of the bytes
  before them (`FixedJournalClearSplice.lean`, `init_clears`, is an example of such a copy).

`Live.torn_pin` pins `Torn` the same way, at the world of the crash inside the sync or the
commit. So no instance takes a disk whose units are whole, nor every disk that passes the
check (`JournalMutants`, section exceptions), nor a torn page of a blob that is no section, nor
one of a section that the view does not reach (`JournalTornScope`). Its least member: a crash
inside the
SYNC write of the 29-byte watermark copy that `sync` makes, with part of the new bytes landed
and the last four bytes of the copy the CRC-32C of the 25 before them. For a page: a crash
inside the rewrite of the page the items end in, with part of the new slot landed so that it
holds a length longer than the bytes written and the CRC-32C of that many leading bytes of the
page as they lie. The pin admits three more kinds of crash state, which need no coincidence
(section "What a crash can tear and the check still pass").
-/
structure Spec (ops : Ops S A X C) extends Fresh ops where
  OpenTorn : C → World → World → Disk → Prop
  /-- A torn image of the open in a crash at world `u` is torn at `u`, as `torn_pin`. -/
  open_torn_pin : ∀ cfg w u d, OpenTorn cfg w u d → TornPin ops cfg u d
  /-- Every disk has a new run with the configuration of a handle: the caller can always build
  the page cache it names. -/
  nextRun_rep : ∀ a s w, Rep a s w → ∀ d, ∃ w', NextRun a.cfg d w'
  /-- `Journal::init` in a new run on a crash state that keeps the items `p .. k` with values
  `v` and holds none at or above `m`: "Recovery scans the two newest blobs, skipping blobs and
  pages the checkpoint watermark already acknowledges, and truncates each to the whole items
  backed by valid pages." An error, a crash or a run that never returns only where the run is
  not healthy. -/
  init_spec : ∀ ctx cfg (w₀ : World) d w v p k m, crashStates w₀ d → Keeps cfg v p k m d →
    NextRun cfg d w →
    wpv (fun u => SafeAt (OpenCrash Keeps cfg v p k m (OpenTorn cfg w u)) u)
      (call (ops.init ctx cfg))
      (initPost Rep Keeps OpenTorn cfg v p k m w (M.Healthy (call (ops.init ctx cfg)) w)) w

namespace Live

variable {ops : Ops S A X C}

/-- The exception of a sync or a commit from a point of view `b` in a crash at world `v`: a
torn image of a write of a sync or commit of some handle that stands for `b`, with a unit that
a reopen checks torn at `v` (`TornPinV`, `torn_pin`). -/
def TornOf (sp : Live ops) (b : View A C) (v : World) (d : Disk) : Prop :=
  (∃ s w, sp.Rep b s w ∧ sp.Torn s w v d) ∧ TornPinV ops b v d

/-- A handle has no torn image on the storage with no blob: no bytes there pass the check of a
reopen (`torn_pin`, `TornPin.crcOf`). -/
theorem torn_empty (sp : Live ops) {a : View A C} {s : S} {w v : World} (h : sp.Rep a s w) :
    ¬ sp.Torn s w v .empty := fun ht => by
  obtain ⟨ps, -, hc⟩ := (sp.torn_pin a s w v _ h ht).tornPin.crcOf
  exact crcPasses_empty _ _ hc

/-- In a crash at a world with no request in flight and only SYNC writes logged, no crash state
is an exception of a sync or commit: there every crash state keeps the items of the view
(`torn_pin`, `TornPin.not_settled`). -/
theorem torn_settled (sp : Live ops) {a : View A C} {s : S} {w v : World} {d : Disk}
    (h : sp.Rep a s w) (hp : inflight v = []) (hs : v.disk.Settled) : ¬ sp.Torn s w v d :=
  fun ht => TornPin.not_settled hp hs (sp.torn_pin a s w v d h ht).tornPin

/-! ## Scripts of public calls -/

/-- A client that runs a script on a handle: each call starts where the previous one returned,
and the first error ends the script. -/
def runScript (ops : Ops S A X C) : List (Call A) → S → M (core.result.Result S JError)
  | [], s => pure (.Ok s)
  | .append x :: p, s => call (ops.append s x) >>= fun r =>
      match r with
      | .Ok (s', _) => runScript ops p s'
      | .Err e => pure (.Err e)
  | .sync :: p, s => call (ops.sync s) >>= fun r =>
      match r with
      | .Ok s' => runScript ops p s'
      | .Err e => pure (.Err e)
  | .commit :: p, s => call (ops.commit s) >>= fun r =>
      match r with
      | .Ok s' => runScript ops p s'
      | .Err e => pure (.Err e)
  | .size :: p, s => ops.size s >>= fun _ => runScript ops p s
  | .pruningBoundary :: p, s => ops.pruningBoundary s >>= fun _ => runScript ops p s

/-- A crash state at a point of a script from view `a`: a `SyncCrash` of some view of its trace,
with the exception of a sync or commit from that view. -/
def ScriptCrash (sp : Live ops) (a : View A C) (p : List (Call A)) (w : World) : Prop :=
  ∃ b ∈ a.trace p, SafeAt (SyncCrash sp.Keeps b (sp.TornOf b w)) w

theorem scriptCrash_of_step (sp : Live ops) {a : View A C} {c : Call A}
    {p : List (Call A)} {w : World} (h : sp.ScriptCrash (a.step c) p w) :
    sp.ScriptCrash a (c :: p) w := by
  obtain ⟨b, hb, hs⟩ := h
  exact ⟨b, View.mem_trace_step hb, hs⟩

theorem scriptCrash_of_kept (sp : Live ops) {a : View A C} (p : List (Call A)) {w : World}
    (h : SafeAt (KeptBy sp.Keeps a) w) : sp.ScriptCrash a p w :=
  ⟨a, View.mem_trace_self a p, h.1, fun d hd => .inl (h.2 d hd)⟩

theorem scriptCrash_of_rep (sp : Live ops) {a : View A C} {s : S} {w : World}
    (h : sp.Rep a s w) (p : List (Call A)) : sp.ScriptCrash a p w :=
  sp.scriptCrash_of_kept p (sp.rep_safe a s w h)

/-- A crash state of a sync or a commit from a handle of view `a` is a crash state of a point of
every script from `a`: the call keeps the items of `a`, or a torn image of its writes holds. -/
theorem scriptCrash_of_call (sp : Live ops) {a : View A C} {s : S} {w : World}
    (h : sp.Rep a s w) (p : List (Call A)) {w' : World}
    (hw : SafeAt (SyncCrash sp.Keeps a (sp.Torn s w w')) w') : sp.ScriptCrash a p w' := by
  refine ⟨a, View.mem_trace_self a p, hw.1, fun d hd => ?_⟩
  rcases hw.2 d hd with h1 | h1
  · exact .inl h1
  · exact .inr ⟨⟨s, w, h, h1⟩, sp.torn_pin a s w w' d h h1⟩

/-- What a script run from view `a` can leave. Ok: a handle of the view at the end of the
script. Err and crash: a crash state of a point of the script. Never a panic, never
divergence. -/
def scriptPost (sp : Live ops) (a : View A C) (p : List (Call A)) :
    Post (core.result.Result S JError) where
  ok r w' :=
    match r with
    | .Ok s' => sp.Rep (a.final p) s' w'
    | .Err _ => sp.ScriptCrash a p w'
  crash w' := sp.ScriptCrash a p w'

/-- The rest of a script after a call that returned Ok keeps its post for the whole script. -/
theorem script_rest (sp : Live ops) {a : View A C} {c : Call A} {p : List (Call A)} {s' : S}
    {w' : World}
    (h : wpv (sp.ScriptCrash (a.step c) p) (runScript ops p s') (sp.scriptPost (a.step c) p) w') :
    wpv (sp.ScriptCrash a (c :: p)) (runScript ops p s') (sp.scriptPost a (c :: p)) w' := by
  refine wpv_mono h ?_ id (fun _ h => sp.scriptCrash_of_step h) id
    (fun _ h => sp.scriptCrash_of_step h)
  intro r w'' hr
  cases r with
  | Ok s'' => exact hr
  | Err e => exact sp.scriptCrash_of_step hr

/--
A script of calls in any order, run from a handle, with an append clause for the appends of
the script: the composition of the clauses.

Premises: `Rep a s w`, the scope `Ok` of every call of the script, and the clause of
`append` for every append the scope admits.
- Ok: the handle stands for the view at the end of the script.
- Err (a call failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- crash: in every world the run passes through, every crash state keeps the items of a point
  of the script, or holds a torn image of a write of a sync or commit from that point.
-/
theorem scriptWith (sp : Live ops) (Ok : View A C → Call A → Prop)
    (hsync : ∀ a, Ok a .sync → 0 < a.room)
    (happ : ∀ a s w x, sp.Rep a s w → Ok a (.append x) →
      wpv (SafeAt (KeptBy sp.Keeps (a.step (.append x)))) (call (ops.append s x))
        (appendPost sp.Rep sp.Keeps a x) w)
    {a : View A C} {s : S} {w : World} (h : sp.Rep a s w) (p : List (Call A))
    (hp : ScriptOk Ok a p) :
    wpv (sp.ScriptCrash a p) (runScript ops p s) (sp.scriptPost a p) w := by
  induction p generalizing a s w with
  | nil =>
    simp only [runScript, wpv_pure]
    exact ⟨h, sp.scriptCrash_of_rep h []⟩
  | cons c p ih =>
    obtain ⟨hc, hp'⟩ := hp
    cases c with
    | append x =>
      have hs := happ a s w x h hc
      have hV : ∀ w', SafeAt (KeptBy sp.Keeps (a.step (.append x))) w' →
          sp.ScriptCrash a (.append x :: p) w' :=
        fun w' hw => sp.scriptCrash_of_step (sp.scriptCrash_of_kept p hw)
      simp only [runScript]
      refine wpv_bind_of (wpv_mono hs (fun _ _ h => h) id (fun _ h => h) id hV) ?_ id
        (fun w' h => hV w' h) id
      intro r w' hr
      cases r with
      | Ok r =>
        obtain ⟨s', pos⟩ := r
        exact sp.script_rest (ih hr.2 hp')
      | Err e =>
        simp only [wpv_pure]
        exact ⟨hV w' hr, hV w' hr⟩
    | sync =>
      have hs := sp.sync_spec a s w h (hsync a hc)
      have hV : ∀ w', SafeAt (SyncCrash sp.Keeps a (sp.Torn s w w')) w' →
          sp.ScriptCrash a (.sync :: p) w' := fun _ hw => sp.scriptCrash_of_call h _ hw
      simp only [runScript]
      refine wpv_bind_of (wpv_mono hs (fun _ _ h => h) id (fun _ h => h) id hV) ?_ id
        (fun w' h => hV w' h) id
      intro r w' hr
      cases r with
      | Ok s' => exact sp.script_rest (ih hr hp')
      | Err e =>
        simp only [wpv_pure]
        exact ⟨hV w' hr, hV w' hr⟩
    | commit =>
      have hs := sp.commit_spec a s w h
      have hV : ∀ w', SafeAt (SyncCrash sp.Keeps a (sp.Torn s w w')) w' →
          sp.ScriptCrash a (.commit :: p) w' := fun _ hw => sp.scriptCrash_of_call h _ hw
      simp only [runScript]
      refine wpv_bind_of (wpv_mono hs (fun _ _ h => h) id (fun _ h => h) id hV) ?_ id
        (fun w' h => hV w' h) id
      intro r w' hr
      cases r with
      | Ok s' => exact sp.script_rest (ih hr hp')
      | Err e =>
        simp only [wpv_pure]
        exact ⟨hV w' hr, hV w' hr⟩
    | size =>
      obtain ⟨x, hx, -⟩ := sp.size_spec a s w h
      simp only [runScript]
      rw [hx, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      exact ⟨sp.script_rest (ih h hp'), sp.scriptCrash_of_rep h _⟩
    | pruningBoundary =>
      obtain ⟨x, hx, -⟩ := sp.pruning_spec a s w h
      simp only [runScript]
      rw [hx, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      exact ⟨sp.script_rest (ih h hp'), sp.scriptCrash_of_rep h _⟩

/--
A script of `sync`, `commit`, `size` and `pruning_boundary` in any order, run from a handle: the
composition of the clauses of `Live`, with no other premise.

Premises: `Rep a s w`, and the scope of the script (`LiveOk`): it appends nothing, and every
sync has a sync left.
- Ok: the handle stands for the view at the end of the script.
- Err (a call failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- crash: in every world the run passes through, every crash state keeps the items of a point
  of the script, or holds a torn image of a write of a sync or commit from that point.
-/
theorem script (sp : Live ops) {a : View A C} {s : S} {w : World} (h : sp.Rep a s w)
    (p : List (Call A)) (hp : ScriptOk LiveOk a p) :
    wpv (sp.ScriptCrash a p) (runScript ops p s) (sp.scriptPost a p) w :=
  sp.scriptWith LiveOk (fun _ h => h) (fun _ _ _ _ _ h => h.elim) h p hp

end Live

namespace Appends

variable {ops : Ops S A X C}

/--
A script of `append`, `sync`, `commit`, `size` and `pruning_boundary` in any order, run from a
handle: the composition of the clauses, with no other premise.

Premises: `Rep a s w`, and the scope of the script (`SpecOk`): every append starts from a
view that `Fits`, and every sync has a sync left.
- Ok: the handle stands for the view at the end of the script.
- Err (a call failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- crash: in every world the run passes through, every crash state keeps the items of a point
  of the script, or holds a torn image of a write of a sync or commit from that point.
-/
theorem script (sp : Appends ops) {a : View A C} {s : S} {w : World} (h : sp.Rep a s w)
    (p : List (Call A)) (hp : ScriptOk (SpecOk sp.Fits) a p) :
    wpv (sp.ScriptCrash a p) (Live.runScript ops p s) (sp.scriptPost a p) w :=
  sp.toLive.scriptWith (SpecOk sp.Fits) (fun _ h => h)
    (fun a s w x h hf => sp.append_spec a s w x h hf) h p hp

end Appends

namespace Spec

variable {ops : Ops S A X C}

/-- The open of a new run with configuration `cfg` on disk `d` gives back view `b`: `init` in
every new run on `d` returns, if Ok, a journal whose size = synced lies in `b.synced .. b.size`,
whose start is at most `b.start` and whose items from `b.start` are those of `b`. It fails, dies
or runs forever only on a run that is not healthy, and then every crash state still keeps those
items or shows an exception of the open. A new run on `d` exists (`nextRun_rep`). -/
def ReopensTo (sp : Spec ops) (ctx : X) (cfg : C) (b : View A C) (d : Disk) : Prop :=
  ∀ w, sp.NextRun cfg d w →
    wpv (fun u => SafeAt (OpenCrash sp.Keeps cfg b.items b.start b.synced b.size
        (sp.OpenTorn cfg w u)) u)
      (call (ops.init ctx cfg))
      (initPost sp.Rep sp.Keeps sp.OpenTorn cfg b.items b.start b.synced b.size w
        (M.Healthy (call (ops.init ctx cfg)) w)) w

/-- A torn image of the open passes the check of a reopen (`open_torn_pin`). -/
theorem open_torn_crc (sp : Spec ops) (cfg : C) (w u : World) (d : Disk)
    (h : sp.OpenTorn cfg w u d) : CrcOf ops cfg d :=
  (sp.open_torn_pin cfg w u d h).crcOf

/-- In a crash at a world with no request in flight and only SYNC writes logged, no crash state
is an exception of an open (`open_torn_pin`, `TornPin.not_settled`). -/
theorem openTorn_settled (sp : Spec ops) {cfg : C} {w u : World} {d : Disk}
    (hp : inflight u = []) (hs : u.disk.Settled) : ¬ sp.OpenTorn cfg w u d :=
  fun ht => TornPin.not_settled hp hs (sp.open_torn_pin cfg w u d ht)

/-- No open has a torn image on the storage with no blob: no bytes there pass the check of a
reopen (`open_torn_crc`). -/
theorem openTorn_empty (sp : Spec ops) (cfg : C) (w u : World) :
    ¬ sp.OpenTorn cfg w u .empty :=
  fun ht => by
    obtain ⟨ps, -, hc⟩ := sp.open_torn_crc cfg w u _ ht
    exact crcPasses_empty _ _ hc

/-- A crash state that keeps the items of view `b` reopens to `b` (`init_spec`). -/
theorem reopensTo_of_keeps (sp : Spec ops) (ctx : X) {cfg : C} {b : View A C} {w₀ : World}
    {d : Disk} (hd : crashStates w₀ d) (hk : sp.Keeps cfg b.items b.start b.synced b.size d) :
    sp.ReopensTo ctx cfg b d :=
  fun w hn => sp.init_spec ctx cfg w₀ d w b.items b.start b.synced b.size hd hk hn

/-- Every crash state of the world of a handle reopens to its view, with no exception: the
world of a handle keeps the items of its view (`rep_safe`). -/
theorem reopensTo_of_rep (sp : Spec ops) (ctx : X) {b : View A C} {s : S} {w : World}
    (h : sp.Rep b s w) : CrashSafe (sp.ReopensTo ctx b.cfg b) w :=
  fun d hd => sp.reopensTo_of_keeps ctx hd ((sp.rep_safe _ _ _ h).2 d hd)

/-- A crash at world `w'`, then the open of a new run with configuration `cfg`: for every crash
state `d` some view `b` of `bs` explains it. Either `d` holds a torn image of a write of a
sync or commit from `b`, torn at `w'` (`TornOf`), or `d` reopens to `b` (`ReopensTo`). -/
def CrashThenOpen (sp : Spec ops) (ctx : X) (cfg : C) (bs : List (View A C)) (w' : World) :
    Prop :=
  ∀ d, crashStates w' d → ∃ b ∈ bs, sp.TornOf b w' d ∨ sp.ReopensTo ctx cfg b d

/-- A crash state of a point of a script reopens to the view of that point, or holds a torn
image of a write of a sync or commit from it. -/
theorem crashThenOpen_of_scriptCrash (sp : Spec ops) (ctx : X) {a : View A C}
    {p : List (Call A)} {w' : World} (h : sp.ScriptCrash a p w') :
    sp.CrashThenOpen ctx a.cfg (a.trace p) w' := by
  obtain ⟨b, hb, -, hc⟩ := h
  intro d hd
  refine ⟨b, hb, ?_⟩
  rcases hc d hd with hk | ht
  · refine .inr (sp.reopensTo_of_keeps ctx hd ?_)
    have : sp.Keeps b.cfg b.items b.start b.synced b.size d := hk
    rw [View.cfg_of_mem_trace hb] at this
    exact this
  · exact .inl ht

/--
The end-to-end statement over public calls: run a script of `append`, `sync`, `commit`,
`size` and `pruning_boundary` from a handle, crash at any point, open the journal in a new run.

Premises: `Rep a s w`, and the scope of the script (`SpecOk`).
- Ok: the handle stands for the view at the end of the script.
- Err (a call failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- In every world the run passes through, for every crash state `d` some view `b` of the
  script's trace explains `d`: `d` holds a torn image of a write of a sync or commit from `b`
  with a unit torn in that world (`TornOf`, `TornPinV`), or `Journal::init` in every new run
  on `d` returns, if Ok, a journal whose size = synced lies in `b.synced .. b.size`, whose
  start is at most `b.start` and whose items from `b.start` are those of `b`, and if it fails
  or dies, every crash state still keeps those items or shows an exception of the open. It
  fails, dies or runs forever only on a run that is not healthy.
-/
theorem script_then_open (sp : Spec ops) (ctx : X) {a : View A C} {s : S} {w : World}
    (h : sp.Rep a s w) (p : List (Call A)) (hp : ScriptOk (SpecOk sp.Fits) a p) :
    wpv (sp.CrashThenOpen ctx a.cfg (a.trace p)) (Live.runScript ops p s) (sp.scriptPost a p)
      w :=
  ⟨(sp.toFresh.toAppends.script h p hp).1,
    (sp.toFresh.toAppends.script h p hp).2.mono fun _ h => sp.crashThenOpen_of_scriptCrash ctx h⟩

/--
The end-to-end statement over public calls, at the point it speaks of: run a script of
`append`, `sync`, `commit`, `size` and `pruning_boundary` from a handle. Once the calls of a
prefix `q` returned Ok, a crash there, then the open of the journal in a new run, gives back
every item that a commit or sync of `q` returned Ok for, in order, and no item that was never
appended. A crash in a world the next call `c` passes through does the same, but for a torn
image whose checksum verifies.

Premises: `Rep a s w`, the scope of the script `q ++ [c]` (`SpecOk`), and the run of `q` from
`s` in `w` returned Ok with the handle `s1` in world `w1`.
- The handle `s1` stands for `b := a.final q`, the view at the end of `q`.
- At `w1` every crash state reopens to `b` (`ReopensTo`), with no exception: `Journal::init`
  in every new run returns, if Ok, a journal whose size = synced lies in `b.synced .. b.size`,
  whose start is at most `b.start` and whose items from `b.start` are those of `b`. It fails,
  dies or runs forever only on a run that is not healthy.
- In every world the call `c` from `s1` passes through, every crash state reopens to `b` or to
  `b.step c` (for an append of `x`: at most `b.size + 1` items, with `x` at `b.size`), or holds
  a torn image of a write of a sync or commit from `b`, torn in the world of the crash
  (`TornOf`, `torn_pin`): a unit a reopen checks (a blob of the checkpoint, or a CRC slot of
  a page with the bytes it covers) verifies with bytes that no crash of that world leaves when
  each pending write and resize lands entirely or not at all. That is the only exception: a
  checksum coincidence on a torn unit, out of scope by the owner's rule. An exception of the
  open is pinned the same way (`open_torn_pin`).
- Ok, Err, panic, divergence of `c`: as in `Appends.script`.
-/
theorem prefix_then_open (sp : Spec ops) (ctx : X) {a : View A C} {s : S} {w : World}
    (h : sp.Rep a s w) (q : List (Call A)) (c : Call A)
    (hq : ScriptOk (SpecOk sp.Fits) a (q ++ [c])) {s1 : S} {w1 : World}
    (hr : (Live.runScript ops q s).result w = .ok (.Ok s1) w1) :
    sp.Rep (a.final q) s1 w1 ∧ CrashSafe (sp.ReopensTo ctx a.cfg (a.final q)) w1 ∧
      (Live.runScript ops [c] s1).Always
        (sp.CrashThenOpen ctx a.cfg [a.final q, (a.final q).step c]) w1 := by
  obtain ⟨hq1, hc⟩ := (scriptOk_append (SpecOk sp.Fits) a q [c]).mp hq
  have hw := (sp.toFresh.toAppends.script h q hq1).1
  unfold wp at hw
  rw [hr] at hw
  have hrep : sp.Rep (a.final q) s1 w1 := hw
  have hcfg : (a.final q).cfg = a.cfg := View.cfg_final a q
  have h1 := sp.reopensTo_of_rep ctx hrep
  have h2 := (sp.toFresh.toAppends.script hrep [c] hc).2.mono
    fun _ h => sp.crashThenOpen_of_scriptCrash ctx h
  rw [hcfg] at h1 h2
  exact ⟨hrep, h1, h2⟩

end Spec

namespace Fresh

variable {ops : Ops S A X C}

/-! ## On a healthy machine -/

/-- Every instance has a handle of a new journal with a sync left, no item and a pruning
boundary of 0, from which every view of its configuration with at most one item from position 0
takes an append: the one that `init` returns on a healthy run from an empty storage
(`fresh_run`, `M.healthy_exists`). -/
theorem fresh_handle_fits (sp : Fresh ops) :
    ∃ a s w, sp.Rep a s w ∧ 0 < a.room ∧ a.size = 0 ∧ a.start = 0 ∧
      ∀ b : View A C, b.cfg = a.cfg → b.start = 0 → b.size ≤ 1 → sp.Fits b := by
  obtain ⟨ctx, cfg, w₀, hn₀, hf⟩ := sp.fresh_run
  obtain ⟨τ, hh⟩ := M.healthy_exists (call (ops.init ctx cfg)) w₀
  have h := sp.init_empty ctx cfg (w₀.withTape τ) (sp.nextRun_tape cfg .empty w₀ τ hn₀)
  unfold wp at h
  cases hm : (call (ops.init ctx cfg)).result (w₀.withTape τ) with
  | ok r w' =>
    rw [hm] at h
    cases r with
    | Ok s =>
      obtain ⟨a, hc, h0, -, hs, hr, hrep⟩ := h
      exact ⟨a, s, w', hrep, hr, h0, hs, fun b hb => hf b (hb.trans hc)⟩
    | Err e => exact absurd hh h
  | panic => rw [hm] at h; exact h.elim
  | ub => rw [hm] at h; exact h.elim
  | crash w' => rw [hm] at h; exact absurd hh h
  | div => rw [hm] at h; exact absurd hh h

/-- Every instance has a handle of a new journal with a sync left, no item and a pruning
boundary of 0, whose view takes an append (`fresh_handle_fits`). -/
theorem fresh_handle (sp : Fresh ops) :
    ∃ a s w, sp.Rep a s w ∧ 0 < a.room ∧ sp.Fits a ∧ a.size = 0 ∧ a.start = 0 := by
  obtain ⟨a, s, w, h, hr, h0, hs, hf⟩ := sp.fresh_handle_fits
  exact ⟨a, s, w, h, hr, hf a rfl hs (by omega), h0, hs⟩

/-- `Journal::init` in a new run on an empty storage has a run that returns a handle of a new
journal with a sync left, no item and a pruning boundary of 0, from which `append x` then `sync`
are in scope: on an oracle that makes the run healthy (`fresh_run`, `init_empty`,
`M.healthy_exists`). -/
theorem init_runs (sp : Fresh ops) : ∃ (ctx : X) (cfg : C) (w : World) (τ : Nat → Nat) (s : S)
    (w' : World) (a : View A C), sp.NextRun cfg .empty w ∧
    (call (ops.init ctx cfg)).result (w.withTape τ) = .ok (.Ok s) w' ∧
    sp.Rep a s w' ∧ a.size = 0 ∧ a.start = 0 ∧ 0 < a.room ∧
    ∀ x : A, ScriptOk (SpecOk sp.Fits) a [.append x, .sync] := by
  obtain ⟨ctx, cfg, w₀, hn₀, hf⟩ := sp.fresh_run
  obtain ⟨τ, hh⟩ := M.healthy_exists (call (ops.init ctx cfg)) w₀
  have h := sp.init_empty ctx cfg (w₀.withTape τ) (sp.nextRun_tape cfg .empty w₀ τ hn₀)
  unfold wp at h
  cases hm : (call (ops.init ctx cfg)).result (w₀.withTape τ) with
  | ok r w' =>
    rw [hm] at h
    cases r with
    | Ok s =>
      obtain ⟨a, hc, h0, -, hs, hr, hrep⟩ := h
      refine ⟨ctx, cfg, w₀, τ, s, w', a, hn₀, hm, hrep, h0, hs, hr, fun x => ?_⟩
      exact ⟨hf a hc hs (by omega), by simpa [View.step, SpecOk] using hr, trivial⟩
    | Err e => exact absurd hh h
  | panic => rw [hm] at h; exact h.elim
  | ub => rw [hm] at h; exact h.elim
  | crash w' => rw [hm] at h; exact absurd hh h
  | div => rw [hm] at h; exact absurd hh h

/-- A clause and the liveness clause of one call: on a healthy run, Ok with what the clause
says of Ok. -/
theorem healthy_of {T : Type} {m : M (core.result.Result T JError)}
    {Q : Post (core.result.Result T JError)} {P : T → World → Prop} {w : World}
    (h : wp m Q w) (hok : wp m (okPost (M.Healthy m w)) w) (hQ : ¬ Q.panic) (hQd : ¬ Q.div)
    (hP : ∀ t w', Q.ok (.Ok t) w' → P t w') : wph m (okWith P) w := fun hh => by
  unfold wp at h hok ⊢
  cases hm : m.result w with
  | ok r w' =>
    rw [hm] at h hok
    obtain ⟨t, rfl⟩ := hok hh
    exact ⟨t, rfl, hP t w' h⟩
  | panic => rw [hm] at h; exact hQ h
  | ub => rw [hm] at h; exact h
  | crash w' => rw [hm] at hok; exact hok hh
  | div => rw [hm] at h; exact hQd h

/-- `Mutable::sync` on a healthy machine, from a handle of view `a` with a sync left: Ok with a
handle of the persisted view. Never an error, a panic, a crash or divergence. -/
theorem sync_healthy (sp : Fresh ops) {a : View A C} {s : S} {w : World} (h : sp.Rep a s w)
    (hr : 0 < a.room) :
    wph (call (ops.sync s)) (okWith fun s' w' => sp.Rep a.persisted s' w') w :=
  healthy_of (sp.sync_spec a s w h hr).1 (sp.sync_ok a s w h hr) id id fun _ _ h => h

/-- `Mutable::commit` on a healthy machine: Ok with a handle of the committed view. Never an
error, a panic, a crash or divergence. -/
theorem commit_healthy (sp : Fresh ops) {a : View A C} {s : S} {w : World} (h : sp.Rep a s w) :
    wph (call (ops.commit s)) (okWith fun s' w' => sp.Rep a.committed s' w') w :=
  healthy_of (sp.commit_spec a s w h).1 (sp.commit_ok a s w h) id id fun _ _ h => h

/-- `Journal::append` of `x` on a healthy machine, from a view that `Fits`: Ok with the
position `a.size` and a handle of one more item. Never an error, a panic, a crash or
divergence. -/
theorem append_healthy (sp : Fresh ops) {a : View A C} {s : S} {w : World} (x : A)
    (h : sp.Rep a s w) (hf : sp.Fits a) :
    wph (call (ops.append s x))
      (okWith fun r w' => r.2.toNat = a.size ∧ sp.Rep (a.step (.append x)) r.1 w') w :=
  healthy_of (sp.append_spec a s w x h hf).1 (sp.append_ok a s w x h hf) id id
    fun _ _ h => h

/-- One call of a script, then the rest: on a healthy run the rest runs from the handle the
call returned, and an error or a crash of the call means the run was not healthy. -/
theorem step_ok {T : Type} {m : M (core.result.Result T JError)}
    {k : core.result.Result T JError → M (core.result.Result S JError)}
    {Q : Post (core.result.Result T JError)} {w : World} (h : wp m Q w)
    (hok : wp m (okPost (M.Healthy m w)) w) (hQ : ¬ Q.panic) (hQd : ¬ Q.div)
    (herr : ∀ e, k (.Err e) = pure (.Err e))
    (hcont : ∀ t w', Q.ok (.Ok t) w' →
      wp (k (.Ok t)) (okPost (M.Healthy (k (.Ok t)) w')) w') :
    wp (m >>= k) (okPost (M.Healthy (m >>= k) w)) w := by
  rw [wp_bind]
  unfold wp at h hok ⊢
  cases hm : m.result w with
  | ok r w' =>
    rw [hm] at h hok
    cases r with
    | Ok t =>
      exact okPost_mono (hcont t w' h) fun hh => M.Healthy.right hh hm
    | Err e =>
      show wp (k (.Err e)) _ w'
      rw [herr, wp_pure]
      intro hh
      obtain ⟨t, ht⟩ := hok (M.Healthy.left hh)
      cases ht
  | panic => rw [hm] at h; exact absurd h hQ
  | ub => rw [hm] at h; exact h
  | crash w' => rw [hm] at hok; exact fun hh => hok hh.left
  | div => rw [hm] at h; exact absurd h hQd

/--
A script of `append`, `sync`, `commit`, `size` and `pruning_boundary` in any order, run from
a handle on a healthy machine: no call returns an error.

Premises: `Rep a s w`, and the scope of the script (`SpecOk`).
- Ok: the outcome of every healthy run. Err and crash: only on a run that is not healthy.
- panic, divergence: not judged here (`Appends.script`: never).
-/
theorem script_ok (sp : Fresh ops) {a : View A C} {s : S} {w : World} (h : sp.Rep a s w)
    (p : List (Call A)) (hp : ScriptOk (SpecOk sp.Fits) a p) :
    wp (Live.runScript ops p s) (okPost (M.Healthy (Live.runScript ops p s) w)) w := by
  induction p generalizing a s w with
  | nil =>
    simp only [Live.runScript, wp_pure]
    exact fun _ => ⟨s, rfl⟩
  | cons c p ih =>
    obtain ⟨hc, hp'⟩ := hp
    cases c with
    | append x =>
      exact step_ok (sp.append_spec a s w x h hc).1 (sp.append_ok a s w x h hc) id id
        (fun _ => rfl) fun ⟨_, _⟩ _ hq => ih hq.2 hp'
    | sync =>
      exact step_ok (sp.sync_spec a s w h hc).1 (sp.sync_ok a s w h hc) id id
        (fun _ => rfl) fun t w' hq => ih hq hp'
    | commit =>
      exact step_ok (sp.commit_spec a s w h).1 (sp.commit_ok a s w h) id id
        (fun _ => rfl) fun t w' hq => ih hq hp'
    | size =>
      obtain ⟨x, hx, -⟩ := sp.size_spec a s w h
      show wp (ops.size s >>= fun _ => Live.runScript ops p s)
        (okPost (M.Healthy (ops.size s >>= fun _ => Live.runScript ops p s) w)) w
      rw [hx, pure_bind]
      exact ih h hp'
    | pruningBoundary =>
      obtain ⟨x, hx, -⟩ := sp.pruning_spec a s w h
      show wp (ops.pruningBoundary s >>= fun _ => Live.runScript ops p s)
        (okPost (M.Healthy (ops.pruningBoundary s >>= fun _ => Live.runScript ops p s) w)) w
      rw [hx, pure_bind]
      exact ih h hp'

/--
The end-to-end statement on a healthy machine: a script of `append`, `sync`, `commit`, `size`
and `pruning_boundary` in any order, run from a handle.

Premises: `Rep a s w`, the scope of the script (`SpecOk`), and a healthy run (`wph`).
- Ok: the handle stands for the view at the end of the script.
- Err, panic, crash, divergence: never.
-/
theorem script_healthy (sp : Fresh ops) {a : View A C} {s : S} {w : World} (h : sp.Rep a s w)
    (p : List (Call A)) (hp : ScriptOk (SpecOk sp.Fits) a p) :
    wph (Live.runScript ops p s) (okWith fun s' w' => sp.Rep (a.final p) s' w') w :=
  healthy_of (sp.toAppends.script h p hp).1 (sp.script_ok h p hp) id id fun _ _ h => h

/-! ## The clauses of a healthy machine are not vacuous -/

/-- A call that meets `okWith P` returns Ok with a value that meets `P`. -/
theorem result_of_okWith {T : Type} {m : M (core.result.Result T JError)}
    {P : T → World → Prop} {w : World} (h : wp m (okWith P) w) :
    ∃ t w', m.result w = .ok (.Ok t) w' ∧ P t w' := by
  unfold wp at h
  cases hm : m.result w with
  | ok r w' =>
    rw [hm] at h
    obtain ⟨t, rfl, hp⟩ := h
    exact ⟨t, w', rfl, hp⟩
  | panic => rw [hm] at h; exact h.elim
  | ub => rw [hm] at h; exact h.elim
  | crash w' => rw [hm] at h; exact h.elim
  | div => rw [hm] at h; exact h.elim

/-- `Mutable::sync` has a run on which it returns Ok: at every handle with a sync left, some
oracle makes the run healthy, and there sync returns a handle of the persisted view. The world
differs from `w` only in the answers of the oracle. -/
theorem sync_runs (sp : Fresh ops) {a : View A C} {s : S} {w : World} (h : sp.Rep a s w)
    (hr : 0 < a.room) :
    ∃ τ s' w', (call (ops.sync s)).result (w.withTape τ) = .ok (.Ok s') w' ∧
      sp.Rep a.persisted s' w' := by
  obtain ⟨τ, hh⟩ := M.healthy_exists (call (ops.sync s)) w
  obtain ⟨s', w', hm, hp⟩ := result_of_okWith (sp.sync_healthy (sp.rep_tape a s w τ h) hr hh)
  exact ⟨τ, s', w', hm, hp⟩

/-- `Mutable::commit` has a run on which it returns Ok, at every handle: there it returns a handle
of the committed view. The world differs from `w` only in the answers of the oracle. -/
theorem commit_runs (sp : Fresh ops) {a : View A C} {s : S} {w : World} (h : sp.Rep a s w) :
    ∃ τ s' w', (call (ops.commit s)).result (w.withTape τ) = .ok (.Ok s') w' ∧
      sp.Rep a.committed s' w' := by
  obtain ⟨τ, hh⟩ := M.healthy_exists (call (ops.commit s)) w
  obtain ⟨s', w', hm, hp⟩ := result_of_okWith (sp.commit_healthy (sp.rep_tape a s w τ h) hh)
  exact ⟨τ, s', w', hm, hp⟩

/-- `Journal::append` of `x` has a run on which it returns Ok, at every handle whose view
`Fits`: there it returns the position `a.size` and a handle of the view with `x` appended. The
world differs from `w` only in the answers of the oracle. -/
theorem append_runs (sp : Fresh ops) {a : View A C} {s : S} {w : World} (x : A)
    (h : sp.Rep a s w) (hf : sp.Fits a) :
    ∃ τ r w', (call (ops.append s x)).result (w.withTape τ) = .ok (.Ok r) w' ∧
      r.2.toNat = a.size ∧ sp.Rep (a.step (.append x)) r.1 w' := by
  obtain ⟨τ, hh⟩ := M.healthy_exists (call (ops.append s x)) w
  obtain ⟨r, w', hm, hp⟩ :=
    result_of_okWith (sp.append_healthy x (sp.rep_tape a s w τ h) hf hh)
  exact ⟨τ, r, w', hm, hp⟩

/-- Every instance has a handle of a journal that holds one item `x` at position 0, with a sync
left: `init` from an empty storage, then `append x`, both on healthy runs. -/
theorem item_handle (sp : Fresh ops) (x : A) :
    ∃ a s w, sp.Rep a s w ∧ 0 < a.room ∧ a.start = 0 ∧ a.size = 1 ∧ a.items 0 = x := by
  obtain ⟨a, s, w, h, hr, hf, h0, hs⟩ := sp.fresh_handle
  obtain ⟨-, r, w', -, -, hrep⟩ := sp.append_runs x h hf
  refine ⟨_, r.1, w', hrep, hr, hs, by simp [View.step, h0], ?_⟩
  simp [View.step, h0]

end Fresh

namespace Spec

variable {ops : Ops S A X C}

/--
Every crash state of the world of a handle reopens to its view on some run: a new run on it
exists (`nextRun_rep`), some oracle makes `init` healthy there (`M.healthy_exists`), and `init`
then returns Ok a handle of a view `a` whose size = synced lies in `b.synced .. b.size`, whose
start is at most `b.start` and whose items from `b.start` are those of `b`.
-/
theorem reopen_rep (sp : Spec ops) (ctx : X) {b : View A C} {s : S} {w₀ : World}
    (h : sp.Rep b s w₀) {d : Disk} (hd : crashStates w₀ d) :
    ∃ (w : World) (s' : S) (w' : World) (a : View A C), sp.NextRun b.cfg d w ∧
      (call (ops.init ctx b.cfg)).result w = .ok (.Ok s') w' ∧ sp.Rep a s' w' ∧
      b.synced ≤ a.synced ∧ a.synced = a.size ∧ a.size ≤ b.size ∧ a.start ≤ b.start ∧
      ∀ i, b.start ≤ i → i < a.size → a.items i = b.items i := by
  obtain ⟨wn, hn⟩ := sp.nextRun_rep _ _ _ h d
  obtain ⟨τ, hh⟩ := M.healthy_exists (call (ops.init ctx b.cfg)) wn
  have hn' := sp.nextRun_tape b.cfg d wn τ hn
  have hi := (sp.reopensTo_of_rep ctx h d hd (wn.withTape τ) hn').1
  unfold wp at hi
  cases hm : (call (ops.init ctx b.cfg)).result (wn.withTape τ) with
  | ok r w' =>
    rw [hm] at hi
    cases r with
    | Ok s' =>
      obtain ⟨a, -, hk1, hsz, hm1, hst, hv, hrep⟩ := hi
      exact ⟨wn.withTape τ, s', w', a, hn', hm, hrep, hk1, hsz, hm1, hst, hv⟩
    | Err e => exact absurd hh hi.1
  | panic => rw [hm] at hi; exact hi.elim
  | ub => rw [hm] at hi; exact hi.elim
  | crash w' => rw [hm] at hi; exact absurd hh hi.1
  | div => rw [hm] at hi; exact absurd hh hi

/--
Every instance reopens a committed item: `Journal::init` from an empty storage, `append x` and
`commit` on healthy runs, a crash state `d` of the world where `commit` returned, and a new
run on `d` whose oracle makes `init` healthy: there `init` returns Ok a handle of a journal
that holds `x` at position 0 and nothing else. So the premises of `prefix_then_open` and the
new runs of `CrashThenOpen` are met by every instance.
-/
theorem reopen_one (sp : Spec ops) (x : A) : ∃ (ctx : X) (cfg : C) (w₀ : World) (d : Disk)
    (w : World) (s : S) (w' : World) (a : View A C), crashStates w₀ d ∧ sp.NextRun cfg d w ∧
    (call (ops.init ctx cfg)).result w = .ok (.Ok s) w' ∧ sp.Rep a s w' ∧ a.start = 0 ∧
    a.size = 1 ∧ a.synced = 1 ∧ a.items 0 = x := by
  obtain ⟨ctx, -, -, -, -⟩ := sp.fresh_run
  obtain ⟨a0, s0, w0, h0, -, hf, hz, hs0⟩ := sp.toFresh.fresh_handle
  obtain ⟨-, r, w1, -, -, h1⟩ := sp.toFresh.append_runs x h0 hf
  obtain ⟨-, s2, w2, -, h2⟩ := sp.toFresh.commit_runs h1
  obtain ⟨d, hd⟩ := Commonware.crashStates_nonempty w2
  obtain ⟨w, s, w', a, hn, hm, hrep, hk1, hsz, hm1, hst, hv⟩ := sp.reopen_rep ctx h2 hd
  simp only [View.committed, View.step, hz, hs0] at hk1 hm1 hst hv
  refine ⟨ctx, _, w2, d, w, s, w', a, hd, hn, hm, hrep, by omega, by omega, by omega, ?_⟩
  rw [hv 0 (by omega) (by omega)]
  simp

/--
Every instance reopens two committed items in their order: `Journal::init` from an empty
storage, `append x`, `append y` and `commit` on healthy runs, a crash state `d` of the world
where `commit` returned, and a new run on `d` whose oracle makes `init` healthy: there `init`
returns Ok a handle of a journal that holds `x` at position 0, `y` at position 1 and nothing
else. A journal that loses the newest of two committed items, prunes the oldest, or invents a
third has no instance (`JournalMutants`, section reopen).
-/
theorem reopen_two (sp : Spec ops) (x y : A) : ∃ (ctx : X) (cfg : C) (w₀ : World) (d : Disk)
    (w : World) (s : S) (w' : World) (a : View A C), crashStates w₀ d ∧ sp.NextRun cfg d w ∧
    (call (ops.init ctx cfg)).result w = .ok (.Ok s) w' ∧ sp.Rep a s w' ∧ a.start = 0 ∧
    a.size = 2 ∧ a.synced = 2 ∧ a.items 0 = x ∧ a.items 1 = y := by
  obtain ⟨ctx, -, -, -, -⟩ := sp.fresh_run
  obtain ⟨a0, s0, w0, h0, -, hz, hs0, hf⟩ := sp.toFresh.fresh_handle_fits
  obtain ⟨-, r1, w1, -, -, h1⟩ := sp.toFresh.append_runs x h0 (hf a0 rfl hs0 (by omega))
  have hf1 : sp.Fits (a0.step (.append x)) :=
    hf _ (View.cfg_step _ _) (by simp [View.step, hs0]) (by simp [View.step, hz])
  obtain ⟨-, r2, w2, -, -, h2⟩ := sp.toFresh.append_runs y h1 hf1
  obtain ⟨-, s3, w3, -, h3⟩ := sp.toFresh.commit_runs h2
  obtain ⟨d, hd⟩ := Commonware.crashStates_nonempty w3
  obtain ⟨w, s, w', a, hn, hm, hrep, hk1, hsz, hm1, hst, hv⟩ := sp.reopen_rep ctx h3 hd
  simp only [View.committed, View.step, hz, hs0] at hk1 hm1 hst hv
  refine ⟨ctx, _, w3, d, w, s, w', a, hd, hn, hm, hrep, by omega, by omega, by omega, ?_, ?_⟩
  · rw [hv 0 (by omega) (by omega)]
    simp
  · rw [hv 1 (by omega) (by omega)]
    simp

end Spec

/-! ## Reads: the values of the items -/

/-- The read functions of a fixed journal with handle type `S` and item type `A`. `read` returns
the future that the caller awaits. -/
structure ReadOps (S A : Type) where
  read : S → U64 → M (Future (core.result.Result A JError))

section readPost

variable (Rep : View A C → S → World → Prop)
  (Keeps : C → (Nat → A) → Nat → Nat → Nat → Disk → Prop)

/-- What `read` of position `pos` on handle `s` of view `a` can leave, with `H` the health of
the run. Ok: the item appended at `pos`, which lies in `start .. size`. Err: outside
`start .. size`, or inside it on a run that is not healthy. After both the handle stands for
`a`. Crash: only on a run that is not healthy, and every crash state keeps the items of `a`.
Never a panic. Divergence only on a run that is not healthy. Which error a read returns is not
stated. -/
def readPost (a : View A C) (s : S) (pos : U64) (H : Prop) :
    Post (core.result.Result A JError) where
  ok r w' := Rep a s w' ∧
    match r with
    | .Ok y => a.start ≤ pos.toNat ∧ pos.toNat < a.size ∧ y = a.items pos.toNat
    | .Err _ => a.start ≤ pos.toNat → pos.toNat < a.size → ¬ H
  panic := False
  crash w' := ¬ H ∧ SafeAt (KeptBy Keeps a) w'
  div := ¬ H

end readPost

/--
What a caller of a journal with operations `ops` and read functions `rd` may rely on: `Spec`,
and the clause of `read`, which observes the values of the items. With it, a journal that answers
another item than the one appended at a position has no instance (`JournalMutants`).
-/
structure Reads (ops : Ops S A X C) (rd : ReadOps S A) extends Spec ops where
  /-- `Contiguous::read`: "Read the item at the given position". -/
  read_spec : ∀ a s w pos, Rep a s w →
    wpv (SafeAt (KeptBy Keeps a)) (call (rd.read s pos))
      (readPost Rep Keeps a s pos (M.Healthy (call (rd.read s pos)) w)) w

namespace Reads

variable {ops : Ops S A X C} {rd : ReadOps S A}

/-- `Contiguous::read` of a position in `start .. size` on a healthy machine: Ok with the item
appended there, and the handle keeps its view. Never an error, a panic, a crash or divergence. -/
theorem read_healthy (sp : Reads ops rd) {a : View A C} {s : S} {w : World} {pos : U64}
    (h : sp.Rep a s w) (h1 : a.start ≤ pos.toNat) (h2 : pos.toNat < a.size) :
    wph (call (rd.read s pos)) (okWith fun y w' => y = a.items pos.toNat ∧ sp.Rep a s w') w :=
  fun hh => by
    have hr := (sp.read_spec a s w pos h).1
    unfold wp at hr ⊢
    cases hm : (call (rd.read s pos)).result w with
    | ok r w' =>
      rw [hm] at hr
      cases r with
      | Ok y => exact ⟨y, rfl, hr.2.2.2, hr.1⟩
      | Err e => exact absurd hh (hr.2 h1 h2)
    | panic => rw [hm] at hr; exact hr
    | ub => rw [hm] at hr; exact hr
    | crash w' => rw [hm] at hr; exact hr.1 hh
    | div => rw [hm] at hr; exact hr hh

/-- `Contiguous::read` has a run on which it returns the item: at every handle and every position
in `start .. size`, some oracle makes the run healthy, and there read returns the item appended
at that position. -/
theorem read_runs (sp : Reads ops rd) {a : View A C} {s : S} {w : World} {pos : U64}
    (h : sp.Rep a s w) (h1 : a.start ≤ pos.toNat) (h2 : pos.toNat < a.size) :
    ∃ τ w', (call (rd.read s pos)).result (w.withTape τ) =
      .ok (.Ok (a.items pos.toNat)) w' := by
  obtain ⟨τ, hh⟩ := M.healthy_exists (call (rd.read s pos)) w
  obtain ⟨y, w', hm, hy, -⟩ :=
    Fresh.result_of_okWith (sp.read_healthy (sp.rep_tape a s (w.withTape τ) τ (by
      simpa using sp.rep_tape a s w τ h)) h1 h2 (by simpa using hh))
  refine ⟨τ, w', ?_⟩
  rw [← hy]
  simpa using hm

/-- After a crash, the items a disk kept are read back: `Journal::init` in a new run on a crash
state that keeps the items `p .. k` with values `v` and holds none at or above `m` returns, if
Ok, a handle whose `read` of a position in `p .. k` returns on a healthy run the kept item
there. -/
theorem reopen_read (sp : Reads ops rd) (ctx : X) {cfg : C} {w₀ : World} {d : Disk} {w : World}
    {v : Nat → A} {p k m : Nat} (hd : crashStates w₀ d) (hk : sp.Keeps cfg v p k m d)
    (hn : sp.NextRun cfg d w) {s : S} {w' : World}
    (hi : (call (ops.init ctx cfg)).result w = .ok (.Ok s) w') {pos : U64} (h1 : p ≤ pos.toNat)
    (h2 : pos.toNat < k) :
    wph (call (rd.read s pos)) (okWith fun y _ => y = v pos.toNat) w' := by
  have hw := (sp.init_spec ctx cfg w₀ d w v p k m hd hk hn).1
  unfold wp at hw
  rw [hi] at hw
  obtain ⟨a, -, hk', hss, -, hsp, hv, hrep⟩ := hw
  have hr := sp.read_healthy hrep (Nat.le_trans hsp h1) (by omega)
  refine wph_mono hr (fun r w'' hq => ?_) id (fun _ => id) id
  obtain ⟨y, hy, hy1, -⟩ := hq
  exact ⟨y, hy, by rw [hy1, hv _ h1 (by omega)]⟩

/-- Every instance of `Reads` reads two committed items back in their order after a crash: the
handle that `init` returns in `Spec.reopen_two` reads `x` at position 0 and `y` at position 1,
each on some run. A journal whose reopen reads them in another order, or the same item at both
positions, has no instance (`JournalMutants`, section reopen). -/
theorem reopen_two_read (sp : Reads ops rd) (x y : A) : ∃ (ctx : X) (cfg : C) (w₀ : World)
    (d : Disk) (w : World) (s : S) (w' : World), crashStates w₀ d ∧ sp.NextRun cfg d w ∧
    (call (ops.init ctx cfg)).result w = .ok (.Ok s) w' ∧
    (∃ τ w'', (call (rd.read s 0)).result (w'.withTape τ) = .ok (.Ok x) w'') ∧
    ∃ τ w'', (call (rd.read s 1)).result (w'.withTape τ) = .ok (.Ok y) w'' := by
  obtain ⟨ctx, cfg, w₀, d, w, s, w', a, hd, hn, hm, hrep, h0, h2, -, hx, hy⟩ :=
    sp.toSpec.reopen_two x y
  obtain ⟨τ₀, w₀', h₀⟩ := sp.read_runs (pos := 0) hrep (by simp [h0]) (by simp [h2])
  obtain ⟨τ₁, w₁', h₁⟩ := sp.read_runs (pos := 1) hrep (by simp [h0]) (by simp [h2])
  refine ⟨ctx, cfg, w₀, d, w, s, w', hd, hn, hm, ⟨τ₀, w₀', ?_⟩, τ₁, w₁', ?_⟩
  · simpa [hx] using h₀
  · simpa [hy] using h₁

/-- A crash at world `w'`, then the open of a new run with configuration `cfg`, then reads: for
every crash state `d` some view `b` of `bs` explains it. Either `d` holds a torn image of a
write of a sync or commit from `b`, or `init` in every new run on `d` that returns a handle gives a
handle whose `read` of a position in `b.start .. b.synced` returns on a healthy run the item that
`b` holds there. -/
def CrashThenRead (sp : Reads ops rd) (ctx : X) (cfg : C) (bs : List (View A C)) (w' : World) :
    Prop :=
  ∀ d, crashStates w' d → ∃ b ∈ bs, sp.TornOf b w' d ∨
    ∀ w s w'', sp.NextRun cfg d w → (call (ops.init ctx cfg)).result w = .ok (.Ok s) w'' →
      ∀ pos : U64, b.start ≤ pos.toNat → pos.toNat < b.synced →
        wph (call (rd.read s pos)) (okWith fun y _ => y = b.items pos.toNat) w''

/--
The values of the items survive a crash: run a script of `append`, `sync`, `commit`, `size` and
`pruning_boundary` from a handle, crash at any point, open the journal in a new run, read.

Premises: `Rep a s w`, and the scope of the script (`SpecOk`).
- In every world the run passes through, for every crash state `d` some view `b` of the
  script's trace explains `d`: `d` holds a torn image of a write of a sync or commit from `b`
  with a unit torn in that world (`TornOf`), or every handle that `Journal::init` returns in a
  new run on `d` reads back, on a healthy run, the item of `b` at every position of
  `b.start .. b.synced`: the item appended there.
- Ok, Err, panic, divergence of the script: as in `Appends.script`.
-/
theorem script_then_read (sp : Reads ops rd) (ctx : X) {a : View A C} {s : S} {w : World}
    (h : sp.Rep a s w) (p : List (Call A)) (hp : ScriptOk (SpecOk sp.Fits) a p) :
    (Live.runScript ops p s).Always (sp.CrashThenRead ctx a.cfg (a.trace p)) w := by
  refine (sp.toAppends.script h p hp).2.mono ?_
  rintro w' ⟨b, hb, -, hc⟩ d hd
  refine ⟨b, hb, ?_⟩
  rcases hc d hd with hk | ht
  · refine .inr fun w₁ s' w'' hn hi pos h1 h2 => ?_
    have hk' : sp.Keeps a.cfg b.items b.start b.synced b.size d := by
      have : sp.Keeps b.cfg b.items b.start b.synced b.size d := hk
      rw [View.cfg_of_mem_trace hb] at this
      exact this
    exact sp.reopen_read ctx hd hk' hn hi h1 h2
  · exact .inl ht

end Reads

end Commonware.Proofs.Interface.Journal
