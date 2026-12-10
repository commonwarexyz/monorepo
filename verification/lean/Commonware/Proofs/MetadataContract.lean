import Commonware.Extracted.commonware_storage.Funs
import Commonware.Proofs.MetadataFields
import Commonware.Runtime.Storage
import Commonware.Runtime.FenceLaws
import Commonware.Core.Tactics
import Commonware.Std.BufferLawsGuar
import Commonware.Runtime.TornUnit
import Commonware.Proofs.MetadataWpv

/-!
# The contract of `storage::metadata::Metadata`

This file states what code that calls `Metadata` may assume about it, as the structure
`Contract`: a hypothesis bundle over any store implementation `Ops`. `realOps` is the
extracted `Metadata<E, u64, VecU64>`. That the extracted functions meet the contract at the
model storage is `realContract` in `MetadataRealMain.lean`.

```text
 handle s  --abs-->  staged    the entries in memory: get, put and remove act on these
                     home      the configuration the store was opened with
                     headroom  commits left before the version counter overflows
 handle s in world w  --inflight-->  the entries of a started sync that was not observed yet

 disk d    --durable home-->   the entries a reopen of the store loads from d

 sync s in world w, returning in w' or dying in w':

   Ok          every crash state of w' shows staged
   Err, crash  every crash state d' of w' shows what a crash state of w shows, or staged,
               or Torn s w d' holds (OldOrNewOr: old, new, or the named exception on d')
```

The entries in flight and the exception read the world: a handle keeps the bytes of its copies
in buffers, and buffer bytes live in the memory of the world. `Torn s w` reads the world `w`
where the commit starts, which holds the bytes the commit replaces.

Four fields name what the clauses need beyond a live handle, or the one event they exclude:

```text
 field             where                                  for the real store
 Fits s            premise of sync, start_sync and        at most 240 staged entries, so the
                   sync_frame                             copy fits one blob page
 Torn s w d        exception in Err and crash of sync     disk d holds on the target blob a
                   and start_sync, and of a started       torn image of this commit whose
                   commit. Not a premise                  checksum verifies, neither copy,
                                                          chosen at reopen
 Openable cfg w    premise of init                        nothing pending, a well formed disk,
                                                          no copy of version u64::MAX
 ResetSafe cfg w   guard of Err and crash of init         a cut reset of a copy that fails
                                                          validation changes no durable entry
```

`Contract.Crc s w` is the proviso that no disk shows `Torn s w`. `Contract.sync_spec` and
`Contract.start_sync_spec` are the clauses guarded by it, derived from the fields `sync_safe`
and `start_sync_safe`. For the real store the proviso is false for a commit that changes 34
or more body bytes: the checksum is affine (`MetadataRealCollisionAffine.lean`).

`get`, `put` and `remove` are pure on a `Valid` handle, one that is well formed. Every live
handle is valid, and `put` and `remove` keep a handle valid.

A commit writes the partition of the store only, so it keeps every crash invariant that is
local to another partition (`sync_frame`).

`OldOrNew` is the operation shape of DESIGN.md section 7: by `oldOrNew_iff` it says that
every invariant of the durable entries that held in all crash states before the call and
holds for the staged entries holds in all crash states of every world the call can leave.

Each clause names the lines of `storage/src/metadata/storage.rs` it is read from.
`realContract` (`MetadataRealMain.lean`) is the instance at the generated store.

The contract does not say:

- what awaiting the handle of a started sync returns. Only `wait_for_sync` observes it.
- that a live handle and its durable entries survive storage operations of other components.
  A proof that mixes store calls with other storage calls needs such a frame rule.
- what a future of the store leaves when it is dropped half way or runs interleaved with
  another task.
- anything about `clear`, `retain`, `get_mut`, `upsert`, `keys` and the `*_sync` shortcuts.
-/

namespace Commonware.Proofs.Interface.Metadata

open Commonware Commonware.Runtime

/-! ## A copy that passes the check of a reopen, torn in a world -/

/-- The names of the two blobs of a store, "left" and "right" (metadata/mod.rs, Atomic
Updates). -/
def blobNames : List Bytes := [#[108, 101, 102, 116], #[114, 105, 103, 104, 116]]

/-- The bytes disk `d` shows under name `n` of partition `part`. A missing blob reads empty. -/
def blobBytes (d : Disk) (part : String) (n : Bytes) : Bytes :=
  match d.find ⟨part, n⟩ with
  | some (_, f) => f.visible
  | none => #[]

/-- Bytes that pass the check of a reopen: a version of eight bytes, and at the end the CRC-32C
of the bytes before ("a CRC32 checksum is appended to the end of the blob", metadata/mod.rs,
Format). -/
def CrcEnds (b : Bytes) : Prop :=
  12 ≤ b.size ∧
    UInt32.ofNat (Std.beValue (b.extract (b.size - 4) b.size)) =
      Std.crc32 (b.extract 0 (b.size - 4))

/-- The unit a reopen checks for blob `n` of partition `part`: the whole blob. -/
def copyUnit (part : String) (n : Bytes) : CheckedUnit := ⟨⟨part, n⟩, none⟩

/--
Disk `d` holds, under a name of the store in partition `part`, a copy that passes the check of a
reopen and that no whole crash of world `v` leaves there (`TornAt`, Runtime/TornUnit.lean): the
exception of a crash statement, pinned to the world `v` the statement is evaluated at. Its
least member: a crash part way through the write of a new copy whose landed bytes happen to end
in the CRC-32C of the bytes before them.
-/
def CopyTornIn (part : String) (v : World) (d : Disk) : Prop :=
  ∃ n ∈ blobNames, CrcEnds (blobBytes d part n) ∧ TornAt v (copyUnit part n) d

end Commonware.Proofs.Interface.Metadata

namespace Commonware.Proofs.Metadata

open Commonware Commonware.Runtime
open commonware_storage.metadata (Config)

/-- `metadata::Error`. -/
abbrev MError := commonware_storage.metadata.Error

/-- The buffer frame of a method that starts with the handles `own`, next to the handles `hs`
of other owners: at a return `a` the handles `out a` of the result and `hs` are valid
together, `hs` are spared (`Buf.Spared`: the same cells, all but shared counts unchanged) and
show the same bytes, no cell of `w` outside the cells of `own` changed, and `out a` reaches
the cells of `own` or new cells. Panic, crash and divergence are the business of the method's
own clause. -/
def bufsPost {α : Type} (hs : List Buf.Handle) (w : World) (own : List Buf.Handle)
    (out : α → List Buf.Handle) : Post α where
  ok a w' := Buf.Bufs w' (out a ++ hs) ∧ Buf.Spared hs w w' ∧ Buf.Unmoved hs w w' ∧
    Buf.CellsOut (Buf.foot w own) w w' ∧ Buf.FootFrom (Buf.foot w own) w w' (out a)
  panic := True
  crash _ := True
  div := True

/-- The buffer handles a result holds: those of the value of an `Ok`, none for an `Err`. -/
def resOwn {α : Type} (own : α → List Buf.Handle) :
    core.result.Result α MError → List Buf.Handle
  | .Ok a => own a
  | .Err _ => []

/-- The entries of a store: at most one value per key. -/
abbrev Entries (K V : Type) := K → Option V

/-- The store without entries. -/
def noEntries {K V : Type} : Entries K V := fun _ => none

/-- `e` with the entry of key `k` replaced by `v`. `none` removes it. -/
def setKey {K V : Type} [DecidableEq K] (e : Entries K V) (k : K) (v : Option V) :
    Entries K V :=
  fun k' => if k' = k then v else e k'

@[simp] theorem setKey_same {K V : Type} [DecidableEq K] (e : Entries K V) (k : K)
    (v : Option V) : setKey e k v k = v := by
  simp [setKey]

@[simp] theorem setKey_other {K V : Type} [DecidableEq K] (e : Entries K V) (k k' : K)
    (v : Option V) (h : k' ≠ k) : setKey e k v k' = e k' := by
  simp [setKey, h]

/-! ## Crash states before and after an operation -/

/-- Every crash state of `w'` shows, through `view`, what some crash state of `w` shows. -/
def Old {X : Type} (view : Disk → X) (w w' : World) : Prop :=
  ∀ d', crashStates w' d' → ∃ d, crashStates w d ∧ view d' = view d

/-- Every crash state of `w'` shows what some crash state of `w` shows, or `new`. -/
def OldOrNew {X : Type} (view : Disk → X) (w w' : World) (new : X) : Prop :=
  ∀ d', crashStates w' d' → (∃ d, crashStates w d ∧ view d' = view d) ∨ view d' = new

theorem Old.refl {X : Type} (view : Disk → X) (w : World) : Old view w w :=
  fun d' h => ⟨d', h, rfl⟩

theorem Old.oldOrNew {X : Type} {view : Disk → X} {w w' : World} (h : Old view w w')
    (new : X) : OldOrNew view w w' new :=
  fun d' hd => Or.inl (h d' hd)

theorem OldOrNew.of_new {X : Type} {view : Disk → X} {w w' : World} {new : X}
    (h : CrashSafe (fun d => view d = new) w') : OldOrNew view w w' new :=
  fun d' hd => Or.inr (h d' hd)

/-- An invariant of the view that held before and holds for `new` holds afterwards. -/
theorem OldOrNew.crashSafe {X : Type} {view : Disk → X} {w w' : World} {new : X}
    (h : OldOrNew view w w' new) {P : X → Prop} (hold : CrashSafe (fun d => P (view d)) w)
    (hnew : P new) : CrashSafe (fun d => P (view d)) w' := by
  intro d' hd
  rcases h d' hd with ⟨d, hc, heq⟩ | heq
  · show P (view d')
    rw [heq]
    exact hold d hc
  · show P (view d')
    rw [heq]
    exact hnew

/-- An invariant of the view that held before holds afterwards. -/
theorem Old.crashSafe {X : Type} {view : Disk → X} {w w' : World} (h : Old view w w')
    {P : X → Prop} (hold : CrashSafe (fun d => P (view d)) w) :
    CrashSafe (fun d => P (view d)) w' := by
  intro d' hd
  obtain ⟨d, hc, heq⟩ := h d' hd
  show P (view d')
  rw [heq]
  exact hold d hc

/--
`OldOrNew` is closure under crash states for every invariant of the view: the operation
shape of DESIGN.md section 7.
-/
theorem oldOrNew_iff {X : Type} (view : Disk → X) (w w' : World) (new : X) :
    OldOrNew view w w' new ↔
      ∀ P : X → Prop, CrashSafe (fun d => P (view d)) w → P new →
        CrashSafe (fun d => P (view d)) w' := by
  constructor
  · intro h P hold hnew
    exact h.crashSafe hold hnew
  · intro h d' hd
    exact h (fun x => (∃ d, crashStates w d ∧ x = view d) ∨ x = new)
      (fun d hc => Or.inl ⟨d, hc, rfl⟩) (Or.inr rfl) d' hd

/-! ## Old, new, or a named exception

`OldOrNew view w w' new` says that every crash state of `w'` shows old entries or the new
entries. A commit of the real store meets it only up to a checksum collision, so the clause
without a proviso names the exception as a predicate on the crash state itself:

```text
 OldOrNewOr view w w' new bad      for every crash state d' of w':

   view d' = view d  for a crash state d of w      old
   view d' = new                                   new
   bad d'                                          the exception, read from d'
```

`bad` is a predicate on the one disk `d'`. A crash state on which it fails is old or new
whatever other crash states show. With `bad` nowhere true this is `OldOrNew`
(`OldOrNewOr.oldOrNew`), which gives back every statement that was guarded by a proviso.
-/

/-- Every crash state of `w'` shows what some crash state of `w` shows, or `new`, or is a
disk on which `bad` holds. -/
def OldOrNewOr {X : Type} (view : Disk → X) (w w' : World) (new : X) (bad : Disk → Prop) :
    Prop :=
  ∀ d', crashStates w' d' →
    (∃ d, crashStates w d ∧ view d' = view d) ∨ view d' = new ∨ bad d'

/-- `OldOrNewOr` as a predicate on one crash state `d'`: what a crash state of `w` showed, or
`new`, or `bad d'`. `OldOrNewOr view w w' new bad` is `CrashSafe (OldNewAt view w new bad) w'`. -/
abbrev OldNewAt {X : Type} (view : Disk → X) (w : World) (new : X) (bad : Disk → Prop)
    (d' : Disk) : Prop :=
  (∃ d, crashStates w d ∧ view d' = view d) ∨ view d' = new ∨ bad d'

section laws

variable {X : Type} {view : Disk → X} {w w' : World} {new : X} {bad bad' : Disk → Prop}

theorem OldOrNew.orBad (h : OldOrNew view w w' new) (bad : Disk → Prop) :
    OldOrNewOr view w w' new bad :=
  fun d' hd => (h d' hd).elim .inl fun hn => .inr (.inl hn)

/-- Without the exception in any crash state the clause is `OldOrNew`. -/
theorem OldOrNewOr.oldOrNew (h : OldOrNewOr view w w' new bad)
    (hno : ∀ d', crashStates w' d' → ¬bad d') : OldOrNew view w w' new := by
  intro d' hd
  rcases h d' hd with ho | hn | hb
  · exact .inl ho
  · exact .inr hn
  · exact (hno d' hd hb).elim

theorem OldOrNewOr.mono (h : OldOrNewOr view w w' new bad) (hb : ∀ d, bad d → bad' d) :
    OldOrNewOr view w w' new bad' :=
  fun d' hd => (h d' hd).imp_right fun x => x.imp_right (hb d')

theorem oldOrNewOr_false :
    OldOrNewOr view w w' new (fun _ => False) ↔ OldOrNew view w w' new :=
  ⟨fun h => h.oldOrNew fun _ _ hf => hf, fun h => h.orBad _⟩

/-- An invariant of the view that held before and holds for `new` holds in every crash state
afterwards that is not the exception. -/
theorem OldOrNewOr.crashSafe (h : OldOrNewOr view w w' new bad) {P : X → Prop}
    (hold : CrashSafe (fun d => P (view d)) w) (hnew : P new) :
    CrashSafe (fun d => P (view d) ∨ bad d) w' := by
  intro d' hd
  rcases h d' hd with ⟨d, hc, heq⟩ | heq | hb
  · exact .inl (by rw [heq]; exact hold d hc)
  · exact .inl (by rw [heq]; exact hnew)
  · exact .inr hb

/-- `OldOrNewOr` is closure under crash states, up to the exception, for every invariant of
the view. -/
theorem oldOrNewOr_iff :
    OldOrNewOr view w w' new bad ↔
      ∀ P : X → Prop, CrashSafe (fun d => P (view d)) w → P new →
        CrashSafe (fun d => P (view d) ∨ bad d) w' := by
  constructor
  · intro h P hold hnew
    exact h.crashSafe hold hnew
  · intro h d' hd
    rcases h (fun x => (∃ d, crashStates w d ∧ x = view d) ∨ x = new)
      (fun d hc => Or.inl ⟨d, hc, rfl⟩) (Or.inr rfl) d' hd with (ho | hn) | hb
    · exact .inl ho
    · exact .inr (.inl hn)
    · exact .inr (.inr hb)

/-- A clause guarded by a proviso is the clause with the failure of the proviso as a disjunct.
The guarded form names no crash state on which the failure shows. -/
theorem guard_iff_or (crc : Prop) :
    (crc → OldOrNew view w w' new) ↔ (OldOrNew view w w' new ∨ ¬crc) := by
  constructor
  · intro h
    by_cases hc : crc
    · exact .inl (h hc)
    · exact .inr hc
  · rintro (h | h) hc
    · exact h
    · exact (h hc).elim

end laws

/-! ## A store implementation and its abstract state -/

/--
The operations extracted code calls on a store, with the shapes of the extracted functions.
`S` is the store handle and `H` the handle of a started sync.
-/
structure Ops (S H E K V C : Type) where
  init : E → Config C → M (Future (core.result.Result S MError))
  get : S → K → M (Option V)
  put : S → K → V → M (Option V × S)
  remove : S → K → M (Option V × S)
  sync : S → M (Future (core.result.Result S MError))
  start_sync : S → M (Future (core.result.Result (S × H) MError))
  wait_for_sync : S → M (Future (core.result.Result Unit MError × S))
  destroy : S → M (Future (core.result.Result Unit MError))
  /-- The value under the key and a write-back for what the caller writes through the reference,
  with the handle while the reference lives. -/
  get_mut : S → K → M (Option V × (V → M S) × S)
  clear : S → M (Unit × S)
  put_sync : S → K → V → M (Future (core.result.Result S MError))
  /-- The closure takes the value it may change and returns it. It is a callable without state:
  its function and what dropping it runs (`Std/FnState.lean` `Callable`), which the caller gives. -/
  upsert : S → K → Commonware.Std.Callable (V → M (Unit × V)) → M (Unit × S)
  upsert_sync : S → K → Commonware.Std.Callable (V → M (Unit × V)) →
    M (Future (core.result.Result S MError))
  keys : S → M (alloc.collections.btree.map.Keys K V)
  /-- The predicate is a closure with state of any type `L`: it takes the state first and
  returns its answer and its new state. The closure comes back after the last call. -/
  retain : (L : Type) → S → Commonware.Std.FnSt L (L → K → V → M (Bool × L)) →
    M (Unit × S × Commonware.Std.FnSt L (L → K → V → M (Bool × L)))

/--
The extracted functions of `Metadata<E, u64, VecU64>`, the store of the checkpoint. The key,
value and configuration types are fixed to `U64`, `VecU64` and `Unit`. The three type
arguments are not used: statements name the store as `realOps E U64 VecU64 Unit`.
-/
def realOps (E : Type) (_K _V _C : Type) [commonware_runtime.Storage E]
    [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)] [core.marker.Destruct E]
    [core.marker.Destruct (commonware_runtime.Storage.Blob E)] :
    Ops (commonware_storage.metadata.storage.Metadata E U64
        commonware_utils.sequence.vec_u64.VecU64)
      (commonware_runtime.utils.handle.Handle Unit) E U64
      commonware_utils.sequence.vec_u64.VecU64 Unit where
  init := commonware_storage.metadata.storage.Metadata.init (K := U64)
    (V := commonware_utils.sequence.vec_u64.VecU64)
  get := commonware_storage.metadata.storage.Metadata.get
  put := commonware_storage.metadata.storage.Metadata.put
  remove := commonware_storage.metadata.storage.Metadata.remove
  sync := commonware_storage.metadata.storage.Metadata.sync
  start_sync := commonware_storage.metadata.storage.Metadata.start_sync
  wait_for_sync := commonware_storage.metadata.storage.Metadata.wait_for_sync
  destroy := commonware_storage.metadata.storage.Metadata.destroy
  get_mut := commonware_storage.metadata.storage.Metadata.get_mut
  clear := commonware_storage.metadata.storage.Metadata.clear
  put_sync := commonware_storage.metadata.storage.Metadata.put_sync
  upsert := commonware_storage.metadata.storage.Metadata.upsert
  upsert_sync := commonware_storage.metadata.storage.Metadata.upsert_sync
  keys := commonware_storage.metadata.storage.Metadata.keys
  retain L := commonware_storage.metadata.storage.Metadata.retain (Lend_S := L)

/-- What the contract says a store handle stands for. -/
structure State (K V C : Type) where
  /-- The entries in memory, `Inner::map` (storage.rs:80). `get`, `put` and `remove` act
  on these and the next sync writes them. -/
  staged : Entries K V
  /-- The configuration the store was opened with. It names the partition. -/
  home : Config C
  /-- Commits left before `next_version` overflows and `sync` panics (storage.rs:383). -/
  headroom : Nat

section posts

variable {S H K V C : Type}
variable (abs : S → State K V C) (inflight : S → World → Option (Entries K V))
variable (durable : Config C → Disk → Entries K V)
variable (Live : S → World → Prop) (crc : S → World → Prop)
variable (reset : Config C → World → Prop)

/--
What `sync` on `s` in world `w` can leave. On Ok the returned handle is usable, stages the
same entries, has nothing in flight, and every crash state shows the staged entries. On an
error or a crash, given the proviso `crc s w`, every crash state shows old entries or the
staged entries.
-/
def syncPost (s : S) (w : World) : Post (core.result.Result S MError) where
  ok r w' :=
    match r with
    | .Ok s' =>
      Live s' w' ∧ (abs s').staged = (abs s).staged ∧ (abs s').home = (abs s).home ∧
        inflight s' w' = none ∧ (abs s).headroom ≤ (abs s').headroom + 1 ∧
        CrashSafe (fun d => durable (abs s).home d = (abs s).staged) w'
    | .Err _ => crc s w → OldOrNew (durable (abs s).home) w w' (abs s).staged
  crash w' := crc s w → OldOrNew (durable (abs s).home) w w' (abs s).staged

/--
What `start_sync` can leave. On Ok either the staged entries are in flight, the handle
keeps them and, given `crc s w`, every crash state shows old entries or the staged entries,
or there was nothing to write: nothing is in flight and every crash state shows the staged
entries. On an error or a crash, given `crc s w`, every crash state shows old entries or the
staged entries.
-/
def startPost (s : S) (w : World) : Post (core.result.Result (S × H) MError) where
  ok r w' :=
    match r with
    | .Ok x =>
      Live x.1 w' ∧ (abs x.1).staged = (abs s).staged ∧ (abs x.1).home = (abs s).home ∧
        (abs s).headroom ≤ (abs x.1).headroom + 1 ∧
        ((inflight x.1 w' = some (abs s).staged ∧
            (crc s w → OldOrNew (durable (abs s).home) w w' (abs s).staged)) ∨
          (inflight x.1 w' = none ∧
            CrashSafe (fun d => durable (abs s).home d = (abs s).staged) w'))
    | .Err _ => crc s w → OldOrNew (durable (abs s).home) w w' (abs s).staged
  crash w' := crc s w → OldOrNew (durable (abs s).home) w w' (abs s).staged

/--
What `wait_for_sync` can leave. It writes nothing, so every crash state shows old entries.
On Ok nothing is in flight any more and the entries that were in flight in `w` are what every
crash state shows. On an error the handle is returned with the same entries in flight.
-/
def waitPost (s : S) (w : World) : Post (core.result.Result Unit MError × S) where
  ok r w' :=
    Live r.2 w' ∧ (abs r.2).staged = (abs s).staged ∧ (abs r.2).home = (abs s).home ∧
      (abs r.2).headroom = (abs s).headroom ∧ Old (durable (abs s).home) w w' ∧
      match r.1 with
      | .Ok _ =>
        inflight r.2 w' = none ∧
          ∀ e, inflight s w = some e → CrashSafe (fun d => durable (abs s).home d = e) w'
      | .Err _ => inflight r.2 w' = inflight s w
  crash w' := Old (durable (abs s).home) w w'

/--
What `destroy` can leave. On Ok every crash state shows the empty store. On an error or a
crash every crash state shows old entries or the empty store.
-/
def destroyPost (s : S) (w : World) : Post (core.result.Result Unit MError) where
  ok r w' :=
    match r with
    | .Ok _ => CrashSafe (fun d => durable (abs s).home d = noEntries) w'
    | .Err _ => OldOrNew (durable (abs s).home) w w' noEntries
  crash w' := OldOrNew (durable (abs s).home) w w' noEntries

/--
What `init` with configuration `cfg` can leave. On Ok the handle stages what one crash state
of the world before showed, and every crash state of the world after shows the same. On an
error or a crash, given the proviso `reset cfg w`, every crash state shows what a crash state
of the world before showed.
-/
def initPost (cfg : Config C) (w : World) : Post (core.result.Result S MError) where
  ok r w' :=
    match r with
    | .Ok s =>
      Live s w' ∧ (abs s).home = cfg ∧ inflight s w' = none ∧
        CrashSafe (fun d => durable cfg d = (abs s).staged) w' ∧
        ∃ d, crashStates w d ∧ (abs s).staged = durable cfg d
    | .Err _ => reset cfg w → Old (durable cfg) w w'
  crash w' := reset cfg w → Old (durable cfg) w w'

end posts

/-! ## The posts of a commit without a proviso

`syncPostSafe` and `startPostSafe` are `syncPost` and `startPost` with the guard
`crc s w → OldOrNew ..` replaced by `OldOrNewOr .. (torn s w)`. They need no proviso. `guard`
turns a proof of the new post into one of the guarded post.
-/

/-- No disk shows the exception of handle `s` with the bytes it keeps in `w`: the proviso of
the guarded clauses. -/
def NoTear {S : Type} (torn : S → World → Disk → Prop) (s : S) (w : World) : Prop :=
  ∀ d, ¬torn s w d

/-! ## The posts of a commit without a proviso -/

section posts

variable {S H K V C : Type}
variable (abs : S → State K V C) (inflight : S → World → Option (Entries K V))
variable (durable : Config C → Disk → Entries K V)
variable (Live : S → World → Prop) (torn : S → World → Disk → Prop)

/--
What `sync` on `s` in world `w` can leave, with no proviso. Ok is the Ok clause of `syncPost`.
On an error or a crash every crash state shows old entries, or the staged entries, or is a
disk on which `torn s w` holds. After an error nothing is in flight.
-/
def syncPostSafe (s : S) (w : World) : Post (core.result.Result S MError) where
  ok r w' :=
    match r with
    | .Ok s' =>
      Live s' w' ∧ (abs s').staged = (abs s).staged ∧ (abs s').home = (abs s).home ∧
        inflight s' w' = none ∧ (abs s).headroom ≤ (abs s').headroom + 1 ∧
        CrashSafe (fun d => durable (abs s).home d = (abs s).staged) w'
    | .Err _ => OldOrNewOr (durable (abs s).home) w w' (abs s).staged (torn s w) ∧ w'.pending = []
  crash w' := OldOrNewOr (durable (abs s).home) w w' (abs s).staged (torn s w)

/--
What `start_sync` can leave, with no proviso: `startPost` with every guarded clause replaced
by old, staged, or a disk on which `torn s w` holds. After an error nothing is in flight.
-/
def startPostSafe (s : S) (w : World) : Post (core.result.Result (S × H) MError) where
  ok r w' :=
    match r with
    | .Ok x =>
      Live x.1 w' ∧ (abs x.1).staged = (abs s).staged ∧ (abs x.1).home = (abs s).home ∧
        (abs s).headroom ≤ (abs x.1).headroom + 1 ∧
        ((inflight x.1 w' = some (abs s).staged ∧
            OldOrNewOr (durable (abs s).home) w w' (abs s).staged (torn s w)) ∨
          (inflight x.1 w' = none ∧
            CrashSafe (fun d => durable (abs s).home d = (abs s).staged) w'))
    | .Err _ => OldOrNewOr (durable (abs s).home) w w' (abs s).staged (torn s w) ∧ w'.pending = []
  crash w' := OldOrNewOr (durable (abs s).home) w w' (abs s).staged (torn s w)

variable {abs inflight durable Live torn}

/-- The guarded post of `sync` follows from the post without a proviso. -/
theorem syncPostSafe.guard {s : S} {w : World} {m : M (core.result.Result S MError)}
    (h : wp m (syncPostSafe abs inflight durable Live torn s w) w) :
    wp m (syncPost abs inflight durable Live (NoTear torn) s w) w := by
  refine wp_mono h ?_ id ?_ id
  · intro r w' hr
    cases r with
    | Ok s' => exact hr
    | Err e => exact fun hc => hr.1.oldOrNew fun d _ => hc d
  · intro w' hr hc
    exact hr.oldOrNew fun d _ => hc d

/-- The guarded post of `start_sync` follows from the post without a proviso. -/
theorem startPostSafe.guard {s : S} {w : World} {m : M (core.result.Result (S × H) MError)}
    (h : wp m (startPostSafe abs inflight durable Live torn s w) w) :
    wp m (startPost abs inflight durable Live (NoTear torn) s w) w := by
  refine wp_mono h ?_ id ?_ id
  · intro r w' hr
    cases r with
    | Ok x =>
      obtain ⟨h1, h2, h3, h4, h5⟩ := hr
      refine ⟨h1, h2, h3, h4, ?_⟩
      rcases h5 with h | h
      · exact .inl ⟨h.1, fun hc => h.2.oldOrNew fun d _ => hc d⟩
      · exact .inr h
    | Err e => exact fun hc => hr.1.oldOrNew fun d _ => hc d
  · intro w' hr hc
    exact hr.oldOrNew fun d _ => hc d

end posts


/-! ## The contract -/

/--
What a proof may assume about a store. Every field is a clause, read from the code and the
docs of `storage/src/metadata`. Four fields name the provisos the clauses need for the real
store, or the one event they exclude:

- `Fits`: the staged entries fit one commit. A premise of `sync`, `start_sync` and the
  frame of a commit.
- `Torn`: a crash disk that holds a torn image of the next commit that passes validation, is
  neither copy and is chosen at reopen (it wins the version race or does not decode), read
  with the bytes the handle keeps in the world where the commit starts. "Old or new, never a
  mix" after an error, a crash or a started commit holds on every other crash disk. It is
  not a premise.
- `Openable`: the world admits an open of the store. A premise of `init`.
- `ResetSafe`: a crash that cuts the reset of a copy that fails validation changes no
  durable entry. It guards "no durable entry changed" after an error or a crash of `init`.

That the two blobs of the partition are written by this store only, through one handle, is
part of `Live`.
-/
structure Contract {S H E K V C : Type} [DecidableEq K] (ops : Ops S H E K V C) where
  /-- The abstract state of a handle. -/
  abs : S → State K V C
  /-- The entries written by a started sync whose completion the store has not observed,
  `State::pending` (storage.rs:69-73), as the handle keeps them in this world. -/
  inflight : S → World → Option (Entries K V)
  /-- The entries a reopen with this configuration loads from a disk: those of the valid copy
  with the highest version (storage.rs:117-125). -/
  durable : Config C → Disk → Entries K V
  /-- The partition a store with this configuration owns. Its two blobs are objects of this
  partition (storage.rs:101-102). -/
  part : Config C → String
  /-- The handle is usable in this world: it is the one open handle of its store and no
  earlier operation on it failed or was dropped half way. -/
  Live : S → World → Prop
  /-- The handle is well formed. No world is involved. `put` indexes the two copies by the
  cursor of the handle (storage.rs:283-288), so the cursor must name one of them. -/
  Valid : S → Prop
  /-- A live handle is well formed. -/
  valid_of_live : ∀ s w, Live s w → Valid s
  /-- The buffer handles the handle owns (`Std/BufferLaws.lean`). A caller that holds handles
  `hs` of other owners next to the store keeps `Bufs w (handles s ++ hs)`: the frame fields of
  `sync`, `start_sync` and `wait_for_sync` keep it and leave `hs` alone. -/
  handles : S → List Buf.Handle
  /-- `get` reads the staged entry and has no effect (storage.rs:247-249). -/
  get_eq : ∀ s k, Valid s → ops.get s k = pure ((abs s).staged k)
  /-- The handle after `put`. -/
  putS : S → K → V → S
  /-- `put` returns the previous staged value and has no effect (storage.rs:277-293). -/
  put_eq : ∀ s k v, Valid s → ops.put s k v = pure ((abs s).staged k, putS s k v)
  /-- `put` stages the value and changes nothing else. "The value stored will not be
  persisted until `Self::sync` is called" (storage.rs:658-662). -/
  abs_putS : ∀ s k v, Valid s →
    abs (putS s k v) = { abs s with staged := setKey (abs s).staged k (some v) }
  live_putS : ∀ s k v w, Live s w → Live (putS s k v) w
  valid_putS : ∀ s k v, Valid s → Valid (putS s k v)
  /-- The handle after `remove`. -/
  removeS : S → K → S
  /-- `remove` returns the staged value and has no effect (storage.rs:312-323). -/
  remove_eq : ∀ s k, Valid s → ops.remove s k = pure ((abs s).staged k, removeS s k)
  /-- `remove` unstages the key and changes nothing else. -/
  abs_removeS : ∀ s k, Valid s →
    abs (removeS s k) = { abs s with staged := setKey (abs s).staged k none }
  live_removeS : ∀ s k w, Live s w → Live (removeS s k) w
  valid_removeS : ∀ s k, Valid s → Valid (removeS s k)
  /-- The staged entries are within what one commit handles. For the real store: at most 240
  entries, so the copy fits one blob page (12 + 17 * 240 = 4092 bytes). This keeps the commit
  off the path that joins several writes (storage.rs:455-481), which is not proved, and keeps
  its length arithmetic in `usize` (storage.rs:509-514). A `put` can break it. -/
  Fits : S → Prop
  /-- The exception of the next commit of the handle, started in this world, read from one
  disk: it holds on the target blob a torn image of the copy that the commit writes, the image
  passes validation, it is neither the old nor the new copy (mod.rs:20-21,
  storage.rs:178-199), and a reopen of the disk takes it: it wins the version race or does not
  decode (storage.rs:99-156). The old copy is the one the handle keeps in the world. -/
  Torn : S → World → Disk → Prop
  /-- The future of `sync`. -/
  syncF : S → Future (core.result.Result S MError)
  /-- Calling `sync` runs nothing. -/
  sync_eq : ∀ s, ops.sync s = pure (syncF s)
  /-- "Atomically commit the current state" (storage.rs:710-714). It first waits for a started
  sync and fails without writing if that one failed (345-362). It writes only the copy that
  is not the last durable one (385-401, mod.rs:25-30), with a write that asks for durability
  or a blob sync after it (449-490, 553-573). With nothing to write the durable copy already
  holds the staged entries (388-394). It panics when the version counter overflows (383),
  which `headroom` excludes. A crash disk that holds a verifying torn image of the commit is
  the exception `Torn s`. -/
  sync_safe : ∀ s w, Live s w → 0 < (abs s).headroom → Fits s →
    wp (syncF s) (syncPostSafe abs inflight durable Live Torn s w) w
  /-- The frame of a commit. `sync` on a live store issues requests on the objects of its own
  partition only (storage.rs:385-401: it writes one of the two blobs of the partition). So
  wherever it stops, a crash invariant that is local to another partition and held before the
  commit still holds. The premise `linksAgree` holds on every reachable disk. -/
  sync_frame : ∀ (s : S) (w : World) (q : String) (I : Disk → Prop), Live s w →
    0 < (abs s).headroom → Fits s → w.disk.linksAgree → q ≠ part (abs s).home →
    Disk.LocalTo q I → CrashSafe I w →
    wp (syncF s) { ok := fun _ w' => CrashSafe I w', panic := True,
                   crash := fun w' => CrashSafe I w', div := True } w
  /-- The buffer frame of a commit (`bufsPost`), next to the handles `hs` of other owners
  that are valid together with the handle's. Ok: the returned handle's buffers and `hs` are
  valid together, `hs` are spared and keep their bytes, no other cell than those of the handle's
  buffers changed, and the returned buffers reach those cells or new ones. Err: the same
  with no buffer of the store, which was dropped. Panic, crash, divergence: `sync_safe`. -/
  sync_bufs : ∀ (s : S) (w : World) (hs : List Buf.Handle), Live s w →
    0 < (abs s).headroom → Fits s → Buf.Bufs w (handles s ++ hs) →
    wp (syncF s) (bufsPost hs w (handles s) (resOwn handles)) w
  /-- The future of `start_sync`. -/
  startF : S → Future (core.result.Result (S × H) MError)
  /-- Calling `start_sync` runs nothing. -/
  start_sync_eq : ∀ s, ops.start_sync s = pure (startF s)
  /-- "Atomically begin committing the current state" (storage.rs:716-726). It writes like
  `sync` but without asking for durability, starts a blob sync and keeps its completion
  (482-483, 544-552, 585-593). "At most one sync is in flight: a new call writes nothing
  until the prior sync completes." With nothing to write it returns a ready handle and records
  nothing, so nothing is in flight (392-394, 585-588). A crash disk that holds a verifying
  torn image of the commit is the exception `Torn s`. -/
  start_sync_safe : ∀ s w, Live s w → 0 < (abs s).headroom → Fits s →
    wp (startF s) (startPostSafe abs inflight durable Live Torn s w) w
  /-- The exception of the commit `sync` starts, pinned to the world it is in: in every world
  the run passes through, every crash state on which `Torn s w` holds has a copy that passes
  the check of a reopen and that no whole crash of that world leaves (`CopyTornIn`). -/
  sync_pin : ∀ s w, Live s w → 0 < (abs s).headroom → Fits s → Tame w →
    (syncF s).Always (fun v => ∀ d, crashStates v d → Torn s w d →
      Interface.Metadata.CopyTornIn (part (abs s).home) v d) w
  /-- The exception of the commit `start_sync` starts, pinned as in `sync_pin`. -/
  start_sync_pin : ∀ s w, Live s w → 0 < (abs s).headroom → Fits s → Tame w →
    (startF s).Always (fun v => ∀ d, crashStates v d → Torn s w d →
      Interface.Metadata.CopyTornIn (part (abs s).home) v d) w
  /-- The buffer frame of `start_sync`, as `sync_bufs`: the handle of an `Ok` holds the
  buffers. -/
  start_bufs : ∀ (s : S) (w : World) (hs : List Buf.Handle), Live s w →
    0 < (abs s).headroom → Fits s → Buf.Bufs w (handles s ++ hs) →
    wp (startF s) (bufsPost hs w (handles s) (resOwn fun x => handles x.1)) w
  /-- The future of `wait_for_sync`. -/
  waitF : S → Future (core.result.Result Unit MError × S)
  /-- Calling `wait_for_sync` runs nothing. -/
  wait_eq : ∀ s, ops.wait_for_sync s = pure (waitF s)
  /-- "Wait for a sync started by `Self::start_sync` to complete, surfacing its failure
  without writing anything" (storage.rs:728-732, 345-355). A failure keeps the completion,
  so the handle is unchanged. -/
  wait_spec : ∀ s w, Live s w → wp (waitF s) (waitPost abs inflight durable Live s w) w
  /-- The buffer frame of `wait_for_sync`, as `sync_bufs`: the handle comes back on `Ok` and
  on `Err` and holds the buffers. -/
  wait_bufs : ∀ (s : S) (w : World) (hs : List Buf.Handle), Live s w →
    Buf.Bufs w (handles s ++ hs) →
    wp (waitF s) (bufsPost hs w (handles s) fun x => handles x.2) w
  /-- The future of `destroy`. -/
  destroyF : S → Future (core.result.Result Unit MError)
  /-- Calling `destroy` runs nothing. -/
  destroy_eq : ∀ s, ops.destroy s = pure (destroyF s)
  /-- "The older copy is removed first, so a reopen after an interrupted destroy finds either
  the newest generation or an empty store, never a superseded generation. A started sync
  that failed is reported before either copy is removed" (storage.rs:734-741, 596-619). -/
  destroy_spec : ∀ s w, Live s w → wp (destroyF s) (destroyPost abs durable s w) w
  /-- The buffer frame of `destroy`, as `sync_bufs`: the result holds no buffer. -/
  destroy_bufs : ∀ (s : S) (w : World) (hs : List Buf.Handle), Live s w →
    Buf.Bufs w (handles s ++ hs) → wp (destroyF s) (bufsPost hs w (handles s) fun _ => []) w
  /-- The world admits an open of the store with this configuration. For the real store:
  nothing is pending, the disk is well formed, each copy is shorter than 2^64 bytes, and no
  copy on disk has version `u64::MAX`, on which `init` panics (storage.rs:126). -/
  Openable : Config C → World → Prop
  /-- The proviso for the reset of a copy that fails validation (storage.rs:238-242). The
  reset is a resize to 0, which a crash can stop at any length. For the real store: in every
  crash state of the world, no prefix of such a copy changes what a reopen loads. A prefix
  that verifies with a version above the other copy breaks it. -/
  ResetSafe : Config C → World → Prop
  /-- The future of `init`. -/
  initF : E → Config C → Future (core.result.Result S MError)
  /-- Calling `init` runs nothing. -/
  init_eq : ∀ ctx cfg, ops.init ctx cfg = pure (initF ctx cfg)
  /-- `init` loads the valid copy with the highest version and resets a copy that fails
  validation, which holds no entry (storage.rs:99-156, 232-244). It panics on a copy with the
  highest version number (126), which `Openable` excludes. -/
  init_spec : ∀ ctx cfg w, Openable cfg w →
    wp (initF ctx cfg) (initPost abs inflight durable Live ResetSafe cfg w) w
  /-- The buffer frame of `init` (`bufsPost`), next to the handles `hs` of other owners: it
  starts with no handle, the handle of an `Ok` holds `handles`, made of new cells only, and no
  cell of the world before changes. -/
  init_bufs : ∀ ctx cfg (w : World) (hs : List Buf.Handle), Openable cfg w → Buf.Bufs w hs →
    wp (initF ctx cfg) (bufsPost hs w [] (resOwn handles)) w

namespace Contract

variable {S H E K V Cf : Type} [DecidableEq K] {ops : Ops S H E K V Cf}

/-- `sync_safe` with the pin of `sync_pin`: in the world `sync` returns in, Ok or Err, and in the
world of a crash, every crash state on which `Torn s w` holds is also torn in that world. -/
theorem sync_safe_pin (ct : Contract ops) {s : S} {w : World} (hl : ct.Live s w)
    (hr : 0 < (ct.abs s).headroom) (hf : ct.Fits s) (ht : Tame w) :
    wp (ct.syncF s)
      { ok := fun r w' =>
          (syncPostSafe ct.abs ct.inflight ct.durable ct.Live ct.Torn s w).ok r w' ∧
          ∀ d, crashStates w' d → ct.Torn s w d →
            Interface.Metadata.CopyTornIn (ct.part (ct.abs s).home) w' d
        panic := (syncPostSafe ct.abs ct.inflight ct.durable ct.Live ct.Torn s w).panic
        crash := fun w' =>
          (syncPostSafe ct.abs ct.inflight ct.durable ct.Live ct.Torn s w).crash w' ∧
          ∀ d, crashStates w' d → ct.Torn s w d →
            Interface.Metadata.CopyTornIn (ct.part (ct.abs s).home) w' d
        div := (syncPostSafe ct.abs ct.inflight ct.durable ct.Live ct.Torn s w).div } w :=
  Real.wpv.wp_v ⟨ct.sync_safe s w hl hr hf, ct.sync_pin s w hl hr hf ht⟩

/-- `start_sync_safe` with the pin of `start_sync_pin`, as `sync_safe_pin`. -/
theorem start_sync_safe_pin (ct : Contract ops) {s : S} {w : World} (hl : ct.Live s w)
    (hr : 0 < (ct.abs s).headroom) (hf : ct.Fits s) (ht : Tame w) :
    wp (ct.startF s)
      { ok := fun r w' =>
          (startPostSafe (H := H) ct.abs ct.inflight ct.durable ct.Live ct.Torn s w).ok r w' ∧
          ∀ d, crashStates w' d → ct.Torn s w d →
            Interface.Metadata.CopyTornIn (ct.part (ct.abs s).home) w' d
        panic := (startPostSafe (H := H) ct.abs ct.inflight ct.durable ct.Live ct.Torn s w).panic
        crash := fun w' =>
          (startPostSafe (H := H) ct.abs ct.inflight ct.durable ct.Live ct.Torn s w).crash w' ∧
          ∀ d, crashStates w' d → ct.Torn s w d →
            Interface.Metadata.CopyTornIn (ct.part (ct.abs s).home) w' d
        div := (startPostSafe (H := H) ct.abs ct.inflight ct.durable ct.Live ct.Torn s w).div } w :=
  Real.wpv.wp_v ⟨ct.start_sync_safe s w hl hr hf, ct.start_sync_pin s w hl hr hf ht⟩

/-- The CRC proviso of the next commit of the handle, started in `w`: no disk shows the
exception `Torn s w`. For the real store `TornFree` implies it, and `TornFree` is false for a
commit that changes 34 or more body bytes (`not_crcOk_of_affine`): there it is not known to
hold. -/
def Crc (ct : Contract ops) (s : S) (w : World) : Prop := NoTear ct.Torn s w

/-- `sync_safe` guarded by the CRC proviso: on an error or a crash every crash state shows old
entries or the staged entries, if `Crc s w`. For the real store the guard is not known to
hold on large commits (`not_crcOk_of_affine`), where these clauses may say nothing. -/
theorem sync_spec (ct : Contract ops) (s : S) (w : World) (hl : ct.Live s w)
    (hr : 0 < (ct.abs s).headroom) (hf : ct.Fits s) :
    wp (ct.syncF s) (syncPost ct.abs ct.inflight ct.durable ct.Live ct.Crc s w) w :=
  syncPostSafe.guard (ct.sync_safe s w hl hr hf)

/-- `start_sync_safe` guarded by the CRC proviso. For the real store the guard is not known to
hold on large commits (`not_crcOk_of_affine`), where the guarded clauses may say nothing. -/
theorem start_sync_spec (ct : Contract ops) (s : S) (w : World) (hl : ct.Live s w)
    (hr : 0 < (ct.abs s).headroom) (hf : ct.Fits s) :
    wp (ct.startF s) (startPost ct.abs ct.inflight ct.durable ct.Live ct.Crc s w) w :=
  startPostSafe.guard (ct.start_sync_safe s w hl hr hf)

end Contract

end Commonware.Proofs.Metadata
