import Commonware.Proofs.MetadataContract
import Commonware.Runtime.VisitedWp
import Commonware.Runtime.CrashRun
import Commonware.Runtime.HealthyOracle
import Commonware.Runtime.DeathPoints
import Commonware.Glue.Fresh
import Commonware.Glue.CrashStep

/-!
# The interface of storage::metadata::Metadata

What a caller of the store may rely on, stated over its public functions and their documented
behaviour only. A handle stands for a `View` through `Rep`, a field of `Spec`: a statement that
uses `Rep` cannot look inside the handle, so a refactor of the store changes the instance of
`Spec`, not the statements. The instance at the generated functions is
`Interface/MetadataReal.lean`.

```text
 View        what a caller sees
   cfg       the configuration the store was opened with
   map       the entries that get returns. put and remove change them
   synced    the entries a crash and a reopen yield: those of the last commit
   room      commits left before the version counter overflows

 Spec ops    one clause per public function
   init      on an idle world: Ok returns a handle with map = synced = load d,
             for a crash state d of the world before. Every crash state is a cut
             (Cut) of a crash state of the world before
   get       returns map k and has no effect
   put       returns map k, map := map[k := v], no effect on the world
   remove    returns map k, map := map[k := none], no effect on the world
   sync      Ok: synced := map. In every world the call passes through, every crash
             state reopens to synced or to map, or holds the torn image of this
             commit whose checksum verifies (Torn). So does every cut of it, or it
             holds a prefix of such a torn image (TornCut)
   clear     map := no entry, no effect on the world
   get_mut   returns map k and a reference: a value written through it is stored as
             put stores it. The handle stands for the same view
   put_sync  put, then sync
   upsert    a closure that maps the stored value x, or V::default() (dflt) for a new
             key: map := map[k := g x], no effect on the world
   upsert_sync
             upsert, then sync
   keys      an iterator over every key of map, each once
   retain    a closure that answers p k v and keeps its state: map := the entries p
             accepts, no effect on the world. It needs a key that map does not hold
   destroy   Ok: every crash state loads no entry. Err and crash: every crash state
             loads synced or no entry
   start_sync
             as sync, but Ok returns at once: the store and the handle stand for a
             started commit of map (Started), whose crash states are those of the commit
   await h   the handle of a started commit. Ok: the store stands for the view after a
             sync (the guarantee of sync). Err: the store keeps the failed sync
   sync after start_sync
             waits for the started sync first. Ok: synced := map, and the handle reports
             Ok. Every crash state reopens to synced or map, or holds a torn image of the
             started commit or of the next one
   reboot    a crash state that reopens to m reopens to m in the next run, and each
             crash state of the next run is a cut of it

 script      get, put, remove and sync in any order from a handle: in every world the
             run passes through, every crash state reopens to the synced map or the map
             of a point of the script, or holds the torn image of one of its commits.
             So do the disks that opens of it in later runs leave when they crash

 versions    init, sync, put_sync and upsert_sync make no blob of another version than
             the default one, so every disk that runs of the store leave on a storage no
             other code writes has blobs of the default version only (Written)
```

The clauses come in three layers:

```text
 Safety    the clauses above: what a call returns, and every crash state of every world
           it passes through. A torn image passes the check of a reopen (torn_crc)
 Created   Safety, and the anchor: on a storage with no blob, Metadata::init on a healthy
           run returns a handle of a store with no entry (init_empty)
 Spec      Created, and liveness: on a healthy run init of a disk that reopens and whose
           blobs have the default version, sync, put_sync, upsert_sync and destroy return
           Ok, and so do start_sync and the await of its handle (start_sync_ok), and none
           of them crashes or diverges. And blob versions: no call makes a blob of another
           version (versions_of_written)
 Pinned    Created, and the exceptions of each commit bounded by the storage model in every
           world sync, put_sync, upsert_sync and start_sync pass through (PinV): every cut
           of a crash state reopens to synced or to map, or holds a prefix that passes the
           check of a copy the crash state holds torn there. No field reads Torn or TornCut
```

`Safety` alone says nothing of a store: every set of operations meets it with a `Rep` that no
handle meets (`Safety.vacuous`). `Created` ties `Rep` to a run of `Metadata::init`, and
`Spec` refuses a store whose sync, start_sync or init fails on a healthy machine
(`Interface/MetadataMutants.lean`).

A cut is what `init` leaves when a crash stops it: `init` writes nothing but a reset of a
copy that fails validation (a truncation to zero, then a sync), and a crash can stop the reset
at any length:

```text
 run 1   sync crashes part way        disk d     one copy fails validation
 run 2   init resets that copy, a     disk d'    Cut cfg d d': the copy is a prefix of
         crash stops the reset                   its bytes in d, of any length
 run 3   init                                    returns what d' loads
```

A cut of a crash state of a commit reopens to the synced entries or to the entries of the
commit (a shrinking commit is cut back to the new copy), or holds a prefix of a torn image of
the commit whose checksum verifies (`TornCut`). A cut can stop inside the new copy too, so a
prefix of the committed bytes that ends in its own checksum is such an image. That happens
(`cut_inside_new_run`): the open after it loads the first entries of the commit in key order
and none of the others, neither the synced entries nor the entries of the commit.

The documented behaviour it states: "Atomically commit the current state of [Metadata]"
(Metadata::sync), "The value stored will not be persisted until [Self::sync] is called"
(Metadata::put), and the two copies of "Atomic Updates" (metadata/mod.rs). The checksum of
metadata/mod.rs detects a partial write unless the torn bytes happen to end in their own CRC-32C
(a caller that chooses keys or values can make one particular tear do so,
MetadataRealCollisionAffine.lean), and a crash can stop the reset of a copy that fails
validation at a length where they do (`cut_inside_new_run`). `Torn` and `TornCut` name those
disks, as disjuncts of the conclusion. They are the SCOPE of these statements: a state reached
only through a checksum coincidence is out of scope by the owner's rule. At the generated store
each disjunct holds nothing else: every handle that a run reaches shows two copies that load, so
a torn image is a crash content of a commit's write over a whole copy (`Real.no_resurrect`).
The clauses alone do not force that. `torn_crc` pins `Torn` to disks that pass the check of a
reopen, which a copy written whole passes with no coincidence, and nothing pins `TornCut`. So
every instance has a twin whose exception is every disk that passes the check, and whose
exception of a cut is every disk (`laxSafety`, `Interface/MetadataMutants.lean`). `Pinned`
bounds both exceptions without `Torn` or `TornCut`, in the world the crash is in (`PinV`,
`Pinned.script_pinned`): the twin cannot widen that bound.

Not covered here: an upsert closure with an effect of its own, a retain predicate with an effect
or a state it changes, and the calls other than the await of its handle and `sync` on the store
of a started commit (put, get, start_sync, destroy there): a handle with a sync in flight
stands for no view, since a crash may reopen to the entries before the commit or after it.
-/

namespace Commonware.Proofs.Interface

open Commonware

/-- Call an async function and await the future it returns, as `f(x).await` does. -/
def call {α : Type} (m : M (Future α)) : M α := m >>= fun f => f

/-- A visited-world fact holds in the world of a return and of a crash. -/
theorem wpv_withV {α : Type} {V : World → Prop} {m : M α} {Q : Post α} {w : World}
    (h : wpv V m Q w) :
    wpv V m { ok := fun a w' => Q.ok a w' ∧ V w', panic := Q.panic,
              crash := fun w' => Q.crash w' ∧ V w', div := Q.div } w := by
  refine ⟨?_, h.2⟩
  have hw := h.1
  unfold Commonware.wp at hw ⊢
  cases hr : m.result w with
  | ok a w' => rw [hr] at hw; exact ⟨hw, h.2.result_ok hr⟩
  | crash w' => rw [hr] at hw; exact ⟨hw, h.2.result_crash hr⟩
  | panic => rw [hr] at hw; exact hw
  | ub => rw [hr] at hw; exact hw
  | div => rw [hr] at hw; exact hw

end Commonware.Proofs.Interface

namespace Commonware.Proofs.Interface.Metadata

open Commonware Commonware.Runtime
open Commonware.Proofs.Metadata (Entries setKey MError Ops)
open commonware_storage.metadata (Config)

/-- The public functions of `Metadata` that the clauses state, with the shapes of the generated
functions. The crate-internal `wait_for_sync` is no field: a statement over an instance names no
function that a caller of the crate cannot call. -/
structure PubOps (S E K V C : Type) where
  init : E → Config C → M (Future (core.result.Result S MError))
  get : S → K → M (Option V)
  put : S → K → V → M (Option V × S)
  remove : S → K → M (Option V × S)
  sync : S → M (Future (core.result.Result S MError))
  /-- The store back, with the runtime's handle of the sync it started. -/
  start_sync : S →
    M (Future (core.result.Result (S × commonware_runtime.utils.handle.Handle Unit) MError))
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

/-- The public functions among the operations of the contract layer whose sync handle is the
runtime's handle. -/
def _root_.Commonware.Proofs.Metadata.Ops.pub {S E K V C : Type}
    (ops : Ops S (commonware_runtime.utils.handle.Handle Unit) E K V C) : PubOps S E K V C where
  init := ops.init
  get := ops.get
  put := ops.put
  remove := ops.remove
  sync := ops.sync
  start_sync := ops.start_sync
  destroy := ops.destroy
  get_mut := ops.get_mut
  clear := ops.clear
  put_sync := ops.put_sync
  upsert := ops.upsert
  upsert_sync := ops.upsert_sync
  keys := ops.keys
  retain := ops.retain

instance {S E K V C : Type} :
    CoeOut (Ops S (commonware_runtime.utils.handle.Handle Unit) E K V C) (PubOps S E K V C) :=
  ⟨Ops.pub⟩

/-! ## What a caller sees -/

/-- The abstract state of a store handle: no field of the Rust value. -/
structure View (K V C : Type) where
  /-- The configuration the store was opened with. -/
  cfg : Config C
  /-- The entries `get` returns. -/
  map : Entries K V
  /-- The entries a crash and a reopen yield: those of the last commit. -/
  synced : Entries K V
  /-- Commits left before the version counter overflows and `sync` panics. -/
  room : Nat

/-- One public call on a handle. -/
inductive Call (K V : Type) where
  | get (k : K)
  | put (k : K) (v : V)
  | remove (k : K)
  | sync
  | clear
  /-- `get_mut`, then write `g x` through the reference when the key holds `x`. -/
  | getMut (k : K) (g : V → V)
  | putSync (k : K) (v : V)
  | keys
  /-- `retain` with a closure that answers `p k v` and keeps its state. -/
  | retain (p : K → V → Bool)

variable {S H E K V C : Type} [DecidableEq K]

/-- The view after a call that returns Ok. -/
def View.step (a : View K V C) : Call K V → View K V C
  | .get _ => a
  | .put k v => { a with map := setKey a.map k (some v) }
  | .remove k => { a with map := setKey a.map k none }
  | .sync => { a with synced := a.map, room := a.room - 1 }
  | .clear => { a with map := fun _ => none }
  | .getMut k g =>
    match a.map k with
    | some x => { a with map := setKey a.map k (some (g x)) }
    | none => a
  | .putSync k v =>
    { a with map := setKey a.map k (some v), synced := setKey a.map k (some v), room := a.room - 1 }
  | .keys => a
  | .retain p => { a with map := fun k => (a.map k).filter (p k) }

/-- The views before each call of a script, and the view at its end. A `putSync` adds the view
after its put, which its commit writes. -/
def View.trace (a : View K V C) : List (Call K V) → List (View K V C)
  | [] => [a]
  | .putSync k v :: p => a :: a.step (.put k v) :: (a.step (.putSync k v)).trace p
  | c :: p => a :: (a.step c).trace p

/-- The view at the end of a script whose calls all return Ok. -/
def View.final (a : View K V C) : List (Call K V) → View K V C
  | [] => a
  | c :: p => (a.step c).final p

theorem View.mem_trace_self (a : View K V C) (p : List (Call K V)) : a ∈ a.trace p := by
  rcases p with _ | ⟨c, p⟩
  · simp [View.trace]
  · cases c <;> simp [View.trace]

theorem View.mem_trace_step {a b : View K V C} {c : Call K V} {p : List (Call K V)}
    (h : b ∈ (a.step c).trace p) : b ∈ a.trace (c :: p) := by
  cases c <;> simp only [View.trace, List.mem_cons] <;> simp [h]

/-- The scope of a script: every sync sees entries that fit one commit, and room for it. -/
def ScriptOk (Fits : Entries K V → Prop) : View K V C → List (Call K V) → Prop
  | _, [] => True
  | a, .sync :: p => Fits a.map ∧ 0 < a.room ∧ ScriptOk Fits (a.step .sync) p
  | a, .get k :: p => ScriptOk Fits (a.step (.get k)) p
  | a, .put k v :: p => ScriptOk Fits (a.step (.put k v)) p
  | a, .remove k :: p => ScriptOk Fits (a.step (.remove k)) p
  | a, .clear :: p => ScriptOk Fits (a.step .clear) p
  | a, .getMut k g :: p => ScriptOk Fits (a.step (.getMut k g)) p
  | a, .putSync k v :: p =>
    Fits (setKey a.map k (some v)) ∧ 0 < a.room ∧ ScriptOk Fits (a.step (.putSync k v)) p
  | a, .keys :: p => ScriptOk Fits (a.step .keys) p
  | a, .retain f :: p => (∃ k, a.map k = none) ∧ ScriptOk Fits (a.step (.retain f)) p

/-! ## The disk side -/

section disk

variable (Opens : Config C → Disk → Prop) (load : Config C → Disk → Entries K V)

/-- A reopen of disk `d` with configuration `cfg` returns a handle whose entries are `m`. -/
def Reopens (cfg : Config C) (m : Entries K V) (d : Disk) : Prop :=
  Opens cfg d ∧ load cfg d = m

/-- A crash state of a commit from view `a`: it reopens to the synced entries or to the entries
of the commit, or it is a disk on which the exception `T` of the commit holds. -/
def SyncCrash (a : View K V C) (T : Disk → Prop) (d : Disk) : Prop :=
  Reopens Opens load a.cfg a.synced d ∨ Reopens Opens load a.cfg a.map d ∨ T d

variable (Cut : Config C → Disk → Disk → Prop)

/-- A crash state of an open that started in world `w`: a cut of a crash state of `w`. -/
def InitCrash (cfg : Config C) (w : World) (d' : Disk) : Prop :=
  ∃ d, crashStates w d ∧ Cut cfg d d'

/-- Every cut of disk `d` meets `Q`: `d` itself, and every disk that opens of `d` leave
when a crash stops them. -/
def Settled (cfg : Config C) (Q : Disk → Prop) (d : Disk) : Prop :=
  ∀ d', Cut cfg d d' → Q d'

/-- A crash state of a commit from view `a`: a `SyncCrash` with the exception `T` of the
commit, and every cut of it a `SyncCrash` with the exception `T'` of a cut. -/
def CommitCrash (a : View K V C) (T T' : Disk → Prop) (d : Disk) : Prop :=
  SyncCrash Opens load a T d ∧ Settled Cut a.cfg (SyncCrash Opens load a T') d

/-- Disk `d'`, a cut of disk `d`, holds under a name of the store in partition `part` a copy
that passes the check of a reopen and is a prefix of the copy that `d` holds there torn in
world `v` (`TornAt`): that torn copy, or what an open's reset of it left when a crash stopped
the reset. -/
def CutTornIn (part : String) (v : World) (d d' : Disk) : Prop :=
  ∃ n ∈ blobNames, CrcEnds (blobBytes d' part n) ∧ TornAt v (copyUnit part n) d ∧
    ∃ m, blobBytes d' part n = (blobBytes d part n).extract 0 m

/-- Every cut `d'` of every crash state `d` of world `v`, `d` itself among them, reopens with
configuration `cfg` to the synced entries or to the entries of a view of `bs`, or holds a copy
that passes the check of a reopen and is a prefix of a copy that `d` holds torn in `v`
(`CutTornIn`). The exception is read from the world and the disks alone. -/
def PinV (cfg : Config C) (bs : List (View K V C)) (v : World) : Prop :=
  ∀ d, crashStates v d → ∀ d', Cut cfg d d' →
    (∃ b ∈ bs, Reopens Opens load cfg b.synced d' ∨ Reopens Opens load cfg b.map d') ∨
      CutTornIn cfg.partition v d d'

omit [DecidableEq K] in
/-- The pin bounds each crash state, a cut of itself: it reopens to the synced entries or to the
entries of a view of `bs`, or holds a copy that passes the check of a reopen and that no whole
crash of `v` leaves (`CopyTornIn`). -/
theorem PinV.crash {cfg : Config C} {bs : List (View K V C)} {v : World}
    (h : PinV Opens load Cut cfg bs v) (hrefl : ∀ d, Cut cfg d d) {d : Disk}
    (hd : crashStates v d) :
    (∃ b ∈ bs, Reopens Opens load cfg b.synced d ∨ Reopens Opens load cfg b.map d) ∨
      CopyTornIn cfg.partition v d := by
  rcases h d hd d (hrefl d) with h1 | ⟨n, hn, hc, ht, -⟩
  · exact .inl h1
  · exact .inr ⟨n, hn, hc, ht⟩

end disk

/-! ## The clauses -/

/-- The handle `h` reports Ok in world `w`: awaiting it there returns Ok, or the process dies.
Never an error, a panic or divergence. -/
def ReportsOk (h : commonware_runtime.utils.handle.Handle Unit) (w : World) : Prop :=
  wp (commonware_runtime.utils.handle.Handle.await h)
    { ok := fun r _ => r = .Ok (), panic := False, crash := fun _ => True, div := False } w

section posts

variable (Rep : View K V C → S → World → Prop) (Opens : Config C → Disk → Prop)
  (load : Config C → Disk → Entries K V)

/-- What `init` with configuration `cfg` from world `w` can leave. Ok: a handle whose map and
synced entries are what a crash state `d` of `w` loads, with `roomOf cfg d` commits left.
Err and crash: every crash state is a cut of a crash state of `w` (`InitCrash`). Never a panic,
never divergence. -/
def initPost (Cut : Config C → Disk → Disk → Prop) (roomOf : Config C → Disk → Nat)
    (cfg : Config C) (w : World) : Post (core.result.Result S MError) where
  ok r w' :=
    match r with
    | .Ok s => ∃ d, crashStates w d ∧ Rep ⟨cfg, load cfg d, load cfg d, roomOf cfg d⟩ s w'
    | .Err _ => SafeAt (InitCrash Cut cfg w) w'
  panic := False
  crash w' := SafeAt (InitCrash Cut cfg w) w'
  div := False

/-- What `sync` on a handle of view `a` can leave, with `T` the exception of its commit and `T'`
the exception of a cut. Ok: the returned handle has synced = map. Err: the handle is dropped,
nothing is in flight, and every crash state is a `CommitCrash`. Crash: every crash state is a
`CommitCrash`. Never a panic, never divergence. -/
def syncPost (Cut : Config C → Disk → Disk → Prop) (a : View K V C) (T T' : Disk → Prop) :
    Post (core.result.Result S MError) where
  ok r w' :=
    match r with
    | .Ok s' => Rep (a.step .sync) s' w'
    | .Err _ => SafeAt (CommitCrash Opens load Cut a T T') w' ∧ w'.pending = []
  panic := False
  crash w' := SafeAt (CommitCrash Opens load Cut a T T') w'
  div := False

/-- What `destroy` on a handle of view `a` can leave. Ok: every crash state loads no entry.
Err and crash: every crash state loads the synced entries or no entry. Never a panic, never
divergence. -/
def destroyPost (a : View K V C) : Post (core.result.Result Unit MError) where
  ok r w' :=
    match r with
    | .Ok _ => CrashSafe (fun d => load a.cfg d = fun _ => none) w'
    | .Err _ => CrashSafe (fun d => load a.cfg d = a.synced ∨ load a.cfg d = fun _ => none) w'
  crash w' := CrashSafe (fun d => load a.cfg d = a.synced ∨ load a.cfg d = fun _ => none) w'

/-- The exception of a commit from view `b`: the torn image of the commit of some handle that
stands for `b`. -/
def TornAfter (Torn : S → World → Disk → Prop) (b : View K V C) (d : Disk) : Prop :=
  ∃ s w, Rep b s w ∧ Torn s w d

/-- The exception of a commit from view `b` or of the next commit, from `b.step .sync`: what a
sync that waits for a started commit of `b` and then commits again can leave. -/
def TornThen (Torn : S → World → Disk → Prop) (b : View K V C) (d : Disk) : Prop :=
  TornAfter Rep Torn b d ∨ TornAfter Rep Torn (b.step .sync) d

/-- What `start_sync` on a handle of view `a` can leave, with `T` the exception of its commit and
`T'` the exception of a cut. Ok: the store and the handle of the sync it started, which stand
for a started commit of `a` (`Started`). Err: the store is dropped, nothing is in flight, and
every crash state is a `CommitCrash`. Crash: every crash state is a `CommitCrash`. Never a panic,
never divergence. -/
def startPost
    (Started : View K V C → S → commonware_runtime.utils.handle.Handle Unit → World → Prop)
    (Cut : Config C → Disk → Disk → Prop) (a : View K V C) (T T' : Disk → Prop) :
    Post (core.result.Result (S × commonware_runtime.utils.handle.Handle Unit) MError) where
  ok r w' :=
    match r with
    | .Ok x => Started a x.1 x.2 w'
    | .Err _ => SafeAt (CommitCrash Opens load Cut a T T') w' ∧ w'.pending = []
  panic := False
  crash w' := SafeAt (CommitCrash Opens load Cut a T T') w'
  div := False

/-- What awaiting the handle `h` of a started commit of view `a`, with store `s`, can leave, with
`T` and `T'` the exceptions of the commit. Ok: the store stands for the view after a sync, as
`sync` leaves it. Err: the store keeps the failed sync (`Started`). Crash: every crash state is a
`CommitCrash`. Never a panic, never divergence. -/
def awaitPost
    (Started : View K V C → S → commonware_runtime.utils.handle.Handle Unit → World → Prop)
    (Cut : Config C → Disk → Disk → Prop) (a : View K V C) (s : S)
    (h : commonware_runtime.utils.handle.Handle Unit)
    (T T' : Disk → Prop) : Post (core.result.Result Unit commonware_runtime.Error) where
  ok r w' :=
    match r with
    | .Ok _ => Rep (a.step .sync) s w'
    | .Err _ => Started a s h w'
  panic := False
  crash w' := SafeAt (CommitCrash Opens load Cut a T T') w'
  div := False

/-- What `sync` on the store `s` of a started commit of view `a` with handle `h` can leave, with
`T` and `T'` the exceptions of the started commit and of the next. Ok: the returned handle
stands for the view after the two commits, and `h` reports Ok (`ReportsOk`): the started sync
did not fail. Err: the store is dropped and nothing is in flight. Err and crash: every crash
state is a `CommitCrash`. Never a panic, never divergence. -/
def syncStartedPost (Cut : Config C → Disk → Disk → Prop) (a : View K V C)
    (h : commonware_runtime.utils.handle.Handle Unit)
    (T T' : Disk → Prop) : Post (core.result.Result S MError) where
  ok r w' :=
    match r with
    | .Ok s' => Rep ((a.step .sync).step .sync) s' w' ∧ ReportsOk h w'
    | .Err _ => SafeAt (CommitCrash Opens load Cut a T T') w' ∧ w'.pending = []
  panic := False
  crash w' := SafeAt (CommitCrash Opens load Cut a T T') w'
  div := False

end posts

/-! ## What a torn image passes -/

/-- Every blob of disk `d` under a name of the store in partition `part` has the default
version 0, or no version yet. `init` opens each name with `Storage::open`, which is
"[`Storage::open_versioned`] with [`DEFAULT_BLOB_VERSION`] as the only value in the versions
range", and that returns `BlobVersionMismatch` "If the blob's version is not in `versions`". -/
def DefaultVersions (part : String) (d : Disk) : Prop :=
  ∀ n ∈ blobNames, ∀ f ∈ d.files, f.name = some ⟨part, n⟩ → f.version = none ∨ f.version = some 0

/--
The safety of a store with operations `ops`: what each public function returns, and what every
crash state of every world it passes through holds. It does not say that a call succeeds, nor
that a handle exists: every set of operations meets it (`Safety.vacuous`). `Created` and
`Spec` add the anchor and the clauses of a healthy machine. Every field after the first seven
is a clause about a public function, or about the disk a crash leaves, but `Started` and `dflt`.

- `Rep a s w`: handle `s` in world `w` stands for view `a`. Opaque to every statement.
- `load cfg d`: the entries a reopen of disk `d` returns. Pinned by `init_spec`.
- `Opens cfg d`: a reopen of `d` returns a handle (no corruption error, no panic).
- `roomOf cfg d`: commits left after a reopen of `d`.
- `Fits m`: the entries `m` fit one commit. The scope of `sync`.
- `Torn s w d`: disk `d` holds a torn image of the commit of `s` started in `w`, whose checksum
  verifies, and a reopen takes it. Read from the bytes the handle keeps in `w`. SCOPE: such a
  disk is reached only through a checksum coincidence, out of scope by the owner's rule. The
  clauses pin it by `torn_crc` only: `laxSafety` takes every disk that passes the check. Its
  least member: the first commit of a fresh store tears so that the blob ends right after the
  first entry and four bytes of the next key, and those four bytes happen to be the CRC-32C of
  the bytes before them: a reopen loads the first entry alone.
- `TornCut s w d`: disk `d` holds a prefix of such a torn image, whose checksum verifies, and a
  reopen takes it: what a cut can leave of a torn image. SCOPE, as `Torn`. No clause pins it:
  `laxSafety` takes every disk. Its least member is
  `cut_inside_new_run`: an open's reset of a torn copy stops inside the new copy, at a length
  whose last four bytes are the CRC-32C of the bytes before them, and the next open loads the
  first entries of the commit in key order.
- `Cut cfg d d'`: disk `d'` shows the copies of `d` after the resets that opens of `d` run on
  copies that fail validation, each stopped by a crash at any length.
- `Started a s h w`: the store `s` and the handle `h` that `start_sync` returned on a handle of
  view `a`: the commit of `a.map` was started. Opaque to every statement.
- `dflt`: the value `V::default()` returns, which `upsert` gives the closure for a new key.
-/
structure Safety (ops : PubOps S E K V C) where
  Rep : View K V C → S → World → Prop
  load : Config C → Disk → Entries K V
  Opens : Config C → Disk → Prop
  roomOf : Config C → Disk → Nat
  Fits : Entries K V → Prop
  Torn : S → World → Disk → Prop
  TornCut : S → World → Disk → Prop
  Cut : Config C → Disk → Disk → Prop
  Started : View K V C → S → commonware_runtime.utils.handle.Handle Unit → World → Prop
  /-- A handle's world is tame and every cut of every crash state of it reopens to the synced
  entries. -/
  rep_safe : ∀ a s w, Rep a s w →
    SafeAt (Settled Cut a.cfg (Reopens Opens load a.cfg a.synced)) w
  /-- A torn image passes the check of a reopen: the left or right blob of the partition ends
  in the CRC-32C of the bytes before it. -/
  torn_crc : ∀ a s w d, Rep a s w → Torn s w d →
    ∃ n ∈ blobNames, CrcEnds (blobBytes d a.cfg.partition n)
  /-- A disk is a cut of itself. -/
  cut_refl : ∀ cfg d, Cut cfg d d
  /-- A cut of a cut is a cut. -/
  cut_trans : ∀ cfg d1 d2 d3, Cut cfg d1 d2 → Cut cfg d2 d3 → Cut cfg d1 d3
  /-- `Metadata::init` on an idle world whose crash states all reopen. -/
  init_spec : ∀ ctx cfg (w : World), w.pending = [] → w.Fresh → w.disk.WellFormed →
    CrashSafe (Opens cfg) w →
    wpv (SafeAt (InitCrash Cut cfg w)) (call (ops.init ctx cfg))
      (initPost Rep load Cut roomOf cfg w) w
  /-- `Metadata::get` reads the entry and has no effect. -/
  get_spec : ∀ a s w k, Rep a s w → ops.get s k = pure (a.map k)
  /-- `Metadata::put` returns the previous entry, stages the value and has no effect on the
  world. "The value stored will not be persisted until [Self::sync] is called." -/
  put_spec : ∀ a s w k v, Rep a s w →
    ∃ s', ops.put s k v = pure (a.map k, s') ∧ Rep (a.step (.put k v)) s' w
  /-- `Metadata::remove` returns the entry, unstages the key and has no effect on the world. -/
  remove_spec : ∀ a s w k, Rep a s w →
    ∃ s', ops.remove s k = pure (a.map k, s') ∧ Rep (a.step (.remove k)) s' w
  /-- `Metadata::sync`: "Atomically commit the current state of [Metadata]". -/
  sync_spec : ∀ a s w, Rep a s w → Fits a.map → 0 < a.room →
    wpv (SafeAt (CommitCrash Opens load Cut a (Torn s w) (TornCut s w))) (call (ops.sync s))
      (syncPost Rep Opens load Cut a (Torn s w) (TornCut s w)) w
  /-- A new run on a crash state of a tame world: it starts idle and well formed, and its
  crash states reopen as the crash state does and are cuts of it. -/
  reboot_spec : ∀ cfg (w : World) d tape, Tame w → crashStates w d → Opens cfg d →
    (reboot d tape).disk.WellFormed ∧
      ∀ d', crashStates (reboot d tape) d' →
        Opens cfg d' ∧ load cfg d' = load cfg d ∧ roomOf cfg d' = roomOf cfg d ∧ Cut cfg d d'
  dflt : V
  /-- `Metadata::clear`: "Clear all values from [Metadata]. The new state will not be persisted
  until [Self::sync] is called." -/
  clear_spec : ∀ a s w, Rep a s w →
    ∃ s', ops.clear s = pure ((), s') ∧ Rep (a.step .clear) s' w
  /-- `Metadata::get_mut`: "Get a mutable reference to a value from [Metadata] (if it exists)."
  The handle stands for the same view, and a value written through the reference is stored as
  `put` stores it. -/
  get_mut_spec : ∀ a s w k, Rep a s w → ∃ wb s', ops.get_mut s k = pure (a.map k, wb, s') ∧
    Rep a s' w ∧ ∀ x v, a.map k = some x →
      ∃ s'', wb v = pure s'' ∧ Rep (a.step (.put k v)) s'' w
  /-- `Metadata::put_sync`: "Perform a [Self::put] and [Self::sync] in a single operation. Like
  calling [Self::sync] directly, this commits all pending metadata changes, not just the
  provided key." -/
  put_sync_spec : ∀ a s w k v, Rep a s w → Fits (setKey a.map k (some v)) → 0 < a.room →
    wpv (SafeAt (CommitCrash Opens load Cut (a.step (.put k v))
        (TornAfter Rep Torn (a.step (.put k v))) (TornAfter Rep TornCut (a.step (.put k v)))))
      (call (ops.put_sync s k v))
      (syncPost Rep Opens load Cut (a.step (.put k v)) (TornAfter Rep Torn (a.step (.put k v)))
        (TornAfter Rep TornCut (a.step (.put k v)))) w
  /-- `Metadata::upsert`: "Update (or insert) a value in [Metadata] using a closure", for a closure
  that stores `g x` for the value `x` it is given: the stored value, or `dflt` for a new key.
  Its drop `d` is any: the call uses the closure up. -/
  upsert_spec : ∀ a s w k (g : V → V) (d : M Unit), Rep a s w → ∃ s',
    ops.upsert s k ⟨fun x => pure ((), g x), d⟩ = pure ((), s') ∧
      Rep (a.step (.put k (g ((a.map k).getD dflt)))) s' w
  /-- `Metadata::upsert_sync`: "Update (or insert) a value in [Metadata] using a closure and sync
  immediately", for a closure that stores `g x` for the value `x` it is given, with any drop
  `d`. -/
  upsert_sync_spec : ∀ a s w k (g : V → V) (d : M Unit), Rep a s w →
    Fits (setKey a.map k (some (g ((a.map k).getD dflt)))) → 0 < a.room →
    wpv (SafeAt (CommitCrash Opens load Cut (a.step (.put k (g ((a.map k).getD dflt))))
        (TornAfter Rep Torn (a.step (.put k (g ((a.map k).getD dflt)))))
        (TornAfter Rep TornCut (a.step (.put k (g ((a.map k).getD dflt)))))))
      (call (ops.upsert_sync s k ⟨fun x => pure ((), g x), d⟩))
      (syncPost Rep Opens load Cut (a.step (.put k (g ((a.map k).getD dflt))))
        (TornAfter Rep Torn (a.step (.put k (g ((a.map k).getD dflt)))))
        (TornAfter Rep TornCut (a.step (.put k (g ((a.map k).getD dflt)))))) w
  /-- `Metadata::keys`: "Iterate over all keys in metadata." The iterator holds every key of the
  entries once. -/
  keys_spec : ∀ a s w, Rep a s w →
    ∃ l, ops.keys s = pure ⟨l⟩ ∧ l.Nodup ∧ ∀ k, k ∈ l ↔ a.map k ≠ none
  /-- `Metadata::retain`: "Retain only the keys that satisfy the predicate.", for a closure that
  answers `p k v` and keeps its state, of any state type. It returns nothing, hands the closure
  back as it was, and has no effect on the world. Premise: some key is absent from the entries. -/
  retain_spec : ∀ a s w (L : Type) (st : L) (p : K → V → Bool), Rep a s w →
    (∃ k, a.map k = none) → ∃ s',
      ops.retain L s ⟨fun _ st k v => pure (p k v, st), st, fun _ => pure ()⟩ =
        pure ((), s', ⟨fun _ st k v => pure (p k v, st), st, fun _ => pure ()⟩) ∧
      Rep (a.step (.retain p)) s' w
  /-- `Metadata::destroy`: "Remove the underlying blobs for this [Metadata]." Ok: every crash
  state loads no entry. Err and crash, wherever the call stops: every crash state loads the
  synced entries or no entry. -/
  destroy_spec : ∀ a s w, Rep a s w → wp (call (ops.destroy s)) (destroyPost load a) w
  /-- `Metadata::start_sync`: "Atomically begin committing the current state of [Metadata],
  returning a completion handle." The crash states are those of `sync`. -/
  start_sync_spec : ∀ a s w, Rep a s w → Fits a.map → 0 < a.room →
    wpv (SafeAt (CommitCrash Opens load Cut a (Torn s w) (TornCut s w))) (call (ops.start_sync s))
      (startPost Opens load Started Cut a (Torn s w) (TornCut s w)) w
  /-- A started commit: every crash state is a crash state of the commit. -/
  started_safe : ∀ a s h w, Started a s h w →
    SafeAt (CommitCrash Opens load Cut a (TornAfter Rep Torn a) (TornAfter Rep TornCut a)) w
  /-- Awaiting the handle of a started commit: "Awaiting the returned [Handle] provides the same
  guarantee as [Self::sync]." A failure stays with the store: "A started sync's failure surfaces
  on the handle and again on the next sync". The await writes nothing: every world in which the
  process can die there is a crash outcome, and each outcome states its crash states. -/
  await_spec : ∀ a s h w, Started a s h w →
    wp (commonware_runtime.utils.handle.Handle.await h)
      (awaitPost Rep Opens load Started Cut a s h (TornAfter Rep Torn a)
        (TornAfter Rep TornCut a)) w
  /-- `Metadata::sync` on the store of a started commit, its handle awaited or not: "At most one
  sync is in flight: a new call writes nothing until the prior sync completes", and "Dropping the
  handle neither cancels the sync nor loses a failure": a sync that returns Ok leaves the handle
  reporting Ok. -/
  sync_started_spec : ∀ a s h w, Started a s h w → Fits a.map → 1 < a.room →
    wpv (SafeAt (CommitCrash Opens load Cut a (TornThen Rep Torn a) (TornThen Rep TornCut a)))
      (call (ops.sync s))
      (syncStartedPost Rep Opens load Cut a h (TornThen Rep Torn a) (TornThen Rep TornCut a)) w

namespace Safety

variable {ops : PubOps S E K V C}

/-- The exception of a commit from a point of view `b`: the torn image of a commit of some
handle that stands for `b`. -/
def TornOf (sp : Safety ops) (b : View K V C) (d : Disk) : Prop :=
  TornAfter sp.Rep sp.Torn b d

/-- The exception of a cut of a commit from a point of view `b`: a prefix of a torn image of a
commit of some handle that stands for `b`. -/
def TornCutOf (sp : Safety ops) (b : View K V C) (d : Disk) : Prop :=
  TornAfter sp.Rep sp.TornCut b d

/-! ## A crash, then the next run -/

/--
A crash at a world where every crash state reopens to `m`, then `init` in the next run: Ok
returns a handle whose entries and synced entries are `m`.

Premises: `w` is tame, `d` is a crash state of `w` that reopens to `m`.
- Ok: a handle whose configuration is `cfg`, whose entries and synced entries are `m`, with
  `roomOf cfg d` commits left.
- Err: every crash state is a cut of a crash state of the next run (`InitCrash`).
- panic, divergence: never.
- crash: as Err, in every world the open passes through.
-/
theorem reopen (sp : Safety ops) (ctx : E) (cfg : Config C) {w : World} {d : Disk} {m : Entries K V}
    (ht : Tame w) (hd : crashStates w d) (hm : Reopens sp.Opens sp.load cfg m d)
    (tape : Nat → Nat) :
    wpv (SafeAt (InitCrash sp.Cut cfg (reboot d tape)))
      (call (ops.init ctx cfg))
      { ok := fun r w' => ∀ s, r = .Ok s → sp.Rep ⟨cfg, m, m, sp.roomOf cfg d⟩ s w',
        crash := fun w' => SafeAt (InitCrash sp.Cut cfg (reboot d tape)) w' }
      (reboot d tape) := by
  obtain ⟨hwf, hcr⟩ := sp.reboot_spec cfg w d tape ht hd hm.1
  have h := sp.init_spec ctx cfg (reboot d tape) rfl (World.fresh_reboot d tape) hwf
    fun d' h' => (hcr d' h').1
  refine wpv_mono h ?_ id (fun _ h => h) id (fun _ h => h)
  intro r w' hr s hs
  subst hs
  obtain ⟨d', hd', hrep⟩ := hr
  obtain ⟨-, hl, hroom, -⟩ := hcr d' hd'
  rw [hl, hroom, hm.2] at hrep
  exact hrep

/--
The open of the next run on a crash state all of whose cuts meet `Q`: Ok returns a handle of
what the crash state loads, and a crash of the open leaves disks all of whose cuts meet `Q`
again. So a fact about the cuts of a crash state holds after any number of opens that crash.

Premises: `w` is tame, `d` is a crash state of `w` that reopens to `m`, and every cut of `d`
meets `Q` (`Settled`).
- Ok: a handle whose configuration is `cfg`, whose entries and synced entries are `m`, with
  `roomOf cfg d` commits left.
- Err: every cut of every crash state meets `Q`.
- panic, divergence: never.
- crash: as Err, in every world the open passes through.
-/
theorem open_settled (sp : Safety ops) (ctx : E) (cfg : Config C) {w : World} {d : Disk}
    {m : Entries K V} {Q : Disk → Prop} (ht : Tame w) (hd : crashStates w d)
    (hm : Reopens sp.Opens sp.load cfg m d) (hq : Settled sp.Cut cfg Q d) (tape : Nat → Nat) :
    wpv (SafeAt (Settled sp.Cut cfg Q)) (call (ops.init ctx cfg))
      { ok := fun r w' => ∀ s, r = .Ok s → sp.Rep ⟨cfg, m, m, sp.roomOf cfg d⟩ s w',
        crash := SafeAt (Settled sp.Cut cfg Q) }
      (reboot d tape) := by
  have hcr := (sp.reboot_spec cfg w d tape ht hd hm.1).2
  have hV : ∀ v, SafeAt (InitCrash sp.Cut cfg (reboot d tape)) v →
      SafeAt (Settled sp.Cut cfg Q) v := by
    rintro v ⟨htv, hc⟩
    refine ⟨htv, fun d2 hd2 d3 h3 => ?_⟩
    obtain ⟨d1, hd1, h12⟩ := hc d2 hd2
    exact hq d3 (sp.cut_trans cfg d d2 d3 (sp.cut_trans cfg d d1 d2 (hcr d1 hd1).2.2.2 h12) h3)
  exact wpv_mono (sp.reopen ctx cfg ht hd hm tape) (fun _ _ h => h) id (fun v hv => hV v hv) id hV

/-! ## Scripts of public calls -/

end Safety

namespace PubOps

/-- A client that runs a script on a handle: each call starts where the previous one returned,
and the first error ends the script. -/
def runScript (ops : PubOps S E K V C) : List (Call K V) → S → M (core.result.Result S MError)
  | [], s => pure (.Ok s)
  | .get k :: p, s => ops.get s k >>= fun _ => runScript ops p s
  | .put k v :: p, s => ops.put s k v >>= fun r => runScript ops p r.2
  | .remove k :: p, s => ops.remove s k >>= fun r => runScript ops p r.2
  | .sync :: p, s => call (ops.sync s) >>= fun r =>
      match r with
      | .Ok s' => runScript ops p s'
      | .Err e => pure (.Err e)
  | .clear :: p, s => ops.clear s >>= fun r => runScript ops p r.2
  | .getMut k g :: p, s => ops.get_mut s k >>= fun r =>
      match r.1 with
      | some x => r.2.1 (g x) >>= fun s' => runScript ops p s'
      | none => runScript ops p r.2.2
  | .putSync k v :: p, s => call (ops.put_sync s k v) >>= fun r =>
      match r with
      | .Ok s' => runScript ops p s'
      | .Err e => pure (.Err e)
  | .keys :: p, s => ops.keys s >>= fun _ => runScript ops p s
  | .retain f :: p, s =>
    ops.retain Unit s ⟨fun _ st k v => pure (f k v, st), (), fun _ => pure ()⟩ >>= fun r =>
      runScript ops p r.2.1

/-- One run of the store: `init` with configuration `cfg`, then the script `p` on the handle it
returns. An error of `init` ends the run. -/
def session (ops : PubOps S E K V C) (ctx : E) (cfg : Config C) (p : List (Call K V)) :
    M (core.result.Result S MError) :=
  call (ops.init ctx cfg) >>= fun r =>
    match r with
    | .Ok s => runScript ops p s
    | .Err e => pure (.Err e)

end PubOps

/-- One run of the store from disk `d`, in the scope of the clauses of `sp`, leaves disk `d'`:
a new run on `d` calls `init`, then a script `p` in scope on the handle `init`
returns (`PubOps.session`), and `d'` is a crash state of a world the run passes through. A
run on a disk other than the empty one starts where every crash state reopens, as `init_spec`
asks. -/
def RunStep {ops : PubOps S E K V C} (sp : Safety ops) (ctx : E) (cfg : Config C) (d d' : Disk) :
    Prop :=
  ∃ (τ : Nat → Nat) (w' : World) (p : List (Call K V)),
    (d = .empty ∨ CrashSafe (sp.Opens cfg) (reboot d τ)) ∧
    (∀ s w, (call (ops.init ctx cfg)).result (reboot d τ) = .ok (.Ok s) w →
      ∃ a, sp.Rep a s w ∧ ScriptOk sp.Fits a p) ∧
    (ops.session ctx cfg p).Visits (reboot d τ) w' ∧ crashStates w' d'

/--
The disks that runs of the store with configuration `cfg` leave on a storage that no other code
writes, in the scope of the clauses of `sp`: every disk that runs (`RunStep`) reach from the
storage with no blob, through crashes and new runs. Stated as the least such set: `d` is in
every set that holds the empty disk and is closed under `RunStep`.
-/
def Written {ops : PubOps S E K V C} (sp : Safety ops) (ctx : E) (cfg : Config C) (d : Disk) :
    Prop :=
  ∀ P : Disk → Prop, P .empty → (∀ d1 d2, P d1 → RunStep sp ctx cfg d1 d2 → P d2) → P d

/-- The storage with no blob is written. -/
theorem Written.empty {ops : PubOps S E K V C} {sp : Safety ops} {ctx : E} {cfg : Config C} :
    Written sp ctx cfg .empty :=
  fun _ h0 _ => h0

/-- A run from a written disk leaves written disks. -/
theorem Written.run {ops : PubOps S E K V C} {sp : Safety ops} {ctx : E} {cfg : Config C}
    {d d' : Disk} (h : Written sp ctx cfg d) (hs : RunStep sp ctx cfg d d') :
    Written sp ctx cfg d' :=
  fun P h0 hr => hr d d' (h P h0 hr) hs

namespace Spec

/-- `PubOps.runScript` over the operations of the contract layer, which the torn image of the
journal's checkpoint reads (`JournalRealClauses`). -/
def runScript (ops : Ops S H E K V C) : List (Call K V) → S → M (core.result.Result S MError)
  | [], s => pure (.Ok s)
  | .get k :: p, s => ops.get s k >>= fun _ => runScript ops p s
  | .put k v :: p, s => ops.put s k v >>= fun r => runScript ops p r.2
  | .remove k :: p, s => ops.remove s k >>= fun r => runScript ops p r.2
  | .sync :: p, s => call (ops.sync s) >>= fun r =>
      match r with
      | .Ok s' => runScript ops p s'
      | .Err e => pure (.Err e)
  | .clear :: p, s => ops.clear s >>= fun r => runScript ops p r.2
  | .getMut k g :: p, s => ops.get_mut s k >>= fun r =>
      match r.1 with
      | some x => r.2.1 (g x) >>= fun s' => runScript ops p s'
      | none => runScript ops p r.2.2
  | .putSync k v :: p, s => call (ops.put_sync s k v) >>= fun r =>
      match r with
      | .Ok s' => runScript ops p s'
      | .Err e => pure (.Err e)
  | .keys :: p, s => ops.keys s >>= fun _ => runScript ops p s
  | .retain f :: p, s =>
    ops.retain Unit s ⟨fun _ st k v => pure (f k v, st), (), fun _ => pure ()⟩ >>= fun r =>
      runScript ops p r.2.1

end Spec

namespace Safety

variable {ops : PubOps S E K V C}



/-- A crash state at a point of a script from view `a`: a `CommitCrash` of some view of its
trace, with the exceptions of a commit from that view and of a cut of one. -/
def ScriptCrash (sp : Safety ops) (a : View K V C) (p : List (Call K V)) (w : World) : Prop :=
  ∃ b ∈ a.trace p, SafeAt (CommitCrash sp.Opens sp.load sp.Cut b (sp.TornOf b) (sp.TornCutOf b)) w

theorem scriptCrash_of_step (sp : Safety ops) {a : View K V C} {c : Call K V}
    {p : List (Call K V)} {w : World} (h : sp.ScriptCrash (a.step c) p w) :
    sp.ScriptCrash a (c :: p) w := by
  obtain ⟨b, hb, hs⟩ := h
  exact ⟨b, View.mem_trace_step hb, hs⟩

theorem scriptCrash_of_rep (sp : Safety ops) {a : View K V C} {s : S} {w : World}
    (h : sp.Rep a s w) (p : List (Call K V)) : sp.ScriptCrash a p w := by
  obtain ⟨ht, hc⟩ := sp.rep_safe a s w h
  exact ⟨a, View.mem_trace_self a p, ht, fun d hd =>
    ⟨.inl (hc d hd d (sp.cut_refl _ _)), fun d' hd' => .inl (hc d hd d' hd')⟩⟩

/-- What a script run from view `a` can leave. Ok: a handle of the view at the end of the
script. Err and crash: a crash state of a point of the script. Never a panic, never
divergence. -/
def scriptPost (sp : Safety ops) (a : View K V C) (p : List (Call K V)) :
    Post (core.result.Result S MError) where
  ok r w' :=
    match r with
    | .Ok s' => sp.Rep (a.final p) s' w'
    | .Err _ => sp.ScriptCrash a p w'
  crash w' := sp.ScriptCrash a p w'

/--
A script of `get`, `put`, `remove` and `sync` in any order, run from a handle: the composition of
the clauses, with no other premise.

Premises: `Rep a s w`, and the scope of the script (`ScriptOk`): every `sync` sees entries that
fit one commit and room for it.
- Ok: the handle stands for the view at the end of the script.
- Err (a sync failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- crash: in every world the run passes through, every crash state reopens to the synced
  entries or the entries of a point of the script, or holds the torn image of a commit
  from that point. So does every cut of it, or it holds a prefix of such a torn image
  (`ScriptCrash`).
-/
theorem script (sp : Safety ops) {a : View K V C} {s : S} {w : World} (h : sp.Rep a s w)
    (p : List (Call K V)) (hp : ScriptOk sp.Fits a p) :
    wpv (sp.ScriptCrash a p) (ops.runScript p s) (sp.scriptPost a p) w := by
  induction p generalizing a s w with
  | nil =>
    simp only [PubOps.runScript, wpv_pure]
    exact ⟨h, sp.scriptCrash_of_rep h []⟩
  | cons c p ih =>
    cases c with
    | get k =>
      simp only [PubOps.runScript]
      rw [sp.get_spec a s w k h, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      refine ⟨?_, sp.scriptCrash_of_rep h _⟩
      have := ih (a := a.step (.get k)) h hp
      refine wpv_mono this ?_ id (fun _ h => sp.scriptCrash_of_step h) id
        (fun _ h => sp.scriptCrash_of_step h)
      intro r w' hr
      cases r with
      | Ok s' => exact hr
      | Err e => exact sp.scriptCrash_of_step hr
    | put k v =>
      obtain ⟨s', he, hs'⟩ := sp.put_spec a s w k v h
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      refine ⟨?_, sp.scriptCrash_of_rep h _⟩
      have := ih (a := a.step (.put k v)) hs' hp
      refine wpv_mono this ?_ id (fun _ h => sp.scriptCrash_of_step h) id
        (fun _ h => sp.scriptCrash_of_step h)
      intro r w' hr
      cases r with
      | Ok s' => exact hr
      | Err e => exact sp.scriptCrash_of_step hr
    | remove k =>
      obtain ⟨s', he, hs'⟩ := sp.remove_spec a s w k h
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      refine ⟨?_, sp.scriptCrash_of_rep h _⟩
      have := ih (a := a.step (.remove k)) hs' hp
      refine wpv_mono this ?_ id (fun _ h => sp.scriptCrash_of_step h) id
        (fun _ h => sp.scriptCrash_of_step h)
      intro r w' hr
      cases r with
      | Ok s' => exact hr
      | Err e => exact sp.scriptCrash_of_step hr
    | sync =>
      obtain ⟨hfit, hroom, hp'⟩ := hp
      have hs := sp.sync_spec a s w h hfit hroom
      have hV : ∀ w', SafeAt (CommitCrash sp.Opens sp.load sp.Cut a (sp.Torn s w)
          (sp.TornCut s w)) w' → sp.ScriptCrash a (.sync :: p) w' := by
        intro w' ⟨ht, hc⟩
        refine ⟨a, View.mem_trace_self a _, ht, fun d hd => ?_⟩
        obtain ⟨h1, h2⟩ := hc d hd
        exact ⟨h1.imp_right (Or.imp_right fun h1 => ⟨s, w, h, h1⟩),
          fun d' hd' => (h2 d' hd').imp_right (Or.imp_right fun h1 => ⟨s, w, h, h1⟩)⟩
      simp only [PubOps.runScript]
      refine wpv_bind_of (wpv_mono hs (fun _ _ h => h) id (fun _ h => h) id hV) ?_ id
        (fun w' h => hV w' h) id
      intro r w' hr
      cases r with
      | Ok s' =>
        have := ih (a := a.step .sync) hr hp'
        refine wpv_mono this ?_ id (fun _ h => sp.scriptCrash_of_step h) id
          (fun _ h => sp.scriptCrash_of_step h)
        intro r w'' hr'
        cases r with
        | Ok s'' => exact hr'
        | Err e => exact sp.scriptCrash_of_step hr'
      | Err e =>
        simp only [wpv_pure]
        exact ⟨hV w' hr.1, hV w' hr.1⟩
    | clear =>
      obtain ⟨s', he, hs'⟩ := sp.clear_spec a s w h
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      refine ⟨?_, sp.scriptCrash_of_rep h _⟩
      refine wpv_mono (ih (a := a.step .clear) hs' hp) ?_ id (fun _ h => sp.scriptCrash_of_step h)
        id (fun _ h => sp.scriptCrash_of_step h)
      intro r w' hr
      cases r with
      | Ok s' => exact hr
      | Err e => exact sp.scriptCrash_of_step hr
    | retain f =>
      obtain ⟨hk, hp'⟩ := hp
      obtain ⟨s', he, hs'⟩ := sp.retain_spec a s w Unit () f h hk
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      refine ⟨?_, sp.scriptCrash_of_rep h _⟩
      refine wpv_mono (ih (a := a.step (.retain f)) hs' hp') ?_ id
        (fun _ h => sp.scriptCrash_of_step h) id (fun _ h => sp.scriptCrash_of_step h)
      intro r w' hr
      cases r with
      | Ok s' => exact hr
      | Err e => exact sp.scriptCrash_of_step hr
    | keys =>
      obtain ⟨l, he, -⟩ := sp.keys_spec a s w h
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      refine ⟨?_, sp.scriptCrash_of_rep h _⟩
      refine wpv_mono (ih (a := a.step .keys) h hp) ?_ id (fun _ h => sp.scriptCrash_of_step h)
        id (fun _ h => sp.scriptCrash_of_step h)
      intro r w' hr
      cases r with
      | Ok s' => exact hr
      | Err e => exact sp.scriptCrash_of_step hr
    | getMut k g =>
      obtain ⟨wb, s', he, hs', hwb⟩ := sp.get_mut_spec a s w k h
      have hV0 := sp.scriptCrash_of_rep h (.getMut k g :: p)
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      refine ⟨?_, hV0⟩
      have hpost : ∀ r w', (sp.scriptPost (a.step (.getMut k g)) p).ok r w' →
          (sp.scriptPost a (.getMut k g :: p)).ok r w' := by
        intro r w' hr
        cases r with
        | Ok s' => exact hr
        | Err e => exact sp.scriptCrash_of_step hr
      cases hk : a.map k with
      | none =>
        have hstep : a.step (.getMut k g) = a := by simp [View.step, hk]
        have hs2 : sp.Rep (a.step (.getMut k g)) s' w := by rw [hstep]; exact hs'
        exact wpv_mono (ih hs2 hp) hpost id (fun _ h => sp.scriptCrash_of_step h) id
          (fun _ h => sp.scriptCrash_of_step h)
      | some x =>
        obtain ⟨s'', hw, hs''⟩ := hwb x (g x) hk
        have hstep : a.step (.getMut k g) = a.step (.put k (g x)) := by simp [View.step, hk]
        have hs2 : sp.Rep (a.step (.getMut k g)) s'' w := by rw [hstep]; exact hs''
        simp only [hw, wpv_bind, wpv_pure, Post.bindV_ok]
        exact ⟨wpv_mono (ih hs2 hp) hpost id (fun _ h => sp.scriptCrash_of_step h) id
          (fun _ h => sp.scriptCrash_of_step h), hV0⟩
    | putSync k v =>
      obtain ⟨hfit, hroom, hp'⟩ := hp
      have hs := sp.put_sync_spec a s w k v h hfit hroom
      have hmem : a.step (.put k v) ∈ a.trace (.putSync k v :: p) := by simp [View.trace]
      have hV : ∀ w', SafeAt (CommitCrash sp.Opens sp.load sp.Cut (a.step (.put k v))
          (TornAfter sp.Rep sp.Torn (a.step (.put k v)))
          (TornAfter sp.Rep sp.TornCut (a.step (.put k v)))) w' →
          sp.ScriptCrash a (.putSync k v :: p) w' := fun w' hw => ⟨_, hmem, hw⟩
      simp only [PubOps.runScript]
      refine wpv_bind_of (wpv_mono hs (fun _ _ h => h) id (fun _ h => h) id hV) ?_ id
        (fun w' h => hV w' h) id
      intro r w' hr
      cases r with
      | Ok s' =>
        have := ih (a := a.step (.putSync k v)) hr hp'
        refine wpv_mono this ?_ id (fun _ h => sp.scriptCrash_of_step h) id
          (fun _ h => sp.scriptCrash_of_step h)
        intro r w'' hr'
        cases r with
        | Ok s'' => exact hr'
        | Err e => exact sp.scriptCrash_of_step hr'
      | Err e =>
        simp only [wpv_pure]
        exact ⟨hV w' hr.1, hV w' hr.1⟩



/-! ## A script, a crash anywhere, and the open of the next run -/

theorem View.cfg_of_mem_trace {a b : View K V C} {p : List (Call K V)} (h : b ∈ a.trace p) :
    b.cfg = a.cfg := by
  induction p generalizing a with
  | nil => simp only [View.trace, List.mem_singleton] at h; rw [h]
  | cons c p ih =>
    cases c with
    | putSync k v =>
      simp only [View.trace, List.mem_cons] at h
      rcases h with rfl | rfl | h
      · rfl
      · rfl
      · rw [ih h]
        rfl
    | _ =>
      simp only [View.trace, List.mem_cons] at h
      rcases h with rfl | h
      · rfl
      · rw [ih h]
        simp only [View.step]
        try split
        all_goals rfl

/-- A crash at world `w'`, then opens in the next runs with configuration `cfg`: every crash
state `d` has a view `b` of `bs` that explains it. `d` reopens to the synced entries or the
entries of `b`, or holds the exception `T b`, and every cut of `d` does too, or holds the
exception `T' b` (`CommitCrash`). When `d` reopens to `m`, the open of the next run returns,
if Ok, a handle whose entries and synced entries are `m`, and if it crashes, it leaves disks
whose cuts `b` explains again (`open_settled` takes it from there). -/
def CrashThenOpen (sp : Safety ops) (ctx : E) (cfg : Config C) (bs : List (View K V C))
    (T T' : View K V C → Disk → Prop) (w' : World) : Prop :=
  ∀ d, crashStates w' d → ∃ b ∈ bs, CommitCrash sp.Opens sp.load sp.Cut b (T b) (T' b) d ∧
    ∀ m, Reopens sp.Opens sp.load cfg m d → ∀ tape : Nat → Nat,
      wpv (SafeAt (Settled sp.Cut cfg (SyncCrash sp.Opens sp.load b (T' b))))
        (call (ops.init ctx cfg))
        { ok := fun r w'' => ∀ s, r = .Ok s → sp.Rep ⟨cfg, m, m, sp.roomOf cfg d⟩ s w'',
          crash := SafeAt (Settled sp.Cut cfg (SyncCrash sp.Opens sp.load b (T' b))) }
        (reboot d tape)

/--
The end-to-end statement over public calls: run a script of `get`, `put`, `remove` and `sync`
from a handle, crash at any point, open the store in the next run.

Premises: `Rep a s w` (as `init_spec` or `reopen` give), and the scope of the script
(`ScriptOk`).
- Ok: the handle stands for the view at the end of the script.
- Err (a sync failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- In every world the run passes through, every crash state `d` has a view `b` of the script's
  trace that explains it: `d` reopens to the synced entries or the entries of `b`, or holds the
  torn image of a commit from `b` whose checksum verifies (`TornOf`). Every cut of `d` does
  too, or holds a prefix of such a torn image (`TornCutOf`). When `d` reopens to `m`, the open
  of the next run returns, if Ok, a handle whose entries and synced entries are `m`, and if it
  fails or dies, it leaves disks whose cuts `b` explains again.
-/
theorem script_then_open (sp : Safety ops) (ctx : E) {a : View K V C} {s : S} {w : World}
    (h : sp.Rep a s w) (p : List (Call K V)) (hp : ScriptOk sp.Fits a p) :
    wpv (sp.CrashThenOpen ctx a.cfg (a.trace p) sp.TornOf sp.TornCutOf) (ops.runScript p s)
      (sp.scriptPost a p) w := by
  refine ⟨(sp.script h p hp).1, (sp.script h p hp).2.mono ?_⟩
  intro w' ⟨b, hb, ht, hc⟩ d hd
  have hcfg := View.cfg_of_mem_trace hb
  refine ⟨b, hb, hc d hd, fun m hm tape => ?_⟩
  have hq := (hc d hd).2
  rw [hcfg] at hq
  exact sp.open_settled ctx a.cfg ht hd hm hq tape

end Safety

/--
Every set of operations meets `Safety`: the instance whose `Rep` no handle meets and whose
`Opens` no disk meets. Each clause takes a handle, or a world all of whose crash states reopen,
and every world has a crash state. So `Safety` says nothing of a store until `Rep` is tied to a
run of `Metadata::init` (`Created`).
-/
def Safety.vacuous (ops : PubOps S E K V C) (v : V) : Safety ops where
  Rep _ _ _ := False
  load _ _ _ := none
  Opens _ _ := False
  roomOf _ _ := 0
  Fits _ := True
  Torn _ _ _ := False
  TornCut _ _ _ := False
  Cut _ _ _ := True
  Started _ _ _ _ := False
  rep_safe _ _ _ h := h.elim
  torn_crc _ _ _ _ h := h.elim
  cut_refl _ _ := trivial
  cut_trans _ _ _ _ _ _ := trivial
  init_spec _ _ w _ _ _ hs := (hs _ (crashStates_nonempty w).choose_spec).elim
  get_spec _ _ _ _ h := h.elim
  put_spec _ _ _ _ _ h := h.elim
  remove_spec _ _ _ _ h := h.elim
  sync_spec _ _ _ h := h.elim
  reboot_spec _ _ _ _ _ _ h := h.elim
  dflt := v
  clear_spec _ _ _ h := h.elim
  get_mut_spec _ _ _ _ h := h.elim
  put_sync_spec _ _ _ _ _ h := h.elim
  upsert_spec _ _ _ _ _ _ h := h.elim
  upsert_sync_spec _ _ _ _ _ _ h := h.elim
  keys_spec _ _ _ h := h.elim
  retain_spec _ _ _ _ _ _ h := h.elim
  destroy_spec _ _ _ h := h.elim
  start_sync_spec _ _ _ h := h.elim
  started_safe _ _ _ _ h := h.elim
  await_spec _ _ _ _ h := h.elim
  sync_started_spec _ _ _ _ h := h.elim

/-! ## Starting a sync and awaiting its handle -/

/-- `start_sync`, then the await of the handle it returns, as a caller writes them:
`let (s, h) = s.start_sync().await?`, then `h.await.map_err(Error::Runtime)?`. The store
comes back when both return Ok. -/
def startAwait (ops : PubOps S E K V C) (s : S) : M (core.result.Result S MError) :=
  call (ops.start_sync s) >>= fun r =>
    match r with
    | .Ok x => commonware_runtime.utils.handle.Handle.await x.2 >>= fun r' =>
      pure (match r' with
        | .Ok _ => .Ok x.1
        | .Err e => .Err (.Runtime e))
    | .Err e => pure (.Err e)

/-- What a run leaves that never panics and never diverges. -/
def noPanicDiv {T : Type} : Post T where
  ok _ _ := True
  panic := False
  crash _ := True
  div := False

/-- `start_sync`, then the await of its handle, never panics and never diverges, from a handle
whose entries fit a commit, with room: `start_sync_spec`, then `await_spec` at what it
returns. -/
theorem Safety.startAwait_safe {ops : PubOps S E K V C} (sp : Safety ops) {a : View K V C}
    {s : S} {w : World} (h : sp.Rep a s w) (hf : sp.Fits a.map) (hr : 0 < a.room) :
    wp (startAwait ops s) noPanicDiv w := by
  unfold startAwait
  rw [wp_bind]
  refine wp_mono (sp.start_sync_spec a s w h hf hr).1 ?_ id (fun _ _ => trivial) id
  intro r w' hr'
  cases r with
  | Ok x =>
    show wp (commonware_runtime.utils.handle.Handle.await x.2 >>= _) _ w'
    rw [wp_bind]
    refine wp_mono (sp.await_spec a x.1 x.2 w' hr') ?_ id (fun _ _ => trivial) id
    intro r' w'' _
    show wp (pure _) _ w''
    rw [wp_pure]
    trivial
  | Err e =>
    show wp (pure _) _ w'
    rw [wp_pure]
    trivial

/-! ## A healthy machine -/

section health

variable (Rep : View K V C → S → World → Prop)

/-- What a call can leave on a run of health `H`: an error, a crash or divergence only where
`H` fails. The machine kills no process on a healthy run (`M.Healthy`), so a crash there is
an abort of the code itself. The clause of the call states the rest. -/
def okPost {T : Type} (H : Prop) : Post (core.result.Result T MError) where
  ok r _ := H → ∃ t, r = .Ok t
  panic := True
  crash _ := ¬ H
  div := ¬ H

/-- What `init` with configuration `cfg` can leave in a new run on a storage that holds no
blob, on a run of health `H`. Ok: a handle of a store with no entry, staged or synced, and
room for 2^64 - 2 commits. Err, crash and divergence: only where `H` fails. Never a panic. -/
def initEmptyPost (cfg : Config C) (H : Prop) : Post (core.result.Result S MError) where
  ok r w' :=
    match r with
    | .Ok s => ∃ a : View K V C, a.cfg = cfg ∧ a.map = (fun _ => none) ∧
        a.synced = (fun _ => none) ∧ 2 ^ 64 - 2 ≤ a.room ∧ Rep a s w'
    | .Err _ => ¬ H
  panic := False
  crash _ := ¬ H
  div := ¬ H

end health

/--
`Safety`, and the anchor: `Metadata::init` on a storage with no blob returns, on a healthy
run, a handle of a store with no entry. So `Rep` holds of the handle a run of the generated
`init` returns, and of what the clauses make of it.

- `rep_tape`: a handle stands for its view whatever the oracle answers from now on, so a run
  from a handle can be taken on a healthy oracle (`M.healthy_exists`).
- `fresh_run`: some configuration names a partition the storage accepts.
- `fits_one`: a store of one entry fits a commit.
-/
structure Created (ops : PubOps S E K V C) extends Safety ops where
  /-- A handle stands for its view whatever the oracle answers from now on. -/
  rep_tape : ∀ a s w τ, Rep a s w → Rep a s (w.withTape τ)
  /-- A context, and a configuration whose partition name the storage accepts: valid characters
  and at most 255 bytes. -/
  fresh_run : ∃ (_ : E) (cfg : Config C),
    validPartition cfg.partition = true ∧ cfg.partition.utf8ByteSize ≤ 255
  /-- A store of one entry fits one commit. -/
  fits_one : ∀ k v, Fits (setKey (fun _ => none) k (some v))
  /-- `Metadata::init` in a new run on a storage with no blob: "Initialize a new `Metadata`
  instance". On a healthy run Ok, with a handle of a store with no entry. Premise: a partition
  name the storage accepts: "A partition name can have at most 255 bytes" (`Storage`). -/
  init_empty : ∀ ctx cfg τ, validPartition cfg.partition = true →
    cfg.partition.utf8ByteSize ≤ 255 →
    wp (call (ops.init ctx cfg))
      (initEmptyPost Rep cfg (M.Healthy (call (ops.init ctx cfg)) (reboot .empty τ)))
      (reboot .empty τ)

/--
What a caller of a store with operations `ops` may rely on: `Created`, and what a healthy
machine adds. On a run that is healthy (`M.Healthy`), `init` of a disk that reopens and whose
blobs have the default version (`DefaultVersions`), `sync`, `put_sync`, `upsert_sync` and
`destroy` return Ok, and so do `start_sync` and the await of its handle, and none of them
crashes or diverges. And no call makes a blob of another version:
`init`, `sync`, `put_sync` and `upsert_sync` keep blobs of the default version in every world
they pass through, so every disk the store itself writes has them (`Spec.versions_of_written`).
-/
structure Spec (ops : PubOps S E K V C) extends Created ops where
  /-- `Metadata::init` in a new run on a crash state that reopens and whose blobs have the
  default version: on a healthy run Ok. -/
  init_ok : ∀ ctx cfg (w : World) d τ, Tame w → crashStates w d → Opens cfg d →
    DefaultVersions cfg.partition d → validPartition cfg.partition = true →
    cfg.partition.utf8ByteSize ≤ 255 →
    wp (call (ops.init ctx cfg)) (okPost (M.Healthy (call (ops.init ctx cfg)) (reboot d τ)))
      (reboot d τ)
  /-- `Metadata::sync` on a healthy machine: Ok. -/
  sync_ok : ∀ a s w, Rep a s w → Fits a.map → 0 < a.room →
    wp (call (ops.sync s)) (okPost (M.Healthy (call (ops.sync s)) w)) w
  /-- `Metadata::put_sync` on a healthy machine: Ok. -/
  put_sync_ok : ∀ a s w k v, Rep a s w → Fits (setKey a.map k (some v)) → 0 < a.room →
    wp (call (ops.put_sync s k v)) (okPost (M.Healthy (call (ops.put_sync s k v)) w)) w
  /-- `Metadata::upsert_sync` on a healthy machine: Ok, for a closure with any drop `d`. -/
  upsert_sync_ok : ∀ a s w k (g : V → V) (d : M Unit), Rep a s w →
    Fits (setKey a.map k (some (g ((a.map k).getD dflt)))) → 0 < a.room →
    wp (call (ops.upsert_sync s k ⟨fun x => pure ((), g x), d⟩))
      (okPost (M.Healthy (call (ops.upsert_sync s k ⟨fun x => pure ((), g x), d⟩)) w)) w
  /-- `Metadata::start_sync`, then the await of the handle it returns, on a healthy machine:
  both Ok. "Atomically begin committing the current state of [Metadata], returning a completion
  handle", and "Awaiting the returned [Handle] provides the same guarantee as [Self::sync]". -/
  start_sync_ok : ∀ a s w, Rep a s w → Fits a.map → 0 < a.room →
    wp (startAwait ops s) (okPost (M.Healthy (startAwait ops s) w)) w
  /-- `Metadata::destroy` on a healthy machine, for a partition name the storage accepts: Ok. -/
  destroy_ok : ∀ a s w, Rep a s w → validPartition a.cfg.partition = true →
    a.cfg.partition.utf8ByteSize ≤ 255 →
    wp (call (ops.destroy s)) (okPost (M.Healthy (call (ops.destroy s)) w)) w
  /-- `Metadata::init` in a new run on a storage with no blob makes no blob of another version:
  every world the run passes through, on every run, holds blobs of the default version only. -/
  init_empty_versions : ∀ ctx cfg τ, (call (ops.init ctx cfg)).Always
    (SafeAt (DefaultVersions cfg.partition)) (reboot .empty τ)
  /-- `Metadata::init` on an idle world whose crash states reopen and hold blobs of the default
  version keeps them in every world it passes through. It opens with `Storage::open`:
  "[`Storage::open_versioned`] with [`DEFAULT_BLOB_VERSION`] as the only value in the versions
  range". -/
  init_versions : ∀ ctx cfg (w : World), w.pending = [] → w.Fresh → w.disk.WellFormed →
    CrashSafe (Opens cfg) w → SafeAt (DefaultVersions cfg.partition) w →
    (call (ops.init ctx cfg)).Always (SafeAt (DefaultVersions cfg.partition)) w
  /-- `Metadata::sync` keeps blobs of the default version, in every partition. -/
  sync_versions : ∀ a s w part, Rep a s w → Fits a.map → 0 < a.room →
    SafeAt (DefaultVersions part) w →
    (call (ops.sync s)).Always (SafeAt (DefaultVersions part)) w
  /-- `Metadata::put_sync` keeps blobs of the default version, in every partition. -/
  put_sync_versions : ∀ a s w k v part, Rep a s w → Fits (setKey a.map k (some v)) →
    0 < a.room → SafeAt (DefaultVersions part) w →
    (call (ops.put_sync s k v)).Always (SafeAt (DefaultVersions part)) w
  /-- `Metadata::upsert_sync` keeps blobs of the default version, in every partition, for a
  closure with any drop `d`. -/
  upsert_sync_versions : ∀ a s w k (g : V → V) (d : M Unit) part, Rep a s w →
    Fits (setKey a.map k (some (g ((a.map k).getD dflt)))) → 0 < a.room →
    SafeAt (DefaultVersions part) w →
    (call (ops.upsert_sync s k ⟨fun x => pure ((), g x), d⟩)).Always
      (SafeAt (DefaultVersions part)) w

/--
`Created`, and the exceptions of each commit bounded by the storage model in the world they are
in. In every world that `sync`, `put_sync`, `upsert_sync` or `start_sync` passes through, also
on a run that never returns, every cut of every crash state, the crash state among them,
reopens to the synced entries or to the entries of the commit, or holds a copy that passes the
check of a reopen and is a prefix of a copy that the crash state holds torn in that world
(`PinV`). No field reads `Torn` or `TornCut`, so the bound is the same for every instance.
Its least exceptions: a crash part way through the write of a new copy, whose landed bytes
happen to end in the CRC-32C of the bytes before them, and an open's reset of such a torn copy
stopped where the bytes left end in the CRC-32C of the bytes before them (checksum
coincidences, out of scope by the owner's rule). The bound also admits crash states that need no
coincidence: `TornAt` counts some whole outcomes as torn, and the copy may be either blob
(`Proofs/JournalTornScope.lean`).
-/
structure Pinned (ops : PubOps S E K V C) extends Created ops where
  /-- `Metadata::sync`: in every world the call passes through, every cut of every crash state
  reopens to the synced entries or to the entries of the handle, or holds a prefix that passes
  the check of a copy that the crash state holds torn. -/
  sync_pin : ∀ a s w, Rep a s w → Fits a.map → 0 < a.room →
    (call (ops.sync s)).Always (PinV Opens load Cut a.cfg [a]) w
  /-- `Metadata::put_sync`, as `sync_pin` with the entries after the put. -/
  put_sync_pin : ∀ a s w k v, Rep a s w → Fits (setKey a.map k (some v)) → 0 < a.room →
    (call (ops.put_sync s k v)).Always (PinV Opens load Cut a.cfg [a.step (.put k v)]) w
  /-- `Metadata::upsert_sync`, as `sync_pin` with the entries after the update, for a
  closure that stores `g x` for the value `x` it is given, with any drop `d`. -/
  upsert_sync_pin : ∀ a s w k (g : V → V) (d : M Unit), Rep a s w →
    Fits (setKey a.map k (some (g ((a.map k).getD dflt)))) → 0 < a.room →
    (call (ops.upsert_sync s k ⟨fun x => pure ((), g x), d⟩)).Always
      (PinV Opens load Cut a.cfg [a.step (.put k (g ((a.map k).getD dflt)))]) w
  /-- `Metadata::start_sync`, as `sync_pin`, in the worlds the call passes through. -/
  start_sync_pin : ∀ a s w, Rep a s w → Fits a.map → 0 < a.room →
    (call (ops.start_sync s)).Always (PinV Opens load Cut a.cfg [a]) w

namespace Pinned

variable {ops : PubOps S E K V C}

omit [DecidableEq K] in
/-- A pin of the views `bs` is one of every list that holds them. -/
theorem pinV_mono {Opens : Config C → Disk → Prop} {load : Config C → Disk → Entries K V}
    {Cut : Config C → Disk → Disk → Prop} {cfg : Config C} {bs bs' : List (View K V C)}
    {v : World} (h : PinV Opens load Cut cfg bs v) (hs : ∀ b ∈ bs, b ∈ bs') :
    PinV Opens load Cut cfg bs' v :=
  fun d hd d' hd' => (h d hd d' hd').imp_left fun ⟨b, hb, hr⟩ => ⟨b, hs b hb, hr⟩

/-- A pin of the trace after a call is one of the trace of the script from before it. -/
theorem pinV_step {Opens : Config C → Disk → Prop} {load : Config C → Disk → Entries K V}
    {Cut : Config C → Disk → Disk → Prop} {a : View K V C} {c : Call K V}
    {p : List (Call K V)} {v : World}
    (h : PinV Opens load Cut (a.step c).cfg ((a.step c).trace p) v) :
    PinV Opens load Cut a.cfg (a.trace (c :: p)) v := by
  have hcfg : (a.step c).cfg = a.cfg :=
    Safety.View.cfg_of_mem_trace (View.mem_trace_step (View.mem_trace_self (a.step c) p))
  rw [hcfg] at h
  exact pinV_mono h fun _ hb => View.mem_trace_step hb

/-- The world of a handle meets the pin of every list that holds its view: every cut of every
crash state reopens to the synced entries. -/
theorem pinV_of_rep (sp : Pinned ops) {a : View K V C} {s : S} {w : World} (h : sp.Rep a s w)
    {bs : List (View K V C)} (hb : a ∈ bs) : PinV sp.Opens sp.load sp.Cut a.cfg bs w := by
  obtain ⟨-, hc⟩ := sp.rep_safe a s w h
  exact fun d hd d' hd' => .inl ⟨a, hb, .inl (hc d hd d' hd')⟩

/--
A script of public calls run from a handle, with the exception of each commit bounded: in every
world the run passes through, also on a run that never returns, every cut of every crash state
(the crash state among them) reopens to the synced entries or to the entries of a view of the
script's trace, or holds a copy that passes the check of a reopen and is a prefix of a copy that
the crash state holds torn in that world (`PinV`).

Premises: as `Safety.script`.
- Ok: the handle stands for the view at the end of the script.
- Err (a sync failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- crash: the pin, in every world the run passes through.
-/
theorem script_pinned (sp : Pinned ops) {a : View K V C} {s : S} {w : World} (h : sp.Rep a s w)
    (p : List (Call K V)) (hp : ScriptOk sp.Fits a p) :
    wpv (PinV sp.Opens sp.load sp.Cut a.cfg (a.trace p)) (ops.runScript p s)
      (sp.scriptPost a p) w := by
  induction p generalizing a s w with
  | nil =>
    simp only [PubOps.runScript, wpv_pure]
    exact ⟨h, sp.pinV_of_rep h (View.mem_trace_self a [])⟩
  | cons c p ih =>
    have hpost : ∀ (c : Call K V) r w', (sp.scriptPost (a.step c) p).ok r w' →
        (sp.scriptPost a (c :: p)).ok r w' := by
      intro c r w' hr
      cases r with
      | Ok s' => exact hr
      | Err e => exact sp.scriptCrash_of_step hr
    have hcrash : ∀ (c : Call K V) w', (sp.scriptPost (a.step c) p).crash w' →
        (sp.scriptPost a (c :: p)).crash w' := fun _ _ h => sp.scriptCrash_of_step h
    have hV0 := sp.pinV_of_rep h (View.mem_trace_self a (c :: p))
    cases c with
    | get k =>
      simp only [PubOps.runScript]
      rw [sp.get_spec a s w k h, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      exact ⟨wpv_mono (ih (a := a.step (.get k)) h hp) (hpost _) id (hcrash _) id
        fun _ h => pinV_step h, hV0⟩
    | put k v =>
      obtain ⟨s', he, hs'⟩ := sp.put_spec a s w k v h
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      exact ⟨wpv_mono (ih (a := a.step (.put k v)) hs' hp) (hpost _) id (hcrash _) id
        fun _ h => pinV_step h, hV0⟩
    | remove k =>
      obtain ⟨s', he, hs'⟩ := sp.remove_spec a s w k h
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      exact ⟨wpv_mono (ih (a := a.step (.remove k)) hs' hp) (hpost _) id (hcrash _) id
        fun _ h => pinV_step h, hV0⟩
    | sync =>
      obtain ⟨hfit, hroom, hp'⟩ := hp
      have hs := wpv_withV (V := PinV sp.Opens sp.load sp.Cut a.cfg [a])
        ⟨(sp.sync_spec a s w h hfit hroom).1, sp.sync_pin a s w h hfit hroom⟩
      have hV : ∀ v, PinV sp.Opens sp.load sp.Cut a.cfg [a] v →
          PinV sp.Opens sp.load sp.Cut a.cfg (a.trace (.sync :: p)) v := fun _ hv =>
        pinV_mono hv fun b hb => by
          rw [List.mem_singleton.mp hb]
          exact View.mem_trace_self a _
      have hC : ∀ w', SafeAt (CommitCrash sp.Opens sp.load sp.Cut a (sp.Torn s w)
          (sp.TornCut s w)) w' → sp.ScriptCrash a (.sync :: p) w' := by
        intro w' ⟨ht, hc⟩
        refine ⟨a, View.mem_trace_self a _, ht, fun d hd => ?_⟩
        obtain ⟨h1, h2⟩ := hc d hd
        exact ⟨h1.imp_right (Or.imp_right fun h1 => ⟨s, w, h, h1⟩),
          fun d' hd' => (h2 d' hd').imp_right (Or.imp_right fun h1 => ⟨s, w, h, h1⟩)⟩
      simp only [PubOps.runScript]
      refine wpv_bind_of (wpv_mono hs (fun _ _ h => h) id (fun _ h => h) id hV) ?_ id
        (fun w' h => hC w' h.1) id
      intro r w' hr
      cases r with
      | Ok s' =>
        exact wpv_mono (ih (a := a.step .sync) hr.1 hp') (hpost _) id (hcrash _) id
          fun _ h => pinV_step h
      | Err e =>
        simp only [wpv_pure]
        exact ⟨hC w' hr.1.1, hV w' hr.2⟩
    | clear =>
      obtain ⟨s', he, hs'⟩ := sp.clear_spec a s w h
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      exact ⟨wpv_mono (ih (a := a.step .clear) hs' hp) (hpost _) id (hcrash _) id
        fun _ h => pinV_step h, hV0⟩
    | retain f =>
      obtain ⟨hk, hp'⟩ := hp
      obtain ⟨s', he, hs'⟩ := sp.retain_spec a s w Unit () f h hk
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      exact ⟨wpv_mono (ih (a := a.step (.retain f)) hs' hp') (hpost _) id (hcrash _) id
        fun _ h => pinV_step h, hV0⟩
    | keys =>
      obtain ⟨l, he, -⟩ := sp.keys_spec a s w h
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      exact ⟨wpv_mono (ih (a := a.step .keys) h hp) (hpost _) id (hcrash _) id
        fun _ h => pinV_step h, hV0⟩
    | getMut k g =>
      obtain ⟨wb, s', he, hs', hwb⟩ := sp.get_mut_spec a s w k h
      simp only [PubOps.runScript]
      rw [he, wpv_bind]
      simp only [wpv_pure, Post.bindV_ok]
      refine ⟨?_, hV0⟩
      cases hk : a.map k with
      | none =>
        have hstep : a.step (.getMut k g) = a := by simp [View.step, hk]
        have hs2 : sp.Rep (a.step (.getMut k g)) s' w := by rw [hstep]; exact hs'
        exact wpv_mono (ih hs2 hp) (hpost _) id (hcrash _) id fun _ h => pinV_step h
      | some x =>
        obtain ⟨s'', hw, hs''⟩ := hwb x (g x) hk
        have hstep : a.step (.getMut k g) = a.step (.put k (g x)) := by simp [View.step, hk]
        have hs2 : sp.Rep (a.step (.getMut k g)) s'' w := by rw [hstep]; exact hs''
        simp only [hw, wpv_bind, wpv_pure, Post.bindV_ok]
        exact ⟨wpv_mono (ih hs2 hp) (hpost _) id (hcrash _) id fun _ h => pinV_step h, hV0⟩
    | putSync k v =>
      obtain ⟨hfit, hroom, hp'⟩ := hp
      have hs := wpv_withV (V := PinV sp.Opens sp.load sp.Cut a.cfg [a.step (.put k v)])
        ⟨(sp.put_sync_spec a s w k v h hfit hroom).1, sp.put_sync_pin a s w k v h hfit hroom⟩
      have hmem : a.step (.put k v) ∈ a.trace (.putSync k v :: p) := by simp [View.trace]
      have hV : ∀ v', PinV sp.Opens sp.load sp.Cut a.cfg [a.step (.put k v)] v' →
          PinV sp.Opens sp.load sp.Cut a.cfg (a.trace (.putSync k v :: p)) v' := fun _ hv =>
        pinV_mono hv fun b hb => by
          rw [List.mem_singleton.mp hb]
          exact hmem
      have hC : ∀ w', SafeAt (CommitCrash sp.Opens sp.load sp.Cut (a.step (.put k v))
          (TornAfter sp.Rep sp.Torn (a.step (.put k v)))
          (TornAfter sp.Rep sp.TornCut (a.step (.put k v)))) w' →
          sp.ScriptCrash a (.putSync k v :: p) w' := fun _ hw => ⟨_, hmem, hw⟩
      simp only [PubOps.runScript]
      refine wpv_bind_of (wpv_mono hs (fun _ _ h => h) id (fun _ h => h) id hV) ?_ id
        (fun w' h => hC w' h.1) id
      intro r w' hr
      cases r with
      | Ok s' =>
        exact wpv_mono (ih (a := a.step (.putSync k v)) hr.1 hp') (hpost _) id (hcrash _) id
          fun _ h => pinV_step h
      | Err e =>
        simp only [wpv_pure]
        exact ⟨hC w' hr.1.1, hV w' hr.2⟩

/--
`Safety.script_then_open` with the exception of each commit bounded (`script_pinned`): run a
script from a handle, crash at any point, open the store in the next run.

Premises: as `Safety.script_then_open`.
- Ok: the handle stands for the view at the end of the script.
- Err (a sync failed): every crash state is a crash state of a point of the script.
- panic, divergence: never.
- In every world the run passes through: `CrashThenOpen` as in `Safety.script_then_open`, and
  every cut of every crash state, which covers every disk that opens of it in later runs leave
  when they crash, reopens to the synced entries or to the entries of a view of the trace, or
  holds a copy that passes the check of a reopen and is a prefix of a copy that the crash state
  holds torn in that world (`PinV`).
-/
theorem script_then_open_pinned (sp : Pinned ops) (ctx : E) {a : View K V C} {s : S} {w : World}
    (h : sp.Rep a s w) (p : List (Call K V)) (hp : ScriptOk sp.Fits a p) :
    wpv (fun v => sp.CrashThenOpen ctx a.cfg (a.trace p) sp.TornOf sp.TornCutOf v ∧
        PinV sp.Opens sp.load sp.Cut a.cfg (a.trace p) v)
      (ops.runScript p s) (sp.scriptPost a p) w :=
  ⟨(sp.script_pinned h p hp).1,
    (sp.script_then_open ctx h p hp).2.and (sp.script_pinned h p hp).2⟩

/-- The configuration of a view stays through a script. -/
theorem View.final_cfg (a : View K V C) (p : List (Call K V)) : (a.final p).cfg = a.cfg := by
  induction p generalizing a with
  | nil => rfl
  | cons c p ih =>
    simp only [View.final]
    rw [ih]
    exact Safety.View.cfg_of_mem_trace (View.mem_trace_step (View.mem_trace_self (a.step c) p))

/-- The scope of a script made of a prefix and a rest: the scope of the prefix, and the scope
of the rest from the view at the end of the prefix. -/
theorem scriptOk_append (Fits : Entries K V → Prop) (a : View K V C) (q r : List (Call K V)) :
    ScriptOk Fits a (q ++ r) ↔ ScriptOk Fits a q ∧ ScriptOk Fits (a.final q) r := by
  induction q generalizing a with
  | nil => simp [ScriptOk, View.final]
  | cons c q ih =>
    cases c <;> simp only [List.cons_append, ScriptOk, View.final, ih, and_assoc]

/--
The end-to-end statement at the point it speaks of: once the calls of a prefix `q` of a script
returned Ok, no crash rolls back past it. The handle stands for the view `b` at the end of `q`,
and every cut of every crash state there reopens to the synced entries of `b`. In every world
the next call `c` passes through, every crash state is explained by `b` or by a view of `c`
(`CrashThenOpen`), and every cut of every crash state reopens to the synced entries or the
entries of `b` or of a view of `c`, or holds a copy that passes the check of a reopen and is a
prefix of a copy that the crash state holds torn in that world (`PinV`). So after a `sync` of
`q` returned Ok with entries `E`, every later crash state reopens to `E` or to later entries,
but for a copy that passes the check and is torn in that world, which may need no coincidence
(`Proofs/JournalTornScope.lean`).

Premises: `Rep a s w`, the scope of the script `q ++ [c]`, and the run of `q` from `s` in
`w` returned Ok with the handle `s1` in world `w1`.
- The handle `s1` stands for `b := a.final q`.
- At `w1` every cut of every crash state reopens to `b.synced`, with no exception.
- In every world the call `c` from `s1` passes through: as above.
- Ok, Err, panic, divergence of `c`: as in `Safety.script`.
-/
theorem prefix_then_open (sp : Pinned ops) (ctx : E) {a : View K V C} {s : S} {w : World}
    (h : sp.Rep a s w) (q : List (Call K V)) (c : Call K V)
    (hq : ScriptOk sp.Fits a (q ++ [c])) {s1 : S} {w1 : World}
    (hr : (ops.runScript q s).result w = .ok (.Ok s1) w1) :
    sp.Rep (a.final q) s1 w1 ∧
      SafeAt (Settled sp.Cut a.cfg (Reopens sp.Opens sp.load a.cfg (a.final q).synced)) w1 ∧
      (ops.runScript [c] s1).Always (fun v =>
        sp.CrashThenOpen ctx a.cfg ((a.final q).trace [c]) sp.TornOf sp.TornCutOf v ∧
          PinV sp.Opens sp.load sp.Cut a.cfg ((a.final q).trace [c]) v) w1 := by
  obtain ⟨hq1, hc⟩ := (scriptOk_append sp.Fits a q [c]).mp hq
  have hw := (sp.script h q hq1).1
  unfold wp at hw
  rw [hr] at hw
  have hrep : sp.Rep (a.final q) s1 w1 := hw
  have hcfg : (a.final q).cfg = a.cfg := View.final_cfg a q
  have h1 := sp.rep_safe _ _ _ hrep
  have h2 := (sp.script_then_open_pinned ctx hrep [c] hc).2
  rw [hcfg] at h1 h2
  exact ⟨hrep, h1, h2⟩

end Pinned

namespace Created

variable {ops : PubOps S E K V C}

theorem reboot_withTape (d : Disk) (t τ : Nat → Nat) : (reboot d t).withTape τ = reboot d τ :=
  rfl

/--
Every instance has a handle of a store with no entry: the one `Metadata::init` returns on a
healthy run on a storage with no blob. The run is named, so a statement can apply other facts
about the same run.

Premises: none.
- The run of `init` from `reboot .empty τ` returns Ok with handle `s`, which stands for a view
  of the configuration of the run, with no entry staged or synced and room for 2^64 - 2 commits.
  The storage accepts the partition name of that configuration.
-/
theorem fresh_handle (sp : Created ops) : ∃ (ctx : E) (cfg : Config C) (τ : Nat → Nat) (s : S)
    (w' : World), (call (ops.init ctx cfg)).result (reboot .empty τ) = .ok (.Ok s) w' ∧
    (validPartition cfg.partition = true ∧ cfg.partition.utf8ByteSize ≤ 255) ∧
    ∃ a : View K V C, a.cfg = cfg ∧ a.map = (fun _ => none) ∧ a.synced = (fun _ => none) ∧
      2 ^ 64 - 2 ≤ a.room ∧ sp.Rep a s w' := by
  obtain ⟨ctx, cfg, hv⟩ := sp.fresh_run
  obtain ⟨τ, hh⟩ := M.healthy_exists (call (ops.init ctx cfg)) (reboot .empty fun _ => 0)
  rw [reboot_withTape] at hh
  have h := sp.init_empty ctx cfg τ hv.1 hv.2
  unfold wp at h
  cases hm : (call (ops.init ctx cfg)).result (reboot .empty τ) with
  | ok r w' =>
    rw [hm] at h
    cases r with
    | Ok s => exact ⟨ctx, cfg, τ, s, w', hm, hv, h⟩
    | Err e => exact absurd hh h
  | panic => rw [hm] at h; exact h.elim
  | ub => rw [hm] at h; exact h.elim
  | crash w' => rw [hm] at h; exact absurd hh h
  | div => rw [hm] at h; exact absurd hh h

/--
The premises of the script statements have a witness for every instance: the handle that
`Metadata::init` returns on a healthy run on a storage with no blob stands for a view of no
entry (`fresh_handle`), and from it a script that puts one key and syncs is in scope.

Premises: none.
- The run of `init` from `reboot .empty τ` returns Ok with `s`, which stands for view `a`, and
  the script `[.put k v, .sync]` from `a` is in scope (`ScriptOk`).
-/
theorem script_witness (sp : Created ops) (k : K) (v : V) :
    ∃ (ctx : E) (cfg : Config C) (τ : Nat → Nat) (s : S) (w' : World) (a : View K V C),
      (call (ops.init ctx cfg)).result (reboot .empty τ) = .ok (.Ok s) w' ∧ sp.Rep a s w' ∧
        ScriptOk sp.Fits a [.put k v, .sync] := by
  obtain ⟨ctx, cfg, τ, s, w', hr, -, a, -, hmap, -, hroom, hrep⟩ := sp.fresh_handle
  refine ⟨ctx, cfg, τ, s, w', a, hr, hrep, ?_, ?_, trivial⟩
  · show sp.Fits (setKey a.map k (some v))
    rw [hmap]
    exact sp.fits_one k v
  · show 0 < a.room
    have h2 : 2 ^ 64 - 2 ≤ a.room := hroom
    omega

end Created

/--
`start_sync` and the await of its handle return Ok on a run of every instance: from the handle
that `Metadata::init` returns on a storage with no blob, after a put of `k -> v`, a run of
`start_sync` returns Ok with a store and a handle that stand for the started commit
(`Started`), the await of that handle returns Ok, and every crash state of the world it leaves
reopens to `k -> v` alone. So the premise `Started` of `await_spec` and `sync_started_spec`
holds at a run of every instance. The run is a healthy one (`start_sync_ok`).

Premises: none.
- `start_sync` from `s` in `w` returns Ok with `(s', h)`, and `Started a s' h w'`.
- The await of `h` from `w'` returns Ok in `w''`, where `s'` stands for the view after a sync,
  and every cut of every crash state reopens to `k -> v` alone.
-/
theorem Spec.start_await_witness {ops : PubOps S E K V C} (sp : Spec ops) (k : K) (v : V) :
    ∃ (s s' : S) (h : commonware_runtime.utils.handle.Handle Unit) (w w' w'' : World)
      (a : View K V C), sp.Rep a s w ∧ a.map = setKey (fun _ => none) k (some v) ∧
      (call (ops.start_sync s)).result w = .ok (.Ok (s', h)) w' ∧ sp.Started a s' h w' ∧
      (commonware_runtime.utils.handle.Handle.await h).result w' = .ok (.Ok ()) w'' ∧
      sp.Rep (a.step .sync) s' w'' ∧
      SafeAt (Settled sp.Cut a.cfg (Reopens sp.Opens sp.load a.cfg a.map)) w'' := by
  obtain ⟨-, -, -, s0, w0, -, -, a0, -, hmap, -, hroom, hrep⟩ := sp.fresh_handle
  obtain ⟨s, -, h1⟩ := sp.put_spec a0 s0 w0 k v hrep
  have hf : sp.Fits (a0.step (.put k v)).map := by
    show sp.Fits (setKey a0.map k (some v))
    rw [hmap]
    exact sp.fits_one k v
  have hr : 0 < (a0.step (.put k v)).room := by simp only [View.step]; omega
  have hmap' : (a0.step (.put k v)).map = setKey (fun _ => none) k (some v) := by
    show setKey a0.map k (some v) = _
    rw [hmap]
  obtain ⟨τ, hh⟩ := M.healthy_exists (startAwait ops s) w0
  have h2 := sp.rep_tape _ s w0 τ h1
  have ho := sp.start_sync_ok _ s _ h2 hf hr
  have hs := sp.toSafety.startAwait_safe h2 hf hr
  have hst := (sp.start_sync_spec _ s _ h2 hf hr).1
  -- The healthy run of the two calls returns Ok: no panic, no divergence, no error, no crash.
  have hA : ∃ s'' w''', (startAwait ops s).result (w0.withTape τ) = .ok (.Ok s'') w''' := by
    unfold wp at ho hs
    cases hres : (startAwait ops s).result (w0.withTape τ) with
    | ok r w' =>
      rw [hres] at ho
      obtain ⟨t, rfl⟩ := ho hh
      exact ⟨t, w', rfl⟩
    | panic => rw [hres] at hs; exact hs.elim
    | ub => rw [hres] at hs; exact hs.elim
    | crash w' => rw [hres] at ho; exact absurd hh ho
    | div => rw [hres] at ho; exact absurd hh ho
  -- So `start_sync` returned Ok, and so did the await of its handle.
  obtain ⟨s'', w''', hA⟩ := hA
  unfold startAwait at hA
  rw [M.result_bind] at hA
  unfold wp at hst
  cases hc : (call (ops.start_sync s)).result (w0.withTape τ) with
  | ok r w' =>
    rw [hc] at hA hst
    cases r with
    | Ok x =>
      simp only at hA
      rw [M.result_bind] at hA
      have has := sp.await_spec _ x.1 x.2 w' hst
      unfold wp at has
      cases ha : (commonware_runtime.utils.handle.Handle.await x.2).result w' with
      | ok r' w'' =>
        rw [ha] at hA has
        cases r' with
        | Ok u =>
          have hrep2 : sp.Rep ((a0.step (.put k v)).step .sync) x.1 w'' := has
          refine ⟨s, x.1, x.2, w0.withTape τ, w', w'', a0.step (.put k v), h2, hmap', hc, hst,
            ha, hrep2, sp.rep_safe _ _ _ hrep2⟩
        | Err e => simp [M.result_pure] at hA
      | panic => rw [ha] at hA; cases hA
      | ub => rw [ha] at hA; cases hA
      | crash _ => rw [ha] at hA; cases hA
      | div => rw [ha] at hA; cases hA
    | Err e => simp [M.result_pure] at hA
  | panic => rw [hc] at hA; cases hA
  | ub => rw [hc] at hA; cases hA
  | crash _ => rw [hc] at hA; cases hA
  | div => rw [hc] at hA; cases hA

/-! ## Blob versions after a crash -/

/-- A crash of a disk whose blobs are all settled and not tentative keeps the name of each blob
or drops it, and keeps its version: blobs of the default version stay so. -/
theorem defaultVersions_crash_settled {part : String} {D : Disk}
    (hs : ∀ i (hi : i < D.files.length), D.files[i].link = .settled ∧
      D.files[i].tentative = false)
    (h : DefaultVersions part D) (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) :
    DefaultVersions part (D.crash cuts pick bare parts) := by
  intro n hn f' hf' hname
  obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp hf'
  have hi' : i < D.files.length := by simpa [Disk.crash] using hi
  obtain ⟨hl, ht⟩ := hs i hi'
  have he : (D.crash cuts pick bare parts).files[i] = (D.files[i]).crash (cuts i) := by
    simp [Disk.crash, List.getElem_mapIdx, File.resolve, hl, ht]
  rw [he] at hname ⊢
  have hm : D.files[i] ∈ D.files := List.getElem_mem hi'
  cases hn' : D.files[i].name with
  | none => simp [File.crash, hn', File.tombstone] at hname
  | some m =>
    simp only [File.crash, hn', Option.some.injEq] at hname ⊢
    subst hname
    exact h n hn (D.files[i]) hm hn'

/-- A crash state of a new run on a crash state with blobs of the default version holds them
too: a crash state holds settled blobs only, which a crash keeps or drops with their version. -/
theorem defaultVersions_reboot {part : String} {w0 : World} {d d' : Disk} {τ : Nat → Nat}
    (hc : crashStates w0 d) (h : DefaultVersions part d) (hd' : crashStates (reboot d τ) d') :
    DefaultVersions part d' := by
  have h2 : d.reboot.crashed d' := (Glue.crashStates_idle rfl d').mp hd'
  obtain ⟨order, choices, cuts0, pick0, bare0, parts0, -, rfl⟩ := hc
  rw [reboot_crash] at h2
  obtain ⟨cuts, pick, bare, parts, rfl⟩ := h2
  refine defaultVersions_crash_settled (fun i hi => ?_) h cuts pick bare parts
  obtain ⟨-, hl, ht, -, -⟩ := crash_file_shape cuts0 pick0 bare0 parts0
    (List.getElem?_eq_getElem hi)
  exact ⟨hl, ht⟩

namespace Spec

variable {ops : PubOps S E K V C}

/--
A sync from every handle runs: on a healthy oracle it returns Ok with a handle of the synced
view. The run is named.

Premises: `Rep a s w`, the entries fit one commit, room for it.
- Some oracle `τ` from `w` on makes `sync` return Ok with `s'`, which stands for `a.step .sync`.
-/
theorem sync_runs (sp : Spec ops) {a : View K V C} {s : S} {w : World} (h : sp.Rep a s w)
    (hf : sp.Fits a.map) (hr : 0 < a.room) : ∃ (τ : Nat → Nat) (s' : S) (w' : World),
      (call (ops.sync s)).result (w.withTape τ) = .ok (.Ok s') w' ∧
      sp.Rep (a.step .sync) s' w' := by
  obtain ⟨τ, hh⟩ := M.healthy_exists (call (ops.sync s)) w
  have h1 := sp.rep_tape a s w τ h
  have hs := (sp.sync_spec a s (w.withTape τ) h1 hf hr).1
  have ho := sp.sync_ok a s (w.withTape τ) h1 hf hr
  unfold wp at hs ho
  cases hm : (call (ops.sync s)).result (w.withTape τ) with
  | ok r w' =>
    rw [hm] at hs ho
    cases r with
    | Ok s' => exact ⟨τ, s', w', hm, hs⟩
    | Err e => obtain ⟨t, ht⟩ := ho hh; cases ht
  | panic => rw [hm] at hs; exact hs.elim
  | ub => rw [hm] at hs; exact hs.elim
  | crash w' => rw [hm] at ho; exact absurd hh ho
  | div => rw [hm] at hs; exact hs.elim

/--
The open of the next run on a crash state of a handle's world runs: on a healthy oracle
`Metadata::init` returns Ok with a handle whose entries and synced entries are the synced
entries of the view. The run is named.

Premises: `Rep a s w`, `d` a crash state of `w` whose blobs have the default version, a
partition name the storage accepts.
- Some oracle `τ` makes `init` in the new run on `d` return Ok with `s'`, which stands for
  the view of the synced entries of `a`.
-/
theorem reopen_runs (sp : Spec ops) (ctx : E) {a : View K V C} {s : S} {w : World} {d : Disk}
    (h : sp.Rep a s w) (hd : crashStates w d) (hdv : DefaultVersions a.cfg.partition d)
    (hv : validPartition a.cfg.partition = true) (hp : a.cfg.partition.utf8ByteSize ≤ 255) :
    ∃ (τ : Nat → Nat) (s' : S) (w' : World),
      (call (ops.init ctx a.cfg)).result (reboot d τ) = .ok (.Ok s') w' ∧
      sp.Rep ⟨a.cfg, a.synced, a.synced, sp.roomOf a.cfg d⟩ s' w' := by
  obtain ⟨ht, hc⟩ := sp.rep_safe a s w h
  have hm := hc d hd d (sp.cut_refl _ _)
  obtain ⟨τ, hh⟩ := M.healthy_exists (call (ops.init ctx a.cfg)) (reboot d fun _ => 0)
  rw [Created.reboot_withTape] at hh
  have hs := (sp.reopen ctx a.cfg ht hd hm τ).1
  have ho := sp.init_ok ctx a.cfg w d τ ht hd hm.1 hdv hv hp
  unfold wp at hs ho
  cases hr : (call (ops.init ctx a.cfg)).result (reboot d τ) with
  | ok r w' =>
    rw [hr] at hs ho
    cases r with
    | Ok s' => exact ⟨τ, s', w', hr, hs s' rfl⟩
    | Err e => obtain ⟨t, ht'⟩ := ho hh; cases ht'
  | panic => rw [hr] at hs; exact hs.elim
  | ub => rw [hr] at hs; exact hs.elim
  | crash w' => rw [hr] at ho; exact absurd hh ho
  | div => rw [hr] at hs; exact hs.elim

/-! ## Blob versions along runs -/

/--
A script of public calls in scope keeps blobs of the default version in partition `part`: from
a handle whose world holds them in every crash state, every world the run passes through, on
every run, holds them.

Premises: `Rep a s w`, the default versions in every crash state of `w`, the scope of the
script (`ScriptOk`).
- Ok, Err, panic, crash, divergence: in every world the run passes through, on any of these
  outcomes, every crash state holds blobs of the default version only.
-/
theorem always_script (sp : Spec ops) (part : String) {a : View K V C} {s : S} {w : World}
    (h : sp.Rep a s w) (hJ : SafeAt (DefaultVersions part) w) (p : List (Call K V))
    (hp : ScriptOk sp.Fits a p) :
    (ops.runScript p s).Always (SafeAt (DefaultVersions part)) w := by
  induction p generalizing a s w with
  | nil => exact M.always_pure.mpr hJ
  | cons c p ih =>
    cases c with
    | get k =>
      simp only [PubOps.runScript]
      rw [sp.get_spec a s w k h, pure_bind]
      exact ih (a := a.step (.get k)) h hJ hp
    | put k v =>
      obtain ⟨s', he, hs'⟩ := sp.put_spec a s w k v h
      simp only [PubOps.runScript]
      rw [he, pure_bind]
      exact ih (a := a.step (.put k v)) hs' hJ hp
    | remove k =>
      obtain ⟨s', he, hs'⟩ := sp.remove_spec a s w k h
      simp only [PubOps.runScript]
      rw [he, pure_bind]
      exact ih (a := a.step (.remove k)) hs' hJ hp
    | sync =>
      obtain ⟨hfit, hroom, hp'⟩ := hp
      have hA := sp.sync_versions a s w part h hfit hroom hJ
      have hw := (wpv_withV ⟨(sp.sync_spec a s w h hfit hroom).1, hA⟩).1
      simp only [PubOps.runScript]
      refine M.always_bind_of_wp hA hw ?_
      intro r w1 hr
      obtain ⟨hr, hv⟩ := hr
      cases r with
      | Ok s' => exact ih (a := a.step .sync) hr hv hp'
      | Err e => exact M.always_pure.mpr hv
    | clear =>
      obtain ⟨s', he, hs'⟩ := sp.clear_spec a s w h
      simp only [PubOps.runScript]
      rw [he, pure_bind]
      exact ih (a := a.step .clear) hs' hJ hp
    | getMut k g =>
      obtain ⟨wb, s', he, hs', hwb⟩ := sp.get_mut_spec a s w k h
      simp only [PubOps.runScript]
      rw [he, pure_bind]
      cases hk : a.map k with
      | none =>
        have hstep : a.step (.getMut k g) = a := by simp [View.step, hk]
        have hs2 : sp.Rep (a.step (.getMut k g)) s' w := by rw [hstep]; exact hs'
        exact ih hs2 hJ hp
      | some x =>
        obtain ⟨s'', hw, hs''⟩ := hwb x (g x) hk
        have hstep : a.step (.getMut k g) = a.step (.put k (g x)) := by simp [View.step, hk]
        have hs2 : sp.Rep (a.step (.getMut k g)) s'' w := by rw [hstep]; exact hs''
        show ((wb (g x)) >>= fun s' => ops.runScript p s').Always _ w
        rw [hw, pure_bind]
        exact ih hs2 hJ hp
    | putSync k v =>
      obtain ⟨hfit, hroom, hp'⟩ := hp
      have hA := sp.put_sync_versions a s w k v part h hfit hroom hJ
      have hw := (wpv_withV ⟨(sp.put_sync_spec a s w k v h hfit hroom).1, hA⟩).1
      simp only [PubOps.runScript]
      refine M.always_bind_of_wp hA hw ?_
      intro r w1 hr
      obtain ⟨hr, hv⟩ := hr
      cases r with
      | Ok s' => exact ih (a := a.step (.putSync k v)) hr hv hp'
      | Err e => exact M.always_pure.mpr hv
    | keys =>
      obtain ⟨l, he, -⟩ := sp.keys_spec a s w h
      simp only [PubOps.runScript]
      rw [he, pure_bind]
      exact ih (a := a.step .keys) h hJ hp
    | retain f =>
      obtain ⟨hk, hp'⟩ := hp
      obtain ⟨s', he, hs'⟩ := sp.retain_spec a s w Unit () f h hk
      simp only [PubOps.runScript]
      rw [he, pure_bind]
      exact ih (a := a.step (.retain f)) hs' hJ hp'

/--
No run of the store makes a blob of another version than the default one: every disk that runs
of the store leave on a storage that no other code writes (`Written`) holds, under the names of
the store, blobs of version 0 or blobs without a version only. So `init_ok` asks
`DefaultVersions` only of a disk that other code wrote.

Premises: `Written sp cfg d`.
- `DefaultVersions cfg.partition d`.
-/
theorem versions_of_written (sp : Spec ops) {ctx : E} {cfg : Config C} {d : Disk}
    (h : Written sp.toSafety ctx cfg d) : DefaultVersions cfg.partition d := by
  refine (h (fun d => DefaultVersions cfg.partition d ∧
      (d = .empty ∨ ∃ w0, Tame w0 ∧ crashStates w0 d))
    ⟨fun _ _ f hf _ => by simp [Disk.empty] at hf, .inl rfl⟩ ?_).1
  rintro d d' ih ⟨τ, w', p, hopen, hscope, hv, hc⟩
  · have hinit : (call (ops.init ctx cfg)).Always (SafeAt (DefaultVersions cfg.partition))
        (reboot d τ) := by
      rcases ih.2 with rfl | ⟨w0, ht0, hc0⟩
      · exact sp.init_empty_versions ctx cfg τ
      · rcases hopen with rfl | ho
        · exact sp.init_empty_versions ctx cfg τ
        · have hwf : (reboot d τ).disk.WellFormed := (ht0.disk.crashStates hc0).reboot
          exact sp.init_versions ctx cfg (reboot d τ) rfl (World.fresh_reboot d τ) hwf ho
            ⟨Tame.of_pending_nil hwf rfl, fun d2 hd2 => defaultVersions_reboot hc0 ih.1 hd2⟩
    have hA : (ops.session ctx cfg p).Always (SafeAt (DefaultVersions cfg.partition))
        (reboot d τ) := by
      unfold PubOps.session
      refine M.always_bind.mpr ⟨hinit, fun r w1 hr => ?_⟩
      cases r with
      | Ok s =>
        obtain ⟨a, hrep, hp⟩ := hscope s w1 hr
        exact sp.always_script cfg.partition hrep (hinit.result_ok hr) p hp
      | Err e => exact M.always_pure.mpr (hinit.result_ok hr)
    have hs := hA w' hv
    exact ⟨hs.2 d' hc, .inr ⟨w', hs.1, hc⟩⟩

/--
A prefix whose commit returned Ok has a witness at every instance: from the handle that
`Metadata::init` returns on a storage with no blob (`Created.script_witness`), the script that
puts `v` at `k` and syncs returns Ok on an oracle on which the commit is healthy. The handle
stands for its view whatever the oracle answers from now on (`rep_tape`). So the premises of
`Pinned.prefix_then_open` hold with a prefix whose sync returned Ok.

Premises: none.
- A handle `s` of view `a` in world `w`, the script `[.put k v, .sync, .get k]` in scope, and the
  run of `[.put k v, .sync]` from `s` in `w` returns Ok.
-/
theorem sync_prefix_witness (sp : Spec ops) (k : K) (v : V) :
    ∃ (a : View K V C) (s : S) (w : World) (s1 : S) (w1 : World), sp.Rep a s w ∧
      ScriptOk sp.Fits a ([.put k v, .sync] ++ [.get k]) ∧
      (ops.runScript [.put k v, .sync] s).result w = .ok (.Ok s1) w1 := by
  obtain ⟨-, -, -, s, w', a, -, hrep, hfit, hroom, -⟩ := sp.toCreated.script_witness k v
  obtain ⟨s', hput, hrep'⟩ := sp.put_spec a s w' k v hrep
  obtain ⟨τ, hh⟩ := M.healthy_exists (call (ops.sync s')) w'
  have hr1 := sp.rep_tape _ _ _ τ hrep
  have hr2 := sp.rep_tape _ _ _ τ hrep'
  have hok := sp.sync_ok _ _ _ hr2 hfit hroom
  have hsp := (sp.sync_spec _ _ _ hr2 hfit hroom).1
  unfold wp at hok hsp
  cases hres : (call (ops.sync s')).result (w'.withTape τ) with
  | ok r w1 =>
    rw [hres] at hok
    obtain ⟨s1, rfl⟩ := hok hh
    refine ⟨a, s, w'.withTape τ, s1, w1, hr1, ⟨hfit, hroom, trivial⟩, ?_⟩
    simp only [PubOps.runScript, hput, M.result_bind, M.result_pure, hres]
  | panic => rw [hres] at hsp; exact hsp.elim
  | ub => rw [hres] at hsp; exact hsp.elim
  | crash w1 => rw [hres] at hok; exact absurd hh hok
  | div => rw [hres] at hok; exact absurd hh hok

end Spec

end Commonware.Proofs.Interface.Metadata

