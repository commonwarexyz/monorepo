import Commonware.Proofs.Interface.JournalReal
import Commonware.Proofs.JournalRealCrc
import Commonware.Proofs.Interface.StatementGuard

/-!
# The clauses of the journal interface reject wrong implementations

Each theorem takes a clause of `realLive` or `realAppends` (`Interface/JournalReal.lean`) with
a mutated public function in place of the generated one, and shows that the clause is false for
the mutant at every handle and world that the real representation admits.

```text
 mutant       what it does                                   rejected by
 sizeBad      size answers one more than the journal holds   size_spec
 pruningBad   pruning_boundary answers one more              pruning_spec
 syncPanic    sync panics                                    sync_spec (no panic)
 syncGrow     sync returns Ok with one more item             sync_spec (the view after Ok)
 commitPanic  commit panics                                  commit_spec (no panic)
 commitGrow   commit returns Ok with one more item           commit_spec
 badOps       the generated functions with syncGrow          Live.script on [sync]
 appendPanic  append panics                                  append_spec (no panic)
 appendStay   append returns Ok at the position size and     append_spec (the view after Ok)
              keeps the handle as it was
 appendNext   append counts the item and returns the         append_spec (the position)
              position after it
 badAppends   the generated functions with appendStay        Appends.script on [append x]
```

Each refutation holds at every state that `realLive.Rep` admits. That some state meets it is not
shown here at the partition names that `Journal::init` uses: `Glue/JournalModelExample.lean`
shows the internal premises of `Rep` together at other names, and no theorem yet shows a run of
`Journal::init` that reaches `Rep`. A sync that writes nothing is rejected only where an item
is not yet durable, which needs such a state.
-/

namespace Commonware.Proofs.Interface.Journal.Mutants

open Commonware Commonware.Runtime
open Commonware.Proofs.Interface (call)
open Commonware.Proofs.Interface.Journal.Real
open Commonware.Proofs.FixedJournal.R3Pub (JCfg)
open commonware_storage.journal.contiguous.fixed (Journal Inner)

variable {A : Type} [commonware_codec.codec.FixedSize A] [commonware_codec.codec.Write A]
  [commonware_codec.codec.EncodeSize A]

/-- One more than a `u64` is a different `u64`. -/
theorem toNat_succ_ne (x : U64) : (x + 1).toNat ≠ x.toNat := by
  rw [UInt64.toNat_add]
  have := x.toNat_lt
  simp only [UInt64.toNat_one]
  omega

/-- The handle with one more item in its bounds. -/
def grow (s : Journal Storage A) : Journal Storage A :=
  { s with _0 := { s._0 with bounds := ⟨s._0.bounds.start, s._0.bounds.«end» + 1⟩ } }

/-- A handle with one more item stands for no view that the handle stands for. -/
theorem grow_not_rep
    {a b : View A JCfg} {s : Journal Storage A} {w w' : World}
    (h : RealRep a s w) (hb : RealRep b (grow s) w') (hs : b.size = a.size) : False := by
  have h1 : (s._0.bounds.«end» + 1).toNat = b.size := hb.size
  have h2 : s._0.bounds.«end».toNat = a.size := h.size
  exact toNat_succ_ne _ (by rw [h1, h2, hs])

/-! ## Reads -/

/-- `Journal::size` mutated: one more than the end of the bounds. -/
def sizeBad (s : Journal Storage A) : M U64 := pure (s._0.bounds.«end» + 1)

/-- The size clause is false for `sizeBad`. -/
theorem sizeBad_breaks_size
    {a : View A JCfg} {s : Journal Storage A} {w : World}
    (h : (realLive (A := A)).Rep a s w) :
    ¬ ∃ x : U64, sizeBad s = pure x ∧ x.toNat = a.size := by
  rintro ⟨x, hx, hn⟩
  have he := congrArg (fun m => M.result m w) hx
  simp only [sizeBad, M.result_pure, Outcome.ok.injEq, and_true] at he
  subst he
  have h2 : s._0.bounds.«end».toNat = a.size := h.size
  exact toNat_succ_ne _ (hn.trans h2.symm)

/-- `Journal::pruning_boundary` mutated: one more than the start of the bounds. -/
def pruningBad (s : Journal Storage A) : M U64 := pure (s._0.bounds.start + 1)

/-- The pruning boundary clause is false for `pruningBad`. -/
theorem pruningBad_breaks_pruning
    {a : View A JCfg} {s : Journal Storage A} {w : World}
    (h : (realLive (A := A)).Rep a s w) :
    ¬ ∃ x : U64, pruningBad s = pure x ∧ x.toNat = a.start := by
  rintro ⟨x, hx, hn⟩
  have he := congrArg (fun m => M.result m w) hx
  simp only [pruningBad, M.result_pure, Outcome.ok.injEq, and_true] at he
  subst he
  have h2 : s._0.bounds.start.toNat = a.start := h.start
  exact toNat_succ_ne _ (hn.trans h2.symm)

/-! ## Sync and commit -/

/-- `Journal::sync` mutated: its future panics. -/
def syncPanic (_s : Journal Storage A) :
    M (Future (core.result.Result (Journal Storage A) JError)) :=
  pure M.panic

/-- The sync clause is false for `syncPanic`. -/
theorem syncPanic_breaks_sync
    {a : View A JCfg} {s : Journal Storage A} {w : World}
    (_h : (realLive (A := A)).Rep a s w) :
    ¬ wpv (fun v => SafeAt (SyncCrash (realLive (A := A)).Keeps a
        ((realLive (A := A)).Torn s w v)) v)
      (call (syncPanic s))
      (syncPost (realLive (A := A)).Rep (realLive (A := A)).Keeps a
        ((realLive (A := A)).Torn s w)) w := by
  intro hw
  have hp : call (syncPanic s) = (M.panic : M (core.result.Result (Journal Storage A) JError)) :=
    pure_bind _ _
  rw [hp, wpv_panic] at hw
  exact hw.1

/-- `Journal::sync` mutated: it returns Ok with one more item and touches nothing. -/
def syncGrow (s : Journal Storage A) :
    M (Future (core.result.Result (Journal Storage A) JError)) :=
  pure (pure (.Ok (grow s)))

/-- The sync clause is false for `syncGrow`. -/
theorem syncGrow_breaks_sync
    {a : View A JCfg} {s : Journal Storage A} {w : World}
    (h : (realLive (A := A)).Rep a s w) :
    ¬ wpv (fun v => SafeAt (SyncCrash (realLive (A := A)).Keeps a
        ((realLive (A := A)).Torn s w v)) v)
      (call (syncGrow s))
      (syncPost (realLive (A := A)).Rep (realLive (A := A)).Keeps a
        ((realLive (A := A)).Torn s w)) w := by
  intro hw
  have hp : call (syncGrow s) = pure (.Ok (grow s)) := pure_bind _ _
  rw [hp, wpv_pure] at hw
  exact grow_not_rep h hw.1 rfl

/-- `Journal::commit` mutated: its future panics. -/
def commitPanic (_s : Journal Storage A) :
    M (Future (core.result.Result (Journal Storage A) JError)) :=
  pure M.panic

/-- The commit clause is false for `commitPanic`. -/
theorem commitPanic_breaks_commit
    {a : View A JCfg} {s : Journal Storage A} {w : World}
    (_h : (realLive (A := A)).Rep a s w) :
    ¬ wpv (fun v => SafeAt (SyncCrash (realLive (A := A)).Keeps a
        ((realLive (A := A)).Torn s w v)) v)
      (call (commitPanic s))
      (commitPost (realLive (A := A)).Rep (realLive (A := A)).Keeps a
        ((realLive (A := A)).Torn s w)) w := by
  intro hw
  have hp : call (commitPanic s) =
      (M.panic : M (core.result.Result (Journal Storage A) JError)) := pure_bind _ _
  rw [hp, wpv_panic] at hw
  exact hw.1

/-- `Journal::commit` mutated: it returns Ok with one more item and touches nothing. -/
def commitGrow (s : Journal Storage A) :
    M (Future (core.result.Result (Journal Storage A) JError)) :=
  pure (pure (.Ok (grow s)))

/-- The commit clause is false for `commitGrow`. -/
theorem commitGrow_breaks_commit
    {a : View A JCfg} {s : Journal Storage A} {w : World}
    (h : (realLive (A := A)).Rep a s w) :
    ¬ wpv (fun v => SafeAt (SyncCrash (realLive (A := A)).Keeps a
        ((realLive (A := A)).Torn s w v)) v)
      (call (commitGrow s))
      (commitPost (realLive (A := A)).Rep (realLive (A := A)).Keeps a
        ((realLive (A := A)).Torn s w)) w := by
  intro hw
  have hp : call (commitGrow s) = pure (.Ok (grow s)) := pure_bind _ _
  rw [hp, wpv_pure] at hw
  exact grow_not_rep h hw.1 rfl

/-! ## The script -/

/-- The generated functions with `syncGrow` in place of `Journal::sync`. -/
noncomputable def badOps : Ops (Journal Storage A) A Storage JCfg :=
  { realOps (A := A) with sync := syncGrow }

/-- The script theorem is false for `badOps`: after one sync the handle does not stand for
the view at the end of the script. -/
theorem syncGrow_breaks_script
    {a : View A JCfg} {s : Journal Storage A} {w : World}
    (h : (realLive (A := A)).Rep a s w) :
    ¬ wpv ((realLive (A := A)).ScriptCrash a [.sync])
      (Live.runScript (badOps (A := A)) [.sync] s)
      ((realLive (A := A)).scriptPost a [.sync]) w := by
  intro hw
  have hrun : Live.runScript (badOps (A := A)) [.sync] s = pure (.Ok (grow s)) := by
    show call (syncGrow s) >>= _ = _
    rw [show call (syncGrow s) = pure (.Ok (grow s)) from pure_bind _ _, pure_bind]
    rfl
  rw [hrun, wpv_pure] at hw
  exact grow_not_rep h hw.1 rfl

/-! ## Append -/

/-- `Journal::append` mutated: its future panics. -/
def appendPanic (_s : Journal Storage U64) (_x : U64) :
    M (Future (core.result.Result (Journal Storage U64 × U64) JError)) :=
  pure M.panic

/-- The append clause is false for `appendPanic`. -/
theorem appendPanic_breaks_append
    {a : View U64 JCfg} {s : Journal Storage U64} {w : World}
    (x : U64)
    (_h : (realLive (A := U64)).Rep a s w) :
    ¬ wpv (SafeAt (KeptBy (realLive (A := U64)).Keeps (a.step (.append x))))
      (call (appendPanic s x))
      (appendPost (realLive (A := U64)).Rep (realLive (A := U64)).Keeps a x) w := by
  intro hw
  have hp : call (appendPanic s x) =
      (M.panic : M (core.result.Result (Journal Storage U64 × U64) JError)) := pure_bind _ _
  rw [hp, wpv_panic] at hw
  exact hw.1

/-- `Journal::append` mutated: it returns Ok at the position `size` and keeps the handle as it
was, so the item is not counted. -/
def appendStay (s : Journal Storage U64) (_x : U64) :
    M (Future (core.result.Result (Journal Storage U64 × U64) JError)) :=
  pure (pure (.Ok (s, s._0.bounds.«end»)))

/-- The append clause is false for `appendStay`. -/
theorem appendStay_breaks_append
    {a : View U64 JCfg} {s : Journal Storage U64} {w : World} (x : U64)
    (h : (realLive (A := U64)).Rep a s w) :
    ¬ wpv (SafeAt (KeptBy (realLive (A := U64)).Keeps (a.step (.append x))))
      (call (appendStay s x))
      (appendPost (realLive (A := U64)).Rep (realLive (A := U64)).Keeps a x) w := by
  intro hw
  have hp : call (appendStay s x) = pure (.Ok (s, s._0.bounds.«end»)) := pure_bind _ _
  rw [hp, wpv_pure] at hw
  have h1 : s._0.bounds.«end».toNat = a.size + 1 := hw.1.2.size
  have h2 : s._0.bounds.«end».toNat = a.size := h.size
  omega

/-- `Journal::append` mutated: it counts the item and answers the position after it. -/
def appendNext (s : Journal Storage U64) (_x : U64) :
    M (Future (core.result.Result (Journal Storage U64 × U64) JError)) :=
  pure (pure (.Ok (grow s, s._0.bounds.«end» + 1)))

/-- The append clause is false for `appendNext`: the position it answers is not `size`. -/
theorem appendNext_breaks_append
    {a : View U64 JCfg} {s : Journal Storage U64} {w : World} (x : U64)
    (h : (realLive (A := U64)).Rep a s w) :
    ¬ wpv (SafeAt (KeptBy (realLive (A := U64)).Keeps (a.step (.append x))))
      (call (appendNext s x))
      (appendPost (realLive (A := U64)).Rep (realLive (A := U64)).Keeps a x) w := by
  intro hw
  have hp : call (appendNext s x) = pure (.Ok (grow s, s._0.bounds.«end» + 1)) := pure_bind _ _
  rw [hp, wpv_pure] at hw
  have h2 : s._0.bounds.«end».toNat = a.size := h.size
  exact toNat_succ_ne _ (hw.1.1.trans h2.symm)

/-- The generated functions with `appendStay` in place of `Journal::append`. -/
noncomputable def badAppends : Ops (Journal Storage U64) U64 Storage JCfg :=
  { realOps (A := U64) with append := appendStay }

/-- The script theorem of `Appends` is false for `badAppends`: after one append the handle does
not stand for the view at the end of the script. -/
theorem appendStay_breaks_script
    {a : View U64 JCfg} {s : Journal Storage U64} {w : World} (x : U64)
    (h : (realLive (A := U64)).Rep a s w) :
    ¬ wpv ((realLive (A := U64)).ScriptCrash a [.append x])
      (Live.runScript badAppends [.append x] s)
      ((realLive (A := U64)).scriptPost a [.append x]) w := by
  intro hw
  have hrun : Live.runScript badAppends [.append x] s = pure (.Ok s) := by
    show call (appendStay s x) >>= _ = _
    rw [show call (appendStay s x) = pure (.Ok (s, s._0.bounds.«end»)) from pure_bind _ _,
      pure_bind]
    rfl
  rw [hrun, wpv_pure] at hw
  have h1 : s._0.bounds.«end».toNat = a.size + 1 := hw.1.size
  have h2 : s._0.bounds.«end».toNat = a.size := h.size
  omega

/-! ## A healthy machine

The clauses that a healthy run adds (`Fresh.sync_ok`, `commit_ok`, `append_ok`, `init_empty`)
refuse an implementation that returns an error, aborts or runs forever although
nothing failed. Each theorem below holds for every instance of `Fresh`, at any types and with
any `Rep`: no instance of `Fresh` has the mutant among its operations. For a mutant of `sync`,
`commit` or `append` the handle that refutes it is the one `init` returns on its healthy run
from an empty storage (`Fresh.fresh_handle`). `syncBogus` is refuted at every handle in a world
with no request in flight.

```text
 mutant        what it does                                    refused by
 initDiv       init never returns (audit witness jInitDiv)     init_empty (divergence)
 initErr       init returns an error at once                   init_empty (error)
 initAbort     init aborts the process                         init_empty (crash)
 initLeave     init issues a request, leaves it in flight      init_empty (divergence)
               and never returns
 syncErr       sync returns an error (audit witness jSyncErr)  sync_ok
 commitErr     commit returns an error (jCommitErr)            commit_ok
 appendErr     append returns an error (jAppendErr)            append_ok
 syncAbort     sync aborts the process                         sync_ok (crash)
 syncBogus     sync issues an open with an empty version       sync_ok: the reply is an error
               range, awaits its error and returns an error    of the request, not a failure
```

A journal that stores another item than the one appended is refused by `Reads` only (section
items): `Spec` passes the items along in the view, and a `Rep` that ignores them meets it.
-/

section healthy

open Commonware.Glue (wp_issue_wait_bind)

variable {S' A' X C : Type}

/-- The new run of `fresh_run` with an oracle that answers 0 from now on, and the clause of
`init` there: a new run on an empty storage in which no effect fails. -/
theorem init_empty_zeros {ops : Ops S' A' X C} (sp : Fresh ops) :
    ∃ ctx cfg w, w.Zeros ∧ wp (call (ops.init ctx cfg))
      (initEmptyPost sp.Rep cfg (M.Healthy (call (ops.init ctx cfg)) w)) w := by
  obtain ⟨ctx, cfg, w, hn, -⟩ := sp.fresh_run
  refine ⟨ctx, cfg, w.withTape fun _ => 0, fun _ => rfl, sp.init_empty ctx cfg _ ?_⟩
  exact sp.nextRun_tape cfg .empty w _ hn

/-- `Journal::init` mutated: it never returns. -/
def initDiv (_ctx : X) (_cfg : C) : M (Future (core.result.Result S' JError)) := pure M.div

/-- No instance of `Fresh` has an `init` that never returns. -/
theorem initDiv_no_spec {ops : Ops S' A' X C} (sp : Fresh ops) (hi : ops.init = initDiv) :
    False := by
  obtain ⟨ctx, cfg, w, -, h⟩ := init_empty_zeros sp
  rw [hi] at h
  have hc : call (initDiv ctx cfg : M (Future (core.result.Result S' JError))) = M.div :=
    pure_bind _ _
  rw [hc, wp_div] at h
  exact h (M.healthy_div w)

/-- `Journal::init` mutated: it returns an error at once. -/
def initErr (_ctx : X) (_cfg : C) : M (Future (core.result.Result S' JError)) :=
  pure (pure (.Err (.Runtime .Closed)))

/-- No instance of `Fresh` has an `init` that returns an error at once. -/
theorem initErr_no_spec {ops : Ops S' A' X C} (sp : Fresh ops) (hi : ops.init = initErr) :
    False := by
  obtain ⟨ctx, cfg, w, -, h⟩ := init_empty_zeros sp
  rw [hi] at h
  have hc : call (initErr ctx cfg : M (Future (core.result.Result S' JError))) =
      pure (.Err (.Runtime .Closed)) := pure_bind _ _
  rw [hc, wp_pure] at h
  exact h (M.healthy_pure _ w)

/-- `Journal::init` mutated: it aborts the process. -/
def initAbort (_ctx : X) (_cfg : C) : M (Future (core.result.Result S' JError)) := pure M.abort

/-- No instance of `Fresh` has an `init` that aborts the process. -/
theorem initAbort_no_spec {ops : Ops S' A' X C} (sp : Fresh ops) (hi : ops.init = initAbort) :
    False := by
  obtain ⟨ctx, cfg, w, -, h⟩ := init_empty_zeros sp
  rw [hi] at h
  have hc : call (initAbort ctx cfg : M (Future (core.result.Result S' JError))) = M.abort :=
    pure_bind _ _
  rw [hc, wp_abort] at h
  exact h (M.healthy_abort w)

/-- `Journal::init` mutated: it issues a sync of handle 0, leaves it in flight and never
returns. -/
def initLeave (_ctx : X) (_cfg : C) : M (Future (core.result.Result S' JError)) :=
  pure (M.issue (.sync 0) >>= fun _ => M.div)

/-- No instance of `Fresh` has an `init` that leaves a request in flight and never returns: a
request in flight is no failure of the machine. -/
theorem initLeave_no_spec {ops : Ops S' A' X C} (sp : Fresh ops) (hi : ops.init = initLeave) :
    False := by
  obtain ⟨ctx, cfg, w, hz, h⟩ := init_empty_zeros sp
  rw [hi] at h
  have hc : call (initLeave ctx cfg : M (Future (core.result.Result S' JError))) =
      (M.issue (.sync 0) >>= fun _ => M.div) := pure_bind _ _
  rw [hc] at h
  have hh : (M.issue (.sync 0) >>= fun _ => (M.div : M (core.result.Result S' JError))).Healthy w :=
    M.healthy_of_zeros hz ⟨0, fun n => by
      show Commonware.Prog.misses (.op (.issue (.sync 0)) fun _ => .div) w ≤ 0
      simp only [Commonware.Prog.misses, World.missOf]
      split <;> simp⟩
  rw [wp_bind] at h
  change wp (M.lift (.op (.issue (.sync 0)) .ret)) _ w at h
  rw [wp_op] at h
  simp only [World.exec, Post.bind_ok, wp_div] at h
  exact h hh

/-- `Journal::sync` mutated: it returns an error and does nothing (audit witness `jSyncErr`). -/
def syncErr (_s : S') : M (Future (core.result.Result S' JError)) :=
  pure (pure (.Err (.Runtime .Closed)))

/-- No handle of an instance of `Fresh` whose `sync` is `syncErr` has a sync left. -/
theorem syncErr_no_handle {ops : Ops S' A' X C} (sp : Fresh ops) (hs : ops.sync = syncErr)
    {a : View A' C} {s : S'} {w : World} (h : sp.Rep a s w) (hr : 0 < a.room) : False := by
  have h1 := sp.sync_ok a s w h hr
  rw [hs] at h1
  have hc : call (syncErr s) = pure (.Err (.Runtime .Closed)) := pure_bind _ _
  rw [hc, wp_pure] at h1
  obtain ⟨t, ht⟩ := h1 (M.healthy_pure _ _)
  cases ht

/-- `Mutable::commit` mutated: it returns an error and does nothing (`jCommitErr`). -/
def commitErr (_s : S') : M (Future (core.result.Result S' JError)) :=
  pure (pure (.Err (.Runtime .Closed)))

/-- No handle of an instance of `Fresh` whose `commit` is `commitErr` exists. -/
theorem commitErr_no_handle {ops : Ops S' A' X C} (sp : Fresh ops) (hs : ops.commit = commitErr)
    {a : View A' C} {s : S'} {w : World} (h : sp.Rep a s w) : False := by
  have h1 := sp.commit_ok a s w h
  rw [hs] at h1
  have hc : call (commitErr s) = pure (.Err (.Runtime .Closed)) := pure_bind _ _
  rw [hc, wp_pure] at h1
  obtain ⟨t, ht⟩ := h1 (M.healthy_pure _ _)
  cases ht

/-- `Journal::append` mutated: it returns an error and does nothing (`jAppendErr`). -/
def appendErr (_s : S') (_x : A') : M (Future (core.result.Result (S' × U64) JError)) :=
  pure (pure (.Err (.Runtime .Closed)))

/-- No handle of an instance of `Fresh` whose `append` is `appendErr` stands for a view that
`Fits`. -/
theorem appendErr_no_handle {ops : Ops S' A' X C} (sp : Fresh ops) (hs : ops.append = appendErr)
    {a : View A' C} {s : S'} {w : World} (x : A') (h : sp.Rep a s w) (hf : sp.Fits a) : False := by
  have h1 := sp.append_ok a s w x h hf
  rw [hs] at h1
  have hc : call (appendErr s x) = pure (.Err (.Runtime .Closed)) := pure_bind _ _
  rw [hc, wp_pure] at h1
  obtain ⟨t, ht⟩ := h1 (M.healthy_pure _ _)
  cases ht

/-- `Mutable::sync` mutated: it aborts the process. -/
def syncAbort (_s : S') : M (Future (core.result.Result S' JError)) := pure M.abort

/-- No handle of an instance of `Fresh` whose `sync` aborts has a sync left: on a healthy run
the process is not killed, so a crash is the abort of the code. -/
theorem syncAbort_no_handle {ops : Ops S' A' X C} (sp : Fresh ops) (hs : ops.sync = syncAbort)
    {a : View A' C} {s : S'} {w : World} (h : sp.Rep a s w) (hr : 0 < a.room) : False := by
  have h1 := sp.sync_ok a s w h hr
  rw [hs] at h1
  have hc : call (syncAbort s) = M.abort := pure_bind _ _
  rw [hc, wp_abort] at h1
  exact h1 (M.healthy_abort _)

/-- No instance of `Fresh` has a `sync` that returns an error at once. -/
theorem syncErr_no_spec {ops : Ops S' A' X C} (sp : Fresh ops) (hs : ops.sync = syncErr) :
    False := by
  obtain ⟨a, s, w, h, hr, -, -, -⟩ := sp.fresh_handle
  exact syncErr_no_handle sp hs h hr

/-- No instance of `Fresh` has a `commit` that returns an error at once. -/
theorem commitErr_no_spec {ops : Ops S' A' X C} (sp : Fresh ops) (hs : ops.commit = commitErr) :
    False := by
  obtain ⟨a, s, w, h, -, -, -, -⟩ := sp.fresh_handle
  exact commitErr_no_handle sp hs h

/-- No instance of `Fresh` has an `append` that returns an error at once. -/
theorem appendErr_no_spec {ops : Ops S' A' X C} (sp : Fresh ops) (hs : ops.append = appendErr)
    (x : A') : False := by
  obtain ⟨a, s, w, h, -, hf, -, -⟩ := sp.fresh_handle
  exact appendErr_no_handle sp hs x h hf

/-- No instance of `Fresh` has a `sync` that aborts the process. -/
theorem syncAbort_no_spec {ops : Ops S' A' X C} (sp : Fresh ops) (hs : ops.sync = syncAbort) :
    False := by
  obtain ⟨a, s, w, h, hr, -, -, -⟩ := sp.fresh_handle
  exact syncAbort_no_handle sp hs h hr

/-- `Mutable::sync` mutated: it opens blob `n` of partition `p` with an empty version range,
awaits the error the storage replies on a healthy machine (`Disk.completeOpen`), and returns
an error. -/
def syncBogus (p : String) (n : Bytes) (_s : S') : M (Future (core.result.Result S' JError)) :=
  pure (do
    let t ← M.issue (.open p n 1 0)
    let _ ← M.wait t
    pure (.Err (.Runtime .Closed)))

/-- No handle of an instance of `Fresh` whose `sync` is `syncBogus` has a sync left in a world
with no request in flight: an error that a request replies on a healthy machine does not make
the run unhealthy. -/
theorem syncBogus_no_handle {ops : Ops S' A' X C} (sp : Fresh ops) (p : String) (n : Bytes)
    (hs : ops.sync = syncBogus p n) {a : View A' C} {s : S'} {w : World} (h : sp.Rep a s w)
    (hr : 0 < a.room) (hi : w.pending = []) (hf : w.Fresh) : False := by
  have hw := sp.rep_tape a s w (fun _ => 0) h
  have h1 := sp.sync_ok a s _ hw hr
  rw [hs] at h1
  have hc : call (syncBogus p n s) = (do
      let t ← M.issue (.open p n 1 0)
      let _ ← M.wait t
      (pure (.Err (.Runtime .Closed)) : M (core.result.Result S' JError))) := pure_bind _ _
  rw [hc] at h1
  have hz : (w.withTape fun _ => 0).Zeros := fun _ => rfl
  have hh := M.healthy_of_zeros (m := do
      let t ← M.issue (.open p n 1 0)
      let _ ← M.wait t
      (pure (.Err (.Runtime .Closed)) : M (core.result.Result S' JError))) hz ⟨0, fun _ => by
    simp only [M.tree_bind, M.issue, M.wait, M.tree_lift, M.tree_pure, Commonware.Prog.bind,
      Commonware.Prog.misses, World.missOf]
    split
    · simp only [Nat.zero_add]
      split <;> simp
    · simp⟩
  rw [wp_issue_wait_bind (w := w.withTape fun _ => 0) hi ⟨hf.done, hf.pending⟩
    (.open p n 1 0)] at h1
  have h0 : ((w.withTape fun _ => 0).tape (w.withTape fun _ => 0).pos = 1) = False := by
    simp [World.withTape]
  simp only [h0, ↓reduceIte, wp_pure] at h1
  obtain ⟨t, ht⟩ := h1 hh
  cases ht

end healthy

/-! ## The values of the items

`Spec` passes the values of the items along in the view, but a `Rep` that ignores them meets
every clause of `Spec`, and so a journal that stores another item than the one appended can meet
`Spec`. The clause of `read` (`Reads`) observes the values. Each theorem below holds for every
instance of `Reads`, at any types and with any `Rep`: no instance of `Reads` has the mutant among
its operations. The class they attack: a journal that answers another item than the one appended
at a position, live, after a sync, or in another order.

```text
 mutant         what it does                                   refused by
 memStore f     a journal in memory that stores f x when       read_spec after one append
                asked to append x
 memLossy       a journal in memory whose sync drops the       read_spec after an append and a
                newest item                                    sync
 memReverse     a journal in memory that reads the items       read_spec after two appends
                from the end
 readSized f    any journal whose read answers f pos inside    read_spec after one append
                start .. size, from size()
 readConst z    any journal whose read answers z everywhere    read_spec at a new journal
```
-/

section items

variable {S' A' X C : Type}

/-- A journal in memory: the handle is the list of the items it stores. An append of `x` stores
`store x`, a sync keeps `keep` of the list, and nothing reaches a disk. -/
def memOps (store : A' → A') (keep : List A' → List A') : Ops (List A') A' Unit Unit where
  init _ _ := pure (pure (.Ok []))
  append s x := pure (pure (.Ok (s ++ [store x], s.length.toUInt64)))
  sync s := pure (pure (.Ok (keep s)))
  commit s := pure (pure (.Ok s))
  size s := pure s.length.toUInt64
  pruningBoundary _ := pure 0
  partition _ := ""
  pageSize _ := pure ⟨1, by decide⟩
  itemsPerBlob _ := ⟨1, by decide⟩

/-- The read of the journal in memory: `get` of the list and the position, an error where it
answers nothing. -/
def memRead (get : List A' → Nat → Option A') : ReadOps (List A') A' where
  read s pos := pure (pure (match get s pos.toNat with
    | some y => .Ok y
    | none => .Err (.ItemOutOfRange pos)))

/-- An instance for the journal in memory has a new journal with a sync left whose view takes
two appends, and its handle after an append of `x` stores `store x`. -/
theorem mem_append {store : A' → A'} {keep : List A' → List A'}
    {get : List A' → Nat → Option A'} (sp : Reads (memOps store keep) (memRead get)) :
    ∃ (a : View A' Unit) (w : World), 0 < a.room ∧ a.size = 0 ∧ a.start = 0 ∧
      (∀ b : View A' Unit, b.start = 0 → b.size ≤ 1 → sp.Fits b) ∧
      ∀ x, sp.Rep (a.step (.append x)) [store x] w := by
  obtain ⟨ctx, cfg, w, hn, hf⟩ := sp.fresh_run
  have h := sp.init_empty ctx cfg w hn
  have hc : call ((memOps store keep).init ctx cfg) = pure (.Ok []) := pure_bind _ _
  rw [hc, wp_pure] at h
  obtain ⟨a, hcfg, h0, -, hs, hr, hrep⟩ := h
  have hfit : ∀ b : View A' Unit, b.start = 0 → b.size ≤ 1 → sp.Fits b := fun b h1 h2 =>
    hf b (by cases b.cfg; cases cfg; rfl) h1 h2
  refine ⟨a, w, hr, h0, hs, hfit, fun x => ?_⟩
  have ha := (sp.append_spec a [] w x hrep (hfit a hs (by omega))).1
  have hc2 : call ((memOps store keep).append [] x) = pure (.Ok ([store x], (0 : U64))) :=
    pure_bind _ _
  rw [hc2, wp_pure] at ha
  exact ha.2

/-- What a read of the journal in memory answers. -/
theorem mem_read {get : List A' → Nat → Option A'} (s : List A') (pos : U64) :
    call ((memRead get).read s pos) = pure (match get s pos.toNat with
      | some y => .Ok y
      | none => .Err (.ItemOutOfRange pos)) := pure_bind _ _

/-- No instance of `Reads` stores another item than the one appended: a journal in memory that
stores `f x` when asked to append `x`, and reads faithfully what it stored, has none. -/
theorem memStore_no_reads (f : A' → A') (x : A') (hx : f x ≠ x)
    (sp : Reads (memOps f id) (memRead fun s i => s[i]?)) : False := by
  obtain ⟨a, w, -, h0, hs, -, hrep⟩ := mem_append sp
  have hr := (sp.read_spec _ _ w 0 (hrep x)).1
  rw [mem_read, wp_pure] at hr
  obtain ⟨-, -, -, hy⟩ := hr
  simp [View.step, h0] at hy
  exact hx hy

/-- No instance of `Reads` loses an item that a sync returned Ok for: a journal in memory whose
sync drops the newest item has none. -/
theorem memLossy_no_reads (x : A')
    (sp : Reads (memOps (A' := A') id List.dropLast) (memRead fun s i => s[i]?)) : False := by
  obtain ⟨a, w, hr, h0, hs, -, hrep⟩ := mem_append sp
  have hsy := (sp.sync_spec _ _ w (hrep x) (by simpa [View.step] using hr)).1
  have hc : call ((memOps (A' := A') id List.dropLast).sync [id x]) = pure (.Ok []) :=
    pure_bind _ _
  rw [hc, wp_pure] at hsy
  have hrd := (sp.read_spec _ _ w 0 hsy).1
  rw [mem_read, wp_pure] at hrd
  obtain ⟨-, he⟩ := hrd
  exact (he (by simp [View.persisted, View.step, hs]) (by simp [View.persisted, View.step, h0]))
    (M.healthy_pure _ _)

/-- No instance of `Reads` answers the items in another order: a journal in memory that reads the
items from the end has none, at two different items. -/
theorem memReverse_no_reads (x y : A') (hxy : x ≠ y)
    (sp : Reads (memOps (A' := A') id id) (memRead fun s i => s.reverse[i]?)) : False := by
  obtain ⟨a, w, -, h0, hs, hfit, hrep⟩ := mem_append sp
  have ha := (sp.append_spec _ _ w y (hrep x)
    (hfit _ (by simp [View.step, hs]) (by simp [View.step, h0]))).1
  have hc : call ((memOps (A' := A') id id).append [id x] y) =
      pure (.Ok ([id x] ++ [id y], (1 : U64))) := pure_bind _ _
  rw [hc, wp_pure] at ha
  have hrd := (sp.read_spec _ _ w 0 ha.2).1
  rw [mem_read, wp_pure] at hrd
  obtain ⟨-, -, -, hv⟩ := hrd
  simp [View.step, h0] at hv
  exact hxy hv.symm

/-- A read that answers `f pos` inside `start .. size`, which it learns from `size()`, and an
error outside it: right about the range, wrong about the value. -/
def readSized (ops : Ops S' A' X C) (f : U64 → A') : ReadOps S' A' where
  read s pos := pure (ops.size s >>= fun n =>
    pure (if pos < n then .Ok (f pos) else .Err (.ItemOutOfRange pos)))

/-- No instance of `Reads` answers an item that its position alone decides: `readSized f` has
none, for an item `x` other than `f 0`. -/
theorem readSized_no_reads {ops : Ops S' A' X C} (f : U64 → A') (x : A') (hx : x ≠ f 0)
    (sp : Reads ops (readSized ops f)) : False := by
  obtain ⟨a, s, w, h, -, h0, h1, hx1⟩ := sp.item_handle x
  obtain ⟨n, hn, hn1⟩ := sp.size_spec a s w h
  have hr := (sp.read_spec a s w 0 h).1
  have hc : call ((readSized ops f).read s 0) =
      pure (if (0 : U64) < n then .Ok (f 0) else .Err (.ItemOutOfRange 0)) := by
    show (pure (ops.size s >>= _) >>= fun f => f) = _
    rw [pure_bind, hn, pure_bind]
  have hlt : (0 : U64) < n := by
    rw [UInt64.lt_iff_toNat_lt]
    simp [hn1, h1]
  rw [hc, wp_pure] at hr
  simp only [hlt, ↓reduceIte] at hr
  obtain ⟨-, -, -, hy⟩ := hr
  exact hx (by rw [← hx1]; simpa using hy.symm)

/-- A read that answers `z` at every position. -/
def readConst (z : A') : ReadOps S' A' where
  read _ _ := pure (pure (.Ok z))

/-- No instance of `Reads` answers an item at a position where nothing was appended:
`readConst z` has none. -/
theorem readConst_no_reads {ops : Ops S' A' X C} (z : A') (sp : Reads ops (readConst z)) :
    False := by
  obtain ⟨a, s, w, h, -, -, h0, -⟩ := sp.fresh_handle
  have hr := (sp.read_spec a s w 0 h).1
  have hc : call ((readConst (S' := S') z).read s 0) = pure (.Ok z) := pure_bind _ _
  rw [hc, wp_pure] at hr
  obtain ⟨-, -, hlt, -⟩ := hr
  simp [h0] at hlt

end items

/-! ## Reopens

`Spec.init_spec` pins `Keeps`: a reopen of a crash state shows at least the items that a
returned commit covered and none that was never appended, in a new run that exists on every disk
(`Spec.nextRun_rep`). So every instance reopens committed items (`Spec.reopen_one`: `init`,
`append x`, `commit`, a crash, a reopen on a healthy run shows `x` alone; `Spec.reopen_two`:
the same with `append x`, `append y` shows `x` then `y`, and `Reads.reopen_two_read` reads
them back there), and a journal whose reopens show something else has no instance. The class:
a journal whose reopen after a returned commit does not give back exactly the committed items in
their order. `Spec` refuses the members that change the count or the boundary, `Reads` the
members that change the values or their order.

```text
 mutant           what it does                                  refused by
 reopenEmpty      every reopen shows no item: the journal       init_spec after append, commit
                  loses what a commit returned Ok for
 reopenGrow       every reopen that shows an item shows a       init_spec after append, commit
                  second one: it invents an item
 memOps           a journal in memory: nothing reaches a disk,  reopenEmpty
                  so a reopen loses every item
 reopenOne        every reopen shows at most one item: it       init_spec after two appends,
                  loses the newest of two committed items       commit (reopen_two)
 reopenPrune      every reopen that shows an item prunes        init_spec after append, commit
                  position 0: it loses the oldest one           (the start of the reopen)
 reopenGrowTwo    every reopen that shows two items shows a     init_spec after two appends,
                  third one                                     commit
 reopenOrder r    the reads of a reopened journal answer        read_spec after the reopen of
                  positions 0 and 1 in the order r: a journal   two items (reopen_two_read)
                  that sorts its items when it reopens
 reopenFirst      the reads of a reopened journal answer at     read_spec after the reopen of
                  position 1 the item of position 0             two items
```
-/

section reopen

variable {S' A' X C : Type}

/-- No instance of `Spec` loses an item that a commit returned Ok for: a journal whose `init`
returns, on every run, a journal whose size is its pruning boundary has none. -/
theorem reopenEmpty_no_spec {ops : Ops S' A' X C} (x : A')
    (hlose : ∀ ctx cfg w s w', (call (ops.init ctx cfg)).result w = .ok (.Ok s) w' →
      ∀ n b : U64, ops.size s = pure n → ops.pruningBoundary s = pure b → n = b)
    (sp : Spec ops) : False := by
  obtain ⟨ctx, cfg, -, -, w, s, w', a, -, -, hi, hrep, h0, h1, -, -⟩ := sp.reopen_one x
  obtain ⟨n, hn, hn1⟩ := sp.size_spec a s w' hrep
  obtain ⟨b, hb, hb1⟩ := sp.pruning_spec a s w' hrep
  have he := hlose ctx cfg w s w' hi n b hn hb
  rw [he] at hn1
  omega

/-- No instance of `Spec` invents an item: a journal whose `init` returns, on every run where
the journal it returns holds an item, one that holds at least two has none. -/
theorem reopenGrow_no_spec {ops : Ops S' A' X C} (x : A')
    (hgrow : ∀ ctx cfg w s w', (call (ops.init ctx cfg)).result w = .ok (.Ok s) w' →
      ∀ n b : U64, ops.size s = pure n → ops.pruningBoundary s = pure b → b.toNat < n.toNat →
        b.toNat + 2 ≤ n.toNat)
    (sp : Spec ops) : False := by
  obtain ⟨ctx, cfg, -, -, w, s, w', a, -, -, hi, hrep, h0, h1, -, -⟩ := sp.reopen_one x
  obtain ⟨n, hn, hn1⟩ := sp.size_spec a s w' hrep
  obtain ⟨b, hb, hb1⟩ := sp.pruning_spec a s w' hrep
  have he := hgrow ctx cfg w s w' hi n b hn hb (by omega)
  omega

/-- A `u64` that `pure` returns is the one it was given. -/
theorem pure_u64_inj {n m : U64} (h : (pure n : M U64) = pure m) : n = m := by
  have he := congrArg (fun k => M.result k (default : World)) h
  simpa only [M.result_pure, Outcome.ok.injEq, and_true] using he

/-- No instance of `Spec` keeps its items in memory only: the journal in memory of the section
on items writes nothing to a disk, so its reopen shows no item (`reopenEmpty_no_spec`). -/
theorem memOps_no_spec (store : A' → A') (keep : List A' → List A') (x : A')
    (sp : Spec (memOps store keep)) : False := by
  refine reopenEmpty_no_spec x (fun ctx cfg w s w' hi n b hn hb => ?_) sp
  have hc : call ((memOps store keep).init ctx cfg) = pure (.Ok []) := pure_bind _ _
  rw [hc, M.result_pure] at hi
  cases hi
  have h1 : n = 0 := (pure_u64_inj hn).symm
  have h2 : b = 0 := (pure_u64_inj hb).symm
  rw [h1, h2]

/-- No instance of `Spec` loses the newest of two committed items: a journal whose `init`
returns, on every run, a journal of at most one item past its pruning boundary has none. -/
theorem reopenOne_no_spec {ops : Ops S' A' X C} (x y : A')
    (hone : ∀ ctx cfg w s w', (call (ops.init ctx cfg)).result w = .ok (.Ok s) w' →
      ∀ n b : U64, ops.size s = pure n → ops.pruningBoundary s = pure b →
        n.toNat ≤ b.toNat + 1)
    (sp : Spec ops) : False := by
  obtain ⟨ctx, cfg, -, -, w, s, w', a, -, -, hi, hrep, h0, h2, -, -, -⟩ := sp.reopen_two x y
  obtain ⟨n, hn, hn1⟩ := sp.size_spec a s w' hrep
  obtain ⟨b, hb, hb1⟩ := sp.pruning_spec a s w' hrep
  have he := hone ctx cfg w s w' hi n b hn hb
  omega

/-- No instance of `Spec` loses the oldest committed item: a journal whose `init` returns, on
every run where the journal it returns holds an item, a pruning boundary past position 0 has
none. -/
theorem reopenPrune_no_spec {ops : Ops S' A' X C} (x : A')
    (hprune : ∀ ctx cfg w s w', (call (ops.init ctx cfg)).result w = .ok (.Ok s) w' →
      ∀ n b : U64, ops.size s = pure n → ops.pruningBoundary s = pure b →
        b.toNat < n.toNat → 0 < b.toNat)
    (sp : Spec ops) : False := by
  obtain ⟨ctx, cfg, -, -, w, s, w', a, -, -, hi, hrep, h0, h1, -, -⟩ := sp.reopen_one x
  obtain ⟨n, hn, hn1⟩ := sp.size_spec a s w' hrep
  obtain ⟨b, hb, hb1⟩ := sp.pruning_spec a s w' hrep
  have he := hprune ctx cfg w s w' hi n b hn hb (by omega)
  omega

/-- No instance of `Spec` invents an item after two committed ones: a journal whose `init`
returns, on every run where the journal it returns holds two items, one that holds at least
three has none. -/
theorem reopenGrowTwo_no_spec {ops : Ops S' A' X C} (x y : A')
    (hgrow : ∀ ctx cfg w s w', (call (ops.init ctx cfg)).result w = .ok (.Ok s) w' →
      ∀ n b : U64, ops.size s = pure n → ops.pruningBoundary s = pure b →
        b.toNat + 2 ≤ n.toNat → b.toNat + 3 ≤ n.toNat)
    (sp : Spec ops) : False := by
  obtain ⟨ctx, cfg, -, -, w, s, w', a, -, -, hi, hrep, h0, h2, -, -, -⟩ := sp.reopen_two x y
  obtain ⟨n, hn, hn1⟩ := sp.size_spec a s w' hrep
  obtain ⟨b, hb, hb1⟩ := sp.pruning_spec a s w' hrep
  have he := hgrow ctx cfg w s w' hi n b hn hb (by omega)
  omega

/-- No instance of `Reads` reads the items of a reopened journal in another order: a journal
whose reads, on every handle that `init` returns, answer positions 0 and 1 in the order `r`
has none, for two items `x`, `y` appended in that order where `r x y` fails. A journal that
sorts its items when it reopens is one (`r` is less-or-equal, and `y < x`). -/
theorem reopenOrder_no_reads {ops : Ops S' A' X C} {rd : ReadOps S' A'} (r : A' → A' → Prop)
    (x y : A') (hxy : ¬ r x y)
    (hord : ∀ ctx cfg w s w', (call (ops.init ctx cfg)).result w = .ok (.Ok s) w' →
      ∀ τ₀ τ₁ y₀ y₁ w₀ w₁, (call (rd.read s 0)).result (w'.withTape τ₀) = .ok (.Ok y₀) w₀ →
        (call (rd.read s 1)).result (w'.withTape τ₁) = .ok (.Ok y₁) w₁ → r y₀ y₁)
    (sp : Reads ops rd) : False := by
  obtain ⟨ctx, cfg, -, -, w, s, w', -, -, hi, ⟨τ₀, w₀, h₀⟩, τ₁, w₁, h₁⟩ :=
    sp.reopen_two_read x y
  exact hxy (hord ctx cfg w s w' hi τ₀ τ₁ x y w₀ w₁ h₀ h₁)

/-- No instance of `Reads` answers at a position of a reopened journal the item of another:
a journal whose reads, on every handle that `init` returns, answer at position 1 what they
answer at position 0 has none, for two different items. -/
theorem reopenFirst_no_reads {ops : Ops S' A' X C} {rd : ReadOps S' A'} (x y : A') (hxy : x ≠ y)
    (hfirst : ∀ ctx cfg w s w', (call (ops.init ctx cfg)).result w = .ok (.Ok s) w' →
      ∀ τ₀ τ₁ y₀ y₁ w₀ w₁, (call (rd.read s 0)).result (w'.withTape τ₀) = .ok (.Ok y₀) w₀ →
        (call (rd.read s 1)).result (w'.withTape τ₁) = .ok (.Ok y₁) w₁ → y₁ = y₀)
    (sp : Reads ops rd) : False :=
  reopenOrder_no_reads (fun y₀ y₁ => y₁ = y₀) x y (fun h => hxy h.symm) hfirst sp

end reopen

/-! ## The exceptions of the clauses

`Torn` is the exception of the clauses of sync and commit, and `OpenTorn` that of init: a
crash state may hold a torn image of their writes instead of keeping the items. An exception
that holds of every disk empties its clause: with `Torn := True` the clauses of sync and commit
say nothing of a crash. `Live.torn_pin` and `Spec.open_torn_pin` pin both by the storage model
at the world of the crash (section exceptions), so both are disks whose bytes pass the check of a
reopen (`CrcOf`, `TornPin.crcOf`, `Spec.open_torn_crc`). The class closed here: an
instance whose exception holds of a disk on which no check of a reopen passes. Each theorem
below takes any instance of `Fresh` (of `Spec` for `OpenTorn`) whose exception holds of such a
disk at every handle, in a crash at some world, and derives `False`.

```text
 exception       holds, at every handle, of                   no check passes there, since
 tornAll         every disk (Torn := True)                    no blob is linked
 tornLost        the storage with no blob: a crash that       no blob is linked
                 loses every blob
 tornUnlinked    a disk whose one blob is unlinked: a remove  no blob is linked
                 that the crash made durable
 tornShortCopy   a disk whose left checkpoint copy has 11     a copy shorter than 12 bytes
                 bytes: a commit torn inside its version      ends in no CRC-32C
 tornZeroPage    a disk whose one blob of items holds zeros:  a slot of length 0 never
                 a write that extended the blob and landed    verifies, though the CRC-32C
                 none of its bytes                            of no byte is 0
 openTornAll     every disk (OpenTorn := True)                no blob is linked
```
-/

section exceptions

variable {S' A' X C : Type}

/-- A disk with one blob, linked under `nm`, that holds `c`. -/
def oneBlob (nm : BlobName) (c : Bytes) : Disk :=
  ⟨[⟨some nm, some 0, c, [], 0, .settled, false, .absent⟩], [nm.partition]⟩

/-- A disk with one blob that holds `c` and is linked under no name. -/
def unlinkedBlob (c : Bytes) : Disk :=
  ⟨[⟨none, some 0, c, [], 0, .settled, false, .absent⟩], []⟩

theorem blobBytes_oneBlob (nm : BlobName) (c : Bytes) (part : String) (n : Bytes) :
    Metadata.blobBytes (oneBlob nm c) part n =
      if (⟨part, n⟩ : BlobName) = nm then c else #[] := by
  by_cases h : (⟨part, n⟩ : BlobName) = nm
  · subst h
    simp [Metadata.blobBytes, oneBlob, Disk.find, Disk.lookup, File.visible, applyLog]
  · have h' : ¬ nm = ⟨part, n⟩ := fun e => h e.symm
    simp [Metadata.blobBytes, oneBlob, Disk.find, Disk.lookup, h, h']

theorem blobBytes_unlinked (c : Bytes) (part : String) (n : Bytes) :
    Metadata.blobBytes (unlinkedBlob c) part n = #[] := by
  simp [Metadata.blobBytes, unlinkedBlob, Disk.find, Disk.lookup]

/-- Names in partitions of different lengths differ. -/
theorem part_ne {p q : String} {n m : Bytes} (h : p.length ≠ q.length) :
    (⟨p, n⟩ : BlobName) ≠ ⟨q, m⟩ :=
  fun e => h (congrArg String.length (BlobName.mk.inj e).1)

/-- No page of a blob that holds nothing, or that is not there, verifies. -/
theorem not_pageCrc_of_empty {ps : Nat} {part : String} {d : Disk}
    (h : ∀ n, Metadata.blobBytes d part n = #[]) : ¬ PageCrc ps part d := by
  rintro ⟨n, i, j, -, hs, -⟩
  rw [h] at hs
  simp at hs

/-- No checkpoint blob that holds nothing, or that is not there, ends in a CRC-32C. -/
theorem not_crcEnds_of_empty {part : String} {d : Disk}
    (h : ∀ n, Metadata.blobBytes d part n = #[]) :
    ¬ ∃ n ∈ Metadata.blobNames, Metadata.CrcEnds (Metadata.blobBytes d part n) := by
  rintro ⟨n, -, hc⟩
  rw [h] at hc
  exact absurd hc.1 (by simp)

/-- An exception that holds, at every handle, of a disk on which no check of a reopen passes at
any page size contradicts `torn_pin`: every instance of `Fresh` has a handle
(`Fresh.fresh_handle`). -/
theorem no_fresh_of_torn {ops : Ops S' A' X C} (sp : Fresh ops) (D : C → Disk)
    (hD : ∀ cfg ps, ¬ CrcPasses (ops.partition cfg) ps (D cfg))
    (ht : ∀ a s w, sp.Rep a s w → ∃ v, sp.Torn s w v (D a.cfg)) : False := by
  obtain ⟨a, s, w, h, -⟩ := sp.fresh_handle
  obtain ⟨v, hv⟩ := ht a s w h
  obtain ⟨ps, -, hc⟩ := (sp.torn_pin a s w v _ h hv).tornPin.crcOf
  exact hD a.cfg _ hc

/-- No instance of `Fresh` takes every disk as a torn image of sync and commit. -/
theorem tornAll_no_fresh {ops : Ops S' A' X C} (sp : Fresh ops)
    (h : ∀ s w v d, sp.Torn s w v d) : False :=
  no_fresh_of_torn sp (fun _ => .empty) (fun _ _ => crcPasses_empty _ _)
    fun _ s w _ => ⟨w, h s w w _⟩

/-- No instance of `Fresh` takes the storage with no blob as a torn image of sync and commit: a
crash that loses every blob is not a torn write. -/
theorem tornLost_no_fresh {ops : Ops S' A' X C} (sp : Fresh ops)
    (h : ∀ s w, ∃ v, sp.Torn s w v .empty) : False :=
  no_fresh_of_torn sp (fun _ => .empty) (fun _ _ => crcPasses_empty _ _) fun _ s w _ => h s w

/-- No instance of `Fresh` takes a disk whose one blob is unlinked as a torn image: a remove
that a crash made durable leaves no bytes that a reopen checks. -/
theorem tornUnlinked_no_fresh {ops : Ops S' A' X C} (sp : Fresh ops) (c : Bytes)
    (h : ∀ s w, ∃ v, sp.Torn s w v (unlinkedBlob c)) : False := by
  refine no_fresh_of_torn sp (fun _ => unlinkedBlob c) (fun cfg ps hc => ?_)
    fun _ s w _ => h s w
  rcases hc with hc | hc | hc
  · exact not_crcEnds_of_empty (blobBytes_unlinked c _) hc
  · exact not_pageCrc_of_empty (blobBytes_unlinked c _) hc
  · exact not_pageCrc_of_empty (blobBytes_unlinked c _) hc

/-- The disk whose one blob is the left copy of the checkpoint of a journal with prefix `p`,
holding 11 bytes: shorter than the version and the CRC of a copy. -/
def shortCopy (p : String) : Disk :=
  oneBlob ⟨p ++ "-metadata", #[108, 101, 102, 116]⟩ (Array.replicate 11 0)

/-- No instance of `Fresh` takes, at a handle, the disk whose left checkpoint copy has 11 bytes
as a torn image: a copy shorter than 12 bytes ends in no CRC-32C. -/
theorem tornShortCopy_no_fresh {ops : Ops S' A' X C} (sp : Fresh ops)
    (h : ∀ a s w, sp.Rep a s w → ∃ v, sp.Torn s w v (shortCopy (ops.partition a.cfg))) :
    False := by
  refine no_fresh_of_torn sp (fun cfg => shortCopy (ops.partition cfg)) (fun cfg ps hc => ?_) h
  have hp : ∀ q n, q.length ≠ (ops.partition cfg ++ "-metadata").length →
      Metadata.blobBytes (shortCopy (ops.partition cfg)) q n = #[] := fun q n hq => by
    simp only [shortCopy, blobBytes_oneBlob, part_ne hq, ↓reduceIte]
  rcases hc with ⟨n, -, hc⟩ | hc | hc
  · have hs := hc.1
    rw [shortCopy, blobBytes_oneBlob] at hs
    split at hs <;> simp at hs
  · exact not_pageCrc_of_empty (fun n => hp _ n (by simp <;> decide)) hc
  · exact not_pageCrc_of_empty (fun n => hp _ n (by simp <;> decide)) hc

/-- The disk whose one blob is a blob of items of a journal with prefix `p` in `{p}-blobs`,
holding 64 zero bytes. -/
def zeroPage (p : String) : Disk :=
  oneBlob ⟨p ++ "-blobs", #[0, 0, 0, 0, 0, 0, 0, 0]⟩ (Array.replicate 64 0)

/-- No instance of `Fresh` takes, at a handle, the disk whose one blob of items holds zeros as a
torn image: a slot of length 0 never verifies, though the CRC-32C of no byte is 0. -/
theorem tornZeroPage_no_fresh {ops : Ops S' A' X C} (sp : Fresh ops)
    (h : ∀ a s w, sp.Rep a s w → ∃ v, sp.Torn s w v (zeroPage (ops.partition a.cfg))) :
    False := by
  refine no_fresh_of_torn sp (fun cfg => zeroPage (ops.partition cfg)) (fun cfg ps hc => ?_) h
  have hp : ∀ q n, q.length ≠ (ops.partition cfg ++ "-blobs").length →
      Metadata.blobBytes (zeroPage (ops.partition cfg)) q n = #[] := fun q n hq => by
    simp only [zeroPage, blobBytes_oneBlob, part_ne hq, ↓reduceIte]
  rcases hc with hc | hc | ⟨n, i, j, -, hs, hc⟩
  · exact not_crcEnds_of_empty (fun n => hp _ n (by simp <;> decide)) hc
  · exact not_pageCrc_of_empty (fun n => hp _ n (by simp <;> decide)) hc
  · rw [zeroPage, blobBytes_oneBlob] at hs hc
    split at hc
    · exact not_slotCrc_zeros _ (fun i hi => by simp) j hc
    · rename_i hne
      simp [hne] at hs

/-- No instance of `Spec` takes every disk as a torn image of the open. -/
theorem openTornAll_no_spec {ops : Ops S' A' X C} (sp : Spec ops)
    (h : ∀ cfg w u d, sp.OpenTorn cfg w u d) : False := by
  obtain ⟨-, cfg, w, -, -⟩ := sp.fresh_run
  exact Spec.openTorn_empty sp cfg w w (h cfg w w _)

/-! ### The exceptions are pinned by the storage model

`Live.torn_pin` and `Spec.open_torn_pin` pin an exception in a crash at world `v` to a crash
state of `v` with a unit that a reopen checks torn at `v` (`TornPinV`, `TornPin`). Bytes
alone cannot pin it: a checkpoint copy that a commit wrote whole passes the check of a reopen
with no coincidence. So the lax twin, whose exceptions are every disk that passes the check, is
no instance: `junkDisk` passes the check and no crash leaves it (`lax_open_refused`,
`lax_torn_refused`). Nor is a crash state of a world with nothing in flight and only SYNC writes
logged an exception: such a world tears no unit (`not_tornAt_settled`).
-/

/-- A disk that passes the check of a reopen of a journal with partition prefix `p` but that no
crash leaves: the left blob of its checkpoint holds a copy that verifies, and a resize of that
blob to its own length is still logged. -/
def junkFile (p : String) : File where
  name := some ⟨p ++ "-metadata", #[108, 101, 102, 116]⟩
  version := some 0
  durable := Commonware.Proofs.Metadata.Real.encCopy 0 []
  log := [.resize (Commonware.Proofs.Metadata.Real.encCopy 0 []).size]
  base := 0
  link := .settled
  tentative := false
  lease := .absent

/-- The disk of `junkFile` alone. -/
def junkDisk (p : String) : Disk where
  files := [junkFile p]
  parts := []

theorem junkDisk_crc (p : String) :
    Metadata.CrcEnds (Metadata.blobBytes (junkDisk p) (p ++ "-metadata") #[108, 101, 102, 116]) := by
  have hv : Metadata.blobBytes (junkDisk p) (p ++ "-metadata") #[108, 101, 102, 116] =
      Commonware.Proofs.Metadata.Real.encCopy 0 [] := by
    simp [Metadata.blobBytes, junkDisk, junkFile, Disk.find, Disk.lookup, File.visible,
      applyLog, Mutation.apply, applyResize_self]
  rw [hv]
  exact Commonware.Proofs.Metadata.Real.verifies_encCopy 0 []

theorem not_tornPin_junk {ops : Ops S' A' X C} {cfg : C} {v : World} (p : String) :
    ¬ TornPin ops cfg v (junkDisk p) :=
  not_tornPin_of_log (f := junkFile p) (by simp [junkDisk]) (by simp [junkFile])

/-- No instance of `Spec` takes every disk that passes the check of a reopen as an exception of
an open from `w`, in a crash at any world `u`. -/
theorem lax_open_refused {ops : Ops S' A' X C} (sp : Spec ops) (cfg : C) (w u : World)
    {ps : core.num.nonzero.NonZero U16} (hps : ops.pageSize cfg = pure ps) :
    ¬ ∀ d, CrcOf ops cfg d → sp.OpenTorn cfg w u d := fun hlax => by
  have hc : CrcOf ops cfg (junkDisk (ops.partition cfg)) :=
    ⟨ps, hps, .inl ⟨_, by simp [Metadata.blobNames], junkDisk_crc _⟩⟩
  exact not_tornPin_junk _ (sp.open_torn_pin cfg w u _ (hlax _ hc))

/-- No instance of `Live` takes every disk that passes the check of a reopen as an exception of
a sync or commit of a handle, in a crash at any world `v`. -/
theorem lax_torn_refused {ops : Ops S' A' X C} (sp : Live ops) {a : View A' C} {s : S'}
    {w : World} (v : World) (h : sp.Rep a s w) {ps : core.num.nonzero.NonZero U16}
    (hps : ops.pageSize a.cfg = pure ps) : ¬ ∀ d, CrcOf ops a.cfg d → sp.Torn s w v d :=
  fun hlax => by
    have hc : CrcOf ops a.cfg (junkDisk (ops.partition a.cfg)) :=
      ⟨ps, hps, .inl ⟨_, by simp [Metadata.blobNames], junkDisk_crc _⟩⟩
    exact not_tornPin_junk _ (sp.torn_pin a s w v _ h (hlax _ hc)).tornPin

end exceptions

end Commonware.Proofs.Interface.Journal.Mutants

/-! ## The statements of the fixed journal interface name no private code -/

#interface_statements
  Commonware.Proofs.Interface.JournalSpec
  Commonware.Proofs.Interface.Journal.Real.realLive
  Commonware.Proofs.Interface.Journal.Real.live_script_real
  Commonware.Proofs.Interface.Journal.Real.realAppends
  Commonware.Proofs.Interface.Journal.Real.append_script_real
  Commonware.Proofs.Interface.Journal.Real.realFresh
  Commonware.Proofs.Interface.Journal.Real.script_healthy_real
  Commonware.Proofs.Interface.Journal.Real.init_runs_real
