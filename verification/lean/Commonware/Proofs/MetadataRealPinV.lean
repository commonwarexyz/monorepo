import Commonware.Proofs.MetadataRealPin
import Commonware.Proofs.MetadataRealStarted

/-!
# The exception of a commit, bounded at the interface

The clauses of the generated store excuse a cut of a crash state of a commit by `tornCutAt`: it
shows a prefix of a torn image of the commit whose CRC-32C verifies. Here that exception is
bounded by the storage model in every world the call passes through: the crash state holds on
the target blob a copy that no whole crash of that world leaves (`TornAt`), and the cut holds a
prefix of it that passes the check of a reopen (`CutTornIn`, `PinV`,
`Interface/MetadataSpec.lean`). A crash state is a cut of itself, so this bounds the crash
states too.

```text
 cut d' of a crash state d of a visited world v   from
 reopens to the synced entries                    the clause of the call (CommitCrash)
 reopens to the entries of the commit             the clause of the call (CommitCrash)
 tornCutAt s w d'                                 the clause, then PinCutAt s w v: d holds a
                                                  target copy torn in v, d' a prefix of it
```

`PinCutAt` holds in every world of the shape of the commit: the target copy of such a crash
state is neither copy (the cut shows a prefix that is neither, or the reset cut a copy that
fails validation, which neither copy does) and has at least twelve bytes. No world where the
commit landed or that only shows crash states of the world before has such a crash state.

A handle that keeps the completion of a started sync whose reply is Ok first awaits it. The
await visits the world of the handle and the world one oracle answer later, where every cut of
every crash state reopens to the synced entries, then the call runs on the quiet handle.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Buf (CellBlind)
open commonware_storage.metadata.storage (Metadata)

variable {s : Store} {w v : World}

/-- The pin of the cuts of the commit of `s` from `w` in world `v`: every crash state of `v` a
cut of which shows a prefix of a torn image of the commit (`tornCutAt`) is torn at `v` on the
target blob. -/
def PinCutAt (s : Store) (w v : World) : Prop :=
  PinAtP (fun d => ∃ d', CutC s._0.partition d d' ∧ tornCutAt s w d') s v

/-- A crash state a cut of which shows a prefix of a torn image of the commit holds at least
twelve bytes on the target blob, and neither the old copy nor the new one, or a copy that fails
validation. -/
theorem cutTorn_target {d d' : Disk} (hc : CutC s._0.partition d d') (ht : tornCutAt s w d') :
    12 ≤ (copyBytes d s._0.partition (tgt s._0)).size ∧
      ((copyBytes d s._0.partition (tgt s._0) ≠ copiesOf w s._0 (tgt s._0) ∧
          copyBytes d s._0.partition (tgt s._0) ≠ newBytes s._0) ∨
        image (copyBytes d s._0.partition (tgt s._0)) = .invalid) := by
  obtain ⟨-, hv, hne_old, hne_new, -, -⟩ := ht
  rcases hc (tgt s._0) (tgt_lt_two _) with e | ⟨himg, m, -, e⟩
  · rw [e] at hv hne_old hne_new
    exact ⟨hv.1, .inl ⟨hne_old, hne_new⟩⟩
  · refine ⟨?_, .inr himg⟩
    have := hv.1
    rw [e, Array.size_extract] at this
    omega

/-- A copy that loads is no copy that fails validation. -/
theorem ne_of_loads {b c : Bytes} (hb : Loads b) (hc : image c = .invalid) : c ≠ b := by
  rintro rfl
  obtain ⟨ver, raw, h⟩ := hb
  rw [h] at hc
  cases hc

/-- The new copy of a commit loads. -/
theorem loads_newBytes (x : InnerS) : Loads (newBytes x) :=
  ⟨_, _, image_encCopy _ _⟩

/-- No crash state of the world of a live handle has a cut that shows a prefix of a torn image
of its next commit: the target blob holds the old copy, which loads. -/
theorem Live.not_cutTorn (hl : Live s w) {d d' : Disk} (hd : crashStates w d)
    (hc : CutC s._0.partition d d') (ht : tornCutAt s w d') : False := by
  have ho := hl.copyBytes_tgt hd
  rcases (cutTorn_target hc ht).2 with ⟨hne, -⟩ | himg
  · exact hne ho
  · exact ne_of_loads (hl.valid.loads _ (tgt_lt_two _)) himg ho

/-- The commit that a call on a live handle starts keeps the pin of the cuts in every world of
its shape and in every world where it landed. -/
theorem commitsV_pinCut (s : Store) (w : World) : CommitsV (PinCutAt s w) s w := by
  intro s1 w1 h1 hi1 _ _ hcp
  have hnew : newBytes s1._0 = newBytes s._0 := by rcases h1 with rfl | rfl <;> rfl
  have htgt : tgt s1._0 = tgt s._0 := by rcases h1 with rfl | rfl <;> rfl
  have hpart : s1._0.partition = s._0.partition := by rcases h1 with rfl | rfl <;> rfl
  have hunit : tgtUnit s1 = tgtUnit s := by rcases h1 with rfl | rfl <;> rfl
  refine ⟨fun v hc d hd ⟨d', hcut, ht⟩ => ?_, fun v hl d hd ⟨d', hcut, ht⟩ => ?_⟩
  · obtain ⟨hsz, hne⟩ := cutTorn_target hcut ht
    have hold : copyBytes d s1._0.partition (tgt s1._0) ≠ oldBytes w1 s1._0 := by
      rw [hpart, htgt]
      show _ ≠ copiesOf w1 s1._0 (tgt s1._0)
      rw [htgt, hcp _ (tgt_lt_two _)]
      rcases hne with ⟨h, -⟩ | himg
      · exact h
      · have hl := hi1.valid.loads (tgt s1._0) (tgt_lt_two _)
        rw [htgt, hcp _ (tgt_lt_two _)] at hl
        exact ne_of_loads hl himg
    have hnw : copyBytes d s1._0.partition (tgt s1._0) ≠ newBytes s1._0 := by
      rw [hpart, htgt, hnew]
      rcases hne with ⟨-, h⟩ | himg
      · exact h
      · exact ne_of_loads (loads_newBytes _) himg
    have h := hc.tornAt_tgt_of hi1 hd hold hnw (by rw [hpart, htgt]; omega)
    rw [hunit] at h
    exact h
  · have hn := hl.copyBytes_tgt hi1 hd
    rw [hpart, htgt, hnew] at hn
    rcases (cutTorn_target hcut ht).2 with ⟨-, h⟩ | himg
    · exact absurd hn h
    · exact absurd hn (ne_of_loads (loads_newBytes _) himg)

/--
The exception of a cut of the commit `Metadata::sync` starts, bounded in the world it is in: in
every world the run passes through, also of a run that never returns, every crash state a cut
of which shows a prefix of a torn image of the commit (`tornCutAt s w`) holds on the target
blob a copy that no whole crash of that world leaves.

Premises: a live handle (idle, busy or failed) with room for one more version, a store that fits
one blob page (at most 240 entries, a limit of the proofs), a tame start world. A statement
about every visited world: no outcome is named.
-/
theorem sync_pin_cut_real (s : Store) (w : World) (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) (ht : Tame w) :
    (Metadata.sync.closure_0 s).Always (PinCutAt s w) w :=
  sync_live_alwaysW s w hl hroom hs ht (pinAtP_cellBlind _ s)
    (fun v t v' id hi hx h => pinAtP_close v t v' id hi hx h)
    (fun _ _ hsub d hd ⟨_, hcut, htc⟩ => (hl.not_cutTorn (hsub d hd) hcut htc).elim)
    (commitsV_pinCut s w)

/-- The exception of a cut of the commit `Metadata::start_sync` starts, bounded as in
`sync_pin_cut_real`. Premises: those of `sync_pin_cut_real`. -/
theorem start_pin_cut_real (s : Store) (w : World) (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) (ht : Tame w) :
    (Metadata.start_sync.closure_0 s).Always (PinCutAt s w) w :=
  start_live_alwaysW s w hl hroom hs ht (pinAtP_cellBlind _ s)
    (fun v t v' id hi hx h => pinAtP_close v t v' id hi hx h)
    (fun _ _ hsub d hd ⟨_, hcut, htc⟩ => (hl.not_cutTorn (hsub d hd) hcut htc).elim)
    (commitsV_pinCut s w)

end Commonware.Proofs.Metadata.Real

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

variable {a : View U64 V64 Unit} {s : Store} {w : World}

/-- The world of a handle: every cut of every crash state reopens to the synced entries. -/
theorem pinV_of_rep (h : RealRep a s w) : PinV opensC durableAt cutC a.cfg [a] w := by
  obtain ⟨-, hc⟩ := rep_clause a s w h
  exact fun d hd d' hd' => .inl ⟨a, List.mem_singleton_self a, .inl (hc d hd d' hd')⟩

/-- A world of a commit from `a` whose exception of a cut is bounded there (`PinCutAt`) meets
the pin. -/
theorem pinV_of_commit {v : World} {T : Disk → Prop} (hp : s._0.partition = a.cfg.partition)
    (hc : SafeAt (CommitCrash opensC durableAt cutC a T (tornCutAt s w)) v)
    (hq : PinCutAt s w v) : PinV opensC durableAt cutC a.cfg [a] v := by
  intro d hd d' hcut
  rcases (hc.2 d hd).2 d' hcut with h1 | h1 | h1
  · exact .inl ⟨a, List.mem_singleton_self a, .inl h1⟩
  · exact .inl ⟨a, List.mem_singleton_self a, .inr h1⟩
  · have hcut' : CutC s._0.partition d d' := by rw [hp]; exact hcut
    have hT := hq d hd ⟨d', hcut', h1⟩
    refine .inr ⟨nameOf (tgt s._0), ?_, ?_, ?_, ?_⟩
    · rcases (by have := tgt_lt_two s._0; omega : tgt s._0 = 0 ∨ tgt s._0 = 1) with h | h <;>
        simp [h, nameOf, blobNames]
    · rw [← hp]
      exact h1.2.1
    · rw [← hp]
      exact hT
    · rw [← hp]
      rcases hcut' (tgt s._0) (tgt_lt_two _) with e | ⟨-, m, -, e⟩
      · refine ⟨(copyBytes d s._0.partition (tgt s._0)).size, ?_⟩
        show copyBytes d' s._0.partition (tgt s._0) =
          (copyBytes d s._0.partition (tgt s._0)).extract 0
            (copyBytes d s._0.partition (tgt s._0)).size
        rw [e, Array.extract_size]
      · exact ⟨m, e⟩

/-- `sync` on a handle of `RealRep`: the pin in every world the call passes through. -/
theorem sync_pinV_rep (h : RealRep a s w) (hf : Fits240 a.map) (hr : 0 < a.room) :
    (Metadata.sync.closure_0 s).Always (PinV opensC durableAt cutC a.cfg [a]) w := by
  have hs : (Metadata.sync.closure_0 s).Always _ w := (sync_clause a s w h hf hr).2
  obtain ⟨hi, hm, hp, hroom, ht, -⟩ := h
  have hsmall : Small s._0 := small_of_fits hi.valid (hm ▸ hf)
  have hh : 0 < (absOf s).headroom := by omega
  exact (hs.and (sync_pin_cut_real s w (.inl hi) hh hsmall ht)).mono fun _ h =>
    pinV_of_commit hp h.1 h.2

/-- `start_sync` on a handle of `RealRep`: the pin in every world the call passes through. -/
theorem start_pinV_rep (h : RealRep a s w) (hf : Fits240 a.map) (hr : 0 < a.room) :
    (Metadata.start_sync.closure_0 s).Always (PinV opensC durableAt cutC a.cfg [a]) w := by
  have hs : (Metadata.start_sync.closure_0 s).Always _ w := (start_clauseI a s w h hf hr).2
  obtain ⟨hi, hm, hp, hroom, ht, -⟩ := h
  have hsmall : Small s._0 := small_of_fits hi.valid (hm ▸ hf)
  have hh : 0 < (absOf s).headroom := by omega
  exact (hs.and (start_pin_cut_real s w (.inl hi) hh hsmall ht)).mono fun _ h =>
    pinV_of_commit hp h.1 h.2

/--
`Metadata::sync` on a handle of the interface: in every world the call passes through, also on
a run that never returns, every cut of every crash state reopens to the synced entries or to the
entries of the handle, or holds a copy that passes the check of a reopen and is a prefix of a
copy that the crash state holds torn in that world (`PinV`). The outcomes are those of
`sync_clauseD`.

Premises: the handle stands for view `a` (`RealRepD`), its entries fit one blob page (at most
240 keys, a limit of the proofs) and it has room for a commit.
- Ok, Err, crash: as `sync_clauseD`.
- panic, divergence: never.
-/
theorem sync_pinV_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w)
    (hf : Fits240 a.map) (hr : 0 < a.room) :
    wpv (PinV opensC durableAt cutC a.cfg [a]) (call ((realOps Storage U64 V64 Unit).sync s))
      (syncPost RealRepD opensC durableAt cutC a (tornAt s w) (tornCutAt s w)) w := by
  refine ⟨(sync_clauseD a s w h hf hr).1, ?_⟩
  show (Metadata.sync.closure_0 s).Always _ w
  rcases h with h | ⟨t, hd, h⟩
  · exact sync_pinV_rep h hf hr
  · have hk : wpv (PinV opensC durableAt cutC a.cfg [a]) (Metadata.sync.closure_0 (quietS s))
        (syncPost RealRep opensC durableAt cutC a (tornAt (quietS s) (w.skip 1))
          (tornCutAt (quietS s) (w.skip 1))) (w.skip 1) :=
      ⟨(sync_clause a (quietS s) (w.skip 1) (h.skip 1) hf hr).1, sync_pinV_rep (h.skip 1) hf hr⟩
    have hw : wpv (PinV opensC durableAt cutC a.cfg [a]) (syncSome s (completionOf t))
        (syncPost RealRep opensC durableAt cutC a (tornAt (quietS s) (w.skip 1))
          (tornCutAt (quietS s) (w.skip 1))) w :=
      wpv_await_done hd.idle hd.reply _ (pinV_of_rep h) (pinV_of_rep (h.skip 1))
        (commitCrash_of_rep (h.skip 1) _ _) hk
    exact (always_sync_some hd.stored).mpr hw.2

/-- `Metadata::start_sync` on a handle of the interface: the pin of `sync_pinV_clauseD` in
every world the call passes through. Premises and outcomes: those of `start_sync_clauseD`. -/
theorem start_pinV_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w)
    (hf : Fits240 a.map) (hr : 0 < a.room) :
    (call ((realOps Storage U64 V64 Unit).start_sync s)).Always
      (PinV opensC durableAt cutC a.cfg [a]) w := by
  show (Metadata.start_sync.closure_0 s).Always _ w
  rcases h with h | ⟨t, hd, h⟩
  · exact start_pinV_rep h hf hr
  · have hk : wpv (PinV opensC durableAt cutC a.cfg [a]) (Metadata.start_sync.closure_0 (quietS s))
        (startPost opensC durableAt RealStarted cutC a (tornAt (quietS s) (w.skip 1))
          (tornCutAt (quietS s) (w.skip 1))) (w.skip 1) :=
      ⟨(start_clauseI a (quietS s) (w.skip 1) (h.skip 1) hf hr).1,
        start_pinV_rep (h.skip 1) hf hr⟩
    have hw : wpv (PinV opensC durableAt cutC a.cfg [a]) (startSyncSome s (completionOf t))
        (startPost opensC durableAt RealStarted cutC a (tornAt (quietS s) (w.skip 1))
          (tornCutAt (quietS s) (w.skip 1))) w :=
      wpv_await_done hd.idle hd.reply _ (pinV_of_rep h) (pinV_of_rep (h.skip 1))
        (commitCrash_of_rep (h.skip 1) _ _) hk
    exact (always_start_sync_some hd.stored).mpr hw.2

/-- `Metadata::put_sync`: the pin of `sync_pinV_clauseD` for the entries after the put. -/
theorem put_sync_pinV_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (v : V64) (h : RealRepD a s w) (hf : Fits240 (setKey a.map k (some v))) (hr : 0 < a.room) :
    (call ((realOps Storage U64 V64 Unit).put_sync s k v)).Always
      (PinV opensC durableAt cutC a.cfg [a.step (.put k v)]) w := by
  have hs := sync_pinV_clauseD (a.step (.put k v)) (putS s k v) w (rep_putSD h k v) hf hr
  obtain ⟨cb, hv⟩ := h.validAt
  show (commonware_storage.metadata.storage.Metadata.put_sync.closure_0 s k v).Always _ w
  exact ((put_sync_wpv s k v hv).mpr hs).2

/-- `Metadata::upsert_sync`: the pin of `sync_pinV_clauseD` for the entries after the update,
for a closure that stores `g x` for the value `x` it is given, with any drop `d`. -/
theorem upsert_sync_pinV_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (g : V64 → V64) (d : M Unit) (h : RealRepD a s w)
    (hf : Fits240 (setKey a.map k (some (g ((a.map k).getD ⟨0⟩))))) (hr : 0 < a.room) :
    (call ((realOps Storage U64 V64 Unit).upsert_sync s k ⟨fun x => pure ((), g x), d⟩)).Always
      (PinV opensC durableAt cutC a.cfg [a.step (.put k (g ((a.map k).getD ⟨0⟩)))]) w := by
  have hm : stagedOf s._0 = a.map := h.staged
  have hs := sync_pinV_clauseD _ _ w (rep_putSD h k (g ((a.map k).getD ⟨0⟩))) hf hr
  obtain ⟨cb, hv⟩ := h.validAt
  have hw : wpv (PinV opensC durableAt cutC a.cfg [a.step (.put k (g ((a.map k).getD ⟨0⟩)))])
      (commonware_storage.metadata.storage.Metadata.upsert_sync.closure_0 s k
        ⟨fun x => pure ((), g x), d⟩)
      (syncPost RealRepD opensC durableAt cutC (a.step (.put k (g ((a.map k).getD ⟨0⟩))))
        (tornAt (putS s k (g ((a.map k).getD ⟨0⟩))) w)
        (tornCutAt (putS s k (g ((a.map k).getD ⟨0⟩))) w)) w := by
    rw [upsert_sync_wpv s k g d hv, hm]
    exact hs
  exact hw.2

end Commonware.Proofs.Interface.Metadata.Real
