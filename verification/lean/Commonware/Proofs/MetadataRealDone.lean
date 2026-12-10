import Commonware.Proofs.MetadataRealClauses
import Commonware.Proofs.MetadataRealDestroyClause
import Commonware.Proofs.MetadataRealDestroyHealthy
import Commonware.Proofs.MetadataRealRetain
import Commonware.Proofs.MetadataRealVersions
import Commonware.Proofs.MetadataRealLiveDestroy
import Commonware.Proofs.MetadataRealStartRun

/-!
# The handle after the caller awaited the handle of its started sync

`start_sync` keeps the completion of the sync it starts, and the handle it returns awaits the
same ticket (storage.rs:585-593). Once the caller has awaited that handle with Ok, the reply of
the ticket is stored and nothing is pending, and the store keeps the completion until its next
`sync`, `start_sync` or `destroy` awaits it again (storage.rs:345-355).

```text
 RealRepD a s w    RealRep a s w                       the store keeps no completion
                   or DoneAt s w t and                 it keeps the completion of ticket t,
                      RealRep a (quietS s) w           whose stored reply is Ok
```

`RealRepD` is the handle relation of the instance (Interface/MetadataReal.lean). Every clause of
`RealRep` holds of it: a call without I/O does not read the completion, and a call with I/O first
awaits it, which returns the stored Ok one oracle answer later, or the process dies there with
nothing changed.
-/

namespace Commonware.Proofs.Interface.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata (Entries setKey MError Ops realOps)
open Commonware.Proofs.Metadata.Real
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)

/-! ## The relation -/

/-- The store keeps the completion of the started sync of ticket `t`, whose stored reply is Ok,
and nothing is pending. -/
structure DoneAt (s : Store) (w : World) (t : Nat) : Prop where
  stored : s._0.state.pending = some (completionOf t)
  idle : w.pending = []
  reply : w.reply? t = some (.unit (.Ok ()))

/-- The handle `s` in world `w` stands for view `a`: as `RealRep`, or it keeps the completion of a
started sync whose stored reply is Ok and stands for `a` without it. -/
def RealRepD (a : View U64 V64 Unit) (s : Store) (w : World) : Prop :=
  RealRep a s w ∨ ∃ t, DoneAt s w t ∧ RealRep a (quietS s) w

variable {a : View U64 V64 Unit} {s : Store} {w : World}

theorem RealRepD.staged (h : RealRepD a s w) : stagedOf s._0 = a.map := by
  rcases h with h | ⟨t, -, h⟩
  · exact h.2.1
  · exact h.2.1

theorem RealRepD.partition (h : RealRepD a s w) : s._0.partition = a.cfg.partition := by
  rcases h with h | ⟨t, -, h⟩
  · exact h.2.2.1
  · exact h.2.2.1

/-- A handle stands for its view one oracle answer later: the answer is no request. -/
theorem RealRep.skip (h : RealRep a s w) (n : Nat) : RealRep a s (w.skip n) := by
  obtain ⟨hl, hm, hp, hr, ht, hc⟩ := h
  refine ⟨hl.congr rfl hl.idle (Fresh.skip hl.fresh n) rfl, hm, hp, hr,
    Tame.congr (w := w) rfl rfl ht, fun d hd => hc d ?_⟩
  exact (crashStates_congr rfl rfl d).mp hd

/-- Every crash state of a handle's world reopens to the synced entries: a crash state of every
commit from it, whatever its exceptions. -/
theorem commitCrash_of_rep {x : Store} {v : World} (h : RealRep a x v) (T T' : Disk → Prop) :
    SafeAt (CommitCrash opensC durableAt cutC a T T') v := by
  obtain ⟨ht, hc⟩ := rep_clause a x v h
  exact ⟨ht, fun d hd =>
    ⟨.inl (hc d hd d (CutC.refl _ d)), fun d' hd' => .inl (hc d hd d' hd')⟩⟩

/-- A done handle stands for the view of its quiet handle. -/
theorem repD_of_quiet {x : Store} {t : Nat} (hd : DoneAt x w t) (h : RealRep a (quietS x) w) :
    RealRepD a x w :=
  .inr ⟨t, hd, h⟩

/-- A done handle is valid as its quiet handle is: validity reads no completion. -/
theorem validAt_of_quietI {x : InnerS} {cb : Copies} (hv : ValidAt (quietI x) cb) : ValidAt x cb :=
  ⟨hv.two, hv.cursor, hv.sorted, hv.next, hv.wins, hv.step, hv.koc, hv.sub, hv.size, hv.ver,
    hv.fresh, hv.loads⟩

/-! ## The await of a stored Ok -/

/-- The await of the completion of ticket `t`, whose reply is stored Ok with nothing pending,
then `k`: the process dies at the await, or `k` runs one oracle answer later. -/
theorem wpv_await_done {α : Type} {V : World → Prop} {Q : Post α} {t : Nat}
    (hp : w.pending = []) (hr : w.reply? t = some (.unit (.Ok ())))
    (k : RRes Unit → M α) (hV : V w) (hV1 : V (w.skip 1)) (hc : Q.crash (w.skip 1))
    (hk : wpv V (k (.Ok ())) Q (w.skip 1)) : wpv V ((completionOf t).fut >>= k) Q w := by
  rw [completion_fut, bind_assoc, wpv_bind]
  show wpv V (M.lift (.op (.wait t) .ret)) _ w
  rw [wpv_op, Commonware.Proofs.Metadata.Real.exec_wait_stored hp hr]
  refine ⟨hV, ?_⟩
  by_cases h1 : w.tape w.pos = 1
  · simp only [h1, ite_true, Post.bindV_crash]
    exact ⟨hc, hV1⟩
  · simp only [h1, ite_false, Post.bindV_ok]
    refine ⟨?_, hV1⟩
    rw [replyTail_ok, pure_bind]
    exact hk

/-- `wpv_await_done` for `wp`. -/
theorem wp_await_done {α : Type} {Q : Post α} {t : Nat}
    (hp : w.pending = []) (hr : w.reply? t = some (.unit (.Ok ())))
    (k : RRes Unit → M α) (hc : Q.crash (w.skip 1)) (hk : wp (k (.Ok ())) Q (w.skip 1)) :
    wp ((completionOf t).fut >>= k) Q w :=
  (wpv_await_done (V := fun _ => True) hp hr k trivial trivial hc ⟨hk, fun _ _ => trivial⟩).1

/-- The await on a healthy run: the process does not die there. -/
theorem wph_await_done {α : Type} {Q : Post α} {t : Nat}
    (hp : w.pending = []) (hr : w.reply? t = some (.unit (.Ok ())))
    (k : RRes Unit → M α) (hk : wph (k (.Ok ())) Q (w.skip 1)) :
    wph ((completionOf t).fut >>= k) Q w := by
  rw [completion_fut, bind_assoc]
  refine wph_bind fun hh => ?_
  have hx := (M.healthy_op (.wait t) w).mp hh
  show wp (M.lift (.op (.wait t) .ret)) _ w
  rw [wp_op, Commonware.Proofs.Metadata.Real.exec_wait_stored hp hr]
  have hb : w.background (fun p => p.ticket != t) w.pending.length = w :=
    World.background_of_all_false _ (by simp [hp])
  have h0 := hx.2.1
  rw [hb] at h0
  have h1 : w.tape w.pos ≠ 1 := by
    have : w.tape w.pos = 0 := h0
    omega
  simp only [h1, ite_false, Post.bindH]
  show wph (replyTail (.unit (.Ok ())) >>= k) Q (w.skip 1)
  rw [replyTail_ok, pure_bind]
  exact hk

/-! ## The calls without I/O

They do not read the completion: on a done handle each returns what it returns on the quiet
handle, and the handle it returns keeps the completion. -/

/-- Two pure computations are equal only with the same value. -/
theorem pure_injD {α : Type} {x y : α} (h : (pure x : M α) = pure y) : x = y := by
  have h1 := congrArg (fun m => M.result m World.init) h
  simp only [M.result_pure, Outcome.ok.injEq] at h1
  exact h1.1

theorem putS_pending (x : Store) (k : U64) (v : V64) :
    (putS x k v)._0.state.pending = x._0.state.pending := by
  unfold putS; dsimp only; split <;> rfl

theorem removeS_pending (x : Store) (k : U64) :
    (removeS x k)._0.state.pending = x._0.state.pending := by
  unfold removeS; dsimp only; split <;> rfl

theorem retainS_pending (x : Store) (p : U64 → V64 → Bool) :
    (retainS x p)._0.state.pending = x._0.state.pending := by
  unfold retainS; split <;> rfl

theorem quietS_putS (x : Store) (k : U64) (v : V64) :
    quietS (putS x k v) = putS (quietS x) k v := by
  by_cases hc : (Std.Collections.insertEntry k v x._0.map.entries).1.isSome = true
  · have h2 : (Std.Collections.insertEntry k v (quietS x)._0.map.entries).1.isSome = true := hc
    simp only [putS, hc, h2, ite_true]
    rfl
  · have h2 : ¬ (Std.Collections.insertEntry k v (quietS x)._0.map.entries).1.isSome = true := hc
    simp only [putS, hc, h2]
    rfl

theorem quietS_removeS (x : Store) (k : U64) : quietS (removeS x k) = removeS (quietS x) k := by
  by_cases hc : (Std.Collections.removeEntry k x._0.map.entries).1.isSome = true
  · have h2 : (Std.Collections.removeEntry k (quietS x)._0.map.entries).1.isSome = true := hc
    simp only [removeS, hc, h2, ite_true]
    rfl
  · have h2 : ¬ (Std.Collections.removeEntry k (quietS x)._0.map.entries).1.isSome = true := hc
    simp only [removeS, hc, h2]
    rfl

theorem quietS_clearedS (x : Store) : quietS (clearedS x) = clearedS (quietS x) := rfl

theorem quietS_retainS (x : Store) (p : U64 → V64 → Bool) :
    quietS (retainS x p) = retainS (quietS x) p := by
  by_cases hc : (kept p x._0.map.entries).length = x._0.map.entries.length
  · have h2 : (kept p (quietS x)._0.map.entries).length = (quietS x)._0.map.entries.length := hc
    simp only [retainS, hc, h2, ite_true]
    rfl
  · have h2 : ¬ (kept p (quietS x)._0.map.entries).length = (quietS x)._0.map.entries.length :=
      hc
    simp only [retainS, hc, h2, ite_false]
    rfl

theorem quietS_getMutS (x : Store) (k : U64) : quietS (getMutS x k) = getMutS (quietS x) k := by
  unfold getMutS
  simp only [quietS_inner, stagedOf_quietI]
  split
  · exact quietS_putS x k _
  · rfl

theorem quietS_getMutWb (x : Store) (k : U64) (v : V64) :
    quietS (getMutWb x k v) = getMutWb (quietS x) k v := by
  unfold getMutWb
  simp only [quietS_inner, stagedOf_quietI]
  split
  · exact quietS_putS x k v
  · rfl

theorem DoneAt.put {x : Store} {t : Nat} (hd : DoneAt x w t) (k : U64) (v : V64) :
    DoneAt (putS x k v) w t := ⟨by rw [putS_pending]; exact hd.stored, hd.idle, hd.reply⟩

theorem DoneAt.remove {x : Store} {t : Nat} (hd : DoneAt x w t) (k : U64) :
    DoneAt (removeS x k) w t := ⟨by rw [removeS_pending]; exact hd.stored, hd.idle, hd.reply⟩

theorem DoneAt.clear {x : Store} {t : Nat} (hd : DoneAt x w t) : DoneAt (clearedS x) w t :=
  ⟨hd.stored, hd.idle, hd.reply⟩

theorem DoneAt.retain {x : Store} {t : Nat} (hd : DoneAt x w t) (p : U64 → V64 → Bool) :
    DoneAt (retainS x p) w t := ⟨by rw [retainS_pending]; exact hd.stored, hd.idle, hd.reply⟩

theorem DoneAt.getMut {x : Store} {t : Nat} (hd : DoneAt x w t) (k : U64) :
    DoneAt (getMutS x k) w t := by
  unfold getMutS
  split
  · exact hd.put k _
  · exact hd

theorem DoneAt.writeBack {x : Store} {t : Nat} (hd : DoneAt x w t) (k : U64) (v : V64) :
    DoneAt (getMutWb x k v) w t := by
  unfold getMutWb
  split
  · exact hd.put k v
  · exact hd

/-- `rep_clause` at `RealRepD`. -/
theorem rep_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w) :
    SafeAt (Settled cutC a.cfg (Reopens opensC durableAt a.cfg a.synced)) w := by
  rcases h with h | ⟨t, -, h⟩
  · exact rep_clause a s w h
  · exact rep_clause a (quietS s) w h

/-- `torn_clause` at `RealRepD`: the torn image does not read the completion. -/
theorem torn_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (d : Disk)
    (h : RealRepD a s w) (ht : tornAt s w d) :
    ∃ n ∈ blobNames, CrcEnds (blobBytes d a.cfg.partition n) := by
  rcases h with h | ⟨t, -, h⟩
  · exact torn_clause a s w d h ht
  · exact torn_clause a (quietS s) w d h ht

/-- `init_clause` at `RealRepD`. -/
theorem init_clauseD (ctx : Storage) (cfg : Config Unit) (w : World) (hi : w.pending = [])
    (hf : w.Fresh) (hwf : w.disk.WellFormed) (hs : CrashSafe (opensC cfg) w) :
    wpv (SafeAt (InitCrash cutC cfg w))
      (call ((realOps Storage U64 V64 Unit).init ctx cfg))
      (initPost RealRepD durableAt cutC roomAt cfg w) w := by
  refine wpv_mono (init_clause ctx cfg w hi hf hwf hs) ?_ id (fun _ h => h) id (fun _ h => h)
  intro r w' hr
  cases r with
  | Ok x =>
    obtain ⟨d, hd, h⟩ := hr
    exact ⟨d, hd, .inl h⟩
  | Err e => exact hr

/-- `get_clause` at `RealRepD`. -/
theorem get_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (h : RealRepD a s w) : (realOps Storage U64 V64 Unit).get s k = pure (a.map k) := by
  show Metadata.get s k = pure (a.map k)
  rw [get_eq, h.staged]

/-- `put_clause` at `RealRepD`. -/
theorem put_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64) (v : V64)
    (h : RealRepD a s w) :
    ∃ s', (realOps Storage U64 V64 Unit).put s k v = pure (a.map k, s') ∧
      RealRepD (a.step (.put k v)) s' w := by
  rcases h with h | ⟨t, hd, h⟩
  · obtain ⟨s', he, hr⟩ := put_clause a s w k v h
    exact ⟨s', he, .inl hr⟩
  · refine ⟨putS s k v, ?_, repD_of_quiet (hd.put k v) ?_⟩
    · show Metadata.put s k v = _
      rw [put_eq s k v (validAt_of_quietI h.1.valid), ← h.2.1]
      rfl
    · rw [quietS_putS]
      exact rep_putS a (quietS s) w k v h

/-- `remove_clause` at `RealRepD`. -/
theorem remove_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (h : RealRepD a s w) :
    ∃ s', (realOps Storage U64 V64 Unit).remove s k = pure (a.map k, s') ∧
      RealRepD (a.step (.remove k)) s' w := by
  rcases h with h | ⟨t, hd, h⟩
  · obtain ⟨s', he, hr⟩ := remove_clause a s w k h
    exact ⟨s', he, .inl hr⟩
  · obtain ⟨s', he, hr⟩ := remove_clause a (quietS s) w k h
    have he' : Metadata.remove (quietS s) k = pure (a.map k, s') := he
    rw [remove_eq] at he'
    have hs' : removeS (quietS s) k = s' := (Prod.mk.inj (pure_injD he')).2
    refine ⟨removeS s k, ?_, repD_of_quiet (hd.remove k) ?_⟩
    · show Metadata.remove s k = _
      rw [remove_eq, ← h.2.1]
      rfl
    · rw [quietS_removeS, hs']
      exact hr

/-- `clear_clause` at `RealRepD`. -/
theorem clear_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w) :
    ∃ s', (realOps Storage U64 V64 Unit).clear s = pure ((), s') ∧
      RealRepD (a.step .clear) s' w := by
  rcases h with h | ⟨t, hd, h⟩
  · obtain ⟨s', he, hr⟩ := clear_clause a s w h
    exact ⟨s', he, .inl hr⟩
  · obtain ⟨s', he, hr⟩ := clear_clause a (quietS s) w h
    have he' : Metadata.clear (quietS s) = pure ((), s') := he
    rw [storeClear_eq] at he'
    have hs' : clearedS (quietS s) = s' := (Prod.mk.inj (pure_injD he')).2
    refine ⟨clearedS s, storeClear_eq s, repD_of_quiet hd.clear ?_⟩
    rw [quietS_clearedS, hs']
    exact hr

/-- `get_mut_clause` at `RealRepD`. -/
theorem get_mut_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (h : RealRepD a s w) :
    ∃ wb s', (realOps Storage U64 V64 Unit).get_mut s k = pure (a.map k, wb, s') ∧
      RealRepD a s' w ∧ ∀ x v, a.map k = some x → ∃ s'', wb v = pure s'' ∧
        RealRepD (a.step (.put k v)) s'' w := by
  rcases h with h | ⟨t, hd, h⟩
  · obtain ⟨wb, s', he, hr, hw⟩ := get_mut_clause a s w k h
    refine ⟨wb, s', he, .inl hr, fun x v hx => ?_⟩
    obtain ⟨s'', hs'', hr''⟩ := hw x v hx
    exact ⟨s'', hs'', .inl hr''⟩
  · obtain ⟨wb, s', he, hr, hw⟩ := get_mut_clause a (quietS s) w k h
    have hv := h.1.valid
    have he' : Metadata.get_mut (quietS s) k = pure (a.map k, wb, s') := he
    rw [getMut_eq (quietS s) k hv] at he'
    have hp := Prod.mk.inj (pure_injD he')
    have hp2 := Prod.mk.inj hp.2
    refine ⟨fun v => pure (getMutWb s k v), getMutS s k, ?_, ?_, fun x v hx => ?_⟩
    · show Metadata.get_mut s k = _
      rw [getMut_eq s k (validAt_of_quietI hv), ← h.2.1]
      rfl
    · refine repD_of_quiet (hd.getMut k) ?_
      rw [quietS_getMutS, hp2.2]
      exact hr
    · obtain ⟨s'', hs'', hr''⟩ := hw x v hx
      refine ⟨getMutWb s k v, rfl, repD_of_quiet (hd.writeBack k v) ?_⟩
      have hw' : (pure (getMutWb (quietS s) k v) : M Store) = pure s'' := by
        rw [← hs'', ← hp2.1]
      rw [quietS_getMutWb, pure_injD hw']
      exact hr''

/-- `upsert_clause` at `RealRepD`. -/
theorem upsert_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64) (g : V64 → V64)
    (d : M Unit)
    (h : RealRepD a s w) :
    ∃ s', (realOps Storage U64 V64 Unit).upsert s k ⟨fun x => pure ((), g x), d⟩ =
      pure ((), s') ∧
      RealRepD (a.step (.put k (g ((a.map k).getD ⟨0⟩)))) s' w := by
  rcases h with h | ⟨t, hd, h⟩
  · obtain ⟨s', he, hr⟩ := upsert_clause a s w k g d h
    exact ⟨s', he, .inl hr⟩
  · refine ⟨_, upsert_eq s k g d (validAt_of_quietI h.1.valid), repD_of_quiet (hd.put k _) ?_⟩
    have hm : stagedOf s._0 = a.map := h.2.1
    rw [hm, quietS_putS]
    exact rep_putS a (quietS s) w k _ h

/-- `keys_clause` at `RealRepD`: the keys do not read the completion. -/
theorem keys_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w) :
    ∃ l, (realOps Storage U64 V64 Unit).keys s = pure ⟨l⟩ ∧ l.Nodup ∧
      ∀ k, k ∈ l ↔ a.map k ≠ none := by
  rcases h with h | ⟨t, -, h⟩
  · exact keys_clause a s w h
  · exact keys_clause a (quietS s) w h

/-- `retain_clause` at `RealRepD`. -/
theorem retain_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (L : Type) (st : L)
    (p : U64 → V64 → Bool) (h : RealRepD a s w) (hk : ∃ k, a.map k = none) :
    ∃ s', commonware_storage.metadata.storage.Metadata.retain s (predFn p st) =
        pure ((), s', predFn p st) ∧
      RealRepD { a with map := fun k => (a.map k).filter (p k) } s' w := by
  rcases h with h | ⟨t, hd, h⟩
  · obtain ⟨s', he, hr⟩ := retain_clause a s w L st p h hk
    exact ⟨s', he, .inl hr⟩
  · obtain ⟨s', he, hr⟩ := retain_clause a (quietS s) w L st p h hk
    obtain ⟨k, hk⟩ := hk
    have hlen : s._0.map.entries.length < 2 ^ 64 := by
      refine length_lt_of_absent h.1.valid.sorted (k := k) ?_
      rw [← Std.CollectionsLaws.lookup_u64]
      have : stagedOf s._0 k = none := by
        show stagedOf (quietS s)._0 k = none
        rw [h.2.1]
        exact hk
      exact this
    have he' := he
    rw [retain_eq (quietS s) p st hlen] at he'
    have hs' : retainS (quietS s) p = s' := (Prod.mk.inj (Prod.mk.inj (pure_injD he')).2).1
    refine ⟨retainS s p, retain_eq s p st hlen, repD_of_quiet (hd.retain p) ?_⟩
    rw [quietS_retainS, hs']
    exact hr

/-! ## The calls with I/O

A done handle first awaits its completion: the stored Ok one oracle answer later, or the
process dies there with the crash states of the world before. Then the call runs on the quiet
handle. -/

theorem tornAt_quiet_skip (x : Store) (n : Nat) : tornAt (quietS x) (w.skip n) = tornAt x w := rfl

theorem tornCutAt_quiet_skip (x : Store) (n : Nat) :
    tornCutAt (quietS x) (w.skip n) = tornCutAt x w := rfl

/-- A clause of a commit at `RealRep` holds at `RealRepD` with weaker exceptions. -/
theorem syncPost_lift {b : View U64 V64 Unit} {T T' U U' : Disk → Prop} (hT : ∀ d, T d → U d)
    (hT' : ∀ d, T' d → U' d) {m : M (core.result.Result Store MError)} {v : World}
    (h : wpv (SafeAt (CommitCrash opensC durableAt cutC b T T')) m
      (syncPost RealRep opensC durableAt cutC b T T') v) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC b U U')) m
      (syncPost RealRepD opensC durableAt cutC b U U') v := by
  have hV : ∀ v, SafeAt (CommitCrash opensC durableAt cutC b T T') v →
      SafeAt (CommitCrash opensC durableAt cutC b U U') v := fun v ⟨ht, hc⟩ =>
    ⟨ht, fun d hd => ⟨(hc d hd).1.imp_right (Or.imp_right (hT d)),
      fun d' hd' => ((hc d hd).2 d' hd').imp_right (Or.imp_right (hT' d'))⟩⟩
  refine wpv_mono h ?_ id (fun v hv => hV v hv) id hV
  intro r w' hr
  cases r with
  | Ok s' => exact .inl hr
  | Err e => exact ⟨hV w' hr.1, hr.2⟩

/-- `syncPost_lift` at `RealRepD` on both sides. -/
theorem syncPostD_torn {b : View U64 V64 Unit} {T T' U U' : Disk → Prop} (hT : ∀ d, T d → U d)
    (hT' : ∀ d, T' d → U' d) {m : M (core.result.Result Store MError)} {v : World}
    (h : wpv (SafeAt (CommitCrash opensC durableAt cutC b T T')) m
      (syncPost RealRepD opensC durableAt cutC b T T') v) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC b U U')) m
      (syncPost RealRepD opensC durableAt cutC b U U') v := by
  have hV : ∀ v, SafeAt (CommitCrash opensC durableAt cutC b T T') v →
      SafeAt (CommitCrash opensC durableAt cutC b U U') v := fun v ⟨ht, hc⟩ =>
    ⟨ht, fun d hd => ⟨(hc d hd).1.imp_right (Or.imp_right (hT d)),
      fun d' hd' => ((hc d hd).2 d' hd').imp_right (Or.imp_right (hT' d'))⟩⟩
  refine wpv_mono h ?_ id (fun v hv => hV v hv) id hV
  intro r w' hr
  cases r with
  | Ok s' => exact hr
  | Err e => exact ⟨hV w' hr.1, hr.2⟩

/-- `sync_clause` at `RealRepD`. -/
theorem sync_clauseD
    (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w)
    (hf : Fits240 a.map) (hr : 0 < a.room) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC a (tornAt s w) (tornCutAt s w)))
      (call ((realOps Storage U64 V64 Unit).sync s))
      (syncPost RealRepD opensC durableAt cutC a (tornAt s w) (tornCutAt s w)) w := by
  rcases h with h | ⟨t, hd, h⟩
  · exact syncPost_lift (fun _ h => h) (fun _ h => h) (sync_clause a s w h hf hr)
  · have hk := syncPost_lift (fun _ h => h) (fun _ h => h)
      (sync_clause a (quietS s) (w.skip 1) (h.skip 1) hf hr)
    rw [tornAt_quiet_skip, tornCutAt_quiet_skip] at hk
    have hw : wpv (SafeAt (CommitCrash opensC durableAt cutC a (tornAt s w) (tornCutAt s w)))
        (syncSome s (completionOf t))
        (syncPost RealRepD opensC durableAt cutC a (tornAt s w) (tornCutAt s w)) w :=
      wpv_await_done hd.idle hd.reply _ (commitCrash_of_rep h _ _)
        (commitCrash_of_rep (h.skip 1) _ _) (commitCrash_of_rep (h.skip 1) _ _) hk
    show wpv _ (Metadata.sync.closure_0 s) _ w
    exact ⟨by rw [sync_some hd.stored]; exact hw.1, (always_sync_some hd.stored).mpr hw.2⟩

/-- A handle that stands for a view is valid. -/
theorem RealRepD.validAt (h : RealRepD a s w) : ∃ cb, ValidAt s._0 cb := by
  rcases h with h | ⟨t, -, h⟩
  · exact ⟨_, h.1.valid⟩
  · exact ⟨_, validAt_of_quietI h.1.valid⟩

/-- `put` on a handle of `RealRepD`: the handle after it stands for the view after the put. -/
theorem rep_putSD (h : RealRepD a s w) (k : U64) (v : V64) :
    RealRepD (a.step (.put k v)) (putS s k v) w := by
  rcases h with h | ⟨t, hd, h⟩
  · exact .inl (rep_putS a s w k v h)
  · refine repD_of_quiet (hd.put k v) ?_
    rw [quietS_putS]
    exact rep_putS a (quietS s) w k v h

/-- `put_sync_clause` at `RealRepD`. -/
theorem put_sync_clauseD
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64) (v : V64)
    (h : RealRepD a s w) (hf : Fits240 (setKey a.map k (some v))) (hr : 0 < a.room) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC (a.step (.put k v))
        (TornAfter RealRepD tornAt (a.step (.put k v)))
        (TornAfter RealRepD tornCutAt (a.step (.put k v)))))
      (call ((realOps Storage U64 V64 Unit).put_sync s k v))
      (syncPost RealRepD opensC durableAt cutC (a.step (.put k v))
        (TornAfter RealRepD tornAt (a.step (.put k v)))
        (TornAfter RealRepD tornCutAt (a.step (.put k v)))) w := by
  have h1 := rep_putSD h k v
  have hs := sync_clauseD (a.step (.put k v)) (putS s k v) w h1 hf hr
  obtain ⟨cb, hv⟩ := h.validAt
  show wpv _ (commonware_storage.metadata.storage.Metadata.put_sync.closure_0 s k v) _ w
  rw [put_sync_wpv s k v hv]
  exact syncPostD_torn (fun d hd => ⟨putS s k v, w, h1, hd⟩)
    (fun d hd => ⟨putS s k v, w, h1, hd⟩) hs

/-- `upsert_sync_clause` at `RealRepD`. -/
theorem upsert_sync_clauseD
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (g : V64 → V64) (d : M Unit) (h : RealRepD a s w)
    (hf : Fits240 (setKey a.map k (some (g ((a.map k).getD ⟨0⟩))))) (hr : 0 < a.room) :
    wpv (SafeAt (CommitCrash opensC durableAt cutC (a.step (.put k (g ((a.map k).getD ⟨0⟩))))
        (TornAfter RealRepD tornAt (a.step (.put k (g ((a.map k).getD ⟨0⟩)))))
        (TornAfter RealRepD tornCutAt (a.step (.put k (g ((a.map k).getD ⟨0⟩)))))))
      (call ((realOps Storage U64 V64 Unit).upsert_sync s k ⟨fun x => pure ((), g x), d⟩))
      (syncPost RealRepD opensC durableAt cutC (a.step (.put k (g ((a.map k).getD ⟨0⟩))))
        (TornAfter RealRepD tornAt (a.step (.put k (g ((a.map k).getD ⟨0⟩)))))
        (TornAfter RealRepD tornCutAt (a.step (.put k (g ((a.map k).getD ⟨0⟩)))))) w := by
  have hm : stagedOf s._0 = a.map := h.staged
  have h1 := rep_putSD h k (g ((a.map k).getD ⟨0⟩))
  have hs := sync_clauseD _ _ w h1 hf hr
  obtain ⟨cb, hv⟩ := h.validAt
  show wpv _ (commonware_storage.metadata.storage.Metadata.upsert_sync.closure_0 s k _) _ w
  rw [upsert_sync_wpv s k g d hv, hm]
  exact syncPostD_torn (fun d hd => ⟨_, w, h1, hd⟩) (fun d hd => ⟨_, w, h1, hd⟩) hs

theorem destroy_call_eq (x : Store) :
    call ((realOps Storage U64 V64 Unit).destroy x) =
      commonware_storage.metadata.storage.Metadata.destroy.closure_0 x := by
  simp only [call, realOps, destroy_call, pure_bind]

/-- `destroy_clause` at `RealRepD`. -/
theorem destroy_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w) :
    wp (call ((realOps Storage U64 V64 Unit).destroy s)) (destroyPost durableAt a) w := by
  rcases h with h | ⟨t, hd, h⟩
  · exact destroy_clause a s w h
  · have hk := destroy_clause a (quietS s) (w.skip 1) (h.skip 1)
    rw [destroy_call_eq] at hk ⊢
    rw [destroy_some hd.stored]
    refine wp_await_done hd.idle hd.reply _ ?_ hk
    intro d hd'
    exact .inl ((rep_clause a (quietS s) (w.skip 1) (h.skip 1)).2 d hd' d (CutC.refl _ d)).2

/-- The idle walk of `sync` on a healthy run, from a done handle. -/
theorem sync_wph_done {b : View U64 V64 Unit} {x : Store} {t : Nat} (hd : DoneAt x w t)
    (h : RealRep b (quietS x) w) (hf : Fits240 b.map) (hr : 0 < b.room) :
    wph (Metadata.sync.closure_0 x) Commonware.Proofs.Metadata.Real.Healthy.okRes w := by
  rw [Commonware.Proofs.Metadata.Real.Healthy.wph_erase (sync_some_erase hd.stored)]
  refine wph_await_done hd.idle hd.reply _ ?_
  exact Commonware.Proofs.Metadata.Real.Healthy.sync_wph_idle (quietS x) (w.skip 1)
    (h.skip 1).1 (small_of_fits (h.skip 1).1.valid ((h.skip 1).2.1 ▸ hf))
    (by have := (h.skip 1).2.2.2.1; omega)

/-- `sync_ok_clause` at `RealRepD`. -/
theorem sync_ok_clauseD
    (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w)
    (hf : Fits240 a.map) (hr : 0 < a.room) :
    wp (call ((realOps Storage U64 V64 Unit).sync s))
      (okPost (M.Healthy (call ((realOps Storage U64 V64 Unit).sync s)) w)) w := by
  rcases h with h | ⟨t, hd, h⟩
  · exact sync_ok_clause a s w h hf hr
  · exact okPost_of_wph (sync_clauseD a s w (.inr ⟨t, hd, h⟩) hf hr).1 id
      (sync_wph_done hd h hf hr)

/-- `put_sync_ok_clause` at `RealRepD`. -/
theorem put_sync_ok_clauseD
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64) (v : V64)
    (h : RealRepD a s w) (hf : Fits240 (setKey a.map k (some v))) (hr : 0 < a.room) :
    wp (call ((realOps Storage U64 V64 Unit).put_sync s k v))
      (okPost (M.Healthy (call ((realOps Storage U64 V64 Unit).put_sync s k v)) w)) w := by
  rcases h with h | ⟨t, hd, h⟩
  · exact put_sync_ok_clause a s w k v h hf hr
  · refine okPost_of_wph (put_sync_clauseD a s w k v (.inr ⟨t, hd, h⟩) hf hr).1 id ?_
    show wph (Metadata.put_sync.closure_0 s k v) _ w
    rw [Commonware.Proofs.Metadata.Real.Healthy.put_sync_wph s k v (validAt_of_quietI h.1.valid)]
    have h1 := rep_putS a (quietS s) w k v h
    rw [← quietS_putS] at h1
    exact sync_wph_done (hd.put k v) h1 hf hr

/-- `upsert_sync_ok_clause` at `RealRepD`. -/
theorem upsert_sync_ok_clauseD
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (g : V64 → V64) (d : M Unit) (h : RealRepD a s w)
    (hf : Fits240 (setKey a.map k (some (g ((a.map k).getD ⟨0⟩))))) (hr : 0 < a.room) :
    wp (call ((realOps Storage U64 V64 Unit).upsert_sync s k ⟨fun x => pure ((), g x), d⟩))
      (okPost (M.Healthy (call ((realOps Storage U64 V64 Unit).upsert_sync s k
        ⟨fun x => pure ((), g x), d⟩)) w)) w := by
  rcases h with h | ⟨t, hd, h⟩
  · exact upsert_sync_ok_clause a s w k g d h hf hr
  · refine okPost_of_wph (upsert_sync_clauseD a s w k g d (.inr ⟨t, hd, h⟩) hf hr).1 id ?_
    show wph (Metadata.upsert_sync.closure_0 s k _) _ w
    have hm : stagedOf s._0 = a.map := h.2.1
    rw [Commonware.Proofs.Metadata.Real.Healthy.upsert_sync_wph s k g d
      (validAt_of_quietI h.1.valid), hm]
    have h1 := rep_putS a (quietS s) w k (g ((a.map k).getD ⟨0⟩)) h
    rw [← quietS_putS] at h1
    exact sync_wph_done (hd.put k _) h1 hf hr

/-- `destroy_ok_clause` at `RealRepD`. -/
theorem destroy_ok_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (h : RealRepD a s w)
    (hv : validPartition a.cfg.partition = true) (hp : a.cfg.partition.utf8ByteSize ≤ 255) :
    wp (call ((realOps Storage U64 V64 Unit).destroy s))
      (okPost (M.Healthy (call ((realOps Storage U64 V64 Unit).destroy s)) w)) w := by
  rcases h with h | ⟨t, hd, h⟩
  · exact destroy_ok_clause a s w h hv hp
  · refine okPost_of_wph (destroy_clauseD a s w (.inr ⟨t, hd, h⟩)) id ?_
    show wph (commonware_storage.metadata.storage.Metadata.destroy.closure_0 s) _ w
    rw [Commonware.Proofs.Metadata.Real.Healthy.wph_erase (destroy_some_erase hd.stored)]
    refine wph_await_done hd.idle hd.reply _ ?_
    exact Commonware.Proofs.Metadata.Real.Healthy.destroy_wph (quietS s) (w.skip 1) (h.skip 1).1
      (by rw [(h.skip 1).2.2.1]; exact hv) (by rw [(h.skip 1).2.2.1]; exact hp)

/-- `sync_versions_clause` at `RealRepD`. -/
theorem sync_versions_clauseD
    (a : View U64 V64 Unit) (s : Store) (w : World) (part : String)
    (h : RealRepD a s w) (hf : Fits240 a.map) (hr : 0 < a.room)
    (hs : SafeAt (DefaultVersions part) w) :
    (call ((realOps Storage U64 V64 Unit).sync s)).Always (SafeAt (DefaultVersions part)) w := by
  rcases h with h | ⟨t, hd, h⟩
  · exact sync_versions_clause a s w part h hf hr hs
  · have hs1 : SafeAt (DefaultVersions part) (w.skip 1) :=
      ⟨Tame.congr (w := w) rfl rfl hs.1,
        fun d hd' => hs.2 d ((crashStates_congr rfl rfl d).mp hd')⟩
    have hk : wpv (SafeAt (DefaultVersions part)) (Metadata.sync.closure_0 (quietS s))
        (syncPost RealRep opensC durableAt cutC a (tornAt s w) (tornCutAt s w)) (w.skip 1) := by
      have hw := (sync_clause a (quietS s) (w.skip 1) (h.skip 1) hf hr).1
      rw [tornAt_quiet_skip, tornCutAt_quiet_skip] at hw
      exact ⟨hw, sync_versions_clause a (quietS s) (w.skip 1) part (h.skip 1) hf hr hs1⟩
    have hw := wpv_await_done (k := fun r => match r with
      | .Ok _ => Metadata.sync.closure_0 (quietS s)
      | .Err e => do
        core.mem.drop_glue s
        pure (.Err (commonware_storage.metadata.Error.Runtime e))) hd.idle hd.reply hs hs1
      (commitCrash_of_rep (h.skip 1) _ _) hk
    show (Metadata.sync.closure_0 s).Always _ w
    exact (always_sync_some hd.stored).mpr hw.2

/-- `put_sync_versions_clause` at `RealRepD`. -/
theorem put_sync_versions_clauseD
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (v : V64) (part : String) (h : RealRepD a s w) (hf : Fits240 (setKey a.map k (some v)))
    (hr : 0 < a.room) (hs : SafeAt (DefaultVersions part) w) :
    (call ((realOps Storage U64 V64 Unit).put_sync s k v)).Always
      (SafeAt (DefaultVersions part)) w := by
  have h1 := rep_putSD h k v
  have hw := (sync_clauseD (a.step (.put k v)) (putS s k v) w h1 hf hr).1
  have hA := sync_versions_clauseD (a.step (.put k v)) (putS s k v) w part h1 hf hr hs
  obtain ⟨cb, hv⟩ := h.validAt
  show (commonware_storage.metadata.storage.Metadata.put_sync.closure_0 s k v).Always _ w
  exact always_of_wpv_iff (put_sync_wpv s k v hv) hw hA

/-- `upsert_sync_versions_clause` at `RealRepD`. -/
theorem upsert_sync_versions_clauseD
    (a : View U64 V64 Unit) (s : Store) (w : World) (k : U64)
    (g : V64 → V64) (d : M Unit) (part : String) (h : RealRepD a s w)
    (hf : Fits240 (setKey a.map k (some (g ((a.map k).getD ⟨0⟩))))) (hr : 0 < a.room)
    (hs : SafeAt (DefaultVersions part) w) :
    (call ((realOps Storage U64 V64 Unit).upsert_sync s k ⟨fun x => pure ((), g x), d⟩)).Always
      (SafeAt (DefaultVersions part)) w := by
  have hm : stagedOf s._0 = a.map := h.staged
  have h1 := rep_putSD h k (g ((a.map k).getD ⟨0⟩))
  have hw := (sync_clauseD _ _ w h1 hf hr).1
  have hA := sync_versions_clauseD _ _ w part h1 hf hr hs
  obtain ⟨cb, hv⟩ := h.validAt
  show (commonware_storage.metadata.storage.Metadata.upsert_sync.closure_0 s k _).Always _ w
  rw [← hm] at hw hA
  exact always_of_wpv_iff (upsert_sync_wpv s k g d hv) hw hA

/-! ## The anchor -/

/-- `rep_tape_clause` at `RealRepD`: a stored reply does not read the oracle. -/
theorem rep_tape_clauseD (a : View U64 V64 Unit) (s : Store) (w : World) (τ : Nat → Nat)
    (h : RealRepD a s w) : RealRepD a s (w.withTape τ) := by
  rcases h with h | ⟨t, hd, h⟩
  · exact .inl (rep_tape_clause a s w τ h)
  · exact .inr ⟨t, ⟨hd.stored, hd.idle, hd.reply⟩, rep_tape_clause a (quietS s) w τ h⟩

/-- `init_empty_clause` at `RealRepD`. -/
theorem init_empty_clauseD (ctx : Storage) (cfg : Config Unit) (τ : Nat → Nat)
    (hv : validPartition cfg.partition = true) (hp : cfg.partition.utf8ByteSize ≤ 255) :
    wp (call ((realOps Storage U64 V64 Unit).init ctx cfg))
      (initEmptyPost RealRepD cfg
        (M.Healthy (call ((realOps Storage U64 V64 Unit).init ctx cfg)) (reboot .empty τ)))
      (reboot .empty τ) := by
  refine wp_mono (init_empty_clause ctx cfg τ hv hp) ?_ id (fun _ h => h) id
  intro r w' hr
  cases r with
  | Ok x =>
    obtain ⟨b, h1, h2, h3, h4, h5⟩ := hr
    exact ⟨b, h1, h2, h3, h4, .inl h5⟩
  | Err e => exact hr

end Commonware.Proofs.Interface.Metadata.Real
