import Commonware.Proofs.MetadataRealStoreR
import Commonware.Proofs.MetadataRealStartRun
import Commonware.Glue.CrashRunOps

/-!
# Every visited world of `Metadata::sync`

The `wp` theorems of `sync` speak about the outcome. This file proves the prefix closed
form next to them: in every world the run passes through, with every fuel, every crash state
satisfies the invariant (`M.Always (SafeAt J)`, Runtime/Visited.lean).

```text
 sync s (idle handle)
   write_next_version     the code around the requests has no effect (writeRuleV)
     write                debt: the cut world of the write          Commit.write_cut
     resize (shrink)      debt: the cut world of the resize         Commit.resize_cut
     sync, start_sync     no debt (a sync leaves nothing)
   afterCommit            Err: closes, no debt
```

A cut world of a request of the commit has torn states only (`CrashOf s w v (Allowed w s._0)`),
the states the crash clause of `sync` already covers. So an invariant `J` that holds on the
crash states of every such world holds in every visited world (`sync_idle_v`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Metadata)

variable {s : Store} {w v : World} {ms : List Mutation} {J : Disk → Prop}

/-! ## The cut worlds of the requests of a commit -/

/-- The write of a commit is issuable: its blob handle belongs to this run. -/
theorem Commit.issuable_write (hl : LiveIdle s w) (hc : Commit s w v ms) (off : Nat)
    (bytes : Bytes) (sync : Bool) : Issuable v (.write (tid s._0) off bytes sync) := by
  obtain ⟨_, _, _, _, _, hh⟩ := hc.target hl
  exact Runtime.issuable_write (by rw [hh]; rfl) _ _ _

/-- The resize of a commit is issuable. -/
theorem Commit.issuable_resize (hl : LiveIdle s w) (hc : Commit s w v ms) (len : Nat) :
    Issuable v (.resize (tid s._0) len) := by
  obtain ⟨_, _, _, _, _, hh⟩ := hc.target hl
  exact Runtime.issuable_resize (by rw [hh]; rfl) _

/-- The crash states right after the issue of the write: nothing more is logged, or the
write without the SYNC option. -/
theorem Commit.write_cut (hl : LiveIdle s w) (hc : Commit s w v ms) (bytes : Bytes)
    (hb : bytes.size ≠ 0) (sync : Bool) :
    CrashOf s w (v.cutAt (.write (tid s._0) (0 : U64).toNat bytes sync))
      (fun l => l = ms ∨ l = ms ++ [.write 0 bytes false]) := by
  obtain ⟨f, n, hf, hn, hvis, hh⟩ := hc.target hl
  simp only [UInt64.toNat_zero]
  intro d hd
  obtain ⟨choice, hcr⟩ := (crashStates_cutAt hc.idle _ d).mp hd
  rcases write_interrupt hh 0 bytes sync hb choice with h | h
  · exact ⟨ms, .inl rfl, by rw [← hc.disk, ← h]; exact hcr⟩
  · exact ⟨_, .inr rfl, by rw [← logMuts_logMuts hf, ← hc.disk, ← h]; exact hcr⟩

/-- The crash states right after the issue of the resize: nothing more is logged, or a
resize that stopped on the way. -/
theorem Commit.resize_cut (hl : LiveIdle s w) (hc : Commit s w v ms) (len : U64) :
    CrashOf s w (v.cutAt (.resize (tid s._0) len.toNat))
      (ResizeLeft (oldBytes w s._0) ms len.toNat) := by
  obtain ⟨f, n, hf, hn, hvis, hh⟩ := hc.target hl
  have hsz : ({ f with log := f.log ++ ms } : File).visible = applyLog (oldBytes w s._0) ms := by
    rw [visible_logged, hvis]
  intro d hd
  obtain ⟨choice, hcr⟩ := (crashStates_cutAt hc.idle _ d).mp hd
  rcases resize_interrupt hh hn len.toNat choice with h | ⟨r, h, h1, h2⟩
  · exact ⟨ms, .inl rfl, by rw [← hc.disk, ← h]; exact hcr⟩
  · rw [hsz] at h1 h2
    exact ⟨_, .inr ⟨r, rfl, h1, h2⟩,
      by rw [← logMuts_logMuts hf, ← hc.disk, ← h]; exact hcr⟩

/-! ## The requests of the plan -/

section ops

variable (hl : LiveIdle s w)
  (hJ : ∀ v, Tame v → CrashOf s w v (Allowed w s._0) → CrashSafe J v)
include hl hJ

omit hl in
/-- The cut world of a request of the commit is safe when its torn states are allowed. -/
theorem cut_safe {r : Request} (hs : SafeAt J v) (hi : Issuable v r)
    (hc : CrashOf s w (v.cutAt r) (Allowed w s._0)) : SafeAt J (v.cutAt r) :=
  safeAt_cutAt hs hi (hJ _ (hs.1.issue hi rfl rfl) hc)

/-- The start of a commit is safe in a tame world. -/
theorem start_safe (ht : Tame w) : SafeAt J w :=
  ⟨ht, hJ w ht (((Commit.start hl).crashOf).mono fun l h => h ▸ allowed_nil _)⟩

/-- \`Plan.whole\` from a world where the commit has logged nothing yet: every world of the
write and of the sync after it is safe. -/
theorem wholeOps_always (hc : Commit s w v []) (hs : SafeAt J v) (pipelined : Bool) :
    (wholeOps (copy s._0 (tgt s._0)).blob (newBytes s._0) pipelined).Always (SafeAt J) v := by
  have hw : (writeFut (copy s._0 (tgt s._0)).blob 0 (newBytes s._0) (!pipelined)).Always
      (SafeAt J) v := by
    refine (always_writeFut_idle hc.idle).mpr ⟨hs, cut_safe hJ hs
      (hc.issuable_write hl _ _ _) ?_⟩
    refine (hc.write_cut hl _ (newBytes_ne _) _).mono fun l h => ?_
    rcases h with rfl | rfl
    · exact allowed_nil _
    · exact allowed_write _
  unfold wholeOps
  refine M.always_bind.mpr ⟨hw, fun r w1 hr => ?_⟩
  have h1 := hw.result_ok hr
  cases r with
  | Err e => exact M.always_pure.mpr h1
  | Ok _ =>
    unfold syncOps
    cases pipelined with
    | false => exact M.always_pure.mpr h1
    | true => exact M.always_bind_pure.mpr (always_startSyncFut _ h1)


/-- What a write of a commit leaves when it returns Ok. -/
private abbrev writtenPost (s : Store) (w : World) (ms : List Mutation) : Post (RRes Unit) where
  ok r v := match r with
    | .Ok _ => Commit s w v ms
    | .Err _ => True
  panic := True
  crash _ := True
  div := True

/-- What a resize of a commit leaves when it returns Ok. -/
private abbrev resizedPost (s : Store) (w : World) (ms : List Mutation) : Post (RRes Unit) :=
  writtenPost s w ms

/-- \`Plan.shrink\` from a world where the commit has logged nothing yet: every world of the
write, the resize and the sync after them is safe. -/
theorem shrinkOps_always (hc : Commit s w v []) (hs : SafeAt J v) (pipelined : Bool)
    (hlt : (newBytes s._0).size < (oldBytes w s._0).size) :
    (shrinkOps (copy s._0 (tgt s._0)).blob (newBytes s._0) pipelined).Always (SafeAt J) v := by
  have hlen : (newBytes s._0).size.toUInt64.toNat = (newBytes s._0).size := by
    have := hl.valid.old_size_lt
    simp only [Nat.toUInt64_eq, UInt64.toNat_ofNat']
    omega
  have hw : (writeFut (copy s._0 (tgt s._0)).blob 0 (newBytes s._0) false).Always
      (SafeAt J) v := by
    refine (always_writeFut_idle hc.idle).mpr ⟨hs, cut_safe hJ hs
      (hc.issuable_write hl _ _ _) ?_⟩
    refine (hc.write_cut hl _ (newBytes_ne _) _).mono fun l h => ?_
    rcases h with rfl | rfl
    · exact allowed_nil _
    · exact allowed_write _
  have hwp : wp (writeFut (copy s._0 (tgt s._0)).blob 0 (newBytes s._0) false)
      (writtenPost s w ([] ++ [.write 0 (newBytes s._0) false])) v :=
    hc.write hl _ (newBytes_ne _) false _ (fun _ _ => trivial) (fun _ _ _ _ _ => trivial)
      (fun _ h => h)
  unfold shrinkOps
  refine M.always_bind.mpr ⟨hw, fun r w1 hr => ?_⟩
  have h1 := hw.result_ok hr
  have hc1 := wp_ok_of_result hwp hr
  cases r with
  | Err e => exact M.always_pure.mpr h1
  | Ok _ =>
    have hr2 : (resizeFut (copy s._0 (tgt s._0)).blob (newBytes s._0).size.toUInt64).Always
        (SafeAt J) w1 := by
      refine (always_resizeFut_idle hc1.idle).mpr ⟨h1, cut_safe hJ h1
        (hc1.issuable_resize hl _) ?_⟩
      refine (hc1.resize_cut hl _).mono fun l h => ?_
      rcases h with rfl | ⟨r, rfl, h1, h2⟩
      · exact allowed_write _
      · rw [hlen] at h1 h2
        exact allowed_resize _ hlt h1 h2
    refine M.always_bind.mpr ⟨hr2, fun r w2 hr' => ?_⟩
    have h2 := hr2.result_ok hr'
    cases r with
    | Err e => exact M.always_pure.mpr h2
    | Ok _ =>
      cases pipelined with
      | true =>
        unfold syncOps
        exact M.always_bind_pure.mpr (always_startSyncFut _ h2)
      | false =>
        refine M.always_bind.mpr ⟨always_syncFut _ h2, fun r w3 hr3 => ?_⟩
        have h3 := (always_syncFut _ h2).result_ok hr3
        cases r <;> exact M.always_pure.mpr h3


end ops

/-! ## What follows the commit -/

/-- A close leaves the cells as they are: its request takes effect at its issue. -/
theorem wp_close_cells (b : Blob) {Q : Post Unit} {w : World}
    (h : ∀ w1, w1.cells = w.cells → Q.ok () w1) : wp b.close Q w := by
  have hm : b.close = (do let _ ← M.issue (.close b.id); pure ()) := by
    simp only [Blob.close]
  rw [hm, wp_bind]
  show wp (M.lift (.op (.issue (.close b.id)) .ret)) _ w
  rw [wp_op]
  cases hx : w.exec (.issue (.close b.id)) with
  | next t w1 =>
    simp only [Post.bind_ok, wp_pure]
    exact h w1 (World.exec_cells (by intro _ h; cases h) hx)
  | crash w1 => rw [exec_issue_eq] at hx; exact nomatch hx
  | hang => rw [exec_issue_eq] at hx; exact nomatch hx

/-- The world a close returns has the cells of the world before it. -/
theorem close_result_cells (b : Blob) {w w1 : World} (hr : b.close.result w = .ok () w1) :
    w1.cells = w.cells := by
  let Q : Post Unit :=
    { ok := fun _ v => v.cells = w.cells, panic := True, crash := fun _ => True, div := True }
  exact wp_ok_of_result (Q := Q) (wp_close_cells b fun _ h => h) hr

/-- The drop of a wrapper whose buffer is valid with the handles `hs`: its blob closes and its
buffer is released, and `hs` stay valid. Panic, crash, divergence: accepted, the law says
nothing of them. -/
theorem wp_drop_wrap_bufs (x : Wrap) {v : World} {hs : List Buf.Handle}
    (hb : Buf.Bufs v (.mut x.data :: hs)) :
    wp (core.mem.drop_glue x)
      { ok := fun _ v' => Buf.Bufs v' hs, panic := True, crash := fun _ => True, div := True }
      v := by
  rw [drop_glue_wrapper, wp_bind]
  refine wp_close_cells x.blob fun v1 hc => ?_
  obtain ⟨hb1, -⟩ := Buf.frame hb (Buf.keeps_of_cells hc)
  simp only [Post.bind_ok, wp_erase]
  exact wp_mono (Buf.drop_mut hb1) (fun _ _ h => h.1) (fun _ => trivial) (fun _ _ => trivial)
    (fun _ => trivial)

/-- The drop of a wrapper whose buffer is valid issues one close and releases its buffer, which
issues nothing: no debt. -/
theorem drop_wrap_always (x : Wrap) {I : Disk → Prop} {w : World} {hs : List Buf.Handle}
    (hb : Buf.Bufs w (.mut x.data :: hs)) (hsafe : SafeAt I w) :
    (core.mem.drop_glue x).Always (SafeAt I) w := by
  rw [drop_glue_wrapper]
  have hc := Blob.always_close x.blob hsafe
  refine M.always_bind.mpr ⟨hc, fun _ w1 hr => ?_⟩
  obtain ⟨hb1, -⟩ := Buf.frame hb (Buf.keeps_of_cells (close_result_cells x.blob hr))
  exact M.always_erase.mpr ((Buf.drop_mut_always x.data hb1).mono fun _ hst =>
    Buf.safeAt_staysStable _ I _ _ hst (hc.result_ok hr))

/-- Dropping wrappers whose buffers are valid issues closes only: no debt. -/
theorem dropWraps_always (l : List Wrap) {I : Disk → Prop} {w : World}
    (hb : Buf.Bufs w (dataOf l)) (hs : SafeAt I w) : (dropWraps l).Always (SafeAt I) w := by
  refine Commonware.Std.always_dropSlice_of_noPanic ?_
    (dropAll_wraps_ne_panic l (hs := []) (by rw [List.append_nil]; exact hb))
  induction l generalizing w with
  | nil => exact M.always_pure.mpr hs
  | cons wr rest ih =>
    have hb0 : Buf.Bufs w (.mut wr.data :: dataOf rest) := hb
    have h := drop_wrap_always wr hb0 hs
    exact M.always_bind.mpr ⟨h, fun _ w1 hr =>
      ih (wp_ok_of_result (wp_drop_wrap_bufs wr hb0) hr) (h.result_ok hr)⟩

/-- The drop of a store with two copies whose buffers are valid, then a return: closes, no
debt. -/
theorem drop_err_always {β : Type} (s : Store) (x : β) {I : Disk → Prop} {w : World}
    (h2 : s._0.state.blobs.size = 2) (hb : Buf.Bufs w (bufsOf s._0 ++ []))
    (hs : SafeAt I w) : (core.mem.drop_glue s >>= fun _ => pure x).Always (SafeAt I) w := by
  rw [drop_glue_store_wraps]
  have hb' : Buf.Bufs w (dataOf s._0.state.blobs.toList) := by
    rw [dataOf_blobs h2]
    simpa only [List.append_nil] using hb
  have h2' := M.always_erase.mpr (dropWraps_always s._0.state.blobs.toList hb' hs)
  exact M.always_bind.mpr ⟨h2', fun _ w2 hr2 => M.always_pure.mpr (h2'.result_ok hr2)⟩

/-- `afterCommit` of a store with two copies whose buffers are valid issues closes only. -/
theorem afterCommit_always (x : RRes SyncHandle × InnerS) {I : Disk → Prop} {w : World}
    (h2 : x.2.state.blobs.size = 2) (hb : Buf.Bufs w (bufsOf x.2 ++ []))
    (hs : SafeAt I w) : (afterCommit x).Always (SafeAt I) w := by
  unfold afterCommit
  split
  · exact M.always_pure.mpr hs
  · exact drop_err_always _ _ h2 hb hs


/-! ## `sync` -/

/--
`sync` on an idle handle keeps `J` in every world it passes through, when `J` holds on
the crash states of every tame world whose crash states are torn states of this commit.
`Q` is any post that accepts the ends of the commit (`SyncEnds`), as in `sync_idle_of`.
-/
theorem sync_idle_v
    {Q : Post (core.result.Result Store MError)} (s : Store) (w : World)
    (hl : LiveIdle s w) (hroom : 0 < (absOf s).headroom) (hs : Small s._0)
    (hQ : SyncEnds s w Q) (ht : Tame w)
    (hJ : ∀ v, Tame v → CrashOf s w v (Allowed w s._0) → CrashSafe J v) :
    wpv (SafeAt J) (Metadata.sync.closure_0 s) Q w := by
  have hsafe := start_safe hl hJ ht
  refine sync_reduce_v s hl.quiet w _ Q ?_
  refine writeRuleV _ s._0 false w _ hl.valid hl.shows hs hl.quiet ?_
    (fun _ _ => Buf.safeAt_staysStable _ J) hsafe ?_
  · simp only [absOf] at hroom
    omega
  · have lift : ∀ r w', (opsPostOf s w Q).ok r w' → SafeAt J w' →
        (commitPost [] w s._0 (Q.bindV (SafeAt J) afterCommit)).ok
          r w' := by
      intro r w' h hv
      cases r with
      | Ok sy =>
        rintro s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo
        exact ⟨h s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo,
          afterCommit_always _ hc.valid.two hb (Buf.safeAt_staysStable _ J _ _ hst hv)⟩
      | Err e =>
        rintro s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo
        exact ⟨h s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo,
          afterCommit_always _ (hc.two hl.valid.two) hb (Buf.safeAt_staysStable _ J _ _ hst hv)⟩
    cases hp : planOf s._0 with
    | skip =>
      simp only [Post.bindV_ok, afterSync_ready, afterCommit, wpv_pure]
      exact ⟨hQ.skip hp, hsafe⟩
    | whole bytes =>
      obtain ⟨rfl, hsz⟩ := hl.valid.plan_whole hl.shows hp
      refine ⟨fun w1 hst => hQ.crash_stays hl hst, fun w1 ha hV1 => ?_⟩
      have hc := Commit.of_aside hl ha
      exact wpv_commitPost_bindV (wholeOps_noSync _ _ _) (wpv_mono_v ⟨whole_ops_of hl hQ hsz hc,
        wholeOps_always hl hJ hc hV1 false⟩ (fun r w' h hv => lift r w' h hv) id (fun _ => id) id)
        afterSync_ready afterSync_err
    | shrink bytes =>
      obtain ⟨rfl, hlt⟩ := hl.shows.plan_shrink hp
      refine ⟨fun w1 hst => hQ.crash_stays hl hst, fun w1 ha hV1 => ?_⟩
      have hc := Commit.of_aside hl ha
      exact wpv_commitPost_bindV (shrinkOps_noSync _ _ _) (wpv_mono_v ⟨shrink_ops_of hl hQ hlt hc,
        shrinkOps_always hl hJ hc hV1 false hlt⟩ (fun r w' h hv => lift r w' h hv) id
        (fun _ => id) id) afterSync_ready afterSync_err

/-- What the await of the kept completion leaves. -/
private abbrev waitedPost (s : Store) (w : World) : Post (RRes Unit) where
  ok r w' := match r with
    | .Ok _ => LiveIdle (quietS s) w' ∧ Shrinks w w' ∧
        ∀ d, CollisionOn w' s._0 d ↔ CollisionOn w s._0 d
    | .Err _ => LiveFailed s w'
  panic := True
  crash _ := True
  div := True

variable {n : Nat}

/-- The invariant of `sync_storeR` in a crash state: `StoreR n` or the collision of the commit. -/
abbrev storeRI (n : Nat) (w : World) (s : Store) (d : Disk) : Prop :=
  StoreR n s._0.partition d ∨ CollisionOn w s._0 d

/-- The torn states of a commit of an idle handle with room for `n + 1` commits meet `storeRI`. -/
theorem torn_storeRI (hl : LiveIdle s w) (hn : n < (absOf s).headroom) (hs : Small s._0) :
    ∀ v, Tame v → CrashOf s w v (Allowed w s._0) → CrashSafe (storeRI n w s) v :=
  fun _ ht h _ hd =>
    (crashOf_copiesR_or hl h hn hs hd).imp (StoreR.of_copiesR (ht.disk.crashStates hd)) id

/-- The await of the completion a live handle keeps: no debt. After Ok the handle without its
completion is idle in a world whose crash states are crash states of `w`. -/
theorem live_wait_always {α : Type} (s : Store) (w : World) (hl : Live s w) {c : Completion}
    (hp : s._0.state.pending = some c) (k : RRes Unit → M α) (hsafe : SafeAt J w)
    (hok : ∀ w1, LiveIdle (quietS s) w1 → Shrinks w w1 →
      (∀ d, CollisionOn w1 s._0 d ↔ CollisionOn w s._0 d) → SafeAt J w1 →
      (k (.Ok ())).Always (SafeAt J) w1)
    (herr : ∀ e w1, LiveFailed s w1 → SafeAt J w1 → (k (.Err e)).Always (SafeAt J) w1) :
    (c.fut >>= k).Always (SafeAt J) w := by
  obtain ⟨t, hc⟩ : ∃ t, c = completionOf t := by
    rcases hl with hi | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
    · rw [hi.quiet] at hp
      cases hp
    · exact ⟨t, Option.some.inj (hp.symm.trans hb.started.stored)⟩
    · exact ⟨t, Option.some.inj (hp.symm.trans hx.started.stored)⟩
  subst hc
  have hw : wp (completionOf t).fut (waitedPost s w) w := by
    have h := hl.wp_completion hp pure (waitedPost s w)
      (fun w' hi hsh hk _ => by simp only [wp_pure]; exact ⟨hi, hsh, hk⟩)
      (fun _ _ hf _ _ => by simp only [wp_pure]; exact hf) (fun _ _ => trivial)
    simpa only [bind_pure] using h
  have ha : (completionOf t).fut.Always (SafeAt J) w := (noIssue_syncHandle_fut t).always hsafe
  refine M.always_bind.mpr ⟨ha, fun r w1 hr => ?_⟩
  have h1 := ha.result_ok hr
  have hq := wp_ok_of_result hw hr
  cases r with
  | Ok _ => exact hok w1 hq.1 hq.2.1 hq.2.2 h1
  | Err e => exact herr e w1 hq h1


/--
`sync` on a live handle (idle, busy or failed) keeps `J` in every world it passes through.
Premises: room for one more version, a store that fits one blob page (at most 240 entries, a
limit of the proofs), a tame start world whose crash states meet `J`, and `J` on the crash
states of every tame world whose crash states are torn states of the commit that `sync`
starts, from the world in which that commit starts (`w` itself, or a world after the await of
the kept completion whose crash states are crash states of `w` and that keeps the buffers of the
copies, so the collision of the commit reads as in `w`).
-/
theorem sync_live_always
    (s : Store) (w : World) (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) (ht : Tame w) (hst : CrashSafe J w)
    (hJ : ∀ s1 w1, (s1 = s ∨ s1 = quietS s) → LiveIdle s1 w1 → Shrinks w w1 →
      (∀ d, CollisionOn w1 s1._0 d ↔ CollisionOn w s._0 d) →
      ∀ v, Tame v → CrashOf s1 w1 v (Allowed w1 s1._0) → CrashSafe J v) :
    (Metadata.sync.closure_0 s).Always (SafeAt J) w := by
  have hsafe : SafeAt J w := ⟨ht, hst⟩
  cases hp : s._0.state.pending with
  | none =>
    have hi := hl.idle_of_none hp
    exact (sync_idle_v s w hi hroom hs (syncEnds_u hi) ht
      (hJ s w (.inl rfl) hi (Shrinks.refl w) fun _ => Iff.rfl)).always
  | some c =>
    rw [always_sync_some hp]
    refine live_wait_always s w hl hp _ hsafe (fun w1 hi hsh hk h1 => ?_)
      (fun e w1 hf h1 =>
        drop_err_always s _ hl.valid.two (Live.shows (.inr (.inr hf))).bufs h1)
    exact (sync_idle_v (quietS s) w1 hi hroom hs (syncEnds_u hi) h1.1
      (hJ _ w1 (.inr rfl) hi hsh hk)).always

/--
`sync_storeR` in every visited world. `Metadata::sync` keeps `StoreR n` in every crash state of
every world it passes through, up to a colliding torn image of this commit that is chosen at
reopen.

Premises: a live handle (idle, busy or failed) with room for `n + 1` commits whose store fits
one blob page (at most 240 entries, a limit of the proofs), a tame start world, and every
crash state before the call meets `StoreR n`.

- Ok: every crash state meets `StoreR n`.
- Err: every crash state meets `StoreR n` or shows the collision of the commit.
- Panic: none. Divergence: none.
- Crash: in every world the run passes through, also when it never returns, every crash
  state meets `StoreR n` or shows the collision of the commit.
-/
theorem sync_storeR_v
    (s : Store) (w : World) (hl : Live s w)
    (hn : n < (absOf s).headroom) (hs : Small s._0) (ht : Tame w)
    (hst : CrashSafe (StoreR n s._0.partition) w) :
    wpv (SafeAt (storeRI n w s)) (Metadata.sync.closure_0 s)
      (closedPost (StoreR n s._0.partition) (CollisionOn w s._0)) w := by
  refine ⟨sync_storeR s w hl hn hs ht.disk hst,
    sync_live_always s w hl (by omega) hs ht (fun d hd => .inl (hst d hd)) ?_⟩
  rintro s1 w1 (rfl | rfl) hi _ hk v hv hc d hd
  · exact (torn_storeRI hi hn hs v hv hc d hd).imp id (hk d).mp
  · exact (torn_storeRI hi hn hs v hv hc d hd).imp id (hk d).mp

/-- The invariant of `sync_opens` in a crash state: `Opens` or the collision of the commit,
named by the world `w` of the call. -/
abbrev opensRI (w : World) (s : Store) (d : Disk) : Prop :=
  Opens s._0.partition d ∨ CollisionOn w s._0 d

/--
`sync_opens` in every visited world. `Metadata::sync` keeps `Opens` in every crash state of
every world it passes through, up to a colliding torn image of this commit that is chosen at
reopen.

Premises: those of `sync_opens`, with a tame start world.

- Ok, Err: as `sync_opens` (after Err nothing is in flight).
- Panic: none. Divergence: none.
- Crash: in every world the run passes through, also when it never returns, every crash
  state reopens or shows the collision of the commit.
-/
theorem sync_opens_v
    (s : Store) (w : World) (hl : Live s w) (hn : 0 < (absOf s).headroom)
    (hs : Small s._0) (ht : Tame w) (hst : CrashSafe (Opens s._0.partition) w) :
    wpv (SafeAt (opensRI w s)) (Metadata.sync.closure_0 s)
      (errIdle (closedPost (Opens s._0.partition) (CollisionOn w s._0))) w := by
  refine ⟨sync_opens s w hl hn hs hst,
    sync_live_always s w hl hn hs ht (fun d hd => .inl (hst d hd)) ?_⟩
  have hq : 0 < (absOf (quietS s)).headroom := by
    show 0 < 2 ^ 64 - 1 - s._0.state.next_version.toNat
    simp only [absOf] at hn; omega
  rintro s1 w1 (rfl | rfl) hi _ hk v _ hc d hd
  · exact (crashOf_opens_or hi hc hn hs hd).imp id (hk d).mp
  · exact (crashOf_opens_or hi hc hq hs hd).imp id (hk d).mp


/-! ## `start_sync` -/

/-- `afterStart` issues closes only. -/
theorem afterStart_always (x : RRes SyncHandle × InnerS) {I : Disk → Prop} {w : World}
    (h2 : x.2.state.blobs.size = 2) (hb : Buf.Bufs w (bufsOf x.2 ++ []))
    (hs : SafeAt I w) : (afterStart x).Always (SafeAt I) w := by
  unfold afterStart
  split
  · exact M.always_pure.mpr hs
  · exact drop_err_always _ _ h2 hb hs

/-- A post that accepts every outcome. -/
private abbrev anyPost (α : Type) : Post α where
  ok _ _ := True
  panic := True
  crash _ := True
  div := True

/-- `start_sync` on an idle handle keeps `J` in every world it passes through. The
premises are those of `sync_idle_v`. -/
theorem start_idle_always
    (s : Store) (w : World) (hl : LiveIdle s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) (ht : Tame w)
    (hJ : ∀ v, Tame v → CrashOf s w v (Allowed w s._0) → CrashSafe J v) :
    (Metadata.start_sync.closure_0 s).Always (SafeAt J) w := by
  have hsafe := start_safe hl hJ ht
  refine (start_reduce_v s hl.quiet w _ (anyPost _) ?_).always
  refine writeRuleV _ s._0 true w _ hl.valid hl.shows hs hl.quiet ?_
    (fun _ _ => Buf.safeAt_staysStable _ J) hsafe ?_
  · simp only [absOf] at hroom
    omega
  · have lift : ∀ r w', (startOpsPost s w).ok r w' → SafeAt J w' →
        (commitPost [] w s._0 ((anyPost _).bindV (SafeAt J)
          afterStart)).ok r w' := by
      intro r w' h hv
      cases r with
      | Ok sy =>
        rintro s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo
        exact ⟨wp_mono (h s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo) (fun _ _ _ => trivial)
          (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial),
          afterStart_always _ hc.valid.two hb (Buf.safeAt_staysStable _ J _ _ hst hv)⟩
      | Err e =>
        rintro s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo
        exact ⟨wp_mono (h s' w'' ⟨hs', hst⟩ hc hb hk hu ho hfo) (fun _ _ _ => trivial)
          (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial),
          afterStart_always _ (hc.two hl.valid.two) hb
            (Buf.safeAt_staysStable _ J _ _ hst hv)⟩
    cases hp : planOf s._0 with
    | skip =>
      simp only [Post.bindV_ok, afterStart, wpv_pure]
      exact ⟨trivial, hsafe⟩
    | whole bytes =>
      obtain ⟨rfl, hsz⟩ := hl.valid.plan_whole hl.shows hp
      refine ⟨fun w1 hst => trivial, fun w1 ha hV1 => ?_⟩
      have hc := Commit.of_aside hl ha
      exact wpv_mono_v ⟨start_whole_ops hl hsz hc, wholeOps_always hl hJ hc hV1 true⟩
        (fun r w' h hv => lift r w' h hv) (fun _ => trivial) (fun _ _ => trivial)
        (fun _ => trivial)
    | shrink bytes =>
      obtain ⟨rfl, hlt⟩ := hl.shows.plan_shrink hp
      refine ⟨fun w1 hst => trivial, fun w1 ha hV1 => ?_⟩
      have hc := Commit.of_aside hl ha
      exact wpv_mono_v
        ⟨start_shrink_ops hl hlt hc, shrinkOps_always hl hJ hc hV1 true hlt⟩
        (fun r w' h hv => lift r w' h hv) (fun _ => trivial) (fun _ _ => trivial)
        (fun _ => trivial)

/-- `start_sync` on a live handle keeps `J` in every world it passes through. The
premises are those of `sync_live_always`. -/
theorem start_live_always
    (s : Store) (w : World) (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) (ht : Tame w) (hst : CrashSafe J w)
    (hJ : ∀ s1 w1, (s1 = s ∨ s1 = quietS s) → LiveIdle s1 w1 → Shrinks w w1 →
      (∀ d, CollisionOn w1 s1._0 d ↔ CollisionOn w s._0 d) →
      ∀ v, Tame v → CrashOf s1 w1 v (Allowed w1 s1._0) → CrashSafe J v) :
    (Metadata.start_sync.closure_0 s).Always (SafeAt J) w := by
  have hsafe : SafeAt J w := ⟨ht, hst⟩
  cases hp : s._0.state.pending with
  | none =>
    have hi := hl.idle_of_none hp
    exact start_idle_always s w hi hroom hs ht
      (hJ s w (.inl rfl) hi (Shrinks.refl w) fun _ => Iff.rfl)
  | some c =>
    rw [always_start_sync_some hp]
    refine live_wait_always s w hl hp _ hsafe (fun w1 hi hsh hk h1 => ?_)
      (fun e w1 hf h1 =>
        drop_err_always s _ hl.valid.two (Live.shows (.inr (.inr hf))).bufs h1)
    exact start_idle_always (quietS s) w1 hi hroom hs h1.1 (hJ _ w1 (.inr rfl) hi hsh hk)

end Commonware.Proofs.Metadata.Real
