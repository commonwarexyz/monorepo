import Commonware.Proofs.MetadataRealLive
import Commonware.Proofs.MetadataRealWrite
import Commonware.Proofs.MetadataRealInitOpenableCut
import Commonware.Glue.Closure

/-!
# The copies a reopen needs, closed under `sync`

`StoreR n part d` says what a reopen of the store in partition `part` needs of disk `d` to
return a handle with room for `n` commits: the disk is well formed, both copies are shorter
than 2^63 bytes, each copy has a version at least `n + 2` below 2^64, and the reopen does not
return `Error::Corruption` (`Opens`). A copy that is missing or fails validation counts as
version 0.

```text
 crash states of             each copy                                    lemma
 an idle live handle         the bytes the handle keeps, version < next,  LiveIdle.copiesR
                             both load                                    LiveIdle.opens
 a commit part way           cursor copy kept, target old, new, failing   crashOf_copiesR_or
                             the checksum (version 0) or colliding
 sync, Ok                    StoreR n                                     sync_storeR
 sync, Err or crash          StoreR n, or the collision of this commit    sync_storeR
 sync, any end               Opens, or the collision of this commit       sync_opens
```

A reopen returns `Error::Corruption` when both copies fail validation or one verifies and does
not decode. A live handle keeps two copies that load, and a commit rewrites one of them. So
part way through a commit the kept copy loads and the target is old, new, fails the checksum
or is a colliding torn image. Only the last can corrupt.

The room after a commit comes from the handle: `n < headroom` before the call, as the
version written is `next_version`. A colliding torn image of the commit can carry any
version, so it is the exception of the error and crash clauses.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata.storage (Inner Metadata)

/-- Both copies of the store in partition `part` on disk `d` are shorter than 2^63 bytes and
have a version at least `n + 2` below 2^64. -/
def CopiesR (n : Nat) (part : String) (d : Disk) : Prop :=
  ∀ i, i < 2 → (copyBytes d part i).size < 2 ^ 63 ∧
    (copyOf (copyBytes d part i)).1.toNat + 1 + n < 2 ^ 64

/--
What a reopen of the store in partition `part` needs of disk `d` to return a handle with
room for `n` commits: the disk is well formed, each copy is shorter than 2^64 bytes, each copy
has a version at least `n + 2` below 2^64, and the reopen does not return
`Error::Corruption`. A copy that is missing or fails validation counts as version 0.
-/
structure StoreR (n : Nat) (part : String) (d : Disk) : Prop where
  wf : d.WellFormed
  fits : ∀ i, i < 2 → (copyBytes d part i).size < 2 ^ 64
  room : ∀ i, i < 2 → (copyOf (copyBytes d part i)).1.toNat + 1 + n < 2 ^ 64
  opens : Opens part d

theorem StoreR.of_copiesR {n : Nat} {part : String} {d : Disk} (hwf : d.WellFormed)
    (h : CopiesR n part d ∧ Opens part d) : StoreR n part d :=
  ⟨hwf, fun i hi => Nat.lt_trans (h.1 i hi).1 (by decide), fun i hi => (h.1 i hi).2, h.2⟩

theorem StoreR.copiesR {n : Nat} {part : String} {d : Disk} (h : StoreR n part d) :
    CopiesR n part d :=
  fun i hi => ⟨(h.opens.2 i hi).1, h.room i hi⟩

theorem StoreR.mono {n m : Nat} {part : String} {d : Disk} (h : StoreR n part d) (hm : m ≤ n) :
    StoreR m part d :=
  ⟨h.wf, h.fits, fun i hi => Nat.lt_of_le_of_lt (Nat.add_le_add_left hm _) (h.room i hi),
    h.opens⟩

/--
What a call leaves when it keeps `P` up to the exception `bad`: after Ok every crash state
meets `P`, after an error or at a crash every crash state meets `P` or `bad`. No panic and
no divergence.
-/
def closedPost {α E : Type} (P bad : Disk → Prop) : Post (core.result.Result α E) where
  ok r w' := match r with
    | .Ok _ => CrashSafe P w'
    | .Err _ => CrashSafe (fun d => P d ∨ bad d) w'
  crash w' := CrashSafe (fun d => P d ∨ bad d) w'

/-! ## The copies of an idle handle -/

variable {s : Store} {w v : World} {n : Nat}

/-- The version of each copy of a valid handle is below the next version. -/
theorem ValidAt.version_lt_next {s : InnerS} {cb : Copies} (hv : ValidAt s cb) {i : Nat}
    (hi : i < 2) :
    (copy s i).version.toNat + 1 ≤ s.state.next_version.toNat := by
  have hn := hv.next
  have hw := hv.wins
  have hc2 := hv.cursor
  by_cases hz : cur s = 0
  · rw [hz] at hn hw
    simp only [ite_true] at hw
    have hle := UInt64.le_iff_toNat_le.mp hw
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;> omega
  · have h1 : cur s = 1 := by omega
    rw [h1] at hn hw
    simp only [Nat.succ_ne_zero, ite_false] at hw
    have hlt' := UInt64.lt_iff_toNat_lt.mp hw
    rcases (by omega : i = 0 ∨ i = 1) with rfl | rfl <;> omega

/-- Every crash state of the world of a live idle handle shows the bytes the handle keeps. -/
theorem LiveIdle.copyBytes_crash (hl : LiveIdle s w) {d : Disk} (hd : crashStates w d)
    {i : Nat} (hi : i < 2) : copyBytes d s._0.partition i = copiesOf w s._0 i := by
  obtain ⟨f, hN, hp, hv, -⟩ := hl.named i hi
  rw [hN.crashed_pinned hp ((crashStates_idle hl.idle d).mp hd), hv]

/-- The crash states of a live idle handle with room for `n` commits meet `CopiesR n`. -/
theorem LiveIdle.copiesR (hl : LiveIdle s w) (hn : n ≤ (absOf s).headroom) :
    CrashSafe (CopiesR n s._0.partition) w := fun d hd i hi => by
  rw [hl.copyBytes_crash hd hi, hl.valid.ver i hi]
  refine ⟨hl.valid.size _ hi, ?_⟩
  have h1 := hl.valid.version_lt_next hi
  have h2 := s._0.state.next_version.toNat_lt
  simp only [absOf] at hn
  omega

/-- Every crash state of the world of a live idle handle reopens: both copies load. -/
theorem LiveIdle.opens (hl : LiveIdle s w) : CrashSafe (Opens s._0.partition) w := fun d hd => by
  refine ⟨?_, fun i hi => ?_⟩
  · rw [hl.copyBytes_crash hd (by decide), hl.copyBytes_crash hd (by decide)]
    exact reopenOf_ne_corrupt (.inl ⟨hl.valid.loads 0 (by decide),
      (hl.valid.loads 1 (by decide)).ne_corrupt⟩)
  · have h := hl.copiesR (Nat.zero_le _) d hd i hi
    exact ⟨h.1, by have := h.2; omega⟩

/-- A live idle handle whose crash states have room for `n + 1` commits has room for `n + 1`
commits by its own count: `n < headroom`. -/
theorem LiveIdle.lt_headroom (hl : LiveIdle s w)
    (h : CrashSafe (CopiesR (n + 1) s._0.partition) w) : n < (absOf s).headroom := by
  obtain ⟨d, hd⟩ := hl.crashState
  have hc := (h d hd (cur s._0) hl.valid.cursor).2
  rw [hl.copyBytes_crash hd hl.valid.cursor, hl.valid.ver _ hl.valid.cursor] at hc
  have hn := hl.valid.next
  simp only [absOf]
  omega

/-! ## Part way through a commit -/

/--
Part way through a commit each copy in every crash state is shorter than 2^63 bytes, and has
a version at least `n + 2` below 2^64 or the crash state shows a colliding torn image of the
commit, given that `next_version` leaves that room.
-/
theorem crashOf_copy_or (hl : LiveIdle s w) (h : CrashOf s w v (Allowed w s._0))
    (hnext : s._0.state.next_version.toNat + 1 + n < 2 ^ 64)
    (hnew : (newBytes s._0).size < 2 ^ 63) {d : Disk} (hd : crashStates v d) {i : Nat}
    (hi : i < 2) :
    (copyBytes d s._0.partition i).size < 2 ^ 63 ∧
      ((copyOf (copyBytes d s._0.partition i)).1.toNat + 1 + n < 2 ^ 64 ∨
        CollisionOn w s._0 d) := by
  obtain ⟨l, ha, hc⟩ := h d hd
  have hm := hl.mid ha
  have hv := hl.valid
  have hct : i = cur s._0 ∨ i = tgt s._0 := by
    rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h0, h1⟩ <;> omega
  rcases hct with rfl | rfl
  · obtain ⟨f, hN, hp, hb⟩ := hm.kept
    rw [hN.crashed_pinned hp hc, hb]
    have := hv.version_lt_next hi
    exact ⟨hv.size _ hi, .inl (by rw [hv.ver _ hi]; omega)⟩
  · obtain ⟨f, hN, hin⟩ := hm.torn
    obtain ⟨c, hcc, hb⟩ := hN.crashed hc
    have hc' := hin c hcc
    have hold : (oldBytes w s._0).size < 2 ^ 63 := by
      exact hv.size _ hi
    have hsz := commitLog_size_le hc'
    refine ⟨by rw [hb]; omega, ?_⟩
    by_cases hver : Verifies c
    · by_cases ho : c = oldBytes w s._0
      · subst ho
        rw [hb, oldBytes]
        have := hv.version_lt_next hi
        exact .inl (by rw [hv.ver _ hi]; omega)
      · by_cases hn : c = newBytes s._0
        · subst hn
          rw [hb]
          exact .inl (by rw [hv.copyOf_new]; exact hnext)
        · by_cases hw : TakesReopen (tgt s._0) (copyBytes d s._0.partition (tgt s._0))
              (copyBytes d s._0.partition (1 - tgt s._0))
          · exact .inr (hm.collisionOn_of hv hc (by rw [hb]; exact ⟨hc', hver, ho, hn⟩) hw)
          · obtain ⟨-, -, hle⟩ := pick_of_not_takes (tgt_lt_two _) hw
            obtain ⟨f, hK, hp, hk⟩ := hm.kept
            rw [hv.other_eq_cur, hK.crashed_pinned hp hc, hk, hv.ver _ hv.cursor] at hle
            have := hv.version_lt_next hv.cursor
            have := UInt64.le_iff_toNat_le.mp hle
            exact .inl (by omega)
    · rw [hb, copyOf_torn hver]
      have h0 : (0 : U64).toNat = 0 := rfl
      exact .inl (by show (0 : U64).toNat + 1 + n < 2 ^ 64; omega)

/-- Part way through a commit every crash state reopens, or shows a colliding torn image of
the commit. -/
theorem crashOf_opens_or (hl : LiveIdle s w) (h : CrashOf s w v (Allowed w s._0))
    (hr : 0 < (absOf s).headroom) (hs : Small s._0) {d : Disk}
    (hd : crashStates v d) : Opens s._0.partition d ∨ CollisionOn w s._0 d := by
  by_cases hx : CollisionOn w s._0 d
  · exact .inr hx
  have hroom : InitRoom s._0.partition d := by
    have hnext : s._0.state.next_version.toNat + 1 + 0 < 2 ^ 64 := by
      have := s._0.state.next_version.toNat_lt
      simp only [absOf] at hr
      omega
    have hnew : (newBytes s._0).size < 2 ^ 63 := by
      rw [newBytes_size]
      unfold Small at hs
      omega
    intro i hi
    have h' := crashOf_copy_or hl h hnext hnew hd hi
    exact ⟨h'.1, h'.2.resolve_right hx⟩
  obtain ⟨l, ha, hc⟩ := h d hd
  have hm := hl.mid ha
  have hv := hl.valid
  obtain ⟨f, hN, hp, hb⟩ := hm.kept
  obtain ⟨ft, hNt, hin⟩ := hm.torn
  obtain ⟨c, hcc, hbt⟩ := hNt.crashed hc
  have hk : Loads (copyBytes d s._0.partition (cur s._0)) := by
    rw [hN.crashed_pinned hp hc, hb]
    exact hv.loads _ hv.cursor
  have ht : image (copyBytes d s._0.partition (tgt s._0)) ≠ .corrupt ∨ CollisionOn w s._0 d := by
    by_cases hver : Verifies c
    · by_cases ho : c = oldBytes w s._0
      · rw [hbt, ho]
        exact .inl (hv.loads _ (tgt_lt_two _)).ne_corrupt
      · by_cases hn : c = newBytes s._0
        · rw [hbt, hn]
          exact .inl (show Loads (encCopy _ _) from ⟨_, _, image_encCopy _ _⟩).ne_corrupt
        · by_cases hw : TakesReopen (tgt s._0) (copyBytes d s._0.partition (tgt s._0))
              (copyBytes d s._0.partition (1 - tgt s._0))
          · exact .inr
              (hm.collisionOn_of hv hc (by rw [hbt]; exact ⟨hin c hcc, hver, ho, hn⟩) hw)
          · exact .inl (pick_of_not_takes (tgt_lt_two _) hw).2.1
    · rw [hbt]
      exact .inl (image_ne_corrupt hver)
  have ht := ht.resolve_right hx
  refine .inl ⟨?_, hroom⟩
  rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h0, h1⟩
  · rw [h0] at hk; rw [h1] at ht; exact reopenOf_ne_corrupt (.inl ⟨hk, ht⟩)
  · rw [h0] at hk; rw [h1] at ht; exact reopenOf_ne_corrupt (.inr ⟨hk, ht⟩)

/-- Part way through a commit of a handle with room for `n + 1` commits, every crash state
meets `CopiesR n` and reopens, or shows a colliding torn image of the commit. -/
theorem crashOf_copiesR_or (hl : LiveIdle s w) (h : CrashOf s w v (Allowed w s._0))
    (hn : n < (absOf s).headroom) (hs : Small s._0) {d : Disk} (hd : crashStates v d) :
    CopiesR n s._0.partition d ∧ Opens s._0.partition d ∨ CollisionOn w s._0 d := by
  by_cases hx : CollisionOn w s._0 d
  · exact .inr hx
  · have hnext : s._0.state.next_version.toNat + 1 + n < 2 ^ 64 := by
      have := s._0.state.next_version.toNat_lt
      simp only [absOf] at hn
      omega
    have hnew : (newBytes s._0).size < 2 ^ 63 := by
      rw [newBytes_size]
      unfold Small at hs
      omega
    refine .inl ⟨fun i hi => ?_,
      (crashOf_opens_or hl h (by omega) hs hd).resolve_right hx⟩
    let h' := crashOf_copy_or hl h hnext hnew hd hi
    exact ⟨h'.1, h'.2.resolve_right hx⟩

/-! ## `sync` -/

/-- `closedPost` of `CopiesR n` and `Opens`, with the collision of the commit as exception,
accepts the ends of a commit of an idle handle with room for `n + 1` commits. -/
theorem syncEnds_copiesR (hl : LiveIdle s w) (hn : n < (absOf s).headroom)
    (hs : Small s._0) :
    SyncEnds s w (closedPost (fun d => CopiesR n s._0.partition d ∧ Opens s._0.partition d)
      (CollisionOn w s._0)) where
  skip _ := fun d hd => ⟨hl.copiesR (Nat.le_of_lt hn) d hd, hl.opens d hd⟩
  ok s' v hc hl' := by
    have hn' : n ≤ (absOf ⟨s'⟩).headroom := by
      simp only [absOf, hc.next] at hn ⊢
      omega
    have h : CrashSafe (fun d => CopiesR n (⟨s'⟩ : Store)._0.partition d ∧
        Opens (⟨s'⟩ : Store)._0.partition d) v := fun d hd => ⟨hl'.copiesR hn' d hd, hl'.opens d hd⟩
    rw [show (⟨s'⟩ : Store)._0.partition = s._0.partition from hc.partition] at h
    exact h
  err _ _ _ h := fun _ hd => crashOf_copiesR_or hl h hn hs hd
  crash _ h := fun _ hd => crashOf_copiesR_or hl h hn hs hd

/--
`sync` keeps `CopiesR n` and `Opens` up to the collision of this commit. Premises: a live
handle with room for `n + 1` commits whose store fits one blob page, and every crash state
before the call meets `CopiesR n` and `Opens` (it shows in the wait for a started sync).
-/
theorem sync_copiesR (s : Store) (w : World) (hl : Live s w)
    (hn : n < (absOf s).headroom) (hs : Small s._0)
    (hst : CrashSafe (fun d => CopiesR n s._0.partition d ∧ Opens s._0.partition d) w) :
    wp (Metadata.sync.closure_0 s)
      (closedPost (fun d => CopiesR n s._0.partition d ∧ Opens s._0.partition d)
        (CollisionOn w s._0)) w := by
  cases hp : s._0.state.pending with
  | none =>
    have hi := hl.idle_of_none hp
    exact sync_idle_of writeRule.quiet s w hi (by omega) hs (syncEnds_copiesR hi hn hs)
  | some c =>
    rw [sync_some hp]
    refine hl.wp_completion hp _ _ (fun w' hi hsh hk _ => ?_) (fun e w' hx hsh _ => ?_)
      (fun w' hsh d hd => .inl (hst d (hsh d hd)))
    · refine wp_mono (sync_idle_of writeRule.quiet (quietS s) w' hi (by
        show 0 < 2 ^ 64 - 1 - s._0.state.next_version.toNat
        simp only [absOf] at hn; omega) hs
        (syncEnds_copiesR hi hn hs)) ?_ id ?_ id
      · intro r v hr
        cases r with
        | Ok _ => exact hr
        | Err _ => exact fun d hd => (hr d hd).imp id (hk d).mp
      · exact fun v hr d hd => (hr d hd).imp id (hk d).mp
    · show wp (core.mem.drop_glue s >>= fun _ =>
        pure (core.result.Result.Err (commonware_storage.metadata.Error.Runtime e)))
        (closedPost (fun d => CopiesR n s._0.partition d ∧ Opens s._0.partition d)
          (CollisionOn w s._0)) w'
      rw [wp_bind]
      refine wp_drop_shrinks hsh hx _ fun v' hv' => ?_
      exact ⟨by simp only [Post.bind_ok, wp_pure]; exact fun d hd => .inl (hst d (hv' d hd)),
        fun d hd => .inl (hst d (hv' d hd))⟩

/-- `closedPost` of `Opens`, with the collision of the commit as exception, accepts the ends of
a commit of an idle handle. -/
theorem syncEnds_opens (hl : LiveIdle s w) (hr : 0 < (absOf s).headroom) (hs : Small s._0) :
    SyncEnds s w (closedPost (Opens s._0.partition) (CollisionOn w s._0)) where
  skip _ := hl.opens
  ok s' v hc hl' := by
    have h := hl'.opens
    rw [show (⟨s'⟩ : Store)._0.partition = s._0.partition from hc.partition] at h
    exact h
  err _ _ _ h := fun _ hd => crashOf_opens_or hl h hr hs hd
  crash _ h := fun _ hd => crashOf_opens_or hl h hr hs hd

/--
`sync` keeps `Opens` up to the collision of this commit: wherever it stops, a reopen of the
store returns a handle, or the crash state shows a colliding torn image of the commit. The
image is named by the world of the call: when the call first awaits a started sync, the commit
starts later, and the await keeps the buffers of the copies (`Live.wp_completion`). An error
returns with nothing in flight.

Premises: a live handle with room for one commit whose store fits one blob page, and every
crash state before the call reopens (it shows in the wait for a started sync).

* Ok: every crash state reopens.
* Err: nothing is in flight, and every crash state reopens or shows a colliding torn image of
  the commit.
* crash: every crash state reopens or shows a colliding torn image of the commit.
* panic, divergence: none.
-/
theorem sync_opens (s : Store) (w : World) (hl : Live s w) (hn : 0 < (absOf s).headroom)
    (hs : Small s._0) (hst : CrashSafe (Opens s._0.partition) w) :
    wp (Metadata.sync.closure_0 s)
      (errIdle (closedPost (Opens s._0.partition) (CollisionOn w s._0))) w := by
  cases hp : s._0.state.pending with
  | none =>
    have hi := hl.idle_of_none hp
    exact sync_idle_of writeRule.quiet s w hi hn hs (syncEnds_opens hi hn hs).errIdle
  | some c =>
    rw [sync_some hp]
    refine hl.wp_completion hp _ _ (fun w' hi hsh hk _ => ?_) (fun e w' hx hsh _ => ?_)
      (fun w' hsh d hd => .inl (hst d (hsh d hd)))
    · have hq : 0 < (absOf (quietS s)).headroom := by
        show 0 < 2 ^ 64 - 1 - s._0.state.next_version.toNat
        simp only [absOf] at hn; omega
      refine wp_mono (sync_idle_of writeRule.quiet (quietS s) w' hi hq hs
        (syncEnds_opens hi hq hs).errIdle) ?_ id ?_ id
      · intro r v hr
        cases r with
        | Ok _ => exact hr
        | Err _ => exact ⟨fun d hd => (hr.1 d hd).imp id (hk d).mp, hr.2⟩
      · exact fun v hr d hd => (hr d hd).imp id (hk d).mp
    · show wp (core.mem.drop_glue s >>= fun _ =>
        pure (core.result.Result.Err (commonware_storage.metadata.Error.Runtime e)))
        (errIdle (closedPost (Opens s._0.partition) (CollisionOn w s._0))) w'
      rw [wp_bind]
      refine wp_drop_shrinks_idle hsh hx _ fun v' hv' => ?_
      exact ⟨fun hi => by
          simp only [Post.bind_ok, wp_pure]
          exact ⟨fun d hd => .inl (hst d (hv' d hd)), fun _ _ => hi⟩,
        fun d hd => .inl (hst d (hv' d hd))⟩

/-- A post on crash states, with the disk of the world well formed, gives `StoreR`. -/
theorem crashSafe_storeR {P : Disk → Prop} {part : String} {v : World}
    (hwf : v.disk.WellFormed) (h : CrashSafe (fun d => (CopiesR n part d ∧ Opens part d) ∨ P d) v) :
    CrashSafe (fun d => StoreR n part d ∨ P d) v := fun d hd =>
  (h d hd).imp (StoreR.of_copiesR (hwf.crashStates hd)) id

/--
`sync` keeps `StoreR n` in every crash state wherever it stops, up to a colliding torn image
of this commit.

Premises: a live handle with room for `n + 1` commits (`n < headroom`) whose store fits one
blob page (at most 240 entries, a limit of the proofs), a well-formed disk, and every crash
state before the call meets `StoreR n` (it shows in the wait for a started sync).

* Ok: every crash state meets `StoreR n`: a reopen returns a handle with room for `n`
  commits.
* Err and crash: every crash state meets `StoreR n` or shows a colliding torn image of the
  commit (`CollisionOn`).
* panic, divergence: none.
-/
theorem sync_storeR (s : Store) (w : World) (hl : Live s w)
    (hn : n < (absOf s).headroom) (hs : Small s._0) (hwf : w.disk.WellFormed)
    (hst : CrashSafe (StoreR n s._0.partition) w) :
    wp (Metadata.sync.closure_0 s) (closedPost (StoreR n s._0.partition) (CollisionOn w s._0))
      w := by
  refine wp_mono (wp_with_stable stable_wellFormed hwf
    (sync_copiesR s w hl hn hs fun d hd => ⟨(hst d hd).copiesR, (hst d hd).opens⟩)) ?_
    (fun h => h) ?_ (fun h => h)
  · intro r v ⟨h, hv⟩
    cases r with
    | Ok _ =>
      exact fun d hd => StoreR.of_copiesR (hv.crashStates hd) (h d hd)
    | Err _ => exact crashSafe_storeR hv h
  · intro v ⟨h, hv⟩
    exact crashSafe_storeR hv h

end Commonware.Proofs.Metadata.Real
