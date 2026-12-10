import Commonware.Proofs.MetadataRealStoreClosed
import Commonware.Proofs.FixedJournalR3PubInit

/-!
# The store part of the reboot predicate after `Checkpoint::open`

`StoreClosed` (FixedJournalR3RebootCommit.lean) asks that the store part `StoreD n part` of
the journal's reboot predicate holds in every crash state after a call of the checkpoint
store, up to an exception `bad`. For `Checkpoint::open` the exception is a stopped reset:
`init` truncates a copy that fails validation, and a crash in the truncation can leave a
proper prefix that verifies, whose version may leave no room for `n` commits and whose
entries may use other keys (`StopBad`, `ResetStop`).

```text
 step of init              crash states                                   StoreD from
 open, read, close, sync   bytes of a crash state before                  that crash state
 cut reset of copy i       copy i a prefix of the old copy, copy j kept    the old copies
                           a prefix that verifies                          (StopBad)
 Ok                        the copies of the handle                       LiveIdle.copiesR
```

`init_store_v` is the walk of `init` (`init_v`) with `V := SafeAt (storeOrStop ..)`.
`storeClosed_open` and `storeClosed_open_always` lift it through `Checkpoint::open`.
`init_opens_v` and `opens_open` are the same walk for `Opens` alone, which needs no room and
no keys: a store that reopens keeps reopening, up to a stopped reset.
`R3Pub.checkpoint_open_always` combines it with the journal invariant.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open Commonware.Proofs.FixedJournal.R3Reboot (StoreD StoreClosed storeClosedPost)
open Commonware.Proofs.FixedJournal.R3Pub (homeOf)
open Commonware.Proofs.Checkpoint (minit_eq)
open Commonware.Proofs.Journal (wp_and)

variable {n : Nat} {part : String} {w0 w : World} {i j : Nat} {b bj : Blob} {bytes bytesj : Bytes}


/-- The store part of the reboot predicate, or a stopped reset of a crash state of `w0`. -/
def storeOrStop (n : Nat) (part : String) (w0 : World) (d' : Disk) : Prop :=
  StoreD n part d' ∨ StopBad part w0 d'

/-- A well formed disk with the bytes of a disk of the store part is one. -/
theorem storeD_of_bytes {d d' : Disk} (h : StoreD n part d) (hwf : d'.WellFormed)
    (he : bytesAt d' = bytesAt d) : StoreD n part d' := by
  have hc : ∀ k, copyBytes d' part k = copyBytes d part k := fun k => by
    rw [copyBytes_eq_bytesAt, copyBytes_eq_bytesAt, he]
  exact ⟨hwf, fun k hk => by rw [hc]; exact h.fits k hk, fun k hk => by rw [hc]; exact h.room k hk,
    by rw [durableOf_congr he]; exact h.keys, h.opens.of_bytes hc⟩

/-- A prefix of a copy that fails validation does not corrupt, unless it is nonempty, proper
and verifies: a stopped reset. -/
theorem image_prefix_ne_corrupt {bytes : Bytes} (himg : image bytes = .invalid) {m : Nat}
    (hm : m ≤ bytes.size) (hns : ¬(0 < m ∧ m < bytes.size ∧ Verifies (bytes.extract 0 m))) :
    image (bytes.extract 0 m) ≠ .corrupt := by
  by_cases hv : Verifies (bytes.extract 0 m)
  · by_cases h0 : m = 0
    · have he : bytes.extract 0 m = #[] := by subst h0; simp
      rw [he, image_empty]
      exact fun h => nomatch h
    · have hsz : m = bytes.size := by
        rcases Nat.lt_or_ge m bytes.size with hlt | hge
        · exact absurd ⟨by omega, hlt, hv⟩ hns
        · omega
      have he : bytes.extract 0 m = bytes := by subst hsz; simp
      rw [he, himg]
      exact fun h => nomatch h
  · exact image_ne_corrupt hv

/-- The cut of the reset of copy `i`: a crash state of the world before, or copy `i` cut to a
prefix of its bytes and copy `j` as held. -/
theorem cut_resize_cases (hr : Ready w) (hi : Held w.disk part i b bytes)
    (hj : Held w.disk part j bj bytesj) (hi2 : i < 2) (hj2 : j < 2) (hij : i ≠ j) {d' : Disk}
    (hd' : crashStates (w.cutAt (.resize b.id 0)) d') :
    crashStates w d' ∨ ∃ m, m ≤ bytes.size ∧ copyBytes d' part i = bytes.extract 0 m ∧
      copyBytes d' part j = bytesj := by
  obtain ⟨choice, hc⟩ := (crashStates_cutAt hr.idle _ d').mp hd'
  obtain ⟨fi, hNi, hli, hlogi, hduri⟩ := hi
  obtain ⟨fj, hNj, -, hlogj, hdurj⟩ := hj
  have hf : w.disk.handle? b.id = some fi := by simp [Disk.handle?, hNi.file, hli]
  have hvi : fi.visible = bytes := by simp [File.visible, hlogi, hduri, applyLog]
  have hvj : fj.visible = bytesj := by simp [File.visible, hlogj, hdurj, applyLog]
  have hpj : AllPinned fj.log := by rw [hlogj]; exact fun m hm => nomatch hm
  rcases interrupt_resize_zero hf choice with he | ⟨r, hrle, he⟩
  · rw [he] at hc
    exact .inl ((crashStates_idle hr.idle _).mpr hc)
  · rw [he] at hc
    have hne : b.id ≠ bj.id := hNi.id_ne hNj hi2 hj2 hij
    obtain ⟨c, hcc, hb⟩ := (hNi.logMuts [.resize r]).crashed hc
    simp only [hlogi, hduri, List.nil_append] at hcc
    obtain ⟨m, hm, rfl⟩ := crashContents_shrink (by rw [← hvi]; exact hrle) hcc
    exact .inr ⟨m, hm, hb, by
      rw [(hNj.other_logMuts hne [.resize r]).crashed_pinned hpj hc, hvj]⟩

/-- A crash that cuts the reset of copy `i`, which fails validation, leaves the store part of a
crash state before, or a stopped reset. -/
theorem storeOrStop_cut_resize (hs0 : CrashSafe (StoreD n part) w0) (hr : Ready w)
    (hO : Old bytesAt w0 w) (hi : Held w.disk part i b bytes) (hj : Held w.disk part j bj bytesj)
    (hi2 : i < 2) (hj2 : j < 2) (hij : i ≠ j) (himg : image bytes = .invalid) :
    CrashSafe (storeOrStop n part w0) (w.cutAt (.resize b.id 0)) := by
  intro d' hd'
  have hwf' : d'.WellFormed := Disk.WellFormed.crashStates hr.wf hd'
  rcases cut_resize_cases hr hi hj hi2 hj2 hij hd' with hd | ⟨m, hm, hci, hcj⟩
  · obtain ⟨d0, hd0, he⟩ := hO d' hd
    exact .inl (storeD_of_bytes (hs0 d0 hd0) hwf' he)
  · obtain ⟨d1, hd1⟩ := crashed_exists w.disk
    obtain ⟨d0, hd0, he⟩ := hO d1 ((crashStates_idle hr.idle _).mpr hd1)
    have hi0 : copyBytes d0 part i = bytes := by
      rw [copyBytes_eq_bytesAt, ← he]; exact hi.crashed hd1
    have hj0 : copyBytes d0 part j = bytesj := by
      rw [copyBytes_eq_bytesAt, ← he]; exact hj.crashed hd1
    have hS := hs0 d0 hd0
    by_cases hstop : 0 < m ∧ m < bytes.size ∧ Verifies (bytes.extract 0 m)
    · obtain ⟨h0, hlt, hv⟩ := hstop
      have hji : j = 1 - i := by omega
      subst hji
      exact .inr ⟨d0, hd0, i, hi2, by rw [hi0]; exact himg, m, h0, by rw [hi0]; exact hlt,
        by rw [hci, hi0], by rw [hci]; exact hv, by rw [hcj, hj0]⟩
    · have hcp := (prefix_or_stop himg hm).resolve_right hstop
      have hall : ∀ k, k < 2 → copyOf (copyBytes d' part k) = copyOf (copyBytes d0 part k) ∧
          (copyBytes d' part k).size ≤ (copyBytes d0 part k).size := by
        intro k hk
        rcases (by omega : k = i ∨ k = j) with rfl | rfl
        · exact ⟨by rw [hci, hi0, hcp], by rw [hci, hi0, Array.size_extract]; omega⟩
        · exact ⟨by rw [hcj, hj0], Nat.le_of_eq (by rw [hcj, hj0])⟩
      have hd : durableOf part d' = durableOf part d0 := by
        unfold durableOf
        rw [(hall 0 (by decide)).1, (hall 1 (by decide)).1]
      have hci' : image (copyBytes d' part i) ≠ .corrupt := by
        rw [hci]; exact image_prefix_ne_corrupt himg hm hstop
      have hcj' : Loads (copyBytes d' part j) := by
        have ho := loads_of_reopenOf hS.opens.1
        rw [hcj, ← hj0]
        rcases (by omega : i = 0 ∧ j = 1 ∨ i = 1 ∧ j = 0) with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
        · exact ho.1 (by rw [hi0]; exact himg)
        · exact ho.2 (by rw [hi0]; exact himg)
      have hop : Opens part d' := by
        refine ⟨?_, hS.opens.2.of_le hall⟩
        rcases (by omega : i = 0 ∧ j = 1 ∨ i = 1 ∧ j = 0) with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
        · exact reopenOf_ne_corrupt (.inr ⟨hcj', hci'⟩)
        · exact reopenOf_ne_corrupt (.inl ⟨hcj', hci'⟩)
      exact .inl ⟨hwf', fun k hk => Nat.lt_of_le_of_lt (hall k hk).2 (hS.fits k hk),
        fun k hk => by rw [(hall k hk).1]; exact hS.room k hk, by rw [hd]; exact hS.keys, hop⟩

/-- `storeOrStop` meets `InitSteps` when every crash state of `w0` meets the store part. -/
theorem InitSteps.store (hs0 : CrashSafe (StoreD n part) w0) :
    InitSteps (SafeAt (storeOrStop n part w0)) part w0 :=
  InitSteps.safeAt (fun _ hwf hO d' hd' =>
      let ⟨d0, hd0, he⟩ := hO d' hd'
      .inl (storeD_of_bytes (hs0 d0 hd0) (hwf.crashStates hd') he))
    fun _ _ _ _ _ _ _ hr hO hi hj hi2 hj2 hij himg =>
      storeOrStop_cut_resize hs0 hr hO hi hj hi2 hj2 hij himg

/-- `init` keeps the store part of the reboot predicate, up to a stopped reset, in every world
it passes through. -/
theorem init_store_v (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : Openable cfg.partition w) (hs : CrashSafe (StoreD n cfg.partition) w) :
    wpv (SafeAt (storeOrStop n cfg.partition w))
      (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) (initPostSafe cfg w) w :=
  init_v ctx cfg w ho (InitSteps.store hs)
    ⟨Tame.of_pending_nil ho.wf ho.idle, fun d hd => .inl (hs d hd)⟩

/-- After an Ok `init` with room for `n` commits by the count of the handle, every crash state
meets the store part: the copies of a live idle handle leave the room, and the staged entries
are those of a crash state before. -/
theorem storeD_of_init_ok {cfg : Config Unit} {s : Store} {w' : World}
    (hs : CrashSafe (StoreD n cfg.partition) w) (h : (initPostSafe cfg w).ok (.Ok s) w')
    (hn : n ≤ (absOf s).headroom) (hwf : w'.disk.WellFormed) :
    CrashSafe (StoreD n cfg.partition) w' := by
  obtain ⟨hl, hp, hc, d, hd, hst, -⟩ := h
  have hR := hl.copiesR hn
  rw [hp] at hR
  intro d' hd'
  have hO := hl.opens
  rw [hp] at hO
  refine ⟨hwf.crashStates hd', fun k hk => Nat.lt_trans (hR d' hd' k hk).1 (by decide),
    fun k hk => (hR d' hd' k hk).2, ?_, hO d' hd'⟩
  rw [hc d' hd', hst]
  exact (hs d hd).keys

/-- Room for `n` commits in every crash state. -/
theorem roomFor_of_storeD (hs : CrashSafe (StoreD n part) w) : RoomFor n part w :=
  fun d hd k hk => (hs d hd).room k hk

/--
`Checkpoint::open` keeps the store part of the journal's reboot predicate, up to a stopped
reset (`StoreClosed` with `bad := StopBad`).

Premises: `Openable` for the partition `{p}-metadata`: nothing pending, a well formed disk
(the size and version clauses follow from the next premise). Every crash state of the world
before meets `StoreD n` for that partition.

* Ok: every crash state meets `StoreD n`.
* Err: every crash state meets `StoreD n`, or is a stopped reset of a crash state before: one
  copy a nonempty proper prefix that verifies of a copy that failed validation, the other
  copy unchanged (`StopBad`).
* panic: none.
* crash: as Err.
* divergence: none.
-/
theorem storeClosed_open
    (n : Nat) (p : String) (ctx : Storage) (w : World)
    (ho : Openable (homeOf p).partition w) (hs : CrashSafe (StoreD n (homeOf p).partition) w) :
    StoreClosed n (homeOf p).partition (StopBad (homeOf p).partition w)
      (Checkpoint.«open».closure_0 ctx p) w := by
  have hK := openRoom_store n ctx (homeOf p) w ho (roomFor_of_storeD hs)
  have hV := wpv.wp_v (init_store_v (n := n) ctx (homeOf p) w ho hs)
  unfold StoreClosed Checkpoint.«open».closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, M.onDrop_pure_bind, wp_onDrop,
    Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new,
    Commonware.Std.Fmt.format_metadata, core.hint.must_use, minit_eq (storeContract n), pure_bind,
    Future.await, wp_bind]
  refine wp_mono (wp_and hV hK) ?_ (fun h => h.1.elim) ?_ (fun h => h.1.elim)
  · rintro r w' ⟨⟨h, hv⟩, hk⟩
    cases r with
    | Ok m =>
      show wp (pure (core.result.Result.Ok (⟨m⟩ : Checkpoint Storage))) _ w'
      rw [wp_pure]
      exact storeD_of_init_ok hs h (hk m rfl) hv.1.disk
    | Err e =>
      show wp (pure (core.result.Result.Err (commonware_storage.journal.Error.Metadata e))) _ w'
      rw [wp_pure]
      exact hv.2
  · rintro w' ⟨⟨-, hv⟩, -⟩
    exact hv.2

/--
`storeClosed_open` in every visited world: wherever the run of `Checkpoint::open` is, also
when it never returns, every crash state meets `StoreD n` for `{p}-metadata` or is a stopped
reset of a crash state before (`storeOrStop`), and the disk is well formed with every
pending write on a handle of this run (`SafeAt`).

Premises: as `storeClosed_open`.

* Ok, Err: as `storeClosed_open`.
* panic: none.
* crash: in every world the run passes through, also when it never returns, every crash state
  meets `StoreD n` or is a stopped reset of a crash state before.
* divergence: none.
-/
theorem storeClosed_open_always
    (n : Nat) (p : String) (ctx : Storage) (w : World)
    (ho : Openable (homeOf p).partition w) (hs : CrashSafe (StoreD n (homeOf p).partition) w) :
    wpv (SafeAt (storeOrStop n (homeOf p).partition w)) (Checkpoint.«open».closure_0 ctx p)
      (storeClosedPost n (homeOf p).partition (StopBad (homeOf p).partition w)) w := by
  refine wpv_of_wp (storeClosed_open n p ctx w ho hs) ?_
  have hA := (init_store_v (n := n) ctx (homeOf p) w ho hs).always
  unfold Checkpoint.«open».closure_0
  simp only [M.onDrops_pure_bind, M.always_onDrops, M.onDrop_pure_bind, M.always_onDrop,
    Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new,
    Commonware.Std.Fmt.format_metadata, core.hint.must_use, minit_eq (storeContract n), pure_bind,
    Future.await]
  refine M.always_bind.mpr ⟨hA, fun r w' hr => ?_⟩
  cases r with
  | Ok m => exact M.always_pure.mpr (hA.result_ok hr)
  | Err e => exact M.always_pure.mpr (hA.result_ok hr)

/-! ## The store reopens -/

/-- A reopen of the store in partition `part` returns a handle on `d'`, or `d'` is a stopped
reset of a crash state of `w0`. -/
def opensOrStop (part : String) (w0 : World) (d' : Disk) : Prop :=
  Opens part d' ∨ StopBad part w0 d'

/-- A disk with the bytes of a disk that reopens reopens. -/
theorem opens_of_bytes {d d' : Disk} (h : Opens part d) (he : bytesAt d' = bytesAt d) :
    Opens part d' := by
  exact h.of_bytes fun k => by rw [copyBytes_eq_bytesAt, copyBytes_eq_bytesAt, he]

/-- A crash that cuts the reset of copy `i`, which fails validation, leaves a disk that
reopens, or a stopped reset, when every crash state before reopens. The other copy loads, so
only a prefix of copy `i` that verifies and does not decode could corrupt, and that is a
stopped reset. -/
theorem opensOrStop_cut_resize (hs0 : CrashSafe (Opens part) w0) (hr : Ready w)
    (hO : Old bytesAt w0 w) (hi : Held w.disk part i b bytes) (hj : Held w.disk part j bj bytesj)
    (hi2 : i < 2) (hj2 : j < 2) (hij : i ≠ j) (himg : image bytes = .invalid) :
    CrashSafe (opensOrStop part w0) (w.cutAt (.resize b.id 0)) := by
  intro d' hd'
  rcases cut_resize_cases hr hi hj hi2 hj2 hij hd' with hd | ⟨m, hm, hci, hcj⟩
  · obtain ⟨d0, hd0, he⟩ := hO d' hd
    exact .inl (opens_of_bytes (hs0 d0 hd0) he)
  · obtain ⟨d1, hd1⟩ := crashed_exists w.disk
    obtain ⟨d0, hd0, he⟩ := hO d1 ((crashStates_idle hr.idle _).mpr hd1)
    have hi0 : copyBytes d0 part i = bytes := by
      rw [copyBytes_eq_bytesAt, ← he]; exact hi.crashed hd1
    have hj0 : copyBytes d0 part j = bytesj := by
      rw [copyBytes_eq_bytesAt, ← he]; exact hj.crashed hd1
    by_cases hstop : 0 < m ∧ m < bytes.size ∧ Verifies (bytes.extract 0 m)
    · obtain ⟨h0, hlt, hv⟩ := hstop
      have hji : j = 1 - i := by omega
      subst hji
      exact .inr ⟨d0, hd0, i, hi2, by rw [hi0]; exact himg, m, h0, by rw [hi0]; exact hlt,
        by rw [hci, hi0], by rw [hci]; exact hv, by rw [hcj, hj0]⟩
    · have hcp := (prefix_or_stop himg hm).resolve_right hstop
      have hall : ∀ k, k < 2 → copyOf (copyBytes d' part k) = copyOf (copyBytes d0 part k) ∧
          (copyBytes d' part k).size ≤ (copyBytes d0 part k).size := by
        intro k hk
        rcases (by omega : k = i ∨ k = j) with rfl | rfl
        · exact ⟨by rw [hci, hi0, hcp], by rw [hci, hi0, Array.size_extract]; omega⟩
        · exact ⟨by rw [hcj, hj0], Nat.le_of_eq (by rw [hcj, hj0])⟩
      have hci' : image (copyBytes d' part i) ≠ .corrupt := by
        rw [hci]; exact image_prefix_ne_corrupt himg hm hstop
      have hcj' : Loads (copyBytes d' part j) := by
        have ho := loads_of_reopenOf (hs0 d0 hd0).1
        rw [hcj, ← hj0]
        rcases (by omega : i = 0 ∧ j = 1 ∨ i = 1 ∧ j = 0) with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
        · exact ho.1 (by rw [hi0]; exact himg)
        · exact ho.2 (by rw [hi0]; exact himg)
      refine .inl ⟨?_, (hs0 d0 hd0).2.of_le hall⟩
      rcases (by omega : i = 0 ∧ j = 1 ∨ i = 1 ∧ j = 0) with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
      · exact reopenOf_ne_corrupt (.inr ⟨hcj', hci'⟩)
      · exact reopenOf_ne_corrupt (.inl ⟨hcj', hci'⟩)

/-- `opensOrStop` meets `InitSteps` when every crash state of `w0` reopens. -/
theorem InitSteps.opens (hs0 : CrashSafe (Opens part) w0) :
    InitSteps (SafeAt (opensOrStop part w0)) part w0 :=
  InitSteps.safeAt (fun _ _ hO d' hd' =>
      let ⟨d0, hd0, he⟩ := hO d' hd'
      .inl (opens_of_bytes (hs0 d0 hd0) he))
    fun _ _ _ _ _ _ _ hr hO hi hj hi2 hj2 hij himg =>
      opensOrStop_cut_resize hs0 hr hO hi hj hi2 hj2 hij himg

/-- `init` keeps "every crash state reopens", up to a stopped reset, in every world it passes
through, when every crash state before the call reopens. -/
theorem init_opens_v (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : Openable cfg.partition w) (hs : CrashSafe (Opens cfg.partition) w) :
    wpv (SafeAt (opensOrStop cfg.partition w))
      (Metadata.init.closure_0 (K := U64) (V := V64) ctx cfg) (initPostSafe cfg w) w :=
  init_v ctx cfg w ho (InitSteps.opens hs)
    ⟨Tame.of_pending_nil ho.wf ho.idle, fun d hd => .inl (hs d hd)⟩

/--
`Checkpoint::open` keeps "every crash state reopens": wherever it stops, a reopen of the
store in `{p}-metadata` returns a handle, up to a stopped reset (`StopBad`).

Premises: `Openable` for the partition `{p}-metadata`, and every crash state of the world
before reopens the store.

* Ok: every crash state reopens: the copies of a live idle handle load.
* Err: every crash state reopens or is a stopped reset of a crash state before.
* panic: none.
* crash: as Err.
* divergence: none.
-/
theorem opens_open
    (p : String) (ctx : Storage) (w : World)
    (ho : Openable (homeOf p).partition w) (hs : CrashSafe (Opens (homeOf p).partition) w) :
    wp (Checkpoint.«open».closure_0 ctx p)
      (closedPost (Opens (homeOf p).partition) (StopBad (homeOf p).partition w)) w := by
  have hV := wpv.wp_v (init_opens_v ctx (homeOf p) w ho hs)
  unfold Checkpoint.«open».closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, M.onDrop_pure_bind, wp_onDrop,
    Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new,
    Commonware.Std.Fmt.format_metadata, core.hint.must_use, minit_eq (storeContract 0), pure_bind,
    Future.await, wp_bind]
  refine wp_mono hV ?_ (fun h => h.elim) ?_ (fun h => h.elim)
  · rintro r w' ⟨h, hv⟩
    cases r with
    | Ok m =>
      show wp (pure (core.result.Result.Ok (⟨m⟩ : Checkpoint Storage))) _ w'
      rw [wp_pure]
      obtain ⟨hl, hp, -⟩ := h
      have hO := hl.opens
      rw [hp] at hO
      exact hO
    | Err e =>
      show wp (pure (core.result.Result.Err (commonware_storage.journal.Error.Metadata e))) _ w'
      rw [wp_pure]
      exact hv.2
  · rintro w' ⟨-, hv⟩
    exact hv.2

end Commonware.Proofs.Metadata.Real

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata.Real
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open Commonware.Proofs.Checkpoint (minit_eq)

variable {n : Nat} {G : Geom} {lo : Nat}

/--
From a world at rest, `Checkpoint::open` keeps the journal invariant in every world it passes
through, also when it never returns: every crash state meets `InvD` or shows what a reopen
loads after a stopped reset of a copy of the store (`StopView`).

Premises: the blob partition is not the partition of the store, the world admits an open at
`storeContract n` (`Openable`), and it meets `Start`. The run of `Metadata::init` keeps old
entries or a stopped reset in every crash state (`init_safe_v`), a store that reopens or a
stopped reset (`init_opens_v`), and loses no backing of the blobs (`initFrame_store_always`).
-/
theorem checkpoint_open_always
    {p : String} (hpart : G.part ≠ (homeOf p).partition)
    (ctx : Storage) (w : World) (ho : (storeContract n).Openable (homeOf p) w)
    (hst : Start n G lo (homeOf p) w) :
    (Checkpoint.«open».closure_0 ctx p).Always
      (SafeAt (InvDOr n G lo (homeOf p) (StopView (homeOf p).partition w))) w := by
  have hS := (init_safe_v ctx (homeOf p) w ho.1).always
  have hF := (initFrame_store_always n G lo (homeOf p) hpart ctx w ho).always
  have hO := (init_opens_v ctx (homeOf p) w ho.1 hst.opens).always
  have hA : ((storeContract n).initF ctx (homeOf p)).Always
      (SafeAt (InvDOr n G lo (homeOf p) (StopView (homeOf p).partition w))) w :=
    ((hS.and hF).and hO).mono fun _ h => ⟨h.1.1.tame,
      (hst.stop h.1.1.crashSafe h.1.2.1 h.2.2 (p := 0) fun d _ => R3Pub.backed_zero d).invDOr⟩
  unfold Checkpoint.«open».closure_0
  simp only [M.onDrops_pure_bind, M.always_onDrops, M.onDrop_pure_bind, M.always_onDrop,
    Commonware.Std.Fmt.new_display_str,
    core.fmt.Arguments.new,
    Commonware.Std.Fmt.format_metadata, core.hint.must_use, minit_eq (storeContract n), pure_bind,
    Future.await]
  refine M.always_bind.mpr ⟨hA, fun r w' hr => ?_⟩
  cases r with
  | Ok m => exact M.always_pure.mpr (hA.result_ok hr)
  | Err e => exact M.always_pure.mpr (hA.result_ok hr)

end Commonware.Proofs.FixedJournal.R3Pub
