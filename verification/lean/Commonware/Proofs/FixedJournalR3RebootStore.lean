import Commonware.Proofs.MetadataRealCheckpointAlways

/-!
# The commits of the checkpoint keep `Reboot` in every visited world

`staged_commit_reboot`: a commit of a live checkpoint store at `storeContract n` leaves
`Reboot` in every crash state of every world it passes through, up to a torn image of the
commit whose checksum verifies (`(storeContract n).Torn`). Each part of the predicate comes
from a theorem about the generated code:

```text
 part of Reboot     every visited world                 at the end (wp)
 store part StoreD  storeClosed_commit_always           storeClosed_commit
 entries shown      cp_sync_always: old, new or torn    commit_of_staged_safe
 blobs (G.part)     sync_frame_always (this file)       sync_frame_store
```

The blobs give the journal part through a predicate local to the blob partition
(`BlobsGive`). The cut world of each write or resize of the commit changes the log of one
blob of the store only, so such a predicate holds in it (`crashOf_local`).

```text
 corollary            new entries       what the blobs must give before the commit
 stage_clear_reboot   clearStaged       nothing
 persist_reboot       persisted .. wm   wm is at most a staged clear target, wm is backed
 finish_clear_reboot  clearFinished     no blob below t / perBlob, that blob when t > 0
```
-/

namespace Commonware.Proofs.FixedJournal.R3Reboot

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Checkpoint Commonware.Proofs.Metadata.Real
open Commonware.Proofs.FixedJournal.LawsW Commonware.Proofs.PagedJournal
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

/-! ## The blob partition in the cut worlds of a commit -/

/-- Logging mutations on an object of another partition keeps the objects of `q`. -/
theorem logMuts_sameOn {q : String} {D : Disk} {id : Nat} (hn : ¬D.partIdx q id)
    (ms : List Mutation) : (D.logMuts id ms).SameOn q D := by
  refine ⟨fun i f hf hin => ?_, fun i f hf hin => ?_, by simp⟩
  · by_cases hi : i = id
    · subst hi
      cases hD : D.files[i]? with
      | none =>
        unfold Disk.logMuts at hf
        rw [hD] at hf
        rw [hD] at hf
        exact hf
      | some g =>
        rw [Disk.files_logMuts_self hD] at hf
        cases hf
        exact absurd ⟨g, hD, hin⟩ hn
    · rwa [Disk.files_logMuts_of_ne hi] at hf
  · by_cases hi : i = id
    · subst hi
      exact absurd ⟨f, hf, hin⟩ hn
    · rwa [Disk.files_logMuts_of_ne hi]

variable {s : Store} {w v : World}

/-- A predicate local to a partition other than that of the store holds in every crash state
of a world whose crash states are torn states of a commit of the store. -/
theorem crashOf_local (hl : LiveIdle s w) {P : List Mutation → Prop} (h : CrashOf s w v P)
    {q : String} (hq : q ≠ s._0.partition) {I : Disk → Prop} (hI : Disk.LocalTo q I)
    (hs : CrashSafe I w) : CrashSafe I v := by
  intro d hd
  obtain ⟨l, -, cuts, pick, bare, parts, rfl⟩ := h d hd
  obtain ⟨f, hf, -⟩ := hl.named (tgt s._0) (tgt_lt_two _)
  have hsame := (logMuts_sameOn (hf.not_partIdx hq) l).crash cuts pick bare parts
  have h0 : crashStates w (w.disk.crash cuts pick bare parts) :=
    (crashStates_idle hl.idle _).mpr ⟨cuts, pick, bare, parts, rfl⟩
  exact hI _ _ hsame.symm (hs _ h0)

/-- The commit of a checkpoint keeps every crash invariant local to another partition in
every world it passes through. -/
theorem sync_frame_always
    (n : Nat) (cp' : Checkpoint Storage)
    (hl : (storeContract n).Live cp'.metadata w)
    (hroom : 0 < ((storeContract n).abs cp'.metadata).headroom)
    (hfit : (storeContract n).Fits cp'.metadata) {q : String}
    (hq : q ≠ ((storeContract n).abs cp'.metadata).home.partition) {I : Disk → Prop}
    (hI : Disk.LocalTo q I) (ht : Tame w) (hs : CrashSafe I w) :
    (Checkpoint.sync.closure_0 cp').Always (SafeAt I) w := by
  have h := sync_live_always cp'.metadata w hl.1 hroom hfit ht hs
    (fun s1 w1 hs1 hi hsh _ v _ hc => by
      have hq1 : q ≠ s1._0.partition := by
        rcases hs1 with rfl | rfl
        · exact hq
        · exact hq
      exact crashOf_local hi hc hq1 hI fun d hd => hs d (hsh d hd))
  rw [Proofs.Checkpoint.sync_closure_body (storeContract n), M.always_onDrop]
  exact M.always_bind.mpr ⟨h, fun r w1 hr => M.always_pure.mpr (h.result_ok hr)⟩


/-! ## The commits -/

variable {n : Nat} {home : Config Unit} {G : Geom} {e : CpEntries}

/-- In one crash state: the store part, entries old or new, and the predicates of the blobs
give `Reboot`, unless the state is the exception `bad`. -/
theorem reboot_at {part : String} {new : CpEntries} {I₁ I₂ bad : Disk → Prop} {d : Disk}
    (hs : StoreD n part d ∨ bad d)
    (hon : (Metadata.Real.durableOf part d = e ∨ Metadata.Real.durableOf part d = new) ∨ bad d)
    (hi : I₁ d ∧ I₂ d)
    (hg₁ : ∀ d, Metadata.Real.durableOf part d = e → I₁ d → JournalD (JBacked G part) e d)
    (hg₂ : ∀ d, Metadata.Real.durableOf part d = new → I₂ d →
      JournalD (JBacked G part) new d) :
    Reboot n part G d ∨ bad d := by
  rcases hs with hs | hb
  · rcases hon with (h | h) | hb
    · exact .inl ⟨hs, by rw [h]; exact hg₁ d h hi.1⟩
    · exact .inl ⟨hs, by rw [h]; exact hg₂ d h hi.2⟩
    · exact .inr hb
  · exact .inr hb

/--
A commit of the checkpoint keeps the reboot predicate in every crash state of every world it
passes through, up to a torn image of the commit whose checksum verifies and that is chosen at
reopen.

Premises. `cp'` stages the entries `new` (keys 1, 2 and 3 only) on the live handle of `cp`,
which has room for `n + 1` commits by its own count (`n < headroom`) and fits one blob page
(at most 240 entries, a limit of the proofs). The blob partition is not the partition of the
store. The start world is tame (well formed, every pending write on a handle of this run), its
crash states meet the store part `StoreD n` and show the entries `e`, and the blobs give the
journal part for `e` and for `new` (`BlobsGive`). At `n = 0` the handle premises are fields of
`SyncReady` (`room`, `keys`, `rest`).
Outcomes. Ok: every crash state meets `Reboot`. Err: every crash state meets `Reboot` or shows
a torn image of the commit whose checksum verifies (`(storeContract n).Torn`). Panic: never.
Crash: in every world the run passes through, also when it never returns, every crash state
meets `Reboot` or shows that torn image. Divergence: never.
-/
theorem staged_commit_reboot
    {cp cp' : Checkpoint Storage} {new : CpEntries}
    (hs : Staged (storeContract n) cp cp' new) {w : World}
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits cp'.metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (hpart : G.part ≠ home.partition)
    (ht : Tame w) (hst : CrashSafe (StoreD n home.partition) w) (hkeys : CpKeys new)
    (hset : CrashSafe (fun d => Metadata.Real.durableOf home.partition d = e) w)
    (hold : BlobsGive G home.partition e w) (hnew : BlobsGive G home.partition new w) :
    wpv (SafeAt fun d => Reboot n home.partition G d ∨ (storeContract n).Torn cp'.metadata w d)
      (Checkpoint.sync.closure_0 cp')
      (rebootPost n home.partition G ((storeContract n).Torn cp'.metadata w)) w := by
  have hstore := storeClosed_commit hs hlive hroom hfit hhome ht.disk hst hkeys
  have hroom0 : 0 < ((storeContract n).abs cp.metadata).headroom := by omega
  obtain ⟨I₁, hl₁, hs₁, hg₁⟩ := hold
  obtain ⟨I₂, hl₂, hs₂, hg₂⟩ := hnew
  have habs := hs.1 ((storeContract n).valid_of_live _ _ hlive)
  have hl' := hs.2.1 w hlive
  have hroom' : 0 < ((storeContract n).abs cp'.metadata).headroom := by
    rw [habs]; exact hroom0
  have hhome' : ((storeContract n).abs cp'.metadata).home = home := by rw [habs]; exact hhome
  have hstaged : ((storeContract n).abs cp'.metadata).staged = new := by rw [habs]
  have hq : G.part ≠ ((storeContract n).abs cp'.metadata).home.partition := hhome' ▸ hpart
  have hI : CrashSafe (fun d => I₁ d ∧ I₂ d) w := fun d hd => ⟨hs₁ d hd, hs₂ d hd⟩

  -- The end: the commit, the frame of the blobs and the store part.
  have hc := commit_of_staged_safe (storeContract n) hs hlive hroom0 hfit
  have hf := sync_frame_store n cp' hl' hroom' hfit hq (hl₁.and hl₂) hI
  have hold' : ∀ {w'}, OldOrNewOr (Checkpoint.durableOf (storeContract n) cp) w w' new
      ((storeContract n).Torn cp'.metadata w) →
      CrashSafe (fun d => (Metadata.Real.durableOf home.partition d = e ∨
        Metadata.Real.durableOf home.partition d = new) ∨
        (storeContract n).Torn cp'.metadata w d) w' := by
    intro w' h d' hd'
    rcases h d' hd' with ⟨d, hd, he⟩ | he | hb
    · rw [durableOf_cp hhome, durableOf_cp hhome] at he
      exact .inl (.inl (he.trans (hset d hd)))
    · rw [durableOf_cp hhome] at he
      exact .inl (.inr he)
    · exact .inr hb
  refine ⟨wp_mono (Journal.wp_and (Journal.wp_and hc hf) hstore) ?_ (fun h => h.1.1) ?_
    (fun h => h.1.1), ?_⟩
  · intro r w' ⟨⟨hcp, hfr⟩, hsd⟩
    cases r with
    | Ok m =>
      obtain ⟨-, -, -, -, -, hnw⟩ := hcp
      have hnew' : CrashSafe (fun d => (Metadata.Real.durableOf home.partition d = e ∨
          Metadata.Real.durableOf home.partition d = new) ∨ False) w' := by
        intro d hd
        refine .inl (.inr ?_)
        rw [← durableOf_cp hhome]
        exact hnw d hd
      have h := reboot_of_entries hnew' hfr (fun d hd => .inl (hsd d hd)) hg₁ hg₂
      exact fun d hd => (h d hd).elim id False.elim
    | Err x =>
      exact reboot_of_entries (hold' hcp) hfr hsd hg₁ hg₂
  · intro w' ⟨⟨hcp, hfr⟩, hsd⟩
    exact reboot_of_entries (hold' hcp) hfr hsd hg₁ hg₂

  -- Every visited world: the same three parts in their prefix closed forms.
  · have a1 := (storeClosed_commit_always hs hlive hroom hfit hhome ht hst hkeys).always
    have a2 := cp_sync_always (Staged.refl realContract cp') hl'.1 hroom' hfit ht
    have a3 := sync_frame_always n cp' hl' hroom' hfit hq (hl₁.and hl₂) ht hI
    refine ((a1.and a2).and a3).mono fun v ⟨⟨⟨htv, h1⟩, _, h2⟩, _, h3⟩ => ⟨htv, fun d hd => ?_⟩
    have ho : (Metadata.Real.durableOf home.partition d = e ∨
        Metadata.Real.durableOf home.partition d = new) ∨
        (storeContract n).Torn cp'.metadata w d := by
      rcases h2 d hd with ⟨d0, hd0, he⟩ | he | hb
      · change Checkpoint.durableOf (storeContract n) cp' d =
          Checkpoint.durableOf (storeContract n) cp' d0 at he
        rw [durableOf_cp hhome', durableOf_cp hhome'] at he
        exact .inl (.inl (he.trans (hset d0 hd0)))
      · change Checkpoint.durableOf (storeContract n) cp' d =
          ((storeContract n).abs cp'.metadata).staged at he
        rw [durableOf_cp hhome', hstaged] at he
        exact .inl (.inr he)
      · exact .inr hb
    exact reboot_at (h1 d hd) ho (h3 d hd) hg₁ hg₂


variable {w : World}

/-- `Checkpoint::stage_clear` keeps `Reboot` in every visited world. Its entries record a
clear, so the blobs need give nothing for them. Premises and outcomes are those of
`staged_commit_reboot`, with the keys of the staged entries of `cp`. -/
theorem stage_clear_reboot
    (cp : Checkpoint Storage) (t : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (clearS (storeContract n) cp t).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (hpart : G.part ≠ home.partition)
    (ht : Tame w) (hst : CrashSafe (StoreD n home.partition) w)
    (hk : CpKeys ((storeContract n).abs cp.metadata).staged)
    (hset : CrashSafe (fun d => Metadata.Real.durableOf home.partition d = e) w)
    (hold : BlobsGive G home.partition e w) :
    wpv (SafeAt fun d => Reboot n home.partition G d ∨
        (storeContract n).Torn (clearS (storeContract n) cp t).metadata w d)
      (Checkpoint.stage_clear.closure_0 cp t)
      (rebootPost n home.partition G
        ((storeContract n).Torn (clearS (storeContract n) cp t).metadata w)) w := by
  rw [stage_clear_body (storeContract n) cp t ((storeContract n).valid_of_live _ _ hlive),
    wpv_onDrop]
  exact staged_commit_reboot (staged_clearS (storeContract n) cp t) hlive hroom hfit hhome hpart
    ht hst (hk.clearStaged t) hset hold
    (blobsGive_clear (clearWm_clearStaged _ t) (clearOf_clearStaged _ t))

/-- `Checkpoint::persist` keeps `Reboot` in every visited world when the watermark it writes
is at most a staged clear target and the blobs back it, counted from the start the new
entries give, in every crash state of `w`. Premises and outcomes otherwise those of
`stage_clear_reboot`. -/
theorem persist_reboot
    (cp : Checkpoint Storage) (ipb b wm : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (persistS (storeContract n) cp ipb b wm).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (hpart : G.part ≠ home.partition)
    (ht : Tame w) (hst : CrashSafe (StoreD n home.partition) w)
    (hk : CpKeys ((storeContract n).abs cp.metadata).staged)
    (hset : CrashSafe (fun d => Metadata.Real.durableOf home.partition d = e) w)
    (hold : BlobsGive G home.partition e w)
    (hwm : ∀ t, clearOf ((storeContract n).abs cp.metadata).staged = some t →
      RInt.toInt wm ≤ RInt.toInt t)
    (hb : CrashSafe (fun d =>
      JBackedAt G (persisted ((storeContract n).abs cp.metadata).staged ipb b wm) d wm) w) :
    wpv (SafeAt fun d => Reboot n home.partition G d ∨
        (storeContract n).Torn (persistS (storeContract n) cp ipb b wm).metadata w d)
      (Checkpoint.persist.closure_0 cp ipb b wm)
      (rebootPost n home.partition G
        ((storeContract n).Torn (persistS (storeContract n) cp ipb b wm).metadata w)) w := by
  rw [persist_body (storeContract n) cp ipb b wm ((storeContract n).valid_of_live _ _ hlive),
    wpv_onDrop]
  refine staged_commit_reboot (staged_persistS (storeContract n) cp ipb b wm) hlive hroom hfit
    hhome hpart ht hst (hk.persisted ipb b wm) hset hold
    (blobsGive_witness (clearWm_persisted ipb b hwm) (fun x hx => ?_) hb)
  rw [wmOf_persisted] at hx
  cases hx
  exact Int.le_refl _

/-- `Checkpoint::finish_clear` to `t` keeps `Reboot` in every visited world when, in every
crash state of `w`, no blob below `t / perBlob` is linked and that blob is linked when `t` is
not zero, as `Writable::clear` leaves them. Premises and outcomes otherwise those of
`stage_clear_reboot`. -/
theorem finish_clear_reboot
    (cp : Checkpoint Storage) (ipb t : U64)
    (hlive : (storeContract n).Live cp.metadata w)
    (hroom : n < ((storeContract n).abs cp.metadata).headroom)
    (hfit : (storeContract n).Fits (finishS (storeContract n) cp ipb t).metadata)
    (hhome : ((storeContract n).abs cp.metadata).home = home) (hpart : G.part ≠ home.partition)
    (ht : Tame w) (hst : CrashSafe (StoreD n home.partition) w)
    (hk : CpKeys ((storeContract n).abs cp.metadata).staged)
    (hset : CrashSafe (fun d => Metadata.Real.durableOf home.partition d = e) w)
    (hold : BlobsGive G home.partition e w) (hp : 0 < G.perBlob) (hipb : ipb.toNat = G.perBlob)
    (hbelow : CrashSafe (fun d => ∀ b, b < t.toNat / G.perBlob → ¬Present G b d) w)
    (htail : CrashSafe (fun d => 0 < t.toNat → Present G (t.toNat / G.perBlob) d) w) :
    wpv (SafeAt fun d => Reboot n home.partition G d ∨
        (storeContract n).Torn (finishS (storeContract n) cp ipb t).metadata w d)
      (Checkpoint.finish_clear.closure_0 cp ipb t)
      (rebootPost n home.partition G
        ((storeContract n).Torn (finishS (storeContract n) cp ipb t).metadata w)) w := by
  rw [finish_clear_body (storeContract n) cp ipb t ((storeContract n).valid_of_live _ _ hlive),
    wpv_onDrop, wpv_onDrop]
  have hloc : Disk.LocalTo G.part fun d => (∀ b, b < t.toNat / G.perBlob → ¬Present G b d) ∧
      (0 < t.toNat → Present G (t.toNat / G.perBlob) d) :=
    Disk.LocalTo.and (fun d d' hs h b hb => not_present_local G b d d' hs (h b hb))
      (fun d d' hs h h0 => namedHas_local _ d d' hs (h h0))
  exact staged_commit_reboot (staged_finishS (storeContract n) cp ipb t) hlive hroom hfit hhome
    hpart ht hst (hk.clearFinished ipb t) hset hold ⟨_, hloc, fun d hd => ⟨hbelow d hd, htail d hd⟩,
      fun d hd hi => journalD_clearFinished G home.partition hp hipb _ t hd hi.1 hi.2⟩

end Commonware.Proofs.FixedJournal.R3Reboot
