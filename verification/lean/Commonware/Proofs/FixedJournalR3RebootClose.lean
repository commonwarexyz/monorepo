import Commonware.Proofs.FixedJournalR3Reboot

/-!
# Every commit of the checkpoint and every blob step keeps `Reboot`

```text
 step                  new entries                  the journal part holds when
 stage_clear t         clearStaged e t              always (a clear is recorded)
 finish_clear t        clearFinished e ipb t        no blob below t / perBlob is linked and
                                                    blob t / perBlob is linked when t > 0
 persist, raise to wm  persisted e .. wm, raised    wm is at most a staged clear target and
                                                    the blobs back wm
 blob step             e (unchanged)                the blobs keep the old backing
```

A crash inside a commit shows the old or the new entries (`OldOrNew`), so the journal part
holds in every crash state when it holds for both. The store part `StoreD` is a premise of
the world lemma: its closure under the crash cuts of a commit is a statement about the
checkpoint store.

A persisted watermark above a staged clear target breaks `ClearWm`
(`persisted_breaks_clearWm`). `stage_clear_intent` (fixed.rs) stages a target and returns
the journal. An append and a `sync` after it would persist such a watermark. Its one caller
(variable.rs, `clear_to_size`) clears the data blobs and then calls `clear_to_size` of
the journal, so the code never commits one.
-/

namespace Commonware.Proofs.FixedJournal.R3Reboot

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal.LawsW Commonware.Proofs.PagedJournal
open commonware_storage.metadata (Config)

theorem clearOf_persisted (e : CpEntries) (ipb b wm : U64) :
    clearOf (persisted e ipb b wm) = clearOf e := by
  unfold clearOf u64Of
  rw [persisted_other e ipb b wm (by decide) (by decide)]

/-- After `stage_clear 5` a `persist` of watermark 10 leaves a clear target below the
watermark. -/
theorem persisted_breaks_clearWm (ipb b : U64) :
    ClearWm (clearStaged noEntries 5) ∧
      ¬ClearWm (persisted (clearStaged noEntries 5) ipb b 10) := by
  refine ⟨clearWm_clearStaged _ _, fun h => ?_⟩
  have hc : clearOf (persisted (clearStaged noEntries 5) ipb b 10) = some 5 := by
    rw [clearOf_persisted, clearOf_clearStaged]
  have h10 := h 5 hc 10 (wmOf_persisted _ _ _ _)
  rw [toInt_u64, toInt_u64] at h10
  exact absurd h10 (by decide)

/-! ## The journal part for the new entries of each commit -/

theorem journalD_of_witness {Bk : Disk → U64 → Prop} {e : CpEntries} {d : Disk}
    (hc : ClearWm e) {p : U64} (hwm : Journal.WmLe e p) (hb : Bk d p) : JournalD Bk e d :=
  ⟨hc, Or.inl ⟨p, hwm, hb⟩⟩

theorem journalD_clearStaged (Bk : Disk → U64 → Prop) (e : CpEntries) (t : U64) (d : Disk) :
    JournalD Bk (clearStaged e t) d :=
  ⟨clearWm_clearStaged e t, Or.inr ⟨t, clearOf_clearStaged e t⟩⟩

theorem journalD_persisted {Bk : Disk → U64 → Prop} {e : CpEntries} (ipb b : U64) {wm : U64}
    {d : Disk} (hc : ∀ t, clearOf e = some t → RInt.toInt wm ≤ RInt.toInt t)
    (hb : Bk d wm) : JournalD Bk (persisted e ipb b wm) d := by
  refine journalD_of_witness (clearWm_persisted ipb b hc) (fun x hx => ?_) hb
  rw [wmOf_persisted] at hx
  cases hx
  exact Int.le_refl _

theorem journalD_raised {Bk : Disk → U64 → Prop} {e : CpEntries} {wm : U64} {d : Disk}
    (hc : ∀ t, clearOf e = some t → RInt.toInt wm ≤ RInt.toInt t)
    (hb : Bk d wm) : JournalD Bk (raised e wm) d := by
  refine journalD_of_witness (clearWm_raised hc) (fun x hx => ?_) hb
  rw [wmOf_raised] at hx
  cases hx
  exact Int.le_refl _

/-- After `finish_clear` to `t` recovery starts at `t` when blob `t / perBlob` is the
oldest blob. -/
theorem start_clearFinished (G : Geom) (hp : 0 < G.perBlob) {ipb : U64}
    (hipb : ipb.toNat = G.perBlob) (e : CpEntries) (t : U64) :
    startOf G (clearFinished e ipb t) (t.toNat / G.perBlob) = t.toNat := by
  have hdm := Nat.div_add_mod t.toNat G.perBlob
  rw [Nat.mul_comm] at hdm
  unfold startOf
  rw [hintOf_clearFinished]
  by_cases hm : isMultiple t ipb = true
  · rw [ite_eq_left hm]
    have h0 := (isMultiple_iff t ipb).mp hm
    rw [ite_eq_right (by omega), hipb] at h0
    dsimp only
    omega
  · rw [ite_eq_right hm]
    have hmod : t.toNat % G.perBlob ≠ 0 := by
      intro h0
      apply hm
      rw [isMultiple_iff, ite_eq_right (by omega), hipb]
      exact h0
    dsimp only
    rw [ite_eq_left ⟨hmod, rfl⟩]

/-- `finish_clear` to `t`: the new entries meet the journal part on a disk that shows them,
when no blob below `t / perBlob` is linked and that blob is linked when `t` is not zero.
Recovery then starts at `t`, so the watermark `t` asks no bytes of the blobs. -/
theorem journalD_clearFinished (G : Geom) (part : String) (hp : 0 < G.perBlob) {ipb : U64}
    (hipb : ipb.toNat = G.perBlob) (e : CpEntries) (t : U64) {d : Disk}
    (hd : durableOf part d = clearFinished e ipb t)
    (hbelow : ∀ b, b < t.toNat / G.perBlob → ¬Present G b d)
    (htail : 0 < t.toNat → Present G (t.toNat / G.perBlob) d) :
    JournalD (JBacked G part) (clearFinished e ipb t) d := by
  refine journalD_of_witness (clearWm_clearFinished e ipb t) (p := t) (fun x hx => ?_) ?_
  · rw [wmOf_clearFinished] at hx
    cases hx
    exact Int.le_refl _
  · refine ⟨t.toNat / G.perBlob, ⟨hbelow, fun h hh _ => ?_⟩, htail, ?_⟩
    · rw [hd, hintOf_clearFinished] at hh
      split at hh
      · cases hh
      · cases hh
        exact Nat.le_refl _
    · intro b _ hlt
      rw [hd, start_clearFinished G hp hipb e t] at hlt
      omega

/-! ## Every crash state of a commit or a blob step -/

/-- The predicate holds in every crash state of `w'` when each shows the entries `e` or
`e'`, the store part holds, and the journal part holds for each entries on the crash
states that show them. -/
theorem crashSafe_of_commit {Bk : Disk → U64 → Prop} {n : Nat} {part : String} {w' : World}
    {e e' : CpEntries}
    (hon : CrashSafe (fun d => durableOf part d = e ∨ durableOf part d = e') w')
    (hstore : CrashSafe (StoreD n part) w')
    (hold : CrashSafe (fun d => durableOf part d = e → JournalD Bk e d) w')
    (hnew : CrashSafe (fun d => durableOf part d = e' → JournalD Bk e' d) w') :
    CrashSafe (RebootWith Bk n part) w' := by
  intro d hd
  refine ⟨hstore d hd, ?_⟩
  rcases hon d hd with h | h
  · rw [h]; exact hold d hd h
  · rw [h]; exact hnew d hd h

/-- The crash states of a commit from a world whose crash states all show `e` show `e` or
the new entries. -/
theorem fixed_of_oldOrNew {part : String} {w w' : World} {e e' : CpEntries}
    (hpre : CrashSafe (fun d => durableOf part d = e) w)
    (h : OldOrNew (durableOf part) w w' e') :
    CrashSafe (fun d => durableOf part d = e ∨ durableOf part d = e') w' := by
  intro d' hd'
  rcases h d' hd' with ⟨d, hd, he⟩ | he
  · exact Or.inl (he.trans (hpre d hd))
  · exact Or.inr he

/-- The old entries keep the journal part when the backing of a witness is kept. -/
theorem old_of_witness {Bk : Disk → U64 → Prop} {part : String} {w' : World} {e : CpEntries}
    (hc : ClearWm e) {p : U64} (hwm : Journal.WmLe e p) (hb : CrashSafe (fun d => Bk d p) w') :
    CrashSafe (fun d => durableOf part d = e → JournalD Bk e d) w' :=
  fun d hd _ => journalD_of_witness hc hwm (hb d hd)

/-- The old entries keep the journal part when they record a clear. -/
theorem old_of_clear {Bk : Disk → U64 → Prop} {part : String} {w' : World} {e : CpEntries}
    (hc : ClearWm e) {t : U64} (ht : clearOf e = some t) :
    CrashSafe (fun d => durableOf part d = e → JournalD Bk e d) w' :=
  fun _ _ _ => ⟨hc, Or.inr ⟨t, ht⟩⟩

/-- A blob step keeps the entries: the predicate holds in every crash state when the store
part holds and the old journal part does, by a kept witness or a recorded clear. -/
theorem crashSafe_of_blobStep {Bk : Disk → U64 → Prop} {n : Nat} {part : String}
    {w' : World} {e : CpEntries} (hon : CrashSafe (fun d => durableOf part d = e) w')
    (hstore : CrashSafe (StoreD n part) w')
    (hold : CrashSafe (fun d => durableOf part d = e → JournalD Bk e d) w') :
    CrashSafe (RebootWith Bk n part) w' :=
  crashSafe_of_commit (e' := e) (fun d hd => Or.inl (hon d hd)) hstore hold hold


/-! ## From the shapes of the other journal theorems -/

/-- A safe under-estimate in the shape of `Safe` (one position for every crash state), with
`ClearWm` and the store part in every crash state, gives the predicate in every crash
state. -/
theorem crashSafe_of_safe {Bk : Disk → U64 → Prop} {n : Nat} {part : String} {w : World}
    (hs : ∃ b : U64, CrashSafe (fun d => Journal.WmLe (durableOf part d) b) w ∧
      CrashSafe (fun d => Bk d b) w)
    (hc : CrashSafe (fun d => ClearWm (durableOf part d)) w)
    (hst : CrashSafe (StoreD n part) w) : CrashSafe (RebootWith Bk n part) w := by
  obtain ⟨b, hwm, hb⟩ := hs
  exact fun d hd => ⟨hst d hd, hc d hd, Or.inl ⟨b, hwm d hd, hb d hd⟩⟩

/-- `LawsW.Backed G lo` gives `JBacked` when blob `lo` is the oldest blob, recovery
starts at its first position, and it is linked when `p` is not zero. -/
theorem jBacked_of_backed {G : Geom} (hp : 0 < G.perBlob) {part : String} {d : Disk}
    {lo : Nat} {p : U64} (ho : Oldest G (durableOf part d) lo d)
    (hst : startOf G (durableOf part d) lo = lo * G.perBlob)
    (hpr : 0 < p.toNat → Present G lo d) (hb : Backed G lo d p) : JBacked G part d p :=
  ⟨lo, ho, hpr, by rw [hst]; exact (backedFrom_aligned G hp lo d p).mpr hb⟩

