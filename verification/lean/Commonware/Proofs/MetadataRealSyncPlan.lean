import Commonware.Proofs.MetadataRealCrashSteps

/-!
# The plan of a commit: sizes, logs and the skip case

`planOf s` decides the requests of the next commit from the handle alone. This file reads
off what each plan says about the old bytes `old` and the new bytes `new` of the target
blob, and which logs on the target blob are within the commit log.

```text
 plan     fact                                     why
 skip     the copy at the cursor is the map        fresh copy, nothing modified
 whole    old is not longer than new               same keys (fresh target), or the size test
 shrink   new is shorter than old                  the size test

 log on the target                          within the commit log
 []                                         a crash can drop the whole commit
 [write new]                                the resize, if any, can be dropped
 a torn write of new                        crashWithin_failedWrite
 [write new, resize r], new <= r <= old     when the commit shrinks the blob
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue

variable {w : World} {s : InnerS}

/-! ## Sizes -/

/-- The old bytes of the target blob are as long as the length field of its buffer says. -/
theorem BufShows.old_size {hs : List Buf.Handle} (hb : BufShows w s hs (Real.copiesOf w s)) :
    (oldBytes w s).size = Buf.len (copy s (tgt s)).data :=
  hb.size (tgt_lt_two s)

theorem Valid.old_size_lt (hv : Valid w s) : (oldBytes w s).size < 2 ^ 63 :=
  hv.size _ (tgt_lt_two s)

theorem newBytes_size (s : InnerS) : (newBytes s).size = 12 + 17 * s.map.entries.length :=
  encCopy_size _ _

theorem newBytes_ne (s : InnerS) : (newBytes s).size ≠ 0 := by
  rw [newBytes_size]
  omega

/-- With stable keys the target copy was written after the last key change. -/
theorem Valid.fresh_tgt (hv : Valid w s) (hk : keyStable s) :
    ∃ es, FreshAt s.map.entries (copy s (tgt s)) (oldBytes w s) es := by
  refine hv.fresh (tgt s) (tgt_lt_two s) ?_
  have hk' := UInt64.lt_iff_toNat_lt.mp hk
  rcases hv.step with h | h
  · exact UInt64.le_iff_toNat_le.mpr (by omega)
  · exact absurd h (UInt64.lt_asymm hk)

/-! ## What each plan says -/

/-- `Plan.shrink`: the new copy is shorter than the old bytes. -/
theorem BufShows.plan_shrink {hs : List Buf.Handle} (hb : BufShows w s hs (Real.copiesOf w s))
    {bytes : Bytes} (h : planOf s = .shrink bytes) :
    bytes = newBytes s ∧ (newBytes s).size < (oldBytes w s).size := by
  unfold planOf at h
  split at h
  · split at h <;> cases h
  · split at h
    · rename_i hlt
      cases h
      exact ⟨rfl, by rw [hb.old_size]; exact hlt⟩
    · cases h

/-- `Plan.whole`: the new copy is not shorter than the old bytes. -/
theorem Valid.plan_whole (hv : Valid w s) {hs : List Buf.Handle}
    (hb : BufShows w s hs (copiesOf w s)) {bytes : Bytes} (h : planOf s = .whole bytes) :
    bytes = newBytes s ∧ (oldBytes w s).size ≤ (newBytes s).size := by
  unfold planOf at h
  split at h
  · rename_i hk
    split at h
    · cases h
    · cases h
      obtain ⟨es, hfc⟩ := hv.fresh_tgt hk
      have hlen : es.length = s.map.entries.length := by
        simpa using congrArg List.length hfc.keys
      refine ⟨rfl, Nat.le_of_eq ?_⟩
      rw [newBytes_size, hfc.data, encCopy_size, hlen]
  · split at h
    · cases h
    · rename_i hge
      cases h
      exact ⟨rfl, by rw [hb.old_size]; omega⟩

/-- `Plan.skip`: a reopen of the copy at the cursor loads exactly the staged entries. -/
theorem Valid.plan_skip (hv : Valid w s) (h : planOf s = .skip) :
    entriesOf w s (cur s) = s.map.entries := by
  unfold planOf at h
  split at h
  · rename_i hk
    split at h
    · rename_i hempty
      obtain ⟨es, hfc⟩ := hv.fresh (cur s) hv.cursor (UInt64.le_of_lt hk)
      have hnone : ∀ k, k ∉ (copy s (cur s)).modified.items := by
        intro k hk'
        have := hv.sub k hk'
        rw [List.isEmpty_iff.mp hempty] at this
        cases this
      have hes : es = s.map.entries :=
        eq_of_same_keys hfc.keys fun i e he => hfc.same i e he (hnone e.1)
      rw [entriesOf, hfc.data, hes, copyOf_encCopy _ _ hv.sorted]
    · cases h
  · split at h <;> cases h

/-! ## Logs within the commit log -/

/-- A crash can leave the target blob as it was. -/
theorem allowed_nil (s : InnerS) : Allowed w s [] := by
  intro c hc
  rw [(crashContents_nil _ c).mp hc]
  refine durable_mem_crashContents _ _ fun m hm => ?_
  unfold commitLog at hm
  rcases List.mem_cons.mp hm with rfl | hm
  · rfl
  · split at hm
    · rw [List.mem_singleton.mp hm]
      rfl
    · cases hm

/-- The write of the new copy alone is within the commit log. -/
theorem allowed_write (s : InnerS) : Allowed w s [.write 0 (newBytes s) false] := by
  unfold Allowed commitLog
  split
  · exact crashWithin_append_unpinned _ [.write 0 (newBytes s) false] _ rfl
  · exact crashWithin_refl _ _

/-- A torn write of the new copy is within the commit log. -/
theorem allowed_failed (s : InnerS) (m t : Nat) :
    Allowed w s (failedWrite (oldBytes w s) 0 (newBytes s) m t) :=
  crashWithin_trans (crashWithin_failedWrite (oldBytes w s) [] 0 (newBytes s) m t) (allowed_write s)

/-- When the commit shrinks the blob, the write and a resize that stopped on the way are
within the commit log. -/
theorem allowed_resize (s : InnerS) (hlt : (newBytes s).size < (oldBytes w s).size) {r : Nat}
    (h1 : min (applyLog (oldBytes w s) [.write 0 (newBytes s) false]).size (newBytes s).size ≤ r)
    (h2 : r ≤ max (applyLog (oldBytes w s) [.write 0 (newBytes s) false]).size (newBytes s).size) :
    Allowed w s [.write 0 (newBytes s) false, .resize r] := by
  unfold Allowed commitLog
  rw [ite_eq_left hlt]
  exact crashWithin_failed_resize (oldBytes w s) [.write 0 (newBytes s) false] _ r h1 h2

/-- When the commit shrinks the blob, the write and the resize are the commit log. -/
theorem allowed_shrunk (s : InnerS) (hlt : (newBytes s).size < (oldBytes w s).size) :
    Allowed w s [.write 0 (newBytes s) false, .resize (newBytes s).size] := by
  unfold Allowed commitLog
  rw [ite_eq_left hlt]
  exact crashWithin_refl _ _

/-! ## The bytes after the commit -/

/-- A write of the whole copy over bytes that are not longer leaves the copy. -/
theorem applyWrite_whole {old new : Bytes} (h : old.size ≤ new.size) :
    applyWrite old 0 new = new := by
  apply Bytes.ext_getD
  · rw [size_applyWrite]
    unfold writeEnd
    split <;> omega
  · intro i
    rw [getD_applyWrite]
    split
    · rfl
    · rw [Bytes.getD_of_le (a := old) (by omega), Bytes.getD_of_le (a := new) (by omega)]

/-- A write of the whole copy cut at its length leaves the copy. -/
theorem applyResize_applyWrite (old new : Bytes) :
    applyResize (applyWrite old 0 new) new.size = new := by
  apply Bytes.ext_getD
  · rw [size_applyResize]
  · intro i
    rw [getD_applyResize, getD_applyWrite]
    by_cases hi : i < new.size
    · simp [hi]
    · simp [hi, Bytes.getD_of_le (a := new) (i := i) (by omega)]

end Commonware.Proofs.Metadata.Real
