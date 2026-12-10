import Commonware.Runtime.TornUnit
import Commonware.Proofs.MetadataRealCommitWorlds

/-!
# The exception of a commit, pinned to the world it is in

A crash statement of a commit excuses a crash state whose target copy passes the check of a
reopen by a checksum coincidence (`tornAt`). Here that exception is pinned to the world the
statement is evaluated at: no whole crash of that world leaves the bytes the crash state holds
on the target blob (`TornAt`, Runtime/TornUnit.lean).

```text
 log of the target after the old copy      what whole crashes leave on the target
 nothing                                    the old copy
 the new copy written, no SYNC              the old copy, or the new one when it covers the blob
 the new copy written with SYNC             the new copy (over a copy that is not longer)
 the write, then a resize at least as long  the old copy, or the new one (resize to its length)
 the bytes of a failed write                the old copy, or at most one byte
```

A collision of the commit verifies, so it has at least twelve bytes, and it is neither copy
(`Collides`): it is torn in every world of the shape of the commit (`CommitW.tornAt_tgt`). The
walks of `MetadataRealCommitWorlds.lean` carry that to every world `sync` and `start_sync` pass
through (`sync_pin_real`, `start_pin_real`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Buf (CellBlind)
open commonware_storage.metadata.storage (Metadata)

/-- A write without the SYNC option that a crash cuts entirely leaves the bytes. -/
@[simp] theorem crash_none_write (off : Nat) (b c : Bytes) :
    (Mutation.write off b false).crash Cut.none c = c :=
  Mutation.crash_none c _ rfl

/-- A resize that a crash cuts entirely leaves the bytes. -/
@[simp] theorem crash_none_resize (q : Nat) (c : Bytes) :
    (Mutation.resize q).crash Cut.none c = c :=
  Mutation.crash_none c _ rfl

/-- A mutation with the SYNC option lands in every crash. -/
theorem Mutation.crash_pinned' {m : Mutation} (h : m.pinned = true) (cu : Cut) (c : Bytes) :
    m.crash cu c = m.apply c := by
  cases m with
  | write off bytes sy =>
    cases sy
    · simp [Mutation.pinned] at h
    · rfl
  | resize len => simp [Mutation.pinned] at h

/-- A log of writes never shrinks a blob, and a write that lands entirely reaches its end. -/
theorem crashLog_writes_size (κ : Nat → Cut) (c : Bytes) (ws : List Mutation)
    (hws : ∀ m ∈ ws, ∃ off b sy, m = .write off b sy) (hw : ∀ j, (κ j).Whole) :
    c.size ≤ (crashLog κ c ws).size ∧
      ∀ j off b sy, ws[j]? = some (.write off b sy) → κ j = Cut.all → b.size ≠ 0 →
        off + b.size ≤ (crashLog κ c ws).size := by
  induction ws generalizing κ c with
  | nil => exact ⟨Nat.le_refl _, fun j _ _ _ h => by simp at h⟩
  | cons m rest ih =>
    obtain ⟨off, b, sy, rfl⟩ := hws m (List.mem_cons_self ..)
    have ih' := ih (fun i => κ (i + 1)) ((Mutation.write off b sy).crash (κ 0) c)
      (fun m hm => hws m (List.mem_cons_of_mem _ hm)) (fun j => hw (j + 1))
    have h0 : c.size ≤ ((Mutation.write off b sy).crash (κ 0) c).size := by
      cases sy with
      | true =>
        rw [Mutation.crash_pinned' (m := .write off b true) rfl]
        simp only [Mutation.apply, size_applyWrite]
        exact Nat.le_max_left _ _
      | false =>
        rcases hw 0 with h | h
        · rw [h, Mutation.crash_all]
          simp only [Mutation.apply, size_applyWrite]
          exact Nat.le_max_left _ _
        · rw [h, crash_none_write]
          exact Nat.le_refl _
    refine ⟨Nat.le_trans h0 ih'.1, ?_⟩
    intro j off' b' sy' hj hk hb
    cases j with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq, Mutation.write.injEq] at hj
      obtain ⟨rfl, rfl, rfl⟩ := hj
      refine Nat.le_trans ?_ ih'.1
      rw [hk, Mutation.crash_all]
      simp only [Mutation.apply, size_applyWrite, writeEnd, hb, if_false]
      exact Nat.le_max_right _ _
    | succ j =>
      exact ih'.2 j off' b' sy' (by simpa using hj) hk hb

/-- A log of mutations without the SYNC option none of which lands leaves the blob as it was. -/
theorem crashLog_none_landed (κ : Nat → Cut) (c : Bytes) (l : List Mutation)
    (hw : ∀ j, (κ j).Whole) (hp : ∀ m ∈ l, m.pinned = false)
    (hn : ∀ j, j < l.length → κ j ≠ Cut.all) : crashLog κ c l = c := by
  induction l generalizing κ c with
  | nil => rfl
  | cons m rest ih =>
    rw [crashLog_cons]
    have h0 : κ 0 = Cut.none := (hw 0).resolve_left (hn 0 (by simp))
    rw [h0, Mutation.crash_none _ _ (hp m (List.mem_cons_self ..))]
    exact ih _ _ (fun j => hw (j + 1)) (fun m hm => hp m (List.mem_cons_of_mem _ hm))
      (fun j hj => hn (j + 1) (by simp; omega))

theorem cut_none_ne_all : Cut.none ≠ Cut.all := fun h => by
  have := congrArg (fun c : Cut => c.keep 0) h
  simp [Cut.none, Cut.all] at this

/-- Every mutation the bytes of a failed write leave is a one-byte write without the SYNC
option at a position of the write. -/
theorem mem_tornWrites {off : Nat} {bytes : Bytes} {mask n : Nat} {x : Mutation}
    (h : x ∈ tornWrites off bytes mask n) :
    ∃ i, i < n ∧ x = .write (off + i) #[bytes.getD i 0] false := by
  induction n with
  | zero => simp [tornWrites] at h
  | succ n ih =>
    simp only [tornWrites, List.mem_append] at h
    rcases h with h | h
    · obtain ⟨i, hi, rfl⟩ := ih h
      exact ⟨i, by omega, rfl⟩
    · split at h
      · simp only [List.mem_singleton] at h
        exact ⟨n, by omega, h⟩
      · simp at h

/-- The log forms of a commit on its target blob after the old copy: nothing, the write of the
new copy at offset 0 (with the SYNC option over a copy that is not longer only), that write and
a resize at least as long as the new copy, or the bytes of a failed write. -/
def CommitForm (old new : Bytes) (L : List Mutation) : Prop :=
  L = [] ∨ L = [.write 0 new false] ∨ (L = [.write 0 new true] ∧ old.size ≤ new.size) ∨
    (∃ q, L = [.write 0 new false, .resize q] ∧ new.size ≤ q) ∨
    ∃ m t, L = failedWrite old 0 new m t

private theorem overlaps_zero {off n s : Nat} (hs : off < s) (hn : n ≠ 0) :
    Overlaps off n [(0, s)] :=
  ⟨(0, s), List.mem_singleton_self _, by omega, hs, by omega⟩

private theorem covers_zero {off n s : Nat} (h : Covers off n [(0, s)]) (hs : 0 < s) :
    off = 0 ∧ s ≤ off + n := by
  have := h (0, s) (List.mem_singleton_self _) hs
  omega

/--
What a whole crash leaves of a commit on its target blob: when each mutation of the log after
the old copy lands entirely or not at all, every landed write without the SYNC option that shares
a byte with the blob covers it, and every landed resize of a blob that keeps a byte comes with
a landed write without the SYNC option before it that covers the blob, the blob holds the old
copy, the new copy, or at most one byte.
-/
theorem commitForm_whole {old new : Bytes} (hn : new.size ≠ 0) {L : List Mutation}
    (hL : CommitForm old new L) (κ : Nat → Cut) (hw : ∀ j, (κ j).Whole)
    (hcov : ∀ j off b, L[j]? = some (.write off b false) → κ j = Cut.all →
      Overlaps off b.size [(0, (crashLog κ old L).size)] →
      Covers off b.size [(0, (crashLog κ old L).size)])
    (hres : ∀ j len, L[j]? = some (.resize len) → κ j = Cut.all →
      (crashLog κ old L).size ≠ 0 →
      ∃ j' off b, j' < j ∧ L[j']? = some (.write off b false) ∧ κ j' = Cut.all ∧
        Covers off b.size [(0, (crashLog κ old L).size)]) :
    crashLog κ old L = old ∨ crashLog κ old L = new ∨ (crashLog κ old L).size ≤ 1 := by
  rcases hL with rfl | rfl | ⟨rfl, hle⟩ | ⟨q, rfl, hq⟩ | ⟨m, t, rfl⟩
  · exact .inl rfl
  · -- the write of the new copy without the SYNC option
    rcases hw 0 with h0 | h0
    · have hR : crashLog κ old [.write 0 new false] = applyWrite old 0 new := by
        simp [crashLog, h0, Mutation.crash_all, Mutation.apply]
      have hsz : (applyWrite old 0 new).size = max old.size new.size := by
        simp [writeEnd, hn]
      have hc := hcov 0 0 new rfl h0 (by rw [hR, hsz]; exact overlaps_zero (by omega) hn)
      rw [hR, hsz] at hc
      have := (covers_zero hc (by omega)).2
      exact .inr (.inl (by rw [hR]; exact applyWrite_whole (by omega)))
    · exact .inl (by simp [crashLog, h0, crash_none_write])
  · -- the write of the new copy with the SYNC option over a copy that is not longer
    refine .inr (.inl ?_)
    simp only [crashLog]
    rw [Mutation.crash_pinned' (m := .write 0 new true) rfl]
    simp only [Mutation.apply]
    exact applyWrite_whole hle
  · -- the write without the SYNC option, then a resize
    have hq0 : q ≠ 0 := by omega
    rcases hw 0 with h0 | h0 <;> rcases hw 1 with h1 | h1
    · have hR : crashLog κ old [.write 0 new false, .resize q] =
          applyResize (applyWrite old 0 new) q := by
        simp [crashLog, h0, h1, Mutation.crash_all, Mutation.apply]
      have hc := hcov 0 0 new rfl h0
        (by rw [hR, size_applyResize]; exact overlaps_zero (by omega) hn)
      rw [hR, size_applyResize] at hc
      have hqn : q = new.size := by have := (covers_zero hc (by omega)).2; omega
      subst hqn
      exact .inr (.inl (by rw [hR]; exact applyResize_applyWrite old new))
    · have hR : crashLog κ old [.write 0 new false, .resize q] = applyWrite old 0 new := by
        simp [crashLog, h0, h1, Mutation.crash_all, Mutation.apply]
      have hsz : (applyWrite old 0 new).size = max old.size new.size := by
        simp [writeEnd, hn]
      have hc := hcov 0 0 new rfl h0 (by rw [hR, hsz]; exact overlaps_zero (by omega) hn)
      rw [hR, hsz] at hc
      have := (covers_zero hc (by omega)).2
      exact .inr (.inl (by rw [hR]; exact applyWrite_whole (by omega)))
    · have hR : crashLog κ old [.write 0 new false, .resize q] = applyResize old q := by
        simp [crashLog, h0, h1, Mutation.crash_all, Mutation.apply]
      obtain ⟨j', off, b, hj', hj, hk, -⟩ :=
        hres 1 q rfl h1 (by rw [hR, size_applyResize]; exact hq0)
      have : j' = 0 := by omega
      subst this
      rw [h0] at hk
      exact absurd hk cut_none_ne_all
    · exact .inl (by simp [crashLog, h0, h1, crash_none_write, crash_none_resize])
  · -- the bytes of a failed write: one-byte writes, then maybe a resize that grows the blob
    have hL : failedWrite old 0 new m t = tornWrites 0 new m new.size ++
        (if (applyLog old (tornWrites 0 new m new.size)).size < min (writeEnd 0 new.size) t
          then [Mutation.resize (min (writeEnd 0 new.size) t)] else []) := rfl
    have hpc : ∀ x ∈ tornWrites 0 new m new.size,
        ∃ i, x = .write (0 + i) #[new.getD i 0] false :=
      fun x hx => let ⟨i, _, h⟩ := mem_tornWrites hx; ⟨i, h⟩
    rw [hL] at hcov hres ⊢
    generalize tornWrites 0 new m new.size = P at hcov hres hpc ⊢
    generalize min (writeEnd 0 new.size) t = target at hcov hres ⊢
    have hPw : ∀ x ∈ P, ∃ off b sy, x = .write off b sy := fun x hx => by
      obtain ⟨i, rfl⟩ := hpc x hx; exact ⟨_, _, _, rfl⟩
    have hPp : ∀ x ∈ P, x.pinned = false := fun x hx => by
      obtain ⟨i, rfl⟩ := hpc x hx; rfl
    have hAll := (crashLog_writes_size (fun _ => Cut.all) old P hPw (fun _ => .inl rfl)).2
    rw [crashLog_all] at hAll
    have hR0 := crashLog_writes_size κ old P hPw hw
    by_cases hsome : ∃ j, j < P.length ∧ κ j = Cut.all
    · -- a piece landed: it reaches into the blob, so it covers it, and the blob has one byte
      obtain ⟨j, hj, hk⟩ := hsome
      obtain ⟨i, hi⟩ := hpc _ (List.getElem_mem hj)
      have hjP : P[j]? = some (.write (0 + i) #[new.getD i 0] false) := by
        rw [List.getElem?_eq_getElem hj, hi]
      have hb1 : (#[new.getD i 0] : Bytes).size = 1 := rfl
      have h0 := hR0.2 j (0 + i) #[new.getD i 0] false hjP hk (by rw [hb1]; omega)
      have hA := hAll j (0 + i) #[new.getD i 0] false hjP rfl (by rw [hb1]; omega)
      rw [hb1] at h0 hA
      simp only [Nat.zero_add] at h0 hA hjP
      have hreach : i + 1 ≤ (crashLog κ old (P ++
          (if (applyLog old P).size < target then [Mutation.resize target] else []))).size := by
        rw [crashLog_append]
        split
        · rename_i hlt
          rcases hw P.length with hr | hr
          · simp only [crashLog, Nat.zero_add, hr, Mutation.crash_all, Mutation.apply,
              size_applyResize]
            omega
          · simp only [crashLog, Nat.zero_add, hr, crash_none_resize]
            exact h0
        · exact h0
      have hLj : (P ++ (if (applyLog old P).size < target then [Mutation.resize target]
          else []))[j]? = some (.write i #[new.getD i 0] false) := by
        rw [List.getElem?_append_left hj, hjP]
      have hc := hcov j _ _ hLj hk (overlaps_zero (by omega) (by rw [hb1]; omega))
      have := covers_zero hc (by omega)
      rw [hb1] at this
      exact .inr (.inr (by omega))
    · -- no piece landed: the old copy, or a resize that no write covers
      have hnone : ∀ j, j < P.length → κ j ≠ Cut.all := fun j hj hk => hsome ⟨j, hj, hk⟩
      have hR0e : crashLog κ old P = old := crashLog_none_landed κ old P hw hPp hnone
      split
      · rename_i hlt
        rw [if_pos hlt] at hres
        rcases hw P.length with hr | hr
        · by_cases ht0 : target = 0
          · refine .inr (.inr ?_)
            rw [crashLog_append, hR0e]
            simp only [crashLog, Nat.zero_add, hr, Mutation.crash_all, Mutation.apply,
              size_applyResize]
            omega
          · have hLr : (P ++ [Mutation.resize target])[P.length]? = some (.resize target) := by
              simp
            have hRs : (crashLog κ old (P ++ [Mutation.resize target])).size ≠ 0 := by
              rw [crashLog_append, hR0e]
              simp only [crashLog, Nat.zero_add, hr, Mutation.crash_all, Mutation.apply,
                size_applyResize]
              exact ht0
            obtain ⟨j', off, b, hj', -, hk, -⟩ := hres P.length target hLr hr hRs
            exact absurd hk (hnone j' hj')
        · refine .inl ?_
          rw [crashLog_append, hR0e]
          simp only [crashLog, Nat.zero_add, hr, crash_none_resize]
      · refine .inl ?_
        rw [List.append_nil]
        exact hR0e

/-! ## A whole crash of a world of the shape of a commit -/

variable {s : Store} {w v : World}

theorem Named.lookup' {d : Disk} {part : String} {i id : Nat} {f : File}
    (h : Named d part i id f) : d.lookup ⟨part, nameOf i⟩ = some id := by
  have hf := h.find
  unfold Disk.find at hf
  split at hf
  · rename_i id' hl
    simp only [Option.map_eq_some_iff, Prod.mk.injEq] at hf
    obtain ⟨_, _, rfl, -⟩ := hf
    exact hl
  · exact nomatch hf

/-- A commit log is one of the commit forms. -/
theorem CommitLog.form {ms : List Mutation} (hm : CommitLog s w ms) :
    CommitForm (oldBytes w s._0) (newBytes s._0) ms := by
  have hn := newBytes_ne s._0
  rcases hm with rfl | ⟨sy, rfl, hsy⟩ | ⟨m, t, rfl⟩ | ⟨q, rfl, hq⟩
  · exact .inl rfl
  · cases sy with
    | false => exact .inr (.inl rfl)
    | true => exact .inr (.inr (.inl ⟨rfl, hsy rfl⟩))
  · exact .inr (.inr (.inr (.inr ⟨m, t, rfl⟩)))
  · refine .inr (.inr (.inr (.inl ⟨q, rfl, ?_⟩)))
    have hs : (applyLog (oldBytes w s._0) [.write 0 (newBytes s._0) false]).size =
        max (oldBytes w s._0).size (newBytes s._0).size := by
      simp [applyLog, Mutation.apply, writeEnd, hn]
    rw [hs] at hq
    omega

/-- The disk a whole crash of a world of the shape of a commit cuts: the disk of `w` with a log
of a commit form on the target blob. -/
theorem CommitW.interrupt (hl : LiveIdle s w) (hc : CommitW s w v) {order : List Request}
    (hperm : order.Perm ((inflight v).map (·.1))) (choices : Nat → Nat → Nat) :
    ∃ L, Disk.interruptAllWhole order choices v.disk = w.disk.logMuts (tid s._0) L ∧
      CommitForm (oldBytes w s._0) (newBytes s._0) L := by
  obtain ⟨ms, hm, hdisk, hinf⟩ := hc
  obtain ⟨f, hf⟩ := hl.copies (tgt s._0) (tgt_lt_two _)
  have hext : ∀ x, (w.disk.logMuts (tid s._0) ms).logMuts (tid s._0) [x] =
      w.disk.logMuts (tid s._0) (ms ++ [x]) := fun x => logMuts_logMuts hf.file ms [x]
  rcases hinf with hi | ⟨r, hr, hreq⟩
  · rw [hi] at hperm
    rw [List.Perm.eq_nil hperm]
    exact ⟨ms, hdisk, hm.form⟩
  · rw [hr] at hperm
    rw [List.perm_singleton.mp hperm]
    simp only [List.map_cons, List.map_nil] at hperm
    simp only [Disk.interruptAllWhole]
    rw [hdisk]
    rcases hreq with ⟨rfl, sy, rfl⟩ | ⟨rfl, rfl⟩ | rfl
    · simp only [Disk.interruptWhole, Disk.interrupt]
      split
      · exact ⟨[], by simp, .inl rfl⟩
      · split
        · exact ⟨[], by simp, .inl rfl⟩
        · split
          · exact ⟨[], by simp, .inl rfl⟩
          · exact ⟨[.write 0 (newBytes s._0) false], by rw [hext]; rfl, .inr (.inl rfl)⟩
    · simp only [Disk.interruptWhole]
      split
      · exact ⟨[.write 0 (newBytes s._0) false], rfl, .inr (.inl rfl)⟩
      · split
        · exact ⟨[.write 0 (newBytes s._0) false, .resize (newBytes s._0).size], hext _,
            .inr (.inr (.inr (.inl ⟨_, rfl, Nat.le_refl _⟩)))⟩
        · exact ⟨[.write 0 (newBytes s._0) false], rfl, .inr (.inl rfl)⟩
    · exact ⟨ms, rfl, hm.form⟩

/--
What a whole crash of a world of the shape of a commit leaves on the target blob: the old copy,
the new copy, or at most one byte.
-/
theorem CommitW.whole_copy (hl : LiveIdle s w) (hc : CommitW s w v) {e : Disk}
    (he : wholeCrashes v ⟨⟨s._0.partition, nameOf (tgt s._0)⟩, none⟩ e) :
    copyBytes e s._0.partition (tgt s._0) = oldBytes w s._0 ∨
      copyBytes e s._0.partition (tgt s._0) = newBytes s._0 ∨
      (copyBytes e s._0.partition (tgt s._0)).size ≤ 1 := by
  obtain ⟨order, choices, cuts, pick, bare, parts, hperm, hwhole, rfl, hcov, hres⟩ := he
  obtain ⟨L, hD, hL⟩ := hc.interrupt hl hperm choices
  obtain ⟨f, hN, hpin, hvis, -⟩ := hl.named (tgt s._0) (tgt_lt_two _)
  have hND := hN.logMuts L
  rw [← hD] at hND
  have hNe := hND.crash cuts pick bare parts
  generalize hDdef : Disk.interruptAllWhole order choices v.disk = D at hND hNe hcov hres
  -- the target bytes: the commit form over the old copy, cut by the cuts of the target file
  have hold : applyLog f.durable f.log = oldBytes w s._0 := hvis
  have hcb : copyBytes (D.crash cuts pick bare parts) s._0.partition (tgt s._0) =
      crashLog (fun k => cuts (tid s._0) (k + f.log.length)) (oldBytes w s._0) L := by
    rw [hNe.copyBytes]
    show crashLog (cuts (tid s._0)) f.durable (f.log ++ L) = _
    rw [crashLog_append, crashLog_pinned _ _ _ hpin, hold]
  have hlk := hNe.lookup'
  have hlog : ∀ j, D.logAt (tid s._0) (f.log.length + j) = L[j]? := by
    intro j
    simp only [Disk.logAt, hND.file, Option.bind_some]
    rw [List.getElem?_append_right (by omega)]
    simp
  have hspans : CheckedUnit.spans ⟨⟨s._0.partition, nameOf (tgt s._0)⟩, none⟩
      (D.crash cuts pick bare parts) =
      [(0, (crashLog (fun k => cuts (tid s._0) (k + f.log.length)) (oldBytes w s._0) L).size)] := by
    show [(0, (copyBytes (D.crash cuts pick bare parts) s._0.partition (tgt s._0)).size)] = _
    rw [hcb]
  generalize hκ : (fun k => cuts (tid s._0) (k + f.log.length)) = κ at hcb hspans
  have hκj : ∀ j, κ j = cuts (tid s._0) (f.log.length + j) := fun j => by
    rw [← hκ, Nat.add_comm]
  rw [hcb]
  -- every mutation of the prefix is a write with the SYNC option, and ends inside the old copy
  have hpw : ∀ x ∈ f.log, ∃ off b sy, x = .write off b sy := fun x hx => by
    have := hpin x hx
    cases x with
    | write off b sy => exact ⟨off, b, sy, rfl⟩
    | resize _ => simp [Mutation.pinned] at this
  have hpend := (crashLog_writes_size (fun _ => Cut.all) f.durable f.log hpw
    (fun _ => .inl rfl)).2
  rw [crashLog_all, hold] at hpend
  have hn := newBytes_ne s._0
  refine commitForm_whole hn hL κ (fun j => by rw [hκj]; exact hwhole _ _) ?_ ?_
  · intro j off b hj hk hov
    have h := hcov (tid s._0) (f.log.length + j) off b hlk (by rw [hlog]; exact hj)
      (by rw [← hκj]; exact hk) (by rw [hspans]; exact hov)
    rw [hspans] at h
    exact h
  · intro j len hj hk hR
    obtain ⟨k', off, b, sy, hk'l, hsy, hck, hpos⟩ := hres (tid s._0) (f.log.length + j) len hlk
      (by rw [hlog]; exact hj) (by rw [← hκj]; exact hk) (by
        show (copyBytes (D.crash cuts pick bare parts) s._0.partition (tgt s._0)).size ≠ 0
        rw [hcb]; exact hR)
    rw [hspans] at hck
    -- the resize is the last mutation of every commit form that has one
    have hlast : ∀ j', j < j' → L[j']? = none := by
      rcases hL with rfl | rfl | ⟨rfl, -⟩ | ⟨q, rfl, -⟩ | ⟨m, t, rfl⟩
      · simp at hj
      · cases j with
        | zero => simp at hj
        | succ j => simp at hj
      · cases j with
        | zero => simp at hj
        | succ j => simp at hj
      · intro j' hj'
        cases j with
        | zero => simp at hj
        | succ j =>
          cases j with
          | zero => exact List.getElem?_eq_none (by simp; omega)
          | succ j => simp at hj
      · intro j' hj'
        have hL5 : failedWrite (oldBytes w s._0) 0 (newBytes s._0) m t =
            tornWrites 0 (newBytes s._0) m (newBytes s._0).size ++
              (if (applyLog (oldBytes w s._0) (tornWrites 0 (newBytes s._0) m
                (newBytes s._0).size)).size < min (writeEnd 0 (newBytes s._0).size) t
              then [Mutation.resize (min (writeEnd 0 (newBytes s._0).size) t)] else []) := rfl
        rw [hL5] at hj ⊢
        have hjp : (tornWrites 0 (newBytes s._0) m (newBytes s._0).size).length ≤ j :=
          Nat.le_of_not_lt fun hlt => by
            rw [List.getElem?_append_left hlt] at hj
            obtain ⟨i, -, hi⟩ := mem_tornWrites (List.mem_of_getElem? hj)
            cases hi
        apply List.getElem?_eq_none
        rw [List.length_append]
        split <;> simp <;> omega
    -- the cover is not after the resize
    have hk'le : k' < f.log.length + j := by
      rcases Nat.lt_or_ge k' (f.log.length + j) with h | h
      · exact h
      · exfalso
        rcases Nat.lt_or_eq_of_le h with h | h
        · rw [show k' = f.log.length + (k' - f.log.length) by omega, hlog,
            hlast _ (by omega)] at hk'l
          exact nomatch hk'l
        · subst h
          rw [hlog, hj] at hk'l
          exact nomatch hk'l
    rcases hpos with hpos | hpos
    · omega
    simp only [hspans] at hpos
    have hlogp : ∀ k, k < f.log.length → D.logAt (tid s._0) k = f.log[k]? := by
      intro k hk
      simp only [Disk.logAt, hND.file, Option.bind_some]
      exact List.getElem?_append_left hk
    rcases Nat.lt_or_ge k' f.log.length with hkp | hkp
    · -- a cover in the prefix: a write of the commit in between shares a byte with the blob
      exfalso
      rcases hL with rfl | rfl | ⟨rfl, -⟩ | ⟨q, rfl, -⟩ | ⟨m, t, rfl⟩
      · simp at hj
      · cases j with
        | zero => simp at hj
        | succ j => simp at hj
      · cases j with
        | zero => simp at hj
        | succ j => simp at hj
      · cases j with
        | zero => simp at hj
        | succ j =>
          exact hpos (f.log.length + 0) 0 (newBytes s._0) false (by omega) (by omega)
            (by rw [hlog]; rfl) (overlaps_zero (by omega) hn)
      · have hL5 : failedWrite (oldBytes w s._0) 0 (newBytes s._0) m t =
            tornWrites 0 (newBytes s._0) m (newBytes s._0).size ++
              (if (applyLog (oldBytes w s._0) (tornWrites 0 (newBytes s._0) m
                (newBytes s._0).size)).size < min (writeEnd 0 (newBytes s._0).size) t
              then [Mutation.resize (min (writeEnd 0 (newBytes s._0).size) t)] else []) := rfl
        have hpc : ∀ x ∈ tornWrites 0 (newBytes s._0) m (newBytes s._0).size,
            ∃ i, x = .write (0 + i) #[(newBytes s._0).getD i 0] false :=
          fun x hx => let ⟨i, _, h⟩ := mem_tornWrites hx; ⟨i, h⟩
        rw [hL5] at hj hR hlog hck hpos
        generalize tornWrites 0 (newBytes s._0) m (newBytes s._0).size = P
          at hj hR hpc hlog hck hpos
        generalize min (writeEnd 0 (newBytes s._0).size) t = target at hj hR hlog hck hpos
        have hPw : ∀ x ∈ P, ∃ off b sy, x = .write off b sy := fun x hx => by
          obtain ⟨i, rfl⟩ := hpc x hx; exact ⟨_, _, _, rfl⟩
        have hAll := (crashLog_writes_size (fun _ => Cut.all) (oldBytes w s._0) P hPw
          (fun _ => .inl rfl)).2
        rw [crashLog_all] at hAll
        -- the resize is the tail resize at the end of the pieces, and it grows the blob
        have hjp : P.length ≤ j := Nat.le_of_not_lt fun hlt => by
          rw [List.getElem?_append_left hlt] at hj
          obtain ⟨i, hi⟩ := hpc _ (List.mem_of_getElem? hj)
          cases hi
        rw [List.getElem?_append_right hjp] at hj
        split at hj
        · rename_i hgrow
          have hj0 : j - P.length = 0 := by
            rcases Nat.eq_zero_or_pos (j - P.length) with h | h
            · exact h
            · rw [List.getElem?_eq_none (by simp; omega)] at hj
              exact nomatch hj
          have hjeq : j = P.length := by omega
          subst hjeq
          simp only [Nat.sub_self, List.getElem?_cons_zero, Option.some.injEq,
            Mutation.resize.injEq] at hj
          subst hj
          have hRsz : (crashLog κ (oldBytes w s._0) (P ++ [Mutation.resize target])).size =
              target := by
            rw [crashLog_append]
            simp only [crashLog, Nat.zero_add, hk, Mutation.crash_all, Mutation.apply,
              size_applyResize]
          rw [if_pos hgrow] at hck hpos hR
          rw [hRsz] at hck hpos hR
          cases hPe : P with
          | nil =>
            subst hPe
            rw [hlogp k' hkp] at hk'l
            have hb := hpend k' off b sy hk'l rfl (by
              intro hb0
              have := covers_zero hck (by omega)
              rw [hb0] at this
              omega)
            have hc := covers_zero hck (by omega)
            simp only [applyLog, List.foldl_nil] at hgrow
            omega
          | cons x rest =>
            subst hPe
            obtain ⟨i, hi⟩ := hpc x (List.mem_cons_self ..)
            subst hi
            have h0 : (Mutation.write (0 + i) #[(newBytes s._0).getD i 0] false :: rest)[0]? =
                some (.write (0 + i) #[(newBytes s._0).getD i 0] false) := rfl
            have hsz1 : (#[(newBytes s._0).getD i 0] : Bytes).size = 1 := rfl
            have hA := hAll 0 _ _ _ h0 rfl (by rw [hsz1]; decide)
            rw [hsz1] at hA
            exact hpos (f.log.length + 0) (0 + i) #[(newBytes s._0).getD i 0] false
              (by omega) (by simp)
              (by rw [hlog]; rfl)
              (overlaps_zero (by omega) (by rw [hsz1]; decide))
        · simp at hj
    · -- a cover in the commit form: an earlier write without the SYNC option, landed
      have hj' : k' - f.log.length < j := by omega
      rw [show k' = f.log.length + (k' - f.log.length) by omega, hlog] at hk'l
      have hsy0 : sy = false := by
        rcases hL with rfl | rfl | ⟨rfl, -⟩ | ⟨q, rfl, -⟩ | ⟨m, t, rfl⟩
        · simp at hk'l
        · cases j with
          | zero => simp at hj
          | succ j => simp at hj
        · cases j with
          | zero => simp at hj
          | succ j => simp at hj
        · cases hk : k' - f.log.length with
          | zero => rw [hk] at hk'l; simp at hk'l; exact hk'l.2.2
          | succ n =>
            rw [hk] at hk'l
            cases n with
            | zero => simp at hk'l
            | succ n => simp at hk'l
        · obtain ⟨i, -, hi⟩ := mem_tornWrites (by
            have hm := List.mem_of_getElem? hk'l
            have hL5 : failedWrite (oldBytes w s._0) 0 (newBytes s._0) m t =
                tornWrites 0 (newBytes s._0) m (newBytes s._0).size ++
                  (if (applyLog (oldBytes w s._0) (tornWrites 0 (newBytes s._0) m
                    (newBytes s._0).size)).size < min (writeEnd 0 (newBytes s._0).size) t
                  then [Mutation.resize (min (writeEnd 0 (newBytes s._0).size) t)]
                  else []) := rfl
            rw [hL5, List.mem_append] at hm
            rcases hm with hm | hm
            · exact hm
            · split at hm <;> simp at hm)
          cases hi
          rfl
      subst hsy0
      refine ⟨k' - f.log.length, off, b, hj', hk'l, ?_, hck⟩
      rw [hκj, show f.log.length + (k' - f.log.length) = k' by omega]
      exact hsy.resolve_left (by simp)


/-! ## The exception of the commit at the world it is in -/

/-- The whole target blob of the next commit of `s`: the unit a reopen checks. -/
abbrev tgtUnit (s : Store) : CheckedUnit := ⟨⟨s._0.partition, nameOf (tgt s._0)⟩, none⟩

/-- A crash state of a world of the shape of the commit whose target blob holds neither copy and
more than one byte is torn there: no whole crash of that world leaves its bytes on the target
blob. -/
theorem CommitW.tornAt_tgt_of (hl : LiveIdle s w) (hc : CommitW s w v) {d : Disk}
    (hd : crashStates v d) (hold : copyBytes d s._0.partition (tgt s._0) ≠ oldBytes w s._0)
    (hnew : copyBytes d s._0.partition (tgt s._0) ≠ newBytes s._0)
    (hsz : 1 < (copyBytes d s._0.partition (tgt s._0)).size) : TornAt v (tgtUnit s) d := by
  refine ⟨hd, fun e he hb => ?_⟩
  have heq0 : e.bytesOf ⟨s._0.partition, nameOf (tgt s._0)⟩ =
      d.bytesOf ⟨s._0.partition, nameOf (tgt s._0)⟩ := by
    simpa [CheckedUnit.bytes] using hb
  have heq : copyBytes e s._0.partition (tgt s._0) = copyBytes d s._0.partition (tgt s._0) :=
    heq0
  rcases hc.whole_copy hl he with h | h | h
  · exact hold (heq ▸ h)
  · exact hnew (heq ▸ h)
  · rw [heq] at h
    omega

/-- A collision of the commit in a crash state of a world of the shape of the commit is torn
there: no whole crash of that world leaves its bytes on the target blob. -/
theorem CommitW.tornAt_tgt (hl : LiveIdle s w) (hc : CommitW s w v) {d : Disk}
    (hd : crashStates v d) (ht : CollisionOn w s._0 d) : TornAt v (tgtUnit s) d :=
  hc.tornAt_tgt_of hl hd ht.1.ne_old ht.1.ne_new (by have := ht.1.verifies.1; omega)

/-- The pin of the crash states that `P` names, in world `v`: every crash state of `v` that
`P` names is torn at `v` on the target blob of the next commit of `s`. -/
def PinAtP (P : Disk → Prop) (s : Store) (v : World) : Prop :=
  ∀ d, crashStates v d → P d → TornAt v (tgtUnit s) d

/-- The pin of the commit of `s` from `w` in world `v`: every crash state of `v` that shows the
collision of the commit is torn at `v` on the target blob. -/
def PinAt (s : Store) (w v : World) : Prop := PinAtP (tornAt s w) s v

/-- The pin reads the disk and the requests in flight only. -/
theorem pinAtP_cellBlind (P : Disk → Prop) (s : Store) : CellBlind (PinAtP P s) := by
  intro v v' hd hp _ _ _ _ h d hd' ht
  have hc : ∀ x, crashStates v' x ↔ crashStates v x := fun x => by
    simp only [Runtime.crashStates, inflight, hd, hp]
  have hw : ∀ e, wholeCrashes v' (tgtUnit s) e ↔ wholeCrashes v (tgtUnit s) e := fun e => by
    simp only [wholeCrashes, inflight, hd, hp]
  have h1 := h d ((hc d).mp hd') ht
  exact ⟨hd', fun e he => h1.2 e ((hw e).mp he)⟩

theorem pinAt_cellBlind (s : Store) (w : World) : CellBlind (PinAt s w) :=
  pinAtP_cellBlind (tornAt s w) s

/-- A close in an idle world keeps the pin: it changes the lease of one file only. -/
theorem pinAtP_close {P : Disk → Prop} {s : Store} (v : World) (t : Nat) (v' : World) (id : Nat)
    (hi : v.pending = []) (hx : v.exec (.issue (.close id)) = .next t v') (h : PinAtP P s v) :
    PinAtP P s v' := by
  rw [World.exec_close_idle hi id] at hx
  cases hx
  intro d hd ht
  have hd0 : crashStates v d :=
    (crashStates_after_close hi id d).mp ((World.crashStates_closed v id d).mp hd)
  have h1 := h d hd0 ht
  refine ⟨hd, fun e he => h1.2 e ?_⟩
  obtain ⟨order, choices, cuts, pick, bare, parts, hperm, hwhole, he, hcov, hres⟩ := he
  have ho : order = [] := by
    have : (inflight (v.closed id)).map (·.1) = [] := by
      simp [inflight, World.closed, hi]
    rw [this] at hperm
    exact List.Perm.eq_nil hperm
  subst ho
  have hdisk : ∀ cuts pick bare parts, (v.closed id).disk.crash cuts pick bare parts =
      v.disk.crash cuts pick bare parts := by
    intro cuts pick bare parts
    simp only [World.closed_disk, Disk.completeClose]
    split
    · rename_i f hf
      split
      · exact crash_setLease hf _ _ _ _ _
      · rfl
    · rfl
  have hlog : ∀ i k, (v.closed id).disk.logAt i k = v.disk.logAt i k := by
    intro i k
    simp only [World.closed_disk, Disk.completeClose]
    split
    · rename_i f hf
      split
      · simp only [Disk.logAt, Disk.setFile]
        by_cases hik : i = id
        · subst hik
          rw [List.getElem?_set_self (List.getElem?_eq_some_iff.mp hf).1, hf]
          rfl
        · rw [List.getElem?_set_ne (Ne.symm hik)]
      · rfl
    · rfl
  have he' : e = (Disk.interruptAllWhole [] choices v.disk).crash cuts pick bare parts := by
    rw [he]
    exact hdisk cuts pick bare parts
  refine ⟨[], choices, cuts, pick, bare, parts, by simp [inflight, hi], hwhole, he', ?_, ?_⟩
  · intro i k off b hl hk hc hov
    exact hcov i k off b hl (by rw [Disk.interruptAllWhole, hlog]; exact hk) hc hov
  · intro i k len hl hk hc hre
    obtain ⟨k', off, b, sy, h1, h2, h3, h4⟩ :=
      hres i k len hl (by rw [Disk.interruptAllWhole, hlog]; exact hk) hc hre
    refine ⟨k', off, b, sy, ?_, h2, h3, ?_⟩
    · rw [Disk.interruptAllWhole, ← hlog]; exact h1
    · rcases h4 with h4 | h4
      · exact .inl h4
      · exact .inr fun k'' off' b' sy' h5 h6 h7 =>
          h4 k'' off' b' sy' h5 h6 (by rw [Disk.interruptAllWhole, hlog]; exact h7)

theorem pinAt_close {s : Store} {w : World} (v : World) (t : Nat) (v' : World) (id : Nat)
    (hi : v.pending = []) (hx : v.exec (.issue (.close id)) = .next t v') (h : PinAt s w v) :
    PinAt s w v' :=
  pinAtP_close v t v' id hi hx h

/-- The target blob of the next commit of a live handle shows the old copy in every crash state
of its world: the commit has not started. -/
theorem Live.copyBytes_tgt (hl : Live s w) {d : Disk} (hd : crashStates w d) :
    copyBytes d s._0.partition (tgt s._0) = oldBytes w s._0 := by
  rcases hl with hi | ⟨t, f, hb⟩ | ⟨t, f, e, hx⟩
  · exact hi.copyBytes_crash hd (tgt_lt_two _)
  · obtain ⟨g, hg⟩ := hb.started.other
    rw [hg.named.crashed_pinned hg.pinned ((crashStates_sync_pending hb.inflight d).mp hd),
      hg.bytes]
  · obtain ⟨g, hg⟩ := hx.started.other
    rw [hg.named.crashed_pinned hg.pinned ((crashStates_idle hx.idle d).mp hd), hg.bytes]

/-- No crash state of the world of a live handle shows the collision of its next commit. -/
theorem Live.not_collision (hl : Live s w) {d : Disk} (hd : crashStates w d) :
    ¬ CollisionOn w s._0 d := fun h => h.1.ne_old (hl.copyBytes_tgt hd)

/-- Every crash state of the world where the commit landed shows the new copy on the target
blob. -/
theorem Landed.copyBytes_tgt (hl : LiveIdle s w) (hd : Landed s w v (newBytes s._0)) {d : Disk}
    (hc : crashStates v d) : copyBytes d s._0.partition (tgt s._0) = newBytes s._0 := by
  obtain ⟨f, g, hf, hdisk, hn, hlk, ht, -, hvis, hp⟩ := hd.file
  obtain ⟨f', hN, -, -, -⟩ := hl.named (tgt s._0) (tgt_lt_two _)
  cases hf.symm.trans hN.file
  have hN' : Named v.disk s._0.partition (tgt s._0) (tid s._0) g := by
    refine ⟨?_, hn.trans hN.name, hlk.trans hN.link, ht.trans hN.tentative, ?_⟩
    · rw [hdisk]
      simp only [Disk.setFile]
      exact List.getElem?_set_self (List.getElem?_eq_some_iff.mp hN.file).1
    · intro j g' hj hg'
      rw [hdisk] at hg'
      simp only [Disk.setFile] at hg'
      rw [List.getElem?_set_ne (Ne.symm hj)] at hg'
      exact hN.alone j g' hj hg'
  exact (hN'.crashed_pinned hp ((crashStates_idle hd.idle d).mp hc)).trans hvis

/-- No crash state of the world where the commit landed shows its collision. -/
theorem Landed.not_collision (hl : LiveIdle s w) (hd : Landed s w v (newBytes s._0)) {d : Disk}
    (hc : crashStates v d) : ¬ CollisionOn w s._0 d :=
  fun h => h.1.ne_new (hd.copyBytes_tgt hl hc)

/-! ## Every world of `sync` and `start_sync` -/

/-- The commit that a call on a live handle starts keeps the pin in every world of its shape and
in every world where it landed. -/
theorem commitsV_pin (s : Store) (w : World) : CommitsV (PinAt s w) s w := by
  intro s1 w1 h1 hi1 _ hk _
  refine ⟨fun v hc d hd ht => ?_, fun v hd d hc ht => ?_⟩
  · have ht1 : CollisionOn w1 s1._0 d := (hk d).mpr ((tornAt_iff s w d).mp ht)
    have h := hc.tornAt_tgt hi1 hd ht1
    rcases h1 with rfl | rfl
    · exact h
    · exact h
  · exact absurd ((hk d).mpr ((tornAt_iff s w d).mp ht)) (hd.not_collision hi1 hc)

/-- A crash state that shows the collision and is torn on the target blob has a copy that passes
the check of a reopen and is torn in that world (`CopyTornIn`). -/
theorem copyTornIn_of_pin {d : Disk} (hT : TornAt v (tgtUnit s) d) (ht : tornAt s w d) :
    Interface.Metadata.CopyTornIn s._0.partition v d := by
  refine ⟨nameOf (tgt s._0), ?_, ((tornAt_iff s w d).mp ht).1.verifies, hT⟩
  rcases (by have := tgt_lt_two s._0; omega : tgt s._0 = 0 ∨ tgt s._0 = 1) with h | h <;>
    simp [h, nameOf, Interface.Metadata.blobNames]

/--
The exception of the commit `Metadata::sync` starts, pinned to the world it is in: in every world
the run passes through, also of a run that never returns, every crash state that shows the
collision of the commit (`tornAt s w`) has a copy that passes the check of a reopen and that no
whole crash of that world leaves (`CopyTornIn`).

Premises: a live handle (idle, busy or failed) with room for one more version, a store that fits
one blob page (at most 240 entries, a limit of the proofs), a tame start world. A statement
about every visited world: no outcome is named.
-/
theorem sync_pin_real (s : Store) (w : World) (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) (ht : Tame w) :
    (Metadata.sync.closure_0 s).Always (fun v => ∀ d, crashStates v d → tornAt s w d →
      Interface.Metadata.CopyTornIn s._0.partition v d) w :=
  (sync_live_alwaysW s w hl hroom hs ht (pinAt_cellBlind s w)
    (fun v t v' id hi hx h => pinAt_close v t v' id hi hx h)
    (fun _ _ hsub d hd htd => absurd ((tornAt_iff s w d).mp htd) (hl.not_collision (hsub d hd)))
    (commitsV_pin s w)).mono fun _ h d hd htd => copyTornIn_of_pin (h d hd htd) htd

/-- The exception of the commit `Metadata::start_sync` starts, pinned as in `sync_pin_real`.
Premises: those of `sync_pin_real`. -/
theorem start_pin_real (s : Store) (w : World) (hl : Live s w)
    (hroom : 0 < (absOf s).headroom) (hs : Small s._0) (ht : Tame w) :
    (Metadata.start_sync.closure_0 s).Always (fun v => ∀ d, crashStates v d → tornAt s w d →
      Interface.Metadata.CopyTornIn s._0.partition v d) w :=
  (start_live_alwaysW s w hl hroom hs ht (pinAt_cellBlind s w)
    (fun v t v' id hi hx h => pinAt_close v t v' id hi hx h)
    (fun _ _ hsub d hd htd => absurd ((tornAt_iff s w d).mp htd) (hl.not_collision (hsub d hd)))
    (commitsV_pin s w)).mono fun _ h d hd htd => copyTornIn_of_pin (h d hd htd) htd

end Commonware.Proofs.Metadata.Real
