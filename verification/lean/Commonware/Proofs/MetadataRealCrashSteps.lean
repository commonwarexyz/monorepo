import Commonware.Proofs.MetadataRealCrashOps

/-!
# The requests of a commit, one at a time

A commit of a live idle handle `s` starts in world `w` and sends its requests to the target
blob, each awaited at once. Between two requests the world is idle again and its disk is the
disk of `w` with the mutations logged so far on the target blob: `Commit s w v ms`.

```text
 w  --write-->  v1  --resize-->  v2  --sync-->  v3
 Commit [] ..   Commit [write]   Commit [write, resize]   Landed: the log is folded

 at each request   crash at the cut      CrashOf: what the request left in part
                   error                 Commit with what the failed request left
                   Ok                    Commit with the request logged, or Landed
```

The rules say nothing about which bytes are written: `MetadataRealSync.lean` uses them with
the bytes of the new copy.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue

/-- The file of the target blob. -/
noncomputable abbrev tid (s : InnerS) : Nat := (copy s (tgt s)).blob.id

/-- World `v` is part way through the commit that `s` started in `w`: nothing is in flight
and the target blob has logged `ms` since. -/
structure Commit (s : Store) (w v : World) (ms : List Mutation) : Prop where
  idle : v.pending = []
  fresh : v.Fresh
  disk : v.disk = w.disk.logMuts (tid s._0) ms

/-- Every crash state of `v` is a crash of the disk of `w` with a log that satisfies `P`
appended to the target blob. -/
def CrashOf (s : Store) (w v : World) (P : List Mutation → Prop) : Prop :=
  ∀ d, crashStates v d → ∃ l, P l ∧ (w.disk.logMuts (tid s._0) l).crashed d

variable {s : Store} {w v : World} {ms : List Mutation}

theorem CrashOf.mono {P P' : List Mutation → Prop} (h : CrashOf s w v P)
    (hp : ∀ l, P l → P' l) : CrashOf s w v P' := fun d hd =>
  let ⟨l, hl, hc⟩ := h d hd
  ⟨l, hp l hl, hc⟩

/-- A commit starts in the world of the live handle with nothing logged. -/
theorem Commit.start (hl : LiveIdle s w) : Commit s w w [] :=
  ⟨hl.idle, hl.fresh, (Disk.logMuts_nil _ _).symm⟩

/-- Between two requests the crash states are the crashes of the disk. -/
theorem Commit.crashOf (hc : Commit s w v ms) : CrashOf s w v (· = ms) := fun d hd =>
  ⟨ms, rfl, by rw [← hc.disk]; exact (crashStates_idle hc.idle d).mp hd⟩

/-- The target file while the commit is under way: open, linked, with the log so far. -/
theorem Commit.target (hl : LiveIdle s w) (hc : Commit s w v ms) :
    ∃ f n, w.disk.files[tid s._0]? = some f ∧ f.name = some n ∧ f.visible = oldBytes w s._0 ∧
      v.disk.handle? (tid s._0) = some { f with log := f.log ++ ms } := by
  obtain ⟨f, hf⟩ := hl.copies (tgt s._0) (tgt_lt_two _)
  exact ⟨f, _, hf.file, hf.name, hf.bytes, by
    rw [hc.disk]; exact handle_logMuts hf.file hf.held ms⟩

/-- The world after a request that logged `l` on the target blob. -/
theorem Commit.after (hc : Commit s w v ms) {f : File} (hf : w.disk.files[tid s._0]? = some f)
    (req : Request) {l : List Mutation}
    (hd : (v.completion req).2.1 = v.disk.logMuts (tid s._0) l) :
    Commit s w (v.after req) (ms ++ l) :=
  ⟨by rw [World.after_pending, hc.idle], hc.fresh.after _,
    by rw [World.after_disk, hd, hc.disk, logMuts_logMuts hf]⟩

/-- The world after a request that left the disk as it was. -/
theorem Commit.after_same (hc : Commit s w v ms) (req : Request)
    (hd : (v.completion req).2.1 = v.disk) : Commit s w (v.after req) ms :=
  ⟨by rw [World.after_pending, hc.idle], hc.fresh.after _,
    by rw [World.after_disk, hd, hc.disk]⟩

/-! ## Write -/

/--
A nonempty write at offset 0 to the target blob during a commit.

```text
 crash at the cut   nothing more is logged, or the write without the SYNC option
 error              nothing more is logged, or a torn write
 Ok                 the write is logged with its SYNC option
```
-/
theorem Commit.write (hl : LiveIdle s w) (hc : Commit s w v ms) (bytes : Bytes)
    (hb : bytes.size ≠ 0) (sync : Bool) (Q : Post (RRes Unit))
    (hcut : ∀ v', CrashOf s w v' (fun l => l = ms ∨ l = ms ++ [.write 0 bytes false]) →
      Q.crash v')
    (herr : ∀ e v' l, Commit s w v' l →
      (l = ms ∨ ∃ m t, l = ms ++ failedWrite (applyLog (oldBytes w s._0) ms) 0 bytes m t) →
      Q.ok (.Err e) v')
    (hok : ∀ v', Commit s w v' (ms ++ [.write 0 bytes sync]) → Q.ok (.Ok ()) v') :
    wp (writeFut (copy s._0 (tgt s._0)).blob 0 bytes sync) Q v := by
  obtain ⟨f, n, hf, hn, hvis, hh⟩ := hc.target hl
  rw [wp_writeFut hc.idle hc.fresh (by rw [hh]; exact fun h => nomatch h)]
  simp only [UInt64.toNat_zero]
  split
  · refine hcut _ fun d hd => ?_
    obtain ⟨choice, hcr⟩ := (crashStates_cutAt hc.idle _ d).mp hd
    rcases write_interrupt hh 0 bytes sync hb choice with h | h
    · exact ⟨ms, .inl rfl, by rw [← hc.disk, ← h]; exact hcr⟩
    · exact ⟨_, .inr rfl, by rw [← logMuts_logMuts hf, ← hc.disk, ← h]; exact hcr⟩
  · intro r hr
    have key : ((v.completion (.write (tid s._0) 0 bytes sync)).1 = .unit (.Ok ()) ∧
          (v.completion (.write (tid s._0) 0 bytes sync)).2.1 =
            v.disk.logMuts (tid s._0) [.write 0 bytes sync]) ∨
        ∃ e, (v.completion (.write (tid s._0) 0 bytes sync)).1 = .unit (.Err e) ∧
          ((v.completion (.write (tid s._0) 0 bytes sync)).2.1 = v.disk ∨
            ∃ m t, (v.completion (.write (tid s._0) 0 bytes sync)).2.1 =
              v.disk.logMuts (tid s._0)
                (failedWrite ({ f with log := f.log ++ ms } : File).visible 0 bytes m t)) :=
      write_outcomes hh hn 0 bytes sync hb _ _ _ _
    rw [visible_logged, hvis] at key
    rcases key with ⟨h1, h2⟩ | ⟨e, h1, h2⟩
    · rw [hr] at h1
      cases h1
      exact hok _ (hc.after hf _ h2)
    · rw [hr] at h1
      cases h1
      rcases h2 with h2 | ⟨m, t, h2⟩
      · exact herr _ _ _ (hc.after_same _ h2) (.inl rfl)
      · exact herr _ _ _ (hc.after hf _ h2) (.inr ⟨m, t, rfl⟩)

/-! ## Resize -/

/-- The logs a resize toward `len` can leave after `ms` when it does not complete: nothing
more, or a resize to a length between the visible one and `len`. -/
def ResizeLeft (old : Bytes) (ms : List Mutation) (len : Nat) (l : List Mutation) : Prop :=
  l = ms ∨ ∃ r, l = ms ++ [.resize r] ∧
    min (applyLog old ms).size len ≤ r ∧ r ≤ max (applyLog old ms).size len

/--
A resize of the target blob during a commit.

```text
 crash at the cut, error   nothing more is logged, or a resize that stopped on the way
 Ok                        the resize is logged
```
-/
theorem Commit.resize (hl : LiveIdle s w) (hc : Commit s w v ms) (len : U64)
    (Q : Post (RRes Unit))
    (hcut : ∀ v', CrashOf s w v' (ResizeLeft (oldBytes w s._0) ms len.toNat) → Q.crash v')
    (herr : ∀ e v' l, Commit s w v' l → ResizeLeft (oldBytes w s._0) ms len.toNat l →
      Q.ok (.Err e) v')
    (hok : ∀ v', Commit s w v' (ms ++ [.resize len.toNat]) → Q.ok (.Ok ()) v') :
    wp (resizeFut (copy s._0 (tgt s._0)).blob len) Q v := by
  obtain ⟨f, n, hf, hn, hvis, hh⟩ := hc.target hl
  have hsz : ({ f with log := f.log ++ ms } : File).visible = applyLog (oldBytes w s._0) ms := by
    rw [visible_logged, hvis]
  rw [wp_resizeFut hc.idle hc.fresh (by rw [hh]; exact fun h => nomatch h)]
  split
  · refine hcut _ fun d hd => ?_
    obtain ⟨choice, hcr⟩ := (crashStates_cutAt hc.idle _ d).mp hd
    rcases resize_interrupt hh hn len.toNat choice with h | ⟨r, h, h1, h2⟩
    · exact ⟨ms, .inl rfl, by rw [← hc.disk, ← h]; exact hcr⟩
    · rw [hsz] at h1 h2
      exact ⟨_, .inr ⟨r, rfl, h1, h2⟩,
        by rw [← logMuts_logMuts hf, ← hc.disk, ← h]; exact hcr⟩
  · intro r hr
    have key : ((v.completion (.resize (tid s._0) len.toNat)).1 = .unit (.Ok ()) ∧
          (v.completion (.resize (tid s._0) len.toNat)).2.1 =
            v.disk.logMuts (tid s._0) [.resize len.toNat]) ∨
        ∃ e, (v.completion (.resize (tid s._0) len.toNat)).1 = .unit (.Err e) ∧
          ((v.completion (.resize (tid s._0) len.toNat)).2.1 = v.disk ∨
            ∃ q, (v.completion (.resize (tid s._0) len.toNat)).2.1 =
                v.disk.logMuts (tid s._0) [.resize q] ∧
              min ({ f with log := f.log ++ ms } : File).visible.size len.toNat ≤ q ∧
              q ≤ max ({ f with log := f.log ++ ms } : File).visible.size len.toNat) :=
      resize_outcomes hh hn len.toNat _ _ _ _
    rw [hsz] at key
    rcases key with ⟨h1, h2⟩ | ⟨e, h1, h2⟩
    · rw [hr] at h1
      cases h1
      exact hok _ (hc.after hf _ h2)
    · rw [hr] at h1
      cases h1
      rcases h2 with h2 | ⟨q, h2, hq1, hq2⟩
      · exact herr _ _ _ (hc.after_same _ h2) (.inl rfl)
      · exact herr _ _ _ (hc.after hf _ h2) (.inr ⟨q, rfl, hq1, hq2⟩)

/-! ## Sync -/

/--
World `v` is the world `w` after the target blob came to hold `bytes` in every crash state.
Nothing is in flight and only the target file changed: it shows `bytes`, its log holds SYNC
writes only, the last of all of `bytes` at offset 0, and it keeps its name, its directory entry
and its lease.
-/
structure Landed (s : Store) (w v : World) (bytes : Bytes) : Prop where
  idle : v.pending = []
  fresh : v.Fresh
  file : ∃ f g, w.disk.files[tid s._0]? = some f ∧ v.disk = w.disk.setFile (tid s._0) g ∧
    g.name = f.name ∧ g.link = f.link ∧ g.tentative = f.tentative ∧ g.lease = f.lease ∧
    g.visible = bytes ∧ AllPinned g.log ∧
    (g.log = [] ∨ ∃ pre, g.log = pre ++ [.write 0 bytes true])

theorem logMuts_eq_setFile {d : Disk} {id : Nat} {f : File} (hf : d.files[id]? = some f)
    (l : List Mutation) : d.logMuts id l = d.setFile id { f with log := f.log ++ l } := by
  unfold Disk.logMuts
  rw [hf]

/-- A commit whose log holds SYNC writes only, the last of all the bytes it leaves, has landed. -/
theorem Commit.landed (hl : LiveIdle s w) (hc : Commit s w v ms) (hp : AllPinned ms)
    (hz : ∃ pre, ms = pre ++ [.write 0 (applyLog (oldBytes w s._0) ms) true]) :
    Landed s w v (applyLog (oldBytes w s._0) ms) := by
  obtain ⟨f, hf⟩ := hl.copies (tgt s._0) (tgt_lt_two _)
  obtain ⟨pre, hpre⟩ := hz
  refine ⟨hc.idle, hc.fresh, f, { f with log := f.log ++ ms }, hf.file, ?_, rfl, rfl, rfl, rfl,
    ?_, ?_, .inr ⟨f.log ++ pre, ?_⟩⟩
  · rw [hc.disk, logMuts_eq_setFile hf.file]
  · rw [visible_logged, hf.bytes, oldBytes]
  · intro m hm
    rcases List.mem_append.mp hm with h | h
    · exact hf.pinned m h
    · exact hp m h
  · show f.log ++ ms = _
    rw [List.append_assoc, ← hpre]

/--
A sync of the target blob during a commit.

```text
 crash at the cut, error   the log stays as it is
 Ok                        the log is folded: every crash state shows the visible bytes
```
-/
theorem Commit.sync (hl : LiveIdle s w) (hc : Commit s w v ms) (Q : Post (RRes Unit))
    (hcut : ∀ v', CrashOf s w v' (· = ms) → Q.crash v')
    (herr : ∀ e v', Commit s w v' ms → Q.ok (.Err e) v')
    (hok : ∀ v', Landed s w v' (applyLog (oldBytes w s._0) ms) → Q.ok (.Ok ()) v') :
    wp (syncFut (copy s._0 (tgt s._0)).blob) Q v := by
  obtain ⟨f, n, hf, hn, hvis, hh⟩ := hc.target hl
  obtain ⟨f', hf'⟩ := hl.copies (tgt s._0) (tgt_lt_two _)
  cases hf.symm.trans hf'.file
  rw [wp_syncFut hc.idle hc.fresh (by rw [hh]; exact fun h => nomatch h)]
  split
  · refine hcut _ fun d hd => ?_
    exact hc.crashOf d ((crashStates_cutAt_of_leavesNothing hc.idle rfl d).mp hd)
  · intro r hr
    have key : ((v.completion (.sync (tid s._0))).1 = .unit (.Ok ()) ∧
          (v.completion (.sync (tid s._0))).2.1 = v.disk.setFile (tid s._0)
            { f with durable := ({ f with log := f.log ++ ms } : File).visible, log := [],
                     base := f.base + (f.log ++ ms).length }) ∨
        ∃ e, (v.completion (.sync (tid s._0))).1 = .unit (.Err e) ∧
          (v.completion (.sync (tid s._0))).2.1 = v.disk :=
      sync_outcomes hh hn _ _ _
    rcases key with ⟨h1, h2⟩ | ⟨e, h1, h2⟩
    · rw [hr] at h1
      cases h1
      refine hok _ ⟨by rw [World.after_pending, hc.idle], hc.fresh.after _, f,
        { f with durable := ({ f with log := f.log ++ ms } : File).visible, log := [],
                 base := f.base + (f.log ++ ms).length },
        hf, ?_, rfl, rfl, rfl, rfl, ?_, fun m hm => absurd hm List.not_mem_nil, .inl rfl⟩
      · rw [World.after_disk, h2, hc.disk, logMuts_eq_setFile hf]
        simp [Disk.setFile]
      · show applyLog ({ f with log := f.log ++ ms } : File).visible [] = _
        rw [visible_logged, hvis]
        rfl
    · rw [hr] at h1
      cases h1
      exact herr _ _ (hc.after_same _ h2)

end Commonware.Proofs.Metadata.Real
