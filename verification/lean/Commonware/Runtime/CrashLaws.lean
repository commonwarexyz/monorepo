import Commonware.Runtime.Crash

/-!
# Sanity theorems of the crash model, byte level

Each theorem checks one sentence of the `Blob` contract against the model, in both directions
where the sentence is a "may": the bad state is reachable, and nothing worse is.

```text
 unsynced write   can vanish, can land, can tear at any byte subset     (may be torn)
                  bytes outside its range never change                  (remain unchanged)
 no log           the only crash state is the durable contents          (sync is durable)
 SYNC write       its bytes are in every crash state                    (durably persist)
                  earlier unsynced mutations can still vanish           (not a barrier)
 resize           the length stops anywhere between the old length and the target
```
-/

namespace Commonware.Runtime

/-- Position `i` is outside the range the mutation writes. A resize has no such position. -/
def Mutation.misses (i : Nat) : Mutation → Prop
  | .write off bytes _ => i < off ∨ off + bytes.size ≤ i
  | .resize _ => False

theorem Mutation.crash_getD_of_misses (cut : Cut) (c : Bytes) (m : Mutation) (i : Nat)
    (h : m.misses i) : (m.crash cut c).getD i 0 = c.getD i 0 := by
  cases m with
  | resize len => exact absurd h id
  | write off bytes synced =>
    simp only [Mutation.misses] at h
    cases synced
    · simp only [Mutation.crash, getD_writeMasked]
      split
      · omega
      · rfl
    · simp only [Mutation.crash, getD_applyWrite]
      split
      · omega
      · rfl

theorem Mutation.size_le_crash (cut : Cut) (c : Bytes) (m : Mutation) (i : Nat)
    (h : m.misses i) : c.size ≤ (m.crash cut c).size := by
  cases m with
  | resize len => exact absurd h id
  | write off bytes synced =>
    cases synced
    · exact size_le_writeMasked ..
    · exact size_le_writeMasked ..

theorem crashLog_getD_of_misses (cuts : Nat → Cut) (c : Bytes) (log : List Mutation) (i : Nat)
    (h : ∀ m ∈ log, m.misses i) : (crashLog cuts c log).getD i 0 = c.getD i 0 := by
  induction log generalizing cuts c with
  | nil => rfl
  | cons m rest ih =>
    rw [crashLog_cons, ih _ _ (fun m' hm' => h m' (List.mem_cons_of_mem _ hm'))]
    exact Mutation.crash_getD_of_misses _ _ _ _ (h m (List.mem_cons_self ..))

theorem size_le_crashLog (cuts : Nat → Cut) (c : Bytes) (log : List Mutation) (i : Nat)
    (h : ∀ m ∈ log, m.misses i) : c.size ≤ (crashLog cuts c log).size := by
  induction log generalizing cuts c with
  | nil => exact Nat.le_refl _
  | cons m rest ih =>
    rw [crashLog_cons]
    exact Nat.le_trans (Mutation.size_le_crash _ _ _ i (h m (List.mem_cons_self ..)))
      (ih _ _ (fun m' hm' => h m' (List.mem_cons_of_mem _ hm')))

/--
"Bytes outside the written range remain unchanged." A byte that every logged write misses is
the same in every crash state, however the writes tear.
-/
theorem crash_keeps_bytes_outside_writes (cuts : Nat → Cut) (c : Bytes) (log : List Mutation)
    (i : Nat) (hi : i < c.size) (h : ∀ m ∈ log, m.misses i) :
    (crashLog cuts c log)[i]? = c[i]? := by
  have hsz := size_le_crashLog cuts c log i h
  rw [Bytes.getElem?_eq_getD (Nat.lt_of_lt_of_le hi hsz), Bytes.getElem?_eq_getD hi,
    crashLog_getD_of_misses cuts c log i h]

/-- A byte of a torn write is the old byte or the written byte, never anything else. -/
theorem torn_byte_is_old_or_new (c : Bytes) (off : Nat) (bytes : Bytes) (keep : Nat → Bool)
    (tail i : Nat) :
    (writeMasked c off bytes keep tail).getD i 0 = c.getD i 0 ∨
      (off ≤ i ∧ i < off + bytes.size ∧
        (writeMasked c off bytes keep tail).getD i 0 = bytes.getD (i - off) 0) := by
  rw [getD_writeMasked]
  split
  · rename_i h; exact Or.inr ⟨h.1, h.2.1, rfl⟩
  · exact Or.inl rfl

/-- "A write not covered by a completed sync may be torn": every byte subset is a crash state. -/
theorem crashContents_unsynced_write (c : Bytes) (off : Nat) (bytes : Bytes) (c' : Bytes) :
    crashContents c [.write off bytes false] c' ↔
      ∃ keep tail, c' = writeMasked c off bytes keep tail := by
  constructor
  · rintro ⟨cuts, rfl⟩; exact ⟨(cuts 0).keep, (cuts 0).tail, rfl⟩
  · rintro ⟨keep, tail, rfl⟩; exact ⟨fun _ => ⟨keep, tail⟩, rfl⟩

/-- An unsynced write can vanish. -/
theorem unsynced_write_can_vanish (c : Bytes) (off : Nat) (bytes : Bytes) :
    crashContents c [.write off bytes false] c :=
  durable_mem_crashContents c _ (by simp [Mutation.pinned])

/-- An unsynced write can land in full. -/
theorem unsynced_write_can_land (c : Bytes) (off : Nat) (bytes : Bytes) :
    crashContents c [.write off bytes false] (applyWrite c off bytes) :=
  applyLog_mem_crashContents c [.write off bytes false]

/-- A torn write neither shrinks the blob nor extends it past the end of the write. -/
theorem crashContents_unsynced_write_size (c : Bytes) (off : Nat) (bytes : Bytes) (c' : Bytes)
    (h : crashContents c [.write off bytes false] c') :
    c.size ≤ c'.size ∧ c'.size ≤ max c.size (off + bytes.size) := by
  obtain ⟨keep, tail, rfl⟩ := (crashContents_unsynced_write c off bytes c').mp h
  exact ⟨size_le_writeMasked .., writeMasked_size_le ..⟩

/-- With an empty log the durable contents are the only crash state. A synced write stays. -/
theorem crashContents_nil (c c' : Bytes) : crashContents c [] c' ↔ c' = c := by
  constructor
  · rintro ⟨cuts, rfl⟩; rfl
  · rintro rfl; exact ⟨fun _ => Cut.all, rfl⟩

/--
An unsynced resize leaves the blob at any length between the old length and the target, with
the old bytes and zeros past them. Nothing else.
-/
theorem crashContents_resize (c : Bytes) (len : Nat) (c' : Bytes) :
    crashContents c [.resize len] c' ↔
      ∃ r, min c.size len ≤ r ∧ r ≤ max c.size len ∧ c' = applyResize c r := by
  constructor
  · rintro ⟨cuts, rfl⟩
    simp only [crashLog_cons, crashLog_nil, Mutation.crash]
    split
    · exact ⟨len, by omega, by omega, rfl⟩
    · exact ⟨_, (resizeReach_bounds ..).1, (resizeReach_bounds ..).2, rfl⟩
  · rintro ⟨r, h1, h2, rfl⟩
    refine ⟨fun _ =>
      ⟨fun _ => false, if c.size ≤ len then r - c.size else c.size - r⟩, ?_⟩
    simp only [crashLog_cons, crashLog_nil, Mutation.crash]
    congr 1
    simp only [Bool.false_eq_true, ite_false]
    unfold resizeReach
    split <;> omega

/-- An unsynced resize can vanish. -/
theorem unsynced_resize_can_vanish (c : Bytes) (len : Nat) : crashContents c [.resize len] c :=
  durable_mem_crashContents _ _ (by simp [Mutation.pinned])

/-- An unsynced resize can land in full. -/
theorem unsynced_resize_can_land (c : Bytes) (len : Nat) :
    crashContents c [.resize len] (applyResize c len) :=
  applyLog_mem_crashContents c [.resize len]

/--
An unsynced resize can land at an intermediate length: one that is neither the old length nor
the target. The contract of `Blob::resize` gives no atomicity across a crash.
-/
theorem unsynced_resize_can_stop_between (c : Bytes) (len r : Nat)
    (h1 : min c.size len ≤ r) (h2 : r ≤ max c.size len) :
    crashContents c [.resize len] (applyResize c r) :=
  (crashContents_resize c len _).mpr ⟨r, h1, h2, rfl⟩

/--
"Durably persist the submitted bytes before returning." After a write with the SYNC option
every crash state holds every byte of it, whatever the log before it.
-/
theorem synced_write_survives (cuts : Nat → Cut) (c : Bytes) (log : List Mutation) (off : Nat)
    (bytes : Bytes) (j : Nat) (hj : j < bytes.size) :
    (crashLog cuts c (log ++ [.write off bytes true]))[off + j]? = bytes[j]? := by
  rw [crashLog_append, crashLog_cons, crashLog_nil]
  simp only [Mutation.crash]
  rw [Bytes.getElem?_eq_getD (by rw [size_applyWrite]; unfold writeEnd; split <;> omega),
    Bytes.getElem?_eq_getD hj, getD_applyWrite]
  have : off ≤ off + j ∧ off + j < off + bytes.size := by omega
  simp [this]

/--
"This is not a durability barrier for earlier writes without SYNC": an earlier unsynced write
can vanish in a crash state that holds the later SYNC write.
-/
theorem sync_write_is_not_a_barrier_for_writes (c : Bytes) (o₁ : Nat) (b₁ : Bytes) (o₂ : Nat)
    (b₂ : Bytes) :
    crashContents c [.write o₁ b₁ false, .write o₂ b₂ true] (applyWrite c o₂ b₂) :=
  ⟨fun _ => Cut.none, by
    simp only [crashLog_cons, crashLog_nil, Mutation.crash, Cut.none, writeMasked_none]⟩

/-- "... or earlier `Blob::resize` calls": an earlier unsynced resize can vanish too. -/
theorem sync_write_is_not_a_barrier_for_resizes (c : Bytes) (len : Nat) (off : Nat)
    (bytes : Bytes) :
    crashContents c [.resize len, .write off bytes true] (applyWrite c off bytes) :=
  ⟨fun _ => Cut.none, by
    simp [crashLog_cons, Mutation.crash, Cut.none, applyResize_self]⟩

end Commonware.Runtime
