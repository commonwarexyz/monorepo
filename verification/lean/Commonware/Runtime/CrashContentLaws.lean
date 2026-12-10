import Commonware.Runtime.ClosureDefs
import Commonware.Runtime.FailedWriteLaws

/-!
# Laws of crash contents, byte level

`crashWithin c1 l1 c2 l2` says that every crash content of `(c1, l1)` is one of `(c2, l2)`.

```text
 first log                          second log               law
 log                                log ++ [m], m unpinned   crashWithin_append_unpinned
 drop k log, on applyLog (take k)   log                      crashWithin_settle
 [], on a crash content of log      log                      crashWithin_reopen
 log ++ [write SYNC]                log ++ [write]           crashWithin_sync_write
 log ++ failedWrite ..              log ++ [write]           crashWithin_failedWrite
 log ++ [resize reached]            log ++ [resize len]      crashWithin_failed_resize
 l1 ++ [resize off]                 l2                       crashWithin_extra_resize
 l1 ++ [resize r]                   l2                       crashWithin_resize_between
```

The last four rest on the reach law `crashContents_toward_visible`: the length of a crash
content can move toward the visible length.

```text
 a crash content       |#######|           length t
 the visible bytes     |############|      length s
 also a crash content  |#######00|         any length between t and s, zeros past t
```
-/

namespace Commonware.Runtime

/-! ## Cuts and concatenation -/

/-- The crash of a log reads only the cuts at the positions of the log. -/
theorem crashLog_congr (cuts cuts' : Nat → Cut) (c : Bytes) (log : List Mutation)
    (h : ∀ i, i < log.length → cuts i = cuts' i) : crashLog cuts c log = crashLog cuts' c log := by
  induction log generalizing cuts cuts' c with
  | nil => rfl
  | cons m rest ih =>
    rw [crashLog_cons, crashLog_cons, h 0 (Nat.succ_pos _)]
    exact ih _ _ _ (fun i hi => h (i + 1) (Nat.succ_lt_succ hi))

/-- A crash of two logs in a row is a crash of the first, then a crash of the second. -/
theorem crashContents_append (c : Bytes) (log ms : List Mutation) (c'' : Bytes) :
    crashContents c (log ++ ms) c'' ↔ ∃ c', crashContents c log c' ∧ crashContents c' ms c'' := by
  constructor
  · rintro ⟨cuts, rfl⟩
    exact ⟨crashLog cuts c log, ⟨cuts, rfl⟩, ⟨_, crashLog_append cuts c log ms⟩⟩
  · rintro ⟨c', ⟨cuts₁, rfl⟩, ⟨cuts₂, rfl⟩⟩
    refine ⟨fun i => if i < log.length then cuts₁ i else cuts₂ (i - log.length), ?_⟩
    have h₁ : crashLog (fun i => if i < log.length then cuts₁ i else cuts₂ (i - log.length))
        c log = crashLog cuts₁ c log :=
      crashLog_congr _ _ c log (fun i hi => ite_eq_left hi)
    have h₂ : (fun i => if i + log.length < log.length then cuts₁ (i + log.length)
        else cuts₂ (i + log.length - log.length)) = cuts₂ := by
      funext i
      rw [ite_eq_right (by omega), Nat.add_sub_cancel]
    rw [crashLog_append, h₁, h₂]

/-! ## Byte arithmetic of resizes and torn writes -/

/-- Two resizes in a row are the second one when the first cut nothing the second keeps. -/
private theorem applyResize_applyResize (c : Bytes) (q r : Nat) (h : r ≤ q ∨ c.size ≤ q) :
    applyResize (applyResize c q) r = applyResize c r := by
  apply Bytes.ext_getD
  · simp
  · intro i
    simp only [getD_applyResize]
    by_cases hr : i < r
    · by_cases hq : i < q
      · simp [hr, hq]
      · simp [hr, hq, Bytes.getD_of_le (a := c) (i := i) (by omega)]
    · simp [hr]

/-- The last landed byte of a torn write is inside the range of the write. -/
private theorem keptEnd_le_writeEnd (off n : Nat) (keep : Nat → Bool) :
    (if keptEnd keep n = 0 then 0 else off + keptEnd keep n) ≤ writeEnd off n := by
  have := keptEnd_le keep n
  unfold writeEnd
  split <;> split <;> omega

/-- A position that received a byte of a torn write is below its last landed byte. -/
private theorem lt_of_kept {off n i r : Nat} {keep : Nat → Bool}
    (hK : (if keptEnd keep n = 0 then 0 else off + keptEnd keep n) ≤ r)
    (h : off ≤ i ∧ i < off + n ∧ keep (i - off) = true) : i < r := by
  have := lt_keptEnd keep (show i - off < n by omega) h.2.2
  split at hK <;> omega

/--
A torn write commutes with a resize to `r` when every landed byte is below `r` and the
write does not extend the resized blob.
-/
private theorem writeMasked_applyResize (c : Bytes) (off : Nat) (bytes : Bytes)
    (keep : Nat → Bool) (tail tail' r : Nat)
    (hK : (if keptEnd keep bytes.size = 0 then 0 else off + keptEnd keep bytes.size) ≤ r)
    (ht : min (writeEnd off bytes.size) tail' ≤ r) :
    applyResize (writeMasked c off bytes keep tail) r =
      writeMasked (applyResize c r) off bytes keep tail' := by
  apply Bytes.ext_getD
  · rw [size_writeMasked, size_applyResize, size_applyResize]
    unfold writeMaskedSize
    omega
  · intro i
    rw [getD_writeMasked, getD_applyResize, getD_applyResize, getD_writeMasked]
    by_cases hi : i < r
    · simp [hi]
    · have hk : ¬(off ≤ i ∧ i < off + bytes.size ∧ keep (i - off) = true) :=
        fun h => hi (lt_of_kept hK h)
      simp [hi, hk]

/--
Zero extension of a torn write up to `r` is the same torn write with tail `r`, as long
as `r` is not past the end of the write.
-/
private theorem applyResize_writeMasked_tail (c : Bytes) (off : Nat) (bytes : Bytes)
    (keep : Nat → Bool) (tail r : Nat) (h1 : (writeMasked c off bytes keep tail).size ≤ r)
    (h2 : r ≤ max (writeMasked c off bytes keep tail).size (writeEnd off bytes.size)) :
    applyResize (writeMasked c off bytes keep tail) r = writeMasked c off bytes keep r := by
  have hK := keptEnd_le_writeEnd off bytes.size keep
  rw [size_writeMasked] at h1 h2
  unfold writeMaskedSize at h1 h2
  apply Bytes.ext_getD
  · rw [size_writeMasked, size_applyResize]
    unfold writeMaskedSize
    omega
  · intro i
    rw [getD_applyResize, getD_writeMasked, getD_writeMasked]
    by_cases hi : i < r
    · simp [hi]
    · have hk : ¬(off ≤ i ∧ i < off + bytes.size ∧ keep (i - off) = true) :=
        fun h => hi (lt_of_kept (r := r) (by omega) h)
      simp [hi, hk, Bytes.getD_of_le (a := c) (i := i) (by omega)]

/-! ## The reach law -/

/-- The crash contents of a log are closed under moving the length toward the visible one. -/
private def ReachClosed (c : Bytes) (log : List Mutation) : Prop :=
  ∀ (c' : Bytes) (r : Nat), crashContents c log c' →
    min c'.size (applyLog c log).size ≤ r → r ≤ max c'.size (applyLog c log).size →
    crashContents c log (applyResize c' r)

private theorem reachClosed_nil (c : Bytes) : ReachClosed c [] := by
  intro c' r h h1 h2
  have hc := (crashContents_nil c c').mp h
  subst hc
  have hv : applyLog c' [] = c' := rfl
  rw [hv] at h1 h2
  have hr : r = c'.size := by omega
  rw [hr, applyResize_self]
  exact h

/--
One more mutation keeps the closure. A resize absorbs the move. A write commutes with it, or
takes it as its tail.
-/
private theorem reachClosed_snoc {c : Bytes} {log : List Mutation} (ih : ReachClosed c log)
    (m : Mutation) : ReachClosed c (log ++ [m]) := by
  intro c' r h h1 h2
  obtain ⟨c1, hc1, hm⟩ := (crashContents_append c log [m] c').mp h
  have hV : applyLog c (log ++ [m]) = m.apply (applyLog c log) := by
    rw [applyLog_append]; rfl
  rw [hV] at h1 h2
  rw [crashContents_append]
  cases m with
  | resize len =>
    obtain ⟨q, hq1, hq2, rfl⟩ := (crashContents_resize c1 len c').mp hm
    simp only [Mutation.apply, size_applyResize] at h1 h2
    refine ⟨c1, hc1, (crashContents_resize c1 len _).mpr ⟨r, by omega, by omega, ?_⟩⟩
    exact applyResize_applyResize c1 q r (by omega)
  | write off bytes synced =>
    cases synced with
    | false =>
      obtain ⟨keep, tail, rfl⟩ := (crashContents_unsynced_write c1 off bytes c').mp hm
      have hK := keptEnd_le_writeEnd off bytes.size keep
      by_cases hr : (writeMasked c1 off bytes keep tail).size ≤ r ∧
          r ≤ max (writeMasked c1 off bytes keep tail).size (writeEnd off bytes.size)
      · exact ⟨c1, hc1, (crashContents_unsynced_write c1 off bytes _).mpr
          ⟨keep, r, applyResize_writeMasked_tail c1 off bytes keep tail r hr.1 hr.2⟩⟩
      · simp only [Mutation.apply, size_applyWrite, size_writeMasked] at h1 h2 hr
        unfold writeMaskedSize at h1 h2 hr
        exact ⟨applyResize c1 r, ih c1 r hc1 (by omega) (by omega),
          (crashContents_unsynced_write _ off bytes _).mpr ⟨keep, tail,
            writeMasked_applyResize c1 off bytes keep tail tail r (by omega) (by omega)⟩⟩
    | true =>
      obtain ⟨cuts, rfl⟩ := hm
      have hc' : crashLog cuts c1 [.write off bytes true] = applyWrite c1 off bytes := rfl
      have hK := keptEnd_le_writeEnd off bytes.size (fun _ => true)
      have hs := size_applyWrite c1 off bytes
      rw [hc'] at h1 h2 ⊢
      simp only [Mutation.apply, size_applyWrite] at h1 h2
      by_cases hr : r = max c1.size (writeEnd off bytes.size)
      · refine ⟨c1, hc1, cuts, ?_⟩
        rw [hc', hr, ← hs]
        exact applyResize_self _
      · refine ⟨applyResize c1 r, ih c1 r hc1 (by omega) (by omega), fun _ => Cut.all, ?_⟩
        exact writeMasked_applyResize c1 off bytes (fun _ => true) 0 0 r (by omega) (by omega)

private theorem reachClosed_append (c : Bytes) (ms : List Mutation) :
    ∀ log, ReachClosed c log → ReachClosed c (log ++ ms) := by
  induction ms with
  | nil =>
    intro log ih
    rw [List.append_nil]
    exact ih
  | cons m ms ihm =>
    intro log ih
    have key := ihm (log ++ [m]) (reachClosed_snoc ih m)
    rw [List.append_assoc] at key
    exact key

/--
Crash contents are closed under moving the length toward the visible length: zero extension up
to it, truncation down to it.
-/
theorem crashContents_toward_visible {c : Bytes} {log : List Mutation} {c' : Bytes}
    (h : crashContents c log c') (r : Nat)
    (h1 : min c'.size (applyLog c log).size ≤ r) (h2 : r ≤ max c'.size (applyLog c log).size) :
    crashContents c log (applyResize c' r) := by
  have key := reachClosed_append c log [] (reachClosed_nil c)
  rw [List.nil_append] at key
  exact key c' r h h1 h2

/-! ## Containment of crash contents -/

theorem crashWithin_refl (c : Bytes) (log : List Mutation) : crashWithin c log c log :=
  fun _ h => h

theorem crashWithin_trans {c₁ c₂ c₃ : Bytes} {l₁ l₂ l₃ : List Mutation}
    (h₁ : crashWithin c₁ l₁ c₂ l₂) (h₂ : crashWithin c₂ l₂ c₃ l₃) : crashWithin c₁ l₁ c₃ l₃ :=
  fun c h => h₂ c (h₁ c h)

/-- Containment survives the same mutations logged after both logs. -/
theorem crashWithin_append {c₁ c₂ : Bytes} {l₁ l₂ : List Mutation}
    (h : crashWithin c₁ l₁ c₂ l₂) (ms : List Mutation) :
    crashWithin c₁ (l₁ ++ ms) c₂ (l₂ ++ ms) := by
  intro c hc
  obtain ⟨c', h1, h2⟩ := (crashContents_append c₁ l₁ ms c).mp hc
  exact (crashContents_append c₂ l₂ ms c).mpr ⟨c', h c' h1, h2⟩

/-- A mutation that a crash can drop adds crash contents and removes none. -/
theorem crashWithin_append_unpinned (c : Bytes) (log : List Mutation) (m : Mutation)
    (hm : m.pinned = false) : crashWithin c log c (log ++ [m]) := by
  intro c' h
  refine (crashContents_append c log [m] c').mpr ⟨c', h, durable_mem_crashContents c' [m] ?_⟩
  intro m' hm'
  rw [List.mem_singleton.mp hm']
  exact hm

/-- A resize to the visible length adds no crash content. -/
theorem crashContents_append_resize_visible (c : Bytes) (log : List Mutation) (c' : Bytes) :
    crashContents c (log ++ [.resize (applyLog c log).size]) c' ↔ crashContents c log c' := by
  constructor
  · intro h
    obtain ⟨c1, hc1, hm⟩ := (crashContents_append c log _ c').mp h
    obtain ⟨r, hr1, hr2, rfl⟩ := (crashContents_resize c1 _ c').mp hm
    exact crashContents_toward_visible hc1 r hr1 hr2
  · exact crashWithin_append_unpinned c log _ rfl c'

/-- Making a prefix of the log durable removes crash contents and adds none. -/
theorem crashWithin_settle (c : Bytes) (log : List Mutation) (k : Nat) :
    crashWithin (applyLog c (log.take k)) (log.drop k) c log := by
  intro c' h
  have key := (crashContents_append c (log.take k) (log.drop k) c').mpr
    ⟨_, applyLog_mem_crashContents c (log.take k), h⟩
  rw [List.take_append_drop] at key
  exact key

/-- A blob that settled on one crash content has that content as its only crash content. -/
theorem crashWithin_reopen (cuts : Nat → Cut) (c : Bytes) (log : List Mutation) :
    crashWithin (crashLog cuts c log) [] c log := by
  intro c' h
  rw [(crashContents_nil _ c').mp h]
  exact ⟨cuts, rfl⟩

/-- A write with the SYNC option has the crash contents of the same write that lands whole. -/
theorem crashWithin_sync_write (c : Bytes) (log : List Mutation) (off : Nat) (bytes : Bytes) :
    crashWithin c (log ++ [.write off bytes true]) c (log ++ [.write off bytes false]) := by
  intro c' h
  obtain ⟨c1, hc1, cuts, rfl⟩ := (crashContents_append c log _ c').mp h
  exact (crashContents_append c log _ _).mpr ⟨c1, hc1, fun _ => Cut.all, rfl⟩

/--
A resize that stopped between the visible length and its target leaves no crash content that
the logged resize to the target could not leave.
-/
theorem crashWithin_failed_resize (c : Bytes) (log : List Mutation) (len reached : Nat)
    (h1 : min (applyLog c log).size len ≤ reached)
    (h2 : reached ≤ max (applyLog c log).size len) :
    crashWithin c (log ++ [.resize reached]) c (log ++ [.resize len]) := by
  intro c' h
  obtain ⟨c1, hc1, hm⟩ := (crashContents_append c log _ c').mp h
  obtain ⟨r, hr1, hr2, rfl⟩ := (crashContents_resize c1 reached c').mp hm
  by_cases hr : min c1.size len ≤ r ∧ r ≤ max c1.size len
  · exact (crashContents_append c log _ _).mpr
      ⟨c1, hc1, (crashContents_resize c1 len _).mpr ⟨r, hr.1, hr.2, rfl⟩⟩
  · exact crashWithin_append_unpinned c log (.resize len) rfl _
      (crashContents_toward_visible hc1 r (by omega) (by omega))

/--
A resize to a length that the second log already shows, above the visible length of the first
log, keeps the containment.
-/
theorem crashWithin_extra_resize {c₁ c₂ : Bytes} {l₁ l₂ : List Mutation}
    (h : crashWithin c₁ l₁ c₂ l₂) (off : Nat) (h1 : (applyLog c₁ l₁).size < off)
    (h2 : off ≤ (applyLog c₂ l₂).size) : crashWithin c₁ (l₁ ++ [.resize off]) c₂ l₂ := by
  intro c hc
  obtain ⟨c', hc', hm⟩ := (crashContents_append c₁ l₁ _ c).mp hc
  obtain ⟨r, hr1, hr2, rfl⟩ := (crashContents_resize c' off c).mp hm
  by_cases hr : c'.size ≤ r
  · exact crashContents_toward_visible (h c' hc') r (by omega) (by omega)
  · exact h _ (crashContents_toward_visible hc' r (by omega) (by omega))

/--
A resize to a length between the visible lengths of the two logs keeps the containment. The
second log needs no resize: the length of its crash contents moves toward its visible length.
-/
theorem crashWithin_resize_between {c₁ c₂ : Bytes} {l₁ l₂ : List Mutation}
    (h : crashWithin c₁ l₁ c₂ l₂) (r : Nat)
    (h1 : min (applyLog c₁ l₁).size (applyLog c₂ l₂).size ≤ r)
    (h2 : r ≤ max (applyLog c₁ l₁).size (applyLog c₂ l₂).size) :
    crashWithin c₁ (l₁ ++ [.resize r]) c₂ l₂ := by
  intro c hc
  obtain ⟨c', hc', hm⟩ := (crashContents_append c₁ l₁ _ c).mp hc
  obtain ⟨q, hq1, hq2, rfl⟩ := (crashContents_resize c' r c).mp hm
  by_cases hq : (c'.size ≤ q ∧ q ≤ (applyLog c₂ l₂).size) ∨
      (q < c'.size ∧ (applyLog c₂ l₂).size ≤ q)
  · exact crashContents_toward_visible (h c' hc') q (by omega) (by omega)
  · exact h _ (crashContents_toward_visible hc' q (by omega) (by omega))

/-! ## Failed writes

```text
 failedWrite = [one-byte write | landed byte] ++ [resize target]   (the resize only if it grows)
 a crash of it, from a crash content c1 of the log before it:
   landed bytes, no resize or a growing one   writeMasked c1 off bytes keep E
   the resize cut c1 down to r                writeMasked (applyResize c1 r) off bytes keep 0
```

In the second row `r` is between the visible length and the length of `c1`, so the reach
law makes `applyResize c1 r` a crash content of the log before the write.
-/

/-- The byte at every position after a torn one-byte write. -/
private theorem getD_writeMasked_one (c : Bytes) (p : Nat) (b : UInt8) (k : Nat → Bool)
    (tl i : Nat) :
    (writeMasked c p #[b] k tl).getD i 0 = if i = p ∧ k 0 = true then b else c.getD i 0 := by
  rw [getD_writeMasked]
  by_cases hi : i = p
  · subst hi
    by_cases hk : k 0 = true <;> simp [hk]
  · have h : ¬(p ≤ i ∧ i < p + (#[b] : Bytes).size ∧ k (i - p) = true) := by
      simp; omega
    rw [ite_eq_right h, ite_eq_right (fun h' => hi h'.1)]

/-- The length after a torn one-byte write. -/
private theorem size_writeMasked_one (c : Bytes) (p : Nat) (b : UInt8) (k : Nat → Bool)
    (tl : Nat) :
    (writeMasked c p #[b] k tl).size =
      max c.size (min (p + 1) (max (if k 0 = true then p + 1 else 0) tl)) := by
  rw [size_writeMasked]
  by_cases hk : k 0 = true <;> simp [writeMaskedSize, writeEnd, keptEnd, hk]

/-- The last landed byte is below any bound on the landed positions. -/
private theorem keptEnd_le_of_bound (keep : Nat → Bool) (n B : Nat)
    (h : ∀ j, j < n → keep j = true → j + 1 ≤ B) : keptEnd keep n ≤ B := by
  induction n with
  | zero => simp [keptEnd]
  | succ n ih =>
    unfold keptEnd
    split
    · rename_i hk; exact h n (by omega) hk
    · exact ih (fun j hj => h j (by omega))

/--
The crash of the landed bytes of a failed write, from any contents. Byte `j` of the payload
is there when `keep j`. The length grew to `E`, not past the last byte that landed before the
crash.
-/
private theorem crashLog_tornWrites_pointwise (off : Nat) (bytes : Bytes) (mask n : Nat)
    (cuts : Nat → Cut) (c : Bytes) :
    ∃ (keep : Nat → Bool) (E : Nat),
      E ≤ (if keptEnd mask.testBit n = 0 then 0 else off + keptEnd mask.testBit n) ∧
      (∀ j, keep j = true → j < n ∧ off + j + 1 ≤ E) ∧
      (crashLog cuts c (tornWrites off bytes mask n)).size = max c.size E ∧
      ∀ i, (crashLog cuts c (tornWrites off bytes mask n)).getD i 0 =
        if off ≤ i ∧ i < off + n ∧ keep (i - off) = true then bytes.getD (i - off) 0
        else c.getD i 0 := by
  induction n with
  | zero =>
    refine ⟨fun _ => false, 0, by simp [keptEnd], by simp, by simp [tornWrites], ?_⟩
    intro i
    simp [tornWrites]
  | succ n ih =>
    obtain ⟨keep, E, hE, hkeep, hsz, hget⟩ := ih
    rw [tornWrites_succ, crashLog_append]
    generalize crashLog cuts c (tornWrites off bytes mask n) = c2 at hsz hget ⊢
    generalize (fun i => cuts (i + (tornWrites off bytes mask n).length)) = cuts'
    by_cases hbit : mask.testBit n = true
    · have hk1 : keptEnd mask.testBit (n + 1) = n + 1 := by simp [keptEnd, hbit]
      have hE' : E ≤ off + n := by
        have := keptEnd_le mask.testBit n
        split at hE <;> omega
      rw [ite_eq_left hbit, hk1]
      show ∃ (keep : Nat → Bool) (E : Nat), _ ∧ _ ∧
        (writeMasked c2 (off + n) #[bytes.getD n 0] (cuts' 0).keep (cuts' 0).tail).size = _ ∧
        ∀ i, (writeMasked c2 (off + n) #[bytes.getD n 0] (cuts' 0).keep (cuts' 0).tail).getD i 0
          = _
      generalize (cuts' 0).keep = k
      generalize (cuts' 0).tail = tl
      refine ⟨fun j => if j = n then k 0 else keep j,
        max E (min (off + n + 1) (max (if k 0 = true then off + n + 1 else 0) tl)), ?_, ?_, ?_, ?_⟩
      · simp only [Nat.add_one_ne_zero, ite_false]
        omega
      · intro j hj
        by_cases hjn : j = n
        · subst hjn
          simp only [ite_true] at hj
          simp only [hj, ite_true]
          omega
        · simp only [hjn, ite_false] at hj
          have := hkeep j hj
          omega
      · rw [size_writeMasked_one, hsz]
        omega
      · intro i
        rw [getD_writeMasked_one, hget]
        by_cases hi : i = off + n
        · subst hi
          by_cases hk0 : k 0 = true
          · simp [hk0]
          · simp [hk0]
        · by_cases hc : off ≤ i ∧ i < off + n ∧ keep (i - off) = true
          · have hne : i - off ≠ n := by omega
            rw [ite_eq_right (fun h' => hi h'.1), ite_eq_left hc, ite_eq_left]
            exact ⟨hc.1, by omega, by simp only [hne, ite_false]; exact hc.2.2⟩
          · rw [ite_eq_right (fun h' => hi h'.1), ite_eq_right hc, ite_eq_right]
            rintro ⟨h3, h4, h5⟩
            have hne : i - off ≠ n := by omega
            simp only [hne, ite_false] at h5
            exact hc ⟨h3, by omega, h5⟩
    · have hk1 : keptEnd mask.testBit (n + 1) = keptEnd mask.testBit n := by
        simp [keptEnd, hbit]
      rw [ite_eq_right hbit, hk1, crashLog_nil]
      refine ⟨keep, E, hE, fun j hj => ⟨by have := (hkeep j hj).1; omega, (hkeep j hj).2⟩,
        hsz, ?_⟩
      intro i
      rw [hget]
      by_cases hc : off ≤ i ∧ i < off + n ∧ keep (i - off) = true
      · rw [ite_eq_left hc, ite_eq_left ⟨hc.1, by omega, hc.2.2⟩]
      · rw [ite_eq_right hc, ite_eq_right]
        rintro ⟨h3, _, h5⟩
        exact hc ⟨h3, by have := (hkeep _ h5).1; omega, h5⟩

/--
The crash of the landed bytes of a failed write is a torn write of the whole payload whose
tail `E` covers every byte it kept and is not past the last landed byte.
-/
private theorem crashLog_tornWrites (off : Nat) (bytes : Bytes) (mask : Nat)
    (cuts : Nat → Cut) (c : Bytes) :
    ∃ (keep : Nat → Bool) (E : Nat),
      E ≤ (if keptEnd mask.testBit bytes.size = 0 then 0
        else off + keptEnd mask.testBit bytes.size) ∧
      (if keptEnd keep bytes.size = 0 then 0 else off + keptEnd keep bytes.size) ≤ E ∧
      (writeMasked c off bytes keep E).size = max c.size E ∧
      crashLog cuts c (tornWrites off bytes mask bytes.size) = writeMasked c off bytes keep E := by
  obtain ⟨keep, E, hE, hkeep, hsz, hget⟩ :=
    crashLog_tornWrites_pointwise off bytes mask bytes.size cuts c
  have hM := keptEnd_le_writeEnd off bytes.size mask.testBit
  have hK : (if keptEnd keep bytes.size = 0 then 0 else off + keptEnd keep bytes.size) ≤ E := by
    have := keptEnd_le_of_bound keep bytes.size (E - off)
      (fun j _ hj => by have := (hkeep j hj).2; omega)
    split <;> omega
  have hs : (writeMasked c off bytes keep E).size = max c.size E := by
    rw [size_writeMasked]
    unfold writeMaskedSize
    omega
  refine ⟨keep, E, hE, hK, hs, Bytes.ext_getD (by rw [hsz, hs]) ?_⟩
  intro i
  rw [hget, getD_writeMasked]

/--
A failed write leaves no crash content that the write in flight could not leave. The log
before it is cut like in any crash.
-/
theorem crashWithin_failedWrite (c : Bytes) (log : List Mutation) (off : Nat) (bytes : Bytes)
    (mask tail : Nat) :
    crashWithin c (log ++ failedWrite (applyLog c log) off bytes mask tail) c
      (log ++ [.write off bytes false]) := by
  intro c' h
  obtain ⟨c1, hc1, h⟩ := (crashContents_append c log _ c').mp h
  have hfw : failedWrite (applyLog c log) off bytes mask tail =
      tornWrites off bytes mask bytes.size ++
        (if (applyLog (applyLog c log) (tornWrites off bytes mask bytes.size)).size <
            min (writeEnd off bytes.size) tail
          then [.resize (min (writeEnd off bytes.size) tail)] else []) := rfl
  rw [hfw, size_applyLog_tornWrites] at h
  obtain ⟨c2, ⟨cuts, rfl⟩, h⟩ := (crashContents_append c1 _ _ c').mp h
  obtain ⟨keep, E, hE, hK, hsz, heq⟩ := crashLog_tornWrites off bytes mask cuts c1
  rw [heq] at h
  rw [crashContents_append]
  by_cases hlt : max (applyLog c log).size (if keptEnd mask.testBit bytes.size = 0 then 0
      else off + keptEnd mask.testBit bytes.size) < min (writeEnd off bytes.size) tail
  · -- The trailing resize is in the log. It stopped at `r`.
    rw [ite_eq_left hlt] at h
    obtain ⟨r, hr1, hr2, rfl⟩ := (crashContents_resize _ _ c').mp h
    by_cases hr : (writeMasked c1 off bytes keep E).size ≤ r
    · exact ⟨c1, hc1, (crashContents_unsynced_write c1 off bytes _).mpr ⟨keep, r,
        applyResize_writeMasked_tail c1 off bytes keep E r hr (by omega)⟩⟩
    · rw [hsz] at hr hr1 hr2
      exact ⟨applyResize c1 r, crashContents_toward_visible hc1 r (by omega) (by omega),
        (crashContents_unsynced_write _ off bytes _).mpr ⟨keep, 0,
          writeMasked_applyResize c1 off bytes keep E 0 r (by omega) (by omega)⟩⟩
  · -- No trailing resize.
    rw [ite_eq_right hlt] at h
    rw [(crashContents_nil _ c').mp h]
    exact ⟨c1, hc1, (crashContents_unsynced_write c1 off bytes _).mpr ⟨keep, E, rfl⟩⟩

end Commonware.Runtime
