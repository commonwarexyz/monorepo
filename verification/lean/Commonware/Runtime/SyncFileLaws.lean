import Commonware.Runtime.FrameLaws

/-!
# One object, seen from a sync that was issued on it

A sync issued when the object had completed `m` mutations and showed the bytes `v0` covers
exactly those `m` mutations. `later` lists the mutations that completed after the issue.

```text
 mutation number   0 ........ base-1 | base ..... m-1 | m ........ count-1
 Before            durable            log, below mark   log, later            base <= m
                   durable + log below the mark = v0

 mutation number   0 ............ m-1 | m ...... base-1 | base ...... count-1
 After             v0                   durable, later    log, later           m <= base
                   durable = v0 with the first j later mutations applied, j = base - m
                   (cut like a crash where an open resolved them, whole otherwise)
```

`File.Before` holds from the issue until the mark is folded. `File.After` holds from then on:
when the sync itself completes Ok, or when a later sync or an open folds past the mark first.
The laws say how each data step of `File.DataStep` moves an object between the two.
-/

namespace Commonware.Runtime

/-- The number of mutations of the object that have completed: folded and logged. -/
def File.count (f : File) : Nat := f.base + f.log.length

/--
The mark `m` is still in the log. The durable bytes with the log below the mark applied are
`v0`, and the log from the mark on is `later`.
-/
structure File.Before (m : Nat) (v0 : Bytes) (later : List Mutation) (f : File) : Prop where
  base : f.base ≤ m
  mark : m ≤ f.base + f.log.length
  bytes : applyLog f.durable (f.log.take (m - f.base)) = v0
  rest : f.log.drop (m - f.base) = later

/--
Every mutation below the mark `m` is durable. The durable bytes are `v0` with the first `j`
later mutations replayed, whole or cut like a crash, and the log holds the rest of them.
-/
def File.After (m : Nat) (v0 : Bytes) (later : List Mutation) (f : File) : Prop :=
  ∃ j, f.base = m + j ∧ j ≤ later.length ∧ crashContents v0 (later.take j) f.durable ∧
    f.log = later.drop j

variable {m : Nat} {v0 : Bytes} {later : List Mutation} {f f' : File}

/-- The object right at the issue of a sync: nothing later, the visible bytes are `v0`. -/
theorem File.before_at_issue (f : File) : f.Before f.count f.visible [] := by
  refine ⟨Nat.le_add_right _ _, Nat.le_refl _, ?_, ?_⟩
  · simp [File.count, File.visible]
  · simp [File.count]

theorem File.Before.congr (h : f.Before m v0 later) (hd : f'.durable = f.durable)
    (hl : f'.log = f.log) (hb : f'.base = f.base) : f'.Before m v0 later :=
  ⟨hb ▸ h.base, by rw [hb, hl]; exact h.mark, by rw [hd, hl, hb]; exact h.bytes,
    by rw [hl, hb]; exact h.rest⟩

theorem File.After.congr (h : f.After m v0 later) (hd : f'.durable = f.durable)
    (hl : f'.log = f.log) (hb : f'.base = f.base) : f'.After m v0 later := by
  obtain ⟨j, hbase, hj, hc, hlog⟩ := h
  exact ⟨j, hb ▸ hbase, hj, hd ▸ hc, hl ▸ hlog⟩

/-- The number of later mutations is the growth of the mutation count since the issue. -/
theorem File.Before.count (h : f.Before m v0 later) : m + later.length = f.count := by
  have := h.base
  have := h.mark
  rw [← h.rest, List.length_drop, File.count]
  omega

theorem File.After.count (h : f.After m v0 later) : m + later.length = f.count := by
  obtain ⟨j, hbase, hj, -, hlog⟩ := h
  rw [File.count, hlog, List.length_drop, hbase]
  omega

/-- While the mark is in the log, a read sees `v0` with every later mutation applied. -/
theorem File.Before.visible (h : f.Before m v0 later) : f.visible = applyLog v0 later := by
  rw [← h.bytes, ← h.rest, ← applyLog_append, List.take_append_drop]
  rfl

/-- A write or a resize that completes is one more later mutation. -/
theorem File.Before.append (h : f.Before m v0 later) (ms : List Mutation) :
    ({ f with log := f.log ++ ms } : File).Before m v0 (later ++ ms) := by
  have hle : m - f.base ≤ f.log.length := by
    have := h.mark
    omega
  refine ⟨h.base, ?_, ?_, ?_⟩
  · have := h.mark
    simp only [List.length_append]
    omega
  · simp only [List.take_append_of_le_length hle]
    exact h.bytes
  · simp only [List.drop_append_of_le_length hle]
    rw [h.rest]

theorem File.After.append (h : f.After m v0 later) (ms : List Mutation) :
    ({ f with log := f.log ++ ms } : File).After m v0 (later ++ ms) := by
  obtain ⟨j, hbase, hj, hc, hlog⟩ := h
  refine ⟨j, hbase, ?_, ?_, ?_⟩
  · simp only [List.length_append]
    omega
  · rw [List.take_append_of_le_length hj]
    exact hc
  · simp only [List.drop_append_of_le_length hj]
    rw [hlog]

end Commonware.Runtime

namespace Commonware.Runtime

variable {m : Nat} {v0 : Bytes} {later : List Mutation} {f f' : File}

/-- Once every mutation below the mark is durable, the mutation counter is at least the mark. -/
theorem File.After.base_le (h : f.After m v0 later) : m ≤ f.base := by
  obtain ⟨j, hbase, -⟩ := h
  omega

/-- Every crash content of the object is `v0` with the later mutations replayed and cut. -/
theorem File.After.crashContents (h : f.After m v0 later) {c : Bytes}
    (hc : crashContents f.durable f.log c) : crashContents v0 later c := by
  obtain ⟨j, -, -, hd, hlog⟩ := h
  rw [← List.take_append_drop j later]
  exact (crashContents_append v0 _ _ c).mpr ⟨f.durable, hd, hlog ▸ hc⟩

/-- With no later mutation the durable bytes are `v0` and the log is empty. -/
theorem File.After.of_count (h : f.After m v0 later) (hc : f.count = m) :
    f.durable = v0 ∧ f.log = [] ∧ later = [] := by
  have hlen := h.count
  obtain ⟨j, hbase, hj, hd, hlog⟩ := h
  have hl : later = [] := List.eq_nil_of_length_eq_zero (by omega)
  subst hl
  simp only [List.take_nil, List.drop_nil] at hd hlog
  exact ⟨(crashContents_nil v0 f.durable).mp hd, hlog, rfl⟩

private theorem settle_min (f : File) (k : Nat) : f.settle k = f.settle (min k f.log.length) := by
  by_cases hk : k ≤ f.log.length
  · rw [Nat.min_eq_left hk]
  · have hle : f.log.length ≤ k := Nat.le_of_not_le hk
    simp [File.settle, Nat.min_eq_right hle, List.take_of_length_le hle,
      List.drop_of_length_le hle]

/-- The own completion of the sync: everything below the mark becomes durable. -/
theorem File.Before.settle_mark (h : f.Before m v0 later) :
    (f.settle (m - f.base)).After m v0 later := by
  have hle : m - f.base ≤ f.log.length := by
    have := h.mark
    omega
  refine ⟨0, ?_, Nat.zero_le _, ?_, ?_⟩
  · have := h.base
    simp only [File.settle, Nat.min_eq_left hle]
    omega
  · rw [List.take_zero, crashContents_nil]
    exact h.bytes
  · exact h.rest

/-- A sync with another mark folds a prefix of the log: the mark stays in the log or is passed. -/
theorem File.Before.settle (h : f.Before m v0 later) (k : Nat) :
    (f.settle k).Before m v0 later ∨ (f.settle k).After m v0 later := by
  rw [settle_min]
  have hk : min k f.log.length ≤ f.log.length := Nat.min_le_right _ _
  generalize min k f.log.length = k' at hk
  have hb := h.base
  have hm := h.mark
  by_cases hka : k' ≤ m - f.base
  · left
    have hsub : m - (f.base + k') = m - f.base - k' := by omega
    refine ⟨?_, ?_, ?_, ?_⟩
    · simp only [File.settle, Nat.min_eq_left hk]
      omega
    · simp only [File.settle, Nat.min_eq_left hk, List.length_drop]
      omega
    · simp only [File.settle, Nat.min_eq_left hk, hsub]
      rw [← applyLog_append, ← List.take_add, Nat.add_sub_cancel' hka]
      exact h.bytes
    · simp only [File.settle, Nat.min_eq_left hk, hsub]
      rw [List.drop_drop, Nat.add_sub_cancel' hka]
      exact h.rest
  · right
    have hak : m - f.base ≤ k' := by omega
    refine ⟨k' - (m - f.base), ?_, ?_, ?_, ?_⟩
    · simp only [File.settle, Nat.min_eq_left hk]
      omega
    · rw [← h.rest, List.length_drop]
      omega
    · have hsplit : f.log.take k' =
          f.log.take (m - f.base) ++ (f.log.drop (m - f.base)).take (k' - (m - f.base)) := by
        rw [← List.take_add, Nat.add_sub_cancel' hak]
      simp only [File.settle]
      rw [hsplit, applyLog_append, h.bytes, h.rest]
      exact applyLog_mem_crashContents _ _
    · simp only [File.settle]
      rw [← h.rest, List.drop_drop, Nat.add_sub_cancel' hak]

/-- A later sync folds more of the later mutations, whole. -/
theorem File.After.settle (h : f.After m v0 later) (k : Nat) : (f.settle k).After m v0 later := by
  rw [settle_min]
  have hk : min k f.log.length ≤ f.log.length := Nat.min_le_right _ _
  generalize min k f.log.length = k' at hk
  obtain ⟨j, hbase, hj, hd, hlog⟩ := h
  have hlen : f.log.length = later.length - j := by rw [hlog, List.length_drop]
  refine ⟨j + k', ?_, ?_, ?_, ?_⟩
  · simp only [File.settle, Nat.min_eq_left hk]
    omega
  · omega
  · simp only [File.settle]
    rw [List.take_add, hlog]
    exact (crashContents_append v0 _ _ _).mpr ⟨f.durable, hd, applyLog_mem_crashContents _ _⟩
  · simp only [File.settle]
    rw [hlog, List.drop_drop]

/-- An open that resolves the log cuts the later mutations like a crash and folds them all. -/
theorem File.After.reopen (h : f.After m v0 later) (cuts : Nat → Cut) :
    (f.reopen cuts).After m v0 later := by
  obtain ⟨j, hbase, hj, hd, hlog⟩ := h
  have hlen : f.log.length = later.length - j := by rw [hlog, List.length_drop]
  refine ⟨later.length, ?_, Nat.le_refl _, ?_, ?_⟩
  · simp only [File.reopen]
    omega
  · rw [List.take_length]
    have hsplit : later = later.take j ++ f.log := by rw [hlog, List.take_append_drop]
    rw [hsplit]
    exact (crashContents_append v0 _ _ _).mpr ⟨f.durable, hd, ⟨cuts, rfl⟩⟩
  · simp [File.reopen]

end Commonware.Runtime


namespace Commonware.Runtime

variable {m : Nat} {v0 : Bytes} {later : List Mutation} {f f' : File} {req : Request}
  {mark : Nat} {inflight : List Request} {i : Nat}

/-! ## Data steps -/

/--
Every data step of an object with a version keeps the mutation counter from falling and the
number of completed mutations from falling.
-/
theorem File.DataStep.base_le (hs : File.DataStep req mark inflight i f f')
    (hv : f.version ≠ none) : f.base ≤ f'.base ∧ f.count ≤ f'.count := by
  cases hs with
  | same hd hl hb => simp [File.count, hl, hb]
  | append ms h hr =>
    subst h
    simp [File.count]
  | settle h hr =>
    subst h
    simp only [File.settle, File.count, List.length_drop]
    omega
  | reopen cuts h hi hv' =>
    subst h
    simp [File.reopen, File.count]
  | fresh hv' hd hl hb => exact absurd hv' hv

/-- Once everything below the mark is durable, every data step keeps it so. -/
theorem File.After.step (h : f.After m v0 later) (hs : File.DataStep req mark inflight i f f')
    (hv : f.version ≠ none) : ∃ more, f'.After m v0 (later ++ more) := by
  cases hs with
  | same hd hl hb => exact ⟨[], by rw [List.append_nil]; exact h.congr hd hl hb⟩
  | append ms h' hr => exact ⟨ms, h' ▸ h.append ms⟩
  | settle h' hr => exact ⟨[], by rw [List.append_nil]; exact h' ▸ h.settle _⟩
  | reopen cuts h' hi hv' => exact ⟨[], by rw [List.append_nil]; exact h' ▸ h.reopen cuts⟩
  | fresh hv' hd hl hb => exact absurd hv' hv

/--
While the mark is in the log and a request on the object is in flight next to the completing
one, every data step keeps the mark in the log or folds past it. No open can resolve the log.
-/
theorem File.Before.step (h : f.Before m v0 later)
    (hs : File.DataStep req mark inflight i f f') (hv : f.version ≠ none)
    (hin : ∃ r ∈ inflight, r.blob? = some i) :
    ∃ more, f'.Before m v0 (later ++ more) ∨ f'.After m v0 (later ++ more) := by
  cases hs with
  | same hd hl hb => exact ⟨[], by rw [List.append_nil]; exact .inl (h.congr hd hl hb)⟩
  | append ms h' hr => exact ⟨ms, .inl (h' ▸ h.append ms)⟩
  | settle h' hr => exact ⟨[], by rw [List.append_nil]; exact h' ▸ h.settle _⟩
  | reopen cuts h' hi hv' =>
    obtain ⟨r, hr, hb⟩ := hin
    exact absurd hb (hi r hr)
  | fresh hv' hd hl hb => exact absurd hv' hv

end Commonware.Runtime

