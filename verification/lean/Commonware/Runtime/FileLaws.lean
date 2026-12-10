import Commonware.Runtime.FailedWriteLaws

/-!
# Laws of file updates

```text
 update     durable              log        visible    name, link
 settle k   + first k entries    drop k     same       same
 reopen     any crash cut        []         = durable  same name, settled
 remove     same                 same       same       target name gone, settled
 ghost      same                 same       same       target name gone, unsettled
```
-/

namespace Commonware.Runtime

/-! ## Settle -/

/-- A sync that covers the whole log makes the visible bytes durable and empties the log. -/
theorem File.settle_all (f : File) :
    f.settle f.log.length =
      { f with durable := f.visible, log := [], base := f.base + f.log.length } := by
  simp [File.settle, File.visible]

/-- A sync never changes what a read observes. -/
@[simp] theorem File.visible_settle (f : File) (k : Nat) : (f.settle k).visible = f.visible := by
  simp only [File.settle, File.visible]
  rw [← applyLog_append, List.take_append_drop]

/-- A sync that covers no mutation changes nothing. -/
@[simp] theorem File.settle_zero (f : File) : f.settle 0 = f := by
  simp [File.settle, applyLog]

/-- A read observes every logged mutation, the newly appended ones last. -/
theorem File.visible_append (f : File) (ms : List Mutation) :
    ({ f with log := f.log ++ ms } : File).visible = applyLog f.visible ms := by
  simp only [File.visible]
  rw [applyLog_append]

/--
A sync covers exactly the mutations logged before its mark. Mutations appended after the mark
stay pending.
-/
theorem File.settle_after_append (f : File) (ms : List Mutation) :
    ({ f with log := f.log ++ ms } : File).settle (f.base + f.log.length - f.base) =
      { f with durable := f.visible, log := ms, base := f.base + f.log.length } := by
  simp [File.settle, File.visible]

/-! ## Reopen -/

@[simp] theorem File.reopen_log (cuts : Nat → Cut) (f : File) : (f.reopen cuts).log = [] := rfl

@[simp] theorem File.reopen_link (cuts : Nat → Cut) (f : File) :
    (f.reopen cuts).link = .settled := rfl

@[simp] theorem File.reopen_lease (cuts : Nat → Cut) (f : File) :
    (f.reopen cuts).lease = .held := rfl

@[simp] theorem File.reopen_name (cuts : Nat → Cut) (f : File) :
    (f.reopen cuts).name = f.name := rfl

@[simp] theorem File.reopen_version (cuts : Nat → Cut) (f : File) :
    (f.reopen cuts).version = f.version := rfl

/-- After a reopen nothing is pending: a read observes exactly the durable bytes. -/
@[simp] theorem File.visible_reopen (cuts : Nat → Cut) (f : File) :
    (f.reopen cuts).visible = (f.reopen cuts).durable := rfl

/-- A reopen leaves the blob in one of the states a crash could leave it in. -/
theorem File.reopen_mem_crashContents (cuts : Nat → Cut) (f : File) :
    crashContents f.durable f.log (f.reopen cuts).durable := ⟨cuts, rfl⟩

/--
A reopen in the same run can tear a successful unsynced write at any byte subset. Bit `i` of
answer 0 keeps byte `i` and answer 1 picks the length.
-/
theorem File.reopen_can_tear (f : File) (choice : Nat → Nat) (off : Nat) (bytes : Bytes)
    (h : f.log = [.write off bytes false]) :
    (f.reopen (choiceCuts choice 0)).durable =
      writeMasked f.durable off bytes (fun i => (choice 0).testBit i) (choice 1) := by
  simp [File.reopen, h, crashLog_cons, Mutation.crash, choiceCuts, Cut.ofNat]

/-- Without SYNC writes in the log, a reopen can discard every unsynced mutation. -/
theorem File.reopen_can_discard (f : File) (h : ∀ m ∈ f.log, m.pinned = false) :
    (f.reopen (fun _ => Cut.none)).durable = f.durable :=
  crashLog_none f.durable f.log h

/-- A reopen can keep every logged mutation. -/
theorem File.reopen_can_keep (f : File) : (f.reopen (fun _ => Cut.all)).durable = f.visible :=
  crashLog_all f.durable f.log

/-- Every reopen keeps every byte of the last write when it was issued with SYNC. -/
theorem File.reopen_keeps_sync_write (cuts : Nat → Cut) (f : File) (log : List Mutation)
    (off : Nat) (bytes : Bytes) (j : Nat) (h : f.log = log ++ [.write off bytes true])
    (hj : j < bytes.size) : (f.reopen cuts).durable[off + j]? = bytes[j]? := by
  simp only [File.reopen, h]
  exact synced_write_survives cuts f.durable log off bytes j hj

/-! ## Remove and ghost

Both change only the directory entry. Open handles keep the object, its bytes and its log.
-/

/-- Every field other than `name` and `link` is the same after a remove. -/
private theorem File.remove_eq (target : BlobName → Bool) (f : File) :
    ∃ n l, f.remove target = { f with name := n, link := l } := by
  unfold File.remove
  split
  · split
    · exact ⟨_, _, rfl⟩
    · exact ⟨f.name, f.link, rfl⟩
  · split
    · exact ⟨_, _, rfl⟩
    · exact ⟨f.name, f.link, rfl⟩
  · exact ⟨f.name, f.link, rfl⟩

/-- Every field other than `name` and `link` is the same after a ghost. -/
private theorem File.ghost_eq (target : BlobName → Bool) (f : File) :
    ∃ n l, f.ghost target = { f with name := n, link := l } := by
  unfold File.ghost
  split
  · split
    · exact ⟨_, _, rfl⟩
    · exact ⟨f.name, f.link, rfl⟩
  · exact ⟨f.name, f.link, rfl⟩

/-- A remove keeps the durable bytes. -/
@[simp] theorem File.remove_durable (target : BlobName → Bool) (f : File) :
    (f.remove target).durable = f.durable := by
  obtain ⟨_, _, h⟩ := File.remove_eq target f; rw [h]

/-- A remove keeps the log. -/
@[simp] theorem File.remove_log (target : BlobName → Bool) (f : File) :
    (f.remove target).log = f.log := by
  obtain ⟨_, _, h⟩ := File.remove_eq target f; rw [h]

/-- Open handles still read the same bytes after a remove. -/
@[simp] theorem File.remove_visible (target : BlobName → Bool) (f : File) :
    (f.remove target).visible = f.visible := by
  simp [File.visible]

/-- A remove keeps the lease. -/
@[simp] theorem File.remove_lease (target : BlobName → Bool) (f : File) :
    (f.remove target).lease = f.lease := by
  obtain ⟨_, _, h⟩ := File.remove_eq target f; rw [h]

/-- A remove keeps the version. -/
@[simp] theorem File.remove_version (target : BlobName → Bool) (f : File) :
    (f.remove target).version = f.version := by
  obtain ⟨_, _, h⟩ := File.remove_eq target f; rw [h]

/-- A remove keeps the mutation count, so pending sync marks stay valid. -/
@[simp] theorem File.remove_base (target : BlobName → Bool) (f : File) :
    (f.remove target).base = f.base := by
  obtain ⟨_, _, h⟩ := File.remove_eq target f; rw [h]

/-- A ghost keeps the durable bytes. -/
@[simp] theorem File.ghost_durable (target : BlobName → Bool) (f : File) :
    (f.ghost target).durable = f.durable := by
  obtain ⟨_, _, h⟩ := File.ghost_eq target f; rw [h]

/-- A ghost keeps the log. -/
@[simp] theorem File.ghost_log (target : BlobName → Bool) (f : File) :
    (f.ghost target).log = f.log := by
  obtain ⟨_, _, h⟩ := File.ghost_eq target f; rw [h]

/-- Open handles still read the same bytes after a ghost. -/
@[simp] theorem File.ghost_visible (target : BlobName → Bool) (f : File) :
    (f.ghost target).visible = f.visible := by
  simp [File.visible]

/-- A ghost keeps the lease. -/
@[simp] theorem File.ghost_lease (target : BlobName → Bool) (f : File) :
    (f.ghost target).lease = f.lease := by
  obtain ⟨_, _, h⟩ := File.ghost_eq target f; rw [h]

/-- A ghost keeps the version. -/
@[simp] theorem File.ghost_version (target : BlobName → Bool) (f : File) :
    (f.ghost target).version = f.version := by
  obtain ⟨_, _, h⟩ := File.ghost_eq target f; rw [h]

/-- A ghost keeps the mutation count, so pending sync marks stay valid. -/
@[simp] theorem File.ghost_base (target : BlobName → Bool) (f : File) :
    (f.ghost target).base = f.base := by
  obtain ⟨_, _, h⟩ := File.ghost_eq target f; rw [h]

/-- After a remove, no object is linked under a removed name in this run. -/
theorem File.name_remove_ne (target : BlobName → Bool) (f : File) (key : BlobName)
    (h : target key = true) : (f.remove target).name ≠ some key := by
  unfold File.remove
  split
  · rename_i n _ hn
    split
    · simp
    · rename_i hn'
      rw [hn]
      intro he
      cases he
      exact hn' h
  · split <;> simp_all
  · simp_all

/-- After a ghost, no object is linked under a removed name in this run. -/
theorem File.name_ghost_ne (target : BlobName → Bool) (f : File) (key : BlobName)
    (h : target key = true) : (f.ghost target).name ≠ some key := by
  unfold File.ghost
  split
  · rename_i n hn
    split
    · simp
    · rename_i hn'
      rw [hn]
      intro he
      cases he
      exact hn' h
  · simp_all

/-- A remove keeps every name it does not select. -/
theorem File.name_remove_of_not_target (target : BlobName → Bool) (f : File) (n : BlobName)
    (hn : f.name = some n) (ht : target n = false) : (f.remove target).name = some n := by
  simp [File.remove, hn, ht]

/-- A ghost keeps every name it does not select. -/
theorem File.name_ghost_of_not_target (target : BlobName → Bool) (f : File) (n : BlobName)
    (hn : f.name = some n) (ht : target n = false) : (f.ghost target).name = some n := by
  simp [File.ghost, hn, ht]

/-- A ghosted name is unsettled: a crash may bring it back or drop it. -/
theorem File.ghost_link (target : BlobName → Bool) (f : File) (n : BlobName)
    (hn : f.name = some n) (ht : target n = true) : (f.ghost target).link = .unsettled n := by
  simp [File.ghost, hn, ht]

/-- A remove that returned Ok unlinks a selected name for good: no crash brings it back. -/
theorem File.remove_link_of_name (target : BlobName → Bool) (f : File) (n : BlobName)
    (hn : f.name = some n) (ht : target n = true) :
    (f.remove target).link = .settled ∧ (f.remove target).name = none := by
  simp [File.remove, hn, ht]

/--
A remove that returned Ok also settles an unlinked object whose entry a crash could restore
under a selected name: no crash brings it back.
-/
theorem File.remove_link_of_unsettled (target : BlobName → Bool) (f : File) (n : BlobName)
    (hn : f.name = none) (hl : f.link = .unsettled n) (ht : target n = true) :
    (f.remove target).link = .settled ∧ (f.remove target).name = none := by
  simp [File.remove, hn, hl, ht]

end Commonware.Runtime
