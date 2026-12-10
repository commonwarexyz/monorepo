import Commonware.Runtime.BlobSteps

/-!
# Two scenarios of pending writes

```text
 dropped_write_lands_after_sync

   poll (write off bytes)    the write is issued and pending. The rest of the future is dropped
   sync                      returns Ok. It does not cover the pending write
   read                      old bytes
                             <- the write completes here, picked by the oracle
   read                      new bytes

 joined_writes_either_order

   join (write off x) (write off y), then read:   y  when the write of x completed first
                                                  x  when the write of y completed first
```

Both theorems hold for every starting world in which the handle is valid, nothing is pending
and no ticket from the next one on has a stored reply. They are existential in the oracle from
the current position: the answers before it are kept. The `_of_answers` and `_of_quiet` forms
name the oracle.
-/

namespace Commonware.Runtime

open Commonware

/-- Close a side goal about ticket numbers or oracle positions. -/
local macro "ticket_arith" : tactic =>
  `(tactic| first | omega | (dsimp only; omega) | (simp; omega) | simp)

/-- Poll a write once and drop the rest of it, sync, then read the written range twice. -/
def droppedWrite (b : Blob) (off : Nat) (bytes : Bytes) :
    M (Option (Res Unit) × Res Unit × Res Bytes × Res Bytes) := do
  let polled ← Future.poll (b.write_at off bytes false)
  let synced ← b.sync
  let first ← b.read_at off bytes.size
  let second ← b.read_at off bytes.size
  pure (polled.1, synced, first, second)

/--
`droppedWrite` on an oracle that answers 0 except for answer number 11 from the current
position, which is 1. That answer completes the dropped write at the issue of the second read.

The poll returns `none`, the sync returns Ok, the first read returns the old bytes and the
second read the written bytes. At the end nothing is pending, and the write is in the log
behind the synced contents: the sync that returned before it did not cover it.
-/
theorem dropped_write_lands_after_sync_of_answers (b : Blob) (off : Nat) (bytes : Bytes)
    (w : World) (f : File) (hf : w.disk.handle? b.id = some f) (hn : f.name ≠ none)
    (hpend : w.pending = []) (hfresh : ∀ t, w.next ≤ t → w.reply? t = none)
    (hb : bytes.size ≠ 0) (hr : off + dataOffset + bytes.size ≤ fileMax)
    (hold : off + bytes.size ≤ f.visible.size)
    (hans : ∀ j, w.tape (w.pos + j) = if j = 11 then 1 else 0) :
    ∃ w', (droppedWrite b off bytes).result w =
        .ok (none, .Ok (), .Ok (f.visible.extract off (off + bytes.size)), .Ok bytes) w' ∧
      w'.pending = [] ∧
      w'.disk.files[b.id]? = some { f with
        durable := f.visible, log := [.write off bytes false],
        base := f.base + f.log.length } := by
  -- The oracle answers and the fresh tickets.
  have ht : ∀ p, w.pos ≤ p → p ≠ w.pos + 11 → w.tape p = 0 := by
    intro p hp hne
    have := hans (p - w.pos)
    rw [show w.pos + (p - w.pos) = p by omega] at this
    rw [this]
    split
    · omega
    · rfl
  have ht10 : w.tape (w.pos + 11) = 1 := by simpa using hans 11
  have hfr : ∀ t, w.next ≤ t → (w.done.find? fun x => x.1 == t) = none := by
    intro t ht'
    have := hfresh t ht'
    simpa [World.reply?] using this
  have h0 : w.At w.disk [] w.done w.next w.tape w.pos := by
    have := World.At.refl w
    rwa [hpend] at this
  -- The disks: after the sync, and after the write completed.
  have hf1 := handle?_setFile_synced hf
  have hw := complete_write_ok (mark := w.disk.mark (.write b.id off bytes false))
    (inflight := []) (choice := fun _ => 0) hf1 hb hr (Or.inl rfl)
  -- The poll: the write is issued, the poll finds no reply.
  obtain ⟨w1, hx1, h1⟩ := h0.issue_idle (.write b.id off bytes false)
  obtain ⟨hd1, h1'⟩ := h1.draw
  obtain ⟨w2, hx2, h2⟩ := h1'.poll_behind w.next (ht _ (by omega) (by omega))
  rw [hfr _ (Nat.le_refl _), Option.map_none] at hx2
  -- The sync: issued behind the write, completes Ok with the write still pending.
  obtain ⟨w3, hx3, h3⟩ := h2.issue_behind (.sync b.id) (ht _ (by omega) (by omega))
  obtain ⟨w4, hx4, h4⟩ := h3.wait_behind (reply := .unit (.Ok ())) (used := 0)
    (by ticket_arith) (ht _ (by omega) (by omega)) (ht _ (by omega) (by omega)) rfl
    (hfr _ (by ticket_arith)) (fun _ _ => complete_sync_ok hf hn)
  -- The first read: the write is in flight and no byte of it is visible.
  obtain ⟨w5, hx5, h5⟩ := h4.issue_behind (.read b.id off bytes.size)
    (ht _ (by omega) (by omega))
  obtain ⟨w6, hx6, h6⟩ := h5.wait_behind
    (reply := .bytes (.Ok (f.visible.extract off (off + bytes.size)))) (used := 3)
    (by ticket_arith) (ht _ (by omega) (by omega)) (ht _ (by omega) (by omega)) rfl
    (find?_snoc_ne (hfr _ (by ticket_arith)) (by ticket_arith))
    (fun choice hch => read_unseen_inflight_write
      (f := { f with durable := f.visible, log := [], base := f.base + f.log.length })
      hf1 hold hr hb hr
      (by rw [hch 1]; exact ht _ (by omega) (by omega))
      (by rw [hch 2]; exact ht _ (by omega) (by omega)))
  -- The second read: the oracle completes the write at the issue, the read sees it.
  obtain ⟨w7, hx7, h7⟩ := h6.issue_completing (reply := .unit (.Ok ())) (used := 0)
    (.read b.id off bytes.size)
    (by rw [show w.pos + 1 + 1 + 1 + (2 + 0) + 1 + (2 + 3) = w.pos + 11 by omega]; exact ht10)
    (ht _ (by omega) (by omega)) (fun _ _ => complete_write_ok hf1 hb hr (Or.inl rfl))
  obtain ⟨w8, hx8, h8⟩ := h7.wait_alone (reply := .bytes (.Ok bytes)) (used := 0)
    (ht _ (by omega) (by omega))
    (find?_snoc_ne (find?_snoc_ne (find?_snoc_ne (hfr _ (by ticket_arith))
      (by ticket_arith)) (by ticket_arith)) (by ticket_arith))
    (fun _ _ => write_then_read hf1 hb hr (Or.inl rfl) hw rfl)
  -- The run.
  have hwp : wp (droppedWrite b off bytes)
      { ok := fun x w' =>
          x = (none, .Ok (), .Ok (f.visible.extract off (off + bytes.size)), .Ok bytes) ∧
            w' = w8 } w := by
    unfold droppedWrite
    rw [wp_bind, wp_poll_write_at_pending hx1 (hd1.trans (ht _ (by omega)
      (by omega))) hx2, Post.bind_ok,
      wp_bind, wp_sync_of_exec hx3 hx4 (by simp), Post.bind_ok,
      wp_bind, wp_read_at_of_exec hx5 hx6 (by simp), Post.bind_ok,
      wp_bind, wp_read_at_of_exec hx7 hx8 (by simp), Post.bind_ok, wp_pure]
    exact ⟨rfl, rfl⟩
  obtain ⟨x, w', hres, hx, hw'⟩ := exists_result_of_wp hwp
  subst hx hw'
  refine ⟨w', hres, h8.pending, ?_⟩
  rw [h8.disk, Disk.files_logMuts_self (Disk.files_setFile_self (Disk.handle?_some hf).1)]
  rfl

/-- Two tasks write the same range at the same time, then the range is read. -/
def joinedWrites (b : Blob) (off : Nat) (x y : Bytes) :
    M ((Res Unit × Res Unit) × Res Bytes) := do
  let both ← M.join (b.write_at off x false) (b.write_at off y false)
  let data ← b.read_at off x.size
  pure (both, data)

/--
`joinedWrites` on an oracle that answers 0. The scheduler runs the left write to its end
first, so the write of `x` completes before the write of `y` is issued, and the read returns
`y`. The log of the blob ends with the write of `x`, then the write of `y`.
-/
theorem joined_writes_right_last_of_quiet (b : Blob) (off : Nat) (x y : Bytes) (w : World)
    (f : File) (hf : w.disk.handle? b.id = some f) (hpend : w.pending = [])
    (hfresh : ∀ t, w.next ≤ t → w.reply? t = none) (hxy : x.size = y.size)
    (hx0 : x.size ≠ 0) (hr : off + dataOffset + x.size ≤ fileMax) (hq : w.Quiet) :
    ∃ w', (joinedWrites b off x y).result w = .ok ((.Ok (), .Ok ()), .Ok y) w' ∧
      w'.pending = [] ∧
      w'.disk.files[b.id]? = some { f with
        log := f.log ++ [.write off x false] ++ [.write off y false] } := by
  have ht : ∀ p, w.pos ≤ p → w.tape p = 0 := by
    intro p hp
    have := hq (p - w.pos)
    rwa [show w.pos + (p - w.pos) = p by omega] at this
  have hfr : ∀ t, w.next ≤ t → (w.done.find? fun x => x.1 == t) = none := by
    intro t ht'
    have := hfresh t ht'
    simpa [World.reply?] using this
  have h0 : w.At w.disk [] w.done w.next w.tape w.pos := by
    have := World.At.refl w
    rwa [hpend] at this
  have hy0 : y.size ≠ 0 := hxy ▸ hx0
  have hry : off + dataOffset + y.size ≤ fileMax := hxy ▸ hr
  -- The disk after the write of `x`, and the completion of the write of `y` on it.
  have hfx := handle?_logMuts_of_handle (ms := [.write off x false]) hf
  have hwy := complete_write_ok (mark := 0) (inflight := []) (choice := fun _ => 0) hfx hy0 hry
    (Or.inl rfl)
  -- Left first: the write of `x` is issued and completes.
  obtain ⟨hd0, h0'⟩ := h0.draw
  obtain ⟨w1, hx1, h1⟩ := h0'.issue_idle (.write b.id off x false)
  obtain ⟨hd1, h1'⟩ := h1.draw
  obtain ⟨w2, hx2, h2⟩ := h1'.wait_alone (reply := .unit (.Ok ())) (used := 0)
    (ht _ (by omega)) (hfr _ (by ticket_arith))
    (fun _ _ => complete_write_ok hf hx0 hr (Or.inl rfl))
  -- Then the right side runs alone: the write of `y` is issued and completes.
  obtain ⟨w3, hx3, h3⟩ := h2.issue_idle (.write b.id off y false)
  obtain ⟨w4, hx4, h4⟩ := h3.wait_alone (reply := .unit (.Ok ())) (used := 0)
    (ht _ (by omega)) (find?_snoc_ne (hfr _ (by ticket_arith)) (by ticket_arith))
    (fun _ _ => complete_write_ok hfx hy0 hry (Or.inl rfl))
  -- The read sees the write of `y` on top.
  obtain ⟨w5, hx5, h5⟩ := h4.issue_idle (.read b.id off x.size)
  obtain ⟨w6, hx6, h6⟩ := h5.wait_alone (reply := .bytes (.Ok y)) (used := 0)
    (ht _ (by omega))
    (find?_snoc_ne (find?_snoc_ne (hfr _ (by ticket_arith)) (by ticket_arith))
      (by ticket_arith))
    (fun _ _ => by
      rw [hxy]
      exact write_then_read hfx hy0 hry (Or.inl rfl) hwy rfl)
  have hwp : wp (joinedWrites b off x y)
      { ok := fun r w' => r = ((.Ok (), .Ok ()), .Ok y) ∧ w' = w6 } w := by
    unfold joinedWrites
    rw [wp_bind, wp_join]
    show wp (M.both _ _ (M.lift (.op (.issue (.write b.id off x false)) .ret) >>= awaitUnit)
      (M.lift (.op (.issue (.write b.id off y false)) .ret) >>= awaitUnit)) _ w
    rw [wp_both_op_op (e := .issue _) (he := fun h => h) (e' := .issue _) (he' := fun h => h),
      hd0, ht _ (Nat.le_refl _)]
    simp only [Nat.zero_mod, ↓reduceIte, hx1]
    rw [awaitUnit_eq_wait_bind w.next, M.wait_eq,
      wp_both_op_op (e := .wait _) (he := fun h => h) (e' := .issue _) (he' := fun h => h), hd1,
      ht _ (by omega)]
    simp only [Nat.zero_mod, ↓reduceIte, hx2]
    rw [unitReply_unit (by simp), wp_both_pure_left]
    simp only [Bool.false_eq_true, ↓reduceIte]
    change wp (M.noWeak (b.write_at off y false)) _ w2
    rw [M.noWeak_of_weakFree (within_write_at (A := fun e => ¬ e.IsAccess) b off y false
      (fun h => h) fun _ h => h), wp_write_at_of_exec hx3 hx4 (by simp)]
    simp only [Post.withOk_ok, Post.bind_ok]
    rw [wp_bind, wp_read_at_of_exec hx5 hx6 (by simp), Post.bind_ok, wp_pure]
    exact ⟨rfl, rfl⟩
  obtain ⟨r, w', hres, hr', hw'⟩ := exists_result_of_wp hwp
  subst hr' hw'
  refine ⟨w', hres, h6.pending, ?_⟩
  rw [h6.disk,
    Disk.files_logMuts_self (Disk.files_logMuts_self (Disk.handle?_some hf).1)]

/--
`joinedWrites` on an oracle that answers 1, 1 and then 0. The scheduler picks the right side
twice, so the write of `y` is issued and completes first. Then the left side runs alone, the
write of `x` completes last, and the read returns `x`. The log of the blob ends with the
write of `y`, then the write of `x`.
-/
theorem joined_writes_left_last_of_answers (b : Blob) (off : Nat) (x y : Bytes) (w : World)
    (f : File) (hf : w.disk.handle? b.id = some f) (hpend : w.pending = [])
    (hfresh : ∀ t, w.next ≤ t → w.reply? t = none) (hxy : x.size = y.size)
    (hx0 : x.size ≠ 0) (hr : off + dataOffset + x.size ≤ fileMax)
    (hans : ∀ j, w.tape (w.pos + j) = if j < 2 then 1 else 0) :
    ∃ w', (joinedWrites b off x y).result w = .ok ((.Ok (), .Ok ()), .Ok x) w' ∧
      w'.pending = [] ∧
      w'.disk.files[b.id]? = some { f with
        log := f.log ++ [.write off y false] ++ [.write off x false] } := by
  have ht : ∀ p, w.pos + 2 ≤ p → w.tape p = 0 := by
    intro p hp
    have := hans (p - w.pos)
    rw [show w.pos + (p - w.pos) = p by omega] at this
    rw [this]
    split
    · omega
    · rfl
  have ht0 : w.tape w.pos = 1 := by simpa using hans 0
  have ht1 : w.tape (w.pos + 1) = 1 := by simpa using hans 1
  have hfr : ∀ t, w.next ≤ t → (w.done.find? fun x => x.1 == t) = none := by
    intro t ht'
    have := hfresh t ht'
    simpa [World.reply?] using this
  have h0 : w.At w.disk [] w.done w.next w.tape w.pos := by
    have := World.At.refl w
    rwa [hpend] at this
  have hy0 : y.size ≠ 0 := hxy ▸ hx0
  have hry : off + dataOffset + y.size ≤ fileMax := hxy ▸ hr
  -- The disk after the write of `y`, and the completion of the write of `x` on it.
  have hfy := handle?_logMuts_of_handle (ms := [.write off y false]) hf
  have hwx := complete_write_ok (mark := 0) (inflight := []) (choice := fun _ => 0) hfy hx0 hr
    (Or.inl rfl)
  -- Right first, twice: the write of `y` is issued and completes.
  obtain ⟨hd0, h0'⟩ := h0.draw
  obtain ⟨w1, hx1, h1⟩ := h0'.issue_idle (.write b.id off y false)
  obtain ⟨hd1, h1'⟩ := h1.draw
  obtain ⟨w2, hx2, h2⟩ := h1'.wait_alone (reply := .unit (.Ok ())) (used := 0)
    (ht _ (by omega)) (hfr _ (by ticket_arith))
    (fun _ _ => complete_write_ok hf hy0 hry (Or.inl rfl))
  -- Then the left side runs alone: the write of `x` is issued and completes.
  obtain ⟨w3, hx3, h3⟩ := h2.issue_idle (.write b.id off x false)
  obtain ⟨w4, hx4, h4⟩ := h3.wait_alone (reply := .unit (.Ok ())) (used := 0)
    (ht _ (by omega)) (find?_snoc_ne (hfr _ (by ticket_arith)) (by ticket_arith))
    (fun _ _ => complete_write_ok hfy hx0 hr (Or.inl rfl))
  -- The read sees the write of `x` on top.
  obtain ⟨w5, hx5, h5⟩ := h4.issue_idle (.read b.id off x.size)
  obtain ⟨w6, hx6, h6⟩ := h5.wait_alone (reply := .bytes (.Ok x)) (used := 0)
    (ht _ (by omega))
    (find?_snoc_ne (find?_snoc_ne (hfr _ (by ticket_arith)) (by ticket_arith))
      (by ticket_arith))
    (fun _ _ => write_then_read hfy hx0 hr (Or.inl rfl) hwx rfl)
  have hwp : wp (joinedWrites b off x y)
      { ok := fun r w' => r = ((.Ok (), .Ok ()), .Ok x) ∧ w' = w6 } w := by
    unfold joinedWrites
    rw [wp_bind, wp_join]
    show wp (M.both _ _ (M.lift (.op (.issue (.write b.id off x false)) .ret) >>= awaitUnit)
      (M.lift (.op (.issue (.write b.id off y false)) .ret) >>= awaitUnit)) _ w
    rw [wp_both_op_op (e := .issue _) (he := fun h => h) (e' := .issue _) (he' := fun h => h),
      hd0, ht0]
    simp only [Nat.one_mod, Nat.one_ne_zero, ↓reduceIte, hx1]
    rw [awaitUnit_eq_wait_bind w.next, M.wait_eq,
      wp_both_op_op (e := .issue _) (he := fun h => h) (e' := .wait _) (he' := fun h => h), hd1,
      ht1]
    simp only [Nat.one_mod, Nat.one_ne_zero, ↓reduceIte, hx2]
    rw [unitReply_unit (by simp), wp_both_op_pure (e := .issue _) (he := fun h => h)]
    simp only [Bool.false_eq_true, ↓reduceIte, hx3]
    rw [wp_both_pure_right _ _ _ _ rfl, wp_bind, wp_erase,
      M.noWeak_of_weakFree (within_awaitUnit (A := fun e => ¬ e.IsAccess) (fun h => h)),
      wp_awaitUnit_of_exec hx4 (by simp), Post.bind_ok, wp_pure]
    simp only [Bool.false_eq_true, ↓reduceIte, Post.withOk_ok, Post.bind_ok]
    rw [wp_bind, wp_read_at_of_exec hx5 hx6 (by simp), Post.bind_ok, wp_pure]
    exact ⟨rfl, rfl⟩
  obtain ⟨r, w', hres, hr', hw'⟩ := exists_result_of_wp hwp
  subst hr' hw'
  refine ⟨w', hres, h6.pending, ?_⟩
  rw [h6.disk,
    Disk.files_logMuts_self (Disk.files_logMuts_self (Disk.handle?_some hf).1)]

/--
A write that was polled once and dropped lands after a later sync returned. For every world
with a valid handle of a linked blob, nothing pending and fresh tickets, and every nonempty
write inside the old contents, there is an oracle from the current position on under which:

- the poll returns `none`: the write is issued and stays pending,
- the sync returns Ok,
- the first read returns the old bytes of the range,
- the second read returns the written bytes: the write completed between the two reads,
- at the end the write is in the log, behind the contents the sync made durable.
-/
theorem dropped_write_lands_after_sync (b : Blob) (off : Nat) (bytes : Bytes) (w : World)
    (f : File) (hf : w.disk.handle? b.id = some f) (hn : f.name ≠ none)
    (hpend : w.pending = []) (hfresh : ∀ t, w.next ≤ t → w.reply? t = none)
    (hb : bytes.size ≠ 0) (hr : off + dataOffset + bytes.size ≤ fileMax)
    (hold : off + bytes.size ≤ f.visible.size) :
    ∃ tape : Nat → Nat, (∀ i, i < w.pos → tape i = w.tape i) ∧
      ∃ w', (droppedWrite b off bytes).result { w with tape := tape } =
          .ok (none, .Ok (), .Ok (f.visible.extract off (off + bytes.size)), .Ok bytes) w' ∧
        w'.pending = [] ∧
        w'.disk.files[b.id]? = some { f with
          durable := f.visible, log := [.write off bytes false],
          base := f.base + f.log.length } := by
  refine ⟨fun i => if i < w.pos then w.tape i else if i - w.pos = 11 then 1 else 0,
    fun i hi => by simp [hi], ?_⟩
  exact dropped_write_lands_after_sync_of_answers b off bytes { w with tape := _ } f hf hn hpend
    hfresh hb hr hold (fun j => by
      have h : ¬w.pos + j < w.pos := by omega
      simp [h])

/--
Two joined writes of the same range complete in either order. For every world with a valid
handle, nothing pending and fresh tickets, and two nonempty writes of equal length in range,
there is an oracle under which the read after the join returns `y` (the write of `x`
completed first) and an oracle under which it returns `x`. Both writes return Ok either way.
The log of the blob records the order.
-/
theorem joined_writes_either_order (b : Blob) (off : Nat) (x y : Bytes) (w : World) (f : File)
    (hf : w.disk.handle? b.id = some f) (hpend : w.pending = [])
    (hfresh : ∀ t, w.next ≤ t → w.reply? t = none) (hxy : x.size = y.size)
    (hx0 : x.size ≠ 0) (hr : off + dataOffset + x.size ≤ fileMax) :
    (∃ tape : Nat → Nat, (∀ i, i < w.pos → tape i = w.tape i) ∧
      ∃ w', (joinedWrites b off x y).result { w with tape := tape } =
          .ok ((.Ok (), .Ok ()), .Ok y) w' ∧
        w'.pending = [] ∧
        w'.disk.files[b.id]? = some { f with
          log := f.log ++ [.write off x false] ++ [.write off y false] }) ∧
    (∃ tape : Nat → Nat, (∀ i, i < w.pos → tape i = w.tape i) ∧
      ∃ w', (joinedWrites b off x y).result { w with tape := tape } =
          .ok ((.Ok (), .Ok ()), .Ok x) w' ∧
        w'.pending = [] ∧
        w'.disk.files[b.id]? = some { f with
          log := f.log ++ [.write off y false] ++ [.write off x false] }) := by
  constructor
  · refine ⟨fun i => if i < w.pos then w.tape i else 0, fun i hi => by simp [hi], ?_⟩
    exact joined_writes_right_last_of_quiet b off x y { w with tape := _ } f hf hpend hfresh hxy
      hx0 hr (fun j => by
        have h : ¬w.pos + j < w.pos := by omega
        simp [h])
  · refine ⟨fun i => if i < w.pos then w.tape i else if i - w.pos < 2 then 1 else 0,
      fun i hi => by simp [hi], ?_⟩
    exact joined_writes_left_last_of_answers b off x y { w with tape := _ } f hf hpend hfresh hxy
      hx0 hr (fun j => by
        have h : ¬w.pos + j < w.pos := by omega
        simp [h])

end Commonware.Runtime
