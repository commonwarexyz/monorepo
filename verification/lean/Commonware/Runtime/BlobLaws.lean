import Commonware.Runtime.Complete
import Commonware.Runtime.FailedWriteLaws

/-!
# Laws of blob requests

Each law reads one completion of `Disk.complete` back into what a user of `Blob` observes.

```text
 request  fate = none, in range                fate = some c
 read     the visible range, disk unchanged     Err, disk unchanged
 write    log += write                          log += any landed byte subset (torn)
 resize   log += resize                         visible size between old and target
 sync     log below the issue mark -> durable   Err, disk unchanged
 close    lease released, handle still served   same
 reboot   every handle of the old run is invalid
```
-/

namespace Commonware.Runtime

/-! ## Disk helpers -/

/-- A handle of this run names a file object whose lease is not absent. -/
theorem Disk.handle?_some {d : Disk} {id : Nat} {f : File} (h : d.handle? id = some f) :
    d.files[id]? = some f ∧ f.lease ≠ .absent := by
  unfold Disk.handle? at h
  split at h
  · rename_i g hg
    split at h
    · simp at h
    · rename_i hl
      cases h
      exact ⟨hg, hl⟩
  · simp at h

/-- Replacing a known file object makes it the file at that index. -/
theorem Disk.files_setFile_self {d : Disk} {id : Nat} {f g : File} (h : d.files[id]? = some g) :
    (d.setFile id f).files[id]? = some f := by
  have hlt : id < d.files.length := (List.getElem?_eq_some_iff.mp h).1
  simp [Disk.setFile, hlt]

/-- Replacing a file object leaves every other index alone. -/
theorem Disk.files_setFile_of_ne {d : Disk} {id j : Nat} {f : File} (h : j ≠ id) :
    (d.setFile id f).files[j]? = d.files[j]? := by
  simp [Disk.setFile, Ne.symm h]

/-- Logging mutations on a known file appends them to its log. -/
theorem Disk.files_logMuts_self {d : Disk} {id : Nat} {f : File} {ms : List Mutation}
    (h : d.files[id]? = some f) :
    (d.logMuts id ms).files[id]? = some { f with log := f.log ++ ms } := by
  unfold Disk.logMuts
  rw [h]
  exact Disk.files_setFile_self h

/-- Logging mutations on one file leaves every other index alone. -/
theorem Disk.files_logMuts_of_ne {d : Disk} {id j : Nat} {ms : List Mutation} (h : j ≠ id) :
    (d.logMuts id ms).files[j]? = d.files[j]? := by
  unfold Disk.logMuts
  split
  · exact Disk.files_setFile_of_ne h
  · rfl

/-- Replacing a file object keeps the partitions. -/
@[simp] theorem Disk.parts_setFile (d : Disk) (id : Nat) (f : File) :
    (d.setFile id f).parts = d.parts := rfl

/-- Logging mutations keeps the partitions. -/
@[simp] theorem Disk.parts_logMuts (d : Disk) (id : Nat) (ms : List Mutation) :
    (d.logMuts id ms).parts = d.parts := by
  unfold Disk.logMuts
  split <;> rfl

/-! ## Private helpers -/

/--
A read with no mutation of its blob in flight sees the visible bytes and consumes no answer.
Premise: `Request.mutationOn` gives no mutation of the blob for any request in flight.
-/
theorem readView_of_quiet {f : File} {id : Nat} {inflight : List Request}
    {choice : Nat → Nat} (hq : inflight.filterMap (Request.mutationOn id) = []) :
    readView f id inflight choice = (f.visible, 0) := by
  simp [readView, hq]

private theorem permute_perm {α : Type} (code : Nat) (l : List α) : (permute code l).Perm l := by
  induction l generalizing code with
  | nil => exact List.Perm.refl _
  | cons a rest ih =>
    have hl := (ih (code / (rest.length + 1))).length_eq
    have hi : code % (rest.length + 1) ≤ (permute (code / (rest.length + 1)) rest).length := by
      have := Nat.mod_lt code (show rest.length + 1 > 0 by omega)
      omega
    exact (List.perm_insertIdx a _ hi).trans ((ih _).cons a)

/-- What a read observes is the visible bytes after some cut of some order of the in-flight
mutations of the blob. -/
private theorem readView_crash (f : File) (id : Nat) (inflight : List Request)
    (choice : Nat → Nat) :
    ∃ cuts ms, ms.Perm (inflight.filterMap (Request.mutationOn id)) ∧
      (readView f id inflight choice).1 = crashLog cuts f.visible ms := by
  unfold readView
  dsimp only
  split
  · rename_i h
    refine ⟨fun _ => Cut.all, [], ?_, rfl⟩
    rw [List.isEmpty_iff.mp h]
  · exact ⟨_, _, permute_perm _ _, rfl⟩

private theorem visible_append (f : File) (ms : List Mutation) :
    ({ f with log := f.log ++ ms } : File).visible = applyLog f.visible ms := by
  simp [File.visible, applyLog, List.foldl_append]

private theorem handle?_logMuts {d : Disk} {id : Nat} {f : File} {ms : List Mutation}
    (hf : d.handle? id = some f) :
    (d.logMuts id ms).handle? id = some { f with log := f.log ++ ms } := by
  have ⟨hg, hl⟩ := Disk.handle?_some hf
  simp [Disk.handle?, Disk.files_logMuts_self hg, hl]

/-! ## Read -/

/-- A read never changes the disk, whatever its fate, the requests in flight and the answers. -/
theorem complete_read_disk (d : Disk) (id off len mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) :
    (d.complete (.read id off len) mark fate inflight choice).2.1 = d := by
  simp only [Disk.complete, Disk.completeRead]
  repeat' split
  all_goals rfl

/-- The data of an Ok read with an empty or in-range request is the requested range of `view`. -/
private theorem read_ok_data {d d' : Disk} {id off len mark used : Nat} {f : File}
    {inflight : List Request} {choice : Nat → Nat} {data : Bytes}
    (hf : d.handle? id = some f)
    (h : d.complete (.read id off len) mark none inflight choice = (.bytes (.Ok data), d', used)) :
    data = (readView f id inflight choice).1.extract off (off + len) ∧ d' = d ∧
      (off + len ≤ (readView f id inflight choice).1.size ∨ len = 0) := by
  simp only [Disk.complete, Disk.completeRead, hf] at h
  split at h
  · simp at h
  · generalize readView f id inflight choice = p at h ⊢
    obtain ⟨view, u⟩ := p
    dsimp only at h ⊢
    split at h
    · simp only [Prod.mk.injEq, Reply.bytes.injEq, core.result.Result.Ok.injEq] at h
      exact ⟨h.1.symm, h.2.1.symm, Or.inl (by assumption)⟩
    · split at h
      · subst len
        have h' : data = #[] ∧ d' = d := by
          repeat' split at h
          all_goals first
            | (simp only [Prod.mk.injEq, Reply.bytes.injEq, core.result.Result.Ok.injEq] at h
               exact ⟨h.1.symm, h.2.1.symm⟩)
            | simp at h
        refine ⟨?_, h'.2, Or.inr rfl⟩
        rw [h'.1]
        exact (Array.extract_eq_empty_of_le (by omega)).symm
      · split at h <;> simp at h

/--
With no mutation of the blob in flight, an Ok read returns the visible range and changes
nothing. The range is in bounds, or empty.
-/
theorem complete_read_ok {d d' : Disk} {id off len mark used : Nat} {f : File}
    {inflight : List Request} {choice : Nat → Nat} {data : Bytes}
    (hf : d.handle? id = some f) (hq : inflight.filterMap (Request.mutationOn id) = [])
    (h : d.complete (.read id off len) mark none inflight choice = (.bytes (.Ok data), d', used)) :
    data = f.visible.extract off (off + len) ∧ d' = d ∧
      (off + len ≤ f.visible.size ∨ len = 0) := by
  have := read_ok_data hf h
  rwa [readView_of_quiet hq] at this

/--
An Ok read asked for a length a buffer can have, at an offset whose physical end is a `u64`.
`Blob::read_at_buf`: "A range whose end is not an offset a blob can have may fail with another
error instead."
-/
theorem read_ok_len {d d' : Disk} {id off len mark used : Nat} {fate : Option Nat}
    {inflight : List Request} {choice : Nat → Nat} {data : Bytes}
    (h : d.complete (.read id off len) mark fate inflight choice = (.bytes (.Ok data), d', used)) :
    len ≤ bufMax ∧ off + dataOffset + len ≤ u64Max := by
  simp only [Disk.complete, Disk.completeRead] at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · split at h
      · simp at h
      · omega

/--
An Ok read returns exactly the requested number of bytes, fewer than 2^63, whatever is in
flight. Premise: the completion replied Ok.
-/
theorem read_ok_size {d d' : Disk} {id off len mark used : Nat} {fate : Option Nat}
    {inflight : List Request} {choice : Nat → Nat} {data : Bytes}
    (h : d.complete (.read id off len) mark fate inflight choice = (.bytes (.Ok data), d', used)) :
    data.size = len ∧ data.size < 2 ^ 63 := by
  have hlen := (read_ok_len h).1
  have hsize : data.size = len := by
    cases fate with
    | some c =>
      simp only [Disk.complete, Disk.completeRead] at h
      split at h <;> simp at h
    | none =>
      cases hf : d.handle? id with
      | none => simp [Disk.complete, Disk.completeRead, hf] at h
      | some f =>
        obtain ⟨rfl, -, hin⟩ := read_ok_data hf h
        rw [Array.size_extract]
        omega
  refine ⟨hsize, ?_⟩
  have hb : bufMax < 2 ^ 63 := by decide
  omega

/--
A read whose in-flight requests spare its blob sees exactly the visible bytes: its completion
is the completion with nothing in flight, for either fate and every oracle answer. Premise:
`Request.mutationOn` gives no mutation of the blob for any request in flight.
-/
theorem complete_read_quiet (d : Disk) (id off len mark : Nat) (fate : Option Nat)
    {inflight : List Request} (hq : inflight.filterMap (Request.mutationOn id) = [])
    (choice : Nat → Nat) :
    d.complete (.read id off len) mark fate inflight choice =
      d.complete (.read id off len) mark fate [] choice := by
  simp only [Disk.complete, Disk.completeRead, readView_of_quiet hq,
    readView_of_quiet (inflight := []) rfl]

/--
With mutations of the blob in flight, an Ok read returns a range of a state that some order of
the in-flight mutations, each cut like a crash cuts it, leaves on top of the visible bytes.
-/
theorem complete_read_inflight {d d' : Disk} {id off len mark used : Nat} {f : File}
    {inflight : List Request} {choice : Nat → Nat} {data : Bytes}
    (hf : d.handle? id = some f)
    (h : d.complete (.read id off len) mark none inflight choice = (.bytes (.Ok data), d', used)) :
    ∃ cuts ms, ms.Perm (inflight.filterMap (Request.mutationOn id)) ∧
      data = (crashLog cuts f.visible ms).extract off (off + len) ∧ d' = d := by
  obtain ⟨cuts, ms, hp, hv⟩ := readView_crash f id inflight choice
  obtain ⟨hd, hd', -⟩ := read_ok_data hf h
  exact ⟨cuts, ms, hp, hv ▸ hd, hd'⟩

/--
An empty read past the end at an offset a blob can have succeeds with no bytes, on every
backend. It draws no answer and changes nothing.
-/
theorem empty_read_past_end {d : Disk} {id off mark : Nat} {f : File} {inflight : List Request}
    {choice : Nat → Nat} (hf : d.handle? id = some f) (hs : f.visible.size < off)
    (ho : off + dataOffset ≤ fileMax) (hq : inflight.filterMap (Request.mutationOn id) = []) :
    d.complete (.read id off 0) mark none inflight choice = (.bytes (.Ok #[]), d, 0) := by
  have h1 : ¬(u64Max < off + dataOffset + 0 ∨ bufMax < 0) := by
    unfold u64Max bufMax; unfold fileMax at ho; omega
  have h2 : ¬(off + 0 ≤ f.visible.size) := by omega
  have h3 : ¬fileMax < off + dataOffset := by omega
  simp only [Disk.complete, Disk.completeRead, hf, readView_of_quiet hq, h1, h2, h3, ite_false,
    ite_true]

/--
An empty read whose physical start passes `fileMax` but fits `u64` succeeds with no bytes or
replies `offsetOverflow`, as answer 0 picks. `Blob::read_at_buf`: "A range whose end is not an
offset a blob can have may fail with another error instead." Every backend succeeds there. It
changes nothing. Premises: the handle is open, the start is past the visible bytes, no
mutation of the blob is in flight.
-/
theorem empty_read_far {d : Disk} {id off mark : Nat} {f : File} {inflight : List Request}
    {choice : Nat → Nat} (hf : d.handle? id = some f) (hs : f.visible.size < off)
    (hfar : fileMax < off + dataOffset) (ho : off + dataOffset ≤ u64Max)
    (hq : inflight.filterMap (Request.mutationOn id) = []) :
    d.complete (.read id off 0) mark none inflight choice =
      (.bytes (if choice 0 = 0 then .Ok #[] else .Err .offsetOverflow), d, 1) := by
  have h1 : ¬(u64Max < off + dataOffset + 0 ∨ bufMax < 0) := by omega
  have h2 : ¬(off + 0 ≤ f.visible.size) := by omega
  simp only [Disk.complete, Disk.completeRead, hf, readView_of_quiet hq, h1, h2, hfar, ite_false,
    ite_true]

/-! ## Write -/

/--
A nonempty write in range with no injected failure completes Ok and appends itself to the log
of the blob, pinned when SYNC was requested. A SYNC write needs a linked blob for this.
-/
theorem complete_write_ok {d : Disk} {id off mark : Nat} {bytes : Bytes} {sync : Bool}
    {f : File} {inflight : List Request} {choice : Nat → Nat} (hf : d.handle? id = some f)
    (hn : bytes.size ≠ 0) (hr : off + dataOffset + bytes.size ≤ fileMax)
    (hs : sync = false ∨ f.name ≠ none) :
    d.complete (.write id off bytes sync) mark none inflight choice =
      (.unit (.Ok ()), d.logMuts id [.write off bytes sync], 0) := by
  have h1 : ¬fileMax < off + dataOffset + bytes.size := by omega
  have h2 : (sync && f.name.isNone) = false := by
    rcases hs with rfl | hs
    · rfl
    · cases h : f.name with
      | none => exact absurd h hs
      | some _ => simp
  simp only [Disk.complete, Disk.completeWrite, hf, hn, h1, h2, ite_false, Bool.false_eq_true]

/-- A read of the range of a completed write, with nothing in flight on the blob, returns the
written bytes. -/
theorem write_then_read {d d1 : Disk} {id off mark mark' u : Nat} {bytes : Bytes} {sync : Bool}
    {f : File} {inflight inflight' : List Request} {choice choice' : Nat → Nat}
    {r : Reply} (hf : d.handle? id = some f) (hn : bytes.size ≠ 0)
    (hr : off + dataOffset + bytes.size ≤ fileMax) (hs : sync = false ∨ f.name ≠ none)
    (hw : d.complete (.write id off bytes sync) mark none inflight choice = (r, d1, u))
    (hq : inflight'.filterMap (Request.mutationOn id) = []) :
    d1.complete (.read id off bytes.size) mark' none inflight' choice' =
      (.bytes (.Ok bytes), d1, 0) := by
  rw [complete_write_ok hf hn hr hs] at hw
  simp only [Prod.mk.injEq] at hw
  obtain ⟨-, rfl, -⟩ := hw
  have hv : ({ f with log := f.log ++ [.write off bytes sync] } : File).visible =
      applyWrite f.visible off bytes := by
    rw [visible_append]; rfl
  have h1 : ¬(u64Max < off + dataOffset + bytes.size ∨ bufMax < bytes.size) := by
    unfold u64Max bufMax; unfold fileMax at hr; omega
  have h2 : off + bytes.size ≤ (applyWrite f.visible off bytes).size := by
    rw [size_applyWrite]; unfold writeEnd; simp only [hn, ite_false]; omega
  simp only [Disk.complete, Disk.completeRead, handle?_logMuts hf, readView_of_quiet hq, hv, h1,
    h2, ite_false, ite_true, extract_applyWrite]

/--
A nonempty write in range that fails replies the injected error and leaves a torn write in the
log: any subset of its bytes, unsynced even when SYNC was requested. Answers 0 and 1 pick the
subset and the tail. This holds on a removed blob too. Contract of `Storage::remove`:
"[`Blob::write_at`] without [`WriteOptions::SYNC`] [...] act[s] on the removed blob as [it
does] on a stored one", and a SYNC write that returns `BlobMissing` left all of its bytes
visible. Pure: no outcomes.
-/
theorem failed_write_logs {d : Disk} {id off mark c : Nat} {bytes : Bytes} {sync : Bool}
    {f : File} {inflight : List Request} {choice : Nat → Nat} (hf : d.handle? id = some f)
    (hn : bytes.size ≠ 0) (hr : off + dataOffset + bytes.size ≤ fileMax) :
    d.complete (.write id off bytes sync) mark (some c) inflight choice =
      (.unit (.Err (.injected c)),
        d.logMuts id (failedWrite f.visible off bytes (choice 0) (choice 1)), 2) := by
  have h1 : ¬fileMax < off + dataOffset + bytes.size := by omega
  simp only [Disk.complete, Disk.completeWrite, hf, hn, h1, ite_false]

/-! ## Resize -/

/-- A resize in range with no injected failure completes Ok and appends itself to the log. -/
theorem complete_resize_ok {d : Disk} {id len mark : Nat} {f : File} {inflight : List Request}
    {choice : Nat → Nat} (hf : d.handle? id = some f) (hr : len + dataOffset ≤ fileMax) :
    d.complete (.resize id len) mark none inflight choice =
      (.unit (.Ok ()), d.logMuts id [.resize len], 0) := by
  have h1 : ¬fileMax < len + dataOffset := by omega
  simp only [Disk.complete, Disk.completeResize, hf, h1, ite_false]

/--
A failed resize replies the injected error. The blob keeps its durable bytes and its visible
length stays between the old length and the target, on a linked and on a removed blob. No
other blob changes. Contract of `Storage::remove`: "[`Blob::resize`] act[s] on the removed
blob as [it does] on a stored one". Pure: no outcomes.
-/
theorem failed_resize_between {d d' : Disk} {id len mark c u : Nat} {f : File}
    {inflight : List Request} {choice : Nat → Nat} {r : Reply} (hf : d.handle? id = some f)
    (h : d.complete (.resize id len) mark (some c) inflight choice = (r, d', u)) :
    r = .unit (.Err (.injected c)) ∧
      (∃ g, d'.files[id]? = some g ∧ g.durable = f.durable ∧
        min f.visible.size len ≤ g.visible.size ∧ g.visible.size ≤ max f.visible.size len) ∧
      ∀ j, j ≠ id → d'.files[j]? = d.files[j]? := by
  have hg := (Disk.handle?_some hf).1
  simp only [Disk.complete, Disk.completeResize, hf, Prod.mk.injEq] at h
  obtain ⟨rfl, rfl, -⟩ := h
  refine ⟨rfl, ?_⟩
  split
  · refine ⟨⟨_, Disk.files_logMuts_self hg, rfl, ?_⟩,
      fun j hj => Disk.files_logMuts_of_ne hj⟩
    rw [visible_append]
    simp only [applyLog, List.foldl_cons, List.foldl_nil, Mutation.apply, size_applyResize]
    have := Nat.mod_lt (choice 0)
      (show max f.visible.size len - min f.visible.size len + 1 > 0 by omega)
    omega
  · exact ⟨⟨f, hg, rfl, by omega, by omega⟩, fun _ _ => rfl⟩

/-! ## Sync -/

private theorem settle_zero (f : File) : f.settle 0 = f := by
  cases f
  simp [File.settle, applyLog]

private theorem setFile_self {d : Disk} {id : Nat} {f : File} (h : d.files[id]? = some f) :
    d.setFile id f = d := by
  cases d with
  | mk files parts =>
    simp only [Disk.setFile, Disk.mk.injEq, and_true]
    apply List.ext_getElem?
    intro j
    rw [List.getElem?_set]
    split
    · rename_i hj
      subst hj
      simp only at h
      have hlt : id < files.length := (List.getElem?_eq_some_iff.mp h).1
      simp only [hlt, ite_true, h]
    · rfl

private theorem setFile_logMuts {d : Disk} {id : Nat} {f g : File} {ms : List Mutation}
    (h : d.files[id]? = some f) : (d.logMuts id ms).setFile id g = d.setFile id g := by
  simp [Disk.logMuts, h, Disk.setFile, List.set_set]

/--
A sync with no injected failure on a linked blob completes Ok and makes the mutations below its
issue mark durable. Later mutations stay in the log.
-/
theorem complete_sync_mark {d : Disk} {id mark : Nat} {f : File} {inflight : List Request}
    {choice : Nat → Nat} (hf : d.handle? id = some f) (hn : f.name ≠ none) :
    d.complete (.sync id) mark none inflight choice =
      (.unit (.Ok ()), d.setFile id (f.settle (mark - f.base)), 0) := by
  have h1 : f.name.isNone = false := by
    cases h : f.name with
    | none => exact absurd h hn
    | some _ => rfl
  simp only [Disk.complete, Disk.completeSync, hf, h1, Bool.false_eq_true, ite_false]

/-- The issue mark of a sync on a known blob: the number of its next mutation. -/
private theorem mark_sync {d : Disk} {id : Nat} {f : File} (h : d.files[id]? = some f) :
    d.mark (.sync id) = f.base + f.log.length := by
  simp [Disk.mark, h]

/--
A sync issued and completed with nothing in between, on a linked blob, completes Ok and makes
the whole log durable.
-/
theorem complete_sync_ok {d : Disk} {id : Nat} {f : File} {inflight : List Request}
    {choice : Nat → Nat} (hf : d.handle? id = some f) (hn : f.name ≠ none) :
    d.complete (.sync id) (d.mark (.sync id)) none inflight choice =
      (.unit (.Ok ()),
        d.setFile id { f with durable := f.visible, log := [], base := f.base + f.log.length },
        0) := by
  rw [complete_sync_mark hf hn, mark_sync (Disk.handle?_some hf).1, Nat.add_sub_cancel_left]
  simp [File.settle, File.visible]

/-- A failed sync replies the injected error and changes nothing: the log stays. -/
theorem failed_sync_changes_nothing {d : Disk} {id mark c : Nat} {f : File}
    {inflight : List Request} {choice : Nat → Nat} (hf : d.handle? id = some f) :
    d.complete (.sync id) mark (some c) inflight choice = (.unit (.Err (.injected c)), d, 0) := by
  simp only [Disk.complete, Disk.completeSync, hf]

/--
A sync covers only the mutations that completed before it was issued. A write that completes
between the issue and the completion of the sync stays in the log, unsynced.
-/
theorem sync_covers_only_the_prefix {d d1 : Disk} {id off mark u : Nat} {bytes : Bytes}
    {f : File} {inflight inflight' : List Request} {choice choice' : Nat → Nat} {r : Reply}
    (hf : d.handle? id = some f) (hn : f.name ≠ none) (hb : bytes.size ≠ 0)
    (hr : off + dataOffset + bytes.size ≤ fileMax)
    (hw : d.complete (.write id off bytes false) mark none inflight choice = (r, d1, u)) :
    d1.complete (.sync id) (d.mark (.sync id)) none inflight' choice' =
      (.unit (.Ok ()),
        d.setFile id
          { f with
            durable := f.visible, log := [.write off bytes false], base := f.base + f.log.length },
        0) := by
  have hg := (Disk.handle?_some hf).1
  rw [complete_write_ok hf hb hr (Or.inl rfl)] at hw
  simp only [Prod.mk.injEq] at hw
  obtain ⟨-, rfl, -⟩ := hw
  rw [complete_sync_mark (handle?_logMuts hf) hn, setFile_logMuts hg, mark_sync hg,
    Nat.add_sub_cancel_left]
  simp [File.settle, File.visible]

/--
A sync whose mark a later open of the same run already passed changes nothing. That open made
the covered mutations durable.
-/
theorem sync_after_reopen_is_noop {d : Disk} {id mark : Nat} {f : File}
    {inflight : List Request} {choice : Nat → Nat} (hf : d.handle? id = some f)
    (hm : mark ≤ f.base) : (d.complete (.sync id) mark none inflight choice).2.1 = d := by
  have hg := (Disk.handle?_some hf).1
  have h0 : mark - f.base = 0 := by omega
  simp only [Disk.complete, Disk.completeSync, hf, h0, settle_zero, setFile_self hg]
  repeat' split
  all_goals rfl

/-! ## Close -/

/--
Dropping the last handle releases the lease and changes nothing else. A drop cannot fail, so
the fate does not matter.
-/
theorem complete_close {d : Disk} {id mark : Nat} {fate : Option Nat} {f : File}
    {inflight : List Request} {choice : Nat → Nat} (hg : d.files[id]? = some f)
    (hl : f.lease = .held) :
    d.complete (.close id) mark fate inflight choice =
      (.unit (.Ok ()), d.setFile id { f with lease := .released }, 0) := by
  simp only [Disk.complete, Disk.completeClose, hg, hl, ite_true]

/-- Requests issued through a released handle still complete: the handle stays valid. -/
theorem complete_close_handle {d : Disk} {id : Nat} {f : File} (hg : d.files[id]? = some f) :
    (d.setFile id { f with lease := .released }).handle? id =
      some { f with lease := .released } := by
  simp [Disk.handle?, Disk.files_setFile_self hg]

/-! ## Reboot -/

/-- No handle of the old run is valid in a new run. -/
theorem reboot_invalidates (d : Disk) (id : Nat) : d.reboot.handle? id = none := by
  cases h : d.files[id]? <;> simp [Disk.handle?, Disk.reboot, Disk.mapFiles, h]

/--
In a new run, every blob request through a handle of the old run replies `invalidHandle`,
consumes no answer and changes nothing. A close replies Ok instead: a drop cannot fail.
-/
theorem reboot_blob_request (d : Disk) (req : Request) (id mark : Nat) (fate : Option Nat)
    (inflight : List Request) (choice : Nat → Nat) (hb : req.blob? = some id)
    (hc : ∀ i, req ≠ .close i) :
    ∃ reply, d.reboot.complete req mark fate inflight choice = (reply, d.reboot, 0) ∧
      reply.error? = some .invalidHandle := by
  have hh := reboot_invalidates d id
  cases req with
  | read i o l =>
    simp only [Request.blob?, Option.some.injEq] at hb
    subst hb
    refine ⟨.bytes (.Err .invalidHandle), ?_, rfl⟩
    simp only [Disk.complete, Disk.completeRead, hh]
  | write i o b s =>
    simp only [Request.blob?, Option.some.injEq] at hb
    subst hb
    refine ⟨.unit (.Err .invalidHandle), ?_, rfl⟩
    simp only [Disk.complete, Disk.completeWrite, hh]
  | resize i l =>
    simp only [Request.blob?, Option.some.injEq] at hb
    subst hb
    refine ⟨.unit (.Err .invalidHandle), ?_, rfl⟩
    simp only [Disk.complete, Disk.completeResize, hh]
  | sync i =>
    simp only [Request.blob?, Option.some.injEq] at hb
    subst hb
    refine ⟨.unit (.Err .invalidHandle), ?_, rfl⟩
    simp only [Disk.complete, Disk.completeSync, hh]
  | close i => exact absurd rfl (hc i)
  | «open» => simp [Request.blob?] at hb
  | remove => simp [Request.blob?] at hb
  | scan => simp [Request.blob?] at hb

/-! ## Torn writes -/

/--
After a failed nonempty write in range the blob keeps its durable bytes, and a read sees the
write torn: the subset of its bytes picked by answer 0 landed, the length tail by answer 1.
-/
theorem failed_write_is_torn {d d' : Disk} {id off mark c u : Nat} {bytes : Bytes}
    {sync : Bool} {f : File} {inflight : List Request} {choice : Nat → Nat} {r : Reply}
    (hf : d.handle? id = some f) (hn : bytes.size ≠ 0)
    (hr : off + dataOffset + bytes.size ≤ fileMax)
    (h : d.complete (.write id off bytes sync) mark (some c) inflight choice = (r, d', u)) :
    ∃ g, d'.files[id]? = some g ∧ g.durable = f.durable ∧
      g.visible = writeMasked f.visible off bytes (choice 0).testBit (choice 1) := by
  rw [failed_write_logs hf hn hr] at h
  simp only [Prod.mk.injEq] at h
  obtain ⟨-, rfl, -⟩ := h
  refine ⟨_, Disk.files_logMuts_self (Disk.handle?_some hf).1, rfl, ?_⟩
  rw [visible_append, applyLog_failedWrite]

end Commonware.Runtime
