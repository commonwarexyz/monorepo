import Commonware.Runtime.BlobLaws

/-!
# Errors of blob requests

Every error a blob request can reply, with the exact condition. An error not listed for a
request never comes back from it.

```text
 request  invalidHandle  injected  offsetOverflow  blobInsufficientLength  blobMissing
 read     no handle      fate      range, or far   nonempty, past view     -
 write    no handle      fate      start or range  -                       SYNC, removed
 resize   no handle      fate      range           -                       -
 sync     no handle      fate      -               -                       removed
 close    -              -         -               -                       -
```

"far": past the view and past `fileMax`, empty or not, as one answer picks. "start or
range": an empty write whose start passes `fileMax` (on a removed blob with SYNC as one answer
picks), a nonempty one whose end does.
-/

namespace Commonware.Runtime

/--
A read fails only on an invalid handle, an injected failure, a range that overflows, or a range
past the end of what it observes: a nonempty one replies `blobInsufficientLength`, and one whose
physical end passes `fileMax` may reply `offsetOverflow` instead, an empty one too.
-/
theorem Disk.completeRead_error {d : Disk} {id off len : Nat} {fate : Option Nat}
    {inflight : List Request} {choice : Nat → Nat} {e : Error}
    (h : (d.completeRead id off len fate inflight choice).1.error? = some e) :
    (d.handle? id = none ∧ e = .invalidHandle) ∨
      ∃ f, d.handle? id = some f ∧
        ((∃ c, fate = some c ∧ e = .injected c) ∨
          (fate = none ∧ (u64Max < off + dataOffset + len ∨ bufMax < len) ∧
            e = .offsetOverflow) ∨
          (fate = none ∧ (readView f id inflight choice).1.size < off + len ∧
            ((len ≠ 0 ∧ e = .blobInsufficientLength) ∨
              (e = .offsetOverflow ∧ fileMax < off + dataOffset + len)))) := by
  unfold Disk.completeRead at h
  split at h
  · simp_all [Reply.error?]
  · rename_i f hf
    refine Or.inr ⟨f, hf, ?_⟩
    split at h
    · simp_all [Reply.error?]
    · split at h
      · simp_all [Reply.error?]
      · generalize readView f id inflight choice = p at h ⊢
        obtain ⟨view, u⟩ := p
        dsimp only at h ⊢
        repeat' split at h
        all_goals simp only [Reply.error?, reduceCtorEq, Option.some.injEq] at h
        all_goals subst h
        all_goals first
          | exact Or.inr (Or.inr ⟨rfl, by omega, .inl ⟨by omega, rfl⟩⟩)
          | exact Or.inr (Or.inr ⟨rfl, by omega, .inr ⟨rfl, by omega⟩⟩)

/--
A write fails only on an invalid handle, an injected failure, a start or a nonempty range that
passes the largest offset a blob can have, or a SYNC write to a removed blob. An injected failure
replies itself, also on a removed blob.
-/
theorem Disk.completeWrite_error {d : Disk} {id off : Nat} {bytes : Bytes} {sync : Bool}
    {fate : Option Nat} {choice : Nat → Nat} {e : Error}
    (h : (d.completeWrite id off bytes sync fate choice).1.error? = some e) :
    (d.handle? id = none ∧ e = .invalidHandle) ∨
      ∃ f, d.handle? id = some f ∧
        ((∃ c, fate = some c ∧ e = .injected c) ∨
          (fate = none ∧ e = .offsetOverflow ∧
            ((bytes.size = 0 ∧ fileMax < off + dataOffset) ∨
              (bytes.size ≠ 0 ∧ fileMax < off + dataOffset + bytes.size))) ∨
          (fate = none ∧ e = .blobMissing ∧ sync = true ∧ f.name = none)) := by
  unfold Disk.completeWrite at h
  split at h
  · simp_all [Reply.error?]
  · rename_i f hf
    refine Or.inr ⟨f, hf, ?_⟩
    repeat' split at h
    all_goals simp_all [Reply.error?]
    all_goals omega

/--
An empty write at an offset no blob can have replies `offsetOverflow` and changes nothing, on a
live or removed blob, with or without SYNC. `Blob::write_at`: "Returns
[`Error::OffsetOverflow`] if `offset` is not an offset a blob can have", and
`Storage::remove`: "A write whose offsets [`Blob::write_at`] rejects returns
[`Error::OffsetOverflow`] instead". Premises: the handle is open and the physical start passes
`fileMax`. Pure: the reply is the outcome, and no answer is used.
-/
theorem Disk.empty_write_far_offsetOverflow {d : Disk} {id off : Nat} {f : File} {sync : Bool}
    {choice : Nat → Nat} (hf : d.handle? id = some f) (hfar : fileMax < off + dataOffset) :
    d.completeWrite id off #[] sync none choice = (.unit (.Err .offsetOverflow), d, 0) := by
  simp [Disk.completeWrite, hf, hfar]

/--
An empty write at an offset a blob can have replies Ok and changes nothing, on a live blob, and
without SYNC on a removed one. `Blob::write_at`: "An empty write changes nothing, even past the
end of the blob." Premises: the handle is open, the physical start is at most `fileMax`, and
the write has no SYNC or the blob keeps its name. Pure: no answer is used.
-/
theorem Disk.empty_write_ok {d : Disk} {id off : Nat} {f : File} {sync : Bool}
    {choice : Nat → Nat} (hf : d.handle? id = some f) (hs : sync = false ∨ f.name ≠ none)
    (hr : off + dataOffset ≤ fileMax) :
    d.completeWrite id off #[] sync none choice = (.unit (.Ok ()), d, 0) := by
  have hn : (sync && f.name.isNone) = false := by
    rcases hs with rfl | hs
    · rfl
    · cases hname : f.name <;> simp_all
  have h : ¬fileMax < off + dataOffset := by omega
  simp [Disk.completeWrite, hf, hn, h]

/-- A resize fails only on an invalid handle, an injected failure or a length that overflows. -/
theorem Disk.completeResize_error {d : Disk} {id len : Nat} {fate : Option Nat}
    {choice : Nat → Nat} {e : Error}
    (h : (d.completeResize id len fate choice).1.error? = some e) :
    (d.handle? id = none ∧ e = .invalidHandle) ∨
      ∃ f, d.handle? id = some f ∧
        ((∃ c, fate = some c ∧ e = .injected c) ∨
          (fate = none ∧ fileMax < len + dataOffset ∧ e = .offsetOverflow)) := by
  unfold Disk.completeResize at h
  split at h
  · simp_all [Reply.error?]
  · rename_i f hf
    refine Or.inr ⟨f, hf, ?_⟩
    repeat' split at h
    all_goals simp_all [Reply.error?]

/-- A sync fails only on an invalid handle, an injected failure or a removed blob. -/
theorem Disk.completeSync_error {d : Disk} {id mark : Nat} {fate : Option Nat}
    {choice : Nat → Nat} {e : Error}
    (h : (d.completeSync id mark fate choice).1.error? = some e) :
    (d.handle? id = none ∧ e = .invalidHandle) ∨
      ∃ f, d.handle? id = some f ∧
        ((∃ c, fate = some c ∧ e = .injected c) ∨
          (fate = none ∧ f.name = none ∧ e = .blobMissing)) := by
  unfold Disk.completeSync at h
  split at h
  · simp_all [Reply.error?]
  · rename_i f hf
    refine Or.inr ⟨f, hf, ?_⟩
    repeat' split at h
    all_goals simp_all [Reply.error?]

/-- Dropping a handle never fails. -/
theorem Disk.completeClose_error (d : Disk) (id : Nat) :
    (d.completeClose id).1.error? = none := by
  unfold Disk.completeClose
  repeat' split
  all_goals rfl

/--
With no mutation of the blob in flight, a read replies `blobInsufficientLength` only without
an injected failure and only for a range that ends past the visible bytes.
-/
theorem read_error_blobInsufficientLength_no_inflight {d : Disk} {id off len : Nat}
    {fate : Option Nat} {inflight : List Request} {choice : Nat → Nat} {f : File}
    (hf : d.handle? id = some f) (hq : inflight.filterMap (Request.mutationOn id) = [])
    (h : (d.completeRead id off len fate inflight choice).1.error? =
      some .blobInsufficientLength) :
    fate = none ∧ f.visible.size < off + len := by
  rcases Disk.completeRead_error h with ⟨hn, -⟩ | ⟨g, hg, hc⟩
  · rw [hf] at hn; cases hn
  · rw [hf] at hg
    cases hg
    rcases hc with ⟨c, -, hc⟩ | ⟨-, -, hc⟩ | ⟨hfate, hs, -⟩
    · cases hc
    · cases hc
    · have hv : (readView f id inflight choice).1 = f.visible := by simp [readView, hq]
      exact ⟨hfate, hv ▸ hs⟩

end Commonware.Runtime
