import Commonware.Glue.Model
import Commonware.Glue.CrashStep
import Commonware.Runtime.ReadTicketLaws

/-!
# What a read on an idle world returns

```text
 reply of read id off len, f the file behind the handle, nothing in flight
   Ok data    data = f.visible[off, off + len), the range is in bounds or empty
   Err e      e is injected, or offsetOverflow for a range that is not representable,
              or blobInsufficientLength for a range that ends past the visible bytes, or
              offsetOverflow for such a range whose physical end passes fileMax
```

These are `complete_read_ok` and `Disk.completeRead_error` of `Runtime` read through
`World.completion`. The disk never changes (`completion_read_disk`).

A read issued on an idle world is the only request in flight from its issue to its reply
(`wp_read_at_alone`). No write or resize of its blob overlaps it, so reading the blob at
one instant is all the contract allows there.

```text
 w        pending = []
 issue    pending = [read]       a crash here: the read is the only request in flight
 wait     no other ticket to complete, the read completes with nothing else in flight
 after    pending = []           reply: ReadResult of the bytes the blob shows in w
```
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

variable {w : World}

/-- An Ok read returns the requested range of the visible bytes. -/
theorem completion_read_ok {id off len : Nat} {f : File} {data : Bytes}
    (hh : w.disk.handle? id = some f)
    (h : (w.completion (.read id off len)).1 = .bytes (.Ok data)) :
    data = f.visible.extract off (off + len) ∧ (off + len ≤ f.visible.size ∨ len = 0) := by
  cases hfate : World.fateOf (w.tape w.pos) with
  | some c =>
    simp [World.completion, Disk.complete, Disk.completeRead, hh, hfate] at h
  | none =>
    have ht : w.disk.complete (.read id off len) (w.disk.mark (.read id off len)) none []
        (fun j => w.tape (w.pos + 1 + j)) =
        (.bytes (.Ok data), (w.completion (.read id off len)).2.1,
          (w.completion (.read id off len)).2.2) := by
      rw [← hfate, ← h]
      rfl
    have := complete_read_ok hh rfl ht
    exact ⟨this.1, this.2.2⟩

/-- The bytes of an Ok read are exactly as many as requested. -/
theorem completion_read_size {id off len : Nat} {f : File} {data : Bytes}
    (hh : w.disk.handle? id = some f)
    (h : (w.completion (.read id off len)).1 = .bytes (.Ok data)) : data.size = len := by
  obtain ⟨rfl, hr⟩ := completion_read_ok hh h
  rw [Array.size_extract]
  omega

/--
An Ok read asked for at most `bufMax` bytes, so the bytes it returns are shorter than 2^63.
-/
theorem completion_read_len {id off len : Nat} {data : Bytes}
    (h : (w.completion (.read id off len)).1 = .bytes (.Ok data)) : len ≤ bufMax :=
  (read_ok_len (d' := (w.completion (.read id off len)).2.1)
    (used := (w.completion (.read id off len)).2.2) (by
      show (w.completion (.read id off len)) = _
      rw [← h])).1

/-- The errors of a read through a handle of this run, with the condition of each. -/
theorem completion_read_err {id off len : Nat} {f : File} {e : Error}
    (hh : w.disk.handle? id = some f)
    (h : (w.completion (.read id off len)).1 = .bytes (.Err e)) :
    (∃ c, World.fateOf (w.tape w.pos) = some c ∧ e = .injected c) ∨
      (e = .offsetOverflow ∧ (u64Max < off + dataOffset + len ∨ bufMax < len)) ∨
      ((e = .blobInsufficientLength ∨
          (e = .offsetOverflow ∧ fileMax < off + dataOffset + len)) ∧
        f.visible.size < off + len) := by
  have he : (w.disk.completeRead id off len (World.fateOf (w.tape w.pos)) []
      (fun j => w.tape (w.pos + 1 + j))).1.error? = some e := by
    have h' : (w.disk.completeRead id off len (World.fateOf (w.tape w.pos)) []
        (fun j => w.tape (w.pos + 1 + j))).1 = .bytes (.Err e) := h
    rw [h']
    rfl
  rcases Disk.completeRead_error he with ⟨hn, -⟩ | ⟨g, hg, hc⟩
  · rw [hh] at hn; cases hn
  · rw [hh] at hg
    cases hg
    rcases hc with ⟨c, hfate, rfl⟩ | ⟨-, hr, rfl⟩ | ⟨-, hs, he⟩
    · exact Or.inl ⟨c, hfate, rfl⟩
    · exact Or.inr (Or.inl ⟨rfl, hr⟩)
    · refine Or.inr (Or.inr ⟨he.imp (fun h => h.2) (fun h => h), ?_⟩)
      simpa [readView] using hs

/--
A read on an idle world never overlaps a write or resize: it is the only request in flight
for its whole life, and it returns the bytes its blob shows at the issue. Premises: nothing is
pending, the world is fresh, `b` is a handle of this run that shows `f`. Outcomes: ok with a
reply of `ReadResult` for `f.visible`, the disk unchanged and nothing pending. A crash at the
wait, with the disk unchanged and the read the only request in flight. Never a panic or
divergence.
-/
theorem wp_read_at_alone (hi : w.pending = []) (hf : w.Fresh) {b : Blob} {f : File}
    (hh : w.disk.handle? b.id = some f) (off len : Nat) :
    wp (b.read_at off len)
      { ok := fun r w' => ReadResult off len f.visible r ∧ w'.disk = w.disk ∧ w'.pending = []
        crash := fun w' => w'.disk = w.disk ∧
          w'.pending.map (·.req) = [.read b.id off len] } w := by
  rw [wp_read_at hi hf (by rw [hh]; exact fun h => nomatch h)]
  split
  · simp [World.cutAt, hi]
  · intro r hr
    obtain ⟨r', hr', hres⟩ := complete_read_result (off := off) (len := len)
      (mark := w.disk.mark (.read b.id off len)) hh (World.fateOf (w.tape w.pos))
      (inflight := []) rfl fun j => w.tape (w.pos + 1 + j)
    have hrr : r = r' := by
      have h2 : (w.completion (.read b.id off len)).1 = .bytes r' := hr'
      rw [hr] at h2
      cases h2
      rfl
    subst hrr
    exact ⟨hres, completion_read_disk w b.id off len, hi⟩

end Commonware.Glue
