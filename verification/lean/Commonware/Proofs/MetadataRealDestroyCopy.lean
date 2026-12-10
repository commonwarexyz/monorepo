import Commonware.Proofs.MetadataRealDestroyNames
import Commonware.Proofs.MetadataRealCrash

/-!
# The two copies of a store while `destroy` removes them

```text
 InPlace d part i id b   file id is the blob of copy i, every crash state shows the bytes b
 CopyLeft d part i b     what a remove of the name of copy i leaves of it:
                         in place, a ghost (bytes b or empty after a crash), or gone

 copies (cursor c, other o)          every crash state shows
 c in place, o left                  the entries of copy c
 c left, o gone                      the entries of copy c, or no entry
 both gone                           no entry
```
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime
open Commonware.Std.Collections (lookup)

/-- File `id` is the blob of copy `i` and every crash state shows the bytes `b`. -/
def InPlace (d : Disk) (part : String) (i id : Nat) (b : Bytes) : Prop :=
  ∃ f, Named d part i id f ∧ AllPinned f.log ∧ f.visible = b

/-- What a remove of the name of copy `i` can leave of a copy with bytes `b`. -/
inductive CopyLeft (d : Disk) (part : String) (i : Nat) (b : Bytes) : Prop where
  /-- The blob is still in place. -/
  | named {id : Nat} : InPlace d part i id b → CopyLeft d part i b
  /-- The blob lost its name without durability. -/
  | ghost {id : Nat} {f : File} : NameGhost d part i id f → AllPinned f.log → f.visible = b →
      CopyLeft d part i b
  /-- No file holds the name. -/
  | gone : NameGone d part i → CopyLeft d part i b

variable {d d2 : Disk} {part : String} {i j id : Nat} {b : Bytes}

theorem InPlace.crashed (h : InPlace d part i id b) (hc : d.crashed d2) :
    copyBytes d2 part i = b := by
  obtain ⟨f, hn, hp, hb⟩ := h
  rw [hn.crashed_pinned hp hc, hb]

theorem InPlace.of_files {d' : Disk} (he : d'.files = d.files) (h : InPlace d part i id b) :
    InPlace d' part i id b :=
  let ⟨f, hn, hp, hb⟩ := h
  ⟨f, hn.of_files he, hp, hb⟩

theorem CopyLeft.crashed (h : CopyLeft d part i b) (hc : d.crashed d2) :
    copyBytes d2 part i = b ∨ copyBytes d2 part i = #[] := by
  cases h with
  | named h => exact .inl (h.crashed hc)
  | ghost h hp hb => rw [← hb]; exact h.crashed hp hc
  | gone h => exact .inr (h.crashed hc)

/-! ## A remove of one name -/

/-- A remove of another name, whatever it replies, keeps a copy in place. -/
theorem InPlace.completeRemove_other (h : InPlace d part i id b) (hi : i < 2) (hj : j < 2)
    (hne : i ≠ j) (p : String) (fate : Option Nat) (choice : Nat → Nat) :
    InPlace (d.completeRemove p (some (nameOf j)) fate choice).2.1 part i id b := by
  obtain ⟨f, hn, hp, hb⟩ := h
  have ht := removeTarget_other p part hi hj hne
  rcases (completeRemove_one d p (nameOf j) fate choice).1 with he | he | he
  · exact ⟨f, hn.of_files he, hp, hb⟩
  · exact ⟨f, (hn.ghost_other ht _).of_files he, hp, hb⟩
  · exact ⟨f, (hn.remove_other ht).of_files he, hp, hb⟩

/-- A remove of another name in flight keeps a copy in place. -/
theorem InPlace.interrupt_other (h : InPlace d part i id b) (hi : i < 2) (hj : j < 2)
    (hne : i ≠ j) (p : String) (choice : Nat → Nat) :
    InPlace (d.interrupt (.remove p (some (nameOf j))) choice) part i id b := by
  obtain ⟨f, hn, hp, hb⟩ := h
  have ht := removeTarget_other p part hi hj hne
  rcases interrupt_remove d p (some (nameOf j)) choice with he | he <;> rw [he]
  · exact ⟨f, hn, hp, hb⟩
  · exact ⟨f, hn.ghost_other ht _, hp, hb⟩

/-- An unlink of the name of a copy in place leaves a ghost with the same bytes. -/
theorem InPlace.ghost_self (h : InPlace d part i id b) :
    CopyLeft (d.ghostFiles (removeTarget part (some (nameOf i))) fun _ => true) part i b := by
  obtain ⟨f, hn, hp, hb⟩ := h
  exact .ghost (hn.ghost_self (removeTarget_self part i)) hp hb

/--
A remove of the name of a copy in place leaves something of it, whatever it replies. After
Ok no file holds the name.
-/
theorem InPlace.completeRemove_self (h : InPlace d part i id b) (fate : Option Nat)
    (choice : Nat → Nat) :
    CopyLeft (d.completeRemove part (some (nameOf i)) fate choice).2.1 part i b ∧
      ((d.completeRemove part (some (nameOf i)) fate choice).1 = .unit (.Ok ()) →
        NameGone (d.completeRemove part (some (nameOf i)) fate choice).2.1 part i) := by
  have hall := completeRemove_one d part (nameOf i) fate choice
  have ht := removeTarget_self part i
  obtain ⟨f, hn, hp, hb⟩ := h
  refine ⟨?_, fun hok => (hn.remove_self ht).of_files (hall.2 hok)⟩
  rcases hall.1 with he | he | he
  · exact .named ⟨f, hn.of_files he, hp, hb⟩
  · exact .ghost ((hn.ghost_self ht).of_files he) hp hb
  · exact .gone ((hn.remove_self ht).of_files he)

/-- A remove of the name of a copy in place, in flight at a crash, leaves something of it. -/
theorem InPlace.interrupt_self (h : InPlace d part i id b) (choice : Nat → Nat) :
    CopyLeft (d.interrupt (.remove part (some (nameOf i))) choice) part i b := by
  rcases interrupt_remove d part (some (nameOf i)) choice with he | he <;> rw [he]
  · exact .named h
  · exact h.ghost_self

/-! ## The entries every crash state shows -/

/-- A crash state showing the copy at the cursor, and the other copy or nothing, shows the
entries of the copy at the cursor. -/
theorem durable_cur {s : InnerS} {w : World} (hv : Valid w s)
    (hc : copyBytes d2 part (cur s) = copiesOf w s (cur s))
    (ht : copyBytes d2 part (tgt s) = copiesOf w s (tgt s) ∨
      copyBytes d2 part (tgt s) = #[]) :
    durableOf part d2 = curEntries w s := by
  unfold durableOf curEntries
  rcases ht with ht | ht
  · have h01 : copyBytes d2 part 0 = copiesOf w s 0 ∧
        copyBytes d2 part 1 = copiesOf w s 1 := by
      rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h1, h0⟩
      · rw [h0] at hc
        rw [h1] at ht
        exact ⟨hc, ht⟩
      · rw [h1] at hc
        rw [h0] at ht
        exact ⟨ht, hc⟩
    rw [h01.1, h01.2, hv.pick_cur]
    rfl
  · rw [hv.pick_zero (b := fun i => copyBytes d2 part i) hc (by simp only [ht, copyOf_empty])]
    rfl

/-- A crash state where both copies read empty shows no entry. -/
theorem durable_empty (h0 : copyBytes d2 part 0 = #[]) (h1 : copyBytes d2 part 1 = #[]) :
    durableOf part d2 = noEntries := by
  funext k
  simp [durableOf, h0, h1, copyOf_empty, pick, noEntries, lookup]

/-- Copy at the cursor in place, the other one left by a remove: the entries at the cursor. -/
theorem durable_kept {s : InnerS} {w : World} (hv : Valid w s)
    (hc : InPlace d part (cur s) id (copiesOf w s (cur s)))
    (ht : CopyLeft d part (tgt s) (copiesOf w s (tgt s))) (h2 : d.crashed d2) :
    durableOf part d2 = curEntries w s :=
  durable_cur hv (hc.crashed h2) (ht.crashed h2)

/-- Copy at the cursor left by a remove, the other one gone: the entries at the cursor or
none. -/
theorem durable_half {s : InnerS} {w : World} (hv : Valid w s)
    (hc : CopyLeft d part (cur s) (copiesOf w s (cur s))) (ht : NameGone d part (tgt s))
    (h2 : d.crashed d2) : durableOf part d2 = curEntries w s ∨ durableOf part d2 = noEntries := by
  rcases hc.crashed h2 with h | h
  · exact .inl (durable_cur hv h (.inr (ht.crashed h2)))
  · right
    have ht' := ht.crashed h2
    rcases hv.cur_cases with ⟨h0, h1⟩ | ⟨h1, h0⟩
    · rw [h0] at h
      rw [h1] at ht'
      exact durable_empty h ht'
    · rw [h1] at h
      rw [h0] at ht'
      exact durable_empty ht' h

/-- Both names free: no entry. -/
theorem durable_gone (h0 : NameGone d part 0) (h1 : NameGone d part 1) (h2 : d.crashed d2) :
    durableOf part d2 = noEntries :=
  durable_empty (h0.crashed h2) (h1.crashed h2)

end Commonware.Proofs.Metadata.Real

