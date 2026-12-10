import Commonware.Proofs.MetadataRealCollisionAffine

/-!
# A commit of several writes leaves the torn images of one write

A store larger than one blob page whose keys and value lengths did not change commits by
several writes to the target blob, joined by `try_join_all`: each changed value, the version
and the checksum (storage.rs, `write_next_version`). Each write puts a slice of the new copy at
its own place, inside the length of the old copy. Whatever a crash leaves of such writes, in
any order and each torn, holds at each position the byte of the old copy or of the new one:

```text
 old      | v  | a | b  | c | crc  |
 writes     v'       b'       crc'     slices of new, any subset of each landed
 a crash  | v' | a | b  | c | crc' |   each byte old or new, the length of old
```

Such bytes are a torn image of the one write of the whole new copy (`commitLog`), which the
crash clauses of `Metadata::sync` already name. So these commits need no new exception in the
interface: `crashContents_slices` is the step from their log to `commitLog`. The walk of the
generated `try_join_all` over the writes, which would give that log, is not done here.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware.Runtime

/-- Bytes `c` mix `old` and `new`: the length of `old`, and at each position the byte of
`old` or of `new`. -/
def Mix (old new c : Bytes) : Prop :=
  c.size = old.size ∧ ∀ p, c.getD p 0 = old.getD p 0 ∨ c.getD p 0 = new.getD p 0

/-- A write of a slice of `new` at its own place, inside the length of `old`. -/
def SliceOf (old new : Bytes) : Mutation → Prop
  | .write off bytes _ => off + bytes.size ≤ old.size ∧ bytes = new.extract off (off + bytes.size)
  | .resize _ => False

theorem Mix.refl (old new : Bytes) : Mix old new old := ⟨rfl, fun _ => .inl rfl⟩

/-- A masked write of a slice of `new` keeps a mix a mix. -/
theorem Mix.writeMasked {old new c bytes : Bytes} {off : Nat} (h : Mix old new c)
    (hin : off + bytes.size ≤ old.size) (hb : bytes = new.extract off (off + bytes.size))
    (keep : Nat → Bool) (tail : Nat) : Mix old new (writeMasked c off bytes keep tail) := by
  refine ⟨?_, fun p => ?_⟩
  · rw [size_writeMasked, h.1]
    unfold writeMaskedSize writeEnd
    split <;> omega
  · rw [getD_writeMasked]
    split
    · next hp =>
      refine .inr ?_
      have hsz : (new.extract off (off + bytes.size)).size = bytes.size := by rw [← hb]
      rw [hb, getD_extract]
      have hlt : p - off < min (off + bytes.size) new.size - off := by
        rw [Array.size_extract] at hsz
        omega
      rw [if_pos hlt]
      congr 1
      omega
    · exact h.2 p

/-- What a crash leaves of one write of a slice of `new`, torn or not, keeps a mix a mix. -/
theorem Mix.crash {old new c : Bytes} {m : Mutation} (h : Mix old new c) (hm : SliceOf old new m)
    (cut : Cut) : Mix old new (m.crash cut c) := by
  match m, hm with
  | .write off bytes true, ⟨hin, hb⟩ => exact h.writeMasked hin hb _ _
  | .write off bytes false, ⟨hin, hb⟩ => exact h.writeMasked hin hb _ _

/-- Every crash content of a log of writes of slices of `new` over `old` is a mix. -/
theorem mix_crashLog {old new : Bytes} :
    ∀ (log : List Mutation) (cuts : Nat → Cut) (c : Bytes), Mix old new c →
      (∀ m ∈ log, SliceOf old new m) → Mix old new (crashLog cuts c log)
  | [], _, _, h, _ => h
  | m :: rest, cuts, c, h, hl => by
    rw [crashLog_cons]
    exact mix_crashLog rest _ _ (h.crash (hl m (List.mem_cons_self ..)) _)
      fun m' hm' => hl m' (List.mem_cons_of_mem _ hm')

/-- A mix of two copies of one length is a torn image of the write of the new one. -/
theorem crashContents_of_mix {old new c : Bytes} (hs : new.size = old.size) (h : Mix old new c) :
    crashContents old [.write 0 new false] c := by
  refine (crashContents_unsynced_write old 0 new c).mpr
    ⟨fun i => decide (c.getD i 0 = new.getD i 0), 0, ?_⟩
  refine Bytes.ext_getD ?_ fun p => ?_
  · rw [size_writeMasked, h.1]
    unfold writeMaskedSize writeEnd
    split <;> omega
  · rw [getD_writeMasked]
    have h1 := h.1
    simp only [Nat.sub_zero, Nat.zero_add, Nat.zero_le, true_and, decide_eq_true_eq]
    split
    · next hc => exact hc.2
    · next hc =>
      by_cases hp : p < new.size
      · exact (h.2 p).resolve_right fun hk => hc ⟨hp, hk⟩
      · rw [Bytes.getD_of_le (a := c) (by omega), Bytes.getD_of_le (a := old) (by omega)]

/--
A log of writes of slices of the new copy, each inside the length of the old copy, leaves only
torn images of the commit that writes the new copy whole, when the two copies have one length.
This is the overwrite path of `Metadata::sync` for a store larger than one page.

Premises: the old and the new copy have one length, every mutation of the log writes a slice of
the new copy at its own place.
- conclusion: every crash content of the log is a crash content of `commitLog old new`.
-/
theorem crashContents_slices {old new : Bytes} {log : List Mutation} (hs : new.size = old.size)
    (hlog : ∀ m ∈ log, SliceOf old new m) {c : Bytes} (hc : crashContents old log c) :
    crashContents old (commitLog old new) c := by
  obtain ⟨cuts, rfl⟩ := hc
  have hc : commitLog old new = [.write 0 new false] := by simp [commitLog, hs]
  rw [hc]
  exact crashContents_of_mix hs (mix_crashLog log cuts old (Mix.refl old new) hlog)

end Commonware.Proofs.Metadata.Real
