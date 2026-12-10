import Commonware.LawProof.IntoBytesExternal
import Commonware.LawProof.FreezeLaw

/-!
# The law `into_bytes_view` over the generated `From<IoBuf> for Bytes`

`into_bytes_view` of `Std/BufferLawsBytes.lean` asks that the `Bytes` made of a valid `IoBuf` is
valid with the other handles, shows the same bytes, and spares them, or that the code aborts in a
world that differs from the start only in the cells of the `IoBuf`. The generated code takes one
of four paths by the length and the owner word, each proved in its own file:

```text
 length, word                      path       theorem
 0                                 empty      into_bytes_view_empty      (IntoBytes.lean)
 > 0, empty word                   static     into_bytes_view_static     (IntoBytesStatic.lean)
 > 0, descriptor                   owner      into_bytes_view_owner      (IntoBytesOwner.lean)
 > 0, record with Native storage   owner      into_bytes_view_owner
 > 0, record with External storage external   into_bytes_view_external   (IntoBytesExternal.lean)
```

`Rep` of the `IoBuf` leaves no other word: a non-zero address word is odd (a descriptor), and a
pointer word names a record.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/--
The generated `From<IoBuf> for Bytes`, for the `Bytes` the generated code returns
(`RawBytes.Bytes`): a new handle of the readable bytes, valid with the others, which are spared
and show the same bytes, and which reaches cells of `b` or new cells.
Premise: `b` is valid with `hs`.
Outcomes: ok as stated; or a crash, the abort of the clone of the `Bytes` an external record keeps
when its share count is above `isize::MAX`, in a world that differs from the start only in the
cells of `b` (that count). No panic, no UB, no divergence.
-/
theorem into_bytes_full {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b) (intoBytesPost w b hs) w := by
  by_cases h0 : b.len.val.toNat = 0
  · exact into_bytes_view_empty hb (usize_eq_zero h0)
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := id hb
  have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH, Option.any_eq_true] at hrep
  obtain ⟨word, hw, hrb⟩ := hrep
  have hcw : cellAs (T := Ptr) w b.owner._0.id = some word := by
    unfold lessOf at hw
    rw [cellAs_ptr_cellsLess] at hw
    exact hw
  have hrl : recordAt D (lessOf w g) word = recordAt D w word := by
    unfold lessOf; rw [recordAt_cellsLess]; rfl
  match word, hcw, hrb, hrl with
  | .addr 0, hcw, _, _ => exact into_bytes_view_static hb h0 hcw
  | .addr (d + 1), hcw, hrb, hrl =>
    have hd : (d + 1) % 2 = 1 := by
      unfold repBuf repBufCore at hrb
      simp only [Bool.or_eq_true, Bool.and_eq_true] at hrb
      rcases hrb with ⟨-, hrb⟩ | hrb
      · split at hrb
        · simp only [Bool.and_eq_true, beq_iff_eq] at hrb
          exact hrb.1.1.1.1.1
        · cases hrb
      · rw [hrl] at hrb
        simp [recordAt] at hrb
    exact into_bytes_view_owner hb h0 hcw (fun r rv h => by simp [recordAt] at h)
      (fun Q => from_bytes_desc_eq h0 hcw hd Q)
  | .into ra rb rs ro, hcw, hrb, hrl =>
    cases hq : recordAt D w (.into ra rb rs ro) with
    | none =>
      exfalso
      unfold repBuf repBufCore at hrb
      simp [hrl, hq] at hrb
    | some q =>
      obtain ⟨r, refs, st⟩ := q
      cases st with
      | external ib => exact into_bytes_view_external hb h0 hcw hq
      | native base lay =>
        refine into_bytes_view_owner hb h0 hcw (fun r' rv h => ?_) (fun Q => ?_)
        · rw [hq] at h
          cases h
          exact ⟨base, lay, rfl⟩
        · obtain ⟨rg, hst, -, hnat⟩ := from_bytes_record_eq h0 hcw hq Q
          cases hs : rg.storage with
          | Native base' lay' => exact hnat base' lay' hs
          | External bs => rw [hs] at hst; cases hst

/--
`into_bytes_view` of `Std/BufferLawsBytes.lean` over the generated `From<IoBuf> for Bytes`, for the
`Bytes` the generated code returns (`RawBytes.Bytes`): a new handle of the readable bytes, valid
with the others, which are spared and show the same bytes.
Premise: `b` is valid with `hs`.
Outcomes: ok as stated; or a crash, the abort of the clone of the `Bytes` an external record keeps
when its share count is above `isize::MAX`, in a world that differs from the start only in the
cells of `b` (that count). No panic, no UB, no divergence.
-/
theorem into_bytes_view {w : World} {b : IoBuf} {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b)
      { ok := fun y w' => Bufs w' (.bytes y :: hs) ∧ view w' (.bytes y) = view w (.buf b)
          ∧ Spared hs w w' ∧ Unmoved hs w w'
        crash := fun w' => Stays (foot w [.buf b]) w w' } w :=
  wp_mono (into_bytes_full hb) (fun _ _ h => ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1⟩) (fun h => h)
    (fun _ h => h) (fun h => h)

/--
`into_bytes_fresh` of `Std/BufferLawsGuar.lean` over the generated `From<IoBuf> for Bytes`, for
the `Bytes` the generated code returns: the new `Bytes` reaches cells of `b` or new cells (the
empty path none, the static path its new read-only cell, the owner path the view's block, the
record of the word and a new count cell, the external path the cells of the kept `Bytes`).
Premise: `b` is valid with `hs`.
Outcomes: ok as stated; or a crash (`into_bytes_view`). The post allows the others.
-/
theorem into_bytes_fresh (b : IoBuf) (w : World) {hs : List Handle}
    (hb : Bufs w (.buf b :: hs)) :
    wp (core.convert.From.«from» (Self := RawBytes.Bytes) b)
      (freshPost (foot w [.buf b]) w fun y => [.bytes y]) w :=
  wp_mono (into_bytes_full hb) (fun _ _ h => h.2.2.2.2) (fun _ => trivial) (fun _ _ => trivial)
    (fun _ => trivial)

end Commonware.LawProof
