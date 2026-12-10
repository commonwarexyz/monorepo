import Commonware.LawProof.DropBufAlways
import Commonware.LawProof.WithinLaws

/-!
# The companions of the `Bytes` laws and of `From<IoBuf> for IoBufMut`

`Bytes::clone` writes only the share count, a cell the `Bytes` names itself. `Bytes::drop` writes
only the cells of the `Bytes` (`bytes_drop_always_raised`). `From<IoBuf> for IoBufMut` performs
cell operations and draws only.

The `Bytes` rows are stated over the raw-memory `RawBytes.Bytes`, the type the generated code
uses for `bytes::Bytes`.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/--
`bytes_clone_always` of `Std/BufferLawsAlways.lean` for the raw-memory `Bytes`: every world the
clone passes through differs from the start only in the share count of `b`, new cells and the
oracle position.
Premise: none used (the `Bufs` premise of the law files is kept).
Outcomes: all (the abort above `isize::MAX` too).
-/
theorem bytes_clone_always {w : World} {hs : List Handle} (b : Bytes)
    (_hb : Bufs w (.bytes b :: hs)) :
    (RawBytes.Bytes.clone b).Always (Stays (foot w [.bytes b]) w) w := by
  obtain ⟨ptr, len, kind⟩ := b
  unfold RawBytes.Bytes.clone
  cases kind with
  | static => exact M.always_pure.mpr (stays_refl _ w)
  | heap base l c =>
    refine always_stays_of_within (M.Within.mono (fun _ => bufIn_mono (fp := [c.id]) ?_) ?_)
      (stays_refl _ w)
    · intro x hx
      simp only [List.mem_singleton] at hx
      subst hx
      simp [foot, footOf, Handle.h, footH, bytesCells]
    · within_walk
  | owner tag v c =>
    refine always_stays_of_within (M.Within.mono (fun _ => bufIn_mono (fp := [c.id]) ?_) ?_)
      (stays_refl _ w)
    · intro x hx
      simp only [List.mem_singleton] at hx
      subst hx
      simp [foot, footOf, Handle.h, footH, bytesCells]
    · within_walk

/--
`bytes_drop_always` of `Std/BufferLawsAlways.lean` for the raw-memory `Bytes` over the generated
drop: every world the drop passes through differs from the start only in the cells of `b`, new
cells and the oracle position.
Premise: `Bufs w (.bytes b :: hs)`.
Outcomes: all (the drop returns, `bytes_drop_law`).
-/
theorem bytes_drop_always {w : World} {hs : List Handle} (b : Bytes)
    (hb : Bufs w (.bytes b :: hs)) :
    (core.mem.drop_glue (T := Bytes) b).Always (Stays (foot w [.bytes b]) w) w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrb : repBytes D (lessOf w g) b = true := rep_of_bufsAt hbg (List.mem_cons_self ..)
  exact (bytes_drop_always_raised hrb (raisedTo_lessOf w g)).mono fun _ h => h.mono fun c hc => by
    simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil]
    exact hc

set_option maxHeartbeats 1000000 in
/-- `From<IoBuf> for IoBufMut` performs cell operations and draws only. -/
theorem into_mut_within [OwnerDropsRun RawBytes.callerOwners] (b : IoBuf) :
    (core.convert.From.«from» (Self := IoBufMut) b).Within BufEff := by
  within_walk

theorem into_mut_noIssue [OwnerDropsRun RawBytes.callerOwners] (b : IoBuf) :
    (core.convert.From.«from» (Self := IoBufMut) b).NoIssue :=
  noIssue_of_within (into_mut_within b)

end Commonware.LawProof
