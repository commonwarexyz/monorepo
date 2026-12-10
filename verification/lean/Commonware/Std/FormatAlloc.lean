import Commonware.Std.FormatterLaws
import Commonware.Std.FormatLaws

/-!
# `format!` at the constants the generated code calls

The partition names of the fixed journal are `format!("{}-blobs", p)` (blobs.rs 172) and
`format!("{}-metadata", p)` (checkpoint.rs 57) of a string `p`, whose `Display` writes `p` once.
Their texts are `p ++ "-blobs"` and `p ++ "-metadata"`, so the two names and `p` differ in
length and are pairwise distinct. `partNames` states this over the calls the generated code
makes.
-/

namespace Commonware.Std.Fmt

/-- `format!("{}-blobs", s)` is `s ++ "-blobs"`. -/
theorem format_blobs (s : String) :
    alloc.fmt.format ⟨blobsTemplate, #[ofStr s]⟩ = pure (s ++ "-blobs") := by
  have h := format_ofKinds .str blobsTemplate [s] (by rw [List.length_singleton]; decide)
  rw [render_blobs_text] at h
  exact h

/-- `format!("{}-metadata", s)` is `s ++ "-metadata"`. -/
theorem format_metadata (s : String) :
    alloc.fmt.format ⟨metadataTemplate, #[ofStr s]⟩ = pure (s ++ "-metadata") := by
  have h := format_ofKinds .str metadataTemplate [s] (by rw [List.length_singleton]; decide)
  rw [render_metadata_text] at h
  exact h

/--
The blob partition `{p}-blobs` of a journal is not its checkpoint partition `{p}-metadata`, and
the legacy partition `p` is not `{p}-metadata` either. Premises: none. The names are what
the generated `format!` calls return.
-/
theorem partNames (p : String) :
    ∃ b m, alloc.fmt.format ⟨blobsTemplate, #[ofStr p]⟩ = pure b ∧
      alloc.fmt.format ⟨metadataTemplate, #[ofStr p]⟩ = pure m ∧ b ≠ m ∧ p ≠ m := by
  refine ⟨_, _, format_blobs p, format_metadata p, ?_⟩
  have h6 : "-blobs".length = 6 := by decide
  have h9 : "-metadata".length = 9 := by decide
  constructor
  · intro h
    have := congrArg String.length h
    simp only [String.length_append, h6, h9] at this
    omega
  · intro h
    have := congrArg String.length h
    simp only [String.length_append, h9] at this
    omega

end Commonware.Std.Fmt
