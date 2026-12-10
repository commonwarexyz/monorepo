import Commonware.Std.Format

/-!
# Laws of the `format!` model

The partition names of the fixed journal are `format!("{}-blobs", p)` (blobs.rs 172) and
`format!("{}-metadata", p)` (checkpoint.rs 57). Their texts are `p ++ "-blobs"` and
`p ++ "-metadata"`, so the two names and `p` differ in length and are pairwise distinct.
-/

namespace Commonware.Std.Fmt

/-- The template of `"{}-blobs"`. -/
abbrev blobsTemplate : Array U8 := #[192, 6, 45, 98, 108, 111, 98, 115, 0]

/-- The template of `"{}-metadata"`. -/
abbrev metadataTemplate : Array U8 := #[192, 9, 45, 109, 101, 116, 97, 100, 97, 116, 97, 0]

/-- `format!("{}-blobs", s)` for the text `s` of the argument is `s ++ "-blobs"`. -/
theorem render_blobs_text (s : String) : render blobsTemplate.toList [s] = s ++ "-blobs" := by
  have h : utf8 [45, 98, 108, 111, 98, 115] = "-blobs" := by decide
  simp [render, renderGo, h]

/-- `format!("{}-metadata", s)` for the text `s` of the argument is `s ++ "-metadata"`. -/
theorem render_metadata_text (s : String) :
    render metadataTemplate.toList [s] = s ++ "-metadata" := by
  have h : utf8 [45, 109, 101, 116, 97, 100, 97, 116, 97] = "-metadata" := by decide
  simp [render, renderGo, h]

/--
The names `{p}-blobs` and `{p}-metadata` differ, and `p` is not `{p}-metadata`. Premises: none.
-/
theorem partNames_text (p : String) :
    render blobsTemplate.toList [Display.text p] ≠ render metadataTemplate.toList [Display.text p] ∧
      p ≠ render metadataTemplate.toList [Display.text p] := by
  show render blobsTemplate.toList [p] ≠ render metadataTemplate.toList [p] ∧
    p ≠ render metadataTemplate.toList [p]
  rw [render_blobs_text, render_metadata_text]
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

/-! ## Tests: decoding of templates -/

/-- A literal piece, a placeholder and the end. -/
example : render [6, 104, 101, 108, 108, 111, 32, 192, 0] ["x"] = "hello x" := by decide

/-- Two placeholders take the arguments in order. -/
example : render [192, 1, 45, 192, 0] ["a", "b"] = "a-b" := by decide

/-- A piece with a 16-bit length. -/
example : render [128, 2, 0, 111, 107, 0] [] = "ok" := by decide

/-- A two-byte utf-8 character in a piece. -/
example : render [2, 0xC3, 0xA9, 0] [] = "é" := by decide

/-- A placeholder with options is not interpreted. -/
example : render [0xC2, 5, 0, 0] ["x"] = uninterpreted [0xC2, 5, 0, 0] ["x"] := by
  simp [render, renderGo]

/-- A placeholder without an argument is not interpreted. -/
example : render [192, 0] [] = uninterpreted [192, 0] [] := by
  simp [render, renderGo]

end Commonware.Std.Fmt
