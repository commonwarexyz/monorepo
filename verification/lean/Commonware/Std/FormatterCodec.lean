import Commonware.Extracted.commonware_codec.Funs
import Commonware.Std.FormatterLaws

/-!
# The `Display` text of `commonware_codec::Error`

Its `Display` impl is thiserror's derive, extracted as
`commonware_codec.error.Error.Display.fmt`. Every variant writes its message through
`Formatter::write_str` or `write!` and returns what that returned. Over any formatter the
call hands the formatter's writer the pieces of the message, one write each, and the first
`Err` of the writer is the result (`codecError_fmt_writes`). Over a `String` no write fails,
and the text that `format!` takes for a codec error (`Std.Fmt.displayOfFmt`) is what it
writes (`codecError_text`).
-/

namespace Commonware.Std.Fmt

open commonware_codec.error

/--
The extracted `fmt` of a codec error hands the writer of its formatter a fixed nonempty list
of strings, the pieces of its message, one `write_str` each and in order.
Premises: none.
Outcomes: `Ok` after the last write, or the first `Err` the writer returns, with the writer as
that write left it. A panic, an effect, a crash or a divergence is one of the writer's
`write_str`. The call adds none of its own.
-/
theorem codecError_fmt_writes (e : Error) :
    ∃ segs : List String, (∀ f : core.fmt.Formatter,
      core.fmt.Display.fmt e f = writeAll segs f) ∧ segs ≠ [] := by
  cases e <;>
  · apply Exists.intro
    constructor
    · intro f
      simp [core.fmt.Display.fmt, commonware_codec.error.Error.Display.fmt,
        core.fmt.Formatter.write_fmt, writeFmt, fmtWrite, steps, stepsGo, core.fmt.Arguments.new,
        new_display_usize, new_display_u8, new_display_str, thiserror.display.AsDisplay.as_display]
      first
        | exact (writeAll_single f _).symm
        | exact runSteps_text1 _ _ f (by simp)
        | exact runSteps_text2 _ _ _ f (by simp)
        | exact runSteps_writes [_] [_] ⟨writesText_ofKind _ _, trivial⟩ _ f (by simp)
        | exact runSteps_writes [_, _] [_, _]
            ⟨writesText_ofKind _ _, writesText_ofKind _ _, trivial⟩ _ f (by simp)
    · simp

/--
Over a formatter whose writer is a `String`, the extracted `fmt` of a codec error appends its
message and returns `Ok`.
Premises: the formatter writes to the `String` `s`, as the one `format!` makes.
Outcomes: `Ok` with the message appended. It never panics, has no effect, does not diverge and
does not crash.
-/
theorem codecError_fmt_appends (e : Error) (s : String) :
    ∃ t, core.fmt.Display.fmt e (core.fmt.Formatter.ofString s)
      = pure (.Ok (), core.fmt.Formatter.ofString (s ++ t)) := by
  obtain ⟨segs, h, -⟩ := codecError_fmt_writes e
  exact ⟨concatAll segs, by rw [h, writeAll_ofString]⟩

/--
Over a writer that refuses every write, the extracted `fmt` of a codec error returns that
`Err` and leaves the formatter as it was.
Premises: every `write_str` of the writer returns `Err(fmt::Error)` and keeps its value.
Outcomes: `Err`. It never panics, has no effect, does not diverge and does not crash.
-/
theorem codecError_fmt_refused (e : Error) (f : core.fmt.Formatter)
    (hf : ∀ v data, f.write v data = pure (.Err ⟨⟩, v)) :
    core.fmt.Display.fmt e f = pure (.Err ⟨⟩, f) := by
  obtain ⟨segs, h, hne⟩ := codecError_fmt_writes e
  rw [h, writeAll_refused segs hne f hf]

/--
A codec error displays as the text its extracted `fmt` writes into a formatter over an empty
`String`, so the `Display` text of `format!` is the message Rust prints.
Premises: none.
Outcomes: a value. `Display.text` is a function: no panic, effect, divergence or crash.
-/
theorem codecError_text (e : Error) :
    ∃ s, core.fmt.Display.fmt e (core.fmt.Formatter.ofString "")
      = pure (.Ok (), core.fmt.Formatter.ofString s) ∧ Display.text e = s := by
  obtain ⟨s, h⟩ := codecError_fmt_appends e ""
  refine ⟨"" ++ s, h, ?_⟩
  show textOf (core.fmt.Display.fmt e (core.fmt.Formatter.ofString "")) = "" ++ s
  rw [h, textOf_eq]
  exact core.fmt.Formatter.stringOut_ofString _

/--
`format!` of a template that is a literal piece `p` and then a codec error: `p` and the
error's message, its `Display` text.
Premises: the template's steps are that piece and that argument.
Outcomes: a value. It never panics, has no effect, does not diverge and does not crash.
-/
theorem format_codecError (t : Array U8) (e : Error) (p : String)
    (h : steps t.toList 1 = some [.lit p, .arg 0]) :
    alloc.fmt.format ⟨t, #[⟨core.fmt.Display.fmt e⟩]⟩ = pure (p ++ Display.text e) := by
  obtain ⟨segs, hw, -⟩ := codecError_fmt_writes e
  have ht : Display.text e = concatAll segs := by
    show textOf (core.fmt.Display.fmt e (core.fmt.Formatter.ofString "")) = _
    rw [hw, writeAll_ofString, textOf_eq]
    simp only [M.tree_pure, core.fmt.Formatter.stringOut_ofString, String.empty_append]
  rw [ht]
  simp only [alloc.fmt.format, fmtWrite, List.size_toArray, List.length_singleton, h, runSteps,
    core.fmt.Formatter.write_str_ofString, String.empty_append, pure_bind,
    core.fmt.Formatter.withDefaults_ofString, core.fmt.Formatter.with_state_ofString,
    List.getElem?_toArray, List.getElem?_cons_zero, hw, writeAll_ofString,
    core.fmt.Formatter.stringOut_ofString]

/--
The generated `Usize::encode_size` of a `usize` past `u32::MAX` panics.
Premises: none.
Outcomes: a panic. Its `u32::try_from(self).expect(..)` formats the `TryFromIntError` into the
panic message, which has no other effect, and the error's drop runs no code: no effect, no
crash, no divergence before the panic.
-/
theorem usize_encode_size_past_u32 :
    commonware_codec.types.primitives.Usize.EncodeSize.encode_size ⟨4294967296⟩ = M.panic := by
  have hr : core.convert.TryFrom.try_from (Self := U32) (⟨4294967296⟩ : Usize) =
      (pure (.Err ⟨.PosOverflow⟩) : M (core.result.Result U32 core.num.error.TryFromIntError)) :=
    rfl
  simp only [commonware_codec.types.primitives.Usize.EncodeSize.encode_size, hr, pure_bind,
    core.result.Result.expect, unwrapFailed_tryFromIntError, M.panic_bind]

end Commonware.Std.Fmt
