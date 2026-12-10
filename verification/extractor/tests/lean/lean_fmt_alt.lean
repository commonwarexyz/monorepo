
-- The writes of the generated fmt impls on a formatter with # over a writer that keeps each
-- write, as format!("{:#?}") of the Rust program makes them.

/-- A writer that keeps each write. -/
structure FmtAltLog where
  writes : List String

instance : Commonware.Cell FmtAltLog where
  enc l := Commonware.Cell.enc l.writes
  dec v := (Commonware.Cell.dec (T := List String) v).map FmtAltLog.mk
  dec_enc l := by cases l; simp

instance : core.fmt.Write FmtAltLog where
  write_str l s := pure (.Ok (), ⟨l.writes ++ [s]⟩)

/-- Whether a generated fmt returns Ok on a formatter with # over an empty log, its writes, and
the # of the formatter it returns. -/
def altWrites (fmt : core.fmt.Formatter →
    M (core.result.Result Unit core.fmt.Error × core.fmt.Formatter)) :
    Option (Bool × List String × Bool) :=
  match (fmt { core.fmt.Formatter.ofWriter (⟨[]⟩ : FmtAltLog) with alt := true }).run 20
      (World.init []) with
  | .ok (r, f) _ =>
    (Commonware.Cell.dec (T := FmtAltLog) f.state).map fun l =>
      (r matches .Ok (), l.writes, f.alt)
  | _ => none

-- write!(f, "{:?}", self.inner): Inner sees no #, and f keeps it.
example : altWrites (lean_fmt_alt.outer ⟨⟨⟩⟩) = some (true, ["COMPACT"], true) := by rfl

-- Debug::fmt(&self.0, f) of 42u32 under #: the empty prefix, then the digits.
example : altWrites (lean_fmt_alt.num ⟨42⟩) = some (true, ["", "42"], true) := by rfl
