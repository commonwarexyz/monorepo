import Commonware.Differential.Clauses
import Commonware.Core.BundleCheck

/-!
# The page of the interface clauses

`#clauses_page` writes or checks `differential/CLAUSES.md`: the rows of `Clauses.lean` with the
counts of the last run of `differential/run.sh`, which keeps them in
`differential/clauses-tally.txt`. So the page changes with the rows at once, and its counts
with each run. The command fails while a row without a note states an outcome that neither a
counted case nor a reason covers, or keeps a reason for an outcome a case reaches.

```text
 written by                 when                            from
 verification/lean/         every run, with the other       the rows and the tally on disk
   reports.sh               reports
 differential/run.sh        after the async cases and the   the rows and the tally of the
                            buffer programs pass            run, which replaces the old one
 lake build                 checks the page when this
                            module or an import changes
```

`#check_clause_counts "file"` checks the sentence of the file that counts the stated clauses
that no case judges, by the kinds of `unjudgedKinds`. Core/LibraryChecks.lean runs it on
README.md, so a row that changes the count fails the build until the sentence says it.
-/

namespace Commonware.Differential.ClausesPage

open Lean Elab Command Clauses

/-- The tally of the last run, as `run.sh` keeps it. -/
def tallyPath : String := "../differential/clauses-tally.txt"

/-- The page. -/
def pagePath : String := "../differential/CLAUSES.md"

/-- `#clauses_page` writes `CLAUSES.md` from the rows and the tally on disk when
`COMMONWARE_WRITE_REPORTS` is set, else fails when the page differs. -/
elab "#clauses_page" : command => do
  let text ← try IO.FS.readFile tallyPath catch _ =>
    throwError "clauses page: {tallyPath} is missing. Run verification/differential/run.sh"
  let tally ← match parseTally text with
    | .ok t => pure t
    | .error e => throwError "clauses page: {tallyPath}: {e}"
  let gaps := gaps tally
  unless gaps.isEmpty do
    throwError m!"clauses page: {"\n".intercalate gaps}"
  Commonware.BundleGuard.syncFile pagePath ("\n".intercalate (page tally) ++ "\n")

/-- A number below a hundred in words, else in digits. -/
def numberWord (n : Nat) : String :=
  let ones := #["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
    "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen",
    "eighteen", "nineteen"]
  let tens := #["", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty",
    "ninety"]
  if n < 20 then ones[n]!
  else if n < 100 then tens[n / 10]! ++ (if n % 10 == 0 then "" else "-" ++ ones[n % 10]!)
  else toString n

/-- A word with its first letter upper case. -/
def capital (s : String) : String :=
  match s.toList with
  | c :: cs => String.ofList (c.toUpper :: cs)
  | [] => s

/-- The stated rows that no case judges: their note starts with `not judged`. -/
def unjudged : List Row := table.filter fun r => r.stated && r.note.startsWith "not judged"

/-- A kind of stated rows that no case judges, as the sentence of README.md names it. -/
structure Kind where
  phrase : String
  holds : Row → Bool
  /-- Whether the sentence names the clauses of the kind after the phrase. -/
  named : Bool := false

/-- The tokens of the steps of a row. -/
def toks (r : Row) : List String := r.steps.map (·.2)

/-- The kinds. Each row of `unjudged` is of exactly one kind, and each kind has a row. -/
def unjudgedKinds : List Kind := [
  { phrase := "of `Metadata::start_sync` and the await of its handle"
    holds := fun r => r.spec.startsWith "Metadata." && (toks r).all (· == "start_sync") },
  { phrase := "of `read_range` and `read_tail` of the paged writer"
    holds := fun r => r.spec == "Paged.Spec" && (toks r).all fun t =>
      ["read_range", "read_tail", "healthy read_range", "healthy read_tail"].contains t },
  { phrase := "of `read_up_to` of the paged writer and its sealed handle"
    holds := fun r => r.spec == "Paged.Spec" &&
      (toks r).all fun t => t == "read_up_to" || t == "sealed_read_up_to" },
  { phrase := "of `Sealed::replay` and `Replay`"
    holds := fun r => r.spec == "Paged.Spec" && (toks r).all fun t =>
      t == "sealed_replay" || t.startsWith "replay_" },
  { phrase := "that pin the torn exception of the journal", named := true
    holds := fun r => r.spec == "Journal.Spec" && r.clause.endsWith "torn_pin" }]

/-- The words of a text, separated by single spaces. -/
def words (s : String) : String :=
  " ".intercalate (((s.splitOn "\n").flatMap (·.splitOn " ")).filter (!·.isEmpty))

/-- The sentence that counts the stated clauses no case judges, by kind, or why the kinds do
not cover the rows. -/
def unjudgedSentence : Except String String := do
  for r in unjudged do
    match (unjudgedKinds.filter (·.holds r)).length with
    | 1 => pure ()
    | 0 => throw s!"the row {r.spec} {r.clause} is of no kind of unjudgedKinds: add one"
    | _ => throw s!"the row {r.spec} {r.clause} is of more than one kind of unjudgedKinds"
  let mut parts : List String := []
  for k in unjudgedKinds do
    let rows := unjudged.filter k.holds
    if rows.isEmpty then throw s!"no row is of the kind \"{k.phrase}\": delete it"
    let names := ", ".intercalate (rows.map fun r => s!"`{r.clause}`")
    parts := parts ++ [s!"the {numberWord rows.length} {k.phrase}" ++
      (if k.named then s!" ({names})" else "")]
  let list := match parts.reverse with
    | [] => ""
    | [p] => p
    | last :: before => ", ".intercalate before.reverse ++ ", and " ++ last
  let count := capital (numberWord unjudged.length)
  let noMutant := unjudged.all (·.mutant.startsWith "none")
  return s!"{count} stated clauses have no case that judges them" ++
    (if noMutant then " and no mutant" else "") ++ s!": {list}."

/-- What a page writes before the count of the stated clauses that no case judges. -/
def countPhrase : String := "stated clauses have no case that judges them"

/-- `#check_clause_counts "file"`: the file holds `unjudgedSentence`, and each other mention of
the count says the same number or `Some`. Line breaks count as spaces. -/
elab "#check_clause_counts " path:str : command => do
  let path := path.getString
  let text ← try IO.FS.readFile path catch _ => throwError "clause counts: {path} is missing"
  let text := words text
  let want ← match unjudgedSentence with
    | .ok s => pure s
    | .error e => throwError "clause counts: {e}"
  unless (text.splitOn want).length > 1 do
    logError m!"clause counts: {path} does not hold the sentence that counts the clauses no \
      case judges (Differential/ClausesPage.lean). It reads now:\n{want}"
  let n := numberWord unjudged.length
  let pieces := text.splitOn countPhrase
  for p in pieces.dropLast do
    let before := ((p.splitOn " ").filter (!·.isEmpty)).getLast?.getD ""
    unless [n, capital n, "Some", "some"].contains before do
      logError m!"clause counts: {path} says \"{before} {countPhrase}\", where the rows count {n}"

end Commonware.Differential.ClausesPage

#clauses_page
