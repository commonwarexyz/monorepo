import Commonware.Core.SorryGuard

/-!
# Names that the hand-written pages mention

README.md, DESIGN.md and TRUST.md name files, keys of targets.toml, Lean declarations and
sections of DESIGN.md. When one of them is renamed or deleted, the page turns false and no
proof notices. So `#check_doc_mentions` reads each page and fails on every mention that the tree
does not have:

```text
 mention                                       found when
 a word that ends in .lean .rs .md .toml .sh   a file of the repository has a path that ends
   .txt .allow .py .patch .tsv                 with it at a separator: Core/World.lean,
                                               runtime/src/lib.rs, drops2.rs
 a word with an underscore in backticks, in a  verification/targets.toml has a line that
   sentence that names targets.toml            starts with the word and " ="
 a dotted word that starts with a capital      a constant, a module or a namespace of the
   letter: Prog.death_covered                  environment ends with it at a dot
 DESIGN.md followed by a section number,       DESIGN.md has a heading with that number
   with or without the word section
```

A word that names something outside this repository (a file of Rust's own library, of another
crate or of herd7) or a dotted word that names no declaration is listed in `outside` with
why. Core/LibraryChecks.lean runs the check, so the environment holds every module of the
library, and verification/lean/reports.sh runs that file. Core/DocMentionsTest.lean shows that
each kind of stale mention fails.
-/

namespace Commonware.DocMentions

open Lean Elab Command

/-- Words that have the shape of a mention and name nothing of this repository, with why. -/
def outside : List (String × String) :=
  ["rc11.cat"].map (·, "herd7's model of RC11, which verification/rc11 compares with") ++
  ["buf_mut.rs", "buf_impl.rs", "bytes_mut.rs"].map (·, "a file of the bytes crate") ++
  ["oneshot.rs"].map (·, "a file of the tokio crate") ++
  ["src/macros/select.rs"].map (·, "a file of the futures crate") ++
  ["Trait.method", "Trait.method'mut", "Self.Trait", "Type.field", "Type.mk", "Type.Variant",
    "Trait.m.default", "T.add", "T.as_ref_at", "T.Future.poll", "D.instDestruct", "D.await",
    "X.poll", "Out._0", "Out._1"].map (·, "a schematic name: a pattern of the names that the " ++
    "extractor gives, with a placeholder for the type, trait or field")

/-- Path prefixes of the sources of Rust's own library, which the pages cite by their path in
the toolchain. -/
def toolchainPrefixes : List String := ["core/src/", "alloc/src/", "std/src/"]

/-- The endings of a word that names a file. -/
def fileEndings : List String :=
  [".lean", ".rs", ".md", ".toml", ".sh", ".txt", ".allow", ".py", ".patch", ".tsv"]

/-- The names of files that have none of those endings. -/
def fileNames : List String := ["Cargo.lock"]

/-- A character that a mention can hold. -/
def mentionChar (c : Char) : Bool :=
  c.isAlphanum || c == '_' || c == '.' || c == '/' || c == '-' || c == '\'' || c == '?' ||
    c == '!'

/-- The text without the dots, quotes and marks at its end, and without "./", "../" and "/" at
its start. -/
partial def trimWord (w : String) : String :=
  let cs := (w.toList.reverse.dropWhile fun c => c == '.' || c == '\'' || c == '!').reverse
  let s := String.ofList cs
  if s.startsWith "./" then trimWord (String.ofList (cs.drop 2))
  else if s.startsWith "../" then trimWord (String.ofList (cs.drop 3))
  else if s.startsWith "/" then trimWord (String.ofList (cs.drop 1))
  else s

/-- The words of a line made of the characters of a mention. -/
def words (line : String) : Array String := Id.run do
  let mut out := #[]
  let mut cur : List Char := []
  for c in line.toList ++ [' '] do
    if mentionChar c then cur := c :: cur
    else
      unless cur.isEmpty do out := out.push (trimWord (String.ofList cur.reverse))
      cur := []
  return out.filter (!·.isEmpty)

/-- The word names a file. -/
def isFileWord (w : String) : Bool :=
  fileNames.contains w || fileEndings.any fun e => w.endsWith e && w.length > e.length

/-- The word has the shape of a Lean name of two parts or more that starts with a capital
letter. -/
def isLeanWord (w : String) : Bool :=
  let parts := w.splitOn "."
  !isFileWord w && !w.contains '/' && parts.length ≥ 2 &&
    ((w.toList.head?.map Char.isUpper).getD false) &&
    parts.all fun p => match p.toList with
      | c :: _ => c.isAlpha || c == '_'
      | [] => false

/-- The word has the shape of a key of targets.toml. -/
def isKeyWord (w : String) : Bool :=
  w.contains '_' && ((w.toList.head?.map Char.isLower).getD false) &&
    w.toList.all fun c => c.isLower || c.isDigit || c == '_'

/-- The section numbers that follow each "DESIGN.md" of a text, with or without the word
"section" and a comma between them. -/
def sectionRefs (text : String) : Array String := Id.run do
  let mut out := #[]
  for part in (text.splitOn "DESIGN.md").drop 1 do
    let mut cs := part.toList
    if cs.take 2 == [',', ' '] then cs := cs.drop 2
    if cs.take 1 == [' '] then cs := cs.drop 1
    if String.ofList (cs.take 8) == "section " then cs := cs.drop 8
    let num := cs.takeWhile fun c => c.isDigit || c == '.'
    let num := (num.reverse.dropWhile (· == '.')).reverse
    if !num.isEmpty && (num.head?.map Char.isDigit).getD false then
      out := out.push (String.ofList num)
  return out

/-- What the tree has: the endings of the paths of its files, the keys of targets.toml, the
endings of the names of the library, the section numbers of DESIGN.md, and the environment. -/
structure Tree where
  files : Std.HashSet String
  keys : Std.HashSet String
  names : Std.HashSet String
  sections : Std.HashSet String
  env : Environment

/-- Every path of a file of the repository at `root`, relative to it, and each of its endings
at a separator. -/
def fileEndingsOf (root : System.FilePath) : IO (Std.HashSet String) := do
  let skip := ["target", ".git", ".lake", "node_modules"]
  let paths ← root.walkDir fun p => pure !(skip.contains (p.fileName.getD ""))
  let rootText := root.toString ++ "/"
  let mut out : Std.HashSet String := {}
  for p in paths do
    let s := p.toString
    let rel := if s.startsWith rootText then String.ofList (s.toList.drop rootText.length) else s
    let parts := rel.splitOn "/"
    for i in [0:parts.length] do
      out := out.insert ("/".intercalate (parts.drop i))
  return out

/-- The keys of targets.toml: the words in front of " =" at the start of a line. -/
def keysOf (text : String) : Std.HashSet String := Id.run do
  let mut out : Std.HashSet String := {}
  for l in text.splitOn "\n" do
    match l.splitOn " =" with
    | k :: _ :: _ => if k.toList.all fun c => c.isLower || c.isDigit || c == '_' then
        out := out.insert k
    | _ => pure ()
  return out

/-- The section numbers of the headings of DESIGN.md: "## 4. Title" gives 4, "### 4.4 Title"
gives 4.4. -/
def sectionsOf (text : String) : Std.HashSet String := Id.run do
  let mut out : Std.HashSet String := {}
  for l in text.splitOn "\n" do
    let rest := (l.toList.dropWhile (· == '#'))
    unless rest.length < l.length do continue
    let num := (rest.dropWhile (· == ' ')).takeWhile fun c => c.isDigit || c == '.'
    let num := (num.reverse.dropWhile (· == '.')).reverse
    unless num.isEmpty do out := out.insert (String.ofList num)
  return out

/-- Every ending at a dot of the names of the constants and the modules of the library, and the
beginnings of module names. -/
def namesOf (env : Environment) : Std.HashSet String := Id.run do
  let mut out : Std.HashSet String := {}
  let ends (n : Name) : List String :=
    let cs := n.components.map toString
    (List.range cs.length).map fun i => ".".intercalate (cs.drop i)
  for h : i in [0:env.header.moduleNames.size] do
    let m := env.header.moduleNames[i]
    unless (`Commonware).isPrefixOf m do continue
    let cs := m.components.map toString
    for k in [1:cs.length + 1] do
      for e in ends ((cs.take k).foldl (fun n s => Name.str n s) .anonymous) do
        out := out.insert e
    let some md := env.header.moduleData[i]? | continue
    for c in md.constNames do
      for e in ends (privateToUserName c) do out := out.insert e
  return out

/-- The tree of the repository whose package directory is the working directory. -/
def loadTree : CommandElabM Tree := do
  let env ← getEnv
  let design ← IO.FS.readFile "../DESIGN.md"
  let keys := keysOf (← IO.FS.readFile "../targets.toml")
  let files ← fileEndingsOf "../.."
  let tree : Tree := {
    files := files
    keys := keys
    names := namesOf env
    sections := sectionsOf design
    env := env }
  return tree

/-- The word names a namespace of the environment: a constant has a name that starts with it
and a dot. -/
def isNamespace (env : Environment) (w : String) : Bool :=
  env.constants.map₁.toList.any fun (c, _) => (toString c).startsWith (w ++ ".")

/-- The mentions of a page that the tree does not have, each with the number of its line (of
the first line of its paragraph for a key and a section). -/
def missing (t : Tree) (text : String) : Array (Nat × String) := Id.run do
  let lines := (text.splitOn "\n").toArray
  let mut out := #[]
  -- Files and Lean names, line by line.
  for h : i in [0:lines.size] do
    for w in words lines[i] do
      if outside.any (·.1 == w) then continue
      if isFileWord w then
        unless t.files.contains w || toolchainPrefixes.any (w.startsWith ·) do
          out := out.push (i + 1, s!"no file of the repository ends with {w}")
      else if isLeanWord w then
        let moduleFile := (w.replace "." "/") ++ ".lean"
        unless t.names.contains w || t.env.contains w.toName || t.files.contains moduleFile ||
            isNamespace t.env w do
          out := out.push (i + 1, s!"no declaration, module or namespace ends with {w}")
  -- Keys of targets.toml and sections of DESIGN.md, paragraph by paragraph.
  let mut para : Array String := #[]
  let mut start := 0
  for h : i in [0:lines.size + 1] do
    let l := if h : i < lines.size then lines[i] else ""
    if l.trimAscii.isEmpty then
      let joined := " ".intercalate para.toList
      for s in joined.splitOn ". " do
        unless (s.splitOn "targets.toml").length > 1 do continue
        let ticks := (s.splitOn "`").toArray
        for h : k in [0:ticks.size] do
          let w := ticks[k]
          if k % 2 == 1 && isKeyWord w && !t.keys.contains w then
            out := out.push (start + 1, s!"targets.toml has no key {w}")
      for n in sectionRefs joined do
        unless t.sections.contains n do
          out := out.push (start + 1, s!"DESIGN.md has no section {n}")
      para := #[]
      start := i + 1
    else
      if para.isEmpty then start := i
      para := para.push l
  return out

/-- The parts of a type of the library that a page describes: the constructors of an inductive
type, or the fields of a structure, each by its last component. -/
def partsOf (env : Environment) (n : Name) : Array String :=
  let last (c : Name) : String := match c with
    | .str _ s => s
    | _ => toString c
  match env.find? n with
  | some (.inductInfo i) =>
    if isStructure env n then (getStructureFields env n).map last
    else i.ctors.toArray.map last
  | _ => #[]

/-- `#check_doc_parts "page" T ..` fails for each constructor of an inductive type `T`, or field
of a structure `T`, that is no word of the page, and for a `T` that is neither. So a page that
lists the parts of a type of Core lists each of them, also one added later. -/
elab "#check_doc_parts " page:str ts:(ppSpace ident)+ : command => do
  let env ← getEnv
  let path := page.getString
  let text ← try IO.FS.readFile path catch _ => throwError "doc parts: {path} is missing"
  let ws : Std.HashSet String := (text.splitOn "\n").foldl
    (fun acc l => (words l).foldl (·.insert ·) acc) {}
  for t in ts do
    let parts := partsOf env t.getId
    if parts.isEmpty then logErrorAt t m!"doc parts: {t.getId} is no inductive type or structure"
    for p in parts do
      unless ws.contains p do
        logErrorAt t m!"{path}: {t.getId} has the part {p}, which the page does not name"

/-- `#check_doc_mentions "page" ..` fails on every mention of a page, read relative to the
package directory, that the tree does not have. -/
elab "#check_doc_mentions " pages:str+ : command => do
  let t ← loadTree
  for page in pages do
    let path := page.getString
    let text ← try IO.FS.readFile path catch _ => throwError "doc mentions: {path} is missing"
    for (line, what) in missing t text do
      logError m!"{path}:{line}: {what}"

end Commonware.DocMentions
