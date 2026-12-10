#!/usr/bin/env python3
"""Mutants of a generated file that the guard of Core/ExtractedGuard.lean must catch.

 mutant                                             expected
 one letI of a call names no instance (inferInstance) the file fails: Lean's search finds none
 one (self := N) of a method call removed            the file fails: Lean's search finds none
 an instance of a Rust class added, not hidden       the file fails at extracted_end
 a use of hash, whose class Hashable is not open     the file fails at extracted_end: no row of
                                                     guard.rs OPEN_CLASSES lists the class
 a use of a class declared under Commonware that     the file fails at extracted_end: no row of
   MODEL_CLASSES does not list                         guard.rs MODEL_CLASSES lists the class
 a Cell instance of high priority with an argument   the file fails at extracted_end: a use of
   no code gives, and a use of Cell U64                Cell U64 fell back to the default one
 a second instance of Cell U64 before the guard      the file fails: two instances meet one goal
 decide (a = b) on Bytes inside the guard            the file fails: the DecidableEq that Bytes
                                                     derives compares the pointer, not the bytes
 the same outside the guard                          the file builds: the guard is what refuses
 hand instances of high priority before the guard,   the file builds, and every declaration
   at goals the file uses (Clone, Destruct, TypeEq,  it makes is the same (a digest of all)
   OfNat, Ord)
 the same without the guard, one letI unnamed        the digest differs: the check can see
                                                     a term that Lean's search changed

Each mutant is a copy of commonware_codec/Funs.lean that Lean elaborates against the oleans of
its imports, so the generated modules must be built. Usage: guard_mutants.py LEAN_DIR, with
LAKE the lake command (default lake). Prints one ok or FAIL line per mutant, exits 1 on a FAIL.
"""
import os
import re
import shlex
import subprocess
import sys
import tempfile

LEAN_DIR = sys.argv[1]
LAKE = shlex.split(os.environ.get("LAKE", "lake"))
FILE = os.path.join(LEAN_DIR, "Commonware", "Extracted", "commonware_codec", "Funs.lean")

# The digest of every declaration the file makes, its mutant instances left out.
DIGEST = """
open Lean Elab Command in
run_cmd do
  let mut h : UInt64 := 0
  for (n, ci) in (← getEnv).constants.map₂.toList do
    unless n.toString.startsWith "guardMutant" do
      h := h + mixHash (hash n) (mixHash (hash ci.type) (hash ci.value?))
  logInfo m!"generated digest {h}"
"""

# Hand instances of high priority at goals that the file uses.
HIGH = """
instance (priority := high) guardMutantDrop {T : Type} : core.marker.Destruct T := ⟨fun _ => pure ()⟩
instance (priority := high) guardMutantClone : core.clone.Clone U32 := ⟨fun _ => pure 0⟩
instance (priority := high) guardMutantCast {A B : Type} [Inhabited B] :
    Commonware.Std.TypeEq A B := ⟨fun _ => default⟩
instance (priority := high) guardMutantOfNat {n : Nat} : OfNat U64 n := ⟨0⟩
instance (priority := high) guardMutantOrd : Ord U64 := ⟨fun _ _ => .eq⟩
"""

# A second instance of a class of the models, of the same priority, at a goal its instance
# already meets: the order of the imports would choose.
UNIQUE = """
instance guardMutantCell : Commonware.Cell U64 := inferInstance
"""

EXTRA = "\ninstance guardMutantExtra : core.marker.Destruct Bool := ⟨fun _ => pure ()⟩\n"

# A declaration that takes an instance of a class outside the guard and outside OPEN_CLASSES.
OPEN = "\ndef guardMutantHash (b : Bool) : UInt64 := hash b\n"

# A declaration that takes an instance of a class of the models that MODEL_CLASSES does not list.
MODEL = ("\nclass Commonware.GuardMutantModel (T : Type) where\n  v : T\n"
         "instance guardMutantModelBool : Commonware.GuardMutantModel Bool := ⟨true⟩\n"
         "def guardMutantModelUse : Bool := Commonware.GuardMutantModel.v\n")

# An instance of a class of the models of a higher priority whose argument no code gives: Lean's
# search tries it, fails, and falls back to the instance of default priority.
FALLBACK_DECL = """
class GuardMutantNone (T : Type) : Prop
instance (priority := high) guardMutantFallback {T : Type} [GuardMutantNone T]
    [c : Commonware.Cell T] : Commonware.Cell T := c
"""
FALLBACK_USE = "\ndef guardMutantUseCell : Commonware.Val := Commonware.Cell.enc (5 : U64)\n"

# Uses of instances that the guard hides although Lean has them: the structural DecidableEq of
# Bytes, whose Lean = is not Rust's == (that compares the bytes).
HIDDEN_USES = {
    "bytes_eq": ("import Commonware.Std.BytesRep\n",
                 "\ndef guardMutantBytesEq (a b : Commonware.RawBytes.Bytes) : Bool := decide (a = b)\n",
                 r"Decidable \(a = b\)"),
}

failed = False


def elaborate(text, tmp, name):
    path = os.path.join(tmp, name + ".lean")
    with open(path, "w") as f:
        f.write(text)
    p = subprocess.run(LAKE + ["env", "lean", path], cwd=LEAN_DIR, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def report(ok, name, why):
    global failed
    if ok:
        print(f"ok   guard_{name}")
    else:
        print(f"FAIL guard_{name}: {why}")
        failed = True


def digest(out):
    m = re.search(r"generated digest (\d+)", out)
    return m.group(1) if m else None


def nth_letI(text, pattern, k=0, body=""):
    """The span of the instance name of the k-th letI whose name matches pattern and whose body
    starts with body."""
    found = [m for m in re.finditer(r"\(letI : [^;]*? := ([^;\s()]+); " + re.escape(body), text) if re.search(pattern, m.group(1))]
    if len(found) <= k:
        return None
    return found[k].span(1)


def main():
    text = open(FILE).read()
    if "extracted_no_search" not in text or not text.rstrip().endswith("extracted_end"):
        report(False, "file", f"{FILE} does not run under the guard")
        return
    with tempfile.TemporaryDirectory() as tmp:
        rc, out = elaborate(text + DIGEST, tmp, "base")
        base = digest(out)
        report(rc == 0 and base is not None, "base", "the generated file with the digest does not elaborate")
        if base is None:
            return
        # One instance name of a call removed: generated, hand, destructor, then (self := N).
        for name, pattern in [("letI_generated", "\u00ab"), ("letI_hand", r"^inst"), ("letI_destructor", r"instDestruct|Destruct\.none")]:
            span = nth_letI(text, pattern)
            if span is None:
                report(False, name, "no such letI in the file")
                continue
            mutant = text[: span[0]] + "inferInstance" + text[span[1] :]
            rc, out = elaborate(mutant, tmp, name)
            report(rc != 0 and "failed to synthesize" in out, name, "the file builds without the name")
        m = re.search(r" \(self := [^()\s]+\)", text)
        if m is None:
            report(False, "self", "no (self := N) in the file")
        else:
            rc, out = elaborate(text[: m.start()] + text[m.end() :], tmp, "self")
            report(rc != 0 and "failed to synthesize" in out, "self", "the file builds without the name")
        # An instance of a Rust class that the file does not hide.
        cut = text.rstrip().rfind("extracted_end")
        rc, out = elaborate(text[:cut] + EXTRA + text[cut:], tmp, "extra")
        report(rc != 0 and "stay visible" in out, "extra", "an instance of the file stays visible and the file builds")
        # An instance of a class that no row of OPEN_CLASSES lists.
        rc, out = elaborate(text[:cut] + OPEN + text[cut:], tmp, "open")
        report(rc != 0 and "OPEN_CLASSES and MODEL_CLASSES do not list" in out, "open", f"a use of Hashable is accepted: {out[-300:]}")
        # An instance of a class of the models that no row of MODEL_CLASSES lists.
        rc, out = elaborate(text[:cut] + MODEL + text[cut:], tmp, "model")
        report(rc != 0 and "OPEN_CLASSES and MODEL_CLASSES do not list" in out, "model", f"a use of an unlisted class of the models is accepted: {out[-300:]}")
        # A use of an instance that Lean's search fell back to from one of a higher priority.
        at = text.index("extracted_no_search")
        rc, out = elaborate(text[:at] + FALLBACK_DECL + text[at:cut] + FALLBACK_USE + text[cut:], tmp, "fallback")
        report(rc != 0 and "fell back" in out, "fallback", f"a fallback is accepted: {out[-300:]}")
        # Instances the guard hides: a use fails inside the guard and elaborates without it.
        for name, (imports, use, goal) in HIDDEN_USES.items():
            rc, out = elaborate(imports + text[:cut] + use + text[cut:], tmp, name)
            failed_at = re.search(r"failed to synthesize[^\n]*\n\s*([^\n]*)", out)
            report(rc != 0 and failed_at is not None and re.search(goal, failed_at.group(1).strip()) is not None, name, f"a use of a hidden instance elaborates under the guard, or fails elsewhere: {out[-300:]}")
            open_text = re.sub(r"(?m)^extracted_no_search.*$|^extracted_end$", "", imports + text + use)
            rc, out = elaborate(open_text, tmp, name + "_open")
            report(rc == 0, name + "_open", f"the use does not elaborate without the guard either: {out[-300:]}")
        # A second instance of a class of the models: the guard refuses the overlap.
        at = text.index("extracted_no_search")
        rc, out = elaborate(text[:at] + UNIQUE + text[at:], tmp, "unique")
        report(rc != 0 and "meet one goal" in out, "unique", "a second instance of Cell U64 is accepted")
        # Hand instances of high priority before the guard: the same declarations.
        rc, out = elaborate(text[:at] + HIGH + text[at:] + DIGEST, tmp, "high")
        report(rc == 0 and digest(out) == base, "high", f"rc {rc}, digest {digest(out)} against {base}")
        # Without the guard, one destructor letI left to the search: the digest sees the change.
        # The letI of a drop: its instance is in the term, so a change of it shows.
        span = nth_letI(text, r"instDestruct|Destruct\.none", body="core.mem.drop_glue)")
        if span is None:
            report(False, "control", "no letI of a drop in the file")
        else:
            open_text = text[: span[0]] + "inferInstance" + text[span[1] :]
            open_text = re.sub(r"(?m)^extracted_no_search.*$|^extracted_end$", "", open_text)
            at = open_text.index("set_option")
            rc, out = elaborate(open_text[:at] + HIGH + open_text[at:] + DIGEST, tmp, "control")
            report(rc == 0 and digest(out) not in (None, base), "control", f"rc {rc}, digest {digest(out)} against {base}")


main()
sys.exit(1 if failed else 0)
