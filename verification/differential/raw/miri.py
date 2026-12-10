#!/usr/bin/env python3
"""Miri as an independent judge of the raw memory programs (raw/programs.rs).

Usage: raw/miri.py <dir> [cases-per-program]

The expected result of a case of <dir>/raw.txt is the native run of the program, ub for a
program named ub_*, or the native run of the defined pair of a program named alias_*: the native
side runs neither (src/pure/raw.rs). raw/check.sh writes the
generated Lean's result of each case to <dir>/raw-lean.txt. This script runs the first cases of
each program under Miri (raw/miri, a crate of std alone) in four configurations and judges each
case. It fails when a program of raw/eval.rs has no case. It first judges the lines of
raw/miri-selftest.txt, wrong expectations with the verdict each must get, and fails unless each
gets it. It writes <dir>/miri.tsv (a row per case) and
<dir>/miri.md (the section of COVERAGE.md that run.sh appends), prints one summary line, and fails
on any case it does not judge agree or outside the model.

 configuration    MIRIFLAGS                                  role
 none             -Zmiri-disable-stacked-borrows + JUDGE     the rules the model has
 stacked          JUDGE (Stacked Borrows, Miri's default)    those and an aliasing model
 tree             -Zmiri-tree-borrows + JUDGE                those and another aliasing model
 stock            (none)                                     shown, never judged

 JUDGE = -Zmiri-recursive-validation -Zmiri-ignore-leaks

 verdict                         when
 agree                           Lean = expected, and every judged configuration gives the
                                 expected value, or reports UB where ub is expected
 outside the model: aliasing     an alias_* program, Lean = expected = the value under none,
                                 and stacked or tree reports UB: only an aliasing model sees it
 disagree                        anything else, a refusal, a timeout or a failed run included
"""

import os
import re
import subprocess
import sys
from collections import OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.join(HERE, "miri")
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
TARGET = os.environ.get("RAW_MIRI_TARGET_DIR",
                        os.path.join(REPO, "target", "verification", "raw-miri"))
TIMEOUT = 300

JUDGE = "-Zmiri-recursive-validation -Zmiri-ignore-leaks"
CONFIGS = [
    ("none", "-Zmiri-disable-stacked-borrows " + JUDGE),
    ("stacked", JUDGE),
    ("tree", "-Zmiri-tree-borrows " + JUDGE),
    ("stock", ""),
]
JUDGED = ["none", "stacked", "tree"]


def channel():
    """The pinned toolchain of raw/miri/rust-toolchain.toml."""
    with open(os.path.join(CRATE, "rust-toolchain.toml")) as f:
        m = re.search(r'^channel = "([^"]+)"', f.read(), re.M)
    if not m:
        sys.exit("raw/miri/rust-toolchain.toml names no channel")
    return m.group(1)


def norm(msg):
    """A message of Miri without the numbers of its allocations and tags."""
    msg = re.sub(r"alloc[0-9]+", "alloc", msg)
    return re.sub(r"<[0-9]+>", "<tag>", msg).strip()


def run(ch, words, flags):
    """Miri's verdict on one case: (kind, detail). kind is ok (detail: the result), ub (detail:
    Miri's message), leak (detail: the result before the leak report), refused, timeout or
    broken."""
    env = dict(os.environ, MIRIFLAGS=flags, CARGO_TARGET_DIR=TARGET)
    env.pop("RUSTC_WRAPPER", None)
    cmd = ["cargo", "+" + ch, "miri", "run", "--quiet", "--manifest-path",
           os.path.join(CRATE, "Cargo.toml"), "--"] + words
    try:
        p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return ("timeout", "after %d s" % TIMEOUT)
    out = p.stdout + "\n" + p.stderr
    m = re.search(r"^error: Undefined Behavior: (.*)$", out, re.M)
    if m:
        return ("ub", norm(m.group(1)))
    m = re.search(r"^error: unsupported operation: (.*)$", out, re.M)
    if m:
        return ("refused", norm(m.group(1)))
    res = re.search(r"^result (.*)$", p.stdout, re.M)
    if res and re.search(r"^error: memory leaked", out, re.M):
        return ("leak", res.group(1))
    if p.returncode == 0 and res:
        return ("ok", res.group(1))
    errs = [l for l in out.splitlines() if l.startswith("error")][:2]
    return ("broken", norm("; ".join(errs) or "exit %d" % p.returncode))


def judge(prog, expected, lean, v):
    """The verdict of a case of program `prog` from its expected result, the Lean's result (None:
    not compared) and Miri's verdicts by configuration. Only an alias_* program may be outside
    the model: a report of a borrow model on any other program is a disagreement."""
    if lean is not None and lean != expected:
        return "disagree"
    if expected == "ub":
        return "agree" if all(v[c][0] == "ub" for c in JUDGED) else "disagree"
    if v["none"] != ("ok", expected):
        return "disagree"
    others = [v[c] for c in JUDGED if c != "none"]
    if all(o == ("ok", expected) for o in others):
        return "agree"
    if prog.startswith("alias_") and all(o == ("ok", expected) or o[0] == "ub" for o in others):
        return "outside the model: aliasing"
    return "disagree"


def programs():
    """The programs that raw/eval.rs runs: the name of each arm of its match."""
    with open(os.path.join(HERE, "eval.rs")) as f:
        return re.findall(r'^\s*\("([a-z_]+)", \[', f.read(), re.M)


def parse(line):
    """(program, argument words, expected) of a line of raw.txt, or None."""
    if " = " not in line:
        return None
    left, expected = line.split(" = ", 1)
    words = left.split()
    if not words:
        return None
    return words[0], words[1:], expected.strip()


def cell(kind, detail):
    if kind == "ok":
        return "ok"
    if kind == "leak":
        return "ok, then a leak report"
    return "%s: `%s`" % (kind, detail.replace("|", "/").replace("`", "'"))


# Verdicts of Miri given to the judge directly, with the verdict it must give: a report of a
# borrow model is outside the model for an alias_* program only.
JUDGE_SELF_TEST = [
    ("alias_read_write", {"none": ("ok", "7"), "stacked": ("ub", "x"), "tree": ("ok", "7")},
     "outside the model: aliasing"),
    ("write_read", {"none": ("ok", "7"), "stacked": ("ub", "x"), "tree": ("ok", "7")},
     "disagree"),
    ("slice_mut", {"none": ("ok", "7"), "stacked": ("ok", "7"), "tree": ("ub", "x")},
     "disagree"),
]


def self_test(ch):
    """The verdicts of JUDGE_SELF_TEST, then each line of raw/miri-selftest.txt must get the
    verdict that it names."""
    bad = 0
    n = 0
    for prog, v, want in JUDGE_SELF_TEST:
        got = judge(prog, "7", None, v)
        n += 1
        if got != want:
            bad += 1
            print("miri self-test: %s %s: wanted %s, got %s" % (prog, v, want, got))
    with open(os.path.join(HERE, "miri-selftest.txt")) as f:
        for raw in f:
            raw = raw.rstrip("\n")
            if not raw or raw.startswith("#"):
                continue
            want, line = raw.split("\t", 1)
            prog, words, expected = parse(line)
            v = {c: run(ch, [prog] + words, flags) for c, flags in CONFIGS if c in JUDGED}
            got = judge(prog, expected, None, v)
            n += 1
            if got != want:
                bad += 1
                print("miri self-test: %s: wanted %s, got %s (%s)" % (line, want, got, v))
    print("  miri self-test: %d lines, %d wrong" % (n, bad))
    return bad == 0


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: raw/miri.py <dir with raw.txt and raw-lean.txt> [cases-per-program]")
    d = sys.argv[1]
    per = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    ch = channel()
    if not self_test(ch):
        sys.exit("raw/miri.py: the judge does not give the self-test's verdicts")
    lean = {}
    with open(os.path.join(d, "raw-lean.txt")) as f:
        for l in f:
            k, _, r = l.rstrip("\n").partition("\t")
            lean[int(k)] = r
    picked = OrderedDict()
    with open(os.path.join(d, "raw.txt")) as f:
        for i, l in enumerate(f, 1):
            c = parse(l.rstrip("\n"))
            if c and len(picked.setdefault(c[0], [])) < per:
                picked[c[0]].append((i,) + c)
    # Every program has a judged case, so the stage judges each program the native side runs.
    unjudged = [p for p in programs() if p not in picked]
    if unjudged:
        sys.exit("raw/miri.py: raw.txt has no case of %s" % ", ".join(unjudged))
    rows = []
    for prog, cases in picked.items():
        for (i, p, words, expected) in cases:
            v = {c: run(ch, [p] + words, flags) for c, flags in CONFIGS}
            rows.append((i, p, " ".join(words), expected, lean.get(i, "?"), v,
                         judge(p, expected, lean.get(i, "?"), v)))
    with open(os.path.join(d, "miri.tsv"), "w") as f:
        f.write("line\tprogram\targuments\texpected\tlean\t" +
                "\t".join(c for c, _ in CONFIGS) + "\tverdict\n")
        for (i, p, a, e, l, v, j) in rows:
            cols = [str(i), p, a, e, l] + ["%s %s" % v[c] for c, _ in CONFIGS] + [j]
            f.write("\t".join(cols) + "\n")
    counts = OrderedDict((k, 0) for k in ["agree", "outside the model: aliasing", "disagree"])
    for r in rows:
        counts[r[6]] += 1
    summary = ("raw programs under Miri %s: %d programs, %d cases (the first %d of each), " %
               (ch, len(picked), len(rows), per) +
               ", ".join("%d %s" % (n, k) for k, n in counts.items()))
    md = ["", "## Raw memory programs judged by Miri", "",
          "Written by raw/miri.py, which run.sh runs after raw/check.sh. Miri is a test judge: an "
          "interpreter that reports the undefined behaviour it detects on the runs it makes. It is "
          "not the language contract, which no tool implements whole. Its borrow models "
          "(Stacked Borrows, its default, and Tree Borrows) check aliasing rules, and the model "
          "has none (Core/RawMem.lean). The program alias_read_write breaks the documented "
          "safety contract of slice::from_raw_parts_mut, so in Rust it is undefined behaviour: "
          "the Rust side does not run it, its expected result is the native result of its "
          "defined pair slice_read_write, and the model gives it that value. A case of an "
          "alias_* program that only a borrow model "
          "reports is outside the model: aliasing. On any other program such a report is a "
          "disagreement. "
          "raw/miri.py explains the "
          "configurations and the verdicts.", "",
          "```text", summary, "```", "",
          "| program | class | cases | expected | Lean | no borrow model | Stacked Borrows | "
          "Tree Borrows | Miri's defaults | verdict |",
          "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for prog in picked:
        rs = [r for r in rows if r[1] == prog]
        cls = ("ub" if prog.startswith("ub_") else
               "alias" if prog.startswith("alias_") else "defined")
        exp = "ub" if all(r[3] == "ub" for r in rs) else "the native result"
        ln = "same" if all(r[4] == r[3] for r in rs) else "differs"
        cols = []
        for c, _ in CONFIGS:
            first = rs[0][5][c]
            same = all(r[5][c][0] == first[0] for r in rs)
            okv = all(r[5][c] == ("ok", r[3]) for r in rs)
            if okv:
                cols.append("ok")
            elif not same:
                cols.append("mixed, see miri.tsv")
            elif first[0] == "ok":
                cols.append("ok, another value")
            else:
                cols.append(cell(*first))
        verdicts = sorted(set(r[6] for r in rs))
        md.append("| `%s` | %s | %d | %s | %s | %s | %s |" %
                  (prog, cls, len(rs), exp, ln, " | ".join(cols), ", ".join(verdicts)))
    with open(os.path.join(d, "miri.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print("  " + summary)
    if counts["disagree"]:
        for r in rows:
            if r[6] == "disagree":
                print("disagree: %s %s = %s, Lean %s, Miri %s" % (r[1], r[2], r[3], r[4], r[5]))
        sys.exit(1)


if __name__ == "__main__":
    main()
