#!/usr/bin/env python3
"""Fill HANDOFF.md's arm table and lost-items list, and write arms-tmp-bench.tsv, for the tmp-bench kit."""
import json, os, re, subprocess, sys

PORT2 = "/workspace/perf/port2"
TB = "/workspace/rebuild/tb"
KIT = sys.argv[1]
DRAFT = sys.argv[2]
K, P = "fd7d2b62b290a99fd6b26dcdfa9fc47425f17595", "c7e376bb21c89402d4c130f03792925d94f84f63"

# name, branch suffix, commit, base, built from, what it is, package item
ARMS = [
    ("K", "k", K, "refactoring stack tip (merged)", "recorded commit", "control: the scheduler before #5634", "baseline"),
    ("K2", None, K, "same commit as K", "recorded commit, built separately", "A/A control: sizes each cell's noise floor", "control"),
    ("Pa", "pa", "50b38f7061334748c287ba6a7a42fff6d2c8fe39", "K", "#5634 commit 1 ported (review/port2/PORT.md)", "(a) lone spawns move to a searching worker", "**lone-spawn mark**"),
    ("Pab", "pab", "451547c2fbeebbd35c5cbc90c1746fcff3e9b795", "Pa", "#5634 commit 2 ported", "+ (b) hand the oldest stolen runnable to the thief", "dropped (hand-over)"),
    ("Pabc", "pabc", "da85d2c388c78b4ba9a5c1acf61a8ec6813a417b", "Pab", "#5634 commit 3 ported", "+ (c) busy workers take a larger global share", "dropped (busy share)"),
    ("P", "p", P, "Pabc", "#5634 commit 4 ported", "+ (d) skip empty wakes after an emptying steal: all of #5634", "reference"),
    ("P5910", "p5910", "607578a3e2390ccb00e6ad58f30f8cf2ec18805c", "P", "#5910 ported (review/port2/PORT.md)", "+ #5910 wake an idle worker in the caller's cache domain", "#5910 (hold)"),
    ("X1", "x1", None, "P", "rebuild/scripts/x1a-e.py, parkfix.py", "(d) replaced by D, the gate on every last return of a search count", "**simpler gate**"),
    ("X2", "x2", None, "P", "x2a-d.py, parkfix.py", "X1 without (b)", "**simpler gate**, no hand-over (the mark + gate base)"),
    ("X3", "x3", None, "P", "x3a-c.py, apply-t.sh, parkfix.py", "X2 without (c), plus T (first form, time-paced global checks)", "t1 precursor"),
    ("X3c", "x3c", None, "P", "x3cA.py, x3cB.py, parkfix.py", "X2 plus T beside the busy share", "t1 precursor"),
    ("X4", "x4", None, "P", "a1-a3.py, parkfix.py", "X3 plus A+ (send a lone spawn along when a second follows)", "dropped (A+)"),
    ("X5", "x5", None, "K", "x5a.py (T cherry-picked)", "T alone on K", "t1 precursor"),
    ("X6", "x6", None, "K", "x6a.py, x6b.py, parkfix.py", "D alone on K", "simpler gate (alone)"),
    ("X7", "x7", None, "K", "apply-s.sh (s1-s4.py)", "S: time-sized polling batches", "x7c precursor"),
    ("X7b", "x7b", None, "K", "s7b.py, s7b2.py, s7t.py", "S plus the deadline cap", "x7c precursor"),
    ("x7c", "x7c", None, "K", "c1.py, c2.py", "S plus the cap plus re-timing of capped batches", "**x7c**"),
    ("X8", "x8", None, "P", "cherry-pick of X7 onto X3, parkfix.py", "X3 plus S", "combination"),
    ("X8b", "x8b", None, "P", "cherry-picks of X7, X7b onto X3c", "X3c plus S plus the cap", "combination"),
    ("X9", "x9", None, "K", "apply-i.sh (i1-i8.py), parkfix.py", "D plus T plus idle-aware spawn routing (I)", "**X9** (research)"),
    ("S2", "s2", None, "P", "cherry-picks of the x7c chain onto x2r", "X2 without (c), plus S, the cap and re-timing", "**x7c** on the mark + gate base"),
    ("t1-noc", "t1-noc", None, "P", "apply-t1.sh (t1a-d.py)", "X2 without (c), plus T revision t1", "**t1** (recommended form)"),
    ("t1", "t1", None, "P", "t1e.py, t1f.py", "t1-noc plus the busy share", "t1 with the busy share"),
    ("t2-noc", "t2-noc", None, "P", "takehead.py, t2b.py, t2c.py", "S2 plus T paced per service pass from S", "t2 (alternative)"),
    ("t2", "t2", None, "P", "t2d.py", "t2-noc plus the busy share", "t2 with the busy share"),
]
EXACT = {"K", "K2", "Pa", "Pab", "Pabc", "P", "P5910"}
BASES = {"K": K[:10], "P": P[:10]}

def git(*a):
    return subprocess.check_output(["git", "-C", "/workspace", *a], text=True).strip()

def rec_dirs(name):
    out = []
    for lbl, d in (("R1-R6", f"{PORT2}/build/{name}"), ("R7-R8", f"{PORT2}/R7/build/{name}")):
        if os.path.isfile(f"{d}/archive-tree.txt"):
            out.append((lbl, d))
    return out

rounds = {}
for root, _, files in os.walk(PORT2):
    if "metadata.json" in files and "retired" not in root and "/trace" not in root:
        rnd = os.path.relpath(root, PORT2).replace("/", " ")
        d = json.load(open(os.path.join(root, "metadata.json")))
        for a in d.get("arms", {}):
            rounds.setdefault(a, set()).add(rnd)

def text_result(name):
    res = []
    for tag in ("R16", "R7"):
        f = f"{TB}/{name}@{tag}/result.txt"
        if not os.path.isfile(f):
            continue
        t = open(f).read()
        m = re.findall(r"(perf-\w+)\.text=(\w+)", t)
        lbl = "R1-R6" if tag == "R16" else "R7-R8"
        if len(m) == 2 and all(v == "equal" for _, v in m):
            res.append(f"{lbl}: equal")
        elif "build=FAIL" in t:
            res.append(f"{lbl}: build failed")
        elif m:
            res.append(f"{lbl}: " + ", ".join(f"{b} {v}" for b, v in m))
        else:
            res.append(f"{lbl}: not run")
    return "; ".join(res)

rows, tsv, report = [], [], []
for name, br, sha, base, src, what, item in ARMS:
    if sha is None:
        sha = git("rev-parse", f"refs/rebuild-arms/{br}")
    tree = git("rev-parse", f"{sha}^{{tree}}")
    recs = rec_dirs(name)
    checks = []
    for lbl, d in recs:
        rt = open(f"{d}/archive-tree.txt").read().strip()
        rs = open(f"{d}/archive-sha.txt").read().strip() if os.path.isfile(f"{d}/archive-sha.txt") else "?"
        checks.append((lbl, rt == tree, rs == sha, rt))
    if not checks:
        tc = f"no recorded build (tree {tree[:10]})"
    elif all(c[1] for c in checks):
        same_sha = all(c[2] for c in checks)
        tc = f"exact, {tree[:10]}" + (" (recorded commit)" if same_sha else " (new commit, recorded tree)")
    else:
        tc = "MISMATCH " + ", ".join(f"{l} {rt[:10]}" for l, ok, _, rt in checks if not ok)
    if name == "K":
        tx = text_result("K") or "pending"
    elif name == "K2":
        tx = "same commit as K"
    elif name in EXACT:
        tx = "not rebuilt (recorded commit)"
    else:
        tx = text_result(name) or "pending"
    rnds = ", ".join(sorted(rounds.get(name, []), key=lambda s: (len(s.split()[0]), s))) or "not timed"
    branch = f"§andre/tmp-bench/arm-{br}§" if br else "none (use arm-k)"
    b = BASES.get(base, base)
    rows.append(f"| {name} | {branch} | §{sha}§ | {b} | {what} | {item} | {src} | {rnds} | {tc} | {tx} |")
    tsv.append(f"{name}\t@REPO@\t{sha}")
    report.append((name, branch.replace("§", ""), sha, tc, tx))

table = "\n".join([
    "Every branch is §andre/tmp-bench/arm-<name>§ on origin, signed, authored and committed by André Silva. The exact arms are the recorded commits. The 18 candidate arms were rebuilt as new commits, because their original commits were lost with the old machine's scratch clone (see (f)). Each was replayed from the original session's edit scripts (§rebuild/scripts/§, method in §rebuild/ARMS-REBUILD.md§) and checked two ways:",
    "",
    "- tree check: the new commit's tree equals the §archive-tree.txt§ recorded when the measured binary was built (§perf/port2/build/<arm>/§ for R1-R6, §perf/port2/R7/build/<arm>/§ for R7-R8);",
    "- .text check: §perf-micro§ and §perf-pressure§ rebuilt from the new commit with that round's harness (§perf/port2/harness§ or §R7/harness§) and toolchain 1.100.1, then their §.text§ sections compared byte for byte with the measured binaries' (§rebuild/scripts/textcheck2.sh§, results in §rebuild/text-check.txt§).",
    "",
    "§perf/port2/arms-tmp-bench.tsv§ lists these commits in §build.sh§'s format. §arms.tsv§ and §R7/arms.tsv§ keep the original, now unreachable, commits that the round metadata cites.",
    "",
    "Letters: (a)-(d) are #5634's four commits. D is the simpler gate: a last return of a search count wakes a worker only when work remains, and the park's global branch keeps an unconditional kick (the Loom liveness fix, applied to X1, X2, X3, X3c, X4, X6, X8 and X9 before they were timed). T is time-paced global checks (first form; t1 and t2 are its R7 revisions). S is time-sized polling batches. I is idle-aware spawn routing.",
    "",
    "| Arm | Branch | Commit | Base | What it is | Package item | Built from | Rounds | Tree check | .text check |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    *rows,
    "",
    "Package items to arms:",
    "",
    "- lone-spawn mark: Pa (alone on K), and in every P-based arm.",
    "- simpler gate: X1 (in place of (d) on P), X2 (also without the hand-over), X6 (alone on K, Loom-checked, never timed).",
    "- t1: t1-noc (the recommended form, no busy share). t1 adds the busy share. X3, X3c and X5 are T's first form.",
    "- x7c: x7c (on K). S2 is the same three commits on the mark + gate base (X2 without the busy share).",
    "- X9: X9 (research only).",
    "- The intermediate commits (each arm before the park fix, and §x2r§ = X2 without the busy share) are parents of the arm tips; §rebuild/ARMS-REBUILD.md§ lists them.",
])

lost = """- The original commits of the 18 candidate arms. They lived in a scratch clone (§/tmp/cand/repo§) that was lost with the old machine. §archive-sha.txt§, §arms.tsv§, §R7/arms.tsv§ and every round's §metadata.json§ cite those SHAs. The pushed commits have the recorded trees and the same §.text§, but different SHAs, because dates, signatures and parents differ. Commit messages were replayed from the original bodies and cannot be checked byte for byte against the lost commits.
- The Loom model branches §loom-x1§, §loom-x4§ (§fd60dacf67§) and §loom-x6§ (§838214bb3c§), and their scratch directory. Their logs, results and model sources survive in §review/port2/loom/§ and §review/port2/LOOM.md§. Rerunning them means re-applying those model sources to the arm commits.
- The subagent and panel transcripts. Only their written reports, patches and logs are in §review/port2/§.
- Gate runs (tests, clippy, Loom) were not repeated on the rebuilt commits. The gate logs in §review/port2/cand/gates/§ belong to the original commits, which had identical trees.
- Not lost, but left out of the kit by its rules (§EXCLUDED.md§): every measured binary (§bin/§, aarch64; about 6.8 GB with build outputs), and the full monorepo source copies behind the R8 trace builds and the Mythos prototypes. The trace trees are the arm commit plus §perf/port2/R8/trace/instrument.py§. The Mythos trees are base §4b4a74e807§ plus the patches in §review/port2/panel/mythos/§."""

d = open(DRAFT).read()
assert "@@ARMS@@" in d and "@@LOST@@" in d
d = d.replace("@@ARMS@@", table.replace("§", chr(96))).replace("@@LOST@@", lost.replace("§", chr(96)))
open(os.path.join(KIT, "HANDOFF.md"), "w").write(d)
open(os.path.join(KIT, "perf/port2/arms-tmp-bench.tsv"), "w").write("\n".join(tsv) + "\n")
json.dump(report, open(os.path.join(KIT, "..", "arm-report.json"), "w"), indent=1)
for r in report:
    print(" | ".join(r))
