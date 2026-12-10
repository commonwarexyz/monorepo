#!/usr/bin/env python3
"""Translate Lean WeakCorpus JSONL programs to herd7 C litmus tests and compare outcomes/UB."""

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict

ORD_MAP = {
    "rlx": "memory_order_relaxed",
    "acq": "memory_order_acquire",
    "rel": "memory_order_release",
    "acqRel": "memory_order_acq_rel",
    "sc": "memory_order_seq_cst",
}


def walk_instrs(prog):
    for ins in prog:
        yield ins
        if ins["op"] == "whenEq":
            yield from walk_instrs([ins["i"]])


def check_exclusion(entry):
    """Return None if translatable, else a reason string."""
    inits = entry["inits"]
    plains = entry["plains"]
    progs = entry["progs"]

    if any(v is None for v in inits):
        return "uncreated_init"
    for t in progs:
        for ins in walk_instrs(t):
            op = ins["op"]
            if op == "create":
                return "create_op"
            if op in ("load", "store", "faa", "fsub", "cas", "naRead", "naWrite"):
                if ins["x"] >= len(inits):
                    return "oob_atomic"
            if op in ("read", "write", "free"):
                if ins["p"] >= plains:
                    return "oob_plain"
    return None


def translate_entry(entry):
    """Translate a non-excluded entry into (litmus_text, metadata)."""
    inits = entry["inits"]
    plains = entry["plains"]
    progs = entry["progs"]
    name = re.sub(r"[^A-Za-z0-9_]", "_", entry["id"])

    init_items = []
    for x, v in enumerate(inits):
        init_items.append(f"x{x} = {v};")
    for p in range(plains):
        init_items.append(f"p{p} = 0;")

    thread_texts = []
    declared_regs = []
    notes = set()
    cas_counter = 0

    for tid, prog in enumerate(progs):
        used_x = set()
        used_p = set()
        used_r = set()

        for ins in walk_instrs(prog):
            op = ins["op"]
            if op in ("load", "store", "faa", "fsub", "cas", "naRead", "naWrite"):
                used_x.add(ins["x"])
            if op in ("read", "write", "free"):
                used_p.add(ins["p"])
            if op in ("load", "faa", "fsub", "cas", "naRead"):
                used_r.add(ins["r"])
            if op == "whenEq":
                used_r.add(ins["r"])

        params = [f"int* x{x}" for x in sorted(used_x)] + [f"int* p{p}" for p in sorted(used_p)]
        body_lines = []
        for r in sorted(used_r):
            body_lines.append(f"  int r{r} = 0;")

        tmp_counter = [0]

        def emit_instr(ins, indent="  "):
            nonlocal cas_counter
            op = ins["op"]
            if op == "load":
                o = ins["o"]
                if o == "acqRel":
                    o = "acq"
                    notes.add("load_acqRel_as_acq")
                elif o == "rel":
                    o = "rlx"
                    notes.add("load_rel_as_rlx")
                return [f"{indent}r{ins['r']} = atomic_load_explicit(x{ins['x']}, {ORD_MAP[o]});"]
            if op == "store":
                o = ins["o"]
                if o == "acqRel":
                    o = "rel"
                    notes.add("store_acqRel_as_rel")
                elif o == "acq":
                    o = "rlx"
                    notes.add("store_acq_as_rlx")
                return [f"{indent}atomic_store_explicit(x{ins['x']}, {ins['v']}, {ORD_MAP[o]});"]
            if op == "faa":
                return [f"{indent}r{ins['r']} = atomic_fetch_add_explicit(x{ins['x']}, {ins['d']}, {ORD_MAP[ins['o']]});"]
            if op == "fsub":
                return [f"{indent}r{ins['r']} = atomic_fetch_sub_explicit(x{ins['x']}, {ins['d']}, {ORD_MAP[ins['o']]});"]
            if op == "cas":
                ev = f"exp{cas_counter}"
                cas_counter += 1
                params.append(f"int* {ev}")
                init_items.append(f"{ev} = {ins['a']};")
                k = tmp_counter[0]
                tmp_counter[0] += 1
                return [
                    f"{indent}int _cas{k} = atomic_compare_exchange_strong_explicit(x{ins['x']}, {ev}, {ins['b']}, {ORD_MAP[ins['os']]}, {ORD_MAP[ins['of']]});",
                    f"{indent}r{ins['r']} = *{ev};",
                ]
            if op == "fence":
                o = ins["o"]
                if o == "rlx":
                    notes.add("fence_rlx_noop")
                    return []
                return [f"{indent}atomic_thread_fence({ORD_MAP[o]});"]
            if op == "naRead":
                return [f"{indent}r{ins['r']} = *x{ins['x']};"]
            if op == "naWrite":
                return [f"{indent}*x{ins['x']} = {ins['v']};"]
            if op == "read":
                k = tmp_counter[0]
                tmp_counter[0] += 1
                return [f"{indent}int _pr{k} = *p{ins['p']};"]
            if op == "write":
                return [f"{indent}*p{ins['p']} = 1;"]
            if op == "free":
                notes.add("free_as_plain_write")
                return [f"{indent}*p{ins['p']} = 1;"]
            if op == "whenEq":
                inner = emit_instr(ins["i"], indent + "  ")
                if not inner:
                    return []
                return [f"{indent}if (r{ins['r']} == {ins['v']}) {{"] + inner + [f"{indent}}}"]
            raise ValueError(f"Unsupported op: {op}")

        for ins in prog:
            body_lines.extend(emit_instr(ins))

        declared_regs.append(sorted(used_r))
        param_str = ", ".join(params)
        thread_texts.append(f"P{tid}({param_str}) {{\n" + "\n".join(body_lines) + "\n}")

    locs = []
    for tid, regs in enumerate(declared_regs):
        for r in regs:
            locs.append(f"{tid}:r{r}")
    for x in range(len(inits)):
        locs.append(f"x{x}")
    if not locs:
        locs.append("p0")

    litmus = (
        f"C {name}\n"
        f"{{ {' '.join(init_items)} }}\n\n"
        + "\n\n".join(thread_texts)
        + f"\n\nlocations [{'; '.join(locs)};]\n"
    )
    return litmus, {"name": name, "declared_regs": declared_regs, "n_threads": len(progs), "n_locs": len(inits), "notes": sorted(notes)}


def parse_herd_output(stdout, expected_metas):
    """Parse multi-test herd7 output into dict[name] -> {ub, states}."""
    results = {}
    blocks = re.split(r"(?=^Test )", stdout, flags=re.M)
    for blk in blocks:
        blk = blk.strip()
        if not blk.startswith("Test "):
            continue
        lines = blk.splitlines()
        m = re.match(r"^Test (\S+)\s+", lines[0])
        if not m:
            continue
        tname = m.group(1)
        meta = expected_metas.get(tname)
        if meta is None:
            continue
        ub = False
        states = set()
        in_states = False
        state_count = 0
        read_states = 0
        for line in lines[1:]:
            s = line.strip()
            if s.startswith("States "):
                in_states = True
                state_count = int(s.split()[1])
                continue
            if in_states and read_states < state_count:
                regs = [[0, 0, 0] for _ in range(meta["n_threads"])]
                fin = [0 for _ in range(meta["n_locs"])]
                if s:
                    for tok in s.split(";"):
                        tok = tok.strip()
                        if not tok:
                            continue
                        mr = re.match(r"^(\d+):r(\d+)=(-?\d+)$", tok)
                        if mr:
                            regs[int(mr.group(1))][int(mr.group(2))] = int(mr.group(3))
                            continue
                        mx = re.match(r"^\[?x(\d+)\]?=(-?\d+)$", tok)
                        if mx:
                            fin[int(mx.group(1))] = int(mx.group(2))
                            continue
                states.add((tuple(tuple(r) for r in regs), tuple(fin)))
                read_states += 1
                continue
            if s == "Undef" or s.startswith("Flag *undef*"):
                ub = True
        results[tname] = {"ub": ub, "states": states}
    return results


def run_herd_batch(herd7_bin, model, batch_items):
    with tempfile.TemporaryDirectory(prefix="rc11ref_") as tmp:
        paths = []
        metas = {}
        for entry, litmus, meta in batch_items:
            p = os.path.join(tmp, f"{meta['name']}.litmus")
            with open(p, "w") as f:
                f.write(litmus)
            paths.append(p)
            metas[meta["name"]] = meta
        cmd = [herd7_bin, "-model", model] + paths
        proc = subprocess.run(cmd, capture_output=True, text=True)
        parsed = parse_herd_output(proc.stdout, metas)
        return parsed, proc.stderr, proc.returncode


def to_state_set(summary):
    return set((tuple(tuple(r) for r in st[0]), tuple(st[1])) for st in summary["states"])


def compare_verdicts(lean_sum, herd_res):
    l_ub = lean_sum["ub"]
    h_ub = herd_res["ub"]
    if l_ub != h_ub:
        return False, f"ub_mismatch(lean={l_ub},herd={h_ub})"
    if l_ub and h_ub:
        return True, "both_ub"
    l_st = to_state_set(lean_sum)
    h_st = herd_res["states"]
    if l_st == h_st:
        return True, "exact_states"
    only_l = sorted(l_st - h_st)
    only_h = sorted(h_st - l_st)
    return False, f"states_mismatch(only_lean={len(only_l)},only_herd={len(only_h)})"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--herd7", required=True)
    ap.add_argument("--model", default="rc11.cat")
    ap.add_argument("--inputs", nargs="+", required=True)
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--batch-size", type=int, default=50)
    args = ap.parse_args()

    entries = []
    for path in args.inputs:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))

    excluded = []
    to_run = []
    excl_counts = Counter()
    group_totals = Counter()
    note_counts = Counter()

    for e in entries:
        group_totals[e["group"]] += 1
        reason = check_exclusion(e)
        if reason is not None:
            excl_counts[(e["group"], reason)] += 1
            excluded.append({"id": e["id"], "group": e["group"], "reason": reason})
        else:
            litmus, meta = translate_entry(e)
            for n in meta["notes"]:
                note_counts[n] += 1
            to_run.append((e, litmus, meta))

    batches = [to_run[i : i + args.batch_size] for i in range(0, len(to_run), args.batch_size)]
    all_herd = {}
    errors = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(run_herd_batch, args.herd7, args.model, b) for b in batches]
        for fut in concurrent.futures.as_completed(futs):
            parsed, stderr, rc = fut.result()
            all_herd.update(parsed)
            if stderr.strip() or rc != 0:
                errors.append({"rc": rc, "stderr": stderr.strip()[:1000]})

    stats = defaultdict(lambda: Counter())
    disagreements_plain = []
    disagreements_joint = []
    missing_herd = []

    for e, litmus, meta in to_run:
        h = all_herd.get(meta["name"])
        g = e["group"]
        if h is None:
            missing_herd.append(e["id"])
            stats[g]["missing_herd"] += 1
            continue
        stats[g]["compared"] += 1

        ok_p, why_p = compare_verdicts(e["rc11_plain"], h)
        if ok_p:
            stats[g]["agree_plain"] += 1
            stats[g][f"plain_{why_p}"] += 1
        else:
            stats[g]["disagree_plain"] += 1
            l_st = to_state_set(e["rc11_plain"])
            h_st = h["states"]
            disagreements_plain.append({
                "id": e["id"],
                "group": g,
                "why": why_p,
                "inits": e["inits"],
                "plains": e["plains"],
                "progs": e["progs"],
                "lean_plain_ub": e["rc11_plain"]["ub"],
                "herd_ub": h["ub"],
                "only_lean": [[list(map(list, s[0])), list(s[1])] for s in sorted(l_st - h_st)][:5],
                "only_herd": [[list(map(list, s[0])), list(s[1])] for s in sorted(h_st - l_st)][:5],
                "litmus": litmus,
            })

        ok_j, why_j = compare_verdicts(e["rc11_joint"], h)
        if ok_j:
            stats[g]["agree_joint"] += 1
        else:
            stats[g]["disagree_joint"] += 1
            l_st = to_state_set(e["rc11_joint"])
            h_st = h["states"]
            disagreements_joint.append({
                "id": e["id"],
                "group": g,
                "why": why_j,
                "lean_joint_ub": e["rc11_joint"]["ub"],
                "herd_ub": h["ub"],
                "only_lean": [[list(map(list, s[0])), list(s[1])] for s in sorted(l_st - h_st)][:5],
                "only_herd": [[list(map(list, s[0])), list(s[1])] for s in sorted(h_st - l_st)][:5],
            })

    summary = {
        "model": args.model,
        "total_input": len(entries),
        "total_excluded": len(excluded),
        "total_compared": sum(s["compared"] for s in stats.values()),
        "total_missing_herd": len(missing_herd),
        "total_agree_plain": sum(s["agree_plain"] for s in stats.values()),
        "total_disagree_plain": len(disagreements_plain),
        "total_agree_joint": sum(s["agree_joint"] for s in stats.values()),
        "total_disagree_joint": len(disagreements_joint),
        "group_totals": dict(group_totals),
        "excl_counts": {f"{g}:{r}": c for (g, r), c in sorted(excl_counts.items())},
        "note_counts": dict(note_counts),
        "per_group": {g: dict(c) for g, c in sorted(stats.items())},
        "herd_errors": errors[:10],
        "missing_herd": missing_herd[:20],
        "disagreements_plain": disagreements_plain,
        "disagreements_joint_count": len(disagreements_joint),
        "disagreements_joint_sample": disagreements_joint[:30],
    }

    with open(args.out_json, "w") as f:
        json.dump(summary, f, indent=2)

    print(f"Model: {args.model}")
    print(f"Input: {summary['total_input']} | Excluded: {summary['total_excluded']} | Compared: {summary['total_compared']} | Missing: {summary['total_missing_herd']}")
    print(f"Plain RC11 vs herd7: Agree={summary['total_agree_plain']} | Disagree={summary['total_disagree_plain']}")
    print(f"Joint RC11 vs herd7: Agree={summary['total_agree_joint']} | Disagree={summary['total_disagree_joint']}")
    print("Exclusions:", summary["excl_counts"])
    print("Notes:", summary["note_counts"])
    if errors:
        print(f"Herd stderr warnings/errors: {len(errors)}; first: {errors[0]}")
    for g, c in sorted(stats.items()):
        print(f"  {g:16s}: compared={c['compared']:4d}  plain_ok={c['agree_plain']:4d}  plain_diff={c['disagree_plain']:4d}  joint_diff={c['disagree_joint']:4d}")
    if disagreements_plain:
        print(f"First 15 plain disagreements:")
        for d in disagreements_plain[:15]:
            print(f"  [{d['group']}] {d['id']}: {d['why']} only_lean={d['only_lean'][:2]} only_herd={d['only_herd'][:2]}")


if __name__ == "__main__":
    main()
