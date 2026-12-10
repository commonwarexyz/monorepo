#!/usr/bin/env python3
"""Aggregate comparison JSON results into a single verified summary log."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))

def main():
    base_dir = sys.argv[1] if len(sys.argv) > 1 else ROOT
    def load_d(name):
        p = os.path.join(base_dir, name)
        return json.load(open(p)) if os.path.exists(p) else None

    herd7 = os.environ.get("HERD7", os.path.expanduser("~/rc11ref-tools/opam/rc11/bin/herd7"))
    ver = subprocess.check_output([herd7, "-version"], text=True).strip()
    print(f"herd7: {herd7} ({ver})")

    named = load_d("cmp_named_kwcd.json")
    pstr = load_d("cmp_gen_pstr.json")
    all_full = load_d("cmp_gen_all_full.json")
    t_full = load_d("cmp_gen_T_full.json")
    s_full = load_d("cmp_gen_S_full.json")
    r_full = load_d("cmp_gen_R_full.json")
    classic = load_d("cmp_classic.json")
    diag = load_d("cmp_cpp20rs_diag.json")
    hostile = load_d("cmp_hostile.json")

    rows = []
    def add_group(label, src, gkey):
        if src is None:
            return
        tot = src["group_totals"].get(gkey, 0)
        excl = sum(v for k, v in src["excl_counts"].items() if k.startswith(gkey + ":"))
        pg = src["per_group"].get(gkey, {})
        rows.append((
            label, tot, excl, pg.get("compared", 0),
            pg.get("plain_exact_states", 0), pg.get("plain_both_ub", 0),
            pg.get("agree_plain", 0), pg.get("disagree_plain", 0),
            pg.get("agree_joint", 0), pg.get("disagree_joint", 0),
        ))

    for g in ["litmus_v2", "litmus_owner", "litmus_f1", "litmus_sc", "litmus_rc11only", "audit", "genK", "genW", "genC", "genD"]:
        add_group(g, named, g)

    if all_full:
        for g in ["genP", "genT", "genS", "genR"]:
            add_group(f"{g} (full)", all_full, g)
    else:
        add_group("genP (full)", pstr, "genP")
        add_group("genT (full)" if t_full else "genT (sample)", t_full or pstr, "genT")
        add_group("genS (full)" if s_full else "genS (sample)", s_full or pstr, "genS")
        add_group("genR (full)" if r_full else "genR (sample)", r_full or pstr, "genR")

    print("\n=== CORPUS GRAND SUMMARY (vs herd7 rc11.cat) ===")
    hdr = f"{'group':16s} {'total':>7s} {'excl':>5s} {'cmp':>7s} {'rf_eq':>7s} {'ub_eq':>7s} {'p_ok':>7s} {'p_dif':>5s} {'j_ok':>7s} {'j_dif':>5s}"
    print(hdr)
    sums = [0] * 9
    for r in rows:
        print(f"{r[0]:16s} {r[1]:7d} {r[2]:5d} {r[3]:7d} {r[4]:7d} {r[5]:7d} {r[6]:7d} {r[7]:5d} {r[8]:7d} {r[9]:5d}")
        for i in range(9):
            sums[i] += r[i + 1]
    print("-" * len(hdr))
    print(f"{'CORPUS TOTAL':16s} {sums[0]:7d} {sums[1]:5d} {sums[2]:7d} {sums[3]:7d} {sums[4]:7d} {sums[5]:7d} {sums[6]:5d} {sums[7]:7d} {sums[8]:5d}")

    print("\n=== EXTRA SUITES (not part of project corpus) ===")
    for name, src in [("classic (37)", classic), ("hostile (12)", hostile), ("cpp20rs_diag (named+audit+classic)", diag)]:
        if src:
            print(f"  {name:36s}: cmp={src['total_compared']:4d} plain_ok={src['total_agree_plain']:4d} plain_diff={src['total_disagree_plain']:3d} joint_diff={src['total_disagree_joint']:3d}")

    w_tot = 0
    w_mis = 0
    for fn in ["named_and_audit.jsonl", "gen_kwcd.jsonl", "gen_P_full.jsonl", "gen_STR_sample.jsonl"]:
        p = os.path.join(ROOT, "data", fn)
        if not os.path.exists(p):
            continue
        for line in open(p):
            e = json.loads(line)
            if e["weak"] is None:
                continue
            w_tot += 1
            w, j = e["weak"], e["rc11_joint"]
            if w["ub"] != j["ub"]:
                w_mis += 1
            elif not w["ub"]:
                ws = set((tuple(map(tuple, s[0])), tuple(s[1])) for s in w["states"])
                js = set((tuple(map(tuple, s[0])), tuple(s[1])) for s in j["states"])
                if ws != js:
                    w_mis += 1
    print(f"\nweak (Litmus.outcomes) == rc11_joint check: {w_tot} checked, {w_mis} mismatches")

if __name__ == "__main__":
    main()
