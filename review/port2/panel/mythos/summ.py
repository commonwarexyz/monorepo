#!/usr/bin/env python3
"""summ.py FILE: medians per (case, variant) of the counts in a run.sh output."""
import json, statistics, sys
from collections import defaultdict
rows = defaultdict(list)
for line in open(sys.argv[1]):
    # The interposer also loads into the timeout wrapper, which appends a line of zeros after the
    # benchmark's own line, so each record spans two lines: keep the first and close it.
    if not line.startswith('{"variant"'):
        continue
    try:
        r = json.loads(line.rstrip('\n') + "}")
    except Exception:
        continue
    if r["res"].get("failed"):
        continue
    rows[(r["case"], r["variant"])].append(r)
def med(xs):
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else float("nan")
cases = sorted({k[0] for k in rows})
variants = []
for k in rows:
    if k[1] not in variants:
        variants.append(k[1])
for c in cases:
    print(f"## {c}")
    for v in variants:
        rs = rows.get((c, v), [])
        if not rs:
            continue
        res = [r["res"] for r in rs]
        sy = [r["sysc"] or {} for r in rs]
        if c.startswith("foreign"):
            ops = res[0]["bursts"]
            unit = "burst"
        else:
            ops = res[0]["rounds"]
            unit = "round"
        wake1 = med([s.get("wake_bitset.woke1", [0])[0] / ops for s in sy])
        wake0 = med([s.get("wake_bitset.woke0", [0])[0] / ops for s in sy])
        wake_ns = med([s.get("wake_bitset.woke1", [0, 0])[1] for s in sy])
        waits = med([s.get("futex2_wait.woken", [0])[0] / ops for s in sy])
        eag = med([s.get("futex2_wait.eagain", [0])[0] / ops for s in sy])
        line = f"{v:5s} n={len(rs)} wakes/{unit} {wake1:6.2f} (empty {wake0:5.2f}, {wake_ns:5.0f} ns each)  waits/{unit} {waits:6.2f} (eagain {eag:4.2f})"
        if c.startswith("foreign"):
            W = res[0]["workers"]
            line += f"  spins waited per worker p50 {med([r['pool_spins_waited_p50'] for r in res]) / W:5.1f} p99 {med([r['pool_spins_waited_p99'] for r in res]) / W:5.1f} mean {med([r['pool_spins_waited_mean'] for r in res]) / W:5.1f}; spins/burst/worker {med([r['spins_per_burst'] for r in res]) / W:5.1f}"
            line += f"  [indicative: {med([r['indicative_tasks_per_s'] for r in res]):.0f} tasks/s, p99 {med([r['indicative_recipient_p99_ns'] for r in res]) / 1e3:.0f} us]"
        else:
            line += f"  first child moved {med([r['first_moved_pct'] for r in res]):5.1f}%  rest moved {med([r['rest_moved_pct'] for r in res]):5.1f}%"
            line += f"  [indicative: {med([r['indicative_ns_per_task'] for r in res]):.0f} ns/task wall, {med([r['indicative_cpu_ns_per_task'] for r in res]):.0f} cpu, first-poll p99 {med([r['indicative_first_poll_p99_ns'] for r in res]) / 1e3:.1f} us, first child mean {med([r['indicative_first_child_mean_ns'] for r in res]) / 1e3:.1f} us]"
        print(line)
