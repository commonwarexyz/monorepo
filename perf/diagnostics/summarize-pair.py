"""Compare archived two-arm profiles with original and canonicalized userspace leaf names."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
from statistics import median
import sys


PREFIX = "commonware_runtime::iouring::"
MOVED_MODULES = {
    "deadlines": "engine::driver::deadlines",
    "driver": "engine::driver",
    "mailbox": "engine::mailbox",
    "park": "engine::park",
    "request": "engine::request",
    "sockaddr": "engine::sockaddr",
    "sys": "engine::sys",
    "waiter": "engine::waiter",
    "idle": "sched::idle",
    "pool": "sched::pool",
    "queue": "sched::queue",
    "sleep": "sched::sleep",
    "task": "sched::task",
    "tasks": "sched::tasks",
}
MOVED_TYPES = {
    **{f"runtime::{name}": f"sched::local::{name}" for name in ("Role", "Seat", "Local", "Scope")},
    **{f"runtime::{name}": f"engine::deferred::{name}" for name in ("Deferred", "Panics")},
    **{f"task::{name}": f"sched::local::{name}" for name in ("RootScope", "RootWaker")},
}
TYPE_PATH = re.compile(re.escape(PREFIX) + "(" + "|".join(MOVED_TYPES) + r")\b")
MODULE_PATH = re.compile(re.escape(PREFIX) + "(" + "|".join(MOVED_MODULES) + r")::")


def canonical_name(raw):
    # Preserve the leaf and generic arguments. Rewrite only verified type and
    # module moves, including where those paths occur inside a generic argument.
    name = re.sub(r"::h[0-9a-f]{16}$", "", raw)
    name = TYPE_PATH.sub(lambda m: PREFIX + MOVED_TYPES[m[1]], name)
    return MODULE_PATH.sub(lambda m: PREFIX + MOVED_MODULES[m[1]] + "::", name)


OPERATION_FIELDS = ("ops", "operations", "requests_completed", "receives", "reads")


def operations(metrics, stock_direction):
    for key in OPERATION_FIELDS:
        if key in metrics:
            return key, metrics[key]
    if stock_direction:
        return f"{stock_direction}.ops", metrics[stock_direction]["ops"]
    raise ValueError("no operation count in the benchmark metrics")


def perturbation(pairs):
    fields = {}
    for metric in ("wall_s", "benchmark_value", "process_cpu_ns_per_op"):
        plain = []
        sampled = []
        deltas = []
        for modes in pairs.values():
            if not {"plain", "sampled"} <= modes.keys():
                continue
            a = modes["plain"][metric]
            b = modes["sampled"][metric]
            plain.append(a)
            sampled.append(b)
            if a:
                deltas.append(100 * (b / a - 1))
        if plain:
            fields[metric] = {
                "pairs": len(plain),
                "plain_median": median(plain),
                "sampled_median": median(sampled),
                "paired_median_change_pct": median(deltas) if deltas else None,
            }
    return fields


def summarize(directory, top):
    plan = json.loads((directory / "plan.json").read_text())
    with (directory / "measurements.jsonl").open() as rows:
        measurements = [json.loads(row) for row in rows]
    if len(plan["binaries"]) != 2:
        raise ValueError(f"{directory} requires two arms")

    arms = []
    canonical = []
    operation_fields = set()
    for index, (binary, sha) in enumerate(zip(plan["binaries"], plan["sha256"]), start=1):
        counts = defaultdict(Counter)
        unknown = defaultdict(Counter)
        rewritten = defaultdict(Counter)
        per_mode = defaultdict(list)
        pairs = defaultdict(dict)
        received = resolved = overruns = 0
        for row in measurements:
            if row["binary"] != index:
                continue
            metrics = row["benchmark"] or {}
            op_field, ops = operations(metrics, plan.get("stock_direction"))
            operation_fields.add(op_field)
            if type(ops) is not int or ops <= 0:
                raise ValueError(f"{row['label']} has no positive benchmark operation count")
            stats = {
                "operations": ops,
                "wall_s": row["wall_s"],
                "benchmark_value": metrics["value"],
                "user_ns": row["user_s"] * 1000000000,
                "system_ns": row["sys_s"] * 1000000000,
            }
            stats["process_cpu_ns"] = stats["user_ns"] + stats["system_ns"]
            stats["process_cpu_ns_per_op"] = stats["process_cpu_ns"] / ops
            mode = "sampled" if row["sampled"] else "plain"
            per_mode[mode].append(stats)
            pairs[row["label"].split("-", 1)[0]][mode] = stats
            if mode == "plain":
                continue
            report = json.loads((directory / f"{row['label']}.symbols.json").read_text())
            if report["timer_errors"]:
                raise ValueError(f"{row['label']} timer errors: {report['timer_errors']}")
            received += report["samples"]
            resolved += report["resolved"]
            overruns += sum(thread["overruns"] for thread in report["threads"])
            for role, functions in report["functions_by_role"].items():
                for label, count in functions:
                    if label.startswith("[unresolved "):
                        unknown[role][label] += count
                    else:
                        counts[role][label] += count
                        rewritten[role][canonical_name(label)] += count
        if not received:
            raise ValueError(f"{directory} arm {index} has no captured samples")
        modes = {}
        for mode, rows in per_mode.items():
            mode_stats = {"runs": len(rows), "operations": sum(row["operations"] for row in rows)}
            for metric in ("user_ns", "system_ns", "process_cpu_ns"):
                mode_stats[f"median_{metric}_per_op"] = median(
                    row[metric] / row["operations"] for row in rows)
            modes[mode] = mode_stats
        sampled_ops = modes["sampled"]["operations"]
        arms.append({
            "binary": binary,
            "sha256": sha,
            **modes,
            "samples": received,
            "resolved_samples": resolved,
            "resolved_pct": 100 * resolved / received,
            "timer_overruns": overruns,
            "samples_per_million_ops": received * 1000000 / sampled_ops,
            "samples_by_role": {role: sum(counts[role].values()) + sum(unknown[role].values())
                                for role in counts.keys() | unknown.keys()},
            "paired_perturbation": perturbation(pairs),
            "raw_resolved_leaves_by_role": {role: names.most_common() for role, names in counts.items()},
            "unresolved_leaves_by_role": {role: names.most_common() for role, names in unknown.items()},
            "sampled_process_cpu_ns_per_captured_sample": (
                sum(row["process_cpu_ns"] for row in per_mode["sampled"]) / received),
        })
        canonical.append(rewritten)

    if len(operation_fields) != 1:
        raise ValueError(f"inconsistent operation fields in {directory}: {sorted(operation_fields)}")
    left, right = canonical
    differences = {}
    for role in sorted(left.keys() | right.keys()):
        entries = []
        for name in left[role].keys() | right[role].keys():
            counts = left[role][name], right[role][name]
            densities = [count * 1000000 / arm["sampled"]["operations"]
                         for count, arm in zip(counts, arms)]
            apportioned = [density * arm["sampled_process_cpu_ns_per_captured_sample"] / 1000000
                           for density, arm in zip(densities, arms)]
            entries.append({
                "function": name,
                "a_samples": counts[0],
                "b_samples": counts[1],
                "a_samples_per_million_ops": densities[0],
                "b_samples_per_million_ops": densities[1],
                "b_minus_a_samples_per_million_ops": densities[1] - densities[0],
                "a_estimated_cpu_ns_per_op": apportioned[0],
                "b_estimated_cpu_ns_per_op": apportioned[1],
                "b_minus_a_estimated_cpu_ns_per_op": apportioned[1] - apportioned[0],
            })
        entries.sort(key=lambda item: (-abs(item["b_minus_a_samples_per_million_ops"]), item["function"]))
        differences[role] = entries[:top]

    return {
        "directory": str(directory),
        "argv": plan["argv"],
        "cpus": plan["cpus"],
        "period_us": plan["period_us"],
        "operation_field": next(iter(operation_fields)),
        "scope": ("Userspace leaf PCs, including syscall return sites. Resource accounting and "
                  "sampling include full process startup and teardown. CPU estimates apportion "
                  "process user plus system CPU across captured PCs; sparse, unresolved or "
                  "coalesced samples can distort the estimate."),
        "arms": arms,
        "symbol_deltas_by_role": differences,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directories", type=Path, nargs="+")
    parser.add_argument("--top", type=int, default=12)
    args = parser.parse_args()
    results = [summarize(directory, args.top) for directory in args.directories]
    json.dump(results[0] if len(results) == 1 else results, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
