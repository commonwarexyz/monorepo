"""Resolve samples against the executable ELF segments recorded in the same process."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
import subprocess
import sys


RECORD = struct.Struct("<IIQ")


def read_profile(prefix):
    def raw(suffix):
        return Path(f"{prefix}.{suffix}")

    thread_names = {}
    thread_roles = {}
    errors = []
    for line in raw("threads").read_text().splitlines():
        kind, tid, name = line.split("\t", 2)
        if kind == "error":
            errors.append(line)
            continue
        tid = int(tid)
        thread_names[tid] = name
        thread_roles[tid] = "main" if kind == "main" else (
            "pool-worker" if name.startswith("iouring-pool-") else "other"
        )

    segments = []
    for line in raw("modules").read_text().splitlines():
        start, end, bias, path = line.split("\t", 3)
        segments.append((int(start, 16), int(end, 16), int(bias, 16), path))

    addresses = defaultdict(set)
    sites = {}
    rows = list(RECORD.iter_unpack(raw("samples").read_bytes()))
    for tid, overrun, ip in rows:
        if ip in sites:
            continue
        site = next(((path, ip - bias) for start, end, bias, path in segments
                     if start <= ip < end), (None, ip))
        sites[ip] = site
        if site[0] and Path(site[0]).is_file():
            addresses[site[0]].add(site[1])

    resolved = {}
    for path, relative in addresses.items():
        sorted_addresses = sorted(relative)
        result = subprocess.run(
            ["addr2line", "-f", "-C", "-e", path],
            input="".join(f"{value:x}\n" for value in sorted_addresses),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        names = result.stdout.splitlines()
        if len(names) != 2 * len(sorted_addresses):
            raise ValueError(f"unexpected addr2line output for {path}")
        for addr, name in zip(sorted_addresses, names[::2]):
            if name != "??":
                resolved[path, addr] = name

    thread_counts = Counter()
    overrun_counts = Counter()
    role_counts = defaultdict(Counter)
    leaf_counts = Counter()
    resolved_count = 0
    for tid, overrun, ip in rows:
        site = sites[ip]
        module, addr = site
        label = resolved.get(site)
        if label is None:
            label = f"[unresolved {Path(module).name if module else 'unmapped'} + 0x{addr:x}]"
        else:
            resolved_count += 1
        role = thread_roles.get(tid, "unknown")
        thread_counts[tid] += 1
        overrun_counts[tid] += overrun
        leaf_counts[label] += 1
        role_counts[role][label] += 1

    return {
        "samples": len(rows),
        "resolved": resolved_count,
        "timer_errors": errors,
        "threads": [
            {
                "tid": tid,
                "name": thread_names.get(tid, "?"),
                "role": thread_roles.get(tid, "unknown"),
                "samples": thread_counts[tid],
                "overruns": overrun_counts[tid],
            }
            for tid in sorted(thread_names.keys() | thread_counts.keys())
        ],
        "functions": leaf_counts.most_common(),
        "functions_by_role": {role: counts.most_common() for role, counts in role_counts.items()},
    }


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("prefix", type=Path)
    config = args.parse_args()
    report = read_profile(config.prefix)
    json.dump(report, sys.stdout, indent=2)
    print()
    return 1 if report["timer_errors"] or not report["resolved"] else 0


if __name__ == "__main__":
    sys.exit(main())
