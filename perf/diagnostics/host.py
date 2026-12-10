import os
from pathlib import Path
import time


def read_stat():
    counters = {}
    for line in Path("/proc/stat").read_text().splitlines():
        fields = line.split()
        if fields[0].startswith("cpu"):
            # guest and guest_nice are already included in user and nice.
            counters[fields[0]] = [int(value) for value in fields[1:9]]
    return counters


allowed = os.sched_getaffinity(0)
one_cpu = min(allowed)
os.sched_setaffinity(0, {one_cpu})
print(f"affinity {sorted(allowed)} -> {sorted(os.sched_getaffinity(0))}")
os.sched_setaffinity(0, allowed)
print(f"restored affinity {sorted(os.sched_getaffinity(0))}")
start = read_stat()
time.sleep(3)
end = read_stat()
loads = {}
for cpu in end.keys() & start.keys():
    delta = [right - left for left, right in zip(start[cpu], end[cpu])]
    user, nice, system, idle, iowait, irq, softirq, steal = delta
    total = sum(delta)
    loads[cpu] = (
        100 * (user + nice + system + irq + softirq) / total,
        100 * iowait / total,
        100 * steal / total,
    )
for cpu in ["cpu", *sorted((cpu for cpu in loads if cpu != "cpu"), key=lambda cpu: int(cpu[3:]))]:
    print(f"{cpu:5s} busy={loads[cpu][0]:5.1f}% iowait={loads[cpu][1]:5.1f}% steal={loads[cpu][2]:5.1f}%")
