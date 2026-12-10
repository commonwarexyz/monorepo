#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
export LC_ALL=C
probe_dir=$(mktemp -d "$PWD/build.XXXXXX")
trap 'rm -rf -- "$probe_dir"' EXIT
export TMPDIR="$probe_dir"
/usr/bin/cc -Wall -Wextra -Werror -O2 probe.c -o "$probe_dir/probe"
/usr/bin/cc -Wall -Wextra -Werror -O2 -rdynamic -fno-omit-frame-pointer sigprof.c -o "$probe_dir/sigprof" -ldl
timeout 5s "$probe_dir/probe" | tee probe.log
timeout 5s taskset -c "${DIAG_CPU:-0}" "$probe_dir/sigprof" | tee sigprof.log
{
    date -u
    uname -a
    id
    for name in perf strace bpftrace gdb gprof eu-stack pstack py-spy taskset lscpu; do
        command -v "$name" || printf '%s unavailable\n' "$name"
    done
    for name in /proc/sys/kernel/{perf_event_paranoid,io_uring_disabled,kptr_restrict,yama/ptrace_scope} \
        /sys/fs/cgroup/{cpu.max,cpu.weight,cpuset.cpus.effective,cpu.stat,cpu.pressure} \
        /sys/fs/cgroup/{memory.max,pids.max} /proc/sys/net/ipv4/ip_local_port_range \
        /proc/loadavg /proc/self/cgroup /proc/self/limits; do
        printf '\n%s\n' "$name"
        cat "$name"
    done
    rg '^Cap|^Seccomp|^Cpus_allowed_list|^Mems_allowed_list' /proc/self/status
    ls -la /sys/kernel/tracing
    ls -1 /sys/bus/event_source/devices
    lscpu
    lscpu -e=CPU,NODE,SOCKET,CORE,ONLINE
    python3 host.py
} | tee host.log
