#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
repo=/tmp/cand/repo
export PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin
export CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTC RUSTFLAGS CARGO_ENCODED_RUSTFLAGS LOOM_MAX_PREEMPTIONS
export CARGO_INCREMENTAL=0 LC_ALL=C
jobs=${PORT2_LOOM_JOBS:-6}
models=(
    test_park_global_return_before_blocking_catch_up
    test_global_push_and_local_backlog_racing_park_return
    test_backlog_racing_the_gated_last_search_return
    test_takes_racing_the_gated_last_search_return
)

run_arm() (
    arm=$1; shift
    fixed=$(awk -v arm="$arm" '$1 == arm {print $3}' "$here/arms.tsv")
    test -n "$fixed"
    out="$here/loom/$arm"
    mkdir -p -- "$out"
    tmp=$(mktemp -d -- "$here/loom-$arm.XXXXXXXX")
    trap 'git -C "$repo" worktree remove --force "$tmp/src"; rm -rf -- "$tmp"' EXIT
    git -C "$repo" worktree add --detach "$tmp/src" "$fixed" > "$out/worktree.log" 2>&1
    cd -- "$tmp/src"
    git cherry-pick --no-commit "$@" > "$out/cherry-pick.log" 2>&1
    git diff --cached --check
    [[ $(git diff --cached --name-only) == runtime/src/iouring/sched/idle.rs ]]
    [[ $(git rev-parse HEAD) == "$fixed" ]]
    printf '%s\n' "$fixed" "$@" > "$out/revisions.txt"
    git diff --cached > "$out/models.diff"
    export CARGO_TARGET_DIR="$tmp/target"
    printf '[%(%T)T] %s Loom build\n' -1 "$arm"
    rustup run stable cargo test --offline -j "$jobs" -p commonware-runtime --lib --release --features loom --no-run --message-format=json > "$out/build.jsonl" 2> "$out/build.log"
    binary=$(python3 - "$out/build.jsonl" <<'PY'
import json
import sys
with open(sys.argv[1]) as f:
    [name] = [
        event["executable"]
        for line in f
        if (event := json.loads(line))["reason"] == "compiler-artifact"
        and event["target"]["name"] == "commonware_runtime"
        and event["profile"]["test"] and event["executable"]
    ]
print(name)
PY
)
    for model in "${models[@]}"; do
        printf '[%(%T)T] %s %s\n' -1 "$arm" "$model"
        timeout --kill-after=10 180 "$binary" "$model" --test-threads=1 > "$out/$model.log" 2>&1
        rg -q '1 passed; 0 failed; 0 ignored' "$out/$model.log"
        rg 'test result:' "$out/$model.log" >> "$out/results.txt"
    done
    printf '0\n' > "$out/status"
)

run_arm X6 110326761c 838214bb3c
run_arm X1 8b14301234
