#!/bin/bash
set -e
S=/workspace/rebuild/scripts
source $S/env.sh
cd /workspace/rebuild/arms
python3 $S/i1.py
sed -i 's/^            idle::Searcher,$/            idle::{Park, Searcher},/' runtime/src/iouring/sched/pool.rs
rustfmt +nightly-2026-11-12 --edition 2024 $(git diff --name-only)
sed -i '918,950{s/let (task, runnable) = task(&set);/let (spawned, runnable) = task(\&set);/; s/tasks.push(task);/tasks.push(spawned);/}' runtime/src/iouring/sched/pool.rs
rustfmt +nightly-2026-11-12 --edition 2024 $(git diff --name-only)
python3 $S/i2.py
python3 $S/rewrap.py runtime/src/iouring/sched/pool.rs "//! Delivery on a nonclosing worker of the task's pool calls [\`Pool::place\`]. A"
rustfmt +nightly-2026-11-12 --edition 2024 $(git diff --name-only)
python3 $S/i4.py
rustfmt +nightly-2026-11-12 --edition 2024 $(git diff --name-only)
python3 $S/i7.py
rustfmt +nightly-2026-11-12 --edition 2024 $(git diff --name-only)
python3 $S/i8.py
rustfmt +nightly-2026-11-12 --edition 2024 $(git diff --name-only)
