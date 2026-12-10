#!/bin/bash
# apply-t.sh: apply the original T commit's edits on a tree with the busy share reverted (X3 path).
set -e
S=/workspace/rebuild/scripts
source $S/env.sh
cd /workspace/rebuild/arms
python3 $S/t1.py
python3 $S/rewrap.py runtime/src/iouring/runtime.rs '//! A pool worker looks at the global queue first at most every'
python3 $S/t2.py
python3 $S/t3.py
python3 $S/rewrap.py runtime/src/iouring/runtime.rs '//! A pool worker looks at the global queue first at most every'
python3 $S/t4.py
python3 $S/rewrap.py runtime/src/iouring/runtime.rs '//! A pool worker looks at the global queue first at most every'
python3 $S/rewrap.py runtime/src/iouring/sched/pool.rs '// What a share queued behind a lone runnable would wait for that'
python3 $S/t5.py
sed -i 's/            pool::tests::on_next_overflow,/            pool::{MIN_SPAN, tests::on_next_overflow},/' runtime/src/iouring/runtime/tests.rs
python3 $S/t6.py
rustfmt +nightly-2026-11-12 --edition 2024 $(git diff --name-only)
python3 $S/rewrap.py runtime/src/iouring/sched/pool.rs '//! [`Shift`] checks the global queue first on forced picks, at most'
python3 $S/tfinal.py
