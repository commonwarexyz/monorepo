#!/bin/bash
set -e
S=/workspace/rebuild/scripts
source $S/env.sh
cd /workspace/rebuild/arms
python3 $S/t1a.py
python3 $S/t1b.py
python3 $S/t1c.py
rustfmt +nightly-2026-11-12 --edition 2024 $(git diff --name-only)
sed -i 's/    pub fn new(pool: &'"'"'a Pool, interval: u32) -> Self {/    pub const fn new(pool: \&'"'"'a Pool, interval: u32) -> Self {/; s/    pub fn rest(&mut self) {/    pub const fn rest(\&mut self) {/' runtime/src/iouring/sched/pool.rs
python3 $S/t1d.py
python3 $S/rewrap.py runtime/src/iouring/sched/pool.rs '//! [`Shift`] checks the global queue first on forced picks, at most [global'
