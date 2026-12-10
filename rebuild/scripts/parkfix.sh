#!/bin/bash
# parkfix.sh: apply the park-branch fix to idle.rs and commit it.
set -e
cd /workspace/rebuild/arms
python3 /home/dale/.dale/scratchpad/6da2e0c3-260a-4740-a6d0-a0d360486acb/parkfix.py runtime/src/iouring/sched/idle.rs
/workspace/rebuild/scripts/commit.sh "[runtime/iouring] keep the unconditional kick on a park's global return"
