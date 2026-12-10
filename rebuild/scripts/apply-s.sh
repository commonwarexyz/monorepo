#!/bin/bash
# apply-s.sh: apply the S commit's edits (on K).
set -e
S=/workspace/rebuild/scripts
source $S/env.sh
cd /workspace/rebuild/arms
python3 $S/s1.py
rustfmt +nightly-2026-11-12 --edition 2024 $(git diff --name-only)
python3 $S/s2.py
python3 $S/s2b.py
rustfmt +nightly-2026-11-12 --edition 2024 $(git diff --name-only)
python3 $S/s3.py
python3 $S/s4.py
rustfmt +nightly-2026-11-12 --edition 2024 $(git diff --name-only)
python3 $S/rewrap.py runtime/src/iouring/runtime.rs '// Shrink at once, grow at most twofold, so a few short polls do not send'
