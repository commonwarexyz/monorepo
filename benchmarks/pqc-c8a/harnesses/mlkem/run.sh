#!/bin/bash
set -euxo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
rm -f ~/bench/DONE
cd ~/bench/mlkem_bench
RUSTFLAGS="--cfg commonware_stability_WIP" cargo build --release
taskset -c 0 ./target/release/mlkem_bench > ~/bench/results.json
touch ~/bench/DONE
