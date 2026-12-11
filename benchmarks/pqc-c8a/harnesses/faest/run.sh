#!/bin/bash
set -euxo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
rm -f ~/bench/DONE
gcc -O3 -march=native -I/home/ubuntu/bench/faest-ref -I/home/ubuntu/bench/faest-ref/build \
  /home/ubuntu/bench/bench_faest_ref.c -L/home/ubuntu/bench/faest-ref/build -lfaest \
  -Wl,-rpath,/home/ubuntu/bench/faest-ref/build -lcrypto -lm -o /home/ubuntu/bench/bench_faest_ref
mkdir -p ~/bench/cw_faest/src
cat > ~/bench/cw_faest/Cargo.toml << 'TOML'
[package]
name = "cw_faest"
version = "0.1.0"
edition = "2024"

[dependencies]
commonware-cryptography = { path = "/home/ubuntu/monorepo/cryptography" }
commonware-cryptography-faest = { path = "/home/ubuntu/monorepo/cryptography/faest" }
commonware-math = { path = "/home/ubuntu/monorepo/math" }
commonware-utils = { path = "/home/ubuntu/monorepo/utils" }
serde_json = "1"
TOML
cd ~/bench/cw_faest
RUSTFLAGS="--cfg commonware_stability_WIP" cargo build --release
taskset -c 0 ~/bench/bench_faest_ref > ~/bench/ref_out.jsonl
taskset -c 0 ./target/release/cw_faest > ~/bench/cw_out.json
python3 -c '
import json
ref = [json.loads(l) for l in open("/home/ubuntu/bench/ref_out.jsonl") if l.strip()]
cw = json.load(open("/home/ubuntu/bench/cw_out.json"))
json.dump({"primitive": "FAEST", "commonware": cw, "faest_ref_c": ref}, open("/home/ubuntu/bench/results.json", "w"), indent=2)
'
touch ~/bench/DONE
