#!/bin/bash
set -euxo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
rm -f ~/bench/DONE
gcc -O3 -march=native ~/bench/bench_openssl_aes.c -lcrypto -o ~/bench/bench_openssl_aes
cd ~/bench/aes_bench
RUSTFLAGS="--cfg commonware_stability_WIP" cargo build --release
taskset -c 0 ./target/release/aes_bench > ~/bench/rust_out.json
taskset -c 0 ~/bench/bench_openssl_aes > ~/bench/ossl_out.json
python3 -c '
import json
ru = json.load(open("/home/ubuntu/bench/rust_out.json"))
os = json.load(open("/home/ubuntu/bench/ossl_out.json"))
for k, v in os.items():
    ru[k]["openssl"] = v
ru["primitive"] = "AES"
json.dump(ru, open("/home/ubuntu/bench/results.json", "w"), indent=2)
'
touch ~/bench/DONE
