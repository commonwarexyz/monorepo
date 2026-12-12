#!/bin/bash
set -euxo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
rm -f ~/bench/DONE
gcc -O3 -march=native /home/ubuntu/bench/bench_pqclean_slh.c \
  /home/ubuntu/bench/PQClean/crypto_sign/sphincs-sha2-128f-simple/avx2/libsphincs-sha2-128f-simple_avx2.a \
  /home/ubuntu/bench/PQClean/crypto_sign/sphincs-shake-128f-simple/avx2/libsphincs-shake-128f-simple_avx2.a \
  /home/ubuntu/bench/PQClean/crypto_sign/sphincs-sha2-128s-simple/avx2/libsphincs-sha2-128s-simple_avx2.a \
  /home/ubuntu/bench/PQClean/common/randombytes.c /home/ubuntu/bench/PQClean/common/fips202.c /home/ubuntu/bench/PQClean/common/sha2.c \
  -I/home/ubuntu/bench/PQClean/common -o /home/ubuntu/bench/bench_pqclean_slh
mkdir -p ~/bench/slh_bench/src
cat > ~/bench/slh_bench/Cargo.toml << 'TOML'
[package]
name = "slh_bench"
version = "0.1.0"
edition = "2024"

[dependencies]
commonware-cryptography = { path = "/home/ubuntu/monorepo/cryptography" }
commonware-cryptography-slh-dsa = { path = "/home/ubuntu/monorepo/cryptography/slh-dsa" }
commonware-math = { path = "/home/ubuntu/monorepo/math" }
commonware-utils = { path = "/home/ubuntu/monorepo/utils" }
slh-dsa = "0.2.0"
signature = "3.0.0-pre.5"
rand_core_06 = { package = "rand_core", version = "0.6" }
serde_json = "1"
TOML
cd ~/bench/slh_bench
RUSTFLAGS="--cfg commonware_stability_WIP" cargo build --release
taskset -c 0 ~/bench/bench_pqclean_slh > ~/bench/pqclean_out.jsonl
taskset -c 0 ./target/release/slh_bench > ~/bench/rust_out.json
python3 -c '
import json
pqc = [json.loads(l) for l in open("/home/ubuntu/bench/pqclean_out.jsonl") if l.strip()]
ru = json.load(open("/home/ubuntu/bench/rust_out.json"))
ru["primitive"] = "SLH-DSA"
ru["pqclean_avx2_c"] = pqc
json.dump(ru, open("/home/ubuntu/bench/results.json", "w"), indent=2)
'
touch ~/bench/DONE
