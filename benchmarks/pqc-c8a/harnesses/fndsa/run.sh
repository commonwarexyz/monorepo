#!/bin/bash
set -euxo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
rm -f ~/bench/DONE
gcc -O3 -march=native /home/ubuntu/bench/bench_pqclean_falcon.c \
  /home/ubuntu/bench/PQClean/crypto_sign/falcon-512/avx2/libfalcon-512_avx2.a \
  /home/ubuntu/bench/PQClean/crypto_sign/falcon-1024/avx2/libfalcon-1024_avx2.a \
  /home/ubuntu/bench/PQClean/common/randombytes.c /home/ubuntu/bench/PQClean/common/fips202.c \
  -I/home/ubuntu/bench/PQClean/common -lm -o /home/ubuntu/bench/bench_pqclean_falcon
mkdir -p ~/bench/fndsa_bench/src
cat > ~/bench/fndsa_bench/Cargo.toml << 'TOML'
[package]
name = "fndsa_bench"
version = "0.1.0"
edition = "2024"

[dependencies]
commonware-cryptography = { path = "/home/ubuntu/monorepo/cryptography" }
commonware-cryptography-fn-dsa = { path = "/home/ubuntu/monorepo/cryptography/fn-dsa" }
commonware-math = { path = "/home/ubuntu/monorepo/math" }
commonware-utils = { path = "/home/ubuntu/monorepo/utils" }
fn-dsa = "0.4.0"
rand_core_06 = { package = "rand_core", version = "0.6" }
serde_json = "1"
TOML
cd ~/bench/fndsa_bench
RUSTFLAGS="--cfg commonware_stability_WIP" cargo build --release
taskset -c 0 ~/bench/bench_pqclean_falcon > ~/bench/pqclean_out.jsonl
taskset -c 0 ./target/release/fndsa_bench > ~/bench/rust_out.json
python3 -c '
import json
pqc = [json.loads(l) for l in open("/home/ubuntu/bench/pqclean_out.jsonl") if l.strip()]
ru = json.load(open("/home/ubuntu/bench/rust_out.json"))
ru["primitive"] = "Falcon / FN-DSA"
ru["pqclean_avx2_c_hw_f64"] = pqc
json.dump(ru, open("/home/ubuntu/bench/results.json", "w"), indent=2)
'
touch ~/bench/DONE
