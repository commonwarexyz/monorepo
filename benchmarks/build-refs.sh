#!/usr/bin/env bash
set -euo pipefail
H=$(cd "$(dirname "$0")"/harnesses && pwd)
work=$(realpath -m "${1:-$HOME/bench}")
mkdir -p "$work"/{out,builds}
cd "$work"
D=$H/c_drivers
P=$work/PQClean
F=$P/crypto_sign
O=$work/faest-arch-opt
R=$work/faest-ref
export RUSTUP_TOOLCHAIN=1.100.1 RUSTFLAGS="--cfg commonware_stability_WIP"
. "$HOME/.cargo/env"
# Match the three reference source trees on both hosts.
checkout_reference() {
  local folder=$1 upstream=$2 revision=$3
  git init -q "$folder"
  git -C "$folder" fetch -q --depth=1 "https://github.com/$upstream.git" "$revision"
  git -C "$folder" checkout -q --detach "$revision"
  test "$(git -C "$folder" rev-parse HEAD)" = "$revision"
}
checkout_reference "$P" PQClean/PQClean 0586a824fc0d49df0b6b6e9179d8d15d06d0974f
checkout_reference "$O" faest-sign/faest-arch-opt 1d8330979cb467c54edac43ffe695da249fa3417
checkout_reference "$R" faest-sign/faest-ref 67fd7dd20def2fdf96a0966868f7485454e7ad88

# Use the upstream FAEST build configuration and its generated include paths.
python3 -m venv "$work/py"
"$work/py/bin/pip" install meson==1.12.1 ninja==1.13.2
export PATH="$work/py/bin:$PATH"
(CC=gcc-14 CXX=g++-14 meson setup "$O/build" "$O" --buildtype=release -Doptimization=3 -Db_lto=true)
(
  cd "$O/build"
  ninja -j6 libfaest.a librandomness_os.a subprojects/xkcp/libxkcp.a
  read -r -a includes < <(python3 -c 'import json,shlex; args=next(j["command"] for j in json.load(open("compile_commands.json")) if "g++-14" in j["command"] and j["output"].startswith("libfaest.a.p/"));print(" ".join(a for a in shlex.split(args) if a.startswith("-I")))')
  g++-14 -std=c++23 -O3 -march=native -DNDEBUG -flto=auto "${includes[@]}" "$D/bench_faest_opt.cpp" libfaest.a librandomness_os.a subprojects/xkcp/libxkcp.a -lcrypto -lm -o "$work/bench_faest_opt"
)
meson setup "$R/build" "$R" --buildtype=release -Ddefault_library=shared
ninja -C "$R/build" -j4 libfaest.so.2.0.0
gcc -O3 -march=native -I"$R" -I"$R/build" "$D/bench_faest_ref.c" -L"$R/build" -lfaest -Wl,-rpath,"$R/build" -lcrypto -lm -o "$work/bench_faest_ref"

# Use the accelerated PQClean directory when it exists for this CPU.
if [[ $(uname -m) == aarch64 ]];then
  fn=aarch64
  sha2=clean
  shake=aarch64
else
  fn=avx2
  sha2=avx2
  shake=avx2
fi
for variant in 512 1024;do
  make -j4 -C "$F/falcon-$variant/$fn"
done
gcc -O3 -march=native -I"$P/common" "$D/bench_pqclean_falcon.c" "$F/falcon-512/$fn/libfalcon-512_$fn.a" "$F/falcon-1024/$fn/libfalcon-1024_$fn.a" "$P/common/"{randombytes,fips202}.c -lm -o "$work/bench_pqclean_falcon"
files=()
extra=()
if [[ $shake == aarch64 ]];then
  extra+=("$F/sphincs-shake-128f-simple/aarch64/f1600x2.o" "-Wl,--defsym=_f1600x2=__f1600x2")
fi
for family in sha2 shake; do
  arch="${!family}"
  for param in 128f 128s 192f 192s 256f 256s;do
    name=sphincs-$family-$param-simple
    dir=$F/$name/$arch
    if [[ $arch == aarch64 ]];then
      make -j5 -C "$dir" CC=clang AS="clang -c -march=armv8.4-a+sha3"
    else
      make -j5 -C "$dir"
    fi
    files+=("$dir/lib${name}_${arch}.a")
  done
done
gcc -O3 -march=native -I"$P/common" -I"$F" "$D/bench_pqclean_slh.c" "${extra[@]}" "${files[@]}" "$P/common/"{randombytes,sha2,fips202}.c -lm -o "$work/bench_pqclean_slh"
for alg in aes keccak;do
  gcc -O3 -march=native "$D/bench_openssl_$alg.c" -lcrypto -o "$work/bench_openssl_$alg"
done

# Capture the environment together with the run.
lscpu > out/cpu.txt
{ rustc -Vv; cargo -V; openssl version; gcc-14 -v 2>&1|tail -1; clang --version; cat /etc/os-release; uname -rm; date -u; echo "$RUSTFLAGS"; } > out/toolchains.txt
{ for x in "$P" "$R" "$O"; do echo "$(basename "$x") $(git -C "$x" rev-parse HEAD)"; done; gcc -v 2>&1 | tail -1; meson --version; ninja --version; } > out/references.txt
echo "Build complete in $work."
