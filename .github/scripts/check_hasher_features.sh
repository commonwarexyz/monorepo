#!/usr/bin/env bash

# Check that no crate of the workspace turns on the `zeroize` feature of the RustCrypto hash crates.
# Cargo unifies features, so one crate that does makes every hasher of a build wipe itself on drop,
# which public callers pay for. Dev-dependencies are left out, because no consumer builds them. The
# check compares which hash crates have the feature, and not which dependency turned it on.

set -euo pipefail

# Compares the hash crates with the feature in a build for a target with the expected ones.
check() {
  local target=$1 expected=$2 tree found
  tree=$(cargo tree --workspace --all-features --edges no-dev --prefix none --locked --target "$target" --format '{p}|{f}')
  found=$(sed -nE 's/^(sha2|sha3|digest|block-buffer) [^|]*\|([^ ]*,)?zeroize(,[^ ]*)?( .*)?$/\1/p' <<<"$tree" | sort -u | xargs)
  if [[ "$found" != "$expected" ]]; then
    echo "On $target, the hash crates with the zeroize feature are [$found] and not [$expected]."
    echo "Find the crate with: cargo tree --workspace --all-features --edges no-dev,features --target $target --invert <crate>"
    exit 1
  fi
}

native=(x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-apple-darwin)
for target in "${native[@]}"; do
  check "$target" ""
done

# This target signs ML-DSA with the `ml-dsa` crate. Its `zeroize` feature wipes the signing key and
# turns on that of two hash crates, so each SHA-2 hasher of a build with both clears its block buffer.
check wasm32-unknown-unknown "block-buffer digest"

echo "Without dev-dependencies, no crate turns on the zeroize feature of sha2, sha3, digest or"
echo "block-buffer on: ${native[*]}"
echo "On wasm32-unknown-unknown, ml-dsa turns on that of digest and block-buffer, as expected."
