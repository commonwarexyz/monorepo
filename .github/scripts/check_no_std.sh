#!/usr/bin/env bash
set -eo pipefail

no_std_packages=(
  commonware-codec
  commonware-utils
  commonware-cryptography
  commonware-cryptography-aes
  commonware-cryptography-blake3
  commonware-cryptography-crc
  commonware-cryptography-curve25519
  commonware-cryptography-faest
  commonware-cryptography-fn-dsa
  commonware-cryptography-keccak
  commonware-cryptography-legacy
  commonware-cryptography-ml-dsa
  commonware-cryptography-ml-kem
  commonware-cryptography-sha2
  commonware-cryptography-slh-dsa
  commonware-cryptography-traits
  commonware-cryptography-wots-c
  commonware-math
  commonware-storage
  commonware-parallel
)

target="riscv32imac-unknown-none-elf"
image="ghcr.io/commonwarexyz/monorepo/rust-riscv32imac-cross@sha256:41e68788e362c24f5398e321cf701e709d14ddf2f7b419cfcb90216afa292ab8"

# The image sets RUSTFLAGS, which overrides .cargo/config.toml, so append the WIP cfg (and any
# caller flags) to it inside the container.
extra_rustflags="${RUSTFLAGS:+$RUSTFLAGS }-D warnings --cfg commonware_stability_WIP"

for package in "${no_std_packages[@]}"; do
  build_cmd=(docker run \
    --rm \
    -v `pwd`:/workdir \
    -w="/workdir" \
    -e EXTRA_RUSTFLAGS="$extra_rustflags" \
    "$image" sh -c 'RUSTFLAGS="$RUSTFLAGS $EXTRA_RUSTFLAGS" exec "$@"' sh \
    cargo +nightly build -p "$package" -Zbuild-std=core,alloc --no-default-features --target "$target" --release --message-format=json-render-diagnostics)
  pretty_cmd="${build_cmd[*]}"
  if [ -n "$CI" ]; then
    echo "::group::${pretty_cmd}"
  else
    printf "\n%s:\n  %s\n" "$package" "$pretty_cmd"
  fi

  "${build_cmd[@]}" |
    jq -r --arg name "${package//-/_}" '
      select(.reason == "compiler-artifact" and .target.name == $name)
      | .filenames[]
      | select(endswith(".rlib"))
      | sub("^/workdir/"; "")
    ' |
    while IFS= read -r artifact; do
      du -h "$artifact"
    done

  if [ -n "$CI" ]; then
    echo "::endgroup::"
  fi
done
