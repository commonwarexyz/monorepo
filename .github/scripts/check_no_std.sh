#!/usr/bin/env bash
set -eo pipefail

no_std_packages=(
  commonware-codec
  commonware-utils
  commonware-cryptography
  commonware-cryptography-curve25519
  commonware-cryptography-fn-dsa
  commonware-math
  commonware-storage
  commonware-parallel
)

target="riscv32imac-unknown-none-elf"
image="ghcr.io/commonwarexyz/monorepo/rust-riscv32imac-cross@sha256:41e68788e362c24f5398e321cf701e709d14ddf2f7b419cfcb90216afa292ab8"

# The image sets RUSTFLAGS, which overrides .cargo/config.toml, so append the WIP cfg (and any
# caller flags) to it inside the container.
extra_rustflags="${RUSTFLAGS:+$RUSTFLAGS }-D warnings --cfg commonware_stability_WIP"

docker_run_args=(docker run -d --rm -v "$(pwd):/workdir" -w /workdir)
if [ -n "${NO_STD_CARGO_CACHE:-}" ]; then
  mkdir -p "$NO_STD_CARGO_CACHE"
  docker_run_args+=(-v "$NO_STD_CARGO_CACHE:/cargo-cache" -e CARGO_HOME=/cargo-cache)
fi
cid="$("${docker_run_args[@]}" "$image" sleep infinity)"
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT

for package in "${no_std_packages[@]}"; do
  build_cmd=(docker exec \
    -e EXTRA_RUSTFLAGS="$extra_rustflags" \
    "$cid" sh -c 'RUSTFLAGS="$RUSTFLAGS $EXTRA_RUSTFLAGS" exec "$@"' sh \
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
