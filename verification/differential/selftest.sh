#!/usr/bin/env bash
# The crash search must find known regressions of the production code, unaided. Each
# fixtures/<name>.patch changes production Rust: a regression that only crashes in a row expose,
# with no checksum coincidence. The same sources of this crate are built against a tree of links
# to this repository in which that patch is applied to copies of the files it changes, and
# search-check of fixtures/<name>.expected must pass there (README, "The crash search"). Nothing
# in this repository is changed.
# Usage: selftest.sh [name ...]   (every fixture by default, built in $CARGO_TARGET_DIR/selftest
#   or target/selftest)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
export RUSTC_WRAPPER=
target="${CARGO_TARGET_DIR:-$here/target}/selftest"
mkdir -p "$target"

# Make directory $1 of the tree, and each directory above it, a real directory whose entries
# link to the repository's, top down, so that one entry can be replaced. Only links are removed:
# nothing is ever removed through a link into the repository.
shadow() {
  local path="" part parts e
  IFS=/ read -ra parts <<< "$1"
  for part in "${parts[@]}"; do
    path="${path:+$path/}$part"
    [ -L "$tree/$path" ] || continue
    rm "$tree/$path"
    mkdir "$tree/$path"
    for e in "$root/$path"/* "$root/$path"/.[!.]*; do
      [ -e "$e" ] || continue
      ln -s "$e" "$tree/$path/$(basename "$e")"
    done
  done
}

# Replace the link of file $1 of the tree with a copy of the repository's file.
own() {
  shadow "$(dirname "$1")"
  [ -L "$tree/$1" ] || { echo "selftest.sh: $1 is not a link in the tree" >&2; exit 1; }
  rm "$tree/$1"
  cp "$root/$1" "$tree/$1"
}

names=("$@")
if [ ${#names[@]} -eq 0 ]; then
  for p in "$here"/fixtures/*.patch; do names+=("$(basename "$p" .patch)"); done
fi
for name in "${names[@]}"; do
  patch="$here/fixtures/$name.patch"
  # A tree at a fixed path, so that a later run rebuilds only what the patch changes.
  tree="$target/tree-$name"
  rm -rf "$tree"
  mkdir "$tree"
  for e in "$root"/* "$root"/.[!.]*; do
    [ -e "$e" ] || continue
    case "$(basename "$e")" in .git | target) continue ;; esac
    ln -s "$e" "$tree/$(basename "$e")"
  done
  # The files the patch changes as copies, and a lock file of this crate's own.
  for f in $(sed -n 's|^diff --git a/\([^ ]*\) b/.*|\1|p' "$patch"); do
    own "$f"
  done
  own verification/differential/Cargo.lock
  [ ! -L "$tree/verification/differential/target" ] || rm "$tree/verification/differential/target"
  # The tree lies inside this repository's build directory: git must not take it for a
  # subdirectory of the repository, where it skips every path outside the tree.
  (cd "$tree" && GIT_CEILING_DIRECTORIES="$target" git apply "$patch")
  for f in $(sed -n 's|^diff --git a/\([^ ]*\) b/.*|\1|p' "$patch"); do
    if cmp -s "$root/$f" "$tree/$f"; then
      echo "selftest.sh: $name.patch left $f unchanged" >&2
      exit 1
    fi
  done
  cargo build --release --quiet --manifest-path "$tree/verification/differential/Cargo.toml" \
    --target-dir "$target"
  # The driver of this regression stays for searches by hand: $target/bin-<name>.
  cp "$target/release/commonware-differential" "$target/bin-$name"
  echo "selftest $name:"
  "$target/bin-$name" search-check "$here/fixtures/$name.expected"
done
