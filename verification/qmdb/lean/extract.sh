#!/bin/sh
# Extract verification/qmdb (production's storage/src/qmdb/floor/walk.rs and the spec in
# storage/src/qmdb/floor/spec.rs) to Lean with Charon and Aeneas. Writes
# CommonwareQmdb/Gen/{Types,Funs}.lean.
#
# CHARON and AENEAS name the binaries. By default they come from the tool cache that
# `cargo hax tools install charon@nightly-2026.10.31 aeneas@build-2b9e3ea` fills; any Charon and
# Aeneas of those versions work.
set -eu
cd "$(dirname "$0")"
tools_dir=${XDG_CACHE_HOME:-"$HOME/.cache"}/hax/tools
charon=${CHARON:-"$tools_dir/charon/nightly-2026.10.31/charon"}
aeneas=${AENEAS:-"$tools_dir/aeneas/build-2b9e3ea/aeneas"}

mkdir -p ../target/llbc
llbc_dir=$(cd ../target/llbc && pwd)
stage=$(mktemp -d "$llbc_dir/extract.XXXXXX")
trap 'rm -rf "$stage"' EXIT
llbc="$stage/qmdb.llbc"
(cd .. && "$charon" cargo --preset=aeneas --dest-file "$llbc" -- --locked --lib)

"$aeneas" -backend lean -split-files -loops-to-rec -extra-includes CommonwareMerkle.Prelude -dest "$stage" -subdir CommonwareQmdb/Gen "$llbc"
mkdir -p CommonwareQmdb/Gen
for name in Types Funs; do
  cp "$stage/CommonwareQmdb/Gen/$name.lean" "CommonwareQmdb/Gen/$name.lean"
done
rm -f CommonwareQmdb/Gen/Specs.lean
