#!/bin/bash
# gen-patches.sh: write patches/NAME.patch for each prototype as a unified diff against its base.
set -euo pipefail
M=/workspace/review/port2/panel/mythos; mkdir -p "$M/patches"; rm -f "$M"/patches/*.patch
one() { N=$1; REV=$2; T=$(mktemp -d); mkdir -p "$T/a" "$T/b"; git -C /workspace archive "$REV" runtime/src/iouring | tar -x -C "$T/a"; cp -r "$T/a/runtime" "$T/b/"; python3 -I "$M/proto.py" "$N" "$T/b" > /dev/null; (cd "$T" && diff -ru a b > "$M/patches/$N.patch" || true); rm -rf "$T"; }
for n in PL PQ PT PT2 PT3 PT4 PS PDB PQD ALT ALT3 ALT4 ALL4; do one $n 4b4a74e807; done; one PD 2771b84e5c; one AP 2771b84e5c; one APD 2771b84e5c
wc -l "$M"/patches/*.patch
