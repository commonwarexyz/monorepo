#!/usr/bin/env bash
# Checks that the checked-in generated tree is what the extractor writes today.
#
#  1. Regenerates Commonware/Extracted, COVERAGE.md, TRUSTED-RULES.md and the survey into a
#     temporary directory and fails on any difference from the checked-in files, including
#     extra or missing files. A second extraction, from a copy of the tree at another path and
#     built in another target directory, must write the same bytes.
#  2. Fails when a generated file names an absolute path of this machine or holds a hash.
#  3. Compares the Commonware items that are not generated (the "Items that are not generated"
#     rows that are written directly or declared, plus every opaque Commonware declaration and
#     opaque or hidden-type instance in Extracted/*/Decls.lean and Stubs.lean) with
#     extractor/not-generated.allow. A row that the file does not list fails, and so does a
#     line of the file that matches no row, so the file only shrinks. The runtime traits Blob,
#     Storage, Clock and Supervisor are the runtime boundary: their meaning is the runtime
#     model, and they are not listed.
#  4. Verifies that removing an allowlisted opaque item fails the allowlist check.
#
# Usage: verification/check.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
failed=0

# 1. Regenerate and compare. The output must not depend on where the checkout is or where cargo
# builds: a def path hash, for one, changes with both. So a copy of the tree at another path
# extracts into another target directory at the same time. The copy is outside the checkout,
# where cargo would take it for a part of the checkout's workspace. Its target directory stays
# under target/, so the dependencies build once.
repo="$(cd "$here/.." && pwd)"
moved="$tmp/tree"
mkdir -p "$moved"
(cd "$repo" && tar cf - --exclude=./target --exclude=./.git --exclude=.lake .) | (cd "$moved" && tar xf -)
COMMONWARE_EXTRACT_DEST="$tmp/gen" "$here/extractor/extract.sh" > "$tmp/extract.log" 2>&1 &
first=$!
(cd "$tmp" && COMMONWARE_EXTRACT_DEST="$tmp/moved" CARGO_TARGET_DIR="$repo/target/verification-moved" \
    "$moved/verification/extractor/extract.sh") > "$tmp/moved.log" 2>&1 &
second=$!
if ! wait "$first"; then
    kill "$second" 2>/dev/null || true
    echo "FAIL extract.sh, log follows"; tail -20 "$tmp/extract.log"; exit 1
fi
if ! wait "$second"; then
    echo "FAIL extract.sh in a copy of the tree, log follows"; tail -20 "$tmp/moved.log"; exit 1
fi
if ! diff -r "$tmp/gen" "$tmp/moved" > "$tmp/diff" 2>&1; then
    echo "FAIL the output depends on the path of the checkout or of the target directory:"
    head -20 "$tmp/diff"; failed=1
fi
for part in lean/Commonware/Extracted extractor/COVERAGE.md extractor/TRUSTED-RULES.md extractor/survey; do
    if ! diff -r "$tmp/gen/$part" "$here/$part" > "$tmp/diff" 2>&1; then
        echo "FAIL $part differs from a fresh extraction:"; head -20 "$tmp/diff"; failed=1
    fi
done

# 2. No path of this machine. An absolute path is a slash at the start of a line or after a
# space, a tab, a bracket, a backquote, a double quote, an equals sign or an at sign, as in
# portable.rs.
if grep -rnE '(^|[ 	(`"=@])/[A-Za-z0-9_.-]+/' "$here/lean/Commonware/Extracted" \
    "$here/extractor/COVERAGE.md" "$here/extractor/TRUSTED-RULES.md" "$here/extractor/survey" > "$tmp/paths"; then
    echo "FAIL generated files name absolute paths:"; head -5 "$tmp/paths"; failed=1
fi
# A run of 16 or more hex digits is a hash, and a hash of an identity can change with the
# machine. Two kinds are stable and allowed: the hash of the content of targets.toml on the
# provenance line, and the digits of a typed numeric literal (n : T).
if grep -rnE '[0-9A-Fa-f]{16,}' "$here/lean/Commonware/Extracted" "$here/extractor/COVERAGE.md" \
    "$here/extractor/TRUSTED-RULES.md" "$here/extractor/survey" \
    | grep -vE '^[^:]*:[0-9]+:(-- |<!-- |# )Provenance: extractor ' \
    | sed -E 's/\([0-9]+ : //g' | grep -E '^[^:]*:[0-9]+:.*[0-9A-Fa-f]{16,}' > "$tmp/hashes"; then
    echo "FAIL generated files hold hashes:"; head -5 "$tmp/hashes"; failed=1
fi

# 3. Items that are not generated, against the allowlist.
boundary='^commonware_runtime[.](Blob|Storage|Clock|Supervisor)([.]|$)'

collect_rows() {
    {
        cat "$here"/lean/Commonware/Extracted/*/unextracted.md \
            | awk -F' [|] ' '/^[|] commonware_/ && $4 !~ /imported crate/ && $4 !~ /^generated class/ { print $2 }'
        awk '
            /^(noncomputable |private )*opaque commonware_/ {
                for (i = 1; i <= NF; i++) {
                    if ($i == "opaque" && i < NF) { print $(i + 1); break }
                }
            }
        ' "$here"/lean/Commonware/Extracted/*/Decls.lean \
            "$here"/lean/Commonware/Extracted/*/Stubs.lean
        awk '
            /^instance / {
                head = $0
                sub(/^instance( \(priority := low\))?( [^ {[(:][^ ]*)?( (\{[^}]*\}|\[[^]]*\]))* : /, "", head)
                sub(/ where$/, "", head)
                is_low = ($0 ~ /^instance \(priority := low\)/)
                has_cw = (head ~ /commonware_/)
                in_inst = has_cw
                emitted = 0
                if (has_cw && !is_low) {
                    print "instance " head
                    emitted = 1
                }
                next
            }
            in_inst && /^  / {
                if (!emitted && $0 ~ /Commonware\.Std\.Opaque\.pick/) {
                    print "instance " head
                    emitted = 1
                }
                next
            }
            { in_inst = 0; emitted = 0 }
        ' "$here"/lean/Commonware/Extracted/*/Decls.lean
    } | grep -vE "$boundary" | LC_ALL=C sort -u
}

check_allowlist() {
    local allow_file="$1" rows_file="$2" out_dir="$3"
    local rc=0
    grep -v '^#' "$allow_file" | grep -v '^$' | cut -f1 | LC_ALL=C sort > "$out_dir/allow"
    if [ -n "$(LC_ALL=C sort "$out_dir/allow" | uniq -d)" ]; then
        echo "FAIL not-generated.allow lists an item twice:"; uniq -d "$out_dir/allow"; rc=1
    fi
    if grep -v '^#' "$allow_file" | grep -v '^$' | grep -qvP '^[^\t]+\t\S'; then
        echo "FAIL not-generated.allow has a line without a reason after a tab"; rc=1
    fi
    LC_ALL=C comm -23 "$rows_file" "$out_dir/allow" > "$out_dir/new"
    LC_ALL=C comm -13 "$rows_file" "$out_dir/allow" > "$out_dir/stale"
    if [ -s "$out_dir/new" ]; then
        echo "FAIL Commonware items not generated and not in not-generated.allow:"; cat "$out_dir/new"; rc=1
    fi
    if [ -s "$out_dir/stale" ]; then
        echo "FAIL not-generated.allow lines that match no item (delete them):"; cat "$out_dir/stale"; rc=1
    fi
    return $rc
}

collect_rows > "$tmp/rows"
if ! check_allowlist "$here/extractor/not-generated.allow" "$tmp/rows" "$tmp"; then
    failed=1
fi

# 4. Negative self-test: removing an allowlisted opaque item (or hidden-type instance) must fail.
if [ $failed -eq 0 ]; then
    mkdir -p "$tmp/selftest"
    samples=()
    s_op="$(awk '/^(noncomputable |private )*opaque commonware_/ {
        for (i = 1; i <= NF; i++) if ($i == "opaque" && i < NF) { print $(i + 1); break }
    }' "$here"/lean/Commonware/Extracted/*/Decls.lean | grep -vE "$boundary" | head -1 || true)"
    [ -n "$s_op" ] && samples+=("$s_op")
    s_inst="$(grep '^instance core.' "$tmp/rows" | head -1 || true)"
    [ -n "$s_inst" ] && samples+=("$s_inst")
    if [ ${#samples[@]} -eq 0 ] && [ -s "$tmp/allow" ]; then
        samples+=("$(head -1 "$tmp/allow")")
    fi
    if [ ${#samples[@]} -gt 0 ]; then
        for sample in "${samples[@]}"; do
            awk -F'\t' -v s="$sample" '$1 != s' "$here/extractor/not-generated.allow" > "$tmp/selftest/allow"
            if check_allowlist "$tmp/selftest/allow" "$tmp/rows" "$tmp/selftest" > "$tmp/selftest/log" 2>&1; then
                echo "FAIL self-test: removing $sample from not-generated.allow did not fail"; failed=1
            elif ! grep -qF "$sample" "$tmp/selftest/log"; then
                echo "FAIL self-test: failure output did not name removed item $sample"; failed=1
            fi
        done
    else
        printf 'commonware_selftest.missing_opaque\n' > "$tmp/selftest/rows"
        if check_allowlist "$here/extractor/not-generated.allow" "$tmp/selftest/rows" "$tmp/selftest" > "$tmp/selftest/log" 2>&1; then
            echo "FAIL self-test: synthetic missing opaque item did not fail"; failed=1
        fi
    fi
fi

if [ $failed -eq 0 ]; then
    echo "ok: generated tree is current, $(wc -l < "$tmp/allow") items left in not-generated.allow"
fi
exit $failed
