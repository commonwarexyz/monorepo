#!/usr/bin/env bash

# Wrapper that selects one stability level for workspace crates only.
# Used by `just check-stability` to avoid recompiling dependencies.
#
# Usage: COMMONWARE_STABILITY_LEVEL=BETA RUSTC_WORKSPACE_WRAPPER=scripts/rustc_stability_wrapper.sh cargo check
#
# The justfile creates level-specific symlinks to this script (wrapper_BETA, etc.)
# so Cargo sees different wrapper paths and correctly invalidates caches per level.
#
# The justfile saves RUSTC_WRAPPER into COMMONWARE_RUSTC_WRAPPER and clears it
# to avoid Cargo nesting ($RUSTC_WRAPPER $RUSTC_WORKSPACE_WRAPPER $RUSTC), which
# breaks tools like sccache that can't identify the wrapper as a compiler. Instead,
# this script invokes the original RUSTC_WRAPPER internally, reversing the order.

# Drop the WIP cfg that .cargo/config.toml sets, so the selected level is the only one.
# A level above WIP would otherwise still compile items gated on the WIP cfg alone.
args=()
while [ $# -gt 0 ]; do
    if [ "$1" = "--cfg" ] && [ "${2:-}" = "commonware_stability_WIP" ]; then
        shift 2
    elif [ "$1" = "--cfg=commonware_stability_WIP" ]; then
        shift
    else
        args+=("$1")
        shift
    fi
done
args+=(--cfg "commonware_stability_${COMMONWARE_STABILITY_LEVEL}")

if [ -n "$COMMONWARE_RUSTC_WRAPPER" ]; then
    exec "$COMMONWARE_RUSTC_WRAPPER" "${args[@]}"
else
    exec "${args[@]}"
fi
