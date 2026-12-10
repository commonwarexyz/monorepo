#!/usr/bin/env bash
# Writes the generated reports of the proofs: lean/BUNDLES.md, HEADLINES.md, LEMMAS.md,
# HEADLINES-CONES.md, TRUST.md, STATUS.md, differential/CLAUSES.md and the written part of
# README.md, then runs the checks
# that read the files on disk (the orphan check of the sorry guard, the census of
# Core/LibraryChecks.lean, which writes STATUS.md). The build fails while any report differs from what the registry
# (Commonware/Proofs/BundleRegistry.lean) and the headline list (Commonware/Proofs/Headlines.lean)
# compute.
# Usage: verification/lean/reports.sh
set -euo pipefail
cd "$(dirname "$0")"
# Runs a command and prints its output only when it fails.
quiet() { local log; log=$(mktemp); "$@" > "$log" 2>&1 || { cat "$log"; rm -f "$log"; return 1; }; rm -f "$log"; }
# The modules the files below import. The files themselves may fail here on a stale report.
lake build Commonware.Proofs.Headlines Commonware.Core.LibraryChecks >/dev/null 2>&1 || true
COMMONWARE_WRITE_REPORTS=1 lake env lean Commonware/Proofs/BundleRegistry.lean
quiet lake build Commonware.Proofs.BundleRegistry
COMMONWARE_WRITE_REPORTS=1 lake env lean Commonware/Proofs/Headlines.lean
quiet lake build Commonware.Proofs.Headlines
# The page of the interface clauses, from their rows and the tally of the last differential run.
COMMONWARE_WRITE_REPORTS=1 quiet lake env lean Commonware/Differential/ClausesPage.lean
quiet lake build Commonware.Differential.ClausesPage
# The checks that read the files on disk run again even when no import of theirs changed, which
# is when lake replays their output: a new module that nothing imports changes no import.
quiet lake env lean Commonware/Core/SorryGuardCheck.lean
COMMONWARE_WRITE_REPORTS=1 quiet lake env lean Commonware/Core/LibraryChecks.lean
echo "reports written: BUNDLES.md ../HEADLINES.md ../LEMMAS.md ../HEADLINES-CONES.md ../TRUST.md" \
  "../STATUS.md ../differential/CLAUSES.md"
