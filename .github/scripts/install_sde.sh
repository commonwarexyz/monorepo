#!/usr/bin/env bash
set -euo pipefail

SDE_URL=https://downloadmirror.intel.com/924984/sde-external-10.13.1-2026-07-28-lin.tar.xz
SDE_SHA256=94e97d623fec54385686e1e7ba65ebc9941748c05ee451423948334892bf2b50
curl -sSfL --retry 3 "$SDE_URL" -o "$RUNNER_TEMP/sde.tar.xz"
echo "$SDE_SHA256  $RUNNER_TEMP/sde.tar.xz" | sha256sum -c -
mkdir -p "$RUNNER_TEMP/sde"
tar -xJf "$RUNNER_TEMP/sde.tar.xz" -C "$RUNNER_TEMP/sde" --strip-components=1
