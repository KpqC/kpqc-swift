#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

if [ "${KPQC_SWIFTPM_DISABLE_SANDBOX:-0}" = "1" ]; then
  swift test --disable-sandbox -c release
else
  swift test -c release
fi
