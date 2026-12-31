#!/bin/sh
#
# run_smoke.sh - build ushield.ko + the smoke test, load the module, run the
# end-to-end UAPI test, then unload. Must be run as root (it loads a module).
#
#   sudo tests/run_smoke.sh
#
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if [ "$(id -u)" != "0" ]; then
    echo "run_smoke.sh: must be root (loads ushield.ko); try: sudo $0" >&2
    exit 1
fi

echo "==> building"
make launcher smoke >/dev/null
make -C /lib/modules/"$(uname -r)"/build M="$ROOT/kernel" modules >/dev/null

echo "==> loading ushield.ko"
insmod "$ROOT/kernel/ushield.ko"
trap 'rmmod ushield 2>/dev/null || true' EXIT

echo "==> smoke test"
./dist/ushield_smoke
