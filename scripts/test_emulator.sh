#!/usr/bin/env bash
# Run the Unicorn emulator probes against third_party/iocbios2.sys.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-python3}"
EMU="$ROOT/exploit/emulator/ioc_emu.py"

has_deps() {
  "$1" -c 'import unicorn, pefile' >/dev/null 2>&1
}

if ! has_deps "$PYTHON"; then
  if [ -x "$ROOT/.venv/bin/python" ] && has_deps "$ROOT/.venv/bin/python"; then
    PYTHON="$ROOT/.venv/bin/python"
  else
    echo "[emulator] installing requirements into $ROOT/.venv ..."
    "$PYTHON" -m venv "$ROOT/.venv"
    "$ROOT/.venv/bin/python" -m pip install --quiet --disable-pip-version-check \
      -r "$ROOT/exploit/emulator/requirements.txt"
    PYTHON="$ROOT/.venv/bin/python"
  fi
fi

if ! has_deps "$PYTHON"; then
  echo "[emulator] ERROR: $PYTHON cannot import unicorn and pefile" >&2
  exit 1
fi

if [ ! -f "$ROOT/third_party/iocbios2.sys" ]; then
  echo "[emulator] ERROR: missing $ROOT/third_party/iocbios2.sys" >&2
  echo "[emulator] Download the third_party files from MEGA; see third_party/README.md" >&2
  exit 1
fi

echo "[emulator] python: $("$PYTHON" --version 2>&1) ($PYTHON)"
echo "[emulator] driver: $ROOT/third_party/iocbios2.sys"

TESTS=(
  version
  filter
  race
  leak_cpuid
  leak_portread
  leak_portwrite
  notify_leak
  phys_read_oob
  hpet_overflow
  cached_overflow
  hpet_write
  alloc_fail
  msr_bypass
  oc_bypass
  msr_leak_fail
  pci
  last_echo
)

for t in "${TESTS[@]}"; do
  echo
  echo "===== $t ====="
  IOC_DRIVER="$ROOT/third_party/iocbios2.sys" "$PYTHON" "$EMU" "$t"
done

echo
echo "[emulator] PASS: ran ${#TESTS[@]} probes"
