#!/usr/bin/env bash
# Build the Windows exploit, helpers, and loader into build/.
#
# Environment overrides:
#   MINGW_CC       cross compiler (default: x86_64-w64-mingw32-gcc)
#   DDK            directory containing ntddk.h (default: from compiler sysroot)
#   OSSLSIGNCODE   signing tool (default: osslsigncode)
#   BUILD_DIR      output directory (default: <repo>/build)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${BUILD_DIR:-$ROOT/build}"
CC="${MINGW_CC:-x86_64-w64-mingw32-gcc}"
SIGN="${OSSLSIGNCODE:-osslsigncode}"
CERT="$ROOT/artifacts/testcert.pem"
KEY="$ROOT/artifacts/testkey.pem"
SRC="$ROOT/exploit/windows"

if ! command -v "$CC" >/dev/null 2>&1; then
  echo "[build] ERROR: $CC not found (install mingw-w64 or set MINGW_CC)" >&2
  exit 1
fi

SYSROOT="$("$CC" -print-sysroot 2>/dev/null || true)"
if [ -z "${DDK:-}" ]; then
  for cand in \
    "$SYSROOT/x86_64-w64-mingw32/include/ddk" \
    "$SYSROOT/include/ddk" \
    "$(dirname "$(command -v "$CC")")/../x86_64-w64-mingw32/include/ddk" \
    "$(dirname "$(command -v "$CC")")/../../x86_64-w64-mingw32/include/ddk"; do
    if [ -f "$cand/ntddk.h" ]; then
      DDK="$cand"
      break
    fi
  done
fi
if [ -z "${DDK:-}" ] || [ ! -f "$DDK/ntddk.h" ]; then
  echo "[build] ERROR: ntddk.h not found. Set DDK=/path/to/include/ddk" >&2
  exit 1
fi

mkdir -p "$OUT"
echo "[build] compiler: $CC"
echo "[build] DDK:      $DDK"
echo "[build] output:   $OUT"

run() {
  echo "+ $*"
  "$@"
}

# User-mode binaries
run "$CC" -O2 -static -o "$OUT/ioc_weaponize.exe" "$SRC/ioc_weaponize.c" -ladvapi32
run "$CC" -O2 -static -o "$OUT/ioc_poc.exe" "$SRC/ioc_poc.c" -ladvapi32
run "$CC" -O2 -static -o "$OUT/loaddrv.exe" "$SRC/loaddrv.c" -ladvapi32 -lcrypt32

# Kernel helper drivers
KCFLAGS=(-O2 -nostdlib -ffreestanding -mno-red-zone -fno-stack-protector "-I$DDK")
KLDFLAGS=(-Wl,--subsystem,native -Wl,--entry,DriverEntry)
KLIBS=(-lntoskrnl -lhal -lgcc -lkernel32)

run "$CC" "${KCFLAGS[@]}" "${KLDFLAGS[@]}" -o "$OUT/physhelper_unsigned.sys" "$SRC/physhelper.c" "${KLIBS[@]}"
run "$CC" "${KCFLAGS[@]}" "${KLDFLAGS[@]}" -o "$OUT/porthelper_unsigned.sys" "$SRC/porthelper.c" "${KLIBS[@]}"

if command -v "$SIGN" >/dev/null 2>&1 && [ -f "$CERT" ] && [ -f "$KEY" ]; then
  rm -f "$OUT/physhelper_signed.sys" "$OUT/porthelper_signed.sys"
  run "$SIGN" sign -certs "$CERT" -key "$KEY" -n "IOC Test Signer" -h sha256 \
    -in "$OUT/physhelper_unsigned.sys" -out "$OUT/physhelper_signed.sys"
  run "$SIGN" sign -certs "$CERT" -key "$KEY" -n "IOC Test Signer" -h sha256 \
    -in "$OUT/porthelper_unsigned.sys" -out "$OUT/porthelper_signed.sys"
else
  echo "[build] WARNING: osslsigncode or test cert/key missing; signed helper drivers not produced"
fi

cp "$SRC/startnet.cmd" "$OUT/startnet.cmd"

(
  cd "$OUT"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 ioc_weaponize.exe ioc_poc.exe loaddrv.exe physhelper_*.sys porthelper_*.sys > SHA256SUMS
  else
    sha256sum ioc_weaponize.exe ioc_poc.exe loaddrv.exe physhelper_*.sys porthelper_*.sys > SHA256SUMS
  fi
)

echo "[build] PASS"
cat "$OUT/SHA256SUMS"
