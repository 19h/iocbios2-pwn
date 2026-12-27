#!/usr/bin/env bash
# Offline integrity and canonical-evidence checks.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if command -v shasum >/dev/null 2>&1; then
  HASH=(shasum -a 256)
elif command -v sha256sum >/dev/null 2>&1; then
  HASH=(sha256sum)
else
  echo "[verify] ERROR: neither shasum nor sha256sum found" >&2
  exit 1
fi

fail=0
note() { printf '[verify] %s\n' "$*"; }
ok() { printf '  ok   %s\n' "$*"; }
bad() { printf '  FAIL %s\n' "$*" >&2; fail=$((fail + 1)); }

check_sums() {
  local file="$1" dir name
  dir="$(dirname "$file")"
  name="$(basename "$file")"
  note "checksums: $file"
  if (cd "$dir" && "${HASH[@]}" -c "$name" >/dev/null); then
    ok "all hashes match"
  else
    bad "hash mismatch in $file"
  fi
}

expect() {
  local file="$1" pattern="$2" label="$3"
  if [ ! -f "$file" ]; then
    bad "$label (missing file: $file)"
  elif grep -Fq -- "$pattern" "$file"; then
    ok "$label"
  else
    bad "$label (pattern not found in $file: $pattern)"
  fi
}

reject() {
  local file="$1" pattern="$2" label="$3"
  if [ -f "$file" ] && grep -Fq -- "$pattern" "$file"; then
    bad "$label (unexpected pattern in $file: $pattern)"
  else
    ok "$label"
  fi
}

check_third_party_sums() {
  local manifest="third_party/SHA256SUMS"
  local present=0 missing=0 hash name total
  if [ ! -f "$manifest" ]; then
    bad "missing checksum manifest: $manifest"
    return
  fi
  while read -r hash name; do
    [ -n "${name:-}" ] || continue
    if [ -f "third_party/$name" ]; then
      present=$((present + 1))
    else
      missing=$((missing + 1))
    fi
  done < "$manifest"
  total=$((present + missing))
  if [ "$present" -eq 0 ]; then
    note "checksums: $manifest"
    ok "third_party binaries not downloaded yet; skipping hash check (see third_party/README.md)"
  elif [ "$missing" -gt 0 ]; then
    note "checksums: $manifest"
    bad "third_party is incomplete: $missing of $total files missing"
  else
    check_sums "$manifest"
  fi
}

check_third_party_sums
check_sums exploit/prebuilt/SHA256SUMS
check_sums artifacts/SHA256SUMS

note "canonical live weaponized log (run21)"
FINAL="evidence/live-winpe/final-weaponized/HAVOC.TXT"
expect "$FINAL" "=== RESULT: failures=0 ===" "run21 reports failures=0"
expect "$FINAL" "child-token-user=S-1-5-18" "custom child sees S-1-5-18"
expect "$FINAL" "[PASS] data-only token escalation via MCHBAR + 0x2450/0x2454" "data-only token escalation PASS"
expect "$FINAL" "0x2454 write verified by 0x2450 and PhysHelper" "0x2454 write verified"
expect "$FINAL" "restored gate bytes=488bc44889580857" "kernel gate bytes restored"
expect "$FINAL" "[PASS] PreviousMode(+0x232)=0 live gate bypass" "PreviousMode live bypass PASS"
expect "$FINAL" "privs disabled + PreviousMode=0: 0x2420 ok=1 err=0" "gated IOCTL succeeds with privileges disabled"
expect "$FINAL" "Final MCHBAR restore: 0x0000000000000000" "MCHBAR restored"
reject "$FINAL" "[FAIL]" "no FAIL lines in run21"

note "baseline havoc chain"
BASE="evidence/live-winpe/baseline-havoc/HAVOC.TXT"
expect "$BASE" "verify token user = S-1-5-18" "verify child sees SYSTEM"
expect "$BASE" "verify RegQueryValueEx(Pwned) result=0 value='SYSTEM_ESCALATION_OK'" "SYSTEM-only registry value read"
expect "$BASE" "parent verifies SeSinglePrivilegeCheck bytes: 48 8b c4 48 89 58 08 57" "parent verifies gate bytes restored"
expect "$BASE" "child-initial token user = S-1-5-21-1111111111-2222222222-3333333333-1001" "low-priv child token initial SID"

note "gate reachability and SDDL"
GATE="evidence/live-winpe/gate/gate_result.txt"
expect "$GATE" "[SD] SDDL: O:BAG:SYD:(A;;0x1201bf;;;WD)" "device SDDL grants Everyone access"
expect "$GATE" "[gate lowbox] could not open device at all" "AppContainer/LowBox fails CreateFile"
expect "$GATE" "0x89FF2420: ok=0 err=1314" "privilege gate denies token without SeAudit/SeSystemEnv"

note "legacy safe suite"
SAFE="evidence/legacy/iocresult_safe.txt"
expect "$SAFE" "version value/status = 0x06050104" "version value 0x06050104"
expect "$SAFE" "both disabled: read MSR (privileged)=[gate_none_msr] ioctl=89ff2420 ok=0 err=1314" "gate fails with both privileges disabled"
expect "$SAFE" "[msr_bypass] ioctl=89ff2444 ok=1 err=0 returned=0x818" "0x2444 returns 0x818"

note "overflow BSOD"
expect "evidence/legacy/iocresult_overflow.txt" "size=0x4000" "overflow trigger size recorded"
expect "evidence/legacy/bsod_page_fault_in_nonpaged_area.txt" "PAGE FAULT IN NONPAGED AREA" "real BSOD stop code captured"

note "firmware/SMM q35 proof"
FW="evidence/live-winpe/firmware-smm/qemu_havoc.txt"
expect "$FW" "SMRAM marker 0xB0000 after SMI = 0x42 (expected 0x42)" "SMM stub wrote marker 0x42"
expect "$FW" "RESULT: SMM code execution from patched SMRAM = PASS" "SMM execution PASS"

note "q35 ECAM / physical plane"
Q35="evidence/live-winpe/physical-plane/q35_havoc.txt"
expect "$Q35" "phys_write_cached(0xB0000048, 0x10000001) ok=1" "ECAM MCHBAR rebase write"
expect "$Q35" "0x244C sel=0 ok=1 info=0x8 out=0100001000000000" "MCHBAR readback after rebase"
expect "$Q35" "read ecam 0xB0050000 ok=1 id=100e8086" "e1000 identified through ECAM physical read"

note "emulator proofs"
expect "evidence/emulator/baseline_emulator_proof.txt" "cleanup used MmUnmapIoSpace on contiguous allocation: True" "Unknown1B8 allocator-mismatch race"
expect "evidence/emulator/baseline_emulator_proof.txt" "filter 0x140003482 ExceptionCode=0xc0000005 -> 0" "dead exception filter (0xC0000005)"
expect "evidence/emulator/audit_tests_output.txt" "outlen=4 status=0x0 info=0x100" "audit T1 0x2464 Information overrun"
expect "evidence/emulator/architecture_newproofs.txt" "0x2454" "architecture proofs mention selector bug"
expect "evidence/verification/emu_verify.out" "25/25 PASS" "independent verifier 25/25 PASS"

note "final result"
if [ "$fail" -eq 0 ]; then
  note "PASS: all checks succeeded"
  exit 0
fi
note "FAIL: $fail check(s) failed"
exit 1
