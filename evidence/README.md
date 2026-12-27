# Evidence

These are the receipts. Every log here was pulled from a WinPE/QEMU run, an
emulator run against the real driver bytes, or the original proof package. The
files are kept as they came out, including CRLF line endings, so the SHA-256
values in the docs match what you see here.

## The final run

[`live-winpe/final-weaponized/HAVOC.TXT`](live-winpe/final-weaponized/HAVOC.TXT)
is the canonical `run21` log from `ioc_weaponize.c`. It fills 94 lines and ends
with `=== RESULT: failures=0 ===`. If you only open one file in this directory,
open this one. It shows the LSTAR/CSTAR leaks, the MCHBAR rewrite, physical
reads and writes of real `_EPROCESS.Token` fields, the `SeSinglePrivilegeCheck`
patch and restore, a custom-SID child waking up as `S-1-5-18`, and the
`PreviousMode` gate bypass with both privileges disabled.

The same directory has the `debugcon.log` progress markers and the QEMU exit
log.

The 2026-12-27 replay in [`live-winpe/replay/`](live-winpe/replay/HAVOC.TXT)
came from running `./scripts/run_winpe.sh` while putting this repo together. It
also returned `failures=0`, at different addresses. It hit the `MmMapIoSpace`
page-table-page quirk during the `PreviousMode` write, printed the error, and
succeeded through the `0x248C` + `0x201C` fallback.

## Other live runs

- [`live-winpe/baseline-havoc/HAVOC.TXT`](live-winpe/baseline-havoc/HAVOC.TXT)
  is the original low-privilege chain. The child starts with SID
  `S-1-5-21-1111111111-2222222222-3333333333-1001` and two privileges, drops
  `SeAudit` after patching the gate, opens a SYSTEM-only registry key, spawns a
  verifier that reads `SYSTEM_ESCALATION_OK`, and restores the token and kernel
  bytes.
- [`live-winpe/gate/gate_result.txt`](live-winpe/gate/gate_result.txt) records
  the device SDDL, access checks, impersonation levels, audit-only child, and
  the LowBox case that fails `CreateFile`.
- [`live-winpe/physical-plane/q35_havoc.txt`](live-winpe/physical-plane/q35_havoc.txt)
  and [`q35_len_havoc.txt`](live-winpe/physical-plane/q35_len_havoc.txt) show
  the q35 ECAM route: writing `0xB0000048 = 0x10000001` rebases MCHBAR, followed
  by real reads and writes at `0x10005918` and `0x10005990`, plus the e1000 ID
  at `0xB0050000`.
- [`live-winpe/physical-plane/i440fx_prtest4.txt`](live-winpe/physical-plane/i440fx_prtest4.txt)
  is the length sweep on i440fx. `0x2450` reads succeed through 1.5 MB and fail
  at 2 MB; `0x2460` reads succeed through 16 MB. That is where the "use 64 KiB
  chunks" advice comes from.
- [`live-winpe/firmware-smm/qemu_havoc.txt`](live-winpe/firmware-smm/qemu_havoc.txt)
  is the SMM proof on q35/SeaBIOS. The driver opens SMRAM, patches the SMI entry
  to jump to a small stub, closes SMRAM, rings the SMI through port `0xB2`, and
  finds the marker `0x42` written by SMM.
- [`live-winpe/pool-2460/`](live-winpe/pool-2460/PROBE2.TXT) holds the
  `0x2460` HPET priming dumps and the live user-buffer overrun where
  `OutLen=8` but the function still copies `0x300` bytes.
- [`live-winpe/trace/`](live-winpe/trace/trace_summary.txt) contains the
  traced run that mapped out CR4, IDT/GDT, PCI, CMOS, APM, ACPI, and the CF8
  latch rule on QEMU.

## Emulator runs

These execute the actual `third_party/iocbios2.sys` in Unicorn with a modelled
19041.1 buffered-I/O and pool layer. The `0xCC` fills are deliberate: they show
what the driver fails to initialize, not what the Windows 10 19041.1 I/O manager
leaves in the buffer.

- [`emulator/architecture_newproofs.txt`](emulator/architecture_newproofs.txt)
  — write-then-readback `0x2018`, the `0x2444` output layout, the `0x2454`
  selector bug, `0x2458` slots, MCHBAR base arithmetic, the `0x2440` fault
  path, the `0x245C` callback, and the allow-list patch that unlocks LSTAR.
- [`emulator/audit_tests_output.txt`](emulator/audit_tests_output.txt) — the
  T1 to T11 audit: Information overruns, mapping overflow, uninitialized stack
  to MSR, allocator leaks, constant `0x15`, selector matrix, and PCI fallback.
- [`emulator/baseline_emulator_proof.txt`](emulator/baseline_emulator_proof.txt)
  — the original proof battery: dead filters, allocator mismatch, tails,
  guard-byte over-read, `0x2460` overflow, `0x201C` beyond-mapping write, PCI,
  RDMSR fault, and `0x242C`.
- [`emulator/exception_filter_proof.txt`](emulator/exception_filter_proof.txt),
  [`pool_leaks.txt`](emulator/pool_leaks.txt),
  [`pool_2460_proof.txt`](emulator/pool_2460_proof.txt), and
  [`port_proof.txt`](emulator/port_proof.txt) go deeper on those four topics.

The harness that runs the 17 baseline probes is
[`../exploit/emulator/ioc_emu.py`](../exploit/emulator/ioc_emu.py).

## Legacy proofs

[`legacy/`](legacy/iocresult_havoc.txt) is the original package's output. The
`iocresult_havoc.txt` log is the full first chain. `iocresult_safe.txt` is the
safe diagnostic suite on the real kernel. `iocresult_overflow.txt` is the input
that preceded the blue screen, captured in `bsod_page_fault_in_nonpaged_area.png`
and `.txt` as `PAGE FAULT IN NONPAGED AREA`. `debugport_rw.log` is exactly two
bytes, `RW`, written to port `0xE9` by `0x2484`/`0x2488`.

## Verification

[`verification/verification_matrix.md`](verification/verification_matrix.md) is
the independent verifier's claim-by-claim table. It lists all 22 IOCTLs, their
exact guards, the corrections to the old report, and which peer findings were
reproduced. [`verification/emu_verify.out`](verification/emu_verify.out) is the
matching output and ends with `25/25 PASS`.

## How the logs were captured

`startnet.cmd` boots in WinPE, runs `wpeinit`, scans drive letters for
`IOCDATA.TAG`, copies the drivers to `X:\Windows\System32\drivers`, loads the
oracle drivers, and runs the probe with stdout redirected to `HAVOC.TXT` on the
FAT disk. `scripts/fatutil.py` reads that file straight out of the raw disk
image. The QEMU commands are in [../docs/REPRODUCTION.md](../docs/REPRODUCTION.md).
