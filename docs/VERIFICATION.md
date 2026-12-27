# Verification and Proof Status

This document states exactly what is proven, how, and under which environment.
It is the reference for resolving any apparent conflict between documents.

---

## 1. Evidence Labels

| Label | Meaning |
|---|---|
| **LIVE** | Observed in a real Windows 10 x64 19041.1 WinPE kernel under QEMU 11.1.2 TCG (or, where noted, q35 + SeaBIOS SMM). |
| **EMU** | Reproduced by executing the actual `third_party/iocbios2.sys` bytes in the Unicorn harness. |
| **STATIC** | Derived from disassembly, decompilation, PE/PDB analysis, or reference `ntoskrnl` 19041.1 code. |
| **REASONED** | Inferred chain or mitigation effect; not directly executed. |
| **PEER** | Reported by a specialist agent from a live or emulated run; not necessarily re-run by the verifier. |

"Emulated" and "static" are not interchangeable with "live". In particular, an
emulator `0xCC` prefill proves driver uninitialized behavior, but the live
19041.1 I/O manager may zero the same bytes.

---

## 2. Canonical Live Result (`run21`, `failures=0`)

Source: [`evidence/live-winpe/final-weaponized/HAVOC.TXT`](../evidence/live-winpe/final-weaponized/HAVOC.TXT)
(identical to the original `HAVOC_RESULT.txt`), produced by
[`exploit/windows/ioc_weaponize.c`](../exploit/windows/ioc_weaponize.c).

Environment:

- Windows 10 x64 build 19041.1 WinPE.
- QEMU 11.1.2 TCG, 2 vCPUs, 2 GB RAM, `-cpu max -machine pc`.
- `iocbios2.sys` 6.5.4.1 from `third_party/`.
- Test-signed `PhysHelper` and `PortHelper` loaded as lab oracles.

### 2.1 Assertions checked

| # | Assertion | Evidence in log |
|---|---|---|
| 1 | Version is `0x06050104` | `version IOCTL 0x2004 = 0x06050104` |
| 2 | HPET read works | `0x2460 HPET 0xFED00000 len=0x400 ret=0x400 nonzero=33` |
| 3 | CMOS byte OUT write/readback/restore | `orig=0x00 wrote=0x5a read=0x5a restored=0x00`, `[PASS]` |
| 4 | KASLR via LSTAR/CSTAR | `LSTAR=0xfffff806599b0c80 CSTAR=0xfffff806599b07c0`, `nt_base=0xfffff80659602000` |
| 5 | KPCR/TEB leaks | `GS_BASE=0xfffff80658f42000`, `KERNEL_GS_BASE=0x000000b8301fb000` |
| 6 | MCHBAR rebase and physical read of token | `System EPROCESS PA=0x7e05d040`, `0x2450 read ... MATCH` |
| 7 | Physical write verified | `0x2454 write verified by 0x2450 and PhysHelper`, `MCHBAR restore PASS` |
| 8 | `nt!SeSinglePrivilegeCheck` found at physical `0x12de4b30` | `found ... phys=0x12de4b30` |
| 9 | Gate bytes patched and restored | `original=488bc44889580857`, `after=b001c34889580857`, `restored=488bc44889580857`, `[PASS]` |
| 10 | Custom-SID child created with 2 privileges | log lines 65–66 (`NtCreateToken ... status=0x0`, `created custom-SID child (suspended) pid=1208`) |
| 11 | Child `_EPROCESS` located, token matched | `child EPROCESS PA=0x70cf3340 ... token_raw=0xffffd08745c48afb`, `0x2450 child token read=... (MATCH)` |
| 12 | Child token overwritten with System token | `child token readback=0xffffd0874520604e (MATCH)`, `readback ...` and `PhysHelper verify` implied by next lines; no failure printed |
| 13 | Child observes `S-1-5-18`, exits 0 | `child-token-user=S-1-5-18`, `resumed child exit code=0`, `[PASS]` |
| 14 | `0x2018` slack probe executed | `oob_last8=0000301441ab03f8` on call 0/1 |
| 15 | PreviousMode gate bypass | privileges disabled → `0x2420 ok=0 err=1314`; `wrote PreviousMode=0x00 PA=0x574ee2b2`; `0x2420 ok=1 err=0`; `restored PreviousMode=0x01`; `[PASS]` |
| 16 | Final MCHBAR restore | `Final MCHBAR restore: 0x0000000000000000` |
| 17 | Overall success | `=== RESULT: failures=0 ===` |

> Note: The suite's `[PASS]` labels for the token-write and slack probes reflect
> its internal checks. The token swap is independently confirmed by the child's
> own `S-1-5-18` SID and exit code 0; the slack probe only asserts that it ran,
> not that a pointer leak is meaningful (the printed non-zero bytes are the
> observable leak).

### 2.2 Curation-time replay

During repository curation, `./scripts/run_winpe.sh` was re-run end to end against
the bundled ISO and prebuilt exploit. It again returned

```text
=== RESULT: failures=0 ===
```

at a different boot layout (`nt_base=0xfffff80564014000`, System token
`0xffffc58bfd606042`, child PID 1228). The replay hit the known
`MmMapIoSpace` page-table-page quirk while trying the `0x2454` write to
`PreviousMode`; the suite reported:

```text
[driver_phys_write] prefix read sel3 pa=0x5752a2b2 len=18723 failed ret=3735928559
0x2454 PreviousMode write failed; fallback 0x248C+0x201C
wrote PreviousMode=0x00 (method=0x201C) PA=0x5752a2b2
```

and the fallback succeeded. The replay log is
[`evidence/live-winpe/replay/HAVOC.TXT`](../evidence/live-winpe/replay/HAVOC.TXT)
(SHA-256 `d7b576cc8471e3151c41df554cb922b2c6c2e92c51e17743347b65789ae48fef`).
This confirms both the one-command runner and the `0x201C` fallback on a second
independent boot.

### 2.3 What this run proves and does not prove

**Proven live:**

- Gate token semantics and CMOS byte OUT.
- Unrestricted `0x2444` read of LSTAR/CSTAR/GS_BASE/KERNEL_GS_BASE.
- MCHBAR rebase via PortHelper CF8 latch + `0x2488` CFC bytes, with `0x244C`
  readback.
- `0x2450` physical read and `0x2454` physical write over the rebased plane.
- Token overwrite → SYSTEM SID in a freshly resumed child.
- Kernel text patch/restore through the physical plane.
- `PreviousMode = 0` gate bypass with both gate privileges disabled.
- `0x2018` slack bytes can contain non-zero pool data.
- MCHBAR restoration.

**Not proven live by this run alone:**

- A full driver-only scan/exploit without `PhysHelper`/`PortHelper` (the
  physical plane itself is driver-only; helper calls supplied `_EPROCESS`
  locations and VA→PA translation).
- Persistence across a full Windows (non-WinPE) boot with PatchGuard/HVCI.
- Static `0x2464` Info-overrun and `0x2018` mapping-overflow effects in the live
  run (they are emulator-proven; `0x2460` overruns have separate live proofs).
- Real Intel silicon effects that QEMU TCG does not model.

---

## 3. Claim-by-Claim Audit

| Claim | Status | Evidence |
|---|---|---|
| 22 handled IOCTLs; 3 vendor enums unhandled; all handled are METHOD_BUFFERED / FILE_ANY_ACCESS | **EMU + STATIC** | `verification_matrix.md`, `surface_out.txt`, decompilation |
| Gate = `SeAuditPrivilege` OR `SeSystemEnvironmentPrivilege`; only `0x2004` gate-free | **LIVE + EMU + STATIC** | `gate_result.txt`, `iocresult_safe.txt`, boundary tests |
| Device SDDL world-open; AppContainer cannot open | **LIVE** | `gate_result.txt` |
| `0x2444` unrestricted RDMSR; leaks LSTAR/CSTAR/KPCR/TEB | **LIVE + EMU** | `run21` `HAVOC.TXT`, `iocresult_safe.txt`, emulator `msr_bypass` |
| `0x2424`/`0x2440` enforce allow-list; skip only `0x150` filter; `0x2440` uses CPU mask | **LIVE + EMU** | `iocresult_safe.txt`, `dynamic-qemu-runner` trace, verifier T05b |
| `0x2420` faulting allowed RDMSR returns constant `0x15`, not stack/KASLR | **EMU + STATIC** | exception report §5, audit T8 |
| `0x2440` faulting RMW writes uninitialized stack qword to MSR | **EMU + STATIC** | audit T5, fuzzer, hardware-effects |
| 46-entry MSR allow-list; patch one entry unlocks LSTAR write | **STATIC + EMU** | architecture P14, MSR report |
| `0x248C + 0x201C` reliable 32-bit physical write | **LIVE + EMU** | baseline `iocresult_havoc.txt`, `run21`, audit T2/T3/T4 |
| `0x2018` writes then reads back; cached `0xC00` mapping overflow | **EMU**; live slack probe | architecture P1, audit T4, `run21` slack probe |
| `0x201C` cached mapping overflow | **EMU** | baseline emulator proof, `cached_overflow` |
| `0x2460` pool overflow → real BSOD at `size=0x4000` | **LIVE** | `iocresult_overflow.txt`, BSOD screenshot |
| `0x2460` user-output overrun with `OutLen=8` | **LIVE** | pool-overflow report, `PROBE2.TXT`, `HAVOC.TXT` |
| `0x2464` Info=length → user overrun | **EMU + STATIC** | audit T1, verifier |
| `0x245C` no OutLen check / 1-byte slack leak | **EMU + STATIC** | audit T2, `notify_leak`, baseline emulator proof |
| `0x248C` no OutLen check / 32-bit truncation / sticky flag | **EMU + STATIC** | audit T3, WoW64 report, cached tests |
| `0x2454` only selectors `{3,4,5,9,10,11}` write; `0x2458` sel0 dead | **EMU + LIVE(sel0)** | architecture P9, `dynamic-qemu-runner` trace, audit T13 |
| PCI HAL failures ignored; base fallback | **EMU + STATIC** | audit T10/T14/T15, ioctl-cartographer |
| Allocation-failure leaks and `NTSTATUS 0xE` | **EMU** | audit T7, fuzzer, alloc_fail |
| Dead non-MSR SEH filters; bugcheck on fault | **EMU + STATIC + LIVE BSOD** | `exception_filter_proof.txt`, exception report QEMU runs |
| `Unknown1B8` allocator mismatch | **EMU + LIVE partial** | emulator `race`, live `'Cont'` record leak |
| `0x2460`→`0x2464` TOCTOU arbitrary physical write | **EMU + model**; live pending | `race_interleave.py`, race report |
| `0x2018` 6-byte over-read / `SMIR` recycle driver KASLR | **EMU + pool model**; live slack probe | pool-leaks report, `run21` slack bytes |
| `0x242C` low32 PA echo, not cached PA | **EMU + STATIC** | verifier T23, architecture P15 note |
| 19041.1 tail zero-fill neutralizes large tail leaks | **LIVE + STATIC** | `iocresult_safe.txt` zeros, nt disasm, verifier |
| Arbitrary byte port OUT (`0x2484`/`0x2488`); hidden OUT in `0x2018`/`0x201C` | **LIVE + EMU** | `run21` CMOS, `debugport_rw.log`, dynamic trace, port proof |
| MCHBAR rebase physical plane | **LIVE + EMU** | q35 ECAM and i440fx CF8-latch runs, `run21`, emulator chain |
| `0x2450`/`0x2460` length behavior (no 4 KiB cap; 64 KiB safe) | **LIVE** | `i440fx_prtest4.txt`, `q35_len_havoc.txt`, dynamic reconciliation |
| `0x2460` long read spans to LAPIC / 1 MB | **LIVE partial + EMU** | `i440fx_prtest4.txt` (16 MB ret), pool report |
| SMM open/patch/SMI/marker on q35 | **LIVE** | `qemu_havoc.txt` |
| Data-only token swap → SYSTEM child | **LIVE** | `run21`, baseline `HAVOC.TXT` |
| Transient `SeSinglePrivilegeCheck` patch and restore | **LIVE** | baseline `iocresult_havoc.txt`, `run21` section 4 |
| `PreviousMode = 0` live gate bypass | **LIVE** | `run21` section 5 |
| Driver-only A1 chain without helper oracles | **EMU end-to-end; LIVE MCHBAR/token steps; full live scan pending** | architecture P8/P9, phys-write report, `run21` |
| Shaped pool forged `POOL_HEADER` / overlapping write | **EMU + live QMP layout; live forged free pending** | pool-overflow report, `PROBE.TXT`, `PROBE2.TXT` |
| Sibling `XtuAcpiDriver` weak gate and 17 IOCTLs | **STATIC + peer evidence**; ACPI semantics open | driver-extension report |
| `XtuService` WCF confused deputy | **STATIC / REASONED** | driver-extension report, unprivileged-gate report |
| PatchGuard/HVCI survival of data-only writes | **REASONED / STATIC**; not live tested on normal Windows | mitigations report |
| Blocklist absence and Authenticode identity | **LIVE blocklist lookup + STATIC** | byovd-persistence, variant-diff |

---

## 4. Independent Verification

The `verifier` report contains:

- **25/25 dynamic checks PASS** across all 22 IOCTL codes, gate/LUID behavior,
  minimum length guards, allow-list enforcement, error codes, overreads,
  overflows, allocation failures, and selector bugs.
- **12 static checks** of PE/ntoskrnl evidence.
- A claim-by-claim matrix reconciling the original report and README:
  [evidence/verification/verification_matrix.md](../evidence/verification/verification_matrix.md).
- Emulator output: [evidence/verification/emu_verify.out](../evidence/verification/emu_verify.out).

The verifier's main corrections (now reflected across this repository):

1. `0x2424`/`0x2440` enforce the allow-list and only skip the OC filter;
   `0x2440` takes a CPU mask.
2. `0x2460` maps HPET/MMIO bytes into SystemBuffer; it is not an input copy.
3. `0x2454` selector fallthrough and second-allocation leak.
4. `0x242C` reads the last transfer buffer's physical address, not cached PA.
5. Version split: PE `6.5.4.1`, runtime `0x06050104` = `6.5.1.4`.
6. 19041.1 tail zero-fill; `0x2018` slack read is the zero-fill-proof path.
7. `0x2018` is write-then-readback; `0x2018`/`0x201C` emit a hidden OUT.
8. `0x2440` faulting-RDMSR uninitialized stack write.
9. `0x2454`/`0x2464`/`0x248C`/`0x245C` Information overshoot and missing checks.
10. PCI failure swallowing and selector bugs.
11. `0x2018` with `size=0` returns `Information=0` and copies zero bytes; it does
    not return the cached 0xC00 mapping.

---

## 5. Environment-Specific Values

The following values were observed in the 19041.1 WinPE/QEMU runs and vary by
boot or configuration. They are useful for checking logs, not as constants.

| Value | Observed |
|---|---|
| `nt!SeSinglePrivilegeCheck` physical address | `0x12de4b30` (image phys base `0x12800000`) in baseline, `run21`, trace runs |
| `nt_base` in `run21` | `0xfffff80659602000` |
| KPCR in `run21` | `0xfffff80658f42000` |
| System `_EPROCESS` PA in `run21` | `0x7e05d040`; token raw `0xffffd0874520604e` |
| Child `_EPROCESS` PA in `run21` | `0x70cf3340`; original token raw `0xffffd08745c48afb` |
| PreviousMode PA in `run21` | `0x574ee2b2`; PID 1192 |
| CR4 (trace run) | `0x350ef8` → UMIP=1, LA57=0 |
| QEMU i440fx `0x2450` sweep | succeeds through 1.5 MB (`0x180000`), fails at 2 MB (`0x200000`) under that run's fragmentation |
| QEMU i440fx `0x2460` sweep | succeeds through 16 MB (`0x1000000`) |
| QEMU q35 ECAM base | `0xB0000000` |
| QEMU q35 MCHBAR rebase target | `0x10000001` (base `0x10000000`) |
| Test helper `MapIoSpace` failure seen | physical `0x1a0000` error 1450; CR3 page `0x20292000` and `0x20293000` error 31 later |
| NT image physical linearity | `PA(symbol) = image_phys_base + RVA(symbol)` for tested nt image pages |

Build-specific constants that must be re-resolved for other Windows versions:

```text
nt!KiSystemCall64                 0x3AEC80    LSTAR - this = nt_base (non-KVA-shadow)
nt!KiSystemCall64Shadow           0x995180    KVA-shadow LSTAR target
nt!KiSystemCall32                 0x3AE7C0    CSTAR - this = nt_base
nt!SeSinglePrivilegeCheck         0x5E4B30
nt!SePrivilegeCheck               0x5E4C10
nt!PsInitialSystemProcess         0xCFB420
nt!KiServiceTable                 0xB97D0
nt!HalDispatchTable               0xC00AB0
_EPROCESS.UniqueProcessId         +0x440
_EPROCESS.ActiveProcessLinks      +0x448
_EPROCESS.Token                   +0x4B8
_EPROCESS.ImageFileName           +0x5A8
_EPROCESS.Protection              +0x87A
_KPROCESS.DirectoryTableBase      +0x28
_KTHREAD.Process                  +0x220
_KTHREAD.PreviousMode             +0x232
KPCR.CurrentThread                +0x188
KPCR.KernelDirectoryTableBase     +0x9000
```

---

## 6. Known Caveats

- `0x2450`/`0x2454` lengths up to 64 KiB use the fast `MiReserveSystemPtes`
  path; larger lengths are layout-dependent and can fail error 31 even without a
  hard architectural cap. The exact limit observed varies with memory layout.
- On QEMU i440fx, byte writes to `CF8` do not latch; a prior dword OUT is
  required. Real hardware behavior is not validated. The q35 ECAM route avoids
  this issue.
- `0x2460`/`0x2464` effects on HPET registers are partially masked by QEMU TCG;
  bytes past 0x400 read as zero; HPET main counter write did not visibly reset
  in the tested sequence.
- `0x2444` MSR values/effects are CPU- and hypervisor-dependent. QEMU TCG did
  not model MSR `0x10` writes.
- The `run21` suite starts as WinPE SYSTEM and creates a custom low-privilege
  child via `NtCreateToken`; it is not launched from a normal user desktop. The
  gate-reachability evidence is in `gate_result.txt` and `iocresult_safe.txt`.
- The suite's child exits after token verification; it does not spawn a second
  SYSTEM grandchild or write a SYSTEM-only registry value. Those extra
  confirmations were proven in the baseline `ioc_poc.exe havoc` chain
  (`evidence/legacy/iocresult_havoc.txt`).
- `CreateFile(\\.\iocbios2)` can initially fail with err=2 in a stripped WinPE;
  the suite creates and starts the service. `startnet.cmd` copies both drivers
  into `X:\Windows\System32\drivers` first, but the `iocbios2` service may still
  need creating.
- `CreateProcessAsUserA` may return success while `GetLastError()` is 31; the
  child exit code and output are authoritative.

---

## 7. Reproduce the Checks

```sh
./scripts/verify_evidence.sh      # hashes + canonical evidence assertions
./scripts/test_emulator.sh        # 17 emulator probes
./scripts/run_winpe.sh            # full live WinPE/QEMU run (~3-6 min)
./scripts/build.sh                # rebuild Windows binaries
```

See [REPRODUCTION.md](REPRODUCTION.md) for details and manual alternatives.
