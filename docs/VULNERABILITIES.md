# Vulnerability and Primitive Catalogue

This is the authoritative catalogue of `iocbios2.sys` 6.5.4.1 bugs and
primitives. Severity is a practical impact rating for the tested Windows 10
19041.1 environment, not a CVSS score.

Proof labels:

- **LIVE** — observed on a real Windows 10 19041.1 WinPE kernel under QEMU.
- **EMU** — reproduced by executing the real driver binary in the Unicorn
  harness.
- **STATIC** — derived from disassembly, decompilation, reference kernel
  analysis, or table extraction.
- **REASONED** — plausible chain or mitigation effect that still needs dynamic
  confirmation.

Evidence logs are under [`evidence/`](../evidence/README.md); full derivations
are in the linked report in `research/agents/`.

---

## Summary Table

| ID | Issue | Area | Severity | Proof |
|---|---|---|---|---|
| V-01 | Weak `SeAudit` OR `SeSystemEnvironment` gate; no admin required | Gate | High | LIVE, EMU |
| V-02 | World-open device DACL; gate-free `0x2004`; AppContainer edge | Gate | Low–Medium | LIVE, STATIC |
| V-03 | `0x2464` reports `Information = length` with only `OutLen ≥ 4` → user-buffer overrun | Memory contract | High | EMU, STATIC |
| V-04 | `0x2460` copies unbounded MMIO size into SystemBuffer → pool overflow and BSOD | Memory safety | Critical | LIVE, EMU |
| V-05 | `0x2018` is destructive write-then-readback; cached path overflows `0xC00` mapping | Memory safety | High | EMU |
| V-06 | `0x201C` cached path overflows the `0xC00` mapping | Memory safety | High | EMU |
| V-07 | `0x245C` has no `OutLen` check; reports `Info=8`; leaks one slack byte | Memory contract | Medium | EMU |
| V-08 | `0x248C` has no `OutLen` check; 32-bit truncation; sticky flag written before address | Memory contract / state | Medium | EMU, STATIC |
| V-09 | Faulting RDMSR: `0x2440` writes uninitialized stack qword to MSR; `0x2420` returns constant `0x15` | CPU state / info | Medium | EMU, STATIC |
| V-10 | `0x2454` selector fallthrough (6 of 12 write); `0x2458` selector 0 dead | Logic | Medium | EMU, LIVE (sel 0) |
| V-11 | PCI HAL failures ignored; stale bytes and attacker-influenced MCHBAR base fallback | Logic / info | Medium | EMU, STATIC |
| V-12 | Allocation-failure leaks, bogus `NTSTATUS 0xE`, masked failures, tag/free mismatch | Leak / reliability | Medium | EMU, STATIC |
| V-13 | Eight dead SEH filters compare `ExceptionCode == 1`; faults bugcheck `0x1E` | Crash / availability | Medium | EMU, STATIC |
| V-14 | `Unknown1B8` allocator-mismatch race; `0x2460`→`0x2464` TOCTOU arbitrary physical write | Race / memory safety | High | EMU, LIVE partial |
| V-15 | `0x2444` unrestricted RDMSR oracle; status overwritten to success | Disclosure / KASLR | High | LIVE, EMU |
| V-16 | 46-entry MSR write allow-list; OC filter bypass; table patch unlocks LSTAR | Capability | Medium–High | LIVE, EMU |
| V-17 | `0x2018` 6-byte over-read / zero-fill-proof slack disclosure; `0x242C` PA echo | Disclosure | Medium | EMU, LIVE probe |
| V-18 | Arbitrary single-byte I/O-port OUT via `0x2484`/`0x2488`; hidden OUT in `0x2018`/`0x201C` | Hardware access | High | LIVE, EMU |
| V-19 | MCHBAR-relative physical plane (`0x2450`/`0x2454`) → arbitrary 39-bit physical R/W after rebase | Capability | Critical | LIVE, EMU |
| V-20 | `0x2460`/`0x2464` HPET MMIO read/write; long spans reach LAPIC / MSI | Hardware access | High | LIVE, EMU |
| V-21 | 19041.1 I/O manager zero-fills `SystemBuffer[InLen:OutLen]`; older tail-leak claims retired | Environment | Info | LIVE, STATIC |
| V-22 | Sibling `XtuAcpiDriver` exposes `\\.\AcpiCtl` with the same weak gate | Related surface | Medium | STATIC, peer evidence |

---

## Gate and Access

### V-01 — Weak privilege gate

- **Severity / proof:** High / **LIVE, EMU**.
- **Location:** `IocCallerHasAuditOrEnvironmentPrivilege` RVA `0x73DC`; called by
  every handled IOCTL except `0x89FF2004`.
- **Root cause:** gate is a raw OR of two `SeSinglePrivilegeCheck` calls:

  ```c
  SeSinglePrivilegeCheck(LUID 0x15 /* SeAuditPrivilege */, RequestorMode)
  || SeSinglePrivilegeCheck(LUID 0x16 /* SeSystemEnvironmentPrivilege */, RequestorMode)
  ```

  It does not require administrator group membership, elevation, IL, or any
  capability beyond one of those two privileges.
- **Impact:** LocalService/NetworkService services normally carry
  `SeAuditPrivilege`; the device is world-open. Any such process can exercise
  the full 21-code gated surface. Standard users fail unless they can obtain one
  of the privileges (e.g. via the LocalSystem XTU service).
- **Proof:** live SDDL + token matrix in
  [`gate_result.txt`](../evidence/live-winpe/gate/gate_result.txt): custom token
  with only `SeAuditPrivilege` passes; both disabled → Win32 error 1314;
  `SeSystemEnvironmentPrivilege` alone also passes. Baseline `iocresult_safe.txt`
  shows both single-privilege cases. Emulator boundary matrix in
  [`verification_matrix.md`](../evidence/verification/verification_matrix.md).
- **Report:** [01-unprivileged-gate](../research/agents/01-unprivileged-gate/findings.md).

### V-02 — World-open device DACL, gate-free version query, AppContainer edge

- **Severity / proof:** Low–Medium / **LIVE, STATIC**.
- **Root cause:** `IoCreateDevice` has no explicit SDDL. Effective SDDL is
  `O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)S:AI(ML;;NW;;;LW)`.
  `Everyone` gets read/write data access; low integrity is allowed (No-Write-Up
  label does not block the device's default access).
- **Impact:** `CreateFile` succeeds for standard and low-IL users, exposing the
  full IOCTL interface to the gate check. AppContainer/LowBox tokens cannot open
  the device because neither the AppContainer SID nor `ALL APPLICATION PACKAGES`
  has an ACE. `0x89FF2004` is gate-free and returns the version with no side
  effects.
- **Proof:** live `NtQuerySecurityObject` SDDL and access matrix in
  [`gate_result.txt`](../evidence/live-winpe/gate/gate_result.txt); emulator
  confirms `0x2004` is the only ungated path.
- **Report:** [01-unprivileged-gate](../research/agents/01-unprivileged-gate/findings.md).

---

## Memory Contract and Memory Safety

### V-03 — `0x2464` unclamped `Information` → deterministic user-buffer overrun

- **Severity / proof:** High / **EMU, STATIC** (kernel semantics from 19041.1
  disassembly).
- **Location:** `IocDispatchDeviceControl` RVA `0x2195`, case `0x2464`;
  `Information` store at `0x1400022ca`.
- **Root cause:** the handler requires only `OutLen >= 4`, but on success sets
  `IoStatus.Information = input length` (the `Ebx` data length) instead of 4.
  `IopCompleteRequest` copies `Information` bytes to the caller without clamping
  to `OutLen`.
- **Impact:** a caller passing `OutLen=4` and length `N` gets `N` bytes written
  into its output buffer; bytes `[4..N)` are attacker-controlled input bytes
  (`SystemBuffer[4..]` equals input `[4..]`). This is a deterministic user-mode
  heap/stack overwrite, and a powerful vector against a privileged service that
  issues `0x2464` with a small fixed output variable. `N` is bounded only by
  input length and memory.
- **Proof:** `validate_surface.py` / `audit_tests.py` T1: `OutLen=4, N=0x100` →
  `status=0`, `Info=0x100`, completion copy 0x100 bytes, overrun 0xFC;
  `SystemBuffer[0:16]=00000000 00010000 4242424242424242`.
  See [`audit_tests_output.txt`](../evidence/emulator/audit_tests_output.txt).
- **Report:** [03-static-bug-audit](../research/agents/03-static-bug-audit/findings.md),
  [02-ioctl-cartographer](../research/agents/02-ioctl-cartographer/findings.md).

### V-04 — `0x2460` unbounded MMIO copy into SystemBuffer → pool overflow and bugcheck

- **Severity / proof:** Critical / **LIVE, EMU**.
- **Location:** `0x2460` handler; maps `MmMapIoSpace(selector, size, MmCached)`
  and copies `size` bytes into the I/O-manager SystemBuffer allocated for
  `max(InLen, OutLen)`.
- **Root cause:** the handler checks only `InLen >= 8` and `OutLen >= 8`; it
  never checks `size <= max(InLen, OutLen)`. `size` is an attacker-controlled
  32-bit value. It copies `size` bytes of HPET/MMIO data into the smaller
  SystemBuffer, then sets `Information = size`.
- **Impact:** two independent effects:
  1. **Kernel nonpaged-pool overflow** of `size - max(InLen,OutLen)` bytes with
     HPET MMIO content. `size=0x4000, OutLen=8` reproduces a real
     `PAGE FAULT IN NONPAGED AREA` bugcheck in QEMU. HPET content can be shaped
     by priming HPET MMIO first (see V-20).
  2. **User output overrun:** completion copies `Information = size` bytes into
     the caller's `OutLen` buffer even if `size > OutLen`.
- **Proof:**
  - LIVE overflow: [`iocresult_overflow.txt`](../evidence/legacy/iocresult_overflow.txt)
    and [`bsod_page_fault_in_nonpaged_area.png`](../evidence/legacy/bsod_page_fault_in_nonpaged_area.png).
  - LIVE user overrun: `pool-overflow-2460` probe — `size=0x300, OutLen=8`
    overwrote a 16-byte stack buffer; `size=1 MB, OutLen=8` bugchecked `0x50`
    (see [07-pool-overflow-2460](../research/agents/07-pool-overflow-2460/findings.md),
    [`PROBE.TXT`](../evidence/live-winpe/pool-2460/PROBE.TXT)).
  - EMU: 1,016-byte overwrite past an 8-byte SystemBuffer
    ([`baseline_emulator_proof.txt`](../evidence/emulator/baseline_emulator_proof.txt),
    [`pool_2460_proof.txt`](../evidence/emulator/pool_2460_proof.txt)).
- **Shaped exploitation:** see §4.1 in [EXPLOIT_CHAIN.md](EXPLOIT_CHAIN.md) and
  [07-pool-overflow-2460](../research/agents/07-pool-overflow-2460/findings.md).
  The 19041 SystemBuffer is cache-aligned `Io  ` pool; heap layout and a
  concrete header-forging recipe are researched and emulator-proven, while live
  forged-free execution remains open.

### V-05 — `0x2018` destructive write-then-readback and cached mapping overflow

- **Severity / proof:** High / **EMU**.
- **Location:** `IocReadPhysicalBufferOnBsp` RVA `0x26B0`.
- **Root cause:** `0x2018` copies `data[size]` from request `+6` into the mapped
  physical target **before** reading it back. If the cached flag is set
  (`0x248C`), it maps a fixed `0xC00` bytes at the cached 32-bit PA and copies
  `size` bytes regardless of `size`; with `size > 0xC00` this overflows the
  mapping.
- **Impact:**
  - Not a non-destructive physical read: reading RAM through `0x2018` destroys
    the original bytes. Use `0x2450` or `0x2460` for non-destructive reads.
  - Cached mode gives a 32-bit physical write plus a kernel mapping overflow
    (adjacent system-PTE VA pages; crash or corruption depends on what follows).
  - Emits the hidden `outb(port, value)` side effect from request bytes 4/5.
  - The actual safe size is `npages*0x1000 - (PA & 0xFFF)`, where
    `npages = ceil(((PA & 0xFFF) + 0xC00) / 0x1000)`: it ranges from `0xC00` to
    `0x1BFF` (`0x1000` for a page-aligned PA). `0xC00` is the declared mapping
    size, not the universal overflow threshold.
- **Proof:** EMU P1 and T4: cached PA `0x100000`, data written and read back
  identically; `size=0x2000` produced 5,120 bytes past the requested `0xC00`
  region (only 4,096 are past a page-aligned page). Logs:
  [`architecture_newproofs.txt`](../evidence/emulator/architecture_newproofs.txt),
  [`audit_tests_output.txt`](../evidence/emulator/audit_tests_output.txt),
  [`baseline_emulator_proof.txt`](../evidence/emulator/baseline_emulator_proof.txt).
- **Report:** [02-ioctl-cartographer](../research/agents/02-ioctl-cartographer/findings.md),
  [15-phys-write-weaponize](../research/agents/15-phys-write-weaponize/findings.md),
  [03-static-bug-audit](../research/agents/03-static-bug-audit/findings.md).

### V-06 — `0x201C` cached mapping overflow

- **Severity / proof:** High / **EMU**.
- **Location:** `0x201C` handler → cached physical mapping.
- **Root cause:** after `0x248C`, the driver maps `0xC00` bytes at the cached
  32-bit PA and copies `size` bytes from request `+6`; `size > 0xC00` writes
  beyond the mapping.
- **Impact:** kernel write beyond the `0xC00` requested mapping with attacker
  bytes (32-bit PA only), useful for adjacent system-PTE page corruption; at
  least a crash vector. Same geometry caveat as V-05: the safe size before
  crossing the mapped page is `npages*0x1000 - (PA & 0xFFF)` (0xC00..0x1BFF), so
  "beyond the 0xC00 region" does not always mean "beyond the mapped page".
- **Proof:** EMU `cached_overflow`: set PA `0xF0000`, size `0x2000`, 0x41 bytes
  appear beyond `0xC00`; baseline emulator proof records 5,120 bytes past a
  `0xC00` mapping.
- **Report:** [15-phys-write-weaponize](../research/agents/15-phys-write-weaponize/findings.md).

### V-07 — `0x245C`: no `OutLen` check, `Info=8`, one-byte slack disclosure

- **Severity / proof:** Medium / **EMU**.
- **Location:** `0x245C` handler RVA `0x1AC1`.
- **Root cause:** the handler checks `InLen >= 7` but never reads/checks
  `OutLen`, writes no meaningful data, then reports `Information = 8`.
- **Impact:** with `InLen=7` and `OutLen=1..7`, `SystemBuffer` is 7 bytes but
  the I/O manager copies 8 bytes into the smaller caller buffer. The 8th byte
  comes from cache-aligned slack and is non-zero (`0xCC` under emulator prefill,
  and a real stale byte even with 19041 zero-fill). Also gives a user-buffer
  overrun of 1–7 bytes. With `OutLen=0` no copy occurs.
- **Proof:** EMU `notify_leak`: `in[4]=0x11`, `InLen=7` → `Info=8`, output
  `00000000110000cc`; completion copy `0000000011000099` in audit T2.
- **Report:** [03-static-bug-audit](../research/agents/03-static-bug-audit/findings.md),
  [06-pool-leaks-2018](../research/agents/06-pool-leaks-2018/findings.md).

### V-08 — `0x248C` missing `OutLen` check, 32-bit truncation, sticky flag ordering

- **Severity / proof:** Medium / **EMU, STATIC**.
- **Location:** `0x248C` handler RVA `0x20D9`.
- **Root cause:** requires `InLen >= 4` but no `OutLen` check; echoes the
  input dword (4 bytes) and reports `Information = 4`. Stores a 32-bit PA in
  `ext+0x1BC` and sets flag byte `ext+0x1B8 = 1` **before** storing the address.
- **Impact:**
  - `OutLen=1..3` causes a 1–3-byte user-buffer overrun (4-byte completion
    copy).
  - Physical addresses above 4 GiB truncate, creating a hard 32-bit ceiling for
    `0x248C`-based writes.
  - The cached flag is sticky until driver reload; a concurrent `0x2018`/`0x201C`
    can observe flag=1 with stale/zero address. The flag-before-address order
    also enables the `Unknown1B8` cleanup race (V-14).
- **Proof:** EMU audit T3: `OutLen=3` → `Info=4`, 4-byte completion copy;
  selector/PA state observed in `cached_overflow` and `race` tests.
- **Report:** [03-static-bug-audit](../research/agents/03-static-bug-audit/findings.md),
  [08-race-unknown1b8](../research/agents/08-race-unknown1b8/findings.md),
  [22-wow64-x86](../research/agents/22-wow64-x86/findings.md).

---

## CPU State and MSR Bugs

### V-09 — Faulting RDMSR: uninitialized stack write (`0x2440`) and constant `0x15` (`0x2420`)

- **Severity / proof:** Medium / **EMU, STATIC**.
- **Location:** `IocApplyMsrUpdateDpc` RVA `0x3190`; `IocReadMsrToBuffer` RVA
  `0x7298`.
- **Root cause:**
  - `0x2440` uses `Value` even when its `RDMSR` fails; on a faulting allowed MSR
    it issues `WRMSR` with the uninitialized stack qword (at `[rsp+0x40]`, the
    argument-home slot). Emulator prefill `0xCC` wrote `0xCCCCCCCCCCCCCCCC`.
  - `0x2420` on a faulting allowed MSR also returns success/`Info=8`, copying an
    uninitialized local. On this exact build that local aliases the dispatcher
    stack slot where the gate helper stored `SeAuditPrivilege` LUID `0x15`, so
    the returned qword is **deterministically `0x0000000000000015`**, not a
    stack or kernel pointer leak. This is a correction of the original report.
- **Impact:** silent CPU-state corruption on `0x2440` if an allowed MSR faults;
  `0x2420`'s `0x15` value is only an MSR-existence/status oracle, not KASLR.
- **Proof:** EMU T5/T8 and `test2440`; exception-filter report §5.
- **Report:** [05-exception-filter-bugs](../research/agents/05-exception-filter-bugs/findings.md),
  [04-emulator-fuzzer](../research/agents/04-emulator-fuzzer/findings.md),
  [03-static-bug-audit](../research/agents/03-static-bug-audit/findings.md).

### V-15 — `0x2444` unrestricted RDMSR oracle and status clobber

- **Severity / proof:** High / **LIVE, EMU**.
- **Location:** `0x2444` handler body RVA `0x185C` →
  `IocCollectTimedProcessorSample`.
- **Root cause:** dispatcher checks the allow-list and may set
  `Status=0xC0000022, Info=0`, but then unconditionally calls the collector,
  which reads all four requested MSRs on every selected CPU and overwrites
  `Status=0, Info=0x818`.
- **Impact:** arbitrary MSR disclosure (4 indices × 64 CPUs per call), including:
  - `0xC0000082` LSTAR → `KiSystemCall64`, breaking KASLR;
  - `0xC0000083` CSTAR → `KiSystemCall32` (cross-check);
  - `0xC0000081` STAR, `0xC0000084` SFMASK, `0xC0000080` EFER, `0x1B` APIC_BASE;
  - `0xC0000101` GS_BASE = per-CPU KPCR in the DPC context;
  - `0xC0000102` KERNEL_GS_BASE = user TEB pointer of the interrupted thread;
  - any other MSR for MSR-existence/status or timing (slot 0 `0x10`).
  Reads cannot set feature bits; write effects are limited by V-16.
- **Proof:** LIVE `run21` LSTAR/CSTAR/GS/KGS lines; LIVE `iocresult_safe.txt`
  `[msr_bypass]` returned 0x818 with disallowed `0xC0000082`, `0xC0000081`,
  `0xDEADBEEF`; EMU `msr_bypass`.
- **Report:** [09-msr-weaponize](../research/agents/09-msr-weaponize/findings.md),
  [11-microarch-sidechannel](../research/agents/11-microarch-sidechannel/findings.md).

### V-16 — MSR write allow-list, OC filter bypass, and allow-list table patch

- **Severity / proof:** Medium–High / **LIVE, EMU**.
- **Location:** 46-entry table at `.rdata` RVA `0x41A0`; filter at `0x70C0`;
  check at `0x70A0`.
- **Root cause / nuance:** `0x2420`, `0x2424`, `0x2430`, `0x2440` all enforce
  the 46-entry table. `0x2424` and `0x2440` skip only
  `IocOcMailboxRequestIsAllowed` (relevant to MSR `0x150` command shape).
  The table is mutable kernel data in the driver image: patching its first dword
  (or another entry) lets `0x2424`/`0x2440` write an otherwise blocked MSR such
  as LSTAR.
- **Impact:**
  - Allow-listed writes can change TSC (`0x10`), `IA32_MISC_ENABLE` (`0x1A0`;
    disable XD/turbo/EIST/MWAIT/prefetch, etc.), performance counters, HWP,
    turbo limits, power/thermal RAPL limits, uncore ratio, and the OC mailbox
    (`0x150`, full 720 command triples via `0x2424`/`0x2440` vs 116/720 via
    `0x2430`).
  - Unlocking LSTAR requires a 4-byte data write to the allow-list table followed
    by an MSR write; it does not require a code patch.
  - `0x2440` broadcasts per the caller's CPU mask, not unconditionally all CPUs.
- **Proof:** LIVE `0x2420` allowed list scan; LIVE `0x2424`/`0x2440` write
  `0x1A0`; EMU P14 patched allow-list entry 0 to `0xC0000082` then `0x2424`
  wrote LSTAR.
- **Report:** [09-msr-weaponize](../research/agents/09-msr-weaponize/findings.md),
  [10-hardware-effects](../research/agents/10-hardware-effects/findings.md).

---

## Logic and Failure-Path Bugs

### V-10 — `0x2454` selector fallthrough; `0x2458` selector 0 dead

- **Severity / proof:** Medium / **EMU, LIVE (selector 0)**.
- **Location:** `0x2454` control flow `0x140001da5..0x140001dc2`; `0x2458`
  selector dispatch.
- **Root cause:**
  - `0x2454` branches for selectors `{0,1,2,6,7,8}` assign the output status then
    jump to the error label `0xC0000022` without calling
    `IocWritePhysicalRange`. Only `{3,4,5,9,10,11}` write.
  - `0x2458` selector 0 jumps straight to `0xC0000022`; selectors 1..4 work.
- **Impact:** half the `0x2454` read offsets are unusable for writes; callers
  must RMW through working selectors (implemented in `ioc_weaponize.c` using
  selector 3). `0x2458` cannot rewrite MCHBAR selector 0 at all.
- **Proof:** EMU P9 and selector matrix; LIVE trace: `0x2454` selector 0 failed
  Win32 5, selector 3 wrote physical `0x5990`; EMU T13/T9.
- **Report:** [02-ioctl-cartographer](../research/agents/02-ioctl-cartographer/findings.md),
  [26-verifier](../research/agents/26-verifier/findings.md).

### V-11 — PCI HAL failures ignored and base fallback

- **Severity / proof:** Medium / **EMU, STATIC**.
- **Location:** `IocReadPciConfig8`, `IocWritePciConfig8`, `0x244C`/`0x2458`/
  `0x2450`/`0x2454`.
- **Root cause:** `HalGetBusDataByOffset`/`HalSetBusDataByOffset` return values
  are not checked. `0x244C` still returns status 0/Info=8; on failure the
  SystemBuffer tail is stale/zero (4 bytes in the emulator). `0x2458` still
  returns success and status 0. `0x2450`/`0x2454` derive the MCHBAR base from
  the unmodified input qword if the config read fails.
- **Impact:** false-success and stale-data oracles; with crafted length/selector
  the fallback base is `(len & 0x7FFF) << 32` + low bits, mapping unintended
  physical addresses. Can be used as a primitive only when the config read can
  be made to fail (e.g. absent device / reset link).
- **Proof:** EMU T10/T14/T15; absent q35 slots returned stale echo in live trace.
- **Report:** [02-ioctl-cartographer](../research/agents/02-ioctl-cartographer/findings.md),
  [13-pci-dma](../research/agents/13-pci-dma/findings.md).

### V-12 — Allocation-failure leaks, bogus `NTSTATUS 0xE`, masked failures, tag mismatch

- **Severity / proof:** Medium / **EMU, STATIC**.
- **Location:** `0x2484`/`0x2488`/`0x2454`/`0x2464` allocation paths.
- **Root cause:**
  - `0x2484` allocates a 0x78-byte and an 8-byte block; if either allocation
    fails it returns without freeing the other (leaks 0x78 or 8 bytes).
  - `0x2454` and `0x2464` have two pool allocations. If the second fails they
    return internal status `0xE` (positive, so `NT_SUCCESS`) with `Info=0` while
    leaking the first block.
  - `0x2488` masks allocation failure as success.
  - `0x2454`/`0x2464` allocate with tags `IMRW`/`MMRW` but free with
    `ExFreePoolWithTag(ptr, 0)`; the initialization error path leaks the work
    item and may leave the symbolic link on callback-registration failure.
    `0x2018` cache-buffer check-and-set is unlocked.
- **Impact:** pool leak/exhaustion and unreliable failure signaling; helper
  heap-shaping primitive under memory pressure.
- **Proof:** EMU T7 and `alloc_fail`.
- **Report:** [04-emulator-fuzzer](../research/agents/04-emulator-fuzzer/findings.md),
  [03-static-bug-audit](../research/agents/03-static-bug-audit/findings.md).

### V-13 — Dead SEH filters trigger bugcheck instead of recovery

- **Severity / proof:** Medium / **EMU, STATIC**.
- **Location:** `.pdata`/`.xdata`; eight non-MSR `__except` filters at
  `0x140003482`, `0x349f`, `0x34bc`, etc.
- **Root cause:** every non-MSR filter compares `ExceptionRecord->ExceptionCode`
  to constant `1` instead of `STATUS_ACCESS_VIOLATION` (`0xC0000005`). Only
  `IocReadMsr`/`IocWriteMsr` use the working `__except(1)` handler.
- **Impact:** a fault in the dead scopes escapes and bugchecks (commonly `0x1E`
  `KMODE_EXCEPTION_NOT_HANDLED` or `0x50` depending on context), not recover.
  Faults in mapped physical read/write (invalid PA) are the practical trigger.
  Emulator filter tests return 0 for `0xC0000005` and 1 for exception code 1.
- **Proof:** EMU `filter`; [`exception_filter_proof.txt`](../evidence/emulator/exception_filter_proof.txt);
  QEMU BSOD analysis in the exception report.
- **Report:** [05-exception-filter-bugs](../research/agents/05-exception-filter-bugs/findings.md).

### V-14 — Allocator-mismatch race and `0x2460`→`0x2464` TOCTOU

- **Severity / proof:** High / **EMU; LIVE partial** (live `'Cont'` hash record
  leak observed; full real-kernel race probability pending).
- **Location:** DeviceExtension `+0x1B8`; `0x2018`/`0x201C`/`0x248C` paths;
  `0x2464` handler and `IocWritePhysicalRange`.
- **Root cause:**
  1. **`Unknown1B8` cleanup race:** `0x2018`/`0x201C` allocate contiguous
     memory when the cached flag is 0. If `0x248C` sets the flag to 1 while the
     call is in flight, cleanup re-checks the flag and frees the contiguous
     allocation with `MmUnmapIoSpace`, mismatching the allocator. Results:
     leaked physical pages and a stale `'Cont'` pool hash record.
  2. **`0x2018`/`0x201C` cache race:** `0x248C` sets flag before address;
     readers can map physical 0 or race the cache buffer (double-allocation
     leak).
  3. **`0x2460`→`0x2464` TOCTOU:** `0x2464` sizes its second pool block from
     input length, then after allocation consumes the physical address/length
     from pool blocks. A concurrent small-SystemBuffer/large-size `0x2460` HPET
     read can overflow the adjacent in-flight `0x2464` block, replacing its
     cached length (nonpaged-pool overflow) or physical address (arbitrary
     64-bit physical write bypassing the 4-entry HPET allow-list).
- **Impact:** kernel heap overflow, page leak, arbitrary physical write
  primitive without the HPET selector restriction; very strong but timing
  sensitive.
- **Proof:** EMU `race`: `map_log` shows contiguous alloc 32 bytes then
  `MmUnmapIoSpace(..., 0xC00)`; `race_interleave.py` models
  `0x2460`→`0x2464` windows (~168/310 instructions in the `0x201C` path);
  live WinPE run observed the `'Cont'` record leak.
- **Report:** [08-race-unknown1b8](../research/agents/08-race-unknown1b8/findings.md).

---

## Disclosure and Hardware Capabilities

### V-17 — `0x2018` 6-byte over-read / slack disclosure and `0x242C` PA echo

- **Severity / proof:** Medium / **EMU; LIVE probe**.
- **Location:** `0x2018` / `IocReadPhysicalBufferOnBsp`; `0x242C` echo.
- **Root cause:**
  - `0x2018` checks only `InLen >= 7`; with `OutLen=size`, it copies `size`
    bytes back from the mapping even when input only supplied `size` starting at
    `+6`, reading into SystemBuffer slack beyond the input bytes (the classic
    6-byte over-read; with short InLen it returns copied input and slack).
  - On 19041.1 the SystemBuffer is cache-aligned, so the over-read lands in the
    block's internal slack for normal sizes; this survives tail zero-fill and
    can leak stale pool data (e.g. `SMIR` DPC block fields). For larger `N`,
    the cache-align flag is dropped and the over-read can reach the next block's
    `POOL_HEADER` for `N > 0xF90`.
  - `0x242C` returns `ext+0x188/+0x18C`: low 32 bits of
    `MmGetPhysicalAddress(last transfer buffer)` plus a mode dword. It is a
    <4 GiB allocator/PA oracle, not the cached address.
- **Impact:** zero-fill-proof disclosure of pool pointers; recycling `SMIR` DPC
  blocks through the SystemBuffer can leak `KDPC.DeferredRoutine =
  iocbios2!IocWritePortForPhysicalReadDpc` (RVA `0x3030`) → driver image base,
  giving a KASLR bypass for the driver. `0x242C` gives a weak contiguous
  allocator PA oracle.
- **Proof:** EMU `phys_read_oob` exposes `0x99` guard bytes; LIVE `run21`
  `0x2018` S=0x38 probe printed non-zero `oob_last8` pool pointers; emulator
  pool-leak report demonstrates the `SMIR` recycle leak.
- **Report:** [06-pool-leaks-2018](../research/agents/06-pool-leaks-2018/findings.md).

### V-18 — Arbitrary single-byte I/O-port OUT (and hidden OUT side effects)

- **Severity / proof:** High / **LIVE, EMU**.
- **Location:** `0x2484` (`IocReadPortCommandOnBsp` RVA `0x2BD8`), `0x2488`,
  and the OUT inside `0x2018`/`0x201C`.
- **Root cause:** the handlers build a DPC that executes exactly one
  `out %al,(%dx)` on the BSP at `DISPATCH_LEVEL`. There is no IN instruction.
  Port is `u16` at `+4`, value is `u8` at `+6`. `0x2018`/`0x201C` also emit
  `outb(in[4], in[5])`.
- **Impact:** arbitrary byte I/O-port writes are a direct hardware attack
  surface: PCI config address/data (`0xCF8`/`0xCFC`), CMOS/RTC (`0x70/0x71`),
  APM SMI (`0xB2`), ACPI PM1_CNT S5/S3, reset (`0xCF9`, KBC `0x64`), TCO
  watchdog, debug console (`0xE9`), SMBus, Super I/O, laptop EC, PIC/PIT/DMA.
- **Proof:** LIVE `run21` CMOS write/readback; LIVE `iocresult_safe.txt` and
  `debugport_rw.log` show port `0xE9` output exactly `RW`; dynamic QEMU trace
  shows CFC byte writes, VGA BAR rewrite, CMOS, APM `0xB2`, ACPI S5 poweroff;
  EMU `emulator_port_proof.txt`.
- **Report:** [12-ioport-weaponize](../research/agents/12-ioport-weaponize/findings.md).

### V-19 — MCHBAR-relative physical plane and arbitrary 39-bit R/W

- **Severity / proof:** Critical / **LIVE** (rebase and token R/W), **EMU**
  (end-to-end no-helper chain).
- **Location:** `0x2450` / `0x2454`, base from PCI config `00:00.0 + 0x48`
  masked with `0x7FFFFF8000`, plus 12 fixed offsets.
- **Root cause / capability:** `0x2450` is a true non-destructive physical read;
  `0x2454` is a true physical write. Normally the base is MCHBAR (often zero on
  QEMU i440fx), limiting reach to 12 offsets. Rewriting the host-bridge MCHBAR
  register via byte OUT (`0x2488` to CF8/CFC) or ECAM (`0x248C+0x201C`) turns
  them into arbitrary physical read/write over a 39-bit (512 GiB) address space:
  choose `base = align_down(pa - selector_offset, 0x8000)` and include the
  desired offset in a ≤64 KiB request.
- **Impact:** the strongest driver-only primitive: scan physical RAM, read/write
  page tables and `_EPROCESS` fields, patch kernel text, or feed DMA/SMM/SPI
  chains. `0x2450` all 12 selectors work; use selector 3 (`0x5990`) RMW for
  writes.
- **Proof:** LIVE MCHBAR rebase (q35 ECAM and i440fx CF8-latch/CFC), live
  `0x2450` reads matched PhysHelper 65,536/65,536 bytes and live token fields,
  live `0x2454` wrote/restored System token and child token. EMU end-to-end
  chain (KASLR → rebase → scan → PTE/token). Full driver-only live scan is the
  open step.
- **Report:** [14-physical-read-primitive](../research/agents/14-physical-read-primitive/findings.md),
  [15-phys-write-weaponize](../research/agents/15-phys-write-weaponize/findings.md),
  [13-pci-dma](../research/agents/13-pci-dma/findings.md).

### V-20 — `0x2460`/`0x2464` HPET MMIO read/write and long spans

- **Severity / proof:** High / **LIVE partial, EMU**.
- **Location:** HPET selector tables (`0x4268`, `0x4258`); handlers.
- **Root cause / capability:**
  - `0x2460` maps `selector` (12 fixed HPET addresses) for `length` bytes via
    `MmMapIoSpace(MmCached)` and copies the whole range into SystemBuffer.
    Length is a 32-bit value; `0x101000` from `0xFED00000` reaches the xAPIC
    page at `0xFEE00000`. `size=1 MB, OutLen=8` crashes the guest.
  - `0x2464` writes arbitrary bytes of arbitrary length to four fixed bases
    (`0xFED00010`, `+0x1000`, `+0x2000`, `+0x3000`), enough to program HPET
    timer configuration, comparator, and FSB MSI route registers.
  - HPET MMIO is writable via `0x2018`/`0x201C`/`0x2464`, letting an attacker
    prime the bytes that `0x2460` later overflows into pool.
- **Impact:** MMIO disclosure/modification; MSI/NMI/SMI injection; HPET timer
  and clock manipulation; controlled payload for the `0x2460` overflow; timing
  side channels. QEMU TCG models only part of HPET semantics (zero beyond
  0x400, main counter write not visibly reset), so real Intel validation is
  needed for detailed effects.
- **Proof:** LIVE `run21` HPET read (0x400 bytes, 33 non-zero); LIVE dynamic
  trace reads 0x1000/0x2000 and counter advance; LIVE `0x2460` size 1 MB BSODs;
  EMU selector tables and 0x101000 span.
- **Report:** [16-hpet-oc-mailbox](../research/agents/16-hpet-oc-mailbox/findings.md),
  [07-pool-overflow-2460](../research/agents/07-pool-overflow-2460/findings.md),
  [10-hardware-effects](../research/agents/10-hardware-effects/findings.md).

---

## Environmental and Related Surface

### V-21 — 19041.1 SystemBuffer tail zero-fill (correction, not a bug)

- **Severity / proof:** Info / **LIVE, STATIC**.
- **Behavior:** on Windows 10 19041.1, when `OutLen > InLen`, the I/O manager
  zeroes `SystemBuffer[InLen:OutLen]` (gated by the dword at `nt+0xCF47D8 == 0`).
  Therefore the driver-side uninitialized tails in `0x2448` (1,016 bytes),
  `0x2484`/`0x2488` (`OutLen-23` bytes), and `0x245C` (when `OutLen > InLen`)
  read as zeros on the live build. The emulator's `0xCC` prefill still proves
  the driver does not initialize them, but real disclosure requires:
  - `OutLen <= InLen` (e.g. `0x245C` InLen=7, OutLen<=7 leaves 1 slack byte);
  - pool reuse of the cache-aligned block (`0x2018` slack read);
  - a different Windows build or the zero-fill global disabled.
- **Impact:** prevents overclaiming tail leaks on 19041.1; does not affect the
  `0x2018` slack read, the overflow bugs, or `Information > OutLen` overruns.
- **Proof:** live `iocresult_safe.txt` zeros vs emulator `0xCC` output; kernel
  disassembly at `0x1405e113a` and `0x140283672..0x1402836a1`.
- **Report:** [02-ioctl-cartographer](../research/agents/02-ioctl-cartographer/findings.md),
  [26-verifier](../research/agents/26-verifier/findings.md).

### V-22 — Sibling `XtuAcpiDriver` (`\\.\AcpiCtl`) weak gate and ACPI pass-through

- **Severity / proof:** Medium / **STATIC + peer evidence**; ACPI semantics open.
- **Location:** `XtuAcpiDriver.sys` 4.0.1.3 (`ACPI\INT3394`), `\\.\AcpiCtl`.
- **Root cause:** same weak `SeAudit`/`SeSystemEnvironment` gate on all 17
  IOCTLs (`0x222000..0x222058`). `0x222034 CONTROL_DEVICE_READ` passes a 4-byte
  index without an extra check; `0x222038 CONTROL_DEVICE_WRITE` needs
  `SeAudit` and forwards attacker dwords to ACPI firmware methods via
  `IOCTL_ACPI_EVAL_METHOD 0x32C004`.
- **Impact:** an independent gate-equivalent surface if `iocbios2.sys` is
  patched or blocklisted; potential firmware/ACPI package bugs (unverified).
- **Proof:** static disassembly and decompilation in the report; ACPI method
  package parsing and real-firmware effects have not been dynamically proven.
- **Report:** [24-driver-extension-surface](../research/agents/24-driver-extension-surface/findings.md).

---

## Corrections to Older Material

The following older claims in `research/archive/original-exploitation-report.md`
and the original README are superseded by the entries above:

| Older claim | Correct entry |
|---|---|
| `0x2424`/`0x2440` bypass the allow-list and write non-allow-listed MSRs to all CPUs | V-16 (allow-list enforced; only OC filter skipped; `0x2440` uses caller mask) |
| `0x2460` copies attacker input request data | V-04/V-20 (copies HPET MMIO bytes into SystemBuffer) |
| `0x2018` is a non-destructive physical read | V-05 (writes data first, then reads back) |
| `0x242C` leaks cached PA | V-17 (low32 of `MmGetPhysicalAddress(last transfer buffer)` + mode) |
| `0x2420` faulting-RDMSR leak is arbitrary stack/KASLR | V-09 (deterministic `0x15` on the reference build) |
| `0x2448`/`0x2484`/`0x2488`/`0x245C` leak large uninitialized tails on 19041.1 | V-21 (zero-filled when OutLen > InLen; use slack/reuse/other builds) |
| `0x2454` writes all 12 selectors; `0x2458` writes selector 0 | V-10 (six working write selectors; `0x2458` sel0 dead) |
| `0x06050104` matches version 6.5.4.1 | `0x06050104` = 6.5.1.4; PE string version is 6.5.4.1 |
| All exception filters are handled | V-13 (eight dead non-MSR filters; only MSR `__except(1)` works) |
| `0x2444` only leaks LSTAR | V-15 (full per-CPU RDMSR oracle) |
