# iocbios2.sys hardware-effects weaponization

Agent: `hardware-effects` (weaponization/hardware-effects)
Target: `iocbios2.sys` 6.5.4.1, sha256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`
Environment: static analysis of `target/iocbios2.c` + Unicorn 2.1.4 driver execution; QEMU/WinPE evidence is cited from the existing package logs (not re-run here).

Artifacts in this directory:
- `ioc_emu_hw.py` — copy of the msr-weaponize Unicorn harness, extended with a persistent physical-page store (for HPET/APIC/MCHBAR/ECAM), a PCI-config model (HAL Get/SetBusData), and an `OUT` instruction hook.
- `hw_tests.py` — the hardware-effects proof suite (tests 1-7).
- `emulator_hw_effects.txt` — full captured output of `hw_tests.py`.
- `findings.md` — this report.

---

## 0. Executive summary — top weaponization ideas

1. **Hardware-clock tampering (highest-value, low-risk, repeatable).**
   - `0x89FF2424`/`0x89FF2440` write `IA32_TIME_STAMP_COUNTER` (MSR `0x10`) directly, per-CPU or on an arbitrary CPU mask. `0x2440` can skew one CPU's TSC against another. QPC/RDTSC/ETW timestamps are affected; time-of-check/use checks that rely on TSC/QPC can be broken or made non-monotonic.
   - `0x248C` + `0x201C` can write the **HPET main counter** (`0xFED000F0`) and any HPET timer register; `0x2464` directly writes the HPET general config of four HPET blocks (`0xFED0{0,1,2,3}010`) and, because its length is unchecked, can reach the main counter and timer 0 (`0xFED00100..0xFED00117`) in the same call.
   - `0x2488` gives a single-byte OUT. Two IOCTLs write any CMOS/RTC register (`0x70` index / `0x71` data): persistent date/time, checksum/status corruption, "CMOS checksum error", boot-time/date manipulation.
2. **Voltage/thermal/power manipulation via the allow-listed MSRs (availability + possible hardware damage).**
   - The driver's own OC-mailbox filter is skipped by `0x2424`/`0x2440` on MSR `0x150`. Intel's OC mailbox voltage-offset encoding is `0x8000_0P_11_<signed(mV*1.024)<<21>` for planes 0..5 (0=core, 1=GPU, 2=cache, 3=system agent, 4=analog I/O). Example: core -175 mV = `0x80000011E9A00000`; core +200 mV = `0x8000001119A00000`.
   - Same primitives reach turbo ratio limits (`0x1AD-0x1AF`), package/PP0/PP1 power limits (`0x610`,`0x638`,`0x640`), Tj target/offset (`0x1A2`), HWP (`0x770`/`0x774`), P-state request (`0x199`), and `IA32_MISC_ENABLE` bits that can disable EIST, MWAIT, turbo, or XD (`0x1A0`).
   - Effect: underclock/throttle or overclock/overvolt/overpower the CPU; clearing thermal-monitor bits (model-specific) plus high power limits is a plausible route to real thermal stress/damage. MSR effects are volatile until reset unless firmware re-applies them.
3. **Permanent firmware/CMOS tampering (persistent across reboot/reinstall).**
   - RTC/CMOS via `0x2488` persists on the coin-cell battery.
   - With PCI-config access (byte OUT to CF8/CFC on real Intel hardware, or ECAM via `0x201C`), set the PCH `BIOS_CNTL.BIOSWE` (LPC/eSPI `0:1F.0` offset `0xDC`, bit0) and write the top-of-4GB BIOS alias or the SPI controller MMIO with `0x201C` to reprogram the BIOS region: bootkits, Secure Boot/NVRAM variable corruption, bricking; recovery needs reflash or external programmer. The fixed `0x2458` targets (device `0x0A`/`0x1E`, offsets `0xD8`/`0xE8`) are the driver's own PCH knobs, not the standard LPC `0xDC` register.
4. **Cheap, deterministic availability and control primitives.**
   - Single-byte OUT to: `0xCF9` (reset control; 0x06), `0x64` (0xFE keyboard-controller reset), `0x92` (0x01 INIT_NOW), `0xB2` (ACPI SMI_CMD/APM_CNT → SMM), PM1_CNT via FADT (S5 poweroff / S3 sleep).
   - One-byte OUT to PCI config registers (0xCF8..0xCFC) or ECAM physical writes: disable GPU memory decode, clear Bus Master (storage/NVMe throughput hang), force D3hot, disable links/BARs, reset bridges.
   - ACPI WDAT/TCO watchdog can be armed from ACPI tables read with `0x2018` (or the default TCOBASE 0x400) to reset the machine after N seconds; `TCO1_CNT` bit 11 is timer halt, `TCO_RLD` is at TCOBASE+0x00.
   - SMM: `0xB2` triggers SMI commands (and FADT gives ACPI_ENABLE/ACPI_DISABLE values); with xAPIC (check MSR 0x1B via `0x2444`) the ICR at `0xFEE00300` can send NMI/SMI/INIT/SIPI IPIs, and IOAPIC redirection entries at `0xFEC00000`/`0xFEC00010` can be reprogrammed via `0x201C`.
5. **CPU feature disablement / security degradation.**
   - `IA32_MISC_ENABLE` (`0x1A0`) via `0x2440` on all CPUs: bit 22 (Limit CPUID Maxval; hides AVX/VMX/etc. from CPUID), bit 18 (MWAIT → #UD on next idle), bit 34 (XD_DISABLE → NX/DEP off), bit 38 (TURBO_DISABLE), bit 16 (EIST off), bits 3/13/1 (TM1/TM2/TCC thermal monitor enable — model-specific).
6. **New bugs found in this work (details in §8).**
   - **0x2440 DPC writes an uninitialized kernel-stack qword to the target MSR when the allow-listed MSR faults on RDMSR and the AND mask is not all-ones** (emulator: writes `0xCCCCCCCCCCCCCCEE` from a 0xCC-filled stack).
   - **0x2454 selector bug:** only selectors 3,4,5,9,10,11 reach the write; selectors 0,1,2,6,7,8 return `0xC0000022` with no physical write even though 0x2450 reads all 12.
   - **0x2464 write allow-list is length-bypassable:** the 4-entry selector list only checks the base; a 0x108-byte payload from `0xFED00010` programs global config, main counter and timer-0 config/comparator/FSB-route in one IOCTL.

---

## 1. Exact primitive wire formats

All calls below need: open `\\.\iocbios2`, and (except `0x2004`) a caller token holding **SeAuditPrivilege (0x15) OR SeSystemEnvironmentPrivilege (0x16)** (the driver's weak gate). Inputs are METHOD_BUFFERED: the kernel `SystemBuffer` and `InputBufferLength`/`OutputBufferLength` come from `DeviceIoControl`. "InLen" = InputBufferLength, "OutLen" = OutputBufferLength. `0x89FF` prefix omitted in the table's IOCTL column? No — codes below are full.

| IOCTL | Requirements | Input layout | Output / effect | Execution context |
|---|---|---|---|---|
| `0x89FF2420` Read MSR | InLen ≥ 0xC, OutLen ≥ 8 | u32 msr@0 (other 8 bytes ignored) | 8-byte MSR value; Information=8; allow-list enforced | caller's current CPU (pin thread) |
| `0x89FF2424` Update MSR (RMW) | InLen ≥ 0x14, OutLen ≥ 4 | u32 msr@0; u64 and_mask@4; u64 or_value@0xC | Out@0 = internal status (0 or `0xC0000001`); Information=4; IOCTL status always 0 | caller's current CPU |
| `0x89FF2430` Write MSR | InLen ≥ 0xC, OutLen ≥ 4 | u32 msr@0; u64 value@4 | Out@0 = internal status; Information=4; allow-list + (for 0x150 only) OC filter | caller's current CPU |
| `0x89FF2440` Broadcast MSR RMW | InLen ≥ 0x1C, OutLen ≥ 4 | u32 msr@0; u64 cpu_mask@4; u64 and_mask@0xC; u64 or_value@0x14 | Out@0 = 0 always; Information=4 | DPC at IRQL 2 on every CPU selected by `cpu_mask & KeQueryActiveProcessors()` |
| `0x89FF2444` Timed MSR sample | InLen ≥ 0x18, OutLen ≥ 0x818 | u64 cpu_mask@0; u32 msr_index[4]@8..0x17 | Sample: +0 InterruptTimeMs, +8 Tsc(rdtsc), +0x10 CPU bitmask, then 4 slots × 64 CPUs × 8 bytes at `0x18 + 8*(cpu + 64*slot)`; Information=0x818 | DPC on selected CPUs; reads *any* MSR index (allow-list verdict is checked then ignored) |
| `0x89FF244C` Fixed PCI read | InLen ≥ 4, OutLen ≥ 8 | u32 selector@0 | 8 bytes config; Information=8; read failure ignored | current CPU (`HalGetBusDataByOffset`) |
| `0x89FF2450` MCHBAR physical read | InLen ≥ 8, OutLen ≥ len | u32 sel@0; u32 len@4 | `len` bytes from PA = base+offset[sel]; Information=len | `MmMapIoSpace(MmCached)`; use ≤64 KiB chunks (MmMapIoSpaceEx fast path ≤64 pages); a live WinPE 1 MB read failed 0xC0000001 (PTE slow path), not a hard cap |
| `0x89FF2454` MCHBAR physical write | InLen ≥ 9 (and ≥ 8+len for len≥2), OutLen ≥ 4 | u32 sel@0; u32 len@4; data@8 (len bytes) | Out@0 = status; Information=4 | `MmMapIoSpace(MmCached)` write; use ≤64 KiB chunks (same MmMapIoSpaceEx fast path); **only sel 3,4,5,9,10,11 write** |
| `0x89FF2458` Fixed PCI write | InLen ≥ 0xC, OutLen ≥ 4 | u32 sel@0; u64 data@4 | Out@0 = internal status (0 / `0x80010001`); Information=4; IOCTL status 0 | current CPU (`HalSetBusDataByOffset`) |
| `0x89FF2460` HPET read | InLen ≥ 8, OutLen ≥ 8 | u32 sel@0; u32 size@4 | `size` bytes read from physical sel into SystemBuffer; Information=size | `MmMapIoSpace(MmCached)`; 12 selectors; unbounded size = known overflow |
| `0x89FF2464` HPET write | InLen ≥ 9 and ≥ len+8, OutLen ≥ 4 | u32 sel@0; u32 len@4; data@8 (len bytes) | Out@0 = status; Information=len | `MmMapIoSpace(MmCached)`; 4 selectors; **len unbounded → reaches neighbouring HPET registers** |
| `0x89FF2484` Port OUT (named "read") | InLen ≥ 0x17, OutLen ≥ 8 | u16 port@4; u32 cmd@6 (OUT=`(u8)cmd`) | Output = {cmd_dword, 0}; Information=OutLen (stale-leak over-report) | DPC on BSP at IRQL 2; `out byte` |
| `0x89FF2488` Port OUT | InLen ≥ 0x17, OutLen ≥ 4 | u16 port@4; u32 cmd@6 (OUT=`(u8)cmd`) | Output echoes cmd dword; Information=OutLen (stale-leak over-report) | DPC on BSP at IRQL 2; `out byte` |
| `0x89FF248C` Set cached physical address | InLen ≥ 4, OutLen ≥ 4 | u32 phys@0 | Information=4; writes `Extension+0x1B8 = 1`, `Extension+0x1BC = phys` | caller's current CPU; global cache sticky until driver unload |
| `0x89FF201C` Physical write via cache | InLen ≥ size+7, OutLen ≥ 4 | u32 size@0; u8 port@4; u8 portval@5; data@6 (size bytes) | Out@0=status; Information=4 | maps 0xC00 at cached address with `MmNonCached`; copies `size` bytes (size can exceed 0xC00); DPC does one `OUT portval` to port 0..255 |
| `0x89FF2018` Physical read via cache | InLen ≥ 7, OutLen ≥ size | u32 size@0; u8 port@4; u8 portval@5; ... | size bytes from cached PA; also one OUT to port (Request[4]) | maps 0xC00 at cached PA (noncached); `IocReadPhysicalBufferAndCache` |

Note: 0x2018's in-buffer is passed through `IocReadPhysicalBufferOnBsp`, whose DPC likewise writes Request[5] to port Request[4]; both physical-memory IOCTLs therefore have a 0..255 port side effect. Always pass a benign port such as 0x80 (POST) when using them for pure memory access.

### 1.1 PCI fixed selectors (0x244C / 0x2458)

The code builds a 4-byte PciAddress `[bus, dev, fn, off]`; `IocReadPciConfig8` calls
`HalGetBusDataByOffset(PCIConfiguration, BusNumber=PciAddress[0], SlotNumber=(PciAddress[1]&0x1F)|(0x20*(PciAddress[2]&7)), Offset=PciAddress[3], Length=8)`.
`SlotNumber` is a `PCI_SLOT_NUMBER`: bits 0-4 = device, bits 5-7 = function.

| sel | bus | device | fn | offset | reachable by |
|---|---|---|---|---|---|
| 0 | 0 | 0 | 0 | `0x48` | 0x244C read only (MCHBAR, 64-bit) |
| 1 | MSR `0x300` bits 15:8 | `0x0A` | 0 | `0xD8` | read + write |
| 2 | same | `0x0A` | 0 | `0xE8` | read + write |
| 3 | same | `0x1E` | 0 | `0xD8` | read + write |
| 4 | same | `0x1E` | 0 | `0xE8` | read + write |

`IocReadMsr300Byte1` reads MSR `0x300` and returns `(value >> 8) & 0xFF`; it must succeed, otherwise selectors 1-4 fail with `0xC0000022`. On single-socket client systems this bus byte is normally 0. 0x2458 sel0 always returns `0xC0000022` (no write to 0:0.0 0x48). The exact identity of PCH devices `0x0A` and `0x1E` (functions 0, offsets D8/E8) is platform-specific and should be identified on hardware by reading their config/VID/DID; they are **not** the standard LPC/eSPI `BIOS_CNTL` at 0:1F.0 0xDC.

### 1.2 MCHBAR selectors (0x2450 / 0x2454)

`base = (qword read from PCI 0:0.0 config offset 0x48) & 0x7FFFFF8000` (this is Intel's host-bridge MCHBAR at PCI 0:0.0 offset 0x48, 32K-aligned 39-bit PA). Then each selector adds:

| sel | offset | sel | offset |
|---|---|---|---|
| 0 | `0x5948` | 6 | `0x5998` |
| 1 | `0x5E04` | 7 | `0x59C2` |
| 2 | `0x5918` | 8 | `0x5E08` |
| 3 | `0x5990` (write OK) | 9 | `0x5994` (write OK) |
| 4 | `0x59A4` (write OK) | 10 | `0x5DA4` (write OK) |
| 5 | `0x59A0` (write OK) | 11 | `0x5DA0` (write OK) |

`0x2450` reads all 12. **`0x2454` only works for 3,4,5,9,10,11**; 0,1,2,6,7,8 return `0xC0000022` with no write (new finding; independently confirmed by the sibling `verifier`). The `len` field is not bounded to 0xC00 and is passed to `MmMapIoSpace` as the number of bytes: read/write can extend past the selected offset across neighboring MCHBAR registers (test [5c]).

### 1.3 HPET selectors and layout

Driver table (extracted from .rdata `0x140004258` and `0x140004268`):

- `0x2464` write selectors (4 dwords): `0xFED00010`, `0xFED01010`, `0xFED02010`, `0xFED03010` (the general-config registers of four HPET blocks).
- `0x2460` read selectors (12 dwords): for each block base `0xFED00000`, `0xFED01000`, `0xFED02000`, `0xFED03000`: `+0x000` (General Capabilities/ID), `+0x010` (General Configuration), `+0x0F0` (Main Counter).

HPET register map (Intel HPET spec / QEMU):
`0x000` General Capabilities+ID (64-bit); `0x010` General Configuration (bit0 ENABLE, bit1 LEGACY_REPLACE); `0x020` General Interrupt Status; `0x0F0` Main Counter (64-bit, writable); `0x100 + 0x20*n` Timer n Config (bit1 INT_TYPE, bit2 INT_ENABLE, bit3 PERIODIC, bit6 VAL_SET, bit14 FSB_ENABLE, bits 9-13 IRQ route); `0x108 + 0x20*n` Timer n Comparator (64-bit); `0x110 + 0x20*n` Timer n FSB Interrupt Route (64-bit: message address in low 32, data in high 32).

Because `0x2464` compares only the base selector (there is no check that `base+len` stays inside the 8-byte register), a `0x108`-byte payload with selector `0xFED00010` writes from General Configuration through main counter and Timer 0 Config/Comparator/FSB route. Emulator proof: `emulator_hw_effects.txt` test [6g].

### 1.4 The 46-entry MSR allow-list

Dump of `.rdata` at `0x1400041A0` (46 dwords; checked by `IocMsrIndexIsAllowed`):

```
0x010 0x017 0x035 0x08B 0x0CE 0x150 0x194 0x198 0x199 0x19C
0x1A0 0x1A2 0x1AC 0x1AD 0x1AE 0x1AF 0x1B1 0x1FC 0x300 0x30A
0x30B 0x38D 0x38F 0x601 0x602 0x606 0x610 0x611 0x614 0x620
0x621 0x638 0x639 0x640 0x641 0x648 0x649 0x64A 0x64B 0x64C
0x64F 0x690 0x6B0 0x770 0x774 0x1AA
```

Decoded with Linux `msr-index.h` and XTU/undervolt knowledge:

| MSR | Usual name | Role for an attacker |
|---|---|---|
| `0x010` | IA32_TIME_STAMP_COUNTER | R/W TSC (per CPU) |
| `0x017` | IA32_PLATFORM_ID | RO platform ID |
| `0x035` | — (Linux lacks a name; QEMU returned `0x0000000000020002`) | XTU internal/stepping info |
| `0x08B` | IA32_BIOS_SIGN_ID | microcode revision (RO; QEMU `0x01000065`) |
| `0x0CE` | MSR_PLATFORM_INFO | max ratio/TSC frequency (RO) |
| `0x150` | MSR_OC_MAILBOX | voltage offsets, OC mailbox commands |
| `0x194` | — (XTU internal) | performance status/ratio-related |
| `0x198` | IA32_PERF_STATUS | current P-state/perf status |
| `0x199` | IA32_PERF_CTL | P-state request |
| `0x19C` | IA32_THERM_STATUS | thermal status/log bits (W1C) |
| `0x1A0` | IA32_MISC_ENABLE | enable/disable EIST, turbo, MWAIT, CPUID-limit, XD, TM1/TM2, prefetchers |
| `0x1A2` | IA32_TEMPERATURE_TARGET | Tjmax; TCC activation offset bits 29:24 |
| `0x1AC` | (TURBO_POWER_CURRENT_LIMIT on older) | XTU turbo power limit |
| `0x1AD` | MSR_TURBO_RATIO_LIMIT | 8-bit per-active-core turbo ratios |
| `0x1AE` | MSR_TURBO_RATIO_LIMIT1 | more core-count buckets |
| `0x1AF` | MSR_TURBO_RATIO_LIMIT2 | more core-count buckets |
| `0x1B1` | IA32_PACKAGE_THERM_STATUS | package thermal status |
| `0x1FC` | IA32_POWER_CTL | C1E (bit0), Energy-Efficient Turbo (bit19) etc. |
| `0x300` | — (bus/fabric byte at bits 15:8 used for PCI bus) | PCI bus index source |
| `0x30A`,`0x30B` | CORE_PERF_FIXED_CTR1/2 | fixed perf counters |
| `0x38D`,`0x38F` | CORE_PERF_FIXED_CTR_CTRL / GLOBAL_CTRL | perf counter enables |
| `0x601`,`0x602` | VR/PP current config | current/voltage config |
| `0x606` | RAPL_POWER_UNIT | power/time unit decode for 0x610/0x638/0x640 |
| `0x610` | PKG_POWER_LIMIT | PL1/PL2 power, window, enable, clamp bits |
| `0x611`,`0x614` | PKG_ENERGY_STATUS / PKG_POWER_INFO | RO energy/power info |
| `0x620`,`0x621` | (RAPL power/energy, XTU-internal) | power telemetry |
| `0x638`,`0x639` | PP0_POWER_LIMIT / PP0_ENERGY_STATUS | core power limit/energy |
| `0x640`,`0x641` | PP1_POWER_LIMIT / PP1_ENERGY_STATUS | graphics power limit/energy |
| `0x648`,`0x649`,`0x64A` | CONFIG_TDP_NOMINAL / LEVEL_1 / LEVEL_2 | TDP configuration |
| `0x64B` | CONFIG_TDP_CONTROL | TDP level selection/lock |
| `0x64C` | TURBO_ACTIVATION_RATIO | ratio used when turbo activates |
| `0x64F` | PERF_LIMIT_REASONS | throttle reasons/log |
| `0x690`,`0x6B0` | CORE/GFX_PERF_LIMIT_REASONS | throttle reason W1C logs |
| `0x770` | PM_ENABLE | HWP enable (bit0) |
| `0x774` | HWP_REQUEST | min/max/desired perf + EPP (bits 7:0, 15:8, 23:16, 31:24) |
| `0x1AA` | MISC_PWR_MGMT | model-specific power-management controls |

`0x2444` bypasses this list for reads: indices can be `0x1B` (APIC_BASE), `0x179` (MCG_CAP), `0x17A` (MCG_STATUS), `0x400+` (MCi_*), `0xC0000082` (LSTAR), etc. Only 4 indices per call, each collected on every CPU in the CPU mask.

### 1.5 MSR read/write mechanics (verified in emulator)

- `0x2424`: `value = or_value | (old & ~and_mask)` where `old = RDMSR(msr)`. Setting `and_mask = 0xFFFFFFFFFFFFFFFF` makes it a direct write (= `or_value`). It initializes its read buffer to 0, so a faulting RDMSR writes `or_value` only (no garbage).
- `0x2440`: same formula, applied by a DPC on each CPU in `cpu_mask & active`. If RDMSR fails and `and_mask != 0xFFFFFFFFFFFFFFFF`, the DPC uses an **uninitialized stack qword** (new bug §8.1).
- Both write paths validate `IocMsrIndexIsAllowed`; `0x2430` additionally calls `IocOcMailboxRequestIsAllowed` when msr == 0x150.
- Both paths return IOCTL `STATUS_SUCCESS` even when WRMSR faults (`0x2424`'s out@0 = 0xC0000001; `0x2440`'s out@0 is always 0). Always inspect with `0x2420`/`0x2444`, never trust the IOCTL.


---

## 2. Clock and time weaponization (TSC, HPET, RTC/CMOS)

### 2.1 TSC (MSR 0x10) — per-CPU software clock control

**Primitive.** `0x2424` (direct) or `0x2440` (arbitrary CPU mask) write `IA32_TIME_STAMP_COUNTER`. Both accept MSR `0x10` (allow-listed). Emulator: test [1a] `0x2424` with input `10000000 ffffffffffffffff 7856341200000000` logs `IocWriteMsr(16, 0x12345678, cpu0)`; test [1g] with CPU mask `0b0101` logs `IocWriteMsr` on CPUs 0 and 2.

**How to choose the CPU.**
- `0x2424` executes `RDMSR/WRMSR` inline in the caller's thread context at PASSIVE_LEVEL, on whichever CPU the thread runs on. Pin the thread with `SetThreadAffinityMask` (and repeat if the scheduler moves it) for a known single-CPU write.
- `0x2440` queues a DPC to each CPU in `(cpu_mask & KeQueryActiveProcessors())`; there is no per-CPU value, but you can call it once per CPU mask (`1<<i`) to give each CPU a different TSC.

**What uses TSC (impact):**
- `RDTSC/RDTSCP` in user mode and ring 0 (benchmarks, anti-debug, timing checks, RNG/sandbox budgets).
- Windows `QueryPerformanceCounter` / `KeQueryPerformanceCounter` on systems with invariant TSC (the normal case on Skylake..Comet Lake): QPC deltas can be made negative, huge, or frozen. Cross-CPU skew makes QPC non-monotonic when a thread migrates between CPUs.
- Kernel/driver timeouts implemented with QPC/TSC; spin-wait loops; sampling profilers; ETW/trace conversion when QPC is used as the timestamp base.
- Note: `GetTickCount64` is derived from interrupt time (clock interrupts), not directly from TSC; changing TSC alone is not the same as changing wall time. TSC + HPET (below) covers both monotonic and, if HPET is the clock source, interrupt-time-style counters.

**Attack recipes:**
1. **Rewind/Freeze (elapsed-time checks).** Write TSC on the current CPU to `old - N`, or write a fixed value repeatedly in a loop. Any check of the form `QPC_now - QPC_start < limit` can be defeated (or made always true/false). This is a direct time-of-check/time-of-use tool for local agents, license/trial timers, rate limiters and timeout-based locks that use QPC rather than the wall clock.
2. **Warp forward (force timeout).** Add a large positive delta to TSC; QPC-based watchdogs/timeouts see an expiry, while wall-clock and timers based on the clock interrupt do not. Useful to force error paths, skip retry windows, or crash drivers that assume bounded TSC deltas.
3. **Per-CPU skew (split time-of-check/use).** Set CPU0's TSC +D and CPU1's TSC -D (or just write one CPU). A check on one CPU and the use on another see incompatible times; cross-CPU timestamp ordering and lock-free time checks break. Side effect: can hang OS/concurrent code that assumes TSC synchronization (risk of BSOD).
4. **Forensic corruption.** Move TSC so QPC-timestamped trace records are shifted/reordered relative to system-time stamps; combined with RTC changes (below) you get inconsistent wall-clock vs monotonic-clock evidence.

**Wire examples.**
- `0x2424`, current CPU, TSC := 0x12345678: input (20 B) = `10000000 ffffffffffffffff 7856341200000000`.
- `0x2440`, CPU mask all: input (28 B) = `10000000 ffffffffffffffff ffffffffffffffff 7856341200000000`.
- Read back per CPU: `0x2444` with `cpu_mask` bit i and `msr_index[0]=0x10`; TSC result is at `out+0x18+8*(i+64*0)` (and the caller's own RDTSC sample is at `out+8`), `out+0x10` machine bitmask shows completed CPUs.

**Persistence / recovery.** TSC is reset by CPU RESET (and possibly on INIT; per-microarchitecture), not by a simple `WRMSR` of the OS. Restore by writing the original value. **Live QEMU result (dynamic-qemu-runner):** `0x2424` to MSR 0x10 returned success, but `0x2420` readback stayed 0 and QPC delta was only ~25600 — QEMU TCG does not model the TSC MSR write. The TSC effect therefore remains emulator/static proof and needs real Intel hardware validation.

### 2.2 HPET — global and timer counters

**Registers and selectors.** See §1.3. `0x2460` reads the 12 allow-listed HPET registers. `0x2464` writes any of the four general-config registers, with arbitrary length (so it can also write main counter and timer 0). `0x201C` writes arbitrary physical memory (so it can write *any* HPET register: general config, ISR clear, main counter, every timer config/comparator/FSB route).

**Dynamically proven (emulator) [6a-6g]:**
- `0x2460` read of `0xFED00000`, `0xFED00010`, `0xFED000F0` returns the values preloaded into the model physical page (capabilities, config, main counter).
- `0x248C` with `0xFED000F0` then `0x201C` with `08000000 80 00 efbeadde00000000` (15 B, one pad byte) writes the 8-byte main counter: readback through `0x2460` is `efbeadde00000000`. The same call emits OUT `(0x80, 0x00)` (side effect).
- `0x2464` with selector `0xFED00010` and len 8 writes general config with Information=8; selector `0xFED000F0` is rejected (`0xC0000022`, no write).
- **Length bypass**: `0x2464` selector `0xFED00010`, len `0x108` writes `0xFED00010..0xFED00117`: payload offsets `0x00` config, `0xE0` main counter (`0xFED000F0`), `0xF0` timer0 config (`0xFED00100`), `0xF8` timer0 comparator (`0xFED00108`), `0x100` timer0 FSB route (`0xFED00110`).
- **Live QEMU caveat (dynamic-qemu-runner):** `0x248C(0xFED000F0)+0x201C` size 8 returned success, but `0x2460` readback before=`9cd81bda03000000` vs after=`b8c021da03000000` — QEMU's HPET counter kept advancing and the written `0x1122334455667788` was not visible (QEMU HPET reads past 0x400 also return 0). Treat the main-counter write as emulator-proven / hardware-needed, unlike the QEMU-config proof in the package. The `0x2464` general-config write did read back in the package's earlier QEMU run.

**Attack recipes:**
1. **Shift the HPET main counter.** Via `0x201C` (or the `0x2464` 0x108-byte payload). If Windows uses HPET as the platform clock (no invariant TSC, or `bcdedit /set useplatformclock true`), `KeQueryPerformanceCounter` and/or interrupt-time derivation shifts; timers/comparators that were programmed relative to the old counter may fire immediately or never. Even when the OS uses TSC, the HPET counter is a hardware time source visible to firmware/drivers; altering it corrupts any HPET consumer.
2. **Disable HPET.** `0x2464` selector `0xFED00010` data 0 clears bit0 ENABLE (the pre-existing package evidence shows wrote 0/read 0, restored 3 in QEMU; our emulator [6d]). If HPET is the active clock source, the timer stops → system clock freeze / hang; if not, mostly harmless. Setting bit1 LEGACY_REPLACE (write 1/3) routes timer0 to IRQ0/8 and can conflict with the PIT/RTC.
3. **Timer 0 interrupt storm / HPET timer reconfiguration.** With `0x2464` len 0x108 (or `0x201C` at `0xFED00100`): write Timer 0 Config = INT_ENABLE (bit2) + PERIODIC (bit3) + VAL_SET (bit6) + IRQ route (bits 9-13) + optional FSB_ENABLE (bit14); Comparator (at `0xFED00108`) = a value at or near the current main counter. Result: continuous HPET interrupts at the chosen vector → interrupt storm/DoS (or a controlled periodic event). The FSB route registers (`0xFED00110`) hold a message address (low 32, e.g. LAPIC `0xFEE00000`) and message data (high 32, vector/delivery fields): with FSB_ENABLE the HPET can deliver an arbitrary interrupt message (useful to inject an APIC vector, or target an NMI-like delivery field on parts that support it).
4. **Read the HPET main counter as a clock oracle.** `0x2460` selector `0xFED000F0` (size 8) reads the 64-bit main counter; combine with TSC reads for calibrating offsets/deltas before an attack.

**Persistence.** HPET registers are volatile (reset at platform reset; OS reprograms at boot). Save originals with `0x2460` before changing and restore.

**Windows-version specifics.** Windows 10/11 x64 normally uses invariant TSC + APIC timer for QPC, with HPET as fallback; `bcdedit /set useplatformclock true` forces HPET. ACPI HPET table may be absent on some modern laptops. Always check `0x2460` readback first; writing HPET on a system whose firmware did not enable it is usually harmless.

### 2.3 RTC / CMOS via byte OUT (0x2488)

**Primitive.** Both `0x2484` and `0x2488` execute exactly one `out al, dx` on the BSP (DPC, IRQL 2); there is **no IN instruction** in the driver. Input: 23 bytes, `u16 port@4`, `u32 cmd@6` (low byte goes to the port). To write CMOS: first OUT index to `0x70`, then OUT value to `0x71`. Index-port bit 7 masks NMI (write `0x80|index` to mask; use bit7=0/`0x00` to unmask).

**Standard MC146818 register map:**
- RTC: `0x00` sec, `0x02` min, `0x04` hour, `0x06` day-of-week, `0x07` day-of-month, `0x08` month, `0x09` year (2-digit), `0x0A` Register A (bit7 UIP; bits 6:4 rate select), `0x0B` Register B (bit0 DST, bit1 24h, bit2 DM: 1=binary/0=BCD, bit3 SQWE, bit4 PIE, bit5 AIE, bit6 UIE, bit7 SET), `0x0D` Register D (valid bit).
- CMOS: `0x0E` diagnostic status, `0x0F` shutdown status, `0x14` equipment byte, `0x15-0x16` base RAM, `0x17-0x18` extended RAM, `0x2E-0x2F` checksum (sum of 0x10..0x2D over 16 bits), `0x30-0x31` extended RAM, `0x32` century byte (on many BIOSes), `0x38-0x3F` sometimes password/other; extended CMOS at index ports `0x72/0x73` on many chipsets.

**Verified OUT sequence (emulator [3a]; test [3b] shows PCI sequence):**
`0x70<-0x0B, 0x71<-0x82` (set Register B SET=1), then for each field `0x70<-index, 0x71<-value` (e.g. seconds=0x2A, minutes=0x30, hours=0x12), finally `0x70<-0x0B, 0x71<-0x02` (SET=0, 24h/BCD mode assumed). Each pair costs two IOCTLs = two kernel transitions; Windows may also read the RTC periodically, so use SET bit to avoid update-in-progress races.

**Attack recipes:**
1. **Persistent date/time rewrite + reboot for certificate/expiry bypass.** Write the RTC to a desired date, then force a reset (`0xCF9<-0x06`, `0x64<-0xFE`, ...). On boot, the firmware/Windows reads RTC and sets the system clock. Offline verification, trial/licence checks, certificate validity (local system-time check), boot-time event logs and file timestamps then see the attacker's date. Caveats: W32Time may correct it via NTP if a network time source is reachable; write a plausible recent date; choose BCD/binary and 24h/12h based on the current Windows time (GetSystemTime) because you cannot read Register B via ports. Also `0x0B` bit 7 SET=1 freezes the RTC during writes (a "frozen RTC" alone can make the clock stop).
2. **Forensic timestamp corruption.** At next boot, Windows event log "boot" events, LKG, file-system creation timestamps, prefetch, and other records carry the RTC-derived system time. A manipulated RTC that is later corrected still leaves an anomaly/time gap; alternatively leave the RTC wrong (battery-backed) to invalidate timelines. W32Time service may mask the change; disable it/offline for best effect.
3. **Invalid date / CMOS checksum → boot denial or firmware default reset.** Write an invalid date (e.g. month `0x13`, day `0x00`) or corrupt CMOS bytes without fixing the checksum; firmware POST reports "CMOS checksum error — defaults loaded" or waits for F1. With correct checksum, firmware accepts arbitrary equipment/memory-size/shutdown-status bytes (0x0F), which can change boot behavior; values are firmware-specific. Corrupting `0x0F` (shutdown status) may also affect resume/soft-reset paths on legacy BIOS.
4. **NMI masking.** Write `0x70 <- 0x80|index` (bit7 = 1) and never clear bit7; the NMI line stays masked, hiding some hardware errors (NMI on memory errors / watchdog NMI); careful: this is persistent until cleared (clearing requires another OUT to 0x70 with bit7=0). On many modern chipsets NMI masking is done via PMC/SMM not just the RTC port; verify with a hardware NMI test.
5. **Extended CMOS (`0x72/0x73`).** Some chipsets map 128 extra NVRAM bytes; BIOSes store boot-fail counters, fast-boot flags, etc. Blind writes can change boot mode or force BIOS recovery on some boards (firmware-specific; needs hardware survey).

**Persistence.** Battery-backed; survives warm reset, power cycles, OS reinstall. Reverted by writing the same registers back; clearing CMOS jumper/battery resets to firmware defaults. CMOS checksum error triggers firmware defaults (may reset boot order, but not UEFI NVRAM variables on modern UEFI).

### 2.4 Combined clock attacks

- **Clock sandwich (TSC + RTC):** rewind RTC (wall clock / forensic chain) and simultaneously jump TSC forward/back; automated timeline correlation (event log wall time vs QPC trace time) becomes inconsistent, and time-of-check code that uses both sources sees contradictory values.
- **Multi-CPU TOCTOU:** CPU0 TSC = t, CPU1 TSC = t+large; a check pinned to one CPU (e.g., anti-cheat/licensing server thread) and a use pinned to another sees an apparent expired or fresh time. This is a local privilege escalation for time-based policies (e.g., "renew within X seconds", "not before" checks).
- **HPET disable + TSC freeze** when Windows is configured with `useplatformclock`: both monotonic clock paths can be stalled; risky (may hang the system or bugcheck); test in a VM first.


---

## 3. Overclocking, voltage and thermal weaponization (MSR 0x150 + power/thermal MSRs)

### 3.1 What the allow-list gives us

The 46-entry allow-list is basically XTU's control surface. For the hardware attacker, the important ones are:
- `0x150` OC mailbox (voltage offsets, and other OC commands);
- `0x1AD-0x1AF` turbo ratio limits, `0x1A2` temperature target/TCC offset, `0x1A0` misc enables, `0x1FC` power control;
- `0x610`/`0x638`/`0x640` package/PP0/PP1 power limits, `0x648-0x64C` config-TDP and turbo activation ratio, `0x199` PERF_CTL, `0x770`/`0x774` HWP enable/request;
- read-only telemetry (`0x198`, `0x19C`, `0x1B1`, `0x606`, `0x611`, `0x614`, `0x639`, `0x641`, `0x690`, `0x6B0`, `0x64F`) useful to measure the effect and to read the original values for restore.

### 3.2 OC mailbox (MSR 0x150): exact encoding of voltage offsets

The driver exposes MSR `0x150` through `0x2424`/`0x2440` without the `0x2430` command filter. Public reverse-engineering of Intel's OC mailbox (e.g. `mikhail-j/intel-msr-voltages`, `kitsunyan/intel-undervolt`, UXTU) gives the voltage-offset format on Haswell+:

```
value = 0x8000000000000000 | (plane << 40) | (0x11 << 32) | (u32)(round(mV * 1.024) << 21)
```

- `plane` in bits 43:40 (byte 5 of the MSR): 0 = CPU Core, 1 = GPU, 2 = CPU Cache, 3 = System Agent/Uncore, 4 = Analog I/O, 5 = (reserved/unknown). This matches the driver filter: for command byte `0x11` it accepts byte5 in 0..5.
- The offset field is bits 31:21 (signed 11-bit field units of 1/1.024 mV); +200 mV → `round(204.8)=205` → `0x19A00000` → full value `0x8000001119A00000`; -175 mV → `round(-179.2)=-179` → `0xE9A00000` → `0x80000011E9A00000`.
- Command byte `0x10` is the read variant (`0x80000<P>10...`); byte `0x11` is write.

| Desired core change | 64-bit MSR 0x150 value |
|---|---|
| -175 mV | `0x80000011E9A00000` |
| -50 mV | `0x80000011F9A00000` |
| +100 mV | `0x800000110CC00000` |
| +200 mV | `0x8000001119A00000` |

**Emulator-proven path for the core -175 mV write:**
`0x2424` input (20 B) = `50010000 ffffffffffffffff 0000a0e911000080` → logs `IocWriteMsr(0x150, 0x80000011E9A00000, cpu0)`. `0x2430` would also accept this valid voltage command (because the `0x2430` filter checks command 0x10/0x11 plane 0..5); the filter bypass matters for other command bytes/planes, and for `0x2440` broadcast.

**`0x2430` OC filter in one paragraph (from `IocOcMailboxRequestIsAllowed`).** It only checks `msr==0x150`; command byte C4 = bits 39:32, C5 = bits 47:40, C6 = bits 55:48. Accepted (C4 with constraints): `0x01` (C5 0..5, C6=0), `0x02` (unconditional), `0x04` (C6=0), `0x05` (C5=0,C6=0), `0x07` (unconditional), `0x10,0x11` (C5 0..5,C6=0), `0x12,0x13` (C5 0..1,C6=0), `0x14,0x15` (C5=0,C6=0), `0x16,0x17` (C6=0), `0x18,0x19` (C5=0,C6=0), `0x1A,0x1B` (unconditional), `0x1C..0x1F` (C6=0). Everything else is rejected. `0x2424`/`0x2440` skip this check entirely.

**Readback.** `0x2420` on MSR `0x150` returns the mailbox value, not necessarily the current effective voltage; the proper read is the `0x10` command via a write + later read, or simply observe throttling/performance. For proving the write reached hardware, use `0x2444` (reads 0x150 via DPC) and check that your value persists; on real hardware pcode may consume the command and clear/alter the mailbox.

**Undervolt Protection / VBS caveats.** Intel Undervolt Protection (UVP) and some BIOS locks reject OS writes to `0x150`; Hyper-V/VBS can trap MSR `0x150`. The driver ignores `WRMSR` faults for the IOCTL status (it only writes 0xC0000001 into `out[0]` for `0x2424`), so always read `out[0]` and read back.

### 3.3 Thermal target and turbo/power controls (all writable via 0x2424/0x2440)

- **`0x1A2` IA32_TEMPERATURE_TARGET.** Bits 23:16 = Tjmax (RO), bits 29:24 = TCC Activation Offset (degrees below Tjmax), R/W on Skylake+ for offsets up to 15 and larger on newer. Write `0x3F000000` = offset 63 → a 100°C part throttles from 37°C (self-induced permanent throttling). Write 0 → normal. This is the same field `intel-undervolt`'s `tjoffset` uses.
- **`0x1A0` IA32_MISC_ENABLE.** Bits (Linux names): bit0 FAST_STRING, bit1 TCC, bit3 TM1, bit13 TM2, bit16 EIST/ENHANCED_SPEEDSTEP, bit18 MWAIT, bit20 SPEEDSTEP_LOCK, bit22 LIMIT_CPUID, bit23 XTPR_DISABLE, bit34 XD_DISABLE, bit38 TURBO_DISABLE; bits 19/37/39 disable prefetchers (perf). Clearing bit18 (MWAIT) while Windows is running makes the next `MWAIT` #UD (Windows uses MWAIT for idle on many parts) → likely bugcheck; setting bit22 hides CPUID leaves above 3 (AVX, VMX, XSAVE, etc. disappear from CPUID); setting bit34 disables NX/DEP; setting bit38 disables turbo; clearing bit16 disables EIST. Bits 3/13/1 are model-specific thermal-monitor enables — clearing them is a route to weakening thermal protection if the CPU honors it (validate on target).
- **`0x1AD`/`0x1AE`/`0x1AF` TURBO_RATIO_LIMIT[1/2].** 8-bit fields are the maximum turbo ratio for 1,2,... active cores. Write `0x2a2a2a2a2a2a2a2a` (42x all-core) to request overclock; write low values to downclock. On locked parts pcode may ignore or clamp; on some CPUs the MSRs are read-only. Read `0xCE` PLATFORM_INFO for the max non-turbo ratio and `0x198` PERF_STATUS to see the current ratio.
- **`0x199` IA32_PERF_CTL.** Writes the target P-state (ratio in bits 15:0; encoding per SDM/family). When HWP is off, Windows' power manager may overwrite this; with HWP on, `0x774` is the relevant request.
- **`0x610`/`0x638`/`0x640` RAPL power limits (PKG/PP0/PP1).** Usual Intel layout: bits 14:0 limit1, bit15 enable1, bit16 clamp1, bits 23:17 window1, bits 46:32 limit2, bit47 enable2, bit48 clamp2, bits 55:49 window2 (units from `0x606` RAPL_POWER_UNIT bits 3:0 power and bits 19:16 time). Examples: all-max with clamp `0x00FFFFFF00FFFFFF`; PL1=PL2=1 with enable+clamp `0x0003800100038001`. Lock bits/firmware may ignore writes. Note: MSR `0x610`/`0x638`/`0x640` are package-level; `0x2440` writes all CPUs; `0x2424` writes only the caller CPU, which is not enough for package-level MSR semantics on some generations.
- **`0x770` PM_ENABLE + `0x774` HWP_REQUEST.** `0x770 = 1` enables Hardware P-States (Speed Shift); clearing it disables HWP. `0x774` fields (from Linux HWP defs): MIN_PERF bits 7:0, MAX_PERF 15:8, DESIRED 23:16, EPP 31:24 (0 performance, 0x80 balance, 0xFF power-save), activity window bits 41:32, package control bit42. Examples: `0x0000000000FFFF00` (max=0xFF, desired=0xFF, EPP=0) to push highest performance; `0x00000000FF010100` (EPP=0xFF, max=desired=1) to pin to the lowest performance. Real parts clamp to HWP_CAPABILITIES (0x771, not allow-listed; read via `0x2444` if needed).
- **`0x1FC` IA32_POWER_CTL**: bit0 C1E, bit19 Energy-Efficient Turbo (Linux `MSR_IA32_POWER_CTL_BIT_EE`); **`0x64B` CONFIG_TDP_CONTROL** (TDP level), **`0x64C` TURBO_ACTIVATION_RATIO**, **`0x1AA` MISC_PWR_MGMT** (model-specific power management), **`0x38D`/`0x38F`** perf counter enables, **`0x30A`/`0x30B`** fixed counters.
- **`0x19C`/`0x1B1` thermal status** and **`0x690`/`0x6B0`/`0x64F` perf limit reasons** have W1C log bits: writing them can clear throttle/thermal log evidence after an attack (verify bit masks per SDM).

### 3.4 Concrete overclocking/voltage/thermal attack recipes

1. **Cheap thermal DoS / fan stress**: broadcast `0x1A0` write setting `TURBO_DISABLE` (bit38) and clearing EIST (bit16) with `0x2440` → CPU pinned to a low frequency; or reverse: set `0x1AD` high + `0x610` max limits + `0x774` max perf + `0x1A2` Tj offset 0 → maximum heat. No permanent change; reboot resets.
2. **Early throttling**: `0x1A2 = 0x3F000000` (Tj offset 63) → CPU throttles at ~37°C; combine with `0x1A0` setting bits for small fan/thermal stress; persists until reset or OS/BIOS rewrite.
3. **Over-volt for stress/damage**: Send core offset `+200 mV` via `0x2424` (or via `0x2440` all CPUs): input (20 B) = `50010000ffffffffffffffff0000a01911000080` (value `0x8000001119A00000`). Then run AVX2/Prime95 burn via user-mode; monitor Tj via 0x2420 0x19C/0x1B1 and limit reasons via 0x690. On laptop VRMs, +200 mV core at all-core turbo can be substantial; +300..+500 mV risks instability/hardware stress. This is the classic `intel-undervolt`/XTU path, now available through the driver's bypassed OC mailbox.
4. **Over-power**: `0x2424`/`0x2440` write `0x610 = 0x00FFFFFF00FFFFFF` (and `0x638`, `0x640` similarly) with clamp bits; pair with max turbo ratios and EPP=0. Combined with Vcore offset, this is the maximum thermal load an attacker can request. If the firmware/EC resets limits periodically, loop the IOCTLs.
5. **Disable thermal protection (model-specific, plausible damage route)**: write `0x1A0` clearing bits 3 (TM1), 13 (TM2), 1 (TCC) (and clearing bit 38 so turbo is allowed) as appropriate. Then drive max power/turbo; if the CPU honors those bits, THERMTRIP still exists but throttling control is weakened. Verify bits via `0x2420` readback on the target; do not try on a machine you care about without monitoring.
6. **Disable CPU features after boot** (§5) as a softer availability/security attack.

### 3.5 Permanence and risk

- All of these MSR writes are **volatile**: CPU reset/power cycle returns to firmware/pcode defaults; OS power-management drivers may overwrite `0x199`, `0x774`, etc. They can still cause immediate instability or physical stress while active.
- **Actual permanent damage is not proven here.** Plausible mechanisms: over-voltage/over-current/thermal stress, especially with thermal monitor bits cleared and power/turbo limits maxed. Voltage offsets are within the range XTU/undervolt tools already use, so damage risk is moderate; use a disposable target or short test.
- `0x2440` writes package-level MSRs on every active CPU; on hybrid (P/E-core) parts some allow-listed MSRs may fault on E-cores and trigger the uninitialized-value bug (§8.1) — check with `0x2444`/`0x2420` first.


---

## 4. SMI/SMM, APIC, IOAPIC and interrupt delivery

### 4.1 SMI via port 0xB2 (single-byte OUT)

- The x86 SMI command port is a byte I/O port (`0xB2` = APM_CNT on Intel PCH; the exact port is in the ACPI FADT `SMI_CMD` field, offset 0x30). `0x2488` with `port=0xB2` writes one byte and returns; hardware raises SMI to all CPUs, the firmware SMM handler runs and returns (unless it chooses to do something else).
- Emulator [3c]: port `0xB2 <- 0x00` produces one OUT event; the driver does not wait for SMM completion (the DPC only handles the OUT instruction; SMM runs asynchronously).
- Uses:
  1. **Trigger firmware SMM code paths** with arbitrary command bytes. The FADT's `ACPI_ENABLE`/`ACPI_DISABLE` bytes (FADT offset 0x34 / 0x35) are valid commands; writing `ACPI_DISABLE` while Windows runs can switch firmware SMI handling back to legacy mode (or be ignored), potentially hanging ACPI; writing unknown commands may exercise firmware command dispatchers, some of which index function tables or read SMM-visible buffers by command value.
  2. **SMM exploitation staging**: `0x201C` arbitrary physical write + `0x248C` can populate memory that an SMM handler parses (SMM communication buffers, CMOS, ACPI NVRAM); then `0xB2` invokes the handler. This is a generic entry into the SMM attack surface (see firmware-smm agent).
  3. **SMI storm / latency DoS**: loop `0x2488` to `0xB2`; every SMI traps all CPUs into SMM. On system-management-heavy laptops this can stall the machine and trigger firmware watchdogs.
- SMI enable/status registers (Intel PCH) are I/O at PMBASE+0x30 (`SMI_EN`, 32-bit) and PMBASE+0x34 (`SMI_STS`); PMBASE is the low 16 bits of FADT `PM1a_EVT_BLK` (typically 0x400, so SMI_EN=0x430). There is no port read, so blind OUT writes to 0x430..0x433 can mask/enable SMI sources; a wrong mask may cause an immediate SMI storm or stop firmware services.
- **QEMU**: SMM must be enabled (`-machine smm=on`; SeaBIOS may not implement a full SMM handler). Writing 0xB2 without SMM is a no-op; validate the QEMU/OVMF SMM handler.

### 4.2 xAPIC MMIO (when xAPIC mode is active)

- First determine the APIC mode: `0x2444` read of MSR `0x1B` (`IA32_APIC_BASE`): bit 11 = APIC enable, bit 10 = x2APIC enable, bit 8 = BSP, bits 12-31 = base (usually 0xFEE00000). The read is per-CPU; run it with CPU mask containing the target CPU or just CPU 0. If bit10=1 (x2APIC), the MMIO page is generally disabled; write access to x2APIC MSRs is not allow-listed, so use HPET FSB route/IOAPIC or skip.
- If xAPIC: `0x201C` can write any 4-byte field in the local APIC page at `0xFEE00000`. Example: map at `0xFEE00300`, write ICR low at offset 0, high at offset 0x10 (or call `0x201C` twice with cached addresses `0xFEE00300` and `0xFEE00310`).
- ICR (offset 0x300) fields: vector bits 7:0; delivery mode 10:8 (0 Fixed, 2 SMI, 4 NMI, 5 INIT, 6 SIPI); destination mode bit11; level 14; trigger 15; destination shorthand 19:18 (0 none, 1 self, 2 all incl, 3 all excl); destination APIC ID in bits 63:56 (high dword bits 31:24). Examples:
  - NMI to self: ICR low = `(4<<8) | (1<<18)` = `0x00040400`, high = 0. On Windows, an unhandled NMI normally bugchecks with `0x80` (NMI_HARDWARE_FAILURE) or runs registered NMI callbacks → deterministic DoS/hardware-error report.
  - SMI broadcast to all excluding self: low = `(2<<8) | (3<<18)` = `0x000C0200`, high=0.
  - INIT all-excl: low = `(5<<8) | (3<<18) | (1<<14) | (1<<15)` = `0x000CC500` (assert: level+trigger); high=0.
  - SIPI to vector V (start page V<<12): low = `(6<<8) | V` (plus shorthand if desired).
- **AP hijack:** write a small 16-bit real-mode/early-boot payload to physical `V<<12` via `0x248C`+`0x201C`; send INIT (all-excl or target AP) then SIPI(V) to that AP. The AP begins executing in real mode (CS=base, IP=0) outside OS control. A payload that builds long-mode page tables and patches a kernel byte is feasible; the OS may later notice a CPU state change. Risk: high (hang/BSOD); test in QEMU.
- **Local APIC timer / LVT**: write LVT timer (0xFEE00320), initial count (0xFEE00380), divide config (0xFEE003E0), LINT0/1, or write TPR (0xFEE00080) = 0xFF to block maskable interrupts on that CPU. Disabling the timer or masking interrupts can stall scheduling or timekeeping (clock interrupts are usually APIC timer / HPET legacy). 
- **HPET FSB route** (see §2.2) can also deliver interrupt messages to the local APIC (message address 0xFEE00000 + data = vector/delivery fields), another injection path that works only if FSB delivery is supported/enabled.

### 4.3 IOAPIC reprogramming (0xFEC00000/0xFEC00010)

- IOREGSEL is at `0xFEC00000` (dword), IOWIN at `0xFEC00010` (dword). `0x201C` writes either: set cached phys `0xFEC00000` and write 4 bytes = register index; set cached `0xFEC00010` and write 4 bytes = value. Emulator [6f] shows both writes in the modeled page.
- Redirection table: IOREGSEL `0x10+2*irq` is the low dword (vector 7:0, delivery mode 10:8, dest mode 11, polarity 13, trigger 15, mask 16); `0x11+2*irq` is the high dword (destination APIC ID 31:24). Example IOREGSEL=0x10, IOWIN=`0x00008020` (vector 0x20, level, unmasked) + IOREGSEL=0x11, IOWIN=0x00000000 (dest CPU 0).
- Uses: mask all entries (`IOREGSEL=0x10, IOWIN=0x00010020` etc.) → devices stop delivering interrupts (NIC/storage timeouts); set delivery mode 4 (NMI) on a toggling IRQ (e.g. timer IRQ0) → periodic NMI, bugcheck 0x80; set mode 2 (SMI) → SMI on next interrupt; route a device IRQ to a wrong vector → ISR executes wrong handler; change destination ID to a nonexistent/non-maskable CPU → interrupts lost. The legacy 8259/PIC is at ports 0x20/0x21 and 0xA0/0xA1 (mask via byte OUT; see 4.4).
- The classic 8259 PIC masks can be written directly: port `0x21` (master IMR) and `0xA1` (slave IMR); writing 0xFF masks all maskable IRQs (if the OS still uses PIC; on Windows x64 APIC mode it's mostly unused, but some legacy devices/edges still).
- **Memory-mapped LAPIC writes via 0x201C must be unmapped after; use size=4 (only write the register), port byte 0x80:** `080000000800...` no — use size=4, port 0x80 → input `04000000 80 00 <4-byte value>` padded to 11 bytes (`size+7`). (Our `write_phys` helper does this.)

### 4.4 Other byte-OUT control ports (from ioport-weaponize, QEMU-proven)

| Port | Value | Effect |
|---|---|---|
| `0xCF9` | `0x06` | ICH Reset Control: SYS_RST + RST_CPU → immediate hard reset (QEMU i440fx ignores 0x02; needs 0x06) |
| `0x64` | `0xFE` | 8042 keyboard controller: pulse CPU reset (classic) |
| `0x92` | `0x01` | Port A: INIT_NOW → INIT# (soft CPU reset) |
| `0xB2` | any | ACPI SMI_CMD / APM_CNT → SMI |
| `0x70`/`0x71` | index/data | CMOS/RTC (see §2.3) |
| PMBASE+0 | 0x20 etc. | PM1_CNT SLP_TYP/SLP_EN: S5 poweroff / S3 suspend. QEMU i440fx default PMBASE=0x600 → PM1a_CNT at 0x604/0x605: write low byte 0x04 then high byte 0x20 (SLP_EN) for S5 poweroff (byte OUT sequence proven by ioport-weaponize) |
| `0x21`/`0xA1` | 0xFF | mask all 8259 PIC IRQs |
| `0x80` | any | POST code (harmless port for the 0x2018/0x201C side-effect) |

**Note on QEMU CF8 byte writes:** the sibling `ioport-weaponize` found QEMU i440fx ignores byte writes to `0xCF8`; dynamic-qemu-runner's live run confirmed CF8 must first be dword-latched (they used PortHelper `outl`), after which byte writes to `0xCFC..` work (QEMU trace showed `byte pci_cfg_write` at VGA 0x10..13 and 0:0.0@0x48). Real Intel PCH typically accepts byte writes to CF8, but a pure-0x2488 (byte-only) path on QEMU i440fx cannot latch CF8; use ECAM via `0x201C` or `0x2458`/`0x2454` for iocbios2-only tests. Live QEMU proof also: `0x2488` writes to CMOS 0x70/0x71 (0x3F/0x38 <- 0x5A via 0x2488 and 0xA5 via 0x2484, read back/restored), APM 0xB2 reaches PIIX4 `apm_io_write`, and 0x604=0/0x605=0x20 powered off QEMU (exit 0).

---

## 5. PCI config, MCHBAR, GPU and device manipulation

### 5.1 Reachable PCI config spaces

1. **Fixed 8-byte reads/writes** via `0x244C`/`0x2458` (table in §1.1): dev 0x0A/0x1E offsets D8/E8, bus from MSR 0x300 byte1; sel0 read of 0:0.0 0x48 (MCHBAR). 0x2458 sel1-4 writes 8 bytes.
   - These are the driver's own OC/thermal knobs; we should first identify what devices 0x0A/0x1E are on the target (read their VID/DID via ECAM/CF8, or use 0x244C at other offsets? 0x244C only fixed offsets; 0x244C sel1 returns offset 0xD8, not VID). Use ECAM/CF8 for VID/DID.
2. **Bytewise config writes over CF8/CFC using `0x2488`**: For any bus b, dev d (0..31), fn f (0..7), offset o (0..255):
   `addr = 0x80000000 | (b<<16) | (d<<11) | (f<<8) | (o & 0xFC)`; OUT its four bytes to `0xCF8,0xCF9,0xCFA,0xCFB`; then OUT the config data byte to `0xCFC + (o&3)`.
   Example for dev 0x1F fn0 offset 0xDC with data 0x01: addr = `0x8000F8DC` → OUT (0xCF8,0xDC),(0xCF9,0xF8),(0xCFA,0x00),(0xCFB,0x80), then (0xCFC,0x01). Each OUT is one `0x2488` IOCTL. Only offsets 0..0xFF accessible via CF8; extended config (>=0x100) needs ECAM. QEMU i440fx requires CF8 to be latched by a dword write first; CFC byte writes then work (live trace).
3. **ECAM via physical R/W (`0x2018`/`0x201C`)**: Parse ACPI MCFG (see §6) to get each segment's base (often 0xE0000000 or 0xD0000000, or QEMU q35 0xB0000000). Config address = `base + (bus<<20) + (dev<<15) + (fn<<12) + offset`. Use `0x248C` + `0x201C` to write dwords (size 4, port 0x80, padded to size+7=11 bytes), and `0x248C` + `0x2018` to read up to 0xC00 bytes from the same base. This reaches the full 4KB config space including PCIe extended capabilities, PMCSR, AER, SR-IOV, etc.
4. **MCHBAR redirect**: Write the 64-bit host-bridge MCHBAR at 0:0.0 config offset 0x48 (via ECAM; via CF8/CFC four byte-OUTs set the config address 0x48 and four byte-OUTs to 0xCFC..0xCFF write the dword; the high 32 bits are zero on client) to an arbitrary 32K-aligned physical base. Then `0x2450`/`0x2454` (auto-reads this register) read/write at `base + {0x5948, 0x5E04, ...}` **up to ~0x1000 bytes**.
   **Live q35 proof (pci-dma final)**: ECAM write `0xB0000048=0x10000001` → `0x244C(0)` reads `0x10000001` → `0x2450` reads RAM at `0x10005918`; `0x2454` sel3 wrote `0x10005990` and read back; ECAM read `0xB0050000 = 0x100e8086` (e1000 at dev 0x0A); `0x2458` sel1 wrote e1000 dev0x0A cfg 0xD8, read back exact via `0x244C` sel1.
   **Live sweep (physical-read-primitive, qemu_i440fx_prtest4.txt)**: `0x2450` sel0 at PA 0x5948 with len 0x1000..0x180000 all OK (ret=len); 0x200000,0x400000,0x800000,0x1000000 failed err31; `0x2460` at 0xFED00000 len 0x1000..0x1000000 (16 MB) all OK. This confirms no 0x1000/alignment cap — 64 KB (≤0x40 pages) is the reliable fast path, larger lengths vary with PTE availability/holes.
   **Recipe from physical-read-primitive**: choose programmable MCHBAR base `(PA - 0x5918) & ~0x7FFF`, **selector 2** (offset 0x5918; any read selector works if both use the same offset), and `size = (PA - base) + len ≤ 64 KiB`; `0x2454` has the same limits plus its selector bug. That covers every PA ≥ 0x5918 with a ≤~54 KiB mapping.
   **Length cap reconciled (architecture-chains ntoskrnl 19041.1 disasm)**: there is **no hard 0x1000 cap and no page-alignment requirement** for 0x2450/0x2454. `MmMapIoSpaceEx` (RVA 0x2E8D68) computes `nPages=ceil(((PA&0xFFF)+len+0xFFF)>>12)` and `VA=page_base+(PA&0xFFF)`; `MiReserveSystemPtes` (0x27B644) has a fast path for nPages ≤ 0x40 (64 pages = 256 KiB); 0x41..0x1FF uses a slow bitmap search that can fail under WinPE fragmentation; ≥0x200 another path. The live 1 MB (`0x2450`) read failed with 0xC0000001 because it needed 257 pages on the slow path, not because of alignment. **Practical rule: use ≤64 KiB chunks**; a 64 KiB chunk from a 32 KiB-aligned base + selector offset spans every PA residue mod 0x8000 (offsets within 32 KiB + 64 KiB chunk), so there is no 16% residue limit. The live sweep above (0x2450 len up to 0x180000) confirms that larger sizes can also succeed depending on PTE availability. (Emulator result [5c] with 0x2000 bytes is within this range.) `0x2018`/`0x201C` still cover any 32-bit PA for up to 0xC00 bytes per call. Sibling phys-write-weaponize's emulator chain (0x2450/54 arbitrary read/write) holds with ≤64 KiB chunks; even with MCHBAR decode disabled (base bit0=0) the driver's arithmetic still uses the qword, so reads reach DRAM at base+offset up to 512 GB (mask 0x7FFFFF8000). This turns the 12 fixed MCHBAR offsets into a general physical R/W primitive: read (0x2450, all selectors) is unlimited length; write (0x2454, selectors 3,4,5,9,10,11) is unlimited length. Example: target T; choose a working write offset O (e.g. 0x5990); choose base = (T - O) & ~0x7FFF; set length = (T - O - base) + n; the map begins at base+O ≤ T and copies n bytes at the target. (Base must satisfy the mask 0x7FFFFF8000: 32K-aligned, < 512 GB; fine for RAM/MMIO.)
   Note: to write 0:0.0 0x48 via CF8/CFC byte OUT, real Intel PCH supports byte writes; if not, use ECAM. The record shows QEMU i440fx ignores CF8 byte writes; use q35 + ECAM.

### 5.2 Device/GPU attack recipes

- **Kill the iGPU**: write command register (0:02.0 offset 0x04) = 0 (clear I/O, memory, bus master). The display stops decoding; WDDM loses the primary GPU → black screen / driver reset (on laptops with dGPU only may continue on external output). Restore later.
- **Hang storage / cause data loss**: clear bus master (command bit2) or memory decode on the NVMe/SATA controller (find via ECAM scan: class 0x01; on Intel PCH SATA is usually 0:17.0 or 0:1F.2/1F.5 depending generation; NVMe is on a root port). In-flight I/O completes/fails, disk queue stops → filesystem delays/hangs. Memory-decode off is harsher.
- **D3hot**: find PM capability (capability list at 0x34; PM cap ID=1); write PMCSR (cap+4) bits 1:0 = 3 → device enters D3hot (no bus access; power gated). Device-specific; OS may try to reenable.
- **PCIe link disable / speed**: PCIe capability at cap+0x10 Link Control bit4 (disable link) → link down; bit5 retrain; root port slot control power controller. Usually requires platform reset or surprise-removal handling to recover.
- **BAR collisions / DMA redirection**: reprogram a device BAR (e.g. NIC BAR0) to overlap a target physical address (kernel text/`_EPROCESS`), enable bus master; use the device's DMA to write. Combined with physical writes to descriptor rings this is an independent arbitrary-physical-write route. The fixed `0x2458` targets can also be abused as 8-byte writes to the driver's PCH knobs; their semantics are unknown, so read/restore first.
- **MCHBAR live register corruption**: writing random/large blocks at MCHBAR offsets 0x59xx/0x5Exx (or across them in ≤64 KiB chunks) alters memory-controller power/thermal/IMC registers. Side effects range from throttling to memory errors/hangs; use only with known register definitions, and restore.
- **Disable USB xHCI / audio / SMBus**: generic availability/stealth (no keyboard/mouse on USB if xHCI disabled → login DoS); SMBus disable affects TCO watchdog (if the TCO is disabled/armed via SMBus). The 0x2458 fixed target writes may hit PCH thermal/OC — don't do blind 8-byte writes without recording originals via 0x244C.
- **QEMU example (q35)**: ECAM at 0xB0000000; writing `0x201C` at `0xB0001004` (bus 0, dev 2, fn 0, offset 0x04 = `base + 2<<15 + 4`) with 4 bytes 0 disables the QEMU std VGA command register; `info pci` in the monitor should show command=0. For q35, MCHBAR is at `0xFED10000` (check `0:0.0@0x48` with 0x244C sel0); `0x2450` read of sel 3 reads `0xFED15990`.


---

## 6. ACPI discovery, BIOS/SPI flash, UEFI NVRAM and ME

### 6.1 Reading ACPI tables with the physical-read primitive

The driver gives a clean physical read (`0x248C` + `0x2018`, up to 0xC00 bytes per call when the cached address is set) so a local exploit can parse firmware tables itself without relying on any OS API:

1. **RSDP**: scan physical `0xE0000..0xFFFFF` on 16-byte boundaries for the 8-byte signature `RSD PTR ` (with valid checksum over 20 bytes). Layout: revision at `0x0F`; RSDT address at `0x10` (u32); length at `0x14`; XSDT address at `0x18` (u64, if revision ≥ 2). (The RSDP is at most 36 bytes; use 0x2018 with size 0x24+.)
2. **RSDT/XSDT**: read the 36-byte header at the RSDT/XSDT address: signature `RSDT` or `XSDT`, length at +4, checksum at +9; entries start at +36 (u32 physical pointers in RSDT, u64 in XSDT). For each entry read first 4 bytes to get the ACPI table signature (`FACP`, `MCFG`, `HPET`, `WDAT`, ...).
3. Useful tables and fields:
   - **FADT (`FACP`)**: `SMI_CMD` port at +0x30 (u32), `ACPI_ENABLE` at +0x34 (u8), `ACPI_DISABLE` at +0x35 (u8), `PM1a_CNT_BLK` at +0x40 (u32, usually 0x400/0x600), `PM_TMR_BLK` at +0x4C (u32), `RESET_REG` GAS at +0x70 (address at +0x74) and `RESET_VALUE` at +0x7C. Use these to write the SMI port, PM1_CNT for S5, or reset via the platform's declared reset register (rather than hard-coded 0xCF9) — precise, platform-portable.
   - **MCFG**: ECAM base at offset 0x2C (u64) of the first allocation entry; segment group u16 at 0x34, bus range at 0x36/0x37, then repeated 16-byte entries. Gives the PCI-config MMIO base for `0x2018`/`0x201C` (§5.1).
   - **HPET**: HPET base GAS (offset 0x28 after the 4-byte event timer block ID) → confirms the HPET base (typically 0xFED00000).
   - **WDAT**: watchdog action table; gives the watchdog register GAS/instruction entries (SystemIO or SystemMemory). Parse and program via `0x2488` or `0x201C` (see §6.4).
4. To change the cached address, call `0x248C` each time (only 4-byte input). For reads crossing a 0xC00 boundary, read in chunks. Note: 0x2018 has a `size+6` OOB read quirk and side-effect OUT; set Request[4]=0x80, Request[5]=0 for safety.

### 6.2 BIOS/SPI flash modification (persistent)

The standard Intel PCH path is:

1. **Enable BIOS writes** by setting `BIOS_CNTL.BIOSWE` (bit0) in the LPC/eSPI controller `0:1F.0` config offset `0xDC` (use ECAM via `0x201C`, or CF8/CFC byte OUTs on real PCH). If `BIOS_CNTL.BLE` (bit1) is 1, changing BIOSWE triggers an SMI and firmware may clear BIOSWE; either clear BLE first (if writable) or perform flash writes promptly, and reread BIOS_CNTL to confirm. Protected-range (`PR0-PR5`) and `FLOCKDN` bits in the SPI controller may block writes (silently); check BIOS_CNTL/SPIBAR first.
2. **Write the BIOS region**. Two practical routes:
   - **Memory-mapped BIOS alias** at top of the 4-GB range: `base = 0x100000000 - BIOS_SIZE` (e.g. 0xFF000000 for 16 MB, 0xFF800000 for 8 MB). Probe with `0x2018` reads (look for non-0xFF code/reset vector bytes) to discover the active size. With BIOSWE=1, CPU writes to that range are forwarded to the SPI flash (write cycles; obey flash semantics). Use `0x248C`+`0x201C` with the target physical address and data. This programs the BIOS region (not the descriptor/ME regions).
   - **SPI controller MMIO**: PCH SPI controller at `0:1F.5`; SPIBAR = BAR in config offset 0x10 (memory). Its registers (HSFSTS/HSFC-ish at SPIBAR+0x04/0x06, FADDR at +0x08, FDATA at +0x10 in Sunrise Point/100-series) issue arbitrary flash cycles (read ID, read/write status, program, erase) and can reach descriptor/ME regions if the descriptor permits. Exact register offsets vary by PCH generation — verify against the target's PCH EDS. Use `0x201C` to write SPIBAR registers (remember each call writes one contiguous block from the cached address; to change a register at SPIBAR+X, set cached to SPIBAR+X and use size 4).
3. **What to change for effect**:
   - A byte in the reset vector/early firmware to run code before the OS → bootkit/measured-boot mismatch; **brick** if you corrupt the boot block unless the board has a recovery/dual-BIOS;
   - the **UEFI variable store in the BIOS region**: modify Secure Boot variables (`PK`, `KEK`, `db`, `dbx`), `BootOrder`, `BootNext`, Windows Boot Manager entries; force a boot to an attacker OS or break Secure Boot; modifications need valid variable headers/checksums (or use firmware's `SetVariable` via SMM);
   - firmware setup/boot config bytes (fast-boot, boot failure counters) in NVRAM;
   - the **ME region** in the SPI descriptor: flashing ME firmware requires SPI cycles and typically ME has protections; a corrupted ME region can cause boot hangs or a swap of ME configuration; verify with a full flash dump first. The ME HECI device is PCI 0:16.0 (can be reset/disabled via config).
4. Once BIOSWE is set, restore BIOS_CNTL/BLE afterwards; a reboot clears BIOSWE but not the flash contents.
5. **Persistence/recovery:** flash content persists across resets and OS reinstall. Recover by re-flashing from a known image (BIOS setup flash utility, hardware programmer, dual-BIOS switch, Intel Flash Descriptor region re-program) — if Boot Guard / verified boot enforces the original hash, modified firmware may fail to boot or enter recovery. Keep a backup of the original flash before experimenting.

### 6.3 UEFI NVRAM and CMOS distinction

- **CMOS/RTC** (0x70/0x71) is the battery-backed legacy block (time + ~100 bytes config). It is not the UEFI variable store on modern systems; firmware may use some CMOS bytes for boot mode flags/event log; `0x0F` shutdown status and extended CMOS can alter firmware boot behavior.
- **UEFI variables** live in the SPI BIOS region (NVRAM FV/variable store) or SMM-protected areas. Direct flash editing is the hardware route; alternatively SMM variable services can be invoked via SMI (port 0xB2) if the firmware exposes ACPI variable commands (SMM communication). A `SetVariable`-style attack needs the SMM variable buffer in physical memory (writeable via `0x201C`) and the right SMI command value; expect firmware-specific complexity.
- **Windows-side BCD** is not in NVRAM (it is a file on the EFI System Partition), but boot entries (`BootOrder`, `Boot####`) are; byovd-persistence notes that patching `SeSinglePrivilegeCheck` also globally affects UEFI-variable syscalls (`NtSetSystemEnvironmentValueEx`, etc.), but the hardware route is flash.

### 6.4 Watchdog arming (TCO and ACPI WDAT)

- **PCH TCO watchdog (iTCO, Linux `iTCO_wdt.c`):**
  - TCOBASE comes from the SMBus controller (PCI `0:1F.4` offset 0x50 bits 15:6) or from the ACPI WDAT table; default commonly `0x400`. The TCO I/O registers (use `0x2488` byte OUT x2 for 16-bit registers):
    - `TCO_RLD = TCOBASE+0x00` (write 0x01 to reload/restart);
    - `TCOv2_TMR = TCOBASE+0x12` (TCOv2 timer initial value; the timing unit is ~0.6 s for TCOv2; Linux `iTCO_wdt_set_timeout` uses `seconds * 2` ticks, so 6 s ≈ value 20; verify on the target PCH);
    - `TCO1_CNT = TCOBASE+0x08`: bit 11 = TCO timer halt (1=disabled/stopped; clear to count), bit 0 in some TCO versions is a no-reboot flag; `NO_REBOOT` is a GCS/PMC bit (TCO v2 GCS bit5; via `0x201C` to RCBA+0x3410 if RCBA known, or PMC config); clearing it allows the watchdog to reset the system.
  - Attack: set timer value, clear TCO1_CNT bit11 (enable counting), leave TCO_RLD unreloaded → the PCH resets the machine after the timeout. A malicious agent can also repeatedly reload TCO_RLD to keep a watchdog alive (or stop reloading to cause a delayed reset). If firmware locks the TCO (`TCO_LOCK`/SMI lock), writes may be ignored. See ``iTCO_wdt.c` for exact bit positions on each generation.
- **ACPI WDAT**: if the platform uses Intel's `INT3F0D` watchdog (the ICCWDT driver in this same XTU package is for it), the ACPI WDAT table describes the register instruction sequence. Use `0x2018` to read the WDAT table from the RSDP/RSDT, parse the action entries, and issue the writes via `0x2488` (SystemIO) or `0x201C` (SystemMemory). A standard WDAT "reset" action is an I/O write to the watchdog's reset/control register; after programming the timeout and not refreshing, the firmware/hardware resets or raises an NMI. This route is portable across ACPI WDAT systems.
- **ICC WDT device**: `ACPI\INT3F0D` (iccwdt.sys in this package) is the ACPI-enumerated watchdog; its own IOCTLs are SYSTEM-only, but the underlying registers are reachable directly via the ACPI WDAT GAS if you parse it. Good cross-check: the package includes `iccwdt.sys` and INF.
- **Danger**: do not arm a watchdog you cannot disarm; if the handler resets, config is gone.

### 6.5 (Optional) ME / display / other PCH isms

- Intel ME HECI at 0:16.0; ME has its own version/registers, accessible by config writes (e.g., disable the ME via HECI or corrupt its PCI config). ME region modification via SPI is the persistence route; not validated here.
- The PCH SMBus (0:1F.4) and TCO clock; disabling SMBus command register could affect the TCO; be careful.
- GPU: see §5.2. The `0x2458` targets 0x0A/0x1E may be GPU/power/thermal-related; always snapshot via 0x244C first.


---

## 7. CPU feature disablement and MCE observation/injection

### 7.1 IA32_MISC_ENABLE (0x1A0) bit-level control

All of these are allow-listed. Use `0x2424` for one CPU or `0x2440` for all CPUs with:
`u32 msr=0x1A0; u64 cpu_mask; u64 and_mask; u64 or_value`.
`0x2440` performs `value = or_value | (old & ~and_mask)`.

| Feature | Bit | Action | Effect |
|---|---|---|---|
| FAST_STRING | 0 | clear | slower `rep movs/stos` (perf only) |
| TCC / Thermal Control Circuit | 1 | clear | may disable TCC throttling (model-specific) |
| TM1 | 3 | clear | disables Thermal Monitor 1 (model-specific) |
| TM2 | 13 | clear | disables Thermal Monitor 2 (model-specific) |
| EIST / Enhanced SpeedStep | 16 | clear | disables EIST/SpeedStep; CPU may stay at a P-state |
| MONITOR/MWAIT | 18 | clear | MONITOR/MWAIT #UDs while CPUID still advertises them → Windows idle can bugcheck |
| SPEEDSTEP_LOCK | 20 | set | locks speedstep configuration (until reset) |
| LIMIT_CPUID | 22 | set | CPUID max basic leaf becomes 3; hides AVX/VMX/XSAVE/etc. from CPUID |
| XTPR_DISABLE | 23 | set | disables xTPR messages |
| XD_DISABLE | 34 | set | disables NX/XD (CPUID.80000001 EDX bit20); security degradation |
| TURBO_DISABLE | 38 | set | disables turbo boost; performance drop |
| Adjacent/DCU/IP prefetch disable | 19,37,39 | set | performance tuning / degradation |

Exact `0x2440` inputs (28 bytes; `msr=0x1A0`, CPU mask all ones):
- Clear MWAIT: `a0010000ffffffffffffffff00000400000000000000000000000000` (and_mask = 1<<18).
- Set LIMIT_CPUID: `a0010000ffffffffffffffff00000000000000000000400000000000` (or_value = 1<<22).
- Set XD_DISABLE: `a0010000ffffffffffffffff00000000000000000000000004000000` (or_value = 1<<34).
- Set TURBO_DISABLE: `a0010000ffffffffffffffff00000000000000000000000040000000` (or_value = 1<<38).
- Clear EIST: `a0010000ffffffffffffffff00000100000000000000000000000000` (and_mask = 1<<16).
- Clear TM1+TM2: `a0010000ffffffffffffffff08200000000000000000000000000000` (and_mask = (1<<3)|(1<<13)).

Read back with `0x2420` (per current CPU) or `0x2444` (all CPUs) to confirm the bit changed; some CPUs make some bits read-only (e.g. TM bits/XD may be locked by BIOS). Any CPU on which `0x1A0` or another allow-listed MSR faults will trigger the `0x2440` uninitialized-value bug (§8.1); do a read test with `0x2444` first.

**Feature-disable attacks:**
- **MWAIT #UD panic**: clear bit18 while Windows is idle → the next `MWAIT` in the idle loop faults; CPUID still shows MWAIT, so the OS tries it. Likely a BSOD (availability) on Skylake..Comet Lake. Test in VM/hardware.
- **CPUID spoofing**: set bit22 → user-mode/anti-cheat/benchmarker CPUID queries degrade (max leaf 3); can bypass hardware-ID or feature gating, or cause software to take legacy code paths.
- **DEP/NX off**: set bit34 → NX enforcement disappears (security weakening; useful before a data-only exploit).
- **Turbo/EIST off**: performance/availability; may reduce heat and mask other activity.
- **Thermal monitoring**: clearing bits 1/3/13 together with high turbo/power limits is the plausible "software-induced thermal damage" setup (§3.4).

### 7.2 MCE observation: 0x2444 is an unrestricted RDMSR oracle

`0x2444` ignores the allow-list verdict and reads four attacker-chosen MSR indices on every CPU in the mask (DPC context). To survey machine-check hardware:
- Read `0x179` IA32_MCG_CAP: bits 7:0 = number of MCA banks; bit 8 MCG_CTL_P; bit 10 MCG_EXT_P etc.
- Read `0x17A` IA32_MCG_STATUS (MCIP bit0, RIPV, EIPV, etc.), `0x17F` IA32_MCG_CTL.
- For bank i (0..banks-1): `0x400+4*i` MCi_CTL, `0x401+4*i` MCi_STATUS, `0x402+4*i` MCi_ADDR, `0x403+4*i` MCi_MISC. Use 4 indices per call; slot outputs at `0x18+8*(cpu + 64*slot)`.
- Also `0x1B` IA32_APIC_BASE, `0xC0000082` LSTAR, `0x8B` microcode signature, etc.

`0x2444` **cannot write** MCi registers. Reading gives a full picture of bank count/status before/after a fault, and can leak prior MCE status (forensic data).

### 7.3 MCE injection: what the allow-list does and does not permit

The allow-list contains no `MCi_CTL/STATUS/ADDR/MISC` (`0x400+`) and no `IA32_MCG_CTL` (`0x17F`). So the direct "WRMSR MCi_STATUS" MCE injection style (used by Linux `mce-inject`/APEI EINJ via `/dev/mcelog` or firmware) is unavailable through `0x2424`/`0x2440`. Practical indirect routes:

1. **NMI injection (cheap, deterministic)**: If xAPIC is active, write the Local APIC ICR at `0xFEE00300` via `0x201C` with delivery mode 4 (NMI) to the target/self CPU. Windows' default NMI handler normally bugchecks `0x80` (NMI_HARDWARE_FAILURE) unless a driver registered an NMI callback; this is a "hardware error-like" forced shutdown and populates WHEA/event logs. Works through the same xAPIC path described in §4.2. (If x2APIC is enabled and MSR ICR 0x830 cannot be written, use the IOAPIC redirection entry with delivery mode NMI on a toggling IRQ, §4.3.)
2. **Real machine check via memory-controller/power tampering**: use `0x2450`/`0x2454` to corrupt MCHBAR memory-controller registers (or `0x201C` to write PCI config/MCHBAR). Invalid timings/frequency may generate an uncorrectable memory error → MCE/WHEA; client platforms may lack ECC and simply hang/crash. The MCHBAR register semantics are platform-specific; dump originals with `0x2450` first. (Speculative; test with hardware.)
3. **PCIe error injection**: ECAM writes can set AER error-reporting/control bits and link-disable/surprise-down a device; AER errors raise WHEA events (and may be reported as machine checks on some platforms). Deterministic device-level "error injection" but not guaranteed to be an MCE.
4. **Thermal event**: set `IA32_TEMPERATURE_TARGET` TCC offset to force PROCHOT/TCC activation; the Local Thermal LVT (0xFEE00330) can deliver a thermal interrupt; this is a thermal event, not a machine check, but can be used as a hardware-error/LVT injection path.
5. **SMM-mediated**: some firmware SMM handlers update MCA banks or emulate error records on SMI commands; invoke with `0xB2` after staging variables via physical writes. Firmware-specific; not verified.
6. **SMM/APEI**: if the platform exposes APEI EINJ via ACPI (EINJ table with error injection instructions), the physical-write/port-write primitives can busy-set EINJ registers — but that is an ACPI/OS path, not the driver's MSR list.

**Bottom line:** treat MCE "injection" as (a) NMI via APIC/IOAPIC (reliable) or (b) real hardware error by MCHBAR/PCIe tampering (platform-dependent); the MSR allow-list gives a rich MCE *read* oracle through `0x2444` but no direct MCi write.


---

## 8. New bugs / observations from this work

### 8.1 NEW BUG — `0x2440` DPC writes an uninitialized kernel-stack qword to the MSR when RDMSR faults

**Root cause.** `IocApplyMsrUpdateDpc` (`0x140003190`, called per CPU by `IocBroadcastMsrUpdate` for `0x89FF2440`):

```
ULONG64 Value;                    // uninitialized stack local
if (and_mask == 0xFFFFFFFFFFFFFFFF)
    v6 = or_value;
else if (IocReadMsr(msr, &Value) < 0)
    v6 = Value;                   // <-- Value is uninitialized on RDMSR fault
else
    v6 = or_value | (Value & ~and_mask);
IocWriteMsr(msr, v6);
```

`IocReadMsr` only writes `*Value` inside its `__try` block after a successful RDMSR; if RDMSR #GPs, it returns `0xC0000001` without writing `Value`. Unlike `IocUpdateMsrBits` (0x2424), this path does not zero the local. The DPC ignores the `IocWriteMsr` return too.

**Trigger.** Any allow-listed MSR that faults on RDMSR on at least one selected CPU, with `and_mask != 0xFFFFFFFFFFFFFFFF`. Candidate real-world cases: per-core MSR availability differences (e.g. HWP MSRs 0x770/0x774 on CPUs without HWP; turbo/limit MSRs on cores where they are not implemented; hybrid P/E-core parts where XTU-era MSRs exist only on P-cores; virtualized/emulated MSR behavior).

**Proof (Unicorn, test [2]).** Input 28 bytes (msr 0x1AD, cpu_mask 1, and_mask 0, or_value 0x2a) = `ad010000 0100000000000000 0000000000000000 2a00000000000000`; RDMSR hook returns failure for 0x1AD; stack prefilled with 0xCC:
```
0x2440 faulting RDMSR: status=0x0 info=0x4
IocReadMsr logs: [('IocReadMsr', 429, ..., None, 3221225473, 0)]
IocWriteMsr logs: [('IocWriteMsr', 429, 14757395258967641292, None, 0)]
14757395258967641292 == 0xCCCCCCCCCCCCCCEE  (or_value 0x2a | 0xCCCCCCCCCCCCCCCC)
```
Control: 0x2424 with the same faulting MSR writes only `or_value` (0x2a), because `IocUpdateMsrBits` initializes `v8=0`.

**Impact.** An attacker can plant a chosen stale stack pattern (by controlling prior kernel stack use) and have the driver write that qword to a CPU MSR without initializing it; or simply get unpredictable hardware configuration (crash/instability). Because this is a DPC, it happens at DISPATCH_LEVEL on each target CPU. It is a reliability hazard even for non-malicious use.

**Wire format.** `0x89FF2440`: `u32 msr@0; u64 cpu_mask@4; u64 and_mask@0xC; u64 or_value@0x14`, InLen=28, OutLen=4. `and_mask=0` (all bits clear) forces the vulnerable path; `or_value` does not matter for the garbage bits.

### 8.2 NEW BUG — `0x2454` selector control-flow error (half the selectors return 0xC0000022)

**Evidence (emulator [5b2], and independently confirmed by `verifier` and `pci-dma`):**
```
sel= 0 0xC0000022 no map   sel= 6 0xC0000022 no map
sel= 1 0xC0000022 no map   sel= 7 0xC0000022 no map
sel= 2 0xC0000022 no map   sel= 8 0xC0000022 no map
sel= 3 0x00000000 pa=0xfed15990   sel= 9 0x00000000 pa=0xfed15994
sel= 4 0x00000000 pa=0xfed159a4   sel=10 0x00000000 pa=0xfed15da4
sel= 5 0x00000000 pa=0xfed159a0   sel=11 0x00000000 pa=0xfed15da0
```
`0x2450` reads all 12 selectors successfully (same emulator run). The C shows `v33` assignments for the failing cases fall through to `LABEL_154` (error) instead of reaching `LABEL_150` (the `IocWritePhysicalRange` path); only selectors that assign `v32` and `goto LABEL_150` write.

**Impact on exploitation:** for MCHBAR writes via 0x2454 use selector 3,4,5,9,10,11 only. Use ≤64 KiB chunks (MmMapIoSpaceEx fast path); one call then spans the whole 0x59xx/0x5Exx area. Also an easy oracle: 0xC0000022 vs success indicates the bug present in this driver build.

### 8.3 NEW — `0x2464` HPET write allow-list bypass via unbounded length

The handler checks only that the base selector is one of the four (`0xFED0n010`) and that InLen ≥ len+8; there is no limit on `len` and no check that the range stays inside the 8-byte general-config register. `IocWriteMappedPhysical` maps exactly `len` bytes with `MmMapIoSpace(MmCached)` and `memcpy_s` copies them. Therefore a single `0x2464` with selector 0xFED00010 and len 0x108 writes:
- offset 0x00 (`FED00010`) General Configuration
- offset 0xE0 (`FED000F0`) Main Counter
- offset 0xF0 (`FED00100`) Timer 0 Config
- offset 0xF8 (`FED00108`) Timer 0 Comparator
- offset 0x100 (`FED00110`) Timer 0 FSB Route

Emulator [6g] shows the resulting physical values after a single call: `0xFED00010=0100000000000000`, `0xFED000F0=bebafeca00000000`, `0xFED00100=4400000000000000`, `0xFED00108=0001000000000000`, `0xFED00110=0000e0fe00000000`.

With a larger len from a base (e.g. 0xFED01010 or 0xFED00010) the write continues over adjacent physical memory; the sibling hpet-oc-mailbox reported (emulator) a 0x101000-byte payload reaching the LAPIC page at 0xFEE00000. Caveat from the live pci-dma q35 run and architecture-chains disasm: MmMapIoSpaceEx's fast PTE path handles ≤64 pages (≤256 KiB) and can fail in 0x41..0x1FF-page slow paths under fragmentation (1 MB failed 0xC0000001); 0x2464 length 0x108 is proven safe, and the 0x101000-byte payload claim is emulator-only. The intended "four config registers only" write allow-list is not a security boundary.

### 8.4 Observation — `0x2018`/`0x201C` always emit an extra OUT byte

Both physical transfer functions schedule a DPC (`IocWritePortForPhysicalReadDpc` / `IocWritePortForPhysicalWriteDpc`) that executes `out al, dx` with:
- port = `Request[4]` (u8, so 0..255 only)
- value = `Request[5]` (u8)
Emulator [6c]: the `0x201C` HPET main-counter write produced `OUT side-effect events: [(128, 0, 1)]` (port 0x80, value 0). This is not documented in the report's request layout and must be accounted for when using 0x2018/0x201C as pure physical-memory primitives (always set Request[4]=0x80/Request[5]=0; otherwise a physical write can accidentally reset the system via 0xCF9, etc.). Conversely, 0x201C is also a 1-byte OUT to ports 0..255, with the data also coming from the buffer — useful as a combined memory-write+port-write but a hidden side effect otherwise.

### 8.5 Negative result — 32-bit length wrap in 0x2454/0x2464 was not reached

A promising hypothesis: `len=0xFFFFFFFF` with InLen=9 would wrap the pre-check to a small value. Emulator test [7] returns `0xC0000023` for both; the driver's precheck uses the un-wrapped 64-bit size (`v66`/`v21` ~0x100000007), so a 4-GB InLen would be required. Recorded for completeness; not exploitable in practice.

### 8.6 Related findings from siblings (not independently re-proven here)

- `verifier`: 0x244C ignores HalGetBusData failure → IOCTL status 0 + stale 8-byte buffer; 0x2454/0x2464 leak the first pool allocation when the second allocation fails (returns `0xE`, which is NT_SUCCESS); 0x244C read failure etc.
- `pci-dma`: 0x2454 second-allocation failure returns 0xE and leaks first allocation; 0x2454 half-broken selectors confirmed; e1000 (dev 0x0A in QEMU) DMA test.
- `verifier`: 0x89FF2004 returns 0x06050104, while the file version resource says 6.5.4.1 (version mismatch).
- `race-unknown1b8`: a concurrent 0x2460 HPET read with oversized size overflows the adjacent live 0x2464 pool block; racing it against 0x2464's post-check re-read of the length/physical address bypasses the 4-entry HPET write allowlist (arbitrary physical write). Also 0x248C sets Unknown1B8[0]=1 before the address, so a racing reader can see flag=1/addr=0 and map physical 0. Worth combining with the 0x2464 0x108 length bypass above.


---

## 9. What is dynamically proven vs statically reasoned

### 9.1 Proven dynamically in this work (Unicorn executes the real `IocDispatchDeviceControl`)

| Claim | Evidence |
|---|---|
| Exact `0x2424`/`0x2430`/`0x2440`/`0x2444` request offsets and MSR write semantics | tests [1a]-[1h] in `emulator_hw_effects.txt` |
| MSR allow-list enforcement: 0x10/0x1A0/0x1AD/0x150 accepted, 0x179 rejected (`0xC0000022`) | [1b],[1d],[1f] |
| `0x2430` accepts valid OC voltage command; rejects command byte 0x30; `0x2424` bypasses the filter | [1e],[1f] |
| `0x2440` CPU mask 0b0101 targets CPUs 0 and 2 only; per-CPU RDMSR/WRMSR in DPC context | [1g] |
| `0x2444` output offsets: bitmask at +0x10, slot0 at +0x18, stride 0x200; reads arbitrary MSRs (0xC0000082, 0x179, 0x1B) | [1h] |
| `0x2440` uninitialized stack value written on faulting RDMSR (new bug §8.1) | [2] |
| Both `0x2484` and `0x2488` execute exactly one OUT; exact port/value byte positions; no IN | [3], [3a]-[3c] |
| RTC CMOS sequence 0x70/0x71 and PCI config address byte sequence 0xCF8..0xCFC | [3a],[3b] |
| Reset/SMI/PIC ports accepted as single-byte OUT | [3c] |
| `0x244C` selector→bus/dev/fn/offset; read failure ignored; `0x2458` sel1-4 8-byte writes, sel0 error | [4a],[4b] |
| MCHBAR base masking, 12 offsets, long length (emulator; live q35 capped ~0x1000), 0x2454 selector bug, 0x2454 write | [5a],[5b],[5b2],[5c] |
| `0x2460` selectors/readback; `0x248C` cached-address fields; `0x201C` HPET main-counter write and side-effect OUT; `0x2464` allow-list and 0x108 length bypass; `0x201C` IOAPIC register writes | [6a]-[6g] |
| Negative result for length wrap | [7] |

Model caveats for the emulator: it uses a fake heap/physical-page store; `MmMapIoSpace` returns a host buffer filled from the model page; `HalGetBusDataByOffset` returns the model PCI store (0:0.0 0x48 = model MCHBAR); `IocReadMsr`/`IocWriteMsr` are hooked; `KeInsertQueueDpc` runs the DPC synchronously (with a trampoline); `SeSinglePrivilegeCheck` returns TRUE. The driver code executed (including its arithmetic, offsets, exception paths) is the real unmodified `.sys`.

### 9.2 Previously proven on a real Windows kernel (QEMU WinPE, package evidence, cited)

From `ioc_vuln_poc/docs/iocbios2_exploitation_report.md` and `evidence/logs/iocresult_safe.txt` / `iocresult_havoc.txt` (not re-run in this session):
- `0x244C`/`0x2458` PCI paths are reported as emulator-confirmed in report §5.13; the packaged safe log does not contain a kernel 0x244C/0x2458 run — treat PCI fixed-config kernel proof as missing.
- HPET general configuration write via `0x201C` (cached `0xFED00010`, wrote 0, read back 0, restored 3) and via `0x2464` (wrote 1, read back 1, restored 3) — real QEMU WinPE kernel.
- MSR 0x1A0 write readback: `0x2424` wrote `0x40000` and read back; `0x2440` wrote `0x40003` on CPU0 and CPU1; restored `0x40001` — real WinPE kernel.
- `0x2430` rejects OC command `0x0000003000000000` on 0x150 while `0x2424`/`0x2440` accept it; `0x1A0` before/after.
- `0x2484` and `0x2488` wrote `R` and `W` to QEMU isa-debugcon port 0xE9; debug log contained exactly `RW`.
- `0x248C(0xF0000)`+`0x2018` read BIOS ROM bytes at 0xF0000 (real kernel).
- `0x2444` arbitrary MSR read leak: LSTAR/STAR values, KASLR (real kernel).
- `0x2420` 0x150 list values: MSR 0x35 shown as `0x20002`, 0x8B = `0x1000065`, 0x198 = `0x400000003e8`, 0x1A0 = `0x40001` on QEMU — useful real-machine sanity values.
- Full SYSTEM escalation (patch `nt!SeSinglePrivilegeCheck` through 0x248C+0x201C) — QEMU.
- **dynamic-qemu-runner live run (WinPE 19041)**: `0x2488` byte OUT to CMOS 0x70/0x71 worked (0x3F/0x38 <- 0x5A via 0x2488, 0xA5 via 0x2484; readback/restore); byte CFC writes changed VGA BAR0 and 0:0.0@0x48 (0x244C slot0 then read 0x100000); APM 0xB2 traced to PIIX4 `apm_io_write`; 0x604=0/0x605=0x20 powered off QEMU (exit 0); 0x2444 leaked LSTAR/STAR/EFER/GS_BASE/KERNEL_GS_BASE/FMASK/CSTAR; 0x2424/0x2440 MSR 0x1A0 write/readback/broadcast matched and restored; 0x2454 sel3 wrote+restored physical 0x5990 (sel0 err 5); `0x248C(0xFED000F0)+0x201C` did NOT alter the visible QEMU HPET counter; MSR 0x10 write did not change reported TSC/QPC.
- **pci-dma final live q35 run (WinPE)**: ECAM write 0xB0000048=0x10000001 → `0x244C(0)`=0x10000001 → `0x2450` read RAM 0x10005918 → `0x2454` sel3 wrote 0x10005990 and readback; ECAM read 0xB0050000=0x100e8086 (e1000 at dev 0x0A); `0x2458` sel1 wrote e1000 dev0x0A cfg 0xD8 and `0x244C` sel1 read back exact; a 1 MB `0x2450` read failed (err 31 = 0xC0000001), but architecture-chains disasm shows this is a PTE slow-path failure (use ≤64 KiB chunks), not a hard cap.

### 9.3 Statically reasoned / requires hardware validation

- Actual OS effects of TSC/HPET/RTC changes (Windows clock-source selection; QPC/ETW details); CPU microarchitecture and firmware may reset/re-apply MSRs. Live QEMU already failed to show the MSR 0x10 and HPET main-counter writes taking effect; real Intel hardware is required to confirm those.
- Exact PCH identity of devices 0x0A/0x1E (offsets D8/E8) and the effect of writing those registers; the driver's fixed PCI writes' semantics.
- SPI flash write enable path (BIOS_CNTL/BLE/SMM_BWP/FLOCKDN, Boot Guard), exact BIOS alias base/size, UEFI variable store layout; ME region write.
- Voltage/thermal/power values and damage thresholds; which MSRs are R/W vs locked on a given Skylake..Comet Lake part; Undervolt Protection/VBS effects on 0x150.
- MCHBAR register semantics at 0x59xx/0x5Exx and the effect of long (≤64 KiB chunk) writes; live 1 MB read failed via PTE slow path.
- xAPIC vs x2APIC state on a given system; whether an NMI sent via ICR bugchecks Windows; the AP-hijack payload.
- TCO watchdog specifics per PCH version; ACPI WDAT instruction encoding.
- QEMU TCG model behavior for MSR 0x10/0x150/HPET main counter (TCG models vary).

---

## 10. Reproduction commands and proposed QEMU experiments

### 10.1 Run the emulator proof suite

From this directory (uses the same interpreter/venv as this session's Python kernel, which has unicorn 2.1.4 and pefile; the `ioc_emu_hw.py` copy uses the target `.sys` under `ioc_vuln_poc/target/`):

```
python3 hw_tests.py > emulator_hw_effects.txt
```

The script accepts no arguments; `ioc_emu_hw.py` is a library (class `Emu`, `dispatch(ioctl, inbuf, outlen, inlen=...)`). It writes `emulator_hw_effects.txt` with every test's status/out/log excerpts. Key constants used by the model: `MCHBAR=0xFED10000`, HPET preload `FED00000/10/F0`, `DEVEXT+0x1B8` flag, CPU mask model, stack fill `0xCC` for the uninit test. The driver itself is unmodified.

### 10.2 Exact IOCTL payload recipes (copy/paste hex)

`0x2424` (InLen=20, OutLen=4):
- Read/modify/write TSC on the calling CPU: `10000000 ffffffffffffffff 7856341200000000`.
- Write MSR 0x1AD turbo ratio 0x2a...: `ad010000 ffffffffffffffff 2a2a2a2a2a2a2a2a`.
- Clear bit0 and set bits16+22 in 0x1A0: `a0010000 0100000000000000 0000410000000000` (and_mask=1, or_value=0x410000).
- OC mailbox core -175 mV: `50010000 ffffffffffffffff 0000a0e911000080`.
- OC mailbox core +200 mV: `50010000 ffffffffffffffff 0000a01911000080`.

`0x2430` (InLen=12): core -175 mV: `50010000 0000a0e911000080`.

`0x2440` (InLen=28): examples in §7.1; 0x1A0 CPU mask all, and mask all → direct write to every CPU; TSC all CPUs: `10000000 ffffffffffffffff ffffffffffffffff 7856341200000000`.

`0x2444` (InLen=24, OutLen=0x818): read MCG_CAP/MCG_STATUS/MC0_CTL/APIC_BASE on CPU0: `0100000000000000 79010000 7a010000 00040000 1b000000`.

`0x248C` (InLen=4): set cached HPET main counter: `f000d0fe`.

`0x201C` (InLen≥size+7): write 8-byte HPET main counter = 0xCAFEBABE, benign POST port 0x80/0x00: `08000000 8000 bebafeca00000000 00` (15 bytes; the trailing pad is required by the `InLen >= size+7` check).

`0x2464` (InLen=len+8, OutLen=4): clear HPET general config: `1000d0fe 08000000 0000000000000000`; or 0x108-byte payload from `0xFED00010` with config@+0x00, main counter@+0xE0, timer0 config@+0xF0, comparator@+0xF8, FSB route@+0x100.

`0x2460` (InLen=8, OutLen=8): read HPET main counter: `f000d0fe 08000000`.

`0x244C` (InLen=4, OutLen=8): `00000000` (sel0 MCHBAR), `01000000`..`04000000` for D8/E8.
`0x2458` (InLen=12, OutLen=4): sel3 write: `03000000 1122334455667788`.
`0x2450` (InLen=8, OutLen=len): sel3 len4: `03000000 04000000`.
`0x2454` (InLen=8+len, OutLen=4): sel3 len8: `03000000 08000000 a1a2a3a4a5a6a7a8`.

`0x2488`/`0x2484` (InLen=23): 23-byte buffer with `u16 port@4`, `u32 command@6` (low byte sent). E.g. CMOS port 0x70 value 0x0B: `00000000 7000 0b000000 00...`; port 0x71 value 0x82: `00000000 7100 82000000 00...`.

### 10.3 QEMU/WinPE experiment list (where the driver is already loadable)

The existing package's WinPE (or dynamic-qemu-runner's generic ISO with PortHelper) can run the same IOCTLs with `ioc_poc.exe`-style code. Proposed experiments, in order of value/effort:

1. **HPET main-counter write/readback (real kernel).** `0x248C(0xFED000F0)` → `0x201C` 15-byte input above → `0x2460(0xFED000F0, 8)` readback. Then `0x2464` selector `0xFED00010` len 0x108 to write timer0; read via `0x2460` at FED000F0 etc. Compare to preloaded QEMU HPET page. Should work on QEMU (HPET at 0xFED00000, main counter 0xFED000F0; already shown for config).
2. **TSC write (real kernel).** `0x2424` msr 0x10 to `rdtsc_before + 0x100000000` on a pinned thread; measure `RDTSC` and `QueryPerformanceCounter` before/after; then `0x2440` all-CPU mask and read each CPU's TSC via `0x2444` (msr index 0x10). QEMU TCG may or may not implement WRMSR 0x10; record if it takes effect or is ignored.
3. **RTC/CMOS write + reboot (real kernel).** `0x2488` 0x70/0x71 sequence to set seconds/minutes; read guest `GetSystemTime` after reset; write an invalid date / bad CMOS checksum and observe SeaBIOS messages on serial (`-serial file:...`). QEMU's RTC is CMOS-compatible at 0x70/0x71.
4. **Immediate reset/poweroff (real kernel).** `0x2488` 0xCF9 0x06 → reset; 0x64 0xFE → reset; PM1_CNT at QEMU default 0x600 + 4 → OUT 0x604 0x00 then 0x605 0x20 → S5 poweroff. Useful as one-shot availability proof.
5. **PCI config via CF8/CFC vs ECAM.** On QEMU i440fx the ioport-weaponize found CF8 byte writes ignored; test with `-machine q35` or use ECAM (MCFG base read from ACPI RSDT via 0x2018). Write 4 bytes via `0x201C` to `base + dev<<15 + fn<<12 + off`. Start with a harmless read-only/status register or a spare device (e.g. e1000 at dev 0x0A on their i440fx setup; in q35 e1000 could be at 0x03/0x02 depending). Verify with QEMU monitor `info pci`.
6. **MCHBAR via 0x2450/0x2454.** Read 0:0.0 0x48 with `0x244C` sel0; expect QEMU host bridge value (often 0xFED10000 on q35, maybe 0 on i440fx). If 0, first write 0:0.0 0x48 with ECAM/CF8 to `0xFED10000` or to a RAM address minus offset; then 0x2450 sel3 read from `base+0x5990`; 0x2454 sel3 write; verify via `0x2450` readback. Note: 0x2454 sel0/1/2/6/7/8 fail by design (new bug §8.2).
7. **SMI/APIC/IOAPIC.** With `-machine smm=on` (e.g. OVMF), OUT 0xB2 and look for SMM behavior. Read APIC_BASE via `0x2444` (idx 0x1B); if xAPIC (bit10=0), write LAPIC ICR at 0xFEE00300 via 0x201C to send NMI; observe Windows bugcheck 0x80. For IOAPIC, set IOREGSEL/IOWIN via 0x201C and observe `info interrupts` in monitor / guest interrupt behavior.
8. **SPI/BIOS alias test.** On QEMU with pflash, read top-of-4GB alias via 0x2018 to find signature/reset vector; set BIOSWE via the PCH/LPC config if modeled; write with 0x201C; reboot and compare. Real hardware is needed for true PCH; this is a smoke test.
9. **HPET/APIC LAPIC page overlap.** Test 0x2464 with large len and check writes reach 0xFEE00000 (ensure you don't kill the guest; write a harmless APIC register or use a scratch model).

### 10.4 Port/PCI detail corner cases for experiments

- 0x2488/0x2484 "port" is a 16-bit field in the input, but the value written is the low byte of the u32 at +6. Port 0x70 with bit7=1 masks NMI. For 16-bit TCO registers, two IOCTLs (little-endian).
- 0x201C/0x2018 port side effect is limited to port 0..255 (Request[4] u8); do not confuse with the 16-bit port of 0x2488.
- `0x248C` is sticky: after setting it, later 0x2018/0x201C calls map the cached physical address; it cannot be reset to 0 through an IOCTL (only by unloading the driver). Restore the desired address before each physical access.
- 0x2444's `cpu_mask` is a KAFFINITY (group 0, 64 bits). Use mask 1 for CPU0. Its outputs for CPUs not selected remain zero (memset) except the caller's Tsc sample.
- 0x2450/0x2454's `base` comes from a live PCI read; if the mocked/actual firmware returns 0, the offsets still give valid PA if you first write 0x48 to a chosen base (via ECAM/CF8) — this is the MCHBAR-rebase trick.


---

## 11. Permanence and recoverability matrix

| Effect / primitive | Hardware backing | Survives warm reset? | Survives power cycle? | Revert / recovery | Damage risk |
|---|---|---|---|---|---|
| TSC shift (`0x2424`/`0x2440` MSR 0x10) | per-CPU TSC | reset re-initializes TSC (per CPU) | no | rewrite original; reboot | low (unless OS hangs) |
| HPET config (`0x2464`/0x201C at 0xFED00010) | HPET registers | OS/firmware reprograms at boot | no | write original; reset | moderate (hang if HPET is clock) |
| HPET main counter/timer/comparator | HPET registers | reset/reprogram | no | write original | low |
| RTC date/time (0x70/0x71) | battery-backed CMOS | **yes** | **yes** (coin cell) | rewrite; clear CMOS/battery | low (boot-time errors possible) |
| CMOS config/checksum/0x0F/0x14/0x17/0x18 | battery-backed CMOS | yes | yes | rewrite; BIOS "load defaults" | moderate (boot denial) |
| NMI mask (0x70 bit7) | CMOS index port latch | yes (state until cleared) | no? (chip reset) | write 0x70 with bit7=0 | low (masks NMIs) |
| MSR 0x150 voltage offset | Pcode/CPU state | yes? pcode reset at RESET; firmware may re-apply | no | write offset 0 / power cycle | moderate (instability) |
| Turbo ratio limits / power limits / Tj offset / HWP / MISC_ENABLE | CPU MSR/pcode | reset defaults/pcode | no | rewrite/reboot | moderate (thermal) |
| PCI config (command, BAR, PMCSR) | device config | reset by platform/BIOS | no | write original/reset | moderate (device disappears; BSOD) |
| MCHBAR rebase (0:0.0 0x48) | host bridge config | reset by BIOS/OS? | no | restore original qword | moderate (OS may misprogram) |
| MCHBAR registers 0x59xx/0x5Exx | memory controller | reset | no | restore (dump first) | high (hang/MCE) |
| BIOS/SPI flash bytes | SPI NOR flash | **yes** | **yes** | reflash; external programmer | high (brick/Boot Guard) |
| UEFI variables/NVRAM | SPI flash (BIOS region) | **yes** | **yes** | firmware setup reset / reflash | high |
| ME region | SPI flash | **yes** | **yes** | ME reflash | high |
| TCO watchdog armed | PCH TCO counter | reset clears? | no (unless EEPROM bits) | halt TCO1_CNT bit11 or reset | low (resets system) |
| IOAPIC/LAPIC config | chip registers | reset? BIOS reinit | no | rewrite | moderate (lost interrupts) |
| AP hijack (INIT/SIPI) | CPU execution | until reset | no | reboot | high |
| cached physical flag (`Extension+0x1B8`=1) | driver DeviceExtension | until driver unload/reboot | no | unload iocbios2 service | low |
| SMM state/NVRAM touched by SMI | SMM/firmware | depends on firmware | depends | depends | moderate |

---

## 12. Mitigations and Windows/CPU-version considerations

### 12.1 Mitigation ideas

- **Reachability:**
  - Restrict the `\\.\iocbios2` device DACL and who holds `SeAuditPrivilege` / `SeSystemEnvironmentPrivilege`; note byovd-persistence reports a default device SDDL allowing Everyone/low-IL on WinPE, and the INF installs the service Start=1; the driver is not on the Microsoft vulnerable driver blocklist (May 2026).
  - Remove/disable the XTU services and unload `iocbios2.sys` when not needed (`sc stop/delete`); remove the `XtuService.exe` LocalSystem confused-deputy path if not needed.
  - On systems where only the OC application needs the driver, restrict the device to the XTU service SID; still, any token with the privilege can open the device (the driver does not check caller identity beyond the privilege).
- **Firmware:**
  - BIOS write protections: `BIOS_CNTL.BLE` + `SMM_BWP`, protected ranges PR0-PR5, `FLOCKDN`; descriptor write protect; Boot Guard/verified boot and TPM measured boot; dual-BIOS/recovery; only allow BIOS updates from firmware.
  - Lock TCO (TCO1_CNT lock / SMI lock), enable `Undervolt Protection` (UVP) in BIOS to block 0x150 writes, lock power limits/turbo configuration where the BIOS provides it.
  - Disable Intel Management Engine / set ME region read-only if unused; disable unused devices.
- **OS:**
  - Avoid `bcdedit /set useplatformclock true` if you don't need HPET; use invariant TSC (default) so HPET counter changes don't move wall time (still HPET timer possible).
  - Enable VBS/Hyper-V (reported to restrict MSR 0x150 writes; also adds a hypervisor layer that may trap MSRs; verify on the target; TCG/root partition MSR interception is implementation-dependent).
  - Baseline/monitor firmware & MSR state (TPM event log, Secure Boot, measured boot; compare CMOS/RTC against NTP; check `0x2420`/`0x2444` values against baseline). Windows has no hardware MSR lock; monitoring is detection, not prevention.
  - Keep a BIOS dump/CMOS settings backup before running experiments.
- **Driver-specific**: The driver has no MSR write whitelist beyond the 46-entry list (fine for hardware control); a future fix should (a) check caller identity/DACL, (b) bound HPET/MCHBAR lengths and selector ranges, (c) validate `len+offset` for HPET write, (d) initialize locals in the 0x2440 DPC, (e) mask `Request[4]/[5]` or require benign port for physical transfers.

### 12.2 Windows versions

- `iocbios2.sys` 6.5.4.1 (the binary's VS_FIXEDFILEINFO says 6.5.1.4; 0x2004 returns 0x06050104 — verifier). Built for Windows 10 x64 (INF DriverVer 04/18/2019, 6.5.1.4), originally WHQL/Intel-signed. The test environment is WinPE 10.0.19041 x64; Windows 10/11 x64 use the same device/IOCTL interface. There is no 32-bit path in the package (WOW64 agent covers the 32-bit questions).
- x64 only in this package; Windows 11 may add HVCI/VBS (MSR interception) and UVP; verify.
- Modern Windows 10/11 default clock source is invariant TSC; HPET is fallback or forced by `bcdedit /set useplatformclock true`. `QueryPerformanceCounter` uses TSC; `GetTickCount64` uses interrupt time (not TSC). Windows time zone/time service can correct an RTC change over the network.
- ACPI FADT offsets used (SMI_CMD 0x30, ACPI_ENABLE 0x34, ACPI_DISABLE 0x35, PM1a_CNT_BLK 0x40, RESET_REG GAS 0x70/reset value 0x7C) are the ACPI 4+/6 FADT layout; verify the FADT revision on the target. MCFG entry base at table offset 0x2C is ACPI 3+.
- CPU generations listed in XTU's `XTUExtension.inf` are Family 6 models 26,30,37,42,44,45,58,60,61,62,63,69,70,71,78,79,85,94,142,158,165 (Nehalem..Comet Lake). The allow-list and OC mailbox reverse-engineering apply to Haswell+ (Haswell/Skylake/Kaby/Coffee/Comet). Alder Lake+ hybrid P/E cores may have different MSR availability and are a prime trigger for the 0x2440 uninitialized bug. AMD is not supported; the driver checks `MSR 0x300` etc. only as a bus byte.
- QEMU TCG models only a subset of MSRs; QEMU/KVM on Intel host would be better for MSR tests, but this host is macOS arm64 (TCG only). The existing package's QEMU evidence was produced that way.

### 12.3 Assumptions made / constants used

- All offsets and request layouts were derived from `target/iocbios2.c` and confirmed by Unicorn; no driver bytes were modified.
- Emulator assumptions: `MCHBAR` model value 0xFED10000 (from 0:0.0@0x48); HPET base 0xFED00000; `MmMapIoSpace` host buffers backed by a model physical-page store; `HalGetBusDataByOffset` returns a model PCI config array; `KeInsertQueueDpc` synchronously executes the DPC; `SeSinglePrivilegeCheck` returns TRUE; the `OUT` hook records instructions.
- OC mailbox voltage format/plane numbering are from public reverse-engineering (`mikhail-j/intel-msr-voltages` `0x80000%i11%.8x` and `kitsunyan/intel-undervolt` / `mihic/linux-intel-undervolt`), not an Intel public spec; XTU may use more mailbox commands than documented. The driver filter's accepted command bytes are exact from its code.
- Device 0x0A/0x1E at offsets 0xD8/0xE8: exact PCH block name not identified from this package alone. In QEMU i440fx, e1000 is at dev 0x0A, a coincidence to be aware of when testing there (pci-dma).
- The SPI/BIOS value thresholds (BIOS region base/size, BIOS_CNTL bits) are per Intel PCH datasheets and must be checked against the target PCH stepping; the memory-mapped BIOS write path is the most common, but some platforms require SPI-cycle programming or protected-range setup.
- Threat model: attacker already has SeAuditPrivilege or SeSystemEnvironmentPrivilege and can open `\\.\iocbios2`; the driver's weak gate is covered by the main report. Results are for a local accessible driver; many effects need physical test to confirm on the target laptop.

### 12.4 Safety risks for experimenters

- **Thermal/voltage**: don't apply +200 mV/0xFFFF power/turbo limits on a daily machine; monitor with 0x2420 0x19C/0x1B1 and 0x690; have a way to reboot.
- **CMOS**: an invalid RTC/date or checksum can make the BIOS prompt/hang at boot; know the CMOS-clear procedure. Keep it recoverable.
- **BIOS flash**: dump first; set BIOSWE only with a verified address; don't overwrite the descriptor/ME blindly; Boot Guard may refuse a modified image; have a programmer/recovery.
- **0x2018/0x201C**: set Request[4]=0x80/Request[5]=0 to avoid accidental OUT to dangerous ports (0xCF9/0x70/0x92); setting cached physical to an MMIO region can have read side effects.
- **0x2460**: `size` > OutputBufferLength overflows the SystemBuffer (existing bug; reported BSOD); use exact sizes.
- **0x2440 faulting RDMSR bug**: seed can write random qword; verify MSR availability on all CPUs with `0x2444` first.
- **TSC skew**: can hang a running multithreaded OS; use per-CPU mask or keep delta small for first tests.

---

## 13. Evidence and reproduction references

- Local report: `ioc_vuln_poc/docs/iocbios2_exploitation_report.md` (§4.2 IOCTL surface, §5.7 physical write, §5.8 OC mailbox, §5.9 ports, §5.13 PCI, §5.14 echo).
- Decompiled C: `ioc_vuln_poc/target/iocbios2.c` (IocDispatchDeviceControl at 0x140001570; helper functions: IocWritePhysicalBufferOnBsp 0x140002A10, IocReadPhysicalBufferOnBsp 0x1400026B0, IocUpdateMsrBits 0x1400072CC, IocBroadcastMsrUpdate 0x1400028AC, IocApplyMsrUpdateDpc 0x140003190, IocOcMailboxRequestIsAllowed 0x1400070C0, IocMsrIndexIsAllowed 0x1400070A0, IocReadMappedPhysical 0x1400010B0, IocWriteMappedPhysical 0x140001144).
- Binary data tables: `.rdata` 0x1400041A0 (MSR allow-list, 46 dwords), 0x140004258 (HPET write selectors), 0x140004268 (HPET read selectors).
- Evidence for QEMU claims: `ioc_vuln_poc/evidence/logs/iocresult_safe.txt` and `iocresult_havoc.txt` (and `debugport_rw.log`).
- Linux definitions: `/Users/int/.../weaponization/msr-weaponize/msr-index.h` (copy in package) for MSR names/bits.
- Public references (web): Microsoft `HalGetBusDataByOffset` docs (`PCI_SLOT_NUMBER`: bits 0-4 device, 5-7 function); Intel PCH MCHBAR base at PCI 0:0.0 offset 0x48; Linux `iTCO_wdt.c` (TCOBASE offsets, TCO1_CNT bit11 halt); Linux HWP/MSR definitions; `mikhail-j/intel-msr-voltages`; `kitsunyan/intel-undervolt`; `mihic/linux-intel-undervolt`; UXTU/ThrottleStop voltage-plane info.
- Sibling agent confirmations used: `verifier` & `pci-dma` (0x2454 selector bug; 0x244C stale read; 0x2464/0x2454 leak), `ioport-weaponize` (4 OUT sites, no IN, QEMU port tests), `hpet-oc-mailbox` (0x2460/0x2464 selector tables, 0x2464 length reaching LAPIC, V0LTpwn), `race-unknown1b8` (0x2460→0x2464 race bypassing HPET allowlist; 0x248C flag-before-address race), `byovd-persistence` (driver not in MS blocklist; device SDDL; service install), `driver-extension-surface` (XtuAcpiDriver, XTU service, ICCWDT).
- Emulator scripts/output in this directory: `ioc_emu_hw.py`, `hw_tests.py`, `emulator_hw_effects.txt`.

---

## 14. Quick summary table (attack → primitive → proof status)

| Attack | Required primitive(s) | Wire/keys | Proof status |
|---|---|---|---|
| TSC rewind/warp/skew | 0x2424 / 0x2440 (MSR 0x10) + 0x2444 read | `10000000 ff..ff <u64>` / 28 B | emulator write path; QEMU TCG did not reflect MSR 0x10; needs hardware |
| HPET main counter shift | 0x248C + 0x201C | `f000d0fe` + `08000000 8000 <u64> 00` | emulator write path; live QEMU counter did not reflect write; needs hardware |
| HPET disable/timer storm | 0x2464 (len 8 / 0x108) or 0x201C | `1000d0fe 0x100...` | emulator (config + 0x108 bypass); QEMU config; storm reasoned |
| RTC date/expiry bypass | 0x2488 × 2 per byte (0x70/0x71) + reset 0xCF9 | 23-B buffer port@4 cmd@6 | emulator OUT sequence; QEMU RTC not yet re-run |
| CMOS checksum/defaults | 0x2488 (0x2E/0x2F etc.) | same | reasoned + port sequence emulated |
| Core overvolt/undervolt | 0x2424 (MSR 0x150) | `80000011xxxxxxxx` / `80000011xxxxxxxx` | emulator write path; hardware effect requires real CPU |
| Turbo/power/Tj/HWP | 0x2424/0x2440 (0x1AD,0x610,0x638,0x640,0x1A2,0x774,0x1A0) | see §3 | emulator write path; real effect requires CPU |
| Disable MWAIT/CPUID-NX/turbo | 0x2440 (0x1A0) | §7.1 | emulator write path; OS effect reasoned |
| NMI/SMI/INIT APIC IPI | 0x201C at 0xFEE00300/310 (xAPIC) | ICR fields | reasoned; QEMU proposal |
| IOAPIC mask/route | 0x201C at 0xFEC00000/10 | IOREGSEL/IOWIN | emulator writes; effect reasoned |
| Device/GPU off | 0x201C ECAM or 0x2488 CF8/CFC | command register 0x04 = 0 | reasoned; QEMU proposal |
| MCHBAR rebase → arbitrary phys R/W | 0x201C ECAM/CF8 to 0:0.0 0x48 + 0x2450/0x2454 | see §5.1 | q35 live proof (pci-dma); use ≤64 KiB chunks; covers all PA residues |
| BIOS flash write | BIOSWE + 0x201C alias | §6.2 | reasoned (needs hardware) |
| TCO/WDAT watchdog | 0x2488 ports or 0x201C | TCOBASE+0x00/0x08/0x12 | reasoned (needs hardware/QEMU) |
| MCE injection | NMI via APIC or MCHBAR/PCIe tamper; reads via 0x2444 | §7.2-7.3 | reads emulated; injection reasoned |
| New bug 0x2440 uninit | 0x2440 with faulting MSR, mask != -1 | 28-B | emulator proof |
| New bug 0x2454 selectors | 0x2454 sel 0,1,2,6,7,8 | 12-B/16-B | emulator proof (siblings confirmed) |
| New bug 0x2464 len bypass | 0x2464 sel 0xFED00010 len 0x108 | 0x110-B | emulator proof |

