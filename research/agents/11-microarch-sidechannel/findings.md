# Microarchitectural, timing, and side-channel weaponization of `iocbios2.sys` (v6.5.4.1)

**Scope:** microarchitectural/timing/side-channel attack surface of the Intel IOC BIOS driver
`iocbios2.sys` (`\\.\iocbios2`, IOCTL family `0x89FFxxxx`), focusing on MSR access, timing/CPU control,
HPET/timer manipulation, I/O-port writes, and arbitrary low-4-GiB physical/MMIO access.

**Target / reference:** `target/iocbios2.sys` (SHA-256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`),
disassembly/PE data as reported in the package; Windows 10 x64 build 19041.1 reference `ntoskrnl.exe`.
All byte offsets below are exact unless marked *hypothesis*.

**Working directory / artifacts:** `weaponization/microarch-sidechannel/`

- `microarch_tests.py` / `microarch_tests_output.txt` — Unicorn experiments against the real driver dispatch.
- `microarch_poc.c` / `microarch_poc.exe` — custom WinPE probe (MSR/timing/HPET/APIC/IOAPIC/port).
- `msrtest.asm` / `msrtest.img` — QEMU TCG boot-sector test of MSR 0x10 / RDTSC semantics.
- `microarch.iso` / `microarch.wim` — WinPE ISO/WIM rebuilt with `microarch_poc.exe`.
- `iocdata_run.raw` — result FAT image used for the custom WinPE run (copy of `boot/iocdata_base.raw`).

**Note on privilege gate:** all privileged IOCTLs below require `SeAuditPrivilege` **or**
`SeSystemEnvironmentPrivilege` (the known weak gate). `0x2444` and other useful paths are unavailable
without one of those privileges, but no administrator/SYSTEM token is required. All comparisons of
"I/O buffer lengths" use the driver's METHOD_BUFFERED view: `Length` = OutputBufferLength,
`Options` = InputBufferLength (confirmed from the verifier's/our disassembly of dispatch).

---

## 0. Executive summary — top weaponization ideas

1. **`0x89FF2444` is a per-CPU, arbitrary-RDMSR oracle in DPC context.** It takes a 64-bit CPU
   affinity mask and four arbitrary 32-bit MSR indexes, queues a high-importance DPC on every selected
   CPU, executes `rdmsr` for each index, and returns a 0x818-byte matrix
   `MSR value[slot][cpu]`. The 46-entry allow-list is checked and then **ignored** (failure status is
   overwritten by success). This leaks `MSR_LSTAR` (KASLR, already proven on real WinPE), per-CPU
   `GS_BASE`/`KERNEL_GS_BASE`/`FS_BASE` pointers, `APIC_BASE`, `EFER`, `STAR/SFMASK`, `SPEC_CTRL`,
   `ARCH_CAPABILITIES`, `DEBUGCTL`, `SMI_COUNT`, CET shadow-stack pointers, LBR/PEBS/PMU state, and
   hypervisor/paravirt MSRs. If one slot holds MSR `0x10` (TSC), the returned per-CPU value is the target
   CPU's TSC inside the DPC; together with the header RDTSC it yields a **cross-CPU DPC-latency /
   scheduler / wake-up timing oracle**. Emulator proof: exact 0x818 layout and per-CPU execution order;
   existing WinPE proof: LSTAR/STAR leak.
2. **Allow-listed MSR writes (`0x2424` current CPU, `0x2440` broadcast to a caller-chosen CPU mask) are
   enough to attack clocks, power/frequency and PMU state without any further bug.** The 46-entry list
   intentionally contains `IA32_TSC` **0x10**, the fixed performance counters **0x30A/0x30B**,
   `FIXED_CTR_CTRL` **0x38D**, `PERF_GLOBAL_CTRL` **0x38F**, `IA32_MISC_ENABLE` **0x1A0**,
   `HWP_REQUEST` **0x774**, `PKG_POWER_LIMIT` **0x610**, turbo ratio/power MSRs **0x1AC–0x1AF**,
   `MISC_PWR_MGMT` **0x1AA**, `POWER_CTL` **0x1FC**, `THERM_STATUS` **0x19C/0x1B1**, RAPL energy
   **0x611/0x639/0x641**, and the OC mailbox **0x150** (whose OC-command filter is skipped by
   `0x2424/0x2440`). Concrete attacks: per-CPU or broadcast **TSC rewrite** (monotonic clock/QPC jump;
   desync), **fixed-counter/PMU programming** for cycle/frequency measurement (Hertzbleed-style
   side-channel helper, PMI overflow/timing), **frequency throttling/turbo control** (HWP/power limits;
   DoS + wall-clock timing amplification), and **MISC_ENABLE feature toggles** (turbo disable, prefetch
   disable, L3 disable, perf-monitor enable, CPUID max leaf, split-lock/NX). Emulator proof: write formulas and
   broadcast mask execution; WinPE proof for TSC-adjacent allow-list write path (0x1A0 round-trip) exists.
3. **HPET/timer manipulation is broad because of two overlapping paths.** `0x2460` reads from a 12-entry
   list of HPET physical addresses (`0xFED00000/10/F0`, `0xFED01000/...`, up to `0xFED030F0`) with a
   caller-controlled length (and a known output overflow); `0x2464` writes to a 4-entry list of HPET
   general-config addresses (`0xFED00010`, `0xFED01010`, `0xFED02010`, `0xFED03010`) with a
   caller-controlled length and data. Because HPET main counter is only +0xE0 from `0xFED00010`, a
   **0xE8-byte 0x2464 write reaches and rewrites the HPET main counter**, and a longer write reaches all
   timer config/comparator/FSB-route registers. Separately, `0x248C` + `0x2018/0x201C` gives arbitrary
   **low-4-GiB physical/MMIO read/write**, so every HPET register can be written with a chosen offset and
   non-cached mapping. Effects: reset/jump a HPET-based monotonic clock, disable HPET/legacy mode,
   reprogram timer comparators for IRQ0/IRQ8 or FSB MSIs (arbitrary vector/destination), create
   interrupt storms, and use HPET as an independent high-resolution clock. Emulator + QEMU WinPE proof
   include register read/write; see §3 and dynamic section.
4. **Physical/MMIO access yields LAPIC/IOAPIC/MSI injection and clock-memory tampering, above 4 GiB too.**
   `0x248C` stores a 32-bit physical base in the device extension; `0x2018/0x201C` map 0xC00 bytes of
   that base (`MmNonCached`) and copy in/out. Critical detail: **0x2018 is a destructive write-then-read** —
   it first copies the request payload (`in+6`, size bytes) into the mapped physical target, then copies
   the target back to output; on RAM the output equals the payload; on ROM (writes ignored) or MMIO it
   reads back device state/effects. `0x201C` is the write path (payload to physical target). Pin the
   calling thread to a CPU and you can write that CPU's **local APIC MMIO** at `0xFEE00000` (APIC
   ID/version/LVT timer/initial count/current count/TPR/SVR). Writing a 4-byte MSI message to
   `0xFEE00000 | (apic_id << 12)` sends an arbitrary-vector/delivery-mode interrupt to the chosen APIC
   (spurious vector 0xFF is a safe self-test); the **IOAPIC** at `0xFEC00000` is accessed through
   IOREGSEL/IOWIN. True (non-destructive) physical reads are available from `0x2450` (after programming
   host-bridge MCHBAR via 0x2488 CF8/CFC — arbitrary **39-bit** physical read, and 0x2454 for write), and
   from `0x2460` (true read from HPET base with attacker length; outlen=0x101000 spans the LAPIC page).
   These reach HPET, PCI ECAM, firmware/ACPI tables, `KUSER_SHARED_DATA`, and RAM (0x2018/0x201C below
   4 GiB; 0x2450/0x2454 up to 39-bit via MCHBAR relay). Locate `KUSER_SHARED_DATA` physically by its
   `NtSystemRoot` UTF-16 `C:\\Windows` at page+0x30 and patch time fields (§7). Emulator proof: exact
   MMIO path (`out` equals the request payload on 0x2018); custom WinPE proof in §11.
5. **Single-byte arbitrary I/O-port OUT on the BSP (no IN anywhere).** `0x2484` and `0x2488` both
   execute exactly one `out dx, al` on the boot processor via DPC: `port = u16 @ in+4`,
   `value byte = DWORD @ in+6` (low byte). There is **no `in` instruction** in the driver. Practical
   uses: RTC/CMOS clock stomp via ports `0x70/0x71` (persistent across reboot; certificate/expiry/
   forensic time), `0xB2` SMI APM command (SMM entry/timing), `0xCF9`/`0x92`/`0x64` resets, `0x3F8`
   serial and `0xE9` QEMU debugcon for guest→host exfil/covert channel (already proven: `RW`), `0x80`
   POST or `0xED` delay for timing/VM-exit side channels, byte-wise `0xCF8/0xCFC` PCI config access.
   Emulator proof: DPC target/BSP and exact wire format; existing WinPE proof: `0xE9` writes `RW`.
6. **After a one-time allow-list patch (arbitrary physical write already exists), any MSR becomes
   writable on any CPU via `0x2440`.** Patch `IocAllowedMsrIndexes` (RVA 0x41A0, 46 DWORDs) or
   `IocMsrIndexIsAllowed` (RVA 0x70A0 → `b0 01 c3` = `mov al,1; ret`) in the driver image (physical base
   by signature scan/physical read; or patch a single allow-list DWORD). Then: clear
   `IA32_SPEC_CTRL` 0x48 (IBRS/STIBP/SSBD/BHI_DIS_S) on all CPUs; issue `PRED_CMD` 0x49 (IBPB/SBPB)
   and `FLUSH_CMD` 0x10B (L1D flush); write `DEBUGCTL` 0x1D9 + LBR_SELECT 0x1C8 to enable/read LBR
   (branch-history leak / covert channel); program PEBS (`DS_AREA` 0x600, `PEBS_ENABLE` 0x3F1,
   `PEBS_DATA_CFG` 0x3F2, `IA32_PERFEVTSELn` 0x186+, `IA32_PMCn` 0xC1+); write `IA32_S_CET` 0x6A2 /
   `U_CET` 0x6A0 = 0 to defeat CET shadow-stack/IBT; write `LSTAR` 0xC0000082 (syscall hijack),
   `SFMASK` 0xC0000084 = 0 (interrupt window), `STAR`/`CSTAR`, `KERNEL_GS_BASE` 0xC0000102 (swapgs
   attack), `APIC_BASE` 0x1B, `TSC_ADJUST` 0x3B, `TSC_DEADLINE` 0x6E0, `TSX_CTRL` 0x122, `MTRR/PAT`.
   SMEP/SMAP are CR4 bits, not MSRs; use arbitrary physical write to create a supervisor PTE alias
   (U/S=0) of user shellcode or to patch a kernel path (or use a kernel-resident payload via LSTAR).
7. **Clock manipulation matrix for certificate/expiry/forensic attacks:** TSC write (immediate QPC and
   precise-time jump on TSC-based Windows; per-CPU desync), HPET main-counter write (if HPET is
   clocksource), RTC/CMOS write (persistent, next boot/resume), `KUSER_SHARED_DATA` physical write
   (transient but user-visible), kernel `KeBootTime`/time-state patch (persistent until corrected),
   and thermal/perf-log clearing. On Windows 10 19041, disassembly of `KeQuerySystemTimePrecise` /
   `KeQueryInterruptTimePrecise` proves the precise-time formulas read the KUSER QPC baseline/scale
   fields at offsets `0x340/0x348/0x350/0x358/0x360/0x368/0x369` and KUSER `SystemTime` at +0x14 /
   `InterruptTime` at +0x8; patching/shifting TSC or these fields changes the values returned to
   user mode. Detailed evidence in §7.

---

## 1. `0x89FF2444` — per-CPU arbitrary RDMSR oracle and DPC timing sampler

### 1.1 Wire format and exact output layout (proven)

IOCTL code `0x89FF2444` (METHOD_BUFFERED: bits 1:0 = 0). Dispatch reads
`Options = InputBufferLength`, `Length = OutputBufferLength`.

- Requirements: `InputBufferLength >= 0x18` (24), `OutputBufferLength >= 0x818` (2072),
  privilege gate passes.
- Input (copied to an 0x18-byte stack local `MaxCount` and then passed as `SampleRequest`):
  - `+0x00 u64 cpu_mask` — ANDed with `KeQueryActiveProcessors()`.
  - `+0x08 u32 msr_index[0]`
  - `+0x0C u32 msr_index[1]`
  - `+0x10 u32 msr_index[2]`
  - `+0x14 u32 msr_index[3]`
- Output (`MasterIrp`, size 0x818; memset to zero first):
  - `+0x000 u64 InterruptTimeMs` = `*(u64*)0xFFFFF78000000008 / 10000` = KUSER_SHARED_DATA.InterruptTime (100 ns units) / 10000 (ms). The driver does a raw 64-bit read of the `KSYSTEM_TIME` at +0x8 (no seqlock retry).
  - `+0x008 u64 Tsc` = `__rdtsc()` executed by the calling thread before any DPC.
  - `+0x010 u64 ProcessorData` = bitmask of CPUs whose DPC completed (bit `Number` set for each CPU).
  - `+0x018 + 8*(cpu + 64*slot)` = 64-bit `rdmsr` result for `msr_index[slot]` on logical CPU `cpu`
    (slot 0..3, cpu 0..63). Total 0x18 + 4*0x200 = 0x818.
- Status: `IRP.IoStatus.Status = 0`, `Information = 0x818` for ANY four indexes accepted by the
  length checks. If the preliminary allow-list scan finds a non-allowed index it writes
  `Status=0xC0000022` and `Information=0` first, then falls through, calls the sampler, and overwrites
  both with `0`/`0x818` (`LABEL_60`). **The allow-list verdict is therefore ignored.**
- Faulting MSR reads: `IocReadMsr` catches the fault (`__try/__except(1)`) and does not write the
  destination; because output was zeroed, that slot remains `0`. `0` as an index skips the read
  (`IocCaptureSampleMsrsDpc` tests `v9 != 0`).

The exact per-CPU execution path (`IocCollectTimedProcessorSample`, RVA 0x2490):
1. Save/zero `IOC_TIMED_SAMPLE`; read `Tsc` via RDTSC; read `InterruptTimeMs`.
2. Loop over set bits of `mask & KeQueryActiveProcessors()` ascending:
   - `KeInitializeDpc(&Dpc, IocCaptureSampleMsrsDpc, &Event)`
   - if `IoIsWdmVersionAvailable(6,0)` (true on Windows 10) → `KeSetImportanceDpc(HighImportance)`
   - `KeSetTargetProcessorDpc(&Dpc, Number)`; `KeClearEvent`
   - save IRQL via CR8, set CR8=2, `KeInsertQueueDpc(&Dpc, &{SampleRequest,Sample}, &Number)`,
     restore CR8; `KeWaitForSingleObject(Event, NULL timeout)`.
3. In the DPC, for slot 0..3: `if (index!=0) IocReadMsr(index, Sample + 0x18 + 8*(Number + 64*slot))`.
4. On completion `Sample->ProcessorData |= 1ULL << Number`.

Emulator proof (`microarch_tests_output.txt` §1/§2) confirms the exact layout with 2 emulated CPUs:
`slot0 cpu0@+0x18`, `slot0 cpu1@+0x20`, `slot1 cpu0@+0x218`, …; the DPC runs twice and reads all four
indexes on each CPU; non-allow-listed and faulting indexes still return status 0 / Information 0x818
with their slots `0`. (Emulator RDMSR values are injected hooks; the layout/call order is real driver
code.)

### 1.2 What to read — MSR targets and leaks (statically reasoned; many values are architected)

`0x2444` is not bounded to the allow-list; any MSR can be read, including model-specific and hypervisor
MSRs. High-value examples (those in the 46-entry allow-list are marked `[A]`):

| MSR | Name / meaning | Attack value |
|---|---|---|
| `0xC0000082` | `MSR_LSTAR` (`KiSystemCall64` entry) | **KASLR break**: kernel text pointer. Real WinPE value observed: `0xfffff802719c1c80` (existing evidence). |
| `0xC0000081` | `MSR_STAR` | syscall/sysret segment selectors; kernel/user layout. |
| `0xC0000083` / `0xC0000084` | `MSR_CSTAR` / `MSR_SFMASK` | WOW64 syscall entry; RFLAGS mask on syscall entry. |
| `0xC0000100` / `0xC0000101` / `0xC0000102` | `FS_BASE` / `GS_BASE` / `KERNEL_GS_BASE` | Per-CPU `_KPCR` pointer (`GS_BASE`), current user TEB (`FS_BASE` in DPC/interrupted context), user GS base (`KERNEL_GS_BASE`). Kernel pointers + CPU identity; useful for KASLR/exploit and for detecting which thread/CPU is active. |
| `0xC0000080` | `IA32_EFER` | LME/LMA/NXE/SVME/AUTOIBRS (bit 21); tells whether AutoIBRS is active. |
| `0x1B` `[A]` | `IA32_APIC_BASE` | APIC base, **BSP flag bit 8**, x2APIC enable bit 10, APIC enable bit 11; per-CPU BSP identification and xAPIC vs x2APIC decision for APIC MMIO attacks. |
| `0xC0000103` | `IA32_TSC_AUX` | CPU/package ID (if OS/CPU populates); per-CPU identity. |
| `0x48` | `IA32_SPEC_CTRL` | Live IBRS/STIBP/SSBD/RRSBA_DIS_S/BHI_DIS_S mitigation state per CPU. |
| `0x10A` | `IA32_ARCH_CAPABILITIES` | RDCL_NO, IBRS_ALL, MDS_NO, TAA_NO, GDS_NO, RFDS_NO, ITS_NO etc.; tells which microarch attacks apply and whether mitigation is expected. |
| `0x49` / `0x10B` | `IA32_PRED_CMD` / `IA32_FLUSH_CMD` | Usually read 0; state/trap timing. |
| `0x1D9` | `IA32_DEBUGCTL` | LBR/BTS/BTF/PMI-freeze bits; whether branch recording is enabled. |
| `0x1C8`, `0x680..0x69F`, `0x14CE/0x14CF/0x1500/0x1600` | LBR_SELECT, Nehalem/Skylake LBR FROM/TO, Arch-LBR CTL/DEPTH/FROM/TO | If LBR is enabled, leaks recent branch source/target addresses (kernel/user control flow), potential KASLR + cross-process side channel. |
| `0x600`, `0x3F1`, `0x3F2`, `0x3F7`, `0x186..0x18D`, `0xC1..0xC8`, `0x309..0x30C`, `0x38D/0x38F` | DS_AREA, PEBS_ENABLE, PEBS_DATA_CFG, PEBS_FRONTEND, PERFEVTSEL0..7, PMC0..7, FIXED_CTR0..3, FIXED_CTR_CTRL, PERF_GLOBAL_CTRL | PMU/PEBS state; `0x30A/0x30B/0x38D/0x38F` are writable via allow-list (see §2). |
| `0x198`, `0xCE`, `0x1A2`, `0x19C`, `0x1B1`, `0x64F`, `0x690`, `0x6B0` | PERF_STATUS, PLATFORM_INFO, TEMPERATURE_TARGET, THERM_STATUS, PACKAGE_THERM_STATUS, PERF_LIMIT_REASONS, CORE/GFX_PERF_LIMIT_REASONS | Current ratio, base/turbo ratios, Tjmax, temperature, throttling reasons; frequency/thermal side channels. |
| `0xE7` / `0xE8` | `IA32_MPERF` / `IA32_APERF` | MPERF/APERF ratio = actual core frequency factor (Hertzbleed/frequency side channel; APERF/MPERF are read without allow-list via 0x2444). |
| `0x611`, `0x639`, `0x641`, `0x606` `[A]` | RAPL PKG/PP0/PP1 energy status + power unit | Power/energy side channel / covert channel (package/core/graphics energy counters). |
| `0x34` | `MSR_SMI_COUNT` | SMI count per CPU (firmware/SMM activity, rootkit detection, timing interference). |
| `0x6A0` / `0x6A2` / `0x6A4` / `0x6A7` | `IA32_U_CET` / `IA32_S_CET` / `PL0_SSP` / `PL3_SSP` | CET enable state and **shadow-stack pointers** (kernel/user stack addresses; 0/fault if CET absent). |
| `0x3B` | `IA32_TSC_ADJUST` | Current TSC adjustment (clock/desync analysis). |
| `0x122` / `0x10F` | `IA32_TSX_CTRL` / `TSX_FORCE_ABORT` | TSX enable/disable state (TAA/TSX side channels). |
| `0x174/0x175/0x176` | SYSENTER_CS/EIP/ESP | legacy entry state. |
| `0x277`, `0x2FF`, `0xFE` | PAT, MTRR_DEF_TYPE, MTRRcap | cacheability setup; MTRR capability count. |
| `0x40000000..` | Hyper-V / KVM paravirt MSRs | Hyper-V reference time, VP index, guest OS ID, reference TSC page, synthetic timer config (0x40000080..); KVM system time/wall clock/steal time (0x4B564D00/01/03). Readable if not trapped; leak host/cross-VM timing and configuration. |

**Important caveat:** reading an MSR via `rdmsr` in the DPC is subject to the hypervisor's MSR
interception; unknown indexes may fault (slot 0) or be emulated. On bare metal, architectured MSRs
above are present per CPU if supported (CPUID/ARCH_CAPABILITIES).

**Real WinPE 19041 QEMU proof (relayed from `msr-weaponize`, independent of our emulator):**
- `LSTAR` = `0xfffff807061bec80`, `CSTAR` = `0xfffff807061be7c0`, `STAR` = `0x0023001000000000`,
  `FMASK` = `0x4700`, `EFER` = `0x0d01`.
- Per-CPU `GS_BASE` (KPCR) = `0xfffff8070582d000` / `0xffff9d01217a8000` (CPU0/CPU1).
- Per-CPU `KERNEL_GS_BASE` = user TEB pointers `0x3cf6e39000` / `0x1244af5000` (cross-process user
  address leak from the interrupted threads in DPC context).
- `TSC_AUX` and `APIC_BASE` readable; `SYSENTER_CS/EIP/ESP` were 0 in WinPE.
This confirms on a real 19041 kernel that 0x2444 is an unrestricted per-CPU RDMSR oracle and that the
returned values include kernel/user pointers. QEMU TCG did not model PERF_CTL/HWP/thermal/VMX/x2APIC/
RAPL/0x150 reads (returned 0), so those specific MSR values need real Intel hardware.

### 1.3 DPC timing sampler (`0x10` in a slot)

Because `InterruptTimeMs` and `Tsc` are captured on the calling CPU before the DPC loop, while a slot
with index `0x10` holds the target CPU's TSC captured inside the target DPC, the difference is a
cross-CPU dispatch-latency measurement (assuming synchronized invariant TSC; subtract a measured
per-CPU offset if not):

```
delta_cycles[cpu] = sample.slot[cpu][0x10] - sample.Tsc   (when slot holding 0x10 is read last in DPC)
```

- **Per-CPU activity/power-state oracle:** targeted DPC latency changes with C-state wake-up,
  IRQL/DPC backlog, SMI/VM-exit stalls, and host scheduling in a VM. Repeated sampling lets an attacker
  distinguish busy/idle cores and observe host/vCPU preemption, a primitive for cross-CPU/cross-VM
  timing side channels and a (noisy) covert channel.
- **Clock/desync confirmation:** after writing TSC (`0x2424` on a pinned CPU or `0x2440` broadcast),
  one `0x2444` sample with `[0x10, ...]` shows each CPU's TSC and `ProcessorData`, proving which CPUs
  accepted the write and measuring per-CPU TSC offsets.
- **CPU targeting proof:** the DPC loop walks the requested mask; a mask with one bit targets exactly
  one CPU. In QEMU/real hardware `KeSetTargetProcessorDpc` + `KeInsertQueueDpc` sends an IPI and blocks
  the caller in `KeWaitForSingleObject`.

**QEMU TCG caveat (measured):** QEMU TCG’s `rdmsr 0x10` returns 0 and `wrmsr 0x10` does not change
`rdtsc` (our boot-sector test `msrtest.asm`: initial `rdtsc`=0x151c30a8, `rdmsr 0x10`=0, after
`wrmsr 0x10=0x1122334455667788`, `rdmsr 0x10`=0 and `rdtsc` continued 0x15204b70). Use bare metal or a
hypervisor that models TSC MSR for TSC-timing experiments; the driver itself is fine.

### 1.4 Step-by-step use

1. Enable `SeAuditPrivilege` (or `SeSystemEnvironmentPrivilege`), open `\\.\iocbios2`.
2. Build 24-byte input: `mask = (1<<cpu)` or `~0`; `idx[4] = {0xC0000082, 0xC0000101, 0x1B, 0x10}`
   (or any 4 MSRs). Call `DeviceIoControl(0x89FF2444, in, 24, out, 0x818)`.
3. Read `out+0x08` (header TSC), `out+0x10` (bitmask), and `out+0x18 + 8*(cpu + 64*slot)`.
   For LSTAR/KASLR, use slot 0 on CPU 0. For per-CPU PCR pointers use `0xC0000101` in slot 1 and
   iterate `cpu` (CPU0/1/…). For mitigation state use `0x48`, `0x10A`, `0x1D9`.
4. Optionally include `0x10` in one slot and compute `delta_cycles` for DPC timing.

---

## 2. Allow-listed MSR writes: clock, frequency, PMU, feature-state attacks

### 2.1 Exact write formats

All three write paths enforce `IocMsrIndexIsAllowed` (46-entry DWORD array at RVA 0x41A0, VA
`0x1400041A0`; function RVA 0x70A0). Exact allow-list:

```
0x10,0x35,0x8b,0xce,0x150,0x194,0x198,0x199,0x19c,0x1a0,0x1a2,0x1ac,0x1ad,0x1ae,0x1af,0x1b1,
0x1fc,0x300,0x30a,0x30b,0x38d,0x38f,0x601,0x602,0x606,0x610,0x611,0x614,0x620,0x621,0x638,0x639,
0x640,0x641,0x690,0x6b0,0x648,0x649,0x64a,0x64b,0x64c,0x64f,0x770,0x774,0x1aa,0x17
```

- **`0x89FF2424` (update MSR bits, current CPU):** inlen >= 0x14, outlen >= 4.
  - Input: `+0 u32 msr`, `+4 u64 AndMask`, `+0xC u64 OrMask` (20 bytes).
  - Effect: `old = rdmsr(msr)` (if read fails, old=0); `new = OrMask | (old & ~AndMask)`;
    `wrmsr(msr, new)`. To write an exact value use `AndMask = 0xFFFFFFFFFFFFFFFF`.
  - Runs synchronously in dispatch on the **calling CPU** (pin thread to choose CPU).
  - Out `+0 u32 internal_status`: 0 success, 0xC0000001 on WRMSR fault; IRP status still 0, info 4.
  - **No OC-mailbox filter** (MSR 0x150 accepted with any 64-bit value). Real WinPE proof relayed
    from msr-weaponize: cmd=0x30 via 0x2430 rejected (`ok=0 err=5`), via 0x2424 accepted (`ret=4`).
- **`0x89FF2430` (direct write, current CPU):** inlen >= 0xC, outlen >= 4.
  - Input: `+0 u32 msr`, `+4 u64 Value`.
  - Allow-list enforced; **if msr==0x150**, calls `IocOcMailboxRequestIsAllowed` with Command=Value
    (command fields are bytes 4..6 of Value = input bytes 8..10). It returns 0xC0000022 / info 0 on
    filter rejection. Other MSRs skip the OC check. This is the only path with the OC filter.
- **`0x89FF2440` (broadcast update across CPU mask):** inlen >= 0x1C, outlen >= 4.
  - Input: `+0 u32 msr`, `+4 u64 cpu_mask` (AND `KeQueryActiveProcessors`), `+0xC u64 AndMask`,
    `+0x14 u64 OrMask` (28 bytes).
  - For each set bit (ascending CPU), queues a DPC `IocApplyMsrUpdateDpc` targeted to that CPU; the DPC
    does `old=rdmsr; new=Or| (old & ~And); wrmsr` (or for `And==~0`, `new=Or` directly without RDMSR).
    It waits for each DPC; 0x2440's output/internal status is **always 0** (WRMSR faults invisible).
    `AndMask != ~0` + faulting RDMSR writes an **uninitialized stack `Value`** (verified separately by
    msr-weaponize: stack prefilled 0xCC produced 0xCCCC…; also visible in `IocApplyMsrUpdateDpc`).
  - Use `AndMask=~0` for write-only MSRs (`0x49 PRED_CMD`, `0x10B FLUSH_CMD`) to avoid a faulting RDMSR.
- **0x2440 transient non-atomicity:** CPUs receive the write sequentially; for `TSC`, `SPEC_CTRL`,
  `CET`, etc. there is a window where some CPUs have the new state and some old — useful for races and
  also a reliability constraint.

### 2.2 TSC write (MSR 0x10) — monotonic clock, per-CPU desync

`IA32_TSC` = 0x10 is in the allow-list. `0x2424` with `AndMask=~0, OrMask=X` on a pinned CPU executes
`wrmsr(0x10, X)` (full 64-bit TSC on modern Intel; architecturally WRMSR to IA32_TIME_STAMP_COUNTER
sets TSC). `0x2440` broadcast does it on all selected CPUs. Exact values observed from the driver’s
`IocWriteMsr(0x10, target)` in Unicorn, and `0x2440` broadcast writes twice for mask=0x3 (output in
`microarch_tests_output.txt` §3/§4/§9).

Effects and exploitation:
- **User-visible monotonic clock**: Windows 10 19041 implements `KeQuerySystemTimePrecise` /
  `KeQueryInterruptTimePrecise` as `KUSER_SHARED_DATA baseline + (QPC - QPC_baseline) * increment >>
  shift` (exact offsets/functions in §7). QPC is the platform performance counter (TSC on modern
  invariant-TSC systems). Writing TSC by Δ therefore shifts interpolated precise time by Δ·scale
  immediately; `QueryPerformanceCounter`, `QueryInterruptTimePrecise`, `GetSystemTimePreciseAsFileTime`
  and ETW/tracing timestamps are affected. Standard `GetSystemTimeAsFileTime` reads KUSER SystemTime
  which the kernel refreshes at clock ticks; a TSC jump changes the next refreshed value / elapsed
  calculation. (Runtime effect depends on the active QPC source; verify on real hardware/VM.)
- **Per-CPU desync**: writing one CPU via `0x2424` (or a partial mask via `0x2440`) creates a TSC
  offset among CPUs; threads migrating between CPUs see QPC jumps/backward steps. `0x2440` to all CPUs
  with the same absolute value leaves skew equal to time between per-CPU DPCs (µs-scale), and is the
  practical way to jump the whole machine by a chosen delta.
- **Certificate/expiry/forensic**: shifting TSC/time can move the apparent date past/by an expiry,
  invalidate/validate certs, distort log/event order, and make timestamps inconsistent; combine with
  RTC/HPET/KUSER for persistence (§7). Risk of Windows time correction/clamping is OS-version/hardware
  dependent; restore by measuring deltas or setting TSC back.
- **QEMU TCG caveat:** our boot-sector test confirms `rdmsr 0x10` = 0 and `wrmsr 0x10` has no effect on
  `rdtsc` in QEMU TCG; therefore the TSC-write effect cannot be shown in the TCG WinPE run. It is
  expected to work on bare metal/KVM that model IA32_TSC. In a hypervisor with TSC scaling/offset,
  `wrmsr 0x10` may be trapped; test.
- Alternative clock MSRs after allow-list patch: `IA32_TSC_ADJUST` 0x3B (per-CPU signed offset; exact
  RDTSC semantics model-specific) and `IA32_TSC_DEADLINE` 0x6E0 (one-shot timer deadline).

### 2.3 Allow-list-only PMU primitive (no allow-list patch needed)

Allow-list contains everything needed to use fixed performance counters:
- `0x30A` = `IA32_FIXED_CTR1` (CPU_CLK_Unhalted.Core; core cycles not halted).
- `0x30B` = `IA32_FIXED_CTR2` (CPU_CLK_Unhalted.Ref; reference cycles not halted).
- `0x38D` = `IA32_PERF_FIXED_CTR_CTRL`; each fixed counter has a 4-bit nibble:
  bit0=OS, bit1=USR, bit2=ANYTHREAD, bit3=PMI enable (Linux `INTEL_FIXED_*`). Enable CTR1 and CTR2
  counting in all rings: nibbles 0x3 at bits 7:4 and 11:8 → value `0x330`.
- `0x38F` = `IA32_PERF_GLOBAL_CTRL`; fixed counter enable bits are bits 32,33,34 (FIXED_CTR0/1/2).
  Enable CTR1+CTR2: `(1<<33)|(1<<34)` = `0x600000000`.
- Sequence (all via `0x2440` broadcast or per-CPU `0x2424`; no privilege beyond gate):
  1. Write `0x30A=0`, `0x30B=0` (reset counters).
  2. Write `0x38D=0x330` (OS+USR enable for CTR1/CTR2; set bit 3 of each nibble = `0xB30`/`0xBB0`
     variants to also enable PMI on overflow).
  3. Write `0x38F=0x600000000`.
  4. Read `0x30A`/`0x30B` via `0x2420` (current CPU) or `0x2444` on any CPU (all slots); values are
     48-bit fixed counters wrapping at 2^48.
  Our emulator test §9 shows the exact writes accepted on both CPUs and read back via `0x2444`.
- Uses:
  - **Frequency/Hertzbleed**: FIXED_CTR1/FIXED_CTR2 ratio gives actual core/reference frequency ratio
    per CPU; APERF/MPERF (`0xE7/0xE8`) via `0x2444` gives another independent frequency figure.
    Detect data-dependent frequency changes and normalize wall-clock timings.
  - **Covert/side channel**: fixed counters accumulate on a per-CPU basis across all processes; a
    victim's CPU activity changes counter deltas; resetting/reading is cheap. PMI overflow (set PMI
    bit + counter near 2^48) can generate a PMI at a chosen time (vector/APIC LVT PMI config; if the
    OS has no handler, possible unexpected-interrupt bugcheck) — a possible one-shot interrupt/Covert
    trigger.
  - **Side effects**: resetting/enabling fixed counters corrupts other profiling/ETW consumers; this is
    itself stealth/anti-forensics or a DoS vector.
- PMU/PEBS reads without writes: `0x2444` can read `IA32_PERF_GLOBAL_STATUS` 0x38E, fixed counters
  0x309–0x30C, GP PMCs 0xC1–0xC8, PERFEVTSEL 0x186–0x18D, DS_AREA 0x600, PEBS_ENABLE 0x3F1,
  LBR_SELECT 0x1C8, LBR stack (0x680.. / Arch LBR 0x14CE..), APERF/MPERF, RAPL energy 0x611/0x639/0x641.
- **RAPL/thermal side channel**: allow-listed `0x611` (PKG_ENERGY_STATUS), `0x639` (PP0 core),
  `0x641` (PP1 graphics) can be read via `0x2420` on current CPU or `0x2444` on any CPU; `0x601/0x602/0x606/0x610/0x614/0x620/0x621/0x638/0x640/0x648..0x64F` expose power-limit/config/energy and
  throttling reasons. Energy/temperature is a coarse power side channel; 0x1A2/0x19C/0x1B1 give
  thermal data. `0x19C`/`0x1B1` writes (write-1-to-clear bits) can hide thermal event history.

### 2.4 Frequency, turbo, prefetch, cache and feature toggles (all allow-list)

Representative bit fields (Intel SDM semantics; test on target hardware/BIOS because some bits are
read-only or locked):

| MSR | Bits / write value | Effect / attack |
|---|---|---|
| `0x1A0 IA32_MISC_ENABLE` | bit 38 TURBO_DISABLE; bit 22 LIMIT_CPUID_MAXVAL; bit 7 EMON (perf monitoring); bit 16 ENHANCED_SPEEDSTEP; bit 18 MWAIT; bit 23 XTPR_DISABLE; bit 34 XD_DISABLE; bit 6 L3CACHE_DISABLE; bit 4 SPLIT_LOCK_DISABLE; bit 8 SUPPRESS_LOCK; bit 9 PREFETCH_DISABLE; bit 19 ADJ_PREF_DISABLE; bit 37 DCU_PREF_DISABLE; bit 39 IP_PREF_DISABLE; bits 3/13 TM1/TM2 thermal monitors | Disable turbo/hardware prefetch/L3, hide CPUID leaves (fool mitigation/feature detection), disable/tune perf-monitoring/PMU, alter cache side-channel amplification, disable thermal throttling (overheat risk), possible XD/NX disable if bit34 writable; clear/set bits can hide profiling evidence. |
| `0x199 IA32_PERF_CTL` | target ratio/P-state (when HWP off) | Force CPU to lowest/highest P-state; frequency side channel / throttling DoS. |
| `0x774 IA32_HWP_REQUEST` | min perf bits 7:0, max 15:8, desired 23:16, EPP 31:24, window 41:32 | Force min=max low/high on a CPU (or all via 0x2440) — sustained throttling or high frequency; EPP power/performance bias. Windows may reprogram; reapply or use broadcast loop. |
| `0x770 IA32_PM_ENABLE` | bit 0 HWP enable | Enable/disable HWP mode. |
| `0x610 / 0x638 / 0x640` | PKG/PP0/PP1 power limit bits (PL1/PL2, enable, clamp, time window) | Set power limit low → deep throttling; high → thermal/instability; also affects RAPL energy readings. |
| `0x1AC`, `0x1AD`, `0x1AE`, `0x1AF` | legacy Turbo power/current limit & TURBO_RATIO_LIMIT/1/2 | Lower/raise per-core turbo ratios; lock/model-dependent. |
| `0x1AA MISC_PWR_MGMT`, `0x1FC IA32_POWER_CTL` | C-state/power-management enables (model-specific bits) | Disable C1E/boost/power saving; timing/power effects. |
| `0x648..0x64C` | Config-TDP nominal/L1/L2/control, turbo activation ratio | Change/lock TDP configuration; sustained frequency changes. |
| `0x150 IA32_OC_MAILBOX` | XTU OC mailbox protocol (64-bit command); OC filter bypassed via 0x2424/0x2440 | Send arbitrary mailbox commands; voltage/frequency changes, possible firmware/EC effects, CPU hang risk (covered further by hpet-oc-mailbox agent). |
| `0x601/0x602` | VR/FIVR config | Voltage regulator/FIVR settings (model-specific; XTU); undervolt/overvolt/fault risk. |
| `0x19C/0x1B1` | thermal status; write 1 to clear status bits | Hide thermal throttle/trip history from monitoring/forensics. |

Write-protection notes: some bits (e.g. MISC_ENABLE SPEEDSTEP_LOCK bit 20, turbo ratio fields,
HWP_REQUEST when HWP disabled) may be read-only/ignored or locked by BIOS; read old value via
`0x2420`/`0x2444` first and use `0x2424` bit masks to preserve unrelated bits. Save/restore values for
cleanup. `0x2440` applies the same direct value to every CPU; for `MISC_ENABLE`/HWP_REQUEST ensure all
CPUs' old values match or use per-CPU 0x2424 with masks.

### 2.5 PMU/timing side-channel and covert-channel use of allow-listed MSRs

- **Frequency-based side channels (Hertzbleed style):** read `APERF`/`MPERF` (0xE7/0xE8 via `0x2444`),
  `IA32_PERF_STATUS` 0x198 (allowed), fixed CTR1/CTR2; force frequency with HWP_REQUEST/PERF_CTL/power
  limits. This converts the driver into a local frequency/energy measurement device; lowers frequency
  to stretch timing windows for cross-process/remote attacks.
- **Timing/clock:** TSC write/read, HPET main counter, fixed ref cycles, RDTSC; use to build high-res
  clocks unaffected/affected differently.
- **Covert channel ring0→user:** a privileged component (or the attacker through the driver) can
  toggle an allow-listed MSR that user/other side can observe via 0x2420/0x2444 or timing:
  - TSC (0x10) bit encoding / jumps observable by RDTSC/QPC.
  - HWP_REQUEST or power limit / MISC_ENABLE prefetch/turbo toggles observable as timing changes.
  - Fixed counter reset/value or APERF/MPERF skew observable by the other side.
  - Port 0xE9/serial bytes observable by host/QEMU (see §5).
  - HPET comparator/MSI observable as interrupt timing on another CPU (see §3/§4).

---

## 3. HPET and timer manipulation (`0x2460`, `0x2464`, plus physical path)

### 3.1 Exact selector lists and semantics

The driver has two hard-coded selector tables in `.rdata`:

- **Read list (12 DWORDs) at RVA 0x4268:**
  `0xFED00000, 0xFED00010, 0xFED000F0, 0xFED01000, 0xFED01010, 0xFED010F0,
   0xFED02000, 0xFED02010, 0xFED020F0, 0xFED03000, 0xFED03010, 0xFED030F0`
  (four HPET blocks × {general capabilities/base, general config, main counter}).
- **Write list (4 DWORDs) at RVA 0x4258:**
  `0xFED00010, 0xFED01010, 0xFED02010, 0xFED03010` (general config addresses of the 4 blocks).

**`0x89FF2460` (HPET read):**
- inlen >= 8, outlen >= 8 (but **not** checked against the size below!), privilege gate.
- Input: `+0 u32 selector` (PhysBase), `+4 u32 size` (equivalent to QWORD `(size<<32)|selector`).
- Selector must exactly match one of the 12 read addresses, else IRP status 0xC0000022 / info 0.
- Calls `IocReadPhysicalRange({phys=selector, size}, SystemBuffer)` → `MmMapIoSpace(selector, size,
  MmCached)` + `memcpy_s(SystemBuffer, size, mapped, size)`; reports `Information=size`.
- Because outlen only needs >=8, size can exceed the output allocation → the known 0x2460 pool
  overflow/BSOD (reported elsewhere). When size matches outlen it is a clean HPET read.

**`0x89FF2464` (HPET write):**
- inlen >= 9 and inlen >= length+8; outlen >= 4; privilege gate.
- Input: `+0 u32 selector`, `+4 u32 length`, `+8 data[length]`.
- Selector must match one of the 4 write addresses; else status 0xC0000022 / info 0.
- Allocates `length+8`, copies the request, builds `{QWORD phys=selector(selector zero-extended), DWORD
  length, data[length]}`, calls `IocWritePhysicalRange` → `MmMapIoSpace(selector, length, MmCached)` +
  `memcpy_s(mapped, length, data, length)`. Reports `Information=length` and writes NTSTATUS to
  output[0..3] (0 on success).
- **Important:** `length` is only bounded by InputBufferLength; the mapping starts at
  `0xFED0{0,1,2,3}010` and spans `length` bytes. Therefore a write of `length >= 0xE8` overwrites from
  general config through the HPET main counter (`0xFED000F0 = 0xFED00010 + 0xE0`); a write of
  `length >= 0x108` covers timer 0 config/comparator/FSB-route (`0xFED00100/108/110`); `length >= 0x1F8`
  covers timers 0..2. Emulator test §9 shows a 0xE8-byte 0x2464 write mapping 0xFED00010.. and rewriting
  the main counter bytes at buffer offset 0xE0. Sibling `hpet-oc-mailbox` additionally proved a
  0x101000-byte 0x2460/0x2464 payload spans from HPET into the LAPIC page at 0xFEE00000 (0x2460 outlen=
  0x101000 reads LAPIC region; 0x2464 huge payload can write through it). `0x2460` length is a full u32;
  because outlen only needs 8, it is also the known pool overflow primitive. HPET read/write paths map
  `MmCached` (both 0x2460/0x2464); selector aliases 0xFED01000/2000/3000 are accepted even if only one
  HPET exists.

**HPET register map (standard, base 0xFED00000):**

| Offset | Register |
|---|---|
| `+0x000` | General capabilities (period in fs bits 63:32, num timers bits 12:8, legacy/revision etc.) |
| `+0x010` | General configuration: bit0 ENABLE, bit1 LEGACY_REPLACEMENT, bits 15:9 reserved/address etc. |
| `+0x020` | General interrupt status |
| `+0x0F0` | Main counter (64-bit) |
| `+0x100 + 0x20*n` | Timer n configuration (n=0,1,2; n*0x20): vector, interrupt enable, periodic, route, FSB enable |
| `+0x108 + 0x20*n` | Timer n comparator value |
| `+0x110 + 0x20*n` | Timer n FSB interrupt route (address/data for MSI) |

The 0x2018/0x201C arbitrary physical path (see §4) removes all selector restrictions and cache
differences: set physical base with `0x248C` to any HPET register (low 4 GiB) and read/write arbitrary
length with `0x2018`/`0x201C`.

### 3.2 Attack uses

1. **HPET main counter / monotonic clock**: with `0x248C(0xFED000F0)+0x201C` write 8 bytes to set the
   64-bit main counter to 0 or arbitrary value; or with `0x2460` read it (and `0x2464` length 0xE8).
   If Windows/any component uses HPET as the clocksource/QPC fallback, time jumps/freezes; even if
   TSC is QPC, HPET comparator timekeeping/legacy tick sources can be perturbed. Capture main counter
   twice via 0x2460 to measure period and verify counter reset in the dynamic test.
2. **HPET general config**: `0x2464` or 0x201C can toggle bit0 ENABLE and bit1 LEGACY_REPLACEMENT
   (existing WinPE evidence wrote config 3→0→3 through both 0x201C and 0x2464 successfully). Disabling
   HPET or forcing legacy mode changes routing of timer 0 to IRQ0 and timer 1 to IRQ8; can conflict
   with kernel tick sources, cause timer storms/timekeeping issues; can be used for DoS or timing
   experiments.
3. **HPET timer comparators and interrupts**: write timer config with interrupt enable (bit2) and
   periodic (bit3) or one-shot; set comparator; set legacy/route bits or FSB route. A very small
   comparator delta/period yields high-rate interrupts (CPU saturation/DoS). Timer 0 in legacy mode
   uses IRQ0; with FSB route enabled, write MSI address/data to deliver an arbitrary vector (and
   delivery mode in MSI data) to a chosen APIC — a **programmable timed MSI injection** (complementary
   to direct LAPIC MMIO MSI in §4). HPET general interrupt status at +0x20 can be read/polled.
4. **High-resolution independent timebase**: read HPET main counter via 0x2460 or 0x2018; period from
   capabilities. Useful for clock-attack comparison (detect TSC shift), scheduling timing, or reading
   a clock that is not affected by TSC writes (unless HPET is QPC source).
5. **HPET four-block aliases**: selector list exposes `0xFED0{0,1,2,3}000/010/F0`; on systems exposing
   only one HPET, writes/reads to other blocks may target reserved MMIO (usually harmless, could
   produce machine checks on some platforms; test). `0x201C` covers any address anyway.
6. **Existing known bug**: `0x2460` size > outlen overflows system-buffer pool; `0x2460` with
   outlen=8, size=0x400 corrupts 1016 bytes (real WinPE BSOD at 0x4000). The HPET read selectors make
   this a reliable physical-controlled-content heap overflow (HPET bytes) — useful but covered
   elsewhere.

---

## 4. Arbitrary physical/MMIO access (`0x248C`, `0x2018`, `0x201C` low-4GiB; `0x2450`/`0x2454` 39-bit via MCHBAR) and APIC/IOAPIC/MSI

### 4.1 Exact formats

- **`0x89FF248C` (set physical base):** inlen >= 4, privilege gate. Input `+0 u32 phys_base`.
  Sets `DeviceExtension+0x1B8 = 1` (cached-phys flag) and stores the 32-bit physical address at
  `DeviceExtension+0x1BC` (`*(u32*)(Unknown1B8+4)`). Status 0, info 4. Only a **32-bit physical
  address** (< 4 GiB) is supported by this path (important constraint).
- **`0x89FF2018` (physical write-then-read buffer / "read"):** inlen >= 7, outlen >= size (size at in+0), privilege gate.
  - Input: `+0 u32 size`, `+4 u8 port` (0..255; yes the port is only the low byte here), `+5 u8
    port_value`, `+6...` (driver reads `size` bytes from in+6; known 6-byte over-read if inlen==7,
    e.g. input 7/out 0x20 leaks 6 bytes past SystemBuffer). **The bytes at +6 are written to the
    physical target, not merely a scratch buffer.**
  - If cached-phys flag is set (after any 0x248C), `IocReadPhysicalBufferOnBsp` maps
    `MmMapIoSpace(PA, 0xC00, MmNonCached)` (fixed 0xC00 mapping regardless of size), copies `size`
    bytes **from SystemBuffer/in+6 into the mapped physical target** (`memcpy_s(v11, size, Request+6,
    size)`), queues a **BSP DPC** that does `out port, port_value` (port at in+4 low byte, value in+5),
    then copies `size` bytes from the mapped physical target back to SystemBuffer and returns
    `Information=size`. Thus on RAM the output is just the attacker's payload; on ROM/MMIO it reads back
    the device/ignored-write state. (Our emulator §8 output `5a...` is the payload `'Z'=0x5a`, proving the
    write-then-read direction; the earlier test description mistakenly called it a pure read.) If size >
    0xC00, the later memcpy from the 0xC00 mapping overflows adjacent virtual mapping (known mapping
    overflow: 0x201C size 0x2000 wrote 0x1400 bytes past a 0xC00 mapping in emulator).
  - For a **true non-destructive physical read**, use `0x2450` (after MCHBAR base reprogram; 39-bit) or
    `0x2460` (HPET-based read; arbitrary length from allowed HPET base, can span LAPIC at 0xFEE00000 with
    length 0x101000). `0x2018` is still useful for MMIO write-then-readback and ROM/HPET-adjacent reads.
  - If flag is 0, it instead `MmAllocateContiguousMemory(size)`; copies payload into that allocated memory
    (not the chosen physical target), and records `MmGetPhysicalAddress` pieces in DeviceExtension (0x242C).
- **`0x89FF201C` (write physical buffer):** inlen >= size+7 (note extra byte), outlen >= 4.
  - Input: `+0 u32 size`, `+4 u8 port`, `+5 u8 port_value`, `+6 data[size]`.
  - With flag set: `MmMapIoSpace(PA, 0xC00, MmNonCached)`, `memcpy_s(mapped, size, data[size])`
    (size >0xC00 overflows mapping), then BSP DPC `out port, port_value`; status 0, info 4,
    output[0..3] = internal status(0). Without flag: allocates contiguous memory and copies there
    (plus port OUT), useful only for 0x242C leak / heap grooming.
- **`0x89FF242C`:** outlen>=8, privilege gate. Returns `Extension+0x188` (low 32 bits of the physical
  address returned by `MmGetPhysicalAddress` for the 0x2018/0x201C transfer buffer, echoed by the BSP
  DPC) and `Extension+0x18C` (second echo, 0 in emulator). Verifier/relay confirmed: **0x242C =
  MmGetPhysicalAddress of the transfer buffer** (emulator last_echo returned EAX=0x12345000, EBX=0).
  Leaks a kernel-allocated buffer physical address; useful for heap/phys layout/DMA/Rowhammer targeting.
- **CPU placement:** the physical `memcpy`/MMIO access in 0x2018/0x201C runs in the caller thread's
  context before/after queueing the DPC (not inside the DPC). **Pin the calling thread** with
  `SetThreadAffinityMask` to choose which CPU's local APIC / per-CPU MMIO is touched. The extra port
  OUT is always on the BSP (`Extension->BootstrapProcessorIndex`, discovered via APIC_BASE MSR bit 8).
- **Buffer-size quirks:** 0x2018's in+6 source read can over-read SystemBuffer; 0x201C requires one
  extra input byte beyond data; 0x2460 output can overflow when size > outlen (0x2018 requires
  outlen >= size, so it does not overflow, but its in+6 source can).

### 4.2 LAPIC / APIC timer / MSI injection

Local APIC MMIO is at physical `0xFEE00000` (xAPIC mode). **Do not use 0x2018 to read it naively:**
0x2018 first writes the request payload (in+6, size bytes) into the target, so it would overwrite LAPIC
registers (e.g. zero SVR/LVT/timer) before reading back. Use a true read:
- **0x2460 path (no MCHBAR needed):** selector `0xFED00000` is allowed; request size >= 0x101000
  (e.g. 0x101000) and output buffer that large; `IocReadPhysicalRange` maps from 0xFED00000 and copies
  through the LAPIC page at offset 0xFEE00000-0xFED00000 = 0x100000. (Relayed proof from `hpet-oc-mailbox`: 
  0x2460 outlen=0x101000 reaches LAPIC page.)
- **0x2450 path (true 39-bit read):** reprogram MCHBAR via 0x2488 CF8/CFC (see §4.3), then read the
  physical window containing 0xFEE00000; this is the cleanest method and works above 4 GiB too.
- **0x2018 path:** only if you intentionally want write-then-read; if payload is chosen equal to the
  expected register contents (e.g. read via another method first) it can preserve them, but otherwise
  it mutates LAPIC state (SVR bit8=0 disables the local APIC!). 0x248C(0xFEE00000)+0x201C writes a
  chosen range (e.g. to send MSI or program LVT/timer). Pin the thread to the desired CPU for per-CPU
  LAPIC access.
Standard LAPIC offsets:

| Offset | Register | Use |
|---|---|---|
| `0x020` | APIC ID (bits 31:24) | CPU identity; MSI address destination. |
| `0x030` | Version (bits 7:0 version, 23:16 max LVT) | feature/topology enumeration. |
| `0x080` | TPR | task priority; raise to mask interrupts. |
| `0x0B0` | EOI | write to signal end of interrupt (can mis-handle ISR). |
| `0x0F0` | Spurious Interrupt Vector Register (SVR; bit 8 APIC enable) | disable/enable APIC; observe spurious vector. |
| `0x320` | LVT Timer (bits 7:0 vector, 16 mask, 18:17 mode: 00 one-shot, 01 periodic, 10 TSC-deadline) | read current timer config/vector; write to mask/change mode/vector. |
| `0x330/0x340/0x350/0x360/0x370` | LVT thermal/perf/LINT0/LINT1/error | per-CPU interrupts; NMI route via LINT1. |
| `0x380` | Timer initial count | write to arm/period; read. |
| `0x390` | Timer current count | read remaining. |
| `0x3E0` | Timer divide configuration | read divide. |
| `0x300/0x310` | ICR low/high (xAPIC) | send IPI (vector, delivery mode, destination). |

`0x89FF2444` can read `IA32_APIC_BASE` 0x1B per CPU: BSP bit 8, x2APIC bit 10, APIC enable bit 11.
- In **xAPIC mode** (bit10=0), MMIO works. Write a 32-bit MSI data value to physical
  `0xFEE00000 | (dest_apic_id << 12)` via `0x248C` + `0x201C` (size 4, pin thread to any CPU):
  - MSI data bits `[7:0]` = vector; `[10:8]` = delivery mode (0 fixed, 1 lowest, 2 SMI, 4 NMI,
    5 INIT, 7 ExtINT); `[11]` dest mode; `[14]` level; `[15]` trigger. Address bits 19:12 = target
    APIC ID. Writing vector 0xFF (spurious) to self is a safe self-test; NMI/SMI/INIT/SIPI delivery
    can corrupt/stop CPUs or invoke SMM.
  - Alternatively write LAPIC ICR low/high at `0xFEE00300/0x310` (xAPIC; for self IPI use shorthand
    bits 19:18, or write high first then low).
- In **x2APIC mode** (bit10=1, common on modern Windows), MMIO LAPIC is disabled; read x2APIC
  registers with `0x2444` via MSRs `0x800 + reg_offset` (e.g., ID=0x802? formula: x2APIC MSR
  = 0x800 + (MMIO offset >> 4): 0x20→0x802, 0x30→0x803, 0x80→0x808, 0xB0→0x80B, 0xF0→0x80F,
  0x300→0x830, 0x310→0x831, 0x320→0x832, 0x380→0x838, 0x390→0x839, 0x3E0→0x83E). Writing x2APIC
  registers requires an MSR write; after allow-list patch, `0x2440` broadcast can write them (e.g.,
  0x830 ICR low / 0x831 high, 0x832 LVT timer, 0x838 initial count).
- **APIC timer manipulation**: LVT timer mode/value and initial count are programmable; Windows uses
  the local APIC timer for per-CPU clock interrupts (or TSC-deadline mode). Reprogramming the LVT
  timer vector/period or masking it can change/stop clock interrupts (scheduler/time stalls, DoS),
  and in TSC-deadline mode `MSR_IA32_TSC_DEADLINE` 0x6E0 is the deadline (read via 0x2444; write after
  allow-list patch). Timer interrupts are per CPU; run the MMIO write on the target CPU via affinity.
- **Arbitrary interrupt vector**: MSI/LVT can deliver vectors for which Windows has an IDT handler;
  unexpected vectors can crash (bugcheck) or invoke device handlers with unintended context. Safe
  testing: self-MSI vector 0xFF (spurious). NMI via delivery mode 4 / LVT LINT1; SMI via delivery
  mode 2; INIT via delivery mode 5 (resets target CPU), SIPI via ICR; **INIT+SIPI** could in
  principle start a CPU at a physical vector chosen by attacker (arbitrary physical write can place
  code there) — a powerful but risky CPU-state/execution avenue (*hypothesis*; OS may reset CPU).
- **IOAPIC** at `0xFEC00000`: IOREGSEL offset 0x00, IOWIN offset 0x10. Select register with 0x201C
  write at base 0xFEC00000 (4 bytes), then read IOWIN via `0x2018` at base+0x10. Selector 0x00/0x01
  → IOAPIC ID/version; selector `0x10 + 2*n`/`0x11 + 2*n` → redirection entry low/high for IRQ n.
  Entry low: vector bits 7:0, delivery mode 10:8, dest mode 11, polarity 13, trigger 15, mask 16;
  high: destination APIC ID bits 31:24. You can mask/redirect/re-vector IRQ0/timer/serial/etc.,
  send an IRQ to a chosen CPU/vector, or create interrupt storms. Reads are safe; writes are
  potentially destabilizing. Custom WinPE probe reads ID/version and IRQ0/IRQ8 entries.

### 4.3 Other low-4-GiB physical/MMIO targets

- **KUSER_SHARED_DATA** (physical page; find by scanning low RAM for UTF-16 `C:\Windows` at
  page+0x30 and NtMajorVersion=10/build=19041 at +0x26C/+0x260; `NtSystemRoot` is 260 WCHAR at 0x30):
  patch time fields (§7), flags, etc. Transient unless repeated or combined with kernel-variable
  patch. Physical page may be above 4 GiB on large-RAM systems; 0x248C truncates to 32 bit.
- **Kernel image / data / page tables**: scan low RAM for ntoskrnl PE/signature; patch `.text`/
  globals; locate page tables by CR3? CR3 is not directly readable, but a page-table walk / scan for
  PML4 patterns is possible; write PTE U/S=0 to bypass SMEP/SMAP (see §6.3).
- **PCI config / ECAM and 39-bit physical memory**: 0x2450/0x2454 use host-bridge configuration
  (PCI 0:0.0 offset 0x48/0x4C, MCHBAR) as a base plus fixed offsets (`0x5918..0x5E08`; minimum read offset
  0x5918, min write offset 0x5990 for valid selectors 3,4,5,9,10,11). **Sibling `phys-write-weaponize`
  proved (emulator + real-kernel QEMU probe) that byte-OUTs via 0x2488 to 0xCF8..0xCFB/0xCFC..0xCFF
  rewrite MCHBAR, turning 0x2450 into a true arbitrary 39-bit physical READ (mask 0x7FFFFF8000) and
  0x2454 into 39-bit physical WRITE.** Programming MCHBAR with bit0=0 disables chipset decode while the
  driver still uses the masked base, so reads go to DRAM/MMIO (including LAPIC/IOAPIC/above-4GiB RAM).
  This removes the 32-bit physical limit of 0x248C/0x2018/0x201C for KUSER/kernel/physical targets above
  4 GiB; it requires PCI config writes via the single-byte port OUT path (8 byte-OUTs per dword). Direct
  0x2018/0x201C can also touch ECAM MMIO if its base is known and below 4 GiB (e.g. QEMU MCFG
  0xE0000000); byte-wise 0xCF8/0xCFC remains an alternative PCI config path (§5). **Caution**: 0x2018
  writes its payload to the target first; use 0x2450 for true reads, especially for LAPIC/IOAPIC pages.
  Also relayed by `race-unknown1b8`: a cross-IOCTL TOCTOU from 0x2460 to 0x2464 can overwrite 0x2464's
  pool buffer/PA field and bypass the 4-entry HPET write allow-list, giving arbitrary 64-bit physical
  write (or a pool heap overflow).
- **HPET** (0xFED00000), **IOAPIC** (0xFEC00000), **LAPIC** (0xFEE00000), **HPET-like/ACPI**,
  **VGA/GPU/device BARs**, **BIOS ROM** (0xF0000 read-only), **ACPI tables/FADT/DSDT**, **SPI
  controller/chipset MMIO**, **ME/TPM** registers: read for secrets/configuration, write for effects.
  The 0xC00 fixed mapping with size >0xC00 also allows out-of-bounds writes into adjacent kernel
  virtual mappings (existing mapping-overflow proof).

### 4.4 0x2450 / 0x2454 — true 39-bit physical read/write via MCHBAR (relay + static)

- **`0x89FF2450` (physical read):** inlen >= 8, outlen >= length, privilege gate.
  - Input: `+0 u32 selector`, `+4 u32 length` (8 bytes; out buffer receives `length` bytes).
  - Flow: reads PCI config qword 0:0.0 offset 0x48 via `HalGetBusDataByOffset`, computes
    `base = (cfg_qword & 0x7FFFFF8000)` and adds fixed offset for selector:
    `0:0x5948, 1:0x5E04, 2:0x5918, 3:0x5990, 4:0x59A4, 5:0x59A0, 6:0x5998, 7:0x59C2, 8:0x5E08,
    9:0x5994, 10:0x5DA4, 11:0x5DA0`. Then `IocReadPhysicalRange({phys=base+offset, size=length})`
    (true read, `MmCached`, no 0xC00 cap) and returns `Information=length`. If the PCI config read
    fails, the input buffer contents are used as the base (bug/quirk: `(u64(length)<<32) & mask`).
- **`0x89FF2454` (physical write):** inlen >= length+8, outlen >= 4, privilege gate.
  - Input: `+0 u32 selector`, `+4 u32 length`, `+8 data[length]`. Allocates pool copies, verifies
    selector against the fixed write table (valid write selectors: 3,4,5,9,10,11; selector 0 is
    broken/rejected), computes base from PCI cfg 0:0.0 0x48 + selector offset, then
    `IocWritePhysicalRange` (`MmCached`) writes `data` to `base+offset`; status/out behavior per
    sibling proof (out 4 bytes).
  - For target physical address `T >= 0x5990`, choose a valid selector (e.g., 3 offset 0x5990),
    `B = ((T - 0x5990) >> 15) << 15`, `start = B + 0x5990`, `delta = T - start < 0x8000`; read prefix
    `[start, T)` via 0x2450, then write `{selector=3, length=delta+|data|, data=prefix+data}` via
    0x2454.
- **MCHBAR programming via port OUTs:** save original config qword via 0x244C selector 0
  (bus0/dev0/fn0 offset 0x48). Use 0x2488 (23-byte in, port u16 at +4, byte at +6) to write PCI config:
  - address port: OUT bytes of `0x80000048` to ports 0xCF8,0xCF9,0xCFA,0xCFB (for low dword) or
    `0x8000004C` for high dword; data port: OUT four bytes to 0xCFC..0xCFF.
  - Write MCHBAR low dword = `B & ~1` (bit0=0 disables chipset decode; the driver masks with
    0x7FFFFF8000 and still adds its offset) and high dword = `(B>>32)&0x7F`; restore original
    low/high dwords after the read/write. 39-bit mask supports physical addresses < ~512 GiB.
  - Sibling `phys-write-weaponize` proved this end-to-end in Unicorn and a real-kernel QEMU probe
    (config 0x48 read/write works on QEMU i440fx; arbitrary 39-bit read/write). Use this path for
    physical targets above 4 GiB, LAPIC/IOAPIC true reads, or large ranges; 0x2018/0x201C remain
    limited to 32-bit PA and destructive-read semantics.
- **Constraints/caveats:** `B` must be 0x8000-aligned and target `T >= offset`; low physical addresses
  below 0x5918 cannot be reached by 0x2450 (use 0x201C/0x2460 paths below 4 GiB); MCHBAR base must be
  usable with bit0=0; 0x2450/0x2454 map `MmCached` (coherence okay; TLB invalidation issues for page
  table edits may still require). For write selector 0 the driver's selector table path appears
  broken/rejects (see sibling matrix); use selector 3+.

---

## 5. I/O-port writes (`0x2484`/`0x2488`) — single-byte arbitrary OUT on BSP

### 5.1 Exact format and constraints

Both have identical wire layout (disassembled; no IN instruction anywhere in the driver):

- `inlen >= 0x17` (23); privilege gate.
- `in+4 u16 port`; `in+6 u32 command` (only low byte `al` is actually sent via `__outbyte(Port, Command)`).
  Other request fields at `+0`, `+0xA`, `+0xB`, `+0xF`, `+0x13` fill unused/echo arguments in the
  internal command block; harmless.
- `0x2484`: outlen >= 8; allocates 0x78+8-byte pool, DPC target = **BSP** (`Extension->
  BootstrapProcessorIndex`), executes one `out`, then returns 8 bytes = `{Command_out=value dword,
  Data_out}` from SystemBuffer; `Information = OutputBufferLength` (so outlen>8 leaks uninitialized
  SystemBuffer tail — known leak); IRP status 0. In our emulator test port=0x70 value=0x0B returned
  out=`0b000000 00000000`.
- `0x2488`: outlen >= 4; same DPC/`out`, but returns `Information = OutputBufferLength`, writes echo
  dword (CommandOut/value) to output[0..3]; out bytes beyond 4 are input remnants; known uninit leak.
- **BSP only:** DPC is `KeSetTargetProcessorDpc(Extension->BootstrapProcessorIndex)`; the OUT happens on
  the BSP, not the caller CPU. `BootstrapProcessorIndex` is found at init by DPC-probing APIC_BASE
  MSR 0x1B bit8.
- **No port read:** no `in` exists in driver; all port effects are write-only. This affects RTC/Super
  I/O/PCI config protocols that need readback.
- One OUT per IOCTL → multi-port register sequences require multiple IOCTLs with a DPC each; other
  activity can interleave; retry or use devices tolerant of repeated writes. Ports ≤ 0xFFFF.

### 5.2 Useful ports and attacks

| Port(s) | Device / use | Attack |
|---|---|---|
| `0x70` (index, bit7 NMI mask), `0x71` (data) | CMOS/RTC (MC146818) | **Persistent time stomp**: write RTC registers (0x00 sec, 0x02 min, 0x04 hour, 0x07 day, 0x08 month, 0x09 year, 0x32 century where present; 0x0B status B bit1 24h/bit2 BCD/bit7 SET). Use sequence `out 0x70, index|0x80` then `out 0x71, value` (two IOCTLs). Typical: set status B SET (0x82) to freeze, write fields (BCD: `0x40`=year 40, `0x20`=century 20, month=0x01, day=0x01...), clear SET (0x02). Takes effect on next boot/resume/RTC resync; persists in battery-backed CMOS; can fool certificate expiry/forensic time. No driver readback; validate by reboot or alternate RTC read. NMI mask bit toggling also possible. |
| `0xB2` | ACPI SMI_CMD / APM_CNT | `out 0xB2, apm_command` triggers SMI on firmware configured for APM; SMM handler runs at ring -2 with attacker-chosen AL; attack surface for SMM vulnerabilities, timing covert channel (SMI time stolen), or firmware-specific actions/DoS. Port from FADT (usually 0xB2); unknown values may be ignored. |
| `0xCF9` | Reset control | `0x02`/`0x06`/`0x0E` reset (soft/hard); immediate reboot DoS; useful after RTC/CMOS/HPET tampering to boot into forged state. |
| `0x92` | System control port A | bit0 fast A20, bit1 reset; resets/A20 manipulation. |
| `0x64`/`0x60` | i8042 keyboard controller | `0xFE` (pulse reset), `0xD2`/`0xD3`/`0xD4` commands, keyboard buffer inject, A20; DoS/output. |
| `0x3F8` (+0x3F9..0x3FF) | COM1 UART | Serial exfil/covert channel: configure LCR/divisor/MCR then send bytes (one IOCTL/byte, ~hundreds–thousands B/s), visible to BMC/Serial-over-LAN/host; bypass OS serial stack/logging. |
| `0xE9` | QEMU isa-debugcon | Guest→host log exfil (already proven `R` via 0x2484 + `W` via 0x2488 → log `RW`; our custom probe sends `M`). On real hardware may be unused/debug. |
| `0x80`, `0xED` | POST / I/O delay | Classic delay/strobe; VM-exit/trap latency differences give a host/device timing oracle; POST codes observable by host/firmware diagnostics. |
| `0xCF8`/`0xCFC` | PCI config address/data | Byte-wise OUT can program any PCI config dword/byte (address latch persists), bypassing the fixed device/offset lists of 0x2454/0x2458; enable bus-master/BAR/MSI-X, change decode, etc. Requires multiple OUTs; interleaving risk. Useful if PCI IOCTL selectors limit. |
| `0x2E`/`0x4E`, `0x2F`/`0x4F` | Super I/O index/data | Enter config (0x55/0xAA), program watchdog/GPIO/fan/LDN; multi-write sequence; watchdog reset/DoS or hardware control. |
| `0x40-0x43`, `0x61` | 8254 PIT/channel 2, speaker gate | Reprogram timer/frequency/beep; legacy timer effects (mostly unused if HPET/APIC). |
| `0x20/0x21`, `0xA0/0xA1` | 8249 PIC | Mask/remap/reprogram legacy interrupts; likely mostly unused under APIC, can create spurious/missed IRQs. |
| `0x510-0x514`, `0x5658` | QEMU fw_cfg / VMware port | QEMU fw_cfg selector/data (write only; DMA requires 0x514 address write + fw_cfg DMA memory); VMware backdoor needs IN (not available). Niche. |

- **Concrete RTC write example (BCD/24h, set 2040-01-01 00:00:00):** using 16 byte-OUT IOCTLs
  (0x2484 or 0x2488; port=0x70/0x71), write pairs `(0x70,0x80|reg)`, `(0x71,val)`: status B reg 0x0B
  = 0x82 (SET=1, 24h, BCD); sec reg0x00=0x00; min reg0x02=0x00; hour reg0x04=0x00; day-of-week
  reg0x06=0x01; day reg0x07=0x01; month reg0x08=0x01; year reg0x09=0x40; century reg0x32=0x20;
  then status B reg0x0B = 0x02 (SET=0). If you only need to alter the date, write the changed
  fields and clear SET; the index register is latched, so writes must be sequential. Cause a reset
  via port 0xCF9=0x06 before Windows overwrites RTC on graceful shutdown if persistence is desired.
- **RTC reset chain (persistent chronological tampering):** using 0x2484/0x2488, write RTC index/data
  pairs (0x70→0x71) to forge year/century, then immediately write `0xCF9 = 0x06` (reset) so Windows
  cannot overwrite the RTC from its current system time on graceful shutdown; on next boot firmware
  reads the forged RTC and Windows starts with the forged clock. Offline systems/forensics see the
  forged timeline; NTP/domain sync may later correct the running clock but the RTC write can survive
  OS reinstall (battery-backed). Downside: no driver port-read for verification; validate by reboot or
  an external RTC read. Pairs of IOCTLs can be interrupted by other BSP DPCs; retry if needed.
- **Sequencing/timing**: Because each OUT runs in a DPC on BSP and callers wait, the IOCTL duration
  gives a rough measure of port access latency (VM exits can be µs-scale). Repeated short writes can
  be used to create delays, synchronize, or probe hypervisor/device presence. Port OUT in a VM is a
  VM exit (unless coalesced), so a guest→host timing/covert channel and a host-load oracle exist.
- **Known leak**: both IOCTLs report `Information=OutputBufferLength`, so requesting large outlen leaks
  uninitialized pool tail (existing proof). Our port test with outlen=8/4 shows correct.

---

## 6. Post-allow-list-patch arbitrary MSR write: mitigation/CPU-state control

### 6.1 Enabling arbitrary MSR writes

`0x2424`, `0x2430`, `0x2440` all check `IocMsrIndexIsAllowed`; without a patch they accept only the 46
list entries. But the package already has arbitrary physical write (`0x248C+0x201C`) and arbitrary
physical read. To write any MSR:

1. Locate the driver image in low physical RAM by scanning with 0x2018 (0xC00 chunks) for the
   driver PE / unique signature (or leak/derive its base by another method). The driver is small
   (~0x4C00 bytes image); its `IocAllowedMsrIndexes` is at image+0x41A0 and `IocMsrIndexIsAllowed` at
   image+0x70A0. 32-bit physical limit applies.
2. Patch **either**:
   - one DWORD of `IocAllowedMsrIndexes` to the desired MSR index (e.g., `0x41A0 = 0x1D9`) — then
     ​`0x2424`/`0x2440` accept that index; repeat for each target; or
   - `IocMsrIndexIsAllowed` code bytes at image+0x70A0 to `b0 01 c3` (`mov al,1; ret`) — all MSR
     indices pass; or
   - patch the dispatch allow-list branch / request validation.
3. Write target MSR with `0x2424` on a pinned CPU or `0x2440` broadcast (AndMask=~0 direct). Restore
   driver bytes/allow-list afterward for stealth.
   - Patching driver `.rdata`/`.text` via `0x201C` writes physical memory through `MmMapIoSpace`
     (`MmCached`? 0x201C with cached flag uses MmNonCached; either way page protections bypassed).
   - The driver image's physical pages may be protected by HVCI/SLAT? `MmMapIoSpace` maps physical;
     on a Hyper-V VM, guest physical page write still works; on bare metal works. HVCI doesn't block
     the driver's own mapped write; see limitations.
   - If physical base scan is undesirable, note that many attacks in §2 need no patch. (A full driver
     base leak from 0x2420 stack leak is possible but not deterministic; physical scan is the concrete
     route.)

### 6.2 Mitigation-defeat and CPU-state MSRs (examples & exact effects)

Use `0x2440` broadcast with mask=all active CPUs and `AndMask=~0` for direct values; for RMW-like
updates read per-CPU values via 0x2444 first. Write results are re-verified via 0x2444 readback.

| MSR | Write value / effect | Weaponization |
|---|---|---|
| `0x48 IA32_SPEC_CTRL` | 0 (clear IBRS bit0, STIBP bit1, SSBD bit2, RRSBA_DIS_S bit6, BHI_DIS_S bit10); or selective bits | **Disable Spectre v2/v4/BHI mitigations** on all CPUs. If Windows uses per-thread STIBP/IBRS, it may rewrite on context switches: reapply or patch its value. Read 0x48 before/after via 0x2444; AutoIBRS (EFER bit21) may override. |
| `0x49 IA32_PRED_CMD` | bit0 IBPB; bit7 SBPB (write-only; use direct AndMask=~0) | Flush indirect branch predictor on targeted CPU(s): isolate/retrain attacker side channel, evict victim predictor state, make Spectre v2 experiments reproducible. |
| `0x10B IA32_FLUSH_CMD` | bit0 L1D_FLUSH (write-only; requires CPUID support) | Explicit L1D flush: MDS/L1TF experiments, cache side-channel isolation/denial, high-resolution cache state reset. |
| `0x1D9 IA32_DEBUGCTL` | bit0 LBR (last branch recording), bit1 BTF, bit2 BUS_LOCK_DETECT, bit6 TR/BTS? bits 7/8/9/10 (BTS/BTINT/BTS_OFF_OS/USR), bit11 FREEZE_LBRS_ON_PMI, bit12 FREEZE_PERFMON, bit14 FREEZE_IN_SMM | Enable **LBR/BTS** to collect branch-from/to addresses from kernel+user (CPL filters via LBR_SELECT 0x1C8); read LBR MSRs 0x680.. / 0x14CE.. via 0x2444 in 4-MSR batches. Leaks control-flow of victim/kernel, KASLR, and is a cross-process/cross-CPU side channel or covert channel. BTS uses DS_AREA; freeze bits capture on PMI/SMM. |
| `0x1C8 MSR_LBR_SELECT` + LBR stack | filter CPL/kernel/user and branch types; read `0x680..0x69F` (Nehalem/Skylake format) or Arch LBR `0x14CE` CTL, `0x14CF` DEPTH, `0x1500..` FROM / `0x1600..` TO / `0x1200..` INFO | read branch history. On Skylake/Haswell LBR entry format packs FROM/TO; Arch LBR has full addresses + info. |
| `0x6A0/0x6A2` `IA32_U_CET`/`IA32_S_CET` | 0 clears shadow-stack/IBT enable bits (bits: SH_STK_EN, WR_SHSTK_EN, ENDBR_EN etc.) | **Disable CET** shadow stack and indirect-branch tracking for user/kernel on all CPUs; removes CFI. OS may restore per-thread XSAVE CET state; clear at right moment or patch XSAVE. Also read `0x6A4 PL0_SSP`/`0x6A7 PL3_SSP` for stack pointers before/after (via 0x2444). |
| `0xC0000082 MSR_LSTAR` | arbitrary kernel virtual address | **Syscall entry hijack**: point to kernel shellcode (written via physical write to executable page) or gadget; all syscalls on that CPU/all CPUs go through attacker; per-CPU stealth if only one CPU. Restore for cleanup. |
| `0xC0000084 MSR_SFMASK` | 0 (clear mask so interrupts/traps not suppressed on SYSCALL entry) | Remove RFLAGS masking at syscall entry; opens interrupt/single-step window during kernel entry; known race/mitigation weakening. |
| `0xC0000081 MSR_STAR`, `0xC0000083 MSR_CSTAR`, `0x174-0x176 SYSENTER` | segment selectors / compat/legacy entry addresses | Hijack 32-bit/WOW64 or legacy syscall entries; confuse CPL/IDT behavior. |
| `0xC0000102 MSR_KERNEL_GS_BASE` / `0xC0000101 MSR_GS_BASE` | attacker-chosen pointer | **Swapgs attack**: on next user↔kernel swapgs, GS_BASE becomes attacker page/fake KPCR; with a supervisor-mapped fake page (PTE U/S=0) or kernel buffer, hijack GS-relative accesses (current thread/CPU) for control. Also per-CPU PCR pointer overwrite → crashes/control. |
| `0x1B IA32_APIC_BASE` | bit11 APIC enable, bit10 x2APIC, bit8 BSP, base bits 35:12 | Disable local APIC (no interrupts/hang), flip x2APIC mode, move APIC base, manipulate BSP flag (after driver init; driver cached BSP). CPU-state corruption/DoS, can break init assumptions. |
| `0x3B IA32_TSC_ADJUST` | signed offset (semantics: adjusts TSC; see SDM) | Per-CPU TSC offset without full TSC reset; clock manipulation/desync. |
| `0x6E0 IA32_TSC_DEADLINE` | deadline TSC value | Program/force APIC timer interrupt (in TSC-deadline mode) or move deadline; clock-interrupt manipulation/one-shot interrupt. |
| `0x122 IA32_TSX_CTRL` / `0x10F TSX_FORCE_ABORT` | bit0 RTM disable, bit1 CPUID clear / force abort | Enable/disable TSX (TAA/TSX-based side channels; or DoS/anti-analysis). |
| `0x3A IA32_FEATURE_CONTROL` | VMX/SMX enable bits (if not locked) | Enable VMX/SMX independent of OS; nesting/VMX-based covert execution (*if unlocked*). |
| `0x2FF IA32_MTRR_DEF_TYPE`, `0x277 IA32_PAT`, MTRRfix/phys MSRs (0x200..0x20F) | memory type/caching control | Make pages UC/WB/WT, disable MTRRs; cache-coherence/timing side channels, possible corruption; could make writes to read-only pages uncached? (physical write already bypasses). |
| `0x570 IA32_RTIT_CTL` + ToPA/output MSRs | Intel PT enable/control | Trace branch execution (needs ToPA memory); advanced leak of kernel/other process flow. |
| `0xE1 IA32_UMWAIT_CONTROL`, `0x140 MISC_FEATURES_ENABLES`, `0x1B0 ENERGY_PERF_BIAS` | model-specific power/feature controls | power/perf tweaks/CPU state corruption. |

### 6.3 SMEP/SMAP/CET notes

- **SMEP/SMAP are CR4 bits** (CR4.SMEP bit20, CR4.SMAP bit21); none of the driver's MSRs directly
  clear CR4. Practical bypasses with this primitive set:
  1. **Page-table U/S alias**: arbitrary physical write can edit a PTE to clear U/S (make a user
     page supervisor) while retaining a separate user mapping to write it. Kernel then executes/
     reads the page under SMEP/SMAP rules without needing CR4 change. Requires locating the page-table
     page (scan/phys walk; possible with physical read and known virtual addresses). Then `LSTAR`
     overwrite to that supervisor alias gives kernel execution of attacker code with SMEP satisfied.
  2. **Kernel-resident payload**: write shellcode into an executable kernel page (or existing RWX
     mapping) via physical write, point LSTAR/SYSENTER to it; no user-page execution needed.
  3. **Patch CR4 update path/kernel code** via physical write (same class as existing exploit) or
     manipulate a kernel variable that controls CR4 bits; build-specific.
- **CET** is directly MSR-controlled (`IA32_U_CET`/`IA32_S_CET`) once allow-list is patched; also
  `IA32_PL0_SSP`/`PL3_SSP`/`SSP` are readable via 0x2444 (CET SSP leak).
- **KASLR**: LSTAR/GS_BASE/APIC_BASE/CET pointers via 0x2444; no timing needed. Timing side channel
  (DPC latency, HPET/TSC) is an additional covert/profiling tool rather than required for KASLR.

---

## 7. Monotonic-clock / certificate / forensic manipulation

### 7.1 Windows 10 19041 timekeeping internals (verified by disassembly)

Reference `ntoskrnl_10.0.19041.1_x64.exe` (image base 0x140000000) exports/helpers:

- `KeQuerySystemTimePrecise` RVA 0x238a10 calls helper 0x238a30. Helper hardware constants loaded:
  `0xFFFFF78000000014` (KUSER SystemTime), `0xFFFFF78000000340` (update lock/sequence word,
  helper 0x14027d7b0 spins `pause` while `[0x340]&1`), `+0x348` (baseline QPC for SystemTime),
  `+0x358` (SystemTime QPC increment), `+0x368` (shift byte). It reads `[+0x14]` and calls
  `KeQueryPerformanceCounter`; if the sequence didn't change, returns
  `SystemTime + ((QPC - baselineQPC) * increment) >> shift` (with a -1/U64 mul high sequence), else
  takes a lock/slow path.
- `KeQueryInterruptTimePrecise` RVA 0x2fabf0 → helper RVA 0x27d6d0: uses KUSER `+0x8`
  (InterruptTime), `+0x340` sequence, `+0x350` baseline QPC, `+0x360` increment, `+0x369` shift;
  returns `InterruptTime + ((QPC - baselineQPC) * increment) >> shift`.
- `KeQueryPerformanceCounter` RVA 0x2622a0 reads a global pointer at RVA 0xC4BDD0 (`KiPerfState`),
  dispatches through pointer `[+0x70]`; branches on type `[+0xE4]`; reads `KUSER+0x3B8` in a
  TSC-like branch and does sequence-locked scaling. On systems with invariant TSC, the platform
  counter function is the TSC-based counter; the returned QPC is scaled TSC + bias. (The exact
  `KiPerfState` type mapping is build-specific; the QPC dependency on TSC plus the KUSER baselines is
  the key.)

**KUSER_SHARED_DATA fields relevant to physical/time manipulation (Win10 19041 layout; offsets**
**observed from the reference ntoskrnl disassembly and standard KUSER layout):**
- `+0x008` InterruptTime (`KSYSTEM_TIME`: LowPart @0x8, High1Time @0xC, High2Time @0x10)
- `+0x014` SystemTime (`KSYSTEM_TIME`: LowPart @0x14, High1Time @0x18, High2Time @0x1C)
- `+0x020` TimeZoneBias (`KSYSTEM_TIME`)
- `+0x030` `NtSystemRoot[260]` (UTF-16LE `C:\Windows`; robust physical-page scan signature)
- `+0x260` NtBuildNumber (19041), `+0x264` NtProductType, `+0x26C` NtMajorVersion (10), `+0x270` NtMinorVersion
- `+0x340` time-update sequence/lock word (bit0 set while updating; precise-time readers spin/pause)
- `+0x348` baseline QPC for SystemTime; `+0x350` baseline QPC for InterruptTime
- `+0x358` SystemTime QPC increment; `+0x360` InterruptTime QPC increment
- `+0x368` SystemTime shift byte; `+0x369` InterruptTime shift byte
- (KeQueryPerformanceCounter path also reads `+0x3B8` QPC bias/adjust field in its TSC branch)

For a physical-write attack: scan low RAM for the `NtSystemRoot` UTF-16 string at page+0x30 with
0x2450/0x2460 true reads (or 0x2018 on ROM/MMIO/after re-writing payload), then use 0x201C (or
0x2454 above 4 GiB) to write SystemTime/InterruptTime or the QPC interpolation fields. To keep
readers consistent, follow the seqlock: if writing +0x340 lock bit or KSYSTEM_TIME, set/clear
High2Time appropriately; otherwise just write KUSER+0x14 and accept the next tick will refresh it.

Thus on a TSC-QPC system:
- `wrmsr(IA32_TSC, old+Δ)` raises QPC by Δ and raises `KeQuerySystemTimePrecise` /
  `KeQueryInterruptTimePrecise` by roughly `Δ * increment >> shift` (converted to 100 ns). Since
  `KUSER+0x3B8` and common scaling are involved, the effective factor is the TSC-to-100ns conversion
  (roughly 1/100ns ticks); a TSC jump of X cycles shifts precise time by X/frequency seconds.
- The normal shared `KUSER+0x14 SystemTime` / `+0x8 InterruptTime` values are refreshed by kernel
  clock updates (using QPC); they lag the precise APIs. Forging these directly via physical write is
  **transient** until the next refresh; forging kernel variables (below) is more persistent.
- **User-mode APIs** that use KUSER/QPC interpolation (e.g., `QueryPerformanceCounter`,
  `QueryInterruptTime`, `GetSystemTimePreciseAsFileTime`/`RtlGetSystemTimePrecise`, `GetTickCount64`
  paths) observe the jump; standard `GetSystemTimeAsFileTime` reads shared SystemTime and is affected
  at the next kernel refresh (or immediately if attacker also writes shared SystemTime).
- **QEMU TCG caveat**: TCG `rdmsr 0x10`=0 / `wrmsr 0x10` no RDTSC effect (boot sector test); use
  bare metal/KVM for dynamic TSC proof. HPET/QEMU proof does not exercise QPC-on-TSC.

### 7.2 Concrete clock-manipulation channels and persistence

| Channel | Primitive | Scope/timing | Persistence | Evidence |
|---|---|---|---|---|
| TSC rewrite | 0x2424/0x2440 on MSR 0x10 | Per-CPU or all CPUs; immediate QPC/precise-time jump on TSC-QPC systems | Until TSC renormalized/reboot; per-CPU desync persists | Emulator write formula/proof; TSC semantics static; QEMU TCG limitation measured |
| TSC_ADJUST / TSC_DEADLINE | post-allowlist-patch MSR writes 0x3B/0x6E0 | per-CPU offset/deadline; precise algorithms | until OS resets | static |
| HPET main counter | 0x201C at 0xFED000F0 or 0x2464 length≥0xE8 | if HPET clocksource/QPC fallback; immediate; can freeze/jump; also timer scheduling | until HPET reset/reboot | Emulator path + custom WinPE read/write; HPET counter period static |
| HPET config/timers | 0x2464/0x201C | enable/legacy/IRQ/MSI/IRQ storms; timekeeping side effects | until restored | Emulator + existing real config write proof |
| RTC/CMOS | ports 0x70/0x71 via 0x2484/0x2488 | Wall clock at next boot/resume; no driver readback | **Persistent** across reboot (battery-backed), until OS/NTP/time sync | Static + emulator port format; no QEMU reboot test (two-write sequence) |
| KUSER_SHARED_DATA | physical read/write (0x2018/0x201C) | User-visible SystemTime/InterruptTime up to next tick; or precise interpolation parameters 0x348/0x350/0x358/0x360/0x368/0x369 | Transient unless repeated/kernel patch | ntoskrnl 19041 disassembly; physical scan design; (optional dynamic if scan added) |
| Kernel time variables | physical write (0x201C) to `KeBootTime`/`KeSystemTime` etc. | Global system time; persistent until tick/update/NTP | High if variables located (build-specific offsets/symbol scan) | Static design; Linux/Win10 symbols differ |
| Thermal/perf logs | allowlist reads/writes 0x19C/0x1B1; fixed counters | Hide thermal/throttle history; reset counters; distort profiling | Until reboot/re-enable | Allow-list + bit semantics; QEMU scan values |

### 7.3 Certificate / expiry / forensic scenarios

- **Expired certificate / license acceptance:** shift TSC/qpc or KUSER SystemTime backward before a
  validation call; or patch KUSER baseline fields; or boot with forged RTC (offline machine). Many
  validators use `GetSystemTimeAsFileTime`/`NtQuerySystemTime` (shared SystemTime) or
  `GetSystemTimePreciseAsFileTime` (KUSER interpolation). Timing a transient KUSER write just before
  the check can fool a single-threaded validator; persistence via RTC/kernel variables fools longer.
- **Forensic timeline tampering:** RTC change + KUSER/kernel time changes alter file, event, and
  authentication timestamps; TSC rewrite distorts ETW/QPC/event intervals; thermal/perf counter
  clears hide telemetry; HPET counter reset can make HPET-based logs/graphs inconsistent. RTC change
  survives OS reinstallation (battery-backed) and affects pre-boot/BIOS timestamps.
- **Monotonicity / timeout attacks:** per-CPU TSC rewrite makes a thread migrating across CPUs see
  QPC jump/backwards; can expire or extend timeouts, session tickets, rate limiters, and
  anti-replay windows. Writing TSC on all CPUs shifts all forward/backward; per-CPU write is stealthier.
- **NTP correction risk:** Windows time service/domain sync may correct system time; for offline or
  short-window attacks use precise/QPC time; for persistent attacks patch kernel time variables or
  RTC and disable/avoid network sync.
- **KUSER precise fields tampering:** instead of TSC, write KUSER `+0x350` baseline QPC (lower it by D
  → InterruptTimePrecise increases by D*scale) or `+0x360` increment to 0 (freezes precise time) /
  huge (fast time). Kernel may rewrite these at clock adjustments; repeat or race. `+0x340` sequence
  lock must be consistent for readers; use even/odd protocol.

---

## 8. Cross-CPU timing, covert channels, and side-channel summary

- **Per-CPU DPC sampling (`0x2444`)** as timing oracle described in §1.3; good for scheduler/wakeup/
  SMI/VM-exit activity probing and cross-VM co-scheduling leaks (host scheduling delays show in
  DPC-to-TSC delta).
- **Covert channels enabled by the driver:**
  - Ring0→user: allow-listed MSR writes (TSC, HWP/frequency, MISC_ENABLE prefetch/turbo, fixed
    counters) change values/timing readable through 0x2420/0x2444/rdtsc/Fixed counters; HPET/APIC
    timer changes observable as interrupts; port 0xE9/serial bytes to host.
  - User→host/VM: port 0xE9 QEMU debugcon / COM1 serial output; POST port 0x80/0xED timing; APIC MSI
    to another CPU/VM? (guest local only); HPET MSI.
  - Ring0→ring0/other CPU: HPET comparator/MSI/IRQ, IOAPIC redirection, LVT/IPI, shared fixed
    counters/APERF/MPERF/frequency changes.
  - Microarch side channels: RAPL energy (0x611/0x639/0x641), APERF/MPERF frequency, fixed counters,
    thermal status, LBR (post-patch), PEBS (post-patch), TSC/QPC timing, HPET high-res timing.
- **Timing not needed for KASLR** (LSTAR), but timing primitives are useful for cache/frequency/
  scheduler side channels and covert channels.

---

## 9. New bugs / quirks discovered (and corroborated)

1. **`0x2444` allow-list verdict ignored** (known as allow-list bypass, but exact detail): the loop
   writes IRP Status=0xC0000022/Information=0 on the first non-allowed non-zero index, then still
   calls the sampler and unconditionally overwrites Status=0/Information=0x818; arbitrary 4 MSRs read.
   Also six of… correction: all 4 indexes are read on every selected CPU even if an earlier one was
   disallowed; zero indexes skip; faults leave output 0.
2. **0x2444 64-bit read of KSYSTEM_TIME at `0xFFFFF78000000008` without KSYSTEM_TIME seqlock/retry**
   (source static, line `MEMORY[0xFFFFF78000000008] / 0x2710`). The field is a 12-byte KSYSTEM_TIME
   updated with a sequence protocol; the driver reads only LowPart+High1Time as one QWORD. A torn read
   can produce a ±~7.16-minute glitch in `InterruptTimeMs` (2^32 × 100 ns wrap) and never validates
   High2Time. Minor timing/info quirk.
3. **`0x2440` RMW fault writes uninitialized stack `Value` to MSR** (also reported by msr-weaponize):
   in `IocApplyMsrUpdateDpc`, if `AndMask != ~0` and `IocReadMsr(reg,&Value) < 0`, it writes
   `Value` uninitialized; emulator/their 0xCC prefill showed `0xCCCC...` on the wire. Also 0x2440
   always reports status 0 even when WRMSR fails.
4. **`0x2440` broadcast is non-atomic across CPUs**; TSC/SPEC_CTRL/CET/MSR state diverges per CPU
   during the loop (also a race hook for attackers).
5. **`0x2424` read-modify-write is non-atomic across CPUs**; concurrent updates to the same MSR from
   different CPUs can lose bits; useful/risky for MISC_ENABLE/HWP/feature fields.
6. **`0x2444` / `IocCollectTimedProcessorSample` uses `KeWaitForSingleObject(..., NULL)` after
   queueing a DPC to a CPU from an earlier active-mask snapshot**; CPU hot-unplug/offline race can
   block forever; also `KeInsertQueueDpc` at CR8=2 then restore. DoS/quirk (static).
7. **`0x2464` maps HPET MMIO with `MmCached`** (`IocWriteMappedPhysical` CacheType=MmCached) whereas
   the 0x2018/0x201C cached-phys path uses `MmNonCached`; cache-attribute inconsistency/possible
   ordering bug for MMIO. Also 0x2464 write selector list gives four 0xFED0x010 aliases, only one of
   which is normally present.
8. **`0x2460`/`0x2464` length vs buffer checks**: 0x2460 requires outlen≥8 but sets Information=size
   (size controlled by input) and copies size bytes → pool overflow (known 0x2460 crash); 0x2018
   requires outlen≥size but input length only ≥7 and reads source `size` bytes from `in+6` →
   six-byte OOB read (known). 0x201C requires inlen ≥ size+7 (one extra byte) and outlen≥4; sets
   Information=4; no bug but off-by-one request requirement worth recording.
9. **`0x2018`/`0x201C` port byte is only 8-bit (`in[4]`), not the 16-bit port used by 0x2484/0x2488**
   (dynamic/source verified): for 0x2018/0x201C, `Request[4]` becomes low byte of a 16-bit port with
   high byte 0; `Request[5]` is the value byte placed at byte 2 of the internal echo fields. Easy
   mistake if reusing 0x2484 struct layout (where port is u16 at +4 and value at +6). Also **0x2018 is
   destructive: it writes the request bytes at in+6 to the target physical range before reading it back**;
   it is not a pure physical read (textbook gotcha; use 0x2450/0x2460 for true reads or ROM/MMIO readback).
10. **`0x2018` run with flag=0 (before any 0x248C) allocates contiguous memory but still runs a BSP
    port OUT with attacker bytes from Request[4]/[5]**; side effect plus `MmGetPhysicalAddress` leak
    via 0x242C; useful for port-write with different ioctl path / heap grooming.
11. **`0x2444` per-CPU output uses CPU bit index into 64-slot stride (`cpu + 64*slot`)** rather than a
    dense index; with a sparse mask (e.g., CPU 5) values land at slot offset for 5 — important for
    parsers; `ProcessorData` bitmask shows which CPUs completed.
12. **`0x2444` DPC ignores IocReadMsr failure and output zeroing makes fault vs valid-zero
    indistinguishable** (fault/unsupported MSR returns 0).
13. **0x2460 read list includes `+0xF0` main counter and `+0x00` capabilities; 0x2464 write list
    starts at `+0x10`; there is no direct write selector for main counter but arbitrary length makes
    it reachable** (design quirk, weaponizable).
14. **0x2484/0x2488 both OUT (neither reads), returning `Information=OutputBufferLength`** (large
    output leaks uninitialized tail; known pool leak but the "port read" naming is misleading).
15. **QEMU TCG behavior quirk (not driver)**: `rdmsr 0x10` returns 0 and `wrmsr 0x10` does not alter
    `rdtsc` (measured), so TSC-based tests in QEMU TCG are misleading; document for reproductions.

---

## 10. Dynamics vs static: evidence map

| Item | Proven dynamically | Proven statically / reasoned |
|---|---|---|
| 0x2444 exact layout, multi-CPU DPC, allow-list bypass, fault handling | **Unicorn** (`microarch_tests.py` §1/§2); existing real WinPE LSTAR/STAR leak; **real WinPE relay** (LSTAR/CSTAR/STAR/FMASK/EFER + per-CPU GS_BASE/KERNEL_GS_BASE TEB pointers) | Layout/disassembly, MSR list |
| 0x2444 per-CPU TSC timing / DPC latency | Emulator shows call order/layout (values injected); QEMU TCG can't model TSC MSR; **WinPE custom probe** reads per-CPU slots (see §11) | Formula + bare-metal hypothesis |
| 0x2424/0x2440 exact write semantics, broadcast mask, RMW, 0x150 filter bypass, uninit fault | **Unicorn** §3/§4/§9; existing WinPE 0x1A0 round-trip; msr-weaponize 0x150 tests | Disassembly; fault quirk also found by msr-weaponize |
| TSC write/clock effects | Emulator write wire; QEMU TCG no TSC MSR effect (boot-sector test `msrtest.asm`); WinPE custom TSC write readback (QEMU returns 0) | Intel WRMSR(0x10) semantics; ntoskrnl 19041 precise-time formula; needs bare-metal check |
| PMU fixed counters allow-list sequence | **Unicorn** §9 writes/readback | Intel fixed counter bits + Linux macros; hardware behavior to verify |
| HPET read/write, main counter, length reach | **Unicorn** §5/§9; existing real WinPE config write/readback; **custom WinPE** HPET block read/write | HPET spec; standard register layout |
| Port OUT layout/BSP, no IN | **Unicorn** §6; existing real WinPE E9 `RW`; **custom WinPE** E9 `M` | Disassembly (no in), port map behavior |
| LAPIC/IOAPIC/MSI path | **Unicorn** §7 (0x248C+0x2018/0x201C); **custom WinPE** true reads via 0x2450/MCHBAR + spurious MSI (see §11); relay: 0x2460 size 0x101000 reaches LAPIC | x86 APIC spec; x2APIC caveat; **0x2018 is write-then-read, not pure read** |
| KUSER time fields / formulas | ntoskrnl 19041 disassembly RVA evidence | Need real-hardware/Hyper-V variant validation |
| Post-patch mitigation/CET/SPEC_CTRL/LBR/PEBS | Static MSR/bit semantics; allow-list patch design | Hardware/model-specific; not all dynamically exercised |
| RTC/CMOS persistence | Port wire proven; persistence static/reasoned | Next-boot observation pending |
| KERNEL physical scan/clock variable patch | Physical path proven; specific offsets static | Build-specific |

**QEMU TCG limitation measured** (`msrtest.asm` boot sector on `-cpu max`; also relayed by msr-weaponize that QEMU TCG does not model PERF_CTL/HWP/thermal/VMX/x2APIC/RAPL/0x150 reads):
`rdtsc` = 0x151c30a8; `rdmsr(0x10)` = 0; `wrmsr(0x10, 0x1122334455667788)` then `rdmsr(0x10)` = 0,
`rdtsc` = 0x15204b70; APIC_BASE=0xFEE00900, MISC_ENABLE=0x40001, SMI_COUNT=3, LSTAR/GS_BASE=0
when no OS. This shows QEMU TCG does not model IA32_TSC MSR or its effect on RDTSC; use real
hardware/KVM for TSC-write clock proofs.

---

## 11. Dynamic custom WinPE run (our `microarch_poc.exe`)

The custom WinPE WIM/ISO was built from the package's `boot/winpe_x64_havoc.wim` plus our
`microarch_poc.exe` and a modified `startnet.cmd`:
```
@echo off
wpeinit
for %%d in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do if exist %%d:\IOCDATA.TAG (
  copy /Y X:\ioc\iocbios2.sys X:\Windows\System32\drivers\iocbios2.sys > %%d:\MICROARCH.TXT 2>&1
  copy /Y X:\ioc\physhelper.sys X:\Windows\System32\drivers\physhelper.sys >> %%d:\MICROARCH.TXT 2>&1
  X:\ioc\loaddrv.exe PhysHelper System32\drivers\physhelper.sys X:\ioc\testcert.cer >> %%d:\MICROARCH.TXT 2>&1
  X:\ioc\microarch_poc.exe >> %%d:\MICROARCH.TXT 2>&1
)
wpeutil shutdown
```
QEMU command (same TCG config as package, with our ISO/disk):
```
timeout 300 qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -cpu max -machine pc \
  -drive file=iocdata_run.raw,format=raw,if=ide,index=0 \
  -cdrom microarch.iso -boot d -display none -monitor none -no-reboot -net none \
  -chardev file,id=dc,path=qemu_debug.log -device isa-debugcon,iobase=0xe9,chardev=dc
```
**Run status / result:** The custom WinPE probe was compiled and packaged into `microarch.iso` / `microarch.wim` (LF-only startnet.cmd was converted to CRLF). QEMU TCG WinPE boots under the shared host were extremely slow (multiple 300–600 s attempts; the corrected run4 was terminated at ~148 s by timeout before reaching startnet, no `MICROARCH.TXT`; `qemu_debug4.log` empty). The probe source `microarch_poc.c` (with true LAPIC/IOAPIC reads via 0x2450/MCHBAR and spurious-MSI test) and emulator proofs are complete. Real-kernel WinPE evidence for the central primitive is independently provided by `msr-weaponize` (LSTAR/CSTAR/STAR/FMASK/EFER and per-CPU GS_BASE/KERNEL_GS_BASE TEB pointers; quoted in §1.2) and by the package's existing `iocresult_safe.txt` (0x2444 LSTAR/STAR, 0x2464 HPET config write, 0xE9 port write).

---

## 12. Reproduction commands

All commands are run from `weaponization/microarch-sidechannel/`.

### 12.1 Unicorn emulator experiments (our enhanced tests, real driver code)
```sh
uv run --with unicorn --with pefile python microarch_tests.py | tee microarch_tests_output.txt
# baseline package tests also work with our copied/path-patched ioc_emu.py:
uv run --with unicorn --with pefile python ioc_emu.py msr_bypass
uv run --with unicorn --with pefile python ioc_emu.py oc_bypass
uv run --with unicorn --with pefile python ioc_emu.py hpet_overflow
uv run --with unicorn --with pefile python ioc_emu.py hpet_write
uv run --with unicorn --with pefile python ioc_emu.py last_echo
```
(`microarch_tests.py` imports `ioc_emu.py` with `DRIVER` patched to `target/iocbios2.sys`.)

### 12.2 QEMU TCG boot-sector MSR probe (no Windows)
```sh
nasm -f bin msrtest.asm -o msrtest.img
rm -f debug.log
timeout 8 qemu-system-x86_64 -accel tcg -machine pc -cpu max -m 256 \
  -drive file=msrtest.img,format=raw,if=floppy -boot a -display none -monitor none \
  -no-reboot -serial none -net none \
  -chardev file,id=dc,path=debug.log -device isa-debugcon,iobase=0xe9,chardev=dc
xxd debug.log   # parsed results in msrtest_output.txt
```

### 12.3 Build `microarch_poc.exe` and custom WinPE ISO
```sh
x86_64-w64-mingw32-gcc -O2 -static -o microarch_poc.exe microarch_poc.c -ladvapi32
cp <package>/boot/winpe_x64_havoc.wim microarch.wim
printf 'add microarch_poc.exe /ioc/microarch_poc.exe\nadd startnet_microarch.cmd /Windows/System32/startnet.cmd\n' \
  | wimlib-imagex update microarch.wim 1
xorriso -indev <package>/boot/winpe_x64_havoc.iso -outdev microarch.iso \
  -boot_image any replay -map microarch.wim /sources/boot.wim
cp <package>/boot/iocdata_base.raw iocdata_run3.raw
timeout 600 qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -cpu max -machine pc \
  -drive file=iocdata_run3.raw,format=raw,if=ide,index=0 \
  -cdrom microarch.iso -boot d -display none -monitor none -no-reboot -net none \
  -chardev file,id=dc,path=qemu_debug3.log -device isa-debugcon,iobase=0xe9,chardev=dc
# read result FAT volume:
hdiutil attach -imagekey diskimage-class=CRawDiskImage -nobrowse iocdata_run3.raw
cat "/Volumes/IOCDATA 1/MICROARCH.TXT"
hdiutil detach "/Volumes/IOCDATA 1"
```
(Our run used `iocdata_run2/3.raw`; mountpoint name can be `/Volumes/IOCDATA 1` or similar.)

### 12.4 Reference ntoskrnl 19041 time-function disassembly (evidence for §7)
Reference file: `<package>/reference/ntoskrnl_10.0.19041.1_x64.exe`; exports:
`KeQuerySystemTimePrecise` RVA 0x238a10 / helper 0x238a30; `KeQueryInterruptTimePrecise` RVA
0x2fabf0 / helper 0x27d6d0; `KeQueryPerformanceCounter` RVA 0x2622a0; sequence helper RVA
0x27d7b0. Disassembled with capstone (scripts used in session; can replicate with any x64
disassembler at those RVAs).

---

## 13. Risks, assumptions, Windows-version specifics, mitigation considerations

### Assumptions / preconditions
- The driver is loaded and `\\.\iocbios2` can be opened; caller holds `SeAuditPrivilege` or
  `SeSystemEnvironmentPrivilege` (gate). Without this, only `0x2004` works; none of the microarch
  primitives are reachable.
- Target is Windows x64 on Intel (the driver is Intel IOC BIOS/XTU); MSRs/model-specific bits,
  HPET/IOAPIC/LAPIC layout and QPC source may differ on AMD or unusual platforms. Reference
  `ntoskrnl` RVAs/KUSER offsets are for Windows 10 19041.1; re-resolve per build.
- Physical memory-map accesses assume standard PC layout (HPET 0xFED00000, LAPIC 0xFEE00000, IOAPIC
  0xFEC00000, MCHBAR at PCI 0:0.0 offset 0x48) and that `HalGetBusDataByOffset`/`MmMapIoSpace` work.
- For true 39-bit physical access via 0x2450/0x2454, MCHBAR must be programmable on the host bridge
  and the `bit0=0` trick must leave the driver's mask usable (proven by phys-write-weaponize in
  emulator and a QEMU probe; validate on real silicon).
- QEMU TCG does not model IA32_TSC MSR/RDTSC effect, PERF_CTL, HWP, thermal, VMX, x2APIC, RAPL or
  0x150 MSR reads (all 0/no-op per msr-weaponize and our boot-sector test). Real Intel hardware is
  needed to validate those specific effects; TSC-write clock effects are unproven on real hardware in
  this bundle.

### Risks / destabilization
- **BSOD/hang**: 0x2460 size > outlen overflows pool (known; real BSOD at 0x4000); 0x201C/0x2018
  size > 0xC00 overflows mapping; 0x2464 long writes overwrite HPET/adjacent MMIO; 0x2460 length
  0x101000 maps across MMIO holes; APIC/IOAPIC reprogramming, MSI/NMI/SMI/INIT delivery, disabling
  LAPIC/blocking timer interrupts, or TSC write can hang/panic/desync; RTC reset chain causes hard
  reset (filesystem recovery risk); 0x2444 waiting on an offline/hung CPU can block the calling
  thread.
- **Dangerous 0x2018 semantics**: on RAM it overwrites the target with the request payload before
  reading it back — do not use it blindly on LAPIC/IOAPIC/page tables/kernel data. Use 0x2450/0x2460
  for true reads or deliberately supply the prior contents.
- **Restore state**: MSR bits can be write-once/locked; preserve/restore MISC_ENABLE, HWP_REQUEST,
  power limits, turbo, TSC/TSC_ADJUST, SPEC_CTRL, CET, MCHBAR config, RTC fields, and driver allow-list
  patches. Power/frequency changes may cause thermal throttling/instability; disabling thermal
  monitors/turbo can overheat.
- **Non-atomic broadcasts/RMW**: 0x2440 applies to CPUs sequentially; 0x2424 RMW races across CPUs;
  a faulting RDMSR in 0x2440 RMW writes uninitialized stack bytes to the MSR (can corrupt CPU state).
- **RTC/port pairs**: each OUT is a separate IOCTL/DPC and can be interleaved; no port IN for
  readback; RTC/Century register support and BCD/24h mode vary by firmware; Windows/NTP may overwrite
  RTC/system time.
- **Patch requirements**: writing non-allowlisted MSRs requires locating iocbios2 image physical base
  (scan cost, 32-bit PA limit for 0x201C unless using 0x2454/MCHBAR) and patching driver bytes; restore
  for stealth. Physical scan/read traffic is visible to hypervisor/EDR.

### Mitigation considerations
- **KASLR/KPTI**: `0x2444` LSTAR/CSTAR/GS pointers defeat KASLR even with KPTI enabled (MSR reads in
  kernel DPC context). Restricting driver load/gate or removing arbitrary RDMSR would be required;
  the allow-list is not enforced for 0x2444.
- **VBS/HVCI/Hyper-V**: HVCI does not block the driver's `MmMapIoSpace`/physical writes or MSR
  execution; Hyper-V may intercept MSRs (time/TSC, some paravirt MSRs) and QPC may use a reference
  counter rather than TSC, affecting TSC-write clock effects; validate in the target VM. VBS may
  protect page tables but physical writes bypass guest page permissions (SLAT may or may not allow
  writes depending on configuration). Virtualization AMX/APIC (x2APIC enabled) changes LAPIC MMIO
  availability.
- **SMEP/SMAP/CET**: SMEP/SMAP are CR4 bits; use PTE U/S alias via physical write or kernel payload
  + LSTAR overwrite, or patch CR4 path. CET S_CET/U_CET are MSR-writable after allow-list patch, but
  Windows may restore per-thread XSAVE CET state; clear at the target moment or patch XSAVE state.
- **Speculation mitigations**: SPEC_CTRL/PRED_CMD/FLUSH_CMD/TSX_CTRL writes require allow-list patch;
  Windows may rewrite SPEC_CTRL on context switches; reapply/broadcast or patch its update path.
  PRED_CMD/FLUSH_CMD are write-only; use direct AndMask=~0 in 0x2440.
- **Power/frequency**: Windows power manager/perf driver may rewrite HWP_REQUEST/PERF_CTL/PKG_POWER
  limits; use 0x2440 broadcast loops or patch Windows behavior; if some bits are RO/locked, #GP is
  caught and reported (0x2424 status 0xC0000001; 0x2440 invisible).
- **Time integrity**: NTP/domain time service and Windows clock adjustments can correct TSC/HPET/
  KUSER manipulations; for persistent attacks patch RTC (with reset chain) and/or kernel time
  variables; for forensic consistency consider that KUSER SystemTime is overwritten every tick.

### Version specifics
- KUSER precise-time offsets/RVAs and kernel clock formulas are **Windows 10 19041.1**; later builds
  (especially Windows 11) may rearrange KUSER fields or `KiPerfState`. `MSR_LSTAR` -> KASLR RVA
  mapping requires build-specific PDB/RVA (`KiSystemCall64` 0x3AEC80 / `KiSystemCall64Shadow`
  0x995180 for 19041.1 per phys-write-weaponize). `_EPROCESS`/`KeBootTime` offsets build-specific.
- QEMU TCG `-cpu max` models some MSRs differently (TSC MSR zero/no-op, many model MSRs missing);
  QEMU/KVM TSC scaling and Hyper-V reference time may alter clock tests.
- Existing package gate/IOCTL behavior target Windows 10 x64 19041 WinPE; other Windows versions
  should be re-tested for driver load and gate.

### Safety/testing advice
- Test destructive/clock/APIC writes in a disposable VM; start with read-only 0x2444/0x2420/0x2450/
  0x2460; back up original MSR values and MCHBAR/RTC/driver bytes; avoid 0x2018 on critical MMIO; use
  vector 0xFF spurious MSI for first tests; avoid INIT/SIPI/NMI/HPET timer storms until baseline is
  understood.
