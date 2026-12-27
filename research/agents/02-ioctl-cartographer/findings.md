# iocbios2.sys (6.5.4.1) — IOCTL / IRP attack-surface map and new issues

Author: ioctl-cartographer. Working directory: `weaponization/ioctl-cartographer/`.
Target: `target/iocbios2.sys` (SHA-256 `76a302042b11193b...`), plus the 6.5.1.4
variant (`IocBiosDriver64.sys`, SHA-256 `e23fdd7422c1b296...`) for IOCTL diffing.
Reference kernel: `reference/ntoskrnl_10.0.19041.1_x64.exe`.
Emulator: `ioc_emu.py` (copy of `src/ioc_emu.py`, DRIVER path fixed) driven by
`validate_surface.py`; raw output in `surface_out.txt`.

---

## 0. Executive summary (what is new)

1. **METHOD_BUFFERED I/O-manager behavior on Windows 10 19041 changes several
   "leak" and "over-read" conclusions.**
   - `IopXxxControlFile` zero-fills the SystemBuffer tail whenever
     `OutputBufferLength > InputBufferLength` (nt 0x1405e113a, gated by DWORD
     `nt!0x140cf47d8 == 0`, BSS default 0). So on this build every
     `0x2448` / `0x2484` / `0x2488` / `0x245C` tail whose size comes from
     `OutLen > InLen` is **zero**, not stale pool. This exactly matches the
     zeros in `evidence/logs/iocresult_safe.txt`; the emulator's `0xCC`
     prefills overstate those leaks.
   - On completion the I/O manager copies **`IoStatus.Information` bytes with no
     clamp to `OutputBufferLength`** (nt 0x140283672–0x1402836a1:
     `mov r8,[irp+0x38]; mov rdx,[irp+0x18]; mov rcx,[irp+0x70]; call memmove`).
     Four handlers return `Information > OutputBufferLength`:
     **`0x245C` (8, OutLen unchecked), `0x248C` (4, OutLen unchecked),
     `0x2460` (length, OutLen>=8), `0x2464` (length, OutLen>=4)**. Each writes
     past the caller's output buffer (user-address overrun, and a probable
     page-boundary BSOD vector). `0x245C` with InLen=7 also makes the kernel
     read 1 byte past a 7-byte SystemBuffer.
2. **`0x89FF2454` (WRITE_MCHBAR) selectors are broken by a control-flow
   fallthrough**: only selectors {3,4,5,9,10,11} reach `IocWritePhysicalRange`;
   {0,1,2,6,7,8} return `0xC0000022` / Info=0 with **no physical write**
   (emulator + disasm 0x140001da5–0x140001dc2). (Independently reported by
   verifier; reproduced here.)
3. **`0x89FF2458` (WRITE_PCI) selector 0 is a dead branch**: case 0 jumps
   straight to the `0xC0000022` failure label while selectors 1–4 work, and
   the other PCI handlers accept 0. There is no way to write the selector-0
   target (base+0x5948) through `0x2458`.
4. **PCI failures are silently swallowed.** `IocReadPciConfig8` never looks at
   `HalGetBusDataByOffset`'s return value (0 = failure), and `0x244C` ignores
   `IocReadPciConfig8`'s status and returns `STATUS_SUCCESS`, Info=8.
   `0x2458` similarly ignores `HalSetBusDataByOffset` / `IocWritePciConfig8`.
   Worse, in `0x2450` / `0x2454` a failed config read leaves the attacker's
   input qword in SystemBuffer, which then becomes the MCHBAR base
   (`input_qword & 0x7FFFFF8000`): with length=0x60 the emulator maps
   `0x6000005948` (`0x2450`) / `0x6000005990` (`0x2454`) instead of the real
   config base.
5. **`0x89FF2018` with the `0x248C` cached physical address is a second
   `0xC00`-mapping overflow and a physical-write / port-write primitive.**
   In cached mode it `memcpy`s the `size` bytes of input directly into the
   `MmMapIoSpace(..., 0xC00)` mapping (overflow for size > 0xC00), then still
   does `outb(port, value)`. It is not only a read.
6. **`0x89FF2444` overwrites its own allow-list failure** (sets
   `0xC0000022`/Info=0, then unconditionally collects and returns
   success/Info=0x818 while reading all 4 requested MSRs on every selected
   CPU). **`0x89FF2440`** writes an uninitialised kernel stack qword to MSR
   when its RDMSR faults (`0xCCCCCCCCCCCCCCCC` under stack prefill).
7. **Vendor enum vs. handler coverage**: the vendor user-mode enum
   (`XtuIocBiosConstants`) defines three functions the driver does not handle:
   `0x89FF2008` (`IOCTL_OC_GET_ACPI_TABLE`, 2050), `0x89FF2014`
   (`IOCTL_OC_RESERVED_1`, 2053), `0x89FF2480`
   (`IOCTL_GFX_DRIVER_RESET_REQUEST`, 2336). All three return `0xC0000002`
   from the default branch (same in the 6.5.1.4 variant).
8. **Complete IRP surface**: 22 IOCTLs, all METHOD_BUFFERED, all
   FILE_ANY_ACCESS, device type `0x89FF`; only `0x2004` is gate-free; the
   remaining 21 all call `IocCallerHasAuditOrEnvironmentPrivilege`. **No
   METHOD_NEITHER path exists** (all accepted codes have method bits 0; the
   dispatcher compares the full 32-bit code, so `code|1` and `code|3` return
   `0xC0000002`). No direct user pointer is probed by the driver.

---

## 1. Scope and evidence levels

* **Static (100%)**: full `target/iocbios2.c` read; `llvm-objdump -d` of
  `iocbios2.sys` (`/tmp/iocbios2.asm` in session), 6.5.1.4 variant
  (`/tmp/iocbios2_old.asm`), and ntoskrnl 10.0.19041.1 (`/tmp/nt_full.asm`).
* **Emulated (Unicorn)**: `validate_surface.py` reproduces the exact driver
  code on recorded SystemBuffer/IO_STACK/DEVICE_EXTENSION state; raw output
  `surface_out.txt`. The emulator models `max(InLen, OutLen)` and the raw
  SystemBuffer contents; it does **not** model the 19041 I/O-manager zero-fill
  or the unclamped completion memmove (we add those from nt disassembly).
* **Real kernel (from peer evidence, quoted)**: `evidence/logs/iocresult_safe.txt`
  and the unprivileged-gate QEMU `gate_result.txt` SDDL probe.

---

## 2. Driver load / device object / IRP dispatch surface

`IocInitializeDriver` (RVA 0x8000):

| Step | Value |
|---|---|
| Device name | `\Device\iocbios2` (Unicode string at 0x140003310 area) |
| Symbolic link | `\DosDevices\iocbios2` (`\\.\iocbios2`) |
| `IoCreateDevice` DeviceType | `0x2A` (FILE_DEVICE_UNKNOWN) |
| DeviceExtensionSize | `0x1C0` |
| `DeviceObject->Flags` | `|= 4` → **DO_BUFFERED_IO** (not DO_DIRECT_IO) |
| `DeviceObject->Characteristics` | `0x100` → **FILE_DEVICE_SECURE_OPEN** |
| Security descriptor | **none passed** (no INF `Security` section either) |
| PoolType global `0x140005010` | `0x200` (NonPagedPoolNx) when OS >= 6.2 (`RtlGetVersion`) |
| Other global `0x140005014` | `0x40000000` when OS >= 6.2 |

`DriverObject->MajorFunction` table (installed in IocInitializeDriver):

| Major | Constant | Handler | Behaviour |
|---:|---|---|---|
| 0x00 | IRP_MJ_CREATE | `IocCompleteIrpSuccess` | Status=0; Information untouched (0 → FILE_SUPERSEDED) |
| 0x02 | IRP_MJ_CLOSE | `IocCompleteIrpSuccess` | Status=0 |
| 0x0E | IRP_MJ_DEVICE_CONTROL | `IocDispatchDeviceControl` | 22-IOCTL switch |
| 0x0F | IRP_MJ_INTERNAL_DEVICE_CONTROL | `IocCompleteIrpSuccess` | **success for ANY code**, Information untouched |
| 0x10 | IRP_MJ_SHUTDOWN | `IocCompleteIrpSuccess` | Status=0 (never registered for shutdown) |
| 0x12 | IRP_MJ_CLEANUP | `IocCompleteIrpSuccess` | Status=0 |
| 0x16 | IRP_MJ_POWER | `IocCompleteIrpSuccessNoData` | Status=0, Information=0 |
| 0x17 | IRP_MJ_SYSTEM_CONTROL | `IocCompleteIrpSuccessNoData` | Status=0, Information=0 (WMI no data) |
| others | READ/WRITE/QUERY_*/FS_CONTROL/PNP/... | default `IopInvalidDeviceRequest` | 0xC0000010 |

Notes:
* No IRP_MJ_PNP handler; non-PnP device.
* `IocCompleteIrpSuccess` sets only `Irp->IoStatus.Status = 0`; it leaves
  `Information` alone. `IocCompleteIrpSuccessNoData` zeroes `Information` first.
* `DeviceExtension` offsets used by the dispatcher: CacheBuffer +0x8,
  CacheSize +0x10, WorkItem +0x178, Unknown180 +0x180 (0x188/0x18C last
  physical echo, 0x190/0x194 copy, 0x198 one-shot word), BootstrapProcessorIndex
  +0x19C, CallbackObject +0x1A8, CallbackRegistration +0x1B0, Unknown1B8
  +0x1B8 (byte flag) / +0x1BC (u32 cached physical address).
* IRP offsets confirmed against the decompiler+disasm and ntoskrnl:
  SystemBuffer +0x18, IoStatus.Status +0x30, IoStatus.Information +0x38,
  RequestorMode +0x40, UserBuffer +0x70, CurrentStackLocation +0xB8.
* IO_STACK_LOCATION (DeviceIoControl view): OutputBufferLength +0x08,
  InputBufferLength +0x10, IoControlCode +0x18, Type3InputBuffer +0x20.
  The decompiled C calls OutputBufferLength `Length` and InputBufferLength
  `Options`; `LowPart` is IoControlCode; `MasterIrp` is SystemBuffer.

### 2.1 Device security descriptor / DACL (real-kernel QEMU result from peer)

INF (`iocbios2.inf`) has no `Security` registry value. `IoCreateDevice` builds
the default SD from the loading service token (SCM → LocalSystem). Live WinPE
probe SDDL:

```
O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)S:AI(ML;;NW;;;LW)
```

Meaning: Everyone (WD) has read/write access (mask 0x1201bf includes
GENERIC_READ|GENERIC_WRITE|SYNCHRONIZE|READ_CONTROL), SYSTEM and
Administrators full, Restricted Code (RC) partial; low mandatory level →
low-IL processes can open it with READ|WRITE. `FILE_DEVICE_SECURE_OPEN` is set,
so the SD is checked on each open. The symlink itself has a default SD but is
not the gating object.

Separately, in `NtDeviceIoControlFile` the required-access check for user-mode
callers runs only when the code's Access field != 0 (nt 0x1405e09ca–0x1405e09d3:
`mov ecx,r13d; shr ecx,0xe; and ecx,3; jne check`). **All 22 codes are
FILE_ANY_ACCESS (access=0), so no handle access mask is required at all.**
An open with desired access 0 is enough even for a stricter DACL.

---

## 3. Privilege gate

`IocCallerHasAuditOrEnvironmentPrivilege` (RVA 0x73DC):

```
SeSinglePrivilegeCheck(LUID(0x15 = SeAuditPrivilege),          Irp->RequestorMode) ||
SeSinglePrivilegeCheck(LUID(0x16 = SeSystemEnvironmentPrivilege), Irp->RequestorMode)
```

* Called at 21 sites in `IocDispatchDeviceControl` (one per gated IOCTL).
  `0x89FF2004` is the only case that does not call it (gate-free).
* Gate failure path returns `STATUS_PRIVILEGE_NOT_HELD` 0xC0000061, Info=0.
* nt `SeSinglePrivilegeCheck` → `SePrivilegeCheck` (0x1405e4c10): if
  `PreviousMode == KernelMode` (i.e. `Irp->RequestorMode == 0`) it returns TRUE
  without looking at any privilege (`test r8b,r8b; je → mov al,1`). So **any
  kernel-mode requester bypasses the gate for every IOCTL** (e.g. a driver
  that forwards an IOCTL after building its own IRP with
  `IoBuildDeviceIoControlRequest`, which sets RequestorMode=KernelMode).
  User-mode `DeviceIoControl` always has RequestorMode=1.
* For UserMode the check uses the thread/impersonation token; the privilege
  must be Present and Enabled. (Peer result: only an enabled SeAuditPrivilege
  is enough; standard users / LocalService SID without SeAudit fail 0x2420
  with Win32 error 1314 but still get 0x2004; a custom low-IL token with
  SeAudit opens and succeeds.)

---

## 4. METHOD_BUFFERED contract on Windows 10 19041.1 (exact, from ntoskrnl)

Verified in `NtDeviceIoControlFile`'s body (0x1405e0844) and `IofCompleteRequest`'s
APC routine (0x140283450):

1. Guard: method = `(IoControlCode >> 2) & 3`.
2. METHOD_BUFFERED path (0x1405e109c):
   * `len = max(InputBufferLength, OutputBufferLength)` (0x1405e10b7–0x1405e10bd).
   * `SystemBuffer = ExAllocatePoolWithQuotaTag(PoolType, len, 'Io  ')` via
     wrapper 0x140287924 (tag bytes `49 6f 20 20`; pool type is 0x200 or 0x204,
     the cache-aligned variant depending on a flag).
   * Input copy: `memmove(SystemBuffer, InputBuffer, InputBufferLength)`.
   * `Irp->Flags = 0x30` (BUFFERED_IO|DEALLOCATE); if OutLen != 0 →
     `0x70` (adds IRP_INPUT_OPERATION) and UserBuffer = OutputBuffer.
   * **Zero-fill**: if `InputBufferLength < OutputBufferLength` and
     `*(DWORD*)0x140cf47d8 == 0`, then
     `memset(SystemBuffer + InputBufferLength, 0, OutLen - InLen)`
     (0x1405e113a–0x1405e1164). The DWORD is in .data BSS (RVA 0xCF47D8) with
     no static writers in the image; default 0 ⇒ zero-fill active. The real
     WinPE log tails are all zeros, consistent with this.
   * Both lengths 0 → SystemBuffer = NULL, flags = 0.
3. Completion (0x140283672): if `IRP_BUFFERED_IO && IRP_INPUT_OPERATION` and
   status is not NT_ERROR (`(status & 0xC0000000) != 0xC0000000`) then
   `memmove(UserBuffer, SystemBuffer, IoStatus.Information)` — **length is
   Information, not min(Information, OutputBufferLength)**. This copy is not
   wrapped in SEH here.

Consequence: an IOCTL handler is only safe if it sets `Information <= OutLen`.
Handlers where `Information` can exceed `OutLen`:

| IOCTL | Info | OutLen guard | User overrun | Kernel OOB read |
|---|---:|---|---|---|
| 0x245C | 8 | **none** | 8−OutLen bytes for OutLen 1..7 | 1 byte when InLen=7, OutLen<8 (alloc=max(7,OutLen)=7) |
| 0x248C | 4 | **none** | 4−OutLen for OutLen 1..3 | none (alloc≥4 because InLen≥4) |
| 0x2460 | `length` (input `[4:8]`) | OutLen ≥ 8 only | length−OutLen | yes, pool overflow into SystemBuffer (known) |
| 0x2464 | `length` (input `[4:8]`) | OutLen ≥ 4 | length−OutLen | none (alloc = InLen ≥ length+8) |

With OutLen = 0, IRP_INPUT_OPERATION is not set so no user copy happens, but
`DeviceIoControl` still returns TRUE and lpBytesReturned = Information.

---

## 5. Definitive IOCTL table (22 codes; full-code switch at 0x1400015c1…)

All codes are `CTL_CODE(0x89FF, Function, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)`
= `0x89FF0000 | (Function << 2)`. Device type 0x89FF = 35327 = vendor
`FileDeviceIocBios`.

Lengths are exact dispatch guards in the order the driver tests them.
`Gate` = SeAudit or SeSystemEnvironment privilege; "none" only 0x2004.

| IOCTL | Func | Vendor name (XtuIocBiosConstants) | InLen guard | OutLen guard | Gate | Result / Information | Notable |
|---|---:|---|---|---|---|---|---|
| 0x89FF2004 | 2049 | IOCTL_OC_GET_VERSION | none (ignored) | ≥4 | **none** | out[0:4]=0x06050104; info=4 | returns 6.5.1.4; InLen irrelevant |
| 0x89FF2018 | 2054 | IOCTL_OC_READ_BIOS_SETTINGS | ≥7 and OutLen≥in[0:4] | ≥ in[0:4] | yes | out[0:size]=mapped memory; info=size | 6-byte SystemBuffer over-read; cached-mode write + 0xC00 overflow; port outb |
| 0x89FF201C | 2055 | IOCTL_OC_WRITE_BIOS_SETTINGS | ≥ in[0:4]+7 (and ≥7) | ≥4 | yes | out[0:4]=internal status; info=4 | status always 0; cached-mode 0xC00 overflow; port outb |
| 0x89FF2420 | 2312 | IOCTL_OC_READ_MSR_SETTINGS | ≥0xC | ≥8 | yes | out[0:8]=MSR; info=8 | 46-entry allow-list; RDMSR fault → uninit stack (status 0) |
| 0x89FF2424 | 2313 | IOCTL_OC_READ_MODIFY_WRITE_MSR_SETTINGS | ≥0x14 | ≥4 | yes | out[0:4]=internal status; info=4 | allow-list; no OC-mailbox filter; RMW MSR |
| 0x89FF2428 | 2314 | IOCTL_OC_READ_CPUID_SETTINGS | ≥0x14 | ≥0x10 | yes | out[0:16]=EAX,EBX,ECX,EDX; info=0x10 | leaf at in+0x10; ECX=0 |
| 0x89FF242C | 2315 | IOCTL_OC_GET_LAST_BIOS_ERROR | none | ≥8 | yes | out[0:4]=ext+0x188, out[4:8]=ext+0x18C; info=8 | leaks last low32 physical buffer address/echo |
| 0x89FF2430 | 2316 | IOCTL_OC_WRITE_MSR_SETTINGS | ≥0xC | ≥4 | yes | out[0:4]=internal status; info=4 | allow-list + OC mailbox filter only for MSR 0x150 |
| 0x89FF2434 | 2317 | IOCTL_OC_READ_CPUIDEX_SETTINGS | ≥0x18 | ≥0x10 | yes | out[0:16]=CPUID; info=0x10 | leaf in+0x10, subleaf in+0x14 |
| 0x89FF2440 | 2320 | IOCTL_OC_WRITE_CORE_MSR | ≥0x1C | ≥4 | yes | out[0:4]=0; info=4 | allow-list; broadcast RMW; uninit stack write on RDMSR fault |
| 0x89FF2444 | 2321 | IOCTL_OC_READ_CORE_MULTI_MSR | ≥0x18 | ≥0x818 | yes | 0x818-byte sample; info=0x818 | allow-list failure overwritten; reads all 4 MSRs anyway |
| 0x89FF2448 | 2322 | IOCTL_OC_READ_CORE_CPUID | ≥0x10 | ≥0x408 | yes | CompletedMask+64 regs; info=0x408 | tail not initialized (zero-filled by I/O mgr if OutLen>InLen) |
| 0x89FF244C | 2323 | IOCTL_OC_READ_PCI | ≥4 | ≥8 | yes | out[0:8]=PCI config; info=8 | selector 0..4; ignores HalGetBusData failure; status always 0 |
| 0x89FF2450 | 2324 | IOCTL_OC_READ_MCHBAR | ≥8 | ≥ in[4:8] | yes | out[0:len]=physical; info=len | selector 0..11; PCI-read-fail → base from attacker input |
| 0x89FF2454 | 2325 | IOCTL_OC_WRITE_MCHBAR | ≥ max(in[4:8],1)+8 (≥9) | ≥4 | yes | out[0:4]=internal status; info=4 | **selector fallthrough {0,1,2,6,7,8} fail no write**; alloc fail → 0xE + leak |
| 0x89FF2458 | 2326 | IOCTL_OC_WRITE_PCI | ≥0xC | ≥4 | yes | out[0:4]=internal status; info=4 | **selector 0 dead**; selectors 1..4; ignores HalSet failure |
| 0x89FF245C | 2327 | IOCTL_OC_MAILBOX_MSR_READ_WRITE | ≥7 | **none** | yes | out = input echo (8 bytes); info=8 | word@4 low byte==0x11 → ExNotifyCallback(1) |
| 0x89FF2460 | 2328 | IOCTL_OC_READ_HPET | ≥8 | ≥8 | yes | out[0:len]=HPET bytes; info=len | 12-entry HPET allow-list; **pool overflow** (size unchecked vs OutLen) |
| 0x89FF2464 | 2329 | IOCTL_OC_WRITE_HPET | ≥ max(in[4:8],1)+8 (≥9) | ≥4 | yes | out[0:4]=internal status; info=len | 4-entry allow-list; info=len > OutLen; alloc fail → 0xE + leak |
| 0x89FF2484 | 2337 | IOCTL_OC_READ_LENOVO_SETTINGS | ≥0x17 | ≥8 | yes | out[0:8]={command,0}; info=OutLen | port outb; over-reports OutLen (Info==OutLen); alloc-fail leaks |
| 0x89FF2488 | 2338 | IOCTL_OC_WRITE_LENOVO_SETTINGS | ≥0x17 | ≥4 | yes | out[0:4]=internal status; info=OutLen | port outb; over-reports OutLen |
| 0x89FF248C | 2339 | IOCTL_OC_WRITE_MSI_PHYSICAL_ADDRESS | ≥4 | **none** | yes | out = input echo; info=4 | sets ext+0x1B8=1, ext+0x1BC=phys; Info>OutLen when OutLen<4 |

Decoder: `func=(code>>2)&0xFFF`, access=0, method=0 for all 22. Default case
(IoControlCode not one of the 22) returns `STATUS_INVALID_DEVICE_REQUEST`
0xC0000002, Info=0.

Input / output wire layouts (relative to SystemBuffer, i.e. user in/out buffers):

* 0x2018 / 0x201C: `{u32 size @0; u8 port @4; u8 value @5; u8 data[size] @6}`.
  0x2018 requires InLen≥7 and OutLen≥size; 0x201C requires InLen≥size+7.
  The driver writes `value` to I/O port `port` inside a system-thread DPC
  (`IocWritePortForPhysicalReadDpc`/`...WriteDpc`), after mapping/allocating a
  0xC00 (cached) or `size`-byte contiguous buffer. In cached mode the mapped
  buffer is at the 0x248C address; in non-cached mode it is a fresh
  `MmAllocateContiguousMemory(size)`.
* 0x2420: `u32 msr @0` (+ 8 unused bytes); 0x2424: `{u32 msr; u64 mask @4; u64 value @0xC}`;
  0x2430: `{u32 msr; u64 value @4}`; 0x2440: `{u32 msr @0; u64 cpuMask @4; u64 mask @0xC; u64 value @0x14}`.
* 0x2428: leaf at +0x10 (first 16 bytes ignored); 0x2434: leaf +0x10, subleaf +0x14.
* 0x2444: `{u64 processorMask @0; u32 msr[4] @8,0xC,0x10,0x14}`. Output layout
  (`IOC_TIMED_SAMPLE`, 0x818): InterruptTimeMs@0, Tsc@8, CPU-completed mask@0x10,
  then 4 slots × 64 CPUs × 8-byte MSR values at 0x18 + 8*(cpu + 64*slot).
* 0x2448: `{u64 processorMask @0; u32 leaf @8}`; output
  (`IOC_CPUID_RESULTS`, 0x408): CompletedMask@0, 64×16-byte `{Eax,Ebx,Ecx,Edx}` @8.
* 0x244C: `{u32 selector @0}` 0..4. 0x2450: `{u32 selector @0; u32 length @4}`.
  0x2454: `{u32 selector @0; u32 length @4; u8 data[length] @8}`.
  0x2458: `{u32 selector @0; u64 data @4}`.
* 0x245C: only a 16-bit word at +4 is read; low byte must be 0x11 to call
  `ExNotifyCallback(ext+0x1A8, 1, NULL)`.
* 0x2460: `{u32 hpetSelector @0; u32 length @4}` (the driver loads a qword
  at +0 to compare, then uses only the low32 as the physical address).
  0x2464: `{u32 hpetSelector @0; u32 length @4; u8 data[length] @8}`.
  Allowed 0x2460 selectors (12): 0xFED00000, 0xFED00010, 0xFED000F0,
  0xFED01000, 0xFED01010, 0xFED010F0, 0xFED02000, 0xFED02010, 0xFED020F0,
  0xFED03000, 0xFED03010, 0xFED030F0. Allowed 0x2464 selectors (4):
  0xFED00010, 0xFED01010, 0xFED02010, 0xFED03010.
  Both allow-lists live at .rdata 0x140004268 (12 dwords) and 0x140004258
  (4 dwords) and compare only the low 32 bits; the address is zero-extended
  low 32 bits.
* 0x2484/0x2488: `{u16 port @4; u32 command @6; u8 @0xA; u32 echo @0xB (write only);
  u32 @0xF; u32 @0x13}`; `0x2484` returns 8 bytes `{command,0}`; 0x2488 writes
  `command` to `port` and returns the internal status.
* 0x248C: `{u32 physicalAddress @0}`; sets `ext+0x1B8=1`, `ext+0x1BC=phys`.

Allowed MSR list (46 entries at 0x1400041A0, 0x10..0x774):
`0x10,0x35,0x8b,0xce,0x150,0x194,0x198,0x199,0x19c,0x1a0,0x1a2,0x1ac,0x1ad,0x1ae,0x1af,0x1b1,0x1fc,0x300,0x30a,0x30b,0x38d,0x38f,0x601,0x602,0x606,0x610,0x611,0x614,0x620,0x621,0x638,0x639,0x640,0x641,0x690,0x6b0,0x648,0x649,0x64a,0x64b,0x64c,0x64f,0x770,0x774,0x1aa,0x17`.

PCI address construction (0x244C):
* selector 0 → bus 0, dev 0, fn 0, offset 0x48 (`PciAddress dword = 0x48000000` little-endian bytes 00 00 00 48).
* selector 1/2 → bus = MSR 0x300 bits [15:8], dev 0x0A, fn 0, offset 0xD8 / 0xE8.
* selector 3/4 → bus = MSR 0x300 bits [15:8], dev 0x1E, fn 0, offset 0xD8 / 0xE8.
* selector ≥5 → 0xC0000022.
* Hal calls: `HalGetBusDataByOffset(PCIConfiguration, bus, slot, Buffer, Offset, 8)`;
  slot = `PciAddress[1]&0x1F | 0x20*(PciAddress[2]&7)` (dev | fn<<5).
0x2450/0x2454 fixed PCI read at offset 0x48 → base = qword & 0x7FFFFF8000,
then base + table[selector] with table (0..11):
`0x5948,0x5E04,0x5918,0x5990,0x59A4,0x59A0,0x5998,0x59C2,0x5E08,0x5994,0x5DA4,0x5DA0`.

---

## 6. Newly discovered / corrected issues (ranked)

### N1 — Buffered I/O-manager zero-fill and Information overshoot (model level)
*Evidence: static ntoskrnl 19041.1; real log tails; emulator.*
* See §4. Two independent consequences:
  (a) The classic "uninitialized pool tail" leaks in `0x2448` (1016 B),
  `0x2484`/`0x2488` (OutLen−23 B) are zero-filled by `memset` in
  `IopXxxControlFile` whenever `OutLen > InLen`. Under the same condition
  `0x245C`'s 1-byte tail is zero too. To get non-zero stale pool you need
  `OutLen <= InLen` (then the bytes are the attacker's own input) or the
  (BSS-zero?) disabling flag at 0x140cf47d8 to be non-zero.
  (b) The completion memmove copies `Information` bytes, not
  `min(Information, OutLen)`. Therefore `0x245C` (Info=8, OutLen 1..7),
  `0x248C` (Info=4, OutLen 1..3), `0x2460` (Info=length, OutLen 8..len-1)
  and `0x2464` (Info=length, OutLen 4..len-1) overrun the caller's output
  buffer. For 0x245C with InLen=7/OutLen≤7 the source is a 7-byte SystemBuffer
  so the kernel reads 1 byte past the allocation (emulator: guard byte 0x99).
  If the output buffer ends at a page boundary, the kernel memmove crosses into
  an unmapped page (probable unprivileged BSOD vector; unverified on QEMU).
*Emulator proof: `validate_surface.py` sections 4, 5; `surface_out.txt`.*

### N2 — `0x2454` selector fallthrough (6 of 12 selectors fail)
*Evidence: disasm 0x140001da5–0x140001dc2; emulator matrix.*
The switch computes `v33` for selectors 0,1,2,6,7,8 and then falls to
`mov [v26], v33; mov r14d, 0xC0000022; mov [rdi+0x30], r14d` (no
`IocWritePhysicalRange` call). Only selectors 3,4,5,9,10,11 take the `v32`
path that does `goto LABEL_150` and write. Effect: 0x2454 cannot write the
base+0x5948 / 0x5E04 / 0x5918 / 0x5998 / 0x59C2 / 0x5E08 targets even though
0x2450 reads them. Selector 3 is the only way to reach 0x5990 from 0x2454.
*Emulator: `surface_out.txt` section 12.*

### N3 — `0x2458` selector 0 is a dead case
*Evidence: disasm 0x140001b43–0x140001bc9; emulator.*
Selector 0 jumps straight to `LABEL_114` (0xC0000022); selectors 1..4 write;
≥5 fail. All other PCI handlers (0x244C 0..4, 0x2450 0..11) accept 0. So
there is no write path for the offset-0x5948 target through the fixed-PCI
write IOCTL.

### N4 — Silent PCI failure; 0x244C success + stale output; 0x2450/0x2454
attacker-controlled base on config-read failure
*Evidence: disasm; emulator sections 2, 3b, 9.*
* `IocReadPciConfig8` never checks `HalGetBusDataByOffset` return (0=failure);
  always returns 0 unless an exception occurs. (Peer exception-filter-bugs:
  the 8 non-MSR `__except` filters (0x3482/0x349F/0x34BC) compare
  ExceptionCode==1, so a real fault (0xC0000005) returns CONTINUE_SEARCH and
  reaches KeBugCheckEx(0x1E); the 0x80010001 exception-return path is
  effectively unreachable, and the IocReadMappedPhysical/IocWriteMappedPhysical
  0xC0000003 paths are dead too.) `0x244C` ignores the status and
  sets `IoStatus.Status=0`, `Information=8` even if nothing was read (out =
  input[0:4] + 4 bytes of tail; zero-fill on 19041, 0xCC in emulator).
  `0x2458` likewise ignores `HalSetBusDataByOffset` (emulator with failure→0
  still returned status 0, info 4, internal out=0).
* In `0x2450`/`0x2454` the config qword is read from SystemBuffer after the
  failed Hal call; since the failed call leaves SystemBuffer unchanged, the
  qword is the **attacker input** `{selector, length}`. After
  `& 0x7FFFFF8000`, bits 0..14 are discarded (selector contributes nothing)
  and bits 32..38 come from `length & 0x7F`. Emulator: `length=0x60` produced
  mapped physical `0x6000005948` (`0x2450`, selector 0) and `0x6000005990`
  (`0x2454`, selector 3) vs. `0x4c4b4a5948` on a successful config read.
  That gives 7 controllable address bits above bit 31 when the Hal read fails.
* Constraint: on real platforms device 0:0.0 offset 0x48 normally answers, so
  this is a contingency primitive (e.g. absent host-bridge config space).

### N5 — `0x2018` cached mode: physical write + `0xC00` mapping overflow
*Evidence: emulator section 8; source `IocReadPhysicalBufferOnBsp`.*
After `0x248C` sets `ext+0x1B8`, `0x2018` uses
`MmMapIoSpace(cached, 0xC00, MmNonCached)` as its buffer and does
`memcpy_s(mapped, size, SystemBuffer+6, size)` before the DPC. Thus:
* it is a physical write primitive (of the size bytes from input) on its own,
  not just a read — the same `0x248C`+physical pair used by existing exploits,
  but through a different IOCTL path;
* for `size > 0xC00` it writes past the 0xC00 mapping (emulator: 0x2000 input
  wrote 0x1400 bytes past the mapped 0xC00; bytes match `ABCD…`);
* it then does the port `outb(port, value)` regardless of size. With size=0
  and the cached flag set the emulator still runs the DPC (`outb`) with
  Info=0; without the cached flag MmAllocateContiguousMemory(0) is called
  (emulator returns a block; real Windows behaviour for 0 bytes is untested).
  The 0x2018 path returns the mapped memory content as output (so on
  writable RAM the read-back is the just-written data; on ROM it reads ROM).
* The port write exists in 0x2018 and 0x201C too, so arbitrary port write is
  not unique to 0x2484/0x2488.

### N6 — `0x2444` allow-list failure is overwritten; all 4 MSRs read anyway
*Evidence: emulator section 6; source.*
On any disallowed MSR in the 4 slots the code sets Status=0xC0000022,
Information=0, but does not `goto` — it falls through into
`IocCollectTimedProcessorSample`, which sets Status=0 and Information=0x818,
and the DPC reads every non-zero MSR index in the 4 slots on every selected
CPU. The allow-list only influences a dead store. Also note the code only
checks 4 slots whose values are 0 or in the list; `0` means “skip” in the
DPC. Output includes InterruptTimeMs, TSC, a CPU mask and per-CPU MSR values.

### N7 — `0x2440` uninitialized stack qword written to MSR
*Evidence: emulator section 7; disasm `IocApplyMsrUpdateDpc` 0x140003190.*
If the MSR mask != ~0 and `IocReadMsr` returns an error, the code leaves
`ULONG64 Value;` uninitialized and uses it as the value to write.
Emulator with stack filled 0xCC: `IocWriteMsr(0x1a0, 0xCCCCCCCCCCCCCCCC)`.
If a readable/writable MSR can be made to fault its read transiently (or a
future non-faulting/write-only MSR is targeted), this writes 8 bytes of stale
kernel stack to the MSR on every selected CPU. Also this Ioctl has no OC
mailbox filter for MSR 0x150.

### N8 — Missing OutLen checks and user-buffer overruns (0x245C, 0x248C)
*Evidence: emulator sections 4, 5; nt completion-disasm §4.*
* `0x245C` requires only InLen≥7; Info=8. OutLen 0..7 accepted. For OutLen
  1..7 the I/O manager writes 8 bytes to a smaller user buffer; OutLen=0 still
  reports bytesReturned=8 (no copy). Additionally InLen=7 gives a 1-byte
  kernel heap over-read (sysalloc=7).
* `0x248C` requires only InLen≥4; Info=4. OutLen 0..3 accepted; OutLen 1..3
  overruns the user buffer; the output copied is the 4-byte physical address
  echoed back from input.

### N9 — Vendor-defined but unimplemented IOCTLs
`XtuIocBiosConstants` (Common.dll) + `DriverHelpers.FileDeviceIocBios = 35327`
(0x89FF), `MethodBuffered = 0`, `FileAnyAccess = 0`:
* `0x89FF2008` = IOCTL_OC_GET_ACPI_TABLE (2050) → 0xC0000002
* `0x89FF2014` = IOCTL_OC_RESERVED_1 (2053) → 0xC0000002
* `0x89FF2480` = IOCTL_GFX_DRIVER_RESET_REQUEST (2336) → 0xC0000002
Both target 6.5.4.1 and the 6.5.1.4 variant handle the same 22 codes (grep of
the `0x89FF` immediate compare set); no extra handler exists in either.
Method-bit variants (`code|1`, `code|3`) also return 0xC0000002 because the
switch is on the full IoControlCode. So there is no METHOD_NEITHER/IN_DIRECT
path at all.

### N10 — Residual dead code / state in the dispatcher
* `ext+0x190`, `ext+0x194`, `ext+0x198` are written once by the 0x2018
  post-success block and never read; CacheBuffer/CacheSize (the 0x2018 cache)
  are allocated/copied and never read; WorkItem allocated in DriverEntry is
  never used. The one-shot check on `ext+0x198` means the 0x190/0x194 copy
  only happens on the first successful 0x2018.
* `IocRegisterMailboxCallback` failure path deletes the device but does not
  delete the symbolic link created just before it (leaked `\DosDevices\iocbios2`).
* `0x245C`'s ExNotifyCallback uses Argument1=1 while the driver's own callback
  `IocSignalGraphicsResetOnMailboxChange` only acts on Argument1==2 (this is
  likely intentional bidirectional signalling on the
  `\Callback\OcMailboxGTChangeCallback` object, not a bug).

---

## 7. Ranked list for follow-up weaponization

1. **User-buffer overrun / page-boundary BSOD** via `0x245C` (OutLen 1..7),
   `0x248C` (1..3), `0x2460` (OutLen 8..len−1), `0x2464` (OutLen 4..len−1):
   Info>OutLen is functionally proven by nt disassembly; the fault is a
   reasoned consequence (test with an output buffer straddling a page end).
2. **0x2454 selector quirk**: only 6/12 targets writable; selector 3 (0x5990)
   is the sole safe test case; 0x2458 selector 0 dead. Relevant to any PIC
   register write claims.
3. **0x2450/0x2454 PCI-failure base fallback**: if the Hal config read fails,
   the physical base becomes attacker-influenced (`(length&0x7F)<<32`);
   combined with 0x244C/0x2458 silent failures this is a platform-dependent
   physical read/write under attacker control.
4. **0x2018 cached overflow + physical write** (size>0xC00; size=0 still
   emits outb). This is a simpler/parallel route than 0x248C+0x201C and
   catches size ranges 0xC01..0x1000 within a mapped page.
5. **0x2444 allow-list status overwrite / full multi-MSR read**; already
   partially known but the branch is dead logic.
6. **0x2440 uninit stack write to MSR** on read fault.

---

## 8. Reconciliation with peer relays

* **Cache-aligned SystemBuffer (Peer: pool-overflow-2460).** The allocation is
  `ExAllocatePoolWithQuotaTag(PoolType, max(InLen,OutLen), 'Io  ')` through
  wrapper 0x140287924; the pool type is 0x200 or 0x204 (NonPagedPoolNxCacheAligned)
  selected at 0x1405e0c6d–0x1405e0c7b. If the 0x204 cache-aligned path is used,
  the raw block has cacheline padding/slack, so the 0x2018 6-byte over-read
  may stay inside the same block for small sizes and only reach the next
  POOL_HEADER for large N (peer: >0xF90 sector). Treat "6-byte over-read" as
  "reads up to 6 bytes past the logical max(InLen,OutLen) region"; the exact
  block boundary depends on the cache-aligned pool type/size. This does not
  change the vulnerable accesses.
* **Zero-fill caveat.** The 19041 zero-fill logic is gated by DWORD
  0x140cf47d8 (BSS, default 0 → enabled). If the flag is set on a given host,
  the classic uninitialized-tail leaks reappear. This should be tested with
  `0x2448` InLen=0x10 OutLen=0x408 on a real host (tail non-zero ⇒ flag off).
* **0x2018 OOB boundary**: with OutLen=size and InLen=7..(size-1) the source
  read exceeds the SystemBuffer allocation by up to 6 bytes; on 19041 the
  I/O manager zero-fills `[InLen, OutLen]`, so the leaked *content* is
  zero except the out-of-allocation bytes. The previously observed nonzero
  `d8 ff ff ff 76 6b` comes from the last 6 bytes beyond the allocation, as
  expected.
* **Gate relay (unprivileged-gate).** Matches: SDDL real kernel, only 0x2004
  gate-free, `SePrivilegeCheck` kernel-mode shortcut at 0x1405e4c17, disabled
  privilege fails, low-IL standard user opens the device.


* **Pool-leaks-2018 relay.** With `InLen == OutLen == S == v4` (so zero-fill is not
  triggered: OutLen is not > InLen) the 0x2018 `+6` over-read reads 6 bytes of
  cache-aligned pool slack at offset S; with S=0x38 and recycle of 0x78
  'SIMS' DPC blocks through the 0x90 class it can expose
  `DPC.DeferredRoutine = 0x140003030` (iocbios2 base+0x3030) → driver KASLR
  leak, and earlier DPCs leak a SystemArgument1 heap pointer. This is the
  zero-fill-proof variant of the 0x2018 over-read. Also confirms 0x245C
  OutLen=7 still returns 1 byte past the 7-byte allocation (Info=8) and that
  the 0x2420 faulting-RDMSR 8-byte output is a deterministic constant (0x15,
  the SeAuditPrivilege LUID), not arbitrary stack.
* **Verifier relay (25/25 dynamic PASS)**: independently confirms the 0x2454 selector set, 0x245C/0x248C missing OutLen, zero-fill flag, 0x2018 cached overflow, 0x242C reporting the transfer buffer's MmGetPhysicalAddress at +0x188/+0x18C (returns 0 after 0x248C alone), and the version mismatch. 0x2018 size=0 yields Info=0; with cached flag the DPC/outb still happens in our emulator.
* **Version mismatch**: `VS_FIXEDFILEINFO` is FileVersion 0x0006.0005.0001.0004
  = **6.5.1.4** while the StringTable `FileVersion`/`ProductVersion` says
  **6.5.4.1**; `0x2004` returns 0x06050104 = 6.5.1.4; the INF says DriverVer
  6.5.1.4. The 6.5.1.4 binary variant (`IocBiosDriver64.sys`, 38064 bytes,
  SHA e23f…) has the same 22 codes.

---

## 9. Reproduction

```sh
cd weaponization/ioctl-cartographer
.venv/bin/python ioc_emu.py version          # baseline emulator tests
.venv/bin/python validate_surface.py        # all cartographer tests -> surface_out.txt
```

`validate_surface.py` sections:
1 CTL decode + 22-code / variant coverage; 2 0x244C Hal-fail; 3 0x244C/0x2458
selector matrix + 3b HalSet fail; 4 0x245C OutLen; 5 0x248C OutLen; 6 0x2444;
7 0x2440 uninit; 8 0x248C+0x2018 overflow; 9 0x2450/0x2454 base fallback;
10 0x2004; 11 regression; 12 0x2454 selector fallthrough and 0x2450 matrix.

Key `surface_out.txt` lines (see file for full):

```
0x244C sel=0: ... HalGet=('HalGetBusDataByOffset', 0, 0, 72, 8, '48494a4b4c4d4e4f')
0x2458 sel=0: status=0xc0000022 info=0x0  HalSet=[]          # dead case
0x245C outlen=7: status=0x0 info=0x8 sysalloc=7 guard0=0x99 # 1-byte OOB + overrun
0x248C outlen=1: status=0x0 info=0x4                        # user overrun 3 bytes
0x2444: status=0x0 info=0x818, IocReadMsr(0xdeadbeef)
0x2440: IocWriteMsr(0x1a0, 0xcccccccccccccccc)             # uninit stack
0x2018 cached 0x2000: bytes past 0xC00 match 41424344...    # 0x1400 overflow
0x2450 hal fail: phys=0x6000005948 (vs ok 0x4c4b4a5948)
0x2454 sel3 hal fail: phys=0x6000005990
0x2454 sel=0,1,2,6,7,8: 0xc0000022 info=0 maps=0
0x2454 sel=3,4,5,9,10,11: 0x0 info=4 maps=1
```

---

## 10. Assumptions / caveats / unverified

* The zero-fill and unclamped-Information behavior are from ntoskrnl
  10.0.19041.1 disassembly; other Windows versions can differ (the 0x140cf47d8
  feature flag may be set, or the structure of IopXxxControlFile may differ).
* The page-boundary BSOD from Info>OutLen is reasoned, not yet run on QEMU.
* `HalGetBusDataByOffset` failure semantics assumed: returns 0 and leaves the
  buffer untouched. On real hardware 0:0.0 offset 0x48 may always succeed.
* Cache-aligned pool slack details are from the peer's analysis; our emulator
  models allocation only by requested length.
* The SDDL probe is a QEMU/WinPE Win10 19041 result from the unprivileged-gate
  agent; on other builds the default DACL could differ (the empty-desired-access
  open + FILE_ANY_ACCESS path still applies).
* 0x245C's `Info=8` when OutLen=0: DeviceIoControl returns TRUE with
  lpBytesReturned=8 but IRP_INPUT_OPERATION is not set so no memmove happens.
