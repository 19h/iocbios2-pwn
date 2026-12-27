# Architecture of `iocbios2.sys` and Its Attack Surface

This document describes the target as analyzed in the 2026 research, with
Windows 10 x64 build 19041.1 as the reference kernel. All RVAs are relative to
the driver image base (`0x140000000`) for the driver and to the kernel image
base for `nt`.

---

## 1. Identity and Distribution

### 1.1 Files

| Artifact | Size | SHA-256 | Notes |
|---|---:|---|---|
| `third_party/iocbios2.sys` (analyzed copy) | 38,688 | `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666` | PE FileVersion/ProductVersion 6.5.4.1; countersigned 2019-04-18 |
| Modern re-signed copy (`IocBiosDriver64.sys`) | 38,064 | `e23fdd7422c1b296fa8cb355609d67e5c698e37e2d61c5f0e04e859423c90e83` | Same code, same RVAs; countersigned 2019-06-03 |
| `third_party/iocbios2.c` | 277 KB | `3fbddda5fdbcd9b119a25f2800f87a9d6b3da1c7c4686572f52d4554bb6539a7` | Annotated/decompiled C used for analysis |
| `third_party/iocbios2.sys.i64` | 166 KB | `cf2b52284f0a2f820ac6dfc6e71b69314a32d5e399263584c6029b62f726f060` | IDA database |
| `third_party/ntoskrnl_10.0.19041.1_x64.exe` | 10,218,296 | `25b2a0d539085e598692fdb9deb52fd2e5877ebd702d638098c1194b087194aa` | Reference kernel; PDB `8CF5A3F0-4362-D657-F99E-7B13A5FF6E22` age 1 |

Version fields are intentionally inconsistent and should not be used alone for
identification:

- PE string table FileVersion/ProductVersion: `6.5.4.1`
- `iocbios2.inf` / MSI `File` table DriverVer: `6.5.1.4`
- `xtucomponent.inf` DriverVer: `6.5.1.335`
- IOCTL `0x89FF2004` return value: `0x06050104` = `6.5.1.4`

### 1.2 Deployment variants

The package contains two signed driver payloads with byte-identical code,
sections, imports, RVAs, and bugs:

- **Variant A** (38,688 bytes, analyzed target) is installed on pre-Windows 10
  RS3 systems under `Drivers\IocDriver\64bit\iocbios2.sys` and started by
  `InstallDriver.exe -s` as an auto-start `iocbios2` service.
- **Variant B** (38,064 bytes) is the modern default for Windows 10 RS3+ and
  Windows 11. It is installed as `%12%\iocbios2.sys` via `xtucomponent.inf` and
  `pnputil`, with a demand-start service named `XTUComponent`.

Both are covered by both WHQL catalogs because catalog members hash the PE
Authenticode digest, which is identical:

```text
PE Authenticode SHA-256: BDEB36624C662507A8ECBF7B938B2732CC07244404169600D898326E0A39AE07
PE Authenticode SHA-1:   CE983C44B13B496C8354F13FD9C2AF53D3E84EDA
```

Detection should key on the Authenticode hash or code bytes, not on the file
hash or size. Full evidence: [research/agents/23-variant-diff/findings.md](../research/agents/23-variant-diff/findings.md).

---

## 2. Device, Gate, and Reachability

### 2.1 Device node

`DriverEntry` (RVA `0x8210`) → `IocInitializeDriver` (RVA `0x8000`) creates:

```text
\Device\iocbios2
\DosDevices\iocbios2   -> \\.\iocbios2 for user mode
```

`IoCreateDevice` is called without an explicit security descriptor. The
effective SDDL measured live on Windows 10 19041.1 WinPE is:

```text
O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)S:AI(ML;;NW;;;LW)
```

Consequences:

- `Everyone` has `0x1201bf`, including `FILE_READ_DATA` and `FILE_WRITE_DATA`, so
  ordinary users and low-integrity tokens can open the device read/write.
- `SYSTEM` and `BUILTIN\Administrators` have `FILE_ALL_ACCESS`.
- `RESTRICTED` has read/execute (`0x1200a9`).
- The mandatory label is Low integrity, No-Write-Up.
- AppContainer/LowBox tokens fail `CreateFile` because no ACE covers the
  AppContainer SID or `ALL APPLICATION PACKAGES`; ordinary low-IL tokens are
  not blocked.
- All handled IOCTLs are `FILE_ANY_ACCESS`, so read/write access to the device
  handle is sufficient.

### 2.2 Privilege gate

Every handled IOCTL except `0x89FF2004` calls:

```c
IocCallerHasAuditOrEnvironmentPrivilege(Irp)   // RVA 0x73DC
  = SeSinglePrivilegeCheck(SeAuditPrivilege,            // LUID 0x15
                           Irp->RequestorMode)
 || SeSinglePrivilegeCheck(SeSystemEnvironmentPrivilege, // LUID 0x16
                           Irp->RequestorMode);
```

Semantics verified against 19041.1 `ntoskrnl` and live WinPE:

- The privilege must be **present and enabled** in the effective token.
- `SeAuditPrivilege` normally exists in LocalService/NetworkService tokens and
  in LocalSystem. `SeSystemEnvironmentPrivilege` defaults to Administrators
  and exists in LocalSystem tokens.
- If the thread is impersonating at level ≥ `SecurityImpersonation`, the
  impersonation token is checked; at Anonymous/Identification level the check
  fails.
- `PreviousMode == KernelMode` short-circuits `SePrivilegeCheck` to `TRUE`.
  `SePrivilegeCheck` at RVA `0x5E4C10` contains `test r8b,r8b; je -> mov al,1`.
  A user-mode `NtDeviceIoControlFile` sets `RequestorMode = UserMode`, so the
  user-mode exploit must either carry a gate privilege or change the path to
  look kernel-mode (e.g. `_KTHREAD.PreviousMode = 0`, or patching
  `SeSinglePrivilegeCheck`).
- A failed gate returns `STATUS_PRIVILEGE_NOT_HELD` (`0xC0000061`; Win32 error
  `1314`) and no driver action.
- Only `0x89FF2004` is gate-free. It returns `0x06050104` if `OutLen >= 4`,
  has no device/hardware side effects, and is the fingerprinting oracle.
- In user mode, every gated IOCTL also reaches the privilege-audit path
  `SePrivilegedServiceAuditAlarm`.

Who can reach the gate in practice:

| Caller | Gate result |
|---|---|
| LocalSystem service | Passes (`SeAuditPrivilege` enabled) |
| LocalService / NetworkService service | Passes (`SeAuditPrivilege` normally enabled) |
| Local administrator / elevated admin | Passes (`SeSystemEnvironmentPrivilege` present/enabled or enableable) |
| Standard user, standard groups | Fails |
| UAC-filtered admin built with `DISABLE_MAX_PRIVILEGE` | Fails if only `SeChangeNotifyPrivilege` remains |
| Custom token carrying `SeAuditPrivilege` | Passes |
| AppContainer/LowBox token | Cannot open device |
| Kernel-mode requestor | Passes without any token check |

`XtuService.exe` (`XTU3SERVICE`, LocalSystem, auto-start) enables both gate
privileges and opens `\\.\iocbios2` and `\\.\AcpiCtl`; its exposed WCF named
pipes are a plausible confused-deputy path for local users (runtime pipe ACL
verification remains open). Details:
[research/agents/01-unprivileged-gate/findings.md](../research/agents/01-unprivileged-gate/findings.md)
and
[research/agents/24-driver-extension-surface/findings.md](../research/agents/24-driver-extension-surface/findings.md).

### 2.3 IRP dispatch surface

| IRP major function | Handler behavior |
|---|---|
| `IRP_MJ_CREATE` / `CLOSE` | Success stub; create leaves `Information = 0` |
| `IRP_MJ_DEVICE_CONTROL` | Full 22-case switch in `IocDispatchDeviceControl` (RVA `0x1570`) |
| `IRP_MJ_INTERNAL_DEVICE_CONTROL` | Success-only stub; internal IOCTLs are not dispatched |

All 22 handled device-control codes have:

```text
DeviceType = 0x89FF
Function   = code-derived (0x801..0x93B range of enum values)
Method     = 0 (METHOD_BUFFERED)
Access     = 0 (FILE_ANY_ACCESS)
CTL_CODE   = 0x89FF0000 | (Function << 2)
```

The dispatcher compares the full 32-bit code. Passing `code | 1` or `code | 3`
does not select a variant path; it returns `STATUS_INVALID_DEVICE_REQUEST`
(`0xC0000002`). See [IOCTL_REFERENCE.md](IOCTL_REFERENCE.md) for every code.

---

## 3. Windows 10 19041.1 Buffered-I/O Model

All handled codes are `METHOD_BUFFERED`. The reference kernel behavior shapes
every length and disclosure bug:

1. **SystemBuffer allocation.** `NtDeviceIoControlFile` allocates

   ```text
   ExAllocatePoolWithQuotaTag(PoolType, max(InLen, OutLen), 'Io  ')
   ```

   For a user-mode caller the pool type is `0x204`
   (`NonPagedPoolNxCacheAligned`). The allocation is cache-line aligned and can
   occupy a raw block of `B = align16(N + 0x50)` bytes with returned pointer
   `P` 0x40-aligned and pad `0x00..0x30`; usable size for small requests can be
   as small as `0x20`. This changes exact adjacency for the `0x2460` pool
   overflow and puts the `0x2018` 6-byte slack read inside the cache-aligned
   slack for ordinary request sizes.
2. **Input copy.** The I/O manager copies `InLen` bytes from the caller's input
   into the start of `SystemBuffer`. Bytes beyond `InLen` are uninitialized
   unless the next rule applies.
3. **Tail zero-fill.** On 19041.1, when `OutLen > InLen` and the global dword
   at `nt + 0xCF47D8` is zero (the default), the tail
   `SystemBuffer[InLen .. OutLen)` is zeroed. This neutralizes several older
   "uninitialized tail" claims on the live build.
4. **Completion copy without clamping.** `IopCompleteRequest` calls

   ```c
   memmove(Irp->UserBuffer, SystemBuffer, Irp->IoStatus.Information);
   ```

   without clamping to `OutLen`. `ProbeForWrite` only validated `OutLen` bytes
   (and is skipped when `OutLen == 0`). Therefore:
   - if `OutLen == 0`, no completion copy occurs even if `Information != 0`;
   - if `OutLen > 0` and the driver sets `Information > OutLen`, the I/O manager
     writes past the caller's output buffer.

This gives two distinct bug families: driver-side uninitialized reads
(`SystemBuffer` tail or cache-aligned slack) and I/O-manager-driven user-buffer
overruns from over-reported `Information`.

---

## 4. Driver Internals and State

### 4.1 Dispatch and lengths

`IocDispatchDeviceControl` reads the x64 `IO_STACK_LOCATION`:

```text
Irp->Tail.Overlay.CurrentStackLocation = Irp + 0xB8
  +0x08  OutputBufferLength (Length)
  +0x10  InputBufferLength  (Options)
  +0x18  IoControlCode      (LowPart)
Irp->AssociatedIrp.SystemBuffer = Irp + 0x18
```

Each case checks its own minimum `InLen`/`OutLen`, then performs the operation
on `SystemBuffer`. Exact guards are listed in [IOCTL_REFERENCE.md](IOCTL_REFERENCE.md).

### 4.2 DeviceExtension state

The device extension (`DeviceExtension`, size `0x1C0`) contains the state that
several bugs mutate:

| Offset | Meaning |
|---:|---|
| `+0x188` | Low 32 bits of `MmGetPhysicalAddress()` of the last transferred SystemBuffer/temp buffer (read by `0x242C`) |
| `+0x18C` | Mode/status dword (read by `0x242C`; also affected by `0x2454`/`0x2460` paths) |
| `+0x1A8` | `CallbackObject` created with `ExCreateCallback` |
| `+0x1B0` | `CallbackRegistration` returned by `ExRegisterCallback` |
| `+0x1B8` | Cached-path flag, written **before** the address in `0x248C`; sticky until driver reload |
| `+0x1BC` | 32-bit cached physical address written by `0x248C` |

Consequences:

- Once `0x248C` has been called, all later `0x2018`/`0x201C` calls take the
  cached 32-bit path until the driver is reloaded.
- `0x248C` writes flag `1` at `+0x1B8` before writing the address at `+0x1BC`.
  A concurrent `0x2018`/`0x201C` can observe `flag=1` and a stale/zero address.
- The `Unknown1B8` flag is also checked at cleanup. If it changes during the
  call, the cleanup path may free contiguous memory with `MmUnmapIoSpace`,
  producing the allocator-mismatch race (see V-12 in
  [VULNERABILITIES.md](VULNERABILITIES.md)).
- `0x245C` calls `ExNotifyCallback(DeviceExtension->CallbackObject, 1, NULL)`
  when the low byte of input dword at `+4` is `0x11`. The driver's own callback
  reacts only to `Argument1 == 2`, so the primitive is a trigger useful after
  corrupting callback data.

### 4.3 Key driver RVAs

| RVA | Function / object |
|---:|---|
| `0x1570` | `IocDispatchDeviceControl` |
| `0x185C` | `0x2444` timed-MSR handler body |
| `0x1AC1` | `0x245C` handler body |
| `0x1BF3` | `0x2454` handler body |
| `0x20D9` | `0x248C` handler body |
| `0x2195` | `0x2464` handler body |
| `0x26B0` | `IocReadPhysicalBufferOnBsp` (`0x2018`) |
| `0x2BD8` | `IocReadPortCommandOnBsp` (`0x2484`) |
| `0x3190` | `IocApplyMsrUpdateDpc` (`0x2440`) |
| `0x70A0` | `IocMsrIndexIsAllowed` |
| `0x70C0` | `IocOcMailboxRequestIsAllowed` |
| `0x7298` | `IocReadMsrToBuffer` |
| `0x73B0` | `IocWritePhysicalRange` |
| `0x73DC` | `IocCallerHasAuditOrEnvironmentPrivilege` |
| `0x8000` | `IocInitializeDriver` |
| `0x8210` | `DriverEntry` |
| `0x41A0` | 46-entry allowed-MSR table (`IocAllowedMsrIndexes`) |
| `0x4258` | `0x2464` 4-entry HPET selector table |
| `0x4268` | `0x2460` 12-entry HPET selector table |

---

## 5. Static Tables and Constants

### 5.1 Allowed MSR list (46 entries, `.rdata` RVA `0x41A0`)

```text
0x010, 0x035, 0x08B, 0x0CE, 0x150, 0x194, 0x198, 0x199,
0x19C, 0x1A0, 0x1A2, 0x1AC, 0x1AD, 0x1AE, 0x1AF, 0x1B1,
0x1FC, 0x300, 0x30A, 0x30B, 0x38D, 0x38F, 0x601, 0x602,
0x606, 0x610, 0x611, 0x614, 0x620, 0x621, 0x638, 0x639,
0x640, 0x641, 0x690, 0x6B0, 0x648, 0x649, 0x64A, 0x64B,
0x64C, 0x64F, 0x770, 0x774, 0x1AA, 0x017
```

- `0x2420`, `0x2424`, `0x2430`, `0x2440` enforce this list.
- `0x2424` and `0x2440` skip the OC-mailbox shape filter (which only matters
  for MSR `0x150`); `0x2430` enforces it.
- `0x2444` reads four arbitrary MSR indices per request on up to 64 CPUs and
  ignores the allow-list result entirely.
- The in-memory copy of the table can be patched (four bytes) to add another
  MSR such as LSTAR, enabling a raw `WRMSR` through `0x2424`/`0x2440`.

### 5.2 Fixed PCI config slots (`0x244C` read, `0x2458` write)

| Selector | Bus | Device | Function | Offset | Notes |
|---:|---:|---:|---:|---:|---|
| 0 | 0 | 0x00 | 0 | `0x48` | Host bridge MCHBAR qword; `0x2458` selector 0 is dead |
| 1 | `(MSR 0x300 >> 8) & 0xFF` | 0x0A | 0 | `0xD8` | 8-byte read/write |
| 2 | same | 0x0A | 0 | `0xE8` | 8-byte read/write |
| 3 | same | 0x1E | 0 | `0xD8` | 8-byte read/write |
| 4 | same | 0x1E | 0 | `0xE8` | 8-byte read/write |

Selector ≥ 5 returns `0xC0000022`. HAL read/write failures are ignored by the
caller-facing paths: `0x244C` still returns success and 8 bytes (4 stale on
failure), `0x2458` still returns success.

### 5.3 MCHBAR-relative physical read/write selectors (`0x2450`/`0x2454`)

The driver computes:

```text
base = (qword at PCI config 00:00.0 offset 0x48) & 0x7FFFFF8000
phys = base + offset[selector]
```

| Selector | Offset | `0x2450` read | `0x2454` write |
|---:|---:|:---:|:---:|
| 0 | `0x5948` | yes | **no** (`0xC0000022`) |
| 1 | `0x5E04` | yes | **no** |
| 2 | `0x5918` | yes | **no** |
| 3 | `0x5990` | yes | **yes** |
| 4 | `0x59A4` | yes | **yes** |
| 5 | `0x59A0` | yes | **yes** |
| 6 | `0x5998` | yes | **no** |
| 7 | `0x59C2` | yes | **no** |
| 8 | `0x5E08` | yes | **no** |
| 9 | `0x5994` | yes | **yes** |
| 10 | `0x5DA4` | yes | **yes** |
| 11 | `0x5DA0` | yes | **yes** |

`0x2454` has a control-flow fallthrough: selectors `{0,1,2,6,7,8}` return
`0xC0000022` without calling `IocWritePhysicalRange`. Both handlers use
`MmMapIoSpace(MmCached)`; reliable chunk size is ≤ 64 KiB (`0x40` pages, the
fast path in `MiReserveSystemPtes`). No page alignment is required. Larger
lengths take a slow contiguous-PTE search and can fail under fragmentation or
when the range includes active page-table pages.

If the PCI config read fails, the `0x2450`/`0x2454` base comes from the
attacker-influenced input qword (effectively `(len & 0x7FFF) << 32` plus low
selector bits) because `MasterIrp` is left unchanged.

### 5.4 HPET selector tables

`0x2460` accepts 12 exact 32-bit physical addresses (table at RVA `0x4268`):

```text
0xFED00000, 0xFED00010, 0xFED000F0,
0xFED01000, 0xFED01010, 0xFED010F0,
0xFED02000, 0xFED02010, 0xFED020F0,
0xFED03000, 0xFED03010, 0xFED030F0
```

`0x2464` accepts 4 exact addresses (table at RVA `0x4258`):

```text
0xFED00010, 0xFED01010, 0xFED02010, 0xFED03010
```

Both compare only the low 32 bits; the mapped address is zero-extended. The
input slot is loaded as a qword for the comparison, but only the low dword is
used as the base.

### 5.5 Kernel targets (Windows 10 x64 19041.1)

Kernel image base is leaked at runtime from `0x2444`, e.g.
`nt_base = LSTAR - 0x3AEC80`. Physical addresses of nt image pages are linear
in this test image: `PA(symbol) = nt_phys_base + RVA(symbol)`.

| Symbol / field | RVA or offset | Notes |
|---|---:|---|
| `KiSystemCall64` | `0x3AEC80` | LSTAR target without KVA shadow |
| `KiSystemCall64Shadow` | `0x995180` | LSTAR target when KVA shadow is active |
| `KiSystemCall32` | `0x3AE7C0` | CSTAR target |
| `SeSinglePrivilegeCheck` | `0x5E4B30` | Bytes `48 8b c4 48 89 58 08 57 ...`; patch to `b0 01 c3` |
| `SePrivilegeCheck` | `0x5E4C10` | Returns `TRUE` immediately when `RequestorMode == 0` |
| `PsInitialSystemProcess` | `0xCFB420` | Pointer variable to System `_EPROCESS` |
| `KiServiceTable` | `0xB97D0` | Compact service table; syscall `0x151` (`NtQueryIntervalProfile`) entry at `+0x544` |
| `HalDispatchTable` | `0xC00AB0` | `+8` at `0xC00AB8` initially `xHalQuerySystemInformation` (`0x688A90`); CFG-guarded |
| `NtQueryIntervalProfile` | `0x695ED0` | Useful trigger; CFG-valid target required for HalDispatchTable+8 |
| `KeKvaShadowingActive` | `0x20AB04` | KVA-shadow state |
| `KeKvaShadow` / `KiKvaShadowMode` | `0xE01840` / `0xCFB720` | Additional KVA-shadow flags |
| `HalpHvciEnabled` / `PiIsHVCIEnabled` | `0xC48B50` / `0x734E5C` | HVCI state if present |
| `ExpTestSigningEnabled` | `0xC16784` | Test-signing state |
| `_EPROCESS.UniqueProcessId` | `+0x440` | 8-byte PID |
| `_EPROCESS.ActiveProcessLinks` | `+0x448` | `LIST_ENTRY` |
| `_EPROCESS.Token` | `+0x4B8` | 8-byte `EX_FAST_REF` token field |
| `_EPROCESS.ImageFileName` | `+0x5A8` | 15-byte fixed array; may have stale bytes after NUL |
| `_EPROCESS.Protection` | `+0x87A` | 1-byte `_PS_PROTECTION` |
| `_KPROCESS.DirectoryTableBase` | `+0x28` | Process CR3 value |
| `_KTHREAD.Process` | `+0x220` | Pointer to owning `_EPROCESS` |
| `_KTHREAD.PreviousMode` | `+0x232` | Set to `0` for kernel-mode gate bypass |
| `KPCR+0x188` / `_KPRCB.CurrentThread` | `+0x188` | Current `_KTHREAD` pointer |
| `_KPRCB.KernelDirectoryTableBase` | `KPCR+0x9000` | Kernel CR3 shadow, per-CPU |
| `KPCR.GdtBase` / `IdtBase` | `+0x0` / `+0x38` | Dynamic per-CPU values; user `SGDT`/`SIDT` blocked by UMIP (CR4 bit 11 set in live run) |
| `ci.dll!g_CiOptions` | `ci+0x38378` | Dword zero can relax DSE subject to HVCI/VBS |

Source and verification for these values:
[research/agents/18-kernel-targets/findings.md](../research/agents/18-kernel-targets/findings.md),
[research/agents/19-mitigations-bypass/findings.md](../research/agents/19-mitigations-bypass/findings.md),
and [research/agents/20-dynamic-qemu-runner/findings.md](../research/agents/20-dynamic-qemu-runner/findings.md).

---

## 6. Related Driver Surface in the Same Package

The XTU package ships siblings that are not `iocbios2.sys` but are relevant to
complete attack paths:

| Driver | Device / ID | Key facts |
|---|---|---|
| `XtuAcpiDriver.sys` 4.0.1.3 | `\\.\AcpiCtl`, `ACPI\INT3394` | Same weak `SeAudit`/`SeSystemEnvironment` gate; 17 IOCTLs `0x222000..0x222058`; `0x222034` (`CONTROL_DEVICE_READ`) and `0x222038` (`CONTROL_DEVICE_WRITE`) forward attacker dwords to ACPI `CDRD`/`CDWR`/`GACI`/etc. Dynamic ACPI semantics still open. |
| `iccwdt.sys` 11.7.0.1000 | `ACPI\INT3F0D` | Intel watchdog; key-gated (`SYSTEM`-only device DACL); IOCTLs `0x32E000..0x32E01C`. |
| `XtuService.exe` | `XTU3SERVICE`, LocalSystem | Auto-start service; enables `SeAudit`, `SeSystemEnvironment`, `SeShutdown`; opens both devices; exposes WCF named pipes that may act as a confused deputy. |

Details: [research/agents/24-driver-extension-surface/findings.md](../research/agents/24-driver-extension-surface/findings.md).

---

## 7. Harness Architecture (for Live Tests)

The live WinPE runner uses:

- **Target driver:** `third_party/iocbios2.sys`, copied by `startnet.cmd` to
  `X:\Windows\System32\drivers` and loaded as `iocbios2`.
- **`PhysHelper`** (`exploit/windows/physhelper.c`, test-signed): physical
  read/write oracle, signature scan (`0x804`), `MapIoSpace` stress test
  (`0x808`), and `_EPROCESS` lookup by PID/name (`0x80C`).
- **`PortHelper`** (`exploit/windows/porthelper.c`, test-signed): I/O port
  IN/OUT, MSR, control registers, VA→PA via `MmGetPhysicalAddress` at
  `0x930`, and kernel VA read.
- **`loaddrv.exe`**: installs the test certificate into `TrustedPublisher` and
  `TrustedRoot`, creates kernel services, and starts them.
- **Result disk:** FAT16 image (`third_party/iocdata_base.raw`) containing
  `IOCDATA.TAG`; the startup script scans drive letters for this tag and writes
  output to `HAVOC.TXT`.
- **Boot ISO:** `third_party/winpe_exp_crlf.iso`, with test signing and
  integrity checks disabled in its BCD, modified `startnet.cmd`, and helper
  binaries under `X:\ioc\`.

The exact commands and manual procedure are in [REPRODUCTION.md](REPRODUCTION.md).
