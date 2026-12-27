# iocbios2.sys — 32-bit / WoW64 / x86 compatibility attack surface

Agent: `wow64-x86`  
Scope root: `/Users/int/Downloads/PredatorSense_Acer_V3.00.3062_W11x64/extracted/PredatorSense_I_msi/msiextract/Intel/Intel(R) Extreme Tuning Utility`  
Target: `Drivers/IocDriver/64bit/iocbios2.sys` (v6.5.4.1, 38688 bytes) and the identical-code re-signed copy `Drivers/iocbios2.sys` (38064 bytes).  
Working artifacts: `.../weaponization/wow64-x86/`

---

## Executive summary (top ideas)

1. **There is no 32-bit `iocbios2.sys` and no x86 INF install path.** Both driver INFs are `NTamd64` only, and every XTU user-mode service/DLL is 32-bit x86 (`XtuService.exe` — CLR `0xB` = `ILONLY|32BITREQUIRED|STRONGNAMESIGNED`) installed into `%SystemRoot%\SysWOW64` (INF DirID `16425` = `CSIDL_SYSTEMX86`). On 64-bit Windows the 32-bit XTU stack reaches the single x64 driver through WoW64; on an x86-only Windows edition the INF has no matching `NTx86` section, so there is no device at all. `xtucomponent.inf` installs the 32-bit service as auto-start **LocalSystem** `XTU3SERVICE` from `SysWOW64` and a demand-start kernel service `XTUComponent` pointing at `%12%\iocbios2.sys`.

2. **No pointer truncation in the 22 IOCTL wire formats, and alternate METHOD bits do not open a direct/neither path.** All 22 codes are `METHOD_BUFFERED` + `FILE_ANY_ACCESS`, and all input/output fields are fixed-width `ULONG`/`ULONG64` (no `PVOID`/`ULONG_PTR`/`SIZE_T` fields). The switch compares the full 32-bit `IoControlCode`, including bits 0–1, so changing method bits on the same function (`0x89FF2005/6/7`) or access bits (`0x89FF6004/A004`) is rejected with `0xC0000002` in Unicorn before touching the buffer. Structure layouts are therefore bitness-identical provided the 4-byte-packed offsets used by MSR update structs (`u64` at +4/+12/+20) are honored; natural-alignment clients on x86 or x64 would both misalign identically.

3. **Concrete 32-bit data-width bug in driver state: IOCTL `0x89FF248C` (“set MSI physical address”) stores only a 32-bit `ULONG` physical address** at `DeviceExtension+0x1BC`. IOCTLs `0x89FF2018` / `0x89FF201C` then load that DWORD and zero-extend it into a `PHYSICAL_ADDRESS` for `MmMapIoSpace`. Physical targets above 4 GiB cannot be expressed (e.g. `0x1_23456789` becomes `0x23456789`; `0x1_00000000` becomes 0). Proven in Unicorn: after `0x248C` with `0x12345678`, the subsequent `0x2018` calls `MmMapIoSpace(0x0000000012345678, 0xC00, ...)`.

4. **The device is effectively world-open to non-AppContainer callers; only the in-driver privilege gate restricts privileged IOCTLs.** Default `IoCreateDevice` descriptor observed in Win10 19041 QEMU:
   `O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)S:AI(ML;;NW;;;LW)`.
   Everyone gets `0x1201bf` (read/write data, EA, attributes, read control, synchronize); Low mandatory label `NW` does not block Low IL. All IOCTLs are `FILE_ANY_ACCESS`, so even a `CreateFile` with desired access 0 suffices. Only `0x89FF2004` is gate-free; privileged IOCTLs require an **enabled** `SeAuditPrivilege` (LUID 0x15) or `SeSystemEnvironmentPrivilege` (LUID 0x16), otherwise `0xC0000061` (Win32 `1314`). Standard users and Low-IL processes can open read/write and reach the version IOCTL; any token that has SeAudit/SeSystemEnvironment enabled (e.g. custom SeAudit token; default service accounts such as LocalService/NetworkService that hold it) can reach all IOCTLs. A LowBox/AppContainer token is the exception: it gets `ACCESS_DENIED` (5) on every `CreateFile` access, including access 0, because the default DACL has no AppContainer/ALL APPLICATION PACKAGES ACE.

5. **Unchecked `OutputBufferLength` / SystemBuffer bounds edges on 32-bit-reachable IOCTLs (corrected with Win10 19041 I/O-manager behavior).**
   - `0x89FF245C` validates `InputBufferLength >= 7`, never validates `OutputBufferLength`, and always sets `IoStatus.Information = 8`. On Win10 19041, `IopXxxControlFile` zero-fills the SystemBuffer tail when `OutputBufferLength > InputBufferLength`, so `InLen=7, OutLen=8` returns zeros (not stale pool); the *real* bug is `InLen=7, OutLen<=7`: SystemBuffer is exactly 7 bytes, but the completion path copies `IoStatus.Information` bytes **without clamping to OutputBufferLength**, so the kernel reads 1 byte past SystemBuffer and the I/O manager writes 8 bytes to a user buffer declared as 0–7 bytes (user-buffer overrun and 1-byte pool over-read). Unicorn: `0x245C inlen=7 outlen=7 ... out=00000000110000 guard_after[0]=0x99` (8th byte is the byte at SystemBuffer+7).
   - `0x89FF248C` also sets `IoStatus.Information = 4` with no `OutputBufferLength` check (output can be 0); `0x89FF2018` copies `MasterIrp->Eax` bytes from input+6 after checking only `InputBufferLength >= 7` (6-byte SystemBuffer over-read even after zero-fill); `0x89FF2484/0x2488` return `Information = OutputBufferLength` while writing only 8/4 bytes (on 19041 the tail is zero-filled when OutLen>InLen, so this is an over-copy of zeros/input, not stale-pool leak); `0x89FF2460` writes the input high-DWORD length into an 8-byte output buffer (pool overflow), and `0x89FF2464` can do the same with its input length.
   - Per ioctl-cartographer's ntoskrnl 19041.1 disassembly: completion copy at `nt!0x140283672–0x1402836a1` (`mov r8,[irp+0x38]; mov rdx,[irp+0x18]; mov rcx,[irp+0x70]; call memmove`) has **no clamp to OutputBufferLength**; four handlers return Information > OutputBufferLength: `0x245C` (8), `0x248C` (4), `0x2460` (length, OutLen>=8), `0x2464` (length, OutLen>=4). SystemBuffer tail zero-fill is at `nt!0x1405e113a` gated by BSS `nt!0x140cf47d8==0`.
   - These are not 32-bit-specific but are reachable identically from 32-bit WoW64 callers and are the concrete bug paths a 32-bit exploit would use.

6. **Interface drift between XTU 32-bit client and this driver: 3 XTU enum IOCTLs are unhandled.** XTU's `IronCity.Common.XtuIocBiosConstants` enum has 25 functions: `0x802` GET_ACPI_TABLE (`0x89FF2008`), `0x805` RESERVED_1 (`0x89FF2014`), and `0x920` GFX_DRIVER_RESET_REQUEST (`0x89FF2480`) are not in the driver switch and return `0xC0000002`. The driver reports interface version `0x06050104` (6.5.1.4) even though its PE version is 6.5.4.1. XTU's `Common.dll` also exposes `DisableDriverInterfaceLevelCheck`.

---

## 1. Bitness inventory (all package executables)

See `package_bitness.txt` for the full scanner output. Key facts:

| Component | Path | Machine | CLR flags | Notes |
|---|---|---|---|---|
| XTU service | `Drivers/XtuService.exe` | PE32 i386 `0x14c` | `0xB` = ILONLY, **32BITREQUIRED**, strong-name | runs under WoW64; installed to DirID 16425 |
| XTU core managed DLLs | `Common.dll`, `HardwareAccess.dll`, `HardwareServices.dll`, `HardwareAccessInterfaces.dll`, `HardwareServiceInterfaces.dll`, `PlatformDetection.dll`, `ProfileHelperModel.dll`, `XtuApplication.dll`, `XtuApplicationInterfaces.dll`, `XtuCoreServer.dll`, `XtuInterface.dll`, `IntelOverclockingSDK.dll`, `IntelBenchmarkSDK.dll`, `Interop.IccProxy.dll`, `Microsoft.Practices.Unity.dll` | PE32 i386 `0x14c` | Common/several `0x9` AnyCPU; HardwareAccess/ XtuApplication/etc `0xB` 32BITREQUIRED | loaded by 32-bit XtuService → 32-bit CLR; `Common.dll` is ConfuserEx-obfuscated (invalidated normal IL decompilation) |
| Native x86 helpers | `ICCLib_v1.dll`, `ICCLib_v2.dll`, `msvcr110.dll`, `msvcp110.dll`, `PerfTuneAppMutex.dll` | PE32 i386 `0x14c` | native (`0x10` clr flags for ICCLib) | copied to SysWOW64 |
| Benchmark plugin | `Drivers/x86/XtuBenchmark.dll` (170160 B) / `Drivers/x64/XtuBenchmark.dll` (210608 B) | `0x14c` / `0x8664` | mixed-mode `0x18` | only x86/x64 pair in package |
| iOC driver | `Drivers/iocbios2.sys` (38064 B, sha256 `e23fdd74…`) | `0x8664` | n/a | code-identical copy B; installed by `xtucomponent.inf` |
| iOC driver (target) | `Drivers/IocDriver/64bit/iocbios2.sys` (38688 B, sha256 `76a30204…`) | `0x8664` | n/a | code-identical; cert table differs (`0x4920` vs `0x46b0` bytes) |
| Installers | `Drivers/IocDriver/InstallDriver.exe`, `Drivers/dpinst.exe` | `0x8664` | n/a | x64 only |
| Watchdog | `Drivers/IccWdtDriver/ICCWDT_Driver/iccwdt.sys` (34384 B x86) + `x64/iccwdt.sys` (39504 B) | `0x14c`/`0x8664` | n/a | `ICCWDT.inf` has `ntx86,ntamd64`; separate device `ACPI\INT3F0D`, not `iocbios2` |
| ACPI driver | `Drivers/AcpiDriver/64bit/XtuAcpiDriver.sys` | `0x8664` | n/a | separate `\\.\AcpiCtl` (XTUExtension.inf NTamd64 only) |

- Both `iocbios2.sys` copies have identical section bytes/timestamps (`.text/.rdata/.data/.pdata/PAGE/INIT/.rsrc/.reloc` identical). Only the Authenticode certificate table size/content differs.
- No `/x86` directory exists under `IocDriver/`; `iocbios2.inf` contains only `[SourceDisksNames.amd64]`, `[SourceDisksFiles.amd64]`, `[Manufacturer] … NTamd64`, and `[IntelCorp.NTamd64]`.

## 2. INF, service, and device setup

### `iocbios2.inf`
```
[Version] Class=System (4d36e97d-e325-11ce-bfc1-08002be10318), DriverVer=04/18/2019,6.5.1.4, CatalogFile=IOCBios2.cat
[Manufacturer] %Provider%=IntelCorp,NTamd64
[IntelCorp.NTamd64] %OCServiceName%=IOCInstall64,iocbios2
[IOCInstall64] CopyFiles=IOC.CopyFiles ; AddService=%OCServiceName%,,OC.Service
[IOC.CopyFiles] iocbios2.sys,,,2
[OC.Service] ServiceType=1 StartType=1 ErrorControl=1 DisplayName="Intel(R) Overclocking Device Driver"
             ServiceBinary=%12%\iocbios2.sys AddReg=OC.AddRegistry   ; OC.AddRegistry is empty
```
No `AddReg` security/SDDL, no device hardware ID node except AddService section token `iocbios2`, no x86 section.

### `xtucomponent.inf`
```
[Version] Class=SoftwareComponent (5c4c3332-344d-483c-8739-259e934c9cc8), DriverVer=06/03/2019,6.5.1.335
[Manufacturer] %Mfg%=IntelDevice, NTamd64.6.1, NTamd64
HWID: SWC\PROVIDER_Intel_COMPONENT_XTU
[DestinationDirs] DefaultDestDir=12
  XTUComponent.CopyDriver=12      -> C:\Windows\System32\drivers\iocbios2.sys (copy B, 38064 B)
  XTUComponent.CopySvc=16425      -> CSIDL_SYSTEMX86 = C:\Windows\SysWOW64 (XtuService.exe + 19 unique x86 DLLs (20 CopySvc entries; Interop.IccProxy.dll listed twice))
  XTUComponent.CopyMSVC=16425     -> msvcr110.dll, msvcp110.dll (x86)
[XTUComponent_Install.NT.Services]
  AddService = XTUComponent,2,IOCDriverService   ; type=1 kernel, start=3 demand, binary %12%\iocbios2.sys
  AddService = XTU3SERVICE,0x000001f8,XTUAppService,,Application,XTU
[XTUAppService] type=0x10 WIN32_OWN_PROCESS, start=2 AUTO_START, LocalSystem (no ObjectName),
                ServiceBinary=%16425%\XtuService.exe, AddReg empty (Application log XTU)
```
- **DirID 16425 = 0x4029 = 0x4000+41 = CSIDL_SYSTEMX86 = `%SystemRoot%\SysWOW64`** on x64. It is not `%ProgramData%` (that is DirID 16419 / CSIDL_COMMON_APPDATA = `0x4023`). This is central to the WoW64 surface: the 32-bit XtuService.exe and all its 32-bit managed/native DLLs are placed directly in SysWOW64 (including legacy VC11 runtime DLLs that shadow/coexist there).
- The kernel service name created by `xtucomponent.inf` is **`XTUComponent`**; `iocbios2.inf` creates the space-containing service name `Intel(R) Overclocking Device Driver`. Only when the older pre-RS3 `InstallDriver.exe -s` path is used is the service name `iocbios2` (per variant-diff report).
- No device interface class/node (no `[DeviceInstall]`/hardware ID for iocbios2; standalone control device created in DriverEntry). No SDDL/Security AddReg in either INF.

### Device creation (driver `IocInitializeDriver` at RVA 0x8000)
- `IoCreateDevice(DriverObject, 0x1C0, L"\\Device\\iocbios2", DeviceType=0x2A (FILE_DEVICE_BUS_EXTENDER), Characteristics=0, Exclusive=0, &DeviceObject)` — **no explicit security descriptor**.
- After creation: `DeviceObject->Flags |= 4` (DO_BUFFERED_IO), `DeviceObject->Characteristics = 0x100` (FILE_DEVICE_SECURE_OPEN), subsequent `IoCreateSymbolicLink(L"\\DosDevices\\iocbios2", L"\\Device\\iocbios2")`.
- Major functions: IRP_MJ_CREATE/CLOSE/READ(0xE? check: MajorFunction[0]=create success, [2]=close, [0xE]=DEVICE_CONTROL → IocDispatchDeviceControl, [0xF]/[0x10]/[0x12]/[0x16]/[0x17] success handlers). Only `IRP_MJ_DEVICE_CONTROL` has logic.
- Device object is global (system namespace), shared by all sessions (including Session 0 service and interactive/remote sessions). No per-session isolation.
- QEMU-observed default descriptor on Win10 19041/19041.1: `O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)S:AI(ML;;NW;;;LW)`. Interpretation:
  - Owner `BA` (BUILTIN\Administrators), Group `SY` (SYSTEM).
  - `WD` (Everyone) allowed `0x1201bf` = SYNCHRONIZE(0x100000) + READ_CONTROL(0x20000) + FILE_READ_DATA(0x1)+FILE_WRITE_DATA(0x2)+FILE_APPEND_DATA(0x4)+READ_EA(0x8)+WRITE_EA(0x10)+EXECUTE(0x20)+READ_ATTRIBUTES(0x80)+WRITE_ATTRIBUTES(0x100). This includes GENERIC_READ and GENERIC_WRITE.
  - SYSTEM and BUILTIN\Administrators have FILE_ALL_ACCESS (0x1F01FF).
  - Restricted Code (`RC`) has 0x1200a9 (read/execute/read attrs/EA/read control/synchronize).
  - SACL mandatory label `LW` (Low) with `NW` no-write-up: Low IL and above can write; no Medium no-write-up barrier. (The exact SDDL is from the independent WinPE QEMU probe by agent `unprivileged-gate`; my own probe repeats it — see QEMU section.)
- Practical effect: any local user (including 32-bit standard user / Low-IL process) can `CreateFileA("\\\\.\\iocbios2", GENERIC_READ|GENERIC_WRITE, ...)`, and since all IOCTLs are `FILE_ANY_ACCESS`, a `CreateFile` with `dwDesiredAccess=0` is also sufficient for every IOCTL (only the driver's `SeSinglePrivilegeCheck` gate applies beyond handle access).

## 3. How 32-bit / WoW64 callers reach the x64 driver

1. 32-bit XTU assemblies (e.g. `XtuService.exe`, `Common.dll`, `HardwareAccess.dll`) run under WOW64. `Common.dll` (ConfuserEx) contains `IronCity.Common.NativeMethods` P/Invoke:
   - `CreateFileW/A` (`kernel32.dll`), `CloseHandle`, `CreateEvent`, `ResetEvent`, `GetOverlappedResult`,
   - two `DeviceIoControl` overloads (`byte[]` buffers + `NativeOverlapped`, and `object`/`AsAny` + `NativeOverlapped`),
   - device path `L"\\\\.\\IOCBIOS2"` (from metadata #US string at file offset 0x4713c) and `IronCity.Common.DriverWrapper`/`MsrDriverWrapper`/`DriverWrapperExtensions`.
2. The 32-bit syscall stub invokes `NtDeviceIoControlFile`; WOW64 converts the 32-bit syscall arguments and 32-bit `IO_STATUS_BLOCK` layout into the x64 kernel interface. The I/O manager builds a native x64 IRP and x64 `_IO_STACK_LOCATION`.
3. For all 22 codes, `IoControlCode` has method bits `(code >> 0) & 3 == 0` (METHOD_BUFFERED) and access bits `(code >> 14) & 3 == 0` (FILE_ANY_ACCESS). With `DO_BUFFERED_IO` and METHOD_BUFFERED the I/O manager:
   - probes/locks the 32-bit user input buffer, allocates a native kernel `SystemBuffer` of `max(InputBufferLength, OutputBufferLength)` bytes, copies input bytes in;
   - sets `Irp->AssociatedIrp.SystemBuffer` (the driver's `MasterIrp`) to that kernel pointer; fields in `Parameters.Read.Length` = OutputBufferLength (`ULONG`), `Parameters.Create.Options` = InputBufferLength (`ULONG`), `Parameters.Read.ByteOffset.LowPart` = IoControlCode (`ULONG`).
   - On completion, copies `IoStatus.Information` bytes from SystemBuffer to the user output buffer (see QEMU evidence for whether the I/O manager caps by OutputBufferLength).
4. No driver IOCTL payload contains a user pointer, handle, or pointer-sized field. Therefore 32-bit callers cannot cause pointer truncation via IOCTL input; the only pointer-sized values are kernel addresses (`SystemBuffer`, DeviceExtension, IRP), all 64-bit inside the driver. `HANDLE` values are 32-bit-significant kernel handle indexes; no truncation.
5. `SeSinglePrivilegeCheck` receives `PreviousMode = Irp->RequestorMode = UserMode` for WoW64 callers, same as native x64 user callers. With `UserMode`, the kernel checks the effective **thread impersonation token** when impersonation level >= SecurityImpersonation (2, e.g. our `DuplicateTokenEx` test), else the primary token; the privilege must be Present and Enabled.
6. **Method/access-bit confusion is not reachable** because the dispatch switch compares the full 32-bit code (e.g. `0x89FF2004`, not a masked function-level value). Unicorn: `0x89FF2005` (METHOD_IN_DIRECT), `0x89FF2006` (METHOD_OUT_DIRECT), `0x89FF2007` (METHOD_NEITHER), `0x89FF6004` (access=1), `0x89FFA004` (access=2) all return `STATUS_INVALID_DEVICE_REQUEST 0xC0000002` before reading the buffer. Thus there is no METHOD_NEITHER user-pointer dereference path and no direct-I/O MDL path from a 32-bit caller.

### Wire-format / packing table (all 22 handled codes)

All codes: device type `0x89FF`, method 0 (buffered), access 0 (`FILE_ANY_ACCESS`). Gate = `SeSinglePrivilegeCheck(0x15 or 0x16)` unless noted. Sizes are decimal/hex from the decompiled dispatch and verified by emulator.

| Code | XTU enum / handler | In min | Out min | Driver behavior / fields |
|---|---|---|---|---|
| `0x89FF2004` | GET_VERSION | 0 | 4 | no gate; writes `0x06050104` (4 bytes); returns Information=4 |
| `0x89FF2018` | READ_BIOS_SETTINGS / physical buffer read | 7 | `size` | gate; in `{u32 size@0; u8 port@4; u8 pad@5; u8 data[]@6}`; copies `size` bytes from in+6 (6-byte over-read if inlen<size+6); out is `size` bytes; Information=size |
| `0x89FF201C` | WRITE_BIOS_SETTINGS / physical buffer write | `size+7` (u64) | 4 | gate; same input header; writes via I/O-port DPC; out 4 status |
| `0x89FF2420` | READ_MSR_SETTINGS | 12 | 8 | gate; in `{u32 msr@0; u32 pad@4; u32 pad@8}`; allowed-MSR list (46 entries at RVA 0x41A4); out u64 MSR value |
| `0x89FF2424` | READ_MODIFY_WRITE_MSR_SETTINGS | 20 | 4 | gate; in `{u32 msr@0; u64 mask@4; u64 value@12}` (packed-4); allowed list; out status |
| `0x89FF2428` | READ_CPUID_SETTINGS | 20 | 16 | gate; in 16 bytes + leaf@16; out 16 bytes `IOC_CPUID_REGS` |
| `0x89FF242C` | GET_LAST_BIOS_ERROR | 0 | 8 | gate; returns 8-byte cached echo at DeviceExtension+0x188/0x18C; Information=8 |
| `0x89FF2430` | WRITE_MSR_SETTINGS | 12 | 4 | gate; in `{u32 msr@0; u64 value@4}` packed; allowed list; for 0x150 extra mailbox command filter; out status |
| `0x89FF2434` | READ_CPUIDEX_SETTINGS | 24 | 16 | gate; in `IOC_CPUID_QUERY_EX` (16+leaf+subleaf); out 16 bytes CPUID |
| `0x89FF2440` | WRITE_CORE_MSR | 28 | 4 | gate; in `{u32 msr; u64 cpu_mask@4; u64 mask@12; u64 value@20}` packed-4; broadcasts via DPC; out status |
| `0x89FF2444` | READ_CORE_MULTI_MSR | 24 | 2072 (`0x818`) | gate; in `{u64 cpu_mask@0; u32 msr[4]@8}`; out `IOC_TIMED_SAMPLE` (0x818); bad MSR only sets status field, still returns success |
| `0x89FF2448` | READ_CORE_CPUID | 16 | 1032 (`0x408`) | gate; in `{u64 cpu_mask@0; u32 leaf@8}` + 4 pad; out `IOC_CPUID_RESULTS` |
| `0x89FF244C` | READ_PCI | 4 | 8 | gate; selector 0..4 → fixed PCI config reads; returns 8 bytes; ignores HalGetBusData status |
| `0x89FF2450` | READ_MCHBAR | 8 | `in[4]` | gate; in `{u32 selector@0; u32 len@4}`; MCHBAR base from PCI config & 0x7FFFFF8000 + offset table; copies len bytes |
| `0x89FF2454` | WRITE_MCHBAR | `max(len-1,0)+9` / 9 | 4 | gate; in `{u32 sel; u32 len; u8 data[len]}`; writes physical range via MCHBAR base; out status |
| `0x89FF2458` | WRITE_PCI | 12 | 4 | gate; in `{u32 selector; u8 data[8]@4}`; fixed PCI config writes; out status |
| `0x89FF245C` | MAILBOX_MSR_READ_WRITE (per XTU name) / notify | 7 | **0 (unchecked)** | gate; reads byte@4; if `in[4]==0x11` calls `ExNotifyCallback(\Callback\OcMailboxGTChangeCallback, 1, NULL)`; sets Information=8 with no OutputBufferLength check |
| `0x89FF2460` | READ_HPET | 8 | 8 | gate; low32 address must be in 12-entry table (RVA 0x4268); high32 = length copied to SystemBuffer; out min only 8 → pool overflow for length>8 (existing BSOD) |
| `0x89FF2464` | WRITE_HPET | 9 | 4 | gate; in `{u32 sel@0; u32 len@4; u8 data[]@8}`; allowed selection 0..3; writes HPET physical range; out status |
| `0x89FF2484` | READ_LENOVO_SETTINGS / port read | 23 (`0x17`) | 8 | gate; fixed 23-byte in; I/O-port command DPC; writes 8 bytes; sets Information=OutputBufferLength (OutLen>8 returns input/zero-filled tail, not stale pool on 19041) |
| `0x89FF2488` | WRITE_LENOVO_SETTINGS / port write | 23 | 4 | gate; fixed 23-byte in; writes port command; only 4 bytes written; sets Information=OutputBufferLength (OutLen>4 echoes input/zeros on 19041) |
| `0x89FF248C` | WRITE_MSI_PHYSICAL_ADDRESS | 4 | **0 (unchecked)** | gate; reads u32 addr@0, sets DeviceExtension[0x1B8]=1 and DWORD at +0x1BC (high DWORD never stored); sets Information=4 with no OutputBufferLength check |

XTU enum-only (unhandled by this driver, default `0xC0000002`): `0x89FF2008` (function 0x802), `0x89FF2014` (0x805), `0x89FF2480` (0x920).
Allowed-MSR table (46 DWORDs at file RVA 0x41A4): `0x35,0x8b,0xce,0x150,0x194,0x198,0x199,0x19c,0x1a0,0x1a2,0x1ac,0x1ad,0x1ae,0x1af,0x1b1,0x1fc,0x300,0x30a,0x30b,0x38d,0x38f,0x601,0x602,0x606,0x610,0x611,0x614,0x620,0x621,0x638,0x639,0x640,0x641,0x690,0x6b0,0x648,0x649,0x64a,0x64b,0x64c,0x64f,0x770,0x774,0x1aa,0x17,0xfed00010`.

**Packing details:** every structure has only 32/64-bit fields. The only non-natural offsets are the packed-4 MSR structures: `0x2424`/`0x2430` place a `u64` at +4; `0x2440` places `u64` at +4/+12/+20. On x86 MSVC default alignment is 8 for `__int64` just like x64, so a natural struct would also insert padding on both; a client must use `#pragma pack(4)` / byte serialization. There is no pointer field whose size would differ between x86 and x64. The 16-byte CPUID structs use `ULONG` only.

## 4. Concrete 32-bit-relevant issues

### Issue A — `0x89FF248C`: 32-bit physical-address truncation in DeviceExtension (new)
- Root cause: `IocDispatch` case `0x89FF248C` does:
  ```
  v63 = MasterIrp->Eax;                 // ULONG from user
  *((BYTE *)DeviceExtension + 0x1B8) = 1;
  *((DWORD *)DeviceExtension + 0x6F) = v63;  // offset 0x1BC, only 4 bytes
  ```
  and `IocReadPhysicalBufferOnBsp` / `IocWritePhysicalBufferOnBsp` construct:
  ```
  MmMapIoSpace(PhysicalAddress: (PHYSICAL_ADDRESS)*(unsigned int *)&Extension->Unknown1B8[4],
               NumberOfBytes: 0xC00, CacheType: MmNonCached)
  ```
  The `PHYSICAL_ADDRESS` high `LONG64` is zero because only a DWORD is loaded (zero-extended into RCX before `MmMapIoSpace`).
- Impact: cached physical buffer target is limited to 0..0xFFFFFFFF. Any physical address above 4 GiB wraps/truncates to its low 32 bits (e.g., `0x1_0000_0000`→0; `0x1_2345_6789`→`0x23456789`). On a >4 GiB x64 machine, this prevents the 0x201C/0x2018 cached-buffer flow from targeting high RAM/MMIO and could map the wrong low page. Also no validation that mapped range [addr, addr+0xC00) stays below 4 GiB; `mm=0xFFFFF800` wraps across 4 GiB.
- Unicorn proof: `demo_wow64.py` T3 output:
  ```
  0x248C status=0x0 info=0x4
  DEVEXT[0x1B8] flag=0x1  DEVEXT[0x1BC] cached_phys=0x12345678
  0x2018 status=0x0 info=0x20 map_log=[(305419896, 3072, 0, 12884902016), ...]
  MmMapIoSpace used phys=0x12345678 (high dword zero-extended; cannot encode >4GiB)
  ```
  (`305419896 = 0x12345678`, `3072 = 0xC00`.)

### Issue B — `0x89FF245C`: Information=8 with unchecked OutputBufferLength; 1-byte SystemBuffer over-read / user-output overrun
- Check: only `InputBufferLength >= 7` and gate; no `OutputBufferLength` check. Driver always sets `IoStatus.Information = 8` (shared `LABEL_26`).
- **Case `InLen=7, OutLen>7`:** `IopXxxControlFile` zero-fills SystemBuffer tail up to OutLen on 19041, so the 8th byte is zero (not stale pool). Unicorn's 0xCC prefill overstates this case: `0x245C inlen=7 outlen=8 ... out=00000000110000cc` (emulator does not model the I/O-manager zero-fill).
- **Case `InLen=7, OutLen<=7` (true bug):** SystemBuffer is 7 bytes; driver reports Information=8; completion copies 8 bytes without clamping to OutLen, reading 1 byte past SystemBuffer and writing 8 bytes to the caller's output pointer even if OutputBufferLength is 0. Unicorn:
  ```
  0x245C inlen=7 outlen=0 sysalloc=7 status=0x0 info=0x8 ncopy=0
    SystemBuffer after dispatch (7 alloc + guard): 000000001100009999999999
  0x245C inlen=7 outlen=7 sysalloc=7 status=0x0 info=0x8 ncopy=7 out=00000000110000 guard_after[0]=0x99
    unclamped 8th byte would be SystemBuffer+7 = guard_after[0] = 0x99
  ```
  On a real kernel `guard_after[0]` is adjacent pool memory; the copy also overruns the caller's declared output buffer by `8 - OutLen` bytes for OutLen 1..7 (QEMU own run confirms OutLen=1 writes 8 guard bytes `0000000011000000`; OutLen=0 returns ret=8 without writing the guard pointer on 19041).
- If `InputBufferLength` is 7 and `OutputBufferLength>=8`, no stale leak on 19041; if `InputBufferLength>=8`, no leak. The pre-existing “0x245C uninit leak” claim is therefore Windows-version/build dependent; the outlen<=7 over-read/overrun is the reliable defect.
### Issue C — `0x89FF248C`: Information=4 with no OutputBufferLength check (new edge)
- Check: only `InputBufferLength >= 4`; no `OutputBufferLength` check. Driver sets `IoStatus.Status=0`, `IoStatus.Information=4`. Own QEMU run: `0x248C` with `OutputBufferLength=0` and a valid guard pointer returned `ok=1 ret=4` but left guard bytes `0xAA` unchanged; `lpOutBuf=NULL/outlen=0` also returned `ok=1 ret=4`. By the same unclamped completion-copy mechanism proven for `0x245C` at OutLen=1 (8 guard bytes overwritten), `0x248C` at OutLen=1–3 should write 4 bytes past the declared output size (not separately timed); OutLen=0 is a no-copy, stale-count success edge. APIs may trust `lpBytesReturned=4` despite no output buffer.
### Issue D — 32-bit reachable existing buffer-length bugs (not new, but exact conditions)
- **`0x2018` 6-byte SystemBuffer over-read:** dispatch checks `InputBufferLength >= 7` and `OutputBufferLength >= size`, but `IocReadPhysicalBufferOnBsp` copies `size` bytes from `SystemBuffer+6` (Request+6). With inlen=7, outlen=size, the read spans `[6,6+size)` in a `size`-byte SystemBuffer, i.e. 6 bytes beyond; Unicorn T4 confirms `memcpy_s(dest=sysbuf, src=sysbuf+6, count=0x20)` over a 0x20-byte input.
- **`0x2460` HPET pool overflow:** only `OutputBufferLength >= 8` is checked; high DWORD of the 8-byte input is copied as length into an 8-byte SystemBuffer; length 0x400 produces 0x400-byte pool overflow (existing BSOD).
- **`0x2484`/`0x2488` output over-copy:** set `Information = OutputBufferLength` while writing only 8/4 bytes; for OutLen 8..23/4..23 the output tail echoes the request bytes; for OutLen>inputlen(23) the 19041 SystemBuffer zero-fill makes the tail zeros (not stale pool). Sizes are not clamped by the driver but stay within the user output buffer because Information==OutLen.
- **`0x2444` MSR allow-list bypass and `0x2448` etc.** apply identically to 32-bit callers; all are gate-gated by the same weak privilege check.

### Issue E — Device ACL / low-IL / session access
- Default device SDDL observed: Everyone read/write (`0x1201bf`), Low mandatory label `NW`, no explicit device ACL in INF. Any 32-bit process in any session (interactive, session 0 service, remote session) can open `\\.\iocbios2` read/write; Low IL is not blocked. `FILE_ANY_ACCESS` means `dwDesiredAccess=0` also works for all IOCTLs.
- **AppContainer/LowBox cannot open the device at all by default.** WinPE QEMU `unprivileged-gate` probe created a lowbox token with `NtCreateLowBoxToken` (package SID `S-1-15-2-1-2-3-4-5-6-7`, IL Low) and every `CreateFile` access (including `0`, `FILE_READ_ATTRIBUTES`, `GENERIC_READ`, `GENERIC_WRITE`) failed with Win32 error 5 (`ACCESS_DENIED`). The default DACL has no ACE for the package SID / `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) / `ALL RESTRICTED APPLICATION PACKAGES`; Everyone `WD`/Restricted Code `RC` are not sufficient for the lowbox restricted-SID check. Therefore a 32-bit AppContainer process cannot reach even the gate-free `0x2004` unless the device DACL is changed (or the package SID/capability is added). My probe2 repeats this lowbox test.
- **Impersonation level matters:** `unprivileged-gate` observed an audit-only token opened with desired access READ|WRITE and passed `0x2420` at Impersonation(2) and Delegation(3), but the same token at Anonymous(0)/Identification(1) could not open the device at all. A 32-bit service impersonating a pipe client at Identification level will fail device open before the driver gate is reached.
- Gate: `SeSinglePrivilegeCheck` LUID 0x15 = `SeAuditPrivilege` (enabled) or LUID 0x16 = `SeSystemEnvironmentPrivilege` (enabled), with `PreviousMode=UserMode`. Default privilege assignment (per unprivileged-gate research): SeAuditPrivilege to Local Service/Network Service/SYSTEM, not standard users; SeSystemEnvironmentPrivilege to Administrators/SYSTEM. Therefore a 32-bit LocalService/NetworkService process or a token with SeAudit enabled can use ALL privileged IOCTLs without admin; standard/Low-IL users can use only 0x2004 unless they acquire such a token.
- XtuService (32-bit, LocalSystem) satisfies both gate and DACL; its in-SysWOW64 image path is not user-writable (SysWOW64 ACL), but its WCF named-pipe/other attack surface is outside this scope (see driver-extension-surface report).

## 5. New findings vs restated existing findings
- **New:** `0x89FF248C` caches only a 32-bit physical address (ULONG at DeviceExtension+0x1BC), causing >4 GiB zero-extension/truncation; no high-DWORD path and no range check for 0xC00 wrap.
- **New characterization:** `0x89FF245C` with `InputBufferLength=7` reports Information=8; with `OutputBufferLength` 1..7 the unclamped completion copy over-reads 1 byte past the 7-byte SystemBuffer and overwrites the user output buffer beyond its declared size (QEMU OutLen=1 wrote 8 bytes), while OutLen>=8 gets I/O-manager zero-fill on 19041; no OutputBufferLength check. `0x89FF248C` sets Information=4 with no OutputBufferLength check (OutLen=0 no-copy/ret=4).
- **New compatibility/surface findings:** 3 XTU enum IOCTLs (`0x89FF2008/0x89FF2014/0x89FF2480`) return `0xC0000002`; driver file version 6.5.4.1 vs IOCTL version 0x06050104 (6.5.1.4); `xtucomponent.inf` DirID 16425 = SysWOW64 (not ProgramData) for 32-bit service/DLL deployment; 22 of 25 XTU enum codes handled. A LowBox/AppContainer token gets `ACCESS_DENIED` on every device open (including access 0) under the default SDDL (no AppContainer/ALL APPLICATION PACKAGES ACE), while Low-IL non-AppContainer and standard tokens open READ|WRITE via the Everyone ACE.
- **Corrected existing claim:** On Win10 19041 the I/O manager zero-fills the SystemBuffer tail when `OutputBufferLength > InputBufferLength` (nt!0x1405e113a), so the commonly cited “uninitialized pool leak” in `0x2484/0x2488/0x245C` with OutLen>InLen returns zeros, not stale heap. The reliable 0x245C bug is the `InLen=7, OutLen<=7` case: 1-byte SystemBuffer over-read and unclamped output copy (Information=8). `0x2460/0x2464` also return Information > OutputBufferLength. This is from ioctl-cartographer's nt 19041.1 disassembly + my Unicorn/guard evidence.
- **Confirmed/proved:** full-32-bit-code method/access confinement in Unicorn; x86-only deployment (no x86 driver/INF); world/Low-IL-openable device SDDL in QEMU; no pointer-sized fields in IOCTL payloads.

## 6. Mitigations / hardening
- Replace `IoCreateDevice` default descriptor with an explicit SDDL appropriate for intended callers (`IoCreateDeviceSecure` or INF `HKR,,Security`); currently Everyone gets write and Low IL label.
- Require specific access rights in `CTL_CODE` instead of `FILE_ANY_ACCESS`, or validate handle access / caller token at dispatch.
- Replace the single `SeSinglePrivilegeCheck(SeAuditPrivilege || SeSystemEnvironmentPrivilege)` gate with a strong capability check; note SeAuditPrivilege is available to service accounts.
- Add `OutputBufferLength` checks for `0x245C` (>=8) and `0x248C` (>=4), and clamp/zero the trailing byte for `0x245C`; validate `InputBufferLength >= size+6` for `0x2018`; validate `OutputBufferLength >= length` for `0x2460`/`0x2488`/`0x2484`.
- Store a full `PHYSICAL_ADDRESS` (8 bytes) for the cached 0x248C address, validate wrapping and max length; keep 0x201C length check `size+6` not `size+7` if intended.
- On enterprise systems with iocbios2 installed, block/restrict the device via attack surface reduction/WDAC or use Microsoft vulnerable driver blocklist (note: byovd-persistence reports current May 2026 blocklist has no iocbios2 entry).

## 7. Assumptions and Windows-version specifics
- Driver under analysis is v6.5.4.1 (both package copies code-identical), Windows 10 x64 build 19041.1 kernel for QEMU and ntoskrnl reference. Default device SDDL and I/O manager copy behavior can vary by Windows build/security policy; WinPE 19041 QEMU SDDL is stated above.
- 32-bit WoW64 tests assume normal WOW64 subsystem present (full Windows x64). The provided WinPE image has only partial SysWOW64 (no 32-bit ntdll/kernel32), so my QEMU probe uses a x64 PE to test kernel/device behavior identical to a WoW64 caller; the 32-bit binary path is statically proven from PE/CLR metadata and 32-bit XTU layout. (If a full WoW64 SysWOW64 is added, the same EXE can be rebuilt as `i686-w64-mingw32-gcc` and run.)
- XTU managed assemblies are ConfuserEx-obfuscated; `ilspycmd` decompiled Common.dll but many method bodies are encrypted/invalid, so client exact call patterns are inferred from metadata/P-Invoke strings, not fully decoded.
- `SeAuditPrivilege` default assignment and `LOCAL SERVICE` behavior are as reported by unprivileged-gate research; validate on target OS policy.
- No modification was made outside `weaponization/wow64-x86/`.

## 8. Reproduction

### Unicorn (local, no Windows needed)
```
cd ".../ioc_vuln_poc/weaponization/wow64-x86"
uv venv .venv && uv pip install --python .venv/bin/python dnfile dncil unicorn pefile
.venv/bin/python demo_wow64.py > unicorn_wow64_output.txt
```
`demo_wow64.py` imports copied `ioc_emu.py` (modified DRIVER path to local `iocbios2.sys`). Output is saved in `unicorn_wow64_output.txt`; key excerpt:
```
=== T1 === status=0x0 info=4 out=04010506
=== T2 === 0x89FF2005/6/7 all status=0xc0000002 info=0
=== T3 === 0x248C status=0x0 info=0x4; DEVEXT[0x1B8]=1 cached_phys=0x12345678; 0x2018 MmMapIoSpace phys=0x12345678 len=0xC00
=== T4 === 0x2018 inlen=7 outlen=0x20 sysalloc=0x20 status=0x0 info=0x20 out=5acccc...99
            memcpy_s sysbuf=..., src=sysbuf+6, count=0x20
=== T5 === 0x245C inlen=7 outlen=0 info=8 ncopy=0; outlen=8 out=00000000110000cc (emulator prefill; real 19041 zero-fills tail because OutLen>InLen); outlen=7 out=00000000110000 + guard byte 0x99 as 8th byte
=== T6 === 0x2420 status=0x0 info=8 out=a001...1111 (gate stub true)
```

### QEMU WinPE probe (own)
Built `wow64_probe2.exe` with:
```
x86_64-w64-mingw32-gcc -O2 -static -o wow64_probe2.exe wow64_probe2.c -ladvapi32
```
(also `wow64_probe.exe` = probe1). Staged into WinPE WIM at `/ioc/wow64_probe2.exe`, replaced `/Windows/System32/startnet.cmd` (CRLF), and built ISO:
```
cp boot/winpe_x64_havoc.wim boot_work2.wim
printf 'add startnet_probe2.cmd /Windows/System32/startnet.cmd\nadd wow64_probe2.exe /ioc/wow64_probe2.exe\n' | wimlib-imagex update boot_work2.wim 1
# copy boot_work2.wim to extracted ISO tree sources/boot.wim, then:
xorriso -as mkisofs -iso-level 3 -J -joliet-long -d -N -V CD_ROM \
  -b bios_boot.img -no-emul-boot -boot-load-size 8 -eltorito-alt-boot \
  -e efi_boot.img -no-emul-boot -o winpe_probe2.iso iso_tree
cp boot/iocdata_base.raw probe2_run.raw
timeout 720 qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -cpu max -machine pc \
 -drive file=probe2_run.raw,format=raw,if=ide,index=0 -cdrom winpe_probe2.iso -boot d \
 -display none -monitor none -no-reboot -net none
7z e -y probe2_run.raw PROBE2.TXT -o. && cat PROBE2.TXT
```
Probe code (`wow64_probe2.c`) tests: IsWow64Process/pointer bits; `CreateFile` accesses 0 / READ_CONTROL / GENERIC_READ / GENERIC_WRITE / GENERIC_READ|WRITE as SYSTEM; device SD via `NtQuerySecurityObject` + `ConvertSecurityDescriptorToStringSecurityDescriptorA`; IOCTL 0x2004 and 0x2420; output-length-0 guard buffer tests for 0x248C/0x245C and outNULL; Low-IL (SYSTEM token with TokenIntegrityLevel Low), restricted Users token with Low IL+DISABLE_MAX_PRIVILEGE, restricted token with privileges retained; `NtCreateLowBoxToken` AppContainer-style token.

### QEMU / SDDL / token cross-check from `unprivileged-gate` (completed, `gate_result.txt`)
- Device SDDL on Win10 19041: `O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)S:AI(ML;;NW;;;LW)`.
- Raw `NtQuerySecurityObject` result: 168 bytes; 4 DACL ACEs: WD S-1-1-0 mask 0x1201bf; SY S-1-5-18 FILE_ALL_ACCESS; BA S-1-5-32-544 FILE_ALL_ACCESS; RC S-1-5-12 mask 0x1200a9; SACL Low NW.
- Token results (WinPE 19041 QEMU):
  - `SYSTEM` / `SYSTEM` impersonation: open READ|WRITE or GENERIC_ALL; 0x2004 ret=4 out=0x06050104; 0x2420 ret=8 OK.
  - `audit_only` custom token (user SID S-1-5-21-…-1001, privs SeAudit+SeChangeNotify enabled, IL 0): open READ|WRITE/READ_CONTROL OK, GENERIC_ALL fails 5; 0x2004 OK; **0x2420 OK ret=8**. This proves a non-admin custom token with only SeAuditPrivilege passes the gate; a child process created with this token also passed.
  - `changenotify_only` (custom S-1-5-21…-1001 standard privileges, IL 0): open READ|WRITE OK; 0x2004 OK; 0x2420 fails err=1314.
  - `localservice_sid_std_privs` (S-1-5-19 with standard 5 privileges): open READ|WRITE OK; 0x2420 fails 1314. `system_sid_std_privs` (S-1-5-18, standard privileges) opens GENERIC_ALL OK but 0x2420 fails 1314. (Gate is privilege-based, not SID-based.)
  - `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` (only SeChangeNotify enabled): opens device READ|WRITE, 0x2004 OK, 0x2420 fails 1314.
  - Impersonation levels with audit_only token: Anonymous(0)/Identification(1) could not open device; Impersonation(2)/Delegation(3) opened and passed 0x2420.
  - **LowBox/AppContainer token** (`NtCreateLowBoxToken` from SYSTEM token, package SID S-1-15-2-1-2-3-4-5-6-7, IL Low, appcontainer=1): every `CreateFile` access (0, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, GENERIC_READ, GENERIC_WRITE, READ|WRITE, GENERIC_ALL, READ_CONTROL, WRITE_DAC) failed with Win32 error 5 `ACCESS_DENIED`. AppContainer cannot reach the device at all under the default DACL.
- These results are independently reproduced for SDDL/token gates by `unprivileged-gate/gate_result.txt`; my probe2 repeats the same tests plus output-length guards.

### QEMU own-run result
My own WinPE 19041 QEMU run (`wow64_probe2.exe`, output `qemu_probe2_output.txt`) completed after loading the 38064-byte B copy as service `iocbios2`:
```
=== wow64_probe: pointer_bits=64 IsWow64Process=0 arch=9 ===
[initial] token user=S-1-5-18 IL=0x4000 priv_count=31 SeAuditPriv(0x15)=1 SeSysEnvPriv(0x16)=0 SeDebug(0x14)=1
[sd] query handle=OK err=0
[sd] NtQuerySecurityObject status=0xc0000022 len=0      # requested SACL/LABEL with SeSecurityPrivilege disabled in this token
[system] CreateFile(access=0x0) -> OK err=0
[system] CreateFile(access=0x20000) -> OK err=0
[system] CreateFile(access=0x80000000) -> OK err=0
[system] CreateFile(access=0x40000000) -> OK err=0
[system] ioctl=89FF2004 ok=1 err=0 ret=4 out32=06050104
[system] ioctl=89FF2420 ok=1 err=0 ret=8 out32=00040001
[outlen0 248C] ok=1 err=0 ret=4 guard0..15=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
[outlen0 245C] ok=1 err=0 ret=8 guard0..15=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
[outnull 248C] ok=1 err=0 ret=4
[outnull 245C] ok=1 err=0 ret=8
[outlen1 245C] ok=1 err=0 ret=8 guard0..15=0000000011000000aaaaaaaaaaaaaaaa
[lowil_system] SetTokenInformation(Low IL) ok=1 err=0
[lowil_system] token user=S-1-5-18 IL=0x1000 priv_count=31 SeAuditPriv(0x15)=0 SeSysEnvPriv(0x16)=0 SeDebug(0x14)=0
[lowil_system] CreateFile(access=0x0) -> OK err=0
[lowil_system] CreateFile(access=0x80000000) -> OK err=0
[lowil_system] CreateFile(access=0x40000000) -> OK err=0
[lowil_system] CreateFile(access=0xc0000000) -> OK err=0
[lowil_system] ioctl=89FF2004 ok=1 err=0 ret=4 out32=06050104
[lowil_system] ioctl=89FF2420 ok=0 err=1314 ret=3735928559
[stduser_lowil] token user=S-1-5-18 IL=0x1000 priv_count=1
[stduser_lowil] CreateFile(access=0x0/0x80000000/0x40000000/0xc0000000) -> FAIL err=5 (all)
[restricted_privs] token user=S-1-5-18 IL=0x4000 priv_count=31 (restricting SID BUILTIN\\Users)
[restricted_privs] CreateFile(access=0x0/0x80000000/0x40000000/0xc0000000) -> FAIL err=5 (all)
[lowbox] NtCreateLowBoxToken status=0x0 handle=0xD0
[appcontainer_lowbox] token user=S-1-5-18 IL=0x1000 priv_count=2
[appcontainer_lowbox] CreateFile(access=0x0/0x80000000/0x40000000/0xc0000000) -> FAIL err=5 (all)
```
Key conclusions from my run:
- **`CreateFile(access=0)` handle works for IOCTLs**: `[system]` and `[lowil_system]` opened with access 0 and both called `0x89FF2004` (ret=4, version 0x06050104) and `0x89FF2420` (driver gate reached: success ret=8 for SYSTEM; error 1314 for Low-IL token with privileges disabled). This also proves Low IL does not block the device: Low-IL SYSTEM token opened READ|WRITE and access 0.
- `0x245C` with `OutputBufferLength=1` **overwrote 8 guard bytes** (`0000000011000000`), confirming the unclamped copy: user buffer declared 1 byte but 8 bytes written, and byte 7 came from past the 7-byte SystemBuffer (observed 0x00). For `OutputBufferLength=0`, both `0x248C` and `0x245C` returned `ret=4/8` but **did not write the guard buffer** on this build (copy skipped when OutputBufferLength is 0); `lpOutBuffer=NULL, outlen=0` also succeeded. `0x248C` with outlen 1–3 is by the same unclamped mechanism expected to write 4 bytes but was not separately timed in this run.
- `NtQuerySecurityObject` failed `0xc0000022` in my probe because it requested SACL/LABEL while the SYSTEM WinPE token's `SeSecurityPrivilege` was disabled; the successful DACL SDDL above is from `unprivileged-gate`'s probe (which avoided that request). My probe's CreateFile results independently match its Everyone-ACE/Low-IL conclusions.
- Restricted-SID tokens (including LowBox/AppContainer) fail **even access=0** with `ACCESS_DENIED` (5) because the restricted-SID half of the access check has no matching ACE; plain standard/Low-IL tokens without a restricting SID open normally. This is why `unprivileged-gate`'s LowBox test failed all opens too.

## 9. Files in this directory
- `findings.md` — this report
- `demo_wow64.py`, `ioc_emu.py`, `iocbios2.sys`, `iocbios2.c` — Unicorn probe and target copies
- `unicorn_wow64_output.txt` — full Unicorn output
- `qemu_probe2_output.txt` — full own QEMU PROBE2.TXT output
- `wow64_probe.c/.exe`, `wow64_probe2.c/.exe` — QEMU probe sources/binaries
- `package_bitness.txt`, `package_inventory.txt`, `inventory_clean.py`, `inventory.py` — PE/CLR bitness inventory
- `startnet_probe2.cmd` — WinPE start script
- `winpe_probe2.iso` (317 MB), `probe2_run.raw` (32 MB, FAT disk containing PROBE2.TXT) — QEMU artifacts
- `qemu_probe2.log` — QEMU stderr (14 B: `QEMU_EXIT=137`; the `timeout` wrapper was SIGKILLed to remove the timeout under load, orphaned QEMU finished and wrote PROBE2.TXT)
