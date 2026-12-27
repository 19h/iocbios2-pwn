# Wider XTU driver ecosystem: additional attack surface tied to iocbios2

**Agent:** driver-extension-surface
**Scope:** XtuAcpiDriver.sys (`\\.\AcpiCtl`), iccwdt.sys (`ACPI\INT3F0D`), XtuService.exe / XtuCoreServer / HardwareAccess / ICCLib / Interop.IccProxy, INF install layout, and the exact IOCTL set the XTU user-mode stack sends to iocbios2.
**Artifacts in this directory:** copies of all DLL/EXE/SYS/INF used, `XtuAcpiDriver.dis.txt`, `iccwdt.dis.txt`, `decomp/` (ILSpy C# output), `inspect_il.py` (dnfile metadata helper), `.venv/` (dnfile).
**Statically proven unless marked hypothesis.**

---

## 1. Executive summary (top ideas)

1. **Second weak-gated Intel-signed driver: `XtuAcpiDriver.sys` (v4.0.1.3) exposes `\\.\AcpiCtl` with the identical `SeAuditPrivilege OR SeSystemEnvironmentPrivilege` gate as iocbios2.** All 17 supported `0x222xxx` IOCTLs call `fcn.14000b524` before dispatch; it calls `SeSinglePrivilegeCheck` twice with LUID `0x15` (`SeAuditPrivilege`) and LUID `0x16` (`SeSystemEnvironmentPrivilege`) using the caller's IRP `RequestorMode`. `IOCTL_CONTROL_DEVICE_READ` (`0x222034`) adds no further check; `IOCTL_CONTROL_DEVICE_WRITE` (`0x222038`) additionally requires `SeAuditPrivilege`. The driver forwards attacker-selected DWORDs into ACPI control methods `CDRD`, `CDWR`, `GACI`, `GDSV`, `GXDV`, `GSCV`, `GSCB`, `IVER`, `SDSP`, `TSDD`, `VSDD`, `FSDD` via `IOCTL_ACPI_EVAL_METHOD` (`0x32C004`). A token with only `SeAuditPrivilege` (same precondition as iocbios2 exploit) can invoke all read/query paths and firmware `CDWR` writes; fixing only iocbios2 leaves this sibling driver reachable.
2. **LocalSystem WCF service is the real privilege boundary for the whole stack.** `XtuService.exe` (x86 CLR, runs as `LocalSystem` via `XTU3SERVICE`, auto-start) hosts four WCF `ServiceHost`s (`IXtuTuning`, `IXtuMonitoring`, `IXtuServiceInfo`, `IXtuEvents`) over a custom named-pipe binding (`CustomNamedPipeBinding` / `CustomNamedPipeTransportBindingElement`, `AllowedUsers` `SecurityIdentifier` list). Its helper `DriverWrapper` and `Privilege` code enables `SeAuditPrivilege`, `SeSystemEnvironmentPrivilege`, `SeShutdownPrivilege` in the SYSTEM process, then opens `\\.\IOCBIOS2` and `\\.\AcpiCtl`. Any local user allowed by the pipe DACL can potentially make SYSTEM perform tuning writes / driver IOCTLs, bypassing the driver privilege gate even when the low-priv caller holds no privileges. (Pipe name/DACL is compiled/obfuscated in `XtuCoreServer.dll`; exact allowed SIDs need runtime verification — see §5.)
3. **INF install layout — corrected to SysWOW64.** `xtucomponent.inf` copies `XtuService.exe` and 20 DLLs to `%16425%` = **`%SystemRoot%\SysWOW64`** (`DIRID_SYSTEM_X86 = 16425`, confirmed in mingw-w64 `setupapi.h:159`; NOT `C:\ProgramData`), and registers `XtuService.exe` as auto-start LocalSystem (`XTU3SERVICE`). `ServiceBinary=%16425%\XtuService.exe`. Because all XTU user-mode binaries are 32-bit, installing them in SysWOW64 is natural; default SysWOW64 write ACL is Administrators/System/TrustedInstaller, so a DLL-planting LPE requires a weakened SysWOW64/DLL ACL (keep as a hardening check, not a default LPE).
4. **Third signed child driver `iccwdt.sys` (Intel WDT, v11.7.0.1000) has a small key-gated IOCTL surface (`0x32E000`–`0x32E01C`).** Its INF enforces a protected SYSTEM-only DACL (`D:P(A;;GA;;;SY)`), so it is normally reached only by SYSTEM services. It gates state changes on a 32-bit key generated inside the driver (`IccWdtGenerateKey`), not a caller privilege. XtuService exposes watchdog state (`IWatchdogService`/`IsWatchdogRunning`) over WCF, and the WDT can force hardware resets, so it is interesting as a SYSTEM-service confused-deputy/DoS surface rather than a direct low-priv driver.
5. **Exact iocbios2 client contract:** `Common.dll` enum `XtuIocBiosConstants` enumerates the 25 IOCTL function codes the XTU stack can send (device type `0x89FF` = 35327, METHOD_BUFFERED, FILE_ANY_ACCESS). iocbios2 6.5.4.1 handles 22; `0x89FF2008` (`GET_ACPI_TABLE`), `0x89FF2014` (`RESERVED_1`), and `0x89FF2480` (`GFX_DRIVER_RESET_REQUEST`) fall to the default case and return `STATUS_INVALID_DEVICE_REQUEST (0xC0000002)`. Full table in §3. All XTU user-mode binaries are 32-bit CLR (`CorFlags 0xB`), so every IOCTL from the normal stack traverses WoW64.
6. **ICCLib_v1/v2 + Interop.IccProxy are a separate firmware channel.** They export/use `IccLibGetCurrentClockSettingsEx` / `IccLibSetCurrentClockSettingsEx` and talk to Intel's ICC proxy (COM CLSID `{7B33B0B5-F719-4B0B-B48A-0B8F20CA08A5}`) and `\\.\pipe\heci` (MEI). They are loaded by the SYSTEM service (`HardwareServices.dll!IccProxyService` P/Invokes both DLLs), so this is another local-user→SYSTEM→MEI/clock-controller path via XtuTuning/XtuMonitoring contracts.

---

## 2. XtuAcpiDriver.sys (`\\.\AcpiCtl`) — new driver attack surface

### 2.1 Identity / binding
- Path in package: `Drivers/AcpiDriver/64bit/XtuAcpiDriver.sys` (54,928 bytes, PE32+ x64, image base `0x140000000`, version 4.0.1.3, DriverVer `04/16/2019,4.0.1.3`).
- SHA-256: `4355cd5cc57301dfe3904aa5528c9ad3ac13ed8ac7b257b3045cf040dfe40510`.
- KMDF 1.11 (`WdfCoInstaller01011.dll`), `Subsystem=Native`, CFG (`GUARD_CF`), signed.
- INF `XtuAcpiDriver.inf`: `Class=System`, matches **`ACPI\INT3394`** only. The driver is the function driver for that PnP ACPI device and creates symbolic link **`\DosDevices\AcpiCtl`** (`\\.\AcpiCtl`), which is the path in `Common.dll` (`"\\.\AcpiCtl"`).
- No explicit SDDL string is present in the driver/INF; the device DACL is the default WDF/ACPI device DACL. Even if a low-priv user can open it (needs runtime check; iocbios2-like default), the driver applies its own privilege gate to every IOCTL (below).

### 2.2 The privilege gate (all IOCTLs)
`EvtIoDeviceControl` = **`0x140004520`** (3488 bytes, `.text`).
Before the IOCTL switch it calls **`fcn.14000b524`** (0x14000b524, `.PAGE`) with the request object:
```
0x14000b541  mov qword [rax+0x10], 0x15   ; LUID LowPart = SeAuditPrivilege (21)
0x14000b54b  mov qword [rax+0x18], 0x16   ; LUID LowPart = SeSystemEnvironmentPrivilege (22)
...
0x14000b559  mov rcx, [Wdf globals]
0x14000b560  mov rdx, rsi                  ; WDFREQUEST
0x14000b563  call rbx                      ; WdfRequestGetRequestorMode (returns mode in AL)
0x14000b565  mov rcx, [rsp+0x38]           ; LUID 0x15
0x14000b56a  mov dl, al                    ; KPROCESSOR_MODE = RequestorMode
0x14000b56c  call SeSinglePrivilegeCheck
0x14000b574  jne ok
... same for LUID 0x16 ...
```
If both fail, `EvtIoDeviceControl` returns **`0xC0000061` (STATUS_PRIVILEGE_NOT_HELD)** at `0x140004686`. This is exactly the same weak `SeAuditPrivilege OR SeSystemEnvironmentPrivilege` gate documented for iocbios2, and it is applied to *every* AcpiCtl IOCTL (including GET_VERSION).
- Additional check only in **IOCTL `0x222038` CONTROL_DEVICE_WRITE**: calls **`fcn.14000b5bc`** (0x14000b5bc) = `SeSinglePrivilegeCheck(LUID 0x15 = SeAuditPrivilege, RequestorMode)` at `0x14000b5f0`. So a token with only `SeSystemEnvironmentPrivilege` passes the global gate but cannot do CDWR writes; `SeAuditPrivilege` alone satisfies both.
- Driver imports `SeSinglePrivilegeCheck` (ntoskrnl), plus `ExAllocatePoolWithTag`, `memcpy_s`, `ExFreePoolWithTag`, ETW.

### 2.3 Complete AcpiCtl IOCTL map
Device type is not the standard `FILE_DEVICE_ACPI`; the driver uses its own device type **`0x2220`** with METHOD_BUFFERED / FILE_ANY_ACCESS style codes:
`0x222000`, `0x222004`, `0x222008`, `0x22200C`, `0x222010`, `0x222014`, `0x22202C`, `0x222030`, `0x222034`, `0x222038`, `0x22203C`, `0x222040`, `0x222044`, `0x222048`, `0x22204C`, `0x222050`, `0x222054`, `0x222058`.
Note gaps: `0x222018`, `0x22201C`, `0x222020`, `0x222024`, `0x222028` are **not handled** (default `STATUS_INVALID_DEVICE_REQUEST 0xC0000002`).

| IOCTL code | WPP name | Handler / ACPI method | Input | Output / behavior |
|---|---|---|---|---|
| `0x222000` | IOCTL_GET_SAMPLING_PERIOD | fcn `0x140003ab8` | none | DWORD sampling period (`outlen >= 4`) |
| `0x222004` | IOCTL_GET_VERSION | fcn `0x14000397c` | none | DWORD version (`outlen >= 4`) |
| `0x222008` | IOCTL_GET_TSDD_INFO | fcn `0x140003bf8`, ACPI `TSDD` | none? | out `>= 0x18`; evaluates ACPI TSDD and copies returned package (first DWORD is size); pool tagged `'ICTD'` |
| `0x22200C` | IOCTL_GET_VSDD_INFO | fcn `0x140003f60`, ACPI `VSDD` | none? | out `>= 0x18`; same pattern |
| `0x222010` | IOCTL_GET_VSDD_COUNT | fcn `0x140003f60`, ACPI `VSDD` | none | out `>= 8`; computes `size = 0x18 + (count-1)*0x10`; returns `0x80000005` (STATUS_BUFFER_OVERFLOW) + required size in first DWORD if too small |
| `0x222014` | IOCTL_GET_TSDD_COUNT | fcn `0x140003bf8`, ACPI `TSDD` | none | same size formula |
| `0x22202C` | IOCTL_GET_FSDD_INFO | fcn `0x140003614`, ACPI `FSDD` | none? | out `>= 0x18`; evaluates ACPI FSDD |
| `0x222030` | IOCTL_GET_FSDD_COUNT | fcn `0x140003614`, ACPI `FSDD` | none | out `>= 8`; size formula as above |
| `0x222034` | **IOCTL_CONTROL_DEVICE_READ** | fcn `0x140003208` (`PtmAcpiEvaluateCDRD`), ACPI `CDRD` | **4-byte DWORD** (`inlen >= 4`) | out `>= 8`: `{DWORD status; DWORD value}`; input DWORD is passed as single ACPI integer argument to CDRD; **no extra privilege check beyond weak global gate** |
| `0x222038` | **IOCTL_CONTROL_DEVICE_WRITE** | fcn `0x14000344c` (`PtmAcpiEvaluateCDWR`), ACPI `CDWR` | **8 bytes: `{DWORD field; DWORD value}`** (`inlen >= 8`) | out `>= 4`: DWORD status; calls CDWR with two integer arguments; requires **SeAuditPrivilege** in addition to global gate |
| `0x22203C` | IOCTL_GET_SMI_COMMAND_VALUE | fcn `0x1400028c4` (ACPI `GSCV`?) | none | out `>= 4`: DWORD value |
| `0x222040` | IOCTL_GET_AVAILABLE_CONTROLS | fcn `0x1400016e4` (ACPI `GACI`), alloc `'ICTD'` | none | out `>= 4`; returns `4 + 28*count` bytes (entries 28 bytes = 0x1c); if too small, zeros output and returns `0x80000005` with required size at `[0]` |
| `0x222044` | IOCTL_GET_DISCRETE_VALUES | fcn `0x140001ba4` (ACPI `GDSV`) | **4-byte DWORD** control id | out `>= 4`; returns `4 + 8*count` (entries 8 bytes); overflow semantics same |
| `0x222048` | IOCTL_GET_XMP_DATA | fcn `0x140002b84` (ACPI `GXDV`) | **4-byte DWORD** | out `>= 4`; returns `4 + 8*count`; overflow semantics same |
| `0x22204C` | IOCTL_GET_AVAILABLE_CONTROLS_RAW | fcn `0x140001f54` | none (raw eval) | out `>= 4`, then copies full raw ACPI package dynamically (`r14 = returned length`) |
| `0x222050` | IOCTL_GET_DISCRETE_VALUES_RAW | fcn `0x14000224c` | **4-byte DWORD** | raw ACPI package for GDSV |
| `0x222054` | IOCTL_GET_XMP_DATA_RAW | fcn `0x140002588` | **4-byte DWORD** | raw ACPI package for GXDV |
| `0x222058` | IOCTL_GET_SMI_BUFFER_PHYSICAL_ADDRESS | fcn `0x140002a24` (ACPI `GSCB`?) | none | out `>= 4`: DWORD physical address |

**Important detail:** the count/info handlers start with a minimum output size of `0x18`/`8`, then after the ACPI helper returns a heap buffer they copy `length = *(DWORD*)buffer` bytes (for info) or the computed size/returned size (for raw/count), checking `OutputBufferLength >= length` before `memcpy_s`. The heap buffers are allocated with tag `'ICTD'` (0x44544349) via `ExAllocatePoolWithTag(NonPagedPool? tag 'ICTD')` and freed with the same tag. Note the string literal/ACPI method names are in `.text` as immediates: `CDRD` 0x44524443, `CDWR` 0x52574443, `GACI` 0x49434147, `GDSV` 0x56534447, `GXDV` 0x56584447, `GSCB`/`GSCV` 0x42435347/0x56435347, `IVER`, `SDSP`, `TSDD`, `VSDD`, `FSDD`.

### 2.4 How XtuAcpiDriver evaluates ACPI
`fcn.1400013e8` (`PtmAcpiEvaluate...` simple) builds an **ACPI_EVAL_INPUT_BUFFER**:
- `DWORD` signature **`0x42696541` = `'AeiB'`**
- `DWORD` MethodName (4CC e.g. `'GACI'`, `'VSDD'`)
- length 8, no arguments.
`fcn.140001520` builds **ACPI_EVAL_INPUT_BUFFER_COMPLEX** for methods requiring arguments:
- `DWORD` signature **`0x43696541` = `'AeiC'`**
- `DWORD` MethodName (`CDRD`/`CDWR`/`GDSV`/`GXDV`)
- `DWORD` argument data size (`count*8`), `DWORD` argument count
- each argument: `DWORD` type `0x00040000` (ACPI_METHOD_ARGUMENT_INTEGER) followed by `DWORD` value.
Then **`fcn.1400043a0`** (called with the IoTarget from WDF) sends **`IOCTL_ACPI_EVAL_METHOD = 0x32C004`** (confirmed `CTL_CODE(FILE_DEVICE_ACPI=0x32, function=1, METHOD_BUFFERED, FILE_READ|FILE_WRITE)`) using `WdfIoTargetSendIoctlSynchronously` wrapper `fcn.14000b3a8` and validates the output buffer signature **`0x426f6541` = `'AeoB'`** (ACPI_EVAL_OUTPUT_BUFFER). On `0x80000005` (buffer overflow) it reads the required size at `[out+4]`, adds `0xC`, reallocates and retries. The returned ACPI package is parsed by `fcn.1400042c8`/`fcn.14000432c`.

### 2.5 Attack-surface implications / candidate bugs (marked as reasoning)
- **Weak gate parity with iocbios2:** any caller that can pass iocbios2's gate (`SeAuditPrivilege` OR `SeSystemEnvironmentPrivilege`) can also open `\\.\AcpiCtl` and call all query IOCTLs; `SeAuditPrivilege` alone allows CDWR writes. After a user enables `SeAuditPrivilege` (the iocbios2 PoC already does this), `CONTROL_DEVICE_READ` (`0x222034`) and `CONTROL_DEVICE_WRITE` (`0x222038`) are unprivileged relative to the driver's intent. This is a clean **second signed driver to weaponize** if iocbios2 is patched or blocked by driver blocklist/AppLocker; the device symlink `\DosDevices\AcpiCtl` is exposed globally.
- **Attacker-controlled ACPI arguments:** CDRD receives a user DWORD as one ACPI integer argument; CDWR receives two user DWORDs. If the platform's `\_SB`/`INT3394` ACPI control methods trust these values (e.g., index into EC/DSDT field arrays, indirect BIOS setting selectors, SMI command values), this is an **ACPI-opcode/BIOS-setting write primitive via firmware**, complementary to iocbios2's direct MSR/PCI/port primitives. Exact semantics depend on the SSDT implementing `INT3394` (`CDRD`/`CDWR`/`GACI`/`GDSV`/... are Intel XTU ACPI control methods; no ACPI table dump is present in this package).
- **Uninitialized/length bugs in ACPI package handlers (hypothesis, not yet proven):** the info/count paths allocate pool with `ExAllocatePoolWithTag` and copy up to 0x18/0x1c/0x8 bytes based on an ACPI-returned size. Look for:
  1. zero-length or short ACPI packages causing the handler to copy 0x18 bytes from a smaller buffer / not fully initialize the 0x18-byte output (pool leak).
  2. the count formula `(count-1)*0x10 + 0x18` underflow when `count == 0` (wraps to `0xFFFFFFE8`); handler has `test count; je` branch before formula though, so likely guarded.
  3. `0x22204C` raw path: input buffer is not required (`OutputBufferLength >= 4` only) and copies the full ACPI package; malformed firmware package could produce large copy. Needs WDF stack/ACPI emulation to confirm.
- **Extra gate bug:** `fcn.14000b524` passes `RequestorMode` from `WdfRequestGetRequestorMode` to `SeSinglePrivilegeCheck`, which is correct for user IRPs, but if any kernel-mode path sends these IOCTLs, the privilege check is bypassed (PreviousMode=KernelMode makes `SeSinglePrivilegeCheck` return TRUE without checking token). Same class of caveat as iocbios2's `SeSinglePrivilegeCheck` use; relevant if another driver proxies requests.
- **Allocation failures / DoS:** the handlers allocate `'ICTD'` buffers and free them on all observed paths; `STATUS_INSUFFICIENT_RESOURCES (0xC000009A)` returned when allocation fails. Not a strong bug.

### 2.6 Dynamic proof status
- Not run under Windows/QEMU (requires ACPI device `ACPI\INT3394` in the VM; QEMU WinPE lacks it). All findings above are from static disassembly of the signed binary.
- `XtuAcpiDriver.dis.txt` contains the exact objdump Intel-syntax disassembly used; r2 commands in §6 reproduce handler addresses.
- Static provenance: IOCTL names are exact UTF-16 WPP strings in the driver (`Inside IOCTL_...` at RVA 0x5ef0..0x65d0), handler dispatch at `0x140004693..0x140004bd6`, ACPI signature bytes at `0x140001433` (`'AeiB'`), `0x1400015bf` (`'AeiC'`), `0x140004478/0x1400044f7` (`'AeoB'`), `0x140004450` (IOCTL 0x32C004).

---

## 3. iocbios2 caller contract (what XTU actually sends)

`Common.dll` defines `enum XtuIocBiosConstants : uint` (values are the low function part; IOCTL = `(35327<<16)|(fn<<2)` = `0x89FF0000 | fn<<2`, METHOD_BUFFERED/FILE_ANY_ACCESS). All 25 client codes:

| Enum name | fn (dec/hex) | IOCTL | Handled by iocbios2 6.5.4.1? |
|---|---:|---|---|
| IOCTL_OC_GET_VERSION | 2049 / 0x801 | `0x89FF2004` | yes (length>=4 → returns 0x06050104, **no gate check**; latest target A returns 6.5.1.4) |
| IOCTL_OC_GET_ACPI_TABLE | 2050 / 0x802 | `0x89FF2008` | **no** → 0xC0000002 |
| IOCTL_OC_RESERVED_1 | 2053 / 0x805 | `0x89FF2014` | **no** → 0xC0000002 |
| IOCTL_OC_READ_BIOS_SETTINGS | 2054 / 0x806 | `0x89FF2018` | yes (physical read; requires Inlen `Options >= 7` and outlen >= requested) |
| IOCTL_OC_WRITE_BIOS_SETTINGS | 2055 / 0x807 | `0x89FF201C` | yes (physical write; Options >= addr+7, outlen>=4) |
| IOCTL_OC_READ_MSR_SETTINGS | 2312 / 0x908 | `0x89FF2420` | yes (MSR allow-list; Options>=0xC, outlen>=8) |
| IOCTL_OC_READ_MODIFY_WRITE_MSR_SETTINGS | 2313 / 0x909 | `0x89FF2424` | yes (Options>=0x14, outlen>=4; update bits) |
| IOCTL_OC_READ_CPUID_SETTINGS | 2314 / 0x90A | `0x89FF2428` | yes (Options>=0x14, outlen>=0x10) |
| IOCTL_OC_GET_LAST_BIOS_ERROR | 2315 / 0x90B | `0x89FF242C` | yes (outlen>=8, returns cached DWORDs from DeviceExtension+0x62/0x63) |
| IOCTL_OC_WRITE_MSR_SETTINGS | 2316 / 0x90C | `0x89FF2430` | yes (Options>=0xC, outlen>=4; writes MSR with mailbox allow check) |
| IOCTL_OC_READ_CPUIDEX_SETTINGS | 2317 / 0x90D | `0x89FF2434` | yes (Options>=0x18, outlen>=0x10; CPUID subleaf) |
| IOCTL_OC_WRITE_CORE_MSR | 2320 / 0x910 | `0x89FF2440` | yes (Options>=0x1C, outlen>=4; broadcast MSR) |
| IOCTL_OC_READ_CORE_MULTI_MSR | 2321 / 0x911 | `0x89FF2444` | yes (Options>=0x18, outlen>=0x818) |
| IOCTL_OC_READ_CORE_CPUID | 2322 / 0x912 | `0x89FF2448` | yes (Options>=0x10, outlen>=0x408) |
| IOCTL_OC_READ_PCI | 2323 / 0x913 | `0x89FF244C` | yes (Options>=4, outlen>=8; selects PCH PCI offsets using MSR 0x300 byte) |
| IOCTL_OC_READ_MCHBAR | 2324 / 0x914 | `0x89FF2450` | yes (Options>=8, outlen>=size; reads MCHBAR physical at selected offset) |
| IOCTL_OC_WRITE_MCHBAR | 2325 / 0x915 | `0x89FF2454` | yes (Options>=9; writes MCHBAR physical) |
| IOCTL_OC_WRITE_PCI | 2326 / 0x916 | `0x89FF2458` | yes (Options>=0xC, outlen>=4; writes PCI config) |
| IOCTL_OC_MAILBOX_MSR_READ_WRITE | 2327 / 0x917 | `0x89FF245C` | yes (Options>=7, outlen>=4; mailbox MSR request; invokes callback if byte4==0x11) |
| IOCTL_OC_READ_HPET | 2328 / 0x918 | `0x89FF2460` | yes (Options>=8, outlen>=8; HPET table read; known overflow bug) |
| IOCTL_OC_WRITE_HPET | 2329 / 0x919 | `0x89FF2464` | yes (Options>=9, outlen>=4; HPET table write; known leak) |
| IOCTL_GFX_DRIVER_RESET_REQUEST | 2336 / 0x920 | `0x89FF2480` | **no** → 0xC0000002 |
| IOCTL_OC_READ_LENOVO_SETTINGS | 2337 / 0x921 | `0x89FF2484` | yes (Options>=0x17, outlen>=8; standard ioport read on BSP) |
| IOCTL_OC_WRITE_LENOVO_SETTINGS | 2338 / 0x922 | `0x89FF2488` | yes (Options>=0x17, outlen>=4; single-byte port write on BSP) |
| IOCTL_OC_WRITE_MSI_PHYSICAL_ADDRESS | 2339 / 0x923 | `0x89FF248C` | yes (Options>=4, outlen>=4; stores Eax at DeviceExtension+0x6F and sets byte +0x1B8=1; no value validation/race target) |

`DriverHelpers` (Common.dll) constants: `FileDeviceIocBios = 35327` (0x89FF), `FileDeviceAcpi = 50` (0x32), `FileDeviceUnknown = 34`; `CTL_CODE`/`CreateCode` produce the values above. `DriverWrapper` holds `DeviceIoControl` and `IsDriverHandleValid`; `DriverWrapperExtensions` has the typed call wrappers. `HardwareAccess.dll` contains wrappers named `ReadRawMsr`, `WriteRawMsr`, `ReadMultiCoreMsr`, `WriteMultiCoreMsr`, `ReadMailbox*`, `WriteMailbox*`, `ReadPciData`, `WritePciData`, `ReadWholeMailboxValue`, `StartWatchdogTimer`, etc. The managed structs in `HardwareServices.dll` mirror wire formats (e.g. `MsrRead{uint RegisterId; ulong MsrByteRead}` Pack=1 explicit, `MsrWrite`, `PciWrite`, `MchbarOffsetRead/Write`, `MailboxReadRequest`, `IccWdt*Struct`).
- **WoW64 note:** XtuService.exe and all 20 DLLs are PE32 CLR (`CorFlags 0xB`); only `iocbios2.sys` (x64) and `XtuAcpiDriver.sys` (x64) are 64-bit, so normal XTU traffic crosses WoW64. This matters for any 32-bit pointer/struct or stack assumptions in the IOCTL buffers; `IOCTL_OC_WRITE_MSI_PHYSICAL_ADDRESS` etc. are still handled by the 64-bit driver.

---

## 4. iccwdt.sys (`ACPI\INT3F0D`, Intel WDT v11.7.0.1000)

### 4.1 Identity / security
- Path: `Drivers/IccWdtDriver/ICCWDT_Driver/x64/iccwdt.sys` (39,504 bytes, PE32+ x64, SHA-256 `261d1d06ed6bb0d04a46bdd6b4dcd53e0aefb931863002e733de8310c279165b`). There is also an x86 copy (34,384 bytes, SHA-256 `85d31be034517c20d3aa6022b6eff9f14f189043b5e19d3992d36b13b63839b9`) in `Drivers/IccWdtDriver/ICCWDT_Driver/iccwdt.sys` (INF copies `\x64` for amd64).
- INF `ICCWDT.inf`: `ACPI\INT3F0D`, KMDF 1.9, `[ICCWDT.Security]` sets **`DeviceCharacteristics = 0x100`** (FILE_DEVICE_SECURE_OPEN) and **`Security = "D:P(A;;GA;;;SY)"`** — protected DACL, only LocalSystem has Generic All. No `IOCTL` gate in driver itself; device ACL is the boundary.
- Symbols/strings from PDB: `EvtIoDeviceControl`, `IccWdtAquireWdt`, `IccWdtReleaseWdt`, `IccWdtReloadAndStartWdt`, `IccWdtStopWdt`, `IccWdtStartWdtOnNextOSBoot`, `IccWdtGetSuppportedCDData`, `IccWdtGetWdtStatus`, `IccWdtGenerateKey`, `IccWdtGetInputDataFromRequest`, `EvtDeviceD0Entry/Exit`.
- XTU side: `HardwareServices.dll!PchWatchdogService` uses `IDriverWrapper`; structs in `HardwareServices.dll`:
  - `IccWdtCapabilitiesStruct` (Pack=1 explicit, 6 bytes): `ushort MinimumTimeoutPeriod@0`, `ushort MaximumTimeoutPeriod@2`, `ushort TimeoutResolution@4`.
  - `IccWdtStatusStruct` (Pack=1 explicit, 12 bytes): `uint WDTTimerStatus@0`, `uint WDTTimerState@4`, `uint WDTCountdownPeriod@8`.
  - `IccWdtReloadAndStartStruct` (Pack=1 explicit): `ulong Key@0`, `uint CountdownVal@4` (overlaps Key high 32 bits; on wire the driver reads key = DWORD@0 and countdown = WORD@4).

### 4.2 IOCTL map
`EvtIoDeviceControl` = `0x1400072a8` (in `.PAGE`). Switch at `0x1400073b4` subtracts `0x32E000`; valid codes and handler functions:

| IOCTL | Handler (x64 VA) | WPP name | Input | Validation / output |
|---|---|---|---|---|
| `0x32E000` | `0x1400074d0` | IccWdtAquireWdt | none? | if ctx key==0, generates key (`IccWdtGenerateKey` at 0x7000), stores key in device context; returns 4-byte key in output (outlen must be >=4); if already acquired returns `0xC0000022` |
| `0x32E008` | `0x140007bc4` | IccWdtReleaseWdt | **4-byte DWORD key** | compares to stored ctx key; if match clears key; else `0xC0000022` |
| `0x32E00C` | `0x140007cec` | IccWdtReloadAndStartWdt | **8 bytes: `{DWORD key; DWORD countdown}`** (only low 16 bits of countdown used) | key must match and be nonzero; countdown range check `countdown-1 <= 0x3FF` (1..1024); stores `countdown-1` at ctx+0x18; calls 0x140001320 to program WDT |
| `0x32E010` | `0x14000806c` | IccWdtStopWdt | **4-byte DWORD key** | key must match/nonzero; stops WDT via 0x140001568/0x1400015d8; clears ctx+0x18 |
| `0x32E014` | `0x140007734` | IccWdtGetSuppportedCDData | **4-byte DWORD key** | key match/nonzero; output must be `>= 6` bytes else `0xC0000206` (STATUS_INVALID_BUFFER_SIZE); fills capabilities struct (returns 6 bytes) |
| `0x32E018` | `0x140007964` | IccWdtGetWdtStatus | **4-byte DWORD key** | key match/nonzero; output `>= 12` bytes (0xC) else `0xC0000206`; fills status struct via hardware state |
| `0x32E01C` | `0x140007e98` | IccWdtStartWdtOnNextOSBoot | **8 bytes: `{DWORD key; DWORD countdown}`** | key match/nonzero; countdown <= `0x3F0` (1008) (allows 0; no lower bound); calls 0x1400017a4 (random/key transform) + 0x14000152c and stores state |

Unsupported codes in the `0x32e000` family return `0xC0000010` (STATUS_INVALID_DEVICE_REQUEST) at `0x1400073f5`. The input copy helper `0x140007114` reads the declared size (4 or 8) from WDF request; handlers likely require exact size via that helper. All state-changing calls require the 32-bit key obtained by Acquire; key is generated by `IccWdtGenerateKey` using `RtlRandomEx`/time (not a privilege check).

**Weaponization notes:** `ICCWDT` is SYSTEM-only via its device DACL; low-priv users cannot open it directly. It is reachable through XtuService's WCF methods (`IsWatchdogRunning`, `PWatchdogService` start/stop via `IXtuTuning`/tuning controls). Watchdog timeout 1..1008 ms/units can force a hard reset; any ability to set/clear it via a confused-deputy WCF call is a remote-ish local DoS / boot-loop primitive. Also note the INF's `DeviceCharacteristics=0x100` + `Security` DACL could be a template for comparing other devices' ACLs (iocbios2 has no such SDDL → default DACL; AcpiCtl also no SDDL).

---

## 5. XtuService / XtuCoreServer WCF boundary and PATH/INF issues

### 5.1 Service and install layout
`Drivers/xtucomponent.inf` (DriverVer `06/03/2019,6.5.1.335`, Class=SoftwareComponent):
- `[XTUComponent.CopyDriver] iocbios2.sys,,,2` (to `%12%` = `System32\drivers`).
- `[XTUComponent.CopySvc]` copies 22 files to **DIRID 16425** (`%16425%` = `%SystemRoot%\SysWOW64` on x64; `DIRID_SYSTEM_X86 = 16425`, mingw-w64 `setupapi.h:159`), no subdirectory: `XtuService.exe`, `Common.dll`, `HardwareAccess.dll`, `HardwareAccessInterfaces.dll`, `HardwareServiceInterfaces.dll`, `HardwareServices.dll`, `ICCLib_v1.dll`, `ICCLib_v2.dll`, `Interop.IccProxy.dll`, `Microsoft.Practices.Unity.dll`, `PerfTuneAppMutex.dll`, `PlatformDetection.dll`, `XtuApplication.dll`, `XtuApplicationInterfaces.dll`, `XtuCoreServer.dll`, `IntelBenchmarkSDK.dll`, `IntelOverclockingSDK.dll`, `ProfileHelperModel.dll`, `XtuInterface.dll`, plus `msvcr110.dll`/`msvcp110.dll` into `16425` (`[XTUComponent.CopyMSVC]`).
- Services: `XTUComponent` kernel service (`ServiceType=1`, `StartType=3` demand, `ServiceBinary=%12%\iocbios2.sys`) and `XTU3SERVICE` (`ServiceType=0x10` Win32 own process, `StartType=2` auto, `ErrorControl=1`, `ServiceBinary=%16425%\XtuService.exe`).
- **DLL/service path note (updated):** `XtuService.exe` runs as LocalSystem from `C:\Windows\SysWOW64` and loads the 20 DLLs from that directory. SysWOW64 is normally not writable by standard users (SYSTEM/Administrators/TrustedInstaller), so DLL planting is only viable if SysWOW64 or the XtuService files have a weakened ACL. Still worth checking `icacls C:\Windows\SysWOW64\XtuService.exe` and whether an existing older XTU install left DLLs in a user-writable location; but it is not the default LPE claimed before this correction. Independent of iocbios2.
- `Drivers/xtucomponent.inf` also copies `HardwareAccess.dll` although the package listing shows it present only in the Drivers staging folder (DLL exists). Note `XtuService.exe.config` only specifies CLR v4.0/v2.0 Client and `<generatePublisherEvidence enabled="false"/>` (no WCF config; endpoints built in code).

### 5.2 Process privileges and driver interaction
- `Common.dll` strings: `\\.\IOCBIOS2`, `\\.\AcpiCtl`, `SeAuditPrivilege`, `SeSystemEnvironmentPrivilege`, `SeShutdownPrivilege`; `Privilege` class implements `AdjustTokenPrivileges`/`LookupPrivilegeValue`, `PrivilegeCheck`, `ElevatePrivileges`. `DriverWrapper` opens the devices and calls `DeviceIoControl`.
- `HardwareAccess.dll`/`HardwareServices.dll` classes `AcpiHwInit`, `AcpiTuning`, `AcpiMonitorAccess`, `MsrAccess`, `MsrTuning`, `OcMailboxAccess`, `XtuWatchdogAccess`, `PchWatchdogService` all call `IDriverWrapper.DeviceIoControl`; `AcpiDriverWrapper` likely wraps `\\.\AcpiCtl` while `DriverWrapper` wraps `\\.\IOCBIOS2`. Thus the LocalSystem service is the entity that lets a low-priv caller pass the driver's `SeSinglePrivilegeCheck` gates (it has/enables `SeAuditPrivilege` and `SeSystemEnvironmentPrivilege`).
- `HardwareServices.dll` `IccProxyService` P/Invokes **`ICCLib_v1.dll!IccLibGetCurrentClockSettingsEx` / `IccLibSetCurrentClockSettingsEx`** and the same in `ICCLib_v2.dll`; `Interop.IccProxy` defines COM class `IccProxyClockManipulationsClass` GUID **`{7B33B0B5-F719-4B0B-B48A-0B8F20CA08A5}`** with `IccLibGet/Set*ClockSettings*` methods and `IccLibClockChanged` events. `ICCLib_v1.dll`/`ICCLib_v2.dll` contain the string `\\.\pipe\heci`, `WaitNamedPipeW`, `SetNamedPipeHandleState`, `DeviceIoControl`, `Could not open pipe.` → they talk to Intel MEI/HECI (and/or ICC service) through `\\.\pipe\heci`. Another local attack surface in the SYSTEM service: if the pipe/COM server is reachable or impersonatable, clock (BCLK/PCIe) manipulation may be possible.

### 5.3 WCF exposure (metadata facts + open question)
- `XtuCoreServer.dll` (v6.5.1.335) defines `CoreServer` implementing `ICoreServer`; it holds four `ServiceHost` fields and `IXtuTuning`, `IXtuMonitoring`, `IXtuServiceInfo`, `IXtuEvents`, plus a `CustomNamedPipeBinding` construction. Methods used: `AddServiceEndpoint(Type, Binding, string)`, `SecurityIdentifier(WellKnownSidType, SecurityIdentifier)`, `CustomNamedPipeBinding.AddUserOrGroup(SecurityIdentifier)`, `CustomNamedPipeTransportBindingElement.AddAllowedUser(SecurityIdentifier)` / `AllowedUsers` list.
- Contract interfaces (`XtuInterface.dll`): `IXtuTuning` with `Connect/Disconnect/Restart`, `GetAllControls`, `ProposeChange`, `ApplyChanges(bool forceReboot, int tuningDelay)`, `GetTuningControlByID`, `SetSuspendRestore*`; `IXtuMonitoring` with `GetValue`, `Start/Stop`, `Connect(int processId)`; `IXtuServiceInfo.LookupItem/Connect/IsWatchdogRunning`; `IXtuEvents.Connect(string clientAppName)`.
- `XtuTuningImpl` receives `ISecurityCheck` (`Common.SecurityCheck`) and calls `AssertAdministrativePrivilege` / checks `HasAdministrativeRights` (delegated via `SecurityCheck`); `RequireAdministrativePermissionAttribute` (a CAS `PrincipalPermission` attribute) exists in Common.dll and is used on contract/service members. Because the WCF service does not use message-level Windows auth by default in a `NetNamedPipeBinding`, whether this checks the **caller** or the service's own SYSTEM identity depends on impersonation/method implementation; the method bodies are obfuscated (see §5.4).
- **What is unknown / needs runtime check:** exact pipe names (`net.pipe://localhost/...` endpoints), the `AllowedUsers` SIDs (likely Everyone/Authenticated Users/Users so the unprivileged XTU UI can talk to it, plus maybe Administrators), and whether `HasAdministrativeRights` inspects the WCF caller (`ServiceSecurityContext.Current` / impersonation) or the process. If `AllowedUsers` includes standard users and operations like `ApplyChanges` do not enforce caller admin, a standard user can ask the SYSTEM service to write MSRs/I/O/PCI via iocbios2 while holding no privileges at all — bypassing both the SeAudit/SeSystemEnv gate and any driver-blocklist constraint. Even if `ApplyChanges` requires admin, read/monitoring paths (`GetAllControls`, `GetValue`, `LookupItem`) could still leak/read hardware.
- How to verify on Windows: run `XtuService.exe` (installed via xtucomponent.inf), then `Get-ChildItem \\.\pipe\ | Where-Object Name -like '*net.pipe*'` / Sysinternals `PipeList` to get pipe name, `pipename` DACL via `AccessChk.exe -p <pipe>` or `NtQuerySecurityObject`, and connect with a small WCF client from a standard user (or call `CoreServer` via `XtuInterface` types). A benign test is calling `IXtuTuning.GetProcessorFamily()` / `GetAllControls()` as a non-admin.
- Service class name is `XtuService1`; `CoreServer.Start()` starts the 4 hosts; `CoreServer.Stop()`/service OnStop stops them. `CoreServer` has a `ServiceStopRequested` event and `XtuEventsImpl.Connect(int processId)` tracks client process (suggests UI process supervision). `Microsoft.Practices.Unity` DI is used (`IoC`).

### 5.4 Obfuscation note (decompilation evidence)
All XTU managed assemblies are obfuscated with a `.NET Reactor`-style protector (`ConfusedByAttribute`, invisible-character method names, encrypted/random method bodies). ILSpy 11 outputs types/fields/properties/attributes and signatures but method bodies decompile as `Invalid MethodBodyBlock`/`Invalid opcode`. All static facts above are from metadata, constants, strings, field/struct layouts, INF, and native drivers. For exact WCF logic, either run the assemblies on Windows or unprotect them; `decomp/` contains the per-assembly C# output for reference.

---

## 6. Reproduction commands used (all under this directory)

```sh
# Native driver inspection
objdump -p XtuAcpiDriver.sys | sed -n '1,120p'
objdump -d -M intel XtuAcpiDriver.sys > XtuAcpiDriver.dis.txt
r2 -q -e scr.color=false -c 'aaa; pdf @ 0x140004520' XtuAcpiDriver.sys     # EvtIoDeviceControl
r2 -q -e scr.color=false -c 'aaa; pdf @ 0x14000b524' XtuAcpiDriver.sys     # SeAudit OR SeSystemEnv gate
r2 -q -e scr.color=false -c 'aaa; pdf @ 0x14000b5bc' XtuAcpiDriver.sys     # extra SeAudit check for CDWR
r2 -q -e scr.color=false -c 'aaa; pdf @ 0x140003208' XtuAcpiDriver.sys     # PtmAcpiEvaluateCDRD
r2 -q -e scr.color=false -c 'aaa; pdf @ 0x14000344c' XtuAcpiDriver.sys     # PtmAcpiEvaluateCDWR
r2 -q -e scr.color=false -c 'aaa; pdf @ 0x1400043a0' XtuAcpiDriver.sys     # ACPI IOCTL 0x32C004 sender
r2 -q -e scr.color=false -c 'aaa; pdf @ 0x1400072a8' iccwdt.sys            # iccwdt EvtIoDeviceControl
# Read UTF-16 WPP names from virtual addresses:
# RVA = VA - 0x140000000; check PE sections (our helper load_pe/read_cstr_u16 in REPL)
# Managed stack
DOTNET_ROOT=/opt/homebrew/Cellar/dotnet/10.0.401_1/libexec ~/.dotnet/tools/ilspycmd -p -o decomp/XtuService_exe XtuService.exe
strings -n 4 Common.dll; python utf16_extract (see decomp/*.utf16.txt)
.venv/bin/python inspect_il.py Common.dll
```

Emulator/Windows run: none for AcpiCtl/iccwdt in this session (Acer/QEMU WinPE has no `ACPI\INT3394`/WDT device); iocbios2 emulator/proofs referenced in `../../src/ioc_emu.py` and existing report. Suggestions for the next dynamic step: add QEMU ACPI `INT3394` SSDT / load XtuAcpiDriver and issue the 17 `0x222xxx` codes from WinPE with a token holding only `SeAuditPrivilege`, and log `CDRD`/`CDWR` ACPI method buffers and returned packages; separately install XtuService and capture named-pipe names/DACL with `AccessChk`.

---

## 7. Assumptions / caveats / mitigation
- Static-only for XtuAcpiDriver/iccwdt; handler names are confirmed by embedded WPP strings (`Inside IOCTL_...`) and PDB symbol strings. Exact input/output struct semantics marked in §2.3/§4.2 are derived from handler buffer checks and managed struct layouts; some edge cases (e.g. raw output length fields) need firmware/runtime confirmation.
- **CORRECTION (from wow64-x86 + mingw-w64 `setupapi.h`):** `%16425%` is `DIRID_SYSTEM_X86` = `%SystemRoot%\SysWOW64`, NOT `C:\ProgramData`. The install path and DLL-planting analysis above have been corrected accordingly. Confirm on the target image whether the MSI service path differs (`sc qc XTU3SERVICE` / `ImagePath`).
- WCF pipe name/ACL and caller-side admin check are the highest-value open items; we could not decompile obfuscated method bodies offline.
- **Mitigations:** iocbios2 fixes should also cover/remove or ACL-lock `\\.\AcpiCtl` (and enforce admin or remove SeAudit OR SeSystemEnv gate), restrict `XtuService` WCF pipe to intended callers + verify caller token in-service, verify SysWOW64 XtuService binary ACLs, and ensure `iccwdt` device remains SYSTEM-only. On the detection side, unexpected `\\.\AcpiCtl` IOCTLs (`0x222034/0x222038`, `0x222040+`) and XtuService named-pipe connections from non-XTU processes are useful telemetry.
- **Other new facts:** XtuAcpiDriver sends `IOCTL_ACPI_EVAL_METHOD` (0x32C004) with `AeiB`/`AeiC` buffers and parses `AeoB`; CONTROL_DEVICE_READ has no extra SeAudit check (only global weak gate); iocbios2 client enum includes 3 codes not implemented by 6.5.4.1; `XtuService.exe` installs in `%SystemRoot%\SysWOW64` (DIRID_SYSTEM_X86=16425) and is x86 CLR; ICC proxy COM CLSID and HECI pipe strings documented.


---

## 8. Peer QEMU evidence received after report (iocbios2 device DACL / gate reality)

Peer agent `unprivileged-gate` ran a real WinPE/QEMU probe (`gate_result.txt`) and reported the exact iocbios2 device SDDL:
```
O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)S:AI(ML;;NW;;;LW)
```
- `Everyone (WD)` has mask `0x1201bf` including `GENERIC_READ | GENERIC_WRITE`; `SYSTEM` and `BUILTIN\Administrators` have `FA`; `Restricted Code (RC)` has `0x1200a9`; low integrity label `LW` with `NW` (no-write-up) policy. Device is openable by everyone / low IL.
- Custom token with SID `S-1-5-21-...-1001`, privileges `SeAuditPrivilege + SeChangeNotifyPrivilege`, IL 0 opens device READ|WRITE and **`0x89FF2420` succeeds (`ret=0x8`)**. Standard privileges or LocalService SID with standard privileges → `0x89FF2420` fails `err=1314` (`ERROR_PRIVILEGE_NOT_HELD`), while `0x89FF2004` still succeeds. Restricted token with all privileges disabled opens the device and gets `err=1314`.
- Conclusion: the iocbios2 device DACL is wide open to Everyone/low-IL; the only gate for privileged IOCTLs is the driver's `SeSinglePrivilegeCheck(SeAuditPrivilege OR SeSystemEnvironmentPrivilege)`. `SeAuditPrivilege` enabled on the token is sufficient. This supports our recommendation to compare `\\.\AcpiCtl` SDDL at runtime (XtuAcpiDriver has no explicit SDDL in INF/driver, so it likely inherits a similarly permissive default device DACL; its `fcn.14000b524` gate is the same `0x15 OR 0x16` gate).
