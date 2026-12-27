# iocbios2.sys — unprivileged gate & reachability weaponization

Scope: how a low-privilege user reaches `\\.\iocbios2`, what the driver's privilege gate really checks, what the device object's DACL is, which tokens hold `SeAuditPrivilege`/`SeSystemEnvironmentPrivilege`, and how to get one with minimal rights.

Everything below is from static analysis of `iocbios2.sys` (6.5.4.1, sha256 76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666), the reference `ntoskrnl.exe` 10.0.19041.1, the shipped INFs, and two dynamic QEMU WinPE runs (build 19041.1) of a purpose-built probe, `gate_test.exe`.

Artifacts in this directory:
- `gate_test.c` — WinPE probe source (device SD query, access matrix, token impersonation suite, child-process test, AppContainer test)
- `gate_test.exe` — compiled probe (mingw `-O2 -static`)
- `gate_result_run1.txt`, `gate_result_run2.txt` — raw QEMU serial-less WinPE output (`GATE.TXT` read off the FAT disk)
- `startnet_gate.cmd` — WinPE startnet used for the run
- `work/` — WIM/ISO build tree + raw result disk copies

---

## 1. Executive summary (top findings)

1. **The device is world-open; the privilege gate is the only boundary, and the gate is a raw `SeSinglePrivilegeCheck` on two low-value privileges.**
   Empirically (Win10 19041.1, live `\\.\iocbios2` device):
   `SDDL = O:BAG:SY D:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC) S:AI(ML;;NW;;;LW)`
   - `Everyone (WD)` gets `0x1201bf` = SYNCHRONIZE | READ_CONTROL | FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_READ_EA | FILE_WRITE_EA | FILE_EXECUTE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES.
   - `SYSTEM` and `BUILTIN\Administrators` get `FILE_ALL_ACCESS (0x1f01ff)`.
   - `RESTRICTED (S-1-5-12)` gets `0x1200a9` = READ_CONTROL | SYNCHRONIZE | FILE_GENERIC_READ | FILE_EXECUTE.
   - SACL: mandatory label **Low integrity, No-Write-Up (`ML;;NW;;;LW`)**.
   A token with only standard-user rights (`S-1-5-21-...-1001`, 5 privileges) opens the device with `GENERIC_READ|GENERIC_WRITE` (observed OK), but `GENERIC_ALL`/`WRITE_DAC` fail (Everyone has no WRITE_DAC/WRITE_OWNER/DELETE). All 22 IOCTLs are `FILE_ANY_ACCESS` + `METHOD_BUFFERED`, so RW access is enough (access 0 also works for IOCTLs).
2. **Gate exact semantics (19041.1 `ntoskrnl` disassembly + dynamic proof):**
   `IocCallerHasAuditOrEnvironmentPrivilege(Irp) = SeSinglePrivilegeCheck(LUID 0x15, Irp->RequestorMode) || SeSinglePrivilegeCheck(LUID 0x16, Irp->RequestorMode)`.
   - `SePrivilegeCheck` returns **TRUE immediately when `RequestorMode == KernelMode`** (instruction `test r8b,r8b; je -> mov al,1`). Any kernel-mode requestor passes its gate unconditionally; only a UserMode caller is checked. (User-mode `NtDeviceIoControlFile` always sets `RequestorMode=UserMode`.)
   - For UserMode: the token is `SubjectContext->ClientToken` (thread impersonation token) **iff the thread is impersonating at level >= SecurityImpersonation (2)**; otherwise the primary token. If the thread is impersonating at **Anonymous(0)/Identification(1) level, the check returns FALSE even if the token has the privilege** (and even `CreateFile` fails with ACCESS_DENIED — observed).
   - The privilege must be set in `Token->Privileges.Enabled & Token->Privileges.Present` (bit test by `LUID.LowPart`); a present-but-disabled privilege fails (dynamic: SeAudit disabled -> `0x89FF2420` fails 1314). `SeSinglePrivilegeCheck`'s `PRIVILEGE_SET` has `PrivilegeCount=1, Control=1 (ALL_NECESSARY), Attributes=0`.
   - When `PreviousMode != KernelMode` it also calls `SePrivilegedServiceAuditAlarm(NULL, SubjectContext, &PrivilegeSet, result)` (audit side path only; it cannot change the boolean result).
   - Restricted tokens: privileges are still checked from the token's own Privilege masks (a token restricted with SIDsToRestrict=Everyone and SeAudit enabled still passed the gate).
3. **Only `0x89FF2004` is gate-free, and it has no side effects.** It returns 0x06050104 (6.5.1.4) in `SystemBuffer->Eax` if `OutputBufferLength >= 4` (else 0xC0000023), sets `Information=4`, touches no device state and no hardware. It is a version/presence oracle usable by any token able to open the device. No other major function gives a useful gate-free path (`IRP_MJ_INTERNAL_DEVICE_CONTROL` is wired to a success-only stub).
4. **Who actually passes the gate / minimal-rights routes:**
   - `SeAuditPrivilege` default right (MS docs "Generate security audits"): **Local Service + Network Service** (client/member-server effective default). `LocalSystem` tokens include `SeAuditPrivilege` enabled (observed in the WinPE SYSTEM token: 31 privs; `SeAuditPrivilege(E)`, `SeSystemEnvironmentPrivilege(D)`). So **any LocalService/NetworkService service token (e.g. Event Log, MpsSvc, BFE, Dnscache, LanmanWorkstation, NlaSvc, CryptSvc) and any LocalSystem service token passes the gate with no extra rights**.
   - `SeSystemEnvironmentPrivilege` default right = **Administrators**; LocalSystem also has it (present, disabled) and any process can enable own present privileges with `AdjustTokenPrivileges` (docs: "cannot add new privileges ... can only enable or disable the token's existing privileges"). The XTU LocalSystem service does exactly this (`Common.dll` strings: SeAuditPrivilege, SeSystemEnvironmentPrivilege, SeShutdownPrivilege).
   - **XtuService.exe (`XTU3SERVICE`, auto-start LocalSystem) is the shipped confused deputy**: it enables both gate privileges and its `DriverWrapper` opens `\\.\iocbios2` (and `\\.\AcpiCtl`). Its four WCF named-pipe ServiceHosts (AllowedUsers SID list) let a permitted local user ask SYSTEM to issue driver IOCTLs — bypassing the gate entirely (subject to the service's own admin check; needs real-Windows verification).
   - Standard-user identity alone is not enough (empirical: user `S-1-5-21-...-1001`, 5 std privileges → `0x89FF2420` fails, Win32 1314 `ERROR_PRIVILEGE_NOT_HELD`). Admin-group SID alone, LocalSystem SID alone, LocalService SID alone (with std privileges) all fail (empirical). Adding just SeAuditPrivilege (or just SeSystemEnvironmentPrivilege) to a standard-user SID token makes the full gate pass, including from a fresh `CreateProcessAsUser` child (primary token only, no impersonation).
   - **UAC filtered admin token** (non-elevated admin): `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` — the common description of the UAC filtered token — leaves **only `SeChangeNotifyPrivilege`** in `TokenPrivileges` on 19041, and `AdjustTokenPrivileges(SeAuditPrivilege)` returns `ERROR_NOT_ALL_ASSIGNED (1300)` (empirical). If LSA builds the split token the same way, a non-elevated admin cannot pass the gate without UAC consent. (If an implementation instead keeps admin privileges present-but-disabled, enable SeSystemEnvironmentPrivilege and the gate passes without consent; this is the one UAC detail that must be checked on a full Windows install.)
   - **AppContainer/Low IL**: a LowBox (AppContainer) token created from the SYSTEM token with `NtCreateLowBoxToken` (package SID `S-1-15-2-1-2-3-4-5-6-7`, IL 4096) could NOT open the device at all (`ERROR_ACCESS_DENIED` 5 for every access incl. 0) — the default DACL has no ACE for the AppContainer SID or ALL APPLICATION PACKAGES (S-1-15-2-1). Normal Low-IL tokens are not blocked by the Low/NW label; our NtCreateToken tokens (IL S-1-16-0) opened RW fine.
   - **Kernel-mode requestor**: because `RequestorMode==KernelMode` short-circuits `SePrivilegeCheck` to TRUE, any kernel driver that can be induced to send IRP_MJ_DEVICE_CONTROL to `\Device\iocbios2` (e.g. a forwarding/filter driver, or a kernel client built from a kernel exploit primitive) bypasses the gate with no token at all.
5. **Gate-free probe 0x89FF2004 detail / side effects:** OutputBufferLength is checked (`>=4`); InputBufferLength is ignored; no `DeviceExtension` write, no MSR/port/PCI access. Failure path sets `STATUS_BUFFER_TOO_SMALL (0xC0000023)`. The I/O manager copies only `Information=4` bytes out. It is the only IOCTL that never calls the gate helper.
6. **New/notable observations** (details §8): (a) `IRP_MJ_INTERNAL_DEVICE_CONTROL (0x0F)` is bound to the no-data success stub, so an internal IOCTL returns STATUS_SUCCESS without dispatching; (b) `IRP_MJ_CREATE` stub leaves `IoStatus.Information = 0` (FILE_SUPERSEDED) rather than FILE_OPENED/Superseded; (c) every gated IOCTL at UserMode additionally runs `SePrivilegedServiceAuditAlarm` (audit path, visible when privilege-use auditing is on); (d) identification/anonymous-level impersonating threads get FALSE from `SePrivilegeCheck` *and* ACCESS_DENIED from `CreateFile`; (e) the default SD's SACL label is Low/NW and its ACL grants RESTRICTED (S-1-5-12) read/execute, but no AppContainer SID / ALL APPLICATION PACKAGES.

---

## 2. Deployment: how `\\.\iocbios2` gets created and exposed

Driver: `IocInitializeDriver` @ RVA 0x8000 (called from `DriverEntry` @ RVA 0x8210).

```
RtlInitUnicodeString(&DeviceName, L"\\Device\\iocbios2");
RtlGetVersion(...); if >= 6.2: PoolType=0x200 (NonPagedPoolNx), dword_140005014=0x40000000
IoCreateDevice(DriverObject, 0x1C0, &DeviceName, DeviceType=0x2A, Characteristics=0,
               Exclusive=0, &DeviceObject);       // RVA 0x80AD
DeviceObject->Flags |= 4;          // DO_BUFFERED_IO
DeviceObject->Characteristics = 0x100; // FILE_DEVICE_SECURE_OPEN
... MajorFunction[0xE] = IocDispatchDeviceControl (RVA 0x1570)
RtlInitUnicodeString(&Link, L"\\DosDevices\\iocbios2");
IoCreateSymbolicLink(&Link, &DeviceName);          // RVA 0x81BC
```
Key consequences:
- Plain `IoCreateDevice`, **no `IoCreateDeviceSecure`, no SDDL, no registry security value** → the device's SD is the kernel default for device type 0x2A (measured in §3).
- `Exclusive=0`, so unlimited concurrent opens.
- `FILE_DEVICE_SECURE_OPEN` (Characteristics) means the device's SD is applied to *any* open through the device namespace, including opens via the `\??\iocbios2` symlink (we opened via `\\.\iocbios2`).
- The symlink `\DosDevices\iocbios2` is created with `IoCreateSymbolicLink`, whose default link SD lets any user traverse/open it.
- Major function table (from disassembly):
  - 0x00 CREATE → `IocCompleteIrpSuccess` (sets Status=0; leaves Information unchanged)
  - 0x02 CLOSE, 0x12 CLEANUP, 0x0F INTERNAL_DEVICE_CONTROL, 0x10 SHUTDOWN → `IocCompleteIrpSuccess`
  - 0x16 POWER, 0x17 SYSTEM_CONTROL → `IocCompleteIrpSuccessNoData` (Information=0, Status=0)
  - 0x0E DEVICE_CONTROL → `IocDispatchDeviceControl`
  - Everything else (READ/WRITE/etc.) is default I/O manager handling.
- No INFs contain an SDDL or ACL: `iocbios2.inf` (`DriverVer 04/18/2019,6.5.1.4`) has `[OC.Service] ServiceType=1 StartType=1 ErrorControl=1 ServiceBinary=%12%\iocbios2.sys`, `AddService=%OCServiceName%` where `%OCServiceName%="Intel(R) Overclocking Device Driver"`, `[OC.AddRegistry]` empty, `[Manufacturer] ... %OCServiceName%=IOCInstall64,iocbios2`. The XTU component INF (`xtucomponent.inf`, `DriverVer 06/03/2019,6.5.1.335`) creates `XTUComponent` (kernel, demand) plus `XTU3SERVICE` (Win32, LocalSystem, auto-start) and copies XtuService.exe + 19 DLLs to `[DestinationDirs] XTUComponent.CopySvc = 16425` with `[XTUAppService] ServiceBinary=%16425%\XtuService.exe`. Per Microsoft's 'Using Dirids' table, DIRID 16425 = %SystemRoot%\SysWOW64 (confirmed by wow64-x86; an earlier reading of 16425 as C:\ProgramData was wrong), so a DLL-planting LPE would need write access to SysWOW64 (normally TrustedInstaller/Administrators). Nothing in either INF changes the device object's SD.
- The device name is fixed and global; no device interface GUID is registered, so it is enumerated only via the symlink/name.

---

## 3. Device object security descriptor (dynamic, WinPE 19041.1)

Probe (SYSTEM) opened `\\.\iocbios2` with `READ_CONTROL|ACCESS_SYSTEM_SECURITY` and called `NtQuerySecurityObject(h, OWNER|GROUP|DACL|SACL|LABEL=0x1F, ...)`; also parsed ACL ACEs with `GetAce` and `ConvertSecurityDescriptorToStringSecurityDescriptorA`.

```
[SD] NtQuerySecurityObject(status=0x0, len=168)
[SD] SDDL: O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)S:AI(ML;;NW;;;LW)
[SD] owner:  S-1-5-32-544 (BUILTIN\Administrators)
[SD] group:  S-1-5-18     (NT AUTHORITY\SYSTEM)
DACL rev=2 aces=4
  ACE0 type=0 flags=0x00 mask=0x001201bf sid=S-1-1-0        (Everyone)
  ACE1 type=0 flags=0x00 mask=0x001f01ff sid=S-1-5-18       (SYSTEM)
  ACE2 type=0 flags=0x00 mask=0x001f01ff sid=S-1-5-32-544   (Administrators)
  ACE3 type=0 flags=0x00 mask=0x001200a9 sid=S-1-5-12       (RESTRICTED)
SACL: AutoInherited mandatory label: ML;;NW;;;LW   (Low integrity, No-Write-Up)
raw(first 128 B): 0100148814000000240000008c000000300000000102000000000005200000002002000001
                 010000000000051200000002005c000400000000001400bf011200010100000000000100
                 00000000001400ff011f0001010000000000051200000000001800ff011f00010200000000
                 0005120000000000001400a9001200
```

Mask decode:
- `0x001201bf` = SYNCHRONIZE(0x100000)|READ_CONTROL(0x20000)|FILE_READ_DATA(0x1)|FILE_WRITE_DATA(0x2)|FILE_APPEND_DATA(0x4)|FILE_READ_EA(0x8)|FILE_WRITE_EA(0x10)|FILE_EXECUTE(0x20)|FILE_READ_ATTRIBUTES(0x80)|FILE_WRITE_ATTRIBUTES(0x100).
  -> covers `GENERIC_READ`, `GENERIC_WRITE`, `GENERIC_EXECUTE`; **lacks DELETE(0x10000), WRITE_DAC(0x40000), WRITE_OWNER(0x80000), FILE_DELETE_CHILD(0x40)**.
- `0x001200a9` (Restricted) = READ_CONTROL|SYNCHRONIZE|FILE_READ_DATA|FILE_READ_EA|FILE_EXECUTE|FILE_READ_ATTRIBUTES.
- `0x001f01ff` = FILE_ALL_ACCESS.

Dynamic open matrix (token → CreateFile(`\\.\iocbios2`, access)):
- std-user (S-1-5-21-...-1001) token: access 0, 0x80, 1, 2, GENERIC_READ, GENERIC_WRITE, GENERIC_READ|GENERIC_WRITE, READ_CONTROL **OK**; GENERIC_ALL, WRITE_DAC **FAIL err=5**.
- same for audit-only / change-notify-only / LocalService-SID / SeSystemEnvironment-only tokens.
- S-1-5-18 token, or token with BUILTIN\Administrators group enabled: GENERIC_ALL, WRITE_DAC OK (via the SY/BA ACE).
- AppContainer lowbox token: **all accesses FAIL err=5** (incl. access 0).

Implications:
- **Any user (incl. Guest / anonymous-token in Everyone; the Everyone SID includes anonymous logon) can open the device read/write.** No admin needed. The only thing a std user cannot do is `WRITE_DAC` (cannot loosen DACL further) or `DELETE`.
- Because all IOCTLs are `FILE_ANY_ACCESS` (access mask bits 14-15 of every code are 0), the *granted* access at create is irrelevant; even access 0 works.
- Low-IL processes are allowed: the object's label is Low with no-write-up, so subjects at Low or above are fine (and our IL=0 tokens opened fine). The DACL's lack of an ACE for ALL APPLICATION PACKAGES (S-1-15-2-1) or an AppContainer SID blocks default AppContainer opens.

---

## 4. The gate: code and exact semantics

### 4.1 Driver side (RVA)

`IocDispatchDeviceControl` (RVA 0x1570) reads:
- `Length = CurrentStackLocation->Parameters.Read.Length` → union offset 0 = **DeviceIoControl.OutputBufferLength**
- `Options = CurrentStackLocation->Parameters.Create.Options` → union offset 8 = **DeviceIoControl.InputBufferLength**
- `LowPart = CurrentStackLocation->Parameters.Read.ByteOffset.LowPart` → union offset 0x10 = **DeviceIoControl.IoControlCode**
- request/output buffer = `Irp->AssociatedIrp.MasterIrp` (= SystemBuffer, buffered IO, union with SystemBuffer).

Gate helper (RVA 0x73DC):
```
BOOLEAN IocCallerHasAuditOrEnvironmentPrivilege(_IRP *Irp) {
  if (SeSinglePrivilegeCheck((LUID)0x15, Irp->RequestorMode) != 0) return 1;   // SeAuditPrivilege
  if (SeSinglePrivilegeCheck((LUID)0x16, Irp->RequestorMode) != 0) return 1;   // SeSystemEnvironmentPrivilege
  return 0;
}
```
It is called by every `case` in the dispatch switch except `0x89FF2004` (and the default case). 22 IOCTL codes: all device type 0x89FF, access=0 (FILE_ANY_ACCESS), method=0 (METHOD_BUFFERED):

```
0x89FF2004 func 0x801  (gate-free version)
0x89FF2018 0x806 | 0x89FF201C 0x807
0x89FF2420 0x908 | 0x89FF2424 0x909 | 0x89FF2428 0x90A | 0x89FF242C 0x90B | 0x89FF2430 0x90C
0x89FF2434 0x90D | 0x89FF2440 0x910 | 0x89FF2444 0x911 | 0x89FF2448 0x912 | 0x89FF244C 0x913
0x89FF2450 0x914 | 0x89FF2454 0x915 | 0x89FF2458 0x916 | 0x89FF245C 0x917 | 0x89FF2460 0x918
0x89FF2464 0x919 | 0x89FF2484 0x921 | 0x89FF2488 0x922 | 0x89FF248C 0x923
```
On gate failure the dispatcher sets `Irp->IoStatus.Status = 0xC0000061` (STATUS_PRIVILEGE_NOT_HELD; Win32 error 1314) and Information=0. Unknown code → 0xC0000002; short buffer → 0xC0000023.

### 4.2 ntoskrnl 10.0.19041.1 — exact `SeSinglePrivilegeCheck` / `SePrivilegeCheck` behaviour

PDB symbols resolved the code (ntkrnlmp 19041.1 pdb; RVAs):
`SeSinglePrivilegeCheck` 0x5e4b30; `SeSinglePrivilegeCheckEx` (internal tail) 0x5e4b88; `SePrivilegeCheck` 0x5e4c10; `SePrivilegedServiceAuditAlarm` 0x5e4c58; `SepFilterPrivilegeAudits` 0x664230; `SepAdtPrivilegedServiceAuditAlarm` 0x6881e0; internal privilege-mask checker 0x28b85c.

Disassembly excerpts (llvm-objdump, image base 0x140000000):
```
SeSinglePrivilegeCheckEx(0x1405e4b88):
  builds PRIVILEGE_SET at [rsp+0x20]: count=1, control=1, LUID=rcx, attributes=0
  call SePrivilegeCheck(ptr, SubjectContext, PreviousMode(bl))
  result = al
  if (PreviousMode != 0 /*KernelMode*/)
      SePrivilegedServiceAuditAlarm(NULL, SubjectContext, &privset, result)
  return result
SePrivilegeCheck(0x1405e4c10):
  testb %r8b,%r8b ; je -> mov al,1                ; AccessMode==KernelMode => TRUE
  movq (%rdx),%rcx ; test ; jne +... ; movq 0x10(%rdx),%rcx   ; ClientToken else PrimaryToken
  cmpl $0x2, 0x8(%rdx) ; jge use-token ; else xorb %al,%al   ; ImpersonationLevel < 2 => FALSE
  jmp internal 0x14028b85c(token, privileges, count, control, AccessMode)
internal 0x14028b85c:
  rax = [token+0x48] (Privileges.Enabled) ; rcx = [token+0x40] (Privileges.Present)
  mask = Enabled & Present
  for each LUID_AND_ATTRIBUTES in privilege set:
      btq Luid.LowPart, mask          ; bit test on 64-bit mask
      if CF: set SE_PRIVILEGE_USED_FOR_ACCESS (0x80000000) in attrs; matched++
  if (control & 1 /*ALL_NECESSARY*/) return matched == count; else return matched != 0
```
Consequences:
- **AccessMode/RequestorMode = KernelMode → TRUE.** Any kernel-mode requestor passes without privileges.
- UserMode: prefers thread impersonation token when impersonating at level >= SecurityImpersonation; otherwise uses primary token; if a thread is impersonating at Identification/Anonymous, returns FALSE outright.
- Required: the LUID bit set in both Enabled and Present masks. (Disabled privilege ⇒ false, even if present.)
- The extra `SePrivilegedServiceAuditAlarm` call in UserMode is audit only; result unaffected (confirmed by code reading: return value in `dil` stays).
- SePrivilegeCheck is exported; the address is what the supplied PoC patched (`48 8b c4` at 0x1405e4b30 → `b0 01 c3`).

### 4.3 Driver gate behaviours proven dynamically (WinPE)

`gate_test.exe` opened the device with `GENERIC_READ|GENERIC_WRITE` and issued:
- `0x89FF2004` with `out[4]` (no input) → `ok=1 ret=0x4 out=0x06050104` in all cases (gate-free).
- `0x89FF2420` (READ_MSR, in 12B: `idx=0x10`, out 8B) →
  - `ok=1 ret=0x8` when the calling thread's effective token had SeAudit or SeSystemEnvironment enabled,
  - `ok=0 err=1314 (ERROR_PRIVILEGE_NOT_HELD) ret=0x4` otherwise (ret shows information=4 leftover? DeviceIoControl sets lpBytesReturned; observed 4 — actually `ret` is the out param updated by DeviceIoControl; on failure it can be stale; observed value 4).

---

## 5. Token landscape: what holds the two privileges

User-right defaults (MS Learn "User Rights Assignment" pages, Applies to Windows 10/11):
- **Generate security audits = SeAuditPrivilege (LUID 0x15)**: possible values "Local Service, Network Service"; effective default for client computers and member servers: **Local Service, Network Service**. (Administrators are not in the list.)
- **Modify firmware environment values = SeSystemEnvironmentPrivilege (LUID 0x16)**: default **Administrators**.
- `LocalSystem` (S-1-5-18) effectively holds almost all privileges: in our WinPE system token (31 privileges): `SeAuditPrivilege(E)` (enabled), `SeSystemEnvironmentPrivilege(D)` (present, disabled). So every LocalSystem service token already satisfies the SeAudit branch of the gate (and can enable SeSystemEnvironment).

Service-account examples (typical Windows 10; verify per build with `sc qc <svc>`):
- LocalService: Event Log (`eventlog`), Windows Firewall (`MpsSvc`), Base Filtering Engine (`BFE`), Diagnostic Policy Service (`DPS`), many other svchost services.
- NetworkService: DNS Client (`Dnscache`), Workstation (`LanmanWorkstation`), Server (`LanmanServer`), Network Location Awareness (`NlaSvc`), Cryptographic Services (`CryptSvc`), etc.
- LocalSystem: Task Scheduler (`Schedule`), WMI (`Winmgmt`), Windows Defender (`WinDefend`), plus many others. (Software Protection `sppsvc` and SmartScreen run under accounts that vary by SKU/build — check.)
- Any service can be granted SeAuditPrivilege by policy (Local Security Policy → User Rights Assignment) — e.g. third-party services, domain GPOs.

Tie-in with the XTU stack: `XtuService.exe` (`XTU3SERVICE`, LocalSystem, auto-start) contains `SeAuditPrivilege`, `SeSystemEnvironmentPrivilege`, `SeShutdownPrivilege` strings (Common.dll) and calls `AdjustTokenPrivileges`; its `DriverWrapper` opens `\\.\IOCBIOS2` and `\\.\AcpiCtl`. So the normal XTU UI (user) → XtuService (SYSTEM) → iocbios2 path passes the gate because system enables both privileges.

### How to get one of those privileges with minimal rights

Ranked practical options:
1. **Any code execution in a LocalSystem/LocalService/NetworkService service** (e.g. via XtuService's WCF boundary, a service bug, or a service token obtained by impersonation) → token already has (or can enable) the privilege.
2. **XtuService confused deputy**: standard users allowed by the WCF named-pipe `AllowedUsers` ACL can call `IXtuTuning` / `IXtuMonitoring` / `IXtuServiceInfo` methods; the SYSTEM service then performs the `DeviceIoControl` calls itself. Verification needed on full Windows: pipe names/DACL, and whether `RequireAdministrativePermissionAttribute` / `HasAdministrativeRights` is evaluated against the caller. This would let a standard user invoke the raw MSR/physical-write primitives via SYSTEM.
3. **Be an administrator account** (even if non-elevated, if the split token retains admin privileges): `SeSystemEnvironmentPrivilege` is present in elevated admin tokens (usually disabled → enable with `AdjustTokenPrivileges`). For a non-elevated admin (UAC filtered token), `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)`-style token observed to keep only `SeChangeNotify` (so cannot enable SeAudit/SystemEnvironment → ERROR_NOT_ALL_ASSIGNED 1300). Verify `whoami /priv` on a real host: if SeSystemEnvironmentPrivilege appears (Disabled) in the filtered token, simply enable it and pass the gate without a UAC prompt.
4. **Kernel-mode requestor**: make some kernel component issue the IRP (RequestorMode=KernelMode → SePrivilegeCheck TRUE). E.g. a filter/forwarding driver or a kernel client primitive. (No in-box kernel client of iocbios2 is known; theoretical.)
5. Standard users cannot mint privileges for themselves: `NtCreateToken` needs SeCreateTokenPrivilege (SYSTEM only); `AdjustTokenPrivileges` cannot add privileges ("cannot add new privileges to the access token. It can only enable or disable the token's existing privileges."); admin-group membership alone does not give the rights (empirical: admin-group SID + std privileges → fail).
6. Things that do NOT bypass the gate (tested): admin-group membership; user SID = LocalSystem; user SID = LocalService; using a restricted token that has no enabled privilege; identifying/impersonating at Identification/Anonymous level; opening the device with high access; gate-free 0x89FF2004 (only returns version).

---

## 6. Dynamic token/gate matrix (WinPE 19041.1, `gate_test.exe`)

| token (all created/duplicated from the SYSTEM WinPE token where relevant) | privileges (state) | opens device RW? | 0x89FF2004 | 0x89FF2420 |
|---|---|---|---|---|
| WinPE SYSTEM (user S-1-5-18) | 31 (18 enabled) incl. SeAudit(E), SeSystemEnv(D) | yes (all access) | ok 0x06050104 | **ok ret 8** |
| duplicate of SYSTEM as SecurityImpersonation thread token | same | yes | ok | **ok** |
| CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) on SYSTEM | **1 (SeChangeNotify E)**; AdjustTokenPrivileges(SeAudit) → err 1300; (SeSystemEnv) → 1300 | yes | ok | **fail 1314** |
| CreateRestrictedToken(SidsToRestrict=Everyone) on SYSTEM | 31 (18 enabled) incl. SeAudit(E) | yes (not GENERIC_ALL/WRITE_DAC) | ok | **ok** |
| std-user: S-1-5-21-...-1001; 5 std privs | Shutdown, ChangeNotify, Undock, IncreaseWorkingSet, TimeZone (all E) | yes (not GENERIC_ALL/WRITE_DAC) | ok | **fail 1314** |
| audit_only: std SID + SeAudit(E)+SeChangeNotify(E) | 2 (2 E) | yes | ok | **ok** |
| sysenv_only: std SID + SeSystemEnvironment(E)+SeChangeNotify(E) | 2 (2 E) | yes | ok | **ok** |
| audit_disabled: std SID + SeAudit(D)+SeChangeNotify(E) | 2 (1 E) | yes | ok | **fail 1314** |
| changenotify_only: std SID + SeChangeNotify(E) | 1 | yes | ok | **fail 1314** |
| localservice_sid: user S-1-5-19 + 5 std privs | 5 E | yes | ok | **fail 1314** |
| system_sid: user S-1-5-18 + 5 std privs | 5 E | yes (GENERIC_ALL ok via SY ACE) | ok | **fail 1314** |
| admin_group: std SID + groups incl BUILTIN\Administrators, 5 std privs | 5 E | yes (GENERIC_ALL ok via BA ACE) | ok | **fail 1314** |
| audit_only @ SecurityAnonymous(0) impersonation | same token, level 0 | **no: CreateFile err 5 for all access** | – | not reachable |
| audit_only @ SecurityIdentification(1) | same token, level 1 | **no: err 5 for all access** | – | not reachable |
| audit_only @ SecurityImpersonation(2) | level 2 | yes | ok | **ok** |
| audit_only @ SecurityDelegation(3) | level 3 | yes | ok | **ok** |
| LowBox/AppContainer: NtCreateLowBoxToken from SYSTEM dup; package SID S-1-15-2-1-2-3-4-5-6-7 | 2: ChangeNotify+IncreaseWorkingSet; IL 4096; appcontainer=1 | **no: err 5 for all access** | – | not reachable |
| CreateProcessAsUser child with std-user primary token (no impersonation) | 5 std E | yes | ok | **fail 1314** |
| CreateProcessAsUser child with audit_only primary token | 2 E | yes | ok | **ok** |

Other evidence from the same run:
- `SetTokenInformation(TokenIntegrityLevel, Low 4096)` returned `ERROR_INVALID_LABEL (1299)` for the NtCreateToken tokens; their IL stayed `S-1-16-0` (Untrusted). They still opened the device RW and passed/failed the gate according to privileges. (Real Low-IL/Medium-IL tokens were not directly tested; the MAC label Low/NW cannot block IL>=Low.)
- Attempt to re-enable disabled SeAudit via AdjustTokenPrivileges on the NtCreateToken `audit_disabled` token did not change state in this run (the "FAIL err=0" print is an argument-evaluation-order artifact of the probe; the token dump still showed SeAudit(D)). Treat this specific point as unresolved by the probe; the DISABLE_MAX_PRIVILEGE case is clean: `ERROR_NOT_ALL_ASSIGNED (1300)` with a token whose privilege list has only SeChangeNotify.

---

## 7. Gate-free path & 0x89FF2004 analysis

Wire format: `DeviceIoControl(handle, 0x89FF2004, lpIn, nIn, lpOut, nOut, &ret, NULL)`.

Dispatcher (`case 0x89FF2004` in IocDispatchDeviceControl):
```
if ((ULONG)OutputBufferLength >= 4) {
    ((IOC_CPUID_REGS *)SystemBuffer)->Eax = 0x06050104;  // "6.5.1.4"
    Irp->IoStatus.Status = 0;
    Irp->IoStatus.Information = 4;
} else {
    Irp->IoStatus.Status = 0xC0000023;                    // STATUS_BUFFER_TOO_SMALL
    Irp->IoStatus.Information = 0;
}
IofCompleteRequest(Irp, 0);
```
- No gate call; no access-rights dependency beyond opening the device.
- No side effects: no `DeviceExtension` field touched (compare 0x248C which sets Unknown1B8[0]=1 / stores PA, or 0x2018 which sets the cache); no MSR/port/PCI access. Output is a constant; I/O manager copies min(Information=4, OutputBufferLength) bytes back.
- `InputBufferLength` is not validated (any value); `OutputBufferLength` is the only size gate. If `OutputBufferLength < 4` → 0xC0000023. Both branches complete the IRP; no leak.
- Use for an attacker: reliable "is iocbios2 loaded / which driver version" fingerprint and a pre-gate reachability check from any unprivileged, non-AppContainer process. Also useful as an oracle for whether a thread's impersonation/impersonation level can open the device.
- It cannot alter state, so it is not a weaponization path by itself.

Other non-dispatch hook: `IRP_MJ_INTERNAL_DEVICE_CONTROL (0x0F)` → `IocCompleteIrpSuccess` (sets Status=0 only; does NOT look at IOCTL code, lengths, or buffer). If a kernel component ever sends an internal IOCTL to the device, it gets success with no action; also not gated (no check at all). `IRP_MJ_CREATE` (0x0) → same stub, `IoStatus.Information` untouched (0 → FILE_SUPERSEDED). This is a minor cleanliness issue, not a bypass.

---

## 8. New / notable observations

1. `IocCallerHasAuditOrEnvironmentPrivilege` passes `Irp->RequestorMode` to `SeSinglePrivilegeCheck`, so the gate is completely skipped for kernel-mode requestors (`SePrivilegeCheck` returns TRUE for `AccessMode==KernelMode`). A kernel client that builds its own IRP (e.g. `IoBuildDeviceIoControlRequest`, which sets `RequestorMode=KernelMode`) needs no privilege.
2. `SePrivilegeCheck` returns FALSE when the calling thread is impersonating at `SecurityIdentification` (1) or `SecurityAnonymous` (0) level: empirical `CreateFile(\\.\iocbios2)` also returns ACCESS_DENIED for every access mask at those levels. Any service that calls the driver under identification-level impersonation fails even with a privileged token.
3. In UserMode `SeSinglePrivilegeCheck` additionally calls `SePrivilegedServiceAuditAlarm`, which compares the token user SID against LocalSystem/LocalService/NetworkService SIDs and may emit "privileged service" auditing. So gated IOCTLs have a small audit-trail side channel when auditing is enabled.
4. `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` on 19041 doesn't merely disable: the resulting token has only `SeChangeNotifyPrivilege` in TokenPrivileges; `AdjustTokenPrivileges(SeAuditPrivilege)` returns `ERROR_NOT_ALL_ASSIGNED (1300)`. (MS doc wording says "Disables all privileges ... except SeChangeNotifyPrivilege".) Important for the UAC-filtered-admin question.
5. Default device SD's SACL carries `ML;;NW;;;LW` (Low integrity) — written by the kernel's default device SD builder, not the driver. Open/Low IL behaviour follows from it.
6. The default DACL has no ACE for `ALL APPLICATION PACKAGES (S-1-15-2-1)` or AppContainer SIDs → AppContainer packages cannot open `\\.\iocbios2` (observed err=5 even at access 0; caveat: probe's lowbox token came from `NtCreateLowBoxToken` on SYSTEM dup with no capabilities).
7. Standard user cannot `WRITE_DAC` (Everyone mask lacks it) — cannot relax the DACL, but also has no need (RW is already granted).
8. `0x89FF2004` is the only non-gated code; the `0x89FF2008/2014/2480` codes named in Common.dll return 0xC0000002 (default case, no gate reached).
9. **Corroboration / chaining note (from kernel-targets):** the I/O manager fills `Irp->RequestorMode` from the calling thread's `_KTHREAD.PreviousMode` (+0x232). kernel-targets' data-only bypass (set that byte to 0 via a physical write, e.g. iocbios2 0x248C+0x201C or another primitive) therefore makes later `NtDeviceIoControlFile` IRPs arrive with `RequestorMode == KernelMode`, and this driver's `SePrivilegeCheck(..., KernelMode)` shortcut (RVA 0x5E4C10 `test r8b,r8b; je -> TRUE`) returns TRUE with no privilege. It also makes Nt* calls skip user-pointer probes. Seam is consistent with our disassembly: gate is token-independent once RequestorMode is 0.

---

## 9. Standard-user → kernel attack scenarios

### A. Standard user, XTU installed (most realistic)
1. From any standard-user context, `CreateFile("\\\\.\\iocbios2", GENERIC_READ|GENERIC_WRITE, FILE_SHARE_READ|FILE_SHARE_WRITE, ..., OPEN_EXISTING, 0, NULL)` succeeds (proven with a `S-1-5-21-...` token in WinPE).
2. `DeviceIoControl(0x89FF2004)` returns 0x06050104 (driver present). Every other IOCTL returns 0xC0000061 / Win32 1314.
3. To pass the gate:
   - **Route 1 (confused deputy):** call the XTU LocalSystem WCF service (`XTU3SERVICE`); its `DriverWrapper` already holds the device handle and both privileges (enables SeAuditPrivilege/SeSystemEnvironmentPrivilege). If the named pipe's `AllowedUsers` permit the user and the specific method does not require admin, the service issues the IOCTL — no privilege needed on the user's token. (Check `XtuCoreServer` pipe names / AllowedUsers / `HasAdministrativeRights`.)
   - **Route 2 (service token):** get any code into a LocalService/NetworkService/LocalSystem service (their tokens carry SeAuditPrivilege; LocalSystem additionally can enable SeSystemEnvironmentPrivilege). Then standard user's *own* process with one of those tokens passes the gate.
   - **Route 3 (UAC filtered admin only):** if the split admin token exposes SeSystemEnvironmentPrivilege present/disabled (to verify), `AdjustTokenPrivileges` + gate, no UAC prompt.
   - **Route 4 (kernel requestor):** any kernel component that can be made to send IRP_MJ_DEVICE_CONTROL (RequestorMode=KernelMode) lands in the gate-free branch.
4. Once one gated IOCTL succeeds, the entire iocbios2 primitive set opens up (MSR read/write, physical write 0x248C+0x201C, port I/O, etc.) — the existing exploit chain then proceeds unchanged.

### B. Standard user without XTU service (bare driver)
Only open + 0x2004 (version) is directly reachable. To go further without admin: needs a token with SeAuditPrivilege or SeSystemEnvironmentPrivilege, or a kernel-mode requestor. On a default workstation, ordinary users have neither privilege (5 privileges only), so the driver is essentially a version oracle; its dangerous IOCTLs are reserved to service-account/SYSTEM tokens and administrators (who can enable `SeSystemEnvironmentPrivilege`).

### C. Administrator (elevated, or Administrator with UAC off)
Enable `SeSystemEnvironmentPrivilege` via `AdjustTokenPrivileges` (present, disabled in typical elevated admin token; no special right required) → gate passes. Modern default `Administrator` (RID 500) with UAC disabled runs with full token; another route to the driver.

### D. Account in LocalService/NetworkService context (service code)
Token has SeAuditPrivilege enabled by default policy → gate passes directly.

### E. AppContainer (UWP/Store) / Low IL
AppContainer cannot even open the device (DACL lacks ALL APPLICATION PACKAGES); a *normal* Low-integrity process can open RW, but still needs the privilege to pass the gate. (If an AppContainer were allowed to open, the SeSinglePrivilegeCheck would still fail unless its token somehow had the privilege — AppContainer tokens are reduced; not tested.)

---

## 10. Proven vs reasoned

**Dynamically proven (QEMU WinPE 19041.1, real ntoskrnl + real iocbios2.sys):**
- Device SDDL, owner/group, 4 ACEs, SACL label; exact access matrix for many tokens; DACL admits standard-user RW open; WRITE_DAC/GENERIC_ALL denied to non-admin tokens.
- Gate outcomes for 15 token configurations (SeAudit-only passes, SeSystemEnv-only passes, std-user fails 1314, disabled SeAudit fails, SID-only (S-1-5-18/19)+std privileges fail, admin-group only fails).
- CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) token has only SeChangeNotify and cannot re-enable SeAudit/SeSystemEnv (err 1300).
- Restricted-SID token with enabled SeAudit still passes gate.
- Impersonation level: Anonymous/Identification → CreateFile denied (all access); Impersonation/Delegation → pass if privilege enabled.
- Primary-token `CreateProcessAsUser` children reproduce the same results without any thread impersonation.
- AppContainer lowbox token from SYSTEM gets ACCESS_DENIED on open.
- 0x89FF2004 returns 0x06050104 (Information=4) from an unprivileged std user token; 0x89FF2420 returns Win32 1314 from std user token.
- WinPE SYSTEM token privileges list (SeAuditPrivilege enabled, SeSystemEnvironmentPrivilege disabled) and 31 privileges.

**Statically proven (disassembly / source):**
- Driver: gate helper uses LUID 0x15/0x16 and `Irp->RequestorMode`; every code except 0x2004 calls it; default 0xC0000002; size-check 0xC0000023; DO_BUFFERED_IO|FILE_DEVICE_SECURE_OPEN; MajorFunction table; INFs contain no SDDL.
- ntoskrnl 19041.1: `SePrivilegeCheck` KernelMode shortcut; ClientToken/PrimaryToken selection; ImpersonationLevel<2 → FALSE; Enabled&Present bit test; `SePrivilegedServiceAuditAlarm` call only in UserMode; symbols via PDB.
- 0x89FF2004 exact code path.

**Reasoned / hypothesis (needs real Windows to confirm):**
- Which exact services (and per-build account) produce LocalService/NetworkService tokens with SeAuditPrivilege; the default-rights claim is from MS Learn.
- UAC split-token contents (whether a non-elevated admin token carries SeSystemEnvironmentPrivilege present-disabled). Check `whoami /priv` in a non-elevated admin cmd + AdjustTokenPrivileges experiment.
- Whether `XtuService` WCF methods are usable by std users without admin (pipe ACL/AllowedUsers; caller vs self admin check).
- Whether the real AppContainer token (created by CreateAppContainerToken with capabilities) behaves exactly like our lowbox token; most likely still denied because no ALL APPLICATION PACKAGES ACE.
- Any in-box kernel client that sends RequestorMode=KernelMode IRPs to iocbios2 (none known).
- Exact token DACL rules for opening another process's token (for "steal LocalService token via OpenProcessToken" ideas) — not tested.

---

## 11. Reproduction

Committed artifacts and the exact steps:

1. `gate_test.c` compiled with:
   `x86_64-w64-mingw32-gcc -O2 -static -o gate_test.exe gate_test.c -ladvapi32`
2. WIM update (copy of `boot/winpe_x64_havoc.wim`):
   ```
   printf 'add gate_test.exe /ioc/gate_test.exe\nadd iocbios2.sys /ioc/iocbios2.sys\nadd startnet_gate.cmd /Windows/System32/startnet.cmd\n' | wimlib-imagex update boot_work.wim 1
   ```
   `startnet_gate.cmd`:
   ```
   @echo off
   wpeinit
   for %%d in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do if exist %%d:\IOCDATA.TAG (
     copy /Y X:\ioc\iocbios2.sys X:\Windows\System32\drivers\iocbios2.sys > %%d:\GATE.TXT 2>&1
     X:\ioc\gate_test.exe >> %%d:\GATE.TXT 2>&1
   )
   wpeutil shutdown
   ```
3. ISO rebuild (tree extracted from the original ISO):
   `xorrisofs -iso-level 3 -J -joliet-long -d -N -V CD_ROM -b bios_boot.img -no-emul-boot -boot-load-size 8 -eltorito-alt-boot -e efi_boot.img -no-emul-boot -o gate.iso iso_tree`
4. QEMU:
   `qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -cpu max -machine pc -drive file=data.raw,format=raw,if=ide,index=0 -cdrom gate.iso -boot d -display none -monitor none -no-reboot -net none`
   Boot+run ~164 s vs ~302 s on a loaded host; WINPE reads `GATE.TXT` back from the FAT16 raw (the hdiutil attach failed for this raw layout; parse FAT16 directly: volume base 512, bps=512, spc=4, reserved=1, 2 FATs x 64 sectors, 512 root entries, data at sector 161).
5. Static: decompiled C `target/iocbios2.c` (RVA 0x73DC gate), `ntoskrnl_10.0.19041.1_x64.exe` + `ntkrnlmp_19041.1.pdb`; disassemble with `llvm-objdump -d --start-address=0x1405e4b30 ... --stop-address=0x1405e4d44`.

Probe output: see `gate_result_run1.txt` (first run; NtCreateToken had a PrimaryGroup-lifetime bug so only some custom tokens were created) and `gate_result_run2.txt` (fixed; final results).

---

## 12. Risks, assumptions, Windows-version specifics, mitigations

- All dynamic results are from **Win10 19041.1 WinPE** (same ntoskrnl version as `reference/ntoskrnl_10.0.19041.1_x64.exe`). `IoCreateDevice`'s default device SD is produced by ntoskrnl (`IopCreateDefaultDeviceSecurityDescriptor` / `IopCreateSecurityDescriptorPerType`), so the exact SDDL may differ on older builds; the broad shape ("Everyone RW, SYSTEM/Admins full, Restricted read, Low/NW label") is the Windows 10 default. Verify on the target build (the probe `gate_test.exe` prints it directly in one run).
- The dynamic probe runs as SYSTEM in WinPE and creates tokens with `NtCreateToken`; these tokens have IL S-1-16-0 (not Medium) and custom group lists; real standard-user tokens also have logon SID, Medium IL, and a different token default DACL (does not affect device DACL). Access decisions depend only on the device DACL and the token's SIDs/privileges as shown.
- `SetTokenInformation(TokenIntegrityLevel)` failed with ERROR_INVALID_LABEL in the probe; actual Low-IL tokens (S-1-16-4096) were not tested; from the label (Low/NW) Low-IL should be allowed.
- UAC filtered-token privilege content is the largest unresolved unknown; see §5.
- The XtuService confused-deputy route is from sibling static analysis (`weaponization/driver-extension-surface/findings.md`); not dynamically exercised here.
- Mitigations: create the device with `IoCreateDeviceSecure` and a restrictive SDDL (e.g. SYSTEM/Administrators, or require the real privilege), or demand `SeAuditPrivilege` only for trusted service SIDs; tighten the Everyone ACE; note that even with current SD the driver is not admin-only and the gate is widely satisfiable by service-account tokens. The driver is HVCI clean and not in the Microsoft Vulnerable Driver Blocklist (sibling `byovd-persistence` report), so blocklist/ HVCI don't currently remove it.

---

## 13. Key constants quick-reference

```
Device: \Device\iocbios2   Symlink: \DosDevices\iocbios2   User path: \\.\iocbios2
DeviceType 0x2A, DeviceCharacteristics 0x100 (FILE_DEVICE_SECURE_OPEN), Flags |= 0x4 (DO_BUFFERED_IO)
DeviceExtensionSize 0x1C0; PoolType 0x200 (NonPagedPoolNx) on >= Win8
Driver RVAs: DriverEntry 0x8210; IocInitializeDriver 0x8000; IoCreateDevice call 0x80AD;
             IocDispatchDeviceControl 0x1570; IocCallerHasAuditOrEnvironmentPrivilege 0x73DC
Gate LUIDs: 0x15 SeAuditPrivilege, 0x16 SeSystemEnvironmentPrivilege
Gate failure status: 0xC0000061 (Win32 1314 ERROR_PRIVILEGE_NOT_HELD); bad size 0xC0000023; unknown IOCTL 0xC0000002
Gate-free IOCTL: 0x89FF2004 (func 0x801, access 0, method 0) -> 0x06050104
Gated IOCTLs: 0x89FF2018/201C/2420/2424/2428/242C/2430/2434/2440/2444/2448/244C/2450/2454/2458/245C/2460/2464/2484/2488/248C
Observed device SDDL: O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)S:AI(ML;;NW;;;LW)
ntoskrnl 19041.1 RVAs: SeSinglePrivilegeCheck 0x5e4b30; SePrivilegeCheck 0x5e4c10;
                       SePrivilegedServiceAuditAlarm 0x5e4c58; SepFilterPrivilegeAudits 0x664230;
                       SepAdtPrivilegedServiceAuditAlarm 0x6881e0; internal mask checker 0x28b85c
```
