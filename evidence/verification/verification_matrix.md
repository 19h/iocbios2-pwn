# iocbios2.sys Documentation Verification Matrix

**Verifier:** independent verification agent (`weaponization/verifier/`)  
**Audited documents:** `docs/iocbios2_exploitation_report.md` and `README.md`  
**Binary/source audited:** `target/iocbios2.sys` (SHA-256 `76a30204...e666`), `target/iocbios2.c`, `src/*`, `evidence/*`  
**Result artifacts:** `emu_results.json` (25/25 PASS dynamic tests), `static_results.json` (12 checks)  
**Dynamic method:** a Unicorn x64 harness (`harness.py` + `verify_emu.py`) that executes the real `IocDispatchDeviceControl` from `target/iocbios2.sys` with mocked kernel/HAL imports and a METHOD_BUFFERED system buffer; static checks use `static_audit.py`. The harness is derived from the packaged `src/ioc_emu.py` (path fixed) and extended with privilege-grant denial, OUT-instruction capture, HAL failure injection, and additional boundary tests.

## Verdict legend

| Verdict | Meaning |
|---|---|
| **CONFIRMED** | Reproduced from the current binary/source and evidence. |
| **CONFIRMED (CAVEAT)** | Reproduced, but a material limitation or qualifier is missing or imprecise in the documents. |
| **PARTIAL** | Part of the claim is right; part is inaccurate/overstated. |
| **INACCURATE / OVERSTATED** | The claim does not match the binary/source as written. |
| **UNVERIFIED** | Only evidence/third-party data; not re-run here. |
| **NEW / UNLISTED** | Real behavior/bug absent from the audited documents. |

---

## 1. Headline audit conclusions

1. **The core technical findings reproduce.** All 22 IOCTL codes, the weak privilege gate, the broken exception filters, the `0x2018` 6-byte over-read, `0x2460` overflow mechanism, `0x248C`+`0x201C` physical write, `0x2464` second-allocation leak, `0x2420` faulting-RDMSR stack copy, Unknown1B8 race, PCI paths, and the `0x2444` allow-list bypass all match the current binary and source.
2. **The report has several overstatements about the MSR writes.** `0x2424` and `0x2440` both still enforce the 46-entry `IocMsrIndexIsAllowed` allow-list. They skip only the `IocOcMailboxRequestIsAllowed` check (which only matters for MSR `0x150`). The report's table entry for `0x2440` ("Missing filter; writes non-allow-listed MSRs to all CPUs") is wrong on both counts: allow-list is enforced and the CPU set is the input `ProcessorMask` at `+4` (usually all CPUs only if the caller chooses that).
3. **The report misdescribes the `0x2460` overflow mechanism.** It is not an input-request memcpy and the driver does not allocate the SystemBuffer. The input is `{u32 HPET_selector, u32 size}` with selector restricted to 12 fixed HPET MMIO addresses; the driver does `MmMapIoSpace(selector, size, MmCached)` and copies `size` bytes of HPET/MMIO data into the I/O-manager-allocated SystemBuffer (which may be only 8 bytes).
4. **Version wording is imprecise.** The StringTable says 6.5.4.1, while the numeric `VS_FIXEDFILEINFO` FileVersion is 6.5.1.4 and IOCTL `0x89FF2004` returns `0x06050104` = 06.05.01.04 = **6.5.1.4**. Saying `0x06050104` "matches driver version 6.5.4.1" is not a byte/word match.
5. **`0x242C` is not a "last cached physical address" echo.** It returns DeviceExtension+0x188/+0x18C, populated during `0x2018`/`0x201C` from `MmGetPhysicalAddress()` of the transfer buffer. After only `0x248C` it returns zero.
6. **The real 19041 SystemBuffer tail-zero behavior weakens the "uninitialized pool leak" story.** ntoskrnl 19041 zero-fills the METHOD_BUFFERED SystemBuffer tail when `OutputBufferLength > InputBufferLength` (checked at nt RVA 0x5e113a, gated by global 0xcf47d8 == 0). The emulator's `0xCC` prefill shows the driver leaves bytes uninitialized, but on this build the I/O manager normally feeds zeros, not recycled pool bytes, for the `0x2448`/`0x2484`/`0x2488`/`0x245C` test shapes. The report's "allocator happened to zero the tail" explanation is not the nt behavior.
7. **New/confirmed bugs not in the report:** `0x2454` only actually writes for selectors `{3,4,5,9,10,11}`; `{0,1,2,6,7,8}` return `0xC0000022` without a write. `0x2454` has the same second-allocation leak as `0x2464`. `0x2440` RMW on a faulting RDMSR writes an uninitialized stack qword. `0x244C`/`0x2450`/`0x2454`/`0x2458` ignore HAL PCI failures. `0x2018` cached mode is write-then-readback and overflows the 0xC00 mapping for `size>0xC00`. `0x2018`/`0x201C` also emit an 8-bit-port OUT side effect. `0x2484` leaks the other allocation if either of its two allocations fails; `0x2488` masks alloc failure as success. `0x245C`/`0x248C` have no output-length check (Information 8/4).

---

## 2. Identity, build, and environment

| ID | Claim (source) | Verdict | Evidence / correction |
|---|---|---|---|
| I1 | Target is `iocbios2.sys`, SHA-256 `76a30204...e666` (report §1, README) | **CONFIRMED** | `static_audit.py` S01: 38,688 bytes, SHA-256 exact; PE x64, ImageBase `0x140000000`. |
| I2 | Driver version 6.5.4.1; `0x2004` returns `0x06050104`, "matching driver version 6.5.4.1" (report §0/§5.1, README) | **PARTIAL** | StringTable FileVersion/ProductVersion = 6.5.4.1; PE `VS_FIXEDFILEINFO` numeric FileVersion = **6.5.1.4**; IOCTL returns `0x06050104` = 06.05.01.04 = 6.5.1.4. Both A and B variants share this numeric/string split. |
| I3 | Device `\\.\iocbios2` (report §0/§1, README) | **CONFIRMED** | UTF-16 strings `\Device\iocbios2` and `\DosDevices\iocbios2` in image (S03). Driver installs a service itself if missing (safe log line). |
| I4 | 22 IOCTL codes in report §4.2 table / README catalogue | **CONFIRMED** | S04: exactly the 22 `0x89FFxxxx` immediate codes appear in `.text`; all METHOD_BUFFERED, FILE_ANY_ACCESS, device type 0x89FF. Emulator T01: all 22 reject 0/0 with `0xC0000023`; unknown 0x89FF2000 -> `0xC0000002`. |
| I5 | Common.dll enum has 25 codes, 22 handled; `0x89FF2008/0x2014/0x2480` return `0xC0000002` (peer driver-extension-surface) | **CONFIRMED (spot-check)** | Read `Common.dll` metadata in peer copy: 25 enum constants map to codes `0x89FF2004..0x89FF248C`; 0x808/0x2008, 0x805/0x2014, 0x820/0x2480 are outside the driver switch; emulator default returns `0xC0000002`. |
| I6 | WinPE/QEMU environment, ISO/WIM reproducibility | **PARTIAL / UNVERIFIED** | WIM extracted files match `bin/ioc_poc.exe`, `bin/physhelper_signed.sys`, `bin/loaddrv.exe`, `target/iocbios2.sys` by SHA-256 (S10). Full QEMU boot/ISO rebuild and screenshot visual inspection were not re-run here; logs and BSOD text stop code are present. |
| I7 | Reference `nt!SeSinglePrivilegeCheck` RVA `0x5e4b30`, 32-byte signature (report §2.1, README) | **CONFIRMED** | S09: export RVA exact and bytes equal `488bc448895808574883ec400f57c0488bd9488d48d8408afa0f1140d80f1140`. |
| I8 | Patch bytes `48 8b c4 -> b0 01 c3` (`mov al,1; ret`) (report §6.2-6.3) | **CONFIRMED (log)** | Havoc log has original bytes, patched bytes, child patch, both restorations; source matches. Semantics valid for a BOOLEAN check. |

---

## 3. Exact IOCTL wire-format and behavior matrix

Notation: `InLen` = IO_STACK `InputBufferLength` (dispatcher `Options`); `OutLen` = `OutputBufferLength` (dispatcher `Length`); all codes are METHOD_BUFFERED; `Info` = `IoStatus.Information`. Gate = `SeSinglePrivilegeCheck(LUID 0x15) || (LUID 0x16)` unless noted. "Gate-free" only 0x2004 (T03).

| Code (name from Common.dll) | Min In / Out (dispatcher) | Input layout | Output / Info / status | Verified quirks / caveats |
|---|---|---|---|---|
| `0x89FF2004` GET_VERSION | In 0 / Out ≥4 | none | dword `0x06050104`; Info=4; status=0 | **Gate-free**. Out<4 -> `0xC0000023`. Version numeric is 6.5.1.4. |
| `0x89FF2018` READ_BIOS_SETTINGS | In ≥7; Out ≥dword0 (`size`) | `+0 u32 size`, `+4 u8 port_lo`, `+5 u8 port_hi`, `+6 payload[size]` | copies `size` bytes; Info=`size`; status=0 | Non-cached: alloc contiguous `size`, copy payload in; cached (after 0x248C): map cached32 `0xC00` `MmNonCached`, copy payload **into mapping**, then copy mapping to output = **write-then-readback** (destructive on RAM; pure-looking on ROM/MMIO); 6-byte OOB read when In=7 and Out=size; cached mapping overflows if size>0xC00; emits OUT to 8-bit port `in[4]`, value `in[5]`; size=0 gives Info=0/no copy (T23). |
| `0x89FF201C` WRITE_BIOS_SETTINGS | In ≥dword0+7 (and ≥7); Out ≥4 | `+0 u32 size`, `+4 u8 port_lo`, `+5 u8 value`, `+6 data[size]` | out dword0 = internal NTSTATUS (0 or `0xC0000017`); Info=4; IRP status=0 | Cached path maps cached32 `0xC00` `MmNonCached`, copies `size` bytes, then DPC OUT (port `in[4]`, value `in[5]`). `size>0xC00` writes past mapping (T10). Alloc failure still IRP success/Info=4; internal status `0xC0000017`. PA is zero-extended 32-bit (<4GB). |
| `0x89FF2420` READ_MSR_SETTINGS | In ≥12; Out ≥8 | `+0 u32 msr`, remaining 8 bytes copied but unused | 8-byte MSR value; Info=8; status=0 | Allow-list required (else `0xC0000022`/Info=0). Faulting allowed RDMSR: `IocReadMsrToBuffer` copies uninitialized stack local, still status 0/Info 8 (T16); verifier + peer exception-filter-bugs show that local aliases the dispatcher's first home/shadow slot overwritten by the gate helper, yielding the **constant 0x15**, not arbitrary stack (T16 stack-fill 0xCC/0xAA/0x55 all produced `1500000000000000`). |
| `0x89FF2424` READ_MODIFY_WRITE_MSR_SETTINGS | In ≥20; Out ≥4 | `+0 u32 msr`, `+4 u64 AndMask`, `+0xC u64 OrMask` | out dword0 internal status (0 or `0xC0000001`); Info=4; IRP status=0 | **Allow-list enforced**; skips OC-mailbox filter. `new = OrMask | (old & ~AndMask)`; AndMask=~0 direct write. Faulting RDMSR uses initialized 0 -> writes OrMask (T19). Calling CPU only. |
| `0x89FF2428` READ_CPUID_SETTINGS | In ≥20; Out ≥16 | `+0x10 u32 leaf` (other 16 bytes ignored) | 16-byte CPUID regs; Info=16; status=0 | Gate + length; CPUID leaf query. |
| `0x89FF242C` GET_LAST_BIOS_ERROR | In any / Out ≥8 | none | dword EAX, dword EBX; Info=8; status=0 | Returns DeviceExtension+0x188/+0x18C (low32 `MmGetPhysicalAddress` of last 0x2018/0x201C transfer buffer, plus echo/0); **not** Extension+0x1BC cached address; after 0x248C alone returns zeros (T17). |
| `0x89FF2430` WRITE_MSR_SETTINGS | In ≥12; Out ≥4 | `+0 u32 msr`, `+4 u64 value` | out dword0 = internal status; Info=4; IRP status=0 | Allow-list + OC-mailbox check only for `msr==0x150` (checks bytes 4/5/6 of command qword); rejected -> `0xC0000022`/Info=0 (Win32 err 5). Direct WRMSR. |
| `0x89FF2434` READ_CPUIDEX_SETTINGS | In ≥24; Out ≥16 | `+0x10 u32 leaf`, `+0x14 u32 subleaf` | 16-byte CPUID regs; Info=16; status=0 | Disassembly confirms `mov ecx, [Leaf+4]` so subleaf is used. |
| `0x89FF2440` WRITE_CORE_MSR | In ≥28; Out ≥4 | `+0 u32 msr`, `+4 u64 ProcessorMask`, `+0xC u64 AndMask`, `+0x14 u64 OrMask` | out dword0 internal status **always 0**; Info=4; IRP status=0 | **Allow-list enforced**; skips OC filter; per-CPU selected by mask & active; AndMask=~0 direct, else RMW. Faulting RDMSR in RMW writes uninitialized stack qword (T19); WRMSR faults swallowed (peer + source). |
| `0x89FF2444` READ_CORE_MULTI_MSR | In ≥24; Out ≥0x818 | `+0 u64 ProcessorMask`, `+8 u32 msr[4]` (0 = skip) | `+0 InterruptTimeMs`, `+8 Tsc`, `+0x10 CompletedMask`, values at `+0x18 + 8*(cpu_bit + 64*slot)`; Info=0x818; status=0 | Allow-list loop verdict is overwritten: disallowed indices are still read and status=0/Info=0x818 (T06). Max 4 MSRs per call; per-CPU DPC. |
| `0x89FF2448` READ_CORE_CPUID | In ≥16; Out ≥0x408 | `+0 u64 ProcessorMask`, `+8 u32 leaf` | `+0 u64 CompletedMask`, `+8` `IOC_CPUID_REGS[64]`; Info=0x408; status=0 | Unwritten Processor[] entries stay uninitialized by driver (tail 1016 bytes for mask=0 from off 16; 1008 for one CPU; 992 for two); 19041 I/O-manager zero-fill caveat applies (T07). |
| `0x89FF244C` READ_PCI | In ≥4; Out ≥8 | `+0 u32 selector` | 8-byte PCI cfg; Info=8; status=0 for sel 0..4, sel>4 -> `0xC0000022`/Info=0 | sel0 = bus0/dev0/fn0/off0x48; sel1..4 = bus = byte1(MSR 0x300), dev 0x0A/0x1E, off 0xD8/0xE8. IocReadPciConfig8 ignores HalGetBusData return; failure -> status 0/Info 8 with input echo + 4 stale bytes (T15). |
| `0x89FF2450` READ_MCHBAR | In ≥8; Out ≥dword+4 length | `+0 u32 selector`, `+4 u32 length` | `length` bytes; Info=length on success; status=0; sel>11 -> `0xC0000022`/Info=0 | Base = (qword at PCI 0:0.0 off 0x48) & `0x7FFFFF8000`; selector offsets `{0:5948,1:5E04,2:5918,3:5990,4:59A4,5:59A0,6:5998,7:59C2,8:5E08,9:5994,10:5DA4,11:5DA0}`; MmMapIoSpace(base+off,length,MmCached) + memcpy. HalGet failure undetected -> input qword becomes base (T14). Not arbitrary PA without changing 0:0.0 0x48. |
| `0x89FF2454` WRITE_MCHBAR | In ≥max(length-1,0)+9; Out ≥4 | `+0 u32 selector`, `+4 u32 length`, `+8 data[length]` | out dword0 internal status; Info=4 on success, 0 on error; IRP status=0 or `0xC0000022` | **NEW selector bug:** only selectors `{3,4,5,9,10,11}` call IocWritePhysicalRange and succeed; `{0,1,2,6,7,8}` return `0xC0000022`/Info=0 with no write (T13, disasm 0x140001db1). Second-alloc failure -> status `0xE`/Info=0, first paged block leaked. Same base/offset table as 0x2450; HalGet failure fallback base. |
| `0x89FF2458` WRITE_PCI | In ≥12; Out ≥4 | `+0 u32 selector`, `+4 u64 data` | out dword0 internal status; Info=4; IRP status=0 | sel1..4: bus = byte1(MSR 0x300), dev 0x0A/0x1E, off 0xD8/0xE8; sel0 -> `0xC0000022`/Info=0 (dead selector); sel>4 same error. HalSetBusData return ignored; failure still status 0/Info 4 (T15). |
| `0x89FF245C` MAILBOX_MSR_READ_WRITE | In ≥7; **no OutLen lower bound** | reads `u16` at `+4`; if low byte == 0x11 calls ExNotifyCallback(Extension+0x1A8, 1, NULL) | driver writes no output; Info=8; status=0 | Output is shared SystemBuffer echo of input + 1 stale byte (In7/Out8). No OutLen check; with 19041 zero-fill byte7 is 0. Peer nt analysis says I/O manager copies full Info=8 even if OutLen<8; peer wow64-x86 live Unicorn observed InLen7/OutLen1 overwrite 8 guard bytes, and OutLen>7 zero-filled on 19041. |
| `0x89FF2460` READ_HPET | In ≥8; Out ≥8 (no Out≥size check) | `+0 u32 HPET_selector` (12 exact addr), `+4 u32 size` | `size` bytes; Info=size; status=0; bad selector -> `0xC0000022`/Info=0 | Reads physical via `MmMapIoSpace(selector,size,MmCached)` + memcpy into SystemBuffer; **overflow when size>OutLen** (T11). Not an input memcpy; selector list in S06. |
| `0x89FF2464` WRITE_HPET | In ≥max(length-1,0)+9; Out ≥4 | `+0 u32 selector` (4 exact addr), `+4 u32 length`, `+8 data[length]` | out dword0 internal status; Info=length; status=0 | Allocs tag `'IMRW'` (max(len-1,0)+9) and `'MMRW'` (len+13 for len>1); selectors `0xFED00010/1010/2010/3010`; MmMapIoSpace(...,len,MmCached)+memcpy; second-alloc failure -> `0xE`/Info=0 first pool block leaked; first-alloc failure -> `0xE`; Info=length even if OutLen<length (T12/T24). |
| `0x89FF2484` READ_LENOVO_SETTINGS | In ≥23; Out ≥8 | `+4 u16 port`, `+6 dword command` (low byte OUT value), `+0xA u8 echo`, `+0xF dword`, `+0x13 dword` | out 8 bytes `{command_dword, 0}`; Info=**OutLen** on success; status=0 | No IN instruction: performs one OUT (port from +4:6, value low byte of +6 dword) via BSP DPC, returns echo. Info=OutLen -> 4073-byte tail for In23/Out0x1000 (0xCC emulator; zero on 19041 I/O manager). Alloc failure leaks other allocation (`0xC0000017`/Info0) (T24). |
| `0x89FF2488` WRITE_LENOVO_SETTINGS | In ≥23; Out ≥4 | same as 0x2484 | out dword0 = internal status/command echo; Info=**OutLen** on success; status=0 | Same single OUT; dispatcher always sets IRP status=0 and Info=OutLen, even if the 0x78-byte pool allocation fails (T24). Tail 4073 for In23/Out0x1000. |
| `0x89FF248C` WRITE_MSI_PHYSICAL_ADDRESS | In ≥4; **no OutLen lower bound** | `+0 u32 cached_pa` | Info=4; status=0 | Sets Extension+0x1B8=1, stores zero-extended 32-bit PA at +0x1BC. No OutLen check (Info=4 with OutLen=0..3). Flag is sticky device-wide; 32-bit PA <4GB only (T21). |

---

## 4. Claim-by-claim audit of report/README

### 4.1 Privilege gate and version

| Claim | Verdict | Audit note |
|---|---|---|
| Sensitive IOCTLs gated by `SeAuditPrivilege` OR `SeSystemEnvironmentPrivilege` using `SeSinglePrivilegeCheck` (report §4.1, README) | **CONFIRMED** | `IocCallerHasAuditOrEnvironmentPrivilege` at `0x1400073DC`; LUID 0x15 then 0x16; emulator T03: all 21 non-2004 codes deny with `0xC0000061` (Win32 err 1314) and call `(0x15, RequestorMode)` then `(0x16, RequestorMode)`; 0x2004 gate-free. |
| "only 0x89FF2004 works without either privilege" (report §5.1) | **CONFIRMED** | Same T03; 0x2004 succeeds with priv denied and makes zero `SeSinglePrivilegeCheck` calls. |
| `SeAuditPrivilege` commonly held by service accounts, not full admins (report §0/§8.3) | **UNVERIFIED / CONTEXT** | Plausibly true; peer unprivileged-gate notes LocalService/NetworkService default holders, standard users have no SeAudit. Report does not claim standard users. |
| `0x2004` returns `0x06050104`, matching driver version 6.5.4.1 (report §5.1, README) | **PARTIAL** | Value is confirmed; "matching 6.5.4.1" is numeric/byte-order imprecise (numeric PE FileVersion and IOCTL = 6.5.1.4; StringTable = 6.5.4.1). |
| Gate test log: both disabled read MSR err=1314; SeAudit-only/SysEnv-only succeed (report §5.1) | **CONFIRMED (evidence)** | Exact lines present in `iocresult_safe.txt` (S12); emulator deny status maps to 1314. |

### 4.2 MSR paths

| Claim | Verdict | Audit note |
|---|---|---|
| `0x2444` reads caller-supplied MSR index without enforcing allow-list; leaks LSTAR/STAR; real proof values (report §5.2) | **CONFIRMED (CAVEAT)** | Dispatcher does run an allow-list loop, but it overwrites status/Info and always calls IocCollectTimedProcessorSample; any of up to 4 indices read (0 skipped), status 0/Info 0x818. Input 24B; output layout as table; ProcessorMask selects CPUs. Real log values present (S12); QEMU returns host/TCG values. |
| `0x2424` "Missing OC-mailbox filter; arbitrary MSR writes" (report §4.2) | **PARTIAL / OVERSTATED** | Allow-list enforced (46 entries; test all 46 accepted, disallowed rejected). Only OC-mailbox check (`0x150` command shape) is skipped. "Arbitrary MSR writes" is only within the 46-entry list. |
| `0x2440` "Missing filter; writes non-allow-listed MSRs to all CPUs" (report §4.2); "do not enforce OC-mailbox/allow-list check" (report §5.8) | **INACCURATE** | Allow-list enforced (T05b: 0xDEADBEEF rejected `0xC0000022`, no writes). OC filter skipped (`0x150` accepted). CPU set = input `ProcessorMask & KeQueryActiveProcessors()`; "all CPUs" only when caller passes all-ones. |
| `0x2424`/`0x2440` bypass 0x150 OC-mailbox filter accepted by 0x2430; MSR 0x150 test accepted while 0x2430 rejects; real MSR 0x1A0 write/readback; broadcast to CPU0/CPU1 (report §5.8) | **CONFIRMED (CAVEAT)** | T05b + safe log lines. Caveat: QEMU TCG treats 0x150 as unmodeled (writes accepted/no-op, reads 0), so only acceptance is proven on 0x150; 0x1A0 shows storage/readback. |
| Direct write requires clear mask = `0xFFFFFFFFFFFFFFFF`; mask 0 ORs old bits (report §4.4, README) | **CONFIRMED** | `IocUpdateMsrBits`: `new = OrMask | (old & ~AndMask)`; `IocApplyMsrUpdateDpc`: AndMask==~0 direct value else RMW. |
| `0x2420` faulting allowed RDMSR returns success + uninitialized stack bytes (report §5.10) | **PARTIAL / CAVEAT** | T16 forced fault on allowed 0x606: status 0/Info 8, IocReadMsr returned `0xC0000001`; Src local is uninitialized. But stack fills 0xCC/0xAA/0x55 all yield the same `1500000000000000`: it leaks the constant 0x15 (dispatcher shadow slot overwritten by the LUID 0x15 gate helper, per peer exception-filter-bugs), not arbitrary/stale stack data. Real safe log only shows zeros for allowed scan (no proof an allowed index faulted). |
| `0x2440` RMW faulting RDMSR writes uninitialized stack qword (peer emulator-fuzzer/msr-weaponize) | **CONFIRMED (NEW)** | T19: stack prefill 0xCC -> IocWriteMsr got `0xcccccccccccccccc` instead of OrMask; 0x2424 initializes read local to 0 and writes OrMask. Missing from report. |
| `0x2440` silently swallows WRMSR faults; `0x2424` internal status in output but IRP success | **CONFIRMED (NEW/CAVEAT)** | `IocApplyMsrUpdateDpc` ignores IocWriteMsr return; `IocBroadcastMsrUpdate` sets *Status=0; dispatcher `0x2424` writes internal status into output but sets IoStatus.Status=0/Info=4. Missing from report. |

### 4.3 Exception filters

| Claim | Verdict | Audit note |
|---|---|---|
| Three filters at `0x140003482/349F/34BC` compare `ExceptionCode` to `1` instead of `0xC0000005` (report §5.3) | **CONFIRMED** | S07 bytes `83 f9 01 0f 94 c0`; emulator filter test matches evidence. |
| Impact: access-violation faults in these paths are not handled by intended `__except`; may bugcheck (report §5.3) | **CONFIRMED (CAVEAT)** | Filters protect 8 SEH blocks: IocReadMappedPhysical, IocWriteMappedPhysical, IocPortCommandReadDpc, IocPortCommandWriteDpc, IocReadPciConfig8, IocWritePciConfig8, IocWritePortForPhysicalReadDpc, IocWritePortForPhysicalWriteDpc. `IocReadMsr`/`IocWriteMsr` use constant `__except(1)` and are not affected by these three filters. |

### 4.4 Uninitialized output tails (`0x2448`, `0x2484`, `0x2488`, `0x245C`)

| Claim | Verdict | Audit note |
|---|---|---|
| Driver reports larger Info than initialized; emulator 0xCC prefill shows tail bytes untouched (`0x2448` 1016 / `0x2484` 4073 / `0x2488` 4073 / `0x245C` 1) (report §5.4) | **CONFIRMED (CAVEAT)** | T07 reproduces all counts with driver-level prefill. Caveat: 19041 ntoskrnl zero-fills SystemBuffer tail when OutLen>InLen (nt RVA 0x5e113a; peer ioctl-cartographer; our PE byte check shows the conditional memset path gated by DWORD 0xcf47d8 == 0). On 19041 these calls return zeros, not stale pool data; "allocator happened to zero the tail" is inaccurate. |
| `0x2448` "leaks 1016-byte uninitialized tail" (report §4.2/§5.4) | **CONFIRMED WITH NUANCE** | 1016 is mask=0 case with InLen=16; mask=1 writes CPU0 CPUID and tail=1008; two CPUs tail=992. Driver writes CompletedMask always and CPUID per selected active CPU; unwritten Processor entries uninitialized. |
| `0x2484`/`0x2488` report Info=0x1000 and 4073-byte tail (report §5.4) | **CONFIRMED (CAVEAT)** | Info=OutLen on success; 8 bytes (0x2484) / status (0x2488) written; bytes 8..22 are input echo; 23..0xFFF untouched by driver, zero-filled by 19041 I/O manager. |
| `0x245C` 1-byte uninitialized tail (report §5.4) | **CONFIRMED (CAVEAT)** | Driver writes no output; output is input 7 bytes + byte 7 of shared SystemBuffer. With 19041 zero-fill byte7=0 (safe log). Peer notes Info=8 with no OutLen check could copy 8 bytes into a shorter user buffer if nt copies full Info. |
| "In real WinPE runs, allocator happened to zero the tail" (report §5.4) | **INACCURATE EXPLANATION** | ntoskrnl explicitly zero-fills buffered tail for OutLen>InLen on 19041.1; this matches real safe-log zeros. |

### 4.5 `0x2018` / `0x201C` / physical memory

| Claim | Verdict | Audit note |
|---|---|---|
| `0x2018` accepts InLen 7/OutLen 0x20, reads `size=0x20` from `Request+6` -> 6-byte SystemBuffer over-read; real log sample `d8 ff ff ff 76 6b` (report §5.5) | **CONFIRMED (CAVEAT)** | T08 output 0x5A + 25×CC + 6×99; real safe log has 12 attempts, attempt 6 nonzero (S12). Caveat: 19041 buffered SystemBuffer is cache-aligned pool with slack; 6-byte overread may remain inside same block slack, not next POOL_HEADER (peer pool-overflow-2460). However, with InLen=OutLen=S the I/O manager does not zero-fill tail and the same 6 bytes are a zero-fill-proof read of that slack at offset S; peer pool-leaks-2018 leaks recycled 0x78 'SIMS' DPC blocks (DeferredRoutine 0x140003030 -> driver KASLR) and heap pointers this way. Requires In≥7, Out≥size. |
| `0x248C` sets `Unknown1B8[0]=1` and stores attacker PA; `0x201C` maps cached 0xC00 MmNonCached and copies Request->size from Request+6; arbitrary physical write (report §4.3/§5.7) | **CONFIRMED (CAVEAT)** | T10/T21; real HPET tamper + ROM + havoc logs. Caveats: PA is 32-bit zero-extended (<4GB); `0x201C` has OUT side effect (8-bit port in[4], value in[5]); InLen≥size+7; alloc failure returns IRP success/Info4 with internal `0xC0000017`; 0x248C has no OutLen check. |
| Mapping overflow: `0x201C` size 0x2000 writes 5120 bytes past 0xC00 mapping (report §5.7 emulator) | **CONFIRMED (EMULATOR; PAGE-BOUNDARY CAVEAT)** | T10 5120/5120 0x41 beyond the requested 0xC00 mapping in the fake heap. Correction (peer phys-write-weaponize): MmMapIoSpace(PA,0xC00) maps whole pages: safe writable bytes from returned VA = npages*0x1000-(PA&0xFFF), i.e. 0xC00..0x1BFF depending on PA low bits, and 0x1000 for page-aligned PA. For the test PA 0xF0000 (aligned), bytes 0xC00..0xFFF are still in the mapped page; real out-of-mapping overflow for size 0x2000 is 0x1000 bytes, not 5120. |
| `0x2018` with cached PA also overflows 0xC00 mapping for size>0xC00; write-then-readback (peer emulator-fuzzer / architecture-chains) | **CONFIRMED (NEW; SAME PAGE-BOUNDARY CAVEAT)** | T09: payload written into mapped PA then copied out; size 0x2000 causes memcpy_s of 0x2000 into the requested 0xC00 mapping (driver then allocates CacheBuffer at mapping+0xC00 in harness, masking bytes; copy confirmed by logs). Real out-of-page overflow is size - safe_page_bytes (0x1000 for aligned PA), not 5120. Report lists only 0x201C mapping overflow. |
| `0x2018` size=0 copies OutLen bytes from cached mapping (peer ioport-weaponize non-destructive read claim) | **REFUTED** | T23: status 0, **Info=0**, ncopy=0; IocReadPhysicalBufferOnBsp uses `*Request` (size) in both memcpy_s calls and bytes-copied is 0. `0x2018` output size is `Request->size`, not OutLen. |
| `0x2018` read BIOS ROM (report §5.7) | **CONFIRMED (CAVEAT)** | Real-safe log 64 bytes ROM; but code copies payload into mapping before copying out, so non-destructive only on write-ignored ROM/MMIO; on RAM it clobbers (peer physical-read-primitive agrees). |

### 4.6 `0x2460` / `0x2464` HPET

| Claim | Verdict | Audit note |
|---|---|---|
| `0x2460` "driver allocates a system buffer based on OutputBufferLength (8), but copies size bytes from the input request into it"; input controls size independently; emulator 8-byte alloc overwritten 1016 bytes for size 0x400 (report §5.6) | **PARTIAL / INACCURATE MECHANISM** | I/O manager (not driver) allocates SystemBuffer (METHOD_BUFFERED); input is `{u32 HPET_selector, u32 size}` with selector in 12 fixed HPET addresses; driver copies `size` bytes **from MmMapIoSpace(selector,size,MmCached)** via IocReadPhysicalRange, not from input. Emulator T11 confirms 1016 bytes past 8-byte buffer for size 0x400 and copy source = mapping address. |
| Real BSOD `PAGE FAULT IN NONPAGED AREA` at size 0x4000 (report §5.6) | **UNVERIFIED / EVIDENCE-CONSISTENT** | `iocresult_overflow.txt` has trigger line; screenshot text stop code present; mechanism confirmed emulator; QEMU boot not re-run by verifier. Report says size 0x4000 produced real crash; screenshot text matches. |
| `0x2464` direct HPET write; second allocation failure returns 0xE and leaks first 16-byte allocation (report §5.12) | **CONFIRMED (CAVEAT)** | T12; logs show alloc16 tag IMRW, alloc20 FAILED, no frees, status 0xE/Info0. Caveat: Info=size can exceed OutLen (T24); same leak exists in 0x2454 (missing). Selector restricted to 4 HPET +0x10 addresses. |
| `0x2460` selector/length unbounded; size up to 32-bit; controlled overflow via HPET priming (peer hpet-oc-mailbox) | **PARTIAL / PEER** | Static selector list S06 confirmed; size is u32, no 0xC00 cap; MmMapIoSpace(size) called. Priming via 0x201C writing HPET page works in emulator/fake memory; real HPET registers include read-only fields, so byte-exact priming is hardware-dependent (not independently proven here). |

### 4.7 `0x2424`/`0x2440`/`0x2430` command filter

| Claim | Verdict | Audit note |
|---|---|---|
| 0x2430 is only path checking `IocOcMailboxRequestIsAllowed`; only for MSR 0x150; 0x2424/0x2440 skip it (peer + source) | **CONFIRMED** | Dispatcher C: 0x2430 calls both IocMsrIndexIsAllowed and IocOcMailboxRequestIsAllowed; 0x2424/0x2440 only first. OC function returns 1 immediately for msr != 0x150. |
| Report's "unfiltered/arbitrary MSR write" framing | **OVERSTATED** | See §4.2; only OC command-byte filter is bypassed; allow-list still enforced. |
| 0x2430 rejects 0x150 command byte4 test1; error 5; 0x2424/0x2440 accept (safe log) | **CONFIRMED** | T05b + S12; Win32 err 5 is `ERROR_ACCESS_DENIED` from NTSTATUS 0xC0000022. |

### 4.8 I/O ports (`0x2484`, `0x2488`)

| Claim | Verdict | Audit note |
|---|---|---|
| Arbitrary I/O-port writes via 0x2484/0x2488; wrote `RW` to QEMU port 0xE9; debugport_rw.log exactly `RW` (report §5.9, README) | **CONFIRMED (CAVEAT)** | T20: both emit one `OUT` (port from input+4..5 full 16-bit, value = low byte of input+6 dword); no IN instruction on either path (T22); debugport_rw.log b'RW' (S12). Report's "arbitrary port I/O in ring 0" should say writes (OUT) only; 0x2484 name "read/write path" is misleading. |
| `0x2484`/`0x2488` over-report 0x1000; 4073-byte tail (report §5.4) | **CONFIRMED (CAVEAT)** | Same zero-fill caveat as §4.4; Info=OutLen. |
| 0x2018/0x201C also do OUT side effect (peer byovd-persistence notes 0x201C) | **CONFIRMED (NEW)** | T20: 0x2018 and 0x201C both call IocWriteIoPortByte via DPC; port = input[4] zero-extended 8-bit (not 16-bit!), value = input[5]. Report omits. |
| 0x2484 alloc-failure leaks, 0x2488 masks alloc failure (peer emulator-fuzzer; T24) | **CONFIRMED (NEW)** | 0x2484 allocates 0x78 then 8; if either fails returns 0xC0000017/Info0 and leaks the other (no free). 0x2488 alloc failure returns status 0/Info=OutLen. |

### 4.9 Race, PCI, echo

| Claim | Verdict | Audit note |
|---|---|---|
| Unknown1B8 race: if 0x248C flips flag during contiguous allocation, cleanup calls MmUnmapIoSpace on contiguous allocation instead of MmFreeContiguousMemory (report §5.11) | **CONFIRMED (EMULATOR/STATIC; CAVEAT)** | T18 for both 0x2018 and 0x201C: map_log contig 32 then unmap ptr size 0xC00. Race window between initial flag test and cleanup re-test; requires concurrent 0x248C; real-kernel consequence not reproduced. Flag sticky. |
| `0x2450` "Physical PCI config read | Maps attacker-selected physical address"; `0x2454` "Physical PCI config write" (report §4.2) | **PARTIAL / OVERSTATED** | Base fixed by PCI 0:0.0 offset 0x48 & 0x7FFFFF8000; selectors choose 12 fixed MCHBAR offsets; length attacker-controlled. Without rewriting 0:0.0 0x48, not arbitrary PA. "ECAM" in README is loose; peer names them READ_MCHBAR/WRITE_MCHBAR. |
| 0x244C/0x2458/0x2450/0x2454 paths confirmed with Hal calls (report §5.13) | **CONFIRMED (CAVEAT)** | T14/T15 confirm HalGet/Set and mapped 8-byte read/write; selector maps documented in §3. Caveats: 0x2454 half-broken selectors; 0x2458 sel0 dead; Hal failures ignored; 0x2454 alloc leak. |
| `0x2454` selector 0..11 all map/write (peer mitigations-bypass implied; not in report) | **REFUTED (selectors 0,1,2,6,7,8)** | T13 + disasm: those six return 0xC0000022/Info0 and never call IocWritePhysicalRange. Only 3,4,5,9,10,11 write. |
| `0x242C` returns last cached physical address (report §5.14, README) | **INACCURATE / IMPRECISE** | T17: after 0x248C alone output is zero; after 0x2018 output EAX = low32 of MmGetPhysicalAddress transfer buffer (emulator hook 0x12345000), EBX=0 (DeviceExtension+0x188/+0x18C). In cached 0x2018/0x201C path MmGetPhysicalAddress(mapped VA) may return cached PA; report's general wording is wrong. |
| `0x244C` failure behavior (peer ioctl-cartographer/pci-dma) | **CONFIRMED (NEW)** | T15: HalGetBusData failure leaves output stale; dispatcher returns status 0/Info 8; with In4/Out8 out = selector echo + 4 stale bytes. |
| `0x2450/0x2454` Hal failure fallback (peer) | **CONFIRMED (NEW)** | T14: HalGet failure -> base = input qword & mask; e.g. input `(8<<32)|0` -> 0x800005948 mapped, status 0. |

### 4.10 Exploit chain and evidence

| Claim | Verdict | Audit note |
|---|---|---|
| Custom non-SYSTEM SID child with only SeAudit+SeChangeNotify; child patches `SeSinglePrivilegeCheck` via 0x248C+0x201C; disables SeAudit; gate still passes; token swap to System token; SYSTEM-only registry write; SYSTEM verify child; restores token and bytes (report §6, README) | **CONFIRMED (EVIDENCE)** | Havoc log contains all quoted lines verbatim (S12); source matches; WIM embedded ioc_poc.exe matches bin SHA-256. All chain writes via iocbios2; PhysHelper 0x801 write unused (grep). |
| "PhysHelper is only read/locate oracle; not write primitive in final chain" (report §0/§8.6) | **CONFIRMED** | `ioc_poc.c` uses helper read/find; no 0x801; source has write IOCTL but unused. |
| `0x248C`+`0x201C` patches nt!SeSinglePrivilegeCheck in real kernel (havoc log physical 0x12de4b30) | **CONFIRMED (EVIDENCE)** | Log bytes and addresses; reference export RVA + signature S09. QEMU boot not re-run here. |
| Havoc log `parent verifies ... 48 8b c4 48 89 58 08 57`; stable | **CONFIRMED (EVIDENCE)** | Exact line present (S12). |
| BSOD screenshot/text `PAGE FAULT IN NONPAGED AREA` | **CONFIRMED (EVIDENCE TEXT)** | Text file contains stop code (S12); PNG exists; visual not inspected (no image input in this model). |
| `debugport_rw.log` exactly `RW`; `debugport_havoc_markers.log` `HPS` | **CONFIRMED** | S12 byte comparisons; port mechanism T20. |
| `src/ioc_emu.py` outputs in `emulator_proof.txt` reproducible from current binary | **CONFIRMED** | `ref_ioc_emu.py` (copied, driver path fixed) reproduces filter/race/leak/OOB/overflow/alloc-fail/PCI/MSR/echo outputs; all quoted lines present (S12). Caveat: emulator models sysbuf prefill 0xCC and ncopy=min(Info,OutLen), not 19041 I/O-manager zero-fill/Info copy behavior. |
| `PhysHelper` 0x802 ping/echo (README table); `certs`, `loaddrv` flow | **PARTIAL (minor)** | Source and binary contain `0x1337` ping write; havoc log records `PhysHelper ping ... val=0x00000000`. Likely helper/log build mismatch or a stale log; does not affect exploit chain. `src/winpe_startnet.cmd` matches README flow. |
| Report §11/iteration notes, timing, screenshot visuals, `Build tree` absence | **UNVERIFIED** | Not re-run; build tree `build/` absent in package, so ISO rebuild requires external WinPE staging tree. |

---

## 5. Ranked list of inaccuracies / overstatements / missing caveats

1. **`0x2440` allow-list claim** (report §4.2 "Missing filter; writes non-allow-listed MSRs to all CPUs"; §5.8 "do not enforce ... allow-list") — false: allow-list is enforced; only 0x150 OC-mailbox check skipped; CPU mask input-selected.
2. **`0x2460` mechanism** (report §5.6 "driver allocates a system buffer ... copies size bytes from input request") — wrong on allocator and data source; input is only selector+size; data comes from MmMapIoSpace(HPET); selector fixed to 12 addresses.
3. **`0x2454` selector bug missing** — six of twelve selectors (`0,1,2,6,7,8`) return `0xC0000022` with no write; report/README imply working physical PCI write.
4. **`0x242C` meaning** (report §5.14/README "last cached physical address") — actually low32 MmGetPhysicalAddress of transfer buffer (+0x188/+0x18C); after 0x248C alone returns zero.
5. **Version mismatch wording** — numeric `VS_FIXEDFILEINFO` and IOCTL are 6.5.1.4; StringTable only says 6.5.4.1.
6. **Uninitialized tail leak explanation** — 19041 I/O manager zero-fills buffered tail when OutLen>InLen; emulator 0xCC proof is driver-level; real stale-pool disclosure needs other build/flag/conditions. Report's "allocator happened to zero" is misleading.
7. **`0x2018` leak framing** — 6 bytes may stay in cache-aligned slack, not adjacent pool metadata; also cached path write-then-read (RAM clobber) and 0xC00 mapping overflow missing.
8. **Port I/O framing** — "arbitrary I/O-port writes" correct but no IN ("port read path" name misleading); 0x2018/0x201C also do 8-bit-port OUT side effect; port side effect omitted from report.
9. **`0x2424`/`0x2440` "arbitrary MSR"** — only 46 allow-listed MSRs; 0x150 OC mailbox range; 0x2440 input mask; RMW fault uninit bug; write faults swallowed.
10. **`0x2420` leak is not arbitrary stack** — repeating fault yields constant `0x1500000000000000`; report says uninitialized/stale stack data (true only formally; not a general stack disclosure).
11. **PCI failure handling not in report** — 0x244C/0x2450/0x2454/0x2458 ignore HAL failure; 0x244C returns success/stale; 0x2450/0x2454 fallback base attacker input; 0x2458 sel0 dead.
11. **Info>OutLen edge cases** — 0x245C no OutLen check, 0x248C no OutLen check, 0x2464 Info=size can exceed OutLen, 0x2460 Info=size/OutLen>=8; multiple peers (ioctl-cartographer, pool-overflow-2460, static-bug-audit) locate IopCompleteRequest (nt RVA ~0x283672) memmoving Information unclamped, so these can overflow the user output buffer; not in report (emulator models min(Info,OutLen)).
12. **`0x2464`/`0x2454` leak duplication** — report names only 0x2464; 0x2454 has same second-allocation leak; 0x2484 leaks on either allocation failure; 0x2488 masks alloc failure.
13. **`0x2448` tail count** — 1016 only for mask=0/InLen=16; varies with selected CPUs.
14. **`0x2450`/`0x2454` "attacker-selected physical address"/ECAM** — actually MCHBAR-derived base + 12 fixed offsets; length attacker-controlled.
15. **`0x2460` controlled content caveat** — overflow content is HPET MMIO, partially primable; not arbitrary input bytes.
16. **PhysHelper ping discrepancy** — source/binary writes 0x1337; havoc log reports 0 (minor; unrelated to exploit).

---

## 6. New / unlisted findings confirmed by verifier

| ID | Finding | Evidence |
|---|---|---|
| N1 | `0x2454` selector fallthrough: only `{3,4,5,9,10,11}` write; `{0,1,2,6,7,8}` return `0xC0000022`/Info0 without IocWritePhysicalRange | T13 + disassembly 0x140001db1/0x140001dc2 |
| N2 | `0x2454` second allocation failure returns NTSTATUS `0xE`/Info0 and leaks first 'IMRW' pool allocation | T13 |
| N3 | `0x2018` cached path overflows fixed 0xC00 mapping for size>0xC00; same class as 0x201C | T09 |
| N4 | `0x2018` and `0x201C` perform OUT side effect on DPC (port `in[4]` as 8-bit port, value `in[5]`) | T20 |
| N5 | `0x2440` RMW path with faulting RDMSR writes uninitialized kernel-stack qword to MSR | T19; peer emulator-fuzzer |
| N6 | `0x2440` swallows WRMSR faults; `0x2424` reports internal status only in output while IRP succeeds | static + source |
| N7 | `0x244C` ignores HalGetBusData failure: status0/Info8 with 4 stale bytes; 0x2450/0x2454 base becomes input qword&mask; 0x2458 ignores HalSet failure | T14/T15 |
| N8 | `0x2448` tail count depends on processor mask (1016/1008/992) | T07 |
| N9 | `0x248C` no OutLen check (status0/Info4 at OutLen0..3); `0x245C` no OutLen check; `0x2464` Info=size may exceed OutLen | T21/T24 |
| N10 | `0x2484` leaks the other pool block if either of its two allocations fails; `0x2488` returns status0/Info=OutLen even when its allocation fails | T24 |
| N11 | `0x2018` size=0 returns Info=0/no copy (refutes peer ioport-weaponize non-destructive read claim) | T23 |
| N12 | `0x242C` source is MmGetPhysicalAddress of temp buffer, not cached PA; after 0x248C alone returns 0 | T17 |

---

## 7. Evidence/reproducibility checks

| Check | Result |
|---|---|
| All quoted safe/havoc/overflow/emulator log lines (78 needles total) | 78/78 found verbatim |
| (included above) | — |
| (included above) | — |
| (included above) | — |
| debugport_rw.log == `b"RW"`; markers == `b"HPS"` | pass |
| BSOD text contains `PAGE FAULT IN NONPAGED AREA` | pass |
| WIM embedded binaries match bin/target (4 files) | pass (SHA-256 exact) |
| Packaged `src/ioc_emu.py` driver path | hard-coded to `/private/var/.../opencode/...` (must fix path to rerun; `ref_ioc_emu.py` did) |
| `build/winpe_tree` required by README §9.3 | not present in package; external staging tree needed |
| PhysHelper ping log vs source | mismatch `val=0x00000000` vs source/binary `0x1337` |

---

## 8. Peer spot-checks (highest-impact items)

| Peer | Claim spot-checked | Verdict |
|---|---|---|
| variant-diff | Variant B `e23fdd74...` 38,064 bytes, same section bytes as A; both gate/IOCTL behavior identical; version StringTable 6.5.4.1 | **CONFIRMED** sizes/hashes/section SHA-256 identical; caution: numeric VS_FIXEDFILEINFO is 6.5.1.4 for both (StringTable 6.5.4.1). |
| driver-extension-surface | Common.dll 25 enum codes; 22 handled, 3 return `0xC0000002`; XtuAcpiDriver.sys hash | **CONFIRMED** enum count/mapping via dnfile; XtuAcpiDriver.sys SHA-256 matches stated 4355cd5c...; gate disassembly not independently re-derived. |
| ioctl-cartographer | 19041 I/O manager zero-fills SystemBuffer tail when OutLen>InLen; copies Info > OutLen; 0x2458 sel0 dead; 0x244C/0x2450 HAL failure behavior | **CONFIRMED (static nt bytes at RVA 0x5e113a show conditional memset gated by 0xcf47d8==0; other behaviors reproduced T15/T14); Info>OutLen copy not dynamically reproduced (emulator truncates).** |
| emulator-fuzzer | 0x2440 RMW fault uninit stack; 0x2018 cached mapping overflow; 0x2484 alloc leak; 0x2454 2nd-alloc leak; 0x244C Hal failure stale; 0x248C no OutLen; 0x2464 Info>OutLen | **CONFIRMED** T09/T13/T15/T19/T21/T24; same alloc leak also 0x2454; 0x2488 status masking added. |
| hpet-oc-mailbox | 0x2460 12 fixed bases; 0x2464 4 bases; MmCached; OutLen not checked; 0x2424/0x2440 skip only 0x150 filter; 0x2440 fault bug | **CONFIRMED (static/emulator for bases & faults; controlled HPET priming hardware caveat);** 0x2460 copies size from HPET, not input. |
| msr-weaponize | 46-entry allowlist; 0x2444 reads 4 arbitrary MSRs; 0x2440 mask/swallow; 0x2424 RMW/direct; OC filter accepted set | **CONFIRMED** core behaviors; exact 116/720 OC triple enumeration not re-run; matches code logic. |
| physical-read-primitive | 0x2450 true PA read from MCHBAR base + 12 offsets; 0x2454 selector bug; 0x2460 true HPET read; 0x248C+0x2018 write-then-read; 0x242C temp PA | **CONFIRMED** T09/T13/T14/T17/T11; note 0x242C after 0x248C alone returns 0. |
| ioport-weaponize | 0x2018 size=0 non-destructive read of OutLen bytes from cached mapping | **REFUTED** T23: status 0/Info=0/ncopy=0 (IocReadPhysicalBufferOnBsp uses size=0 in both memcpy_s; BytesCopied=0). |
| pool-overflow-2460 | 19041 SystemBuffer is cache-aligned pool with slack; 6-byte 0x2018 OOB may not reach next POOL_HEADER except large N | **CONSISTENT / peer-sourced**; affects report §5.5 wording; our 0xCC guard proof is logical, not actual 19041 slack layout. |
| unprivileged-gate | SeSinglePrivilegeCheck LUID 0x15/0x16 semantics; Admin/standard-user default privilege sets | **CONFIRMED (static gate matches our T03; Windows default privilege enum not re-tested).** |
| mitigations-bypass / byovd-persistence / kernel-targets | PDB RVAs, blocklist, call-site reach | **NOT RE-VERIFIED** (outside target scope); reference export/signature confirmed S09. |


### Additional peer files that appeared during the audit (read/spot-checked)

| Peer | Spot-check | Verdict |
|---|---|---|
| phys-write-weaponize | 0x2488 byte OUT to CF8/CFC can rewrite PCI 0:0.0 0x48/MCHBAR -> 0x2450/0x2454 arbitrary phys R/W (base = masked config qword + 12 fixed offsets; QEMU i440fx ignores byte CF8 writes); page-boundary correction for 0xC00 mapping overflow | **PARTIAL/PLAUSIBLE PEER** | Static mapping/base arithmetic confirmed (T14/T13); 0x2454 only 6 working selectors (not all 12) must be accounted for; CF8 byte-write reprogramming and end-to-end chain are peer-dynamic, not re-run here. Page-boundary correction adopted in §4.5/§3 caveats. |
| pool-leaks-2018 | 0x2018 InLen=OutLen=S is zero-fill-proof 6-byte slack read; recycled 0x78 'SIMS' DPC blocks leak DeferredRoutine 0x140003030 -> driver KASLR; 0x245C OutLen=7 still leaks 1 stale byte; 0x2420 constant 0x15 | **CONFIRMED with our T08/T16 and zero-fill model** (exact pool-class grooming/leak values are peer emulator results, not re-run here). |
| dynamic-qemu-runner | Live WinPE QEMU: 0x2488 byte OUT works; 0x2488/0x2484 CMOS 0x38/0x3F readback/restore; CFC byte writes changed VGA BAR and 0:0.0@0x48 (0x244C sel0 read 0x00100000) -> MCHBAR rebase works live; 0x2444 per-CPU MSR leak; 0x2424/0x2440 0x1a0 broadcast; 0x2460 HPET reads past 0x400/0x1000 zeros | **CONFIRMED (peer live evidence)**; independently consistent with T20/T14/T06/T11. Restoring 0x48 noted as follow-up. |
| pool-overflow-2460 | Exact 'Io  ' cache-aligned SystemBuffer allocation model; 0x2460 Info=size with OutLen>=8 overruns user output via unclamped IopCompleteRequest memmove; name/selector/size priming can overwrite next raw POOL_HEADER | **PEER STATIC/PLAUSIBLE**; unclamped-Info claim corroborated by multiple peers; pool layout not independently reproduced. |
| exception-filter-bugs | All 8 non-MSR __except scopes dead (filters compare code==1); only IocReadMsr/IocWriteMsr __except(1) work; fault escapes RtlDispatchException -> BugCheck 0x1E; 0x2420 leak is constant 0x15 via dispatcher shadow slot | **CONFIRMED (static + emulator T16 const)**; its live QEMU 0x2460 1MB/OutLen8 produced Bugcheck 0x50 (consistent with overflow), and it confirms 0x2440 uninit WRMSR, 0x2018 cached overflow, 0x2444 status overwrite. |
| static-bug-audit | 0x2464 Info=size>OutLen (up to <=InLen); 0x2018 cached overflow; 0x245C/0x248C no OutLen; 0x2440 uninit stack; 0x2484/0x2454/0x2464 alloc leaks; PCI HAL failure fallback | **CONFIRMED** core items (T09/T12/T13/T15/T19/T21/T24; Info>OutLen copy into user buffer is peer nt behavior, not modeled by emulator). |
| architecture-chains | 0x2018 write-then-read; 0x2454 selectors 0,1,2,6,7,8 fail / 3,4,5,9,10,11 write; 0x2450/0x2454 base from PCI 0:0.0 0x48; 0x2444 arbitrary MSR reads | **CONFIRMED** by T09/T13/T14/T06. Its 0x2450 "all 12 read / 0x2454 six write" matches our table. CF8/CFC byte-write QEMU i440fx caveat is peer dynamic claim (not re-run). |
| byovd-persistence | Gate/SDDL/IOCTL surface and SeSinglePrivilegeCheck patch global call-site inference; blocklist/WHQL status | Gate/IOCTL confirmed (T03/S04); blocklist/WHQL/other call sites **not re-verified** (outside target scope). |
| hardware-effects | Allowlist/MSR write/TSC/HPET/CMOS claims | Underlying allowlist+OUT+HPET mechanisms confirmed (S05/T20/T11/T12); specific MSR encodings/CMOS effects **peer-only**. |
| race-unknown1b8 | Unknown1B8 race; cross-IOCTL 0x2460→0x2464 TOCTOU (re-read of v68[1] after sizing/allowlist; v71[0] write before IocWritePhysicalRange); 0x248C flag-before-address; CacheBuffer double-alloc | Race mechanics confirmed for 0x2018+0x201C (T18); static source/disasm order for 0x2464 re-reads and 0x248C flag-before-address confirmed (editing: v68[1] used at sizing, again for `v71[2]`/`memcpy_s` length; PA stored in v71[0] before write). Exact interleaving/pool adjacency and PTE/Cont consequences remain peer dynamic claims, not independently reproduced here. |

**Reconciliation — 0x2450/0x2454 length/alignment (verifier):** driver has no length cap/alignment check; nt!MmMapIoSpaceEx (19041.1 RVA 0x2e8d68) computes offset=PA&0xFFF, PFN=PA>>12, pages=(len+offset+0xFFF)>>12 and supports unaligned PA for arbitrary length (disassembly at 0x1402e8ddc..0x1402e8e15), so pci-dma's "page-aligned required when len>PAGE_SIZE" is not a Windows requirement. MiReserveSystemPtes 0x27B644 has a fast path for nPages<=0x40 (64 pages=256KiB), a slow contiguous-PTE bitmap search for 0x41..0x1FF (65..511 pages, usable but can fail under WinPE fragmentation), and another path >=0x200; 64KiB (17 pages incl. offset) uses the fast path, 1MiB (257 pages) uses the slow path — matching architecture-chains' reconciliation. physical-read-primitive's live 64KB success was selector 0, base 0, PA 0x5948 (unaligned), len 0x10000, 0 mismatches — directly disproves a ~0x1000 cap. pci-dma's err31 at 1MB was an MmMapIoSpace slow-path/low-memory-hole failure, not a cap; its controlled q35 sweep (retracting the ~0x1000 cap): base 0x10000000 PA 0x10005918 all lengths 0x1000..0x100000 succeeded, base 0 PA 0x5918 succeeded to 0x80000 and failed at 0x100000 (crossing 1MiB/low-memory hole); 0x2454 sel3 len0x10000 wrote ok. 64KiB is safe; since 0x10000>0x8000, arbitrary PA mod 0x8000 is reachable with a 32KB-aligned MCHBAR base (per-selector offsets are not a 16% limit; they matter for tiny single calls or 0x2454 write padding). physical-read-primitive's i440fx prtest4 sweep: 0x2450 sel0 PA0x5948 lengths 0x1000..0x180000 all ok (0x200000..0x1000000 failed err31) while 0x2460 at 0xFED00000 succeeded 0x1000..0x1000000 (16MB); confirms slow-path PTE/hole variance, not cap/alignment. For arbitrary PA, use base=(PA-0x5918)&~0x7FFF, sel2, off<=0x7FFF, size=off+len<=~0x8000+len (<64KB fast path).

Late peer note: **wow64-x86** live test confirms `0x245C InLen7/OutLen1` overwrites 8 guard bytes (unclamped Info copy); it also disputes driver-extension-surface's claim that `%16425%` = C:\ProgramData, stating SysWOW64 — this INF-path disagreement is outside the iocbios2 docs audit and remains unresolved here.

Late live peer confirmations: **physical-read-primitive / dynamic-qemu-runner WinPE** confirm 0x2450 all 12 selectors + 64KB match PhysHelper (65536/65536), 0x2460 64KB HPET match (except 3 volatile MMIO bytes), 0x248C+0x2018 ROM real/RAM clobber, 0x2454 sel3 writes 0x5990 / sel0 err5, 0x244C sel1-4 absent status0/Info8 + 4 stale bytes, 0x2488/0x2484 live CMOS 0x70/0x71 and APM 0xB2 (powered off QEMU), 0x2444 per-CPU MSR leak; these align with our T06/T11/T14/T15/T20 and peer notes. Note live 0x242C echoed 0x7ff84000 before 0x248C and 0xF0000 after cached 0x2018, consistent with our "temp buffer PA, cached path may echo cached PA" correction to report wording.

Late peer confirmation: **msr-weaponize real WinPE 19041 proof** confirms 0x2444 leaks real LSTAR/CSTAR/STAR/FMASK/EFER/per-CPU GS_BASE/KERNEL_GS_BASE/TSC_AUX/APIC_BASE and 0x150 cmd=0x30 rejected by 0x2430 (err5) but accepted by 0x2424 (ret4); reinforces T03/T06/T05b. LSTAR/EFER/GS/etc. are not in 46-entry allow-list so writes return 0xC0000022.

Late peer confirmations: **firmware-smm** independently matches MCHBAR->0x2450/0x2454 arbitrary PA read/write (0x2454 working selectors {3,4,5,9,10,11}), 0x2018 destructive write-then-read, and 0x2018/0x201C 8-bit OUT side effect; **kernel-targets** live mapping LSTAR -> nt base 0xfffff80271613000, nt physical 0x12800000, phys 0x12de4b30 = 0x12800000 + 0x5e4b30 matches our S09 RVA/signature.

---

## 9. How to rerun the verifier

```sh
cd weaponization/verifier
# one-time venv used for this audit:
# uv venv .venv --python 3.13 && uv pip install --python .venv/bin/python unicorn pefile
.venv/bin/python static_audit.py   # static/resource/WIM/evidence checks -> static_results.json
.venv/bin/python verify_emu.py     # 25 dynamic Unicorn tests -> emu_results.json
python3 - <<'PY'                    # optional: regenerate WIM extraction used by S10
PY
```

Key harness notes:
- `harness.py` is the extended Unicorn harness; `ref_ioc_emu.py` is the copied packaged emulator with only the hard-coded driver path fixed; `harness.py` adds privilege-deny, HAL failure injection, OUT/IN capture, and supports all tests in `verify_emu.py`.
- The harness models a METHOD_BUFFERED SystemBuffer of size `max(InLen,OutLen)` pre-filled with `0xCC` and returns `min(Info,OutLen)` bytes. It does **not** model the 19041 I/O manager's zero-fill of tail bytes or its full-`Info` copy to user; interpret leak counts accordingly.
