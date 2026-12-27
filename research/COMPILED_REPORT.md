# `iocbios2.sys` — Advanced Weaponization Research (26-agent swarm)

Target: `iocbios2.sys` v6.5.4.1 (StringTable; numeric/IOCTL version 0x06050104 = 6.5.1.4), SHA-256 `76a30204...f1e666`, device `\\.\iocbios2`.
Base report: `../docs/iocbios2_exploitation_report.md`. Per-agent reports: `./<agent>/findings.md`.
Environment: Unicorn emulator + Windows 10 19041.1 WinPE/QEMU (live proofs) + 19041.1 PDB/kernel disassembly + package reverse engineering.

## 1. Executive summary

1. **A true 64-bit arbitrary physical R/W plane was found and live-validated on QEMU.** `0x2450`/`0x2454` are MCHBAR-relative MMIO helpers: `base = (PCI cfg 00:00.0 offset 0x48) & 0x7FFFFF8000` + 12 fixed offsets; length is MmMapIoSpace-based (no page-alignment requirement; `MiReserveSystemPtes` fast path is 64 pages=256 KiB, so 64 KiB chunks are reliable, 1 MB can fail under PTE fragmentation). Rewriting MCHBAR via `0x2488` byte OUTs to `CF8/CFC` (or ECAM via `0x248C+0x201C`) turns `0x2450` into a non-destructive arbitrary physical read and `0x2454` into an arbitrary write (selectors `{3,4,5,9,10,11}` only) over a 39-bit/512 GB range. Live WinPE QEMU proved CFC byte writes changed `00:00.0@0x48` (`0x244C` sel0 readback `0x00100000`); note QEMU needs the CF8 address latch set by a dword first, while live hardware byte-CF8 remains to be verified. An emulator end-to-end driver-only chain (KASLR leak -> MCHBAR rebase -> physical scan -> PTE/PML4/`_EPROCESS.Token` overwrite) is proven. **Live WinPE/QEMU proof:** `0x2450` all 12 selectors and a 64 KB read matched the PhysHelper oracle 65,536/65,536 bytes; a controlled sweep at PA 0x5948 succeeded from 4 KB through 1.5 MB (0x180000), failing at 2 MB+; 0x2460 read up to 16 MB from 0xFED00000; 64 KB chunks are the reliable fast path; `0x2454` selector 3 wrote and restored physical `0x5990` (selector 0 failed err=5 as predicted); q35 ECAM write `0xB0000048=0x10000001` rebased MCHBAR and enabled RAM read/write at `0x10005918`/`0x10005990`. CFC byte writes changed MCHBAR `0x48` on i440fx (QEMU needs CF8 latched by dword first; real-chipset byte-CF8 support unverified).
2. **A new race yields arbitrary physical write past the HPET allowlist.** A concurrent `0x2460` HPET-read overflow can corrupt the adjacent in-flight `0x2464` pool block, overwriting its cached 64-bit physical address or length: arbitrary 64-bit physical write via `IocWritePhysicalRange`, or a nonpaged-pool heap overflow (TOCTOU).
3. **`0x2460`/`0x2464` are long-length (32-bit size) MMIO read/write primitives, not just HPET helpers.** `0x2460` reads arbitrary lengths from 12 exact bases (HPET + phantom pages), reaching LAPIC `0xFEE00000` with length `0x101000`; live QEMU 64 KB read matched 65,536/65,536 bytes except 3 volatile MMIO bytes (QEMU returns zeros past HPET 0x400, not 0xFF); live QEMU 0x2460 size=1 MB/OutLen=8 bugchecked 0x50 PAGE_FAULT_IN_NONPAGED_AREA in two runs. `0x2464` writes arbitrary lengths at 4 bases (`0xFED00010/1010/2010/3010`), enough to program HPET timers/FSB MSI routes or span to LAPIC. `0x248C+0x201C` can prime `0xFED00000` with arbitrary bytes, turning the `0x2460` pool overflow into byte-exact attacker-controlled data and allowing crafted overwrite of the next cache-aligned `POOL_HEADER` (exact nt 19041 raw-block formula B=align16(N+0x50), pad 0..0x30; concrete N=0xD0 recipe; QMP real-kernel dump located the overflowed SystemBuffer at phys 0x136a0e40 with header at 0x136a0e30: BlockSize=0x60, PoolType=0x0a, Tag='Io  ', pool page block grid first_off=0x50 -> single selector 0xFED00000 covers both pad phases; live QEMU proof of the unclamped-Info user-buffer overrun with a 16-byte stack buffer).
4. **`0x2444` is an unrestricted per-CPU RDMSR oracle (4 MSRs x up to 64 CPUs/call).** The allow-list verdict is overwritten with success/Information=0x818. Real WinPE 19041 proof leaked LSTAR/CSTAR (`nt!KiSystemCall64` RVA `0x3aec80`, nt base), STAR, FMASK (`0x4700` — does not clear AC), EFER, per-CPU GS_BASE/KPCR, and KERNEL_GS_BASE = user TEB pointers of the interrupted thread. `0x2424`/`0x2440`/`0x2430` writes remain constrained to a 46-entry allowlist (TSC 0x10, MISC_ENABLE 0x1A0, PERF_CTL 0x199, HWP 0x774, turbo limits 0x1AD-1AF, RAPL 0x610/638/640, UNCORE_RATIO 0x620, PMU controls, OC mailbox 0x150). `0x2424`/`0x2440` bypass only the `0x150` OC command filter (real kernel: cmd 0x30 rejected by `0x2430` err=5, accepted by `0x2424` ret=4; 116/720 triples allowed by filter vs all 720). A new bug: `0x2440` RMW faulting-RDMSR writes an uninitialized kernel-stack qword to the target MSR. Real WinPE proof also leaked per-CPU GS_BASE/KPCR and two user TEB pointers via KERNEL_GS_BASE (LSTAR=0xfffff807061bec80, CSTAR=0xfffff807061be7c0, STAR=0x0023001000000000, FMASK=0x4700, EFER=0x0d01).
5. **Zero-fill-proof pool disclosure + driver KASLR leak.** The `0x2018` 6-byte over-read with `InLen=OutLen=S` reads the cache-aligned pool block's slack at offset `S`; recycling `0x78`-byte `'SMIR'` DPC blocks through the SystemBuffer leaks `KDPC.DeferredRoutine = iocbios2!IocWritePortForPhysicalReadDpc` (RVA `0x3030` -> driver base) and pool pointers. `0x242C` returns the low 32 bits of `MmGetPhysicalAddress(transfer buffer)` (<4 GiB contiguous allocator oracle). `0x2420` faulting RDMSR leaks deterministic `0x15` (SeAuditPrivilege LUID; stack-slot alias at dispatcher `[rbp-0x80]`), not a stack/KASLR leak; it is an MSR-existence/status oracle. 19041 I/O manager zero-fills `SystemBuffer[InLen:OutLen]`, killing most of the old tail leaks; `0x245C` with InLen=7/OutLen<=7 still leaks 1 stale byte.
6. **Single-byte arbitrary I/O-port OUT (no IN).** `0x2484`/`0x2488` each perform exactly one `out %al,(%dx)` at DISPATCH_LEVEL on the BSP (port=u16@buf+4, value=u8@buf+6; InLen>=0x17). `0x2018`/`0x201C` additionally emit one byte OUT with port=Request[4], value=Request[5] after the physical operation. Live QEMU proofs: CMOS RTC via 0x70/0x71, CFC byte writes (VGA BAR + MCHBAR), CF9/KBC reset, ACPI S5 via PM1_CNT (0x604/0x605), E9 debug output, APM SMI 0xB2. Enables PCI config rewrite, USB/PS2 reset, SMM trigger, reset/DoS, firmware/SPI paths. Live QEMU: CMOS 0x3F/0x38 write/readback; CFC byte writes changed VGA BAR0 and host-bridge 0x48; APM 0xB2 trace hit PIIX4; 0x2488(0x604=0,0x605=0x20) powered off QEMU; CR4 UMIP=1 LA57=0; KPCR Idt/Gdt at +0x38/+0 matched.
7. **New correctness/security bugs across all handlers.**
   - `0x2454` selector fallthrough: only `{3,4,5,9,10,11}` reach `IocWritePhysicalRange`; `{0,1,2,6,7,8}` return `0xC0000022` with no write. `0x2458` selector 0 is a dead branch.
   - Unclamped `IoStatus.Information`: `0x2464` reports attacker data length (up to ~4 GiB) with only OutLen>=4; `0x245C` reports 8 with no OutLen check; `0x248C` reports 4 with no OutLen check; `0x2460` reports size. On 19041 `IopCompleteRequest` memmoves `Information` bytes with no OutLen clamp -> user-buffer overruns (live proof: 0x245C InLen=7/OutLen=1 overwrote 8 guard bytes).
   - `0x2018` cached path has the same `0xC00` mapping overflow as `0x201C` for size>0xC00 (but safe window is `npages*0x1000-(PA&0xFFF)` = 0xC00..0x1BFF; page-aligned PA safe to 0x1000). Mapped/unmapped pages: adjacent mapped page corrupted or bugcheck 0x1E if unmapped.
   - Partial-allocation leaks: `0x2484` (0x78 or 8 bytes), `0x2454` & `0x2464` (second-alloc fail returns NTSTATUS 0xE = success, leaks first block), `0x2488` masks alloc failure as success.
   - PCI failures swallowed: `0x244C`/`0x2458` ignore HalGet/Set failures; `0x2450`/`0x2454` failure falls back to attacker input qword as MCHBAR base; `0x2458` sel0 dead.
   - `0x2444` status overwritten on disallowed slot; `0x2440` uninit-stack WRMSR; `0x245C`/`0x248C` missing OutLen checks.
   - `0x2018` is write-then-readback (clobbers RAM); `0x248C` truncates physical address to 32 bits (no >4 GiB targets); `0x2018`/`0x201C` also OUT side effect.
   - All 8 non-MSR `__except` filters are dead (compare ExceptionCode==1); escaping faults bugcheck 0x1E. Only IocReadMsr/IocWriteMsr `__except(1)` scopes work.
   - Race: `Unknown1B8` allocator-mismatch (MmUnmapIoSpace on MmAllocateContiguousMemory) leaks `N` physical pages and leaves stale `'Cont'` hash record; `0x248C` sets flag before address -> readers can map physical 0; CacheBuffer double-alloc leak.
8. **Weak gate reachability confirmed live.** Device SDDL from 19041.1 WinPE: `O:BAG:SYD:(A;;0x1201bf;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;RC)S:AI(ML;;NW;;;LW)`. Everyone can open `\\.\iocbios2` READ|WRITE; standard users and low-IL pass CreateFile, but need enabled SeAuditPrivilege (LUID 0x15, default LocalService/NetworkService) or SeSystemEnvironmentPrivilege (0x16, default Admins/SYSTEM) to pass the gate; AppContainer/LowBox tokens fail CreateFile (no ALL APPLICATION PACKAGES ACE). Kernel-mode RequestorMode bypasses gate. `0x89FF2004` is the only gate-free IOCTL (no side effects). `SeSinglePrivilegeCheck` requires privilege Present+Enabled. XtuService (LocalSystem, enables both privs) is a shipped confused-deputy. `iccwdt.sys` and `XtuAcpiDriver.sys` are sibling drivers: `XtuAcpiDriver` has the identical weak gate on `\\.\AcpiCtl` (17 IOCTLs 0x222xxx; CDRD/CDWR attacker DWORDs reach ACPI firmware).
9. **Firmware/SMM/persistence and hardware effects are reachable.** Rebased physical R/W + port OUT + PCI config enables SMRAM `SMRAMC` (open, patch SMM handler, SMI via 0xB2; Unicorn + QEMU q35 proof), SPI flash rewrite (BIOSWE + SPIBAR HSFSTS), ACPI/NVS/ESRT/EFI-variable tampering, BootGuard IBB-only bypass, CMOS RTC persistence, TCO watchdog, IOAPIC/xAPIC MSI/NMI/SMI. The proven `SeSinglePrivilegeCheck` patch (`B0 01 C3`) would also satisfy 199 nt call sites including EFI-variable/boot-entry/load-driver/shutdown/time checks (inference). MSR writes alter TSC/QPC, turbo/power/voltage, disable XD/turbo/EIST/MWAIT, and enable V0LTpwn-style voltage attacks.
10. **Mitigations.** Data-only `_EPROCESS.Token` (+0x4B8) / Protection (+0x87A) is safest for PatchGuard/HVCI (not KPP-checked, writable data); persistent text patch is patchable by PatchGuard/HVCI, so gate patch should be transient or target the driver's own text. LSTAR is not in the write allowlist; syscall-redirect needs a data patch (e.g., allowlist `.rdata` entry at RVA `0x41A0`) or kernel write. Driver is WHQL/EV-signed, HVCI-clean, zero entries in May-2026 MS vulnerable-driver blocklist; both package copies share PE Authenticode SHA256 `BDEB3662...` (hash rules must use that, not file hash).

## 2. Corrected primitive reference

| Area | Corrected behavior |
|---|---|
| Device / gate | `\\.\iocbios2`, 22 handled IOCTLs + 3 unhandled enum codes (`0x2008`, `0x2014`, `0x2480`). All METHOD_BUFFERED, FILE_ANY_ACCESS, device type 0x89FF. Gate = SeSinglePrivilegeCheck(0x15 OR 0x16, RequestorMode) on all except 0x2004. |
| `0x2004` | Unprivileged version echo `0x06050104`; Info=4 if OutLen>=4 else 0xC0000023. |
| `0x2018` | `{u32 size, u8 port, u8 val, data[size]}` (+pad; InLen>=size+7, OutLen>=size). Maps cached 32-bit PA `0xC00` via MmNonCached (or contiguous if flag 0), **writes data into physical page**, OUT port/val DPC, copies mapped bytes back. Not a non-destructive RAM read. Same >0xC00 mapping overflow as 0x201C. |
| `0x201C` | Same layout, writes physical page then unmaps (no readback; output status). Mapping overflow >0xC00 safe window 0xC00..0x1BFF. Always OUTs port=buf[4], val=buf[5]. |
| `0x248C` | Sets cached flag then 32-bit PA (`Unknown1B8[0]=1` before address), no OutLen check, Info=4, truncates >4GiB. |
| `0x201C/0x2018` target | 32-bit physical addresses only; 0x248C+0x201C reliable 32-bit physical write. |
| `0x2450` | True physical read: `base=((qword cfg 0:0.0@0x48)&0x7FFFFF8000)+offset[12]`, MmMapIoSpace length (use <=64 KiB chunks; 256 KiB fast path; no alignment requirement); MCHBAR-relative unless rebased. |
| `0x2454` | True physical write at same 12 offsets; only selectors {3,4,5,9,10,11} work; selectors {0,1,2,6,7,8} fail 0xC0000022; same MmMapIoSpace length behavior; live q35 ECAM-rebased write/readback proven. |
| `0x244C` | sel0 = cfg 0:0.0@0x48; sel1..4 = bus=MSR0x300.byte1, dev 0x0A/0x1E, off 0xD8/0xE8, 8-byte. Ignores HAL failure (stale output). |
| `0x2458` | Same 4 slots, sel0 dead; writes 8 bytes; ignores HAL failure. |
| `0x2420` | Allowlisted RDMSR; faulting read returns deterministic 0x15 with success/Info=8 via stack alias. |
| `0x2424` / `0x2440` / `0x2430` | Allowlisted (46-entry) MSR RMW/direct/broadcast writes; 0x2424/0x2440 skip only 0x150 OC filter; 0x2440 per-CPU mask, status 0, faulting RMW writes uninit stack qword. |
| `0x2428` / `0x2434` / `0x2448` | CPUID queries; 0x2448 over-reports 0x408 (zero-filled on 19041). |
| `0x242C` | Returns low32 physical address of transfer buffer (MmGetPhysicalAddress) + read/write mode; fresh alloc <4GiB; 0 after 0x248C alone; cached PA after cached path. |
| `0x2444` | Unrestricted RDMSR 4 slots x up to 64 CPUs in DPC; output 0x818; allow-list ignored; leaks LSTAR/KPCR/TEB/timing oracle. |
| `0x245C` | ExNotifyCallback trigger (arg1=0x11, arg2=0; callback acts on arg1=2); no OutLen check, reports Info=8; InLen=7/OutLen<=7 leaks 1 stale byte. |
| `0x2460` | `{u32 base(12 exact), u32 size}`; maps MmCached, copies `size` bytes into SystemBuffer(max(InLen,OutLen)) — overflow; unbounded read from bases; Info=size > OutLen possible. |
| `0x2464` | `{u32 base(4 exact), u32 size, data}`; maps MmCached and writes; arbitrary-length write; Info=size>OutLen possible; second-alloc leak; cap-gated to 4 bases but race bypass. |
| `0x2484` / `0x2488` | One byte OUT (port=u16@+4, value=u8@+6); no IN; 0x2484 leaks other alloc on failure; 0x2488 masks failure; Info=OutLen -> stale tail only when OutLen<=InLen or reuse. |
| `0x2454`/`0x2464`/`0x2484` alloc bugs | second-alloc failure returns 0xE (success) and leaks first block (0x2454/0x2464); 0x2484 leaks 0x78 or 8 bytes on either failure. |

## 3. Ranked exploitation chains

0. **K — PreviousMode zeroing (data-only gate bypass).** Zero `_KTHREAD.PreviousMode` (+0x232) via physical write; all subsequent `SeSinglePrivilegeCheck(..., RequestorMode)` return TRUE, enabling the whole driver surface (and skipping Nt* user-pointer probes) without tokens. Also unlocks `0x245C` callback / SSDT / HalDispatchTable paths. Needs kernel write (use 0x2450/0x2454 or 0x248C+0x201C); strong static evidence, dynamic validation recommended.
1. **A1 — Driver-only data-only token theft (primary).** Requires only SeAudit/SeSystemEnv (LocalService/NetworkService or XtuService). Steps: `0x2444` leak LSTAR -> nt base (RVA 0x3aec80); `0x244C` sel0 read MCHBAR; `0x2488` byte OUT to CF8/CFC (or ECAM via 0x248C+0x201C) to retarget MCHBAR (39-bit mask + 12 offsets); `0x2450` arbitrary physical read; locate `_EPROCESS`/System token (19041 offsets Token +0x4B8, Protection +0x87A); write token via `0x2454` (selectors {3,4,5,9,10,11}) or 0x248C+0x201C; restore. No kernel code patch, no helper driver. Status: emulator-proven end-to-end; live MCHBAR rebase proven; full real-VM physical scan pending.
2. **B1 — Transient gate patch + token swap (secondary).** `0x89FF248C+0x201C` patch `nt!SeSinglePrivilegeCheck` bytes `48 8b c4` -> `b0 01 c3`, use gate, restore; token swap proven on real 19041 WinPE. PatchGuard/HVCI caution: keep transient or target driver text; alternatively satisfy 199 SeSinglePrivilegeCheck call sites globally (EFI vars, boot entries, load driver, shutdown, time), inferred.
3. **C — DMA / MSI-X using rebased physical plane.** Enable bus master, reprogram BARs/descriptor rings (e1000/virtio/AHCI/XHCI/NVMe/HD-audio) or MSI-X table pointer for a DWORD write; bypass VT-d by clearing TE/root tables via physical R/W. Requires MCHBAR rebase or ECAM; pci-dma has full register/descriptor maps and QEMU plan.
4. **R — 0x2460 -> 0x2464 race arbitrary physical write / heap overflow.** Very powerful once HPET payload steered; no allowlist; race window 168/310 instructions in 0x201C path (other path); exact interleaving model proven in Unicorn; real-kernel probability to validate.
5. **D — MSR/syscall hijack / GS-base.** LSTAR not writable via allowlist; patch `.rdata` allowlist entry (RVA 0x41A0) via physical write, then 0x2424/0x2440 LSTAR write -> user stub; or use allowlisted TSC/MISC_ENABLE/power for clock/feature attacks; 0x2444 gives KASLR/KPCR/TEB. KPTI shadow RVA 0x995180.
6. **E — Shaped pool overflow.** Cache-aligned `'Io  '` SystemBuffer raw block model (B=align16(N+0x50), slack 0x10..0x40); prime HPET with 0x248C+0x201C/0x2464, choose N/selector to overwrite next block's POOL_HEADER with crafted PreviousSize/BlockSize/PoolType/PoolTag; skip/consume/split primitives; also 0x2460 overflow itself is Info-sized user overrun.
7. **F — Firmware/SMM/SPI/persistence.** 0xB2 SMI + SMRAMC open + SMRAM patch; SPI HSFSTS flash rewrite after BIOSWE; ACPI NVS/ESRT/EFI vars; BootGuard IBB-only bypass; CMOS/RTC (0x70/0x71) persistence; TCO watchdog; IOAPIC/xAPIC IPIs. Unicorn proof + **live QEMU q35/SeaBIOS SMM proof PASS** in firmware-smm: driver-only chain read ECAM 0xB0000000, SMRAMC 0x9D=0x0A, ESMRAMC 0x9E=0x38, PMBASE 0x600; wrote 0x4A to open SMRAM; patched SMI entry 0xA8000 with a 16-bit stub at 0xA9000; closed SMRAM; triggered OUT 0xB2; reopened and observed SMM-written marker 0x42 at SMRAM 0xB0000.
8. **G — Hardware effects / side channels.** TSC/QPC/HPET main-counter skew (0x2424/0x2440 MSR 0x10, 0x201C at 0xFED000F0, RTC), voltage/turbo/power MSRs (OC mailbox 0x150 voltage encoding, 0x1AD-1AF, 0x610/638/640, MISC_ENABLE XD/turbo/EIST/MWAIT off), 0x2444 timing/DPC oracle, LAPIC/IOAPIC MSI/NMI/SMI, thermal damage/DoS.
9. **H — Sibling XtuAcpiDriver (`\\.\AcpiCtl`) surface.** Same weak gate; 17 IOCTLs; 0x222034 CDRD and 0x222038 CDWR pass attacker DWORDs into ACPI firmware; possible ACPI package length/uninit bugs. iccwdt.sys SYSTEM-only key-gated watchdog. XtuService LocalSystem WCF named pipes / DriverWrapper confused deputy.

## 4. Corrections to prior report / catalogue

- `0x2424`/`0x2440` are NOT arbitrary/full MSR writes: 46-entry allowlist enforced; only 0x150 command filter skipped; 0x2440 mask is caller-chosen, not unconditional all-CPU.
- `0x2460` input is `{u32 HPET selector among 12 exact bases, u32 size}` and reads MMIO into SystemBuffer; not an input memcpy. `0x2464` writes to 4 exact bases; not generic HPET register file.
- `0x2018` is write-then-readback; pure RAM read false; use 0x2450 (MCHBAR rebased) or 0x2460 (limited bases). `0x2018` also has >0xC00 mapping overflow.
- `0x242C` returns `MmGetPhysicalAddress(transfer buffer)` and a mode flag, not cached PA (except cached path behavior).
- `0x2420` fault leak is constant `0x15`, not arbitrary stack.
- 19041.1 zero-fill neutralizes 0x2448/0x2484/0x2488 tails (unless OutLen<=InLen/reused pool); `0x2018` 6-byte slack read is zero-fill-proof.
- `0x2454` selector bug; `0x2458` sel0 dead; `0x245C`/`0x248C`/`0x2464`/`0x2460` Info>OutLen; `0x2454`/`0x2464`/`0x2484` alloc leaks; PCI failures ignored.
- `0x2018`/`0x201C` OUT side effect: port=Request[4] (0..255), value=Request[5].
- Device SDDL default open to Everyone; standard users need enabled SeAudit or SeSystemEnv; AppContainer LowBox fails CreateFile.
- Numeric version is 6.5.1.4 (`0x06050104`); StringTable says 6.5.4.1.
- Both iocbios2.sys payloads code-identical; modern install uses 38064B copy with auth hash `BDEB3662...`; DIRID 16425 = SysWOW64 (not ProgramData).
- All 8 non-MSR `__except` filters dead; fault -> bugcheck 0x1E.

## 5. Per-agent report index

| Agent | Report | Main contribution |
|---|---|---|
| architecture-chains | findings.md | 6 chain families, new proofs, mitigation matrix, recommendations |
| byovd-persistence | findings.md | blocklist/catalog/signing, EFI/BCD/test-signing, 199 SeSinglePrivilegeCheck sites |
| driver-extension-surface | findings.md | XtuAcpiDriver \\.\AcpiCtl weak gate + 17 IOCTLs, iccwdt, XTU service/WCF |
| dynamic-qemu-runner | findings.md | live WinPE QEMU proofs (CMOS/CFC/MCHBAR/0x2444/MSR/0x2460/PTE) |
| emulator-fuzzer | findings.md | 15,732-case sweep; new bugs/alloc/status families |
| exception-filter-bugs | findings.md | 10 SEH scopes, dead filters, bugcheck 0x1E, 0x2420 constant |
| firmware-smm | findings.md | SMRAM/SPI/ECAM/SMI/BootGuard/EFI-variable persistence design + live proof |
| hardware-effects | findings.md | clocks/voltage/thermal/CMOS/ports/IOAPIC/LAPIC/TCO effects |
| hpet-oc-mailbox | findings.md | 0x2460/0x2464 tables/limits, LAPIC span, HPET priming, OC mailbox |
| ioctl-cartographer | findings.md | 22-IOCTL surface map, zero-fill/Info overruns, 0x2454/0x2458 bugs |
| ioport-weaponize | findings.md | single-byte OUT wire format; QEMU ports/CMOS/S5/CF9/CFC; SPI/SMM chains |
| kernel-targets | findings.md | 19041.1 RVA/struct map, SSDT/HalDispatchTable/ci targets, live cross-check |
| microarch-sidechannel | findings.md | 0x2444 DPC timing oracle, TSC/PMU/HPET side channels |
| msr-weaponize | findings.md | real WinPE 0x2444 leaks; allowlist, 0x150 bypass, MSR recipes |
| pci-dma | findings.md | MCHBAR offsets, PCI config model, DMA/MSI-X maps, IOMMU |
| phys-write-weaponize | findings.md | rebased physical R/W chain, mapping safe-window correction, PTE/PML4 |
| physical-read-primitive | findings.md | 0x2450/0x2460/0x2018 read semantics, complete KASLR->phys chain |
| pool-leaks-2018 | findings.md | zero-fill-proof 0x2018 slack read, SMIR recycle KASLR leak, 0x242C |
| pool-overflow-2460 | findings.md | cache-aligned block model, POOL_HEADER crafting, HPET priming |
| race-unknown1b8 | findings.md | Unknown1B8 allocator mismatch, 0x2460->0x2464 TOCTOU, cache race |
| static-bug-audit | findings.md | ranked integer/length/alloc/status bugs, exact line/RVA refs |
| unprivileged-gate | findings.md | live device SDDL, token/gate semantics, reachability |
| variant-diff | findings.md | two payload variants, Authenticode hashes, install paths/catalogs |
| verifier | findings.md | verification matrix, corrections, peer spot-checks |
| wow64-x86 | findings.md | no x86 driver; WoW64 wire path; 32-bit PA truncation; LowBox |
| mitigations-bypass | findings.md | KASLR/mitigation matrix, PatchGuard/HVCI/CET/SMEP/DSE recipes |

## 6. Open experiments / recommended next steps

1. Complete the live A1 chain in QEMU: MCHBAR write + restore (`0x2488` CF8 latch), physical scan for `_EPROCESS`, token swap; verify across Win10/11.
2. Validate HVCI/VBS/PatchGuard behavior dynamically (data-only vs transient text patch; driver text KPP).
3. Real Intel silicon test for CFC byte writes, MCHBAR restore, MSR 0x150/0x199/0x610/0x774, MISC_ENABLE XD/turbo, SPI/SMM (QEMU lacks many registers).
4. Real-kernel probability test for 0x2460->0x2464 race; confirm arbitrary physical write bypass; **live forged-free/pool-overlap execution** (emulator-proven; QMP layout now measured) and **live PreviousMode gate bypass** remain the top open proofs. Host QEMU competition has ended, so the ready generic WinPE harness (`dynamic-qemu-runner` build/winpe_exp_crlf.iso + IOCEXP.EXE/PORTHELP.SYS) can close T6-T8.
5. ACPI firmware semantics of XtuAcpiDriver CDRD/CDWR and XtuService WCF pipe DACL/confused deputy.
6. Full shaped-pool exploitation with 0x2460 HPET-controlled payload and cache-aligned headers.


## 7. Live weaponization implementation (2026-12-27)

`weaponized_exploit/ioc_weaponize.c` (built `.exe`) ran on WinPE 19041.1/QEMU with **failures=0** (`weaponized_exploit/HAVOC_RESULT.txt`, `run21/HAVOC.TXT`):
- `0x2488` CMOS single-byte OUT write/readback/restore.
- `0x2444` live LSTAR/CSTAR KASLR break + KPCR/TEB leaks.
- MCHBAR rebase + `0x2450`/`0x2454` read/write of System `_EPROCESS.Token` and kernel text patch (`SeSinglePrivilegeCheck` `48 8b c4` → `b0 01 c3`, verified restored).
- **Live data-only token escalation:** custom-SID child EPROCESS token overwritten with System token via `0x2454`; resumed child reported S-1-5-18 and exited 0.
- **Live PreviousMode gate bypass:** KPCR→CurrentThread→KTHREAD.PreviousMode(+0x232)=0 written via `0x2454`; with SeAudit+SeSystemEnvironment disabled, `0x2420` succeeds (ok=1 err=0) and restores.
- `0x2018` pool slack leak probe.

New operational caveat from live runs: `MmMapIoSpace` can fail (`STATUS_INSUFFICIENT_RESOURCES` / `0xC0000001`) for physical ranges containing active page-table page(s). Observed: `maptest`/PhysHelper read failed for CR3 page `0x20292000` and adjacent `0x20293000` while `0x20291000` succeeded; `0x2450` windows including those pages return err=31. Workarounds: use `PhysHelper FINDPROC`/`SCAN` on data pages, helper `MmGetPhysicalAddress` (fixed PortHelper `0x930`), or short `0x248C+0x201C` writes (≤4 GiB). A corrected `porthelper_fixed.sys` (method-buffered `PA` IOCTL using `MmGetPhysicalAddress`) and full playbook are in `weaponized_exploit/`.
