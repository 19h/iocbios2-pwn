# Research Synthesis

This document synthesizes the 26 specialist reports in
[`research/agents/`](../research/agents/) and the consolidated
[`research/COMPILED_REPORT.md`](../research/COMPILED_REPORT.md). It records what
the research established beyond the original exploitation report, how the
threads fit together, and what remains open.

---

## 1. Method

The research combined four evidence sources:

1. **Static binary analysis** of `third_party/iocbios2.sys` (6.5.4.1), its
   decompilation, the 38,064-byte re-signed variant, and shipped XTU binaries.
   Tables and control flow were extracted directly from the binary.
2. **Windows kernel reference analysis** against `ntoskrnl_10.0.19041.1_x64.exe`
   and its public PDB (`ntkrnlmp.pdb` GUID `8CF5A3F0-4362-D657-F99E-7B13A5FF6E22`,
   age 1), plus `ci.pdb` for code-integrity targets.
3. **Unicorn emulation** of the actual driver code with mocked kernel imports
   and an explicit 19041 buffered-I/O/pool model (`ioc_emu.py` and enhanced
   copies). This gave deterministic coverage of boundary conditions, allocation
   failures, fault paths, races, and selector tables.
4. **Live WinPE 19041.1 / QEMU 11.1.2 TCG runs** with purpose-built user-mode
   probes and test-signed oracle drivers (`PhysHelper`, `PortHelper`). Live runs
   printed results to the FAT16 disk for extraction.

The independent `verifier` agent re-implemented boundary and claim checks (25/25
dynamic emulator checks and 12 static checks) and reconciled disagreements.

---

## 2. What the Research Established

### 2.1 The real primitive set is stronger and more constrained than first thought

The original report proved a reliable `SeSinglePrivilegeCheck` gate patch plus
`_EPROCESS.Token` swap using `0x248C` + `0x201C` (32-bit physical write). The
research established:

- `0x2444` is an **unrestricted per-CPU RDMSR oracle** (4 MSRs × up to 64 CPUs),
  not just a single leak. It breaks KASLR (LSTAR/CSTAR), leaks the current KPCR
  (`GS_BASE`), user TEB pointers (`KERNEL_GS_BASE`), STAR/SFMASK/EFER/APIC_BASE,
  and can serve as a timing oracle.
- `0x2450`/`0x2454` are **MCHBAR-relative physical read/write** helpers. Rebasing
  MCHBAR via byte OUT (`0x2488`) or ECAM (`0x248C+0x201C`) turns them into a
  driver-only **39-bit physical read/write plane**. `0x2450` is a true
  non-destructive read; `0x2454` writes only six of twelve selectors.
- `0x2018` is a **destructive write-then-readback**, not a physical read.
- `0x2484`/`0x2488` provide **arbitrary single-byte I/O-port OUT** (and
  `0x2018`/`0x201C` hide the same OUT side effect). There is no port IN.
- HPET access (`0x2460`/`0x2464`) is a general MMIO primitive over fixed bases;
  `0x2460` length can span to LAPIC and overflows the SystemBuffer.
- MSR writes are **not** arbitrary: a 46-entry allow-list applies to `0x2424`,
  `0x2440`, and `0x2430`; only the `0x150` OC-mailbox shape filter is skipped by
  `0x2424`/`0x2440`. A 4-byte data patch to the in-memory allow-list unlocks
  LSTAR or other MSRs without code modification.

### 2.2 New bug families

| Family | Findings | Proof |
|---|---|---|
| I/O-manager `Information` overshoot | `0x2464` (length), `0x2460` (length), `0x245C` (8, no OutLen), `0x248C` (4, no OutLen) → completion `memmove` past caller output buffer | Emulator + 19041 nt disassembly; live overruns/BSOD for `0x2460` |
| Mapping overflow | Cached `0x2018` and `0x201C` copy `size` bytes into a fixed `0xC00` mapping | Emulator |
| Pool overflow | `0x2460` copies unbounded HPET bytes into `max(InLen,OutLen)` SystemBuffer; cache-aligned `Io  ` raw block model developed | Live BSOD and user overrun; emulator; live pool-page QMP layout |
| TOCTOU / allocator race | `Unknown1B8` flag flip between contiguous allocation and cleanup; `0x2460`→`0x2464` overflow corrupts in-flight physical address/length | Emulator, interleaving model, live `'Cont'` record leak; full race pending |
| Dead SEH filters | Eight non-MSR filters compare exception code to `1`, so faults escape; `0x2420` fault value is constant `0x15` | Emulator + `.pdata`/`xdata` analysis + live BSOD |
| Selector logic bugs | `0x2454` selectors `{0,1,2,6,7,8}` return `0xC0000022`; `0x2458` selector 0 dead | Emulator + live selector 0 |
| Failure-path bugs | PCI HAL failures ignored; `0x2450`/`0x2454` base fallback; allocation-failure leaks and `NTSTATUS 0xE`; `0x2488` masks failure | Emulator |
| Disclosure caveats | 19041 zero-fill neutralizes old tail leaks; `0x2018` 6-byte slack read is zero-fill-proof; `0x242C` is a low32 PA echo | Emulator + live logs + nt disassembly |

### 2.3 Chain architecture

The `architecture-chains` report enumerated six chain families:

- **A1 — Driver-only data-only token theft (primary).** KASLR → MCHBAR rebase →
  physical scan → `_EPROCESS.Token` write → restore. No code patch, no helper in
  production. Physical-plane and full chain are emulator-proven; MCHBAR rebase
  and token R/W with oracles are live-proven; live no-helper scan pending.
- **B0 — Data-only gate bypass via `_KTHREAD.PreviousMode = 0`.** Static plus
  full live proof in `run21`: with gate privileges disabled, `0x2420` succeeds
  after the one-byte write.
- **B1 — Transient `SeSinglePrivilegeCheck` patch + token theft (secondary).**
  Fully live-proven in the original/baseline chain; keep patch transient for
  PatchGuard/HVCI.
- **B2 — Data-only callback hijack via `0x245C`.** `ExNotifyCallback` trigger is
  emulator-proven; a controlled callback-target requires corrupting callback
  data and handling CFG.
- **B3 — PTE/page-table alias.** Page-table writes can alter mappings without
  changing text bytes; supported by PTE/PML4 research and emulator chains.
- **C — DMA / MSI-X.** Rebased physical plane + PCI config enables bus-master
  descriptors, BAR programming, MSI-X table pointers, and IOMMU table clearing.
- **D — MSR / syscall hijack.** Allowed TSC/MISC_ENABLE/power writes immediately;
  LSTAR write becomes possible after allow-list patch.
- **E — Shaped pool overflow.** Cache-aligned pool layout and header-forging
  design for `0x2460`; live forged-free still pending.
- **F — Firmware/persistence.** SMM chain live-proven on q35; SPI flash, ACPI
  NVS/ESRT, EFI variables, CMOS, and BootGuard paths designed.
- **R — Race-augmented arbitrary physical write.** `0x2460`→`0x2464` TOCTOU.

### 2.4 Live environment discoveries

- Device SDDL: everyone can open; standard tokens still need `SeAudit` or
  `SeSystemEnvironment`.
- The live QEMU WinPE kernel has `CR4.UMIP = 1` and `LA57 = 0`; user `SGDT`/`SIDT`
  cannot be used as a KASLR shortcut.
- `MmMapIoSpace` can fail for physical ranges that include active page-table
  pages. In one run, reads at PA `0x20291000` succeeded while CR3 page
  `0x20292000` and adjacent `0x20293000` failed; `0x2450` windows containing
  those pages returned error 31. Practical fixes: 64 KiB windows avoiding
  page-table pages, `PhysHelper FINDPROC`/`SCAN`, or `PortHelper 0x930`
  (`MmGetPhysicalAddress`).
- QEMU i440fx needs a dword CF8 latch before CFC byte writes; q35 ECAM is a
  clean alternative for MCHBAR rebasing.
- QEMU TCG does not fully model TSC write, HPET write reset, or detailed MSR
  effects; real Intel validation remains recommended.
- QEMU q35 SMM proof: driver-only ECAM read, SMRAMC open, SMRAM patch, SMI
  trigger, and marker write all succeeded and were restored.

### 2.5 Identity and deployment

- Both payload variants (38,688 bytes variant A; 38,064 bytes variant B) are code
  identical. Modern Windows installs variant B via `xtucomponent.inf` /
  `pnputil` as demand-start service `XTUComponent`; pre-RS3 installs variant A
  via `InstallDriver.exe -s` as auto-start service `iocbios2`.
- Stable identity is the PE Authenticode SHA-256 `BDEB3662...` (also SHA-1
  `CE983C44...`), not file hash.
- The May 2026 Microsoft vulnerable-driver blocklist `10.0.29545.0` contains no
  `iocbios2` entry; the driver is WHQL/EV-signed, HVCI-clean, and W^X.
- IOCTL `0x2004` returns numeric `6.5.1.4` (`0x06050104`), while PE strings say
  `6.5.4.1`.

### 2.6 Wider XTU surface

`XtuAcpiDriver.sys` exposes `\\.\AcpiCtl` with the same weak gate and 17 IOCTLs
that pass attacker dwords into ACPI firmware. `XtuService.exe` is a LocalSystem
service that enables both gate privileges, opens both drivers, and exposes WCF
named pipes; it is a plausible confused-deputy path. `iccwdt.sys` is a
SYSTEM-only key-gated watchdog driver.

---

## 3. Report Index and Contribution

| # | Report | Main contribution | Proof style |
|---|---|---|---|
| 01 | [unprivileged-gate](../research/agents/01-unprivileged-gate/findings.md) | Live device SDDL, token/gate matrix, LocalService/NetworkService/XTU reachability, AppContainer edge | Live + static |
| 02 | [ioctl-cartographer](../research/agents/02-ioctl-cartographer/findings.md) | Definitive 22-code surface, 19041 buffered-I/O zero-fill/Info overshoot, selector and PCI bugs | Emulator + nt static |
| 03 | [static-bug-audit](../research/agents/03-static-bug-audit/findings.md) | Ranked memory-safety/status audit with line/RVA refs and T1–T11 emulator tests | Static + emulator |
| 04 | [emulator-fuzzer](../research/agents/04-emulator-fuzzer/findings.md) | 15,732-case sweep; new allocation/status/edge bug families | Emulator |
| 05 | [exception-filter-bugs](../research/agents/05-exception-filter-bugs/findings.md) | Complete SEH map, dead filters, bugcheck path, deterministic `0x15` fault value | Static + emulator + live BSOD |
| 06 | [pool-leaks-2018](../research/agents/06-pool-leaks-2018/findings.md) | Zero-fill-proof `0x2018` slack read, `SMIR` DPC block recycle → driver KASLR, `0x242C` correction | Emulator + pool model |
| 07 | [pool-overflow-2460](../research/agents/07-pool-overflow-2460/findings.md) | `Io  ` cache-aligned block model, HPET-primed payload, forged `POOL_HEADER` recipe, live QMP layout | Live + emulator + static |
| 08 | [race-unknown1b8](../research/agents/08-race-unknown1b8/findings.md) | `Unknown1B8` allocator mismatch, live `'Cont'` leak, `0x2460`→`0x2464` TOCTOU model | Emulator + live partial |
| 09 | [msr-weaponize](../research/agents/09-msr-weaponize/findings.md) | Complete 46-entry allow-list, real WinPE `0x2444` leaks, OC `0x150` filter bypass, MSR recipes | Live + emulator + static |
| 10 | [hardware-effects](../research/agents/10-hardware-effects/findings.md) | TSC/QPC/RTC/HPET timing, voltage/turbo/power MSRs, feature disablement, SMI/APIC/TCO effects | Static + emulator + relayed live |
| 11 | [microarch-sidechannel](../research/agents/11-microarch-sidechannel/findings.md) | `0x2444` per-CPU DPC timing oracle, PMU/TSC/HPET side channels, post-allowlist MSR control | Emulator + static |
| 12 | [ioport-weaponize](../research/agents/12-ioport-weaponize/findings.md) | Single-byte OUT wire format; live CMOS/CFC/APM/ACPI/reset/debugcon proofs; SPI/SMM chains | Live + bare-metal QEMU + emulator |
| 13 | [pci-dma](../research/agents/13-pci-dma/findings.md) | PCI config model, MCHBAR offsets/rebase, DMA/ MSI-X maps, IOMMU, q35 ECAM proofs | Live + emulator + static |
| 14 | [physical-read-primitive](../research/agents/14-physical-read-primitive/findings.md) | `0x2450`/`0x2460`/`0x2018` read semantics, length sweep, complete physical-read chain | Live + emulator |
| 15 | [phys-write-weaponize](../research/agents/15-phys-write-weaponize/findings.md) | `0x248C+0x201C` mechanics, mapping safe-window math, rebased physical R/W, PTE/PML4 chains | Emulator + live probe |
| 16 | [hpet-oc-mailbox](../research/agents/16-hpet-oc-mailbox/findings.md) | `0x2460`/`0x2464` tables and length limits, LAPIC span, HPET priming, OC mailbox (V0LTpwn-style) | Emulator + static |
| 17 | [firmware-smm](../research/agents/17-firmware-smm/findings.md) | SMRAM open/patch/SMI live proof, SPI/BIOSWE, ACPI/ESRT/EFI variables, BootGuard, option ROM | Live q35 + emulator + static |
| 18 | [kernel-targets](../research/agents/18-kernel-targets/findings.md) | 19041.1 PDB/struct/RVA map: token, PreviousMode, SSDT, HalDispatchTable, CI, page tables | PDB static + live cross-check |
| 19 | [mitigations-bypass](../research/agents/19-mitigations-bypass/findings.md) | KASLR, PatchGuard, HVCI/VBS, Secure Boot/DSE, SMEP/SMAP, CET/CFG, ACG, ETW-TI, recipes | Emulator + PDB static + live relay |
| 20 | [dynamic-qemu-runner](../research/agents/20-dynamic-qemu-runner/findings.md) | Reproducible WinPE harness, live CFC/CMOS/APM/ACPI/MSR/HPET/CR4/regs proofs, CF8 latch fix | Live QEMU |
| 21 | [architecture-chains](../research/agents/21-architecture-chains/findings.md) | Chain families A1/B0/B1/B2/B3/C/D/E/F/R, comparison matrix, mitigation analysis, recommendations | Emulator + live relay |
| 22 | [wow64-x86](../research/agents/22-wow64-x86/findings.md) | Wire packing for 32-bit callers, 32-bit PA truncation, Info/OutLen bugs, LowBox access | Emulator + live probe + static |
| 23 | [variant-diff](../research/agents/23-variant-diff/findings.md) | Two payload variants code-identical; Authenticode hash; WHQL catalog coverage; MSI/INF install routing | Static + inventory + emulator |
| 24 | [driver-extension-surface](../research/agents/24-driver-extension-surface/findings.md) | `XtuAcpiDriver` `\\.\AcpiCtl` map/weak gate, `iccwdt`, `XtuService` WCF boundary, caller contract | Static reverse engineering |
| 25 | [byovd-persistence](../research/agents/25-byovd-persistence/findings.md) | Blocklist/signature status, EFI/BCD/test-signing persistence, 199 gate call sites, red-team playbook | Live blocklist check + static + emulator |
| 26 | [verifier](../research/agents/26-verifier/findings.md) | Independent claim audit, 25/25 emulator checks, correction list, peer spot-checks | Independent emulator + static |
| 27 | [final weaponized suite](../research/agents/27-final-weaponized/README.md) | Live suite implementation notes, `run21` failures=0, helper oracle caveats | Live |

Supporting documents:

- [research/COMPILED_REPORT.md](../research/COMPILED_REPORT.md) — consolidated
  executive summary, corrected primitive table, ranked chains, corrections.
- [research/WEAPONIZATION_PLAYBOOK.md](../research/WEAPONIZATION_PLAYBOOK.md) —
  practical recipes and exact mechanics for every primitive.
- [research/archive/original-exploitation-report.md](../research/archive/original-exploitation-report.md) —
  original report, retained for provenance; use this repository's docs for
  corrected claims.

---

## 4. Proof Maturity Matrix

| Claim | Static | Emulator | Live 19041.1 | Notes |
|---|:---:|:---:|:---:|---|
| 22-code surface, all METHOD_BUFFERED, gate on 21 | yes | 25/25 checks | yes (gate probes) | Exact boundary matrix in `verification_matrix.md` |
| Device SDDL / standard-user opening | yes | n/a | yes | `gate_result.txt` |
| `0x2444` arbitrary RDMSR, LSTAR/KPCR/TEB | yes | yes | yes | `run21`, MSR report |
| `0x2488` byte OUT / CMOS / CFC / ACPI S5 / APM | yes | yes | yes | Multiple live runs |
| `0x2450`/`0x2454` + MCHBAR rebase physical R/W | yes | yes | yes | Token R/W and text patch live |
| Driver-only A1 chain (no helper oracles) | yes | yes | partial | MCHBAR step live; full no-helper live scan open |
| Token swap → SYSTEM | yes | yes | yes | Baseline and `run21` |
| `PreviousMode = 0` gate bypass | yes | yes | yes | `run21` live |
| Transient `SeSinglePrivilegeCheck` patch | yes | yes | yes | Baseline + `run21` read/write/restore |
| `0x2464` Info overrun | yes | yes | static only | Deterministic emulator + nt completion copy |
| `0x2460` overflow / BSOD / user overrun | yes | yes | yes | Live BSOD and 16-byte-stack overrun |
| Shaped pool header / live forged free | yes | yes | partial | QMP layout measured; forged free pending |
| `0x2018` destructive readback + mapping overflow | yes | yes | yes (destructive) | Slack probe live; mapping overflow emulator |
| `0x201C` mapping overflow | yes | yes | no | Emulator |
| `0x2454` selector bug | yes | yes | yes (sel 0) | Emulator all selectors; live selector 0 failure |
| `0x245C` no-OutLen + stale byte | yes | yes | no | Emulator + nt model |
| Dead SEH filters / bugcheck `0x1E` | yes | yes | yes (BSOD) | Exception report |
| `Unknown1B8` race / live probability | yes | yes | partial | `'Cont'` record leak live; rate pending |
| `0x2460`→`0x2464` TOCTOU | yes | yes | no | Model/emulator; live race pending |
| `0x2460` LAPIC span / long HPET read | yes | yes | yes | QEMU semantics caveat |
| SMM open/patch/SMI | yes | yes | yes (q35) | `qemu_havoc.txt` |
| SPI flash rewrite | yes | design | no | Hardware-dependent |
| MSR write effects (TSC/1A0/150/power) | yes | yes | partial | QEMU does not model all effects |
| DMA / MSI-X end-to-end | yes | partial | no | q35 PCI config proof only |
| `XtuAcpiDriver` ACPI commands | yes | no | no | Surface mapped; firmware semantics open |
| `XtuService` confused deputy | strings/INF | no | no | WCF pipe ACL/runtime check open |
| PatchGuard/HVCI interaction | yes | partial | no (WinPE) | Normal Windows dynamic test open |

---

## 5. Open Questions and Recommended Next Work

1. **Complete the live driver-only A1 chain** without `PhysHelper`/`PortHelper`:
   full physical RAM scan for own and System `_EPROCESS`, token swap, SYSTEM
   verification, and MCHBAR restore.
2. **Real Intel silicon validation:** CF8/CFC byte latch behavior, MCHBAR
   restore, MSR `0x150`/`0x199`/`0x610`/`0x774`, MISC_ENABLE effects, HPET
   masking/write behavior, SPI flash, SMM details.
3. **Live race measurement:** real-kernel probability for `Unknown1B8` and
   `0x2460`→`0x2464`; confirm the arbitrary 64-bit physical write by racing a
   known physical target.
4. **Live shaped pool exploitation:** forged `POOL_HEADER`, overlapping block
   allocation, and a controlled write to a chosen kernel object using HPET
   priming.
5. **Normal Windows validation:** PatchGuard/HVCI/VBS/CET behavior for data-only
   vs transient text patch; KVA-shadow base choice; secure-boot/DSE interactions.
6. **Sibling surface:** ACPI firmware semantics of `XtuAcpiDriver` CDRD/CDWR and
   `XtuService` WCF pipe ACL/confused-deputy reachability on a real Windows
   install.
7. **Real-hardware cache/DRAM side channels and hardware effects** (TSC skew,
   RAPL/power/voltage, thermal, watchdog/availability) beyond QEMU TCG.

---

## 6. How to Read the Archive

Each report in `research/agents/NN-slug/findings.md` is preserved verbatim from
the research workspace. Reports use their own original headings and may contain:

- paths relative to the original package (`../target`, `../../docs`, etc.);
- host-specific paths (mostly in reproduction command snippets);
- references to their own scratch artifacts that are not all copied into this
  repository.

The contributed facts are normalized in this repository's `docs/`,
[`evidence/`](../evidence/README.md), and
[`third_party/`](../third_party/README.md). Start from
[`research/README.md`](../research/README.md) for the full index.
