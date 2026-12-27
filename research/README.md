# Research

This is the working archive from the 2026 `iocbios2.sys` weaponization study.
Twenty-six specialist agents went at the driver from different angles, and
their reports are here alongside the consolidated write-up and the final live
suite notes.

The short version of what they found is in
[../docs/RESEARCH_SYNTHESIS.md](../docs/RESEARCH_SYNTHESIS.md). If you want the
practical recipes, start with [WEAPONIZATION_PLAYBOOK.md](WEAPONIZATION_PLAYBOOK.md);
if you want the executive summary and corrected primitive table, start with
[COMPILED_REPORT.md](COMPILED_REPORT.md).

The original pre-weaponization report is in
[archive/original-exploitation-report.md](archive/original-exploitation-report.md).
It is still worth reading for the first end-to-end token swap, but several of
its explanations were later corrected. The archive README lists them.

## Reports

### The device and its basic bugs

- [01. unprivileged-gate](agents/01-unprivileged-gate/findings.md) — live device
  SDDL, the exact `SeAudit`/`SeSystemEnvironment` gate semantics, which tokens
  hold the privileges, and why AppContainer tokens cannot open the device.
- [02. ioctl-cartographer](agents/02-ioctl-cartographer/findings.md) — the
  22-code IOCTL map, the 19041.1 buffered-I/O zero-fill rule, Information
  overshoots, and several selector and PCI bugs.
- [03. static-bug-audit](agents/03-static-bug-audit/findings.md) — a ranked
  read of the decompiled C and disassembly, with the emulator tests for each
  memory-safety and status bug.
- [04. emulator-fuzzer](agents/04-emulator-fuzzer/findings.md) — a 15,732-case
  sweep of the real driver code and the odd allocation and status paths it
  turned up.
- [05. exception-filter-bugs](agents/05-exception-filter-bugs/findings.md) —
  the complete SEH scope map, the eight dead filters that compare against `1`,
  and why a faulting `0x2420` read always returns `0x15`.

### Memory, pool and races

- [06. pool-leaks-2018](agents/06-pool-leaks-2018/findings.md) — turning the
  `0x2018` six-byte over-read into a zero-fill-proof slack read, and recycling
  `SMIR` DPC blocks to leak the driver image base.
- [07. pool-overflow-2460](agents/07-pool-overflow-2460/findings.md) — the
  cache-aligned `Io  ` SystemBuffer layout, HPET priming, and a concrete forged
  `POOL_HEADER` recipe for the `0x2460` overflow.
- [08. race-unknown1b8](agents/08-race-unknown1b8/findings.md) — the
  `Unknown1B8` allocator mismatch, the live `'Cont'` record leak, and the
  `0x2460` to `0x2464` TOCTOU that produces an arbitrary physical write.

### MSRs, hardware and I/O ports

- [09. msr-weaponize](agents/09-msr-weaponize/findings.md) — the real WinPE
  `0x2444` leaks, the complete 46-entry allow-list, the `0x150` filter bypass,
  and every useful MSR recipe.
- [10. hardware-effects](agents/10-hardware-effects/findings.md) — TSC, HPET,
  RTC, voltage, turbo, power limits, feature bits, SMI, APIC, watchdog and the
  rest of the hardware effects.
- [11. microarch-sidechannel](agents/11-microarch-sidechannel/findings.md) —
  using `0x2444` as a per-CPU DPC timing oracle, plus PMU, TSC and HPET side
  channels.
- [12. ioport-weaponize](agents/12-ioport-weaponize/findings.md) — the exact
  single-byte OUT wire format, live CMOS/CFC/APM/ACPI/reset proofs, and the
  SMM and SPI chains built on top of it.
- [13. pci-dma](agents/13-pci-dma/findings.md) — PCI config, MCHBAR rebase,
  DMA and MSI-X designs, IOMMU notes, and the q35 ECAM proof.

### Physical memory, firmware and kernel targets

- [14. physical-read-primitive](agents/14-physical-read-primitive/findings.md)
  — what `0x2450`, `0x2460`, and `0x2018` really read, the length sweeps, and
  the full physical-read chain.
- [15. phys-write-weaponize](agents/15-phys-write-weaponize/findings.md) —
  `0x248C` + `0x201C`, the exact mapping-overflow geometry, the rebased 39-bit
  write plane, and PTE/PML4 ideas.
- [16. hpet-oc-mailbox](agents/16-hpet-oc-mailbox/findings.md) — HPET selector
  tables, the LAPIC span, HPET priming, and Intel's overclocking mailbox.
- [17. firmware-smm](agents/17-firmware-smm/findings.md) — the live q35 SMRAM
  and SMI proof, SPI flash, ACPI tables, ESRT, EFI variables, BootGuard, and
  option ROMs.
- [18. kernel-targets](agents/18-kernel-targets/findings.md) — the 19041.1 PDB
  and struct map: token, PreviousMode, SSDT, HalDispatchTable, CI, and page
  tables.
- [19. mitigations-bypass](agents/19-mitigations-bypass/findings.md) — KASLR,
  PatchGuard, HVCI/VBS, Secure Boot, DSE, SMEP/SMAP, CET, CFG, ACG, and ETW-TI.

### Live validation, chains, and context

- [20. dynamic-qemu-runner](agents/20-dynamic-qemu-runner/findings.md) — the
  generic WinPE harness and the live proofs for CFC writes, CMOS, APM, ACPI,
  MSRs, HPET, CR4, and the CF8 latch fix.
- [21. architecture-chains](agents/21-architecture-chains/findings.md) — the
  full set of chain designs (A1, B0, B1, B2, B3, C, D, E, F, R), compared.
- [22. wow64-x86](agents/22-wow64-x86/findings.md) — 32-bit caller packing, the
  32-bit physical-address truncation, and the output-length bugs from a WoW64
  point of view.
- [23. variant-diff](agents/23-variant-diff/findings.md) — the two signed
  payloads are code-identical; here are the Authenticode hashes, catalog
  coverage, and MSI/INF install routing.
- [24. driver-extension-surface](agents/24-driver-extension-surface/findings.md)
  — `XtuAcpiDriver` and its `\\.\AcpiCtl` surface, `iccwdt.sys`, and the
  LocalSystem XTU service.
- [25. byovd-persistence](agents/25-byovd-persistence/findings.md) — signature
  and blocklist status, EFI/BCD persistence, the 199 `SeSinglePrivilegeCheck`
  call sites, and a red-team playbook.
- [26. verifier](agents/26-verifier/findings.md) — the independent audit that
  re-ran 25 checks and listed the original report's mistakes.
- [27. final weaponized suite](agents/27-final-weaponized/README.md) — notes on
  `ioc_weaponize.c`, the `run21` result, and the helper-oracle caveat.

## Reading the archive

Reports are copied verbatim from the research workspace. That means some of
them contain paths like `weaponization/msr-weaponize/` or `/Users/int/...`, and
their relative links refer to the old layout, not this repository. The facts
are normalized under `../docs/` and `../evidence/`; the mapping from old names
to new ones is in [../docs/PROVENANCE.md](../docs/PROVENANCE.md).

Not every scratch file mentioned in a report is bundled. The reports and the
curated proof logs are here; raw `.raw` disk clones and per-agent virtual
environments are not.
