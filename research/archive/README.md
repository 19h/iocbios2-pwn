# Archive

[`original-exploitation-report.md`](original-exploitation-report.md) is the
report that started this. It covers the first working chain: the weak gate, the
signature scan for `nt!SeSinglePrivilegeCheck`, the `B0 01 C3` patch, the custom
low-privilege token, the `_EPROCESS.Token` swap, the SYSTEM-only registry key,
the verify child, and the restoration. Its live log is
[`../../evidence/legacy/iocresult_havoc.txt`](../../evidence/legacy/iocresult_havoc.txt).

Read it for the story and the original proof excerpts. Do not treat it as the
final word on the driver's behavior. Later work corrected a handful of
mechanisms:

- `0x2424` and `0x2440` enforce the MSR allow-list; only `0x2444` bypasses it.
  `0x2440` also takes a CPU mask.
- `0x2460` copies HPET MMIO bytes into the SystemBuffer. It does not copy input
  data. Priming HPET is what shapes the overflow.
- `0x2450` and `0x2454` are the real physical-memory helpers once MCHBAR is
  rebased. `0x2454` writes only selectors `{3, 4, 5, 9, 10, 11}`, and `0x2458`
  selector 0 is dead.
- `0x2018` writes first and then reads back. It is destructive on RAM.
- `0x242C` returns the low 32 bits of the last transfer buffer's physical
  address, not the cached `0x248C` address.
- A faulting `0x2420` read returns `0x15`, not a stack pointer.
- Windows 10 19041.1 zero-fills `SystemBuffer[InLen:OutLen]`, which makes the
  old large tail leaks zero in the usual case.
- The runtime version is `6.5.1.4`; the PE strings say `6.5.4.1`.
- Eight non-MSR exception filters are dead because they compare the exception
  code with `1`.

The full corrected list is at the bottom of
[`../../docs/VULNERABILITIES.md`](../../docs/VULNERABILITIES.md#corrections-to-older-material).
The archived report is unedited.
