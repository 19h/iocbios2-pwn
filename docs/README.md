# Docs

The README gives you the short version. These files are the reference shelf.

Start with [EXPLOIT_CHAIN.md](EXPLOIT_CHAIN.md), then read
[ARCHITECTURE.md](ARCHITECTURE.md). The chain document follows
`ioc_weaponize.c` from opening the device to restoring MCHBAR, with the exact
IOCTL requests, offsets, and log lines along the way. The architecture document
explains why those requests behave the way they do: the gate, the buffered-I/O
model that turns a bad `Information` value into a buffer overrun, the
DeviceExtension fields, the selector tables, and the 19041.1 kernel offsets.

When you need to check a particular claim, use:

- [IOCTL_REFERENCE.md](IOCTL_REFERENCE.md) for every handled IOCTL, its input
  and output layout, its length checks, and its known bugs.
- [VULNERABILITIES.md](VULNERABILITIES.md) for the bug catalogue, with proof
  labels and links to the reports and logs.
- [VERIFICATION.md](VERIFICATION.md) for the difference between "ran on a real
  kernel", "ran in Unicorn", and "looks right in disassembly", plus the values
  from the live runs and the list of caveats.
- [RESEARCH_SYNTHESIS.md](RESEARCH_SYNTHESIS.md) for a tour of the 26 research
  reports and the open questions.
- [REPRODUCTION.md](REPRODUCTION.md) for builds, emulator probes, manual QEMU
  commands, and ISO rebuild notes.
- [PROVENANCE.md](PROVENANCE.md) for where each file came from, hashes, and the
  normalization decisions. If a fact in the old report conflicts with anything
  here, the correction is recorded at the bottom of `VULNERABILITIES.md` and
  the provenance notes explain why.
