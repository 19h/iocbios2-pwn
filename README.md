# iocbios2.sys

A working exploit and research archive for Intel's IOC BIOS driver, version
6.5.4.1, on Windows 10 x64 build 19041.1.

`iocbios2.sys` is the kernel half of Intel Extreme Tuning Utility. It gives
user-mode tuning software direct access to MSRs, PCI config space, physical
memory, the HPET, and x86 I/O ports. To use any of that, a caller needs
`SeAuditPrivilege` or `SeSystemEnvironmentPrivilege`; the driver checks no
admin group and the device is open to Everyone. That gate is the whole security
boundary, and it is a low one. LocalService and NetworkService already hold
`SeAuditPrivilege`, and the installed XTU service runs as LocalSystem and holds
both.

Once through the gate, the driver leaks the kernel base, turns every write
primitive into a hardware primitive, and gets out of the way. Several bugs make
it worse: a pool overflow, user-buffer overruns, a mapping overflow, a race that
produces an arbitrary physical write, and an RDMSR call that reads whatever MSR
you ask for.

The payoff is simple: find `_EPROCESS.Token`, overwrite it with the System
token, and the calling process is SYSTEM. No kernel code patch is required.

## How it works, briefly

1. Open `\\.\iocbios2` from a token with `SeAuditPrivilege`.
2. Ask `0x2444` for LSTAR, CSTAR, GS_BASE, and KERNEL_GS_BASE. Subtract the
   known `KiSystemCall64` RVA and you have the kernel base and the current KPCR.
3. Use `0x244C` and the `0x2488` byte-OUT primitive to move the host bridge's
   MCHBAR register.
4. `0x2450` and `0x2454` now read and write physical memory through a 39-bit
   window. Find the System process and your own `_EPROCESS`, then copy the
   System token qword into your token field at `+0x4B8`.
5. Optionally zero `_KTHREAD.PreviousMode` at `+0x232` first. The next IOCTL
   then passes the privilege gate even with both gate privileges disabled.

The full version, including exact request bytes and the `0x2454` selector
landmine, is in [docs/EXPLOIT_CHAIN.md](docs/EXPLOIT_CHAIN.md).

## What actually ran

The final suite is [exploit/windows/ioc_weaponize.c](exploit/windows/ioc_weaponize.c).
Its canonical output is
[evidence/live-winpe/final-weaponized/HAVOC.TXT](evidence/live-winpe/final-weaponized/HAVOC.TXT),
from a Windows 10 19041.1 WinPE guest under QEMU 11.1.2 TCG. It ends with:

```text
=== RESULT: failures=0 ===
```

On that boot it proved, on the real kernel:

- `0x2488` can write a byte to CMOS and read it back through an oracle.
- `0x2444` leaks LSTAR and CSTAR, giving `nt_base = 0xfffff80659602000`.
- A rewritten MCHBAR makes `0x2450` / `0x2454` read and write arbitrary
  physical memory; both System and child `_EPROCESS.Token` fields round-tripped
  through it.
- The first three bytes of `nt!SeSinglePrivilegeCheck` were changed from
  `48 8b c4` to `b0 01 c3` through `0x2454`, then restored and checked.
- A suspended child with a made-up SID and two privileges had its token
  replaced with the System token. After resuming, the child saw `S-1-5-18` and
  exited 0.
- With `SeAuditPrivilege` and `SeSystemEnvironmentPrivilege` disabled, `0x2420`
  failed with 1314. Writing zero to `_KTHREAD.PreviousMode` made the next call
  succeed. The byte was restored afterwards.
- MCHBAR was put back to zero.

A second run made while assembling this repo also returned `failures=0`; its
log is in `evidence/live-winpe/replay/`. It booted at different addresses and
hit the known `MmMapIoSpace` page-table-page failure on the `PreviousMode`
window, so it used the implemented `0x248C` + `0x201C` fallback instead. That
was a useful accident: the fallback is now live-proven too.

One caveat up front: the live suite uses two test-signed oracle drivers,
`PhysHelper` and `PortHelper`, to locate `_EPROCESS` objects and translate a
handful of addresses. Every final kernel write and token write goes through
`iocbios2`. The no-helper chain is proven end to end in Unicorn, and its MCHBAR
step is proven live, but a complete live scan without the oracle drivers is
still on the to-do list.

## Run it

The repo itself carries no third-party binaries. Before running anything that
needs the driver or WinPE, download the six files listed in
[third_party/README.md](third_party/README.md) from the
[MEGA folder](https://mega.nz/folder/O9cjAT4T#PTW_jV0JRKsA9ISEy4RB_Q) or the
[transfer.it mirror](https://transfer.it/t/b7lafhExWShT) and drop them into
`third_party/` without renaming them. A local working copy may already have
them.

All three commands assume the repo root and no Windows machine.

```sh
# 1. Live exploit: boots WinPE in QEMU, injects the suite into a FAT image,
#    runs it, pulls HAVOC.TXT back out, and checks for failures=0.
./scripts/run_winpe.sh

# 2. Emulator proofs: 17 Unicorn probes against third_party/iocbios2.sys.
./scripts/test_emulator.sh

# 3. Offline checks: hashes, live-log assertions, BSOD/SMM proofs.
./scripts/verify_evidence.sh
```

The live run takes roughly 3 to 6 minutes under TCG and needs Python 3, QEMU,
and about 2 GB of free RAM. It writes its disk, QEMU log, and extracted log to
`.work/winpe-run/`. The `PhysHelper` child lookup is occasionally flaky on this
image, so the runner retries with a fresh disk up to three times by default
(`RETRIES=5 ./scripts/run_winpe.sh` to change that).

To rebuild everything with mingw-w64 and `osslsigncode`:

```sh
./scripts/build.sh
```

Then test your build with:

```sh
IOC_EXE=build/ioc_weaponize.exe ./scripts/run_winpe.sh
```

Details, manual QEMU commands, helper ABIs, and ISO rebuild notes are in
[docs/REPRODUCTION.md](docs/REPRODUCTION.md).

## The bugs, what they do, and how they were used

The driver is small enough that almost every bug leads straight into the
exploit chain. This section maps the interesting ones from "what is wrong in
the code" to "what an attacker gets" to "where it showed up in the
weaponization work". The `V-xx` numbers refer to the full entries in
[docs/VULNERABILITIES.md](docs/VULNERABILITIES.md).

### Getting in: the gate is not an admin check

`IocCallerHasAuditOrEnvironmentPrivilege` is just:

```c
SeSinglePrivilegeCheck(SeAuditPrivilege, RequestorMode)
|| SeSinglePrivilegeCheck(SeSystemEnvironmentPrivilege, RequestorMode)
```

The device object has no explicit security descriptor, and the effective SDDL
gives `Everyone` read and write access. So the only thing standing between a
normal user-mode process and the driver is one enabled privilege on the token.
`SeAuditPrivilege` is normally present in LocalService and NetworkService
tokens, and `SeSystemEnvironmentPrivilege` is held by administrators and
LocalSystem. A plain standard-user token can open the device and use `0x2004`,
then gets Win32 error 1314 on everything else. AppContainer and LowBox tokens
cannot open the device at all.

That makes the realistic starting point a service account or anything that can
borrow a service token. The shipped `XtuService.exe` is the obvious candidate:
it runs as LocalSystem, enables both gate privileges, and opens
`\\.\iocbios2` and `\\.\AcpiCtl`. Its WCF endpoints may make it a confused
deputy for local users, though the pipe ACLs were not dynamically tested. On
the lab side, the research built custom primary tokens with only
`SeAuditPrivilege` and `SeChangeNotifyPrivilege` to prove the gate is the only
requirement (`V-01`, `V-02`, `V-22`).

Once a caller is inside, the gate can be bypassed in two ways so that the gate
privileges can be dropped. The first is the original three-byte patch to
`nt!SeSinglePrivilegeCheck`: `48 8b c4` becomes `b0 01 c3` (`mov al, 1; ret`).
The second is data-only: write zero to `_KTHREAD.PreviousMode` at `+0x232`.
The next `NtDeviceIoControlFile` builds its IRP with `RequestorMode =
KernelMode`, and `SePrivilegeCheck` returns true immediately for kernel mode.
The live suite uses the second method and proves it with both gate privileges
disabled (`V-01`, `V-15`).

### Reading the CPU: `0x2444` is an unrestricted MSR oracle

`0x2444` takes a CPU mask and four MSR indices, reads each nonzero MSR on each
selected CPU, and returns them in a 0x818-byte matrix. The dispatcher checks
the 46-entry allow-list first, but then throws away the result and overwrites
the status with success and `Information = 0x818`. The allow-list does not
matter for reads.

That gives four useful things in one call:

- **KASLR is dead.** `LSTAR` (`0xC0000082`) points at `KiSystemCall64`, so
  `nt_base = LSTAR - 0x3AEC80`. `CSTAR` points at `KiSystemCall32`, which
  cross-checks the base. If KVA shadow is active, the target is
  `KiSystemCall64Shadow` at RVA `0x995180` instead.
- **The current KPCR is handed over.** `GS_BASE` (`0xC0000101`) is the
  per-CPU kernel GS base while the DPC runs.
- **A user TEB pointer comes along.** `KERNEL_GS_BASE` (`0xC0000102`) points
  at the interrupted thread's user-mode GS base.
- **Everything else is readable too.** STAR, SFMASK, EFER, `APIC_BASE`, debug
  and PMU MSRs, hypervisor MSRs, and a per-CPU timing signal if slot 0 is set
  to the TSC MSR `0x10`.

The exploit uses the first two in every chain. The live run derives
`nt_base = 0xfffff80659602000` from LSTAR and checks it against CSTAR. The
`KERNEL_GS_BASE` leak is enough to locate user-mode memory from kernel context,
which matters if you are trying to find a user buffer's physical page without
an oracle. The timing use is documented in the side-channel report: each call
runs its reads in a DPC, so the returned timestamps and per-CPU completion mask
give a sampling oracle for cross-CPU scheduling and MSR latency (`V-15`).

### Writing the CPU: a small allow-list with a wide side door

MSR writes are more restricted than the original report claimed. `0x2424`,
`0x2440`, and `0x2430` all check a 46-entry table at driver RVA `0x41A0`.
`0x2424` and `0x2440` skip only `IocOcMailboxRequestIsAllowed`, which checks the
shape of commands sent to the overclocking mailbox on MSR `0x150`. `0x2440`
also takes a CPU mask rather than blasting every CPU. For MSR `0x150`, `0x2424`
and `0x2440` accept all 720 command triples while `0x2430` accepts only 116.

Even inside that list there is enough to do damage: TSC (`0x10`), the
`IA32_MISC_ENABLE` feature bits (`0x1A0`; XD, turbo, EIST, MWAIT, prefetch),
performance counters, HWP, turbo limits (`0x1AD` to `0x1AF`), power and thermal
limits (`0x610`, `0x638`, `0x640`), uncore ratio (`0x620`), and the OC voltage
mailbox. Writes can skew the clock, change power and thermal behavior, or turn
off CPU features.

The allow-list itself is just data. Patching one dword in the in-memory table
adds any MSR you like, after which `0x2424` or `0x2440` can write LSTAR,
SFMASK, `KERNEL_GS_BASE`, or anything else. That was proven in the emulator by
changing the first entry to `0xC0000082` and watching `0x2424` write LSTAR;
it needs only a four-byte physical write to the driver image, not a code patch.

Two fault-handling bugs sit on top of this. If `RDMSR` fails inside `0x2440`'s
read-modify-write path, the DPC still issues `WRMSR` with an uninitialized
stack qword, so the target MSR receives stack garbage. If the allowed `0x2420`
read faults, it returns success with an uninitialized qword that happens to
alias the gate helper's stack slot holding the `SeAuditPrivilege` LUID. On this
build that value is always `0x15`. It is an MSR-existence oracle, not a kernel
pointer leak (`V-09`, `V-16`).

### Turning a tuning driver into a physical-memory engine

This is the part that turns the exploit from a neat proof into a general kernel
write.

`0x2450` and `0x2454` do not take a physical address directly. They read the
64-bit host-bridge register at PCI config `00:00.0 + 0x48` (MCHBAR), mask it
with `0x7FFFFF8000`, and add one of twelve fixed offsets. On their own they are
crippled: `0x2450` reads all twelve offsets, `0x2454` has a control-flow
fallthrough so only selectors `{3, 4, 5, 9, 10, 11}` actually write, and
`0x2458` selector 0 is dead.

The obvious next move is to rewrite MCHBAR. `0x244C` reads the register.
`0x2488` emits a single byte OUT to any 16-bit I/O port, so four writes to
`0xCFC..0xCFF` change a PCI config dword after latching the address in `0xCF8`.
On q35, writing the ECAM dword at `0xB0000048` through `0x248C` + `0x201C`
does the same thing without I/O ports. Once MCHBAR points where you want, pick
`base = align_down(pa - selector_offset, 0x8000)` and `0x2450` or `0x2454`
gives you a physical read or a read-modify-write at any 39-bit address. The
driver maps through `MmMapIoSpace(MmCached)`; 64 KiB chunks stay on the
`MiReserveSystemPtes` fast path and are reliable, while larger requests can
fail under PTE fragmentation.

The live suite uses exactly this:

1. Save MCHBAR through `0x244C`.
2. Rebase it with PortHelper's dword `CF8` latch plus `0x2488` CFC byte writes.
3. Read the System process `_EPROCESS.Token` at `+0x4B8` with `0x2450` and
   write it back with a selector-3 `0x2454` read-modify-write.
4. Find `nt!SeSinglePrivilegeCheck` by signature, overwrite its first three
   bytes, verify, and restore.
5. Overwrite a suspended child's `_EPROCESS.Token` with the System token and
   resume it.
6. Restore MCHBAR to zero.

Every step above has a matching log line in the canonical run. There is also a
simpler 32-bit path that the original exploit used: `0x248C` stores a cached
physical address, and `0x201C` writes bytes to it through a fixed `0xC00`
mapping. It cannot reach above 4 GiB and leaves the cached flag set for the
rest of the driver's life, but it is enough to swap a token when `_EPROCESS`
lands below 4 GiB. It is also the fallback in `ioc_weaponize.c` when
`MmMapIoSpace` refuses a 32 KiB window containing an active page-table page.

`0x2018` looks like the read version of that pair but is not. It writes the
request data into the target mapping first, fires its hidden byte OUT, then
copies the mapping back. Reading RAM with `0x2018` overwrites it. In cached
mode, both `0x2018` and `0x201C` copy the request length into a fixed `0xC00`
mapping, so a larger request writes past the requested region. The safe size is
`npages*0x1000 - (PA & 0xFFF)`, which works out to `0xC00..0x1BFF` depending on
the page offset; page-aligned memory has a full `0x1000` safe bytes. If the next
system-PTE page is mapped, the overflow quietly corrupts it. If it is not, the
fault escapes the dead exception handler and bugchecks (`V-05`, `V-06`, `V-08`,
`V-10`, `V-11`, `V-19`).

### Breaking the pool and the caller's buffer

`0x2460` is the loudest bug in the driver. It accepts one of twelve HPET
addresses and a 32-bit length, maps that physical range, and copies `length`
bytes into the I/O manager's SystemBuffer. The SystemBuffer was allocated for
`max(InLen, OutLen)`, but the handler only checks that both are at least 8
bytes. It never compares `length` to the buffer size. Two things go wrong at
once:

- **Kernel pool overflow.** With `InLen = OutLen = 8` and `length = 0x4000`,
  the driver writes 16 KiB of HPET MMIO bytes over the nonpaged pool. On QEMU
  this reliably produces `PAGE FAULT IN NONPAGED AREA`. The overflow bytes are
  not arbitrary input, but Intel HPET registers can be primed first through
  `0x2018`, `0x201C`, or `0x2464`, so the content can be shaped. The research
  modelled the 19041.1 `Io  ` cache-aligned SystemBuffer (`B = align16(N + 0x50)`,
  with a 0x40-aligned return pointer and a variable pad) and designed a forged
  `POOL_HEADER` that turns a free into an overlapping block. The layout was
  measured on the real QEMU pool page; the full forged-free execution is still
  emulator work.
- **User-buffer overflow.** The handler sets `Information = length`. The I/O
  manager's completion path copies `Information` bytes into the caller's buffer
  without clamping to `OutLen`. With `OutLen = 8`, a caller sees `0x300` bytes
  written into a buffer sized for 8, or a 16-byte stack variable in the live
  probe. A one-megabyte length with an 8-byte output buffer bugchecks `0x50`.
  This is the bug you would aim at a privileged service that issues `0x2460`
  with a small fixed output buffer.

`0x2464` has the same unclamped `Information` mistake without the pool
overflow. It requires only `OutLen >= 4` and then reports `Information = length`
on success. Bytes 4 onward of the output are the attacker-supplied request
bytes, so a caller that passed a 4-byte variable gets an arbitrary-length
overwrite controlled by the input. It does not corrupt kernel memory by
itself, but it is a deterministic user-mode memory corruption primitive against
the calling process.

`0x245C` checks no output length at all and reports `Information = 8`. With
`InLen = 7` and `OutLen <= 7`, the completion copy writes one byte past a
7-byte buffer; that byte comes from the cache-aligned slack and can be
non-zero even on Windows 10 19041.1. `0x248C` similarly reports `Information = 4`
with no `OutLen` check, letting `OutLen = 1..3` overflow by 1–3 bytes. On the
allocation failure paths, `0x2484` leaks whichever of its two pool blocks was
not freed, `0x2488` hides the failure behind success, and `0x2454` / `0x2464`
return the positive NTSTATUS `0xE` while leaking the first block (`V-03`,
`V-04`, `V-07`, `V-12`).

### Hardware is part of the attack surface

`0x2484` and `0x2488` each execute exactly one `out %al,(%dx)` on the BSP at
`DISPATCH_LEVEL`. Port is a 16-bit value at request offset `+4`; value is a
byte at `+6`. There is no IN instruction anywhere in the driver, which is why
the lab uses PortHelper for readback. The hidden OUT in `0x2018` and `0x201C`
is even narrower: 8-bit port from request byte 4 and value from byte 5.

That single-byte OUT is enough for real hardware control. The live runs use it
for CMOS RTC writes (`0x70`/`0x71`), PCI config writes (`0xCF8`/`0xCFC`), APM
SMI commands (`0xB2`), ACPI sleep state (`PM1_CNT` at `0x604`/`0x605`), the
`0xE9` debug console, and reset paths. The report maps the rest: SPI flash
write-enable and HSFSTS programming, TCO watchdog arming, SMBus, Super I/O,
laptop EC, PIC/PIT/DMA, and SMM entry. The q35 SMM chain was run live: open
SMRAM by writing `0x4A` to the host-bridge `SMRAMC` register, patch the SMI
entry at `0xA8000` to jump to a 16-bit stub, close SMRAM, ring the SMI through
port `0xB2`, then reopen SMRAM and find the marker `0x42` written by the SMM
handler. That is ring -2 code execution from a driver that was only supposed
to tune clocks.

`0x2460` and `0x2464` cover the HPET side. `0x2460` reads an arbitrary length
from its fixed bases; `0x101000` bytes from `0xFED00000` reaches the xAPIC page
at `0xFEE00000`, and the i440fx sweep read 16 MB without complaint. `0x2464`
writes an arbitrary length to four HPET bases, which is enough to program timer
configuration, comparators, and the FSB MSI route. That gives interrupt
injection, timing manipulation, and the HPET-priming step used to shape a
`0x2460` pool overflow. On real silicon, register masking and timer behavior
still need to be checked (`V-18`, `V-20`).

### Races, dead handlers, and swallowed errors

The `Unknown1B8` race is a state bug with a memory-safety consequence. `0x248C`
sets the cached-path flag before storing the physical address, and
`0x2018`/`0x201C` check that flag again during cleanup. If a `0x248C` lands
while a contiguous allocation is in flight, cleanup calls `MmUnmapIoSpace` on
memory that came from `MmAllocateContiguousMemory`, leaking pages and a stale
`'Cont'` pool hash record. The live run saw the `'Cont'` record.

The more useful race is between `0x2460` and `0x2464`. `0x2464` sizes its
second pool block from the input length, then reads the physical address and
length back out of pool memory after allocation. A concurrent `0x2460` with a
small SystemBuffer and a large `length` can overflow into that in-flight
`0x2464` block. If it replaces the cached length, the later copy becomes a pool
overflow; if it replaces the physical-address qword, `IocWritePhysicalRange`
uses the raced address and turns the four-entry HPET allow-list into an
arbitrary 64-bit physical write. The interleaving model and emulator cover it;
the real-kernel race probability is still open (`V-14`).

Eight of the driver's ten SEH scopes are broken in a different way. Their
filters compare `ExceptionRecord->ExceptionCode` against the constant `1`
instead of `STATUS_ACCESS_VIOLATION` (`0xC0000005`). Only the two MSR handlers
use a working `__except(1)`. A fault in the mapped physical read/write paths
therefore escapes into `__C_specific_handler`, which does not find a matching
handler and bugchecks instead of recovering. That turns an invalid physical
address into a reliable crash (`V-13`). On top of that, the PCI helpers ignore
`HalGetBusDataByOffset` and `HalSetBusDataByOffset` failures. `0x244C` can
return success with stale bytes, and `0x2450`/`0x2454` fall back to deriving a
base from request bytes when the config read fails (`V-11`).

### Disclosure, and what the old report got wrong

The live 19041.1 I/O manager zeroes `SystemBuffer[InLen:OutLen]` whenever
`OutLen > InLen`. That kills the old multi-kilobyte tail leaks from `0x2448`,
`0x2484`, `0x2488`, and the usual `0x245C` shape. The leak that survives is the
`0x2018` six-byte over-read. Request `InLen = 7` and `OutLen = size = 0x20`,
and the readback includes bytes beyond the seven input bytes. Because the
SystemBuffer is cache-aligned, those bytes sit in the block's own slack; reusing
a freed block with the right size class leaks whatever was there, including
kernel pointers. Recycling `SMIR` DPC blocks through the buffer leaks
`KDPC.DeferredRoutine = iocbios2!IocWritePortForPhysicalReadDpc` at RVA
`0x3030`, which gives the driver image base even when the physical plane is not
available yet. The live suite's `0x2018` S=0x38 probe prints non-zero slack
bytes in the canonical log, and the emulator pool model shows the full recycle
path.

Two other old claims are now retired. `0x242C` is not the cached `0x248C`
address: it returns the low 32 bits of `MmGetPhysicalAddress()` for the last
transfer buffer plus a mode dword, and is zero after `0x248C` alone. Faulting
`0x2420` does not leak a kernel pointer; it returns `0x15`. The practical
disclosures are `0x2444` for KASLR and KPCR, the `0x2018` slack read for pool
pointers and the driver base, and `0x242C` as a weak contiguous-allocator PA
oracle (`V-17`, `V-21`).

### How the pieces were combined

| Chain | Primitives | What it achieves | Proof |
|---|---|---|---|
| Live `ioc_weaponize` suite | `0x2444`, MCHBAR rebase, `0x2450`/`0x2454`, token overwrite, `PreviousMode`, text patch | Custom SID child becomes `S-1-5-18`; gate bypass with privileges off; patch/restore proof | **Live**, `run21` and replay |
| Original `ioc_poc` havoc | `SeSinglePrivilegeCheck` patch, `0x248C`+`0x201C`, token overwrite, registry verify | Low-privilege child gets SYSTEM, writes a SYSTEM-only registry value, verifier child reads it; token and bytes restored | **Live**, `iocresult_havoc.txt` |
| Driver-only A1 | Same as live suite, but find `_EPROCESS` and translate addresses from physical memory alone | Removes `PhysHelper` and `PortHelper` | **Emulator end-to-end; live MCHBAR/token steps**; full live scan open |
| SMM | ECAM read, physical writes, `0x2488` port OUT | Open SMRAM, patch SMI entry, execute SMM stub, observe marker | **Live**, q35/SeaBIOS |
| Pool overflow | `0x2460` HPET copy + HPET priming | Pool corruption, crash, shaped `POOL_HEADER` overlap | **Live** crash and buffer overrun; shaping **emulator**; forged-free live open |
| TOCTOU | `0x2460` overflow into `0x2464` | Arbitrary 64-bit physical write outside the HPET allow-list | **Emulator/model**; live race open |
| Firmware, MSR, DMA, persistence | Physical plane, port OUT, PCI config | SPI rewrite, EFI variables, clock/voltage changes, DMA/MSI-X, CMOS persistence | Live proof for SMM; designs and partial proofs for the rest |

The full bug list, root causes, and proof labels are in
[docs/VULNERABILITIES.md](docs/VULNERABILITIES.md). The step-by-step recipe for
each chain is in [docs/EXPLOIT_CHAIN.md](docs/EXPLOIT_CHAIN.md).

## Repository layout

```text
README.md
docs/           technical reference and verification notes
exploit/        C sources, Unicorn harness, prebuilt binaries
research/       26 specialist reports, playbook, original report archive
third_party/    ignored download bundle: driver, kernel, WinPE ISO, FAT image
target/         pointer to the target files and variant notes
artifacts/      test-signing certificate and key
evidence/       live, emulator, legacy, and replay logs
scripts/        build, emulator, WinPE, and evidence checks
```

The docs are the authoritative version of the research. If you want to check a
specific claim, start with:

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): driver internals, I/O model,
  tables, kernel offsets.
- [docs/IOCTL_REFERENCE.md](docs/IOCTL_REFERENCE.md): every IOCTL and its
  exact wire format.
- [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md): 22 numbered findings with
  proof labels.
- [docs/RESEARCH_SYNTHESIS.md](docs/RESEARCH_SYNTHESIS.md): what the 26 reports
  established and what is still open.

## Target facts

| Property | Value |
|---|---|
| Driver | `iocbios2.sys` 6.5.4.1, 38,688 bytes |
| SHA-256 | `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666` |
| Device | `\\.\iocbios2` |
| IOCTL surface | 22 handled codes, all `METHOD_BUFFERED` / `FILE_ANY_ACCESS`; 3 more enum codes unhandled |
| Gate | `SeAuditPrivilege` OR `SeSystemEnvironmentPrivilege`, except gate-free version query `0x2004` |
| Runtime version | `0x2004` returns `0x06050104` = 6.5.1.4, while PE strings say 6.5.4.1 |
| Modern variant | Code-identical 38,064-byte copy, SHA-256 `e23fdd74...`; same Authenticode hash for both |
| Tested host | WinPE 10.0.19041.1 x64, QEMU 11.1.2 TCG, `-smp 2 -m 2048 -cpu max -machine pc` |

The offsets and RVAs in the exploit are for Windows 10 x64 19041.1. The
`_EPROCESS`, `_KTHREAD`, and `_KPCR` fields move between Windows builds, so
re-resolve them before pointing this at anything else.

## Research

`research/` is the paper trail from the 2026 weaponization study: 26 reports
from specialist agents, a compiled summary, a practical playbook, the final
suite notes, and the original pre-weaponization report kept for provenance.
The reports are copied verbatim. Their paths sometimes point at the original
workspace layout and not at this repo; `research/README.md` explains the
mapping.

The reports are grouped under `research/agents/` by track: device and gate,
IOCTL surface, pool bugs, MSRs and hardware, physical memory, firmware, kernel
targets and mitigations, live QEMU validation, sibling drivers, BYOVD
persistence, and the independent verifier.

## Limits and sharp edges

- **Offsets are build-specific.** Everything was tested on Windows 10 19041.1.
  No claim is made for other builds without re-resolving the RVAs.
- **WinPE is not a desktop.** PatchGuard and HVCI behavior on a normal Windows
  installation was reasoned about, not tested. The data-only token and
  `PreviousMode` writes are the safest choices there. Keep the kernel text
  patch transient.
- **QEMU is not Intel silicon.** TCG models a subset of MSRs and chipset
  registers. CF8/CFC byte writes, MCHBAR rebasing, HPET masking, SPI flash, and
  SMM details should be checked on real hardware.
- **The helper drivers are test-signed oracles.** They are not needed for the
  final writes, but the live suite currently uses them for lookup and a few
  translations. The no-helper live scan is the main open experiment.
- **`MmMapIoSpace` is moody.** Live runs have seen it fail on 32 KiB windows
  that included active page-table pages. The suite uses 64 KiB chunks and falls
  back to `0x248C` + `0x201C` when a short write is below 4 GiB.
- **Overflow mode kills the guest.** That is the point, but use a disposable VM.

## Provenance and license

Original code, docs, and scripts are MIT licensed. The driver, Windows kernel,
and WinPE artifacts remain the property of their respective owners; they are
kept outside Git in `third_party/` and distributed separately from MEGA. File
hashes, source mapping, and the list of older claims that were corrected are in
[docs/PROVENANCE.md](docs/PROVENANCE.md).
