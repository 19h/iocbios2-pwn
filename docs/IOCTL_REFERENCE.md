# IOCTL Reference

All 22 handled codes share:

```text
CTL_CODE(0x89FF, Function, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)
  = 0x89FF0000 | (Function << 2)
Device type  = 0x89FF (FileDeviceIocBios)
Method       = 0 (METHOD_BUFFERED)
Access       = 0 (FILE_ANY_ACCESS)
```

Unless marked **gate-free**, every handled IOCTL calls
`SeSinglePrivilegeCheck` for `SeAuditPrivilege` (LUID `0x15`) **or**
`SeSystemEnvironmentPrivilege` (LUID `0x16`) with the IRP's `RequestorMode`.
A failed gate returns `STATUS_PRIVILEGE_NOT_HELD` (`0xC0000061`, Win32 1314).
Exact wire layouts are relative to the buffered input/output buffer
(`SystemBuffer`). See [ARCHITECTURE.md](ARCHITECTURE.md) for the I/O-manager
model that makes `IoStatus.Information` matter.

---

## 1. Complete Code Table

`InLen` and `OutLen` are the minimum values enforced by the driver before it
acts. `Info` is `IoStatus.Information` on success.

| IOCTL | Vendor enum name | InLen guard | OutLen guard | Gate | Result / Info | Notable behavior |
|---|---|---|---:|---:|:---:|---|---|
| `0x89FF2004` | `IOCTL_OC_GET_VERSION` | none | ≥ 4 | **none** | `out[0:4]=0x06050104`; Info=4 | Gate-free version oracle; no side effects |
| `0x89FF2018` | `IOCTL_OC_READ_BIOS_SETTINGS` | ≥ 7 **and** OutLen ≥ `in[0:4]` | ≥ `in[0:4]` | yes | `out[0:size]=mapped bytes`; Info=size | Writes `data` to 32-bit PA (`0x248C`) then reads back; OUT side effect; cached `0xC00` mapping overflow; 6-byte SystemBuffer over-read with short InLen |
| `0x89FF201C` | `IOCTL_OC_WRITE_BIOS_SETTINGS` | ≥ `in[0:4] + 7` (and ≥ 7) | ≥ 4 | yes | `out[0:4]=internal status`; Info=4 | Writes `data` to 32-bit PA (`0x248C`); OUT side effect; cached `0xC00` mapping overflow |
| `0x89FF2420` | `IOCTL_OC_READ_MSR_SETTINGS` | ≥ 0xC | ≥ 8 | yes | `out[0:8]=MSR`; Info=8 | 46-entry allow-list; faulting RDMSR returns success with constant `0x15` |
| `0x89FF2424` | `IOCTL_OC_READ_MODIFY_WRITE_MSR_SETTINGS` | ≥ 0x14 | ≥ 4 | yes | `out[0:4]=status`; Info=4 | Allow-list; skips `0x150` OC filter; current CPU only |
| `0x89FF2428` | `IOCTL_OC_READ_CPUID_SETTINGS` | ≥ 0x14 | ≥ 0x10 | yes | `out[0:16]=EAX,EBX,ECX,EDX`; Info=16 | Leaf at `+0x10`, subleaf 0 |
| `0x89FF242C` | `IOCTL_OC_GET_LAST_BIOS_ERROR` | none | ≥ 8 | yes | `out[0:4]=ext+0x188`; `out[4:8]=ext+0x18C`; Info=8 | Low 32 bits of last transfer buffer PA + mode dword; not cached PA |
| `0x89FF2430` | `IOCTL_OC_WRITE_MSR_SETTINGS` | ≥ 0xC | ≥ 4 | yes | `out[0:4]=status`; Info=4 | Allow-list + OC-mailbox shape filter (only constrains MSR `0x150`) |
| `0x89FF2434` | `IOCTL_OC_READ_CPUIDEX_SETTINGS` | ≥ 0x18 | ≥ 0x10 | yes | `out[0:16]=CPUID`; Info=16 | Leaf at `+0x10`, subleaf at `+0x14` |
| `0x89FF2440` | `IOCTL_OC_WRITE_CORE_MSR` | ≥ 0x1C | ≥ 4 | yes | `out[0:4]=0`; Info=4 | Allow-list; broadcast RMW to CPUs in mask; faulting RDMSR writes uninitialized stack qword to MSR |
| `0x89FF2444` | `IOCTL_OC_READ_CORE_MULTI_MSR` | ≥ 0x18 | ≥ 0x818 | yes | 0x818-byte sample; Info=0x818 | Unrestricted RDMSR: 4 indices × up to 64 CPUs; allow-list failure overwritten |
| `0x89FF2448` | `IOCTL_OC_READ_CORE_CPUID` | ≥ 0x10 | ≥ 0x408 | yes | `CompletedMask` + 64×16-byte CPUID regs; Info=0x408 | Driver does not initialize the full tail; 19041 zero-fills when OutLen > InLen |
| `0x89FF244C` | `IOCTL_OC_READ_PCI` | ≥ 4 | ≥ 8 | yes | `out[0:8]=PCI config`; Info=8 | Selectors 0..4; ignores `HalGetBusDataByOffset` failure; returns success/stale bytes |
| `0x89FF2450` | `IOCTL_OC_READ_MCHBAR` | ≥ 8 | ≥ `in[4:8]` | yes | `out[0:len]=physical bytes`; Info=len | Selectors 0..11; true physical read relative to MCHBAR; PCI-read-fail base fallback |
| `0x89FF2454` | `IOCTL_OC_WRITE_MCHBAR` | ≥ `max(in[4:8],1)+8` (≥ 9) | ≥ 4 | yes | `out[0:4]=internal status`; Info=4 | **Only selectors `{3,4,5,9,10,11}` write**; others return `0xC0000022`; second-alloc failure returns `0xE` and leaks |
| `0x89FF2458` | `IOCTL_OC_WRITE_PCI` | ≥ 0xC | ≥ 4 | yes | `out[0:4]=status`; Info=4 | Selectors 1..4 only; **selector 0 is dead**; ignores HAL failure |
| `0x89FF245C` | `IOCTL_OC_MAILBOX_MSR_READ_WRITE` | ≥ 7 | **none** | yes | 8 bytes echoed; Info=8 | No OutLen check; byte at `+4 == 0x11` calls `ExNotifyCallback(CallbackObject,1,NULL)` |
| `0x89FF2460` | `IOCTL_OC_READ_HPET` | ≥ 8 | ≥ 8 | yes | `out[0:len]=MMIO`; Info=len | 12 fixed HPET bases; copies unbounded `len` into SystemBuffer → pool overflow; no user-copy clamp |
| `0x89FF2464` | `IOCTL_OC_WRITE_HPET` | ≥ `max(in[4:8],1)+8` (≥ 9) | ≥ 4 | yes | `out[0:4]=status`; Info=len | 4 fixed HPET bases; arbitrary-length MMIO write; **Info=len > OutLen** causes user overrun; second-alloc failure returns `0xE` and leaks |
| `0x89FF2484` | `IOCTL_OC_READ_LENOVO_SETTINGS` | ≥ 0x17 | ≥ 8 | yes | `out[0:8]={command,0}`; Info=OutLen | Single byte OUT; reports Info=OutLen (can exceed InLen); alloc-fail leaks |
| `0x89FF2488` | `IOCTL_OC_WRITE_LENOVO_SETTINGS` | ≥ 0x17 | ≥ 4 | yes | `out[0:4]=status`; Info=OutLen | Single byte OUT; writes command into input dword at 0; masks alloc failure as success |
| `0x89FF248C` | `IOCTL_OC_WRITE_MSI_PHYSICAL_ADDRESS` | ≥ 4 | **none** | yes | 4-byte input echoed; Info=4 | Sets cached-path flag `ext+0x1B8=1` then 32-bit PA `ext+0x1BC`; no OutLen check |

Unknown codes return `STATUS_INVALID_DEVICE_REQUEST` (`0xC0000002`), Info=0.
Three vendor-enumerated codes are **not** handled and therefore return that
same status:

| Code | Vendor enum name |
|---|---|
| `0x89FF2008` | `IOCTL_OC_GET_ACPI_TABLE` |
| `0x89FF2014` | `IOCTL_OC_RESERVED_1` |
| `0x89FF2480` | `IOCTL_GFX_DRIVER_RESET_REQUEST` |

Method bits are part of the comparison: `code|1` and `code|3` return
`0xC0000002`; there is no `METHOD_NEITHER` path.

---

## 2. Exact Wire Formats

All fields are little-endian. Offsets are from the start of `SystemBuffer`.
`u8[]` arrays are raw bytes, not NUL-terminated strings.

### 2.1 Version — `0x89FF2004`

```text
Input:   ignored
Output:  u32 version @0 = 0x06050104 (6.5.1.4)
Info:    4
```

`OutLen < 4` gives `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).

### 2.2 Physical write/readback — `0x89FF2018` and `0x89FF201C`

```c
struct phys_buf_request {
    uint32_t size;          // +0x00, number of data bytes
    uint8_t  port;          // +0x04, side-effect OUT port (0..255)
    uint8_t  value;         // +0x05, side-effect OUT value
    uint8_t  data[size];    // +0x06
    // for 0x201C, one pad byte is needed so InLen = size + 7
};
```

Driver behavior:

- `0x2018` requires `InLen >= 7` and `OutLen >= size`, and `size` must fit the
  input checks (`InLen >= size + 7` in normal use).
  - If cached flag (`ext+0x1B8`) is set, it maps `0xC00` bytes at the 32-bit PA
    from `0x248C`. Otherwise it allocates a fresh contiguous buffer of `size`.
  - It copies `data` into the mapping, performs `outb(port, value)` in a DPC on
    the BSP, copies the mapped bytes back to output, and sets `Info=size`.
  - Because it writes **before** reading, it is destructive on RAM. It is not a
    non-destructive physical read.
  - With a short input (e.g. `InLen=7`) and `OutLen=size=0x20`, the readback
    includes bytes beyond the input copy; the 6-byte SystemBuffer over-read is
    the classic `0xCC`/slack disclosure. It can reach the cache-aligned slack
    for ordinary sizes (see V-14).
  - Cached mode with `size > 0xC00` overflows the fixed `0xC00` mapping.
- `0x201C` requires `InLen >= size + 7` and `OutLen >= 4`.
  - It writes `data` to the same mapping, performs the same OUT, writes a
    zero internal status to `out[0:4]` and sets `Info=4`.
  - The mapping overflow is the same `0xC00` issue; it does not read back.
- For both, the OUT instruction uses port `in[4]` and value `in[5]` (bytes
  4 and 5 of the request). This is an undocumented side effect.

### 2.3 MSR read / RMW / write / broadcast — `0x89FF2420`, `2424`, `2430`, `2440`

```c
// 0x2420 READ_MSR
struct msr_read_req {
    uint32_t msr;           // +0x00
    uint8_t  unused[8];     // +0x04
};  // InLen >= 0xC, OutLen >= 8; out u64 value @0; Info=8

// 0x2424 READ_MODIFY_WRITE_MSR (current CPU)
struct msr_rmw_req {
    uint32_t msr;           // +0x00
    uint64_t clear_mask;    // +0x04  new = value | (old & ~clear_mask)
    uint64_t value;         // +0x0C
};  // InLen >= 0x14, OutLen >= 4; out u32 status @0; Info=4

// 0x2430 WRITE_MSR (direct, current CPU, enforces OC filter)
struct msr_write_req {
    uint32_t msr;           // +0x00
    uint64_t value;         // +0x04
};  // InLen >= 0xC, OutLen >= 4; out u32 status @0; Info=4

// 0x2440 WRITE_CORE_MSR (RMW per CPU in mask)
struct msr_broadcast_req {
    uint32_t msr;           // +0x00
    uint64_t cpu_mask;      // +0x04
    uint64_t clear_mask;    // +0x0C
    uint64_t value;         // +0x14
};  // InLen >= 0x1C, OutLen >= 4; out u32 0 @0; Info=4
```

- All four enforce the 46-entry allowed-MSR table.
- `0x2424`/`0x2440` skip only `IocOcMailboxRequestIsAllowed` (MSR `0x150`
  command-shape filter). Direct writes use `clear_mask = 0xFFFFFFFFFFFFFFFF`.
- `0x2440` honours `cpu_mask`; it is not unconditionally "all CPUs".
- `0x2420` with a faulting RDMSR returns success/`Info=8` with the deterministic
  value `0x0000000000000015` on the reference build.
- `0x2440` with a faulting RDMSR in its RMW path writes an uninitialized stack
  qword to the target MSR.
- `0x2424`/`0x2440` return `0xC0000022` for a non-allow-listed MSR.

### 2.4 CPUID — `0x89FF2428`, `0x89FF2434`, `0x89FF2448`

```c
// 0x2428 CPUID
struct cpuid_req {
    uint8_t  unused[16];    // +0x00
    uint32_t leaf;          // +0x10
};  // InLen >= 0x14, OutLen >= 0x10; out {EAX,EBX,ECX,EDX}; Info=16

// 0x2434 CPUIDEX
struct cpuid_ex_req {
    uint8_t  unused[16];    // +0x00
    uint32_t leaf;          // +0x10
    uint32_t subleaf;       // +0x14
};  // InLen >= 0x18, OutLen >= 0x10; out {EAX,EBX,ECX,EDX}; Info=16

// 0x2448 READ_CORE_CPUID
struct cpuid_all_req {
    uint64_t cpu_mask;      // +0x00
    uint32_t leaf;          // +0x08
    uint32_t pad;           // +0x0C
};  // InLen >= 0x10, OutLen >= 0x408
// out: u64 CompletedMask @0; then 64 * {u32 EAX, EBX, ECX, EDX} @8; Info=0x408
```

`0x2448` over-reports 0x408 initialized-by-driver bytes: the driver writes
`CompletedMask` and CPU results but not every slot in the 64-entry array. On
19041 the I/O manager zero-fills `SystemBuffer[InLen:OutLen]`, so the live tail
is usually zero.

### 2.5 Per-CPU timed MSR oracle — `0x89FF2444`

```c
struct timed_msr_req {
    uint64_t cpu_mask;      // +0x00
    uint32_t msr[4];        // +0x08, +0x0C, +0x10, +0x14
};  // InLen >= 0x18, OutLen >= 0x818

struct timed_msr_out {      // 0x818 bytes
    uint64_t interrupt_time_ms; // +0x000
    uint64_t tsc;               // +0x008
    uint64_t completed_cpu_mask;// +0x010
    uint64_t value[4][64];      // +0x018 + 0x200*slot + 8*cpu
};
```

- Reads each nonzero MSR index on each selected CPU; no allow-list check.
- The handler initially rejects non-allow-listed indices but then
  unconditionally overwrites status with success and `Info=0x818`.
- `value[slot][cpu]` is at `0x18 + 8*(cpu + 64*slot)`.
- A faulting read leaves zero in that slot; zero MSR indices are skipped.
- Slot 0 can be MSR `0x10` (TSC) to use the call as a DPC-latency/timing sample.

### 2.6 PCI config slots — `0x89FF244C` and `0x89FF2458`

```c
// 0x244C READ_PCI
struct pci_read_req {
    uint32_t selector;      // +0x00, 0..4
};  // InLen >= 4, OutLen >= 8; out u64 config value @0; Info=8

// 0x2458 WRITE_PCI
struct pci_write_req {
    uint32_t selector;      // +0x00, 1..4 (0 is dead)
    uint64_t value;         // +0x04
};  // InLen >= 0xC, OutLen >= 4; out u32 status @0; Info=4
```

Selectors are listed in [ARCHITECTURE.md](ARCHITECTURE.md#52-fixed-pci-config-slots-0x244c-read-0x2458-write).
`0x244C` selector 0 gives the 64-bit host-bridge register at `00:00.0 + 0x48`
(MCHBAR). `0x2458` selector 0 returns `0xC0000022` without writing. Both ignore
HAL failure (read leaves stale bytes; write still reports success).

### 2.7 MCHBAR-relative physical memory — `0x89FF2450` and `0x89FF2454`

```c
// 0x2450 READ_MCHBAR / physical read
struct phys_read_req {
    uint32_t selector;      // +0x00, 0..11
    uint32_t length;        // +0x04
};  // InLen >= 8, OutLen >= length, len=0 -> 0xC0000001
// out: out[0:length] = physical bytes; Info=length

// 0x2454 WRITE_MCHBAR / physical write
struct phys_write_req {
    uint32_t selector;      // +0x00, working set {3,4,5,9,10,11}
    uint32_t length;        // +0x04
    uint8_t  data[length];  // +0x08
};  // InLen >= max(length,1)+8, OutLen >= 4
// out: u32 internal status @0; Info=4
```

- `phys = (MCHBAR_qword & 0x7FFFFF8000) + selector_offset`.
- `0x2450` works for all 12 selectors; `0x2454` only selects
  `{3,4,5,9,10,11}`. Others return `0xC0000022`, Info=0, no write.
- Mapping length is passed to `MmMapIoSpace`; use ≤ 64 KiB chunks for
  reliability. No page alignment required.
- If the PCI config read at `00:00.0 + 0x48` fails, the base falls back to a
  value influenced by the request (`(length & 0x7FFF) << 32` plus low bits).
- Second-allocation failure in `0x2454` can return internal status `0xE`
  (which is `NT_SUCCESS`) and leak the first block.

### 2.8 Callback/mailbox trigger — `0x89FF245C`

```c
struct notify_req {
    uint8_t pad[4];         // +0x00
    uint8_t tag;            // +0x04; low word == 0x11 triggers callback
    uint8_t pad2[2];        // +0x05
    // driver may read up to 8 bytes total
};  // InLen >= 7; OutLen has NO check
// output: driver writes no meaningful output, but reports Info=8
```

- If the 16-bit word at `+4` has low byte `0x11`, calls
  `ExNotifyCallback(CallbackObject, 1, NULL)` when `CallbackObject` is non-NULL.
- No `OutLen` check: `OutLen=1..7` with `InLen=7` causes the completion copy to
  move 8 bytes into the smaller user buffer. The 8th byte comes from
  cache-aligned slack and can be non-zero even on 19041.1.
- With `OutLen >= 8`, the request is echoed into output in the 19041 run when
  `InLen == OutLen == 8`.

### 2.9 HPET MMIO — `0x89FF2460` and `0x89FF2464`

```c
// 0x2460 READ_HPET
struct hpet_read_req {
    uint32_t selector;      // +0x00, one of 12 fixed addresses
    uint32_t length;        // +0x04, unbounded byte count
};  // InLen >= 8, OutLen >= 8 (driver checks only 8)
// maps MmMapIoSpace(selector, length, MmCached), copies length bytes into
// SystemBuffer; Info=length

// 0x2464 WRITE_HPET
struct hpet_write_req {
    uint32_t selector;      // +0x00, one of 4 fixed addresses
    uint32_t length;        // +0x04
    uint8_t  data[length];  // +0x08
};  // InLen >= max(length,1)+8, OutLen >= 4
// out: u32 internal status @0; Info=length
```

- `0x2460` allowed selectors: `0xFED00000`, `0xFED00010`, `0xFED000F0`,
  `0xFED01000`, `0xFED01010`, `0xFED010F0`, `0xFED02000`, `0xFED02010`,
  `0xFED020F0`, `0xFED03000`, `0xFED03010`, `0xFED030F0`.
- `0x2464` allowed selectors: `0xFED00010`, `0xFED01010`, `0xFED02010`,
  `0xFED03010`.
- `0x2460` copies `length` bytes into a `max(InLen,OutLen)` SystemBuffer, so any
  `length > max(8, OutLen)` is a kernel pool overflow with HPET MMIO content.
- `0x2460` sets `Info=length` even when `OutLen=8`, so the completion `memmove`
  overruns a caller output buffer. A live `size=0x300, OutLen=8` overran a
  16-byte stack buffer; `size=1 MB, OutLen=8` bugchecked `0x50`
  (`PAGE_FAULT_IN_NONPAGED_AREA`).
- `0x2464` sets `Info=length` despite only requiring `OutLen >= 4`; its output
  copy is `length` bytes of attacker-controlled input. This is a deterministic
  user-buffer overrun (up to ~4 GiB in theory).
- Usage examples: `0x2460` with selector `0xFED00000`, length `0x101000` spans
  the HPET page and reaches the xAPIC page at `0xFEE00000`; `0x2464` can program
  HPET timer/comparator/FSB MSI routes at offsets `+0x10` from each base.
  On QEMU TCG, bytes beyond the 0x400-byte HPET region read back as zero, and
  the HPET main-counter write may not visibly reset the counter.

### 2.10 Single-byte I/O port OUT — `0x89FF2484` and `0x89FF2488`

```c
struct port_req {
    uint8_t  pad0[4];       // +0x00
    uint16_t port;          // +0x04
    uint8_t  value;         // +0x06 (low byte of "command" dword)
    uint8_t  pad1[16];      // +0x07..0x16
};  // InLen >= 0x17 (23 bytes)
```

- `0x2484`: OutLen ≥ 8; returns 8 bytes `{value, 0}`; `Info=OutLen`.
- `0x2488`: OutLen ≥ 4; writes status; `Info=OutLen`; overwrites input dword at
  `+0` with the internal status.
- Both perform exactly one `out %al,(%dx)` at `DISPATCH_LEVEL` on the BSP.
  There is **no `in` instruction** anywhere in the driver; readback requires an
  external oracle (PortHelper in the lab, or device effects).
- Because `Info=OutLen` rather than the bytes actually written, `OutLen` can
  exceed `InLen` (typically zero-filled on 19041) or produce stale tails on
  reuse/other builds. Allocation failure paths leak or mask the error.

### 2.11 Cached physical address and echo — `0x89FF248C` and `0x89FF242C`

```c
// 0x248C SET_PHYS
struct set_phys_req {
    uint32_t pa;            // +0x00, 32-bit physical address
};  // InLen >= 4; OutLen has NO check; Info=4; output echoes input dword

// 0x242C GET_LAST_ECHO
// Input: ignored; OutLen >= 8
// Output: u32 low32(MmGetPhysicalAddress(last transfer buffer)) @0
//         u32 mode/flag @4; Info=8
```

- `0x248C` writes the cached flag at DeviceExtension `+0x1B8 = 1` and then the
  32-bit physical address at `+0x1BC`. It performs no physical memory access.
- The flag is sticky for the device lifetime; later `0x2018`/`0x201C` calls use
  the cached path until reload.
- Addresses above 4 GiB truncate to 32 bits. This is the root of the 32-bit
  ceiling in the `0x248C + 0x201C` write primitive.
- `0x242C` reads DeviceExtension `+0x188/+0x18C`, which hold the low 32 bits of
  `MmGetPhysicalAddress()` of the last transferred SystemBuffer/temp buffer and
  a mode dword. It is not the cached address from `0x248C`; after `0x248C`
  alone it returns zeros.

---

## 3. Error and Status Summary

| Value | Meaning | Typical source |
|---:|---|---|
| `0x00000000` | `STATUS_SUCCESS` | success |
| `0x0000000E` | positive NTSTATUS (success) | `0x2454`/`0x2464` allocation failure; leaks first block |
| `0xC0000001` | `STATUS_UNSUCCESSFUL` | `0x2450` length 0 / `MmMapIoSpace` failure |
| `0xC0000002` | `STATUS_INVALID_DEVICE_REQUEST` | unknown IOCTL, unhandled enum, method bits set |
| `0xC0000022` | `STATUS_ACCESS_DENIED` (Win32 5) | `0x2454` dead selectors, `0x2458` selector 0, invalid MSR/HPET selector, selector out of range |
| `0xC0000023` | `STATUS_BUFFER_TOO_SMALL` | length guard failure, `0x2004` OutLen < 4 |
| `0xC0000061` | `STATUS_PRIVILEGE_NOT_HELD` (Win32 1314) | gate failed |

The live logs print `err=` as the Win32 error from `GetLastError()`, so they
show `5` for `0xC0000022`, `1314` for the gate, and `31` for
`STATUS_INSUFFICIENT_RESOURCES`/`0xC0000001`-class mapping failures.

---

## 4. Related References

- Full evidence for each finding: [VULNERABILITIES.md](VULNERABILITIES.md)
- Driver internals and tables: [ARCHITECTURE.md](ARCHITECTURE.md)
- Primary source map: [research/agents/02-ioctl-cartographer/findings.md](../research/agents/02-ioctl-cartographer/findings.md)
- Independent boundary matrix: [evidence/verification/verification_matrix.md](../evidence/verification/verification_matrix.md)
