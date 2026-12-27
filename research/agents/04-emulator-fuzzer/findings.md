# iocbios2.sys — Unicorn emulator fuzzing report (new bugs)

- **Target:** `target/iocbios2.sys` 6.5.4.1 (sha256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`)
- **Work dir:** `.../ioc_vuln_poc/weaponization/emulator-fuzzer/`
- **Harness:** `ioc_emu_fuzz.py` (extended copy of `src/ioc_emu.py`), driver code executed in Unicorn, all 22 IOCTL codes covered.
- **Sweeps:** 11,924 length/boundary cases + 3,808 targeted field/state/failure cases = **15,732 cases**; corpus in `corpus/`, proof traces in `traces/`.

## 0. Executive summary — prioritized new findings

| P | ID | IOCTL | Bug (all proven in emulator unless noted) | Evidence |
|---|---|---|---|---|
| **P1** | N1 | `0x89FF2440` | Faulting `RDMSR` in `IocApplyMsrUpdateDpc` writes an **uninitialized kernel-stack qword** to the target MSR (silent, per selected CPU) | `traces/2440_fault_uninit_msr.json`, `traces/2440_fault_multicpu.json` |
| **P1** | N2 | `0x89FF2018` (+`0x248C`) | Cached-physical path maps only `0xC00` bytes (`MmMapIoSpace`) but copies `size` bytes into it **and reads `size` bytes back**; `size > 0xC00` overflows/over-reads the fixed mapping (same flaw as 0x201C, previously only reported for 0x201C) | `traces/2018_cached_overflow_0xc01.json`, `..._0x2000.json` |
| **P1** | N3 | `0x89FF2464` | Returns `IoStatus.Information = attacker length` even when `OutputBufferLength` is smaller (no length check). On Win10-19041 the I/O manager copies full `Information` bytes to the user output pointer → **user-buffer overrun with attacker-controlled input bytes** (per nt analysis relayed by ioctl-cartographer; driver-side wrong Information proven here) | `traces/2464_info_gt_outlen.json` |
| **P1** | N4 | `0x89FF248C` | No `OutputBufferLength` check at all; always `STATUS_SUCCESS`, `Information=4` (also no output written). `OutLen=0..3` gives `Information > OutLen`; I/O manager copies 4 bytes to a smaller user buffer | `traces/248C_info_gt_outlen.json` |
| **P1** | N5 | `0x89FF245C` | No `OutputBufferLength` check; returns `STATUS_SUCCESS`, `Information=8` while **writing zero bytes** to the system buffer. With `OutLen=7,InLen=7` `OutLen` is not > `InLen`, so nt 19041 does not zero-fill; the 8th byte (copied because `Information=8>7`) comes from cache-aligned pool slack and is stale even on 19041. With `OutLen=8,InLen=7` the 8th byte is zero-filled on 19041; `OutLen<8` gives `Information>OutLen` | `traces/245C_info8_no_outlen_write.json` |
| **P1** | N6 | `0x89FF2484` | `IocReadPortCommandOnBsp` allocates two pool blocks (0x78 and 8 bytes); if **either** allocation fails it returns `0xC0000017` without freeing the successful one — leaks **8 or 120 bytes** per call, unbounded NonPagedPool leak | `traces/2484_alloc_failure_leaks.json` |
| **P1** | N7 | `0x89FF244C` | `IocReadPciConfig8` ignores `HalGetBusDataByOffset` return. On bus read failure driver still returns `STATUS_SUCCESS`, `Information=8` with only 4 input bytes written; 4 bytes of system buffer returned uninitialized (zeros on 19041, stale on raw/older builds or reuse). Bus number is attacker-controlled via MSR `0x300`.Byte1 for selectors 1–4 (0x300 is allow-listed/writable) | `traces/244C_halget_failure_leak.json` |
| **P2** | N8 | `0x89FF2454` | Second pool allocation failure returns `NTSTATUS 0xE` (= success), `Information=0`, and **leaks the first allocation** (9..N bytes) — same family as 0x2464 but a different IOCTL | `traces/2454_alloc_failure_leak.json` |
| **P2** | N9 | `0x89FF2450` | `HalGetBusDataByOffset` failure is ignored; the 8-byte input `[sel|req_len]` is then used as the stack PhysicalAddress header, so `base = ((req_len & 0x7F) << 32)` and the driver reads physical memory at `base + fixed_offset`, returning success/`Information=req_len` | `traces/2450_halget_failure_base_from_input.json` |
| **P2** | N10 | `0x89FF2458` | `HalSetBusDataByOffset` return ignored: PCI config write failure still yields `STATUS_SUCCESS`, `Information=4`, output status `0` (silent false success) | `traces/2458_halset_failure_success.json` |
| **P2** | N11 | `0x89FF2488` | Pool allocation failure in `IocWritePortCommandOnBsp` is masked: top-level `STATUS_SUCCESS`, `Information=OutputBufferLength`, output first dword `0xC0000017`, remainder stale/input (tail leak also on the failure path) | `traces/2488_alloc_failure_success_leak.json` |
| **P2** | N12 | `0x89FF201C` | Internal allocation/mapping failure is hidden: `201C` returns top-level `STATUS_SUCCESS`, `Information=4`, output `0xC0000017`, while `2018` returns error `0xC0000017`, `Information=0` for the identical failure | `traces/2018_201C_internal_failures.json` |
| **P2** | N13 | `0x89FF2454` | Selector control-flow fallthrough: only selectors `{3,4,5,9,10,11}` reach `IocWritePhysicalRange` and write; `{0,1,2,6,7,8}` return `0xC0000022`/Info=0 with no write (independently found by verifier; reproduced here) | `traces/2454_selector_fallthrough.json` |
| **P3** | N14 | `0x89FF2444` | Disallowed-MSR pre-check sets `STATUS_INVALID_PARAMETER`/`Information=0` then is overwritten to `Status=0`,`Information=0x818`; all four slots are still read (refines existing 0x2444 bypass finding) | `traces/2444_disallowed_status_clobber.json`, `2444_slot_variants.json` |
| **P3** | N15 | `0x89FF242C` | **Catalogue correction:** `0x242C` returns `DeviceExtension+0x188/+0x18C`, which are written by the `0x2018/0x201C` DPC path (low32 of `MmGetPhysicalAddress` temp buffer + 0/1 read/write flag), **not** the `0x248C` cached PA. `0x248C → 0x242C` returns zeros. With flag=0 this leaks the physical address of a fresh contiguous allocation | `traces/242C_state_echo.json` |
| P3 | N16 | `0x89FF2460` | Exact 12-entry accept list is `0xFED00000/10/F0`, `0xFED01000/10/F0`, `0xFED02000/10/F0`, `0xFED03000/10/F0` (previous notes/teammate shorthand `+0x110` is wrong; loaded from `.rdata@0x140004268`). 0x2460 overflow family itself is existing | `traces/table_probe.txt`; `.rdata` dump from `target/iocbios2.sys` |
| P3 | N17 | `0x89FF2454/2464` | Static boundary quirk: `len` in `0xFFFFFFF8..0xFFFFFFFF` makes 64-bit `v21 = len+8 > 0xFFFFFFFF`, so comparison against 32-bit `InputBufferLength` can never pass (always `0xC0000023`) | `corpus/special_anomalies.jsonl` (`2454_hugelen*`, `2464_hugelen*`) |
| P3 | N18 | `0x89FF2448` | Existing uninitialized-tail leak amount depends on processor mask: 1008 stale bytes when 1 CPU is selected (writes 24 bytes), 1016 when 0 CPUs selected (writes 8 bytes) | `traces/2448_uninit_leak_size.json` |

**Labelling:** N1–N12, N14, N15, N17–N18 are directly demonstrated by the emulator. N3/N4/N5’s *driver-side* wrong `Information` is proven; the user-mode copy overrun depends on the nt `IoStatus.Information` copy behavior independently analyzed by ioctl-cartographer (Win10 19041 nt RVA `0x140283672`). N13 was found by verifier and reproduced here. N7/N9/N10/N11 also corroborated by verifier/ioctl-cartographer.

## 1. Method / harness extensions

`ioc_emu_fuzz.py` is a copy of `src/ioc_emu.py` with DRIVER pointed at `target/iocbios2.sys`, KUSER fake alias moved to `0x220020000` (so the system-buffer region can be expanded), and these additions:

- **Memory-access tracking:** `UC_HOOK_MEM_READ/WRITE` on the system buffer (`0x210004000..+0x410000`) and heap (`0x300000000..+0x02000000`), plus explicit accounting inside the mocked `memcpy_s`/`memset`/`IocReadMsr` hooks. It records `max_read_end`, `max_write_end`, `read_oob`, `write_oob`, and guard read/write events.
- **Guarded fake heap:** every allocation (`ExAllocatePoolWithTag`, `MmMapIoSpace`, `MmAllocateContiguousMemory`) is followed by a 0x40-byte `0xDB` guard region. `heap_guard_bad` and `heap_guard_write/read` expose overflows/over-reads beyond requested allocation size. `pool_live` tracks pool blocks not freed by the end of the IOCTL.
- **Failure injection:** `fail_alloc_counts={n}` fails the n-th `ExAllocatePoolWithTag`; `readmsr_fault` / `writemsr_fault` force MSR #GP-like failures; `mmapio_null` / `contig_null` force NULL returns; `hal_get_mode`/`hal_set_mode` = `fill|fail0|partial` / `ok|fail0`.
- **CPU / privilege models:** `active_mask` for `KeQueryActiveProcessors`; per-DPC target CPU from `KeSetTargetProcessorDpc` (`dpc_target` + `current_cpu`); `priv_returns` = int/list to simulate `SeSinglePrivilegeCheck` success/failure per call.
- **Uninitialized-data detection:** `prefill`/`guard_fill` fill the system buffer with 0xCC or 0xAA; `stack_fill` fills the emulated kernel stack; paired runs show prefill dependence. `iomgr_zero_tail=True` models the Win10-19041 I/O-manager zero-fill of the `METHOD_BUFFERED` system-buffer tail when `OutLen > InLen`.
- **True Information reporting:** every result includes `user_copy_len=io_status.Information` and `user_overwrite=max(0, Information-OutLen)`; `out` remains the I/O-manager-truncated copy (`min(Information, OutLen)`).
- **Trace output:** each dispatch result includes logs, MSR events, map log, live pool blocks, guard status, and full system-buffer output.

### DeviceExtension offsets relevant to findings

| Offset | Field/meaning | Written by |
|---|---|---|
| `0x184` | port helper status | `0x2484`, `0x2488` (not returned by `0x242C`) |
| `0x188` | low32 of `MmGetPhysicalAddress` temp transfer buffer (`IocWritePortForPhysicalRead/WriteDpc` echo of phys) | `0x2018`, `0x201C` |
| `0x18C` | 0 (0x2018 read path) or 1 (0x201C write path) | `0x2018`, `0x201C` |
| `0x1B8` | cached-phys flag (set to 1) | `0x248C` |
| `0x1BC` | cached physical address (32-bit) | `0x248C` |

## 2. Detailed findings and exact reproduction inputs

All snippets import the harness:
```python
import struct, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ioc_emu_fuzz import Emu
e = Emu()
```
Regenerate all traces with: `cd <workdir> && .venv/bin/python verify_findings.py && .venv/bin/python verify_extra.py`.

### N1 — `0x89FF2440`: uninitialized kernel-stack qword written to MSR on faulting RDMSR (P1)

**Root cause / call chain:** `IocDispatchDeviceControl` (`0x140001570`, case `0x89FF2440`) → `IocBroadcastMsrUpdate` (`0x1400028ac`) → per-CPU DPC `IocApplyMsrUpdateDpc` (`0x140003190`):

```c
ULONG64 Value;                                    // [rsp+40h] uninitialized
if ( *(_QWORD *)((char *)Update + 0xC) == 0xFFFFFFFFFFFFFFFFuLL )
    v6 = *(_QWORD *)((char *)Update + 0x14);
else if ( IocReadMsr(Register:*Update, &Value) < 0 )
    v6 = Value;                                   // Value never written on RDMSR fault!
else
    v6 = *(_QWORD *)((char *)Update + 0x14) | Value & ~*(_QWORD *)((char *)Update + 0xC);
IocWriteMsr(Register:*Update, Value:v6);
```

`IocReadMsr` (`0x1400013d8`) catches the MSR fault (`__except(1)`) and returns `0xC0000001` **without storing `*Value`**. The DPC then deliberately assigns the uninitialized `Value` and writes it with `WRMSR`.

**Exact input (28 bytes, `InputBufferLength=0x1C`, `OutputBufferLength=4`):**
```
10000000010000000000000000000000000000008877665544332211
| idx=0x10 | cpumask=1 (u64 @4) | mask64=0 (u64 @0xC) | value64=0x1122334455667788 (@0x14)
```
- Offsets: index `@0`, CPU mask `@4..0xB`, mask64 `@0xC..0x13`, value64 `@0x14..0x1B`.
- Set `readmsr_fault=0x10` (or any allow-listed MSR that #GPs on target CPU) and `mask64=0` (non-`~0` branch). `active_mask` also limits inline CPU selection.
- With stack prefilled `0xCC`, `0xAA`, `0x55` the emulator logs `IocReadMsr` fault then:

| stack fill | written MSR value (`IocWriteMsr`) |
|---|---|
| `0xCC` | `0xCCCCCCCCCCCCCCCC` (14757395258967641292) |
| `0xAA` | `0xAAAAAAAAAAAAAAAA` (12297829382473034410) |
| `0x55` | `0x5555555555555555` (6148914691236517205) |

- With `cpumask=3`, `active_mask=3`, the same uninitialized value is written on CPU0 and CPU1. Output: `Status=0`, `Information=4`, out `00000000` (no error indication).
- Trace: `traces/2440_fault_uninit_msr.json`, `traces/2440_fault_multicpu.json`. Input with mult-CPU: `10000000030000000000000000000000000000008877665544332211`.

**Impact:** silent, unpredictable write to any allow-listed MSR (e.g. `0x10` TSC, `0x1A0` IA32_MISC_ENABLE, `0x150` OC mailbox, `0x1AA`, etc.) on attacker-selected CPUs; stack content can be groomed by prior syscalls/IOCTLs for partial value control. Also one of the two MSR operations reports no error status (top-level IRP success).

**Caveat:** real trigger requires an allow-listed MSR whose `RDMSR` faults on the specific CPU; the emulator models this with `readmsr_fault=0x10` uniformly. (Also independently noted by hpet-oc-mailbox.)

### N2 — `0x89FF2018` with cached physical address overflows/over-reads the fixed `0xC00` mapping (P1)

**Root cause:** `IocReadPhysicalBufferOnBsp` (`0x1400026b0`):
```c
if ( Extension->Unknown1B8[0] != 0 )
    ContiguousMemory = MmMapIoSpace(phys /* +0x1BC */, 0xC00, MmNonCached);
else
    ContiguousMemory = MmAllocateContiguousMemory(v4);
v11 = ContiguousMemory;
memcpy_s(v11, DestinationSize:+v4 /* = request size */, Source: Request+6, ByteCount:v4);
... DPC ...
memcpy_s(Output, DestinationSize:v9 /*=v4*/, Source:v11, ByteCount:v4);   // reads v4 bytes back too
```
The destination size passed to `memcpy_s` is `v4` (attacker size), not the `0xC00` mapping length. Dispatch only checks `Options>=7` and `Length >= size`. Therefore:
- first `memcpy_s` writes `size-0xC00` bytes past the `0xC00` mapping;
- second `memcpy_s` reads `size-0xC00` bytes past the mapping back into the returned system buffer.

**Exact reproduction:**
1. `0x89FF248C` input `00000f00` (`Phys=0xF0000`), `InLen=4`, `OutLen=4` sets `Unknown1B8[0]=1` and cached address.
2. `0x89FF2018` input `00200000805a` + `0x2000 × 0x41` (`size=0x2000`, port=0x80, value=0x5a, data `'A'*0x2000`), `InLen=0x2006`, `OutLen=0x2000`.

Observed:
- `0xC00` size: no guard corruption (`heap_guard_bad=[]`).
- `0xC01` size: `heap_guard_bad=[{size:3072, tag:'mmio', first_bad_off:0, guard_len:64}]`, `guard_writes += [(base,3072,'mmio',0,3073,1)]`, `guard_reads` identical.
- `0x2000` size: guard write/read overflow = **5120 bytes** (`0x2000-0xC00`); output starts with `41 41 ...`.
- Status `0`, `Information=0x2000`, `nCopy=0x2000`.
- Traces: `traces/2018_cached_overflow_0xc00.json`, `..._0xc01.json`, `..._0x2000.json` (and `201C_cached_overflow_*` controls).

**Impact:** after any `0x248C`, every later `0x2018` uses the fixed `0xC00` mapping; `size>0xC00` corrupts/reads adjacent kernel VA beyond the mapping (up to `OutLen`/`2^32`). This is a new 0x2018 variant of the existing 0x201C mapping-overflow finding; the exception filter in `IocReadMappedPhysical` is dead for real AVs (`0xC0000005` vs filter `1`), so an unmapped adjacent page can bugcheck.

**Page-rounding caveat (from phys-write-weaponize):** real `MmMapIoSpace(Phys,0xC00)` maps `npages = ceil(((Phys & 0xFFF) + 0xC00)/0x1000)` pages and returns `VA = page_base + (Phys & 0xFFF)`; the real safe writable length from VA is `0xC00 .. 0x1BFF` depending on the physical page offset (`0xC00` when PA low=0x400, `0x1000` when page-aligned like the test's `0xF0000`). The emulator mock allocates exactly 0xC00, so `0xC01/0x1000` guard hits are conservative; the **`0x2000` trace is guaranteed real OOB for every PA alignment** (exceeds max safe `0x1BFF`). For a `0xC01` real OOB choose PA low bits `0x400` (e.g. `0xF0400`). The same caveat applies to existing 0x201C.

### N3 — `0x89FF2464`: `Information = attacker length` > `OutputBufferLength` (P1)

**Root cause:** Dispatch `0x89FF2464` success path sets `IoStatus.Information` from input `len` (`v68[1]`, at payload offset 4), not from 4-byte status output; only check is `Length >= 4`:
```
if (v68[1] == 0) ...
LODWORD(Length) = v68[1]; ...
IocWritePhysicalRange(...);
Irp->IoStatus.Status = 0;
Irp->IoStatus.Information = (unsigned int)Length;   // = input len
```
**Exact input:** `0x89FF2464`, `sel=0xFED00010`, `len=0x100`, payload = `1000d0fe 00010000` + `0x100 × 0x41`, `InLen=0x108`, `OutLen=4`.
Observed: `Status=0`, `Information=0x100`, `nCopy=4`, out `00000000`; `user_copy_len=0x100`, `user_overwrite=0xFC` (252). For len `1,7,8,0x10` with `OutLen=4`, `Information` = `1,7,8,0x10`; for `len=0x100, OutLen=8`, `Information=0x100`.
Trace: `traces/2464_info_gt_outlen.json`.

**Impact:** per ioctl-cartographer’s nt 19041 analysis, the I/O manager copies `Information` bytes from the system buffer to the user output pointer even when `Information > OutputBufferLength`; with `OutLen=4`, a 4-byte user buffer receives `len` bytes (up to `InputBufferLength-8`, attacker-controlled `0x41` data). Also `lpBytesReturned` is wrong for any caller.

### N4 — `0x89FF248C`: no `OutputBufferLength` check, returns `Information=4` (P1)

**Root cause:** Dispatch case `0x89FF248C`:
```c
if ( Options >= 4 ) {
  if (priv) { v63 = MasterIrp->Eax; Extension->Unknown1B8[0]=1; Extension->Unknown1B8[4]=v63; goto LABEL_20; }
}
// LABEL_20:
Irp->IoStatus.Status = 0;
Irp->IoStatus.Information = 4;
```
`Length` (`OutputBufferLength`) is never read; no bytes are written to `MasterIrp`.

**Exact input:** `0x89FF248C`, payload `00000f00` (Phys=0xF0000), `InLen=4`; vary `OutLen` = 0,1,2,3,4,8.
Observed:
- `OutLen=0`: `Status=0`, `Information=4`, `nCopy=0`.
- `OutLen=1..3`: `Status=0`, `Information=4`, `nCopy=OutLen`, out is first bytes of input selector.
- `OutLen=4`: normal.
Trace: `traces/248C_info_gt_outlen.json`.

**Impact:** wrong `Information`; per nt analysis, I/O manager copies 4 bytes to the user pointer despite `OutputBufferLength=0..3` → user-mode overwrite of up to 4 bytes by input-controlled bytes (`00 00 0f 00`). Also `0x242C` state is updated even for zero-length output.

### N5 — `0x89FF245C`: `Information=8` without OutLen check; writes no output (P1)

**Root cause:** Dispatch case `0x89FF245C`:
```c
if ( Options >= 7 ) {
  if (priv) {
     WORD2(Destination) = MasterIrp->Ebx;   // only reads input byte4; no write to MasterIrp
     if ( BYTE4(Destination) == 0x11 && Extension->CallbackObject ) ExNotifyCallback(...);
     goto LABEL_26;                        // Status=0; Information=8
  }
}
```
No check on `Length`. `sys_ev.writes == 0` for all tested lengths. With `InLen=7`, sysbuf has 7 input bytes + 1 byte beyond input (in the 8-byte system buffer if OutLen=8).

**Exact input:** payload `00000000110000` (`InLen=7`, byte4=0x11), `OutLen` ∈ {0,1,4,7,8,16}.
Observed:
- `OutLen=0..7`: `Status=0`, `Information=8`, `nCopy=OutLen` (info>outlen).
- `OutLen=8`, prefill 0xCC: `out=00000000110000cc`; with `iomgr_zero_tail=True` (`OutLen>InLen`): `...0000000011000000`.
- `OutLen=7,InLen=7`: `OutLen` not > `InLen`, so nt does not zero-fill; the I/O manager copies `Information=8` bytes to the 7-byte user buffer, and byte 8 comes from the 7-byte system-buffer allocation's cache-aligned slack (stale on 19041; pool-leaks-2018 confirmed this; a leak from slack/recycled block).
- `OutLen=16`: only 8 bytes copied by driver-side `min(info,outlen)`, but actual nt copies `Information=8` bytes (user buffer ≥8 so no overwrite); driver writes nothing.
Trace: `traces/245C_info8_no_outlen_write.json`, `traces/iomgr_zero_tail_comparison.json`.

**Impact:** wrong `Information`; `OutLen<8` user-buffer overwrite per nt analysis; output is entirely input/system-buffer passthrough, no driver output; 1 uninitialized byte in raw model (zero on 19041) when `InLen=7<OutLen=8`.

### N6 — `0x89FF2484`: allocation failure leaks either pool block (P1)

**Root cause:** `IocReadPortCommandOnBsp` (`0x140002bd8`):
```c
PoolWithTag = ExAllocatePoolWithTag(0, 0x78, 'SMIR');   // tag 0x52494d53
v9          = ExAllocatePoolWithTag(0, 8,    'SMIR');   // 8-byte status/data block
if ( PoolWithTag == NULL || v9 == NULL )
    return 0xC0000017;                  // whichever allocation succeeded is never freed!
```
**Exact input:** standard valid 23-byte `0x2484` request `0000000080000000000000000000000000000000000000` (`InLen=23`, `OutLen=8`), with injected failure of allocation #1 or #2:
- `fail_alloc_counts={1}`: allocation #1 fails, #2 (8 bytes) succeeds → `pool_live=[{addr:0x300000000,size:8,tag:0x52494d53}]`; logs show `ExAllocatePoolWithTag_FAILED(120)` then `ExAllocatePoolWithTag(8)` and no `ExFreePoolWithTag`; result `Status=0xC0000017`, `Information=0`. Exact input hex: `0000000080000000000000000000000000000000000000` (23 bytes).
- `fail_alloc_counts={2}`: 120-byte block leaks; result identical status.
Trace: `traces/2484_alloc_failure_leaks.json` (`*_out100` variants also).

**Impact:** unbounded NonPagedPool leak (8 or 120 bytes per failing call) from a low-privilege IOCTL; allocation failure can be driven by memory pressure/grooming; repeated calls can exhaust pool. (Existing catalogue only noted 0x2464 alloc leak.)

### N7 — `0x89FF244C`: `HalGetBusDataByOffset` failure ignored → success + stale 4 bytes (P1)

**Root cause:** `IocReadPciConfig8` (`0x140002660`) always returns 0:
```c
v2 = 0;
__try { HalGetBusDataByOffset(PCIConfiguration, bus, slot, Buffer, Offset, 8); }
__except (ExceptionCode == 1) { return 0x80010001; }
return v2;   // HalGetBusDataByOffset return value ignored
```
Dispatch `0x244C` sets `Status=0`, `Information=8` on every selector 0..4 regardless of whether `HalGetBusDataByOffset` wrote 8 bytes.

**Exact input:** `0x89FF244C`, payload `01000000` (selector 1), `InLen=4`, `OutLen=8`.
- Bus comes from `IocReadMsr300Byte1` → `MSR 0x300` byte 1 (`PciAddress[0]`). To force an invalid bus, the attacker can write `0x300` (allow-listed) e.g. value `0xFF00` (bus=0xFF) via `0x2424`/`0x2440` before calling. In the emulator set `readmsr_hook=lambda idx,cpu=0:(0xFF00,0)`, `hal_get_mode='fail0'`.
Observed: `Status=0`, `Information=8`, `out=01000000 cccccccc` (raw prefill 0xCC) or `01000000 aaaaaaaa` (prefill 0xAA); logs: `IocReadMsr idx=0x300 val=0xFF00`, `HalGetBusDataByOffset_FAIL0 bus=255 slot=10 offset=216(0xD8) len=8`, `IofCompleteRequest`. With `hal_get_mode='partial'` (writes only 6 of 8): `out=d8d9dadbdcddcccc` (2 stale bytes).
Trace: `traces/244C_halget_failure_leak.json`.

**Caveat (19041 I/O manager):** when `OutLen(8) > InLen(4)`, the 19041 I/O manager zero-fills the system-buffer tail, so stale bytes become zeros (`out=0100000000000000`, see `traces/iomgr_zero_tail_comparison.json`). On raw/older builds or if buffer is reused, the 4 bytes are stale pool data; either way the driver reports success and exposes unwritten buffer bytes. Selector 0 reads bus0/dev0/fn0/off0x48 (valid normally); selectors 1–4 use attacker-controlled bus. (Independently confirmed by verifier/ioctl-cartographer.)

### N8 — `0x89FF2454`: second allocation failure returns NTSTATUS 0xE + leaks first block (P2)

**Root cause:** dispatch case `0x89FF2454` allocates `v23` = input-sized (`len+8` for len>=2, else 9) with tag `0x57524D49` ("IMRW"), copies input, then allocates `v26` (len+0xC) with tag `0x57524D4D` ("MMRW"). If `v26 == NULL`, control falls to `LABEL_122`: `PhysicalBufferAndCache = 0xE; Irp->IoStatus.Status = 0xE;` (`0xE` is `STATUS_SUCCESS`), `Information` left 0, and `v23` is never freed.

**Exact input:** `000000001000000041414141414141414141414141414141` (`sel=0`, `len=0x10`, data 16×0x41; `InLen=0x18`, `OutLen=4`), `fail_alloc_counts={2}`.
Observed: `Status=0xE`, `Information=0`, `pool_live=[{size:24,tag:0x57524d49}]`; logs: alloc #1 24 bytes `IMRW`, `memcpy_s`, `ExAllocatePoolWithTag_FAILED` 28 bytes `MMRW`, no free; `IofCompleteRequest`. `fail_alloc_counts={1}` gives `Status=0xE`, `Information=0`, no leak. For len 0/1, leaked block size 9, failure size 13.
Trace: `traces/2454_alloc_failure_leak.json`. (Verifier independently reports same; existing catalogue only listed 0x2464.)

### N9 — `0x89FF2450`: PCI read failure makes physical base derive from input length (P2)

**Root cause:** Dispatch `0x89FF2450`:
```c
Destination = 0;
PhysicalBufferAndCache = IocReadPciConfig8(0x48000000, MasterIrp); // ignores Hal failure
if (PhysicalBufferAndCache < 0) ...
memcpy_s(&Destination, 8, MasterIrp, 8);
Destination &= 0x7FFFFF8000;      // bits 15..38
v50 = Destination + fixed_offset_table[selector];
IocReadPhysicalRange(&v50, MasterIrp, req_len);
```
When `HalGetBusDataByOffset` fails (writes nothing), `MasterIrp` still contains the 8-byte input `[sel u32][req_len u32]`. The mask keeps `req_len` bits 0..6 at bit32 → **base = ((req_len & 0x7F) << 32)**; table offset is added (bits 0..14), no overlap. The driver reads `req_len` bytes from that physical address and returns `Status=0`, `Information=req_len`.

**Exact inputs:** payload `0000000020000000` (`sel=0`, `req_len=0x20`), `InLen=8`, `OutLen=0x20`, `hal_get_mode='fail0'`.
Observed map_log:
- sel0 req0x20: physical `0x2000000000 + 0x5948 = 137438976328`, status 0, info 0x20 (vs Hal fill: `327680678216` = MCHBAR-derived).
- sel0 req0x1000: `req_len & 0x7F = 0` → physical `0x5948 = 22856`, info 0x1000.
- sel11 req0x1234: base `(0x34<<32) + 0x5DA0 = 223338323360`, info 0x1234.
- `hal_get_mode='partial'` similarly mixes input bytes into base.
Trace: `traces/2450_halget_failure_base_from_input.json`. `mmapio_null=True` returns status `0xC0000001`, info 0 (`traces/2450_mmapio_null.json`), no crash.
**Impact:** physical read primitive survives PCI failure with attacker-influenced base (7-bit 4GB-granularity + fixed offset); false success if PCI read fails.

### N10 — `0x89FF2458`: `HalSetBusDataByOffset` failure ignored (P2)

**Root cause:** `IocWritePciConfig8` (`0x1400029a8`) ignores return value; `v3=0` unless exception code==1. Dispatch sets `Status=0`, `Information=4` and output status file `MasterIrp->Eax=0` regardless. Selectors 1–4 use bus from MSR 0x300 byte1; selector0 dead (`0xC0000022`); 5+ invalid.

**Exact input:** `010000001122334455667788` (`sel=1`, data 8 bytes), `InLen=12`, `OutLen=4`, `readmsr_hook` returns `0xFF00` for 0x300, `hal_set_mode='fail0'`.
Observed: logs `IocReadMsr idx=0x300 val=0xFF00`, `HalSetBusDataByOffset_FAIL0 bus=255 slot=10 off=216(0xD8) len=8 data=1122334455667788`, `IofCompleteRequest`; `Status=0`, `Information=4`, `out=00000000`. With `hal_set_mode='ok'` output looks identical → caller cannot detect failure.
Trace: `traces/2458_halset_failure_success.json`.

### N11 — `0x89FF2488`: allocation failure masked by STATUS_SUCCESS + Information=outlen (P2)

**Root cause:** `IocWritePortCommandOnBsp` (`0x140002d78`) allocates one 0x78 pool block; if NULL, `v9=0xC0000017`, `*Status=v9` (first dword of MasterIrp). Dispatch case `0x89FF2488` calls it and unconditionally:
```c
Irp->IoStatus.Status = 0;
Irp->IoStatus.Information = Length;   // attacker OutputBufferLength
```
**Exact input:** 23-byte request `00000000e9005200000057000000000000000000000000` (port 0xE9, command dword 0x52 at offset6, byte10=0x57; 23 bytes; see `verify_findings.py`). `InLen=23`, `OutLen=0x40`, `fail_alloc_counts={1}`.
Observed: `Status=0`, `Information=0x40`, `nCopy=0x40`, `out` begins `170000c0` (=0xC0000017) followed by input bytes and `0xCC` tail; logs `ExAllocatePoolWithTag_FAILED(size=120)`, `IofCompleteRequest`. `OutLen=4` yields `Status=0`, `Information=4`, out `170000c0`.
Trace: `traces/2488_alloc_failure_success_leak.json`.

### N12 — `0x89FF201C`: internal failure hidden; differs from `0x2018` (P2)

**Root cause:** `IocWritePhysicalBufferOnBsp` on `MmAllocateContiguousMemory` NULL (or cached `MmMapIoSpace` NULL) frees the 0x78 block, sets `*Status=0xC0000017` (written into `MasterIrp->Eax`), returns `0xC0000017`; dispatch ignores return and unconditionally sets `Irp->IoStatus.Status=0`, `Information=4` (LABEL_20). `0x2018` instead propagates helper return (`IocReadPhysicalBufferAndCache` sets `Irp->IoStatus.Status=PhysicalBufferOnBsp`).

**Exact input:** `201C` size=0x20 payload `20000000805a` + 0x20×0x41, `InLen=0x27`, `OutLen=4`, `contig_null=True` (and separately sequence `248C(0xF0000)` then `201C` with `mmapio_null=True`).
Observed:
- `201C`: `Status=0`, `Information=4`, `out=170000c0` (0xC0000017) for both failures.
- `2018` same failures: `Status=0xC0000017`, `Information=0`.
Trace: `traces/2018_201C_internal_failures.json`.

### N13 — `0x89FF2454`: selector control-flow fallthrough (P2, reproduced; verifier found)

**Root cause:** selector dispatch chain in `IocDispatchDeviceControl` `0x89FF2454` has missing `goto LABEL_150` for selectors `{0,1,2,6,7,8}` (they fall into `LABEL_154` error path). Only `{3,4,5,9,10,11}` set up the physical header and call `IocWritePhysicalRange`.
**Exact input:** `sel` each 0..12; payload `sel||len=0x10||'A'*0x10` (e.g. sel3: `030000001000000041...`), `InLen=0x18`, `OutLen=4`.
Observed from trace: sel 0,1,2,6,7,8 → `Status=0xC0000022`, `Information=0`, `map_log=[]` (no physical write). sel 3,4,5,9,10,11 → `Status=0`, `Information=4`, one map+unmap at MCHBAR-derived target. sel 12+ → `0xC0000022`. Trace: `traces/2454_selector_fallthrough.json`.

### N13 note on selector table

0x2454 offsets are the same 12-entry table as 0x2450 (`0x5948,0x5E04,0x5918,0x5990,0x59A4,0x59A0,0x5998,0x59C2,0x5E08,0x5994,0x5DA4,0x5DA0` for selectors 0..11); selectors 0,1,2,6,7,8 fail before reaching the map read.

### N14 — `0x89FF2444`: error status clobbered and disallowed MSRs still read (P3 refinement)

**Root cause:** dispatch case `0x89FF2444`:
- validates 4 dword slot indices at input offsets `0x8,0xC,0x10,0x14`; first nonzero disallowed index sets `Irp->IoStatus.Information=0; Irp->IoStatus.Status=0xC0000022;`
- **falls through to `IocCollectTimedProcessorSample` anyway**, then after it returns unconditionally sets `Irp->IoStatus.Status=0; Irp->IoStatus.Information=0x818;`.
- `IocCaptureSampleMsrsDpc` reads every nonzero slot without rechecking the allow-list.

**Exact input:** `0100000000000000820000c0efbeadde100000001b000000` (`cpumask=1`, slots `[0xC0000082, 0xDEADBEEF, 0x10, 0x1B]`, `InLen=24`, `OutLen=0x818`).
Observed: `Status=0`, `Information=0x818`; `msr_events` has `R` for idx `0xC0000082`, `0xDEADBEEF`, `0x10`, `0x1B` (all success with default mock); slot2 fault test etc. Trace: `traces/2444_disallowed_status_clobber.json`, `traces/2444_slot_variants.json`.
**Impact:** caller loses the `0xC0000022` signal; all four arbitrary MSRs (including `0`? zero skipped) are read via DPC context on chosen CPUs. Existing catalogue reports 0x2444 bypass; this quantifies the overwritten status/Information and no-filter read.

### N15 — `0x89FF242C` semantic correction (P3)

`0x242C` outputs `DeviceExtension+0x188` and `+0x18C` (dispatch copies `*((DWORD*)DeviceExtension+0x62)` and `+0x63`). Those fields are written by `IocWritePortForPhysicalReadDpc`/`WriteDpc` during `0x2018`/`0x201C`: `+0x188` = low32 of `MmGetPhysicalAddress(transfer buffer)` (`EchoSecond`), `+0x18C` = `0` for `0x2018` read path, `1` for `0x201C` write path. `0x248C` writes `+0x1B8/+0x1BC`, not `+0x188/+0x18C`.

Trace `traces/242C_state_echo.json`:
- after `0x2018`: out `0050341200000000` (=`0x12345000`, `0`)
- after `0x201C`: out `0050341201000000` (=`0x12345000`, `1`)
- after `0x248C(0x12345678)`: out `0000000000000000`
- after `0x2018` then `0x248C`: still `0050341200000000` (stale 0x2018 echo)
So the existing “0x242C leaks cached physical address” statement is only true when the cached flag is set and a previous 0x2018/0x201C has populated the echo; otherwise it leaks the low32 of the temp buffer physical address (an allocation/layout leak) plus the read/write path flag. With flag=1, `MmGetPhysicalAddress` of `MmMapIoSpace(cached_phys)` returns the cached physical address (so then it is a cached-PA echo). Also empirically `0x242C` after `0x248C` alone returns zeros.

### N16/N17/N18 — table/boundary refinements

- **N16:** 0x2460 accept list exact dwords at `.rdata@0x140004268`: `0xFED00000, 0xFED00010, 0xFED000F0, 0xFED01000, 0xFED01010, 0xFED010F0, 0xFED02000, 0xFED02010, 0xFED020F0, 0xFED03000, 0xFED03010, 0xFED030F0`. 0x2464 list at `0x140004258`: `0xFED00010, 0xFED01010, 0xFED02010, 0xFED03010`. (Zero-based RVA-relative addresses.)
- **N17:** in 0x2454/0x2464, `v21 = (Ebx<=1 ? 0 : Ebx-1) + 9` is computed in 64-bit; for `Ebx=0xFFFFFFF8..0xFFFFFFFF`, `v21 > 0xFFFFFFFF` while `Options`/InputBufferLength is 32-bit, so `Options >= v21` is impossible → always `STATUS_BUFFER_TOO_SMALL 0xC0000023`. Case examples in `corpus/special_sweep.jsonl.gz` (`2454_hugelen*`, `2464_hugelen*`); all reported `0xC0000023` with the small supplied input length (inspect in `special_sweep.jsonl.gz`; they are not in `special_anomalies.jsonl` because the status is the expected buffer-too-small code).
- **N18:** `0x2448` output 0x408; `Results->CompletedMask` zeroed (8 bytes) and only selected CPUs’ 16-byte `Processor[i]` written. With `ProcessorMask=0` (or no active CPU) tail = 1024 bytes after offset 8; with 1 CPU tail = 1008 bytes after offset 0x18 (existing catalogue’s 1016-byte number corresponds to their `inlen=16` leak from offset 0x10). Trace `traces/2448_uninit_leak_size.json`.

## 3. Existing issues reproduced/measured (not new)

| Item | Emulator observation |
|---|---|
| 0x2018 6-byte over-read | `InLen=7,size=0x20,OutLen=0x20` → `read_oob=(6,32,6)`, output = `5a` + 25×CC + 6×99 guard bytes (`traces/2018_6byte_overread.json`) |
| 0x2448/0x2484/0x2488/0x245C stale tails | raw prefill dependence; on 19041 zero-tail option makes them zeros (`traces/iomgr_zero_tail_comparison.json`) |
| 0x2460 HPET overflow | 12 valid bases × lengths 0..0x10000; `write_oob` up to 0xFEFF etc; `Information=len` (with `OutLen>=8`, also user-buffer overrun per unclamped nt memmove); `traces`/`special_sweep` |
| 0x201C cached mapping overflow | size 0xC01/0x2000 guard write 5120; control traces |
| 0x2420 faulting RDMSR leak | existing; `Status=0, Information=8`; emulator shows constant `out=1500000000000000` (0x15, SeAuditPrivilege LUID) across 0xCC/0xAA stack fills — exception-filter-bugs/pool-leaks-2018 note it aliases the dispatcher shadow slot, so it is a deterministic constant leak, not arbitrary stack |
| 0x2458 sel0 dead / 0x244C sel0..4 valid | reproduced in `probe_tables.py` |
| 0x2004 version | `OutLen>=4` returns `04 01 05 06` (=0x06050104 = 6.5.1.4; StringTable says 6.5.4.1, verifier also noted) |
| Privilege gate | all IOCTLs except 0x2004 return `0xC0000061` when `SeSinglePrivilegeCheck` both fail; `0x2004` succeeds (`traces/gate_and_unknown_ioctls.json`) |
| Unknown IOCTLs | default `0xC0000002`, Information 0 (0, `0x89FF2000`, `0x89FF2017`, `0x89FF248D`, `0xFFFFFFFF`) |
| 0x2444 CPU scaling | all 64 CPUs selected (active_mask=~0, cpumask=~0) produced 256 RDMSR events, max write end `0x818`, no OOB (`probe` / `verify`) |
| 0x2460 exact accept table | see N16 (three entries are `0xFED0x0F0`, not `0x110`) |

## 4. Caveats / Windows-version specifics / unproven parts

1. **METHOD_BUFFERED system-buffer content uncertainty:** Our default raw model prefill 0xCC/0xAA treats `SystemBuffer` as stale pool (matching the original `ioc_emu.py` assumption). Per ioctl-cartographer’s nt 19041.1 analysis, `IopXxxControlFile` zero-fills the tail when `OutLen > InLen` (I/O manager RVA `0x1405e113a`, gated by `0x140cf47d8==0`); e.g. the 0x244C 4-byte stale leak becomes zeros on 19041. The harness supports both (`iomgr_zero_tail=True`); all “wrong Information” and OOB findings are unaffected. Traces `traces/iomgr_zero_tail_comparison.json`.
2. **Information > OutputBufferLength user copy:** the driver-side `Information` is proven; the user-mode overwrite consequence relies on ioctl-cartographer’s nt analysis (I/O manager copies full `IoStatus.Information` bytes to the user pointer, nt `0x140283672`). If that holds, N3/N4/N5 are user-buffer overwrites (data from system buffer, e.g. attacker input).
3. **0x2018 6-byte over-read heap layout:** pool-overflow-2460 notes 19041 `ExAllocatePoolWithQuotaTag(PoolType=0x204, cache-aligned)` adds cacheline padding; for normal sizes the 6-byte read stays inside cacheline slack, reaching the next block header only for large N (~>0xF90). pool-leaks-2018 further shows with `InLen=OutLen=S` the 6 bytes beyond S come from cache-aligned pool slack without depending on zero-fill (recycling 0x78-byte 'SIMS' DPC blocks via the 0x90 class can leak `DeferredRoutine=0x140003030` → driver KASLR, or SystemArgument1 heap pointers). The emulator guard model is worst-case adjacent-purpose; the read range +6 bytes is proven regardless.
4. **Addresses/allocations in emulator** (`0x300000000` etc., `MmGetPhysicalAddress=0x12345000`, MmMapIoSpace fills 0x5A/A) are fixed mock values; real physical/VAs vary. The offsets, sizes, statuses, counts and code paths are driver-derived.
5. **Real hardware trigger of N1** needs an allow-listed MSR that actually #GPs on the target CPU (`readmsr_fault=0x10` synthetic). The uninitialized-value path itself is exact disassembly; emulator demonstrates stack-content control.
6. **HalGetBusDataByOffset/HalSetBusDataByOffset failure models:** `fail0`/`partial` are modeling assumptions; verifier/ioctl-cartographer corroborate that failures are return-0/no-write. On real hardware invalid bus numbers (from MSR 0x300) should produce return 0; whether `HalGet` leaves buffer untouched is standard documented behavior (returns bytes transferred, 0 = failure). For `0x2450/0x2454` the fallback base formula is fully code-derived; exact physical targets depend on actual input `req_len` and fixed offsets.
7. **Exception filters:** the known filter bug (`ExceptionCode==1` instead of `0xC0000005`) remains; any faulting `memcpy_s`/port/PCI path not caught can bugcheck. Not re-proven here beyond existing tests.
8. **Concurrency:** the harness models the existing `Unknown1B8` 0→1 flag flip during contiguous allocation (`flip_flag_on_contig`) and per-DPC CPU targeting. Cross-agent race-unknown1b8 also reports `0x2460` overflow → adjacent live `0x2464` pool block TOCTOU giving arbitrary physical write and `0x248C` flag/address ordering race; that adjacency/reentrancy is not modeled in our fixed sysbuf layout and remains peer-reported.

## 5. Corpus and artifact index

| Artifact | Contents |
|---|---|
| `ioc_emu_fuzz.py` | extended Unicorn harness (copy of `src/ioc_emu.py`); all instrumentation/models |
| `ioc_emu_base.py` | unmodified copy point (driver path updated) |
| `fuzz_core.py` | 22 IOCTL templates, payload builders, config apply, result summarizer |
| `sweep_lengths.py` | 11,924-case length/boundary/prefill sweep → `corpus/length_sweep.jsonl.gz`, `corpus/length_anomalies.jsonl` |
| `sweep_special.py` | 3,808-case field/config/sequence/race/failure sweep → `corpus/special_sweep.jsonl.gz`, `corpus/special_anomalies.jsonl` |
| `verify_findings.py` | regenerates all main proof traces in `traces/` |
| `verify_extra.py` | regenerates `2018_201C_internal_failures.json`, `iomgr_zero_tail_comparison.json` |
| `probe_tables.py` | selector/table/version/privilege probe output |
| `traces/*.json` | exact input hex, config, per-step results (status/info/out, sys_ev, heap guards, pool_live, msr_events, logs, map_log) |
| `corpus/length_anomalies.jsonl`, `corpus/special_anomalies.jsonl` | every flagged case with compact results |
| `.venv/` | local `uv` venv with `unicorn 2.1.4`, `pefile 2024.8.26` |

**Sweep totals:** `length_sweep`: 11,924 cases / 869 anomaly records; `special_sweep`: 3,808 cases / 943 anomaly records (flags: info>outlen, write_oob, read_oob, heap_guard_bad/read/write, pool_live, read_past_input, prefill_diff). Corpus flags include known issues and new findings; all 22 codes + unknown codes tested.

**Reproduction commands:**
```sh
cd .../weaponization/emulator-fuzzer
.venv/bin/python verify_findings.py      # traces/*.json + printed evidence
.venv/bin/python verify_extra.py
.venv/bin/python sweep_lengths.py       # ~7 s, 11,924 cases
.venv/bin/python sweep_special.py       # ~4-8 s, 3,808 cases
.venv/bin/python probe_tables.py
```
