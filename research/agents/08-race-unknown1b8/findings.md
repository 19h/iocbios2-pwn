# iocbios2.sys 6.5.4.1 — Unknown1B8 & DeviceExtension concurrency weaponization

Scope: races around `DeviceExtension->Unknown1B8[0]` (`+0x1B8`, cached-flag) and
`Unknown1B8[4]` (`+0x1BC`, cached 32-bit physical address), the allocation /
cleanup mismatch in the 0x2018 / 0x201C physical-buffer paths, the shared
`Unknown180` fields (`+0x184`, `+0x188`, `+0x18C`, `+0x190..0x198`), the
`CacheBuffer`/`CacheSize` cache, and races between 0x2460 / 0x2464.

Driver: `target/iocbios2.sys` (6.5.4.1, SHA-256 `76a30204…1e666`).
Kernel reference: `reference/ntoskrnl_10.0.19041.1_x64.exe` (WinPE 19041.1).
All instruction addresses below are RVA + 0x140000000 (iocbios2.sys ImageBase).
All nt addresses are ImageBase-relative RVAs (nt base is KASLR randomised).

Artifacts in this directory
- `race_interleave.py` — Unicorn harness that runs two real IOCTL dispatches
  interleaved at exact instruction boundaries (context_save/restore).
- `ioc_emu_race.py` — copy of the project's Unicorn driver emulator (patched
  driver path + HPET pattern hook).
- `mi_ptebitmap_model.py` — model of the 19041 system-PTE pool bitmap checks.
- `race_poc.c` / `race_poc.exe` — WinPE race harness (reload loop, 8 threads,
  0x248C flip, `nt!MiContiguousMemory` hash scanner via PortHelper).
- `evidence/race_interleave_proof.txt`, `evidence/mi_ptebitmap_model_proof.txt`,
  `evidence/legacy_race_proof.txt`, `evidence/qemu1_*.txt` (real-kernel run).

---

## 1. Executive summary (top weaponization ideas)

**1. Unknown1B8 allocator-mismatch race → controlled kernel leaks + stale
`Cont` hash record (repeatable; no crash needed).**
`0x201C`/`0x2018` decide the allocation with `Unknown1B8[0]` at function entry
and decide the cleanup with a **second** read of the same byte. A concurrent
`0x248C` sets the byte between the two reads. The in-flight call then allocated
with `MmAllocateContiguousMemory(S)` (`N = ceil(S/0x1000)` pages) but cleans up
with `MmUnmapIoSpace(va, 0xC00)`. Because 0xC00 = 3072 < 4096, that unmaps
**exactly 1 page**: the PTE and its system-PTE bitmap bit for page 0 are freed,
but the physical pages are never returned and the
`nt!MiContiguousMemory` `'Cont'` record `(VA, 'Cont', S)` is never removed.
Result per hit: `N` physical pages leaked (attacker chooses `S`; e.g. 1 MB →
256 pages), `N-1` system-PTE slots left mapped & unreachable, one stale hash
entry. Driver reload (`DriverEntry` resets the byte) makes it repeatable —
a reliable kernel physical-memory / system-PTE exhaustion primitive, and the
stale record is a dangling key for the VA that the just-freed PTE slot can be
re-allocated to.
The window is large: F1→F2 is 168 of the 310 driver instructions of the whole
0x201C dispatch (~54%), excluding kernel call time (DPC queue + wait).

**2. Cross-IOCTL TOCTOU 0x2460 → 0x2464: bypass of the 4-entry HPET allowlist,
i.e. arbitrary 64-bit physical write, or a pool heap overflow (new).**
`0x2464` first sizes its second pool buffer `v71` from `v68[1]` (the input
size, `0x14000220F`), then after the allocation and allowlist check it
**re-reads `v68[1]`** (`0x140002276`, `0x140002281`) to set `v71[2]` and the
`memcpy_s` length, and it stores the physical address into `v71[0]` at
`0x14000226F` before calling `IocWritePhysicalRange(v71)` at `0x140002296`.
A concurrent `0x2460` HPET read with a small (8-byte) system buffer and a large
size overflows into the adjacent live `0x2464` pool block:
  * overwrite `v68[1]` after `v71` was sized → `memcpy_s(v71+0xC, big, v68+8, big)`
    writes `big` bytes into a tiny `v71` → **nonpaged-pool heap overflow**;
  * overwrite `v71[0]` during the (attacker-sized, up to input length)
    `memcpy_s` → `IocWritePhysicalRange` uses the raced 64-bit physical address →
    **arbitrary physical write, bypassing the allowlist** (which only allows
    `0xFED00010/0xFED01010/0xFED02010/0xFED03010`).
The 0x2460 overflow bytes are HPET register reads, partially attacker-chosen
(0x2464 can write HPET config registers first).

**3. `0x248C` stores flag before address; shared DeviceExtension fields and
paged-pool cache race (smaller).**
`0x248C` writes `Unknown1B8[0]=1` (`0x1400020FB`) *before* it writes the
address (`0x140002102`). A reader that races the gap sees flag=1 with address
0 (the DriverEntry value) and calls `MmMapIoSpace(0, 0xC00)` → maps physical
page 0. The `Unknown180` "last result" fields (+0x188/+0x18C) are shared by
0x2018, 0x201C, 0x2484, 0x2488 and echoed by 0x242C with no lock → mixed pairs;
the `(Unknown180[8] & 0x8000)==0` gate in the 0x2018 cache allocation can be
raced, and the cache allocation itself is a check-then-act over
`CacheSize/CacheBuffer` (`0x140002F09..0x140002F4C`) that lets two concurrent
0x2018 calls both `ExAllocatePoolWithTag(PagedPool, v4)` → one buffer leaked
(size attacker-chosen up to the output length).

---

## 2. Technical analysis

### 2.1 Exact IOCTL wire formats and DeviceExtension layout

`IOC_DEVICE_EXTENSION` (sizeof 0x1C0; device created with DO_BUFFERED_IO, not
exclusive, so many handles/threads can issue concurrent IOCTLs):

| off | size | field | writer(s) | reader(s) |
|---|---|---|---|---|
| 0x008 | 8 | CacheBuffer | 0x2018 (IocReadPhysicalBufferAndCache) | 0x2018, IocUnloadDriver |
| 0x010 | 4 | CacheSize | 0x2018 | 0x2018 |
| 0x184 | 4 | Unknown180[4] | 0x2484, 0x2488 | — (0x242C reads only +0x188/+0x18C) |
| 0x188 | 4 | Unknown180[8] | 0x2018, 0x201C (after DPC) | 0x2018 cache gate, 0x2018 latch, 0x242C |
| 0x18C | 4 | Unknown180[0xC] | 0x2018, 0x201C, 0x2484 | 0x2018 latch, 0x242C |
| 0x190/0x194 | 4+4 | latch copy | 0x2018 only | none (write-only) |
| 0x198 | 2 | latch flag | 0x2018 (`=1` once) | 0x2018 |
| 0x19C | 4 | BootstrapProcessorIndex | init | DPC targeting |
| 0x1B8 | 1 | **Unknown1B8[0] flag** | 0x248C (`=1`), DriverEntry (`=0`) | 0x2018/0x201C paths (twice) |
| 0x1BC | 4 | **Unknown1B8[4] cached phys** | 0x248C | 0x2018/0x201C paths |

IOCTL dispatch (`IocDispatchDeviceControl` 0x140001570):
`Length = stack.Parameters.Read.Length` (= DeviceIoControl **OutputBufferLength**),
`Options = stack.Parameters.Read.ByteOffset.LowPart` is *not* used that way —
the decompiler reads `Options = parameters.Create.Options` which is the union
with `Parameters.DeviceIoControl.InputBufferLength`; i.e. **Options = input
buffer length**, `LowPart = IoControlCode`. `MasterIrp = Irp->SystemBuffer`
(METHOD_BUFFERED).

- `0x89FF2018` (read physical buffer): `Options >= 7 && Length >= *(u32*)buf`.
  buf = `[u32 size][u8 port_lo][u8 port_hi][size bytes data]`.
- `0x89FF201C` (write physical buffer): `Options >= *(u32*)buf + 7 && Length >= 4`.
  Same layout.
- `0x89FF248C` (set cached phys): `Options >= 4`; gate (SeAuditPrivilege or
  SeSystemEnvironmentPrivilege) ; `Unknown1B8[0] = 1; Unknown1B8[4] = *(u32*)buf`.
  Note: **no check whether it is already set** — every call rewrites the address.
- `0x89FF242C` (echo): `Length >= 8`, gate; returns `Unknown180[8], Unknown180[0xC]`.
- `0x89FF2460` (HPET read): `Options >= 8 && Length >= 8`;
  buf = `[u32 phys (must equal one of 12 fixed HPET addresses)][u32 size]`;
  calls `IocReadMappedPhysical(buf, size, &va)`: `MmMapIoSpace(phys, size, MmCached)`,
  `memcpy_s(SystemBuffer, size, mapped, size)`, `MmUnmapIoSpace`.
  The copy length `size` is **not bounded by Length** → pool overflow (known).
- `0x89FF2464` (HPET write): `Options >= size+8 && Length >= 4` (size = buf[4]);
  buf = `[u32 phys (4-entry allowlist)][u32 size][size bytes data]`;
  pool copy → allowlist check → `IocWritePhysicalRange` → `MmWriteMappedPhysical`
  (`MmMapIoSpace(phys,size)`, copy, unmap).

### 2.2 The Unknown1B8 race — exact instructions and window

`IocWritePhysicalBufferOnBsp` (0x140002A10):

```
140002a5c  cmpb  %bpl, 0x1b8(%r13)        ; F1: flag read #1
140002a63  je    140002a7c
140002a65  movl  0x1bc(%r13), %ecx        ;   cached path: addr
140002a6f  movl  $0xc00, %edx
140002a74  callq *0x140004018             ;   MmMapIoSpace(addr, 0xC00, MmNonCached)
140002a7c  movl  (%rbx), %ecx             ;   contig path: size = buf[0]
140002a7e  movl  $0xffffffff, %edx
140002a83  callq *0x1400040a8             ;   MmAllocateContiguousMemory(size, 4GB)
...
140002aca  callq memcpy_s                 ; copy buf+6 -> buffer
140002ad2  callq *0x140004110             ; MmGetPhysicalAddress
... KeInitializeEvent / KeInitializeDpc / KeSetTargetProcessorDpc
140002b47  callq *0x140004048             ; KeInsertQueueDpc (DPC on BSP)
140002b64  callq *0x140004078             ; KeWaitForSingleObject
140002b6a  movl  0xc(%r14),%eax ; movl %eax,0x188(%r13)
140002b78  movl  0x10(%r14),%eax; movl %eax,0x18c(%r13)
140002b83  cmpb  %bpl, 0x1b8(%r13)        ; F2: flag read #2
140002b8a  je    140002b99
140002b8c  movl  $0xc00, %edx
140002b91  callq *0x140004020             ; MmUnmapIoSpace(va, 0xC00)
140002b99  callq *0x1400040b0             ; MmFreeContiguousMemory(va)
140002ba7  callq ExFreePoolWithTag        ; free 0x78 pool block
```

`IocReadPhysicalBufferOnBsp` (0x1400026B0) is the same shape:
F1 `0x1400026FE`, mmap `0x140002716`, contig `0x140002726`, F2 `0x140002855`,
unmap `0x140002863` (rdx=0xC00), free `0x14000286B`.
(`IocReadPhysicalBufferAndCache` 0x140002EB4 wraps the latter and adds the
optional paged-pool cache copy at 0x140002F09..0x140002F4C.)

`0x248C` handler inside IocDispatchDeviceControl:

```
1400020f2  movl  (%r15), %eax             ; addr = buf[0]
1400020f5  movl  $1, %r12d
1400020fb  movb  %r12b, 0x1b8(%rbx)       ; Unknown1B8[0] = 1     <-- store #1
140002102  movl  %eax, 0x1bc(%rbx)        ; Unknown1B8[4] = addr <-- store #2
140002108  jmp   140001685
```

So the exploitable interleaving of one thread T1 doing 0x201C/0x2018 with S
bytes (flag initially 0) and another thread T2 doing 0x248C is simply:

```
T1: F1 == 0                                (before T2's store #1)
T2: flag=1 (store #1), addr = cached phys
T1: MmAllocateContiguousMemory(S) ...      (N = ceil(S/0x1000) pages)
T2 (maybe again): 0x248C rewrites addr
T1: F2 == 1
T1: MmUnmapIoSpace(VA_contig, 0xC00)       <-- wrong destructor, wrong length
T1: ExFreePoolWithTag(0x78 block)          <-- only correct free
```

The race is one-shot per driver instance for the 0→1 transition (the flag is
monotonic until DriverUnload); the harness reloads the driver per attempt.
Instruction count measured in Unicorn for the whole 0x201C dispatch (driver
.text only): **310 instructions total, 168 inside F1→F2** (window 54% of the
dispatch; wall-clock share is even larger because `KeWaitForSingleObject` waits
for the DPC executed on the BSP).

**Emulator proof (deterministic, instruction-boundary interleaving):**
`race_interleave.py` stops T1 at 0x140002a89 (just after the
`MmAllocateContiguousMemory` call) or at any of 0x140002acf, 0x140002b6a,
0x140002b83, executes a full `0x248C` dispatch on a second stack, restores T1's
registers and lets it finish. Observed map_log (size 0x20 → 1 page):
```
('contig', 32, 32, 12884902016), ('unmap', 12884902016, 3072)
```
i.e. `MmAllocateContiguousMemory(0x20)` then `MmUnmapIoSpace(VA, 0xC00)`
instead of `MmFreeContiguousMemory(VA)`.
Control (0x248C before T1) and pause before F1 give the balanced mapped path:
`[(786432, 3072, 0, VA), ('unmap', VA, 3072)]`.
The 0x2018 read path shows the same mismatch for pauses at 0x14000272c and
0x140002855. See `evidence/race_interleave_proof.txt`.

#### 2.2.1 flag-before-address window → MmMapIoSpace(0, 0xC00)

`0x248C` sets the flag at 0x1400020FB and the address two instructions later at
0x140002102 (same 64-byte cache line, but two separate stores; x86 TSO allows
another CPU to observe store #1 before store #2 commits). Emulator proof:
pause the 0x248C dispatch at 0x140002102 (after store #1), run a complete
0x2018 on another context, resume:

```
0x248C paused at 0x140002102 (flag store done, address store not yet)
   pause: 0x140002102 bp  devext[0x1b8:0x1c0] = 0100000000000000
   concurrent 0x2018: exit status 0 info 32
   map_log: [(0, 3072, 0, ...), ('unmap', ..., 3072)]
   0x248C resumed: exit  devext[0x1b8:0x1c0] = 0100000000000c00
```
→ the concurrent call called `MmMapIoSpace(0, 0xC00)`, mapping **physical page 0**
(IVT / real-mode data area). The same window lets a 0x201C write to physical 0.
Once `0x248C` has completed, the attacker can of course set any 32-bit address
directly; the window is mostly a correctness quirk and a nuisance in
synchronised exploit chains (the first 0x248C must be considered a 2-store
release).

### 2.3 Kernel side of the allocator mismatch (19041.1)

The claimed implication in the earlier report ("pool corruption / bugcheck")
needs precision. From the disassembly:

- `MmUnmapIoSpace(Base, Len)` (RVA 0x2e7940):
  `pages = (Len + (Base & 0xFFF) + 0xFFF) >> 12` (0x1402e7971..0x1402e7991).
  For `Base` page-aligned (what `MmAllocateContiguousMemory` returns) and
  `Len = 0xC00`, **pages = 1**.
  It then calls `0x140250970(MiSystemPtePool = 0x140c4ecc0, Pte, pages)`.
- `0x140250970` (clear PTE range, system-PTE pool):
  `idx = (Pte - [0x140c4ecc0+0x10]) >> 3`;
  `if (idx >= [0x140c4ecc0]) bugcheck`;
  if `pages > 1`: `if (idx+pages-1 >= [pool]) bugcheck; if any bitmap bit in
  [idx,idx+pages) == 0 bugcheck`;
  else: `if (!bit(idx)) bugcheck`;
  bugcheck site 0x1403d91a1: `KeBugCheckEx(0xDA, 0x302, idx, pages, ...)`
  (**0xDA = SYSTEM_PTE_MISUSE, Parameter1 = 0x302**).
  Then it writes zero PTEs and clears the bitmap bits.
- System-PTE reservations: both `MmMapIoSpace` (via `MiMapPhysicalPages` 0x1402e8d68,
  call site 0x1402e8d4c) and `MmAllocateContiguousMemory` (same function, call
  site 0x1402e860d) call `0x14027b644(&0x140c4ecc0, pages)` which reserves
  `pages = ceil(size/4096)` bits. The allocator 0x14027bc88 finds free bit runs
  with `bsf`/`not` over the bitmap starting from a per-pool index; the pool is
  mostly empty in WinPE.
- `MmFreeContiguousMemory(VA)` (0x1402e76b0) is what normally releases the
  object: it looks `VA` up in the `nt!MiContiguousMemory` hash
  (`0x1402e812c`: hash `(VA>>12)*0x9e5f` xorshift, mask `[0x140c190c0]-1`,
  table base `[0x140c190d8]`, stride 0x18, entry = `{+0 u64 VA, +8 u32 magic
  (0x546E6F43 'Cont' / 0x6c6F6F50 'Pool'), +0x10 u64 size}`; lookup compares
  `entry[0]==VA`); **if lookup fails → 0x14040f1e6
  `KeBugCheckEx(0x19 BAD_POOL_HEADER, 0x22)`**; on success it calls
  `MmUnmapIoSpace(VA, record_size)` (0x1402e778e) and then frees the PFNs
  (0x1402e77ec), then releases the record.

Consequences of the raced cleanup (`MmUnmapIoSpace(VA_contig, 0xC00)` on an
allocation of `S` bytes, `N = ceil(S/0x1000)`):

1. **No bugcheck.** 0xDA cannot fire because 0xC00 → 1 page and bit(idx) is
   set. (0xDA would only fire if the same PTE slot were unmapped twice.)
2. Page 0's PTE is zeroed and **its system-PTE bitmap bit is freed** (the
   slot becomes available to future MmMapIoSpace / contiguous allocations).
3. **All N physical pages are leaked**: `MmFreeContiguousMemory` never ran, so
   the PFN reference counts / contiguous-page bookkeeping are never released.
   For `S ≤ 0x1000` that is 1 page; for `S = 1 MiB` it is 256 pages per hit.
4. For `S > 0x1000`: pages 1..N-1 keep their PTEs and bitmap bits → **N-1
   system-PTE slots stay mapped but unreachable** (until reboot).
5. The `'Cont'` **hash record `{VA, 'Cont', S}` is leaked** (never removed).
   A later `MmAllocateContiguousMemory` that reuses the now-free PTE slot gets
   the same VA → the insert path (0x140293038 via 0x1402e8a50) sees a duplicate
   VA key. If the insert rejects the duplicate, the allocation returns NULL
   (driver reports `STATUS_NO_MEMORY = 0xC0000017`); otherwise the record is
   duplicated and a later `MmFreeContiguousMemory` could pick the stale size.
6. Repeatability: `DriverUnload` → fresh `DeviceExtension` (flag 0) → race
   again. `IocUnloadDriver` also frees `CacheBuffer`, deletes the device.

`mi_ptebitmap_model.py` models points 1-3 (`evidence/mi_ptebitmap_model_proof.txt`):
```
R1  race with S=0x20 (N=1 page):  contig alloc -> MmUnmapIoSpace(va,0xC00)
    reserved PTE idx 0 bitmap: [1, 0, 0, 0]
    MmUnmapIoSpace(idx=0, len=0xc00 -> 1 page) cleared
    bitmap after: [0, 0, 0, 0] | leaked phys pages: 1 | stale Cont hash: {0: 32}
    later 1-page MmMapIoSpace gets PTE idx 1
R2  race with S=0x8000 (N=8 pages): only PTE 0 is unmapped
    still reserved (unreachable): PTE idx [1..7]
    leaked: 8 physical pages + 7 PTE slots + 1 Cont record
```

### 2.4 Shared `Unknown180` fields and the 0x2018 cache (lower impact)

- `0x2484` (IocReadPortCommandOnBsp 0x140002BD8) writes `Unknown180[4]` and
  `Unknown180[0xC]`; `0x2488` (IocWritePortCommandOnBsp 0x140002D78) writes
  `Unknown180[4]`; `0x2018`/`0x201C` write `Unknown180[8]` and `[0xC]`.
  `0x242C` echoes `[8]` and `[0xC]` non-atomically → a concurrent caller sees a
  mixed pair from two different IOCTLs (state-confusion in a caller that trusts
  the pair).
- `0x2018` after a successful read
  (`0x140001?` dispatch code): `if (PhysicalBufferAndCache >= 0 && WORD[0x198]==0)
  { a=[0x188]; b=[0x18C]; [0x190]=a; [0x194]=b; if ((a&0x8000)==0) WORD[0x198]=1; }`
  — a torn pair can be latched; `0x190/0x194` have no reader in the driver.
- Cache gate: `IocReadPhysicalBufferAndCache` (0x140002EB4):
  `if ((Unknown180[8] & 0x8000)==0 && CacheSize==0 && CacheBuffer==NULL)
     p = ExAllocatePoolWithTag(PagedPool, v4, 'BSAR');
     CacheBuffer = p; memcpy_s(p, v4, SystemBuffer, v4); CacheSize = v4;`
  (v4 = bytes copied = the requested read size). Disasm 0x140002F09..0x140002F4C.
  Races: (i) `Unknown180[8]` is written by concurrent 0x2018/0x201C calls, so
  the gate is racy (whether the paged-pool copy happens is nondeterministic);
  (ii) the check-then-act over `CacheSize`/`CacheBuffer` lets two concurrent
  0x2018 calls both pass and both allocate → the losing buffer (up to
  attacker-chosen `v4` bytes, PagedPool, tag `'BSAR'`=0x52415342) is leaked
  forever (only unload frees `CacheBuffer`);
  (iii) `CacheSize`/`CacheBuffer` can end in a mismatched pair (size of the
  other call) — `CacheSize` is never read except `== 0`, so harmless.

### 2.5 Racing 0x2460 / 0x2464 — allowlist-bypass TOCTOU (new)

`0x2464` code (inside IocDispatchDeviceControl, starting ~0x14000219E):

```
14000219e  eax = buf[4]                        ; size
1400021a8.. v66 = (size>1 ? size-1 : 0) + 9    ; = size + 8
1400021e2  v68 = ExAllocatePoolWithTag(PoolType, v66, 'IMRW')   ; tag 0x57524D49
14000220a  memcpy_s(v68, v66, SystemBuffer, v66)
14000220f  eax = v68[1]                        ; size (read #1)
140002212.. v70 = 0xD or (size-1)+0xC          ; = size + 0xC
140002228  v71 = ExAllocatePoolWithTag(PoolType, v70, 'MMRW')   ; tag 0x57524D4D
140002244  edx = v68[0]                        ; physical address
14000224f.. allowlist loop over 4 entries @0x140004258
               (0xFED00010, 0xFED01010, 0xFED02010, 0xFED03010)
14000226f  *(u64*)v71 = rdx                    ; v71[0..8] = PA
140002276  eax = v68[1]                        ; size RE-READ  <-- TOCTOU
14000227d  v71[2] = eax                        ; v71[8..12] = size ("v71[2]")
140002281  r13d = v68[1]                       ; size RE-READ #2
14000228b  memcpy_s(v71+0xC, r13d, v68+8, r13d)
140002296  IocWritePhysicalRange(v71, MasterIrp)
               -> MmMapIoSpace(*(u64*)v71, v71[2]); memcpy; unmap
14000229e.. ExFreePoolWithTag(v71, 0); ExFreePoolWithTag(v68, 0)
```

Two independent TOCTOU windows exist because the pool blocks are reachable by
the 0x2460 HPET-read overflow (`0x89FF2460`, known bug: `Length ≥ 8` but the
copy size comes from `buf[4]`):

**Variant A — v68[1] overwrite → heap overflow.**
Pause 0x2464 at 0x140002276 (after v71 was allocated using the old size and
after the allowlist check). A concurrent 0x2460 whose 8-byte system buffer sits
just before `v68[1]` (in the emulator: `sysbuf = v68 + 4`; requires only pool
grooming so that the 0x2460 system buffer block is adjacent to the 0x2464
`IMRW` block) overwrites `v68[1]` with its HPET read bytes. Then:
```
0x2464 paused at 0x140002276
  v68=0x300000000 (size 0x10)  v71=0x300000020 (size 0x14)
  concurrent 0x2460: exit status 0x0 info 8
  v68[1] (size field) now = 0x4000
  0x2464 resumed -> exit status 0x0 info 16384
  memcpy_s: ('0x30000002c', destsize 0x4000, src '0x300000008', count 0x4000)
  mmio maps: [(4275044368, 8, ...), (4275044368, 16384, ...)]
```
`memcpy_s(v71+0xC, 0x4000, v68+8, 0x4000)` writes ~16 KB into a 0x14-byte
nonpaged pool block (heap overflow), then `MmMapIoSpace(0xFED00010, 0x4000)`
and a 16 KB copy; `Irp->IoStatus.Information = 0x4000` instead of `size`.

**Variant B — v71[0] overwrite → arbitrary physical write (allowlist bypass).**
Pause 0x2464 at 0x140002290 (after its `memcpy_s`, before
`IocWritePhysicalRange`). Overwrite `v71[0..8]` with the desired 64-bit physical
address via 0x2460 (`sysbuf = v71`):
```
0x2464 paused after memcpy: v71[0:0x18] = ... (addr=0xfed00010 size=0x100)
concurrent 0x2460 wrote v71[0:8] -> 00 50 34 12 00 00 00 00   (0x12345000)
0x2464 resumed -> exit info 256
mmap log: [(4275044368, 8, ...), (305418240, 256, ...)]
-> allowlisted 0xfed00010 replaced by the raced address 0x12345000
```
The window is the whole `memcpy_s` of the attacker-selected `size` (up to the
input buffer length), so a sized copy (say 0x10000) gives a comfortable
multi-µs window for the 0x2460 thread; the overwrite value comes from the HPET
read (attacker-influenced: HPET config registers can be prepared with 0x2464).
This turns the HPET-fixed write into an arbitrary 64-bit physical write even
before/without the 0x248C+0x201C primitive (which only takes 32-bit addresses).

Both variants were proven deterministically in the Unicorn harness
(`evidence/race_interleave_proof.txt`, sections "0x2464 paused ...").
Pool-adjacency is the only real-world assumption (not proven on real kernel
here).

---

## 3. Exploitation primitives / impact summary

| # | Primitive | How | Limits / notes |
|---|---|---|---|
| P1 | Kernel physical-memory leak | race 0x2018/0x201C (flag 0→1) with size S → contig alloc cleaned with MmUnmapIoSpace | leak S bytes (up to input length) per hit; repeat with driver reload; corrupts system-PTE pool bookkeeping |
| P2 | System-PTE slot leak | same, S > 0x1000 → N-1 slots stay mapped | pool exhaustion DoS; leaked VAs usable as targets |
| P3 | Stale `Cont` hash record | same | one record per hit; duplicate VA on reuse → alloc failure or size confusion |
| P4 | Map physical page 0 | race the two stores of the first 0x248C | tiny window; read/write page 0 |
| P5 | Mixed `Unknown180`/cache-gate state | concurrent 0x2484/0x2488/0x2018/0x201C | info-state confusion; disables/enables cache copy |
| P6 | Paged-pool leak (0x2018 cache double-alloc) | two concurrent 0x2018 both pass cache check | size up to output length, PagedPool 'BSAR' |
| P7 | 0x2464 heap overflow | 0x2460 overflow overwrites v68[1] between alloc and memcpy | requires pool adjacency; size chosen |
| P8 | **Arbitrary 64-bit physical write bypassing HPET allowlist** | 0x2460 overflow overwrites v71[0] during 0x2464 memcpy | requires pool adjacency; window = memcpy size |

None of these gives a direct free/UAF of an attacker-chosen kernel object; the
strongest are P8 (arbitrary phys write) and P1/P3 (repeatable leaks).

---

## 4. What is proven dynamically vs statically reasoned

Proven in Unicorn (real driver code, mocked kernel APIs):
- The F1/F2 mismatch for 0x201C and 0x2018 at 4 distinct pause points
  (0x140002a89, 0x140002acf, 0x140002b6a, 0x140002b83 / 0x14000272c,
  0x140002855), with full 0x248C dispatch on a second stack.
- The 0x2018 cache check-then-act: two BSAR allocations (0x300001900 and
  0x300001920), final CacheBuffer=0x300001920, first buffer leaked
  (`scenario_cache_race` at the end of evidence/race_interleave_proof.txt).
- F1→F2 window = 168 of 310 driver instructions.
- Flag-before-address window → MmMapIoSpace(0, 0xC00).
- 0x2460 overflow → v68[1] → oversized memcpy_s (heap overflow).
- 0x2460 overflow → v71[0] → allowlisted address replaced (0x12345000).
- `mi_ptebitmap_model.py` reproduces the exact 0xDA check logic/param (0x302).

Reasoned from ntoskrnl 19041.1 disassembly (not yet proven on real kernel):
- 0xC00 → 1 PTE in MmUnmapIoSpace; no 0xDA; PTE slot freed; physical pages
  and `Cont` record leaked; 0x19/0x22 if MmFreeContiguousMemory hits a missing
  record; hash layout/count/base globals used by the new race_poc detector.

Real QEMU kernel run: see section 5.

---

## 5. QEMU WinPE real-kernel run (WinPE 19041.1)

Harness: `dynamic-qemu-runner`'s `winpe_exp.iso` (WinPE 19041.1, startnet runs
`IOCEXP.EXE` from the IOCDATA FAT disk); `race_poc.exe` was placed on the disk
as `IOCEXP.EXE` plus `PORTHELP.SYS` (PortHelper). `race_poc.c` does, per
attempt: stop+start the `iocbios2` service (fresh DeviceExtension), scan
`nt!MiContiguousMemory` for `'Cont'` entries (via PortHelper `READ_VA` and
`RDMSR(0xc0000082)` → nt base = LSTAR − 0x3aec80), start 8 threads hammering
`0x89FF2018` (size 0x1000), wait 0–1200 µs, send one `0x248C` (cached
0x0C0000), sleep 8 ms, stop, rescan the hash.

Raw logs: `evidence/qemu1_racelog.txt` (and HAVOC.TXT copy in
`evidence/qemu1_havoc.txt`).

### 5.1 Oracle output — validates the nt structure derivation on the live kernel

```
oracle: lstar=fffff804567c5c80 ntbase=fffff80456417000 hash_count=4096 hash_base=ffffb007ab724000
MiSystemPtePool: count=bcc00 bitmap=ffffadfa0a700000 base=ffff9a4f00000000 flags=90000000b
```
* `ntbase = lstar − 0x3aec80` matches 19041.1 (validated by another agent's PDB).
* `hash_count=4096` and `hash_base=0xffffb007ab724000` are the
  `nt!MiContiguousMemory` hash globals at RVA `0xc190c0` / `0xc190d8`
  (lookup `0x1402e812c`): a 4096-entry table with 0x18-byte entries.
* `MiSystemPtePool.count=0xbcc00` (772,096 PTE bits, ≈3 GB of system PTE VA),
  `bitmap`, `base=0xffff9a4f00000000`, `flags` — the fields at
  0x140c4ecc0..+0x18 used by `MmUnmapIoSpace`/`0x140250970` are exactly as
  derived from the disassembly.
* Service stop/start (`IocUnloadDriver`→`DriverEntry`) worked: all 40 attempts
  completed (fresh `Unknown1B8[0]=0` each time).
* 1300 total `0x89FF2018` calls, 0 failures, no bugcheck.

### 5.2 `'Cont'` hash record leak observed

`nt!MiContiguousMemory` hash scan (count of 0x18-byte entries whose +8 dword is
`0x546E6F43`):

| | before attempts | after 40 attempts |
|---|---|---|
| entries | 1 (`va=ffff9e00bbdd2000 size=7000`) | **392** |
| size distribution | 0x7000 (1) | 0x7000 (1) + **0x1000 (391)** |

The 391 new entries all have `size = 0x1000` (= the 0x2018 request size S),
i.e. they are `'Cont'` records of our contiguous allocations that were never
released. Record count grows monotonically and never shrinks (some VAs seen in
cont_after[k] are still present at attempt 39: VAs persist across reloads).
17 of 40 attempts had a positive delta; deltas ranged 1..105 (e.g. attempt 0:
1→2 with 20 calls; attempt 37: 288→393 with 143 calls).

Caveats / interpretation:
* All leaked records have entry[0] = `VA | 1` while the single pre-existing
  record has a plain VA. The lookup path at 0x1402e8200 does
  `lock incq (%rdx)` on the record's first qword, so the low bit/flags of the
  key are also touched by lookup; the +1 state is a record that was looked up
  but not released.
* One attempt leaked up to 105 records while only 8 threads exist, so the hash
  count delta is a register of leaked records, not a clean "1 = one raced
  call" counter. (Cause: either cascaded VA reuse / duplicate insert after the
  raced cleanup, or unrelated concurrent alloc/free hash leakage; see run 2.)
* The count going 1 → 392 is nevertheless a direct kernel-side observation that
  contiguous-memory records of our calls are being leaked.

### 5.3 Run 2 (independent, cleaner counter: system-PTE bitmap popcount)

`race_poc.c` was extended to also popcount
`nt!MiSystemPtePool.bitmap` (0xbcc00 bits = 96.5 KB, read via PortHelper
`READ_VA`) before and after each attempt and to use `size = 0x2000` (2 pages,
so a raced cleanup leaves page 1's bit set → unconditional +1 bit per hit)
with the 8 ms post-flip sleep removed (immediate stop after 0x248C to avoid
post-flip MmMapIoSpace mapping overflow). Results: `evidence/qemu2_*`.

STATUS: run 2 was started at 22:24 UTC (QEMU under heavy host contention —
several sibling QEMU VMs running concurrently) and hit the 600 s timeout while
still booting (no HAVOC.TXT/RACELOG.TXT written; disk `run2.raw` unchanged).
The expected signature of a race hit would have been `pte_delta >= 1` (one
leaked page-1 PTE bit) plus `cont_after` growth. Run 1 (above) already provides
the kernel-side record evidence; the PTE-popcount run is the cleaner
confirmation that remains open (re-run `race_poc.exe` from this directory on
`winpe_exp.iso` when the host is idle).

---

## 6. Risks, assumptions, version specifics, mitigations

- Version-specific: all nt offsets/addresses are **Windows 10 19041.1**
  (also what the reference ntoskrnl and WinPE use). The driver-side addresses
  are fixed for iocbios2.sys 6.5.4.1 (non-KASLR-independent, 0x140000000 base).
  `MmUnmapIoSpace` 1-page math and the system-PTE bitmap check exist in later
  builds but their field offsets/RVAs differ.
- Pool adjacency (P7/P8) is not proven; it is a classic nonpaged-pool
  feng-shui problem (0x2460 8-byte system buffer next to a live 0x2464 block).
- The race is one-shot per driver load (flag monotonic); repeated attempts need
  service stop/start (assumed to work; to be verified by the QEMU run).
- P1/P2 leak only: no immediate corruption; needs many hits for exhaustion.
- Mitigations: nothing in the driver prevents concurrent IOCTLs (buffered,
  non-exclusive, no Mutex/Interlocked anywhere). Fix would be to read the flag
  once into a local and choose alloc+free consistently, and to guard the
  `Unknown180`/cache with a spinlock; 0x2464 should cache `v68[1]` in a local
  and use `Interlocked`-style single read; 0x2460 should bounds-check size.

---

## 7. New bugs found here (evidence)

1. **0x248C flag/address store order** — flag byte stored before address; a
   concurrent reader can map physical 0 (`Unknown1B8[5]` read at 0x140002a65 /
   0x140002707 before 0x140002102 executes). Proven in Unicorn.
2. **0x2464 size TOCTOU (`v68[1]` re-read after allocation)** — heap overflow
   when raced with 0x2460 overflow. Proven in Unicorn.
3. **0x2464 physical-address TOCTOU (`v71[0]` consumed after memcpy)** —
   arbitrary 64-bit physical write / allowlist bypass when raced with 0x2460.
   Proven in Unicorn.
4. **0x2018 cache check-then-act** — `CacheSize==0 && CacheBuffer==NULL` then
   allocate/store, no lock → double paged-pool allocation leak (P6).
5. **Correction of the prior report's consequence claim for the allocator
   mismatch**: 0xC00 maps/unmaps 1 page (not 3), so no 0xDA; instead the leak
   is of the physical pages + all but one PTE + the 'Cont' hash record, and
   the freed PTE slot is reusable.
