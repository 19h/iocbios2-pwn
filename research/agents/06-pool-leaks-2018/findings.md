# iocbios2.sys information-disclosure weaponization: 0x2018 over-read, pool tails, 0x2420 stack leak, 0x242C PA echo

**Author:** pool-leaks-2018 (subagent)
**Target:** `iocbios2.sys` 6.5.4.1 (SHA-256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`), reference ntoskrnl `10.0.19041.1_x64`
**Date:** 2026-12-26
**Artifacts (this directory):** `pool_model_emu.py`, `pool_leak_poc.py`, `emulator_pool_leaks.txt`, `ioc_emu.py`, `iocbios2.sys`, `iocbios2.c`

---

## 1. Executive summary — top weaponization ideas

1. **The "6-byte" 0x89FF2018 bug is actually a reusable, zero-fill-proof 6-byte stale-pool read at an attacker-chosen offset `S` inside a chosen size-class block.** On 19041.1 the METHOD_BUFFERED SystemBuffer is allocated with PoolType `0x204` (NonPagedPoolNxCacheAligned), tag `'Io  '` (`0x20206f49`), from `max(InLen,OutLen)`. A cache-aligned allocation adds `ExPoolAlignment=0x40` and returns a 0x40-aligned pointer inside the raw block, leaving `0x10..0x40` bytes of slack **after** the requested size. With `InLen = OutLen = S` and `Request->Size = S`, the driver's `memcpy_s(v4=S, Request+6)` reads 6 bytes past `SystemBuffer+S` — i.e. the stale first 6 bytes of the 16-byte slack window (or the next block's POOL_HEADER when `S > 0xF90`).
2. **Heap feng shui using only the driver's own allocations leaks driver KASLR and nonpaged-pool addresses.** The driver's `0x78`-byte DPC/KEVENT blocks (`ExAllocatePoolWithTag(0x200,0x78, 0x52494d53 "SMIR")`, raw block `0x90`) contain `KDPC.DeferredRoutine` (= `iocbios2!IocWritePortForPhysicalReadDpc`, RVA `0x3030`), `KDPC.SystemArgument1` (= the block's own heap address), self-referential `KEVENT.WaitListHead`, and `DeferredContext`. A 4-call sequence (one `0x2484` seed, then `0x2018` with `S=0x38` repeated) recycles each call's `0x90` SMIR block into the next call's SystemBuffer and leaks `0x140003030` (driver base + 0x3030) and a pool pointer in the emulator. The same sliding-window read applied to other size classes leaks **any freed nonpaged object's tail**, e.g. an IRP's `IO_STACK_LOCATION.DeviceObject/FileObject/CompletionRoutine` for raw class `0x130` with `S=0xD8` (model proof included).
3. **The 0x2448/0x2484/0x2488 "uninitialized pool tail" bugs are neutralized on Windows 10 19041.1 by an I/O-manager zero-fill.** `nt!IopXxxControlFile` (RVA `0x5e113a`) zeroes `SystemBuffer[InLen:OutLen]` whenever `InLen < OutLen` (flag `0x140cf47d8==0` on this build). Therefore those three IOCTLs return zeros (not stale pool) on 19041.1; a model run with the zero-fill disabled recovers the claimed full-length stale reads (996/1000 bytes stale for 0x2448, 235/248 for 0x2484 with class-matched priming). The only tail leaks still alive on 19041.1 are **0x2018 (6 bytes)** and **0x245C with OutLen<=7** (its `Information=8` exceeds the S=7 SystemBuffer by 1 stale byte).
4. **The 0x2420 faulting-RDMSR "kernel stack leak" is deterministic `0x15` (SeAuditPrivilege LUID), not a KASLR/secret leak.** `rdmsr` faults are caught by IocReadMsr's `__except(1)` (scope filter RVA 1, handler 0x13fc), which leaves `Src` uninitialized; IocReadMsrToBuffer copies it. Disassembly and a Unicorn write trace prove the `Src` slot (`rsp+0x30`) aliases the `[rsp+8]` slot where `IocCallerHasAuditOrEnvironmentPrivilege` wrote the literal `0x15` (`mov qword [rax+8],0x15` at RVA `0x73ee`) earlier in the same 0x2420 request. Output is always 8 bytes `15 00 00 00 00 00 00 00`.
5. **0x242C returns the low 32 bits of the physical address of the driver's transfer buffer (`MmGetPhysicalAddress`), plus a read/write mode bit.** After a fresh `0x2018`/`0x201C` (before any `0x248C`), that transfer buffer is `MmAllocateContiguousMemory(v4, 0xFFFFFFFF)`, so the leaked PA is guaranteed <4 GiB and is a physical-address oracle for the contiguous allocator. After `0x248C`, it echoes the cached PA (from `MmMapIoSpace`) and `EBX` becomes 1 after `0x201C` (0 after `0x2018`). It is not a virtual/KASLR leak.

---

## 2. Exact API surface / wire formats for the disclosure IOCTLs

All are `METHOD_BUFFERED` (device type 0x89FF, function codes as below), `FILE_ANY_ACCESS`, gated by `IocCallerHasAuditOrEnvironmentPrivilege` (either `SeAuditPrivilege` LUID 0x15 or `SeSystemEnvironmentPrivilege` LUID 0x16). In the decompiled dispatch, "Options" is `IO_STACK_LOCATION.DeviceIoControl.InputBufferLength` (+0x10) and "Length" is `OutputBufferLength` (+0x08). The I/O manager allocates the SystemBuffer as `max(InputBufferLength, OutputBufferLength)` and copies `InputBufferLength` bytes from the user buffer.

| IOCTL | Dispatch checks | Request (SystemBuffer input) | Response / Information | Disclosure bug |
|---|---|---|---|---|
| `0x89FF2018` | InLen>=7, OutLen>=`Request->Size` | `+0x00 u32 Size(v4)`; `+0x04 u8 PortLow`; `+0x05 u8 PortValue`; `+0x06 u8 Data[v4]` | copies v4 bytes from a contiguous/mapped transfer buffer (populated by `memcpy_s(transfer, v4, Request+6)`); `Info=v4`; also does `out PortLow, PortValue` on BSP via DPC | reads `v4` bytes starting at `Request+6`; when `6+v4 > max(InLen,OutLen)` reads 6 bytes of slack/next header. Also conditionally caches result in paged `CacheBuffer` tag `BSAR` |
| `0x89FF2448` | InLen>=0x10, OutLen>=0x408 | `+0x00 u64 ProcessorMask`; `+0x08 u32 Leaf` | `CompletedMask` u64 at +0, `Processor[64]` (16-byte CPUID_REGS) at +8; writes only selected CPUs; `Info=0x408` fixed | "uninit tail": after 0x8+16*N written bytes rest is untouched, but zero-filled by nt on 19041.1 |
| `0x89FF2484` | InLen>=0x17, OutLen>=8 | `+0x04 u16 Port`; `+0x06 u32 Command` (low byte is OUTed); `+0x0A u8`, `+0x0F u32`, `+0x13 u32` unused | allocs `0x78` SMIR + `8` SMIR, OUTs `(u8)Command` to `Port` on BSP, outputs 8 bytes `{Command, 0}`, `Info=OutLen` | "uninit tail": bytes after the 8-byte result up to OutLen; zero-filled by nt on 19041.1 |
| `0x89FF2488` | InLen>=0x17, OutLen>=4 | same + `+0x0B u32 EchoData` (unused) | allocs `0x78` SMIW, OUTs `(u8)Command` to `Port`, writes 4-byte status at +0, `Info=OutLen` | same tail bug; zero-filled by nt on 19041.1 |
| `0x89FF245C` | InLen>=7, **no OutLen check** | 7 bytes (no field consumed except `MasterIrp->Ebx` copied to a stack local) | writes nothing to SystemBuffer; sets `Info=8` always | with InLen=7 and OutLen<=7, S=7, Information=8 -> returns 8 bytes, byte 7 is stale slack; also writes 8 bytes to user even if user output buffer is smaller |
| `0x89FF2420` | InLen>=0xC, OutLen>=8, MSR in 46-entry allow-list | `+0x00 u32 MsrIndex` (+0x04..+0x0B ignored by IocReadMsrToBuffer) | `IocReadMsrToBuffer` copies 8-byte `Src`; `Info=8`, status 0 even when RDMSR faults | faulting allowed MSR returns uninitialized stack `Src` (deterministic 0x15, see §6) |
| `0x89FF242C` | OutLen>=8 (no InLen check) | none | `EAX = *(u32*)(DeviceExtension+0x188)`, `EBX = *(u32*)(+0x18C)`; `Info=8` | leaks low32 PA of last transfer buffer and a read/write mode bit |
| `0x89FF248C` | InLen>=4 (no OutLen check) | `+0x00 u32 physical address` | no SystemBuffer write; `Info=4` | sets global cached-PA flag/addr; enables 0x2018/0x201C `MmMapIoSpace(cached_phys,0xC00)` path; echoes 4 input bytes |
| `0x89FF2460` | InLen>=8, OutLen>=8 | `+0x00 selector u32` (12-entry HPET list), `+0x04 u32 size` | copies `size` bytes from mapped physical/HPET page into SystemBuffer; `Info=size` | overflow bug (known); `Info=size` can exceed SystemBuffer and out buffer |

`0x89FF2004` is unprivileged (returns 0x06050104). Everything else requires the gate.

---

## 3. Exact ntoskrnl 10.0.19041.1 buffered-I/O and pool model (RVAs from reference ntoskrnl)

These facts drive all heap calculations and were checked against the reference `ntoskrnl_10.0.19041.1_x64.exe` disassembly.

1. **`NtDeviceIoControlFile` wrapper (RVA `0x5e07e0`)** copies user args to the inner function and stores byte `1` at `[rsp+0x50]` before calling `IopXxxControlFile` (inner entry RVA `0x5e0844`). That byte becomes inner `[rsp+0x180]` and makes the pool-type selector at RVA `0x5e0c6d..0x5e0c7b` compute `ecx = 0x204` (NonPagedPoolNxCacheAligned); a kernel-mode caller with 0 would get `0x200` (NonPagedPoolNx).
2. **SystemBuffer allocation (RVA `0x5e10b7`):** size = `max(InputBufferLength, OutputBufferLength)` (the `cmp r12d,r15d; cmova` at `0x5e10ba..0x5e10bd`), then `call 0x140287924` which sets `r8d = 0x20206f49` (`'Io  '`) and calls pool allocator wrapper `0x140286e60`. So every user `DeviceIoControl` SystemBuffer is **raw nonpaged NX cache-aligned, tag `'Io  '`, size S = max(InLen,OutLen)**.
3. **Raw block sizing in `ExpAllocatePoolWithTag` path (RVA `0x2936ec`/`0x293794`):**
   - `r14 = request_size`; `add r14,0x10` (POOL_HEADER); if requested size was 0, uses 1.
   - Cache-aligned bit is `pooltype & 4` (RVA `0x293895`). If set: `r14 += ExPoolAlignment` (global `0x140cfb5b8`); compare against `0xfe0`; if `r14 > 0xfe0`, subtract alignment and clear the bit (RVA `0x293abf..0x293ad7`).
   - round to 0x10: `r14 = (r14 + 0xf) & ~0xf` (RVA `0x29389f..0x2938aa`).
   - `ExPoolAlignment` is initialised at RVA `0x9ddacc..0x9ddaf3` from dword `0x140cfa0c8` (= `0x40` in the image, CPU cache-line size) using `bsr`/`1<<`, stored at `0x140cfb5b8` => **0x40**.
   - For request `S` (S multiple of 0x10, S<=0xF90): raw block `L = S + 0x50`. Returned payload `P` is 0x40-aligned (`0x29505c` aligns `B+0x10` up to 0x40, writes a new header at `P-0x10`, and puts the leading pad `d = P-(B+0x10)` (0,0x10,0x20,0x30) into a split fragment). Block-relative payload capacity after `P` = `S + 0x40 - d`; unused slack after the requested S bytes = `0x40 - d` (0x10..0x40).
   - If `S` in `[0xF91, 0xFE0]`: alignment bit is dropped; `L = round_up(S+0x10,0x10)`, `P = B+0x10`, and for S multiple 0x10 `P+S = B+L` = exactly the next raw block's POOL_HEADER.
   - If requested size > 0xFE0: large-pool path at RVA `0x293aec` (page-granular; not modelled here).
4. **POOL_HEADER writer (RVA `0x2938d9..0x2938fc`):** at block base `B`: `+0 PreviousSize`, `+1 PoolIndex`, `+2 BlockSize = L>>4`, `+3 PoolType = ((pooltype & 0x6d) | 0x02)` (so 0x200 -> byte `0x02`; 0x204 -> byte `0x06` until the splitter clears bit2 at old block and sets it on new block), `+4 u32 PoolTag`, `+8 u64 ProcessBilled/0`.
5. **Cache-align splitter (RVA `0x29505c`):** clears bit2 of old header at B, builds new header at `B+d` with `PreviousSize=d>>4`, `BlockSize=(L-d)>>4`, `PoolType=old|4`, copies PoolIndex/Tag; if `PreviousSize>1` (d>=0x20) writes `pool_key ^ (B+d)` at old payload `B+0x10`. The key is the 64-bit value at `0x140cfb9d0` (initialised randomly at RVA `0x9ddae3`; I refer to it as `ExPoolCookie` for brevity). This is the pool free-list pointer encoding key.
6. **Tail zero-fill (RVA `0x5e113a`):** when `InputLen < OutputLen` and dword `0x140cf47d8 == 0` (image value 0; no write refs in ntoskrnl), calls `memset(SystemBuffer + InputLen, 0, OutputLen - InputLen)`. This happens after the input copy and before dispatch. If InputBuffer pointer is NULL, the earlier probe code zeroes InputBufferLength, so whole buffer gets zeroed. **On 19041.1 every byte of the SystemBuffer within `max(InLen,OutLen)` is therefore initialised** (input or zero), killing in-buffer tail leaks.
7. **Completion copy (RVA `0x283672..0x2836a1`):** `memcpy(UserBuffer, Irp->AssociatedIrp.SystemBuffer, Irp->IoStatus.Information)` with **no clamp to OutputBufferLength**. So any IOCTL returning Information > SystemBuffer size copies past the allocation into the user output (and beyond the declared user buffer).

Model simplifications (state explicitly): LIFO per-size-class free lists; no coalescing; no lookaside; 4 KiB page carving in `pool_model_emu.py` `_carve()` (page wrap discards tail unless `page_size` enlarged for a demo); ProcessBilled=0; no quota accounting. All synthetic pointers are real addresses in the model arena `0x000F900000000000` (52-bit Unicorn-safe alias of `0xFFFF900000000000`; `pool_leak_poc.py` canonicalises leaked low-48-bit values with bit47->0xFFFF).

---

## 4. Driver allocation inventory (exact sizes/types/tags)

From `target/iocbios2.c` and the disassembly. Driver `PoolType` global is set by `IocInitializeDriver` to `0x200` (NonPagedPoolNx) on Windows >= 6.2 (RVA `0x8000`); all `ExAllocatePoolWithTag` calls use it except CacheBuffer (PagedPool=1).

| IOCTL/path | Allocation | Request size | Raw block L (non-cache) | Lifetime / pointers in payload |
|---|---|---|---|---|
| 0x2018 (`IocReadPhysicalBufferOnBsp`) | `ExAllocatePoolWithTag(0x200, 0x78, 0x52494d53)` — bytes `"SMIR"` | 0x78 | 0x90 | memset 0 then filled; KEVENT at +0x18 (WaitListHead Flink/Blink at +0x20/+0x28 = `payload+0x20` self pointers); **KDPC at +0x30**: DpcListEntry +0x38, ProcessorHistory +0x40, **DeferredRoutine +0x48 = IocWritePortForPhysicalReadDpc RVA 0x3030**, DeferredContext +0x50 = payload+0x18, SystemArgument1 +0x58 = PoolWithTag=payload, SystemArgument2 +0x60, DpcData +0x68, status +0x70. Freed before return |
| 0x201C (`IocWritePhysicalBufferOnBsp`) | same 0x78, tag `0x57494d53` bytes `"SMIW"` | 0x78 | 0x90 | same layout; DeferredRoutine = IocWritePortForPhysicalWriteDpc RVA 0x30C0 |
| 0x2484 (`IocReadPortCommandOnBsp`) | two: 0x78 tag `"SMIR"` and 8 tag `"SMIR"` | 0x78 / 8 | 0x90 / 0x20 | 0x78 layout as above with DeferredRoutine = IocPortCommandReadDpc RVA 0x1430; the 8-byte block is status/data output. Both freed |
| 0x2488 (`IocWritePortCommandOnBsp`) | one 0x78 tag `"SMIW"` | 0x78 | 0x90 | DeferredRoutine = IocPortCommandWriteDpc RVA 0x14D0 |
| 0x2454 | first: tag `0x57524d49` bytes `"IMRW"`, size `v21 = (Ebx<=1?0:Ebx-1)+9` (= 9 if Ebx<=1, else Ebx+8) | 9..attacker | round_up(size+0x10,0x10) | first `v21` bytes are copied verbatim from SystemBuffer (attacker-controlled); freed at end (unless second alloc fails, see §9) |
| 0x2454 | second: tag `0x57524d4d` bytes `"MMRW"`, size `v25 = (Ebx>1?Ebx-1+0xD:0xD)` = `Ebx+0xC` | attacker+4 | round_up(size+0x10,0x10) | built structure: qword physical destination +0, dword size +8, attacker data +0xC; freed |
| 0x2464 | same IMRW + MMRW sizes/tags | attacker | same | same; first leaked if second alloc fails; also leak on some selector failures |
| driver init (`IocFindBootstrapProcessor`) | `0x8`, tag `0x44505342` bytes `"BSPD"` | 8 | 0x20 | only at load; freed |
| 0x2018 cache (`IocReadPhysicalBufferAndCache`) | `PagedPool(1)`, size = last read length v4, tag `0x52415342` bytes `"BSAR"` | read size | paged | allocated at most once (when `(Unknown180[8] & 0x8000)==0 && CacheSize==0 && CacheBuffer==NULL`), copies the read output, never read again; freed at unload only. Separate paged pool class, not reachable by nonpaged SystemBuffer |

No pool allocations occur in 0x2448/0x2444/0x2420/0x2424/0x2428/0x242C/0x2430/0x2434/0x2440/0x244C/0x2450/0x2458/0x245C/0x2460/0x248C handlers (all use stack or MmMapIoSpace / contiguous memory).

---

## 5. Weaponization detail

### 5.1 0x89FF2018 — turning the 6-byte over-read into a sliding, size-class-aware stale-block read

Given `S = max(InLen,OutLen)` and `v4 = *(u32*)Request`, the driver does:
```
memcpy_s(transfer, v4, (char*)SystemBuffer + 6, v4);
...
memcpy_s(SystemBuffer, v4, transfer, v4);   // output = SystemBuffer old [6, 6+v4)
```
With `InLen = OutLen = S` and `v4 = S` (valid because OutLen>=v4), the input copy fills SystemBuffer[0:S] and no zero-fill runs (InLen>=OutLen). Output bytes `[0, S-6)` are user data, and the **last 6 bytes of the response are the bytes at `SystemBuffer+S .. S+5`** — i.e. 6 stale bytes immediately beyond the requested size. This is independent of the 19041.1 zero-fill (with InLen=7, OutLen=S the last 6 are equally stale; the middle becomes zero).

Address mapping for a cache-aligned SystemBuffer of raw block L (`L = S+0x50`, S multiple 0x10):
- B = raw block base; P = B + 0x10 + d (d∈{0,0x10,0x20,0x30}); prior occupant payload starts at B+0x10.
- Leaked bytes = prior payload offsets `[d+S, d+S+5]`.
- For a fixed size class L, S can be any of the 16 values `[L-0x5F, L-0x50]`. Sweeping S covers prior payload offsets `d+[L-0x5F .. L-0x4B]` = **21 bytes** (overlapping 6-byte windows). For L=0x90: S∈0x31..0x40, covering d+0x31..d+0x45.
- To hit a specific field F of a prior object, choose S = F-d (or F-d-1..F-d-5) with d one of the four pad values. Since d is determined by the raw block address mod 0x40, and raw blocks of a page cycle mod 0x40 in steps of L mod 0x40, retries cycle d through {0,0x10,0x20,0x30}.
- **Boundary case S>0xF90:** cache alignment is dropped; for S=0xFA0..0xFE0 (multiple 0x10), `P+S` is exactly the next raw block's POOL_HEADER start. The 6 returned bytes are `[PreviousSize, PoolIndex, BlockSize, PoolType, TagBytes0..1]`. Emulator (page_size 0x10000 to place a same-call 0x78 SMIR block after the 0xFB0 block) returned `00 01 09 02 53 4d` = PrevSize 0, PoolIndex 1, BlockSize 9 (0x90), PoolType 2, tag first bytes `S`,`M` (`SMIR`). This is a **pool-header/tag adjacency oracle** and confirms what object follows the SystemBuffer block. With real 4 KiB page wrap the 0xFB0 block ends near the page boundary and the model returned zeros for the page tail (the next 0x90 block did not fit in the remaining 0x50; real pool remainder handling should be confirmed by poolmon/`!pool`).

**Important nuance:** for S<=0xF90 the 6 bytes never reach the next block header — they remain inside the SystemBuffer's own cache-align slack. Claims that 0x2018 always leaks the adjacent block's POOL_HEADER are wrong for normal sizes. The leak is still powerful because it exposes stale bytes of **the block itself** (the prior occupant of that size class).

### 5.2 Heap feng shui using the driver's own SMIR/SMIW DPC blocks (proven in emulator)

Sizes: every 0x2018/0x201C/0x2484/0x2488 call allocates a 0x78 request (`L=0x90` raw). Those blocks contain kernel text and heap pointers as listed in §4. To leak them with 0x2018, choose S in the 0x90 class (S=0x31..0x40). Use S=0x38 so the leaked window is 6 bytes at prior offset d+0x38..d+0x3d:
- d=0x20 -> prior 0x58 -> `KDPC.SystemArgument1` = PoolWithTag (the payload address, pool heap pointer)
- d=0x10 -> prior 0x48 -> `KDPC.DeferredRoutine` (driver text pointer; RVA 0x3030 for 0x2018 or 0x1430 for 0x2484 blocks)
- d=0x30 -> prior 0x68 -> `KDPC.DpcData` (real nt !KeInsertQueueDpc likely stores a per-CPU DPC-data pointer; model leaves 0 — see static note)
- d=0x00 -> prior 0x38 -> `DpcListEntry` (normally 0)

Why it works (allocator ordering): each 0x2018 call allocates its SystemBuffer first (consumes the top 0x90 free block, which is the previous call's SMIR block) and then allocates a new 0x78 SMIR block in the handler (freed before return, becoming the next 0x90 free block). If the SystemBuffer's cache split has d>0, its remainder block moves to class `0x90-d` (0x80/0x70/0x60), so the newly freed SMIR block is the only 0x90 block on the free list for the next call. With a fresh 4 KiB pool page, consecutive 0x90 blocks have bases 0x90 apart so d cycles {0x30,0x20,0x10,0x00}: in 4 calls one has d=0x10 and leaks `DeferredRoutine`.

**Emulator sequence (exact requests, see §7):**
1. Seed one 0x2484 with `InLen=0x17`, `OutLen=0x100`, input port 0x80. This allocates and frees a 0x90 SMIR block (with IocPortCommandReadDpc pointers) without the 0x2018 CacheBuffer paged allocation side effect.
2. Send 0x2018 with `InLen=OutLen=0x38`, input: `u32 Size=0x38`, byte+4=0x80, byte+5=0, bytes 6..0x37 = filler.
3. Repeat up to 4+ times; inspect the last 6 bytes. Output from model:
   - call #0: raw=...150 d=0x20 leak6=`600100000090` (= 0xFFFF900000000160 heap ptr)
   - call #1: raw=...200 d=0x30 leak6=`000000000000`
   - call #2: raw=...2e0 d=0x10 leak6=`303000400100` (= 0x140003030, driver base+0x3030)
   - call #3: raw=...370 d=0x00 leak6=`000000000000` (d=0 block then ping-pongs; start a fresh class/seed or use another size class/thread if needed)
4. Real KASLR recovery: driver base = leaked - 0x3030 (0x2018-produced blocks use IocWritePortForPhysicalReadDpc at RVA 0x3030; 0x2484 blocks use 0x1430; check which handler produced the block). Low-6 bytes of a canonical x64 text pointer are enough because bytes 6-7 are 0xFFFF.
5. To target the wait-list self pointer or DeferredContext/SystemArgument fields, vary S across 0x31..0x40 (or pick S specific to a d); the union covers 21 bytes around the DPC region.

**Robustness/constraints:** The give-away is d∈{0,0x10,0x20,0x30}; the d=0 block keeps class 0x90 when freed and, under LIFO, stays on top of the 0x90 free list, trapping subsequent 0x90 leaks on that block. Mitigations in a real exploit: try multiple size classes (0x90 for SMIR, 0x130 for IRP/etc), harness natural pool activity to change the top, use concurrency so one thread holds the d=0 block while another allocates, or trigger an allocation-failure leak (0x2454/0x2464 second alloc fail) to pin a block. On real Windows the free list and coalescing are richer than the model; empirically retry and identify a canonical 0xfffff8.../0xffff9... 6-byte leak.

### 5.3 Arbitrary-object block reuse via the class-matching formula (IRP example + candidate system objects)

For any nonpaged pool block of raw size L (small path L≤0xFE0) that you can free, pick S in `[L-0x5F, L-0x50]` so the cache-aligned SystemBuffer request produces raw block L. If it reclaims the top free block of class L, the 0x2018 window reads the freed object's payload offsets `d+[L-0x5F..L-0x4B]`. (On builds without tail zero-fill, 0x2484/0x2448 with the same S match class L and return a much larger stale range.)

Concrete target classes (confirm exact sizes/tags on the target with poolmon/`!poolused`):
- **`_IRP` (tag `'Irp '` 0x20707249, allocation `0xd0 + 0x48 * StackSize`).** For a directly-opened device stacksize=1: size 0x118 -> raw L=0x130 -> choose S=0xD1..0xE0; the SystemBuffer window covers prior payload d+0xD1..d+0xE5, i.e. the embedded `IO_STACK_LOCATION` at +0xD0: `DeviceObject` +0xF8, `FileObject` +0x100, `CompletionRoutine` +0x108, `Context` +0x110, and for d=0 the length fields. This leaks the iocbios2 device object pointer, FILE_OBJECT pointer, an nt text pointer (completion routine), etc. Ordering caveat: each current IOCTL also allocates a 0x130 IRP before its SystemBuffer, consuming the top of the 0x130 free list; use two concurrent IOCTLs whose SystemBuffers are a different class to leave two freed IRPs stacked, then issue a third with a 0x130 SystemBuffer (S≈0xD8..0xE0) to reclaim the second IRP. Emulator section H shows the direct reuse read with a synthetic IRP-shaped 0x118 block: S=0xD8, d=0x20 leaks `7856341200f8` = canonical `0xFFFFF80012345678` (the stored IO_STACK.DeviceObject).
- **Object-manager objects (Event/Mutant/Semaphore/Timer; named objects):** small allocations (typically raw 0x60..0x90); KEVENT bodies contain WaitListHead self-pointers, and `_OBJECT_HEADER` may hold SecurityDescriptor/name-info pointers. For raw 0x60 use 0x245C OutLen=7 (1 byte at d+7) or 0x245C-free? 0x2018 minimal class 0x60 has S∈0x1..0x10 but L=0x2018 requires InLen>=7 so S>=7 (S=7..0x10 can cover d+7..d+0x15 via window at S and S+5; e.g., S=0x0F -> prior d+0xF..d+0x14). This can leak a low 6 bytes of a KEVENT pointer if aligned.
- **FILE_OBJECT / Registry key / ALPC / ETW / process-token objects:** any freed block whose raw class matches an S; they contain pointers to device objects, VPB, KCB, ports, token/SID, thread/process structures. Use the class formula and confirm tag/class with poolmon; these give heap/object pointers and (for completion/thread-start pointers) text/KASLR.
- **Pool cookies:** the free-list link stored at a freed block's payload[0..7] is `ExPoolCookie ^ next_header` (key at nt+0xcfb9d0), and the cache-align splitter writes `cookie ^ new_header` at old payload[0..7] when d>=0x20. Our leak windows start at payload offset >=7 (0x245C d=0 reads byte7 only; 0x2018 min S=7 starts at d+7), so only the top byte of an encoded link can be sampled by these two bugs; payload offsets 0..6 are not directly reachable. On no-zero-fill builds, 0x2484 still starts at offset 8. If another disclosure (e.g. overflow) exposes payload[0..6], the cookie-plus-heap-pointer leaks recover the encoding key. Pool header bytes 8..15 (ProcessBilled, an EPROCESS pointer for quota allocations) are not reachable with the 6-byte OOB, which only reads bytes 0..5 of the next header.

### 5.4 Uninitialized pool tails: 0x2448 / 0x2484 / 0x2488 / 0x245C on 19041.1 vs other builds

- **0x2448:** writes `CompletedMask` (8 bytes) and one 16-byte `Processor[i]` per selected active CPU; `Information=0x408` fixed. OutLen must be >=0x408. On 19041.1: if InLen<OutLen (typical InLen=0x10), nt zeroes [InLen,OutLen); all returned unwritten bytes are zero. If InLen>=OutLen, input filled them. No stale disclosure. On no-zero-fill builds: with `ProcessorMask=0`, 0x3F0 bytes after +8 are stale. Model with `zero_fill=False` and a 0x450-byte IMRW block (`L=0x460`) primed with a repeating pattern: `out[0x18:0x28]=aa222930373e454c535a61686f767d84`, 996/1000 nonzero; with `zero_fill=True`: 0/1000 nonzero.
- **0x2484 / 0x2488:** `Information=OutputBufferLength` (arbitrary S). On 19041.1, if OutLen>InLen zero-fill fills [InLen,OutLen); if OutLen<=InLen the input copy filled all returned bytes. The 8-byte (0x2484) / 4-byte (0x2488) driver write only overwrites part of initialized data. So no stale there. On no-zero-fill builds: a class-matched block (0x140-byte IMRW for OutLen=0x100, raw 0x150) produced 235/248 nonzero bytes after offset 8 in the model (`out[8:24]=22110000000000000000000000000014`).
- **0x245C:** still useful on 19041.1. With InLen=7 and OutLen=7 (or 0..6), S=7 and no zero-fill; Information=8 copies SystemBuffer bytes 0..7; bytes 0..6 are input, **byte 7 is the stale byte at prior payload offset d+7** (raw class 0x60; d∈0,0x10,0x20,0x30 -> offsets 7,0x17,0x27,0x37). Model: primed 0x50-byte IMRW block (L=0x60) with payload bytes `...`, 0x245C output `0102030405060737`; prior[d+7]=prior[0x17]=0x37. Requires user output buffer >=8; if OutLen<7 the kernel also overruns the user-declared output length (see §7 of nt RVA 0x283672).
- `0x244C` on HalGetBusData failure on 19041.1: OutLen>=8 required, so any stale bytes between InLen and 8 are zero-filled; the failure result is the input prefix + zeros (not pool data). The "stale" claim only holds on no-zero-fill builds. Same for 0x2450/0x2454 failure fallbacks (they echo/zero).

### 5.5 0x2420 faulting-RDMSR stack leak — exact stack-slot proof

- Dispatch path: `call IocCallerHasAuditOrEnvironmentPrivilege` at RVA `0x16b8`; `call IocMsrIndexIsAllowed` at `0x16c4`; `call IocReadMsrToBuffer` at `0x16d8` (same dispatch RSP `S`).
- `IocCallerHasAuditOrEnvironmentPrivilege` (RVA `0x73dc`): `mov rax,rsp`; at `0x73ee` `mov qword ptr [rax+8], 0x15`; at `0x73fc` `mov qword ptr [rax+0x10], 0x16`. Since callee entry `rax = S-8`, this writes `0x15` at `[S]`.
- `IocReadMsrToBuffer` (RVA `0x7298`): `push rbx; sub rsp,0x20`; `lea rdx,[rsp+0x30]` and passes to IocReadMsr -> `Src` at `[S]`. If `rdmsr` faults, the `.pdata`/unwind scope for IocReadMsr (unwind RVA `0x4850`) has `filter=1`, target `0x13fc` -> returns `0xC0000001` without writing `*Value`. IocReadMsrToBuffer ignores the status and memcpy_s's 8 bytes from `[S]` to the SystemBuffer. So the response is always `15 00 00 00 00 00 00 00`.
- The three "broken" filters (RVA 0x3482/0x349f/0x34bc) are used by other functions (IocReadPciConfig8 scope filter 0x34bc; DPC/port scopes 0x349f/0x34bc), not by IocReadMsr.
- Impact: a reliable 8-byte kernel-stack read but of a constant LUID; no KASLR/pointer. It can act as a "gate path executed" oracle and confirms the exact stack layout. Faulting MSR choice: any allow-listed MSR that #GPs on the target CPU (e.g. model-specific entries 0x606,0x610,0x611,0x614,0x620,0x621,0x638-0x641,0x648-0x64F,0x690,0x6B0,0x770,0x774; verify against CPUID/MSR availability). If a non-faulting allowed MSR is used, the path returns the actual MSR value normally.

### 5.6 0x242C physical-address echo

`0x242C` reads `*(u32*)(DeviceExtension+0x188)` and `*(u32*)(DeviceExtension+0x18C)`. Those offsets are `Unknown180[8]` and `Unknown180[0xC]`, initialised to 0 in `IocInitializeDriver`. They are written only by `IocReadPhysicalBufferOnBsp` (0x2018) and `IocWritePhysicalBufferOnBsp` (0x201C) after the DPC:
- `PoolWithTag[1].HighPart` (+0x0C) = `EchoSecondOut` = low32 of `*(u64*)TransferContext = MmGetPhysicalAddress(transfer_buffer)` (the handler passes v6=pool[0] physical address as EchoSecond to IocWriteIoPortByte; IocWriteIoPortByte returns EchoSecond in EchoSecondOut).
- `PoolWithTag[2].LowPart` (+0x10) = `EchoFirstOut` = 0 in read DPC (`IocWritePortForPhysicalReadDpc` passes EchoFirst=0), 1 in write DPC (`...WriteDpc` passes EchoFirst=1).

So:
- Fresh driver (`Unknown1B8[0]==0`): 0x2018/0x201C use `MmAllocateContiguousMemory(v4, 0xFFFFFFFF)`; that buffer is guaranteed <4 GiB by HighestAcceptableAddress; 0x242C returns its full 32-bit physical address (`EAX`) and mode (`EBX`=0 read / 1 write). Since the buffer is freed (MmFreeContiguousMemory) before return, this is a **physical-address oracle for the contiguous allocator**, not a virtual pointer.
- Cached mode (after any 0x248C): `MmMapIoSpace(cached_phys, 0xC00)` and `MmGetPhysicalAddress(mapped_va)` returns the cached physical address (low32), so 0x242C echoes whatever was set by 0x248C (or 0 if the intervening 0x2018/0x201C has not run since boot). 0x248C alone never writes +0x188/+0x18C (verifier confirmed; model shows EAX=0).
- Exploit use: (a) learn PFN/physical layout and confirm contiguous-memory reuse after free, (b) choose a target for the 0x248C/0x201C physical-write primitive, (c) as a cross-IOCTL race state oracle (mode bit distinguishes read/write; shared +0x188/+0x18C race with 0x248C/0x2018), and (d) if a second thread can hold a transfer buffer live, leak its PA and overwrite it via 0x201C (requires racing the global cached-PA flag). It does not leak virtual/KASLR addresses.

---

## 6. What was dynamically proven vs statically reasoned

| Claim | Evidence |
|---|---|
| 0x2018 with InLen=OutLen=S, Size=S returns last-6 stale bytes from `SystemBuffer+S`; class 0x90 SMIR recycling leaks heap (SystemArgument1) and driver text (DeferredRoutine RVA 0x3030) | Unicorn executes driver (`pool_leak_poc.py` §B, `emulator_pool_leaks.txt`): outputs `600100000090` (d=0x20, 0x...160 heap) and `303000400100` (d=0x10, 0x140003030) with exact prior-payload offset matches. Model allocator supplies the cache-align split and pool addresses; the driver instruction sequence is the real image |
| 0x245C OutLen=7, InLen=7 leaks 1 stale byte at prior payload d+7 | Unicorn run §C: `out=0102030405060737`, prior[0x17]=0x37 |
| 0x2448/0x2484 tails are zero on 19041.1 (zero-fill) and non-zero stale without zero-fill; class matching via raw block reuse works | Model runs §D with zero_fill True/False and 0x2454-primed blocks; nt zero-fill and copy code verified by disassembly RVA |
| 0x2018 S=0xFA0 reads next POOL_HEADER bytes 0..5 (BlockSize/PoolType/tag prefix) when cache-align is dropped | Model §E (extra page room) returned `00010902534d` = Prev 00, PoolIndex 01, BlockSize 09 (0x90), PoolType 02, tag `SM`; 4 KiB page run shows page-tail requirement |
| 0x2420 faulting RDMSR returns deterministic 0x15 | Unicorn output `1500000000000000`; write trace + exact disassembly overlap (IocCaller RVA 0x73ee vs IocReadMsrToBuffer Src); scope table filter=1 |
| 0x242C leaks low32 PA of transfer buffer and read/write mode | Model §G outputs: fresh 0x2018 -> EAX=0x10000000 EBX=0 (model PA), cached 0x2018 -> EAX=0xF0000 EBX=0, cached 0x201C -> EAX=0xF0000 EBX=1; nt/driver disassembly for field semantics |
| IRP-shaped 0x130 block leak via 0x2018 S=0xD8 | Model §H returns `7856341200f8` -> canonical `0xFFFFF80012345678` |
| `_IRP` size 0xd0+0x48*StackSize and SystemBuffer tag/pooltype/ExPoolAlignment/zero-fill/copy-unclamped | Static analysis of reference ntoskrnl 10.0.19041.1 disassembly (RVAs cited in §3) |
| Driver allocation inventory, KEVENT/KDPC offsets and DeferredRoutine RVAs | Static analysis of `iocbios2.c` + driver disassembly; KDPC/KEVENT layouts from decompiled type dump; emulator field values match |
| Candidate object classes (FILE_OBJECT, Event, Registry, ALPC etc) | Reasoned from object structure sizes; exact sizes/tags NOT dynamically verified on target (needs poolmon/!poolused or WinPE QEMU experiment) |
| Pool cookie byte reachability, real coalescing/free-list order, DpcData contents | Model/static reasoning; unproven on real 19041.1 |

---

## 7. Reproduction commands and PoC output

From this directory:
```bash
# corrected pool-model experiments (all sections A-H)
python pool_leak_poc.py | tee emulator_pool_leaks.txt

# original package emulator tests still run (copied ioc_emu.py with local path):
python ioc_emu.py leak_cpuid
python ioc_emu.py leak_portread
python ioc_emu.py phys_read_oob
python ioc_emu.py msr_leak_fail
python ioc_emu.py last_echo
python ioc_emu.py notify_leak
```
Key excerpts from `emulator_pool_leaks.txt`:
```
=== B. 0x2018 6-byte leak -> 0x90-class SMIR/DPC block recycling ===
seed 0x2484: info=0x100 raw_block=0xf900000000000 d=0x30; freed 0x90 blocks=['0xf900000000150']
0x2018#0: S=0x38 raw=0xf900000000150 d=0x20 block_after=0x70 leak6=600100000090 prior_payload_off=0x58 field=KDPC.SystemArgument1=PoolWithTag match=True
0x2018#1: S=0x38 raw=0xf900000000200 d=0x30 block_after=0x60 leak6=000000000000 prior_payload_off=0x68 field=KDPC.DpcData match=True
0x2018#2: S=0x38 raw=0xf9000000002e0 d=0x10 block_after=0x80 leak6=303000400100 prior_payload_off=0x48 field=KDPC.DeferredRoutine match=True
0x2018#3: S=0x38 raw=0xf900000000370 d=0x00 block_after=0x90 leak6=000000000000 prior_payload_off=0x38 field=DpcListEntry match=True

=== C. 0x245C OutLen=7 ===
out=0102030405060737  out[7]=0x37  expected prior[0x17]=0x37 match=True

=== D. zero-fill vs no-zero-fill ===
2448 zero_fill=False: nonzero_out[0x20:]=996/1000 out[0x18:0x28]=aa222930373e454c535a61686f767d84
2448 zero_fill=True : nonzero_out[0x20:]=0/1000 out[0x18:0x28]=00000000000000000000000000000000
2484 zero_fill=False: nonzero_out[8:]=235/248 out[8:24]=22110000000000000000000000000014
2484 zero_fill=True : nonzero_out[8:]=2/248  out[8:24]=22110000000000000000000000000000

=== E. 0x2018 S=0xFA0 ===
page=0x10000: last6=00010902534d   (POOL_HEADER: Prev=0, PoolIndex=1, BlockSize=9 (0x90), PoolType=2, tag SM)

=== F. 0x2420 ===
2420 status=0x0 info=0x8 out=1500000000000000 IocReadMsr ret=0xc0000001
IocReadMsrToBuffer Src slot = 0x7ff0001ff740 (stack_top-0x8c0)

=== G. 0x242C ===
fresh (no prior 0x2018): EAX=0x0 EBX=0x0
after 0x248C alone: EAX=0x0 EBX=0x0
after cached 0x2018: EAX=0xf0000 EBX=0x0
fresh 0x2018 (flag=0): EAX=0x10000000 EBX=0x0
after cached 0x201C: EAX=0xf0000 EBX=0x1

=== H. IRP-shaped 0x130 block ===
synthetic IRP raw0x130 at 0xf900000000050; freed; 0x130 top
0x2018 S=0xd8: raw=0xf900000000050 d=0x20 leak6=7856341200f8 -> canonical 0xfffff80012345678
```

Exact request bytes used for the 0x2018 leak (`S=0x38`):
```
offset 00: 38 00 00 00        ; Request->Size (v4) = 0x38
offset 04: 80 00              ; byte+4 = port low (0x80), byte+5 = out value (0x00)
offset 06: 46 47 48 ...       ; data copied; after driver rotation output last 6 bytes are the OOB leak
InputBufferLength = 0x38, OutputBufferLength = 0x38
```
For the 0x245C leak: input 7 bytes `01 02 03 04 05 06 07`, InputBufferLength=7, OutputBufferLength=7 (or 0..6); response first 7 = input, byte7 stale.
For 0x2448 priming: 0x2454 input length 0x450, `+0 selector=3`, `+4 Ebx=0x448`, then data; then 0x2448 input 0x10 bytes (`ProcessorMask=0, Leaf=0`), OutLen=0x408.

---

## 8. Risks, assumptions, Windows-version specifics, mitigations

- **Windows-version dependency is critical:** the tail zero-fill (nt RVA 0x5e113a, flag 0x140cf47d8) was verified on the package's 10.0.19041.1 reference. On older Windows builds (or if that flag is set / code differs) 0x2448/0x2484/0x2488 become full stale-pool reads as in §5.4 and the original report's claims are valid. On 19041.1 only 0x2018 (6 B), 0x245C (1 B, OutLen<=7), and the Information>S cases (0x244C/0x248C user-buffer overrun, no pool stale) remain.
- **Model assumptions:** free lists are LIFO per `(paged/nonpaged, raw block size)`; no coalescing, no lookaside lists, no pool-page remainder splitting (except page_size demo); 4 KiB page carve offset resets. Real Windows coalescing/lookaside changes which block is reused and d phases; the class formula and field offsets are exact, but the number of retries differs. Real `ExPoolAlignment=0x40` assumed (derived from Image data 0x140cfa0c8; if a CPU reports a different cache-line value the slack/pad changes, e.g. 0x80 would make L=S+0x90 and d∈{0,0x10..0x70}).
- **Privilege gate:** all disclosure IOCTLs except 0x2004 require SeAuditPrivilege or SeSystemEnvironmentPrivilege. The known weak gate / kernel patch chain is assumed.
- **Side effects of 0x2018:** each call executes `out` to an attacker-chosen port on the BSP through a DPC (PortLow=Request[4], value=Request[5]); choose a harmless port (0x80 in tests) and account for possible platform side effects. It also allocates/frees contiguous memory (or maps cached PA) and may allocate the persistent paged CacheBuffer on first successful read with bit15 of phys==0.
- **Concurrency / races:** the Unknown1B8 race (0x248C sets flag before address) and 0x2460->0x2464 TOCTOU are other agents' findings; they affect shared DeviceExtension fields +0x188/+0x18C and pool layout. Our leak sequences should be run single-threaded unless intentionally using concurrency to circumvent d=0 free-list traps.
- **Mitigations:** KASLR for the driver is bypassed by the DeferredRoutine leak; SMEP/SMAP/HVCI do not stop kernel pool disclosure. Pool freelist encoding/cookie hardening (pool cookie) does not hide object payloads; object-integrity mitigations would only matter if writing. Kernel pointer restrictions (`kptr_restrict` is Linux) do not apply. Windows patch would need to clamp Information, zero slack/validate sizes, or change SystemBuffer alignment; the zero-fill already fixed tails on 19041.1 but not the 6-byte over-read.
- **Reliability:** 0x2018 leak depends on the reclaimed block being a driver SMIR/SMIW block (or chosen object) and on d phase; 4-call cycle in model, retries needed on real system. 0x245C 1-byte leak is deterministic for the block class but yields only one byte. 0x2420 deterministic 0x15 (not useful beyond oracle). 0x242C physical address reliable but no virtual address.

---

## 9. New bugs / corrections discovered (with evidence)

1. **Correction to "0x2018 leaks adjacent POOL_HEADER":** On 19041.1 the SystemBuffer is cache-aligned (`0x204`, tag `'Io  '`, ExPoolAlignment 0x40), so for S≤0xF90 the over-read stays inside the same block's slack; it reaches the next block's POOL_HEADER only when S>0xF90 (cache-align dropped). Proof: §5.1, §7 E; nt RVAs 0x5e0c6b..0x5e0c7b, 0x5e10b7, 0x293abf.
2. **Correction to "uninitialized pool leaks in 0x2448/0x2484/0x2488":** `nt!IopXxxControlFile` zero-fills `SystemBuffer[InLen:OutLen]` on 19041.1 (RVA 0x5e113a, flag 0x140cf47d8==0), so those tails are zero, not stale (matches zero tails in real WinPE evidence; the old emulator prefill 0xCC overstated them). Only zero-fill-proof beyond-S reads remain.
3. **New salvage primitive for 0x245C:** `Information=8` with `InLen=7, OutLen<=7` gives S=7 (no zero-fill) and returns 1 stale byte at prior payload offset d+7 of a 0x60-class block; also copies 8 bytes to a user buffer whose declared OutLen may be smaller (user-mode overrun) because nt copies Information unclamped (RVA 0x283672). Proof §7 C.
4. **0x2420 stack leak is deterministic 0x15, not a KASLR stack leak:** exact stack-slot alias with `IocCallerHasAuditOrEnvironmentPrivilege` `mov qword [rax+8],0x15` (RVA 0x73ee) vs IocReadMsrToBuffer `Src=[rsp+0x30]`; scope table filter=1. Proof §5.5/§7 F.
5. **0x242C semantics correction:** returns `MmGetPhysicalAddress` of the transfer buffer (+0x188/+0x18C), 0 after 0x248C alone, low32 PA <4 GiB in fresh contiguous path, mode bit in EBX=0/1 (read/write). Proof §5.6/§7 G and nt/driver disassembly.
6. **0x245C stack byte: `BYTE4(Destination)` is read uninitialized** (`WORD2(Destination)=MasterIrp->Ebx` only writes bytes 2..3 of `__int64 Destination`; `BYTE4` is never initialised) to decide whether to call `ExNotifyCallback` in the dispatch case 0x245C. This makes the graphics-reset callback trigger stack-content-dependent; static observation (not proven dynamically). Also note 0x245C only reads `MasterIrp->Ebx` (SystemBuffer+4) into the local; it writes nothing to SystemBuffer.
7. **0x2460 Info=size** (input high dword) and nt's unclamped copy also gives a user-output overrun of `size` bytes (noted by pool-overflow-2460/verifier too); not pool stale because data comes from mapped HPET, but it can copy past the SystemBuffer allocation when size>S (the known overflow), exposing whatever follows the buffer in the output.

---

## 10. Artifacts in this directory

- `findings.md` — this report.
- `pool_model_emu.py` — Unicorn driver + nt 19041 pool/I/O-manager model (cache-aligned SystemBuffer, POOL_HEADER, LIFO free lists, pool cookie, zero-fill, unclamped Information copy, realistic KeInitializeEvent/KeInitializeDpc/KeInsertQueueDpc fields, physical-address model).
- `pool_leak_poc.py` — self-contained runs sections A-H.
- `emulator_pool_leaks.txt` — captured output of the above.
- `ioc_emu.py` — copy of package emulator pointed at local `iocbios2.sys` (for original baseline tests).
- `iocbios2.sys`, `iocbios2.c` — copies of target files.

**Bottom line:** the highest-value path is the 0x2018 6-byte stale-tail read with size-class system-buffer grooming: seed a 0x90-class SMIR block via 0x2484/0x2018, then repeat 0x2018 with InLen=OutLen=S (S=0x38) to leak a heap pointer and `iocbios2!IocWritePortForPhysicalReadDpc` (driver base + 0x3030), yielding driver KASLR plus pool layout; the same class-matching recipe can disclose any freed nonpaged object (e.g. 0x130-class IRP stack-location pointers). On 19041.1 the legacy uninitialized-tail claims for 0x2448/0x2484/0x2488 are zero-filled by nt; retain them for older builds.


---

## 11. Sibling live-QEMU corroboration (relayed after report completion)

The dynamic-QEMU sibling reported live WinPE proofs relevant to this report's assumptions:
- Host/target CPU state on the test VM: `CR4.UMIP=1`, `CR4.LA57=0` (4-level paging; physical addresses remain 32-bit addressable for `MmAllocateContiguousMemory(HighestAcceptableAddress=0xFFFFFFFF)`, consistent with §5.6's `<4GiB` PA leak).
- `0x2444` live run leaked per-CPU LSTAR/STAR/EFER/GS_BASE/KERNEL_GS_BASE/FMASK/CSTAR (an independent KASLR path; invalid MSRs read as 0).
- `0x2488`/`0x2484` byte-OUT and `0x244C`/`0x2450`/`0x2454`/`0x2460`/`0x2424`/`0x2440` paths were exercised live, confirming the SystemBuffer/transfer-buffer mechanics used in §5.6.
- The live `0x2018` run (T6-T8) was not yet flushed at relay time; the `0x2018` heap-grooming sequence in §5.2 therefore remains emulator-proven plus static nt/driver proof, not live-QEMU-proven.
