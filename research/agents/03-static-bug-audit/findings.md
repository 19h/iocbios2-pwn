# Static bug audit of `iocbios2.sys` 6.5.4.1 (memory safety, integer, logic)

Audit directory: `weaponization/static-bug-audit/`
Target: `../target/iocbios2.sys` (RVA/VA base `0x140000000`, `0x140000000` in disassembly below)
Decompiled C: `../target/iocbios2.c` (line numbers below are the original file's line numbers)
Existing report: `../docs/iocbios2_exploitation_report.md`
Reference kernel used for I/O-manager semantics: `../reference/ntoskrnl_10.0.19041.1_x64.exe`

Method: full manual read of `iocbios2.c` (57 functions), independent disassembly of every dispatch
case and helper with `llvm-objdump`, cross-checks against the 19041.1 `NtDeviceIoControlFile` /
`IopCompleteRequest` code path, and Unicorn reproduction using the package emulator (`audit_tests.py`,
output in `audit_tests_output.txt`). Only files inside this directory were touched.

---

## 0. Executive summary (ranked new findings)

| # | IOCTL / function | New bug | Type | Evidence |
|---|---|---|---|---|
| 1 | `0x89FF2464` `IocDispatchDeviceControl` RVA `0x2195` | On success the driver sets `IoStatus.Information = input data length Ebx` (not `4`), while `OutputBufferLength` only needs to be `>=4`. Windows `IopCompleteRequest` memmoves `Information` bytes into the probed user buffer, so a caller passing OutLen=4 gets `Ebx` bytes written into a 4-byte buffer (up to ~4 GiB) with attacker-controlled content. | user-mode OOB write / logic | Unicorn T1 |
| 2 | `0x89FF2018` cached path, `IocReadPhysicalBufferOnBsp` RVA `0x26B0` | The "physical read" IOCTL also overflows the fixed `0xC00` `MmMapIoSpace` mapping when request size > `0xC00` (`memcpy_s(mapping, size, Request+6, size)`). This is the same corruption class the report lists for `0x201C`, but via `0x2018`; it also writes attacker data to physical memory (a hidden physical write). | kernel OOB write past mapping | Unicorn T4 (5120/5120 bytes past 0xC00 at size 0x2000) |
| 3 | `0x89FF245C` RVA `0x1AC1` | **No `OutputBufferLength` check at all**, yet reports `Information = 8`. For OutLen=1..7, `SystemBuffer` is allocated for max(InLen=7, OutLen)=7, the I/O manager memmoves 8 bytes into a 1..7-byte user buffer (1..7-byte overrun), and the 8th byte comes from cache-aligned pool slack (a real stale byte even on 19041.1 where tail zero-fill is active). | user-mode OOB write + 1 stale pool byte | Unicorn T2 |
| 4 | `0x89FF2440` `IocApplyMsrUpdateDpc` RVA `0x3190` | If its `RDMSR` faults, the DPC writes the uninitialized stack local `Value` (at `[rsp+0x40]`, i.e. the caller's argument-home slot) to the MSR with `WRMSR`; `IocReadMsr` failure is checked, but the value is not initialized on failure. | uninitialized-stack -> MSR write | Unicorn T5 (`0xCCCC...` written to MSR 0x150) |
| 5 | `0x89FF248C` RVA `0x20D9` | No `OutputBufferLength` check; reports `Information = 4`. For OutLen=1..3 the completion memmove writes 4 bytes into a 1..3-byte user buffer. | user-mode OOB write | Unicorn T3 |
| 6 | `0x89FF2484` `IocReadPortCommandOnBsp` RVA `0x2BD8`; `0x2454`/`0x2464` | Partial-allocation leak in `IocReadPortCommandOnBsp`: if either of its two allocations fails it returns without freeing the other (leaks 0x78 or 8 bytes NonPagedPoolNx). `0x2454` and `0x2464` return `NTSTATUS 0xE` (positive = success) on **either** allocation failure; second-allocation failure leaks the first block in both (`0x2454` also, not only `0x2464`). | leak / bogus status | Unicorn T7 |
| 7 | `0x89FF2444` RVA `0x185C` | Disallowed-MSR path sets `IoStatus.Status = 0xC0000022` and `Information = 0`, then falls into `IocCollectTimedProcessorSample` and overwrites both with success and `Information = 0x818`; all four slots (including the disallowed index) are still read. | logic / strengthens MSR allow-list bypass | Unicorn T6 |
| 8 | `0x89FF2420` `IocReadMsrToBuffer` RVA `0x7298` | **Correction to the report:** the "faulting-RDMSR stack leak" is deterministic: `IocCallerHasAuditOrEnvironmentPrivilege` writes LUID `0x15` into its caller home slot at `rbp-0x80`, exactly where `IocReadMsrToBuffer`'s uninitialized `Src` lives. It always returns `0x0000000000000015`, not a useful pointer. | correction / low-value leak | Unicorn T8 |
| 9 | `0x89FF2454` RVA `0x1BF3`; `0x2450`; `0x244C` | Selector-table oddities and PCI-failure fallbacks: `0x2454` returns `0xC0000022` for selectors {0,1,2,6,7,8} while `0x2450` succeeds for all 12; `0x2458` selector 0 is invalid; if `HalGetBusDataByOffset` fails, `0x2450`/`0x2454` ignore the failure and use the input qword masked with `0x7FFFFF8000` as a 47-bit base (base = `(len & 0x7FFF) << 32` + small offset); `0x244C` ignores `HalGet` failure and returns success/Information=8. | logic / weak validation | Unicorn T9, T10 |
| 10 | `0x2454`/`0x2464` frees | Allocated with tags `IMRW` (`0x57524D49`) / `MMRW` (`0x57524D4D`) but freed with `ExFreePoolWithTag(ptr, Tag=0)`. Also `IocInitializeDriver` error path leaks the work item and (if `IocRegisterMailboxCallback` fails) leaves the symbolic link in place; `CacheBuffer` check-then-set in `0x2018` is unlocked; `0x248C` writes the flag byte before the address dword (TOCTOU); `0x245C` passes `Argument1=1` while the driver's own callback only reacts to `2`. | tag/free mismatch, leak, race | static + T1 logs |

Everything in the tables and sections below is from the driver's C and verified against the binary; items marked
"Unicorn" were executed. Items marked "static" were not executed.

---

## 1. I/O manager model used (19041.1, from ntoskrnl disassembly)

The driver's dispatch reads the x64 `IO_STACK_LOCATION` at `Irp+0xB8`:

- `Length` = `OutputBufferLength` (`+0x08`)
- `Options` = `InputBufferLength` (`+0x10`)
- `LowPart` = `IoControlCode` (`+0x18`)
- `MasterIrp` = `Irp->AssociatedIrp.SystemBuffer` (`Irp+0x18`)

All recognized IOCTLs are `METHOD_BUFFERED` (low code bits 0). Relevant 19041.1 behavior
(sources: `NtDeviceIoControlFile` @ `0x1405e07e0`, `IopCompleteRequest` @ `0x140283450`; saved in
`NtDeviceIoControlFile_full.asm`, `IopCompleteRequest.asm`):

1. **Allocation size / flags** (`NtDeviceIoControlFile` @ `0x1405e10aa-0x1405e1104`):
   `SystemBuffer = ExAllocatePoolWithQuotaTag(PoolType, max(InputBufferLength, OutputBufferLength), 'Io  ')`.
   For user-mode callers PoolType = `0x204` (NonPagedPoolNxCacheAligned). Allocation is `0x40`-aligned
   with cache-line padding, so the usable block is at least ~`0x20` and may be up to ~`0x50` for small
   requests (confirmed by the pool-overflow-2460 relay).
   `Irp->Flags = 0x30` (BUFFERED_IO|DEALLOCATE_BUFFER) if `OutputBufferLength == 0`; otherwise
   `0x70` (adds `IRP_INPUT_OPERATION = 0x40`).
2. **Tail zero-fill** (`NtDeviceIoControlFile` @ `0x1405e113a-0x1405e1164`): if
   `InputBufferLength < OutputBufferLength` and the `DWORD` at `0x140cf47d8` is 0 (it is when this
   reference build is used; the real WinPE results show zeros), the tail
   `[InputBufferLength .. OutputBufferLength)` is `memset(..., 0, ...)`. This makes the report's
   "uninitialized tail" leaks zero for the usual OutLen>InLen cases on 19041.1 (see §7).
3. **Completion copy** (`IopCompleteRequest` @ `0x1402834b0-0x1402836a1`): when
   `IRP_BUFFERED_IO` and `IRP_INPUT_OPERATION` are set and the status is success, it calls
   `memmove(Irp->UserBuffer, SystemBuffer, Irp->IoStatus.Information)` **without clamping to
   OutputBufferLength** (loads are `r8 = 0x38(Irp)` = Information, `rdx = 0x18(Irp)` = SystemBuffer,
   `rcx = 0x70(Irp)` = UserBuffer). `ProbeForWrite` only validated `OutputBufferLength` bytes
   (`NtDeviceIoControlFile` @ `0x1405e0952`) and returns immediately if `OutputBufferLength == 0`.

Consequences: any driver path that (a) checks only `Options`, or (b) sets `Information >
OutputBufferLength`, makes the I/O manager write past the probed user buffer. If `OutLen == 0`,
`IRP_INPUT_OPERATION` is not set, so nothing is copied even if `Information != 0`.

---

## 2. Finding 1 — `0x89FF2464` reports `Information = input Ebx` (user-mode OOB write)

**C:** `iocbios2.c:3283-3350` (case `0x89FF2464`), especially:
- `3286-3290`: `v64 = MasterIrp->Ebx` (input dword at +4); allocation size
  `v66 = (Ebx <= 1 ? 0 : Ebx-1) + 9` (so `v66 = Ebx+8` for `Ebx>=2`).
- `3292`: `if (Options < v66 || Length < 4) reject` (only `OutLen >= 4`).
- `3330`: `LODWORD(Length) = v68[1]` — overwrites the local `Length` variable with `Ebx`.
- `3344-3346`: success path sets `Information = (unsigned int)Length` = **Ebx**, status 0.

**RVA:** dispatch case `0x140002195`; overwrite of `r13d` at `0x140002281`; `Information` store at
`0x1400022ca` (`movq %rax, 0x38(%rdi)` with `rax = r13d`). Contrast `0x2454`, which sets
`Information = 4` (`0x140001dd8-0x140001df2`).

**Wire format (buffered):**
```
Input:  [0..3]  selector (one of 0xFED00010, 0xFED01010, 0xFED02010, 0xFED03010)
        [4..7]  Ebx = data length N (and physical write length)
        [8..8+N-1] data bytes
InputBufferLength  >= N + 8
OutputBufferLength >= 4   (driver only checks 4)
```
`IocWritePhysicalRange` (RVA `0x73B0`) reads header `PA=selector`, `len=N` from the second pool block
and writes `N` bytes from the block +0xC to that physical address (`0xFED0xxxx` HPET MMIO).

**Effect:** status 0 and `Information = N`. For `OutLen = 4` and any `N > 4`, `IopCompleteRequest`
memmoves `N` bytes from `SystemBuffer` into the 4-byte user output buffer:
- `SystemBuffer[0..3]` = status 0 (written by `IocWritePhysicalRange` into `MasterIrp->Eax`);
- `SystemBuffer[4..N-1]` = attacker input bytes `4..N-1` (input copy length N+8 filled them).
So the overflow content is fully attacker-controlled. With `N` up to `0xFFFFFFF7` (limited only by
`InputBufferLength` being a ULONG and needing the I/O manager to allocate ~4 GiB), the overrun can be
gigabytes; practical values (e.g., `N=0x100` or `0x1000`) overwrite hundreds/thousands of bytes past
the caller's 4-byte output variable. This is a classic "driver returns bytes > output buffer" bug that
can corrupt a privileged caller's user-mode stack/heap if the caller supplies a small output buffer.
It is also a functional bug: `DeviceIoControl` returns `lpBytesReturned = N` while the buffer is 4 bytes.

**Proof (Unicorn T1, `audit_tests_output.txt`):**
```
0x89ff2464 outlen=4, input N=0x100:
status=0x0 info=0x100; completion memmove 0x100 bytes into a 4-byte buffer -> overrun 0xFC
SystemBuffer[0:16] = 00000000 00010000 4242424242424242
```
**Static vs dynamic:** dynamically confirmed (Information value and SystemBuffer content); the
I/O-manager memmove is static from ntoskrnl 19041.1 disassembly.

---

## 3. Finding 2 — `0x89FF2018` cached path also overflows the `0xC00` mapping

**C:** `iocbios2.c:2666-2690` (dispatch `0x2018`), `2112-2186` (`IocReadPhysicalBufferOnBsp`):
- `2134-2138`: if `Extension->Unknown1B8[0] != 0` (set by `0x248C`), maps **exactly `0xC00`**:
  `MmMapIoSpace(cached_pa, 0xC00, MmNonCached)`.
- `2150`: `memcpy_s(Destination: v11, DestinationSize: v4, Source: Request+6, ByteCount: v4)`
  where `v4 = *Request` (attacker input dword 0) and dispatch only checks `Length >= v4`.
  `DestinationSize` is set to `v4`, so `memcpy_s` does not bound it to the `0xC00` mapping.
- `2176`: then copies `v4` bytes from the mapping back to the output buffer.
- `2179-2180`: unmaps only `0xC00`.

**RVA:** case `0x140001733`; map choice `0x140002716`; memcpy at `0x14000276F`; unmap at `0x140002863`.
`0x248C` sets the cached flag/address at `0x1400020D9`.

**Trigger:**
1. `0x89FF248C` InputLength=4, OutputLength=4, input = `PA` (e.g., `0x000F0000`).
2. `0x89FF2018` InputLength = `N + 6`, OutputLength = `N`, input:
   `[0..3]=N (u32)`, `[4]=port (byte)`, `[5]=value (byte)`, `[6..6+N-1]=data`.
   For `N` larger than the real mapped size, the `memcpy_s` runs past the mapping.

**Real mapped size (correction from phys-write-weaponize, folded in):** `MmMapIoSpace(Phys, 0xC00)`
maps `npages = ceil(((Phys & 0xFFF) + 0xC00) / 0x1000)` pages and returns
`VA = page_base + (Phys & 0xFFF)`. The safely writable bytes from `VA` are
`npages*0x1000 - (Phys & 0xFFF)`, which is in `[0xC00 .. 0x1BFF]`:
- `Phys & 0xFFF == 0x000` (page aligned): 1 page mapped, safe = `0x1000`.
- `Phys & 0xFFF == 0x400`: `0x400+0xC00 = 0x1000` → still 1 page, safe = `0xC00` (worst case).
- `Phys & 0xFFF == 0x401`: `0x401+0xC00 = 0x1001` → 2 pages mapped, safe = `0x1BFF`.
So an attacker choosing `0x248C` should pick a PA with low 12 bits `0x400` to make the in-page
window exactly `0xC00` and maximize the overflow (`N - 0xC00`). With PA page-aligned and `N=0x2000`,
the first `0x1000` bytes (0..0xFFF from VA) are still inside the mapped page and `0x1000` bytes
(0x1000..0x1FFF) are past the mapped page.

**Effect:** `N - safe_size` bytes of attacker data (input+6) are written past the `MmMapIoSpace`
mapping into whatever virtual memory follows (same class as the report's `0x201C` mapping overflow;
`0x2018` has the same missing bound), and the subsequent output copy also reads `N` bytes from the
mapping (read past mapping). If the following page is unmapped, the driver's own `memcpy_s` faults
(the dead `code==1` exception filter turns it into a bugcheck). In addition, this IOCTL is a hidden
**physical write**: the `memcpy_s` writes input data into the mapped physical address before the DPC
runs; the DPC's `outbyte(port, value)` is also performed. The returned bytes are the physical
contents read back after that.

**Proof (Unicorn T4):** `0x248C PA=0xF0000`, `0x2018 N=0x2000`:
```
map_log: [(0xF0000, 0xC00, MmNonCached, ...), ('unmap', ..., 0xC00)]
emulator: bytes written past requested 0xC00 = 5120 / 5120 (all 0x41 from input)
0x2018 status=0x0 info=0x2000
```
The emulator's `MmMapIoSpace` allocates exactly `n = 0xC00` bytes, so it reports all `0x1400`
bytes as past 0xC00; in real Windows with PA `0xF0000` the mapped page is `0x1000` from the returned
VA, so `0x1000` of those bytes are true page OOB (use PA low bits `0x400` for a `0xC00` safe window).
**Static/dynamic:** Unicorn-confirmed. Note the report tested only `0x201C` for the mapping
overflow (`cached_overflow`). Same missing `v4 <= 0xC00` validation exists in both paths.

---

## 4. Finding 3 — `0x89FF245C` has no `OutputBufferLength` check (user OOB + stale pool byte)

**C:** `iocbios2.c:3247-3259`:
- `3248`: `if ((unsigned int)Options < 7) goto invalid;` — **no check of `Length` (OutputBufferLength)**.
- `3250-3258`: reads 2 bytes at input+4 only to decide whether to call `ExNotifyCallback`; writes
  nothing to `SystemBuffer`.
- `3259`: `goto LABEL_26` → `2716-2719`: `IoStatus.Status = 0; IoStatus.Information = 8;`

**RVA:** case `0x140001AC1`; `cmpl $7,%edx` at `0x140001AC1`; no test of `r13d` anywhere in the case;
`Information=8` at `0x1400016e0`.

**Trigger:** `InputBufferLength = 7` (bytes `[4]` can be `0x11` to also invoke the callback),
`OutputBufferLength = 1..7`.

- `SystemBuffer` size = max(7, OutLen) = 7. It holds 7 input bytes; because `InputLen >= OutLen`,
  the I/O manager does **not** zero-fill any tail.
- Because `OutLen != 0`, `IRP_INPUT_OPERATION` is set, so `IopCompleteRequest` memmoves
  `Information = 8` bytes from `SystemBuffer` to `UserBuffer`.
- `OutLen` bytes are within the probe; `8 - OutLen` bytes (1..7) are written past the probed user
  buffer. The 8th byte is `SystemBuffer[7]`, which is past the 7-byte requested size but lies in the
  cache-aligned block's slack (usable capacity ~0x20..0x50) — a stale pool byte, **not** zero-filled
  because the zero-fill condition (`InputLen < OutLen`) is false.
- If `OutLen == 0`, `IRP_INPUT_OPERATION` is not set (`Flags=0x30`), so no user copy happens even
  though the driver returns Information=8 (the IoStatusBlock still reports 8).

**Proof (Unicorn T2):** `InLen=7, OutLen=7, SysAlloc=7, prefill/guard=0x99`:
```
status=0x0 info=0x8; completion-copied 8 bytes = 0000000011000099
last byte = 0x99 (the byte just past the 7-byte allocation / slack)
user overrun = 1 byte
```
**Relation to report:** the report's `0x245C` "1-byte tail" used InLen=7/OutLen=8; on 19041.1 that
case is zero-filled (`InputLen < OutputLen` → tail byte = 0), so it leaks no stale byte there. Using
`OutLen <= InLen` (1..7) both restores the stale-byte leak and adds the user-buffer overrun.

**Static/dynamic:** Information=8 and 7-byte SystemBuffer in Unicorn; I/O-manager copy and
zero-fill condition from ntoskrnl disassembly; not run on real Windows.

---

## 5. Finding 4 — `0x89FF2440` DPC writes uninitialized stack to MSR when RDMSR faults

**C:** `iocbios2.c:4905-4923` (`IocApplyMsrUpdateDpc`):
```
4908: ULONG64 Value;              // [rsp+40h], never initialized
4910: if (*(u64*)(Update+0xC) == -1) v6 = *(u64*)(Update+0x14);
4914: else if (IocReadMsr(*(DWORD*)Update, &Value) < 0) v6 = Value;   // uninitialized on failure
4920: else v6 = *(u64*)(Update+0x14) | Value & ~*(u64*)(Update+0xC)
4922: IocWriteMsr(*(DWORD*)Update, v6);
```
`IocReadMsr` (RVA `0x13D8`) only writes `*Value` on success; on a `#GP` it returns `0xC0000001`
through its `__except(1)`. `IocWriteMsr` (RVA `0x140C`) still executes `WRMSR`.

**RVA:** `IocApplyMsrUpdateDpc` `0x140003190`; the uninitialized read is at `0x1400031ca`
(`movq 0x40(%rsp), %rdx`); the WRMSR call at `0x1400031d7`.

**Trigger:** `0x89FF2440` InputLength=28:
```
[0..3]   allowed MSR index (must be in the 46-entry IocMsrIndexIsAllowed table)
[4..11]  CPU affinity mask (nonzero & KeQueryActiveProcessors)
[12..19] bit mask (must not be 0xFFFFFFFFFFFFFFFF to force the RDMSR path)
[20..27] value bits for OR
```
Choose an allow-listed MSR whose `RDMSR` faults on the target CPU (many of the 46 are
model-specific; the existing `0x2420` test already used 0x606 as a faulting example, and QEMU/VM
or non-OC Intel parts may fault on 0x150/0x1FC/0x30A/0x38D/0x690/0x6B0 etc.). The DPC then
writes the stack slot at `[rsp+0x40]` — the home space of its third argument — to the MSR on each
selected CPU. The value depends on prior kernel stack contents (emulator shows 0xCCCC... after
filling the stack with 0xCC).

**Effect:** uncontrolled 64-bit value written to an allow-listed MSR, silently (dispatch sets
`IoStatus.Status=0, Information=4` regardless). If an allow-listed MSR is write-only/read-faulting,
the garbage is actually accepted by `WRMSR`; if the MSR is simply unsupported, the WRMSR also faults
(no write) but the driver still returns success. At minimum this is a bug in error handling; it can
corrupt CPU configuration when a readable-faulting but writable MSR is chosen.

**Proof (Unicorn T5):** RDMSR fault injected for MSR 0x150:
```
IocReadMsr(0x150, ..., None, 0xC0000001)
IocWriteMsr(0x150, 0xcccccccccccccccc)
status=0x0 info=0x4
```
**Static/dynamic:** Unicorn-confirmed; real CPU choice of a faulting allow-listed MSR is unproven.

---

## 6. Finding 5 — `0x89FF248C` has no `OutputBufferLength` check (user OOB, 4 bytes)

**C:** `iocbios2.c:3383-3393`: checks `Options >= 4` and privilege, writes the flag/PA into the device
extension, never checks `Length`; `2742-2745` (`LABEL_20`) sets `Status=0, Information=4`.

**RVA:** case `0x1400020D9`; `cmpl $4,%edx` at `0x1400020D9`; `cmpl $4,%r13d` absent; Information store
`0x140001688`.

**Trigger:** InputLength=4 (PA), OutputLength=1..3. `SystemBuffer` is 4 bytes (input), so all 4 bytes
are initialized; Windows memmoves 4 bytes into the 1..3-byte user buffer → 1..3-byte overrun with the
input PA as data. For OutLen=0, no user copy (IRP_INPUT_OPERATION not set).

**Proof (Unicorn T3):** OutLen=3 → status 0, Information=4, completion copy `0000d0fe` into 3 bytes.

**Static/dynamic:** Unicorn-confirmed; I/O-manager behavior static from ntoskrnl.

---

## 7. Finding 6 — Allocation-failure leaks and bogus NTSTATUS 0xE

**`0x89FF2484` / `IocReadPortCommandOnBsp` (`iocbios2.c:3807-3860`):**
`3821-3822` allocate a 0x78-byte block (SIMS) and an 8-byte block (SIMS); `3824-3825` returns
`0xC0000017` if **either** is NULL without freeing the other. So a forced failure of allocation #1
leaks the 8-byte block; a failure of #2 leaks the 0x78-byte block. OutLen must be >=8? No — dispatch
requires `Length >= 8` for `0x2484`.

**`0x89FF2454` (`3056-3193`) and `0x89FF2464` (`3283-3350`):**
- Allocation #1 (`v21`/`v66` = Ebx+8) failure: both jump to the shared `LABEL_122` (`3191-3193` /
  `3350`) which sets `PhysicalBufferAndCache = 0xE` and goes to `LABEL_16`. `Irp->IoStatus.Status = 0xE`
  (positive; `NT_SUCCESS(0xE)` is TRUE), `Information = 0`. So `DeviceIoControl` reports **success**
  with 0 bytes returned.
- Allocation #2 failure: same status 0xE, and the first block (size Ebx+8) is never freed in either
  `0x2454` or `0x2464`. (The report lists this for `0x2464`; `0x2454` has the identical bug.)

**Proof (Unicorn T7):**
```
0x2484 fail #1: status 0xC0000017, 8-byte alloc live, no free
0x2484 fail #2: status 0xC0000017, 0x78-byte alloc live, no free
0x89ff2454 fail #1: status 0xE (NT_SUCCESS=True) info=0
0x89ff2454 fail #2: status 0xE info=0; 16-byte block leaked, no free
0x89ff2464 fail #1: status 0xE info=0
0x89ff2464 fail #2: status 0xE info=0; 16-byte block leaked, no free
```
**Why it matters:** memory-pressure/leak oracle, and a caller checking only `DeviceIoControl() != 0`
believes a physical write succeeded. Combined with the large PoolType-0x200 allocations that these
two IOCTLs make from attacker-controlled Ebx, `0x2454`/`0x2464` can be used to drive NonPagedPoolNx
exhaustion and then leak the other allocation repeatedly.

**Tag/free mismatch (static + T1 logs):** `0x2454` (`3086-3087`) and `0x2464` (`3338-3339`) free the
IMRW/MMRW blocks with `ExFreePoolWithTag(ptr, 0)` even though they were allocated with tags
`0x57524D49` and `0x57524D4D`. On non-verifier builds the tag argument is tracking-only, but it is a
wrong free pairing (Driver Verifier pool tracking/special pool could flag it).

---

## 8. Finding 7 — `0x89FF2444` overwrites its error status; strongest allow-list bypass

**C:** `iocbios2.c:2826-2856`:
- `2834-2843`: scans four dwords at `MaxCount.Unknown00[8..23]` (slots at input+8,+12,+16,+20). If a
  nonzero slot is not allowed, it sets `Irp->IoStatus.Information = 0` and
  `Status = 0xC0000022` (`2842-2843`) and falls to `LABEL_60`.
- `2845-2850`: `LABEL_60` unconditionally calls `IocCollectTimedProcessorSample(...)`, then sets
  `Status = 0; PhysicalBufferAndCache = 0; Information = 0x818`.
- `IocCaptureSampleMsrsDpc` (`5061-5086`) reads all four nonzero slot indices with `IocReadMsr`
  regardless of the allow-list.

**RVA:** case `0x14000185C`; error set at `0x1400018BD-0x1400018C7`; success overwrite at
`0x1400018D2-0x1400018E5`; DPC at `0x140002FA0`.

**Trigger:** `0x89FF2444` InLen >= 0x18, OutLen >= 0x818; input:
```
[0..7]   processor mask (e.g., 1)
[8..11]  MSR slot 0 index (0 means skipped)
[12..15] slot 1
[16..19] slot 2
[20..23] slot 3
```
Put a disallowed value (e.g., `0xDEADBEEF`) in slot0 and any value in slot1. The driver returns
status 0 and `Information=0x818` and fills the output at `0x18 + 8*(cpu + 64*slot)` from the
disallowed read.

**Proof (Unicorn T6):**
```
status=0x0 info=0x818 IocReadMsr indices=[0xDEADBEEF, 0x150, ...]
```
(Compare report §5.2: it already showed arbitrary MSRs read; this audit notes the error status is
completely erased, so there is no in-band error signal at all, and one disallowed slot stops the
allow-list scan for the remaining slots.)

---

## 9. Finding 8 — Correction: `0x89FF2420` fault "stack leak" is deterministic 0x15

**C:** `iocbios2.c:4683-4690` (`IocReadMsrToBuffer`):
```
4685: ULONG64 Src;                 // [rsp+30h] [rbp+8h] BYREF
4687: IocReadMsr(Register: *MsrIndex, Value: &Src);
4688: memcpy_s(Destination, 8, &Src, 8);
```
`Src` is uninitialized if `IocReadMsr` fails.

**RVA/disasm:** `IocReadMsrToBuffer` `0x140007298`:
```
140007298: push rbx
14000729a: sub rsp,0x20
...
1400072a3: lea rdx, [rsp+0x30]        ; Src = entry_rsp + 8
...
```
`IocCallerHasAuditOrEnvironmentPrivilege` `0x1400073dc`:
```
1400073dc: mov rax, rsp
1400073e3: push rdi
1400073e4: sub rsp,0x20
100073ee: mov qword [rax+8], 0x15     ; LUID SeAuditPrivilege  -> dispatch rbp-0x80
100073fc: mov qword [rax+0x10], 0x16  ; LUID SeSystemEnvironment -> dispatch rbp-0x78
```
At the `IocReadMsrToBuffer` call, its entry RSP = dispatch RSP - 8 = `rbp-0x88`; after
`push rbx; sub rsp,0x20`, `[rsp+0x30] = (rbp-0x88 - 0x28) + 0x30 = rbp-0x80`. That is exactly the
slot where the privilege-check helper wrote `0x15`. `IocMsrIndexIsAllowed` (`0x1400070A0`) is a
leaf with no stack writes, so nothing overwrites it between. Result: `Src = 0x0000000000000015`
every time.

**Proof (Unicorn T8):** with the stack prefilled with `0xCC` and RDMSR faulting:
```
status=0x0 info=0x8 out=1500000000000000
```
So the report's `0x2420` "kernel stack disclosure" is actually a fixed constant (the audit LUID),
not a stack pointer; it only tells you that RDMSR failed (useful as a fault oracle when scanning
the allow-list for an MSR to use in Finding 4).

---

## 10. Finding 9 — PCI tables, selector matrix, failure fallbacks

**`0x89FF2450` vs `0x89FF2454` selector behavior (`2942-3022` and `3096-3188`):**
- `0x2450` (physical BAR read): selectors 0..11 are all accepted; offsets are
  `0x5948,0x5E04,0x5918,0x5990,0x59A4,0x59A0,0x5998,0x59C2,0x5E08,0x5994,0x5DA4,0x5DA0`.
- `0x2454` (physical BAR write): numbers 3,4,5,9,10,11 go through `LABEL_150` and actually write;
  numbers 0,1,2,6,7,8 go through `v33` / `LABEL_154` and return `0xC0000022` despite having
  allocated/filled/freed both blocks. (Unicorn T9 confirms the matrix.)
- `0x2458` (`3204-3246`) selector 0 is invalid (returns `0xC0000022`); only 1..4 work. `0x244C`
  selector 0 is valid (fixed bus 0/dev 0/fn 0 offset 0x48); selectors 1..4 use device 0x0A/0x1E and
  offset 0xD8/0xE8; the bus number is taken from MSR `0x300` byte1 (writable via `0x2430` because
  `0x300` is allow-listed and `!= 0x150`), so the attacker can direct those PCI-config accesses to
  any bus 0..255.

**`HalGetBusDataByOffset` failures ignored (`2944`, `3082`, `4787-4806`):**
- `0x244C`: `IocReadPciConfig8` returns 0 even if `HalGetBusDataByOffset` returned 0; dispatch sets
  `Status=0, Information=8`. The 8-byte output is whatever was in `SystemBuffer` (selector in [0..3],
  tail either input or zero-filled on 19041.1, as discussed).
- `0x2450`/`0x2454`: if HalGet fails, `MasterIrp` still holds the input qword, and the code copies it
  into the BAR variable, masks it with `0x7FFFFF8000`, and adds the fixed offset. Since the low dword
  is the selector (0..11, no bits 15..31) and the high dword is the length/`Ebx`, the resulting base
  is `((length or Ebx) & 0x7FFF) << 32` (a 4 GiB-granular physical address with 15 bits), plus the
  small offset. That is a **47-bit** physical read (`0x2450`) or write (`0x2454`) base, versus the
  32-bit PA limit of `0x248C`. It requires making `HalGetBusDataByOffset(bus0, dev0, fn0, off 0x48)`
  fail (uncommon on real x86; may happen on unusual/virtualized platforms). Unicorn T10 shows the
  fallback base exactly (`0x3400005990` for length 0x1234/selector3) when HalGet is forced to 0.

**`HalSetBusDataByOffset` failure ignored (`5015-5038`, case `0x2458`):** returns success/Information=4
even if HAL failed; no error visible except the status dword written into the output.

**Unchecked NTSTATUS elsewhere:** `0x2424`/`0x2430`/`0x2030`-style paths put the real status into the
first output dword but still complete the IRP with `STATUS_SUCCESS`; `0x201C` ignores
`IocWritePhysicalBufferOnBsp`'s return and always returns status 0 (status code is in output[0]);
`0x2488` ignores `IocWritePortCommandOnBsp`'s return and always returns status 0/Information=Length;
`0x244C`/`0x2458` ignore PCI HAL results.

---

## 11. Minor static bugs / hardening observations

1. **`0x245C` callback argument mismatch:** `iocbios2.c:3255-3257` calls
   `ExNotifyCallback(CallbackObject, Argument1=1, Argument2=0)`, but the driver's own registered
   callback `IocSignalGraphicsResetOnMailboxChange` (`4972-4991`) only acts when
   `NotificationKind == (void*)2`. Thus the driver's own notification never fires from `0x245C`; only
   third-party callbacks registered on `\Callback\OcMailboxGTChangeCallback` see Argument1=1.
2. **`0x248C` flag/address TOCTOU:** `3389-3390` stores `Unknown1B8[0]=1` before
   `Unknown1B8[4]=addr`. A concurrent `0x2018`/`0x201C` can observe flag=1 while the address is still
   the previous value (or 0 after load), mapping the old/zero PA. This complements the known
   allocator-mismatch race (which catches 0→1 between map and cleanup).
3. **`0x2018` cache check-then-set race:** `2238-2253` checks `CacheSize==0 && CacheBuffer==nullptr`
   and then allocates/stores without a lock. Two concurrent successful `0x2018` calls can both pass
   the check; one `CacheBuffer` pointer is overwritten/leaked (PagedPool, tag `BSAR`), and the cache
   is never used anywhere else (only freed on unload at `5333-5338`). Not corruption, but a leak.
4. **`IocInitializeDriver` failure cleanup (`2016-2024`):** if `IoCreateSymbolicLink` fails or
   `IocRegisterMailboxCallback` returns <0, only `IoDeleteDevice` is called. The `IoAllocateWorkItem`
   allocation (`2016`) is leaked, and if the symlink succeeded the symbolic link
   (`\DosDevices\iocbios2`) is not deleted. (`WorkItem` is otherwise never used.)
5. **`0x245C`/`0x2018` callback/notification paths** allocate no memory; `ExNotifyCallback` is at
   PASSIVE from dispatch, matching the documented requirement.
6. **`0x2460` user overrun for small sizes:** with read length N in 9..~0x20, the driver's copy into
   the 8-byte `SystemBuffer` may stay inside the I/O manager's cache-aligned block slack (so no pool
   corruption), while `Information=N` still makes the completion memmove copy N bytes into the
   8-byte user buffer (1+ byte user overrun). This is the same `Information > OutputBufferLength`
   family as Finding 1; for N>0xC00 the driver's own pool overflow (report §5.6) also occurs.
7. **`0x2018` source over-read is at most 6 bytes and is a zero-fill-proof slack read:** for
   InLen=7, OutLen=N, the `Request+6` source reads up to 6 bytes past `max(InLen,OutLen)`; the
   cache-aligned SystemBuffer block has at least ~0x10 bytes of slack for small requests, so this
   is a stale-byte read rather than a guaranteed POOL_HEADER/next-block read (report's real sample
   nonzero bytes are consistent with slack). Relayed by pool-leaks-2018 and consistent with our
   tail-zero-fill analysis: setting `InLen=OutLen=S` and `v4=S` avoids the tail zero-fill and gives
   a deterministic 6-byte read at offset S of the cache-aligned block; recycling 0x78 'SIMS' DPC
   blocks can place `IocWritePortForPhysicalReadDpc` (`0x140003030`) there and leak the driver base.
   Exact 19041.1 allocation model (relayed by pool-overflow-2460): raw block size
   `B = align16(N + 0x50)`, returned pointer `P` is 0x40-aligned with a leading split pad, and the
   next raw block's `POOL_HEADER` sits at `P + (B - pad - 0x10)`; `0x2460` can overwrite that header
   with primed HPET MMIO bytes.
8. **`0x245C` selects 8-byte copy with `OutLen=8` on 19041.1 is zero-filled** because
   `InputLen(7) < OutputLen(8)` triggers the tail memset (gate `0x140cf47d8 == 0`). Existing report's
   "1-byte uninitialized tail" is therefore build-dependent; use OutLen<=7 (Finding 3) to avoid the
   zero-fill.
9. **Related TOCTOU (relayed by race-unknown1b8, consistent with the static code):** `0x2464`
   re-reads `v68[1]` (pool copy of input Ebx) after sizing/allocation (`3305`, `3329`, `3331-3335`)
   and re-reads the selector `*v68` before writing it to `v71[0]` (`3313-3328`); a concurrent
   `0x2460` HPET-read SystemBuffer overflow into the adjacent live `0x2464` pool block can change
   those fields between the size calculation and the copy, giving a `v71+0xC` NonPagedPoolNx heap
   overflow and/or a raced 64-bit PA in `IocWritePhysicalRange` that bypasses the 4-entry
   `0xFED00010/1010/2010/3010` table. (Static re-reads confirmed in `iocbios2.c:3305-3335`.)
10. **Report's `0x2448`/`0x2484`/`0x2488` "uninitialized tail leaks"** are also zero-filled on
   19041.1 when OutLen > InLen (the referenced real WinPE results show zeros); to get stale bytes
   from those IOCTLs on this build one would need `InputLen >= OutputLen`, but then the input copy
   fills every byte and the unwritten tail is attacker input, not kernel data. Treat those leaks as
   build-dependent / low-value on 19041.1.
11. **`IocReadPortCommandOnBsp` alloc-failure leak (Finding 6) is distinct from the report's
    `0x2464` leak** and can be forced by memory pressure or the 0x2454/0x2464 huge allocations.
12. **`0x244C` bus control via MSR 0x300:** MSR 0x300 is allow-listed and writable through `0x2430`
    (`0x300 != 0x150`, so the OC-mailbox filter returns true); its byte 1 selects the PCI bus for
    selectors 1..4 of `0x244C`/`0x2458`, allowing those fixed device/offset accesses across buses.
    (Static; `0x2450`/`0x2454` always use bus 0/dev 0/fn 0 offset 0x48.)

---

## 12. Ranked exploitability notes

1. **`0x2464` Information=Ebx (Finding 1):** easiest, deterministic, attacker controls size and
   contents; a low-privileged `SeAudit` caller can overrun its own user buffer, and if a privileged
   service issues this IOCTL with a small output buffer it is a service memory-corruption vector.
   No kernel memory corruption unless the overflow crosses into kernel-mode copy handling.
2. **`0x2018` cached mapping overflow (Finding 2):** kernel-level overflow past a `MmMapIoSpace`
   mapping with attacker bytes; reachable through the "read" IOCTL (previously associated only with
   `0x201C`). With heap/PTE grooming this is a real kernel write-what-where-ish primitive beyond the
   0xC00 window; also it overwrites physical memory with input bytes even on the read path.
3. **`0x245C` no OutLen + stale byte (Finding 3):** user-buffer overrun plus a 1-byte pool-slack
   disclosure that survives 19041.1 tail zero-fill. Lower severity but a clean, repeatable
   information leak / API contract violation.
4. **`0x2440` uninitialized MSR write (Finding 4):** silent CPU state corruption on CPUs where an
   allow-listed MSR faults on RDMSR; value uncontrolled. Use `0x2420`'s deterministic 0x15 output to
   find such an MSR first.
5. **Resource/leak and logic bugs (Findings 6, 7, 9):** useful as pool-exhaustion/leak primitives,
   and the status/allow-list handling weakens caller-side validation.

---

## 13. Reproduction

All commands run in this directory with the kernel venv python (has `unicorn` + `pefile`):

```sh
/Users/int/.prime/agent/kernel-venv/bin/python audit_tests.py | tee audit_tests_output.txt
```

Artifacts:
- `audit_tests.py` — T1..T11 Unicorn tests (reuses `ioc_emu_audit.py`)
- `audit_tests_output.txt` — captured output (T1..T11)
- `ioc_emu_audit.py` — package emulator copy with local driver path
- `dispatch.asm` — full disassembly of `IocDispatchDeviceControl` (`0x140001570-0x140002428`)
- `IopCompleteRequest.asm` — ntoskrnl completion routine (Information memmove)
- `NtDeviceIoControlFile_full.asm`, `NtDeviceIoControlFile_part*.asm` — ntoskrnl buffered I/O setup/zero-fill
- `iocbios2.c`, `iocbios2.sys` — local copies used for the audit

Key result excerpts (full in `audit_tests_output.txt`):
```
T1 0x2464 outlen=4 input N=0x100 -> status 0x0 info 0x100 (overrun 0xFC)
T2 0x245C inlen=7 outlen=7 -> status 0x0 info 0x8; completion copy 0000000011000099
T3 0x248C outlen=3 -> status 0x0 info 0x4; completion copy 0000d0fe
T4 0x2018 cached N=0x2000 -> 5120/5120 bytes past requested 0xC00 (0x41); real mapped page >=0xC00 (0x1000 aligned, 0xC00 if PA low=0x400)
T5 0x2440 RDMSR fault -> IocWriteMsr(0x150, 0xcccccccccccccccc)
T6 0x2444 disallowed slot -> status 0x0 info 0x818; read MSR 0xdeadbeef
T7 0x2484/0x2454/0x2464 alloc failures -> leaks + NTSTATUS 0xE success
T8 0x2420 RDMSR fault -> out 1500000000000000 (constant LUID 0x15)
T9 0x2454 selectors {3,4,5,9,10,11} write; {0,1,2,6,7,8} return 0xC0000022; 0x2450 all 0..11 succeed
T10 HalGet failure: 0x244C status 0 info 8 (4 zero/stale tail); 0x2450/0x2454 fallback base (len&0x7fff)<<32
```

---

## 14. Assumptions, Windows-version specifics, limitations

- Line numbers are from the supplied decompiled `iocbios2.c`; RVAs are from the supplied
  `iocbios2.sys` (version 6.5.4.1, SHA-256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`).
- The I/O-manager analysis is specific to Windows 10 x64 19041.1 (`ntoskrnl_10.0.19041.1_x64.exe`):
  cache-aligned SystemBuffer allocation (PoolType `0x204` for user mode), tail zero-fill gate at
  `0x140cf47d8`, `IRP_INPUT_OPERATION` only when OutputBufferLength != 0, and unclamped
  `memmove(Information)` in `IopCompleteRequest`. Other builds should be revalidated (the zero-fill
  gate in particular is build-dependent; when disabled, the existing uninitialized-tail leaks return).
- `ProbeForWrite` (`0x1405e1fe0`) rejects an OutputBuffer address whose end is >= `0x7FFFFFFF0000`
  for nonzero OutLen; the user-buffer overruns write into user-mode address space (not arbitrary
  kernel addresses). This is a user-buffer contract violation; to impact another process a
  privileged caller of the same IOCTL is required.
- Unicorn models the driver with mocked kernel imports and synchronous DPC trampolines. Unicorn
  findings labeled "confirmed" are exact for driver logic; kernel-side memmove/zero-fill/flags
  behavior is static from the ntoskrnl reference disassembly (not executed on a live Windows guest).
- Faulting-RDMSR selection for `0x2440` (Finding 4) is hardware/VM dependent; the emulator injects
  the fault. The `0x2420` deterministic-0x15 mechanism does not depend on hardware.
- The `0x2450`/`0x2454` HalGet-failure fallback assumes the platform can make
  `HalGetBusDataByOffset` for bus 0/dev 0/fn 0/off 0x48 return 0; normal x86/x64 PCI systems
  usually return 8.
- No live IDA database was needed; all RVA checks used `llvm-objdump` on the shipped `.sys`.
