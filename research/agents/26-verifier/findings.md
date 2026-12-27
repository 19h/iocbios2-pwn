# Independent Verification Audit — `iocbios2.sys` Exploitation Report & README

**Agent:** verifier  
**Working directory:** `.../ioc_vuln_poc/weaponization/verifier/`  
**Target:** `target/iocbios2.sys` SHA-256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`  
**Primary deliverable:** [`verification_matrix.md`](verification_matrix.md) (exact IOCTL wire formats, claim-by-claim verdicts, corrections, peer spot-checks)  
**Machine-readable results:** `emu_results.json` (25/25 dynamic checks PASS), `static_results.json` (12 checks)  
**Scripts:** `static_audit.py`, `verify_emu.py` (imports `harness.py`), `ref_ioc_emu.py` (copied packaged emulator with fixed driver path)

## Executive summary

The existing report and README are broadly correct on the driver's exploitable surface and the end-to-end SYSTEM chain, and every quoted evidence line is present verbatim in the bundled logs. I built an independent Unicorn harness that executes the actual target binary and a static PE/ntoskrnl evidence checker; all 22 IOCTL codes, the weak `SeAuditPrivilege OR SeSystemEnvironmentPrivilege` gate, the three broken exception filters, the `0x2018` 6-byte over-read, the `0x2460` HPET overflow mechanism, the `0x248C+0x201C` physical write, the `0x2420` faulting-RDMSR stack copy (constant 0x15 value caveat), the Unknown1B8 race, the PCI paths, and the `0x2444` allow-list bypass reproduce.

Key audit findings:

1. **Overstatement: `0x2424`/`0x2440` are NOT arbitrary/non-allow-listed MSR writes.** The dispatcher enforces the 46-entry `IocMsrIndexIsAllowed` list for both; they only skip `IocOcMailboxRequestIsAllowed` (which only gates MSR `0x150` command-byte shape). `0x2440` additionally takes a `ProcessorMask` at input `+4`; it does not unconditionally broadcast to all CPUs. Report §4.2's "writes non-allow-listed MSRs to all CPUs" is wrong.
2. **Inaccurate mechanism: `0x2460`.** Input is `{u32 HPET_selector (12 fixed addresses), u32 size}`; the driver does `MmMapIoSpace(selector, size, MmCached)` and copies `size` bytes of HPET/MMIO data into the I/O-manager-allocated SystemBuffer. It does not allocate the buffer itself and does not copy input request data.
3. **New bug: `0x2454` has a selector fallthrough bug.** Disassembly at `0x140001db1..0x140001dc2` and emulator show only selectors `{3,4,5,9,10,11}` reach `IocWritePhysicalRange`; selectors `{0,1,2,6,7,8}` return `0xC0000022`/Info=0 with **no physical write**. `0x2454` also has the same second-allocation-failure leak (`NTSTATUS 0xE`, Info=0, first paged block leaked) as `0x2464`, absent from the report.
4. **Inaccurate description: `0x242C`.** It returns DeviceExtension+0x188/+0x18C (low32 of `MmGetPhysicalAddress()` of the last 0x2018/0x201C transfer buffer, plus 0), not the cached PA at +0x1BC. After `0x248C` alone it returns zeros.
5. **Version mismatch wording.** StringTable FileVersion/ProductVersion = 6.5.4.1, but numeric `VS_FIXEDFILEINFO` FileVersion = 6.5.1.4 and IOCTL `0x89FF2004` returns `0x06050104` = 6.5.1.4. Saying `0x06050104` "matches 6.5.4.1" is imprecise (and the same numeric/string split exists in variant B).
6. **Real 19041 leak caveat.** ntoskrnl 19041.1 zero-fills the METHOD_BUFFERED SystemBuffer tail when `OutLen > InLen` (conditional memset path at nt RVA 0x5e113a gated by DWORD `0x140cf47d8 == 0`). The emulator's `0xCC` prefill proves driver-side non-initialization, but on a real 19041 guest the `0x2448`/`0x2484`/`0x2488`/`0x245C` test shapes return zeros (matching the real safe log). The report's "allocator happened to zero the tail" is not the nt behavior; stale-pool disclosure needs another build/flag condition.
7. **Missing caveats / new issues confirmed:** `0x2018` cached mode is write-then-readback (destructive on RAM) and overflows the requested 0xC00 mapping for `size>0xC00` (page-boundary correction: MmMapIoSpace maps whole pages; safe bytes are 0xC00..0x1BFF by PA low bits, 0x1000 for aligned PA, so 5120-byte emulator count overstates real out-of-page overflow for PA 0xF0000; real out-of-page overflow for 0x2000 is 0x1000); `0x2018`/`0x201C` both emit a side-effect OUT (8-bit port `in[4]`, value `in[5]`); `0x2440` RMW with faulting RDMSR writes an uninitialized stack qword to the MSR; `0x244C`/`0x2450`/`0x2454`/`0x2458` ignore HAL PCI failures (`0x244C` returns success + stale 4 bytes; `0x2450`/`0x2454` base falls back to attacker input; `0x2458` selector 0 is dead); `0x2484` leaks the other block when either of its two allocations fails; `0x2488` masks allocation failure as status 0; `0x245C` and `0x248C` lack OutLen checks (Info 8/4; peer nt analysis says I/O manager copies full Info even if > OutLen).
8. **Peer refutation:** ioport-weaponize's claim that `0x2018` with `size=0` returns OutLen bytes from the cached 0xC00 mapping is refuted: `0x2018` returns Info=0 and copies 0 bytes (`*Request` = size=0 drives both `memcpy_s` calls and BytesCopied). T23.

## What was dynamically proven vs statically reasoned

**Dynamically proven (Unicorn, actual `target/iocbios2.sys` code; 25/25 PASS in `verify_emu.py`):**
- Exact 22-code surface (0/0 -> `0xC0000023`; unknown -> `0xC0000002`); gate behavior (21 gated codes call SeSinglePrivilegeCheck LUID 0x15 then 0x16, deny `0xC0000061`; 0x2004 gate-free).
- All minimum InLen/OutLen boundary conditions (48 boundary dispatches; table in `verification_matrix.md`).
- 46-entry allow-list enforcement; `0x2424`/`0x2440` only skip OC filter; `0x2440` 28-byte layout, ProcessorMask multi-CPU writes with full 64-bit OrMask, disallowed index rejection.
- `0x2444` reads disallowed MSRs and returns status 0/Info 0x818; output layout +0x10 mask, +0x18/+0x218/+0x418/+0x618 values.
- `0x2448`/`0x2484`/`0x2488`/`0x245C` driver-level uninitialized tails (1016/1008, 4073/4073, 1 byte).
- `0x2018` 6-byte OOB read; cached write-then-read and 0xC00 mapping overflow for size 0x2000; size=0 no-copy.
- `0x201C` cached write, OUT side effect, 32-bit PA zero-extension, 5120-byte mapping overflow; `0x248C` no OutLen check and Extension offsets.
- `0x2460` selector validation, HPET source copy and 1016-byte overflow past 8-byte SystemBuffer; `0x2464` write, invalid selector, second-alloc leak (status 0xE/Info0, no free) and Info=size>OutLen.
- `0x2454` selector table behavior (only 3,4,5,9,10,11 write), second-alloc leak; `0x2450` selector offsets, HalGet failure fallback base; `0x244C`/`0x2458` selector maps, HalGet/HalSet failure masking; `0x2458` sel0 dead.
- `0x2420` forced faulting allowed RDMSR returns success/Info8 with stale stack; normal read returns value.
- `0x242C` source (temp PA, not cached PA; zero after 0x248C alone).
- Unknown1B8 race for both `0x2018` and `0x201C`: contig 32 then `MmUnmapIoSpace(..., 0xC00)`.
- `0x2440` RMW fault writes uninitialized stack (0xCC.. in test) vs `0x2424` writes OrMask from initialized 0.
- Dynamic OUT capture: 0x2484/0x2488 full 16-bit port/value; 0x2018/0x201C 8-bit side-effect port/value; no IN on port paths.
- `0x2484` both allocation-failure leak directions; `0x2488` alloc failure status masking.

**Additional correction from stack-fill testing/peer exception-filter-bugs:** 0x2420 faulting-RDMSR output is deterministic `0x1500000000000000` for 0xCC/0xAA/0x55 stack fills — the uninitialized local aliases dispatcher shadow slot overwritten by the LUID 0x15 gate helper, so it is a constant, not an arbitrary stack disclosure (report §5.10 says stale stack data).

**Statically proven / checked:**
- SHA-256, PE identity, device strings, exact IOCTL immediates/CTL_CODE properties, allow-list bytes at 0x41A0, HPET selector lists at 0x4258/0x4268, filter compare bytes `83 f9 01 0f 94 c0`, kernel/HAL imports, ntoskrnl export RVA/signature, WIM embedded file hashes, evidence log line presence, PhysHelper source IOCTLs/ping constant.
- WIM/ISO content matching; nt RVA 0x5e113a zero-fill conditional path bytes.

**Not re-run / evidence-only:**
- Full QEMU WinPE boot/ISO rebuild (build tree absent), BSOD screenshot visual (model has no image input; text stop code checked), havoc real-kernel run (log lines checked verbatim), ntoskrnl PDB/other peer claims outside target.

## Verification framework (reusable)

Files in this directory:
- `harness.py` — extended Unicorn harness (fixed driver path, privilege denial, HAL failure injection, OUT/IN capture, all boundary tests).
- `ref_ioc_emu.py` — copied `src/ioc_emu.py` with hard-coded `/private/var/.../opencode` driver path fixed; used to reproduce packaged emulator evidence.
- `static_audit.py` — PE/resource/allow-list/HPET/filter/import/ntoskrnl/WIM/evidence checks; writes `static_results.json`.
- `verify_emu.py` — 25 dynamic tests T01–T24; writes `emu_results.json`.
- `verification_matrix.md` — exact IOCTL table + claim-by-claim verdicts + inaccuracies + new findings + peer spot-checks.
- `static_results.json`, `emu_results.json`, `emu_verify.out` — saved outputs.
- `wim_extract/` — files extracted from WIM for hash comparison (S10).

Run:
```sh
cd weaponization/verifier
.venv/bin/python static_audit.py
.venv/bin/python verify_emu.py
```
(Venv was created with `uv venv .venv --python 3.13` + `uv pip install --python .venv/bin/python unicorn pefile`; no project or outside files were modified.)

## Risks / assumptions / caveats

- The Unicorn harness mocks kernel/HAL imports and a METHOD_BUFFERED SystemBuffer `max(InLen,OutLen)` pre-filled with `0xCC`; it returns `min(Info,OutLen)` bytes and does **not** model the 19041 I/O manager's zero-fill of tail bytes or its full-Info copy. Driver behavior conclusions are exact for the driver code; real pool/guest outcomes for tail leaks and Info>OutLen user copies need the nt caveats noted.
- The harness models DPCs synchronously (KeInsertQueueDpc calls the DPC routine), allocates fake heap monotonically, and treats MmMapIoSpace as fresh memory; HPET priming persistence across two MmMapIoSpace calls is not modeled (peer hpet-oc-mailbox's controlled-overflow priming is therefore peer-only here).
- Emulator uses one modified immediate in IocCollectTimedProcessorSample (KUSER_SHARED_DATA address rewritten to low alias at RVA 0x2504) to avoid a Unicorn >52-bit TLB issue; this is the same workaround as the packaged emulator and does not touch driver logic under test.
- Windows-version-specific values (EPROCESS offsets, nt RVA, 0x245C/0x2450 behaviors, I/O manager zero-fill) are 19041.1-specific; QEMU TCG MSR 0x150 behavior is unmodeled (writes no-op/read 0).
- No files outside `weaponization/verifier/` were modified; WIM was extracted into our directory.

## Peer spot-checks (see matrix §8 for table)

- **variant-diff**: confirmed B size/hash and byte-identical sections; caution numeric FileVersion 6.5.1.4 vs StringTable 6.5.4.1.
- **driver-extension-surface**: Common.dll enum 25 codes confirmed; XtuAcpiDriver hash confirmed; gate disassembly not re-derived.
- **ioctl-cartographer**: nt 19041 zero-fill conditional path confirmed in PE bytes; Info>OutLen copy behavior noted as peer-static, not dynamically modeled.
- **emulator-fuzzer**: 0x2440 RMW uninit, 0x2018 cached overflow, 0x2484/0x2454 leaks, 0x244C Hal failure, 0x248C no OutLen, 0x2464 Info>OutLen all confirmed.
- **physical-read-primitive**: 0x2450 true PA read/MCHBAR base, 0x2454 selector bug, 0x2460 HPET read, 0x248C+0x2018 write-then-read, 0x242C temp PA confirmed (with 0x242C wording caveat).
- **hpet-oc-mailbox / msr-weaponize**: selector lists, allowlist, 0x2440 fault bug, 0x150 filter confirmation confirmed where tested; exact OC 116/720 enumeration and real HPET priming not re-run.
- **ioport-weaponize**: `0x2018 size=0` non-destructive read claim **refuted** by emulator T23 (Info=0/no copy).
- **pool-overflow-2460**: cache-aligned SystemBuffer slack caveat is consistent and changes the "adjacent pool metadata" framing of 0x2018 OOB; layout not independently reproduced.

Additional wave-1 files read during audit (matrix §8 updated): **architecture-chains** (0x2454 selector bug, 0x2018 write-then-read, MCHBAR base confirmed), **byovd-persistence** (gate/IOCTL confirmed; blocklist/WHQL/call-site inference peer-only), **hardware-effects** (allowlist/OUT/HPET mechanisms confirmed; specific MSR/CMOS effects peer-only), **race-unknown1b8** (race mechanics confirmed; static order for 0x2464 re-reads of v68[1]/v71[0] and 0x248C flag-before-address and CacheBuffer double-alloc check-then-act confirmed; exact interleaving/pool adjacency and PTE/Cont consequences remain peer dynamic claims).

Late peer spot-check **phys-write-weaponize**: 0x2488 CF8/CFC byte-OUT reprogramming of 0:0.0 0x48 -> 0x2450/0x2454 arbitrary phys R/W is plausible static (base arithmetic confirmed T14/T13; 0x2454 has only 6 working selectors); its page-boundary correction to the 0xC00 overflow model is adopted in the matrix.

Late peer notes: **exception-filter-bugs** (8 dead __except scopes; 0x2420 constant 0x15 leak) confirmed statically/emulator (real-kernel 0x1E proof pending); **static-bug-audit** ranked new bugs align with our T09/T12/T13/T15/T19/T21/T24 (Info>OutLen user-copy behavior is peer nt-static).

Late peer spot-checks: **pool-leaks-2018** zero-fill-proof 0x2018 slack read (InLen=OutLen=S) consistent with T08/zero-fill model; **dynamic-qemu-runner** live WinPE confirms 0x2488 byte OUT/CMOS, CFC writes changing 0:0.0@0x48 (MCHBAR rebase), 0x2444 per-CPU leak, 0x2460 zero reads past HPET; **pool-overflow-2460** exact 'Io  ' pool model + unclamped IopCompleteRequest Info memmove corroborated by multiple peers.
