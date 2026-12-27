# iocbios2.sys variant diff report

**Agent:** variant-diff
**Scope:** every copy of `iocbios2.sys` shipped in the PredatorSense / MSI package and elsewhere in the extracted tree
**Analyzed target:** `iocbios2.sys` v6.5.4.1, 38,688 bytes, SHA-256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`
**Working directory:** `.../weaponization/variant-diff/`

---

## 1. Executive summary

1. **There are only TWO distinct driver payloads in the entire package, and their code is byte-for-byte identical.** Both are v6.5.4.1 (PE FileVersion/ProductVersion), both have the same 8 sections (all section MD5s identical), same imports, same Rich header, same version resource, same device names, same IOCTL dispatch. The only differences are:
   - **Variant A (the analyzed target):** 38,688 bytes, SHA-256 `76a30204...`, PE checksum `0x17150`, certificate-table size `0x4920` (18,720). Countersigned timestamp **2019-04-18 20:14:22 UTC**.
   - **Variant B (re-signed copy, cab name `IocBiosDriver64`):** 38,064 bytes, SHA-256 `e23fdd74...`, PE checksum `0x12B67`, certificate-table size `0x46B0` (18,096). Countersigned timestamp **2019-06-03 16:06:11 UTC**.
2. **Variant B is the copy actually installed on modern Windows (Win10 RS3+ / Windows 11), and it is not the analyzed target hash.** The MSI places B at `XTU\Drivers\iocbios2.sys` and installs it with `xtucomponent.inf` via `pnputil` when `VersionNT64 = 603 AND ISRS3ORLATER`; the target A is only used on **pre-RS3** systems, under `XTU\Drivers\IocDriver\64bit\iocbios2.sys`, loaded by `InstallDriver.exe -s`. Therefore any hash-only IOC or allow-list written for `76a30204...` will miss the default installed file on 95%+ of modern machines — use the **PE Authenticode hash** `BDEB3662...` (SHA-256) or `CE983C44...` (SHA-1) or section hashes instead.
3. **There are no extra IOCTLs, weaker checks, different allow-lists, different bugs, or different device names in any variant.** All existing findings and the existing PoC, decompilation, and IDA database for A apply verbatim to B (same RVAs, same code, same data). Unicorn emulation of six representative IOCTL paths gave byte-identical results for A and B; IOCTL `0x89FF2004` returns `0x06050104` (6.5.1.4) on both.
4. **Both variants are covered by both WHQL catalogs** (`iocbios2.cat` from 2019-04-18 and `xtucomponent.cat` from 2019-06-03), because catalogs hash the PE Authenticode digest (`BDEB3662...` / `CE98...`), which is identical for A and B; the embedded signature blob is excluded. The two catalogs therefore validate either payload, despite the 624-byte signature-blob difference.
5. **Packaging / version quirks worth noting:** PE FileVersion is **6.5.4.1**, INF DriverVer is **6.5.1.4** (`iocbios2.inf`, `DriverVer = 04/18/2019,6.5.1.4`), `xtucomponent.inf` is **6.5.1.335** (`06/03/2019`), MSI File table Version column says **6.5.1.4**, and IOCTL `0x89FF2004` returns **6.5.1.4** (`0x06050104`). Also, the two install paths create different services with different start types/paths (`iocbios2` auto-start from the XTU folder on pre-RS3 vs `XTUComponent` demand-start from `System32\drivers` on RS3+).

---

## 2. Copy inventory

All package-level copies are bit-identical to one of the two payload variants (8 original package copies: 4 of A, 4 of B). Analysis/working copies created by sibling agents are also all A or B. Full path/hash list: **`copy_inventory.tsv`**.

### 2.1 Original package copies (8 files)

| Variant | Size | SHA-256 | Package locations (relative to `extracted/`) |
|---|---:|---|---|
| **A** (target) | 38,688 | `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666` | `PredatorSense_I_msi/msi_streams/media1.cab.extracted/iocbios2.sys.2CFDD368_C58E_46D4_AA4B_7860250A7CA9`<br>`PredatorSense_I_msi/msidump/_Streams/media1.cab.extracted/iocbios2.sys.2CFDD368...`<br>`PredatorSense_I_msi/native/iocbios2.sys.2CFDD368...`<br>`PredatorSense_I_msi/msiextract/Intel/Intel(R) Extreme Tuning Utility/Drivers/IocDriver/64bit/iocbios2.sys` |
| **B** (re-signed) | 38,064 | `e23fdd7422c1b296fa8cb355609d67e5c698e37e2d61c5f0e04e859423c90e83` | `PredatorSense_I_msi/msi_streams/media1.cab.extracted/IocBiosDriver64.2CFDD368...`<br>`PredatorSense_I_msi/msidump/_Streams/media1.cab.extracted/IocBiosDriver64.2CFDD368...`<br>`PredatorSense_I_msi/native/IocBiosDriver64.2CFDD368...`<br>`PredatorSense_I_msi/msiextract/Intel/Intel(R) Extreme Tuning Utility/Drivers/iocbios2.sys` |

**Important path trap:** in `msiextract`, `Drivers/iocbios2.sys` is **B (38,064 bytes)**, while `Drivers/IocDriver/64bit/iocbios2.sys` is **A (38,688 bytes)**. The mission text listed `Drivers/iocbios2.sys` among target copies, but that file is the re-signed B copy; the analyzed target is A.

No `iocbios2.sys` exists in `PredatorSense_A_msi` (that MSI contains only the Acer PredatorSense app + `IntelOverclockingSDK.dll`, no XTU kernel driver), nor in `PredatorSenseUWP`/appxbundle, nor embedded in `InstallDriver.exe`/`XtuService.exe` (confirmed by string/PE scan; `InstallDriver.exe` reads the driver from `%s\64bit\%s.sys` relative to itself and has only a 0x400-byte .rsrc). The only other driver-like files in `Drivers/` are `XtuAcpiDriver.sys`, `iccwdt.sys`, and the extension driver; none is a second iocbios2 copy.

Raw hashes:

| | A (target) | B (re-signed) |
|---|---|---|
| Size | 38,688 (0x9720) | 38,064 (0x94b0) |
| MD5 | `586234e1c39abb94df2290828a9857f8` | `5631e35a2daecb2b4c92a13f73a0081b` |
| SHA-1 | `4ddfe1d9e691bda20fa5c163a4cd3796c4545c56` | `31ddc487b9a4823e78c88118053a2301b1783b67` |
| SHA-256 | `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666` | `e23fdd7422c1b296fa8cb355609d67e5c698e37e2d61c5f0e04e859423c90e83` |
| PE Authenticode SHA-256 | `BDEB36624C662507A8ECBF7B938B2732CC07244404169600D898326E0A39AE07` | same |
| PE Authenticode SHA-1 | `CE983C44B13B496C8354F13FD9C2AF53D3E84EDA` | same |

### 2.2 Working copies created by analysis (all identical to A or B)

See `copy_inventory.tsv` for the 10 analysis copies (`target/iocbios2.sys`, sibling weaponization copies, a WIM copy, and the two copies made in this dir). None is a third variant.

---

## 3. PE-level comparison (no code difference)

Metadata (`analyze_pe.py`, `pefile 2024.8.26`):

| Field | Both A and B |
|---|---|
| Machine / Characteristics | `0x8664` / `0x22` |
| PE TimeDateStamp | `1555618453` = **2019-04-18 20:14:13 UTC** |
| ImageBase / EntryPoint RVA / SizeOfImage | `0x140000000` / `0x8210` / `0xb000` |
| Subsystem / DllCharacteristics | 1 (Native) / `0x4160` |
| FileVersion / ProductVersion | **6.5.4.1** |
| OriginalFilename / InternalName | `iOCdrv.sys` |
| FileDescription | Intel(R) Overclocking Device Driver |
| ProductName / Company | Intel(R) Extreme Tuning Utility / Intel Corporation |
| Imports | ntoskrnl.exe (37), HAL.dll (2) — identical names and IAT RVAs in both |
| Exports | none |
| Rich header values/checksum | identical (`[65536,40,...]`, checksum 458106841) |
| Sections | `.text .rdata .data .pdata PAGE INIT .rsrc .reloc` (8, all identical bytes) |

Section table (`section_and_byte_diff.txt`; `get_data()` raw-section MD5):

| Section | VA | VSize | RawPtr | RawSize | MD5 (A = B) |
|---|---:|---:|---:|---:|---|
| .text | 0x1000 | 0x24d9 | 0x400 | 0x2600 | `9e892bde5079289f0fed7a1ceab6908a` |
| .rdata | 0x4000 | 0x9c4 | 0x2a00 | 0xa00 | `0804b60d1196b6334fdcb293861f93bd` |
| .data | 0x5000 | 0x20 | 0x3400 | 0x200 | `ee8e428290ec42160c5e2a30f80215a5` |
| .pdata | 0x6000 | 0x258 | 0x3600 | 0x400 | `203ca34f30ab0efaeb95cdd8ec2114be` |
| PAGE | 0x7000 | 0x4aa | 0x3a00 | 0x600 | `11e3c50ad0cec3bf9cfb3cf2648fb09f` |
| INIT | 0x8000 | 0x7d4 | 0x4000 | 0x800 | `cec64fc0222f8f735c429029b4d8f6d4` |
| .rsrc | 0x9000 | 0x3d8 | 0x4800 | 0x400 | `8367095dc6bd8371895474519fa67f2c` |
| .reloc | 0xa000 | 0x14 | 0x4c00 | 0x200 | `40a29b7e417fd556ea44a66ff9b12972` |

**Exact byte diff between A and B:**
- Only 2 header fields differ before 0x4e00:
  - `0x138-0x139` PE CheckSum: A=`0x00017150`, B=`0x00012b67`.
  - `0x18c-0x18f` SecurityDirectory.Size: A=`0x00004920` (18720), B=`0x000046b0` (18096). SecurityDirectory.VirtualAddress (0x188) is `0x4e00` in both.
- Bytes `0x000000..0x000137`, `0x13a..0x18b`, `0x18e..0x4dff` are identical.
- Everything after `0x4e00` is the WIN_CERTIFICATE signature blob; A is 624 bytes larger (0x4920 − 0x46b0), exactly the file-size difference.
- Therefore **decompilation and disassembly are identical**: every RVA/offset/IOCTL handler/string/allow-list in `target/iocbios2.c` and `target/iocbios2.sys.i64` applies to B unchanged. No new bugs/IOCTLs/device names.

**Device and IOCTL surface (identical in both):** `\Device\iocbios2`, symlink `\DosDevices\iocbios2` (`\\.\iocbios2`), `IoCreateDevice(..., DeviceType=0x2A, Characteristics=0, Exclusive=0, no explicit SD)` then `Flags |= 4`; dispatch table and all 0x89FF20xx/0x89FF24xx IOCTLs identical (see existing report for the full IOCTL catalog). Version IOCTL `0x89FF2004` returns `0x06050104` = **6.5.1.4** on both (not 6.5.4.1; verified in emulator).

---

## 4. Signatures / timestamp / catalog coverage

Full evidence: `signature_and_catalog_summary.txt`, `signature_verify_full.txt`, the `.der`/`.sig.der` files, and `iocbios2.cat`/`xtucomponent.cat`.

### 4.1 Embedded Authenticode signatures

| Field | A (`iocbios2_target.sys`) | B (`IocBiosDriver64.sys`) |
|---|---|---|
| Signature size | 0x4920 (18,720) | 0x46B0 (18,096) |
| Signer | CN=Intel Corporation (EV), COMODO RSA EV Code Signing CA, serial `A45E8D01E36049AD8BD0813F7F098AB6`, valid 2018-09-11..2019-09-11 | same |
| Embedded certs | same 3 (COMODO EV CA, Intel EV signer, COMODO RSA CA cross-signed by Microsoft Code Verification Root) | same |
| Signed-attrs digest | `8A4D4138750F0951637581BD62AD051B38710366301243D961C7C20124A2C297` | same |
| PE Authenticode message digest | `BDEB3662...` | `BDEB3662...` |
| TSA / timestamp signer | `CN=timestamp.intel.com`, QuoVadis Issuing CA G4, serial `3CA5D5251F7529A5BA3C73B4496FA2C1B0C56C9F` | same TSA name/issuer |
| **Countersignature timestamp** | **2019-04-18 20:14:22 UTC** | **2019-06-03 16:06:11 UTC** |
| PKCS#7 DER size | 18,712 | 18,088 |

The two PKCS#7 blobs differ **only in the countersignature (timestamp token)**: the outer signer chain and signed-attrs digest are the same. This is consistent with the same compiled binary being re-signed (new timestamp) on 2019-06-03 rather than recompiled: PE TimeDateStamp stayed 2019-04-18 20:14:13, INF `xtucomponent.inf` is dated 06/03/2019, and B's timestamp is 2019-06-03 16:06:11.

### 4.2 WHQL catalogs

- **`iocbios2.cat`** (10,663 bytes, SHA-256 `6f0f2e94a0799be21300c658e20d8524a42e1ed32552665462f5b1f0630c90ad`; also in `native/`, `msidump`, `msi_streams`, and `IocDriver/iocbios2.cat`)
  - Catalog generation time `190418203046Z` = 2019-04-18 20:30:46 UTC; signer **Microsoft Windows Hardware Compatibility Publisher** (CA: Microsoft Windows Third Party Component CA 2014, serial `33000000253A2738690A3451C1000000000025`), countersignature timestamp **2019-04-18 20:31:18 UTC**.
  - 4 member hashes (two per file):
    - `iocbios2.inf`: SHA-1 `930998743F3113A51ABB1AF9784C1236B52F1ABB`; SHA-256 `C8596EBC0EB2B70A74D4A38043EF120BE855BDA5659D4B1D93B59111D6AC36E8`
    - `iocbios2.sys`: SHA-256 `BDEB36624C662507A8ECBF7B938B2732CC07244404169600D898326E0A39AE07`; SHA-1 `CE983C44B13B496C8354F13FD9C2AF53D3E84EDA`
- **`xtucomponent.cat`** (19,893 bytes, SHA-256 `1ad9c2f52b700f460ed97e83c3eb96410828bd23fca475916e11548f68d5d7ee`; in `Drivers/` next to `xtucomponent.inf`)
  - Catalog generation time `190603204518Z` = 2019-06-03 20:45:18 UTC; signer **Microsoft Windows Hardware Compatibility Publisher** (CA: Microsoft Windows Third Party Component CA 2012, serial `330000006D9DA53E87009D334900000000006D`), countersignature timestamp **2019-06-03 20:46:42 UTC**.
  - 46 members (whole XTU component payload); includes the same two driver member hashes: SHA-256 `BDEB3662...` and SHA-1 `CE983C44...` named `iocbios2.sys`.
- **Consequence:** both catalogs match both A and B, because the member hash is the PE Authenticode digest (headers + sections, excluding CheckSum, SecurityDirectory entry, and certificate table). The 624-byte signature-blob difference is invisible to catalog lookup. This is why the target signed 2019-04-18 is still covered by the 2019-06-03 catalog.

Other catalogs (`xtuextension.cat`, `xtuacpidriver.cat`, `iccwdt.cat`, `predatorsensenbx64.cat`) do **not** contain any `iocbios2.sys` member (checked by UTF-16LE member-name scan).

---

## 5. MSI install routing: which variant lands on which OS

From `msidump/File.idt`, `Component.idt`, `Directory.idt`, `InstallExecuteSequence.idt`, `CustomAction.idt`:

| MSI File key | Source size | Installed name | Component | Directory | Condition | Install action |
|---|---:|---|---|---|---|---|
| `IocBiosDriver64.2CFDD...` | 38,064 (B) | `iocbios2.sys` | `IocDriverSys` (`{816CEBCB...}`) | `CommonDrivers` = `XTU\Drivers` | `VersionNT64 = 603 AND ISRS3ORLATER` | `InstallXtuComponent` → `pnputil` with `xtucomponent.inf` (order 4008) |
| `iocbios2.sys.2CFDD...` | 38,688 (A) | `iocbios2.sys` | `Iocbios2Sys` (`{67678A3E...}`) | `IocbiosDriverSysDir` = `XTU\Drivers\IocDriver\64bit` | `NOT ISRS3ORLATER` | `InstallIocDriver` → `InstallDriver.exe -s` (order 4010) |
| `iocbios2.inf`, `iocbios2.cat`, `InstallDriver.exe` | — | — | `Iocbios2Inf`/`Iocbios2Cat`/`InstallIocbios2` | `XTU\Drivers\IocDriver` | `NOT ISRS3ORLATER` | shipped alongside A |

- `ISRS3ORLATER` is a hidden MSI property (`MsiHiddenProperties`); semantics per naming = Windows 10 **RS3 (1709, build 16299) or later**. So:
  - **Win10 RS3+ and Win11:** B (38,064) is placed at `<install>\Intel\Intel(R) Extreme Tuning Utility\Drivers\iocbios2.sys`; `xtucomponent.cat` is the covering WHQL catalog; `pnputil` installs `xtucomponent.inf`.
  - **Win8.1 / Win10 pre-RS3:** A (38,688) is placed at `<install>\...\Drivers\IocDriver\64bit\iocbios2.sys` with `iocbios2.inf` + `iocbios2.cat` + `InstallDriver.exe`; `InstallDriver.exe -s` creates and starts the service directly.
- **Service names differ** (relevant for BYOVD / ACL / stop-start / persistence agents):
  - Pre-RS3 (`InstallDriver.exe -s`): `CreateServiceA` with **service name/display name `iocbios2`** (the "iocbios2" string built in main and passed to CreateServiceA), `dwServiceType=1` (kernel), `dwStartType=2` (auto), `dwErrorControl=1`; binary path built as `%s\64bit\%s.sys` (the XTU install folder, **not** System32\drivers). Then opens `\\.\iocbios2` and queries version. InstallDriver.exe has dual signatures (WDKTestCert SHA-1 + WHQL SHA-256 timestamp 2019-04-18 20:31:18 UTC; SHA-256 `7d57a272...`). It imports only SCM APIs (`OpenSCManagerA`, `CreateServiceA`, `OpenServiceA`, `StartServiceA`, `ControlService`, `DeleteService`, `CloseServiceHandle`) — no SetupAPI, so `iocbios2.inf` is effectively reference packaging in that path.
  - RS3+ (`xtucomponent.inf`): `AddService = XTUComponent,2,IOCDriverService` → **service name `XTUComponent`**, kernel, **demand start (`StartType=3`)**, `ServiceBinary=%12%\iocbios2.sys` (i.e. `System32\drivers\iocbios2.sys`). Also `AddService XTU3SERVICE` for `XtuService.exe` (auto). `xtucomponent.inf` model HWID: `SWC\PROVIDER_Intel_COMPONENT_XTU` (SoftwareComponent class `{5c4c3332-344d-483c-8739-259e934c9cc8}`), DriverVer `06/03/2019,6.5.1.335`.
  - `iocbios2.inf` itself (pre-RS3 package INF): `DriverVer = 04/18/2019,6.5.1.4`; Class System `{4d36e97d-e325-11ce-bfc1-08002be10318}`; AddService name `Intel(R) Overclocking Device Driver`, kernel, StartType=1 (system), ErrorControl=1, ServiceBinary `%12%\iocbios2.sys`; no hardware IDs. (Only referenced by the INF-based flow if used; not called by InstallDriver.exe.)

- Uninstall mirrors this: `UninstallIocDriver` runs `InstallDriver.exe -s -u` only on pre-RS3; `UninstallXtuComponent` uses `pnputil` only on RS3+.
- **Version fingerprint mismatch:** all driver variants report PE FileVersion **6.5.4.1**, but IOCTL `0x89FF2004` returns `0x06050104` (6.5.1.4); iocbios2.inf DriverVer is **6.5.1.4**, xtucomponent.inf DriverVer is **6.5.1.335**. Do not use PE version strings alone for variant identification.

---

## 6. Weaponization implications / variant-specific analysis

Because the code is identical, the variant differences are in **distribution, signature, and installation**, not in the bug surface. Actionable points:

1. **Detection / targeting: use the PE Authenticode hash, not file hash.**
   - Analyzed target A: SHA-256 `76a30204...`, 38,688 bytes, countersignature 2019-04-18.
   - Default modern install B: SHA-256 `e23fdd74...`, 38,064 bytes, countersignature 2019-06-03.
   - Stable across both: PE Authenticode SHA-256 `BDEB3662...`, PE Authenticode SHA-1 `CE983C44...`, every section MD5/RVA/import, PE timestamp 1555618453.
   - A YARA rule keyed on `76a30204...` or file size 38,688 will not match the driver installed by the MSI on Win10 RS3+/Win11. Conversely, detection/telemetry keyed only on file size 38,064 will miss pre-RS3/older media.
   - For forensic identification: the timestamp year-month (Apr vs Jun 2019) and PE checksum (`0x17150` vs `0x12B67`) distinguish the two payloads without hashing.
2. **BYOVD / service abuse: two different service profiles are deployed based on OS.** On RS3+ the service is `XTUComponent` (demand start, `System32\drivers\iocbios2.sys`, installed via PnP/INF), so `sc start XTUComponent` / service-key ACL / `ServiceBinary` tampering / pnputil rollback etc. look different from pre-RS3 (`iocbios2` auto-start service pointing into the install folder). Attackers and defenders must check both service names and both binary paths. PnP-installed `XTUComponent` may also be restartable via Device Manager/PnP, and the INF provides `SWC\PROVIDER_Intel_COMPONENT_XTU` as a software component device node. Also `XTU3SERVICE` (auto-start, `XtuService.exe`) is the user-mode app service on RS3+; pre-RS3 path installs no `XTU3SERVICE`.
3. **Catalog trust is content-based, not file-based.** Both A and B are accepted by `iocbios2.cat` and `xtucomponent.cat` because both catalog member hashes are over the PE Authenticode digest. If a tool verifies "is this file covered by the shipped catalog?", either signed file passes; swapping the two payloads on disk preserves catalog coverage and the embedded signature remains valid. This also means an attacker who can replace a file with the *other* signed copy (or truncate/append only inside the certificate blob if preserving auth hash) does not break WHQL catalog-based installation policies, though the embedded signature itself changes.
4. **Signature provenance / timestamping:** Both are genuine Intel EV-signed with QuoVadis TSA (`timestamp.intel.com`); B's countersignature is 46 days after the compile timestamp, matching a re-sign cycle around xtucomponent.inf's 2019-06-03 date. No signing weakness; but the timestamp difference is a clean discriminator for endpoint telemetry (e.g., EDR file reputation may have entries for one hash but not the other). Because the kernel-load signature policy checks the file/catalog, both load equally; no mitigation difference expected.
5. **IOCTL/exploit portability:** All offsets, IOCTL codes, struct layouts, MSR allow-lists, exception-filter bugs, pool overflow, etc. are identical. The existing PoC and emulator target A work on B without relocation (same ImageBase 0x140000000, same EP 0x8210, same `.text` MD5). The runtime version check `0x89FF2004` returns `0x06050104` on both, so any gating on returned version (6.5.1.4) treats both the same.
6. **No third/OEM variant in this package.** Do not expect an older 6.5.1.x binary or a 32-bit driver in PredatorSense_A_msi / UWP. If broader hunting outside this package is desired, note both `IocBiosDriver64` and `iocbios2.sys` cab source names are used; search by PE auth hash `BDEB3662...` / section hashes, not filename.

---

## 7. Dynamic proof (Unicorn)

Method: copied `src/ioc_emu.py` to `ioc_emu_variant.py`, made the driver path selectable via `IOC_DRIVER`, installed `unicorn==2.1.4` in a local `.venv`, and ran six tests against both A and B. Outputs were byte-identical (diff clean):

| Test | A output summary | B output | Diff |
|---|---|---|---|
| `version` (IOCTL 0x89FF2004) | status 0, out `04010506` (= 0x06050104, 6.5.1.4), ncopy 4 | identical | identical |
| `leak_cpuid` (0x89FF2448) | status 0, info 0x408, out prefix `00...00000044332211` + 0xCC tail (1016 bytes) | identical | identical |
| `leak_portread` (0x89FF2484) | status 0, info 0x1000, 23-byte prefix + 4073 bytes 0xCC | identical | identical |
| `hpet_overflow` (0x89FF2460) | alloc 8; guard `efbeadde00000000` + 0x41 overflow; 1016/4096 changed | identical | identical |
| `last_echo` (0x89FF242C) | status 0, out `0050341200000000` (0x12345000, 0), ncopy 8 | identical | identical |
| `alloc_fail` (0x89FF2464 forced fail) | status/logs identical | identical | identical |

Logs: `emu_iocbios2_target_<test>.txt` and `emu_IocBiosDriver64_<test>.txt` (12 files). Reproduce:
```bash
cd <this dir>
uv venv .venv && uv pip install --python .venv/bin/python pefile unicorn
for f in iocbios2_target.sys IocBiosDriver64.sys; do
  IOC_DRIVER=$f .venv/bin/python ioc_emu_variant.py version
  IOC_DRIVER=$f .venv/bin/python ioc_emu_variant.py leak_cpuid
  ...
done
```
(These are emulator proofs of code identity, not Windows kernel proofs; the code bytes themselves are already proven identical by section MD5.)

---

## 8. Risks, assumptions, caveats

- `ISRS3ORLATER` is inferred to mean Windows 10 RS3+ from its name and the MSI conditions; the property is set somewhere outside the dumped tables (hidden MSI property / custom action). The install routing described follows the MSI conditions; on Windows 11 `VersionNT64 = 603` is true (10.0 reports as 603) and `ISRS3ORLATER` should be true, so RS3+ path applies. If a package is installed with an unusual property override, the other branch could be taken.
- `iocbios2.sys` observed in `msiextract` reflects MSI component payloads, not necessarily the actual live `System32\drivers\iocbios2.sys` after install; but the INF/InstallDriver flow dictates which copy reaches execution per branch.
- Signature verification with `osslsigncode` reported local issuer/chain failures only because macOS's default CA file lacks the Microsoft/QuoVadis roots; message digests match and the signer chains are intact in the embedded blobs. Do not interpret the "unable to get local issuer certificate" messages as signature failure.
- `xtucomponent.cat` covers 46 XTU files; only the two iocbios2.sys member hashes are relevant here. `iocbios2.cat` covers exactly inf+sys (4 hashes).
- The B payload's timestamp token is 624 bytes smaller than A's; we attribute this to the re-signing timestamp token/TSA response and not to content, proven by identical Authenticode hash and sections. Exact inner TSA certificate set was not fully dissected.

---

## 9. Artifacts in this directory

| File | Content |
|---|---|
| `findings.md` | This report |
| `copy_inventory.tsv` | Every iocbios2.sys copy (package + analysis) with hashes/classes |
| `section_and_byte_diff.txt` | Section MD5 table, header-byte diff, sizes |
| `signature_and_catalog_summary.txt` | Authenticode + catalog comparison summary |
| `signature_verify_full.txt` | Raw osslsigncode output for A, B, both cats, InstallDriver.exe |
| `iocbios2.cat`, `xtucomponent.cat`, `cat_content.der` | Copied catalogs / extracted catalog content |
| `iocbios2_target.sys`, `IocBiosDriver64.sys`, `drivers_iocbios2.sys` | Copied payload variants (A/B) |
| `iocbios2_target.sys.der`, `IocBiosDriver64.sys.der`, `*.sig.der` | Extracted PKCS#7 signatures |
| `analyze_pe.py` | PE metadata/imports/version/section analyzer |
| `ioc_emu_variant.py`, `emu_*.txt` | Driver-parameterized Unicorn emulator + identical test outputs for A/B |
| `InstallDriver.exe`, `InstallDriver.dis` | Copy + llvm-objdump disassembly used for service-name/path analysis |
| `.venv/` | Local venv with pefile + unicorn |

## 10. Reproduction commands

```bash
cd ".../ioc_vuln_poc/weaponization/variant-diff"
.venv/bin/python analyze_pe.py iocbios2_target.sys IocBiosDriver64.sys
shasum -a 256 iocbios2_target.sys IocBiosDriver64.sys
osslsigncode verify -in iocbios2_target.sys | sed -n '1,80p'
osslsigncode verify -in IocBiosDriver64.sys | sed -n '1,80p'
osslsigncode verify -in iocbios2.cat | sed -n '1,80p'
IOC_DRIVER=iocbios2_target.sys .venv/bin/python ioc_emu_variant.py version
IOC_DRIVER=IocBiosDriver64.sys .venv/bin/python ioc_emu_variant.py version
diff <(IOC_DRIVER=iocbios2_target.sys .venv/bin/python ioc_emu_variant.py leak_cpuid) \
     <(IOC_DRIVER=IocBiosDriver64.sys .venv/bin/python ioc_emu_variant.py leak_cpuid) && echo IDENTICAL
```

### Bottom line for the parent
The two 6.5.4.1 copies are the same driver code; the meaningful variant difference is packaging/signing: the analyzed hash `76a30204...` is the **pre-RS3-installed** copy, while the **Win10 RS3+/Win11 default install** is the re-signed 38,064-byte copy `e23fdd74...`. Use PE Authenticode hash `BDEB3662...` for universal detection, and account for the two different service names (`iocbios2` auto-start vs `XTUComponent` demand-start).
