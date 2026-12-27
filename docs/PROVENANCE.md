# Provenance and Normalization

This repository was curated from the `ioc_vuln_poc/` research package
(including its `weaponization/` hierarchy). This document records what came from
where, which files are canonical, what was excluded, and how older material was
normalized.

---

## 1. Source Hierarchy

```text
ioc_vuln_poc/                               (source package)
├── README.md                               original top-level README (outdated claims)
├── docs/iocbios2_exploitation_report.md    original technical report
├── target/                                 driver, decompilation, IDA DB
├── reference/ntoskrnl_10.0.19041.1_x64.exe reference kernel
├── src/                                    original PoC, PhysHelper, loader, emulator, startnet
├── bin/                                    original compiled PoC/loader/signed PhysHelper
├── certs/                                  test-signing cert/key
├── boot/                                   original WinPE ISO/WIM/BCD/base FAT image
├── evidence/                               original logs/screenshots
└── weaponization/                          research hierarchy
    ├── BRIEF.md                            research brief
    ├── COMPILED_REPORT.md                  consolidated weaponization report
    ├── <26 agent directories>/findings.md  specialist reports
    ├── weaponized_exploit/                 final live suite, build, run1..run21, playbook
    └── dynamic-qemu-runner/                generic WinPE harness and winpe_exp_crlf.iso
```

The new repository is a **curated** subset plus new synthesis documentation. It
does not attempt to preserve every scratch file, raw disk clone, WIM, or
intermediate build from the 12 GB source tree.

### Third-party distribution folder

The third-party and runtime files (`iocbios2.sys`, `iocbios2.c`,
`iocbios2.sys.i64`, `ntoskrnl_10.0.19041.1_x64.exe`, `winpe_exp_crlf.iso`, and
`iocdata_base.raw`) are kept in `third_party/`. That folder is ignored by Git
except for its `.gitignore`, `README.md`, and `SHA256SUMS`, so the repository
itself contains no third-party binaries or large blobs. The files remain on
disk for local runs and are distributed from
[MEGA](https://mega.nz/folder/O9cjAT4T#PTW_jV0JRKsA9ISEy4RB_Q) with a
[transfer.it mirror](https://transfer.it/t/b7lafhExWShT); those links are also
in `third_party/README.md`.

This arrangement is deliberate: it keeps the Git history small and lets the
copyrighted Intel and Microsoft binaries be distributed from MEGA rather than
hosted in the repository.

---

## 2. Mapping From Source to This Repository

### 2.1 Code and prebuilt binaries

| Repository path | Source path | SHA-256 |
|---|---|---|
| `exploit/windows/ioc_weaponize.c` | `weaponization/weaponized_exploit/ioc_weaponize.c` | source |
| `exploit/prebuilt/ioc_weaponize.exe` | `weaponization/weaponized_exploit/ioc_weaponize.exe` | `8452106519531b1271e35aafc8f5cdb5c05b7cf37d1b3d82f2195aaa10824f3f` |
| `exploit/windows/porthelper.c` | `weaponization/weaponized_exploit/porthelper_fixed.c` | source (renamed) |
| `exploit/prebuilt/porthelper_fixed.sys` | `weaponization/weaponized_exploit/porthelper_fixed.sys` | `bf441eeec933a12e8ef8fb29d4b96a42db291f7fa5aa1b9b258769b1789e7084` |
| `exploit/windows/physhelper.c` | `src/physhelper.c` | source |
| `exploit/prebuilt/physhelper_signed.sys` | `bin/physhelper_signed.sys` | `98f7ae638e652abeccdb8b8a4042c800f44531a937456adc056b8c9e5856e9f0` |
| `exploit/windows/loaddrv.c` | `src/loaddrv.c` | source |
| `exploit/prebuilt/loaddrv.exe` | `bin/loaddrv.exe` | `aed7dfe958069fa3704c7617a3de07ea208110b99ecb8ad1e657eeab10d9c688` |
| `exploit/windows/ioc_poc.c` | `src/ioc_poc.c` | source |
| `exploit/prebuilt/ioc_poc.exe` | `bin/ioc_poc.exe` | `32d4633b60b377ac9f79477eb5f049be51300cafcac9f2845eca3f3dedb98141` |
| `exploit/windows/startnet.cmd` | `weaponization/dynamic-qemu-runner/src/startnet_exp.cmd` | text |
| `exploit/emulator/ioc_emu.py` | `src/ioc_emu.py` with one path change | Python |
| `scripts/fatutil.py` | `weaponization/dynamic-qemu-runner/fatutil.py` | Python |

`exploit/emulator/ioc_emu.py` is the only code file with a functional edit: the
hard-coded `DRIVER` path was replaced by

```python
DRIVER = os.environ.get("IOC_DRIVER",
    str(Path(__file__).resolve().parents[2] / "third_party" / "iocbios2.sys"))
```

`exploit/windows/porthelper.c` is the fixed PortHelper from
`weaponization/weaponized_exploit/porthelper_fixed.c` (renamed; content
unchanged).

### 2.2 Target and reference

| Repository path | Source path | SHA-256 |
|---|---|---|
| `third_party/iocbios2.sys` | `ioc_vuln_poc/target/iocbios2.sys` (also cwd `iocbios2.sys`) | `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666` |
| `third_party/iocbios2.c` | `ioc_vuln_poc/target/iocbios2.c` | `3fbddda5fdbcd9b119a25f2800f87a9d6b3da1c7c4686572f52d4554bb6539a7` |
| `third_party/iocbios2.sys.i64` | `ioc_vuln_poc/target/iocbios2.sys.i64` | `cf2b52284f0a2f820ac6dfc6e71b69314a32d5e399263584c6029b62f726f060` |
| `third_party/ntoskrnl_10.0.19041.1_x64.exe` | `ioc_vuln_poc/reference/ntoskrnl_10.0.19041.1_x64.exe` | `25b2a0d539085e598692fdb9deb52fd2e5877ebd702d638098c1194b087194aa` |

The reference kernel file name intentionally retains `.exe` from the source
package even though it is the kernel image.

### 2.3 Artifacts

| Repository path | Source path | SHA-256 |
|---|---|---|
| `third_party/winpe_exp_crlf.iso` | `weaponization/dynamic-qemu-runner/build/winpe_exp_crlf.iso` | `e73dc02f6602fc5b7308993deb14d795ae0cc33b8f84e86a4571fe4b3dbd02b4` |
| `third_party/iocdata_base.raw` | `ioc_vuln_poc/boot/iocdata_base.raw` | `3159a21c78830d194b04f60544684e4a5090c37e93e3f5ca9e22cb095205436a` |
| `artifacts/testcert.cer` | `ioc_vuln_poc/certs/testcert.cer` | `a2b4405964ffc4edf7a84307acf817bf5a504a3e6f471bf969c5805f874e0eae` |
| `artifacts/testcert.pem` | `ioc_vuln_poc/certs/testcert.pem` | `5881756818d225523f420093b5308e4d72b5c66cd1e22aa8aedc883727dad590` |
| `artifacts/testkey.pem` | `ioc_vuln_poc/certs/testkey.pem` | `6a6f81405059124c47e4e2f02c2ff5b619111d4b24d7b64c47ed0e888405bf02` |

The test certificate/key are development test-signing material for the lab
helper drivers, not production secrets.

### 2.4 Research archive

All 26 specialist `findings.md` files from `weaponization/*/` were copied
verbatim and renumbered under `research/agents/NN-slug/findings.md`. Mapping:

| New slug | Original directory |
|---|---|
| `01-unprivileged-gate` | `unprivileged-gate` |
| `02-ioctl-cartographer` | `ioctl-cartographer` |
| `03-static-bug-audit` | `static-bug-audit` |
| `04-emulator-fuzzer` | `emulator-fuzzer` |
| `05-exception-filter-bugs` | `exception-filter-bugs` |
| `06-pool-leaks-2018` | `pool-leaks-2018` |
| `07-pool-overflow-2460` | `pool-overflow-2460` |
| `08-race-unknown1b8` | `race-unknown1b8` |
| `09-msr-weaponize` | `msr-weaponize` |
| `10-hardware-effects` | `hardware-effects` |
| `11-microarch-sidechannel` | `microarch-sidechannel` |
| `12-ioport-weaponize` | `ioport-weaponize` |
| `13-pci-dma` | `pci-dma` |
| `14-physical-read-primitive` | `physical-read-primitive` |
| `15-phys-write-weaponize` | `phys-write-weaponize` |
| `16-hpet-oc-mailbox` | `hpet-oc-mailbox` |
| `17-firmware-smm` | `firmware-smm` |
| `18-kernel-targets` | `kernel-targets` |
| `19-mitigations-bypass` | `mitigations-bypass` |
| `20-dynamic-qemu-runner` | `dynamic-qemu-runner` |
| `21-architecture-chains` | `architecture-chains` |
| `22-wow64-x86` | `wow64-x86` |
| `23-variant-diff` | `variant-diff` |
| `24-driver-extension-surface` | `driver-extension-surface` |
| `25-byovd-persistence` | `byovd-persistence` |
| `26-verifier` | `verifier` |

Additional research files:

| Repository path | Source path |
|---|---|
| `research/COMPILED_REPORT.md` | `weaponization/COMPILED_REPORT.md` (verbatim; paths refer to original layout) |
| `research/WEAPONIZATION_PLAYBOOK.md` | `weaponization/weaponized_exploit/WEAPONIZATION_PLAYBOOK.md` (verbatim) |
| `research/agents/27-final-weaponized/README.md` | `weaponization/weaponized_exploit/README.md` (verbatim) |
| `research/archive/original-exploitation-report.md` | `ioc_vuln_poc/docs/iocbios2_exploitation_report.md` (verbatim) |

The reports are historical artifacts: their original relative links and some
host-specific command paths are preserved. The normalized current paths and
corrected claims are in `docs/`. Lists of original top-level README/old paths
are superseded by this repository.

### 2.5 Evidence

Curated proof logs were copied from the source tree to `evidence/` without
altering their bytes. Source mapping:

| Repository evidence | Source |
|---|---|
| `live-winpe/final-weaponized/HAVOC.TXT` | `weaponization/weaponized_exploit/run21/HAVOC.TXT` |
| `live-winpe/final-weaponized/debugcon.log` | `weaponization/weaponized_exploit/run21/debugcon.log` |
| `live-winpe/final-weaponized/qemu.log` | `weaponization/weaponized_exploit/run21/qemu.log` |
| `live-winpe/baseline-havoc/HAVOC.TXT` | `weaponization/dynamic-qemu-runner/baseline/HAVOC.TXT` |
| `live-winpe/gate/gate_result.txt` | `weaponization/unprivileged-gate/gate_result.txt` |
| `live-winpe/physical-plane/q35_havoc.txt` | `weaponization/pci-dma/winpe_q35_havoc.txt` |
| `live-winpe/physical-plane/q35_len_havoc.txt` | `weaponization/pci-dma/winpe_q35_len_havoc.txt` |
| `live-winpe/physical-plane/i440fx_prtest4.txt` | `weaponization/physical-read-primitive/qemu_i440fx_prtest4.txt` |
| `live-winpe/firmware-smm/qemu_havoc.txt` | `weaponization/firmware-smm/qemu_havoc.txt` |
| `live-winpe/pool-2460/PROBE.TXT`, `PROBE2.TXT` | `weaponization/pool-overflow-2460/` |
| `live-winpe/trace/HAVOC.txt`, `trace_summary.txt` | `weaponization/dynamic-qemu-runner/runs/trace/` |
| `emulator/architecture_newproofs.txt` | `weaponization/architecture-chains/emulator_newproofs.txt` |
| `emulator/audit_tests_output.txt` | `weaponization/static-bug-audit/audit_tests_output.txt` |
| `emulator/exception_filter_proof.txt` | `weaponization/exception-filter-bugs/emulator_exception_proof.txt` |
| `emulator/pool_leaks.txt` | `weaponization/pool-leaks-2018/emulator_pool_leaks.txt` |
| `emulator/pool_2460_proof.txt` | `weaponization/pool-overflow-2460/emulator_2460_proof.txt` |
| `emulator/port_proof.txt` | `weaponization/ioport-weaponize/emulator_port_proof.txt` |
| `emulator/baseline_emulator_proof.txt` | `ioc_vuln_poc/evidence/logs/emulator_proof.txt` |
| `legacy/iocresult_havoc.txt`, `iocresult_safe.txt`, `iocresult_overflow.txt` | `ioc_vuln_poc/evidence/logs/` |
| `legacy/debugport_rw.log`, `debugport_havoc_markers.log` | `ioc_vuln_poc/evidence/logs/` |
| `legacy/bsod_page_fault_in_nonpaged_area.png`, `.txt` | `ioc_vuln_poc/evidence/screenshots/` |
| `verification/emu_verify.out`, `verification_matrix.md` | `weaponization/verifier/` |
| `live-winpe/replay/HAVOC.TXT`, `debugcon.log`, `qemu.log` | **Generated during curation** by `./scripts/run_winpe.sh` on 2026-12-27 against the bundled ISO/prebuilt binaries (not copied from the source package) |

Canonical log hashes:

```text
13b428b709444715b7fb5ab6fea0bb2b28fea8d7b2bf0897c3e07345b6c2df54  evidence/live-winpe/final-weaponized/HAVOC.TXT
88c136e21822168507f271240202a0c6b7fe1402bbdf4fef879020d9d46b8249  evidence/live-winpe/baseline-havoc/HAVOC.TXT
097e11336843ed07b6426350177ad065d37e1f656a070e2acad9f9ed1f95982d  evidence/live-winpe/firmware-smm/qemu_havoc.txt
5dbdab7501c6fc814dc25b6c540a242289c0f01238aa3e25238f17db6ef2487d  evidence/live-winpe/gate/gate_result.txt
79db0d4d87a8d3fb5edbe914ae82ca684cf4467c44c449e97e6249ddc9aa78aa  evidence/live-winpe/pool-2460/PROBE2.TXT
```

`evidence/live-winpe/final-weaponized/HAVOC.TXT` is byte-identical to
`weaponization/weaponized_exploit/HAVOC_RESULT.txt` in the source package.

---

## 3. New Documentation Written for This Repository

The following files are new synthesis/normalization, not copied verbatim:

```text
README.md
LICENSE
.gitignore
.gitattributes
.github/workflows/verify.yml
docs/README.md
docs/ARCHITECTURE.md
docs/EXPLOIT_CHAIN.md
docs/IOCTL_REFERENCE.md
docs/VULNERABILITIES.md
docs/RESEARCH_SYNTHESIS.md
docs/REPRODUCTION.md
docs/VERIFICATION.md
docs/PROVENANCE.md
exploit/README.md
exploit/emulator/requirements.txt
research/README.md
research/archive/README.md
artifacts/README.md
target/README.md
third_party/README.md
third_party/.gitignore
third_party/SHA256SUMS
evidence/README.md
scripts/build.sh
scripts/test_emulator.sh
scripts/run_winpe.sh
scripts/run_winpe.py
scripts/verify_evidence.sh
```

All facts in these files were checked against the source reports, logs, or
binary hashes. Where the original material disagreed with later research, the
corrected claim is presented and the older claim is listed under "Corrections"
in [VULNERABILITIES.md](VULNERABILITIES.md#corrections-to-older-material).

---

## 4. Deliberately Not Tracked in Git

The source package is about 12 GB. This repository omits:

- Intermediate WinPE WIM/ISO builds for every individual research agent.
- Per-agent `.venv/`, `__pycache__/`, `.DS_Store`, raw scratch `.raw` disk
  clones, PPM screenshots, full PDB copies, and multi-megabyte trace event logs.
- Per-agent scratch scripts and probes beyond the main suite and emulator. The
  reports remain, and their own artifact names/commands are preserved; selected
  logs are in `evidence/`.
- The original `winpe_x64_havoc.iso` (301 MB) and WIM. The generic
  `winpe_exp_crlf.iso` (304 MB) is in the `third_party/` MEGA bundle because it
  drives the canonical `IOCEXP.EXE` run. The baseline `ioc_poc.exe havoc` chain
  can still be run by booting `winpe_exp_crlf.iso` **without** `IOCEXP.EXE` on
  the FAT disk, in which case `startnet.cmd` falls back to
  `X:\ioc\ioc_poc.exe havoc` (log:
  `evidence/live-winpe/baseline-havoc/HAVOC.TXT`).
- The modified BCD file (`d15215e530228d34c72e3613992a72a1df1f98b71e6d5e72633d787d2bf03536`),
  original WIM (`111e80ca38efdbaf226447dcf141465d5a06bbbf2c5eee7f27a41aacd37f76f2`),
  and original ISO (`e795fad7bed74e3ee91bf33cb5b77c84eacc4eef2229817c36dc1ad396cd0b4b`).
  The `third_party/` ISO already has test-signing BCD settings and the generic
  startup script.

---

## 5. Normalization Rules

- **Version naming:** use PE string version `6.5.4.1` as the target name, and
  explicitly note runtime `0x06050104` = `6.5.1.4`.
- **Target file:** `third_party/iocbios2.sys` is the analyzed 38,688-byte
  variant (SHA-256 `76a30204...`). The 38,064-byte variant is documented but
  not bundled as a second binary.
- **IOCTL names:** use the vendor enum names from XTU when known, but always
  include the raw hex code. Function numbers are `(code >> 2) & 0xFFF`.
- **Hex notation:** addresses and masks are written with `0x` and fixed width
  where useful. Log lines are quoted verbatim, including any missing `0x`.
- **Proof language:** reserve "live" for real-kernel WinPE/QEMU observations;
  use "emulated", "static", "reasoned", "peer" as defined in
  [VERIFICATION.md](VERIFICATION.md).
- **Line endings:** text files normalized to LF; `*.cmd` kept CRLF for cmd.exe.
  Binary/log files are untracked by text conversion (see `.gitattributes`).
- **Relative paths:** all new docs use repository-relative links. Preserved
  research reports may retain original host/relative paths.
- **Large binaries:** ISO and raw FAT image are kept as plain tracked binaries so
  the repository runs without external downloads; Git LFS is not required.

---

## 6. Licenses and Ownership

- New documentation, scripts, and original exploit source in this repository:
  MIT License ([LICENSE](../LICENSE)).
- `third_party/iocbios2.sys`, `third_party/iocbios2.c`,
  `third_party/iocbios2.sys.i64`, and the XTU-derived binaries remain
  Intel/Acer/XTU property as applicable.
- `third_party/ntoskrnl_10.0.19041.1_x64.exe` is a Microsoft Windows kernel
  image.
- `third_party/winpe_exp_crlf.iso` and `third_party/iocdata_base.raw` contain
  Microsoft WinPE material; `winpe_exp_crlf.iso` includes the edited
  `startnet.cmd` and `/ioc/` payloads from the research.
- Test certificate and private key in `artifacts/` are lab test-signing
  material created for this research and are not secret.
- Preserved research reports are the work of the original research agents and
  are included for technical provenance.
