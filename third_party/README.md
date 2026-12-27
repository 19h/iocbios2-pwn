# Third-party files

The repo proper has no third-party binaries in it. The Intel driver, the
Windows kernel, the WinPE ISO, the FAT image, and the decompilation/IDA files
live here as a separate download so the Git repository stays small and clear of
other people's copyrighted binaries.

This folder is ignored by Git except for three tracked files: `.gitignore`,
`SHA256SUMS`, and this README. The files below stay on disk for local runs and
are also hosted outside the repository.

## Download

- **MEGA folder:** https://mega.nz/folder/O9cjAT4T#PTW_jV0JRKsA9ISEy4RB_Q
- **Mirror (transfer.it):** https://transfer.it/t/b7lafhExWShT

Both links point to the same six-file bundle. Download the files into this
directory without renaming them.

## Files

| File | Size | What it is |
|---|---:|---|
| `iocbios2.sys` | 38,688 B | Intel IOC BIOS driver 6.5.4.1, the target |
| `iocbios2.c` | 277 KB | annotated decompilation of the driver |
| `iocbios2.sys.i64` | 166 KB | IDA database for the driver |
| `ntoskrnl_10.0.19041.1_x64.exe` | 9.7 MB | Microsoft Windows 10 19041.1 reference kernel |
| `winpe_exp_crlf.iso` | 304 MB | bootable WinPE 19041.1 ISO with test-signing BCD and the `/ioc/` harness |
| `iocdata_base.raw` | 32 MB | FAT16 base image with `IOCDATA.TAG` used by the QEMU runner |

Hashes are in [`SHA256SUMS`](SHA256SUMS). Check them from this directory with:

```sh
shasum -a 256 -c SHA256SUMS
```

`iocdata_base.raw` is a generated FAT image rather than third-party code, but it
is included in the same bundle because the WinPE runner needs it next to the
ISO.

## What needs the files

- `./scripts/run_winpe.sh` needs `winpe_exp_crlf.iso` and `iocdata_base.raw`.
- `./scripts/test_emulator.sh` needs `iocbios2.sys`.
- `./scripts/verify_evidence.sh` checks these hashes when the files are present
  and prints a note when they are missing.
- Building the exploit and helpers does not need this folder.
