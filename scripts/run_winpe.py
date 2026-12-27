#!/usr/bin/env python3
"""Run the canonical iocbios2 exploit suite in WinPE under QEMU.

Environment overrides:
  QEMU            qemu-system-x86_64 binary (default: qemu-system-x86_64)
  TIMEOUT         seconds per attempt before QEMU is killed (default: 900)
  RETRIES         attempts with a fresh disk copy (default: 3)
  IOC_EXE         exploit executable to inject as IOCEXP.EXE
  PORTHELPER_SYS  PortHelper driver to inject as PORTHELP.SYS
  WINPE_ISO       boot ISO (default: third_party/winpe_exp_crlf.iso)
  BASE_RAW        FAT16 base image (default: third_party/iocdata_base.raw)
  WORK_DIR        scratch/result directory (default: .work/winpe-run)
  MACHINE         QEMU machine (default: pc)
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import NoReturn

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from fatutil import Fat16  # noqa: E402


def fail(message: str) -> NoReturn:
    print(f"[run_winpe] ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def env_int(name: str, default: int, minimum: int) -> int:
    raw = os.environ.get(name, str(default))
    try:
        value = int(raw)
    except ValueError:
        fail(f"{name} must be an integer, got {raw!r}")
    if value < minimum:
        fail(f"{name} must be >= {minimum}, got {value}")
    return value


def main() -> int:
    qemu = os.environ.get("QEMU", "qemu-system-x86_64")
    if shutil.which(qemu) is None and not Path(qemu).exists():
        fail(f"QEMU binary not found: {qemu} (install QEMU or set QEMU=...)")
    timeout = env_int("TIMEOUT", 900, 1)
    attempts = env_int("RETRIES", 3, 1)

    iso = Path(os.environ.get("WINPE_ISO", ROOT / "third_party" / "winpe_exp_crlf.iso")).resolve()
    base = Path(os.environ.get("BASE_RAW", ROOT / "third_party" / "iocdata_base.raw")).resolve()
    exe = Path(os.environ.get("IOC_EXE", ROOT / "exploit" / "prebuilt" / "ioc_weaponize.exe")).resolve()
    helper = Path(os.environ.get("PORTHELPER_SYS", ROOT / "exploit" / "prebuilt" / "porthelper_fixed.sys")).resolve()
    work = Path(os.environ.get("WORK_DIR", ROOT / ".work" / "winpe-run")).resolve()
    machine = os.environ.get("MACHINE", "pc")

    for label, path in (("ISO", iso), ("base FAT image", base), ("IOC_EXE", exe), ("PORTHELPER_SYS", helper)):
        if not path.is_file():
            hint = ""
            if label in ("ISO", "base FAT image") and path.parent == ROOT / "third_party":
                hint = " (download the third_party files from MEGA; see third_party/README.md)"
            fail(f"{label} not found: {path}{hint}")

    work.mkdir(parents=True, exist_ok=True)
    run_raw = work / "run.raw"
    log_path = work / "HAVOC.TXT"
    qemu_log = work / "qemu.log"
    debugcon = work / "debugcon.log"

    print(f"[run_winpe] work dir: {work}")
    print(f"[run_winpe] ISO:      {iso}")
    print(f"[run_winpe] exploit:  {exe}")
    print(f"[run_winpe] helper:   {helper}")

    cmd = [
        qemu,
        "-accel", "tcg,thread=multi",
        "-smp", "2",
        "-m", "2048",
        "-cpu", "max",
        "-machine", machine,
        "-drive", f"file={run_raw},format=raw,if=ide,index=0",
        "-cdrom", str(iso),
        "-boot", "d",
        "-display", "none",
        "-monitor", "none",
        "-no-reboot",
        "-net", "none",
        "-debugcon", f"file:{debugcon}",
    ]

    last_text = ""
    for attempt in range(1, attempts + 1):
        label = f"attempt {attempt}/{attempts}"
        for old in (log_path, qemu_log, debugcon):
            if old.exists():
                old.unlink()
        shutil.copyfile(base, run_raw)

        fat = Fat16(run_raw, writable=True)
        try:
            fat.add_file("IOCEXP.EXE", exe.read_bytes())
            fat.add_file("PORTHELP.SYS", helper.read_bytes())
            if fat.find("IOCDATA.TAG") is None:
                fail("IOCDATA.TAG missing from base FAT image")
            names = ", ".join(f"{e[1]}({e[3]})" for e in fat.entries())
            if attempt == 1:
                print(f"[run_winpe] FAT root: {names}")
        finally:
            fat.close()

        print(f"[run_winpe] {label}: booting QEMU (timeout {timeout}s) ...")
        with qemu_log.open("wb") as qlog:
            try:
                proc = subprocess.run(cmd, cwd=work, stdout=qlog, stderr=subprocess.STDOUT, timeout=timeout)
            except subprocess.TimeoutExpired:
                reason = f"QEMU did not finish within {timeout}s"
                print(f"[run_winpe] {label} failed: {reason}", file=sys.stderr)
                if attempt == attempts:
                    tail = qemu_log.read_text("utf-8", "replace")[-2000:]
                    fail(f"{reason} on final attempt; see {qemu_log}\n{tail}")
                continue

        print(f"[run_winpe] {label}: QEMU exit code {proc.returncode}")
        fat = Fat16(run_raw)
        try:
            data = fat.read_file("HAVOC.TXT")
        finally:
            fat.close()
        if data is None:
            reason = "HAVOC.TXT was not written to the FAT disk"
            print(f"[run_winpe] {label} failed: {reason}", file=sys.stderr)
            if attempt == attempts:
                tail = qemu_log.read_text("utf-8", "replace")[-2000:]
                fail(f"{reason} on final attempt; see {qemu_log}\n{tail}")
            continue

        log_path.write_bytes(data)
        last_text = data.decode("utf-8", "replace")

        if "=== RESULT: failures=0 ===" in last_text and proc.returncode == 0:
            print("=" * 72)
            print(last_text, end="" if last_text.endswith("\n") else "\n")
            print("=" * 72)
            print(f"[run_winpe] result log: {log_path}")
            print(f"[run_winpe] PASS on {label}: failures=0")
            return 0

        if proc.returncode != 0:
            reason = f"QEMU returned non-zero exit code {proc.returncode}"
        else:
            result_line = next(
                (line for line in last_text.splitlines() if line.startswith("=== RESULT:")),
                "exploit run did not report failures=0",
            )
            reason = result_line.strip()

        if attempt < attempts:
            print(f"[run_winpe] {label} failed ({reason}); retrying with a fresh disk")
            continue

        print("=" * 72)
        print(last_text, end="" if last_text.endswith("\n") else "\n")
        print("=" * 72)
        print(f"[run_winpe] result log: {log_path}")
        fail(f"{label} failed ({reason})")

    fail("all attempts failed")


if __name__ == "__main__":
    raise SystemExit(main())
