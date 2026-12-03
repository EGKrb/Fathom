"""Test of the vmpeel commands of ExtraCmds (vmpeel.scan, vmpeel.devirt, vmpeel.identify, vmpeel.peel) in
headless.exe, on VMProtect samples of vmpeel's tests (the vmpeel submodule), stopped at the system breakpoint
(nothing of the program has run; the main module is mapped):

- x32: devirtualizeme32 (VMProtect 3.0.9 x86): vmpeel.scan finds its VM entry in the image read from memory,
  vmpeel.devirt devirtualizes it (NoVmp32, through vmpeel's driver), vmpeel.identify names VMProtect in its file,
  vmpeel.peel takes nothing off it (the VM is left to devirt);
- x64: vmp_target64.vmp.exe (VMProtect 3.11 demo, packed): vmpeel.identify names VMProtect, vmpeel.peel unpacks it
  through vmpeel's emulated loader (one layer: the unpacked image).

vmpeel is found in ..\\vmpeel (the submodule, its dist\\ built or copied from a release) and runs with
vmpeel\\.venv's Python (else the PATH's; vmpeel.setup installs its packages).

Usage: py extracmds/tests/test_vmpeel.py --bin bin/x64 --plugin extracmds/build-x64-noqt/ExtraCmds.dp64
       py extracmds/tests/test_vmpeel.py --bin bin/x32 --plugin extracmds/build-x32/ExtraCmds.dp32
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "vmpeel" / "tests" / "data"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--plugin", required=True)
    args = parser.parse_args()
    bindir = Path(args.bin).resolve()
    x64 = args.plugin.endswith(".dp64")
    folder = bindir / "tests" / "vmpeel"
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    plugin = Path(args.plugin).resolve()
    shutil.copyfile(plugin, folder / plugin.name)

    if x64:
        target = "vmp_target64.exe"
        shutil.copyfile(DATA / "vmp311" / "vmp_target64.vmp.exe", folder / target)
        checks = '''
vmpeel.identify mod.main()
testassert $result >= 1, "VMProtect identified"
vmpeel.peel mod.main()
testassert $result == 1, "unpacked by the emulated loader: one layer"
'''
    else:
        target = "devirtualizeme32.exe"
        shutil.copyfile(DATA / "mogvmp" / "devirtualizeme32_vmp_3.0.9_v1.exe", folder / target)
        checks = '''
vmpeel.scan mod.main()
testassert $result == 1, "one VM entry in the image read from memory"
vmpeel.devirt mod.main()
testassert $result == 1, "the VM devirtualized"
vmpeel.identify mod.main()
testassert $result >= 1, "VMProtect identified"
vmpeel.peel mod.main()
testassert $result == 0, "nothing to take off: the VM is left to devirt"
'''
    script = f'''settingset Events, TlsCallbacks, 0
settingset Events, EntryBreakpoint, 0
init "tests/vmpeel/{target}"
testassert $pid != 0, "stopped at the system breakpoint"
{checks}
stop
'''
    (folder / "vmpeel.txt").write_text(script, encoding="utf-8")
    log_path = folder / "vmpeel.log"
    command = [str(bindir / "headless.exe"), "-testing", "-plugin", f"tests/vmpeel/{plugin.name}",
               "-c", 'RedirectLog "tests/vmpeel/vmpeel.log"', "-cf", "tests/vmpeel/vmpeel.txt"]
    subprocess.run(command, cwd=bindir, timeout=1800, capture_output=True)
    log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
    final = ([line for line in log.splitlines() if "[x64dbg-test] FINAL" in line] or ["no FINAL line"])[-1]
    asserts = script.count("testassert")
    print(final, f"({asserts} assertions in the script)")
    for pattern in (r".*VMProtect 3\.\d-3\.\d+.*", r"\[ExtraCmds\] vmpeel: \d+ of \d+ VMs devirtualized.*",
                    r"^protector\s+VMProtect.*", r"\[ExtraCmds\] vmpeel: \d+ layer\(s\) taken off.*"):
        for match in re.finditer(pattern, log, re.M):
            print("  " + match.group(0).strip())
            break
    ok = "status=pass" in final and f"asserts={asserts}" in final
    if not ok:
        print("log:", log_path)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
