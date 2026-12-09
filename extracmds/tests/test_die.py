"""Test of the DiE-Helper commands of ExtraCmds (die.scan, die.packing) in headless.exe, on programs packed by
DiE-Helper's toy packer (die-helper/_samples/make_toypacker.py: its hello world built with MSVC /MT, .text
encrypted with a one-byte XOR, a stub in a new .toy section that decrypts it and jumps to the original entry point):

- stopped at the system breakpoint (nothing of the program has run): die.scan names the compiler, die.packing finds
  it packed and the original entry point among its OEP candidates (commented in the debuggee);
- run to that entry point (the stub has decrypted .text): die.scan and die.packing work on the module image read
  from memory too, and find the same original entry point there (a one-byte XOR leaves the entropy as it was, and
  the stub, its section and the writable .text are still in the image: it still looks packed, as it is).

data/die/toypacker32.exe (x86) and toypacker64.exe (x64) are those samples, built once (the OEP below is theirs).
DiE-Helper is found in ..\\die-helper\\release\\die_win64_qt6 (the submodule's build) or die\\ in a release.

Usage: py extracmds/tests/test_die.py --bin bin/x64 --plugin extracmds/build-x64-noqt/ExtraCmds.dp64
       py extracmds/tests/test_die.py --bin bin/x32 --plugin extracmds/build-x32/ExtraCmds.dp32
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data" / "die"
OEP = {"toypacker32.exe": 0x129E, "toypacker64.exe": 0x12D4}      # RVA of the original entry point


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--plugin", required=True)
    args = parser.parse_args()
    bindir = Path(args.bin).resolve()
    x64 = args.plugin.endswith(".dp64")
    folder = bindir / "tests" / "die"
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    plugin = Path(args.plugin).resolve()
    shutil.copyfile(plugin, folder / plugin.name)
    for database in [*(bindir / "headless" / "db").glob("toypacker*"), *(bindir / "db").glob("toypacker*")]:
        database.unlink()                       # no comment left by an earlier run
    target = "toypacker64.exe" if x64 else "toypacker32.exe"
    shutil.copyfile(DATA / target, folder / target)
    oep = OEP[target]

    script = f'''settingset Events, TlsCallbacks, 0
settingset Events, EntryBreakpoint, 0
init "tests/die/{target}"
testassert $pid != 0, "stopped at the system breakpoint"
die.scan mod.main()
testassert $result >= 1, "DiE's detections"
die.packing mod.main()
testassert $result >= .30, "packed (the file): at least 30 out of 100"
bp mod.main() + {oep:#x}
run
testassert cip == mod.main() + {oep:#x}, "at the original entry point, .text decrypted"
die.scan mod.main(), memory
testassert $result >= 1, "DiE's detections on the image read from memory"
die.packing mod.main(), memory
testassert $result >= 1, "the packing analysis of the image read from memory"
stop
'''
    (folder / "die.txt").write_text(script, encoding="utf-8")
    log_path = folder / "die.log"
    command = [str(bindir / "headless.exe"), "-testing", "-plugin", f"tests/die/{plugin.name}",
               "-c", 'RedirectLog "tests/die/die.log"', "-cf", "tests/die/die.txt"]
    subprocess.run(command, cwd=bindir, timeout=1800, capture_output=True)
    log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
    final = ([line for line in log.splitlines() if "[x64dbg-test] FINAL" in line] or ["no FINAL line"])[-1]
    asserts = script.count("testassert")
    print(final, f"({asserts} assertions in the script)")
    # the module is not moved (the toy packer clears DYNAMICBASE): the OEP candidate is at image base + RVA
    base = 0x140000000 if x64 else 0x400000
    expected = [r"Compiler: Microsoft Visual C/C\+\+", r"^verdict: .+\(packing \d+/100",
                rf"OEP candidate 0x{base + oep:X} \(0x{base + oep:x} in the file\)",
                r"\[ExtraCmds\] die: \w+: packing \d+/100, \d+ OEP candidate",
                r"\[ExtraCmds\] die: packing analysis of \w+ \(image read from memory"]
    missing = []
    for pattern in expected:
        matches = list(re.finditer(pattern, log, re.M | re.I))
        for match in matches[:2]:
            print("  " + log[log.rfind("\n", 0, match.start()) + 1:log.find("\n", match.start())].strip())
        if not matches:
            missing.append(pattern)
    for pattern in missing:
        print("  missing in the log:", pattern)
    ok = "status=pass" in final and f"asserts={asserts}" in final and not missing
    if not ok:
        print("log:", log_path)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
