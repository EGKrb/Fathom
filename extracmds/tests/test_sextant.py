"""Test of the Sextant commands of ExtraCmds (sextant.decompile, sextant.refine, sextant.names) in headless.exe,
on programs of Sextant's tests (the sextant submodule), stopped at the system breakpoint (nothing of the program
has run; the main module is mapped, at an address that is not its image base when ASLR moves it):

- x64: zlibtest-x64.exe (zlib linked statically, no symbols): sextant.names applies Sextant's library signatures
  and labels the functions they name (deflateEnd among them, where x64dbg had no name); sextant.decompile and
  sextant.refine give the C of deflateEnd, the second with the structures of its pointers (the z_stream and its
  state);
- x32: dbgtest-i686.exe (no C library): sextant.decompile gives the C of its entry point.

Sextant is found in ..\\sextant\\dist\\pyinstaller\\Sextant (its portable build, extracted from the release's
sextant-<version>-portable.zip, or built by its packaging\\make_setup.ps1); its projects go to db\\sextant\\.

Usage: py extracmds/tests/test_sextant.py --bin bin/x64 --plugin extracmds/build-x64-noqt/ExtraCmds.dp64
       py extracmds/tests/test_sextant.py --bin bin/x32 --plugin extracmds/build-x32/ExtraCmds.dp32
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "sextant" / "tests" / "samples"
DEFLATE_END = 0x3210          # deflateEnd's RVA in zlibtest-x64.exe (Sextant's tests name it there)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--plugin", required=True)
    args = parser.parse_args()
    bindir = Path(args.bin).resolve()
    x64 = args.plugin.endswith(".dp64")
    folder = bindir / "tests" / "sextant"
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    plugin = Path(args.plugin).resolve()
    shutil.copyfile(plugin, folder / plugin.name)
    projects = bindir.parent / "db" / "sextant"
    if projects.exists():
        shutil.rmtree(projects)                     # a fresh project: the signatures are applied by the test
    # and no label left by an earlier run in the debugger's database (headless keeps it in headless\db)
    for database in [*(bindir / "headless" / "db").glob("*.dd*"), *(bindir / "db").glob("*.dd*")]:
        if database.name.startswith(("zlibtest-x64", "dbgtest-i686")):
            database.unlink()

    if x64:
        target = "zlibtest-x64.exe"
        shutil.copyfile(DATA / target, folder / target)
        checks = f'''
sextant.names mod.main()
testassert $result >= 40, "Sextant's signatures name the zlib functions"
testassert deflateEnd == mod.main() + {DEFLATE_END:#x}, "deflateEnd labelled where the signatures found it"
sextant.decompile mod.main() + {DEFLATE_END:#x}
testassert $result == 1, "Sextant's C of deflateEnd"
sextant.refine mod.main() + {DEFLATE_END:#x}
testassert $result == 1, "the structures of deflateEnd's pointers"
'''
        expected = [r"^int deflateEnd\(", r"\[ExtraCmds\] sextant: \d+ functions named in zlibtest-x64, \d+ labels and \d+ prototype comments from Sextant",
                    r"struct auto_deflateEnd_1_28 \{", r"paVar\d+->field_0 == param_1"]
    else:
        target = "dbgtest-i686.exe"
        shutil.copyfile(DATA / target, folder / target)
        checks = '''
sextant.decompile mod.entry(mod.main())
testassert $result == 1, "Sextant's C of the entry point"
'''
        expected = [r"^\w[\w ]*\*? *start\(", r"\[ExtraCmds\] sextant: decompiling"]
    script = f'''settingset Events, TlsCallbacks, 0
settingset Events, EntryBreakpoint, 0
init "tests/sextant/{target}"
testassert $pid != 0, "stopped at the system breakpoint"
{checks}
stop
'''
    (folder / "sextant.txt").write_text(script, encoding="utf-8")
    log_path = folder / "sextant.log"
    command = [str(bindir / "headless.exe"), "-testing", "-plugin", f"tests/sextant/{plugin.name}",
               "-c", 'RedirectLog "tests/sextant/sextant.log"', "-cf", "tests/sextant/sextant.txt"]
    subprocess.run(command, cwd=bindir, timeout=1800, capture_output=True)
    log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
    final = ([line for line in log.splitlines() if "[x64dbg-test] FINAL" in line] or ["no FINAL line"])[-1]
    asserts = script.count("testassert")
    print(final, f"({asserts} assertions in the script)")
    missing = []
    for pattern in expected:
        match = re.search(pattern, log, re.M)
        if match:
            print("  " + log[match.start():log.find("\n", match.start())].strip())
        else:
            missing.append(pattern)
    for pattern in missing:
        print("  missing in the log:", pattern)
    ok = "status=pass" in final and f"asserts={asserts}" in final and not missing
    if not ok:
        print("log:", log_path)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
