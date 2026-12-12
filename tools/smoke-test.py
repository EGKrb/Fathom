"""Smoke test of a Fathom release: does every command family answer, in the files that are shipped?

The component tests (triton/tests, decompiler/tests, extracmds/tests/...) check each feature in depth, on the
development builds. This checks the release itself - the portable zip, with or without its optional archives
(_sextant, _die, _revng) - the way a user gets it: one headless.exe session per command family and architecture,
on DiE-Helper's toy-packed hello world (extracmds/tests/data/die), run to its original entry point.

Each session runs headless.exe -testing with a fresh -userdir (no database or settings of an earlier session,
nothing written into the release), loads only the plugins of its family and ends with the FINAL line of the test
mode. A family whose component is not in the release (an optional archive not extracted, the Python packages of
emu.* / vmpeel.* / miasm.* not installed) is SKIPPED, unless --require names it.

Usage:
  py tools/smoke-test.py --release release/release                  # a release folder (Fathom.exe, x64, x32)
  py tools/smoke-test.py --zip Fathom_1.14.0.zip Fathom_1.14.0_sextant.zip Fathom_1.14.0_die.zip
  py tools/smoke-test.py --release DIR --arch x64 --only decompiler trace --verbose
  py tools/smoke-test.py --release DIR --python      # also emu.*, vmpeel.*, miasm.* (their packages installed)

Exit code: 0 when no family failed, 1 otherwise.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SAMPLES = REPO / "extracmds" / "tests" / "data" / "die"
# DiE-Helper's toy packer: .text XOR-encrypted, a stub decrypts it and jumps to the original entry point (RVA).
# A hardware breakpoint stops there: a software one would be written into .text before it is decrypted.
SAMPLE = {"x64": ("toypacker64.exe", 0x12D4), "x32": ("toypacker32.exe", 0x129E)}
# the plugin's answer when a tool's Python packages are missing (installed by vmpeel.setup, analysis.setup, emu.setup)
PACKAGES_RE = re.compile(r"\((are its|is the) Python packages? installed\?[^)]*\)|No module named '[^']+'")
# wineye's fixtures (hvkdfusion/tests/data): no CRT, not packed, with their PDB (entry -> outer -> inner), for the
# tools that analyse the whole module from the file and need ordinary code (rev.ng)
FIXTURE = {"x64": ("fixture.exe", "mod.main() + 0x1070"), "x32": ("fixture32.exe", "mod.main() + 0x1050")}  # outer()
FIXTURES = REPO / "hvkdfusion" / "tests" / "data"
FINAL_RE = re.compile(r"^\[x64dbg-test\] FINAL status=(pass|fail) asserts=(\d+)(?: reason=(\S+))?")
EXTRA_LOG_RE = re.compile(r"^\[(ExtraCmds|Decompiler|Triton|PLUGIN[^\]]*)\]|testassert|Failed to load plugin|"
                          r"Skipping GUI plugin|Unknown command|Invalid|error", re.IGNORECASE)


@dataclass
class Family:
    name: str
    plugins: list[str]                       # plugins/<name>.dp64|.dp32 loaded for the session
    body: list[str]                          # script lines after the prelude ({trace}: the trace file of the session)
    needs: list[str] = field(default_factory=list)   # folders of the release the commands use
    python: bool = False                     # needs Python packages (run with --python)
    arches: tuple[str, ...] = ("x64", "x32")
    driver: str | None = None                # a Python driver instead of a script (pybridge)
    sample: str = "toypacker"                # the debuggee: toypacker (to its OEP) or fixture (at its entry)


FAMILIES = [
    Family("core", [], [
        'testassert mod.base(cip) == mod.main(), "in the main module"',
        'testassert ReadByte(cip) != 0xCC, "no int3 at the entry point: .text decrypted"',
    ]),
    Family("decompiler", ["Decompiler"], [
        "decompile cip",
        'testassert $result > 10, "Ghidra\'s decompiler: the entry point in C"',
    ]),
    Family("triton", ["Triton"], [
        "sym.start",
        "sym.step 20",
        'testassert $result > 0, "Triton emulated instructions"',
        "sym.stop",
    ]),
    Family("trace", ["ExtraCmds"], [
        'StartTraceRecording "{trace}"',
        "TraceIntoConditional 0, .200",
        "StopTraceRecording",
        'TraceExport "{trace}", "{dir}\\trace.json", json',
        'testassert $result >= .200, "TraceExport json"',
        'TraceExport "{trace}", "{dir}\\trace.ftt", ftt',
        'testassert $result >= .200, "TraceExport ftt"',
        'tt.open "{dir}\\trace.ftt"',
        'testassert $result >= .200, "tt.open: the instructions of the trace"',
        "tt.seek 0x10",
        'testassert $result == 0x10, "tt.seek"',
        "tt.close",
    ]),
    Family("novmp", ["ExtraCmds"], [
        "novmp cip",
        'testassert $result == 0, "NoVmp ran: no VMProtect entry in a hello world"',
    ], needs=["novmp"]),
    Family("remill", ["ExtraCmds"], [
        "remill.lift cip",
        'testassert $result > 0, "remill lifted the entry point to LLVM IR"',
    ], needs=["remill"]),
    Family("revng", ["ExtraCmds"], [
        "revng.decompile {outer}",
        'testassert $result > 0, "rev.ng decompiled outer()"',
    ], needs=["revng"], sample="fixture"),
    Family("sextant", ["ExtraCmds"], [
        "sextant.decompile cip",
        'testassert $result == 1, "Sextant\'s C of the entry point"',
    ], needs=["sextant"]),
    Family("die", ["ExtraCmds"], [
        "die.scan mod.main()",
        'testassert $result >= 1, "Detect It Easy\'s detections"',
        "die.packing mod.main()",
        'testassert $result >= .30, "the toy packer found (packing >= 30/100)"',
    ], needs=["die"]),
    Family("hvkd", ["ExtraCmds"], [
        "hvkd.check",
        'testassert $result >= 0, "HvKdFusion\'s readiness report"',
    ], needs=["hvkdfusion"]),
    Family("emu", ["ExtraCmds"], [
        "emu.call kernel32.GetCurrentProcessId",
        'testassert $result == $pid, "dumpulator: GetCurrentProcessId emulated"',
    ], needs=["emulator"], python=True),
    Family("vmpeel", ["ExtraCmds"], [
        "vmpeel.identify mod.main()",
        'testassert $result >= 0, "vmpeel identified the module"',
    ], needs=["vmpeel"], python=True),
    Family("miasm", ["ExtraCmds"], [
        "miasm.ir cip",
        'testassert $result > 0, "miasm lifted the entry point"',
    ], needs=["analysis"], python=True),
    Family("pybridge", ["pybridge"], [], needs=["pybridge"], driver="pybridge"),
]

PYBRIDGE_DRIVER = r'''
import sys
sys.path.insert(0, sys.argv[1])
from x64dbg_bridge import Debugger
release, arch, sample, oep, port, log = sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5], 0), int(sys.argv[6]), sys.argv[7]
with Debugger.launch(release, arch=arch, port=port, log_file=log) as dbg:
    dbg.init(sample)
    main = dbg.eval("mod.main()")
    assert main != 0, "mod.main()"
    regs = dbg.regs()
    assert any(k in regs for k in ("rip", "eip", "cip")), f"registers: {sorted(regs)[:5]}"
    assert dbg.read(main, 2) == b"MZ", "the PE header read through pybridge"
print("pybridge OK")
'''


def imports_qt_gui(plugin: Path) -> bool:
    data = plugin.read_bytes() if plugin.is_file() else b""
    return any(name in data for name in (b"Qt5Gui.dll", b"Qt5Widgets.dll", b"Qt6Gui.dll", b"Qt6Widgets.dll"))


def find_release(root: Path) -> Path | None:
    for candidate in [root, *root.rglob("release")]:
        if (candidate / "x64" / "headless.exe").is_file() and (candidate / "x32" / "headless.exe").is_file():
            return candidate
    return None


def extract(zips: list[Path], work: Path) -> Path:
    for archive in zips:
        print(f"extracting {archive.name}")
        with zipfile.ZipFile(archive) as z:
            z.extractall(work)
    release = find_release(work)
    if release is None:
        sys.exit(f"no release folder (x64\\headless.exe and x32\\headless.exe) in {', '.join(z.name for z in zips)}")
    return release


def script_for(family: Family, arch: str, sample: Path, oep: int, folder: Path) -> str:
    lines = [
        "settingset Events, TlsCallbacks, 0",
        "settingset Events, TlsCallbacksSystem, 0",
        "settingset Events, EntryBreakpoint, 1",
        f'init "{sample}"',
        'testassert $pid != 0, "started"',
        "run",
        'testassert cip == mod.entry(mod.main()), "at the entry point"',
    ]
    if family.sample == "toypacker":
        # then to the original entry point: a hardware breakpoint (a software one would be written into .text
        # before the stub decrypts it), set once the process runs (one set at the system breakpoint does not
        # survive the loader's return to the process)
        lines += [
            f"bph mod.main() + {oep:#x}, x",
            "run",
            f'testassert cip == mod.main() + {oep:#x}, "at the original entry point"',
            f"bphc mod.main() + {oep:#x}",
        ]
    trace = folder / f"trace.trace{arch[1:]}"
    replace = {"{trace}": str(trace), "{dir}": str(folder), "{outer}": FIXTURE[arch][1]}
    for line in family.body:
        for key, value in replace.items():
            line = line.replace(key, value)
        lines.append(line)
    lines.append("stop")
    return "\n".join(lines) + "\n"


def run_session(release: Path, family: Family, arch: str, work: Path, timeout: int) -> tuple[str, str, list[str]]:
    """Runs one family on one architecture: (PASS|FAIL, detail, lines of its log worth showing)."""
    folder = work / f"{family.name}-{arch}"
    if folder.exists():
        shutil.rmtree(folder)
    (folder / "userdir").mkdir(parents=True)
    if family.sample == "fixture":
        name, oep = FIXTURE[arch][0], 0
        shutil.copyfile(FIXTURES / name, folder / name)
        shutil.copyfile(FIXTURES / name.replace(".exe", ".pdb"), folder / name.replace(".exe", ".pdb"))
    else:
        name, oep = SAMPLE[arch]
        shutil.copyfile(SAMPLES / name, folder / name)
    sample = folder / name
    bindir = release / arch
    log = folder / "session.log"
    stdout = folder / "stdout.txt"

    if family.driver == "pybridge":
        driver = folder / "driver.py"
        driver.write_text(PYBRIDGE_DRIVER, encoding="utf-8")
        port = 27042 + (1 if arch == "x32" else 0)
        command = [sys.executable, "-I", str(driver), str(release / "pybridge" / "python"), str(release), arch,
                   str(sample), hex(oep), str(port), str(log)]
        try:
            done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=timeout)
        except subprocess.TimeoutExpired:
            return "FAIL", "timeout", []
        stdout.write_text(done.stdout + done.stderr, encoding="utf-8")
        if done.returncode == 0 and "pybridge OK" in done.stdout:
            return "PASS", "launch, init, eval, regs, read", []
        tail = (done.stdout + done.stderr).strip().splitlines()[-6:]
        return "FAIL", "pybridge driver failed", tail

    (folder / "userdir" / "headless.ini").write_text("[Engine]\nNoConsoleWindow=1\n", encoding="utf-8")
    script = folder / "smoke.txt"
    script.write_text(script_for(family, arch, sample, oep, folder), encoding="utf-8")
    ext = "dp64" if arch == "x64" else "dp32"
    command = [str(bindir / "headless.exe"), "-testing", "-userdir", str(folder / "userdir")]
    for plugin in family.plugins:
        command += ["-plugin", str(bindir / "plugins" / f"{plugin}.{ext}")]
    command += ["-c", f'RedirectLog "{log}"', "-cf", str(script)]
    # the tools keep their projects and caches in %TEMP%\Fathom: a TEMP of the session's own, no result of an earlier run
    (folder / "temp").mkdir()
    env = dict(os.environ, TEMP=str(folder / "temp"), TMP=str(folder / "temp"))
    try:
        # headless.exe reads commands on stdin and exits at its end: keep a pipe open
        done = subprocess.run(command, cwd=bindir, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env,
                              stderr=subprocess.STDOUT, timeout=timeout, text=True, errors="replace",
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        output = done.stdout
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stdout.write_text(output, encoding="utf-8")
        return "FAIL", f"timeout after {timeout} s", []
    stdout.write_text(output, encoding="utf-8")
    text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
    shown = [line for line in (text or output).splitlines() if EXTRA_LOG_RE.search(line)]
    if "Failed to load plugin" in output:
        # headless.exe skips the plugins that import Qt's GUI modules (x64dbg's plugin loader)
        gui = [p for p in family.plugins if imports_qt_gui(bindir / "plugins" / f"{p}.{ext}")]
        if gui:
            return "FAIL", f"{', '.join(gui)}.{ext} imports Qt5Gui / Qt5Widgets: headless.exe does not load it", []
        return "FAIL", "a plugin did not load", shown
    final = None
    for line in text.splitlines():
        match = FINAL_RE.match(line.strip())
        if match:
            final = match
    if final is None:
        return "FAIL", "no FINAL line (the script did not end)", shown
    asserts = int(final.group(2))
    if final.group(1) == "pass":
        return "PASS", f"{asserts} assertions", shown
    if PACKAGES_RE.search(text):
        return "NOPKG", PACKAGES_RE.search(text).group(0).strip(), []
    failed = [line for line in text.splitlines() if "testassert" in line.lower() or "assert" in line.lower()]
    return "FAIL", f"{final.group(3) or 'fail'} after {asserts} assertions", failed[-3:] or shown[-6:]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--release", type=Path, help="a release folder: Fathom.exe, x64, x32 (release\\release)")
    source.add_argument("--zip", type=Path, nargs="+", help="Fathom_<v>.zip and the optional archives to extract")
    parser.add_argument("--arch", nargs="+", choices=["x64", "x32"], default=["x64", "x32"])
    parser.add_argument("--only", nargs="+", metavar="FAMILY", help="only these families")
    parser.add_argument("--require", nargs="+", metavar="FAMILY", default=[],
                        help="fail instead of skip when these families' components are missing ('all': every one)")
    parser.add_argument("--python", action="store_true", help="also the families that need Python packages")
    parser.add_argument("--timeout", type=int, default=300, help="seconds per session (default 300)")
    parser.add_argument("--work", type=Path, help="keep the sessions' files here (default: a temporary folder)")
    parser.add_argument("--verbose", action="store_true", help="show the plugins' log lines of every session")
    args = parser.parse_args()

    names = {family.name for family in FAMILIES}
    for name in (args.only or []) + [r for r in args.require if r != "all"]:
        if name not in names:
            parser.error(f"unknown family {name!r} (one of: {', '.join(sorted(names))})")

    temporary = None
    work = args.work
    if work is None:
        temporary = tempfile.TemporaryDirectory(prefix="fathom-smoke-")
        work = Path(temporary.name)
    work = work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    release = extract([z.resolve() for z in args.zip], work / "release") if args.zip else args.release.resolve()
    if find_release(release) != release:
        sys.exit(f"{release} is not a release folder (x64\\headless.exe, x32\\headless.exe)")
    commit = (release.parent / "commithash.txt")
    print(f"release: {release}" + (f" (commit {commit.read_text().strip()[:8]})" if commit.is_file() else ""))

    results = []
    for family in FAMILIES:
        if args.only and family.name not in args.only:
            continue
        required = "all" in args.require or family.name in args.require
        for arch in args.arch:
            if arch not in family.arches:
                continue
            missing = [need for need in family.needs if not (release / need).is_dir()]
            plugins = [p for p in family.plugins if not (release / arch / "plugins" / f"{p}.{'dp64' if arch == 'x64' else 'dp32'}").is_file()]
            if family.python and not args.python and not required:
                status, detail, shown = "SKIP", "needs Python packages (--python)", []
            elif (missing or plugins) and not required:
                status, detail, shown = "SKIP", "not in this release: " + ", ".join(missing + plugins), []
            elif missing or plugins:
                status, detail, shown = "FAIL", "missing: " + ", ".join(missing + plugins), []
            else:
                start = time.monotonic()
                status, detail, shown = run_session(release, family, arch, work, args.timeout)
                if status == "NOPKG":
                    status = "FAIL" if required else "SKIP"
                    detail = f"Python packages not installed: {detail}"
                detail += f" ({time.monotonic() - start:.0f} s)"
            results.append((family.name, arch, status, detail))
            print(f"{status:4}  {family.name:10} {arch}  {detail}", flush=True)
            if shown and (args.verbose or status == "FAIL"):
                for line in shown[-12:]:
                    print(f"        {line}")

    failed = [r for r in results if r[2] == "FAIL"]
    passed = sum(1 for r in results if r[2] == "PASS")
    skipped = sum(1 for r in results if r[2] == "SKIP")
    print(f"\n{passed} passed, {len(failed)} failed, {skipped} skipped")
    if failed and args.work is None:
        kept = Path(tempfile.gettempdir()) / f"fathom-smoke-failed-{os.getpid()}"
        shutil.copytree(work, kept, ignore=shutil.ignore_patterns("release"), dirs_exist_ok=True)
        print(f"the failed sessions' files: {kept}")
    if temporary is not None:
        temporary.cleanup()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
