# Fathom

<img width="100" src="src/fathom-logo.png" alt="Fathom"/>

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE) [![Platform: Windows](https://img.shields.io/badge/Platform-Windows%20x86%2Fx64-0078D6.svg)](#) [![Release](https://img.shields.io/badge/release-v1.17.0-success.svg)](https://github.com/EGKrb/Fathom/releases/latest) [![Based on x64dbg](https://img.shields.io/badge/based%20on-x64dbg-444.svg)](https://github.com/x64dbg/x64dbg)

**Fathom** — a Windows reverse-engineering and memory-forensics toolkit, from a single instruction to the whole machine. It is **built on [x64dbg](https://github.com/x64dbg/x64dbg)** (GPL-3.0), the open-source Windows debugger (malware analysis, reverse-engineering of executables without source code), tracks its official `development` branch, and adds, for **malware triage, reverse-engineering and CTF**:

- **`TraceExport`** — turn execution traces into readable **JSON** or **CSV** that any tool can parse, into **Tenet** / **Frinet** text traces to explore them in IDA Pro, or into the indexed, compressed **`.ftt`** format with per-thread timelines and memory snapshots;
- a **Time Travel** tab and `tt.*` commands — navigate a trace **backward and forward** without leaving the debugger: any thread at any instant, registers, memory rebuilt at that instant, who wrote this address;
- an **emulator** (`emu.*` commands, [dumpulator](https://github.com/mrexodia/dumpulator)) — **call a function of the debugged process, or run its thread on, in an emulator** with the Windows system calls and exceptions implemented in Python, from a snapshot of its current state: the process does not move, and the emulated code can be recorded for the Time Travel tab;
- **symbolic execution** with [Triton](https://github.com/JonathanSalwan/Triton) (`sym.*`, `taint.*`) — on the debuggee or on a recorded trace: **solve the input that passes a check** and write it into the process, flip a branch, simplify obfuscated expressions, follow tainted data;
- **Ghidra's decompiler** in the debugger (`decompile`), **VMProtect devirtualization** (`novmp`, NoVmp + VTIL, x64 and x86; `vmpeel.*`, [vmpeel](https://github.com/EGKrb/vmpeel): VMProtect 3.0 – 3.11 by several engines, and packers, protectors and obfuscators peeled off), virtualized code found and simplified in traces (`vm.*`, the method of VMHunt), **angr** / **miasm** on the debuggee's state (`angr.*`, `miasm.*`), **remill** (`remill.lift`: machine code to LLVM IR, built for Windows), the **rev.ng** decompiler (`revng.decompile`, ported to Windows), **Sextant** next to the debugger (`sextant.*`, [Sextant](https://github.com/EGKrb/sextant): its C with the structures of the function's pointers recovered, its library signatures naming the module's functions, its window at the address), **DiE-Helper** (`die.*`, [DiE-Helper](https://github.com/Zeyfrost/DiE-Helper): Detect It Easy's detections and a packing analysis with original-entry-point candidates, on the module's file or on its image in memory) and **Binary Ninja** (`binja`, `fathom_binja` plugin);
- **pybridge** — drive Fathom **from Python** (breakpoints, single-stepping, registers, memory, traces);
- ready-to-use **script templates** for **`headless.exe`** (Fathom with no GUI);
- a **memory dump viewer** (`.dmp`) and handy commands: **`.init`** (executable or dump), **`.save`**, **`scylla_hide.enable` / `.disable` / `.status`**;
- **HvKdFusion** — **Hyper-V kernel debugging and memory forensics**: `hvkd` (LiveCloudKd + WinDbg/kd + MemProcFS + ntoseye) and **wineye** — a native WinDbg-style REPL on kernel dumps, raw memory images and live VMs, with **MCP / DAP / gdbserver** server modes — plus a dockable **HvKdFusion GUI tab** in the debugger;
- the **ScyllaHide** and **xAnalyzer** plugins bundled in the release, **OllyDumpEx** installable with one command.

**[⬇ Download the latest release](https://github.com/EGKrb/Fathom/releases/latest)** · [Changelog](CHANGELOG.md) · [Based on x64dbg](https://github.com/x64dbg/x64dbg) · 🇫🇷 [Lire en français](README.fr.md)

## Download and install

From the [latest release](https://github.com/EGKrb/Fathom/releases/latest):

- **Installer** — `Fathom_<version>_setup.exe`: per-user, **no admin**, into `%LOCALAPPDATA%\Programs\Fathom`, with Start-menu and desktop shortcuts and an uninstaller.
- **Portable** — `Fathom_<version>.zip`: extract it to a folder **you can write to** (not `C:\Program Files`: Fathom keeps its configuration and databases next to its executables) and run `release\Fathom.exe`.

The launcher picks the 32- or 64-bit debugger for the target. Sextant, DiE-Helper and rev.ng are in archives of their own (`Fathom_<version>_sextant.zip`, `_die.zip`, `_revng.zip`), to extract where you extracted `Fathom_<version>.zip`; `_symbols.zip` holds the `.pdb` files, `SHA256SUMS.txt` the checksums. HvKdFusion's third-party components are not bundled: run `python hvkdfusion.py setup` once ([hvkdfusion/README.md](hvkdfusion/README.md)). Details and the archive's contents: [Installation](docs/fathom/install.md).

> **Platform: Windows (x86/x64).** x64dbg debugs Windows processes through the Windows debugging API, so the debugger, `headless.exe` and the plugins are Windows-only. The pybridge Python **client** is OS-agnostic (standard library only), but it drives an x64dbg instance — which runs on Windows.

---

## 60-second demo — drive the debugger from Python

```python
import sys
sys.path.insert(0, r"C:\Tools\x64dbg\release\pybridge\python")
from x64dbg_bridge import Debugger

with Debugger.launch(r"C:\Tools\x64dbg\release") as dbg:
    dbg.init(r"C:\Windows\System32\whoami.exe")            # start, wait for first pause

    # Log every DLL load without stopping the program
    dbg.set_breakpoint("kernelbase.LoadLibraryExW", break_=False,
                       log="LoadLibrary({utf16@arg.get(0)})")

    # Break on the first file open, then read the arguments
    dbg.set_breakpoint("kernelbase.CreateFileW")
    if dbg.run(wait=True, timeout=10):
        print("opening:", dbg.read_string(dbg.eval("arg.get(0)"), wide=True))
        print(dbg.regs())
```

Or export a trace to JSON without even running a process:

```
TraceExport C:\traces\sample.trace64, C:\traces\sample.json
```

```json
{"index": 1, "thread": 21712, "address": "0x7FF757A81290", "module": "sample.exe",
 "bytes": "E8 4B 02 00 00", "disasm": "call 0x00007FF757A814E0",
 "regs": {"rax": "0x7FF757A8128C", "rip": "0x7FF757A81290", "rflags": "0x202"},
 "mem": [{"address": "0x625451F978", "old": "0x0", "new": "0x7FF757A81295"}]}
```

---

## Differences from official x64dbg

| | Official x64dbg | This fork |
|---|---|---|
| Code base | published releases (e.g. 2026.05.27) | recent `development` branch (features and fixes not yet in an official release) |
| Trace export | binary `.trace64`, readable only by x64dbg; CSV export only from the GUI | `TraceExport` command → JSON, CSV, Tenet, Frinet or `.ftt`, extended registers, per-thread timelines, also in scripts and `headless.exe` |
| Time travel | trace view (forward list of instructions) | Time Travel tab and `tt.*` commands: any thread at any instant, memory rebuilt at that instant, previous execution / write |
| Emulation | — | `emu.*` commands: a function of the debuggee called, or its thread run on, in an emulator with the Windows system calls (dumpulator), from a minidump of its current state; emulated traces in Time Travel |
| Symbolic execution | — | Triton plugin (`sym.*`, `taint.*`): symbolic execution and taint analysis on the debuggee's state or a recorded trace, Z3 solving written back into the debuggee, expression synthesis |
| Decompilation, deobfuscation | — | Ghidra's decompiler on the process memory (`decompile`), VMProtect devirtualization (`novmp`, x64 and x86; `vmpeel.*`: 3.0 – 3.11, several engines), packers and obfuscators peeled off (`vmpeel.identify`, `vmpeel.peel`), virtual machines in traces (`vm.*`), angr and miasm on the debuggee (`angr.*`, `miasm.*`), LLVM IR with remill (`remill.lift`), rev.ng's decompiler (`revng.decompile`), Sextant (`sextant.*`: C with recovered structures, library signatures, its window), DiE-Helper (`die.*`: detections, packing verdict, OEP candidates), Binary Ninja (`binja`, plugin) |
| Automation | x64dbg script language, C/C++ SDK | + Python client (pybridge) + headless templates with a launcher |
| Memory dumps (`.dmp`) | creation only (`minidump`) | + dump viewer (`minidump.exe`), opened with `.init file.dmp`; kernel dumps and raw memory images open in wineye |
| Kernel / whole machine | — (user-mode only) | HvKdFusion: Hyper-V VM memory read/write/dump, WinDbg/kd on a VM, MemProcFS mount, wineye REPL (`hvkd`, `wineye`) |
| Commands | — | `.init`, `.save`, `scylla_hide.enable` / `.disable` / `.status`, `hvkd`, `hvkd.log`, `hvkd.check`, `wineye`, `tt.*`, `emu.*`, `novmp`, `vmpeel.*`, `angr.*`, `miasm.*`, `remill.lift`, `revng.decompile`, `sextant.*`, `die.*`, `binja` (ExtraCmds plugin), `sym.*`, `taint.*`, `vm.*` (Triton plugin), `decompile` (Decompiler plugin) |
| Plugins | none | ScyllaHide and xAnalyzer bundled, pybridge, ExtraCmds, Triton and Decompiler bundled, OllyDumpEx via `install-plugins.ps1` |
| Build | — | fixes a `using namespace std` that broke the *unity build* (`patternfind.cpp`) |

The debugger core is unchanged: everything that works in x64dbg works here identically.

> Based on a development build: it passes the project's automated test suite (81 tests on 64-bit), but may be less battle-tested than an official release.

---

## Documentation

| Page | Contents |
|---|---|
| [Installation](docs/fathom/install.md) | installer or portable archive, what the archive holds, OllyDumpEx |
| [How x64dbg works](docs/fathom/how-it-works.md) | the bridge, commands, expressions, plugins, trace files |
| [TraceExport](docs/fathom/trace-export.md) | traces to JSON, CSV, Tenet, Frinet or `.ftt`: the formats and how it works |
| [Time Travel](docs/fathom/time-travel.md) | the tab, the `tt.*` commands, recording |
| [Emulator](docs/fathom/emulator.md) | `emu.*`: a function of the debuggee called, or its thread run on, in dumpulator |
| [Benign-guest validation](docs/fathom/benign-guest.md) | validate the native memory-image engine (`emulator/memimage/`) end to end on a benign VM: physical image → process minidump → emulator |
| [Symbolic execution](docs/fathom/triton.md) | `sym.*`, `taint.*` and `vm.*` with Triton |
| [Decompilers and deobfuscation](docs/fathom/analysis-tools.md) | Ghidra's decompiler, NoVmp, vmpeel, angr, miasm, remill, rev.ng, Sextant, DiE-Helper, Binary Ninja |
| [pybridge](docs/fathom/pybridge.md) | driving the debugger from Python: the API, the examples, the protocol |
| [headless.exe templates](docs/fathom/headless.md) | ready-made scripts for the debugger without GUI, and writing your own |
| [Added commands and memory dumps](docs/fathom/commands.md) | `.init`, `.save`, `scylla_hide.*`, the dump viewer |
| [HvKdFusion](docs/fathom/hvkdfusion.md) | Hyper-V kernel debugging and memory forensics, wineye, its tab |
| [Bundled plugins](docs/fathom/plugins.md) | ScyllaHide, xAnalyzer, OllyDumpEx and `install-plugins.ps1` |
| [Building](docs/fathom/building.md) | the debugger, the plugins and tools, the tests, the release archives, upstream merges, the repository layout |
| [Licenses and credits](docs/fathom/licenses.md) | every bundled or driven component and its license |

x64dbg's own documentation (its commands, expressions and scripting) is at <https://help.x64dbg.com>; its sources are in [docs/](docs/).

---

## Building

Visual Studio 2022, CMake, Ninja, git and Python 3: see [Building](docs/fathom/building.md) for the debugger, each plugin and tool, the tests and the release archives, and [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

---

## Licenses and credits

**Fathom** and **x64dbg**: [GPL-3.0](LICENSE), with x64dbg's [plugin exception](PLUGIN-EXCEPTION.md) (closed-source plugins allowed). The source of each release is the commit in its `commithash.txt`. The components Fathom bundles or drives keep their own licenses: see [Licenses and credits](docs/fathom/licenses.md), [NOTICE](NOTICE) and [plugins/THIRD-PARTY.md](plugins/THIRD-PARTY.md).

Fathom is built on x64dbg, developed by mrexodia and contributors ([list](https://github.com/x64dbg/x64dbg/graphs/contributors)); see the [official README](README.x64dbg.md) for full credits. Fathom is neither affiliated with nor endorsed by the x64dbg team; for official x64dbg builds, go to <https://x64dbg.com>.
