# Fathom

<img width="100" src="src/fathom-logo.png" alt="Fathom"/>

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE) [![Platform: Windows](https://img.shields.io/badge/Platform-Windows%20x86%2Fx64-0078D6.svg)](#) [![Release](https://img.shields.io/badge/release-v1.14.1-success.svg)](https://github.com/EGKrb/Fathom/releases/latest) [![Based on x64dbg](https://img.shields.io/badge/based%20on-x64dbg-444.svg)](https://github.com/x64dbg/x64dbg)

**Fathom** — a Windows reverse-engineering and memory-forensics toolkit, from a single instruction to the whole machine. It is **built on [x64dbg](https://github.com/x64dbg/x64dbg)** (GPL-3.0), the open-source Windows debugger (malware analysis, reverse-engineering of executables without source code), tracks its official `development` branch, and adds, for **malware triage, reverse-engineering and CTF**:

- **`TraceExport`** — turn execution traces into readable **JSON** or **CSV** that any tool can parse, into **Tenet** / **Frinet** text traces to explore them in IDA Pro, or into the indexed, compressed **`.ftt`** format with per-thread timelines and memory snapshots;
- a **Time Travel** tab and `tt.*` commands — navigate a trace **backward and forward** without leaving the debugger: any thread at any instant, registers, memory rebuilt at that instant, who wrote this address;
- an **emulator** (`emu.*` commands, [dumpulator](https://github.com/mrexodia/dumpulator)) — **call a function of the debugged process, or run its thread on, in an emulator** with the Windows system calls and exceptions implemented in Python, from a snapshot of its current state: the process does not move, and the emulated code can be recorded for the Time Travel tab;
- **symbolic execution** with [Triton](https://github.com/JonathanSalwan/Triton) (`sym.*`, `taint.*`) — on the debuggee or on a recorded trace: **solve the input that passes a check** and write it into the process, flip a branch, simplify obfuscated expressions, follow tainted data;
- **Ghidra's decompiler** in the debugger (`decompile`), **VMProtect devirtualization** (`novmp`, NoVmp + VTIL, x64 and x86; `vmpeel.*`, [vmpeel](https://github.com/EGKrb/vmpeel): VMProtect 3.0 – 3.11 by several engines, and packers, protectors and obfuscators peeled off), virtualized code found and simplified in traces (`vm.*`, the method of VMHunt), **angr** / **miasm** on the debuggee's state (`angr.*`, `miasm.*`), **remill** (`remill.lift`: machine code to LLVM IR, built for Windows), the **rev.ng** decompiler (`revng.decompile`, ported to Windows), **Sextant** next to the debugger (`sextant.*`, [Sextant](https://github.com/EGKrb/sextant): its C with the structures of the function's pointers recovered, its library signatures naming the module's functions, its window at the address), **DiE-Helper** (`die.*`, [DiE-Helper](https://github.com/EGKrb/DiE-Helper): Detect It Easy's detections and a packing analysis with original-entry-point candidates, on the module's file or on its image in memory) and **Binary Ninja** (`binja`, `fathom_binja` plugin);
- **pybridge** — drive Fathom **from Python** (breakpoints, single-stepping, registers, memory, traces);
- ready-to-use **script templates** for **`headless.exe`** (Fathom with no GUI);
- a **memory dump viewer** (`.dmp`) and handy commands: **`.init`** (executable or dump), **`.save`**, **`scylla_hide.enable` / `.disable` / `.status`**;
- **HvKdFusion** — **Hyper-V kernel debugging and memory forensics**: `hvkd` (LiveCloudKd + WinDbg/kd + MemProcFS + ntoseye) and **wineye** — a native WinDbg-style REPL on kernel dumps, raw memory images and live VMs, with **MCP / DAP / gdbserver** server modes — plus a dockable **HvKdFusion GUI tab** in the debugger;
- the **ScyllaHide** and **xAnalyzer** plugins bundled in the release, **OllyDumpEx** installable with one command.

**[⬇ Download the latest release](https://github.com/EGKrb/Fathom/releases/latest)** · [Changelog](CHANGELOG.md) · [Based on x64dbg](https://github.com/x64dbg/x64dbg) · 🇫🇷 [Lire en français](README.fr.md)

### Download

From the [latest release](https://github.com/EGKrb/Fathom/releases/latest):

- **Installer** — `Fathom_<version>_setup.exe`: per-user, **no admin**, into `%LOCALAPPDATA%\Programs\Fathom` (a writable folder), with Start-menu/desktop shortcuts and an entry in Add/Remove Programs.
- **Portable** — `Fathom_<version>.zip`: extract to a folder **you can write to** and run `release\Fathom.exe`.

`Fathom_<version>_symbols.zip` holds the `.pdb` debug symbols; `SHA256SUMS.txt` has the checksums. HvKdFusion's third-party components are not bundled — run `python hvkdfusion.py setup` once (see [hvkdfusion/README.md](hvkdfusion/README.md)).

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

## Contents

1. [Install](#install)
2. [Differences from official x64dbg](#differences-from-official-x64dbg)
3. [How x64dbg works](#how-x64dbg-works)
4. [TraceExport: exporting traces](#traceexport-exporting-traces)
5. [Time Travel: exploring a trace backward](#time-travel-exploring-a-trace-backward)
6. [Emulator: running the debuggee's code without running it](#emulator-running-the-debuggees-code-without-running-it)
7. [Symbolic execution: Triton](#symbolic-execution-triton)
8. [Decompiler, devirtualization, angr, miasm](#decompiler-devirtualization-angr-miasm)
9. [pybridge: driving x64dbg from Python](#pybridge-driving-x64dbg-from-python)
10. [Templates for headless.exe](#templates-for-headlessexe)
11. [Added commands and memory dumps](#added-commands-and-memory-dumps)
12. [HvKdFusion: Hyper-V kernel debugging and memory forensics](#hvkdfusion-hyper-v-kernel-debugging-and-memory-forensics)
13. [Bundled plugins](#bundled-plugins)
14. [Building it yourself](#building-it-yourself)
15. [Repository layout](#repository-layout)
16. [Licenses and credits](#licenses-and-credits)

---

## Install

From the [releases page](https://github.com/EGKrb/Fathom/releases/latest), either:

- **Installer** — run `Fathom_<version>_setup.exe`. It installs **per-user, no admin** into `%LOCALAPPDATA%\Programs\Fathom` — a writable folder, which matters because Fathom (x64dbg) keeps its configuration (`x64dbg.ini`) and databases (`db\`) next to the executables. It adds Start-menu and desktop shortcuts and registers an uninstaller in Add/Remove Programs.
- **Portable** — download `Fathom_<version>.zip` and extract it into a folder **you can write to** (e.g. `C:\Tools\Fathom`, **not** `C:\Program Files`), for the same config-next-to-exe reason.

Then launch **Fathom** (the shortcut, or `Fathom.exe` — the launcher picks the architecture), or run `x64\x64dbg.exe` / `x32\x32dbg.exe` directly for a 64- or 32-bit target.

Optional — install OllyDumpEx (not redistributable, see [Bundled plugins](#bundled-plugins)):
   ```powershell
   cd release
   powershell -ExecutionPolicy Bypass -File .\install-plugins.ps1 -Plugins OllyDumpEx
   ```

Archive contents:

```
release\
  Fathom.exe                 launcher
  x64\  x32\                 64 / 32-bit debugger, headless.exe, plugins\ (Triton.dp64 with libz3.dll...)
  x64\minidump.exe           memory dump viewer (.dmp)
  translations\              translated UI (French included: Options > Language)
  themes\                    dark theme
  pybridge\                  Python client, examples, headless templates
  emulator\                  emulator of the emu.* commands (dumpulator, Python)
  novmp\                     NoVmp.exe / NoVmp32.exe and vtildump (novmp command: VMProtect devirtualization, x64 / x86)
  vmpeel\                    vmpeel (vmpeel.* commands: VMProtect 3.0 – 3.11 devirtualization, peel)
  remill\                    remill-lift-17.exe and its semantics (remill.lift command: LLVM IR)
  binja\                     fathom_binja, the Binary Ninja plugin (synchronization with Fathom)
  revng\                     rev.ng for Windows (revng.decompile command), in its own archive: Fathom_<version>_revng.zip
  sextant\                   Sextant, portable (sextant.* commands), in its own archive: Fathom_<version>_sextant.zip
  die\                       DiE-Helper (die.* commands: Detect It Easy, packing analysis), in its own archive: Fathom_<version>_die.zip
  analysis\                  angr and miasm scripts (angr.*, miasm.* commands), miasm
  install-plugins.ps1        installs/updates ScyllaHide, xAnalyzer, OllyDumpEx
  licenses\                  x64dbg and plugin licenses
  LISEZMOI.md                quick start
pluginsdk\                   headers and libs for writing plugins
commithash.txt               exact commit of the build
```

A second file, `Fathom_<version>_symbols.zip`, contains the debug symbols (`.pdb`), only useful to analyze a crash of the debugger itself. `SHA256SUMS.txt` lists the hashes of the archives.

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

## How x64dbg works

x64dbg is split into modules that communicate through a common layer, the *bridge*:

```
 x64dbg.exe / x32dbg.exe        headless.exe
   (Qt GUI, x64gui.dll)           (no GUI: console + scripts)
            \                      /
             x64bridge.dll  ── common API (DbgCmdExec, DbgMemRead, Gui*...)
                    |
              x64dbg.dll  ── the debugger: commands, expressions, scripts,
                    |        breakpoints, traces, database, plugins
                    |
        TitanEngine / GleeBug ── low-level engine (Windows debugging API)
                    |
              debugged process
```

- **The debugger (`x64dbg.dll`)** does all the work: it launches or attaches to the process, manages breakpoints (software `INT3`, hardware via debug registers, memory via page protections), evaluates expressions and runs commands.
- **The GUI** and **`headless.exe`** are just clients of the debugger. `headless.exe` reads commands from standard input, runs a script with `-cf`, and writes the log to standard output — that is what enables automation.
- **Everything is a command**: each GUI action maps to a text command (`bp`, `run`, `StepInto`, `savedata`...) usable in the command bar, in a script, or by a plugin.
- **Expressions** (`rax+8`, `[rsp]`, `kernel32.CreateFileW`, `mod.base(target.exe)`, `arg.get(0)`) are used wherever a value is expected. **Numbers are hexadecimal by default**; `.100` means 100 decimal.
- **Plugins** (`.dp64`/`.dp32` in `plugins\`) are loaded by the debugger, so also inside `headless.exe`. They can add commands and call the whole API.

### Traces

A **trace** records every instruction executed during automated single-stepping:

```
StartTraceRecording "C:\traces\target.trace64"   // open the recording file
TraceIntoConditional 0, .10000                    // trace until the condition is true (0 = never), max 10,000 instructions
StopTraceRecording
```

For each instruction, x64dbg writes to the `.trace64` file: the thread, the instruction bytes, the **registers changed** since the previous instruction (with a full state every 512 steps) and the **memory accesses** (address, old and new value). This compact format (described in [`docs/developers/tracefile.md`](docs/developers/tracefile.md)) is readable only by x64dbg — that is what `TraceExport` solves.

---

## TraceExport: exporting traces

```
TraceExport trace_file, output_file[, format[, slide]][, regs=...][, thread=...][, snapshot=...]
```

| Argument | Description |
|---|---|
| `trace_file` | trace to read: `.trace64` with x64dbg, `.trace32` with x32dbg, or a `.ftt` |
| `output_file` | created file (overwritten if it exists) |
| `format` | `json`, `csv`, `tenet`, `frinet` or `ftt`. Without this 3rd argument: `csv` if the name ends in `.csv`, `frinet` if it ends in `.tenet`, `ftt` if it ends in `.ftt`, otherwise `json` |
| `slide` | `frinet` only, optional: ASLR slide (runtime base of the traced module, e.g. `mod.main()`). Default: base of the debugged module if the trace belongs to it, otherwise none |
| `regs=` | registers written by `json`, `csv` and `ftt` (verbosity): `gpr` (default), `fpu` (x87), `sse` (xmm, mxcsr), `avx` (+ upper ymm halves), `all`, or `fpu+sse`… |
| `thread=` | export only that thread's timeline (e.g. `thread=tid()`) |
| `snapshot=` | `ftt`: instructions between two memory snapshots (default `.65536`) |

After the command, **`$result`** holds the number of exported instructions. The command **does not need a process being debugged**: it also works to convert old traces, and inside `headless.exe`.

### JSON format

```json
{
"version": 1,
"arch": "x64",
"path": "C:\\target.exe",
"hash": "0x5DD5453A5460CC36",
"instructions": [
{"index": 1, "thread": 21712, "address": "0x7FF757A81290", "module": "target.exe", "bytes": "E8 4B 02 00 00",
 "disasm": "call 0x00007FF757A814E0",
 "regs": {"rax": "0x7FF757A8128C", "rcx": "0x6254684000", "...": "...", "rip": "0x7FF757A81290", "rflags": "0x202"},
 "mem": [{"address": "0x625451F978", "old": "0x0", "new": "0x7FF757A81295"}]}
]
}
```

| Field | Content |
|---|---|
| `index` | instruction number in the trace (0, 1, 2...) |
| `thread` | thread id (decimal) |
| `address` | instruction address |
| `module` | module containing the address; present only if the trace belongs to the process being debugged |
| `bytes`, `disasm` | bytes and disassembly (Zydis) |
| `regs` | general registers, instruction pointer and flags **before** executing the instruction (`rax`…`r15`, `rip`, `rflags` on 64-bit; `eax`…`edi`, `eip`, `eflags` on 32-bit) |
| `mem` | the instruction's memory accesses: address, value before, value after (in pointer-sized blocks) |

Addresses and values are **hex strings**: a 64-bit integer does not fit in a standard JSON number. In Python: `int(value, 16)`. One instruction is written per line, so you can also `grep` the file.

### CSV format

One line per instruction, columns `index,thread,address,module,bytes,disasm,<registers>,memory`. The `memory` column lists accesses separated by `;`: `address:value` if memory was unchanged (read), `address:before->after` if it was modified. The file opens directly in Excel or with `pandas.read_csv`.

### Tenet and Frinet formats (IDA Pro trace explorers)

[Tenet](https://github.com/gaasedelen/tenet) (ret2) and [Frinet](https://github.com/synacktiv/frinet) (Synacktiv) are IDA Pro plugins to step **backwards and forwards** through an execution trace, set memory breakpoints across time and seek to the instruction that wrote a register. Both read the same human-readable text trace: one line per instruction, comma-separated `name=0xvalue` entries — the registers that changed since the previous line (all of them on the first line), the instruction pointer, and memory accesses as `mr=0xaddress:bytes` (read / unchanged) or `mw=0xaddress:bytes` (modified), `bytes` being the content after execution in memory order. Flags are not exported (neither tool reads them).

```
TraceExport C:\traces\sample.trace64, C:\traces\sample.log, tenet
TraceExport C:\traces\sample.trace64, C:\traces\sample.tenet, frinet, mod.main()
```

| | `tenet` | `frinet` |
|---|---|---|
| A line is | the state **before** its instruction, with the memory accessed by the previous one (Tenet's reference tracers) | the instruction, with the registers **after** it and the memory it accessed (Frinet tracer) |
| Order | changed registers, then `rip`/`eip` last | `rip` first, then changed registers, then memory |
| Header | — | `slide=0x…` (ASLR slide, used to rebase the trace on the IDA database) |
| Architectures | x86 and x64 | x64 only (the Frinet plugin only reads `rip`/`pc`) |
| Open with | IDA: *File > Load file > Tenet trace file* | `frinet index --format tenet sample.tenet sample.db`, then IDA: *File > Load file > Open Frinet DB* |

```
rax=0x7ff7fa51128c,rcx=0xcee8e5b000,…,r15=0x0,rip=0x7ff7fa51128c          ← tenet
rsp=0xcee90fff18,rip=0x7ff7fa5114e0,mr=0xcee90fff20:0000000000000000,mw=0xcee90fff18:951251faf77f0000

slide=0x7ff7fa510000                                                      ← frinet
rip=0x7ff7fa51128c,rax=0x7ff7fa51128c,…,rsp=0xcee90fff20,…
rip=0x7ff7fa511290,rsp=0xcee90fff18,mr=0xcee90fff20:0000000000000000,mw=0xcee90fff18:951251faf77f0000
```

Limits: x64dbg stores each memory access as one pointer-sized value, so an access may cover more bytes than the operand; a multi-thread trace is written as a single timeline in the text formats unless `thread=` selects one (the `.ftt` format keeps one timeline per thread); in `tenet`, the memory of the last instruction is lost (no following line), and in `frinet` the registers after the last instruction (or before a thread switch) are unknown.

### How it works internally

[`src/dbg/TraceExport.cpp`](src/dbg/TraceExport.cpp) streams the file (constant memory, whatever the trace size):

1. checks the `TRAC` header and its JSON (version 1, same architecture as the debugger), or opens a `.ftt` through its index;
2. for each instruction block, applies the changed registers to the current state (registers are delta-encoded), reads the memory accesses, then disassembles the bytes;
3. reads the context-switch markers (user block 0x81) and skips the other user blocks (type ≥ 0x80) allowed by the format;
4. writes the JSON, CSV, Tenet, Frinet or `.ftt` output as it goes (Tenet/Frinet keep the previous instruction to place memory accesses and post-execution registers on the right line; `.ftt` buffers one chunk per thread and writes the memory snapshots and the index).

Safety: an output file identical to the input file is refused (it would be overwritten); a trace **still being recorded** can be exported, its incomplete last block is skipped with a warning; a corrupt file gives a precise message stating after how many instructions.

Limits: Tenet and Frinet only get the general registers (the other registers need `json`, `csv` or `ftt` with `regs=`); a 32-bit trace must be exported with x32dbg and vice versa.

Command docs: [`docs/commands/tracing/TraceExport.md`](docs/commands/tracing/TraceExport.md). Automated test: [`src/tests/trace_export/`](src/tests/trace_export).

---

## Time Travel: exploring a trace backward

A trace converted to the **`.ftt`** format (Fathom Time Travel, [`docs/developers/ftt.md`](docs/developers/ftt.md)) can be explored backward and forward **inside the debugger**, like a time-travel debugging session:

```
StartTraceRecording "C:\traces\target.trace64"
TraceIntoConditional 0, .100000
StopTraceRecording
TraceExport "C:\traces\target.trace64", "C:\traces\target.ftt", ftt, regs=all
tt.open "C:\traces\target.ftt"        // or open it from the Time Travel tab
```

What the format stores:

- **one timeline per thread**, synchronized by a global sequence number, so the state of every thread is known at any instant and you can jump from one thread to another at instant T;
- explicit **context-switch markers** (timestamped when the recorder wrote them);
- **strict deltas**: a full register keyframe per chunk, then only the registers that changed, and only the memory content not already known;
- **memory snapshots** at regular intervals (`snapshot=`), so the memory at any instant is rebuilt from the last snapshot plus a bounded replay;
- **LZ4-compressed chunks and an index** at the end of the file, for direct access to any instruction;
- the **registers at the verbosity you choose** (`regs=gpr`, `fpu`, `sse`, `avx`, `all`).

### Time Travel tab (GUI)

The 64-bit ExtraCmds plugin adds a **Time Travel** tab (in `ExtraCmdsGui.dll`, next to it, built with Qt):

- **Open a trace…** — a `.ftt`, or a `.trace64` / `.trace32` recorded by x64dbg (converted on the fly with every register);
- **per-thread timelines**: one lane per thread, the red line is the position; click a lane to see **that thread at that instant**;
- navigation: start / end, previous / next instruction **of all threads** (◀◀ ▶▶) or **of the viewed thread** (◀ ▶), go to instruction n;
- the **instructions around the position** (context switches highlighted, optionally the viewed thread only), double-click to go there;
- the viewed thread's **registers**, changes made by its previous instruction in red, general purpose / x87 / SSE / all;
- the **memory at that instant** (address or register, `csp` by default): `??` unknown, lowercase = value read later (inferred);
- **previous / next execution** of an address, **previous / next write** to an address (the "who wrote this?" question);
- **Show in CPU** when the process being debugged is the one the trace was recorded from.

Nothing touches the debugged process: the tab only reads the trace.

### Commands

The same navigation in scripts and `headless.exe` (ExtraCmds, x64 and x32: the plugin itself does not use Qt); the tab follows the commands. `$result` is set to the position (or to the value read).

| Command | Effect |
|---|---|
| `tt.open file` / `tt.close` / `tt.info` | open a `.ftt` (or convert a `.trace64`), close it, summary, threads and thread order |
| `tt.seek n` | go to instruction n (global sequence number) |
| `tt.next [n]` / `tt.prev [n]` | n instructions forward / backward, all threads |
| `tt.tnext [n]` / `tt.tprev [n]` | n instructions forward / backward in the viewed thread |
| `tt.thread tid` | view another thread at the same instant |
| `tt.regs [all]` | the viewed thread's registers (`*` = changed); `$result` = instruction pointer |
| `tt.mem address[, size]` | memory at that instant; `$result` = first pointer-sized value |
| `tt.find address` / `tt.findback address` | next / previous execution of an address |
| `tt.write address[, size]` / `tt.writenext ...` | previous / next write to memory |
| `tt.show` | bring the Time Travel tab to the front |

### Recording

Traces come from x64dbg's recorder (single-stepping, `StartTraceRecording`): the debugger stops the program at every instruction. It is about **2.5 times faster than in Fathom 1.2.0** (about 11,800 recorded instructions per second instead of 4,700 with `TraceIntoConditional` on the reference machine; 19,000 instead of 8,900 without recording). While a debug event is handled, every thread of the program is frozen: TitanEngine now reads a thread context once per event instead of once per register, uses the thread handles it already has and no longer suspends frozen threads, and the recorder writes its records in blocks instead of one write per instruction. Setting `Engine` / `ContextCache` to 0 restores the previous behavior. It is still single-stepping: suited to functions, code fragments and challenges rather than to whole programs.

Two options keep single-stepping on the code being studied:

- **`TraceSetSkip system`** (or `TraceSetSkip only, mymodule.dll`) runs the calls into the modules that are not traced at full speed: the call is stepped over and recorded as one instruction, marked in the trace and in the JSON export (`skip`). On a loop calling `wsprintfA`, `lstrlenA` and `GetTickCount64`, then `qsort`, recording the function goes from 255,571 to 69,711 instructions and from 20.3 s to 5.5 s; what remains is the program's own code. The code of a skipped call is not recorded, nor the callbacks it makes into the traced code.
- While trace recording is on, the registers (AVX included) are read in one system call per instruction: about 12% faster.

By default (`TraceSetThreads current`), the recorder steps one thread while the others run freely, so the order of the instructions of several threads in the trace is the order the debugger observed. To tell when it is exact, the recorder samples every thread (CPU time and user-mode registers) when the recording starts and stops, at each context switch and every 4096 instructions. An interval in which no other thread executed code has an **exact** order; otherwise the order is **approximate** and the threads that ran outside the trace are listed with their CPU cycles: `tt.info`, the tooltips of the context switches in the Time Travel tab, the `cpu` member of the JSON export, `$result1` / `$result2` of `TraceExport`. Threads that only woke up in the kernel (the suspensions of the debugger wake waiting threads) do not make it approximate.

**`TraceSetThreads all`** single-steps every thread, including those created during the trace: each instruction of each thread is recorded, in the order of the debug events, and written once it executed (its memory is read after it, whatever the other threads did in between). On a program whose four workers increment a shared counter with an interlocked instruction between a critical section and a spin loop, the 800 increments are all recorded and follow each other in the global order (0 → 1 → … → 800) in 64-bit; in 32-bit (WoW64), 792 to 800 of them depending on the run, a few calls of one thread escaping the trace. The threads still run in parallel: two threads that execute an instruction at the same time on two processors are only ordered by their debug events, and the value read after the first one can already include the write of the second (about a quarter of the increments when three workers do nothing else, test `trace_all_threads`). A thread that loses its trap flag without reporting it (`NtContinue` at the start of a thread or after an exception) is armed again within a few events. Use `tid()` in the break condition to stop on one thread. Dynamic binary instrumentation and Intel PT are not used: Intel PT needs an Intel processor and a kernel driver.

---

## Emulator: running the debuggee's code without running it

The **emulator** ([`emulator/`](emulator/README.md)) brings [dumpulator](https://github.com/mrexodia/dumpulator), by mrexodia (the author of x64dbg), into Fathom. The debuggee is saved to a minidump (the `minidump` command) and its code runs in an emulator (Unicorn) **from that copy**: the memory, the modules and the thread are those of the process at the instant it is paused, the **Windows system calls are implemented in Python** (memory, files, registry, events, sections...), and so are **exceptions** (SEH, VEH, unhandled exception filter). The debugged process **does not move**.

What for: call a decryption routine on any input, get the string a function computes, see what a function does with arguments of your choice, explore a branch without changing the program — and record it as a trace for the Time Travel tab.

```
emu.call ntdll.RtlComputeCrc32, 0, str:hello, 5     // $result = 0x3610A686
emu.call mymodule.decrypt, buf:256, 0x140017000     // the 256-byte buffer is written to the log after the call
emu.trace on
emu.call kernel32.lstrlenW, wstr:Fathom             // recorded and opened in Time Travel
emu.run 0, .10000                                   // the current thread, 10,000 instructions on
emu.script "C:\scripts\decrypt.py", 0x140001000     // dumpulator's whole API from Python
```

| Command | Effect |
|---|---|
| `emu.call address[, argument ...]` | calls a function (calling convention of the process); `$result` = its return value. Arguments: expressions, `str:TEXT` / `wstr:TEXT` (an ANSI / UTF-16 string allocated in the emulator), `buf:SIZE` (a zeroed buffer, written to the log after the call), `bytes:HEX` |
| `emu.run [end[, count]]` | runs the current thread on, up to `end` (0: none) or `count` instructions; `$result` = where it stopped, `$result2` = the exit code if the emulated process exited (else -1) |
| `emu.script file.py[, argument ...]` | runs a Python script with `dp`, the `Dumpulator` of the dump (`dp.call`, `dp.read`, `dp.write`, `dp.allocate`, `dp.regs`, system calls of your own with `@syscall`...), and `args`; `result["return"] = value` sets `$result` |
| `emu.trace on\|off` | records the emulated instructions into a trace (`.trace64` / `.trace32`) opened in the **Time Travel** tab and x64dbg's trace view; `$result1` = the number of instructions |
| `emu.syscalls on\|off` | writes the system calls of the emulated code, with their arguments, to the log |
| `emu.strict on\|off` | stops at a system call or an instruction the emulator lacks (off, the default: it fails in the program and the emulation goes on) |
| `emu.cpus [n]` | processors of the emulated machine (0, the default: those of the dumped machine) |
| `emu.seed [n]` | seed of the interleaving of the threads (default 1: the same run every time) |
| `emu.screenshots on\|off` | saves images (PNG) of the windows and message boxes of the emulated program; their paths in the log |
| `emu.network simulated\|real` | the network of the emulated program: simulated (default) or the host's (only for a program you trust) |
| `emu.dump [file]` | saves the debuggee for the emulator now (to a file: kept and used until `emu.unload`) |
| `emu.load file.dmp` / `emu.unload` | emulates a minidump file (any process, even without debugging) / back to the debuggee |
| `emu.info` | threads and modules of the dump |
| `emu.setup` | installs the Python packages of the emulator (`pip install -r emulator\requirements.txt`) |

How it works:

- The dump is made **when needed and kept until the debuggee runs again** (a step, `run`): several `emu.*` in a row emulate the same state. It is a full minidump (a few hundred MB for a large process) in `%TEMP%\Fathom\emu`. The emulated thread is the debugger's current thread.
- **Requirements**: Python 3.9 or later on the `PATH` with `unicorn` 2.1, `capstone` 5 and `pefile` — `emu.setup` installs them. The emulator runs in its own Python process; its output goes to the log as it comes.
- **Traces**: the registers before each instruction and the memory it accessed, in x64dbg's trace format, so `TraceExport` converts them to JSON, CSV, Tenet or `.ftt` like any recorded trace, and the Time Travel tab names the addresses when the dump is the debuggee. About 40,000 instructions per second while recording (a 220,000-instruction loop: 5 s). What system calls write to memory is not in the trace, only their result in the registers.
- **AVX**: Unicorn has no AVX, but the C runtime of a process that runs on a recent CPU uses AVX2 (`wcslen`, `memcpy`...). Fathom emulates the AVX/AVX2 instructions of those routines in Python ([`emulator/dumpulator/avx.py`](emulator/dumpulator/avx.py)), each one checked against the processor by `emulator/tests/test_avx.py`.
- **Threads and whole programs**: the threads the code creates run too, **on several emulated processors** (those of the dumped machine, `emu.cpus`): the threads on processors interleave every few hundred instructions in an order drawn from a fixed seed (`emu.seed`), so a race between two threads happens as it does natively, and the same run comes out every time. Critical sections, SRW locks, condition variables, events, mutexes, semaphores, `WaitForMultipleObjects`, static TLS, `Sleep` with a virtual clock (`GetTickCount` and `QueryPerformanceCounter` follow it). A program runs from its entry point to its exit, C runtime start-up and end included (DLLs loaded through `\KnownDlls`, console output, `RaiseException`). The test program `src/tests/emulator_threads` (four workers contending for a critical section, events, mutex, semaphore, condition variable) gives the same result in the emulator as natively, in 64 and 32 bits, and its 1.5 million recorded instructions open in Time Travel with their five threads.
- **Windows, network, other processes, COM**: the windows of user32 (classes, windows, messages, timers on the virtual clock, message boxes, dialogs) live in a window manager with a simulated user who answers dialogs with OK and closes the windows once the program is idle, and what they show is **drawn**: the program paints through gdi32 as natively (`WM_PAINT`, text, brushes, pens, shapes, bitmaps and DIB sections with `BitBlt` / `StretchDIBits`, regions and clipping, paths, controls), GDI+, OpenGL (1.x to 4.x, GLSL, extensions through `wglGetProcAddress`) and Direct3D 9, 10, 11 and 12 draw (a vectorized software rasterizer that clips triangles against the near plane; the shaders of Direct3D 9, every stage of Direct3D 10 / 11 / 12 (vertex, hull, domain, geometry, pixel, compute, amplification and mesh; DXBC and DXIL up to shader model 6.9, work graphs included) and every GLSL stage (vertex, tessellation, geometry, fragment, compute) run in interpreters, with derivatives and mip levels in 2x2 quads, the Direct3D 11 tessellator, stream output, deferred contexts, Direct3D 10 effects, Direct3D 12 ray tracing (procedural geometry, local root signatures, RayQuery, HitObject) and BC1 to BC7 textures; a batch of pixels is shared between several threads), and `emu.screenshots on` saves an image (PNG) of each window and message box, its path in the log. Winsock, WinINet, WinHTTP and `URLDownloadToFile` reach a **simulated network** (names resolve to 192.0.2.x, connections succeed, what the program sends is recorded, HTTP answers 200), or the host's with `emu.network real`. `CreateProcess` and `ShellExecute` start the **child process** in an emulator of its own, a child of the **other architecture** included (from a dump of a small host program of that architecture, made once by Fathom's headless), and the processes of a run **run at the same time**: when they share memory, their instructions interleave on the emulated processors like those of threads (a race between them happens as natively), and whenever one waits for another, the others run. So they talk as natively: **pipes** (anonymous, on the redirected standard input and output of a child, or named), **shared memory** (sections), named events, mutexes and semaphores, inherited and duplicated handles, **window messages** (`FindWindow`, `PostMessage`, `SendMessage` that waits for the receiving process, `WM_COPYDATA`); the parent's `VirtualAllocEx`, `WriteProcessMemory`, `Get/SetThreadContext`, `ResumeThread`, `CreateRemoteThread`, waits and `GetExitCodeProcess` act on its children, which keep running after it exits. **In-process COM** objects run in the emulator (their DLL is loaded, `DllGetClassObject` and `IClassFactory::CreateInstance` called); an out-of-process server and an RPC to a service are answered as unavailable and recorded; the service manager (`CreateService`, `StartService`...) is emulated. The **registry** and the **files** are read from the host, and what the program writes stays in the emulator (the host never changes); `LoadLibrary` loads any DLL from the disk with its `DllMain`. The log ends with what the program did (network, windows and images, children, registry, files, COM / RPC / services).
- **What the emulator lacks** does not stop it: a system call it does not implement returns `STATUS_NOT_IMPLEMENTED` to the program, an instruction it does not emulate raises `STATUS_ILLEGAL_INSTRUCTION` in it, as on a Windows or a processor without them, and the end of the log names them. `emu.strict on` stops at them instead.
- **Instruction count**: `emu.run 0, n` runs exactly `n` instructions, whatever the number of threads.
- **Limits**: out-of-process COM servers, RPC to services and the shell beyond `ShellExecute` are answered as unavailable (recorded); the operations of shader model 6.10 (a preview no compiler or driver here runs: clusters, triangle positions, LinAlg matrices) are recorded as not run, and the rendering, in Python with numpy on a few threads, stays much slower than a GPU; a child of the other architecture needs `emulator\hosts` and Fathom's headless of that architecture; AVX-512 is not emulated. x64dbg emulates 64-bit processes and x32dbg 32-bit ones.
- dumpulator is vendored with changes for unicorn 2.1 and Python 3.12+ (the versions it pins no longer install on them), `NtOpenThreadToken`, and the AVX instructions: see [`emulator/README.md`](emulator/README.md). `python emulator\fathom_emu.py` also works alone on any minidump (`call app.dmp kernel32!lstrlenA str:hi`), and pybridge's `Debugger.emulator()` returns a `Dumpulator` of the debuggee.

Automated test: [`extracmds/tests/test_emulator.py`](extracmds/tests/test_emulator.py) (headless, x64 and x32: arguments, system calls, trace in Time Travel, script, minidump file after the end of the session, a multithreaded program from its entry point to its exit, the program `src/tests/emulator_world`: a race on several processors, an instruction the emulator lacks, a window that paints itself (its image checked pixel by pixel), the simulated network, child processes, pipes and shared memory between processes that run at the same time, a named pipe, a child of the other architecture, `ShellExecuteEx`, an in-process COM object, files and registry, two processes racing on shared memory, window messages between processes, bitmaps, regions and paths checked pixel by pixel, GDI+ shapes, frames of OpenGL, Direct3D 9 and Direct3D 11 (shaders and textures) read back and checked, then triangles clipped by the near plane, OpenGL 3.3 with GLSL, Direct3D 9 shaders, Direct3D 10, Direct3D 11 geometry, tessellation and compute shaders, a mesh of 20000 triangles, Direct3D 12, BC6H / BC7 textures, derivatives and mip levels, the tessellator with a level per edge, stream output, deferred contexts, OpenGL 4.3 compute / geometry / tessellation shaders, a Direct3D 10 effect, DXIL shaders and Direct3D 12 ray tracing, then the hull, domain and geometry shaders of shader model 6, the rarer DXIL operations, an intersection shader with local root signatures and RayQuery, amplification and mesh shaders, a work graph and shader model 6.9; debuggee unchanged). In the GUI, the emulated trace opens in the Trace tab of x64dbg (instructions, registers, memory, symbols and source lines) and in the Time Travel tab (one timeline per thread).

> Not to be confused with `pybridge/examples/emulate_dump.py`, a plain CPU emulator that single-steps a dump and stops at the first system call (it serves the dump over the pybridge protocol).

---

## Symbolic execution: Triton

The **Triton plugin** ([`triton/`](triton/README.md)) brings [Triton](https://github.com/JonathanSalwan/Triton), the dynamic binary analysis library by Jonathan Salwan and Quarkslab, into Fathom: **symbolic execution**, **taint analysis** and **SMT solving** with Z3, through the `sym.*` and `taint.*` commands, on two sources:

- **the debuggee** (`sym.start`): Triton starts from the current thread's state, reads the process memory as it needs it and executes the code itself: the debuggee **does not move**;
- **a recorded trace** (`sym.trace`, `.ftt` or `.trace64` / `.trace32`): each recorded instruction is replayed with the values the trace holds, so a real execution (API calls and other threads included) is analyzed afterwards.

What for: find **the input that passes a check** (serial, password, magic value) and write it into the debuggee, take **the other side of a branch**, see **what a value is computed from**, **simplify obfuscated arithmetic** (MBA), **follow an input** through the code.

```
sym.start                       // at the entry of check(serial): a Triton session on the current state
sym.mem rcx, 8, serial          // the 8 bytes of the serial become variables serial_0..serial_7
sym.run                         // Triton runs check() to its return (the debuggee stays here)
sym.solve eax, 1                // Z3: the serial for which check() returns 1 (bytes and text in the log)
sym.apply                       // written into the debuggee: running check() natively now returns 1
sym.branches                    // the branches that depended on the serial; sym.flip n takes the other side
sym.synth eax                   // (x ^ y) + 2 * (x & y)  ->  (y + x) & 0xffffffff
```

| Command | Effect |
|---|---|
| `sym.start` / `sym.trace file[, seq[, thread]]` / `sym.stop` / `sym.info` | a session on the debuggee's current thread / on a trace from instruction `seq` / end / state |
| `sym.reg reg[, name]`, `sym.mem address, size[, name]`, `sym.memvar address, size[, name]` | makes a register, bytes (one variable each) or a 1 to 8-byte integer symbolic |
| `taint.reg`, `taint.mem`, `untaint.*`, `sym.concrete` | taints / untaints, drops symbolic data |
| `sym.step [count]`, `sym.run [end[, count]]` | executes; without `end`, until the current function returns (debuggee) or to the end of the thread's trace |
| `sym.expr`, `sym.smt`, `sym.synth`, `sym.slice` `reg \| address[, size]` | the expression (simplified by Z3), in SMT-LIB, synthesized, the instructions it comes from |
| `sym.vars`, `sym.branches`, `sym.list [count]`, `sym.mark` / `sym.unmark` | symbolic variables, symbolic branches, instructions on symbolic / tainted data (commented in the disassembly) |
| `sym.solve target, value[, size]`, `sym.flip n`, `sym.reach address`, `sym.apply` | the input for a value / the other side of a branch / an address; writes it into the debuggee |

Arguments are evaluated in the session's state (registers after `sym.run` or at the trace's position). Triton stops at system calls (it does not run the kernel: the emulator is the tool for whole programs) and runs one thread. Z3 4.16 ships as `libz3.dll` next to the plugin; Triton, Capstone 5.0.7 and Z3 are built and pinned by [`triton/build.ps1`](triton/build.ps1). Full documentation: [`triton/README.md`](triton/README.md).

The plugin also finds and simplifies **virtualized code** in traces (`vm.detect`, `vm.simplify`: the method of VMHunt), see the next section.

Automated test: [`triton/tests/test_triton.py`](triton/tests/test_triton.py) (headless, x64 and x32, 20 assertions: a serial solved, applied and accepted natively, a branch flipped, an MBA expression synthesized to `x + y`, taint, a recorded trace replayed and its serial solved).

## Decompilers, devirtualization, vmpeel, angr, miasm, remill, Sextant, DiE-Helper, Binary Ninja

More analysis on the debuggee **as it is now** (unpacked, decrypted, patched), from the debugger:

- **Ghidra's decompiler** ([`decompiler/`](decompiler/README.md), `Decompiler.dp64` / `.dp32`): `decompile [address[, file]]` turns the function into C with [Ghidra](https://github.com/NationalSecurityAgency/ghidra)'s native decompiler. The code is read from the process memory, read-only memory is constant (calls through the import table resolve to their target), functions are named after x64dbg's symbols and labels, and string literals are commented after the line. `decompile.raw` prints Ghidra's p-code. Nothing to install: Ghidra's decompiler and sleigh specifications are built in.
- **VMProtect devirtualization** ([`novmp/`](novmp/README.md)): `novmp [module]` reads the module image from memory and gives it to [NoVmp](https://github.com/can1357/NoVmp), which lifts the virtual machines of VMProtect 3.0 – 3.5 to optimized [VTIL](https://github.com/vtil-project/VTIL-Core) (`vtildump` prints them in the log). NoVmp only handles x64; Fathom ports it to x86 (`NoVmp32.exe`, used for the modules of x32dbg; the base of the virtual instruction pointer can be set: `novmp module, vipbase:0`). NoVmp32 lifts VMProtect 3.0.9 x86 (the devirtualizeme32 sample: its three VMs chained by their native calls, 1054 VTIL instructions optimized to 247, the same on every run), with vmpeel's fixes (the x86 VM entry and handler forms, 4-byte context slots, the deobfuscator's liveness on x86, VTIL's 64-bit bit vectors and its 32-bit pointer distances). The VMs of VMProtect 3.6 – 3.11 have another VM-entry layout, which NoVmp detects and reports clearly (`NOVMP_DEBUG_VMENTER=1` dumps it) instead of lifting it wrongly: `vmpeel.devirt` takes them to vmpeel's dynamic engine.
- **vmpeel** ([`vmpeel/`](https://github.com/EGKrb/vmpeel), a submodule): VMProtect 3.x devirtualization by several engines behind one front end, and the peeling of what stands in the way. On the module read from memory: `vmpeel.scan [address]` lists its VM entries and their family (3.0 – 3.5 / 3.6 – 3.11), `vmpeel.devirt [address[, rva ...]]` sends each VM through the engines of its family (NoVmp / NoVmp32, MogVMP, the dynamic engine on Unicorn and Triton; `engine:<auto|novmp|mog|dyn>`), the report in `%TEMP%\Fathom\vmpeel`. On the module's file: `vmpeel.identify` names its packers, protectors, obfuscators and compiler with their evidence, `vmpeel.peel` takes every layer off (an emulated Windows loader for native packers, VMProtect's included; .NET, Java, Python and script obfuscators). It needs Python 3.10+ with `unicorn` and `triton-library`: `vmpeel.setup` installs them (or a `vmpeel\.venv`).
- **Virtualized code in a trace** (the method of [VMHunt](https://github.com/s3team/VMHunt), in the Triton plugin): `vm.detect` finds the virtualized snippets of a recorded trace (context save, dispatcher, handlers, context restore), `vm.simplify n` replays one with symbolic registers and prints what it computes, simplified and synthesized: on the test's virtual machine, `(eax_in ^ 0x5a) + ebx_in * 3`.
- **angr** ([`analysis/`](analysis/README.md)): `angr.symbolic address, size`, then `angr.explore find[, avoid ...]` explores all the paths from the current thread's state (a minidump of the process loaded in [angr](https://github.com/angr/angr)) and solves the input that reaches `find`; `angr.apply` writes it into the debuggee.
- **remill** ([`remill/`](remill/README.md)): `remill.lift [address[, size]]` lifts the function (read from memory) to LLVM IR with [remill](https://github.com/lifting-bits/remill), built for Windows by Fathom (remill targets Linux and macOS): the IR is in the log and in a `.ll` file, ready for LLVM's tools.
- **rev.ng** ([`revng/`](revng/README.md)): `revng.decompile [address]` decompiles the function with [rev.ng](https://rev.ng), which runs on Linux only and which Fathom ports to Windows natively (QEMU's translators built as a library without linux-user, LLVM 16, rev.ng linked into its Python module). The module is read from memory, analyzed once (functions, prototypes, types), and the function's C is in the log. x64 and x86 modules. rev.ng ships in its own archive (`Fathom_<version>_revng.zip`, to extract next to `Fathom.exe`: `revng\`, self-contained, about 340 MB).
- **Sextant** ([`sextant/`](https://github.com/EGKrb/sextant), a submodule): Sextant, a disassembler and decompiler (Ghidra's decompiler refined: calls' results inside the expressions that use them, structures and arrays recovered from how pointers are used, library signatures), works on the module's file next to the debugger. `sextant.decompile [address]` prints its C of the function; `sextant.refine [address]` first recovers the structures and arrays of the function's pointers (parameters, what malloc or a function returns, structures inside structures, functions called through a field) and gives them to every function they go through; `sextant.names [address]` applies its library signatures (zlib, the C and C++ runtimes of MinGW and Visual C++...) to the module and labels the functions they name where the debugger has no name, their prototypes as comments; `sextant.open [address]` opens the module in Sextant's window at the address, its C shown. Addresses are translated between the module as loaded and its file. Each module file has its Sextant project in `db\sextant\` (names, types, prototypes, structures: what you change in Sextant's window is what the commands use); `sextant.setup` downloads its pack of library signatures when it is missing. Sextant ships in its own archive (`Fathom_<version>_sextant.zip`, to extract next to `Fathom.exe`: `sextant\`, its portable build, nothing to install).
- **DiE-Helper** ([`die-helper/`](https://github.com/EGKrb/DiE-Helper), a submodule): [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) with a packing analysis that says why a file looks packed and how to unpack it, statically (files are read, never run). `die.scan [address]` lists DiE's detections for the module (compiler, linker, packer, protector...); `die.packing [address]` gives the Helper's verdict with its packing and obfuscation scores, the ranked indicators (entropy, entry point in the last or a writable section, imports rebuilt at run time, TLS callbacks, anti-debug APIs...), the candidates of its static original-entry-point finder, translated to the debuggee's addresses and commented there, and the unpacking hint for the packer it names; `die.open [address]` opens the module in DiE-Helper's window (its Packing tab). With `memory` (`die.packing mod.main(), memory`) they work on the module image read from memory instead of its file: once the debuggee has run its unpacking stub, the same analysis shows what is left. `die.update` updates DiE's signature database. Fathom adds `diec --helper` to DiE-Helper's console (the Packing tab's analysis as JSON). DiE-Helper ships in its own archive (`Fathom_<version>_die.zip`, to extract next to `Fathom.exe`: `die\`, Qt 6 included).
- **Binary Ninja** ([`binja/`](binja/README.md)): `binja [address]` opens the module, read from memory at its load address, in [Binary Ninja](https://binary.ninja) at the address (every edition, Free included); with a paid edition, the `fathom_binja` plugin synchronizes the two through pybridge: the view follows the debuggee, addresses shown in Fathom, breakpoints and run to here from Binary Ninja, Fathom's traces highlighted.
- **miasm** ([`analysis/`](analysis/README.md)): `miasm.ir [address]` lifts a function to [miasm](https://github.com/cea-sec/miasm)'s IR, `miasm.symb [address[, end]]` executes it symbolically and prints what it computes, simplified (`(x ^ y) + 2 * (x & y)`: `RAX = (RCX & RDX) * 2 + (RCX ^ RDX)`).

angr and miasm need Python 3.10+ with their packages: `analysis.setup` installs them (miasm itself is built in).

vmpeel, Sextant and DiE-Helper are developed in their own repositories ([vmpeel](https://github.com/EGKrb/vmpeel), [Sextant](https://github.com/EGKrb/sextant), [DiE-Helper](https://github.com/EGKrb/DiE-Helper): README, releases) and included here as the `vmpeel`, `sextant` and `die-helper` submodules; the release ships their builds. Also as repositories of their own, with their releases: [fathom-novmp](https://github.com/EGKrb/fathom-novmp) (NoVmp / NoVmp32 and vtildump), [fathom-remill](https://github.com/EGKrb/fathom-remill) (remill for Windows), [fathom-analysis](https://github.com/EGKrb/fathom-analysis) (the angr and miasm scripts, on any minidump) and [fathom-binja](https://github.com/EGKrb/fathom-binja) (the Binary Ninja plugin). They are developed here and published there.

Automated tests (headless, x64 and x32): [`decompiler/tests/test_decompiler.py`](decompiler/tests/test_decompiler.py) (a loop, a switch with its strings, API calls through the import table), [`extracmds/tests/test_tools.py`](extracmds/tests/test_tools.py) (miasm, angr solving a serial accepted natively, NoVmp and NoVmp32 on a module read from memory, a VMProtect routine printed by `vtildump`, remill lifting a function, `binja` with a stand-in for Binary Ninja, rev.ng decompiling a function), [`binja/tests/test_binja.py`](binja/tests/test_binja.py) (the plugin's synchronization against a real Fathom), [`extracmds/tests/test_vmpeel.py`](extracmds/tests/test_vmpeel.py) (devirtualizeme32 read from memory: its VM entry found and devirtualized; VMProtect identified, and the 3.11 demo unpacked by `vmpeel.peel`), [`extracmds/tests/test_sextant.py`](extracmds/tests/test_sextant.py) (zlib linked without symbols: its functions labelled from Sextant's signatures, the C of `deflateEnd` with its `z_stream` and the structure inside it recovered; the entry point of an x86 program decompiled), [`extracmds/tests/test_die.py`](extracmds/tests/test_die.py) (a program packed by DiE-Helper's toy packer, x86 and x64: its compiler detected, packing found and the original entry point among the OEP candidates; run to it, the image read from memory analysed too), NoVmp's `emulator_test` (its native emulator, x64 and x86), and the `vm.*` part of [`triton/tests/test_triton.py`](triton/tests/test_triton.py).

[Z3](https://github.com/Z3Prover/z3) is the solver of the Triton plugin (the official 4.16 build, the version Triton pins), and Capstone is in its version 5 (Triton requires it; `capstone-next` is version 6).

---

## pybridge: driving x64dbg from Python

```
 Python script                         x64dbg / headless.exe
 x64dbg_bridge.py   ── TCP 127.0.0.1:27041 ──►  pybridge.dp64 plugin
 (standard library        one JSON request       (server thread)
  only)                   per line                     │
                    ◄── one JSON response ──   x64dbg API: commands,
                                               expressions, memory...
```

The plugin opens a server **on the local interface only** (127.0.0.1) and translates each request into an x64dbg API call. The Python client has **no dependencies**.

### Getting started

- `Debugger.launch(x64dbg_dir)` starts `headless.exe` (or `x64dbg.exe` with `gui=True`) with the `X64DBG_PYBRIDGE_PORT` variable, which starts the server automatically, then connects to it. At the end of the `with` block, debugging is stopped and `headless.exe` closed.
- In an already-open x64dbg: command `pybridge.start` (optional decimal port, 27041 by default), then `Debugger()` in Python. Also: `pybridge.stop`, `pybridge.status`.

```python
import sys
sys.path.insert(0, r"C:\Tools\x64dbg\release\pybridge\python")
from x64dbg_bridge import Debugger

with Debugger.launch(r"C:\Tools\x64dbg\release") as dbg:
    dbg.init(r"C:\Windows\System32\whoami.exe")           # start and wait for the first pause

    # Breakpoint that logs without stopping
    dbg.set_breakpoint("kernelbase.CreateFileW", break_=False,
                       log="CreateFileW({utf16@arg.get(0)})")

    # Breakpoint that stops
    dbg.set_breakpoint("kernelbase.LoadLibraryExW")
    if dbg.run(wait=True, timeout=10):
        print("DLL:", dbg.read_string(dbg.eval("arg.get(0)"), wide=True))
        print(dbg.regs())
        for ins in dbg.disasm("cip", 5):
            print(hex(ins["address"]), ins["text"])
```

### Python API

| Category | Method | Description |
|---|---|---|
| Session | `Debugger.launch(dir, arch="x64", gui=False, port, log_file)` | start x64dbg and connect |
| | `init(path, arguments, cwd)` / `attach(pid)` | launch / attach, wait for the first pause |
| | `stop()`, `close()` | stop debugging / close the session |
| Execution | `run(wait=False, timeout=10, pass_exceptions=False)` | resume; with `wait=True`, returns `True` if the program stopped again |
| | `pause()`, `step_into()`, `step_over()`, `step_out()` | return `True` once paused |
| | `wait(timeout)`, `state()` | wait for a pause; state `{debugging, running, cip}` |
| Registers | `regs()`, `reg(name)`, `set_reg(name, value)` | general registers, IP, flags |
| Memory | `read(addr, size)`, `write(addr, bytes)`, `read_ptr(addr)`, `read_string(addr, wide)`, `is_valid(addr)` | read/write (up to 64 MB per call) |
| | `disasm(addr, n)` | `n` instructions: address, size, text, bytes |
| Breakpoints | `set_breakpoint(addr, condition, log, command, break_, singleshot)` | software, with condition, automatic log text and command |
| | `set_hardware_breakpoint(addr, kind="x"/"w"/"r", size)`, `delete_breakpoint(addr)` | hardware; delete (all if `addr` omitted) |
| Traces | `trace(file, condition, max_steps, step_over)` | trace (and record) until the condition |
| | `export_trace(trace, output, fmt, slide)` | `TraceExport` (`fmt`: `json`, `csv`, `tenet`, `frinet`, `ftt`); returns the number of instructions |
| Emulation | `emulate_call(addr, *args, trace=False)` | `emu.call`: the function called in the emulator; returns its return value (`args`: integers, expressions, `"str:..."`, `"wstr:..."`, `"buf:N"`, `"bytes:HEX"`) |
| | `emulate_run(end=0, count=0, trace=False)` | `emu.run`: the current thread run on in the emulator; returns where it stopped |
| | `minidump(path)`, `emulator(dump=None, **options)` | saves the debuggee to a minidump; `emulator()` returns a `dumpulator.Dumpulator` of it in the client process |
| Commands | `cmd("text")`, `command(name, *args)`, `eval(expr)`, `result` | any x64dbg command; `command()` escapes text arguments |

Addresses and values accept an **integer** or an **x64dbg expression** (string); results are Python integers. Errors (unreadable memory, invalid expression, refused command) raise `BridgeError` with the x64dbg message.

### Bundled examples ([`pybridge/examples/`](pybridge/examples))

| Script | What it does |
|---|---|
| `api_monitor.py target.exe` | logs calls to CreateFileW, CreateProcessW, LoadLibraryExW, VirtualAlloc, VirtualProtect, WriteProcessMemory... with their arguments, without stopping the program |
| `trace_to_json.py target.exe --steps 20000 --out dir` | traces from the entry point, exports to JSON/CSV, prints the most-executed instructions and the number of memory writes |
| `dump_memory.py --target target.exe --addr "mod.base(target.exe)" --size "mod.size(target.exe)" --out m.bin` | saves a memory region (or `--pid` for an existing process, `--at` to wait for an address) |
| `step_log.py target.exe --count 50` | single-steps, printing the registers each instruction changed |

The examples use the x64dbg given by `--x64dbg` or the `X64DBG_DIR` environment variable.

### Protocol (for other languages)

One JSON request per line, one JSON response per line:

```
→ {"id": 1, "method": "mem_read", "params": {"addr": "rsp", "size": 16}}
← {"id": 1, "result": "00000000000000009512A857F77F0000"}
→ {"id": 2, "method": "mem_read", "params": {"addr": 0, "size": 4}}
← {"id": 2, "error": "cannot read memory"}
```

Methods: `ping`, `cmd`, `eval`, `state`, `wait`, `run`, `pause`, `step_into`, `step_over`, `step_out`, `stop`, `regs`, `reg_get`, `reg_set`, `mem_read`, `mem_write`, `mem_valid`, `disasm` (parameters in [`pybridge/src/api.cpp`](pybridge/src/api.cpp)).

### Security and limits

- **Any local program that connects to the port controls the debugger** (read/write the debugged process memory, run commands). The server listens on 127.0.0.1 only and starts on demand only; don't leave it running needlessly.
- One client at a time; requests are handled in order.
- `run()` does not block by default: use `wait=True` or `wait()` with a timeout, then `pause()` if needed.

---

## Templates for headless.exe

[`pybridge/headless/run-headless.ps1`](pybridge/headless/run-headless.ps1) runs an x64dbg script with no GUI:

```powershell
.\pybridge\headless\run-headless.ps1 -Template api-log -Target C:\Windows\System32\whoami.exe
.\pybridge\headless\run-headless.ps1 -Template trace-export -Target .\program.exe -Arch x32
```

How the launcher works:

1. replaces `%TARGET%` (full target path), `%MODULE%` (file name), `%OUT%` (output folder) and `%BITS%` (64 or 32) in the template;
2. creates `out\<template>-<date>\` with the final script (`script.txt`) and an **isolated config folder**: the template's `settingset` calls do not touch your configuration;
3. runs `headless.exe -userdir ... -cf script.txt`, prints and logs the output (`headless.log`);
4. closes `headless.exe` when the script prints `[template] done`, when the debugged program exits, or after `-TimeoutSeconds` (300 by default).

| Template | What it does | Files produced |
|---|---|---|
| `api-log` | logs API calls and their arguments, never stopping the program | `headless.log` (`[api]` lines) |
| `trace-export` | traces 50,000 instructions from the entry point and exports them | `trace.trace64`, `trace.json`, `trace.csv`, `trace.log` (Tenet) |
| `dump-module` | saves the main module and a full minidump at the entry point | `<module>.mem`, `process.dmp` |
| `break-on-file` | stops only when the program opens a `.txt` file, then logs the call, saves the stack and writes a minidump; exits cleanly if no file matches | `stack.bin`, `at_createfile.dmp` |

The templates read arguments with `arg.get(n)`, so they work on both 64 and 32-bit. Breakpoints are set in `kernelbase.dll`, where the real API code lives (recent programs call it directly; `kernel32` only forwards).

### Writing your own template

A template is an ordinary x64dbg script:

```
// comment (or ;)
settingset Events, EntryBreakpoint, 1             // stop at the entry point
init "%TARGET%"                                    // launch the target, the script waits for the pause
bp kernelbase.VirtualProtect
bpcond kernelbase.VirtualProtect, "arg.get(2) == 40"   // only stop on PAGE_EXECUTE_READWRITE
erun                                               // continue; the script resumes at the next pause
cmp $pid, 0                                        // $pid = 0: the program exited
je end
savedata "%OUT%\region.bin", arg.get(0), arg.get(1)
end:
log "[template] done"
```

Log text format: `{x:rax}` hex, `{d:...}` decimal, `{p:...}` pointer, `{a:addr}` address with symbol, `{utf16@addr}` / `{utf8@addr}` string, `{i:addr}` instruction. See the [command documentation](https://help.x64dbg.com/en/latest/commands/).

---

## Added commands and memory dumps

The **ExtraCmds** plugin ([`extracmds/`](extracmds/src/extracmds.cpp)) adds these commands, usable in the command bar, scripts, `headless.exe` and pybridge:

| Command | Effect |
|---|---|
| `.init file.exe[, arguments[, dir]]` | launches and debugs the program (same as `init`) |
| `.init file.dmp` | opens the dump in the **dump viewer** (see below); a **kernel** crash dump (`MEMORY.DMP`) or a `.raw`/`.mem`/`.vmem` image opens in **wineye** ([HvKdFusion](#hvkdfusion-hyper-v-kernel-debugging-and-memory-forensics)) |
| `.save` | saves the program database (comments, labels, breakpoints) — like `dbsave` |
| `.save file.dmp` | writes a full process minidump — like `minidump` |
| `.save file.dd64` | saves the database to that file — like `dbsave file` |
| `.save file, address` | saves the memory region containing the address (`mem.base` / `mem.size`) |
| `.save file, address, size` | saves a memory range — like `savedata` (size in hex: `100` = 256 bytes, `.256` decimal) |
| `scylla_hide.status` | shows whether ScyllaHide is active, its profile and the available profiles |
| `scylla_hide.enable [profile]` | enables ScyllaHide: given profile (exact name or prefix, e.g. `vmprotect`, `basic`), else the last active profile, else "Basic" |
| `scylla_hide.disable` | disables ScyllaHide ("Disabled" profile) |
| `hvkd [action [options]]`, `hvkd.log`, `hvkd.check`, `wineye` | HvKdFusion, see [below](#hvkdfusion-hyper-v-kernel-debugging-and-memory-forensics) |

```
scylla_hide.enable basic
.init "C:\target.exe"
.save "C:\out\target.dmp"
.save "C:\out\stack.bin", rsp
.init "C:\out\target.dmp"
```

How it works:

- **ScyllaHide** only reads its config at load time. `scylla_hide.enable/disable` edits `plugins\scylla_hide.ini` (`CurrentProfile`) then reloads the plugin (`plugunload` + `plugload`): the profile applies immediately, without restarting x64dbg. Protections are injected **at program start or attach**: if a program is already being debugged, restart it to pick up the new profile.
- **A dump is not a process**: x64dbg debugs running programs and cannot "load" a `.dmp` (no execution, stepping or breakpoints on a dump). `.init file.dmp` therefore opens the **dump viewer** `x64\minidump.exe`, built from x64dbg's official code (`src/cross/minidump`): memory map, disassembly, hex view, threads and registers. It reads 32 and 64-bit process dumps and can also run standalone (`minidump.exe file.dmp`). To analyze a dump with commands and scripts, use WinDbg (`cdb -z file.dmp`).

---

## HvKdFusion: Hyper-V kernel debugging and memory forensics

x64dbg stops at user mode. **HvKdFusion** ([`hvkdfusion/`](hvkdfusion/README.md), merged from [EGKrb/HvKdFusion](https://github.com/EGKrb/HvKdFusion)) covers the kernel and the whole memory of a machine — a **live Hyper-V VM** or a **memory image** — by tying together LiveCloudKd (`hvlib.dll`/`hvmm.sys`, Hyper-V guest memory), WinDbg/kd, MemProcFS + LeechCore (+ Dokany to mount memory as a drive) and ntoseye, under one Python CLI. It adds **wineye**, a native WinDbg-style REPL (`ps`, `lm`, `!process`, `x nt!...`, `db/dq`, `dt`, `!vad`, `!handle`, `s`) on `vmm.dll`, without WSL or Dokany, with freeze/resume/registers on a live VM — and a crash-dump debugger (`!analyze -v`, kernel-to-user `k` / `!thread`, `~`, `.cxr`, `.trap`, `u` / `uf`, source lines and `dv` with private PDBs, `.dump /u` minidumps) that opens `.dmp` files even without MemProcFS.

| Command (ExtraCmds) | Effect |
|---|---|
| `hvkd` | interactive menu in a console: pick a VM, then debug (WinDbg/kd/EXDI), dump, read, write, resume, ntoseye, mount |
| `hvkd action [options]` | any HvKdFusion action in a console, e.g. `hvkd dump --vm 0 --out C:\dumps\vm0.raw`, `hvkd debug --vm 0 --engine windbg` |
| `hvkd.log action [options]` | same, without a window, output in the x64dbg log: `hvkd.log list`, `hvkd.log read --vm 0 --addr 0x1000 --size 0x100` |
| `hvkd.check [--deep]` | readiness table of every component, in the log |
| `wineye file` / `wineye --live --vm 0` | wineye on a kernel dump / raw image, or on a live VM |

```
hvkd.check
hvkd dump --vm 0 --type linear --out C:\dumps\vm0.raw
.init C:\dumps\vm0.raw
wineye --live --vm 0
```

Memory operations on a VM need administrator rights: `hvkd` asks for elevation (UAC) when needed. The third-party components are **not bundled** (licenses, kernel drivers): install or build them, then run `python hvkdfusion.py setup` once — see [hvkdfusion/README.md](hvkdfusion/README.md). Requires Python 3.11+ on the `PATH`.

### HvKdFusion tab (GUI)

When ExtraCmds' tabs are built (`ExtraCmdsGui.dll`, with Qt: the default for the 64-bit plugin, see [Building](#building-it-yourself)), it adds a dockable **HvKdFusion** tab (View menu / tab bar) — no command typing needed:

- **VM selector** + **Refresh**, and **Open a dump…** to target a crash dump / raw image instead of a live VM;
- a **component-readiness panel** (green/amber/red dots, the `check` table) with the usable features and a **Setup** button;
- a sortable **process table** (`ps`); selecting a process fills **Modules / VADs / Handles** tabs (`lm` / `!vad` / `!handle`) for it;
- **Dump / Debug / Mount** buttons acting on the selected VM (elevation prompt when needed).

The tab drives the same Python tools through their JSON output; it never blocks x64dbg (every call is asynchronous). 64-bit only; without `ExtraCmdsGui.dll`, and in `headless.exe`, the commands remain.

---

## Bundled plugins

| Plugin | Version | Role | Usage |
|---|---|---|---|
| **ScyllaHide** | v1.4 | hides the debugger from anti-debug techniques (PEB, `NtQueryInformationProcess`, timings, exceptions...) by injecting hooks into the process | menu *Plugins > ScyllaHide > Options*. Default active profile: "VMProtect x86/x64"; switch to "Basic" if an unprotected program misbehaves |
| **xAnalyzer** | 2.5.12 | static analysis: recognizes API calls and comments their arguments in the disassembly, detects loops and functions | menu *Plugins > xAnalyzer* or right-click in the disassembly, or commands `xanal selection` / `xanal function` / `xanal module` (`xanalremove ...` to clear); API definitions in `plugins\apis_def\` |
| **OllyDumpEx** | v1.86 | dumps a process to a runnable PE file (for packed/protected programs), complementing the built-in Scylla | menu *Plugins > OllyDumpEx* |
| **pybridge** | 1 | control from Python | see [pybridge](#pybridge-driving-x64dbg-from-python) |
| **ExtraCmds** | 1 | commands `.init`, `.save`, `scylla_hide.*` | see [Added commands](#added-commands-and-memory-dumps) |

OllyDumpEx is free closed-source software **without a redistribution license**: it is therefore not included in the release. [`install-plugins.ps1`](plugins/install-plugins.ps1) downloads it from its author's site.

```powershell
.\install-plugins.ps1                              # all three plugins (skips already-installed ones)
.\install-plugins.ps1 -Plugins OllyDumpEx          # just one
.\install-plugins.ps1 -X64dbgDir C:\x64dbg\release -Force   # other folder, reinstall
```

Each downloaded file is verified by its **SHA-256 hash** (list in [`plugins/THIRD-PARTY.md`](plugins/THIRD-PARTY.md)): if a file changed at its author's site, installation stops instead of installing an unknown file. The script uses `curl.exe -4` (IPv4), more reliable than `Invoke-WebRequest` on networks where IPv6 is broken.

> If you install xAnalyzer by hand: the API definitions must be in `plugins\apis_def\`, otherwise the plugin refuses to load (*"Failed to locate API definitions files"*).

---

## Building it yourself

Requirements: Windows 10/11, **Visual Studio 2022** (C++ workload), **CMake** ≥ 3.15, **Ninja**, **git**, Python 3 (for the tests).

```bat
git clone --recursive https://github.com/EGKrb/Fathom
cd x64dbg

:: 64-bit, in an "x64 Native Tools" terminal (or after vcvars64.bat)
cmake -B build64 -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_UNITY_BUILD=ON -DCMAKE_UNITY_BUILD_BATCH_SIZE=6
cmake --build build64

:: 32-bit, in an "x86 Native Tools" terminal (or after vcvars32.bat)
cmake -B build32 -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_UNITY_BUILD=ON -DCMAKE_UNITY_BUILD_BATCH_SIZE=6
cmake --build build32
```

The executables are produced in `bin\x64` and `bin\x32` (Qt and dependencies are copied automatically).

```bat
:: pybridge and ExtraCmds plugins (same terminal as the target architecture; build-x32 for 32-bit);
:: the Triton plugin: powershell -File triton\build.ps1 -Sdk <pluginsdk folder> (both architectures)
:: the Decompiler plugin: powershell -File decompiler\build.ps1 -Sdk <pluginsdk folder>
:: NoVmp and vtildump (64-bit and 32-bit): powershell -File novmp\build.ps1
:: vmpeel (the submodule): powershell -File vmpeel\build.ps1 -Target all -RemillDeps <remill-deps>, then
::   py -m venv vmpeel\.venv && vmpeel\.venv\Scripts\python -m pip install -r vmpeel\requirements.txt
:: DiE-Helper (the submodule, with its own submodules; Qt 6.8 for MSVC 2022 x64 in C:\Qt): die-helper\build_helper_win64.cmd
::   (cmake -DDIE_BUILD_TRANSLATIONS=OFF without Qt's linguist tools), output die-helper\release\die_win64_qt6
:: Sextant (the submodule): its portable build, sextant-<version>-portable.zip of its release, extracted into
::   sextant\dist\pyinstaller (or built there by its build.ps1 then packaging\make_setup.ps1)
:: remill (LLVM 17 and its dependencies first: hours): powershell -File remill\build.ps1
:: rev.ng for Windows (MSYS2; LLVM 16 first: hours): powershell -File revng\build.ps1
cd pybridge
cmake -B build-x64 -G Ninja -DCMAKE_BUILD_TYPE=Release -DX64DBG_SDK=<pluginsdk folder>
cmake --build build-x64
cd ..\extracmds
cmake -B build-x64 -G Ninja -DCMAKE_BUILD_TYPE=Release -DX64DBG_SDK=<pluginsdk folder> -DCMAKE_PREFIX_PATH=%CD%\..\build64\_deps\qt5-src
cmake --build build-x64
```

By default the plugins use the `pluginsdk` of an x64dbg installed via winget; otherwise, point to one from a release (`-DX64DBG_SDK=...\pluginsdk`). For ExtraCmds, `-DCMAKE_PREFIX_PATH=<repo>\build64\_deps\qt5-src` (x64dbg's own Qt 5.12.12, present after the 64-bit build) also builds `ExtraCmdsGui.dll`, its **HvKdFusion** and **Time Travel** tabs, loaded by the plugin under the GUI only (ExtraCmds.dp64 does not link Qt, so that `headless.exe` loads it); without it, or for the 32-bit plugin, ExtraCmds builds commands-only.

```powershell
# Dump viewer ("x64 Native Tools" terminal, after the 64-bit build whose Qt it reuses)
.\tools\build-minidump-viewer.ps1                    # produces build-cross-x64\minidump.exe, to copy into bin\x64
```

```powershell
.\plugins\install-plugins.ps1                       # third-party plugins into bin\x32 and bin\x64
py src\tests\run.py --arch x64                       # test suite (including trace_export)
python hvkdfusion\tests\test_servers.py              # wineye MCP/DAP/gdb protocol tests
.\tools\make-release.ps1 -Version 1.14.1             # release archives into dist\ (stages release\ too)
py tools\smoke-test.py --release release\release    # smoke test of the release: every command family, x64 and x32
.\tools\build-installer.ps1 -Version 1.14.1          # dist\Fathom_1.14.1_setup.exe (needs NSIS)
```

**Builds to distribute.** The compilers and linkers record the paths of the build (`__FILE__`, the PDB's path in each
executable, the working folder and object paths in the PDBs, the linker's temporary files), so a build made under
`C:\Users\<you>` names you in its executables and symbols. Fathom's releases are built from a substituted drive
(`subst L: %USERPROFILE%`) with paths that name no user: the build trees configured from `L:\Fathom`
(`cmake -S L:\Fathom -B L:\Fathom\build64`), `ninja` run in them (not `cmake --build`, which resolves the
substituted drive to its real path), `TEMP` / `TMP` under `L:`, and the PDBs deleted first (an incremental link keeps
the old records). NoVmp is built by `L:\Fathom\novmp\build.ps1`, remill by `L:\Fathom\remill\build.ps1 -Deps
L:\remill-deps`, rev.ng by `revng\build.ps1 -PrefixMap C:/Users/<you>=C:/build` from its real path (MSYS2 resolves substituted drives, so its
compilers rewrite the prefix instead).

### Updating from official x64dbg

```bat
git remote add upstream https://github.com/x64dbg/x64dbg
git fetch upstream
git merge upstream/development
git submodule update --init --recursive
```

---

## Repository layout

Files specific to Fathom (the rest is identical to x64dbg):

```
src/dbg/TraceExport.cpp, .h          TraceExport command
src/dbg/ftt/ftt.h                    .ftt time travel format: writer and reader
extracmds/src/ttmodel.*, ttpanel.*   Time Travel navigation, tt.* commands and tab
src/dbg/commands/cmd-tracing.cpp     command declaration
src/tests/trace_export/              automated test
docs/commands/tracing/TraceExport.md command documentation
pybridge/
  src/                               plugin (server, API)
  python/x64dbg_bridge.py            Python client
  examples/                          Python examples
  headless/                          headless launcher and templates
extracmds/src/extracmds.cpp          ExtraCmds plugin (.init, .save, scylla_hide.*, hvkd*, wineye)
extracmds/src/hvkdpanel.h, .cpp      HvKdFusion dockable GUI tab (Qt, x64 only)
extracmds/src/emucmds.cpp            emu.* commands (emulator)
extracmds/tests/                     Time Travel and emulator tests (headless)
triton/                              Triton plugin (sym.*, taint.*: symbolic execution, taint analysis)
  src/                               commands, session on the debuggee or a .ftt trace
  third_party/Triton/                Triton (Apache-2.0), vendored unmodified (FATHOM.md)
  build.ps1, tests/                  build (Z3, Capstone pinned), headless test
decompiler/                          Decompiler plugin (decompile: Ghidra's decompiler on the debuggee)
  third_party/ghidra/                Ghidra's decompiler, zlib and x86 sleigh specifications (Apache-2.0, FATHOM.md)
novmp/                               NoVmp + VTIL (VMProtect devirtualization, x64 and x86), vtildump, build.ps1
vmpeel/                              vmpeel (submodule, github.com/EGKrb/vmpeel): VMProtect devirtualization, peel
sextant/                             Sextant (submodule, github.com/EGKrb/sextant): disassembler, decompiler, signatures
die-helper/                          DiE-Helper (submodule, github.com/EGKrb/DiE-Helper): Detect It Easy + packing analysis
remill/                              remill (Apache-2.0) built for Windows, build.ps1, dist\ (remill-lift)
binja/                               Binary Ninja plugin (fathom_binja) and its test
revng/                               rev.ng ported to Windows: third_party/revng (changed), patches/ (QEMU), build.ps1, dist\
analysis/                            angr / miasm scripts of the angr.* and miasm.* commands, miasm (GPL-2.0+)
extracmds/src/toolcmds.cpp           novmp, vmpeel.*, remill.lift, revng.decompile, sextant.*, die.*, binja, angr.*, miasm.*, analysis.setup commands
emulator/                            emulator (dumpulator, Python)
  fathom_emu.py                      command line of the emu.* commands, x64dbg trace writer
  dumpulator/, minidump/             dumpulator (BSL-1.0) and its minidump parser (MIT), changes in README.md
  tests/test_avx.py                  AVX/AVX2 emulation checked against the CPU
hvkdfusion/                          HvKdFusion (Hyper-V kernel debugging / memory forensics, Python)
  hvkdfusion.py, wineye.py, hvkd.ps1 CLI, WinDbg-style REPL (incl. MCP/DAP/gdb modes), elevated launcher
  tests/test_servers.py              wineye MCP/DAP/gdbserver protocol tests
  plugin_build/                      LiveCloudKd hvlib headers + hvlib.lib (to build the hvmm plugin)
  LICENSE                            HvKdFusion license and third-party components
plugins/
  install-plugins.ps1                third-party plugin installer
  THIRD-PARTY.md                     versions, licenses, hashes
tools/
  make-release.ps1                   release archive builder
  build-installer.ps1                NSIS installer builder (dist\Fathom_<v>_setup.exe)
  fathom-installer.nsi               NSIS installer script
  build-minidump-viewer.ps1          dump viewer build (src/cross/minidump)
  LISEZMOI.md                        quick start shipped in the archive
  smoke-test.py                      smoke test of a release (headless.exe, every plugin and tool)
  upstream-drift.sh                  weekly check of the gap with upstream x64dbg (CI)
  LGPL-3.0.txt                       Qt's license, shipped with DiE-Helper
src/launcher/fathom.rc, fathom.ico   Fathom launcher icon
src/fathom-logo.png                  Fathom logo (README header)
NOTICE, PLUGIN-EXCEPTION.md, CHANGELOG.md, CODE_OF_CONDUCT.md   project / legal files
README.x64dbg.md                     official x64dbg README
README.fr.md                         this README in French
```

---

## Licenses and credits

- **x64dbg** and **Fathom**: [GPL-3.0](LICENSE), with x64dbg's [plugin exception](PLUGIN-EXCEPTION.md) (closed-source plugins allowed). Source for each release: the commit listed in `commithash.txt`. See [NOTICE](NOTICE) for the modifications and third-party licenses.
- **ScyllaHide**: GPL-3.0 — <https://github.com/x64dbg/ScyllaHide> (v1.4 source: tag `v1.4`).
- **xAnalyzer**: MIT — <https://github.com/ThunderCls/xAnalyzer>, by ThunderCls.
- **OllyDumpEx**: freeware by Low Priority — <https://low-priority.appspot.com/ollydumpex/>, not redistributed.
- **HvKdFusion**: GPL-3.0-or-later — <https://github.com/EGKrb/HvKdFusion>. The components it drives are not redistributed: LiveCloudKd (GPL-3.0), MemProcFS and LeechCore (AGPL-3.0), Dokany (LGPL/MIT), ntoseye, WinDbg (Microsoft license).
- **dumpulator**: Boost Software License 1.0 — <https://github.com/mrexodia/dumpulator>, by Duncan Ogilvie (mrexodia); its `minidump` parser: MIT, by Tamas Jos (skelsec). Requires Unicorn (GPL-2.0, installed with pip), Capstone (BSD) and pefile (MIT), not bundled.
- **Triton plugin**: Triton, Apache-2.0 — <https://github.com/JonathanSalwan/Triton>, by Jonathan Salwan and Quarkslab (vendored unmodified in `triton/third_party/Triton`); Z3, MIT — <https://github.com/Z3Prover/z3> (Microsoft; `libz3.dll` bundled); Capstone, BSD-3-Clause — <https://github.com/capstone-engine/capstone> (linked in).
- **Decompiler plugin**: Ghidra, Apache-2.0 — <https://github.com/NationalSecurityAgency/ghidra> (the decompiler, its zlib and the x86 specifications, vendored in `decompiler/third_party/ghidra`).
- **NoVmp**: GPL-3.0 — <https://github.com/can1357/NoVmp>, by Can Bölük; **VTIL**: BSD-3-Clause — <https://github.com/vtil-project/VTIL-Core>; linked into `NoVmp.exe` / `NoVmp32.exe`: Capstone (BSD), Keystone (GPL-2.0), linux-pe (MIT).
- **vmpeel**: GPL-3.0 — <https://github.com/EGKrb/vmpeel> (submodule `vmpeel`, shipped in `vmpeel\`); with NoVmp, VTIL and, in its MogVMP build, remill and LLVM 17 (licenses above). It also includes thresh, MogVMP and VMProtect-devirtualization, which their authors publish without a license (they remain theirs, see vmpeel's README); Unicorn (GPL-2.0) and Triton (Apache-2.0) are installed with pip, not bundled.
- **Sextant**: Apache-2.0 — <https://github.com/EGKrb/sextant> (submodule `sextant`, its portable build in `Fathom_<version>_sextant.zip`); with Ghidra's decompiler (Apache-2.0, changed: its NOTICE), and in its build Python (PSF), Qt for Python (LGPL-3.0), pypcode (BSD-2-Clause, Apache-2.0, zlib) and LIEF (Apache-2.0); its signature pack is made from open-source libraries (their licenses in the pack's manifest).
- **DiE-Helper**: MIT — <https://github.com/EGKrb/DiE-Helper> (submodule `die-helper`, a fork of [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) by horsicq, MIT; its build in `Fathom_<version>_die.zip`); built from horsicq's libraries (MIT) with Capstone (BSD), YARA (BSD-3-Clause), Qwt (Qwt license, LGPL-2.1 with exceptions) and compression libraries (zlib, bzip2, zstd, LZMA: their licenses), linked to Qt 6.8 (LGPL-3.0, its DLLs in `die\`); the licenses are in `die\licenses\`.
- **remill**: Apache-2.0 — <https://github.com/lifting-bits/remill> (Trail of Bits; vendored in `remill/third_party/remill`, changes in its FATHOM.md); linked into `remill-lift-17.exe`: LLVM 17 (Apache-2.0 with LLVM exceptions), XED (Apache-2.0), glog and gflags (BSD-3-Clause), sleigh (Ghidra, Apache-2.0).
- **rev.ng**: MIT files, GPL-2.0 as a whole — <https://github.com/revng/revng> (rev.ng Labs; vendored in `revng/third_party/revng`, changes in its FATHOM.md); with rev.ng's forks of QEMU (GPL-2.0, `revng/patches/qemu.patch`), LLVM 16 (Apache-2.0 with LLVM exceptions) and nanobind (BSD-3-Clause); its archive holds Python (PSF) and the packages rev.ng uses, glib (LGPL-2.1+), Capstone (BSD) and MSYS2's MinGW runtime.
- **Binary Ninja**: commercial, by Vector 35 — <https://binary.ninja>, not redistributed; the `fathom_binja` plugin is Fathom's (GPL-3.0-or-later).
- **miasm**: GPL-2.0-or-later — <https://github.com/cea-sec/miasm> (vendored in `analysis/miasm`); **angr**: BSD-2-Clause — <https://github.com/angr/angr> (installed with pip, not redistributed). The method of `vm.*`: VMHunt (Xu et al., CCS 2018), reimplemented.
- **Dump viewer**: x64dbg code (GPL-3.0); libraries [udmp-parser](https://github.com/0vercl0k/udmp-parser) (MIT), [cpp-httplib](https://github.com/yhirose/cpp-httplib) (MIT), [linux-pe](https://github.com/can1357/linux-pe) (BSD), [nlohmann/json](https://github.com/nlohmann/json) (MIT), Qt 5.12 (LGPL-3.0, DLLs shared with x64dbg).

Fathom is built on x64dbg, developed by mrexodia and contributors ([list](https://github.com/x64dbg/x64dbg/graphs/contributors)); see the [official README](README.x64dbg.md) for full credits. Fathom is neither affiliated with nor endorsed by the x64dbg team; for official x64dbg builds, go to <https://x64dbg.com>.
