> 🇫🇷 [Version française](hvkdfusion.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# HvKdFusion: Hyper-V kernel debugging and memory forensics

x64dbg stops at user mode. **HvKdFusion** ([`hvkdfusion/`](../../hvkdfusion/README.md), merged from [EGKrb/HvKdFusion](https://github.com/EGKrb/HvKdFusion)) covers the kernel and the whole memory of a machine — a **live Hyper-V VM** or a **memory image** — by tying together LiveCloudKd (`hvlib.dll`/`hvmm.sys`, Hyper-V guest memory), WinDbg/kd, MemProcFS + LeechCore (+ Dokany to mount memory as a drive) and ntoseye, under one Python CLI. It adds **wineye**, a native WinDbg-style REPL (`ps`, `lm`, `!process`, `x nt!...`, `db/dq`, `dt`, `!vad`, `!handle`, `s`) on `vmm.dll`, without WSL or Dokany, with freeze/resume/registers on a live VM — and a crash-dump debugger (`!analyze -v`, kernel-to-user `k` / `!thread`, `~`, `.cxr`, `.trap`, `u` / `uf`, source lines and `dv` with private PDBs, `.dump /u` minidumps) that opens `.dmp` files even without MemProcFS.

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

Memory operations on a VM need administrator rights: `hvkd` asks for elevation (UAC) when needed. The third-party components are **not bundled** (licenses, kernel drivers): install or build them, then run `python hvkdfusion.py setup` once — see [hvkdfusion/README.md](../../hvkdfusion/README.md). Requires Python 3.11+ on the `PATH`.

## HvKdFusion tab (GUI)

When ExtraCmds' tabs are built (`ExtraCmdsGui.dll`, with Qt: the default for the 64-bit plugin, see [Building](building.md)), it adds a dockable **HvKdFusion** tab (View menu / tab bar) — no command typing needed:

- **VM selector** + **Refresh**, and **Open a dump…** to target a crash dump / raw image instead of a live VM;
- a **component-readiness panel** (green/amber/red dots, the `check` table) with the usable features and a **Setup** button;
- a sortable **process table** (`ps`); selecting a process fills **Modules / VADs / Handles** tabs (`lm` / `!vad` / `!handle`) for it;
- **Dump / Debug / Mount** buttons acting on the selected VM (elevation prompt when needed).

The tab drives the same Python tools through their JSON output; it never blocks x64dbg (every call is asynchronous). 64-bit only; without `ExtraCmdsGui.dll`, and in `headless.exe`, the commands remain.
