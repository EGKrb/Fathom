> 🇫🇷 [Version française](commands.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# Added commands and memory dumps

The **ExtraCmds** plugin ([`extracmds/`](../../extracmds/src/extracmds.cpp)) adds these commands, usable in the command bar, scripts, `headless.exe` and pybridge:

| Command | Effect |
|---|---|
| `.init file.exe[, arguments[, dir]]` | launches and debugs the program (same as `init`) |
| `.init file.dmp` | opens the dump in the **dump viewer** (see below); a **kernel** crash dump (`MEMORY.DMP`) or a `.raw`/`.mem`/`.vmem` image opens in **wineye** ([HvKdFusion](hvkdfusion.md)) |
| `.save` | saves the program database (comments, labels, breakpoints) — like `dbsave` |
| `.save file.dmp` | writes a full process minidump — like `minidump` |
| `.save file.dd64` | saves the database to that file — like `dbsave file` |
| `.save file, address` | saves the memory region containing the address (`mem.base` / `mem.size`) |
| `.save file, address, size` | saves a memory range — like `savedata` (size in hex: `100` = 256 bytes, `.256` decimal) |
| `scylla_hide.status` | shows whether ScyllaHide is active, its profile and the available profiles |
| `scylla_hide.enable [profile]` | enables ScyllaHide: given profile (exact name or prefix, e.g. `vmprotect`, `basic`), else the last active profile, else "Basic" |
| `scylla_hide.disable` | disables ScyllaHide ("Disabled" profile) |
| `hvkd [action [options]]`, `hvkd.log`, `hvkd.check`, `wineye` | HvKdFusion, see [below](hvkdfusion.md) |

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
