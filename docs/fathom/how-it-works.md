> 🇫🇷 [Version française](how-it-works.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# How x64dbg works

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

## Traces

A **trace** records every instruction executed during automated single-stepping:

```
StartTraceRecording "C:\traces\target.trace64"   // open the recording file
TraceIntoConditional 0, .10000                    // trace until the condition is true (0 = never), max 10,000 instructions
StopTraceRecording
```

For each instruction, x64dbg writes to the `.trace64` file: the thread, the instruction bytes, the **registers changed** since the previous instruction (with a full state every 512 steps) and the **memory accesses** (address, old and new value). This compact format (described in [`docs/developers/tracefile.md`](../../docs/developers/tracefile.md)) is readable only by x64dbg — that is what `TraceExport` solves.
