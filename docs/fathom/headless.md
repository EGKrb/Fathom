> 🇫🇷 [Version française](headless.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# Templates for headless.exe

[`pybridge/headless/run-headless.ps1`](../../pybridge/headless/run-headless.ps1) runs an x64dbg script with no GUI:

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

## Writing your own template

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
