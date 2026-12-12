> 🇫🇷 [Version française](install.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# Install

From the [releases page](https://github.com/EGKrb/Fathom/releases/latest), either:

- **Installer** — run `Fathom_<version>_setup.exe`. It installs **per-user, no admin** into `%LOCALAPPDATA%\Programs\Fathom` — a writable folder, which matters because Fathom (x64dbg) keeps its configuration (`x64dbg.ini`) and databases (`db\`) next to the executables. It adds Start-menu and desktop shortcuts and registers an uninstaller in Add/Remove Programs.
- **Portable** — download `Fathom_<version>.zip` and extract it into a folder **you can write to** (e.g. `C:\Tools\Fathom`, **not** `C:\Program Files`), for the same config-next-to-exe reason.

Then launch **Fathom** (the shortcut, or `Fathom.exe` — the launcher picks the architecture), or run `x64\x64dbg.exe` / `x32\x32dbg.exe` directly for a 64- or 32-bit target.

Optional — install OllyDumpEx (not redistributable, see [Bundled plugins](plugins.md)):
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
