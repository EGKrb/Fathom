> 🇫🇷 [Version française](building.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# Building it yourself

Requirements: Windows 10/11, **Visual Studio 2022** (C++ workload), **CMake** ≥ 3.15, **Ninja**, **git**, Python 3 (for the tests).

```bat
git clone --recursive https://github.com/EGKrb/Fathom
cd Fathom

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
:: remill (the submodule; LLVM 17 and its dependencies first: hours): powershell -File remill\build.ps1
:: rev.ng for Windows (the submodule; MSYS2; LLVM 16 first: hours): powershell -File revng\build.ps1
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
.\tools\make-release.ps1 -Version 1.16.0             # release archives into dist\ (stages release\ too)
py tools\smoke-test.py --release release\release    # smoke test of the release: every command family, x64 and x32
.\tools\build-installer.ps1 -Version 1.16.0          # dist\Fathom_1.16.0_setup.exe (needs NSIS)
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

## Updating from official x64dbg

```bat
git remote add upstream https://github.com/x64dbg/x64dbg
git fetch upstream
git merge upstream/development
git submodule update --init --recursive
```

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
die-helper/                          DiE-Helper (submodule, github.com/Zeyfrost/DiE-Helper): Detect It Easy + packing analysis
remill/                              remill (submodule, github.com/EGKrb/fathom-remill): built for Windows, build.ps1, dist\ (remill-lift)
binja/                               Binary Ninja plugin (fathom_binja) and its test
revng/                               rev.ng (submodule, github.com/EGKrb/fathom-revng): ported to Windows, third_party/revng (changed), patches/ (QEMU), build.ps1, dist\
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
docs/fathom/                         Fathom's documentation (English .md, French .fr.md)
README.x64dbg.md                     official x64dbg README
README.md, README.fr.md              front page (English, French)
```
