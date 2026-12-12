> 🇫🇷 [Version française](plugins.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# Bundled plugins

| Plugin | Version | Role | Usage |
|---|---|---|---|
| **ScyllaHide** | v1.4 | hides the debugger from anti-debug techniques (PEB, `NtQueryInformationProcess`, timings, exceptions...) by injecting hooks into the process | menu *Plugins > ScyllaHide > Options*. Default active profile: "VMProtect x86/x64"; switch to "Basic" if an unprotected program misbehaves |
| **xAnalyzer** | 2.5.12 | static analysis: recognizes API calls and comments their arguments in the disassembly, detects loops and functions | menu *Plugins > xAnalyzer* or right-click in the disassembly, or commands `xanal selection` / `xanal function` / `xanal module` (`xanalremove ...` to clear); API definitions in `plugins\apis_def\` |
| **OllyDumpEx** | v1.86 | dumps a process to a runnable PE file (for packed/protected programs), complementing the built-in Scylla | menu *Plugins > OllyDumpEx* |
| **pybridge** | 1 | control from Python | see [pybridge](pybridge.md) |
| **ExtraCmds** | 1 | commands `.init`, `.save`, `scylla_hide.*` | see [Added commands](commands.md) |

OllyDumpEx is free closed-source software **without a redistribution license**: it is therefore not included in the release. [`install-plugins.ps1`](../../plugins/install-plugins.ps1) downloads it from its author's site.

```powershell
.\install-plugins.ps1                              # all three plugins (skips already-installed ones)
.\install-plugins.ps1 -Plugins OllyDumpEx          # just one
.\install-plugins.ps1 -X64dbgDir C:\x64dbg\release -Force   # other folder, reinstall
```

Each downloaded file is verified by its **SHA-256 hash** (list in [`plugins/THIRD-PARTY.md`](../../plugins/THIRD-PARTY.md)): if a file changed at its author's site, installation stops instead of installing an unknown file. The script uses `curl.exe -4` (IPv4), more reliable than `Invoke-WebRequest` on networks where IPv6 is broken.

> If you install xAnalyzer by hand: the API definitions must be in `plugins\apis_def\`, otherwise the plugin refuses to load (*"Failed to locate API definitions files"*).
