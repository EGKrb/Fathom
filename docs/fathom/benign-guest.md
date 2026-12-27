> 🇫🇷 [Version française](benign-guest.fr.md) · [← README](../../README.md) · [Documentation](../../README.md#documentation)

# Validating the native memory-image engine on a benign guest

Goal: produce a **memory image of a benign system** (your own VM) and validate, end to end, the native
memory-image engine (`emulator/memimage/`): a physical memory image → the user-mode minidump of one
process, loaded by the emulator. **Pure user mode, 100 % offline**, no third-party driver on the host.
QEMU is a **user-mode** hypervisor; WHPX is a Microsoft platform (not a third-party driver) → **no BSOD risk**.

Generic paths (`%USERPROFILE%`, `<…>`) — substitute your own.

Three cases to cover: **build** (Win11 26300 needs a kernel PDB · Win10 19041 uses the curated table, no PDB) ·
**acquisition** (QEMU `dump-guest-memory`, no guest agent · other sources) · **image format** (ELF core · PAGEDU64 / raw).

---

## Step 0 — enable WHPX once (admin)
Elevated PowerShell: `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart`, then
reboot. Without admin, use `-accel tcg` (slow). WHPX = Microsoft, no third-party driver, no BSOD.

## Step 1 — disk + UEFI variables store
```
mkdir %USERPROFILE%\vm
qemu-img.exe create -f qcow2 %USERPROFILE%\vm\guest.qcow2 64G
copy <qemu>\share\edk2-i386-vars.fd %USERPROFILE%\vm\vars.fd
```

## Step 2 — boot the installer (WHPX; `tcg` if no admin)
```
qemu-system-x86_64.exe ^
  -accel whpx,kernel-irqchip=off -machine q35 -m 6G -smp 4 ^
  -drive if=pflash,format=raw,readonly=on,file=<qemu>\share\edk2-x86_64-code.fd ^
  -drive if=pflash,format=raw,file=%USERPROFILE%\vm\vars.fd ^
  -drive file=%USERPROFILE%\vm\guest.qcow2,if=none,id=disk0,format=qcow2 ^
  -device ahci,id=ahci -device ide-hd,drive=disk0,bus=ahci.0 ^
  -cdrom <iso> -netdev user,id=n0 -device e1000,netdev=n0 ^
  -qmp tcp:127.0.0.1:4444,server,nowait -vga std -usb -device usb-tablet
```

## Step 3 — bypass TPM/SecureBoot + local account
At "Install now": **Shift+F10** → `regedit` → `HKLM\SYSTEM\Setup\LabConfig` → four DWORDs = 1
(`BypassTPMCheck`, `BypassSecureBootCheck`, `BypassRAMCheck`, `BypassCPUCheck`). Network screen:
**Shift+F10** → `OOBE\BYPASSNRO` (or `start ms-cxh:localonly`).

## Step 4 — a benign running state
Boot the installed VM (drop `-cdrom`), open a couple of harmless programs (Notepad, calc). That is the state to capture.

## Step 5 — produce the memory image (out of process, no agent)
Over QMP (port 4444), `dump-guest-memory` produces an **ELF core** with **no guest driver**. Stay on the ELF to validate.

## Step 6 — extract a process → minidump → emulator
```
python -I emulator\memimage\carve.py %USERPROFILE%\vm\guest.elf notepad.exe -o notepad.dmp [--pdb <ntkrnlmp.pdb>]
python emulator\fathom_emu.py missing notepad.dmp
```

- **Build** — **Win10 19041** (ISO 2004, UUP dump "Retail"): curated offset table, **no `--pdb`**; use it as a
  control. **Win11 26300**: supply the kernel PDB `ntkrnlmp-26300.pdb` via `--pdb` (fully offline; nothing is
  downloaded, no symbol server is ever configured). The engine checks the PDB's RSDS identity against the
  kernel mapped in the image and refuses a mismatch with the exact PDB to fetch.
- **Format** — ELF core (QEMU) to validate; PAGEDU64 / padded raw are read by the engine too.
- **Acquisition** — QEMU `dump-guest-memory` (user mode, no agent); any out-of-process physical image works.

**Success criterion** — `carve.py` writes a valid `notepad.dmp` **and** `fathom_emu.py missing` loads it and
lists what is missing, on **both** builds (19041 without PDB, 26300 with PDB). That is the end-to-end
validation of the native carver, with no driver and no real target involved.

---

Each brick of `emulator/memimage/` also ships an offline validator that runs on synthetic images, with no
real image required: `carvecheck`, `roundtrip`, `offsetcheck`, `physcheck`, `proccheck`, `modmemcheck`, `threadcheck`.
