> 🇬🇧 [English version](benign-guest.md) · [← README](../../README.fr.md) · [Documentation](../../README.fr.md#documentation)

# Valider le moteur d'image mémoire natif sur un invité bénin

But : produire une **image mémoire d'un système bénin** (ta propre VM) et valider de bout en bout le moteur
natif (`emulator/memimage/`) : image mémoire physique → minidump usermode d'un process, chargé par
l'émulateur. **Pur usermode, 100 % hors-ligne**, aucun driver tiers côté hôte. QEMU est un hyperviseur
**usermode** ; WHPX = plateforme Microsoft (pas un driver tiers) → **aucun risque BSOD**.

Chemins génériques (`%USERPROFILE%`, `<…>`).

Trois cas à couvrir : **build** (Win11 26300 exige un PDB noyau · Win10 19041 = table curée, sans PDB) ·
**acquisition** (QEMU `dump-guest-memory`, sans agent invité · autres sources) · **format** (ELF core · PAGEDU64 / raw).

---

## Étape 0 — activer WHPX une fois (admin)
PowerShell élevé : `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All -NoRestart`, puis
redémarrer. Sans admin : `-accel tcg` (lent). WHPX = Microsoft, pas de driver tiers, pas de BSOD.

## Étape 1 — disque + store de variables UEFI
```
mkdir %USERPROFILE%\vm
qemu-img.exe create -f qcow2 %USERPROFILE%\vm\guest.qcow2 64G
copy <qemu>\share\edk2-i386-vars.fd %USERPROFILE%\vm\vars.fd
```

## Étape 2 — démarrer l'installateur (WHPX ; `tcg` sans admin)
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

## Étape 3 — contourner TPM/SecureBoot + compte local
À « Installer maintenant » : **Maj+F10** → `regedit` → `HKLM\SYSTEM\Setup\LabConfig` → 4 DWORD = 1
(`BypassTPMCheck`, `BypassSecureBootCheck`, `BypassRAMCheck`, `BypassCPUCheck`). Écran réseau : **Maj+F10** →
`OOBE\BYPASSNRO` (ou `start ms-cxh:localonly`).

## Étape 4 — un état bénin en marche
Démarre la VM installée (sans `-cdrom`), ouvre 1-2 programmes banals (Bloc-notes, calc). C'est l'état à capturer.

## Étape 5 — produire l'image mémoire (hors-process, sans agent)
Via QMP (port 4444), `dump-guest-memory` produit un **ELF core** **sans driver invité**. Reste sur l'ELF pour valider.

## Étape 6 — extraire un process → minidump → émulateur
```
python -I emulator\memimage\carve.py %USERPROFILE%\vm\guest.elf notepad.exe -o notepad.dmp [--pdb <ntkrnlmp.pdb>]
python emulator\fathom_emu.py missing notepad.dmp
```

- **Build** — **Win10 19041** (ISO 2004, UUP dump « Retail ») : table curée, **sans `--pdb`**, sert de contrôle.
  **Win11 26300** : fournir le PDB noyau `ntkrnlmp-26300.pdb` via `--pdb` (100 % hors-ligne ; rien n'est
  téléchargé, aucun serveur de symboles). Le moteur vérifie l'identité RSDS du PDB contre le noyau mappé dans
  l'image et refuse un écart en nommant le PDB exact à récupérer.
- **Format** — ELF core (QEMU) pour valider ; PAGEDU64 / raw paddé lus aussi par le moteur.
- **Acquisition** — QEMU `dump-guest-memory` (usermode, sans agent) ; toute image physique hors-process convient.

**Critère de réussite** — `carve.py` sort un `notepad.dmp` valide **et** `fathom_emu.py missing` le charge et
liste ce qui manque, sur les **deux** builds (19041 sans PDB, 26300 avec PDB). C'est la validation de bout en
bout du carver natif, sans driver et sans cible réelle.

---

Chaque brique de `emulator/memimage/` embarque aussi son validateur hors-ligne sur images synthétiques, sans
image réelle : `carvecheck`, `roundtrip`, `offsetcheck`, `physcheck`, `proccheck`, `modmemcheck`, `threadcheck`.
