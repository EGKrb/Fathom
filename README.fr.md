> 🇬🇧 **This README is also available in [English](README.md).**

# Fathom

<img width="100" src="src/fathom-logo.png" alt="Fathom"/>

[![Licence : GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE) [![Plateforme : Windows](https://img.shields.io/badge/Plateforme-Windows%20x86%2Fx64-0078D6.svg)](#) [![Release](https://img.shields.io/badge/release-v1.16.0-success.svg)](https://github.com/EGKrb/Fathom/releases/latest) [![Basé sur x64dbg](https://img.shields.io/badge/bas%C3%A9%20sur-x64dbg-444.svg)](https://github.com/x64dbg/x64dbg)

**Fathom** — une boîte à outils Windows de rétro-ingénierie et de forensic mémoire, de l'instruction isolée à la machine entière. Elle est **construite sur [x64dbg](https://github.com/x64dbg/x64dbg)** (GPL-3.0), le débogueur open source pour Windows (analyse de malwares, rétro-ingénierie d'exécutables sans code source), dont elle reprend la branche `development` officielle, et ajoute :

- **`TraceExport`** : conversion des traces d'exécution en **JSON** ou **CSV** lisibles par n'importe quel outil, en traces texte **Tenet** / **Frinet** pour les explorer dans IDA Pro, ou au format **`.ftt`** indexé et compressé, avec une chronologie par thread et des instantanés mémoire ;
- un onglet **Time Travel** et les commandes `tt.*` : naviguer dans une trace **en arrière comme en avant** sans quitter le débogueur — n'importe quel thread à n'importe quel instant, registres, mémoire reconstruite à cet instant, qui a écrit à cette adresse ;
- un **émulateur** (commandes `emu.*`, [dumpulator](https://github.com/mrexodia/dumpulator)) : **appeler une fonction du processus débogué, ou faire avancer son thread, dans un émulateur** où les appels système et les exceptions de Windows sont implémentés en Python, à partir d'une copie de son état : le processus ne bouge pas, et le code émulé peut être enregistré pour l'onglet Time Travel ;
- l'**exécution symbolique** avec [Triton](https://github.com/JonathanSalwan/Triton) (`sym.*`, `taint.*`) : sur le débogué ou sur une trace enregistrée, **résoudre l'entrée qui passe une vérification** et l'écrire dans le processus, inverser un branchement, simplifier des expressions obscurcies, suivre des données teintées ;
- le **décompilateur de Ghidra** dans le débogueur (`decompile`), la **dévirtualisation de VMProtect** (`novmp`, NoVmp + VTIL, x64 et x86 ; `vmpeel.*`, [vmpeel](https://github.com/EGKrb/vmpeel) : VMProtect 3.0 – 3.11 par plusieurs moteurs, et les packers, protecteurs et obfuscateurs retirés), le code virtualisé trouvé et simplifié dans les traces (`vm.*`, la méthode de VMHunt), **angr** / **miasm** sur l'état du débogué (`angr.*`, `miasm.*`), **remill** (`remill.lift` : le code machine en IR LLVM, compilé pour Windows), le décompilateur **rev.ng** (`revng.decompile`, porté sous Windows), **Sextant** à côté du débogueur (`sextant.*`, [Sextant](https://github.com/EGKrb/sextant) : son C avec les structures des pointeurs de la fonction reconstruites, ses signatures de bibliothèques qui nomment les fonctions du module, sa fenêtre à l'adresse), **DiE-Helper** (`die.*`, [DiE-Helper](https://github.com/Zeyfrost/DiE-Helper) : les détections de Detect It Easy et une analyse de packing avec candidats de point d'entrée original, sur le fichier du module ou sur son image en mémoire) et **Binary Ninja** (`binja`, plugin `fathom_binja`) ;
- **pybridge** : pilotage complet d'x64dbg **depuis Python** (breakpoints, pas à pas, registres, mémoire, traces) ;
- des **modèles de scripts** prêts à l'emploi pour **`headless.exe`** (x64dbg sans interface) ;
- un **visualiseur de dumps mémoire** (`.dmp`) et des commandes pratiques : **`.init`** (exécutable ou dump), **`.save`**, **`scylla_hide.enable` / `.disable` / `.status`** ;
- **HvKdFusion** : **débogage noyau et forensics mémoire Hyper-V** : `hvkd` (LiveCloudKd + WinDbg/kd + MemProcFS + ntoseye) et **wineye** — un REPL natif façon WinDbg sur dumps noyau, images brutes et VM live, avec les modes serveur **MCP / DAP / gdbserver** — plus un **onglet GUI « HvKdFusion »** dans le débogueur ;
- les plugins **ScyllaHide** et **xAnalyzer** inclus dans la release, **OllyDumpEx** installable en une commande.

**[⬇ Télécharger la dernière release](https://github.com/EGKrb/Fathom/releases/latest)** · [Changelog](CHANGELOG.md) · [Basé sur x64dbg](https://github.com/x64dbg/x64dbg)

## Téléchargement et installation

Depuis la [dernière release](https://github.com/EGKrb/Fathom/releases/latest) :

- **Installateur** — `Fathom_<version>_setup.exe` : par utilisateur, **sans admin**, dans `%LOCALAPPDATA%\Programs\Fathom`, avec des raccourcis (menu Démarrer et bureau) et un désinstalleur.
- **Portable** — `Fathom_<version>.zip` : extrayez-le dans un dossier **où vous avez le droit d'écrire** (pas `C:\Program Files` : Fathom garde sa configuration et ses bases à côté de ses exécutables) et lancez `release\Fathom.exe`.

Le lanceur choisit le débogueur 32 ou 64 bits selon la cible. Sextant, DiE-Helper et rev.ng sont dans leurs propres archives (`Fathom_<version>_sextant.zip`, `_die.zip`, `_revng.zip`), à extraire là où vous avez extrait `Fathom_<version>.zip` ; `_symbols.zip` contient les `.pdb`, `SHA256SUMS.txt` les empreintes. Les composants tiers d'HvKdFusion ne sont pas inclus : lancez une fois `python hvkdfusion.py setup` ([hvkdfusion/README.md](hvkdfusion/README.md)). Détails et contenu de l'archive : [Installation](docs/fathom/install.fr.md).

> **Plateforme : Windows (x86/x64).** x64dbg débogue des processus Windows via l'API de débogage Windows ; le débogueur, `headless.exe` et les plugins sont donc Windows uniquement. Le **client** Python de pybridge est agnostique (bibliothèque standard seule), mais il pilote un x64dbg — qui tourne sous Windows.

---

## Démo en 60 secondes — piloter le débogueur depuis Python

```python
import sys
sys.path.insert(0, r"C:\Tools\x64dbg\release\pybridge\python")
from x64dbg_bridge import Debugger

with Debugger.launch(r"C:\Tools\x64dbg\release") as dbg:
    dbg.init(r"C:\Windows\System32\whoami.exe")            # démarre, attend la première pause

    # Journalise chaque chargement de DLL sans arrêter le programme
    dbg.set_breakpoint("kernelbase.LoadLibraryExW", break_=False,
                       log="LoadLibrary({utf16@arg.get(0)})")

    # S'arrête à la première ouverture de fichier, puis lit les arguments
    dbg.set_breakpoint("kernelbase.CreateFileW")
    if dbg.run(wait=True, timeout=10):
        print("opening:", dbg.read_string(dbg.eval("arg.get(0)"), wide=True))
        print(dbg.regs())
```

Ou exportez une trace en JSON sans même lancer de processus :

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

## Différences avec x64dbg officiel

| | x64dbg officiel | Ce fork |
|---|---|---|
| Code de base | releases publiées (ex. 2026.05.27) | branche `development` récente (fonctionnalités et correctifs pas encore publiés officiellement) |
| Export des traces | binaire `.trace64` lisible uniquement par x64dbg ; export CSV possible seulement dans l'interface | commande `TraceExport` → JSON, CSV, Tenet, Frinet ou `.ftt`, registres étendus, chronologies par thread, aussi en script et dans `headless.exe` |
| Time travel | vue des traces (liste des instructions, vers l'avant) | onglet Time Travel et commandes `tt.*` : n'importe quel thread à n'importe quel instant, mémoire reconstruite, exécution / écriture précédente |
| Émulation | — | commandes `emu.*` : une fonction du débogué appelée, ou son thread poursuivi, dans un émulateur qui implémente les appels système de Windows (dumpulator), à partir d'un minidump de son état ; traces émulées dans Time Travel |
| Exécution symbolique | — | plugin Triton (`sym.*`, `taint.*`) : exécution symbolique et analyse de teinte sur l'état du débogué ou une trace enregistrée, résolution Z3 écrite dans le débogué, synthèse d'expressions |
| Décompilation, désobscurcissement | — | décompilateur de Ghidra sur la mémoire du processus (`decompile`), dévirtualisation de VMProtect (`novmp`, x64 et x86 ; `vmpeel.*` : 3.0 – 3.11, plusieurs moteurs), packers et obfuscateurs retirés (`vmpeel.identify`, `vmpeel.peel`), machines virtuelles dans les traces (`vm.*`), angr et miasm sur le débogué (`angr.*`, `miasm.*`), IR LLVM avec remill (`remill.lift`), décompilateur de rev.ng (`revng.decompile`), Sextant (`sextant.*` : C avec structures reconstruites, signatures de bibliothèques, sa fenêtre), DiE-Helper (`die.*` : détections, verdict de packing, candidats d'OEP), Binary Ninja (`binja`, plugin) |
| Automatisation | langage de script x64dbg, SDK C/C++ | + client Python (pybridge) + modèles headless avec lanceur |
| Dumps mémoire (`.dmp`) | création seulement (`minidump`) | + visualiseur de dumps (`minidump.exe`), ouvert par `.init fichier.dmp` ; les dumps noyau et images mémoire brutes s'ouvrent dans wineye |
| Noyau / machine entière | — (mode utilisateur seulement) | HvKdFusion : lecture/écriture/dump de la mémoire d'une VM Hyper-V, WinDbg/kd sur une VM, montage MemProcFS, REPL wineye (`hvkd`, `wineye`) |
| Commandes | — | `.init`, `.save`, `scylla_hide.enable` / `.disable` / `.status`, `hvkd`, `hvkd.log`, `hvkd.check`, `wineye`, `tt.*`, `emu.*`, `novmp`, `vmpeel.*`, `angr.*`, `miasm.*`, `remill.lift`, `revng.decompile`, `sextant.*`, `die.*`, `binja` (plugin ExtraCmds), `sym.*`, `taint.*`, `vm.*` (plugin Triton), `decompile` (plugin Decompiler) |
| Plugins | aucun | ScyllaHide et xAnalyzer inclus, pybridge, ExtraCmds, Triton et Decompiler inclus, OllyDumpEx via `install-plugins.ps1` |
| Compilation | — | correctif d'un `using namespace std` qui cassait le *unity build* (`patternfind.cpp`) |

Le cœur du débogueur n'est pas modifié : tout ce qui fonctionne dans x64dbg fonctionne ici à l'identique.

> Basé sur une version de développement : elle passe la suite de tests automatiques du projet (81 tests en 64 bits), mais peut être moins éprouvée qu'une release officielle.

---

## Documentation

| Page | Contenu |
|---|---|
| [Installation](docs/fathom/install.fr.md) | installateur ou archive portable, contenu de l'archive, OllyDumpEx |
| [Comment fonctionne x64dbg](docs/fathom/how-it-works.fr.md) | le bridge, les commandes, les expressions, les plugins, les traces |
| [TraceExport](docs/fathom/trace-export.fr.md) | les traces en JSON, CSV, Tenet, Frinet ou `.ftt` : les formats et le fonctionnement |
| [Time Travel](docs/fathom/time-travel.fr.md) | l'onglet, les commandes `tt.*`, l'enregistrement |
| [Émulateur](docs/fathom/emulator.fr.md) | `emu.*` : une fonction du débogué appelée, ou son thread exécuté, dans dumpulator |
| [Validation sur invité bénin](docs/fathom/benign-guest.fr.md) | valider le moteur d'image mémoire natif (`emulator/memimage/`) de bout en bout sur une VM bénigne : image physique → minidump d'un process → émulateur |
| [Exécution symbolique](docs/fathom/triton.fr.md) | `sym.*`, `taint.*` et `vm.*` avec Triton |
| [Décompilateurs et désobfuscation](docs/fathom/analysis-tools.fr.md) | le décompilateur de Ghidra, NoVmp, vmpeel, angr, miasm, remill, rev.ng, Sextant, DiE-Helper, Binary Ninja |
| [pybridge](docs/fathom/pybridge.fr.md) | piloter le débogueur depuis Python : l'API, les exemples, le protocole |
| [Modèles pour headless.exe](docs/fathom/headless.fr.md) | des scripts prêts pour le débogueur sans interface, et écrire les siens |
| [Commandes ajoutées et dumps mémoire](docs/fathom/commands.fr.md) | `.init`, `.save`, `scylla_hide.*`, le visualiseur de dumps |
| [HvKdFusion](docs/fathom/hvkdfusion.fr.md) | débogage noyau et forensics mémoire Hyper-V, wineye, son onglet |
| [Plugins inclus](docs/fathom/plugins.fr.md) | ScyllaHide, xAnalyzer, OllyDumpEx et `install-plugins.ps1` |
| [Compilation](docs/fathom/building.fr.md) | le débogueur, les plugins et outils, les tests, les archives de release, les fusions d'x64dbg, l'organisation du dépôt |
| [Licences et crédits](docs/fathom/licenses.fr.md) | chaque composant inclus ou piloté et sa licence |

La documentation d'x64dbg lui-même (ses commandes, expressions et scripts) est sur <https://help.x64dbg.com> ; ses sources sont dans [docs/](docs/).

---

## Compilation

Visual Studio 2022, CMake, Ninja, git et Python 3 : voir [Compilation](docs/fathom/building.fr.md) pour le débogueur, chaque plugin et outil, les tests et les archives de release, et [CONTRIBUTING.md](CONTRIBUTING.md) pour contribuer.

---

## Licences et crédits

**Fathom** et **x64dbg** : [GPL-3.0](LICENSE), avec l'[exception pour les plugins](PLUGIN-EXCEPTION.md) d'x64dbg (plugins à sources fermées autorisés). Le code source de chaque release est le commit indiqué dans son `commithash.txt`. Les composants que Fathom inclut ou pilote gardent leurs propres licences : voir [Licences et crédits](docs/fathom/licenses.fr.md), [NOTICE](NOTICE) et [plugins/THIRD-PARTY.md](plugins/THIRD-PARTY.md).

Fathom est construit sur x64dbg, développé par mrexodia et ses contributeurs ([liste](https://github.com/x64dbg/x64dbg/graphs/contributors)) ; voir le [README officiel](README.x64dbg.md) pour tous les crédits. Fathom n'est ni affilié à l'équipe d'x64dbg ni approuvé par elle ; pour les versions officielles d'x64dbg, allez sur <https://x64dbg.com>.
